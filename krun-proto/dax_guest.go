package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const (
	orbDaxMagic  = 0x4F444158 // "ODAX"
	orbShmMagic  = 0x4F524253484D3032
	orbCacheline = 128
	afVsock      = 40
	vmaddrCidAny = 0xFFFFFFFF
)

// Exact binary layout of orb_shm_ctrl_t in src/shm_ring.h
type orbShmCtrl struct {
	magic      uint64
	capacity   uint32
	mask       uint32
	dataOffset uint32
	flags      uint32
	_pad0      [orbCacheline - 24]byte

	a2bWrite     atomic.Uint64
	_pad1        [orbCacheline - 8]byte
	a2bRead      atomic.Uint64
	_pad1b       [orbCacheline - 8]byte
	a2bSleeping  atomic.Uint32
	a2bTxWaiting atomic.Uint32
	a2bEof       atomic.Uint32
	_pad2        [orbCacheline - 12]byte

	b2aWrite     atomic.Uint64
	_pad3        [orbCacheline - 8]byte
	b2aRead      atomic.Uint64
	_pad3b       [orbCacheline - 8]byte
	b2aSleeping  atomic.Uint32
	b2aTxWaiting atomic.Uint32
	b2aEof       atomic.Uint32
	_pad4        [orbCacheline - 12]byte

	closed atomic.Uint32
	_pad5  [orbCacheline - 4]byte
}

// Linux struct sockaddr_vm (16 bytes)
type sockaddrVM struct {
	Family   uint16
	Reserved uint16
	Port     uint32
	CID      uint32
	Flags    uint8
	Zero     [3]uint8
}

func vsockListen(port uint32) (int, error) {
	fd, _, errno := syscall.Syscall(syscall.SYS_SOCKET, afVsock, syscall.SOCK_STREAM, 0)
	if errno != 0 {
		return -1, errno
	}
	sa := sockaddrVM{Family: afVsock, Port: port, CID: vmaddrCidAny}
	if _, _, errno := syscall.Syscall(syscall.SYS_BIND, fd, uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa)); errno != 0 {
		syscall.Close(int(fd))
		return -1, errno
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_LISTEN, fd, 64, 0); errno != 0 {
		syscall.Close(int(fd))
		return -1, errno
	}
	return int(fd), nil
}

func wakeDoorbell(fd int) {
	b := [1]byte{1}
	_, _, _ = syscall.Syscall6(syscall.SYS_SENDTO, uintptr(fd), uintptr(unsafe.Pointer(&b[0])), 1, syscall.MSG_DONTWAIT|syscall.MSG_NOSIGNAL, 0, 0)
}

func drainDoorbell(fd int) {
	var buf [64]byte
	for {
		n, _, errno := syscall.Syscall6(syscall.SYS_RECVFROM, uintptr(fd), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), syscall.MSG_DONTWAIT, 0, 0)
		if errno != 0 || n == 0 {
			break
		}
	}
}

func handleFastsockConn(cfd int) {
	defer syscall.Close(cfd)
	var hello [64]byte
	got := 0
	for got < len(hello) {
		n, err := syscall.Read(cfd, hello[got:])
		if n <= 0 || err != nil {
			return
		}
		got += n
	}
	magic := binary.LittleEndian.Uint32(hello[0:4])
	if magic != orbDaxMagic {
		fmt.Printf("BAD_DAX_MAGIC: 0x%x\n", magic)
		return
	}
	nameBytes := hello[8:]
	nameLen := 0
	for nameLen < len(nameBytes) && nameBytes[nameLen] != 0 {
		nameLen++
	}
	fullPath := "/dax/" + string(nameBytes[:nameLen])
	f, err := os.OpenFile(fullPath, os.O_RDWR, 0)
	if err != nil {
		fmt.Printf("OPEN_DAX_ERR(%s): %v\n", fullPath, err)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return
	}
	mem, err := syscall.Mmap(int(f.Fd()), 0, int(fi.Size()), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		fmt.Printf("MMAP_DAX_ERR: %v\n", err)
		return
	}
	defer syscall.Munmap(mem)

	ctrl := (*orbShmCtrl)(unsafe.Pointer(&mem[0]))
	if ctrl.magic != orbShmMagic {
		fmt.Printf("BAD_SHM_MAGIC: 0x%x\n", ctrl.magic)
		return
	}
	capSz := uint64(ctrl.capacity)
	mask := capSz - 1
	off := uint64(ctrl.dataOffset)
	// Client (owner) is Side A: writes a2b, reads b2a. Server (guest) is Side B: reads a2b, writes b2a.
	rxRing := mem[off : off+capSz]
	txRing := mem[off+capSz : off+2*capSz]

	// Pre-fault DAX pages
	for i := 0; i < len(mem); i += 4096 {
		_ = mem[i]
	}

	// Send 'A' ack matching liborb_fastsock handshake
	_, _ = syscall.Write(cfd, []byte{'A'})
	fmt.Printf("GUEST_FASTSOCK_ACCEPTED %s cap=%d\n", fullPath, capSz)

	var rPos, wPos, cachedTxR uint64
	for {
		availW := ctrl.a2bWrite.Load()
		avail := availW - rPos
		if avail == 0 {
			if ctrl.a2bEof.Load() != 0 || ctrl.closed.Load() != 0 {
				ctrl.b2aEof.Store(1)
				if ctrl.b2aSleeping.Load() != 0 {
					wakeDoorbell(cfd)
				}
				return
			}
			// Short spin then sleep on vsock doorbell!
			spun := false
			for sp := 0; sp < 16384; sp++ {
				if ctrl.a2bWrite.Load() != rPos {
					spun = true
					break
				}
				if ctrl.a2bEof.Load() != 0 || ctrl.closed.Load() != 0 {
					break
				}
			}
			if spun {
				continue
			}
			ctrl.a2bSleeping.Store(1)
			if ctrl.a2bWrite.Load() != rPos || ctrl.a2bEof.Load() != 0 || ctrl.closed.Load() != 0 {
				ctrl.a2bSleeping.Store(0)
				continue
			}
			var tmp [1]byte
			_, _ = syscall.Read(cfd, tmp[:])
			drainDoorbell(cfd)
			ctrl.a2bSleeping.Store(0)
			continue
		}

		// Wait for space in b2a ring
		for {
			free := capSz - (wPos - cachedTxR)
			if free > 0 {
				if avail > free {
					avail = free
				}
				break
			}
			cachedTxR = ctrl.b2aRead.Load()
			if ctrl.closed.Load() != 0 {
				return
			}
		}

		rem := avail
		for rem > 0 {
			rOff := rPos & mask
			wOff := wPos & mask
			n := rem
			if capSz-rOff < n {
				n = capSz - rOff
			}
			if capSz-wOff < n {
				n = capSz - wOff
			}
			copy(txRing[wOff:wOff+n], rxRing[rOff:rOff+n])
			rPos += n
			wPos += n
			rem -= n
		}
		ctrl.a2bRead.Store(rPos)
		ctrl.b2aWrite.Store(wPos)
		if ctrl.a2bTxWaiting.Load() != 0 || ctrl.b2aSleeping.Load() != 0 {
			wakeDoorbell(cfd)
		}
	}
}

func main() {
	_ = os.MkdirAll("/dax", 0o755)
	if err := syscall.Mount("daxshm", "/dax", "virtiofs", 0, "dax"); err != nil {
		fmt.Printf("MOUNT_DAX_ERR: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("MOUNT_DAX_OK")

	// Listen on AF_VSOCK port 17000 + 18080 = 35080 (matching liborb_fastsock default base 17000!)
	lfd, err := vsockListen(17000 + 18080)
	if err != nil {
		fmt.Printf("VSOCK_LISTEN_ERR: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("GUEST_FASTSOCK_READY")
	for {
		cfd, _, errno := syscall.Syscall(syscall.SYS_ACCEPT, uintptr(lfd), 0, 0)
		if errno != 0 {
			if errno == syscall.EINTR {
				continue
			}
			if errno == io.EOF {
				break
			}
			continue
		}
		go handleFastsockConn(int(cfd))
	}
}
