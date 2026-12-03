#ifndef ORB_SOCKD_MUX_H
#define ORB_SOCKD_MUX_H

#include <stdint.h>

/*
 * ORBMUX v1 — 0-RTT Binary Stream Multiplexer Wire Protocol
 *
 * Designed to replace HTTP / multi-port TCP proxies across the macOS <-> OrbStack VM boundary:
 *  - Fixed 12-byte little-endian header (no text parsing, no headers, no per-stream TCP handshake)
 *  - 0-RTT stream creation: FRAME_OPEN immediately followed by FRAME_DATA in same TCP write/segment
 *  - Bidirectional: connector allocates odd stream_ids (1,3,5...), listener allocates even (2,4,6...)
 *  - Credit-based per-stream flow control (prevents head-of-line blocking across concurrent sockets)
 *  - Proper half-close (FRAME_FIN <-> shutdown(SHUT_WR)) and instant abort (FRAME_RST)
 */

#define ORBMUX_VERSION     1u
#define ORBMUX_HDR_SIZE    12u
#define MUX_FLAG_UDP       1u /* datagram stream: 1 MUX_FRAME_DATA = 1 UDP datagram */

enum {
    MUX_FRAME_OPEN   = 1, /* payload: UTF-8 service name (<= 63 bytes) */
    MUX_FRAME_DATA   = 2, /* payload: raw socket bytes (<= 65536 bytes) */
    MUX_FRAME_WINDOW = 3, /* length field carries credit increment (0 payload bytes) */
    MUX_FRAME_FIN    = 4, /* half-close: sender will send no more DATA (0 payload bytes) */
    MUX_FRAME_RST    = 5, /* abort stream immediately (0 payload bytes) */
    MUX_FRAME_PING   = 6, /* keepalive / RTT probe (0 payload bytes) */
    MUX_FRAME_PONG   = 7  /* keepalive reply (0 payload bytes) */
};

typedef struct __attribute__((packed)) {
    uint8_t  version;
    uint8_t  type;
    uint16_t flags;
    uint32_t stream_id;
    uint32_t length;
} mux_hdr_t;

_Static_assert(sizeof(mux_hdr_t) == ORBMUX_HDR_SIZE, "mux_hdr_t must be 12 bytes");

#endif /* ORB_SOCKD_MUX_H */
