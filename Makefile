CC      ?= cc
CFLAGS  ?= -std=c11 -O3 -Wall -Wextra -Werror -flto -D_DARWIN_C_SOURCE
LDFLAGS ?= -flto

UNAME_S := $(shell uname -s)
SRCS    := src/main.c src/addr.c src/config.c src/engine.c src/shm_ring.c
ifeq ($(UNAME_S),Linux)
    CFLAGS  := -std=c11 -O3 -Wall -Wextra -Werror -D_GNU_SOURCE
    LDFLAGS :=
    SRCS    += src/poller_linux.c src/poller_epoll.c src/poller_iouring.c
else
    SRCS    += src/poller_kqueue.c
endif

TARGET  := orb-sockd
ifeq ($(UNAME_S),Linux)
    FASTSOCK_LIB := liborb_fastsock.so
    FASTSOCK_FLAGS := -shared -fPIC -std=c11 -O3 -Wall -Wextra -Werror -D_GNU_SOURCE
    FASTSOCK_LIBS := -ldl -pthread
else
    FASTSOCK_LIB := liborb_fastsock.dylib
    FASTSOCK_FLAGS := -dynamiclib -fPIC -std=c11 -O3 -Wall -Wextra -Werror -D_DARWIN_C_SOURCE
    FASTSOCK_LIBS := -pthread
endif

.PHONY: all clean test stress bench bench-fastsock docker-image

all: $(TARGET) $(FASTSOCK_LIB)

$(TARGET): $(SRCS) src/common.h src/mux.h src/poller.h src/shm_ring.h
	$(CC) $(CFLAGS) $(SRCS) -o $(TARGET) $(LDFLAGS)
	@ls -lh $(TARGET)

$(FASTSOCK_LIB): src/fastsock.c src/shm_ring.c src/shm_ring.h
	$(CC) $(FASTSOCK_FLAGS) -Isrc src/fastsock.c src/shm_ring.c -o $(FASTSOCK_LIB) $(FASTSOCK_LIBS)
	@ls -lh $(FASTSOCK_LIB)

test: $(TARGET)
	python3 tests/test_and_bench.py --mode test

tests/stress_10k: tests/stress_10k.c
	$(CC) -std=c11 -O3 -Wall -Wextra -Werror -pthread tests/stress_10k.c -o tests/stress_10k

stress: $(TARGET) tests/stress_10k
	./tests/stress_10k ./$(TARGET) dax auto 4000 2000
	./tests/stress_10k ./$(TARGET) shm auto 4000 2000
	./tests/stress_10k ./$(TARGET) tcp auto 4000 2000
	./tests/stress_10k ./$(TARGET) dax auto 30000 40000
	./tests/stress_10k ./$(TARGET) shm auto 30000 40000
	./tests/stress_10k ./$(TARGET) tcp auto 30000 40000

tests/bench_native: tests/bench_native.c src/shm_ring.c src/shm_ring.h
	$(CC) -std=c11 -O3 -Wall -Wextra -pthread -Isrc tests/bench_native.c src/shm_ring.c -o tests/bench_native

tests/unmodified_http_app: tests/unmodified_http_app.c
	$(CC) -std=c11 -O3 -Wall -Wextra -pthread tests/unmodified_http_app.c -o tests/unmodified_http_app

bench: $(TARGET) tests/bench_native
	./tests/bench_native ./$(TARGET)

bench-fastsock: $(FASTSOCK_LIB) tests/unmodified_http_app
	@echo "=== 1. UNMODIFIED HTTP/1.1 BINARY (STANDARD KERNEL TCP) ==="
	./tests/unmodified_http_app
	@echo "=== 2. EXACT SAME UNMODIFIED BINARY + $(FASTSOCK_LIB) (TRANSPARENT SHM) ==="
ifeq ($(UNAME_S),Linux)
	LD_PRELOAD=./$(FASTSOCK_LIB) ./tests/unmodified_http_app
else
	DYLD_INSERT_LIBRARIES=./$(FASTSOCK_LIB) ./tests/unmodified_http_app
endif

docker-image:
	docker build -t orb-sockd:latest .

clean:
	rm -f $(TARGET) $(FASTSOCK_LIB) tests/bench_native tests/unmodified_http_app tests/stress_10k *.o
