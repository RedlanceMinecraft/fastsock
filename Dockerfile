# Multi-stage Linux build:
#   /orb-sockd              (~110 KB static zero-copy splice/mux daemon)
#   /lib/liborb_fastsock.so (~72 KB LD_PRELOAD transparent 400+ Gbps SHM interposer)
FROM alpine:3.21 AS builder

RUN apk add --no-cache gcc musl-dev linux-headers

WORKDIR /build
COPY src/ src/

RUN gcc -std=c11 -O3 -static -s -Wall -Wextra -Werror -D_GNU_SOURCE \
        src/main.c src/addr.c src/config.c src/engine.c src/shm_ring.c src/poller_epoll.c \
        -o /orb-sockd && \
    gcc -shared -fPIC -std=c11 -O3 -s -Wall -Wextra -Werror -D_GNU_SOURCE -Isrc \
        src/fastsock.c src/shm_ring.c -o /liborb_fastsock.so -pthread

FROM scratch
COPY --from=builder /orb-sockd /orb-sockd
COPY --from=builder /liborb_fastsock.so /lib/liborb_fastsock.so
ENTRYPOINT ["/orb-sockd"]
