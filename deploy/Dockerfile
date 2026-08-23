# ─── Stage 1: Build ────────────────────────────────────────────
FROM golang:1.26-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libc6-dev python3 curl wget gettext-base \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Cache dependencies
COPY go.mod go.sum ./
RUN go mod download

# Build C helper modules
COPY cmodules ./cmodules
RUN cd cmodules && gcc -c -o synscan.o synscan.c -Wall -Wno-unused-function -O2 && \
    ar rcs libsynscan.a synscan.o

COPY Makefile ./
COPY . .

# Build enterprise binary
RUN CGO_ENABLED=1 go build -tags enterprise -ldflags="-s -w -X alfannan/core.Version=$(grep 'Version =' core/config.go | cut -d'"' -f2)-enterprise" \
    -o bin/alfannan .

# ─── Stage 2: Runtime ─────────────────────────────────────────
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates openssl curl wget gettext-base \
    && rm -rf /var/lib/apt/lists/*

LABEL maintainer="Ahmed Ayman <ahmed@alwahshlab.com>"
LABEL description="Alfannan - Enterprise Security Platform"
LABEL version="2.0-enterprise"
LABEL vendor="Al-Wahsh-Lab"

# Create required directories
RUN mkdir -p /etc/alfannan/certs \
    /etc/alfannan/configs \
    /opt/alfannan/plugins \
    /opt/alfannan/scripts \
    /var/log/alfannan \
    /data \
    /reports

COPY --from=builder /build/bin/alfannan /usr/local/bin/alfannan
COPY --from=builder /build/scripts /opt/alfannan/scripts
COPY --from=builder /etc/ssl/certs /etc/ssl/certs

# Copy deployment configs
COPY deploy/configs/alfannan.yaml /etc/alfannan/alfannan.yaml.template
COPY deploy/scripts/entrypoint.sh /entrypoint.sh

RUN chmod +x /entrypoint.sh && \
    chmod +x /opt/alfannan/scripts/*.sh 2>/dev/null || true

ENV ALFANNAN_SCRIPTS=/opt/alfannan/scripts
ENV ALFANNAN_REPORTS=/reports
ENV ALFANNAN_PLUGINS=/opt/alfannan/plugins

EXPOSE 8080 443 50051 9000 9090 9091 9092 9200

VOLUME ["/data", "/reports", "/etc/alfannan", "/opt/alfannan/plugins"]

WORKDIR /data

ENTRYPOINT ["/entrypoint.sh"]
CMD ["--enterprise", "--web"]
