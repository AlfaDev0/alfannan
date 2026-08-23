FROM golang:1.26-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
	gcc libc6-dev python3 curl wget \
	&& rm -rf /var/lib/apt/lists/*

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY cmodules ./cmodules
COPY Makefile ./
RUN make build-c

COPY . .

RUN go mod tidy

RUN CGO_ENABLED=1 go build -ldflags="-s -w" -o bin/tammam .

FROM gcr.io/distroless/base-debian12:nonroot

LABEL maintainer="Ahmed Ayman <ahmed@alwahshlab.com>"
LABEL description="Tammam - Advanced Red Team Framework"
LABEL version="1.0"

COPY --from=builder /build/bin/tammam /usr/local/bin/tammam
COPY --from=builder /build/scripts /opt/tammam/scripts
COPY --from=builder /etc/ssl/certs /etc/ssl/certs

ENV TAMMAM_SCRIPTS=/opt/tammam/scripts
ENV TAMMAM_REPORTS=/reports
ENV PLUGIN_API_HOST=0.0.0.0
ENV PLUGIN_API_PORT=50051

USER nonroot:nonroot

EXPOSE 443 8080 50051

VOLUME ["/reports"]
WORKDIR /reports

ENTRYPOINT ["tammam"]
CMD ["--help"]
