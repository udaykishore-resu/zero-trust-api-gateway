# ── Stage 1: Build ────────────────────────────────────────────────────────────
FROM golang:1.22-alpine AS builder

# Install build deps
RUN apk add --no-cache git ca-certificates tzdata

WORKDIR /app

# Cache dependencies separately from source (faster rebuilds)
COPY go.mod go.sum ./
RUN go mod download

# Copy source
COPY . .

# Build: static binary, no CGO, stripped debug info
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build \
    -ldflags="-w -s -X main.version=$(git describe --tags --always --dirty 2>/dev/null || echo dev)" \
    -o /bin/zt-gateway \
    ./cmd/gateway

# ── Stage 2: Runtime ──────────────────────────────────────────────────────────
# Use distroless: no shell, no package manager, minimal attack surface
FROM gcr.io/distroless/static-debian12:nonroot

# Copy only what's needed
COPY --from=builder /bin/zt-gateway /zt-gateway
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo

# Configs baked in as defaults; override via volume mount or ConfigMap
COPY configs/ /configs/

# Run as non-root user (distroless nonroot = uid 65532)
USER nonroot:nonroot

EXPOSE 8443

# Health check for Docker / docker-compose
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["/zt-gateway", "-healthcheck"] || exit 1

ENTRYPOINT ["/zt-gateway"]
