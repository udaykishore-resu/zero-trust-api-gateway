# ─────────────────────────────────────────────────────────────────────────────
# Zero Trust API Gateway — Makefile
# ─────────────────────────────────────────────────────────────────────────────

APP        = zt-gateway
IMAGE      = ghcr.io/yourname/$(APP)
VERSION    = $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GOFLAGS    = -ldflags="-w -s -X main.version=$(VERSION)"

.PHONY: all build run test test-race lint docker-build docker-push up down clean bench

all: lint test build

## Build the binary
build:
	CGO_ENABLED=0 go build $(GOFLAGS) -o bin/$(APP) ./cmd/gateway
	@echo "Built bin/$(APP) ($(VERSION))"

## Run locally (requires Redis to be up)
run:
	go run ./cmd/gateway

## Run with Docker Compose (full stack: gateway + redis + mock-jwks + prometheus + grafana)
up:
	docker compose -f deployments/docker/docker-compose.yml up --build -d
	@echo ""
	@echo "  Gateway:    http://localhost:8443"
	@echo "  Prometheus: http://localhost:9090"
	@echo "  Grafana:    http://localhost:3000  (admin/admin)"
	@echo "  Echo Server: http://localhost:8081"
	@echo ""
	@echo "Get a test token:"
	@echo '  make token'

## Stop Docker Compose stack
down:
	docker compose -f deployments/docker/docker-compose.yml down -v

## Get a JWT from the mock JWKS server
token:
	@echo "Fetching test token..."
	@curl -s -X POST http://localhost:8080/default/token \
	  -d "grant_type=client_credentials&client_id=test&client_secret=test&scope=openid" \
	  | python3 -m json.tool

## Run unit tests
test:
	go test ./... -v -count=1

## Run tests with race detector (always do this before committing)
test-race:
	go test -race ./... -count=1

## Run tests with coverage
cover:
	go test ./... -coverprofile=coverage.out
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report: coverage.html"

## Run Go vulnerability scanner (requires: go install golang.org/x/vuln/cmd/govulncheck@latest)
vulncheck:
	@which govulncheck > /dev/null || go install golang.org/x/vuln/cmd/govulncheck@latest
	govulncheck ./...

## Run the linter
lint:
	@which golangci-lint > /dev/null || (echo "Install golangci-lint: https://golangci-lint.run/usage/install/" && exit 1)
	golangci-lint run ./...

## Build Docker image
docker-build:
	docker build -f deployments/docker/Dockerfile -t $(IMAGE):$(VERSION) -t $(IMAGE):latest .
	@echo "Built $(IMAGE):$(VERSION)"

## Push Docker image
docker-push: docker-build
	docker push $(IMAGE):$(VERSION)
	docker push $(IMAGE):latest

## Deploy to Kubernetes
k8s-deploy:
	kubectl apply -f deployments/k8s/
	kubectl -n zt-gateway rollout status deployment/zt-gateway

## Remove Kubernetes deployment
k8s-delete:
	kubectl delete -f deployments/k8s/

## Benchmark test (requires k6: https://k6.io/docs/get-started/installation/)
bench:
	k6 run tests/bench/load_test.js

## Test the gateway with curl (requires 'up' to be running and a valid token)
## Usage: TOKEN=<your-token> make curl-test
curl-test:
	@if [ -z "$(TOKEN)" ]; then echo "Usage: TOKEN=<jwt> make curl-test"; exit 1; fi
	curl -s -H "Authorization: Bearer $(TOKEN)" http://localhost:8443/api/users | python3 -m json.tool

## Generate mock certs for local TLS testing
certs:
	mkdir -p certs
	openssl req -x509 -newkey rsa:4096 -keyout certs/key.pem -out certs/cert.pem \
	  -days 365 -nodes -subj "/CN=localhost"
	@echo "Certs written to certs/"

## Clean build artifacts
clean:
	rm -rf bin/ coverage.out coverage.html certs/
