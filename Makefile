.PHONY: all setup build build-c build-rust build-go build-all clean run test lint help static docker docker-run welcome agent-build agent-build-all

SHELL := /bin/bash

all: build

build-c:
	@echo "  [*] Building C modules..."
	cd cmodules && gcc -c -o synscan.o synscan.c -Wall -Wno-unused-function -Wno-unused-variable -O2 && ar rcs libsynscan.a synscan.o && cd ..

build-rust:
	@echo "  [*] Building Rust evasion module..."
	@command -v cargo >/dev/null 2>&1 && (cd rust_evasion && cargo build --release && cp target/release/librust_evasion.a ../) || echo "  [!] Rust not installed, skipping"

build-go:
	@echo "  [*] Building Go binary..."
	CGO_ENABLED=1 go build -ldflags="-s -w" -o bin/Alfannan .

build: build-c build-go
	@echo "  [✓] Build complete: bin/Alfannan"

build-all: build-c build-rust build-go
	@echo "  [✓] Full build complete: bin/Alfannan (CGo + Rust)"
	@echo "  [*] Run: ./bin/Alfannan --target https://example.com"

# ─── C2 Agent Targets ─────────────────────────────────────────
agent-build:
	@echo "  [*] Building C2 agent for current platform..."
	go build -ldflags="-s -w" -o bin/qaher-agent ./c2/agent/
	@echo "  [✓] Agent binary: bin/qaher-agent"

agent-build-linux:
	@echo "  [*] Building C2 agent for Linux amd64..."
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/qaher-agent-linux ./c2/agent/
	@echo "  [✓] Agent: bin/qaher-agent-linux"

agent-build-linux-arm64:
	@echo "  [*] Building C2 agent for Linux arm64..."
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o bin/qaher-agent-linux-arm64 ./c2/agent/
	@echo "  [✓] Agent: bin/qaher-agent-linux-arm64"

agent-build-macos:
	@echo "  [*] Building C2 agent for macOS amd64..."
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -ldflags="-s -w" -o bin/qaher-agent-macos ./c2/agent/
	@echo "  [✓] Agent: bin/qaher-agent-macos"

agent-build-macos-arm64:
	@echo "  [*] Building C2 agent for macOS arm64..."
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o bin/qaher-agent-macos-arm64 ./c2/agent/
	@echo "  [✓] Agent: bin/qaher-agent-macos-arm64"

agent-build-windows:
	@echo "  [*] Building C2 agent for Windows amd64..."
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o bin/qaher-agent.exe ./c2/agent/ 2>/dev/null || echo "  [!] Windows build needs native deps (build on Windows)"
	@echo "  [✓] Agent: bin/qaher-agent.exe (if native deps available)"

agent-build-all: agent-build-linux agent-build-linux-arm64 agent-build-macos agent-build-macos-arm64
	@echo "  [✓] All C2 agents built in bin/"

run: build
	@echo "  [>] Running Alfannan..."
	./bin/AhmedAymanfkry

test:
	@echo "  [*] Running tests..."
	go test ./... -v -count=1 -timeout 120s 2>&1 | tail -30

test-short:
	@echo "  [*] Running short tests..."
	go test ./... -short -count=1 -timeout 60s

lint:
	@echo "  [*] Running linters..."
	@command -v golangci-lint >/dev/null 2>&1 && golangci-lint run ./... || echo "  [!] golangci-lint not installed, skipping"
	go vet ./...

static: build-c
	@echo "  [*] Building static binary..."
	CGO_ENABLED=1 go build -ldflags="-s -w -linkmode external -extldflags -static" -o bin/AhmedAymanfkry .
	@echo "  [✓] Static build: bin/AhmedAymanfkry"

docker:
	@echo "  [*] Building Docker image..."
	docker build -t tammam:latest .

docker-run:
	@echo "  [*] Running Docker container..."
	docker run --rm -it -v "$(PWD)/reports:/reports" tammam:latest $(ARGS)

clean:
	@echo "  [*] Cleaning..."
	rm -rf bin/ cmodules/*.o cmodules/*.a rust_evasion/target
	go clean -cache
	@echo "  [✓] Clean complete"

tidy:
	go mod tidy
	go mod verify

setup:
	@echo "  [*] Running auto-installer..."
	@bash scripts/setup.sh

docker-enterprise:
	@echo "  [*] Building enterprise Docker image..."
	docker build -t alfannan-enterprise:latest -f deploy/Dockerfile .
	@echo "  [✓] Enterprise image built: alfannan-enterprise:latest"

deploy-up:
	@echo "  [*] Starting enterprise stack..."
	@if [ ! -f deploy/.env ]; then cp deploy/.env.example deploy/.env; fi
	docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d
	@echo "  [✓] Stack started. Dashboard: http://localhost:8080"

deploy-down:
	docker compose -f deploy/docker-compose.yml down

deploy-logs:
	docker compose -f deploy/docker-compose.yml logs -f

deploy-ps:
	docker compose -f deploy/docker-compose.yml ps

deploy-rebuild:
	docker compose -f deploy/docker-compose.yml up -d --build

deploy-clean:
	docker compose -f deploy/docker-compose.yml down -v

# ─── Enterprise Targets ───────────────────────────────────────
enterprise-build:
	@echo "  [*] Building enterprise binary..."
	CGO_ENABLED=1 go build -tags enterprise -ldflags="-s -w -X alfannan/core.Version=$(shell grep 'Version =' core/config.go | cut -d'"' -f2)-enterprise" -o bin/alfannan-enterprise .
	@echo "  [✓] Enterprise binary: bin/alfannan-enterprise"

enterprise-run:
	@echo "  [*] Starting enterprise console..."
	./bin/alfannan-enterprise --console

enterprise-dashboard:
	@echo "  [*] Starting enterprise dashboard..."
	./bin/alfannan-enterprise --enterprise --web

enterprise-migrate:
	@echo "  [*] Running database migrations..."
	./bin/alfannan-enterprise --migrate-db

enterprise-all: enterprise-build enterprise-run

# ─── Framework / Plugin Targets ───────────────────────────────
plugin-build:
	@echo "  [*] Building plugin SDK..."
	cd framework && go build ./...
	@echo "  [✓] Plugin SDK ready"

plugin-list:
	@echo "  [*] Available plugins in plugins/:"
	@ls -la plugins/ 2>/dev/null || echo "  (no plugins installed)"

# ─── Advanced Targets ─────────────────────────────────────────
proto-gen:
	@echo "  [*] Generating gRPC protobuf code..."
	@command -v protoc >/dev/null 2>&1 && protoc --go_out=. --go-grpc_out=. proto/*.proto || echo "  [!] protoc not installed"
	@echo "  [✓] Proto generated"

terraform-init:
	@echo "  [*] Initializing Terraform provider..."
	cd deploy/terraform && terraform init 2>/dev/null || echo "  [!] terraform not installed"

docs-serve:
	@echo "  [*] Starting documentation server..."
	@command -v godoc >/dev/null 2>&1 && godoc -http=:6060 || echo "  [!] godoc not installed, try: go install golang.org/x/tools/cmd/godoc@latest"

# ─── CI/CD Targets ────────────────────────────────────────────
ci-lint:
	@echo "  [*] Running CI lint..."
	golangci-lint run ./... --timeout 5m 2>/dev/null || go vet ./...

ci-test:
	@echo "  [*] Running CI tests..."
	go test ./... -v -count=1 -timeout 120s -coverprofile=coverage.out
	go tool cover -func=coverage.out | tail -5

ci-build:
	@echo "  [*] Running CI build..."
	CGO_ENABLED=1 go build -ldflags="-s -w" -o /dev/null .

# ─── Production Targets ──────────────────────────────────────
ssl-setup:
	@echo "  [*] Setting up SSL with Let's Encrypt..."
	@sudo bash deploy/ssl-setup.sh

systemd-install:
	@echo "  [*] Installing systemd service..."
	@sudo cp deploy/alfannan.service /etc/systemd/system/
	@sudo systemctl daemon-reload
	@echo "  [✓] Service installed. Run: sudo systemctl enable --now alfannan"

health-check:
	@echo "  [*] Checking health..."
	@curl -s http://localhost:8080/api/v1/health | python3 -m json.tool 2>/dev/null || curl -s http://localhost:8080/api/v1/health

live-check:
	@echo "  [*] Checking liveness..."
	@curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/livez

ready-check:
	@echo "  [*] Checking readiness..."
	@curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/readyz

metrics-check:
	@echo "  [*] Fetching Prometheus metrics..."
	@curl -s http://localhost:8080/metrics | head -20

e2e-test:
	@echo "  [*] Running E2E tests..."
	go test -run 'TestE2E_|TestHealthEndpoint|TestPanicRecovery' -v -count=1 -timeout 120s ./core/

# ─── Welcome ──────────────────────────────────────────────────
welcome:
	@echo ""
	@echo "  ╔══════════════════════════════════════════════════════════╗"
	@echo "  ║         WELCOME TO ALFANNAN v$(shell grep 'Version =' core/config.go | cut -d'"' -f2) ENTERPRISE  ║"
	@echo "  ║     Advanced Red Team & Enterprise Security Platform    ║"
	@echo "  ║     Ahmed Ayman Fikry | +20 10 36795229                ║"
	@echo "  ║     Al-Wahsh-Lab | Palestine                           ║"
	@echo "  ╚══════════════════════════════════════════════════════════╝"
	@echo ""
	@echo "  Enterprise Stack:"
	@echo "    make deploy-up              Start full stack (Docker Compose)"
	@echo "    make enterprise-dashboard    Launch dashboard on :8080"
	@echo "    make enterprise-console      Interactive enterprise console"
	@echo "    make ci-test                 Run all tests with coverage"
	@echo ""
	@echo "  Banking Modules:"
	@echo "    SWIFT CSP · ISO 8583/20022 · ATM Security · HSM Assessment"
	@echo "    PCI PIN · PSD2 · Basel III · Fraud ML · SAP · Oracle"
	@echo ""
	@echo "  Enterprise Features:"
	@echo "    RBAC/Multi-Tenant · HA Cluster · Distributed Scanning"
	@echo "    SIEM (6 providers) · CI/CD · Container Security · Mobile"
	@echo "    Compliance (7 frameworks) · Audit Trail · ML Fraud Detection"
	@echo ""
	@echo "  Quick Start:"
	@echo "    make setup                Install everything and build"
	@echo "    make build                Build the binary"
	@echo "    make build-all            Build with C + Rust modules"
	@echo "    make run                  Build and run"
	@echo "    make test                 Run all tests"
	@echo ""
	@echo "  Modules:"

help:
	@echo "Alfannan v$(shell grep 'Version =' core/config.go | cut -d'"' -f2) - Enterprise Security Platform"
	@echo "Ahmed Ayman Fikry | +20 10 36795229 | Al-Wahsh-Lab"
	@echo ""
	@echo "Targets:"
	@echo "  all                  Build C modules + Go binary (default)"
	@echo "  build                Build C modules + Go binary"
	@echo "  build-all            Build C + Rust + Go (full stack)"
	@echo "  build-c              Build C modules only"
	@echo "  build-go             Build Go binary only"
	@echo "  build-rust           Build Rust evasion module"
	@echo "  run                  Build and run"
	@echo "  test                 Run all tests"
	@echo "  test-short           Run short tests"
	@echo "  lint                 Run linters (golangci-lint, go vet)"
	@echo "  static               Build fully static binary"
	@echo "  docker               Build Docker image"
	@echo "  docker-run           Run Docker container"
	@echo "  clean                Remove build artifacts"
	@echo "  tidy                 Tidy Go modules"
	@echo "  setup                Run auto-installer"
	@echo "  welcome              Show welcome message"
	@echo ""
	@echo "C2 Agent:"
	@echo "  agent-build           Build agent for current platform"
	@echo "  agent-build-linux     Build agent for Linux amd64"
	@echo "  agent-build-macos     Build agent for macOS amd64"
	@echo "  agent-build-all       Build agents for Linux + macOS"
	@echo ""
	@echo "Enterprise:"
	@echo "  enterprise-build     Build enterprise binary"
	@echo "  enterprise-run       Run enterprise console"
	@echo "  enterprise-dashboard Start enterprise dashboard"
	@echo "  enterprise-migrate   Run DB migrations"
	@echo "  docker-enterprise    Build enterprise Docker image"
	@echo "  deploy-up            Start full stack (docker compose)"
	@echo "  deploy-down          Stop the stack"
	@echo "  deploy-logs          Follow logs"
	@echo "  deploy-rebuild       Rebuild and restart"
	@echo ""
	@echo "Framework:"
	@echo "  plugin-build         Build plugin SDK"
	@echo "  plugin-list          List installed plugins"
	@echo "  proto-gen            Generate gRPC code"
	@echo ""
	@echo "CI/CD:"
	@echo "  ci-lint              CI lint check"
	@echo "  ci-test              CI test with coverage"
	@echo "  ci-build             CI build verification"
	@echo ""
	@echo "Other:"
	@echo "  docs-serve           Start godoc server"
	@echo "  terraform-init       Init Terraform provider"
