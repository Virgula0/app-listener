.PHONY: build build-host build-image build-linux install-linter install-deps generate generate-monitor generate-guard generate-networkmonitor run run-guard run-networkmonitor lint vuln test test-e2e test-integration check-compatibility deploy deploy-down tidy clean pprof

BINARY_NAME = app-listener
OUTPUT_DIR  = build/linux
GEN_DIR     = build/generated
BUILD_IMAGE = app-listener-builder:local
# Host dirs 'make build' keeps Go's module and build caches in across runs. Go keys the build cache on
# content, so changed sources always recompile; only downloads and unchanged packages are reused.
BUILD_CACHE ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/app-listener-build

# ARCH is the Go architecture to build (amd64 | arm64), the host's by default. The eBPF is not
# portable across it: vmlinux.h is dumped from this host's BTF and the PT_REGS_* kprobe macros pick
# the register layout from __TARGET_ARCH_*, so `generate` refuses an ARCH other than the host's.
HOST_ARCH := $(shell uname -m | sed -e 's/^x86_64$$/amd64/' -e 's/^aarch64$$/arm64/')
ARCH      ?= $(HOST_ARCH)
ifeq ($(ARCH),amd64)
BPF_TARGET_ARCH = x86
LIBC_TRIPLET    = x86_64-linux-gnu
else ifeq ($(ARCH),arm64)
BPF_TARGET_ARCH = arm64
LIBC_TRIPLET    = aarch64-linux-gnu
endif
BPF_CFLAGS = -O2 -g -Wall -Wno-visibility -Wno-attributes -D__TARGET_ARCH_$(BPF_TARGET_ARCH) -I internal/bpf -I/usr/include/$(LIBC_TRIPLET)

# VERSION is injected into the binary by the release workflow
# (pre-<date>-<sha>); when empty the embedded constants.Version default
# (dev marker) is kept.
VERSION ?=

.PHONY: require-kernel51
require-kernel51:
	@kernel_ver=$$(uname -r | cut -d. -f1); \
	if [ -z "$$kernel_ver" ] || [ "$$kernel_ver" -lt 5 ] 2>/dev/null; then \
		echo "ERROR: kernel $$(uname -r) is too old: kernel 5.x or newer is required (build host detected $${kernel_ver}.x)"; \
		exit 1; \
	fi

# Isolated build: runs the whole pipeline (vmlinux.h dump + BPF bindings +
# Go build) inside a Docker container. The host's BTF vmlinux is mounted
# read-only (the CO-RE programs must target the host kernel) and the repo —
# including the output directory — is mounted read-write. Every artifact
# (binary, embeds, vmlinux.h) ends up owned by the invoking host user.
#
# Works with both rootful and rootless Docker: under rootful the container is
# pinned to the caller's uid:gid (--user); under rootless that flag maps to an
# unwritable subordinate uid, so it is dropped and the container's namespaced
# root — which already maps back to the host user — writes the artifacts.
# The Go caches are bind-mounted from $(BUILD_CACHE), created here by the host
# user, so they are writable under both for the same reason (a named volume
# would be created root-owned and refuse the rootful --user). -modcacherw keeps
# the module cache deletable with a plain rm (make clean-build-cache).
build:
	@if ! command -v docker >/dev/null 2>&1; then \
		echo "ERROR: docker not found — 'make build' needs Docker (rootful or rootless)"; \
		echo "       (or install clang/LLVM, bpftool, Go and GCC and run 'make build-host')"; \
		exit 1; \
	fi
	@docker info >/dev/null 2>&1 || { \
		echo "ERROR: docker daemon not reachable — is it running?"; \
		exit 1; \
	}
	@if [ ! -r /sys/kernel/btf/vmlinux ]; then \
		echo "ERROR: /sys/kernel/btf/vmlinux not readable — run 'make check-compatibility' (kernel needs CONFIG_DEBUG_INFO_BTF)"; \
		exit 1; \
	fi
	@if [ -e $(OUTPUT_DIR) ] && [ ! -w $(OUTPUT_DIR) ]; then \
		echo "ERROR: $(OUTPUT_DIR) is not writable by user $$(id -u) — fix ownership with:"; \
		echo "       sudo chown -R $$(id -u):$$(id -g) $(OUTPUT_DIR)"; \
		exit 1; \
	fi
	@mkdir -p $(OUTPUT_DIR) "$(BUILD_CACHE)/gomod" "$(BUILD_CACHE)/gocache"
	@if [ ! -w "$(BUILD_CACHE)/gomod" ] || [ ! -w "$(BUILD_CACHE)/gocache" ]; then \
		echo "ERROR: $(BUILD_CACHE) is not writable by user $$(id -u) — fix ownership with:"; \
		echo "       sudo chown -R $$(id -u):$$(id -g) $(BUILD_CACHE)"; \
		exit 1; \
	fi
	$(MAKE) build-image
	@if docker info -f '{{println .SecurityOptions}}' 2>/dev/null | grep -q rootless; then \
		user_arg=""; \
		echo "make build: rootless Docker detected — running the builder as its namespaced root"; \
		echo "            (artifacts are still written as $$(id -un):$$(id -gn))"; \
	else \
		user_arg="--user $$(id -u):$$(id -g)"; \
	fi; \
	set -x; \
	docker run --rm \
		-v /sys/kernel/btf/vmlinux:/sys/kernel/btf/vmlinux:ro \
		-v "$$PWD:/app/app-listener:rw" \
		-v "$(BUILD_CACHE)/gomod:/cache/gomod:rw" \
		-v "$(BUILD_CACHE)/gocache:/cache/gocache:rw" \
		$$user_arg \
		-e HOME=/tmp \
		-e GOCACHE=/cache/gocache \
		-e GOPATH=/tmp/gopath \
		-e GOMODCACHE=/cache/gomod \
		-e GOFLAGS=-modcacherw \
		-e VERSION="$(VERSION)" \
		-e GUI="$(GUI)" \
		-w /app/app-listener \
		$(BUILD_IMAGE) \
		make bpftool-headers generate build-linux
.PHONY: build

# On-host build: requires clang/LLVM, bpftool, Go and GCC installed locally.
build-host: require-kernel51 bpftool-headers generate build-linux

build-image:
	docker build -t $(BUILD_IMAGE) -f docker/builder.Dockerfile .
.PHONY: build-image

# GUI=1 builds the fyne desktop window instead (app-listener-gui; ~20 MiB larger
# binary, X11/OpenGL deps). Off by default: the daemon and the other
# subcommands share this binary and must not carry a GUI toolkit.
GUI ?=
build-linux:
	CGO_ENABLED=1 GOOS=linux GOARCH=$(ARCH) go build $(if $(GUI),-tags gui,) $(if $(VERSION),-ldflags "-X github.com/Virgula0/app-listener/internal/constants.Version=$(VERSION)",) -o $(OUTPUT_DIR)/$(BINARY_NAME) .
.PHONY: build-linux

# Ensure the shared vmlinux.h is dumped before any BPF module is compiled
generate: bpftool-headers generate-monitor generate-guard generate-networkmonitor generate-networkguard

generate-monitor: bpftool-headers
	@mkdir -p $(GEN_DIR) internal/monitor/embeds
	GOPACKAGE=monitor go run github.com/cilium/ebpf/cmd/bpf2go \
		-cc clang \
		-cflags "$(BPF_CFLAGS)" \
		-target bpf \
		-output-dir $(GEN_DIR) \
		Monitor ./internal/monitor/bpf/monitor.bpf.c
	@mv $(GEN_DIR)/monitor_bpf.go internal/monitor/monitor_bpf.go
	@mv $(GEN_DIR)/monitor_bpf.o internal/monitor/embeds/monitor_bpf.o
	@sed -i 's|monitor_bpf\.o|embeds/monitor_bpf.o|' internal/monitor/monitor_bpf.go
	@rm -rf $(GEN_DIR)
	@echo "Monitor BPF generation complete"
.PHONY: generate-monitor

generate-guard: bpftool-headers
	@mkdir -p $(GEN_DIR) internal/guard/embeds
	GOPACKAGE=guard go run github.com/cilium/ebpf/cmd/bpf2go \
		-cc clang \
		-cflags "$(BPF_CFLAGS)" \
		-target bpf \
		-output-dir $(GEN_DIR) \
		Guard ./internal/guard/bpf/guard.bpf.c
	@mv $(GEN_DIR)/guard_bpf.go internal/guard/guard_bpf.go
	@mv $(GEN_DIR)/guard_bpf.o internal/guard/embeds/guard_bpf.o
	@sed -i 's|guard_bpf\.o|embeds/guard_bpf.o|' internal/guard/guard_bpf.go
	GOPACKAGE=guard go run github.com/cilium/ebpf/cmd/bpf2go \
		-cc clang \
		-cflags "$(BPF_CFLAGS)" \
		-target bpf \
		-output-dir $(GEN_DIR) \
		GuardTrust ./internal/guard/bpf/guard_trust.bpf.c
	@mv $(GEN_DIR)/guardtrust_bpf.go internal/guard/guardtrust_bpf.go
	@mv $(GEN_DIR)/guardtrust_bpf.o internal/guard/embeds/guardtrust_bpf.o
	@sed -i 's|guardtrust_bpf\.o|embeds/guardtrust_bpf.o|' internal/guard/guardtrust_bpf.go
	@rm -rf $(GEN_DIR)
	@echo "Guard BPF generation complete"
.PHONY: generate-guard

generate-networkmonitor: bpftool-headers
	@mkdir -p $(GEN_DIR) internal/networkmonitor/embeds
	GOPACKAGE=networkmonitor go run github.com/cilium/ebpf/cmd/bpf2go \
		-cc clang \
		-cflags "$(BPF_CFLAGS)" \
		-target bpf \
		-output-dir $(GEN_DIR) \
		NetMon ./internal/networkmonitor/bpf/networkmonitor.bpf.c
	@mv $(GEN_DIR)/netmon_bpf.go internal/networkmonitor/networkmonitor_bpf.go
	@mv $(GEN_DIR)/netmon_bpf.o internal/networkmonitor/embeds/networkmonitor_bpf.o
	@sed -i 's|netmon_bpf\.o|embeds/networkmonitor_bpf.o|' internal/networkmonitor/networkmonitor_bpf.go
	@rm -rf $(GEN_DIR)
	@echo "Network monitor BPF generation complete"
.PHONY: generate-networkmonitor

generate-networkguard: bpftool-headers
	@mkdir -p $(GEN_DIR) internal/networkguard/embeds
	GOPACKAGE=networkguard go run github.com/cilium/ebpf/cmd/bpf2go \
		-cc clang \
		-cflags "$(BPF_CFLAGS)" \
		-target bpf \
		-output-dir $(GEN_DIR) \
		GuardNet ./internal/networkguard/bpf/networkguard.bpf.c
	@mv $(GEN_DIR)/guardnet_bpf.go internal/networkguard/guardnet_bpf.go
	@mv $(GEN_DIR)/guardnet_bpf.o internal/networkguard/embeds/guardnet_bpf.o
	@sed -i 's|guardnet_bpf\.o|embeds/guardnet_bpf.o|' internal/networkguard/guardnet_bpf.go
	@rm -rf $(GEN_DIR)
	@echo "Network guard BPF generation complete"
.PHONY: generate-networkguard

bpftool-headers:
	@if [ -z "$(BPF_TARGET_ARCH)" ]; then \
		echo "ERROR: unsupported ARCH '$(ARCH)': the eBPF builds for amd64 and arm64 only"; \
		exit 1; \
	fi
	@if [ "$(ARCH)" != "$(HOST_ARCH)" ]; then \
		echo "ERROR: ARCH=$(ARCH) but this host is $(HOST_ARCH): the eBPF is compiled against this host's BTF and register layout — build on a $(ARCH) host"; \
		exit 1; \
	fi
	@if ! command -v bpftool >/dev/null 2>&1; then \
		echo "ERROR: bpftool not found — install it (Ubuntu: apt install linux-tools-generic; Arch: pacman -S bpftool)"; \
		exit 1; \
	fi
	@if [ ! -r /sys/kernel/btf/vmlinux ]; then \
		echo "ERROR: /sys/kernel/btf/vmlinux not readable — run 'make check-compatibility' (kernel needs CONFIG_DEBUG_INFO_BTF)"; \
		exit 1; \
	fi
	@mkdir -p internal/bpf
	bpftool btf dump file /sys/kernel/btf/vmlinux format c \
		> internal/bpf/vmlinux.h
.PHONY: bpftool-headers

install-linter:
	@GOPATH=$$(go env GOPATH); \
	curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/HEAD/install.sh | sh -s -- -b $$GOPATH/bin v2.15.0
.PHONY: install-linter

install-deps:
	go mod download
	go mod verify
.PHONY: install-deps

run:
	CGO_ENABLED=1 go run ./... monitor $(ARGS)
.PHONY: run

run-guard:
	CGO_ENABLED=1 go run ./... guard $(ARGS)
.PHONY: run-guard

run-networkmonitor:
	CGO_ENABLED=1 go run ./... network monitor $(ARGS)
.PHONY: run-networkmonitor

run-networkguard:
	CGO_ENABLED=1 go run ./... network guard $(ARGS)
.PHONY: run-networkguard

# golangci-lint for the default and the gui build, then tools/codecheck: dead code under every tag
# set (x/tools deadcode, pinned) plus unused/duplicate/wrapper checks; accepted hits live in its
# allow.txt. Typechecks everything, so run `make generate` first.
DEADCODE_VERSION ?= v0.52.0
lint:
	@golangci-lint run
	@golangci-lint run --build-tags gui
	@CGO_ENABLED=1 go run -C tools/codecheck . -root ../.. -deadcode $(DEADCODE_VERSION)
.PHONY: lint

# govulncheck, pinned; `go run` fetches it into the module cache, nothing is installed. It
# typechecks every package, so run `make generate` first. GUI=1 scans the `-tags gui` build.
GOVULNCHECK_VERSION ?= v1.8.0
vuln:
	CGO_ENABLED=1 go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) $(if $(GUI),-tags gui,) ./...
.PHONY: vuln

# Packages tested at once; each links and runs its own test binary, so more costs memory.
TEST_PARALLEL ?= 4
test:
	CGO_ENABLED=1 go test $$(go list ./... | grep -v /integrationtests) --count=1 -p $(TEST_PARALLEL)
.PHONY: test

# GUI end to end (-tags gui,e2e): renders every page and the README walkthrough off-screen, no root
# or display. SNAPSHOTS=<dir> / DEMO=<dir> keep the PNGs / the walkthrough's frames.
test-e2e:
	APPLISTENER_GUI_SNAPSHOTS=$(SNAPSHOTS) APPLISTENER_GUI_DEMO=$(DEMO) CGO_ENABLED=1 \
		go test -tags gui,e2e ./internal/gui/ -run 'Snapshots|TestIconGallery|TestDemoReel' -v --count=1
.PHONY: test-e2e

# APPLISTENER_BROWSER_TESTS=1 runs TestDaemon_RealBrowserProfiles: it downloads Firefox and Chrome
# (~300 MB). Pass APPLISTENER_BROWSER_TESTS= to skip it.
APPLISTENER_BROWSER_TESTS ?= 1
test-integration:
	$(MAKE) -C integrationtests/exploits
	APPLISTENER_BROWSER_TESTS=$(APPLISTENER_BROWSER_TESTS) go test ./integrationtests/ -v --count=1 -timeout 240m
.PHONY: test-integration

check-compatibility:
	@bash scripts/check-compatibility.sh
.PHONY: check-compatibility

# Collect a full profiling snapshot from a running daemon started with
#   app-listener daemon ... --pprof $(PPROF_ADDR)
# Saves raw *.pb.gz profiles (open later with: go tool pprof -http=: <file>)
# plus ready-to-read -top text reports and the runtime MemStats dump.
#   make pprof                       # 30s CPU sample, default 127.0.0.1:6060
#   make pprof PPROF_SECONDS=60
#   make pprof PPROF_ADDR=127.0.0.1:7070
PPROF_ADDR    ?= 127.0.0.1:6060
PPROF_SECONDS ?= 30
PPROF_URL     := http://$(PPROF_ADDR)/debug/pprof
PPROF_OUT     ?= build/pprof/$(shell date +%Y%m%d-%H%M%S)
pprof:
	@command -v go >/dev/null || { echo "ERROR: go not found"; exit 1; }
	@curl -sf -o /dev/null "$(PPROF_URL)/" 2>/dev/null || { \
		echo "ERROR: no pprof endpoint at $(PPROF_URL)"; \
		echo "  start the daemon with --pprof $(PPROF_ADDR), e.g. via a systemd drop-in:"; \
		echo "    sudo systemctl edit app-listener-daemon"; \
		echo "      [Service]"; \
		echo "      ExecStart="; \
		echo "      ExecStart=/usr/local/sbin/app-listener daemon --headless --blocked-only --no-log-metadata-blocks --pprof $(PPROF_ADDR)"; \
		echo "      Environment=GODEBUG=gctrace=1"; \
		echo "    sudo systemctl restart app-listener-daemon"; \
		exit 1; \
	}
	@mkdir -p "$(PPROF_OUT)"
	@echo ">> profiling $(PPROF_ADDR) -> $(PPROF_OUT)"
	@echo ">> raw profiles (heap, allocs, goroutine, threadcreate)"
	@curl -sf "$(PPROF_URL)/heap"         -o "$(PPROF_OUT)/heap.pb.gz"
	@curl -sf "$(PPROF_URL)/allocs"       -o "$(PPROF_OUT)/allocs.pb.gz"
	@curl -sf "$(PPROF_URL)/goroutine"    -o "$(PPROF_OUT)/goroutine.pb.gz"
	@curl -sf "$(PPROF_URL)/threadcreate" -o "$(PPROF_OUT)/threadcreate.pb.gz" || true
	@echo ">> CPU profile ($(PPROF_SECONDS)s — hold on)"
	@curl -sf "$(PPROF_URL)/profile?seconds=$(PPROF_SECONDS)" -o "$(PPROF_OUT)/cpu.pb.gz"
	@echo ">> text reports"
	@go tool pprof -top -nodecount=40 -inuse_space "$(PPROF_OUT)/heap.pb.gz"   > "$(PPROF_OUT)/heap.inuse_space.txt"   2>/dev/null || true
	@go tool pprof -top -nodecount=40 -inuse_objects "$(PPROF_OUT)/heap.pb.gz" > "$(PPROF_OUT)/heap.inuse_objects.txt" 2>/dev/null || true
	@go tool pprof -top -nodecount=40 -alloc_space "$(PPROF_OUT)/allocs.pb.gz" > "$(PPROF_OUT)/allocs.alloc_space.txt" 2>/dev/null || true
	@go tool pprof -top -nodecount=40 "$(PPROF_OUT)/cpu.pb.gz"                  > "$(PPROF_OUT)/cpu.top.txt"            2>/dev/null || true
	@go tool pprof -tree -nodecount=30 "$(PPROF_OUT)/cpu.pb.gz"                 > "$(PPROF_OUT)/cpu.tree.txt"           2>/dev/null || true
	@echo ">> goroutine summary + runtime MemStats"
	@curl -sf "$(PPROF_URL)/goroutine?debug=1" -o "$(PPROF_OUT)/goroutine.summary.txt" || true
	@curl -sf "$(PPROF_URL)/goroutine?debug=2" -o "$(PPROF_OUT)/goroutine.stacks.txt"  || true
	@curl -sf "$(PPROF_URL)/heap?debug=1"      -o "$(PPROF_OUT)/heap.debug.txt"         || true
	@echo
	@echo "=== CPU top ==="        ; head -25 "$(PPROF_OUT)/cpu.top.txt"          2>/dev/null || true
	@echo "=== heap inuse_space ===" ; head -25 "$(PPROF_OUT)/heap.inuse_space.txt" 2>/dev/null || true
	@echo "=== alloc_space (churn) ===" ; head -25 "$(PPROF_OUT)/allocs.alloc_space.txt" 2>/dev/null || true
	@echo "=== goroutines by count ===" ; grep -E '^goroutine profile|^[0-9]+ @' "$(PPROF_OUT)/goroutine.summary.txt" 2>/dev/null | head -25 || true
	@echo "=== MemStats ===" ; sed -n '/^# runtime.MemStats/,/^# NumGC/p' "$(PPROF_OUT)/heap.debug.txt" 2>/dev/null | head -40 || true
	@echo
	@echo ">> saved to $(PPROF_OUT)/  (interactive: go tool pprof -http=: $(PPROF_OUT)/heap.pb.gz)"

# The Dockerfile builds on the toolchain image, so it must exist first. Rootless Docker can build
# but never load eBPF (capabilities don't cross the user namespace), so the instance would be inert.
deploy: deploy-preflight build-image
	docker compose up --build -d

deploy-preflight:
	@if docker info -f '{{println .SecurityOptions}}' 2>/dev/null | grep -q rootless; then \
		echo "ERROR: 'make deploy' needs rootful Docker: a rootless container can't load eBPF"; \
		echo "       run: sudo make deploy   (sudo drops DOCKER_HOST, so it talks to /var/run/docker.sock)"; \
		exit 1; \
	fi
.PHONY: deploy-preflight
.PHONY: deploy

deploy-down:
	docker compose down
.PHONY: deploy-down

tidy:
	go mod tidy
.PHONY: tidy

CATALOG_DIR = internal/install/embeds
CATALOG_JSON = $(CATALOG_DIR)/catalog.json
CATALOG_URL = https://github.com/Virgula0/app-listener-catalog/releases/latest/download
CATALOG_RELEASE = build/catalog-release

# Compiles the catalog/ submodule's YAML into the embedded catalog. The tests load it, so they refuse
# one the binary would refuse at start.
catalog-dev:
	@test -f catalog/catalog.yaml || { echo "ERROR: catalog/ is empty: run 'git submodule update --init catalog'"; exit 1; }
	cd catalog/tools/compile && go run . -o "$(CURDIR)/$(CATALOG_JSON)" ../..
	CGO_ENABLED=1 go test ./internal/install -count=1
.PHONY: catalog-dev

# Replaces the embedded catalog with the last signed release, once its signature is checked.
catalog-sync:
	mkdir -p $(CATALOG_RELEASE)
	cd $(CATALOG_RELEASE) && curl -fsSL --fail-early --proto '=https' --max-time 60 --remote-name-all \
		$(CATALOG_URL)/catalog.json $(CATALOG_URL)/index.json $(CATALOG_URL)/index.json.sig
	go run ./tools/catalogverify $(CATALOG_RELEASE)
	cp $(CATALOG_RELEASE)/catalog.json $(CATALOG_RELEASE)/index.json $(CATALOG_RELEASE)/index.json.sig $(CATALOG_DIR)/
	CGO_ENABLED=1 go test ./internal/install -count=1
.PHONY: catalog-sync

# CI and the release build: what ships is a signed catalog, not `make catalog-dev` output.
catalog-verify:
	go run ./tools/catalogverify $(CATALOG_DIR)
.PHONY: catalog-verify

# Drops make build's Go module and build caches (the next build re-downloads).
clean-build-cache:
	rm -rf "$(BUILD_CACHE)"
.PHONY: clean-build-cache

# Empties build/ whole, test caches and scratch files included; only the tracked .gitkeep stays.
clean:
	@mkdir -p build
	find build -mindepth 1 -maxdepth 1 ! -name .gitkeep -exec rm -rf {} +
	rm -rf internal/bpf/vmlinux.h \
		internal/monitor/monitor_bpf.go internal/monitor/embeds/ \
		internal/guard/guard_bpf.go internal/guard/embeds/ \
		internal/networkmonitor/networkmonitor_bpf.go internal/networkmonitor/embeds/ \
		internal/networkguard/guardnet_bpf.go internal/networkguard/embeds/ \
		internal/monitor/bpf/vmlinux.h internal/guard/bpf/vmlinux.h \
		internal/networkmonitor/bpf/vmlinux.h internal/networkguard/bpf/vmlinux.h
.PHONY: clean
