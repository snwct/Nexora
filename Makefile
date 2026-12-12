VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo v1.0.0-dev)
COMMIT  ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
OUT_DIR ?= ../tmp/build/Nexora

GOCACHE    ?= $(abspath ../tmp/cache/Nexora/gobuild)

LDFLAGS := -s -w \
	-X github.com/nexora-net/nexora/internal/version.Version=$(VERSION) \
	-X github.com/nexora-net/nexora/internal/version.Commit=$(COMMIT) \
	-X github.com/nexora-net/nexora/internal/version.BuildDate=$(DATE)

.PHONY: build edge gateway ctl test test-race vet netlab clean

build: edge gateway ctl

edge:
	@mkdir -p "$(OUT_DIR)"
	GOCACHE="$(GOCACHE)" CGO_ENABLED=0 \
		go build -trimpath -ldflags "$(LDFLAGS)" -o "$(OUT_DIR)/nexora-edge" ./cmd/nexora-edge

gateway:
	@mkdir -p "$(OUT_DIR)"
	GOCACHE="$(GOCACHE)" CGO_ENABLED=0 \
		go build -trimpath -ldflags "$(LDFLAGS)" -o "$(OUT_DIR)/nexora-gateway" ./cmd/nexora-gateway

ctl:
	@mkdir -p "$(OUT_DIR)"
	GOCACHE="$(GOCACHE)" CGO_ENABLED=0 \
		go build -trimpath -ldflags "$(LDFLAGS)" -o "$(OUT_DIR)/nexoractl" ./cmd/nexoractl

vet:
	GOCACHE="$(GOCACHE)" go vet ./...

test:
	GOCACHE="$(GOCACHE)" go test -count=1 ./...

test-race:
	GOCACHE="$(GOCACHE)" go test -race -count=1 ./...

netlab:
	GOCACHE="$(GOCACHE)" go test -v -race -count=1 ./tests/netlab/...

clean:
	rm -rf "$(OUT_DIR)"
