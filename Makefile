BINARY := oneshot
PKG := ./cmd/oneshot
DIST := dist
# Prefer VERSION file; override with `make VERSION=0.1.1` or CI tag.
VERSION ?= $(shell tr -d ' \n' < VERSION 2>/dev/null || echo dev)
LDFLAGS_VERSION := GoOneShot/internal/version.Version=$(VERSION)
GOFLAGS := -trimpath -ldflags "-s -w -X $(LDFLAGS_VERSION)"

.PHONY: all build run test vet fmt tidy clean linux linux-arm openwrt release

all: build

$(DIST):
	mkdir -p $(DIST)

build: $(DIST)
	go build $(GOFLAGS) -o $(DIST)/$(BINARY) $(PKG)

run: build
	sudo ./$(DIST)/$(BINARY) $(ARGS)

test:
	go test ./...

vet:
	go vet ./...

fmt:
	go fmt ./...

tidy:
	go mod tidy

# Static Linux binaries
linux: $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -o $(DIST)/$(BINARY)-linux-amd64 $(PKG)

linux-arm: $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -o $(DIST)/$(BINARY)-linux-arm64 $(PKG)

# OpenWrt build (arm64 static, e.g. Raspberry Pi running OpenWrt).
# Run the binary with --openwrt for the minimal wpa_supplicant config.
openwrt: $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -o $(DIST)/$(BINARY)-openwrt-arm64 $(PKG)

release: linux linux-arm
	(cd $(DIST) && sha256sum $(BINARY)-linux-amd64 $(BINARY)-linux-arm64 > checksums.txt)
	@ls -la $(DIST)

clean:
	rm -rf $(DIST) reports/
