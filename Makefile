BINARY := oneshot
PKG := ./cmd/oneshot
DIST := dist
GOFLAGS := -trimpath -ldflags "-s -w"

.PHONY: all build run test vet fmt tidy clean linux linux-arm openwrt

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

clean:
	rm -rf $(DIST) reports/
