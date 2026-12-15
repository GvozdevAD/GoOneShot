BINARY := oneshot
PKG := ./cmd/oneshot
GOFLAGS := -trimpath -ldflags "-s -w"

.PHONY: all build run test vet fmt tidy clean linux linux-arm

all: build

build:
	go build $(GOFLAGS) -o $(BINARY) $(PKG)

run: build
	sudo ./$(BINARY) $(ARGS)

test:
	go test ./...

vet:
	go vet ./...

fmt:
	go fmt ./...

tidy:
	go mod tidy

# Статические бинарники под Linux
linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -o $(BINARY)-linux-amd64 $(PKG)

linux-arm:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -o $(BINARY)-linux-arm64 $(PKG)

clean:
	rm -f $(BINARY) $(BINARY)-linux-amd64 $(BINARY)-linux-arm64
	rm -rf reports/
