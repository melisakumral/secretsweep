BINARY  := secretsweep
PKG     := ./cmd/secretsweep
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build test race lint fmt vet selfscan demo clean

all: fmt vet lint test selfscan build

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) $(PKG)

test:
	go test ./...

race:
	go test -race ./...

lint:
	golangci-lint run ./...

fmt:
	gofmt -l -w .

vet:
	go vet ./...

# The repository must pass its own scan (tests build fake credentials at run time).
selfscan:
	go run $(PKG) scan -exclude '*_test.go' .

demo: build
	./bin/$(BINARY) serve -demo -token demo

clean:
	rm -rf bin dist
