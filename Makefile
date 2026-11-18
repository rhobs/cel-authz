GO ?= go

.PHONY: tools fmt lint build test test-integration update-golden

tools:
	$(GO) tool golangci-lint version

fmt: tools
	$(GO) tool golangci-lint fmt

lint: tools
	$(GO) tool golangci-lint fmt --diff
	$(GO) tool golangci-lint run ./...

build:
	mkdir -p bin
	$(GO) build -o bin/rhobs-authz ./cmd/rhobs-authz

test:
	$(GO) test ./...

test-integration:
	$(GO) test -tags=integration -count=1 ./...

update-golden:
	$(GO) test -count=1 ./internal/pkg/casbin -args -update
