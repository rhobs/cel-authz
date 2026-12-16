GO ?= go

.PHONY: tools fmt lint build test test-race test-integration test-fuzz bench

tools:
	$(GO) tool golangci-lint version

fmt: tools
	$(GO) tool golangci-lint fmt

lint: tools
	$(GO) tool golangci-lint fmt --diff
	$(GO) tool golangci-lint run ./...

build:
	mkdir -p bin
	$(GO) build -o bin/cel-authz ./cmd/cel-authz

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

test-integration:
	$(GO) test -tags=integration -count=1 ./...

bench:
	$(GO) test -run='^$$' -bench='Benchmark(Check|TenantDispatch)' -benchmem -benchtime=100ms ./internal/pkg/authz

test-fuzz:
	$(GO) test -run='^$$' -fuzz=FuzzResolveInputs -fuzztime=10s ./internal/pkg/authz
