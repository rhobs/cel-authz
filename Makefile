GO ?= go

.PHONY: tools fmt lint build test test-race test-integration bench update-golden

tools:
	$(GO) tool golangci-lint version

fmt: tools
	$(GO) tool golangci-lint fmt

lint: tools
	$(GO) tool golangci-lint fmt --diff
	$(GO) tool golangci-lint run ./...

build:
	mkdir -p bin
	$(GO) build -o bin/rhobs-ext-authz ./cmd/rhobs-ext-authz

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

test-integration:
	$(GO) test -tags=integration -count=1 ./...

bench:
	$(GO) test -run='^$$' -bench=BenchmarkCheck -benchmem -benchtime=100ms ./internal/pkg/authz

update-golden:
	$(GO) test -count=1 ./internal/pkg/casbin -args -update
