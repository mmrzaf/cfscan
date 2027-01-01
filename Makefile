BINARY  := cfscan
PKG     := ./cmd/cfscan
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || cat VERSION 2>/dev/null || echo dev)
LDFLAGS := -s -w -X cfscan/internal/cli.version=$(VERSION)
BUILD   := CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)'

# Release targets: os/arch[/arm version]
PLATFORMS := linux/amd64 linux/arm64 linux/arm/7 linux/386 darwin/arm64 darwin/amd64 windows/amd64

.PHONY: all build install test test-short race cover vet fmt lint check release clean help

all: check build ## Format check, vet, test and build

build: ## Build bin/cfscan for this machine
	$(BUILD) -o bin/$(BINARY) $(PKG)

install: ## Install cfscan into $GOBIN (or $GOPATH/bin)
	CGO_ENABLED=0 go install -trimpath -ldflags '$(LDFLAGS)' $(PKG)

test: ## Run all tests
	go test ./...

test-short: ## Run tests, skipping the slow full-scan ones
	go test -short ./...

race: ## Run all tests with the race detector
	go test -race ./...

cover: ## Show test coverage per function
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -n 1

vet: ## Run go vet
	go vet ./...

fmt: ## Fail if any file is not gofmt-formatted
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "not formatted:"; echo "$$out"; exit 1; fi

lint: ## Run golangci-lint (if installed)
	golangci-lint run ./...

check: fmt vet test ## Everything CI would run

release: ## Cross-compile static binaries into dist/
	@rm -rf dist && mkdir -p dist
	@for p in $(PLATFORMS); do \
		os=$$(echo $$p | cut -d/ -f1); arch=$$(echo $$p | cut -d/ -f2); arm=$$(echo $$p | cut -d/ -f3); \
		name=$(BINARY)-$(VERSION)-$$os-$$arch$${arm:+v$$arm}; ext=""; [ $$os = windows ] && ext=.exe; \
		echo "  $$name$$ext"; \
		GOOS=$$os GOARCH=$$arch GOARM=$$arm $(BUILD) -o dist/$$name$$ext $(PKG) || exit 1; \
	done
	@cd dist && sha256sum * > SHA256SUMS

clean: ## Remove build output
	rm -rf bin dist coverage.out

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-11s %s\n", $$1, $$2}'
