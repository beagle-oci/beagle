BINARY  := beagle
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

REGISTRY  ?= localhost:5050
DEMO_REPO ?= demo/app
OLAREG   := github.com/olareg/olareg/cmd/olareg@v0.2.2
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.11.0

.PHONY: all build install run run-demo test test-race cover cover-html lint golangci vulncheck fmt tidy registry registry-noreferrers seed demo-gif clean

all: lint test build

build: ## Build bin/beagle
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/beagle

install: ## Install beagle into GOBIN
	go install -ldflags "$(LDFLAGS)" ./cmd/beagle

run: build ## Run beagle against $(REGISTRY)
	./bin/$(BINARY) $(REGISTRY)

run-demo: build ## Open $(DEMO_REPO) with the contexts written by `make seed` (try :ctx)
	./bin/$(BINARY) --config bin/demo-config.yaml --context demo $(DEMO_REPO)

test: ## Run unit tests
	go test ./...

test-race: ## Run unit tests with the race detector
	go test -race -count=1 ./...

cover: ## Run tests and print coverage per package (profile in coverage.out)
	sh hack/coverage.sh

cover-html: cover ## Open the coverage report in the browser
	go tool cover -html=coverage.out

lint: ## go vet + gofmt check
	go vet ./...
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:" && gofmt -l . && exit 1)

golangci: ## Run golangci-lint v2 with .golangci.yml (CI uses v2.16.0; must be built with Go >= 1.27)
	golangci-lint run

vulncheck: ## Report known vulnerabilities in the code beagle calls (needs network)
	go run $(GOVULNCHECK) ./...

fmt: ## Format all Go files
	gofmt -w .

tidy: ## Tidy go.mod / go.sum
	go mod tidy

registry: ## Start an in-memory OCI registry with the referrers API on :5050
	go run $(OLAREG) serve --addr 127.0.0.1 --port 5050 --store-type mem

registry-noreferrers: ## Start a registry without the referrers API on :5051 (tag fallback)
	go run $(OLAREG) serve --addr 127.0.0.1 --port 5051 --store-type mem --api-referrer=false --api-delete

seed: ## Push demo content (images, signatures, SBOMs, charts) to $(REGISTRY), write bin/demo-config.yaml
	go run ./hack/seed $(REGISTRY)

demo-gif: ## Record docs/demo.gif with vhs (own registry on :5055, see hack/demo-gif.sh)
	OLAREG=$(OLAREG) sh hack/demo-gif.sh

clean:
	rm -rf bin/ dist/ coverage.out
