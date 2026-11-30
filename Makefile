.PHONY: build build-prod check-release-version cross ensure-schema generate lint fmt test notices clean
.DELETE_ON_ERROR:

BINARY := build/fencer
# The OpenAPI spec and the Go client generated from it are not committed. In the monorepo
# the spec is generated at the repo root from Django (vite-plugins/openapi-schema.mjs) and
# every target that compiles the module regenerates the client first. The public source
# mirror has no Django: it ships the generated files, injected at publish time, and never
# regenerates.
SCHEMA := schema.yaml
GENERATED := api/schema/generated.go internal/operations/schema_enums_gen.go
MONOREPO := $(wildcard ../vite-plugins/openapi-schema.mjs)
GENERATE := $(if $(MONOREPO),generate)
VERSION ?= 0.0.0
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PROD_BASE_URL := https://app.fencer.dev
OAPI_CODEGEN_VERSION := v2.8.2
GOBIN := $(shell go env GOPATH 2>/dev/null)/bin
export PATH := $(GOBIN):$(PATH)
export CGO_ENABLED := 0

LDFLAGS_BASE := -s -w -X fencer/cli/internal/version.Version=$(VERSION) -X fencer/cli/internal/version.Commit=$(COMMIT) -X fencer/cli/internal/version.Date=$(DATE)
LDFLAGS_PROD := $(LDFLAGS_BASE) -X fencer/cli/internal/config.DefaultBaseURL=$(PROD_BASE_URL)

PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

# Local build: defaults to the local dev domain (config.DefaultBaseURL's
# compiled-in default) until the first `fencer login`.
build: $(GENERATE)
	mkdir -p build
	go build -trimpath -ldflags="$(LDFLAGS_BASE)" -o $(BINARY) ./cmd/fencer/

# Prod build: bakes in the production base URL, for distributing to
# customers/CI where a local dev domain is never applicable.
build-prod: check-release-version $(GENERATE)
	mkdir -p build
	go build -trimpath -ldflags="$(LDFLAGS_PROD)" -o $(BINARY) ./cmd/fencer/

check-release-version:
	@if [ "$(VERSION)" = "0.0.0" ] || [ "$(VERSION)" = "v0.0.0" ] || [ -z "$(VERSION)" ]; then \
		echo "error: production/release builds require VERSION (got '$(VERSION)'). Example: make build-prod VERSION=1.2.3" >&2; \
		exit 1; \
	fi

cross: check-release-version $(GENERATE)
	@mkdir -p build
	@for platform in $(PLATFORMS); do \
		os=$${platform%/*}; \
		arch=$${platform#*/}; \
		ext=""; \
		if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		out="build/fencer-$$os-$$arch$$ext"; \
		echo "building $$out"; \
		GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags="$(LDFLAGS_PROD)" -o "$$out" ./cmd/fencer/; \
	done

generate: ensure-schema $(GENERATED)

# Jobs without Python (CI's Go jobs, image builds) set FENCER_OPENAPI_SCHEMA=provided and are
# usually handed the Go client along with the spec. There the generated files have no
# timestamp prerequisites, so only a missing one is generated: the job may have no Go
# toolchain, and the files it was given came from that same spec.
PROVIDED := $(filter provided,$(FENCER_OPENAPI_SCHEMA))
CLIENT_PREREQS := $(if $(PROVIDED),,$(SCHEMA) Makefile)
ENUMS_PREREQS := $(if $(PROVIDED),,api/schema/generated.go $(wildcard internal/operations/genenums/*.go))

# Digest-gated, so a no-op when the Django code behind the spec has not moved.
ensure-schema:
ifeq ($(FENCER_OPENAPI_SCHEMA),provided)
	@test -f ../schema.yaml || { echo "FENCER_OPENAPI_SCHEMA=provided but ../schema.yaml does not exist" >&2; exit 1; }
else
	@cd .. && bun vite-plugins/openapi-schema.mjs
endif

$(SCHEMA): ../schema.yaml
	cp ../schema.yaml $(SCHEMA)

api/schema/generated.go: $(CLIENT_PREREQS) | $(SCHEMA)
	@installed=$$(oapi-codegen -version 2>/dev/null | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1); \
	if [ "$$installed" != "$(OAPI_CODEGEN_VERSION)" ]; then \
		echo "Installing oapi-codegen $(OAPI_CODEGEN_VERSION) (found: $${installed:-none})"; \
		go install github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@$(OAPI_CODEGEN_VERSION); \
	fi
	mkdir -p api/schema
	oapi-codegen -generate types,client -package schema $(SCHEMA) > $@

internal/operations/schema_enums_gen.go: $(ENUMS_PREREQS) | api/schema/generated.go
	go run ./internal/operations/genenums -schema api/schema/generated.go -out $@

lint: $(GENERATE)
	@command -v golangci-lint >/dev/null 2>&1 || (echo "golangci-lint not found, run: brew install golangci-lint"; exit 1)
	golangci-lint run ./...

fmt:
	gofmt -w .

test: $(GENERATE)
	go test ./...

notices: $(GENERATE)
	uv run --upgrade-package licenseclassifier --exclude-newer-package licenseclassifier=false --script scripts/generate_notices.py THIRD_PARTY_NOTICES

clean:
	rm -rf build/ dist/
