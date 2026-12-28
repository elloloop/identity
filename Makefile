# Local mirror of .github/workflows/ci.yml.
#
# `make ci` runs the jobs that need no external service: lint, tidy, vuln,
# build, unit tests, fuzz smoke.
#
# `make ci-full` adds the tests that need a database, against the local
# docker-compose stack (postgres). `make ci-docker` covers the container
# build smoke.
#
# Tool versions are pinned to match CI; see GOLANGCI_LINT_VERSION /
# GOVULNCHECK_VERSION below. Bump them in lockstep with the workflow.
SHELL := /bin/bash

GOLANGCI_LINT_VERSION ?= v2.15.0
GOVULNCHECK_VERSION   ?= v1.9.0

GO              ?= go
GOLANGCI_LINT   ?= golangci-lint
GOVULNCHECK     ?= govulncheck

# CI uses --new-from-rev against the merge base; locally we diff against
# origin/main so contributors only see issues their branch introduced.
LINT_BASE_REV   ?= origin/main

.DEFAULT_GOAL := help

# ---------------------------------------------------------------------------
# Aggregate targets
# ---------------------------------------------------------------------------

.PHONY: ci
ci: lint tidy-check vuln build test fuzz ## Run all CI gates that don't need external services
	@echo "==> make ci: all gates passed"

.PHONY: ci-full
ci-full: ci ci-real-services ## ci + the tests that need a database
	@echo "==> make ci-full: passed (incl. real services)"

.PHONY: ci-real-services
ci-real-services: services-up realpostgres smoke journeys services-down ## Run the tests that need a database against compose
	@echo "==> real-services tests passed"

.PHONY: ci-docker
ci-docker: ## Container build smoke (mirrors the docker CI job)
	docker build --target server -t identity:ci .
	docker build --target gate -t identity-gate:ci .
	@echo "==> docker build smoke passed"

# ---------------------------------------------------------------------------
# Individual gates — each maps to one job in .github/workflows/ci.yml
# ---------------------------------------------------------------------------

.PHONY: lint
lint: ## golangci-lint, only new issues vs $(LINT_BASE_REV)
	@command -v $(GOLANGCI_LINT) >/dev/null 2>&1 || { \
		echo "golangci-lint not installed. Run 'make install-tools' or:"; \
		echo "  brew install golangci-lint   # or"; \
		echo "  go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)"; \
		exit 1; \
	}
	$(GOLANGCI_LINT) run --config=.golangci.yml --new-from-rev=$(LINT_BASE_REV) ./...

.PHONY: lint-all
lint-all: ## golangci-lint over the entire tree (no new-from-rev gating)
	$(GOLANGCI_LINT) run --config=.golangci.yml ./...

.PHONY: tidy
tidy: ## Run go mod tidy in place
	$(GO) mod tidy

.PHONY: tidy-check
tidy-check: ## Verify go.mod / go.sum are already tidy
	$(GO) mod tidy
	@if ! git diff --exit-code -- go.mod go.sum; then \
		echo "go.mod / go.sum out of sync — run 'make tidy' and commit the result." >&2; \
		exit 1; \
	fi

.PHONY: vuln
vuln: ## govulncheck against the configured CVE database
	@command -v $(GOVULNCHECK) >/dev/null 2>&1 || { \
		echo "govulncheck not installed. Run 'make install-tools' or:"; \
		echo "  go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)"; \
		exit 1; \
	}
	$(GOVULNCHECK) ./...

.PHONY: generate
generate: ## Regenerate Go code + OpenAPI spec from proto (buf.gen.yaml)
	buf generate

# What cmd/docsgen writes: the docs site's reference data, and the same
# settings as Go for the server to describe itself with.
DOCS_GEN_OUTPUTS := docs-site/src/data/generated internal/config/server_settings_gen.go

.PHONY: docs-gen
docs-gen: ## Regenerate the reference data (config + audit events) from Go source
	$(GO) run ./cmd/docsgen

.PHONY: docs-gen-check
docs-gen-check: docs-gen ## Verify the generated reference data is up to date
	@if ! git diff --exit-code -- $(DOCS_GEN_OUTPUTS); then \
		echo "generated reference data is stale — run 'make docs-gen' and commit the result." >&2; \
		exit 1; \
	fi

.PHONY: build
build: ## go build ./...
	$(GO) build ./...

.PHONY: test
test: ## Unit tests with race detector
	$(GO) test -count=1 -race -timeout=1200s ./...

.PHONY: test-cover
test-cover: ## Unit tests + coverage profile + per-package gates (matches CI)
	bash scripts/run-coverage.sh
	bash scripts/coverage-gate.sh cover.out 84 internal/
	bash scripts/coverage-gate.sh cover.out 88 pkg/
	bash scripts/coverage-gate.sh cover.out --config .coverage-gates.yml

# These need a Postgres in GATEWAY_TEST_POSTGRES_DSN, with a role that may make
# databases: each test has one of its own, and the one the variable names is
# left as it is. `make services-up` starts one, at
# postgres://identity:identity@localhost:5432/identity?sslmode=disable
.PHONY: need-postgres
need-postgres:
	@if [ -z "$$GATEWAY_TEST_POSTGRES_DSN" ]; then \
		echo "GATEWAY_TEST_POSTGRES_DSN is unset — start a Postgres with 'make services-up' and name it there"; \
		exit 1; \
	fi

.PHONY: smoke
smoke: need-postgres ## Boot smoke tests: the programs of this repository, started (tests/smoke)
	$(GO) test -tags=smoke -count=1 -timeout=300s ./tests/smoke/...

.PHONY: realpostgres
realpostgres: need-postgres ## The packages with a test that needs a database
	source scripts/shard-names.sh; \
		$(GO) test -race -count=1 -timeout=1800s $$(list_database_packages) ./internal/repo/postgres/...

.PHONY: journeys
journeys: need-postgres ## The journeys: a running server, used as its callers use it (tests/ways)
	$(GO) test -tags=e2e -count=1 -timeout=60m ./tests/ways/
.PHONY: fuzz
fuzz: ## Fuzz smoke — runs each fuzz target with seed corpus + 15s fuzzing
	@set -euo pipefail; \
	targets=$$( \
		grep -rEn --include='*_test.go' '^func (Fuzz[A-Za-z0-9_]+)\(' . \
			| sed -E 's|^(.*)/[^/]+:[0-9]+:func (Fuzz[A-Za-z0-9_]+).*$$|\1 \2|' \
			| sort -u \
	); \
	if [ -z "$$targets" ]; then \
		echo "no fuzz targets — skipping"; \
		exit 0; \
	fi; \
	echo "$$targets" | while read -r dir name; do \
		echo "==> fuzz $$name in $$dir"; \
		$(GO) test -run="^$${name}$$" -timeout=120s "./$$dir"; \
		$(GO) test -run='^$$' -fuzz="^$${name}$$" -fuzztime=15s -parallel=4 -timeout=120s "./$$dir"; \
	done

# ---------------------------------------------------------------------------
# Local services (docker-compose) for the real-backend tests
# ---------------------------------------------------------------------------

.PHONY: services-up
services-up: ## Start the local docker-compose stack (postgres) and wait for ready
	docker compose up -d postgres
	@echo "waiting for postgres:5432..."
	@for i in $$(seq 1 30); do (echo > /dev/tcp/localhost/5432) >/dev/null 2>&1 && break || sleep 1; done

.PHONY: services-down
services-down: ## Stop the local docker-compose stack
	docker compose down

# ---------------------------------------------------------------------------
# Tooling install
# ---------------------------------------------------------------------------

.PHONY: install-tools
install-tools: ## Install pinned versions of lint + vuln tooling
	$(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	$(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

# ---------------------------------------------------------------------------
# Help
# ---------------------------------------------------------------------------

.PHONY: help
help: ## Show this help
	@awk 'BEGIN {FS = ":.*?## "}; /^[a-zA-Z_-]+:.*?## / {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)
