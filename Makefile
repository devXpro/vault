.PHONY: test integration lint vendor check pagetest

# Unit tests: no Docker, no network.
test:
	go test -race ./...

# The Mongo store suite in a throwaway mongo:8.0 container (Docker).
integration:
	go test -race -tags integration ./...

lint:
	golangci-lint run --build-tags integration ./...

# vaultd's Paseo page functions against local fake sites in a headless Chromium (Node and Playwright's
# chromium-headless-shell; see internal/vaultd/backend/paseo/pagetest/page.test.mjs).
pagetest:
	npm --prefix internal/vaultd/backend/paseo/pagetest ci --ignore-scripts
	npm --prefix internal/vaultd/backend/paseo/pagetest test

# Refresh vendor/ after a dependency change.
vendor:
	go mod tidy
	go mod vendor

# The hub's full module check: static rules, docker build, a sandboxed run and the conformance suite.
# FAMILY_HUB is a family-hub checkout at the pinned commit.
check:
	go -C $(FAMILY_HUB) run ./cmd/hubctl module check $(CURDIR)
