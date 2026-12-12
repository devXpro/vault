.PHONY: test integration lint vendor check pagetest vaultd sign

# Unit tests: no Docker, no network.
test:
	go test -race ./...

# The Mongo store suite in a throwaway mongo:8.0 container (Docker).
integration:
	go test -race -tags integration ./...

lint:
	golangci-lint run --build-tags integration ./...

# vaultd's Paseo page functions against local fake sites in a headless Chromium (Node, Playwright's
# chromium-headless-shell and, for the back-forward cache, its chromium; see
# internal/vaultd/backend/paseo/pagetest/page.test.mjs).
pagetest:
	npm --prefix internal/vaultd/backend/paseo/pagetest ci --ignore-scripts
	npm --prefix internal/vaultd/backend/paseo/pagetest test

# vaultd for macOS, signed for the Keychain item's access list and with the hardened runtime (docs/VAULTD.md, "Build
# and sign"): no get-task-allow, no DYLD environment, so neither a debugger nor an injected library gets into the
# one program the item trusts. SIGN_IDENTITY is a Developer ID Application identity of the login keychain (its name
# or hash); codesign reads the Keychain, so the person who owns the identity runs this target. Keep VAULTD_IDENTIFIER
# and the team the same across releases: the item's access list names them, so a new release keeps its access.
VAULTD_BIN ?= bin/vaultd
VERSION ?= dev
SIGN_IDENTITY ?=
VAULTD_IDENTIFIER ?= vaultd

vaultd:
	CGO_ENABLED=1 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(VAULTD_BIN) ./cmd/vaultd

sign: vaultd
	@test -n "$(SIGN_IDENTITY)" || { echo 'sign: set SIGN_IDENTITY="Developer ID Application: ..."'; exit 2; }
	codesign --force --options runtime --timestamp --identifier $(VAULTD_IDENTIFIER) --sign "$(SIGN_IDENTITY)" $(VAULTD_BIN)
	codesign --verify --strict --verbose=2 $(VAULTD_BIN)
	codesign --display --verbose=2 $(VAULTD_BIN) 2>&1 | grep -E 'flags=.*runtime'
	@if codesign --display --entitlements - --xml $(VAULTD_BIN) 2>/dev/null | grep -qE 'get-task-allow|allow-dyld-environment-variables|disable-library-validation'; then \
		echo 'sign: the binary carries a debugging or library entitlement'; exit 1; fi

# Refresh vendor/ after a dependency change.
vendor:
	go mod tidy
	go mod vendor

# The hub's full module check: static rules, docker build, a sandboxed run and the conformance suite.
# FAMILY_HUB is a family-hub checkout at the pinned commit.
check:
	go -C $(FAMILY_HUB) run ./cmd/hubctl module check $(CURDIR)
