# SPDX-License-Identifier: Apache-2.0 OR MIT

GO ?= go
VECTORS ?= ../vectors/vectors.json

.PHONY: check portable fuzz vectors

check:
	"$(GO)" build ./...
	"$(GO)" vet ./...
	@files="$$(gofmt -l .)" && { test -z "$$files" || { printf '%s\n' "$$files"; exit 1; }; }
	"$(GO)" test -race -count=1 $(if $(VERBOSE),-v) ./...

# Compile the tests too. A constant used only in a test can overflow int.
portable:
	@set -e; for target in linux/386 linux/arm windows/amd64 windows/arm64 \
		linux/amd64 linux/arm64 freebsd/amd64 freebsd/arm64 solaris/amd64 illumos/amd64; do \
		echo "$$target"; \
		export GOOS=$${target%/*} GOARCH=$${target#*/} CGO_ENABLED=0; \
		"$(GO)" build ./...; \
		"$(GO)" vet ./...; \
		"$(GO)" test -c -o /dev/null ./...; \
	done

# One minute for each parser.
fuzz:
	"$(GO)" test ./internal/format -run '^$$' -fuzz FuzzParse -fuzztime 60s
	"$(GO)" test ./internal/keys -run '^$$' -fuzz FuzzParse -fuzztime 60s
	"$(GO)" test ./internal/policy -run '^$$' -fuzz FuzzParse -fuzztime 60s

# Draws new keys, so all three libraries must run the new file afterwards.
vectors:
	"$(GO)" run ./internal/vectorgen -out "$(VECTORS)"
