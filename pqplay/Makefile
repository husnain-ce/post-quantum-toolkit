# SPDX-License-Identifier: Apache-2.0 OR MIT

GO ?= go

.PHONY: all build check verify
all: build

build:
	$(GO) build -trimpath -buildvcs=false -o pqplay ./cmd/pqplay

check:
	$(GO) build ./...
	$(GO) vet ./...
	@files="$$(gofmt -l .)" && { test -z "$$files" || { printf '%s\n' "$$files"; exit 1; }; }
	$(GO) test -race -count=1 $(if $(VERBOSE),-v) ./...

verify: build
	./pqplay verify
