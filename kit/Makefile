# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# NODE must be 24.8 or later. PYTHON needs the package `cryptography`.
GO ?= go
NODE ?= node
PYTHON ?= python3

# A caller's directory search path can redirect a recipe into another tree.
unexport CDPATH

.PHONY: check go portable runtimes python-runtime node-runtime python typescript exchange film-check examples reader agree model

check: runtimes go python typescript exchange film-check examples

go:
	$(MAKE) -C go check

# The helper programs have their own modules. Discard their binaries so
# a cross build cannot replace a program on the host.
portable:
	$(MAKE) -C go portable
	@set -e; for target in linux/amd64 linux/arm64 windows/amd64 solaris/amd64 illumos/amd64; do \
		export GOOS=$${target%/*} GOARCH=$${target#*/} CGO_ENABLED=0; \
		for module in interop/agree/go interop/model/go measure examples; do \
			echo "$$target $$module"; \
			"$(GO)" -C "$$module" build -o /dev/null ./...; \
			"$(GO)" -C "$$module" vet ./...; \
			"$(GO)" -C "$$module" test -c -o /dev/null ./...; \
		done; \
	done

runtimes: python-runtime node-runtime

python-runtime:
	@"$(PYTHON)" -B interop/exchange/check_python.py

node-runtime:
	@"$(NODE)" --disable-warning=ExperimentalWarning interop/exchange/check_node.mjs

python: python-runtime
	$(MAKE) -C python test PYTHON="$(PYTHON)"

typescript: node-runtime
	$(MAKE) -C typescript check NODE="$(NODE)"

# exchange.py splits HFC_TS as a shell command. Keep the script relative
# and pass the runtime as one word even when either path contains spaces.
exchange: runtimes
	$(MAKE) -C typescript build NODE="$(NODE)"
	HFC_TS="\"$(NODE)\" --disable-warning=ExperimentalWarning typescript/dist/cli.js" "$(PYTHON)" -B interop/exchange.py
	HFC_TS="\"$(NODE)\" --disable-warning=ExperimentalWarning typescript/dist/cli.js" "$(PYTHON)" -B interop/command_edges.py

# Do the films still show what the programs do?
film-check: runtimes
	"$(NODE)" --test docs/boards/simulation.test.mjs docs/video/film.test.mjs docs/inside/film.test.mjs
	$(MAKE) -C typescript build NODE="$(NODE)"
	HFC_TS="\"$(NODE)\" --disable-warning=ExperimentalWarning typescript/dist/cli.js" "$(PYTHON)" -B docs/film/capture.py --check
	HFC_TS="\"$(NODE)\" --disable-warning=ExperimentalWarning typescript/dist/cli.js" "$(PYTHON)" -B docs/video/capture.py --check

# The worked examples, and the program that measures.
examples:
	NODE="$(NODE)" "$(PYTHON)" -B examples/check.py
	cd measure && "$(PYTHON)" -B -m unittest && "$(GO)" test ./...

# Not part of check: the reader in C needs a compiler and OpenSSL. Its README
# says which.
include interop/reader-c/openssl.mk

reader: require-openssl
	$(MAKE) -C interop/reader-c check OPENSSL="$(OPENSSL)" OPENSSL_LIBDIR="$(OPENSSL_LIBDIR)" PYTHON="$(PYTHON)"

# Generated inputs through all four readers. Needs what the reader needs.
agree: require-openssl
	node=$$("$(NODE)" -p process.execPath) && cd interop/agree && \
		NODE="$$node" OPENSSL="$(OPENSSL)" OPENSSL_LIBDIR="$(OPENSSL_LIBDIR)" "$(PYTHON)" -B agree.py

# All the ways a read can go, through all four readers. Needs what the reader needs.
model: require-openssl
	node=$$("$(NODE)" -p process.execPath) && \
		$(MAKE) -C interop/model check NODE="$$node" OPENSSL="$(OPENSSL)" OPENSSL_LIBDIR="$(OPENSSL_LIBDIR)" PYTHON="$(PYTHON)"
