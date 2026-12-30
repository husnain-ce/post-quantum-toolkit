# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# make check runs everything that must pass before a release.
# NODE needs to be 24.8 or later. OLD_NODE, if set, is a Node that must be refused.

NODE ?= node
BUN ?= bun
OLD_NODE ?=
TSC = "$(NODE)" node_modules/typescript/bin/tsc

export OLD_NODE

.PHONY: check typecheck build test-node test-bun package clean

check: typecheck build test-node test-bun package

node_modules: package.json pnpm-lock.yaml
	pnpm install --prefer-offline --frozen-lockfile --ignore-scripts
	@touch node_modules

typecheck: node_modules
	$(TSC) -p tsconfig.json

build: node_modules
	rm -rf dist
	$(TSC) -p tsconfig.build.json

test-node: node_modules
	"$(NODE)" --disable-warning=ExperimentalWarning --test 'test/*.test.ts'

test-bun: node_modules
	"$(BUN)" test --timeout 120000

package: build
	"$(NODE)" scripts/check-package.ts $(PACKAGE_FLAGS) "$(BUN)"

clean:
	rm -rf dist node_modules
