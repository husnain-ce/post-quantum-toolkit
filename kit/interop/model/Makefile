# SPDX-License-Identifier: Apache-2.0 OR MIT
PYTHON ?= python3.12
GO ?= go
NODE ?= node
CARGO ?= cargo
OPENSSL ?= /opt/homebrew/opt/openssl@3
export PYTHONPATH := ../../python/src
export GOTOOLCHAIN := local
export GOPROXY := off
export GOSUMDB := off
export GO NODE CARGO CC OPENSSL

.PHONY: check static model
model:
	@$(PYTHON) -B prove.py

check:
	@$(PYTHON) -B -m unittest -q
	@$(PYTHON) -B bridge.py

static:
	ruff check --no-cache .
	ruff format --check --no-cache .
	"$(NODE)" ../../typescript/node_modules/typescript/bin/tsc -p tsconfig.json
	@$(PYTHON) -B -c 'from readers import static; static()'
