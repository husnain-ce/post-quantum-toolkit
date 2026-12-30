# SPDX-License-Identifier: Apache-2.0 OR MIT
PYTHON ?= python3.12
MYPY ?= mypy
RUFF ?= ruff

export PYTHONDONTWRITEBYTECODE = 1

.PHONY: check lint types test package

check: lint types test package

lint:
	"$(RUFF)" check --no-cache src tests examples
	"$(RUFF)" format --no-cache --check src tests examples

types:
	"$(MYPY)" --cache-dir /dev/null --python-executable "$(PYTHON)" src

test:
	PYTHONPATH=src "$(PYTHON)" -W error -m unittest discover $(if $(VERBOSE),-v) -s . -t .

package:
	./check_package.sh "$(PYTHON)"
