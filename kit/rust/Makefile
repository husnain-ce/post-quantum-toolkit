# SPDX-License-Identifier: AGPL-3.0-only

CARGO ?= cargo
# The packages must be in cargo's cache. To fetch them once, run
# `cargo fetch --locked`.
OFFLINE ?= --offline

.PHONY: check

check:
	"$(CARGO)" fmt --check
	"$(CARGO)" clippy --locked $(OFFLINE) --all-targets -- -D warnings
	"$(CARGO)" test --locked $(OFFLINE) --quiet
	RUSTDOCFLAGS="-D warnings" "$(CARGO)" doc --locked $(OFFLINE) --no-deps
