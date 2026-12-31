# SPDX-License-Identifier: Apache-2.0 OR MIT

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
