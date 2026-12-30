# SPDX-License-Identifier: Apache-2.0 OR MIT

# Only C targets need pkg-config. Keep the headers and the library from
# the same installation, even if the 64-bit library lives in lib/amd64.
PKG_CONFIG ?= pkg-config
ifeq ($(origin OPENSSL),undefined)
crypto_dir = $(shell \
	if test -z "$$PKG_CONFIG_PATH" && test -n "$$HOMEBREW_PREFIX"; then \
		export PKG_CONFIG_PATH="$$HOMEBREW_PREFIX/opt/openssl@3/lib/pkgconfig"; \
	fi; \
	"$(PKG_CONFIG)" --atleast-version=3.5 libcrypto 2>/dev/null && \
	"$(PKG_CONFIG)" --variable=$(1) libcrypto)
OPENSSL = $(call crypto_dir,prefix)
OPENSSL_LIBDIR ?= $(call crypto_dir,libdir)
else
OPENSSL_LIBDIR ?= $(OPENSSL)/lib
endif

.PHONY: require-openssl
require-openssl:
ifeq ($(OS),Windows_NT)
	$(error The C reader requires a POSIX host.)
else
	@test -n "$(OPENSSL)" && test -n "$(OPENSSL_LIBDIR)" || \
		{ echo "Point pkg-config or OPENSSL at OpenSSL 3.5 or later." >&2; exit 1; }
endif
