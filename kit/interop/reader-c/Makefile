# SPDX-License-Identifier: Apache-2.0 OR MIT
PYTHON ?= python3
VECTORS ?= ../../vectors/vectors.json
SEED ?= 16
# Keep required options when the caller supplies CFLAGS=-m64 or LDFLAGS.
WARNINGS ?= -Wall -Wextra -Werror
POSIX = 200809L
FLAGS = $(CPPFLAGS) -D_POSIX_C_SOURCE=$(POSIX) -D_FILE_OFFSET_BITS=64 \
	-I"$(OPENSSL)/include" -DVECTOR_SCRIPT='"$(CURDIR)/vectors.py"' \
	-std=c11 $(WARNINGS) $(CFLAGS)
LIBS = $(LDFLAGS) -L"$(OPENSSL_LIBDIR)" -lcrypto $(LDLIBS)
SAN ?= -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all $(WRAP)
# Unsigned wrap is legal C. Where supported, also catch a subtraction
# performed before its length check.
WRAP = $(shell $(CC) -x c -fsyntax-only -fsanitize=unsigned-integer-overflow /dev/null \
                 2>/dev/null && echo -fsanitize=unsigned-integer-overflow)
LIB = envelope.c policy.c keys.c suites.c hpke.c signature.c
SRC = main.c cases.c $(LIB)

reader: $(SRC) reader.h Makefile openssl.mk | require-openssl
	$(CC) $(FLAGS) -O2 $(SRC) $(LIBS) -o $@

include openssl.mk

reader-test: $(SRC) reader.h Makefile openssl.mk | require-openssl
	$(CC) $(FLAGS) $(SAN) $(SRC) $(LIBS) -o $@

bounds-test: test_bounds.c $(LIB) reader.h Makefile openssl.mk | require-openssl
	$(CC) $(FLAGS) $(SAN) test_bounds.c $(LIB) $(LIBS) -o $@

checks-test: test_checks.c $(SRC) reader.h Makefile openssl.mk | require-openssl
	$(CC) $(FLAGS) $(SAN) test_checks.c $(LIBS) -o $@

allocations-test: test_allocations.c cases.c $(LIB) reader.h Makefile openssl.mk | require-openssl
	$(CC) $(FLAGS) $(SAN) test_allocations.c cases.c $(LIB) $(LIBS) -o $@

.PHONY: check check-posix check-width properties allocations
# The older namespace still declares snprintf, but hides BSD helpers.
check-posix: POSIX = 200112L
check-posix: | require-openssl
	$(CC) $(FLAGS) -pedantic-errors -fsyntax-only $(SRC) test_bounds.c test_checks.c test_allocations.c

check-width: | require-openssl
	@printf '%s\n' '#include <stdint.h>' '#undef SIZE_MAX' '#define SIZE_MAX UINT32_MAX' '#include "reader.h"' | \
	    $(CC) $(FLAGS) -x c -fsyntax-only - 2>&1 | grep -q 'The reader needs 64-bit'
	@echo "Simulated 32-bit SIZE_MAX refused"
	@printf '%s\n' '#include <sys/types.h>' '#include <sys/stat.h>' '#include <unistd.h>' \
	    '#include <stdint.h>' '#define off_t int32_t' '#include "main.c"' | \
	    $(CC) $(FLAGS) -x c -fsyntax-only - 2>&1 | grep -q 'The reader needs 64-bit file offsets'
	@echo "Simulated 32-bit off_t refused"

properties: reader-test
	"$(PYTHON)" -I -B test_properties.py ./reader-test "$(VECTORS)" "$(SEED)"

allocations: allocations-test
	"$(PYTHON)" -I -B vectors.py ./allocations-test "$(VECTORS)"

check: reader-test bounds-test checks-test check-posix check-width properties
	./bounds-test
	./checks-test
	PYTHON="$(PYTHON)" ./reader-test vectors "$(VECTORS)"
	PYTHON="$(PYTHON)" "$(PYTHON)" -I -B test_reader.py ./reader-test "$(VECTORS)"
