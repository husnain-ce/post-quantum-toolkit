// SPDX-License-Identifier: Apache-2.0 OR MIT
// Each key file yields one canonical line, even with comments around it.
// One pass over the text and fixed scratch space for the largest key.
#include "reader.h"
#include <stdio.h>
#include <openssl/evp.h>

const char *const kinds[] = {
    "public-encryption", "secret-decryption", "public-verification", "secret-signing"
};

static bool decode(Bytes data, byte *raw, size_t n)
{
    if (data.n != (n * 8 + 5) / 6)
        return false;
    // EVP_EncodeBlock writes a trailing NUL even for an exact triplet.
    byte padded[4 * ((MAX_PUBLIC + 4 + 2) / 3) + 1];
    size_t len = (data.n + 3) & ~(size_t)3;
    bool ok = false;
    for (size_t i = 0; i < data.n; i++) {
        byte c = data.p[i];
        if (c == '-')
            c = '+';
        else if (c == '_')
            c = '/';
        else if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
                 !(c >= '0' && c <= '9'))
            goto done;
        padded[i] = c;
    }
    memset(padded + data.n, '=', len - data.n);
    if (EVP_DecodeBlock(raw, padded, (int)len) != (int)(len / 4 * 3))
        goto done;
    // Re-encoding also checks the unused bits in the last character.
    if (EVP_EncodeBlock(padded, raw, (int)n) != (int)len)
        goto done;
    for (size_t i = 0; i < data.n; i++) {
        if (padded[i] == '+')
            padded[i] = '-';
        if (padded[i] == '/')
            padded[i] = '_';
    }
    ok = CRYPTO_memcmp(data.p, padded, data.n) == 0;
done:
    OPENSSL_cleanse(padded, sizeof padded);
    return ok;
}

static bool decode_key(Bytes line, Bytes prefix, Key *key)
{
    byte raw[MAX_PUBLIC + 4 + 2], check[32];
    size_t n = key->suite->lengths[key->kind];
    bool ok = decode(line, raw, n + 4) && sha256(prefix, VIEW(raw, n), check) &&
              CRYPTO_memcmp(raw + n, check, 4) == 0 && import_key(key, raw);
    OPENSSL_cleanse(check, sizeof check);
    OPENSSL_cleanse(raw, sizeof raw);
    return ok;
}

bool parse_as(Bytes text, Kind expected, Key *key)
{
    Bytes line, extra;
    *key = (Key){0};
    if (!next_line(&text, true, &line) || !line.n ||
        !next_line(&text, true, &extra) || extra.n)
        return false;
    for (Kind k = ENCRYPT; k < KINDS; k++) {
        if (expected != KINDS && k != expected)
            continue;
        for (size_t i = 0; i < 3; i++) {
            char prefix[64];
            int n = snprintf(prefix, sizeof prefix, "hfc0.%s.%s.", kinds[k], suites[i].name);
            Bytes data = line;
            if (n <= 0 || (size_t)n >= sizeof prefix ||
                !same(take(&data, (size_t)n), TEXT(prefix)))
                continue;
            key->kind = k;
            key->suite = &suites[i];
            return decode_key(data, TEXT(prefix), key);
        }
    }
    return false;
}

bool parse_key(Bytes text, Key *key)
{
    return parse_as(text, KINDS, key);
}
