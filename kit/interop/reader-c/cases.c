// SPDX-License-Identifier: Apache-2.0 OR MIT
// One bounded frame per case. Compare secret intermediates here so that
// only a field name can reach stdout. Space and time are linear per frame.
#include "reader.h"
#include <stdio.h>
#include <stdlib.h>
#include <openssl/err.h>

static bool public_matches(const Key *secret, Bytes expected)
{
    Key pub;
    Kind kind = secret->kind == SIGN ? VERIFY : ENCRYPT;
    bool ok = parse_key(expected, &pub) && pub.kind == kind && pub.suite == secret->suite &&
              !memcmp(pub.public_key, secret->public_key, pub.suite->lengths[kind]);
    release_key(&pub);
    return ok;
}

static void key_case(Bytes text, Bytes expected_public)
{
    Key key;
    if (!parse_key(text, &key))
        puts("invalid");
    else if ((key.kind == SIGN || key.kind == DECRYPT) && !public_matches(&key, expected_public))
        puts("valid with different public key");
    else {
        char id[65];
        hex32(key.id, id);
        printf("valid %s %s %s\n", kinds[key.kind], key.suite->name, id);
    }
    release_key(&key);
}

static const char *file_keys(const Suite *s, Bytes *a)
{
    FileKeys keys;
    const char *result = "ok";
    if (a[0].n != 32 || !derive(s, a[0].p, a[1], &keys))
        result = "derivation failed";
    else if (!same(VIEW(keys.header, 32), a[2]))
        result = "header_key differs";
    else if (!same(VIEW(keys.tag, s->tag), a[3]))
        result = "tag differs";
    else if (!same(VIEW(keys.payload, 32), a[4]))
        result = "payload_key differs";
    OPENSSL_cleanse(&keys, sizeof keys);
    return result;
}

static const char *unwrap_case(const Suite *s, Bytes *a)
{
    Key key;
    byte f[32];
    bool ok = parse_key(a[0], &key) && key.suite == s && unwrap(&key, a[1], a[2], f);
    const char *result = !ok ? "unwrap failed" :
                         same(VIEW(f, 32), a[3]) ? "ok" : "file_key differs";
    OPENSSL_cleanse(f, sizeof f);
    release_key(&key);
    return result;
}

static bool evaluate(Bytes *a, size_t n)
{
    if (n < 2)
        return false;
    const Suite *s = suite_named(a[1]);
    if (same(a[0], TEXT("key")) && n == 3)
        key_case(a[1], a[2]);
    else if (same(a[0], TEXT("policy")) && n == 2) {
        puts(select_policy(a[1], TEXT("")).version ? "valid" : "invalid");
    } else if (same(a[0], TEXT("open")) && n >= 7) {
        Request req = {.file = a[1], .purpose = a[3], .key = a[4], .trust = a + 7, .count = n - 7};
        char result[96];
        if (!decimal(a[5], MAX_NUMBER, &req.now) || !decimal(a[6], MAX_PLAIN, &req.limit))
            puts("bad-argument");
        else {
            req.policy = select_policy(a[2], req.purpose);
            puts(open_file(&req, result));
        }
    } else if (s && same(a[0], TEXT("file-keys")) && n == 7)
        puts(file_keys(s, a + 2));
    else if (s && same(a[0], TEXT("unwrap")) && n == 6)
        puts(unwrap_case(s, a + 2));
    else if (s && same(a[0], TEXT("signed-message")) && n == 4 && a[2].n == 64) {
        byte msg[MAX_MESSAGE];
        size_t len = signed_message(s, a[2].p, msg);
        puts(same(VIEW(msg, len), a[3]) ? "ok" : "message differs");
    } else
        return false;
    return true;
}

static bool frame(Bytes input)
{
    size_t n = big_endian(take(&input, 4));
    if (!n || n > input.n / 4)
        return false;
    Bytes *fields = calloc(n, sizeof *fields);
    if (!fields)
        return false;
    bool ok = true;
    for (size_t i = 0; i < n; i++) {
        Bytes size = take(&input, 4);
        if (!size.p || !(fields[i] = take(&input, big_endian(size))).p) {
            ok = false;
            break;
        }
    }
    ok = ok && !input.n && evaluate(fields, n);
    free(fields);
    return ok;
}

int run_cases(void)
{
    byte size[4];
    if (setvbuf(stdin, NULL, _IONBF, 0) != 0)
        return 2;
    for (;;) {
        size_t got = fread(size, 1, 4, stdin);
        if (!got && feof(stdin) && !ferror(stdin))
            return 0;
        if (got != 4)
            return 2;
        size_t n = big_endian(VIEW(size, 4));
        byte *buf = malloc(n);
        if (!buf)
            return 2;
        got = fread(buf, 1, n, stdin);
        bool ok = got == n && frame(VIEW(buf, n));
        OPENSSL_cleanse(buf, got);
        free(buf);
        ERR_clear_error();
        if (!ok)
            return 2;
    }
}
