// SPDX-License-Identifier: Apache-2.0 OR MIT
// A later refusal can hide a missing check. Observe the first call that
// should be unreachable, or supply an error at a provider boundary.
// Each test uses fixed space and at most one pass over a small fixture.
#include "reader.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

static unsigned utf8_calls, decodes, multiplications, curve_checks, conversions;
static unsigned decapsulations, contexts, digests, decryptions;
static unsigned short_reads, allocations, opens, finalizations;
static bool reject_point, change_public, zero_exchange, reject_tag;

static ssize_t short_file(int fd, void *buf, size_t n)
{
    static unsigned calls;
    return calls++ ? 0 : read(fd, buf, n ? 1 : 0);
}

static Bytes counted_take(Bytes *cursor, size_t n)
{
    Bytes field = take(cursor, n);
    if (!field.p)
        short_reads++;
    return field;
}

static int export_public(EVP_PKEY *p, const char *name, byte *out, size_t cap, size_t *n)
{
    int ok = EVP_PKEY_get_octet_string_param(p, name, out, cap, n);
    if (change_public && ok && *n)
        out[0] ^= 1;
    return ok;
}

static int exchange(EVP_PKEY_CTX *ctx, byte *out, size_t *n)
{
    int ok = EVP_PKEY_derive(ctx, out, n);
    if (zero_exchange && ok == 1)
        memset(out, 0, *n);
    return ok;
}

// Keep the substitutions and access to private functions in this translation unit.
#define utf8_length(b) (utf8_calls++, utf8_length(b))
#define EVP_DecodeBlock(...) (decodes++, EVP_DecodeBlock(__VA_ARGS__))
#define EC_POINT_mul(...) (multiplications++, EC_POINT_mul(__VA_ARGS__))
#define EC_POINT_is_on_curve(...) \
    (curve_checks++, reject_point ? -1 : EC_POINT_is_on_curve(__VA_ARGS__))
#define EVP_PKEY_get_octet_string_param export_public
#define EVP_PKEY_derive exchange
#define EVP_PKEY_decapsulate_init(...) (decapsulations++, EVP_PKEY_decapsulate_init(__VA_ARGS__))
#define EVP_DecryptInit_ex(...) (decryptions++, EVP_DecryptInit_ex(__VA_ARGS__))
#define EVP_CIPHER_CTX_ctrl(...) (reject_tag ? -1 : EVP_CIPHER_CTX_ctrl(__VA_ARGS__))
#define EVP_DecryptFinal_ex(...) (finalizations++, EVP_DecryptFinal_ex(__VA_ARGS__))
#define ECDSA_SIG_set0(...) (conversions++, ECDSA_SIG_set0(__VA_ARGS__))
#define EVP_PKEY_Q_keygen(...) (contexts++, (EVP_PKEY *)NULL)
#define EVP_Digest(...) (digests++, EVP_Digest(__VA_ARGS__))
#define main cli_main
#define read short_file
#include "main.c"
#undef read
#undef main
#include "policy.c"
#define take counted_take
#include "keys.c"
#include "envelope.c"
#undef take
#define calloc(...) (allocations++, calloc(__VA_ARGS__))
#define open_file(...) (opens++, open_file(__VA_ARGS__))
#define puts(s) assert(!strcmp(s, "bad-argument"))
#include "cases.c"
#undef puts
#undef open_file
#undef calloc
#include "suites.c"
#include "hpke.c"
#include "signature.c"

// Every scalar value has one spelling. Finding exactly that many valid
// spellings leaves no room for a long form, a surrogate or a larger number.
static void characters(void)
{
    size_t found[5] = {0};
    for (unsigned first = 0; first < 256; first++)
        for (unsigned second = 0; second < 256; second++) {
            byte b[4] = {(byte)first, (byte)second, 0x80, 0xbf};
            size_t n = (utf8_length)(VIEW(b, 4));
            // The last bytes are independent of the first two.
            found[n] += n < 3 ? 1 : n == 3 ? 64 : 64 * 64;
            for (size_t cut = 0; cut < n; cut++)
                assert(!(utf8_length)(VIEW(b, cut)));
            for (size_t i = 2; i < n; i++)
                for (unsigned bad = 0; bad < 256; bad++) {
                    byte copy[4] = {b[0], b[1], b[2], b[3]};
                    copy[i] = (byte)bad;
                    assert((utf8_length)(VIEW(copy, 4)) == (bad >= 0x80 && bad < 0xc0 ? n : 0));
                }
        }
    assert(found[1] == 128 * 256);
    assert(found[2] == 0x800 - 0x80);
    assert(found[3] == 0x10000 - 0x800 - 0x800);
    assert(found[4] == 0x100000);
}

static void text_checks(void)
{
    uint64_t value;
    unsigned mask;
    assert(!decimal(TEXT(""), 1, &value));
    assert(!read_list(TEXT(""), &mask));
    Policy p;
    Bytes zero = TEXT("hfc0 policy\nid 00112233445566778899aabbccddeeff"
                      "00112233445566778899aabbccddeeff\nversion 0\n# ignored");
    assert(!parse_policy(zero, TEXT("a"), &p) && !utf8_calls);
    Key k;
    assert(!parse_key(TEXT("# comment\n"), &k) && !short_reads);
    release_key(&k);
    byte out[3];
    assert(!decode(TEXT("AA+/"), out, 3) && !decodes);
}

static void early_stops(void)
{
    // A second missing field would mean we tried to parse a suffix
    // after the reader already knew a required ID was incomplete.
    byte file[88] = {'H', 'F', 'C', 0, 0, 1};
    Envelope e = {0};
    file[13] = file[21] = 1;
    file[22] = 63;
    short_reads = 0;
    assert(!structure(VIEW(file, 37), &e) && short_reads == 1);
    file[45] = file[53] = file[54] = file[56] = file[58] = 1;
    file[55] = 'a';
    short_reads = 0;
    assert(!structure(VIEW(file, sizeof file), &e) && short_reads == 1);

    assert(!frame(VIEW(file + 6, 4)) && !allocations);
    Bytes fields[] = {TEXT("open"), {0}, {0}, {0}, {0}, TEXT("1x"), TEXT("1")};
    assert(evaluate(fields, 7) && !opens);
}

static void import_checks(void)
{
    byte raw[MAX_PUBLIC] = {0};
    Key key = {.kind = VERIFY, .suite = &suites[0]};
    assert(import_key(&key, raw));
    release_key(&key);
    change_public = true;
    key = (Key){.kind = VERIFY, .suite = &suites[0]};
    assert(!import_key(&key, raw));
    release_key(&key);
    change_public = false;

    byte scalar[48] = {0}, point[98] = {0};
    assert(!p384(scalar, point) && !multiplications);
    point[0] = 4;
    assert(!p384(NULL, point) && !curve_checks);
    scalar[47] = 1;
    EVP_PKEY *p = p384(scalar, point);
    assert(p && !peer_key(&suites[1], VIEW(point, sizeof point)));
    reject_point = true;
    assert(!p384(NULL, point));
    reject_point = false;
    EVP_PKEY_free(p);
}

static void signature_checks(void)
{
    byte point[97], scalar[48] = {0}, raw[97] = {0};
    scalar[47] = 1;
    EVP_PKEY *p = p384(scalar, point);
    assert(p);
    raw[47] = raw[95] = 1;
    assert(!ecdsa(p, TEXT(""), VIEW(raw, 97)));
    raw[47] = 0;
    assert(!ecdsa(p, TEXT(""), VIEW(raw, 96)));
    raw[47] = 1;
    raw[95] = 0;
    assert(!ecdsa(p, TEXT(""), VIEW(raw, 96)));
    raw[95] = 1;
    memset(raw, 0xff, 48);
    assert(!ecdsa(p, TEXT(""), VIEW(raw, 96)));
    assert(!conversions);
    EVP_PKEY_free(p);

    // A failed context self-test must stop this call and stay failed.
    byte signature[4627] = {0};
    Key key = {.suite = &suites[2], .kind = VERIFY};
    assert(!verify(&key, TEXT("a"), VIEW(signature, sizeof signature - 1)));
    assert(!contexts);
    for (int i = 0; i < 2; i++)
        assert(!verify(&key, TEXT("a"), VIEW(signature, sizeof signature)));
    assert(contexts == 1 && !digests);
}

static void entry_checks(void)
{
    byte seed[32], point[33] = {9}, secret[32] = {0};
    assert(!peer_key(&suites[0], VIEW(point, sizeof point)));
    Key key = {.suite = &suites[0], .kind = DECRYPT};
    assert(RAND_bytes(seed, sizeof seed) == 1 && import_key(&key, seed));
    OPENSSL_cleanse(seed, sizeof seed);
    assert(combine(&key, VIEW(point, 32), secret));
    zero_exchange = true;
    assert(!combine(&key, VIEW(point, 32), secret));
    zero_exchange = false;

    byte enc[1121] = {0}, wrapped[49] = {0};
    assert(!unwrap(&key, VIEW(enc, 1121), VIEW(wrapped, 48), secret));
    assert(!unwrap(&key, VIEW(enc, 1120), VIEW(wrapped, 49), secret));
    key.kind = ENCRYPT;
    assert(!unwrap(&key, VIEW(enc, 1120), VIEW(wrapped, 48), secret));
    assert(!decapsulations);
    release_key(&key);
    OPENSSL_cleanse(secret, sizeof secret);

    byte data[CHUNK + 17] = {0}, out[CHUNK + 1];
    assert(!decrypt(data, data, TEXT(""), VIEW(data, 15), out));
    assert(!decrypt(data, data, TEXT(""), VIEW(data, sizeof data), out));
    assert(!decryptions);
    reject_tag = true;
    assert(!decrypt(data, data, TEXT(""), VIEW(data, 16), out) && !finalizations);
    reject_tag = false;
    assert(!hash_records(data, TEXT(""), out));
    OPENSSL_cleanse(out, sizeof out);
}

static void request_checks(void)
{
    Bytes file = {0};
    const char *error = load("reader.h", 1, "too-large", &file);
    assert(error && !strcmp(error, "too-large") && !file.p);
    error = load("reader.h", 65536, "too-large", &file);
    assert(error && !strcmp(error, "bad-argument") && file.n == 1);
    discard(file);
    char result[96];
    Request req = {.now = 1, .limit = MAX_PLAIN + 1};
    assert(!strcmp(open_file(&req, result), "bad-argument"));
    req.limit = 0;
    req.now = 0;
    assert(!strcmp(open_file(&req, result), "bad-argument"));
    req.now = MAX_NOW + 1;
    assert(!strcmp(open_file(&req, result), "bad-argument"));
    req.now = MAX_NOW;
    assert(strcmp(open_file(&req, result), "bad-argument"));
}

int main(void)
{
    characters();
    text_checks();
    early_stops();
    import_checks();
    signature_checks();
    entry_checks();
    request_checks();
    puts("Reader and provider boundary checks passed");
    return 0;
}
