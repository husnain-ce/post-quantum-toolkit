// SPDX-License-Identifier: Apache-2.0 OR MIT
#ifndef HFC_READER_H
#define HFC_READER_H

#include <stdbool.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/types.h>

typedef unsigned char byte;
typedef struct { const byte *p; size_t n; } Bytes;
#define VIEW(p, n) ((Bytes){(const byte *)(p), (n)})
#define TEXT(s) VIEW(s, strlen(s))
#define V "hybrid-file-crypto/v0"
#define MAX_NUMBER UINT64_C(9007199254740991)
// The clock stops at the end of the year 9999. A file may hold a larger time.
#define MAX_NOW UINT64_C(253402300799)
#define MAX_PLAIN (UINT64_C(1) << 32)
#define DEFAULT_LIMIT (256u << 20)
enum { CHUNK = 65536, OVERHEAD = 28, MAX_PUBLIC = 2689, MAX_MESSAGE = 192 };

_Static_assert(SIZE_MAX >= UINT64_MAX && PTRDIFF_MAX >= INT64_MAX,
               "The reader needs 64-bit sizes and pointer differences");
_Static_assert(CHAR_BIT == 8 && INT_MAX >= CHUNK + 16, "Unsupported byte or int width");

static inline bool same(Bytes a, Bytes b)
{
    return a.n == b.n && (!a.n || memcmp(a.p, b.p, a.n) == 0);
}

// A failed read leaves the cursor alone. Callers stop at the first missing field.
static inline Bytes take(Bytes *input, size_t n)
{
    if (n > input->n || !input->p)
        return (Bytes){0};
    Bytes out = VIEW(input->p, n);
    input->p += n;
    input->n -= n;
    return out;
}

static inline uint64_t big_endian(Bytes b)
{
    uint64_t v = 0;
    for (size_t i = 0; i < b.n; i++)
        v = (v << 8) | b.p[i];
    return v;
}

static inline void hex32(const byte in[32], char out[65])
{
    const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 15];
    }
    out[64] = '\0';
}

// The length of the UTF-8 character at the start, or zero if there is none.
// The bounds on the second byte exclude long forms, surrogates and
// everything above U+10FFFF.
static inline size_t utf8_length(Bytes b)
{
    if (!b.n)
        return 0;
    byte c = *b.p;
    if (c < 0x80)
        return 1;
    size_t n = c < 0xc2 ? 0 : c < 0xe0 ? 2 : c < 0xf0 ? 3 : c < 0xf5 ? 4 : 0;
    if (!n || b.n < n)
        return 0;
    byte low = c == 0xe0 ? 0xa0 : c == 0xf0 ? 0x90 : 0x80;
    byte high = c == 0xed ? 0x9f : c == 0xf4 ? 0x8f : 0xbf;
    if (b.p[1] < low || b.p[1] > high)
        return 0;
    for (size_t i = 2; i < n; i++)
        if ((b.p[i] & 0xc0) != 0x80)
            return 0;
    return n;
}

typedef enum { ENCRYPT, DECRYPT, VERIFY, SIGN, KINDS } Kind;
typedef struct {
    const char *name;
    unsigned number, kem, kdf;
    const char *hash, *mlkem, *mldsa, *context;
    size_t tag, enc, ml_signature, signature, lengths[KINDS];
} Suite;

extern const Suite suites[3];
extern const char *const kinds[KINDS];
const Suite *suite_named(Bytes name);

typedef struct {
    byte id[32];
    uint64_t version, min_version;
    unsigned allowed;
    bool require_signature;
} Policy;

bool next_line(Bytes *text, bool key_file, Bytes *out);
bool decimal(Bytes text, uint64_t max, uint64_t *out);
bool valid_purpose(Bytes name);
Policy select_policy(Bytes text, Bytes purpose);

typedef struct {
    const Suite *suite;
    Kind kind;
    byte id[32], public_key[MAX_PUBLIC];
    EVP_PKEY *ml, *other;
} Key;

bool parse_key(Bytes text, Key *key);
bool parse_as(Bytes text, Kind expected, Key *key);
void release_key(Key *key);
bool import_key(Key *key, const byte *raw);
EVP_PKEY *peer_key(const Suite *s, Bytes point);
bool sha256(Bytes a, Bytes b, byte out[32]);

typedef struct { byte header[32], tag[48], payload[32]; } FileKeys;
bool derive(const Suite *s, const byte f[32], Bytes header, FileKeys *keys);
bool unwrap(const Key *key, Bytes enc, Bytes wrapped, byte f[32]);
size_t signed_message(const Suite *s, const byte digest[64], byte out[MAX_MESSAGE]);
bool verify(const Key *key, Bytes body, Bytes signature);
bool hash_records(const byte key[32], Bytes records, byte digest[32]);

typedef struct {
    Bytes file, purpose, key;
    Policy policy;
    const Bytes *trust;
    size_t count;
    uint64_t now, limit;
} Request;

uint64_t file_limit(uint64_t limit);
bool record_length(uint64_t bytes, uint64_t *plaintext);
const char *check_arguments(const Request *req);
const char *open_file(const Request *req, char result[96]);
int run_cases(void);
#endif
