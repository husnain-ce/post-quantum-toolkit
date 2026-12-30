// SPDX-License-Identifier: Apache-2.0 OR MIT
// No secret key is imported until structure, policy and signature pass.
// Each phase takes at most a linear scan and fixed space beyond the inputs.
#include "reader.h"
#include <inttypes.h>
#include <stdio.h>

typedef struct {
    const Suite *suite;
    uint64_t version, time;
    Bytes policy_id, purpose, signer, entries;
    Bytes header, tag, records, body, signature;
    uint64_t plaintext;
} Envelope;

uint64_t file_limit(uint64_t limit)
{
    uint64_t pieces = limit ? (limit + CHUNK - 1) / CHUNK : 1;
    return limit + pieces * OVERHEAD + 131072;
}

bool record_length(uint64_t bytes, uint64_t *plaintext)
{
    if (bytes < OVERHEAD)
        return false;
    // Count the pieces before the last. An exact multiple ends in a full piece.
    uint64_t full = (bytes - 1) / (CHUNK + OVERHEAD);
    uint64_t tail = bytes - full * (CHUNK + OVERHEAD);
    if (full >= 65536 || tail < OVERHEAD || (full && tail == OVERHEAD))
        return false;
    *plaintext = bytes - (full + 1) * OVERHEAD;
    return true;
}

static bool structure(Bytes file, Envelope *e)
{
    Bytes in = file;
    if (!same(take(&in, 4), VIEW("HFC\0", 4)))
        return false;
    uint64_t number = big_endian(take(&in, 2));
    if (!number || number > 3)
        return false;
    const Suite *s = e->suite = &suites[number - 1];
    e->policy_id = take(&in, 32);
    if (!e->policy_id.p)
        return false;
    e->version = big_endian(take(&in, 8));
    if (!e->version || e->version > MAX_NUMBER)
        return false;
    e->time = big_endian(take(&in, 8));
    if (!e->time || e->time > MAX_NUMBER)
        return false;
    Bytes length = take(&in, 1);
    if (!length.p || !valid_purpose(e->purpose = take(&in, *length.p)))
        return false;
    Bytes flag = take(&in, 1);
    if (!flag.p || *flag.p > 1)
        return false;
    e->signer = take(&in, *flag.p ? 32 : 0);
    if (!e->signer.p)
        return false;
    size_t count = big_endian(take(&in, 2));
    if (!count || count > 64)
        return false;
    size_t stride = 32 + s->enc + 48;
    e->entries = take(&in, count * stride);
    if (!e->entries.p)
        return false;
    for (size_t i = 1; i < count; i++) {
        const byte *id = e->entries.p + i * stride;
        if (memcmp(id - stride, id, 32) >= 0)
            return false;
    }
    e->header = VIEW(file.p, file.n - in.n);
    e->tag = take(&in, s->tag);
    size_t sig = e->signer.n ? s->signature : 0;
    if (!e->tag.p || in.n < sig + OVERHEAD)
        return false;
    e->records = take(&in, in.n - sig);
    e->body = VIEW(file.p, file.n - sig);
    e->signature = in;
    return record_length(e->records.n, &e->plaintext);
}

static const char *check_signature(const Request *req, const Envelope *e)
{
    // Keep the first match. A malformed key later in the list must
    // still fail the request, including when the first key matched.
    Key signer = {0};
    for (size_t i = 0; i < req->count; i++) {
        Key key;
        if (!parse_as(req->trust[i], VERIFY, &key)) {
            release_key(&key);
            release_key(&signer);
            return "bad-key";
        }
        if (!signer.suite && key.suite == e->suite && same(e->signer, VIEW(key.id, 32)))
            signer = key;
        else
            release_key(&key);
    }
    if (!signer.suite)
        return "not-allowed";
    bool ok = verify(&signer, e->body, e->signature);
    release_key(&signer);
    return ok ? NULL : "failed";
}

static const char *authorize(const Request *req, const Envelope *e)
{
    const Policy *p = &req->policy;
    if (!p->version)
        return "bad-policy";
    if (!(p->allowed & (1u << e->suite->number)) || !same(req->purpose, e->purpose) ||
        !same(VIEW(p->id, 32), e->policy_id) || e->version < p->min_version ||
        e->version > p->version || e->time > req->now + 300 ||
        p->require_signature != (e->signer.n != 0))
        return "not-allowed";
    return e->signer.n ? check_signature(req, e) : NULL;
}

static const char *unseal(const Key *key, const Envelope *e, byte digest[32])
{
    if (key->suite != e->suite)
        return "no-key";
    Bytes entries = e->entries;
    while (entries.n) {
        Bytes id = take(&entries, 32);
        Bytes enc = take(&entries, e->suite->enc);
        Bytes wrapped = take(&entries, 48);
        if (!same(id, VIEW(key->id, 32)))
            continue;
        byte f[32];
        FileKeys keys;
        bool ok = unwrap(key, enc, wrapped, f) && derive(e->suite, f, e->header, &keys) &&
                  CRYPTO_memcmp(e->tag.p, keys.tag, e->tag.n) == 0 &&
                  hash_records(keys.payload, e->records, digest);
        OPENSSL_cleanse(f, sizeof f);
        OPENSSL_cleanse(&keys, sizeof keys);
        return ok ? NULL : "failed";
    }
    return "no-key";
}

const char *check_arguments(const Request *req)
{
    if (req->limit > MAX_PLAIN || !req->now || req->now > MAX_NOW)
        return "bad-argument";
    // Trusted keys under signed=no mean that the caller expects a check that
    // this purpose does not make.
    if (req->count && req->policy.allowed && !req->policy.require_signature)
        return "bad-argument";
    return NULL;
}

const char *open_file(const Request *req, char result[96])
{
    Envelope e;
    const char *error = check_arguments(req);
    if (error)
        return error;
    if (req->file.n > file_limit(req->limit))
        return "too-large";
    if (!structure(req->file, &e))
        return "bad-file";
    if (e.plaintext > req->limit)
        return "too-large";
    error = authorize(req, &e);
    if (error)
        return error;
    Key key;
    byte digest[32];
    if (!parse_as(req->key, DECRYPT, &key))
        error = "bad-key";
    else
        error = unseal(&key, &e, digest);
    release_key(&key);
    if (!error) {
        char hex[65];
        hex32(digest, hex);
        int n = snprintf(result, 96, "ok %" PRIu64 " %s", e.plaintext, hex);
        if (n < 0 || n >= 96)
            error = "failed";
    }
    OPENSSL_cleanse(digest, sizeof digest);
    return error ? error : result;
}
