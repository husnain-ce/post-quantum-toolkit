// SPDX-License-Identifier: Apache-2.0 OR MIT
// Every imported key has the exact public bytes used for its ID. Suite
// sizes are fixed, so both the work and the temporary space are bounded.
#include "reader.h"
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

const Suite suites[] = {
    {"hybrid-x25519", 1, 0x647a, 1, "SHA256", "ML-KEM-768", "ML-DSA-65",
     "COMPSIG-MLDSA65-Ed25519-SHA512", 32, 1120, 3309, 3373, {1216, 32, 1984, 64}},
    {"hybrid-p384", 2, 0x0051, 2, "SHA384", "ML-KEM-1024", "ML-DSA-87",
     "COMPSIG-MLDSA87-ECDSA-P384-SHA512", 48, 1665, 4627, 4723, {1665, 32, 2689, 80}},
    {"pure-1024", 3, 0x0042, 2, "SHA384", "ML-KEM-1024", "ML-DSA-87",
     V " file", 48, 1568, 4627, 4627, {1568, 64, 2592, 32}}
};

const Suite *suite_named(Bytes name)
{
    for (size_t i = 0; i < 3; i++)
        if (same(name, TEXT(suites[i].name)))
            return &suites[i];
    return NULL;
}

bool sha256(Bytes a, Bytes b, byte out[32])
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) &&
              EVP_DigestUpdate(ctx, a.p, a.n) && EVP_DigestUpdate(ctx, b.p, b.n) &&
              EVP_DigestFinal_ex(ctx, out, NULL);
    EVP_MD_CTX_free(ctx);
    return ok;
}

static EVP_PKEY *from_params(const char *name, bool secret, OSSL_PARAM *params)
{
    EVP_PKEY *p = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    int selection = secret ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY;
    if (!ctx || EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, &p, selection, params) <= 0) {
        EVP_PKEY_free(p);
        p = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return p;
}

static EVP_PKEY *p384(const byte *scalar, byte point[97])
{
    EVP_PKEY *p = NULL;
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp384r1);
    EC_POINT *q = NULL;
    BIGNUM *d = NULL;
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    if (!group || !b || !(q = EC_POINT_new(group)) ||
        !OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME, "secp384r1", 0))
        goto done;
    if (scalar) {
        d = BN_secure_new();
        if (!d || !BN_bin2bn(scalar, 48, d) || BN_is_zero(d) ||
            BN_cmp(d, EC_GROUP_get0_order(group)) >= 0 ||
            !EC_POINT_mul(group, q, d, NULL, NULL, NULL) ||
            EC_POINT_point2oct(group, q, POINT_CONVERSION_UNCOMPRESSED, point, 97, NULL) != 97 ||
            !OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, d))
            goto done;
    } else if (point[0] != 4 || !EC_POINT_oct2point(group, q, point, 97, NULL) ||
               EC_POINT_is_on_curve(group, q, NULL) != 1) {
        goto done;
    }
    if (OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, point, 97) &&
        (params = OSSL_PARAM_BLD_to_param(b)))
        p = from_params("EC", scalar != NULL, params);
done:
    if (params && scalar) {
        OSSL_PARAM *priv = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY);
        if (priv)
            OPENSSL_cleanse(priv->data, priv->data_size);
    }
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(b);
    BN_clear_free(d);
    EC_POINT_free(q);
    EC_GROUP_free(group);
    return p;
}

// X25519 itself accepts encodings that section 3.2 excludes.
static bool canonical_x(const byte point[32])
{
    BIGNUM *x = BN_lebin2bn(point, 32, NULL), *prime = BN_new();
    bool ok = x && prime && BN_set_bit(prime, 255) && BN_sub_word(prime, 19) &&
              BN_cmp(x, prime) < 0;
    BN_free(prime);
    BN_free(x);
    return ok;
}

EVP_PKEY *peer_key(const Suite *s, Bytes point)
{
    if (s->number == 1 && point.n == 32 && canonical_x(point.p))
        return EVP_PKEY_new_raw_public_key_ex(NULL, "X25519", NULL, point.p, 32);
    if (s->number == 2 && point.n == 97) {
        byte copy[97];
        memcpy(copy, point.p, 97);
        return p384(NULL, copy);
    }
    return NULL;
}

static bool classical(Key *key, const byte *secret, byte *pub, bool signing)
{
    if (key->suite->number == 3)
        return true;
    if (key->suite->number == 2) {
        key->other = p384(secret, pub);
        return key->other != NULL;
    }
    const char *alg = signing ? "Ed25519" : "X25519";
    if (!secret) {
        if (!signing && !canonical_x(pub))
            return false;
        key->other = EVP_PKEY_new_raw_public_key_ex(NULL, alg, NULL, pub, 32);
        return key->other != NULL;
    }
    size_t n = 32;
    key->other = EVP_PKEY_new_raw_private_key_ex(NULL, alg, NULL, secret, 32);
    return key->other && EVP_PKEY_get_raw_public_key(key->other, pub, &n) && n == 32;
}

static bool components(Key *key, const byte *raw, byte expanded[112])
{
    const Suite *s = key->suite;
    bool signing = key->kind == SIGN || key->kind == VERIFY;
    bool secret = key->kind == SIGN || key->kind == DECRYPT;
    size_t total = s->lengths[signing ? VERIFY : ENCRYPT];
    size_t extra = s->number == 3 ? 0 : s->number == 1 ? 32 : 97;
    size_t ml = total - extra, seed = signing ? 32 : 64;
    if (key->kind == DECRYPT && extra) {
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        bool ok = ctx && EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) &&
                  EVP_DigestUpdate(ctx, raw, 32) &&
                  EVP_DigestFinalXOF(ctx, expanded, s->number == 1 ? 96 : 112);
        EVP_MD_CTX_free(ctx);
        if (!ok)
            return false;
        raw = expanded;
    }
    const char *field = signing ? OSSL_PKEY_PARAM_ML_DSA_SEED : OSSL_PKEY_PARAM_ML_KEM_SEED;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(secret ? field : OSSL_PKEY_PARAM_PUB_KEY,
                                          (void *)raw, secret ? seed : ml),
        OSSL_PARAM_construct_end()
    };
    key->ml = from_params(signing ? s->mldsa : s->mlkem, secret, params);
    size_t n;
    if (!key->ml || !EVP_PKEY_get_octet_string_param(key->ml, OSSL_PKEY_PARAM_PUB_KEY,
                                                     key->public_key, ml, &n) || n != ml)
        return false;
    if (!secret) {
        if (memcmp(key->public_key, raw, ml))
            return false;
        memcpy(key->public_key + ml, raw + ml, extra);
    }
    return classical(key, secret ? raw + seed : NULL, key->public_key + ml, signing);
}

bool import_key(Key *key, const byte *raw)
{
    byte expanded[112];
    bool ok = components(key, raw, expanded);
    OPENSSL_cleanse(expanded, sizeof expanded);
    bool signer = key->kind == VERIFY || key->kind == SIGN;
    const char *label = signer ? V " signer" : V " recipient";
    byte prefix[sizeof(V " recipient") + 1];
    size_t n = strlen(label);
    memcpy(prefix, label, n);
    prefix[n] = 0;
    prefix[n + 1] = (byte)key->suite->number;
    size_t len = key->suite->lengths[signer ? VERIFY : ENCRYPT];
    return ok && sha256(VIEW(prefix, n + 2), VIEW(key->public_key, len), key->id);
}

void release_key(Key *key)
{
    EVP_PKEY_free(key->ml);
    EVP_PKEY_free(key->other);
    *key = (Key){0};
}
