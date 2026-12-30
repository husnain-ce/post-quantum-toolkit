// SPDX-License-Identifier: Apache-2.0 OR MIT
// Both signatures cover the same message. Only SHA-512 visits the body,
// so verification takes linear time and constant extra memory.
#include "reader.h"
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>

size_t signed_message(const Suite *s, const byte digest[64], byte out[MAX_MESSAGE])
{
    size_t n = 0;
    if (s->number == 3) {
        n = strlen(V " pure-1024");
        memcpy(out, V " pure-1024", n);
    } else {
        const char *prefix = "CompositeAlgorithmSignatures2025";
        n = strlen(prefix);
        memcpy(out, prefix, n);
        memcpy(out + n, s->context, strlen(s->context));
        n += strlen(s->context);
        out[n++] = (byte)strlen(V " file");
        memcpy(out + n, V " file", strlen(V " file"));
        n += strlen(V " file");
    }
    memcpy(out + n, digest, 64);
    return n + 64;
}

static int check(EVP_PKEY *p, const char *hash, const char *context, Bytes msg, Bytes sig)
{
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                          (void *)context, context ? strlen(context) : 0),
        OSSL_PARAM_construct_end()
    };
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int result = -1;
    if (ctx && EVP_DigestVerifyInit_ex(ctx, NULL, hash, NULL, NULL, p,
                                      context ? params : NULL) == 1)
        result = EVP_DigestVerify(ctx, sig.p, sig.n, msg.p, msg.n);
    EVP_MD_CTX_free(ctx);
    return result;
}

// Do not rely on a provider silently accepting a context parameter.
static bool context_works(const Suite *s)
{
    static int tested[3];
    int *result = &tested[s->number - 1];
    if (*result)
        return *result == 1;
    EVP_PKEY *p = EVP_PKEY_Q_keygen(NULL, NULL, s->mldsa);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    byte sig[4627];
    size_t n = sizeof sig;
    Bytes msg = TEXT("context test");
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                          (void *)s->context, strlen(s->context)),
        OSSL_PARAM_construct_end()
    };
    bool ok = p && ctx && EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, p, params) == 1 &&
              EVP_DigestSign(ctx, sig, &n, msg.p, msg.n) == 1 && n == s->ml_signature &&
              check(p, NULL, s->context, msg, VIEW(sig, n)) == 1 &&
              check(p, NULL, "other", msg, VIEW(sig, n)) == 0;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(p);
    *result = ok ? 1 : -1;
    return ok;
}

static bool ecdsa(EVP_PKEY *p, Bytes msg, Bytes raw)
{
    if (raw.n != 96)
        return false;
    BIGNUM *r = BN_bin2bn(raw.p, 48, NULL), *s = BN_bin2bn(raw.p + 48, 48, NULL);
    BIGNUM *order = NULL;
    ECDSA_SIG *sig = ECDSA_SIG_new();
    byte *der = NULL;
    bool ok = false;
    if (!sig || !r || !s || BN_is_zero(r) || BN_is_zero(s) ||
        !EVP_PKEY_get_bn_param(p, OSSL_PKEY_PARAM_EC_ORDER, &order) ||
        BN_cmp(r, order) >= 0 || !BN_rshift1(order, order) || BN_cmp(s, order) > 0 ||
        !ECDSA_SIG_set0(sig, r, s))
        goto done;
    r = s = NULL;
    int len = i2d_ECDSA_SIG(sig, &der);
    ok = len > 0 && check(p, "SHA384", NULL, msg, VIEW(der, (size_t)len)) == 1;
done:
    OPENSSL_free(der);
    ECDSA_SIG_free(sig);
    BN_free(order);
    BN_free(r);
    BN_free(s);
    return ok;
}

bool verify(const Key *key, Bytes body, Bytes signature)
{
    const Suite *s = key->suite;
    byte digest[64], message[MAX_MESSAGE];
    if (signature.n != s->signature || !context_works(s) ||
        !EVP_Digest(body.p, body.n, digest, NULL, EVP_sha512(), NULL))
        return false;
    Bytes msg = VIEW(message, signed_message(s, digest, message));
    Bytes ml = take(&signature, s->ml_signature);
    if (check(key->ml, NULL, s->context, msg, ml) != 1)
        return false;
    if (s->number == 1)
        return check(key->other, NULL, NULL, msg, signature) == 1;
    if (s->number == 2)
        return ecdsa(key->other, msg, signature);
    return true;
}
