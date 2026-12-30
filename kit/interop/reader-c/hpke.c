// SPDX-License-Identifier: Apache-2.0 OR MIT
// The HPKE context belongs to one entry and its own recipient ID. The
// schedule uses fixed space. Only the header MAC grows in time with input.
#include "reader.h"
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>

static bool hkdf(const Suite *s, int mode, Bytes salt, Bytes key, Bytes info,
                 byte *out, size_t n)
{
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)s->hash, 0),
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt.p, salt.n),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)key.p, key.n),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info.p, info.n),
        OSSL_PARAM_construct_end()
    };
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *ctx = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    bool ok = ctx && EVP_KDF_derive(ctx, out, n, params) == 1;
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ok;
}

bool derive(const Suite *s, const byte f[32], Bytes header, FileKeys *keys)
{
    byte payload[sizeof(V " payload") - 1 + 48] = V " payload";
    size_t prefix = strlen(V " payload"), n;
    int mode = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
    if (!hkdf(s, mode, TEXT(""), VIEW(f, 32), TEXT(V " header"), keys->header, 32) ||
        !EVP_Q_mac(NULL, "HMAC", NULL, s->hash, NULL, keys->header, 32,
                   header.p, header.n, keys->tag, sizeof keys->tag, &n) || n != s->tag)
        return false;
    memcpy(payload + prefix, keys->tag, n);
    return hkdf(s, mode, TEXT(""), VIEW(f, 32), VIEW(payload, prefix + n), keys->payload, 32);
}

static bool labeled(const Suite *s, bool expand, Bytes key, const char *label,
                    Bytes input, byte *out, size_t n)
{
    byte buf[160], id[] = {'H','P','K','E', (byte)(s->kem >> 8), (byte)s->kem,
                           0, (byte)s->kdf, 0, 2};
    size_t pos = 0;
    if (expand) {
        buf[pos++] = (byte)(n >> 8);
        buf[pos++] = (byte)n;
    }
    Bytes parts[] = {TEXT("HPKE-v1"), VIEW(id, sizeof id), TEXT(label), input};
    for (size_t i = 0; i < 4; i++) {
        if (parts[i].n > sizeof buf - pos)
            return false;
        memcpy(buf + pos, parts[i].p, parts[i].n);
        pos += parts[i].n;
    }
    if (expand)
        return hkdf(s, EVP_KDF_HKDF_MODE_EXPAND_ONLY, TEXT(""), key, VIEW(buf, pos), out, n);
    return hkdf(s, EVP_KDF_HKDF_MODE_EXTRACT_ONLY, key, VIEW(buf, pos), TEXT(""), out, n);
}

static bool schedule(const Key *key, const byte secret[32], byte k[32], byte nonce[12])
{
    const Suite *s = key->suite;
    byte info[sizeof(V " recipient") - 1 + 2 + 32] = V " recipient";
    info[sizeof info - 33] = (byte)s->number;
    memcpy(info + sizeof info - 32, key->id, 32);
    byte ctx[1 + 2 * 48] = {0}, prk[48];
    size_t n = s->tag;
    Bytes context = VIEW(ctx, 1 + 2 * n);
    bool ok = labeled(s, false, TEXT(""), "psk_id_hash", TEXT(""), ctx + 1, n) &&
              labeled(s, false, TEXT(""), "info_hash", VIEW(info, sizeof info), ctx + 1 + n, n) &&
              labeled(s, false, VIEW(secret, 32), "secret", TEXT(""), prk, n) &&
              labeled(s, true, VIEW(prk, n), "key", context, k, 32) &&
              labeled(s, true, VIEW(prk, n), "base_nonce", context, nonce, 12);
    OPENSSL_cleanse(prk, sizeof prk);
    return ok;
}

static bool combine(const Key *key, Bytes point, byte secret[32])
{
    const Suite *s = key->suite;
    const byte *pub = key->public_key + s->lengths[ENCRYPT] - point.n;
    Bytes label = s->number == 1 ? TEXT("\x5c\x2e\x2f\x2f\x5e\x5c") : TEXT("MLKEM1024-P384");
    EVP_PKEY *peer = peer_key(s, point);
    EVP_PKEY_CTX *dh = EVP_PKEY_CTX_new_from_pkey(NULL, key->other, NULL);
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    byte shared[48];
    size_t n = sizeof shared;
    bool ok = peer && dh && hash && EVP_PKEY_derive_init(dh) > 0 &&
              EVP_PKEY_derive_set_peer(dh, peer) > 0 && EVP_PKEY_derive(dh, shared, &n) > 0 &&
              n == (s->number == 1 ? 32 : 48) &&
              (s->number != 1 || CRYPTO_memcmp(shared, (byte[32]){0}, 32) != 0) &&
              EVP_DigestInit_ex(hash, EVP_sha3_256(), NULL) &&
              EVP_DigestUpdate(hash, secret, 32) && EVP_DigestUpdate(hash, shared, n) &&
              EVP_DigestUpdate(hash, point.p, point.n) && EVP_DigestUpdate(hash, pub, point.n) &&
              EVP_DigestUpdate(hash, label.p, label.n) && EVP_DigestFinal_ex(hash, secret, NULL);
    OPENSSL_cleanse(shared, sizeof shared);
    EVP_MD_CTX_free(hash);
    EVP_PKEY_CTX_free(dh);
    EVP_PKEY_free(peer);
    return ok;
}

static bool decrypt(const byte k[32], const byte *nonce, Bytes aad, Bytes sealed, byte *out)
{
    if (sealed.n < 16 || sealed.n > CHUNK + 16)
        return false;
    Bytes ct = take(&sealed, sealed.n - 16);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len, tail;
    byte last[EVP_MAX_BLOCK_LENGTH];
    bool ok = ctx && EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, k, nonce) &&
              (!aad.n || EVP_DecryptUpdate(ctx, NULL, &len, aad.p, (int)aad.n)) &&
              EVP_DecryptUpdate(ctx, out, &len, ct.p, (int)ct.n) && len == (int)ct.n &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)sealed.p) == 1 &&
              EVP_DecryptFinal_ex(ctx, last, &tail) == 1 && tail == 0;
    OPENSSL_cleanse(last, sizeof last);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool unwrap(const Key *key, Bytes enc, Bytes wrapped, byte f[32])
{
    if (key->kind != DECRYPT || enc.n != key->suite->enc || wrapped.n != 48)
        return false;
    Bytes ml = take(&enc, key->suite->number == 1 ? 1088 : 1568);
    byte secret[32], k[32], nonce[12];
    size_t n = sizeof secret;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key->ml, NULL);
    bool ok = ctx && EVP_PKEY_decapsulate_init(ctx, NULL) > 0 &&
              EVP_PKEY_decapsulate(ctx, secret, &n, ml.p, ml.n) > 0 && n == 32 &&
              (!enc.n || combine(key, enc, secret)) && schedule(key, secret, k, nonce) &&
              decrypt(k, nonce, TEXT(""), wrapped, f);
    EVP_PKEY_CTX_free(ctx);
    OPENSSL_cleanse(secret, sizeof secret);
    OPENSSL_cleanse(k, sizeof k);
    OPENSSL_cleanse(nonce, sizeof nonce);
    return ok;
}

bool hash_records(const byte key[32], Bytes records, byte digest[32])
{
    byte plain[CHUNK];
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool ok = ctx && records.n && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    for (size_t i = 0; ok && records.n; i++) {
        size_t n = records.n > CHUNK + OVERHEAD ? CHUNK + OVERHEAD : records.n;
        Bytes record = take(&records, n);
        Bytes nonce = take(&record, 12);
        // The record count bound leaves just the low two bytes of the index.
        byte aad[9] = {0, 0, 0, 0, 0, 0, (byte)(i >> 8), (byte)i, !records.n};
        ok = nonce.p && decrypt(key, nonce.p, VIEW(aad, sizeof aad), record, plain) &&
             EVP_DigestUpdate(ctx, plain, n - OVERHEAD);
        OPENSSL_cleanse(plain, sizeof plain);
    }
    ok = ok && EVP_DigestFinal_ex(ctx, digest, NULL);
    EVP_MD_CTX_free(ctx);
    return ok;
}
