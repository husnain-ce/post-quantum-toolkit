// SPDX-License-Identifier: Apache-2.0 OR MIT
// Every prefix of a shortest file must fail before the policy is read.
// The prefix tests use no keys. A separate GCM fixture takes one pass
// and about 16 MiB to reach the first index that needs a second byte.
#include "reader.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

static void index_256(void)
{
    const size_t size = 256 * 65564 + 29;
    byte *records = malloc(size);
    byte key[32], plain[65536] = {0}, expected[32], actual[32];
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    assert(records && ctx && hash && RAND_bytes(key, sizeof key));
    assert(EVP_DigestInit_ex(hash, EVP_sha256(), NULL));
    for (size_t i = 0; i <= 256; i++) {
        int n = i == 256 ? 1 : 65536;
        byte *nonce = records + i * 65564;
        byte *ct = nonce + 12;
        byte aad[9] = {0};
        for (unsigned j = 0; j < 8; j++)
            aad[7 - j] = (byte)((uint64_t)i >> (8 * j));
        aad[8] = i == 256;
        plain[0] = (byte)i;
        int got;
        assert(EVP_DigestUpdate(hash, plain, (size_t)n));
        assert(RAND_bytes(nonce, 12));
        assert(EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce));
        assert(EVP_EncryptUpdate(ctx, NULL, &got, aad, sizeof aad));
        assert(EVP_EncryptUpdate(ctx, ct, &got, plain, n) && got == n);
        assert(EVP_EncryptFinal_ex(ctx, ct + n, &got) && !got);
        assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, ct + n));
    }
    assert(EVP_DigestFinal_ex(hash, expected, NULL));
    assert(hash_records(key, VIEW(records, size), actual));
    assert(!memcmp(expected, actual, 32));
    OPENSSL_cleanse(key, sizeof key);
    EVP_CIPHER_CTX_free(ctx);
    EVP_MD_CTX_free(hash);
    free(records);
    puts("257 authenticated records matched the plaintext digest");
}

static void lengths(void)
{
    uint64_t n;
    assert(file_limit(0) == 131100);
    assert(file_limit(65536) == 196636);
    assert(file_limit(65537) == 196665);
    assert(file_limit(MAX_PLAIN) == UINT64_C(4296933376));
    for (uint64_t bytes = 0; bytes < 28; bytes++)
        assert(!record_length(bytes, &n));
    assert(record_length(28, &n) && n == 0);
    assert(record_length(29, &n) && n == 1);
    assert(record_length(65563, &n) && n == 65535);
    for (uint64_t i = 1; i <= 65536; i++) {
        uint64_t bytes = i * 65564;
        assert(record_length(bytes, &n) && n == 65536 * i);
        assert(!record_length(bytes + 1, &n));
        assert(!record_length(bytes + 27, &n));
        assert(!record_length(bytes + 28, &n));
        assert(record_length(bytes + 29, &n) == (i < 65536));
        if (i < 65536)
            assert(n == i * 65536 + 1);
    }
    assert(!record_length(UINT64_MAX, &n));
}

static size_t prefixes(byte suite, bool signed_file)
{
    const size_t enc[] = {0, 1120, 1665, 1568}, sig[] = {0, 3373, 4723, 4627};
    size_t n = 59 + 32 + enc[suite] + 48 + (suite == 1 ? 32 : 48) + 28;
    if (signed_file)
        n += 32 + sig[suite];
    byte *file = calloc(n, 1);
    assert(file);
    memcpy(file, "HFC", 3);
    file[5] = suite;
    file[45] = file[53] = 1;
    file[54] = 1;
    file[55] = 'a';
    file[56] = signed_file;
    file[signed_file ? 90 : 58] = 1;

    char result[96];
    Request req = {.now = 1, .limit = 0, .file = VIEW(file, n)};
    assert(!strcmp(open_file(&req, result), "bad-policy"));
    // A short ID can still leave bytes that look like a version or count.
    // Keep those positive so a zero field cannot decide the case first.
    byte incomplete[88];
    memset(incomplete, 1, sizeof incomplete);
    memcpy(incomplete, file, 6);
    incomplete[6] = incomplete[14] = 0;
    req.file = VIEW(incomplete, 37);
    assert(!strcmp(open_file(&req, result), "bad-file"));
    if (signed_file) {
        memcpy(incomplete, file, 57);
        incomplete[57] = 0;
        req.file = VIEW(incomplete, sizeof incomplete);
        assert(!strcmp(open_file(&req, result), "bad-file"));
    }
    for (size_t i = 0; i < n; i++) {
        // Give ASan the actual end of each prefix.
        byte *copy = malloc(i ? i : 1);
        assert(copy);
        memcpy(copy, file, i);
        req.file = VIEW(copy, i);
        assert(!strcmp(open_file(&req, result), "bad-file"));
        free(copy);
    }
    free(file);
    return n;
}

int main(void)
{
    index_256();
    lengths();
    size_t count = 0;
    for (byte suite = 1; suite <= 3; suite++)
        count += prefixes(suite, false) + prefixes(suite, true);
    printf("Record boundaries through 4 GiB and %zu file prefixes passed\n", count);
    return 0;
}
