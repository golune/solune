/*
 * Test-only independent writer for one deterministic, synthetic envelope.
 * Compile against OpenSSL 4.1 and the Threefish clone configured for 1024 bits.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include "tfdef.h"
#include "tfcore.h"

static void expand(unsigned char *out, size_t count, unsigned char root[64], const char *label)
{
    EVP_KDF *algorithm = EVP_KDF_fetch(NULL, "HKDF", NULL);
    assert(algorithm);
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(algorithm);
    assert(ctx);
    char digest[] = "SHA512", mode[] = "EXPAND_ONLY";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, mode, 0),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, root, 64),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)label, strlen(label)),
        OSSL_PARAM_construct_end()
    };
    assert(EVP_KDF_derive(ctx, out, count, params) == 1);
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(algorithm);
}

static uint64_t word(const unsigned char *bytes)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; i++) value |= (uint64_t)bytes[i] << (i * 8);
    return value;
}

int main(int argc, char **argv)
{
    int hardware = argc == 2 && strcmp(argv[1], "hardware") == 0;
    const unsigned char data[] = "Solune independent fixture";
    enum { size = sizeof(data) - 1, wrapped = size + 16 };
    const unsigned header = hardware ? 144 : 108;
    unsigned char file[144 + wrapped + 32] = {
        'S', 'O', 'L', 'U', 'N', 'E', 13, 10,
        1, 0, 1, 0, 0, 76, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, size
    };
    for (unsigned i = 32; i < 108; i++) file[i] = (unsigned char)i;
    if (hardware) {
        file[8] = 2;
        for (unsigned i = 108; i < 140; i++) file[i] = (unsigned char)i;
        file[140] = 3;
        file[141] = 2;
    }

    unsigned char password[] = "fake master", keyfile[] = "fake keyfile", secret[64], root[64];
    unsigned char aes[32], threefish[128], mac[32];
    size_t secret_len = 0;
    assert(EVP_Q_digest(NULL, "SHA512", NULL, keyfile, sizeof(keyfile) - 1,
                        secret, &secret_len) == 1 && secret_len == sizeof(secret));
    if (hardware) {
        const unsigned char domain[] = "solune/v2/yubikey-hmac-secret";
        unsigned char response[20], keyfile_hash[64];
        unsigned output_size = 0;
        for (unsigned i = 0; i < sizeof(response); i++) response[i] = (unsigned char)(77 + i);
        memcpy(keyfile_hash, secret, sizeof(keyfile_hash));
        EVP_MD_CTX *mix = EVP_MD_CTX_new();
        assert(mix);
        assert(EVP_DigestInit_ex2(mix, EVP_sha512(), NULL) == 1);
        assert(EVP_DigestUpdate(mix, domain, sizeof(domain) - 1) == 1);
        assert(EVP_DigestUpdate(mix, file + 108, 34) == 1);
        assert(EVP_DigestUpdate(mix, response, sizeof(response)) == 1);
        assert(EVP_DigestUpdate(mix, keyfile_hash, sizeof(keyfile_hash)) == 1);
        assert(EVP_DigestFinal_ex(mix, secret, &output_size) == 1 && output_size == sizeof(secret));
        EVP_MD_CTX_free(mix);
    }
    EVP_KDF *argon = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
    assert(argon);
    EVP_KDF_CTX *kdf = EVP_KDF_CTX_new(argon);
    assert(kdf);
    uint32_t iterations = 2, lanes = 1, memory = 19456, version = 0x13;
    OSSL_PARAM args[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, password, sizeof(password)-1),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, file + 32, 32),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SECRET, secret, sizeof(secret)),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iterations),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memory),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_VERSION, &version),
        OSSL_PARAM_construct_end()
    };
    assert(EVP_KDF_derive(kdf, root, sizeof(root), args) == 1);
    EVP_KDF_CTX_free(kdf);
    EVP_KDF_free(argon);
    expand(aes, sizeof(aes), root, hardware ? "solune/v2/suite1/aes-256-gcm-siv"
                                           : "solune/v1/suite1/aes-256-gcm-siv");
    expand(threefish, sizeof(threefish), root, hardware ? "solune/v2/suite1/threefish-1024-ctr"
                                                       : "solune/v1/suite1/threefish-1024-ctr");
    expand(mac, sizeof(mac), root, hardware ? "solune/v2/suite1/hmac-sha256"
                                           : "solune/v1/suite1/hmac-sha256");

    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "AES-256-GCM-SIV", NULL);
    assert(cipher);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    assert(ctx);
    int used = 0, final = 0;
    assert(EVP_EncryptInit_ex2(ctx, cipher, aes, file + 64, NULL) == 1);
    assert(EVP_EncryptUpdate(ctx, NULL, &used, file, header) == 1);
    assert(EVP_EncryptUpdate(ctx, file + header, &used, data, size) == 1 && used == size);
    assert(EVP_EncryptFinal_ex(ctx, file + header + size, &final) == 1 && final == 0);
    assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, file + header + size) == 1);
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);

    uint64_t key[20], counter[16] = {word(file + 76), word(file + 84)}, stream[16];
    key[16] = 0x1bd11bdaa9fc1a22ULL;
    for (unsigned i = 0; i < 16; i++) {
        key[i] = word(threefish + i * 8);
        key[16] ^= key[i];
    }
    key[17] = word(file + 92);
    key[18] = word(file + 100);
    key[19] = key[17] ^ key[18];
    tf_encrypt_rawblk(stream, counter, key);
    for (unsigned i = 0; i < wrapped; i++)
        file[header + i] ^= (unsigned char)(stream[i / 8] >> (i % 8 * 8));

    assert(EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, mac, sizeof(mac),
                     file, header + wrapped, file + header + wrapped, 32, NULL));
    const size_t file_size = header + wrapped + 32;
    assert(fwrite(file, 1, file_size, stdout) == file_size);
    return 0;
}
