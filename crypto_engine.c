#include "crypto_engine.h"
#include <stdlib.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif

#ifndef STATUS_AUTH_TAG_MISMATCH
#define STATUS_AUTH_TAG_MISMATCH ((NTSTATUS)0xC000A002L)
#endif

#ifndef BCRYPT_AUTH_MODE_IN_PROGRESS_FLAG
#define BCRYPT_AUTH_MODE_IN_PROGRESS_FLAG 0x00000002
#endif

VlStatus vl_crypto_random(uint8_t* buf, ULONG len) {
    if (!buf || len == 0) return VL_ERR_INVALID_ARG;
    NTSTATUS st = BCryptGenRandom(NULL, buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return (st == STATUS_SUCCESS) ? VL_OK : VL_ERR_CRYPTO_OP;
}

VlStatus vl_crypto_derive_kek(const uint8_t* password, size_t pass_len,
                              const uint8_t* salt, ULONG iterations,
                              uint8_t out_kek[VL_KEY_SIZE]) {
    if (!password || pass_len == 0 || !salt || !out_kek || iterations < 10000) {
        return VL_ERR_INVALID_ARG;
    }

    BCRYPT_ALG_HANDLE hPrf = NULL;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&hPrf, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (st != STATUS_SUCCESS) return VL_ERR_CRYPTO_INIT;

    st = BCryptDeriveKeyPBKDF2(
        hPrf,
        (PUCHAR)password, (ULONG)pass_len,
        (PUCHAR)salt, VL_SALT_SIZE,
        (ULONGLONG)iterations,
        out_kek, VL_KEY_SIZE,
        0
    );

    BCryptCloseAlgorithmProvider(hPrf, 0);
    return (st == STATUS_SUCCESS) ? VL_OK : VL_ERR_CRYPTO_OP;
}

static VlStatus open_aes_gcm_key(const uint8_t key[VL_KEY_SIZE],
                                 BCRYPT_ALG_HANDLE* out_alg,
                                 BCRYPT_KEY_HANDLE* out_key) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0) != STATUS_SUCCESS) {
        return VL_ERR_CRYPTO_INIT;
    }

    if (BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                          (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                          sizeof(BCRYPT_CHAIN_MODE_GCM), 0) != STATUS_SUCCESS) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return VL_ERR_CRYPTO_INIT;
    }

    if (BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0,
                                   (PUCHAR)key, VL_KEY_SIZE, 0) != STATUS_SUCCESS) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return VL_ERR_CRYPTO_INIT;
    }

    *out_alg = hAlg;
    *out_key = hKey;
    return VL_OK;
}

VlStatus vl_crypto_gcm_oneshot(bool encrypt,
                               const uint8_t key[VL_KEY_SIZE],
                               const uint8_t nonce[VL_NONCE_SIZE],
                               const uint8_t* aad, ULONG aad_len,
                               const uint8_t* input, ULONG len,
                               uint8_t* output,
                               uint8_t tag[VL_TAG_SIZE]) {
    if (!key || !nonce || !input || !output || !tag) return VL_ERR_INVALID_ARG;

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    VlStatus res = open_aes_gcm_key(key, &hAlg, &hKey);
    if (res != VL_OK) return res;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce    = (PUCHAR)nonce;
    authInfo.cbNonce    = VL_NONCE_SIZE;
    authInfo.pbAuthData = (PUCHAR)aad;
    authInfo.cbAuthData = aad_len;
    authInfo.pbTag      = tag;
    authInfo.cbTag      = VL_TAG_SIZE;

    ULONG bytesDone = 0;
    NTSTATUS st = encrypt
        ? BCryptEncrypt(hKey, (PUCHAR)input, len, &authInfo, NULL, 0, output, len, &bytesDone, 0)
        : BCryptDecrypt(hKey, (PUCHAR)input, len, &authInfo, NULL, 0, output, len, &bytesDone, 0);

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    if (st == STATUS_SUCCESS) return VL_OK;
    if (st == STATUS_AUTH_TAG_MISMATCH) return VL_ERR_AUTH_FAILED;
    return VL_ERR_CRYPTO_OP;
}

VlStatus vl_gcm_stream_init(VlGcmStream* ctx, bool encrypt,
                            const uint8_t key[VL_KEY_SIZE],
                            const uint8_t nonce[VL_NONCE_SIZE],
                            const uint8_t* aad, ULONG aad_len) {
    if (!ctx || !key || !nonce) return VL_ERR_INVALID_ARG;

    SecureZeroMemory(ctx, sizeof(VlGcmStream));
    ctx->isEncrypt = encrypt;
    memcpy(ctx->nonce, nonce, VL_NONCE_SIZE);

    VlStatus res = open_aes_gcm_key(key, &ctx->hAlg, &ctx->hKey);
    if (res != VL_OK) return res;

    BCRYPT_INIT_AUTH_MODE_INFO(ctx->authInfo);
    ctx->authInfo.pbNonce      = ctx->nonce;
    ctx->authInfo.cbNonce      = VL_NONCE_SIZE;
    ctx->authInfo.pbTag        = ctx->tag;
    ctx->authInfo.cbTag        = VL_TAG_SIZE;
    ctx->authInfo.pbMacContext = ctx->macContext;
    ctx->authInfo.cbMacContext = sizeof(ctx->macContext);
    ctx->authInfo.dwFlags      = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;

    // Attach AAD so Windows CNG authenticates it alongside the first update chunk
    if (aad && aad_len > 0) {
        ctx->authInfo.pbAuthData = (PUCHAR)aad;
        ctx->authInfo.cbAuthData = aad_len;
    }

    ctx->initialized = true;
    return VL_OK;
}

VlStatus vl_gcm_stream_update(VlGcmStream* ctx,
                              const uint8_t* input, ULONG len,
                              uint8_t* output) {
    if (!ctx || !ctx->initialized || !input || !output) return VL_ERR_INVALID_ARG;
    if (len == 0) return VL_OK;

    ULONG bytesDone = 0;
    NTSTATUS st = ctx->isEncrypt
        ? BCryptEncrypt(ctx->hKey, (PUCHAR)input, len, &ctx->authInfo,
                        ctx->iv, sizeof(ctx->iv), output, len, &bytesDone, 0)
        : BCryptDecrypt(ctx->hKey, (PUCHAR)input, len, &ctx->authInfo,
                        ctx->iv, sizeof(ctx->iv), output, len, &bytesDone, 0);

    if (st != STATUS_SUCCESS) return VL_ERR_CRYPTO_OP;

    // Clear AAD after the first chunk and mark chaining as in-progress
    ctx->authInfo.pbAuthData = NULL;
    ctx->authInfo.cbAuthData = 0;
    ctx->authInfo.dwFlags |= BCRYPT_AUTH_MODE_IN_PROGRESS_FLAG;
    return VL_OK;
}

VlStatus vl_gcm_stream_final(VlGcmStream* ctx,
                             const uint8_t* last_input, ULONG last_len,
                             uint8_t* last_output,
                             uint8_t tag_io[VL_TAG_SIZE]) {
    if (!ctx || !ctx->initialized || !tag_io) return VL_ERR_INVALID_ARG;

    ctx->authInfo.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;

    if (!ctx->isEncrypt) {
        memcpy(ctx->tag, tag_io, VL_TAG_SIZE);
    }

    uint8_t dummyIn   = 0;
    uint8_t dummyOut  = 0;
    PUCHAR  inPtr     = (last_input && last_len > 0) ? (PUCHAR)last_input : &dummyIn;
    PUCHAR  outPtr    = (last_output && last_len > 0) ? (PUCHAR)last_output : &dummyOut;
    ULONG   bytesDone = 0;

    NTSTATUS st = ctx->isEncrypt
        ? BCryptEncrypt(ctx->hKey, inPtr, last_len, &ctx->authInfo,
                        ctx->iv, sizeof(ctx->iv), outPtr, last_len, &bytesDone, 0)
        : BCryptDecrypt(ctx->hKey, inPtr, last_len, &ctx->authInfo,
                        ctx->iv, sizeof(ctx->iv), outPtr, last_len, &bytesDone, 0);

    if (st == STATUS_SUCCESS && ctx->isEncrypt) {
        memcpy(tag_io, ctx->tag, VL_TAG_SIZE);
    }

    vl_gcm_stream_cleanup(ctx);

    if (st == STATUS_SUCCESS) return VL_OK;
    if (st == STATUS_AUTH_TAG_MISMATCH) return VL_ERR_AUTH_FAILED;
    return VL_ERR_CRYPTO_OP;
}


void vl_gcm_stream_cleanup(VlGcmStream* ctx) {
    if (!ctx) return;
    if (ctx->hKey) BCryptDestroyKey(ctx->hKey);
    if (ctx->hAlg) BCryptCloseAlgorithmProvider(ctx->hAlg, 0);
    SecureZeroMemory(ctx, sizeof(VlGcmStream));
}
