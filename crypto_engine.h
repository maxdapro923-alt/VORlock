#ifndef VORLOCK_CRYPTO_ENGINE_H
#define VORLOCK_CRYPTO_ENGINE_H

#include "common.h"
#include <bcrypt.h>

typedef struct {
    BCRYPT_ALG_HANDLE hAlg;
    BCRYPT_KEY_HANDLE hKey;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    uint8_t macContext[VL_MAC_CTX_SIZE];
    uint8_t nonce[VL_NONCE_SIZE];
    uint8_t iv[16];          // Mutable 16-byte counter state required by BCrypt GCM chaining
    uint8_t tag[VL_TAG_SIZE];
    bool isEncrypt;
    bool initialized;
} VlGcmStream;

// Cryptographically secure random bytes (Windows CNG CSPRNG)
VlStatus vl_crypto_random(uint8_t* buf, ULONG len);

// Derives a 256-bit KEK from password + salt using PBKDF2-HMAC-SHA256
VlStatus vl_crypto_derive_kek(const uint8_t* password, size_t pass_len,
                              const uint8_t* salt, ULONG iterations,
                              uint8_t out_kek[VL_KEY_SIZE]);

// Single-shot AES-256-GCM (used for wrapping/unwrapping the 32-byte DEK)
VlStatus vl_crypto_gcm_oneshot(bool encrypt,
                               const uint8_t key[VL_KEY_SIZE],
                               const uint8_t nonce[VL_NONCE_SIZE],
                               const uint8_t* aad, ULONG aad_len,
                               const uint8_t* input, ULONG len,
                               uint8_t* output,
                               uint8_t tag[VL_TAG_SIZE]);

// Streaming AES-256-GCM for multi-GB files in 64 KB chunks
VlStatus vl_gcm_stream_init(VlGcmStream* ctx, bool encrypt,
                            const uint8_t key[VL_KEY_SIZE],
                            const uint8_t nonce[VL_NONCE_SIZE],
                            const uint8_t* aad, ULONG aad_len);

VlStatus vl_gcm_stream_update(VlGcmStream* ctx,
                              const uint8_t* input, ULONG len,
                              uint8_t* output);

VlStatus vl_gcm_stream_final(VlGcmStream* ctx,
                             const uint8_t* last_input, ULONG last_len,
                             uint8_t* last_output,
                             uint8_t tag_io[VL_TAG_SIZE]);


void vl_gcm_stream_cleanup(VlGcmStream* ctx);

#endif // VORLOCK_CRYPTO_ENGINE_H
