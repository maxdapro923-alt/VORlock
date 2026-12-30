#ifndef VORLOCK_ENVELOPE_H
#define VORLOCK_ENVELOPE_H

#include "common.h"
#include "sec_mem.h"

#pragma pack(push, 1)
typedef struct {
    char     magic[VORLOCK_MAGIC_LEN]; // "VLCK"
    uint8_t  version;                  // VORLOCK_FORMAT_VER (1)
    uint8_t  flags;                    // Reserved bitflags
    uint16_t reserved;                 // Alignment padding (0)
    uint8_t  file_nonce[VL_NONCE_SIZE];// 12-byte GCM nonce for file payload stream
    uint64_t original_size;            // Plaintext file size in bytes
    uint32_t kdf_iterations;           // PBKDF2-HMAC-SHA256 iteration count
    uint8_t  salt[VL_SALT_SIZE];       // 16-byte random salt for KEK derivation
    uint8_t  kek_nonce[VL_NONCE_SIZE]; // 12-byte GCM nonce for DEK wrapping
    uint8_t  wrapped_dek[VL_KEY_SIZE]; // 32-byte AES-256 DEK (encrypted)
    uint8_t  kek_tag[VL_TAG_SIZE];     // 16-byte GCM tag authenticating KEK header + wrapped_dek
    uint8_t  file_tag[VL_TAG_SIZE];    // 16-byte GCM tag authenticating immutable header + ciphertext
} VlEnvelopeHeader;
#pragma pack(pop)

// Immutable file metadata authenticated by file_tag (magic through original_size)
#define VL_FILE_AAD_LEN offsetof(VlEnvelopeHeader, kdf_iterations)

// KEK metadata authenticated by kek_tag (magic through salt)
#define VL_KEK_AAD_LEN  offsetof(VlEnvelopeHeader, kek_nonce)


// Creates a fresh envelope header and generates a random 256-bit DEK in locked RAM
VlStatus vl_envelope_create(VlEnvelopeHeader* hdr,
                            const wchar_t* password,
                            uint32_t iterations,
                            uint64_t original_size,
                            VlSecBuf* out_dek);

// Validates magic/version, derives KEK, and unwraps the 256-bit DEK into locked RAM
VlStatus vl_envelope_open(const VlEnvelopeHeader* hdr,
                          const wchar_t* password,
                          VlSecBuf* out_dek);

// Re-wraps the DEK in-place using a new password & fresh salt/nonce (instant password rotation)
VlStatus vl_envelope_rekey(const wchar_t* file_path,
                           const wchar_t* old_password,
                           const wchar_t* new_password,
                           uint32_t new_iterations);

// Quick header inspection without needing the password
VlStatus vl_envelope_inspect(const wchar_t* file_path, VlEnvelopeHeader* out_hdr);

#endif // VORLOCK_ENVELOPE_H
