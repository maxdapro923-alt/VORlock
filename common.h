#ifndef VORLOCK_COMMON_H
#define VORLOCK_COMMON_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdbool.h>

#define VORLOCK_APP_NAME     L"VORlock"
#define VORLOCK_VERSION_STR  L"1.0.0"
#define VORLOCK_MAGIC        "VLCK"
#define VORLOCK_MAGIC_LEN    4
#define VORLOCK_FORMAT_VER   1
#define VORLOCK_EXT          L".vlock"

// Cryptographic sizes (AES-256-GCM + PBKDF2-SHA256)
#define VL_KEY_SIZE          32      // 256-bit AES key
#define VL_NONCE_SIZE        12      // 96-bit GCM IV
#define VL_TAG_SIZE          16      // 128-bit GCM auth tag
#define VL_SALT_SIZE         16      // 128-bit PBKDF2 salt
#define VL_MAC_CTX_SIZE      256     // Internal BCrypt chaining buffer
#define VL_DEFAULT_ITERS     210000  // OWASP recommended PBKDF2-HMAC-SHA256 iterations
#define VL_CHUNK_SIZE        65536   // 64 KB streaming buffer

typedef enum {
    VL_OK = 0,
    VL_ERR_INVALID_ARG,
    VL_ERR_OUT_OF_MEMORY,
    VL_ERR_MEM_LOCK_FAILED,
    VL_ERR_CRYPTO_INIT,
    VL_ERR_CRYPTO_OP,
    VL_ERR_AUTH_FAILED,      // Wrong password or tampered file
    VL_ERR_BAD_FORMAT,       // Not a valid .vlock file
    VL_ERR_UNSUPPORTED_VER,
    VL_ERR_FILE_OPEN,
    VL_ERR_FILE_IO,
    VL_ERR_CANCELLED
} VlStatus;

const wchar_t* vl_status_str(VlStatus status);

#endif // VORLOCK_COMMON_H
