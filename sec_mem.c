#include "sec_mem.h"

VlStatus vl_sec_alloc(VlSecBuf* buf, size_t size) {
    if (!buf || size == 0) return VL_ERR_INVALID_ARG;

    buf->ptr = NULL;
    buf->size = 0;
    buf->is_locked = false;

    void* mem = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) return VL_ERR_OUT_OF_MEMORY;

    SecureZeroMemory(mem, size);

    // Attempt to pin pages in physical RAM so Windows never writes keys to pagefile.sys
    if (VirtualLock(mem, size)) {
        buf->is_locked = true;
    }

    buf->ptr = mem;
    buf->size = size;
    return VL_OK;
}

void vl_sec_free(VlSecBuf* buf) {
    if (!buf || !buf->ptr) return;

    SecureZeroMemory(buf->ptr, buf->size);

    if (buf->is_locked) {
        VirtualUnlock(buf->ptr, buf->size);
    }

    VirtualFree(buf->ptr, 0, MEM_RELEASE);
    buf->ptr = NULL;
    buf->size = 0;
    buf->is_locked = false;
}

bool vl_sec_equal(const void* a, const void* b, size_t len) {
    if (!a || !b) return false;
    const volatile uint8_t* pa = (const volatile uint8_t*)a;
    const volatile uint8_t* pb = (const volatile uint8_t*)b;
    uint8_t diff = 0;

    for (size_t i = 0; i < len; i++) {
        diff |= (pa[i] ^ pb[i]);
    }
    return diff == 0;
}

VlStatus vl_sec_utf16_to_utf8(const wchar_t* wide_pass, VlSecBuf* out_utf8, size_t* out_len) {
    if (!wide_pass || !out_utf8 || !out_len) return VL_ERR_INVALID_ARG;

    int needed = WideCharToMultiByte(CP_UTF8, 0, wide_pass, -1, NULL, 0, NULL, NULL);
    if (needed <= 1) return VL_ERR_INVALID_ARG; // Empty password not allowed

    VlStatus st = vl_sec_alloc(out_utf8, (size_t)needed);
    if (st != VL_OK) return st;

    int written = WideCharToMultiByte(CP_UTF8, 0, wide_pass, -1, (char*)out_utf8->ptr, needed, NULL, NULL);
    if (written <= 1) {
        vl_sec_free(out_utf8);
        return VL_ERR_INVALID_ARG;
    }

    *out_len = (size_t)(written - 1); // Exclude null terminator from key derivation length
    return VL_OK;
}

const wchar_t* vl_status_str(VlStatus status) {
    switch (status) {
        case VL_OK:                  return L"Success";
        case VL_ERR_INVALID_ARG:     return L"Invalid input or empty password";
        case VL_ERR_OUT_OF_MEMORY:   return L"Out of memory";
        case VL_ERR_MEM_LOCK_FAILED: return L"Failed to lock secure memory";
        case VL_ERR_CRYPTO_INIT:     return L"Windows CNG cryptographic engine failed to initialize";
        case VL_ERR_CRYPTO_OP:       return L"Cryptographic operation failed";
        case VL_ERR_AUTH_FAILED:     return L"Authentication failed: Wrong password or file was modified";
        case VL_ERR_BAD_FORMAT:      return L"Invalid file: Not a VORlock (.vlock) archive";
        case VL_ERR_UNSUPPORTED_VER: return L"Unsupported .vlock format version";
        case VL_ERR_FILE_OPEN:       return L"Could not open file (check permissions or path)";
        case VL_ERR_FILE_IO:         return L"Disk read/write error";
        case VL_ERR_CANCELLED:       return L"Operation cancelled by user";
        default:                     return L"Unknown error";
    }
}
