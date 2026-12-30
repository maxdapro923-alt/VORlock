#ifndef VORLOCK_SEC_MEM_H
#define VORLOCK_SEC_MEM_H

#include "common.h"

typedef struct {
    void* ptr;
    size_t size;
    bool is_locked;
} VlSecBuf;

// Allocates page-aligned memory and locks it in physical RAM (prevents disk swap)
VlStatus vl_sec_alloc(VlSecBuf* buf, size_t size);

// Securely wipes memory with SecureZeroMemory, unlocks pages, and frees
void vl_sec_free(VlSecBuf* buf);

// Constant-time memory comparison (prevents timing side-channel leaks)
bool vl_sec_equal(const void* a, const void* b, size_t len);

// Safe UTF-16 password to UTF-8 conversion into a locked secure buffer
VlStatus vl_sec_utf16_to_utf8(const wchar_t* wide_pass, VlSecBuf* out_utf8, size_t* out_len);

#endif // VORLOCK_SEC_MEM_H
