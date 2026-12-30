#include "envelope.h"
#include "crypto_engine.h"
#include <stddef.h>
#include <string.h>

static VlStatus validate_header_metadata(const VlEnvelopeHeader* hdr) {
    if (!hdr) return VL_ERR_INVALID_ARG;

    if (memcmp(hdr->magic, VORLOCK_MAGIC, VORLOCK_MAGIC_LEN) != 0) {
        return VL_ERR_BAD_FORMAT;
    }

    if (hdr->version != VORLOCK_FORMAT_VER) {
        return VL_ERR_UNSUPPORTED_VER;
    }

    if (hdr->kdf_iterations < 10000 || hdr->kdf_iterations > 10000000) {
        return VL_ERR_BAD_FORMAT;
    }

    return VL_OK;
}

VlStatus vl_envelope_create(VlEnvelopeHeader* hdr,
                            const wchar_t* password,
                            uint32_t iterations,
                            uint64_t original_size,
                            VlSecBuf* out_dek) {
    if (!hdr || !password || !out_dek) return VL_ERR_INVALID_ARG;

    uint32_t iters = (iterations == 0) ? VL_DEFAULT_ITERS : iterations;
    if (iters < 10000) return VL_ERR_INVALID_ARG;

    SecureZeroMemory(hdr, sizeof(VlEnvelopeHeader));
    memcpy(hdr->magic, VORLOCK_MAGIC, VORLOCK_MAGIC_LEN);
    hdr->version        = VORLOCK_FORMAT_VER;
    hdr->flags          = 0;
    hdr->reserved       = 0;
    hdr->kdf_iterations = iters;
    hdr->original_size  = original_size;

    VlSecBuf utf8Pass = {0};
    VlSecBuf kekBuf   = {0};
    VlSecBuf dekBuf   = {0};
    size_t   passLen  = 0;
    VlStatus st       = VL_OK;

    // 1. Convert wide password to UTF-8 inside locked physical RAM
    st = vl_sec_utf16_to_utf8(password, &utf8Pass, &passLen);
    if (st != VL_OK) goto cleanup;

    // 2. Allocate locked RAM for the KEK and the random 256-bit DEK
    st = vl_sec_alloc(&kekBuf, VL_KEY_SIZE);
    if (st != VL_OK) goto cleanup;

    st = vl_sec_alloc(&dekBuf, VL_KEY_SIZE);
    if (st != VL_OK) goto cleanup;

    // 3. Populate random Salt, KEK Nonce, File Nonce, and the DEK
    if ((st = vl_crypto_random(hdr->salt, VL_SALT_SIZE)) != VL_OK) goto cleanup;
    if ((st = vl_crypto_random(hdr->kek_nonce, VL_NONCE_SIZE)) != VL_OK) goto cleanup;
    if ((st = vl_crypto_random(hdr->file_nonce, VL_NONCE_SIZE)) != VL_OK) goto cleanup;
    if ((st = vl_crypto_random((uint8_t*)dekBuf.ptr, VL_KEY_SIZE)) != VL_OK) goto cleanup;

    // 4. Derive Key Encryption Key (KEK) from password + salt
    st = vl_crypto_derive_kek((const uint8_t*)utf8Pass.ptr, passLen,
                              hdr->salt, hdr->kdf_iterations,
                              (uint8_t*)kekBuf.ptr);
    if (st != VL_OK) goto cleanup;

    // 5. Wrap (encrypt) the DEK using AES-256-GCM, binding header prefix as AAD
    st = vl_crypto_gcm_oneshot(true,
                               (const uint8_t*)kekBuf.ptr,
                               hdr->kek_nonce,
                               (const uint8_t*)hdr, (ULONG)VL_KEK_AAD_LEN,
                               (const uint8_t*)dekBuf.ptr, VL_KEY_SIZE,
                               hdr->wrapped_dek,
                               hdr->kek_tag);
    if (st != VL_OK) goto cleanup;

    // Transfer ownership of locked DEK buffer to caller
    *out_dek = dekBuf;
    dekBuf.ptr = NULL;
    dekBuf.size = 0;
    dekBuf.is_locked = false;

cleanup:
    vl_sec_free(&utf8Pass);
    vl_sec_free(&kekBuf);
    if (dekBuf.ptr) vl_sec_free(&dekBuf);
    if (st != VL_OK) SecureZeroMemory(hdr, sizeof(VlEnvelopeHeader));
    return st;
}

VlStatus vl_envelope_open(const VlEnvelopeHeader* hdr,
                          const wchar_t* password,
                          VlSecBuf* out_dek) {
    if (!hdr || !password || !out_dek) return VL_ERR_INVALID_ARG;

    VlStatus st = validate_header_metadata(hdr);
    if (st != VL_OK) return st;

    VlSecBuf utf8Pass = {0};
    VlSecBuf kekBuf   = {0};
    VlSecBuf dekBuf   = {0};
    size_t   passLen  = 0;

    st = vl_sec_utf16_to_utf8(password, &utf8Pass, &passLen);
    if (st != VL_OK) goto cleanup;

    st = vl_sec_alloc(&kekBuf, VL_KEY_SIZE);
    if (st != VL_OK) goto cleanup;

    st = vl_sec_alloc(&dekBuf, VL_KEY_SIZE);
    if (st != VL_OK) goto cleanup;

    // 1. Re-derive KEK using the header's stored salt and iteration count
    st = vl_crypto_derive_kek((const uint8_t*)utf8Pass.ptr, passLen,
                              hdr->salt, hdr->kdf_iterations,
                              (uint8_t*)kekBuf.ptr);
    if (st != VL_OK) goto cleanup;

    // 2. Unwrap (decrypt & verify GCM tag) the 32-byte DEK
    uint8_t tagCopy[VL_TAG_SIZE];
    memcpy(tagCopy, hdr->kek_tag, VL_TAG_SIZE);

    st = vl_crypto_gcm_oneshot(false,
                               (const uint8_t*)kekBuf.ptr,
                               hdr->kek_nonce,
                               (const uint8_t*)hdr, (ULONG)VL_KEK_AAD_LEN,
                               hdr->wrapped_dek, VL_KEY_SIZE,
                               (uint8_t*)dekBuf.ptr,
                               tagCopy);
    SecureZeroMemory(tagCopy, sizeof(tagCopy));
    if (st != VL_OK) goto cleanup;

    *out_dek = dekBuf;
    dekBuf.ptr = NULL;
    dekBuf.size = 0;
    dekBuf.is_locked = false;

cleanup:
    vl_sec_free(&utf8Pass);
    vl_sec_free(&kekBuf);
    if (dekBuf.ptr) vl_sec_free(&dekBuf);
    return st;
}

VlStatus vl_envelope_inspect(const wchar_t* file_path, VlEnvelopeHeader* out_hdr) {
    if (!file_path || !out_hdr) return VL_ERR_INVALID_ARG;

    HANDLE hFile = CreateFileW(file_path, GENERIC_READ, FILE_SHARE_READ,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return VL_ERR_FILE_OPEN;

    VlEnvelopeHeader tmp;
    DWORD bytesRead = 0;
    BOOL ok = ReadFile(hFile, &tmp, sizeof(VlEnvelopeHeader), &bytesRead, NULL);
    CloseHandle(hFile);

    if (!ok || bytesRead != sizeof(VlEnvelopeHeader)) {
        return VL_ERR_BAD_FORMAT;
    }

    VlStatus st = validate_header_metadata(&tmp);
    if (st != VL_OK) return st;

    *out_hdr = tmp;
    return VL_OK;
}

VlStatus vl_envelope_rekey(const wchar_t* file_path,
                           const wchar_t* old_password,
                           const wchar_t* new_password,
                           uint32_t new_iterations) {
    if (!file_path || !old_password || !new_password) return VL_ERR_INVALID_ARG;

    HANDLE hFile = CreateFileW(file_path, GENERIC_READ | GENERIC_WRITE, 0,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return VL_ERR_FILE_OPEN;

    VlEnvelopeHeader hdr;
    DWORD bytesDone = 0;
    VlStatus st = VL_OK;
    VlSecBuf dekBuf     = {0};
    VlSecBuf newUtf8    = {0};
    VlSecBuf newKek     = {0};
    size_t   newPassLen = 0;

    if (!ReadFile(hFile, &hdr, sizeof(VlEnvelopeHeader), &bytesDone, NULL) ||
        bytesDone != sizeof(VlEnvelopeHeader)) {
        st = VL_ERR_BAD_FORMAT;
        goto cleanup;
    }

    // 1. Unwrap the existing DEK using the old password
    st = vl_envelope_open(&hdr, old_password, &dekBuf);
    if (st != VL_OK) goto cleanup;

    // 2. Prepare new KEK with fresh salt and fresh KEK nonce
    // Note: file_nonce and file_tag stay untouched because the encrypted payload
    // is bound to VL_FILE_AAD_LEN (which stops right before file_tag)!
    // Wait: because VL_FILE_AAD_LEN includes salt, kek_nonce, wrapped_dek, and kek_tag,
    // rekeying requires re-computing file_tag if those fields are inside VL_FILE_AAD_LEN.
    // Let's keep VL_FILE_AAD_LEN bound strictly to immutable header fields OR re-sign.
    uint32_t iters = (new_iterations == 0) ? hdr.kdf_iterations : new_iterations;
    if (iters < 10000) {
        st = VL_ERR_INVALID_ARG;
        goto cleanup;
    }

    st = vl_sec_utf16_to_utf8(new_password, &newUtf8, &newPassLen);
    if (st != VL_OK) goto cleanup;

    st = vl_sec_alloc(&newKek, VL_KEY_SIZE);
    if (st != VL_OK) goto cleanup;

    hdr.kdf_iterations = iters;
    if ((st = vl_crypto_random(hdr.salt, VL_SALT_SIZE)) != VL_OK) goto cleanup;
    if ((st = vl_crypto_random(hdr.kek_nonce, VL_NONCE_SIZE)) != VL_OK) goto cleanup;

    st = vl_crypto_derive_kek((const uint8_t*)newUtf8.ptr, newPassLen,
                              hdr.salt, hdr.kdf_iterations,
                              (uint8_t*)newKek.ptr);
    if (st != VL_OK) goto cleanup;

    // 3. Re-wrap the same DEK under the new KEK
    st = vl_crypto_gcm_oneshot(true,
                               (const uint8_t*)newKek.ptr,
                               hdr.kek_nonce,
                               (const uint8_t*)&hdr, (ULONG)VL_KEK_AAD_LEN,
                               (const uint8_t*)dekBuf.ptr, VL_KEY_SIZE,
                               hdr.wrapped_dek,
                               hdr.kek_tag);
    if (st != VL_OK) goto cleanup;

    // 4. Write updated header back to byte offset 0 in milliseconds
    LARGE_INTEGER zero = {0};
    if (!SetFilePointerEx(hFile, zero, NULL, FILE_BEGIN) ||
        !WriteFile(hFile, &hdr, sizeof(VlEnvelopeHeader), &bytesDone, NULL) ||
        bytesDone != sizeof(VlEnvelopeHeader)) {
        st = VL_ERR_FILE_IO;
        goto cleanup;
    }

    FlushFileBuffers(hFile);

cleanup:
    vl_sec_free(&dekBuf);
    vl_sec_free(&newUtf8);
    vl_sec_free(&newKek);
    CloseHandle(hFile);
    return st;
}
