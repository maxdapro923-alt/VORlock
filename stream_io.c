#include "stream_io.h"
#include "envelope.h"
#include "crypto_engine.h"
#include "sec_mem.h"
#include <stddef.h>
#include <string.h>
#include <wchar.h>

static bool get_file_size_u64(HANDLE hFile, uint64_t* out_size) {
    LARGE_INTEGER li;
    if (!GetFileSizeEx(hFile, &li) || li.QuadPart < 0) return false;
    *out_size = (uint64_t)li.QuadPart;
    return true;
}

bool vl_stream_build_default_outpath(const wchar_t* in_path,
                                     VlOpMode mode,
                                     wchar_t* out_buf,
                                     size_t out_buf_chars) {
    if (!in_path || !out_buf || out_buf_chars == 0) return false;

    size_t inLen  = wcslen(in_path);
    size_t extLen = wcslen(VORLOCK_EXT);

    if (mode == VL_OP_ENCRYPT) {
        if (inLen + extLen + 1 > out_buf_chars) return false;
        wcscpy_s(out_buf, out_buf_chars, in_path);
        wcscat_s(out_buf, out_buf_chars, VORLOCK_EXT);
        return true;
    }

    if (mode == VL_OP_DECRYPT) {
        if (inLen > extLen && _wcsicmp(in_path + (inLen - extLen), VORLOCK_EXT) == 0) {
            size_t baseLen = inLen - extLen;
            if (baseLen + 1 > out_buf_chars) return false;
            wcsncpy_s(out_buf, out_buf_chars, in_path, baseLen);
            out_buf[baseLen] = L'\0';
            return true;
        } else {
            const wchar_t* fallback = L".decrypted";
            if (inLen + wcslen(fallback) + 1 > out_buf_chars) return false;
            wcscpy_s(out_buf, out_buf_chars, in_path);
            wcscat_s(out_buf, out_buf_chars, fallback);
            return true;
        }
    }

    return false;
}

VlStatus vl_stream_shred_file(const wchar_t* file_path,
                              VlProgressCallback on_progress,
                              void* user_data) {
    if (!file_path) return VL_ERR_INVALID_ARG;

    DWORD attrs = GetFileAttributesW(file_path);
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY)) {
        SetFileAttributesW(file_path, attrs & ~FILE_ATTRIBUTE_READONLY);
    }

    HANDLE hFile = CreateFileW(file_path,
                               GENERIC_WRITE,
                               0,
                               NULL,
                               OPEN_EXISTING,
                               FILE_FLAG_WRITE_THROUGH | FILE_FLAG_SEQUENTIAL_SCAN,
                               NULL);
    if (hFile == INVALID_HANDLE_VALUE) return VL_ERR_FILE_OPEN;

    uint64_t fileSize = 0;
    if (!get_file_size_u64(hFile, &fileSize)) {
        CloseHandle(hFile);
        return VL_ERR_FILE_IO;
    }

    uint8_t* wipeBuf = (uint8_t*)VirtualAlloc(NULL, VL_CHUNK_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!wipeBuf) {
        CloseHandle(hFile);
        return VL_ERR_OUT_OF_MEMORY;
    }

    VlStatus st = VL_OK;
    const uint64_t totalWork = fileSize * 3;
    uint64_t doneWork = 0;

    for (int pass = 0; pass < 3; pass++) {
        LARGE_INTEGER zero = {0};
        if (!SetFilePointerEx(hFile, zero, NULL, FILE_BEGIN)) {
            st = VL_ERR_FILE_IO;
            break;
        }

        if (pass == 1) {
            memset(wipeBuf, 0xFF, VL_CHUNK_SIZE);
        } else if (pass == 2) {
            SecureZeroMemory(wipeBuf, VL_CHUNK_SIZE);
        }

        uint64_t remaining = fileSize;
        while (remaining > 0) {
            ULONG chunk = (remaining > VL_CHUNK_SIZE) ? VL_CHUNK_SIZE : (ULONG)remaining;

            if (pass == 0) {
                if ((st = vl_crypto_random(wipeBuf, chunk)) != VL_OK) break;
            }

            DWORD written = 0;
            if (!WriteFile(hFile, wipeBuf, chunk, &written, NULL) || written != chunk) {
                st = VL_ERR_FILE_IO;
                break;
            }

            remaining -= chunk;
            doneWork  += chunk;

            if (on_progress && !on_progress(doneWork, totalWork, user_data)) {
                st = VL_ERR_CANCELLED;
                break;
            }
        }

        if (st != VL_OK) break;
        FlushFileBuffers(hFile);
    }

    SecureZeroMemory(wipeBuf, VL_CHUNK_SIZE);
    VirtualFree(wipeBuf, 0, MEM_RELEASE);
    CloseHandle(hFile);

    if (st == VL_OK) {
        if (!DeleteFileW(file_path)) {
            return VL_ERR_FILE_IO;
        }
    }

    return st;
}

VlStatus vl_stream_encrypt_file(const VlStreamJob* job) {
    if (!job || !job->input_path || !job->password) return VL_ERR_INVALID_ARG;

    wchar_t finalOut[MAX_PATH * 2];
    if (job->output_path && job->output_path[0] != L'\0') {
        wcscpy_s(finalOut, _countof(finalOut), job->output_path);
    } else if (!vl_stream_build_default_outpath(job->input_path, VL_OP_ENCRYPT, finalOut, _countof(finalOut))) {
        return VL_ERR_INVALID_ARG;
    }

    wchar_t tempOut[MAX_PATH * 2];
    swprintf_s(tempOut, _countof(tempOut), L"%s.vlpart", finalOut);

    HANDLE hIn = CreateFileW(job->input_path,
                             GENERIC_READ,
                             FILE_SHARE_READ,
                             NULL,
                             OPEN_EXISTING,
                             FILE_FLAG_SEQUENTIAL_SCAN,
                             NULL);
    if (hIn == INVALID_HANDLE_VALUE) return VL_ERR_FILE_OPEN;

    uint64_t fileSize = 0;
    if (!get_file_size_u64(hIn, &fileSize)) {
        CloseHandle(hIn);
        return VL_ERR_FILE_IO;
    }

    HANDLE hOut = CreateFileW(tempOut,
                              GENERIC_WRITE,
                              0,
                              NULL,
                              CREATE_ALWAYS,
                              FILE_FLAG_SEQUENTIAL_SCAN,
                              NULL);
    if (hOut == INVALID_HANDLE_VALUE) {
        CloseHandle(hIn);
        return VL_ERR_FILE_OPEN;
    }

    VlStatus st       = VL_OK;
    VlSecBuf dekBuf   = {0};
    VlGcmStream gcm   = {0};
    uint8_t* inChunk  = NULL;
    uint8_t* outChunk = NULL;
    VlEnvelopeHeader hdr;

    inChunk  = (uint8_t*)VirtualAlloc(NULL, VL_CHUNK_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    outChunk = (uint8_t*)VirtualAlloc(NULL, VL_CHUNK_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!inChunk || !outChunk) {
        st = VL_ERR_OUT_OF_MEMORY;
        goto cleanup;
    }

    // 1. Generate random DEK and wrap it with password-derived KEK
    st = vl_envelope_create(&hdr, job->password, job->kdf_iterations, fileSize, &dekBuf);
    if (st != VL_OK) goto cleanup;

    // 2. Write placeholder envelope header (file_tag will be updated after streaming)
    DWORD bytesDone = 0;
    if (!WriteFile(hOut, &hdr, sizeof(VlEnvelopeHeader), &bytesDone, NULL) ||
        bytesDone != sizeof(VlEnvelopeHeader)) {
        st = VL_ERR_FILE_IO;
        goto cleanup;
    }

    // 3. Initialize streaming AES-256-GCM with immutable header fields as AAD
    st = vl_gcm_stream_init(&gcm, true,
                            (const uint8_t*)dekBuf.ptr,
                            hdr.file_nonce,
                            (const uint8_t*)&hdr,
                            (ULONG)VL_FILE_AAD_LEN);
    if (st != VL_OK) goto cleanup;

    // 4. Stream full 64 KB chunks; pass the final partial/empty chunk into final()
    uint64_t totalRead = 0;
    while (true) {
        DWORD readNow = 0;
        if (!ReadFile(hIn, inChunk, VL_CHUNK_SIZE, &readNow, NULL)) {
            st = VL_ERR_FILE_IO;
            goto cleanup;
        }

        if (readNow < VL_CHUNK_SIZE) {
            st = vl_gcm_stream_final(&gcm, inChunk, readNow, outChunk, hdr.file_tag);
            if (st != VL_OK) goto cleanup;

            if (readNow > 0) {
                DWORD writtenNow = 0;
                if (!WriteFile(hOut, outChunk, readNow, &writtenNow, NULL) || writtenNow != readNow) {
                    st = VL_ERR_FILE_IO;
                    goto cleanup;
                }
                totalRead += readNow;
                if (job->on_progress && !job->on_progress(totalRead, fileSize, job->user_data)) {
                    st = VL_ERR_CANCELLED;
                    goto cleanup;
                }
            }
            break;
        }

        st = vl_gcm_stream_update(&gcm, inChunk, readNow, outChunk);
        if (st != VL_OK) goto cleanup;

        DWORD writtenNow = 0;
        if (!WriteFile(hOut, outChunk, readNow, &writtenNow, NULL) || writtenNow != readNow) {
            st = VL_ERR_FILE_IO;
            goto cleanup;
        }

        totalRead += readNow;
        if (job->on_progress && !job->on_progress(totalRead, fileSize, job->user_data)) {
            st = VL_ERR_CANCELLED;
            goto cleanup;
        }
    }

    // 5. Seek back to file start and write the finalized header with file_tag
    LARGE_INTEGER zero = {0};
    if (!SetFilePointerEx(hOut, zero, NULL, FILE_BEGIN) ||
        !WriteFile(hOut, &hdr, sizeof(VlEnvelopeHeader), &bytesDone, NULL) ||
        bytesDone != sizeof(VlEnvelopeHeader)) {
        st = VL_ERR_FILE_IO;
        goto cleanup;
    }

    FlushFileBuffers(hOut);

cleanup:
    vl_gcm_stream_cleanup(&gcm);
    vl_sec_free(&dekBuf);
    SecureZeroMemory(&hdr, sizeof(hdr));

    if (inChunk) {
        SecureZeroMemory(inChunk, VL_CHUNK_SIZE);
        VirtualFree(inChunk, 0, MEM_RELEASE);
    }
    if (outChunk) {
        SecureZeroMemory(outChunk, VL_CHUNK_SIZE);
        VirtualFree(outChunk, 0, MEM_RELEASE);
    }

    CloseHandle(hIn);
    CloseHandle(hOut);

    if (st == VL_OK) {
        if (!MoveFileExW(tempOut, finalOut, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            DeleteFileW(tempOut);
            return VL_ERR_FILE_IO;
        }
        if (job->shred_original) {
            vl_stream_shred_file(job->input_path, NULL, NULL);
        }
    } else {
        DeleteFileW(tempOut);
    }

    return st;
}
VlStatus vl_stream_decrypt_file(const VlStreamJob* job) {
    if (!job || !job->input_path || !job->password) return VL_ERR_INVALID_ARG;

    wchar_t finalOut[MAX_PATH * 2];
    if (job->output_path && job->output_path[0] != L'\0') {
        wcscpy_s(finalOut, _countof(finalOut), job->output_path);
    } else if (!vl_stream_build_default_outpath(job->input_path, VL_OP_DECRYPT, finalOut, _countof(finalOut))) {
        return VL_ERR_INVALID_ARG;
    }

    wchar_t tempOut[MAX_PATH * 2];
    swprintf_s(tempOut, _countof(tempOut), L"%s.vlpart", finalOut);

    HANDLE hIn = CreateFileW(job->input_path,
                             GENERIC_READ,
                             FILE_SHARE_READ,
                             NULL,
                             OPEN_EXISTING,
                             FILE_FLAG_SEQUENTIAL_SCAN,
                             NULL);
    if (hIn == INVALID_HANDLE_VALUE) return VL_ERR_FILE_OPEN;

    uint64_t totalFileSize = 0;
    if (!get_file_size_u64(hIn, &totalFileSize) || totalFileSize < sizeof(VlEnvelopeHeader)) {
        CloseHandle(hIn);
        return VL_ERR_BAD_FORMAT;
    }

    VlEnvelopeHeader hdr;
    DWORD bytesRead = 0;
    if (!ReadFile(hIn, &hdr, sizeof(VlEnvelopeHeader), &bytesRead, NULL) ||
        bytesRead != sizeof(VlEnvelopeHeader)) {
        CloseHandle(hIn);
        return VL_ERR_BAD_FORMAT;
    }

    uint64_t cipherSize = totalFileSize - sizeof(VlEnvelopeHeader);
    if (cipherSize != hdr.original_size) {
        CloseHandle(hIn);
        return VL_ERR_BAD_FORMAT;
    }

    // 1. Unwrap DEK first (immediately detects wrong password before creating output file)
    VlSecBuf dekBuf = {0};
    VlStatus st = vl_envelope_open(&hdr, job->password, &dekBuf);
    if (st != VL_OK) {
        CloseHandle(hIn);
        return st;
    }

    HANDLE hOut = CreateFileW(tempOut,
                              GENERIC_WRITE,
                              0,
                              NULL,
                              CREATE_ALWAYS,
                              FILE_FLAG_SEQUENTIAL_SCAN,
                              NULL);
    if (hOut == INVALID_HANDLE_VALUE) {
        vl_sec_free(&dekBuf);
        CloseHandle(hIn);
        return VL_ERR_FILE_OPEN;
    }

    VlGcmStream gcm   = {0};
    uint8_t* inChunk  = (uint8_t*)VirtualAlloc(NULL, VL_CHUNK_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint8_t* outChunk = (uint8_t*)VirtualAlloc(NULL, VL_CHUNK_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!inChunk || !outChunk) {
        st = VL_ERR_OUT_OF_MEMORY;
        goto cleanup;
    }

    // 2. Initialize streaming AES-256-GCM decryption
    st = vl_gcm_stream_init(&gcm, false,
                            (const uint8_t*)dekBuf.ptr,
                            hdr.file_nonce,
                            (const uint8_t*)&hdr,
                            (ULONG)VL_FILE_AAD_LEN);
    if (st != VL_OK) goto cleanup;

    // 3. Stream-decrypt full 64 KB chunks; pass the final chunk into final()
    uint64_t totalDone = 0;
    while (true) {
        uint64_t rem = cipherSize - totalDone;
        ULONG toRead = (rem > VL_CHUNK_SIZE) ? VL_CHUNK_SIZE : (ULONG)rem;

        DWORD readNow = 0;
        if (toRead > 0) {
            if (!ReadFile(hIn, inChunk, toRead, &readNow, NULL) || readNow != toRead) {
                st = VL_ERR_FILE_IO;
                goto cleanup;
            }
        }

        if (readNow < VL_CHUNK_SIZE) {
            st = vl_gcm_stream_final(&gcm, inChunk, readNow, outChunk, hdr.file_tag);
            if (st != VL_OK) goto cleanup;

            if (readNow > 0) {
                DWORD writtenNow = 0;
                if (!WriteFile(hOut, outChunk, readNow, &writtenNow, NULL) || writtenNow != readNow) {
                    st = VL_ERR_FILE_IO;
                    goto cleanup;
                }
                totalDone += readNow;
                if (job->on_progress && !job->on_progress(totalDone, cipherSize, job->user_data)) {
                    st = VL_ERR_CANCELLED;
                    goto cleanup;
                }
            }
            break;
        }

        st = vl_gcm_stream_update(&gcm, inChunk, readNow, outChunk);
        if (st != VL_OK) goto cleanup;

        DWORD writtenNow = 0;
        if (!WriteFile(hOut, outChunk, readNow, &writtenNow, NULL) || writtenNow != readNow) {
            st = VL_ERR_FILE_IO;
            goto cleanup;
        }

        totalDone += readNow;
        if (job->on_progress && !job->on_progress(totalDone, cipherSize, job->user_data)) {
            st = VL_ERR_CANCELLED;
            goto cleanup;
        }
    }

    FlushFileBuffers(hOut);

cleanup:
    vl_gcm_stream_cleanup(&gcm);
    vl_sec_free(&dekBuf);
    SecureZeroMemory(&hdr, sizeof(hdr));

    if (inChunk) {
        SecureZeroMemory(inChunk, VL_CHUNK_SIZE);
        VirtualFree(inChunk, 0, MEM_RELEASE);
    }
    if (outChunk) {
        SecureZeroMemory(outChunk, VL_CHUNK_SIZE);
        VirtualFree(outChunk, 0, MEM_RELEASE);
    }

    CloseHandle(hIn);
    CloseHandle(hOut);

    if (st == VL_OK) {
        if (!MoveFileExW(tempOut, finalOut, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            DeleteFileW(tempOut);
            return VL_ERR_FILE_IO;
        }
    } else {
        DeleteFileW(tempOut);
    }

    return st;
}
