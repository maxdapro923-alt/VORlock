#ifndef VORLOCK_STREAM_IO_H
#define VORLOCK_STREAM_IO_H

#include "common.h"

typedef enum {
    VL_OP_ENCRYPT = 0,
    VL_OP_DECRYPT = 1,
    VL_OP_SHRED   = 2
} VlOpMode;

// Progress callback invoked every chunk; return false to abort/cancel the operation
typedef bool (*VlProgressCallback)(uint64_t bytes_done, uint64_t bytes_total, void* user_data);

typedef struct {
    const wchar_t*     input_path;
    const wchar_t*     output_path;     // If NULL, auto-appends or strips ".vlock"
    const wchar_t*     password;
    uint32_t           kdf_iterations;  // 0 = use VL_DEFAULT_ITERS
    bool               shred_original;  // Securely overwrite & delete source after encryption
    VlProgressCallback on_progress;
    void*              user_data;
} VlStreamJob;

// Encrypts input_path -> output_path in 64 KB streaming chunks using Envelope AES-256-GCM
VlStatus vl_stream_encrypt_file(const VlStreamJob* job);

// Decrypts .vlock file -> output_path in 64 KB chunks; deletes partial output if GCM tag fails
VlStatus vl_stream_decrypt_file(const VlStreamJob* job);

// 3-pass cryptographic random + zero overwrite before DeleteFileW
VlStatus vl_stream_shred_file(const wchar_t* file_path,
                              VlProgressCallback on_progress,
                              void* user_data);

// Builds default output path (adds ".vlock" when encrypting, removes ".vlock" when decrypting)
bool vl_stream_build_default_outpath(const wchar_t* in_path,
                                     VlOpMode mode,
                                     wchar_t* out_buf,
                                     size_t out_buf_chars);

#endif // VORLOCK_STREAM_IO_H
