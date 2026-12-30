# VORlock

**VORlock** is a lightweight, Offline File encrypter and decrypter for ***Windows.***

---

## Features

* **Envelope Encryption:** Every file is encrypted with its own random 256-bit Data Encryption Key (DEK), which is wrapped using a 256-bit Key Encryption Key (KEK) derived from your master password via **PBKDF2-HMAC-SHA256**.
* **Instant Key Rotation (`Rotate Key`):** Change the master password on multi-gigabyte `.vlock` archives in milliseconds, the 32-byte DEK is re-wrapped without re-encrypting the file payload.
* **Authenticated Encryption (AEAD):** Uses **AES-256-GCM** with Additional Authenticated Data (AAD) binding header metadata, immediately detecting wrong passwords or tampered bytes before writing plaintext to disk.
* **Locked Physical RAM:** Allocates keys and passwords using `VirtualAlloc` + `VirtualLock` and wipes buffers with `SecureZeroMemory` so secrets never swap to `pagefile.sys`.
* **64 KB Streaming Engine:** Encrypts or decrypts multi-gigabyte files using ***low* RAM**
* **3-Pass Secure:** Optional cryptographic random, `0xFF`, and `0x00` overwrite of the original plaintext file after locking.


---

## Quick Start

### Desktop GUI
1. Launch `VORlock.exe` (no installation required—fully portable).
2. Drag and drop any file onto the window (or click **Browse**).
3. Enter a strong **Master Password** and click **Lock (.vlock)** or **Unlock**.

### Command-Line Interface (CLI)
```bat
:: Encrypt a file
VORlock.exe -e document.pdf -p "YourMasterPassword"

:: Encrypt and 3-pass shred the original file
VORlock.exe -e secret.xlsx -p "YourMasterPassword" --shred

:: Decrypt a .vlock archive
VORlock.exe -d document.pdf.vlock -p "YourMasterPassword"

:: Rotate master password in-place
VORlock.exe -r document.pdf.vlock -p "OldPassword" -n "NewPassword"
```

---

## Building from Source (Windows + MinGW-w64)

1. Install **MinGW-w64 (GCC)** and ensure `gcc` and `windres` are in your `PATH`.
2. Run the build script from the repository root:
   ```bat
   build.bat
   ```
3. The compiled executable will be generated at `build\VORlock.exe`.

---

## Security Architecture (`.vlock` Binary Format)

| Offset | Field | Size | Description |
| :--- | :--- | :--- | :--- |
| `0` | `magic` | 4 B | ASCII `"VLCK"` |
| `4` | `version` | 1 B | Format version (`1`) |
| `5` | `flags` | 1 B | Reserved flags |
| `6` | `reserved` | 2 B | Alignment padding (`0`) |
| `8` | `file_nonce` | 12 B | 96-bit CSPRNG nonce for file stream |
| `20` | `original_size` | 8 B | Original plaintext byte length |
| `28` | `kdf_iterations` | 4 B | PBKDF2-HMAC-SHA256 iteration count |
| `32` | `salt` | 16 B | 128-bit CSPRNG salt |
| `48` | `kek_nonce` | 12 B | 96-bit CSPRNG nonce for DEK wrapping |
| `60` | `wrapped_dek` | 32 B | AES-256-GCM encrypted DEK |
| `92` | `kek_tag` | 16 B | 128-bit GCM auth tag for KEK header + DEK |
| `108` | `file_tag` | 16 B | 128-bit GCM auth tag for immutable header + payload |
| `124` | `ciphertext` | *N* B | Encrypted file payload |

---

## License

Copyright (c) 2023-2026 **Bedashray Dutta**. Released under the [MIT License](LICENSE).
