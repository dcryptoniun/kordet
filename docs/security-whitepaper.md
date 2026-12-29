# Kordet Architecture & Security Whitepaper

## 1. Control Plane vs. Data Plane

Kordet separates metadata/coordination (**Control Plane**) from raw multi-terabyte byte streaming (**Data Plane**). Client disks stream directly to Cloudflare R2 or S3-compatible storage via parallel HTTP/2 multipart uploads and HTTP `Range` downloads.

## 2. Dynamic Multipart Chunking (2 TB+ Transfers)

Cloudflare R2 and S3 enforce a hard **10,000-part limit** with uniform part sizes (all parts except the final part must match). `kordet-core::chunker` dynamically selects chunk sizes:

| Payload Size | Chunk Size | Approximate Parts (at upper bound) |
|---|---|---|
| `< 50 GB` | `32 MiB` | ~1,500 |
| `50 GB – 500 GB` | `128 MiB` | ~3,700 |
| `500 GB – 2.5 TB` | `256 MiB` | ~9,300 (~8,000 for 2 TB) |
| `2.5 TB – 4.9 TB` | `512 MiB` | ~9,100 |

## 3. Zero-Temp-Disk Virtual Tar Streaming

Dropping a directory with 200,000 tiny files streams a **deterministic uncompressed POSIX `.tar` archive** directly into fixed-size chunk buffers with bounded channel backpressure:

- Zero temporary disk space required.
- Sorted relative POSIX paths guarantee identical byte offsets on resume.
- Safe extraction rejects `..`, absolute paths, root prefixes, and symlinks to prevent archive traversal attacks.

## 4. Zero-Knowledge End-to-End Encryption

- **Cipher:** `XChaCha20-Poly1305` (192-bit nonce, 256-bit key, 128-bit Poly1305 tag).
- **Nonce Derivation:** Deterministic per-chunk nonce derived via keyed `BLAKE3("kordet-v1-chunk-nonce" || transfer_id || part_number)`. Retrying or resuming a failed part reuses the exact same `(key, nonce, plaintext)` tuple and never collides with other parts.
- **Associated Data (AAD):** `"kordet-v1:" || transfer_id || ":" || part_number || plaintext_len`. Prevents chunk reordering, swapping across transfers, or truncation.
- **Key Delivery:** Base64url-encoded 256-bit key placed strictly in the URL `#fragment`:
  ```text
  https://dl.kordet.app/t/<transfer-id>#k=<base64url_256bit_key>
  ```
  HTTP clients and browsers never transmit `#fragment` values to servers, proxies, or logs.

## 5. Integrity Verification (`BLAKE3` Merkle Tree)

1. Each uploaded part stores both its **plaintext** `BLAKE3` digest and **wire (ciphertext)** `BLAKE3` digest in `manifest.json`.
2. A binary domain-separated `BLAKE3` Merkle tree root is computed across ordered plaintext chunk hashes (`0x00 || leaf`, `0x01 || left || right`).
3. On download, each chunk is hashed before and after decryption. Any corrupted chunk triggers an automatic single-chunk re-fetch without restarting the full transfer.
4. Once all chunks finish, the complete Merkle root is recomputed and checked against the manifest before final rename or extraction.

## 6. Storage Hygiene & Credential Protection

- **Rolling Presigned URLs:** Signed in batches of 16 parts with 30-minute TTLs so multi-day 2 TB uploads never expire mid-flight.
- **Standard Storage Only:** Sends `x-amz-storage-class: STANDARD` to avoid Infrequent Access 30-day minimum billing penalties.
- **OS Keychain:** Credentials are stored via native OS keychains (`mayank.kordet` namespace) with a `0600` file fallback solely for headless environments without a secret-service daemon.
- **Memory Zeroization:** `EncryptionKey` derives `Zeroize` + `ZeroizeOnDrop`.

## 7. Threat Model Summary

| Threat | Mitigation |
|---|---|
| Compromised storage bucket / rogue operator | Data stored as `XChaCha20-Poly1305` ciphertext; key never leaves sender/receiver `#fragment`. |
| Compromised receiver portal server | Portal serves static HTML with `Referrer-Policy: no-referrer`; never sees `#k=`. |
| Silent bit-rot or corrupted HTTP range | Per-chunk wire + plaintext `BLAKE3` verification + Merkle root + automatic single-chunk retry. |
| Malicious tar archive extraction | `extract_tar_safe` rejects traversal, root paths, and skips symlinks. |
| Surprise orphan R2 bills | 48-hour incomplete multipart abort lifecycle rule + 7-day auto-expiry + `kordet purge`. |
