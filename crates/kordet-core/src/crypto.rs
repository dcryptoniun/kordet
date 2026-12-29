//! Zero-knowledge streaming AEAD (`XChaCha20-Poly1305`) and `BLAKE3` Merkle tree integrity.

use crate::error::{KordetError, Result};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Length of an XChaCha20-Poly1305 encryption key in bytes (256-bit).
pub const KEY_LEN: usize = 32;
/// Length of an XChaCha20-Poly1305 authentication tag in bytes (128-bit).
pub const AEAD_TAG_LEN: usize = 16;
/// Length of an XChaCha20-Poly1305 nonce in bytes (192-bit).
pub const NONCE_LEN: usize = 24;

/// Zero-knowledge 256-bit encryption key, zeroized automatically on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EncryptionKey {
    bytes: [u8; KEY_LEN],
}

impl std::fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncryptionKey([REDACTED])")
    }
}

impl EncryptionKey {
    /// Generates a cryptographically secure random 256-bit key.
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        rand::fill(&mut bytes);
        Self { bytes }
    }

    /// Creates a key from raw bytes.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self { bytes }
    }

    /// Exposes the raw key bytes for cipher initialization or keychain storage.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }

    /// Encodes the key as unpadded base64url for placement inside a URL `#k=...` fragment.
    pub fn to_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.bytes)
    }

    /// Decodes a base64url key from a URL `#k=...` fragment.
    pub fn from_base64url(encoded: &str) -> Result<Self> {
        let raw = URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .map_err(|e| KordetError::Crypto(format!("invalid base64url key: {e}")))?;
        let bytes: [u8; KEY_LEN] = raw
            .try_into()
            .map_err(|_| KordetError::Crypto(format!("encryption key must be {KEY_LEN} bytes")))?;
        Ok(Self { bytes })
    }

    /// Derives a key from a passphrase and salt using Argon2id (memory-hard KDF).
    pub fn derive_from_passphrase(passphrase: &str, salt: &[u8]) -> Result<Self> {
        use argon2::Argon2;
        if salt.len() < 8 {
            return Err(KordetError::Crypto("salt must be at least 8 bytes".into()));
        }
        let mut out = [0u8; KEY_LEN];
        Argon2::default()
            .hash_password_into(passphrase.as_bytes(), salt, &mut out)
            .map_err(|e| KordetError::Crypto(format!("argon2id derivation failed: {e}")))?;
        Ok(Self { bytes: out })
    }
}

/// Derives a deterministic, unique 192-bit XChaCha20 nonce for `(transfer_id, part_number)`.
///
/// Using a keyed BLAKE3 derivation ensures that resuming/retrying a failed chunk upload
/// always uses the exact same `(key, nonce, plaintext)` tuple—preventing nonce reuse
/// across different parts without needing to store per-part nonces in the manifest.
pub fn derive_chunk_nonce(
    key: &EncryptionKey,
    transfer_id: &str,
    part_number: u32,
) -> [u8; NONCE_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(key.as_bytes());
    hasher.update(b"kordet-v1-chunk-nonce");
    hasher.update(transfer_id.as_bytes());
    hasher.update(&part_number.to_le_bytes());
    let hash = hasher.finalize();
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&hash.as_bytes()[..NONCE_LEN]);
    nonce
}

/// Builds the Associated Data (AAD) binding each chunk to its transfer and position.
fn chunk_aad(transfer_id: &str, part_number: u32, plaintext_len: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(transfer_id.len() + 24);
    aad.extend_from_slice(b"kordet-v1:");
    aad.extend_from_slice(transfer_id.as_bytes());
    aad.push(b':');
    aad.extend_from_slice(&part_number.to_le_bytes());
    aad.extend_from_slice(&plaintext_len.to_le_bytes());
    aad
}

/// Encrypts a single plaintext chunk with `XChaCha20-Poly1305`.
pub fn encrypt_chunk(
    key: &EncryptionKey,
    transfer_id: &str,
    part_number: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let nonce_bytes = derive_chunk_nonce(key, transfer_id, part_number);
    let nonce = XNonce::from(nonce_bytes);
    let aad = chunk_aad(transfer_id, part_number, plaintext.len() as u64);

    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| KordetError::Crypto(format!("chunk {part_number} encryption failed: {e}")))
}

/// Decrypts a single ciphertext chunk with `XChaCha20-Poly1305` and verifies AAD.
pub fn decrypt_chunk(
    key: &EncryptionKey,
    transfer_id: &str,
    part_number: u32,
    expected_plaintext_len: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let nonce_bytes = derive_chunk_nonce(key, transfer_id, part_number);
    let nonce = XNonce::from(nonce_bytes);
    let aad = chunk_aad(transfer_id, part_number, expected_plaintext_len);

    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|e| {
            KordetError::Crypto(format!(
                "chunk {part_number} decryption/auth failed (wrong key or tampered data): {e}"
            ))
        })
}

/// Computes the lowercase hex `BLAKE3` hash of a chunk (plaintext or ciphertext).
pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Computes a binary `BLAKE3` Merkle root over ordered chunk hex hashes.
///
/// Leaves are domain-separated (`0x00 || raw_hash`), internal nodes use (`0x01 || left || right`),
/// and an odd trailing node is promoted alongside itself to keep the tree balanced and deterministic.
pub fn compute_merkle_root(chunk_hashes_hex: &[String]) -> Result<String> {
    if chunk_hashes_hex.is_empty() {
        return Ok(blake3::hash(b"kordet-empty-merkle-tree")
            .to_hex()
            .to_string());
    }

    let mut level: Vec<[u8; 32]> = Vec::with_capacity(chunk_hashes_hex.len());
    for h in chunk_hashes_hex {
        let raw = hex::decode(h)
            .map_err(|e| KordetError::Crypto(format!("invalid chunk hash hex '{h}': {e}")))?;
        let digest: [u8; 32] = raw
            .try_into()
            .map_err(|_| KordetError::Crypto("chunk hash must be 32 bytes".into()))?;
        let mut leaf_hasher = blake3::Hasher::new();
        leaf_hasher.update(&[0x00]);
        leaf_hasher.update(&digest);
        level.push(*leaf_hasher.finalize().as_bytes());
    }

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                left
            };
            let mut node = blake3::Hasher::new();
            node.update(&[0x01]);
            node.update(&left);
            node.update(&right);
            next.push(*node.finalize().as_bytes());
            i += 2;
        }
        level = next;
    }

    Ok(hex::encode(level[0]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = EncryptionKey::generate();
        let encoded = key.to_base64url();
        let decoded = EncryptionKey::from_base64url(&encoded).unwrap();

        let pt = b"raw 8K cinema frame payload";
        let ct = encrypt_chunk(&key, "tx-123", 1, pt).unwrap();
        assert_eq!(ct.len(), pt.len() + AEAD_TAG_LEN);

        let recovered = decrypt_chunk(&decoded, "tx-123", 1, pt.len() as u64, &ct).unwrap();
        assert_eq!(recovered, pt);
    }

    #[test]
    fn test_chunk_swap_or_tamper_rejected() {
        let key = EncryptionKey::generate();
        let pt = b"secret footage";
        let mut ct = encrypt_chunk(&key, "tx-1", 1, pt).unwrap();

        // Wrong part number fails AAD verification.
        assert!(decrypt_chunk(&key, "tx-1", 2, pt.len() as u64, &ct).is_err());
        // Wrong transfer ID fails AAD verification.
        assert!(decrypt_chunk(&key, "tx-2", 1, pt.len() as u64, &ct).is_err());
        // Wrong key fails authentication.
        let other = EncryptionKey::generate();
        assert!(decrypt_chunk(&other, "tx-1", 1, pt.len() as u64, &ct).is_err());
        // Single flipped bit fails authentication.
        ct[0] ^= 0x01;
        assert!(decrypt_chunk(&key, "tx-1", 1, pt.len() as u64, &ct).is_err());
    }

    #[test]
    fn test_merkle_root_deterministic_and_sensitive() {
        let h1 = blake3_hex(b"part 1");
        let h2 = blake3_hex(b"part 2");
        let h3 = blake3_hex(b"part 3");

        let r1 = compute_merkle_root(&[h1.clone(), h2.clone(), h3.clone()]).unwrap();
        let r2 = compute_merkle_root(&[h1.clone(), h2.clone(), h3]).unwrap();
        assert_eq!(r1, r2);

        let r3 = compute_merkle_root(&[h2, h1]).unwrap();
        assert_ne!(r1, r3);
    }
}
