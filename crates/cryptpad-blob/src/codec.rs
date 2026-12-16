//! Chunked `XSalsa20-Poly1305` encryption and decryption for `CryptPad` binary blobs.

use core::fmt;

use crypto_secretbox::aead::{Aead as _, KeyInit as _};
use crypto_secretbox::{Nonce, XSalsa20Poly1305};

use crate::error::BlobError;
use crate::nonce::ChunkNonce;

/// Plaintext chunk size in bytes (128 KiB).
pub const PLAIN_CHUNK_LEN: usize = 131_072;

/// Ciphertext chunk size in bytes (`131_072` plaintext bytes + 16-byte `Poly1305` tag).
pub const CIPHER_CHUNK_LEN: usize = 131_088;

/// Maximum byte length of the encrypted metadata box (`u16::MAX`).
pub const MAX_METADATA_BOX_LEN: usize = 65_535;

const POLY1305_TAG_LEN: usize = 16;
const METADATA_PREFIX_LEN: usize = 2;

/// Decrypted `CryptPad` binary blob returned by [`decrypt_blob`].
///
/// Implements a redacted [`fmt::Debug`] so decrypted metadata and file bytes are not leaked
/// in debug logs.
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptedBlob {
    /// Decrypted JSON metadata object (for example `{"name": "...", "type": "..."}`).
    pub metadata: serde_json::Value,
    /// Decrypted raw file content bytes.
    pub content: Vec<u8>,
}

impl fmt::Debug for DecryptedBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedBlob")
            .field("metadata", &"[REDACTED]")
            .field("content", &"[REDACTED]")
            .finish()
    }
}

/// Computes the total encrypted byte length of a `CryptPad` blob.
///
/// Accounts for the 2-byte big-endian metadata length prefix, the `Poly1305`-tagged metadata box,
/// and `ceil(plain_bytes / PLAIN_CHUNK_LEN)` encrypted data chunks (0 chunks when
/// `plain_bytes == 0`).
#[must_use]
pub const fn compute_encrypted_size(plain_bytes: usize, meta_json_bytes: usize) -> usize {
    let num_chunks = plain_bytes.div_ceil(PLAIN_CHUNK_LEN);
    METADATA_PREFIX_LEN
        .saturating_add(meta_json_bytes)
        .saturating_add(POLY1305_TAG_LEN)
        .saturating_add(plain_bytes)
        .saturating_add(num_chunks.saturating_mul(POLY1305_TAG_LEN))
}

/// Encrypts `metadata` and `plaintext` into upload-ready `CryptPad` blob pieces.
///
/// Returns `[prefix || metadata_box, chunk_0_box, chunk_1_box, ...]`, where `prefix` is the
/// 2-byte big-endian length of `metadata_box`. Metadata is encrypted with nonce `0`, and each
/// 128 KiB plaintext chunk `i` is encrypted with nonce `i + 1`.
///
/// # Errors
///
/// Returns [`BlobError::InvalidMetadataJson`] if `metadata` cannot be serialized to JSON,
/// [`BlobError::MetadataTooLarge`] if the encrypted metadata box exceeds
/// [`MAX_METADATA_BOX_LEN`], [`BlobError::NonceOverflow`] if the 192-bit chunk nonce overflows,
/// or [`BlobError::EncryptionFailed`] if `XSalsa20Poly1305` encryption fails.
pub fn encrypt_blob_chunks(
    plaintext: &[u8],
    metadata: &serde_json::Value,
    key: &[u8; 32],
) -> Result<Vec<Vec<u8>>, BlobError> {
    let meta_bytes = serde_json::to_vec(metadata)
        .map_err(|err| BlobError::InvalidMetadataJson(err.to_string()))?;
    let meta_box_len = meta_bytes.len().saturating_add(POLY1305_TAG_LEN);
    if meta_box_len > MAX_METADATA_BOX_LEN {
        return Err(BlobError::MetadataTooLarge {
            actual: meta_box_len,
            max: MAX_METADATA_BOX_LEN,
        });
    }

    let cipher = XSalsa20Poly1305::new(key.into());
    let mut nonce = ChunkNonce::zero();

    let meta_box = cipher
        .encrypt(Nonce::from_slice(nonce.as_bytes()), meta_bytes.as_slice())
        .map_err(|_| BlobError::EncryptionFailed)?;
    let meta_len_u16 = u16::try_from(meta_box.len()).map_err(|_| BlobError::MetadataTooLarge {
        actual: meta_box.len(),
        max: MAX_METADATA_BOX_LEN,
    })?;

    let mut first_piece = Vec::with_capacity(METADATA_PREFIX_LEN + meta_box.len());
    first_piece.extend_from_slice(&meta_len_u16.to_be_bytes());
    first_piece.extend_from_slice(&meta_box);

    let chunk_count = plaintext.len().div_ceil(PLAIN_CHUNK_LEN);
    let mut pieces = Vec::with_capacity(1 + chunk_count);
    pieces.push(first_piece);

    for plain_chunk in plaintext.chunks(PLAIN_CHUNK_LEN) {
        nonce.increment()?;
        let cipher_chunk = cipher
            .encrypt(Nonce::from_slice(nonce.as_bytes()), plain_chunk)
            .map_err(|_| BlobError::EncryptionFailed)?;
        pieces.push(cipher_chunk);
    }

    Ok(pieces)
}

/// Decrypts a complete `CryptPad` binary blob ciphertext.
///
/// Reads the 2-byte big-endian metadata length prefix, decrypts the metadata box with nonce `0`,
/// and decrypts each [`CIPHER_CHUNK_LEN`]-byte (or trailing partial) data chunk with incrementing
/// nonces `1, 2, ...`.
///
/// # Errors
///
/// Returns [`BlobError::TruncatedPrefix`] if `ciphertext` has fewer than 2 bytes,
/// [`BlobError::TruncatedMetadata`] if fewer bytes remain than declared by the metadata length
/// prefix, [`BlobError::DecryptionFailed`] if any `XSalsa20Poly1305` box fails authentication,
/// [`BlobError::InvalidMetadataJson`] if the decrypted metadata is not valid JSON, or
/// [`BlobError::NonceOverflow`] if the 192-bit chunk nonce overflows.
pub fn decrypt_blob(ciphertext: &[u8], key: &[u8; 32]) -> Result<DecryptedBlob, BlobError> {
    let Some((prefix, after_prefix)) = ciphertext.split_first_chunk::<METADATA_PREFIX_LEN>() else {
        return Err(BlobError::TruncatedPrefix);
    };

    let metadata_box_len = usize::from(u16::from_be_bytes(*prefix));
    let Some((metadata_box, chunks_data)) = after_prefix.split_at_checked(metadata_box_len) else {
        return Err(BlobError::TruncatedMetadata {
            expected: metadata_box_len,
            actual: after_prefix.len(),
        });
    };

    let cipher = XSalsa20Poly1305::new(key.into());
    let mut nonce = ChunkNonce::zero();

    let metadata_plain = cipher
        .decrypt(Nonce::from_slice(nonce.as_bytes()), metadata_box)
        .map_err(|_| BlobError::DecryptionFailed)?;
    let metadata: serde_json::Value = serde_json::from_slice(&metadata_plain)
        .map_err(|err| BlobError::InvalidMetadataJson(err.to_string()))?;

    let chunk_count = chunks_data.len().div_ceil(CIPHER_CHUNK_LEN);
    let expected_plain_len = chunks_data
        .len()
        .saturating_sub(chunk_count.saturating_mul(POLY1305_TAG_LEN));
    let mut content = Vec::with_capacity(expected_plain_len);

    for cipher_chunk in chunks_data.chunks(CIPHER_CHUNK_LEN) {
        nonce.increment()?;
        let plain_chunk = cipher
            .decrypt(Nonce::from_slice(nonce.as_bytes()), cipher_chunk)
            .map_err(|_| BlobError::DecryptionFailed)?;
        content.extend_from_slice(&plain_chunk);
    }

    Ok(DecryptedBlob { metadata, content })
}
