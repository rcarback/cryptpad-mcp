//! Error types for `CryptPad` encrypted blob operations.

/// Errors returned by `CryptPad` blob encryption, decryption, and nonce operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlobError {
    /// Input ciphertext is shorter than the 2-byte big-endian metadata length prefix.
    #[error("truncated blob prefix: fewer than 2 bytes")]
    TruncatedPrefix,
    /// Input ciphertext is shorter than the declared metadata box length.
    #[error("truncated metadata box: expected {expected} bytes, got {actual}")]
    TruncatedMetadata {
        /// Declared metadata box length from the 2-byte prefix.
        expected: usize,
        /// Remaining bytes available after the 2-byte prefix.
        actual: usize,
    },
    /// Authenticated `XSalsa20Poly1305` encryption failed.
    #[error("XSalsa20Poly1305 encryption failed")]
    EncryptionFailed,
    /// Authenticated `XSalsa20Poly1305` decryption failed.
    #[error("XSalsa20Poly1305 decryption failed")]
    DecryptionFailed,
    /// Encrypted metadata box exceeds the 65,535-byte `u16` length prefix limit.
    #[error("metadata box too large: {actual} bytes exceeds maximum of {max}")]
    MetadataTooLarge {
        /// Resulting encrypted metadata box length in bytes.
        actual: usize,
        /// Maximum allowed encrypted metadata box length (`65_535`).
        max: usize,
    },
    /// 192-bit big-endian chunk nonce overflowed past `0xFF..FF`.
    #[error("192-bit chunk nonce overflow")]
    NonceOverflow,
    /// Metadata JSON serialization or deserialization failed.
    #[error("invalid metadata JSON: {0}")]
    InvalidMetadataJson(String),
}
