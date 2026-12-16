//! Error types for `CryptPad` cryptographic operations and URL parsing.

use cryptpad_encoding::EncodingError;

/// Errors returned by `CryptPad` URL parsing, key derivation, envelope, and login operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// Underlying Base64 or hex encoding/decoding failure.
    #[error("encoding error: {0}")]
    Encoding(#[from] EncodingError),
    /// Pad or file URL does not match the expected `CryptPad` v2 structure.
    #[error("invalid CryptPad URL: {0}")]
    InvalidUrl(String),
    /// Unsupported protocol or login-block format version.
    #[error("unsupported version: {0}")]
    UnsupportedVersion(u8),
    /// URL indicates a password-protected pad (`/p/`), but no non-empty password was supplied.
    #[error("password required for protected pad")]
    PasswordRequired,
    /// Decoded key or seed did not have the expected byte length.
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        actual: usize,
    },
    /// Decoded nonce did not have the expected 24-byte length.
    #[error("invalid nonce length: expected {expected} bytes, got {actual}")]
    InvalidNonceLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        actual: usize,
    },
    /// The 64-byte `Ed25519` secret key failed internal seed/public-key consistency verification.
    #[error("invalid Ed25519 secret key")]
    InvalidSecretKey,
    /// Attached `Ed25519` wire signature failed verification.
    #[error("invalid Ed25519 signature")]
    InvalidSignature,
    /// Authenticated `XSalsa20Poly1305` encryption failed.
    #[error("XSalsa20Poly1305 encryption failed")]
    EncryptionFailed,
    /// Authenticated `XSalsa20Poly1305` decryption failed.
    #[error("XSalsa20Poly1305 decryption failed")]
    DecryptionFailed,
    /// Wire envelope structure is malformed.
    #[error("invalid wire envelope format: {0}")]
    InvalidWireFormat(String),
    /// Decrypted payload or wire inner payload is not valid UTF-8.
    #[error("invalid UTF-8 payload")]
    InvalidUtf8,
    /// Account `scrypt` key derivation failed.
    #[error("scrypt derivation failed")]
    ScryptFailed,
    /// Login block binary framing is malformed.
    #[error("invalid login block: {0}")]
    InvalidLoginBlock(String),
    /// Login block decrypted payload is not valid JSON.
    #[error("invalid JSON in login block: {0}")]
    InvalidJson(String),
}
