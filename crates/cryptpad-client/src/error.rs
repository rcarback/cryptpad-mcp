//! Error types for high-level `CryptPad` client operations.

use cryptpad_blob::BlobError;
use cryptpad_chainpad::ChainPadError;
use cryptpad_crypto::CryptoError;
use cryptpad_encoding::EncodingError;
use cryptpad_netflux::NetfluxError;

/// Errors returned by [`crate::CryptPadClient`] operations.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Cryptographic derivation, URL parsing, signing, or decryption failure.
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    /// Low-level encoding failure.
    #[error("encoding error: {0}")]
    Encoding(#[from] EncodingError),
    /// `ChainPad` patch, hash, or replay failure.
    #[error("chainpad error: {0}")]
    ChainPad(#[from] ChainPadError),
    /// Encrypted blob codec failure.
    #[error("blob error: {0}")]
    Blob(#[from] BlobError),
    /// `Netflux` WebSocket transport or History Keeper failure.
    #[error("netflux error: {0}")]
    Netflux(#[from] NetfluxError),
    /// HTTP client transport error.
    #[error("http transport error: {0}")]
    Http(#[from] reqwest::Error),
    /// Non-success HTTP status returned by the `CryptPad` server.
    #[error("unexpected HTTP status {status} during {context}")]
    HttpStatus {
        /// HTTP response status code.
        status: u16,
        /// Operation that received the status.
        context: &'static str,
    },
    /// Account login block returned HTTP 401 because multi-factor authentication is enabled.
    #[error("account requires multi-factor authentication (HTTP 401)")]
    MfaRequired,
    /// Attempted to write to a read-only (`/view/`) pad URL.
    #[error("cannot write to a read-only (/view/) pad")]
    ReadOnlyPad,
    /// Optimistic write conflicted with concurrent remote edits and exhausted all retries.
    #[error("optimistic write conflict after {attempts} attempt(s)")]
    WriteConflict {
        /// Total attempts performed before giving up.
        attempts: usize,
        /// Head message hash expected by the client before broadcast.
        expected_head: String,
        /// Authoritative head message hash observed after the remote write.
        actual_head: String,
    },
    /// Invalid or incomplete URL (without echoing sensitive fragments).
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    /// Invalid or unexpected pad/drive document structure.
    #[error("invalid document: {0}")]
    InvalidDocument(String),
    /// Malformed or unexpected server protocol response.
    #[error("invalid protocol response: {0}")]
    InvalidProtocol(String),
    /// Server rejected an authenticated HTTP command or blob chunk upload.
    #[error("server rejected request: {0}")]
    AuthRejected(String),
    /// JSON serialization or deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}
