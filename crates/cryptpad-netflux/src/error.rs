//! Error types for `CryptPad` Netflux transport, framing, and RPC operations.

use cryptpad_crypto::CryptoError;
use tokio_tungstenite::tungstenite;

/// Errors returned by `CryptPad` Netflux framing, sync, WebSocket transport, and RPC calls.
#[derive(Debug, thiserror::Error)]
pub enum NetfluxError {
    /// Underlying WebSocket transport error.
    #[error("websocket transport error: {0}")]
    WebSocket(#[from] Box<tungstenite::Error>),
    /// JSON serialization or deserialization failed.
    #[error("json codec error: {0}")]
    Json(#[from] serde_json::Error),
    /// Wire frame did not match the expected Netflux or History Keeper schema.
    #[error("invalid wire frame: {0}")]
    InvalidFrame(String),
    /// Cryptographic signing failed during authenticated RPC.
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    /// Remote peer closed the WebSocket connection unexpectedly.
    #[error("websocket connection closed")]
    ConnectionClosed,
    /// Netflux server rejected a client request sequence with an `ERROR` frame.
    #[error("netflux server error for seq {seq} ({code}): {detail}")]
    ServerError {
        /// Client sequence number that failed.
        seq: u64,
        /// Server error code (for example, `ENOENT`, `EJOINED`, or `ERESTRICTED`).
        code: String,
        /// Human-readable server detail string.
        detail: String,
    },
    /// History Keeper reported a channel-level error during sync.
    #[error("channel {channel} error ({code}): {message}")]
    ChannelError {
        /// Netflux channel identifier.
        channel: String,
        /// History Keeper error code (for example, `EUNKNOWN`, `EDELETED`, or `EXPIRED`).
        code: String,
        /// Server-provided error description.
        message: String,
    },
    /// No 16-character History Keeper peer ID has been observed on the session yet.
    #[error("history keeper peer ID not discovered")]
    MissingHistoryKeeper,
    /// Authenticated or unauthenticated RPC returned an error code.
    #[error("rpc error: {code}")]
    RpcError {
        /// Server or retry-exhaustion error code.
        code: String,
    },
    /// Connection timed out waiting for a server frame.
    #[error("netflux timeout: {0}")]
    Timeout(&'static str),
    /// Received an unexpected WebSocket frame type or protocol message.
    #[error("unexpected frame: {0}")]
    UnexpectedFrame(String),
}

impl From<tungstenite::Error> for NetfluxError {
    fn from(err: tungstenite::Error) -> Self {
        Self::WebSocket(Box::new(err))
    }
}
