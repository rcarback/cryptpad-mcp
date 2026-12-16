//! Error types for `ChainPad` operations, patches, wire decoding, and history replay.

use cryptpad_encoding::EncodingError;

/// Errors returned by `ChainPad` operation application, serialization, and history replay.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainPadError {
    /// Underlying UTF-16 or hex encoding/decoding failure.
    #[error("encoding error: {0}")]
    Encoding(#[from] EncodingError),
    /// An operation's UTF-16 range exceeded the target document length or overflowed `usize`.
    #[error("operation range [{offset}..+{to_remove}] out of bounds for document length {doc_len}")]
    OutOfBounds {
        /// UTF-16 code-unit start offset.
        offset: usize,
        /// Number of UTF-16 code units to remove.
        to_remove: usize,
        /// Current document length in UTF-16 code units.
        doc_len: usize,
    },
    /// Operation or operation list violated `ChainPad` structural invariants.
    #[error("invalid operation: {0}")]
    InvalidOperation(String),
    /// Wire JSON message did not match the `ChainPad` `[type, patch, lastMsgHash]` schema.
    #[error("invalid wire message: {0}")]
    InvalidWireMessage(String),
    /// Checkpoint payload did not satisfy the full-document replacement invariant.
    #[error("invalid checkpoint: {0}")]
    InvalidCheckpoint(String),
    /// Document hash before applying a patch or checkpoint did not match `parentDocHash`.
    #[error("document hash mismatch: expected {expected}, got {actual}")]
    DocHashMismatch {
        /// Hash recorded in the patch's `parent_hash`.
        expected: String,
        /// Hash computed from the actual document.
        actual: String,
    },
    /// Message `lastMsgHash` did not link to the current chain head during replay.
    #[error("parent message hash mismatch: expected {expected}, got {actual}")]
    ParentMsgHashMismatch {
        /// Chain head hash expected by the replay state.
        expected: String,
        /// Parent hash declared by the incoming message.
        actual: String,
    },
    /// Failed to serialize a `ChainPad` message to compact JSON.
    #[error("wire serialization error: {0}")]
    Serialization(String),
}
