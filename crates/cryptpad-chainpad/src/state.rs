//! `ChainPad` materialized state, checkpoint scheduling, history replay, and optimistic writes.

use core::fmt;

use cryptpad_encoding::{string_to_utf16, utf16_to_string};

use crate::error::ChainPadError;
use crate::hash::{ZERO_MSG_HASH, chainpad_sha256_hex};
use crate::op::{Operation, build_minimal_op};
use crate::patch::{Message, MessageType, Patch};

/// Number of patches after which a checkpoint (`type = 4`) is emitted before the next patch.
pub const CHECKPOINT_INTERVAL: usize = 50;

/// Materialized `ChainPad` document state at a known message head.
///
/// Implements a redacted [`fmt::Debug`] so decrypted document plaintext is not logged.
#[derive(Clone, PartialEq, Eq)]
pub struct ChainState {
    /// Current UTF-8 document text.
    pub doc: String,
    /// `ChainPad` SHA-256 hex digest of the latest applied message.
    pub head_msg_hash: String,
    /// Number of non-checkpoint patches applied since genesis or the last checkpoint.
    pub patch_count: usize,
}

impl fmt::Debug for ChainState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainState")
            .field("doc", &"[REDACTED]")
            .field("head_msg_hash", &self.head_msg_hash)
            .field("patch_count", &self.patch_count)
            .finish()
    }
}

impl ChainState {
    /// Returns the implicit genesis state corresponding to `zeroMsg`.
    #[must_use]
    pub fn genesis() -> Self {
        Self {
            doc: String::new(),
            head_msg_hash: ZERO_MSG_HASH.to_owned(),
            patch_count: 0,
        }
    }
}

/// Outcome of an optimistic read-check-write attempt against the current [`ChainState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteOutcome {
    /// The message linked cleanly to the current head and advanced the document state.
    Accepted(ChainState),
    /// A concurrent write advanced the head before this message could be applied.
    StaleHead {
        /// Head hash expected by the candidate message (`msg.last_msg_hash`).
        expected: String,
        /// Actual head hash currently held in [`ChainState`].
        actual: String,
    },
}

/// Builds the next outbound message(s) required to transition `state.doc` to `target_doc`.
///
/// Returns an empty vector when `target_doc == state.doc`. When
/// `(state.patch_count + 1) % CHECKPOINT_INTERVAL == 0`, emits a [`MessageType::Checkpoint`]
/// for `state.doc` before the incremental [`MessageType::Patch`].
///
/// # Errors
///
/// Propagates any wire serialization or UTF-16 encoding error when computing the checkpoint hash.
pub fn build_next_messages(
    state: &ChainState,
    target_doc: &str,
) -> Result<Vec<Message>, ChainPadError> {
    let Some(op) = build_minimal_op(&state.doc, target_doc) else {
        return Ok(Vec::new());
    };

    let doc_hash = chainpad_sha256_hex(&state.doc);
    let mut messages = Vec::new();
    let mut parent_msg_hash = state.head_msg_hash.clone();

    let needs_checkpoint = state
        .patch_count
        .checked_add(1)
        .is_some_and(|next_count| next_count % CHECKPOINT_INTERVAL == 0);
    if needs_checkpoint {
        let doc_utf16 = string_to_utf16(&state.doc);
        let cp_msg = Message {
            msg_type: MessageType::Checkpoint,
            patch: Patch {
                operations: vec![Operation {
                    offset: 0,
                    to_remove: doc_utf16.len(),
                    to_insert: doc_utf16,
                }],
                parent_hash: doc_hash.clone(),
                is_checkpoint: true,
            },
            last_msg_hash: parent_msg_hash,
        };
        parent_msg_hash = cp_msg.hash_of()?;
        messages.push(cp_msg);
    }

    messages.push(Message {
        msg_type: MessageType::Patch,
        patch: Patch {
            operations: vec![op],
            parent_hash: doc_hash,
            is_checkpoint: false,
        },
        last_msg_hash: parent_msg_hash,
    });
    Ok(messages)
}

/// Verifies that `msg` links to `current.head_msg_hash` and applies it optimistically.
///
/// Returns [`WriteOutcome::StaleHead`] without error when `msg.last_msg_hash` does not match
/// `current.head_msg_hash`, signaling the caller to reload state, re-apply its edit, and retry.
///
/// # Errors
///
/// - [`ChainPadError::InvalidWireMessage`] if `msg.msg_type` disagrees with `msg.patch.is_checkpoint`.
/// - [`ChainPadError::DocHashMismatch`], [`ChainPadError::InvalidCheckpoint`],
///   [`ChainPadError::InvalidOperation`], [`ChainPadError::OutOfBounds`], or
///   [`ChainPadError::Encoding`] if applying `msg.patch` fails.
pub fn try_optimistic_write(
    current: &ChainState,
    msg: &Message,
) -> Result<WriteOutcome, ChainPadError> {
    let next_head = msg.hash_of()?;
    apply_message_with_hash(current, msg, next_head)
}

fn apply_message_with_hash(
    current: &ChainState,
    msg: &Message,
    next_head: String,
) -> Result<WriteOutcome, ChainPadError> {
    if msg.last_msg_hash != current.head_msg_hash {
        return Ok(WriteOutcome::StaleHead {
            expected: msg.last_msg_hash.clone(),
            actual: current.head_msg_hash.clone(),
        });
    }

    let current_utf16 = string_to_utf16(&current.doc);
    let next_utf16 = msg.patch.apply(&current_utf16)?;
    let next_doc = utf16_to_string(&next_utf16)?;
    let next_patch_count = match msg.msg_type {
        MessageType::Patch => current.patch_count.saturating_add(1),
        MessageType::Checkpoint => 0,
    };

    Ok(WriteOutcome::Accepted(ChainState {
        doc: next_doc,
        head_msg_hash: next_head,
        patch_count: next_patch_count,
    }))
}

/// Replays a sequence of compact `ChainPad` wire JSON messages into a materialized [`ChainState`].
///
/// Supports empty histories (returning [`ChainState::genesis`]), full histories starting from
/// `zeroMsg` or the first patch after genesis, and truncated histories starting at a checkpoint.
///
/// # Errors
///
/// - [`ChainPadError::InvalidWireMessage`] if any message cannot be parsed.
/// - [`ChainPadError::InvalidCheckpoint`] or [`ChainPadError::DocHashMismatch`] if a root
///   checkpoint or subsequent patch is malformed or fails hash verification.
/// - [`ChainPadError::ParentMsgHashMismatch`] if any message does not link to the current head.
/// - [`ChainPadError::InvalidOperation`], [`ChainPadError::OutOfBounds`], or
///   [`ChainPadError::Encoding`] if any operation fails to apply.
pub fn replay_history(wire_messages: &[String]) -> Result<ChainState, ChainPadError> {
    let Some((first_wire, rest)) = wire_messages.split_first() else {
        return Ok(ChainState::genesis());
    };

    let first_msg = Message::from_wire_string(first_wire)?;
    let mut state = match first_msg.msg_type {
        MessageType::Checkpoint => {
            adopt_root_checkpoint(&first_msg, chainpad_sha256_hex(first_wire))?
        }
        MessageType::Patch => {
            if first_msg.is_zero_message() {
                ChainState::genesis()
            } else {
                apply_chained_message_with_hash(
                    &ChainState::genesis(),
                    &first_msg,
                    chainpad_sha256_hex(first_wire),
                )?
            }
        }
    };

    for wire in rest {
        let msg = Message::from_wire_string(wire)?;
        let wire_hash = chainpad_sha256_hex(wire);
        state = apply_chained_message_with_hash(&state, &msg, wire_hash)?;
    }

    Ok(state)
}

fn adopt_root_checkpoint(
    msg: &Message,
    head_msg_hash: String,
) -> Result<ChainState, ChainPadError> {
    let [op] = msg.patch.operations.as_slice() else {
        return Err(ChainPadError::InvalidCheckpoint(
            "checkpoint must contain exactly one operation".to_owned(),
        ));
    };
    if op.offset != 0 || op.to_remove != op.to_insert.len() {
        return Err(ChainPadError::InvalidCheckpoint(
            "checkpoint operation must span the full replacement document from offset 0".to_owned(),
        ));
    }

    let doc = utf16_to_string(&op.to_insert)?;
    let actual_hash = chainpad_sha256_hex(&doc);
    if actual_hash != msg.patch.parent_hash {
        return Err(ChainPadError::DocHashMismatch {
            expected: msg.patch.parent_hash.clone(),
            actual: actual_hash,
        });
    }

    Ok(ChainState {
        doc,
        head_msg_hash,
        patch_count: 0,
    })
}

fn apply_chained_message_with_hash(
    current: &ChainState,
    msg: &Message,
    next_head: String,
) -> Result<ChainState, ChainPadError> {
    match apply_message_with_hash(current, msg, next_head)? {
        WriteOutcome::Accepted(next_state) => Ok(next_state),
        WriteOutcome::StaleHead { expected, actual } => Err(ChainPadError::ParentMsgHashMismatch {
            expected: actual,
            actual: expected,
        }),
    }
}
