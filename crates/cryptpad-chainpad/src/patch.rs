//! `ChainPad` patches, wire messages, compact JSON encoding, and message hashing.

use cryptpad_encoding::{string_to_utf16, utf16_to_string};
use serde_json::Value;

use crate::error::ChainPadError;
use crate::hash::{EMPTY_STR_HASH, ZERO_PARENT_HASH, chainpad_sha256_hex};
use crate::op::Operation;

/// A `ChainPad` patch carrying sorted non-overlapping UTF-16 operations and a parent document hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Patch {
    /// Operations sorted by ascending `offset` and applied in reverse order.
    pub operations: Vec<Operation>,
    /// `ChainPad` SHA-256 hex digest of the document before this patch is applied.
    pub parent_hash: String,
    /// Whether this patch is a full-document checkpoint (`type = 4`).
    pub is_checkpoint: bool,
}

impl Patch {
    /// Verifies `parent_hash`, checks operation invariants, and applies operations in reverse order.
    ///
    /// # Errors
    ///
    /// - [`ChainPadError::Encoding`] if `doc` or any operation insert contains invalid UTF-16.
    /// - [`ChainPadError::DocHashMismatch`] if `parent_hash` does not match `doc`.
    /// - [`ChainPadError::InvalidCheckpoint`] if `is_checkpoint` is set and the single full-document
    ///   checkpoint invariant does not hold.
    /// - [`ChainPadError::InvalidOperation`] if any non-checkpoint operation is a no-op or if
    ///   operations are unsorted, overlapping, or abutting.
    /// - [`ChainPadError::OutOfBounds`] if any operation exceeds `doc.len()`.
    pub fn apply(&self, doc: &[u16]) -> Result<Vec<u16>, ChainPadError> {
        let doc_str = utf16_to_string(doc)?;
        let actual_hash = chainpad_sha256_hex(&doc_str);
        if actual_hash != self.parent_hash {
            return Err(ChainPadError::DocHashMismatch {
                expected: self.parent_hash.clone(),
                actual: actual_hash,
            });
        }

        if self.is_checkpoint {
            let [op] = self.operations.as_slice() else {
                return Err(ChainPadError::InvalidCheckpoint(
                    "checkpoint must contain exactly one operation".to_owned(),
                ));
            };
            if op.offset != 0 || op.to_remove != doc.len() {
                return Err(ChainPadError::InvalidCheckpoint(
                    "checkpoint operation must span the entire document from offset 0".to_owned(),
                ));
            }
            if op.to_insert != doc {
                return Err(ChainPadError::InvalidCheckpoint(
                    "checkpoint content does not match current document".to_owned(),
                ));
            }
            return op.apply(doc);
        }

        let mut prev_end: Option<usize> = None;
        for op in &self.operations {
            if op.to_remove == 0 && op.to_insert.is_empty() {
                return Err(ChainPadError::InvalidOperation(
                    "operation must remove or insert at least one UTF-16 code unit".to_owned(),
                ));
            }
            if let Some(end) = prev_end
                && op.offset <= end
            {
                return Err(ChainPadError::InvalidOperation(
                    "patch operations must be strictly ascending without overlapping or abutting"
                        .to_owned(),
                ));
            }
            let end = op
                .offset
                .checked_add(op.to_remove)
                .ok_or(ChainPadError::OutOfBounds {
                    offset: op.offset,
                    to_remove: op.to_remove,
                    doc_len: doc.len(),
                })?;
            if end > doc.len() {
                return Err(ChainPadError::OutOfBounds {
                    offset: op.offset,
                    to_remove: op.to_remove,
                    doc_len: doc.len(),
                });
            }
            prev_end = Some(end);
        }

        let mut current = doc.to_vec();
        for op in self.operations.iter().rev() {
            current = op.apply(&current)?;
        }
        Ok(current)
    }
}

/// Wire message type discriminant in `ChainPad` (`2` for patch, `4` for checkpoint).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// Standard incremental patch (`messageType = 2`).
    Patch,
    /// Full-document checkpoint (`messageType = 4`).
    Checkpoint,
}

/// A `ChainPad` hash-linked wire message: `[messageType, patch, lastMsgHash]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Discriminant indicating patch (`2`) or checkpoint (`4`).
    pub msg_type: MessageType,
    /// Patch payload applied by this message.
    pub patch: Patch,
    /// `ChainPad` SHA-256 hex digest of the parent wire message.
    pub last_msg_hash: String,
}

impl Message {
    /// Serializes this message into compact `ChainPad` wire JSON matching `Message.toString`.
    ///
    /// # Errors
    ///
    /// - [`ChainPadError::InvalidWireMessage`] if `msg_type` and `patch.is_checkpoint` disagree.
    /// - [`ChainPadError::Encoding`] if any operation's `to_insert` contains invalid UTF-16.
    /// - [`ChainPadError::Serialization`] if JSON serialization fails.
    pub fn to_wire_string(&self) -> Result<String, ChainPadError> {
        let (type_code, expected_checkpoint): (u8, bool) = match self.msg_type {
            MessageType::Patch => (2, false),
            MessageType::Checkpoint => (4, true),
        };
        if self.patch.is_checkpoint != expected_checkpoint {
            return Err(ChainPadError::InvalidWireMessage(
                "message type does not match patch.is_checkpoint".to_owned(),
            ));
        }

        let mut patch_items = Vec::with_capacity(self.patch.operations.len().saturating_add(1));
        for op in &self.patch.operations {
            let to_insert = utf16_to_string(&op.to_insert)?;
            patch_items.push(Value::Array(vec![
                Value::from(op.offset),
                Value::from(op.to_remove),
                Value::String(to_insert),
            ]));
        }
        patch_items.push(Value::String(self.patch.parent_hash.clone()));

        let wire = Value::Array(vec![
            Value::from(type_code),
            Value::Array(patch_items),
            Value::String(self.last_msg_hash.clone()),
        ]);
        serde_json::to_string(&wire).map_err(|err| ChainPadError::Serialization(err.to_string()))
    }

    /// Parses a compact `ChainPad` wire JSON message string into a [`Message`].
    ///
    /// # Errors
    ///
    /// Returns [`ChainPadError::InvalidWireMessage`] if `s` is not valid JSON or does not match
    /// `[2|4, [[offset, toRemove, toInsert], ..., parentDocHash], lastMsgHash]`.
    pub fn from_wire_string(s: &str) -> Result<Self, ChainPadError> {
        let root: Value = serde_json::from_str(s)
            .map_err(|_| ChainPadError::InvalidWireMessage("malformed JSON".to_owned()))?;
        let Value::Array(mut top) = root else {
            return Err(ChainPadError::InvalidWireMessage(
                "message root must be a JSON array".to_owned(),
            ));
        };
        if top.len() != 3 {
            return Err(ChainPadError::InvalidWireMessage(
                "message root must have exactly 3 elements".to_owned(),
            ));
        }
        let last_msg_hash_val = top
            .pop()
            .ok_or_else(|| ChainPadError::InvalidWireMessage("missing lastMsgHash".to_owned()))?;
        let patch_val = top
            .pop()
            .ok_or_else(|| ChainPadError::InvalidWireMessage("missing patch".to_owned()))?;
        let type_val = top
            .pop()
            .ok_or_else(|| ChainPadError::InvalidWireMessage("missing message type".to_owned()))?;

        let Some(type_num) = type_val.as_u64() else {
            return Err(ChainPadError::InvalidWireMessage(
                "message type must be an unsigned integer".to_owned(),
            ));
        };
        let (msg_type, is_checkpoint) = if type_num == 2 {
            (MessageType::Patch, false)
        } else if type_num == 4 {
            (MessageType::Checkpoint, true)
        } else {
            return Err(ChainPadError::InvalidWireMessage(format!(
                "unsupported message type: {type_num}"
            )));
        };

        let Value::String(last_msg_hash) = last_msg_hash_val else {
            return Err(ChainPadError::InvalidWireMessage(
                "lastMsgHash must be a JSON string".to_owned(),
            ));
        };

        let Value::Array(mut patch_items) = patch_val else {
            return Err(ChainPadError::InvalidWireMessage(
                "patch must be a JSON array".to_owned(),
            ));
        };
        let Some(parent_hash_val) = patch_items.pop() else {
            return Err(ChainPadError::InvalidWireMessage(
                "patch array must end with parentDocHash".to_owned(),
            ));
        };
        let Value::String(parent_hash) = parent_hash_val else {
            return Err(ChainPadError::InvalidWireMessage(
                "parentDocHash must be a JSON string".to_owned(),
            ));
        };

        let mut operations = Vec::with_capacity(patch_items.len());
        for op_val in patch_items {
            operations.push(parse_operation(op_val)?);
        }

        Ok(Self {
            msg_type,
            patch: Patch {
                operations,
                parent_hash,
                is_checkpoint,
            },
            last_msg_hash,
        })
    }

    /// Computes `ChainPad`'s SHA-256 hex digest of this message's canonical wire representation.
    ///
    /// # Errors
    ///
    /// Propagates any error from [`Message::to_wire_string`].
    pub fn hash_of(&self) -> Result<String, ChainPadError> {
        let wire = self.to_wire_string()?;
        Ok(chainpad_sha256_hex(&wire))
    }

    pub(crate) fn is_zero_message(&self) -> bool {
        self.msg_type == MessageType::Patch
            && !self.patch.is_checkpoint
            && self.patch.operations.is_empty()
            && self.patch.parent_hash == EMPTY_STR_HASH
            && self.last_msg_hash == ZERO_PARENT_HASH
    }
}

fn parse_operation(op_val: Value) -> Result<Operation, ChainPadError> {
    let Value::Array(mut op_items) = op_val else {
        return Err(ChainPadError::InvalidWireMessage(
            "operation must be a JSON array".to_owned(),
        ));
    };
    if op_items.len() != 3 {
        return Err(ChainPadError::InvalidWireMessage(
            "operation must have exactly 3 elements".to_owned(),
        ));
    }
    let to_insert_val = op_items.pop().ok_or_else(|| {
        ChainPadError::InvalidWireMessage("missing operation toInsert".to_owned())
    })?;
    let to_remove_val = op_items.pop().ok_or_else(|| {
        ChainPadError::InvalidWireMessage("missing operation toRemove".to_owned())
    })?;
    let offset_val = op_items
        .pop()
        .ok_or_else(|| ChainPadError::InvalidWireMessage("missing operation offset".to_owned()))?;

    let Some(offset_u64) = offset_val.as_u64() else {
        return Err(ChainPadError::InvalidWireMessage(
            "operation offset must be a non-negative integer".to_owned(),
        ));
    };
    let offset = usize::try_from(offset_u64).map_err(|_| {
        ChainPadError::InvalidWireMessage("operation offset exceeds usize range".to_owned())
    })?;

    let Some(to_remove_u64) = to_remove_val.as_u64() else {
        return Err(ChainPadError::InvalidWireMessage(
            "operation toRemove must be a non-negative integer".to_owned(),
        ));
    };
    let to_remove = usize::try_from(to_remove_u64).map_err(|_| {
        ChainPadError::InvalidWireMessage("operation toRemove exceeds usize range".to_owned())
    })?;

    let Value::String(to_insert_str) = to_insert_val else {
        return Err(ChainPadError::InvalidWireMessage(
            "operation toInsert must be a JSON string".to_owned(),
        ));
    };

    Ok(Operation {
        offset,
        to_remove,
        to_insert: string_to_utf16(&to_insert_str),
    })
}
