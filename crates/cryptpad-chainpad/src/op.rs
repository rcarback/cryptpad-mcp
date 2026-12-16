//! UTF-16 `ChainPad` operations, inversion, and surrogate-safe minimal diff construction.

use core::fmt;

use cryptpad_encoding::{EncodingError, string_to_utf16};

use crate::error::ChainPadError;

/// A single `ChainPad` string edit expressed in UTF-16 code units (`[offset, toRemove, toInsert]`).
///
/// Implements a redacted [`fmt::Debug`] so inserted plaintext UTF-16 code units are not logged.
#[derive(Clone, PartialEq, Eq)]
pub struct Operation {
    /// Start offset in UTF-16 code units.
    pub offset: usize,
    /// Number of UTF-16 code units removed starting at `offset`.
    pub to_remove: usize,
    /// Replacement UTF-16 code units inserted at `offset`.
    pub to_insert: Vec<u16>,
}

impl fmt::Debug for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Operation")
            .field("offset", &self.offset)
            .field("to_remove", &self.to_remove)
            .field("to_insert", &"[REDACTED]")
            .finish()
    }
}

impl Operation {
    /// Applies this operation to `doc` (a UTF-16 code-unit slice), returning the updated document.
    ///
    /// # Errors
    ///
    /// - [`ChainPadError::OutOfBounds`] if `offset + to_remove` overflows or exceeds `doc.len()`.
    /// - [`ChainPadError::Encoding`] with [`EncodingError::InvalidUtf16`] if `doc`, `to_insert`,
    ///   or the sliced boundaries contain unpaired UTF-16 surrogates.
    pub fn apply(&self, doc: &[u16]) -> Result<Vec<u16>, ChainPadError> {
        let slices = self.split_doc(doc)?;
        validate_utf16(slices.prefix)?;
        validate_utf16(slices.removed)?;
        validate_utf16(slices.suffix)?;
        validate_utf16(&self.to_insert)?;

        let out_len = slices
            .prefix
            .len()
            .saturating_add(self.to_insert.len())
            .saturating_add(slices.suffix.len());
        let mut out = Vec::with_capacity(out_len);
        out.extend_from_slice(slices.prefix);
        out.extend_from_slice(&self.to_insert);
        out.extend_from_slice(slices.suffix);
        Ok(out)
    }

    /// Computes the inverse operation that undoes `self` when applied to `self.apply(doc)`.
    ///
    /// # Errors
    ///
    /// - [`ChainPadError::OutOfBounds`] if `offset + to_remove` overflows or exceeds `doc.len()`.
    /// - [`ChainPadError::Encoding`] with [`EncodingError::InvalidUtf16`] if `doc`, `to_insert`,
    ///   or the sliced boundaries contain unpaired UTF-16 surrogates.
    pub fn invert(&self, doc: &[u16]) -> Result<Self, ChainPadError> {
        let slices = self.split_doc(doc)?;
        validate_utf16(slices.prefix)?;
        validate_utf16(slices.removed)?;
        validate_utf16(slices.suffix)?;
        validate_utf16(&self.to_insert)?;

        Ok(Self {
            offset: self.offset,
            to_remove: self.to_insert.len(),
            to_insert: slices.removed.to_vec(),
        })
    }

    fn split_doc<'a>(&self, doc: &'a [u16]) -> Result<DocSlices<'a>, ChainPadError> {
        let end = self
            .offset
            .checked_add(self.to_remove)
            .ok_or(ChainPadError::OutOfBounds {
                offset: self.offset,
                to_remove: self.to_remove,
                doc_len: doc.len(),
            })?;
        let prefix = doc.get(..self.offset).ok_or(ChainPadError::OutOfBounds {
            offset: self.offset,
            to_remove: self.to_remove,
            doc_len: doc.len(),
        })?;
        let removed = doc
            .get(self.offset..end)
            .ok_or(ChainPadError::OutOfBounds {
                offset: self.offset,
                to_remove: self.to_remove,
                doc_len: doc.len(),
            })?;
        let suffix = doc.get(end..).ok_or(ChainPadError::OutOfBounds {
            offset: self.offset,
            to_remove: self.to_remove,
            doc_len: doc.len(),
        })?;
        Ok(DocSlices {
            prefix,
            removed,
            suffix,
        })
    }
}

struct DocSlices<'a> {
    prefix: &'a [u16],
    removed: &'a [u16],
    suffix: &'a [u16],
}

/// Builds a single minimal simplified UTF-16 [`Operation`] transforming `old_doc` into `new_doc`.
///
/// Returns `None` when `old_doc == new_doc`. Trims matching UTF-16 prefix and suffix code units
/// without splitting UTF-16 surrogate pairs (`0xD800..=0xDBFF` high surrogates and
/// `0xDC00..=0xDFFF` low surrogates), matching `ChainPad`'s `Operation.simplify`.
#[must_use]
pub fn build_minimal_op(old_doc: &str, new_doc: &str) -> Option<Operation> {
    if old_doc == new_doc {
        return None;
    }

    let old = string_to_utf16(old_doc);
    let new = string_to_utf16(new_doc);
    let min_len = old.len().min(new.len());

    let mut prefix = 0usize;
    while prefix < min_len && old.get(prefix) == new.get(prefix) {
        prefix += 1;
    }
    if prefix > 0 && old.get(prefix - 1).copied().is_some_and(is_high_surrogate) {
        prefix -= 1;
    }

    let mut old_end = old.len();
    let mut new_end = new.len();
    while old_end > prefix && new_end > prefix && old.get(old_end - 1) == new.get(new_end - 1) {
        old_end -= 1;
        new_end -= 1;
    }
    if old_end < old.len() && old.get(old_end).copied().is_some_and(is_low_surrogate) {
        old_end += 1;
        new_end += 1;
    }

    let to_insert = new.get(prefix..new_end).map(<[u16]>::to_vec)?;
    Some(Operation {
        offset: prefix,
        to_remove: old_end.saturating_sub(prefix),
        to_insert,
    })
}

pub(crate) fn validate_utf16(units: &[u16]) -> Result<(), ChainPadError> {
    for decoded in char::decode_utf16(units.iter().copied()) {
        if decoded.is_err() {
            return Err(ChainPadError::Encoding(EncodingError::InvalidUtf16));
        }
    }
    Ok(())
}

const fn is_high_surrogate(unit: u16) -> bool {
    unit >= 0xD800 && unit <= 0xDBFF
}

const fn is_low_surrogate(unit: u16) -> bool {
    unit >= 0xDC00 && unit <= 0xDFFF
}
