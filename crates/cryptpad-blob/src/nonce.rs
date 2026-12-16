//! 192-bit big-endian chunk nonce counter for `CryptPad` encrypted blobs.

use crate::error::BlobError;

/// Unsigned 192-bit big-endian nonce counter used for `XSalsa20-Poly1305` blob chunks.
///
/// Metadata is encrypted with nonce `0`, and data chunks `i = 0, 1, ...` use nonces `i + 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkNonce(
    /// Raw 24-byte big-endian nonce bytes.
    pub [u8; 24],
);

impl ChunkNonce {
    /// Returns the all-zero initial nonce used for the metadata box.
    #[must_use]
    pub const fn zero() -> Self {
        Self([0u8; 24])
    }

    /// Increments the nonce by 1 as an unsigned 192-bit big-endian integer.
    ///
    /// Leaves the nonce unchanged if incrementing would overflow.
    ///
    /// # Errors
    ///
    /// Returns [`BlobError::NonceOverflow`] if the nonce is already `[0xFF; 24]`.
    pub fn increment(&mut self) -> Result<(), BlobError> {
        let mut next = self.0;
        for byte in next.iter_mut().rev() {
            let (val, carry) = byte.overflowing_add(1);
            *byte = val;
            if !carry {
                self.0 = next;
                return Ok(());
            }
        }
        Err(BlobError::NonceOverflow)
    }

    /// Returns the underlying 24-byte big-endian nonce slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 24] {
        &self.0
    }
}
