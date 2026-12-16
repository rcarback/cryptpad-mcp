use crate::EncodingError;

/// Encodes `bytes` as a lowercase ASCII hexadecimal string (`0-9`, `a-f`).
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Decodes a hexadecimal string into raw bytes.
///
/// # Errors
///
/// Returns [`EncodingError::InvalidHexLength`] if the string has an odd length,
/// or [`EncodingError::InvalidHexChar`] if it contains a non-hex character.
pub fn decode_hex(s: &str) -> Result<Vec<u8>, EncodingError> {
    hex::decode(s).map_err(|err| match err {
        hex::FromHexError::OddLength | hex::FromHexError::InvalidStringLength => {
            EncodingError::InvalidHexLength
        }
        hex::FromHexError::InvalidHexCharacter { c, index: _ } => EncodingError::InvalidHexChar(c),
    })
}
