use crate::EncodingError;

/// Encodes a Rust UTF-8 string into JavaScript UTF-16 code units.
#[must_use]
pub fn string_to_utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// Decodes a slice of UTF-16 code units into a Rust UTF-8 string.
///
/// # Errors
///
/// Returns [`EncodingError::InvalidUtf16`] if `units` contains an unpaired surrogate.
pub fn utf16_to_string(units: &[u16]) -> Result<String, EncodingError> {
    String::from_utf16(units).map_err(|_| EncodingError::InvalidUtf16)
}

/// Returns the length of `s` in UTF-16 code units, matching JavaScript `String.prototype.length`.
#[must_use]
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Projects each UTF-16 code unit `u` of `s` to its low byte `u & 0xff`,
/// matching `ChainPad`'s `brokenTextEncode` hashing pre-image.
#[must_use]
pub fn broken_text_encode(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .map(|unit| {
            let [low, _high] = unit.to_le_bytes();
            low
        })
        .collect()
}
