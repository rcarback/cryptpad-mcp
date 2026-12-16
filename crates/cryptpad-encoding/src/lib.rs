//! `CryptPad` encoding dialects: Base64 variants, hex, UTF-16 projection, and `Sortify` JSON.

mod b64;
mod hex_codec;
mod sortify;
mod utf16;

pub use b64::{
    decode_block_b64, decode_hash_b64, decode_standard_b64, encode_block_b64, encode_hash_b64,
    encode_standard_b64,
};
pub use hex_codec::{decode_hex, encode_hex};
pub use sortify::{sortify_json, sortify_key_lt};
pub use utf16::{broken_text_encode, string_to_utf16, utf16_len, utf16_to_string};

/// Errors returned when decoding CryptPad-encoded data.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EncodingError {
    /// Input is not valid Base64 in the expected `CryptPad` dialect.
    #[error("invalid base64 input")]
    InvalidBase64,
    /// Hex input has an odd number of characters or an unexpected length.
    #[error("invalid hex length")]
    InvalidHexLength,
    /// Hex input contains a non-hexadecimal character.
    #[error("invalid hex character: {0:?}")]
    InvalidHexChar(char),
    /// UTF-16 code unit slice contains an unpaired surrogate.
    #[error("invalid UTF-16 code unit sequence")]
    InvalidUtf16,
}
