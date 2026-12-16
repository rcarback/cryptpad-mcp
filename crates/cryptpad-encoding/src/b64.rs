use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::EncodingError;

/// Encodes `bytes` using Standard Base64 (`+`, `/`, padded with `=`).
#[must_use]
pub fn encode_standard_b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Decodes Standard Base64 (`+`, `/`, padded with `=`).
///
/// # Errors
///
/// Returns [`EncodingError::InvalidBase64`] if `s` is not valid Standard Base64.
pub fn decode_standard_b64(s: &str) -> Result<Vec<u8>, EncodingError> {
    STANDARD.decode(s).map_err(|_| EncodingError::InvalidBase64)
}

/// Encodes `bytes` using `CryptPad` hash Base64 (`b64Encode`: `/` replaced by `-`,
/// trailing `=` stripped, `+` preserved).
#[must_use]
pub fn encode_hash_b64(bytes: &[u8]) -> String {
    STANDARD
        .encode(bytes)
        .replace('/', "-")
        .trim_end_matches('=')
        .to_owned()
}

/// Decodes `CryptPad` hash Base64 (`b64Decode`: `-` mapped to `/`, `=` padding
/// restored to a multiple of 4, then Standard Base64 decoded).
///
/// # Errors
///
/// Returns [`EncodingError::InvalidBase64`] if `s` cannot be decoded.
pub fn decode_hash_b64(s: &str) -> Result<Vec<u8>, EncodingError> {
    decode_cryptpad_b64(s)
}

/// Encodes `bytes` using `CryptPad` block-path Base64 (`urlSafeB64`: `/` replaced
/// by `-`, trailing `=` padding preserved, `+` preserved).
#[must_use]
pub fn encode_block_b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes).replace('/', "-")
}

/// Decodes `CryptPad` block-path Base64 (`urlSafeB64`: `-` mapped to `/`, padding
/// restored if absent, then Standard Base64 decoded).
///
/// # Errors
///
/// Returns [`EncodingError::InvalidBase64`] if `s` cannot be decoded.
pub fn decode_block_b64(s: &str) -> Result<Vec<u8>, EncodingError> {
    decode_cryptpad_b64(s)
}

fn decode_cryptpad_b64(s: &str) -> Result<Vec<u8>, EncodingError> {
    let mut normalized = s.replace('-', "/");
    let rem = normalized.len() % 4;
    if rem == 1 {
        return Err(EncodingError::InvalidBase64);
    } else if rem == 2 {
        normalized.push_str("==");
    } else if rem == 3 {
        normalized.push('=');
    }
    STANDARD
        .decode(normalized)
        .map_err(|_| EncodingError::InvalidBase64)
}
