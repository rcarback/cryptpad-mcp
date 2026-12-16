//! `ChainPad` SHA-256 hashing (`brokenTextEncode`) and genesis hash constants.

use cryptpad_encoding::{broken_text_encode, encode_hex};
use sha2::{Digest as _, Sha256};

/// `ChainPad` SHA-256 hex digest of the empty string `""`.
pub const EMPTY_STR_HASH: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// `ChainPad` SHA-256 hex digest of the implicit genesis message `zeroMsg`.
pub const ZERO_MSG_HASH: &str = "a4b411975be1d48a91f0ebfcd967add000f69564b2dc5ee644b87bf2bbfd786f";

/// Parent message hash carried inside the implicit genesis message `zeroMsg`.
pub(crate) const ZERO_PARENT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Computes `ChainPad`'s lowercase hex SHA-256 digest over `brokenTextEncode(s)`.
///
/// Each UTF-16 code unit `u` of `s` is projected to its low byte `u & 0xff` before hashing,
/// matching `ChainPad`'s JavaScript implementation rather than UTF-8 SHA-256.
#[must_use]
pub fn chainpad_sha256_hex(s: &str) -> String {
    let bytes = broken_text_encode(s);
    let digest = Sha256::digest(&bytes);
    encode_hex(&digest)
}
