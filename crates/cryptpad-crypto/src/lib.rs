//! `CryptPad` v2 cryptography: URL hash parsing, key derivation, signed wire envelopes, and `scrypt` login.

mod account;
mod envelope;
mod error;
mod hash_url;
mod keys;

pub use account::{AccountKeys, block_url_path, decrypt_login_block, derive_account};
pub use envelope::{
    DecryptedWire, decrypt_wire, encrypt_wire, encrypt_wire_with_nonce, sign_attached,
    sign_detached,
};
pub use error::CryptoError;
pub use hash_url::{
    PadKeys, PadMode, ParsedFileUrl, ParsedPadUrl, parse_file_url, parse_pad_url, resolve_pad_keys,
};
pub use keys::{ChannelId, EditKeys, FileKeys, ViewKeys, derive_edit2, derive_file2, derive_view2};
