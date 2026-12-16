//! `CryptPad` v2 key derivation for edit pads, view pads, and encrypted binary files.

use core::fmt;

use cryptpad_encoding::{decode_hash_b64, encode_hash_b64, encode_hex};
use ed25519_dalek::SigningKey;
use sha2::{Digest as _, Sha512};

use crate::error::CryptoError;

/// Lowercase hexadecimal `CryptPad` channel identifier.
///
/// Pad channels are 32 lowercase hex characters (16 bytes); blob channels are 48 lowercase hex
/// characters (24 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChannelId(pub String);

/// Derived read-only view keys for a `CryptPad` v2 pad (`createViewCryptor2`).
#[derive(Clone, PartialEq, Eq)]
pub struct ViewKeys {
    /// Hash Base64 encoding of the 32-byte view seed (`viewKeyStr`).
    pub view_key_str: String,
    /// 32-character lowercase hex `Netflux` channel ID.
    pub channel: ChannelId,
    /// 32-byte `XSalsa20Poly1305` symmetric encryption key.
    pub crypt_key: [u8; 32],
    /// 64-byte `TweetNaCl`-format secondary `Ed25519` secret key (`seed_32 || pubkey_32`).
    pub secondary_sign_key: [u8; 64],
    /// 32-byte secondary `Ed25519` public validation key.
    pub secondary_validate_key: [u8; 32],
}

impl fmt::Debug for ViewKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ViewKeys")
            .field("view_key_str", &"[REDACTED]")
            .field("channel", &self.channel)
            .field("crypt_key", &"[REDACTED]")
            .field("secondary_sign_key", &"[REDACTED]")
            .field("secondary_validate_key", &self.secondary_validate_key)
            .finish()
    }
}

/// Derived read-write edit keys for a `CryptPad` v2 pad (`createEditCryptor2`).
#[derive(Clone, PartialEq, Eq)]
pub struct EditKeys {
    /// Hash Base64 encoding of the 18-byte edit seed (`editKeyStr`).
    pub edit_key_str: String,
    /// Nested read-only [`ViewKeys`] derived from the second half of `H_edit`.
    pub view: ViewKeys,
    /// 64-byte `TweetNaCl`-format `Ed25519` secret signing key (`seed_32 || pubkey_32`).
    pub sign_key: [u8; 64],
    /// 32-byte `Ed25519` public validation key.
    pub validate_key: [u8; 32],
    /// 32-byte secondary key (`SHA-512(sign_key)[0..32]`).
    pub secondary_key: [u8; 32],
}

impl EditKeys {
    /// Derives the 32-byte `XSalsa20Poly1305` key used by `CryptPad`'s `UserObject` to encrypt
    /// and decrypt `href` entries inside a `CryptDrive` or shared folder.
    ///
    /// Upstream `UserObject.createCryptor(secondaryKey)` passes the base64 `secondaryKey` string
    /// into `Crypto.createEncryptor(str)` -> `Crypto.parseKey(str)`, which computes
    /// `SHA-512(secondary_key)[0..32]`.
    #[must_use]
    pub fn href_crypt_key(&self) -> [u8; 32] {
        let digest: [u8; 64] = Sha512::digest(self.secondary_key).into();
        let (href_key, _) = split_64_into_32_32(&digest);
        href_key
    }
}

impl fmt::Debug for EditKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditKeys")
            .field("edit_key_str", &"[REDACTED]")
            .field("view", &self.view)
            .field("sign_key", &"[REDACTED]")
            .field("validate_key", &self.validate_key)
            .field("secondary_key", &"[REDACTED]")
            .finish()
    }
}

/// Derived keys for a `CryptPad` v2 encrypted binary file (`createFileCryptor2`).
#[derive(Clone, PartialEq, Eq)]
pub struct FileKeys {
    /// Hash Base64 encoding of the 18-byte file seed (`fileKeyStr`).
    pub file_key_str: String,
    /// 48-character lowercase hex blob channel ID.
    pub channel: ChannelId,
    /// 32-byte `XSalsa20Poly1305` symmetric encryption key.
    pub crypt_key: [u8; 32],
}

impl fmt::Debug for FileKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileKeys")
            .field("file_key_str", &"[REDACTED]")
            .field("channel", &self.channel)
            .field("crypt_key", &"[REDACTED]")
            .finish()
    }
}

/// Derives v2 pad edit keys from `edit_key_str` and an optional password.
///
/// Implements `createEditCryptor2` from `CryptPad` protocol specification Section 4.2.
///
/// # Errors
///
/// Returns [`CryptoError::Encoding`] if `edit_key_str` is not valid `CryptPad` hash Base64, or
/// [`CryptoError::InvalidKeyLength`] if the decoded seed is not 18 bytes.
pub fn derive_edit2(edit_key_str: &str, password: Option<&str>) -> Result<EditKeys, CryptoError> {
    let seed = decode_hash_b64(edit_key_str)?;
    if seed.len() != 18 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 18,
            actual: seed.len(),
        });
    }

    let h_edit = sha512_super_seed(&seed, password);
    let (sign_seed, view_seed) = split_64_into_32_32(&h_edit);
    let (sign_key, validate_key) = ed25519_keypair_from_seed(&sign_seed);

    let secondary_hash: [u8; 64] = Sha512::digest(sign_key).into();
    let (secondary_key, _) = split_64_into_32_32(&secondary_hash);

    let view_key_str = encode_hash_b64(&view_seed);
    let view = derive_view2(&view_key_str, password)?;

    Ok(EditKeys {
        edit_key_str: edit_key_str.to_owned(),
        view,
        sign_key,
        validate_key,
        secondary_key,
    })
}

/// Derives v2 pad view keys from `view_key_str` and an optional password.
///
/// Implements `createViewCryptor2` from `CryptPad` protocol specification Section 4.2.
///
/// # Errors
///
/// Returns [`CryptoError::Encoding`] if `view_key_str` is not valid `CryptPad` hash Base64, or
/// [`CryptoError::InvalidKeyLength`] if the decoded view seed is not 32 bytes.
pub fn derive_view2(view_key_str: &str, password: Option<&str>) -> Result<ViewKeys, CryptoError> {
    let view_seed = decode_hash_b64(view_key_str)?;
    if view_seed.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: view_seed.len(),
        });
    }

    let h_view = sha512_super_seed(&view_seed, password);
    let channel_bytes: [u8; 16] = copy_slice(&h_view, 0)?;
    let crypt_key: [u8; 32] = copy_slice(&h_view, 16)?;
    let secondary_seed: [u8; 32] = copy_slice(&h_view, 32)?;

    let (secondary_sign_key, secondary_validate_key) = ed25519_keypair_from_seed(&secondary_seed);

    Ok(ViewKeys {
        view_key_str: view_key_str.to_owned(),
        channel: ChannelId(encode_hex(&channel_bytes)),
        crypt_key,
        secondary_sign_key,
        secondary_validate_key,
    })
}

/// Derives v2 file (blob) keys from `file_key_str` and an optional password.
///
/// Implements `createFileCryptor2` from `CryptPad` protocol specification Section 4.3.
///
/// # Errors
///
/// Returns [`CryptoError::Encoding`] if `file_key_str` is not valid `CryptPad` hash Base64, or
/// [`CryptoError::InvalidKeyLength`] if the decoded seed is not 18 bytes.
pub fn derive_file2(file_key_str: &str, password: Option<&str>) -> Result<FileKeys, CryptoError> {
    let seed = decode_hash_b64(file_key_str)?;
    if seed.len() != 18 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 18,
            actual: seed.len(),
        });
    }

    let h_file = sha512_super_seed(&seed, password);
    let channel_bytes: [u8; 24] = copy_slice(&h_file, 0)?;
    let crypt_key: [u8; 32] = copy_slice(&h_file, 24)?;

    Ok(FileKeys {
        file_key_str: file_key_str.to_owned(),
        channel: ChannelId(encode_hex(&channel_bytes)),
        crypt_key,
    })
}

pub(crate) fn ed25519_keypair_from_seed(seed: &[u8; 32]) -> ([u8; 64], [u8; 32]) {
    let signing_key = SigningKey::from_bytes(seed);
    let public_key = signing_key.verifying_key().to_bytes();
    let mut secret_64 = [0u8; 64];
    let (lo, hi) = secret_64.split_at_mut(32);
    lo.copy_from_slice(seed);
    hi.copy_from_slice(&public_key);
    (secret_64, public_key)
}

fn sha512_super_seed(seed: &[u8], password: Option<&str>) -> [u8; 64] {
    let mut hasher = Sha512::new();
    if let Some(pw) = password
        && !pw.is_empty()
    {
        hasher.update(pw.as_bytes());
    }
    hasher.update(seed);
    hasher.finalize().into()
}

fn split_64_into_32_32(buf: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    let (lo_slice, hi_slice) = buf.split_at(32);
    let mut lo = [0u8; 32];
    let mut hi = [0u8; 32];
    lo.copy_from_slice(lo_slice);
    hi.copy_from_slice(hi_slice);
    (lo, hi)
}

fn copy_slice<const N: usize>(buf: &[u8], offset: usize) -> Result<[u8; N], CryptoError> {
    let slice = buf
        .get(offset..offset + N)
        .ok_or(CryptoError::InvalidKeyLength {
            expected: offset + N,
            actual: buf.len(),
        })?;
    slice.try_into().map_err(|_| CryptoError::InvalidKeyLength {
        expected: N,
        actual: slice.len(),
    })
}
