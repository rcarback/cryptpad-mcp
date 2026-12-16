//! `CryptPad` account `scrypt` key derivation and login block decryption.

use core::fmt;

use crypto_secretbox::aead::{Aead as _, KeyInit as _};
use crypto_secretbox::{Nonce, XSalsa20Poly1305};
use cryptpad_encoding::encode_block_b64;
use scrypt::Params;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::error::CryptoError;
use crate::keys::ed25519_keypair_from_seed;

/// `CryptPad` account keys derived via RFC 7914 `scrypt` (`logN = 8`, `r = 1024`, `p = 1`, `dkLen = 192`).
#[derive(Clone, PartialEq, Eq)]
pub struct AccountKeys {
    /// Legacy v1 encryption seed (`dk[0..18]`).
    pub encryption_seed: [u8; 18],
    /// Legacy v1 channel seed (`dk[18..34]`).
    pub channel_seed: [u8; 16],
    /// 32-byte `X25519` secret key (`dk[34..66]`).
    pub curve_secret: [u8; 32],
    /// 32-byte `X25519` public key derived from `curve_secret`.
    pub curve_public: [u8; 32],
    /// 64-byte `TweetNaCl`-format user `Ed25519` secret key (`seed_32 || pubkey_32`).
    pub ed_secret: [u8; 64],
    /// 32-byte user `Ed25519` public identity key.
    pub ed_public: [u8; 32],
    /// 64-byte `TweetNaCl`-format login-block `Ed25519` secret key (`seed_32 || pubkey_32`).
    pub block_sign_secret: [u8; 64],
    /// 32-byte login-block `Ed25519` public key.
    pub block_sign_public: [u8; 32],
    /// 32-byte `XSalsa20Poly1305` symmetric key for encrypting and decrypting the login block.
    pub block_symmetric: [u8; 32],
}

impl fmt::Debug for AccountKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountKeys")
            .field("encryption_seed", &"[REDACTED]")
            .field("channel_seed", &"[REDACTED]")
            .field("curve_secret", &"[REDACTED]")
            .field("curve_public", &self.curve_public)
            .field("ed_secret", &"[REDACTED]")
            .field("ed_public", &self.ed_public)
            .field("block_sign_secret", &"[REDACTED]")
            .field("block_sign_public", &self.block_sign_public)
            .field("block_symmetric", &"[REDACTED]")
            .finish()
    }
}

/// Derives `CryptPad` account keys from `username`, `password`, and server `custom_salt`.
///
/// Implements `CryptPad` protocol specification Section 8.1 using RFC 7914 `scrypt` with
/// `logN = 8` (`N = 256`), `r = 1024`, `p = 1`, and `dkLen = 192`.
///
/// # Errors
///
/// Returns [`CryptoError::ScryptFailed`] if `scrypt` parameter validation or derivation fails.
pub fn derive_account(
    username: &str,
    password: &str,
    custom_salt: &str,
) -> Result<AccountKeys, CryptoError> {
    let mut salt = String::with_capacity(username.len() + custom_salt.len());
    salt.push_str(username);
    salt.push_str(custom_salt);

    let params = Params::new(8, 1024, 1).map_err(|_| CryptoError::ScryptFailed)?;
    let mut dk = [0u8; 192];
    scrypt::scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut dk)
        .map_err(|_| CryptoError::ScryptFailed)?;

    let encryption_seed: [u8; 18] = slice_exact(&dk, 0)?;
    let channel_seed: [u8; 16] = slice_exact(&dk, 18)?;
    let curve_secret: [u8; 32] = slice_exact(&dk, 34)?;
    let ed_seed: [u8; 32] = slice_exact(&dk, 66)?;
    let block_sign_seed: [u8; 32] = slice_exact(&dk, 98)?;
    let block_symmetric: [u8; 32] = slice_exact(&dk, 130)?;

    let curve_static = X25519StaticSecret::from(curve_secret);
    let curve_public = X25519PublicKey::from(&curve_static).to_bytes();

    let (ed_secret, ed_public) = ed25519_keypair_from_seed(&ed_seed);
    let (block_sign_secret, block_sign_public) = ed25519_keypair_from_seed(&block_sign_seed);

    Ok(AccountKeys {
        encryption_seed,
        channel_seed,
        curve_secret,
        curve_public,
        ed_secret,
        ed_public,
        block_sign_secret,
        block_sign_public,
        block_symmetric,
    })
}

/// Computes the server login-block URL path `/block/<pubSafe[0..2]>/<pubSafe>`.
#[must_use]
pub fn block_url_path(keys: &AccountKeys) -> String {
    let pub_safe = encode_block_b64(&keys.block_sign_public);
    let prefix: String = pub_safe.chars().take(2).collect();
    format!("/block/{prefix}/{pub_safe}")
}

/// Decrypts a binary `CryptPad` login block (`0x00 || nonce_24 || secretbox`) into JSON.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLoginBlock`] if `raw` is empty or shorter than 25 bytes,
/// [`CryptoError::UnsupportedVersion`] if byte `0` is not `0x00`,
/// [`CryptoError::DecryptionFailed`] if `XSalsa20Poly1305` opening fails, or
/// [`CryptoError::InvalidJson`] if the decrypted plaintext is not valid UTF-8 JSON.
pub fn decrypt_login_block(
    raw: &[u8],
    symmetric_key: &[u8; 32],
) -> Result<serde_json::Value, CryptoError> {
    let Some((&version, rest)) = raw.split_first() else {
        return Err(CryptoError::InvalidLoginBlock(
            "login block is empty".to_owned(),
        ));
    };
    if version != 0x00 {
        return Err(CryptoError::UnsupportedVersion(version));
    }
    let Some((nonce, ciphertext)) = rest.split_first_chunk::<24>() else {
        return Err(CryptoError::InvalidLoginBlock(
            "login block shorter than 25-byte header".to_owned(),
        ));
    };

    let cipher = XSalsa20Poly1305::new(symmetric_key.into());
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    serde_json::from_slice(&plaintext).map_err(|err| CryptoError::InvalidJson(err.to_string()))
}

fn slice_exact<const N: usize>(buf: &[u8], offset: usize) -> Result<[u8; N], CryptoError> {
    let slice = buf
        .get(offset..offset + N)
        .ok_or(CryptoError::ScryptFailed)?;
    slice.try_into().map_err(|_| CryptoError::ScryptFailed)
}
