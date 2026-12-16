//! `CryptPad` wire message encryption, decryption, and `Ed25519` signing.

use core::fmt;

use crypto_secretbox::aead::{Aead as _, KeyInit as _};
use crypto_secretbox::{Nonce, XSalsa20Poly1305};
use cryptpad_encoding::{decode_standard_b64, encode_standard_b64};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest as _, Sha512};

use crate::error::CryptoError;
use crate::keys::EditKeys;

/// Decrypted `CryptPad` wire envelope returned by [`decrypt_wire`].
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptedWire {
    /// First 64 characters of the raw wire message (`lastKnownHash` prefix).
    pub server_hash_prefix: String,
    /// Whether the wire message carried a `cp|...|` checkpoint prefix.
    pub is_checkpoint: bool,
    /// Decrypted UTF-8 message plaintext with any legacy bencode `^\d+:` prefix removed.
    pub plaintext: String,
}

impl fmt::Debug for DecryptedWire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedWire")
            .field("server_hash_prefix", &self.server_hash_prefix)
            .field("is_checkpoint", &self.is_checkpoint)
            .field("plaintext", &"[REDACTED]")
            .finish()
    }
}

/// Produces a 64-byte detached `Ed25519` signature using a 64-byte `TweetNaCl` secret key
/// (`seed_32 || pubkey_32`).
///
/// # Errors
///
/// Returns [`CryptoError::InvalidSecretKey`] if the upper 32 bytes of `ed_secret_64` do not
/// match the public key derived from the lower 32-byte seed.
pub fn sign_detached(payload: &[u8], ed_secret_64: &[u8; 64]) -> Result<[u8; 64], CryptoError> {
    let signing_key = signing_key_from_nacl_secret(ed_secret_64)?;
    Ok(signing_key.sign(payload).to_bytes())
}

/// Produces a `TweetNaCl`-style attached `Ed25519` signed message (`sig_64 || payload`).
///
/// # Errors
///
/// Returns [`CryptoError::InvalidSecretKey`] if the upper 32 bytes of `ed_secret_64` do not
/// match the public key derived from the lower 32-byte seed.
pub fn sign_attached(payload: &[u8], ed_secret_64: &[u8; 64]) -> Result<Vec<u8>, CryptoError> {
    let sig = sign_detached(payload, ed_secret_64)?;
    let mut attached = Vec::with_capacity(64 + payload.len());
    attached.extend_from_slice(&sig);
    attached.extend_from_slice(payload);
    Ok(attached)
}

/// Encrypts and signs a `CryptPad` wire message using a caller-supplied 24-byte `nonce`.
///
/// If `plaintext` starts with `"[4"` (a `ChainPad` checkpoint message), prepends
/// `cp|{base64(SHA-512(plaintext)[0..8])}|` to the Base64 signed envelope.
///
/// # Errors
///
/// Returns [`CryptoError::EncryptionFailed`] if `XSalsa20Poly1305` encryption fails, or
/// [`CryptoError::InvalidSecretKey`] if `keys.sign_key` is inconsistent.
pub fn encrypt_wire_with_nonce(
    plaintext: &str,
    nonce: [u8; 24],
    keys: &EditKeys,
) -> Result<String, CryptoError> {
    let cipher = XSalsa20Poly1305::new((&keys.view.crypt_key).into());
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_bytes())
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let inner = format!(
        "{}|{}",
        encode_standard_b64(&nonce),
        encode_standard_b64(&ciphertext)
    );
    let signed = sign_attached(inner.as_bytes(), &keys.sign_key)?;
    let wire_msg = encode_standard_b64(&signed);

    if plaintext.starts_with("[4") {
        let digest: [u8; 64] = Sha512::digest(plaintext.as_bytes()).into();
        let cp_id_bytes = digest
            .first_chunk::<8>()
            .ok_or(CryptoError::EncryptionFailed)?;
        let cp_id = encode_standard_b64(cp_id_bytes);
        Ok(format!("cp|{cp_id}|{wire_msg}"))
    } else {
        Ok(wire_msg)
    }
}

/// Encrypts and signs a `CryptPad` wire message with a fresh random 24-byte nonce.
///
/// # Errors
///
/// Returns the same errors as [`encrypt_wire_with_nonce`].
pub fn encrypt_wire(plaintext: &str, keys: &EditKeys) -> Result<String, CryptoError> {
    let mut nonce = [0u8; 24];
    rand::fill(&mut nonce);
    encrypt_wire_with_nonce(plaintext, nonce, keys)
}

/// Verifies (when `validate_key` is `Some`) and decrypts a `CryptPad` wire message.
///
/// Records the first 64 characters of `raw_wire`, strips any `cp|([A-Za-z0-9+/=]{0,20}|)?`
/// checkpoint prefix, verifies the attached 64-byte `Ed25519` signature if `validate_key` is
/// provided, opens `base64(nonce)|base64(box)` with `XSalsa20Poly1305`, and removes any legacy
/// `^\d+:` bencode length prefix.
///
/// # Errors
///
/// Returns [`CryptoError::Encoding`] on invalid Base64, [`CryptoError::InvalidWireFormat`] on
/// missing envelope delimiters or truncated envelopes, [`CryptoError::InvalidSignature`] if
/// signature verification fails, [`CryptoError::InvalidNonceLength`] if the nonce is not 24
/// bytes, [`CryptoError::DecryptionFailed`] if `XSalsa20Poly1305` opening fails, or
/// [`CryptoError::InvalidUtf8`] if the inner or decrypted payload is not valid UTF-8.
pub fn decrypt_wire(
    raw_wire: &str,
    crypt_key: &[u8; 32],
    validate_key: Option<&[u8; 32]>,
) -> Result<DecryptedWire, CryptoError> {
    let server_hash_prefix: String = raw_wire.chars().take(64).collect();
    let (is_checkpoint, body) = strip_checkpoint_prefix(raw_wire);

    let signed = decode_standard_b64(body)?;
    let Some((sig_bytes, inner_bytes)) = signed.split_first_chunk::<64>() else {
        return Err(CryptoError::InvalidWireFormat(
            "signed envelope shorter than 64-byte signature".to_owned(),
        ));
    };

    if let Some(vk_bytes) = validate_key {
        let verifying_key =
            VerifyingKey::from_bytes(vk_bytes).map_err(|_| CryptoError::InvalidSignature)?;
        let signature = Signature::from_bytes(sig_bytes);
        verifying_key
            .verify_strict(inner_bytes, &signature)
            .map_err(|_| CryptoError::InvalidSignature)?;
    }

    let inner_str = core::str::from_utf8(inner_bytes).map_err(|_| CryptoError::InvalidUtf8)?;
    let Some((nonce_b64, box_b64)) = inner_str.split_once('|') else {
        return Err(CryptoError::InvalidWireFormat(
            "inner payload missing '|' separator".to_owned(),
        ));
    };

    let nonce_vec = decode_standard_b64(nonce_b64)?;
    let nonce_len = nonce_vec.len();
    let nonce_arr: [u8; 24] =
        nonce_vec
            .try_into()
            .map_err(|_| CryptoError::InvalidNonceLength {
                expected: 24,
                actual: nonce_len,
            })?;
    let box_bytes = decode_standard_b64(box_b64)?;

    let cipher = XSalsa20Poly1305::new(crypt_key.into());
    let plaintext_bytes = cipher
        .decrypt(Nonce::from_slice(&nonce_arr), box_bytes.as_slice())
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let plaintext_raw = String::from_utf8(plaintext_bytes).map_err(|_| CryptoError::InvalidUtf8)?;
    let plaintext = strip_legacy_bencode_prefix(&plaintext_raw).to_owned();

    Ok(DecryptedWire {
        server_hash_prefix,
        is_checkpoint,
        plaintext,
    })
}

fn signing_key_from_nacl_secret(ed_secret_64: &[u8; 64]) -> Result<SigningKey, CryptoError> {
    let (seed_slice, expected_pub) = ed_secret_64.split_at(32);
    let seed: [u8; 32] = seed_slice
        .try_into()
        .map_err(|_| CryptoError::InvalidSecretKey)?;
    let signing_key = SigningKey::from_bytes(&seed);
    if signing_key.verifying_key().as_bytes() != expected_pub {
        return Err(CryptoError::InvalidSecretKey);
    }
    Ok(signing_key)
}

fn strip_checkpoint_prefix(raw: &str) -> (bool, &str) {
    let Some(after_cp) = raw.strip_prefix("cp|") else {
        return (false, raw);
    };

    if let Some(pos) = after_cp.find('|')
        && pos <= 20
        && let Some(cp_id) = after_cp.get(..pos)
        && cp_id.bytes().all(is_checkpoint_id_byte)
        && let Some(rest) = after_cp.get(pos + 1..)
    {
        return (true, rest);
    }

    (true, after_cp)
}

const fn is_checkpoint_id_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'='
}

fn strip_legacy_bencode_prefix(s: &str) -> &str {
    let digit_count = s.bytes().take_while(u8::is_ascii_digit).count();
    if digit_count > 0
        && let Some(after_digits) = s.get(digit_count..)
        && let Some(rest) = after_digits.strip_prefix(':')
    {
        return rest;
    }
    s
}
