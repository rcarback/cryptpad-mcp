//! Account `scrypt` login, login-block decryption, `CryptDrive` listing, and `href` resolution.

use core::fmt;

use crypto_secretbox::aead::{Aead as _, KeyInit as _};
use crypto_secretbox::{Nonce, XSalsa20Poly1305};
use cryptpad_crypto::{
    PadKeys, block_url_path, decrypt_login_block, decrypt_wire, derive_account, parse_pad_url,
    resolve_pad_keys,
};
use cryptpad_encoding::{decode_standard_b64, sortify_key_lt};
use serde_json::Value;

use crate::error::ClientError;
use crate::pad::{
    CryptPadClient, normalize_http_origin, origin_to_ws_url, sync_and_replay_channel,
};

/// Single file or pad entry listed from a user's `CryptDrive`.
///
/// Implements a redacted [`fmt::Debug`] so decrypted titles and capability URLs are not leaked.
#[derive(Clone, PartialEq, Eq)]
pub struct DriveItem {
    /// Entry identifier within `filesData`.
    pub id: String,
    /// Decrypted display title of the drive item.
    pub title: String,
    /// Hex channel identifier associated with the item.
    pub channel: String,
    /// Resolved relative or absolute capability URL (`href` or fallback `roHref`).
    pub href: Option<String>,
    /// Whether `href` resolved through a read-only `roHref` fallback.
    pub read_only: bool,
}

impl fmt::Debug for DriveItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DriveItem")
            .field("id", &self.id)
            .field("title", &"[REDACTED]")
            .field("channel", &self.channel)
            .field("href", &self.href.as_ref().map(|_| "[REDACTED]"))
            .field("read_only", &self.read_only)
            .finish()
    }
}

/// Resolves a `CryptDrive` entry's `href` and `roHref` capability URLs, matching
/// `CryptPad.Drive.resolveHref` in `CryptPad/Drive.lean`.
///
/// - If `href` contains `'#'`, returns `Some((href, false))` unchanged.
/// - Otherwise, if `drive_crypt_key` is `Some` and decrypting `href` yields a plaintext URL
///   containing `'#'`, returns `Some((decrypted, false))`.
/// - Otherwise, falls back to `ro_href` with `read_only = true`, or `None` if absent.
#[must_use]
pub fn resolve_drive_href(
    href: Option<&str>,
    ro_href: Option<&str>,
    drive_crypt_key: Option<&[u8; 32]>,
) -> Option<(String, bool)> {
    if let Some(h) = href {
        if h.contains('#') {
            return Some((h.to_owned(), false));
        }
        if let Some(key) = drive_crypt_key
            && let Some(plain) = decrypt_drive_href(h, key)
            && plain.contains('#')
        {
            return Some((plain, false));
        }
    }
    ro_href.map(|ro| (ro.to_owned(), true))
}

fn decrypt_drive_href(encoded: &str, key: &[u8; 32]) -> Option<String> {
    if let Some((nonce_b64, box_b64)) = encoded.split_once('|')
        && let Ok(nonce_vec) = decode_standard_b64(nonce_b64)
        && let Ok(nonce_arr) = <[u8; 24]>::try_from(nonce_vec)
        && let Ok(box_bytes) = decode_standard_b64(box_b64)
    {
        let cipher = XSalsa20Poly1305::new(key.into());
        if let Ok(plain_bytes) = cipher.decrypt(Nonce::from_slice(&nonce_arr), box_bytes.as_slice())
            && let Ok(plain) = String::from_utf8(plain_bytes)
        {
            return Some(plain);
        }
    }

    if let Ok(decoded) = decode_standard_b64(encoded)
        && let Some((nonce_arr, box_bytes)) = decoded.split_first_chunk::<24>()
    {
        let cipher = XSalsa20Poly1305::new(key.into());
        if let Ok(plain_bytes) = cipher.decrypt(Nonce::from_slice(nonce_arr), box_bytes)
            && let Ok(plain) = String::from_utf8(plain_bytes)
        {
            return Some(plain);
        }
    }

    decrypt_wire(encoded, key, None)
        .ok()
        .map(|dec| dec.plaintext)
}

fn resolve_drive_href_with_keys(
    href: Option<&str>,
    ro_href: Option<&str>,
    keys: &[&[u8; 32]],
) -> Option<(String, bool)> {
    for &key in keys {
        if let Some(resolved) = resolve_drive_href(href, None, Some(key)) {
            return Some(resolved);
        }
    }
    resolve_drive_href(href, ro_href, None)
}

impl CryptPadClient {
    /// Resolves a `CryptDrive` entry's `href` and `roHref` capability URLs.
    #[must_use]
    pub fn resolve_drive_href(
        href: Option<&str>,
        ro_href: Option<&str>,
        drive_crypt_key: Option<&[u8; 32]>,
    ) -> Option<(String, bool)> {
        resolve_drive_href(href, ro_href, drive_crypt_key)
    }

    /// Logs into a `CryptPad` account via `scrypt`, fetches and decrypts the login block, and
    /// lists all `filesData` items from the account's `CryptDrive`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::MfaRequired`] if the server returns HTTP 401 on the login block,
    /// [`ClientError::HttpStatus`] for other non-success HTTP statuses, [`ClientError::Crypto`]
    /// if derivation or decryption fails, [`ClientError::InvalidDocument`] if the login block or
    /// `CryptDrive` JSON is malformed, or transport/`ChainPad` errors.
    pub async fn list_drive(
        &self,
        origin: &str,
        username: &str,
        password: &str,
        custom_salt: &str,
    ) -> Result<Vec<DriveItem>, ClientError> {
        let base_origin = normalize_http_origin(origin)?;
        let account = derive_account(username, password, custom_salt)?;
        let block_url = format!("{base_origin}{}", block_url_path(&account));

        let resp = self.http().get(&block_url).send().await?;
        let status = resp.status().as_u16();
        if status == 401 {
            return Err(ClientError::MfaRequired);
        }
        if !resp.status().is_success() {
            return Err(ClientError::HttpStatus {
                status,
                context: "fetch login block",
            });
        }

        let block_bytes = resp.bytes().await?;
        let block_json = decrypt_login_block(&block_bytes, &account.block_symmetric)?;
        let user_hash = block_json
            .get("User_hash")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ClientError::InvalidDocument("login block missing User_hash".to_owned())
            })?;

        let parsed_drive = parse_pad_url(user_hash)?;
        Box::pin(self.list_drive_from_parsed(&base_origin, &parsed_drive, None)).await
    }

    /// Lists entries from a `CryptDrive` or shared folder capability URL directly without
    /// requiring account login credentials.
    ///
    /// Supports both `/drive/#/2/drive/edit/...` (decrypting encrypted `href` values with
    /// `secondary_key` / `crypt_key`) and `/drive/#/2/drive/view/...` (falling back to
    /// `roHref`), plus `/p/` password-protected links.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Crypto`] if `drive_url` is malformed or requires a `/p/` password,
    /// [`ClientError::InvalidUrl`] if `drive_url` omits an `http://`/`https://` origin,
    /// [`ClientError::InvalidDocument`] if the `CryptDrive` JSON is malformed, or
    /// transport/`ChainPad` errors.
    pub async fn list_drive_url(
        &self,
        drive_url: &str,
        password: Option<&str>,
    ) -> Result<Vec<DriveItem>, ClientError> {
        let parsed_drive = parse_pad_url(drive_url)?;
        let base_origin = normalize_http_origin(&parsed_drive.origin)?;
        Box::pin(self.list_drive_from_parsed(&base_origin, &parsed_drive, password)).await
    }

    async fn list_drive_from_parsed(
        &self,
        base_origin: &str,
        parsed_drive: &cryptpad_crypto::ParsedPadUrl,
        password: Option<&str>,
    ) -> Result<Vec<DriveItem>, ClientError> {
        let drive_keys = resolve_pad_keys(parsed_drive, password)?;
        let (drive_channel, crypt_key, validate_key, owned_href_keys) = match &drive_keys {
            PadKeys::Edit(edit) => (
                edit.view.channel.0.as_str(),
                &edit.view.crypt_key,
                Some(edit.validate_key),
                vec![
                    edit.href_crypt_key(),
                    edit.secondary_key,
                    edit.view.crypt_key,
                ],
            ),
            PadKeys::View(view) => (view.channel.0.as_str(), &view.crypt_key, None, Vec::new()),
        };
        let decrypt_href_keys: Vec<&[u8; 32]> = owned_href_keys.iter().collect();

        let ws_url = origin_to_ws_url(base_origin)?;
        let (mut session, state) = Box::pin(sync_and_replay_channel(
            &ws_url,
            drive_channel,
            crypt_key,
            validate_key,
        ))
        .await?;
        let _ = session.leave(drive_channel, "").await;

        parse_drive_items(&state.doc, &decrypt_href_keys)
    }
}

fn parse_drive_items(
    raw_doc: &str,
    drive_href_keys: &[&[u8; 32]],
) -> Result<Vec<DriveItem>, ClientError> {
    if raw_doc.is_empty() {
        return Ok(Vec::new());
    }

    let root: Value = serde_json::from_str(raw_doc).map_err(|err| {
        ClientError::InvalidDocument(format!("CryptDrive document is not valid JSON: {err}"))
    })?;
    let Some(files_val) = root.get("filesData") else {
        return Ok(Vec::new());
    };
    let files_map = match files_val {
        Value::Null => return Ok(Vec::new()),
        Value::Object(map) => map,
        Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            return Err(ClientError::InvalidDocument(
                "CryptDrive filesData must be a JSON object".to_owned(),
            ));
        }
    };

    let mut items = Vec::with_capacity(files_map.len());
    for (id, entry_val) in files_map {
        let Some(entry) = entry_val.as_object() else {
            continue;
        };
        let title = entry
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let channel = entry
            .get("channel")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let raw_href = entry
            .get("href")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let raw_ro_href = entry
            .get("roHref")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());

        let (href, read_only) =
            match resolve_drive_href_with_keys(raw_href, raw_ro_href, drive_href_keys) {
                Some((resolved, ro)) => (Some(resolved), ro),
                None => (None, false),
            };

        items.push(DriveItem {
            id: id.clone(),
            title,
            channel,
            href,
            read_only,
        });
    }

    items.sort_by(|a, b| {
        if a.id == b.id {
            core::cmp::Ordering::Equal
        } else if sortify_key_lt(&a.id, &b.id) {
            core::cmp::Ordering::Less
        } else {
            core::cmp::Ordering::Greater
        }
    });

    Ok(items)
}
