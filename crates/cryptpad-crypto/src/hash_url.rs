//! Parsing for `CryptPad` v2 pad and file URLs (full URLs and relative `CryptDrive` paths).

use core::fmt;

use url::Url;

use crate::error::CryptoError;
use crate::keys::{EditKeys, ViewKeys, derive_edit2, derive_view2};

/// Access mode encoded in a `CryptPad` v2 pad URL fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PadMode {
    /// Read-write edit capability derived from an 18-byte `editKeyStr`.
    Edit,
    /// Read-only view capability derived from a 32-byte `viewKeyStr`.
    View,
}

/// Parsed components of a `CryptPad` v2 pad URL or relative `CryptDrive` `href`.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedPadUrl {
    /// Scheme and authority (`https://host[:port]`), or `""` for relative paths.
    pub origin: String,
    /// `CryptPad` application name (for example `code`, `pad`, `kanban`, `doc`, `drive`).
    pub app: String,
    /// Hash format version (`2` for v2 pads).
    pub version: u8,
    /// Access mode (`edit` or `view`).
    pub mode: PadMode,
    /// Hash Base64 key string (`editKeyStr` or `viewKeyStr`).
    pub key_str: String,
    /// Whether the URL fragment includes the `/p/` password-protection marker.
    pub has_password: bool,
}

impl fmt::Debug for ParsedPadUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedPadUrl")
            .field("origin", &self.origin)
            .field("app", &self.app)
            .field("version", &self.version)
            .field("mode", &self.mode)
            .field("key_str", &"[REDACTED]")
            .field("has_password", &self.has_password)
            .finish()
    }
}

/// Parsed components of a `CryptPad` v2 file (blob) URL or relative `CryptDrive` `href`.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedFileUrl {
    /// Scheme and authority (`https://host[:port]`), or `""` for relative paths.
    pub origin: String,
    /// Hash Base64 file key string (`fileKeyStr`).
    pub key_str: String,
    /// Whether the URL fragment includes the `/p/` password-protection marker.
    pub has_password: bool,
}

impl fmt::Debug for ParsedFileUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedFileUrl")
            .field("origin", &self.origin)
            .field("key_str", &"[REDACTED]")
            .field("has_password", &self.has_password)
            .finish()
    }
}

/// Resolved cryptographic keys for a v2 `CryptPad` pad.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PadKeys {
    /// Full read-write edit keys (includes derived [`ViewKeys`]).
    Edit(EditKeys),
    /// Read-only view keys.
    View(ViewKeys),
}

/// Parses a `CryptPad` v2 pad URL, relative `CryptDrive` `href`, or bare v2 pad hash.
///
/// Accepts:
/// - Full URLs: `https://<host>/<app>/#/2/<app>/<mode>/<key>/[p/][options...]`
/// - Relative paths: `/<app>/#/2/<app>/<mode>/<key>/[p/][options...]` (sets `origin = ""`)
/// - Bare v2 hashes: `/2/<app>/<mode>/<key>/[p/][options...]` (sets `origin = ""`)
///
/// # Errors
///
/// Returns [`CryptoError::InvalidUrl`] if the URL or fragment structure is malformed, or
/// [`CryptoError::UnsupportedVersion`] if the hash version is not `2`.
pub fn parse_pad_url(raw: &str) -> Result<ParsedPadUrl, CryptoError> {
    let (origin, fragment) = split_origin_and_fragment(raw)?;
    let segments = split_v2_fragment(fragment)?;

    let Some(&version_str) = segments.first() else {
        return Err(CryptoError::InvalidUrl(
            "pad URL fragment requires /<version>/<app>/<mode>/<key>/".to_owned(),
        ));
    };

    let version = parse_version(version_str)?;
    if version != 2 {
        return Err(CryptoError::UnsupportedVersion(version));
    }

    let (Some(&app), Some(&mode_str), Some(&key_str)) =
        (segments.get(1), segments.get(2), segments.get(3))
    else {
        return Err(CryptoError::InvalidUrl(
            "pad URL fragment requires /<version>/<app>/<mode>/<key>/".to_owned(),
        ));
    };
    let tail = segments.get(4..).unwrap_or_default();

    if app.is_empty() {
        return Err(CryptoError::InvalidUrl(
            "pad URL app segment is empty".to_owned(),
        ));
    }

    let mode = if mode_str == "edit" {
        PadMode::Edit
    } else if mode_str == "view" {
        PadMode::View
    } else {
        return Err(CryptoError::InvalidUrl(
            "unknown pad mode; expected 'edit' or 'view'".to_owned(),
        ));
    };

    if key_str.is_empty() {
        return Err(CryptoError::InvalidUrl(
            "pad URL key segment is empty".to_owned(),
        ));
    }

    let has_password = tail.contains(&"p");

    Ok(ParsedPadUrl {
        origin,
        app: app.to_owned(),
        version,
        mode,
        key_str: key_str.to_owned(),
        has_password,
    })
}

/// Parses a `CryptPad` v2 file (blob) URL, relative `CryptDrive` `href`, or bare v2 file hash.
///
/// Accepts:
/// - Full URLs: `https://<host>/file/#/2/file/<fileKeyStr>/[p/]`
/// - Relative paths: `/file/#/2/file/<fileKeyStr>/[p/]` (sets `origin = ""`)
/// - Bare v2 hashes: `/2/file/<fileKeyStr>/[p/]` (sets `origin = ""`)
///
/// # Errors
///
/// Returns [`CryptoError::InvalidUrl`] if the URL or fragment structure is malformed, or
/// [`CryptoError::UnsupportedVersion`] if the hash version is not `2`.
pub fn parse_file_url(raw: &str) -> Result<ParsedFileUrl, CryptoError> {
    let (origin, fragment) = split_origin_and_fragment(raw)?;
    let segments = split_v2_fragment(fragment)?;

    let Some(&version_str) = segments.first() else {
        return Err(CryptoError::InvalidUrl(
            "file URL fragment requires /<version>/file/<key>/".to_owned(),
        ));
    };

    let version = parse_version(version_str)?;
    if version != 2 {
        return Err(CryptoError::UnsupportedVersion(version));
    }

    let (Some(&kind), Some(&key_str)) = (segments.get(1), segments.get(2)) else {
        return Err(CryptoError::InvalidUrl(
            "file URL fragment requires /<version>/file/<key>/".to_owned(),
        ));
    };
    let tail = segments.get(3..).unwrap_or_default();

    if kind != "file" {
        return Err(CryptoError::InvalidUrl(
            "expected 'file' fragment kind".to_owned(),
        ));
    }

    if key_str.is_empty() {
        return Err(CryptoError::InvalidUrl(
            "file URL key segment is empty".to_owned(),
        ));
    }

    let has_password = tail.contains(&"p");

    Ok(ParsedFileUrl {
        origin,
        key_str: key_str.to_owned(),
        has_password,
    })
}

/// Resolves v2 pad keys from a [`ParsedPadUrl`] and optional password.
///
/// # Errors
///
/// Returns [`CryptoError::UnsupportedVersion`] if `url.version != 2`,
/// [`CryptoError::PasswordRequired`] if `url.has_password` is `true` and `password` is `None`
/// or empty, or any key-derivation error from [`derive_edit2`] / [`derive_view2`].
pub fn resolve_pad_keys(
    url: &ParsedPadUrl,
    password: Option<&str>,
) -> Result<PadKeys, CryptoError> {
    if url.version != 2 {
        return Err(CryptoError::UnsupportedVersion(url.version));
    }
    if url.has_password {
        let has_non_empty_password = match password {
            None => false,
            Some(pw) => !pw.is_empty(),
        };
        if !has_non_empty_password {
            return Err(CryptoError::PasswordRequired);
        }
    }
    match url.mode {
        PadMode::Edit => Ok(PadKeys::Edit(derive_edit2(&url.key_str, password)?)),
        PadMode::View => Ok(PadKeys::View(derive_view2(&url.key_str, password)?)),
    }
}

fn split_origin_and_fragment(raw: &str) -> Result<(String, &str), CryptoError> {
    if raw.contains("://") {
        let parsed = Url::parse(raw)
            .map_err(|err| CryptoError::InvalidUrl(format!("failed to parse URL: {err}")))?;
        let scheme = parsed.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(CryptoError::InvalidUrl(
                "unsupported URL scheme; expected 'http' or 'https'".to_owned(),
            ));
        }
        let origin = parsed.origin().ascii_serialization();
        let Some((_, fragment)) = raw.split_once('#') else {
            return Err(CryptoError::InvalidUrl(
                "URL is missing '#' fragment".to_owned(),
            ));
        };
        Ok((origin, fragment))
    } else if let Some((prefix, fragment)) = raw.split_once('#') {
        if !prefix.is_empty() && (!prefix.starts_with('/') || prefix.starts_with("//")) {
            return Err(CryptoError::InvalidUrl(
                "relative URL prefix before '#' must be empty or start with a single '/'"
                    .to_owned(),
            ));
        }
        Ok((String::new(), fragment))
    } else if is_bare_versioned_hash(raw) {
        Ok((String::new(), raw))
    } else {
        Err(CryptoError::InvalidUrl(
            "relative URL is missing '#' fragment".to_owned(),
        ))
    }
}

fn is_bare_versioned_hash(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix('/') else {
        return false;
    };
    let Some((version_seg, _)) = rest.split_once('/') else {
        return false;
    };
    !version_seg.is_empty() && version_seg.bytes().all(|b| b.is_ascii_digit())
}

fn split_v2_fragment(fragment: &str) -> Result<Vec<&str>, CryptoError> {
    let Some(without_leading) = fragment.strip_prefix('/') else {
        return Err(CryptoError::InvalidUrl(
            "fragment must start with '/'".to_owned(),
        ));
    };
    let trimmed = without_leading.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(CryptoError::InvalidUrl("fragment is empty".to_owned()));
    }
    Ok(trimmed.split('/').collect())
}

fn parse_version(raw: &str) -> Result<u8, CryptoError> {
    raw.parse::<u8>()
        .map_err(|_| CryptoError::InvalidUrl("invalid version segment".to_owned()))
}
