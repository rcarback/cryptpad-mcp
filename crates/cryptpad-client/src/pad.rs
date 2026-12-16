//! High-level `CryptPad` pad read and optimistic write operations.

use core::fmt;

use cryptpad_chainpad::{
    ChainState, Message, WriteOutcome, build_next_messages, replay_history, try_optimistic_write,
};
use cryptpad_crypto::{
    EditKeys, PadKeys, PadMode, decrypt_wire, encrypt_wire, parse_pad_url, resolve_pad_keys,
};
use cryptpad_encoding::{decode_standard_b64, encode_standard_b64, sortify_json};
use cryptpad_netflux::NetfluxSession;
use serde_json::{Map, Value};
use tracing::debug;
use url::Url;

use crate::error::ClientError;

/// Materialized `CryptPad` pad document returned by read and write operations.
///
/// Implements a redacted [`fmt::Debug`] so decrypted document contents are not leaked in logs.
#[derive(Clone, PartialEq, Eq)]
pub struct PadDocument {
    /// `CryptPad` application name (for example `"code"`, `"pad"`, or `"kanban"`).
    pub app: String,
    /// 32-character lowercase hex `Netflux` channel ID.
    pub channel: String,
    /// `ChainPad` SHA-256 hex digest of the latest applied wire message.
    pub head_msg_hash: String,
    /// Full materialized `ChainPad` document string (typically `Sortify`-canonicalized JSON).
    pub raw_json: String,
    /// Extracted plain-text `"content"` field when the pad stores a string `"content"` property.
    pub content_text: Option<String>,
    /// Whether the pad was opened using a read-only `/view/` capability.
    pub read_only: bool,
}

impl fmt::Debug for PadDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PadDocument")
            .field("app", &self.app)
            .field("channel", &self.channel)
            .field("head_msg_hash", &self.head_msg_hash)
            .field("raw_json", &"[REDACTED]")
            .field("content_text", &"[REDACTED]")
            .field("read_only", &self.read_only)
            .finish()
    }
}

/// Async high-level `CryptPad` client for pads, `CryptDrive`, and encrypted blobs.
#[derive(Debug, Clone)]
pub struct CryptPadClient {
    http: reqwest::Client,
}

impl CryptPadClient {
    /// Creates a new [`CryptPadClient`] with a default reusable `reqwest::Client`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Http`] if the underlying HTTP client fails to initialize.
    pub fn new() -> Result<Self, ClientError> {
        let http = reqwest::Client::builder().build()?;
        Ok(Self { http })
    }

    /// Creates a new [`CryptPadClient`] backed by a caller-configured `reqwest::Client`.
    #[must_use]
    pub const fn with_http_client(http: reqwest::Client) -> Self {
        Self { http }
    }

    pub(crate) const fn http(&self) -> &reqwest::Client {
        &self.http
    }

    /// Reads and decrypts a `CryptPad` v2 pad document from its Netflux channel.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Crypto`] if the URL is malformed or a required `/p/` password is
    /// missing, [`ClientError::InvalidUrl`] if the URL omits an `http://`/`https://` origin, or
    /// transport, decryption, or `ChainPad` replay errors.
    pub async fn read_pad(
        &self,
        url: &str,
        password: Option<&str>,
    ) -> Result<PadDocument, ClientError> {
        let parsed = parse_pad_url(url)?;
        let keys = resolve_pad_keys(&parsed, password)?;
        let ws_url = origin_to_ws_url(&parsed.origin)?;

        let (channel, crypt_key, initial_vk, read_only) = match &keys {
            PadKeys::Edit(edit) => (
                edit.view.channel.0.as_str(),
                &edit.view.crypt_key,
                Some(edit.validate_key),
                false,
            ),
            PadKeys::View(view) => (view.channel.0.as_str(), &view.crypt_key, None, true),
        };

        let (mut session, state) = Box::pin(sync_and_replay_channel(
            &ws_url, channel, crypt_key, initial_vk,
        ))
        .await?;
        let _ = session.leave(channel, "").await;

        Ok(build_pad_document(&parsed.app, channel, state, read_only))
    }

    /// Updates a `CryptPad` v2 pad document using the optimistic read-check-write protocol.
    ///
    /// For `/code/` pads, updates the `"content"` string field while preserving all existing JSON
    /// fields (`metadata`, `highlightMode`, `authormarks`, etc.) and re-serializing with
    /// `Sortify` canonical key ordering. Performs up to `max_retries` retries after the initial
    /// attempt if a concurrent remote broadcast advances the channel head before our `ACK`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::ReadOnlyPad`] immediately for `/view/` URLs before opening any
    /// network connection, [`ClientError::Crypto`] for invalid URLs or missing `/p/` passwords,
    /// [`ClientError::WriteConflict`] if concurrent writes exhaust `max_retries`, or
    /// transport/decryption/`ChainPad` errors.
    pub async fn write_pad_content(
        &self,
        url: &str,
        password: Option<&str>,
        new_content: &str,
        max_retries: usize,
    ) -> Result<PadDocument, ClientError> {
        let parsed = parse_pad_url(url)?;
        if parsed.mode == PadMode::View {
            return Err(ClientError::ReadOnlyPad);
        }

        let keys = resolve_pad_keys(&parsed, password)?;
        let edit_keys = match keys {
            PadKeys::Edit(edit) => edit,
            PadKeys::View(_) => return Err(ClientError::ReadOnlyPad),
        };
        let ws_url = origin_to_ws_url(&parsed.origin)?;
        let channel = edit_keys.view.channel.0.as_str();

        let (mut session, mut state) = Box::pin(sync_and_replay_channel(
            &ws_url,
            channel,
            &edit_keys.view.crypt_key,
            Some(edit_keys.validate_key),
        ))
        .await?;

        let mut attempt: usize = 0;
        loop {
            let target_json = build_target_json(&parsed.app, &state.doc, new_content)?;
            let outbound = build_next_messages(&state, &target_json)?;
            if outbound.is_empty() {
                let _ = session.leave(channel, "").await;
                return Ok(build_pad_document(&parsed.app, channel, state, false));
            }

            match Box::pin(broadcast_optimistic_batch(
                &mut session,
                &ws_url,
                channel,
                &edit_keys,
                &state,
                &outbound,
            ))
            .await?
            {
                BatchOutcome::Committed(next_state) => {
                    let _ = session.leave(channel, "").await;
                    return Ok(build_pad_document(&parsed.app, channel, next_state, false));
                }
                BatchOutcome::Conflict {
                    rebased_state,
                    expected_head,
                    actual_head,
                } => {
                    debug!(
                        channel,
                        attempt,
                        max_retries,
                        "optimistic write raced with concurrent peer; rebasing"
                    );
                    state = rebased_state;
                    if attempt == max_retries {
                        let _ = session.leave(channel, "").await;
                        return Err(ClientError::WriteConflict {
                            attempts: attempt.saturating_add(1),
                            expected_head,
                            actual_head,
                        });
                    }
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }
}

enum BatchOutcome {
    Committed(ChainState),
    Conflict {
        rebased_state: ChainState,
        expected_head: String,
        actual_head: String,
    },
}

async fn broadcast_optimistic_batch(
    session: &mut NetfluxSession,
    ws_url: &str,
    channel: &str,
    edit_keys: &EditKeys,
    initial_state: &ChainState,
    outbound: &[Message],
) -> Result<BatchOutcome, ClientError> {
    let mut working_state = initial_state.clone();

    for msg in outbound {
        let candidate_state = match try_optimistic_write(&working_state, msg)? {
            WriteOutcome::Accepted(next) => next,
            WriteOutcome::StaleHead { expected, actual } => {
                return Ok(BatchOutcome::Conflict {
                    rebased_state: working_state,
                    expected_head: expected,
                    actual_head: actual,
                });
            }
        };

        let wire_plain = msg.to_wire_string()?;
        let ciphertext = encrypt_wire(&wire_plain, edit_keys)?;
        let ack = session.broadcast(channel, &ciphertext).await?;

        if ack.remote_messages_before_ack.is_empty() {
            working_state = candidate_state;
            continue;
        }

        let mut diverged = false;
        for remote_wire in &ack.remote_messages_before_ack {
            let dec = decrypt_wire(
                remote_wire,
                &edit_keys.view.crypt_key,
                Some(&edit_keys.validate_key),
            )?;
            let remote_msg = Message::from_wire_string(&dec.plaintext)?;
            match try_optimistic_write(&working_state, &remote_msg)? {
                WriteOutcome::Accepted(next) => {
                    working_state = next;
                }
                WriteOutcome::StaleHead { .. } => {
                    diverged = true;
                    break;
                }
            }
        }

        if diverged {
            let _ = session.leave(channel, "").await;
            let (fresh_session, synced_state) = Box::pin(sync_and_replay_channel(
                ws_url,
                channel,
                &edit_keys.view.crypt_key,
                Some(edit_keys.validate_key),
            ))
            .await?;
            *session = fresh_session;
            if synced_state.head_msg_hash == candidate_state.head_msg_hash {
                working_state = synced_state;
                continue;
            }
            return Ok(BatchOutcome::Conflict {
                expected_head: msg.last_msg_hash.clone(),
                actual_head: synced_state.head_msg_hash.clone(),
                rebased_state: synced_state,
            });
        }

        match try_optimistic_write(&working_state, msg)? {
            WriteOutcome::Accepted(next) => {
                working_state = next;
            }
            WriteOutcome::StaleHead { expected, actual } => {
                return Ok(BatchOutcome::Conflict {
                    rebased_state: working_state,
                    expected_head: expected,
                    actual_head: actual,
                });
            }
        }
    }

    Ok(BatchOutcome::Committed(working_state))
}

pub(crate) async fn sync_and_replay_channel(
    ws_url: &str,
    channel: &str,
    crypt_key: &[u8; 32],
    initial_vk: Option<[u8; 32]>,
) -> Result<(NetfluxSession, ChainState), ClientError> {
    let mut session = NetfluxSession::connect(ws_url).await?;
    let vk_b64 = initial_vk.as_ref().map(|vk| encode_standard_b64(vk));
    let synced = session
        .join_and_sync(channel, vk_b64.as_deref(), &[])
        .await?;

    let effective_vk = match initial_vk {
        Some(vk) => Some(vk),
        None => match synced.validate_key.as_deref() {
            Some(server_vk_b64) => {
                let decoded = decode_standard_b64(server_vk_b64)?;
                let arr: [u8; 32] = decoded.try_into().map_err(|_| {
                    ClientError::InvalidProtocol(
                        "History Keeper validateKey must decode to 32 bytes".to_owned(),
                    )
                })?;
                Some(arr)
            }
            None => None,
        },
    };

    let mut plaintexts = Vec::with_capacity(synced.messages.len());
    for wire in &synced.messages {
        let dec = decrypt_wire(wire, crypt_key, effective_vk.as_ref())?;
        plaintexts.push(dec.plaintext);
    }

    let state = replay_history(&plaintexts)?;
    Ok((session, state))
}

pub(crate) fn normalize_http_origin(origin: &str) -> Result<String, ClientError> {
    if origin.is_empty() {
        return Err(ClientError::InvalidUrl(
            "URL must include an http:// or https:// origin".to_owned(),
        ));
    }
    let parsed = Url::parse(origin)
        .map_err(|_| ClientError::InvalidUrl("failed to parse origin URL".to_owned()))?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(ClientError::InvalidUrl(
            "origin URL must use http:// or https://".to_owned(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(ClientError::InvalidUrl(
            "origin URL is missing host".to_owned(),
        ));
    }
    Ok(parsed.origin().ascii_serialization())
}

pub(crate) fn origin_to_ws_url(origin: &str) -> Result<String, ClientError> {
    let normalized = normalize_http_origin(origin)?;
    if let Some(rest) = normalized.strip_prefix("https://") {
        Ok(format!("wss://{rest}/cryptpad_websocket"))
    } else if let Some(rest) = normalized.strip_prefix("http://") {
        Ok(format!("ws://{rest}/cryptpad_websocket"))
    } else {
        Err(ClientError::InvalidUrl(
            "origin URL must use http:// or https://".to_owned(),
        ))
    }
}

fn build_pad_document(app: &str, channel: &str, state: ChainState, read_only: bool) -> PadDocument {
    let content_text = extract_content_text(&state.doc);
    PadDocument {
        app: app.to_owned(),
        channel: channel.to_owned(),
        head_msg_hash: state.head_msg_hash,
        raw_json: state.doc,
        content_text,
        read_only,
    }
}

fn extract_content_text(raw_json: &str) -> Option<String> {
    if raw_json.is_empty() {
        return None;
    }
    let parsed: Value = serde_json::from_str(raw_json).ok()?;
    parsed
        .get("content")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn build_target_json(
    app: &str,
    current_raw_json: &str,
    new_content: &str,
) -> Result<String, ClientError> {
    if app == "code" {
        let mut map = if current_raw_json.is_empty() {
            Map::new()
        } else {
            let parsed: Value = serde_json::from_str(current_raw_json).map_err(|err| {
                ClientError::InvalidDocument(format!("existing code pad is not valid JSON: {err}"))
            })?;
            match parsed {
                Value::Object(m) => m,
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::String(_)
                | Value::Array(_) => {
                    return Err(ClientError::InvalidDocument(
                        "existing code pad root must be a JSON object".to_owned(),
                    ));
                }
            }
        };
        let _ = map.insert("content".to_owned(), Value::String(new_content.to_owned()));
        return Ok(sortify_json(&Value::Object(map)));
    }

    if let Ok(parsed_new) = serde_json::from_str::<Value>(new_content) {
        match parsed_new {
            Value::Object(_) | Value::Array(_) => return Ok(sortify_json(&parsed_new)),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }

    if !current_raw_json.is_empty()
        && let Ok(Value::Object(mut map)) = serde_json::from_str::<Value>(current_raw_json)
        && map.get("content").and_then(Value::as_str).is_some()
    {
        let _ = map.insert("content".to_owned(), Value::String(new_content.to_owned()));
        return Ok(sortify_json(&Value::Object(map)));
    }

    Ok(new_content.to_owned())
}
