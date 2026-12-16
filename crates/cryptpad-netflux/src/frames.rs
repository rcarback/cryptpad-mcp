//! Netflux JSON-array wire frames and History Keeper direct message codecs.

use serde_json::{Value, json};

use crate::error::NetfluxError;

/// Client-to-server Netflux WebSocket frame (Section 5.1).
///
/// Mirrors `CryptPad.Netflux.ClientFrame` in `CryptPad/Netflux.lean`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientFrame {
    /// Keepalive ping: `[<seq>, "PING"]`.
    Ping(u64),
    /// Reply to a server ping: `[0, <sender>, "PONG"]`.
    Pong(String),
    /// Request membership in a channel: `[<seq>, "JOIN", <chanId>]`.
    Join(u64, String),
    /// Depart a channel: `[<seq>, "LEAVE", <chanId>, <reason>]`.
    Leave(u64, String, String),
    /// Broadcast to a channel or send a direct message to a peer: `[<seq>, "MSG", <target>, <payload>]`.
    Msg(u64, String, String),
}

impl ClientFrame {
    /// Encodes this frame to its compact Netflux JSON-array wire text.
    ///
    /// # Errors
    ///
    /// Returns [`NetfluxError::Json`] if JSON serialization fails.
    pub fn encode(&self) -> Result<String, NetfluxError> {
        let value = match self {
            Self::Ping(seq) => json!([seq, "PING"]),
            Self::Pong(sender) => json!([0, sender, "PONG"]),
            Self::Join(seq, chan) => json!([seq, "JOIN", chan]),
            Self::Leave(seq, chan, reason) => json!([seq, "LEAVE", chan, reason]),
            Self::Msg(seq, target, payload) => json!([seq, "MSG", target, payload]),
        };
        Ok(serde_json::to_string(&value)?)
    }

    /// Decodes a compact Netflux JSON-array client wire frame.
    ///
    /// # Errors
    ///
    /// Returns [`NetfluxError::Json`] if `text` is not valid JSON, or
    /// [`NetfluxError::InvalidFrame`] if it does not match a known client frame shape.
    pub fn decode(text: &str) -> Result<Self, NetfluxError> {
        let value: Value = serde_json::from_str(text)?;
        let Some(arr) = value.as_array() else {
            return Err(NetfluxError::InvalidFrame(
                "client frame must be a JSON array".to_owned(),
            ));
        };
        let seq = require_u64(arr.first(), "client frame seq")?;

        if seq == 0 {
            let sender = require_str(arr.get(1), "PONG sender")?;
            let cmd = require_str(arr.get(2), "zero-seq client command")?;
            if cmd == "PONG" {
                return Ok(Self::Pong(sender.to_owned()));
            }
            return Err(NetfluxError::InvalidFrame(format!(
                "unknown zero-seq client command: {cmd}"
            )));
        }

        let cmd = require_str(arr.get(1), "client frame command")?;
        if cmd == "PING" {
            Ok(Self::Ping(seq))
        } else if cmd == "JOIN" {
            let chan = require_str(arr.get(2), "JOIN channel")?;
            Ok(Self::Join(seq, chan.to_owned()))
        } else if cmd == "LEAVE" {
            let chan = require_str(arr.get(2), "LEAVE channel")?;
            let reason = match arr.get(3) {
                Some(v) => value_to_string_or_empty(v)?,
                None => String::new(),
            };
            Ok(Self::Leave(seq, chan.to_owned(), reason))
        } else if cmd == "MSG" {
            let target = require_str(arr.get(2), "MSG target")?;
            let payload = require_str(arr.get(3), "MSG payload")?;
            Ok(Self::Msg(seq, target.to_owned(), payload.to_owned()))
        } else {
            Err(NetfluxError::InvalidFrame(format!(
                "unknown client command: {cmd}"
            )))
        }
    }
}

/// Server-to-client Netflux WebSocket frame (Section 5.1).
///
/// Mirrors `CryptPad.Netflux.ServerFrame` in `CryptPad/Netflux.lean`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerFrame {
    /// Connection identity assignment: `[0, <sender>, "IDENT", <myUid>]`.
    Ident(String, String),
    /// Positive acknowledgement for `PING`, `MSG`, or `LEAVE`: `[<seq>, "ACK"]`.
    Ack(u64),
    /// Positive acknowledgement for `JOIN`: `[<seq>, "JACK", <chanId>]`.
    Jack(u64, String),
    /// Error rejection for request `<seq>`: `[<seq>, "ERROR", <codeStr>, <detail>]`.
    Error(u64, String, String),
    /// Server-initiated ping: `[0, <sender>, "PING"]`.
    Ping(String),
    /// Channel membership notification: `[0, <peerUid>, "JOIN", <chanId>]`.
    Join(String, String),
    /// Channel departure notification: `[0, <peerUid>, "LEAVE", <chanId>, <reason>]`.
    Leave(String, String, String),
    /// Channel broadcast (`target = chanId`) or direct message (`target = myUid`):
    /// `[0, <senderUid>, "MSG", <target>, <payload>]`.
    Msg(String, String, String),
}

impl ServerFrame {
    /// Encodes this frame to its compact Netflux JSON-array wire text.
    ///
    /// # Errors
    ///
    /// Returns [`NetfluxError::Json`] if JSON serialization fails.
    pub fn encode(&self) -> Result<String, NetfluxError> {
        let value = match self {
            Self::Ident(sender, my_uid) => json!([0, sender, "IDENT", my_uid]),
            Self::Ack(seq) => json!([seq, "ACK"]),
            Self::Jack(seq, chan) => json!([seq, "JACK", chan]),
            Self::Error(seq, code, detail) => json!([seq, "ERROR", code, detail]),
            Self::Ping(sender) => json!([0, sender, "PING"]),
            Self::Join(peer, chan) => json!([0, peer, "JOIN", chan]),
            Self::Leave(peer, chan, reason) => json!([0, peer, "LEAVE", chan, reason]),
            Self::Msg(sender, target, payload) => json!([0, sender, "MSG", target, payload]),
        };
        Ok(serde_json::to_string(&value)?)
    }

    /// Decodes a compact Netflux JSON-array server wire frame.
    ///
    /// # Errors
    ///
    /// Returns [`NetfluxError::Json`] if `text` is not valid JSON, or
    /// [`NetfluxError::InvalidFrame`] if it does not match a known server frame shape.
    pub fn decode(text: &str) -> Result<Self, NetfluxError> {
        let value: Value = serde_json::from_str(text)?;
        let Some(arr) = value.as_array() else {
            return Err(NetfluxError::InvalidFrame(
                "server frame must be a JSON array".to_owned(),
            ));
        };
        let seq = require_u64(arr.first(), "server frame seq")?;

        if seq == 0 && arr.get(1).and_then(Value::as_str) != Some("ERROR") {
            let sender = require_str(arr.get(1), "server event sender")?;
            let cmd = require_str(arr.get(2), "server event command")?;
            if cmd == "IDENT" {
                let my_uid = require_str(arr.get(3), "IDENT uid")?;
                return Ok(Self::Ident(sender.to_owned(), my_uid.to_owned()));
            }
            if cmd == "PING" {
                return Ok(Self::Ping(sender.to_owned()));
            }
            if cmd == "JOIN" {
                let chan = require_str(arr.get(3), "JOIN channel")?;
                return Ok(Self::Join(sender.to_owned(), chan.to_owned()));
            }
            if cmd == "LEAVE" {
                let chan = require_str(arr.get(3), "LEAVE channel")?;
                let reason = match arr.get(4) {
                    Some(v) => value_to_string_or_empty(v)?,
                    None => String::new(),
                };
                return Ok(Self::Leave(sender.to_owned(), chan.to_owned(), reason));
            }
            if cmd == "MSG" {
                let target = require_str(arr.get(3), "MSG target")?;
                let payload = require_str(arr.get(4), "MSG payload")?;
                return Ok(Self::Msg(
                    sender.to_owned(),
                    target.to_owned(),
                    payload.to_owned(),
                ));
            }
            return Err(NetfluxError::InvalidFrame(format!(
                "unknown server event command: {cmd}"
            )));
        }

        let cmd = require_str(arr.get(1), "server response command")?;
        if cmd == "ACK" {
            Ok(Self::Ack(seq))
        } else if cmd == "JACK" {
            let chan = require_str(arr.get(2), "JACK channel")?;
            Ok(Self::Jack(seq, chan.to_owned()))
        } else if cmd == "ERROR" {
            let code = require_str(arr.get(2), "ERROR code")?;
            let detail = match arr.get(3) {
                Some(v) => value_to_string_or_empty(v)?,
                None => String::new(),
            };
            Ok(Self::Error(seq, code.to_owned(), detail))
        } else {
            Err(NetfluxError::InvalidFrame(format!(
                "unknown server response command: {cmd}"
            )))
        }
    }
}

/// Structured direct message sent by the History Keeper during channel sync (Section 5.2).
///
/// Mirrors `CryptPad.Netflux.HistoryKeeperMsg` in `CryptPad/Netflux.lean`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryKeeperMsg {
    /// Channel metadata JSON: `{"validateKey":"...","channel":"<chanId>","txid":123456}`.
    Metadata {
        /// History request transaction identifier.
        txid: u64,
        /// Netflux channel identifier.
        channel: String,
        /// Ed25519 validation public key (Standard Base64), if present.
        validate_key: Option<String>,
    },
    /// Individual stored history entry: `[<txid>, <reserved>, <reserved>, "<chanId>", "<wire>", <unixMs>]`.
    HistoryEntry {
        /// History request transaction identifier.
        txid: u64,
        /// Netflux channel identifier.
        channel: String,
        /// Raw encrypted wire message string.
        encrypted_msg: String,
        /// Server timestamp in Unix milliseconds.
        time_ms: u64,
    },
    /// History replay completion marker: `{"state":1,"channel":"<chanId>","txid":123456}`.
    SyncDone {
        /// History request transaction identifier.
        txid: u64,
        /// Netflux channel identifier.
        channel: String,
    },
    /// Channel-level error JSON: `{"error":"...","channel":"<chanId>","message":"..."}`.
    ChannelError {
        /// History request transaction identifier (or `0` when omitted on the wire).
        txid: u64,
        /// Netflux channel identifier.
        channel: String,
        /// Error code such as `EUNKNOWN`, `EDELETED`, or `EXPIRED`.
        code: String,
        /// Error message description.
        message: String,
    },
}

impl HistoryKeeperMsg {
    /// Decodes a History Keeper JSON direct message payload.
    ///
    /// # Errors
    ///
    /// Returns [`NetfluxError::Json`] if `payload` is not valid JSON, or
    /// [`NetfluxError::InvalidFrame`] if the JSON does not match a History Keeper message.
    pub fn decode(payload: &str) -> Result<Self, NetfluxError> {
        Self::decode_with_default_error_txid(payload, 0)
    }

    pub(crate) fn decode_with_default_error_txid(
        payload: &str,
        default_error_txid: u64,
    ) -> Result<Self, NetfluxError> {
        let value: Value = serde_json::from_str(payload)?;
        if let Some(arr) = value.as_array() {
            let txid = require_u64_flexible(arr.first(), "history entry txid")?;
            let channel = require_str(arr.get(3), "history entry channel")?;
            let encrypted_msg = require_str(arr.get(4), "history entry encrypted_msg")?;
            let time_ms = require_u64_flexible(arr.get(5), "history entry time_ms")?;
            return Ok(Self::HistoryEntry {
                txid,
                channel: channel.to_owned(),
                encrypted_msg: encrypted_msg.to_owned(),
                time_ms,
            });
        }

        let Some(obj) = value.as_object() else {
            return Err(NetfluxError::InvalidFrame(
                "history keeper message must be a JSON object or array".to_owned(),
            ));
        };

        if let Some(err_val) = obj.get("error")
            && !err_val.is_null()
            && *err_val != Value::Bool(false)
        {
            let code = require_str(Some(err_val), "channel error code")?;
            let channel = require_str(obj.get("channel"), "channel error channel")?;
            let txid = match obj.get("txid") {
                Some(v) => require_u64_flexible(Some(v), "channel error txid")?,
                None => default_error_txid,
            };
            let message = match obj.get("message") {
                Some(v) => value_to_string_or_empty(v)?,
                None => String::new(),
            };
            return Ok(Self::ChannelError {
                txid,
                channel: channel.to_owned(),
                code: code.to_owned(),
                message,
            });
        }

        if let Some(state_val) = obj.get("state") {
            let state = require_u64_flexible(Some(state_val), "sync state")?;
            if state != 1 {
                return Err(NetfluxError::InvalidFrame(format!(
                    "unexpected history sync state: {state}"
                )));
            }
            let channel = require_str(obj.get("channel"), "syncDone channel")?;
            let txid = require_u64_flexible(obj.get("txid"), "syncDone txid")?;
            return Ok(Self::SyncDone {
                txid,
                channel: channel.to_owned(),
            });
        }

        let channel = require_str(obj.get("channel"), "metadata channel")?;
        let txid = match obj.get("txid") {
            Some(v) => require_u64_flexible(Some(v), "metadata txid")?,
            None => default_error_txid,
        };
        let validate_key = match obj.get("validateKey") {
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            Some(Value::String(_) | Value::Null | Value::Bool(false)) | None => None,
            Some(Value::Bool(true) | Value::Number(_) | Value::Array(_) | Value::Object(_)) => {
                return Err(NetfluxError::InvalidFrame(
                    "metadata validateKey must be a string or null".to_owned(),
                ));
            }
        };

        Ok(Self::Metadata {
            txid,
            channel: channel.to_owned(),
            validate_key,
        })
    }
}

fn require_u64(val: Option<&Value>, label: &str) -> Result<u64, NetfluxError> {
    let Some(v) = val else {
        return Err(NetfluxError::InvalidFrame(format!("missing {label}")));
    };
    v.as_u64()
        .ok_or_else(|| NetfluxError::InvalidFrame(format!("{label} must be an unsigned integer")))
}

fn require_u64_flexible(val: Option<&Value>, label: &str) -> Result<u64, NetfluxError> {
    let Some(v) = val else {
        return Err(NetfluxError::InvalidFrame(format!("missing {label}")));
    };
    if let Some(n) = v.as_u64() {
        return Ok(n);
    }
    if let Some(s) = v.as_str()
        && let Ok(n) = s.parse::<u64>()
    {
        return Ok(n);
    }
    Err(NetfluxError::InvalidFrame(format!(
        "{label} must be an unsigned integer"
    )))
}

fn require_str<'a>(val: Option<&'a Value>, label: &str) -> Result<&'a str, NetfluxError> {
    let Some(v) = val else {
        return Err(NetfluxError::InvalidFrame(format!("missing {label}")));
    };
    v.as_str()
        .ok_or_else(|| NetfluxError::InvalidFrame(format!("{label} must be a string")))
}

fn value_to_string_or_empty(val: &Value) -> Result<String, NetfluxError> {
    match val {
        Value::Null => Ok(String::new()),
        Value::String(s) => Ok(s.clone()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Array(_) | Value::Object(_) => Ok(serde_json::to_string(val)?),
    }
}
