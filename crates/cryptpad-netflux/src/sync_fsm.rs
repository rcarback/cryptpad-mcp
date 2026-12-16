//! Pure History Keeper channel sync and bounded RPC retry state machines.
//!
//! Mirrors `CryptPad/Netflux.lean` 1-to-1 so `cryptpad-verify` can differentially test
//! transitions directly against the Lean 4 executable model.

use core::fmt;

use crate::frames::HistoryKeeperMsg;

/// Error code produced when an authenticated RPC exhausts its `NO_COOKIE` retry budget.
pub const NO_COOKIE_RETRY_EXHAUSTED: &str = "NO_COOKIE_RETRY_EXHAUSTED";

/// Returns `true` if `uid` is a 16-character `CryptPad` History Keeper peer ID
/// (`chainpad-netflux.js:571`, `CryptPad.Netflux.isHistoryKeeper`).
#[must_use]
pub fn is_history_keeper(uid: &str) -> bool {
    uid.chars().count() == 16
}

/// Lifecycle phase of a single subscribed Netflux channel.
///
/// Mirrors `CryptPad.Netflux.ChannelPhase` in `CryptPad/Netflux.lean`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelPhase {
    /// Waiting for `JACK` and our own member `JOIN` before requesting history.
    Joining,
    /// Replaying history from the History Keeper; live broadcasts buffer in `live_queue`.
    SyncingHistory,
    /// History replay completed (`{"state":1}`); live broadcasts apply immediately.
    Ready,
    /// History Keeper reported a terminal channel error code.
    Errored(String),
}

/// Pure channel synchronization state machine (`chainpad-netflux.js`).
///
/// Mirrors `CryptPad.Netflux.ChannelSyncState` in `CryptPad/Netflux.lean`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelSyncState {
    /// Netflux channel identifier (32-char lowercase hex).
    pub chan_id: String,
    /// Active `GET_HISTORY` transaction identifier.
    pub txid: u64,
    /// Current channel lifecycle phase.
    pub phase: ChannelPhase,
    /// Ed25519 validation public key (Standard Base64), if known.
    pub validate_key: Option<String>,
    /// Wire messages delivered to `ChainPad` in strict history-before-live order.
    pub applied: Vec<String>,
    /// Live channel broadcasts buffered while [`ChannelPhase::SyncingHistory`].
    pub live_queue: Vec<String>,
}

impl ChannelSyncState {
    /// Creates a new channel sync state in [`ChannelPhase::Joining`].
    #[must_use]
    pub const fn new(chan_id: String, txid: u64, validate_key: Option<String>) -> Self {
        Self {
            chan_id,
            txid,
            phase: ChannelPhase::Joining,
            validate_key,
            applied: Vec::new(),
            live_queue: Vec::new(),
        }
    }

    /// Creates a channel sync state already in [`ChannelPhase::SyncingHistory`].
    #[must_use]
    pub const fn syncing(chan_id: String, txid: u64, validate_key: Option<String>) -> Self {
        Self {
            chan_id,
            txid,
            phase: ChannelPhase::SyncingHistory,
            validate_key,
            applied: Vec::new(),
            live_queue: Vec::new(),
        }
    }

    /// Transitions from [`ChannelPhase::Joining`] to [`ChannelPhase::SyncingHistory`].
    pub fn begin_sync(&mut self) {
        if self.phase == ChannelPhase::Joining {
            self.phase = ChannelPhase::SyncingHistory;
        }
    }

    /// Processes a live channel broadcast from a non-History-Keeper peer.
    ///
    /// Mirrors `CryptPad.Netflux.onLiveBroadcast`:
    /// - During [`ChannelPhase::SyncingHistory`], buffers `msg` in `live_queue` without touching
    ///   `applied`.
    /// - During [`ChannelPhase::Ready`], appends `msg` directly to `applied`.
    /// - During [`ChannelPhase::Joining`] or [`ChannelPhase::Errored`], ignores `msg`.
    pub fn on_live_broadcast(&mut self, msg: String) {
        match self.phase {
            ChannelPhase::SyncingHistory => {
                self.live_queue.push(msg);
            }
            ChannelPhase::Ready => {
                self.applied.push(msg);
            }
            ChannelPhase::Joining | ChannelPhase::Errored(_) => {}
        }
    }

    /// Processes a structured direct message from the History Keeper.
    ///
    /// Mirrors `CryptPad.Netflux.onHistoryKeeperMsg`:
    /// - Messages with mismatched `txid` or `channel` leave the state unchanged.
    /// - `Metadata` adopts `validate_key` only when `self.validate_key` is `None`.
    /// - `HistoryEntry` appends to `applied` only while in [`ChannelPhase::SyncingHistory`].
    /// - `SyncDone` transitions from [`ChannelPhase::SyncingHistory`] to [`ChannelPhase::Ready`],
    ///   flushing `live_queue` strictly after `applied` and clearing `live_queue`.
    /// - `ChannelError` transitions to [`ChannelPhase::Errored`] and clears `live_queue`.
    pub fn on_history_keeper_msg(&mut self, msg: HistoryKeeperMsg) {
        match msg {
            HistoryKeeperMsg::Metadata {
                txid,
                channel,
                validate_key,
            } => {
                if txid == self.txid && channel == self.chan_id && self.validate_key.is_none() {
                    self.validate_key = validate_key;
                }
            }
            HistoryKeeperMsg::HistoryEntry {
                txid,
                channel,
                encrypted_msg,
                time_ms: _,
            } => {
                if txid == self.txid
                    && channel == self.chan_id
                    && self.phase == ChannelPhase::SyncingHistory
                {
                    self.applied.push(encrypted_msg);
                }
            }
            HistoryKeeperMsg::SyncDone { txid, channel } => {
                if txid == self.txid
                    && channel == self.chan_id
                    && self.phase == ChannelPhase::SyncingHistory
                {
                    self.phase = ChannelPhase::Ready;
                    self.applied.append(&mut self.live_queue);
                }
            }
            HistoryKeeperMsg::ChannelError {
                txid,
                channel,
                code,
                message: _,
            } => {
                if txid == self.txid && channel == self.chan_id {
                    self.phase = ChannelPhase::Errored(code);
                    self.live_queue.clear();
                }
            }
        }
    }
}

/// Authenticated WebSocket RPC retry state (`src/common/rpc.js`).
///
/// Mirrors `CryptPad.Netflux.RpcCallState` in `CryptPad/Netflux.lean`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcCallState {
    /// RPC command name.
    pub command: String,
    /// Number of `NO_COOKIE` retries already attempted.
    pub retries: u32,
    /// Maximum allowed `NO_COOKIE` retries (defaults to `1`).
    pub max_retries: u32,
}

/// Classification of a raw RPC reply from the History Keeper.
///
/// Mirrors `CryptPad.Netflux.RpcReply` in `CryptPad/Netflux.lean`.
/// Implements a redacted [`fmt::Debug`] so refreshed session cookies are never logged.
#[derive(Clone, PartialEq, Eq)]
pub enum RpcReply {
    /// Server accepted the RPC and returned an optional refreshed cookie plus payload.
    Ok {
        /// Refreshed session cookie returned by the server, if present.
        new_cookie: Option<String>,
        /// Serialized JSON response payload.
        payload: String,
    },
    /// Server rejected the RPC with `NO_COOKIE`.
    NoCookie,
    /// Server rejected the RPC with another error code.
    Error(String),
}

impl fmt::Debug for RpcReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok {
                new_cookie,
                payload,
            } => f
                .debug_struct("Ok")
                .field("new_cookie", &new_cookie.as_ref().map(|_| "[REDACTED]"))
                .field("payload", payload)
                .finish(),
            Self::NoCookie => f.write_str("NoCookie"),
            Self::Error(code) => f.debug_tuple("Error").field(code).finish(),
        }
    }
}

/// Next step returned by [`RpcCallState::handle_reply`].
///
/// Mirrors `CryptPad.Netflux.RpcResolution` in `CryptPad/Netflux.lean`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcResolution {
    /// RPC completed with serialized JSON payload.
    Resolved(String),
    /// Caller must run the `COOKIE` RPC and retry once with the returned state.
    RequestCookieAndRetry(RpcCallState),
    /// RPC failed terminally with an error code.
    Failed(String),
}

impl RpcCallState {
    /// Creates an RPC call state with `retries = 0` and `max_retries = 1`.
    #[must_use]
    pub fn new(command: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            retries: 0,
            max_retries: 1,
        }
    }

    /// Creates an RPC call state with a caller-specified `max_retries` bound.
    #[must_use]
    pub fn with_max_retries(command: impl Into<String>, max_retries: u32) -> Self {
        Self {
            command: command.into(),
            retries: 0,
            max_retries,
        }
    }

    /// Resolves an [`RpcReply`] per `CryptPad.Netflux.handleRpcReply`.
    #[must_use]
    pub fn handle_reply(&self, reply: RpcReply) -> RpcResolution {
        match reply {
            RpcReply::Ok {
                new_cookie: _,
                payload,
            } => RpcResolution::Resolved(payload),
            RpcReply::Error(code) => RpcResolution::Failed(code),
            RpcReply::NoCookie => {
                if self.retries < self.max_retries {
                    RpcResolution::RequestCookieAndRetry(Self {
                        command: self.command.clone(),
                        retries: self.retries + 1,
                        max_retries: self.max_retries,
                    })
                } else {
                    RpcResolution::Failed(NO_COOKIE_RETRY_EXHAUSTED.to_owned())
                }
            }
        }
    }
}
