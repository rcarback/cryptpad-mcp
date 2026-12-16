//! Async Netflux WebSocket session, History Keeper sync, broadcast, and RPC transport.

use std::collections::{HashSet, VecDeque};
use std::time::Duration;

use cryptpad_crypto::sign_detached;
use cryptpad_encoding::encode_standard_b64;
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, client_async, connect_async};
use tracing::debug;

use crate::error::NetfluxError;
use crate::frames::{ClientFrame, HistoryKeeperMsg, ServerFrame};
use crate::sync_fsm::{
    ChannelPhase, ChannelSyncState, RpcCallState, RpcReply, RpcResolution, is_history_keeper,
};

const MAX_OUTGOING_FRAMES_PER_SEC: usize = 100;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(1);
const KEEPALIVE_PING_INTERVAL: Duration = Duration::from_secs(15);
const IDLE_DISCONNECT_TIMEOUT: Duration = Duration::from_secs(90);

struct JoinHandshake {
    members: Vec<String>,
    channel_hk: Option<String>,
    early_live_broadcasts: Vec<String>,
}

struct SendRateLimiter {
    timestamps: VecDeque<Instant>,
}

impl SendRateLimiter {
    fn new() -> Self {
        Self {
            timestamps: VecDeque::with_capacity(MAX_OUTGOING_FRAMES_PER_SEC),
        }
    }

    fn try_acquire(&mut self, now: Instant) -> Result<(), Instant> {
        while let Some(&oldest) = self.timestamps.front() {
            if now.duration_since(oldest) >= RATE_LIMIT_WINDOW {
                let _ = self.timestamps.pop_front();
            } else {
                break;
            }
        }
        if self.timestamps.len() < MAX_OUTGOING_FRAMES_PER_SEC {
            self.timestamps.push_back(now);
            Ok(())
        } else if let Some(&oldest) = self.timestamps.front() {
            Err(oldest + RATE_LIMIT_WINDOW)
        } else {
            self.timestamps.push_back(now);
            Ok(())
        }
    }
}

/// Result of joining a Netflux channel and completing History Keeper sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncedChannel {
    /// Netflux channel identifier.
    pub channel: String,
    /// Effective Ed25519 validation public key (from caller or History Keeper metadata).
    pub validate_key: Option<String>,
    /// Wire messages in strict order: replayed history followed by queued live broadcasts.
    pub messages: Vec<String>,
    /// Peer IDs observed in the channel during join and sync.
    pub members: Vec<String>,
}

/// Result of broadcasting a message to a Netflux channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadcastAck {
    /// Channel broadcasts received from remote peers while awaiting the server's `ACK`.
    pub remote_messages_before_ack: Vec<String>,
}

/// Active Netflux WebSocket session supporting `ws://`, `wss://`, and custom async byte streams.
pub struct NetfluxSession<S = MaybeTlsStream<TcpStream>> {
    ws: WebSocketStream<S>,
    my_uid: String,
    next_seq: u64,
    next_rpc_counter: u64,
    history_keeper_id: Option<String>,
    rpc_cookie: Option<String>,
    rate_limiter: SendRateLimiter,
    pending_keepalive_seqs: HashSet<u64>,
}

impl NetfluxSession {
    /// Connects to a Netflux WebSocket endpoint (`ws://` or `wss://`) and waits for the server
    /// `IDENT` frame assigning this session's peer ID.
    ///
    /// # Errors
    ///
    /// Returns [`NetfluxError::WebSocket`] if the WebSocket handshake fails,
    /// [`NetfluxError::ConnectionClosed`] if the server closes before `IDENT`,
    /// [`NetfluxError::Timeout`] if no frame arrives within 90 seconds, or
    /// [`NetfluxError::InvalidFrame`] on malformed wire JSON.
    pub async fn connect(ws_url: &str) -> Result<Self, NetfluxError> {
        let (ws, _response) = Box::pin(connect_async(ws_url)).await?;
        Self::from_ws_stream(ws).await
    }
}

impl<S> NetfluxSession<S> {
    /// Returns this session's assigned Netflux peer ID from `IDENT`.
    #[must_use]
    pub fn my_uid(&self) -> &str {
        &self.my_uid
    }

    /// Returns the discovered 16-character History Keeper peer ID, if a channel with the
    /// History Keeper has been joined on this session.
    #[must_use]
    pub fn history_keeper_id(&self) -> Option<&str> {
        self.history_keeper_id.as_deref()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> NetfluxSession<S> {
    /// Performs a client WebSocket handshake over an existing async stream `stream` and waits for
    /// the server `IDENT` frame assigning this session's peer ID.
    ///
    /// # Errors
    ///
    /// Returns [`NetfluxError::WebSocket`] if the WebSocket handshake fails,
    /// [`NetfluxError::ConnectionClosed`] if the server closes before `IDENT`,
    /// [`NetfluxError::Timeout`] if no frame arrives within 90 seconds, or
    /// [`NetfluxError::InvalidFrame`] on malformed wire JSON.
    pub async fn connect_stream(ws_url: &str, stream: S) -> Result<Self, NetfluxError> {
        let (ws, _response) = Box::pin(client_async(ws_url, stream)).await?;
        Self::from_ws_stream(ws).await
    }

    async fn from_ws_stream(ws: WebSocketStream<S>) -> Result<Self, NetfluxError> {
        let mut session = Self {
            ws,
            my_uid: String::new(),
            next_seq: 1,
            next_rpc_counter: 1,
            history_keeper_id: None,
            rpc_cookie: None,
            rate_limiter: SendRateLimiter::new(),
            pending_keepalive_seqs: HashSet::new(),
        };

        loop {
            let frame = session.recv_frame(false).await?;
            match frame {
                ServerFrame::Ident(_sender, my_uid) => {
                    session.my_uid = my_uid;
                    debug!(uid_len = session.my_uid.len(), "netflux IDENT received");
                    return Ok(session);
                }
                ServerFrame::Error(seq, code, detail) => {
                    return Err(NetfluxError::ServerError { seq, code, detail });
                }
                ServerFrame::Ack(_)
                | ServerFrame::Jack(_, _)
                | ServerFrame::Ping(_)
                | ServerFrame::Join(_, _)
                | ServerFrame::Leave(_, _, _)
                | ServerFrame::Msg(_, _, _) => {
                    debug!("ignoring pre-IDENT server frame");
                }
            }
        }
    }

    /// Joins `channel`, identifies the 16-character History Keeper peer, requests full history
    /// via `GET_HISTORY`, queues any concurrent live broadcasts until `{"state":1}`, and returns
    /// the synchronized channel state.
    ///
    /// # Errors
    ///
    /// Returns [`NetfluxError::ServerError`] if the server rejects `JOIN` or `GET_HISTORY`,
    /// [`NetfluxError::MissingHistoryKeeper`] if no 16-char History Keeper peer is present,
    /// [`NetfluxError::ChannelError`] if the History Keeper reports `EUNKNOWN`/`EDELETED`/`EXPIRED`,
    /// or transport/framing errors if the connection fails.
    pub async fn join_and_sync(
        &mut self,
        channel: &str,
        validate_key: Option<&str>,
        owners: &[String],
    ) -> Result<SyncedChannel, NetfluxError> {
        let mut handshake = self.join_channel(channel).await?;
        let hk_uid = handshake
            .channel_hk
            .or_else(|| self.history_keeper_id.clone())
            .ok_or(NetfluxError::MissingHistoryKeeper)?;
        self.sync_channel_history(
            channel,
            &hk_uid,
            validate_key,
            owners,
            &mut handshake.members,
            handshake.early_live_broadcasts,
        )
        .await
    }

    async fn join_channel(&mut self, channel: &str) -> Result<JoinHandshake, NetfluxError> {
        let join_seq = self.alloc_seq();
        self.send_frame(&ClientFrame::Join(join_seq, channel.to_owned()))
            .await?;

        let mut members: Vec<String> = Vec::new();
        let mut jack_received = false;
        let mut self_joined = false;
        let mut channel_hk: Option<String> = None;
        let mut early_live_broadcasts: Vec<String> = Vec::new();

        while !jack_received || !self_joined {
            let frame = self.recv_frame(true).await?;
            match frame {
                ServerFrame::Jack(seq, ch) if seq == join_seq => {
                    if ch != channel {
                        return Err(NetfluxError::UnexpectedFrame(format!(
                            "JACK channel mismatch for seq {seq}: expected {channel}, got {ch}"
                        )));
                    }
                    jack_received = true;
                }
                ServerFrame::Error(seq, code, detail) if seq == join_seq => {
                    return Err(NetfluxError::ServerError { seq, code, detail });
                }
                ServerFrame::Join(peer, ch) if ch == channel => {
                    if !members.contains(&peer) {
                        members.push(peer.clone());
                    }
                    if is_history_keeper(&peer) {
                        channel_hk = Some(peer.clone());
                        self.history_keeper_id = Some(peer.clone());
                    }
                    if peer == self.my_uid {
                        self_joined = true;
                    }
                }
                ServerFrame::Leave(peer, ch, _reason) if ch == channel => {
                    members.retain(|m| m != &peer);
                }
                ServerFrame::Msg(sender, target, payload)
                    if target == channel && !is_history_keeper(&sender) =>
                {
                    early_live_broadcasts.push(payload);
                }
                ServerFrame::Ident(_, _)
                | ServerFrame::Ack(_)
                | ServerFrame::Jack(_, _)
                | ServerFrame::Error(_, _, _)
                | ServerFrame::Ping(_)
                | ServerFrame::Join(_, _)
                | ServerFrame::Leave(_, _, _)
                | ServerFrame::Msg(_, _, _) => {}
            }
        }

        Ok(JoinHandshake {
            members,
            channel_hk,
            early_live_broadcasts,
        })
    }

    async fn sync_channel_history(
        &mut self,
        channel: &str,
        hk_uid: &str,
        validate_key: Option<&str>,
        owners: &[String],
        members: &mut Vec<String>,
        early_live_broadcasts: Vec<String>,
    ) -> Result<SyncedChannel, NetfluxError> {
        let txid = u64::from(rand::random::<u32>().max(1));
        let get_history_payload = build_get_history_payload(channel, txid, validate_key, owners)?;
        let hist_seq = self.alloc_seq();
        self.send_frame(&ClientFrame::Msg(
            hist_seq,
            hk_uid.to_owned(),
            get_history_payload,
        ))
        .await?;

        let mut fsm =
            ChannelSyncState::new(channel.to_owned(), txid, validate_key.map(str::to_owned));
        fsm.begin_sync();
        for msg in early_live_broadcasts {
            fsm.on_live_broadcast(msg);
        }

        let mut last_error_message = String::new();
        loop {
            match &fsm.phase {
                ChannelPhase::Ready => {
                    debug!(
                        channel = %fsm.chan_id,
                        message_count = fsm.applied.len(),
                        member_count = members.len(),
                        "netflux channel sync completed"
                    );
                    return Ok(SyncedChannel {
                        channel: fsm.chan_id,
                        validate_key: fsm.validate_key,
                        messages: fsm.applied,
                        members: core::mem::take(members),
                    });
                }
                ChannelPhase::Errored(code) => {
                    return Err(NetfluxError::ChannelError {
                        channel: fsm.chan_id,
                        code: code.clone(),
                        message: last_error_message,
                    });
                }
                ChannelPhase::Joining | ChannelPhase::SyncingHistory => {}
            }

            let frame = self.recv_frame(true).await?;
            match frame {
                ServerFrame::Error(seq, code, detail) if seq == hist_seq => {
                    return Err(NetfluxError::ServerError { seq, code, detail });
                }
                ServerFrame::Join(peer, ch) if ch == channel => {
                    if !members.contains(&peer) {
                        members.push(peer);
                    }
                }
                ServerFrame::Leave(peer, ch, _reason) if ch == channel => {
                    members.retain(|m| m != &peer);
                }
                ServerFrame::Msg(sender, target, payload) => {
                    if sender == hk_uid && target == self.my_uid {
                        let hk_msg =
                            HistoryKeeperMsg::decode_with_default_error_txid(&payload, txid)?;
                        if let HistoryKeeperMsg::ChannelError {
                            txid: err_tx,
                            channel: ref err_ch,
                            code: _,
                            ref message,
                        } = hk_msg
                            && err_tx == txid
                            && err_ch == channel
                        {
                            last_error_message.clone_from(message);
                        }
                        fsm.on_history_keeper_msg(hk_msg);
                    } else if target == channel && sender != hk_uid {
                        fsm.on_live_broadcast(payload);
                    }
                }
                ServerFrame::Ident(_, _)
                | ServerFrame::Ack(_)
                | ServerFrame::Jack(_, _)
                | ServerFrame::Error(_, _, _)
                | ServerFrame::Ping(_)
                | ServerFrame::Join(_, _)
                | ServerFrame::Leave(_, _, _) => {}
            }
        }
    }

    /// Broadcasts an encrypted wire payload to `channel` and waits for the server's `ACK`,
    /// capturing any remote peer broadcasts on `channel` that arrived before the `ACK`.
    ///
    /// # Errors
    ///
    /// Returns [`NetfluxError::ServerError`] if the server rejects the broadcast, or
    /// transport/timeout errors if the connection fails.
    pub async fn broadcast(
        &mut self,
        channel: &str,
        payload: &str,
    ) -> Result<BroadcastAck, NetfluxError> {
        let seq = self.alloc_seq();
        self.send_frame(&ClientFrame::Msg(
            seq,
            channel.to_owned(),
            payload.to_owned(),
        ))
        .await?;

        let mut remote_messages_before_ack = Vec::new();
        loop {
            let frame = self.recv_frame(true).await?;
            match frame {
                ServerFrame::Ack(ack_seq) if ack_seq == seq => {
                    return Ok(BroadcastAck {
                        remote_messages_before_ack,
                    });
                }
                ServerFrame::Error(err_seq, code, detail) if err_seq == seq => {
                    return Err(NetfluxError::ServerError {
                        seq: err_seq,
                        code,
                        detail,
                    });
                }
                ServerFrame::Msg(sender, target, msg_payload)
                    if target == channel
                        && sender != self.my_uid
                        && !is_history_keeper(&sender) =>
                {
                    remote_messages_before_ack.push(msg_payload);
                }
                ServerFrame::Ident(_, _)
                | ServerFrame::Ack(_)
                | ServerFrame::Jack(_, _)
                | ServerFrame::Error(_, _, _)
                | ServerFrame::Ping(_)
                | ServerFrame::Join(_, _)
                | ServerFrame::Leave(_, _, _)
                | ServerFrame::Msg(_, _, _) => {}
            }
        }
    }

    /// Leaves `channel` with the given `reason` and waits for the server's `ACK`.
    ///
    /// # Errors
    ///
    /// Returns [`NetfluxError::ServerError`] if the server rejects `LEAVE`, or transport/timeout
    /// errors if the connection fails.
    pub async fn leave(&mut self, channel: &str, reason: &str) -> Result<(), NetfluxError> {
        let seq = self.alloc_seq();
        self.send_frame(&ClientFrame::Leave(
            seq,
            channel.to_owned(),
            reason.to_owned(),
        ))
        .await?;

        loop {
            let frame = self.recv_frame(true).await?;
            match frame {
                ServerFrame::Ack(ack_seq) if ack_seq == seq => return Ok(()),
                ServerFrame::Error(err_seq, code, detail) if err_seq == seq => {
                    return Err(NetfluxError::ServerError {
                        seq: err_seq,
                        code,
                        detail,
                    });
                }
                ServerFrame::Ident(_, _)
                | ServerFrame::Ack(_)
                | ServerFrame::Jack(_, _)
                | ServerFrame::Error(_, _, _)
                | ServerFrame::Ping(_)
                | ServerFrame::Join(_, _)
                | ServerFrame::Leave(_, _, _)
                | ServerFrame::Msg(_, _, _) => {}
            }
        }
    }

    /// Executes an Ed25519-signed WebSocket RPC against the History Keeper with bounded
    /// `NO_COOKIE` challenge-retry (at most 1 retry per `CryptPad.Netflux.handleRpcReply`).
    ///
    /// # Errors
    ///
    /// Returns [`NetfluxError::MissingHistoryKeeper`] if no History Keeper peer has been
    /// discovered yet, [`NetfluxError::Crypto`] if signing fails, [`NetfluxError::RpcError`]
    /// if the server returns an error or exhausts the `NO_COOKIE` retry budget, or
    /// transport/framing errors if the connection fails.
    pub async fn rpc_authenticated(
        &mut self,
        ed_pub_b64: &str,
        ed_secret: &[u8; 64],
        command: &str,
        arg: Value,
    ) -> Result<Value, NetfluxError> {
        let hk_uid = self
            .history_keeper_id
            .clone()
            .ok_or(NetfluxError::MissingHistoryKeeper)?;

        let mut call_state = RpcCallState::new(command);
        loop {
            let reply = self
                .send_authenticated_rpc_once(&hk_uid, ed_pub_b64, ed_secret, command, &arg)
                .await?;
            if let RpcReply::Ok {
                new_cookie: Some(ref cookie),
                payload: _,
            } = reply
            {
                self.rpc_cookie = Some(cookie.clone());
            }

            match call_state.handle_reply(reply) {
                RpcResolution::Resolved(payload_json) => {
                    let parsed: Value = serde_json::from_str(&payload_json)?;
                    return Ok(parsed);
                }
                RpcResolution::RequestCookieAndRetry(next_state) => {
                    call_state = next_state;
                    self.fetch_rpc_cookie(&hk_uid, ed_pub_b64, ed_secret)
                        .await?;
                }
                RpcResolution::Failed(code) => {
                    return Err(NetfluxError::RpcError { code });
                }
            }
        }
    }

    /// Executes an unauthenticated WebSocket RPC against the History Keeper (for example,
    /// `IS_NEW_CHANNEL` or `GET_FILE_SIZE`).
    ///
    /// # Errors
    ///
    /// Returns [`NetfluxError::MissingHistoryKeeper`] if no History Keeper peer has been
    /// discovered yet, [`NetfluxError::RpcError`] if the server returns an RPC error code, or
    /// transport/framing errors if the connection fails.
    pub async fn rpc_unauthenticated(
        &mut self,
        command: &str,
        arg: Value,
    ) -> Result<Value, NetfluxError> {
        let hk_uid = self
            .history_keeper_id
            .clone()
            .ok_or(NetfluxError::MissingHistoryKeeper)?;

        let txid = self.alloc_rpc_txid();
        let payload = serde_json::to_string(&json!([txid, command, arg]))?;
        let seq = self.alloc_seq();
        self.send_frame(&ClientFrame::Msg(seq, hk_uid.clone(), payload))
            .await?;

        let arr = self.wait_rpc_reply_array(&hk_uid, seq, &txid).await?;
        parse_unauthenticated_rpc_reply(&arr)
    }

    async fn fetch_rpc_cookie(
        &mut self,
        hk_uid: &str,
        ed_pub_b64: &str,
        ed_secret: &[u8; 64],
    ) -> Result<(), NetfluxError> {
        self.rpc_cookie = None;
        let reply = self
            .send_authenticated_rpc_once(
                hk_uid,
                ed_pub_b64,
                ed_secret,
                "COOKIE",
                &Value::String(String::new()),
            )
            .await?;
        match reply {
            RpcReply::Ok {
                new_cookie,
                payload,
            } => {
                if let Some(cookie) = new_cookie {
                    self.rpc_cookie = Some(cookie);
                    return Ok(());
                }
                let val: Value = serde_json::from_str(&payload)?;
                if let Some(cookie) = val.as_str() {
                    self.rpc_cookie = Some(cookie.to_owned());
                    return Ok(());
                }
                Err(NetfluxError::RpcError {
                    code: "MISSING_COOKIE".to_owned(),
                })
            }
            RpcReply::NoCookie => Err(NetfluxError::RpcError {
                code: "NO_COOKIE".to_owned(),
            }),
            RpcReply::Error(code) => Err(NetfluxError::RpcError { code }),
        }
    }

    async fn send_authenticated_rpc_once(
        &mut self,
        hk_uid: &str,
        ed_pub_b64: &str,
        ed_secret: &[u8; 64],
        command: &str,
        arg: &Value,
    ) -> Result<RpcReply, NetfluxError> {
        let cookie_val = match &self.rpc_cookie {
            Some(c) => Value::String(c.clone()),
            None => Value::Null,
        };
        let to_sign = serde_json::to_string(&json!([cookie_val, command, arg]))?;
        let sig_bytes = sign_detached(to_sign.as_bytes(), ed_secret)?;
        let sig_b64 = encode_standard_b64(&sig_bytes);

        let txid = self.alloc_rpc_txid();
        let envelope = json!([txid, [sig_b64, ed_pub_b64, cookie_val, command, arg]]);
        let payload = serde_json::to_string(&envelope)?;
        let seq = self.alloc_seq();
        self.send_frame(&ClientFrame::Msg(seq, hk_uid.to_owned(), payload))
            .await?;

        let arr = self.wait_rpc_reply_array(hk_uid, seq, &txid).await?;
        parse_authenticated_rpc_reply(&arr)
    }

    async fn wait_rpc_reply_array(
        &mut self,
        hk_uid: &str,
        sent_seq: u64,
        expected_txid: &str,
    ) -> Result<Vec<Value>, NetfluxError> {
        loop {
            let frame = self.recv_frame(true).await?;
            match frame {
                ServerFrame::Error(seq, code, detail) if seq == sent_seq => {
                    return Err(NetfluxError::ServerError { seq, code, detail });
                }
                ServerFrame::Msg(sender, target, payload)
                    if sender == hk_uid && target == self.my_uid =>
                {
                    let parsed: Value = serde_json::from_str(&payload)?;
                    let Some(arr) = parsed.as_array() else {
                        continue;
                    };
                    if txid_matches(arr.first(), expected_txid) {
                        return Ok(arr.clone());
                    }
                }
                ServerFrame::Ident(_, _)
                | ServerFrame::Ack(_)
                | ServerFrame::Jack(_, _)
                | ServerFrame::Error(_, _, _)
                | ServerFrame::Ping(_)
                | ServerFrame::Join(_, _)
                | ServerFrame::Leave(_, _, _)
                | ServerFrame::Msg(_, _, _) => {}
            }
        }
    }

    const fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    fn alloc_rpc_txid(&mut self) -> String {
        let id = self.next_rpc_counter;
        self.next_rpc_counter = self.next_rpc_counter.saturating_add(1);
        format!("rpc_{id}")
    }

    async fn wait_rate_limit(&mut self) {
        loop {
            match self.rate_limiter.try_acquire(Instant::now()) {
                Ok(()) => return,
                Err(wake_at) => sleep_until(wake_at).await,
            }
        }
    }

    async fn send_frame(&mut self, frame: &ClientFrame) -> Result<(), NetfluxError> {
        self.wait_rate_limit().await;
        let text = frame.encode()?;
        self.ws.send(Message::Text(text.into())).await?;
        Ok(())
    }

    async fn recv_frame(&mut self, send_keepalive: bool) -> Result<ServerFrame, NetfluxError> {
        let mut last_incoming = Instant::now();
        let mut last_ping_activity = last_incoming;
        loop {
            let now = Instant::now();
            let idle_deadline = last_incoming + IDLE_DISCONNECT_TIMEOUT;
            if now >= idle_deadline {
                return Err(NetfluxError::Timeout(
                    "90s idle timeout without incoming server frame",
                ));
            }

            let ping_deadline = last_ping_activity + KEEPALIVE_PING_INTERVAL;
            let next_deadline = if send_keepalive && ping_deadline < idle_deadline {
                ping_deadline
            } else {
                idle_deadline
            };
            let wait_dur = next_deadline.saturating_duration_since(now);

            let Ok(next_item) = timeout(wait_dur, self.ws.next()).await else {
                if Instant::now() >= idle_deadline {
                    return Err(NetfluxError::Timeout(
                        "90s idle timeout without incoming server frame",
                    ));
                }
                if send_keepalive {
                    let ping_seq = self.alloc_seq();
                    let _ = self.pending_keepalive_seqs.insert(ping_seq);
                    last_ping_activity = Instant::now();
                    self.send_frame(&ClientFrame::Ping(ping_seq)).await?;
                }
                continue;
            };

            let Some(msg_res) = next_item else {
                return Err(NetfluxError::ConnectionClosed);
            };
            let msg = msg_res?;
            last_incoming = Instant::now();

            match msg {
                Message::Text(text) => {
                    let frame = ServerFrame::decode(&text)?;
                    match frame {
                        ServerFrame::Ping(sender) => {
                            self.send_frame(&ClientFrame::Pong(sender)).await?;
                        }
                        ServerFrame::Ack(seq) => {
                            if self.pending_keepalive_seqs.remove(&seq) {
                                last_ping_activity = Instant::now();
                            } else {
                                return Ok(ServerFrame::Ack(seq));
                            }
                        }
                        ServerFrame::Ident(sender, uid) => {
                            return Ok(ServerFrame::Ident(sender, uid));
                        }
                        ServerFrame::Jack(seq, ch) => return Ok(ServerFrame::Jack(seq, ch)),
                        ServerFrame::Error(seq, code, detail) => {
                            if self.pending_keepalive_seqs.remove(&seq) {
                                last_ping_activity = Instant::now();
                            } else {
                                return Ok(ServerFrame::Error(seq, code, detail));
                            }
                        }
                        ServerFrame::Join(peer, ch) => return Ok(ServerFrame::Join(peer, ch)),
                        ServerFrame::Leave(peer, ch, reason) => {
                            return Ok(ServerFrame::Leave(peer, ch, reason));
                        }
                        ServerFrame::Msg(sender, target, payload) => {
                            return Ok(ServerFrame::Msg(sender, target, payload));
                        }
                    }
                }
                Message::Ping(data) => {
                    self.ws.send(Message::Pong(data)).await?;
                }
                Message::Pong(_) | Message::Frame(_) => {}
                Message::Close(_) => return Err(NetfluxError::ConnectionClosed),
                Message::Binary(_) => {
                    return Err(NetfluxError::UnexpectedFrame(
                        "unexpected binary websocket frame".to_owned(),
                    ));
                }
            }
        }
    }
}

fn build_get_history_payload(
    channel: &str,
    txid: u64,
    validate_key: Option<&str>,
    owners: &[String],
) -> Result<String, NetfluxError> {
    let mut opts = Map::new();
    let _ = opts.insert("txid".to_owned(), Value::from(txid));
    let _ = opts.insert("priority".to_owned(), Value::from(2_u64));

    let mut metadata = Map::new();
    if let Some(vk) = validate_key {
        let _ = metadata.insert("validateKey".to_owned(), Value::String(vk.to_owned()));
    }
    if !owners.is_empty() {
        let _ = metadata.insert("owners".to_owned(), json!(owners));
    }
    if !metadata.is_empty() {
        let _ = opts.insert("metadata".to_owned(), Value::Object(metadata));
    }

    let arr = json!(["GET_HISTORY", channel, Value::Object(opts)]);
    Ok(serde_json::to_string(&arr)?)
}

fn txid_matches(val: Option<&Value>, expected_txid: &str) -> bool {
    let Some(v) = val else {
        return false;
    };
    if let Some(s) = v.as_str() {
        return s == expected_txid;
    }
    if let Some(n) = v.as_u64() {
        return n.to_string() == expected_txid;
    }
    false
}

fn parse_authenticated_rpc_reply(arr: &[Value]) -> Result<RpcReply, NetfluxError> {
    if arr.get(1).and_then(Value::as_str) == Some("ERROR") {
        let code = arr
            .get(2)
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN_RPC_ERROR");
        if code == "NO_COOKIE" {
            return Ok(RpcReply::NoCookie);
        }
        return Ok(RpcReply::Error(code.to_owned()));
    }

    let new_cookie = arr.get(1).and_then(Value::as_str).map(str::to_owned);
    let result_val = match arr.get(2..) {
        Some([]) | None => Value::Null,
        Some([single]) => single.clone(),
        Some(many) => Value::Array(many.to_vec()),
    };
    Ok(RpcReply::Ok {
        new_cookie,
        payload: serde_json::to_string(&result_val)?,
    })
}

fn parse_unauthenticated_rpc_reply(arr: &[Value]) -> Result<Value, NetfluxError> {
    let Some(slot1) = arr.get(1) else {
        return Ok(Value::Null);
    };

    if let Some(s) = slot1.as_str() {
        if s == "ERROR" {
            let code = arr
                .get(2)
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN_RPC_ERROR");
            return Err(NetfluxError::RpcError {
                code: code.to_owned(),
            });
        }
        return Err(NetfluxError::RpcError { code: s.to_owned() });
    }

    if slot1.is_null() {
        return Ok(match arr.get(2..) {
            Some([]) | None => Value::Null,
            Some([single]) => single.clone(),
            Some(many) => Value::Array(many.to_vec()),
        });
    }

    if arr.len() == 2 {
        return Ok(slot1.clone());
    }

    Ok(match arr.get(1..) {
        Some(rest) => Value::Array(rest.to_vec()),
        None => Value::Null,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_rate_limiter_enforces_100_frames_per_second() {
        let mut limiter = SendRateLimiter::new();
        let t0 = Instant::now();

        for _ in 0..MAX_OUTGOING_FRAMES_PER_SEC {
            assert_eq!(limiter.try_acquire(t0), Ok(()));
        }
        assert_eq!(limiter.try_acquire(t0), Err(t0 + RATE_LIMIT_WINDOW));
        assert_eq!(
            limiter.try_acquire(t0 + Duration::from_millis(999)),
            Err(t0 + RATE_LIMIT_WINDOW)
        );
        assert_eq!(limiter.try_acquire(t0 + RATE_LIMIT_WINDOW), Ok(()));
    }

    fn assert_rpc_error(res: Result<Value, NetfluxError>, expected_code: &str) {
        match res {
            Err(NetfluxError::RpcError { code }) => assert_eq!(code, expected_code),
            Ok(_)
            | Err(
                NetfluxError::WebSocket(_)
                | NetfluxError::Json(_)
                | NetfluxError::InvalidFrame(_)
                | NetfluxError::Crypto(_)
                | NetfluxError::ConnectionClosed
                | NetfluxError::ServerError { .. }
                | NetfluxError::ChannelError { .. }
                | NetfluxError::MissingHistoryKeeper
                | NetfluxError::Timeout(_)
                | NetfluxError::UnexpectedFrame(_),
            ) => unreachable!("expected RpcError({expected_code})"),
        }
    }

    #[test]
    fn parse_unauthenticated_rpc_reply_handles_error_and_success_shapes() {
        assert_rpc_error(
            parse_unauthenticated_rpc_reply(&[json!("rpc_1"), json!("EPERM")]),
            "EPERM",
        );
        assert_rpc_error(
            parse_unauthenticated_rpc_reply(&[json!("rpc_2"), json!("ENOENT"), json!("missing")]),
            "ENOENT",
        );
        assert_rpc_error(
            parse_unauthenticated_rpc_reply(&[json!("rpc_3"), json!("ERROR"), json!("ENOENT")]),
            "ENOENT",
        );
        assert_rpc_error(
            parse_unauthenticated_rpc_reply(&[json!("rpc_4"), json!("ERROR")]),
            "UNKNOWN_RPC_ERROR",
        );

        let ok_null_val =
            parse_unauthenticated_rpc_reply(&[json!("rpc_5"), Value::Null, json!(1234)]);
        match ok_null_val {
            Ok(v) => assert_eq!(v, json!(1234)),
            Err(err) => unreachable!("unexpected error: {err:?}"),
        }

        let ok_null_only = parse_unauthenticated_rpc_reply(&[json!("rpc_6"), Value::Null]);
        match ok_null_only {
            Ok(v) => assert_eq!(v, Value::Null),
            Err(err) => unreachable!("unexpected error: {err:?}"),
        }

        let ok_direct_num = parse_unauthenticated_rpc_reply(&[json!("rpc_7"), json!(1234)]);
        match ok_direct_num {
            Ok(v) => assert_eq!(v, json!(1234)),
            Err(err) => unreachable!("unexpected error: {err:?}"),
        }

        let ok_direct_obj =
            parse_unauthenticated_rpc_reply(&[json!("rpc_8"), json!({"size": 1234})]);
        match ok_direct_obj {
            Ok(v) => assert_eq!(v, json!({"size": 1234})),
            Err(err) => unreachable!("unexpected error: {err:?}"),
        }
    }
}
