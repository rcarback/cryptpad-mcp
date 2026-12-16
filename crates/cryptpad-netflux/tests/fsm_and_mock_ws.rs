//! Integration tests for `cryptpad-netflux` wire frames, pure FSM invariants, and loopback WebSocket transport.

use std::time::Duration;

use cryptpad_crypto::derive_edit2;
use cryptpad_encoding::{decode_standard_b64, encode_hash_b64, encode_standard_b64};
use cryptpad_netflux::{
    BroadcastAck, ChannelPhase, ChannelSyncState, ClientFrame, HistoryKeeperMsg,
    NO_COOKIE_RETRY_EXHAUSTED, NetfluxError, NetfluxSession, RpcCallState, RpcReply, RpcResolution,
    ServerFrame, SyncedChannel, is_history_keeper,
};
use ed25519_dalek::{Signature, VerifyingKey};
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{WebSocketStream, accept_async};

const HK_UID: &str = "0123456789abcdef";
const MY_UID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PEER_UID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const CHAN_ID: &str = "f8925f8bcc931605204b6c745224658d";

type ServerWs = WebSocketStream<TcpStream>;

fn must<T, E: std::fmt::Debug>(res: Result<T, E>) -> T {
    match res {
        Ok(v) => v,
        Err(err) => unreachable!("unexpected error in test: {err:?}"),
    }
}

fn must_some<T>(opt: Option<T>, msg: &str) -> T {
    match opt {
        Some(v) => v,
        None => unreachable!("expected Some: {msg}"),
    }
}

async fn send_server_frame<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
    frame: &ServerFrame,
) {
    let text = must(frame.encode());
    must(ws.send(Message::Text(text.into())).await);
}

async fn recv_client_frame<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
) -> ClientFrame {
    loop {
        let msg = must(must_some(
            ws.next().await,
            "expected client websocket frame",
        ));
        match msg {
            Message::Text(text) => return must(ClientFrame::decode(&text)),
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
            Message::Binary(_) | Message::Close(_) => {
                unreachable!("unexpected non-text client websocket message");
            }
        }
    }
}

async fn expect_client_join<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
) -> (u64, String) {
    match recv_client_frame(ws).await {
        ClientFrame::Join(seq, chan) => (seq, chan),
        ClientFrame::Ping(_)
        | ClientFrame::Pong(_)
        | ClientFrame::Leave(_, _, _)
        | ClientFrame::Msg(_, _, _) => unreachable!("expected Join frame"),
    }
}

async fn expect_client_msg<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
    expected_target: &str,
) -> (u64, String) {
    match recv_client_frame(ws).await {
        ClientFrame::Msg(seq, target, payload) => {
            assert_eq!(target, expected_target);
            (seq, payload)
        }
        ClientFrame::Ping(_)
        | ClientFrame::Pong(_)
        | ClientFrame::Join(_, _)
        | ClientFrame::Leave(_, _, _) => unreachable!("expected Msg frame"),
    }
}

async fn expect_client_leave<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
    expected_chan: &str,
    expected_reason: &str,
) -> u64 {
    match recv_client_frame(ws).await {
        ClientFrame::Leave(seq, chan, reason) => {
            assert_eq!(chan, expected_chan);
            assert_eq!(reason, expected_reason);
            seq
        }
        ClientFrame::Ping(_)
        | ClientFrame::Pong(_)
        | ClientFrame::Join(_, _)
        | ClientFrame::Msg(_, _, _) => unreachable!("expected Leave frame"),
    }
}

async fn complete_minimal_join_and_empty_sync(ws: &mut ServerWs) {
    send_server_frame(ws, &ServerFrame::Ident(String::new(), MY_UID.to_owned())).await;
    let (join_seq, chan) = expect_client_join(ws).await;
    assert_eq!(chan, CHAN_ID);
    send_server_frame(ws, &ServerFrame::Jack(join_seq, CHAN_ID.to_owned())).await;
    send_server_frame(
        ws,
        &ServerFrame::Join(HK_UID.to_owned(), CHAN_ID.to_owned()),
    )
    .await;
    send_server_frame(
        ws,
        &ServerFrame::Join(MY_UID.to_owned(), CHAN_ID.to_owned()),
    )
    .await;
    let (hist_seq, hist_payload) = expect_client_msg(ws, HK_UID).await;
    send_server_frame(ws, &ServerFrame::Ack(hist_seq)).await;
    let parsed: Value = must(serde_json::from_str(&hist_payload));
    let txid = must_some(
        parsed
            .get(2)
            .and_then(|o| o.get("txid"))
            .and_then(Value::as_u64),
        "txid",
    );
    send_server_frame(
        ws,
        &ServerFrame::Msg(
            HK_UID.to_owned(),
            MY_UID.to_owned(),
            json!({"state": 1, "channel": CHAN_ID, "txid": txid}).to_string(),
        ),
    )
    .await;
}

#[test]
fn frame_round_trip_all_client_and_server_variants() {
    let client_cases = [
        (ClientFrame::Ping(1), "[1,\"PING\"]"),
        (ClientFrame::Pong("srv".to_owned()), "[0,\"srv\",\"PONG\"]"),
        (
            ClientFrame::Join(2, CHAN_ID.to_owned()),
            "[2,\"JOIN\",\"f8925f8bcc931605204b6c745224658d\"]",
        ),
        (
            ClientFrame::Leave(3, CHAN_ID.to_owned(), "bye".to_owned()),
            "[3,\"LEAVE\",\"f8925f8bcc931605204b6c745224658d\",\"bye\"]",
        ),
        (
            ClientFrame::Msg(4, CHAN_ID.to_owned(), "cipher".to_owned()),
            "[4,\"MSG\",\"f8925f8bcc931605204b6c745224658d\",\"cipher\"]",
        ),
    ];

    for (frame, expected_wire) in client_cases {
        let encoded = must(frame.encode());
        assert_eq!(encoded, expected_wire);
        let decoded = must(ClientFrame::decode(&encoded));
        assert_eq!(decoded, frame);
    }

    let server_cases = [
        (
            ServerFrame::Ident(String::new(), MY_UID.to_owned()),
            format!("[0,\"\",\"IDENT\",\"{MY_UID}\"]"),
        ),
        (ServerFrame::Ack(1), "[1,\"ACK\"]".to_owned()),
        (
            ServerFrame::Jack(2, CHAN_ID.to_owned()),
            format!("[2,\"JACK\",\"{CHAN_ID}\"]"),
        ),
        (
            ServerFrame::Error(3, "ENOENT".to_owned(), "not found".to_owned()),
            "[3,\"ERROR\",\"ENOENT\",\"not found\"]".to_owned(),
        ),
        (
            ServerFrame::Ping("srv".to_owned()),
            "[0,\"srv\",\"PING\"]".to_owned(),
        ),
        (
            ServerFrame::Join(HK_UID.to_owned(), CHAN_ID.to_owned()),
            format!("[0,\"{HK_UID}\",\"JOIN\",\"{CHAN_ID}\"]"),
        ),
        (
            ServerFrame::Leave(PEER_UID.to_owned(), CHAN_ID.to_owned(), "left".to_owned()),
            format!("[0,\"{PEER_UID}\",\"LEAVE\",\"{CHAN_ID}\",\"left\"]"),
        ),
        (
            ServerFrame::Msg(
                PEER_UID.to_owned(),
                CHAN_ID.to_owned(),
                "payload".to_owned(),
            ),
            format!("[0,\"{PEER_UID}\",\"MSG\",\"{CHAN_ID}\",\"payload\"]"),
        ),
    ];

    for (frame, expected_wire) in server_cases {
        let encoded = must(frame.encode());
        assert_eq!(encoded, expected_wire);
        let decoded = must(ServerFrame::decode(&encoded));
        assert_eq!(decoded, frame);
    }
}

#[test]
fn is_history_keeper_distinguishes_16_char_from_32_char() {
    assert!(is_history_keeper(HK_UID));
    assert!(!is_history_keeper(MY_UID));
    assert!(!is_history_keeper(""));
    assert!(!is_history_keeper("0123456789abcde"));
    assert!(!is_history_keeper("0123456789abcdef0"));
}

#[test]
fn channel_sync_queues_live_broadcasts_and_ignores_foreign_txid_and_channel() {
    let mut fsm = ChannelSyncState::new(CHAN_ID.to_owned(), 42, None);
    assert_eq!(fsm.phase, ChannelPhase::Joining);

    // Broadcasts during Joining are ignored.
    fsm.on_live_broadcast("too_early".to_owned());
    assert!(fsm.applied.is_empty());
    assert!(fsm.live_queue.is_empty());

    fsm.begin_sync();
    assert_eq!(fsm.phase, ChannelPhase::SyncingHistory);

    // Foreign metadata is ignored; matching metadata adopts validate_key once.
    fsm.on_history_keeper_msg(HistoryKeeperMsg::Metadata {
        txid: 99,
        channel: CHAN_ID.to_owned(),
        validate_key: Some("wrong_vk".to_owned()),
    });
    assert_eq!(fsm.validate_key, None);

    fsm.on_history_keeper_msg(HistoryKeeperMsg::Metadata {
        txid: 42,
        channel: CHAN_ID.to_owned(),
        validate_key: Some("vk_1".to_owned()),
    });
    assert_eq!(fsm.validate_key.as_deref(), Some("vk_1"));

    // Existing validate_key is preserved (orElse semantics).
    fsm.on_history_keeper_msg(HistoryKeeperMsg::Metadata {
        txid: 42,
        channel: CHAN_ID.to_owned(),
        validate_key: Some("vk_2".to_owned()),
    });
    assert_eq!(fsm.validate_key.as_deref(), Some("vk_1"));

    // First history entry applies immediately.
    fsm.on_history_keeper_msg(HistoryKeeperMsg::HistoryEntry {
        txid: 42,
        channel: CHAN_ID.to_owned(),
        encrypted_msg: "hist_1".to_owned(),
        time_ms: 1000,
    });
    assert_eq!(fsm.applied, vec!["hist_1"]);

    // Live broadcast arriving during SyncingHistory MUST queue in live_queue, never applied.
    fsm.on_live_broadcast("live_1".to_owned());
    assert_eq!(fsm.applied, vec!["hist_1"]);
    assert_eq!(fsm.live_queue, vec!["live_1"]);

    // Mismatched txid or channel MUST be ignored.
    fsm.on_history_keeper_msg(HistoryKeeperMsg::HistoryEntry {
        txid: 43,
        channel: CHAN_ID.to_owned(),
        encrypted_msg: "wrong_tx".to_owned(),
        time_ms: 1001,
    });
    fsm.on_history_keeper_msg(HistoryKeeperMsg::HistoryEntry {
        txid: 42,
        channel: "other_channel".to_owned(),
        encrypted_msg: "wrong_chan".to_owned(),
        time_ms: 1002,
    });
    assert_eq!(fsm.applied, vec!["hist_1"]);
    assert_eq!(fsm.live_queue, vec!["live_1"]);

    // Second history entry and second live broadcast.
    fsm.on_history_keeper_msg(HistoryKeeperMsg::HistoryEntry {
        txid: 42,
        channel: CHAN_ID.to_owned(),
        encrypted_msg: "hist_2".to_owned(),
        time_ms: 1003,
    });
    fsm.on_live_broadcast("live_2".to_owned());
    assert_eq!(fsm.applied, vec!["hist_1", "hist_2"]);
    assert_eq!(fsm.live_queue, vec!["live_1", "live_2"]);

    // SyncDone flushes live_queue strictly AFTER all history entries.
    fsm.on_history_keeper_msg(HistoryKeeperMsg::SyncDone {
        txid: 42,
        channel: CHAN_ID.to_owned(),
    });
    assert_eq!(fsm.phase, ChannelPhase::Ready);
    assert_eq!(fsm.applied, vec!["hist_1", "hist_2", "live_1", "live_2"]);
    assert!(fsm.live_queue.is_empty());

    // Live broadcast in Ready applies directly.
    fsm.on_live_broadcast("live_3".to_owned());
    assert_eq!(
        fsm.applied,
        vec!["hist_1", "hist_2", "live_1", "live_2", "live_3"]
    );

    // Foreign ChannelError is ignored; matching ChannelError transitions to Errored.
    let mut err_fsm = ChannelSyncState::syncing(CHAN_ID.to_owned(), 7, None);
    err_fsm.on_live_broadcast("queued".to_owned());
    err_fsm.on_history_keeper_msg(HistoryKeeperMsg::ChannelError {
        txid: 8,
        channel: CHAN_ID.to_owned(),
        code: "EDELETED".to_owned(),
        message: "wrong tx".to_owned(),
    });
    assert_eq!(err_fsm.phase, ChannelPhase::SyncingHistory);
    assert_eq!(err_fsm.live_queue, vec!["queued"]);

    err_fsm.on_history_keeper_msg(HistoryKeeperMsg::ChannelError {
        txid: 7,
        channel: CHAN_ID.to_owned(),
        code: "EDELETED".to_owned(),
        message: "deleted".to_owned(),
    });
    assert_eq!(err_fsm.phase, ChannelPhase::Errored("EDELETED".to_owned()));
    assert!(err_fsm.live_queue.is_empty());
}

#[test]
fn rpc_call_state_retries_once_on_no_cookie_then_fails() {
    let initial = RpcCallState::new("PIN");
    assert_eq!(initial.retries, 0);
    assert_eq!(initial.max_retries, 1);

    let retry_state = match initial.handle_reply(RpcReply::NoCookie) {
        RpcResolution::RequestCookieAndRetry(next) => next,
        RpcResolution::Resolved(_) | RpcResolution::Failed(_) => {
            unreachable!("expected RequestCookieAndRetry")
        }
    };
    assert_eq!(retry_state.retries, 1);
    assert_eq!(retry_state.max_retries, 1);

    let exhausted = retry_state.handle_reply(RpcReply::NoCookie);
    assert_eq!(
        exhausted,
        RpcResolution::Failed(NO_COOKIE_RETRY_EXHAUSTED.to_owned())
    );

    assert_eq!(
        initial.handle_reply(RpcReply::Ok {
            new_cookie: Some("tok|sig".to_owned()),
            payload: "{\"ok\":true}".to_owned(),
        }),
        RpcResolution::Resolved("{\"ok\":true}".to_owned())
    );

    assert_eq!(
        initial.handle_reply(RpcReply::Error("EPERM".to_owned())),
        RpcResolution::Failed("EPERM".to_owned())
    );
}

async fn send_hk_sync_sequence(ws: &mut ServerWs, txid: u64) {
    let hk_frames = [
        json!({"validateKey": "server_vk_b64==", "channel": CHAN_ID, "txid": txid}).to_string(),
        json!([txid, 0, 0, CHAN_ID, "enc_hist_1", 1_700_000_001_000_u64]).to_string(),
    ];
    for payload in hk_frames {
        send_server_frame(
            ws,
            &ServerFrame::Msg(HK_UID.to_owned(), MY_UID.to_owned(), payload),
        )
        .await;
    }

    // Live broadcast from PEER_UID while syncing must queue until SyncDone.
    send_server_frame(
        ws,
        &ServerFrame::Msg(
            PEER_UID.to_owned(),
            CHAN_ID.to_owned(),
            "enc_live_during_sync".to_owned(),
        ),
    )
    .await;

    let hk_tail = [
        json!([
            txid + 1,
            0,
            0,
            CHAN_ID,
            "enc_foreign_ignored",
            1_700_000_002_000_u64
        ])
        .to_string(),
        json!([txid, 0, 0, CHAN_ID, "enc_hist_2", 1_700_000_003_000_u64]).to_string(),
        json!({"state": 1, "channel": CHAN_ID, "txid": txid}).to_string(),
    ];
    for payload in hk_tail {
        send_server_frame(
            ws,
            &ServerFrame::Msg(HK_UID.to_owned(), MY_UID.to_owned(), payload),
        )
        .await;
    }
}

async fn drive_join_sync_and_broadcast_server(listener: TcpListener) {
    let (stream, _) = must(listener.accept().await);
    let mut ws = must(accept_async(stream).await);

    send_server_frame(
        &mut ws,
        &ServerFrame::Ident(String::new(), MY_UID.to_owned()),
    )
    .await;
    send_server_frame(&mut ws, &ServerFrame::Ping("srv_ping".to_owned())).await;

    let mut join_done = false;
    let mut pong_done = false;
    while !join_done || !pong_done {
        match recv_client_frame(&mut ws).await {
            ClientFrame::Pong(sender) => {
                assert_eq!(sender, "srv_ping");
                pong_done = true;
            }
            ClientFrame::Join(seq, chan) => {
                assert_eq!(chan, CHAN_ID);
                join_done = true;
                send_server_frame(&mut ws, &ServerFrame::Jack(seq, CHAN_ID.to_owned())).await;
                for peer in [HK_UID, PEER_UID, MY_UID] {
                    send_server_frame(
                        &mut ws,
                        &ServerFrame::Join(peer.to_owned(), CHAN_ID.to_owned()),
                    )
                    .await;
                }
            }
            ClientFrame::Ping(_) | ClientFrame::Leave(_, _, _) | ClientFrame::Msg(_, _, _) => {
                unreachable!("unexpected frame during join");
            }
        }
    }

    let (hist_seq, hist_payload) = expect_client_msg(&mut ws, HK_UID).await;
    send_server_frame(&mut ws, &ServerFrame::Ack(hist_seq)).await;
    let parsed: Value = must(serde_json::from_str(&hist_payload));
    let arr = must_some(parsed.as_array(), "GET_HISTORY array");
    assert_eq!(arr.first().and_then(Value::as_str), Some("GET_HISTORY"));
    assert_eq!(arr.get(1).and_then(Value::as_str), Some(CHAN_ID));
    let opts = must_some(arr.get(2).and_then(Value::as_object), "GET_HISTORY options");
    let txid = must_some(opts.get("txid").and_then(Value::as_u64), "GET_HISTORY txid");
    assert_eq!(opts.get("priority").and_then(Value::as_u64), Some(2));
    assert_eq!(
        opts.get("metadata")
            .and_then(|m| m.get("owners"))
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );

    send_hk_sync_sequence(&mut ws, txid).await;

    let (bcast_seq, bcast_payload) = expect_client_msg(&mut ws, CHAN_ID).await;
    assert_eq!(bcast_payload, "my_encrypted_patch");
    send_server_frame(
        &mut ws,
        &ServerFrame::Msg(
            PEER_UID.to_owned(),
            CHAN_ID.to_owned(),
            "concurrent_peer_patch".to_owned(),
        ),
    )
    .await;
    send_server_frame(&mut ws, &ServerFrame::Ack(bcast_seq)).await;

    let leave_seq = expect_client_leave(&mut ws, CHAN_ID, "done").await;
    send_server_frame(&mut ws, &ServerFrame::Ack(leave_seq)).await;
}

#[tokio::test]
async fn loopback_ws_ident_join_sync_and_broadcast_with_live_race() {
    let listener = must(TcpListener::bind("127.0.0.1:0").await);
    let addr = must(listener.local_addr());
    let ws_url = format!("ws://{addr}/cryptpad_websocket");

    let server_task = tokio::spawn(drive_join_sync_and_broadcast_server(listener));

    let mut session = must(NetfluxSession::connect(&ws_url).await);
    assert_eq!(session.my_uid(), MY_UID);
    assert_eq!(session.history_keeper_id(), None);

    let owners = vec!["owner_ed_pub_b64==".to_owned()];
    let synced: SyncedChannel = must(session.join_and_sync(CHAN_ID, None, &owners).await);
    assert_eq!(session.history_keeper_id(), Some(HK_UID));
    assert_eq!(synced.channel, CHAN_ID);
    assert_eq!(synced.validate_key.as_deref(), Some("server_vk_b64=="));
    assert_eq!(
        synced.messages,
        vec!["enc_hist_1", "enc_hist_2", "enc_live_during_sync"]
    );
    assert_eq!(synced.members, vec![HK_UID, PEER_UID, MY_UID]);

    let ack: BroadcastAck = must(session.broadcast(CHAN_ID, "my_encrypted_patch").await);
    assert_eq!(
        ack.remote_messages_before_ack,
        vec!["concurrent_peer_patch"]
    );

    must(session.leave(CHAN_ID, "done").await);
    must(server_task.await);
}

async fn drive_authenticated_rpc_server(
    listener: TcpListener,
    expected_pub: String,
    verifying_key: VerifyingKey,
) {
    let (stream, _) = must(listener.accept().await);
    let mut ws = must(accept_async(stream).await);
    complete_minimal_join_and_empty_sync(&mut ws).await;

    // Call 1a: PIN with null cookie -> reply NO_COOKIE.
    let (seq, payload) = expect_client_msg(&mut ws, HK_UID).await;
    send_server_frame(&mut ws, &ServerFrame::Ack(seq)).await;
    let rpc1: Value = must(serde_json::from_str(&payload));
    let rpc1_txid = must_some(rpc1.get(0).and_then(Value::as_str), "rpc1 txid").to_owned();
    verify_signed_rpc(&rpc1, &expected_pub, &verifying_key, None, "PIN");
    send_server_frame(
        &mut ws,
        &ServerFrame::Msg(
            HK_UID.to_owned(),
            MY_UID.to_owned(),
            json!([rpc1_txid, "ERROR", "NO_COOKIE"]).to_string(),
        ),
    )
    .await;

    // Call 1b: COOKIE with arg "" -> reply fresh cookie "tok1|sig1".
    let (seq, payload) = expect_client_msg(&mut ws, HK_UID).await;
    send_server_frame(&mut ws, &ServerFrame::Ack(seq)).await;
    let cookie_rpc: Value = must(serde_json::from_str(&payload));
    let cookie_txid =
        must_some(cookie_rpc.get(0).and_then(Value::as_str), "cookie txid").to_owned();
    verify_signed_rpc(&cookie_rpc, &expected_pub, &verifying_key, None, "COOKIE");
    send_server_frame(
        &mut ws,
        &ServerFrame::Msg(
            HK_UID.to_owned(),
            MY_UID.to_owned(),
            json!([cookie_txid, "tok1|sig1"]).to_string(),
        ),
    )
    .await;

    // Call 1c: Retried PIN with cookie "tok1|sig1" -> reply OK with new cookie "tok2|sig2".
    let (seq, payload) = expect_client_msg(&mut ws, HK_UID).await;
    send_server_frame(&mut ws, &ServerFrame::Ack(seq)).await;
    let rpc1_retry: Value = must(serde_json::from_str(&payload));
    let rpc1_retry_txid =
        must_some(rpc1_retry.get(0).and_then(Value::as_str), "rpc1_retry txid").to_owned();
    verify_signed_rpc(
        &rpc1_retry,
        &expected_pub,
        &verifying_key,
        Some("tok1|sig1"),
        "PIN",
    );
    send_server_frame(
        &mut ws,
        &ServerFrame::Msg(
            HK_UID.to_owned(),
            MY_UID.to_owned(),
            json!([rpc1_retry_txid, "tok2|sig2", {"pinned": true}]).to_string(),
        ),
    )
    .await;

    // Call 2: Server returns NO_COOKIE twice -> client fails with NO_COOKIE_RETRY_EXHAUSTED.
    for step in 0..3_u8 {
        let (seq, payload) = expect_client_msg(&mut ws, HK_UID).await;
        send_server_frame(&mut ws, &ServerFrame::Ack(seq)).await;
        let msg_val: Value = must(serde_json::from_str(&payload));
        let tx = must_some(msg_val.get(0).and_then(Value::as_str), "tx").to_owned();
        let reply = if step == 1 {
            verify_signed_rpc(&msg_val, &expected_pub, &verifying_key, None, "COOKIE");
            json!([tx, "tok3|sig3"])
        } else {
            json!([tx, "ERROR", "NO_COOKIE"])
        };
        send_server_frame(
            &mut ws,
            &ServerFrame::Msg(HK_UID.to_owned(), MY_UID.to_owned(), reply.to_string()),
        )
        .await;
    }
}

#[tokio::test]
async fn loopback_ws_authenticated_rpc_no_cookie_retry_and_exhaustion() {
    let seed: [u8; 18] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];
    let edit_key_str = encode_hash_b64(&seed);
    let edit_keys = must(derive_edit2(&edit_key_str, None));
    let ed_pub_b64 = encode_standard_b64(&edit_keys.validate_key);
    let ed_secret = edit_keys.sign_key;
    let verifying_key = must(VerifyingKey::from_bytes(&edit_keys.validate_key));

    let listener = must(TcpListener::bind("127.0.0.1:0").await);
    let addr = must(listener.local_addr());
    let ws_url = format!("ws://{addr}/cryptpad_websocket");

    let server_task = tokio::spawn(drive_authenticated_rpc_server(
        listener,
        ed_pub_b64.clone(),
        verifying_key,
    ));

    let mut session = must(NetfluxSession::connect(&ws_url).await);
    let _synced = must(session.join_and_sync(CHAN_ID, None, &[]).await);

    let res = must(
        session
            .rpc_authenticated(&ed_pub_b64, &ed_secret, "PIN", json!([CHAN_ID]))
            .await,
    );
    assert_eq!(res, json!({"pinned": true}));

    let err = session
        .rpc_authenticated(&ed_pub_b64, &ed_secret, "UNPIN", json!([CHAN_ID]))
        .await;
    match err {
        Err(NetfluxError::RpcError { code }) => {
            assert_eq!(code, NO_COOKIE_RETRY_EXHAUSTED);
        }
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
        ) => unreachable!("expected NO_COOKIE_RETRY_EXHAUSTED"),
    }

    must(server_task.await);
}

#[tokio::test]
async fn loopback_ws_unauthenticated_rpc_and_channel_error() {
    let listener = must(TcpListener::bind("127.0.0.1:0").await);
    let addr = must(listener.local_addr());
    let ws_url = format!("ws://{addr}/cryptpad_websocket");

    let server_task = tokio::spawn(async move {
        let (stream, _) = must(listener.accept().await);
        let mut ws = must(accept_async(stream).await);

        send_server_frame(
            &mut ws,
            &ServerFrame::Ident(String::new(), MY_UID.to_owned()),
        )
        .await;

        let (join_seq, _) = expect_client_join(&mut ws).await;
        send_server_frame(&mut ws, &ServerFrame::Jack(join_seq, CHAN_ID.to_owned())).await;
        send_server_frame(
            &mut ws,
            &ServerFrame::Join(HK_UID.to_owned(), CHAN_ID.to_owned()),
        )
        .await;
        send_server_frame(
            &mut ws,
            &ServerFrame::Join(MY_UID.to_owned(), CHAN_ID.to_owned()),
        )
        .await;

        let (hist_seq, _) = expect_client_msg(&mut ws, HK_UID).await;
        send_server_frame(&mut ws, &ServerFrame::Ack(hist_seq)).await;
        send_server_frame(
            &mut ws,
            &ServerFrame::Msg(
                HK_UID.to_owned(),
                MY_UID.to_owned(),
                json!({
                    "error": "EDELETED",
                    "channel": CHAN_ID,
                    "message": "channel was deleted"
                })
                .to_string(),
            ),
        )
        .await;

        let (rpc_seq, payload) = expect_client_msg(&mut ws, HK_UID).await;
        send_server_frame(&mut ws, &ServerFrame::Ack(rpc_seq)).await;
        let parsed: Value = must(serde_json::from_str(&payload));
        let arr = must_some(parsed.as_array(), "unauth rpc array");
        let txid = must_some(arr.first().and_then(Value::as_str), "txid").to_owned();
        assert_eq!(arr.get(1).and_then(Value::as_str), Some("GET_FILE_SIZE"));
        assert_eq!(arr.get(2).and_then(Value::as_str), Some("file123"));
        send_server_frame(
            &mut ws,
            &ServerFrame::Msg(
                HK_UID.to_owned(),
                MY_UID.to_owned(),
                json!([txid, Value::Null, 4096]).to_string(),
            ),
        )
        .await;
    });

    let mut session = must(NetfluxSession::connect(&ws_url).await);
    let err = session.join_and_sync(CHAN_ID, None, &[]).await;
    match err {
        Err(NetfluxError::ChannelError {
            channel,
            code,
            message,
        }) => {
            assert_eq!(channel, CHAN_ID);
            assert_eq!(code, "EDELETED");
            assert_eq!(message, "channel was deleted");
        }
        Ok(_)
        | Err(
            NetfluxError::WebSocket(_)
            | NetfluxError::Json(_)
            | NetfluxError::InvalidFrame(_)
            | NetfluxError::Crypto(_)
            | NetfluxError::ConnectionClosed
            | NetfluxError::ServerError { .. }
            | NetfluxError::MissingHistoryKeeper
            | NetfluxError::RpcError { .. }
            | NetfluxError::Timeout(_)
            | NetfluxError::UnexpectedFrame(_),
        ) => unreachable!("expected ChannelError"),
    }

    let size = must(
        session
            .rpc_unauthenticated("GET_FILE_SIZE", json!("file123"))
            .await,
    );
    assert_eq!(size, json!(4096));

    must(server_task.await);
}

#[tokio::test]
async fn loopback_ws_server_error_propagates_on_join_and_broadcast() {
    let listener = must(TcpListener::bind("127.0.0.1:0").await);
    let addr = must(listener.local_addr());
    let ws_url = format!("ws://{addr}/cryptpad_websocket");

    let server_task = tokio::spawn(async move {
        let (stream, _) = must(listener.accept().await);
        let mut ws = must(accept_async(stream).await);
        send_server_frame(
            &mut ws,
            &ServerFrame::Ident(String::new(), MY_UID.to_owned()),
        )
        .await;

        let (join_seq, _) = expect_client_join(&mut ws).await;
        send_server_frame(
            &mut ws,
            &ServerFrame::Error(
                join_seq,
                "ERESTRICTED".to_owned(),
                "channel restricted".to_owned(),
            ),
        )
        .await;

        let (bcast_seq, _) = expect_client_msg(&mut ws, CHAN_ID).await;
        send_server_frame(
            &mut ws,
            &ServerFrame::Error(bcast_seq, "ENOENT".to_owned(), "not in channel".to_owned()),
        )
        .await;
    });

    let mut session = must(NetfluxSession::connect(&ws_url).await);

    match session.join_and_sync(CHAN_ID, None, &[]).await {
        Err(NetfluxError::ServerError { seq, code, detail }) => {
            assert_eq!(seq, 1);
            assert_eq!(code, "ERESTRICTED");
            assert_eq!(detail, "channel restricted");
        }
        Ok(_)
        | Err(
            NetfluxError::WebSocket(_)
            | NetfluxError::Json(_)
            | NetfluxError::InvalidFrame(_)
            | NetfluxError::Crypto(_)
            | NetfluxError::ConnectionClosed
            | NetfluxError::ChannelError { .. }
            | NetfluxError::MissingHistoryKeeper
            | NetfluxError::RpcError { .. }
            | NetfluxError::Timeout(_)
            | NetfluxError::UnexpectedFrame(_),
        ) => unreachable!("expected ServerError on join"),
    }

    match session.broadcast(CHAN_ID, "payload").await {
        Err(NetfluxError::ServerError { seq, code, detail }) => {
            assert_eq!(seq, 2);
            assert_eq!(code, "ENOENT");
            assert_eq!(detail, "not in channel");
        }
        Ok(_)
        | Err(
            NetfluxError::WebSocket(_)
            | NetfluxError::Json(_)
            | NetfluxError::InvalidFrame(_)
            | NetfluxError::Crypto(_)
            | NetfluxError::ConnectionClosed
            | NetfluxError::ChannelError { .. }
            | NetfluxError::MissingHistoryKeeper
            | NetfluxError::RpcError { .. }
            | NetfluxError::Timeout(_)
            | NetfluxError::UnexpectedFrame(_),
        ) => unreachable!("expected ServerError on broadcast"),
    }

    must(server_task.await);
}

fn verify_signed_rpc(
    envelope: &Value,
    expected_pub: &str,
    verifying_key: &VerifyingKey,
    expected_cookie: Option<&str>,
    expected_cmd: &str,
) {
    let inner = must_some(envelope.get(1).and_then(Value::as_array), "rpc inner array");
    let sig_b64 = must_some(inner.first().and_then(Value::as_str), "sig_b64");
    let pub_b64 = must_some(inner.get(1).and_then(Value::as_str), "pub_b64");
    let cookie = must_some(inner.get(2), "cookie");
    let cmd = must_some(inner.get(3).and_then(Value::as_str), "cmd");
    let arg = must_some(inner.get(4), "arg");

    assert_eq!(pub_b64, expected_pub);
    assert_eq!(cmd, expected_cmd);
    match expected_cookie {
        Some(expected) => assert_eq!(cookie.as_str(), Some(expected)),
        None => assert!(cookie.is_null()),
    }

    let signed_payload = must(serde_json::to_string(&json!([cookie, cmd, arg])));
    let sig_bytes = must(decode_standard_b64(sig_b64));
    let sig_arr: [u8; 64] = must(sig_bytes.try_into());
    let signature = Signature::from_bytes(&sig_arr);
    must(verifying_key.verify_strict(signed_payload.as_bytes(), &signature));
}

fn assert_invalid_frame<T>(res: &Result<T, NetfluxError>, input: &str) {
    match res {
        Err(NetfluxError::InvalidFrame(_)) => {}
        Ok(_)
        | Err(
            NetfluxError::WebSocket(_)
            | NetfluxError::Json(_)
            | NetfluxError::Crypto(_)
            | NetfluxError::ConnectionClosed
            | NetfluxError::ServerError { .. }
            | NetfluxError::ChannelError { .. }
            | NetfluxError::MissingHistoryKeeper
            | NetfluxError::RpcError { .. }
            | NetfluxError::Timeout(_)
            | NetfluxError::UnexpectedFrame(_),
        ) => unreachable!("expected InvalidFrame for input: {input}"),
    }
}

#[test]
fn negative_frame_decode_returns_invalid_frame() {
    let invalid_client_inputs = [
        "{}",
        "[]",
        "[\"not_a_seq\",\"PING\"]",
        "[0,\"srv\",\"UNKNOWN\"]",
        "[1,\"UNKNOWN\"]",
        "[1,\"JOIN\"]",
        "[1,\"MSG\",\"chan\"]",
    ];
    for input in invalid_client_inputs {
        assert_invalid_frame(&ClientFrame::decode(input), input);
    }

    let invalid_server_inputs = [
        "42",
        "[]",
        "[0,\"srv\",\"UNKNOWN\"]",
        "[0,\"\",\"IDENT\"]",
        "[1,\"UNKNOWN\"]",
        "[1,\"JACK\"]",
        "[1,\"ERROR\"]",
    ];
    for input in invalid_server_inputs {
        assert_invalid_frame(&ServerFrame::decode(input), input);
    }

    let invalid_hk_inputs = [
        "\"scalar\"",
        "[1,0,0]",
        "{\"error\":true,\"channel\":\"c\"}",
        "{\"state\":2,\"channel\":\"c\",\"txid\":1}",
        "{\"txid\":1}",
        "{\"channel\":\"c\",\"txid\":1,\"validateKey\":123}",
    ];
    for input in invalid_hk_inputs {
        assert_invalid_frame(&HistoryKeeperMsg::decode(input), input);
    }

    // "error": null and "error": false must fall through instead of failing decode.
    let meta_null_err = must(HistoryKeeperMsg::decode(
        &json!({
            "error": Value::Null,
            "channel": CHAN_ID,
            "txid": 9,
            "validateKey": "vk_b64=="
        })
        .to_string(),
    ));
    assert_eq!(
        meta_null_err,
        HistoryKeeperMsg::Metadata {
            txid: 9,
            channel: CHAN_ID.to_owned(),
            validate_key: Some("vk_b64==".to_owned()),
        }
    );

    // Metadata without "txid" (matching live CryptPad servers) decodes with default txid 0.
    let meta_no_txid = must(HistoryKeeperMsg::decode(
        &json!({
            "channel": CHAN_ID,
            "created": 1_700_000_000_000_u64,
            "validateKey": "vk_b64=="
        })
        .to_string(),
    ));
    assert_eq!(
        meta_no_txid,
        HistoryKeeperMsg::Metadata {
            txid: 0,
            channel: CHAN_ID.to_owned(),
            validate_key: Some("vk_b64==".to_owned()),
        }
    );

    let done_false_err = must(HistoryKeeperMsg::decode(
        &json!({
            "error": false,
            "state": 1,
            "channel": CHAN_ID,
            "txid": 10
        })
        .to_string(),
    ));
    assert_eq!(
        done_false_err,
        HistoryKeeperMsg::SyncDone {
            txid: 10,
            channel: CHAN_ID.to_owned(),
        }
    );
}

#[tokio::test]
async fn loopback_ws_join_and_sync_emits_validate_key_and_rejects_mismatched_jack() {
    let listener = must(TcpListener::bind("127.0.0.1:0").await);
    let addr = must(listener.local_addr());
    let ws_url = format!("ws://{addr}/cryptpad_websocket");

    let server_task = tokio::spawn(async move {
        let (stream, _) = must(listener.accept().await);
        let mut ws = must(accept_async(stream).await);
        send_server_frame(
            &mut ws,
            &ServerFrame::Ident(String::new(), MY_UID.to_owned()),
        )
        .await;

        // First join: emit mismatched JACK channel to verify UnexpectedFrame rejection.
        let (bad_join_seq, bad_chan) = expect_client_join(&mut ws).await;
        assert_eq!(bad_chan, CHAN_ID);
        send_server_frame(
            &mut ws,
            &ServerFrame::Jack(bad_join_seq, "different_channel".to_owned()),
        )
        .await;

        // Second join: normal handshake and verify GET_HISTORY metadata.validateKey.
        let (join_seq, chan) = expect_client_join(&mut ws).await;
        assert_eq!(chan, CHAN_ID);
        send_server_frame(&mut ws, &ServerFrame::Jack(join_seq, CHAN_ID.to_owned())).await;
        send_server_frame(
            &mut ws,
            &ServerFrame::Join(HK_UID.to_owned(), CHAN_ID.to_owned()),
        )
        .await;
        send_server_frame(
            &mut ws,
            &ServerFrame::Join(MY_UID.to_owned(), CHAN_ID.to_owned()),
        )
        .await;

        let (hist_seq, hist_payload) = expect_client_msg(&mut ws, HK_UID).await;
        send_server_frame(&mut ws, &ServerFrame::Ack(hist_seq)).await;
        let parsed: Value = must(serde_json::from_str(&hist_payload));
        let opts = must_some(parsed.get(2).and_then(Value::as_object), "GET_HISTORY opts");
        let txid = must_some(opts.get("txid").and_then(Value::as_u64), "GET_HISTORY txid");
        assert_eq!(
            opts.get("metadata")
                .and_then(|m| m.get("validateKey"))
                .and_then(Value::as_str),
            Some("caller_vk_b64==")
        );

        send_server_frame(
            &mut ws,
            &ServerFrame::Msg(
                HK_UID.to_owned(),
                MY_UID.to_owned(),
                json!({"state": 1, "channel": CHAN_ID, "txid": txid}).to_string(),
            ),
        )
        .await;
    });

    let mut session = must(NetfluxSession::connect(&ws_url).await);

    match session.join_and_sync(CHAN_ID, None, &[]).await {
        Err(NetfluxError::UnexpectedFrame(msg)) => {
            assert!(msg.contains("different_channel"));
        }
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
            | NetfluxError::RpcError { .. }
            | NetfluxError::Timeout(_),
        ) => unreachable!("expected UnexpectedFrame on mismatched JACK"),
    }

    let synced = must(
        session
            .join_and_sync(CHAN_ID, Some("caller_vk_b64=="), &[])
            .await,
    );
    assert_eq!(synced.validate_key.as_deref(), Some("caller_vk_b64=="));

    must(server_task.await);
}

#[tokio::test]
async fn loopback_ws_unauthenticated_rpc_error_and_success_forms() {
    let listener = must(TcpListener::bind("127.0.0.1:0").await);
    let addr = must(listener.local_addr());
    let ws_url = format!("ws://{addr}/cryptpad_websocket");

    let server_task = tokio::spawn(async move {
        let (stream, _) = must(listener.accept().await);
        let mut ws = must(accept_async(stream).await);
        complete_minimal_join_and_empty_sync(&mut ws).await;

        let replies = [
            |txid: &str| json!([txid, "EPERM"]),
            |txid: &str| json!([txid, "ERROR", "ENOENT"]),
            |txid: &str| json!([txid, Value::Null, 1234]),
            |txid: &str| json!([txid, 1234]),
        ];

        for make_reply in replies {
            let (seq, payload) = expect_client_msg(&mut ws, HK_UID).await;
            send_server_frame(&mut ws, &ServerFrame::Ack(seq)).await;
            let parsed: Value = must(serde_json::from_str(&payload));
            let txid = must_some(parsed.get(0).and_then(Value::as_str), "rpc txid").to_owned();
            send_server_frame(
                &mut ws,
                &ServerFrame::Msg(
                    HK_UID.to_owned(),
                    MY_UID.to_owned(),
                    make_reply(&txid).to_string(),
                ),
            )
            .await;
        }
    });

    let mut session = must(NetfluxSession::connect(&ws_url).await);
    let _synced = must(session.join_and_sync(CHAN_ID, None, &[]).await);

    match session
        .rpc_unauthenticated("GET_FILE_SIZE", json!("f1"))
        .await
    {
        Err(NetfluxError::RpcError { code }) => assert_eq!(code, "EPERM"),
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
        ) => unreachable!("expected RpcError(EPERM)"),
    }

    match session
        .rpc_unauthenticated("GET_FILE_SIZE", json!("f2"))
        .await
    {
        Err(NetfluxError::RpcError { code }) => assert_eq!(code, "ENOENT"),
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
        ) => unreachable!("expected RpcError(ENOENT)"),
    }

    let size_null_slot = must(
        session
            .rpc_unauthenticated("GET_FILE_SIZE", json!("f3"))
            .await,
    );
    assert_eq!(size_null_slot, json!(1234));

    let size_direct_slot = must(
        session
            .rpc_unauthenticated("GET_FILE_SIZE", json!("f4"))
            .await,
    );
    assert_eq!(size_direct_slot, json!(1234));

    must(server_task.await);
}

#[tokio::test]
async fn loopback_ws_keepalive_ping_at_15s_and_error_cleanup() {
    tokio::time::pause();

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let ws_url = "ws://localhost/cryptpad_websocket";

    let server_task = tokio::spawn(async move {
        let mut ws = must(accept_async(server_io).await);
        send_server_frame(
            &mut ws,
            &ServerFrame::Ident(String::new(), MY_UID.to_owned()),
        )
        .await;

        let (bcast_seq, payload) = expect_client_msg(&mut ws, CHAN_ID).await;
        assert_eq!(payload, "wait_for_ping");

        // Do not reply yet; wait for the client's 15s keepalive PING.
        let ping_seq = match recv_client_frame(&mut ws).await {
            ClientFrame::Ping(seq) => seq,
            ClientFrame::Pong(_)
            | ClientFrame::Join(_, _)
            | ClientFrame::Leave(_, _, _)
            | ClientFrame::Msg(_, _, _) => unreachable!("expected keepalive PING"),
        };

        // Reply to the keepalive PING with ServerFrame::Error to verify keepalive cleanup.
        send_server_frame(
            &mut ws,
            &ServerFrame::Error(
                ping_seq,
                "EPING".to_owned(),
                "keepalive rejected".to_owned(),
            ),
        )
        .await;
        send_server_frame(&mut ws, &ServerFrame::Ack(bcast_seq)).await;
    });

    let mut session = must(NetfluxSession::connect_stream(ws_url, client_io).await);
    let started = tokio::time::Instant::now();
    let ack = must(session.broadcast(CHAN_ID, "wait_for_ping").await);
    assert!(ack.remote_messages_before_ack.is_empty());
    assert!(started.elapsed() >= Duration::from_secs(15));
    assert!(started.elapsed() < Duration::from_secs(90));

    must(server_task.await);
}

#[tokio::test]
async fn loopback_ws_silent_server_triggers_90s_timeout() {
    tokio::time::pause();

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let ws_url = "ws://localhost/cryptpad_websocket";

    let server_task = tokio::spawn(async move {
        let mut ws = must(accept_async(server_io).await);
        send_server_frame(
            &mut ws,
            &ServerFrame::Ident(String::new(), MY_UID.to_owned()),
        )
        .await;

        let (_bcast_seq, _payload) = expect_client_msg(&mut ws, CHAN_ID).await;
        // Drain client keepalive pings silently until the client closes after 90s.
        while let Some(Ok(msg)) = ws.next().await {
            if let Message::Close(_) = msg {
                break;
            }
        }
    });

    let mut session = must(NetfluxSession::connect_stream(ws_url, client_io).await);
    let started = tokio::time::Instant::now();
    match session.broadcast(CHAN_ID, "silent_server").await {
        Err(NetfluxError::Timeout(_)) => {
            assert!(started.elapsed() >= Duration::from_secs(90));
        }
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
            | NetfluxError::RpcError { .. }
            | NetfluxError::UnexpectedFrame(_),
        ) => unreachable!("expected Timeout after 90s"),
    }

    drop(session);
    must(server_task.await);
}

#[tokio::test]
async fn loopback_ws_paused_session_over_90s_between_calls_succeeds() {
    tokio::time::pause();

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let ws_url = "ws://localhost/cryptpad_websocket";

    let server_task = tokio::spawn(async move {
        let mut ws = must(accept_async(server_io).await);
        send_server_frame(
            &mut ws,
            &ServerFrame::Ident(String::new(), MY_UID.to_owned()),
        )
        .await;

        let (bcast_seq, payload) = expect_client_msg(&mut ws, CHAN_ID).await;
        assert_eq!(payload, "after_idle_pause");
        send_server_frame(&mut ws, &ServerFrame::Ack(bcast_seq)).await;

        let leave_seq = expect_client_leave(&mut ws, CHAN_ID, "done").await;
        send_server_frame(&mut ws, &ServerFrame::Ack(leave_seq)).await;
    });

    let mut session = must(NetfluxSession::connect_stream(ws_url, client_io).await);

    // Pause > 90s between caller operations on the reused session.
    tokio::time::advance(Duration::from_secs(120)).await;

    let ack = must(session.broadcast(CHAN_ID, "after_idle_pause").await);
    assert!(ack.remote_messages_before_ack.is_empty());

    // Pause > 90s again before leave.
    tokio::time::advance(Duration::from_secs(120)).await;
    must(session.leave(CHAN_ID, "done").await);

    must(server_task.await);
}

#[test]
fn rpc_reply_debug_redacts_session_cookie() {
    let secret_cookie = "live-session-cookie-secret-987654";
    let reply_with_cookie = RpcReply::Ok {
        new_cookie: Some(secret_cookie.to_owned()),
        payload: r#"{"ok":true}"#.to_owned(),
    };
    let dbg_with_cookie = format!("{reply_with_cookie:?}");
    assert!(!dbg_with_cookie.contains(secret_cookie));
    assert!(dbg_with_cookie.contains("[REDACTED]"));

    let reply_no_cookie = RpcReply::Ok {
        new_cookie: None,
        payload: r#"{"ok":true}"#.to_owned(),
    };
    let dbg_no_cookie = format!("{reply_no_cookie:?}");
    assert!(dbg_no_cookie.contains("None"));
    assert!(!dbg_no_cookie.contains("[REDACTED]"));
}
