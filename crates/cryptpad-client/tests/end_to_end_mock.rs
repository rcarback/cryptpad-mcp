//! End-to-end mock HTTP and WebSocket integration tests for `cryptpad-client`.

use std::collections::HashMap;
use std::sync::Arc;

use crypto_secretbox::aead::{Aead as _, KeyInit as _};
use crypto_secretbox::{Nonce, XSalsa20Poly1305};
use cryptpad_blob::PLAIN_CHUNK_LEN;
use cryptpad_chainpad::{
    ChainState, Message, MessageType, WriteOutcome, build_next_messages, replay_history,
    try_optimistic_write,
};
use cryptpad_client::{ClientError, CryptPadClient, DriveItem, PadDocument, resolve_drive_href};
use cryptpad_crypto::{
    CryptoError, EditKeys, block_url_path, decrypt_wire, derive_account, derive_edit2,
    encrypt_wire, parse_file_url,
};
use cryptpad_encoding::{
    decode_hex, decode_standard_b64, encode_hash_b64, encode_standard_b64, sortify_json,
};
use cryptpad_netflux::{ClientFrame, ServerFrame};
use ed25519_dalek::{Signature, VerifyingKey};
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{WebSocketStream, accept_async};

const HK_UID: &str = "0123456789abcdef";
const MY_UID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PEER_UID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

const SEED_11_1: [u8; 18] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];
const SECTION_11_7_BLOB_HEX: &str = "00387364748e2f6536f73559404e2bda3dd2173d1a7ff69905511547905d69644f2aad23ccb2f94d3b32bab4919f76218e9e121699ec32f333033d0e6dbe60f2011e1a8e050afc02bc64ae0f9eef27717b67aa3dcf292b7db3f5";

type ServerWs = WebSocketStream<TcpStream>;

fn must<T, E: std::fmt::Debug>(res: Result<T, E>) -> T {
    match res {
        Ok(v) => v,
        Err(err) => unreachable!("unexpected error in test: {err:?}"),
    }
}

fn must_some<T>(opt: Option<T>, label: &str) -> T {
    match opt {
        Some(v) => v,
        None => unreachable!("expected Some for {label}"),
    }
}

fn test_client() -> CryptPadClient {
    let http = must(reqwest::Client::builder().no_proxy().build());
    CryptPadClient::with_http_client(http)
}

async fn send_server_frame(ws: &mut ServerWs, frame: &ServerFrame) {
    let text = must(frame.encode());
    must(ws.send(WsMessage::Text(text.into())).await);
}

async fn recv_client_frame(ws: &mut ServerWs) -> Option<ClientFrame> {
    loop {
        let next_item = ws.next().await?;
        let msg = must(next_item);
        match msg {
            WsMessage::Text(text) => return Some(must(ClientFrame::decode(&text))),
            WsMessage::Ping(_) | WsMessage::Pong(_) | WsMessage::Frame(_) => {}
            WsMessage::Close(_) => return None,
            WsMessage::Binary(_) => unreachable!("unexpected binary frame from client"),
        }
    }
}

enum BroadcastAction {
    AcceptNormal,
    RejectWithPeer(String),
    DeliverStalePeerAndCommitClient(String),
    DeliverStalePeerAndDropClient(String),
    DeliverStalePeerAndReplaceWith {
        delivered_stale_wire: String,
        committed_winner_wire: String,
    },
}

struct MockChannel {
    validate_key_b64: String,
    history: Vec<String>,
    broadcast_actions: Vec<BroadcastAction>,
}

struct MockServerState {
    channels: HashMap<String, MockChannel>,
    http_get_routes: HashMap<String, (u16, Vec<u8>)>,
    pending_auth: HashMap<String, (String, [u8; 32], String)>,
    upload_cookies: HashMap<String, (String, usize, [u8; 32])>,
    uploaded_blobs: HashMap<String, Vec<u8>>,
    broadcast_count: usize,
}

impl MockServerState {
    fn new() -> Self {
        Self {
            channels: HashMap::new(),
            http_get_routes: HashMap::new(),
            pending_auth: HashMap::new(),
            upload_cookies: HashMap::new(),
            uploaded_blobs: HashMap::new(),
            broadcast_count: 0,
        }
    }
}

async fn spawn_unified_mock_server(
    state: Arc<Mutex<MockServerState>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = must(TcpListener::bind("127.0.0.1:0").await);
    let addr = must(listener.local_addr());
    let origin = format!("http://{addr}");

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let state_clone = Arc::clone(&state);
            drop(tokio::spawn(async move {
                handle_connection(stream, state_clone).await;
            }));
        }
    });

    (origin, handle)
}

async fn handle_connection(stream: TcpStream, state: Arc<Mutex<MockServerState>>) {
    let mut peek_buf = [0u8; 64];
    let Ok(n) = stream.peek(&mut peek_buf).await else {
        return;
    };
    let head = String::from_utf8_lossy(peek_buf.get(..n).unwrap_or_default());
    if head.starts_with("GET /cryptpad_websocket ") {
        let Ok(ws) = accept_async(stream).await else {
            return;
        };
        handle_ws_connection(ws, state).await;
    } else {
        handle_http_connection(stream, state).await;
    }
}

async fn handle_ws_connection(mut ws: ServerWs, state: Arc<Mutex<MockServerState>>) {
    send_server_frame(
        &mut ws,
        &ServerFrame::Ident(String::new(), MY_UID.to_owned()),
    )
    .await;

    while let Some(frame) = recv_client_frame(&mut ws).await {
        match frame {
            ClientFrame::Ping(seq) => {
                send_server_frame(&mut ws, &ServerFrame::Ack(seq)).await;
            }
            ClientFrame::Pong(_) => {}
            ClientFrame::Join(seq, chan) => {
                send_server_frame(&mut ws, &ServerFrame::Jack(seq, chan.clone())).await;
                send_server_frame(&mut ws, &ServerFrame::Join(HK_UID.to_owned(), chan.clone()))
                    .await;
                send_server_frame(&mut ws, &ServerFrame::Join(MY_UID.to_owned(), chan)).await;
            }
            ClientFrame::Leave(seq, _chan, _reason) => {
                send_server_frame(&mut ws, &ServerFrame::Ack(seq)).await;
            }
            ClientFrame::Msg(seq, target, payload) => {
                if target == HK_UID {
                    send_server_frame(&mut ws, &ServerFrame::Ack(seq)).await;
                    handle_ws_get_history(&mut ws, &payload, &state).await;
                } else {
                    let injected = {
                        let mut guard = state.lock().await;
                        guard.broadcast_count += 1;
                        if let Some(ch) = guard.channels.get_mut(&target) {
                            let action = if ch.broadcast_actions.is_empty() {
                                BroadcastAction::AcceptNormal
                            } else {
                                ch.broadcast_actions.remove(0)
                            };
                            match action {
                                BroadcastAction::AcceptNormal => {
                                    ch.history.push(payload);
                                    None
                                }
                                BroadcastAction::RejectWithPeer(peer_wire) => {
                                    ch.history.push(peer_wire.clone());
                                    Some(peer_wire)
                                }
                                BroadcastAction::DeliverStalePeerAndCommitClient(stale_wire) => {
                                    ch.history.push(payload);
                                    Some(stale_wire)
                                }
                                BroadcastAction::DeliverStalePeerAndDropClient(stale_wire) => {
                                    Some(stale_wire)
                                }
                                BroadcastAction::DeliverStalePeerAndReplaceWith {
                                    delivered_stale_wire,
                                    committed_winner_wire,
                                } => {
                                    ch.history.push(committed_winner_wire);
                                    Some(delivered_stale_wire)
                                }
                            }
                        } else {
                            None
                        }
                    };
                    if let Some(peer_wire) = injected {
                        send_server_frame(
                            &mut ws,
                            &ServerFrame::Msg(PEER_UID.to_owned(), target, peer_wire),
                        )
                        .await;
                    }
                    send_server_frame(&mut ws, &ServerFrame::Ack(seq)).await;
                }
            }
        }
    }
}

async fn handle_ws_get_history(
    ws: &mut ServerWs,
    payload: &str,
    state: &Arc<Mutex<MockServerState>>,
) {
    let parsed: Value = must(serde_json::from_str(payload));
    if parsed.get(0).and_then(Value::as_str) != Some("GET_HISTORY") {
        return;
    }
    let chan = must_some(parsed.get(1).and_then(Value::as_str), "GET_HISTORY chan").to_owned();
    let txid = must_some(
        parsed
            .get(2)
            .and_then(|o| o.get("txid"))
            .and_then(Value::as_u64),
        "GET_HISTORY txid",
    );
    let (vk, history) = {
        let guard = state.lock().await;
        match guard.channels.get(&chan) {
            Some(ch) => (Some(ch.validate_key_b64.clone()), ch.history.clone()),
            None => (None, Vec::new()),
        }
    };
    if let Some(vk_b64) = vk {
        let meta = json!({
            "validateKey": vk_b64,
            "channel": chan,
            "txid": txid
        })
        .to_string();
        send_server_frame(
            ws,
            &ServerFrame::Msg(HK_UID.to_owned(), MY_UID.to_owned(), meta),
        )
        .await;
    }
    for (idx, wire_msg) in history.iter().enumerate() {
        let entry = json!([
            txid,
            0,
            0,
            chan,
            wire_msg,
            1_700_000_000_000_u64 + idx as u64
        ])
        .to_string();
        send_server_frame(
            ws,
            &ServerFrame::Msg(HK_UID.to_owned(), MY_UID.to_owned(), entry),
        )
        .await;
    }
    let done = json!({
        "state": 1,
        "channel": chan,
        "txid": txid
    })
    .to_string();
    send_server_frame(
        ws,
        &ServerFrame::Msg(HK_UID.to_owned(), MY_UID.to_owned(), done),
    )
    .await;
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Option<ParsedHttpRequest> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let Ok(n) = stream.read(&mut tmp).await else {
            return None;
        };
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(tmp.get(..n).unwrap_or_default());
        if let Some(pos) = find_crlfcrlf(&buf) {
            break pos;
        }
    };

    let header_bytes = buf.get(..header_end).unwrap_or_default();
    let header_str = String::from_utf8_lossy(header_bytes).into_owned();
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();

    let mut content_length: usize = 0;
    for line in lines {
        if let Some((name, val)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
            && let Ok(parsed_len) = val.trim().parse::<usize>()
        {
            content_length = parsed_len;
        }
    }

    let body_start = header_end + 4;
    let mut body = buf.get(body_start..).unwrap_or_default().to_vec();
    while body.len() < content_length {
        let Ok(n) = stream.read(&mut tmp).await else {
            return None;
        };
        if n == 0 {
            break;
        }
        body.extend_from_slice(tmp.get(..n).unwrap_or_default());
    }
    body.truncate(content_length);

    Some(ParsedHttpRequest { method, path, body })
}

fn find_crlfcrlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn write_http_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let reason = if status == 200 {
        "OK"
    } else if status == 400 {
        "Bad Request"
    } else if status == 401 {
        "Unauthorized"
    } else if status == 404 {
        "Not Found"
    } else {
        "Error"
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

async fn handle_http_connection(mut stream: TcpStream, state: Arc<Mutex<MockServerState>>) {
    let Some(req) = read_http_request(&mut stream).await else {
        return;
    };

    if req.method == "GET" {
        let maybe_resp = {
            let guard = state.lock().await;
            guard.http_get_routes.get(&req.path).cloned().or_else(|| {
                guard
                    .uploaded_blobs
                    .get(&req.path)
                    .cloned()
                    .map(|b| (200, b))
            })
        };
        match maybe_resp {
            Some((status, bytes)) => {
                write_http_response(&mut stream, status, "application/octet-stream", &bytes).await;
            }
            None => {
                write_http_response(&mut stream, 404, "text/plain", b"not found").await;
            }
        }
        return;
    }

    if req.method == "POST" && req.path == "/api/auth/" {
        handle_api_auth_post(&mut stream, &req.body, &state).await;
        return;
    }

    if req.method == "POST"
        && let Some(rest) = req.path.strip_prefix("/upload-blob/")
    {
        handle_upload_blob_post(&mut stream, rest, &req.body, &state).await;
        return;
    }

    write_http_response(&mut stream, 404, "text/plain", b"unknown route").await;
}

async fn handle_api_auth_post(
    stream: &mut TcpStream,
    body: &[u8],
    state: &Arc<Mutex<MockServerState>>,
) {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        write_http_response(stream, 400, "application/json", b"{\"error\":\"BAD_JSON\"}").await;
        return;
    };

    if let Some(sig_b64) = val.get("sig").and_then(Value::as_str) {
        let txid = must_some(val.get("txid").and_then(Value::as_str), "auth step2 txid");
        let entry = {
            let mut guard = state.lock().await;
            guard.pending_auth.remove(txid)
        };
        let Some((expected_payload, pub_bytes, blob_id)) = entry else {
            write_http_response(
                stream,
                400,
                "application/json",
                b"{\"error\":\"UNKNOWN_TX\"}",
            )
            .await;
            return;
        };

        let sig_vec = must(decode_standard_b64(sig_b64));
        let sig_arr: [u8; 64] = must(sig_vec.try_into());
        let vk = must(VerifyingKey::from_bytes(&pub_bytes));
        let sig = Signature::from_bytes(&sig_arr);
        must(vk.verify_strict(expected_payload.as_bytes(), &sig));

        let initial_cookie = format!("upload-cookie-{blob_id}-0");
        {
            let mut guard = state.lock().await;
            let _ = guard
                .upload_cookies
                .insert(blob_id, (initial_cookie.clone(), 0, pub_bytes));
        }
        let resp = json!({ "cookie": initial_cookie }).to_string();
        write_http_response(stream, 200, "application/json", resp.as_bytes()).await;
        return;
    }

    let command = must_some(val.get("command").and_then(Value::as_str), "command");
    assert_eq!(command, "UPLOAD_COOKIE");
    let pub_b64 = must_some(val.get("publicKey").and_then(Value::as_str), "publicKey");
    let nonce_b64 = must_some(val.get("nonce").and_then(Value::as_str), "nonce");
    let blob_id = must_some(val.get("id").and_then(Value::as_str), "id");
    assert_eq!(must(decode_standard_b64(nonce_b64)).len(), 24);
    assert_eq!(blob_id.len(), 48);

    let pub_vec = must(decode_standard_b64(pub_b64));
    let pub_arr: [u8; 32] = must(pub_vec.try_into());
    let txid = "tx-upload-cookie-1";
    let date: u64 = 1_734_300_000_000;

    let expected_signed_json = format!(
        "{{\"command\":\"{command}\",\"publicKey\":\"{pub_b64}\",\"nonce\":\"{nonce_b64}\",\"id\":\"{blob_id}\",\"txid\":\"{txid}\",\"date\":{date}}}"
    );
    {
        let mut guard = state.lock().await;
        let _ = guard.pending_auth.insert(
            txid.to_owned(),
            (expected_signed_json, pub_arr, blob_id.to_owned()),
        );
    }

    let resp = json!({ "txid": txid, "date": date }).to_string();
    write_http_response(stream, 200, "application/json", resp.as_bytes()).await;
}

async fn handle_upload_blob_post(
    stream: &mut TcpStream,
    path_tail: &str,
    body: &[u8],
    state: &Arc<Mutex<MockServerState>>,
) {
    let Some((prefix, blob_id)) = path_tail.split_once('/') else {
        write_http_response(stream, 400, "application/json", b"{\"error\":\"BAD_PATH\"}").await;
        return;
    };
    assert_eq!(blob_id.get(..2), Some(prefix));

    let val: Value = must(serde_json::from_slice(body));
    let chunk_b64 = must_some(val.get("chunk").and_then(Value::as_str), "chunk");
    let sig_b64 = must_some(val.get("sig").and_then(Value::as_str), "sig");
    let ed_pub_b64 = must_some(val.get("edPublic").and_then(Value::as_str), "edPublic");

    let chunk_bytes = must(decode_standard_b64(chunk_b64));
    let attached_sig = must(decode_standard_b64(sig_b64));
    let ed_pub_bytes: [u8; 32] = must(must(decode_standard_b64(ed_pub_b64)).try_into());

    let next_cookie = {
        let mut guard = state.lock().await;
        let (expected_cookie, step, expected_pub) = must_some(
            guard.upload_cookies.get(blob_id).cloned(),
            "active upload cookie",
        );
        assert_eq!(ed_pub_bytes, expected_pub);

        let (sig_head, msg_tail) = must_some(
            attached_sig.split_first_chunk::<64>(),
            "attached ed25519 signature",
        );
        assert_eq!(msg_tail, expected_cookie.as_bytes());
        let vk = must(VerifyingKey::from_bytes(&ed_pub_bytes));
        let sig = Signature::from_bytes(sig_head);
        must(vk.verify_strict(msg_tail, &sig));

        let next_step = step + 1;
        let next_cookie = format!("upload-cookie-{blob_id}-{next_step}");
        let _ = guard.upload_cookies.insert(
            blob_id.to_owned(),
            (next_cookie.clone(), next_step, expected_pub),
        );

        let blob_route = format!("/blob/{prefix}/{blob_id}");
        guard
            .uploaded_blobs
            .entry(blob_route)
            .or_default()
            .extend_from_slice(&chunk_bytes);

        next_cookie
    };

    let resp = json!({ "cookie": next_cookie }).to_string();
    write_http_response(stream, 200, "application/json", resp.as_bytes()).await;
}

fn encrypt_chain_doc(edit_keys: &EditKeys, doc: &str) -> (ChainState, String) {
    let genesis = ChainState::genesis();
    let msgs = must(build_next_messages(&genesis, doc));
    assert_eq!(msgs.len(), 1);
    let msg = must_some(msgs.first(), "initial message");
    let wire_plain = must(msg.to_wire_string());
    let state = must(replay_history(std::slice::from_ref(&wire_plain)));
    let ciphertext = must(encrypt_wire(&wire_plain, edit_keys));
    (state, ciphertext)
}

#[tokio::test]
async fn read_and_write_code_pad_preserves_metadata_sortify_and_utf16() {
    let edit_key_str = encode_hash_b64(&SEED_11_1);
    let edit_keys = must(derive_edit2(&edit_key_str, None));
    let chan_id = edit_keys.view.channel.0.clone();

    let initial_val = json!({
        "metadata": {"title": "Notes", "version": 2},
        "highlightMode": "gfm",
        "authormarks": {"u1": 1},
        "content": "Hello 🚀"
    });
    let initial_doc = sortify_json(&initial_val);
    let (initial_state, initial_wire) = encrypt_chain_doc(&edit_keys, &initial_doc);

    let state = Arc::new(Mutex::new(MockServerState::new()));
    {
        let mut guard = state.lock().await;
        let _ = guard.channels.insert(
            chan_id.clone(),
            MockChannel {
                validate_key_b64: encode_standard_b64(&edit_keys.validate_key),
                history: vec![initial_wire],
                broadcast_actions: Vec::new(),
            },
        );
    }

    let (origin, server_handle) = spawn_unified_mock_server(Arc::clone(&state)).await;
    let client = test_client();

    let edit_url = format!("{origin}/code/#/2/code/edit/{edit_key_str}/");
    let view_url = format!(
        "{origin}/code/#/2/code/view/{}/",
        edit_keys.view.view_key_str
    );

    let read_edit: PadDocument = must(client.read_pad(&edit_url, None).await);
    assert_eq!(read_edit.app, "code");
    assert_eq!(read_edit.channel, chan_id);
    assert_eq!(read_edit.head_msg_hash, initial_state.head_msg_hash);
    assert_eq!(read_edit.raw_json, initial_doc);
    assert_eq!(read_edit.content_text.as_deref(), Some("Hello 🚀"));
    assert!(!read_edit.read_only);

    let read_view: PadDocument = must(client.read_pad(&view_url, None).await);
    assert!(read_view.read_only);
    assert_eq!(read_view.raw_json, initial_doc);
    assert_eq!(read_view.content_text.as_deref(), Some("Hello 🚀"));

    let updated: PadDocument = must(
        client
            .write_pad_content(&edit_url, None, "Updated café 🚀!", 3)
            .await,
    );
    let expected_json = sortify_json(&json!({
        "authormarks": {"u1": 1},
        "content": "Updated café 🚀!",
        "highlightMode": "gfm",
        "metadata": {"title": "Notes", "version": 2}
    }));
    assert_eq!(updated.raw_json, expected_json);
    assert_eq!(updated.content_text.as_deref(), Some("Updated café 🚀!"));
    assert!(!updated.read_only);
    assert_ne!(updated.head_msg_hash, initial_state.head_msg_hash);

    // Decrypt and replay the full server history to verify cryptographic round-trip.
    let (history, broadcasts_after_write) = {
        let guard = state.lock().await;
        let ch = must_some(guard.channels.get(&chan_id), "channel");
        (ch.history.clone(), guard.broadcast_count)
    };
    assert_eq!(broadcasts_after_write, 1);
    assert_eq!(history.len(), 2);
    let mut plaintexts = Vec::with_capacity(history.len());
    for wire in &history {
        let dec = must(decrypt_wire(
            wire,
            &edit_keys.view.crypt_key,
            Some(&edit_keys.validate_key),
        ));
        plaintexts.push(dec.plaintext);
    }
    let replayed = must(replay_history(&plaintexts));
    assert_eq!(replayed.doc, expected_json);
    assert_eq!(replayed.head_msg_hash, updated.head_msg_hash);

    // No-op write should not broadcast any new message.
    let noop = must(
        client
            .write_pad_content(&edit_url, None, "Updated café 🚀!", 3)
            .await,
    );
    assert_eq!(noop.head_msg_hash, updated.head_msg_hash);
    assert_eq!(state.lock().await.broadcast_count, 1);

    server_handle.abort();
}

#[tokio::test]
async fn write_pad_rejects_view_url_and_missing_password() {
    let client = test_client();
    let edit_key_str = encode_hash_b64(&SEED_11_1);
    let edit_keys = must(derive_edit2(&edit_key_str, None));

    let view_url = format!(
        "http://127.0.0.1:1/code/#/2/code/view/{}/",
        edit_keys.view.view_key_str
    );
    match client
        .write_pad_content(&view_url, None, "blocked", 2)
        .await
    {
        Err(ClientError::ReadOnlyPad) => {}
        Ok(_)
        | Err(
            ClientError::Crypto(_)
            | ClientError::Encoding(_)
            | ClientError::ChainPad(_)
            | ClientError::Blob(_)
            | ClientError::Netflux(_)
            | ClientError::Http(_)
            | ClientError::HttpStatus { .. }
            | ClientError::MfaRequired
            | ClientError::WriteConflict { .. }
            | ClientError::InvalidUrl(_)
            | ClientError::InvalidDocument(_)
            | ClientError::InvalidProtocol(_)
            | ClientError::AuthRejected(_)
            | ClientError::Json(_),
        ) => unreachable!("expected ClientError::ReadOnlyPad"),
    }

    let pw_pad_url = format!("http://127.0.0.1:1/code/#/2/code/edit/{edit_key_str}/p/");
    match client.read_pad(&pw_pad_url, None).await {
        Err(ClientError::Crypto(CryptoError::PasswordRequired)) => {}
        Ok(_)
        | Err(
            ClientError::Crypto(_)
            | ClientError::Encoding(_)
            | ClientError::ChainPad(_)
            | ClientError::Blob(_)
            | ClientError::Netflux(_)
            | ClientError::Http(_)
            | ClientError::HttpStatus { .. }
            | ClientError::MfaRequired
            | ClientError::ReadOnlyPad
            | ClientError::WriteConflict { .. }
            | ClientError::InvalidUrl(_)
            | ClientError::InvalidDocument(_)
            | ClientError::InvalidProtocol(_)
            | ClientError::AuthRejected(_)
            | ClientError::Json(_),
        ) => unreachable!("expected PasswordRequired for /p/ pad"),
    }

    let pw_file_url = format!("http://127.0.0.1:1/file/#/2/file/{edit_key_str}/p/");
    match client.download_blob(&pw_file_url, None).await {
        Err(ClientError::Crypto(CryptoError::PasswordRequired)) => {}
        Ok(_)
        | Err(
            ClientError::Crypto(_)
            | ClientError::Encoding(_)
            | ClientError::ChainPad(_)
            | ClientError::Blob(_)
            | ClientError::Netflux(_)
            | ClientError::Http(_)
            | ClientError::HttpStatus { .. }
            | ClientError::MfaRequired
            | ClientError::ReadOnlyPad
            | ClientError::WriteConflict { .. }
            | ClientError::InvalidUrl(_)
            | ClientError::InvalidDocument(_)
            | ClientError::InvalidProtocol(_)
            | ClientError::AuthRejected(_)
            | ClientError::Json(_),
        ) => unreachable!("expected PasswordRequired for /p/ file"),
    }
}

#[tokio::test]
async fn write_pad_concurrent_race_rebases_and_retries() {
    let edit_key_str = encode_hash_b64(&SEED_11_1);
    let edit_keys = must(derive_edit2(&edit_key_str, None));
    let chan_id = edit_keys.view.channel.0.clone();

    let doc0 = sortify_json(&json!({
        "content": "v0",
        "highlightMode": "gfm",
        "metadata": {"title": "Original"}
    }));
    let (state0, wire0) = encrypt_chain_doc(&edit_keys, &doc0);

    // Build a concurrent peer patch on top of state0 that updates metadata.title.
    let peer_doc = sortify_json(&json!({
        "content": "v0",
        "highlightMode": "gfm",
        "metadata": {"title": "PeerUpdated"}
    }));
    let peer_msgs = must(build_next_messages(&state0, &peer_doc));
    let peer_msg = must_some(peer_msgs.first(), "peer msg");
    let peer_wire_plain = must(peer_msg.to_wire_string());
    let peer_head_hash = must(peer_msg.hash_of());
    let peer_wire_enc = must(encrypt_wire(&peer_wire_plain, &edit_keys));

    let state = Arc::new(Mutex::new(MockServerState::new()));
    {
        let mut guard = state.lock().await;
        let _ = guard.channels.insert(
            chan_id.clone(),
            MockChannel {
                validate_key_b64: encode_standard_b64(&edit_keys.validate_key),
                history: vec![wire0.clone()],
                broadcast_actions: vec![BroadcastAction::RejectWithPeer(peer_wire_enc.clone())],
            },
        );
    }

    let (origin, server_handle) = spawn_unified_mock_server(Arc::clone(&state)).await;
    let client = test_client();
    let edit_url = format!("{origin}/code/#/2/code/edit/{edit_key_str}/");

    let final_doc = must(
        client
            .write_pad_content(&edit_url, None, "v1-from-client", 3)
            .await,
    );
    let expected_final_json = sortify_json(&json!({
        "content": "v1-from-client",
        "highlightMode": "gfm",
        "metadata": {"title": "PeerUpdated"}
    }));
    assert_eq!(final_doc.raw_json, expected_final_json);
    assert_eq!(final_doc.content_text.as_deref(), Some("v1-from-client"));

    // Server saw 2 broadcasts: attempt 1 raced with peer_msg, attempt 2 chained cleanly onto peer_head_hash.
    let (history, broadcasts) = {
        let guard = state.lock().await;
        let ch = must_some(guard.channels.get(&chan_id), "channel");
        (ch.history.clone(), guard.broadcast_count)
    };
    assert_eq!(broadcasts, 2);
    assert_eq!(history.len(), 3);

    let last_wire = must_some(history.last(), "rebased wire");
    let last_dec = must(decrypt_wire(
        last_wire,
        &edit_keys.view.crypt_key,
        Some(&edit_keys.validate_key),
    ));
    let last_msg = must(Message::from_wire_string(&last_dec.plaintext));
    assert_eq!(last_msg.last_msg_hash, peer_head_hash);

    server_handle.abort();
}

#[tokio::test]
async fn write_pad_concurrent_race_exhausted_returns_conflict() {
    let edit_key_str = encode_hash_b64(&SEED_11_1);
    let edit_keys = must(derive_edit2(&edit_key_str, None));
    let chan_id = edit_keys.view.channel.0.clone();

    let doc0 = sortify_json(&json!({
        "content": "v0",
        "highlightMode": "gfm",
        "metadata": {"title": "Original"}
    }));
    let (state0, wire0) = encrypt_chain_doc(&edit_keys, &doc0);

    let peer_doc = sortify_json(&json!({
        "content": "v0",
        "highlightMode": "gfm",
        "metadata": {"title": "PeerUpdated"}
    }));
    let peer_msgs = must(build_next_messages(&state0, &peer_doc));
    let peer_msg = must_some(peer_msgs.first(), "peer msg");
    let peer_wire_plain = must(peer_msg.to_wire_string());
    let peer_head_hash = must(peer_msg.hash_of());
    let peer_wire_enc = must(encrypt_wire(&peer_wire_plain, &edit_keys));

    let state = Arc::new(Mutex::new(MockServerState::new()));
    {
        let mut guard = state.lock().await;
        let _ = guard.channels.insert(
            chan_id,
            MockChannel {
                validate_key_b64: encode_standard_b64(&edit_keys.validate_key),
                history: vec![wire0],
                broadcast_actions: vec![BroadcastAction::RejectWithPeer(peer_wire_enc)],
            },
        );
    }
    let (origin, server_handle) = spawn_unified_mock_server(state).await;
    let client = test_client();
    let edit_url = format!("{origin}/code/#/2/code/edit/{edit_key_str}/");
    match client
        .write_pad_content(&edit_url, None, "v1-conflict", 0)
        .await
    {
        Err(ClientError::WriteConflict {
            attempts,
            expected_head,
            actual_head,
        }) => {
            assert_eq!(attempts, 1);
            assert_eq!(expected_head, state0.head_msg_hash);
            assert_eq!(actual_head, peer_head_hash);
        }
        Ok(_)
        | Err(
            ClientError::Crypto(_)
            | ClientError::Encoding(_)
            | ClientError::ChainPad(_)
            | ClientError::Blob(_)
            | ClientError::Netflux(_)
            | ClientError::Http(_)
            | ClientError::HttpStatus { .. }
            | ClientError::MfaRequired
            | ClientError::ReadOnlyPad
            | ClientError::InvalidUrl(_)
            | ClientError::InvalidDocument(_)
            | ClientError::InvalidProtocol(_)
            | ClientError::AuthRejected(_)
            | ClientError::Json(_),
        ) => unreachable!("expected ClientError::WriteConflict"),
    }

    server_handle.abort();
}

#[test]
fn resolve_drive_href_handles_plaintext_encrypted_and_ro_fallback() {
    let drive_key: [u8; 32] = [0x42; 32];
    let wrong_key: [u8; 32] = [0x99; 32];
    let plain_edit = "/code/#/2/code/edit/AAECAwQFBgcICQoLDA0ODxAR/";
    let ro_view = "/code/#/2/code/view/lZ9tqs8M5hIZh9JJElHc9VDJX2Am+TodlqD0FkyxxkI/";

    // Plaintext href with '#' passes through unchanged regardless of key presence.
    assert_eq!(
        CryptPadClient::resolve_drive_href(Some(plain_edit), Some(ro_view), None),
        Some((plain_edit.to_owned(), false))
    );

    // Format 1: base64(nonce)|base64(secretbox)
    let nonce1 = [0x11_u8; 24];
    let cipher = XSalsa20Poly1305::new((&drive_key).into());
    let ct1 = must(cipher.encrypt(Nonce::from_slice(&nonce1), plain_edit.as_bytes()));
    let enc_pipe = format!(
        "{}|{}",
        encode_standard_b64(&nonce1),
        encode_standard_b64(&ct1)
    );
    assert!(!enc_pipe.contains('#'));

    assert_eq!(
        resolve_drive_href(Some(&enc_pipe), Some(ro_view), Some(&drive_key)),
        Some((plain_edit.to_owned(), false))
    );
    assert_eq!(
        resolve_drive_href(Some(&enc_pipe), Some(ro_view), None),
        Some((ro_view.to_owned(), true))
    );
    assert_eq!(
        resolve_drive_href(Some(&enc_pipe), Some(ro_view), Some(&wrong_key)),
        Some((ro_view.to_owned(), true))
    );

    // Format 2: base64(nonce || secretbox)
    let nonce2 = [0x22_u8; 24];
    let ct2 = must(cipher.encrypt(Nonce::from_slice(&nonce2), plain_edit.as_bytes()));
    let mut joined = Vec::with_capacity(24 + ct2.len());
    joined.extend_from_slice(&nonce2);
    joined.extend_from_slice(&ct2);
    let enc_concat = encode_standard_b64(&joined);
    assert!(!enc_concat.contains('#'));

    assert_eq!(
        resolve_drive_href(Some(&enc_concat), Some(ro_view), Some(&drive_key)),
        Some((plain_edit.to_owned(), false))
    );

    // Format 3: signed wire envelope decoded via decrypt_wire fallback.
    let wire_keys = must(derive_edit2(&encode_hash_b64(&SEED_11_1), None));
    let enc_wire = must(encrypt_wire(plain_edit, &wire_keys));
    assert!(!enc_wire.contains('#'));
    assert_eq!(
        resolve_drive_href(
            Some(&enc_wire),
            Some(ro_view),
            Some(&wire_keys.view.crypt_key)
        ),
        Some((plain_edit.to_owned(), false))
    );

    // Format 4: checkpoint-prefixed wire envelope containing '|' must fall through to decrypt_wire.
    let enc_cp_wire = format!("cp|AAAA|{enc_wire}");
    assert!(!enc_cp_wire.contains('#'));
    assert_eq!(
        resolve_drive_href(
            Some(&enc_cp_wire),
            Some(ro_view),
            Some(&wire_keys.view.crypt_key)
        ),
        Some((plain_edit.to_owned(), false))
    );

    // Missing href falls back to roHref; both missing returns None.
    assert_eq!(
        resolve_drive_href(None, Some(ro_view), Some(&drive_key)),
        Some((ro_view.to_owned(), true))
    );
    assert_eq!(resolve_drive_href(None, None, Some(&drive_key)), None);
}

fn populate_blob_and_drive_fixture(
    guard: &mut MockServerState,
    item2_plain_href: &str,
    item2_ro_href: &str,
) {
    let blob_path = "/blob/0e/0ef6a8c19e19a466dba3139e2a401175beb9ee01fb56a8fc";
    let blob_bytes = must(decode_hex(SECTION_11_7_BLOB_HEX));

    let account = must(derive_account("alice", "correct horse battery staple", ""));
    let login_path = block_url_path(&account);
    assert_eq!(
        login_path,
        "/block/Xb/Xbaj0mNiwNVEvUbLeBmxFLHrev4iDiROwCQN6H7SRnA="
    );

    let drive_seed: [u8; 18] = [0xA5; 18];
    let drive_key_str = encode_hash_b64(&drive_seed);
    let drive_keys = must(derive_edit2(&drive_key_str, None));
    let drive_hash = format!("/2/drive/edit/{drive_key_str}/");
    let login_block_json = json!({ "User_hash": drive_hash }).to_string();

    let block_nonce = [0x33_u8; 24];
    let block_cipher = XSalsa20Poly1305::new((&account.block_symmetric).into());
    let block_ct =
        must(block_cipher.encrypt(Nonce::from_slice(&block_nonce), login_block_json.as_bytes()));
    let mut login_block_bytes = Vec::with_capacity(1 + 24 + block_ct.len());
    login_block_bytes.push(0x00);
    login_block_bytes.extend_from_slice(&block_nonce);
    login_block_bytes.extend_from_slice(&block_ct);

    let href_nonce = [0x55_u8; 24];
    let drive_cipher = XSalsa20Poly1305::new((&drive_keys.view.crypt_key).into());
    let item2_ct =
        must(drive_cipher.encrypt(Nonce::from_slice(&href_nonce), item2_plain_href.as_bytes()));
    let item2_enc_href = format!(
        "{}|{}",
        encode_standard_b64(&href_nonce),
        encode_standard_b64(&item2_ct)
    );

    let drive_doc = sortify_json(&json!({
        "filesData": {
            "10": {
                "channel": "11111111111111111111111111111111",
                "href": "/pad/#/2/pad/edit/AAECAwQFBgcICQoLDA0ODxAR/",
                "title": "Plain Pad"
            },
            "20": {
                "channel": "22222222222222222222222222222222",
                "href": item2_enc_href,
                "roHref": item2_ro_href,
                "title": "Encrypted Link Pad"
            },
            "30": {
                "channel": "33333333333333333333333333333333",
                "roHref": item2_ro_href,
                "title": "ReadOnly Shared Pad"
            }
        },
        "root": {},
        "sharedFolders": {},
        "template": [],
        "trash": {}
    }));
    let (_drive_state, drive_wire) = encrypt_chain_doc(&drive_keys, &drive_doc);

    let _ = guard
        .http_get_routes
        .insert(blob_path.to_owned(), (200, blob_bytes));
    let _ = guard
        .http_get_routes
        .insert(login_path, (200, login_block_bytes));
    let _ = guard.channels.insert(
        drive_keys.view.channel.0,
        MockChannel {
            validate_key_b64: encode_standard_b64(&drive_keys.validate_key),
            history: vec![drive_wire],
            broadcast_actions: Vec::new(),
        },
    );
}

#[tokio::test]
async fn download_blob_and_list_drive_against_unified_mock_server() {
    let file_key_str = encode_hash_b64(&SEED_11_1);
    let item2_plain_href = "/code/#/2/code/edit/AAECAwQFBgcICQoLDA0ODxAR/";
    let item2_ro_href = "/code/#/2/code/view/lZ9tqs8M5hIZh9JJElHc9VDJX2Am+TodlqD0FkyxxkI/";

    let state = Arc::new(Mutex::new(MockServerState::new()));
    {
        let mut guard = state.lock().await;
        populate_blob_and_drive_fixture(&mut guard, item2_plain_href, item2_ro_href);
    }

    let (origin, server_handle) = spawn_unified_mock_server(state).await;
    let client = test_client();

    let file_url = format!("{origin}/file/#/2/file/{file_key_str}/");
    let blob = must(client.download_blob(&file_url, None).await);
    assert_eq!(
        blob.metadata,
        json!({"name": "hello.txt", "type": "text/plain"})
    );
    assert_eq!(blob.content, b"Hello CryptPad!\n");

    // Non-/p/ file URL must ignore any supplied password instead of deriving the wrong key.
    let blob_with_unused_pw = must(
        client
            .download_blob(&file_url, Some("ignored-ambient-password"))
            .await,
    );
    assert_eq!(blob_with_unused_pw.metadata, blob.metadata);
    assert_eq!(blob_with_unused_pw.content, blob.content);

    let items: Vec<DriveItem> = must(
        client
            .list_drive(&origin, "alice", "correct horse battery staple", "")
            .await,
    );
    assert_eq!(items.len(), 3);
    assert_eq!(
        items.first(),
        Some(&DriveItem {
            id: "10".to_owned(),
            title: "Plain Pad".to_owned(),
            channel: "11111111111111111111111111111111".to_owned(),
            href: Some("/pad/#/2/pad/edit/AAECAwQFBgcICQoLDA0ODxAR/".to_owned()),
            read_only: false,
        })
    );
    assert_eq!(
        items.get(1),
        Some(&DriveItem {
            id: "20".to_owned(),
            title: "Encrypted Link Pad".to_owned(),
            channel: "22222222222222222222222222222222".to_owned(),
            href: Some(item2_plain_href.to_owned()),
            read_only: false,
        })
    );
    assert_eq!(
        items.get(2),
        Some(&DriveItem {
            id: "30".to_owned(),
            title: "ReadOnly Shared Pad".to_owned(),
            channel: "33333333333333333333333333333333".to_owned(),
            href: Some(item2_ro_href.to_owned()),
            read_only: true,
        })
    );

    server_handle.abort();
}

#[tokio::test]
async fn upload_blob_two_step_auth_chunked_post_and_download_roundtrip() {
    let state = Arc::new(Mutex::new(MockServerState::new()));
    let (origin, server_handle) = spawn_unified_mock_server(Arc::clone(&state)).await;
    let client = test_client();
    let account = must(derive_account("alice", "correct horse battery staple", ""));

    // Multi-chunk payload (> 128 KiB -> 3 pieces: metadata + chunk 0 + chunk 1).
    let mut plaintext = Vec::with_capacity(PLAIN_CHUNK_LEN + 4096);
    for idx in 0..(PLAIN_CHUNK_LEN + 4096) {
        plaintext.push(must(u8::try_from(idx % 251)));
    }
    let metadata = json!({
        "name": "large-artifact.bin",
        "type": "application/octet-stream"
    });

    let uploaded_url = must(
        client
            .upload_blob(&origin, &account, &plaintext, metadata.clone(), None)
            .await,
    );
    let parsed_url = must(parse_file_url(&uploaded_url));
    assert_eq!(parsed_url.origin, origin);
    assert!(!parsed_url.has_password);

    let downloaded = must(client.download_blob(&uploaded_url, None).await);
    assert_eq!(downloaded.metadata, metadata);
    assert_eq!(downloaded.content, plaintext);

    // Password-protected upload round-trip.
    let pw_meta = json!({"name": "secret.txt", "type": "text/plain"});
    let pw_plain = b"classified payload";
    let pw_url = must(
        client
            .upload_blob(
                &origin,
                &account,
                pw_plain,
                pw_meta.clone(),
                Some("hunter2"),
            )
            .await,
    );
    let parsed_pw_url = must(parse_file_url(&pw_url));
    assert!(parsed_pw_url.has_password);

    let downloaded_pw = must(client.download_blob(&pw_url, Some("hunter2")).await);
    assert_eq!(downloaded_pw.metadata, pw_meta);
    assert_eq!(downloaded_pw.content, pw_plain);

    server_handle.abort();
}

#[test]
fn debug_formatting_redacts_secrets_and_plaintext() {
    let doc = PadDocument {
        app: "code".to_owned(),
        channel: "f8925f8bcc931605204b6c745224658d".to_owned(),
        head_msg_hash: "0cc1bafb".to_owned(),
        raw_json: "{\"content\":\"top-secret-body\"}".to_owned(),
        content_text: Some("top-secret-body".to_owned()),
        read_only: false,
    };
    let doc_dbg = format!("{doc:?}");
    assert!(!doc_dbg.contains("top-secret-body"));
    assert!(doc_dbg.contains("[REDACTED]"));

    let item = DriveItem {
        id: "1".to_owned(),
        title: "Secret Roadmap".to_owned(),
        channel: "f8925f8bcc931605204b6c745224658d".to_owned(),
        href: Some("/code/#/2/code/edit/AAECAwQFBgcICQoLDA0ODxAR/".to_owned()),
        read_only: false,
    };
    let item_dbg = format!("{item:?}");
    assert!(!item_dbg.contains("Secret Roadmap"));
    assert!(!item_dbg.contains("AAECAwQFBgcICQoLDA0ODxAR"));
    assert!(item_dbg.contains("[REDACTED]"));
}

fn build_channel_with_n_patches(edit_keys: &EditKeys, count: usize) -> (ChainState, Vec<String>) {
    let mut state = ChainState::genesis();
    let mut history = Vec::with_capacity(count);
    for idx in 0..count {
        let doc = sortify_json(&json!({
            "content": format!("v{idx}"),
            "highlightMode": "gfm",
            "metadata": {"title": "Original"}
        }));
        let msgs = must(build_next_messages(&state, &doc));
        assert_eq!(msgs.len(), 1);
        let msg = must_some(msgs.first(), "patch message");
        let wire_plain = must(msg.to_wire_string());
        let wire_enc = must(encrypt_wire(&wire_plain, edit_keys));
        state = match must(try_optimistic_write(&state, msg)) {
            WriteOutcome::Accepted(next) => next,
            WriteOutcome::StaleHead { .. } => unreachable!("fresh chain must accept patch"),
        };
        history.push(wire_enc);
    }
    (state, history)
}

fn replay_encrypted_history(edit_keys: &EditKeys, history: &[String]) -> ChainState {
    let mut plaintexts = Vec::with_capacity(history.len());
    for wire in history {
        let dec = must(decrypt_wire(
            wire,
            &edit_keys.view.crypt_key,
            Some(&edit_keys.validate_key),
        ));
        plaintexts.push(dec.plaintext);
    }
    must(replay_history(&plaintexts))
}

#[tokio::test]
async fn write_pad_checkpoint_patch_batch_rebases_on_mid_batch_peer_race() {
    let edit_key_str = encode_hash_b64(&SEED_11_1);
    let edit_keys = must(derive_edit2(&edit_key_str, None));
    let chan_id = edit_keys.view.channel.0.clone();

    let (state49, history49) = build_channel_with_n_patches(&edit_keys, 49);
    assert_eq!(state49.patch_count, 49);

    let target_doc = sortify_json(&json!({
        "content": "after-checkpoint",
        "highlightMode": "gfm",
        "metadata": {"title": "Original"}
    }));
    let batch = must(build_next_messages(&state49, &target_doc));
    assert_eq!(batch.len(), 2);
    let cp_msg = must_some(batch.first(), "checkpoint message");
    let patch_msg = must_some(batch.get(1), "patch message");
    assert_eq!(cp_msg.msg_type, MessageType::Checkpoint);
    assert_eq!(patch_msg.msg_type, MessageType::Patch);

    let cp_state = match must(try_optimistic_write(&state49, cp_msg)) {
        WriteOutcome::Accepted(next) => next,
        WriteOutcome::StaleHead { .. } => unreachable!("checkpoint must apply to state49"),
    };
    let peer_doc = sortify_json(&json!({
        "content": "v48",
        "highlightMode": "gfm",
        "metadata": {"title": "MidBatchPeer"}
    }));
    let peer_msgs = must(build_next_messages(&cp_state, &peer_doc));
    let peer_msg = must_some(peer_msgs.first(), "mid-batch peer msg");
    let peer_wire_enc = must(encrypt_wire(&must(peer_msg.to_wire_string()), &edit_keys));

    let state = Arc::new(Mutex::new(MockServerState::new()));
    {
        let mut guard = state.lock().await;
        let _ = guard.channels.insert(
            chan_id.clone(),
            MockChannel {
                validate_key_b64: encode_standard_b64(&edit_keys.validate_key),
                history: history49,
                broadcast_actions: vec![
                    BroadcastAction::AcceptNormal,
                    BroadcastAction::RejectWithPeer(peer_wire_enc),
                ],
            },
        );
    }

    let (origin, server_handle) = spawn_unified_mock_server(Arc::clone(&state)).await;
    let client = test_client();
    let edit_url = format!("{origin}/code/#/2/code/edit/{edit_key_str}/");

    let final_doc = must(
        client
            .write_pad_content(&edit_url, None, "after-checkpoint", 2)
            .await,
    );
    let expected_json = sortify_json(&json!({
        "content": "after-checkpoint",
        "highlightMode": "gfm",
        "metadata": {"title": "MidBatchPeer"}
    }));
    assert_eq!(final_doc.raw_json, expected_json);
    assert_eq!(final_doc.content_text.as_deref(), Some("after-checkpoint"));

    let (history, broadcasts) = {
        let guard = state.lock().await;
        let ch = must_some(guard.channels.get(&chan_id), "channel");
        (ch.history.clone(), guard.broadcast_count)
    };
    // 1: checkpoint, 2: conflicted patch, 3: rebased patch onto MidBatchPeer.
    assert_eq!(broadcasts, 3);
    assert_eq!(history.len(), 52);
    let replayed = replay_encrypted_history(&edit_keys, &history);
    assert_eq!(replayed.doc, expected_json);
    assert_eq!(replayed.head_msg_hash, final_doc.head_msg_hash);

    server_handle.abort();
}

#[tokio::test]
async fn write_pad_diverged_resync_when_message_landed_commits_without_retry() {
    let edit_key_str = encode_hash_b64(&SEED_11_1);
    let edit_keys = must(derive_edit2(&edit_key_str, None));
    let chan_id = edit_keys.view.channel.0.clone();

    // Case 1: single-message write where a stale non-chaining peer message arrives before ACK,
    // but the server DID commit our message. Must succeed even with max_retries = 0.
    let doc0 = sortify_json(&json!({
        "content": "v0",
        "highlightMode": "gfm",
        "metadata": {"title": "Original"}
    }));
    let (_state0, wire0) = encrypt_chain_doc(&edit_keys, &doc0);

    let state = Arc::new(Mutex::new(MockServerState::new()));
    {
        let mut guard = state.lock().await;
        let _ = guard.channels.insert(
            chan_id.clone(),
            MockChannel {
                validate_key_b64: encode_standard_b64(&edit_keys.validate_key),
                history: vec![wire0.clone()],
                broadcast_actions: vec![BroadcastAction::DeliverStalePeerAndCommitClient(
                    wire0.clone(),
                )],
            },
        );
    }

    let (origin, server_handle) = spawn_unified_mock_server(Arc::clone(&state)).await;
    let client = test_client();
    let edit_url = format!("{origin}/code/#/2/code/edit/{edit_key_str}/");

    let updated = must(
        client
            .write_pad_content(&edit_url, None, "landed-after-diverge", 0)
            .await,
    );
    assert_eq!(
        updated.content_text.as_deref(),
        Some("landed-after-diverge")
    );
    let (history1, broadcasts1) = {
        let guard = state.lock().await;
        let ch = must_some(guard.channels.get(&chan_id), "channel");
        (ch.history.clone(), guard.broadcast_count)
    };
    assert_eq!(broadcasts1, 1);
    let replayed1 = replay_encrypted_history(&edit_keys, &history1);
    assert_eq!(replayed1.head_msg_hash, updated.head_msg_hash);
    assert_eq!(replayed1.doc, updated.raw_json);

    // Case 2: 2-message [checkpoint, patch] write (patch_count == 49) where a stale peer message
    // triggers diverged re-sync on the checkpoint, checkpoint landed, and patch continues cleanly.
    let (state49, history49) = build_channel_with_n_patches(&edit_keys, 49);
    assert_eq!(state49.patch_count, 49);
    let stale_wire = must_some(history49.first(), "first history wire").clone();
    {
        let mut guard = state.lock().await;
        guard.broadcast_count = 0;
        let _ = guard.channels.insert(
            chan_id.clone(),
            MockChannel {
                validate_key_b64: encode_standard_b64(&edit_keys.validate_key),
                history: history49,
                broadcast_actions: vec![
                    BroadcastAction::DeliverStalePeerAndCommitClient(stale_wire),
                    BroadcastAction::AcceptNormal,
                ],
            },
        );
    }

    let updated2 = must(
        client
            .write_pad_content(&edit_url, None, "checkpoint-landed-then-patch", 0)
            .await,
    );
    assert_eq!(
        updated2.content_text.as_deref(),
        Some("checkpoint-landed-then-patch")
    );
    let (history2, broadcasts2) = {
        let guard = state.lock().await;
        let ch = must_some(guard.channels.get(&chan_id), "channel");
        (ch.history.clone(), guard.broadcast_count)
    };
    assert_eq!(broadcasts2, 2);
    assert_eq!(history2.len(), 51);
    let replayed2 = replay_encrypted_history(&edit_keys, &history2);
    assert_eq!(replayed2.head_msg_hash, updated2.head_msg_hash);
    assert_eq!(replayed2.doc, updated2.raw_json);

    server_handle.abort();
}

#[tokio::test]
async fn write_pad_diverged_resync_when_dropped_returns_write_conflict() {
    let edit_key_str = encode_hash_b64(&SEED_11_1);
    let edit_keys = must(derive_edit2(&edit_key_str, None));
    let chan_id = edit_keys.view.channel.0.clone();

    let doc0 = sortify_json(&json!({
        "content": "v0",
        "highlightMode": "gfm",
        "metadata": {"title": "Original"}
    }));
    let (state0, wire0) = encrypt_chain_doc(&edit_keys, &doc0);

    // Stale peer triggers diverged re-sync and server did NOT commit our message
    // (head stayed at state0). Must return WriteConflict, never falsely claim Committed.
    let state = Arc::new(Mutex::new(MockServerState::new()));
    {
        let mut guard = state.lock().await;
        let _ = guard.channels.insert(
            chan_id.clone(),
            MockChannel {
                validate_key_b64: encode_standard_b64(&edit_keys.validate_key),
                history: vec![wire0.clone()],
                broadcast_actions: vec![BroadcastAction::DeliverStalePeerAndDropClient(wire0)],
            },
        );
    }

    let (origin, server_handle) = spawn_unified_mock_server(Arc::clone(&state)).await;
    let client = test_client();
    let edit_url = format!("{origin}/code/#/2/code/edit/{edit_key_str}/");

    match client
        .write_pad_content(&edit_url, None, "must-not-claim-committed", 0)
        .await
    {
        Err(ClientError::WriteConflict {
            attempts,
            expected_head,
            actual_head,
        }) => {
            assert_eq!(attempts, 1);
            assert_eq!(expected_head, state0.head_msg_hash);
            assert_eq!(actual_head, state0.head_msg_hash);
        }
        Ok(_)
        | Err(
            ClientError::Crypto(_)
            | ClientError::Encoding(_)
            | ClientError::ChainPad(_)
            | ClientError::Blob(_)
            | ClientError::Netflux(_)
            | ClientError::Http(_)
            | ClientError::HttpStatus { .. }
            | ClientError::MfaRequired
            | ClientError::ReadOnlyPad
            | ClientError::InvalidUrl(_)
            | ClientError::InvalidDocument(_)
            | ClientError::InvalidProtocol(_)
            | ClientError::AuthRejected(_)
            | ClientError::Json(_),
        ) => unreachable!("expected WriteConflict when diverged write did not land"),
    }

    let history_after_drop = {
        let guard = state.lock().await;
        must_some(guard.channels.get(&chan_id), "channel")
            .history
            .clone()
    };
    assert_eq!(history_after_drop.len(), 1);

    server_handle.abort();
}

#[tokio::test]
async fn write_pad_diverged_resync_when_superseded_rebases_onto_winner() {
    let edit_key_str = encode_hash_b64(&SEED_11_1);
    let edit_keys = must(derive_edit2(&edit_key_str, None));
    let chan_id = edit_keys.view.channel.0.clone();

    let doc0 = sortify_json(&json!({
        "content": "v0",
        "highlightMode": "gfm",
        "metadata": {"title": "Original"}
    }));
    let (state0, wire0) = encrypt_chain_doc(&edit_keys, &doc0);

    // Stale peer triggers diverged re-sync and a different winner message landed on the server.
    // With max_retries = 1, client must rebase onto winner and commit cleanly.
    let winner_doc = sortify_json(&json!({
        "content": "v0",
        "highlightMode": "gfm",
        "metadata": {"title": "WinnerTitle"}
    }));
    let winner_msgs = must(build_next_messages(&state0, &winner_doc));
    let winner_msg = must_some(winner_msgs.first(), "winner msg");
    let winner_wire_enc = must(encrypt_wire(&must(winner_msg.to_wire_string()), &edit_keys));

    let state = Arc::new(Mutex::new(MockServerState::new()));
    {
        let mut guard = state.lock().await;
        let _ = guard.channels.insert(
            chan_id.clone(),
            MockChannel {
                validate_key_b64: encode_standard_b64(&edit_keys.validate_key),
                history: vec![wire0.clone()],
                broadcast_actions: vec![BroadcastAction::DeliverStalePeerAndReplaceWith {
                    delivered_stale_wire: wire0,
                    committed_winner_wire: winner_wire_enc,
                }],
            },
        );
    }

    let (origin, server_handle) = spawn_unified_mock_server(Arc::clone(&state)).await;
    let client = test_client();
    let edit_url = format!("{origin}/code/#/2/code/edit/{edit_key_str}/");

    let rebased = must(
        client
            .write_pad_content(&edit_url, None, "rebased-after-diverge", 1)
            .await,
    );
    let expected_rebased_json = sortify_json(&json!({
        "content": "rebased-after-diverge",
        "highlightMode": "gfm",
        "metadata": {"title": "WinnerTitle"}
    }));
    assert_eq!(rebased.raw_json, expected_rebased_json);
    let (history_rebased, broadcasts_rebased) = {
        let guard = state.lock().await;
        let ch = must_some(guard.channels.get(&chan_id), "channel");
        (ch.history.clone(), guard.broadcast_count)
    };
    assert_eq!(broadcasts_rebased, 2);
    assert_eq!(history_rebased.len(), 3);
    let replayed = replay_encrypted_history(&edit_keys, &history_rebased);
    assert_eq!(replayed.doc, expected_rebased_json);
    assert_eq!(replayed.head_msg_hash, rebased.head_msg_hash);

    server_handle.abort();
}

fn encrypt_pipe_href(key: &[u8; 32], nonce: [u8; 24], plain: &str) -> String {
    let cipher = XSalsa20Poly1305::new(key.into());
    let ct = must(cipher.encrypt(Nonce::from_slice(&nonce), plain.as_bytes()));
    format!(
        "{}|{}",
        encode_standard_b64(&nonce),
        encode_standard_b64(&ct)
    )
}

fn build_href_key_drive_doc(
    drive_keys: &EditKeys,
    plain_href_crypt: &str,
    plain_secondary: &str,
    plain_crypt: &str,
    ro_fallback: &str,
) -> String {
    let wrong_key = [0xEE_u8; 32];
    sortify_json(&json!({
        "filesData": {
            "5": {
                "channel": "05050505050505050505050505050505",
                "href": encrypt_pipe_href(&drive_keys.href_crypt_key(), [0x60_u8; 24], plain_href_crypt),
                "roHref": ro_fallback,
                "title": "Upstream Href Crypt Key Pad"
            },
            "10": {
                "channel": "11111111111111111111111111111111",
                "href": encrypt_pipe_href(&drive_keys.secondary_key, [0x61_u8; 24], plain_secondary),
                "roHref": ro_fallback,
                "title": "Secondary Key Pad"
            },
            "20": {
                "channel": "22222222222222222222222222222222",
                "href": encrypt_pipe_href(&drive_keys.view.crypt_key, [0x62_u8; 24], plain_crypt),
                "roHref": ro_fallback,
                "title": "Crypt Key Pad"
            },
            "30": {
                "channel": "33333333333333333333333333333333",
                "href": encrypt_pipe_href(&wrong_key, [0x63_u8; 24], plain_secondary),
                "roHref": ro_fallback,
                "title": "Undecryptable Pad"
            }
        }
    }))
}

#[tokio::test]
async fn list_drive_decrypts_secondary_key_href_before_crypt_key() {
    let account = must(derive_account("bob", "secondary-key-test-pw", ""));
    let login_path = block_url_path(&account);

    let drive_seed: [u8; 18] = [0x5A; 18];
    let drive_key_str = encode_hash_b64(&drive_seed);
    let drive_keys = must(derive_edit2(&drive_key_str, None));
    let login_block_json =
        json!({ "User_hash": format!("/2/drive/edit/{drive_key_str}/") }).to_string();

    let block_nonce = [0x44_u8; 24];
    let block_cipher = XSalsa20Poly1305::new((&account.block_symmetric).into());
    let block_ct =
        must(block_cipher.encrypt(Nonce::from_slice(&block_nonce), login_block_json.as_bytes()));
    let mut login_block_bytes = Vec::with_capacity(1 + 24 + block_ct.len());
    login_block_bytes.push(0x00);
    login_block_bytes.extend_from_slice(&block_nonce);
    login_block_bytes.extend_from_slice(&block_ct);

    let plain_href_crypt = "/pad/#/2/pad/edit/BBECAwQFBgcICQoLDA0ODxAR/";
    let plain_secondary = "/code/#/2/code/edit/AAECAwQFBgcICQoLDA0ODxAR/";
    let plain_crypt = "/pad/#/2/pad/edit/AAECAwQFBgcICQoLDA0ODxAR/";
    let ro_fallback = "/code/#/2/code/view/lZ9tqs8M5hIZh9JJElHc9VDJX2Am+TodlqD0FkyxxkI/";

    let drive_doc = build_href_key_drive_doc(
        &drive_keys,
        plain_href_crypt,
        plain_secondary,
        plain_crypt,
        ro_fallback,
    );
    let (_drive_state, drive_wire) = encrypt_chain_doc(&drive_keys, &drive_doc);

    let state = Arc::new(Mutex::new(MockServerState::new()));
    {
        let mut guard = state.lock().await;
        let _ = guard
            .http_get_routes
            .insert(login_path, (200, login_block_bytes));
        let _ = guard.channels.insert(
            drive_keys.view.channel.0,
            MockChannel {
                validate_key_b64: encode_standard_b64(&drive_keys.validate_key),
                history: vec![drive_wire],
                broadcast_actions: Vec::new(),
            },
        );
    }

    let (origin, server_handle) = spawn_unified_mock_server(state).await;
    let client = test_client();

    let items = must(
        client
            .list_drive(&origin, "bob", "secondary-key-test-pw", "")
            .await,
    );
    let direct_url = format!("{origin}/drive/#/2/drive/edit/{drive_key_str}/");
    let direct_items = must(client.list_drive_url(&direct_url, None).await);
    assert_eq!(items, direct_items);

    let expected = [
        (
            "5",
            "Upstream Href Crypt Key Pad",
            "05050505050505050505050505050505",
            plain_href_crypt,
            false,
        ),
        (
            "10",
            "Secondary Key Pad",
            "11111111111111111111111111111111",
            plain_secondary,
            false,
        ),
        (
            "20",
            "Crypt Key Pad",
            "22222222222222222222222222222222",
            plain_crypt,
            false,
        ),
        (
            "30",
            "Undecryptable Pad",
            "33333333333333333333333333333333",
            ro_fallback,
            true,
        ),
    ];
    assert_eq!(items.len(), expected.len());
    for (idx, (id, title, channel, href, read_only)) in expected.into_iter().enumerate() {
        assert_eq!(
            items.get(idx),
            Some(&DriveItem {
                id: id.to_owned(),
                title: title.to_owned(),
                channel: channel.to_owned(),
                href: Some(href.to_owned()),
                read_only,
            })
        );
    }

    server_handle.abort();
}

#[tokio::test]
async fn list_drive_returns_mfa_required_on_http_401() {
    let mfa_account = must(derive_account("mfa-user", "mfa-pass", ""));
    let mfa_login_path = block_url_path(&mfa_account);

    let state = Arc::new(Mutex::new(MockServerState::new()));
    {
        let mut guard = state.lock().await;
        let _ = guard
            .http_get_routes
            .insert(mfa_login_path, (401, b"mfa required".to_vec()));
    }

    let (origin, server_handle) = spawn_unified_mock_server(state).await;
    let client = test_client();

    match client.list_drive(&origin, "mfa-user", "mfa-pass", "").await {
        Err(ClientError::MfaRequired) => {}
        Ok(_)
        | Err(
            ClientError::Crypto(_)
            | ClientError::Encoding(_)
            | ClientError::ChainPad(_)
            | ClientError::Blob(_)
            | ClientError::Netflux(_)
            | ClientError::Http(_)
            | ClientError::HttpStatus { .. }
            | ClientError::ReadOnlyPad
            | ClientError::WriteConflict { .. }
            | ClientError::InvalidUrl(_)
            | ClientError::InvalidDocument(_)
            | ClientError::InvalidProtocol(_)
            | ClientError::AuthRejected(_)
            | ClientError::Json(_),
        ) => unreachable!("expected ClientError::MfaRequired on HTTP 401"),
    }

    server_handle.abort();
}

#[tokio::test]
async fn write_non_code_json_pad_preserves_metadata_for_primitive_content() {
    let edit_key_str = encode_hash_b64(&SEED_11_1);
    let edit_keys = must(derive_edit2(&edit_key_str, None));
    let chan_id = edit_keys.view.channel.0.clone();

    let initial_doc = sortify_json(&json!({
        "content": "initial",
        "metadata": {"title": "KeepMe", "rev": 1}
    }));
    let (_initial_state, initial_wire) = encrypt_chain_doc(&edit_keys, &initial_doc);

    let state = Arc::new(Mutex::new(MockServerState::new()));
    {
        let mut guard = state.lock().await;
        let _ = guard.channels.insert(
            chan_id,
            MockChannel {
                validate_key_b64: encode_standard_b64(&edit_keys.validate_key),
                history: vec![initial_wire],
                broadcast_actions: Vec::new(),
            },
        );
    }

    let (origin, server_handle) = spawn_unified_mock_server(state).await;
    let client = test_client();
    let pad_url = format!("{origin}/pad/#/2/pad/edit/{edit_key_str}/");

    for primitive in ["42", "true", "null", "\"quoted\""] {
        let updated = must(client.write_pad_content(&pad_url, None, primitive, 1).await);
        let expected = sortify_json(&json!({
            "content": primitive,
            "metadata": {"title": "KeepMe", "rev": 1}
        }));
        assert_eq!(updated.raw_json, expected);
        assert_eq!(updated.content_text.as_deref(), Some(primitive));
    }

    // Full JSON object replacement still replaces the document canonically.
    let replaced_obj = must(
        client
            .write_pad_content(&pad_url, None, "{\"z\":1,\"a\":2}", 1)
            .await,
    );
    assert_eq!(replaced_obj.raw_json, "{\"a\":2,\"z\":1}");
    assert_eq!(replaced_obj.content_text, None);

    // Full JSON array replacement (for example HyperJSON) replaces the document canonically.
    let replaced_arr = must(
        client
            .write_pad_content(&pad_url, None, "[\"BODY\",{\"b\":2,\"a\":1},[]]", 1)
            .await,
    );
    assert_eq!(replaced_arr.raw_json, "[\"BODY\",{\"a\":1,\"b\":2},[]]");
    assert_eq!(replaced_arr.content_text, None);

    server_handle.abort();
}
