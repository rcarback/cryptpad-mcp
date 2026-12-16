//! Integration tests for the `cryptpad-mcp` JSON-RPC 2.0 / MCP stdio server.

use std::process::Stdio;

use cryptpad_mcp::handle_jsonrpc_line;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::Command;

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

async fn call_jsonrpc(req: &Value) -> Value {
    let line = must(serde_json::to_string(req));
    let raw_resp = must_some(handle_jsonrpc_line(&line).await, "JSON-RPC response");
    must(serde_json::from_str(&raw_resp))
}

#[tokio::test]
async fn initialize_returns_protocol_capabilities_and_server_info() {
    let resp = call_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "0.1.0" }
        }
    }))
    .await;

    assert_eq!(resp.get("jsonrpc").and_then(Value::as_str), Some("2.0"));
    assert_eq!(resp.get("id"), Some(&json!(1)));
    assert!(resp.get("error").is_none());

    let result = must_some(resp.get("result"), "initialize result");
    assert_eq!(
        result.get("protocolVersion").and_then(Value::as_str),
        Some("2024-11-05")
    );
    assert!(
        result
            .get("capabilities")
            .and_then(|c| c.get("tools"))
            .is_some_and(Value::is_object)
    );
    let server_info = must_some(result.get("serverInfo"), "serverInfo");
    assert_eq!(
        server_info.get("name").and_then(Value::as_str),
        Some("cryptpad-mcp")
    );
    assert_eq!(
        server_info.get("version").and_then(Value::as_str),
        Some(env!("CARGO_PKG_VERSION"))
    );
}

#[tokio::test]
async fn notifications_return_none() {
    let init_notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    let line = must(serde_json::to_string(&init_notif));
    assert!(handle_jsonrpc_line(&line).await.is_none());

    let cancel_notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 7 }
    });
    let line = must(serde_json::to_string(&cancel_notif));
    assert!(handle_jsonrpc_line(&line).await.is_none());
}

#[tokio::test]
async fn ping_returns_empty_object() {
    let resp = call_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": "ping-1",
        "method": "ping"
    }))
    .await;

    assert_eq!(resp.get("jsonrpc").and_then(Value::as_str), Some("2.0"));
    assert_eq!(resp.get("id"), Some(&json!("ping-1")));
    assert_eq!(resp.get("result"), Some(&json!({})));
}

#[tokio::test]
async fn tools_list_returns_all_five_tools_with_valid_schemas() {
    let resp = call_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list"
    }))
    .await;

    let tools = must_some(
        resp.get("result")
            .and_then(|r| r.get("tools"))
            .and_then(Value::as_array),
        "tools array",
    );
    assert_eq!(tools.len(), 5);

    let expected: [(&str, &[&str]); 5] = [
        ("cryptpad_read_pad", &["url"]),
        ("cryptpad_write_pad", &["url", "content"]),
        ("cryptpad_list_drive", &["origin", "username", "password"]),
        ("cryptpad_download_blob", &["file_url", "output_path"]),
        (
            "cryptpad_upload_blob",
            &["origin", "username", "password", "input_path", "mime_type"],
        ),
    ];

    for (expected_name, expected_required) in expected {
        let tool = must_some(
            tools
                .iter()
                .find(|t| t.get("name").and_then(Value::as_str) == Some(expected_name)),
            expected_name,
        );
        assert!(
            tool.get("description")
                .and_then(Value::as_str)
                .is_some_and(|d| !d.is_empty())
        );
        let schema = must_some(tool.get("inputSchema"), "inputSchema");
        assert_eq!(schema.get("type").and_then(Value::as_str), Some("object"));
        assert!(schema.get("properties").is_some_and(Value::is_object));
        let required = must_some(
            schema.get("required").and_then(Value::as_array),
            "required array",
        );
        for req_field in expected_required {
            assert!(
                required.iter().any(|v| v.as_str() == Some(*req_field)),
                "tool {expected_name} missing required field {req_field}"
            );
        }
    }
}

#[tokio::test]
async fn tools_call_unknown_tool_returns_method_not_found() {
    let resp = call_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "cryptpad_nonexistent",
            "arguments": {}
        }
    }))
    .await;

    assert_eq!(resp.get("id"), Some(&json!(3)));
    let err = must_some(resp.get("error"), "error object");
    assert_eq!(err.get("code").and_then(Value::as_i64), Some(-32601));
}

#[tokio::test]
async fn tools_call_missing_params_or_name_returns_invalid_params() {
    let missing_params = call_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call"
    }))
    .await;
    assert_eq!(
        missing_params
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32602)
    );

    let missing_name = call_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": { "arguments": {} }
    }))
    .await;
    assert_eq!(
        missing_name
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32602)
    );
}

#[tokio::test]
async fn tools_call_write_pad_with_view_url_returns_mcp_is_error() {
    let resp = call_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "cryptpad_write_pad",
            "arguments": {
                "url": "https://cryptpad.example/code/#/2/code/view/AAAAAAAAAAAAAAAAAAAAAA/",
                "content": "hello"
            }
        }
    }))
    .await;

    assert_eq!(resp.get("id"), Some(&json!(6)));
    assert!(resp.get("error").is_none());
    let result = must_some(resp.get("result"), "tool result");
    assert_eq!(result.get("isError").and_then(Value::as_bool), Some(true));
    let content = must_some(
        result.get("content").and_then(Value::as_array),
        "content array",
    );
    assert!(!content.is_empty());
    let text = must_some(
        content
            .first()
            .and_then(|c| c.get("text"))
            .and_then(Value::as_str),
        "error text",
    );
    assert!(!text.is_empty());
    assert!(
        !text.contains("AAAAAAAAAAAAAAAAAAAAAA"),
        "error text must not leak URL hash fragment"
    );
}

#[tokio::test]
async fn tools_call_missing_required_argument_returns_mcp_is_error() {
    let resp = call_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "cryptpad_read_pad",
            "arguments": {}
        }
    }))
    .await;

    assert!(resp.get("error").is_none());
    let result = must_some(resp.get("result"), "tool result");
    assert_eq!(result.get("isError").and_then(Value::as_bool), Some(true));
}

#[tokio::test]
async fn malformed_invalid_and_unknown_jsonrpc_requests_return_standard_errors() {
    let raw_parse_err = must_some(handle_jsonrpc_line("{not valid json").await, "parse error");
    let parse_err: Value = must(serde_json::from_str(&raw_parse_err));
    assert_eq!(parse_err.get("id"), Some(&Value::Null));
    assert_eq!(
        parse_err
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32700)
    );

    let bad_version = call_jsonrpc(&json!({
        "jsonrpc": "1.0",
        "id": 10,
        "method": "ping"
    }))
    .await;
    assert_eq!(
        bad_version
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32600)
    );

    let missing_method = call_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 11
    }))
    .await;
    assert_eq!(
        missing_method
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32600)
    );

    let unknown_method = call_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "resources/list"
    }))
    .await;
    assert_eq!(unknown_method.get("id"), Some(&json!(12)));
    assert_eq!(
        unknown_method
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64),
        Some(-32601)
    );
}

#[tokio::test]
async fn stdio_binary_smoke_test_speaks_pure_jsonrpc_on_stdout() {
    let bin = env!("CARGO_BIN_EXE_cryptpad-mcp");
    let mut child = must(
        Command::new(bin)
            .env("RUST_LOG", "debug")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn(),
    );

    let mut stdin = must_some(child.stdin.take(), "child stdin");
    let stdout = must_some(child.stdout.take(), "child stdout");
    let mut stderr = must_some(child.stderr.take(), "child stderr");
    let stderr_task = tokio::spawn(async move {
        let mut buf = String::new();
        let _ = must(stderr.read_to_string(&mut buf).await);
        buf
    });

    let req1 = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "smoke", "version": "1.0" }
        }
    });
    let notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    let req2 = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list"
    });

    for msg in [&req1, &notif, &req2] {
        let mut line = must(serde_json::to_string(msg));
        line.push('\n');
        must(stdin.write_all(line.as_bytes()).await);
    }
    must(stdin.flush().await);
    drop(stdin);

    let mut lines = BufReader::new(stdout).lines();
    let mut responses = Vec::new();
    while let Some(line) = must(lines.next_line().await) {
        let parsed: Value = must(serde_json::from_str(&line));
        responses.push(parsed);
    }

    let status = must(child.wait().await);
    assert!(status.success(), "cryptpad-mcp exited with {status}");
    let stderr_output = must(stderr_task.await);
    assert!(
        stderr_output.contains("cryptpad-mcp stdio server started"),
        "expected startup log on stderr, got: {stderr_output}"
    );
    assert_eq!(
        responses.len(),
        2,
        "expected exactly 2 responses (initialize + tools/list; notification emits none)"
    );

    let first = must_some(responses.first(), "first response");
    assert_eq!(first.get("id"), Some(&json!(1)));
    assert_eq!(
        first
            .get("result")
            .and_then(|r| r.get("serverInfo"))
            .and_then(|s| s.get("name"))
            .and_then(Value::as_str),
        Some("cryptpad-mcp")
    );

    let second = must_some(responses.get(1), "second response");
    assert_eq!(second.get("id"), Some(&json!(2)));
    let tools = must_some(
        second
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(Value::as_array),
        "tools list",
    );
    assert_eq!(tools.len(), 5);
}
