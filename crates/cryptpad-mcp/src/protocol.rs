//! JSON-RPC 2.0 and MCP protocol types, tool schemas, and request dispatcher.

use std::ffi::OsStr;
use std::path::Path;

use cryptpad_client::{ClientError, CryptPadClient, DriveItem, PadDocument};
use cryptpad_crypto::derive_account;
use serde_json::{Map, Value, json};
use tracing::{debug, info};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const SERVER_NAME: &str = "cryptpad-mcp";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;
const ERR_INTERNAL: i64 = -32603;

const DEFAULT_MAX_RETRIES: usize = 3;

const FALLBACK_INTERNAL_ERROR: &str = r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Internal serialization error"}}"#;

/// Stateful MCP server holding a reusable [`CryptPadClient`].
#[derive(Debug, Clone)]
pub struct McpServer {
    client: CryptPadClient,
}

impl McpServer {
    /// Creates a new [`McpServer`] with a default [`CryptPadClient`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the underlying HTTP client fails to initialize.
    pub fn new() -> Result<Self, ClientError> {
        Ok(Self {
            client: CryptPadClient::new()?,
        })
    }

    /// Creates a new [`McpServer`] backed by a caller-provided [`CryptPadClient`].
    #[must_use]
    pub const fn with_client(client: CryptPadClient) -> Self {
        Self { client }
    }

    /// Processes a single newline-delimited JSON-RPC 2.0 request line.
    ///
    /// Returns `None` for JSON-RPC 2.0 notifications (messages without an `"id"` field),
    /// and `Some(json_line)` for requests and protocol errors.
    ///
    /// Missing or mistyped tool arguments inside `tools/call` are reported as MCP tool error
    /// results (`"isError": true`), whereas missing `params`, missing tool `name`, or unknown
    /// tool names return JSON-RPC errors (`-32602` / `-32601`).
    pub async fn handle_line(&self, line: &str) -> Option<String> {
        let Ok(parsed) = serde_json::from_str::<Value>(line) else {
            debug!("received malformed JSON-RPC frame");
            return Some(jsonrpc_error(&Value::Null, ERR_PARSE, "Parse error"));
        };

        let obj = match parsed {
            Value::Object(map) => map,
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Array(_) => {
                return Some(jsonrpc_error(
                    &Value::Null,
                    ERR_INVALID_REQUEST,
                    "Invalid Request",
                ));
            }
        };

        let id = obj.get("id");
        let response_id = match id {
            Some(v) if is_valid_id(v) => v,
            Some(_) | None => &Value::Null,
        };

        let valid_version = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Some(jsonrpc_error(
                response_id,
                ERR_INVALID_REQUEST,
                "Invalid Request",
            ));
        };
        if !valid_version {
            return Some(jsonrpc_error(
                response_id,
                ERR_INVALID_REQUEST,
                "Invalid Request",
            ));
        }

        let Some(id_val) = id else {
            debug!(method, "received JSON-RPC notification");
            return None;
        };

        if !is_valid_id(id_val) {
            return Some(jsonrpc_error(
                &Value::Null,
                ERR_INVALID_REQUEST,
                "Invalid Request",
            ));
        }

        debug!(method, "handling JSON-RPC request");

        if method == "initialize" {
            return Some(jsonrpc_result(id_val, &initialize_result()));
        }
        if method == "ping" {
            return Some(jsonrpc_result(id_val, &json!({})));
        }
        if method == "tools/list" {
            return Some(jsonrpc_result(
                id_val,
                &json!({ "tools": tool_definitions() }),
            ));
        }
        if method == "tools/call" {
            return Some(Box::pin(self.handle_tools_call(id_val, obj.get("params"))).await);
        }

        Some(jsonrpc_error(
            id_val,
            ERR_METHOD_NOT_FOUND,
            "Method not found",
        ))
    }

    async fn handle_tools_call(&self, id: &Value, params: Option<&Value>) -> String {
        let Some(params_val) = params else {
            return jsonrpc_error(id, ERR_INVALID_PARAMS, "Invalid params: missing params");
        };
        let params_obj = match params_val {
            Value::Object(map) => map,
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Array(_) => {
                return jsonrpc_error(id, ERR_INVALID_PARAMS, "Invalid params: expected object");
            }
        };

        let Some(name) = params_obj.get("name").and_then(Value::as_str) else {
            return jsonrpc_error(id, ERR_INVALID_PARAMS, "Invalid params: missing tool name");
        };

        let empty_args = Map::new();
        let args = match params_obj.get("arguments") {
            None | Some(Value::Null) => &empty_args,
            Some(Value::Object(map)) => map,
            Some(Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_)) => {
                return jsonrpc_error(
                    id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: arguments must be an object",
                );
            }
        };

        info!(tool = name, "invoking cryptpad mcp tool");

        let outcome = if name == "cryptpad_read_pad" {
            Box::pin(self.tool_read_pad(args)).await
        } else if name == "cryptpad_write_pad" {
            Box::pin(self.tool_write_pad(args)).await
        } else if name == "cryptpad_list_drive" {
            Box::pin(self.tool_list_drive(args)).await
        } else if name == "cryptpad_download_blob" {
            Box::pin(self.tool_download_blob(args)).await
        } else if name == "cryptpad_upload_blob" {
            Box::pin(self.tool_upload_blob(args)).await
        } else {
            return jsonrpc_error(id, ERR_METHOD_NOT_FOUND, "Unknown tool");
        };

        let tool_result = match outcome {
            Ok(payload) => mcp_tool_ok(&payload),
            Err(err_msg) => mcp_tool_error(&err_msg),
        };
        jsonrpc_result(id, &tool_result)
    }

    async fn tool_read_pad(&self, args: &Map<String, Value>) -> Result<Value, String> {
        let url = required_str(args, "url")?;
        let password = optional_str(args, "password")?;

        let doc: PadDocument = Box::pin(self.client.read_pad(url, password))
            .await
            .map_err(|err| format!("cryptpad_read_pad failed: {err}"))?;

        Ok(json!({
            "app": doc.app,
            "channel": doc.channel,
            "head_msg_hash": doc.head_msg_hash,
            "read_only": doc.read_only,
            "content_text": doc.content_text,
            "raw_json": doc.raw_json,
        }))
    }

    async fn tool_write_pad(&self, args: &Map<String, Value>) -> Result<Value, String> {
        let url = required_str(args, "url")?;
        let content = required_str(args, "content")?;
        let password = optional_str(args, "password")?;
        let max_retries = optional_usize(args, "max_retries", DEFAULT_MAX_RETRIES)?;

        let doc: PadDocument =
            Box::pin(
                self.client
                    .write_pad_content(url, password, content, max_retries),
            )
            .await
            .map_err(|err| format!("cryptpad_write_pad failed: {err}"))?;

        Ok(json!({
            "app": doc.app,
            "channel": doc.channel,
            "head_msg_hash": doc.head_msg_hash,
            "read_only": doc.read_only,
            "content_text": doc.content_text,
        }))
    }

    async fn tool_list_drive(&self, args: &Map<String, Value>) -> Result<Value, String> {
        let items: Vec<DriveItem> = if let Some(drive_url) = optional_str(args, "drive_url")? {
            let password = optional_str(args, "password")?;
            Box::pin(self.client.list_drive_url(drive_url, password))
                .await
                .map_err(|err| format!("cryptpad_list_drive failed: {err}"))?
        } else {
            let origin = required_str(args, "origin")?;
            let username = required_str(args, "username")?;
            let password = required_str(args, "password")?;
            let custom_salt = optional_str(args, "custom_salt")?.unwrap_or("");
            Box::pin(
                self.client
                    .list_drive(origin, username, password, custom_salt),
            )
            .await
            .map_err(|err| format!("cryptpad_list_drive failed: {err}"))?
        };

        let mut serialized = Vec::with_capacity(items.len());
        for item in items {
            serialized.push(json!({
                "id": item.id,
                "title": item.title,
                "channel": item.channel,
                "href": item.href,
                "read_only": item.read_only,
            }));
        }

        Ok(Value::Array(serialized))
    }

    async fn tool_download_blob(&self, args: &Map<String, Value>) -> Result<Value, String> {
        let file_url = required_str(args, "file_url")?;
        let password = optional_str(args, "password")?;
        let output_path = required_str(args, "output_path")?;

        let blob = Box::pin(self.client.download_blob(file_url, password))
            .await
            .map_err(|err| format!("cryptpad_download_blob failed: {err}"))?;

        tokio::fs::write(output_path, &blob.content)
            .await
            .map_err(|err| format!("failed to write output_path: {err}"))?;

        Ok(json!({
            "metadata": blob.metadata,
            "bytes_written": blob.content.len(),
            "output_path": output_path,
        }))
    }

    async fn tool_upload_blob(&self, args: &Map<String, Value>) -> Result<Value, String> {
        let origin = required_str(args, "origin")?;
        let username = required_str(args, "username")?;
        let password = required_str(args, "password")?;
        let input_path = required_str(args, "input_path")?;
        let mime_type = required_str(args, "mime_type")?;
        let custom_salt = optional_str(args, "custom_salt")?.unwrap_or("");
        let file_password = optional_str(args, "file_password")?;

        let plaintext = tokio::fs::read(input_path)
            .await
            .map_err(|err| format!("failed to read input_path: {err}"))?;

        let file_name = Path::new(input_path)
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or("file");

        let metadata = json!({
            "name": file_name,
            "type": mime_type,
        });

        let account_username = username.to_owned();
        let account_password = password.to_owned();
        let account_salt = custom_salt.to_owned();
        let account = tokio::task::spawn_blocking(move || {
            derive_account(&account_username, &account_password, &account_salt)
        })
        .await
        .map_err(|err| format!("account key derivation task failed: {err}"))?
        .map_err(|err| format!("account key derivation failed: {err}"))?;

        let file_url = Box::pin(self.client.upload_blob(
            origin,
            &account,
            &plaintext,
            metadata,
            file_password,
        ))
        .await
        .map_err(|err| format!("cryptpad_upload_blob failed: {err}"))?;

        Ok(json!({
            "file_url": file_url,
            "bytes_uploaded": plaintext.len(),
            "name": file_name,
            "mime_type": mime_type,
        }))
    }
}

/// Processes a single newline-delimited JSON-RPC 2.0 request line using a fresh [`McpServer`].
///
/// For long-lived stdio servers, prefer creating one [`McpServer`] and calling
/// [`McpServer::handle_line`] to reuse the underlying HTTP connection pool.
pub async fn handle_jsonrpc_line(line: &str) -> Option<String> {
    let server = match McpServer::new() {
        Ok(s) => s,
        Err(err) => {
            return Some(jsonrpc_error(
                &Value::Null,
                ERR_INTERNAL,
                &format!("Failed to initialize CryptPad client: {err}"),
            ));
        }
    };
    Box::pin(server.handle_line(line)).await
}

const fn is_valid_id(val: &Value) -> bool {
    match val {
        Value::Null | Value::Number(_) | Value::String(_) => true,
        Value::Bool(_) | Value::Array(_) | Value::Object(_) => false,
    }
}

fn initialize_result() -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": {
            "tools": {}
        },
        "serverInfo": {
            "name": SERVER_NAME,
            "version": SERVER_VERSION
        }
    })
}

fn tool_definitions() -> Value {
    Value::Array(vec![
        pad_read_tool_def(),
        pad_write_tool_def(),
        list_drive_tool_def(),
        download_blob_tool_def(),
        upload_blob_tool_def(),
    ])
}

fn pad_read_tool_def() -> Value {
    json!({
        "name": "cryptpad_read_pad",
        "description": "Read and decrypt a CryptPad v2 pad document from its capability URL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Full CryptPad v2 pad capability URL (including # fragment)."
                },
                "password": {
                    "type": "string",
                    "description": "Optional pad password for /p/ password-protected URLs."
                }
            },
            "required": ["url"]
        }
    })
}

fn pad_write_tool_def() -> Value {
    json!({
        "name": "cryptpad_write_pad",
        "description": "Update a CryptPad v2 pad document using optimistic read-check-write.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Full CryptPad v2 edit capability URL (including # fragment)."
                },
                "content": {
                    "type": "string",
                    "description": "New text or JSON content to write to the pad."
                },
                "password": {
                    "type": "string",
                    "description": "Optional pad password for /p/ password-protected URLs."
                },
                "max_retries": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 3,
                    "description": "Maximum optimistic concurrency retries after the initial attempt."
                }
            },
            "required": ["url", "content"]
        }
    })
}

fn list_drive_tool_def() -> Value {
    json!({
        "name": "cryptpad_list_drive",
        "description": "List items in a CryptDrive using either a direct drive_url capability link or account login credentials (origin, username, password).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "drive_url": {
                    "type": "string",
                    "description": "Direct CryptPad v2 CryptDrive or shared folder capability URL (including # fragment). When provided, origin and username are not needed."
                },
                "origin": {
                    "type": "string",
                    "description": "CryptPad instance origin (for example https://cryptpad.fr), used with username and password."
                },
                "username": {
                    "type": "string",
                    "description": "CryptPad account username, used with origin and password."
                },
                "password": {
                    "type": "string",
                    "description": "CryptPad account password, or optional /p/ password when drive_url is password-protected."
                },
                "custom_salt": {
                    "type": "string",
                    "default": "",
                    "description": "Optional instance-specific custom scrypt salt for account login."
                }
            },
            "required": []
        }
    })
}

fn download_blob_tool_def() -> Value {
    json!({
        "name": "cryptpad_download_blob",
        "description": "Download and decrypt a CryptPad v2 encrypted binary file to a local path.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_url": {
                    "type": "string",
                    "description": "Full CryptPad v2 file capability URL (including # fragment)."
                },
                "password": {
                    "type": "string",
                    "description": "Optional file password for /p/ password-protected file URLs."
                },
                "output_path": {
                    "type": "string",
                    "description": "Local filesystem path where decrypted file bytes will be written."
                }
            },
            "required": ["file_url", "output_path"]
        }
    })
}

fn upload_blob_tool_def() -> Value {
    json!({
        "name": "cryptpad_upload_blob",
        "description": "Encrypt and upload a local binary file to a CryptPad instance.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "origin": {
                    "type": "string",
                    "description": "CryptPad instance origin (for example https://cryptpad.fr)."
                },
                "username": {
                    "type": "string",
                    "description": "CryptPad account username."
                },
                "password": {
                    "type": "string",
                    "description": "CryptPad account password."
                },
                "input_path": {
                    "type": "string",
                    "description": "Local filesystem path of the file to encrypt and upload."
                },
                "mime_type": {
                    "type": "string",
                    "description": "MIME type recorded in encrypted blob metadata (for example application/octet-stream)."
                },
                "custom_salt": {
                    "type": "string",
                    "default": "",
                    "description": "Optional instance-specific custom scrypt salt."
                },
                "file_password": {
                    "type": "string",
                    "description": "Optional password to protect the uploaded file (/p/ capability URL)."
                }
            },
            "required": ["origin", "username", "password", "input_path", "mime_type"]
        }
    })
}

fn required_str<'a>(args: &'a Map<String, Value>, field: &str) -> Result<&'a str, String> {
    match args.get(field) {
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_),
        ) => Err(format!("argument '{field}' must be a string")),
        None => Err(format!("missing required argument '{field}'")),
    }
}

fn optional_str<'a>(args: &'a Map<String, Value>, field: &str) -> Result<Option<&'a str>, String> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_)) => {
            Err(format!("argument '{field}' must be a string"))
        }
    }
}

fn optional_usize(args: &Map<String, Value>, field: &str, default: usize) -> Result<usize, String> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(num)) => num
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| format!("argument '{field}' must be a non-negative integer")),
        Some(Value::Bool(_) | Value::String(_) | Value::Array(_) | Value::Object(_)) => {
            Err(format!("argument '{field}' must be a non-negative integer"))
        }
    }
}

fn mcp_tool_ok(payload: &Value) -> Value {
    let text = match serde_json::to_string(payload) {
        Ok(s) => s,
        Err(err) => return mcp_tool_error(&format!("failed to serialize tool result: {err}")),
    };
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": false
    })
}

fn mcp_tool_error(message: &str) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": message
            }
        ],
        "isError": true
    })
}

fn jsonrpc_result(id: &Value, result: &Value) -> String {
    let envelope = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    });
    serde_json::to_string(&envelope).unwrap_or_else(|_| FALLBACK_INTERNAL_ERROR.to_owned())
}

fn jsonrpc_error(id: &Value, code: i64, message: &str) -> String {
    let envelope = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        },
    });
    serde_json::to_string(&envelope).unwrap_or_else(|_| FALLBACK_INTERNAL_ERROR.to_owned())
}
