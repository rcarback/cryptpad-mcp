//! Stdio Model Context Protocol (MCP) server exposing `CryptPad` client tools.

mod protocol;

pub use protocol::{McpServer, handle_jsonrpc_line};
