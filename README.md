# cryptpad-mcp

`cryptpad-mcp` is a native Rust headless client and stdio Model Context Protocol (MCP) server for CryptPad v2.
The repository includes a byte-level protocol specification, a zero-`sorry` Lean 4 formal model, and `proptest` differential verification linking the Rust crates to the compiled Lean 4 oracle.

## Scope (v1)

Version 1 supports these CryptPad operations:

- Read v2 pads (`/code/`, `/pad/`, `/kanban/`, and password-protected `/p/` URLs).
- Write v2 pads with optimistic read-check-write concurrency detection, rebase, and retry.
- Derive CryptPad v2 account keys with `scrypt(N=256, r=1024, p=1, dkLen=192)`, fetch and decrypt the login block, and list CryptDrive entries with `secondaryKey` and `roHref` fallback.
- Download and upload encrypted binary blobs (`/blob/` and `/upload-blob/`) using 128 KiB `XSalsa20-Poly1305` chunks and the `/api/auth/` `UPLOAD_COOKIE` handshake.
- Expose all five operations over newline-delimited JSON-RPC 2.0 stdio MCP.

OnlyOffice `x2t` checkpoints, Teams, Shared Folders, Mailboxes, Forms, and ACL administrative commands are out of scope for v1.

## Repository layout

| Path | Responsibility |
| --- | --- |
| `cryptpad-protocol-spec.md` | Byte-level protocol specification and deterministic test vectors |
| `cryptpad-spec/` | Lean 4 (`v4.37.0`) formal model and `cryptpad-oracle` executable |
| `crates/cryptpad-encoding/` | Standard, Hash, and Block-path Base64, hex, UTF-16 `brokenTextEncode`, and `Sortify` |
| `crates/cryptpad-crypto/` | Version 2 URL parsing, key derivation, signed wire envelopes, and `scrypt` login |
| `crates/cryptpad-chainpad/` | UTF-16 `Operation`/`Patch`/`Message` engine, checkpoints, and optimistic write state |
| `crates/cryptpad-blob/` | 192-bit big-endian `ChunkNonce` and 128 KiB chunked blob codec |
| `crates/cryptpad-netflux/` | Netflux frame codec, History Keeper sync FSM, rate-limited WebSocket transport, and RPC |
| `crates/cryptpad-client/` | High-level async pad, CryptDrive, and blob client |
| `crates/cryptpad-mcp/` | Stdio MCP server binary (`cryptpad-mcp`) |
| `crates/cryptpad-verify/` | `proptest` differential test suite against `cryptpad-oracle` |
| `skills/cryptpad-mcp/` | Agent skill covering server setup, key handling, and tool usage |

## Prerequisites

- Rust `1.98.1` or newer (edition `2024`)
- Lean 4 `v4.37.0` via `elan` (required to build `cryptpad-oracle` and run `cryptpad-verify`)

## Build and test

Build the Lean 4 formal model and differential oracle first:

```sh
cd cryptpad-spec
lake build
lake build cryptpad-oracle
cd ..
```

Run the Rust test suite, linter, formatter check, and documentation build:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

Build the release MCP server binary:

```sh
cargo build --release -p cryptpad-mcp
```

Cargo writes the compiled binary to `target/release/cryptpad-mcp`.

## Server tools

The `cryptpad-mcp` binary speaks newline-delimited JSON-RPC 2.0 over `stdin` and `stdout`.
It sends `tracing` logs to `stderr`.

| Tool | Arguments | Result |
| --- | --- | --- |
| `cryptpad_read_pad` | `url`, optional `password` | JSON object with `app`, `channel`, `head_msg_hash`, `read_only`, `content_text`, and `raw_json` |
| `cryptpad_write_pad` | `url`, `content`, optional `password`, optional `max_retries` | JSON object with the committed head hash and updated content. Rejects `/view/` links |
| `cryptpad_list_drive` | `drive_url` (and optional `password`), or `origin`, `username`, `password`, and optional `custom_salt` | JSON array of CryptDrive entries (`id`, `title`, `channel`, `href`, `read_only`) |
| `cryptpad_download_blob` | `file_url`, `output_path`, optional `password` | Writes decrypted bytes to `output_path` and returns metadata JSON |
| `cryptpad_upload_blob` | `origin`, `username`, `password`, `input_path`, `mime_type`, optional `custom_salt`, optional `file_password` | Uploads encrypted chunks and returns the new v2 file link |

Example MCP client configuration:

```json
{
  "mcpServers": {
    "cryptpad": {
      "command": "/path/to/cryptpad-mcp/target/release/cryptpad-mcp",
      "env": {
        "RUST_LOG": "info"
      }
    }
  }
}
```

## Security notes

- Workspace lints forbid `unsafe` code across every crate.
- Public types that hold keys, link fragments, session cookies, or decrypted document bodies redact sensitive fields in `Debug` output.
- The server does not log passwords, keys, link fragments, or document text.

## License

This repository uses the GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`).
See [LICENSE](LICENSE) for the full license text.
