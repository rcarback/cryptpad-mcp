---
name: cryptpad-mcp
description: "Use when working with CryptPad v2 pads, CryptDrive listings, or encrypted blobs through the cryptpad-mcp stdio server. Triggers on CryptPad links (#/2/code, #/2/pad, #/2/kanban, #/2/file), CryptPad document edits, CryptDrive access, blob transfers, or cryptpad-mcp setup."
---

# CryptPad client skill

Use the `cryptpad-mcp` stdio server to interact with CryptPad v2 pads, CryptDrive, and blobs.
All encryption, decryption, and signing happen locally inside `cryptpad-mcp`.

## How keys and credentials work

CryptPad does not issue server-side API tokens.
The key material comes from two sources depending on the operation:

1. **Pad and blob links (no account required).** The fragment after `#/2/` carries the secret seed.
   - An `/edit/` link derives both the `XSalsa20-Poly1305` encryption key and the `Ed25519` signing key.
   - A `/view/` link derives the read-only decryption key without a signing key.
   - A `/file/` link derives the blob identifier and chunk decryption key.
   - Any link ending in `/p/` also requires that document's `password`.
2. **CryptDrive listing and blob uploads (account required).** `cryptpad-mcp` derives account keys locally with `scrypt(N=256, r=1024, p=1, dkLen=192)` from `origin`, `username`, `password`, and optional `custom_salt`.

Treat edit links, passwords, and decrypted document text as secrets.
Do not print full `#/2/...` fragments, passwords, or raw secrets in logs or summaries unless the user asks for the link.

## Build and register the server

Build the release binary from the `cryptpad-mcp` repository:

```sh
cargo build --release -p cryptpad-mcp
```

Add `cryptpad-mcp` to your MCP client configuration:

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

The server speaks newline-delimited JSON-RPC 2.0 on `stdin` and `stdout`, and writes `tracing` logs to `stderr`.

## Tool reference

### `cryptpad_read_pad`

Read and decrypt a CryptPad v2 pad (`/code/`, `/pad/`, or `/kanban/`).

- Required: `url` (full CryptPad link containing `#/2/...`)
- Optional: `password` (required if the link ends with `/p/`)
- Returns: `{ "app", "channel", "head_msg_hash", "read_only", "content_text", "raw_json" }`

For `/code/` pads, use `content_text` as the document body.
Check `read_only` before attempting an edit.

### `cryptpad_write_pad`

Update a CryptPad v2 pad using optimistic read-check-write concurrency control.

- Required: `url`, `content`
- Optional: `password` (for `/p/` links), `max_retries` (default `3`)
- Returns: `{ "app", "channel", "head_msg_hash", "read_only", "content_text" }`

Workflow rules:
- Always call `cryptpad_read_pad` first so you edit the current document rather than overwriting prior work.
- For `/code/` pads, pass the full updated text in `content`. The server preserves sibling JSON fields (`metadata`, `highlightMode`, `authormarks`).
- For `/view/` links, the server refuses the write with `isError: true` without opening a socket.
- If concurrent edits exhaust `max_retries`, the server returns a write conflict error. Re-read the pad, merge the new changes, and retry.

### `cryptpad_list_drive`

List entries from a CryptDrive or shared folder using either a direct capability link (`drive_url`) or account credentials.

- Direct link mode: `drive_url` (such as `https://cryptpad.fr/drive/#/2/drive/edit/...`), optional `password` (for `/p/` links).
- Account login mode: `origin` (such as `https://cryptpad.fr`), `username`, `password`, optional `custom_salt` (default `""`). Set `custom_salt` when the CryptPad instance configures a custom login salt.
- Returns a JSON array of `{ "id", "title", "channel", "href", "read_only" }`

If an account has multifactor authentication enabled, account login mode returns an MFA error because headless login cannot complete interactive TOTP prompts. Use a shared Drive `drive_url` instead.

### `cryptpad_download_blob`

Download and decrypt a CryptPad `/file/#/2/file/...` binary blob to disk.

- Required: `file_url`, `output_path`
- Optional: `password` (required if the file link ends with `/p/`)
- Returns: `{ "metadata", "bytes_written", "output_path" }`

Always write blobs to a local path. The tool never returns raw binary bytes in JSON text.

### `cryptpad_upload_blob`

Encrypt a local file in 128 KiB chunks and upload it to a CryptPad instance.

- Required: `origin`, `username`, `password`, `input_path`, `mime_type`
- Optional: `custom_salt` (default `""`), `file_password` (protects the uploaded file with `/p/`)
- Returns: `{ "file_url", "bytes_uploaded", "name", "mime_type" }`

Note: v1 performs the stateless HTTP `/api/auth/` and `/upload-blob/` flow. It does not send WebSocket `UPLOAD_COMPLETE` quota-linking RPCs or pin the file into CryptDrive automatically.

## Version 1 limits

Do not use `cryptpad-mcp` v1 for these features (they are not implemented in v1):
- OnlyOffice or Euro-Office documents (`/doc/`, `/sheet/`, `/presentation/`)
- Teams, Shared Folders, Mailboxes, Forms, and ACL administrative commands
- Accounts with two-factor authentication enabled
