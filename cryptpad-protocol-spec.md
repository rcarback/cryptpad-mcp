# CryptPad headless client protocol specification

This document specifies the wire formats, cryptography, storage layouts, and concurrency rules for a native headless CryptPad client in Rust or another compiled language.
Every algorithm and test vector in this specification comes directly from the upstream CryptPad JavaScript repositories listed below.

## 1. Source baseline

Clients that follow this specification match these upstream commits:

| Repository | Commit | Role |
| :--- | :--- | :--- |
| `cryptpad/cryptpad` | `4c17e19` (2026-12-14) | Hash parsing, login blocks, RPC, Drive, blobs, app schemas |
| `cryptpad/chainpad` | `782a682` (2026-10-14) | Operations, patches, checkpoints, SHA-256 hashing |
| `cryptpad/chainpad-crypto` | `a9cb410` (2025-05-15) | Key derivation, XSalsa20-Poly1305, Ed25519 envelopes |
| `cryptpad/netflux-websocket` | `0cd0bb4` (2026-05-15) | WebSocket transport framing |
| `cryptpad/chainpad-netflux` | `937df42` (2025-11-28) | History sync and checkpoint wire prefixes |
| `cryptpad/chainpad-listmap` | `77ad230` (2026-10-14) | Canonical JSON key sorting (`Sortify`) |
| `cryptpad/onlyoffice-editor` | `6be70558` (2026-10-13) | Office editor adapter and `x2t` integration |

## 2. Encoding conventions

CryptPad uses three distinct Base64 variants across its codebase.
A client must apply the exact variant required by each field.

| Variant | Alphabet and padding | Used for |
| :--- | :--- | :--- |
| Standard Base64 | `A-Z`, `a-z`, `0-9`, `+`, `/`, padded with `=` | Wire ciphertexts, signatures, nonces, public keys in JSON, checkpoint IDs |
| CryptPad hash Base64 (`b64Encode`) | Standard Base64 with `/` replaced by `-` and trailing `=` stripped (`+` stays `+`) | Hash keys (`editKeyStr`, `viewKeyStr`, `fileKeyStr`), `chanId` before hex conversion |
| Block-path Base64 (`urlSafeB64`) | Standard Base64 with `/` replaced by `-` and trailing `=` kept | Account login `/block/<prefix>/<pubkey>` paths and block hash fragments |

CryptPad hash Base64 is not RFC 4648 `base64url`.
The `+` character stays `+`, and `-` maps back to `/` before decoding.
Hex strings always use lowercase ASCII (`0-9`, `a-f`).

## 3. Cryptographic primitives

A native client requires six standard cryptographic algorithms:

- **SHA-512**: used by TweetNaCl `nacl.hash` for key derivation and checkpoint IDs.
- **XSalsa20-Poly1305**: used by TweetNaCl `secretbox` with a 32-byte key and a 24-byte nonce.
- **Ed25519**: used by TweetNaCl `sign` (32-byte seed, 32-byte public key, 64-byte secret key formed as `seed || publicKey`).
- **X25519**: used by TweetNaCl `box` (Curve25519-XSalsa20-Poly1305) for user mailboxes, 1-to-1 chat, and team channels.
- **scrypt**: standard RFC 7914 `scrypt` for account login derivation (`logN = 8`, `N = 256`, `r = 1024`, `p = 1`, `dkLen = 192`).
- **ChainPad SHA-256**: standard SHA-256 over a non-standard UTF-16 low-byte projection (Section 6.1).

## 4. Hash parsing and key derivation

CryptPad places decryption and signing seeds in the address fragment (`#/...`), which browsers never send to the server.

### 4.1 Version 2 pad addresses

Version 2 pad addresses follow this structure:

```text
https://<host>/<app>/#/2/<app>/<mode>/<key>/[p/][options...]
```

- `<app>` is the app name, such as `code`, `pad`, `kanban`, `doc`, `sheet`, `presentation`, `diagram`, `whiteboard`, `form`, or `drive`.
- `<mode>` is `edit` or `view`.
- `<key>` is `editKeyStr` (24 chars, 18 bytes) for `edit` mode, or `viewKeyStr` (43 chars, 32 bytes) for `view` mode.
- The optional path segment `p` marks a password-protected pad.

### 4.2 Version 2 pad key derivation

Let `b64Decode(s)` replace `-` with `/`, restore `=` padding so the length divides by 4, and decode Standard Base64.
If a password is present, prepend its UTF-8 bytes to the seed:

```text
superSeed(seed, password) = UTF8(password) || seed    if password is non-empty
                          = seed                      otherwise
```

**Edit mode (`createEditCryptor2`):**

1. Decode `seed` (18 bytes) from `editKeyStr`.
2. Compute `H_edit = SHA-512(superSeed(seed, password))` (64 bytes).
3. Derive the Ed25519 signing keypair from `H_edit[0..32]`:
   - `signKey` = 64-byte Ed25519 secret key (Base64-encoded for JSON).
   - `validateKey` = 32-byte Ed25519 public key (Base64-encoded for JSON).
4. Compute `secondaryKey = SHA-512(signKey_64)[0..32]`.
5. Set `viewSeed = H_edit[32..64]` (32 bytes) and `viewKeyStr = b64Encode(viewSeed)`.
6. Run View mode derivation with `(viewKeyStr, password)`.

**View mode (`createViewCryptor2`):**

1. Decode `viewSeed` (32 bytes) from `viewKeyStr`.
2. Compute `H_view = SHA-512(superSeed(viewSeed, password))` (64 bytes).
3. Derive:
   - `channel_bytes = H_view[0..16]` (16 bytes).
   - `channel_hex = hex(channel_bytes)` (32 lowercase hex chars, used as the Netflux channel ID).
   - `cryptKey = H_view[16..48]` (32 bytes, XSalsa20-Poly1305 key).
   - `secondarySignKeypair = Ed25519.fromSeed(H_view[32..64])` (used by form respondents to sign submissions).

### 4.3 Version 2 file (blob) addresses

Version 2 file addresses follow this structure:

```text
https://<host>/file/#/2/file/<fileKeyStr>/[p/]
```

**File key derivation (`createFileCryptor2`):**

1. Decode `seed` (18 bytes) from `fileKeyStr`.
2. Compute `H_file = SHA-512(superSeed(seed, password))` (64 bytes).
3. Derive:
   - `channel_hex = hex(H_file[0..24])` (48 lowercase hex chars).
   - `cryptKey = H_file[24..56]` (32 bytes).
4. The encrypted blob path on the server is:

```text
/blob/<channel_hex[0..2]>/<channel_hex>
```

### 4.4 Wire message encryption and signing

Every message sent to an edit-protected Netflux channel uses a nested envelope:

1. Generate a random 24-byte `nonce`.
2. Encrypt the UTF-8 plaintext bytes: `box = XSalsa20-Poly1305(UTF8(plaintext), nonce, cryptKey)`.
3. Form the inner string: `inner = base64(nonce) + "|" + base64(box)`.
4. Sign the UTF-8 bytes of `inner` using TweetNaCl attached Ed25519 signing: `signed = ed25519_sig(64) || UTF8(inner)`.
5. Base64-encode `signed`: `wire_msg = base64(signed)`.
6. If the plaintext is a ChainPad checkpoint (starts with `[4`), compute `cp_id = base64(SHA-512(UTF8(plaintext))[0..8])` and prepend `cp|<cp_id>|` to `wire_msg`.

To decrypt an incoming wire message:

1. Record the server message hash prefix `msg_hash = raw_wire_msg[0..64]`.
2. If `raw_wire_msg` matches `^cp\|([A-Za-z0-9+/=]{0,20}\|)?`, strip that prefix and mark the message as a checkpoint.
3. Base64-decode the rest of the string into `signed`.
4. Verify the 64-byte Ed25519 signature against `validateKey`.
   Verification is mandatory for peer messages and optional when replaying trusted history from the history keeper.
5. Decode the verified payload as UTF-8, split on `|`, Base64-decode `nonce` and `box`, and open with `XSalsa20-Poly1305`.
6. Strip any legacy bencode length prefix matching `^\d+:` from the decrypted string.

## 5. Netflux WebSocket transport

Clients connect to `wss://<host>/cryptpad_websocket`.
Every WebSocket text frame carries a JSON array.

### 5.1 Frame types

| Direction | Frame | Meaning |
| :--- | :--- | :--- |
| Server to client | `[0, <sender>, "IDENT", <myUid>]` | Assigns this connection its 32-char peer ID (`myUid`). |
| Client to server | `[<seq>, "PING"]` | Keepalive ping (`seq` starts at `1` and increments). |
| Server to client | `[<seq>, "ACK"]` | Acknowledges `PING`, `MSG`, or `LEAVE`. |
| Server to client | `[0, <sender>, "PING"]` | Server ping. Reply with `[0, <sender>, "PONG"]`. |
| Client to server | `[<seq>, "JOIN", <chanId>]` | Requests membership in `chanId`. |
| Server to client | `[<seq>, "JACK", <chanId>]` | Confirms the join request for `chanId`. |
| Server to client | `[0, <peerUid>, "JOIN", <chanId>]` | Announces each existing member, ending with `<myUid>`. |
| Server to client | `[0, <peerUid>, "LEAVE", <chanId>, <reason>]` | Announces a peer departure. |
| Client to server | `[<seq>, "LEAVE", <chanId>, <reason>]` | Leaves `chanId`. |
| Client to server | `[<seq>, "MSG", <chanId_or_peerUid>, <payload>]` | Broadcasts to a channel or sends a direct message to a peer. |
| Server to client | `[0, <senderUid>, "MSG", <target>, <payload>]` | Delivers a channel broadcast (`target = chanId`) or direct message (`target = myUid`). |
| Server to client | `[<seq>, "ERROR", <codeStr>, <detail>]` | Rejects request `<seq>` with codes such as `ENOENT`, `EJOINED`, or `ERESTRICTED`. |

The client rate limit is 100 outgoing frames per second.
After receiving `IDENT`, send `PING` if 15 seconds pass without a ping response, and disconnect if 90 seconds pass without any incoming frame.

### 5.2 History keeper handshake and sync

When joining a channel, the server emits `[0, <peerUid>, "JOIN", <chanId>]` for every member.
Identify the server history keeper (`hkUid`) as the member whose `peerUid` has length 16 (regular clients have length 32).

Once you receive your own `JOIN` frame, request history by sending a direct message to `hkUid`:

```json
[
  "<seq>",
  "MSG",
  "<hkUid>",
  "[\"GET_HISTORY\",\"<chanId>\",{\"txid\":123456,\"priority\":2,\"metadata\":{\"validateKey\":\"<validateKey_b64>\"}}]"
]
```

Include `lastKnownHash` (the first 64 characters of the last encrypted message you cached) to request incremental history.
Include `metadata.owners` (`[edPublic]`) or `metadata.expire` when creating a new channel.

The history keeper replies with direct messages (`target = myUid`) in this order:

1. **Channel metadata JSON**: `{"validateKey":"...","channel":"<chanId>","txid":123456}`.
   Use this `validateKey` when opening a view-mode pad.
2. **History frames** (zero or more): `[<txid>, <reserved>, <reserved>, "<chanId>", "<encryptedWireMsg>", <unixMs>]`.
3. **Sync completion JSON**: `{"state":1,"channel":"<chanId>","txid":123456}`.
4. **Error JSON** (if applicable): `{"error":"EUNKNOWN"|"EDELETED"|"EXPIRED","channel":"<chanId>","message":"..."}`.

Queue any live channel broadcasts that arrive before `{"state":1}` and apply them after history sync finishes.

### 5.3 Authenticated WebSocket RPC

Pinning pads and updating linked OnlyOffice checkpoints use direct RPC messages to `hkUid`:

```json
[
  "<seq>",
  "MSG",
  "<hkUid>",
  "[\"<txid>\",[\"<sig_b64>\",\"<edPublic_b64>\",\"<cookie_or_null>\",\"<COMMAND>\",<arg>]]"
]
```

- `sig_b64 = base64(Ed25519.sign_detached(UTF8(JSON.stringify([cookie, command, arg])), edSecretKey))`.
- The server responds with `["<txid>", "<newCookie>", ...result]`, or `["<txid>", "ERROR", "NO_COOKIE"]`.
- On `NO_COOKIE`, send an authenticated `COOKIE` command with argument `""`, store the returned cookie string (which contains `|`), re-sign, and resend once.

## 6. ChainPad state machine and concurrency

ChainPad stores each collaborative document as a hash-linked chain of string operations.

### 6.1 ChainPad SHA-256 (`brokenTextEncode`)

ChainPad does not hash UTF-8 bytes.
It projects each JavaScript UTF-16 code unit `u` into one byte `u & 0xff`, then computes lowercase hex SHA-256:

```rust
fn chainpad_sha256_hex(s: &str) -> String {
    let bytes: Vec<u8> = s.encode_utf16().map(|u| (u & 0xff) as u8).collect();
    hex::encode(sha2::Sha256::digest(&bytes))
}
```

For ASCII strings, this equals UTF-8 SHA-256.
For any string with characters greater than `U+007F`, UTF-8 SHA-256 produces the wrong hash and causes browser clients to reject patches.

### 6.2 Operations, patches, and messages

All string offsets and removal lengths use **UTF-16 code units** (matching JavaScript `String.prototype.length`), not UTF-8 byte offsets and not Unicode scalar counts.
A single supplementary character such as `🚀` (`U+1F680`) has length 2.

- **Operation**: `[offset, toRemove, toInsert]`
  - `offset >= 0`, `toRemove >= 0`, and either `toRemove > 0` or `toInsert.len_utf16() > 0`.
  - Effect: `doc[..offset] + toInsert + doc[offset + toRemove..]`.
- **Patch**: `[op_0, op_1, ..., op_{k-1}, parentDocHash]`
  - Sort operations by ascending `offset` so that no two operations overlap or abut.
  - Apply operations **in reverse order**, from `op_{k-1}` down to `op_0`.
  - `parentDocHash` must equal `chainpad_sha256_hex(doc_before_patch)`.
  - Every non-checkpoint patch must be in minimal simplified form (`Operation.simplify` strips common prefix/suffix characters without splitting UTF-16 surrogate pairs).
- **Message**: `[messageType, patch, lastMsgHash]`
  - `messageType = 2` for a standard `PATCH`.
  - `messageType = 4` for a `CHECKPOINT`.
  - `lastMsgHash` is `chainpad_sha256_hex(JSON.stringify(parentMessage))`.
  - Every pad starts from the implicit genesis message `zeroMsg`:

```json
[
  2,
  ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  "0000000000000000000000000000000000000000000000000000000000000000"
]
```

- `zeroMsg.hashOf` = `a4b411975be1d48a91f0ebfcd967add000f69564b2dc5ee644b87bf2bbfd786f`.
- A **Checkpoint** (`messageType = 4`) has one operation: `[0, doc.len_utf16(), doc]` with `parentDocHash = chainpad_sha256_hex(doc)`.
  When replaying truncated history from the history keeper, adopt the first checkpoint message as the root state (`authDoc = op.toInsert`) and apply all later patches in chain order.

### 6.3 Optimistic read-check-write protocol for headless agents

A headless client does not need full real-time OT to write without conflicts.
Follow this loop for each discrete write:

1. Sync the channel history and compute `(authDoc, authDocHash, headMsgHash, patchCountSinceRoot)`.
2. Transform `authDoc` into `targetDoc` (using `Sortify` canonical key ordering for JSON apps).
3. If `(patchCountSinceRoot + 1) % 50 == 0`, emit a `CHECKPOINT` message (`type = 4`) for `authDoc` first, wait for its channel ACK, and advance `headMsgHash`.
4. Compute minimal simplified UTF-16 operations from `authDoc` to `targetDoc` (a single common-prefix/common-suffix trim produces one valid simplified operation).
5. Build `msg = [2, [op, authDocHash], headMsgHash]`.
6. Encrypt, Ed25519-sign, and broadcast `msg` on the channel.
7. Wait for the Netflux `ACK` and watch incoming channel messages.
   If a remote message arrives before your `ACK` and changes `headMsgHash`, reload the new state, re-apply your logical edit, and retry.

### 6.4 Canonical JSON serialization (`Sortify`)

CryptPad apps built on `chainpad-listmap` and `sframe-app-framework` serialize JSON objects with sorted keys:

1. Array elements keep their order, with each element recursively sorted.
2. Object keys matching `^(0|[1-9]\d*)$` come first, sorted in ascending numeric order.
3. All other object keys follow, sorted by JavaScript default UTF-16 code-unit order.
4. Serialize with compact JSON (no whitespace).

## 7. Native app schemas

The string inside ChainPad for most CryptPad apps is a `Sortify`-encoded JSON object or array.

| App | Path | ChainPad document schema |
| :--- | :--- | :--- |
| Code / Markdown | `/code/` | `{"authormarks":{...},"content":"<text>","highlightMode":"gfm","metadata":{"title":"...",...}}` |
| Kanban | `/kanban/` | `{"content":[{"id":"...","item":[{"id":"...","title":"..."}],"title":"..."}],"metadata":{...}}` |
| Rich Text | `/pad/` | HyperJSON array `[tag, attrs, children, {"metadata":{...}}]` |
| CryptDrive | `/drive/` | `{"filesData":{"<id>":{"channel":"...","href":"...","roHref":"...","title":"...","ctime":...,"atime":...}},"root":{...},"sharedFolders":{...},"template":[...],"trash":{...}}` |
| Teams | User Drive | Stored under `userObject.teams[teamId]` with `channel`, `keys.chat`, `keys.roster`, `keys.mailbox`, and team drive channel |

In a CryptDrive or shared folder, CryptPad encrypts `filesData[id].href` with the drive edit key when the pad has a separate `roHref`.
If `href` contains `#`, read it as plaintext.
If `href` does not contain `#`, decrypt `href` with the drive `cryptKey` or use `roHref` for view-mode access.

## 8. Account login (`scrypt` and login blocks)

To access a user's CryptDrive without passing individual pad links, derive the account login block from `(username, password)`.

### 8.1 Key derivation

1. Compute 192 bytes using RFC 7914 `scrypt`:
   - `password` = UTF-8 bytes of the password.
   - `salt` = UTF-8 bytes of `username + customSalt` (`customSalt` comes from server `application_config.js` `loginSalt`, empty string by default).
   - Parameters: `N = 256` (`logN = 8`), `r = 1024`, `p = 1`, `dkLen = 192`.
2. Slice the 192 bytes sequentially:
   - `bytes[0..18]`: `encryptionSeed` (18 bytes, legacy v1 user object)
   - `bytes[18..34]`: `channelSeed` (16 bytes, legacy v1 user object)
   - `bytes[34..66]`: `curveSeed` (32 bytes, X25519 keypair)
   - `bytes[66..98]`: `edSeed` (32 bytes, Ed25519 user identity keypair)
   - `bytes[98..162]`: `blockSeed` (64 bytes, login block keys)
   - `bytes[162..192]`: unused (30 bytes)
3. Split `blockSeed` into:
   - `blockSignKeypair = Ed25519.fromSeed(blockSeed[0..32])`
   - `blockSymmetricKey = blockSeed[32..64]` (32 bytes)

### 8.2 Fetching and decrypting the login block

1. Encode `pubSafe = base64(blockSignKeypair.publicKey).replace('/', '-')` (keep trailing `=`).
2. Fetch `GET https://<host>/block/<pubSafe[0..2]>/<pubSafe>`.
   Accounts with MFA enabled return HTTP `401` and require an authenticated `/api/auth/` challenge first.
3. The binary response layout is:
   - Byte `0`: version byte (`0x00`).
   - Bytes `1..25`: 24-byte `nonce`.
   - Bytes `25..`: `XSalsa20-Poly1305` ciphertext.
4. Open the ciphertext with `(nonce, blockSymmetricKey)` and parse the UTF-8 JSON.
5. Read `blockInfo.User_hash` (a v1 or v2 drive hash such as `/2/drive/edit/<key>/`), derive the drive channel and keys via Section 4, and open the CryptDrive ChainPad channel.

### 8.3 Signed HTTP commands (`/api/auth/`)

Account block writes and blob upload cookies use a two-step signed HTTP JSON handshake against `POST https://<host>/api/auth/`:

1. Send `obj` containing `command`, `publicKey` (Standard Base64 Ed25519 public key), `nonce` (Base64 of 24 random bytes), and command-specific fields.
2. Receive `{"txid":"...","date":...}`.
3. Copy `obj`, set `copy.txid = txid` and `copy.date = date`, sign `UTF8(JSON.stringify(copy))` with `Ed25519.sign_detached`, and POST `{"sig":"<base64>","txid":"<txid>"}`.

## 9. Encrypted binary files (`blob/`)

Uploaded Drive files, embedded images, and OnlyOffice `Editor.bin` checkpoints use chunked `XSalsa20-Poly1305` encryption.

### 9.1 Binary layout

- Plain chunk size: `131072` bytes (128 KiB).
- Cipher chunk size: `131088` bytes (`131072 + 16` Poly1305 tag bytes).
- Start with `nonce = [0u8; 24]`.
- Increment `nonce` as an unsigned **big-endian 192-bit integer** after each `secretbox` call (`nonce[23] += 1` with carry toward `nonce[0]`).

File byte sequence:

1. `u16` big-endian: `metadataBoxLen` (at most 65535).
2. `metadataBox` (`metadataBoxLen` bytes): `secretbox(UTF8(JSON.stringify(metadata)), nonce = 0, cryptKey)`.
3. Data chunks `i = 0, 1, ...`: each is `secretbox(plainChunk[i], nonce = i + 1, cryptKey)`.

### 9.2 Download and upload

- **Download**: `GET https://<fileHost>/blob/<channel_hex[0..2]>/<channel_hex>`, then decrypt using `cryptKey` from Section 4.3.
- **Upload**:
  1. Generate a random v2 file hash (`/2/file/<fileKeyStr>/`) and confirm its size is `0` via RPC.
  2. Call `UPLOAD_STATUS` over WebSocket RPC with `{teamId, id, linked, size}`.
  3. Get an upload `cookie` via `/api/auth/` (`command: "UPLOAD_COOKIE"`, `id: channel_hex`).
  4. For each encrypted piece (first `prefix || metadataBox`, then each `chunkBox`), POST JSON to `POST https://<fileHost>/upload-blob/<id[0..2]>/<id>`:
     - `chunk` holds the Standard Base64 of the encrypted piece.
     - `sig` holds the Standard Base64 of attached `Ed25519.sign(UTF8(cookie), userEdSecretKey)`.
     - `edPublic` holds the Standard Base64 of the user Ed25519 public key.
     - Replace `cookie` with `response.cookie` after each chunk.
  5. Complete the upload with `UPLOAD_COMPLETE` over WebSocket RPC.

## 10. OnlyOffice and Euro-Office module (`doc`, `sheet`, `presentation`)

CryptPad Office pads (`doc`, `sheet`, `presentation`) compose three layers that the earlier sections already specify:

1. **Index channel (ChainPad JSON)**: the pad address's main ChainPad channel stores a `Sortify`-encoded JSON object:
   - `version`: integer Office engine version. Versions below `9` use OnlyOffice, and version `9` or later uses Euro-Office.
   - `hashes`: map of integer checkpoint index (`"1"`, `"2"`, or higher) to `{"file":"/file/#/2/file/<key>/","rtChannel":"<32-hex>","version":<int>,"time":<ms>}`.
   - `ids`: active editor tabs (`"<netfluxId>-<clientId>": {"ooid":<int>,"index":<int>,"netflux":"<id>"}`).
   - `mediasSources`: map of embedded media filenames to encrypted CryptPad `/file/#...` paths.
   - `saveLock`: optional lock holding an active checkpoint writer's `ooid`.
2. **Checkpoint snapshots (`blob/`)**: each `hashes[idx].file` is a standard encrypted CryptPad blob (Section 9) containing the compiled `Editor.bin` snapshot.
3. **Real-time delta channel (`rtChannel`)**: a non-ChainPad Netflux channel whose ID is `hashes[latest].rtChannel`.
   Messages on `rtChannel` use the **same pad `cryptKey`, `signKey`, and `validateKey`** (Section 4.4), encrypting JSON objects that carry incremental `sdkjs` edit arrays (`changes`, `changesIndex`).

### 10.1 The `x2t` conversion interface

CryptPad converts between `Editor.bin` and standard office formats using `x2t` (open source in `cryptpad/onlyoffice-x2t-wasm` and `Euro-Office/core`):

1. Place the input file at `/working/<fileName>` and any extracted embedded media at `/working/media/<name>`.
2. Write `/working/params.xml`:

```xml
<?xml version="1.0" encoding="utf-8"?>
<TaskQueueDataConvert
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <m_sFileFrom>/working/input.bin</m_sFileFrom>
  <m_sThemeDir>/working/themes</m_sThemeDir>
  <m_sFileTo>/working/input.bin.docx</m_sFileTo>
  <m_bIsNoBase64>false</m_bIsNoBase64>
</TaskQueueDataConvert>
```

3. Invoke `x2t` (`main1("/working/params.xml")` in Wasmtime, or native `x2t /working/params.xml`).
4. Read the converted output from `/working/<fileName>.<outputFormat>` (and `/working/media/*` when converting into `.bin`).
   For `.odt`, `.ods`, or `.odp`, run a two-step conversion through `.docx`, `.xlsx`, or `.pptx`.

### 10.2 Safe read and write rules for headless office agents

Because `x2t` operates on `Editor.bin` snapshots and does not replay raw `sdkjs` live deltas:

- **Read**:
  1. Read the index ChainPad channel and locate `latest = hashes[max_idx]`.
  2. Join `latest.rtChannel` and check whether any delta messages exist after the snapshot.
  3. Download and decrypt `latest.file` (`Editor.bin`) plus any referenced `mediasSources`.
  4. Convert `Editor.bin` to `.docx`, `.xlsx`, or `.pptx` via `x2t`.
  5. If `latest.rtChannel` has uncompacted deltas, warn the caller that the snapshot lags behind an active browser session.
- **Write**:
  1. Verify `content.saveLock` is unset, `content.ids` has no active editors, and `latest.rtChannel` has zero uncompacted deltas.
     If an active session holds uncompacted deltas, stop and wait for the browser to flush a checkpoint.
  2. Convert the target `.docx`, `.xlsx`, or `.pptx` into `Editor.bin` (plus media blobs) via `x2t`.
  3. Upload the new `Editor.bin` (and any new media) as encrypted `/blob/` files (Section 9.2).
  4. Generate a fresh 32-char hex `newRtChannel`.
  5. Use optimistic read-check-write (Section 6.3) on the index ChainPad channel to add `hashes[max_idx + 1] = { file, rtChannel: newRtChannel, version }` and register the linked checkpoint via WebSocket RPC (`ADD_LINKED_DATA`).

## 11. Deterministic test vectors

The upstream JavaScript libraries at the commits in Section 1 generated every value below.
A Rust client must reproduce these outputs byte-for-byte.

### 11.1 Version 2 pad key derivation (no password)

- Input 18-byte `seed`: `000102030405060708090a0b0c0d0e0f1011`
- `editKeyStr`: `AAECAwQFBgcICQoLDA0ODxAR`
- `editHash`: `/2/code/edit/AAECAwQFBgcICQoLDA0ODxAR/`
- `viewKeyStr`: `lZ9tqs8M5hIZh9JJElHc9VDJX2Am+TodlqD0FkyxxkI`
- `viewHash`: `/2/code/view/lZ9tqs8M5hIZh9JJElHc9VDJX2Am+TodlqD0FkyxxkI/`
- `chanId` (CryptPad hash Base64): `+JJfi8yTFgUgS2x0UiRljQ`
- `channel_hex`: `f8925f8bcc931605204b6c745224658d`
- `cryptKey_hex`: `29c2f07ab887a6c992506a010520b9acf2c543bd1fe943fbe077c6ada434c3f1`
- `validateKey` (Base64): `+wJh6tM8SIhYW2b6KmHrbuke1am7H6YyNY7/gaHVDE8=`
- `signKey` (Base64): `DvaowZ4ZpGbboxOeKkARdb657gH7Vqj8EaPlOzRfIyf7AmHq0zxIiFhbZvoqYetu6R7VqbsfpjI1jv+BodUMTw==`
- `secondaryKey` (Base64): `J+6fErt4zZNSBzyjkuhRVnwYmSJutrwbGj1/R0/OJJw=`
- `secondaryValidateKey` (Base64): `n8YB7kuWzJ909/VdT8A9i2pXbFQGwoLuZ7uZQq2sj0w=`

### 11.2 Version 2 pad key derivation (password `"hunter2"`)

- Input 18-byte `seed`: `000102030405060708090a0b0c0d0e0f1011`, `password`: `hunter2`
- `editHash`: `/2/code/edit/AAECAwQFBgcICQoLDA0ODxAR/p/`
- `viewKeyStr`: `kYYbRUtR7bek+V4s5Qe6sIxwyLUSiIF8erXjx5ZGYyo`
- `channel_hex`: `cca678583f374eadaabbedc87b95a651`
- `cryptKey_hex`: `415ff6ffd2756abaa72cc59edfa41021bef3e902d94e10f88d654b2ad88a0de2`
- `validateKey` (Base64): `Ru+s2cXwLdcV1pB3eyuUkxRbdDfp7I4eDUtrQ81CaO0=`

### 11.3 Version 2 file (blob) key derivation

- Input 18-byte `seed`: `000102030405060708090a0b0c0d0e0f1011`, `password`: `""`
- `fileHash`: `/2/file/AAECAwQFBgcICQoLDA0ODxAR/`
- `channel_hex` (48 chars): `0ef6a8c19e19a466dba3139e2a401175beb9ee01fb56a8fc`
- `blob_path`: `/blob/0e/0ef6a8c19e19a466dba3139e2a401175beb9ee01fb56a8fc`
- `cryptKey_hex`: `11a3e53b345f2327959f6daacf0ce6121987d2491251dcf550c95f6026f93a1d`

### 11.4 ChainPad `brokenTextEncode` hash vectors

| Input string | UTF-16 length | UTF-8 length | ChainPad SHA-256 (`u16 & 0xff`) | Standard UTF-8 SHA-256 (wrong for ChainPad) |
| :--- | :--- | :--- | :--- | :--- |
| `""` | 0 | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `{"content":"Hello"}` | 19 | 19 | `4463b468c94d399dd6e540df3c055c88c7c4bf423189d5e63d9c6b7c1075138e` | `4463b468c94d399dd6e540df3c055c88c7c4bf423189d5e63d9c6b7c1075138e` |
| `{"content":"Hello 🚀 café"}` | 27 | 30 | `8deceb76e507d1013b23f66ef61218ce0c76eae2ac2968b8eb12d5568530e1d2` | `30bfe6ce35319848a531815fe118ed3a51f4d7d1af71de23ae468cce9ac39d46` |

### 11.5 ChainPad patch and checkpoint chain

Starting from `zeroMsg` (`hashOf = a4b411975be1d48a91f0ebfcd967add000f69564b2dc5ee644b87bf2bbfd786f`):

1. **Message 1** (`""` to `{"content":"Hi 🚀"}`):
   - Wire JSON: `[2,[[0,0,"{\"content\":\"Hi 🚀\"}"],"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],"a4b411975be1d48a91f0ebfcd967add000f69564b2dc5ee644b87bf2bbfd786f"]`
   - `hashOf`: `0cc1bafb1f82355d6cb0d53a6ba292413829617ea1b50f236158d53744ec7e8f`
2. **Message 2** (insert `"!"` at UTF-16 offset `17`, right after surrogate pair `🚀`, giving `{"content":"Hi 🚀!"}`):
   - Wire JSON: `[2,[[17,0,"!"],"3a0c0edc6cb60b1e67e48764ad732c65e40378ba934933b48417319e4fafc650"],"0cc1bafb1f82355d6cb0d53a6ba292413829617ea1b50f236158d53744ec7e8f"]`
   - `hashOf`: `f1154c8c5e599d2372b701876b7d2ae12db7e9ddc01378b74af2526c84e52e1d`
3. **Checkpoint** (UTF-16 length `20` for `{"content":"Hi 🚀!"}`):
   - Wire JSON: `[4,[[0,20,"{\"content\":\"Hi 🚀!\"}"],"95f737ea22a304054dec56c8a2e2f6e8b57f1a017536d1cc8417cc72053a8d37"],"f1154c8c5e599d2372b701876b7d2ae12db7e9ddc01378b74af2526c84e52e1d"]`
   - `hashOf`: `fc7816751ed43c9e65dc9c2e3d54dda196933c439c022e718bb5390a8f255f5d`
   - Netflux checkpoint prefix: `cp|xtytNufLom4=|`

### 11.6 Signed wire message envelope

Encrypting Message 1 with the Section 11.1 keys and deterministic 24-byte `nonce = 000102030405060708090a0b0c0d0e0f1011121314151617`:

- `inner_cipher`:

```text
AAECAwQFBgcICQoLDA0ODxAREhMUFRYX|UTycY1zwrJof7pI36uCbZ0zE3xnEdSgHU9Y5YmcxuPHiA51hszy3pxKN4z/knfzuOspmf4rkg0zmL32DMgEyq5nC384UMI+kWyp1qapnbIkTwmCg2bUvWRwlaK7WEGdqPZ/DoJQXE7vMO+NmNnElYN/Ra3RtRpeZYqHUstsQ2GYcdgzLZ2dteKPnyaK3/nF+2ve9r731KhQmDjo5rBYbdV9hx71jdyPJRy3lt18u9cKtUegXkXffnt1tt+WA
```

- `wire_signed_b64`:

```text
PvX78oQ9U8MKObz6Uk7NeV3rPs/SMDfe10CRbCZFUpR/clHE7kQ1C21kZuXqQH8VzNX92OlWOstCf7i12b+PBUFBRUNBd1FGQmdjSUNRb0xEQTBPRHhBUkVoTVVGUllYfFVUeWNZMXp3ckpvZjdwSTM2dUNiWjB6RTN4bkVkU2dIVTlZNVltY3h1UEhpQTUxaHN6eTNweEtONHova25menVPc3BtZjRya2cwem1MMzJETWdFeXE1bkMzODRVTUkra1d5cDFxYXBuYklrVHdtQ2cyYlV2V1J3bGFLN1dFR2RxUFovRG9KUVhFN3ZNTytObU5uRWxZTi9SYTNSdFJwZVpZcUhVc3RzUTJHWWNkZ3pMWjJkdGVLUG55YUszL25GKzJ2ZTlyNzMxS2hRbURqbzVyQlliZFY5aHg3MWpkeVBKUnkzbHQxOHU5Y0t0VWVnWGtYZmZudDF0dCtXQQ==
```

- `lastKnownHash` (first 64 chars): `PvX78oQ9U8MKObz6Uk7NeV3rPs/SMDfe10CRbCZFUpR/clHE7kQ1C21kZuXqQH8V`

### 11.7 Encrypted blob binary format

Using the Section 11.3 `cryptKey`, metadata `{"name":"hello.txt","type":"text/plain"}`, and plaintext `Hello CryptPad!\n`:

- `metadata_box_len`: `56` (`0x0038`)
- `total_encrypted_bytes`: `90`
- Full encrypted blob (hex):

```text
00387364748e2f6536f73559404e2bda3dd2173d1a7ff69905511547905d69644f2aad23ccb2f94d3b32bab4919f76218e9e121699ec32f333033d0e6dbe60f2011e1a8e050afc02bc64ae0f9eef27717b67aa3dcf292b7db3f5
```

### 11.8 Account `scrypt` login derivation

- Inputs: `username = "alice"`, `password = "correct horse battery staple"`, `customSalt = ""`
- Parameters: `N = 256` (`logN = 8`), `r = 1024`, `p = 1`, `dkLen = 192`
- `encryptionSeed_hex` (`bytes[0..18]`): `cb451f17ade9d602a29cd9796fb48a79ede9`
- `channelSeed_hex` (`bytes[18..34]`): `2311c11189308eca60c273953e31b115`
- `curvePublic` (Base64): `aDIojddNEGReW6SxXXF4/emI9pt93Y7QZ+fJaQQdtU4=`
- `edPublic` (Base64): `/Yfm9dFxSmFeGwYwlXh8ahYFpFskqD7XN93Ca4ixEu0=`
- `block_edPublic` (Base64): `Xbaj0mNiwNVEvUbLeBmxFLHrev4iDiROwCQN6H7SRnA=`
- `block_symmetric_hex`: `dee16f4eba3c48fd20ca762c8483e0a55d2318c33e536e3cb6ec369651c847ff`
- `block_url_path`: `/block/Xb/Xbaj0mNiwNVEvUbLeBmxFLHrev4iDiROwCQN6H7SRnA=`
