/-!
# Netflux WebSocket Transport & History Sync State Machine (`CryptPad.Netflux`)

Formalizes `cryptpad/netflux-websocket`, `cryptpad/chainpad-netflux`, and `src/common/rpc.js`:
- Netflux JSON-array frame grammar (`IDENT`, `PING`/`PONG`, `ACK`, `JACK`, `JOIN`, `LEAVE`,
  `MSG`, `ERROR`).
- History Keeper identification (`peerUid.length == 16`).
- Channel sync state machine (`Disconnected → Joining → SyncingHistory → Ready`) with
  mandatory queuing of live broadcasts arriving before `{"state":1}`.
- Authenticated WebSocket RPC with `NO_COOKIE` challenge-retry bound (at most 1 retry).
- Machine-checked theorems:
  1. `no_live_delivery_before_sync`: live broadcasts received during `syncingHistory`
     are buffered and never applied out of order before history sync completes.
  2. `foreign_txid_ignored`: history frames belonging to another `txid` or `channel`
     never mutate the channel state.
  3. `rpc_retry_terminates`: authenticated RPC retries at most once on `NO_COOKIE`.
-/

namespace CryptPad.Netflux

abbrev PeerId := String
abbrev ChannelId := String
abbrev SeqNo := Nat
abbrev TxId := Nat

/-- Peer role inferred from Netflux peer ID length (`chainpad-netflux.js:571`). -/
def isHistoryKeeper (uid : PeerId) : Bool :=
  uid.length == 16

/-- Client-to-server Netflux WebSocket frames. -/
inductive ClientFrame where
  | ping (seq : SeqNo)
  | pong (sender : PeerId)
  | join (seq : SeqNo) (chan : ChannelId)
  | leave (seq : SeqNo) (chan : ChannelId) (reason : String)
  | msg (seq : SeqNo) (target : String) (payload : String)
  deriving DecidableEq, Repr

/-- Server-to-client Netflux WebSocket frames. -/
inductive ServerFrame where
  | ident (sender : PeerId) (myUid : PeerId)
  | ack (seq : SeqNo)
  | jack (seq : SeqNo) (chan : ChannelId)
  | error (seq : SeqNo) (code : String) (detail : String)
  | ping (sender : PeerId)
  | join (peer : PeerId) (chan : ChannelId)
  | leave (peer : PeerId) (chan : ChannelId) (reason : String)
  | msg (sender : PeerId) (target : String) (payload : String)
  deriving DecidableEq, Repr

/-- Structured direct messages from the History Keeper (`chainpad-netflux.js`). -/
inductive HistoryKeeperMsg where
  | metadata (txid : TxId) (chan : ChannelId) (validateKey : Option String)
  | historyEntry (txid : TxId) (chan : ChannelId) (encryptedMsg : String) (timeMs : Nat)
  | syncDone (txid : TxId) (chan : ChannelId)
  | channelError (txid : TxId) (chan : ChannelId) (errCode : String)
  deriving DecidableEq, Repr

/-- Lifecycle phases of a single subscribed Netflux channel. -/
inductive ChannelPhase where
  | joining
  | syncingHistory
  | ready
  | errored (code : String)
  deriving DecidableEq, Repr

/-- Verified state of a channel subscriber (`chainpad-netflux.js`). -/
structure ChannelSyncState where
  chanId : ChannelId
  txid : TxId
  phase : ChannelPhase
  validateKey : Option String
  applied : List String       -- messages delivered to ChainPad in order
  liveQueue : List String     -- live broadcasts buffered until `syncDone`
  deriving DecidableEq, Repr

/-- Process a live channel broadcast from a non-History-Keeper peer. -/
def onLiveBroadcast (st : ChannelSyncState) (encryptedMsg : String) : ChannelSyncState :=
  match st.phase with
  | .syncingHistory =>
      { st with liveQueue := st.liveQueue ++ [encryptedMsg] }
  | .ready =>
      { st with applied := st.applied ++ [encryptedMsg] }
  | _ => st

/-- Process a direct message from the History Keeper. -/
def onHistoryKeeperMsg (st : ChannelSyncState) (m : HistoryKeeperMsg) : ChannelSyncState :=
  match m with
  | .metadata tx ch vk =>
      if tx == st.txid && ch == st.chanId then
        { st with validateKey := st.validateKey.orElse (fun _ => vk) }
      else st
  | .historyEntry tx ch enc _ =>
      if tx == st.txid && ch == st.chanId && st.phase == .syncingHistory then
        { st with applied := st.applied ++ [enc] }
      else st
  | .syncDone tx ch =>
      if tx == st.txid && ch == st.chanId && st.phase == .syncingHistory then
        { st with
            phase := .ready
            applied := st.applied ++ st.liveQueue
            liveQueue := [] }
      else st
  | .channelError tx ch code =>
      if tx == st.txid && ch == st.chanId then
        { st with phase := .errored code, liveQueue := [] }
      else st

/--
**Theorem 1 (No Out-of-Order Live Application During History Sync):**
While `st.phase = .syncingHistory`, receiving a live broadcast NEVER modifies `st.applied`;
it strictly appends to `st.liveQueue` for post-sync flush.
-/
theorem no_live_delivery_before_sync (st : ChannelSyncState) (msg : String)
    (hsync : st.phase = .syncingHistory) :
    (onLiveBroadcast st msg).applied = st.applied ∧
    (onLiveBroadcast st msg).liveQueue = st.liveQueue ++ [msg] := by
  simp [onLiveBroadcast, hsync]

/--
**Theorem 2 (Sync Completion Preserves Strict History-Before-Live Ordering):**
When `syncDone` arrives with matching `(txid, chanId)`, all buffered live broadcasts
are flushed strictly AFTER all applied history entries, leaving `liveQueue = []`.
-/
theorem sync_done_flushes_after_history (st : ChannelSyncState)
    (hsync : st.phase = .syncingHistory) :
    let st' := onHistoryKeeperMsg st (.syncDone st.txid st.chanId)
    st'.phase = .ready ∧
    st'.applied = st.applied ++ st.liveQueue ∧
    st'.liveQueue = [] := by
  simp [onHistoryKeeperMsg, hsync]

/--
**Theorem 3 (Transaction & Channel Isolation):**
A history entry for a mismatched `txid` or `chanId` leaves the channel state unchanged.
-/
theorem foreign_txid_ignored (st : ChannelSyncState) (tx : TxId) (ch : ChannelId)
    (enc : String) (t : Nat) (hdiff : tx ≠ st.txid ∨ ch ≠ st.chanId) :
    onHistoryKeeperMsg st (.historyEntry tx ch enc t) = st := by
  unfold onHistoryKeeperMsg
  rcases hdiff with htx | hch
  · have : (tx == st.txid) = false := beq_false_of_ne htx
    simp [this]
  · have : (ch == st.chanId) = false := beq_false_of_ne hch
    simp [this]

/-- Authenticated WebSocket RPC state (`src/common/rpc.js`). -/
structure RpcCallState where
  command : String
  retries : Nat
  maxRetries : Nat := 1
  deriving DecidableEq, Repr

inductive RpcReply where
  | ok (newCookie : Option String) (payload : String)
  | noCookie
  | error (code : String)
  deriving DecidableEq, Repr

inductive RpcResolution where
  | resolved (payload : String)
  | requestCookieAndRetry (nextState : RpcCallState)
  | failed (code : String)
  deriving DecidableEq, Repr

/-- Handle an authenticated RPC reply matching `rpc.js` (`pending.called` guard). -/
def handleRpcReply (call : RpcCallState) (reply : RpcReply) : RpcResolution :=
  match reply with
  | .ok _ payload => .resolved payload
  | .error code => .failed code
  | .noCookie =>
      if call.retries < call.maxRetries then
        .requestCookieAndRetry { call with retries := call.retries + 1 }
      else
        .failed "NO_COOKIE_RETRY_EXHAUSTED"

/--
**Theorem 4 (Bounded RPC Cookie Retry):**
Once `call.retries ≥ call.maxRetries`, a repeated `NO_COOKIE` error always terminates
in `.failed` instead of looping infinitely.
-/
theorem rpc_retry_terminates (call : RpcCallState) (h : call.retries ≥ call.maxRetries) :
    handleRpcReply call .noCookie = .failed "NO_COOKIE_RETRY_EXHAUSTED" := by
  unfold handleRpcReply
  have hnot : ¬ (call.retries < call.maxRetries) := by omega
  simp [hnot]

end CryptPad.Netflux
