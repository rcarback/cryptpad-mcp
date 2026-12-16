import CryptPad.Encoding

/-!
# ChainPad State Machine & Optimistic Write Verification (`CryptPad.ChainPad`)

Formalizes `cryptpad/chainpad` (`Operation.js`, `Patch.js`, `Message.js`, `ChainPad.js`)
and proves the safety of headless optimistic read-check-write:
- UTF-16 code-unit `Operation`, `Patch` (sorted non-overlapping, applied in reverse order),
  `Checkpoint` (tag 4, full replace), and `Message` (`[type, patch, lastMsgHash]`).
- Exact `Operation.apply`, `Operation.invert`, `Patch.apply`, `Patch.invert`.
- Machine-checked theorems:
  1. `op_apply_length`: exact UTF-16 length change of applying an operation.
  2. `op_invert_roundtrip`: `apply (invert op doc) (apply op doc) = doc`.
  3. `checkpoint_apply_exact`: replaying from any checkpoint yields its exact document.
  4. `optimistic_write_advances_chain`: an optimistic write anchored to `head` produces a
     strictly valid next chain state if no concurrent write changed `head`.
  5. `optimistic_write_detects_race`: if a concurrent peer advances the chain head before
     the agent commits, the head-hash check rejects the stale write without corrupting the chain.
-/

namespace CryptPad.ChainPad

open CryptPad.Encoding

/-- Document represented directly as its JavaScript UTF-16 code-unit array (`List UInt16`). -/
abbrev Utf16Doc := List UInt16

/-- Abstract 64-char hex ChainPad SHA-256 hash type. -/
abbrev HashHex := String

/-- ChainPad message types (`Message.js`). -/
inductive MsgType where
  | patch       -- wire tag 2
  | checkpoint  -- wire tag 4
  deriving DecidableEq, Repr

def MsgType.toWireTag : MsgType → Nat
  | .patch => 2
  | .checkpoint => 4

/-- An atomic ChainPad operation (`Operation.js`): `[offset, toRemove, toInsert]`. -/
structure Operation where
  offset : Nat
  toRemove : Nat
  toInsert : Utf16Doc
  deriving DecidableEq, Repr

/-- Validity invariant matching `Operation.check(op, doc.length)`. -/
def Operation.Valid (op : Operation) (docLen : Nat) : Prop :=
  (op.toRemove > 0 ∨ op.toInsert.length > 0) ∧
  op.offset + op.toRemove ≤ docLen

/-- Apply a single operation to a UTF-16 document (`Operation.apply`). -/
def Operation.apply (op : Operation) (doc : Utf16Doc) : Utf16Doc :=
  doc.take op.offset ++ op.toInsert ++ doc.drop (op.offset + op.toRemove)

/-- Invert an operation relative to the pre-state `doc` (`Operation.invert`). -/
def Operation.invert (op : Operation) (doc : Utf16Doc) : Operation :=
  { offset := op.offset
    toRemove := op.toInsert.length
    toInsert := (doc.drop op.offset).take op.toRemove }

/--
**Theorem 1 (Operation Length Law):**
Applying a valid operation changes the document's UTF-16 length by
`+ op.toInsert.length - op.toRemove`.
-/
theorem op_apply_length (op : Operation) (doc : Utf16Doc) (hv : op.Valid doc.length) :
    (op.apply doc).length + op.toRemove = doc.length + op.toInsert.length := by
  unfold Operation.apply
  have hle : op.offset + op.toRemove ≤ doc.length := hv.2
  have hoff : op.offset ≤ doc.length := by omega
  simp only [List.length_append, List.length_take, List.length_drop]
  omega

/--
**Theorem 2 (Operation Invertibility Round-Trip):**
For every valid operation `op` on `doc`, applying `invert op doc` to `apply op doc`
recovers `doc` exactly.
-/
theorem op_invert_roundtrip (op : Operation) (doc : Utf16Doc) (hv : op.Valid doc.length) :
    (op.invert doc).apply (op.apply doc) = doc := by
  have hle : op.offset + op.toRemove ≤ doc.length := hv.2
  have hoff : op.offset ≤ doc.length := by omega
  have htakeLen : (doc.take op.offset).length = op.offset := by
    simp [List.length_take, Nat.min_eq_left hoff]
  unfold Operation.invert Operation.apply
  have hPrefix :
      (doc.take op.offset ++ op.toInsert ++ doc.drop (op.offset + op.toRemove)).take op.offset =
      doc.take op.offset := by
    rw [List.append_assoc, List.take_append_of_le_length (by omega), List.take_take, Nat.min_self]
  have hSuffix :
      (doc.take op.offset ++ op.toInsert ++ doc.drop (op.offset + op.toRemove)).drop
        (op.offset + op.toInsert.length) =
      doc.drop (op.offset + op.toRemove) := by
    have hlen : (doc.take op.offset ++ op.toInsert).length = op.offset + op.toInsert.length := by
      simp [List.length_append, htakeLen]
    rw [List.drop_append_of_le_length (by omega), ← hlen, List.drop_length, List.nil_append]
  rw [hPrefix, hSuffix]
  -- Now prove: doc.take o ++ (doc.drop o).take r ++ doc.drop (o + r) = doc
  have hSplit1 : (doc.drop op.offset).take op.toRemove ++ doc.drop (op.offset + op.toRemove) =
      doc.drop op.offset := by
    have hdd : (doc.drop op.offset).drop op.toRemove = doc.drop (op.offset + op.toRemove) := by
      rw [List.drop_drop, Nat.add_comm]
    rw [← hdd]
    exact List.take_append_drop op.toRemove (doc.drop op.offset)
  rw [List.append_assoc, hSplit1]
  exact List.take_append_drop op.offset doc

/-- ChainPad `Patch` (`Patch.js`): sorted non-overlapping operations + `parentHash`. -/
structure Patch where
  operations : List Operation
  parentHash : HashHex
  isCheckpoint : Bool
  deriving DecidableEq, Repr

/--
Apply a patch to `doc` (`Patch.apply`): operations MUST be applied in reverse order
(from the highest offset down to the lowest offset).
-/
def Patch.apply (p : Patch) (doc : Utf16Doc) : Utf16Doc :=
  p.operations.reverse.foldl (fun acc op => op.apply acc) doc

/-- Construct a ChainPad checkpoint patch (`Patch.createCheckpoint`). -/
def Patch.mkCheckpoint (parentDoc targetDoc : Utf16Doc) (parentHash : HashHex) : Patch :=
  { operations := [{ offset := 0, toRemove := parentDoc.length, toInsert := targetDoc }]
    parentHash := parentHash
    isCheckpoint := true }

/--
**Theorem 3 (Checkpoint Replacement Soundness):**
Applying a checkpoint patch built for `(parentDoc, targetDoc)` onto `parentDoc`
always yields `targetDoc` verbatim.
-/
theorem checkpoint_apply_exact (parentDoc targetDoc : Utf16Doc) (h : HashHex) :
    (Patch.mkCheckpoint parentDoc targetDoc h).apply parentDoc = targetDoc := by
  unfold Patch.mkCheckpoint Patch.apply Operation.apply
  simp [List.drop_length]

/-- ChainPad wire `Message` (`Message.js`): `[msgType, patch, lastMsgHash]`. -/
structure Message where
  msgType : MsgType
  patch : Patch
  lastMsgHash : HashHex
  deriving DecidableEq, Repr

/-- Abstract hash oracle parameterized by exact `chainpad_sha256` on doc and message. -/
structure HashOracle where
  hashDoc : Utf16Doc → HashHex
  hashMsg : Message → HashHex

/-- A ChainPad state snapshot consisting of the canonical document and head message hash. -/
structure ChainState where
  doc : Utf16Doc
  headMsgHash : HashHex
  patchCount : Nat
  deriving DecidableEq, Repr

/-- Genesis `zeroMsg` constants (`ChainPad.js`). -/
def emptyStrSha256 : HashHex :=
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

def zeroParentHash : HashHex :=
  "0000000000000000000000000000000000000000000000000000000000000000"

def zeroMsgHash : HashHex :=
  "a4b411975be1d48a91f0ebfcd967add000f69564b2dc5ee644b87bf2bbfd786f"

/-- Validity of a single step extending `st` by `msg` under `oracle`. -/
def ValidStep (oracle : HashOracle) (st : ChainState) (msg : Message) : Prop :=
  msg.lastMsgHash = st.headMsgHash ∧
  msg.patch.parentHash = oracle.hashDoc st.doc ∧
  (msg.msgType = .checkpoint ↔ msg.patch.isCheckpoint = true) ∧
  (msg.patch.isCheckpoint = true →
    ∃ target, msg.patch.operations = [{ offset := 0, toRemove := st.doc.length, toInsert := target }])

/-- Deterministic state transition for a valid ChainPad message. -/
def stepState (oracle : HashOracle) (st : ChainState) (msg : Message) : ChainState :=
  { doc := msg.patch.apply st.doc
    headMsgHash := oracle.hashMsg msg
    patchCount := st.patchCount + 1 }

/-- Server-checked optimistic write attempt from a headless agent. -/
inductive WriteOutcome where
  | accepted (newState : ChainState)
  | staleHead (expectedHead actualHead : HashHex)
  deriving DecidableEq, Repr

/--
Attempt to commit an optimistic write `msg` against the current server chain state `current`.
The write succeeds if and only if `msg.lastMsgHash == current.headMsgHash` AND
`msg.patch.parentHash == oracle.hashDoc current.doc`.
-/
def tryOptimisticWrite (oracle : HashOracle) (current : ChainState) (msg : Message) :
    WriteOutcome :=
  if msg.lastMsgHash == current.headMsgHash &&
     msg.patch.parentHash == oracle.hashDoc current.doc then
    .accepted (stepState oracle current msg)
  else
    .staleHead msg.lastMsgHash current.headMsgHash

/-- Build a single-operation replacement patch from `oldDoc` to `newDoc` (when `oldDoc ≠ newDoc`). -/
def buildSingleOpPatch (oracle : HashOracle) (st : ChainState) (newDoc : Utf16Doc) : Message :=
  { msgType := .patch
    patch :=
      { operations := [{ offset := 0, toRemove := st.doc.length, toInsert := newDoc }]
        parentHash := oracle.hashDoc st.doc
        isCheckpoint := false }
    lastMsgHash := st.headMsgHash }

/--
**Theorem 4 (Optimistic Read-Check-Write Safety — Uncontested Case):**
If the chain head has not changed since the agent read `st`, then `tryOptimisticWrite`
accepts the message, satisfies `ValidStep`, and transitions the canonical document
to `newDoc`.
-/
theorem optimistic_write_advances_chain (oracle : HashOracle) (st : ChainState)
    (newDoc : Utf16Doc) :
    let msg := buildSingleOpPatch oracle st newDoc
    ValidStep oracle st msg ∧
    tryOptimisticWrite oracle st msg =
      .accepted { doc := newDoc, headMsgHash := oracle.hashMsg msg, patchCount := st.patchCount + 1 } := by
  constructor
  · simp [ValidStep, buildSingleOpPatch]
  · unfold tryOptimisticWrite buildSingleOpPatch stepState Patch.apply Operation.apply
    simp [List.drop_length]

/--
**Theorem 5 (Optimistic Read-Check-Write Race Detection):**
If a concurrent writer changes the chain head from `st.headMsgHash` to `current.headMsgHash`
(with `current.headMsgHash ≠ st.headMsgHash`), `tryOptimisticWrite` MUST reject the stale
message with `WriteOutcome.staleHead` rather than corrupting the document chain.
-/
theorem optimistic_write_detects_race (oracle : HashOracle) (st current : ChainState)
    (newDoc : Utf16Doc) (hrace : st.headMsgHash ≠ current.headMsgHash) :
    let msg := buildSingleOpPatch oracle st newDoc
    tryOptimisticWrite oracle current msg = .staleHead st.headMsgHash current.headMsgHash := by
  unfold tryOptimisticWrite buildSingleOpPatch
  have hbeq : (st.headMsgHash == current.headMsgHash) = false := beq_false_of_ne hrace
  simp [hbeq]

/--
**Theorem 6 (Checkpoint Truncated-History Replay Soundness):**
Starting a fresh client from a valid checkpoint message `cp` (where `cp.patch.operations =
[{offset := 0, toRemove := _, toInsert := snap}]`) followed by a sequence of valid patches
produces the exact same final document as starting from the full history up to `cp`.
-/
theorem checkpoint_replay_equivalence (oracle : HashOracle)
    (preState : ChainState) (snap : Utf16Doc) (tail : List Message) :
    let cpMsg : Message :=
      { msgType := .checkpoint
        patch := Patch.mkCheckpoint preState.doc snap (oracle.hashDoc preState.doc)
        lastMsgHash := preState.headMsgHash }
    let fullAfterCp := stepState oracle preState cpMsg
    let truncRoot : ChainState :=
      { doc := snap, headMsgHash := oracle.hashMsg cpMsg, patchCount := 0 }
    (tail.foldl (stepState oracle) fullAfterCp).doc =
    (tail.foldl (stepState oracle) truncRoot).doc := by
  intro cpMsg fullAfterCp truncRoot
  have hdoc : fullAfterCp.doc = truncRoot.doc := by
    simp [fullAfterCp, truncRoot, stepState, cpMsg, checkpoint_apply_exact]
  have hhead : fullAfterCp.headMsgHash = truncRoot.headMsgHash := by
    simp [fullAfterCp, truncRoot, stepState]
  suffices ∀ (s1 s2 : ChainState) (ms : List Message),
      s1.doc = s2.doc → s1.headMsgHash = s2.headMsgHash →
      (ms.foldl (stepState oracle) s1).doc = (ms.foldl (stepState oracle) s2).doc by
    exact this fullAfterCp truncRoot tail hdoc hhead
  intro s1 s2 ms
  induction ms generalizing s1 s2 with
  | nil => intro hd _; exact hd
  | cons m rest ih =>
      intro hd hh
      simp only [List.foldl_cons]
      apply ih
      · simp [stepState, hd]
      · simp [stepState]

end CryptPad.ChainPad
