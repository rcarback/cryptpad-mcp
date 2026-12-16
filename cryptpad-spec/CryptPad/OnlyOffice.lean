import CryptPad.ChainPad

/-!
# OnlyOffice / Euro-Office 3-Layer Protocol Verification (`CryptPad.OnlyOffice`)

Formalizes `www/common/onlyoffice/inner.js`, `main.js`, `src/worker/modules/onlyoffice.js`,
and `www/common/outer/x2t.js`:
- Three-layer storage model:
  1. Index ChainPad channel (`version`, `hashes : Map Nat CheckpointRef`, `activeIds`, `saveLock`).
  2. Encrypted `/blob/` snapshots containing compiled `Editor.bin` files.
  3. Per-checkpoint real-time delta channel (`rtChannel`) carrying encrypted `sdkjs` live deltas.
- `x2t` conversion contract (`Editor.bin` ↔ `.docx` / `.xlsx` / `.pptx`).
- Machine-checked safety theorems:
  1. `stale_read_detected`: reading when `rtDeltas ≠ []` ALWAYS returns `.staleSnapshot`
     (never silently claims the snapshot is fresh).
  2. `office_write_blocked_during_active_session`: headless writes are rejected whenever
     `saveLock ≠ none`, `activeIds ≠ []`, or `rtDeltas ≠ []`.
  3. `headless_office_write_preserves_history`: a valid headless write strictly increments
     the latest checkpoint index, keeps every prior checkpoint intact, binds a fresh empty
     `rtChannel`, and advances the underlying ChainPad index head safely.
-/

namespace CryptPad.OnlyOffice

open CryptPad.ChainPad

/-- Supported Office app flavors (`src/common/pad-types.js`). -/
inductive OfficeAppType where
  | doc           -- .docx <-> Editor.bin
  | sheet         -- .xlsx <-> Editor.bin
  | presentation  -- .pptx <-> Editor.bin
  deriving DecidableEq, Repr

/-- Underlying engine lineage (`www/common/onlyoffice/README.md`). -/
inductive OfficeEngine where
  | onlyOffice  -- version < 9
  | euroOffice  -- version >= 9
  deriving DecidableEq, Repr

def engineForVersion (version : Nat) : OfficeEngine :=
  if version < 9 then .onlyOffice else .euroOffice

/-- One entry in `content.hashes[idx]` (`www/common/onlyoffice/inner.js:585`). -/
structure CheckpointRef where
  index : Nat
  blobUrl : String       -- `/file/#/2/file/<key>/` pointing to encrypted `Editor.bin`
  rtChannel : String     -- 32-char hex Netflux channel for live `sdkjs` deltas
  version : Nat
  deriving DecidableEq, Repr

/-- Complete 3-layer state of an Office pad. -/
structure OfficePadState where
  appType : OfficeAppType
  version : Nat
  checkpoints : List CheckpointRef   -- ordered by strictly increasing `index`
  activeIds : List String            -- `content.ids` live browser tabs
  saveLock : Option Nat              -- `content.saveLock` active checkpoint writer
  rtDeltas : List String             -- encrypted `sdkjs` messages in latest `rtChannel`
  indexChainHead : HashHex           -- ChainPad head hash of the index channel
  deriving DecidableEq, Repr

/-- Latest checkpoint in `st.checkpoints` (if any). -/
def latestCheckpoint (st : OfficePadState) : Option CheckpointRef :=
  st.checkpoints.getLast?

/-- Result of a headless read (`x2t` conversion of latest `Editor.bin`). -/
inductive OfficeReadResult where
  | freshSnapshot (cp : CheckpointRef)
  | staleSnapshot (cp : CheckpointRef) (uncompactedDeltaCount : Nat)
  | emptyPad
  deriving DecidableEq, Repr

/--
Headless read procedure: inspects `latestCheckpoint` and checks whether `st.rtDeltas`
contains uncompacted live `sdkjs` edits.
-/
def readOfficeDoc (st : OfficePadState) : OfficeReadResult :=
  match latestCheckpoint st with
  | none => .emptyPad
  | some cp =>
      if st.rtDeltas.isEmpty then .freshSnapshot cp
      else .staleSnapshot cp st.rtDeltas.length

/-- Safety predicate required before a headless agent may commit a new `Editor.bin` checkpoint. -/
def canHeadlessWrite (st : OfficePadState) (expectedHead : HashHex) : Bool :=
  st.saveLock.isNone &&
  st.activeIds.isEmpty &&
  st.rtDeltas.isEmpty &&
  st.indexChainHead == expectedHead

/-- Outcome of a headless `x2t` checkpoint write. -/
inductive OfficeWriteResult where
  | committed (newState : OfficePadState) (newCp : CheckpointRef)
  | errLocked
  | errActiveEditors
  | errUncompactedDeltas
  | errStaleIndexHead
  deriving DecidableEq, Repr

/--
Headless Office write transition:
1. Check `saveLock = none`, `activeIds = []`, `rtDeltas = []`, and `indexChainHead == expectedHead`.
2. Append `CheckpointRef` at `nextIndex = lastIndex + 1` with `newBlobUrl` and fresh `newRtChannel`.
3. Reset `rtDeltas := []` (pointing at the fresh empty `newRtChannel`) and advance `indexChainHead`.
-/
def writeOfficeDoc (st : OfficePadState) (expectedHead newHead : HashHex)
    (newBlobUrl newRtChannel : String) : OfficeWriteResult :=
  if st.saveLock.isSome then .errLocked
  else if !st.activeIds.isEmpty then .errActiveEditors
  else if !st.rtDeltas.isEmpty then .errUncompactedDeltas
  else if st.indexChainHead != expectedHead then .errStaleIndexHead
  else
    let nextIdx := match latestCheckpoint st with
      | none => 1
      | some cp => cp.index + 1
    let newCp : CheckpointRef :=
      { index := nextIdx
        blobUrl := newBlobUrl
        rtChannel := newRtChannel
        version := st.version }
    let nextState : OfficePadState :=
      { st with
          checkpoints := st.checkpoints ++ [newCp]
          rtDeltas := []
          indexChainHead := newHead }
    .committed nextState newCp

/-! ### OnlyOffice Safety Theorems -/

/--
**Theorem 1 (Stale Read Detection):**
Whenever uncompacted `sdkjs` deltas exist (`st.rtDeltas ≠ []`) on a non-empty pad,
`readOfficeDoc` MUST return `.staleSnapshot` with the exact delta count.
-/
theorem stale_read_detected (st : OfficePadState) (cp : CheckpointRef)
    (hLast : latestCheckpoint st = some cp) (hDeltas : st.rtDeltas ≠ []) :
    readOfficeDoc st = .staleSnapshot cp st.rtDeltas.length := by
  unfold readOfficeDoc
  rw [hLast]
  have hEmpty : st.rtDeltas.isEmpty = false := by
    cases hd : st.rtDeltas with
    | nil => exact absurd hd hDeltas
    | cons _ _ => rfl
  simp [hEmpty]

/--
**Theorem 2 (No Silent Overwrite of Live Edits):**
If `st.saveLock ≠ none`, `st.activeIds ≠ []`, `st.rtDeltas ≠ []`, or `st.indexChainHead ≠ expectedHead`,
then `writeOfficeDoc` never returns `.committed`.
-/
theorem office_write_blocked_during_active_session (st : OfficePadState)
    (expectedHead newHead : HashHex) (newBlobUrl newRtChannel : String)
    (hBlocked : st.saveLock.isSome = true ∨
                st.activeIds.isEmpty = false ∨
                st.rtDeltas.isEmpty = false ∨
                st.indexChainHead ≠ expectedHead) :
    ∀ s cp, writeOfficeDoc st expectedHead newHead newBlobUrl newRtChannel ≠ .committed s cp := by
  intro s cp
  unfold writeOfficeDoc
  rcases hBlocked with hLock | hAct | hDelta | hHead
  · simp [hLock]
  · by_cases hl : st.saveLock.isSome = true
    · simp [hl]
    · simp [hl, hAct]
  · by_cases hl : st.saveLock.isSome = true
    · simp [hl]
    · by_cases ha : st.activeIds.isEmpty = true
      · simp [hl, ha, hDelta]
      · simp [hl, ha]
  · by_cases hl : st.saveLock.isSome = true
    · simp [hl]
    · by_cases ha : st.activeIds.isEmpty = true
      · by_cases hd : st.rtDeltas.isEmpty = true
        · have hne : (st.indexChainHead != expectedHead) = true := bne_iff_ne.mpr hHead
          simp [hl, ha, hd, hne]
        · simp [hl, ha, hd]
      · simp [hl, ha]

/--
**Theorem 3 (Headless Office Write Preserves History & Advances Snapshot Cleanly):**
When `canHeadlessWrite st expectedHead = true`, `writeOfficeDoc` commits a new checkpoint
whose index strictly increases over the prior checkpoint, preserves every previous
checkpoint in `st.checkpoints`, and leaves the new pad state with zero uncompacted deltas.
-/
theorem headless_office_write_preserves_history (st : OfficePadState)
    (expectedHead newHead : HashHex) (newBlobUrl newRtChannel : String)
    (hCan : canHeadlessWrite st expectedHead = true) :
    ∃ nextState newCp,
      writeOfficeDoc st expectedHead newHead newBlobUrl newRtChannel = .committed nextState newCp ∧
      (∀ oldCp, oldCp ∈ st.checkpoints → oldCp ∈ nextState.checkpoints) ∧
      latestCheckpoint nextState = some newCp ∧
      nextState.rtDeltas = [] ∧
      nextState.indexChainHead = newHead ∧
      (∀ prevCp, latestCheckpoint st = some prevCp → newCp.index = prevCp.index + 1) := by
  unfold canHeadlessWrite at hCan
  simp only [Bool.and_eq_true] at hCan
  rcases hCan with ⟨⟨⟨hLockNone, hActEmpty⟩, hDeltaEmpty⟩, hHeadEq⟩
  have hLockSome : st.saveLock.isSome = false := by
    cases hl : st.saveLock <;> simp_all
  have hHeadNe : (st.indexChainHead != expectedHead) = false := by
    have heq : st.indexChainHead = expectedHead := eq_of_beq hHeadEq
    simp [heq]
  unfold writeOfficeDoc
  simp only [hLockSome, Bool.false_eq_true, ↓reduceIte, hActEmpty, Bool.not_true,
             hDeltaEmpty, hHeadNe]
  refine ⟨_, _, rfl, ?_, ?_, rfl, rfl, ?_⟩
  · intro oldCp hold
    exact List.mem_append_left _ hold
  · simp [latestCheckpoint]
  · intro prevCp hprev
    simp [hprev]

end CryptPad.OnlyOffice
