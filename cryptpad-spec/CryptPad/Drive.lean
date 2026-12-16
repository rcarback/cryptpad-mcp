import CryptPad.Crypto

/-!
# CryptDrive, Shared Folders, and Teams (`CryptPad.Drive`)

Formalizes `src/common/user-object.js`, `src/worker/components/sharedfolder.js`,
`src/worker/modules/team.js`, and `chainpad-crypto/crypto.js` (`Crypto.Team`):
- CryptDrive structure (`filesData`, `root`, `trash`, `template`, `sharedFolders`)
  and `href` / `roHref` capability resolution.
- Shared Folder non-recursiveness invariant (`sharedFolder` drives cannot embed
  nested shared folders).
- Team key hierarchy (`deriveGuestKeys`, `deriveMemberKeys`) and double-encrypted
  author-authenticated team messages (`encryptForTeam`).
- Machine-checked theorems:
  1. `shared_folder_non_recursive`: nested shared folders are rejected inside shared folders.
  2. `readonly_drive_falls_back_to_roHref`: read-only drive viewers fall back to `roHref`.
  3. `team_guest_matches_member_keys`: guest and member derivations agree on `channel`,
     `teamCurvePublic`, and `teamCurvePrivate`.
  4. `team_guest_cannot_derive_signing_key`: a read-only team guest holding `seed2`
     cannot derive `teamEdPrivate` to forge team messages.
-/

namespace CryptPad.Drive

open CryptPad.Crypto

/-- Single entry in CryptDrive `filesData` (`src/common/user-object.js`). -/
structure DriveEntry where
  channel : String
  href : Option String
  roHref : Option String
  title : String
  owners : List String
  deriving DecidableEq, Repr

/-- CryptDrive document state (`user-object.js`). -/
structure DriveState where
  isSharedFolder : Bool
  filesData : List (Nat × DriveEntry)
  sharedFolders : List (Nat × DriveEntry)
  deriving DecidableEq, Repr

/-- `UserObject.isSharedFolder`: nested shared folders are explicitly forbidden. -/
def isSharedFolderRef (d : DriveState) (id : Nat) : Bool :=
  if d.isSharedFolder then false
  else d.sharedFolders.any (fun p => p.1 == id)

/--
**Theorem 1 (Shared Folder Non-Recursiveness):**
Inside a shared folder (`d.isSharedFolder = true`), no entry can ever resolve as a
nested shared folder.
-/
theorem shared_folder_non_recursive (d : DriveState) (h : d.isSharedFolder = true) (id : Nat) :
    isSharedFolderRef d id = false := by
  simp [isSharedFolderRef, h]

/--
`UserObject.getHref` resolution:
- If `href` contains `#`, it is unencrypted and returned directly.
- Otherwise, if a drive `decrypt` capability is present and succeeds, return decrypted `href`.
- Otherwise, fall back to read-only `roHref`.
-/
def resolveHref (entry : DriveEntry) (decrypt : Option (String → Option String)) : Option String :=
  match entry.href with
  | some h =>
      if h.contains '#' then some h
      else
        match decrypt with
        | some dec =>
            match dec h with
            | some plain => if plain.contains '#' then some plain else entry.roHref
            | none => entry.roHref
        | none => entry.roHref
  | none => entry.roHref

/-- A read-only viewer (`decrypt = none`) with an encrypted `href` always receives `roHref`. -/
theorem readonly_drive_falls_back_to_roHref (entry : DriveEntry) (encHref : String)
    (hhref : entry.href = some encHref) (hnoHash : encHref.contains '#' = false) :
    resolveHref entry none = entry.roHref := by
  simp [resolveHref, hhref, hnoHash]

/-! ### CryptPad Team Key Hierarchy (`chainpad-crypto/crypto.js` `Crypto.Team`) -/

/-- Guest (read-only) keys derived from `seed2` (`Team.deriveGuestKeys`). -/
structure TeamGuestKeys where
  seed2 : Term
  channel : Term
  teamCurvePrivate : Term
  teamCurvePublic : Term
  deriving DecidableEq, Repr

/-- Member (read-write) keys derived from `seed1` (`Team.deriveMemberKeys`). -/
structure TeamMemberKeys where
  seed1 : Term
  guest : TeamGuestKeys
  teamEdPrivate : Term
  teamEdPublic : Term
  deriving DecidableEq, Repr

/-- Exact `u8_deriveGuestKeys(seed2)` from `chainpad-crypto/crypto.js:763`. -/
def deriveTeamGuest (seed2 : Term) : TeamGuestKeys :=
  let h := Term.sha512 seed2
  let curveSec := Term.slice h 0 32
  let rest := Term.slice h 32 32
  { seed2 := seed2
    channel := Term.slice rest 0 16
    teamCurvePrivate := curveSec
    teamCurvePublic := Term.x25519Pub curveSec }

/-- Exact `Team.deriveMemberKeys(seed1)` from `chainpad-crypto/crypto.js:786`. -/
def deriveTeamMember (seed1 : Term) : TeamMemberKeys :=
  let h := Term.sha512 seed1
  let edSeed := Term.slice h 0 32
  let seed2 := Term.slice h 32 32
  { seed1 := seed1
    guest := deriveTeamGuest seed2
    teamEdPrivate := Term.ed25519Sec edSeed
    teamEdPublic := Term.ed25519Pub edSeed }

/--
Double-encrypted, Ed25519-signed team message (`encryptForTeam` in `crypto.js:655`).
-/
def encryptForTeam (plain nInner nOuter authorCurveSec ephSec : Term) (mk : TeamMemberKeys) : Term :=
  let inner := Term.naclBox plain nInner mk.guest.teamCurvePublic authorCurveSec
  let outer := Term.naclBox inner nOuter mk.guest.teamCurvePublic ephSec
  Term.edSign outer mk.teamEdPrivate

/--
**Theorem 2 (Team Guest/Member Key Agreement):**
A guest given `mk.guest.seed2` derives the exact same `channel`, `teamCurvePrivate`,
and `teamCurvePublic` as a full team member.
-/
theorem team_guest_matches_member_keys (seed1 : Term) :
    let mk := deriveTeamMember seed1
    let gk := deriveTeamGuest mk.guest.seed2
    gk.channel = mk.guest.channel ∧
    gk.teamCurvePrivate = mk.guest.teamCurvePrivate ∧
    gk.teamCurvePublic = mk.guest.teamCurvePublic := by
  simp [deriveTeamMember, deriveTeamGuest]

/-- Inductive safety predicate: `seed2`, `teamEdPublic`, and signed messages are allowed,
    while `seed1`, `sha512 seed1`, `edSeed`, and `teamEdPrivate` are excluded. -/
inductive TeamMemberSecretFree (seed1 : Term) : Term → Prop where
  | seed2 : TeamMemberSecretFree seed1 (Term.slice (Term.sha512 seed1) 32 32)
  | raw {l bs} :
      Term.raw l bs ≠ seed1 →
      TeamMemberSecretFree seed1 (.raw l bs)
  | concat {a b} :
      TeamMemberSecretFree seed1 a → TeamMemberSecretFree seed1 b →
      TeamMemberSecretFree seed1 (.concat a b)
  | sha512 {a} :
      a ≠ seed1 → TeamMemberSecretFree seed1 a →
      TeamMemberSecretFree seed1 (.sha512 a)
  | slice {a s l} :
      Term.slice a s l ≠ Term.slice (Term.sha512 seed1) 0 32 →
      TeamMemberSecretFree seed1 a →
      TeamMemberSecretFree seed1 (.slice a s l)
  | ed25519Pub {a} : TeamMemberSecretFree seed1 (.ed25519Pub a)
  | ed25519Sec {a} :
      a ≠ Term.slice (Term.sha512 seed1) 0 32 →
      TeamMemberSecretFree seed1 a →
      TeamMemberSecretFree seed1 (.ed25519Sec a)
  | x25519Pub {a} : TeamMemberSecretFree seed1 a → TeamMemberSecretFree seed1 (.x25519Pub a)
  | x25519Shared {a b} :
      TeamMemberSecretFree seed1 a → TeamMemberSecretFree seed1 b →
      TeamMemberSecretFree seed1 (.x25519Shared a b)
  | scrypt192 {a b} :
      TeamMemberSecretFree seed1 a → TeamMemberSecretFree seed1 b →
      TeamMemberSecretFree seed1 (.scrypt192 a b)
  | secretbox {m n k} :
      TeamMemberSecretFree seed1 m → TeamMemberSecretFree seed1 n → TeamMemberSecretFree seed1 k →
      TeamMemberSecretFree seed1 (.secretbox m n k)
  | edSign {m sk} : TeamMemberSecretFree seed1 m → TeamMemberSecretFree seed1 (.edSign m sk)
  | naclBox {m n pk sk} :
      TeamMemberSecretFree seed1 m → TeamMemberSecretFree seed1 n →
      TeamMemberSecretFree seed1 pk → TeamMemberSecretFree seed1 sk →
      TeamMemberSecretFree seed1 (.naclBox m n pk sk)

/--
**Theorem 3 (Team Guest Non-Forgery):**
A team guest holding `seed2`, `teamEdPublic`, `teamCurvePrivate`, and signed team messages
(all satisfying `TeamMemberSecretFree`) CANNOT derive `teamEdPrivate` to forge team writes.
-/
theorem team_guest_cannot_derive_signing_key
    (lbl : String) (bs : Bytes)
    (K : Term → Prop)
    (hK : ∀ t, K t → TeamMemberSecretFree (Term.raw lbl bs) t) :
    ¬ Derives K (deriveTeamMember (Term.raw lbl bs)).teamEdPrivate := by
  intro hd
  have hFree : TeamMemberSecretFree (Term.raw lbl bs) (deriveTeamMember (Term.raw lbl bs)).teamEdPrivate := by
    apply derives_invariant (P := TeamMemberSecretFree (Term.raw lbl bs)) hK
    · intro _ _ ha hb; exact TeamMemberSecretFree.concat ha hb
    · intro a ha
      apply TeamMemberSecretFree.sha512 _ ha
      intro heq; rw [heq] at ha; cases ha with | raw hne => exact hne rfl
    · intro a s l ha
      apply TeamMemberSecretFree.slice _ ha
      intro heq; injection heq with h _ _; rw [h] at ha; cases ha with | sha512 hne _ => exact hne rfl
    · intro _ _; exact TeamMemberSecretFree.ed25519Pub
    · intro a ha
      apply TeamMemberSecretFree.ed25519Sec _ ha
      intro heq; rw [heq] at ha; cases ha with | slice hne _ => exact hne rfl
    · intro _ ha; exact TeamMemberSecretFree.x25519Pub ha
    · intro _ _ ha hb; exact TeamMemberSecretFree.x25519Shared ha hb
    · intro _ _ ha hb; exact TeamMemberSecretFree.scrypt192 ha hb
    · intro _ _ _ hm hn hk; exact TeamMemberSecretFree.secretbox hm hn hk
    · intro _ _ _ hc _ _; cases hc with | secretbox hm _ _ => exact hm
    · intro _ _ hm _; exact TeamMemberSecretFree.edSign hm
    · intro _ _ hc; cases hc with | edSign hm => exact hm
    · intro _ _ _ _ hm hn hp hs; exact TeamMemberSecretFree.naclBox hm hn hp hs
    · intro _ _ _ _ hc _ _; cases hc with | naclBox hm _ _ _ => exact hm
    · intro _ _ _ _ hc _ _ _; cases hc with | naclBox hm _ _ _ => exact hm
    · exact hd
  cases hFree with | ed25519Sec hne _ => exact hne rfl

end CryptPad.Drive
