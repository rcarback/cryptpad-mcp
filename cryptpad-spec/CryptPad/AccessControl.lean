/-!
# CryptPad Access Control, Ownership & Server Validation (`CryptPad.AccessControl`)

Formalizes `www/common/inner/access.js` and CryptPad server-side channel enforcement:
- Channel metadata: `owners`, `pendingOwners`, `allowed`, `restricted`, `validateKey`,
  and lifecycle (`active`, `deleted`, `expired`).
- Server-enforced actions: `join`, `broadcastEdit`, `addOwner`, `removeOwner`,
  `setRestricted`, `setAllowed`, `deleteChannel`.
- Machine-checked theorems:
  1. `restricted_denies_unlisted_peer`: when `restricted = true`, any peer whose `edPublic`
     is neither in `owners` nor in `allowed` is rejected with `ERESTRICTED`.
  2. `non_owner_cannot_mutate_acl_or_delete`: a non-owner cannot add/remove owners,
     change the allowlist, toggle `restricted`, or delete the channel.
  3. `terminal_channel_rejects_edits`: `deleted` or `expired` channels reject all edits.
  4. `owner_cannot_forge_edit_without_pad_signKey`: server ownership (`edPublic ∈ owners`)
     is strictly separate from cryptographic pad write authority (`validateKey`).
-/

namespace CryptPad.AccessControl

abbrev EdPublic := String

/-- Lifecycle state of a server-stored channel. -/
inductive ChannelLifecycle where
  | active
  | deleted (reason : String)
  | expired
  deriving DecidableEq, Repr

/-- Server-side metadata for a CryptPad channel. -/
structure ChannelMeta where
  channelId : String
  validateKey : Option EdPublic    -- Ed25519 pubkey verifying pad message signatures
  owners : List EdPublic           -- Ed25519 pubkeys of channel owners
  pendingOwners : List EdPublic    -- invited owners awaiting acceptance
  allowed : List EdPublic          -- explicit allowlist when `restricted = true`
  restricted : Bool                -- if true, only `owners ∪ allowed` may join
  lifecycle : ChannelLifecycle
  deriving DecidableEq, Repr

/-- Authenticated caller identity on a server request. -/
structure Caller where
  edPublic : Option EdPublic       -- authenticated user Ed25519 pubkey (if logged in)
  deriving DecidableEq, Repr

/-- Check whether `caller` is an active owner of `cm`. -/
def isOwner (cm : ChannelMeta) (c : Caller) : Bool :=
  match c.edPublic with
  | some pk => cm.owners.contains pk
  | none => false

/-- Check whether `caller` is permitted to join `cm` (`access.js` allowlist semantics). -/
def canJoin (cm : ChannelMeta) (c : Caller) : Bool :=
  if !cm.restricted then true
  else
    match c.edPublic with
    | some pk => cm.owners.contains pk || cm.allowed.contains pk
    | none => false

/-- Server-side validation of an incoming channel broadcast. -/
inductive BroadcastResult where
  | accepted
  | errDeleted (reason : String)
  | errExpired
  | errRestricted
  | errInvalidSignature
  deriving DecidableEq, Repr

/--
Validate a channel broadcast from `caller` where `sigValidForValidateKey` holds
iff the message carries a valid Ed25519 signature verifiable under `cm.validateKey`.
-/
def validateBroadcast (cm : ChannelMeta) (caller : Caller) (sigValidForValidateKey : Bool) :
    BroadcastResult :=
  match cm.lifecycle with
  | .deleted reason => .errDeleted reason
  | .expired => .errExpired
  | .active =>
      if !canJoin cm caller then .errRestricted
      else
        match cm.validateKey with
        | some _ => if sigValidForValidateKey then .accepted else .errInvalidSignature
        | none => .accepted

/-- Administrative ACL / lifecycle commands (`access.js` RPC commands). -/
inductive AdminCommand where
  | addOwner (newOwner : EdPublic)
  | removeOwner (target : EdPublic)
  | setRestricted (flag : Bool)
  | setAllowed (newAllowed : List EdPublic)
  | deleteChannel (reason : String)
  deriving DecidableEq, Repr

inductive AdminResult where
  | ok (newMeta : ChannelMeta)
  | errUnauthorized
  | errInactive
  deriving DecidableEq, Repr

/-- Execute an administrative ACL command on `cm`. -/
def execAdminCommand (cm : ChannelMeta) (caller : Caller) (cmd : AdminCommand) : AdminResult :=
  match cm.lifecycle with
  | .deleted _ | .expired => .errInactive
  | .active =>
      if !isOwner cm caller then .errUnauthorized
      else
        match cmd with
        | .addOwner pk =>
            .ok { cm with pendingOwners := if cm.pendingOwners.contains pk then cm.pendingOwners else cm.pendingOwners ++ [pk] }
        | .removeOwner pk =>
            .ok { cm with owners := cm.owners.filter (· != pk) }
        | .setRestricted flag =>
            .ok { cm with restricted := flag }
        | .setAllowed list =>
            .ok { cm with allowed := list }
        | .deleteChannel reason =>
            .ok { cm with lifecycle := .deleted reason }

/-! ### Access-Control Safety Theorems -/

/--
**Theorem 1 (Allowlist Enforcement / `ERESTRICTED`):**
When `cm.restricted = true`, any caller whose `edPublic` is neither in `owners` nor
in `allowed` (including anonymous callers) is denied join access and receives
`BroadcastResult.errRestricted` on any active channel.
-/
theorem restricted_denies_unlisted_peer (cm : ChannelMeta) (caller : Caller)
    (hAct : cm.lifecycle = .active)
    (hRestr : cm.restricted = true)
    (hNotListed : ∀ pk, caller.edPublic = some pk →
      cm.owners.contains pk = false ∧ cm.allowed.contains pk = false)
    (sigOk : Bool) :
    canJoin cm caller = false ∧
    validateBroadcast cm caller sigOk = .errRestricted := by
  have hcj : canJoin cm caller = false := by
    unfold canJoin
    cases hpk : caller.edPublic with
    | none => simp [hRestr]
    | some pk =>
        have ⟨ho, ha⟩ := hNotListed pk hpk
        simp only [hRestr, ho, ha, Bool.not_true, Bool.false_eq_true, ↓reduceIte, Bool.or_self]
  exact ⟨hcj, by simp [validateBroadcast, hAct, hcj]⟩

/--
**Theorem 2 (No Non-Owner ACL Mutation or Deletion):**
For any active channel, any caller with `isOwner cm caller = false` receives
`AdminResult.errUnauthorized` for every `AdminCommand`.
-/
theorem non_owner_cannot_mutate_acl_or_delete (cm : ChannelMeta) (caller : Caller)
    (cmd : AdminCommand) (hAct : cm.lifecycle = .active)
    (hNotOwner : isOwner cm caller = false) :
    execAdminCommand cm caller cmd = .errUnauthorized := by
  simp [execAdminCommand, hAct, hNotOwner]

/--
**Theorem 3 (Terminal Channels Reject All Edits):**
Once a channel is `deleted` or `expired`, `validateBroadcast` never returns `.accepted`.
-/
theorem terminal_channel_rejects_edits (cm : ChannelMeta) (caller : Caller) (sigOk : Bool)
    (hTerm : cm.lifecycle ≠ .active) :
    validateBroadcast cm caller sigOk ≠ .accepted := by
  cases hlc : cm.lifecycle with
  | active => exact absurd hlc hTerm
  | deleted r => simp [validateBroadcast, hlc]
  | expired => simp [validateBroadcast, hlc]

/--
**Theorem 4 (Separation of Server Ownership and Cryptographic Write Authority):**
Even an authenticated channel owner (`isOwner cm caller = true`) CANNOT get a pad
broadcast accepted on a validateKey-protected channel without producing a valid Ed25519
signature under the pad's `signKey` (`sigValidForValidateKey = false`).
-/
theorem owner_cannot_forge_edit_without_pad_signKey (cm : ChannelMeta) (caller : Caller)
    (vk : EdPublic) (hAct : cm.lifecycle = .active)
    (hVk : cm.validateKey = some vk) (hJoin : canJoin cm caller = true) :
    validateBroadcast cm caller false = .errInvalidSignature := by
  simp [validateBroadcast, hAct, hJoin, hVk]

end CryptPad.AccessControl
