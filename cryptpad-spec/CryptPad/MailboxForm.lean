import CryptPad.Crypto

/-!
# Mailboxes and Forms Specification (`CryptPad.MailboxForm`)

Formalizes `chainpad-crypto/crypto.js` (`Crypto.Mailbox`), `src/worker/modules/mailbox.js`,
`src/common/common-hash.js` (`Hash.getFormData`), and `src/worker/components/form.js`:
- Double-ephemeral Mailbox encryption (`sealSecretLetter` / `openSecretLetter`).
- Form role separation:
  - Schema editor (`editSeed`) derives `signKey` and `formPrivate` / `formPublic`.
  - Auditor (`auditorKey = formPrivate`) decrypts responses without schema-edit rights.
  - Respondent (`viewSeed`) derives `secondarySignKey` to sign responses without
    being able to edit the schema OR decrypt other respondents' answers.
- Form response ingestion (`form.js`): `cantEdit` write-once guard and `checkAnonProof`.
- Machine-checked theorems:
  1. `mailbox_confidential_to_outsider`: an observer without `recSec`, `authSec`,
     or `ephSec` cannot decrypt a sealed mailbox letter.
  2. `form_respondent_cannot_edit_or_read_responses`: a respondent holding `viewSeed`
     cannot derive either the form schema `signKey` OR `formPrivate`.
  3. `form_cantEdit_preserves_original`: `cantEdit = true` prevents overwriting an
     existing `(senderCurve, uid)` response.
  4. `form_anon_replacement_requires_valid_proof`: invalid `_proof` never deletes an
     anonymous response.
-/

namespace CryptPad.MailboxForm

open CryptPad.Crypto

/--
Double-ephemeral Mailbox envelope (`Crypto.Mailbox.sealSecretLetter`, `crypto.js:490`).
-/
def sealSecretLetter (plain nInner nOuter recipientPub authorSec ephSec : Term)
    (signingKey : Option Term) : Term :=
  let inner := Term.naclBox plain nInner recipientPub authorSec
  let outer := Term.naclBox inner nOuter recipientPub ephSec
  match signingKey with
  | none => outer
  | some sk => Term.edSign outer sk

/-- Inductive secrecy predicate for double-ephemeral Mailbox envelopes. -/
inductive MailboxOpaque (secret recSec authSec ephSec : Term) : Term → Prop where
  | raw {l bs} :
      Term.raw l bs ≠ secret → Term.raw l bs ≠ recSec →
      Term.raw l bs ≠ authSec → Term.raw l bs ≠ ephSec →
      MailboxOpaque secret recSec authSec ephSec (.raw l bs)
  | concat {a b} :
      MailboxOpaque secret recSec authSec ephSec a →
      MailboxOpaque secret recSec authSec ephSec b →
      MailboxOpaque secret recSec authSec ephSec (.concat a b)
  | sha512 {a} :
      MailboxOpaque secret recSec authSec ephSec a →
      MailboxOpaque secret recSec authSec ephSec (.sha512 a)
  | slice {a s l} :
      MailboxOpaque secret recSec authSec ephSec a →
      MailboxOpaque secret recSec authSec ephSec (.slice a s l)
  | ed25519Pub {a} : MailboxOpaque secret recSec authSec ephSec (.ed25519Pub a)
  | ed25519Sec {a} :
      MailboxOpaque secret recSec authSec ephSec a →
      MailboxOpaque secret recSec authSec ephSec (.ed25519Sec a)
  | x25519Pub {a} : MailboxOpaque secret recSec authSec ephSec (.x25519Pub a)
  | x25519Shared {a b} :
      MailboxOpaque secret recSec authSec ephSec a →
      MailboxOpaque secret recSec authSec ephSec b →
      MailboxOpaque secret recSec authSec ephSec (.x25519Shared a b)
  | scrypt192 {a b} :
      MailboxOpaque secret recSec authSec ephSec a →
      MailboxOpaque secret recSec authSec ephSec b →
      MailboxOpaque secret recSec authSec ephSec (.scrypt192 a b)
  | secretbox {m n k} :
      MailboxOpaque secret recSec authSec ephSec m →
      MailboxOpaque secret recSec authSec ephSec n →
      MailboxOpaque secret recSec authSec ephSec k →
      MailboxOpaque secret recSec authSec ephSec (.secretbox m n k)
  | edSign {m sk} :
      MailboxOpaque secret recSec authSec ephSec m →
      MailboxOpaque secret recSec authSec ephSec (.edSign m sk)
  | naclBoxSealed {m n sk} :
      (sk = ephSec ∨ sk = authSec) →
      MailboxOpaque secret recSec authSec ephSec n →
      MailboxOpaque secret recSec authSec ephSec (.naclBox m n (.x25519Pub recSec) sk)
  | naclBoxOpenable {m n pk sk} :
      MailboxOpaque secret recSec authSec ephSec m →
      MailboxOpaque secret recSec authSec ephSec n →
      MailboxOpaque secret recSec authSec ephSec pk →
      MailboxOpaque secret recSec authSec ephSec sk →
      MailboxOpaque secret recSec authSec ephSec (.naclBox m n pk sk)

/--
**Theorem 1 (Mailbox Confidentiality & Outsider Unlinkability):**
An observer whose knowledge `K` satisfies `MailboxOpaque` (which explicitly includes
`sealSecretLetter secret n1 n2 (x25519Pub recSec) authSec ephSec sigKey`, nonces,
and public keys) CANNOT recover `secret`.
-/
theorem mailbox_confidential_to_outsider
    (sLbl rLbl aLbl eLbl : String) (sBs rBs aBs eBs : Bytes)
    (K : Term → Prop)
    (hK : ∀ t, K t →
      MailboxOpaque (Term.raw sLbl sBs) (Term.raw rLbl rBs)
                    (Term.raw aLbl aBs) (Term.raw eLbl eBs) t) :
    ¬ Derives K (Term.raw sLbl sBs) := by
  intro hd
  have hOp : MailboxOpaque (Term.raw sLbl sBs) (Term.raw rLbl rBs)
                           (Term.raw aLbl aBs) (Term.raw eLbl eBs) (Term.raw sLbl sBs) := by
    apply derives_invariant
      (P := MailboxOpaque (Term.raw sLbl sBs) (Term.raw rLbl rBs)
                          (Term.raw aLbl aBs) (Term.raw eLbl eBs)) hK
    · intro _ _ ha hb; exact MailboxOpaque.concat ha hb
    · intro _ ha; exact MailboxOpaque.sha512 ha
    · intro _ _ _ ha; exact MailboxOpaque.slice ha
    · intro _ _; exact MailboxOpaque.ed25519Pub
    · intro _ ha; exact MailboxOpaque.ed25519Sec ha
    · intro _ _; exact MailboxOpaque.x25519Pub
    · intro _ _ ha hb; exact MailboxOpaque.x25519Shared ha hb
    · intro _ _ ha hb; exact MailboxOpaque.scrypt192 ha hb
    · intro _ _ _ hm hn hk; exact MailboxOpaque.secretbox hm hn hk
    · intro _ _ _ hc _ _; cases hc with | secretbox hm _ _ => exact hm
    · intro _ _ hm _; exact MailboxOpaque.edSign hm
    · intro _ _ hc; cases hc with | edSign hm => exact hm
    · intro _ _ _ _ hm hn hp hs; exact MailboxOpaque.naclBoxOpenable hm hn hp hs
    · intro _ _ _ _ hc _ hms
      cases hc with
      | naclBoxSealed _ _ =>
          cases hms with | raw _ hne _ _ => exact absurd rfl hne
      | naclBoxOpenable hm _ _ _ => exact hm
    · intro _ _ _ _ hc _ _ hms
      cases hc with
      | naclBoxSealed hsk _ =>
          rcases hsk with rfl | rfl
          · cases hms with | raw _ _ _ hne => exact absurd rfl hne
          · cases hms with | raw _ _ hne _ => exact absurd rfl hne
      | naclBoxOpenable hm _ _ _ => exact hm
    · exact hd
  cases hOp with | raw hne _ _ _ => exact hne rfl

/-! ### Form Key Derivation & Response Submission Rules (`common-hash.js`, `form.js`) -/

/-- Derived Form response encryption keys (`Hash.getFormData`). -/
structure FormKeys where
  editKeys : EditKeys
  formPrivate : Term
  formPublic : Term
  deriving DecidableEq, Repr

/-- Exact `Hash.getFormData` derivation (`common-hash.js:651`). -/
def deriveFormKeys (editSeed : Term) (pw : Option Term) : FormKeys :=
  let ek := deriveEdit2 editSeed pw
  let priv := ek.secondaryKey
  { editKeys := ek
    formPrivate := priv
    formPublic := Term.x25519Pub priv }

/--
**Theorem 2 (Form Respondent Privilege Isolation):**
A form respondent holding `viewSeed` (and thus `secondarySignKey` to sign responses)
and `formPublic` (all `EditSecretFree`) CANNOT derive either:
1. the form schema's `signKey` (cannot tamper with form questions), or
2. `formPrivate` (cannot decrypt other respondents' answers).
-/
theorem form_respondent_cannot_edit_or_read_responses
    (lbl : String) (bs : Bytes) (pw : Option Term)
    (K : Term → Prop)
    (hK : ∀ t, K t → EditSecretFree (Term.raw lbl bs) pw t) :
    let fk := deriveFormKeys (Term.raw lbl bs) pw
    ¬ Derives K fk.editKeys.signKey ∧ ¬ Derives K fk.formPrivate := by
  constructor
  · exact view_holder_cannot_derive_signKey lbl bs pw K hK
  · intro hd
    have hFree := derives_preserves_editSecretFree lbl bs pw K hK hd
    dsimp [deriveFormKeys, deriveEdit2] at hFree
    cases pw <;> (
      cases hFree with
      | slice _ hSha =>
          cases hSha with
          | sha512 _ hSign =>
              cases hSign with
              | ed25519Sec hne _ => exact hne rfl)

/-- Stored form response entry (`src/worker/components/form.js:93`). -/
structure FormResponse where
  senderCurve : String
  uid : String
  payload : String
  msgHash : String
  deriving DecidableEq, Repr

/-- Incoming form submission with optional anonymous-upgrade proof (`_proof`). -/
structure IncomingSubmission where
  senderCurve : String
  uid : String
  payload : String
  msgHash : String
  anonProofKey : Option String
  anonProofValid : Bool
  deriving DecidableEq, Repr

/-- Lookup helper for `(senderCurve, uid)` in a form response table. -/
def findResponse (rs : List FormResponse) (sender uid : String) : Option FormResponse :=
  rs.find? fun r => r.senderCurve == sender && r.uid == uid

/-- Exact `form.js:71-98` response ingestion transition. -/
def ingestResponse (cantEdit : Bool) (rs : List FormResponse) (sub : IncomingSubmission) :
    List FormResponse :=
  let afterAnonDelete :=
    match sub.anonProofKey with
    | some anonKey =>
        if sub.anonProofValid then
          rs.filter fun r => !(r.senderCurve == anonKey && r.uid == sub.uid)
        else rs
    | none => rs
  if cantEdit && (findResponse afterAnonDelete sub.senderCurve sub.uid).isSome then
    afterAnonDelete
  else
    let withoutOld := afterAnonDelete.filter fun r =>
      !(r.senderCurve == sub.senderCurve && r.uid == sub.uid)
    withoutOld ++ [{ senderCurve := sub.senderCurve, uid := sub.uid,
                     payload := sub.payload, msgHash := sub.msgHash }]

/--
**Theorem 3 (`cantEdit` Write-Once Invariant):**
When `cantEdit = true` and a submission has no anonymous replacement proof, an existing
response for `(senderCurve, uid)` is never overwritten.
-/
theorem form_cantEdit_preserves_original (rs : List FormResponse) (sub : IncomingSubmission)
    (hNoAnon : sub.anonProofKey = none)
    (hExists : (findResponse rs sub.senderCurve sub.uid).isSome = true) :
    ingestResponse true rs sub = rs := by
  simp [ingestResponse, hNoAnon, hExists]

/--
**Theorem 4 (Anonymous Replacement Requires Valid Proof):**
If `sub.anonProofValid = false`, an anonymous response under `anonKey` is never deleted
during ingestion (assuming `anonKey ≠ sub.senderCurve`).
-/
theorem form_anon_replacement_requires_valid_proof (rs : List FormResponse) (sub : IncomingSubmission)
    (anonKey : String) (hInvalid : sub.anonProofValid = false)
    (hDiff : anonKey ≠ sub.senderCurve)
    (r : FormResponse) (hr : r ∈ rs) (hIsAnon : r.senderCurve = anonKey) :
    r ∈ ingestResponse false rs sub := by
  unfold ingestResponse
  cases hKey : sub.anonProofKey <;> simp [hInvalid]
  all_goals
    exact Or.inl ⟨hr, Or.inl (by rw [hIsAnon]; exact hDiff)⟩

end CryptPad.MailboxForm
