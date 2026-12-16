/-!
# CryptPad Symbolic Cryptography & Capability Model (`CryptPad.Crypto`)

Formalizes the zero-knowledge cryptographic architecture of CryptPad:
- Idealized (Dolev-Yao) primitives: `SHA-512`, `XSalsa20-Poly1305` (`secretbox`),
  `Ed25519` signatures, `X25519` (`box`), and `scrypt(N=256, r=1024, p=1, dkLen=192)`.
- Version 2 Pad Edit/View/Password key derivation (`createEditCryptor2`,
  `createViewCryptor2`), Version 2 File key derivation (`createFileCryptor2`),
  and Account Login Block derivation (`allocateBytes`, `Block.genkeys`).
- Machine-checked security theorems (zero `sorry`):
  1. `view_matches_edit_channel_and_key`: view derivation agrees with edit derivation.
  2. `password_domain_separation`: distinct passwords yield distinct channel IDs and keys.
  3. `view_holder_cannot_derive_signKey`: capability attenuation (view-only non-forgery).
  4. `zero_knowledge_server_confidentiality`: a server observing only the signed
     ciphertext, channel ID, nonce, and `validateKey` cannot recover plaintext.
-/

namespace CryptPad.Crypto

abbrev Bytes := List UInt8

/-- Symbolic cryptographic terms (Dolev-Yao algebra for CryptPad). -/
inductive Term where
  | raw (label : String) (bs : Bytes)
  | concat (a b : Term)
  | sha512 (t : Term)
  | slice (t : Term) (start len : Nat)
  | ed25519Pub (seed : Term)
  | ed25519Sec (seed : Term)
  | x25519Pub (sec : Term)
  | x25519Shared (pub sec : Term)
  | scrypt192 (password salt : Term)
  | secretbox (plaintext nonce key : Term)
  | edSign (msg secKey : Term)
  | naclBox (plaintext nonce theirPub mySec : Term)
  deriving DecidableEq, Repr

/-- Cryptographic knowledge closure: what an attacker can derive from knowledge set `K`. -/
inductive Derives (K : Term → Prop) : Term → Prop where
  | known {t} : K t → Derives K t
  | concat {a b} : Derives K a → Derives K b → Derives K (.concat a b)
  | sha512 {t} : Derives K t → Derives K (.sha512 t)
  | slice {t s l} : Derives K t → Derives K (.slice t s l)
  | ed25519Pub {s} : Derives K s → Derives K (.ed25519Pub s)
  | ed25519Sec {s} : Derives K s → Derives K (.ed25519Sec s)
  | x25519Pub {s} : Derives K s → Derives K (.x25519Pub s)
  | x25519Shared {p s} : Derives K p → Derives K s → Derives K (.x25519Shared p s)
  | scrypt192 {pw salt} : Derives K pw → Derives K salt → Derives K (.scrypt192 pw salt)
  | secretboxEnc {m n k} :
      Derives K m → Derives K n → Derives K k → Derives K (.secretbox m n k)
  | secretboxOpen {m n k} :
      Derives K (.secretbox m n k) → Derives K n → Derives K k → Derives K m
  | edSign {m sk} :
      Derives K m → Derives K (.ed25519Sec sk) → Derives K (.edSign m (.ed25519Sec sk))
  | edStripSig {m sk} :
      Derives K (.edSign m sk) → Derives K m
  | naclBoxEnc {m n pk sk} :
      Derives K m → Derives K n → Derives K pk → Derives K sk →
      Derives K (.naclBox m n pk sk)
  | naclBoxOpenRecipient {m n mySec theirSec} :
      Derives K (.naclBox m n (.x25519Pub mySec) theirSec) →
      Derives K n → Derives K mySec → Derives K m
  | naclBoxOpenSender {m n theirPub mySec} :
      Derives K (.naclBox m n theirPub mySec) →
      Derives K n → Derives K theirPub → Derives K mySec → Derives K m

/-- Super-seed construction: `UTF8(password) || seed` when password is present, else `seed`. -/
def superSeed (seed : Term) (password : Option Term) : Term :=
  match password with
  | none => seed
  | some pw => .concat pw seed

/-- Derived cryptographic material for a Version 2 View capability (`createViewCryptor2`). -/
structure ViewKeys where
  viewSeed : Term
  channelId : Term
  cryptKey : Term
  secondarySignKey : Term
  secondaryValidateKey : Term
  deriving DecidableEq, Repr

/-- Derived cryptographic material for a Version 2 Edit capability (`createEditCryptor2`). -/
structure EditKeys where
  editSeed : Term
  viewKeys : ViewKeys
  signKey : Term
  validateKey : Term
  secondaryKey : Term
  deriving DecidableEq, Repr

/-- Exact `createViewCryptor2(viewSeed, password)` derivation. -/
def deriveView2 (viewSeed : Term) (password : Option Term) : ViewKeys :=
  let h := Term.sha512 (superSeed viewSeed password)
  let secSeed2 := Term.slice h 32 32
  { viewSeed := viewSeed
    channelId := Term.slice h 0 16
    cryptKey := Term.slice h 16 32
    secondarySignKey := Term.ed25519Sec secSeed2
    secondaryValidateKey := Term.ed25519Pub secSeed2 }

/-- Exact `createEditCryptor2(editSeed, password)` derivation. -/
def deriveEdit2 (editSeed : Term) (password : Option Term) : EditKeys :=
  let h := Term.sha512 (superSeed editSeed password)
  let signSeed := Term.slice h 0 32
  let signKey := Term.ed25519Sec signSeed
  let validateKey := Term.ed25519Pub signSeed
  let viewSeed := Term.slice h 32 32
  let vk := deriveView2 viewSeed password
  { editSeed := editSeed
    viewKeys := vk
    signKey := signKey
    validateKey := validateKey
    secondaryKey := Term.slice (Term.sha512 signKey) 0 32 }

/-- Derived cryptographic material for a Version 2 File / Blob (`createFileCryptor2`). -/
structure FileKeys where
  fileSeed : Term
  channelId24 : Term
  cryptKey : Term
  deriving DecidableEq, Repr

/-- Exact `createFileCryptor2(fileSeed, password)` derivation. -/
def deriveFile2 (fileSeed : Term) (password : Option Term) : FileKeys :=
  let h := Term.sha512 (superSeed fileSeed password)
  { fileSeed := fileSeed
    channelId24 := Term.slice h 0 24
    cryptKey := Term.slice h 24 32 }

/-- Account login entropy allocation (`common-login.js` `allocateBytes`, 192 bytes). -/
structure AccountKeys where
  encryptionSeed18 : Term
  channelSeed16 : Term
  curvePrivate : Term
  curvePublic : Term
  edPrivate : Term
  edPublic : Term
  blockSignPrivate : Term
  blockSignPublic : Term
  blockSymmetric : Term
  deriving DecidableEq, Repr

/-- Exact `scrypt(N=256, r=1024, p=1, dkLen=192)` account derivation. -/
def deriveAccount (password username customSalt : Term) : AccountKeys :=
  let raw := Term.scrypt192 password (.concat username customSalt)
  let curveSeed := Term.slice raw 34 32
  let edSeed := Term.slice raw 66 32
  let blockSignSeed := Term.slice raw 98 32
  { encryptionSeed18 := Term.slice raw 0 18
    channelSeed16 := Term.slice raw 18 16
    curvePrivate := curveSeed
    curvePublic := Term.x25519Pub curveSeed
    edPrivate := Term.ed25519Sec edSeed
    edPublic := Term.ed25519Pub edSeed
    blockSignPrivate := Term.ed25519Sec blockSignSeed
    blockSignPublic := Term.ed25519Pub blockSignSeed
    blockSymmetric := Term.slice raw 130 32 }

/-- Nested CryptPad wire envelope: `edSign(secretbox(plaintext, nonce, cryptKey), signKey)`. -/
def wireEnvelope (plaintext nonce : Term) (ek : EditKeys) : Term :=
  Term.edSign (Term.secretbox plaintext nonce ek.viewKeys.cryptKey) ek.signKey

/-! ### Security Theorems -/

/--
**Theorem 1 (Edit/View Consistency):**
Opening a pad with the derived `viewSeed` and same password yields the exact same
`channelId` and `cryptKey` as opening with `editSeed`.
-/
theorem view_matches_edit_channel_and_key (editSeed : Term) (pw : Option Term) :
    let ek := deriveEdit2 editSeed pw
    let vk := deriveView2 ek.viewKeys.viewSeed pw
    vk.channelId = ek.viewKeys.channelId ∧ vk.cryptKey = ek.viewKeys.cryptKey := by
  simp [deriveEdit2, deriveView2]

/--
**Theorem 2 (Password Domain Separation):**
Distinct passwords for the same pad seed produce distinct `channelId`, `cryptKey`,
and `validateKey` terms.
-/
theorem password_domain_separation (seed pw1 pw2 : Term) (hne : pw1 ≠ pw2) :
    let e1 := deriveEdit2 seed (some pw1)
    let e2 := deriveEdit2 seed (some pw2)
    e1.viewKeys.channelId ≠ e2.viewKeys.channelId ∧
    e1.viewKeys.cryptKey ≠ e2.viewKeys.cryptKey ∧
    e1.validateKey ≠ e2.validateKey := by
  simp [deriveEdit2, deriveView2, superSeed, hne]

/-- General induction principle for proving non-derivability invariants under `Derives`. -/
theorem derives_invariant {K : Term → Prop} {P : Term → Prop}
    (hK : ∀ t, K t → P t)
    (hConcat : ∀ a b, P a → P b → P (.concat a b))
    (hSha : ∀ a, P a → P (.sha512 a))
    (hSlice : ∀ a s l, P a → P (.slice a s l))
    (hEdPub : ∀ a, P a → P (.ed25519Pub a))
    (hEdSec : ∀ a, P a → P (.ed25519Sec a))
    (hXPub : ∀ a, P a → P (.x25519Pub a))
    (hXSh : ∀ a b, P a → P b → P (.x25519Shared a b))
    (hScrypt : ∀ a b, P a → P b → P (.scrypt192 a b))
    (hBoxEnc : ∀ m n k, P m → P n → P k → P (.secretbox m n k))
    (hBoxOpen : ∀ m n k, P (.secretbox m n k) → P n → P k → P m)
    (hSign : ∀ m sk, P m → P (.ed25519Sec sk) → P (.edSign m (.ed25519Sec sk)))
    (hStrip : ∀ m sk, P (.edSign m sk) → P m)
    (hNaclEnc : ∀ m n pk sk, P m → P n → P pk → P sk → P (.naclBox m n pk sk))
    (hNaclOpenR : ∀ m n ms ts, P (.naclBox m n (.x25519Pub ms) ts) → P n → P ms → P m)
    (hNaclOpenS : ∀ m n tp ms, P (.naclBox m n tp ms) → P n → P tp → P ms → P m)
    {t : Term} (hd : Derives K t) : P t := by
  induction hd with
  | known h => exact hK _ h
  | concat _ _ iha ihb => exact hConcat _ _ iha ihb
  | sha512 _ ih => exact hSha _ ih
  | slice _ ih => exact hSlice _ _ _ ih
  | ed25519Pub _ ih => exact hEdPub _ ih
  | ed25519Sec _ ih => exact hEdSec _ ih
  | x25519Pub _ ih => exact hXPub _ ih
  | x25519Shared _ _ iha ihb => exact hXSh _ _ iha ihb
  | scrypt192 _ _ iha ihb => exact hScrypt _ _ iha ihb
  | secretboxEnc _ _ _ ihm ihn ihk => exact hBoxEnc _ _ _ ihm ihn ihk
  | secretboxOpen _ _ _ ihc ihn ihk => exact hBoxOpen _ _ _ ihc ihn ihk
  | edSign _ _ ihm ihs => exact hSign _ _ ihm ihs
  | edStripSig _ ih => exact hStrip _ _ ih
  | naclBoxEnc _ _ _ _ ihm ihn ihp ihs => exact hNaclEnc _ _ _ _ ihm ihn ihp ihs
  | naclBoxOpenRecipient _ _ _ ihc ihn ihs => exact hNaclOpenR _ _ _ _ ihc ihn ihs
  | naclBoxOpenSender _ _ _ _ ihc ihn ihp ihs => exact hNaclOpenS _ _ _ _ ihc ihn ihp ihs

/--
Inductive safety predicate `EditSecretFree editSeed pw t`:
holds iff `t` does not expose `editSeed`, `superSeed editSeed pw`, `H_edit`, `signSeed`,
or `signKey`. Notably, `viewSeed = slice H_edit 32 32`, `validateKey = ed25519Pub _`,
and `edSign m _` ARE explicitly permitted!
-/
inductive EditSecretFree (editSeed : Term) (pw : Option Term) : Term → Prop where
  | viewSeed : EditSecretFree editSeed pw (Term.slice (Term.sha512 (superSeed editSeed pw)) 32 32)
  | raw {l bs} :
      Term.raw l bs ≠ editSeed →
      EditSecretFree editSeed pw (.raw l bs)
  | concat {a b} :
      Term.concat a b ≠ superSeed editSeed pw →
      EditSecretFree editSeed pw a →
      EditSecretFree editSeed pw b →
      EditSecretFree editSeed pw (.concat a b)
  | sha512 {a} :
      a ≠ superSeed editSeed pw →
      EditSecretFree editSeed pw a →
      EditSecretFree editSeed pw (.sha512 a)
  | slice {a s l} :
      Term.slice a s l ≠ Term.slice (Term.sha512 (superSeed editSeed pw)) 0 32 →
      EditSecretFree editSeed pw a →
      EditSecretFree editSeed pw (.slice a s l)
  | ed25519Pub {a} : EditSecretFree editSeed pw (.ed25519Pub a)
  | ed25519Sec {a} :
      a ≠ Term.slice (Term.sha512 (superSeed editSeed pw)) 0 32 →
      EditSecretFree editSeed pw a →
      EditSecretFree editSeed pw (.ed25519Sec a)
  | x25519Pub {a} : EditSecretFree editSeed pw a → EditSecretFree editSeed pw (.x25519Pub a)
  | x25519Shared {a b} :
      EditSecretFree editSeed pw a → EditSecretFree editSeed pw b →
      EditSecretFree editSeed pw (.x25519Shared a b)
  | scrypt192 {a b} :
      EditSecretFree editSeed pw a → EditSecretFree editSeed pw b →
      EditSecretFree editSeed pw (.scrypt192 a b)
  | secretbox {m n k} :
      EditSecretFree editSeed pw m → EditSecretFree editSeed pw n → EditSecretFree editSeed pw k →
      EditSecretFree editSeed pw (.secretbox m n k)
  | edSign {m sk} : EditSecretFree editSeed pw m → EditSecretFree editSeed pw (.edSign m sk)
  | naclBox {m n pk sk} :
      EditSecretFree editSeed pw m → EditSecretFree editSeed pw n →
      EditSecretFree editSeed pw pk → EditSecretFree editSeed pw sk →
      EditSecretFree editSeed pw (.naclBox m n pk sk)

theorem editSecretFree_not_raw (lbl : String) (bs : Bytes) (pw : Option Term) :
    ¬ EditSecretFree (Term.raw lbl bs) pw (Term.raw lbl bs) := by
  intro h; cases h with | raw hne => exact hne rfl

theorem editSecretFree_not_superSeed (lbl : String) (bs : Bytes) (pw : Option Term) :
    ¬ EditSecretFree (Term.raw lbl bs) pw (superSeed (Term.raw lbl bs) pw) := by
  cases pw with
  | none => exact editSecretFree_not_raw lbl bs none
  | some p =>
      intro h
      cases h with
      | concat hne _ _ => exact hne rfl

theorem editSecretFree_not_hEdit (lbl : String) (bs : Bytes) (pw : Option Term) :
    ¬ EditSecretFree (Term.raw lbl bs) pw (Term.sha512 (superSeed (Term.raw lbl bs) pw)) := by
  intro h; cases h with | sha512 hne _ => exact hne rfl

theorem editSecretFree_not_signSeed (lbl : String) (bs : Bytes) (pw : Option Term) :
    ¬ EditSecretFree (Term.raw lbl bs) pw (Term.slice (Term.sha512 (superSeed (Term.raw lbl bs) pw)) 0 32) := by
  intro h; cases h with | slice hne _ => exact hne rfl

theorem editSecretFree_not_signKey (lbl : String) (bs : Bytes) (pw : Option Term) :
    ¬ EditSecretFree (Term.raw lbl bs) pw (deriveEdit2 (Term.raw lbl bs) pw).signKey := by
  intro h; cases h with | ed25519Sec hne _ => exact hne rfl

/-- Closure of `EditSecretFree` under all attacker `Derives` rules. -/
theorem derives_preserves_editSecretFree
    (lbl : String) (bs : Bytes) (pw : Option Term)
    (K : Term → Prop)
    (hK : ∀ t, K t → EditSecretFree (Term.raw lbl bs) pw t)
    {t : Term} (hd : Derives K t) :
    EditSecretFree (Term.raw lbl bs) pw t := by
  apply derives_invariant (P := EditSecretFree (Term.raw lbl bs) pw) hK
  · intro a b ha hb
    apply EditSecretFree.concat _ ha hb
    cases pw with
    | none => simp [superSeed]
    | some p =>
        intro heq; simp [superSeed] at heq
        exact editSecretFree_not_raw lbl bs (some p) (heq.2 ▸ hb)
  · intro a ha
    apply EditSecretFree.sha512 _ ha
    intro heq
    exact editSecretFree_not_superSeed lbl bs pw (heq ▸ ha)
  · intro a s l ha
    apply EditSecretFree.slice _ ha
    intro heq; injection heq with h _ _
    exact editSecretFree_not_hEdit lbl bs pw (h ▸ ha)
  · intro a _; exact EditSecretFree.ed25519Pub
  · intro a ha
    apply EditSecretFree.ed25519Sec _ ha
    intro heq
    exact editSecretFree_not_signSeed lbl bs pw (heq ▸ ha)
  · intro a ha; exact EditSecretFree.x25519Pub ha
  · intro a b ha hb; exact EditSecretFree.x25519Shared ha hb
  · intro a b ha hb; exact EditSecretFree.scrypt192 ha hb
  · intro m n k hm hn hk; exact EditSecretFree.secretbox hm hn hk
  · intro m n k hc _ _; cases hc with | secretbox hm _ _ => exact hm
  · intro m sk hm _; exact EditSecretFree.edSign hm
  · intro m sk hc; cases hc with | edSign hm => exact hm
  · intro m n pk sk hm hn hp hs; exact EditSecretFree.naclBox hm hn hp hs
  · intro m n ms ts hc _ _; cases hc with | naclBox hm _ _ _ => exact hm
  · intro m n tp ms hc _ _ _; cases hc with | naclBox hm _ _ _ => exact hm
  · exact hd

/--
**Theorem 3 (View-Only Capability Attenuation / Non-Forgery):**
Given a fresh atomic `editSeed = Term.raw lbl bs`, any adversary whose knowledge `K`
contains only `EditSecretFree` terms — which explicitly includes `viewSeed`, `password`,
`validateKey`, `channelId`, `cryptKey`, `plaintext`, `nonce`, and signed `wireEnvelope` —
CANNOT derive `ek.signKey`.
-/
theorem view_holder_cannot_derive_signKey
    (lbl : String) (bs : Bytes) (pw : Option Term)
    (K : Term → Prop)
    (hK : ∀ t, K t → EditSecretFree (Term.raw lbl bs) pw t) :
    ¬ Derives K (deriveEdit2 (Term.raw lbl bs) pw).signKey := by
  intro hd
  exact editSecretFree_not_signKey lbl bs pw (derives_preserves_editSecretFree lbl bs pw K hK hd)

/--
Inductive secrecy predicate `ServerOpaque secret key t`:
`secret` may appear ONLY inside `secretbox _ n key`, and `key` itself is never exposed.
-/
inductive ServerOpaque (secret key : Term) : Term → Prop where
  | raw {l bs} :
      Term.raw l bs ≠ secret → Term.raw l bs ≠ key →
      ServerOpaque secret key (.raw l bs)
  | concat {a b} :
      ServerOpaque secret key a → ServerOpaque secret key b →
      ServerOpaque secret key (.concat a b)
  | sha512 {a} : ServerOpaque secret key a → ServerOpaque secret key (.sha512 a)
  | slice {a s l} : ServerOpaque secret key a → ServerOpaque secret key (.slice a s l)
  | ed25519Pub {a} : ServerOpaque secret key (.ed25519Pub a)
  | ed25519Sec {a} : ServerOpaque secret key a → ServerOpaque secret key (.ed25519Sec a)
  | x25519Pub {a} : ServerOpaque secret key a → ServerOpaque secret key (.x25519Pub a)
  | x25519Shared {a b} :
      ServerOpaque secret key a → ServerOpaque secret key b →
      ServerOpaque secret key (.x25519Shared a b)
  | scrypt192 {a b} :
      ServerOpaque secret key a → ServerOpaque secret key b →
      ServerOpaque secret key (.scrypt192 a b)
  | secretboxProtected {m n} :
      ServerOpaque secret key n →
      ServerOpaque secret key (.secretbox m n key)
  | secretboxOpenable {m n k} :
      ServerOpaque secret key m → ServerOpaque secret key n → ServerOpaque secret key k →
      ServerOpaque secret key (.secretbox m n k)
  | edSign {m sk} : ServerOpaque secret key m → ServerOpaque secret key (.edSign m sk)
  | naclBox {m n pk sk} :
      ServerOpaque secret key m → ServerOpaque secret key n →
      ServerOpaque secret key pk → ServerOpaque secret key sk →
      ServerOpaque secret key (.naclBox m n pk sk)

/--
**Theorem 4 (Zero-Knowledge Server Confidentiality):**
For an atomic plaintext `secret = Term.raw mLbl mBs` and an atomic symmetric key
`key = Term.raw kLbl kBs`, a blind CryptPad server whose knowledge `K` satisfies
`ServerOpaque secret key` (which explicitly includes `edSign (secretbox secret nonce key) signKey`,
`channelId`, `validateKey`, and `nonce`) CANNOT derive `secret`.
-/
theorem zero_knowledge_server_confidentiality
    (mLbl kLbl : String) (mBs kBs : Bytes)
    (K : Term → Prop)
    (hK : ∀ t, K t → ServerOpaque (Term.raw mLbl mBs) (Term.raw kLbl kBs) t) :
    ¬ Derives K (Term.raw mLbl mBs) := by
  intro hd
  have hOp : ServerOpaque (Term.raw mLbl mBs) (Term.raw kLbl kBs) (Term.raw mLbl mBs) := by
    apply derives_invariant (P := ServerOpaque (Term.raw mLbl mBs) (Term.raw kLbl kBs)) hK
    · intro _ _ ha hb; exact ServerOpaque.concat ha hb
    · intro _ ha; exact ServerOpaque.sha512 ha
    · intro _ _ _ ha; exact ServerOpaque.slice ha
    · intro _ _; exact ServerOpaque.ed25519Pub
    · intro _ ha; exact ServerOpaque.ed25519Sec ha
    · intro _ ha; exact ServerOpaque.x25519Pub ha
    · intro _ _ ha hb; exact ServerOpaque.x25519Shared ha hb
    · intro _ _ ha hb; exact ServerOpaque.scrypt192 ha hb
    · intro _ _ _ hm hn hk; exact ServerOpaque.secretboxOpenable hm hn hk
    · intro m n k hc _ hk
      cases hc with
      | secretboxProtected _ =>
          cases hk with | raw _ hne => exact absurd rfl hne
      | secretboxOpenable hm _ _ => exact hm
    · intro _ _ hm _; exact ServerOpaque.edSign hm
    · intro _ _ hc; cases hc with | edSign hm => exact hm
    · intro _ _ _ _ hm hn hp hs; exact ServerOpaque.naclBox hm hn hp hs
    · intro _ _ _ _ hc _ _; cases hc with | naclBox hm _ _ _ => exact hm
    · intro _ _ _ _ hc _ _ _; cases hc with | naclBox hm _ _ _ => exact hm
    · exact hd
  cases hOp with | raw hne _ => exact hne rfl

end CryptPad.Crypto
