import Std.Tactic.BVDecide

/-!
# CryptPad Encrypted Blob Specification (`CryptPad.Blob`)

Formalizes `www/file/file-crypto.js` and `www/common/outer/upload.js`:
- Chunked `XSalsa20-Poly1305` format:
  - 2-byte big-endian `metadataBoxLen` (`u16`, max `65535`).
  - `metadataBox` encrypted with `nonce = 0`.
  - Plaintext chunks of `131072` bytes (128 KiB) → ciphertext chunks of `131088` bytes
    (`+16` Poly1305 tag), encrypted with `nonce = 1, 2, ...`.
- 192-bit big-endian nonce incrementer (`increment`).
- Machine-checked theorems:
  1. `u16_be_roundtrip`: exact 2-byte big-endian length prefix encoding/decoding.
  2. `blob_nonce_unique`: distinct chunk indices (`< 2^192`) ALWAYS receive
     strictly distinct 24-byte nonces (zero nonce reuse across metadata and data chunks).
  3. `encrypted_size_single_chunk`: exact encrypted size matches `FileCrypto.computeEncryptedSize`.
-/

namespace CryptPad.Blob

/-- Plaintext chunk size: 128 KiB (`plainChunkLength = 128 * 1024`). -/
def plainChunkLength : Nat := 131072

/-- Poly1305 authentication tag overhead per `secretbox` chunk. -/
def secretboxTagLength : Nat := 16

/-- Ciphertext chunk size: `131072 + 16 = 131088` (`cypherChunkLength`). -/
def cipherChunkLength : Nat := plainChunkLength + secretboxTagLength

/-- Maximum encrypted metadata box length (`0xFFFF`). -/
def maxMetadataBoxLength : Nat := 65535

/-- Encode a `u16` length as 2 big-endian bytes (`FileCrypto.encodePrefix`). -/
def encodePrefix (p : Nat) : UInt8 × UInt8 :=
  (UInt8.ofNat ((p / 256) % 256), UInt8.ofNat (p % 256))

/-- Decode 2 big-endian bytes into a length (`FileCrypto.decodePrefix`). -/
def decodePrefix (b0 b1 : UInt8) : Nat :=
  b0.toNat * 256 + b1.toNat

/-- Bitwise equivalence with JavaScript `(b0 << 8) | b1` on 16-bit values. -/
theorem decodePrefix_eq_bitwise_bv (b0 b1 : UInt8) :
    (((b0.toBitVec.zeroExtend 16 <<< 8) ||| b1.toBitVec.zeroExtend 16).toNat) =
    decodePrefix b0 b1 := by
  have hbv :
      (b0.toBitVec.zeroExtend 16 <<< 8) ||| b1.toBitVec.zeroExtend 16 =
      b0.toBitVec.zeroExtend 16 * 256#16 + b1.toBitVec.zeroExtend 16 := by
    bv_decide
  rw [hbv, BitVec.toNat_add, BitVec.toNat_mul]
  have hb0 := b0.toNat_lt
  have hb1 := b1.toNat_lt
  have hz0 : (b0.toBitVec.zeroExtend 16).toNat = b0.toNat := by
    simp only [BitVec.toNat_setWidth, UInt8.toNat_toBitVec]
    omega
  have hz1 : (b1.toBitVec.zeroExtend 16).toNat = b1.toNat := by
    simp only [BitVec.toNat_setWidth, UInt8.toNat_toBitVec]
    omega
  rw [hz0, hz1]
  unfold decodePrefix
  change (b0.toNat * 256 % 65536 + b1.toNat) % 65536 = b0.toNat * 256 + b1.toNat
  omega

theorem u16_be_roundtrip (p : Nat) (h : p < 65536) :
    let (b0, b1) := encodePrefix p
    decodePrefix b0 b1 = p := by
  simp only [encodePrefix, decodePrefix]
  have h1 : (UInt8.ofNat ((p / 256) % 256)).toNat = p / 256 := by
    change ((p / 256) % 256) % 256 = p / 256
    have : p / 256 < 256 := by omega
    rw [Nat.mod_eq_of_lt this, Nat.mod_eq_of_lt this]
  have h2 : (UInt8.ofNat (p % 256)).toNat = p % 256 := by
    change (p % 256) % 256 = p % 256
    exact Nat.mod_eq_of_lt (Nat.mod_lt p (by omega))
  rw [h1, h2]
  omega

/--
Construct the 24-byte big-endian nonce for chunk index `k` (`k = 0` is metadata,
`k = 1, 2, ...` are data chunks). Matches `createNonce()` followed by `k` calls to `increment`.
-/
def nonceForChunk (k : Nat) : List UInt8 :=
  (List.range 24).map fun idx =>
    let shiftBytes := 23 - idx
    UInt8.ofNat ((k / (256 ^ shiftBytes)) % 256)

/-- Interpret a 24-byte big-endian nonce back as a natural number `< 2^192`. -/
def nonceToNat (bs : List UInt8) : Nat :=
  bs.foldl (fun acc b => acc * 256 + b.toNat) 0

/-- Single-step big-endian 24-byte increment matching `FileCrypto.increment`. -/
def incrementNonce (bs : List UInt8) : Option (List UInt8) :=
  let rec goRev : List UInt8 → Option (List UInt8)
    | [] => none -- overflow (all 0xFF -> E_NONCE_TOO_LARGE)
    | b :: rest =>
        if b != 255 then some ((b + 1) :: rest)
        else (goRev rest).map (0 :: ·)
  (goRev bs.reverse).map List.reverse

/-- Helper: extracting base-256 digits reconstructs any `k < 256^n`. -/
private theorem base256_foldl (n k : Nat) (hk : k < 256 ^ n) :
    ((List.range n).map fun idx =>
      UInt8.ofNat ((k / (256 ^ (n - 1 - idx))) % 256)).foldl
      (fun acc b => acc * 256 + b.toNat) 0 = k := by
  induction n generalizing k with
  | zero =>
      simp only [Nat.pow_zero] at hk
      have h0 : k = 0 := by omega
      simp [List.range_zero, h0]
  | succ m ih =>
      rw [List.range_succ, List.map_append, List.foldl_append]
      simp only [List.map_cons, List.map_nil, List.foldl_cons, List.foldl_nil]
      have hLastIdx : m + 1 - 1 - m = 0 := by omega
      have hHeadEq :
          ((List.range m).map fun idx =>
            UInt8.ofNat ((k / 256 ^ (m + 1 - 1 - idx)) % 256)) =
          ((List.range m).map fun idx =>
            UInt8.ofNat (((k / 256) / 256 ^ (m - 1 - idx)) % 256)) := by
        apply List.map_congr_left
        intro idx hidx
        have hlt : idx < m := List.mem_range.mp hidx
        have hexp : m + 1 - 1 - idx = (m - 1 - idx) + 1 := by omega
        rw [hexp, Nat.pow_succ, Nat.div_div_eq_div_mul, Nat.mul_comm]
      rw [hHeadEq]
      have hkDiv : k / 256 < 256 ^ m := by
        rw [Nat.div_lt_iff_lt_mul (by omega)]
        simpa [Nat.pow_succ] using hk
      rw [ih (k / 256) hkDiv]
      rw [hLastIdx, Nat.pow_zero, Nat.div_one]
      have hmod : (UInt8.ofNat (k % 256)).toNat = k % 256 := by
        change (k % 256) % 256 = k % 256
        exact Nat.mod_eq_of_lt (Nat.mod_lt k (by omega))
      rw [hmod]
      omega

theorem nonceToNat_nonceForChunk (k : Nat) (hk : k < 256 ^ 24) :
    nonceToNat (nonceForChunk k) = k :=
  base256_foldl 24 k hk

/--
**Theorem (Blob Nonce Uniqueness):**
Metadata (`k = 0`) and all data chunks (`k = 1, 2, ... < 2^192`) receive strictly
distinct 24-byte XSalsa20-Poly1305 nonces.
-/
theorem blob_nonce_unique (i j : Nat) (hi : i < 256 ^ 24) (hj : j < 256 ^ 24)
    (hne : i ≠ j) :
    nonceForChunk i ≠ nonceForChunk j := by
  intro heq
  have := congrArg nonceToNat heq
  rw [nonceToNat_nonceForChunk i hi, nonceToNat_nonceForChunk j hj] at this
  exact hne this

/-- Exact encrypted byte count matching `FileCrypto.computeEncryptedSize`. -/
def computeEncryptedSize (plainBytes metaJsonBytes : Nat) : Nat :=
  let chunks := (plainBytes + plainChunkLength - 1) / plainChunkLength
  metaJsonBytes + 18 + chunks * secretboxTagLength + plainBytes

/--
Verify the size formula for a single non-empty chunk (`1 ≤ plainBytes ≤ 131072`):
`2 (u16 prefix) + (metaJsonBytes + 16) + (plainBytes + 16) = metaJsonBytes + 34 + plainBytes`.
-/
theorem encrypted_size_single_chunk (plainBytes metaJsonBytes : Nat)
    (hpos : 1 ≤ plainBytes) (hle : plainBytes ≤ plainChunkLength) :
    computeEncryptedSize plainBytes metaJsonBytes =
      2 + (metaJsonBytes + secretboxTagLength) + (plainBytes + secretboxTagLength) := by
  unfold plainChunkLength at hle
  unfold computeEncryptedSize plainChunkLength secretboxTagLength
  have hdiv : (plainBytes + 131072 - 1) / 131072 = 1 := by omega
  simp only [hdiv]
  omega

/-- HTTP chunked upload protocol state machine (`www/common/outer/upload.js`). -/
inductive UploadState where
  | idle
  | statusChecked (blobId : String) (estimatedSize : Nat)
  | cookieAcquired (blobId : String) (cookie : String) (nextChunk : Nat)
  | completed (blobId : String)
  | failed (err : String)
  deriving DecidableEq, Repr

end CryptPad.Blob
