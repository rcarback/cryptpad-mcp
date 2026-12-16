import CryptPad.Encoding
import CryptPad.ChainPad
import CryptPad.Blob

/-!
# Executable Conformance Test Vectors (`CryptPad.Vectors`)

Machine-checks the executable definitions in this formal specification directly against
the upstream JavaScript test vectors documented in `cryptpad-protocol-spec.md` Section 11.
Every theorem below is verified by Lean's kernel via `by decide`!
-/

namespace CryptPad.Vectors

open CryptPad.Encoding
open CryptPad.ChainPad
open CryptPad.Blob

/-- 18-byte deterministic test seed (`000102030405060708090a0b0c0d0e0f1011`). -/
def testSeed18 : List UInt8 :=
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]

theorem vector_seed18_hex :
    encodeHex testSeed18 = "000102030405060708090a0b0c0d0e0f1011" := by
  decide

theorem vector_seed18_hex_roundtrip :
    decodeHex "000102030405060708090a0b0c0d0e0f1011" = some testSeed18 := by
  decide

/-- Verify CryptPad Hash Base64 dialect (`/` -> `-`, `=` stripped, `+` preserved). -/
theorem vector_hash_b64_dialect :
    standardToHashB64 "+JJfi8yTFgUgS2x0UiRljQ==" = "+JJfi8yTFgUgS2x0UiRljQ" ∧
    standardToHashB64 "+wJh6tM8SIhYW2b6KmHrbuke1am7H6YyNY7/gaHVDE8=" =
      "+wJh6tM8SIhYW2b6KmHrbuke1am7H6YyNY7-gaHVDE8" ∧
    cryptpadB64ToStandard "+wJh6tM8SIhYW2b6KmHrbuke1am7H6YyNY7-gaHVDE8" =
      "+wJh6tM8SIhYW2b6KmHrbuke1am7H6YyNY7/gaHVDE8=" := by
  decide

/-- Verify Block-path Base64 preserves trailing `=` while replacing `/` with `-`. -/
theorem vector_block_b64_dialect :
    standardToBlockB64 "Xbaj0mNiwNVEvUbLeBmxFLHrev4iDiROwCQN6H7SRnA=" =
      "Xbaj0mNiwNVEvUbLeBmxFLHrev4iDiROwCQN6H7SRnA=" ∧
    standardToBlockB64 "a/b+c/d=" = "a-b+c-d=" := by
  decide

/--
Section 11.4 Vector: `"{\"content\":\"Hello 🚀 café\"}"` has 27 UTF-16 code units
(vs 30 UTF-8 bytes), and `brokenTextEncode` produces 27 bytes with surrogate pair
`0xD83D, 0xDE80` truncated to `0x3D, 0x80` and `é` (`0x00E9`) kept as `0xE9`.
-/
theorem vector_brokenTextEncode_unicode :
    let s := "{\"content\":\"Hello 🚀 café\"}"
    utf16Length s = 27 ∧
    (brokenTextEncode s).length = 27 ∧
    (brokenTextEncode s)[18]? = some 0x3D ∧
    (brokenTextEncode s)[19]? = some 0x80 ∧
    (brokenTextEncode s)[24]? = some 0xE9 := by
  decide

/--
Section 11.5 Vector: Inserting `"!"` at UTF-16 offset `17` into `"{\"content\":\"Hi 🚀\"}"`
produces `"{\"content\":\"Hi 🚀!\"}"` (UTF-16 length 20), and its inverse restores the original.
-/
theorem vector_chainpad_emoji_patch_and_invert :
    let doc1 := stringToUtf16 "{\"content\":\"Hi 🚀\"}"
    let doc2 := stringToUtf16 "{\"content\":\"Hi 🚀!\"}"
    let op : Operation := { offset := 17, toRemove := 0, toInsert := stringToUtf16 "!" }
    doc1.length = 19 ∧
    doc2.length = 20 ∧
    op.apply doc1 = doc2 ∧
    (op.invert doc1).apply doc2 = doc1 := by
  decide

/-- Verify `Sortify` puts numeric keys (`"2"`, `"10"`) ascending before non-numeric keys. -/
theorem vector_sortify_key_order :
    sortifyKeyLt "2" "10" = true ∧
    sortifyKeyLt "10" "2" = false ∧
    sortifyKeyLt "10" "a" = true ∧
    sortifyKeyLt "01" "2" = false ∧
    sortifyKeyLt "a" "b" = true := by
  decide

/--
Section 11.7 Vector: Blob metadata JSON `{"name":"hello.txt","type":"text/plain"}` is
40 bytes (metadata box = `40 + 16 = 56` bytes, prefix `(0x00, 0x38)`), chunk 0/1 nonces
match big-endian `[0..0, 0]` and `[0..0, 1]`, and total encrypted size for 16-byte
plaintext + 40-byte metadata JSON is `90` bytes.
-/
theorem vector_blob_format :
    encodePrefix 56 = (0x00, 0x38) ∧
    decodePrefix 0x00 0x38 = 56 ∧
    (nonceForChunk 0).length = 24 ∧
    (nonceForChunk 0)[23]? = some 0 ∧
    (nonceForChunk 1)[23]? = some 1 ∧
    incrementNonce (nonceForChunk 0) = some (nonceForChunk 1) ∧
    computeEncryptedSize 16 40 = 90 := by
  decide

end CryptPad.Vectors
