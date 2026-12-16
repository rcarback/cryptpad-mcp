/-!
# CryptPad Encoding Specification (`CryptPad.Encoding`)

Formalizes the exact encoding rules from upstream CryptPad:
- Standard Base64, CryptPad Hash Base64 (`/` -> `-`, `=` stripped, `+` kept),
  and Block-path Base64 (`/` -> `-`, `=` kept).
- Lowercase hexadecimal encoding/decoding with machine-checked round-trip theorem.
- ChainPad's `brokenTextEncode` UTF-16 low-byte projection (`u16 & 0xff`) and
  exact UTF-16 code-unit length.
- `Sortify` canonical JSON key ordering (numeric keys ascending, then
  UTF-16 lexicographic non-numeric keys).
-/

namespace CryptPad.Encoding

/-- The three distinct Base64 dialects used across CryptPad. -/
inductive Base64Dialect where
  /-- Standard Base64 (`+`, `/`, padded with `=`). Used for wire envelopes and JSON keys. -/
  | standard
  /-- CryptPad URL-hash Base64 (`/` -> `-`, trailing `=` stripped, `+` preserved). -/
  | hashUrl
  /-- CryptPad `/block/` path Base64 (`/` -> `-`, trailing `=` preserved). -/
  | blockPath
  deriving DecidableEq, Repr

/-- Convert a Standard Base64 string to CryptPad Hash Base64 (`b64Encode`). -/
def standardToHashB64 (s : String) : String :=
  let replaced := s.toList.map (fun c => if c == '/' then '-' else c)
  String.ofList (replaced.reverse.dropWhile (· == '=') |>.reverse)

/-- Convert a Standard Base64 string to Block-path Base64 (`urlSafeB64`). -/
def standardToBlockB64 (s : String) : String :=
  String.ofList (s.toList.map (fun c => if c == '/' then '-' else c))

/-- Convert CryptPad Hash or Block-path Base64 back to padded Standard Base64. -/
def cryptpadB64ToStandard (s : String) : String :=
  let restored := s.toList.map (fun c => if c == '-' then '/' else c)
  let rem := restored.length % 4
  if rem == 0 then String.ofList restored
  else String.ofList (restored ++ List.replicate (4 - rem) '=')

/-- Encode a single nibble (0..15) as lowercase ASCII hex. -/
def hexNibble (n : UInt8) : Char :=
  match n &&& 0x0f with
  | 0  => '0' | 1  => '1' | 2  => '2' | 3  => '3'
  | 4  => '4' | 5  => '5' | 6  => '6' | 7  => '7'
  | 8  => '8' | 9  => '9' | 10 => 'a' | 11 => 'b'
  | 12 => 'c' | 13 => 'd' | 14 => 'e' | _  => 'f'

/-- Decode a single ASCII hex character to a nibble. -/
def unhexNibble (c : Char) : Option UInt8 :=
  match c with
  | '0' => some 0  | '1' => some 1  | '2' => some 2  | '3' => some 3
  | '4' => some 4  | '5' => some 5  | '6' => some 6  | '7' => some 7
  | '8' => some 8  | '9' => some 9
  | 'a' | 'A' => some 10 | 'b' | 'B' => some 11 | 'c' | 'C' => some 12
  | 'd' | 'D' => some 13 | 'e' | 'E' => some 14 | 'f' | 'F' => some 15
  | _ => none

/-- Lowercase hex encoding of a byte list (matches `Util.uint8ArrayToHex`). -/
def encodeHexList (bs : List UInt8) : List Char :=
  bs.flatMap fun b => [hexNibble (b >>> (4 : UInt8)), hexNibble b]

def encodeHex (bs : List UInt8) : String :=
  String.ofList (encodeHexList bs)

/-- Decode a lowercase/uppercase hex string of even length. -/
def decodeHexList : List Char → Option (List UInt8)
  | [] => some []
  | [_] => none
  | c1 :: c2 :: rest =>
      match unhexNibble c1, unhexNibble c2, decodeHexList rest with
      | some hi, some lo, some tail => some (((hi <<< 4) ||| lo) :: tail)
      | _, _, _ => none

def decodeHex (s : String) : Option (List UInt8) :=
  decodeHexList s.toList

/-- Every single byte round-trips through 2-char hex encoding and decoding. -/
theorem byte_hex_roundtrip (b : UInt8) :
    (match unhexNibble (hexNibble (b >>> (4 : UInt8))), unhexNibble (hexNibble b) with
    | some hi, some lo => some ((hi <<< (4 : UInt8)) ||| lo)
    | _, _ => none) = some b := by
  revert b
  decide

/-- Every arbitrary byte sequence round-trips through `encodeHexList` / `decodeHexList`. -/
theorem hex_list_roundtrip (bs : List UInt8) :
    decodeHexList (encodeHexList bs) = some bs := by
  induction bs with
  | nil => rfl
  | cons b rest ih =>
      simp only [encodeHexList, List.flatMap_cons, List.cons_append, List.nil_append, decodeHexList]
      have hb := byte_hex_roundtrip b
      cases h1 : unhexNibble (hexNibble (b >>> (4 : UInt8))) with
      | none => simp [h1] at hb
      | some hi =>
          cases h2 : unhexNibble (hexNibble b) with
          | none => simp [h1, h2] at hb
          | some lo =>
              simp only [h1, h2, Option.some.injEq] at hb
              unfold encodeHexList at ih
              rw [ih]
              dsimp only
              rw [hb]

/-- Encode a single Unicode scalar value to 1 or 2 UTF-16 code units. -/
def charToUtf16 (c : Char) : List UInt16 :=
  let v := c.toNat
  if v ≤ 0xFFFF then
    [UInt16.ofNat v]
  else
    let v' := v - 0x10000
    let hi := 0xD800 + (v' >>> 10)
    let lo := 0xDC00 + (v' &&& 0x3FF)
    [UInt16.ofNat hi, UInt16.ofNat lo]

/-- Convert a Lean `String` to JavaScript UTF-16 code units. -/
def stringToUtf16 (s : String) : List UInt16 :=
  s.toList.flatMap charToUtf16

/-- Exact JavaScript `String.prototype.length` (UTF-16 code-unit count). -/
def utf16Length (s : String) : Nat :=
  (stringToUtf16 s).length

/--
ChainPad's `brokenTextEncode` (`chainpad/client/sha256.js`):
each UTF-16 code unit `u` is truncated to its low 8 bits `(u & 0xff)`.
-/
def brokenTextEncode (s : String) : List UInt8 :=
  (stringToUtf16 s).map fun u => UInt8.ofNat (u.toNat &&& 0xFF)

/-- For pure ASCII characters, `charToUtf16` emits a single code unit equal to `c.toNat`. -/
theorem charToUtf16_ascii (c : Char) (h : c.toNat < 128) :
    charToUtf16 c = [UInt16.ofNat c.toNat] := by
  unfold charToUtf16
  have : c.toNat ≤ 0xFFFF := by omega
  simp [this]

/--
`brokenTextEncode` preserves UTF-16 code-unit length (NOT UTF-8 byte length).
-/
theorem brokenTextEncode_length (s : String) :
    (brokenTextEncode s).length = utf16Length s := by
  simp [brokenTextEncode, utf16Length]

/-- Predicate matching `chainpad-listmap`'s `/^(0|[1-9]\d*)$/` numeric key regex. -/
def isCanonicalUintKey (k : String) : Bool :=
  match k.toList with
  | [] => false
  | ['0'] => true
  | '0' :: _ => false
  | cs => cs.all fun c => c ≥ '0' && c ≤ '9'

/-- Pure decimal digit parser (kernel-reducible for `decide`). -/
def parseDecimalList : List Char → Nat → Option Nat
  | [], acc => some acc
  | c :: cs, acc =>
      if c ≥ '0' && c ≤ '9' then
        parseDecimalList cs (acc * 10 + (c.toNat - '0'.toNat))
      else none

/-- Parse a canonical unsigned integer key to `Nat`. -/
def parseCanonicalUint (k : String) : Option Nat :=
  if isCanonicalUintKey k then parseDecimalList k.toList 0 else none

/--
Canonical `Sortify` key comparison (`chainpad-listmap/chainpad-listmap.js`):
1. Canonical numeric keys come first, ordered numerically ascending.
2. Non-numeric keys come after numeric keys, ordered by UTF-16 code-unit lexicographic order.
-/
def sortifyKeyLt (a b : String) : Bool :=
  match parseCanonicalUint a, parseCanonicalUint b with
  | some na, some nb => na < nb
  | some _, none => true
  | none, some _ => false
  | none, none => stringToUtf16 a < stringToUtf16 b

/-- Abstract JSON value used for `Sortify` canonicalization. -/
inductive JsonVal where
  | jNull
  | jBool (b : Bool)
  | jInt (n : Int)
  | jStr (s : String)
  | jArr (xs : List JsonVal)
  | jObj (fields : List (String × JsonVal))
  deriving Repr

/-- Insertion sort for `Sortify` object fields (total and structurally terminating). -/
def insertField (kv : String × JsonVal) : List (String × JsonVal) → List (String × JsonVal)
  | [] => [kv]
  | h :: t =>
      if sortifyKeyLt kv.1 h.1 then kv :: h :: t
      else h :: insertField kv t

def sortFields : List (String × JsonVal) → List (String × JsonVal)
  | [] => []
  | h :: t => insertField h (sortFields t)

mutual
  /-- Canonicalize a JSON value according to `chainpad-listmap`'s `Sortify`. -/
  def sortify : JsonVal → JsonVal
    | .jNull => .jNull
    | .jBool b => .jBool b
    | .jInt n => .jInt n
    | .jStr s => .jStr s
    | .jArr xs => .jArr (sortifyList xs)
    | .jObj fs => .jObj (sortFields (sortifyFields fs))

  def sortifyList : List JsonVal → List JsonVal
    | [] => []
    | x :: xs => sortify x :: sortifyList xs

  def sortifyFields : List (String × JsonVal) → List (String × JsonVal)
    | [] => []
    | (k, v) :: fs => (k, sortify v) :: sortifyFields fs
end

end CryptPad.Encoding
