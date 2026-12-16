import CryptPad.Encoding
import CryptPad.ChainPad
import CryptPad.Blob
import CryptPad.Netflux

/-!
# CryptPad Differential Verification Oracle (`CryptPad.Oracle`)

Line-oriented stdin/stdout executable oracle exposing the Lean 4 specification functions from
`CryptPad.Encoding`, `CryptPad.ChainPad`, `CryptPad.Blob`, and `CryptPad.Netflux` for
differential testing against the Rust workspace (`cryptpad-verify`).

Every command is a single tab-separated UTF-8 line on stdin and produces a single flushed line
on stdout:
- `hex\t<decimal_bytes_csv_or_dash>`
- `hex_decode\t<utf8_decimal_bytes_csv_or_dash>`
- `hash_b64\t<hex_bytes>`
- `broken_utf16\t<utf8_hex>`
- `op_apply\t<doc_u16_be_hex>\t<offset>\t<to_remove>\t<insert_u16_be_hex>`
- `sortify_lt\t<a_utf8_hex>\t<b_utf8_hex>`
- `blob_nonce\t<base_nonce_24_hex>\t<k_nat>`
- `netflux_sync\t<joining|syncing>\t<chan_id_hex>\t<txid>\t<events_csv>`
-/

namespace CryptPad.Oracle

open CryptPad.Encoding
open CryptPad.ChainPad
open CryptPad.Blob
open CryptPad.Netflux

private def b64Alphabet : Array Char :=
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toList.toArray

private def b64Char (idx : UInt8) : Char :=
  b64Alphabet.getD idx.toNat 'A'

private def b64Val (c : Char) : Option UInt8 :=
  let n := c.toNat
  if 'A'.toNat ≤ n && n ≤ 'Z'.toNat then some (UInt8.ofNat (n - 'A'.toNat))
  else if 'a'.toNat ≤ n && n ≤ 'z'.toNat then some (UInt8.ofNat (n - 'a'.toNat + 26))
  else if '0'.toNat ≤ n && n ≤ '9'.toNat then some (UInt8.ofNat (n - '0'.toNat + 52))
  else if c == '+' then some 62
  else if c == '/' then some 63
  else none

private def encodeStandardB64Chars : List UInt8 → List Char
  | [] => []
  | [b0] =>
      let i0 := b0 >>> (2 : UInt8)
      let i1 := (b0 &&& 0x03) <<< (4 : UInt8)
      [b64Char i0, b64Char i1, '=', '=']
  | [b0, b1] =>
      let i0 := b0 >>> (2 : UInt8)
      let i1 := ((b0 &&& 0x03) <<< (4 : UInt8)) ||| (b1 >>> (4 : UInt8))
      let i2 := (b1 &&& 0x0f) <<< (2 : UInt8)
      [b64Char i0, b64Char i1, b64Char i2, '=']
  | b0 :: b1 :: b2 :: rest =>
      let i0 := b0 >>> (2 : UInt8)
      let i1 := ((b0 &&& 0x03) <<< (4 : UInt8)) ||| (b1 >>> (4 : UInt8))
      let i2 := ((b1 &&& 0x0f) <<< (2 : UInt8)) ||| (b2 >>> (6 : UInt8))
      let i3 := b2 &&& 0x3f
      b64Char i0 :: b64Char i1 :: b64Char i2 :: b64Char i3 :: encodeStandardB64Chars rest

private def encodeStandardB64 (bs : List UInt8) : String :=
  String.ofList (encodeStandardB64Chars bs)

private def decodeStandardB64Chars : List Char → Option (List UInt8)
  | [] => some []
  | [c0, c1, '=', '='] => do
      let v0 ← b64Val c0
      let v1 ← b64Val c1
      if (v1 &&& 0x0f) != 0 then none
      else some [(v0 <<< (2 : UInt8)) ||| (v1 >>> (4 : UInt8))]
  | [c0, c1, c2, '='] => do
      let v0 ← b64Val c0
      let v1 ← b64Val c1
      let v2 ← b64Val c2
      if (v2 &&& 0x03) != 0 then none
      else
        let b0 := (v0 <<< (2 : UInt8)) ||| (v1 >>> (4 : UInt8))
        let b1 := ((v1 &&& 0x0f) <<< (4 : UInt8)) ||| (v2 >>> (2 : UInt8))
        some [b0, b1]
  | c0 :: c1 :: c2 :: c3 :: rest => do
      let v0 ← b64Val c0
      let v1 ← b64Val c1
      let v2 ← b64Val c2
      let v3 ← b64Val c3
      let tail ← decodeStandardB64Chars rest
      let b0 := (v0 <<< (2 : UInt8)) ||| (v1 >>> (4 : UInt8))
      let b1 := ((v1 &&& 0x0f) <<< (4 : UInt8)) ||| (v2 >>> (2 : UInt8))
      let b2 := ((v2 &&& 0x03) <<< (6 : UInt8)) ||| v3
      some (b0 :: b1 :: b2 :: tail)
  | _ => none

private def decodeStandardB64 (s : String) : Option (List UInt8) :=
  decodeStandardB64Chars s.toList

private def decodeUtf8Hex (hexStr : String) : Option String := do
  let bs ← decodeHex hexStr
  String.fromUTF8? (ByteArray.mk bs.toArray)

private def encodeUtf8Hex (s : String) : String :=
  encodeHex s.toUTF8.toList

private def decodeU16BeBytes : List UInt8 → Option (List UInt16)
  | [] => some []
  | [_] => none
  | hi :: lo :: rest => do
      let tail ← decodeU16BeBytes rest
      let u := UInt16.ofNat (hi.toNat * 256 + lo.toNat)
      some (u :: tail)

private def decodeU16Hex (hexStr : String) : Option (List UInt16) := do
  let bs ← decodeHex hexStr
  decodeU16BeBytes bs

private def encodeU16Hex (units : List UInt16) : String :=
  let bs := units.flatMap fun u =>
    [UInt8.ofNat (u.toNat / 256), UInt8.ofNat (u.toNat % 256)]
  encodeHex bs

private def iterateIncrementNonce : Nat → List UInt8 → Option (List UInt8)
  | 0, bs => some bs
  | k + 1, bs => do
      let next ← incrementNonce bs
      iterateIncrementNonce k next

private def splitByChar (sep : Char) (s : String) : List String :=
  let rec go (acc : List Char) (parts : List String) : List Char → List String
    | [] => (parts.reverse ++ [String.ofList acc.reverse])
    | c :: cs =>
        if c == sep then
          go [] (String.ofList acc.reverse :: parts) cs
        else
          go (c :: acc) parts cs
  go [] [] s.toList

private def stripLineEnding (s : String) : String :=
  let rec dropCrLf : List Char → List Char
    | '\n' :: rest => dropCrLf rest
    | '\r' :: rest => dropCrLf rest
    | cs => cs
  String.ofList (dropCrLf s.toList.reverse).reverse

private def parseOptHexStr (tok : String) : Option (Option String) :=
  if tok == "NONE" then
    some none
  else
    match tok.toList with
    | 'S' :: hexChars =>
        (decodeUtf8Hex (String.ofList hexChars)).map some
    | _ => none

private def formatOptHexStr : Option String → String
  | none => "NONE"
  | some s => "S" ++ encodeUtf8Hex s

private def formatHexList (xs : List String) : String :=
  match xs with
  | [] => "-"
  | _ => String.intercalate "," (xs.map fun s => "H" ++ encodeUtf8Hex s)

private def parseDecimalBytes (spec : String) : Option (List UInt8) :=
  if spec == "-" then
    some []
  else
    (splitByChar ',' spec).mapM fun tok => do
      let n ← tok.toNat?
      if n ≤ 255 then some (UInt8.ofNat n) else none

private def formatDecimalBytes (bs : List UInt8) : String :=
  match bs with
  | [] => "-"
  | _ => String.intercalate "," (bs.map fun b => toString b.toNat)

private def applyNetfluxEvent (st : ChannelSyncState) (tok : String) : Option ChannelSyncState :=
  match splitByChar ':' tok with
  | ["LIVE", payloadHex] => do
      let payload ← decodeUtf8Hex payloadHex
      some (onLiveBroadcast st payload)
  | ["HK_META", txStr, chanHex, vkTok] => do
      let tx ← txStr.toNat?
      let chan ← decodeUtf8Hex chanHex
      let vk ← parseOptHexStr vkTok
      some (onHistoryKeeperMsg st (.metadata tx chan vk))
  | ["HK_HIST", txStr, chanHex, payloadHex, timeStr] => do
      let tx ← txStr.toNat?
      let chan ← decodeUtf8Hex chanHex
      let payload ← decodeUtf8Hex payloadHex
      let timeMs ← timeStr.toNat?
      some (onHistoryKeeperMsg st (.historyEntry tx chan payload timeMs))
  | ["HK_HIST", txStr, chanHex, payloadHex] => do
      let tx ← txStr.toNat?
      let chan ← decodeUtf8Hex chanHex
      let payload ← decodeUtf8Hex payloadHex
      some (onHistoryKeeperMsg st (.historyEntry tx chan payload 0))
  | ["HK_DONE", txStr, chanHex] => do
      let tx ← txStr.toNat?
      let chan ← decodeUtf8Hex chanHex
      some (onHistoryKeeperMsg st (.syncDone tx chan))
  | ["HK_ERR", txStr, chanHex, errHex] => do
      let tx ← txStr.toNat?
      let chan ← decodeUtf8Hex chanHex
      let err ← decodeUtf8Hex errHex
      some (onHistoryKeeperMsg st (.channelError tx chan err))
  | _ => none

private def applyNetfluxEvents (st : ChannelSyncState) (eventsSpec : String) : Option ChannelSyncState :=
  if eventsSpec == "-" || eventsSpec.isEmpty then
    some st
  else
    (splitByChar ',' eventsSpec).foldlM applyNetfluxEvent st

private def handleCommand (line : String) : String :=
  match splitByChar '\t' line with
  | ["hex", bytesCsv] =>
      match parseDecimalBytes bytesCsv with
      | none => "ERR\tinvalid_bytes"
      | some bs =>
          let encoded := encodeHex bs
          if decodeHex encoded == some bs then
            s!"OK\t{encoded}"
          else
            "ERR\thex_roundtrip_failed"
  | ["hex_decode", utf8BytesCsv] =>
      match parseDecimalBytes utf8BytesCsv with
      | none => "ERR\tinvalid_bytes"
      | some utf8Bs =>
          match String.fromUTF8? (ByteArray.mk utf8Bs.toArray) with
          | none => "ERR\tinvalid_utf8"
          | some s =>
              match decodeHex s with
              | none => "ERR"
              | some bs => s!"OK\t{formatDecimalBytes bs}"
  | ["hash_b64", hexBytes] =>
      match decodeHex hexBytes with
      | none => "ERR\tinvalid_hex"
      | some bs =>
          let std := encodeStandardB64 bs
          let hashB64 := standardToHashB64 std
          let restored := cryptpadB64ToStandard hashB64
          if restored == std && decodeStandardB64 restored == some bs then
            s!"OK\t{hashB64}"
          else
            "ERR\thash_b64_roundtrip_failed"
  | ["broken_utf16", utf8Hex] =>
      match decodeUtf8Hex utf8Hex with
      | none => "ERR\tinvalid_utf8_hex"
      | some s =>
          let len := utf16Length s
          let brokenHex := encodeHex (brokenTextEncode s)
          s!"OK\t{len}\t{brokenHex}"
  | ["op_apply", docHex, offsetStr, toRemoveStr, insertHex] =>
      match decodeU16Hex docHex, offsetStr.toNat?, toRemoveStr.toNat?, decodeU16Hex insertHex with
      | some doc, some offset, some toRemove, some toInsert =>
          if offset + toRemove > doc.length then
            "ERR"
          else
            let op : Operation := { offset, toRemove, toInsert }
            let after := op.apply doc
            let inv := op.invert doc
            if inv.apply after != doc then
              "ERR\tinvert_roundtrip_failed"
            else
              let afterHex := encodeU16Hex after
              let invInsertHex := encodeU16Hex inv.toInsert
              s!"OK\t{afterHex}\t{inv.offset}\t{inv.toRemove}\t{invInsertHex}"
      | _, _, _, _ => "ERR\tinvalid_op_args"
  | ["sortify_lt", aHex, bHex] =>
      match decodeUtf8Hex aHex, decodeUtf8Hex bHex with
      | some a, some b =>
          if sortifyKeyLt a b then "true" else "false"
      | _, _ => "ERR\tinvalid_sortify_args"
  | ["blob_nonce", baseHex, kStr] =>
      match decodeHex baseHex, kStr.toNat? with
      | some base, some k =>
          if base.length != 24 then
            "ERR\tinvalid_nonce_len"
          else
            match iterateIncrementNonce k base with
            | none => "ERR"
            | some out =>
                if base == nonceForChunk 0 && out != nonceForChunk k then
                  "ERR\tnonce_for_chunk_mismatch"
                else
                  s!"OK\t{encodeHex out}"
      | _, _ => "ERR\tinvalid_blob_nonce_args"
  | ["netflux_sync", initPhaseStr, chanHex, txStr, eventsSpec] =>
      let initPhaseOpt : Option ChannelPhase :=
        match initPhaseStr with
        | "joining" => some .joining
        | "syncing" => some .syncingHistory
        | _ => none
      match initPhaseOpt, decodeUtf8Hex chanHex, txStr.toNat? with
      | some initPhase, some chanId, some txid =>
          let init : ChannelSyncState :=
            { chanId
              txid
              phase := initPhase
              validateKey := none
              applied := []
              liveQueue := [] }
          match applyNetfluxEvents init eventsSpec with
          | none => "ERR\tinvalid_netflux_events"
          | some finalSt =>
              let (phaseStr, errOpt) := match finalSt.phase with
                | .joining => ("joining", none)
                | .syncingHistory => ("syncing", none)
                | .ready => ("ready", none)
                | .errored code => ("errored", some code)
              let vkStr := formatOptHexStr finalSt.validateKey
              let appliedStr := formatHexList finalSt.applied
              let liveStr := formatHexList finalSt.liveQueue
              let errStr := formatOptHexStr errOpt
              s!"OK\t{phaseStr}\t{vkStr}\t{appliedStr}\t{liveStr}\t{errStr}"
      | _, _, _ => "ERR\tinvalid_netflux_args"
  | _ => "ERR\tunknown_command"

partial def repl (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) : IO Unit := do
  let raw ← stdin.getLine
  if raw.isEmpty then
    pure ()
  else
    let line := stripLineEnding raw
    let response := handleCommand line
    stdout.putStrLn response
    stdout.flush
    repl stdin stdout

end CryptPad.Oracle

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  CryptPad.Oracle.repl stdin stdout
