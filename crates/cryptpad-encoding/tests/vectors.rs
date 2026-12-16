//! Conformance test vectors for `cryptpad-encoding`.

use cryptpad_encoding::{
    EncodingError, broken_text_encode, decode_block_b64, decode_hash_b64, decode_hex,
    decode_standard_b64, encode_block_b64, encode_hash_b64, encode_hex, encode_standard_b64,
    sortify_json, sortify_key_lt, string_to_utf16, utf16_len, utf16_to_string,
};
use serde_json::json;

#[test]
fn seed18_hex_and_hash_b64_match_spec() {
    let seed: Vec<u8> = (0u8..18).collect();
    assert_eq!(encode_hex(&seed), "000102030405060708090a0b0c0d0e0f1011");
    assert_eq!(
        decode_hex("000102030405060708090a0b0c0d0e0f1011").ok(),
        Some(seed.clone())
    );
    assert_eq!(encode_hash_b64(&seed), "AAECAwQFBgcICQoLDA0ODxAR");
    assert_eq!(decode_hash_b64("AAECAwQFBgcICQoLDA0ODxAR").ok(), Some(seed));
}

#[test]
fn block_b64_keeps_padding_and_replaces_slashes() {
    let raw = [0xfbu8, 0xff, 0xfe];
    assert_eq!(encode_hash_b64(&raw), "+--+");
    let padded = [0xfbu8, 0xff];
    assert!(encode_block_b64(&padded).ends_with('='));
    assert!(!encode_block_b64(&padded).contains('/'));
    assert_eq!(
        decode_block_b64(&encode_block_b64(&padded)).ok(),
        Some(padded.to_vec())
    );
}

#[test]
fn b64_dialects_roundtrip_and_reject_invalid_input() {
    let sample = [0xfbu8, 0xff, 0xfe, 0x01];
    let standard = encode_standard_b64(&sample);
    assert_eq!(standard, "+//+AQ==");
    assert_eq!(decode_standard_b64(&standard).ok(), Some(sample.to_vec()));
    assert_eq!(
        decode_standard_b64("not valid!"),
        Err(EncodingError::InvalidBase64)
    );

    let hash_b64 = encode_hash_b64(&sample);
    assert_eq!(hash_b64, "+--+AQ");
    assert_eq!(decode_hash_b64(&hash_b64).ok(), Some(sample.to_vec()));
    assert_eq!(decode_hash_b64("A"), Err(EncodingError::InvalidBase64));

    let two_bytes = [0xfbu8, 0xff];
    let hash_two = encode_hash_b64(&two_bytes);
    assert_eq!(hash_two.len(), 3);
    assert_eq!(decode_hash_b64(&hash_two).ok(), Some(two_bytes.to_vec()));
}

#[test]
fn hex_decode_reports_length_and_character_errors() {
    assert_eq!(decode_hex("abc"), Err(EncodingError::InvalidHexLength));
    assert_eq!(decode_hex("0z"), Err(EncodingError::InvalidHexChar('z')));
}

#[test]
fn broken_text_encode_matches_spec_unicode_vector() {
    let s = "{\"content\":\"Hello 🚀 café\"}";
    assert_eq!(utf16_len(s), 27);
    let projected = broken_text_encode(s);
    assert_eq!(projected.len(), 27);
    assert_eq!(projected.get(18).copied(), Some(0x3D));
    assert_eq!(projected.get(19).copied(), Some(0x80));
    assert_eq!(projected.get(24).copied(), Some(0xE9));
}

#[test]
fn utf16_roundtrip_and_invalid_surrogate() {
    let text = "Hello 🚀 café";
    let units = string_to_utf16(text);
    assert_eq!(units.len(), utf16_len(text));
    assert_eq!(utf16_to_string(&units).ok().as_deref(), Some(text));
    assert_eq!(utf16_to_string(&[0xD800]), Err(EncodingError::InvalidUtf16));
}

#[test]
fn sortify_orders_canonical_uint_keys_before_strings() {
    let v = json!({"b": 1, "10": "ten", "2": "two", "01": "lead", "a": 2, "0": "zero"});
    assert_eq!(
        sortify_json(&v),
        r#"{"0":"zero","2":"two","10":"ten","01":"lead","a":2,"b":1}"#
    );
}

#[test]
fn sortify_key_lt_uses_utf16_order_and_arbitrary_uint_lengths() {
    assert!(sortify_key_lt("2", "10"));
    assert!(sortify_key_lt(
        "9999999999999999999999",
        "10000000000000000000000"
    ));
    assert!(sortify_key_lt("0", "00"));
    assert!(!sortify_key_lt("a", "a"));
    // In UTF-16, U+1F680 (0xD83D 0xDE80) sorts before U+E000 (0xE000).
    assert!(sortify_key_lt("🚀", "\u{E000}"));
}

#[test]
fn sortify_json_handles_nested_structures_and_escapes() {
    let v = json!({
        "arr": [true, false, null, {"2": 2, "1": 1}],
        "esc": "\"\\\u{0008}\u{000C}\n\r\t\u{0000}"
    });
    assert_eq!(
        sortify_json(&v),
        r#"{"arr":[true,false,null,{"1":1,"2":2}],"esc":"\"\\\b\f\n\r\t\u0000"}"#
    );
}
