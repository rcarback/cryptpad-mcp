//! Deterministic test vectors and error-path tests for `cryptpad-blob`.

use crypto_secretbox::aead::{Aead as _, KeyInit as _};
use crypto_secretbox::{Nonce, XSalsa20Poly1305};
use cryptpad_blob::{
    BlobError, CIPHER_CHUNK_LEN, ChunkNonce, MAX_METADATA_BOX_LEN, PLAIN_CHUNK_LEN,
    compute_encrypted_size, decrypt_blob, encrypt_blob_chunks,
};
use cryptpad_encoding::{decode_hex, encode_hex};
use serde_json::json;

/// Section 11.3 `cryptKey` used by the Section 11.7 blob test vector.
const SECTION_11_3_CRYPT_KEY_HEX: &str =
    "11a3e53b345f2327959f6daacf0ce6121987d2491251dcf550c95f6026f93a1d";

/// Section 11.7 exact 90-byte encrypted blob hex output.
const SECTION_11_7_BLOB_HEX: &str = "00387364748e2f6536f73559404e2bda3dd2173d1a7ff69905511547905d69644f2aad23ccb2f94d3b32bab4919f76218e9e121699ec32f333033d0e6dbe60f2011e1a8e050afc02bc64ae0f9eef27717b67aa3dcf292b7db3f5";

fn must_ok<T, E: core::fmt::Debug>(res: Result<T, E>) -> Option<T> {
    match res {
        Ok(val) => Some(val),
        Err(err) => {
            assert_eq!(format!("Err({err:?})"), "Ok");
            None
        }
    }
}

fn section_11_3_key() -> Option<[u8; 32]> {
    let bytes = must_ok(decode_hex(SECTION_11_3_CRYPT_KEY_HEX))?;
    must_ok(bytes.try_into())
}

#[test]
fn section_11_7_exact_90_byte_vector_and_round_trip() {
    let Some(key) = section_11_3_key() else {
        return;
    };
    let metadata = json!({"name": "hello.txt", "type": "text/plain"});
    let plaintext = b"Hello CryptPad!\n";

    let Some(meta_json) = must_ok(serde_json::to_vec(&metadata)) else {
        return;
    };
    assert_eq!(meta_json.len(), 40);
    assert_eq!(compute_encrypted_size(plaintext.len(), meta_json.len()), 90);

    let Some(pieces) = must_ok(encrypt_blob_chunks(plaintext, &metadata, &key)) else {
        return;
    };
    assert_eq!(pieces.len(), 2);
    assert_eq!(pieces.first().map(Vec::len), Some(2 + 56));
    assert_eq!(pieces.get(1).map(Vec::len), Some(plaintext.len() + 16));

    let concatenated: Vec<u8> = pieces.into_iter().flatten().collect();
    assert_eq!(concatenated.len(), 90);
    assert_eq!(encode_hex(&concatenated), SECTION_11_7_BLOB_HEX);

    let Some(decrypted) = must_ok(decrypt_blob(&concatenated, &key)) else {
        return;
    };
    assert_eq!(decrypted.metadata, metadata);
    assert_eq!(decrypted.content, plaintext);

    let debug_str = format!("{decrypted:?}");
    assert!(!debug_str.contains("Hello CryptPad!"));
    assert!(!debug_str.contains("hello.txt"));
}

#[test]
fn multi_chunk_three_chunk_round_trip_and_nonces() {
    let Some(key) = section_11_3_key() else {
        return;
    };
    let metadata = json!({"name": "multi.bin", "type": "application/octet-stream"});
    let plain_len = 2 * PLAIN_CHUNK_LEN + 17;
    let plaintext: Vec<u8> = (0..plain_len)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();

    let Some(meta_json) = must_ok(serde_json::to_vec(&metadata)) else {
        return;
    };
    let expected_size = compute_encrypted_size(plain_len, meta_json.len());

    let Some(pieces) = must_ok(encrypt_blob_chunks(&plaintext, &metadata, &key)) else {
        return;
    };
    // Piece 0: prefix || metadata_box (nonce 0)
    // Pieces 1..=3: three data chunks (nonces 1, 2, 3)
    assert_eq!(pieces.len(), 4);
    assert_eq!(pieces.get(1).map(Vec::len), Some(CIPHER_CHUNK_LEN));
    assert_eq!(pieces.get(2).map(Vec::len), Some(CIPHER_CHUNK_LEN));
    assert_eq!(pieces.get(3).map(Vec::len), Some(17 + 16));

    let concatenated: Vec<u8> = pieces.into_iter().flatten().collect();
    assert_eq!(concatenated.len(), expected_size);

    let Some(decrypted) = must_ok(decrypt_blob(&concatenated, &key)) else {
        return;
    };
    assert_eq!(decrypted.metadata, metadata);
    assert_eq!(decrypted.content, plaintext);

    // Verify chunk nonce progression 0 -> 1 -> 2 -> 3 and byte-carry behavior.
    let mut nonce = ChunkNonce::zero();
    assert_eq!(nonce.as_bytes(), &[0u8; 24]);

    for expected_last in [1u8, 2, 3] {
        let Some(()) = must_ok(nonce.increment()) else {
            return;
        };
        let mut expected = [0u8; 24];
        if let Some(last) = expected.last_mut() {
            *last = expected_last;
        }
        assert_eq!(nonce.as_bytes(), &expected);
    }

    let mut carry_nonce = ChunkNonce([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF,
    ]);
    let Some(()) = must_ok(carry_nonce.increment()) else {
        return;
    };
    assert_eq!(
        carry_nonce.as_bytes(),
        &[
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0
        ]
    );
}

#[test]
fn empty_plaintext_round_trip() {
    let Some(key) = section_11_3_key() else {
        return;
    };
    let metadata = json!({"name": "empty.txt", "type": "text/plain"});
    let Some(meta_json) = must_ok(serde_json::to_vec(&metadata)) else {
        return;
    };

    let Some(pieces) = must_ok(encrypt_blob_chunks(&[], &metadata, &key)) else {
        return;
    };
    assert_eq!(pieces.len(), 1);

    let concatenated: Vec<u8> = pieces.into_iter().flatten().collect();
    assert_eq!(
        concatenated.len(),
        compute_encrypted_size(0, meta_json.len())
    );

    let Some(decrypted) = must_ok(decrypt_blob(&concatenated, &key)) else {
        return;
    };
    assert_eq!(decrypted.metadata, metadata);
    assert!(decrypted.content.is_empty());
}

#[test]
fn exact_single_chunk_and_max_metadata_boundary_round_trip() {
    let Some(key) = section_11_3_key() else {
        return;
    };
    // JSON `{"pad":"aaa..."}` has 10 bytes of framing, so 65_509 'a's -> 65_519 JSON bytes -> 65_535 box bytes.
    let max_value = "a".repeat(65_509);
    let metadata = json!({"pad": max_value});
    let plaintext = vec![0xABu8; PLAIN_CHUNK_LEN];

    let Some(meta_json) = must_ok(serde_json::to_vec(&metadata)) else {
        return;
    };
    assert_eq!(meta_json.len(), 65_519);

    let Some(pieces) = must_ok(encrypt_blob_chunks(&plaintext, &metadata, &key)) else {
        return;
    };
    assert_eq!(pieces.len(), 2);
    assert_eq!(pieces.first().map(Vec::len), Some(2 + MAX_METADATA_BOX_LEN));
    assert_eq!(pieces.get(1).map(Vec::len), Some(CIPHER_CHUNK_LEN));

    let concatenated: Vec<u8> = pieces.into_iter().flatten().collect();
    assert_eq!(
        concatenated.len(),
        compute_encrypted_size(plaintext.len(), meta_json.len())
    );

    let Some(decrypted) = must_ok(decrypt_blob(&concatenated, &key)) else {
        return;
    };
    assert_eq!(decrypted.metadata, metadata);
    assert_eq!(decrypted.content, plaintext);
}

#[test]
fn error_truncated_prefix() {
    let Some(key) = section_11_3_key() else {
        return;
    };
    assert_eq!(decrypt_blob(&[], &key), Err(BlobError::TruncatedPrefix));
    assert_eq!(decrypt_blob(&[0x00], &key), Err(BlobError::TruncatedPrefix));
}

#[test]
fn error_truncated_metadata() {
    let Some(key) = section_11_3_key() else {
        return;
    };
    // Prefix claims 56 bytes of metadata box, but only 10 bytes follow.
    let mut buf = vec![0x00, 0x38];
    buf.extend_from_slice(&[0u8; 10]);
    assert_eq!(
        decrypt_blob(&buf, &key),
        Err(BlobError::TruncatedMetadata {
            expected: 56,
            actual: 10,
        })
    );
}

#[test]
fn error_decryption_failed_on_flipped_tag_byte_and_wrong_key() {
    let Some(key) = section_11_3_key() else {
        return;
    };
    let Some(mut blob) = must_ok(decode_hex(SECTION_11_7_BLOB_HEX)) else {
        return;
    };

    // Wrong key must fail authentication.
    let wrong_key = [0x42u8; 32];
    assert_eq!(
        decrypt_blob(&blob, &wrong_key),
        Err(BlobError::DecryptionFailed)
    );

    // Flip a byte in the metadata Poly1305 tag (first byte after 2-byte prefix).
    if let Some(byte) = blob.get_mut(2) {
        *byte ^= 0x01;
    }
    assert_eq!(decrypt_blob(&blob, &key), Err(BlobError::DecryptionFailed));

    // Flip a byte in the data chunk Poly1305 tag.
    let Some(mut blob2) = must_ok(decode_hex(SECTION_11_7_BLOB_HEX)) else {
        return;
    };
    if let Some(byte) = blob2.get_mut(2 + 56) {
        *byte ^= 0x80;
    }
    assert_eq!(decrypt_blob(&blob2, &key), Err(BlobError::DecryptionFailed));
}

#[test]
fn error_metadata_too_large() {
    let Some(key) = section_11_3_key() else {
        return;
    };
    // JSON serialization of `{"pad":"aaa..."}` has 10 bytes of framing (`{"pad":""}`),
    // so 65_510 'a' bytes yields 65_520 bytes of JSON (> 65_519), box len = 65_536 > 65_535.
    let oversized_value = "a".repeat(65_510);
    let metadata = json!({"pad": oversized_value});
    assert_eq!(
        encrypt_blob_chunks(b"x", &metadata, &key),
        Err(BlobError::MetadataTooLarge {
            actual: 65_536,
            max: MAX_METADATA_BOX_LEN,
        })
    );
}

#[test]
fn error_nonce_overflow() {
    let mut nonce = ChunkNonce([0xFF; 24]);
    assert_eq!(nonce.increment(), Err(BlobError::NonceOverflow));
    // Nonce must remain unchanged after overflow error.
    assert_eq!(nonce.as_bytes(), &[0xFF; 24]);
}

#[test]
fn error_invalid_metadata_json() {
    let Some(key) = section_11_3_key() else {
        return;
    };
    let cipher = XSalsa20Poly1305::new((&key).into());
    let nonce = ChunkNonce::zero();
    let Some(meta_box) =
        must_ok(cipher.encrypt(Nonce::from_slice(nonce.as_bytes()), b"{not json".as_slice()))
    else {
        return;
    };
    let Some(meta_len) = must_ok(u16::try_from(meta_box.len())) else {
        return;
    };

    let mut blob = Vec::with_capacity(2 + meta_box.len());
    blob.extend_from_slice(&meta_len.to_be_bytes());
    blob.extend_from_slice(&meta_box);

    match decrypt_blob(&blob, &key) {
        Err(BlobError::InvalidMetadataJson(msg)) => assert!(!msg.is_empty()),
        Ok(_)
        | Err(
            BlobError::TruncatedPrefix
            | BlobError::TruncatedMetadata { .. }
            | BlobError::EncryptionFailed
            | BlobError::DecryptionFailed
            | BlobError::MetadataTooLarge { .. }
            | BlobError::NonceOverflow,
        ) => {
            assert_eq!(
                "unexpected result",
                "Err(BlobError::InvalidMetadataJson(_))"
            );
        }
    }
}
