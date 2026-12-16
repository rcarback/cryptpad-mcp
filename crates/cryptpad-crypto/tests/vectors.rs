//! Deterministic protocol conformance vectors for `cryptpad-crypto`.

use crypto_secretbox::aead::{Aead as _, KeyInit as _};
use crypto_secretbox::{Nonce, XSalsa20Poly1305};
use cryptpad_crypto::{
    ChannelId, CryptoError, PadKeys, PadMode, block_url_path, decrypt_login_block, decrypt_wire,
    derive_account, derive_edit2, derive_file2, derive_view2, encrypt_wire,
    encrypt_wire_with_nonce, parse_file_url, parse_pad_url, resolve_pad_keys, sign_attached,
    sign_detached,
};
use cryptpad_encoding::{
    decode_hash_b64, decode_hex, decode_standard_b64, encode_hash_b64, encode_hex,
    encode_standard_b64,
};
use serde_json::json;

fn must_ok<T, E: core::fmt::Debug>(res: Result<T, E>) -> Option<T> {
    match res {
        Ok(val) => Some(val),
        Err(err) => {
            assert_eq!(format!("Err({err:?})"), "Ok");
            None
        }
    }
}

fn must_some<T>(opt: Option<T>, context: &str) -> Option<T> {
    if opt.is_none() {
        assert_eq!(format!("None({context})"), "Some");
    }
    opt
}

#[test]
fn test_v2_pad_no_password_matches_spec() {
    let edit_key_str = "AAECAwQFBgcICQoLDA0ODxAR";
    let Some(parsed_full) = must_ok(parse_pad_url(&format!(
        "https://cryptpad.example/code/#/2/code/edit/{edit_key_str}/"
    ))) else {
        return;
    };
    assert_eq!(parsed_full.origin, "https://cryptpad.example");
    assert_eq!(parsed_full.app, "code");
    assert_eq!(parsed_full.version, 2);
    assert_eq!(parsed_full.mode, PadMode::Edit);
    assert_eq!(parsed_full.key_str, edit_key_str);
    assert!(!parsed_full.has_password);

    // Pre-flight ruling: relative CryptDrive href must also parse with empty origin.
    let Some(parsed_rel) = must_ok(parse_pad_url(&format!(
        "/code/#/2/code/edit/{edit_key_str}/"
    ))) else {
        return;
    };
    assert_eq!(parsed_rel.origin, "");
    assert_eq!(parsed_rel.app, "code");
    assert_eq!(parsed_rel.version, 2);
    assert_eq!(parsed_rel.mode, PadMode::Edit);
    assert_eq!(parsed_rel.key_str, edit_key_str);
    assert!(!parsed_rel.has_password);

    // Bare v2 hash (e.g. login block User_hash) also parses cleanly.
    let Some(parsed_bare) = must_ok(parse_pad_url(&format!("/2/drive/edit/{edit_key_str}/")))
    else {
        return;
    };
    assert_eq!(parsed_bare.origin, "");
    assert_eq!(parsed_bare.app, "drive");
    assert_eq!(parsed_bare.mode, PadMode::Edit);
    assert_eq!(parsed_bare.key_str, edit_key_str);
    assert!(!parsed_bare.has_password);

    let Some(edit_keys) = must_ok(derive_edit2(edit_key_str, None)) else {
        return;
    };
    assert_eq!(edit_keys.edit_key_str, edit_key_str);
    assert_eq!(
        edit_keys.view.view_key_str,
        "lZ9tqs8M5hIZh9JJElHc9VDJX2Am+TodlqD0FkyxxkI"
    );
    assert_eq!(
        edit_keys.view.channel,
        ChannelId("f8925f8bcc931605204b6c745224658d".to_owned())
    );
    let Some(chan_bytes) = must_ok(decode_hex(&edit_keys.view.channel.0)) else {
        return;
    };
    assert_eq!(encode_hash_b64(&chan_bytes), "+JJfi8yTFgUgS2x0UiRljQ");
    assert_eq!(
        encode_hex(&edit_keys.view.crypt_key),
        "29c2f07ab887a6c992506a010520b9acf2c543bd1fe943fbe077c6ada434c3f1"
    );
    assert_eq!(
        encode_standard_b64(&edit_keys.validate_key),
        "+wJh6tM8SIhYW2b6KmHrbuke1am7H6YyNY7/gaHVDE8="
    );
    assert_eq!(
        encode_standard_b64(&edit_keys.sign_key),
        "DvaowZ4ZpGbboxOeKkARdb657gH7Vqj8EaPlOzRfIyf7AmHq0zxIiFhbZvoqYetu6R7VqbsfpjI1jv+BodUMTw=="
    );
    assert_eq!(
        encode_standard_b64(&edit_keys.secondary_key),
        "J+6fErt4zZNSBzyjkuhRVnwYmSJutrwbGj1/R0/OJJw="
    );
    assert_eq!(
        encode_standard_b64(&edit_keys.view.secondary_validate_key),
        "n8YB7kuWzJ909/VdT8A9i2pXbFQGwoLuZ7uZQq2sj0w="
    );

    // derive_view2 parity
    let Some(view_keys) = must_ok(derive_view2(&edit_keys.view.view_key_str, None)) else {
        return;
    };
    assert_eq!(view_keys, edit_keys.view);

    // resolve_pad_keys parity for both edit and view URLs
    let Some(resolved_edit) = must_ok(resolve_pad_keys(&parsed_full, None)) else {
        return;
    };
    assert_eq!(resolved_edit, PadKeys::Edit(edit_keys));

    let Some(parsed_view) = must_ok(parse_pad_url(
        "https://cryptpad.example/code/#/2/code/view/lZ9tqs8M5hIZh9JJElHc9VDJX2Am+TodlqD0FkyxxkI/",
    )) else {
        return;
    };
    let Some(resolved_view) = must_ok(resolve_pad_keys(&parsed_view, None)) else {
        return;
    };
    assert_eq!(resolved_view, PadKeys::View(view_keys));
}

#[test]
fn test_v2_pad_with_password_hunter2_matches_spec() {
    let edit_key_str = "AAECAwQFBgcICQoLDA0ODxAR";
    let Some(parsed) = must_ok(parse_pad_url(&format!(
        "https://cryptpad.example/code/#/2/code/edit/{edit_key_str}/p/"
    ))) else {
        return;
    };
    assert!(parsed.has_password);

    let Some(resolved) = must_ok(resolve_pad_keys(&parsed, Some("hunter2"))) else {
        return;
    };
    let keys = match resolved {
        PadKeys::Edit(k) => k,
        PadKeys::View(_) => {
            assert_eq!("PadKeys::View", "PadKeys::Edit");
            return;
        }
    };
    assert_eq!(
        keys.view.view_key_str,
        "kYYbRUtR7bek+V4s5Qe6sIxwyLUSiIF8erXjx5ZGYyo"
    );
    assert_eq!(
        keys.view.channel,
        ChannelId("cca678583f374eadaabbedc87b95a651".to_owned())
    );
    assert_eq!(
        encode_hex(&keys.view.crypt_key),
        "415ff6ffd2756abaa72cc59edfa41021bef3e902d94e10f88d654b2ad88a0de2"
    );
    assert_eq!(
        encode_standard_b64(&keys.validate_key),
        "Ru+s2cXwLdcV1pB3eyuUkxRbdDfp7I4eDUtrQ81CaO0="
    );

    let Some(view_only) = must_ok(derive_view2(&keys.view.view_key_str, Some("hunter2"))) else {
        return;
    };
    assert_eq!(view_only, keys.view);
}

#[test]
fn test_v2_file_matches_spec() {
    let file_key_str = "AAECAwQFBgcICQoLDA0ODxAR";
    let Some(parsed_full) = must_ok(parse_file_url(&format!(
        "http://127.0.0.1:3000/file/#/2/file/{file_key_str}/"
    ))) else {
        return;
    };
    assert_eq!(parsed_full.origin, "http://127.0.0.1:3000");
    assert_eq!(parsed_full.key_str, file_key_str);
    assert!(!parsed_full.has_password);

    // Pre-flight ruling: relative CryptDrive / Office file href must parse with empty origin.
    let Some(parsed_rel) = must_ok(parse_file_url(&format!("/file/#/2/file/{file_key_str}/p/")))
    else {
        return;
    };
    assert_eq!(parsed_rel.origin, "");
    assert_eq!(parsed_rel.key_str, file_key_str);
    assert!(parsed_rel.has_password);

    let Some(keys) = must_ok(derive_file2(file_key_str, None)) else {
        return;
    };
    assert_eq!(keys.file_key_str, file_key_str);
    assert_eq!(keys.channel.0.len(), 48);
    assert_eq!(
        keys.channel,
        ChannelId("0ef6a8c19e19a466dba3139e2a401175beb9ee01fb56a8fc".to_owned())
    );
    let Some(prefix) = must_some(keys.channel.0.get(..2), "channel prefix") else {
        return;
    };
    assert_eq!(
        format!("/blob/{prefix}/{}", keys.channel.0),
        "/blob/0e/0ef6a8c19e19a466dba3139e2a401175beb9ee01fb56a8fc"
    );
    assert_eq!(
        encode_hex(&keys.crypt_key),
        "11a3e53b345f2327959f6daacf0ce6121987d2491251dcf550c95f6026f93a1d"
    );
}

#[test]
fn test_wire_envelope_matches_spec_and_rejects_bad_sig() {
    let Some(keys) = must_ok(derive_edit2("AAECAwQFBgcICQoLDA0ODxAR", None)) else {
        return;
    };
    let msg1 = r#"[2,[[0,0,"{\"content\":\"Hi 🚀\"}"],"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],"a4b411975be1d48a91f0ebfcd967add000f69564b2dc5ee644b87bf2bbfd786f"]"#;
    let nonce: [u8; 24] = core::array::from_fn(|i| u8::try_from(i).unwrap_or(0));

    let Some(wire) = must_ok(encrypt_wire_with_nonce(msg1, nonce, &keys)) else {
        return;
    };
    let expected_wire = "PvX78oQ9U8MKObz6Uk7NeV3rPs/SMDfe10CRbCZFUpR/clHE7kQ1C21kZuXqQH8VzNX92OlWOstCf7i12b+PBUFBRUNBd1FGQmdjSUNRb0xEQTBPRHhBUkVoTVVGUllYfFVUeWNZMXp3ckpvZjdwSTM2dUNiWjB6RTN4bkVkU2dIVTlZNVltY3h1UEhpQTUxaHN6eTNweEtONHova25menVPc3BtZjRya2cwem1MMzJETWdFeXE1bkMzODRVTUkra1d5cDFxYXBuYklrVHdtQ2cyYlV2V1J3bGFLN1dFR2RxUFovRG9KUVhFN3ZNTytObU5uRWxZTi9SYTNSdFJwZVpZcUhVc3RzUTJHWWNkZ3pMWjJkdGVLUG55YUszL25GKzJ2ZTlyNzMxS2hRbURqbzVyQlliZFY5aHg3MWpkeVBKUnkzbHQxOHU5Y0t0VWVnWGtYZmZudDF0dCtXQQ==";
    assert_eq!(wire, expected_wire);

    let Some(decrypted) = must_ok(decrypt_wire(
        &wire,
        &keys.view.crypt_key,
        Some(&keys.validate_key),
    )) else {
        return;
    };
    assert_eq!(
        decrypted.server_hash_prefix,
        "PvX78oQ9U8MKObz6Uk7NeV3rPs/SMDfe10CRbCZFUpR/clHE7kQ1C21kZuXqQH8V"
    );
    assert!(!decrypted.is_checkpoint);
    assert_eq!(decrypted.plaintext, msg1);

    // Optional signature skip (trusted history keeper replay).
    let Some(decrypted_unverified) = must_ok(decrypt_wire(&wire, &keys.view.crypt_key, None))
    else {
        return;
    };
    assert_eq!(decrypted_unverified, decrypted);

    // Checkpoint message (Section 11.5) must get exact `cp|xtytNufLom4=|` prefix.
    let checkpoint = r#"[4,[[0,20,"{\"content\":\"Hi 🚀!\"}"],"95f737ea22a304054dec56c8a2e2f6e8b57f1a017536d1cc8417cc72053a8d37"],"f1154c8c5e599d2372b701876b7d2ae12db7e9ddc01378b74af2526c84e52e1d"]"#;
    let Some(cp_wire) = must_ok(encrypt_wire_with_nonce(checkpoint, nonce, &keys)) else {
        return;
    };
    assert!(cp_wire.starts_with("cp|xtytNufLom4=|"));
    let Some(cp_decrypted) = must_ok(decrypt_wire(
        &cp_wire,
        &keys.view.crypt_key,
        Some(&keys.validate_key),
    )) else {
        return;
    };
    assert!(cp_decrypted.is_checkpoint);
    assert_eq!(cp_decrypted.plaintext, checkpoint);
    assert_eq!(
        cp_decrypted.server_hash_prefix,
        cp_wire.chars().take(64).collect::<String>()
    );

    // Legacy checkpoint prefix without cp_id (`cp|<wire_msg>`).
    let legacy_cp = format!("cp|{wire}");
    let Some(legacy_cp_dec) = must_ok(decrypt_wire(
        &legacy_cp,
        &keys.view.crypt_key,
        Some(&keys.validate_key),
    )) else {
        return;
    };
    assert!(legacy_cp_dec.is_checkpoint);
    assert_eq!(legacy_cp_dec.plaintext, msg1);

    // Flipping a byte in the decoded signed envelope must fail with InvalidSignature.
    let Some(mut raw_signed) = must_ok(decode_standard_b64(&wire)) else {
        return;
    };
    let Some(first) = must_some(raw_signed.first_mut(), "first byte") else {
        return;
    };
    *first ^= 0x01;
    let tampered_wire = encode_standard_b64(&raw_signed);
    assert_eq!(
        decrypt_wire(
            &tampered_wire,
            &keys.view.crypt_key,
            Some(&keys.validate_key)
        ),
        Err(CryptoError::InvalidSignature)
    );

    // Wrong symmetric key must fail with DecryptionFailed.
    let mut wrong_key = keys.view.crypt_key;
    if let Some(first_key_byte) = wrong_key.first_mut() {
        *first_key_byte ^= 0x01;
    }
    assert_eq!(
        decrypt_wire(&wire, &wrong_key, Some(&keys.validate_key)),
        Err(CryptoError::DecryptionFailed)
    );

    // Random-nonce roundtrip + legacy bencode prefix stripping.
    let Some(legacy_wire) = must_ok(encrypt_wire("17:hello from legacy", &keys)) else {
        return;
    };
    let Some(legacy_dec) = must_ok(decrypt_wire(
        &legacy_wire,
        &keys.view.crypt_key,
        Some(&keys.validate_key),
    )) else {
        return;
    };
    assert_eq!(legacy_dec.plaintext, "hello from legacy");
}

#[test]
fn test_scrypt_login_matches_spec() {
    let Some(account) = must_ok(derive_account("alice", "correct horse battery staple", "")) else {
        return;
    };
    assert_eq!(
        encode_hex(&account.encryption_seed),
        "cb451f17ade9d602a29cd9796fb48a79ede9"
    );
    assert_eq!(
        encode_hex(&account.channel_seed),
        "2311c11189308eca60c273953e31b115"
    );
    assert_eq!(
        encode_standard_b64(&account.curve_public),
        "aDIojddNEGReW6SxXXF4/emI9pt93Y7QZ+fJaQQdtU4="
    );
    assert_eq!(
        encode_standard_b64(&account.ed_public),
        "/Yfm9dFxSmFeGwYwlXh8ahYFpFskqD7XN93Ca4ixEu0="
    );
    assert_eq!(
        encode_standard_b64(&account.block_sign_public),
        "Xbaj0mNiwNVEvUbLeBmxFLHrev4iDiROwCQN6H7SRnA="
    );
    assert_eq!(
        encode_hex(&account.block_symmetric),
        "dee16f4eba3c48fd20ca762c8483e0a55d2318c33e536e3cb6ec369651c847ff"
    );
    assert_eq!(
        block_url_path(&account),
        "/block/Xb/Xbaj0mNiwNVEvUbLeBmxFLHrev4iDiROwCQN6H7SRnA="
    );

    // Custom salt changes derived keys.
    let Some(salted) = must_ok(derive_account(
        "alice",
        "correct horse battery staple",
        "instance-salt",
    )) else {
        return;
    };
    assert_ne!(salted.block_symmetric, account.block_symmetric);

    // Login block decryption roundtrip (version byte 0x00 || nonce_24 || secretbox).
    let payload = json!({"User_hash": "/2/drive/edit/AAECAwQFBgcICQoLDA0ODxAR/"});
    let Some(payload_bytes) = must_ok(serde_json::to_vec(&payload)) else {
        return;
    };
    let nonce_bytes = [0x42u8; 24];
    let cipher = XSalsa20Poly1305::new((&account.block_symmetric).into());
    let Some(ciphertext) =
        must_ok(cipher.encrypt(Nonce::from_slice(&nonce_bytes), payload_bytes.as_slice()))
    else {
        return;
    };
    let mut raw_block = Vec::with_capacity(1 + 24 + ciphertext.len());
    raw_block.push(0x00);
    raw_block.extend_from_slice(&nonce_bytes);
    raw_block.extend_from_slice(&ciphertext);

    let Some(decrypted) = must_ok(decrypt_login_block(&raw_block, &account.block_symmetric)) else {
        return;
    };
    assert_eq!(decrypted, payload);

    // Unsupported login block version rejected.
    let mut bad_version = raw_block.clone();
    if let Some(first) = bad_version.first_mut() {
        *first = 0x01;
    }
    assert_eq!(
        decrypt_login_block(&bad_version, &account.block_symmetric),
        Err(CryptoError::UnsupportedVersion(1))
    );

    // Detached and attached signing consistency.
    let msg = b"upload-cookie|12345";
    let Some(detached) = must_ok(sign_detached(msg, &account.ed_secret)) else {
        return;
    };
    let Some(attached) = must_ok(sign_attached(msg, &account.ed_secret)) else {
        return;
    };
    assert_eq!(attached.len(), 64 + msg.len());
    assert_eq!(attached.get(..64), Some(detached.as_slice()));
    assert_eq!(attached.get(64..), Some(msg.as_slice()));

    // Mismatched public half in 64-byte secret key is rejected.
    let mut bad_secret = account.ed_secret;
    if let Some(last) = bad_secret.last_mut() {
        *last ^= 0xFF;
    }
    assert_eq!(
        sign_detached(msg, &bad_secret),
        Err(CryptoError::InvalidSecretKey)
    );
}

#[test]
fn test_password_protected_url_requires_password() {
    let Some(parsed) = must_ok(parse_pad_url(
        "https://cryptpad.example/code/#/2/code/edit/AAECAwQFBgcICQoLDA0ODxAR/p/",
    )) else {
        return;
    };
    assert!(parsed.has_password);
    assert_eq!(
        resolve_pad_keys(&parsed, None),
        Err(CryptoError::PasswordRequired)
    );
    assert_eq!(
        resolve_pad_keys(&parsed, Some("")),
        Err(CryptoError::PasswordRequired)
    );
    assert_eq!(
        decode_hash_b64("AAECAwQFBgcICQoLDA0ODxAR").map(|b| b.len()),
        Ok(18)
    );
}

#[test]
fn test_url_and_key_error_paths() {
    assert_eq!(
        parse_pad_url("https://cryptpad.example/code/#/1/code/edit/AAECAwQFBgcICQoLDA0ODxAR/"),
        Err(CryptoError::UnsupportedVersion(1))
    );
    assert_eq!(
        parse_file_url("https://cryptpad.example/file/#/1/file/AAECAwQFBgcICQoLDA0ODxAR/"),
        Err(CryptoError::UnsupportedVersion(1))
    );
    assert!(parse_pad_url("https://cryptpad.example/code/").is_err());
    assert!(parse_pad_url("ftp://cryptpad.example/code/#/2/code/edit/abc/").is_err());
    assert!(parse_pad_url("/code/#/2/code/invalid/abc/").is_err());
    assert!(parse_file_url("/file/#/2/pad/abc/").is_err());

    assert_eq!(
        derive_edit2("AAAA", None),
        Err(CryptoError::InvalidKeyLength {
            expected: 18,
            actual: 3,
        })
    );
    assert_eq!(
        derive_view2("AAAA", None),
        Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: 3,
        })
    );
    assert_eq!(
        derive_file2("AAAA", None),
        Err(CryptoError::InvalidKeyLength {
            expected: 18,
            actual: 3,
        })
    );
    assert!(decrypt_login_block(&[], &[0u8; 32]).is_err());
    assert!(decrypt_login_block(&[0u8; 10], &[0u8; 32]).is_err());
}

#[test]
fn test_debug_redacts_secrets() {
    let Some(parsed) = must_ok(parse_pad_url(
        "https://cryptpad.example/code/#/2/code/edit/AAECAwQFBgcICQoLDA0ODxAR/",
    )) else {
        return;
    };
    let parsed_dbg = format!("{parsed:?}");
    assert!(!parsed_dbg.contains("AAECAwQFBgcICQoLDA0ODxAR"));

    let Some(keys) = must_ok(derive_edit2("AAECAwQFBgcICQoLDA0ODxAR", None)) else {
        return;
    };
    let keys_dbg = format!("{keys:?}");
    assert!(!keys_dbg.contains("AAECAwQFBgcICQoLDA0ODxAR"));
    assert!(!keys_dbg.contains("lZ9tqs8M5hIZh9JJElHc9VDJX2Am+TodlqD0FkyxxkI"));

    let Some(wire) = must_ok(encrypt_wire("super-secret-plaintext", &keys)) else {
        return;
    };
    let Some(dec) = must_ok(decrypt_wire(
        &wire,
        &keys.view.crypt_key,
        Some(&keys.validate_key),
    )) else {
        return;
    };
    let dec_dbg = format!("{dec:?}");
    assert!(!dec_dbg.contains("super-secret-plaintext"));

    let Some(parsed_file) = must_ok(parse_file_url(
        "https://cryptpad.example/file/#/2/file/AAECAwQFBgcICQoLDA0ODxAR/",
    )) else {
        return;
    };
    let parsed_file_dbg = format!("{parsed_file:?}");
    assert!(!parsed_file_dbg.contains("AAECAwQFBgcICQoLDA0ODxAR"));
    assert!(parsed_file_dbg.contains("[REDACTED]"));

    let Some(file_keys) = must_ok(derive_file2("AAECAwQFBgcICQoLDA0ODxAR", None)) else {
        return;
    };
    let file_keys_dbg = format!("{file_keys:?}");
    assert!(!file_keys_dbg.contains("AAECAwQFBgcICQoLDA0ODxAR"));
    assert!(!file_keys_dbg.contains(&format!("{:?}", file_keys.crypt_key)));
    assert!(file_keys_dbg.contains("[REDACTED]"));

    let Some(account_keys) = must_ok(derive_account("alice", "super-secret-password", "salt"))
    else {
        return;
    };
    let account_dbg = format!("{account_keys:?}");
    assert!(!account_dbg.contains(&format!("{:?}", account_keys.encryption_seed)));
    assert!(!account_dbg.contains(&format!("{:?}", account_keys.channel_seed)));
    assert!(!account_dbg.contains(&format!("{:?}", account_keys.curve_secret)));
    assert!(!account_dbg.contains(&format!("{:?}", account_keys.ed_secret)));
    assert!(!account_dbg.contains(&format!("{:?}", account_keys.block_sign_secret)));
    assert!(!account_dbg.contains(&format!("{:?}", account_keys.block_symmetric)));
    assert!(account_dbg.contains("[REDACTED]"));
}

fn assert_invalid_url<T: core::fmt::Debug>(res: Result<T, CryptoError>) -> Option<CryptoError> {
    match res {
        Err(err @ CryptoError::InvalidUrl(_)) => Some(err),
        other => {
            assert_eq!(format!("{other:?}"), "Err(InvalidUrl(..))");
            None
        }
    }
}

#[test]
fn test_malformed_url_errors_redact_fragment_segments() {
    let secret = "SECRETKEY123456789012345";

    let pad_cases = [
        format!("/code/#/2/edit/{secret}/"),
        format!("/code/#/2/edit/{secret}/p/"),
        format!("/code/#/{secret}/code/edit/AAECAwQFBgcICQoLDA0ODxAR/"),
    ];
    for url in &pad_cases {
        let Some(err) = assert_invalid_url(parse_pad_url(url)) else {
            return;
        };
        assert!(!err.to_string().contains(secret));
        assert!(!format!("{err:?}").contains(secret));
    }

    let file_cases = [
        format!("/file/#/2/{secret}/"),
        format!("/file/#/2/{secret}/p/"),
        format!("/file/#/{secret}/file/AAECAwQFBgcICQoLDA0ODxAR/"),
    ];
    for url in &file_cases {
        let Some(err) = assert_invalid_url(parse_file_url(url)) else {
            return;
        };
        assert!(!err.to_string().contains(secret));
        assert!(!format!("{err:?}").contains(secret));
    }
}

#[test]
fn test_bare_v1_hash_and_relative_prefix_validation() {
    // Bare v1 User_hash must classify as UnsupportedVersion(1), matching /drive/#/1/...
    assert_eq!(
        parse_pad_url("/1/drive/edit/AAECAwQFBgcICQoLDA0ODxAR/"),
        Err(CryptoError::UnsupportedVersion(1))
    );
    assert_eq!(
        parse_file_url("/1/file/AAECAwQFBgcICQoLDA0ODxAR/"),
        Err(CryptoError::UnsupportedVersion(1))
    );

    // Empty pre-'#' prefix is allowed as a relative hash URL.
    let Some(parsed_empty_prefix) =
        must_ok(parse_pad_url("#/2/code/edit/AAECAwQFBgcICQoLDA0ODxAR/"))
    else {
        return;
    };
    assert_eq!(parsed_empty_prefix.origin, "");
    assert_eq!(parsed_empty_prefix.app, "code");

    // Non-path and protocol-relative pre-'#' prefixes must be rejected.
    let invalid_pad_prefixes = [
        "javascript:x#/2/code/edit/AAECAwQFBgcICQoLDA0ODxAR/",
        "//evil.example/#/2/code/edit/AAECAwQFBgcICQoLDA0ODxAR/",
    ];
    for url in invalid_pad_prefixes {
        if assert_invalid_url(parse_pad_url(url)).is_none() {
            return;
        }
    }

    let invalid_file_prefixes = [
        "javascript:x#/2/file/AAECAwQFBgcICQoLDA0ODxAR/",
        "//evil.example/#/2/file/AAECAwQFBgcICQoLDA0ODxAR/",
    ];
    for url in invalid_file_prefixes {
        if assert_invalid_url(parse_file_url(url)).is_none() {
            return;
        }
    }
}
