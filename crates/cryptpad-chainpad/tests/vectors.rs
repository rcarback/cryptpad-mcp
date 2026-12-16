//! Conformance test vectors and edge-case tests for `cryptpad-chainpad`.

use cryptpad_chainpad::{
    CHECKPOINT_INTERVAL, ChainPadError, ChainState, EMPTY_STR_HASH, Message, MessageType,
    Operation, Patch, WriteOutcome, ZERO_MSG_HASH, build_minimal_op, build_next_messages,
    chainpad_sha256_hex, replay_history, try_optimistic_write,
};
use cryptpad_encoding::{EncodingError, string_to_utf16, utf16_to_string};

const ZERO_MSG_WIRE: &str = r#"[2,["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],"0000000000000000000000000000000000000000000000000000000000000000"]"#;
const MSG1_WIRE: &str = r#"[2,[[0,0,"{\"content\":\"Hi 🚀\"}"],"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],"a4b411975be1d48a91f0ebfcd967add000f69564b2dc5ee644b87bf2bbfd786f"]"#;
const MSG1_HASH: &str = "0cc1bafb1f82355d6cb0d53a6ba292413829617ea1b50f236158d53744ec7e8f";
const MSG2_WIRE: &str = r#"[2,[[17,0,"!"],"3a0c0edc6cb60b1e67e48764ad732c65e40378ba934933b48417319e4fafc650"],"0cc1bafb1f82355d6cb0d53a6ba292413829617ea1b50f236158d53744ec7e8f"]"#;
const MSG2_HASH: &str = "f1154c8c5e599d2372b701876b7d2ae12db7e9ddc01378b74af2526c84e52e1d";
const CP_MSG_WIRE: &str = r#"[4,[[0,20,"{\"content\":\"Hi 🚀!\"}"],"95f737ea22a304054dec56c8a2e2f6e8b57f1a017536d1cc8417cc72053a8d37"],"f1154c8c5e599d2372b701876b7d2ae12db7e9ddc01378b74af2526c84e52e1d"]"#;
const CP_MSG_HASH: &str = "fc7816751ed43c9e65dc9c2e3d54dda196933c439c022e718bb5390a8f255f5d";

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
fn section_11_4_chainpad_sha256_vectors() {
    assert_eq!(chainpad_sha256_hex(""), EMPTY_STR_HASH);
    assert_eq!(
        chainpad_sha256_hex(r#"{"content":"Hello"}"#),
        "4463b468c94d399dd6e540df3c055c88c7c4bf423189d5e63d9c6b7c1075138e"
    );
    assert_eq!(
        chainpad_sha256_hex("{\"content\":\"Hello 🚀 café\"}"),
        "8deceb76e507d1013b23f66ef61218ce0c76eae2ac2968b8eb12d5568530e1d2"
    );
}

#[test]
fn section_11_5_wire_json_and_hashes_match_spec() {
    assert_eq!(chainpad_sha256_hex(ZERO_MSG_WIRE), ZERO_MSG_HASH);

    let zero_msg = Message {
        msg_type: MessageType::Patch,
        patch: Patch {
            operations: Vec::new(),
            parent_hash: EMPTY_STR_HASH.to_owned(),
            is_checkpoint: false,
        },
        last_msg_hash: "0000000000000000000000000000000000000000000000000000000000000000"
            .to_owned(),
    };
    assert_eq!(
        must_ok(zero_msg.to_wire_string()).as_deref(),
        Some(ZERO_MSG_WIRE)
    );
    assert_eq!(must_ok(zero_msg.hash_of()).as_deref(), Some(ZERO_MSG_HASH));
    assert_eq!(
        must_ok(Message::from_wire_string(ZERO_MSG_WIRE)),
        Some(zero_msg)
    );

    let msg1 = Message {
        msg_type: MessageType::Patch,
        patch: Patch {
            operations: vec![Operation {
                offset: 0,
                to_remove: 0,
                to_insert: string_to_utf16(r#"{"content":"Hi 🚀"}"#),
            }],
            parent_hash: EMPTY_STR_HASH.to_owned(),
            is_checkpoint: false,
        },
        last_msg_hash: ZERO_MSG_HASH.to_owned(),
    };
    assert_eq!(must_ok(msg1.to_wire_string()).as_deref(), Some(MSG1_WIRE));
    assert_eq!(must_ok(msg1.hash_of()).as_deref(), Some(MSG1_HASH));
    assert_eq!(must_ok(Message::from_wire_string(MSG1_WIRE)), Some(msg1));

    let doc1 = r#"{"content":"Hi 🚀"}"#;
    let doc1_hash = chainpad_sha256_hex(doc1);
    assert_eq!(
        doc1_hash,
        "3a0c0edc6cb60b1e67e48764ad732c65e40378ba934933b48417319e4fafc650"
    );
    let op2 = build_minimal_op(doc1, r#"{"content":"Hi 🚀!"}"#);
    assert_eq!(
        op2,
        Some(Operation {
            offset: 17,
            to_remove: 0,
            to_insert: string_to_utf16("!"),
        })
    );

    let msg2 = Message {
        msg_type: MessageType::Patch,
        patch: Patch {
            operations: op2.into_iter().collect(),
            parent_hash: doc1_hash,
            is_checkpoint: false,
        },
        last_msg_hash: MSG1_HASH.to_owned(),
    };
    assert_eq!(must_ok(msg2.to_wire_string()).as_deref(), Some(MSG2_WIRE));
    assert_eq!(must_ok(msg2.hash_of()).as_deref(), Some(MSG2_HASH));
    assert_eq!(must_ok(Message::from_wire_string(MSG2_WIRE)), Some(msg2));

    let doc2 = r#"{"content":"Hi 🚀!"}"#;
    let doc2_utf16 = string_to_utf16(doc2);
    assert_eq!(doc2_utf16.len(), 20);
    let doc2_hash = chainpad_sha256_hex(doc2);
    assert_eq!(
        doc2_hash,
        "95f737ea22a304054dec56c8a2e2f6e8b57f1a017536d1cc8417cc72053a8d37"
    );

    let cp_msg = Message {
        msg_type: MessageType::Checkpoint,
        patch: Patch {
            operations: vec![Operation {
                offset: 0,
                to_remove: 20,
                to_insert: doc2_utf16,
            }],
            parent_hash: doc2_hash,
            is_checkpoint: true,
        },
        last_msg_hash: MSG2_HASH.to_owned(),
    };
    assert_eq!(
        must_ok(cp_msg.to_wire_string()).as_deref(),
        Some(CP_MSG_WIRE)
    );
    assert_eq!(must_ok(cp_msg.hash_of()).as_deref(), Some(CP_MSG_HASH));
    assert_eq!(
        must_ok(Message::from_wire_string(CP_MSG_WIRE)),
        Some(cp_msg)
    );
}

#[test]
fn section_11_5_full_and_truncated_replay() {
    assert_eq!(must_ok(replay_history(&[])), Some(ChainState::genesis()));

    let expected_cp_state = ChainState {
        doc: r#"{"content":"Hi 🚀!"}"#.to_owned(),
        head_msg_hash: CP_MSG_HASH.to_owned(),
        patch_count: 0,
    };

    assert_eq!(
        must_ok(replay_history(&[
            MSG1_WIRE.to_owned(),
            MSG2_WIRE.to_owned(),
            CP_MSG_WIRE.to_owned(),
        ])),
        Some(expected_cp_state.clone())
    );

    assert_eq!(
        must_ok(replay_history(&[
            ZERO_MSG_WIRE.to_owned(),
            MSG1_WIRE.to_owned(),
            MSG2_WIRE.to_owned(),
            CP_MSG_WIRE.to_owned(),
        ])),
        Some(expected_cp_state.clone())
    );

    assert_eq!(
        must_ok(replay_history(&[CP_MSG_WIRE.to_owned()])),
        Some(expected_cp_state.clone())
    );

    // Follow truncated checkpoint with a new patch and replay both.
    let Some(next_msgs) = must_ok(build_next_messages(
        &expected_cp_state,
        r#"{"content":"Hi 🚀!!"}"#,
    )) else {
        return;
    };
    assert_eq!(next_msgs.len(), 1);
    let Some(next_msg) = must_some(next_msgs.first(), "follow-up patch") else {
        return;
    };
    let Some(next_wire) = must_ok(next_msg.to_wire_string()) else {
        return;
    };
    let Some(next_hash) = must_ok(next_msg.hash_of()) else {
        return;
    };

    assert_eq!(
        must_ok(replay_history(&[CP_MSG_WIRE.to_owned(), next_wire])),
        Some(ChainState {
            doc: r#"{"content":"Hi 🚀!!"}"#.to_owned(),
            head_msg_hash: next_hash,
            patch_count: 1,
        })
    );

    // Unlinked message without preceding checkpoint must fail.
    let broken = replay_history(&[MSG2_WIRE.to_owned()]);
    assert_eq!(
        broken,
        Err(ChainPadError::ParentMsgHashMismatch {
            expected: ZERO_MSG_HASH.to_owned(),
            actual: MSG1_HASH.to_owned(),
        })
    );
}

#[test]
fn build_minimal_op_never_splits_surrogate_pairs_on_prefix_or_suffix() {
    // Shared high surrogate 0xD83D in "🚀" (0xD83D 0xDE80) vs "🛸" (0xD83D 0xDEF8).
    let old = "Hi 🚀";
    let new = "Hi 🛸";
    let Some(op) = must_some(build_minimal_op(old, new), "prefix surrogate diff") else {
        return;
    };
    assert_eq!(
        op,
        Operation {
            offset: 3,
            to_remove: 2,
            to_insert: string_to_utf16("🛸"),
        }
    );
    let Some(applied) = must_ok(op.apply(&string_to_utf16(old))) else {
        return;
    };
    assert_eq!(must_ok(utf16_to_string(&applied)).as_deref(), Some(new));

    // Shared low surrogate 0xDC00 in U+10000 (0xD800 0xDC00) vs U+10400 (0xD801 0xDC00).
    let old_low = "A\u{10000}Z";
    let new_low = "A\u{10400}Z";
    let Some(op_low) = must_some(build_minimal_op(old_low, new_low), "suffix surrogate diff")
    else {
        return;
    };
    assert_eq!(
        op_low,
        Operation {
            offset: 1,
            to_remove: 2,
            to_insert: string_to_utf16("\u{10400}"),
        }
    );
    let Some(applied_low) = must_ok(op_low.apply(&string_to_utf16(old_low))) else {
        return;
    };
    assert_eq!(
        must_ok(utf16_to_string(&applied_low)).as_deref(),
        Some(new_low)
    );

    // Adjacent supplementary characters sharing high surrogate: deleting the first emoji.
    let old_pair = "🚀🛸";
    let new_pair = "🛸";
    let Some(op_pair) = must_some(build_minimal_op(old_pair, new_pair), "emoji delete diff") else {
        return;
    };
    assert_eq!(
        op_pair,
        Operation {
            offset: 0,
            to_remove: 2,
            to_insert: Vec::new(),
        }
    );
    let Some(applied_pair) = must_ok(op_pair.apply(&string_to_utf16(old_pair))) else {
        return;
    };
    assert_eq!(
        must_ok(utf16_to_string(&applied_pair)).as_deref(),
        Some(new_pair)
    );

    assert_eq!(build_minimal_op("same 🚀", "same 🚀"), None);
}

#[test]
fn operation_apply_checks_bounds_and_utf16_and_inverts_cleanly() {
    let doc = string_to_utf16("Hi 🚀!");
    let oob = Operation {
        offset: 5,
        to_remove: 2,
        to_insert: Vec::new(),
    };
    assert_eq!(
        oob.apply(&doc),
        Err(ChainPadError::OutOfBounds {
            offset: 5,
            to_remove: 2,
            doc_len: 6,
        })
    );

    let overflow = Operation {
        offset: usize::MAX,
        to_remove: 1,
        to_insert: Vec::new(),
    };
    assert_eq!(
        overflow.apply(&doc),
        Err(ChainPadError::OutOfBounds {
            offset: usize::MAX,
            to_remove: 1,
            doc_len: 6,
        })
    );

    // Splitting a surrogate pair must fail rather than panicking or producing broken UTF-16.
    let split = Operation {
        offset: 4,
        to_remove: 1,
        to_insert: string_to_utf16("x"),
    };
    assert_eq!(
        split.apply(&doc),
        Err(ChainPadError::Encoding(EncodingError::InvalidUtf16))
    );

    // Replacing only the low surrogate with another low surrogate must also be rejected.
    let replace_half = Operation {
        offset: 4,
        to_remove: 1,
        to_insert: vec![0xDEF8],
    };
    assert_eq!(
        replace_half.apply(&doc),
        Err(ChainPadError::Encoding(EncodingError::InvalidUtf16))
    );

    // Valid edit and exact inversion.
    let edit = Operation {
        offset: 3,
        to_remove: 2,
        to_insert: string_to_utf16("🛸✨"),
    };
    let Some(after) = must_ok(edit.apply(&doc)) else {
        return;
    };
    assert_eq!(
        must_ok(utf16_to_string(&after)).as_deref(),
        Some("Hi 🛸✨!")
    );
    let Some(inv) = must_ok(edit.invert(&doc)) else {
        return;
    };
    assert_eq!(must_ok(inv.apply(&after)), Some(doc));
}

#[test]
fn patch_applies_multiple_ops_in_reverse_order_and_rejects_invalid_patches() {
    let doc = "abcdef";
    let doc_u16 = string_to_utf16(doc);
    let patch = Patch {
        operations: vec![
            Operation {
                offset: 1,
                to_remove: 1,
                to_insert: string_to_utf16("BBB"),
            },
            Operation {
                offset: 4,
                to_remove: 1,
                to_insert: string_to_utf16("EE"),
            },
        ],
        parent_hash: chainpad_sha256_hex(doc),
        is_checkpoint: false,
    };
    let Some(applied) = must_ok(patch.apply(&doc_u16)) else {
        return;
    };
    assert_eq!(
        must_ok(utf16_to_string(&applied)).as_deref(),
        Some("aBBBcdEEf")
    );

    // Abutting operations [0, 1, "X"] and [1, 1, "Y"] must be rejected.
    let abutting = Patch {
        operations: vec![
            Operation {
                offset: 0,
                to_remove: 1,
                to_insert: string_to_utf16("X"),
            },
            Operation {
                offset: 1,
                to_remove: 1,
                to_insert: string_to_utf16("Y"),
            },
        ],
        parent_hash: chainpad_sha256_hex(doc),
        is_checkpoint: false,
    };
    assert!(abutting.apply(&doc_u16).is_err());

    // Unsorted operations must be rejected.
    let unsorted = Patch {
        operations: vec![
            Operation {
                offset: 4,
                to_remove: 1,
                to_insert: string_to_utf16("E"),
            },
            Operation {
                offset: 1,
                to_remove: 1,
                to_insert: string_to_utf16("B"),
            },
        ],
        parent_hash: chainpad_sha256_hex(doc),
        is_checkpoint: false,
    };
    assert!(unsorted.apply(&doc_u16).is_err());

    // Wrong parent hash must return DocHashMismatch.
    let bad_hash = Patch {
        operations: vec![Operation {
            offset: 0,
            to_remove: 1,
            to_insert: string_to_utf16("X"),
        }],
        parent_hash: EMPTY_STR_HASH.to_owned(),
        is_checkpoint: false,
    };
    assert_eq!(
        bad_hash.apply(&doc_u16),
        Err(ChainPadError::DocHashMismatch {
            expected: EMPTY_STR_HASH.to_owned(),
            actual: chainpad_sha256_hex(doc),
        })
    );
}

#[test]
fn try_optimistic_write_accepts_matching_head_and_detects_stale_head() {
    let genesis = ChainState::genesis();
    let Some(msg1) = must_ok(Message::from_wire_string(MSG1_WIRE)) else {
        return;
    };
    let expected_after_msg1 = ChainState {
        doc: r#"{"content":"Hi 🚀"}"#.to_owned(),
        head_msg_hash: MSG1_HASH.to_owned(),
        patch_count: 1,
    };
    assert_eq!(
        must_ok(try_optimistic_write(&genesis, &msg1)),
        Some(WriteOutcome::Accepted(expected_after_msg1.clone()))
    );

    // A concurrent writer who also branched off genesis now sees StaleHead.
    let Some(concurrent_msgs) = must_ok(build_next_messages(&genesis, r#"{"content":"Other"}"#))
    else {
        return;
    };
    assert_eq!(concurrent_msgs.len(), 1);
    let Some(concurrent_msg) = must_some(concurrent_msgs.first(), "concurrent patch") else {
        return;
    };
    assert_eq!(
        must_ok(try_optimistic_write(&expected_after_msg1, concurrent_msg)),
        Some(WriteOutcome::StaleHead {
            expected: ZERO_MSG_HASH.to_owned(),
            actual: MSG1_HASH.to_owned(),
        })
    );
}

#[test]
fn build_next_messages_emits_checkpoint_before_50th_patch() {
    assert_eq!(CHECKPOINT_INTERVAL, 50);

    let state = ChainState {
        doc: r#"{"count":49}"#.to_owned(),
        head_msg_hash: MSG2_HASH.to_owned(),
        patch_count: 49,
    };
    let target = r#"{"count":50}"#;

    let Some(msgs) = must_ok(build_next_messages(&state, target)) else {
        return;
    };
    assert_eq!(msgs.len(), 2);
    let Some(cp) = must_some(msgs.first(), "checkpoint message") else {
        return;
    };
    let Some(patch) = must_some(msgs.get(1), "patch message") else {
        return;
    };

    assert_eq!(cp.msg_type, MessageType::Checkpoint);
    assert!(cp.patch.is_checkpoint);
    assert_eq!(cp.last_msg_hash, state.head_msg_hash);
    assert_eq!(patch.msg_type, MessageType::Patch);
    assert!(!patch.patch.is_checkpoint);
    assert_eq!(
        must_ok(cp.hash_of()).as_deref(),
        Some(patch.last_msg_hash.as_str())
    );

    let Some(cp_outcome) = must_ok(try_optimistic_write(&state, cp)) else {
        return;
    };
    let after_cp = match cp_outcome {
        WriteOutcome::Accepted(next) => next,
        WriteOutcome::StaleHead { expected, actual } => {
            assert_eq!(expected, actual);
            return;
        }
    };
    assert_eq!(after_cp.doc, state.doc);
    assert_eq!(after_cp.patch_count, 0);

    let Some(patch_outcome) = must_ok(try_optimistic_write(&after_cp, patch)) else {
        return;
    };
    let after_patch = match patch_outcome {
        WriteOutcome::Accepted(next) => next,
        WriteOutcome::StaleHead { expected, actual } => {
            assert_eq!(expected, actual);
            return;
        }
    };
    assert_eq!(after_patch.doc, target);
    assert_eq!(after_patch.patch_count, 1);

    // No-op edit returns no messages even at patch_count == 49.
    assert_eq!(
        must_ok(build_next_messages(&state, &state.doc)),
        Some(Vec::new())
    );

    // Below threshold (patch_count == 48) emits only a single Patch.
    let state_48 = ChainState {
        patch_count: 48,
        ..state
    };
    let Some(msgs_48) = must_ok(build_next_messages(&state_48, target)) else {
        return;
    };
    assert_eq!(msgs_48.len(), 1);
    assert_eq!(
        msgs_48.first().map(|m| m.msg_type),
        Some(MessageType::Patch)
    );
}

#[test]
fn empty_doc_checkpoint_and_mismatched_message_type_behave_correctly() {
    let empty_cp = Message {
        msg_type: MessageType::Checkpoint,
        patch: Patch {
            operations: vec![Operation {
                offset: 0,
                to_remove: 0,
                to_insert: Vec::new(),
            }],
            parent_hash: EMPTY_STR_HASH.to_owned(),
            is_checkpoint: true,
        },
        last_msg_hash: ZERO_MSG_HASH.to_owned(),
    };
    let Some(wire) = must_ok(empty_cp.to_wire_string()) else {
        return;
    };
    let Some(hash) = must_ok(empty_cp.hash_of()) else {
        return;
    };
    assert_eq!(
        must_ok(replay_history(&[wire])),
        Some(ChainState {
            doc: String::new(),
            head_msg_hash: hash,
            patch_count: 0,
        })
    );

    let mismatched = Message {
        msg_type: MessageType::Checkpoint,
        patch: Patch {
            operations: Vec::new(),
            parent_hash: EMPTY_STR_HASH.to_owned(),
            is_checkpoint: false,
        },
        last_msg_hash: ZERO_MSG_HASH.to_owned(),
    };
    assert!(mismatched.to_wire_string().is_err());
}

#[test]
fn wire_parser_rejects_malformed_messages() {
    assert!(Message::from_wire_string("not json").is_err());
    assert!(Message::from_wire_string("{}").is_err());
    assert!(Message::from_wire_string("[2,[\"abc\"]]").is_err());
    assert!(Message::from_wire_string("[99,[\"abc\"],\"def\"]").is_err());
    assert!(Message::from_wire_string("[2,[],\"def\"]").is_err());
    assert!(Message::from_wire_string("[2,[[-1,0,\"x\"],\"abc\"],\"def\"]").is_err());
    assert!(Message::from_wire_string("[2,[[0,0,123],\"abc\"],\"def\"]").is_err());
}

#[test]
fn debug_redacts_chain_state_and_operation_plaintext() {
    let secret_doc = "classified-pad-body-987654";
    let state = ChainState {
        doc: secret_doc.to_owned(),
        head_msg_hash: MSG1_HASH.to_owned(),
        patch_count: 3,
    };
    let state_dbg = format!("{state:?}");
    assert!(!state_dbg.contains(secret_doc));
    assert!(state_dbg.contains("[REDACTED]"));
    assert!(state_dbg.contains(MSG1_HASH));

    let outcome_dbg = format!("{:?}", WriteOutcome::Accepted(state));
    assert!(!outcome_dbg.contains(secret_doc));
    assert!(outcome_dbg.contains("[REDACTED]"));

    // Use a distinctive UTF-16 code unit sequence ("🚀" = [55357, 56960]).
    let op = Operation {
        offset: 4,
        to_remove: 1,
        to_insert: string_to_utf16("🚀"),
    };
    let op_dbg = format!("{op:?}");
    assert!(!op_dbg.contains("55357"));
    assert!(!op_dbg.contains("56960"));
    assert!(op_dbg.contains("[REDACTED]"));

    let patch = Patch {
        operations: vec![op],
        parent_hash: EMPTY_STR_HASH.to_owned(),
        is_checkpoint: false,
    };
    let patch_dbg = format!("{patch:?}");
    assert!(!patch_dbg.contains("55357"));
    assert!(!patch_dbg.contains("56960"));
    assert!(patch_dbg.contains("[REDACTED]"));

    let msg = Message {
        msg_type: MessageType::Patch,
        patch,
        last_msg_hash: ZERO_MSG_HASH.to_owned(),
    };
    let msg_dbg = format!("{msg:?}");
    assert!(!msg_dbg.contains("55357"));
    assert!(!msg_dbg.contains("56960"));
    assert!(msg_dbg.contains("[REDACTED]"));
}

#[test]
fn replay_history_hashes_raw_wire_with_alternate_json_escaping() {
    // Valid JSON using \u0021 instead of literal '!' in msg2.
    let alt_msg2_wire = r#"[2,[[17,0,"\u0021"],"3a0c0edc6cb60b1e67e48764ad732c65e40378ba934933b48417319e4fafc650"],"0cc1bafb1f82355d6cb0d53a6ba292413829617ea1b50f236158d53744ec7e8f"]"#;
    let alt_msg2_hash = chainpad_sha256_hex(alt_msg2_wire);
    assert_ne!(alt_msg2_hash, MSG2_HASH);

    let after_alt_state = ChainState {
        doc: r#"{"content":"Hi 🚀!"}"#.to_owned(),
        head_msg_hash: alt_msg2_hash,
        patch_count: 2,
    };
    let Some(next_msgs) = must_ok(build_next_messages(
        &after_alt_state,
        r#"{"content":"Hi 🚀!!"}"#,
    )) else {
        return;
    };
    let Some(msg3) = must_some(next_msgs.first(), "linked patch after alt-escaped msg") else {
        return;
    };
    let Some(msg3_wire) = must_ok(msg3.to_wire_string()) else {
        return;
    };
    let msg3_hash = chainpad_sha256_hex(&msg3_wire);

    assert_eq!(
        must_ok(replay_history(&[
            MSG1_WIRE.to_owned(),
            alt_msg2_wire.to_owned(),
            msg3_wire,
        ])),
        Some(ChainState {
            doc: r#"{"content":"Hi 🚀!!"}"#.to_owned(),
            head_msg_hash: msg3_hash,
            patch_count: 3,
        })
    );

    // Also verify a root checkpoint with alternate JSON escaping links cleanly to its child.
    let alt_cp_wire = r#"[4,[[0,20,"{\"content\":\"Hi 🚀\u0021\"}"],"95f737ea22a304054dec56c8a2e2f6e8b57f1a017536d1cc8417cc72053a8d37"],"f1154c8c5e599d2372b701876b7d2ae12db7e9ddc01378b74af2526c84e52e1d"]"#;
    let alt_cp_hash = chainpad_sha256_hex(alt_cp_wire);
    assert_ne!(alt_cp_hash, CP_MSG_HASH);

    let after_alt_cp = ChainState {
        doc: r#"{"content":"Hi 🚀!"}"#.to_owned(),
        head_msg_hash: alt_cp_hash,
        patch_count: 0,
    };
    let Some(cp_children) = must_ok(build_next_messages(
        &after_alt_cp,
        r#"{"content":"Hi 🚀!!"}"#,
    )) else {
        return;
    };
    let Some(cp_child) = must_some(cp_children.first(), "linked patch after alt-escaped cp") else {
        return;
    };
    let Some(cp_child_wire) = must_ok(cp_child.to_wire_string()) else {
        return;
    };
    let cp_child_hash = chainpad_sha256_hex(&cp_child_wire);

    assert_eq!(
        must_ok(replay_history(&[alt_cp_wire.to_owned(), cp_child_wire])),
        Some(ChainState {
            doc: r#"{"content":"Hi 🚀!!"}"#.to_owned(),
            head_msg_hash: cp_child_hash,
            patch_count: 1,
        })
    );
}
