//! Differential `proptest` verification comparing the Rust `CryptPad` crates against the
//! compiled Lean 4 oracle (`cryptpad-spec/.lake/build/bin/cryptpad-oracle`).

use std::env;
use std::io::{BufRead as _, BufReader, BufWriter, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Mutex, OnceLock};

use cryptpad_blob::{BlobError, ChunkNonce};
use cryptpad_chainpad::{ChainPadError, Operation};
use cryptpad_encoding::{
    EncodingError, broken_text_encode, decode_hash_b64, decode_hex, encode_hash_b64, encode_hex,
    sortify_key_lt, string_to_utf16, utf16_len,
};
use cryptpad_netflux::{ChannelPhase, ChannelSyncState, HistoryKeeperMsg};
use proptest::prelude::*;

struct OracleProcess {
    _child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl OracleProcess {
    fn spawn() -> Result<Self, String> {
        let bin_path = resolve_oracle_path();
        let mut child = Command::new(&bin_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|err| {
                format!(
                    "failed to spawn cryptpad-oracle at {}: {err}",
                    bin_path.display()
                )
            })?;

        let Some(stdin) = child.stdin.take() else {
            return Err("cryptpad-oracle child stdin unavailable".to_owned());
        };
        let Some(stdout) = child.stdout.take() else {
            return Err("cryptpad-oracle child stdout unavailable".to_owned());
        };

        Ok(Self {
            _child: child,
            stdin: BufWriter::new(stdin),
            stdout: BufReader::new(stdout),
        })
    }

    fn query(&mut self, request: &str) -> Result<String, String> {
        if request.contains(['\n', '\r']) {
            return Err("cryptpad-oracle request must not contain CR or LF".to_owned());
        }
        self.stdin
            .write_all(request.as_bytes())
            .map_err(|err| format!("failed to write request to cryptpad-oracle: {err}"))?;
        self.stdin
            .write_all(b"\n")
            .map_err(|err| format!("failed to write newline to cryptpad-oracle: {err}"))?;
        self.stdin
            .flush()
            .map_err(|err| format!("failed to flush cryptpad-oracle stdin: {err}"))?;

        let mut line = String::new();
        let bytes_read = self
            .stdout
            .read_line(&mut line)
            .map_err(|err| format!("failed to read reply from cryptpad-oracle: {err}"))?;
        if bytes_read == 0 {
            return Err("cryptpad-oracle exited unexpectedly (EOF on stdout)".to_owned());
        }
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    }
}

static ORACLE: OnceLock<Result<Mutex<OracleProcess>, String>> = OnceLock::new();

fn resolve_oracle_path() -> PathBuf {
    if let Some(env_path) = env::var_os("CRYPTPAD_ORACLE_BIN") {
        return PathBuf::from(env_path);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../cryptpad-spec/.lake/build/bin/cryptpad-oracle")
}

fn query_oracle(request: &str) -> Result<String, TestCaseError> {
    let oracle_res = ORACLE.get_or_init(|| OracleProcess::spawn().map(Mutex::new));
    let mutex = match oracle_res {
        Ok(m) => m,
        Err(err) => return Err(TestCaseError::fail(err.clone())),
    };
    let mut guard = match mutex.lock() {
        Ok(g) => g,
        Err(err) => return Err(TestCaseError::fail(format!("oracle mutex poisoned: {err}"))),
    };
    guard.query(request).map_err(TestCaseError::fail)
}

fn encode_decimal_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_owned();
    }
    bytes
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn decode_decimal_bytes(csv: &str) -> Result<Vec<u8>, TestCaseError> {
    if csv == "-" {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for tok in csv.split(',') {
        let byte = tok.parse::<u8>().map_err(|err| {
            TestCaseError::fail(format!("invalid decimal byte {tok:?} from oracle: {err}"))
        })?;
        out.push(byte);
    }
    Ok(out)
}

fn encode_u16_hex(units: &[u16]) -> String {
    let mut bytes = Vec::with_capacity(units.len().saturating_mul(2));
    for unit in units {
        let [hi, lo] = unit.to_be_bytes();
        bytes.push(hi);
        bytes.push(lo);
    }
    encode_hex(&bytes)
}

fn decode_u16_hex(hex_str: &str) -> Result<Vec<u16>, TestCaseError> {
    let bytes = decode_hex(hex_str)
        .map_err(|err| TestCaseError::fail(format!("invalid u16 hex from oracle: {err}")))?;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(TestCaseError::fail(format!(
            "odd byte count {} for u16 hex from oracle",
            bytes.len()
        )));
    }
    let mut out = Vec::with_capacity(chunks.len());
    for pair in chunks {
        out.push(u16::from_be_bytes(*pair));
    }
    Ok(out)
}

fn decode_utf8_hex(hex_str: &str) -> Result<String, TestCaseError> {
    let bytes = decode_hex(hex_str)
        .map_err(|err| TestCaseError::fail(format!("invalid utf8 hex from oracle: {err}")))?;
    String::from_utf8(bytes)
        .map_err(|err| TestCaseError::fail(format!("invalid utf8 bytes from oracle: {err}")))
}

fn parse_opt_hex_str(tok: &str) -> Result<Option<String>, TestCaseError> {
    if tok == "NONE" {
        return Ok(None);
    }
    let Some(hex_part) = tok.strip_prefix('S') else {
        return Err(TestCaseError::fail(format!(
            "invalid optional string token from oracle: {tok}"
        )));
    };
    decode_utf8_hex(hex_part).map(Some)
}

fn parse_hex_list(tok: &str) -> Result<Vec<String>, TestCaseError> {
    if tok == "-" {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for item in tok.split(',') {
        let Some(hex_part) = item.strip_prefix('H') else {
            return Err(TestCaseError::fail(format!(
                "invalid list item token from oracle: {item}"
            )));
        };
        out.push(decode_utf8_hex(hex_part)?);
    }
    Ok(out)
}

fn format_opt_hex_str(val: Option<&str>) -> String {
    match val {
        None => "NONE".to_owned(),
        Some(s) => format!("S{}", encode_hex(s.as_bytes())),
    }
}

fn hex_decode_input_strategy() -> BoxedStrategy<String> {
    let fixed_interesting = prop_oneof![
        Just(String::new()),
        Just("0".to_owned()),
        Just("a".to_owned()),
        Just("F".to_owned()),
        Just("00".to_owned()),
        Just("ff".to_owned()),
        Just("FF".to_owned()),
        Just("aB".to_owned()),
        Just("DeAdBeEf".to_owned()),
        Just("0g".to_owned()),
        Just("g0".to_owned()),
        Just("/".to_owned()),
        Just(" ".to_owned()),
        Just("ab cd".to_owned()),
        Just("é".to_owned()),
        Just("🚀".to_owned()),
        Just("00\n00".to_owned()),
        Just("00\t00".to_owned()),
    ];

    let lower_hex = prop::collection::vec(any::<u8>(), 0..=64).prop_map(|bs| encode_hex(&bs));
    let upper_hex = prop::collection::vec(any::<u8>(), 0..=64)
        .prop_map(|bs| encode_hex(&bs).to_ascii_uppercase());
    let mixed_hex = prop::collection::vec((any::<u8>(), any::<bool>(), any::<bool>()), 0..=64)
        .prop_map(|items| {
            let mut out = String::with_capacity(items.len().saturating_mul(2));
            for (b, hi_upper, lo_upper) in items {
                let pair = encode_hex(&[b]);
                let mut chars = pair.chars();
                if let Some(hi) = chars.next() {
                    out.push(if hi_upper {
                        hi.to_ascii_uppercase()
                    } else {
                        hi
                    });
                }
                if let Some(lo) = chars.next() {
                    out.push(if lo_upper {
                        lo.to_ascii_uppercase()
                    } else {
                        lo
                    });
                }
            }
            out
        });
    let odd_hex = (prop::collection::vec(any::<u8>(), 0..=32), "[0-9a-fA-F]")
        .prop_map(|(bs, extra)| format!("{}{extra}", encode_hex(&bs)));
    let invalid_ascii = "[0-9a-fA-FgGzZ/ \t\n\\-=]{1,32}";

    prop_oneof![
        3 => fixed_interesting,
        3 => lower_hex,
        3 => upper_hex,
        3 => mixed_hex,
        3 => odd_hex,
        3 => invalid_ascii,
        2 => unicode_string_strategy(16),
    ]
    .boxed()
}

fn unicode_char_strategy() -> BoxedStrategy<char> {
    prop_oneof![
        4 => proptest::char::range('\u{0000}', '\u{007F}'),
        2 => proptest::char::range('\u{0080}', '\u{024F}'),
        2 => proptest::char::range('\u{2000}', '\u{26FF}'),
        2 => proptest::char::range('\u{4E00}', '\u{9FFF}'),
        1 => proptest::char::range('\u{FF00}', '\u{FFEF}'),
        4 => proptest::char::range('\u{1F600}', '\u{1F64F}'),
        2 => prop_oneof![Just('🚀'), Just('é'), Just('中'), Just('😀'), Just('🦀')],
    ]
    .boxed()
}

fn unicode_string_strategy(max_len: usize) -> BoxedStrategy<String> {
    prop::collection::vec(unicode_char_strategy(), 0..=max_len)
        .prop_map(|chars| chars.into_iter().collect())
        .boxed()
}

fn sortify_key_strategy() -> BoxedStrategy<String> {
    let fixed_interesting = prop_oneof![
        Just(String::new()),
        Just("0".to_owned()),
        Just("1".to_owned()),
        Just("2".to_owned()),
        Just("9".to_owned()),
        Just("10".to_owned()),
        Just("4294967295".to_owned()),
        Just("4294967296".to_owned()),
        Just("00".to_owned()),
        Just("01".to_owned()),
        Just("007".to_owned()),
        Just("-0".to_owned()),
        Just("-1".to_owned()),
        Just("+1".to_owned()),
        Just(" 1".to_owned()),
        Just("1 ".to_owned()),
        Just("\u{FF00}".to_owned()),
        Just("\u{1F600}".to_owned()),
        Just("café".to_owned()),
        Just("🚀".to_owned()),
    ];

    let big_uint =
        (1u8..=9u8, prop::collection::vec(0u8..=9u8, 0..=24)).prop_map(|(first, rest)| {
            let mut s = String::with_capacity(1 + rest.len());
            s.push(char::from(b'0' + first));
            for digit in rest {
                s.push(char::from(b'0' + digit));
            }
            s
        });

    let leading_zero = prop::collection::vec(0u8..=9u8, 1..=8).prop_map(|rest| {
        let mut s = String::with_capacity(1 + rest.len());
        s.push('0');
        for digit in rest {
            s.push(char::from(b'0' + digit));
        }
        s
    });

    let negative_int = (0u64..=100_000u64).prop_map(|n| format!("-{n}"));
    let small_uint = (0u64..=10_000u64).prop_map(|n| n.to_string());
    let ascii_ident = "[a-zA-Z_][a-zA-Z0-9_]{0,12}";

    prop_oneof![
        3 => fixed_interesting,
        3 => small_uint,
        2 => big_uint,
        2 => leading_zero,
        1 => negative_int,
        2 => ascii_ident,
        3 => unicode_string_strategy(12),
    ]
    .boxed()
}

fn nonce_strategy() -> BoxedStrategy<[u8; 24]> {
    let zero = Just([0u8; 24]);
    let arbitrary = any::<[u8; 24]>();
    let trailing_carry = (any::<[u8; 24]>(), 1usize..=6usize).prop_map(|(mut bytes, tail_ff)| {
        let start = bytes.len().saturating_sub(tail_ff);
        if let Some(tail) = bytes.get_mut(start..) {
            for b in tail {
                *b = 0xFF;
            }
        }
        bytes
    });
    let near_overflow = (0u16..=600u16).prop_map(|delta| {
        let mut bytes = [0xFFu8; 24];
        let val = u16::MAX.saturating_sub(delta);
        let [hi, lo] = val.to_be_bytes();
        if let Some(slot) = bytes.get_mut(22) {
            *slot = hi;
        }
        if let Some(slot) = bytes.get_mut(23) {
            *slot = lo;
        }
        bytes
    });

    prop_oneof![
        2 => zero,
        4 => arbitrary,
        3 => trailing_carry,
        3 => near_overflow,
    ]
    .boxed()
}

#[derive(Debug, Clone)]
enum SyncEvent {
    Live(String),
    HkMeta {
        txid: u64,
        channel: String,
        validate_key: Option<String>,
    },
    HkHist {
        txid: u64,
        channel: String,
        payload: String,
        time_ms: u64,
    },
    HkDone {
        txid: u64,
        channel: String,
    },
    HkErr {
        txid: u64,
        channel: String,
        code: String,
    },
}

impl SyncEvent {
    fn encode_wire(&self) -> String {
        match self {
            Self::Live(payload) => format!("LIVE:{}", encode_hex(payload.as_bytes())),
            Self::HkMeta {
                txid,
                channel,
                validate_key,
            } => format!(
                "HK_META:{txid}:{}:{}",
                encode_hex(channel.as_bytes()),
                format_opt_hex_str(validate_key.as_deref())
            ),
            Self::HkHist {
                txid,
                channel,
                payload,
                time_ms,
            } => format!(
                "HK_HIST:{txid}:{}:{}:{time_ms}",
                encode_hex(channel.as_bytes()),
                encode_hex(payload.as_bytes())
            ),
            Self::HkDone { txid, channel } => {
                format!("HK_DONE:{txid}:{}", encode_hex(channel.as_bytes()))
            }
            Self::HkErr {
                txid,
                channel,
                code,
            } => format!(
                "HK_ERR:{txid}:{}:{}",
                encode_hex(channel.as_bytes()),
                encode_hex(code.as_bytes())
            ),
        }
    }

    fn apply_rust(&self, state: &mut ChannelSyncState) {
        match self {
            Self::Live(payload) => state.on_live_broadcast(payload.clone()),
            Self::HkMeta {
                txid,
                channel,
                validate_key,
            } => state.on_history_keeper_msg(HistoryKeeperMsg::Metadata {
                txid: *txid,
                channel: channel.clone(),
                validate_key: validate_key.clone(),
            }),
            Self::HkHist {
                txid,
                channel,
                payload,
                time_ms,
            } => state.on_history_keeper_msg(HistoryKeeperMsg::HistoryEntry {
                txid: *txid,
                channel: channel.clone(),
                encrypted_msg: payload.clone(),
                time_ms: *time_ms,
            }),
            Self::HkDone { txid, channel } => {
                state.on_history_keeper_msg(HistoryKeeperMsg::SyncDone {
                    txid: *txid,
                    channel: channel.clone(),
                });
            }
            Self::HkErr {
                txid,
                channel,
                code,
            } => state.on_history_keeper_msg(HistoryKeeperMsg::ChannelError {
                txid: *txid,
                channel: channel.clone(),
                code: code.clone(),
                message: String::new(),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum InitSyncPhase {
    Joining,
    Syncing,
}

fn netflux_trace_strategy() -> BoxedStrategy<(InitSyncPhase, String, u64, Vec<SyncEvent>)> {
    let init_phase = prop_oneof![
        1 => Just(InitSyncPhase::Joining),
        2 => Just(InitSyncPhase::Syncing),
    ];
    let chan_id = prop_oneof![
        Just("0123456789abcdef0123456789abcdef".to_owned()),
        Just("chan:alpha".to_owned()),
        unicode_string_strategy(10),
    ];
    (init_phase, chan_id, 1u64..=1_000u64)
        .prop_flat_map(|(phase, chan, txid)| {
            let foreign_chan = format!("{chan}_other");
            let foreign_tx = txid.saturating_add(1);

            let pick_tx = prop_oneof![3 => Just(txid), 1 => Just(foreign_tx)];
            let pick_chan = prop_oneof![3 => Just(chan.clone()), 1 => Just(foreign_chan)];
            let payload_strat = unicode_string_strategy(12);
            let vk_strat = prop::option::of(unicode_string_strategy(12));
            let err_code_strat = prop_oneof![
                Just("EUNKNOWN".to_owned()),
                Just("EDELETED".to_owned()),
                Just("EXPIRED".to_owned()),
                unicode_string_strategy(8),
            ];

            let event_strat = prop_oneof![
                4 => payload_strat.clone().prop_map(SyncEvent::Live),
                3 => (pick_tx.clone(), pick_chan.clone(), vk_strat).prop_map(
                    |(t, c, validate_key)| SyncEvent::HkMeta {
                        txid: t,
                        channel: c,
                        validate_key,
                    }
                ),
                4 => (pick_tx.clone(), pick_chan.clone(), payload_strat, any::<u64>()).prop_map(
                    |(t, c, payload, time_ms)| SyncEvent::HkHist {
                        txid: t,
                        channel: c,
                        payload,
                        time_ms,
                    }
                ),
                2 => (pick_tx.clone(), pick_chan.clone())
                    .prop_map(|(t, c)| SyncEvent::HkDone { txid: t, channel: c }),
                1 => (pick_tx, pick_chan, err_code_strat).prop_map(|(t, c, code)| {
                    SyncEvent::HkErr {
                        txid: t,
                        channel: c,
                        code,
                    }
                }),
            ];

            (
                Just(phase),
                Just(chan),
                Just(txid),
                prop::collection::vec(event_strat, 0..=30),
            )
        })
        .boxed()
}

fn check_hex_case(bytes: &[u8]) -> Result<(), TestCaseError> {
    let reply = query_oracle(&format!("hex\t{}", encode_decimal_bytes(bytes)))?;
    let parts: Vec<&str> = reply.split('\t').collect();
    let ["OK", lean_hex] = parts.as_slice() else {
        return Err(TestCaseError::fail(format!(
            "unexpected Lean hex reply: {reply}"
        )));
    };
    prop_assert_eq!(encode_hex(bytes), *lean_hex);
    prop_assert_eq!(decode_hex(lean_hex), Ok(bytes.to_vec()));
    Ok(())
}

fn check_hex_decode_case(s: &str) -> Result<(), TestCaseError> {
    let reply = query_oracle(&format!(
        "hex_decode\t{}",
        encode_decimal_bytes(s.as_bytes())
    ))?;
    let parts: Vec<&str> = reply.split('\t').collect();
    match decode_hex(s) {
        Ok(rust_bytes) => {
            let ["OK", bytes_csv] = parts.as_slice() else {
                return Err(TestCaseError::fail(format!(
                    "Rust decode_hex({s:?}) succeeded with {rust_bytes:?} but Lean returned: {reply}"
                )));
            };
            let lean_bytes = decode_decimal_bytes(bytes_csv)?;
            prop_assert_eq!(rust_bytes, lean_bytes);
            Ok(())
        }
        Err(EncodingError::InvalidHexLength | EncodingError::InvalidHexChar(_)) => {
            let ["ERR"] = parts.as_slice() else {
                return Err(TestCaseError::fail(format!(
                    "Rust decode_hex({s:?}) returned Err but Lean returned: {reply}"
                )));
            };
            Ok(())
        }
        Err(err @ (EncodingError::InvalidBase64 | EncodingError::InvalidUtf16)) => {
            Err(TestCaseError::fail(format!(
                "unexpected Rust EncodingError from decode_hex({s:?}): {err}"
            )))
        }
    }
}

fn check_hash_b64_case(bytes: &[u8]) -> Result<(), TestCaseError> {
    let rust_b64 = encode_hash_b64(bytes);
    let rust_decoded = decode_hash_b64(&rust_b64)
        .map_err(|err| TestCaseError::fail(format!("Rust decode_hash_b64 failed: {err}")))?;
    prop_assert_eq!(rust_decoded.as_slice(), bytes);

    let reply = query_oracle(&format!("hash_b64\t{}", encode_hex(bytes)))?;
    let parts: Vec<&str> = reply.split('\t').collect();
    let ["OK", lean_b64] = parts.as_slice() else {
        return Err(TestCaseError::fail(format!(
            "unexpected Lean hash_b64 reply: {reply}"
        )));
    };
    prop_assert_eq!(rust_b64, *lean_b64);
    Ok(())
}

fn check_broken_utf16_case(s: &str) -> Result<(), TestCaseError> {
    let rust_len = utf16_len(s);
    let rust_broken = broken_text_encode(s);

    let reply = query_oracle(&format!("broken_utf16\t{}", encode_hex(s.as_bytes())))?;
    let parts: Vec<&str> = reply.split('\t').collect();
    let ["OK", len_str, broken_hex] = parts.as_slice() else {
        return Err(TestCaseError::fail(format!(
            "unexpected Lean broken_utf16 reply: {reply}"
        )));
    };
    let lean_len = len_str
        .parse::<usize>()
        .map_err(|err| TestCaseError::fail(format!("invalid lean utf16 len {len_str}: {err}")))?;
    let lean_broken = decode_hex(broken_hex)
        .map_err(|err| TestCaseError::fail(format!("invalid lean broken hex: {err}")))?;

    prop_assert_eq!(rust_len, lean_len);
    prop_assert_eq!(rust_broken, lean_broken);
    Ok(())
}

fn is_chainpad_out_of_bounds(err: &ChainPadError) -> bool {
    match err {
        ChainPadError::OutOfBounds { .. } => true,
        ChainPadError::Encoding(_)
        | ChainPadError::InvalidOperation(_)
        | ChainPadError::InvalidWireMessage(_)
        | ChainPadError::InvalidCheckpoint(_)
        | ChainPadError::DocHashMismatch { .. }
        | ChainPadError::ParentMsgHashMismatch { .. }
        | ChainPadError::Serialization(_) => false,
    }
}

fn check_op_apply_case(
    doc_str: &str,
    insert_str: &str,
    start_seed: usize,
    end_seed: usize,
    oob_mode: bool,
    oob_extra: usize,
) -> Result<(), TestCaseError> {
    let doc = string_to_utf16(doc_str);
    let to_insert = string_to_utf16(insert_str);

    let mut boundaries = Vec::with_capacity(doc_str.chars().count().saturating_add(1));
    let mut pos = 0usize;
    boundaries.push(pos);
    for ch in doc_str.chars() {
        pos = pos.saturating_add(ch.len_utf16());
        boundaries.push(pos);
    }

    let b_len = boundaries.len();
    let start_idx = start_seed % b_len;
    let Some(&start_offset) = boundaries.get(start_idx) else {
        return Err(TestCaseError::fail(
            "boundary index out of range".to_owned(),
        ));
    };

    let (offset, to_remove) = if oob_mode {
        if end_seed.is_multiple_of(2) {
            (doc.len().saturating_add(oob_extra), 0usize)
        } else {
            let rem = doc
                .len()
                .saturating_sub(start_offset)
                .saturating_add(oob_extra);
            (start_offset, rem)
        }
    } else {
        let span = b_len.saturating_sub(start_idx);
        let end_idx = start_idx.saturating_add(end_seed % span);
        let Some(&end_offset) = boundaries.get(end_idx) else {
            return Err(TestCaseError::fail(
                "end boundary index out of range".to_owned(),
            ));
        };
        (start_offset, end_offset.saturating_sub(start_offset))
    };

    let op = Operation {
        offset,
        to_remove,
        to_insert,
    };

    let req = format!(
        "op_apply\t{}\t{}\t{}\t{}",
        encode_u16_hex(&doc),
        op.offset,
        op.to_remove,
        encode_u16_hex(&op.to_insert)
    );
    let reply = query_oracle(&req)?;

    let parts: Vec<&str> = reply.split('\t').collect();
    match (op.apply(&doc), op.invert(&doc)) {
        (Ok(rust_after), Ok(rust_inv)) => {
            prop_assert!(!oob_mode);
            let ["OK", after_hex, inv_off_str, inv_rem_str, inv_ins_hex] = parts.as_slice() else {
                return Err(TestCaseError::fail(format!(
                    "Rust succeeded but Lean returned: {reply}"
                )));
            };

            let lean_after = decode_u16_hex(after_hex)?;
            let lean_inv_offset = inv_off_str.parse::<usize>().map_err(|err| {
                TestCaseError::fail(format!("invalid lean inv offset {inv_off_str}: {err}"))
            })?;
            let lean_inv_to_remove = inv_rem_str.parse::<usize>().map_err(|err| {
                TestCaseError::fail(format!("invalid lean inv to_remove {inv_rem_str}: {err}"))
            })?;
            let lean_inv_insert = decode_u16_hex(inv_ins_hex)?;

            prop_assert_eq!(&rust_after, &lean_after);
            prop_assert_eq!(rust_inv.offset, lean_inv_offset);
            prop_assert_eq!(rust_inv.to_remove, lean_inv_to_remove);
            prop_assert_eq!(&rust_inv.to_insert, &lean_inv_insert);

            let roundtrip = rust_inv
                .apply(&rust_after)
                .map_err(|err| TestCaseError::fail(format!("Rust inverse apply failed: {err}")))?;
            prop_assert_eq!(roundtrip, doc);
            Ok(())
        }
        (Err(apply_err), Err(invert_err)) => {
            if !is_chainpad_out_of_bounds(&apply_err) || !is_chainpad_out_of_bounds(&invert_err) {
                return Err(TestCaseError::fail(format!(
                    "expected ChainPadError::OutOfBounds from apply/invert, got apply={apply_err:?}, invert={invert_err:?}"
                )));
            }
            prop_assert!(oob_mode);
            let ["ERR"] = parts.as_slice() else {
                return Err(TestCaseError::fail(format!(
                    "Rust returned OutOfBounds but Lean returned: {reply}"
                )));
            };
            Ok(())
        }
        (Ok(after), Err(invert_err)) => Err(TestCaseError::fail(format!(
            "Rust apply succeeded ({after:?}) but invert failed: {invert_err:?}"
        ))),
        (Err(apply_err), Ok(inv)) => Err(TestCaseError::fail(format!(
            "Rust apply failed ({apply_err:?}) but invert succeeded: {inv:?}"
        ))),
    }
}

fn check_sortify_lt_case(a: &str, b: &str) -> Result<(), TestCaseError> {
    let rust_lt = sortify_key_lt(a, b);
    let reply = query_oracle(&format!(
        "sortify_lt\t{}\t{}",
        encode_hex(a.as_bytes()),
        encode_hex(b.as_bytes())
    ))?;
    let lean_lt = if reply == "true" {
        true
    } else if reply == "false" {
        false
    } else {
        return Err(TestCaseError::fail(format!(
            "unexpected Lean sortify_lt reply: {reply}"
        )));
    };
    prop_assert_eq!(rust_lt, lean_lt);
    Ok(())
}

fn check_blob_nonce_case(base: [u8; 24], k: u32) -> Result<(), TestCaseError> {
    let mut rust_nonce = ChunkNonce(base);
    let mut rust_err: Option<BlobError> = None;
    for _ in 0..k {
        if let Err(err) = rust_nonce.increment() {
            rust_err = Some(err);
            break;
        }
    }

    let reply = query_oracle(&format!("blob_nonce\t{}\t{k}", encode_hex(&base)))?;
    let parts: Vec<&str> = reply.split('\t').collect();
    match rust_err {
        None => {
            let ["OK", lean_hex] = parts.as_slice() else {
                return Err(TestCaseError::fail(format!(
                    "Rust nonce succeeded but Lean returned: {reply}"
                )));
            };
            let lean_bytes = decode_hex(lean_hex)
                .map_err(|err| TestCaseError::fail(format!("invalid lean nonce hex: {err}")))?;
            prop_assert_eq!(rust_nonce.as_bytes().as_slice(), lean_bytes.as_slice());
            Ok(())
        }
        Some(BlobError::NonceOverflow) => {
            let ["ERR"] = parts.as_slice() else {
                return Err(TestCaseError::fail(format!(
                    "Rust nonce overflowed but Lean returned: {reply}"
                )));
            };
            Ok(())
        }
        Some(
            err @ (BlobError::TruncatedPrefix
            | BlobError::TruncatedMetadata { .. }
            | BlobError::EncryptionFailed
            | BlobError::DecryptionFailed
            | BlobError::MetadataTooLarge { .. }
            | BlobError::InvalidMetadataJson(_)),
        ) => Err(TestCaseError::fail(format!(
            "unexpected Rust BlobError on increment: {err}"
        ))),
    }
}

fn check_netflux_sync_case(
    init_phase: InitSyncPhase,
    chan_id: &str,
    txid: u64,
    events: &[SyncEvent],
) -> Result<(), TestCaseError> {
    let (init_phase_wire, mut rust_state) = match init_phase {
        InitSyncPhase::Joining => (
            "joining",
            ChannelSyncState::new(chan_id.to_owned(), txid, None),
        ),
        InitSyncPhase::Syncing => (
            "syncing",
            ChannelSyncState::syncing(chan_id.to_owned(), txid, None),
        ),
    };
    let mut encoded_events = Vec::with_capacity(events.len());
    for ev in events {
        ev.apply_rust(&mut rust_state);
        encoded_events.push(ev.encode_wire());
    }
    let events_spec = if encoded_events.is_empty() {
        "-".to_owned()
    } else {
        encoded_events.join(",")
    };

    let req = format!(
        "netflux_sync\t{init_phase_wire}\t{}\t{txid}\t{events_spec}",
        encode_hex(chan_id.as_bytes())
    );
    let reply = query_oracle(&req)?;
    let parts: Vec<&str> = reply.split('\t').collect();
    let ["OK", phase_str, vk_tok, applied_tok, live_tok, err_tok] = parts.as_slice() else {
        return Err(TestCaseError::fail(format!(
            "unexpected Lean netflux_sync reply: {reply}"
        )));
    };

    let lean_err = parse_opt_hex_str(err_tok)?;
    let lean_phase = match (*phase_str, lean_err) {
        ("joining", None) => ChannelPhase::Joining,
        ("syncing", None) => ChannelPhase::SyncingHistory,
        ("ready", None) => ChannelPhase::Ready,
        ("errored", Some(code)) => ChannelPhase::Errored(code),
        (other_phase, other_err) => {
            return Err(TestCaseError::fail(format!(
                "invalid Lean phase/error pair: ({other_phase}, {other_err:?})"
            )));
        }
    };
    let lean_vk = parse_opt_hex_str(vk_tok)?;
    let lean_applied = parse_hex_list(applied_tok)?;
    let lean_live_queue = parse_hex_list(live_tok)?;

    prop_assert_eq!(rust_state.phase, lean_phase);
    prop_assert_eq!(rust_state.validate_key, lean_vk);
    prop_assert_eq!(rust_state.applied, lean_applied);
    prop_assert_eq!(rust_state.live_queue, lean_live_queue);
    Ok(())
}

#[test]
fn oracle_rejects_embedded_newlines() {
    let lf = query_oracle("hex\t0\nhex\t1");
    assert!(lf.is_err(), "expected LF in request to be rejected");
    let cr = query_oracle("hex\t0\rhex\t1");
    assert!(cr.is_err(), "expected CR in request to be rejected");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_hex_matches_lean(bytes in prop::collection::vec(any::<u8>(), 0..=128)) {
        check_hex_case(&bytes)?;
    }

    #[test]
    fn prop_hex_decode_matches_lean(s in hex_decode_input_strategy()) {
        check_hex_decode_case(&s)?;
    }

    #[test]
    fn prop_hash_b64_matches_lean(bytes in prop::collection::vec(any::<u8>(), 0..=128)) {
        check_hash_b64_case(&bytes)?;
    }

    #[test]
    fn prop_broken_utf16_matches_lean(s in unicode_string_strategy(64)) {
        check_broken_utf16_case(&s)?;
    }

    #[test]
    fn prop_op_apply_and_invert_matches_lean(
        doc_str in unicode_string_strategy(32),
        insert_str in unicode_string_strategy(16),
        start_seed in any::<usize>(),
        end_seed in any::<usize>(),
        oob_mode in prop_oneof![4 => Just(false), 1 => Just(true)],
        oob_extra in 1usize..=16usize,
    ) {
        check_op_apply_case(&doc_str, &insert_str, start_seed, end_seed, oob_mode, oob_extra)?;
    }

    #[test]
    fn prop_sortify_key_lt_matches_lean(
        a in sortify_key_strategy(),
        b in sortify_key_strategy(),
    ) {
        check_sortify_lt_case(&a, &b)?;
    }

    #[test]
    fn prop_blob_nonce_matches_lean(
        base in nonce_strategy(),
        k in 0u32..=512u32,
    ) {
        check_blob_nonce_case(base, k)?;
    }

    #[test]
    fn prop_netflux_sync_matches_lean(
        (init_phase, chan_id, txid, events) in netflux_trace_strategy(),
    ) {
        check_netflux_sync_case(init_phase, &chan_id, txid, &events)?;
    }
}
