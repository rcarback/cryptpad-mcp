//! Lean 4 differential verification harness for the `CryptPad` Rust crates.
//!
//! Differential `proptest` suites live in `tests/lean_differential.rs` and verify exact agreement
//! between the Rust implementations and the compiled Lean 4 specification oracle
//! (`cryptpad-spec/.lake/build/bin/cryptpad-oracle`).

/// Re-exported `CryptPad` encrypted blob crate under verification.
pub use cryptpad_blob;
/// Re-exported `ChainPad` UTF-16 patch engine crate under verification.
pub use cryptpad_chainpad;
/// Re-exported `CryptPad` encoding dialects crate under verification.
pub use cryptpad_encoding;
/// Re-exported `CryptPad` Netflux sync state machine crate under verification.
pub use cryptpad_netflux;
