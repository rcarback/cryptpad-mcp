//! `ChainPad` UTF-16 patch engine, checkpoints, and optimistic read-check-write state machine.

mod error;
mod hash;
mod op;
mod patch;
mod state;

pub use error::ChainPadError;
pub use hash::{EMPTY_STR_HASH, ZERO_MSG_HASH, chainpad_sha256_hex};
pub use op::{Operation, build_minimal_op};
pub use patch::{Message, MessageType, Patch};
pub use state::{
    CHECKPOINT_INTERVAL, ChainState, WriteOutcome, build_next_messages, replay_history,
    try_optimistic_write,
};
