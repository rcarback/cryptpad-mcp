//! `CryptPad` Netflux WebSocket transport, History Keeper sync FSM, and authenticated RPC.

mod error;
mod frames;
mod sync_fsm;
mod transport;

pub use error::NetfluxError;
pub use frames::{ClientFrame, HistoryKeeperMsg, ServerFrame};
pub use sync_fsm::{
    ChannelPhase, ChannelSyncState, NO_COOKIE_RETRY_EXHAUSTED, RpcCallState, RpcReply,
    RpcResolution, is_history_keeper,
};
pub use transport::{BroadcastAck, NetfluxSession, SyncedChannel};
