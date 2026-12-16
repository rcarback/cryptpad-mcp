//! High-level async `CryptPad` client for pad reads/writes, `CryptDrive`, and encrypted blobs.

mod blob_io;
mod drive;
mod error;
mod pad;

pub use drive::{DriveItem, resolve_drive_href};
pub use error::ClientError;
pub use pad::{CryptPadClient, PadDocument};
