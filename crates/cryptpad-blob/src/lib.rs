//! Chunked `XSalsa20-Poly1305` encrypted binary file (`blob/`) codec for `CryptPad`.

mod codec;
mod error;
mod nonce;

pub use codec::{
    CIPHER_CHUNK_LEN, DecryptedBlob, MAX_METADATA_BOX_LEN, PLAIN_CHUNK_LEN, compute_encrypted_size,
    decrypt_blob, encrypt_blob_chunks,
};
pub use error::BlobError;
pub use nonce::ChunkNonce;
