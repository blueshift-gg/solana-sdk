//! Version 2 messages ([SIMD-0759]).
//!
//! A v2 message has the same layout as a [v1 message](crate::v1), with its own
//! version byte. Transactions with a v2 message carry typed signatures,
//! allowing signers other than Ed25519.
//!
//! [SIMD-0759]: https://github.com/solana-foundation/solana-improvement-documents/pull/759

use crate::MESSAGE_VERSION_PREFIX;

/// Version byte for V2 messages (decimal 130).
pub const V2_PREFIX: u8 = MESSAGE_VERSION_PREFIX | 2;

/// Maximum transaction size for V2 format in bytes.
///
/// Not enforced by this crate; the v2 transaction size limit is a protocol
/// limit defined by validators.
pub const MAX_TRANSACTION_SIZE: usize = 8192;

/// Serializes a v1 message as a v2 message, with the v2 version byte.
///
/// This is the message signed by each signer of a v2 transaction.
/// [`Message::serialize`](crate::v1::Message::serialize) writes the v1
/// version byte and must not be used for v2 messages.
#[cfg(feature = "wincode")]
pub fn serialize(message: &crate::v1::Message) -> alloc::vec::Vec<u8> {
    wincode::serialize(&(V2_PREFIX, message)).unwrap()
}
