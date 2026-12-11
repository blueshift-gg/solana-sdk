//! Transaction IDs (prototype for the transaction ID discussion, #763).
//!
//! A transaction's ID is its message hash: the BLAKE3 hash of
//! `solana-tx-message-v1` followed by its serialized message. The status cache
//! has always rejected duplicate transactions by this hash, so every
//! transaction that has landed has a unique ID. It is displayed as 64
//! lowercase hex characters, which cannot be confused with a base58 signature
//! or address.
//!
//! Signature-keyed indexes (transaction history, RPC) store a v2 transaction
//! under its [`index_key`]: the ID followed by 32 `0xff` bytes. Its upper
//! half is not a canonical Ed25519 scalar, so it never collides with a real
//! signature.

use {
    alloc::string::String,
    solana_hash::{Hash, HASH_BYTES},
    solana_signature::{Signature, SIGNATURE_BYTES},
};

/// Padding byte for the upper half of an index key.
pub const INDEX_KEY_PADDING: u8 = 0xff;

/// The signature-shaped index key of a transaction ID.
pub fn index_key(txid: &Hash) -> Signature {
    let mut key = [INDEX_KEY_PADDING; SIGNATURE_BYTES];
    key[..HASH_BYTES].copy_from_slice(txid.as_ref());
    Signature::from(key)
}

/// The transaction ID of an index key, or `None` if the key is a signature.
pub fn from_index_key(key: &Signature) -> Option<Hash> {
    let bytes = key.as_ref();
    bytes[HASH_BYTES..]
        .iter()
        .all(|byte| *byte == INDEX_KEY_PADDING)
        .then(|| Hash::new_from_array(bytes[..HASH_BYTES].try_into().unwrap()))
}

/// Encode a transaction ID as lowercase hex.
pub fn to_hex(txid: &Hash) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(HASH_BYTES * 2);
    for byte in txid.as_ref() {
        hex.push(DIGITS[(byte >> 4) as usize] as char);
        hex.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    hex
}

/// Parse a transaction ID from 64 hex characters.
pub fn from_hex(hex: &str) -> Option<Hash> {
    let hex = hex.as_bytes();
    if hex.len() != HASH_BYTES * 2 {
        return None;
    }
    let mut bytes = [0u8; HASH_BYTES];
    for (byte, pair) in bytes.iter_mut().zip(hex.chunks_exact(2)) {
        let digit = |c: u8| (c as char).to_digit(16);
        *byte = (digit(pair[0])? << 4 | digit(pair[1])?) as u8;
    }
    Some(Hash::new_from_array(bytes))
}

/// Display an index key: a transaction ID as hex, a signature as base58.
pub fn display_index_key(key: &Signature) -> String {
    use alloc::string::ToString;
    from_index_key(key).map_or_else(|| key.to_string(), |txid| to_hex(&txid))
}

/// Parse an index key from a hex transaction ID or a base58 signature.
pub fn parse_index_key(s: &str) -> Option<Signature> {
    use core::str::FromStr;
    from_hex(s)
        .map(|txid| index_key(&txid))
        .or_else(|| Signature::from_str(s).ok())
}

#[cfg(test)]
mod tests {
    use {super::*, alloc::string::ToString};

    #[test]
    fn hex_round_trips() {
        let txid = Hash::new_from_array(core::array::from_fn(|i| i as u8 * 7));
        let hex = to_hex(&txid);
        assert_eq!(hex.len(), 64);
        assert_eq!(from_hex(&hex), Some(txid));
        assert_eq!(from_hex(&hex.to_uppercase()), Some(txid));
        assert_eq!(from_hex(&hex[1..]), None);
        assert_eq!(from_hex(&hex.replace('0', "g")), None);
    }

    #[test]
    fn index_key_round_trips() {
        let txid = Hash::new_unique();
        let key = index_key(&txid);
        assert_eq!(from_index_key(&key), Some(txid));
        assert_eq!(display_index_key(&key), to_hex(&txid));
        assert_eq!(parse_index_key(&to_hex(&txid)), Some(key));

        let signature = Signature::from([7u8; SIGNATURE_BYTES]);
        assert_eq!(from_index_key(&signature), None);
        assert_eq!(display_index_key(&signature), signature.to_string());
        assert_eq!(parse_index_key(&signature.to_string()), Some(signature));
    }
}
