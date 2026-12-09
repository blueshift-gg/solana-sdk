//! Typed transaction signatures ([SIMD-0759]).
//!
//! A typed signature authorizes a transaction signer with a signature scheme
//! other than Ed25519. Each typed signature carries the signer's public key and
//! a bump inline, and the signer's 32-byte address is derived from them, so
//! verification needs no account state.
//!
//! For schemes other than Ed25519, the signer's address is the System Program
//! derived address:
//!
//! ```text
//! create_program_address(
//!     &[b"typed-signer", &[scheme], &sha256(public_key), &[bump]],
//!     &system_program::ID,
//! )
//! ```
//!
//! which is off-curve, so no Ed25519 private key exists for it.
//!
//! [SIMD-0759]: https://github.com/solana-foundation/solana-improvement-documents/pull/759
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(feature = "frozen-abi", feature(min_specialization))]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use {
    alloc::vec::Vec,
    core::fmt,
    solana_address::Address,
    solana_hash::Hash,
    solana_sdk_ids::system_program,
    solana_signature::{Signature, SIGNATURE_BYTES},
    solana_signer::{Signer, SignerError},
};

/// Seed prefix for typed signer addresses.
pub const TYPED_SIGNER_SEED: &[u8] = b"typed-signer";

/// Length of an ML-DSA-44 public key in bytes.
pub const ML_DSA_44_PUBLIC_KEY_BYTES: usize = 1312;

/// Length of an ML-DSA-44 signature in bytes.
pub const ML_DSA_44_SIGNATURE_BYTES: usize = 2420;

/// A transaction signature scheme.
///
/// Every typed signature is the scheme followed by its data: a bump, a public
/// key and a signature, whose lengths depend only on the scheme. Ed25519 inlines
/// no bump or public key, because the signer's address is its public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SignatureScheme {
    /// Ed25519. The signer's address is its public key.
    Ed25519 = 0x00,
    /// ML-DSA-44 (FIPS 204), pure mode with an empty context string.
    MlDsa44 = 0x01,
}

impl SignatureScheme {
    /// Length of the inline bump in bytes.
    pub const fn bump_len(self) -> usize {
        match self {
            Self::Ed25519 => 0,
            Self::MlDsa44 => 1,
        }
    }

    /// Length of the inline public key in bytes.
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => 0,
            Self::MlDsa44 => ML_DSA_44_PUBLIC_KEY_BYTES,
        }
    }

    /// Length of the signature in bytes.
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => SIGNATURE_BYTES,
            Self::MlDsa44 => ML_DSA_44_SIGNATURE_BYTES,
        }
    }

    /// Length of the bump, public key and signature together, in bytes.
    pub const fn data_len(self) -> usize {
        match self {
            Self::Ed25519 => SIGNATURE_BYTES,
            Self::MlDsa44 => 1 + ML_DSA_44_PUBLIC_KEY_BYTES + ML_DSA_44_SIGNATURE_BYTES,
        }
    }

    /// Length of the data prefixed with the scheme, as serialized in a v1
    /// transaction with typed signatures enabled.
    pub const fn prefixed_len(self) -> usize {
        match self {
            Self::Ed25519 => 1 + SIGNATURE_BYTES,
            Self::MlDsa44 => 1 + 1 + ML_DSA_44_PUBLIC_KEY_BYTES + ML_DSA_44_SIGNATURE_BYTES,
        }
    }
}

impl TryFrom<u8> for SignatureScheme {
    type Error = TypedSignatureError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::Ed25519),
            0x01 => Ok(Self::MlDsa44),
            _ => Err(TypedSignatureError::UnknownScheme(value)),
        }
    }
}

/// Errors produced when handling typed signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypedSignatureError {
    /// The scheme identifier is not known.
    UnknownScheme(u8),
    /// The input ended before the end of the signature.
    Truncated,
    /// The data length does not match the scheme.
    InvalidLength,
}

impl core::error::Error for TypedSignatureError {}

impl fmt::Display for TypedSignatureError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::UnknownScheme(scheme) => write!(f, "unknown signature scheme {scheme:#04x}"),
            Self::Truncated => f.write_str("truncated typed signature"),
            Self::InvalidLength => f.write_str("typed signature length does not match its scheme"),
        }
    }
}

/// A typed signature: a scheme and its data, borrowed from a transaction's
/// [`TypedSignatures`] or directly from transaction bytes.
///
/// The data length always matches the scheme.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TypedSignature<'a> {
    scheme: SignatureScheme,
    data: &'a [u8],
}

impl<'a> TypedSignature<'a> {
    /// Creates a typed signature from its scheme and data.
    pub fn new(scheme: SignatureScheme, data: &'a [u8]) -> Result<Self, TypedSignatureError> {
        if data.len() != scheme.data_len() {
            return Err(TypedSignatureError::InvalidLength);
        }
        Ok(Self { scheme, data })
    }

    /// Parses one scheme-prefixed signature from the front of `bytes`,
    /// returning it and the remaining bytes.
    pub fn from_prefixed_bytes(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), TypedSignatureError> {
        let (&scheme, rest) = bytes.split_first().ok_or(TypedSignatureError::Truncated)?;
        let scheme = SignatureScheme::try_from(scheme)?;
        let (data, rest) = rest
            .split_at_checked(scheme.data_len())
            .ok_or(TypedSignatureError::Truncated)?;
        Ok((Self { scheme, data }, rest))
    }

    /// Returns the signature's scheme.
    pub const fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    /// Returns the bump, public key and signature together.
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Returns the bump, which is zero for Ed25519.
    pub fn bump(&self) -> u8 {
        let (bump, _) = self.data.split_at(self.scheme.bump_len());
        bump.first().copied().unwrap_or_default()
    }

    /// Returns the inline public key, which is empty for Ed25519.
    pub fn public_key(&self) -> &'a [u8] {
        let (_, rest) = self.data.split_at(self.scheme.bump_len());
        let (public_key, _) = rest.split_at(self.scheme.public_key_len());
        public_key
    }

    /// Returns the signature.
    pub fn signature(&self) -> &'a [u8] {
        let (_, signature) = self
            .data
            .split_at(self.data.len().saturating_sub(self.scheme.signature_len()));
        signature
    }

    /// Returns the Ed25519 signature, if this is one.
    pub fn as_ed25519(&self) -> Option<&'a Signature> {
        self.is_ed25519().then(|| bytemuck::from_bytes(self.data))
    }

    /// Returns `true` if this is an Ed25519 signature.
    pub const fn is_ed25519(&self) -> bool {
        matches!(self.scheme, SignatureScheme::Ed25519)
    }

    /// Returns the address derived from the bump and public key, or `None` for
    /// Ed25519 or if the derived address is on-curve.
    pub fn derived_address(&self) -> Option<Address> {
        derive_address(self.scheme, self.bump(), self.public_key())
    }

    /// Serialized length of the signature when prefixed with its scheme.
    pub const fn prefixed_len(&self) -> usize {
        self.scheme.prefixed_len()
    }

    /// Verifies the signature over `message` for the signer at `address`.
    ///
    /// For Ed25519, `address` is the public key. For other schemes, the bump
    /// and public key must derive `address`, which is off-curve, and the
    /// signature must verify against the public key.
    #[cfg(feature = "verify")]
    pub fn verify(&self, address: &Address, message: &[u8]) -> bool {
        if let Some(signature) = self.as_ed25519() {
            return signature.verify(address.as_ref(), message);
        }
        if self.derived_address().as_ref() != Some(address) {
            return false;
        }
        match self.scheme {
            SignatureScheme::Ed25519 => false,
            SignatureScheme::MlDsa44 => {
                use fips204::traits::{SerDes, Verifier};

                let (Ok(public_key), Ok(signature)) =
                    (self.public_key().try_into(), self.signature().try_into())
                else {
                    return false;
                };
                let Ok(public_key) = fips204::ml_dsa_44::PublicKey::try_from_bytes(public_key)
                else {
                    return false;
                };
                public_key.verify(message, signature, &[])
            }
        }
    }
}

impl<'a> From<&'a Signature> for TypedSignature<'a> {
    fn from(signature: &'a Signature) -> Self {
        Self {
            scheme: SignatureScheme::Ed25519,
            data: signature.as_ref(),
        }
    }
}

/// An Ed25519 typed signature equals the signature it wraps.
impl PartialEq<Signature> for TypedSignature<'_> {
    fn eq(&self, other: &Signature) -> bool {
        self.as_ed25519() == Some(other)
    }
}

/// Base58. An Ed25519 signature displays exactly as a [`Signature`]; other
/// schemes display their scheme-prefixed entry, as serialized in a
/// transaction. Use [`TransactionId`] to display a transaction's identifier.
impl fmt::Display for TypedSignature<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.as_ed25519() {
            Some(signature) => signature.fmt(f),
            None => {
                let mut entry = Vec::with_capacity(self.prefixed_len());
                entry.push(self.scheme as u8);
                entry.extend_from_slice(self.data);
                f.write_str(&bs58::encode(entry).into_string())
            }
        }
    }
}

impl fmt::Debug for TypedSignature<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.as_ed25519() {
            Some(signature) => f.debug_tuple("Ed25519").field(signature).finish(),
            None => f
                .debug_struct("TypedSignature")
                .field("scheme", &self.scheme)
                .field("bump", &self.bump())
                .field("address", &self.derived_address())
                .finish_non_exhaustive(),
        }
    }
}

/// A transaction's signatures, packed into a single buffer of scheme-prefixed
/// entries, exactly as serialized in a v1 transaction with typed signatures
/// enabled.
///
/// Entries are read as borrowed [`TypedSignature`]s, so a transaction's
/// signatures need one allocation however many schemes they use.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct TypedSignatures {
    bytes: Vec<u8>,
    len: usize,
}

impl TypedSignatures {
    /// Creates an empty set of signatures.
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            len: 0,
        }
    }

    /// Creates `len` default Ed25519 signatures, as placeholders for an
    /// unsigned transaction.
    pub fn unsigned(len: usize) -> Self {
        let mut signatures = Self::new();
        for _ in 0..len {
            signatures.push_ed25519(&Signature::default());
        }
        signatures
    }

    /// Parses signatures from scheme-prefixed entries, which must end exactly
    /// at the end of `bytes`.
    pub fn from_prefixed_bytes(bytes: &[u8]) -> Result<Self, TypedSignatureError> {
        let mut signatures = Self::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            let (signature, remaining) = TypedSignature::from_prefixed_bytes(rest)?;
            signatures.push(signature);
            rest = remaining;
        }
        Ok(signatures)
    }

    /// Returns the number of signatures.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if there are no signatures.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the scheme-prefixed entries, as serialized in a v1 transaction
    /// with typed signatures enabled.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Iterates over the signatures in order.
    pub fn iter(&self) -> Iter<'_> {
        Iter {
            rest: &self.bytes,
            remaining: self.len,
        }
    }

    /// Returns the scheme-prefixed entries in order, as serialized in a v1
    /// transaction with typed signatures enabled.
    pub fn prefixed_entries(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = self.bytes.as_slice();
        self.iter().map(move |signature| {
            let (entry, remaining) = rest.split_at(signature.prefixed_len());
            rest = remaining;
            entry
        })
    }

    /// Returns the entry hashing leaves of the signatures, in order
    /// ([SIMD-0759]).
    ///
    /// An Ed25519 signature's leaf is its 64-byte signature, exactly as for
    /// transactions without typed signatures enabled. Any other signature's
    /// leaf is its scheme-prefixed entry, so leaves of different schemes cannot
    /// be confused.
    ///
    /// [SIMD-0759]: https://github.com/solana-foundation/solana-improvement-documents/pull/759
    pub fn entry_leaves(&self) -> impl Iterator<Item = &[u8]> {
        self.prefixed_entries()
            .map(|entry| match entry.split_first() {
                Some((&scheme, signature)) if scheme == SignatureScheme::Ed25519 as u8 => signature,
                _ => entry,
            })
    }

    /// Returns the signature at `index`.
    pub fn get(&self, index: usize) -> Option<TypedSignature<'_>> {
        self.iter().nth(index)
    }

    /// Returns the first signature.
    pub fn first(&self) -> Option<TypedSignature<'_>> {
        self.iter().next()
    }

    /// Appends a signature.
    pub fn push(&mut self, signature: TypedSignature<'_>) {
        self.bytes.reserve(signature.prefixed_len());
        self.bytes.push(signature.scheme as u8);
        self.bytes.extend_from_slice(signature.data);
        self.len = self.len.saturating_add(1);
    }

    /// Appends an Ed25519 signature.
    pub fn push_ed25519(&mut self, signature: &Signature) {
        self.push(TypedSignature::from(signature));
    }

    /// Appends a signature from its bump, public key and signature, without
    /// an intermediate copy.
    pub fn push_parts(
        &mut self,
        scheme: SignatureScheme,
        bump: u8,
        public_key: &[u8],
        signature: &[u8],
    ) -> Result<(), TypedSignatureError> {
        if public_key.len() != scheme.public_key_len() || signature.len() != scheme.signature_len()
        {
            return Err(TypedSignatureError::InvalidLength);
        }
        self.bytes.reserve(scheme.prefixed_len());
        self.bytes.push(scheme as u8);
        if scheme.bump_len() > 0 {
            self.bytes.push(bump);
        }
        self.bytes.extend_from_slice(public_key);
        self.bytes.extend_from_slice(signature);
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Replaces the signature at `index`, which may use a different scheme.
    ///
    /// # Panics
    ///
    /// Panics if `index` is out of bounds.
    pub fn set(&mut self, index: usize, signature: TypedSignature<'_>) {
        let replaced = self.get(index).expect("signature index out of bounds");
        let start = self.offset(index);
        let end = start.saturating_add(replaced.prefixed_len());
        self.bytes.splice(
            start..end,
            core::iter::once(signature.scheme as u8).chain(signature.data.iter().copied()),
        );
    }

    /// Shortens the signatures to the first `len`, dropping the rest.
    pub fn truncate(&mut self, len: usize) {
        if len < self.len {
            let end = self.offset(len);
            self.bytes.truncate(end);
            self.len = len;
        }
    }

    /// Removes every signature.
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.len = 0;
    }

    /// Returns the byte offset of the entry at `index`, or the end of the
    /// buffer if `index` is `len`.
    ///
    /// # Panics
    ///
    /// Panics if `index` is greater than `len`.
    fn offset(&self, index: usize) -> usize {
        assert!(index <= self.len, "signature index out of bounds");
        self.iter()
            .take(index)
            .map(|signature| signature.prefixed_len())
            .sum()
    }
}

impl<'a> IntoIterator for &'a TypedSignatures {
    type Item = TypedSignature<'a>;
    type IntoIter = Iter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl From<&[Signature]> for TypedSignatures {
    fn from(signatures: &[Signature]) -> Self {
        signatures.iter().collect()
    }
}

impl From<Vec<Signature>> for TypedSignatures {
    fn from(signatures: Vec<Signature>) -> Self {
        signatures.as_slice().into()
    }
}

impl<'a> FromIterator<&'a Signature> for TypedSignatures {
    fn from_iter<I: IntoIterator<Item = &'a Signature>>(signatures: I) -> Self {
        let mut typed = Self::new();
        for signature in signatures {
            typed.push_ed25519(signature);
        }
        typed
    }
}

impl<'a> FromIterator<TypedSignature<'a>> for TypedSignatures {
    fn from_iter<I: IntoIterator<Item = TypedSignature<'a>>>(signatures: I) -> Self {
        let mut typed = Self::new();
        for signature in signatures {
            typed.push(signature);
        }
        typed
    }
}

/// Signatures equal a list of Ed25519 signatures if every one is Ed25519 and
/// they match in order.
impl PartialEq<[Signature]> for TypedSignatures {
    fn eq(&self, other: &[Signature]) -> bool {
        self.len == other.len() && self.iter().zip(other).all(|(a, b)| a == *b)
    }
}

impl PartialEq<Vec<Signature>> for TypedSignatures {
    fn eq(&self, other: &Vec<Signature>) -> bool {
        self == other.as_slice()
    }
}

impl<const N: usize> PartialEq<[Signature; N]> for TypedSignatures {
    fn eq(&self, other: &[Signature; N]) -> bool {
        self == other.as_slice()
    }
}

impl fmt::Debug for TypedSignatures {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

#[cfg(feature = "frozen-abi")]
impl ::solana_frozen_abi::abi_example::AbiExample for TypedSignatures {
    fn example() -> Self {
        Self::unsigned(1)
    }
}

/// An iterator over [`TypedSignatures`].
#[derive(Clone)]
pub struct Iter<'a> {
    rest: &'a [u8],
    remaining: usize,
}

impl<'a> Iterator for Iter<'a> {
    type Item = TypedSignature<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        // Entries are validated when added, so parsing cannot fail.
        let (signature, rest) = TypedSignature::from_prefixed_bytes(self.rest).ok()?;
        self.rest = rest;
        self.remaining = self.remaining.saturating_sub(1);
        Some(signature)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for Iter<'_> {}

/// A transaction's identifier.
///
/// Transactions with typed signatures enabled are identified by their message
/// hash, since their signatures may be large and the first signer may use any
/// scheme. All other transactions are identified by their first signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransactionId {
    Signature(Signature),
    MessageHash(Hash),
}

/// The padding that follows a message hash in a [`TransactionId`] key.
const MESSAGE_HASH_KEY_PADDING: [u8; 32] = [0xff; 32];

impl TransactionId {
    /// Returns the identifier's bytes: 64 for a signature, 32 for a message
    /// hash.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Signature(signature) => signature.as_ref(),
            Self::MessageHash(hash) => hash.as_ref(),
        }
    }

    /// Encodes the identifier as a fixed 64-byte key, for storage and
    /// interfaces indexed by signature.
    ///
    /// A signature is its own key. A message hash is followed by 32 `0xff`
    /// bytes, which no valid Ed25519 signature ends with: the second half of a
    /// signature is a canonical scalar, whose last byte is at most `0x10`.
    pub fn to_key(&self) -> Signature {
        match self {
            Self::Signature(signature) => *signature,
            Self::MessageHash(hash) => {
                let mut key = [0u8; SIGNATURE_BYTES];
                let (hash_bytes, padding) = key.split_at_mut(solana_hash::HASH_BYTES);
                hash_bytes.copy_from_slice(hash.as_ref());
                padding.copy_from_slice(&MESSAGE_HASH_KEY_PADDING);
                Signature::from(key)
            }
        }
    }

    /// Decodes a key produced by [`Self::to_key`].
    pub fn from_key(key: &Signature) -> Self {
        let (hash, padding) = key.as_ref().split_at(solana_hash::HASH_BYTES);
        match (hash.first_chunk(), padding == MESSAGE_HASH_KEY_PADDING) {
            (Some(hash), true) => Self::MessageHash(Hash::new_from_array(*hash)),
            _ => Self::Signature(*key),
        }
    }
}

impl From<Signature> for TransactionId {
    fn from(signature: Signature) -> Self {
        Self::Signature(signature)
    }
}

impl From<Hash> for TransactionId {
    fn from(hash: Hash) -> Self {
        Self::MessageHash(hash)
    }
}

/// Errors produced when parsing a [`TransactionId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseTransactionIdError {
    /// The string is not valid base58.
    Invalid,
    /// The decoded length is neither a signature's nor a message hash's.
    WrongSize,
}

impl core::error::Error for ParseTransactionIdError {}

impl fmt::Display for ParseTransactionIdError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Invalid => f.write_str("invalid base58 transaction identifier"),
            Self::WrongSize => f.write_str("transaction identifier is neither 64 nor 32 bytes"),
        }
    }
}

/// Parses base58: 64 bytes is a signature and 32 bytes is a message hash.
impl core::str::FromStr for TransactionId {
    type Err = ParseTransactionIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0u8; SIGNATURE_BYTES];
        let len = bs58::decode(s)
            .onto(&mut bytes[..])
            .map_err(|err| match err {
                bs58::decode::Error::BufferTooSmall => ParseTransactionIdError::WrongSize,
                _ => ParseTransactionIdError::Invalid,
            })?;
        match len {
            SIGNATURE_BYTES => Ok(Self::Signature(Signature::from(bytes))),
            solana_hash::HASH_BYTES => bytes
                .first_chunk()
                .map(|hash| Self::MessageHash(Hash::new_from_array(*hash)))
                .ok_or(ParseTransactionIdError::WrongSize),
            _ => Err(ParseTransactionIdError::WrongSize),
        }
    }
}

/// Base58, as for signatures. Signatures and message hashes encode to
/// different lengths, so the two kinds of identifier are distinguishable.
impl fmt::Display for TransactionId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Signature(signature) => signature.fmt(f),
            Self::MessageHash(hash) => hash.fmt(f),
        }
    }
}

/// Derives the typed signer address for `public_key` under `scheme` with the
/// given `bump`.
///
/// Returns `None` for Ed25519, whose addresses are public keys rather than
/// derived, if `public_key` has the wrong length, or if the derived address is
/// on-curve.
pub fn derive_address(scheme: SignatureScheme, bump: u8, public_key: &[u8]) -> Option<Address> {
    if scheme == SignatureScheme::Ed25519 || public_key.len() != scheme.public_key_len() {
        return None;
    }
    let public_key_hash = solana_sha256_hasher::hash(public_key);
    Address::create_program_address(
        &[
            TYPED_SIGNER_SEED,
            &[scheme as u8],
            public_key_hash.as_ref(),
            &[bump],
        ],
        &system_program::ID,
    )
    .ok()
}

/// Finds the typed signer address and canonical bump for `public_key` under
/// `scheme`.
///
/// Returns `None` for Ed25519, if `public_key` has the wrong length or, in the
/// statistically improbable event, if no bump yields an off-curve address.
pub fn find_address(scheme: SignatureScheme, public_key: &[u8]) -> Option<(Address, u8)> {
    if scheme == SignatureScheme::Ed25519 || public_key.len() != scheme.public_key_len() {
        return None;
    }
    let public_key_hash = solana_sha256_hasher::hash(public_key);
    Address::try_find_program_address(
        &[TYPED_SIGNER_SEED, &[scheme as u8], public_key_hash.as_ref()],
        &system_program::ID,
    )
}

/// A signer that produces typed signatures.
///
/// Every Ed25519 [`Signer`] is a `TypedSigner`, so Ed25519 and typed signers
/// can sign the same transaction.
pub trait TypedSigner {
    /// The signer's address.
    fn try_address(&self) -> Result<Address, SignerError>;

    /// Signs `message`, appending the signature to `signatures`.
    fn try_sign_typed(
        &self,
        message: &[u8],
        signatures: &mut TypedSignatures,
    ) -> Result<(), SignerError>;
}

impl<T: Signer + ?Sized> TypedSigner for T {
    fn try_address(&self) -> Result<Address, SignerError> {
        self.try_pubkey()
    }

    fn try_sign_typed(
        &self,
        message: &[u8],
        signatures: &mut TypedSignatures,
    ) -> Result<(), SignerError> {
        signatures.push_ed25519(&self.try_sign_message(message)?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        alloc::{vec, vec::Vec},
        solana_keypair::Keypair,
    };

    fn ml_dsa_data(bump: u8) -> Vec<u8> {
        [
            &[bump][..],
            &[4; ML_DSA_44_PUBLIC_KEY_BYTES],
            &[5; ML_DSA_44_SIGNATURE_BYTES],
        ]
        .concat()
    }

    #[test]
    fn scheme_round_trips_through_u8() {
        for scheme in [SignatureScheme::Ed25519, SignatureScheme::MlDsa44] {
            assert_eq!(SignatureScheme::try_from(scheme as u8), Ok(scheme));
        }
        assert_eq!(
            SignatureScheme::try_from(0x02),
            Err(TypedSignatureError::UnknownScheme(0x02))
        );
    }

    #[test]
    fn scheme_layouts() {
        for scheme in [SignatureScheme::Ed25519, SignatureScheme::MlDsa44] {
            assert_eq!(
                scheme.data_len(),
                scheme.bump_len() + scheme.public_key_len() + scheme.signature_len()
            );
            assert_eq!(scheme.prefixed_len(), 1 + scheme.data_len());
        }
        assert_eq!(SignatureScheme::Ed25519.prefixed_len(), 65);
        assert_eq!(SignatureScheme::MlDsa44.prefixed_len(), 3734);
    }

    #[test]
    fn ed25519_addresses_are_not_derived() {
        let keypair = Keypair::new();
        let address = keypair.pubkey();
        assert_eq!(
            derive_address(SignatureScheme::Ed25519, 0, address.as_ref()),
            None
        );
        assert_eq!(find_address(SignatureScheme::Ed25519, &[]), None);
    }

    #[test]
    fn ml_dsa_44_address_is_off_curve_system_program_pda() {
        let public_key = [7u8; ML_DSA_44_PUBLIC_KEY_BYTES];
        let (address, bump) = find_address(SignatureScheme::MlDsa44, &public_key).unwrap();
        assert!(!address.is_on_curve());
        assert_eq!(
            derive_address(SignatureScheme::MlDsa44, bump, &public_key),
            Some(address)
        );
        let expected = Address::create_program_address(
            &[
                b"typed-signer",
                &[0x01],
                solana_sha256_hasher::hash(&public_key).as_ref(),
                &[bump],
            ],
            &system_program::ID,
        )
        .unwrap();
        assert_eq!(address, expected);
    }

    #[test]
    fn address_commits_to_scheme_and_public_key() {
        let public_key = [7u8; ML_DSA_44_PUBLIC_KEY_BYTES];
        let mut other_key = public_key;
        other_key[0] ^= 1;
        let (address, _) = find_address(SignatureScheme::MlDsa44, &public_key).unwrap();
        let (other, _) = find_address(SignatureScheme::MlDsa44, &other_key).unwrap();
        assert_ne!(address, other);
    }

    #[test]
    fn derive_address_rejects_wrong_length() {
        assert_eq!(
            derive_address(SignatureScheme::MlDsa44, 255, &[0; 32]),
            None
        );
    }

    #[test]
    fn ed25519_signer_is_a_typed_signer() {
        let keypair = Keypair::new();
        let message = b"typed";
        let signer: &dyn TypedSigner = &keypair;
        let mut signatures = TypedSignatures::new();
        signer.try_sign_typed(message, &mut signatures).unwrap();
        let signature = signatures.first().unwrap();
        assert!(signature.is_ed25519());
        assert!(signature.verify(&keypair.pubkey(), message));
        assert!(!signature.verify(&keypair.pubkey(), b"other"));
    }

    #[test]
    fn fields_split_by_scheme() {
        let ed25519 = Signature::from([3; 64]);
        let signature = TypedSignature::from(&ed25519);
        assert_eq!(signature.bump(), 0);
        assert!(signature.public_key().is_empty());
        assert_eq!(signature.signature(), ed25519.as_ref());
        assert_eq!(signature.as_ed25519(), Some(&ed25519));
        assert_eq!(signature.derived_address(), None);

        let data = ml_dsa_data(254);
        let signature = TypedSignature::new(SignatureScheme::MlDsa44, &data).unwrap();
        assert_eq!(signature.bump(), 254);
        assert_eq!(signature.public_key(), &[4; ML_DSA_44_PUBLIC_KEY_BYTES]);
        assert_eq!(signature.signature(), &[5; ML_DSA_44_SIGNATURE_BYTES]);
        assert_eq!(signature.as_ed25519(), None);
        assert_eq!(
            alloc::string::ToString::to_string(&signature),
            bs58::encode([&[0x01][..], &data].concat()).into_string()
        );
    }

    #[test]
    fn ed25519_displays_as_signature() {
        extern crate std;
        use std::string::ToString;

        let signature = Signature::from([3; 64]);
        assert_eq!(
            TypedSignature::from(&signature).to_string(),
            signature.to_string()
        );
    }

    #[test]
    fn constructors_check_lengths() {
        assert_eq!(
            TypedSignature::new(SignatureScheme::Ed25519, &[0; 63]),
            Err(TypedSignatureError::InvalidLength)
        );
        assert_eq!(
            TypedSignature::new(SignatureScheme::MlDsa44, &[0; 64]),
            Err(TypedSignatureError::InvalidLength)
        );
        assert_eq!(
            TypedSignature::new(SignatureScheme::Ed25519, &[3; 64]),
            Ok(TypedSignature::from(&Signature::from([3; 64])))
        );
        assert_eq!(
            TypedSignatures::new().push_parts(SignatureScheme::MlDsa44, 1, &[0; 32], &[0; 64]),
            Err(TypedSignatureError::InvalidLength)
        );
    }

    #[test]
    fn parses_from_prefixed_bytes() {
        let first = Signature::from([3; 64]);
        let second = Signature::from([4; 64]);
        let bytes = [&[0x00][..], first.as_ref(), &[0x00], second.as_ref()].concat();

        let (parsed, rest) = TypedSignature::from_prefixed_bytes(&bytes).unwrap();
        assert_eq!(parsed, first);
        // Borrowed from the input, not copied.
        assert_eq!(parsed.data().as_ptr(), bytes[1..].as_ptr());

        let (parsed, rest) = TypedSignature::from_prefixed_bytes(rest).unwrap();
        assert_eq!(parsed, second);
        assert!(rest.is_empty());

        let signatures = TypedSignatures::from_prefixed_bytes(&bytes).unwrap();
        assert_eq!(signatures, [first, second]);
        assert_eq!(signatures.as_bytes(), bytes);
    }

    #[test]
    fn rejects_bad_prefixed_bytes() {
        assert_eq!(
            TypedSignature::from_prefixed_bytes(&[]),
            Err(TypedSignatureError::Truncated)
        );
        assert_eq!(
            TypedSignature::from_prefixed_bytes(&[0x02; 65]),
            Err(TypedSignatureError::UnknownScheme(0x02))
        );
        assert_eq!(
            TypedSignature::from_prefixed_bytes(&[0x01; 3733]),
            Err(TypedSignatureError::Truncated)
        );
        assert_eq!(
            TypedSignature::from_prefixed_bytes(&[0x00; 64]),
            Err(TypedSignatureError::Truncated)
        );
        assert_eq!(
            TypedSignatures::from_prefixed_bytes(&[0x00; 66]),
            Err(TypedSignatureError::Truncated)
        );
    }

    #[test]
    fn signatures_are_packed_and_editable() {
        let a = Signature::from([1; 64]);
        let b = Signature::from([2; 64]);
        let c = Signature::from([3; 64]);

        let mut signatures = TypedSignatures::unsigned(3);
        assert_eq!(signatures.len(), 3);
        assert_eq!(signatures.as_bytes().len(), 3 * 65);
        assert_eq!(signatures, [Signature::default(); 3]);

        signatures.set(1, TypedSignature::from(&b));
        signatures.set(0, TypedSignature::from(&a));
        signatures.set(2, TypedSignature::from(&c));
        assert_eq!(signatures, [a, b, c]);
        assert_eq!(signatures.get(1).unwrap(), b);
        assert_eq!(signatures.get(3), None);
        assert_eq!(
            signatures.prefixed_entries().collect::<Vec<_>>(),
            [
                [&[0x00][..], a.as_ref()].concat(),
                [&[0x00][..], b.as_ref()].concat(),
                [&[0x00][..], c.as_ref()].concat(),
            ]
        );

        signatures.truncate(1);
        assert_eq!(signatures, [a]);
        signatures.push_ed25519(&c);
        assert_eq!(signatures, TypedSignatures::from(vec![a, c]));
        signatures.clear();
        assert!(signatures.is_empty());
        assert!(signatures.as_bytes().is_empty());
    }

    #[test]
    fn signatures_mix_schemes() {
        let ed25519 = Signature::from([3; 64]);
        let data = ml_dsa_data(254);

        let mut signatures = TypedSignatures::unsigned(2);
        // Replacing an Ed25519 placeholder with an ML-DSA-44 signature grows
        // the entry in place.
        signatures.set(
            0,
            TypedSignature::new(SignatureScheme::MlDsa44, &data).unwrap(),
        );
        signatures.set(1, TypedSignature::from(&ed25519));
        assert_eq!(signatures.len(), 2);
        assert_eq!(signatures.as_bytes().len(), 3734 + 65);
        assert_eq!(
            signatures.as_bytes(),
            [&[0x01][..], &data, &[0x00], ed25519.as_ref()].concat()
        );
        assert_eq!(signatures.get(0).unwrap().data(), data);
        assert_eq!(signatures.get(1).unwrap(), ed25519);

        let mut from_parts = TypedSignatures::new();
        from_parts
            .push_parts(
                SignatureScheme::MlDsa44,
                254,
                &[4; ML_DSA_44_PUBLIC_KEY_BYTES],
                &[5; ML_DSA_44_SIGNATURE_BYTES],
            )
            .unwrap();
        from_parts.push_ed25519(&ed25519);
        assert_eq!(from_parts, signatures);
        assert_eq!(
            TypedSignatures::from_prefixed_bytes(signatures.as_bytes()).unwrap(),
            signatures
        );

        // Shrinking the entry back to Ed25519 also works in place.
        signatures.set(0, TypedSignature::from(&ed25519));
        assert_eq!(signatures, [ed25519, ed25519]);
        signatures.truncate(1);
        assert_eq!(signatures, [ed25519]);
    }

    #[test]
    #[should_panic(expected = "signature index out of bounds")]
    fn set_out_of_bounds_panics() {
        TypedSignatures::unsigned(1).set(1, TypedSignature::from(&Signature::default()));
    }

    #[test]
    fn transaction_ids_are_base58_and_distinguishable() {
        extern crate std;
        use std::string::ToString;

        let signature = TransactionId::from(Signature::from([1; 64]));
        let message_hash = TransactionId::from(Hash::new_from_array([1; 32]));
        assert_eq!(signature.to_string(), Signature::from([1; 64]).to_string());
        assert_eq!(
            message_hash.to_string(),
            Hash::new_from_array([1; 32]).to_string()
        );
        assert_eq!(signature.as_bytes().len(), 64);
        assert_eq!(message_hash.as_bytes().len(), 32);
        assert_ne!(signature.to_string().len(), message_hash.to_string().len());
    }

    #[test]
    fn transaction_id_keys_round_trip() {
        let signature = TransactionId::from(Signature::from([0x10; 64]));
        let message_hash = TransactionId::from(Hash::new_from_array([7; 32]));
        assert_eq!(signature.to_key(), Signature::from([0x10; 64]));
        assert_eq!(&message_hash.to_key().as_ref()[..32], &[7; 32]);
        assert_eq!(&message_hash.to_key().as_ref()[32..], &[0xff; 32]);
        for id in [signature, message_hash] {
            assert_eq!(TransactionId::from_key(&id.to_key()), id);
        }

        // Real Ed25519 signatures are never mistaken for message hash keys.
        let keypair = Keypair::new();
        for message in [&b"a"[..], b"b", b"c"] {
            let signature = keypair.sign_message(message);
            assert_eq!(
                TransactionId::from_key(&signature),
                TransactionId::Signature(signature)
            );
        }
    }

    #[test]
    fn transaction_ids_parse_by_length() {
        extern crate std;
        use std::string::ToString;

        for id in [
            TransactionId::from(Signature::from([7; 64])),
            TransactionId::from(Hash::new_from_array([7; 32])),
        ] {
            assert_eq!(id.to_string().parse(), Ok(id));
        }
        assert_eq!(
            bs58::encode([7; 48]).into_string().parse::<TransactionId>(),
            Err(ParseTransactionIdError::WrongSize)
        );
        assert_eq!(
            bs58::encode([7; 65]).into_string().parse::<TransactionId>(),
            Err(ParseTransactionIdError::WrongSize)
        );
        assert_eq!(
            "0OIl".parse::<TransactionId>(),
            Err(ParseTransactionIdError::Invalid)
        );
    }

    #[test]
    fn entry_leaves_match_simd_0759() {
        let ed25519 = Signature::from([3; 64]);
        let mut signatures = TypedSignatures::new();
        signatures
            .push_parts(
                SignatureScheme::MlDsa44,
                254,
                &[4; ML_DSA_44_PUBLIC_KEY_BYTES],
                &[5; ML_DSA_44_SIGNATURE_BYTES],
            )
            .unwrap();
        signatures.push_ed25519(&ed25519);

        let leaves: Vec<&[u8]> = signatures.entry_leaves().collect();
        assert_eq!(leaves.len(), 2);
        // Typed signatures keep their scheme prefix.
        assert_eq!(leaves[0], [&[0x01][..], &ml_dsa_data(254)].concat());
        // Ed25519 leaves are the bare signature, as without typed signatures.
        assert_eq!(leaves[1], ed25519.as_ref());
        // Leaves borrow from the buffer.
        assert_eq!(leaves[0].as_ptr(), signatures.as_bytes().as_ptr());
    }
}
