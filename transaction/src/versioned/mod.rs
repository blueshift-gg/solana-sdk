//! Defines a transaction which supports multiple versions of messages.

#[cfg(feature = "serde")]
use serde_derive::{Deserialize, Serialize};
#[cfg(feature = "stable-abi")]
use solana_frozen_abi_macro::{frozen_abi, AbiExample, StableAbi};
#[cfg(feature = "blake3")]
use solana_typed_signature::TransactionId;
use {
    crate::Transaction,
    alloc::vec::Vec,
    core::cmp::Ordering,
    solana_message::{inline_nonce::is_advance_nonce_instruction_data, VersionedMessage},
    solana_sanitize::SanitizeError,
    solana_sdk_ids::system_program,
    solana_signature::Signature,
    solana_typed_signature::TypedSignatures,
};
#[cfg(feature = "wincode")]
use {
    alloc::string::ToString,
    solana_signer::{signers::Signers, SignerError},
    solana_typed_signature::TypedSigner,
};
#[cfg(feature = "wincode")]
use {
    core::mem::MaybeUninit,
    solana_message::{v1::SIGNATURE_SIZE, MESSAGE_VERSION_PREFIX},
    solana_short_vec::ShortU16,
    solana_typed_signature::{SignatureScheme, TypedSignature},
    wincode::{
        config::Config,
        io::{Reader, Writer},
        len::SeqLen,
        ReadError, ReadResult, SchemaRead, SchemaReadContext, SchemaWrite, UninitBuilder,
        WriteResult,
    },
};

pub mod sanitized;

/// Type that serializes to the string "legacy"
#[cfg_attr(
    feature = "serde",
    derive(Deserialize, Serialize),
    serde(rename_all = "camelCase")
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Legacy {
    Legacy,
}

#[cfg_attr(
    feature = "serde",
    derive(Deserialize, Serialize),
    serde(rename_all = "camelCase", untagged)
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransactionVersion {
    Legacy(Legacy),
    Number(u8),
}

impl TransactionVersion {
    pub const LEGACY: Self = Self::Legacy(Legacy::Legacy);
}

// NOTE: Serialization-related changes must be paired with the direct read at sigverify.
/// An atomic transaction
///
/// Transactions received from the network should be deserialized with
/// `wincode::deserialize_exact`, which rejects trailing bytes: a transaction
/// with typed signatures enabled must end exactly at the end of its last
/// signature ([SIMD-0759]).
///
/// [SIMD-0759]: https://github.com/solana-foundation/solana-improvement-documents/pull/759
#[cfg_attr(
    feature = "stable-abi",
    derive(AbiExample, StableAbi),
    frozen_abi(
        abi_digest = "Ei1kekumcytouQP88oei2moh8Gf4CQNet6y74azv388v",
        abi_serializer = "wincode",
        test_roundtrip = "eq_and_wire"
    )
)]
#[cfg_attr(feature = "serde", derive(Deserialize, Serialize))]
#[cfg_attr(feature = "wincode", derive(UninitBuilder))]
#[derive(Debug, PartialEq, Default, Eq, Clone)]
pub struct VersionedTransaction {
    /// List of signatures
    #[cfg_attr(feature = "serde", serde(with = "ed25519_short_vec"))]
    pub signatures: TypedSignatures,
    /// Message to sign.
    pub message: VersionedMessage,
}

// `StableAbi` is provided through a manual `Distribution` (rather than the
// `StableAbiSample` derive) because the sampled value must be self-consistent to
// survive a serialize/deserialize roundtrip. The component types are still
// sampled with their derived `StableAbi::random`; only the parts that the wire
// format couples together are constrained here:
//   * The legacy message has no version prefix, so its first byte (the header's
//     `num_required_signatures`) must stay below `MESSAGE_VERSION_PREFIX`,
//     otherwise it would decode as a versioned message. Legacy is therefore only
//     selected when the sampled header allows it.
//   * V0/legacy signatures use a `ShortU16` length prefix; the derived 0..=5
//     count fits in a single prefix byte, so the derived sampling is reused.
//   * V1 writes signatures as a fixed-length array sized by the header, so the
//     signature count must equal `num_required_signatures`.
//   * Only v1 messages with typed signatures enabled may carry non-Ed25519
//     signatures.
#[cfg(feature = "stable-abi")]
impl solana_frozen_abi::rand::prelude::Distribution<VersionedTransaction>
    for solana_frozen_abi::rand::distr::StandardUniform
{
    fn sample<R: solana_frozen_abi::rand::Rng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> VersionedTransaction {
        use {
            solana_address::Address,
            solana_frozen_abi::stable_abi::StableAbi,
            solana_message::{
                compiled_instruction::CompiledInstruction, v0, v1, Message as LegacyMessage,
                MessageHeader, MESSAGE_VERSION_PREFIX,
            },
        };

        let header = MessageHeader::random(rng);
        let legacy_representable = header.num_required_signatures & MESSAGE_VERSION_PREFIX == 0;

        // 0 = legacy, 1 = v0, 2 = v1.
        let version = if legacy_representable {
            rng.random_range(0u8..3)
        } else {
            rng.random_range(1u8..3)
        };

        // `Vec` has several context-specific `StableAbi` impls, so the element
        // type is named explicitly to select the default-context one (which draws
        // a small, single-byte-prefix-sized length); the other fields infer it.
        let (message, signatures) = match version {
            0 => (
                VersionedMessage::Legacy(LegacyMessage {
                    header,
                    account_keys: <Vec<Address> as StableAbi>::random(rng),
                    recent_blockhash: StableAbi::random(rng),
                    instructions: <Vec<CompiledInstruction> as StableAbi>::random(rng),
                }),
                TypedSignatures::from(<Vec<Signature> as StableAbi>::random(rng)),
            ),
            1 => (
                VersionedMessage::V0(v0::Message {
                    header,
                    account_keys: <Vec<Address> as StableAbi>::random(rng),
                    recent_blockhash: StableAbi::random(rng),
                    instructions: <Vec<CompiledInstruction> as StableAbi>::random(rng),
                    address_table_lookups:
                        <Vec<v0::MessageAddressTableLookup> as StableAbi>::random(rng),
                }),
                TypedSignatures::from(<Vec<Signature> as StableAbi>::random(rng)),
            ),
            2 => {
                let config: v1::TransactionConfig = StableAbi::random(rng);
                let mut signatures = TypedSignatures::new();
                for _ in 0..header.num_required_signatures {
                    if config.typed_signatures && rng.random::<bool>() {
                        push_random_ml_dsa_44_signature(rng, &mut signatures);
                    } else {
                        signatures.push_ed25519(&Signature::random(rng));
                    }
                }
                (
                    VersionedMessage::V1(v1::Message {
                        header,
                        config,
                        lifetime_specifier: StableAbi::random(rng),
                        account_keys: <Vec<Address> as StableAbi>::random(rng),
                        instructions: <Vec<CompiledInstruction> as StableAbi>::random(rng),
                    }),
                    signatures,
                )
            }
            _ => unreachable!(),
        };

        VersionedTransaction {
            signatures,
            message,
        }
    }
}

#[cfg(feature = "stable-abi")]
fn push_random_ml_dsa_44_signature<R: solana_frozen_abi::rand::Rng + ?Sized>(
    rng: &mut R,
    signatures: &mut TypedSignatures,
) {
    use solana_typed_signature::{
        SignatureScheme, ML_DSA_44_PUBLIC_KEY_BYTES, ML_DSA_44_SIGNATURE_BYTES,
    };

    let bump = rng.random();
    let mut public_key = [0; ML_DSA_44_PUBLIC_KEY_BYTES];
    rng.fill_bytes(&mut public_key);
    let mut signature = [0; ML_DSA_44_SIGNATURE_BYTES];
    rng.fill_bytes(&mut signature);
    signatures
        .push_parts(SignatureScheme::MlDsa44, bump, &public_key, &signature)
        .unwrap();
}

impl From<Transaction> for VersionedTransaction {
    fn from(transaction: Transaction) -> Self {
        Self {
            signatures: transaction.signatures.into(),
            message: VersionedMessage::Legacy(transaction.message),
        }
    }
}

/// Returns true if the message allows typed (non-Ed25519) signatures.
pub(crate) fn allows_typed_signatures(message: &VersionedMessage) -> bool {
    matches!(message, VersionedMessage::V1(message) if message.config.typed_signatures)
}

/// Serializes signatures as a `short_vec` of Ed25519 signatures, as in legacy
/// and v0 transactions. Typed signatures are only representable in the v1 wire
/// format.
#[cfg(feature = "serde")]
mod ed25519_short_vec {
    use {
        alloc::vec::Vec,
        serde::{de::Deserializer, ser::Error, Serializer},
        solana_short_vec as short_vec,
        solana_signature::Signature,
        solana_typed_signature::TypedSignatures,
    };

    pub fn serialize<S: Serializer>(
        signatures: &TypedSignatures,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let signatures = signatures
            .iter()
            .map(|signature| {
                signature
                    .as_ed25519()
                    .copied()
                    .ok_or_else(|| S::Error::custom("typed signatures are not serde-serializable"))
            })
            .collect::<Result<Vec<Signature>, _>>()?;
        short_vec::serialize(&signatures, serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<TypedSignatures, D::Error> {
        let signatures: Vec<Signature> = short_vec::deserialize(deserializer)?;
        Ok(signatures.into())
    }
}

impl VersionedTransaction {
    /// Creates an unsigned transaction with [`solana_signature::Signature::default`] for each required signer.
    pub fn new_unsigned(message: VersionedMessage) -> Self {
        Self {
            signatures: TypedSignatures::unsigned(usize::from(
                message.header().num_required_signatures,
            )),
            message,
        }
    }

    /// Returns whether every required signature is present.
    ///
    /// This checks for default signatures and the signature count; it does not
    /// verify the signatures.
    pub fn is_signed(&self) -> bool {
        self.signatures.len() == usize::from(self.message.header().num_required_signatures)
            && self
                .signatures
                .iter()
                .all(|signature| signature != Signature::default())
    }

    /// Signs the transaction with a subset of its required signers.
    ///
    /// Signers may be supplied in any order and in multiple calls. Signing with
    /// the same signer again replaces its signature.
    ///
    /// If `recent_blockhash` differs from the message's current blockhash (or
    /// lifetime specifier for v1), the message is updated and all prior signatures
    /// are cleared before signing.
    ///
    /// # Errors
    ///
    /// Returns [`SignerError::InvalidInput`] if the message has fewer static
    /// account keys than required signers or the signature count is incorrect,
    /// [`SignerError::KeypairPubkeyMismatch`] if a supplied signer is not required,
    /// or an error returned by a signer when retrieving its key or signing.
    #[cfg(feature = "wincode")]
    pub fn try_partial_sign<T: Signers + ?Sized>(
        &mut self,
        keypairs: &T,
        recent_blockhash: solana_hash::Hash,
    ) -> Result<(), SignerError> {
        if let VersionedMessage::V1(message) = &self.message {
            message
                .validate()
                .map_err(|_| SignerError::InvalidInput("invalid message".to_string()))?;
        }
        let num_required_signatures = usize::from(self.message.header().num_required_signatures);
        let required_signers = self
            .message
            .static_account_keys()
            .get(..num_required_signatures)
            .ok_or_else(|| SignerError::InvalidInput("invalid message".to_string()))?;
        if self.signatures.len() != required_signers.len() {
            return Err(SignerError::InvalidInput("invalid signatures".to_string()));
        }
        let positions = keypairs
            .try_pubkeys()?
            .iter()
            .map(|key| {
                required_signers
                    .iter()
                    .position(|required| required == key)
                    .ok_or(SignerError::KeypairPubkeyMismatch)
            })
            .collect::<Result<Vec<_>, _>>()?;

        if recent_blockhash != *self.message.recent_blockhash() {
            self.message.set_recent_blockhash(recent_blockhash);
            self.signatures = TypedSignatures::unsigned(self.signatures.len());
        }

        let signatures = keypairs.try_sign_message(&self.message.serialize())?;
        if signatures.len() != positions.len() {
            return Err(SignerError::InvalidInput("invalid keypairs".to_string()));
        }
        for (position, signature) in positions.into_iter().zip(signatures) {
            self.signatures.set(position, (&signature).into());
        }
        Ok(())
    }

    /// Signs the transaction with a subset of its required typed signers.
    ///
    /// Behaves as [`Self::try_partial_sign`], except that any [`TypedSigner`]
    /// may sign, so Ed25519 and typed signers can sign in separate calls.
    /// Signers other than Ed25519 require a v1 message with typed signatures
    /// enabled. Every signer signs before the transaction is modified, so the
    /// transaction is unchanged if any of them fails.
    ///
    /// # Errors
    ///
    /// As for [`Self::try_partial_sign`], and [`SignerError::InvalidInput`] if
    /// a signature other than Ed25519 is produced for a message without typed
    /// signatures enabled.
    #[cfg(feature = "wincode")]
    pub fn try_partial_sign_typed(
        &mut self,
        signers: &[&dyn TypedSigner],
        recent_blockhash: solana_hash::Hash,
    ) -> Result<(), SignerError> {
        if let VersionedMessage::V1(message) = &self.message {
            message
                .validate()
                .map_err(|_| SignerError::InvalidInput("invalid message".to_string()))?;
        }
        let num_required_signatures = usize::from(self.message.header().num_required_signatures);
        let required_signers = self
            .message
            .static_account_keys()
            .get(..num_required_signatures)
            .ok_or_else(|| SignerError::InvalidInput("invalid message".to_string()))?;
        if self.signatures.len() != required_signers.len() {
            return Err(SignerError::InvalidInput("invalid signatures".to_string()));
        }
        let positions = signers
            .iter()
            .map(|signer| {
                let address = signer.try_address()?;
                required_signers
                    .iter()
                    .position(|required| *required == address)
                    .ok_or(SignerError::KeypairPubkeyMismatch)
            })
            .collect::<Result<Vec<_>, _>>()?;

        // A new blockhash changes the message and clears prior signatures, but
        // only once every signer has signed.
        let updated_message = (recent_blockhash != *self.message.recent_blockhash()).then(|| {
            let mut message = self.message.clone();
            message.set_recent_blockhash(recent_blockhash);
            message
        });
        let message = updated_message.as_ref().unwrap_or(&self.message);
        let message_data = message.serialize();
        let mut signatures = TypedSignatures::new();
        for signer in signers {
            signer.try_sign_typed(&message_data, &mut signatures)?;
        }
        if !allows_typed_signatures(message)
            && signatures.iter().any(|signature| !signature.is_ed25519())
        {
            return Err(SignerError::InvalidInput(
                "typed signatures are not enabled for this message".to_string(),
            ));
        }

        if let Some(message) = updated_message {
            self.message = message;
            self.signatures = TypedSignatures::unsigned(self.signatures.len());
        }
        for (position, signature) in positions.into_iter().zip(&signatures) {
            self.signatures.set(position, signature);
        }
        Ok(())
    }

    /// Signs a versioned message and if successful, returns a signed
    /// transaction.
    #[cfg(feature = "wincode")]
    pub fn try_new<T: Signers + ?Sized>(
        message: VersionedMessage,
        keypairs: &T,
    ) -> Result<Self, SignerError> {
        if let VersionedMessage::V1(v1_message) = &message {
            v1_message
                .validate()
                .map_err(|_| SignerError::InvalidInput("invalid message".to_string()))?;
        }
        let static_account_keys = message.static_account_keys();
        if static_account_keys.len() < message.header().num_required_signatures as usize {
            return Err(SignerError::InvalidInput("invalid message".to_string()));
        }

        let signer_keys = keypairs.try_pubkeys()?;
        let expected_signer_keys =
            &static_account_keys[0..message.header().num_required_signatures as usize];

        match signer_keys.len().cmp(&expected_signer_keys.len()) {
            Ordering::Greater => Err(SignerError::TooManySigners),
            Ordering::Less => Err(SignerError::NotEnoughSigners),
            Ordering::Equal => Ok(()),
        }?;

        let message_data = message.serialize();
        let signature_indexes: Vec<usize> = expected_signer_keys
            .iter()
            .map(|signer_key| {
                signer_keys
                    .iter()
                    .position(|key| key == signer_key)
                    .ok_or(SignerError::KeypairPubkeyMismatch)
            })
            .collect::<Result<_, SignerError>>()?;

        let unordered_signatures = keypairs.try_sign_message(&message_data)?;
        let signatures = signature_indexes
            .into_iter()
            .map(|index| {
                unordered_signatures
                    .get(index)
                    .ok_or_else(|| SignerError::InvalidInput("invalid keypairs".to_string()))
            })
            .collect::<Result<TypedSignatures, SignerError>>()?;

        Ok(Self {
            signatures,
            message,
        })
    }

    /// Signs a versioned message with typed signers and if successful, returns
    /// a signed transaction.
    ///
    /// Signers may be supplied in any order. Any [`Signer`] is a
    /// [`TypedSigner`] producing Ed25519 signatures, so Ed25519 and typed
    /// signers can be mixed. Signers other than Ed25519 require a v1 message
    /// with typed signatures enabled.
    ///
    /// [`Signer`]: solana_signer::Signer
    #[cfg(feature = "wincode")]
    pub fn try_new_typed(
        message: VersionedMessage,
        signers: &[&dyn TypedSigner],
    ) -> Result<Self, SignerError> {
        if let VersionedMessage::V1(v1_message) = &message {
            v1_message
                .validate()
                .map_err(|_| SignerError::InvalidInput("invalid message".to_string()))?;
        }
        let num_required_signatures = usize::from(message.header().num_required_signatures);
        let expected_signer_keys = message
            .static_account_keys()
            .get(..num_required_signatures)
            .ok_or_else(|| SignerError::InvalidInput("invalid message".to_string()))?;

        match signers.len().cmp(&expected_signer_keys.len()) {
            Ordering::Greater => Err(SignerError::TooManySigners),
            Ordering::Less => Err(SignerError::NotEnoughSigners),
            Ordering::Equal => Ok(()),
        }?;

        let signer_keys = signers
            .iter()
            .map(|signer| signer.try_address())
            .collect::<Result<Vec<_>, _>>()?;
        let message_data = message.serialize();
        let mut signatures = TypedSignatures::new();
        for signer_key in expected_signer_keys {
            let index = signer_keys
                .iter()
                .position(|key| key == signer_key)
                .ok_or(SignerError::KeypairPubkeyMismatch)?;
            signers[index].try_sign_typed(&message_data, &mut signatures)?;
        }

        if !allows_typed_signatures(&message)
            && signatures.iter().any(|signature| !signature.is_ed25519())
        {
            return Err(SignerError::InvalidInput(
                "typed signatures are not enabled for this message".to_string(),
            ));
        }

        Ok(Self {
            signatures,
            message,
        })
    }

    pub fn sanitize(&self) -> Result<(), SanitizeError> {
        self.message.sanitize()?;
        self.sanitize_signatures()?;
        Ok(())
    }

    pub(crate) fn sanitize_signatures(&self) -> Result<(), SanitizeError> {
        Self::sanitize_signatures_inner(
            usize::from(self.message.header().num_required_signatures),
            self.message.static_account_keys().len(),
            self.signatures.len(),
        )?;
        Self::sanitize_signature_schemes(allows_typed_signatures(&self.message), &self.signatures)
    }

    /// Signatures other than Ed25519 are only valid in v1 messages with typed
    /// signatures enabled.
    pub(crate) fn sanitize_signature_schemes(
        allows_typed_signatures: bool,
        signatures: &TypedSignatures,
    ) -> Result<(), SanitizeError> {
        if !allows_typed_signatures && signatures.iter().any(|signature| !signature.is_ed25519()) {
            return Err(SanitizeError::InvalidValue);
        }
        Ok(())
    }

    pub(crate) fn sanitize_signatures_inner(
        num_required_signatures: usize,
        num_static_account_keys: usize,
        num_signatures: usize,
    ) -> Result<(), SanitizeError> {
        match num_required_signatures.cmp(&num_signatures) {
            Ordering::Greater => Err(SanitizeError::IndexOutOfBounds),
            Ordering::Less => Err(SanitizeError::InvalidValue),
            Ordering::Equal => Ok(()),
        }?;

        // Signatures are verified before message keys are loaded so all signers
        // must correspond to static account keys.
        if num_signatures > num_static_account_keys {
            return Err(SanitizeError::IndexOutOfBounds);
        }

        Ok(())
    }

    /// Returns the version of the transaction
    pub fn version(&self) -> TransactionVersion {
        match self.message {
            VersionedMessage::Legacy(_) => TransactionVersion::LEGACY,
            VersionedMessage::V0(_) => TransactionVersion::Number(0),
            VersionedMessage::V1(_) => TransactionVersion::Number(1),
        }
    }

    /// Returns a legacy transaction if the transaction message is legacy and
    /// every signature is Ed25519.
    pub fn into_legacy_transaction(self) -> Option<Transaction> {
        match self.message {
            VersionedMessage::Legacy(message) => Some(Transaction {
                signatures: self
                    .signatures
                    .iter()
                    .map(|signature| signature.as_ed25519().copied())
                    .collect::<Option<_>>()?,
                message,
            }),
            _ => None,
        }
    }

    /// Returns the signatures as Ed25519 signatures, or `None` if any uses
    /// another scheme.
    ///
    /// Transactions without typed signatures enabled only have Ed25519
    /// signatures.
    pub fn ed25519_signatures(&self) -> Option<Vec<solana_signature::Signature>> {
        self.signatures
            .iter()
            .map(|signature| signature.as_ed25519().copied())
            .collect()
    }

    /// Returns the transaction's identifier ([SIMD-0759]), or `None` if it has
    /// no signatures.
    ///
    /// Transactions with typed signatures enabled are identified by their
    /// message hash. All other transactions are identified by their first
    /// signature.
    ///
    /// [SIMD-0759]: https://github.com/solana-foundation/solana-improvement-documents/pull/759
    #[cfg(feature = "blake3")]
    pub fn id(&self) -> Option<TransactionId> {
        if allows_typed_signatures(&self.message) {
            return Some(TransactionId::MessageHash(self.message.hash()));
        }
        self.signatures
            .first()?
            .as_ed25519()
            .copied()
            .map(TransactionId::Signature)
    }

    #[cfg(feature = "verify")]
    /// Verify the transaction and hash its message
    pub fn verify_and_hash_message(
        &self,
    ) -> solana_transaction_error::TransactionResult<solana_hash::Hash> {
        self.sanitize()?;
        let message_bytes = self.message.serialize();
        crate::verify_typed_signatures(
            &self.signatures,
            self.message.static_account_keys(),
            &message_bytes,
        )?;
        Ok(VersionedMessage::hash_raw_message(&message_bytes))
    }

    /// Returns true if transaction begins with an advance nonce instruction.
    pub fn uses_durable_nonce(&self) -> bool {
        let message = &self.message;
        message
            .instructions()
            .get(crate::NONCED_TX_MARKER_IX_INDEX as usize)
            .filter(|instruction| {
                // Is system program
                matches!(
                    message.static_account_keys().get(instruction.program_id_index as usize),
                    Some(program_id) if system_program::check_id(program_id)
                ) && is_advance_nonce_instruction_data(&instruction.data)
            })
            .is_some()
    }
}

/// Yields each signature as Ed25519, or an error for any typed signature.
#[cfg(feature = "wincode")]
fn checked_ed25519_signatures(
    signatures: &TypedSignatures,
) -> impl Iterator<Item = WriteResult<&Signature>> {
    signatures.iter().map(|signature| {
        signature.as_ed25519().ok_or(wincode::WriteError::Custom(
            "typed signatures require a v1 message with typed signatures enabled",
        ))
    })
}

/// Returns the number of signatures, which must all be Ed25519.
#[cfg(feature = "wincode")]
fn num_ed25519_signatures(signatures: &TypedSignatures) -> WriteResult<usize> {
    for signature in checked_ed25519_signatures(signatures) {
        signature?;
    }
    Ok(signatures.len())
}

/// Writes signatures that must all be Ed25519 as packed 64-byte arrays.
#[cfg(feature = "wincode")]
fn write_ed25519_signatures(
    mut writer: impl Writer,
    signatures: &TypedSignatures,
) -> WriteResult<()> {
    for signature in checked_ed25519_signatures(signatures) {
        writer.write(signature?.as_ref())?;
    }
    Ok(())
}

#[cfg(feature = "wincode")]
unsafe impl<C: Config> SchemaWrite<C> for VersionedTransaction {
    type Src = Self;

    #[allow(clippy::arithmetic_side_effects)]
    #[inline]
    fn size_of(src: &Self::Src) -> WriteResult<usize> {
        match src.message {
            VersionedMessage::Legacy(_) | VersionedMessage::V0(_) => {
                let num_signatures = num_ed25519_signatures(&src.signatures)?;
                Ok(<ShortU16 as SeqLen<C>>::write_bytes_needed(num_signatures)?
                    + num_signatures * SIGNATURE_SIZE
                    + <VersionedMessage as SchemaWrite<C>>::size_of(&src.message)?)
            }
            VersionedMessage::V1(ref message) => {
                let message_size = <VersionedMessage as SchemaWrite<C>>::size_of(&src.message)?;
                if message.config.typed_signatures {
                    // Signatures are stored exactly as serialized: each prefixed
                    // with its scheme.
                    Ok(message_size + src.signatures.as_bytes().len())
                } else {
                    // V1 transasction signatures are written as a fixed length array
                    // without a length prefix.
                    Ok(message_size + num_ed25519_signatures(&src.signatures)? * SIGNATURE_SIZE)
                }
            }
        }
    }

    #[inline]
    fn write(mut writer: impl Writer, src: &Self::Src) -> WriteResult<()> {
        match src.message {
            VersionedMessage::Legacy(_) | VersionedMessage::V0(_) => {
                // `signatures` are written with `ShortU16Len` length prefix.
                <ShortU16 as SeqLen<C>>::write(&mut writer, src.signatures.len())?;
                write_ed25519_signatures(&mut writer, &src.signatures)?;
                <VersionedMessage as SchemaWrite<C>>::write(writer, &src.message)
            }
            VersionedMessage::V1(ref message) => {
                <VersionedMessage as SchemaWrite<C>>::write(&mut writer, &src.message)?;
                if message.config.typed_signatures {
                    writer.write(src.signatures.as_bytes())?;
                    Ok(())
                } else {
                    write_ed25519_signatures(writer, &src.signatures)
                }
            }
        }
    }
}

/// Reads packed Ed25519 signatures.
#[cfg(feature = "wincode")]
fn read_ed25519_signatures<'de>(
    mut reader: impl Reader<'de>,
    num_signatures: usize,
) -> ReadResult<TypedSignatures> {
    let mut signatures = TypedSignatures::new();
    for _ in 0..num_signatures {
        signatures.push_ed25519(&Signature::from(reader.take_array::<SIGNATURE_SIZE>()?));
    }
    Ok(signatures)
}

/// Reads scheme-prefixed signatures from a v1 transaction with typed
/// signatures enabled.
#[cfg(feature = "wincode")]
fn read_typed_signatures<'de>(
    mut reader: impl Reader<'de>,
    num_signatures: usize,
) -> ReadResult<TypedSignatures> {
    let mut signatures = TypedSignatures::new();
    for _ in 0..num_signatures {
        let scheme = SignatureScheme::try_from(reader.take_byte()?)
            .map_err(|_| wincode::error::invalid_value("invalid signature scheme"))?;
        let data = reader.take_scoped(scheme.data_len())?;
        let signature = TypedSignature::new(scheme, data)
            .map_err(|_| wincode::error::invalid_value("invalid typed signature length"))?;
        signatures.push(signature);
    }
    Ok(signatures)
}

#[cfg(feature = "wincode")]
unsafe impl<'de, C: Config> SchemaRead<'de, C> for VersionedTransaction {
    type Dst = Self;

    #[inline]
    fn read(mut reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        // Peek the discriminator to decide how to read the transaction data.
        //
        // - For `Legacy` and `V0` messages, the first byte is part of the `short_vec` length
        //   prefix for the `signatures` field. Since `signatures < 128` is always true, if
        //   the top bit is `0`, we expect the message to be either `Legacy` or `V0`.
        //
        // - For `V1` messages, the first byte is the message version byte, which is always
        //   `> 128` and the top bit is always `1`.

        use solana_message::v1::V1_PREFIX;
        let discriminator = reader.take_byte()?;

        if discriminator & MESSAGE_VERSION_PREFIX == 0 {
            // Legacy or V0 transaction

            // Here `discriminator < 0x80`, so it is a canonical one-byte `ShortU16`.
            let signatures = read_ed25519_signatures(reader.by_ref(), discriminator as usize)?;
            let message = <VersionedMessage as SchemaRead<C>>::get(reader)?;

            // validate that we got either a legacy or V0 message
            if !matches!(
                message,
                VersionedMessage::Legacy(_) | VersionedMessage::V0(_)
            ) {
                return Err(ReadError::Custom("invalid message version"));
            }

            dst.write(Self {
                signatures,
                message,
            });
        } else if discriminator == V1_PREFIX {
            // V1 transaction

            let message = <VersionedMessage as SchemaReadContext<C, _>>::get_with_context(
                // `discriminator` is the already-consumed first byte of the serialized
                // `VersionedMessage`, so pass it as read context instead of reading it again.
                discriminator,
                reader.by_ref(),
            )?;

            // validate that we got a V1 message
            let VersionedMessage::V1(ref v1_message) = message else {
                return Err(ReadError::Custom("invalid message version"));
            };

            let num_signatures = message.header().num_required_signatures as usize;
            let signatures = if v1_message.config.typed_signatures {
                read_typed_signatures(reader, num_signatures)?
            } else {
                read_ed25519_signatures(reader, num_signatures)?
            };

            dst.write(Self {
                signatures,
                message,
            });
        } else {
            return Err(ReadError::Custom("invalid transaction discriminator"));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        alloc::vec,
        solana_address::{Address, ADDRESS_BYTES},
        solana_hash::Hash,
        solana_instruction::{AccountMeta, Instruction},
        solana_keypair::Keypair,
        solana_message::{
            compiled_instruction::CompiledInstruction,
            v0::Message as MessageV0,
            v1::{
                Message, TransactionConfig, WireInstructionHeader, FIXED_HEADER_SIZE,
                SIGNATURE_SIZE,
            },
            Message as LegacyMessage, MessageHeader,
        },
        solana_pubkey::Pubkey,
        solana_signer::Signer,
        solana_system_interface::instruction as system_instruction,
        test_case::test_case,
    };

    fn signing_message(version: u8, payer: Pubkey, signer: Pubkey) -> VersionedMessage {
        let header = MessageHeader {
            num_required_signatures: 2,
            ..MessageHeader::default()
        };
        let account_keys = vec![payer, signer];
        match version {
            0 => VersionedMessage::Legacy(LegacyMessage {
                header,
                account_keys,
                ..LegacyMessage::default()
            }),
            1 => VersionedMessage::V0(MessageV0 {
                header,
                account_keys,
                ..MessageV0::default()
            }),
            2 => VersionedMessage::V1(Message {
                header,
                account_keys,
                ..Message::default()
            }),
            _ => unreachable!(),
        }
    }

    #[test_case(0; "legacy")]
    #[test_case(1; "v0")]
    #[test_case(2; "v1")]
    fn test_partial_sign(version: u8) {
        let payer = Keypair::new();
        let signer = Keypair::new();
        let message = signing_message(version, payer.pubkey(), signer.pubkey());
        let blockhash = Hash::new_unique();
        let mut tx = VersionedTransaction::new_unsigned(message.clone());
        assert_eq!(tx.message, message);
        assert_eq!(tx.signatures, vec![Signature::default(); 2]);
        assert!(!tx.is_signed());
        tx.try_partial_sign(&[&signer], blockhash).unwrap();
        assert_eq!(*tx.message.recent_blockhash(), blockhash);
        assert_eq!(tx.signatures.get(0).unwrap(), Signature::default());
        assert_eq!(
            tx.signatures.get(1).unwrap(),
            signer.sign_message(&tx.message.serialize())
        );
        assert!(!tx.is_signed());

        let partial_tx = tx.clone();
        tx.try_partial_sign(&[&signer, &signer], blockhash).unwrap();
        assert_eq!(tx, partial_tx);
        tx.try_partial_sign(&[&payer], blockhash).unwrap();
        assert!(tx.is_signed());
        assert!(tx.verify_and_hash_message().is_ok());
        assert_eq!(
            tx,
            VersionedTransaction::try_new(tx.message.clone(), &[&signer, &payer]).unwrap()
        );

        let signed_tx = tx.clone();
        tx.try_partial_sign(&[] as &[&dyn Signer], blockhash)
            .unwrap();
        assert_eq!(tx, signed_tx);

        let new_blockhash = Hash::new_unique();
        tx.try_partial_sign(&[&payer], new_blockhash).unwrap();
        assert_eq!(*tx.message.recent_blockhash(), new_blockhash);
        assert_eq!(tx.signatures.get(1).unwrap(), Signature::default());
        assert!(!tx.is_signed());
        tx.try_partial_sign(&[&signer], new_blockhash).unwrap();
        assert!(tx.is_signed());
        assert!(tx.verify_and_hash_message().is_ok());

        tx.try_partial_sign(&[] as &[&dyn Signer], blockhash)
            .unwrap();
        assert_eq!(tx.signatures, vec![Signature::default(); 2]);
    }

    #[test_case(0; "legacy")]
    #[test_case(1; "v0")]
    #[test_case(2; "v1")]
    fn test_partial_sign_errors(version: u8) {
        use solana_presigner::Presigner;

        let payer = Keypair::new();
        let signer = Keypair::new();
        let outsider = Keypair::new();
        let message = signing_message(version, payer.pubkey(), signer.pubkey());
        let mut tx = VersionedTransaction::new_unsigned(message);
        let original = tx.clone();
        assert_eq!(
            tx.try_partial_sign(&[&outsider], Hash::new_unique()),
            Err(SignerError::KeypairPubkeyMismatch)
        );
        assert_eq!(tx, original);

        let presigner = Presigner::new(&payer.pubkey(), &Signature::default());
        assert_eq!(
            tx.try_partial_sign(&[&presigner], Hash::default()),
            Err(SignerError::PresignerError(
                solana_signer::PresignerError::VerificationFailure
            ))
        );
        assert_eq!(tx, original);

        // A placeholder signer leaves its signature absent.
        let null_signer = solana_signer::null_signer::NullSigner::new(&payer.pubkey());
        tx.try_partial_sign(&[&null_signer], Hash::default())
            .unwrap();
        assert!(!tx.is_signed());

        tx.signatures.truncate(1);
        assert_eq!(
            tx.try_partial_sign(&[&payer], Hash::default()),
            Err(SignerError::InvalidInput("invalid signatures".to_string()))
        );
        tx.signatures = TypedSignatures::unsigned(3);
        assert_eq!(
            tx.try_partial_sign(&[&payer], Hash::default()),
            Err(SignerError::InvalidInput("invalid signatures".to_string()))
        );

        tx.message = signing_message(version, payer.pubkey(), signer.pubkey());
        match &mut tx.message {
            VersionedMessage::Legacy(message) => message.account_keys.clear(),
            VersionedMessage::V0(message) => message.account_keys.clear(),
            VersionedMessage::V1(message) => message.account_keys.clear(),
        }
        assert_eq!(
            tx.try_partial_sign(&[&payer], Hash::default()),
            Err(SignerError::InvalidInput("invalid message".to_string()))
        );
    }

    #[test]
    fn test_is_signed_signature_count() {
        let mut tx = VersionedTransaction::new_unsigned(VersionedMessage::default());
        assert!(tx.is_signed());
        tx.message = signing_message(0, Pubkey::new_unique(), Pubkey::new_unique());
        assert!(!tx.is_signed());
        let signature = Keypair::new().sign_message(&[]);
        tx.signatures = vec![signature].into();
        assert!(!tx.is_signed());
        tx.signatures = vec![signature; 2].into();
        assert!(tx.is_signed());
        tx.signatures.push_ed25519(&signature);
        assert!(!tx.is_signed());
    }

    #[test]
    fn test_try_new() {
        let keypair0 = Keypair::new();
        let keypair1 = Keypair::new();
        let keypair2 = Keypair::new();

        let message = VersionedMessage::Legacy(LegacyMessage::new(
            &[Instruction::new_with_bytes(
                Pubkey::new_unique(),
                &[],
                vec![
                    AccountMeta::new_readonly(keypair1.pubkey(), true),
                    AccountMeta::new_readonly(keypair2.pubkey(), false),
                ],
            )],
            Some(&keypair0.pubkey()),
        ));

        assert_eq!(
            VersionedTransaction::try_new(message.clone(), &[&keypair0]),
            Err(SignerError::NotEnoughSigners)
        );

        assert_eq!(
            VersionedTransaction::try_new(message.clone(), &[&keypair0, &keypair0]),
            Err(SignerError::KeypairPubkeyMismatch)
        );

        assert_eq!(
            VersionedTransaction::try_new(message.clone(), &[&keypair1, &keypair2]),
            Err(SignerError::KeypairPubkeyMismatch)
        );

        match VersionedTransaction::try_new(message.clone(), &[&keypair0, &keypair1]) {
            Ok(tx) => assert!(tx.verify_and_hash_message().is_ok()),
            Err(err) => assert_eq!(Some(err), None),
        }

        match VersionedTransaction::try_new(message, &[&keypair1, &keypair0]) {
            Ok(tx) => assert!(tx.verify_and_hash_message().is_ok()),
            Err(err) => assert_eq!(Some(err), None),
        }
    }

    #[test_case(300, 0; "accounts")]
    #[test_case(0, 65_536; "data")]
    fn test_v1_signing_rejects_unrepresentable_instruction(num_accounts: usize, data_len: usize) {
        let payer = Keypair::new();
        let program = Address::new_unique();
        let account = Address::new_unique();
        let mut message = VersionedMessage::V1(
            Message::try_compile_with_config(
                &payer.pubkey(),
                &[Instruction {
                    program_id: program,
                    accounts: vec![AccountMeta::new_readonly(account, false)],
                    data: vec![],
                }],
                Hash::new_unique(),
                TransactionConfig::empty(),
            )
            .unwrap(),
        );
        let VersionedMessage::V1(v1_message) = &mut message else {
            unreachable!()
        };
        v1_message.instructions[0].accounts = vec![1; num_accounts];
        v1_message.instructions[0].data = vec![0; data_len];
        let expected_error = || SignerError::InvalidInput("invalid message".to_string());

        assert_eq!(
            VersionedTransaction::try_new(message.clone(), &[&payer]),
            Err(expected_error())
        );

        let mut tx = VersionedTransaction::new_unsigned(message);
        assert_eq!(
            tx.try_partial_sign(&[&payer], Hash::new_unique()),
            Err(expected_error())
        );
        assert_eq!(tx.signatures, vec![Signature::default()]);
    }

    #[test]
    fn test_verify_and_hash_message() {
        let keypair = Keypair::new();
        let message = VersionedMessage::V0(
            MessageV0::try_compile(&keypair.pubkey(), &[], &[], Hash::default()).unwrap(),
        );
        let tx = VersionedTransaction::try_new(message, &[&keypair]).unwrap();

        assert!(tx.verify_and_hash_message().is_ok());

        let mut tx_with_missing_signature = tx.clone();
        tx_with_missing_signature.signatures.clear();
        assert_eq!(
            tx_with_missing_signature.verify_and_hash_message(),
            Err(solana_transaction_error::TransactionError::SanitizeFailure)
        );

        let mut tx_with_extra_signature = tx.clone();
        tx_with_extra_signature
            .signatures
            .push_ed25519(&Signature::default());
        assert_eq!(
            tx_with_extra_signature.verify_and_hash_message(),
            Err(solana_transaction_error::TransactionError::SanitizeFailure)
        );

        let mut tx_with_missing_static_key = tx.clone();
        if let VersionedMessage::V0(message) = &mut tx_with_missing_static_key.message {
            message.account_keys.clear();
        }
        assert_eq!(
            tx_with_missing_static_key.verify_and_hash_message(),
            Err(solana_transaction_error::TransactionError::SanitizeFailure)
        );

        let mut tx_with_invalid_signature = tx;
        tx_with_invalid_signature
            .signatures
            .set(0, (&Signature::default()).into());
        assert_eq!(
            tx_with_invalid_signature.verify_and_hash_message(),
            Err(solana_transaction_error::TransactionError::SignatureFailure)
        );
    }

    fn nonced_transfer_tx() -> (Pubkey, Pubkey, VersionedTransaction) {
        let from_keypair = Keypair::new();
        let from_pubkey = from_keypair.pubkey();
        let nonce_keypair = Keypair::new();
        let nonce_pubkey = nonce_keypair.pubkey();
        let instructions = [
            system_instruction::advance_nonce_account(&nonce_pubkey, &nonce_pubkey),
            system_instruction::transfer(&from_pubkey, &nonce_pubkey, 42),
        ];
        let message = LegacyMessage::new(&instructions, Some(&nonce_pubkey));
        let tx = Transaction::new(&[&from_keypair, &nonce_keypair], message, Hash::default());
        (from_pubkey, nonce_pubkey, tx.into())
    }

    #[test]
    fn tx_uses_nonce_ok() {
        let (_, _, tx) = nonced_transfer_tx();
        assert!(tx.uses_durable_nonce());
    }

    #[test]
    fn tx_uses_nonce_empty_ix_fail() {
        let tx = VersionedTransaction {
            message: VersionedMessage::V0(MessageV0::default()),
            signatures: TypedSignatures::new(),
        };
        assert!(!tx.uses_durable_nonce());
    }

    #[test]
    fn tx_uses_nonce_bad_prog_id_idx_fail() {
        let (_, _, mut tx) = nonced_transfer_tx();
        match &mut tx.message {
            VersionedMessage::Legacy(message) => {
                message.instructions.get_mut(0).unwrap().program_id_index = 255u8;
            }
            _ => unreachable!(),
        };
        assert!(!tx.uses_durable_nonce());
    }

    #[test]
    fn tx_uses_nonce_first_prog_id_not_nonce_fail() {
        let from_keypair = Keypair::new();
        let from_pubkey = from_keypair.pubkey();
        let nonce_keypair = Keypair::new();
        let nonce_pubkey = nonce_keypair.pubkey();
        let instructions = [
            system_instruction::transfer(&from_pubkey, &nonce_pubkey, 42),
            system_instruction::advance_nonce_account(&nonce_pubkey, &nonce_pubkey),
        ];
        let message = LegacyMessage::new(&instructions, Some(&from_pubkey));
        let tx = Transaction::new(&[&from_keypair, &nonce_keypair], message, Hash::default());
        let tx = VersionedTransaction::from(tx);
        assert!(!tx.uses_durable_nonce());
    }

    #[test]
    fn tx_uses_nonce_wrong_first_nonce_ix_fail() {
        let from_keypair = Keypair::new();
        let from_pubkey = from_keypair.pubkey();
        let nonce_keypair = Keypair::new();
        let nonce_pubkey = nonce_keypair.pubkey();
        let instructions = [
            system_instruction::withdraw_nonce_account(
                &nonce_pubkey,
                &nonce_pubkey,
                &from_pubkey,
                42,
            ),
            system_instruction::transfer(&from_pubkey, &nonce_pubkey, 42),
        ];
        let message = LegacyMessage::new(&instructions, Some(&nonce_pubkey));
        let tx = Transaction::new(&[&from_keypair, &nonce_keypair], message, Hash::default());
        let tx = VersionedTransaction::from(tx);
        assert!(!tx.uses_durable_nonce());
    }

    #[test]
    fn test_sanitize_signatures_inner() {
        assert_eq!(
            VersionedTransaction::sanitize_signatures_inner(1, 1, 0),
            Err(SanitizeError::IndexOutOfBounds)
        );
        assert_eq!(
            VersionedTransaction::sanitize_signatures_inner(1, 1, 2),
            Err(SanitizeError::InvalidValue)
        );
        assert_eq!(
            VersionedTransaction::sanitize_signatures_inner(2, 1, 2),
            Err(SanitizeError::IndexOutOfBounds)
        );
        assert_eq!(
            VersionedTransaction::sanitize_signatures_inner(1, 1, 1),
            Ok(())
        );
    }

    #[test]
    fn v1_sanitize_accepts_counts_above_old_policy_limits() {
        let message = Message {
            header: MessageHeader {
                num_required_signatures: 13,
                ..MessageHeader::default()
            },
            account_keys: (0..96).map(|_| Address::new_unique()).collect(),
            instructions: vec![
                CompiledInstruction {
                    program_id_index: 13,
                    accounts: vec![0],
                    data: vec![],
                };
                65
            ],
            ..Message::default()
        };
        let tx = VersionedTransaction {
            signatures: TypedSignatures::unsigned(13),
            message: VersionedMessage::V1(message),
        };

        assert_eq!(tx.sanitize(), Ok(()));
    }

    #[test]
    fn versioned_transaction_wincode_bincode_roundtrip() {
        use {
            super::*,
            proptest::prelude::*,
            solana_address::{Address, ADDRESS_BYTES},
            solana_hash::{Hash, HASH_BYTES},
            solana_message::{
                compiled_instruction::CompiledInstruction,
                v0::{self, MessageAddressTableLookup},
                Message as LegacyMessage, MessageHeader,
            },
            solana_signature::SIGNATURE_BYTES,
        };

        // Bincode version of VersionedTransaction for cross-checking serialization
        // with wincode. This only applies to legacy/v0 transactions since v1
        // transaction format is not compatible with bincode.
        #[cfg_attr(feature = "serde", derive(Deserialize, Serialize))]
        #[derive(Debug, PartialEq, Default, Eq, Clone)]
        struct BincodeVersionedTransaction {
            /// List of signatures
            #[cfg_attr(feature = "serde", serde(with = "solana_short_vec"))]
            pub signatures: Vec<Signature>,
            /// Message to sign.
            pub message: VersionedMessage,
        }

        fn strat_byte_vec(max_len: usize) -> impl Strategy<Value = Vec<u8>> {
            proptest::collection::vec(any::<u8>(), 0..=max_len)
        }

        fn strat_signature() -> impl Strategy<Value = Signature> {
            any::<[u8; SIGNATURE_BYTES]>().prop_map(Signature::from)
        }

        fn strat_address() -> impl Strategy<Value = Address> {
            any::<[u8; ADDRESS_BYTES]>().prop_map(Address::new_from_array)
        }

        fn strat_hash() -> impl Strategy<Value = Hash> {
            any::<[u8; HASH_BYTES]>().prop_map(Hash::new_from_array)
        }

        fn strat_message_header() -> impl Strategy<Value = MessageHeader> {
            (0u8..128, any::<u8>(), any::<u8>()).prop_map(|(a, b, c)| MessageHeader {
                num_required_signatures: a,
                num_readonly_signed_accounts: b,
                num_readonly_unsigned_accounts: c,
            })
        }

        fn strat_compiled_instruction() -> impl Strategy<Value = CompiledInstruction> {
            (any::<u8>(), strat_byte_vec(128), strat_byte_vec(128)).prop_map(
                |(program_id_index, accounts, data)| {
                    CompiledInstruction::new_from_raw_parts(program_id_index, accounts, data)
                },
            )
        }

        fn strat_address_table_lookup() -> impl Strategy<Value = MessageAddressTableLookup> {
            (strat_address(), strat_byte_vec(128), strat_byte_vec(128)).prop_map(
                |(account_key, writable_indexes, readonly_indexes)| MessageAddressTableLookup {
                    account_key,
                    writable_indexes,
                    readonly_indexes,
                },
            )
        }

        fn strat_legacy_message() -> impl Strategy<Value = LegacyMessage> {
            (
                strat_message_header(),
                proptest::collection::vec(strat_address(), 0..=8),
                strat_hash(),
                proptest::collection::vec(strat_compiled_instruction(), 0..=8),
            )
                .prop_map(|(header, account_keys, recent_blockhash, instructions)| {
                    LegacyMessage {
                        header,
                        account_keys,
                        recent_blockhash,
                        instructions,
                    }
                })
        }

        fn strat_v0_message() -> impl Strategy<Value = v0::Message> {
            (
                strat_message_header(),
                proptest::collection::vec(strat_address(), 0..=8),
                strat_hash(),
                proptest::collection::vec(strat_compiled_instruction(), 0..=4),
                proptest::collection::vec(strat_address_table_lookup(), 0..=4),
            )
                .prop_map(
                    |(
                        header,
                        account_keys,
                        recent_blockhash,
                        instructions,
                        address_table_lookups,
                    )| {
                        v0::Message {
                            header,
                            account_keys,
                            recent_blockhash,
                            instructions,
                            address_table_lookups,
                        }
                    },
                )
        }

        fn strat_versioned_message() -> impl Strategy<Value = VersionedMessage> {
            prop_oneof![
                strat_legacy_message().prop_map(VersionedMessage::Legacy),
                strat_v0_message().prop_map(VersionedMessage::V0),
            ]
        }

        fn strat_versioned_transaction(
        ) -> impl Strategy<Value = (VersionedTransaction, BincodeVersionedTransaction)> {
            (
                proptest::collection::vec(strat_signature(), 0..=8),
                strat_versioned_message(),
            )
                .prop_map(|(signatures, message)| {
                    (
                        VersionedTransaction {
                            message: message.clone(),
                            signatures: signatures.iter().collect(),
                        },
                        BincodeVersionedTransaction {
                            message: message.clone(),
                            signatures: signatures.clone(),
                        },
                    )
                })
        }

        proptest!(|(tx in strat_versioned_transaction())| {
            let wincode_serialized = wincode::serialize(&tx.0).unwrap();
            let bincode_serialized = bincode::serialize(&tx.1).unwrap();

            assert_eq!(bincode_serialized, wincode_serialized);

            let bincode_deserialized: BincodeVersionedTransaction = bincode::deserialize(&bincode_serialized).unwrap();
            let wincode_deserialized: VersionedTransaction = wincode::deserialize(&wincode_serialized).unwrap();

            assert_eq!(&bincode_deserialized.message, &wincode_deserialized.message);
            assert_eq!(&wincode_deserialized.signatures, &bincode_deserialized.signatures);

            assert_eq!(wincode_deserialized, tx.0);
        });
    }

    #[test_case(4097 ; "over 4 KiB")]
    #[test_case(8193 ; "over 8 KiB")]
    #[allow(clippy::arithmetic_side_effects)]
    fn v1_transaction_serialization(transaction_size: usize) {
        // Calculate the instruction data size for a transaction of exactly
        // `transaction_size` bytes:
        // - 1 signature
        // - Fixed header (version + MessageHeader + config mask + lifetime + num_ix + num_addr)
        // - 2 addresses
        // - No config values (mask = 0)
        // - 1 instruction header
        // - 1 account index in instruction
        const NUM_SIGNATURES: usize = 1;
        const NUM_ADDRESSES: usize = 2;
        const NUM_INSTRUCTION_ACCOUNTS: usize = 1;

        let overhead = 1 // version byte
            + (NUM_SIGNATURES * SIGNATURE_SIZE)
            + FIXED_HEADER_SIZE
            + (NUM_ADDRESSES * ADDRESS_BYTES)
            + size_of::<WireInstructionHeader>()
            + NUM_INSTRUCTION_ACCOUNTS;

        let data = vec![0u8; transaction_size - overhead];

        let message = Message {
            header: MessageHeader {
                num_required_signatures: NUM_SIGNATURES as u8,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 0,
            },
            config: TransactionConfig::default(),
            account_keys: vec![Address::new_unique(), Address::new_unique()],
            lifetime_specifier: Hash::new_unique(),
            instructions: vec![CompiledInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data,
            }],
        };

        let v1_tx = VersionedTransaction {
            message: VersionedMessage::V1(message),
            signatures: TypedSignatures::unsigned(1),
        };

        let serialized = wincode::serialize(&v1_tx).unwrap();

        assert_eq!(serialized.len(), transaction_size);

        let deserialized = wincode::deserialize(&serialized).unwrap();

        assert_eq!(
            v1_tx, deserialized,
            "Deserialized payload should match original"
        );
    }

    #[test]
    fn test_v1_message_in_legacy_transaction() {
        #[rustfmt::skip]
        let malformed_input: &[u8] = &[
            0x00,                   // 0 signatures via ShortU16 -> takes Legacy/V0 path
            0x81,                   // V1 message prefix
            // V1 LegacyHeader (3 bytes)
            0x01,                   // num_required_signatures = 1
            0x00,                   // num_readonly_signed_accounts = 0
            0x00,                   // num_readonly_unsigned_accounts = 0
            // TransactionConfigMask (4 bytes, little-endian)
            0x00, 0x00, 0x00, 0x00,
            // LifetimeSpecifier / blockhash (32 bytes)
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // NumInstructions (1 byte)
            0x00,
            // NumAddresses (1 byte)
            0x01,
            // 1 address (32 bytes)
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];

        let result: Result<VersionedTransaction, _> = wincode::deserialize(malformed_input);

        if let Err(wincode::ReadError::Custom(msg)) = result {
            assert_eq!(msg, "invalid message version");
        } else {
            panic!("Deserialization should not succeed with a V1 message in Legacy/V0 format")
        }
    }

    mod typed_signatures {
        use {
            super::*,
            solana_ml_dsa_keypair::MlDsa44Keypair,
            solana_typed_signature::{
                SignatureScheme, TransactionId, ML_DSA_44_PUBLIC_KEY_BYTES,
                ML_DSA_44_SIGNATURE_BYTES,
            },
        };

        /// Builds a single ML-DSA-44 typed signature from its parts.
        fn ml_dsa_signature(bump: u8, public_key: &[u8], signature: &[u8]) -> TypedSignatures {
            let mut signatures = TypedSignatures::new();
            signatures
                .push_parts(SignatureScheme::MlDsa44, bump, public_key, signature)
                .unwrap();
            signatures
        }

        /// Signs `message` with each typed signer, in order.
        fn sign_all(message: &VersionedMessage, signers: &[&dyn TypedSigner]) -> TypedSignatures {
            let message = message.serialize();
            let mut signatures = TypedSignatures::new();
            for signer in signers {
                signer.try_sign_typed(&message, &mut signatures).unwrap();
            }
            signatures
        }

        /// A v1 transfer paid for by an ML-DSA-44 signer and co-signed by an
        /// Ed25519 signer.
        fn typed_message(
            fee_payer: &MlDsa44Keypair,
            cosigner: &Keypair,
            config: TransactionConfig,
        ) -> VersionedMessage {
            let instruction = Instruction::new_with_bytes(
                solana_sdk_ids::system_program::ID,
                &[2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
                vec![
                    AccountMeta::new(fee_payer.address(), true),
                    AccountMeta::new(cosigner.pubkey(), true),
                ],
            );
            VersionedMessage::V1(
                Message::try_compile_with_config(
                    &fee_payer.address(),
                    &[instruction],
                    Hash::new_unique(),
                    config,
                )
                .unwrap(),
            )
        }

        fn typed_transaction() -> (MlDsa44Keypair, Keypair, VersionedTransaction) {
            let fee_payer = MlDsa44Keypair::new();
            let cosigner = Keypair::new();
            let message = typed_message(
                &fee_payer,
                &cosigner,
                TransactionConfig::empty().with_typed_signatures(),
            );
            let tx =
                VersionedTransaction::try_new_typed(message, &[&cosigner, &fee_payer]).unwrap();
            (fee_payer, cosigner, tx)
        }

        #[test]
        fn try_new_typed_signs_in_message_order() {
            let (fee_payer, cosigner, tx) = typed_transaction();
            assert_eq!(tx.signatures.len(), 2);
            assert_eq!(
                tx.signatures.get(0).unwrap().scheme(),
                SignatureScheme::MlDsa44
            );
            assert_eq!(
                tx.signatures.get(1).unwrap(),
                cosigner.sign_message(&tx.message.serialize())
            );
            assert_eq!(tx.message.static_account_keys()[0], fee_payer.address());
            assert!(tx.sanitize().is_ok());
            assert!(tx.is_signed());
            assert!(tx.verify_and_hash_message().is_ok());
        }

        #[test]
        fn deserialize_exact_rejects_trailing_bytes() {
            let (_, _, tx) = typed_transaction();
            let mut serialized = wincode::serialize(&tx).unwrap();
            assert_eq!(
                wincode::deserialize_exact::<VersionedTransaction>(&serialized).unwrap(),
                tx
            );
            serialized.push(0);
            assert!(wincode::deserialize_exact::<VersionedTransaction>(&serialized).is_err());
        }

        #[test]
        fn partial_sign_typed_mixes_schemes_across_calls() {
            let fee_payer = MlDsa44Keypair::new();
            let cosigner = Keypair::new();
            let message = typed_message(
                &fee_payer,
                &cosigner,
                TransactionConfig::empty().with_typed_signatures(),
            );
            let blockhash = *message.recent_blockhash();
            let mut tx = VersionedTransaction::new_unsigned(message);
            assert_eq!(tx.signatures, [Signature::default(); 2]);

            tx.try_partial_sign_typed(&[&cosigner], blockhash).unwrap();
            assert!(!tx.is_signed());
            assert_eq!(
                tx.signatures.get(1).unwrap(),
                cosigner.sign_message(&tx.message.serialize())
            );

            // The Ed25519 placeholder grows into an ML-DSA-44 entry in place.
            tx.try_partial_sign_typed(&[&fee_payer], blockhash).unwrap();
            assert!(tx.is_signed());
            assert_eq!(
                tx.signatures.get(0).unwrap().scheme(),
                SignatureScheme::MlDsa44
            );
            assert!(tx.verify_and_hash_message().is_ok());
            let serialized = wincode::serialize(&tx).unwrap();
            assert_eq!(
                wincode::deserialize_exact::<VersionedTransaction>(&serialized).unwrap(),
                tx
            );

            // A new blockhash clears prior signatures.
            let new_blockhash = Hash::new_unique();
            tx.try_partial_sign_typed(&[&fee_payer], new_blockhash)
                .unwrap();
            assert_eq!(*tx.message.recent_blockhash(), new_blockhash);
            assert_eq!(tx.signatures.get(1).unwrap(), Signature::default());
            tx.try_partial_sign_typed(&[&cosigner], new_blockhash)
                .unwrap();
            assert!(tx.verify_and_hash_message().is_ok());
        }

        #[test]
        fn partial_sign_typed_errors_leave_transaction_unchanged() {
            let fee_payer = MlDsa44Keypair::new();
            let cosigner = Keypair::new();
            let outsider = Keypair::new();

            // Typed signers require typed signatures to be enabled, even with a
            // new blockhash.
            let message = typed_message(&fee_payer, &cosigner, TransactionConfig::empty());
            let mut tx = VersionedTransaction::new_unsigned(message);
            tx.try_partial_sign_typed(&[&cosigner], *tx.message.recent_blockhash())
                .unwrap();
            let original = tx.clone();
            assert_eq!(
                tx.try_partial_sign_typed(&[&fee_payer], Hash::new_unique()),
                Err(SignerError::InvalidInput(
                    "typed signatures are not enabled for this message".to_string()
                ))
            );
            assert_eq!(tx, original);

            assert_eq!(
                tx.try_partial_sign_typed(&[&cosigner, &outsider], Hash::new_unique()),
                Err(SignerError::KeypairPubkeyMismatch)
            );
            assert_eq!(tx, original);

            tx.signatures.truncate(1);
            assert_eq!(
                tx.try_partial_sign_typed(&[&cosigner], Hash::default()),
                Err(SignerError::InvalidInput("invalid signatures".to_string()))
            );
        }

        #[test]
        fn wire_layout_and_round_trip() {
            let (fee_payer, _, tx) = typed_transaction();
            let serialized = wincode::serialize(&tx).unwrap();
            let message_bytes = tx.message.serialize();
            assert_eq!(&serialized[..message_bytes.len()], &message_bytes[..]);

            let ml_dsa = tx.signatures.get(0).unwrap();
            assert_eq!(ml_dsa.scheme(), SignatureScheme::MlDsa44);
            let mut expected = vec![SignatureScheme::MlDsa44 as u8, fee_payer.bump()];
            expected.extend_from_slice(fee_payer.public_key());
            expected.extend_from_slice(ml_dsa.signature());
            expected.push(SignatureScheme::Ed25519 as u8);
            expected
                .extend_from_slice(tx.signatures.get(1).unwrap().as_ed25519().unwrap().as_ref());
            assert_eq!(&serialized[message_bytes.len()..], &expected[..]);
            assert_eq!(
                serialized.len(),
                message_bytes.len()
                    + 1
                    + 1
                    + ML_DSA_44_PUBLIC_KEY_BYTES
                    + ML_DSA_44_SIGNATURE_BYTES
                    + 1
                    + SIGNATURE_SIZE
            );
            // A single ML-DSA-44 signer fits within the 8192-byte v1
            // transaction size limit (SIMD-0742).
            assert!(serialized.len() <= 8192);

            let deserialized: VersionedTransaction = wincode::deserialize(&serialized).unwrap();
            assert_eq!(deserialized, tx);
            assert!(deserialized.verify_and_hash_message().is_ok());
        }

        #[test]
        fn typed_v1_without_ml_dsa_signers_uses_prefixed_ed25519() {
            let payer = Keypair::new();
            let message = VersionedMessage::V1(
                Message::try_compile_with_config(
                    &payer.pubkey(),
                    &[],
                    Hash::new_unique(),
                    TransactionConfig::empty().with_typed_signatures(),
                )
                .unwrap(),
            );
            let tx = VersionedTransaction::try_new_typed(message, &[&payer]).unwrap();
            let serialized = wincode::serialize(&tx).unwrap();
            let signatures = &serialized[serialized.len() - 1 - SIGNATURE_SIZE..];
            assert_eq!(signatures[0], SignatureScheme::Ed25519 as u8);
            assert_eq!(
                wincode::deserialize::<VersionedTransaction>(&serialized).unwrap(),
                tx
            );
        }

        #[test]
        fn ed25519_signatures_returns_plain_signatures() {
            let (_, _, tx) = typed_transaction();
            assert_eq!(tx.ed25519_signatures(), None);

            let payer = Keypair::new();
            let message = VersionedMessage::V1(
                Message::try_compile_with_config(
                    &payer.pubkey(),
                    &[],
                    Hash::new_unique(),
                    TransactionConfig::empty().with_typed_signatures(),
                )
                .unwrap(),
            );
            let tx = VersionedTransaction::try_new_typed(message, &[&payer]).unwrap();
            let signature = payer.sign_message(&tx.message.serialize());
            assert_eq!(tx.ed25519_signatures(), Some(vec![signature]));
            assert_eq!(
                tx.signatures.get(0).unwrap().to_string(),
                signature.to_string()
            );
        }

        #[test]
        fn verification_fails_on_tampering() {
            let (_, _, tx) = typed_transaction();

            let signature = tx.signatures.get(0).unwrap();
            let rebuild = |bump: u8, signature_bytes: &[u8]| {
                ml_dsa_signature(bump, signature.public_key(), signature_bytes)
            };

            let mut tampered = tx.clone();
            let mut flipped = signature.signature().to_vec();
            flipped[0] ^= 1;
            tampered
                .signatures
                .set(0, rebuild(signature.bump(), &flipped).get(0).unwrap());
            assert!(tampered.verify_and_hash_message().is_err());

            let mut wrong_bump = tx.clone();
            wrong_bump.signatures.set(
                0,
                rebuild(signature.bump().wrapping_sub(1), signature.signature())
                    .get(0)
                    .unwrap(),
            );
            assert!(wrong_bump.verify_and_hash_message().is_err());

            let mut other_key = tx.clone();
            let other = MlDsa44Keypair::new();
            other_key
                .signatures
                .set(0, sign_all(&tx.message, &[&other]).get(0).unwrap());
            assert!(other_key.verify_and_hash_message().is_err());

            let mut other_message = tx;
            other_message
                .message
                .set_recent_blockhash(Hash::new_unique());
            assert!(other_message.verify_and_hash_message().is_err());
        }

        #[test]
        fn typed_signers_require_typed_signatures_config() {
            let fee_payer = MlDsa44Keypair::new();
            let cosigner = Keypair::new();
            let message = typed_message(&fee_payer, &cosigner, TransactionConfig::empty());
            assert_eq!(
                VersionedTransaction::try_new_typed(message.clone(), &[&fee_payer, &cosigner]),
                Err(SignerError::InvalidInput(
                    "typed signatures are not enabled for this message".to_string()
                ))
            );

            // A typed signature in a message without typed signatures enabled
            // fails sanitization and cannot be serialized.
            let tx = VersionedTransaction {
                signatures: sign_all(&message, &[&fee_payer, &cosigner]),
                message,
            };
            assert_eq!(tx.sanitize(), Err(SanitizeError::InvalidValue));
            assert!(wincode::serialize(&tx).is_err());
            assert!(tx.clone().into_legacy_transaction().is_none());
            assert!(sanitized::SanitizedVersionedTransaction::try_new(tx).is_err());
        }

        #[test]
        fn typed_signatures_are_rejected_in_legacy_and_v0() {
            let fee_payer = MlDsa44Keypair::new();
            let signer = Keypair::new();
            for version in [0, 1] {
                let message = signing_message(version, fee_payer.address(), signer.pubkey());
                let tx = VersionedTransaction {
                    signatures: sign_all(&message, &[&fee_payer, &signer]),
                    message,
                };
                assert_eq!(tx.sanitize(), Err(SanitizeError::InvalidValue));
                assert!(wincode::serialize(&tx).is_err());
            }
        }

        #[test]
        fn deserialize_rejects_malformed_typed_signatures() {
            let (_, _, tx) = typed_transaction();
            let serialized = wincode::serialize(&tx).unwrap();
            let offset = tx.message.serialize().len();

            let mut unknown_scheme = serialized.clone();
            unknown_scheme[offset] = 0x02;
            assert!(wincode::deserialize::<VersionedTransaction>(&unknown_scheme).is_err());

            let truncated = &serialized[..serialized.len() - 1];
            assert!(wincode::deserialize::<VersionedTransaction>(truncated).is_err());

            // Swapping the ML-DSA-44 entry's scheme to Ed25519 misaligns every
            // following entry.
            let mut wrong_scheme = serialized;
            wrong_scheme[offset] = SignatureScheme::Ed25519 as u8;
            assert!(wincode::deserialize::<VersionedTransaction>(&wrong_scheme)
                .map(|tx| tx.verify_and_hash_message().is_err())
                .unwrap_or(true));
        }

        /// Without typed signatures, transactions serialize exactly as before:
        /// a `ShortU16` count and packed signatures ahead of a legacy or v0
        /// message, and packed signatures after a v1 message.
        #[test]
        fn ed25519_only_layouts_are_unchanged() {
            let payer = Keypair::new();
            let cosigner = Keypair::new();
            let instruction = Instruction::new_with_bytes(
                solana_sdk_ids::system_program::ID,
                &[2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
                vec![
                    AccountMeta::new(payer.pubkey(), true),
                    AccountMeta::new(cosigner.pubkey(), true),
                ],
            );
            let blockhash = Hash::new_unique();
            let messages = [
                VersionedMessage::Legacy(LegacyMessage::new_with_blockhash(
                    core::slice::from_ref(&instruction),
                    Some(&payer.pubkey()),
                    &blockhash,
                )),
                VersionedMessage::V0(
                    solana_message::v0::Message::try_compile(
                        &payer.pubkey(),
                        core::slice::from_ref(&instruction),
                        &[],
                        blockhash,
                    )
                    .unwrap(),
                ),
                VersionedMessage::V1(
                    Message::try_compile_with_config(
                        &payer.pubkey(),
                        &[instruction],
                        blockhash,
                        TransactionConfig::empty(),
                    )
                    .unwrap(),
                ),
            ];

            for message in messages {
                let tx = VersionedTransaction::try_new(message, &[&payer, &cosigner]).unwrap();
                let message_bytes = tx.message.serialize();
                let signature_bytes: Vec<u8> = tx
                    .signatures
                    .iter()
                    .flat_map(|signature| signature.as_ed25519().unwrap().as_ref().to_vec())
                    .collect();
                let expected = match tx.message {
                    VersionedMessage::V1(_) => [message_bytes, signature_bytes].concat(),
                    _ => [vec![2], signature_bytes, message_bytes].concat(),
                };

                let serialized = wincode::serialize(&tx).unwrap();
                assert_eq!(serialized, expected);
                assert_eq!(
                    wincode::serialized_size(&tx).unwrap(),
                    expected.len() as u64
                );
                assert_eq!(
                    wincode::deserialize::<VersionedTransaction>(&serialized).unwrap(),
                    tx
                );
                assert!(tx.verify_and_hash_message().is_ok());
            }
        }

        #[test]
        fn ed25519_only_layouts_reject_typed_signatures() {
            let (fee_payer, cosigner, _) = typed_transaction();
            let message = typed_message(&fee_payer, &cosigner, TransactionConfig::empty());
            let mut signatures = sign_all(&message, &[&fee_payer]);
            signatures.push_ed25519(&Signature::default());
            let tx = VersionedTransaction {
                signatures,
                message,
            };
            assert!(wincode::serialized_size(&tx).is_err());
            assert!(wincode::serialize(&tx).is_err());
        }

        #[test]
        fn ml_dsa_signature_with_unrelated_address_fails_verification() {
            let (_, _, tx) = typed_transaction();
            let mut forged = tx;
            forged.signatures.set(
                0,
                ml_dsa_signature(
                    255,
                    &[0; ML_DSA_44_PUBLIC_KEY_BYTES],
                    &[0; ML_DSA_44_SIGNATURE_BYTES],
                )
                .get(0)
                .unwrap(),
            );
            assert!(forged.verify_and_hash_message().is_err());
        }

        #[test]
        fn serde_rejects_typed_signatures() {
            let (_, _, tx) = typed_transaction();
            assert!(bincode::serialize(&tx).is_err());
        }

        #[test]
        fn sanitized_transaction_verifies_typed_signatures() {
            use {
                crate::sanitized::{MessageHash, SanitizedTransaction},
                solana_message::SimpleAddressLoader,
                std::collections::HashSet,
            };

            let (fee_payer, _, tx) = typed_transaction();
            let sanitized = SanitizedTransaction::try_create(
                tx,
                MessageHash::Compute,
                SimpleAddressLoader::Disabled,
                &HashSet::default(),
            )
            .unwrap();
            assert_eq!(sanitized.signature().scheme(), SignatureScheme::MlDsa44);
            assert_eq!(sanitized.message().fee_payer(), &fee_payer.address());
            assert!(sanitized.verify().is_ok());
        }

        /// Asserts that every transaction type agrees on `expected` as the ID.
        fn assert_id(tx: VersionedTransaction, expected: TransactionId) {
            use {
                crate::{
                    sanitized::{MessageHash, SanitizedTransaction},
                    versioned::sanitized::SanitizedVersionedTransaction,
                },
                solana_message::SimpleAddressLoader,
                std::collections::HashSet,
            };

            assert_eq!(tx.id(), Some(expected));
            assert_eq!(
                SanitizedVersionedTransaction::try_from(tx.clone())
                    .unwrap()
                    .id(),
                expected
            );
            let sanitized = SanitizedTransaction::try_create(
                tx,
                MessageHash::Compute,
                SimpleAddressLoader::Disabled,
                &HashSet::default(),
            )
            .unwrap();
            assert_eq!(sanitized.id(), expected);
        }

        #[test]
        fn typed_transactions_are_identified_by_message_hash() {
            let (_, _, tx) = typed_transaction();
            let expected = TransactionId::MessageHash(tx.message.hash());
            assert_id(tx, expected);

            // Even when every signer is Ed25519.
            let payer = Keypair::new();
            let message = VersionedMessage::V1(
                Message::try_compile_with_config(
                    &payer.pubkey(),
                    &[],
                    Hash::new_unique(),
                    TransactionConfig::empty().with_typed_signatures(),
                )
                .unwrap(),
            );
            let tx = VersionedTransaction::try_new_typed(message, &[&payer]).unwrap();
            let expected = TransactionId::MessageHash(tx.message.hash());
            assert_ne!(
                Some(expected),
                tx.signatures
                    .get(0)
                    .unwrap()
                    .as_ed25519()
                    .copied()
                    .map(TransactionId::Signature)
            );
            assert_id(tx, expected);
        }

        #[test]
        fn other_transactions_are_identified_by_first_signature() {
            let payer = Keypair::new();
            let blockhash = Hash::new_unique();
            for message in [
                VersionedMessage::Legacy(LegacyMessage::new_with_blockhash(
                    &[],
                    Some(&payer.pubkey()),
                    &blockhash,
                )),
                VersionedMessage::V1(
                    Message::try_compile_with_config(
                        &payer.pubkey(),
                        &[],
                        blockhash,
                        TransactionConfig::empty(),
                    )
                    .unwrap(),
                ),
            ] {
                let tx = VersionedTransaction::try_new(message, &[&payer]).unwrap();
                let expected =
                    TransactionId::Signature(*tx.signatures.get(0).unwrap().as_ed25519().unwrap());
                assert_id(tx, expected);
            }
            assert_eq!(VersionedTransaction::default().id(), None);
        }
    }
}
