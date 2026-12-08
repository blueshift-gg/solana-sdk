#[cfg(feature = "verify")]
use solana_transaction_error::TransactionResult;
use {
    crate::versioned::VersionedTransaction, solana_message::SanitizedVersionedMessage,
    solana_sanitize::SanitizeError, solana_typed_signature::TypedSignatures,
};

/// Wraps a sanitized `VersionedTransaction` to provide a safe API
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizedVersionedTransaction {
    /// List of signatures
    pub(crate) signatures: TypedSignatures,
    /// Message to sign.
    pub(crate) message: SanitizedVersionedMessage,
}

impl TryFrom<VersionedTransaction> for SanitizedVersionedTransaction {
    type Error = SanitizeError;
    fn try_from(tx: VersionedTransaction) -> Result<Self, Self::Error> {
        Self::try_new(tx)
    }
}

impl SanitizedVersionedTransaction {
    pub fn try_new(tx: VersionedTransaction) -> Result<Self, SanitizeError> {
        tx.sanitize_signatures()?;
        Ok(Self {
            signatures: tx.signatures,
            message: SanitizedVersionedMessage::try_from(tx.message)?,
        })
    }

    pub fn get_message(&self) -> &SanitizedVersionedMessage {
        &self.message
    }

    pub fn signatures(&self) -> &TypedSignatures {
        &self.signatures
    }

    /// Returns the transaction's identifier.
    ///
    /// See [`VersionedTransaction::id`].
    #[cfg(feature = "blake3")]
    pub fn id(&self) -> solana_typed_signature::TransactionId {
        use solana_typed_signature::TransactionId;

        if crate::versioned::allows_typed_signatures(&self.message.message) {
            return TransactionId::MessageHash(self.message.message.hash());
        }
        // Sanitized transactions have at least one signature, and without
        // typed signatures every signature is Ed25519.
        match self
            .signatures
            .first()
            .and_then(|signature| signature.as_ed25519())
        {
            Some(signature) => TransactionId::Signature(*signature),
            None => TransactionId::MessageHash(self.message.message.hash()),
        }
    }

    /// Verifies that all signers have signed the message and returns its hash.
    ///
    /// # Errors
    ///
    /// Returns [`solana_transaction_error::TransactionError::SignatureFailure`]
    /// if any signature is invalid.
    #[cfg(feature = "verify")]
    pub fn verify_and_hash_message(&self) -> TransactionResult<solana_hash::Hash> {
        let message_bytes = self.message.message.serialize();
        crate::verify_typed_signatures(
            &self.signatures,
            self.message.message.static_account_keys(),
            &message_bytes,
        )?;
        Ok(solana_message::VersionedMessage::hash_raw_message(
            &message_bytes,
        ))
    }

    /// Consumes the SanitizedVersionedTransaction, returning the fields individually.
    pub fn destruct(self) -> (TypedSignatures, SanitizedVersionedMessage) {
        (self.signatures, self.message)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_message::{v0, VersionedMessage},
        solana_pubkey::Pubkey,
        solana_signer::Signer,
        solana_transaction_error::TransactionError,
    };

    #[test]
    fn test_try_new_with_invalid_signatures() {
        let tx = VersionedTransaction {
            signatures: TypedSignatures::new(),
            message: VersionedMessage::V0(
                v0::Message::try_compile(&Pubkey::new_unique(), &[], &[], Hash::default()).unwrap(),
            ),
        };

        assert_eq!(
            SanitizedVersionedTransaction::try_new(tx),
            Err(SanitizeError::IndexOutOfBounds)
        );
    }

    #[test]
    fn test_try_new() {
        let mut message =
            v0::Message::try_compile(&Pubkey::new_unique(), &[], &[], Hash::default()).unwrap();
        message.header.num_readonly_signed_accounts += 1;

        let tx = VersionedTransaction {
            signatures: TypedSignatures::unsigned(1),
            message: VersionedMessage::V0(message),
        };

        assert_eq!(
            SanitizedVersionedTransaction::try_new(tx),
            Err(SanitizeError::InvalidValue)
        );
    }

    #[cfg(feature = "verify")]
    #[test]
    fn test_verify_and_hash_message() {
        let keypair = Keypair::new();
        let message = VersionedMessage::V0(
            v0::Message::try_compile(&keypair.pubkey(), &[], &[], Hash::default()).unwrap(),
        );
        let tx = VersionedTransaction::try_new(message, &[&keypair]).unwrap();
        let mut tx = SanitizedVersionedTransaction::try_new(tx).unwrap();

        let message_bytes = tx.message.message.serialize();
        assert_eq!(
            tx.verify_and_hash_message(),
            Ok(VersionedMessage::hash_raw_message(&message_bytes))
        );

        tx.signatures = TypedSignatures::unsigned(1);
        assert_eq!(
            tx.verify_and_hash_message(),
            Err(TransactionError::SignatureFailure)
        );
    }
}
