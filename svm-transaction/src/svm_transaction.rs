use {
    crate::svm_message::{SVMMessage, SVMStaticMessage},
    solana_typed_signature::{TransactionId, TypedSignature},
};

mod sanitized_transaction;
mod sanitized_versioned_transaction;

pub trait SVMStaticTransaction: SVMStaticMessage {
    /// Get the transaction's identifier: its message hash if typed signatures
    /// are enabled, or its first signature otherwise.
    fn id(&self) -> TransactionId;

    /// Get the first signature of the message.
    fn signature(&self) -> TypedSignature<'_>;

    /// Get all the signatures of the message.
    ///
    /// Signatures are borrowed, so implementations can lend them directly
    /// from transaction bytes.
    fn signatures_iter(&self) -> impl Iterator<Item = TypedSignature<'_>>;
}

pub trait SVMTransaction: SVMStaticTransaction + SVMMessage {}
impl<T: SVMStaticTransaction + SVMMessage> SVMTransaction for T {}
