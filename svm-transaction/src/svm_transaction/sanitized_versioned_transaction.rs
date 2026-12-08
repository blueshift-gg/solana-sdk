use {
    crate::svm_transaction::SVMStaticTransaction,
    solana_transaction::versioned::sanitized::SanitizedVersionedTransaction,
    solana_typed_signature::{TransactionId, TypedSignature},
};

impl SVMStaticTransaction for SanitizedVersionedTransaction {
    fn id(&self) -> TransactionId {
        SanitizedVersionedTransaction::id(self)
    }

    fn signature(&self) -> TypedSignature<'_> {
        SanitizedVersionedTransaction::signatures(self)
            .first()
            .expect("sanitized transactions have at least one signature")
    }

    fn signatures_iter(&self) -> impl Iterator<Item = TypedSignature<'_>> {
        SanitizedVersionedTransaction::signatures(self).iter()
    }
}
