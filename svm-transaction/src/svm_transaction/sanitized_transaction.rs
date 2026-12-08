use {
    crate::svm_transaction::SVMStaticTransaction,
    solana_transaction::sanitized::SanitizedTransaction,
    solana_typed_signature::{TransactionId, TypedSignature},
};

impl SVMStaticTransaction for SanitizedTransaction {
    fn id(&self) -> TransactionId {
        SanitizedTransaction::id(self)
    }

    fn signature(&self) -> TypedSignature<'_> {
        SanitizedTransaction::signature(self)
    }

    fn signatures_iter(&self) -> impl Iterator<Item = TypedSignature<'_>> {
        SanitizedTransaction::signatures(self).iter()
    }
}
