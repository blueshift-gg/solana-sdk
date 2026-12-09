use {
    crate::versioned::sanitized::SanitizedVersionedTransaction, solana_address::Address,
    solana_message::VersionedMessage, solana_signature::Signature,
};

/// Simple vote transaction meets these conditions:
/// 1. has 1 or 2 signatures;
/// 2. is legacy message;
/// 3. has only one instruction;
/// 4. which must be Vote instruction;
pub fn is_simple_vote_transaction(
    sanitized_versioned_transaction: &SanitizedVersionedTransaction,
) -> bool {
    let is_legacy_message = matches!(
        sanitized_versioned_transaction.message.message,
        VersionedMessage::Legacy(_)
    );
    let instruction_programs = sanitized_versioned_transaction
        .message
        .program_instructions_iter()
        .map(|(program_id, _ix)| program_id);

    is_simple_vote_transaction_with_num_signatures(
        sanitized_versioned_transaction.signatures.iter().count(),
        is_legacy_message,
        instruction_programs,
    )
}

/// Simple vote transaction meets these conditions:
/// 1. has 1 or 2 signatures;
/// 2. is legacy message;
/// 3. has only one instruction;
/// 4. which must be Vote instruction;
#[inline]
pub fn is_simple_vote_transaction_impl<'a>(
    signatures: &[Signature],
    is_legacy_message: bool,
    instruction_programs: impl Iterator<Item = &'a Address>,
) -> bool {
    is_simple_vote_transaction_with_num_signatures(
        signatures.len(),
        is_legacy_message,
        instruction_programs,
    )
}

#[inline]
fn is_simple_vote_transaction_with_num_signatures<'a>(
    num_signatures: usize,
    is_legacy_message: bool,
    mut instruction_programs: impl Iterator<Item = &'a Address>,
) -> bool {
    num_signatures < 3
        && is_legacy_message
        && instruction_programs
            .next()
            .xor(instruction_programs.next())
            .map(|program_id| program_id == &solana_sdk_ids::vote::ID)
            .unwrap_or(false)
}
