//! Seed-derived ML-DSA-44 keypairs for typed transaction signers
//! ([SIMD-0759]).
//!
//! Keys are derived from a 32-byte secret seed:
//!
//! ```text
//! xi = sha256(b"solana-ml-dsa-44-key-derive-v1" || seed)
//! (public_key, private_key) = ML-DSA-44.KeyGen_internal(xi)   // FIPS 204, Algorithm 6
//! address = create_program_address(
//!     &[b"typed-signer", &[0x01], &sha256(public_key), &[bump]],
//!     &system_program::ID,
//! )
//! ```
//!
//! Every step is a fixed, standardized, deterministic function, so if ML-DSA
//! is ever broken, the owner of an address can prove knowledge of the seed
//! behind it, for example with a STARK, without revealing the seed.
//!
//! [SIMD-0759]: https://github.com/solana-foundation/solana-improvement-documents/pull/759

use {
    core::fmt,
    ml_dsa::{ExpandedSigningKey, MlDsa44},
    solana_address::Address,
    solana_signer::SignerError,
    solana_typed_signature::{
        find_address, SignatureScheme, TypedSignatures, TypedSigner, ML_DSA_44_PUBLIC_KEY_BYTES,
        ML_DSA_44_SIGNATURE_BYTES,
    },
    zeroize::Zeroizing,
};

/// Domain separator for deriving the ML-DSA-44 key generation seed.
pub const KEY_DERIVATION_DOMAIN: &[u8] = b"solana-ml-dsa-44-key-derive-v1";

/// Length of the secret seed in bytes.
pub const SEED_BYTES: usize = 32;

/// Derives the FIPS 204 key generation seed `xi` from a secret seed.
pub fn derive_key_generation_seed(seed: &[u8; SEED_BYTES]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(solana_sha256_hasher::hashv(&[KEY_DERIVATION_DOMAIN, seed]).to_bytes())
}

/// An ML-DSA-44 keypair derived from a secret seed.
pub struct MlDsa44Keypair {
    seed: Zeroizing<[u8; SEED_BYTES]>,
    signing_key: ExpandedSigningKey<MlDsa44>,
    public_key: [u8; ML_DSA_44_PUBLIC_KEY_BYTES],
    address: Address,
    bump: u8,
}

impl MlDsa44Keypair {
    /// Generates a keypair from a random seed.
    ///
    /// # Panics
    ///
    /// Panics if the operating system's random number generator fails.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_BYTES]);
        getrandom::fill(seed.as_mut()).expect("operating system random number generator");
        Self::from_seed(&seed)
    }

    /// Derives a keypair from a secret seed.
    pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
        let xi = derive_key_generation_seed(seed);
        let signing_key = ExpandedSigningKey::<MlDsa44>::from_seed(&(*xi).into());
        let public_key: [u8; ML_DSA_44_PUBLIC_KEY_BYTES] =
            signing_key.verifying_key().encode().into();
        // The chance of no bump yielding an off-curve address is negligible
        // (about 2^-256).
        let (address, bump) = find_address(SignatureScheme::MlDsa44, &public_key)
            .expect("an off-curve typed signer address");
        Self {
            seed: Zeroizing::new(*seed),
            signing_key,
            public_key,
            address,
            bump,
        }
    }

    /// The secret seed from which every key is derived.
    pub fn seed(&self) -> &[u8; SEED_BYTES] {
        &self.seed
    }

    /// The ML-DSA-44 public key.
    pub fn public_key(&self) -> &[u8; ML_DSA_44_PUBLIC_KEY_BYTES] {
        &self.public_key
    }

    /// The typed signer address.
    pub fn address(&self) -> Address {
        self.address
    }

    /// The canonical bump for the typed signer address.
    pub fn bump(&self) -> u8 {
        self.bump
    }

    /// Signs `message`, returning the ML-DSA-44 signature.
    ///
    /// Signing is hedged: FIPS 204 randomness is drawn from the operating
    /// system's random number generator.
    pub fn try_sign(&self, message: &[u8]) -> Result<[u8; ML_DSA_44_SIGNATURE_BYTES], SignerError> {
        let mut randomness = Zeroizing::new([0u8; 32]);
        getrandom::fill(randomness.as_mut()).map_err(|err| SignerError::Custom(err.to_string()))?;
        // ML-DSA.Sign (FIPS 204, Algorithm 2) with the signer's address as the
        // context string: M' = 0x00 || len(ctx) || ctx || M.
        let context = self.address.as_ref();
        Ok(self
            .signing_key
            .sign_internal(
                &[&[0, context.len() as u8], context, message],
                &(*randomness).into(),
            )
            .encode()
            .into())
    }
}

impl TypedSigner for MlDsa44Keypair {
    fn try_address(&self) -> Result<Address, SignerError> {
        Ok(self.address)
    }

    fn try_sign_typed(
        &self,
        message: &[u8],
        signatures: &mut TypedSignatures,
    ) -> Result<(), SignerError> {
        let signature = self.try_sign(message)?;
        signatures
            .push_parts(
                SignatureScheme::MlDsa44,
                self.bump,
                &self.public_key,
                &signature,
            )
            .map_err(|err| SignerError::Custom(err.to_string()))
    }
}

impl fmt::Debug for MlDsa44Keypair {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("MlDsa44Keypair")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use {super::*, solana_sha256_hasher::hash, solana_typed_signature::derive_address};

    fn test_seed() -> [u8; SEED_BYTES] {
        core::array::from_fn(|i| i as u8)
    }

    #[test]
    fn derivation_is_deterministic() {
        let a = MlDsa44Keypair::from_seed(&test_seed());
        let b = MlDsa44Keypair::from_seed(&test_seed());
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(a.address(), b.address());
        assert_eq!(a.bump(), b.bump());

        let other = MlDsa44Keypair::from_seed(&[0xff; SEED_BYTES]);
        assert_ne!(a.address(), other.address());
    }

    #[test]
    fn key_generation_seed_is_domain_separated_hash() {
        let seed = test_seed();
        let mut preimage = KEY_DERIVATION_DOMAIN.to_vec();
        preimage.extend_from_slice(&seed);
        assert_eq!(
            *derive_key_generation_seed(&seed),
            hash(&preimage).to_bytes()
        );
    }

    #[test]
    fn keypair_matches_fips_204_key_generation() {
        let seed = test_seed();
        let keypair = MlDsa44Keypair::from_seed(&seed);
        let signing_key =
            ExpandedSigningKey::<MlDsa44>::from_seed(&(*derive_key_generation_seed(&seed)).into());
        assert_eq!(
            keypair.public_key().as_slice(),
            signing_key.verifying_key().encode().as_slice()
        );
        assert_eq!(
            derive_address(
                SignatureScheme::MlDsa44,
                keypair.bump(),
                keypair.public_key()
            ),
            Some(keypair.address())
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Fixed vectors for the seed-to-address chain, for checking independent
    /// implementations such as a STARK circuit. The seed is `00 01 .. 1f`.
    #[test]
    fn seed_to_address_vectors() {
        let seed = test_seed();
        let keypair = MlDsa44Keypair::from_seed(&seed);
        assert_eq!(
            hex(derive_key_generation_seed(&seed).as_ref()),
            "47d2ad5170ff3f2347201aafaf3f0897a63a2732f30c950f515a9c5f60b128b2"
        );
        assert_eq!(
            hex(hash(keypair.public_key()).as_ref()),
            "7b23206e4dcccb0e31ebf5983ea3690ef755e204341c8e726e7f8ec177869ca7"
        );
        assert_eq!(
            keypair.address().to_string(),
            "ANs5WiVVQwFjf89gEkMyDbSHCfKm2UznpRjMCkhfaRGz"
        );
        assert_eq!(keypair.bump(), 253);
    }

    /// Signs `message` with `keypair`, returning its typed signature.
    fn sign(keypair: &MlDsa44Keypair, message: &[u8]) -> TypedSignatures {
        let mut signatures = TypedSignatures::new();
        keypair.try_sign_typed(message, &mut signatures).unwrap();
        signatures
    }

    /// Rebuilds a typed signature with the given bump and public key.
    fn rebuild(bump: u8, public_key: &[u8], signature: &[u8]) -> TypedSignatures {
        let mut signatures = TypedSignatures::new();
        signatures
            .push_parts(SignatureScheme::MlDsa44, bump, public_key, signature)
            .unwrap();
        signatures
    }

    #[test]
    fn signatures_verify() {
        let keypair = MlDsa44Keypair::new();
        let message = b"typed signer";
        let signatures = sign(&keypair, message);
        let signature = signatures.first().unwrap();
        assert_eq!(signature.scheme(), SignatureScheme::MlDsa44);
        assert_eq!(signature.bump(), keypair.bump());
        assert_eq!(signature.public_key(), keypair.public_key());
        assert!(signature.verify(&keypair.address(), message));
        assert!(!signature.verify(&keypair.address(), b"tampered"));
        assert!(!signature.verify(&Address::new_from_array([9; 32]), message));
    }

    #[test]
    fn signature_context_is_signer_address() {
        use ml_dsa::{Signature, VerifyingKey};

        let keypair = MlDsa44Keypair::new();
        let message = b"typed signer";
        let signature =
            Signature::<MlDsa44>::try_from(keypair.try_sign(message).unwrap().as_slice()).unwrap();
        let verifying_key = VerifyingKey::<MlDsa44>::decode(&(*keypair.public_key()).into());
        assert!(verifying_key.verify_with_context(message, keypair.address().as_ref(), &signature));
        assert!(!verifying_key.verify_with_context(message, &[], &signature));
    }

    #[test]
    fn signature_with_wrong_bump_fails() {
        let keypair = MlDsa44Keypair::new();
        let message = b"typed signer";
        let signature = keypair.try_sign(message).unwrap();
        let wrong_bump = rebuild(
            keypair.bump().wrapping_sub(1),
            keypair.public_key(),
            &signature,
        );
        assert!(!wrong_bump
            .first()
            .unwrap()
            .verify(&keypair.address(), message));
    }

    #[test]
    fn signature_with_substituted_public_key_fails() {
        let keypair = MlDsa44Keypair::new();
        let other = MlDsa44Keypair::new();
        let message = b"typed signer";
        let signature = keypair.try_sign(message).unwrap();
        let substituted = rebuild(other.bump(), other.public_key(), &signature);
        assert!(!substituted
            .first()
            .unwrap()
            .verify(&keypair.address(), message));
    }

    /// Returns an off-curve bump for `keypair` other than its canonical one.
    fn other_off_curve_bump(keypair: &MlDsa44Keypair) -> (Address, u8) {
        (0..keypair.bump())
            .rev()
            .find_map(|bump| {
                derive_address(SignatureScheme::MlDsa44, bump, keypair.public_key())
                    .map(|address| (address, bump))
            })
            .expect("a second off-curve bump")
    }

    /// The address is the signing context, so a signature for one address
    /// does not verify for another address derived from the same public key.
    #[test]
    fn signature_for_another_address_of_the_same_key_fails() {
        let keypair = MlDsa44Keypair::new();
        let message = b"typed signer";
        let signature = keypair.try_sign(message).unwrap();
        let (other_address, other_bump) = other_off_curve_bump(&keypair);
        let replayed = rebuild(other_bump, keypair.public_key(), &signature);
        assert!(!replayed.first().unwrap().verify(&other_address, message));
    }

    /// The previous verifier, RustCrypto `ml-dsa`, over the same checks as
    /// `TypedSignature::verify`.
    fn rustcrypto_verify(
        address: &Address,
        bump: u8,
        public_key: &[u8],
        signature: &[u8],
        message: &[u8],
    ) -> bool {
        use ml_dsa::{EncodedVerifyingKey, Signature, VerifyingKey};

        derive_address(SignatureScheme::MlDsa44, bump, public_key).as_ref() == Some(address)
            && match (
                EncodedVerifyingKey::<MlDsa44>::try_from(public_key),
                Signature::<MlDsa44>::try_from(signature),
            ) {
                (Ok(public_key), Ok(signature)) => VerifyingKey::<MlDsa44>::decode(&public_key)
                    .verify_with_context(message, address.as_ref(), &signature),
                _ => false,
            }
    }

    /// Offset of the hint `h` in an ML-DSA-44 signature, after the commitment
    /// hash (32 bytes) and the response `z` (4 polynomials of 576 bytes).
    const HINT_OFFSET: usize = 32 + 4 * 576;
    /// Maximum number of hint indices (omega) for ML-DSA-44.
    const HINT_INDICES: usize = 80;

    /// Validators must agree on every signature, so the verifier must accept
    /// exactly what the previous verifier, RustCrypto `ml-dsa`, accepted.
    /// Mutates valid signatures, with a bias to the hint encoding, whose
    /// canonical-form checks are where implementations could differ.
    #[test]
    fn verify_matches_rustcrypto() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        let (mut checked, mut accepted) = (0, 0);
        for key in 0..16u8 {
            let keypair = MlDsa44Keypair::from_seed(&[key; SEED_BYTES]);
            let (other_address, other_bump) = other_off_curve_bump(&keypair);
            let context = keypair.address();
            for round in 0..64u8 {
                let mut message = vec![key, round, 0x5a, 0xa5];
                let mut signature: [u8; ML_DSA_44_SIGNATURE_BYTES] = keypair
                    .signing_key
                    .sign_internal(&[&[0, 32], context.as_ref(), &message], &[round; 32].into())
                    .encode()
                    .into();
                let (mut address, mut bump, mut public_key) =
                    (keypair.address(), keypair.bump(), *keypair.public_key());
                let r = next() as usize;
                match round % 9 {
                    // Unchanged.
                    0 => {}
                    // A bit anywhere in the signature.
                    1 => signature[r % ML_DSA_44_SIGNATURE_BYTES] ^= 1 << ((r >> 32) & 7),
                    // A byte of the hint.
                    2 => {
                        signature[HINT_OFFSET + r % (ML_DSA_44_SIGNATURE_BYTES - HINT_OFFSET)] =
                            (r >> 32) as u8
                    }
                    // An unused hint index slot, which must stay zero.
                    3 => signature[HINT_OFFSET + HINT_INDICES - 1 - r % 8] = (r >> 32) as u8 | 1,
                    // A per-polynomial hint count.
                    4 => {
                        let count = &mut signature[HINT_OFFSET + HINT_INDICES + r % 4];
                        *count = if (r >> 32) & 1 == 0 {
                            count.wrapping_add(1)
                        } else {
                            count.wrapping_sub(1)
                        };
                    }
                    // Swapped adjacent hint indices.
                    5 => signature.swap(HINT_OFFSET, HINT_OFFSET + 1),
                    // A bit of the public key, under its own address.
                    6 => {
                        public_key[r % ML_DSA_44_PUBLIC_KEY_BYTES] ^= 1 << ((r >> 32) & 7);
                        (address, bump) =
                            find_address(SignatureScheme::MlDsa44, &public_key).unwrap();
                    }
                    // Another message.
                    7 => {
                        let len = message.len();
                        message[r % len] ^= 1;
                    }
                    // Another address of the same key, so another context.
                    _ => (address, bump) = (other_address, other_bump),
                }

                let expected = rustcrypto_verify(&address, bump, &public_key, &signature, &message);
                let signatures = rebuild(bump, &public_key, &signature);
                assert_eq!(
                    signatures.first().unwrap().verify(&address, &message),
                    expected,
                    "key {key}, round {round}",
                );
                checked += 1;
                accepted += usize::from(expected);
            }
        }
        // Only the unchanged signatures verify, and perhaps the occasional
        // mutation that leaves a valid signature, such as a no-op byte write.
        assert_eq!(checked, 16 * 64);
        assert!((16 * 8..=16 * 8 + 32).contains(&accepted), "{accepted}");
    }
}
