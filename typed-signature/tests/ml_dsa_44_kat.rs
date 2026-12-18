//! Known-answer and negative tests for ML-DSA-44 typed signatures.
//!
//! `TypedSignature::verify` runs pure ML-DSA.Verify (FIPS 204, Algorithm 3)
//! with the signer's address as the context string. Two vector files pin it:
//!
//! - `data/ml_dsa_44_typed.txt`: typed signatures made by an independent
//!   implementation (the fips204 crate, hedged signing) for derived addresses,
//!   including a non-canonical bump and signatures in other signing modes.
//!   Each negative case is a valid signature in the mode its comment names.
//! - `data/ml_dsa_44_kat.txt`: C2SP Wycheproof edge cases (hints, norm bounds)
//!   for pure ML-DSA with an empty context. They pin the ml-dsa dependency,
//!   and the typed path must reject all of them.
//!
//! See `data/README.md` for sources and how to regenerate the files.

#![cfg(feature = "verify")]

use {
    ml_dsa::{ExpandedSigningKey, MlDsa44, Signature, VerifyingKey},
    solana_address::Address,
    solana_typed_signature::{
        derive_address, find_address, SignatureScheme, TypedSignature, ML_DSA_44_PUBLIC_KEY_BYTES,
        ML_DSA_44_SIGNATURE_BYTES, TYPED_SIGNER_SEED,
    },
};

const TYPED: &str = include_str!("data/ml_dsa_44_typed.txt");
const EXTERNAL: &str = include_str!("data/ml_dsa_44_kat.txt");

fn decode_hex(hex: &str) -> Vec<u8> {
    if hex == "-" {
        return vec![];
    }
    let pairs = hex.as_bytes().chunks_exact(2);
    assert!(pairs.remainder().is_empty(), "odd hex length");
    pairs
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).expect("hex"))
        .collect()
}

fn parse_valid(result: &str) -> bool {
    match result {
        "valid" => true,
        "invalid" => false,
        other => panic!("unknown result {other}"),
    }
}

fn lines(file: &str) -> impl Iterator<Item = Vec<&str>> {
    file.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split(' ').collect())
}

fn signing_key(seed: &[u8]) -> ExpandedSigningKey<MlDsa44> {
    let seed: [u8; 32] = seed.try_into().expect("32-byte seed");
    ExpandedSigningKey::<MlDsa44>::from_seed(&seed.into())
}

struct TypedCase {
    id: String,
    valid: bool,
    public_key: Vec<u8>,
    bump: u8,
    address: Address,
    message: Vec<u8>,
    signature: Vec<u8>,
}

fn typed_cases() -> Vec<TypedCase> {
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let mut cases = Vec::new();
    for fields in lines(TYPED) {
        match fields.as_slice() {
            ["key", index, seed] => {
                assert_eq!(index.parse::<usize>().unwrap(), keys.len());
                let public_key = signing_key(&decode_hex(seed)).verifying_key().encode();
                keys.push(public_key.to_vec());
            }
            ["case", id, result, key, bump, address, message, signature] => cases.push(TypedCase {
                id: id.to_string(),
                valid: parse_valid(result),
                public_key: keys[key.parse::<usize>().unwrap()].clone(),
                bump: bump.parse().unwrap(),
                address: Address::try_from(decode_hex(address).as_slice()).unwrap(),
                message: decode_hex(message),
                signature: decode_hex(signature),
            }),
            _ => panic!("malformed line: {fields:?}"),
        }
    }
    cases
}

struct ExternalCase {
    id: String,
    valid: bool,
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

fn external_cases() -> Vec<ExternalCase> {
    let mut keys = Vec::new();
    let mut cases = Vec::new();
    for fields in lines(EXTERNAL) {
        match fields.as_slice() {
            ["pk", index, hex] => {
                assert_eq!(index.parse::<usize>().unwrap(), keys.len());
                keys.push(decode_hex(hex));
            }
            ["case", id, result, key, message, signature] => cases.push(ExternalCase {
                id: id.to_string(),
                valid: parse_valid(result),
                public_key: keys[key.parse::<usize>().unwrap()].clone(),
                message: decode_hex(message),
                signature: decode_hex(signature),
            }),
            _ => panic!("malformed line: {fields:?}"),
        }
    }
    cases
}

fn data(bump: u8, public_key: &[u8], signature: &[u8]) -> Vec<u8> {
    [&[bump][..], public_key, signature].concat()
}

fn verify_at(
    bump: u8,
    address: &Address,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let data = data(bump, public_key, signature);
    TypedSignature::new(SignatureScheme::MlDsa44, &data)
        .is_ok_and(|signature| signature.verify(address, message))
}

/// Verifies through the typed signature path with the canonical bump.
fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Some((address, bump)) = find_address(SignatureScheme::MlDsa44, public_key) else {
        return false;
    };
    verify_at(bump, &address, public_key, message, signature)
}

/// A valid typed signature from an independent implementation.
fn baseline() -> TypedCase {
    typed_cases()
        .into_iter()
        .find(|case| case.valid && case.id == "key2-msg32")
        .expect("baseline")
}

#[test]
fn ml_dsa_44_typed_known_answers() {
    let cases = typed_cases();
    assert!(cases.iter().any(|case| case.valid));
    assert!(cases.iter().any(|case| !case.valid));
    for case in &cases {
        // Addresses are reproducible from the key and the bump.
        assert_eq!(
            derive_address(SignatureScheme::MlDsa44, case.bump, &case.public_key),
            Some(case.address),
            "{}",
            case.id
        );
        assert_eq!(
            verify_at(
                case.bump,
                &case.address,
                &case.public_key,
                &case.message,
                &case.signature
            ),
            case.valid,
            "{}",
            case.id
        );
    }
}

#[test]
fn ml_dsa_44_external_vectors() {
    let cases = external_cases();
    assert!(cases.iter().any(|case| case.valid));
    assert!(cases.iter().any(|case| !case.valid));
    for case in &cases {
        // The ml-dsa dependency agrees with the external result.
        let public_key: [u8; ML_DSA_44_PUBLIC_KEY_BYTES] =
            case.public_key.as_slice().try_into().unwrap();
        let library =
            Signature::<MlDsa44>::try_from(case.signature.as_slice()).is_ok_and(|signature| {
                VerifyingKey::<MlDsa44>::decode(&public_key.into()).verify_with_context(
                    &case.message,
                    &[],
                    &signature,
                )
            });
        assert_eq!(library, case.valid, "{}", case.id);
        // These signatures use an empty context, not the signer address.
        assert!(
            !verify(&case.public_key, &case.message, &case.signature),
            "{}",
            case.id
        );
    }
}

#[test]
fn ml_dsa_44_wrong_lengths_never_parse() {
    let case = baseline();
    let (public_key, signature) = (&case.public_key[..], &case.signature[..]);
    let longer_key = [public_key, &[0]].concat();
    let longer_signature = [signature, &[0]].concat();
    let shorter_key = public_key.split_last().unwrap().1;
    let shorter_signature = signature.split_last().unwrap().1;
    for (public_key, signature) in [
        (shorter_key, signature),
        (&longer_key[..], signature),
        (public_key, shorter_signature),
        (public_key, &longer_signature[..]),
        (public_key, &[][..]),
    ] {
        let data = data(case.bump, public_key, signature);
        assert!(TypedSignature::new(SignatureScheme::MlDsa44, &data).is_err());
    }
}

#[test]
fn ml_dsa_44_rejects_signature_bit_flips() {
    let case = baseline();
    assert!(verify(&case.public_key, &case.message, &case.signature));
    // One bit in every byte, cycling through bit positions.
    for byte in 0..case.signature.len() {
        let mut signature = case.signature.clone();
        signature[byte] ^= 1u8.rotate_left(byte as u32);
        assert!(
            !verify(&case.public_key, &case.message, &signature),
            "byte {byte}"
        );
    }
}

#[test]
fn ml_dsa_44_rejects_public_key_bit_flips() {
    let case = baseline();
    // One bit in every seventh byte, cycling through bit positions.
    for byte in (0..case.public_key.len()).step_by(7) {
        let mut public_key = case.public_key.clone();
        public_key[byte] ^= 1u8.rotate_left(byte as u32);
        // The original address no longer matches the key.
        let data = data(case.bump, &public_key, &case.signature);
        let signature = TypedSignature::new(SignatureScheme::MlDsa44, &data).unwrap();
        assert!(
            !signature.verify(&case.address, &case.message),
            "byte {byte}"
        );
        // With the address derived from the modified key, ML-DSA rejects.
        assert!(
            !verify(&public_key, &case.message, &case.signature),
            "byte {byte}"
        );
    }
}

#[test]
fn ml_dsa_44_rejects_other_messages() {
    let case = baseline();
    assert!(verify(&case.public_key, &case.message, &case.signature));
    let mut longer = case.message.clone();
    longer.push(0);
    let mut flipped = case.message.clone();
    flipped[0] ^= 1;
    for message in [vec![], longer, flipped] {
        assert!(!verify(&case.public_key, &message, &case.signature));
    }
}

#[test]
fn ml_dsa_44_signature_is_bound_to_the_address() {
    let case = baseline();
    let (address, canonical) = find_address(SignatureScheme::MlDsa44, &case.public_key).unwrap();
    assert_eq!((address, canonical), (case.address, case.bump));
    let mut non_canonical = false;
    for bump in (0..=u8::MAX).filter(|bump| *bump != canonical) {
        let data = data(bump, &case.public_key, &case.signature);
        let signature = TypedSignature::new(SignatureScheme::MlDsa44, &data).unwrap();
        // Any other bump fails against the canonical address.
        assert!(!signature.verify(&address, &case.message), "bump {bump}");
        // An off-curve non-canonical bump is a different address. The
        // signature was made for the canonical address, so it fails there too
        // (see the typed vectors for one made for such an address, and
        // `ml_dsa_44_rejects_on_curve_addresses` for on-curve bumps).
        if let Some(other) = derive_address(SignatureScheme::MlDsa44, bump, &case.public_key) {
            non_canonical = true;
            assert_ne!(other, address);
            assert!(!signature.verify(&other, &case.message), "bump {bump}");
        }
    }
    assert!(non_canonical);
}

#[test]
fn ml_dsa_44_rejects_a_key_signing_for_another_address() {
    // An attacker signs with their own key, using the victim's address as the
    // context, and presents their own key for the victim's address.
    let victim = baseline();
    let attacker = signing_key(&[0xa5; 32]);
    let public_key = attacker.verifying_key().encode().to_vec();
    let signature = attacker
        .sign_deterministic(&victim.message, victim.address.as_ref())
        .unwrap()
        .encode()
        .to_vec();
    // The signature itself is valid ML-DSA for that context, so only the
    // address check stands between the attacker and the victim's account.
    let signature_bytes: [u8; ML_DSA_44_SIGNATURE_BYTES] = signature.as_slice().try_into().unwrap();
    assert!(attacker.verifying_key().verify_with_context(
        &victim.message,
        victim.address.as_ref(),
        &Signature::<MlDsa44>::decode(&signature_bytes.into()).unwrap(),
    ));
    for bump in 0..=u8::MAX {
        let data = data(bump, &public_key, &signature);
        let typed = TypedSignature::new(SignatureScheme::MlDsa44, &data).unwrap();
        assert!(
            !typed.verify(&victim.address, &victim.message),
            "bump {bump}"
        );
    }
}

#[test]
fn ml_dsa_44_rejects_other_signing_modes() {
    // Only pure ML-DSA with the signer address as the context is accepted.
    let signing_key = signing_key(&[7; 32]);
    let public_key = signing_key.verifying_key().encode().to_vec();
    let (address, _) = find_address(SignatureScheme::MlDsa44, &public_key).unwrap();
    let message = b"typed signature";
    let sign = |context: &[u8]| {
        signing_key
            .sign_deterministic(message, context)
            .unwrap()
            .encode()
    };
    assert!(verify(&public_key, message, &sign(address.as_ref())));
    assert!(!verify(&public_key, message, &sign(&[])));
    assert!(!verify(&public_key, message, &sign(b"solana")));
    assert!(!verify(
        &public_key,
        message,
        &sign(Address::default().as_ref())
    ));

    // ML-DSA.Sign_internal over M' with and without the 0 || |ctx| || ctx prefix.
    let internal = |parts: &[&[u8]]| signing_key.sign_internal(parts, &[0; 32].into()).encode();
    assert!(verify(
        &public_key,
        message,
        &internal(&[&[0, 32], address.as_ref(), message])
    ));
    assert!(!verify(&public_key, message, &internal(&[message])));
    assert!(!verify(
        &public_key,
        message,
        &internal(&[&[0, 0], address.as_ref(), message])
    ));
}

#[test]
fn ml_dsa_44_rejects_on_curve_addresses() {
    // A bump whose address would be on-curve has no typed signer address, even
    // with a signature made for that point as the context.
    let signing_key = signing_key(&[7; 32]);
    let public_key = signing_key.verifying_key().encode().to_vec();
    let public_key_hash = solana_sha256_hasher::hash(&public_key);
    let message = b"typed signature";
    let mut on_curve = false;
    for bump in 0..=u8::MAX {
        // The address this bump would have without the off-curve check.
        let address = Address::new_from_array(
            solana_sha256_hasher::hashv(&[
                TYPED_SIGNER_SEED,
                &[SignatureScheme::MlDsa44 as u8],
                public_key_hash.as_ref(),
                &[bump],
                solana_sdk_ids::system_program::ID.as_ref(),
                b"ProgramDerivedAddress",
            ])
            .to_bytes(),
        );
        if !address.is_on_curve() {
            assert_eq!(
                derive_address(SignatureScheme::MlDsa44, bump, &public_key),
                Some(address),
                "bump {bump}"
            );
            continue;
        }
        on_curve = true;
        let signature = signing_key
            .sign_deterministic(message, address.as_ref())
            .unwrap();
        // The signature is valid ML-DSA for that context, so only the
        // off-curve check rejects it.
        assert!(signing_key.verifying_key().verify_with_context(
            message,
            address.as_ref(),
            &signature
        ));
        assert!(
            !verify_at(bump, &address, &public_key, message, &signature.encode()),
            "bump {bump}"
        );
    }
    assert!(on_curve);
}
