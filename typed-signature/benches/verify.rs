// Run with `cargo bench -p solana-typed-signature --features verify --bench verify`.
//
// Compares the cost of verifying one typed signature per scheme. The SIMD-0759
// cost model charges every typed signature the same as an Ed25519 signature,
// so ML-DSA-44 verification should cost about the same or less.
//
// `ml_dsa_44_rustcrypto` is the previous verifier, the RustCrypto `ml-dsa`
// crate, kept as a baseline: it is timed over the same address derivation
// check and signing context as `TypedSignature::verify`.

use {
    criterion::{criterion_group, criterion_main, Criterion},
    ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, Signature, VerifyingKey},
    solana_keypair::Keypair,
    solana_signer::Signer,
    solana_typed_signature::{
        derive_address, find_address, SignatureScheme, TypedSignature, TypedSignatures,
        ML_DSA_44_PUBLIC_KEY_BYTES, ML_DSA_44_SIGNATURE_BYTES,
    },
    std::hint::black_box,
};

const MESSAGE: [u8; 256] = [0x5a; 256];

fn verify(c: &mut Criterion) {
    let ed25519 = Keypair::new();
    let ed25519_address = ed25519.pubkey();
    let ed25519_signature = ed25519.sign_message(&MESSAGE);
    let ed25519_typed = TypedSignature::from(&ed25519_signature);
    assert!(ed25519_typed.verify(&ed25519_address, &MESSAGE));

    let signing_key = ExpandedSigningKey::<MlDsa44>::from_seed(&[7; 32].into());
    let public_key: [u8; ML_DSA_44_PUBLIC_KEY_BYTES] = signing_key.verifying_key().encode().into();
    let (address, bump) = find_address(SignatureScheme::MlDsa44, &public_key).unwrap();
    // ML-DSA.Sign (FIPS 204, Algorithm 2) with the address as the context:
    // M' = 0x00 || len(ctx) || ctx || M.
    let context = address.as_ref();
    let signature: [u8; ML_DSA_44_SIGNATURE_BYTES] = signing_key
        .sign_internal(
            &[&[0, context.len() as u8], context, &MESSAGE],
            &[9; 32].into(),
        )
        .encode()
        .into();
    let mut ml_dsa_signatures = TypedSignatures::new();
    ml_dsa_signatures
        .push_parts(SignatureScheme::MlDsa44, bump, &public_key, &signature)
        .unwrap();
    let ml_dsa_typed = ml_dsa_signatures.first().unwrap();
    assert!(ml_dsa_typed.verify(&address, &MESSAGE));

    let mut group = c.benchmark_group("typed_signature_verify");
    group.bench_function("ed25519", |b| {
        b.iter(|| black_box(ed25519_typed).verify(black_box(&ed25519_address), &MESSAGE))
    });
    group.bench_function("ml_dsa_44", |b| {
        b.iter(|| black_box(ml_dsa_typed).verify(black_box(&address), &MESSAGE))
    });
    group.bench_function("ml_dsa_44_rustcrypto", |b| {
        b.iter(|| {
            let typed = black_box(ml_dsa_typed);
            let address = black_box(&address);
            derive_address(typed.scheme(), typed.bump(), typed.public_key()).as_ref()
                == Some(address)
                && match (
                    EncodedVerifyingKey::<MlDsa44>::try_from(typed.public_key()),
                    Signature::<MlDsa44>::try_from(typed.signature()),
                ) {
                    (Ok(public_key), Ok(signature)) => VerifyingKey::<MlDsa44>::decode(&public_key)
                        .verify_with_context(&MESSAGE, address.as_ref(), &signature),
                    _ => false,
                }
        })
    });
    group.bench_function("ml_dsa_44_derive_address", |b| {
        b.iter(|| {
            let typed = black_box(ml_dsa_typed);
            derive_address(typed.scheme(), typed.bump(), typed.public_key())
        })
    });
    group.finish();
}

criterion_group!(benches, verify);
criterion_main!(benches);
