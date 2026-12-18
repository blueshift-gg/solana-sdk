# ML-DSA-44 test vectors

## `ml_dsa_44_typed.txt`

Typed signatures (SIMD-0759, scheme `0x01`) for addresses derived under the
System Program. Each signature is pure ML-DSA.Sign (FIPS 204, Algorithm 2) with
the 32-byte signer address as the context string, made with hedged signing by
the [fips204](https://crates.io/crates/fips204) crate (0.4.6), an
implementation independent of the `ml-dsa` dependency. Before writing, every
case was checked against `TypedSignature::verify`, `ml-dsa` 0.1.3 and
`fips204`.

Keys are `ML-DSA.KeyGen_internal(SHA-256("solana-typed-signature ml-dsa-44 kat" || i))`
with `i` as one byte; the test derives the public key from the seed. Messages
are random bytes from ChaCha20 seeded with `0x7970_6564_6b61_7400`, except the
bump cases, which sign `b"typed signer"`. To regenerate a case, sign with
`fips204::ml_dsa_44::PrivateKey::try_sign_with_rng(rng, message, address)`;
signing is randomized, so the signature bytes change but the keys, addresses,
messages and expected results stay the same.

Each invalid case is a valid signature in the mode its comment names, so only
the typed path's rules reject it: a signature for one bump presented with
another, the same message signed with another context (`[]`, another key's
address), the address prepended to the message with an empty context, or
HashML-DSA (SHA2-256) with the address context. One valid case is
`ML-DSA.Sign_internal` over `0x00 || 0x20 || address || message`, which equals
pure ML-DSA with the address context and must verify.

## `ml_dsa_44_kat.txt`

Edge cases from C2SP Wycheproof
[`testvectors_v1/mldsa_44_verify_test.json`](https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/mldsa_44_verify_test.json)
at `cb2308fa39a7451e03405ef4796d62dc9924d82d` (Apache-2.0): valid signatures at
hint and norm bounds and malformed hint encodings, all with an empty context.
Length and bit-flip cases are left out; the tests build those themselves.
Each case keeps the upstream `tcId` in its id and the upstream comment on the
line above it.
