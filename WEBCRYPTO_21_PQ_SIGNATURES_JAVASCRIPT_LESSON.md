# Lesson 21. ML-DSA and SLH-DSA

[All lessons](README.md#lessons) · previous: [20. ML-KEM and the hybrid KEMs](WEBCRYPTO_20_PQ_MLKEM_JAVASCRIPT_LESSON.md) · next: [22. supports() and getPublicKey()](WEBCRYPTO_22_API_SUPPORTS_JAVASCRIPT_LESSON.md)

Two post-quantum signature schemes with opposite trade-offs. ML-DSA (FIPS 204, from Dilithium) is a lattice scheme like ML-KEM: fast, with signatures of 2.4–4.6 KB. SLH-DSA (FIPS 205, from SPHINCS+) is built from hash functions only: the most conservative assumption in cryptography, paid for with signatures of 8–50 KB and signing times in seconds. Both use the key factory of lesson 20, and both reuse almost everything the series has built: SHAKE (lesson 07), SHA-2 with midstates (lesson 06), HMAC and MGF1 (lessons 08, 17).

## Goal

- `crypto/subtle/ml-dsa.js`: the three parameter sets, NTT mod q = 8380417, key generation from a 32-byte seed, hedged signing with rejection, verification;
- `crypto/subtle/slh-dsa.js`: the twelve parameter sets (SHA2 and SHAKE × 128/192/256 × s/f), WOTS+, XMSS, the hypertree, FORS;
- `sign` and `verify` with the draft's `ContextParams`.

## API design

### A context string

Both take `{ name, context }` with an optional context of up to 255 bytes (FIPS 204/205 "pure" mode): a signature made under one context does not verify under another, so one key can serve several protocols without cross-protocol forgeries. Longer contexts cannot be encoded: `OperationError`. The draft defines the check for `sign`; for SLH-DSA's `verify` it defines none, and this library rejects there too, because such a context cannot be encoded into the signed message at all (a comment in `slh-dsa.js` records the reasoning).

### Hedged, not deterministic

FIPS 204 and 205 allow a deterministic variant and recommend the **hedged** one: fresh randomness mixed with the private key. Unlike ECDSA (lesson 18), a weak random source does not leak the key here: the randomness is hashed together with the secret, so the worst case is a deterministic signature. So this library uses the hedged variant with its own generator (lesson 04). Consequence for testing: signatures differ from native ones, and the tests cross-verify.

### Keys

| | ML-DSA | SLH-DSA |
|---|---|---|
| Private key format | `raw-seed` (ξ, 32 bytes); PKCS#8 "seed" written, "seed" and "both" read | `raw-private`: SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root (4n bytes); PKCS#8 holds these bytes |
| Public key | `raw-public` (1312/1952/2592 bytes), `spki` | `raw-public`: PK.seed ‖ PK.root (2n bytes), `spki` |
| JWK | `kty: 'AKP'`, `alg: 'ML-DSA-65'`, `pub`, `priv` | the same with the SLH-DSA name |
| OIDs | `2.16.840.1.101.3.4.3.17/18/19` | `.20`–`.25` SHA2, `.26`–`.31` SHAKE |

Usages: `sign` for private keys, `verify` for public ones, as for every signature algorithm.

## The minimum of the algorithms

**ML-DSA** (FIPS 204):

- Ring mod q = 8380417, degree 256; matrices k×l (4×4, 6×5, 8×7) expanded from a seed ρ with SHAKE128.
- Key generation from ξ: (ρ, ρ′, K) = SHAKE256(ξ ‖ k ‖ l); secrets s₁, s₂ with small coefficients; t = A·s₁ + s₂, split into high bits t₁ (public) and low bits t₀ (`Power2Round`).
- Signing is **Fiat–Shamir with aborts**: pick a masking vector y, compute w = A·y, take its high bits w₁, hash the message and w₁ into a challenge c with τ coefficients ±1 (`SampleInBall`), z = y + c·s₁. If z or the low bits are too large (they would leak s₁), **reject and try again** with a new y. On average 4–5 tries. Hints h let the verifier recompute w₁ from t₁ alone.
- Verification: recompute w₁ from z, c, t₁ and h; check the challenge and the norm bounds.

**SLH-DSA** (FIPS 205), a stateless hash-based signature:

- **WOTS+**: a one-time signature from hash chains: sign a digit d by publishing the d-th hash in a chain.
- **XMSS**: a Merkle tree of 2^h′ WOTS+ keys; a signature is one WOTS+ signature plus the authentication path.
- **The hypertree**: d layers of XMSS trees, each signing the root of the one below.
- **FORS**: a few-time signature at the bottom, signing the message digest, selected by part of the digest.
- Parameter sets trade size against speed: "s" (small) sets have fewer, taller trees; "f" (fast) sets more, shorter ones. Hash: SHA2 (SHA-256, and SHA-512 for the 192/256 levels) or SHAKE256, with a 32-byte address in every call for domain separation.

## Build it

### ML-DSA: Float64Array is enough

q ≈ 2²³, so a product of two coefficients is below 2⁴⁶, exact in a double. Polynomials are `Float64Array(256)` and the NTT is lesson 20's with ζ = 1753 and 256 entries (a "complete" NTT this time). Everything else is FIPS 204's algorithms in order: `expandA`, `rejBounded`, `sampleInBall`, `power2round`, `decompose`, `useHint`, the packing functions.

The rejection loop needs care in two places: the counter that derives each new y must advance by l per attempt, and every check (z's norm, the low bits, the hint count) must run before a signature is returned. A missing check does not produce wrong signatures; it produces signatures that leak the key. Native verification would accept them. Only reading FIPS 204 against the code catches that, so read `signInternal` against Algorithm 7 line by line.

Measured: ML-DSA-65 signs in about 10 ms and verifies in 1.4 ms. Signing decodes the private key and expands A on every call; caching both in the key material is the documented next step.

### SLH-DSA: a hash-call machine

An SLH-DSA signature is hundreds of thousands to millions of small hash calls with a 32-byte address. Two techniques from earlier lessons decide its speed:

```js
// every SHA-256 call starts with PK.seed padded to one 64-byte block: hash that block once
const mid = midstate(block), …;
… sha256(concat(compressedAddress, message), mid) …
```

**The midstate** (lesson 06): the first 64-byte block of every call is the same (the public seed padded), so its compression runs once per key, and every later call compresses only its own data. **The unrolled Keccak** (lesson 07) does the same job for the SHAKE sets by being fast per call.

Tree indices go up to 64 bits (h = 68 for 256f); they are kept as pairs `[high, low]` of 32-bit numbers, the same way as every 64-bit value in this series.

One bug to learn from: the SHAKE variant was first detected as `name[2] === 'A'`, true for both "SHA2" and "SHAKE". SHA2 sets then ran with SHAKE, produced valid-looking keys, and did not match native. Compare whole prefixes ([PITFALLS_RND.md](PITFALLS_RND.md#names-and-parameters)).

Measured: SLH-DSA-SHA2-128f signs in about 170 ms, 128s in about 3.4 s; SHAKE sets are about 1.6× slower than SHA2.

## Test it

`test/modern.test.mjs mldsa`, against Node's native ML-DSA:

- random seeds imported on both sides: the public key (`getPublicKey` → `raw-public`), the `pkcs8`, the JWK must be equal;
- signatures: this library signs → native verifies, native signs → this library verifies, with no context, an empty one and contexts of up to about 200 bytes;
- a flipped bit in a signature, the last byte (the hints) changed, another message, another context, a short signature: all compared with native;
- PKCS#8 "both" and a tampered "both", `spki`, JWK members, every malformed format; `SubtleCrypto.supports()` for the parameter sets and contexts.

`test/modern.test.mjs slhdsa` (slow, about 3.5 minutes for the twelve sets), against Node's native `sign`/`verify` for SLH-DSA:

- keys generated natively: `pkcs8`, `spki`, `raw-private`, `raw-public` round trips byte for byte; `getPublicKey`;
- `keyGen` from the native key's seeds reproduces the native private key exactly;
- native signatures verified here, signatures made here verified natively, with and without contexts; a flipped bit, another context, a short signature;
- JWK and malformed inputs.

```
node test/run.mjs modern:mldsa
node test/run.mjs modern:slhdsa      # slow
```

## Saves time

- **Run the fast parameter sets while developing.** SLH-DSA 128f signs in 170 ms, 128s in 3.4 s; once the "f" sets match native, the "s" sets differ only in numbers.
- **Check `keyGen` before signing.** For SLH-DSA, recomputing the public root from native seeds tests every tree function (WOTS+, XMSS, addresses, the hash suite) without the signing loop.
- **Cross-verify hedged signatures**, and add one deterministic check of your own if the API exposes it.

## Pitfalls

- **ML-DSA's centred representatives**: some steps need coefficients in (−q/2, q/2], others in [0, q). Mixing them up passes most tests and fails norm checks rarely.
- **SLH-DSA's address layout differs between SHA2 and SHAKE**: SHA2 uses a 22-byte compressed address, SHAKE the full 32 bytes.
- **"s" and "f" are not "secure" and "fast"**: both are equally secure; "s" means small signatures.

## Done when

- `node test/run.mjs modern:mldsa modern:slhdsa` passes;
- an ML-DSA-65 signature made here with a context verifies natively, and fails natively with another context.
