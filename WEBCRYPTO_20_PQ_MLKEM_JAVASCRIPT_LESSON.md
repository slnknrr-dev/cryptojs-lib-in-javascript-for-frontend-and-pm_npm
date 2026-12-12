# Lesson 20. ML-KEM and the hybrid KEMs

[All lessons](README.md#lessons) · previous: [19. Edwards and Montgomery curves](WEBCRYPTO_19_EC_EDWARDS_JAVASCRIPT_LESSON.md) · next: [21. ML-DSA and SLH-DSA](WEBCRYPTO_21_PQ_SIGNATURES_JAVASCRIPT_LESSON.md)

The first post-quantum algorithm of the series, and the first that is not a variation of something Web Crypto already had. ML-KEM (FIPS 203, from Kyber) is a key encapsulation mechanism: a new kind of operation, which needs new methods, a new key format family and a new JWK key type. Then the three hybrid KEMs of the draft combine it with a classical curve. For the why and the sizes, read [POST_QUANTUM_RND.md](POST_QUANTUM_RND.md) first.

## Goal

- `crypto/subtle/ml-kem.js`: the NTT, sampling, the inner public-key encryption (K-PKE), `keyGen`, `encaps`, `decaps` with FIPS 203's input checks;
- `crypto/subtle/akp.js`: `akpKeys(…)`, the key factory for ML-KEM, ML-DSA and SLH-DSA (JWK `kty: 'AKP'`);
- `crypto/subtle/hybrid-kem.js`: MLKEM768-P256, MLKEM768-X25519, MLKEM1024-P384;
- the four methods `encapsulateKey`, `encapsulateBits`, `decapsulateKey`, `decapsulateBits`.

## API design

### The shape of a KEM in Web Crypto

A KEM is not encryption: the sender does not choose the secret. The draft's methods:

```js
// sender, with the receiver's public key
const { ciphertext, sharedKey } = await subtle.encapsulateKey('ML-KEM-768', publicKey, 'AES-GCM', false, ['encrypt']);
// receiver, with the private key
const key = await subtle.decapsulateKey('ML-KEM-768', privateKey, ciphertext, 'AES-GCM', false, ['decrypt']);
// or the raw 32-byte secrets: encapsulateBits → { ciphertext, sharedKey: ArrayBuffer }, decapsulateBits → ArrayBuffer
```

Design points worth noticing, each with its alternative:

- **Key and Bits variants**, like `deriveKey`/`deriveBits` (lesson 10): `…Key` imports the shared secret as `raw-secret` into the requested algorithm so the bytes never reach page code; `…Bits` returns them for protocols that run their own KDF.
- **A result dictionary** `{ ciphertext, sharedKey }`, not a tuple. WebIDL dictionaries convert **in lexicographic member order**, so the object comes out with `ciphertext` first. This library built it the other way round at first, and only the comparison with native (`JSON.stringify` of both) noticed ([PITFALLS_RND.md](PITFALLS_RND.md#names-and-parameters)).
- **Four new usages**: `encapsulateKey`, `encapsulateBits` (public keys), `decapsulateKey`, `decapsulateBits` (private keys).
- **The method order of steps** (`.encapsulatekey.js`): normalise the KEM for `encapsulate`, normalise the shared key algorithm for `importKey`, convert usages, check the key, encapsulate, import; **the empty-usages `SyntaxError` comes after the import**, as the draft orders it.

### Keys as seeds

An ML-KEM private key can be stored as the 64-byte seed (d ‖ z) from which everything is derived, or as the 1632- to 3168-byte expanded key. The draft's preferred form is the seed: the new `raw-seed` format, the PKCS#8 "seed" choice, and the JWK `priv` member all carry the 64 bytes. The key object keeps both: `{ pub, priv: seed, expanded }`, so the expansion runs once, at import or generation.

| Format | ML-KEM public | ML-KEM private | Hybrid |
|---|---|---|---|
| `raw-public` | the encapsulation key (800/1184/1568 bytes) | — | the concatenated public keys |
| `raw-seed` | — | 64 bytes | 32 bytes |
| `spki` / `pkcs8` | OID `2.16.840.1.101.3.4.4.1/2/3`, no parameters | PKCS#8 "seed" written; "seed" and "both" read; "expandedKey" not supported | not defined (`NotSupportedError`) |
| `jwk` | `kty: 'AKP'`, `alg: 'ML-KEM-768'`, `pub` | plus `priv` (the seed) | the same, with the hybrid's name |

`raw` is **not** accepted for these algorithms (lesson 09): the old name is ambiguous for them.

### One factory for all "AKP" algorithms

ML-KEM, ML-DSA and SLH-DSA keys share the formats above and differ in lengths, OIDs, usages and how a public key follows from the private one. `akpKeys(o)` takes those as parameters:

```js
KEYS[name] = akpKeys({
	name, oid: P.oid, use: 'enc', seeded: true,
	pub: ['encapsulateKey', 'encapsulateBits'], priv: ['decapsulateKey', 'decapsulateBits'],
	privateLength: 64, publicLength: 384 * P.k + 32,
	fromPrivate(seed) { const r = keyGen(P, seed.subarray(0, 32), seed.subarray(32, 64)); return { pub: r.ek, expanded: r.dk }; },
});
```

The same pattern as AES (lesson 12) and RSA (lesson 17): one factory per key family, plain functions out.

## The minimum of the algorithm

From FIPS 203, enough to read `ml-kem.js`:

- **Ring**: polynomials of degree < 256 with coefficients mod q = 3329. Vectors and k×k matrices of them, k = 2, 3, 4 for ML-KEM-512/768/1024.
- **NTT**: the number-theoretic transform turns polynomial multiplication into pointwise products (with q = 3329 the NTT is "incomplete": 128 pairs multiplied as degree-1 polynomials with the factors γ). Algorithms 9–12.
- **Sampling**: the matrix Â is expanded from a 32-byte seed ρ with SHAKE128 by rejection (`SampleNTT`); secrets and errors from a centred binomial distribution (`SamplePolyCBD`) with η = 2 or 3.
- **K-PKE**: keyGen t = A·s + e; encrypt u = Aᵀ·r + e₁, v = tᵀ·r + e₂ + ⌈q/2⌉·m; decrypt m ≈ compress(v − sᵀ·u). Outputs are **compressed** to d bits per coefficient (du, dv).
- **The KEM** (Fujisaki–Okamoto transform): `encaps(ek, m)` derives (K, r) = G(m ‖ H(ek)) and encrypts m with randomness r; `decaps` decrypts to m′, **re-encrypts** it, and returns K if the ciphertexts match, otherwise a pseudo-random K̄ = J(z ‖ c) ("implicit rejection"). An invalid ciphertext gives a random-looking key, never an error.
- **Input checks** (§7.2, §7.3): the encapsulation key must decode to coefficients < q (re-encoding gives the same bytes); the decapsulation key's stored hash must match; lengths must be exact. These are `OperationError`.

## Build it

### The NTT

```js
function ntt(f) {                              // Algorithm 9, in place
	let i = 1;
	for (let len = 128; len >= 2; len >>= 1) {
		for (let start = 0; start < N; start += 2 * len) {
			const z = ZETAS[i++];
			for (let j = start; j < start + len; j++) {
				const t = z * f[j + len] % Q;
				f[j + len] = mod(f[j] - t);
				f[j] = (f[j] + t) % Q;
			}
		}
	}
	return f;
}
```

All values stay below 3329² ≈ 2²³·⁴: plain JavaScript numbers, exact, no splitting. The lattice algorithms are the friendliest to JavaScript of the whole series. The ζ table (ζ = 17, bit-reversed exponents) is computed at load, not typed.

### Implicit rejection, without an early exit

```js
const m = pkeDecrypt(P, dkPke, c), kr = G(concat(m, h));
const bad = shake(256, concat(z, c), 32), c2 = pkeEncrypt(P, ek, m, kr.subarray(32));
let diff = 0;
for (let i = 0; i < c.length; i++) diff |= c[i] ^ c2[i];
return diff ? bad : kr.slice(0, 32);
```

Both candidate keys are computed every time; the comparison reads every byte. A decapsulation that returned early on a bad ciphertext would tell an attacker which ciphertexts are valid, and that is enough to break the scheme (the reason FO exists).

### Where the checks run

The draft puts the encapsulation key check (§7.2) in `encapsulate`, **not** in `importKey`: importing an invalid public key succeeds, using it fails with `OperationError`. Node checks at import (`DataError`). This library follows the draft, and the test lists it as a known difference.

### The hybrids

`hybrid-kem.js` implements the "CG" construction of the CFRG hybrid KEM drafts: one 32-byte seed expands (SHAKE256) into an ML-KEM seed and a curve scalar; encapsulation runs ML-KEM and an ephemeral Diffie-Hellman on the curve; the shared secret is SHA3-256 over both shared secrets, the curve ciphertext and public key, and a label. The curve operations reuse lessons 18 (P-256, P-384) and 19 (X25519). The private key is only the 32-byte seed, so there is no `spki`/`pkcs8` (the drafts define none yet).

## Test it

`test/modern.test.mjs mlkem` against Node's native ML-KEM:

- for each parameter set, random seeds imported as `raw-seed` on both sides → the public key (`getPublicKey`, `raw-public`), the `pkcs8`, the JWK must be equal;
- native encapsulates → this library decapsulates to the same secret, and the reverse;
- PKCS#8 "both" (seed and expanded key) imported, and a tampered "both" rejected; `spki` round trip;
- every malformed input compared with native: a seed of 63 bytes, a public key of the wrong length, a ciphertext of the wrong length, the `raw` and `raw-private` formats, an SPKI of another parameter set, wrong usages;
- the known differences (`OURS` at the top of the file): an invalid public key imports here and fails in `encapsulate`; export of a key as the wrong type is `InvalidAccessError`; JWK of ML-KEM keys (the draft has it, Node does not).

`test/modern.test.mjs hybrid`: **the test vectors of the concrete hybrid KEM draft's appendix** for all three hybrids (from the seed: the public key, the ciphertext, the shared secret), plus format and error cases (no `spki`, no `pkcs8`, a seed of 64 bytes, a short public key, a tampered curve element).

```
node test/run.mjs modern:mlkem modern:hybrid
```

Measured: ML-KEM-768 encapsulation 0.5 ms, decapsulation 0.3 ms: faster than any curve operation in this library.

## Saves time

- **Import by seed on both sides and compare everything derived.** One random 64-byte seed checks key generation, encoding, the SPKI, the PKCS#8 and the JWK against native in one go.
- **Test decapsulation of a corrupted ciphertext.** It must return a key (not throw), different from the real one, and equal to native's for the same corruption: that checks implicit rejection exactly.
- **Compare result objects with their key order** when the API returns dictionaries.

## Pitfalls

- **Coefficients after subtraction can be negative** in JavaScript's `%`: `mod()` adds q back. Every reduction after a subtraction needs it.
- **Compression rounds**: ⌈(2^d / q)·x⌋ mod 2^d with round-half-up; an off-by-one in rounding gives decryption failures with a small probability, the hardest kind of bug to see. Comparing ciphertexts with native for the same randomness catches it.
- **The seed is d ‖ z**, 32 bytes each, in that order; swapping them still produces working keys, just not the ones native derives.

## Done when

- `node test/run.mjs modern:mlkem modern:hybrid` passes, draft vectors included;
- a ciphertext from native `encapsulateBits('ML-KEM-768', …)` decapsulates here to the same 32 bytes.
