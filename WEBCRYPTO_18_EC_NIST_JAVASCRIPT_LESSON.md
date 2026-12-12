# Lesson 18. NIST curves: ECDSA and ECDH

[All lessons](README.md#lessons) · previous: [17. RSA](WEBCRYPTO_17_RSA_OAEP_PSS_JAVASCRIPT_LESSON.md) · next: [19. Edwards and Montgomery curves](WEBCRYPTO_19_EC_EDWARDS_JAVASCRIPT_LESSON.md)

Elliptic-curve cryptography gives RSA's security with keys ten times smaller. Web Crypto has the NIST curves P-256, P-384 and P-521 for signatures (ECDSA) and key agreement (ECDH). This lesson builds the curve arithmetic on lesson 16's Montgomery numbers, the key formats on lesson 15's DER, and makes one decision that protects users from a broken random generator.

## Goal

- `crypto/subtle/ec.js`: curves, point doubling, addition and scalar multiplication in Jacobian coordinates, point encoding and decoding with validation, and `keys(…)`, the key factory for ECDSA and ECDH (plus `okpKeys` for lesson 19);
- `ecdsa.js`: deterministic signatures (RFC 6979) and verification;
- `ecdh.js`: `deriveBits`.

## API design

### Deterministic ECDSA nonces

ECDSA needs a fresh secret number k per signature. If k is ever predictable, or reused for two messages, the private key falls out of two signatures with simple algebra (the PlayStation 3 signing key was lost this way in 2010). Lesson 04 built a generator that is not cryptographically secure. So:

| Option | Consequence here |
|---|---|
| k from `getRandomValues` (what browsers do) | the private key is only as safe as the LCG: anyone who predicts the generator recovers the key from one signature |
| **k from RFC 6979** (chosen): HMAC-DRBG seeded with the private key and the message hash | k is unpredictable without the private key, and never repeats for different messages; signatures do not depend on the generator at all |

Deterministic signatures are ordinary ECDSA signatures: every verifier accepts them. The visible difference is that signing the same message twice gives the same signature, where browsers give different ones. The tests account for it (they cross-verify instead of comparing bytes).

### Validate every point you are given

An ECDH public key that is not on the curve (an "invalid curve attack") or a point at infinity can leak the private key through the shared secret. So `decodePoint` checks y² = x³ − 3x + b and coordinate ranges for every imported key, and raw, SPKI and JWK all go through it. Native engines do the same; the test feeds off-curve points to both.

### Public ECDH keys have no usages

An ECDH public key is used only as the `public` member of another key's `deriveBits` call. It has no operation of its own, so its usages must be empty; asking for `deriveBits` on a public key is a `SyntaxError`. The factory call says so: `keys('ECDH', 'enc', null, [], ['deriveKey', 'deriveBits'])`.

## The minimum of the algorithms

**The curves** (SEC 2, FIPS 186-4): y² = x³ − 3x + b over the prime field p, a base point G of prime order n. Each curve is five hex constants: p, b, n, Gx, Gy.

**Point arithmetic** in **Jacobian coordinates** (X, Y, Z) for affine (X/Z², Y/Z³): addition and doubling without field inversions; one inversion at the end to return to affine. Formulas: the "dbl-2001-b" doubling and "add-2007-bl" addition from the Explicit-Formulas Database, specialised for a = −3.

**ECDSA** (FIPS 186-4): z = the leftmost bits of H(m); R = k·G, r = R.x mod n, s = k⁻¹(z + r·d) mod n; verification checks (u₁·G + u₂·Q).x mod n = r with w = s⁻¹, u₁ = z·w, u₂ = r·w. The signature format in Web Crypto is **raw r ‖ s**, each the size of n: not the DER `SEQUENCE { r, s }` that OpenSSL and X.509 use.

**ECDH**: the shared secret is the x coordinate of d·Q.

## Build it

### Curves from five constants

```js
function curve(name, oid, p, b, n, gx, gy) {
	const P = bn.fromHex(p), ctx = bn.mont(P), N = bn.fromHex(n);
	const C = { name, oid, p: P, ctx, n: N, size: (bn.bitLength(P) + 7) >>> 3, nbits: bn.bitLength(N), nsize: …,
		one: bn.tomont(bn.ONE, ctx), b: bn.tomont(bn.fromHex(b), ctx),
		sqrtExp: bn.shr(bn.add(P, bn.ONE), 2) };      // (p + 1) / 4: p ≡ 3 mod 4 for all three curves
	C.G = [bn.tomont(bn.fromHex(gx), ctx), bn.tomont(bn.fromHex(gy), ctx), C.one];
	return C;
}
```

Field elements stay in Montgomery form inside point arithmetic, so every multiplication is a `montmul` (lesson 16), and conversion happens only at the edges. The constants are checked, as lesson 06 recommends, by a property rather than by eye: the tests import native keys and check d·G against the stored public point, which fails for any wrong digit of p, b, n or G.

### Doubling with a = −3

```js
const delta = mul(z, z), gamma = mul(y, y), beta = mul(x, gamma);
const t = mul(sub(x, delta), add(x, delta)), alpha = add(add(t, t), t);    // 3(x − z²)(x + z²)
```

a = −3 turns 3x² + a·z⁴ into 3(x − z²)(x + z²): one multiplication instead of three. That is why NIST chose a = −3.

### Scalar multiplication: the same window as `powmod`

```js
export function multiply(C, k, P) {
	const tbl = [[C.one, C.one, bn.ZERO], P];
	for (let i = 2; i < 16; i++) tbl[i] = add(C, tbl[i - 1], P);
	let R = tbl[0];
	for (let i = ((bn.bitLength(k) + 3) >>> 2) - 1; i >= 0; i--) {
		R = double(C, double(C, double(C, double(C, R))));
		const w = (k[i >>> 3] >>> ((i & 7) << 2)) & 15;
		if (w) R = add(C, R, tbl[w]);
	}
	return R;
}
```

The structure of lesson 16's exponentiation with "square" → "double" and "multiply" → "add". Measured: ECDSA P-256 signing about 8 ms, P-521 key generation about 50 ms. Not constant-time: the table index depends on the scalar.

### RFC 6979

```js
let V = new Uint8Array(hl).fill(1), K = new Uint8Array(hl);
K = hmac(name, K, concat(V, [0], x, h)); V = hmac(name, K, V);
K = hmac(name, K, concat(V, [1], x, h)); V = hmac(name, K, V);
for (;;) {
	let T = new Uint8Array(0);
	while (T.length < len) { V = hmac(name, K, V); T = concat(T, V); }
	const kn = bits2int(C, T.subarray(0, len));
	if (kn is in [1, n−1] and r ≠ 0 and s ≠ 0) return r ‖ s;
	K = hmac(name, K, concat(V, [0])); V = hmac(name, K, V);
}
```

x is the private key, h the hash reduced mod n, both as fixed-length bytes. `bits2int` takes the leftmost `nbits` bits: for P-521 with SHA-512 that is all 512 bits, for P-256 with SHA-512 the first 256.

### Key formats

| Format | Public key | Private key |
|---|---|---|
| `raw` | the point, uncompressed `04 ‖ X ‖ Y` (compressed `02`/`03 ‖ X` accepted on import) | not allowed (`InvalidAccessError` on export) |
| `spki` | OID `1.2.840.10045.2.1` with the curve OID, the point as BIT STRING | — |
| `pkcs8` | — | `ECPrivateKey { version 1, d, [1] publicKey }` inside, written the way Node writes it (without the optional `[0]` curve parameters) so exports match byte for byte |
| `jwk` | `kty: 'EC'`, `crv`, `x`, `y` | plus `d`; `alg` `ES256`/`ES384`/`ES512` for ECDSA, none for ECDH |

On import of a private key the module checks that the stored public point equals d·G (`DataError` otherwise). JWK coordinates must have exactly the field size in bytes.

## Test it

`test/ec.test.mjs`:

- for each curve and both algorithms: native keys exported in every format → imported here → exported again, byte for byte;
- ECDSA: native signatures verified here and this library's verified natively, with every hash and several message lengths; a tampered signature; signing the same message twice gives the same signature (the determinism of RFC 6979). RFC 6979's appendix has known-answer vectors for exactly these curves; adding them would pin k itself, not only the validity of the signatures, and is a good exercise;
- ECDH: shared secrets derived on both sides from swapped key pairs must be equal; `length` null, shorter, longer than the secret;
- point validation: an off-curve point (one bit flipped in y), a point of another curve, an RSA SPKI imported as EC, all compared with native;
- Ed25519 and X25519 (lesson 19) in the same file.

```
node test/run.mjs ec
```

## Saves time

- **Use the Explicit-Formulas Database formulas verbatim**, with their names in a comment. Point formulas are where "small simplifications" break the edge cases (doubling via addition, P + (−P)).
- **Cross-verify randomized or deterministic-but-different signatures.** Byte equality with native ECDSA is impossible (browsers use random k); verification in both directions is the test.
- **Check curve constants through key import**, not by reading hex: a native key whose d·G matches the stored point proves p, b, n, G and the arithmetic in one go.

## Pitfalls

- **Web Crypto's ECDSA signature is r ‖ s, not DER.** Converting to DER is the caller's job when talking to OpenSSL or X.509 code.
- **`add(P, P)` must fall back to doubling**, and `add(P, −P)` must give infinity: the formula divides by zero otherwise (`h = 0`).
- **P-521 is 521 bits, not 512.** Its scalars are 66 bytes, its field elements too, and its top byte has only one significant bit. Every "size" must come from the curve, never from a constant.

## Done when

- `node test/run.mjs ec` passes (the Ed25519/X25519 cases after lesson 19);
- for each curve, an ECDSA signature made here verifies natively, and an ECDH secret derived here equals the native one.
