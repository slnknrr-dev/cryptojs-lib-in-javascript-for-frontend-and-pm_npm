# Lesson 19. Edwards and Montgomery curves

[All lessons](README.md#lessons) · previous: [18. NIST curves: ECDSA and ECDH](WEBCRYPTO_18_EC_NIST_JAVASCRIPT_LESSON.md) · next: [20. ML-KEM and the hybrid KEMs](WEBCRYPTO_20_PQ_MLKEM_JAVASCRIPT_LESSON.md)

Ed25519 and X25519 (and their larger siblings Ed448 and X448) were designed after the NIST curves with one goal in mind: being hard to implement wrongly. No nonce to get wrong, no point validation to forget, complete formulas without special cases, fixed-length byte encodings. This lesson implements all four on lesson 16's numbers, and shows how much simpler "safe by design" makes the code.

## Goal

- `crypto/subtle/ed25519.js`, `ed448.js`: signatures (RFC 8032), on twisted Edwards curves in extended coordinates;
- `crypto/subtle/x25519.js`, `x448.js`: key agreement (RFC 7748), the Montgomery ladder;
- `okpKeys(…)` in `ec.js`: the key factory for the four (JWK `kty: 'OKP'`).

## API design

### Fixed-size byte strings as keys

These algorithms define their keys as byte strings, not numbers: a private key is 32 (Ed25519, X25519), 57 (Ed448) or 56 (X448) random bytes; a public key the same size. So the key material is `{ d, x }` as bytes, not big numbers, and every format is simple:

| Format | Public | Private |
|---|---|---|
| `raw` (`raw-public`) | the bytes | not allowed |
| `spki` | OID `1.3.101.112` (Ed25519), `.110` (X25519), `.113` (Ed448), `.111` (X448), **no parameters**, the bytes as BIT STRING | — |
| `pkcs8` | — | the bytes inside an OCTET STRING inside the PKCS#8 OCTET STRING |
| `jwk` | `kty: 'OKP'`, `crv`, `x` | plus `d`; `alg: 'Ed25519'` or `'EdDSA'` for the signature algorithms |

### Ed448's context

`Ed448Params { context }` (up to 255 bytes) separates signatures by purpose: a signature made with context "A" does not verify with context "B". Ed25519 in Web Crypto has no context (pure Ed25519). A context longer than 255 bytes is an `OperationError`.

### Validation: what is checked, what is not

Unlike lesson 18, an X25519 public key needs no curve check: every 32-byte string is a valid u-coordinate on the curve or its twist, and the ladder handles both. Low-order points produce an all-zero shared secret; X25519 **rejects an all-zero result** with `OperationError`, as the specification requires. Raw and SPKI imports of Ed25519 and X25519 public keys are not checked for being on the curve (as in Node): an invalid Ed25519 key simply never verifies.

## The minimum of the algorithms

**Ed25519** (RFC 8032 §5.1): the curve −x² + y² = 1 + d·x²·y² over p = 2²⁵⁵ − 19, d = −121665/121666, base point B of order L.

- Private key: 32 random bytes k. h = SHA-512(k); the scalar s is the first 32 bytes of h with bits cleared and set ("clamping"); the prefix is the last 32.
- Public key A = s·B, encoded as y (little-endian) with the parity of x in the top bit.
- Sign(M): r = SHA-512(prefix ‖ M) mod L; R = r·B; S = (r + SHA-512(R ‖ A ‖ M)·s) mod L; signature R ‖ S. Deterministic by construction: no random nonce at all.
- Verify: S < L and R, A decode as points, then S·B = R + SHA-512(R ‖ A ‖ M)·A. RFC 8032 allows the check with or without multiplying both sides by the cofactor 8; implementations differ on this for crafted signatures, so read `verify` in `ed25519.js` for the form used here.

**Ed448** (§5.2): x² + y² = 1 + d·x²·y² over p = 2⁴⁴⁸ − 2²²⁴ − 1, d = −39081; the hash is SHAKE256 with a prefix `dom4(phflag, context)` = "SigEd448" ‖ flag ‖ len(context) ‖ context; 57-byte keys and 114-byte signatures.

**X25519 / X448** (RFC 7748): the Montgomery ladder on the u-coordinate: for each bit of the clamped scalar, a combined double-and-add step on two points (x₂, z₂) and (x₃, z₃), with a conditional swap. 255 steps for X25519, 448 for X448.

## Build it

### One addition formula for everything

In extended coordinates (X, Y, Z, T) with T = XY/Z, the twisted Edwards addition is **complete**: it works for P + Q, P + P and P + 0 without special cases:

```js
function padd(p, q) {
	const a = mul(sub(p[1], p[0]), sub(q[1], q[0])), b = mul(add(p[1], p[0]), add(q[1], q[0]));
	const c = mul(mul(p[3], D2), q[3]), zz = mul(p[2], q[2]), d = add(zz, zz);
	const e = sub(b, a), f = sub(d, c), g = add(d, c), h = add(b, a);
	return [mul(e, f), mul(g, h), mul(f, g), mul(e, h)];
}
```

Compare with lesson 18, where `add` must detect P = Q and P = −P. Scalar multiplication uses the same 4-bit window as before, with `padd(R, R)` as doubling. A dedicated doubling formula would be faster; completeness is worth more here.

### Decoding a point: a square root mod p

```js
// RFC 8032, 5.1.3: recover x from y and the sign bit
const y = M(yn), y2 = mul(y, y), u = sub(y2, ONE), v = add(mul(D, y2), ONE);
const v3 = mul(mul(v, v), v), v7 = mul(mul(v3, v3), v);
let x = mul(mul(u, v3), M(bn.powmod(bn.frommont(mul(u, v7), ctx), EXP, P, ctx)));   // (u/v)^((p+3)/8)
const vx2 = mul(v, mul(x, x));
if (bn.cmp(vx2, u)) {
	if (bn.cmp(vx2, sub(bn.ZERO, u))) return null;        // not a square: not a point
	x = mul(x, SQRT_M1);                                  // the other root
}
```

p ≡ 5 mod 8 for 2²⁵⁵ − 19, so the square root needs the extra multiplication by √−1. For Ed448, p ≡ 3 mod 4 and the root is a single exponentiation.

### The constants: where a bug hid

```js
const P = bn.fromHex('7f' + 'f'.repeat(60) + 'ed');
```

The first version had `'f'.repeat(62)`: one byte too long. The base point did not decode, and nothing else explained why. The rule from [PITFALLS_RND.md](PITFALLS_RND.md#constants): check constants by a property (`bitLength(P) === 255`, `P + 19 === 2^255`), never by reading. `D`, `√−1` and the exponents are computed from P at load time, so only P and L are literals.

### The ladder

```js
for (let t = 254; t >= 0; t--) {
	const kt = bn.bit(kn, t);
	if (swap ^ kt) { /* swap (x2, z2) with (x3, z3) */ }
	swap = kt;
	const a = add(x2, z2), aa = mul(a, a), b = sub(x2, z2), bb = mul(b, b), e = sub(aa, bb);
	const c = add(x3, z3), d = sub(x3, z3), da = mul(d, a), cb = mul(c, b);
	const s1 = add(da, cb), s2 = sub(da, cb);
	x3 = mul(s1, s1);  z3 = mul(x1, mul(s2, s2));
	x2 = mul(aa, bb);  z2 = mul(e, add(aa, mul(A24, e)));
}
```

The ladder does the same arithmetic for every bit, which is what makes it constant-time in languages with constant-time conditional swaps. Here the swap is an `if`, a branch on a secret bit; for this library's threat model that is accepted and documented, but it is the one line to change (to an arithmetic masked swap on limbs) in a hardened version.

Measured: Ed25519 signing about 5 ms, Ed448 about 16 ms, X448 about 12 ms.

## Test it

- `test/ec.test.mjs` (Ed25519, X25519): native keys in every format → imported → exported byte for byte; signatures **equal to native byte for byte** (Ed25519 is deterministic, so this is possible, unlike ECDSA); native signatures verified here; a key generated here verified natively; **RFC 8032 test 1** (the empty message); X25519 shared secrets equal on both sides; **RFC 7748's Alice and Bob vectors** (public key and shared secret).
- `test/modern.test.mjs c448` (Ed448, X448): the same against Node's native Ed448 and X448, contexts of 0 to 255 bytes, a different context failing verification, a 256-byte context rejected, JWK `alg` and `crv` checks, X448 with a zero peer key rejected, about 257 checks.

```
node test/run.mjs ec modern:c448
```

## Saves time

- **Test deterministic signatures by equality with native.** Ed25519 and Ed448 signatures must match byte for byte; any difference is a bug, and the first differing byte tells whether it is R (the nonce) or S.
- **Start from RFC 8032 test 1** (empty message, fixed key): it pins clamping, hashing, encoding and the scalar multiplication in one known answer.
- **Compute derived constants at load time.** Only p and L are literals here; d, √−1 and the exponents follow, and cannot be mistyped.

## Pitfalls

- **Clamping is part of the algorithm**, not an option: three bits cleared, one set. X25519 and Ed25519 clamp differently from X448 and Ed448.
- **Encodings are little-endian**, unlike every NIST curve.
- **Ed25519's public key encodes y, with x's parity in the top bit.** Swapping x and y, or the sign convention, gives a valid-looking 32-byte string that never verifies.

## Done when

- `node test/run.mjs ec modern:c448` passes, RFC vectors included;
- Ed25519 signatures made here are byte-for-byte equal to native ones for the same key and message.
