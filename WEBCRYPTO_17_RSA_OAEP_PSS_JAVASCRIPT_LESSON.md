# Lesson 17. RSA

[All lessons](README.md#lessons) · previous: [16. Big numbers without BigInt](WEBCRYPTO_16_BIGNUM_MONTGOMERY_JAVASCRIPT_LESSON.md) · next: [18. NIST curves: ECDSA and ECDH](WEBCRYPTO_18_EC_NIST_JAVASCRIPT_LESSON.md)

Three Web Crypto algorithms share one RSA core: RSASSA-PKCS1-v1_5 and RSA-PSS (signatures), RSA-OAEP (encryption). This lesson builds the core on lesson 16's numbers and lesson 15's DER, then the three paddings, which are where RSA's security actually lives.

## Goal

- `crypto/subtle/rsa.js`: prime generation, `generate(bits, e)`, `publicOp`, `privateOp` (CRT, checked), `mgf1`, the key formats (`spki`, `pkcs8`, `jwk`), and `keys(…)`, the factory of key operations for the three algorithms;
- `rsa-oaep.js`, `rsa-pss.js`, `rsassa-pkcs1-v1_5.js`: the paddings.

## API design

### The hash belongs to the key

In Web Crypto an RSA key is generated or imported **with a hash**: `{ name: 'RSA-PSS', modulusLength: 2048, publicExponent: [1, 0, 1], hash: 'SHA-256' }`. Signing then takes only `{ name, saltLength }`. Binding the hash to the key prevents a whole class of attacks where a signature made with one hash is verified with another. The cost: the same RSA key pair cannot be used with two hashes without importing it twice. That is intended.

The same factory as AES (lesson 12) builds the key operations of all three algorithms; each passes its usages and its JWK `alg` names (`RS256`, `PS256`, `RSA-OAEP-256`, …):

```js
const k = keys('RSA-PSS', 'sig', h => JWK[h], ['verify'], ['sign']);
```

### Which parameters to accept

| Parameter | Here | Others |
|---|---|---|
| `modulusLength` | 512 to 16384 bits (`OperationError` outside) | Node: below 512 is an `OperationError` too |
| `publicExponent` | any odd number ≥ 3 | Chromium: only 3 and 65537 |
| multi-prime keys (more than two primes) | `DataError` on import | rare in practice |

Accepting any odd exponent is the specification's position, and it matters for importing existing keys; generating with 65537 is the only sensible choice.

### The private operation checks itself

```js
export function privateOp(k, x) {
	const m1 = bn.powmod(bn.mod(x, k.p), k.dp, k.p);
	const m2 = bn.powmod(bn.mod(x, k.q), k.dq, k.q);
	const h = bn.mulmod(k.qi, bn.submod(m1, bn.mod(m2, k.p), k.p), k.p);
	const m = bn.add(m2, bn.mul(h, k.q));
	if (bn.cmp(publicOp(k, m), x)) throw error('OperationError', 'RSA: private key operation failed');
	return m;
}
```

The CRT (Chinese remainder theorem) form computes with p and q separately, about four times faster than x^d mod n. Its known danger: a single fault in one half (a hardware glitch, a corrupted key) produces a signature from which the private key can be factored (the Bellcore attack). Verifying the result with the public exponent costs one extra exponentiation with e = 65537, a few percent of the total, and turns such a fault into an error instead of a leaked key.

## The minimum of the algorithms

**Keys** (RFC 8017): n = p·q, e public, d = e⁻¹ mod λ(n), and for CRT dp = d mod (p−1), dq = d mod (q−1), qi = q⁻¹ mod p.

**Key generation**: random odd candidates of half the bits each, with the two top bits set so that p·q has exactly `modulusLength` bits; trial division by small primes; Miller–Rabin with the number of rounds of FIPS 186-4 table C.3 for a 2⁻¹⁰⁰ error (4 rounds at 1536 bits and up); gcd(e, p−1) = 1.

**Paddings** (RFC 8017), the part that makes "textbook RSA" safe:

| Algorithm | Encoding |
|---|---|
| RSASSA-PKCS1-v1_5 | EM = `00 01 FF…FF 00` ‖ DigestInfo(hash OID, H(m)): deterministic |
| RSA-PSS | EM = maskedDB ‖ H′ ‖ `BC`, with H′ = H(0⁸ ‖ H(m) ‖ salt) and DB = PS ‖ `01` ‖ salt masked by MGF1(H′): randomized |
| RSA-OAEP | EM = `00` ‖ maskedSeed ‖ maskedDB, DB = H(label) ‖ PS ‖ `01` ‖ M, two MGF1 masks: randomized encryption |

MGF1 is a counter-mode hash: H(seed ‖ 0) ‖ H(seed ‖ 1) ‖ … truncated.

## Build it

### Prime candidates and the sieve

```js
const SMALL = [];                                   // odd primes below 8000, computed at load
for (let i = 3; i < 8000; i += 2) { /* trial division by the ones found so far */ }

function probablePrime(c) {
	for (const p of SMALL) if (bn.modInt(c, p) === 0) return false;   // cheap rejection first
	// Miller–Rabin: c − 1 = d · 2^s, random bases, one Montgomery context reused for every round
}
```

`modInt` reduces a big number by a small one with doubles (`(r * 2^32 + limb) % n` stays exact for n < 2²¹). Trial division rejects about 90% of candidates before any exponentiation. One `mont(c)` context per candidate is shared by all Miller–Rabin rounds.

Measured: about 2 s for a 2048-bit key, with a large spread, because each failed candidate is a fresh random number. An incremental search (add 2 until prime, with a sieve over a window) would be several times faster; it is the documented next step ([PITFALLS_RND.md](PITFALLS_RND.md#speed)).

### PSS: verify without branches on the hash

`verify` returns `false` at the first structural mismatch (wrong length, wrong trailer byte `BC`, non-zero padding), but compares the final hash with an OR-accumulate, as HMAC does (lesson 08). A signature that is the right size but numerically ≥ n is `false`, not an exception.

### OAEP: one error for every failure

RSA-OAEP decryption can fail in several places: the leading byte, the label hash, the `01` separator. If those failures are distinguishable (by message or by timing), an attacker can decrypt ciphertexts by asking the server about crafted ones (Manger's attack). The module reports every decoding failure as the same `OperationError`.

### Keys as DER and JWK

`spki` wraps `RSAPublicKey ::= SEQUENCE { n INTEGER, e INTEGER }` with the OID `1.2.840.113549.1.1.1` and a NULL parameter; `pkcs8` wraps `RSAPrivateKey` (version 0, n, e, d, p, q, dp, dq, qi). JWK has the same eight numbers as base64url members. On import, the module checks that the values are consistent and the import of a public key as `pkcs8` (or the reverse) is a `DataError`. On export, a private key cannot be exported as `spki` and a public one as `pkcs8`: `InvalidAccessError` (the specification; Node says `NotSupportedError`).

`getPublicKey(privateKey, usages)` (from the draft, lesson 22) returns `{ n, e }` as a new public key.

## Test it

`test/rsa.test.mjs` (slow: it generates keys):

- key generation for 1024, 2048 and 1025 bits (an odd size), with the timing printed; the generated key is exported, imported natively, and native signatures with it equal this library's; a key with e = 3 and the split of usages between the public and the private key;
- **every format, byte for byte**: native 1024- and 2048-bit keys of all three algorithms and all four hashes exported as `spki`, `pkcs8`, `jwk` → imported here → exported → identical, and `key.algorithm` identical;
- cross operations: native signs → verified here and the reverse, for PKCS1-v1_5 and PSS; PSS with salt lengths 0, 20 and the maximum for the key, and a wrong salt length; native OAEP ciphertexts decrypted here and the reverse, with and without a label; a tampered ciphertext and a tampered signature;
- PKCS1-v1_5 signatures are deterministic, so they must be equal to native byte for byte;
- an AES key wrapped as JWK with RSA-OAEP here and unwrapped natively;
- errors compared with native: wrong key types, garbage ciphertexts, too-large salts, a public key as `pkcs8`, the OID of another algorithm, empty usages;
- the deliberate difference: an SPKI with a trailing byte is a `DataError`.

`test/sha3-hash.test.mjs` adds RSA with SHA-3 hashes, including the DigestInfo OIDs for SHA3-256/384/512 (`2.16.840.1.101.3.4.2.8`, `.9`, `.10`), with signatures equal to Node's byte for byte.

```
node test/run.mjs rsa sha3-hash
```

## Saves time

- **Test deterministic schemes by equality, randomized ones by crossing.** PKCS1-v1_5 must match native exactly; PSS and OAEP cannot, so sign/encrypt on one side and verify/decrypt on the other.
- **Import native keys before writing key generation.** The operations can be tested against native keys from day one; generation is the slowest and least interesting part.
- **Print key generation times.** A 10× regression in `bn.js` is invisible in correctness tests and obvious in a timing line.

## Pitfalls

- **p·q can have one bit fewer than requested** unless the two top bits of each prime are set. Check `bitLength(n)` and retry.
- **λ(n) = lcm(p−1, q−1)**, not (p−1)(q−1); both give a working d, but λ gives the smaller one that other implementations produce, and the tests compare exported keys.
- **The emBits of PSS is `bitLength(n) − 1`**, so for a modulus whose bit length is a multiple of 8, EM is one byte shorter than n. The classic PSS bug.

## Done when

- `node test/run.mjs rsa` passes (allow a minute);
- a 2048-bit RSA-PSS key generated here signs a message that native `subtle` verifies, and its `pkcs8` export imports natively.
