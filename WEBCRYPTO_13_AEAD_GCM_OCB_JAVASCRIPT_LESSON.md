# Lesson 13. AES-GCM and AES-OCB

[All lessons](README.md#lessons) · previous: [12. AES and its modes](WEBCRYPTO_12_AES_MODES_JAVASCRIPT_LESSON.md) · next: [14. ChaCha20-Poly1305](WEBCRYPTO_14_AEAD_CHACHA20_JAVASCRIPT_LESSON.md)

CBC and CTR hide data but do not protect it: a changed ciphertext decrypts to changed plaintext without any error. Authenticated encryption (AEAD) adds a tag that detects every change, to the ciphertext and to "additional data" sent in the clear. AES-GCM is the default AEAD of the web; AES-OCB, added by the draft, is faster in principle and older in patents (now expired). Both run on lesson 12's `encryptBlock`.

## Goal

- `crypto/subtle/aes-gcm.js`: GHASH, J0, the counter stream, the tag;
- `crypto/subtle/aes-ocb.js`: offsets, the checksum, the associated-data hash;
- one rule for both: decryption with a wrong tag returns nothing.

## API design

### Ciphertext and tag as one buffer

Web Crypto returns `ciphertext ‖ tag` from `encrypt` and expects the same in `decrypt`. Other APIs (Node's `createCipheriv`, many libraries) return them separately. The concatenation is simpler to store and send, and it makes the most dangerous mistake, forgetting to check the tag, impossible: `decrypt` checks it before returning anything.

### Parameters that differ on purpose

| | AES-GCM (`AesGcmParams`) | AES-OCB (`AeadParams`, draft) |
|---|---|---|
| IV | any non-empty length (12 bytes recommended) | 0 to 15 bytes, 12 recommended |
| Tag lengths, bits | 32, 64, 96, 104, 112, 120, 128 | 64, 96, 128 |
| `tagLength` conversion | `octet` (wraps: 300 → 44) | `[EnforceRange] octet` (300 → `TypeError`) |
| Key formats | `raw` (alias `raw-secret`), `jwk` | `raw-secret`, `jwk` |

**GCM IVs other than 12 bytes** are allowed by the specification and by SP 800-38D: the IV is then hashed into J0. Node refuses IVs under 12 bytes; this library follows the specification (and lists it). An **empty** IV is an `OperationError` everywhere.

**Short tags** (32, 64 bits) are allowed for compatibility; a forgery succeeds with probability 2^−tagbits per try, so prefer 128.

### Failing decryption gives nothing

```js
export function decrypt(alg, key, data) {
	const tagBytes = (alg.tagLength === undefined ? 128 : alg.tagLength) / 8;
	if (TAGS.indexOf(tagBytes * 8) >= 0 && data.length < tagBytes) throw error('OperationError', 'AES-GCM: data is shorter than the tag');
	const r = run(alg, key, data.subarray(0, data.length - tagBytes), false), given = data.subarray(data.length - tagBytes);
	let diff = 0;
	for (let i = 0; i < r.tag.length; i++) diff |= r.tag[i] ^ given[i];
	if (diff) throw error('OperationError', 'AES-GCM: the tag does not match');
	return r.out;
}
```

The plaintext is computed (it has to be, to share one pass with the tag), but it is returned only after the tag matched, and the comparison reads every byte (lesson 08).

## The minimum of the algorithms

**GCM** (SP 800-38D):

- H = E_K(0¹²⁸), the hash key.
- J0 = IV ‖ 0³¹ ‖ 1 for a 12-byte IV; otherwise GHASH(IV padded ‖ 64 zero bits ‖ 64-bit bit length of IV).
- Encryption is CTR starting at inc32(J0): **only the last 32 bits** of the counter block increment.
- GHASH(A, C) multiplies block by block in GF(2¹²⁸): Y ← (Y ⊕ Xᵢ)·H, over the padded AAD, the padded ciphertext, and a final block of their bit lengths.
- Tag = E_K(J0) ⊕ GHASH(A, C), truncated to `tagLength`.

The field GF(2¹²⁸) in GCM has a famous twist: bits are **reflected** (bit 0 is the most significant bit of the first byte), and the reduction polynomial shows up as the constant `0xE1` at the top.

**OCB** (RFC 7253): every block i is encrypted as E(Pᵢ ⊕ Offsetᵢ) ⊕ Offsetᵢ, where Offsetᵢ = Offsetᵢ₋₁ ⊕ L_{ntz(i)} (ntz: number of trailing zeros of i), and L values are successive doublings in GF(2¹²⁸) of L_* = E_K(0). The tag is E(Checksum ⊕ Offset ⊕ L_$) ⊕ HASH(A), where Checksum is the XOR of all plaintext blocks. One AES call per block, nothing else: that is why OCB is fast.

## Build it

### GHASH bit by bit

```js
function ghash(Y, H, b, i, len) {
	// x = the block (zero-padded) as four big-endian 32-bit words, XORed into Y
	let z0 = 0, z1 = 0, z2 = 0, z3 = 0, v0 = H[0], v1 = H[1], v2 = H[2], v3 = H[3];
	for (let j = 0; j < 128; j++) {
		const w = j < 32 ? x0 : j < 64 ? x1 : j < 96 ? x2 : x3;
		if ((w >>> (31 - (j & 31))) & 1) { z0 ^= v0; z1 ^= v1; z2 ^= v2; z3 ^= v3; }
		const lsb = v3 & 1;
		v3 = (v3 >>> 1) | (v2 << 31); v2 = (v2 >>> 1) | (v1 << 31); v1 = (v1 >>> 1) | (v0 << 31); v0 >>>= 1;
		if (lsb) v0 ^= 0xe1000000;
	}
	Y[0] = z0; Y[1] = z1; Y[2] = z2; Y[3] = z3;
}
```

The textbook algorithm 1 of SP 800-38D: for each bit of X, conditionally add V, then multiply V by x (a right shift in the reflected convention) and reduce. It is short and obviously correct, and it is the bottleneck: 128 iterations per 16-byte block, 12 MiB/s. Shoup's method (a 16-entry table of multiples of H, 4 bits at a time) would be about 8× faster; it is the next optimisation listed in [PITFALLS_RND.md](PITFALLS_RND.md#speed). The bit-by-bit version came first because the table version can only be debugged against a correct reference, and this is that reference.

### inc32 and the bug it had

```js
for (let i = 15; i >= 12; i--) if ((ctr[i] = (ctr[i] + 1) & 255) !== 0) break;
```

The first version was `if (++ctr[i] !== 0) break;`. On a `Uint8Array`, `++ctr[i]` evaluates to 256, not 0, when the byte was 255: the stored value wraps, the expression does not. The carry into the next byte was lost. With a 12-byte IV the counter starts at 1 and never reaches `0xff` in a test, so every test passed. It showed only with other IV lengths, where J0 comes from GHASH and can end in `0xff`. Lesson learned twice: compare the **stored** value, and test the non-default parameters.

### OCB: offsets and doublings

```js
function double(s) {                              // multiply by x in GF(2^128), OCB's convention (not reflected)
	const r = new Uint8Array(16);
	for (let i = 0; i < 15; i++) r[i] = (s[i] << 1) | (s[i + 1] >>> 7);
	r[15] = (s[15] << 1) ^ (s[0] & 0x80 ? 0x87 : 0);
	return r;
}
```

The L values are computed on demand and cached (`c.l(i)`); block i needs L_{ntz(i)}, so a message of 2^k blocks needs only k + 1 of them. The initial offset from the nonce (RFC 7253 §4.2, "stretch" and a bit shift by the low 6 bits of the nonce) is the one fiddly piece, 15 lines in `initialOffset`, and the place to compare with the RFC's sample results first.

Note that GCM and OCB use **opposite bit orders** for GF(2¹²⁸). Do not share a "double" or "multiply" helper between them.

## Test it

- `test/aes.test.mjs`: GCM for 128/192/256-bit keys, IVs of 12, 16 and 60 bytes, tags of 128, 96 and 32 bits, AAD of 0 to 40 bytes, messages up to 4 KiB, all against native; decryption of native ciphertexts; errors: IV of 0 bytes, tag lengths 33 and 136, data shorter than the tag, a wrong tag; the deliberate difference: 1- and 8-byte IVs round-trip here.
- `test/modern.test.mjs aead`: AES-OCB against Node's native AES-OCB for every key size, message lengths 0 to 1000 around the block size, AAD lengths 0 to 40, nonces of 1 to 15 bytes, tag lengths 64/96/128 and invalid ones; a flipped bit in the tag or the ciphertext; too-short data; key import, export and JWK (`A128OCB`…); `deriveKey`, `wrapKey`.

```
node test/run.mjs aes modern:aead
```

## Saves time

- **Test GCM with non-12-byte IVs from the start.** They exercise the GHASH-derived J0 and every carry of inc32; 12-byte IVs exercise neither.
- **Flip one bit in each part** (tag, ciphertext, AAD, IV) and expect `OperationError` every time. Four lines of test that cover the whole purpose of an AEAD.
- **Keep the slow, simple GHASH as a test oracle** when you write the fast one.

## Pitfalls

- **inc32 wraps inside the last 32 bits** of the counter block, never into the IV part.
- **GHASH lengths are in bits**, 64-bit big-endian each, AAD first.
- **OCB nonces are at most 15 bytes**; a 16-byte nonce is an `OperationError`, not something to truncate.
- **A GCM key with a reused IV is broken** in two ways: the XOR of two plaintexts leaks, and H can be recovered, which allows forgeries. The API cannot prevent it; [WEB_CASES_RND.md](WEB_CASES_RND.md#encryption) says how to choose IVs.

## Done when

- `node test/run.mjs aes modern:aead` passes;
- a ciphertext from native `subtle.encrypt({ name: 'AES-GCM', iv: 16 random bytes, additionalData })` decrypts here, and the same with one bit flipped rejects with `OperationError`.
