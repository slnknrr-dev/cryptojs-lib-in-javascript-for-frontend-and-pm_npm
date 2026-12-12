# Lesson 14. ChaCha20-Poly1305

[All lessons](README.md#lessons) · previous: [13. AES-GCM and AES-OCB](WEBCRYPTO_13_AEAD_GCM_OCB_JAVASCRIPT_LESSON.md) · next: [15. DER, SPKI and PKCS#8](WEBCRYPTO_15_KEYS_DER_JAVASCRIPT_LESSON.md)

The second AEAD family: a stream cipher (ChaCha20) and a one-time authenticator (Poly1305), no AES at all. It exists because AES is fast and safe only with hardware support; on devices without it, AES in software is slow and its tables leak through cache timing. ChaCha20 uses only additions, rotations and XORs of 32-bit words: fast in software and free of data-dependent memory access. It is the AEAD of TLS on many phones and of WireGuard.

## Goal

- `crypto/subtle/chacha20-poly1305.js`: the ChaCha20 block, the stream, Poly1305, the AEAD construction of RFC 8439, and the key operations (`raw-secret`, `jwk` with `alg: 'C20P'`).

## API design

### Why a second AEAD in one API

A choice between two AEADs serves real needs: interoperability (some protocols mandate one), performance on the target hardware, and a fallback if one family is ever weakened. The draft adds ChaCha20-Poly1305 with deliberately narrow parameters:

- the key is exactly 256 bits (`DataError` otherwise), `key.algorithm` is `{ name }` without `length`;
- the IV is exactly 12 bytes (`OperationError` otherwise): no hashing of other lengths as in GCM;
- the tag is always 128 bits; `tagLength`, if given, must be 128.

Fewer options than GCM, and so fewer ways to use it wrongly. This is a pattern of modern API design worth copying: when a parameter has one safe value, do not make it a parameter.

### In JavaScript, this one is constant-time

Unlike the T-table AES (lesson 12) and the big numbers (lesson 16), ChaCha20 has no table lookups and no branches on secret data. Poly1305 here uses arithmetic on limbs without data-dependent branches in the main loop. JavaScript still gives no formal guarantee (JIT, garbage collection), but this is the algorithm of the library that comes closest.

## The minimum of the algorithm

From RFC 8439:

- **The ChaCha20 state**: 16 words of 32 bits: four constants ("expand 32-byte k"), 8 key words, a 32-bit block counter, 3 nonce words, all little-endian.
- **The block function**: 20 rounds (10 double rounds) of the quarter round on columns and diagonals; then add the input state; the 64 bytes are the keystream for one block.
- **Quarter round** on a, b, c, d: `a += b; d ^= a; d <<<= 16; c += d; b ^= c; b <<<= 12; a += b; d ^= a; d <<<= 8; c += d; b ^= c; b <<<= 7`.
- **Poly1305**: a polynomial evaluation modulo the prime 2¹³⁰ − 5 with a clamped 128-bit key r, plus a 128-bit s: for each 16-byte chunk with a `1` byte appended, acc = (acc + chunk)·r mod p; the tag is (acc + s) mod 2¹²⁸.
- **The AEAD**: the Poly1305 key is the first 32 bytes of ChaCha20 block 0; encryption uses blocks from counter 1; the MAC covers AAD ‖ pad ‖ ciphertext ‖ pad ‖ len(AAD) ‖ len(C), lengths as 64-bit little-endian.

## Build it

### ChaCha20 on an `Int32Array`

```js
function quarter(a, b, c, d) {
	let t;
	x[a] += x[b]; t = x[d] ^ x[a]; x[d] = t << 16 | t >>> 16;
	x[c] += x[d]; t = x[b] ^ x[c]; x[b] = t << 12 | t >>> 20;
	x[a] += x[b]; t = x[d] ^ x[a]; x[d] = t << 8 | t >>> 24;
	x[c] += x[d]; t = x[b] ^ x[c]; x[b] = t << 7 | t >>> 25;
}
```

Storing into an `Int32Array` wraps the sum mod 2³², so `x[a] += x[b]` is exactly the 32-bit addition. The rotation needs the temporary `t`: the XOR must be computed once, before it is shifted both ways.

### Poly1305 on limbs

130-bit numbers do not fit any JavaScript number. The accumulator and r are split into limbs small enough that every product and sum stays below 2⁵³: here ten 13-bit limbs in a `Float64Array`. The top limbs wrap around multiplied by 5, so a product is at most about 2¹⁴ · 5 · 2¹³ < 2³⁰, and a sum of ten of them stays below 2³⁴: exact in a double, with room to spare. After each multiplication, `carry()` propagates the overflow of each limb into the next, and the overflow of the top limb wraps around multiplied by 5 (because 2¹³⁰ ≡ 5 mod p):

```js
// carry() changes h[0]: call it before reading h[0]
for (let k = 0; k < 2; k++) { const c = carry(h); h[0] += c * 5; }
```

That comment is the record of a real bug. The first version was `h[0] += carry(h) * 5`. JavaScript evaluates `h[0] += f()` as `h[0] = h[0] + f()`, **reading `h[0]` before calling `f()`**. `carry()` changed `h[0]`, and the old value was written back over the change. The ciphertext was right (ChaCha20 does not depend on Poly1305), the tag was wrong, and only the comparison with native showed it. The rule that came out of it: a compound assignment never shares a statement with a call that modifies the same element.

### Final reduction without a branch on the value

```js
for (let c; (c = carry(h));) h[0] += c * 5;     // fully carried, h < 2p
// g = h + 5 - 2^130; if that did not go negative, h ≥ p, so use g
if (carry(g)) h.set(g);
```

Then add s and take 128 bits.

## Test it

`test/modern.test.mjs aead` (shared with AES-OCB, lesson 13):

- against Node's native ChaCha20-Poly1305: messages of 0 to 1000 bytes around the 16- and 64-byte boundaries, AAD of 0 to 40 bytes;
- decryption of native ciphertexts; one bit flipped in the tag or the ciphertext; data shorter than 16 bytes;
- parameter errors against native: IVs of 0, 8 and 16 bytes, `tagLength` 96 or 0;
- keys: import of 0 to 33 bytes (only 32 works), formats `raw` and `spki` refused, JWK `C20P` round trip, `deriveKey` and `wrapKey`;
- **the RFC 8439 §2.8.2 AEAD vector**, start and end of the ciphertext and the tag.

```
node test/run.mjs modern:aead
```

Measured: about 22 MiB/s. Poly1305's `limbs()` allocates two arrays per 16-byte chunk; 26-bit limbs written in place would remove that ([PITFALLS_RND.md](PITFALLS_RND.md#speed)).

## Saves time

- **Test the stream cipher and the MAC separately when the AEAD fails.** Here the ciphertext matched and the tag did not, which pointed straight at Poly1305.
- **Choose limb sizes by the largest product plus sum**, and write the bound in a comment. "ten 13-bit limbs, products < 2³⁰ with the ×5, sums of ten < 2³⁴" is a proof that the arithmetic is exact.

## Pitfalls

- **Everything is little-endian**, the lengths in the MAC input too, unlike GCM.
- **Block 0 is for the Poly1305 key**; the data starts at counter 1.
- **`h[0] += f()` reads `h[0]` first.** Same for `a[i] = a[i] + f()`. If `f` modifies `a[i]`, take the result into a variable first.

## Done when

- `node test/run.mjs modern:aead` passes, RFC 8439 vector included;
- a native ChaCha20-Poly1305 ciphertext with AAD decrypts here, and a 13-byte IV rejects with `OperationError` on both sides.
