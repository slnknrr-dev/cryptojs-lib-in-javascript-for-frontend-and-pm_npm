# Lesson 11. Argon2

[All lessons](README.md#lessons) · previous: [10. HKDF and PBKDF2](WEBCRYPTO_10_KDF_HKDF_PBKDF2_JAVASCRIPT_LESSON.md) · next: [12. AES and its modes](WEBCRYPTO_12_AES_MODES_JAVASCRIPT_LESSON.md)

PBKDF2 is slow in time only: an attacker with GPUs runs thousands of guesses in parallel, each needing a few hundred bytes of memory. Argon2 (winner of the Password Hashing Competition, RFC 9106) is slow in **memory**: each guess needs, say, 19 MiB that it reads and writes in a data-dependent order. The Modern Algorithms draft brings it into Web Crypto as Argon2d, Argon2i and Argon2id. This lesson implements it, with BLAKE2b underneath.

## Goal

- `crypto/subtle/argon2.js`: BLAKE2b (`blake2b(n, parts)`), the variable-length hash H′, the Argon2 core, and the Web Crypto operations `importKey`, `deriveBits`, `validate`, `getKeyLength`.

## API design

### Parameters in the dictionary, not in the key

```js
await subtle.deriveBits({
	name: 'Argon2id',
	nonce: salt,            // required: the salt, any length here
	memory: 19456,          // required: KiB
	passes: 2,              // required: t
	parallelism: 1,         // required: p (lanes)
	// optional: version (0x13 only), secretValue (a pepper), associatedData
}, await subtle.importKey('raw-secret', password, 'Argon2id', false, ['deriveBits']), 256);
```

The draft follows PBKDF2's shape: the password is a non-extractable key, the cost parameters travel with each call. The alternative, the cost baked into the key, would hide from the caller what each call costs.

`memory` is in KiB, the RFC's unit (blocks are 1 KiB). Every member that is a count uses `[EnforceRange]` (lesson 05): `memory: -1` is a `TypeError`, not a wrap-around to 4 GiB.

### Limits that are the caller's job

Argon2 with `memory: 4194304` allocates 4 GiB. The draft leaves resource limits to the implementation; this library allocates what is asked for (as a `Uint32Array`) and lets the engine fail. A wrapper for user-supplied parameters should cap them. The checks the draft does require are in `validate`:

```js
if (length === null || length < 32 || length % 8) throw error('OperationError', …);   // at least 4 bytes
if (alg.version !== undefined && alg.version !== 0x13) throw error('OperationError', …);
if (alg.parallelism === 0 || alg.parallelism > 16777215) throw error('OperationError', …);
if (alg.memory < 8 * alg.parallelism) throw error('OperationError', …);
if (alg.passes === 0) throw error('OperationError', …);
```

The nonce has no minimum here. RFC 9106 recommends 16 bytes and OpenSSL requires 8; the draft sets no minimum, so `nonce: []` is accepted. A deliberate, listed difference from Node.

## The minimum of the algorithm

**BLAKE2b** (RFC 7693): a hash with a 128-byte block and 64-bit words, built from the ChaCha quarter-round. 12 rounds of eight `G` mixes per block, a message permutation table `SIGMA`, the SHA-512 initial values. Argon2 uses it in two forms: plain BLAKE2b with an output size, and **H′**, a variable-length hash for outputs over 64 bytes (chained BLAKE2b-512 calls, 32 bytes kept from each).

**Argon2** (RFC 9106):

1. H₀ = BLAKE2b-512 of all parameters and inputs, each length-prefixed (32-bit little-endian).
2. Memory is `m` blocks of 1 KiB in `p` lanes of `q = m / p` columns, split into 4 slices (segments).
3. The first two blocks of each lane come from H′(H₀ ‖ index ‖ lane).
4. Every other block is G(previous block, reference block). G is a compression built on BLAKE2b's round with one change, **BlaMka**: `a + b + 2·lo32(a)·lo32(b)` instead of `a + b`, a multiplication that makes custom hardware slower.
5. How the reference block is chosen is the difference between the variants: **Argon2d** from the previous block's content (data-dependent: fastest against GPUs, leaks through cache timing); **Argon2i** from a pseudo-random stream independent of the data (safe against side channels, weaker against trade-off attacks); **Argon2id** uses the independent method for the first half of the first pass, then the dependent one. Argon2id is the one to recommend.
6. After `t` passes, XOR the last block of every lane and apply H′ for the output length.

## Build it

### 64-bit words in a `Uint32Array`

Same technique as SHA-512 (lesson 06) and Keccak (lesson 07), stored differently: a `Uint32Array` with word k at index 2k (low) and 2k+1 (high), so a 1 KiB block is 256 entries. Additions carry through a division:

```js
function add3(a, b, ml, mh) {          // v[a] += v[b] + m, 64-bit
	const lo = V[a] + V[b] + ml;
	V[a + 1] = V[a + 1] + V[b + 1] + mh + (lo / 4294967296 | 0);
	V[a] = lo;
}
```

Storing into a `Uint32Array` reduces modulo 2^32 automatically, so `V[a] = lo` needs no `>>> 0`.

### BlaMka: a 32×32 → 64 product without BigInt

`2·lo32(a)·lo32(b)` is a 64-bit product of two 32-bit numbers, again too wide for a double. Split into 16-bit halves (the technique of lessons 04 and 16):

```js
const xl = x & 0xffff, xh = x >>> 16, yl = y & 0xffff, yh = y >>> 16;
const ll = xl * yl, lh = xl * yh, hl = xh * yl;
const mid = (ll >>> 16) + (lh & 0xffff) + (hl & 0xffff);
let plo = ((mid & 0xffff) << 16 | ll & 0xffff) >>> 0;
let phi = xh * yh + (lh >>> 16) + (hl >>> 16) + (mid >>> 16);
phi = (phi << 1 | plo >>> 31) >>> 0;   // ×2
plo = plo << 1 >>> 0;
```

### The reference index

The position of the reference block needs `J1² / 2³²` and then `area · x / 2³²`: two more "high half of a 64-bit product" operations, done by `mulhi(x, y)` with the same 16-bit split. Getting this index wrong does not crash: Argon2 simply mixes the wrong blocks and outputs another random-looking value. Only a reference catches it.

### Memory

One `Uint32Array(p · q · 256)` for all blocks, and a helper `at(lane, column)` for the offset. G writes into it in place; in passes after the first, the new value is XORed with the old block (Argon2 version 0x13). No per-block allocation: at 19 MiB that is 19,456 blocks per pass.

## Test it

`test/modern.test.mjs argon2`:

- BLAKE2b (`blake2b` is exported for this) against `node:crypto`'s `blake2b512` for many lengths;
- **the RFC 9106 test vectors** for Argon2d, Argon2i and Argon2id (password 32 bytes of `0x01`, salt `0x02`, secret `0x03`, associated data `0x04`, m = 32, t = 3, p = 4);
- `deriveBits` against Node's native Argon2 for combinations of p ∈ {1, 2, 4}, small m and t, output lengths;
- the error cases against native: length null, 0, 24 or 36; version 16 or 300; parallelism 0, −1 or 2^24; memory below 8·p; passes 0; a missing nonce;
- the deliberate difference: nonces of 0 and 7 bytes work here;
- import rules: only `raw-secret`, never extractable, usages `deriveBits`/`deriveKey`;
- `deriveKey` into AES-GCM, ChaCha20-Poly1305, HMAC, AES-OCB and HKDF, and `SubtleCrypto.supports()` for the same cases (lesson 22).

```
node test/run.mjs modern:argon2
```

The measured cost: Argon2id with 19 MiB and 2 passes takes about 235 ms here, in the range of PBKDF2 at 100,000 iterations, while costing an attacker about 19 MiB per guess instead of a few hundred bytes.

## Saves time

- **Start from the RFC's vectors with tiny memory (m = 32).** A full-size run is too slow to debug; the vectors use 32 KiB and print the intermediate blocks in the RFC's appendix, so you can compare H₀ and the first blocks before the whole output.
- **Test BLAKE2b alone first.** Argon2 is 90% its compression function. Node has `blake2b512`; compare before writing any Argon2 code.
- **Write Argon2d first.** It has no address generator; Argon2i and Argon2id add only the independent indexing on top.

## Pitfalls

- **Lengths in H₀ are 32-bit little-endian**, everything in Argon2 is little-endian, unlike SHA-2.
- **The first slice of the first pass references only its own lane**, and the reference area excludes the block being computed. Off-by-one errors here change the output, not the speed.
- **Memory is rounded down** to a multiple of 4·p blocks (`seg = floor(m / 4p)`), as the RFC specifies.

## Done when

- `node test/run.mjs modern:argon2` passes, RFC vectors included;
- `deriveBits({ name: 'Argon2id', nonce, memory: 19456, passes: 2, parallelism: 1 }, key, 256)` equals Node's native result for the same inputs.
