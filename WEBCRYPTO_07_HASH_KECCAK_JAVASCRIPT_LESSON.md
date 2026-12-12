# Lesson 07. Keccak and SHA-3

[All lessons](README.md#lessons) · previous: [06. SHA-1 and SHA-2](WEBCRYPTO_06_HASH_SHA2_JAVASCRIPT_LESSON.md) · next: [08. HMAC and the key lifecycle](WEBCRYPTO_08_MAC_HMAC_JAVASCRIPT_LESSON.md)

One permutation, nine algorithms: SHA3-256/384/512, cSHAKE128/256, TurboSHAKE128/256, KT128/256 (KangarooTwelve), and later KMAC (lesson 08's sibling) and the internals of ML-KEM, ML-DSA and SLH-DSA (lessons 20, 21). This lesson is also the series' main example of **generating code instead of writing it**.

## Goal

- `crypto/subtle/keccak.js`: the permutation, a sponge object, and the functions `sha3`, `shake`, `cshake`, `kmac`, `turboshake`, `kt`, plus `digest(alg, data)`;
- [tools/gen-keccak-permute.cjs](tools/gen-keccak-permute.cjs): the script that writes the permutation;
- SHA-3 in the `HASHES` table of lesson 06, so it also works as the `hash` of HMAC, HKDF, PBKDF2, RSA and ECDSA.

## API design

### Fixed-length and extendable output

SHA-3 has a fixed output. cSHAKE, TurboSHAKE and KangarooTwelve are XOFs (extendable-output functions): the caller says how many bits. The draft adds `outputLength` (in **bits**) to their parameter dictionaries:

```js
await subtle.digest({ name: 'cSHAKE256', outputLength: 512, functionName, customization }, data);
```

**Bits, not bytes**, because the specification allows any bit length. This implementation works in bytes, and the draft explicitly permits that: an implementation that supports only whole bytes may reject other lengths with `NotSupportedError`. TurboSHAKE and KT go further and require a non-zero multiple of 8 (`OperationError` otherwise). So `outputLength: 12` is `NotSupportedError` for cSHAKE and `OperationError` for TurboSHAKE. Odd, but specified; the table in lesson 05 and a `size()` function in the module keep it in one place.

Where does plain SHAKE128/256 go? The draft does not register them as `digest` algorithms: cSHAKE with empty `functionName` and `customization` **is** SHAKE (by definition in SP 800-185). The module still has `shake()` for that case and for internal use.

### One sponge object

All these functions are "absorb some bytes, pad with a domain byte, squeeze some bytes" with different parameters. Instead of nine loops, one small object:

```js
export function sponge(rate, ds, rounds) {
	const s = new Int32Array(50);     // 25 lanes of 64 bits as (low, high) halves
	let pos = 0, out = -1;
	const o = {
		absorb(data) {
			for (let i = 0; i < data.length; i++) {
				xorByte(s, pos, data[i]);
				if (++pos === rate) { permute(s, rounds); pos = 0; }
			}
			return o;
		},
		squeeze(n) {
			if (out < 0) {                         // first squeeze: pad and permute
				xorByte(s, pos, ds);
				xorByte(s, rate - 1, 0x80);
				permute(s, rounds);
				out = 0;
			}
			const r = new Uint8Array(n);
			for (let i = 0; i < n; i++) {
				if (out === rate) { permute(s, rounds); out = 0; }
				r[i] = getByte(s, out++);
			}
			return r;
		},
	};
	return o;
}
```

Absorbing in several calls means no concatenation of prefixes (cSHAKE's encoded name, KMAC's key) with the data. The rest of the module becomes one-liners:

```js
export const sha3  = (bits, data)    => sponge(RATE[bits], 0x06, 24).absorb(data).squeeze(bits / 8);
export const shake = (bits, data, n) => sponge(RATE[bits], 0x1f, 24).absorb(data).squeeze(n);
export const turboshake = (bits, data, d, n) => sponge(RATE[bits], d, 12).absorb(data).squeeze(n);
```

(The real file writes them as function declarations; the arrows here are for brevity.)

The cost: a closure and a byte loop instead of word-wise absorption. A byte loop is simple and fast enough; [PITFALLS_RND.md](PITFALLS_RND.md#speed) notes where it shows (SLH-DSA calls it millions of times).

## The minimum of the algorithm

From FIPS 202, SP 800-185 and RFC 9861:

- **The state** is 1600 bits: 25 lanes of 64 bits, lane (x, y) for x, y in 0..4.
- **Keccak-f[1600]** is 24 rounds of five steps: θ (column parities mixed into every lane), ρ (rotate each lane by a fixed amount), π (move lanes), χ (a non-linear mix along rows), ι (XOR a round constant into lane (0, 0)). **Keccak-p[1600, 12]** (TurboSHAKE, KT) is the last 12 rounds only.
- **The sponge**: XOR the input into the first `rate` bytes, permute, repeat; then pad and squeeze `rate` bytes at a time. Rate = 200 − 2·(security in bytes): 168 for 128-bit, 136 for 256-bit, 104 for SHA3-384, 72 for SHA3-512.
- **Domain separation byte**: `0x06` SHA-3, `0x1F` SHAKE, `0x04` cSHAKE, a caller-chosen `D` for TurboSHAKE (default `0x1F`), `0x07`/`0x0B`/`0x06` inside KangarooTwelve. Same permutation, different byte, unrelated outputs.
- **cSHAKE** prefixes `bytepad(encode_string(N) || encode_string(S), rate)`; the encodings `left_encode`, `right_encode`, `encode_string` and `bytepad` are 30 lines in SP 800-185 §2.3.
- **KangarooTwelve** cuts long input into 8 KiB chunks, hashes chunks after the first with TurboSHAKE into "chaining values", and finishes with one more TurboSHAKE: a tree mode that parallelises in principle (here it runs serially).

## Build it

### The permutation, generated

A straightforward permutation is five nested loops with `% 5` and a table of rotation offsets. It works, and it is slow: the first version here took about five times as long as a SHA-256 block. Everything about it is regular (the indices, the rotation amounts, the lane moves), which is exactly the kind of code a script writes better than a person.

[tools/gen-keccak-permute.cjs](tools/gen-keccak-permute.cjs) computes the ρ offsets and π moves, and prints a function where all 25 lanes (50 halves) are local variables and every step is a straight line of `^`, `<<`, `>>>`:

```js
// rho and pi: B[y][2x + 3y] = rot(A[x][y]); r is the rotation of lane (x, y)
if (r === 0)       { lo = a + 'l'; hi = a + 'h'; }
else if (r < 32)   { lo = `${a}l << ${r} | ${a}h >>> ${32 - r}`; hi = `${a}h << ${r} | ${a}l >>> ${32 - r}`; }
else if (r === 32) { lo = a + 'h'; hi = a + 'l'; }
else { const q = r - 32; lo = `${a}h << ${q} | ${a}l >>> ${32 - q}`; hi = `${a}l << ${q} | ${a}h >>> ${32 - q}`; }
```

The output is 85 lines nobody edits by hand. Result: **3.6× faster** than the loop version. Because the generator is in the repository, the generated code is reviewable (review the 38-line generator) and reproducible (run it, diff the output).

64-bit lanes as (low, high) halves: the same technique as SHA-512 in lesson 06, simpler here because Keccak has no additions, only XOR, AND, NOT and rotations.

### Round constants, computed

The 24 round constants come from a 7-bit LFSR (FIPS 202 §3.2.5). Computing them at load time is 12 lines and cannot contain a typo:

```js
let r = 1;
for (let i = 0; i < 24; i++) {
	let lo = 0, hi = 0;
	for (let j = 0; j < 7; j++) {
		if (r & 1) { const b = (1 << j) - 1; if (b < 32) lo |= 1 << b; else hi |= 1 << (b - 32); }
		r = r & 0x80 ? (r << 1) ^ 0x171 : r << 1;
	}
	RC[2 * i] = lo; RC[2 * i + 1] = hi;
}
```

### Bytes in lanes

Keccak is little-endian: byte i of the state is byte (i mod 4) of 32-bit word i/4:

```js
function xorByte(s, i, b) { s[i >> 2] ^= b << ((i & 3) << 3); }
function getByte(s, i)    { return s[i >> 2] >>> ((i & 3) << 3) & 255; }
```

With the halves stored (low, high) in order, word i/4 of `s` is exactly the right half of the right lane.

## Test it

Two files, because the module is used two ways:

- `test/keccak.test.mjs` calls the module directly: SHA-3 and SHAKE against `node:crypto`'s `createHash` for lengths around every rate (71–73, 135–137, 167–169 bytes), cSHAKE against a sample of SP 800-185, and **TurboSHAKE and KangarooTwelve against the test vectors of RFC 9861** (Node has no TurboSHAKE), including the long inputs `ptn(17^3)` and `ptn(17^4)` that cross the 8 KiB chunk boundary.
- `test/modern.test.mjs keccak` goes through `subtle.digest` against the native one: input lengths 0, 1, 135, 136, 137 (around the SHA3-256 rate), output lengths, and the error cases: `outputLength` missing, negative, 2^32, NaN, not a multiple of 8.
- `test/sha3-hash.test.mjs` checks SHA-3 as the `hash` of HMAC, HKDF, PBKDF2, RSA and ECDSA (lessons 08, 10, 17, 18).

```
node test/run.mjs keccak modern:keccak
```

## Saves time

- **Generate regular code.** If the code is a table expressed as statements (unrolled rounds, fixed index permutations), write the generator and commit it next to the output. Review the generator, diff the output.
- **Sweep around the rate.** Inputs of `rate − 1`, `rate`, `rate + 1` bytes (135, 136, 137 for SHA3-256) are where padding and the extra permutation go wrong.
- **Use the RFC's long vectors for tree modes.** KangarooTwelve's chunking only runs past 8 KiB; short vectors never reach it.

## Pitfalls

- **Do not "simplify" the generated permutation back into loops.** It looks repetitive on purpose.
- **The padding is two XORs, not a write.** When the domain byte and the final `0x80` fall into the same byte (input length ≡ rate − 1), they combine to `ds | 0x80`; XOR handles that, assignment does not.
- **SHA-3 as an HMAC hash uses the rate as the block size** (136 bytes for SHA3-256), and there is no JWK `alg` for it: lesson 08 covers what that means for export.

## Done when

- `node test/run.mjs keccak modern:keccak sha3-hash` passes (the last one needs lessons 08–18; until then, run the first two);
- `node tools/gen-keccak-permute.cjs` prints exactly the `permute` function of `crypto/subtle/keccak.js`.
