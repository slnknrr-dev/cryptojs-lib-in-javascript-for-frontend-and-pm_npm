# Lesson 06. SHA-1 and SHA-2

[All lessons](README.md#lessons) · previous: [05. Normalising algorithms](WEBCRYPTO_05_API_NORMALIZE_JAVASCRIPT_LESSON.md) · next: [07. Keccak and SHA-3](WEBCRYPTO_07_HASH_KECCAK_JAVASCRIPT_LESSON.md)

The first real algorithm. Hashes come first because nearly everything later stands on them: HMAC, HKDF, PBKDF2, RSA-OAEP, RSA-PSS, RSASSA-PKCS1-v1_5, ECDSA, Ed25519 (SHA-512), SLH-DSA.

## Goal

- `crypto/subtle/sha-1.js`, `sha-256.js`, `sha-512.js` (SHA-384 and SHA-512 share one compression function);
- each exports a plain function (`sha256(bytes) → Uint8Array`) for other algorithms, and `digest(alg, data)` for `subtle.digest`;
- the `HASHES` table and `hash(name)` in `index.js`: one place where every algorithm that takes a `hash` parameter finds its function, block size and output size.

## API design

### Two entry points per hash

`subtle.digest` is asynchronous and returns an `ArrayBuffer`. HMAC needs to hash thousands of times per call (PBKDF2), synchronously, on `Uint8Array`s. So each module exports both: the plain function other modules call, and the `digest` operation the method file calls. The second is one line:

```js
export function digest(alg, data) { return sha256(data); }
```

### One hash table for everyone

```js
const HASHES = {
	'SHA-1':   { f: sha1.sha1,     block: 64,  size: 20 },
	'SHA-256': { f: sha256.sha256, block: 64,  size: 32 },
	'SHA-384': { f: sha512.sha384, block: 128, size: 48 },
	'SHA-512': { f: sha512.sha512, block: 128, size: 64 },
	'SHA3-256': { f: d => keccak.sha3(256, d), block: 136, size: 32 },   // lesson 07
	// …
};
export function hash(name) { return HASHES[name]; }
```

HMAC needs the block size, RSA-PSS the output size, OAEP both. An algorithm gets `alg.hash.name` from normalisation (lesson 05) and looks it up here. This single table is the fix for a real bug: SHA-3 was a valid `hash` for normalisation (because it is a valid `digest` algorithm) but missing from an older, private table of HMAC, so `supports()` said yes and the operation threw a `TypeError` ([PITFALLS_RND.md](PITFALLS_RND.md#names-and-parameters)).

### Why ship SHA-1 at all

SHA-1 is broken for collisions (2017). It stays in Web Crypto for compatibility: HMAC-SHA-1 (still sound as a MAC, used by TOTP), RSA-OAEP with SHA-1 in old systems, PBKDF2-SHA-1 in old password stores. Implementing it is 50 lines; refusing it breaks those users without protecting anyone.

## The minimum of the algorithm

From FIPS 180-4, all three are Merkle–Damgård hashes:

1. **Pad** the message: append the byte `0x80`, zeros, and the message length **in bits** as a big-endian 64-bit (SHA-1, SHA-256) or 128-bit (SHA-384/512) integer, to a multiple of the block size (64 or 128 bytes).
2. **Compress** block by block into a state of 5 (SHA-1) or 8 words, starting from fixed initial values.
3. The output is the final state, big-endian (truncated to 48 bytes for SHA-384, with its own initial values).

The compression function expands the 16 words of a block into 64 or 80 ("message schedule") and runs that many rounds of additions, rotations and bitwise functions. You do not need to understand why these rounds are secure; you need to transcribe them exactly.

## Build it

### Padding

```js
const n = data.length;
const len = (n + 72) & ~63;          // room for 0x80 and the 8-byte length, rounded up to 64
const m = new Uint8Array(len);
m.set(data);
m[n] = 0x80;
const hiBits = Math.floor(n / 0x20000000), loBits = (n << 3) >>> 0;   // n * 8 as two 32-bit words
m[len - 8] = hiBits >>> 24; /* … */ m[len - 1] = loBits;
```

`(n + 72) & ~63` is "n + 1 + 8 rounded up to a multiple of 64": n + 72 = n + 1 + 8 + 63. Check it at the edges: n = 55 gives 64 (exactly one block), n = 56 gives 128. These two lengths are where hand-written padding usually breaks, and the test below sweeps them.

`n << 3` overflows past 2^29 bytes, so the bit length is split by arithmetic, not by shifts.

### SHA-256 compression on 32-bit integers

JavaScript's bitwise operators work on 32-bit signed integers, which is exactly SHA-256's word. A right rotation is `(x >>> r) | (x << (32 - r))`; addition mod 2^32 is `(a + b) | 0`:

```js
for (let i = 0; i < 64; i++) {
	const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
	const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
	const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
	const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
	h = g; g = f; f = e; e = (d + t1) | 0;
	d = c; c = b; b = a; a = (t1 + t2) | 0;
}
```

Five 32-bit values summed as doubles stay below 2^35, exact; one `| 0` at the end reduces them. The working variables are locals, not array elements: engines keep locals in registers.

### SHA-512 on pairs of 32-bit halves

SHA-512's words are 64-bit. `BigInt` is ES2020 and slow in this kind of loop; a double holds only 53 bits. So every word is a pair (high, low), and every operation is written for pairs:

- **Rotation by r < 32** of (h, l): high = `(h >>> r) | (l << (32 - r))`, low = `(l >>> r) | (h << (32 - r))`. For r ≥ 32, swap the halves and rotate by r − 32.
- **Addition**: sum the low halves as unsigned doubles (up to five of them stay exact), take the carry from the overflow, add it to the high sum:

```js
let lo = hl + (S1l >>> 0) + (chl >>> 0) + K[i + 1] + W[i + 1];
const t1l = lo >>> 0;
const t1h = (hh + S1h + chh + K[i] + W[i] + (lo - t1l) / B) | 0;   // B = 2^32
```

`(lo - (lo >>> 0)) / 2^32` is the carry: the part of the double sum above 32 bits, as a small integer. No comparisons, no branches.

### Constants from their definition

The round constants are "the first 32 (or 64) bits of the fractional parts of the cube roots of the first 64 (or 80) primes"; the initial values use square roots. 64 + 80 + 16 hex literals typed by hand are a bug waiting to happen, and a single wrong digit gives a perfectly random-looking wrong hash. Generate them once with a script (`BigInt` is fine in a script, the library never runs it) and paste the output. The script of this repository is [tools/gen-sha-constants.mjs](tools/gen-sha-constants.mjs):

```js
// the integer k-th root by binary search: floor(x^(1/k))
const iroot = (x, k) => { let lo = 0n, hi = 1n; while (hi ** k <= x) hi <<= 1n;
	while (lo < hi - 1n) { const m = (lo + hi) >> 1n; if (m ** k <= x) lo = m; else hi = m; } return lo; };
// the cube root of p · 2^192 is cbrt(p) · 2^64: its low 64 bits are the first 64 bits of the fractional part
const frac64 = (p, k) => iroot(BigInt(p) << (64n * BigInt(k)), BigInt(k)) & ((1n << 64n) - 1n);
const K512 = primes.map(p => frac64(p, 3));            // SHA-512; SHA-256 takes the high 32 bits of the first 64
```

It prints `K512[0] = 428a2f98d728ae22` first, a value to compare with the standard by eye.

### Midstate

`sha256(data, from)` can start from a given state instead of the initial values, and `midstate(block)` returns the state after one block. SLH-DSA (lesson 21) hashes thousands of messages that all begin with the same 64-byte block; computing that block once per key leaves each call one block less to compress. PBKDF2 and HMAC could use the same trick (lesson 10).

## Test it

`test/sha2.test.mjs`:

```js
const lens = []; for (let i = 0; i <= 300; i++) lens.push(i); lens.push(1000, 4095, 4096, 65536, 100003);
for (const alg of Object.keys(mods)) for (const L of lens) {
	const d = randomBytes(L);
	ok(alg + ' len ' + L, hex(mods[alg](d)) === createHash(node[alg]).update(d).digest('hex'));
}
```

Every length from 0 to 300 covers every padding position in the first blocks for both block sizes. Then `subtle.digest` against the native `subtle.digest` (async, `ArrayBuffer`, case-insensitive name, a plain array as input), a known answer for `"abc"`, and a speed print per MiB.

```
node test/run.mjs sha2
```

## Saves time

- **Sweep lengths 0..300, not a handful.** It costs one loop and covers every boundary of both block sizes. Most hash bugs are in padding, not in rounds.
- **Generate constants, never type them.** And check a generated table by a property (its length, the first and last value against the standard's printed table).
- **Write SHA-256 first, then SHA-512 as "the same with pairs".** Debugging the pair arithmetic is much easier when the round structure is already known to be right.

## Pitfalls

- `(x << 3)` for the bit length overflows at 256 MiB; split into two words arithmetically.
- `x >> r` (signed) instead of `x >>> r` in a rotation drags the sign bit in. Use `>>>` everywhere in hash code.
- A slow spot measured here: SHA-256 reaches about 52–67 MiB/s against 217 MiB/s for SHA-1 in the same code style; the whole message is copied for the padding. Padding only the last block would remove the copy ([PITFALLS_RND.md](PITFALLS_RND.md#speed)).

## Done when

- `node test/run.mjs sha2` passes: about 1,200 checks;
- `subtle.digest('sha-256', [0x61, 0x62, 0x63])` resolves to `ba7816bf…15ad`;
- `hash('SHA-384')` returns `{ f, block: 128, size: 48 }`.
