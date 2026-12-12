# Lesson 04. Random values

[All lessons](README.md#lessons) · previous: [03. Bytes in, bytes out](WEBCRYPTO_03_BYTES_BUFFERSOURCE_JAVASCRIPT_LESSON.md) · next: [05. Normalising algorithms](WEBCRYPTO_05_API_NORMALIZE_JAVASCRIPT_LESSON.md)

Keys, IVs, salts, nonces, padding: almost every algorithm in the later lessons consumes random bytes. This lesson builds the one place they come from, and it is the lesson with the most uncomfortable design decision of the series.

## Goal

- `crypto/lcg.js`: a 64-bit linear congruential generator with a shared, seedable state;
- `crypto/.getrandomvalues.js`: `crypto.getRandomValues(typedArray)`, synchronous, filling in place;
- `crypto/.randomuuid.js`: `crypto.randomUUID()`, a version 4 UUID.

## API design: where do the random bits come from?

The native `getRandomValues` draws from the operating system's cryptographically secure generator. A JavaScript library has no direct access to it. The options, honestly:

| Source | For | Against |
|---|---|---|
| The native `crypto.getRandomValues`, when present | cryptographically secure | not always there: old engines, some embedded runtimes. **But note:** it is available on `http://` pages too; only `subtle` needs a secure context |
| A CSPRNG in JavaScript (ChaCha20 or HMAC-DRBG) seeded from what is available | output not predictable from earlier output | the seed is still `Math.random`, the clock and timing: a strong expander of weak entropy is still weak entropy; more code |
| **A fast seedable generator (LCG)** (chosen) | tiny, fast, reproducible in tests with `seed()`, no pretence | predictable: anyone who learns the state, or a few full outputs, predicts everything |

The decision of this library: an LCG, **seeded with the best entropy at hand, the native `getRandomValues` included when it exists**, and documented plainly as not cryptographically secure. The reasoning is the environment the library is for: pages without a secure context, where the threat model is already "anyone on the network path can change the page". A stronger generator would not change what an attacker on that path can do, and it would suggest a guarantee the platform cannot give.

If you take this code somewhere the threat model differs, replace `lcg()` by draws from the native `getRandomValues` (or a ChaCha20-based DRBG seeded from it). Everything else in the library calls only `lcg()`, so that is a one-file change. That is the reason for having one source.

Two consequences shape later lessons:

- **ECDSA nonces are deterministic** (RFC 6979, lesson 18): a predictable nonce would leak the private key from one signature, so signatures must not depend on this generator.
- **The state is shared** by every copy of the library on the page.

### Shared state under a registered symbol

Two bundles that each include this library would otherwise run two generators from two seeds taken at nearly the same moment. One sequence for the whole page is simpler to reason about and to seed in tests:

```js
const KEY = Symbol.for('@slnknrr/webcryptoapi-impl.js/lcg');
const S = G[KEY] || (G[KEY] = initial());   // { hi, lo }: two unsigned 32-bit words
```

`G` is the global object. `globalThis` is ES2020, so older engines are probed one by one: `self`, `window`, `global`, and finally `Function('return this')()`.

## The minimum of the algorithm

An LCG: x ← a·x + c mod 2^64. With the constants from Knuth's MMIX (a = `0x5851F42D4C957F2D`, c = `0x14057B7EF767814F`) the period is the full 2^64. The low bits of a power-of-two LCG have short periods (the lowest bit alternates), so each step returns only the **high 32 bits**.

The only hard part in JavaScript: a 64-bit multiplication without `BigInt` (ES2015).

## Build it

### 64-bit arithmetic on 32-bit halves

The state is `{ hi, lo }`. The new state is a·x + c, where a = AH·2^32 + AL and x = h·2^32 + l:

- the low 64 bits of a·x are l·AL + 2^32·(h·AL + l·AH), mod 2^64;
- `h·AL` and `l·AH` are only needed mod 2^32 (they land in the high word), and `Math.imul` gives exactly that;
- `l·AL` is needed in full (64 bits). A double holds 53 bits exactly, so it is split into 16-bit halves.

```js
export function lcg() {
	const h = S.hi, l = S.lo;
	// l * AL as a full 64-bit product: low word by imul, high word through 16-bit halves
	const xl = l & 0xffff, xh = l >>> 16;
	const m = xh * (AL & 0xffff) + xl * (AL >>> 16), ml = m & 0xffff;
	const p = xl * (AL & 0xffff) + ml * 65536;                 // < 2^33
	const plo = p >>> 0;
	const phi = xh * (AL >>> 16) + (m - ml) / 65536 + (p - plo) / B;
	const lo = plo + CL;
	S.lo = lo >>> 0;
	S.hi = (phi + Math.imul(h, AL) + Math.imul(l, AH) + CH + (lo >= B ? 1 : 0)) >>> 0;
	return S.hi;
}
```

Every intermediate stays below 2^53, so every operation on doubles is exact; `>>> 0` reduces mod 2^32 at the end. This technique, splitting into 16-bit halves and keeping each product exact, is the core of lesson 16 (big numbers) too.

### The seed

```js
function initial() {
	let hi = (Math.random() * B) >>> 0, lo = (Math.random() * B) >>> 0;
	const now = Date.now();
	hi ^= Math.floor(now / B);
	lo ^= now >>> 0;
	if (typeof performance !== 'undefined' && performance && typeof performance.now === 'function') {
		lo ^= (performance.now() * 1000) >>> 0;
	}
	const native = G.crypto;
	if (native && typeof native.getRandomValues === 'function') {
		try {
			const w = native.getRandomValues(new Uint32Array(2));
			hi ^= w[0]; lo ^= w[1];
		} catch (e) { /* not usable: keep the rest */ }
	}
	return { hi: hi >>> 0, lo: lo >>> 0 };
}
```

XOR combines the sources: the result is at least as unpredictable as the best one. `seed(hi, lo)` sets the state for reproducible tests.

### `getRandomValues`

The native method's contract, reproduced exactly:

- synchronous; fills the argument **in place** and returns the same object;
- only integer typed arrays (`Int8Array` … `BigUint64Array`); `Float32Array`, `Float64Array` and `DataView` → `TypeMismatchError`;
- at most 65,536 bytes per call → `QuotaExceededError`.

```js
const b = new Uint8Array(arraylike.buffer, arraylike.byteOffset, n);
let i = 0;
for (const end = n & ~3; i < end; i += 4) {
	const w = lcg();
	b[i] = w; b[i + 1] = w >>> 8; b[i + 2] = w >>> 16; b[i + 3] = w >>> 24;
}
if (i < n) for (let w = lcg(); i < n; i++, w >>>= 8) b[i] = w;
```

Filling through a byte view of the same buffer works for every integer type at once: a `Uint32Array` of 4 elements is 16 random bytes. Assigning to a `Uint8Array` keeps the low 8 bits, so no `& 255` is needed.

The one extension, in the spirit of lesson 03: a plain array or any `{ length }` object gets one byte (0..255) per element. The native method throws `TypeError` there.

### `randomUUID`

A version 4 UUID (RFC 9562) is 122 random bits with the version nibble set to `4` and the variant bits to `10`:

```js
+ HEX[((b >>> 8) & 0x0f) | 0x40] + HEX[b & 255] + '-'          // version 4
+ HEX[((c >>> 24) & 0x3f) | 0x80] + HEX[(c >>> 16) & 255] + '-' // variant 10
```

A table of the 256 two-digit hex strings, built once, turns each byte into its text without `padStart` (ES2017).

## Test it

`test/random.test.mjs`:

- **The arithmetic against `BigInt`**: from four seeds including all zeros and all ones, 100,000 steps each, after `x = (A * x + C) & M` the value of `lcg()` must equal `Number(x >> 32n)`. The test may use `BigInt`; the library may not. A reference with a different implementation strategy is the best reference.
- **The contract**: every integer typed array returns itself; float arrays and `DataView` throw `TypeMismatchError`; 65,537 bytes throws `QuotaExceededError`; it is synchronous.
- **The state**: present under the registered symbol; `seed(1, 2)` twice gives the same first output.
- **The distribution**: a chi-square check of byte frequencies over a large sample. It catches broken arithmetic (a stuck byte, a short cycle), not predictability: no statistical test can show that a generator is cryptographically secure.
- **UUIDs**: format, version nibble, variant bits.

```
node test/run.mjs random
```

## Saves time

- **One function for all randomness.** Every later lesson calls `lcg()` (or `getRandomValues`, which calls it). When you want to swap the generator or seed it for a test, there is one place.
- **Seed in tests that compare random-dependent outputs**; better, design those tests to cross-check (decrypt the other side's output) so they do not depend on the sequence at all.

## Pitfalls

- **`Math.random()` alone is not a seed.** Its state in V8 is 128 bits, recoverable from a few outputs; it is one of the inputs here, never the only one.
- **Low bits of an LCG are weak.** Returning the whole 64-bit state, or its low word, gives a sequence whose lowest bit alternates 0, 1, 0, 1.
- **`x * y` of two 32-bit numbers is not exact in a double** once the product passes 2^53. Every multiplication in this file is arranged to stay below that, and the `BigInt` test proves it.

## Done when

- `node test/run.mjs random` passes;
- `crypto.getRandomValues(new Uint8Array(16))` returns the same array, filled;
- `crypto.randomUUID()` matches `/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/`.
