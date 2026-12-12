# Lesson 16. Big numbers without BigInt

[All lessons](README.md#lessons) · previous: [15. DER, SPKI and PKCS#8](WEBCRYPTO_15_KEYS_DER_JAVASCRIPT_LESSON.md) · next: [17. RSA](WEBCRYPTO_17_RSA_OAEP_PSS_JAVASCRIPT_LESSON.md)

RSA works on 2048- to 4096-bit integers; the elliptic curves on 256- to 521-bit ones; Ed448 on 448-bit ones. This lesson builds the arithmetic they need, on arrays of 32-bit limbs. It is the most "computer science" lesson of the series, and the one where a design decision measured in milliseconds matters most: the first version was ten times slower than the one described here.

## Goal

- `crypto/subtle/bn.js`: conversion (`fromBytes`, `toBytes`, `fromHex`, `toHex`), comparison and bits, `add`, `sub`, `mul`, `divmod`, `mod`, `modInt`, `gcd`, modular `addmod`/`submod`/`mulmod`/`invmod`, and Montgomery multiplication with `powmod`.

## API design

### BigInt, or limbs?

| Option | For | Against |
|---|---|---|
| `BigInt` | built in, short code, correct | ES2020 (the target is ES2015, lesson 23); speed varies a lot between engines; no Montgomery form, every `%` is a full division; values are immutable heap objects |
| **Limbs in a `Uint32Array`** (chosen) | ES2015; control over allocation and the inner loops; Montgomery multiplication | 325 lines to write and prove |

The tests use `BigInt` freely: it is the reference the limb code is compared against. A reference built on a different strategy is the best reference (lesson 04 used the same idea).

### The representation

```
A number is a Uint32Array of 32-bit limbs, least significant first, with no leading zero limbs.
Zero is an empty array. Numbers are immutable: no function changes its arguments,
and a result may be one of its arguments.
```

Immutability costs some allocation and removes a whole class of bugs (an argument changed behind the caller's back). "A result may be one of its arguments" (for example `mod(a, m)` returns `a` itself when `a < m`) avoids copies, and is safe precisely because nothing mutates.

Functions, not a class: `bn.mul(a, b)`, not `a.mul(b)`. The same reasons as lesson 01, and it lets callers keep numbers in plain arrays and typed-array views.

## The minimum of the arithmetic

- **Schoolbook multiplication**: n·m limb products, each added into the result with a carry.
- **Division**: here, binary long division (shift and subtract), O(n²) per bit of quotient. Slow, but division is rare once Montgomery multiplication is in place.
- **Modular inverse**: the extended Euclidean algorithm.
- **Montgomery multiplication**: for an odd modulus m with R = 2^(32n), represent x as x·R mod m; then a·b·R⁻¹ mod m can be computed with multiplications and shifts only, **no division**. Modular exponentiation is hundreds of multiplications by the same modulus, so converting in and out once is cheap.
- **Windowed exponentiation**: precompute a⁰ … a¹⁵ and process the exponent 4 bits at a time: per 4 bits, four squarings and at most one multiplication.

## Build it

### The 32×32 product in doubles

The heart of everything: x·y + z + c for 32-bit x, y, z, c, which can reach 2⁶⁴. A double holds 53 bits. Split each factor into 16-bit halves, and the pieces fit:

```js
// m  = xh * yl + xl * yh               < 2^33
// lo = xl * yl + (m & 0xffff) * 65536 + z + c   < 2^34, exact
// low word  = lo >>> 0
// high word = xh * yh + (m - (m & 0xffff)) / 65536 + (lo - low) / 2^32   < 2^32
const m = xh * yl + xl * yh, ml = m & 0xffff;
const lo = xl * yl + ml * 65536 + r[i + j] + c, l = lo >>> 0;
r[i + j] = l;
c = xh * yh + (m - ml) / 65536 + (lo - l) / B;
```

Each bound is written in the comment because each is a proof obligation: if any intermediate passed 2⁵³, the result would silently lose bits. `& 0xffff` and `>>> 0` are exact because they reduce mod 2³² before taking bits.

### What made it ten times faster

The first version had a helper `mad(x, y, z, c)` that returned the low word and wrote the high word into a module-level variable, and it used `%` on doubles. A 2048-bit Montgomery multiplication took 0.93 ms. The current one takes 0.106 ms. The changes:

1. **Inline the multiply-accumulate** into the loops of `mul` and `montmul`: no call, no module variable the engine cannot keep in a register.
2. **Split the factors into 16-bit halves once per call**, not once per product: `montmul` splits `b` and caches the halves of the modulus in its context (`ml`, `mh`).
3. **`>>> 0` and `& 0xffff` instead of `%`**: they are exact and fast; `%` on doubles is neither cheap nor obviously exact.

A 2048-bit modular exponentiation went from 2–3 s to about 260 ms. That is the difference between a usable and an unusable RSA.

### `−m⁻¹ mod 2³²` with `Math.imul`

Montgomery reduction needs `−m⁻¹ mod 2³²`. Newton's iteration for the inverse doubles the number of correct bits each step, and `Math.imul` multiplies mod 2³² exactly:

```js
let x = m[0];                         // an odd number is its own inverse mod 8: 3 correct bits
for (let i = 0; i < 4; i++) x = Math.imul(x, 2 - Math.imul(m[0], x));   // 6, 12, 24, 48 bits
const minv = (0 - x) >>> 0;
```

### Montgomery multiplication, interleaved

`montmul(a, b, ctx)` computes a·b·R⁻¹ mod m limb by limb: for each limb of `a`, add a·b's row into `t`, choose u = t₀·minv mod 2³² so that t + u·m is divisible by 2³², add u·m, shift `t` down by one limb. After n rows, one conditional subtraction. The full code is in `bn.js`; it is the 32×32 product above, twice per inner step.

### The window never crosses a limb

```js
for (let i = ((bitLength(e) + 3) >>> 2) - 1; i >= 0; i--) {
	r = montmul(r, r, ctx); r = montmul(r, r, ctx);
	r = montmul(r, r, ctx); r = montmul(r, r, ctx);
	const w = (e[i >>> 3] >>> ((i & 7) << 2)) & 15;    // nibble i of the exponent
	if (w) r = montmul(r, tbl[w], ctx);
}
```

32 is divisible by 4, so nibble i is always inside limb i/8: reading it is one shift and a mask, no bits from two limbs to join.

### Division: simple on purpose

`divmod` is binary long division, about 2 ms for 4096 by 2048 bits. It is used for `mod` when converting into Montgomery form, for `invmod`, and for reductions in key import; none of them sit in a hot loop. Knuth's algorithm D would be faster and is a page of subtle code; the notes record it as the upgrade if RSA key generation ever needs it.

## Test it

`test/bn.test.mjs`, against `BigInt`:

```js
const toB = a => BigInt('0x' + bn.toHex(a));
const sizes = [0, 1, 8, 31, 32, 33, 63, 64, 65, 100, 255, 256, 257, 521, 1024, 2048];
// 300 iterations over pairs of sizes: add, sub, mul, divmod, mod, gcd, invmod, mulmod, powmod
eq('mul', toB(bn.mul(a, b)), A * B);
```

The sizes are the boundaries: 0 (the empty array), 31/32/33 and 63/64/65 bits (one limb, a full limb, two limbs), 255–257, 521 (P-521), 1024, 2048. Every function, every size combination, about 5,500 comparisons; moduli alternate between odd (the Montgomery path of `powmod`) and even (the plain square-and-multiply path); byte conversion is checked in both endiannesses; subtracting a larger number and writing a number into too few bytes must throw. Plus a timing of `powmod` at 2048 bits.

```
node test/run.mjs bn
```

## Saves time

- **Write the bound of every intermediate in a comment, then test at the bounds.** Precision loss above 2⁵³ does not throw; it shows as a wrong low bit, once in a thousand random inputs.
- **Use `BigInt` as the oracle, never in the code.** You get a perfect reference for free.
- **Profile before you optimise, and keep the slow version's numbers.** "0.93 → 0.106 ms" justified the less readable inline code; without the measurement it would be a style preference.

## Pitfalls

- **`(a * b) | 0` for 32-bit a, b is wrong** once the product passes 2⁵³; use `Math.imul` for the low 32 bits, 16-bit halves for the full product.
- **A carry stored in a `Uint32Array` wraps**: keep carries in local doubles until the end of the row.
- **Not constant-time**: branches on limb values (`if (!x) continue`), early exits in comparison, data-dependent loop counts. For a library without a secure context this is accepted and documented; for a server holding private keys it would not be.

## Done when

- `node test/run.mjs bn` passes: about 5,500 comparisons with `BigInt`;
- `powmod` of a 2047-bit base and a 2048-bit exponent modulo a 2048-bit odd number takes a few hundred milliseconds, not seconds.
