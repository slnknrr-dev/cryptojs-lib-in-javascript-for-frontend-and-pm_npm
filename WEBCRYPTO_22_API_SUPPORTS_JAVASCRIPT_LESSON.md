# Lesson 22. supports() and getPublicKey()

[All lessons](README.md#lessons) · previous: [21. ML-DSA and SLH-DSA](WEBCRYPTO_21_PQ_SIGNATURES_JAVASCRIPT_LESSON.md) · next: [23. The ES2015 build and the release](WEBCRYPTO_23_BUILD_ES2015_JAVASCRIPT_LESSON.md)

The Modern Algorithms draft adds two methods that are not algorithms but questions about them. `SubtleCrypto.supports()` asks "would this operation work here, with these parameters?" without running it. `getPublicKey()` asks a private key for its public half. Both look small; both touch every algorithm of the series, which is why they come last before the build.

## Goal

- `crypto/subtle/.supports.js`: the static, synchronous `SubtleCrypto.supports(operation, algorithm, lengthOrAdditionalAlgorithm)`;
- `crypto/subtle/.getpublickey.js`, and `getPublicKey` in every asymmetric module (RSA, EC, OKP, AKP);
- `validate(op, alg, length)` in every module: the parameter checks of an operation, separated from running it.

## API design

### Why `supports()` exists

Before it, the only way to know whether an engine has Ed25519, or AES-GCM with a 4-byte IV, was to try (`generateKey` and catch `NotSupportedError`): asynchronous, side-effecting (a key gets generated), and unable to tell "unknown algorithm" from "bad parameters". With the post-quantum algorithms arriving engine by engine, feature detection matters:

```js
const kem = SubtleCrypto.supports('encapsulateKey', 'MLKEM768-X25519', 'AES-GCM') ? nativeSubtle : polyfillSubtle;
```

It is **synchronous and static** (`SubtleCrypto.supports`, not `crypto.subtle.supports`), so it can run at module load. And it never throws for an unknown operation or algorithm: it answers `false`.

### What "supported" means

The draft's definition: normalise the algorithm as the operation would, then run the operation's steps **without a key or data**; if a step throws, `false`; if the steps reach a point that needs a key or data, `true`. So `supports('encrypt', { name: 'AES-GCM', iv: 12 bytes })` is `true` even though no key was given, and `supports('sign', 'Foo')` is `false`. The interesting cases are in between: an empty AES-GCM IV fails only when the operation runs, after the point where the steps need a key, so Node answers `true`; this library answers `false` (see the table).

Where this library and Node answer differently, the reason is one of two:

| Case | Node 24 | Here | Why |
|---|---|---|---|
| Parameters the steps accept but the operation would reject (an empty AES-GCM IV, RSA `modulusLength: 100`, HKDF longer than 255 blocks) | `true` | `false` | the question a caller asks is "will it work", so the operation's own checks count |
| `encapsulateKey`/`decapsulateKey` without the shared key algorithm | `false` | `true` | the draft maps them to the `encapsulate` operation, which needs no second algorithm |
| `sign`/`verify` with an ML-DSA context over 255 bytes | `true` | `false` | the first step of `sign` throws for it |
| a negative `length` | — | `TypeError` | `length` is `[EnforceRange] unsigned long` |

These are listed in the test (`KNOWN` at the top of `test/modern.test.mjs`), and in the README.

### `validate`: the checks without the work

For `supports()` to answer as the operation would, the checks must exist separately from the computation. Every module exports `validate(op, alg, length)`, which throws exactly what the operation would throw for those parameters, and the operations call it first:

```js
// argon2.js
export function validate(op, alg, length) {
	if (op !== 'deriveBits') return;
	if (length === null || length < 32 || length % 8) throw error('OperationError', …);
	// version, parallelism, memory, passes …
}
export function deriveBits(alg, key, length) {
	validate('deriveBits', alg, length);
	// … the work
}
```

The alternative, a separate table of "supported parameter ranges" for `supports()`, would drift from the code that actually runs. One function used in both places cannot.

### Two arguments, three meanings

The third argument is either a length (for `deriveBits`) or an additional algorithm:

| Operation | Additional algorithm means |
|---|---|
| `deriveKey` | the derived key's algorithm: it must be importable, and its key length becomes the `deriveBits` length |
| `wrapKey` | the wrapped key's algorithm: it must be exportable |
| `unwrapKey` | the unwrapped key's algorithm: it must be importable |
| `encapsulateKey`, `decapsulateKey` | the shared key's algorithm: a 256-bit `raw-secret` import must work |

And `wrapKey`/`unwrapKey` without a dedicated operation fall back to `encrypt`/`decrypt` (AES-GCM can wrap), exactly as the methods do (lesson 12).

### `getPublicKey`

`getPublicKey(privateKey, usages)` returns a new public `CryptoKey`: same algorithm (a copy of the `algorithm` object, so changing one does not change the other), always extractable, with the given usages. It works for every asymmetric algorithm, old and new: RSA (n, e from the private key), EC (the stored public point), OKP and AKP (the public bytes). For secret keys and algorithms without it: `NotSupportedError`; for a public key passed in: `InvalidAccessError`; usages that a public key cannot have: `SyntaxError`.

Why the draft added it: private keys are often imported alone (PKCS#8, a seed), and deriving the public key used to require re-importing with another format or doing the math outside Web Crypto.

## Build it

The structure of `supports()`:

```js
export function supports(operation, algorithm, extra) {
	operation = String(operation);
	const additional = extra is an object, a function or a string;
	let length = null;
	if (!additional && extra != null) length = enforce(extra, 4294967295, 'length');   // TypeError for -1
	if (OPERATIONS.indexOf(operation) < 0) return false;
	if (!additional) return check(operation, algorithm, length);
	// the second algorithm: importable / exportable / its key length / the KEM's shared key …
	return check(operation, algorithm, length);
}

function check(op, alg, length) {
	// encapsulateKey/Bits → 'encapsulate', decapsulateKey/Bits → 'decapsulate'
	// getPublicKey → normalise for exportKey, and does the module have getPublicKey?
	const a = attempt(() => normalize(alg, op));
	if (!a) return op === 'wrapKey' ? check('encrypt', alg, length) : op === 'unwrapKey' ? check('decrypt', alg, length) : false;
	const m = module(a.name);
	if (typeof m[op] !== 'function') return false;
	if (typeof m.validate === 'function' && attempt(() => (m.validate(op, a, length), true)) === undefined) return false;
	return true;
}
```

`attempt(f)` runs `f` and turns any exception into `undefined`. Everything heavy (normalisation, the module's checks) is reused; `supports()` adds only the mapping of operations and the second-algorithm rules.

`generateKey` and `importKey` are checked with **empty usages**, as the draft says: usages depend on what the caller will do, not on what the engine supports.

## Test it

`supports()` has no file of its own. Every part of `test/modern.test.mjs` ends with a loop of `sameSupports(...)` that asks native `SubtleCrypto.supports` and this one the same question and compares, for the operations and parameters of that part: AES-OCB and ChaCha20 IV and tag lengths; KMAC lengths; Argon2 versions, lengths and `deriveKey` targets; ML-KEM with and without a shared key algorithm; ML-DSA contexts; Ed448 and X448. The `glue` part runs the cross-algorithm questions (`wrapKey` with a second algorithm, `deriveKey` lengths, `getPublicKey` for each family). Known differences are matched against the list above.

`getPublicKey` is tested in each family: the public key derived from a native private key, exported, must equal the native public key (`test/modern.test.mjs glue` for RSA, EC, Ed25519, X25519; `mlkem`, `mldsa`, `slhdsa`, `c448` for the others), and its errors (`hmac getPublicKey`, a public key passed in, bad usages) are compared with native.

```
node test/run.mjs modern:glue
```

## Saves time

- **Separate `validate` from the work from the first algorithm.** Adding `supports()` at the end was cheap here only because most modules already had their checks at the top; retrofitting it into 50 modules would not be.
- **Compare `supports()` with native on the same parameter grid as the operation tests.** Every case where the operation fails natively is a case where `supports()` must be `false`; the grids already exist.

## Pitfalls

- **`supports()` must not throw** for unknown names or operations: `false`. Only a malformed `length` throws (`TypeError`, from `[EnforceRange]`).
- **`supports()` is static**: `SubtleCrypto.supports`, not on the instance.
- **`getPublicKey` must copy `algorithm`**: sharing the object between the two keys means a caller's change to one shows in the other.

## Done when

- `node test/run.mjs modern` passes, including every `supports` comparison;
- `SubtleCrypto.supports('encrypt', { name: 'AES-GCM', iv: new Uint8Array(12) })` is `true` here and natively; with an empty IV it is `false` here and `true` in Node, the listed difference.
