# Lesson 08. HMAC and the key lifecycle

[All lessons](README.md#lessons) · previous: [07. Keccak and SHA-3](WEBCRYPTO_07_HASH_KECCAK_JAVASCRIPT_LESSON.md) · next: [09. JSON Web Keys](WEBCRYPTO_09_KEYS_JWK_JAVASCRIPT_LESSON.md)

HMAC is the first algorithm with a key, so this lesson builds the whole life of a key on it: generate, import, export, use, check usages and extractability. Every later algorithm repeats this shape. KMAC (the draft's Keccak-based MAC) follows as the second example.

## Goal

- `crypto/subtle/hmac.js`: `hmac(hashName, key, data)` for HKDF and PBKDF2, and the operations `generateKey`, `importKey`, `exportKey`, `sign`, `verify`, `getKeyLength`;
- `crypto/subtle/kmac.js`: the same operations for KMAC128 and KMAC256, on top of lesson 07's `kmac()`;
- `createKey()` in `index.js`, and the rules of `extractable` and `usages` in practice.

## API design

### What a key is here

From lesson 01: an object `{ type, extractable, algorithm, usages, [KEY]: material }`, made by

```js
export function createKey(type, extractable, algorithm, usages, material) {
	const k = new CryptoKey(TOKEN);
	k.type = type; k.extractable = !!extractable; k.algorithm = algorithm; k.usages = usages;
	k[KEY] = material;
	return k;
}
```

The material is whatever the module wants to keep: for HMAC, the raw key bytes; for RSA (lesson 17), an object of big numbers; for ML-DSA (lesson 21), the seed and the expanded key. Only the module that made it reads it.

### Who checks what

| Check | Where | Error |
|---|---|---|
| the key belongs to the algorithm, the usage is in `key.usages` | the method (`usable`, lesson 05) | `InvalidAccessError` |
| `extractable` is true before `exportKey` / `wrapKey` | the method | `InvalidAccessError` |
| the requested usages fit the algorithm (`sign`, `verify` for HMAC) | the module (`allow`) | `SyntaxError` |
| key data is well formed and matches the parameters | the module | `DataError` |
| an unsupported format | the module | `NotSupportedError` |

The module never checks `extractable` or `usages` membership: the method has done it. The module never builds a promise. This split is what lets 50 algorithm files stay short.

### `algorithm` on the key

`key.algorithm` is part of the API: code reads `key.algorithm.length` or `key.algorithm.hash.name`. For HMAC it is `{ name: 'HMAC', length, hash: { name } }`, in that member order (Node's order; JSON comparisons in the tests notice). `hash` is always an object, even when the caller passed the string `'SHA-256'`: normalisation did that (lesson 05).

### Verify without an early exit

```js
export function verify(alg, key, signature, data) {
	const mac = hmac(key.algorithm.hash.name, key[KEY], data);
	if (mac.length !== signature.length) return false;
	let diff = 0;
	for (let i = 0; i < mac.length; i++) diff |= mac[i] ^ signature[i];
	return diff === 0;
}
```

A comparison that stops at the first different byte tells an attacker, through timing, how many leading bytes of a forged MAC are right. The OR-accumulate loop always reads every byte. In JavaScript this is a best effort (the JIT promises nothing), but there is no reason to make it worse. And `verify` **resolves `false`**, it does not reject, when the MAC is wrong or has another length.

## The minimum of the algorithm

HMAC (RFC 2104, FIPS 198-1), with a hash of block size B:

1. a key longer than B is hashed first; a shorter one is padded with zeros to B;
2. HMAC(K, m) = H((K ⊕ opad) ‖ H((K ⊕ ipad) ‖ m)), with ipad = `0x36` repeated, opad = `0x5c` repeated.

The key length rules of Web Crypto:

- `generateKey` without `length` uses the **block size** of the hash (512 bits for SHA-1/256, 1024 for SHA-384/512). For SHA-3 there is no default in practice, so the length must be given (`NotSupportedError` otherwise, as Node does).
- `importKey` with `length` accepts it only if it is within the last byte of the data: `length > dataBits` or `length ≤ dataBits − 8` → `DataError`.
- Lengths that are not whole bytes → `NotSupportedError` here, as in Node and Chromium (the specification allows bit lengths).

KMAC (SP 800-185) is a keyed cSHAKE: `cSHAKE(bytepad(encode_string(K), rate) ‖ X ‖ right_encode(L), L, "KMAC", S)`. It needs no ipad/opad: the sponge's construction is already safe against length extension.

## Build it

```js
export function hmac(hashName, key, data) {
	const h = hash(hashName), B = h.block;
	const k = key.length > B ? h.f(key) : key;
	const ip = new Uint8Array(B + data.length), op = new Uint8Array(B + h.size);
	for (let i = 0; i < B; i++) {
		const b = i < k.length ? k[i] : 0;
		ip[i] = b ^ 0x36;
		op[i] = b ^ 0x5c;
	}
	ip.set(data, B);
	op.set(h.f(ip), B);
	return h.f(op);
}
```

`hash(hashName)` from lesson 06 gives `f`, `block` and `size`, so this one function covers SHA-1, SHA-2 and SHA-3 (block = the sponge rate).

`generateKey`:

```js
export function generateKey(alg, extractable, usages) {
	allow(usages, ['sign', 'verify']);
	const length = keyLength(alg, error('OperationError', 'HMAC key length cannot be 0'));
	const k = getRandomValues(new Uint8Array(length / 8));
	return createKey('secret', extractable, algorithm(alg.hash.name, length), usages, k);
}
```

`importKey` and `exportKey` support `raw` and `jwk`. Lesson 09 is about JWK; for now, note the order of checks in `importKey`: usages first (`SyntaxError`), then the format, then the data. The order is from the specification, and the API test of lesson 05 compares it.

### `getKeyLength` and `validate`

Two small exports that later lessons need:

- `getKeyLength(alg)`: how many bits `deriveKey` must derive to make an HMAC key of these parameters (lesson 10). The specification says `length: 0` is a `TypeError` here, while Node says `DataError`; this library follows the specification.
- `validate(op, alg)`: the parameter checks of an operation without running it, for `SubtleCrypto.supports()` (lesson 22).

### KMAC in 74 lines

KMAC follows the same skeleton with `raw-secret` instead of `raw` (it is a draft algorithm, lesson 09) and two differences the specification makes on purpose: **any key length is allowed**, including 1 or 0 bytes (OpenSSL-based engines refuse keys under 4 bytes), and `outputLength` is in bits and required in `KmacParams`. A wrong-length tag again resolves `false`; Node throws a `TypeError` there.

## Test it

- `test/hmac-kdf.test.mjs`: for every hash, keys of many lengths (shorter than, equal to and longer than the block), `sign` against native, `verify` of a right, a changed and a shortened MAC, `raw` and `jwk` round trips with native keys, the `length` rules (`120`, `121`, `128` bits on a 16-byte key), an empty key, wrong usages.
- `test/modern.test.mjs kmac`: KMAC against Node's native KMAC with keys of 0–200 bytes, outputs, customisation strings; the deliberate differences (1-byte keys, verify of a short tag) checked against the specification's answer.
- `test/sha3-hash.test.mjs`: HMAC with SHA3-256/384/512.

```
node test/run.mjs hmac-kdf modern:kmac
```

## Saves time

- **Write the lifecycle once, on the simplest algorithm.** Every later module is "HMAC's skeleton with different bytes". If HMAC's import/export/usage tests pass against native, half of every later module's error cases are already right.
- **Keep `hmac()` a plain function of bytes.** HKDF calls it twice per block, PBKDF2 calls it hundreds of thousands of times.

## Pitfalls

- **Default HMAC key length is the block size, not the output size.** 512 bits for SHA-256, not 256.
- **`verify` must not throw on a wrong length.** It is `false`; only bad arguments reject.
- **The order of `length` checks on import**: "not a multiple of 8" (`NotSupportedError`) before "does not match the data" (`DataError`) here; KMAC's draft text orders them the other way. Each module follows its own specification text, and the tests pin it.

## Done when

- `node test/run.mjs hmac-kdf` passes for the HMAC part (HKDF and PBKDF2 come in lesson 10);
- `node test/run.mjs modern:kmac` passes;
- a key from `generateKey({ name: 'HMAC', hash: 'SHA-256' }, true, ['sign'])` has `algorithm.length === 512`, exports to 64 bytes, and its MAC verifies on native `subtle` after import.
