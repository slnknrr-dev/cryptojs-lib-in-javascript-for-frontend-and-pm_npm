# Lesson 10. HKDF and PBKDF2

[All lessons](README.md#lessons) · previous: [09. JSON Web Keys](WEBCRYPTO_09_KEYS_JWK_JAVASCRIPT_LESSON.md) · next: [11. Argon2](WEBCRYPTO_11_KDF_ARGON2_JAVASCRIPT_LESSON.md)

Key derivation: turning one secret into keys. HKDF turns a good secret (a Diffie-Hellman result, a master key) into several independent keys. PBKDF2 turns a weak secret (a password) into a key slowly, on purpose. Both are built on lesson 08's `hmac()`, and both bring the `deriveBits` / `deriveKey` pair into the API.

## Goal

- `crypto/subtle/hkdf.js` and `crypto/subtle/pbkdf2.js`: `importKey`, `deriveBits`, `getKeyLength`, `validate`;
- `crypto/subtle/.derivebits.js` and `.derivekey.js`, the two methods that every derivation algorithm (ECDH, X25519, X448 and Argon2 later) goes through.

## API design

### `deriveBits` and `deriveKey`

| Method | Returns | When |
|---|---|---|
| `deriveBits(alg, baseKey, length)` | an `ArrayBuffer` of `length` bits | you need bytes: a password hash to store, a value to compare |
| `deriveKey(alg, baseKey, derivedKeyType, extractable, usages)` | a `CryptoKey` | you need a key: the derived bytes never reach page code |

`deriveKey` is `deriveBits` plus `importKey`, with one twist: the caller does not say how many bits. The **target** algorithm knows: an AES-256 key needs 256, an HMAC-SHA-256 key the block size. That is what every algorithm's `getKeyLength(alg)` answers (lesson 08):

```js
export function deriveKey(algorithm, baseKey, derivedKeyType, extractable, keyUsages) {
	return new Promise(resolve => {
		const alg = normalize(algorithm, 'deriveBits');
		const imp = normalize(derivedKeyType, 'importKey');
		const len = normalize(derivedKeyType, 'getKeyLength');
		const list = usages(keyUsages);
		usable(baseKey, alg, 'deriveKey', 'baseKey');
		const length = implementation(len.name, 'getKeyLength')(len);
		const secret = implementation(alg.name, 'deriveBits')(alg, baseKey, length);
		const key = implementation(imp.name, 'importKey')(keyFormat('raw-secret', imp.name), new Uint8Array(secret), imp, !!extractable, list);
		key.extractable = !!extractable;
		key.usages = list;
		resolve(nonempty(key));
	});
}
```

The derived bits are imported as `raw-secret`, which is why lesson 09's alias matters: HMAC's module sees `raw`, KMAC's sees `raw-secret`, and both work as `deriveKey` targets.

`getKeyLength` of HKDF and PBKDF2 returns `null`: they can be targets of `deriveKey` too (derive a PBKDF2 key from HKDF), and then `deriveBits` with `length: null` must fail with `OperationError`. That is in `validate`.

### Base keys that cannot leave

HKDF and PBKDF2 keys are imported from `raw` only, and **never extractable**: `importKey(..., extractable: true, ...)` is a `SyntaxError`. The base secret goes in, only derived values come out. `generateKey` does not exist for them (`NotSupportedError` from the table).

### `length` in `deriveBits`

`length` is a WebIDL `unsigned long` with a default of `null`. The method converts it (NaN → 0, modulo 2^32), and the algorithm decides what is acceptable: HKDF and PBKDF2 need a non-null multiple of 8; ECDH (lesson 18) accepts `null` for "everything".

## The minimum of the algorithms

**HKDF** (RFC 5869), with hash output size `H`:

1. **Extract**: PRK = HMAC(salt, IKM). An empty salt is a salt of zeros (HMAC pads the key anyway).
2. **Expand**: T(1) = HMAC(PRK, info ‖ 0x01), T(i) = HMAC(PRK, T(i−1) ‖ info ‖ i); output = the first L bytes of T(1) ‖ T(2) ‖ …; at most 255 blocks.

**PBKDF2** (RFC 8018) with HMAC as PRF, `c` iterations, block index `i` as a 4-byte big-endian integer:

U₁ = HMAC(P, S ‖ INT(i)), Uⱼ = HMAC(P, Uⱼ₋₁), Tᵢ = U₁ ⊕ U₂ ⊕ … ⊕ U_c; output = T₁ ‖ T₂ ‖ … truncated.

Web Crypto requires both `salt` and `info` (HKDF) and `salt` and `iterations` (PBKDF2) as members, even when empty; `iterations: 0` is an `OperationError`.

## Build it

### HKDF: one buffer for T ‖ info ‖ i

```js
export function deriveBits(alg, key, length) {
	validate('deriveBits', alg, length);
	const name = alg.hash.name, size = hash(name).size, n = length / 8;
	const prk = hmac(name, alg.salt, key[KEY]);
	const out = new Uint8Array(n), info = alg.info;
	const m = new Uint8Array(size + info.length + 1);
	let t = m.subarray(size);          // T(0) is empty: the first message is info ‖ 1
	for (let i = 1, p = 0; p < n; i++, p += size) {
		m.set(info, size);
		m[size + info.length] = i;
		const block = hmac(name, prk, t);
		out.set(n - p < size ? block.subarray(0, n - p) : block, p);
		m.set(block);                     // T(i) at the front for the next round
		t = m;
	}
	return out;
}
```

### PBKDF2: no HMAC setup inside the loop

A naive PBKDF2 calls `hmac(P, U)` c times, and every call rebuilds the padded keys and allocates two buffers. Here the padded key blocks are prepared once, and each iteration writes the previous U into a fixed buffer:

```js
const first = new Uint8Array(B + salt.length + 4), inner = new Uint8Array(B + S), outer = new Uint8Array(B + S);
for (let i = 0; i < B; i++) {
	const b = i < k.length ? k[i] : 0;
	first[i] = inner[i] = b ^ 0x36;
	outer[i] = b ^ 0x5c;
}
// … per iteration:
inner.set(u, B);
outer.set(f(inner), B);
u = f(outer);
for (let x = 0; x < S; x++) t[x] ^= u[x];
```

Measured: 100,000 iterations of PBKDF2-SHA-256 take about 250 ms. The next step would halve that: the first block of `inner` and of `outer` is the same in every iteration, so the hash state after it (the midstate of lesson 06) could be computed once, and each iteration would compress one block instead of two. That needs a hash API that starts from a state and hashes a fixed 32-byte message, which the SHA modules have for SLH-DSA but PBKDF2 does not use yet ([PITFALLS_RND.md](PITFALLS_RND.md#speed)).

## Test it

`test/hmac-kdf.test.mjs`:

- HKDF and PBKDF2 for every SHA-1/SHA-2 hash and lengths from 0 to 2048 bits, against native `deriveBits`; a long password with an empty salt; HKDF with empty salt and info at the full 255-block maximum;
- the error cases by comparison with native: `length` null or 7, HKDF one byte over the maximum, `iterations: 0`, a missing `salt`, an extractable or JWK base key, a usage other than `deriveKey`/`deriveBits`, exporting a base key;
- `deriveKey` from both into HMAC, with the length from the hash's block size and with an explicit one, compared by the exported key and `key.algorithm`;
- the deliberate difference: an HMAC target with `length: 0` is a `TypeError` here (the specification), not Node's `DataError`;
- a timing print of 100,000 PBKDF2 iterations.

`test/modern.test.mjs` adds the draft's targets: `deriveKey` into KMAC (part `kmac`), AES-OCB and ChaCha20-Poly1305 (part `aead`), and AES keys through `raw-secret` (part `glue`).

```
node test/run.mjs hmac-kdf modern:kmac modern:aead modern:glue
```

## Saves time

- **Implement `getKeyLength` in every algorithm the day you write it.** `deriveKey` with your algorithm as the target is then free.
- **Measure PBKDF2 at real iteration counts.** 1,000 iterations hide a factor of 2 that is a full second at 600,000.

## Pitfalls

- **HKDF's salt is the HMAC key and the input key material is the message**, not the other way round. Easy to swap, and the output still looks random. Only the comparison with native catches it.
- **The block counter of PBKDF2 starts at 1**, and it is big-endian.
- **`length` is in bits everywhere in Web Crypto.** `deriveBits(..., 32)` is 4 bytes, not 32.

## Done when

- `node test/run.mjs hmac-kdf` passes completely (about 440 checks);
- `deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000 }, pw, { name: 'AES-GCM', length: 256 }, false, ['encrypt'])` gives the same key (compared by encrypting) as native `subtle`.
