# Lesson 12. AES and its modes

[All lessons](README.md#lessons) · previous: [11. Argon2](WEBCRYPTO_11_KDF_ARGON2_JAVASCRIPT_LESSON.md) · next: [13. AES-GCM and AES-OCB](WEBCRYPTO_13_AEAD_GCM_OCB_JAVASCRIPT_LESSON.md)

AES is a block cipher: 16 bytes in, 16 bytes out, under a 128-, 192- or 256-bit key. Everything people mean by "encrypting with AES" is a **mode** on top of it. This lesson writes the block cipher once and three modes on it: CBC, CTR and KW (key wrapping), plus the `wrapKey` and `unwrapKey` methods. GCM and OCB, the authenticated modes, are lesson 13.

## Goal

- `crypto/subtle/aes.js`: tables, `expand(key)`, `encryptBlock`, `decryptBlock`, and `keys(name, mode, usages)`, a factory of the key operations every AES algorithm shares;
- `aes-cbc.js`, `aes-ctr.js`, `aes-kw.js`;
- `crypto/subtle/.wrapkey.js` and `.unwrapkey.js`.

## API design

### One key factory for six algorithms

AES-CBC, AES-CTR, AES-GCM, AES-KW and the draft's AES-OCB keys are identical except for their name, their JWK `alg` suffix (`A256CBC`, `A256CTR`, `A256GCM`, `A256KW`, `A256OCB`) and their usages. So `aes.js` exports a factory, and each mode file is a few lines plus its encryption:

```js
const k = keys('AES-CBC', 'CBC', ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']);
export const generateKey = k.generateKey, importKey = k.importKey, exportKey = k.exportKey, getKeyLength = k.getKeyLength;
```

The alternative, a base class `AesAlgorithm` with subclasses, gives the same reuse with an inheritance chain to read; a factory returning plain functions keeps the module contract of lesson 01 (an algorithm module exports functions).

Key lengths: 128, 192, 256 bits. A wrong length is `OperationError` in `generateKey` (a parameter that cannot work) and `DataError` in `importKey` (data that does not fit), as the specification says. Passing the error name into `length(bits, err)` keeps one check for both.

### Tables, or a constant-time AES?

| Option | Speed in JS | Timing |
|---|---|---|
| **T-tables** (chosen): four 256-entry tables of 32-bit words combine SubBytes, ShiftRows and MixColumns | fast: 109 MiB/s for CTR here | table lookups depend on key and data; cache timing can leak them to code on the same machine |
| Bitsliced AES | several times slower in JavaScript | no data-dependent memory access |

This library's position (lesson 01 and the README): not constant-time, and said so. Tables also exist because the mode code above them is identical either way: you could swap `encryptBlock` for a bitsliced one without touching CBC, CTR, GCM or KW.

### `wrapKey` and `unwrapKey`

Wrapping is "export a key, then encrypt the exported bytes": `wrapKey(format, key, wrappingKey, wrapAlgorithm)`. Which operation encrypts? AES-KW has a dedicated `wrapKey` operation; any other algorithm with `encrypt` (AES-GCM, RSA-OAEP, …) can wrap through it. The specification says: normalise for `wrapKey`, and if that fails, for `encrypt`:

```js
let alg, op = 'wrapKey';
try { alg = normalize(wrapAlgorithm, op) } catch (e) { alg = normalize(wrapAlgorithm, op = 'encrypt') }
usable(wrappingKey, alg, 'wrapKey', 'wrappingKey');
asKey(key);
const exp = implementation(key.algorithm.name, 'exportKey');
if (!key.extractable) throw error('InvalidAccessError', 'key is not extractable');
const r = exp(keyFormat(format, key.algorithm.name), key);
const data = format === 'jwk' ? utf8(JSON.stringify(r)) : new Uint8Array(r);
resolve(buffer(implementation(alg.name, op)(alg, wrappingKey, data)));
```

The wrapping key needs the `wrapKey` usage even when the operation is `encrypt`. A JWK is wrapped as its UTF-8 JSON (lesson 03's `utf8`). `unwrapKey` is the mirror: decrypt (or the algorithm's `unwrapKey`), parse JSON for `jwk`, import.

## The minimum of the algorithms

**AES** (FIPS 197): 10, 12 or 14 rounds for 128-, 192-, 256-bit keys. Each round: SubBytes (the S-box on each byte), ShiftRows, MixColumns (a matrix over GF(2⁸)), AddRoundKey. The key schedule expands the key into 4·(rounds + 1) words.

**CBC** (SP 800-38A): Cᵢ = E(Pᵢ ⊕ Cᵢ₋₁), C₀ = IV (16 bytes). Web Crypto always applies **PKCS#7 padding**: 1 to 16 bytes, each equal to the pad length, so even an empty message gives one block.

**CTR**: Cᵢ = Pᵢ ⊕ E(counterᵢ). Web Crypto's `AesCtrParams` has `counter` (16 bytes) and `length`: **only the low `length` bits are the counter**, the rest is a fixed nonce. If the message needs more than 2^length blocks, the counter would repeat: `OperationError`.

**KW** (RFC 3394): wraps 16 bytes or more, in multiples of 8, into 8 more bytes, with an integrity check value `A6A6A6A6A6A6A6A6`. Six passes of AES over the 64-bit halves. Unwrapping recomputes the check; a mismatch is `OperationError`. Note: KW wraps only data that is a multiple of 8 bytes, so a JWK (JSON text of any length) usually cannot be wrapped with AES-KW; `raw` AES keys can.

## Build it

### Tables from the definition

Like the SHA constants (lesson 06), the S-box and the eight T-tables are computed at load time, not typed. The S-box is the multiplicative inverse in GF(2⁸) followed by an affine map. Walking the field by powers of 3 visits every non-zero element and gives each inverse along the way:

```js
const dbl = new Uint8Array(256), thr = new Uint8Array(256);
for (let i = 0; i < 256; i++) thr[(dbl[i] = (i << 1) ^ ((i >> 7) * 283)) ^ i] = i;
for (let x = 0, xi = 0, x2; !SBOX[x]; x ^= x2 || 1, xi = thr[xi] || 1) {
	let s = xi ^ (xi << 1) ^ (xi << 2) ^ (xi << 3) ^ (xi << 4);
	s = (s >> 8) ^ (s & 255) ^ 99;            // the affine map
	SBOX[x] = s; INV[s] = x;
	// … T-table entries for x and the inverse tables for s, from dbl[]
}
```

This compact construction is the one the SJCL library popularised. 30 lines replace 4 KB of literals, and the comparison with native AES in the tests checks every table entry indirectly.

### One block

```js
let a = word(src, si) ^ k[0], b = word(src, si + 4) ^ k[1], c = word(src, si + 8) ^ k[2], d = word(src, si + 12) ^ k[3];
for (let r = 0; r < inner; r++, p += 4) {
	const a2 = E0[a >>> 24] ^ E1[(b >> 16) & 255] ^ E2[(c >> 8) & 255] ^ E3[d & 255] ^ k[p];
	// … b2, c2, d likewise, each starting from the next column
	a = a2; b = b2; c = c2;
}
// the last round: S-box only, no MixColumns
```

`encryptBlock(ks, src, si, dst, di)` works on any arrays at given offsets, in place or not. Modes never copy blocks to call it.

### CBC with padding checked without an early exit

```js
const pad = out[n - 1];
let bad = pad < 1 || pad > 16 ? 1 : 0;
for (let i = 1; i <= 16; i++) if (i <= pad && out[n - i] !== pad) bad = 1;
if (bad) throw error('OperationError', 'AES-CBC: bad padding');
```

Every padding error is the same `OperationError` with the same message. A server that answers "bad padding" differently from "bad data" is a padding oracle: an attacker decrypts any ciphertext byte by byte from those answers. CBC without a MAC should not be used for new designs at all ([WEB_CASES_RND.md](WEB_CASES_RND.md#encryption)); it is here for compatibility.

### CTR with a partial counter

```js
function increment(ctr, bits) {     // +1 on the low `bits` bits, wrapping inside them
	for (let i = 15; bits > 0; i--, bits -= 8) {
		const mask = bits >= 8 ? 255 : (1 << bits) - 1, v = (ctr[i] & mask) + 1;
		ctr[i] = (ctr[i] & ~mask) | (v & mask);
		if (v <= mask) return;
	}
}
```

and before encrypting: `if (bits < 53 && blocks > Math.pow(2, bits)) throw error('OperationError', …)`. `bits < 53` because beyond that the comparison is beyond any message JavaScript can hold. Decryption is the same function: `export const decrypt = encrypt`.

## Test it

`test/aes.test.mjs`, for 128-, 192- and 256-bit keys:

- CBC: message lengths 0, 1, 15, 16, 17, 31, 32, 33, 100, 1000, 4097 against native; decrypting native ciphertexts; wrong padding, wrong lengths;
- CTR: the same lengths with counter `length` 128, 64, 32, 8 and 1, the counter starting at `…ff` so it wraps immediately; the overflow case must be `OperationError`;
- KW: wrapping native-generated keys, unwrapping native-wrapped ones, a tampered wrap;
- `wrapKey`/`unwrapKey` across algorithms: `raw` and `jwk` with AES-GCM as the wrapper, AES-KW with `raw`;
- key import and export for every format and the JWK `alg` names, with the error cases;
- a speed print per MiB.

```
node test/run.mjs aes
```

## Saves time

- **Test counters at their wrap point.** A random counter almost never wraps in a short test; start from `…ff` with `length: 8` and the carry logic runs in the first block.
- **Keep `encryptBlock` free of mode logic.** Every mode, GCM and OCB included, is then a few lines of XOR around one tested function.

## Pitfalls

- **CBC IV is 16 bytes; CTR counter is 16 bytes; both are `OperationError` otherwise**, not `TypeError`: the dictionary accepted any bytes, the algorithm refuses them.
- **An empty CBC message encrypts to 16 bytes** (a full padding block). Decrypting fewer than 16 bytes is an error.
- **AES-KW needs 16 bytes or more**: wrapping a 64-bit secret is impossible, by the RFC.

## Done when

- `node test/run.mjs aes` passes once lesson 13 adds GCM (the file tests all four AES algorithms);
- for 128/192/256-bit keys, CBC and CTR ciphertexts equal native ones byte for byte, and KW unwraps what native wraps.
