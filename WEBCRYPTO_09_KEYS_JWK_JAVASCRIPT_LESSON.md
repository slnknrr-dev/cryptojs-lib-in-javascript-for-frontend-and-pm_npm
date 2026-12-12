# Lesson 09. JSON Web Keys

[All lessons](README.md#lessons) · previous: [08. HMAC and the key lifecycle](WEBCRYPTO_08_MAC_HMAC_JAVASCRIPT_LESSON.md) · next: [10. HKDF and PBKDF2](WEBCRYPTO_10_KDF_HKDF_PBKDF2_JAVASCRIPT_LESSON.md)

JWK (RFC 7517) is the key format of the web: JOSE, JWT libraries, OAuth servers and most APIs that exchange keys use it, and it is the only format every Web Crypto algorithm supports. This lesson builds the shared JWK code once, and settles the new key format names of the draft.

## Goal

- `crypto/subtle/jwk.js`: `b64u(bytes)`, `unb64u(string, member)`, and `check(jwk, kty, use, usages, extractable)`;
- `keyFormat(format, name)` in `index.js`: the eight `KeyFormat` names and the aliases of `raw`;
- JWK import and export in HMAC (lesson 08), the pattern for every later algorithm.

## API design

### Strict base64url, or forgiving?

JWK members (`k`, `n`, `e`, `x`, `d`, …) are base64url **without padding** (RFC 7515 §2). Real JWKs in the wild sometimes carry `=` padding, `+` and `/` from standard base64, or whitespace.

| Option | For | Against |
|---|---|---|
| Forgiving (accept padding, standard alphabet) | more inputs work; Node does this | two encodings of one key; a key that imports here fails in a strict engine; parsing ambiguity is a classic source of signature bypasses in JOSE libraries |
| **Strict** (chosen) | one encoding per key; matches the specification (malformed → `DataError`) | some sloppy JWKs are rejected here but accepted by Node |

This is one of the listed deliberate differences from Node (README, "Where it differs"). The test of this lesson pins it.

### Common checks, one function

Every JWK import runs the same checks before the algorithm looks at its own members. The specification repeats them in every algorithm's import steps; here they are written once:

```js
export function check(jwk, kty, use, usages, extractable) {
	if (jwk.kty !== kty) throw error('DataError', 'JWK member kty must be ' + kty);
	if (usages.length && jwk.use !== undefined && jwk.use !== use) throw error('DataError', 'JWK member use must be ' + use);
	if (jwk.key_ops !== undefined) {
		const ops = jwk.key_ops;
		if (!Array.isArray(ops)) throw error('DataError', 'JWK member key_ops must be an array');
		for (let i = 0; i < ops.length; i++)
			if (typeof ops[i] !== 'string' || ops.indexOf(ops[i]) !== i) throw error('DataError', 'JWK member key_ops is invalid');
		for (const u of usages) if (ops.indexOf(u) < 0) throw error('DataError', 'JWK member key_ops does not contain ' + u);
	}
	if (jwk.ext === false && extractable) throw error('DataError', 'JWK member ext is false but the key is requested as extractable');
}
```

What each rule protects:

- **`kty`**: an RSA JWK must not be read as an EC key.
- **`use`** (`sig` or `enc`) and **`key_ops`**: a key published for verification must not become an encryption key on import. `key_ops` without duplicates; every requested usage must be in it.
- **`ext: false`**: a key that was exported as non-extractable must not come back extractable.

Then each algorithm checks its `alg` member against its parameters: HMAC with SHA-256 expects `HS256`, RSA-PSS with SHA-384 `PS384`, ML-DSA-65 exactly `ML-DSA-65`. An `alg` that does not match → `DataError`. An `alg` that does not exist for the parameters (HMAC with SHA3-256: JOSE defines no `HS3-256`) → `NotSupportedError` on both import and export. That last rule is this library's reading of the specification's "if no `alg` is defined, throw `NotSupportedError`"; Node writes a JWK without `alg` instead.

### `raw` and the new format names

The draft adds four formats: `raw-public`, `raw-private`, `raw-seed`, `raw-secret`, because `raw` is ambiguous for its algorithms (an ML-KEM private key could be a seed or an expanded key). For the old algorithms, `raw-secret` is an alias of `raw` for secret keys and `raw-public` for public keys. The new algorithms accept only the new names.

The table of lesson 05 has a fourth column for this; `keyFormat()` maps the alias to what the module expects:

```js
const FORMATS = ['raw-public', 'raw-private', 'raw-seed', 'raw-secret', 'raw', 'spki', 'pkcs8', 'jwk'];

export function keyFormat(format, name) {
	format = String(format);
	if (FORMATS.indexOf(format) < 0) throw new TypeError("format: '" + format + "' is not a valid KeyFormat");
	const a = BY_NAME[upper(String(name))];
	return a && format === a.raw ? 'raw' : format;
}
```

So HMAC's module only ever sees `raw`, and a `raw-public` request for an HMAC key reaches it unchanged and fails there with `NotSupportedError`. Node accepts `raw-public` for HKDF and `raw-secret` for EC keys; the specification does not.

## The minimum of the format

A symmetric JWK: `{ "kty": "oct", "k": "<base64url key>", "alg": "HS256", "key_ops": ["sign", "verify"], "ext": true }`. Asymmetric JWKs carry the public parts and, for private keys, the private parts as separate base64url members: RSA `n`, `e`, `d`, `p`, `q`, `dp`, `dq`, `qi` (lesson 17); EC `crv`, `x`, `y`, `d` (lesson 18); OKP `crv`, `x`, `d` (lesson 19); the draft's AKP `alg`, `pub`, `priv` (lessons 20, 21).

Export writes `key_ops` (the key's usages) and `ext` (its extractable flag), so a JWK carries its restrictions to the next system.

## Build it

```js
const ABC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const REV = {};
for (let i = 0; i < 64; i++) REV[ABC[i]] = i;

export function unb64u(s, member) {
	s = String(s);
	if (s.length % 4 === 1) throw error('DataError', 'JWK member ' + member + ' is not valid base64url');
	const r = new Uint8Array((s.length * 3) >>> 2);
	let v = 0, bits = 0, j = 0;
	for (let i = 0; i < s.length; i++) {
		const c = REV[s[i]];
		if (c === undefined) throw error('DataError', 'JWK member ' + member + ' is not valid base64url');
		v = (v << 6) | c;
		bits += 6;
		if (bits >= 8) { bits -= 8; r[j++] = v >>> bits; v &= (1 << bits) - 1; }
	}
	return r;
}
```

- A length of 1 mod 4 cannot be valid base64 (6 bits make no byte).
- Any character outside the url-safe alphabet, `=` included, is a `DataError`.
- The output length is computed exactly: `floor(len · 3 / 4)`.

`b64u` encodes three bytes into four characters and writes two or three characters for a final partial group, with no padding.

Why not `atob`/`btoa`? They are Web APIs, not ECMAScript (ES2015 target, lesson 23), they work on "binary strings", and `atob` silently ignores some malformed input. A 20-line encoder has no such surprises.

## Test it

JWK is tested inside each algorithm's file, always as a round trip with the native side:

- export a native key as JWK → import here → export here → compare the JSON with the native one;
- JWKs that should fail, each compared with native: `kty` wrong, the key member missing, `alg` of another hash, `use: 'enc'` on a signing key, `key_ops` without the requested usage, `ext: false` with `extractable: true`;
- the deliberate difference: `k: 'AA=A'` (padding inside base64url) is a `DataError` here.

`test/hmac-kdf.test.mjs` does this for HMAC; `test/aes.test.mjs` for AES (`A128GCM`, `A256KW`, …); `test/rsa.test.mjs` and `test/ec.test.mjs` for the asymmetric keys; `test/modern.test.mjs` for KMAC, AES-OCB, ChaCha20-Poly1305 and the AKP keys.

## Saves time

- **Test JWK by round trip with native keys, member by member.** Removing each member in turn and expecting `DataError` is a loop of three lines and covers most of the import code.
- **Decide strict or forgiving parsing once, write it down, test it.** Silent leniency in one module and strictness in another is the worst of both.

## Pitfalls

- **`ext` defaults to true when absent**, not false. Only an explicit `ext: false` restricts.
- **`use` is checked only when usages are requested.** A public key imported with empty usages (allowed for public keys) ignores `use`.
- **JSON members are strings.** `alg: 'HS256'` is a string comparison; do not normalise case.

## Done when

- `b64u(unb64u(s)) === s` for valid strings, and padded, standard-alphabet or 1-mod-4-length strings throw `DataError`;
- HMAC keys round-trip through JWK with native `subtle`, and every malformed variant rejects with the same error as native (except the strict base64url cases, where the specification's `DataError` is expected).
