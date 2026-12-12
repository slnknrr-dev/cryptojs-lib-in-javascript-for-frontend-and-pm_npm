# R&D: cryptography in everyday web development

[README.md](README.md) · [PITFALLS_RND.md](PITFALLS_RND.md) · [IMPLEMENTATION_RND.md](IMPLEMENTATION_RND.md) · [WEBCRYPTO_API_RND.md](WEBCRYPTO_API_RND.md) · [POST_QUANTUM_RND.md](POST_QUANTUM_RND.md) · [HISTORY_RND.md](HISTORY_RND.md)

The tasks web developers meet most often, the choice that is right today, and the mistake that is common. Every example uses only the Web Crypto API, so it runs in browsers, Node.js, Deno, Bun and edge runtimes alike.

## Summary

| Task | Use | Not |
|---|---|---|
| Store passwords | Argon2id, or PBKDF2-SHA-256 with ≥ 600,000 iterations, a random salt per user | SHA-256 of the password, with or without a salt; encryption |
| Encrypt data | AES-GCM or ChaCha20-Poly1305, a fresh 12-byte IV per message | AES-CBC without a MAC, AES-ECB, a reused IV |
| Make a key from a password | PBKDF2 or Argon2id → AES key | the password bytes as a key |
| Make keys from a shared secret | HKDF with a different `info` per purpose | the raw shared secret as a key |
| Sign tokens and messages | Ed25519, or ECDSA P-256 (ES256) | RSA-PKCS1 with short keys; `alg: none` |
| Check webhooks | HMAC-SHA-256 over the raw body, compared in constant time | comparing hex strings with `===`; hashing the parsed JSON |
| Random IDs and tokens | `crypto.randomUUID()`, `crypto.getRandomValues()` | `Math.random()`, timestamps |
| Key exchange | X25519 (+ ML-KEM for long-lived secrets) → HKDF | static keys, a home-made protocol |
| Keep a key in the browser | a non-extractable `CryptoKey` in IndexedDB | the key in `localStorage` as base64 |

## Passwords

A password hash must be slow and salted, so that a stolen table costs an attacker a lot per guess.

```js
const salt = crypto.getRandomValues(new Uint8Array(16));
const pw = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
const hash = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000 }, pw, 256);
// store salt, iterations and hash; compare hashes in constant time on login
```

- The OWASP guidance for Argon2id is 19 MiB of memory, 2 passes, parallelism 1 (the `Argon2id` of the Modern Algorithms draft takes these as `memory: 19456, passes: 2, parallelism: 1`). Memory-hard hashing makes GPU guessing expensive; PBKDF2 does not.
- Store the parameters with the hash, so they can be raised later; re-hash on the next login.
- Hash on the server. Hashing in the browser only turns the hash into the password.

## Encryption

AES-GCM is the default; ChaCha20-Poly1305 is the alternative where AES has no hardware support.

```js
const iv = crypto.getRandomValues(new Uint8Array(12));
const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, key, plaintext);
// send iv + sealed; additionalData (for example a record ID) is authenticated, not encrypted
```

- **Never reuse an IV with the same key.** With GCM, two messages under one IV reveal their XOR and let an attacker forge tags. Random 12-byte IVs are safe up to about 2^32 messages per key; rotate keys before that.
- A wrong tag rejects with `OperationError` and returns nothing: do not try to use "the decrypted part".
- Bind context with `additionalData` (a user ID, a record ID, a version), so a ciphertext cannot be moved to another record.
- AES-CBC and AES-CTR give confidentiality only. Without a MAC they are malleable; CBC with error messages leaks the plaintext (padding oracles).

## Keys from secrets

```js
const base = await crypto.subtle.importKey('raw', sharedSecret, 'HKDF', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey(
  { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode('app v1: messages') },
  base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
```

One secret, many keys: a different `info` for every purpose. A key used for two purposes ties their failures together.

## Signatures and tokens

- **Ed25519** for new designs: small keys and signatures, no nonce to get wrong, available in current browsers, Node and the edge. JOSE name: `EdDSA`.
- **ECDSA P-256** (`ES256`) where interoperability with older systems matters. Natively the nonce is random; a broken random generator leaks the private key from two signatures. Deterministic nonces (RFC 6979) avoid this.
- **RSA** only for compatibility: 2048 bits at least, RSA-PSS for new uses.
- Verify the algorithm on the server against what you expect, not against the token's `alg` header. JWTs with `alg: none` or with an HMAC key confused with a public key are classic failures.

## Webhooks and API requests

```js
const key = await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
const ok = await crypto.subtle.verify('HMAC', key, signatureBytes, rawBodyBytes);
```

`verify` compares in constant time, `===` on hex strings does not. Sign and verify the raw body bytes: a parsed and re-serialised JSON is not the same bytes. Include a timestamp in the signed data and reject old ones, or a captured request can be replayed.

## Random values

- `crypto.randomUUID()` for identifiers, `crypto.getRandomValues(new Uint8Array(32))` for tokens and secrets.
- `Math.random()` is predictable from a few outputs in common engines; never use it for anything an attacker should not guess.
- Uniform choice from an alphabet: reject bytes above the largest multiple of the alphabet size, do not use `byte % n` (it is biased).

## Keys in the browser

- Generate keys with `extractable: false` and store the `CryptoKey` object in IndexedDB: page code can use it but cannot read it, and an XSS cannot copy it away (it can still use it while it runs).
- `localStorage` holds strings; a key stored there is readable by any script on the origin.
- End-to-end encryption in a web app trusts the server that delivers the JavaScript. Say so to users; it is a limit of the platform, not of the algorithm.

## When to use this library

| Situation | Use |
|---|---|
| A secure context with native `crypto.subtle` | the native API |
| A plain `http://` page: a device on a local network, an intranet, a legacy setup | this library, knowing [its limits](README.md#where-it-differs-from-the-native-api) |
| An algorithm the engine does not have yet: ML-KEM, ML-DSA, SLH-DSA, Argon2, KMAC, SHA-3 in a browser | this library, until the engines catch up |
| Old engines without `subtle` at all | this library (ES2015) |
| Secrets that must survive a compromised page, or timing attacks on the same machine | neither: a native implementation, ideally on the server or in hardware |

A typical setup uses both:

```js
import { crypto as polyfill } from '@slnknrr/webcryptoapi-impl.js';
const webcrypto = globalThis.crypto && globalThis.crypto.subtle ? globalThis.crypto : polyfill;
```
