# R&D: the Web Crypto API as a contract

[README.md](README.md) · [PITFALLS_RND.md](PITFALLS_RND.md) · [IMPLEMENTATION_RND.md](IMPLEMENTATION_RND.md) · [WEB_CASES_RND.md](WEB_CASES_RND.md) · [POST_QUANTUM_RND.md](POST_QUANTUM_RND.md) · [HISTORY_RND.md](HISTORY_RND.md)

What the Web Cryptography API promises to its callers, the parts that surprise people, and where real engines differ. Not a reference of every method: for that, read the specification (W3C Web Cryptography API) and the WICG draft "Modern Algorithms in the Web Cryptography API".

## Two objects, two models

| Object | Model | Methods |
|---|---|---|
| `crypto` | synchronous | `getRandomValues(typedArray)`, `randomUUID()` |
| `crypto.subtle` | every method returns a promise | `encrypt`, `decrypt`, `sign`, `verify`, `digest`, `generateKey`, `deriveKey`, `deriveBits`, `importKey`, `exportKey`, `wrapKey`, `unwrapKey`; from the draft: `encapsulateKey`, `encapsulateBits`, `decapsulateKey`, `decapsulateBits`, `getPublicKey` |
| `SubtleCrypto` | synchronous, static | `supports(operation, algorithm, lengthOrAdditionalAlgorithm)`, from the draft |

Inside `subtle`, an invalid argument does not throw: the promise rejects. Code that wraps the call in `try` without `await` catches nothing.

## Secure context

`crypto.subtle` exists only in a secure context: HTTPS, `localhost`, `file:` in some browsers, and extensions. On a page served over plain `http://` it is `undefined`, while `crypto.getRandomValues` still works.

This hits real setups: a device's web interface on a local network, an intranet tool, a development server opened by its LAN address, a legacy page. The usual answers are a certificate (often impossible on an appliance), a tunnel, or an implementation of the same API in JavaScript, which is what this library is.

## Keys

A `CryptoKey` has four visible properties and hidden material:

| Property | Meaning |
|---|---|
| `type` | `secret`, `public` or `private` |
| `algorithm` | the algorithm and its fixed parameters (`{ name: 'HMAC', hash: { name: 'SHA-256' }, length: 256 }`) |
| `extractable` | whether `exportKey` and `wrapKey` may reveal the material; public keys are always extractable |
| `usages` | what the key may be used for: `encrypt`, `decrypt`, `sign`, `verify`, `deriveKey`, `deriveBits`, `wrapKey`, `unwrapKey`, and from the draft the four KEM usages |

A key used for something outside its usages rejects with `InvalidAccessError`. A key generated with empty usages (for a secret or private key) rejects with `SyntaxError`.

Natively, the material of a non-extractable key cannot be read by page code, and the key object can be stored in IndexedDB as is. In a JavaScript implementation, `extractable: false` is a rule the methods follow, not a protection.

## Key formats

| Format | What | For |
|---|---|---|
| `raw` | bare bytes | secret keys; EC and OKP public keys |
| `spki` | DER SubjectPublicKeyInfo | public keys, as in PEM `PUBLIC KEY` |
| `pkcs8` | DER PrivateKeyInfo | private keys, as in PEM `PRIVATE KEY` |
| `jwk` | JSON Web Key | everything; the format of JOSE and of most web APIs |
| `raw-secret`, `raw-public` | from the draft: `raw` with its type named | `raw-secret` only for secret keys, `raw-public` only for public keys |
| `raw-private`, `raw-seed` | from the draft | SLH-DSA private keys; ML-KEM, ML-DSA and hybrid keys as their seed |

PEM is not a format of the API: strip the header and base64-decode to get `spki` or `pkcs8`.

## Errors

The error tells what went wrong, and matching on its `name` is part of the contract:

| Name | When |
|---|---|
| `TypeError` | a missing or mistyped parameter |
| `SyntaxError` | usages that the key type cannot have; empty usages where required |
| `NotSupportedError` | an unknown algorithm, or a format or operation the algorithm does not have |
| `InvalidAccessError` | the key does not fit: wrong algorithm, wrong type, missing usage, not extractable |
| `DataError` | key data that cannot be parsed or does not match the parameters |
| `OperationError` | the operation itself failed: a wrong tag on decryption, a wrong length, a failed check |

`verify` does not reject on a wrong signature: it resolves to `false`. AEAD decryption with a wrong tag rejects with `OperationError` and gives no partial plaintext.

## `SubtleCrypto.supports()`

The draft adds a static, synchronous check: would this operation with these parameters work here? It normalises the algorithm as the operation would and runs its steps without a key and data. It lets code choose an algorithm before it generates or imports keys, instead of catching `NotSupportedError` afterwards. In this library it also answers `false` where the operation would fail for this implementation's own limits.

## Where engines differ

Checked against Node.js 24 and its OpenSSL; browsers differ again among themselves.

| Case | Specification | Seen in engines |
|---|---|---|
| AES-GCM IV shorter than 12 bytes | allowed | Node rejects |
| JWK base64url with `=` or foreign characters | `DataError` | Node accepts |
| SPKI or PKCS#8 with bytes after the structure | `DataError` | Node accepts |
| Exporting a private key as `spki`, a public one as `pkcs8` | `InvalidAccessError` | Node: `NotSupportedError` |
| Exporting a non-extractable key | `InvalidAccessError` | Node names it differently |
| RSA public exponent | any valid | Chromium: only 3 and 65537 |
| KMAC key shorter than 4 bytes, Argon2 nonce shorter than 8 bytes | allowed | OpenSSL-based engines reject |
| Algorithm names | case-insensitive for ASCII only | Node upper-cases all of Unicode |
| `raw-public` for HKDF and PBKDF2, `raw-secret` for EC keys | not aliases | Node accepts |

The practical rule: test on every engine you ship to, and never rely on a lenient engine accepting malformed data.

## Node.js and other runtimes

Node.js exposes the same API as `crypto.webcrypto` and as the global `crypto`; Deno and Bun have it too. Server code that uses only Web Crypto runs in the browser, in edge runtimes and in Node without changes, which is a good reason to prefer it to a runtime's own crypto module for new code.
