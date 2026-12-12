# webcryptoapi-impl.js

The Web Crypto API for pages without HTTPS, including the post-quantum algorithms of the "Modern Algorithms" draft.

**[Demo](https://slnknrr-dev.github.io/public-link/webcryptoapi-impl.js/demo)** · **[Tools](https://slnknrr-dev.github.io/public-link/webcryptoapi-impl.js/tools)**: the library at work in the browser, checked against its own `crypto.subtle`; hashes, encryption, keys and passwords in the page.

Browsers expose `crypto.subtle` and `crypto.randomUUID()` only in secure contexts. A page served over plain `http://` (a device on a local network, an intranet tool, a legacy setup) gets `undefined`. This library is the same API in plain JavaScript:

- **The same sync/async model as the original.** `getRandomValues`, `randomUUID` and `SubtleCrypto.supports` are synchronous. Every `subtle` method returns a promise, and every error rejects it, never throws.
- **The same algorithms, parameters, key formats and error names.** It was checked call by call against a native implementation and the published test vectors: about 7,500 comparisons of outputs, keys and errors.
- **Similar objects are accepted.** Wherever the original wants a `BufferSource` or a `Uint8Array`, any array-like of bytes works: `iv: [0, 0, 0, …]`, `digest('SHA-256', [0x61, 0x62, 0x63])`.
- **No dependencies, no classes beyond the ones needed for compatibility.** Each algorithm is one file of plain functions.

```
npm install @slnknrr/webcryptoapi-impl.js
```

## Usage

```js
import { crypto } from '@slnknrr/webcryptoapi-impl.js';

const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
const iv = crypto.getRandomValues(new Uint8Array(12));
const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode('hello'));
const opened = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, sealed);

crypto.randomUUID(); // 'f0b0c7c2-…'
```

A post-quantum key exchange, with the methods of the "Modern Algorithms" draft:

```js
const { publicKey, privateKey } = await crypto.subtle.generateKey('ML-KEM-768', false, ['encapsulateKey', 'decapsulateKey']);

// the sender: a fresh AES key and the ciphertext that carries it
const { ciphertext, sharedKey } = await crypto.subtle.encapsulateKey('ML-KEM-768', publicKey, 'AES-GCM', false, ['encrypt']);

// the receiver: the same AES key from the ciphertext
const received = await crypto.subtle.decapsulateKey('ML-KEM-768', privateKey, ciphertext, 'AES-GCM', false, ['decrypt']);
```

In a browser, straight from jsDelivr, as one ES2015 module:

```html
<script type="module">
  import { crypto } from 'https://cdn.jsdelivr.net/npm/@slnknrr/webcryptoapi-impl.js@0.2.0/.es6/index.js';

  const digest = await crypto.subtle.digest('SHA-256', [0x61, 0x62, 0x63]);
</script>
```

Prefer the native implementation where it exists:

```js
import { crypto as polyfill } from '@slnknrr/webcryptoapi-impl.js';

const webcrypto = globalThis.crypto && globalThis.crypto.subtle ? globalThis.crypto : polyfill;
```

`globalThis.crypto` is not replaced: the library only exports `crypto`, `SubtleCrypto` and `CryptoKey`.

## What is covered

The Web Cryptography API:

| Algorithm | Operations | Key formats |
|---|---|---|
| RSASSA-PKCS1-v1_5, RSA-PSS | sign, verify, generateKey | spki, pkcs8, jwk |
| RSA-OAEP | encrypt, decrypt, wrapKey, unwrapKey, generateKey | spki, pkcs8, jwk |
| ECDSA (P-256, P-384, P-521) | sign, verify, generateKey | raw, spki, pkcs8, jwk |
| ECDH (P-256, P-384, P-521) | deriveBits, deriveKey, generateKey | raw, spki, pkcs8, jwk |
| Ed25519 | sign, verify, generateKey | raw, spki, pkcs8, jwk |
| X25519 | deriveBits, deriveKey, generateKey | raw, spki, pkcs8, jwk |
| Ed448 (with a context) | sign, verify, generateKey | raw, spki, pkcs8, jwk |
| X448 | deriveBits, deriveKey, generateKey | raw, spki, pkcs8, jwk |
| AES-CTR, AES-CBC, AES-GCM | encrypt, decrypt, wrapKey, unwrapKey, generateKey | raw, jwk |
| AES-KW | wrapKey, unwrapKey, generateKey | raw, jwk |
| HMAC | sign, verify, generateKey | raw, jwk |
| SHA-1, SHA-256, SHA-384, SHA-512 | digest | |
| HKDF, PBKDF2 | deriveBits, deriveKey | raw |

Plus `crypto.getRandomValues()` and `crypto.randomUUID()`.

The "Modern Algorithms in the Web Cryptography API" draft (WICG, October 2026):

| Algorithm | Operations | Key formats |
|---|---|---|
| ML-KEM-512, ML-KEM-768, ML-KEM-1024 | encapsulateKey, encapsulateBits, decapsulateKey, decapsulateBits, generateKey | raw-public, raw-seed, spki, pkcs8, jwk |
| MLKEM768-P256, MLKEM768-X25519, MLKEM1024-P384 | the same | raw-public, raw-seed, jwk |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | sign, verify, generateKey | raw-public, raw-seed, spki, pkcs8, jwk |
| SLH-DSA, all 12 parameter sets (SHA2 and SHAKE; 128, 192, 256; s and f) | sign, verify, generateKey | raw-public, raw-private, spki, pkcs8, jwk |
| AES-OCB | encrypt, decrypt, wrapKey, unwrapKey, generateKey | raw-secret, jwk |
| ChaCha20-Poly1305 | encrypt, decrypt, wrapKey, unwrapKey, generateKey | raw-secret, jwk |
| KMAC128, KMAC256 | sign, verify, generateKey | raw-secret, jwk |
| SHA3-256, SHA3-384, SHA3-512, cSHAKE128, cSHAKE256, TurboSHAKE128, TurboSHAKE256, KT128, KT256 | digest | |
| Argon2d, Argon2i, Argon2id | deriveBits, deriveKey | raw-secret |

SHA3-256, SHA3-384 and SHA3-512 also work as the `hash` of HMAC, HKDF, PBKDF2, RSASSA-PKCS1-v1_5, RSA-PSS, RSA-OAEP and ECDSA.

With the draft's methods `getPublicKey()` (for every asymmetric algorithm, the old ones too) and the static `SubtleCrypto.supports()`, and its key formats: `raw-secret` and `raw-public` also work for the algorithms that know `raw`.

## Where it differs from the native API

Read this before you use it for anything that matters.

- **Randomness.** `getRandomValues`, key generation, IVs, salts and the randomness of hedged signatures come from a 64-bit linear congruential generator, not from a cryptographically secure source. Its state is seeded once from the best entropy at hand: a native `crypto.getRandomValues` (it works without HTTPS too), `Math.random`, the clock. The output is predictable to anyone who learns the state. The state is shared by every copy of the library on the page, under `Symbol.for('@slnknrr/webcryptoapi-impl.js/lcg')`.
- **ECDSA nonces are deterministic** (RFC 6979). Signatures do not depend on the generator above. They are ordinary ECDSA signatures, and every verifier accepts them.
- **Key material lives in the key object**, under `Symbol.for('@slnknrr/webcryptoapi-impl.js/key')`. Any object of the same shape `{ type, extractable, algorithm, usages, [key] }` works as a key. `extractable: false` is honoured by `exportKey` and `wrapKey`, but the bytes are readable by code on the page.
- **Not constant-time.** Big-number, AES-table, curve and lattice operations take time that depends on the data.
- **Where engines disagree, the specification wins.** For example:
  - exporting a key as a format of the other key type rejects with `InvalidAccessError`;
  - a DER key with trailing bytes rejects with `DataError`;
  - JWK base64url is checked strictly;
  - an ML-KEM public key is checked in `encapsulate`, not in `importKey`;
  - KMAC and Argon2 accept keys and nonces of any length, including the short ones some engines refuse;
  - `raw-secret` is an alias only for secret keys and `raw-public` only for public keys;
  - HMAC and RSA keys with a SHA-3 hash have no JWK form (no `alg` is defined for them): JWK import and export reject with `NotSupportedError`, and an HMAC key with a SHA-3 hash needs an explicit `length` to be generated.
- **`SubtleCrypto.supports()`** checks the parameters as the operation would and answers `false` where the operation would fail here. Without a second algorithm, `wrapKey` and `unwrapKey` fall back to `encrypt` and `decrypt`, as the draft says.
- **Limits.**
  - AES-GCM accepts any non-empty IV.
  - RSA modulus length is 512 to 16384 bits; the public exponent is any odd number from 3 up.
  - HMAC keys, KMAC keys and the outputs of cSHAKE and KMAC must be whole bytes.
  - Multi-prime RSA keys are not supported.
  - The ML-KEM and ML-DSA PKCS#8 formats "seed" and "both" are read, "expandedKey" is not; export writes "seed".
- **Extra input.** `getRandomValues` also fills plain arrays and `{ length }` objects, one byte (0 to 255) per element.

Speed on a desktop (Node.js 24):

| Operation | Speed |
|---|---|
| SHA-256 | 67 MiB/s |
| SHA3-256 | 72 MiB/s |
| AES-128-CTR | 109 MiB/s |
| AES-128-OCB | 75 MiB/s |
| AES-128-GCM | 12 MiB/s |
| ChaCha20-Poly1305 | 22 MiB/s |
| PBKDF2-SHA-256, 100,000 iterations | 250 ms |
| Argon2id, 19 MiB, 2 passes | 235 ms |
| RSA-2048 sign | 50 ms |
| RSA-2048 key generation | about 2 s |
| ECDSA P-256 sign | 8 ms |
| Ed25519 sign | 5 ms |
| Ed448 sign | 16 ms |
| X448 | 12 ms |
| ML-KEM-768 encapsulate / decapsulate | 0.5 ms / 0.3 ms |
| ML-DSA-65 sign / verify | 10 ms / 1.4 ms |
| SLH-DSA-SHA2-128f sign | 170 ms |
| SLH-DSA-SHA2-128s sign | 3.4 s |

## Files

```
index.js                 crypto, SubtleCrypto, CryptoKey; algorithm table, parameter checks, errors
crypto/.getrandomvalues.js, .randomuuid.js, lcg.js
crypto/subtle/.<method>.js   the 17 subtle methods: encrypt, decrypt, sign, verify, digest, generateKey,
                             deriveKey, deriveBits, importKey, exportKey, wrapKey, unwrapKey, encapsulateKey,
                             encapsulateBits, decapsulateKey, decapsulateBits, getPublicKey; and supports
crypto/subtle/<algorithm>.js one file per algorithm, named as in the specification
crypto/subtle/bn.js, der.js, jwk.js, akp.js, aes.js, rsa.js, ec.js, keccak.js   shared primitives
.es6/index.js            everything above as one ES2015 module, built by CI
DEMO.html, TOOLS.html    the demo page and the tools page (hashes, encryption, keys, passwords)
site.mjs                 builds them as single files, with .es6/index.js inside
test/                    tests against the native crypto.subtle of Node.js 24 and published vectors
tools/                   generators of constants and unrolled code (SHA-2 constants, the Keccak permutation)
```

The sources use only ES2015 built-ins. `.es6/index.js` is rebuilt on every push by `.github/workflows/es6.yml` (`npm run build`). The build lowers the syntax to ES2015, rejects any newer built-in, and runs a smoke test on the result.

Releases go to npm from `.github/workflows/npm.yml` when a version tag is pushed (`v0.2.0` for `"version": "0.2.0"`): the same build and smoke test, a check that only the published files are in the package, and an npm provenance statement.

## Demo and tools

`DEMO.html` and `TOOLS.html` run on the library and check their results against the browser's own `crypto.subtle` where it has one. `.github/workflows/pages.yml` publishes them to GitHub Pages as `index.html` and `tools.html`, with a service worker that keeps both working without a network after the first visit.

Each page is one HTML file with the library inside. Its **Offline copy** button saves it as such a file, to open from the disk. The same files, built locally:

```
npm run demo     # dist/webcryptoapi-impl.js-demo.html
npm run tools    # dist/webcryptoapi-impl.js-tools.html
npm run site     # both
```

(`node --run site` works as well.) Run `npm run build` first when the sources changed.

## Tests

```
npm test              # all, about 4 minutes (SLH-DSA alone takes 3)
npm run test:fast     # without RSA key generation and SLH-DSA, under a minute
node test/run.mjs sha2 modern:mlkem   # some parts
```

Every test compares this library with the native `crypto.subtle` of Node.js 24 or newer (outputs, keys in every format, error names) and with the test vectors of the standards where Node has no implementation. Where the specification and Node differ, the test expects the specification and lists the case.

## Lessons

The repository rebuilt from an empty folder, file by file, in 23 lessons: the algorithm as much as the code needs, the design decisions of the API with their alternatives, and how to test each part.

| # | Lesson |
|---|---|
| 01 | [The shape of the API](WEBCRYPTO_01_API_SHAPE_JAVASCRIPT_LESSON.md) |
| 02 | [Differential tests](WEBCRYPTO_02_TEST_DIFFERENTIAL_JAVASCRIPT_LESSON.md) |
| 03 | [Bytes in, bytes out](WEBCRYPTO_03_BYTES_BUFFERSOURCE_JAVASCRIPT_LESSON.md) |
| 04 | [Random values](WEBCRYPTO_04_RANDOM_LCG_JAVASCRIPT_LESSON.md) |
| 05 | [Normalising algorithms](WEBCRYPTO_05_API_NORMALIZE_JAVASCRIPT_LESSON.md) |
| 06 | [SHA-1 and SHA-2](WEBCRYPTO_06_HASH_SHA2_JAVASCRIPT_LESSON.md) |
| 07 | [Keccak and SHA-3](WEBCRYPTO_07_HASH_KECCAK_JAVASCRIPT_LESSON.md) |
| 08 | [HMAC and the key lifecycle](WEBCRYPTO_08_MAC_HMAC_JAVASCRIPT_LESSON.md) |
| 09 | [JSON Web Keys](WEBCRYPTO_09_KEYS_JWK_JAVASCRIPT_LESSON.md) |
| 10 | [HKDF and PBKDF2](WEBCRYPTO_10_KDF_HKDF_PBKDF2_JAVASCRIPT_LESSON.md) |
| 11 | [Argon2](WEBCRYPTO_11_KDF_ARGON2_JAVASCRIPT_LESSON.md) |
| 12 | [AES and its modes](WEBCRYPTO_12_AES_MODES_JAVASCRIPT_LESSON.md) |
| 13 | [AES-GCM and AES-OCB](WEBCRYPTO_13_AEAD_GCM_OCB_JAVASCRIPT_LESSON.md) |
| 14 | [ChaCha20-Poly1305](WEBCRYPTO_14_AEAD_CHACHA20_JAVASCRIPT_LESSON.md) |
| 15 | [DER, SPKI and PKCS#8](WEBCRYPTO_15_KEYS_DER_JAVASCRIPT_LESSON.md) |
| 16 | [Big numbers without BigInt](WEBCRYPTO_16_BIGNUM_MONTGOMERY_JAVASCRIPT_LESSON.md) |
| 17 | [RSA](WEBCRYPTO_17_RSA_OAEP_PSS_JAVASCRIPT_LESSON.md) |
| 18 | [NIST curves: ECDSA and ECDH](WEBCRYPTO_18_EC_NIST_JAVASCRIPT_LESSON.md) |
| 19 | [Edwards and Montgomery curves](WEBCRYPTO_19_EC_EDWARDS_JAVASCRIPT_LESSON.md) |
| 20 | [ML-KEM and the hybrid KEMs](WEBCRYPTO_20_PQ_MLKEM_JAVASCRIPT_LESSON.md) |
| 21 | [ML-DSA and SLH-DSA](WEBCRYPTO_21_PQ_SIGNATURES_JAVASCRIPT_LESSON.md) |
| 22 | [supports() and getPublicKey()](WEBCRYPTO_22_API_SUPPORTS_JAVASCRIPT_LESSON.md) |
| 23 | [The ES2015 build and the release](WEBCRYPTO_23_BUILD_ES2015_JAVASCRIPT_LESSON.md) |

## Research and design

| File | About |
|---|---|
| [WEB_CASES_RND.md](WEB_CASES_RND.md) | everyday tasks of web developers: passwords, encryption, tokens, webhooks, random values, keys in the browser; and when to use this library |
| [WEBCRYPTO_API_RND.md](WEBCRYPTO_API_RND.md) | the Web Crypto API as a contract: sync and async, secure contexts, keys, formats, errors, where engines differ |
| [POST_QUANTUM_RND.md](POST_QUANTUM_RND.md) | ML-KEM, ML-DSA, SLH-DSA and the hybrids: sizes, speed, and what a web project should do now |
| [IMPLEMENTATION_RND.md](IMPLEMENTATION_RND.md) | how this library is written and checked: principles, arithmetic without BigInt, speed, what it does not give |
| [PITFALLS_RND.md](PITFALLS_RND.md) | real bugs met while writing it, as symptom, cause and rule; what is slow and why |
| [HISTORY_RND.md](HISTORY_RND.md) | thirty years of cryptography on the web, 1996–2026, and its lessons |

The texts are under CC BY-SA 4.0, © 2026 Yury Slinkin <slnknrr.dev@gmail.com>.

## More

- What this repository shows about its author as a JavaScript programmer: [JAVASCRIPT_CV.md](JAVASCRIPT_CV.md); the same for the other repositories: [JavaScript CVs](https://slnknrr-dev.github.io/public-link/cv-on-github/javascript)
- [Other cryptography libraries in JavaScript](https://slnknrr-dev.github.io/public-link/crypto-libraries-on-github/javascript)
- [Other JavaScript lessons](https://slnknrr-dev.github.io/public-link/lessons-on-github/javascript)
- The author: [website](https://slnknrr-dev.github.io/public-link/personal-site), [GitHub](https://github.com/slnknrr-dev)

The searches of files on GitHub need a sign-in.

## License

MIT, © 2026 Yury Slinkin.
