# crypto-lib.js

The Web Crypto API for pages without HTTPS.

Browsers expose `crypto.subtle` and `crypto.randomUUID()` only in secure contexts. A page served over plain `http://` (a device on a local network, an intranet tool, a legacy setup) gets `undefined`. This library is the same API in plain JavaScript:

- **The same sync/async model as the original.** `getRandomValues` and `randomUUID` are synchronous. Every `subtle` method returns a promise, and every error rejects it, never throws.
- **The same algorithms, parameters, key formats and error names.** It was checked call by call against a native implementation: about 3,600 comparisons of outputs, keys and errors.
- **Similar objects are accepted.** Wherever the original wants a `BufferSource` or a `Uint8Array`, any array-like of bytes works: `iv: [0, 0, 0, …]`, `digest('SHA-256', [0x61, 0x62, 0x63])`.
- **No dependencies, no classes beyond the ones needed for compatibility.** Each algorithm is one file of plain functions.

```
npm install @slnknrr/crypto-lib.js
```

## Usage

```js
import { crypto } from '@slnknrr/crypto-lib.js';

const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
const iv = crypto.getRandomValues(new Uint8Array(12));
const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode('hello'));
const opened = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, sealed);

crypto.randomUUID(); // 'f0b0c7c2-…'
```

In a browser, straight from jsDelivr, as one ES2015 module:

```html
<script type="module">
  import { crypto } from 'https://cdn.jsdelivr.net/npm/@slnknrr/crypto-lib.js@0.1.0/.es6/index.js';

  const digest = await crypto.subtle.digest('SHA-256', [0x61, 0x62, 0x63]);
</script>
```

Prefer the native implementation where it exists:

```js
import { crypto as polyfill } from '@slnknrr/crypto-lib.js';

const webcrypto = globalThis.crypto && globalThis.crypto.subtle ? globalThis.crypto : polyfill;
```

`globalThis.crypto` is not replaced: the library only exports `crypto`, `SubtleCrypto` and `CryptoKey`.

## What is covered

| Algorithm | Operations | Key formats |
|---|---|---|
| RSASSA-PKCS1-v1_5, RSA-PSS | sign, verify, generateKey | spki, pkcs8, jwk |
| RSA-OAEP | encrypt, decrypt, wrapKey, unwrapKey, generateKey | spki, pkcs8, jwk |
| ECDSA (P-256, P-384, P-521) | sign, verify, generateKey | raw, spki, pkcs8, jwk |
| ECDH (P-256, P-384, P-521) | deriveBits, deriveKey, generateKey | raw, spki, pkcs8, jwk |
| Ed25519 | sign, verify, generateKey | raw, spki, pkcs8, jwk |
| X25519 | deriveBits, deriveKey, generateKey | raw, spki, pkcs8, jwk |
| AES-CTR, AES-CBC, AES-GCM | encrypt, decrypt, wrapKey, unwrapKey, generateKey | raw, jwk |
| AES-KW | wrapKey, unwrapKey, generateKey | raw, jwk |
| HMAC | sign, verify, generateKey | raw, jwk |
| SHA-1, SHA-256, SHA-384, SHA-512 | digest | |
| HKDF, PBKDF2 | deriveBits, deriveKey | raw |

Plus `crypto.getRandomValues()` and `crypto.randomUUID()`.

Not yet: the algorithms of the "Modern Algorithms in the Web Cryptography API" draft (ML-KEM, ML-DSA, `encapsulateKey`, `getPublicKey`, `supports`). They will follow once browsers ship them.

## Where it differs from the native API

Read this before you use it for anything that matters.

- **Randomness.** `getRandomValues`, key generation, IVs and salts come from a 64-bit linear congruential generator, not from a cryptographically secure source. Its state is seeded once from the best entropy at hand: a native `crypto.getRandomValues` (it works without HTTPS too), `Math.random`, the clock. The output is predictable to anyone who learns the state. The state is shared by every copy of the library on the page, under `Symbol.for('@slnknrr/crypto-lib.js/lcg')`.
- **ECDSA nonces are deterministic** (RFC 6979). Signatures do not depend on the generator above. They are ordinary ECDSA signatures, and every verifier accepts them.
- **Key material lives in the key object**, under `Symbol.for('@slnknrr/crypto-lib.js/key')`. Any object of the same shape `{ type, extractable, algorithm, usages, [key] }` works as a key. `extractable: false` is honoured by `exportKey` and `wrapKey`, but the bytes are readable by code on the page.
- **Not constant-time.** Big-number, AES-table and curve operations take time that depends on the data.
- **Where engines disagree, the specification wins.** For example, exporting a private key as `spki` or `raw` rejects with `InvalidAccessError`, a DER key with trailing bytes rejects with `DataError`, and JWK base64url is checked strictly.
- **Limits.**
  - AES-GCM accepts any non-empty IV.
  - RSA modulus length is 512 to 16384 bits; the public exponent is any odd number from 3 up.
  - HMAC key lengths must be whole bytes.
  - Multi-prime RSA keys are not supported.
- **Extra input.** `getRandomValues` also fills plain arrays and `{ length }` objects, one byte (0 to 255) per element.

Speed on a desktop (Node.js 24):

| Operation | Speed |
|---|---|
| SHA-256 | 52 MiB/s |
| AES-128-CTR | 109 MiB/s |
| AES-128-GCM | 12 MiB/s |
| PBKDF2-SHA-256, 100,000 iterations | 250 ms |
| RSA-2048 sign | 50 ms |
| RSA-2048 key generation | about 2 s |
| ECDSA P-256 sign | 8 ms |
| Ed25519 sign | 5 ms |

## Files

```
index.js                 crypto, SubtleCrypto, CryptoKey; algorithm table, parameter checks, errors
crypto/.getrandomvalues.js, .randomuuid.js, lcg.js
crypto/subtle/.<method>.js   the 12 subtle methods: encrypt, decrypt, sign, verify, digest, generateKey,
                             deriveKey, deriveBits, importKey, exportKey, wrapKey, unwrapKey
crypto/subtle/<algorithm>.js one file per algorithm, named as in the specification
crypto/subtle/bn.js, der.js, jwk.js, aes.js, rsa.js, ec.js   shared primitives
.es6/index.js            everything above as one ES2015 module, built by CI
```

The sources use only ES2015 built-ins. `.es6/index.js` is rebuilt on every push by `.github/workflows/es6.yml` (`npm run build`). The build lowers the syntax to ES2015, rejects any newer built-in, and runs a smoke test on the result.

## License

MIT, © 2026 Yury Slinkin.
