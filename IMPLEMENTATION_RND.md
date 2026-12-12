# R&D: how cryptography is written here

[README.md](README.md) · [PITFALLS_RND.md](PITFALLS_RND.md) · [WEBCRYPTO_API_RND.md](WEBCRYPTO_API_RND.md) · [WEB_CASES_RND.md](WEB_CASES_RND.md) · [POST_QUANTUM_RND.md](POST_QUANTUM_RND.md) · [HISTORY_RND.md](HISTORY_RND.md)

The principles behind this library, why each one was chosen, and how the result is checked. This is the author's position on writing cryptography in plain JavaScript, not a survey of the field.

## Principles

| Principle | Why |
|---|---|
| **The original API, one to one.** Synchronous where the original is synchronous (`getRandomValues`, `randomUUID`, `SubtleCrypto.supports`), a promise where it returns one; every error rejects, never throws | code written for the native API must work unchanged, and switch back to it unchanged |
| **The specification wins over engines.** Where Node, Chromium and the text disagree, the text is followed and the difference is written down | engines differ from each other; one of them is not a contract |
| **Similar objects are taken seriously.** An array-like of bytes works where the original wants a `BufferSource` | the inputs of real code are often plain arrays and decoded JSON |
| **Plain functions over bytes, no class hierarchy.** Classes exist only where the API needs them (`crypto`, `SubtleCrypto`, `CryptoKey`); parameter dictionaries are checked, not instantiated | the code reads as the algorithm; nothing to learn between the specification and the source |
| **No dependencies.** One development dependency, the bundler | the code that runs is the code in the repository |
| **ES2015 built-ins only.** No `BigInt`, no `padStart`, no `Array.prototype.includes` in the sources; the build rejects any newer built-in | older engines are exactly where a polyfill is needed; a bundler lowers syntax, not built-ins |
| **Files by the specification's terms.** `.<method>.js` is an API method, `<algorithm>.js` is named as in the specification, shared primitives are their own files (`bn.js`, `der.js`, `aes.js`, `keccak.js`), the glue stays in `index.js` | a file name says where to look; no file exists only to be small |

## The module contract

Every algorithm module exports synchronous functions over already-normalised parameters and copies of the input bytes, and returns bytes or a key:

```
encrypt/decrypt(alg, key, data)                 sign(alg, key, data)
verify(alg, key, signature, data) → boolean      digest(alg, data)
generateKey(alg, extractable, usages)           deriveBits(alg, key, length)
importKey(format, keyData, alg, extractable, usages)   exportKey(format, key)
getKeyLength(alg)                               encapsulate/decapsulate(…)
```

The methods in `crypto/subtle/.<method>.js` do the order of checks the specification prescribes (algorithm, usage, key type, extractable) and turn the result into a promise. A module never deals with promises, and the glue never deals with bytes.

## Arithmetic without BigInt

`BigInt` is ES2020 and its speed differs a lot between engines. RSA, the elliptic curves and Ed448 run on `bn.js`: arrays of 32-bit limbs.

- **Multiplication.** A 32×32 product does not fit a double, so each factor is split into 16-bit halves. `& 0xffff` and `>>> 0` are exact mod 2^32; `%` on a double is avoided.
- **Montgomery.** `-m^-1 mod 2^32` by Newton's method with `Math.imul`: an odd m is its own inverse mod 8, four steps reach 48 bits. The inner loops are inlined: a 2048-bit Montgomery multiplication takes 0.106 ms, a 2048-bit modular exponentiation about 260 ms.
- **Windows.** A 4-bit window in exponentiation: a nibble never crosses a limb, because 32 is divisible by 4.
- **Checked** against `BigInt` in Node on random numbers from 0 to 2048 bits: more than 5,500 comparisons.

64-bit hash words (SHA-512, Keccak) are pairs of 32-bit halves. The lattice algorithms (ML-KEM, ML-DSA) need only small modular arithmetic and run on typed arrays.

## Speed without allocation

| Technique | Where |
|---|---|
| Generate code that is too regular to write by hand: the Keccak permutation fully unrolled on 50 local variables, ×3.6 faster than loops | `keccak.js` |
| Keep a hash state after a fixed prefix (midstate) instead of hashing it again | SLH-DSA (SHA-256 and SHA-512 of the public seed) |
| Compute tables at load time instead of shipping literals | AES S-box and T-tables |
| CRT for RSA private operations, and a check of the result with the public exponent (cheap with e = 65537, and it catches faults) | `rsa.js` |
| Deterministic ECDSA nonces (RFC 6979): signatures do not depend on the random generator | `ecdsa.js` |

What is still slow, and what would help, is in [PITFALLS_RND.md](PITFALLS_RND.md#speed).

## How it is checked

Cryptographic code that is wrong usually still returns bytes of the right length. The only defence is an independent reference.

1. **Probe the reference first.** A script calls the native `crypto.subtle` of Node with the edge cases (empty input, wrong lengths, wrong key types, odd parameters) and records results and error names.
2. **Compare call by call.** The same calls on this library: the bytes of every output, every exported key, and the name of every error. About 7,500 comparisons in total.
3. **Round trips with the reference.** A key generated natively is imported here and exported back, byte for byte; a ciphertext from one side is decrypted by the other; a signature from one side is verified by the other.
4. **Published vectors** where no engine has the algorithm yet: NIST for SHA-3 and the post-quantum algorithms, RFC 8032 and 7748 for Ed448 and X448, RFC 9106 for Argon2, RFC 9861 for TurboSHAKE and KangarooTwelve, the appendix of the hybrid KEM draft for the hybrids.
5. **Every length.** Hashes are checked for every input length from 0 to 300 bytes: every block and padding boundary.
6. **The built artefact too.** The ES2015 build is checked for newer built-ins and runs a smoke test in CI; the full test sets run on it as well.

A difference from the reference is either a bug or a decision. Decisions are listed in [README.md](README.md#where-it-differs-from-the-native-api).

## What this approach does not give

- **No constant time.** Big numbers, AES tables, curves and lattices take time that depends on the data. JavaScript engines give no timing guarantees anyway: JIT tiers, garbage collection and deoptimisation change timings under the code.
- **No secure memory.** Key bytes live in ordinary arrays; they can be read by any code on the page and are never wiped.
- **No cryptographically secure randomness of its own.** The generator is a seeded LCG (see [README.md](README.md#where-it-differs-from-the-native-api)); it is a deliberate choice for pages that have no secure context.
- **No audit.** Agreement with a reference shows that the results are right, not that the code is safe against an attacker on the same machine.

Where a native implementation exists, use it: see [WEB_CASES_RND.md](WEB_CASES_RND.md#when-to-use-this-library).
