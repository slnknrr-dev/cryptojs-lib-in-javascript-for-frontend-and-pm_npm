# R&D: pitfalls of writing cryptography in JavaScript

[README.md](README.md) · [IMPLEMENTATION_RND.md](IMPLEMENTATION_RND.md) · [WEBCRYPTO_API_RND.md](WEBCRYPTO_API_RND.md) · [WEB_CASES_RND.md](WEB_CASES_RND.md) · [POST_QUANTUM_RND.md](POST_QUANTUM_RND.md) · [HISTORY_RND.md](HISTORY_RND.md)

Real bugs found while writing this library, as "symptom → cause → rule". Every one of them passed a first look and some passed part of the tests. Each was caught by comparing the output with a native implementation or with published test vectors (see [IMPLEMENTATION_RND.md](IMPLEMENTATION_RND.md#how-it-is-checked)). They are not specific to this code: the same mistakes are easy to make in any cryptography written in JavaScript.

## Arithmetic on numbers and typed arrays

| Symptom | Cause | Rule |
|---|---|---|
| AES-GCM decrypts its own output, but not the native one, and only when the IV is not 12 bytes | the counter increment `++ctr[i] !== 0` on a `Uint8Array`: the expression is 256, not 0, so the carry into the next byte was lost. It shows only when the counter starts at a byte `0xff`, which happens with a non-12-byte IV (J0 is then a hash) | compare the stored value, not the expression: `(ctr[i] = (ctr[i] + 1) & 255) !== 0`. An assignment to a typed array evaluates to the right-hand side, not to what was stored |
| ChaCha20-Poly1305: the ciphertext is right, the tag is wrong | `h[0] += carry(h) * 5`: JavaScript reads `h[0]` **before** it calls `carry()`, and `carry()` changes `h[0]`, so the change was overwritten | a compound assignment and a call that changes the same element never share a statement: `const c = carry(h); h[0] += c * 5` |
| Big-number Montgomery multiplication 9× slower than it should be | a helper returned the high half through a module variable, and `%` was taken on doubles | split 32×32 products into 16-bit halves; `& 0xffff` and `>>> 0` are exact mod 2^32, `%` on a double is not what you want. Inline the inner loop: 0.93 → 0.106 ms per 2048-bit multiplication (checked) |
| SHA-512 slow or wrong in the low words | 64-bit words in one double lose precision | 64-bit words as pairs (hi, lo); add up to five low halves as doubles (exact below 2^53), then one carry `(lo - (lo >>> 0)) / 2^32` |

## Constants

| Symptom | Cause | Rule |
|---|---|---|
| The Ed25519 base point does not decode | the prime p was written as `'7f' + 'f'.repeat(62) + 'ed'`: one byte too long. The repeat count is invisible to the eye | check a constant by a property, not by reading it: `bitLength(p) = 255`, `p + 19 = 2^255`. Check the string length of every hex constant separately |
| (avoided) mistyped round constants of SHA-2 | 80 and 64 literals typed by hand | generate them from the definition once (integer cube and square roots of the primes) and keep the generated literals in the code |
| (avoided) mistyped AES S-box and T-tables | 4 KB of literals | compute them at load time by walking GF(2^8) by powers of 3; the comparison with native AES then checks them |

## Names and parameters

| Symptom | Cause | Rule |
|---|---|---|
| SLH-DSA SHA2 keys do not match the native ones | the SHAKE variant was detected as `s[2] === 'A'`: the third letter is `A` in both "SHA2" and "SHAKE" | compare a whole prefix: `s.slice(0, 5) === 'SHAKE'` |
| ML-KEM results differ from the native ones only in their key order | the result is a WebIDL dictionary, and dictionary members come out in **alphabetical** order: `{ ciphertext, sharedKey }` | build dictionary results in alphabetical member order; compare objects with their key order when the reference is native |
| HMAC, HKDF, PBKDF2, RSA and ECDSA with a SHA-3 hash fail with a `TypeError`, while `supports()` answers `true` | the hash table knew only SHA-1 and SHA-2, and the normalisation let SHA-3 through as a valid `hash` | one table for every hash, used by digest and by every algorithm that takes a `hash`; test `supports()` against the operation itself, not against the parameter rules |

## Tests that lie

| Symptom | Cause | Rule |
|---|---|---|
| False differences from Node in `supports()` | Node does not accept plain arrays (`salt: []`, `publicExponent: [1, 0, 1]`) where this library does | compare with the native side only on inputs both sides accept (`Uint8Array`); test the "similar objects" separately |
| A test regex silently matched the wrong thing | a backslash was lost when the test file was written by a shell heredoc (`'\d'` became `'d'`) | write code with backslashes through an editor, not a shell; in test regexes prefer `[0-9]` to `\d` |
| An error in the test looked like an error in the code | the failing call's arguments were not visible | wrap the native `subtle` in a `Proxy` that prints the arguments of a failed call |

## Speed

Measured on a desktop with Node.js 24. What was slow, why, and what helps.

| What | Measured | Cause | What helps |
|---|---|---|---|
| Keccak permutation | first version ≈ 5× a SHA-256 block | loops, `% 5`, branches in rho | fully unrolled, 50 local variables, generated by a script: ×3.6 faster. Do not roll it back into loops |
| SHA-256 | 52 MiB/s, against 217 for SHA-1 (expected 2×, not 4×) | the whole input is copied for the padding; possible deoptimisation in the rounds | pad only the last block; profile the rounds |
| PBKDF2-SHA-256 | 250 ms for 100,000 iterations | the inner and outer key blocks are hashed again every iteration | keep the hash state after the ipad and opad blocks (midstate): ≈ ×2 |
| AES-GCM | 12 MiB/s | GHASH bit by bit, 128 steps per block | a 4-bit table from H (Shoup's method): ≈ ×8 |
| Poly1305 | ChaCha20-Poly1305 at 22 MiB/s | two arrays allocated per block | 26-bit limbs without allocation |
| RSA key generation | ≈ 2 s for 2048 bits, with a large spread | a new random candidate for every attempt | an incremental search with a sieve from one random start |
| ML-DSA sign | ≈ 10 ms for ML-DSA-65 | the private key is decoded and the matrix A rebuilt on every call | cache both in the key material |
| SLH-DSA sign | 3–9 s for the "s" sets; SHAKE ≈ 1.6× slower than SHA2 | a sponge object and a concatenation for every call of F | a one-pass SHAKE256 for inputs up to 136 bytes; write the address straight into the block buffer |

## Not bugs, but surprises

| What | Why |
|---|---|
| `crypto.subtle` is `undefined`, while `crypto.getRandomValues` works | secure contexts: see [WEBCRYPTO_API_RND.md](WEBCRYPTO_API_RND.md#secure-context) |
| Engines disagree with the specification and with each other: short AES-GCM IVs, KMAC keys shorter than 4 bytes, Argon2 nonces shorter than 8 bytes, strict base64url in JWK, trailing bytes after DER | this library follows the specification; the list is in [README.md](README.md#where-it-differs-from-the-native-api) |
| An exception inside a `subtle` method must become a rejected promise, never a throw | the API contract; a polyfill that throws breaks `try/await` code that only expects rejections |
