# JavaScript CV: webcryptoapi-impl.js

**Yury Slinkin** · [website](https://slnknrr-dev.github.io/public-link/personal-site) · [GitHub](https://github.com/slnknrr-dev) · slnknrr.dev@gmail.com

What this repository shows about its author as a JavaScript programmer. Every point links to the code or the measurement behind it. Other repositories have their own `JAVASCRIPT_CV.md`: [all of them](https://slnknrr-dev.github.io/public-link/cv-on-github/javascript).

**In one line:** the Web Crypto API, including the post-quantum algorithms of the Modern Algorithms draft, reimplemented in plain JavaScript (about 5,300 lines, no dependencies, ES2015), checked call by call against the native implementation of Node.js, built and published by CI.

## The language, close to the metal

| What | Where |
|---|---|
| Exact 64-bit and multi-precision arithmetic on doubles: 16-bit splits with every intermediate bound proven below 2⁵³, `Math.imul`, `>>> 0`, carries without branches | [crypto/subtle/bn.js](crypto/subtle/bn.js), [crypto/lcg.js](crypto/lcg.js), [crypto/subtle/sha-512.js](crypto/subtle/sha-512.js), [crypto/subtle/argon2.js](crypto/subtle/argon2.js) |
| Typed arrays as the data model: views with offsets, in-place block functions, no copies in the hot loops | [crypto/subtle/aes.js](crypto/subtle/aes.js), [index.js](index.js) (`bytes`, `buffer`) |
| Big numbers without `BigInt`: limbs in `Uint32Array`, Montgomery multiplication, windowed exponentiation | [crypto/subtle/bn.js](crypto/subtle/bn.js) |
| ES2015 built-ins only, enforced on the bundle; the global object found without `globalThis`; UTF-8 without `TextEncoder` | [build.mjs](build.mjs), [crypto/lcg.js](crypto/lcg.js), [index.js](index.js) (`utf8`) |
| Code generation where code is a table: the Keccak permutation unrolled on 50 locals, constants computed from their definition | [tools/gen-keccak-permute.cjs](tools/gen-keccak-permute.cjs), [tools/gen-sha-constants.mjs](tools/gen-sha-constants.mjs) |
| Promise semantics exactly as the standard: synchronous checks inside the executor, so every error rejects and nothing throws | [crypto/subtle/.encrypt.js](crypto/subtle/.encrypt.js) and the other method files |

## Performance, measured

| Change | Result |
|---|---|
| Inlined multiply-accumulate, factors split once per call, no `%` on doubles | 2048-bit Montgomery multiplication 0.93 → 0.106 ms; 2048-bit `powmod` 2–3 s → about 260 ms |
| Generated, fully unrolled Keccak permutation | ×3.6 against the loop version |
| Hash midstates reused across calls | SLH-DSA: the block shared by every SHA-2 call is compressed once per key, not once per call |

Speeds of every algorithm: [README.md](README.md#where-it-differs-from-the-native-api). What is still slow and why: [PITFALLS_RND.md](PITFALLS_RND.md#speed).

## API design

- A standard reproduced to the letter: 17 methods, 57 algorithm names, WebIDL dictionary conversion in its member order, `[EnforceRange]`, ASCII-only case folding, the order in which errors win. One table drives it: [index.js](index.js).
- Ponyfill, not polyfill: nothing global changes; native and JS side by side ([lesson 01](WEBCRYPTO_01_API_SHAPE_JAVASCRIPT_LESSON.md)).
- Where engines and the specification disagree, the specification wins and each difference is written down: [README.md](README.md#where-it-differs-from-the-native-api).
- One feature-detection function, `SubtleCrypto.supports()`, answering from the same checks the operations run ([lesson 22](WEBCRYPTO_22_API_SUPPORTS_JAVASCRIPT_LESSON.md)).

## Testing

- About 13,000 checks against the native `crypto.subtle` of Node.js 24 (outputs, keys in every format byte for byte, error names) and against the vectors of NIST, the RFCs and the drafts where Node has no implementation: [test/](test/), `npm test`.
- The method, and the real bugs it caught (a lost carry in AES-GCM, a compound assignment in Poly1305, a constant one byte too long): [lesson 02](WEBCRYPTO_02_TEST_DIFFERENTIAL_JAVASCRIPT_LESSON.md), [PITFALLS_RND.md](PITFALLS_RND.md).
- `BigInt` used as the oracle of the big-number code, never in the code itself: [test/bn.test.mjs](test/bn.test.mjs).

## Delivery

- One ES2015 module built by esbuild, checked for newer built-ins and smoke-tested in the build itself, rebuilt by GitHub Actions on every push: [build.mjs](build.mjs), [.github/workflows/es6.yml](.github/workflows/es6.yml).
- npm releases from a version tag with trusted publishing (no token), provenance, and a check that only allowlisted files are packed: [.github/workflows/npm.yml](.github/workflows/npm.yml).
- A demo and in-page tools as single HTML files with the library inside, on GitHub Pages, working offline through a service worker: [DEMO.html](DEMO.html), [TOOLS.html](TOOLS.html), [site.mjs](site.mjs).

## Explaining it

- 23 lessons that rebuild the repository file by file, with the design decisions and their alternatives: [README.md](README.md#lessons).
- Six research and design notes, from everyday web cases to thirty years of cryptography on the web: [README.md](README.md#research-and-design).

## Honest limits

Not constant-time, no secure memory, a seeded LCG instead of a CSPRNG, no audit: chosen for pages without a secure context and stated in [README.md](README.md#where-it-differs-from-the-native-api) and [IMPLEMENTATION_RND.md](IMPLEMENTATION_RND.md#what-this-approach-does-not-give).

Contact: slnknrr.dev@gmail.com
