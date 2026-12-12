# R&D: post-quantum cryptography for web developers

[README.md](README.md) · [PITFALLS_RND.md](PITFALLS_RND.md) · [IMPLEMENTATION_RND.md](IMPLEMENTATION_RND.md) · [WEBCRYPTO_API_RND.md](WEBCRYPTO_API_RND.md) · [WEB_CASES_RND.md](WEB_CASES_RND.md) · [HISTORY_RND.md](HISTORY_RND.md)

What the new algorithms are, what they cost in bytes and milliseconds, and what a web project should do about them now. No lattice mathematics and no predictions of when RSA falls.

## Why now

A large quantum computer would break RSA, finite-field Diffie-Hellman and every elliptic curve (ECDSA, ECDH, Ed25519, X25519): Shor's algorithm solves factoring and discrete logarithms. Symmetric algorithms and hashes are only weakened (Grover's algorithm halves the security level in the best case), so AES-256 and SHA-256 stay.

The pressure is already here for one reason: **harvest now, decrypt later.** Traffic recorded today can be decrypted when such a computer exists. Key exchange protects today's secrets in the future, so it moves first. Signatures only need to be unforgeable at the moment they are checked, so they can move later.

## The standards

NIST published the first three in August 2024:

| Standard | Algorithm | Replaces | Built on |
|---|---|---|---|
| FIPS 203 | ML-KEM (from Kyber) | ECDH, X25519, RSA key transport | module lattices |
| FIPS 204 | ML-DSA (from Dilithium) | ECDSA, Ed25519, RSA signatures | module lattices |
| FIPS 205 | SLH-DSA (from SPHINCS+) | the same, as a conservative fallback | hash functions only |

A KEM (key encapsulation mechanism) is not Diffie-Hellman: the sender gets a fresh shared secret and a ciphertext that carries it, and only the holder of the private key can recover the secret from the ciphertext. In Web Crypto terms: `encapsulateKey` on one side, `decapsulateKey` on the other.

## The cost

Sizes in bytes. Classical algorithms for comparison.

| Algorithm | Public key | Ciphertext / signature | NIST category |
|---|---|---|---|
| X25519 | 32 | 32 | ≈ 1 (classical only) |
| ML-KEM-512 | 800 | 768 | 1 |
| ML-KEM-768 | 1,184 | 1,088 | 3 |
| ML-KEM-1024 | 1,568 | 1,568 | 5 |
| Ed25519 | 32 | 64 | ≈ 1 (classical only) |
| ML-DSA-44 | 1,312 | 2,420 | 2 |
| ML-DSA-65 | 1,952 | 3,309 | 3 |
| ML-DSA-87 | 2,592 | 4,627 | 5 |
| SLH-DSA-SHA2-128s | 32 | 7,856 | 1 |
| SLH-DSA-SHA2-128f | 32 | 17,088 | 1 |

Speed in this library, plain JavaScript on a desktop with Node.js 24:

| Operation | Time |
|---|---|
| ML-KEM-768 encapsulate / decapsulate | 0.5 ms / 0.3 ms |
| ML-DSA-65 sign / verify | 10 ms / 1.4 ms |
| SLH-DSA-SHA2-128f sign | 170 ms |
| SLH-DSA-SHA2-128s sign | 3.4 s |
| for comparison: Ed25519 sign / X448 | 5 ms / 12 ms |

The lesson: **ML-KEM is fast**, an order of magnitude faster than the curve operations here, even in JavaScript; its cost is bytes, not time. **ML-DSA** is usable everywhere signatures are not counted in thousands per second. **SLH-DSA** is for rare, long-lived signatures (firmware, release keys, roots), where its reliance on hashes alone is worth seconds and kilobytes.

## Hybrids

Lattice schemes are young compared with elliptic curves. A hybrid combines both, so the result holds if either survives:

| Hybrid | Combines | Where |
|---|---|---|
| X25519MLKEM768 | X25519 + ML-KEM-768 | TLS 1.3 key exchange, on by default in current Chrome and Firefox |
| MLKEM768-X25519, MLKEM768-P256, MLKEM1024-P384 | the same idea, as KEMs | the Modern Algorithms draft of Web Crypto, from the CFRG hybrid KEM drafts; implemented in this library |

For a new protocol, a hybrid KEM is the default choice for key exchange today.

## In the browser

The WICG draft "Modern Algorithms in the Web Cryptography API" adds ML-KEM, ML-DSA and SLH-DSA, the hybrids, the KEM methods (`encapsulateKey`, `encapsulateBits`, `decapsulateKey`, `decapsulateBits`), `getPublicKey`, `SubtleCrypto.supports` and the formats `raw-public`, `raw-private`, `raw-seed`, `raw-secret`. Along with them come SHA-3, cSHAKE, TurboSHAKE, KangarooTwelve, KMAC, AES-OCB, ChaCha20-Poly1305 and Argon2.

Engines ship these step by step. Until they all do, code can be written against the draft's API now, with this library where the engine lacks the algorithm, and check with `SubtleCrypto.supports()` which side to use.

Keys of the new algorithms are best stored as **seeds**: 64 bytes for ML-KEM, 32 for ML-DSA and the hybrids. The expanded key is derived from the seed, and the seed form is the one the draft exports.

## What a web project should do

| Horizon | Action |
|---|---|
| Now | Inventory where public-key cryptography is used: TLS, tokens, stored encrypted data, end-to-end messaging, signed updates |
| Now | Let TLS take care of itself: keep servers and CDNs current, so the hybrid key exchange is negotiated |
| Now | Data encrypted for years under a key exchanged with ECDH or RSA: move to a hybrid KEM |
| Soon | Make algorithms replaceable: store the algorithm name with every key and ciphertext, version your token formats |
| Later | Signatures: ML-DSA for new long-lived keys once the verifiers you depend on accept it; keep classical signatures alongside during the transition |
| Never | Invent a custom combination of algorithms; use a standard hybrid |

NIST's draft transition plan (IR 8547) marks the quantum-vulnerable algorithms as deprecated after 2030 and disallowed after 2035. Systems with long lifetimes are being planned around those dates now.
