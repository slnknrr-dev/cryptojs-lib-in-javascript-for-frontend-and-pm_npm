# R&D: thirty years of cryptography on the web

[README.md](README.md) · [PITFALLS_RND.md](PITFALLS_RND.md) · [IMPLEMENTATION_RND.md](IMPLEMENTATION_RND.md) · [WEBCRYPTO_API_RND.md](WEBCRYPTO_API_RND.md) · [WEB_CASES_RND.md](WEB_CASES_RND.md) · [POST_QUANTUM_RND.md](POST_QUANTUM_RND.md)

How the web got from 40-bit export ciphers to post-quantum key exchange by default, from 1996 to 2026, and what each step left behind in today's APIs. Only events that changed what web developers use; cryptography before the web is out of scope.

## The short version

| Period | What changed | What it left |
|---|---|---|
| 1995–2000 | SSL makes shopping on the web possible; export rules cripple it outside the US | the habit of negotiating algorithms, and with it downgrade attacks for twenty years |
| 2000–2008 | AES replaces DES; MD5 breaks; TLS 1.1 and 1.2 | AES-GCM and SHA-256 as the defaults that are still with us |
| 2008–2014 | attacks on real deployments: weak random numbers, CBC and compression oracles, Heartbleed | the lesson that implementations fail more often than algorithms |
| 2014–2018 | HTTPS becomes the norm; Web Crypto ships; modern curves arrive; TLS 1.3 | secure contexts, and with them `crypto.subtle` missing on `http://` |
| 2016–2026 | the post-quantum transition: competition, standards, hybrids, the Modern Algorithms draft | KEMs as a new primitive, and large keys and signatures |

## Timeline

### 1995–2000: SSL and export crypto

- **1995–1996.** Netscape ships SSL 2.0, then SSL 3.0 (1996). Encryption of HTTP traffic becomes possible for ordinary sites.
- **US export restrictions** limit exported browsers to 40-bit ciphers and 512-bit RSA key exchange. The rules are relaxed in **January 2000**, but the "export" cipher suites stay in servers for fifteen more years and come back as the FREAK and Logjam attacks in **2015**.
- **January 1999.** TLS 1.0 (RFC 2246): SSL 3.0 standardised by the IETF.
- **1999–2000.** bcrypt (1999) and PBKDF2 (RFC 2898, 2000): slow password hashing appears as an idea.

### 2000–2008: new standards, broken hashes

- **November 2001.** AES (FIPS 197). DES, broken by brute force in the late 1990s, is on its way out.
- **2004.** Practical collisions in MD5. In **2008** researchers use them to make a rogue certificate authority certificate; in **2012** the Flame malware uses an MD5 collision to forge a code-signing certificate.
- **2005.** The first theoretical attacks on SHA-1 start a slow migration to SHA-2.
- **2006, 2008.** TLS 1.1 (RFC 4346) fixes the predictable CBC IV; TLS 1.2 (RFC 5246) adds SHA-256 and authenticated encryption (AES-GCM suites, RFC 5288).
- **2006.** Curve25519 is published: fast, simple, hard to implement wrongly. It takes a decade to reach standards.

### 2008–2014: implementations fail

- **May 2008.** A Debian change to OpenSSL leaves the random generator with about 32,768 possible seeds: every key generated on Debian systems for two years is guessable. The lesson for every API since: randomness is the foundation.
- **2011–2013.** BEAST (CBC in TLS 1.0), CRIME and BREACH (compression), Lucky 13 (CBC timing): attacks on the composition of sound algorithms.
- **2012.** HSTS (RFC 6797) lets a site demand HTTPS.
- **2012.** Surveys of keys on the internet find RSA keys sharing prime factors, from devices with poor entropy at first boot.
- **2013.** The Dual_EC_DRBG generator is shown to carry a likely backdoor; trust in standards processes, and interest in transparent designs such as Curve25519, grow.
- **April 2014.** Heartbleed: a missing bounds check in OpenSSL leaks server memory, private keys included. **October 2014**: POODLE ends SSL 3.0 (formally deprecated by RFC 7568 in 2015).

### 2014–2018: HTTPS everywhere, crypto in the page

- **2012–2014.** The W3C Web Cryptography Working Group designs a promise-based API with non-extractable keys. Browsers ship it from **2014**; it becomes a W3C Recommendation in **January 2017**.
- **2015.** HTTP/2: browsers implement it only over TLS. **May 2015**: the JOSE and JWT RFCs (7515–7519) define JWK, JWS, JWE and JWT, the formats Web Crypto imports and exports.
- **2015.** Argon2 wins the Password Hashing Competition (standardised as RFC 9106 in 2021). SHA-3 is published as FIPS 202. ChaCha20-Poly1305 is standardised (RFC 7539) after Google deploys it in TLS for phones without AES hardware.
- **December 2015.** Let's Encrypt opens to the public: free, automated certificates. HTTPS stops being a cost.
- **2016–2017.** X25519 and X448 (RFC 7748, 2016), Ed25519 and Ed448 (RFC 8032, 2017). The Secure Contexts specification makes powerful features, `crypto.subtle` among them, HTTPS-only.
- **February 2017.** SHAttered: the first SHA-1 collision. Browsers have already stopped trusting SHA-1 certificates.
- **July 2018.** Chrome marks every HTTP page "Not secure".
- **August 2018.** TLS 1.3 (RFC 8446): one round trip, forward secrecy always, only AEAD ciphers, no RSA key transport, no compression, no renegotiation. Most of the attacks of the previous decade are removed by design.

### 2019–2026: passwordless, post-quantum

- **March 2019.** WebAuthn becomes a W3C Recommendation; passkeys follow from 2022. Public-key login moves into the browser and the operating system.
- **2020.** Node.js adds the Web Crypto API (`crypto.webcrypto`); Deno, Cloudflare Workers and Bun build on it. One crypto API now runs in the browser, on the server and at the edge.
- **December 2016 → July 2022.** NIST's post-quantum competition selects Kyber, Dilithium, Falcon and SPHINCS+.
- **2023–2025.** Ed25519 and X25519 arrive in the Web Crypto implementations of Safari, Firefox and Chrome.
- **2024.** Chrome turns on a hybrid X25519 + Kyber key exchange in TLS by default, then switches to the standard X25519MLKEM768; Firefox follows. A large share of browser TLS traffic becomes post-quantum for key exchange.
- **August 2024.** FIPS 203, 204 and 205: ML-KEM, ML-DSA and SLH-DSA. In **November 2024** NIST's draft transition plan (IR 8547) proposes deprecating quantum-vulnerable algorithms after 2030 and disallowing them after 2035.
- **2025–2026.** The WICG draft "Modern Algorithms in the Web Cryptography API" brings the post-quantum algorithms, hybrid KEMs, SHA-3, KMAC, Argon2, AES-OCB and ChaCha20-Poly1305 into Web Crypto, with `SubtleCrypto.supports()` to ask what an engine can do. This library implements its revision of October 2026.

## What thirty years teach

| Lesson | Seen in |
|---|---|
| Negotiation invites downgrades; fewer options are safer | export suites, FREAK, Logjam, POODLE; TLS 1.3 removing choices |
| Implementations break more often than algorithms | Debian's generator, Heartbleed, padding and timing oracles |
| Randomness is the first thing to get right | Debian 2008, shared RSA primes, ECDSA nonce reuse |
| Authenticated encryption, or nothing | CBC oracles; AEAD-only TLS 1.3 |
| Hashes age; plan the replacement before the collision | MD5 2004 → 2008, SHA-1 2005 → 2017 |
| Defaults matter more than options | Let's Encrypt, HTTPS-only features, hybrid TLS on by default |
| Make algorithms replaceable | the post-quantum transition, which every system with hard-coded RSA or ECDSA now pays for |

These are the reasons behind the advice in [WEB_CASES_RND.md](WEB_CASES_RND.md) and [POST_QUANTUM_RND.md](POST_QUANTUM_RND.md).
