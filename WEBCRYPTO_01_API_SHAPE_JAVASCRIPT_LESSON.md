# Lesson 01. The shape of the API

[All lessons](README.md#lessons) · next: [02. Differential tests](WEBCRYPTO_02_TEST_DIFFERENTIAL_JAVASCRIPT_LESSON.md)

This series rebuilds this repository, file by file, in 23 lessons: the Web Crypto API in plain JavaScript, from the empty folder to the post-quantum algorithms and the published package. Each lesson ends with code that runs and tests that pass.

You need: JavaScript with modules, promises, typed arrays and classes; Node.js 24 or newer (the tests compare against its native `crypto.subtle`). You do not need to know cryptography: each lesson explains as much of the algorithm as the code needs, with a pointer to the standard.

## Goal

At the end of this lesson the repository has:

- `index.js` with the exported `crypto`, `SubtleCrypto` and `CryptoKey`, and the helpers every algorithm will use;
- one file per API method in `crypto/` and `crypto/subtle/` (`.encrypt.js`, `.digest.js`, …), still without algorithms;
- the module contract every algorithm file will follow.

Nothing encrypts yet. What exists is the frame that the next 22 lessons fill in.

## API design

The first decisions are the ones that are expensive to change later. Each one below has real alternatives.

### Polyfill or ponyfill

| Option | What | For | Against |
|---|---|---|---|
| **Polyfill** | assign `globalThis.crypto.subtle` when it is missing | code using `crypto.subtle` works unchanged | changes the global object for every library on the page; on HTTPS pages the native one may be replaced or shadowed by mistake; two copies fight |
| **Ponyfill** (chosen) | export `crypto`; the caller decides | nothing global changes; native and JS can be used side by side and compared | the caller writes one line to pick |

The line the caller writes:

```js
import { crypto as polyfill } from '@slnknrr/webcryptoapi-impl.js';
const webcrypto = globalThis.crypto && globalThis.crypto.subtle ? globalThis.crypto : polyfill;
```

Being able to hold both side by side is also what makes the testing of lesson 02 possible.

### The same sync/async model, exactly

`crypto.getRandomValues` and `crypto.randomUUID` are synchronous; every `subtle` method returns a promise. A JavaScript implementation could make everything synchronous (it computes synchronously anyway) or everything asynchronous (uniform). Both break code written for the native API: `const id = crypto.randomUUID()` must be a string, `await subtle.digest(...)` must not throw before the `await`.

The rule that follows: **inside a `subtle` method, every error rejects the promise, nothing throws.** Not even a `TypeError` for a missing argument. The simplest way to get that for free:

```js
export function digest(algorithm, data) {
	return new Promise(resolve => {
		const alg = normalize(algorithm, 'digest');   // may throw
		data = bytes(data);                           // may throw
		resolve(buffer(implementation(alg.name, 'digest')(alg, data)));
	});
}
```

A throw inside the executor of `new Promise` becomes a rejection. Compare with an `async function`: it gives the same guarantee, but needs ES2017, and this library targets ES2015 (lesson 23).

### Classes only where the API needs them

The native objects have classes: `crypto.subtle instanceof SubtleCrypto`, `key instanceof CryptoKey`, and `new CryptoKey()` throws `TypeError: Illegal constructor`. Code checks these. So the classes exist, but they hold no logic:

```js
const TOKEN = {};

export class SubtleCrypto {
	constructor(t) { if (t !== TOKEN) throw new TypeError('Illegal constructor'); }
	digest(...args) { return digest(...args) }
	// … one line per method
	static supports(...args) { return supports(...args) }
}
const subtle = new SubtleCrypto(TOKEN);

export class crypto {
	static get subtle() { return subtle }
	static randomUUID(...args) { return randomUUID(...args) }
	static getRandomValues(...args) { return getRandomValues(...args) }
}
```

The private `TOKEN` lets the library create instances while user code cannot: the illegal constructor of the original, without private fields (ES2022).

Alternatives: a class per algorithm (`class AesGcm extends Cipher`), or classes for the parameter dictionaries (`new AesGcmParams(...)`). The specification has neither; they would be a second model to learn next to the one in the standard. Here every algorithm is a file of plain functions over bytes.

### Where the key material lives

A native `CryptoKey` hides its bytes inside the engine. JavaScript has no such place: the bytes must be in some object that page code can reach. The options:

| Option | For | Against |
|---|---|---|
| A `WeakMap` from key object to material | hidden from casual enumeration | not hidden from code on the page anyway; a key object that came from another copy of the library (another bundle) is not in this map |
| **A property under a registered symbol** (chosen) | any object `{ type, extractable, algorithm, usages, [KEY] }` is a key; works across copies of the library | the bytes are visible to anyone who looks |

```js
export const KEY = Symbol.for('@slnknrr/webcryptoapi-impl.js/key');
```

`Symbol.for` returns the same symbol in every copy of the library, so a key created by one bundle works in another. The honest consequence is written in the README: `extractable: false` is a rule that `exportKey` and `wrapKey` follow, not a protection. Lesson 08 builds the full key lifecycle on this.

### The specification wins over the engines

When Node, Chromium, Firefox and the text disagree (they do, see [WEBCRYPTO_API_RND.md](WEBCRYPTO_API_RND.md#where-engines-differ)), something has to decide. Here: the specification, and every deliberate difference from the reference engine is written down. "Do what Node does" would be easier to test and wrong in a browser.

## The minimum of the standard

Read once, quickly: the W3C Web Cryptography API, sections "Crypto interface", "SubtleCrypto interface" and "CryptoKey interface", and the method steps of `digest` and `encrypt`. The method steps are numbered algorithms: "1. Let *algorithm* be ... 2. Let *normalizedAlgorithm* be the result of normalizing an algorithm ... 3. If an error occurred, return a Promise rejected with *normalizedAlgorithm*". The files of `crypto/subtle/` follow these steps in the same order. Lesson 05 covers the normalisation.

## Build it

### The layout

```
index.js                     crypto, SubtleCrypto, CryptoKey; algorithm table, checks, errors
crypto/.getrandomvalues.js   crypto.getRandomValues   (lesson 04)
crypto/.randomuuid.js        crypto.randomUUID        (lesson 04)
crypto/lcg.js                the random generator     (lesson 04)
crypto/subtle/.<method>.js   one file per subtle method: .encrypt.js, .digest.js, …
crypto/subtle/<name>.js      one file per algorithm, named as in the specification: aes-gcm.js, rsa-pss.js, …
crypto/subtle/<primitive>.js shared code: bn.js, der.js, aes.js, keccak.js, …
```

The dot marks an API entry point: `.digest.js` is `subtle.digest`, `sha-256.js` is an algorithm. A file name tells where to look, and no file exists only to be short.

### The method files

Every `subtle` method has the same three steps: check and convert the arguments, call the algorithm's function, wrap the result. `.encrypt.js`:

```js
import { normalize, bytes, usable, implementation, buffer } from '../../index.js';

export function encrypt(algorithm, key, data) {
	return new Promise(resolve => {
		const alg = normalize(algorithm, 'encrypt');     // lesson 05
		data = bytes(data);                              // lesson 03: a copy, taken now
		usable(key, alg, 'encrypt');                     // right algorithm, usage present
		resolve(buffer(implementation(alg.name, 'encrypt')(alg, key, data)));
	});
}
```

Write the 17 of them now, even though no algorithm exists yet: `encrypt`, `decrypt`, `sign`, `verify`, `digest`, `generateKey`, `deriveKey`, `deriveBits`, `importKey`, `exportKey`, `wrapKey`, `unwrapKey`, `encapsulateKey`, `encapsulateBits`, `decapsulateKey`, `decapsulateBits`, `getPublicKey`, and the static `supports`. Copy the steps from the specification; the ones of the later lessons (`deriveKey`, `wrapKey`, the KEM methods) are longer but have the same shape.

### The module contract

An algorithm module exports synchronous functions over normalised parameters and byte copies, and returns bytes or a key. It never sees a promise.

```
encrypt(alg, key, data) / decrypt(alg, key, data)         → Uint8Array
sign(alg, key, data)                                       → Uint8Array
verify(alg, key, signature, data)                          → boolean
digest(alg, data)                                          → Uint8Array
generateKey(alg, extractable, usages)                      → CryptoKey | { publicKey, privateKey }
deriveBits(alg, key, length)                               → Uint8Array
importKey(format, keyData, alg, extractable, usages)       → CryptoKey   (keyData: object for jwk, bytes otherwise)
exportKey(format, key)                                     → Uint8Array | JsonWebKey
getKeyLength(alg)                                          → number | null
encapsulate(alg, key) / decapsulate(alg, key, ciphertext)  (lesson 20)
```

The split is the point: the method files know the API (argument order, promises, error order), the algorithm files know the bytes. You can test an algorithm module by calling its functions directly, without promises, as `test/sha2.test.mjs` does with `sha256()`.

### The helpers in `index.js`

Write their signatures now, fill them in over the next lessons:

| Helper | Lesson |
|---|---|
| `error(name, message)`: a `DOMException` with that name, or an `Error` where `DOMException` is missing | here |
| `bytes(v)`, `buffer(r)`, `utf8(s)` | 03 |
| `normalize(alg, op)`, `implementation(name, op)`, `keyFormat(format, name)` | 05 |
| `createKey(...)`, `asKey(k)`, `usable(k, alg, usage)`, `usages(list)`, `allow(list, allowed)`, `nonempty(result)` | 05, 08 |
| `hash(name)`: the hash functions for HMAC, HKDF, RSA, … | 06 |

```js
export function error(name, message) {
	if (typeof DOMException === 'function') return new DOMException(message, name);
	const e = new Error(message);
	e.name = name;
	return e;
}
```

Callers match on `e.name` (`OperationError`, `DataError`, …), so the name is part of the API. `DOMException` exists in browsers and Node 17+, not in every older engine; the fallback keeps the name.

## Test it

There is nothing cryptographic to test yet, but the frame itself has a contract, and `test/api.test.mjs` checks it against the native API:

- `crypto.subtle instanceof SubtleCrypto`;
- `new CryptoKey()` and `new SubtleCrypto()` throw `TypeError`;
- every invalid call **rejects** with the same error name as the native one and never throws synchronously.

The last check is the one to copy into your own projects. It runs every call through a helper that tells a synchronous throw from a rejection:

```js
const outcome = async f => {
	let p;
	try { p = f(); } catch (e) { return 'SYNC-THROW ' + e.name; }
	if (!(p instanceof Promise)) return 'NOT-PROMISE';
	try { await p; return 'ok'; } catch (e) { return e.name; }
};
```

and compares `outcome(() => native.encrypt(...))` with `outcome(() => ours.encrypt(...))`. Lesson 02 turns this into the method of the whole series.

```
node test/api.test.mjs
```

It passes only once the algorithms of later lessons exist; for now, run it to see what it expects.

## Saves time

- **Write all 17 method files first, from the specification's steps, before any algorithm.** The order of checks (which error wins when two things are wrong) is decided there once. Doing it per algorithm gives 60 slightly different orders.
- **Keep promises out of algorithm modules.** Synchronous functions are trivial to test, benchmark and call from other algorithms (HKDF calls HMAC, RSA calls SHA).

## Pitfalls

- An `async` method that does its checks before the first `await` still rejects, but an ordinary function that throws before `return new Promise(...)` does not: the caller gets a synchronous exception. The executor of `new Promise` is the place for every check.
- `instanceof CryptoKey` on a key from another copy of the library is `false`. Check keys by shape (`asKey` in lesson 05), not by class.

## Done when

- `index.js` exports `crypto`, `SubtleCrypto`, `CryptoKey`, `KEY`, `error`, and the stubs of the helpers;
- the 17 method files exist and each returns a promise;
- `crypto.subtle.digest('SHA-256', [])` returns a promise that rejects with `NotSupportedError` (no algorithm yet), and `new CryptoKey()` throws `TypeError`.
