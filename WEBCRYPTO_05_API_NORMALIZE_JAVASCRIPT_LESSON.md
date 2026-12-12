# Lesson 05. Normalising algorithms

[All lessons](README.md#lessons) · previous: [04. Random values](WEBCRYPTO_04_RANDOM_LCG_JAVASCRIPT_LESSON.md) · next: [06. SHA-1 and SHA-2](WEBCRYPTO_06_HASH_SHA2_JAVASCRIPT_LESSON.md)

`subtle.encrypt({ name: 'aes-gcm', iv, tagLength: '128' }, key, data)`: before any byte is encrypted, the method has to answer which algorithm this is, whether it supports `encrypt`, which parameters it takes, what their types are, and whether this key may be used for it. The specification calls the first part "normalizing an algorithm". This lesson builds it once, for all 57 registered names, as a table.

## Goal

In `index.js`:

- `ALGORITHMS`: the table of names, operations, parameter dictionaries and modules;
- `DICTIONARIES`: the members of every parameter dictionary, with WebIDL types;
- `normalize(alg, op)`: the specification's normalisation, returning a fresh plain object;
- `implementation(name, op)`, `keyFormat(format, name)`;
- the key checks: `asKey`, `usable`, `usages`, `allow`, `nonempty`, `createKey`.

## API design

### A table, or registration by modules?

| Option | For | Against |
|---|---|---|
| Each module registers itself (`register('AES-GCM', {...})`) | adding an algorithm touches one file | import order becomes behaviour; a bundler that drops an "unused" module drops the algorithm; the full list exists nowhere |
| **One table in `index.js`** (chosen) | the whole API surface on one screen; the same shape as the specification's "registered algorithms" table; easy to review against it | adding an algorithm touches two files |

```js
const AES = { generateKey: 'AesKeyGenParams', importKey: null, exportKey: null, getKeyLength: 'AesDerivedKeyParams' };
function ops(base, own) { return Object.assign({}, base, own) }

const ALGORITHMS = [
	['AES-GCM', ops(AES, { encrypt: 'AesGcmParams', decrypt: 'AesGcmParams' }), aesGcm, 'raw-secret'],
	['HMAC', { sign: null, verify: null, generateKey: 'HmacKeyGenParams', importKey: 'HmacImportParams',
		exportKey: null, getKeyLength: 'HmacImportParams' }, hmac, 'raw-secret'],
	['SHA-256', { digest: null }, sha256],
	// … 54 more
];
```

Per algorithm: the operations it supports, the dictionary each one takes (`null`: just `{ name }`), the module, and which new-style format the old name `raw` stands for (lesson 09).

**An operation in the table but missing in the module rejects with `NotSupportedError`.** So the table can list everything the specification registers, while a module is still being written.

### Dictionaries as data, not classes

WebIDL dictionaries (`AesGcmParams`, `Pbkdf2Params`, …) have members with types and a required flag. Instead of a class per dictionary, one description per dictionary:

```js
const DICTIONARIES = {
	AesGcmParams: [['additionalData', 'bytes', 0], ['iv', 'bytes', 1], ['tagLength', 'octet', 0]],
	Pbkdf2Params: [['hash', 'hash', 1], ['iterations', 'ulong', 1], ['salt', 'bytes', 1]],
	CShakeParams: [['customization', 'bytes', 0], ['functionName', 'bytes', 0], ['outputLength', 'ulong!', 1]],
	// …
};
```

**The members are listed in lexicographic order**, because that is the order WebIDL converts them in. It matters when two members are wrong: the error is about the first one in that order, and a test against native will notice.

## The minimum of the standard

From the Web Crypto specification, "Algorithm normalization": given the operation and an `AlgorithmIdentifier`:

1. a string becomes `{ name: string }`;
2. `name` is required (`TypeError`);
3. the name is looked up **case-insensitively, ASCII only**, among the algorithms registered for that operation; not found → `NotSupportedError`;
4. the dictionary of that (algorithm, operation) converts the members by their WebIDL types; a missing required member or a bad value → `TypeError`;
5. members of type `HashAlgorithmIdentifier` are normalised recursively for `digest`;
6. the result is a **new object** with the registered spelling of the name.

WebIDL conversions used here:

| Type | Conversion |
|---|---|
| `unsigned long` / `unsigned short` / `octet` | `Number(v)`; NaN and ±∞ → 0; truncate; modulo 2^32 / 2^16 / 2^8 |
| `[EnforceRange]` variants | NaN, ±∞ or out of range → `TypeError` instead of wrapping |
| `BufferSource` | lesson 03's `bytes()` |
| `HashAlgorithmIdentifier` | `normalize(v, 'digest')` |
| `CryptoKey` | a shape check (`asKey`) |

The draft's newer dictionaries use `[EnforceRange]` (marked `ulong!` and `octet!` in the table): `tagLength: 300` wraps to 44 in `AesGcmParams` but is a `TypeError` in `AeadParams`. This difference is real, and it is the kind of thing only a table makes visible.

## Build it

```js
const BY_NAME = {};
for (const a of ALGORITHMS) BY_NAME[upper(a[0])] = { name: a[0], ops: a[1], impl: a[2], raw: a[3] };

function upper(s) { return s.replace(/[a-z]+/g, m => m.toUpperCase()); }

export function normalize(alg, op) {
	if (alg === null || typeof alg !== 'object' && typeof alg !== 'function') alg = { name: '' + alg };
	if (alg.name === undefined) throw new TypeError("Algorithm: required member name is undefined");
	const a = BY_NAME[upper(String(alg.name))];
	if (!a || a.ops[op] === undefined) throw error('NotSupportedError', 'Algorithm: unrecognized name');
	const r = { name: a.name };
	const dict = a.ops[op];
	if (dict) for (const m of DICTIONARIES[dict]) {
		const v = alg[m[0]];
		if (v === undefined) {
			if (m[2]) throw new TypeError(dict + ': required member ' + m[0] + ' is undefined');
			continue;
		}
		r[m[0]] = convert(v, m[1], dict + '.' + m[0]);
	}
	return r;
}
```

Details that each answer a test:

- **`upper` touches only `a-z`.** `'ſha-256'.toUpperCase()` is `'SHA-256'` (the long s folds to S in Unicode). The specification's comparison is ASCII-case-insensitive, so `'ſha-256'` must not match. Node uppercases all of Unicode and accepts it; this library does not.
- **`'' + alg`** for non-objects, so `digest(5, …)` looks up the name `"5"` and rejects with `NotSupportedError`, as native does, rather than crashing on `5.name`.
- **A fresh object.** Algorithms read only normalised members. A caller who passes `{ name, iv, foo }` and changes `iv` afterwards affects nothing, because `iv` was copied by `bytes()`.

```js
function integer(v, mod) {           // WebIDL unsigned, no [EnforceRange]
	let x = Number(v);
	if (!isFinite(x)) return 0;
	x = Math.trunc(x) % mod;
	return x < 0 ? x + mod : x;
}
export function enforce(v, max, where) {   // [EnforceRange]
	const x = Number(v);
	if (!isFinite(x)) throw new TypeError((where || 'value') + ': not a finite number');
	const t = Math.trunc(x);
	if (t < 0 || t > max) throw new TypeError((where || 'value') + ': out of range');
	return t + 0;                     // -0 → 0
}
```

### Keys and usages

```js
export function asKey(k, where) {
	if (k === null || typeof k !== 'object' || !(KEY in k) || !k.algorithm
		|| typeof k.algorithm.name !== 'string' || !k.usages)
		throw new TypeError((where || 'key') + ": not of type 'CryptoKey'");
	return k;
}

export function usable(k, alg, usage, where) {
	asKey(k, where);
	if (k.algorithm.name !== alg.name) throw error('InvalidAccessError', 'The requested operation is not valid for the provided key');
	if (Array.prototype.indexOf.call(k.usages, usage) < 0) throw error('InvalidAccessError', 'key.usages does not permit this operation');
	return k;
}
```

A key is checked **by shape**, not by `instanceof` (lesson 01: keys from other copies of the library, and the "similar objects" a caller builds).

```js
const USAGES = ['encrypt', 'decrypt', 'sign', 'verify', 'deriveKey', 'deriveBits', 'wrapKey', 'unwrapKey',
	'encapsulateKey', 'encapsulateBits', 'decapsulateKey', 'decapsulateBits'];

export function usages(list) {
	if (list === null || typeof list !== 'object' || typeof list.length !== 'number') throw new TypeError('keyUsages: not a sequence');
	const seen = {};
	for (let i = 0; i < list.length; i++) {
		const u = String(list[i]);
		if (USAGES.indexOf(u) < 0) throw new TypeError("keyUsages: '" + u + "' is not a valid KeyUsage");
		seen[u] = 1;
	}
	return USAGES.filter(u => seen[u]);
}
```

Three layers of usage errors, each with its own error and its own place:

| Check | Error | Where |
|---|---|---|
| not a known `KeyUsage` string | `TypeError` | `usages()`, in the method, before the algorithm runs |
| known, but not allowed for this algorithm or key type (`sign` on an AES key) | `SyntaxError` | `allow()`, called by the module |
| a secret or private key created with no usages | `SyntaxError` | `nonempty()`, in the method, **after** the module ran |

The result of `usages()` has no duplicates and is in one canonical order, so `key.usages` looks the same however the caller wrote the list (Chromium does the same).

### The order of the steps in a method

Now `.generatekey.js` reads like the specification:

```js
export function generateKey(algorithm, extractable, keyUsages) {
	return new Promise(resolve => {
		const alg = normalize(algorithm, 'generateKey');    // NotSupportedError, TypeError
		const list = usages(keyUsages);                     // TypeError
		resolve(nonempty(implementation(alg.name, 'generateKey')(alg, !!extractable, list)));  // SyntaxError last
	});
}
```

`deriveKey` is the longest: it normalises the derivation algorithm for `deriveBits`, the derived key's algorithm for `importKey` **and** for `getKeyLength`, checks the base key, asks the target algorithm how many bits it needs, derives them, and imports them as `raw-secret` (see `crypto/subtle/.derivekey.js`).

## Test it

`test/api.test.mjs` is the test of this lesson. Each case is a wrong call, compared by outcome with the native one:

```js
['unknown alg',             (s, k) => s.encrypt('FOO', k, d)],                       // NotSupportedError
['alg no name',             (s, k) => s.encrypt({ iv }, k, d)],                      // TypeError
['missing iv',              (s, k) => s.encrypt({ name: 'AES-GCM' }, k, d)],         // TypeError
['alg for other op',        (s, k) => s.encrypt('SHA-256', k, d)],                   // NotSupportedError
['wrong alg for key',       (s, k) => s.encrypt({ name: 'AES-CBC', iv: iv16 }, k, d)], // InvalidAccessError
['usage missing',           (s, k, e) => s.decrypt({ name: 'AES-GCM', iv }, e, d)],  // InvalidAccessError
['case-insensitive name',   (s, k) => s.encrypt({ name: 'aEs-GcM', iv }, k, d)],     // ok
['generateKey bad usage enum',  s => s.generateKey({ name: 'AES-GCM', length: 256 }, true, ['foo'])],  // TypeError
['generateKey disallowed usage', s => s.generateKey({ name: 'AES-GCM', length: 256 }, true, ['sign'])], // SyntaxError
['generateKey empty usages',     s => s.generateKey({ name: 'AES-GCM', length: 256 }, true, [])],       // SyntaxError
```

and the deliberate difference: `digest('ſha-256', …)` rejects here with `NotSupportedError`.

```
node test/run.mjs api
```

## Saves time

- **Write the dictionary members in lexicographic order from the start.** Reordering later changes which error wins, and every test of two wrong members shifts.
- **Make "listed but not implemented" a `NotSupportedError`.** You can write the whole table from the specification on day one and fill modules in any order; `supports()` (lesson 22) and the tests see an honest answer the whole time.
- **Test error cases with the same `same()` as results.** An error case is one line; there are more of them than success cases, and they are where implementations drift apart.

## Pitfalls

- **`toUpperCase()` is Unicode-aware.** For protocol identifiers, fold ASCII only.
- **Default values belong to the dictionary, not to the algorithm.** `tagLength` absent and `tagLength: undefined` are the same; `tagLength: null` is `Number(null)` = 0. Read members only through `normalize`.
- **`allow()` (`SyntaxError`) runs inside the module, `usable()` (`InvalidAccessError`) in the method.** Mixing them up gives the right error name in some algorithms only.

## Done when

- `node test/run.mjs api` passes once lessons 08 and 12 have added HMAC and AES (the test uses AES-GCM keys); until then, the `digest` and `generateKey` cases about unknown algorithms and usages already match native;
- the table lists all 57 names of the specification and the draft, most of them still answering `NotSupportedError`.
