# Lesson 03. Bytes in, bytes out

[All lessons](README.md#lessons) · previous: [02. Differential tests](WEBCRYPTO_02_TEST_DIFFERENTIAL_JAVASCRIPT_LESSON.md) · next: [04. Random values](WEBCRYPTO_04_RANDOM_LCG_JAVASCRIPT_LESSON.md)

Every value that crosses the API is bytes: data, keys, IVs, salts, signatures, results. Before any algorithm, one decision: what counts as bytes on the way in, and what goes out.

## Goal

Three helpers in `index.js`, used by every method and algorithm:

- `bytes(v)`: any accepted input → a **fresh copy** as a `Uint8Array`;
- `buffer(r)`: a module's `Uint8Array` result → the `ArrayBuffer` the API resolves with;
- `utf8(s)` / `unutf8(b)`: strings ↔ UTF-8 bytes, for JWK inside `wrapKey` and `unwrapKey`.

## API design

### What to accept

The specification's input type is `BufferSource`: an `ArrayBuffer` or any `ArrayBufferView` (typed arrays, `DataView`, Node's `Buffer`). Anything else is a `TypeError`.

| Option | For | Against |
|---|---|---|
| Strict `BufferSource` | identical to native; mistakes surface early | `digest('SHA-256', [0x61, 0x62, 0x63])` fails; so does a key that came from JSON as an array of numbers |
| **`BufferSource` plus any array-like of bytes** (chosen) | real inputs (decoded JSON, plain arrays, `arguments`-like objects) just work; `iv: [0, 0, 0, …]` in examples | code written against this library may not run on native `subtle`; tests must compare only on strict inputs (lesson 02) |
| Also strings | convenient for hashing text | ambiguous encoding (UTF-8? Latin-1? hex?); the native API never does it |

Strings stay a `TypeError`: the bytes of a string depend on an encoding, and guessing it is how signatures stop verifying between two systems. The caller writes `new TextEncoder().encode(s)`.

### Copy at once, or read later?

The specification says: "Let *data* be the result of getting a copy of the bytes held by the *data* parameter", **in the synchronous part of the method**, before the promise is returned. The reason is a time-of-check-to-time-of-use problem: a native implementation works on another thread, and the caller can change the buffer right after the call:

```js
const p = subtle.encrypt(params, key, buf);
buf.fill(0);                // must not change what gets encrypted
```

This library computes synchronously, so it would be correct even without a copy. It copies anyway, for two reasons: the result must not depend on an implementation detail that might change (a worker, chunking), and algorithm modules may then modify their input freely (pad in place, reuse buffers) without corrupting the caller's data.

### What to return

`subtle` methods resolve with an `ArrayBuffer`, never a typed array. Modules return `Uint8Array` (easier to build), and `buffer()` converts at the edge, without a copy when the array covers its whole buffer.

## Build it

```js
const toString = Object.prototype.toString;

export function bytes(v, where) {
	if (v !== null && typeof v === 'object') {
		if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength).slice();
		if (toString.call(v) === '[object ArrayBuffer]') return new Uint8Array(v.slice(0));
		if (typeof v.length === 'number') return Uint8Array.from(v);
	}
	throw new TypeError((where || 'data') + ': not a BufferSource or an array-like');
}
```

Line by line:

- **`ArrayBuffer.isView` first.** It covers every typed array, `DataView` and `Buffer`. The view may be a window into a larger buffer: `new Uint8Array(v.buffer, v.byteOffset, v.byteLength)` takes exactly its bytes, whatever its element type. A `Uint16Array` of 4 elements gives 8 bytes, as the specification wants. `.slice()` makes the copy.
- **`toString.call(v) === '[object ArrayBuffer]'` and not `instanceof ArrayBuffer`.** An `ArrayBuffer` from another realm (an iframe, a worker message, Node's `vm`) fails `instanceof`. The brand check works across realms.
- **Array-likes last**, through `Uint8Array.from`, which converts each element as a byte: `300` becomes `44` (mod 256), `-1` becomes `255`. That matches how typed arrays store numbers. Whether that is "right" for garbage input is debatable; it is at least predictable.
- **`where`** names the parameter in the message (`keyData: not a BufferSource…`), which saves a debugging step for the caller.

```js
export function buffer(r) {
	if (!ArrayBuffer.isView(r)) return r;
	return r.byteOffset === 0 && r.byteLength === r.buffer.byteLength
		? r.buffer
		: r.buffer.slice(r.byteOffset, r.byteOffset + r.byteLength);
}
```

A module that returns `out.subarray(0, n)` would otherwise leak the whole underlying buffer to the caller.

### UTF-8 without TextEncoder

`wrapKey('jwk', …)` serialises a JWK to JSON and encrypts its UTF-8 bytes; `unwrapKey` does the reverse. `TextEncoder` is not part of ECMAScript (it is a Web and Node API), so an ES2015 library cannot count on it. ES5's Annex B has a trick that works everywhere:

```js
export function utf8(s) {
	const b = unescape(encodeURIComponent(s)), r = new Uint8Array(b.length);
	for (let i = 0; i < b.length; i++) r[i] = b.charCodeAt(i);
	return r;
}

export function unutf8(b) {
	let s = '';
	for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode.apply(null, b.subarray(i, i + 8192));
	return decodeURIComponent(escape(s));
}
```

`encodeURIComponent` produces UTF-8 as `%XX` escapes; `unescape` turns each `%XX` into one character with that code, so the string's char codes are the UTF-8 bytes. The reverse decodes, and throws `URIError` on invalid UTF-8, which is what you want. The chunk of 8192 in `unutf8` keeps `apply` under the engines' argument limits.

The alternative is a hand-written UTF-8 encoder (about 30 lines with surrogate pairs). Prefer it if you also need to report *where* the encoding is invalid; here the trick is shorter and has no edge cases of its own.

## Test it

The input forms are covered across the test files, each time compared with native results for the strict forms:

- `test/sha2.test.mjs`: `subtle.digest(alg, Array.from(d))`, a plain array, against the native digest of the same bytes;
- `test/api.test.mjs`: `digest('SHA-256', 'abc')` must reject with `TypeError` on both sides; `encrypt(..., 5)` too;
- the copy semantics, worth one explicit check in your own tests:

```js
const buf = new Uint8Array([1, 2, 3]);
const p = crypto.subtle.digest('SHA-256', buf);
buf[0] = 9;
// the digest must be of [1, 2, 3]
```

- a view into a larger buffer: `digest('SHA-256', big.subarray(10, 20))` must hash 10 bytes, not the whole buffer. This is the most common bug in hand-written byte handling.

## Saves time

- **Decide the input rules in one function and use it everywhere.** If one algorithm accepts arrays and another does not, users find out one call at a time. `bytes()` is called by the methods, so modules never see anything but a `Uint8Array`.
- **Always handle `byteOffset`.** Never write `new Uint8Array(view.buffer)`. Node's `Buffer` objects are views into a shared 8 KB pool, so this bug shows up in Node with small inputs and nowhere else.

## Pitfalls

- `Uint8Array.from('abc')` is `[0, 0, 0]`: strings are array-likes of characters that convert to `NaN` → `0`. Which is one more reason the string check comes before the array-like branch, or (as here) strings never reach it because they are not objects.
- `new Uint8Array(arrayBuffer)` does not copy; `.slice()` does. Know which one you wrote.

## Done when

- `bytes()` accepts every typed array, `DataView`, `ArrayBuffer`, `Buffer`, a view with an offset, and a plain array; rejects strings, numbers, `null` with `TypeError`;
- a change to the input right after a call does not change the result;
- `buffer(u8.subarray(2, 5)).byteLength === 3`.
