# Lesson 02. Differential tests

[All lessons](README.md#lessons) · previous: [01. The shape of the API](WEBCRYPTO_01_API_SHAPE_JAVASCRIPT_LESSON.md) · next: [03. Bytes in, bytes out](WEBCRYPTO_03_BYTES_BUFFERSOURCE_JAVASCRIPT_LESSON.md)

This lesson comes before any algorithm on purpose. Cryptographic code that is wrong almost never crashes: it returns bytes of the right length that happen to be wrong. Without an independent reference, a bug ships. Every bug listed in [PITFALLS_RND.md](PITFALLS_RND.md) was caught by the method of this lesson.

## Goal

- `test/run.mjs`: runs the test files, each in its own process, and sums up; `npm test` and `npm run test:fast`;
- the pattern every test file of the series follows: compare this library with the native `crypto.subtle` of Node.js, call by call, on outputs, keys and error names;
- the habit of probing the reference before writing the code.

## API design: what is the reference?

| Reference | For | Against |
|---|---|---|
| Expected values written by hand | no dependency | you test your understanding against itself; edge cases are exactly what you do not think of |
| Published test vectors (NIST, RFC) | authoritative, cover the core algorithm | few, fixed inputs; say nothing about the API (argument checks, error names, formats) |
| **A native implementation of the same API** (chosen as the main one) | unlimited random inputs; covers the API too: errors, formats, key properties | an engine has its own deviations from the specification, which must be recognised and listed |
| Another JavaScript library | available everywhere | may share your misreadings; different API |

So the series uses two: **Node's native `crypto.subtle` for everything it has, and published vectors for what it lacks** (some post-quantum algorithms, TurboSHAKE, the hybrid KEMs). Node 24 is the minimum: it has the Modern Algorithms draft's ML-KEM, ML-DSA, SHA-3, KMAC, ChaCha20-Poly1305 and Argon2.

Where Node and the specification disagree, the test does not silently follow Node. It lists the case and the expected result next to the comparison (see `OURS` and `KNOWN` at the top of `test/modern.test.mjs`). The list doubles as documentation of the differences, and it ends up in the README.

## The method

### 1. Probe the reference first

Before writing an algorithm, ask the native implementation how it behaves on the edges: empty input, wrong lengths, the wrong key type, a usage the key does not have, odd parameter values. A ten-line script:

```js
const N = globalThis.crypto.subtle;
const res = async f => { try { return 'ok:' + Buffer.from(await f()).toString('hex'); } catch (e) { return e.name; } };
const k = await N.importKey('raw', new Uint8Array(16), 'AES-GCM', false, ['encrypt']);
for (const ivLen of [0, 1, 8, 12, 16, 100])
	console.log(ivLen, await res(() => N.encrypt({ name: 'AES-GCM', iv: new Uint8Array(ivLen) }, k, [])));
```

The answers (here: an empty IV is an `OperationError`, Node rejects IVs shorter than 12 bytes while the specification allows them) become requirements before the first line of the algorithm. Reading the specification tells you what should happen; probing tells you what you will be compared with.

### 2. Compare call by call

The core of every test file is a function that runs the same call on both sides and compares a printable outcome:

```js
const O = ours.subtle, N = globalThis.crypto.subtle;
const res = async f => {
	try {
		const r = await f();
		return r instanceof ArrayBuffer ? 'ok:' + hex(r)
			: r && r.algorithm ? 'ok:' + JSON.stringify(r.algorithm) + r.usages
			: 'ok:' + JSON.stringify(r);
	} catch (e) { return e.name; }
};
const same = async (name, f) => {
	const a = await res(() => f(N)), b = await res(() => f(O));
	ok(name, a === b, `native=${a} ours=${b}`);
};

await same('gcm iv 0', s => s.encrypt({ name: 'AES-GCM', iv: [] }, key(s), data));
```

`f` receives the `subtle` object and builds the whole call, keys included, on that side. One line per case, and an error case is as cheap to write as a success case: the outcome of a rejection is its error name.

### 3. Cross the boundary

Comparing outputs is not enough when the output is random (key generation, RSA-OAEP, randomized signatures). Then cross over:

- a key generated natively is **imported here and exported back, byte for byte**: this checks the DER and JWK code and the key material at once (`test/rsa.test.mjs`, `test/ec.test.mjs`);
- a ciphertext of one side is **decrypted by the other**;
- a signature of one side is **verified by the other**;
- a shared secret derived on both sides from swapped key pairs must match.

### 4. Sweep every boundary

For anything that works in blocks, test every length across the boundaries, not a few "typical" ones. `test/sha2.test.mjs` hashes every input length from 0 to 300 bytes: every position of the padding in the first, second and third block. That sweep costs one loop and catches the classic off-by-one at 55, 56, 63, 64 bytes for SHA-256.

### 5. Published vectors where there is no engine

```js
// RFC 9861, KangarooTwelve: KT128(M = ptn(17^3 bytes), C = empty, 32)
eq('KT128 ptn(17^3)', hex(K.kt(128, ptn(4913), new Uint8Array(0), 32)), '…expected hex…');
```

Copy vectors from the standard's own appendix, never from another implementation's test file.

### 6. Check the built artefact too

The package ships `.es6/index.js`, a bundle lowered to ES2015 (lesson 23). A bug can appear only there. CI runs a smoke test on it; the full tests can run on it by pointing the import at the bundle.

## Build it: the runner

`test/run.mjs` starts each file in its own process. Separate processes keep a crash or a global change (the random generator's seed, lesson 04) in one file from leaking into the next, and they let you run one layer while you work on it.

```js
const r = spawnSync(process.execPath, ['--no-warnings', file, ...(part ? [part] : [])], { encoding: 'utf8' });
```

`--no-warnings` hides Node's "experimental feature" warnings for its newer algorithms; they are about Node, not about the code under test.

Every test file follows the same small contract:

```js
let fail = 0, n = 0;
const ok = (name, cond, extra = '') => { n++; if (!cond) { fail++; if (fail < 20) console.log('FAIL', name, extra); } };
// … checks …
console.log(fail ? `FAILED ${fail}/${n}` : `OK ${n} checks`);
process.exitCode = fail ? 1 : 0;
```

The last line is the result the runner shows; the exit code is what CI reads. Printing only the first failures keeps one systematic bug from flooding the screen with a thousand lines.

```
npm test                       all, about 4 minutes (SLH-DSA alone takes 3)
npm run test:fast              without RSA key generation and SLH-DSA, under a minute
node test/run.mjs sha2 aes     some layers
node test/run.mjs modern:mlkem one part of the draft's tests
```

## Saves time

- **A `Proxy` around the native `subtle` that prints the arguments of a failed native call.** When a comparison fails, the first question is "is my test wrong or my code?". If the native side rejected too, the test built a bad call. `test/aes.test.mjs` does it in one line:

  ```js
  const N = new Proxy(N0, { get: (t, p) => typeof t[p] === 'function'
  	? (...a) => t[p](...a).catch(e => { console.log('NATIVE FAIL', p, e.name, a[0]); throw e; }) : t[p] });
  ```
- **Compare only on inputs both sides accept.** This library accepts plain arrays where Node wants a `Uint8Array` (lesson 03). Feeding `[1, 0, 1]` to both gives a false difference. Use `Uint8Array` in comparisons and test the extra input forms separately.
- **Generate random inputs, but print the failing one.** A failure you cannot reproduce costs more than the test saved. Put the length and the parameters in the case name.

## Pitfalls

- **Dictionary results come in alphabetical member order.** `JSON.stringify` of a native result is `{"ciphertext":…,"sharedKey":…}`; build yours the same way or compare with sorted keys (lesson 20 met this).
- **A test that writes code through a shell can lose backslashes.** A regex `/\d/` written through a heredoc became `/d/` and matched the wrong thing silently. Write test code with an editor; prefer `[0-9]` to `\d` in tests.
- **Engines change.** A Node upgrade can fix a deviation you listed. Re-run the probes when the reference version changes and update the lists.

## Done when

- `node test/run.mjs` runs and lists every layer; the ones whose algorithms do not exist yet fail, and that is expected;
- you have a probe script for the algorithm of lesson 03 and a written list of the edge cases it showed.
