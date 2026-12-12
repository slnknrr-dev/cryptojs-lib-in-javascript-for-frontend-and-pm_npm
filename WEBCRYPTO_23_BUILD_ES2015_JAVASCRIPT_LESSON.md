# Lesson 23. The ES2015 build and the release

[All lessons](README.md#lessons) · previous: [22. supports() and getPublicKey()](WEBCRYPTO_22_API_SUPPORTS_JAVASCRIPT_LESSON.md)

The library works. This lesson makes it shippable: one file that runs in engines back to ES2015, a check that the file really is ES2015, CI that rebuilds it, and a release to npm that proves where the package came from and cannot pick up stray files.

## Goal

- `build.mjs`: bundle `index.js` into `.es6/index.js` with esbuild, lower the syntax to ES2015, **reject newer built-ins**, run a smoke test on the result;
- `.github/workflows/es6.yml`: rebuild and commit `.es6/index.js` on every push;
- `.github/workflows/npm.yml`: publish on a version tag, with trusted publishing, provenance and a check of the package's contents;
- the `files` allowlist and `exports` of `package.json`.

## API design

### What "runs on ES2015" requires

A bundler with `target: 'es2015'` rewrites syntax: arrow functions stay (they are ES2015), but `async`/`await`, optional chaining, `**`, object spread are lowered. **It does not touch built-ins**: `Array.prototype.includes`, `padStart`, `Object.entries`, `BigInt` and `TextEncoder` remain calls that fail at runtime in an old engine. That is why the whole series wrote its sources with ES2015 built-ins only (no `BigInt` in lesson 16, no `TextEncoder` in lesson 03, no `padStart` in lesson 04), and why the build checks it rather than trusting it:

```js
const FORBIDDEN = [
	[/\.includes\(/, 'Array/String.prototype.includes (ES2016)'],
	[/\.pad(Start|End)\(/, 'String.prototype.padStart/padEnd (ES2017)'],
	[/\bObject\.(values|entries|fromEntries|hasOwn)\b/, 'Object.values/entries/fromEntries/hasOwn (ES2017+)'],
	[/\.flat(Map)?\(/, 'Array.prototype.flat/flatMap (ES2019)'],
	[/\bBigInt\s*\(|\b\d+n\b/, 'BigInt (ES2020)'],
	[/\.at\(/, '.at() (ES2022)'],
	[/\.replaceAll\(/, 'String.prototype.replaceAll (ES2021)'],
	[/\bPromise\.(allSettled|any)\b/, 'Promise.allSettled/any (ES2020+)'],
	[/\bstructuredClone\b|\bTextEncoder\b|\bTextDecoder\b|\batob\b|\bbtoa\b/, 'a web API that is not ECMAScript'],
];
```

plus `globalThis` (ES2020) allowed only behind a `typeof` guard (lesson 04's global object lookup). A regex check over the output is crude (it could match inside a string) and effective: a false positive costs a rename, a missed built-in costs a broken page in an old engine.

The alternative, polyfilling the built-ins (core-js), would add dependencies and global changes to a library whose point is to change nothing global (lesson 01).

### Ship the bundle in the repository

`.es6/index.js` is committed. CI rebuilds it on every push and commits it back when it changed (with `paths-ignore: .es6/**` so its own commit does not loop). Then the bundle is reachable without npm, straight from the repository through jsDelivr:

```html
<script type="module">
  import { crypto } from 'https://cdn.jsdelivr.net/gh/slnknrr-dev/webcryptoapi-impl-in-javascript@main/.es6/index.js';
</script>
```

The cost is a generated file in git history. The benefit: a pinned, reviewable artifact for pages that cannot run a build, which is exactly the audience of a library for pages without HTTPS.

### What goes into the npm package

```json
"exports": { ".": "./index.js", "./es6": "./.es6/index.js", "./package.json": "./package.json" },
"files": ["index.js", "crypto/", ".es6/"]
```

- **`exports`**: modern bundlers get the sources (`index.js`, which they bundle and minify for their own target); old targets import `@slnknrr/webcryptoapi-impl.js/es6`.
- **`files` as an allowlist**, not `.npmignore`: an `.npmignore` replaces `.gitignore` for npm and can let files like `.env` or local notes into the package; an allowlist ships only what is named. The workflow then **checks the packed file list** against a pattern and fails on anything else. Tests, lessons, RND files, `tools/` and the pages never reach npm.

### Publishing without a token

`npm.yml` runs on a tag `v<version>` and uses **npm trusted publishing**: npm accepts a publish from this repository's workflow via GitHub's OIDC identity, configured once on npmjs.com, so no long-lived npm token exists to leak. `--provenance` attaches a signed statement linking the package to the commit and workflow that built it. The workflow also refuses a tag that does not match `package.json`'s version, and runs the build and smoke test before publishing.

## Build it

The smoke test at the end of `build.mjs` imports the **built file**, not the sources, and runs one known answer or round trip per family:

```js
const { crypto, SubtleCrypto } = await import(pathToFileURL(OUT).href + '?' + Date.now());
check('SHA-256', hex(await s.digest('SHA-256', [0x61, 0x62, 0x63])) === 'ba7816bf…15ad');
check('AES-GCM', /* encrypt → decrypt round trip */);
check('ECDSA', /* sign → verify */);
check('Ed25519', …); check('SHA3-256', …); check('ChaCha20-Poly1305', …);
check('ML-KEM-768', /* encapsulate → decapsulate */); check('ML-DSA-65', …);
check('supports', SubtleCrypto.supports('encapsulateKey', 'MLKEM768-X25519', 'AES-GCM') && !SubtleCrypto.supports('sign', 'ML-KEM-768'));
```

A bundling mistake (a module dropped, a circular import resolved in the wrong order, a lowered construct that changes meaning) shows here in seconds. The `?' + Date.now()` defeats the module cache when the build runs twice in one process.

`npm run build` runs it locally; `prepublishOnly` runs it before any manual `npm publish`.

## Test it

- `node build.mjs`: the built-ins check and the smoke test;
- the full suite on the built file: copy `.es6/index.js` over `index.js` in a scratch copy of the repository and run `npm test` there. The series did this after every algorithm family; it is the strongest check that the bundle behaves like the sources;
- `npm pack --dry-run` before a release: the list must be `index.js`, `crypto/**`, `.es6/index.js`, `package.json`, `README.md`, `LICENSE` and nothing else.

CI runs the build and the smoke test on every push. It does not run `test/` yet: the tests need Node.js 24 as the reference and take minutes. Adding a job with Node 24 that runs `npm run test:fast` is the natural next step for this workflow.

## Saves time

- **Check the output, not the configuration.** A bundler's `target` setting promises less than it seems to; a 15-line regex check on the artifact enforces what you actually need.
- **Smoke-test the artifact in the build script itself**, so a broken bundle never gets committed or published, whatever runs the build.
- **Allowlist package contents and verify them in CI.** Leaking a file into a public package is not reversible: a published version stays on mirrors.

## Pitfalls

- **`files` and `.npmignore` interact**: if an `.npmignore` exists, npm stops reading `.gitignore`. Use only `files`.
- **The generated bundle must not be edited by hand**: its banner says so, and CI overwrites it.
- **A version tag must match `package.json`**, or the package published is not the one tagged. The workflow checks it; a manual `npm publish` does not.

## Done when

- `npm run build` prints `.es6/index.js … ES2015, smoke test passed`;
- `npm pack --dry-run` lists only the allowlisted files;
- the whole series' `npm test` passes, on the sources and on the bundle.

This is the end of the series. What it built is this repository; what it is for, and when to use it rather than the native API, is in [WEB_CASES_RND.md](WEB_CASES_RND.md#when-to-use-this-library).
