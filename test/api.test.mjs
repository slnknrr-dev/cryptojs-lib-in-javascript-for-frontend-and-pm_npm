// The glue of crypto.subtle: every invalid call rejects (never throws) with the error name of the native API;
// usages, extractable, similar objects as keys, illegal constructors.
// Needs Node.js 24 or newer as the reference. Run: node test/api.test.mjs   (or: node test/run.mjs api)
const mod = await import(new URL('../index.js', import.meta.url).href);
const ours = mod.crypto.subtle, native = globalThis.crypto.subtle;
let fail = 0, n = 0;
const ok = (name, c, extra = '') => { n++; if (!c) { fail++; console.log('FAIL', name, extra); } };
const outcome = async (f) => { let p; try { p = f(); } catch (e) { return 'SYNC-THROW ' + e.name; } if (!(p instanceof Promise)) return 'NOT-PROMISE'; try { const v = await p; return 'ok'; } catch (e) { return e.name; } };

// keys on both sides
const nk = await native.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']);
const ok_ = await ours.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']);
const nEnc = await native.generateKey({ name: 'AES-GCM', length: 128 }, false, ['encrypt']);
const oEnc = await ours.generateKey({ name: 'AES-GCM', length: 128 }, false, ['encrypt']);
const iv = new Uint8Array(12), d = new Uint8Array([1, 2, 3]);

// [name, fn(subtle, key, encOnlyKey)] — the error name must match native
const cases = [
  ['unknown alg', (s, k) => s.encrypt('FOO', k, d)],
  ['alg not object', (s, k) => s.encrypt(5, k, d)],
  ['alg no name', (s, k) => s.encrypt({ iv }, k, d)],
  ['missing iv', (s, k) => s.encrypt({ name: 'AES-GCM' }, k, d)],
  ['alg for other op', (s, k) => s.encrypt('SHA-256', k, d)],
  ['data not buffer', (s, k) => s.encrypt({ name: 'aes-gcm', iv }, k, 5)],
  ['key not key', (s) => s.encrypt({ name: 'AES-GCM', iv }, {}, d)],
  ['wrong alg for key', (s, k) => s.encrypt({ name: 'AES-CBC', iv: new Uint8Array(16) }, k, d)],
  ['usage missing', (s, k, e) => s.decrypt({ name: 'AES-GCM', iv }, e, d)],
  ['case-insensitive name', (s, k) => s.encrypt({ name: 'aEs-GcM', iv }, k, d)],

  ['digest bad data', (s) => s.digest('SHA-256', 'abc')],
  ['digest unknown', (s) => s.digest('MD5', d)],
  ['generateKey bad usage enum', (s) => s.generateKey({ name: 'AES-GCM', length: 256 }, true, ['foo'])],
  ['generateKey disallowed usage', (s) => s.generateKey({ name: 'AES-GCM', length: 256 }, true, ['sign'])],
  ['generateKey empty usages', (s) => s.generateKey({ name: 'AES-GCM', length: 256 }, true, [])],
  ['generateKey missing length', (s) => s.generateKey({ name: 'AES-GCM' }, true, ['encrypt'])],
  ['generateKey bad length', (s) => s.generateKey({ name: 'AES-GCM', length: 100 }, true, ['encrypt'])],
  ['generateKey usages not seq', (s) => s.generateKey({ name: 'AES-GCM', length: 256 }, true, 5)],
  ['importKey bad format', (s) => s.importKey('pem', d, 'AES-GCM', true, ['encrypt'])],
  ['importKey jwk not object', (s) => s.importKey('jwk', 'x', 'AES-GCM', true, ['encrypt'])],
  ['importKey raw not bytes', (s) => s.importKey('raw', 5, 'AES-GCM', true, ['encrypt'])],
  ['importKey HMAC no hash', (s) => s.importKey('raw', d, { name: 'HMAC' }, true, ['sign'])],
  ['importKey HMAC bad hash', (s) => s.importKey('raw', d, { name: 'HMAC', hash: 'MD5' }, true, ['sign'])],

  ['exportKey bad format', (s, k) => s.exportKey('pem', k)],
  ['exportKey not key', (s) => s.exportKey('raw', null)],
  ['sign with AES', (s, k) => s.sign('AES-GCM', k, d)],
  ['verify bad signature', (s, k) => s.verify('HMAC', k, 5, d)],
  ['deriveBits on AES', (s, k) => s.deriveBits('AES-GCM', k, 128)],
  ['deriveKey bad derived type', (s, k) => s.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: d, info: d }, k, 'SHA-256', true, ['encrypt'])],

  ['wrapKey bad wrap alg', (s, k) => s.wrapKey('raw', k, k, 'FOO')],
  ['wrapKey wrapping usage', (s, k, e) => s.wrapKey('raw', k, e, { name: 'AES-GCM', iv })],
  ['unwrapKey bad import alg', (s, k) => s.unwrapKey('raw', d, k, { name: 'AES-GCM', iv }, 'FOO', true, ['encrypt'])],
  ['unwrapKey short data', (s, k) => s.unwrapKey('raw', d, k, { name: 'AES-GCM', iv }, 'AES-GCM', true, ['encrypt'])],
];
for (const [name, f] of cases) {
  const a = await outcome(() => f(native, nk, nEnc)), b = await outcome(() => f(ours, ok_, oEnc));
  ok(name, a === b, `native=${a} ours=${b}`);
}
// happy path with the fake module
const ct = await ours.encrypt({ name: 'AES-GCM', iv }, ok_, d);
ok('encrypt -> ArrayBuffer', ct instanceof ArrayBuffer && ct.byteLength === 19);
const pt = new Uint8Array(await ours.decrypt({ name: 'AES-GCM', iv }, ok_, ct));
ok('decrypt roundtrip', pt.join() === '1,2,3');
ok('array-like data', new Uint8Array(await ours.decrypt({ name: 'AES-GCM', iv: [0,0,0,0,0,0,0,0,0,0,0,0] }, ok_, await ours.encrypt({ name: 'AES-GCM', iv: Array(12).fill(0) }, ok_, [1, 2, 3]))).join() === '1,2,3');
ok('key instanceof', ok_ instanceof mod.CryptoKey && ok_.type === 'secret' && ok_.algorithm.name === 'AES-GCM');
ok('usages canonical', (await ours.generateKey({ name: 'aes-gcm', length: 128 }, true, ['unwrapKey', 'encrypt', 'encrypt'])).usages.join() === 'encrypt,unwrapKey');
const jwk = await ours.exportKey('jwk', ok_); ok('exportKey jwk', jwk.kty === 'oct');
const imp = await ours.importKey('jwk', jwk, 'AES-GCM', false, ['decrypt']); ok('importKey jwk', imp.extractable === false && imp.usages.join() === 'decrypt');
const wrapped = await ours.wrapKey('jwk', ok_, ok_, { name: 'AES-GCM', iv });
ok('wrapKey via encrypt', wrapped instanceof ArrayBuffer);
const un = await ours.unwrapKey('jwk', wrapped, ok_, { name: 'AES-GCM', iv }, 'AES-GCM', true, ['encrypt']);
ok('unwrapKey jwk roundtrip', new Uint8Array(await ours.exportKey('raw', un)).join() === new Uint8Array(await ours.exportKey('raw', ok_)).join());
const like = { type: 'secret', extractable: true, algorithm: { name: 'AES-GCM', length: 256 }, usages: ['encrypt'], [Symbol.for('@slnknrr/webcryptoapi-impl.js/key')]: new Uint8Array(32).fill(7) };
ok('similar object as key', (await ours.encrypt({ name: 'AES-GCM', iv }, like, d)).byteLength === 19);
ok('crypto.subtle instanceof', ours instanceof mod.SubtleCrypto);
let threw = ''; try { new mod.CryptoKey(); } catch (e) { threw = e.name; } ok('CryptoKey illegal constructor', threw === 'TypeError');
threw = ''; try { new mod.SubtleCrypto(); } catch (e) { threw = e.name; } ok('SubtleCrypto illegal constructor', threw === 'TypeError');
// unknown algorithms reject, not throw
ok('digest unknown', await outcome(() => ours.digest('SHA-999', d)) === 'NotSupportedError');
// spec, where Node differs: ASCII-only case folding; InvalidAccessError (Node: InvalidAccessException)
ok('non-ascii name rejected', await outcome(() => ours.digest('ſha-256', d)) === 'NotSupportedError');
ok('exportKey non-extractable', await outcome(() => ours.exportKey('raw', oEnc)) === 'InvalidAccessError');
ok('wrapKey non-extractable', await outcome(() => ours.wrapKey('raw', oEnc, ok_, { name: 'AES-GCM', iv })) === 'InvalidAccessError');
console.log(fail ? `FAILED ${fail}/${n}` : `OK ${n} checks`);
process.exitCode = fail ? 1 : 0;
