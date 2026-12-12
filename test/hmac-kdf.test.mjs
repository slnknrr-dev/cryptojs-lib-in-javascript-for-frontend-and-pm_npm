// HMAC, HKDF and PBKDF2 against the native crypto.subtle: outputs, keys, JWK, lengths, error names.
// Needs Node.js 24 or newer as the reference. Run: node test/hmac-kdf.test.mjs   (or: node test/run.mjs hmac-kdf)
import { randomBytes } from 'node:crypto';
const { crypto } = await import(new URL('../index.js', import.meta.url).href);
const O = crypto.subtle, N = globalThis.crypto.subtle;
const hex = b => Buffer.from(b).toString('hex');
let fail = 0, n = 0;
const ok = (name, c, x = '') => { n++; if (!c) { fail++; if (fail < 15) console.log('FAIL', name, x); } };
const res = async f => { try { const r = await f(); return r instanceof ArrayBuffer ? 'ok:' + hex(r) : typeof r === 'boolean' ? 'ok:' + r : r && r.algorithm ? 'ok:' + JSON.stringify(r.algorithm) + r.usages : 'ok:' + JSON.stringify(r); } catch (e) { return e.name; } };
const same = async (name, f) => { const a = await res(() => f(N)), b = await res(() => f(O)); ok(name, a === b, `native=${a.slice(0, 90)} ours=${b.slice(0, 90)}`); };
const HS = ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'];

// HMAC sign/verify vs native for many key/data lengths
for (const h of HS) for (const kl of [1, 16, 63, 64, 65, 127, 128, 129, 300]) for (const dl of [0, 1, 55, 56, 64, 111, 112, 128, 1000]) {
  const k = randomBytes(kl), d = randomBytes(dl);
  const nk = await N.importKey('raw', k, { name: 'HMAC', hash: h }, true, ['sign', 'verify']);
  const okk = await O.importKey('raw', k, { name: 'HMAC', hash: h }, true, ['sign', 'verify']);
  const ns = await N.sign('HMAC', nk, d), os = await O.sign('HMAC', okk, d);
  ok(`hmac ${h} k${kl} d${dl}`, hex(ns) === hex(os));
  if (kl === 16 && dl === 55) {
    ok('verify true', await O.verify('HMAC', okk, os, d) === true);
    const bad = new Uint8Array(os); bad[0] ^= 1;
    ok('verify false', await O.verify('HMAC', okk, bad, d) === false);
    ok('verify short', await O.verify('HMAC', okk, bad.subarray(1), d) === false);
    ok('jwk export equal', JSON.stringify(Object.entries(await N.exportKey('jwk', nk)).sort()) === JSON.stringify(Object.entries(await O.exportKey('jwk', okk)).sort()));
    const back = await O.importKey('jwk', await N.exportKey('jwk', nk), { name: 'HMAC', hash: h }, true, ['sign']);
    ok('jwk import native', hex(await O.sign('HMAC', back, d)) === hex(ns));
  }
}
// HKDF / PBKDF2 vs native
for (const h of HS) for (const L of [0, 8, 128, 256, 512, 1024, 2048]) {
  const ikm = randomBytes(22), salt = randomBytes(13), info = randomBytes(10);
  const p = { name: 'HKDF', hash: h, salt, info };
  const nk = await N.importKey('raw', ikm, 'HKDF', false, ['deriveBits']), okk = await O.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  ok(`hkdf ${h} ${L}`, hex(await N.deriveBits(p, nk, L)) === hex(await O.deriveBits(p, okk, L)));
  const pp = { name: 'PBKDF2', hash: h, salt, iterations: 1 + (L % 37) * 3 };
  const pn = await N.importKey('raw', ikm, 'PBKDF2', false, ['deriveBits']), po = await O.importKey('raw', ikm, 'PBKDF2', false, ['deriveBits']);
  ok(`pbkdf2 ${h} ${L}`, hex(await N.deriveBits(pp, pn, L)) === hex(await O.deriveBits(pp, po, L)));
}
// empty salt / info / long password for PBKDF2
{ const pw = randomBytes(200);
  const pn = await N.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']), po = await O.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
  const pp = { name: 'PBKDF2', hash: 'SHA-512', salt: new Uint8Array(0), iterations: 1000 };
  ok('pbkdf2 long pw empty salt', hex(await N.deriveBits(pp, pn, 768)) === hex(await O.deriveBits(pp, po, 768)));
  const hn = await N.importKey('raw', pw, 'HKDF', false, ['deriveBits']), ho = await O.importKey('raw', pw, 'HKDF', false, ['deriveBits']);
  const hp = { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new Uint8Array(0) };
  ok('hkdf empty salt/info', hex(await N.deriveBits(hp, hn, 255 * 256)) === hex(await O.deriveBits(hp, ho, 255 * 256))); }
// deriveKey HKDF/PBKDF2 → HMAC, then sign
for (const [kdf, params] of [['HKDF', { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(4), info: new Uint8Array(4) }], ['PBKDF2', { name: 'PBKDF2', hash: 'SHA-1', salt: new Uint8Array(4), iterations: 10 }]]) {
  const ikm = randomBytes(16);
  for (const dk of [{ name: 'HMAC', hash: 'SHA-512' }, { name: 'HMAC', hash: 'SHA-256', length: 256 }]) {
    const a = await N.deriveKey(params, await N.importKey('raw', ikm, kdf, false, ['deriveKey']), dk, true, ['sign']);
    const b = await O.deriveKey(params, await O.importKey('raw', ikm, kdf, false, ['deriveKey']), dk, true, ['sign']);
    ok(`deriveKey ${kdf}->HMAC ${dk.hash}`, hex(await N.exportKey('raw', a)) === hex(await O.exportKey('raw', b)) && JSON.stringify(a.algorithm) === JSON.stringify(b.algorithm), JSON.stringify([a.algorithm, b.algorithm]));
  }
}
// generateKey
for (const h of HS) { const k = await O.generateKey({ name: 'HMAC', hash: h }, true, ['sign']); const nk = await N.generateKey({ name: 'HMAC', hash: h }, true, ['sign']);
  ok('gen default ' + h, JSON.stringify(k.algorithm) === JSON.stringify(nk.algorithm) && (await O.exportKey('raw', k)).byteLength * 8 === k.algorithm.length); }
// error cases: same error name as native
const d = new Uint8Array(16), H = { name: 'HKDF', hash: 'SHA-256', salt: d, info: d }, P = { name: 'PBKDF2', hash: 'SHA-256', salt: d, iterations: 1 };
const kd = async (s, alg) => s.importKey('raw', d, alg, false, ['deriveBits', 'deriveKey']);
await same('hkdf len null', async s => s.deriveBits(H, await kd(s, 'HKDF'), null));
await same('hkdf len 7', async s => s.deriveBits(H, await kd(s, 'HKDF'), 7));
await same('hkdf too long', async s => s.deriveBits(H, await kd(s, 'HKDF'), 255 * 256 + 8));
await same('pbkdf2 len null', async s => s.deriveBits(P, await kd(s, 'PBKDF2'), null));
await same('pbkdf2 iter 0', async s => s.deriveBits({ ...P, iterations: 0 }, await kd(s, 'PBKDF2'), 128));
await same('pbkdf2 no salt', async s => s.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', iterations: 1 }, await kd(s, 'PBKDF2'), 128));
await same('hkdf extractable', s => s.importKey('raw', d, 'HKDF', true, ['deriveBits']));
await same('hkdf jwk', s => s.importKey('jwk', { kty: 'oct', k: 'AAAA' }, 'HKDF', false, ['deriveBits']));
await same('hkdf bad usage', s => s.importKey('raw', d, 'HKDF', false, ['sign']));
await same('hkdf export', async s => s.exportKey('raw', await kd(s, 'HKDF')));
await same('hmac gen len 7', s => s.generateKey({ name: 'HMAC', hash: 'SHA-256', length: 7 }, true, ['sign']));
await same('hmac gen len 0', s => s.generateKey({ name: 'HMAC', hash: 'SHA-256', length: 0 }, true, ['sign']));
await same('hmac gen no hash', s => s.generateKey({ name: 'HMAC' }, true, ['sign']));
await same('hmac import len 120', s => s.importKey('raw', d, { name: 'HMAC', hash: 'SHA-256', length: 120 }, true, ['sign']));
await same('hmac import len 121', s => s.importKey('raw', d, { name: 'HMAC', hash: 'SHA-256', length: 121 }, true, ['sign']));
await same('hmac import len 128', s => s.importKey('raw', d, { name: 'HMAC', hash: 'SHA-256', length: 128 }, true, ['sign']));
await same('hmac import empty', s => s.importKey('raw', new Uint8Array(0), { name: 'HMAC', hash: 'SHA-256' }, true, ['sign']));
await same('hmac usage enc', s => s.importKey('raw', d, { name: 'HMAC', hash: 'SHA-256' }, true, ['encrypt']));
await same('hmac spki', s => s.importKey('spki', d, { name: 'HMAC', hash: 'SHA-256' }, true, ['sign']));
const J = (jwk) => s => s.importKey('jwk', jwk, { name: 'HMAC', hash: 'SHA-256' }, true, ['sign']);
await same('jwk ok', J({ kty: 'oct', k: 'AAAAAAAA', alg: 'HS256', use: 'sig', key_ops: ['sign', 'verify'], ext: true }));
await same('jwk bad kty', J({ kty: 'RSA', k: 'AAAA' }));
await same('jwk no k', J({ kty: 'oct' }));
await same('jwk bad alg', J({ kty: 'oct', k: 'AAAA', alg: 'HS512' }));
await same('jwk use enc', J({ kty: 'oct', k: 'AAAA', use: 'enc' }));
await same('jwk key_ops missing', J({ kty: 'oct', k: 'AAAA', key_ops: ['verify'] }));
await same('jwk ext false', J({ kty: 'oct', k: 'AAAA', ext: false }));
await same('hmac export spki', async s => s.exportKey('spki', await s.importKey('raw', d, { name: 'HMAC', hash: 'SHA-256' }, true, ['sign'])));
await same('hmac sign with verify-only key', async s => s.sign('HMAC', await s.importKey('raw', d, { name: 'HMAC', hash: 'SHA-256' }, true, ['verify']), d));
// spec, where Node differs
ok('derive HMAC length 0 → TypeError (spec)', await res(async () => O.deriveKey(H, await kd(O, 'HKDF'), { name: 'HMAC', hash: 'SHA-256', length: 0 }, true, ['sign'])) === 'TypeError');
ok('jwk bad base64 → DataError (spec)', await res(() => J({ kty: 'oct', k: 'AA=A' })(O)) === 'DataError');
// PBKDF2 speed
const pk = await O.importKey('raw', d, 'PBKDF2', false, ['deriveBits']);
let t = performance.now(); await O.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: d, iterations: 100000 }, pk, 256);
console.log('PBKDF2-SHA256 100k iterations ms:', (performance.now() - t).toFixed(0));
console.log(fail ? `FAILED ${fail}/${n}` : `OK ${n} checks`);
process.exitCode = fail ? 1 : 0;
