// AES-CTR, AES-CBC, AES-GCM and AES-KW against the native crypto.subtle: all key sizes, IV and tag lengths,
// wrong tags, imports and exports, error names; the speed per MiB.
// Needs Node.js 24 or newer as the reference. Run: node test/aes.test.mjs   (or: node test/run.mjs aes)
import { randomBytes } from 'node:crypto';
const { crypto } = await import(new URL('../index.js', import.meta.url).href);
const O = crypto.subtle, N0 = globalThis.crypto.subtle;
const N = new Proxy(N0, { get: (t, p) => typeof t[p] === 'function' ? (...a) => t[p](...a).catch(e => { if (!globalThis.__probe) console.log('NATIVE FAIL', p, e.name, JSON.stringify(a[0], (k, v) => v instanceof Uint8Array || Buffer.isBuffer(v) ? 'bytes' + v.length : v)); throw e; }) : t[p] });
const hex = b => Buffer.from(b).toString('hex');
let fail = 0, n = 0;
const ok = (name, c, x = '') => { n++; if (!c) { fail++; if (fail < 15) console.log('FAIL', name, x); } };
const res = async f => { try { const r = await f(); return r instanceof ArrayBuffer ? 'ok:' + hex(r) : r && r.algorithm ? 'ok:' + JSON.stringify(r.algorithm) + r.usages : 'ok:' + JSON.stringify(r); } catch (e) { return e.name; } };
globalThis.__probe = 0;
const same = async (name, f) => { globalThis.__probe = 1; const a = await res(() => f(N)), b = await res(() => f(O)); ok(name, a === b, `native=${a.slice(0, 100)} ours=${b.slice(0, 100)}`); };
const U = ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey'];
const pair = async (raw, name, usages = U) => [await N.importKey('raw', raw, name, true, usages), await O.importKey('raw', raw, name, true, usages)];

for (const bits of [128, 192, 256]) {
  const raw = randomBytes(bits / 8);
  const [nc, oc] = await pair(raw, 'AES-CBC'), [nt, ot] = await pair(raw, 'AES-CTR'), [ng, og] = await pair(raw, 'AES-GCM');
  for (const L of [0, 1, 15, 16, 17, 31, 32, 33, 100, 1000, 4097]) {
    const d = randomBytes(L);
    const cbc = { name: 'AES-CBC', iv: randomBytes(16) };
    const nC = await N.encrypt(cbc, nc, d), oC = await O.encrypt(cbc, oc, d);
    ok(`cbc${bits} enc ${L}`, hex(nC) === hex(oC));
    ok(`cbc${bits} dec ${L}`, hex(await O.decrypt(cbc, oc, nC)) === hex(d));
    for (const len of [128, 64, 32, 8, 1]) {
      const ctr = { name: 'AES-CTR', counter: Uint8Array.from([...randomBytes(15), 0xff]), length: len };
      if (Math.ceil(L / 16) > 2 ** len) { ok(`ctr${bits} len${len} ${L} overflow`, (await res(() => O.encrypt(ctr, ot, d))) === 'OperationError'); continue; }
      ok(`ctr${bits} len${len} ${L}`, hex(await N.encrypt(ctr, nt, d)) === hex(await O.encrypt(ctr, ot, d)));
    }
    const allff = { name: 'AES-CTR', counter: new Uint8Array(16).fill(0xff), length: 64 };
    ok(`ctr${bits} wrap ${L}`, hex(await N.encrypt(allff, nt, d)) === hex(await O.encrypt(allff, ot, d)));
    for (const ivl of [12, 16, 60]) for (const tag of [128, 96, 32]) for (const al of [0, 5, 16, 40]) {
      const g = { name: 'AES-GCM', iv: randomBytes(ivl), tagLength: tag, additionalData: randomBytes(al) };
      if (L > 100 && (ivl !== 12 || al)) continue;
      const nG = await N.encrypt(g, ng, d);
      ok(`gcm${bits} iv${ivl} tag${tag} aad${al} ${L}`, hex(nG) === hex(await O.encrypt(g, og, d)));
      if (ivl === 12 && tag === 128) ok(`gcm${bits} dec ${L}`, hex(await O.decrypt(g, og, nG)) === hex(d));
    }
  }
  // KW wrap / unwrap vs native
  const [nk, ok_] = await pair(raw, 'AES-KW', ['wrapKey', 'unwrapKey']);
  for (const kl of [16, 24, 32]) {
    const [na, oa] = await pair(randomBytes(kl), 'AES-GCM');
    const nw = await N.wrapKey('raw', na, nk, 'AES-KW'), ow = await O.wrapKey('raw', oa, ok_, 'AES-KW');
    ok(`kw${bits} wrap ${kl}`, hex(nw) === hex(ow));
    const un = await O.unwrapKey('raw', nw, ok_, 'AES-KW', 'AES-GCM', true, ['encrypt']);
    ok(`kw${bits} unwrap ${kl}`, hex(await O.exportKey('raw', un)) === hex(await N.exportKey('raw', na)));
  }
  // wrap with GCM (encrypt fallback), jwk format
  const [na, oa] = await pair(randomBytes(32), 'AES-CBC');
  const gp = { name: 'AES-GCM', iv: new Uint8Array(12) };
  const nw = await N.wrapKey('jwk', na, ng, gp), ow = await O.wrapKey('jwk', oa, og, gp);
  const nj = new TextDecoder().decode(await N.decrypt(gp, ng, nw)), oj = new TextDecoder().decode(await O.decrypt(gp, og, ow));
  ok(`jwk wrap ${bits}`, JSON.stringify(Object.entries(JSON.parse(nj)).sort()) === JSON.stringify(Object.entries(JSON.parse(oj)).sort()));
  const back = await O.unwrapKey('jwk', nw, og, gp, 'AES-CBC', true, ['encrypt']);
  ok(`jwk unwrap native ${bits}`, hex(await O.exportKey('raw', back)) === hex(await N.exportKey('raw', na)));
  for (const m of ['CBC', 'CTR', 'GCM']) {
    const [a, b] = await pair(raw, 'AES-' + m);
    ok(`jwk export ${m}${bits}`, JSON.stringify(Object.entries(await N.exportKey('jwk', a)).sort()) === JSON.stringify(Object.entries(await O.exportKey('jwk', b)).sort()));
  }
}
// error cases
const z = x => new Uint8Array(x), K = async (s, m, u = U) => s.importKey('raw', z(16), 'AES-' + m, true, m === 'KW' ? ['wrapKey', 'unwrapKey'] : u);
await same('cbc iv 15', async s => s.encrypt({ name: 'AES-CBC', iv: z(15) }, await K(s, 'CBC'), z(3)));
await same('cbc dec len 15', async s => s.decrypt({ name: 'AES-CBC', iv: z(16) }, await K(s, 'CBC'), z(15)));
await same('cbc dec len 0', async s => s.decrypt({ name: 'AES-CBC', iv: z(16) }, await K(s, 'CBC'), z(0)));
await same('cbc dec bad pad', async s => s.decrypt({ name: 'AES-CBC', iv: z(16) }, await K(s, 'CBC'), z(16)));
await same('ctr counter 15', async s => s.encrypt({ name: 'AES-CTR', counter: z(15), length: 64 }, await K(s, 'CTR'), z(3)));
await same('ctr length 0', async s => s.encrypt({ name: 'AES-CTR', counter: z(16), length: 0 }, await K(s, 'CTR'), z(3)));
await same('ctr length 129', async s => s.encrypt({ name: 'AES-CTR', counter: z(16), length: 129 }, await K(s, 'CTR'), z(3)));
await same('ctr length 1 x3', async s => s.encrypt({ name: 'AES-CTR', counter: z(16), length: 1 }, await K(s, 'CTR'), z(48)));
await same('ctr length 1 x2', async s => s.encrypt({ name: 'AES-CTR', counter: z(16), length: 1 }, await K(s, 'CTR'), z(32)));
await same('gcm iv 0', async s => s.encrypt({ name: 'AES-GCM', iv: z(0) }, await K(s, 'GCM'), z(3)));
await same('gcm tag 33', async s => s.encrypt({ name: 'AES-GCM', iv: z(12), tagLength: 33 }, await K(s, 'GCM'), z(3)));
await same('gcm tag 136', async s => s.encrypt({ name: 'AES-GCM', iv: z(12), tagLength: 136 }, await K(s, 'GCM'), z(3)));
await same('gcm dec short', async s => s.decrypt({ name: 'AES-GCM', iv: z(12) }, await K(s, 'GCM'), z(15)));
await same('gcm dec bad tag', async s => s.decrypt({ name: 'AES-GCM', iv: z(12) }, await K(s, 'GCM'), z(20)));
await same('gcm dec tag 33', async s => s.decrypt({ name: 'AES-GCM', iv: z(12), tagLength: 33 }, await K(s, 'GCM'), z(20)));
await same('kw encrypt', async s => s.encrypt('AES-KW', await K(s, 'KW'), z(16)));
await same('kw unwrap bad', async s => s.unwrapKey('raw', z(24), await K(s, 'KW'), 'AES-KW', 'AES-CBC', true, ['encrypt']));
await same('kw unwrap short', async s => s.unwrapKey('raw', z(16), await K(s, 'KW'), 'AES-KW', 'AES-CBC', true, ['encrypt']));
await same('kw unwrap len 20', async s => s.unwrapKey('raw', z(20), await K(s, 'KW'), 'AES-KW', 'AES-CBC', true, ['encrypt']));
await same('kw wrap hmac 20', async s => s.wrapKey('raw', await s.importKey('raw', z(20), { name: 'HMAC', hash: 'SHA-1' }, true, ['sign']), await K(s, 'KW'), 'AES-KW'));
await same('gen len 100', s => s.generateKey({ name: 'AES-GCM', length: 100 }, true, ['encrypt']));
await same('gen len 192', s => s.generateKey({ name: 'AES-GCM', length: 192 }, true, ['encrypt']));
await same('gen no len', s => s.generateKey({ name: 'AES-GCM' }, true, ['encrypt']));
await same('gen kw usage encrypt', s => s.generateKey({ name: 'AES-KW', length: 128 }, true, ['encrypt']));
await same('gen ctr usage sign', s => s.generateKey({ name: 'AES-CTR', length: 128 }, true, ['sign']));
await same('import raw 20', s => s.importKey('raw', z(20), 'AES-GCM', true, ['encrypt']));
await same('import raw 24', s => s.importKey('raw', z(24), 'AES-GCM', true, ['encrypt']));
await same('import spki', s => s.importKey('spki', z(16), 'AES-GCM', true, ['encrypt']));
const J = jwk => s => s.importKey('jwk', jwk, 'AES-GCM', true, ['encrypt']);
await same('jwk ok', J({ kty: 'oct', k: 'AAAAAAAAAAAAAAAAAAAAAA', alg: 'A128GCM', use: 'enc' }));
await same('jwk alg mismatch', J({ kty: 'oct', k: 'AAAAAAAAAAAAAAAAAAAAAA', alg: 'A256GCM' }));
await same('jwk alg other mode', J({ kty: 'oct', k: 'AAAAAAAAAAAAAAAAAAAAAA', alg: 'A128CBC' }));
await same('jwk 20 bytes', J({ kty: 'oct', k: 'AAAAAAAAAAAAAAAAAAAAAAAAAAA' }));
await same('jwk use sig', J({ kty: 'oct', k: 'AAAAAAAAAAAAAAAAAAAAAA', use: 'sig' }));
const HK = async s => s.importKey('raw', z(8), 'HKDF', false, ['deriveKey']), HP = { name: 'HKDF', hash: 'SHA-256', salt: z(1), info: z(1) };
await same('derive aes len 100', async s => s.deriveKey(HP, await HK(s), { name: 'AES-GCM', length: 100 }, true, ['encrypt']));
await same('derive aes no len', async s => s.deriveKey(HP, await HK(s), { name: 'AES-GCM' }, true, ['encrypt']));
for (const m of ['CBC', 'CTR', 'GCM', 'KW']) {
  const a = await N.deriveKey(HP, await HK(N), { name: 'AES-' + m, length: 256 }, true, m === 'KW' ? ['wrapKey'] : ['encrypt']);
  const b = await O.deriveKey(HP, await HK(O), { name: 'AES-' + m, length: 256 }, true, m === 'KW' ? ['wrapKey'] : ['encrypt']);
  ok('derive ' + m, hex(await N.exportKey('raw', a)) === hex(await O.exportKey('raw', b)) && JSON.stringify(a.algorithm) === JSON.stringify(b.algorithm));
}
// spec where Node differs: GCM iv of 1 byte is allowed
const gk = await K(O, 'GCM'); const g1 = { name: 'AES-GCM', iv: z(1) }, g8 = { name: 'AES-GCM', iv: z(8) };
ok('gcm iv 8 roundtrip (spec)', hex(await O.decrypt(g8, gk, await O.encrypt(g8, gk, z(5)))) === '0000000000');
ok('gcm iv 1 roundtrip (spec)', hex(await O.decrypt(g1, gk, await O.encrypt(g1, gk, z(5)))) === '0000000000');
// speed
const big = randomBytes(1 << 20), kb = await O.importKey('raw', randomBytes(16), 'AES-CBC', true, U), kg = await O.importKey('raw', randomBytes(16), 'AES-GCM', true, U), kt = await O.importKey('raw', randomBytes(16), 'AES-CTR', true, U);
for (const [nm, f] of [['CBC', () => O.encrypt({ name: 'AES-CBC', iv: z(16) }, kb, big)], ['CTR', () => O.encrypt({ name: 'AES-CTR', counter: z(16), length: 64 }, kt, big)], ['GCM', () => O.encrypt({ name: 'AES-GCM', iv: z(12) }, kg, big)]]) {
  await f(); const t = performance.now(); await f(); await f(); console.log('AES-128-' + nm, (2 / ((performance.now() - t) / 1000)).toFixed(1), 'MiB/s');
}
console.log(fail ? `FAILED ${fail}/${n}` : `OK ${n} checks`);
process.exitCode = fail ? 1 : 0;
