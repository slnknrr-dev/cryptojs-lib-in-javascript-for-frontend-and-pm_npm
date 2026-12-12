// RSA-OAEP, RSA-PSS and RSASSA-PKCS1-v1_5 against the native crypto.subtle: key generation, the three key
// formats byte for byte, cross encryption and signatures, error names. Slow: generates RSA keys.
// Needs Node.js 24 or newer as the reference. Run: node test/rsa.test.mjs   (or: node test/run.mjs rsa)
import { randomBytes } from 'node:crypto';
const { crypto } = await import(new URL('../index.js', import.meta.url).href);
const O = crypto.subtle, N = globalThis.crypto.subtle;
const hex = b => Buffer.from(b).toString('hex');
let fail = 0, n = 0;
const ok = (name, c, x = '') => { n++; if (!c) { fail++; if (fail < 20) console.log('FAIL', name, x); } };
const res = async f => { try { const r = await f(); return r instanceof ArrayBuffer ? 'ok:' + (r.byteLength > 64 ? 'len' + r.byteLength : hex(r)) : typeof r === 'boolean' ? 'ok:' + r : r && r.algorithm ? 'ok:' + JSON.stringify(r.algorithm, (k, v) => v instanceof Uint8Array ? Array.from(v) : v) + r.type + r.usages : r && r.publicKey ? 'ok:pair' : 'ok:' + JSON.stringify(r); } catch (e) { return e.name; } };
const same = async (name, f) => { const a = await res(() => f(N)), b = await res(() => f(O)); ok(name, a === b, `native=${a.slice(0, 120)} ours=${b.slice(0, 120)}`); };
const E = Uint8Array.of(1, 0, 1), sortJ = j => JSON.stringify(Object.entries(j).sort());
const ALGS = { 'RSA-OAEP': [['encrypt', 'wrapKey'], ['decrypt', 'unwrapKey']], 'RSA-PSS': [['verify'], ['sign']], 'RSASSA-PKCS1-v1_5': [['verify'], ['sign']] };

for (const bits of [1024, 2048]) for (const [name, [pubU, privU]] of Object.entries(ALGS)) for (const h of ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512']) {
  if (bits === 1024 && name === 'RSA-OAEP' && h === 'SHA-512') continue; // 1024-bit too short for OAEP-SHA512 with data
  const A = { name, hash: h }, tag = `${name} ${h} ${bits}`;
  const nk = await N.generateKey({ ...A, modulusLength: bits, publicExponent: E }, true, [...pubU, ...privU]);
  const spki = await N.exportKey('spki', nk.publicKey), pkcs8 = await N.exportKey('pkcs8', nk.privateKey);
  const jpub = await N.exportKey('jwk', nk.publicKey), jpriv = await N.exportKey('jwk', nk.privateKey);
  const opub = await O.importKey('spki', spki, A, true, pubU), opriv = await O.importKey('pkcs8', pkcs8, A, true, privU);
  const ojpub = await O.importKey('jwk', jpub, A, true, pubU), ojpriv = await O.importKey('jwk', jpriv, A, true, privU);
  ok(tag + ' spki re-export', hex(await O.exportKey('spki', opub)) === hex(spki));
  ok(tag + ' pkcs8 re-export', hex(await O.exportKey('pkcs8', opriv)) === hex(pkcs8));
  ok(tag + ' jwk pub', sortJ(await O.exportKey('jwk', ojpub)) === sortJ(jpub));
  ok(tag + ' jwk priv', sortJ(await O.exportKey('jwk', ojpriv)) === sortJ(jpriv));
  ok(tag + ' algorithm', JSON.stringify(opub.algorithm, (k, v) => v instanceof Uint8Array ? Array.from(v) : v) === JSON.stringify(nk.publicKey.algorithm, (k, v) => v instanceof Uint8Array ? Array.from(v) : v));
  const d = randomBytes(name === 'RSA-OAEP' ? 20 : 300);
  if (name === 'RSA-OAEP') {
    for (const label of [undefined, randomBytes(9)]) {
      const p = label ? { name, label } : { name };
      ok(tag + ' N→O decrypt', hex(await O.decrypt(p, opriv, await N.encrypt(p, nk.publicKey, d))) === hex(d));
      ok(tag + ' O→N decrypt', hex(await N.decrypt(p, nk.privateKey, await O.encrypt(p, ojpub, d))) === hex(d));
    }
    const ct = new Uint8Array(await N.encrypt({ name }, nk.publicKey, d)); ct[5] ^= 1;
    ok(tag + ' tampered', await res(() => O.decrypt({ name }, opriv, ct)) === 'OperationError');
  } else {
    const p = name === 'RSA-PSS' ? { name, saltLength: 32 } : { name };
    const os = await O.sign(p, opriv, d), ns = await N.sign(p, nk.privateKey, d);
    ok(tag + ' N verifies ours', await N.verify(p, nk.publicKey, os, d) === true);
    ok(tag + ' O verifies native', await O.verify(p, opub, ns, d) === true);
    if (name === 'RSASSA-PKCS1-v1_5') ok(tag + ' deterministic equal', hex(os) === hex(ns));
    const bad = new Uint8Array(ns); bad[7] ^= 1;
    ok(tag + ' tampered sig', await O.verify(p, opub, bad, d) === false);
    ok(tag + ' other data', await O.verify(p, opub, ns, randomBytes(5)) === false);
    if (name === 'RSA-PSS') {
      for (const sl of [0, 20, bits / 8 - (h === 'SHA-1' ? 20 : h === 'SHA-256' ? 32 : h === 'SHA-384' ? 48 : 64) - 2]) {
        const q = { name, saltLength: sl };
        ok(tag + ' salt ' + sl, await N.verify(q, nk.publicKey, await O.sign(q, opriv, d), d) === true && await O.verify(q, opub, await N.sign(q, nk.privateKey, d), d) === true);
      }
      ok(tag + ' wrong salt len', await O.verify({ name, saltLength: 20 }, opub, ns, d) === false);
    }
  }
}
// our key generation → native uses it
for (const bits of [1024, 2048, 1025]) {
  let t = performance.now();
  const k = await O.generateKey({ name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256', modulusLength: bits, publicExponent: E }, true, ['sign', 'verify']);
  console.log('generateKey', bits, (performance.now() - t).toFixed(0), 'ms');
  ok('gen modulusLength ' + bits, k.publicKey.algorithm.modulusLength === bits && k.privateKey.extractable && k.publicKey.extractable);
  const nk = await N.importKey('pkcs8', await O.exportKey('pkcs8', k.privateKey), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['sign']);
  const np = await N.importKey('spki', await O.exportKey('spki', k.publicKey), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['verify']);
  const d = randomBytes(50);
  ok('gen ' + bits + ' native signs = ours', hex(await N.sign('RSASSA-PKCS1-v1_5', nk, d)) === hex(await O.sign('RSASSA-PKCS1-v1_5', k.privateKey, d)));
  ok('gen ' + bits + ' native verifies', await N.verify('RSASSA-PKCS1-v1_5', np, await O.sign('RSASSA-PKCS1-v1_5', k.privateKey, d), d));
}
{ const k = await O.generateKey({ name: 'RSA-OAEP', hash: 'SHA-256', modulusLength: 1024, publicExponent: Uint8Array.of(3) }, false, ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']);
  ok('gen e=3 usages split', k.publicKey.usages.join() === 'encrypt,wrapKey' && k.privateKey.usages.join() === 'decrypt,unwrapKey' && !k.privateKey.extractable && k.publicKey.extractable);
  ok('gen e=3 publicExponent', Array.from(k.publicKey.algorithm.publicExponent).join() === '3'); }
// wrap an AES key with RSA-OAEP both ways
{ const nk = await N.generateKey({ name: 'RSA-OAEP', hash: 'SHA-256', modulusLength: 2048, publicExponent: E }, true, ['wrapKey', 'unwrapKey']);
  const op = await O.importKey('spki', await N.exportKey('spki', nk.publicKey), { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['wrapKey']);
  const aes = await O.importKey('raw', randomBytes(32), 'AES-GCM', true, ['encrypt']);
  const w = await O.wrapKey('jwk', aes, op, { name: 'RSA-OAEP' });
  const back = await N.unwrapKey('jwk', w, nk.privateKey, { name: 'RSA-OAEP' }, 'AES-GCM', true, ['encrypt']);
  ok('wrap AES jwk with RSA-OAEP → native', hex(await N.exportKey('raw', back)) === hex(await O.exportKey('raw', aes))); }
// errors
const z = x => new Uint8Array(x);
const G = (s, name, extra = {}, u = ['sign', 'verify']) => s.generateKey({ name, modulusLength: 1024, publicExponent: E, hash: 'SHA-256', ...extra }, true, u);
await same('gen oaep only encrypt', s => G(s, 'RSA-OAEP', {}, ['encrypt']));
await same('gen oaep sign', s => G(s, 'RSA-OAEP', {}, ['sign']));
await same('gen e=2', s => G(s, 'RSA-PSS', { publicExponent: Uint8Array.of(2) }));
await same('gen e=1', s => G(s, 'RSA-PSS', { publicExponent: Uint8Array.of(1) }));
await same('gen e=[]', s => G(s, 'RSA-PSS', { publicExponent: z(0) }));
await same('gen mod 256', s => G(s, 'RSA-PSS', { modulusLength: 256 }));
await same('gen mod 0', s => G(s, 'RSA-PSS', { modulusLength: 0 }));
await same('gen no hash', s => s.generateKey({ name: 'RSA-PSS', modulusLength: 1024, publicExponent: E }, true, ['sign']));
await same('gen pubexp number', s => G(s, 'RSA-PSS', { publicExponent: 65537 }));
await same('gen pkcs1 verify only', s => G(s, 'RSASSA-PKCS1-v1_5', {}, ['verify']));
const nk = await G(N, 'RSA-OAEP', {}, ['encrypt', 'decrypt']), nps = await G(N, 'RSA-PSS');
const spki = await N.exportKey('spki', nk.publicKey), pkcs8 = await N.exportKey('pkcs8', nk.privateKey), jpub = await N.exportKey('jwk', nk.publicKey), jpriv = await N.exportKey('jwk', nk.privateKey);
const OA = { name: 'RSA-OAEP', hash: 'SHA-256' };
const KP = async s => [await s.importKey('spki', spki, OA, true, ['encrypt']), await s.importKey('pkcs8', pkcs8, OA, true, ['decrypt'])];
await same('oaep encrypt w/ private', async s => s.encrypt('RSA-OAEP', (await KP(s))[1], z(4)));
await same('oaep msg too long', async s => s.encrypt('RSA-OAEP', (await KP(s))[0], z(128 - 64 - 1)));
await same('oaep decrypt garbage', async s => s.decrypt('RSA-OAEP', (await KP(s))[1], z(128)));
await same('oaep decrypt short', async s => s.decrypt('RSA-OAEP', (await KP(s))[1], z(127)));
await same('oaep decrypt >= n', async s => s.decrypt('RSA-OAEP', (await KP(s))[1], z(128).fill(255)));
const PS = { name: 'RSA-PSS', hash: 'SHA-256' }, pspki = await N.exportKey('spki', nps.publicKey), ppkcs8 = await N.exportKey('pkcs8', nps.privateKey);
const PK = async s => [await s.importKey('spki', pspki, PS, true, ['verify']), await s.importKey('pkcs8', ppkcs8, PS, true, ['sign'])];
await same('pss salt too long', async s => s.sign({ name: 'RSA-PSS', saltLength: 128 }, (await PK(s))[1], z(4)));
await same('pss sign w/ public', async s => s.sign({ name: 'RSA-PSS', saltLength: 0 }, (await PK(s))[0], z(4)));
await same('pss verify short sig', async s => s.verify({ name: 'RSA-PSS', saltLength: 32 }, (await PK(s))[0], z(10), z(4)));
await same('pss verify zero sig', async s => s.verify({ name: 'RSA-PSS', saltLength: 32 }, (await PK(s))[0], z(128), z(4)));
await same('pss verify sig >= n', async s => s.verify({ name: 'RSA-PSS', saltLength: 32 }, (await PK(s))[0], z(128).fill(255), z(4)));
await same('pss no saltLength', async s => s.sign({ name: 'RSA-PSS' }, (await PK(s))[1], z(4)));
await same('export raw', async s => s.exportKey('raw', (await KP(s))[0]));
const I = (f, d, u, alg = OA) => s => s.importKey(f, d, alg, true, u);
await same('import spki private usage', I('spki', spki, ['decrypt']));
await same('import pkcs8 public usage', I('pkcs8', pkcs8, ['encrypt']));
await same('import spki garbage', I('spki', z(10), ['encrypt']));
await same('import pkcs8 into spki', I('spki', pkcs8, ['encrypt']));
await same('import spki into pkcs8', I('pkcs8', spki, ['decrypt']));
await same('import raw', I('raw', z(10), ['encrypt']));
await same('import spki empty usages', I('spki', spki, []));
await same('import pkcs8 empty usages', I('pkcs8', pkcs8, []));
await same('jwk pub ok', I('jwk', jpub, ['encrypt']));
await same('jwk priv ok', I('jwk', jpriv, ['decrypt']));
await same('jwk alg mismatch', I('jwk', { ...jpub, alg: 'RSA-OAEP-512' }, ['encrypt']));
await same('jwk use sig', I('jwk', { ...jpub, use: 'sig' }, ['encrypt']));
await same('jwk no e', I('jwk', { ...jpub, e: undefined }, ['encrypt']));
await same('jwk priv no p', I('jwk', { ...jpriv, p: undefined }, ['decrypt']));
await same('jwk priv only d', I('jwk', { kty: 'RSA', n: jpriv.n, e: jpriv.e, d: jpriv.d }, ['decrypt']));
await same('jwk pub with private usage', I('jwk', jpub, ['decrypt']));
await same('jwk kty EC', I('jwk', { ...jpub, kty: 'EC' }, ['encrypt']));
await same('pss import oid of other alg', I('spki', new Uint8Array([...new Uint8Array(spki)].map((b, i) => i === 16 ? 2 : b)), ['encrypt']));
// spec where Node differs
const [op, os_] = await KP(O);
ok('export spki of private → InvalidAccessError (spec)', await res(() => O.exportKey('spki', os_)) === 'InvalidAccessError');
ok('export pkcs8 of public → InvalidAccessError (spec)', await res(() => O.exportKey('pkcs8', op)) === 'InvalidAccessError');
ok('spki trailing byte → DataError (spec)', await res(() => O.importKey('spki', new Uint8Array([...new Uint8Array(spki), 0]), OA, true, ['encrypt'])) === 'DataError');
// speed
const sk = (await KP(O))[1], k2 = await O.importKey('pkcs8', await N.exportKey('pkcs8', (await N.generateKey({ name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256', modulusLength: 2048, publicExponent: E }, true, ['sign'])).privateKey), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['sign']);
let t = performance.now(); for (let i = 0; i < 5; i++) await O.sign('RSASSA-PKCS1-v1_5', k2, z(10)); console.log('sign 2048 ms:', ((performance.now() - t) / 5).toFixed(0));
console.log(fail ? `FAILED ${fail}/${n}` : `OK ${n} checks`);
process.exitCode = fail ? 1 : 0;
