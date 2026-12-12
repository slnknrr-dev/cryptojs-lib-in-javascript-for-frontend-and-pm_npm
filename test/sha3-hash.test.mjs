// SHA-3 as the hash of HMAC, HKDF, PBKDF2, RSA and ECDSA against the native crypto.subtle.
// Needs Node.js 24 or newer as the reference. Run: node test/sha3-hash.test.mjs   (or: node test/run.mjs sha3-hash)
const { crypto: lib } = await import(new URL('../index.js', import.meta.url).href);
const L = lib.subtle, N = globalThis.crypto.subtle;
const hex = b => Buffer.from(b).toString('hex');
let pass = 0, fail = 0;
const ok = (name, c, info) => { if (c) pass++; else { fail++; console.log('FAIL', name, info || ''); } };
async function both(f) {
  const r = [];
  for (const s of [L, N]) { try { r.push({ v: await f(s, s === L) }); } catch (e) { r.push({ e: e.name }); } }
  return r;
}
// JWK with a SHA-3 hash: the specification throws NotSupportedError (no alg is defined); Node writes no alg
async function same(name, f) {
  const [a, b] = await both(f);
  if (/SHA3.*jwk/.test(name)) { ok(name + ' (NotSupportedError)', a.e === 'NotSupportedError', JSON.stringify(a)); return; }
  const sa = a.e ? 'error ' + a.e : JSON.stringify(a.v), sb = b.e ? 'error ' + b.e : JSON.stringify(b.v);
  ok(name, sa === sb, `ours ${sa.slice(0, 80)} | node ${sb.slice(0, 80)}`);
}
const key = new Uint8Array(37).map((_, i) => i * 7), data = new TextEncoder().encode('webcryptoapi-impl.js sha3 hashes');
for (const h of ['SHA3-256', 'SHA3-384', 'SHA3-512', 'SHA-256']) {
  // HMAC
  await same(`${h} HMAC sign`, async s => hex(await s.sign('HMAC', await s.importKey('raw', key, { name: 'HMAC', hash: h }, true, ['sign']), data)));
  await same(`${h} HMAC import length`, async s => (await s.importKey('raw', key, { name: 'HMAC', hash: h, length: 296 }, true, ['sign'])).algorithm.length);
  await same(`${h} HMAC generate no length`, async s => (await s.generateKey({ name: 'HMAC', hash: h }, true, ['sign'])).algorithm.length);
  await same(`${h} HMAC generate 256`, async s => (await s.generateKey({ name: 'HMAC', hash: h, length: 256 }, true, ['sign'])).algorithm.length);
  await same(`${h} HMAC jwk export`, async s => { const j = await s.exportKey('jwk', await s.importKey('raw', key, { name: 'HMAC', hash: h }, true, ['sign'])); return [j.alg, j.k]; });
  await same(`${h} HMAC jwk import HS256`, async s => (await s.importKey('jwk', { kty: 'oct', k: 'AAAA', alg: 'HS256' }, { name: 'HMAC', hash: h }, true, ['sign'])).algorithm.length);
  await same(`${h} HMAC verify`, async s => { const k = await s.importKey('raw', key, { name: 'HMAC', hash: h }, false, ['sign', 'verify']); return s.verify('HMAC', k, await s.sign('HMAC', k, data), data); });
  await same(`${h} deriveKey to HMAC no length`, async s => {
    const k = await s.importKey('raw', key, 'HKDF', false, ['deriveKey']);
    return (await s.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: key, info: key }, k, { name: 'HMAC', hash: h }, true, ['sign'])).algorithm.length;
  });
  // HKDF, PBKDF2
  for (const len of [8, 256, 1024]) {
    await same(`${h} HKDF ${len}`, async s => hex(await s.deriveBits({ name: 'HKDF', hash: h, salt: key.subarray(3), info: data }, await s.importKey('raw', key, 'HKDF', false, ['deriveBits']), len)));
    await same(`${h} PBKDF2 ${len}`, async s => hex(await s.deriveBits({ name: 'PBKDF2', hash: h, salt: key.subarray(5), iterations: 3 }, await s.importKey('raw', key, 'PBKDF2', false, ['deriveBits']), len)));
  }
  // RSA: keys from Node, imported into both
  for (const name of ['RSASSA-PKCS1-v1_5', 'RSA-PSS', 'RSA-OAEP']) {
    const sig = name !== 'RSA-OAEP', u = sig ? [['sign'], ['verify']] : [['decrypt'], ['encrypt']];
    const kp = await N.generateKey({ name, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: h }, true, u[0].concat(u[1]));
    const pk8 = await N.exportKey('pkcs8', kp.privateKey), spki = await N.exportKey('spki', kp.publicKey);
    const imp = async (s, a) => ({ priv: await s.importKey('pkcs8', pk8, { name, hash: h }, true, u[0]), pub: await s.importKey('spki', spki, { name, hash: h }, true, u[1]) });
    const [lk, nk] = [await imp(L), await imp(N)];
    await same(`${h} ${name} jwk alg`, async (s, mine) => (await s.exportKey('jwk', (mine ? lk : nk).pub)).alg || null);
    if (name === 'RSASSA-PKCS1-v1_5') {
      await same(`${h} ${name} sign`, async (s, mine) => hex(await s.sign(name, (mine ? lk : nk).priv, data)));
    }
    if (sig) {
      const p = name === 'RSA-PSS' ? { name, saltLength: 20 } : name;
      ok(`${h} ${name} ours → node`, await N.verify(p, nk.pub, await L.sign(p, lk.priv, data), data));
      ok(`${h} ${name} node → ours`, await L.verify(p, lk.pub, await N.sign(p, nk.priv, data), data));
    } else {
      ok(`${h} ${name} ours → node`, hex(await N.decrypt(name, nk.priv, await L.encrypt(name, lk.pub, data))) === hex(data));
      ok(`${h} ${name} node → ours`, hex(await L.decrypt(name, lk.priv, await N.encrypt(name, nk.pub, data))) === hex(data));
    }
  }
  // ECDSA
  for (const c of ['P-256', 'P-384', 'P-521']) {
    const kp = await N.generateKey({ name: 'ECDSA', namedCurve: c }, true, ['sign', 'verify']);
    const lpriv = await L.importKey('pkcs8', await N.exportKey('pkcs8', kp.privateKey), { name: 'ECDSA', namedCurve: c }, false, ['sign']);
    const lpub = await L.importKey('spki', await N.exportKey('spki', kp.publicKey), { name: 'ECDSA', namedCurve: c }, false, ['verify']);
    const p = { name: 'ECDSA', hash: h };
    ok(`${h} ECDSA ${c} ours → node`, await N.verify(p, kp.publicKey, await L.sign(p, lpriv, data), data));
    ok(`${h} ECDSA ${c} node → ours`, await L.verify(p, lpub, await N.sign(p, kp.privateKey, data), data));
  }
}
// supports() agrees with the operations
const SC = (await import(new URL('../index.js', import.meta.url).href)).SubtleCrypto;
ok('supports HMAC generate SHA3 no length', !SC.supports('generateKey', { name: 'HMAC', hash: 'SHA3-256' }));
ok('supports HMAC generate SHA3 256', SC.supports('generateKey', { name: 'HMAC', hash: 'SHA3-256', length: 256 }));
ok('supports HMAC import SHA3', SC.supports('importKey', { name: 'HMAC', hash: 'SHA3-256' }));
ok('supports deriveKey to HMAC SHA3 no length', !SC.supports('deriveKey', { name: 'HKDF', hash: 'SHA3-256', salt: key, info: key }, { name: 'HMAC', hash: 'SHA3-256' }));
ok('supports HKDF SHA3', SC.supports('deriveBits', { name: 'HKDF', hash: 'SHA3-512', salt: key, info: key }, 256));
console.log(`sha3 hashes: ${pass}/${pass + fail}`);
process.exitCode = fail ? 1 : 0;
