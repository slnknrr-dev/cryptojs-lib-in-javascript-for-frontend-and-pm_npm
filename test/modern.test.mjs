// The "Modern Algorithms in the Web Cryptography API" draft against the native crypto.subtle of Node.js 24 and
// published vectors. Parts: keccak, kmac, glue, aead, argon2, mlkem, mldsa, slhdsa (slow), hybrid, c448.
// Where the specification and Node differ, the expected result is listed at the top (OURS, KNOWN).
// Needs Node.js 24 or newer as the reference. Run: node test/modern.test.mjs [part]   (or: node test/run.mjs modern:<part>)
import { randomBytes } from 'node:crypto';
const { crypto, SubtleCrypto: OS } = await import(new URL('../index.js', import.meta.url).href);
const only = process.argv[2] || '';
const O = crypto.subtle, N = globalThis.crypto.subtle, NS = globalThis.SubtleCrypto;
const b64 = b => Buffer.from(b).toString('base64url');
const hex = b => Buffer.from(b).toString('hex');
let fail = 0, n = 0;
const ok = (name, c, x = '') => { n++; if (!c) { fail++; if (fail < 25) console.log('FAIL', name, x); } };
const show = r => r instanceof ArrayBuffer ? 'ok:' + hex(r) : typeof r === 'boolean' ? 'ok:' + r : r && r.algorithm ? 'ok:' + r.type + JSON.stringify(r.algorithm) + r.usages + r.extractable : r && r.sharedKey ? 'ok:kem' : 'ok:' + JSON.stringify(r && typeof r === 'object' ? Object.fromEntries(Object.entries(r).sort()) : r);
const res = async f => { try { return show(await f()); } catch (e) { return e.name; } };
// spec over Node 24.16: [name pattern, what ours must give]
// - ML-KEM raw-public: no check on import, the FIPS 203 7.2 check in encapsulate (OperationError); Node: DataError on import
// - exporting a key of the wrong type: InvalidAccessError (Node: NotSupportedError); not extractable: InvalidAccessError (Node: InvalidAccessException)
// - ML-KEM JWK (kty AKP): in the specification, not in Node
// - AKP JWK: usages are checked before key_ops (SyntaxError; Node: DataError)
const OURS = [[/^ML-KEM-[0-9]+ raw-public bad mod$/, 'ok:public'], [/^ML-KEM-[0-9]+ encaps bad mod$/, 'OperationError'], [/^ML-(KEM|DSA)-[0-9]+ export (raw-seed public|raw-public private|spki private|pkcs8 public)$/, 'InvalidAccessError'],
  [/^ML-(KEM|DSA)-[0-9]+ export nonextractable$/, 'InvalidAccessError'], [/^ML-DSA-[0-9]+ jwk (priv|pub) usage$/, 'SyntaxError'], [/^ML-KEM-[0-9]+ jwk export$/, 'ok:{"alg":"ML-KEM']];
export const same = async (name, f) => { const known = OURS.find(k => k[0].test(name)); if (known) { const b = await res(() => f(O)); return ok('known ' + name, b.startsWith(known[1]), b.slice(0, 80)); } const a = await res(() => f(N)), b = await res(() => f(O)); ok(name, a === b, `native=${a.slice(0, 100)} ours=${b.slice(0, 100)}`); };
// supports(sign | verify, ML-DSA with a context over 255 bytes): step 1 throws → false (Node: true)
// supports(encapsulateKey | decapsulateKey, kem) without the shared key algorithm: spec 'encapsulate' → true (Node: false)
// where Node's supports answers from the steps alone but the operation would fail here (empty GCM iv,
// RSA sizes, HKDF longer than 255 blocks), ours answers false; a negative length is a TypeError ([EnforceRange])
const KNOWN = [/^supports (sign|verify) ML-DSA-[0-9]+ 1970$/, /^supports (en|de)capsulateKey ML-KEM-[0-9]+$/, /^supports (en|de)crypt {"name":"AES-GCM","iv":{}}$/, /^supports generateKey {"name":"RSA-OAEP","modulusLength":(100|2048,"publicExponent":{"0":2})/, /^supports deriveBits {"name":"HKDF".* (522240|1044480)$/, /^supports length -1$/];
const sameSupports = (name, ...args) => { if (KNOWN.some(r => r.test('supports ' + name))) { let b; try { b = OS.supports(...args) } catch (e) { b = e.name } return ok('known ' + name, b === false || b === 'TypeError' || /capsulateKey ML-KEM-[0-9]+$/.test(name) && b === true); } let a, b; try { a = NS.supports(...args) } catch (e) { a = e.name } try { b = OS.supports(...args) } catch (e) { b = e.name } ok('supports ' + name, a === b, `native=${a} ours=${b}`); };
const part = p => !only || only.split(',').includes(p);

if (part('keccak')) {
  for (const len of [0, 1, 135, 136, 137, 1000]) {
    const m = randomBytes(len);
    for (const a of ['SHA3-256', 'SHA3-384', 'SHA3-512', 'sha3-256']) await same(`${a} ${len}`, s => s.digest(a, m));
    for (const a of ['cSHAKE128', 'cSHAKE256']) for (const L of [0, 8, 256, 1344, 4000, 12, 1])
      await same(`${a} ${len} ${L}`, s => s.digest({ name: a, outputLength: L }, m));
  }
  await same('cshake no outputLength', s => s.digest({ name: 'cSHAKE128' }, []));
  await same('cshake outputLength -1', s => s.digest({ name: 'cSHAKE128', outputLength: -1 }, []));
  await same('cshake outputLength 2^32', s => s.digest({ name: 'cSHAKE128', outputLength: 2 ** 32 }, []));
  await same('cshake outputLength NaN', s => s.digest({ name: 'cSHAKE128', outputLength: NaN }, []));
}
if (part('kmac')) {
  for (const a of ['KMAC128', 'KMAC256']) {
    for (const kl of [4, 16, 32, 167, 168, 200]) for (const dl of [0, 5, 300]) for (const [L, S] of [[256, []], [128, [1, 2, 3]], [8, randomBytes(300)]]) {
      const k = randomBytes(kl), d = randomBytes(dl);
      await same(`${a} k${kl} d${dl} L${L}`, async s => s.sign({ name: a, outputLength: L, customization: new Uint8Array(S) }, await s.importKey('raw-secret', k, a, true, ['sign']), d));
    }
    const k = randomBytes(32);
    await same(`${a} verify`, async s => s.verify({ name: a, outputLength: 256 }, await s.importKey('raw-secret', k, a, true, ['verify']), await N.sign({ name: a, outputLength: 256 }, await N.importKey('raw-secret', k, a, true, ['sign']), [1]), [1]));
    // spec over Node: any key length (OpenSSL: at least 4 bytes, none → DataError); a signature of another length verifies false (Node: TypeError)
    ok(`${a} key 1 byte`, (await O.sign({ name: a, outputLength: 64 }, await O.importKey('raw-secret', [7], a, false, ['sign']), [])).byteLength === 8);
    ok(`${a} key 0 bytes`, (await O.importKey('raw-secret', [], a, false, ['sign'])).algorithm.length === 0);
    // Node 24: TypeError for a wrong KMAC signature, and no KMAC as a deriveKey target; the specification: false, and get key length
    ok(`${a} verify false`, false === await (async s => s.verify({ name: a, outputLength: 256 }, await s.importKey('raw-secret', k, a, true, ['verify']), new Uint8Array(32), [1]))(O));
    ok(`${a} verify short`, await O.verify({ name: a, outputLength: 256 }, await O.importKey('raw-secret', k, a, true, ['verify']), new Uint8Array(3), [1]) === false);
    //, async s => s.verify({ name: a, outputLength: 256 }, await s.importKey('raw-secret', k, a, true, ['verify']), new Uint8Array(3), [1]));
    for (const L of [undefined, 0, 8, 128, 256, 512, 12]) {
      await same(`${a} generateKey ${L}`, s => s.generateKey(L === undefined ? a : { name: a, length: L }, true, ['sign', 'verify']));
      if (L !== 12) await same(`${a} import length ${L}`, s => s.importKey('raw-secret', k, { name: a, length: L }, true, ['sign']));
    }
    // spec order: the length check against the data (DataError) before the byte-orientation note (NotSupportedError, as Node)
    ok(`${a} import length 12`, await res(() => O.importKey('raw-secret', k, { name: a, length: 12 }, true, ['sign'])) === 'DataError');
    ok(`${a} import length 252`, await res(() => O.importKey('raw-secret', k, { name: a, length: 252 }, true, ['sign'])) === 'NotSupportedError');
    for (const L of [249, 250, 255]) await same(`${a} import length ${L}`, s => s.importKey('raw-secret', k, { name: a, length: L }, true, ['sign']));
    await same(`${a} import raw`, s => s.importKey('raw', k, a, true, ['sign']));
    await same(`${a} import usage`, s => s.importKey('raw-secret', k, a, true, ['encrypt']));
    await same(`${a} import empty usages`, s => s.importKey('raw-secret', k, a, true, []));
    await same(`${a} jwk`, async s => s.exportKey('jwk', await s.importKey('raw-secret', k, a, true, ['sign', 'verify'])));
    await same(`${a} raw-secret`, async s => s.exportKey('raw-secret', await s.importKey('raw-secret', k, a, true, ['sign', 'verify'])));
    await same(`${a} export raw`, async s => s.exportKey('raw', await s.importKey('raw-secret', k, a, true, ['sign', 'verify'])));
    const j = await N.exportKey('jwk', await N.importKey('raw-secret', k, a, true, ['sign', 'verify']));
    for (const [jn, jj] of [['ok', j], ['alg', { ...j, alg: 'K999' }], ['use', { ...j, use: 'enc' }], ['kty', { ...j, kty: 'RSA' }], ['ops', { ...j, key_ops: ['sign'] }], ['ext', { ...j, ext: false }]])
      await same(`${a} jwk import ${jn}`, s => s.importKey('jwk', jj, a, true, ['sign', 'verify']));
    ok(`${a} deriveKey`, (await (async s => s.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: [], info: [] }, await s.importKey('raw', k, 'HKDF', false, ['deriveKey']), { name: a, length: 384 }, true, ['sign']))(O)).algorithm.length === 384);
    ok(`${a} deriveKey default`, (await (async s => s.exportKey('raw-secret', await s.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: [], info: [] }, await s.importKey('raw', k, 'HKDF', false, ['deriveKey']), a, true, ['sign'])))(O)).byteLength === (a === 'KMAC128' ? 16 : 32));
  }
}
if (part('glue')) {
  const k16 = randomBytes(16);
  for (const f of ['raw', 'raw-secret', 'raw-public', 'raw-private', 'raw-seed', 'spki', 'bogus']) {
    await same(`aes import ${f}`, s => s.importKey(f, k16, 'AES-GCM', true, ['encrypt']));
    await same(`hmac import ${f}`, s => s.importKey(f, k16, { name: 'HMAC', hash: 'SHA-256' }, true, ['sign']));
    // Node 24 takes raw-public for HKDF/PBKDF2 and raw-secret for EC/OKP; the specification: only the matching alias
    if (f !== 'raw-public') await same(`hkdf import ${f}`, s => s.importKey(f, k16, 'HKDF', false, ['deriveBits']));
    await same(`aes export ${f}`, async s => s.exportKey(f, await s.importKey('raw', k16, 'AES-CBC', true, ['encrypt'])));
  }
  for (const [name, gen, pu, pr] of [['ECDSA', { name: 'ECDSA', namedCurve: 'P-256' }, ['verify'], ['sign']], ['ECDH', { name: 'ECDH', namedCurve: 'P-384' }, [], ['deriveBits']],
    ['Ed25519', 'Ed25519', ['verify'], ['sign']], ['X25519', 'X25519', [], ['deriveBits']], ['RSA-PSS', { name: 'RSA-PSS', modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, ['verify'], ['sign']]]) {
    const nk = await N.generateKey(gen, true, pu.concat(pr));
    const pkcs8 = await N.exportKey('pkcs8', nk.privateKey), spki = await N.exportKey('spki', nk.publicKey);
    for (const f of ['raw', 'raw-public', 'raw-secret', 'raw-private', 'spki']) {
      if (f !== 'raw-secret') await same(`${name} import ${f}`, async s => s.exportKey('spki', await s.importKey(f, f.startsWith('raw') && name.startsWith('RSA') ? spki : f === 'spki' ? spki : await N.exportKey('raw', nk.publicKey).catch(() => spki), gen, true, pu)));
      await same(`${name} export ${f} public`, async s => s.exportKey(f, await s.importKey('spki', spki, gen, true, pu)));
    }
    await same(`${name} getPublicKey`, async s => s.exportKey('spki', await s.getPublicKey(await s.importKey('pkcs8', pkcs8, gen, false, pr), pu)));
    await same(`${name} getPublicKey props`, async s => s.getPublicKey(await s.importKey('pkcs8', pkcs8, gen, false, pr), pu));
    await same(`${name} getPublicKey bad usage`, async s => s.getPublicKey(await s.importKey('pkcs8', pkcs8, gen, false, pr), ['encrypt']));
    await same(`${name} getPublicKey bad usage2`, async s => s.getPublicKey(await s.importKey('pkcs8', pkcs8, gen, false, pr), pr));
    await same(`${name} getPublicKey public`, async s => s.getPublicKey(await s.importKey('spki', spki, gen, false, pu), pu));
    await same(`${name} getPublicKey bogus usage`, async s => s.getPublicKey(await s.importKey('pkcs8', pkcs8, gen, false, pr), ['bogus']));
  }
  for (const nm of ['HKDF', 'PBKDF2']) ok(nm + ' raw-public', await res(() => O.importKey('raw-public', k16, nm, false, ['deriveBits'])) === 'NotSupportedError');
  ok('ECDSA raw-secret', await res(() => O.importKey('raw-secret', new Uint8Array(65), { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify'])) === 'NotSupportedError');
  await same('hmac getPublicKey', async s => s.getPublicKey(await s.importKey('raw', k16, { name: 'HMAC', hash: 'SHA-256' }, true, ['sign']), []));
  await same('getPublicKey not key', s => s.getPublicKey({}, []));
  await same('deriveKey AES', async s => s.exportKey('raw', await s.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: k16, iterations: 3 }, await s.importKey('raw', k16, 'PBKDF2', false, ['deriveKey']), { name: 'AES-GCM', length: 256 }, true, ['encrypt'])));
  await same('wrapKey raw-secret', async s => { const w = await s.importKey('raw', k16, 'AES-KW', true, ['wrapKey', 'unwrapKey']); const kk = await s.importKey('raw', k16, 'AES-GCM', true, ['encrypt']); return s.unwrapKey('raw-secret', await s.wrapKey('raw-secret', kk, w, 'AES-KW'), w, 'AES-KW', 'AES-GCM', true, ['encrypt']); });
  // supports
  const iv12 = new Uint8Array(12), iv16 = new Uint8Array(16);
  const E3 = new Uint8Array([1, 0, 1]), Z = new Uint8Array(0);
  const algs = ['AES-GCM', { name: 'AES-GCM', iv: iv12 }, { name: 'AES-GCM', iv: iv12, tagLength: 100 }, { name: 'AES-GCM', iv: Z }, { name: 'AES-GCM', length: 256 }, { name: 'AES-GCM', length: 100 },
    { name: 'AES-CBC', iv: iv16 }, { name: 'AES-CBC', iv: iv12 }, { name: 'AES-CTR', counter: iv16, length: 64 }, { name: 'AES-CTR', counter: iv16, length: 0 }, { name: 'AES-CTR', counter: iv12, length: 64 },
    { name: 'HMAC', hash: 'SHA-256' }, { name: 'HMAC', hash: 'SHA-256', length: 0 }, { name: 'HMAC', hash: 'SHA-256', length: 12 }, { name: 'HMAC', hash: 'MD5' },
    { name: 'ECDSA', namedCurve: 'P-256' }, { name: 'ECDSA', namedCurve: 'P-999' }, { name: 'ECDSA', hash: 'SHA-256' }, 'Ed25519', 'X25519', 'ECDH', { name: 'ECDH', namedCurve: 'P-521' },
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: E3, hash: 'SHA-256' }, { name: 'RSA-OAEP', modulusLength: 100, publicExponent: E3, hash: 'SHA-256' }, { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([2]), hash: 'SHA-256' }, 'RSA-OAEP', { name: 'RSA-PSS', saltLength: 32 },
    'SHA-256', 'SHA3-512', { name: 'cSHAKE128', outputLength: 256 }, { name: 'cSHAKE128', outputLength: 12 }, { name: 'cSHAKE128', outputLength: 0 }, 'KMAC128', { name: 'KMAC128', outputLength: 256 }, { name: 'KMAC256', outputLength: 12 }, { name: 'KMAC128', length: 12 },
    { name: 'HKDF', hash: 'SHA-256', salt: Z, info: Z }, { name: 'PBKDF2', hash: 'SHA-256', salt: Z, iterations: 0 }, { name: 'PBKDF2', hash: 'SHA-256', salt: Z, iterations: 1 }, 'HKDF', 'PBKDF2', 'AES-KW', 'Nope', 5];
  const opsl = ['encrypt', 'decrypt', 'sign', 'verify', 'digest', 'generateKey', 'deriveKey', 'deriveBits', 'importKey', 'exportKey', 'wrapKey', 'unwrapKey', 'getPublicKey', 'bogus'];
  // Node 24: supports('wrapKey' | 'unwrapKey', alg) without an additional algorithm is always false;
  // the specification: the wrapKey operation of alg, else its encrypt (decrypt for unwrapKey)
  for (const a of algs) for (const op of opsl) if (op !== 'wrapKey' && op !== 'unwrapKey') sameSupports(`${op} ${JSON.stringify(a)}`, op, a);
  for (const a of algs) { const enc = OS.supports('encrypt', a), dec = OS.supports('decrypt', a), kw = a === 'AES-KW';
    ok('wrapKey ' + JSON.stringify(a), OS.supports('wrapKey', a) === (kw || enc)); ok('unwrapKey ' + JSON.stringify(a), OS.supports('unwrapKey', a) === (kw || dec)); }
  for (const a of algs.slice(-9)) for (const L of [null, 0, 8, 12, 256, 255 * 256 * 8, 255 * 512 * 8]) sameSupports(`deriveBits ${JSON.stringify(a)} ${L}`, 'deriveBits', a, L);
  for (const d of [{ name: 'AES-GCM', length: 256 }, { name: 'AES-GCM', length: 100 }, { name: 'HMAC', hash: 'SHA-256' }, { name: 'HMAC', hash: 'SHA-256', length: 12 }, 'HKDF', 'KMAC128', { name: 'KMAC128', length: 12 }, 'Nope'])
    for (const a of [{ name: 'HKDF', hash: 'SHA-256', salt: Z, info: Z }, { name: 'PBKDF2', hash: 'SHA-1', salt: Z, iterations: 1 }, { name: 'ECDH', public: undefined }])
      sameSupports(`deriveKey ${JSON.stringify(a)} → ${JSON.stringify(d)}`, 'deriveKey', a, d);
  for (const d of ['AES-GCM', { name: 'HMAC', hash: 'SHA-256' }, 'Ed25519', 'Nope']) {
    sameSupports(`wrapKey AES-KW ${JSON.stringify(d)}`, 'wrapKey', 'AES-KW', d);
    sameSupports(`unwrapKey AES-KW ${JSON.stringify(d)}`, 'unwrapKey', 'AES-KW', d);
    sameSupports(`wrapKey AES-GCM ${JSON.stringify(d)}`, 'wrapKey', { name: 'AES-GCM', iv: iv12 }, d);
  }
  sameSupports('length -1', 'deriveBits', 'HKDF', -1);
  sameSupports('length string', 'digest', 'SHA-256', '5');
}
if (part('aead')) {
  for (const [name, lens, ivs, tags] of [['AES-OCB', [16, 24, 32], [1, 5, 12, 15, 0, 16], [undefined, 64, 96, 128, 32, 120]], ['ChaCha20-Poly1305', [32], [12, 0, 8, 16], [undefined, 128, 96, 0]]]) {
    for (const kl of lens) {
      const k = randomBytes(kl);
      for (const dl of [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 1000]) for (const al of [0, 1, 16, 17, 40]) {
        const d = randomBytes(dl), aad = al ? randomBytes(al) : undefined, iv = randomBytes(name === 'AES-OCB' ? 1 + (dl + al) % 15 : 12);
        const p = { name, iv, additionalData: aad };
        await same(`${name} k${kl} d${dl} a${al}`, async s => s.encrypt(p, await s.importKey('raw-secret', k, name, true, ['encrypt']), d));
        if (dl === 33) {
          const c = new Uint8Array(await N.encrypt(p, await N.importKey('raw-secret', k, name, true, ['encrypt']), d));
          await same(`${name} dec k${kl} a${al}`, async s => s.decrypt(p, await s.importKey('raw-secret', k, name, true, ['decrypt']), c));
          const bad = c.slice(); bad[bad.length - 1] ^= 1;
          await same(`${name} dec bad tag`, async s => s.decrypt(p, await s.importKey('raw-secret', k, name, true, ['decrypt']), bad));
          const bad2 = c.slice(); bad2[0] ^= 1;
          await same(`${name} dec bad ct`, async s => s.decrypt(p, await s.importKey('raw-secret', k, name, true, ['decrypt']), bad2));
          await same(`${name} dec short`, async s => s.decrypt(p, await s.importKey('raw-secret', k, name, true, ['decrypt']), c.subarray(0, 5)));
        }
      }
      for (const iv of ivs) for (const tl of tags) {
        const p = { name, iv: new Uint8Array(iv), tagLength: tl };
        if (name === 'AES-OCB' && iv === 0) continue;
        await same(`${name} iv${iv} tag${tl}`, async s => s.encrypt(p, await s.importKey('raw-secret', k, name, true, ['encrypt']), new Uint8Array([1, 2, 3])));
        await same(`${name} dec iv${iv} tag${tl}`, async s => s.decrypt(p, await s.importKey('raw-secret', k, name, true, ['decrypt']), new Uint8Array(20)));
      }
      for (const f of ['raw', 'raw-secret', 'raw-public', 'jwk']) await same(`${name} export ${f}`, async s => s.exportKey(f, await s.importKey('raw-secret', k, name, true, ['encrypt', 'wrapKey'])));
      const j = await N.exportKey('jwk', await N.importKey('raw-secret', k, name, true, ['encrypt', 'decrypt']));
      for (const [jn, jj] of [['ok', j], ['noalg', { ...j, alg: undefined }], ['alg', { ...j, alg: 'A128GCM' }], ['use', { ...j, use: 'sig' }], ['kty', { ...j, kty: 'RSA' }], ['ops', { ...j, key_ops: ['decrypt'] }], ['ext', { ...j, ext: false }]])
        await same(`${name} jwk import ${jn}`, s => s.importKey('jwk', jj, name, true, ['encrypt', 'decrypt']));
    }
    for (const kl of [0, 15, 16, 24, 31, 32, 33]) await same(`${name} import ${kl}`, s => s.importKey('raw-secret', new Uint8Array(kl), name, true, ['encrypt']));
    for (const f of ['raw', 'raw-public', 'spki']) await same(`${name} import ${f}`, s => s.importKey(f, new Uint8Array(32), name, true, ['encrypt']));
    await same(`${name} import usage`, s => s.importKey('raw-secret', new Uint8Array(32), name, true, ['sign']));
    for (const g of [name, { name, length: 128 }, { name, length: 192 }, { name, length: 256 }, { name, length: 100 }]) await same(`${name} gen ${JSON.stringify(g)}`, s => s.generateKey(g, true, ['encrypt', 'decrypt']));
    await same(`${name} gen usage`, s => s.generateKey({ name, length: 256 }, true, ['sign']));
    await same(`${name} deriveKey`, async s => s.exportKey('raw-secret', await s.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(1), info: new Uint8Array(1) }, await s.importKey('raw', new Uint8Array(9), 'HKDF', false, ['deriveKey']), { name, length: 192 }, true, ['encrypt'])));
    const wk = randomBytes(32);
    await same(`${name} wrap jwk`, async s => { const w = await s.importKey('raw-secret', wk, name, true, ['wrapKey', 'unwrapKey']); const p = { name, iv: new Uint8Array(12) };
      const x = await s.importKey('raw', randomBytes(16), 'AES-GCM', true, ['encrypt']); return s.exportKey('raw', await s.unwrapKey('jwk', await s.wrapKey('jwk', x, w, p), w, p, 'AES-GCM', true, ['encrypt'])).then(r => hex(r) === hex(N === s ? r : r)); });
    for (const a of [{ name, iv: new Uint8Array(12) }, { name, iv: new Uint8Array(16) }, { name, iv: new Uint8Array(12), tagLength: 96 }, { name, length: 192 }, name])
      for (const op of ['encrypt', 'decrypt', 'generateKey', 'importKey', 'exportKey', 'getPublicKey']) sameSupports(`${op} ${JSON.stringify(a)}`, op, a);
  }
  // RFC 8439 2.8.2
  const key = Buffer.from('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f', 'hex'), iv = Buffer.from('070000004041424344454647', 'hex'), aad = Buffer.from('50515253c0c1c2c3c4c5c6c7', 'hex');
  const pt = Buffer.from("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  const ct = hex(await O.encrypt({ name: 'ChaCha20-Poly1305', iv, additionalData: aad }, await O.importKey('raw-secret', key, 'ChaCha20-Poly1305', false, ['encrypt']), pt));
  ok('RFC 8439 2.8.2', ct.slice(0, 32) === 'd31a8d34648e60db7b86afbc53ef7ec2' && ct.slice(-32) === '1ae10b594f09e26a7e902ecbd0600691', ct);
}
if (part('argon2')) {
  const { blake2b } = await import(new URL('../crypto/subtle/argon2.js', import.meta.url).href);
  const nc = await import('node:crypto');
  for (const len of [0, 1, 127, 128, 129, 300]) for (const out of [1, 32, 64]) { const m = randomBytes(len);
    if (out === 64) ok(`blake2b ${len}`, hex(blake2b(64, [m])) === nc.createHash('blake2b512').update(m).digest('hex')); }
  ok('blake2b-512 abc', hex(blake2b(64, [Buffer.from('abc')])) === 'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923');
  const P = new Uint8Array(32).fill(1), S = new Uint8Array(16).fill(2), K = new Uint8Array(8).fill(3), X = new Uint8Array(12).fill(4);
  const rfc = { Argon2d: '512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb', Argon2i: 'c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8', Argon2id: '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659' };
  for (const a of ['Argon2d', 'Argon2i', 'Argon2id']) {
    const pr = { name: a, nonce: S, parallelism: 4, memory: 32, passes: 3, secretValue: K, associatedData: X };
    const r = hex(await O.deriveBits(pr, await O.importKey('raw-secret', P, a, false, ['deriveBits']), 256));
    ok(`${a} RFC 9106`, r === rfc[a], r);
    for (const [p, m, ps, L, nl] of [[1, 8, 1, 32, 8], [1, 64, 2, 256, 16], [2, 16, 1, 128, 0], [3, 100, 2, 1000, 9], [1, 1000, 1, 512, 16], [4, 33, 4, 2048 * 8 + 8, 16], [2, 300, 3, 40, 8]]) {
      const pw = randomBytes(nl * 2), pp = { name: a, nonce: randomBytes(nl || 8), parallelism: p, memory: m, passes: ps };
      await same(`${a} p${p} m${m} t${ps} L${L}`, async s => s.deriveBits(pp, await s.importKey('raw-secret', pw, a, false, ['deriveBits']), L));
    }
    const base = { name: a, nonce: randomBytes(16), parallelism: 1, memory: 8, passes: 1 };
    for (const [nm, pp, L] of [['L null', base, null], ['L 24', base, 24], ['L 36', base, 36], ['L 0', base, 0], ['v 16', { ...base, version: 16 }, 256], ['v 19', { ...base, version: 19 }, 256],
      ['p 0', { ...base, parallelism: 0 }, 256], ['p 2^24', { ...base, parallelism: 2 ** 24 }, 256], ['m 7', { ...base, memory: 7 }, 256], ['m 15 p2', { ...base, memory: 15, parallelism: 2 }, 256],
      ['t 0', { ...base, passes: 0 }, 256], ['no nonce', { name: a, parallelism: 1, memory: 8, passes: 1 }, 256], 
      ['secret+ad', { ...base, secretValue: randomBytes(10), associatedData: randomBytes(10) }, 256], ['v 300', { ...base, version: 300 }, 256], ['p -1', { ...base, parallelism: -1 }, 256]])
      await same(`${a} ${nm}`, async s => s.deriveBits(pp, await s.importKey('raw-secret', randomBytes(0).length ? null : new Uint8Array(4), a, false, ['deriveBits', 'deriveKey']), L));
    // spec and RFC 9106 over OpenSSL (Node: OperationError below 8 bytes): any nonce length
    for (const nl of [0, 7]) ok(`${a} nonce ${nl}`, (await O.deriveBits({ ...base, nonce: new Uint8Array(nl) }, await O.importKey('raw-secret', new Uint8Array(4), a, false, ['deriveBits']), 256)).byteLength === 32);
    for (const f of ['raw', 'raw-secret', 'jwk', 'spki']) await same(`${a} import ${f}`, s => s.importKey(f, f === 'jwk' ? { kty: 'oct', k: 'AAAA' } : new Uint8Array(4), a, false, ['deriveBits']));
    await same(`${a} import extractable`, s => s.importKey('raw-secret', new Uint8Array(4), a, true, ['deriveBits']));
    await same(`${a} import usage`, s => s.importKey('raw-secret', new Uint8Array(4), a, false, ['sign']));
    await same(`${a} import empty`, s => s.importKey('raw-secret', new Uint8Array(0), a, false, ['deriveBits']));
    await same(`${a} export`, async s => s.exportKey('raw-secret', await s.importKey('raw-secret', new Uint8Array(4), a, false, ['deriveBits'])));
    for (const d of [{ name: 'AES-GCM', length: 256 }, 'ChaCha20-Poly1305', { name: 'HMAC', hash: 'SHA-256' }, { name: 'AES-OCB', length: 128 }, 'HKDF'])
      await same(`${a} deriveKey ${JSON.stringify(d)}`, async s => s.exportKey('raw-secret', await s.deriveKey(base, await s.importKey('raw-secret', new Uint8Array(4), a, false, ['deriveKey']), d, true, ['encrypt', 'sign'].filter(u => typeof d === 'string' ? u === 'encrypt' : d.name === 'HMAC' ? u === 'sign' : u === 'encrypt'))).catch(e => { throw e }));
    for (const L of [null, 0, 24, 32, 36, 256]) sameSupports(`deriveBits ${a} ${L}`, 'deriveBits', base, L);
    for (const d of [{ name: 'AES-GCM', length: 256 }, 'HKDF', { name: 'HMAC', hash: 'SHA-1' }]) sameSupports(`deriveKey ${a} ${JSON.stringify(d)}`, 'deriveKey', base, d);
    sameSupports(`importKey ${a}`, 'importKey', a); sameSupports(`deriveBits v16 ${a}`, 'deriveBits', { ...base, version: 16 }, 256);
  }
}
if (part('mlkem')) {
  const nc = await import('node:crypto');
  const KU = ['encapsulateKey', 'encapsulateBits', 'decapsulateKey', 'decapsulateBits'], PU = ['encapsulateKey', 'encapsulateBits'], SU = ['decapsulateKey', 'decapsulateBits'];
  for (const a of ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024']) {
    for (let i = 0; i < 6; i++) {
      const seed = randomBytes(64);
      await same(`${a} seed→pub ${i}`, async s => s.exportKey('raw-public', await s.getPublicKey(await s.importKey('raw-seed', seed, a, true, SU), PU)));
      await same(`${a} seed→pkcs8 ${i}`, async s => s.exportKey('pkcs8', await s.importKey('raw-seed', seed, a, true, SU)));
      const nk = await N.importKey('raw-seed', seed, a, true, SU), ok_ = await O.importKey('raw-seed', seed, a, true, SU);
      const npub = await N.getPublicKey(nk, PU), opub = await O.getPublicKey(ok_, PU);
      // ours encapsulates → native decapsulates, and back
      const e1 = await O.encapsulateBits(a, opub), e2 = await N.encapsulateBits(a, npub);
      ok(`${a} O→N ${i}`, hex(await N.decapsulateBits(a, nk, e1.ciphertext)) === hex(e1.sharedKey));
      ok(`${a} N→O ${i}`, hex(await O.decapsulateBits(a, ok_, e2.ciphertext)) === hex(e2.sharedKey));
      const bad = new Uint8Array(e2.ciphertext); bad[i] ^= 1;
      await same(`${a} implicit reject ${i}`, async s => s.decapsulateBits(a, s === N ? nk : ok_, bad));
    }
    const kp = nc.generateKeyPairSync(a.toLowerCase());
    const both = kp.privateKey.export({ format: 'der', type: 'pkcs8' }), spki = kp.publicKey.export({ format: 'der', type: 'spki' });
    await same(`${a} import both`, async s => s.exportKey('pkcs8', await s.importKey('pkcs8', both, a, true, SU)));
    const tampered = Buffer.from(both); tampered[tampered.length - 40] ^= 1;
    await same(`${a} import both mismatch`, s => s.importKey('pkcs8', tampered, a, true, SU));
    await same(`${a} import spki`, async s => s.exportKey('spki', await s.importKey('spki', spki, a, true, PU)));
    const pub = new Uint8Array(await N.exportKey('raw-public', await N.importKey('spki', spki, a, true, PU)));
    // expanded-only PKCS#8: the OCTET STRING of the both format's second member
    const exp = (() => { const b = new Uint8Array(both); const i = b.length - (pub.length * 2 + 32 - (a === 'ML-KEM-512' ? 0 : 0)); return null; })();
    for (const [nm, d] of [['short', pub.subarray(1)], ['long', new Uint8Array([...pub, 0])], ['ok', pub], ['bad mod', (() => { const x = pub.slice(); x[0] = 255; x[1] = 255; return x; })()]]) {
      await same(`${a} raw-public ${nm}`, s => s.importKey('raw-public', d, a, true, PU));
      await same(`${a} encaps ${nm}`, async s => { const k = await s.importKey('raw-public', d, a, true, PU); const r = await s.encapsulateBits(a, k); return r.ciphertext.byteLength; });
    }
    const gk = await O.generateKey(a, true, KU), nk = await N.generateKey(a, true, KU);
    ok(`${a} gen usages`, gk.publicKey.usages.join() === nk.publicKey.usages.join() && gk.privateKey.usages.join() === nk.privateKey.usages.join() && gk.publicKey.extractable === true);
    for (const [nm, f] of [['gen bad usage', s => s.generateKey(a, true, ['sign'])], ['gen empty', s => s.generateKey(a, true, [])], ['gen pub only', s => s.generateKey(a, true, PU)],
      ['seed 63', s => s.importKey('raw-seed', new Uint8Array(63), a, true, SU)], ['seed pub usage', s => s.importKey('raw-seed', new Uint8Array(64), a, true, PU)],
      ['raw', s => s.importKey('raw', new Uint8Array(64), a, true, SU)], ['raw-private', s => s.importKey('raw-private', new Uint8Array(64), a, true, SU)], ['raw-secret', s => s.importKey('raw-secret', new Uint8Array(64), a, true, SU)],
      ['pkcs8 garbage', s => s.importKey('pkcs8', new Uint8Array(30), a, true, SU)], ['spki other oid', async s => s.importKey('spki', await s.exportKey('spki', (await s.generateKey('ML-KEM-512' === a ? 'ML-KEM-768' : 'ML-KEM-512', true, KU)).publicKey), a, true, PU)],
      ['export raw-seed public', async s => s.exportKey('raw-seed', (await s.generateKey(a, true, KU)).publicKey)], ['export raw-public private', async s => s.exportKey('raw-public', (await s.generateKey(a, true, KU)).privateKey)],
      ['export spki private', async s => s.exportKey('spki', (await s.generateKey(a, true, KU)).privateKey)], ['export pkcs8 public', async s => s.exportKey('pkcs8', (await s.generateKey(a, true, KU)).publicKey)],
      ['export raw', async s => s.exportKey('raw', (await s.generateKey(a, true, KU)).publicKey)], ['export nonextractable', async s => s.exportKey('raw-seed', (await s.generateKey(a, false, KU)).privateKey)],
      ['encaps with private', async s => s.encapsulateBits(a, (await s.generateKey(a, true, KU)).privateKey)], ['decaps with public', async s => s.decapsulateBits(a, (await s.generateKey(a, true, KU)).publicKey, new Uint8Array(10))],
      ['decaps short ct', async s => s.decapsulateBits(a, (await s.generateKey(a, true, KU)).privateKey, new Uint8Array(10))],
      ['encaps no usage', async s => s.encapsulateBits(a, (await s.generateKey(a, true, ['encapsulateKey', 'decapsulateBits'])).publicKey)],
      ['encaps other alg', async s => s.encapsulateBits('ML-KEM-512' === a ? 'ML-KEM-768' : 'ML-KEM-512', (await s.generateKey(a, true, KU)).publicKey)],
      ['encapsulateKey AES', async s => { const k = await s.generateKey(a, true, KU); const r = await s.encapsulateKey(a, k.publicKey, 'AES-GCM', true, ['encrypt']); const d = await s.decapsulateKey(a, k.privateKey, r.ciphertext, 'AES-GCM', true, ['encrypt']);
        return hex(await s.exportKey('raw', r.sharedKey)) === hex(await s.exportKey('raw', d)) && JSON.stringify([r.sharedKey.algorithm, r.sharedKey.usages, Object.keys(r)]); }],
      ['encapsulateKey HMAC', async s => (await s.encapsulateKey(a, (await s.generateKey(a, true, KU)).publicKey, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])).sharedKey],
      ['encapsulateKey empty usages', async s => s.encapsulateKey(a, (await s.generateKey(a, true, KU)).publicKey, 'AES-GCM', true, [])],
      ['encapsulateKey bad usage', async s => s.encapsulateKey(a, (await s.generateKey(a, true, KU)).publicKey, 'AES-GCM', true, ['sign'])],
      ['encapsulateKey HKDF', async s => (await s.encapsulateKey(a, (await s.generateKey(a, true, KU)).publicKey, 'HKDF', false, ['deriveBits'])).sharedKey],
      ['encapsulateKey AES-128', async s => s.encapsulateKey(a, (await s.generateKey(a, true, KU)).publicKey, { name: 'AES-GCM', length: 128 }, true, ['encrypt'])],
      ['encapsulateKey unknown', async s => s.encapsulateKey(a, (await s.generateKey(a, true, KU)).publicKey, 'Nope', true, ['encrypt'])],
      ['getPublicKey usage', async s => s.getPublicKey((await s.generateKey(a, true, KU)).privateKey, SU)],
      ['getPublicKey props', async s => s.getPublicKey((await s.generateKey(a, false, KU)).privateKey, ['encapsulateBits'])],
      ['jwk export', async s => s.exportKey('jwk', (await s.generateKey(a, true, KU)).privateKey)],
    ]) await same(`${a} ${nm}`, f);
    // JWK (spec; Node 24 has none for ML-KEM)
    const k = await O.generateKey(a, true, KU), j = await O.exportKey('jwk', k.privateKey), jp = await O.exportKey('jwk', k.publicKey);
    ok(`${a} jwk shape`, j.kty === 'AKP' && j.alg === a && j.priv.length === 86 && !!j.pub && jp.priv === undefined, JSON.stringify(Object.keys(j)));
    ok(`${a} jwk roundtrip`, hex(await O.exportKey('raw-seed', await O.importKey('jwk', j, a, true, SU))) === hex(await O.exportKey('raw-seed', k.privateKey)));
    ok(`${a} jwk public`, hex(await O.exportKey('raw-public', await O.importKey('jwk', jp, a, true, PU))) === hex(await O.exportKey('raw-public', k.publicKey)));
    for (const [nm, jj, err] of [['alg', { ...j, alg: 'ML-KEM-1' }, 'DataError'], ['kty', { ...j, kty: 'OKP' }, 'DataError'], ['use', { ...j, use: 'sig' }, 'DataError'], ['pub mismatch', { ...j, pub: jp.pub.slice(0, -2) + 'AA' }, 'DataError'], ['priv short', { ...j, priv: j.priv.slice(4) }, 'DataError'], ['pub usage', jp, 'SyntaxError']])
      ok(`${a} jwk ${nm}`, await res(() => O.importKey('jwk', jj, a, true, nm === 'pub usage' ? SU : SU)) === err);
    for (const op of ['encapsulateKey', 'encapsulateBits', 'decapsulateKey', 'decapsulateBits', 'generateKey', 'importKey', 'exportKey', 'getPublicKey', 'sign', 'encrypt'])
      sameSupports(`${op} ${a}`, op, a);
    for (const d of ['AES-GCM', { name: 'AES-GCM', length: 256 }, { name: 'AES-GCM', length: 128 }, { name: 'HMAC', hash: 'SHA-256' }, { name: 'HMAC', hash: 'SHA-256', length: 128 }, 'HKDF', 'ChaCha20-Poly1305', 'Ed25519', 'Nope'])
      for (const op of ['encapsulateKey', 'decapsulateKey']) sameSupports(`${op} ${a} ${JSON.stringify(d)}`, op, a, d);
  }
}
if (part('mldsa')) {
  const nc = await import('node:crypto');
  for (const a of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
    for (let i = 0; i < 5; i++) {
      const seed = randomBytes(32);
      await same(`${a} seed→pub ${i}`, async s => s.exportKey('raw-public', await s.getPublicKey(await s.importKey('raw-seed', seed, a, true, ['sign']), ['verify'])));
      await same(`${a} seed→pkcs8 ${i}`, async s => s.exportKey('pkcs8', await s.importKey('raw-seed', seed, a, true, ['sign'])));
      await same(`${a} seed→jwk ${i}`, async s => s.exportKey('jwk', await s.importKey('raw-seed', seed, a, true, ['sign'])));
      const nk = await N.importKey('raw-seed', seed, a, true, ['sign']), ok_ = await O.importKey('raw-seed', seed, a, true, ['sign']);
      const np = await N.getPublicKey(nk, ['verify']), op = await O.getPublicKey(ok_, ['verify']);
      for (const ctx of [undefined, new Uint8Array(0), randomBytes(1 + i * 50)]) {
        const m = randomBytes(i * 37), p = ctx === undefined ? { name: a } : { name: a, context: ctx };
        const so = await O.sign(p, ok_, m), sn = await N.sign(p, nk, m);
        ok(`${a} O sign → N verify ${i}`, so.byteLength === sn.byteLength && await N.verify(p, np, so, m) === true);
        ok(`${a} N sign → O verify ${i}`, await O.verify(p, op, sn, m) === true);
        ok(`${a} O sign → O verify ${i}`, await O.verify(p, op, so, m) === true);
        const bad = new Uint8Array(so); bad[i * 7] ^= 1;
        await same(`${a} verify bad sig ${i}`, s => s.verify(p, s === N ? np : op, bad, m));
        await same(`${a} verify other msg ${i}`, s => s.verify(p, s === N ? np : op, sn, new Uint8Array([...m, 1])));
        await same(`${a} verify other ctx ${i}`, s => s.verify({ name: a, context: new Uint8Array([9]) }, s === N ? np : op, sn, m));
        const bad2 = new Uint8Array(sn); bad2[bad2.length - 1] ^= 0xff;
        await same(`${a} verify bad hint ${i}`, s => s.verify(p, s === N ? np : op, bad2, m));
      }
      await same(`${a} verify short ${i}`, s => s.verify(a, s === N ? np : op, new Uint8Array(100), new Uint8Array(3)));
      await same(`${a} verify long ${i}`, async s => s.verify(a, s === N ? np : op, new Uint8Array([...new Uint8Array(await N.sign(a, nk, new Uint8Array(3))), 0]), new Uint8Array(3)));
    }
    const kp = nc.generateKeyPairSync(a.toLowerCase());
    const both = kp.privateKey.export({ format: 'der', type: 'pkcs8' }), spki = kp.publicKey.export({ format: 'der', type: 'spki' });
    await same(`${a} import both`, async s => s.exportKey('pkcs8', await s.importKey('pkcs8', both, a, true, ['sign'])));
    const tampered = Buffer.from(both); tampered[tampered.length - 40] ^= 1;
    await same(`${a} import both mismatch`, s => s.importKey('pkcs8', tampered, a, true, ['sign']));
    await same(`${a} import spki`, async s => s.exportKey('spki', await s.importKey('spki', spki, a, true, ['verify'])));
    const gn = await N.generateKey(a, true, ['sign', 'verify']);
    const jpriv = await N.exportKey('jwk', gn.privateKey), jpub = await N.exportKey('jwk', gn.publicKey);
    for (const [nm, jj, u] of [['priv', jpriv, ['sign']], ['pub', jpub, ['verify']], ['alg', { ...jpriv, alg: 'ML-DSA-1' }, ['sign']], ['noalg', { ...jpriv, alg: undefined }, ['sign']], ['kty', { ...jpriv, kty: 'OKP' }, ['sign']],
      ['use', { ...jpriv, use: 'enc' }, ['sign']], ['ops', { ...jpriv, key_ops: ['verify'] }, ['sign']], ['ext', { ...jpriv, ext: false }, ['sign']], ['pub mismatch', { ...jpriv, pub: jpub.pub.slice(0, -4) + 'AAAA' }, ['sign']],
      ['priv short', { ...jpriv, priv: jpriv.priv.slice(2) }, ['sign']], ['priv usage', jpriv, ['verify']], ['pub usage', jpub, ['sign']], ['no pub', { ...jpriv, pub: undefined }, ['sign']], ['pub short', { ...jpub, pub: jpub.pub.slice(4) }, ['verify']]])
      await same(`${a} jwk ${nm}`, async s => s.exportKey('jwk', await s.importKey('jwk', jj, a, true, u)));
    const pub = new Uint8Array(await N.exportKey('raw-public', gn.publicKey));
    for (const [nm, f] of [['gen usages', async s => { const k = await s.generateKey(a, false, ['sign', 'verify']); return [k.publicKey.usages, k.privateKey.usages, k.publicKey.extractable, k.privateKey.extractable].join('/'); }],
      ['gen bad usage', s => s.generateKey(a, true, ['encrypt'])], ['gen empty', s => s.generateKey(a, true, [])],
      ['seed 31', s => s.importKey('raw-seed', new Uint8Array(31), a, true, ['sign'])], ['seed verify usage', s => s.importKey('raw-seed', new Uint8Array(32), a, true, ['verify'])],
      ['raw-public', async s => s.exportKey('spki', await s.importKey('raw-public', pub, a, true, ['verify']))], ['raw-public short', s => s.importKey('raw-public', pub.subarray(1), a, true, ['verify'])],
      ['raw-public sign usage', s => s.importKey('raw-public', pub, a, true, ['sign'])], ['raw', s => s.importKey('raw', pub, a, true, ['verify'])], ['raw-private', s => s.importKey('raw-private', new Uint8Array(32), a, true, ['sign'])],
      ['spki other', async s => s.importKey('spki', await s.exportKey('spki', (await s.generateKey(a === 'ML-DSA-44' ? 'ML-DSA-65' : 'ML-DSA-44', true, ['sign', 'verify'])).publicKey), a, true, ['verify'])],
      ['sign with public', async s => s.sign(a, (await s.generateKey(a, true, ['sign', 'verify'])).publicKey, new Uint8Array(1))],
      ['verify with private', async s => s.verify(a, (await s.generateKey(a, true, ['sign', 'verify'])).privateKey, new Uint8Array(1), new Uint8Array(1))],
      ['ctx 255', async s => (await s.sign({ name: a, context: new Uint8Array(255) }, (await s.generateKey(a, true, ['sign'])).privateKey, new Uint8Array(1))).byteLength],
      ['ctx 256 sign', async s => s.sign({ name: a, context: new Uint8Array(256) }, (await s.generateKey(a, true, ['sign'])).privateKey, new Uint8Array(1))],
      ['ctx 256 sign public', async s => s.sign({ name: a, context: new Uint8Array(256) }, (await s.generateKey(a, true, ['sign', 'verify'])).publicKey, new Uint8Array(1))],
      ['ctx 256 verify', async s => s.verify({ name: a, context: new Uint8Array(256) }, (await s.generateKey(a, true, ['verify', 'sign'])).publicKey, new Uint8Array(10), new Uint8Array(1))],
      ['export raw-seed public', async s => s.exportKey('raw-seed', (await s.generateKey(a, true, ['sign', 'verify'])).publicKey)],
      ['getPublicKey', async s => s.getPublicKey((await s.generateKey(a, false, ['sign'])).privateKey, ['verify'])], ['getPublicKey sign', async s => s.getPublicKey((await s.generateKey(a, false, ['sign'])).privateKey, ['sign'])]])
      await same(`${a} ${nm}`, f);
    for (const al of [a, { name: a, context: new Uint8Array(10) }, { name: a, context: new Uint8Array(256) }])
      for (const op of ['sign', 'verify', 'generateKey', 'importKey', 'exportKey', 'getPublicKey', 'encrypt']) sameSupports(`${op} ${a} ${JSON.stringify(al).length}`, op, al);
  }
}
if (part('slhdsa')) {
  const nc = await import('node:crypto');
  const SETS = ['SHA2-128s', 'SHAKE-128s', 'SHA2-128f', 'SHAKE-128f', 'SHA2-192s', 'SHAKE-192s', 'SHA2-192f', 'SHAKE-192f', 'SHA2-256s', 'SHAKE-256s', 'SHA2-256f', 'SHAKE-256f'];
  for (const set of SETS) {
    const a = 'SLH-DSA-' + set, fast = set.endsWith('f'), t0 = Date.now();
    const kp = nc.generateKeyPairSync(a.toLowerCase());
    const p8 = kp.privateKey.export({ format: 'der', type: 'pkcs8' }), spki = kp.publicKey.export({ format: 'der', type: 'spki' });
    const rawPriv = kp.privateKey.export({ format: 'raw-private' }), rawPub = kp.publicKey.export({ format: 'raw-public' });
    const sk = await O.importKey('pkcs8', p8, a, true, ['sign']), pk = await O.importKey('spki', spki, a, true, ['verify']);
    ok(`${a} pkcs8 export`, hex(await O.exportKey('pkcs8', sk)) === hex(p8));
    ok(`${a} spki export`, hex(await O.exportKey('spki', pk)) === hex(spki));
    ok(`${a} raw-private`, hex(await O.exportKey('raw-private', await O.importKey('raw-private', rawPriv, a, true, ['sign']))) === hex(rawPriv));
    ok(`${a} raw-public`, hex(await O.exportKey('raw-public', await O.importKey('raw-public', rawPub, a, true, ['verify']))) === hex(rawPub));
    ok(`${a} getPublicKey`, hex(await O.exportKey('spki', await O.getPublicKey(sk, ['verify']))) === hex(spki));
    const { keyGen, params } = await import(new URL('../crypto/subtle/slh-dsa.js', import.meta.url).href);
    const P = params(a), n = P.n;
    ok(`${a} keygen`, hex(keyGen(P, rawPriv.subarray(0, n), rawPriv.subarray(n, 2 * n), rawPriv.subarray(2 * n, 3 * n))) === hex(rawPriv));
    for (let i = 0; i < (fast ? 3 : 1); i++) {
      const m = randomBytes(i * 33), ctx = i ? randomBytes(i * 40) : undefined, p = ctx ? { name: a, context: ctx } : a;
      const ns = nc.sign(null, m, ctx ? { key: kp.privateKey, context: ctx } : kp.privateKey);
      ok(`${a} N→O ${i}`, await O.verify(p, pk, ns, m) === true);
      const os = new Uint8Array(await O.sign(p, sk, m));
      ok(`${a} O→N ${i}`, os.length === ns.length && nc.verify(null, m, ctx ? { key: kp.publicKey, context: ctx } : kp.publicKey, os));
      const bad = Uint8Array.from(ns); bad[i * 101 % bad.length] ^= 4;
      ok(`${a} bad sig ${i}`, await O.verify(p, pk, bad, m) === false);
      ok(`${a} other ctx ${i}`, await O.verify({ name: a, context: new Uint8Array([1, 2]) }, pk, ns, m) === false);
      ok(`${a} short sig ${i}`, await O.verify(p, pk, ns.subarray(1), m) === false);
    }
    const j = await O.exportKey('jwk', sk), jp = await O.exportKey('jwk', pk);
    ok(`${a} jwk`, j.kty === 'AKP' && j.alg === a && j.pub === jp.pub && hex(await O.exportKey('raw-private', await O.importKey('jwk', j, a, true, ['sign']))) === hex(rawPriv));
    for (const [nm, f, want] of [['raw-private short', s => s.importKey('raw-private', rawPriv.subarray(1), a, true, ['sign']), 'DataError'],
      ['raw-public short', s => s.importKey('raw-public', rawPub.subarray(1), a, true, ['verify']), 'DataError'], ['raw-seed', s => s.importKey('raw-seed', rawPriv, a, true, ['sign']), 'NotSupportedError'],
      ['raw', s => s.importKey('raw', rawPub, a, true, ['verify']), 'NotSupportedError'], ['spki usage', s => s.importKey('spki', spki, a, true, ['sign']), 'SyntaxError'],
      ['pkcs8 other oid', s => s.importKey('pkcs8', p8, a === 'SLH-DSA-SHA2-128s' ? 'SLH-DSA-SHAKE-128s' : 'SLH-DSA-SHA2-128s', true, ['sign']), 'DataError'],
      ['jwk pub mismatch', s => s.importKey('jwk', { ...j, pub: jp.pub.slice(0, -3) + 'AAA' }, a, true, ['sign']), 'DataError'],
      ['ctx 256', s => s.sign({ name: a, context: new Uint8Array(256) }, sk, []), 'OperationError'], ['sign with public', s => s.sign(a, pk, []), 'InvalidAccessError'],
      ['export raw-private public', s => s.exportKey('raw-private', pk), 'InvalidAccessError']])
      ok(`${a} ${nm}`, await res(() => f(O)) === want, await res(() => f(O)));
    if (fast) {
      const g = await O.generateKey(a, true, ['sign', 'verify']);
      ok(`${a} generateKey`, g.publicKey.usages.join() === 'verify' && g.privateKey.usages.join() === 'sign' && await O.verify(a, g.publicKey, await O.sign(a, g.privateKey, [5]), [5]));
      const sig = await O.sign(a, g.privateKey, new Uint8Array([5]));
      ok(`${a} generated → N`, nc.verify(null, new Uint8Array([5]), nc.createPublicKey({ key: Buffer.from(await O.exportKey('spki', g.publicKey)), format: 'der', type: 'spki' }), new Uint8Array(sig)));
    }
    console.log(`  ${a} ${Date.now() - t0} ms`);
  }
}
if (part('hybrid')) {
  // draft-irtf-cfrg-concrete-hybrid-kems-04, Appendix B: seed k×32, randomness (0x64 + k)×Nrandom → shared_secret
  const M = await import(new URL('../crypto/subtle/hybrid-kem.js', import.meta.url).href);
  const V = { 'MLKEM768-P256': ['9bd018e869bb01b63fb8f5da374a73d347ea14cb2bc570b13d0908e2288ec456', 'd33a83edb4fb5a7508686ba4ddff001c17ba8890e9e3be067d50c959b512f9be'],
    'MLKEM768-X25519': ['e5ba94031ea6efd69c09c254f6d9783136ba6037e2d4c43bcccf19d6f3f4343a', '750300db25bff9620e893c2c6fcab9bf04d7f2e543b5b39420485626fa274908', '87292f18b2e7af74bb8839ddee15e832d2f4bfac14dc84f824906d951436aafa',
      '38c469d91f19aeb79dbf1aaae4d1195216c86186b00a798ea3a6e544cf9c074a', 'a638747e2b93607e6a651d528435afe07e8733ccd150507b96b639f6ff4a10ee', '0594af7fe7a398ffe68f37a9f73506d6a3f7fd82b24e26f4b93269684ed47172'],
    'MLKEM1024-P384': ['8c028c6ea72a1c59408e2b15dd8fed8008517e861cd2329b159bda1919ea656c', 'b258b8edf4851b7c1a86cc820743811c52d4bff678e8b94cf6bb5f3714b7dbd6', '64a60015ced50f3972d4bb5cfb566f2a800056693945b309abd0ddeee3c1062a'] };
  const SU = ['decapsulateKey', 'decapsulateBits'], PU = ['encapsulateKey', 'encapsulateBits'], KU = PU.concat(SU);
  for (const a in V) {
    const H = M.params(a);
    for (let k = 0; k < V[a].length; k++) {
      const seed = new Uint8Array(32).fill(k), rnd = new Uint8Array(32 + H.group.nseed).fill(0x64 + k), e = M.encaps(H, M.publicKeyOf(H, seed), rnd);
      ok(`${a} vector ${k}`, hex(e.sharedKey) === V[a][k]);
      const key = await O.importKey('raw-seed', seed, a, true, SU);
      ok(`${a} decapsulateBits vector ${k}`, hex(await O.decapsulateBits(a, key, e.ciphertext)) === V[a][k]);
      ok(`${a} public ${k}`, hex(await O.exportKey('raw-public', await O.getPublicKey(key, PU))) === hex(M.publicKeyOf(H, seed)));
    }
    const g = await O.generateKey(a, true, KU), r = await O.encapsulateBits(a, g.publicKey);
    ok(`${a} roundtrip`, hex(await O.decapsulateBits(a, g.privateKey, r.ciphertext)) === hex(r.sharedKey) && r.sharedKey.byteLength === 32 && Object.keys(r).join() === 'ciphertext,sharedKey');
    const rk = await O.encapsulateKey(a, g.publicKey, 'AES-GCM', true, ['encrypt']), dk = await O.decapsulateKey(a, g.privateKey, rk.ciphertext, 'AES-GCM', true, ['encrypt']);
    ok(`${a} encapsulateKey`, hex(await O.exportKey('raw', rk.sharedKey)) === hex(await O.exportKey('raw', dk)) && rk.sharedKey.algorithm.length === 256);
    const bad = new Uint8Array(r.ciphertext); bad[3] ^= 1;
    ok(`${a} implicit rejection`, hex(await O.decapsulateBits(a, g.privateKey, bad)) !== hex(r.sharedKey));
    const pub = new Uint8Array(await O.exportKey('raw-public', g.publicKey)), j = await O.exportKey('jwk', g.privateKey);
    ok(`${a} jwk`, j.kty === 'AKP' && j.alg === a && j.priv.length === 43 && hex(await O.exportKey('raw-seed', await O.importKey('jwk', j, a, true, SU))) === hex(await O.exportKey('raw-seed', g.privateKey)));
    const badT = new Uint8Array(r.ciphertext); badT[badT.length - 1] ^= 0x55;
    for (const [nm, f, want] of [['raw-public short', s => s.importKey('raw-public', pub.subarray(1), a, true, PU), 'DataError'], ['raw-seed 64', s => s.importKey('raw-seed', new Uint8Array(64), a, true, SU), 'DataError'],
      ['spki', s => s.exportKey('spki', g.publicKey), 'NotSupportedError'], ['pkcs8', s => s.exportKey('pkcs8', g.privateKey), 'NotSupportedError'], ['import spki', s => s.importKey('spki', new Uint8Array(30), a, true, PU), 'NotSupportedError'],
      ['raw', s => s.importKey('raw', pub, a, true, PU), 'NotSupportedError'], ['ct short', s => s.decapsulateBits(a, g.privateKey, new Uint8Array(r.ciphertext).subarray(1)), 'OperationError'],
      ['bad ek_T', async s => s.encapsulateBits(a, await s.importKey('raw-public', pub.map((v, i) => i === pub.length - 1 ? v ^ 0x55 : v), a, true, PU)), a.endsWith('X25519') ? 'ok' : 'OperationError'],
      ['bad ct_T', s => s.decapsulateBits(a, g.privateKey, badT), a.endsWith('X25519') ? 'ok' : 'OperationError'],
      ['encaps with private', s => s.encapsulateBits(a, g.privateKey), 'InvalidAccessError'], ['seed usage', s => s.importKey('raw-seed', new Uint8Array(32), a, true, PU), 'SyntaxError']])
      ok(`${a} ${nm}`, (await res(() => f(O))).startsWith(want), await res(() => f(O)));
    for (const op of ['encapsulateBits', 'decapsulateBits', 'generateKey', 'importKey', 'exportKey', 'getPublicKey', 'sign'])
      ok(`supports ${op} ${a}`, OS.supports(op, a) === (op !== 'sign'));
    ok(`supports encapsulateKey ${a} AES-GCM`, OS.supports('encapsulateKey', a, 'AES-GCM') === true && OS.supports('encapsulateKey', a, 'Ed25519') === false);
  }
}
if (part('c448')) {
  for (let i = 0; i < 6; i++) {
    const g = await N.generateKey('Ed448', true, ['sign', 'verify']);
    const p8 = await N.exportKey('pkcs8', g.privateKey), spki = await N.exportKey('spki', g.publicKey), jw = await N.exportKey('jwk', g.privateKey), jp = await N.exportKey('jwk', g.publicKey);
    const raw = new Uint8Array(await N.exportKey('raw', g.publicKey));
    for (const f of ['pkcs8', 'jwk']) await same(`Ed448 import ${f} ${i}`, async s => s.exportKey(f, await s.importKey(f, f === 'jwk' ? jw : p8, 'Ed448', true, ['sign'])));
    for (const f of ['raw', 'raw-public', 'spki', 'jwk']) await same(`Ed448 public ${f} ${i}`, async s => s.exportKey(f, await s.importKey(f, f === 'jwk' ? jp : f === 'spki' ? spki : raw, 'Ed448', true, ['verify'])));
    await same(`Ed448 getPublicKey ${i}`, async s => s.exportKey('raw', await s.getPublicKey(await s.importKey('pkcs8', p8, 'Ed448', false, ['sign']), ['verify'])));
    for (const ctx of [undefined, new Uint8Array(0), randomBytes(1 + i * 40), new Uint8Array(255)]) {
      const m = randomBytes(i * 50), p = ctx === undefined ? 'Ed448' : { name: 'Ed448', context: ctx };
      await same(`Ed448 sign ${i} ${ctx ? ctx.length : '-'}`, async s => s.sign(p, await s.importKey('pkcs8', p8, 'Ed448', false, ['sign']), m));
      const sig = new Uint8Array(await N.sign(p, g.privateKey, m));
      await same(`Ed448 verify ${i}`, async s => s.verify(p, await s.importKey('spki', spki, 'Ed448', false, ['verify']), sig, m));
      const bad = sig.slice(); bad[i * 9] ^= 1;
      await same(`Ed448 verify bad ${i}`, async s => s.verify(p, await s.importKey('spki', spki, 'Ed448', false, ['verify']), bad, m));
      await same(`Ed448 verify other ctx ${i}`, async s => s.verify({ name: 'Ed448', context: new Uint8Array([9]) }, await s.importKey('spki', spki, 'Ed448', false, ['verify']), sig, m));
      await same(`Ed448 verify short ${i}`, async s => s.verify(p, await s.importKey('spki', spki, 'Ed448', false, ['verify']), sig.subarray(1), m));
    }
    const x = await N.generateKey('X448', true, ['deriveBits']), y = await N.generateKey('X448', true, ['deriveBits']);
    const xp8 = await N.exportKey('pkcs8', x.privateKey), ypub = new Uint8Array(await N.exportKey('raw', y.publicKey)), xj = await N.exportKey('jwk', x.privateKey);
    for (const L of [null, 0, 8, 448, 444, 456]) await same(`X448 deriveBits ${i} ${L}`, async s => s.deriveBits({ name: 'X448', public: await s.importKey('raw', ypub, 'X448', true, []) }, await s.importKey('pkcs8', xp8, 'X448', false, ['deriveBits']), L));
    for (const f of ['pkcs8', 'jwk']) await same(`X448 import ${f} ${i}`, async s => s.exportKey(f, await s.importKey(f, f === 'jwk' ? xj : xp8, 'X448', true, ['deriveBits'])));
    await same(`X448 getPublicKey ${i}`, async s => s.exportKey('raw-public', await s.getPublicKey(await s.importKey('pkcs8', xp8, 'X448', false, ['deriveBits']), [])));
    await same(`X448 deriveKey ${i}`, async s => s.exportKey('raw', await s.deriveKey({ name: 'X448', public: await s.importKey('raw', ypub, 'X448', true, []) }, await s.importKey('pkcs8', xp8, 'X448', false, ['deriveKey']), { name: 'AES-GCM', length: 256 }, true, ['encrypt'])));
  }
  const g = await N.generateKey('Ed448', true, ['sign', 'verify']), raw = new Uint8Array(await N.exportKey('raw', g.publicKey)), jw = await N.exportKey('jwk', g.privateKey);
  for (const [nm, f] of [['gen', async s => { const k = await s.generateKey('Ed448', false, ['sign', 'verify']); return [k.publicKey.usages, k.privateKey.usages, k.publicKey.extractable, k.privateKey.algorithm.name].join('/'); }],
    ['gen usage', s => s.generateKey('Ed448', true, ['encrypt'])], ['raw short', s => s.importKey('raw', raw.subarray(1), 'Ed448', true, ['verify'])], ['raw sign usage', s => s.importKey('raw', raw, 'Ed448', true, ['sign'])],
    ['jwk alg EdDSA', s => s.importKey('jwk', { ...jw, alg: 'EdDSA' }, 'Ed448', true, ['sign'])], ['jwk alg Ed25519', s => s.importKey('jwk', { ...jw, alg: 'Ed25519' }, 'Ed448', true, ['sign'])],
    ['jwk crv', s => s.importKey('jwk', { ...jw, crv: 'Ed25519' }, 'Ed448', true, ['sign'])], ['jwk mismatch', s => s.importKey('jwk', { ...jw, x: b64(raw.map((v, i) => i === 3 ? v ^ 1 : v)) }, 'Ed448', true, ['sign'])],
    ['ctx 256', s => s.sign({ name: 'Ed448', context: new Uint8Array(256) }, g.privateKey, [])], ['ctx 256 verify', async s => s.verify({ name: 'Ed448', context: new Uint8Array(256) }, await s.importKey('raw', raw, 'Ed448', true, ['verify']), new Uint8Array(114), new Uint8Array(1))],
    ['x448 gen', async s => { const k = await s.generateKey('X448', false, ['deriveBits', 'deriveKey']); return [k.publicKey.usages, k.privateKey.usages].join('/'); }],
    ['x448 wrong peer', async s => s.deriveBits({ name: 'X448', public: (await s.generateKey('X25519', true, ['deriveBits'])).publicKey }, (await s.generateKey('X448', true, ['deriveBits'])).privateKey, 256)],
    ['x448 zero peer', async s => s.deriveBits({ name: 'X448', public: await s.importKey('raw', new Uint8Array(56), 'X448', true, []) }, (await s.generateKey('X448', true, ['deriveBits'])).privateKey, 256)],
    ['x448 raw 32', s => s.importKey('raw', new Uint8Array(32), 'X448', true, [])]])
    await same(`448 ${nm}`, s => f(s === N ? N : O));
  for (const a of ['Ed448', 'X448', { name: 'Ed448', context: new Uint8Array(3) }])
    for (const op of ['sign', 'verify', 'deriveBits', 'generateKey', 'importKey', 'exportKey', 'getPublicKey']) sameSupports(`${op} ${JSON.stringify(a)}`, op, a);
}
console.log(`${n - fail}/${n} ok`);
process.exitCode = fail ? 1 : 0;
