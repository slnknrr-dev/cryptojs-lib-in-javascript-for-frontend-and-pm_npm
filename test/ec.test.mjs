// ECDSA, ECDH (P-256, P-384, P-521), Ed25519 and X25519 against the native crypto.subtle: keys in every
// format byte for byte, cross signatures and shared secrets, invalid points, error names.
// Needs Node.js 24 or newer as the reference. Run: node test/ec.test.mjs   (or: node test/run.mjs ec)
import { randomBytes } from 'node:crypto';
const { crypto } = await import(new URL('../index.js', import.meta.url).href);
const O = crypto.subtle, N = globalThis.crypto.subtle;
const hex = b => Buffer.from(b).toString('hex');
let fail = 0, n = 0;
const ok = (name, c, x = '') => { n++; if (!c) { fail++; if (fail < 25) console.log('FAIL', name, x); } };
const res = async f => { try { const r = await f(); return r instanceof ArrayBuffer ? 'ok:' + (r.byteLength > 70 ? 'len' + r.byteLength : hex(r)) : typeof r === 'boolean' ? 'ok:' + r : r && r.algorithm ? 'ok:' + JSON.stringify(r.algorithm) + r.type + r.usages : r && r.publicKey ? 'ok:pair' + r.publicKey.usages + '|' + r.privateKey.usages : 'ok:' + JSON.stringify(r); } catch (e) { return e.name; } };
const same = async (name, f) => { const a = await res(() => f(N)), b = await res(() => f(O)); ok(name, a === b, `native=${a.slice(0, 120)} ours=${b.slice(0, 120)}`); };
const sortJ = j => JSON.stringify(Object.entries(j).filter(([k]) => k !== 'alg' || j.kty === 'OKP').sort());
const HS = ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'];

for (const crv of ['P-256', 'P-384', 'P-521']) {
  // ECDSA: native keys → ours; formats re-export byte-exact; signatures both ways
  const A = { name: 'ECDSA', namedCurve: crv };
  const nk = await N.generateKey(A, true, ['sign', 'verify']);
  const spki = await N.exportKey('spki', nk.publicKey), pkcs8 = await N.exportKey('pkcs8', nk.privateKey), raw = await N.exportKey('raw', nk.publicKey);
  const jpub = await N.exportKey('jwk', nk.publicKey), jpriv = await N.exportKey('jwk', nk.privateKey);
  const opub = await O.importKey('spki', spki, A, true, ['verify']), opriv = await O.importKey('pkcs8', pkcs8, A, true, ['sign']);
  ok(crv + ' spki re-export', hex(await O.exportKey('spki', opub)) === hex(spki));
  ok(crv + ' pkcs8 re-export', hex(await O.exportKey('pkcs8', opriv)) === hex(pkcs8));
  ok(crv + ' raw re-export', hex(await O.exportKey('raw', await O.importKey('raw', raw, A, true, ['verify']))) === hex(raw));
  ok(crv + ' jwk pub', sortJ(await O.exportKey('jwk', await O.importKey('jwk', jpub, A, true, ['verify']))) === sortJ(jpub));
  ok(crv + ' jwk priv', sortJ(await O.exportKey('jwk', await O.importKey('jwk', jpriv, A, true, ['sign']))) === sortJ(jpriv));
  ok(crv + ' pkcs8 → jwk = native jwk', sortJ(await O.exportKey('jwk', opriv)) === sortJ(jpriv));
  const rb = new Uint8Array(raw), comp = new Uint8Array(rb.subarray(0, 1 + (rb.length - 1) / 2)); comp[0] = 2 + (rb[rb.length - 1] & 1);
  ok(crv + ' compressed import', hex(await O.exportKey('raw', await O.importKey('raw', comp, A, true, ['verify']))) === hex(raw));
  for (const h of HS) for (const dl of [0, 1, 100]) {
    const d = randomBytes(dl), p = { name: 'ECDSA', hash: h };
    const os = await O.sign(p, opriv, d), ns = await N.sign(p, nk.privateKey, d);
    ok(`${crv} ${h} N verifies ours ${dl}`, await N.verify(p, nk.publicKey, os, d) === true);
    ok(`${crv} ${h} O verifies native ${dl}`, await O.verify(p, opub, ns, d) === true);
    const bad = new Uint8Array(ns); bad[3] ^= 1;
    ok(`${crv} ${h} tampered ${dl}`, await O.verify(p, opub, bad, d) === false);
    if (dl === 1) ok(`${crv} ${h} deterministic`, hex(os) === hex(await O.sign(p, opriv, d)));
  }
  // ECDSA: our generation → native
  const ok2 = await O.generateKey(A, true, ['sign', 'verify']);
  const np = await N.importKey('spki', await O.exportKey('spki', ok2.publicKey), A, true, ['verify']);
  const nsk = await N.importKey('pkcs8', await O.exportKey('pkcs8', ok2.privateKey), A, true, ['sign']);
  const d = randomBytes(33);
  ok(crv + ' our key: native verifies', await N.verify({ name: 'ECDSA', hash: 'SHA-256' }, np, await O.sign({ name: 'ECDSA', hash: 'SHA-256' }, ok2.privateKey, d), d));
  ok(crv + ' our key: we verify native sig', await O.verify({ name: 'ECDSA', hash: 'SHA-256' }, ok2.publicKey, await N.sign({ name: 'ECDSA', hash: 'SHA-256' }, nsk, d), d));
  // ECDH: native ↔ ours, same secret
  const H = { name: 'ECDH', namedCurve: crv };
  const na = await N.generateKey(H, true, ['deriveBits', 'deriveKey']), ob = await O.generateKey(H, true, ['deriveBits', 'deriveKey']);
  const obPubN = await N.importKey('raw', await O.exportKey('raw', ob.publicKey), H, true, []);
  const naPubO = await O.importKey('spki', await N.exportKey('spki', na.publicKey), H, true, []);
  const s1 = await N.deriveBits({ name: 'ECDH', public: obPubN }, na.privateKey, null);
  const s2 = await O.deriveBits({ name: 'ECDH', public: naPubO }, ob.privateKey, null);
  ok(crv + ' ECDH shared', hex(s1) === hex(s2) && s1.byteLength === (crv === 'P-521' ? 66 : crv === 'P-384' ? 48 : 32));
  ok(crv + ' ECDH 13 bits', hex(await N.deriveBits({ name: 'ECDH', public: obPubN }, na.privateKey, 13)) === hex(await O.deriveBits({ name: 'ECDH', public: naPubO }, ob.privateKey, 13)));
  const naPrivO = await O.importKey('pkcs8', await N.exportKey('pkcs8', na.privateKey), H, true, ['deriveBits']);
  ok(crv + ' ECDH pkcs8 re-export', hex(await O.exportKey('pkcs8', naPrivO)) === hex(await N.exportKey('pkcs8', na.privateKey)));
  const dk = await O.deriveKey({ name: 'ECDH', public: naPubO }, ob.privateKey, { name: 'AES-GCM', length: 256 }, true, ['encrypt']);
  const dkn = await N.deriveKey({ name: 'ECDH', public: obPubN }, na.privateKey, { name: 'AES-GCM', length: 256 }, true, ['encrypt']);
  ok(crv + ' ECDH deriveKey AES', hex(await O.exportKey('raw', dk)) === hex(await N.exportKey('raw', dkn)));
}
// Ed25519
{ const nk = await N.generateKey('Ed25519', true, ['sign', 'verify']);
  const spki = await N.exportKey('spki', nk.publicKey), pkcs8 = await N.exportKey('pkcs8', nk.privateKey), jpriv = await N.exportKey('jwk', nk.privateKey), jpub = await N.exportKey('jwk', nk.publicKey);
  const opub = await O.importKey('spki', spki, 'Ed25519', true, ['verify']), opriv = await O.importKey('pkcs8', pkcs8, 'Ed25519', true, ['sign']);
  ok('Ed spki re-export', hex(await O.exportKey('spki', opub)) === hex(spki));
  ok('Ed pkcs8 re-export', hex(await O.exportKey('pkcs8', opriv)) === hex(pkcs8));
  ok('Ed pkcs8 → public derived', sortJ(await O.exportKey('jwk', opriv)) === sortJ(jpriv), JSON.stringify([await O.exportKey('jwk', opriv), jpriv]));
  ok('Ed jwk pub', sortJ(await O.exportKey('jwk', await O.importKey('jwk', jpub, 'Ed25519', true, ['verify']))) === sortJ(jpub));
  for (const dl of [0, 1, 64, 1000]) {
    const d = randomBytes(dl);
    const os = await O.sign('Ed25519', opriv, d), ns = await N.sign('Ed25519', nk.privateKey, d);
    ok('Ed sig equal ' + dl, hex(os) === hex(ns));
    ok('Ed O verifies ' + dl, await O.verify('Ed25519', opub, ns, d) === true);
    const bad = new Uint8Array(ns); bad[40] ^= 1;
    ok('Ed tampered ' + dl, await O.verify('Ed25519', opub, bad, d) === false);
  }
  const mine = await O.generateKey('Ed25519', true, ['sign', 'verify']);
  const np = await N.importKey('raw', await O.exportKey('raw', mine.publicKey), 'Ed25519', true, ['verify']);
  const d = randomBytes(20);
  ok('Ed our key: native verifies', await N.verify('Ed25519', np, await O.sign('Ed25519', mine.privateKey, d), d));
  // RFC 8032 test 1
  const sk = Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex');
  const kj = await O.importKey('pkcs8', Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), sk]), 'Ed25519', true, ['sign']);
  ok('Ed RFC 8032 test 1', hex(await O.sign('Ed25519', kj, new Uint8Array(0))) === 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b');
}
// X25519
{ const na = await N.generateKey('X25519', true, ['deriveBits']), ob = await O.generateKey('X25519', true, ['deriveBits']);
  const s1 = await N.deriveBits({ name: 'X25519', public: await N.importKey('raw', await O.exportKey('raw', ob.publicKey), 'X25519', true, []) }, na.privateKey, null);
  const s2 = await O.deriveBits({ name: 'X25519', public: await O.importKey('spki', await N.exportKey('spki', na.publicKey), 'X25519', true, []) }, ob.privateKey, null);
  ok('X25519 shared', hex(s1) === hex(s2));
  const pk = await N.exportKey('pkcs8', na.privateKey), op = await O.importKey('pkcs8', pk, 'X25519', true, ['deriveBits']);
  ok('X25519 pkcs8 re-export', hex(await O.exportKey('pkcs8', op)) === hex(pk));
  ok('X25519 jwk priv', sortJ(await O.exportKey('jwk', op)) === sortJ(await N.exportKey('jwk', na.privateKey)));
  // RFC 7748 6.1
  const a = Buffer.from('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a', 'hex'), bp = Buffer.from('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f', 'hex');
  const ak = await O.importKey('pkcs8', Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), a]), 'X25519', true, ['deriveBits']);
  ok('X25519 RFC 7748 public', hex(await O.exportKey('jwk', ak).then(j => Buffer.from(j.x, 'base64url'))) === '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a');
  ok('X25519 RFC 7748 shared', hex(await O.deriveBits({ name: 'X25519', public: await O.importKey('raw', bp, 'X25519', true, []) }, ak, 256)) === '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742'); }
// errors
const z = x => new Uint8Array(x);
const ES = await N.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const esSpki = await N.exportKey('spki', ES.publicKey), esPk = await N.exportKey('pkcs8', ES.privateKey), esRaw = new Uint8Array(await N.exportKey('raw', ES.publicKey)), esJ = await N.exportKey('jwk', ES.privateKey);
const EA = { name: 'ECDSA', namedCurve: 'P-256' };
await same('gen ecdh usages', s => s.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']));
await same('gen P-192', s => s.generateKey({ name: 'ECDSA', namedCurve: 'P-192' }, true, ['sign']));
await same('gen no curve', s => s.generateKey({ name: 'ECDSA' }, true, ['sign']));
await same('gen x25519 deriveKey', s => s.generateKey('X25519', true, ['deriveKey']));
await same('gen ed encrypt', s => s.generateKey('Ed25519', true, ['encrypt']));
await same('gen ecdsa verify only', s => s.generateKey(EA, true, ['verify']));
await same('import raw wrong curve', s => s.importKey('raw', esRaw, { name: 'ECDSA', namedCurve: 'P-384' }, true, ['verify']));
await same('import raw off-curve', s => s.importKey('raw', esRaw.map((b, i) => i === 64 ? b ^ 1 : b), EA, true, ['verify']));
await same('import raw sign usage', s => s.importKey('raw', esRaw, EA, true, ['sign']));
await same('import ecdh raw usage', s => s.importKey('raw', esRaw, { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']));
await same('import ecdh raw none', s => s.importKey('raw', esRaw, { name: 'ECDH', namedCurve: 'P-256' }, true, []));
await same('import spki wrong curve', s => s.importKey('spki', esSpki, { name: 'ECDSA', namedCurve: 'P-384' }, true, ['verify']));
await same('import spki as ecdh', s => s.importKey('spki', esSpki, { name: 'ECDH', namedCurve: 'P-256' }, true, []));
await same('import pkcs8 wrong curve', s => s.importKey('pkcs8', esPk, { name: 'ECDSA', namedCurve: 'P-521' }, true, ['sign']));
await same('import pkcs8 empty usages', s => s.importKey('pkcs8', esPk, EA, true, []));
await same('import spki rsa', async s => s.importKey('spki', await N.exportKey('spki', (await N.generateKey({ name: 'RSA-PSS', modulusLength: 1024, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-256' }, true, ['sign'])).publicKey), EA, true, ['verify']));
await same('jwk alg ES384', s => s.importKey('jwk', { ...esJ, alg: 'ES384' }, EA, true, ['sign']));
await same('jwk crv mismatch', s => s.importKey('jwk', esJ, { name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign']));
await same('jwk ecdh alg ignored', s => s.importKey('jwk', { ...esJ, alg: 'ES256', key_ops: undefined }, { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']));
await same('jwk d mismatch', async s => s.importKey('jwk', { ...esJ, d: (await N.exportKey('jwk', (await N.generateKey(EA, true, ['sign'])).privateKey)).d }, EA, true, ['sign']));
await same('jwk no y', s => s.importKey('jwk', { ...esJ, y: undefined }, EA, true, ['sign']));
await same('jwk use enc', s => s.importKey('jwk', { ...esJ, use: 'enc' }, EA, true, ['sign']));
await same('ed jwk EdDSA', async s => s.importKey('jwk', { ...(await N.exportKey('jwk', (await N.generateKey('Ed25519', true, ['verify'])).publicKey)), alg: 'EdDSA' }, 'Ed25519', true, ['verify']));
await same('ed jwk bad alg', async s => s.importKey('jwk', { ...(await N.exportKey('jwk', (await N.generateKey('Ed25519', true, ['verify'])).publicKey)), alg: 'ES256' }, 'Ed25519', true, ['verify']));
await same('ed raw 31', s => s.importKey('raw', z(31), 'Ed25519', true, ['verify']));
await same('ed raw zero', s => s.importKey('raw', z(32), 'Ed25519', true, ['verify']));
await same('x raw zero', s => s.importKey('raw', z(32), 'X25519', true, []));
await same('ed spki as x25519', async s => s.importKey('spki', await N.exportKey('spki', (await N.generateKey('Ed25519', true, ['verify'])).publicKey), 'X25519', true, []));
await same('ecdsa verify wrong len', async s => s.verify({ name: 'ECDSA', hash: 'SHA-256' }, await s.importKey('spki', esSpki, EA, true, ['verify']), z(63), z(1)));
await same('ecdsa verify zeros', async s => s.verify({ name: 'ECDSA', hash: 'SHA-256' }, await s.importKey('spki', esSpki, EA, true, ['verify']), z(64), z(1)));
await same('ecdsa sign w/ public', async s => s.sign({ name: 'ECDSA', hash: 'SHA-256' }, await s.importKey('spki', esSpki, EA, true, ['verify']), z(1)));
await same('ecdsa no hash', async s => s.sign({ name: 'ECDSA' }, await s.importKey('pkcs8', esPk, EA, true, ['sign']), z(1)));
const pair = async (s, c) => s.generateKey({ name: 'ECDH', namedCurve: c }, true, ['deriveBits']);
const dh = async (s, fn) => { const a = await pair(s, 'P-384'), b = await pair(s, 'P-384'), c = await pair(s, 'P-256'), e = await s.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign']); return fn(a, b, c, e); };
await same('ecdh 385', s => dh(s, (a, b) => s.deriveBits({ name: 'ECDH', public: b.publicKey }, a.privateKey, 385)));
await same('ecdh curve mismatch', s => dh(s, (a, b, c) => s.deriveBits({ name: 'ECDH', public: c.publicKey }, a.privateKey, 128)));
await same('ecdh public is private', s => dh(s, (a, b) => s.deriveBits({ name: 'ECDH', public: b.privateKey }, a.privateKey, 128)));
await same('ecdh public is ecdsa', s => dh(s, (a, b, c, e) => s.deriveBits({ name: 'ECDH', public: e.publicKey }, a.privateKey, 128)));
await same('ecdh base is public', s => dh(s, (a, b) => s.deriveBits({ name: 'ECDH', public: b.publicKey }, b.publicKey, 128)));
await same('ecdh public missing', s => dh(s, (a) => s.deriveBits({ name: 'ECDH' }, a.privateKey, 128)));
await same('x25519 zero public', async s => s.deriveBits({ name: 'X25519', public: await s.importKey('raw', z(32), 'X25519', true, []) }, (await s.generateKey('X25519', true, ['deriveBits'])).privateKey, 256));
await same('x25519 vs ecdh public', async s => s.deriveBits({ name: 'X25519', public: (await pair(s, 'P-256')).publicKey }, (await s.generateKey('X25519', true, ['deriveBits'])).privateKey, 128));
await same('ed verify 63', async s => s.verify('Ed25519', (await s.generateKey('Ed25519', true, ['verify'])).publicKey, z(63), z(3)));
// spec where Node differs
ok('raw export of private → InvalidAccessError (spec)', await res(async () => O.exportKey('raw', (await O.generateKey(EA, true, ['sign'])).privateKey)) === 'InvalidAccessError');
ok('spki export of private → InvalidAccessError (spec)', await res(async () => O.exportKey('spki', (await O.generateKey('Ed25519', true, ['sign'])).privateKey)) === 'InvalidAccessError');
// speed
const sk = (await O.generateKey(EA, true, ['sign'])).privateKey, edk = (await O.generateKey('Ed25519', true, ['sign'])).privateKey;
for (const [nm, f] of [['ECDSA P-256 sign', () => O.sign({ name: 'ECDSA', hash: 'SHA-256' }, sk, z(10))], ['Ed25519 sign', () => O.sign('Ed25519', edk, z(10))], ['P-521 keygen', () => O.generateKey({ name: 'ECDSA', namedCurve: 'P-521' }, true, ['sign'])]]) {
  await f(); const t = performance.now(); for (let i = 0; i < 5; i++) await f(); console.log(nm, ((performance.now() - t) / 5).toFixed(1), 'ms');
}
console.log(fail ? `FAILED ${fail}/${n}` : `OK ${n} checks`);
process.exitCode = fail ? 1 : 0;
