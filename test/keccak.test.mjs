// The Keccak module directly: SHA-3, SHAKE, cSHAKE, TurboSHAKE and KangarooTwelve against node:crypto and the
// test vectors of RFC 9861.
// Needs Node.js 24 or newer as the reference. Run: node test/keccak.test.mjs   (or: node test/run.mjs keccak)
import nc from 'node:crypto';
const K = await import(new URL('../crypto/subtle/keccak.js', import.meta.url));
const hex = b => Buffer.from(b).toString('hex');
let ok = 0, bad = 0;
const eq = (n, a, b) => { if (a === b) ok++; else { bad++; if (bad < 10) console.log('FAIL', n, a, b); } };
for (const len of [0, 1, 71, 72, 73, 135, 136, 137, 167, 168, 169, 500, 3000]) {
  const m = nc.randomBytes(len);
  for (const b of [256, 384, 512]) eq('sha3-' + b + ' ' + len, hex(K.sha3(b, m)), nc.createHash('sha3-' + b).update(m).digest('hex'));
  for (const b of [128, 256]) for (const n of [1, 32, 200, 500]) eq('shake' + b, hex(K.shake(b, m, n)), nc.createHash('shake' + b, { outputLength: n }).update(m).digest('hex'));
  for (const b of [128, 256]) eq('cshake-empty' + b, hex(K.cshake(b, m, 77)), hex(await crypto.subtle.digest({ name: 'cSHAKE' + b, outputLength: 8 * 77 }, m)));
}
// RFC 9861 test vectors
const ptn = n => { const r = new Uint8Array(n); for (let i = 0; i < n; i++) r[i] = i % 251; return r; };
eq('TS128 empty', hex(K.turboshake(128, new Uint8Array(0), 0x1f, 32)), '1e415f1c5983aff2169217277d17bb538cd945a397ddec541f1ce41af2c1b74c');
eq('TS256 empty', hex(K.turboshake(256, new Uint8Array(0), 0x1f, 64)), '367a329dafea871c7802ec67f905ae13c57695dc2c6663c61035f59a18f8e7db11edc0e12e91ea60eb6b32df06dd7f002fbafabb6e13ec1cc20d995547600db0');
eq('KT128 empty', hex(K.kt(128, new Uint8Array(0), new Uint8Array(0), 32)), '1ac2d450fc3b4205d19da7bfca1b37513c0803577ac7167f06fe2ce1f0ef39e5');
eq('KT256 empty', hex(K.kt(256, new Uint8Array(0), new Uint8Array(0), 64)), 'b23d2e9cea9f4904e02bec06817fc10ce38ce8e93ef4c89e6537076af8646404e3e8b68107b8833a5d30490aa33482353fd4adc7148ecb782855003aaebde4a9');
eq('cSHAKE128 SP800-185 #1', hex(K.cshake(128, Uint8Array.from([0,1,2,3]), 32, new Uint8Array(0), Uint8Array.from(Buffer.from('Email Signature')))), 'c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5');
eq('KT128 ptn(17^3)', hex(K.kt(128, ptn(4913), new Uint8Array(0), 32)), 'cb552e2ec77d9910701d578b457ddf772c12e322e4ee7fe417f92c758f0d59d0');
eq('KT128 ptn(17^4)', hex(K.kt(128, ptn(83521), new Uint8Array(0), 32)), '8701045e22205345ff4dda05555cbb5c3af1a771c2b89baef37db43d9998b9fe');
eq('TS128 ptn(17)', hex(K.turboshake(128, ptn(17), 0x1f, 32)), '9c97d036a3bac819db70ede0ca554ec6e4c2a1a4ffbfd9ec269ca6a111161233');
console.log(ok, 'ok', bad, 'bad');
process.exitCode = bad ? 1 : 0;
