// SHA-1, SHA-256, SHA-384, SHA-512 against node:crypto for every input length 0..300 (all block and padding
// boundaries) and a few large ones; subtle.digest against the native one; the speed per MiB.
// Needs Node.js 24 or newer as the reference. Run: node test/sha2.test.mjs   (or: node test/run.mjs sha2)
import { createHash, randomBytes } from 'node:crypto';
const { crypto } = await import(new URL('../index.js', import.meta.url).href);
const mods = {
  'SHA-1': (await import(new URL('../crypto/subtle/sha-1.js', import.meta.url).href)).sha1,
  'SHA-256': (await import(new URL('../crypto/subtle/sha-256.js', import.meta.url).href)).sha256,
  'SHA-384': (await import(new URL('../crypto/subtle/sha-512.js', import.meta.url).href)).sha384,
  'SHA-512': (await import(new URL('../crypto/subtle/sha-512.js', import.meta.url).href)).sha512,
};
const node = { 'SHA-1': 'sha1', 'SHA-256': 'sha256', 'SHA-384': 'sha384', 'SHA-512': 'sha512' };
const hex = b => Buffer.from(b).toString('hex');
let fail = 0, n = 0;
const ok = (name, c) => { n++; if (!c) { fail++; if (fail < 10) console.log('FAIL', name); } };
// every length around block and padding boundaries, plus random sizes
const lens = []; for (let i = 0; i <= 300; i++) lens.push(i); lens.push(1000, 4095, 4096, 65536, 100003);
for (const alg of Object.keys(mods)) {
  for (const L of lens) {
    const d = randomBytes(L);
    ok(alg + ' len ' + L, hex(mods[alg](d)) === createHash(node[alg]).update(d).digest('hex'));
  }
  // subtle.digest: async ArrayBuffer, any-case name, array-like input
  const d = randomBytes(77);
  const r = await crypto.subtle.digest(alg.toLowerCase(), Array.from(d));
  ok(alg + ' subtle', r instanceof ArrayBuffer && hex(r) === createHash(node[alg]).update(d).digest('hex'));
  ok(alg + ' subtle vs native', hex(r) === hex(await globalThis.crypto.subtle.digest(alg, d)));
}
// known answer: 'abc'
ok('KAT sha256 abc', hex(mods['SHA-256'](Buffer.from('abc'))) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
// speed, 1 MiB
const big = randomBytes(1 << 20);
for (const alg of Object.keys(mods)) { mods[alg](big); const t = performance.now(); for (let i = 0; i < 5; i++) mods[alg](big); console.log(alg, (5 / ((performance.now() - t) / 1000)).toFixed(0), 'MiB/s'); }
console.log(fail ? `FAILED ${fail}/${n}` : `OK ${n} checks`);
process.exitCode = fail ? 1 : 0;
