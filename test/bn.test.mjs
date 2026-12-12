// The big-number module against BigInt: add, sub, mul, divmod, invmod, powmod on random numbers of 0 to 2048 bits.
// Needs Node.js 24 or newer as the reference. Run: node test/bn.test.mjs   (or: node test/run.mjs bn)
import { randomBytes } from 'node:crypto';
const bn = await import(new URL('../crypto/subtle/bn.js', import.meta.url).href);
const toB = a => BigInt('0x' + bn.toHex(a));
const fromB = x => bn.fromHex(x.toString(16));
const rnd = bits => { const n = Math.ceil(bits / 8); const b = randomBytes(n); return bn.fromBytes(b); };
let fail = 0, cases = 0;
const eq = (name, got, want, ctx) => { cases++; if (got !== want) { fail++; if (fail < 10) console.log('FAIL', name, ctx, got.toString(16), want.toString(16)); } };
const sizes = [0, 1, 8, 31, 32, 33, 63, 64, 65, 100, 255, 256, 257, 521, 1024, 2048];
for (let it = 0; it < 300; it++) {
  const sa = sizes[it % sizes.length], sb = sizes[(it * 7 + 3) % sizes.length];
  const a = rnd(sa), b = rnd(sb), A = toB(a), Bv = toB(b);
  eq('roundtrip', toB(fromB(A)), A);
  eq('bytesBE', toB(bn.fromBytes(bn.toBytes(a, 300))), A);
  eq('bytesLE', toB(bn.fromBytes(bn.toBytes(a, 300, true), true)), A);
  eq('add', toB(bn.add(a, b)), A + Bv);
  eq('mul', toB(bn.mul(a, b)), A * Bv);
  if (A >= Bv) eq('sub', toB(bn.sub(a, b)), A - Bv);
  const s = it % 97; eq('shl', toB(bn.shl(a, s)), A << BigInt(s)); eq('shr', toB(bn.shr(a, s)), A >> BigInt(s));
  eq('cmp', bn.cmp(a, b), A < Bv ? -1 : A > Bv ? 1 : 0);
  eq('bitLength', bn.bitLength(a), A === 0n ? 0 : A.toString(2).length);
  if (Bv) { const [q, r] = bn.divmod(a, b); eq('div', toB(q), A / Bv); eq('mod', toB(r), A % Bv); }
  const k = 1 + (it * 7919) % 2097151; eq('modInt', bn.modInt(a, k), Number(A % BigInt(k)));
  // modular: m from a, b
  let m = toB(rnd(sizes[(it * 5 + 1) % sizes.length] || 8)) | 1n; if (it & 1) m += 1n; if (m < 2n) m = 2n;
  const M = fromB(m), x = fromB(A % m), y = fromB(Bv % m), X = A % m, Y = Bv % m;
  eq('addmod', toB(bn.addmod(x, y, M)), (X + Y) % m);
  eq('submod', toB(bn.submod(x, y, M)), ((X - Y) % m + m) % m);
  eq('mulmod', toB(bn.mulmod(x, y, M)), X * Y % m);
  const e = toB(rnd(sizes[it % 12])), E = fromB(e);
  let p = 1n, base = X, ee = e; while (ee) { if (ee & 1n) p = p * base % m; base = base * base % m; ee >>= 1n; }
  eq('powmod', toB(bn.powmod(x, E, M)), p % m, m % 2n ? 'odd' : 'even');
  const g = (u, v) => { while (v) [u, v] = [v, u % v]; return u; };
  eq('gcd', toB(bn.gcd(a, b)), g(A, Bv));
  const inv = bn.invmod(x, M);
  if (g(X, m) === 1n) eq('invmod', toB(inv) * X % m, 1n % m); else eq('invmod-null', inv, null);
}
// edge
eq('zero bytes', bn.toBytes(bn.ZERO).length, 0);
eq('fromInt', toB(bn.fromInt(2 ** 53 - 1)), 2n ** 53n - 1n);
try { bn.sub(bn.ONE, bn.fromInt(2)); fail++; } catch (e) { cases++; }
try { bn.toBytes(bn.fromInt(256), 1); fail++; } catch (e) { cases++; }
// RSA-2048-sized timing
const m2048 = fromB(toB(rnd(2048)) | 1n | (1n << 2047n)); const t0 = performance.now();
const r = bn.powmod(rnd(2047), rnd(2048), m2048); console.log('powmod 2048/2048 ms:', (performance.now() - t0).toFixed(1));
console.log(fail ? `FAILED ${fail}/${cases}` : `OK ${cases} checks`);
process.exitCode = fail ? 1 : 0;
