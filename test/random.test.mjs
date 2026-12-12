// getRandomValues and randomUUID: sync, typed arrays and array-likes, the quota, the shared generator state,
// a chi-square check of the byte distribution.
// Needs Node.js 24 or newer as the reference. Run: node test/random.test.mjs   (or: node test/run.mjs random)
const { crypto } = await import(new URL('../index.js', import.meta.url).href);
const { lcg, seed } = await import(new URL('../crypto/lcg.js', import.meta.url).href);
let fail = 0, n = 0;
const ok = (name, cond) => { n++; if (!cond) { fail++; console.log('FAIL', name); } };
const throwsName = (name, f, want) => { try { f(); ok(name + ' (no throw)', false); } catch (e) { ok(name + ' got ' + e.name, e.name === want); } };

// LCG vs BigInt reference
const A = 0x5851F42D4C957F2Dn, C = 0x14057B7EF767814Fn, M = (1n << 64n) - 1n;
for (const [h, l] of [[0, 0], [0xffffffff, 0xffffffff], [0x12345678, 0x9abcdef0], [1, 0xfffffffe]]) {
  seed(h, l); let x = (BigInt(h) << 32n) | BigInt(l), good = true;
  for (let i = 0; i < 100000; i++) { x = (A * x + C) & M; if (lcg() !== Number(x >> 32n)) { good = false; break; } }
  ok('lcg vs BigInt ' + h + ',' + l, good);
}
// shared state under the registered symbol
const S = globalThis[Symbol.for('@slnknrr/webcryptoapi-impl.js/lcg')];
ok('state in globalThis', S && typeof S.hi === 'number' && typeof S.lo === 'number');
seed(1, 2); const a1 = lcg(); seed(1, 2); ok('reproducible', lcg() === a1);

// getRandomValues: integer typed arrays
for (const T of [Int8Array, Uint8Array, Uint8ClampedArray, Int16Array, Uint16Array, Int32Array, Uint32Array, BigInt64Array, BigUint64Array]) {
  const v = new T(1024); const r = crypto.getRandomValues(v);
  ok(T.name + ' returns same', r === v);
  ok(T.name + ' filled', new Uint8Array(v.buffer).some(x => x));
}
throwsName('Float32Array', () => crypto.getRandomValues(new Float32Array(4)), 'TypeMismatchError');
throwsName('Float64Array', () => crypto.getRandomValues(new Float64Array(4)), 'TypeMismatchError');
throwsName('DataView', () => crypto.getRandomValues(new DataView(new ArrayBuffer(4))), 'TypeMismatchError');
throwsName('quota', () => crypto.getRandomValues(new Uint8Array(65537)), 'QuotaExceededError');
throwsName('quota u32', () => crypto.getRandomValues(new Uint32Array(16385)), 'QuotaExceededError');
ok('65536 ok', crypto.getRandomValues(new Uint8Array(65536)).length === 65536);
ok('empty ok', crypto.getRandomValues(new Uint8Array(0)).length === 0);
throwsName('null', () => crypto.getRandomValues(null), 'TypeError');
throwsName('number', () => crypto.getRandomValues(5), 'TypeError');
// offset view: neighbours untouched, odd lengths filled
const buf = new Uint8Array(64); const sub = buf.subarray(5, 12); crypto.getRandomValues(sub);
ok('offset: before untouched', buf.slice(0, 5).every(x => !x) && buf.slice(12).every(x => !x));
ok('offset: filled', sub.some(x => x));
// array-like
const arr = new Array(10).fill(-1); ok('array returns same', crypto.getRandomValues(arr) === arr);
ok('array bytes', arr.every(x => Number.isInteger(x) && x >= 0 && x < 256));
const like = { length: 3 }; crypto.getRandomValues(like); ok('{length}', [0, 1, 2].every(i => like[i] >= 0 && like[i] < 256));
throwsName('array quota', () => crypto.getRandomValues({ length: 65537 }), 'QuotaExceededError');
// distribution: chi-square over 64 KiB x 16
const cnt = new Array(256).fill(0); for (let k = 0; k < 16; k++) for (const x of crypto.getRandomValues(new Uint8Array(65536))) cnt[x]++;
const exp = 16 * 65536 / 256; const chi = cnt.reduce((s, c) => s + (c - exp) ** 2 / exp, 0);
ok('chi-square bytes ' + chi.toFixed(1), chi > 180 && chi < 340);

// randomUUID
const re = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const set = new Set(); let allOk = true;
for (let i = 0; i < 20000; i++) { const u = crypto.randomUUID(); if (!re.test(u)) allOk = false; set.add(u); }
ok('uuid format', allOk); ok('uuid unique', set.size === 20000);
ok('uuid sync string', typeof crypto.randomUUID() === 'string');
console.log(fail ? `FAILED ${fail}/${n}` : `OK ${n} checks, chi=${chi.toFixed(1)}`, crypto.randomUUID());
process.exitCode = fail ? 1 : 0;
