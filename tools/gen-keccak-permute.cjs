// The Keccak-p[1600] permutation of crypto/subtle/keccak.js, unrolled on 50 local 32-bit variables
// (25 lanes as low and high halves). The output replaces the function permute() in that file.
// Run: node tools/gen-keccak-permute.cjs
const rot = [[0, 0, 0, 0, 0], [0, 0, 0, 0, 0], [0, 0, 0, 0, 0], [0, 0, 0, 0, 0], [0, 0, 0, 0, 0]];
{ let x = 1, y = 0; for (let t = 0; t < 24; t++) { rot[x][y] = ((t + 1) * (t + 2) / 2) % 64; const nx = y, ny = (2 * x + 3 * y) % 5; x = nx; y = ny; } }
const L = (x, y) => 'a' + x + y, B = (x, y) => 'b' + x + y;
const out = [];
const vars = [];
for (let y = 0; y < 5; y++) for (let x = 0; x < 5; x++) vars.push(`${L(x, y)}l = s[${2 * (x + 5 * y)}], ${L(x, y)}h = s[${2 * (x + 5 * y) + 1}]`);
out.push('export function permute(s, rounds) {');
for (let i = 0; i < vars.length; i += 5) out.push('\t' + (i ? '' : 'let ') + vars.slice(i, i + 5).join(', ') + (i + 5 < vars.length ? ',' : ';'));
out.push('\tfor (let round = 24 - rounds; round < 24; round++) {');
out.push('\t\t// theta');
for (let x = 0; x < 5; x++) out.push(`\t\tconst c${x}l = ${[0, 1, 2, 3, 4].map(y => L(x, y) + 'l').join(' ^ ')}, c${x}h = ${[0, 1, 2, 3, 4].map(y => L(x, y) + 'h').join(' ^ ')};`);
for (let x = 0; x < 5; x++) {
  const a = (x + 4) % 5, b = (x + 1) % 5;
  out.push(`\t\tconst d${x}l = c${a}l ^ (c${b}l << 1 | c${b}h >>> 31), d${x}h = c${a}h ^ (c${b}h << 1 | c${b}l >>> 31);`);
}
for (let y = 0; y < 5; y++) out.push('\t\t' + [0, 1, 2, 3, 4].map(x => `${L(x, y)}l ^= d${x}l; ${L(x, y)}h ^= d${x}h;`).join(' '));
out.push('\t\t// rho and pi: B[y][2x + 3y] = rot(A[x][y])');
for (let y = 0; y < 5; y++) for (let x = 0; x < 5; x++) {
  const r = rot[x][y], X = y, Y = (2 * x + 3 * y) % 5, a = L(x, y), b = B(X, Y);
  let lo, hi;
  if (r === 0) { lo = a + 'l'; hi = a + 'h'; }
  else if (r < 32) { lo = `${a}l << ${r} | ${a}h >>> ${32 - r}`; hi = `${a}h << ${r} | ${a}l >>> ${32 - r}`; }
  else if (r === 32) { lo = a + 'h'; hi = a + 'l'; }
  else { const q = r - 32; lo = `${a}h << ${q} | ${a}l >>> ${32 - q}`; hi = `${a}l << ${q} | ${a}h >>> ${32 - q}`; }
  out.push(`\t\tconst ${b}l = ${lo}, ${b}h = ${hi};`);
}
out.push('\t\t// chi');
for (let y = 0; y < 5; y++) for (let x = 0; x < 5; x++) {
  const b1 = B((x + 1) % 5, y), b2 = B((x + 2) % 5, y);
  out.push(`\t\t${L(x, y)}l = ${B(x, y)}l ^ (~${b1}l & ${b2}l); ${L(x, y)}h = ${B(x, y)}h ^ (~${b1}h & ${b2}h);`);
}
out.push('\t\t// iota');
out.push('\t\ta00l ^= RC[2 * round]; a00h ^= RC[2 * round + 1];');
out.push('\t}');
for (let y = 0; y < 5; y++) out.push('\t' + [0, 1, 2, 3, 4].map(x => `s[${2 * (x + 5 * y)}] = ${L(x, y)}l; s[${2 * (x + 5 * y) + 1}] = ${L(x, y)}h;`).join(' '));
out.push('}');
process.stdout.write(out.join('\n') + '\n');
