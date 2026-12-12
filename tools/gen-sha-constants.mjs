// The round constants and initial values of SHA-256, SHA-384 and SHA-512 (FIPS 180-4, 4.2.2, 4.2.3, 5.3),
// computed from their definition: the fractional parts of the cube and square roots of the first primes.
// Paste the output into crypto/subtle/sha-256.js and sha-512.js. Run: node tools/gen-sha-constants.mjs
const primes = []; for (let n = 2; primes.length < 80; n++) if (primes.every(p => n % p)) primes.push(n);
const iroot = (x, k) => { let lo = 0n, hi = 1n; while (hi ** k <= x) hi <<= 1n; while (lo < hi - 1n) { const m = (lo + hi) >> 1n; if (m ** k <= x) lo = m; else hi = m; } return lo; };
const frac64 = (p, k) => iroot(BigInt(p) << (64n * BigInt(k)), BigInt(k)) & ((1n << 64n) - 1n);
const h8 = x => '0x' + x.toString(16).padStart(8, '0');
const pairs = xs => xs.map(x => h8(x >> 32n) + ', ' + h8(x & 0xffffffffn));
const K512 = primes.map(p => frac64(p, 3));
const IV512 = primes.slice(0, 8).map(p => frac64(p, 2));
const IV384 = primes.slice(8, 16).map(p => frac64(p, 2));
const chunk = (a, n) => { const r = []; for (let i = 0; i < a.length; i += n) r.push('\t' + a.slice(i, i + n).join(', ') + ','); return r.join('\n'); };
console.log('// check K512[0]', K512[0].toString(16), 'IV384[0]', IV384[0].toString(16));
console.log('K256:\n' + chunk(K512.slice(0, 64).map(x => h8(x >> 32n)), 8));
console.log('IV256:\n' + chunk(IV512.map(x => h8(x >> 32n)), 8));
console.log('K512:\n' + chunk(pairs(K512), 4));
console.log('IV512:\n' + chunk(pairs(IV512), 4));
console.log('IV384:\n' + chunk(pairs(IV384), 4));
