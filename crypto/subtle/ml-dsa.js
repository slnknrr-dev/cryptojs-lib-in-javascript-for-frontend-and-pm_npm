// ML-DSA-44 / 65 / 87 (FIPS 204), pure mode with a context, hedged signing.
// Polynomials: Float64Array(256), coefficients mod q = 8380417 (products stay below 2^53).
import { error, KEY } from '../../index.js';
import { getRandomValues } from '../.getrandomvalues.js';
import { shake, sponge } from './keccak.js';
import { akpKeys } from './akp.js';

const Q = 8380417, N = 256, D = 13;

const SETS = {
	'ML-DSA-44': { k: 4, l: 4, eta: 2, tau: 39, beta: 78, gamma1: 1 << 17, gamma2: (Q - 1) / 88, omega: 80, lambda: 128, oid: '2.16.840.1.101.3.4.3.17' },
	'ML-DSA-65': { k: 6, l: 5, eta: 4, tau: 49, beta: 196, gamma1: 1 << 19, gamma2: (Q - 1) / 32, omega: 55, lambda: 192, oid: '2.16.840.1.101.3.4.3.18' },
	'ML-DSA-87': { k: 8, l: 7, eta: 2, tau: 60, beta: 120, gamma1: 1 << 19, gamma2: (Q - 1) / 32, omega: 75, lambda: 256, oid: '2.16.840.1.101.3.4.3.19' },
};
for (const name in SETS) {
	const P = SETS[name];
	P.etaBits = P.eta === 2 ? 3 : 4;
	P.zBits = P.gamma1 === 1 << 17 ? 18 : 20;
	P.w1Bits = P.gamma2 === (Q - 1) / 88 ? 6 : 4;
	P.pkLength = 32 + 320 * P.k;
	P.skLength = 128 + 32 * (P.k + P.l) * P.etaBits + 416 * P.k;
	P.sigLength = P.lambda / 4 + 32 * P.l * P.zBits + P.omega + P.k;
}

const ZETAS = new Float64Array(256);
{
	const rev = i => { let r = 0; for (let b = 0; b < 8; b++) r |= ((i >> b) & 1) << (7 - b); return r; };
	const pow = e => { let r = 1; for (let i = 0; i < e; i++) r = r * 1753 % Q; return r; };
	for (let i = 0; i < 256; i++) ZETAS[i] = pow(rev(i));
}

const mod = x => { x %= Q; return x < 0 ? x + Q : x; };
// centered representative of x mod q in (-(q-1)/2, (q-1)/2]
const centered = x => { x = mod(x); return x > (Q - 1) / 2 ? x - Q : x; };

// Algorithm 41, in place
function ntt(w) {
	let m = 0;
	for (let len = 128; len >= 1; len >>= 1) {
		for (let start = 0; start < N; start += 2 * len) {
			const z = ZETAS[++m];
			for (let j = start; j < start + len; j++) {
				const t = z * w[j + len] % Q;
				w[j + len] = mod(w[j] - t);
				w[j] = (w[j] + t) % Q;
			}
		}
	}
	return w;
}

// Algorithm 42, in place
function intt(w) {
	let m = 256;
	for (let len = 1; len < N; len <<= 1) {
		for (let start = 0; start < N; start += 2 * len) {
			const z = Q - ZETAS[--m];
			for (let j = start; j < start + len; j++) {
				const t = w[j];
				w[j] = (t + w[j + len]) % Q;
				w[j + len] = z * mod(t - w[j + len]) % Q;
			}
		}
	}
	for (let j = 0; j < N; j++) w[j] = w[j] * 8347681 % Q;
	return w;
}

const poly = () => new Float64Array(N);

function pointwise(a, b) {
	const r = poly();
	for (let i = 0; i < N; i++) r[i] = a[i] * b[i] % Q;
	return r;
}

function addTo(a, b) {
	for (let i = 0; i < N; i++) a[i] = (a[i] + b[i]) % Q;
	return a;
}

function subTo(a, b) {
	for (let i = 0; i < N; i++) a[i] = mod(a[i] - b[i]);
	return a;
}

// A ∘ v (NTT domain): k polynomials
function matVec(A, v) {
	return A.map(row => {
		const r = poly();
		for (let j = 0; j < row.length; j++) addTo(r, pointwise(row[j], v[j]));
		return r;
	});
}

function concat() {
	let n = 0;
	for (const a of arguments) n += a.length;
	const r = new Uint8Array(n);
	n = 0;
	for (const a of arguments) { r.set(a, n); n += a.length; }
	return r;
}

const H = (b, n) => shake(256, b, n);

// Algorithm 30: RejNTTPoly(rho || s || r)
function rejNTT(rho, s, r) {
	const x = sponge(168, 0x1f, 24).absorb(rho).absorb(Uint8Array.of(s, r)), a = poly();
	let n = 0;
	while (n < N) {
		const c = x.squeeze(168);
		for (let p = 0; p < 168 && n < N; p += 3) {
			const v = c[p] | c[p + 1] << 8 | (c[p + 2] & 127) << 16;
			if (v < Q) a[n++] = v;
		}
	}
	return a;
}

// Algorithm 31: RejBoundedPoly(rho' || r as 2 bytes)
function rejBounded(rho, r, eta) {
	const x = sponge(136, 0x1f, 24).absorb(rho).absorb(Uint8Array.of(r & 255, r >> 8)), a = poly();
	let n = 0;
	const take = z => {
		if (eta === 2) { if (z < 15) a[n++] = mod(2 - z % 5); }
		else if (z < 9) a[n++] = mod(4 - z);
	};
	while (n < N) {
		const c = x.squeeze(136);
		for (let p = 0; p < 136 && n < N; p++) {
			take(c[p] & 15);
			if (n < N) take(c[p] >> 4);
		}
	}
	return a;
}

function expandA(P, rho) {
	const A = [];
	for (let r = 0; r < P.k; r++) {
		A.push([]);
		for (let s = 0; s < P.l; s++) A[r].push(rejNTT(rho, s, r));
	}
	return A;
}

// bit packing: coefficients b - c (BitPack) or c (SimpleBitPack) in `bits` bits, little-endian
function pack(f, bits, b, out, o) {
	let acc = 0, n = 0;
	for (let i = 0; i < N; i++) {
		const v = b === null ? f[i] : b - centered(f[i]);
		acc += v * Math.pow(2, n);
		n += bits;
		while (n >= 8) { out[o++] = acc % 256; acc = Math.floor(acc / 256); n -= 8; }
	}
}

function unpack(src, o, bits, b) {
	const f = poly();
	let acc = 0, n = 0, p = o;
	const m = Math.pow(2, bits);
	for (let i = 0; i < N; i++) {
		while (n < bits) { acc += src[p++] * Math.pow(2, n); n += 8; }
		const v = acc % m;
		acc = Math.floor(acc / m);
		n -= bits;
		f[i] = b === null ? v : mod(b - v);
	}
	return f;
}

// Algorithm 29: SampleInBall
function sampleInBall(P, seed) {
	const x = sponge(136, 0x1f, 24).absorb(seed), c = poly(), s = x.squeeze(8);
	let buf = x.squeeze(136), p = 0;
	const next = () => { if (p === 136) { buf = x.squeeze(136); p = 0; } return buf[p++]; };
	for (let i = 256 - P.tau; i < 256; i++) {
		let j = next();
		while (j > i) j = next();
		c[i] = c[j];
		const bit = i + P.tau - 256;
		c[j] = (s[bit >> 3] >> (bit & 7)) & 1 ? Q - 1 : 1;
	}
	return c;
}

// Algorithm 35, 36: Power2Round, Decompose (on r in [0, q))
function power2round(r) {
	const r0 = ((r % 8192) + 8192 + 4095) % 8192 - 4095;
	return [(r - r0) / 8192, r0];
}

function decompose(P, r) {
	const g2 = 2 * P.gamma2;
	let r0 = r % g2;
	if (r0 > P.gamma2) r0 -= g2;
	if (r - r0 === Q - 1) return [0, r0 - 1];
	return [(r - r0) / g2, r0];
}

// Algorithms 39, 40
function useHint(P, h, r) {
	const m = (Q - 1) / (2 * P.gamma2), d = decompose(P, r);
	if (!h) return d[0];
	return d[1] > 0 ? (d[0] + 1) % m : (d[0] - 1 + m) % m;
}

function infNorm(f) {
	let m = 0;
	for (let i = 0; i < N; i++) { const v = Math.abs(centered(f[i])); if (v > m) m = v; }
	return m;
}

// Algorithm 6: KeyGen_internal(xi) → { pk, sk }
export function keyGen(P, xi) {
	const e = H(concat(xi, Uint8Array.of(P.k, P.l)), 128), rho = e.subarray(0, 32), rho2 = e.subarray(32, 96), K = e.subarray(96, 128);
	const A = expandA(P, rho), s1 = [], s2 = [];
	for (let r = 0; r < P.l; r++) s1.push(rejBounded(rho2, r, P.eta));
	for (let r = 0; r < P.k; r++) s2.push(rejBounded(rho2, r + P.l, P.eta));
	const t = matVec(A, s1.map(s => ntt(Float64Array.from(s)))).map((x, i) => addTo(intt(x), s2[i]));
	const pk = new Uint8Array(P.pkLength), t0 = [];
	pk.set(rho);
	for (let i = 0; i < P.k; i++) {
		const t1 = poly(), t0i = poly();
		for (let j = 0; j < N; j++) { const p = power2round(t[i][j]); t1[j] = p[0]; t0i[j] = mod(p[1]); }
		pack(t1, 10, null, pk, 32 + 320 * i);
		t0.push(t0i);
	}
	const tr = H(pk, 64), sk = new Uint8Array(P.skLength);
	sk.set(rho); sk.set(K, 32); sk.set(tr, 64);
	let o = 128;
	for (const s of s1.concat(s2)) { pack(s, P.etaBits, P.eta, sk, o); o += 32 * P.etaBits; }
	for (const t0i of t0) { pack(t0i, 13, 4096, sk, o); o += 416; }
	return { pk: pk, sk: sk };
}

function skDecode(P, sk) {
	const s1 = [], s2 = [], t0 = [];
	let o = 128;
	for (let i = 0; i < P.l; i++) { s1.push(unpack(sk, o, P.etaBits, P.eta)); o += 32 * P.etaBits; }
	for (let i = 0; i < P.k; i++) { s2.push(unpack(sk, o, P.etaBits, P.eta)); o += 32 * P.etaBits; }
	for (let i = 0; i < P.k; i++) { t0.push(unpack(sk, o, 13, 4096)); o += 416; }
	return { rho: sk.subarray(0, 32), K: sk.subarray(32, 64), tr: sk.subarray(64, 128), s1: s1, s2: s2, t0: t0 };
}

function w1Encode(P, w1) {
	const out = new Uint8Array(32 * P.k * P.w1Bits);
	for (let i = 0; i < P.k; i++) pack(w1[i], P.w1Bits, null, out, 32 * P.w1Bits * i);
	return out;
}

// Algorithm 7: Sign_internal(sk, M', rnd)
export function signInternal(P, sk, msg, rnd) {
	const s = skDecode(P, sk), A = expandA(P, s.rho);
	const s1 = s.s1.map(x => ntt(Float64Array.from(x))), s2 = s.s2.map(x => ntt(Float64Array.from(x))), t0 = s.t0.map(x => ntt(Float64Array.from(x)));
	const mu = H(concat(s.tr, msg), 64), rho2 = H(concat(s.K, rnd, mu), 64), ctLen = P.lambda / 4;
	for (let kappa = 0; ; kappa += P.l) {
		const y = [];
		for (let r = 0; r < P.l; r++) {
			const n = kappa + r;
			y.push(unpack(H(concat(rho2, Uint8Array.of(n & 255, n >> 8)), 32 * P.zBits), 0, P.zBits, P.gamma1));
		}
		const w = matVec(A, y.map(x => ntt(Float64Array.from(x)))).map(intt);
		const w1 = w.map(wi => wi.map(v => decompose(P, v)[0]));
		const ct = H(concat(mu, w1Encode(P, w1)), ctLen), c = ntt(sampleInBall(P, ct));
		const z = y.map((yi, i) => addTo(Float64Array.from(yi), intt(pointwise(c, s1[i]))));
		if (z.some(zi => infNorm(zi) >= P.gamma1 - P.beta)) continue;
		const wcs2 = w.map((wi, i) => subTo(Float64Array.from(wi), intt(pointwise(c, s2[i]))));
		if (wcs2.some(r => { for (let j = 0; j < N; j++) if (Math.abs(decompose(P, r[j])[1]) >= P.gamma2 - P.beta) return true; return false; })) continue;
		const ct0 = t0.map(ti => intt(pointwise(c, ti)));
		if (ct0.some(x => infNorm(x) >= P.gamma2)) continue;
		// h = MakeHint(-ct0, w - cs2 + ct0)
		const h = [];
		let ones = 0;
		for (let i = 0; i < P.k; i++) {
			const hi = new Uint8Array(N);
			for (let j = 0; j < N; j++) {
				const r = (wcs2[i][j] + ct0[i][j]) % Q, v = wcs2[i][j];
				if (decompose(P, r)[0] !== decompose(P, v)[0]) { hi[j] = 1; ones++; }
			}
			h.push(hi);
		}
		if (ones > P.omega) continue;
		const sig = new Uint8Array(P.sigLength);
		sig.set(ct);
		for (let i = 0; i < P.l; i++) pack(z[i], P.zBits, P.gamma1, sig, ctLen + 32 * P.zBits * i);
		let idx = 0;
		const hb = ctLen + 32 * P.l * P.zBits;
		for (let i = 0; i < P.k; i++) {
			for (let j = 0; j < N; j++) if (h[i][j]) sig[hb + idx++] = j;
			sig[hb + P.omega + i] = idx;
		}
		return sig;
	}
}

// Algorithm 8: Verify_internal(pk, M', sigma)
export function verifyInternal(P, pk, msg, sig) {
	if (pk.length !== P.pkLength || sig.length !== P.sigLength) return false;
	const ctLen = P.lambda / 4, hb = ctLen + 32 * P.l * P.zBits;
	// HintBitUnpack
	const h = [];
	let idx = 0;
	for (let i = 0; i < P.k; i++) {
		const hi = new Uint8Array(N), end = sig[hb + P.omega + i];
		if (end < idx || end > P.omega) return false;
		const first = idx;
		for (; idx < end; idx++) {
			if (idx > first && sig[hb + idx - 1] >= sig[hb + idx]) return false;
			hi[sig[hb + idx]] = 1;
		}
		h.push(hi);
	}
	for (let i = idx; i < P.omega; i++) if (sig[hb + i]) return false;
	const z = [];
	for (let i = 0; i < P.l; i++) z.push(unpack(sig, ctLen + 32 * P.zBits * i, P.zBits, P.gamma1));
	if (z.some(zi => infNorm(zi) >= P.gamma1 - P.beta)) return false;
	const rho = pk.subarray(0, 32), A = expandA(P, rho), tr = H(pk, 64), mu = H(concat(tr, msg), 64);
	const ct = sig.subarray(0, ctLen), c = ntt(sampleInBall(P, ct));
	const az = matVec(A, z.map(x => ntt(Float64Array.from(x))));
	const w1 = [];
	for (let i = 0; i < P.k; i++) {
		const t1 = unpack(pk, 32 + 320 * i, 10, null);
		for (let j = 0; j < N; j++) t1[j] = t1[j] * 8192 % Q;
		const w = intt(subTo(az[i], pointwise(c, ntt(t1))));
		w1.push(w.map((v, j) => useHint(P, h[i][j], v)));
	}
	const ct2 = H(concat(mu, w1Encode(P, w1)), ctLen);
	let diff = 0;
	for (let i = 0; i < ctLen; i++) diff |= ct[i] ^ ct2[i];
	return diff === 0;
}

// M' of the pure mode: 0 || |ctx| || ctx || M
function prefixed(ctx, data) {
	return concat(Uint8Array.of(0, ctx.length), ctx, data);
}

export function params(name) {
	return SETS[name];
}

// Web Crypto

const KEYS = {};
for (const name in SETS) {
	const P = SETS[name];
	KEYS[name] = akpKeys({
		name: name, oid: P.oid, use: 'sig', seeded: true, pub: ['verify'], priv: ['sign'],
		privateLength: 32, publicLength: P.pkLength,
		fromPrivate(xi) {
			const r = keyGen(P, xi);
			return { pub: r.pk, expanded: r.sk };
		},
	});
}

const keys = name => KEYS[name];

export function generateKey(alg, extractable, usages) { return keys(alg.name).generateKey(alg, extractable, usages); }
export function importKey(format, data, alg, extractable, usages) { return keys(alg.name).importKey(format, data, alg, extractable, usages); }
export function exportKey(format, key) { return keys(key.algorithm.name).exportKey(format, key); }
export function getPublicKey(key, usages) { return keys(key.algorithm.name).getPublicKey(key, usages); }

function context(alg) {
	const ctx = alg.context || new Uint8Array(0);
	if (ctx.length > 255) throw error('OperationError', alg.name + ': context must be at most 255 bytes');
	return ctx;
}

export function validate(op, alg) {
	if (op === 'sign' || op === 'verify') context(alg);
}

export function sign(alg, key, data) {
	const ctx = context(alg);
	if (key.type !== 'private') throw error('InvalidAccessError', alg.name + ': signing needs a private key');
	return signInternal(SETS[alg.name], key[KEY].expanded, prefixed(ctx, data), getRandomValues(new Uint8Array(32)));
}

export function verify(alg, key, signature, data) {
	const ctx = context(alg);
	if (key.type !== 'public') throw error('InvalidAccessError', alg.name + ': verifying needs a public key');
	return verifyInternal(SETS[alg.name], key[KEY].pub, prefixed(ctx, data), signature);
}
