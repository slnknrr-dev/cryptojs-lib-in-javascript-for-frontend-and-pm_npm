// ML-KEM-512 / 768 / 1024 (FIPS 203). Polynomials: Int32Array(256) with coefficients mod q = 3329.
import { error, KEY } from '../../index.js';
import { getRandomValues } from '../.getrandomvalues.js';
import { sha3, shake, sponge } from './keccak.js';
import { akpKeys } from './akp.js';

const Q = 3329, N = 256;

const SETS = {
	'ML-KEM-512': { k: 2, eta1: 3, du: 10, dv: 4, oid: '2.16.840.1.101.3.4.4.1' },
	'ML-KEM-768': { k: 3, eta1: 2, du: 10, dv: 4, oid: '2.16.840.1.101.3.4.4.2' },
	'ML-KEM-1024': { k: 4, eta1: 2, du: 11, dv: 5, oid: '2.16.840.1.101.3.4.4.3' },
};

// zeta^BitRev7(i) and the gammas zeta^(2 BitRev7(i) + 1), zeta = 17
const ZETAS = new Int32Array(128), GAMMAS = new Int32Array(128);
{
	const pow = e => { let r = 1; for (let i = 0; i < e; i++) r = r * 17 % Q; return r; };
	const rev = i => { let r = 0; for (let b = 0; b < 7; b++) r |= ((i >> b) & 1) << (6 - b); return r; };
	for (let i = 0; i < 128; i++) { ZETAS[i] = pow(rev(i)); GAMMAS[i] = pow(2 * rev(i) + 1); }
}

const mod = x => { x %= Q; return x < 0 ? x + Q : x; };

// Algorithm 9, in place
function ntt(f) {
	let i = 1;
	for (let len = 128; len >= 2; len >>= 1) {
		for (let start = 0; start < N; start += 2 * len) {
			const z = ZETAS[i++];
			for (let j = start; j < start + len; j++) {
				const t = z * f[j + len] % Q;
				f[j + len] = mod(f[j] - t);
				f[j] = (f[j] + t) % Q;
			}
		}
	}
	return f;
}

// Algorithm 10, in place
function intt(f) {
	let i = 127;
	for (let len = 2; len <= 128; len <<= 1) {
		for (let start = 0; start < N; start += 2 * len) {
			const z = ZETAS[i--];
			for (let j = start; j < start + len; j++) {
				const t = f[j];
				f[j] = (t + f[j + len]) % Q;
				f[j + len] = z * mod(f[j + len] - t) % Q;
			}
		}
	}
	for (let j = 0; j < N; j++) f[j] = f[j] * 3303 % Q;
	return f;
}

// Algorithms 11, 12: product in the NTT domain, added to acc
function mulAdd(acc, f, g) {
	for (let i = 0; i < 128; i++) {
		const a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g[2 * i], b1 = g[2 * i + 1];
		acc[2 * i] = (acc[2 * i] + a0 * b0 % Q + a1 * b1 % Q * GAMMAS[i]) % Q;
		acc[2 * i + 1] = (acc[2 * i + 1] + a0 * b1 + a1 * b0) % Q;
	}
	return acc;
}

function add(f, g) {
	for (let i = 0; i < N; i++) f[i] = (f[i] + g[i]) % Q;
	return f;
}

// Algorithm 5 / 6: d-bit coefficients, little-endian bits
function encode(f, d, out, o) {
	let acc = 0, bits = 0;
	for (let i = 0; i < N; i++) {
		acc |= f[i] << bits;
		bits += d;
		while (bits >= 8) { out[o++] = acc & 255; acc >>>= 8; bits -= 8; }
	}
}

function decode(b, o, d) {
	const f = new Int32Array(N), m = (1 << d) - 1;
	let acc = 0, bits = 0, p = o;
	for (let i = 0; i < N; i++) {
		while (bits < d) { acc |= b[p++] << bits; bits += 8; }
		f[i] = acc & m;
		acc >>>= d;
		bits -= d;
	}
	if (d === 12) for (let i = 0; i < N; i++) f[i] %= Q;
	return f;
}

// Compress_d / Decompress_d (4.7, 4.8): round(2^d / q * x) mod 2^d, round(q / 2^d * y)
function compress(f, d) {
	const r = new Int32Array(N);
	for (let i = 0; i < N; i++) r[i] = Math.floor((f[i] * (1 << d) * 2 + Q) / (2 * Q)) & ((1 << d) - 1);
	return r;
}

function decompress(f, d) {
	const r = new Int32Array(N);
	for (let i = 0; i < N; i++) r[i] = Math.floor((f[i] * Q * 2 + (1 << d)) / (2 << d));
	return r;
}

// Algorithm 7: SampleNTT from XOF(rho || j || i)
function sampleNTT(rho, j, i) {
	const x = sponge(168, 0x1f, 24).absorb(rho).absorb(Uint8Array.of(j, i)), a = new Int32Array(N);
	let n = 0;
	while (n < N) {
		const c = x.squeeze(168);
		for (let p = 0; p < 168 && n < N; p += 3) {
			const d1 = c[p] | (c[p + 1] & 15) << 8, d2 = c[p + 1] >> 4 | c[p + 2] << 4;
			if (d1 < Q) a[n++] = d1;
			if (d2 < Q && n < N) a[n++] = d2;
		}
	}
	return a;
}

// Algorithm 8: SamplePolyCBD_eta of PRF_eta(s, b) = SHAKE256(s || b, 64 eta)
function cbd(s, b, eta) {
	const B = shake(256, concat(s, Uint8Array.of(b)), 64 * eta), f = new Int32Array(N);
	const bit = i => B[i >> 3] >> (i & 7) & 1;
	for (let i = 0; i < N; i++) {
		let x = 0, y = 0;
		for (let j = 0; j < eta; j++) { x += bit(2 * i * eta + j); y += bit(2 * i * eta + eta + j); }
		f[i] = mod(x - y);
	}
	return f;
}

function concat() {
	let n = 0;
	for (const a of arguments) n += a.length;
	const r = new Uint8Array(n);
	n = 0;
	for (const a of arguments) { r.set(a, n); n += a.length; }
	return r;
}

const G = b => sha3(512, b), H = b => sha3(256, b);

function matrix(rho, k, transposed) {
	const A = [];
	for (let i = 0; i < k; i++) {
		A.push([]);
		for (let j = 0; j < k; j++) A[i].push(transposed ? sampleNTT(rho, i, j) : sampleNTT(rho, j, i));
	}
	return A;
}

// Algorithm 13: K-PKE.KeyGen
function pkeKeyGen(P, d) {
	const k = P.k, g = G(concat(d, Uint8Array.of(k))), rho = g.subarray(0, 32), sigma = g.subarray(32);
	const A = matrix(rho, k, false);
	let n = 0;
	const s = [], e = [];
	for (let i = 0; i < k; i++) s.push(ntt(cbd(sigma, n++, P.eta1)));
	for (let i = 0; i < k; i++) e.push(ntt(cbd(sigma, n++, P.eta1)));
	const ek = new Uint8Array(384 * k + 32), dk = new Uint8Array(384 * k);
	for (let i = 0; i < k; i++) {
		const t = new Int32Array(N);
		for (let j = 0; j < k; j++) mulAdd(t, A[i][j], s[j]);
		add(t, e[i]);
		encode(t, 12, ek, 384 * i);
		encode(s[i], 12, dk, 384 * i);
	}
	ek.set(rho, 384 * k);
	return { ek: ek, dk: dk };
}

// Algorithm 14: K-PKE.Encrypt
function pkeEncrypt(P, ek, m, r) {
	const k = P.k, rho = ek.subarray(384 * k), t = [];
	for (let i = 0; i < k; i++) t.push(decode(ek, 384 * i, 12));
	const A = matrix(rho, k, true);
	let n = 0;
	const y = [];
	for (let i = 0; i < k; i++) y.push(ntt(cbd(r, n++, P.eta1)));
	const c = new Uint8Array(32 * (P.du * k + P.dv));
	for (let i = 0; i < k; i++) {
		const u = new Int32Array(N);
		for (let j = 0; j < k; j++) mulAdd(u, A[i][j], y[j]);
		add(intt(u), cbd(r, n++, 2));
		encode(compress(u, P.du), P.du, c, 32 * P.du * i);
	}
	const v = new Int32Array(N);
	for (let i = 0; i < k; i++) mulAdd(v, t[i], y[i]);
	add(add(intt(v), cbd(r, n++, 2)), decompress(decode(m, 0, 1), 1));
	encode(compress(v, P.dv), P.dv, c, 32 * P.du * k);
	return c;
}

// Algorithm 15: K-PKE.Decrypt
function pkeDecrypt(P, dk, c) {
	const k = P.k, w = new Int32Array(N);
	for (let i = 0; i < k; i++) mulAdd(w, decode(dk, 384 * i, 12), ntt(decompress(decode(c, 32 * P.du * i, P.du), P.du)));
	intt(w);
	const v = decompress(decode(c, 32 * P.du * k, P.dv), P.dv);
	for (let i = 0; i < N; i++) w[i] = mod(v[i] - w[i]);
	const m = new Uint8Array(32);
	encode(compress(w, 1), 1, m, 0);
	return m;
}

// Algorithm 16: ML-KEM.KeyGen_internal(d, z) → { ek, dk }
export function keyGen(P, d, z) {
	const p = pkeKeyGen(P, d);
	return { ek: p.ek, dk: concat(p.dk, p.ek, H(p.ek), z) };
}

// Algorithm 17
export function encaps(P, ek, m) {
	const kr = G(concat(m, H(ek)));
	return { sharedKey: kr.slice(0, 32), ciphertext: pkeEncrypt(P, ek, m, kr.subarray(32)) };
}

// Algorithm 18
export function decaps(P, dk, c) {
	const k = P.k, dkPke = dk.subarray(0, 384 * k), ek = dk.subarray(384 * k, 768 * k + 32);
	const h = dk.subarray(768 * k + 32, 768 * k + 64), z = dk.subarray(768 * k + 64);
	const m = pkeDecrypt(P, dkPke, c), kr = G(concat(m, h));
	const bad = shake(256, concat(z, c), 32), c2 = pkeEncrypt(P, ek, m, kr.subarray(32));
	let diff = 0;
	for (let i = 0; i < c.length; i++) diff |= c[i] ^ c2[i];
	return diff ? bad : kr.slice(0, 32);
}

// 7.2: the encapsulation key check (type and modulus)
export function checkEk(P, ek) {
	if (ek.length !== 384 * P.k + 32) return false;
	const t = new Uint8Array(384);
	for (let i = 0; i < P.k; i++) {
		encode(decode(ek, 384 * i, 12), 12, t, 0);
		for (let j = 0; j < 384; j++) if (t[j] !== ek[384 * i + j]) return false;
	}
	return true;
}

// 7.3: the decapsulation input check
function checkDecaps(P, dk, c) {
	const k = P.k;
	if (c.length !== 32 * (P.du * k + P.dv) || dk.length !== 768 * k + 96) return false;
	const h = H(dk.subarray(384 * k, 768 * k + 32));
	for (let i = 0; i < 32; i++) if (h[i] !== dk[768 * k + 32 + i]) return false;
	return true;
}

export function params(name) {
	return SETS[name];
}

// Web Crypto

const KEYS = {};
for (const name in SETS) {
	const P = SETS[name];
	KEYS[name] = akpKeys({
		name: name, oid: P.oid, use: 'enc', seeded: true,
		pub: ['encapsulateKey', 'encapsulateBits'], priv: ['decapsulateKey', 'decapsulateBits'],
		privateLength: 64, publicLength: 384 * P.k + 32,
		fromPrivate(seed) {
			const r = keyGen(P, seed.subarray(0, 32), seed.subarray(32, 64));
			return { pub: r.ek, expanded: r.dk };
		},
	});
}

const keys = name => KEYS[name];

export function generateKey(alg, extractable, usages) { return keys(alg.name).generateKey(alg, extractable, usages); }
export function importKey(format, data, alg, extractable, usages) { return keys(alg.name).importKey(format, data, alg, extractable, usages); }
export function exportKey(format, key) { return keys(key.algorithm.name).exportKey(format, key); }
export function getPublicKey(key, usages) { return keys(key.algorithm.name).getPublicKey(key, usages); }

export function encapsulate(alg, key) {
	if (key.type !== 'public') throw error('InvalidAccessError', alg.name + ': encapsulation needs a public key');
	const P = SETS[alg.name], ek = key[KEY].pub;
	if (!checkEk(P, ek)) throw error('OperationError', alg.name + ': the encapsulation key is not valid');
	return encaps(P, ek, getRandomValues(new Uint8Array(32)));
}

export function decapsulate(alg, key, ciphertext) {
	if (key.type !== 'private') throw error('InvalidAccessError', alg.name + ': decapsulation needs a private key');
	const P = SETS[alg.name], dk = key[KEY].expanded;
	if (!checkDecaps(P, dk, ciphertext)) throw error('OperationError', alg.name + ': the ciphertext is not valid');
	return decaps(P, dk, ciphertext);
}
