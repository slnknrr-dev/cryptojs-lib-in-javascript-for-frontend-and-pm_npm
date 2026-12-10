// Argon2d / Argon2i / Argon2id (RFC 9106, version 0x13) and the BLAKE2b it is built on (RFC 7693).
// 64-bit words are pairs of 32-bit halves: lo at 2k, hi at 2k + 1.
import { createKey, allow, error, KEY } from '../../index.js';

// BLAKE2b

const IV = new Uint32Array([
	0xf3bcc908, 0x6a09e667, 0x84caa73b, 0xbb67ae85, 0xfe94f82b, 0x3c6ef372, 0x5f1d36f1, 0xa54ff53a,
	0xade682d1, 0x510e527f, 0x2b3e6c1f, 0x9b05688c, 0xfb41bd6b, 0x1f83d9ab, 0x137e2179, 0x5be0cd19,
]);
const SIGMA = [
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
	11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4, 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
	9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13, 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
	12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11, 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
	6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5, 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
];

const V = new Uint32Array(32), M = new Uint32Array(32);

// v[a] += v[b] + m (64-bit, m given as lo, hi)
function add3(a, b, ml, mh) {
	const lo = V[a] + V[b] + ml;
	V[a + 1] = V[a + 1] + V[b + 1] + mh + (lo / 4294967296 | 0);
	V[a] = lo;
}

// v[d] = (v[d] ^ v[a]) >>> n, rotation right of 64 bits
function rot(d, a, n) {
	const x = V[d] ^ V[a], y = V[d + 1] ^ V[a + 1];
	if (n === 32) { V[d] = y; V[d + 1] = x; }
	else if (n < 32) { V[d] = x >>> n | y << (32 - n); V[d + 1] = y >>> n | x << (32 - n); }
	else { V[d] = y >>> (n - 32) | x << (64 - n); V[d + 1] = x >>> (n - 32) | y << (64 - n); }
}

function mix(a, b, c, d, x, y) {
	a *= 2; b *= 2; c *= 2; d *= 2; x *= 2; y *= 2;
	add3(a, b, M[x], M[x + 1]); rot(d, a, 32);
	add3(c, d, 0, 0); rot(b, c, 24);
	add3(a, b, M[y], M[y + 1]); rot(d, a, 16);
	add3(c, d, 0, 0); rot(b, c, 63);
}

function compress(h, b, i, t, last) {
	for (let j = 0; j < 32; j++) M[j] = b[i + 4 * j] | b[i + 4 * j + 1] << 8 | b[i + 4 * j + 2] << 16 | b[i + 4 * j + 3] << 24;
	V.set(h);
	V.set(IV, 16);
	V[24] ^= t; V[25] ^= t / 4294967296;
	if (last) { V[28] = ~V[28]; V[29] = ~V[29]; }
	for (let r = 0; r < 12; r++) {
		const s = (r % 10) * 16;
		mix(0, 4, 8, 12, SIGMA[s], SIGMA[s + 1]);
		mix(1, 5, 9, 13, SIGMA[s + 2], SIGMA[s + 3]);
		mix(2, 6, 10, 14, SIGMA[s + 4], SIGMA[s + 5]);
		mix(3, 7, 11, 15, SIGMA[s + 6], SIGMA[s + 7]);
		mix(0, 5, 10, 15, SIGMA[s + 8], SIGMA[s + 9]);
		mix(1, 6, 11, 12, SIGMA[s + 10], SIGMA[s + 11]);
		mix(2, 7, 8, 13, SIGMA[s + 12], SIGMA[s + 13]);
		mix(3, 4, 9, 14, SIGMA[s + 14], SIGMA[s + 15]);
	}
	for (let j = 0; j < 16; j++) h[j] ^= V[j] ^ V[j + 16];
}

// BLAKE2b without a key: n output bytes (1..64) of the concatenated parts
export function blake2b(n, parts) {
	const h = Uint32Array.from(IV);
	h[0] ^= 0x01010000 ^ n;
	const buf = new Uint8Array(128);
	let fill = 0, t = 0;
	for (const p of parts) {
		for (let i = 0; i < p.length; i++) {
			if (fill === 128) { t += 128; compress(h, buf, 0, t, false); fill = 0; }
			buf[fill++] = p[i];
		}
	}
	buf.fill(0, fill);
	compress(h, buf, 0, t + fill, true);
	const out = new Uint8Array(n);
	for (let i = 0; i < n; i++) out[i] = h[i >> 2] >>> 8 * (i & 3);
	return out;
}

function le32(x) {
	return Uint8Array.of(x, x >>> 8, x >>> 16, x >>> 24);
}

// H' (RFC 9106 3.3): variable-length hash
function hashLong(T, parts) {
	parts = [le32(T)].concat(parts);
	if (T <= 64) return blake2b(T, parts);
	const out = new Uint8Array(T), r = Math.ceil(T / 32) - 2;
	let v = blake2b(64, parts);
	out.set(v.subarray(0, 32));
	for (let i = 1; i < r; i++) { v = blake2b(64, [v]); out.set(v.subarray(0, 32), 32 * i); }
	out.set(blake2b(T - 32 * r, [v]), 32 * r);
	return out;
}

// Argon2: memory of 1 KiB blocks, 256 32-bit words each

const R = new Uint32Array(256), Z = new Uint32Array(256);

// a = a + b + 2 * lo32(a) * lo32(b), on the 64-bit words of w at a and b
function blamka(w, a, b) {
	const x = w[a], y = w[b];
	const xl = x & 0xffff, xh = x >>> 16, yl = y & 0xffff, yh = y >>> 16;
	const ll = xl * yl, lh = xl * yh, hl = xh * yl;
	const mid = (ll >>> 16) + (lh & 0xffff) + (hl & 0xffff);
	let plo = ((mid & 0xffff) << 16 | ll & 0xffff) >>> 0;
	let phi = xh * yh + (lh >>> 16) + (hl >>> 16) + (mid >>> 16);
	phi = (phi << 1 | plo >>> 31) >>> 0;
	plo = plo << 1 >>> 0;
	const lo = x + y + plo;
	w[a + 1] = w[a + 1] + w[b + 1] + phi + (lo / 4294967296 | 0);
	w[a] = lo;
}

function rotw(w, d, a, n) {
	const x = w[d] ^ w[a], y = w[d + 1] ^ w[a + 1];
	if (n === 32) { w[d] = y; w[d + 1] = x; }
	else if (n < 32) { w[d] = x >>> n | y << (32 - n); w[d + 1] = y >>> n | x << (32 - n); }
	else { w[d] = y >>> (n - 32) | x << (64 - n); w[d + 1] = x >>> (n - 32) | y << (64 - n); }
}

// GB on 64-bit word indices
function gb(w, a, b, c, d) {
	a *= 2; b *= 2; c *= 2; d *= 2;
	blamka(w, a, b); rotw(w, d, a, 32);
	blamka(w, c, d); rotw(w, b, c, 24);
	blamka(w, a, b); rotw(w, d, a, 16);
	blamka(w, c, d); rotw(w, b, c, 63);
}

// P on the 16 64-bit words at indices q[0..15]
function perm(w, q0, q1, q2, q3, q4, q5, q6, q7, q8, q9, q10, q11, q12, q13, q14, q15) {
	gb(w, q0, q4, q8, q12); gb(w, q1, q5, q9, q13); gb(w, q2, q6, q10, q14); gb(w, q3, q7, q11, q15);
	gb(w, q0, q5, q10, q15); gb(w, q1, q6, q11, q12); gb(w, q2, q7, q8, q13); gb(w, q3, q4, q9, q14);
}

// G(X, Y) into mem at o; X at x, Y at y (word offsets into mem, or the arrays given); xor: keep the old block (passes > 0)
function g(X, x, Y, y, out, o, xor) {
	for (let i = 0; i < 256; i++) R[i] = X[x + i] ^ Y[y + i];
	Z.set(R);
	for (let i = 0; i < 8; i++) {
		const b = 16 * i;
		perm(Z, b, b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7, b + 8, b + 9, b + 10, b + 11, b + 12, b + 13, b + 14, b + 15);
	}
	for (let i = 0; i < 8; i++) {
		const b = 2 * i;
		perm(Z, b, b + 1, b + 16, b + 17, b + 32, b + 33, b + 48, b + 49, b + 64, b + 65, b + 80, b + 81, b + 96, b + 97, b + 112, b + 113);
	}
	if (xor) for (let i = 0; i < 256; i++) out[o + i] ^= Z[i] ^ R[i];
	else for (let i = 0; i < 256; i++) out[o + i] = Z[i] ^ R[i];
}

function toWords(b, w, o) {
	for (let i = 0; i < 256; i++) w[o + i] = b[4 * i] | b[4 * i + 1] << 8 | b[4 * i + 2] << 16 | b[4 * i + 3] << 24;
}

const ZERO = new Uint32Array(256);

// RFC 9106 3: type 0 (d), 1 (i), 2 (id); T output bytes
export function argon2(type, P, S, p, m, t, K, X, T) {
	const h0 = blake2b(64, [le32(p), le32(T), le32(m), le32(t), le32(0x13), le32(type),
		le32(P.length), P, le32(S.length), S, le32(K.length), K, le32(X.length), X]);
	const seg = Math.floor(m / (4 * p)), q = 4 * seg, mem = new Uint32Array(p * q * 256);
	const at = (lane, j) => (lane * q + j) * 256;
	for (let l = 0; l < p; l++) {
		toWords(hashLong(1024, [h0, le32(0), le32(l)]), mem, at(l, 0));
		toWords(hashLong(1024, [h0, le32(1), le32(l)]), mem, at(l, 1));
	}
	const input = new Uint32Array(256), addr = new Uint32Array(256);
	for (let r = 0; r < t; r++) {
		for (let s = 0; s < 4; s++) {
			for (let l = 0; l < p; l++) {
				const independent = type === 1 || type === 2 && r === 0 && s < 2;
				if (independent) {
					input.fill(0);
					input[0] = r; input[2] = l; input[4] = s; input[6] = p * q; input[8] = t; input[10] = type;
				}
				let c = r === 0 && s === 0 ? 2 : 0;
				if (independent && c === 2) { input[12]++; g(ZERO, 0, input, 0, addr, 0, false); g(ZERO, 0, addr, 0, addr, 0, false); }
				for (; c < seg; c++) {
					const j = s * seg + c, prev = j === 0 ? at(l, q - 1) : at(l, j - 1);
					let j1, j2;
					if (independent) {
						if (c % 128 === 0) { input[12]++; g(ZERO, 0, input, 0, addr, 0, false); g(ZERO, 0, addr, 0, addr, 0, false); }
						j1 = addr[2 * (c % 128)]; j2 = addr[2 * (c % 128) + 1];
					} else {
						j1 = mem[prev]; j2 = mem[prev + 1];
					}
					const lane = r === 0 && s === 0 ? l : j2 % p;
					let area;
					if (lane === l) area = (r === 0 ? s * seg : 3 * seg) + c - 1;
					else area = (r === 0 ? s * seg : 3 * seg) - (c === 0 ? 1 : 0);
					// x = J1^2 / 2^32, y = area * x / 2^32: 64-bit products through 16-bit halves
					const x = mulhi(j1, j1), y = mulhi(area, x);
					const start = r === 0 || s === 3 ? 0 : (s + 1) * seg;
					const ref = (start + area - 1 - y) % q;
					g(mem, prev, mem, at(lane, ref), mem, at(l, j), r > 0);
				}
			}
		}
	}
	const C = mem.slice(at(0, q - 1), at(0, q - 1) + 256);
	for (let l = 1; l < p; l++) for (let i = 0; i < 256; i++) C[i] ^= mem[at(l, q - 1) + i];
	const cb = new Uint8Array(1024);
	for (let i = 0; i < 256; i++) { cb[4 * i] = C[i]; cb[4 * i + 1] = C[i] >>> 8; cb[4 * i + 2] = C[i] >>> 16; cb[4 * i + 3] = C[i] >>> 24; }
	return hashLong(T, [cb]);
}

// the high 32 bits of the 64-bit product of two 32-bit numbers
function mulhi(x, y) {
	const xl = x & 0xffff, xh = x >>> 16, yl = y & 0xffff, yh = y >>> 16;
	const ll = xl * yl, lh = xl * yh, hl = xh * yl;
	const mid = (ll >>> 16) + (lh & 0xffff) + (hl & 0xffff);
	return xh * yh + (lh >>> 16) + (hl >>> 16) + (mid >>> 16);
}

// Web Crypto: Argon2d, Argon2i, Argon2id

const TYPES = { Argon2d: 0, Argon2i: 1, Argon2id: 2 };

export function importKey(format, data, alg, extractable, usages) {
	if (format !== 'raw-secret') throw error('NotSupportedError', alg.name + ': format ' + format + ' is not supported');
	allow(usages, ['deriveKey', 'deriveBits']);
	if (extractable) throw error('SyntaxError', alg.name + ' keys are not extractable');
	return createKey('secret', false, { name: alg.name }, usages, data);
}

export function validate(op, alg, length) {
	if (op !== 'deriveBits') return;
	if (length === null || length < 32 || length % 8) throw error('OperationError', alg.name + ': length must be a multiple of 8, at least 32');
	if (alg.version !== undefined && alg.version !== 0x13) throw error('OperationError', alg.name + ': version must be 19');
	if (alg.parallelism === 0 || alg.parallelism > 16777215) throw error('OperationError', alg.name + ': parallelism must be from 1 to 2^24 - 1');
	if (alg.memory < 8 * alg.parallelism) throw error('OperationError', alg.name + ': memory must be at least 8 * parallelism');
	if (alg.passes === 0) throw error('OperationError', alg.name + ': passes cannot be zero');
}

export function deriveBits(alg, key, length) {
	validate('deriveBits', alg, length);
	const empty = new Uint8Array(0);
	return argon2(TYPES[alg.name], key[KEY], alg.nonce, alg.parallelism, alg.memory, alg.passes,
		alg.secretValue || empty, alg.associatedData || empty, length / 8);
}

export function getKeyLength() {
	return null;
}
