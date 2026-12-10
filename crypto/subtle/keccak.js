// Keccak (FIPS 202, NIST SP 800-185, RFC 9861): SHA3-256/384/512, SHAKE, cSHAKE128/256, KMAC128/256,
// TurboSHAKE128/256 and KT128/256. Lanes are 64-bit, kept as pairs of 32-bit halves (lo, hi).
import { error } from '../../index.js';

// round constants, lo and hi halves
const RC = new Int32Array(48);
{
	let r = 1;
	for (let i = 0; i < 24; i++) {
		let lo = 0, hi = 0;
		for (let j = 0; j < 7; j++) {
			if (r & 1) {
				const b = (1 << j) - 1;
				if (b < 32) lo |= 1 << b; else hi |= 1 << (b - 32);
			}
			r = r & 0x80 ? (r << 1) ^ 0x171 : r << 1;
		}
		RC[2 * i] = lo; RC[2 * i + 1] = hi;
	}
}
// rho offsets and pi destinations, in the order of the (x, y) walk
const ROT = [], PI = [];
{
	let x = 1, y = 0;
	for (let t = 0; t < 24; t++) {
		ROT.push(((t + 1) * (t + 2) / 2) % 64);
		const nx = y, ny = (2 * x + 3 * y) % 5;
		x = nx; y = ny;
		PI.push(x + 5 * y);
	}
}

const C = new Int32Array(10);

// Keccak-p[1600, rounds] on s (Int32Array(50)): the last `rounds` rounds of Keccak-f.
export function permute(s, rounds) {
	for (let round = 24 - rounds; round < 24; round++) {
		// theta
		for (let x = 0; x < 5; x++) {
			C[2 * x] = s[2 * x] ^ s[2 * x + 10] ^ s[2 * x + 20] ^ s[2 * x + 30] ^ s[2 * x + 40];
			C[2 * x + 1] = s[2 * x + 1] ^ s[2 * x + 11] ^ s[2 * x + 21] ^ s[2 * x + 31] ^ s[2 * x + 41];
		}
		for (let x = 0; x < 5; x++) {
			const a = (x + 4) % 5, b = (x + 1) % 5;
			const lo = C[2 * b], hi = C[2 * b + 1];
			const dl = C[2 * a] ^ (lo << 1 | hi >>> 31), dh = C[2 * a + 1] ^ (hi << 1 | lo >>> 31);
			for (let y = 0; y < 50; y += 10) { s[y + 2 * x] ^= dl; s[y + 2 * x + 1] ^= dh; }
		}
		// rho and pi
		let lo = s[2], hi = s[3];
		for (let t = 0; t < 24; t++) {
			const j = PI[t], r = ROT[t];
			const tl = s[2 * j], th = s[2 * j + 1];
			let nl, nh;
			if (r === 0) { nl = lo; nh = hi; }
			else if (r < 32) { nl = lo << r | hi >>> (32 - r); nh = hi << r | lo >>> (32 - r); }
			else if (r === 32) { nl = hi; nh = lo; }
			else { nl = hi << (r - 32) | lo >>> (64 - r); nh = lo << (r - 32) | hi >>> (64 - r); }
			s[2 * j] = nl; s[2 * j + 1] = nh;
			lo = tl; hi = th;
		}
		// chi
		for (let y = 0; y < 50; y += 10) {
			for (let x = 0; x < 10; x++) C[x] = s[y + x];
			for (let x = 0; x < 5; x++) {
				const b = 2 * ((x + 1) % 5), c = 2 * ((x + 2) % 5);
				s[y + 2 * x] = C[2 * x] ^ (~C[b] & C[c]);
				s[y + 2 * x + 1] = C[2 * x + 1] ^ (~C[b + 1] & C[c + 1]);
			}
		}
		// iota
		s[0] ^= RC[2 * round]; s[1] ^= RC[2 * round + 1];
	}
}

function xorByte(s, i, b) {
	s[i >> 2] ^= b << ((i & 3) << 3);
}

function getByte(s, i) {
	return s[i >> 2] >>> ((i & 3) << 3) & 255;
}

// A sponge: absorb parts (byte arrays) one after another, then squeeze.
// rate in bytes, ds: the domain separation byte (0x06 SHA-3, 0x1F SHAKE, 0x04 cSHAKE, D for TurboSHAKE).
export function sponge(rate, ds, rounds) {
	const s = new Int32Array(50);
	let pos = 0, out = -1;
	const o = {
		absorb(data) {
			for (let i = 0; i < data.length; i++) {
				xorByte(s, pos, data[i]);
				if (++pos === rate) { permute(s, rounds); pos = 0; }
			}
			return o;
		},
		// n bytes
		squeeze(n) {
			if (out < 0) {
				xorByte(s, pos, ds);
				xorByte(s, rate - 1, 0x80);
				permute(s, rounds);
				out = 0;
			}
			const r = new Uint8Array(n);
			for (let i = 0; i < n; i++) {
				if (out === rate) { permute(s, rounds); out = 0; }
				r[i] = getByte(s, out++);
			}
			return r;
		},
	};
	return o;
}

const RATE = { 128: 168, 256: 136, 384: 104, 512: 72 };

export function sha3(bits, data) {
	return sponge(RATE[bits], 0x06, 24).absorb(data).squeeze(bits / 8);
}

export function shake(bits, data, n) {
	return sponge(RATE[bits], 0x1f, 24).absorb(data).squeeze(n);
}

// NIST SP 800-185, 2.3
function leftEncode(x) {
	const b = [];
	do { b.unshift(x % 256); x = Math.floor(x / 256); } while (x > 0);
	b.unshift(b.length);
	return Uint8Array.from(b);
}

function rightEncode(x) {
	const b = [];
	do { b.unshift(x % 256); x = Math.floor(x / 256); } while (x > 0);
	b.push(b.length);
	return Uint8Array.from(b);
}

function concat(parts) {
	let n = 0;
	for (const p of parts) n += p.length;
	const r = new Uint8Array(n);
	n = 0;
	for (const p of parts) { r.set(p, n); n += p.length; }
	return r;
}

function encodeString(s) {
	return concat([leftEncode(s.length * 8), s]);
}

function bytepad(x, w) {
	const z = concat([leftEncode(w), x]);
	const r = new Uint8Array(Math.ceil(z.length / w) * w);
	r.set(z);
	return r;
}

const EMPTY = new Uint8Array(0);

// cSHAKE with N, S as bytes; n output bytes
export function cshake(bits, data, n, N, S) {
	N = N || EMPTY; S = S || EMPTY;
	if (!N.length && !S.length) return shake(bits, data, n);
	const rate = RATE[bits];
	return sponge(rate, 0x04, 24).absorb(bytepad(concat([encodeString(N), encodeString(S)]), rate)).absorb(data).squeeze(n);
}

const KMAC_N = Uint8Array.from([75, 77, 65, 67]); // "KMAC"

export function kmac(bits, key, data, n, S) {
	const rate = RATE[bits];
	return sponge(rate, 0x04, 24)
		.absorb(bytepad(concat([encodeString(KMAC_N), encodeString(S || EMPTY)]), rate))
		.absorb(bytepad(encodeString(key), rate))
		.absorb(data).absorb(rightEncode(n * 8))
		.squeeze(n);
}

export function turboshake(bits, data, d, n) {
	return sponge(RATE[bits], d, 12).absorb(data).squeeze(n);
}

// RFC 9861, 3.2
function lengthEncode(x) {
	const b = [];
	while (x > 0) { b.unshift(x % 256); x = Math.floor(x / 256); }
	b.push(b.length);
	return Uint8Array.from(b);
}

const CHUNK = 8192;

export function kt(bits, data, custom, n) {
	const S = concat([data, custom, lengthEncode(custom.length)]);
	if (S.length <= CHUNK) return turboshake(bits, S, 0x07, n);
	const cv = bits === 128 ? 32 : 64;
	const final = sponge(RATE[bits], 0x06, 12).absorb(S.subarray(0, CHUNK)).absorb(Uint8Array.from([3, 0, 0, 0, 0, 0, 0, 0]));
	let chunks = 0;
	for (let i = CHUNK; i < S.length; i += CHUNK, chunks++) final.absorb(turboshake(bits, S.subarray(i, i + CHUNK), 0x0b, cv));
	return final.absorb(lengthEncode(chunks)).absorb(Uint8Array.from([0xff, 0xff])).squeeze(n);
}

// Web Crypto digest: SHA3-*, cSHAKE*, TurboSHAKE*, KT*

// outputLength in bits; this implementation is byte-oriented (the note in the specification)
function outBytes(alg, strict) {
	const L = alg.outputLength;
	if (L === 0 || L % 8) {
		if (strict) throw error('OperationError', alg.name + ': outputLength must be a non-zero multiple of 8');
		if (L % 8) throw error('NotSupportedError', alg.name + ': outputLength must be a multiple of 8');
	}
	return L / 8;
}

// output bytes of a digest, after the checks of its parameters
function size(alg) {
	const name = alg.name;
	if (name.slice(0, 4) === 'SHA3') return +name.slice(-3) / 8;
	if (name[0] === 'c') return outBytes(alg);
	const n = outBytes(alg, true);
	if (name[0] === 'T') {
		const d = alg.domainSeparation === undefined ? 0x1f : alg.domainSeparation;
		if (d < 1 || d > 0x7f) throw error('OperationError', name + ': domainSeparation must be from 0x01 to 0x7F');
	}
	return n;
}

export function validate(op, alg) {
	if (op === 'digest') size(alg);
}

export function digest(alg, data) {
	const name = alg.name, bits = +name.slice(-3), n = size(alg);
	switch (name[0]) {
		case 'S': return sha3(bits, data);
		case 'c': return cshake(bits, data, n, alg.functionName, alg.customization);
		case 'T': return turboshake(bits, data, alg.domainSeparation === undefined ? 0x1f : alg.domainSeparation, n);
		case 'K': return kt(bits, data, alg.customization || EMPTY, n);
	}
}
