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

// Keccak-p[1600, rounds] on s (Int32Array(50)): the last `rounds` rounds of Keccak-f, unrolled.
// Lane (x, y) is a<x><y>, its halves l and h; b<x><y> are the lanes after rho and pi.
export function permute(s, rounds) {
	let a00l = s[0], a00h = s[1], a10l = s[2], a10h = s[3], a20l = s[4], a20h = s[5], a30l = s[6], a30h = s[7], a40l = s[8], a40h = s[9],
	a01l = s[10], a01h = s[11], a11l = s[12], a11h = s[13], a21l = s[14], a21h = s[15], a31l = s[16], a31h = s[17], a41l = s[18], a41h = s[19],
	a02l = s[20], a02h = s[21], a12l = s[22], a12h = s[23], a22l = s[24], a22h = s[25], a32l = s[26], a32h = s[27], a42l = s[28], a42h = s[29],
	a03l = s[30], a03h = s[31], a13l = s[32], a13h = s[33], a23l = s[34], a23h = s[35], a33l = s[36], a33h = s[37], a43l = s[38], a43h = s[39],
	a04l = s[40], a04h = s[41], a14l = s[42], a14h = s[43], a24l = s[44], a24h = s[45], a34l = s[46], a34h = s[47], a44l = s[48], a44h = s[49];
	for (let round = 24 - rounds; round < 24; round++) {
		// theta
		const c0l = a00l ^ a01l ^ a02l ^ a03l ^ a04l, c0h = a00h ^ a01h ^ a02h ^ a03h ^ a04h;
		const c1l = a10l ^ a11l ^ a12l ^ a13l ^ a14l, c1h = a10h ^ a11h ^ a12h ^ a13h ^ a14h;
		const c2l = a20l ^ a21l ^ a22l ^ a23l ^ a24l, c2h = a20h ^ a21h ^ a22h ^ a23h ^ a24h;
		const c3l = a30l ^ a31l ^ a32l ^ a33l ^ a34l, c3h = a30h ^ a31h ^ a32h ^ a33h ^ a34h;
		const c4l = a40l ^ a41l ^ a42l ^ a43l ^ a44l, c4h = a40h ^ a41h ^ a42h ^ a43h ^ a44h;
		const d0l = c4l ^ (c1l << 1 | c1h >>> 31), d0h = c4h ^ (c1h << 1 | c1l >>> 31);
		const d1l = c0l ^ (c2l << 1 | c2h >>> 31), d1h = c0h ^ (c2h << 1 | c2l >>> 31);
		const d2l = c1l ^ (c3l << 1 | c3h >>> 31), d2h = c1h ^ (c3h << 1 | c3l >>> 31);
		const d3l = c2l ^ (c4l << 1 | c4h >>> 31), d3h = c2h ^ (c4h << 1 | c4l >>> 31);
		const d4l = c3l ^ (c0l << 1 | c0h >>> 31), d4h = c3h ^ (c0h << 1 | c0l >>> 31);
		a00l ^= d0l; a00h ^= d0h; a10l ^= d1l; a10h ^= d1h; a20l ^= d2l; a20h ^= d2h; a30l ^= d3l; a30h ^= d3h; a40l ^= d4l; a40h ^= d4h;
		a01l ^= d0l; a01h ^= d0h; a11l ^= d1l; a11h ^= d1h; a21l ^= d2l; a21h ^= d2h; a31l ^= d3l; a31h ^= d3h; a41l ^= d4l; a41h ^= d4h;
		a02l ^= d0l; a02h ^= d0h; a12l ^= d1l; a12h ^= d1h; a22l ^= d2l; a22h ^= d2h; a32l ^= d3l; a32h ^= d3h; a42l ^= d4l; a42h ^= d4h;
		a03l ^= d0l; a03h ^= d0h; a13l ^= d1l; a13h ^= d1h; a23l ^= d2l; a23h ^= d2h; a33l ^= d3l; a33h ^= d3h; a43l ^= d4l; a43h ^= d4h;
		a04l ^= d0l; a04h ^= d0h; a14l ^= d1l; a14h ^= d1h; a24l ^= d2l; a24h ^= d2h; a34l ^= d3l; a34h ^= d3h; a44l ^= d4l; a44h ^= d4h;
		// rho and pi: B[y][2x + 3y] = rot(A[x][y])
		const b00l = a00l, b00h = a00h;
		const b02l = a10l << 1 | a10h >>> 31, b02h = a10h << 1 | a10l >>> 31;
		const b04l = a20h << 30 | a20l >>> 2, b04h = a20l << 30 | a20h >>> 2;
		const b01l = a30l << 28 | a30h >>> 4, b01h = a30h << 28 | a30l >>> 4;
		const b03l = a40l << 27 | a40h >>> 5, b03h = a40h << 27 | a40l >>> 5;
		const b13l = a01h << 4 | a01l >>> 28, b13h = a01l << 4 | a01h >>> 28;
		const b10l = a11h << 12 | a11l >>> 20, b10h = a11l << 12 | a11h >>> 20;
		const b12l = a21l << 6 | a21h >>> 26, b12h = a21h << 6 | a21l >>> 26;
		const b14l = a31h << 23 | a31l >>> 9, b14h = a31l << 23 | a31h >>> 9;
		const b11l = a41l << 20 | a41h >>> 12, b11h = a41h << 20 | a41l >>> 12;
		const b21l = a02l << 3 | a02h >>> 29, b21h = a02h << 3 | a02l >>> 29;
		const b23l = a12l << 10 | a12h >>> 22, b23h = a12h << 10 | a12l >>> 22;
		const b20l = a22h << 11 | a22l >>> 21, b20h = a22l << 11 | a22h >>> 21;
		const b22l = a32l << 25 | a32h >>> 7, b22h = a32h << 25 | a32l >>> 7;
		const b24l = a42h << 7 | a42l >>> 25, b24h = a42l << 7 | a42h >>> 25;
		const b34l = a03h << 9 | a03l >>> 23, b34h = a03l << 9 | a03h >>> 23;
		const b31l = a13h << 13 | a13l >>> 19, b31h = a13l << 13 | a13h >>> 19;
		const b33l = a23l << 15 | a23h >>> 17, b33h = a23h << 15 | a23l >>> 17;
		const b30l = a33l << 21 | a33h >>> 11, b30h = a33h << 21 | a33l >>> 11;
		const b32l = a43l << 8 | a43h >>> 24, b32h = a43h << 8 | a43l >>> 24;
		const b42l = a04l << 18 | a04h >>> 14, b42h = a04h << 18 | a04l >>> 14;
		const b44l = a14l << 2 | a14h >>> 30, b44h = a14h << 2 | a14l >>> 30;
		const b41l = a24h << 29 | a24l >>> 3, b41h = a24l << 29 | a24h >>> 3;
		const b43l = a34h << 24 | a34l >>> 8, b43h = a34l << 24 | a34h >>> 8;
		const b40l = a44l << 14 | a44h >>> 18, b40h = a44h << 14 | a44l >>> 18;
		// chi
		a00l = b00l ^ (~b10l & b20l); a00h = b00h ^ (~b10h & b20h);
		a10l = b10l ^ (~b20l & b30l); a10h = b10h ^ (~b20h & b30h);
		a20l = b20l ^ (~b30l & b40l); a20h = b20h ^ (~b30h & b40h);
		a30l = b30l ^ (~b40l & b00l); a30h = b30h ^ (~b40h & b00h);
		a40l = b40l ^ (~b00l & b10l); a40h = b40h ^ (~b00h & b10h);
		a01l = b01l ^ (~b11l & b21l); a01h = b01h ^ (~b11h & b21h);
		a11l = b11l ^ (~b21l & b31l); a11h = b11h ^ (~b21h & b31h);
		a21l = b21l ^ (~b31l & b41l); a21h = b21h ^ (~b31h & b41h);
		a31l = b31l ^ (~b41l & b01l); a31h = b31h ^ (~b41h & b01h);
		a41l = b41l ^ (~b01l & b11l); a41h = b41h ^ (~b01h & b11h);
		a02l = b02l ^ (~b12l & b22l); a02h = b02h ^ (~b12h & b22h);
		a12l = b12l ^ (~b22l & b32l); a12h = b12h ^ (~b22h & b32h);
		a22l = b22l ^ (~b32l & b42l); a22h = b22h ^ (~b32h & b42h);
		a32l = b32l ^ (~b42l & b02l); a32h = b32h ^ (~b42h & b02h);
		a42l = b42l ^ (~b02l & b12l); a42h = b42h ^ (~b02h & b12h);
		a03l = b03l ^ (~b13l & b23l); a03h = b03h ^ (~b13h & b23h);
		a13l = b13l ^ (~b23l & b33l); a13h = b13h ^ (~b23h & b33h);
		a23l = b23l ^ (~b33l & b43l); a23h = b23h ^ (~b33h & b43h);
		a33l = b33l ^ (~b43l & b03l); a33h = b33h ^ (~b43h & b03h);
		a43l = b43l ^ (~b03l & b13l); a43h = b43h ^ (~b03h & b13h);
		a04l = b04l ^ (~b14l & b24l); a04h = b04h ^ (~b14h & b24h);
		a14l = b14l ^ (~b24l & b34l); a14h = b14h ^ (~b24h & b34h);
		a24l = b24l ^ (~b34l & b44l); a24h = b24h ^ (~b34h & b44h);
		a34l = b34l ^ (~b44l & b04l); a34h = b34h ^ (~b44h & b04h);
		a44l = b44l ^ (~b04l & b14l); a44h = b44h ^ (~b04h & b14h);
		// iota
		a00l ^= RC[2 * round]; a00h ^= RC[2 * round + 1];
	}
	s[0] = a00l; s[1] = a00h; s[2] = a10l; s[3] = a10h; s[4] = a20l; s[5] = a20h; s[6] = a30l; s[7] = a30h; s[8] = a40l; s[9] = a40h;
	s[10] = a01l; s[11] = a01h; s[12] = a11l; s[13] = a11h; s[14] = a21l; s[15] = a21h; s[16] = a31l; s[17] = a31h; s[18] = a41l; s[19] = a41h;
	s[20] = a02l; s[21] = a02h; s[22] = a12l; s[23] = a12h; s[24] = a22l; s[25] = a22h; s[26] = a32l; s[27] = a32h; s[28] = a42l; s[29] = a42h;
	s[30] = a03l; s[31] = a03h; s[32] = a13l; s[33] = a13h; s[34] = a23l; s[35] = a23h; s[36] = a33l; s[37] = a33h; s[38] = a43l; s[39] = a43h;
	s[40] = a04l; s[41] = a04h; s[42] = a14l; s[43] = a14h; s[44] = a24l; s[45] = a24h; s[46] = a34l; s[47] = a34h; s[48] = a44l; s[49] = a44h;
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
