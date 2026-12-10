// ChaCha20-Poly1305 (RFC 8439): AEAD with a 256-bit key, a 96-bit nonce and a 128-bit tag.
import { createKey, allow, error, KEY } from '../../index.js';
import { getRandomValues } from '../.getrandomvalues.js';
import { b64u, unb64u, check } from './jwk.js';

const USAGES = ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey'];
const NAME = 'ChaCha20-Poly1305';

function le32(b, i) {
	return b[i] | b[i + 1] << 8 | b[i + 2] << 16 | b[i + 3] << 24;
}

// the ChaCha20 state words: constants, key, counter, nonce
function state(key, nonce) {
	const s = new Int32Array(16);
	s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
	for (let i = 0; i < 8; i++) s[4 + i] = le32(key, 4 * i);
	for (let i = 0; i < 3; i++) s[13 + i] = le32(nonce, 4 * i);
	return s;
}

const x = new Int32Array(16);

function quarter(a, b, c, d) {
	let t;
	x[a] += x[b]; t = x[d] ^ x[a]; x[d] = t << 16 | t >>> 16;
	x[c] += x[d]; t = x[b] ^ x[c]; x[b] = t << 12 | t >>> 20;
	x[a] += x[b]; t = x[d] ^ x[a]; x[d] = t << 8 | t >>> 24;
	x[c] += x[d]; t = x[b] ^ x[c]; x[b] = t << 7 | t >>> 25;
}

// one 64-byte block for counter into out (Uint8Array(64))
function block(s, counter, out) {
	s[12] = counter;
	x.set(s);
	for (let i = 0; i < 10; i++) {
		quarter(0, 4, 8, 12); quarter(1, 5, 9, 13); quarter(2, 6, 10, 14); quarter(3, 7, 11, 15);
		quarter(0, 5, 10, 15); quarter(1, 6, 11, 12); quarter(2, 7, 8, 13); quarter(3, 4, 9, 14);
	}
	for (let i = 0; i < 16; i++) {
		const v = x[i] + s[i];
		out[4 * i] = v; out[4 * i + 1] = v >>> 8; out[4 * i + 2] = v >>> 16; out[4 * i + 3] = v >>> 24;
	}
}

// data xor the key stream from counter 1
function chacha20(s, data) {
	const out = new Uint8Array(data.length), ks = new Uint8Array(64);
	for (let p = 0, c = 1; p < data.length; p += 64, c++) {
		block(s, c, ks);
		for (let i = 0, end = Math.min(64, data.length - p); i < end; i++) out[p + i] = data[p + i] ^ ks[i];
	}
	return out;
}

// Poly1305 on 13-bit limbs: h and r are 10 limbs (130 bits); 2^130 = 5 mod p.
function limbs(b, i, n, hibit) {
	// n bytes of b at i, little-endian, plus 2^(8n) when hibit
	const t = new Uint8Array(17);
	for (let j = 0; j < n; j++) t[j] = b[i + j];
	if (hibit) t[n] = 1;
	const r = new Float64Array(10);
	for (let j = 0; j < 10; j++) {
		const bit = 13 * j, byte = bit >>> 3, sh = bit & 7;
		r[j] = ((t[byte] | t[byte + 1] << 8 | (byte + 2 < 17 ? t[byte + 2] << 16 : 0)) >>> sh) & 0x1fff;
	}
	return r;
}

function carry(h) {
	let c = 0;
	for (let i = 0; i < 10; i++) {
		h[i] += c;
		c = Math.floor(h[i] / 8192);
		h[i] -= c * 8192;
	}
	return c;
}

export function poly1305(key, m) {
	const kr = Uint8Array.from(key.subarray(0, 16));
	kr[3] &= 15; kr[7] &= 15; kr[11] &= 15; kr[15] &= 15; kr[4] &= 252; kr[8] &= 252; kr[12] &= 252;
	const r = limbs(kr, 0, 16, false), r5 = r.map(v => v * 5), h = new Float64Array(10), d = new Float64Array(10);
	for (let p = 0; p < m.length; p += 16) {
		const n = Math.min(16, m.length - p), blk = limbs(m, p, n, true);
		for (let i = 0; i < 10; i++) h[i] += blk[i];
		for (let i = 0; i < 10; i++) {
			let s = 0;
			for (let j = 0; j <= i; j++) s += h[j] * r[i - j];
			for (let j = i + 1; j < 10; j++) s += h[j] * r5[i + 10 - j];
			d[i] = s;
		}
		h.set(d);
		// carry() changes h[0]: call it before reading h[0]
		for (let k = 0; k < 2; k++) { const c = carry(h); h[0] += c * 5; }
	}
	// full reduction: h mod p, then + s mod 2^128
	for (let c; (c = carry(h));) h[0] += c * 5;
	const g = Float64Array.from(h);
	g[0] += 5;
	if (carry(g)) h.set(g);
	const out = new Uint8Array(16);
	let acc = 0, bits = 0, o = 0;
	for (let i = 0; i < 10 && o < 16; i++) {
		acc += h[i] * Math.pow(2, bits);
		bits += 13;
		while (bits >= 8 && o < 16) { out[o++] = acc % 256; acc = Math.floor(acc / 256); bits -= 8; }
	}
	let c = 0;
	for (let i = 0; i < 16; i++) { c += out[i] + key[16 + i]; out[i] = c & 255; c >>>= 8; }
	return out;
}

function pad16(n) {
	return (16 - (n & 15)) & 15;
}

function tag(s, aad, ct) {
	const otk = new Uint8Array(64);
	block(s, 0, otk);
	const m = new Uint8Array(aad.length + pad16(aad.length) + ct.length + pad16(ct.length) + 16);
	m.set(aad);
	let p = aad.length + pad16(aad.length);
	m.set(ct, p);
	p += ct.length + pad16(ct.length);
	for (const [n, o] of [[aad.length, p], [ct.length, p + 8]]) {
		m[o] = n; m[o + 1] = n >>> 8; m[o + 2] = n >>> 16; m[o + 3] = n >>> 24;
		const hi = Math.floor(n / 4294967296);
		m[o + 4] = hi; m[o + 5] = hi >>> 8; m[o + 6] = hi >>> 16; m[o + 7] = hi >>> 24;
	}
	return poly1305(otk.subarray(0, 32), m);
}

function params(alg) {
	if (alg.iv.length !== 12) throw error('OperationError', NAME + ': iv must be 12 bytes');
	if (alg.tagLength !== undefined && alg.tagLength !== 128) throw error('OperationError', NAME + ': tagLength must be 128');
}

export function validate(op, alg) {
	if (op === 'encrypt' || op === 'decrypt') params(alg);
}

export function encrypt(alg, key, data) {
	params(alg);
	const s = state(key[KEY], alg.iv), ct = chacha20(s, data), out = new Uint8Array(ct.length + 16);
	out.set(ct);
	out.set(tag(s, alg.additionalData || new Uint8Array(0), ct), ct.length);
	return out;
}

export function decrypt(alg, key, data) {
	params(alg);
	if (data.length < 16) throw error('OperationError', NAME + ': data is shorter than the tag');
	const s = state(key[KEY], alg.iv), ct = data.subarray(0, data.length - 16);
	const t = tag(s, alg.additionalData || new Uint8Array(0), ct);
	let diff = 0;
	for (let i = 0; i < 16; i++) diff |= t[i] ^ data[ct.length + i];
	if (diff) throw error('OperationError', NAME + ': the tag does not match');
	return chacha20(s, ct);
}

export function generateKey(alg, extractable, usages) {
	allow(usages, USAGES);
	return createKey('secret', extractable, { name: NAME }, usages, getRandomValues(new Uint8Array(32)));
}

export function importKey(format, data, alg, extractable, usages) {
	allow(usages, USAGES);
	if (format === 'jwk') {
		check(data, 'oct', 'enc', usages, extractable);
		if (data.k === undefined) throw error('DataError', 'JWK member k is required');
		const k = unb64u(data.k, 'k');
		if (k.length !== 32) throw error('DataError', NAME + ': the key must be 256 bits');
		if (data.alg !== undefined && data.alg !== 'C20P') throw error('DataError', 'JWK member alg does not match the algorithm');
		data = k;
	} else if (format !== 'raw-secret') throw error('NotSupportedError', NAME + ': format ' + format + ' is not supported');
	if (data.length !== 32) throw error('DataError', NAME + ': the key must be 256 bits');
	return createKey('secret', extractable, { name: NAME }, usages, data);
}

export function exportKey(format, key) {
	const k = key[KEY];
	if (format === 'raw-secret') return Uint8Array.from(k);
	if (format === 'jwk') return { kty: 'oct', k: b64u(k), alg: 'C20P', key_ops: Array.from(key.usages), ext: key.extractable };
	throw error('NotSupportedError', NAME + ': format ' + format + ' is not supported');
}

export function getKeyLength() {
	return 256;
}
