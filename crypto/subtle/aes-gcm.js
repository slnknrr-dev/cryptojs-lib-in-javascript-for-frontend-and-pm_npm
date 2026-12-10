// AES-GCM (SP 800-38D). The tag is appended to the ciphertext, as in Web Crypto.
// GHASH multiplies bit by bit in GF(2^128) on four 32-bit words (big-endian, word 0 highest).
import { error, KEY } from '../../index.js';
import { expand, encryptBlock, keys } from './aes.js';

const k = keys('AES-GCM', 'GCM', ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']);
export const generateKey = k.generateKey, importKey = k.importKey, exportKey = k.exportKey, getKeyLength = k.getKeyLength;

const TAGS = [32, 64, 96, 104, 112, 120, 128];

function word(b, i) {
	return (b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3];
}

// Y = (Y xor block) * H; Y and H: Int32Array(4). block: 16 bytes at b[i], missing bytes are zero.
function ghash(Y, H, b, i, len) {
	let x0, x1, x2, x3;
	if (len >= 16) { x0 = word(b, i); x1 = word(b, i + 4); x2 = word(b, i + 8); x3 = word(b, i + 12); }
	else {
		const t = new Uint8Array(16);
		for (let j = 0; j < len; j++) t[j] = b[i + j];
		x0 = word(t, 0); x1 = word(t, 4); x2 = word(t, 8); x3 = word(t, 12);
	}
	x0 ^= Y[0]; x1 ^= Y[1]; x2 ^= Y[2]; x3 ^= Y[3];
	let z0 = 0, z1 = 0, z2 = 0, z3 = 0, v0 = H[0], v1 = H[1], v2 = H[2], v3 = H[3];
	for (let j = 0; j < 128; j++) {
		const w = j < 32 ? x0 : j < 64 ? x1 : j < 96 ? x2 : x3;
		if ((w >>> (31 - (j & 31))) & 1) { z0 ^= v0; z1 ^= v1; z2 ^= v2; z3 ^= v3; }
		const lsb = v3 & 1;
		v3 = (v3 >>> 1) | (v2 << 31); v2 = (v2 >>> 1) | (v1 << 31); v1 = (v1 >>> 1) | (v0 << 31); v0 >>>= 1;
		if (lsb) v0 ^= 0xe1000000;
	}
	Y[0] = z0; Y[1] = z1; Y[2] = z2; Y[3] = z3;
}

function ghashAll(Y, H, b) {
	for (let p = 0; p < b.length; p += 16) ghash(Y, H, b, p, b.length - p);
}

// 64-bit big-endian bit lengths of A and C, as one GHASH block
function lengths(a, c) {
	const t = new Uint8Array(16), put = (o, n) => {
		const hi = Math.floor(n / 0x20000000), lo = (n << 3) >>> 0;
		t[o] = hi >>> 24; t[o + 1] = hi >>> 16; t[o + 2] = hi >>> 8; t[o + 3] = hi;
		t[o + 4] = lo >>> 24; t[o + 5] = lo >>> 16; t[o + 6] = lo >>> 8; t[o + 7] = lo;
	};
	put(0, a); put(8, c);
	return t;
}

function params(alg) {
	const tagBits = alg.tagLength === undefined ? 128 : alg.tagLength;
	if (TAGS.indexOf(tagBits) < 0) throw error('OperationError', 'AES-GCM: ' + tagBits + ' is not a valid tag length');
	if (!alg.iv.length) throw error('OperationError', 'AES-GCM: iv cannot be empty');
	return tagBits;
}

export function validate(op, alg) {
	if (op === 'encrypt' || op === 'decrypt') params(alg);
	else k.validate(op, alg);
}

// The shared part: H, J0, the CTR stream from inc32(J0) applied to `src`, and the full tag.
function run(alg, key, src, encrypting) {
	const tagBits = params(alg);
	const iv = alg.iv, aad = alg.additionalData || new Uint8Array(0);
	const ks = expand(key[KEY]);

	const h = new Uint8Array(16);
	encryptBlock(ks, h, 0, h, 0);
	const H = Int32Array.of(word(h, 0), word(h, 4), word(h, 8), word(h, 12));

	let j0 = new Uint8Array(16);
	if (iv.length === 12) { j0.set(iv); j0[15] = 1; }
	else {
		const Y = new Int32Array(4);
		ghashAll(Y, H, iv);
		ghash(Y, H, lengths(0, iv.length), 0, 16);
		for (let i = 0; i < 4; i++) { j0[i * 4] = Y[i] >>> 24; j0[i * 4 + 1] = Y[i] >>> 16; j0[i * 4 + 2] = Y[i] >>> 8; j0[i * 4 + 3] = Y[i]; }
	}

	// CTR from inc32(J0): only the last 32 bits count
	const n = src.length, out = new Uint8Array(n), ctr = Uint8Array.from(j0), stream = new Uint8Array(16);
	for (let p = 0; p < n; p += 16) {
		// ++ on a Uint8Array element yields 256, not 0: compare the stored value
		for (let i = 15; i >= 12; i--) if ((ctr[i] = (ctr[i] + 1) & 255) !== 0) break;
		encryptBlock(ks, ctr, 0, stream, 0);
		for (let i = 0, end = Math.min(16, n - p); i < end; i++) out[p + i] = src[p + i] ^ stream[i];
	}

	const c = encrypting ? out : src, Y = new Int32Array(4);
	ghashAll(Y, H, aad);
	ghashAll(Y, H, c);
	ghash(Y, H, lengths(aad.length, c.length), 0, 16);
	encryptBlock(ks, j0, 0, j0, 0);
	const tag = new Uint8Array(tagBits / 8);
	for (let i = 0; i < tag.length; i++) tag[i] = j0[i] ^ (Y[i >>> 2] >>> ((3 - (i & 3)) << 3));
	return { out: out, tag: tag };
}

export function encrypt(alg, key, data) {
	const r = run(alg, key, data, true), res = new Uint8Array(r.out.length + r.tag.length);
	res.set(r.out);
	res.set(r.tag, r.out.length);
	return res;
}

export function decrypt(alg, key, data) {
	const tagBytes = (alg.tagLength === undefined ? 128 : alg.tagLength) / 8;
	if (TAGS.indexOf(tagBytes * 8) >= 0 && data.length < tagBytes) throw error('OperationError', 'AES-GCM: data is shorter than the tag');
	const r = run(alg, key, data.subarray(0, data.length - tagBytes), false), given = data.subarray(data.length - tagBytes);
	let diff = 0;
	for (let i = 0; i < r.tag.length; i++) diff |= r.tag[i] ^ given[i];
	if (diff) throw error('OperationError', 'AES-GCM: the tag does not match');
	return r.out;
}
