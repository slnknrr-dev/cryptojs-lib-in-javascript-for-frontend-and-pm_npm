// AES-OCB (RFC 7253, OCB3). Nonce: up to 15 bytes; tag: 64, 96 or 128 bits, appended to the ciphertext.
import { error, KEY } from '../../index.js';
import { expand, encryptBlock, decryptBlock, keys } from './aes.js';

const k = keys('AES-OCB', 'OCB', ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey'], 'raw-secret');
export const generateKey = k.generateKey, importKey = k.importKey, exportKey = k.exportKey, getKeyLength = k.getKeyLength;

function params(alg) {
	if (alg.iv.length > 15) throw error('OperationError', 'AES-OCB: iv must be no more than 15 bytes');
	const tag = alg.tagLength === undefined ? 128 : alg.tagLength;
	if (tag !== 64 && tag !== 96 && tag !== 128) throw error('OperationError', 'AES-OCB: ' + tag + ' is not a valid tag length');
	return tag / 8;
}

export function validate(op, alg) {
	if (op === 'encrypt' || op === 'decrypt') params(alg);
	else k.validate(op, alg);
}

// doubling in GF(2^128), RFC 7253 2
function double(s) {
	const r = new Uint8Array(16);
	for (let i = 0; i < 15; i++) r[i] = (s[i] << 1) | (s[i + 1] >>> 7);
	r[15] = (s[15] << 1) ^ (s[0] & 0x80 ? 0x87 : 0);
	return r;
}

function xor(a, b) {
	for (let i = 0; i < 16; i++) a[i] ^= b[i];
	return a;
}

function ntz(i) {
	let n = 0;
	while (!(i & 1)) { i >>>= 1; n++; }
	return n;
}

// the key schedule and L_*, L_$, L_i (computed as needed)
function context(key) {
	const ks = expand(key), star = new Uint8Array(16);
	encryptBlock(ks, star, 0, star, 0);
	const L = [double(double(star))];
	return {
		ks: ks, star: star, dollar: double(star),
		l(i) { while (L.length <= i) L.push(double(L[L.length - 1])); return L[i]; },
		enc(b) { const r = new Uint8Array(16); encryptBlock(ks, b, 0, r, 0); return r; },
	};
}

function hashAad(c, a) {
	const sum = new Uint8Array(16), offset = new Uint8Array(16), m = a.length >>> 4;
	for (let i = 1; i <= m; i++) {
		xor(offset, c.l(ntz(i)));
		xor(sum, c.enc(xor(a.slice((i - 1) * 16, i * 16), offset)));
	}
	if (a.length & 15) {
		xor(offset, c.star);
		const t = new Uint8Array(16);
		t.set(a.subarray(m * 16));
		t[a.length & 15] = 0x80;
		xor(sum, c.enc(xor(t, offset)));
	}
	return sum;
}

// Offset_0 from the nonce, RFC 7253 4.2
function initialOffset(c, nonce, tagBytes) {
	const n = new Uint8Array(16);
	n[0] = ((tagBytes * 8) % 128) << 1;
	n[15 - nonce.length] |= 1;
	n.set(nonce, 16 - nonce.length);
	const bottom = n[15] & 63;
	n[15] &= 0xc0;
	const top = c.enc(n), stretch = new Uint8Array(24);
	stretch.set(top);
	for (let i = 0; i < 8; i++) stretch[16 + i] = top[i] ^ top[i + 1];
	const off = new Uint8Array(16), byte = bottom >>> 3, bit = bottom & 7;
	for (let i = 0; i < 16; i++) off[i] = (stretch[i + byte] << bit | (bit ? stretch[i + byte + 1] >>> (8 - bit) : 0)) & 255;
	return off;
}

// the shared part: returns { out, tag } for encrypting (src = plaintext) or decrypting (src = ciphertext)
function run(alg, key, src, encrypting, tagBytes) {
	const c = context(key[KEY]), offset = initialOffset(c, alg.iv, tagBytes);
	const checksum = new Uint8Array(16), out = new Uint8Array(src.length), m = src.length >>> 4, b = new Uint8Array(16);
	for (let i = 1; i <= m; i++) {
		const p = (i - 1) * 16;
		xor(offset, c.l(ntz(i)));
		for (let j = 0; j < 16; j++) b[j] = src[p + j] ^ offset[j];
		if (encrypting) encryptBlock(c.ks, b, 0, b, 0); else decryptBlock(c.ks, b, 0, b, 0);
		for (let j = 0; j < 16; j++) out[p + j] = b[j] ^ offset[j];
		xor(checksum, (encrypting ? src : out).subarray(p, p + 16));
	}
	const rest = src.length & 15;
	if (rest) {
		xor(offset, c.star);
		const pad = c.enc(offset), p = m * 16, t = new Uint8Array(16);
		for (let j = 0; j < rest; j++) out[p + j] = src[p + j] ^ pad[j];
		t.set((encrypting ? src : out).subarray(p));
		t[rest] = 0x80;
		xor(checksum, t);
	}
	const tag = xor(c.enc(xor(xor(checksum, offset), c.dollar)), hashAad(c, alg.additionalData || new Uint8Array(0)));
	return { out: out, tag: tag.subarray(0, tagBytes) };
}

export function encrypt(alg, key, data) {
	const tagBytes = params(alg), r = run(alg, key, data, true, tagBytes), res = new Uint8Array(data.length + tagBytes);
	res.set(r.out);
	res.set(r.tag, data.length);
	return res;
}

export function decrypt(alg, key, data) {
	const tagBytes = params(alg);
	if (data.length < tagBytes) throw error('OperationError', 'AES-OCB: data is shorter than the tag');
	const n = data.length - tagBytes, r = run(alg, key, data.subarray(0, n), false, tagBytes);
	let diff = 0;
	for (let i = 0; i < tagBytes; i++) diff |= r.tag[i] ^ data[n + i];
	if (diff) throw error('OperationError', 'AES-OCB: the tag does not match');
	return r.out;
}
