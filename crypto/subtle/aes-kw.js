// AES-KW (RFC 3394): only wrapKey / unwrapKey, as in Web Crypto.
import { error, KEY } from '../../index.js';
import { expand, encryptBlock, decryptBlock, keys } from './aes.js';

const k = keys('AES-KW', 'KW', ['wrapKey', 'unwrapKey']);
export const generateKey = k.generateKey, importKey = k.importKey, exportKey = k.exportKey, getKeyLength = k.getKeyLength, validate = k.validate;

// B = A || R[i]; A ^= t on its low 32 bits (t < 2^32 for any realistic key)
function xorT(b, t) {
	b[4] ^= t >>> 24; b[5] ^= t >>> 16; b[6] ^= t >>> 8; b[7] ^= t;
}

export function wrapKey(alg, key, data) {
	const len = data.length;
	if (len % 8 || len < 16) throw error('OperationError', 'AES-KW: data must be a multiple of 8 bytes, at least 16');
	const ks = expand(key[KEY]), n = len / 8, r = new Uint8Array(8 + len), b = new Uint8Array(16);
	r.fill(0xa6, 0, 8);
	r.set(data, 8);
	for (let j = 0; j < 6; j++) for (let i = 1; i <= n; i++) {
		b.set(r.subarray(0, 8));
		b.set(r.subarray(i * 8, i * 8 + 8), 8);
		encryptBlock(ks, b, 0, b, 0);
		xorT(b, n * j + i);
		r.set(b.subarray(0, 8));
		r.set(b.subarray(8), i * 8);
	}
	return r;
}

export function unwrapKey(alg, key, data) {
	const len = data.length;
	if (len % 8 || len < 24) throw error('OperationError', 'AES-KW: data must be a multiple of 8 bytes, at least 24');
	const ks = expand(key[KEY]), n = len / 8 - 1, r = Uint8Array.from(data), b = new Uint8Array(16);
	for (let j = 5; j >= 0; j--) for (let i = n; i >= 1; i--) {
		b.set(r.subarray(0, 8));
		xorT(b, n * j + i);
		b.set(r.subarray(i * 8, i * 8 + 8), 8);
		decryptBlock(ks, b, 0, b, 0);
		r.set(b.subarray(0, 8));
		r.set(b.subarray(8), i * 8);
	}
	let bad = 0;
	for (let i = 0; i < 8; i++) bad |= r[i] ^ 0xa6;
	if (bad) throw error('OperationError', 'AES-KW: integrity check failed');
	return r.subarray(8);
}
