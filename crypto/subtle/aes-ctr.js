// AES-CTR (SP 800-38A): only the low `length` bits of the counter block count, modulo 2^length.
import { error, KEY } from '../../index.js';
import { expand, encryptBlock, keys } from './aes.js';

const k = keys('AES-CTR', 'CTR', ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']);
export const generateKey = k.generateKey, importKey = k.importKey, exportKey = k.exportKey, getKeyLength = k.getKeyLength;

// add 1 to the low `bits` bits of the 16-byte counter, wrapping inside them
function increment(ctr, bits) {
	for (let i = 15; bits > 0; i--, bits -= 8) {
		const mask = bits >= 8 ? 255 : (1 << bits) - 1, v = (ctr[i] & mask) + 1;
		ctr[i] = (ctr[i] & ~mask) | (v & mask);
		if (v <= mask) return;
	}
}

function params(alg) {
	if (alg.counter.length !== 16) throw error('OperationError', 'AES-CTR: counter must be 16 bytes');
	const bits = alg.length;
	if (bits < 1 || bits > 128) throw error('OperationError', 'AES-CTR: length must be between 1 and 128');
	return bits;
}

export function validate(op, alg) {
	if (op === 'encrypt' || op === 'decrypt') params(alg);
	else k.validate(op, alg);
}

// encrypt and decrypt are the same operation
export function encrypt(alg, key, data) {
	const bits = params(alg);
	const n = data.length, blocks = Math.ceil(n / 16);
	if (bits < 53 && blocks > Math.pow(2, bits)) throw error('OperationError', 'AES-CTR: the counter would repeat');
	const ks = expand(key[KEY]), ctr = Uint8Array.from(alg.counter), stream = new Uint8Array(16), out = new Uint8Array(n);
	for (let p = 0; p < n; p += 16) {
		encryptBlock(ks, ctr, 0, stream, 0);
		for (let i = 0, end = Math.min(16, n - p); i < end; i++) out[p + i] = data[p + i] ^ stream[i];
		increment(ctr, bits);
	}
	return out;
}

export const decrypt = encrypt;
