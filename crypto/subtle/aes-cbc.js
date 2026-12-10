// AES-CBC with PKCS#7 padding (SP 800-38A, RFC 5652).
import { error, KEY } from '../../index.js';
import { expand, encryptBlock, decryptBlock, keys } from './aes.js';

const k = keys('AES-CBC', 'CBC', ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']);
export const generateKey = k.generateKey, importKey = k.importKey, exportKey = k.exportKey, getKeyLength = k.getKeyLength;

function iv(alg) {
	if (alg.iv.length !== 16) throw error('OperationError', 'AES-CBC: iv must be 16 bytes');
	return alg.iv;
}

export function validate(op, alg) {
	if (op === 'encrypt' || op === 'decrypt') iv(alg);
	else k.validate(op, alg);
}

export function encrypt(alg, key, data) {
	const v = iv(alg), ks = expand(key[KEY]);
	const n = data.length, pad = 16 - (n & 15), out = new Uint8Array(n + pad);
	out.set(data);
	out.fill(pad, n);
	for (let p = 0; p < out.length; p += 16) {
		for (let i = 0; i < 16; i++) out[p + i] ^= p ? out[p - 16 + i] : v[i];
		encryptBlock(ks, out, p, out, p);
	}
	return out;
}

export function decrypt(alg, key, data) {
	const v = iv(alg), n = data.length;
	if (!n || n & 15) throw error('OperationError', 'AES-CBC: data length must be a non-zero multiple of 16');
	const ks = expand(key[KEY]), out = new Uint8Array(n);
	for (let p = 0; p < n; p += 16) {
		decryptBlock(ks, data, p, out, p);
		for (let i = 0; i < 16; i++) out[p + i] ^= p ? data[p - 16 + i] : v[i];
	}
	const pad = out[n - 1];
	let bad = pad < 1 || pad > 16 ? 1 : 0;
	for (let i = 1; i <= 16; i++) if (i <= pad && out[n - i] !== pad) bad = 1;
	if (bad) throw error('OperationError', 'AES-CBC: bad padding');
	return out.subarray(0, n - pad);
}
