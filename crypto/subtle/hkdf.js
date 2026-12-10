// HKDF (RFC 5869): extract with the salt, then expand with the info.
import { createKey, allow, error, hash, KEY } from '../../index.js';
import { hmac } from './hmac.js';

// raw only; never extractable
export function importKey(format, data, alg, extractable, usages) {
	if (format !== 'raw') throw error('NotSupportedError', 'HKDF: format ' + format + ' is not supported');
	allow(usages, ['deriveKey', 'deriveBits']);
	if (extractable) throw error('SyntaxError', 'HKDF keys are not extractable');
	return createKey('secret', false, { name: 'HKDF' }, usages, data);
}

export function validate(op, alg, length) {
	if (op !== 'deriveBits') return;
	if (length === null) throw error('OperationError', 'HKDF: length cannot be null');
	if (length % 8) throw error('OperationError', 'HKDF: length must be a multiple of 8');
	if (length / 8 > 255 * hash(alg.hash.name).size) throw error('OperationError', 'HKDF: length is too large for the hash');
}

export function deriveBits(alg, key, length) {
	validate('deriveBits', alg, length);
	const name = alg.hash.name, size = hash(name).size, n = length / 8;
	const prk = hmac(name, alg.salt, key[KEY]);
	const out = new Uint8Array(n), info = alg.info;
	const m = new Uint8Array(size + info.length + 1);
	let t = m.subarray(size);  // T(0) is empty
	for (let i = 1, p = 0; p < n; i++, p += size) {
		m.set(info, size);
		m[size + info.length] = i;
		const block = hmac(name, prk, t);
		out.set(n - p < size ? block.subarray(0, n - p) : block, p);
		m.set(block);
		t = m;
	}
	return out;
}

export function getKeyLength() {
	return null;
}
