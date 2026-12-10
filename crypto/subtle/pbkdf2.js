// PBKDF2 (RFC 8018) with HMAC. The padded keys are prepared once; each iteration hashes
// a fixed buffer, without HMAC setup.
import { createKey, allow, error, hash, KEY } from '../../index.js';

// raw only; never extractable
export function importKey(format, data, alg, extractable, usages) {
	if (format !== 'raw') throw error('NotSupportedError', 'PBKDF2: format ' + format + ' is not supported');
	allow(usages, ['deriveKey', 'deriveBits']);
	if (extractable) throw error('SyntaxError', 'PBKDF2 keys are not extractable');
	return createKey('secret', false, { name: 'PBKDF2' }, usages, data);
}

export function validate(op, alg, length) {
	if (op !== 'deriveBits') return;
	if (length === null) throw error('OperationError', 'PBKDF2: length cannot be null');
	if (length % 8) throw error('OperationError', 'PBKDF2: length must be a multiple of 8');
	if (alg.iterations === 0) throw error('OperationError', 'PBKDF2: iterations cannot be zero');
}

export function deriveBits(alg, key, length) {
	validate('deriveBits', alg, length);
	const h = hash(alg.hash.name), f = h.f, B = h.block, S = h.size, n = length / 8;
	const c = alg.iterations, salt = alg.salt;
	let k = key[KEY];
	if (k.length > B) k = f(k);

	// first: ipad || salt || INT(i); inner: ipad || U; outer: opad || inner hash
	const first = new Uint8Array(B + salt.length + 4), inner = new Uint8Array(B + S), outer = new Uint8Array(B + S);
	for (let i = 0; i < B; i++) {
		const b = i < k.length ? k[i] : 0;
		first[i] = inner[i] = b ^ 0x36;
		outer[i] = b ^ 0x5c;
	}
	first.set(salt, B);

	const out = new Uint8Array(n);
	for (let i = 1, p = 0; p < n; i++, p += S) {
		const q = B + salt.length;
		first[q] = i >>> 24; first[q + 1] = i >>> 16; first[q + 2] = i >>> 8; first[q + 3] = i;
		outer.set(f(first), B);
		let u = f(outer);
		const t = u.slice();
		for (let j = 1; j < c; j++) {
			inner.set(u, B);
			outer.set(f(inner), B);
			u = f(outer);
			for (let x = 0; x < S; x++) t[x] ^= u[x];
		}
		out.set(n - p < S ? t.subarray(0, n - p) : t, p);
	}
	return out;
}

export function getKeyLength() {
	return null;
}
