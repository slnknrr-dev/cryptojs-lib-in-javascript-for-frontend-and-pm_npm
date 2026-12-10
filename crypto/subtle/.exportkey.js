import { asKey, implementation, error, buffer, keyFormat } from '../../index.js';

// Async, like the original: a JsonWebKey object for 'jwk', an ArrayBuffer otherwise.
export function exportKey(format, key) {
	return new Promise(resolve => {
		format = keyFormat(format);
		asKey(key);
		const f = implementation(key.algorithm.name, 'exportKey');
		if (!key.extractable) throw error('InvalidAccessError', 'key is not extractable');
		const r = f(keyFormat(format, key.algorithm.name), key);
		resolve(format === 'jwk' ? r : buffer(r));
	});
}
