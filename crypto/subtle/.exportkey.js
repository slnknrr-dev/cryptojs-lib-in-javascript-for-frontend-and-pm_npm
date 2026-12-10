import { asKey, implementation, error, buffer } from '../../index.js';

const FORMATS = ['raw', 'spki', 'pkcs8', 'jwk'];

// Async, like the original: a JsonWebKey object for 'jwk', an ArrayBuffer otherwise.
export function exportKey(format, key) {
	return new Promise(resolve => {
		format = String(format);
		if (FORMATS.indexOf(format) < 0) throw new TypeError("format: '" + format + "' is not a valid KeyFormat");
		asKey(key);
		const f = implementation(key.algorithm.name, 'exportKey');
		if (!key.extractable) throw error('InvalidAccessError', 'key is not extractable');
		const r = f(format, key);
		resolve(format === 'jwk' ? r : buffer(r));
	});
}
