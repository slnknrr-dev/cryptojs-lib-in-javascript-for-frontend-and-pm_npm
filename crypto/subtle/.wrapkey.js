import { normalize, asKey, usable, implementation, error, utf8, buffer } from '../../index.js';

const FORMATS = ['raw', 'spki', 'pkcs8', 'jwk'];

// Async, like the original: export the key, then the wrapKey operation of the algorithm
// (AES-KW) or its encrypt.
export function wrapKey(format, key, wrappingKey, wrapAlgorithm) {
	return new Promise(resolve => {
		format = String(format);
		if (FORMATS.indexOf(format) < 0) throw new TypeError("format: '" + format + "' is not a valid KeyFormat");
		let alg, op = 'wrapKey';
		try { alg = normalize(wrapAlgorithm, op) } catch (e) { alg = normalize(wrapAlgorithm, op = 'encrypt') }
		usable(wrappingKey, alg, 'wrapKey', 'wrappingKey');
		asKey(key);
		const exp = implementation(key.algorithm.name, 'exportKey');
		if (!key.extractable) throw error('InvalidAccessError', 'key is not extractable');
		const r = exp(format, key);
		const data = format === 'jwk' ? utf8(JSON.stringify(r)) : new Uint8Array(r);
		resolve(buffer(implementation(alg.name, op)(alg, wrappingKey, data)));
	});
}
