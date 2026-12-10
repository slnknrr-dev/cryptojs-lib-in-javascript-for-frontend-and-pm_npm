import { normalize, asKey, usable, implementation, error, utf8, buffer, keyFormat } from '../../index.js';


// Async, like the original: export the key, then the wrapKey operation of the algorithm
// (AES-KW) or its encrypt.
export function wrapKey(format, key, wrappingKey, wrapAlgorithm) {
	return new Promise(resolve => {
		format = keyFormat(format);
		let alg, op = 'wrapKey';
		try { alg = normalize(wrapAlgorithm, op) } catch (e) { alg = normalize(wrapAlgorithm, op = 'encrypt') }
		usable(wrappingKey, alg, 'wrapKey', 'wrappingKey');
		asKey(key);
		const exp = implementation(key.algorithm.name, 'exportKey');
		if (!key.extractable) throw error('InvalidAccessError', 'key is not extractable');
		const r = exp(keyFormat(format, key.algorithm.name), key);
		const data = format === 'jwk' ? utf8(JSON.stringify(r)) : new Uint8Array(r);
		resolve(buffer(implementation(alg.name, op)(alg, wrappingKey, data)));
	});
}
