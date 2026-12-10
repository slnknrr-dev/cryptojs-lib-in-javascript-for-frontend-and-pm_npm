import { normalize, bytes, usages, usable, implementation, error, unutf8, nonempty, keyFormat } from '../../index.js';


// Async, like the original: the unwrapKey operation of the algorithm (AES-KW) or its decrypt,
// then importKey.
export function unwrapKey(format, wrappedKey, unwrappingKey, unwrapAlgorithm, unwrappedKeyAlgorithm, extractable, keyUsages) {
	return new Promise(resolve => {
		format = keyFormat(format);
		let alg, op = 'unwrapKey';
		try { alg = normalize(unwrapAlgorithm, op) } catch (e) { alg = normalize(unwrapAlgorithm, op = 'decrypt') }
		const imp = normalize(unwrappedKeyAlgorithm, 'importKey');
		wrappedKey = bytes(wrappedKey, 'wrappedKey');
		const list = usages(keyUsages);
		usable(unwrappingKey, alg, 'unwrapKey', 'unwrappingKey');
		let data = new Uint8Array(implementation(alg.name, op)(alg, unwrappingKey, wrappedKey));
		if (format === 'jwk') {
			try { data = JSON.parse(unutf8(data)) } catch (e) { throw error('DataError', 'The unwrapped key is not a valid JSON Web Key') }
			if (data === null || typeof data !== 'object') throw error('DataError', 'The unwrapped key is not a valid JSON Web Key');
		}
		const key = implementation(imp.name, 'importKey')(keyFormat(format, imp.name), data, imp, !!extractable, list);
		key.extractable = !!extractable;
		key.usages = list;
		resolve(nonempty(key));
	});
}
