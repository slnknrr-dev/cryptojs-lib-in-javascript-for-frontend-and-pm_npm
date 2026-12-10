import { normalize, bytes, usages, implementation, nonempty, keyFormat } from '../../index.js';

// Async, like the original. keyData: a JsonWebKey object for 'jwk', bytes otherwise.
export function importKey(format, keyData, algorithm, extractable, keyUsages) {
	return new Promise(resolve => {
		format = keyFormat(format);
		const alg = normalize(algorithm, 'importKey');
		if (format === 'jwk') {
			if (keyData === null || typeof keyData !== 'object') throw new TypeError("keyData: not a JsonWebKey");
		} else keyData = bytes(keyData, 'keyData');
		const list = usages(keyUsages);
		const key = implementation(alg.name, 'importKey')(keyFormat(format, alg.name), keyData, alg, !!extractable, list);
		key.extractable = !!extractable;
		key.usages = list;
		resolve(nonempty(key));
	});
}
