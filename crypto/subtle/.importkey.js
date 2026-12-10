import { normalize, bytes, usages, implementation, nonempty } from '../../index.js';

const FORMATS = ['raw', 'spki', 'pkcs8', 'jwk'];

// Async, like the original. keyData: a JsonWebKey object for 'jwk', bytes otherwise.
export function importKey(format, keyData, algorithm, extractable, keyUsages) {
	return new Promise(resolve => {
		format = String(format);
		if (FORMATS.indexOf(format) < 0) throw new TypeError("format: '" + format + "' is not a valid KeyFormat");
		const alg = normalize(algorithm, 'importKey');
		if (format === 'jwk') {
			if (keyData === null || typeof keyData !== 'object') throw new TypeError("keyData: not a JsonWebKey");
		} else keyData = bytes(keyData, 'keyData');
		const list = usages(keyUsages);
		const key = implementation(alg.name, 'importKey')(format, keyData, alg, !!extractable, list);
		key.extractable = !!extractable;
		key.usages = list;
		resolve(nonempty(key));
	});
}
