import { normalize, bytes, usable, implementation, buffer } from '../../index.js';

// Async, like the original: every error rejects the promise.
export function encrypt(algorithm, key, data) {
	return new Promise(resolve => {
		const alg = normalize(algorithm, 'encrypt');
		data = bytes(data);
		usable(key, alg, 'encrypt');
		resolve(buffer(implementation(alg.name, 'encrypt')(alg, key, data)));
	});
}
