import { normalize, bytes, usable, implementation, buffer } from '../../index.js';

// Async, like the original: every error rejects the promise.
export function decrypt(algorithm, key, data) {
	return new Promise(resolve => {
		const alg = normalize(algorithm, 'decrypt');
		data = bytes(data);
		usable(key, alg, 'decrypt');
		resolve(buffer(implementation(alg.name, 'decrypt')(alg, key, data)));
	});
}
