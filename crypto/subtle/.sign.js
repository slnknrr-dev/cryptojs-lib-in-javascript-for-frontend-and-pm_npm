import { normalize, bytes, usable, implementation, buffer } from '../../index.js';

// Async, like the original: every error rejects the promise.
export function sign(algorithm, key, data) {
	return new Promise(resolve => {
		const alg = normalize(algorithm, 'sign');
		data = bytes(data);
		usable(key, alg, 'sign');
		resolve(buffer(implementation(alg.name, 'sign')(alg, key, data)));
	});
}
