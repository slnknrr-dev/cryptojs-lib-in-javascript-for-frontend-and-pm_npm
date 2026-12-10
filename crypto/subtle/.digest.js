import { normalize, bytes, implementation, buffer } from '../../index.js';

// Async, like the original: every error rejects the promise.
export function digest(algorithm, data) {
	return new Promise(resolve => {
		const alg = normalize(algorithm, 'digest');
		data = bytes(data);
		resolve(buffer(implementation(alg.name, 'digest')(alg, data)));
	});
}
