import { normalize, bytes, usable, implementation } from '../../index.js';

// Async, like the original: resolves with a boolean, every error rejects.
export function verify(algorithm, key, signature, data) {
	return new Promise(resolve => {
		const alg = normalize(algorithm, 'verify');
		signature = bytes(signature, 'signature');
		data = bytes(data);
		usable(key, alg, 'verify');
		resolve(!!implementation(alg.name, 'verify')(alg, key, signature, data));
	});
}
