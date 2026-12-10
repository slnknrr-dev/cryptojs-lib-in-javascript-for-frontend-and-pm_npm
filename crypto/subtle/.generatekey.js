import { normalize, usages, implementation, nonempty } from '../../index.js';

// Async, like the original: resolves with a CryptoKey or { publicKey, privateKey }.
export function generateKey(algorithm, extractable, keyUsages) {
	return new Promise(resolve => {
		const alg = normalize(algorithm, 'generateKey');
		const list = usages(keyUsages);
		resolve(nonempty(implementation(alg.name, 'generateKey')(alg, !!extractable, list)));
	});
}
