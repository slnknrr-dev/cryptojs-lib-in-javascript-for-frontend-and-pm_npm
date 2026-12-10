import { normalize, usable, implementation, buffer } from '../../index.js';

// Async, like the original: resolves with { ciphertext: ArrayBuffer, sharedKey: ArrayBuffer }.
export function encapsulateBits(encapsulationAlgorithm, encapsulationKey) {
	return new Promise(resolve => {
		const alg = normalize(encapsulationAlgorithm, 'encapsulate');
		usable(encapsulationKey, alg, 'encapsulateBits', 'encapsulationKey');
		const r = implementation(alg.name, 'encapsulate')(alg, encapsulationKey);
		resolve({ ciphertext: buffer(r.ciphertext), sharedKey: buffer(r.sharedKey) });
	});
}
