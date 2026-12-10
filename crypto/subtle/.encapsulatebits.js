import { normalize, usable, implementation, buffer } from '../../index.js';

// Async, like the original: resolves with { sharedKey: ArrayBuffer, ciphertext: ArrayBuffer }.
export function encapsulateBits(encapsulationAlgorithm, encapsulationKey) {
	return new Promise(resolve => {
		const alg = normalize(encapsulationAlgorithm, 'encapsulate');
		usable(encapsulationKey, alg, 'encapsulateBits', 'encapsulationKey');
		const r = implementation(alg.name, 'encapsulate')(alg, encapsulationKey);
		resolve({ sharedKey: buffer(r.sharedKey), ciphertext: buffer(r.ciphertext) });
	});
}
