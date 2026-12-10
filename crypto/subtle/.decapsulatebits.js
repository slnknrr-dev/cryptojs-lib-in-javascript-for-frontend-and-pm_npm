import { normalize, bytes, usable, implementation, buffer } from '../../index.js';

// Async, like the original: resolves with the shared secret as an ArrayBuffer.
export function decapsulateBits(decapsulationAlgorithm, decapsulationKey, ciphertext) {
	return new Promise(resolve => {
		const alg = normalize(decapsulationAlgorithm, 'decapsulate');
		ciphertext = bytes(ciphertext, 'ciphertext');
		usable(decapsulationKey, alg, 'decapsulateBits', 'decapsulationKey');
		resolve(buffer(implementation(alg.name, 'decapsulate')(alg, decapsulationKey, ciphertext)));
	});
}
