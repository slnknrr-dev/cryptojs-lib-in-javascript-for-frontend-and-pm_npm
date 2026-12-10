import { normalize, bytes, usages, usable, implementation, error, keyFormat } from '../../index.js';

// Async, like the original: resolves with the shared CryptoKey.
export function decapsulateKey(decapsulationAlgorithm, decapsulationKey, ciphertext, sharedKeyAlgorithm, extractable, keyUsages) {
	return new Promise(resolve => {
		const alg = normalize(decapsulationAlgorithm, 'decapsulate');
		const imp = normalize(sharedKeyAlgorithm, 'importKey');
		ciphertext = bytes(ciphertext, 'ciphertext');
		const list = usages(keyUsages);
		usable(decapsulationKey, alg, 'decapsulateKey', 'decapsulationKey');
		const secret = implementation(alg.name, 'decapsulate')(alg, decapsulationKey, ciphertext);
		const key = implementation(imp.name, 'importKey')(keyFormat('raw-secret', imp.name), new Uint8Array(secret), imp, !!extractable, list);
		if (!list.length) throw error('SyntaxError', 'Usages cannot be empty when creating a key');
		key.extractable = !!extractable;
		key.usages = list;
		resolve(key);
	});
}
