import { normalize, usages, usable, implementation, error, buffer, keyFormat } from '../../index.js';

// Async, like the original: resolves with { ciphertext: ArrayBuffer, sharedKey: CryptoKey }.
export function encapsulateKey(encapsulationAlgorithm, encapsulationKey, sharedKeyAlgorithm, extractable, keyUsages) {
	return new Promise(resolve => {
		const alg = normalize(encapsulationAlgorithm, 'encapsulate');
		const imp = normalize(sharedKeyAlgorithm, 'importKey');
		const list = usages(keyUsages);
		usable(encapsulationKey, alg, 'encapsulateKey', 'encapsulationKey');
		const r = implementation(alg.name, 'encapsulate')(alg, encapsulationKey);
		const key = implementation(imp.name, 'importKey')(keyFormat('raw-secret', imp.name), r.sharedKey, imp, !!extractable, list);
		if (!list.length) throw error('SyntaxError', 'Usages cannot be empty when creating a key');
		key.extractable = !!extractable;
		key.usages = list;
		// a dictionary converts with its members in lexicographic order
		resolve({ ciphertext: buffer(r.ciphertext), sharedKey: key });
	});
}
