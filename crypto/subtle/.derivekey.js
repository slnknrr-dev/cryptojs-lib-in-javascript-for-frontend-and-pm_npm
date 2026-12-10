import { normalize, usages, usable, implementation, nonempty, keyFormat } from '../../index.js';

// Async, like the original: deriveBits of the length the derived key needs, then importKey 'raw-secret'.
export function deriveKey(algorithm, baseKey, derivedKeyType, extractable, keyUsages) {
	return new Promise(resolve => {
		const alg = normalize(algorithm, 'deriveBits');
		const imp = normalize(derivedKeyType, 'importKey');
		const len = normalize(derivedKeyType, 'getKeyLength');
		const list = usages(keyUsages);
		usable(baseKey, alg, 'deriveKey', 'baseKey');
		const length = implementation(len.name, 'getKeyLength')(len);
		const secret = implementation(alg.name, 'deriveBits')(alg, baseKey, length);
		const key = implementation(imp.name, 'importKey')(keyFormat('raw-secret', imp.name), new Uint8Array(secret), imp, !!extractable, list);
		key.extractable = !!extractable;
		key.usages = list;
		resolve(nonempty(key));
	});
}
