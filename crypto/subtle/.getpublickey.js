import { asKey, usages, module, error } from '../../index.js';

// Async, like the original: the public key of a private key, always extractable.
// The algorithm module derives it: getPublicKey(key, usages) → CryptoKey.
export function getPublicKey(key, keyUsages) {
	return new Promise(resolve => {
		asKey(key);
		const list = usages(keyUsages);
		const m = module(key.algorithm.name);
		if (!m || typeof m.getPublicKey !== 'function') throw error('NotSupportedError', key.algorithm.name + ': getPublicKey is not supported');
		if (key.type !== 'private') throw error('InvalidAccessError', 'key must be a private key');
		resolve(m.getPublicKey(key, list));
	});
}
