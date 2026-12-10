import { normalize, usable, implementation, buffer } from '../../index.js';

// Async, like the original. length: bits, or null (the default) where the algorithm allows it.
export function deriveBits(algorithm, baseKey, length) {
	return new Promise(resolve => {
		const alg = normalize(algorithm, 'deriveBits');
		if (length === undefined || length === null) length = null;
		else {
			length = Number(length);
			length = isFinite(length) ? ((Math.trunc(length) % 4294967296) + 4294967296) % 4294967296 : 0;
		}
		usable(baseKey, alg, 'deriveBits', 'baseKey');
		resolve(buffer(implementation(alg.name, 'deriveBits')(alg, baseKey, length)));
	});
}
