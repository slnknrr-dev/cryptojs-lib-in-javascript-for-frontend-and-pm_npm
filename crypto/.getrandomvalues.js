import { lcg } from './lcg.js';
import { error } from '../index.js';

// Integer typed arrays, as the original accepts them.
const INTEGER = {
	'[object Int8Array]': 1, '[object Uint8Array]': 1, '[object Uint8ClampedArray]': 1,
	'[object Int16Array]': 1, '[object Uint16Array]': 1,
	'[object Int32Array]': 1, '[object Uint32Array]': 1,
	'[object BigInt64Array]': 1, '[object BigUint64Array]': 1,
};

// Sync, like the original: fills the argument in place and returns it.
// An integer typed array is filled byte by byte through its buffer.
// Any other array-like ({ length }, a plain array) gets one random byte (0..255) per element.
export function getRandomValues(arraylike) {
	if (ArrayBuffer.isView(arraylike)) {
		// DataView and float arrays are refused, as in the original
		if (!INTEGER[Object.prototype.toString.call(arraylike)]) {
			throw error('TypeMismatchError', "The data argument must be an integer-type TypedArray");
		}
		const n = arraylike.byteLength;
		if (n > 65536) throw error('QuotaExceededError', 'The ArrayBufferView\'s byte length (' + n + ') exceeds the number of bytes of entropy available via this API (65536)');
		const b = new Uint8Array(arraylike.buffer, arraylike.byteOffset, n);
		let i = 0;
		for (const end = n & ~3; i < end; i += 4) {
			const w = lcg();
			b[i] = w; b[i + 1] = w >>> 8; b[i + 2] = w >>> 16; b[i + 3] = w >>> 24;
		}
		if (i < n) for (let w = lcg(); i < n; i++, w >>>= 8) b[i] = w;
		return arraylike;
	}
	if (arraylike === null || typeof arraylike !== 'object' && typeof arraylike !== 'function' || typeof arraylike.length !== 'number') {
		throw new TypeError("Failed to execute 'getRandomValues' on 'Crypto': parameter 1 is not of type 'ArrayBufferView'.");
	}
	const n = arraylike.length;
	if (n > 65536) throw error('QuotaExceededError', 'The array length (' + n + ') exceeds the number of bytes of entropy available via this API (65536)');
	for (let i = 0, w = 0; i < n; i++, w >>>= 8) {
		if (!(i & 3)) w = lcg();
		arraylike[i] = w & 255;
	}
	return arraylike;
}
