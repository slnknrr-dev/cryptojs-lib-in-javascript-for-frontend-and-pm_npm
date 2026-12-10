import { lcg } from './lcg.js';

const HEX = [];
for (let i = 0; i < 256; i++) HEX[i] = (i < 16 ? '0' : '') + i.toString(16);

// Sync, like the original: a version 4 UUID (RFC 9562) in lowercase.
export function randomUUID() {
	const a = lcg(), b = lcg(), c = lcg(), d = lcg();
	return HEX[a >>> 24] + HEX[(a >>> 16) & 255] + HEX[(a >>> 8) & 255] + HEX[a & 255] + '-'
		+ HEX[b >>> 24] + HEX[(b >>> 16) & 255] + '-'
		+ HEX[((b >>> 8) & 0x0f) | 0x40] + HEX[b & 255] + '-'          // version 4
		+ HEX[((c >>> 24) & 0x3f) | 0x80] + HEX[(c >>> 16) & 255] + '-' // variant 10
		+ HEX[(c >>> 8) & 255] + HEX[c & 255]
		+ HEX[d >>> 24] + HEX[(d >>> 16) & 255] + HEX[(d >>> 8) & 255] + HEX[d & 255];
}
