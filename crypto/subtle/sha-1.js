// SHA-1 (FIPS 180-4). Broken for collisions; in Web Crypto for compatibility (HMAC, RSA-OAEP, PBKDF2…).
// sha1(bytes) → Uint8Array(20): the reusable function.
// digest(alg, data): the operation for subtle.digest.

const W = new Int32Array(80);

export function sha1(data) {
	const n = data.length;
	// message + 0x80 + zeros + 64-bit big-endian bit length, padded to 64-byte blocks
	const len = (n + 72) & ~63;
	const m = new Uint8Array(len);
	m.set(data);
	m[n] = 0x80;
	const hiBits = Math.floor(n / 0x20000000), loBits = (n << 3) >>> 0;
	m[len - 8] = hiBits >>> 24; m[len - 7] = hiBits >>> 16; m[len - 6] = hiBits >>> 8; m[len - 5] = hiBits;
	m[len - 4] = loBits >>> 24; m[len - 3] = loBits >>> 16; m[len - 2] = loBits >>> 8; m[len - 1] = loBits;

	let h0 = 0x67452301, h1 = 0xefcdab89 | 0, h2 = 0x98badcfe | 0, h3 = 0x10325476, h4 = 0xc3d2e1f0 | 0;

	for (let p = 0; p < len; p += 64) {
		for (let i = 0; i < 16; i++) {
			const j = p + i * 4;
			W[i] = (m[j] << 24) | (m[j + 1] << 16) | (m[j + 2] << 8) | m[j + 3];
		}
		for (let i = 16; i < 80; i++) {
			const x = W[i - 3] ^ W[i - 8] ^ W[i - 14] ^ W[i - 16];
			W[i] = (x << 1) | (x >>> 31);
		}
		let a = h0, b = h1, c = h2, d = h3, e = h4;
		for (let i = 0; i < 80; i++) {
			let f, k;
			if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
			else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
			else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc | 0; }
			else { f = b ^ c ^ d; k = 0xca62c1d6 | 0; }
			const t = (((a << 5) | (a >>> 27)) + f + e + k + W[i]) | 0;
			e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t;
		}
		h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
	}

	const r = new Uint8Array(20), hs = [h0, h1, h2, h3, h4];
	for (let i = 0; i < 5; i++) {
		r[i * 4] = hs[i] >>> 24; r[i * 4 + 1] = hs[i] >>> 16; r[i * 4 + 2] = hs[i] >>> 8; r[i * 4 + 3] = hs[i];
	}
	return r;
}

export function digest(alg, data) {
	return sha1(data);
}
