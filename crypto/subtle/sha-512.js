// SHA-512 and SHA-384 (FIPS 180-4): one compression function, different initial values and output length.
// sha512(bytes) → Uint8Array(64), sha384(bytes) → Uint8Array(48): the reusable functions.
// digest(alg, data): the operation for subtle.digest, for both names.
// midstate512(block) → the state after one 128-byte block; sha512(rest, state) hashes block || rest (SLH-DSA).
//
// 64-bit words are pairs of 32-bit halves (high, low). Low halves are summed as doubles
// (several 32-bit values stay exact), the carry goes into the high half.

// first 64 bits of the fractional parts of the cube roots of the first 80 primes, as (high, low)
const K = new Uint32Array([
	0x428a2f98, 0xd728ae22, 0x71374491, 0x23ef65cd, 0xb5c0fbcf, 0xec4d3b2f, 0xe9b5dba5, 0x8189dbbc,
	0x3956c25b, 0xf348b538, 0x59f111f1, 0xb605d019, 0x923f82a4, 0xaf194f9b, 0xab1c5ed5, 0xda6d8118,
	0xd807aa98, 0xa3030242, 0x12835b01, 0x45706fbe, 0x243185be, 0x4ee4b28c, 0x550c7dc3, 0xd5ffb4e2,
	0x72be5d74, 0xf27b896f, 0x80deb1fe, 0x3b1696b1, 0x9bdc06a7, 0x25c71235, 0xc19bf174, 0xcf692694,
	0xe49b69c1, 0x9ef14ad2, 0xefbe4786, 0x384f25e3, 0x0fc19dc6, 0x8b8cd5b5, 0x240ca1cc, 0x77ac9c65,
	0x2de92c6f, 0x592b0275, 0x4a7484aa, 0x6ea6e483, 0x5cb0a9dc, 0xbd41fbd4, 0x76f988da, 0x831153b5,
	0x983e5152, 0xee66dfab, 0xa831c66d, 0x2db43210, 0xb00327c8, 0x98fb213f, 0xbf597fc7, 0xbeef0ee4,
	0xc6e00bf3, 0x3da88fc2, 0xd5a79147, 0x930aa725, 0x06ca6351, 0xe003826f, 0x14292967, 0x0a0e6e70,
	0x27b70a85, 0x46d22ffc, 0x2e1b2138, 0x5c26c926, 0x4d2c6dfc, 0x5ac42aed, 0x53380d13, 0x9d95b3df,
	0x650a7354, 0x8baf63de, 0x766a0abb, 0x3c77b2a8, 0x81c2c92e, 0x47edaee6, 0x92722c85, 0x1482353b,
	0xa2bfe8a1, 0x4cf10364, 0xa81a664b, 0xbc423001, 0xc24b8b70, 0xd0f89791, 0xc76c51a3, 0x0654be30,
	0xd192e819, 0xd6ef5218, 0xd6990624, 0x5565a910, 0xf40e3585, 0x5771202a, 0x106aa070, 0x32bbd1b8,
	0x19a4c116, 0xb8d2d0c8, 0x1e376c08, 0x5141ab53, 0x2748774c, 0xdf8eeb99, 0x34b0bcb5, 0xe19b48a8,
	0x391c0cb3, 0xc5c95a63, 0x4ed8aa4a, 0xe3418acb, 0x5b9cca4f, 0x7763e373, 0x682e6ff3, 0xd6b2b8a3,
	0x748f82ee, 0x5defb2fc, 0x78a5636f, 0x43172f60, 0x84c87814, 0xa1f0ab72, 0x8cc70208, 0x1a6439ec,
	0x90befffa, 0x23631e28, 0xa4506ceb, 0xde82bde9, 0xbef9a3f7, 0xb2c67915, 0xc67178f2, 0xe372532b,
	0xca273ece, 0xea26619c, 0xd186b8c7, 0x21c0c207, 0xeada7dd6, 0xcde0eb1e, 0xf57d4f7f, 0xee6ed178,
	0x06f067aa, 0x72176fba, 0x0a637dc5, 0xa2c898a6, 0x113f9804, 0xbef90dae, 0x1b710b35, 0x131c471b,
	0x28db77f5, 0x23047d84, 0x32caab7b, 0x40c72493, 0x3c9ebe0a, 0x15c9bebc, 0x431d67c4, 0x9c100d4c,
	0x4cc5d4be, 0xcb3e42b6, 0x597f299c, 0xfc657e2a, 0x5fcb6fab, 0x3ad6faec, 0x6c44198c, 0x4a475817,
]);

// first 64 bits of the fractional parts of the square roots of the first 8 primes
const IV512 = [
	0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b, 0x3c6ef372, 0xfe94f82b, 0xa54ff53a, 0x5f1d36f1,
	0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f, 0x1f83d9ab, 0xfb41bd6b, 0x5be0cd19, 0x137e2179,
];
// the same for the 9th to 16th primes
const IV384 = [
	0xcbbb9d5d, 0xc1059ed8, 0x629a292a, 0x367cd507, 0x9159015a, 0x3070dd17, 0x152fecd8, 0xf70e5939,
	0x67332667, 0xffc00b31, 0x8eb44a87, 0x68581511, 0xdb0c2e0d, 0x64f98fa7, 0x47b5481d, 0xbefa4fa4,
];

const B = 4294967296; // 2^32
const W = new Uint32Array(160);

function hash(data, iv, out, from) {
	const n = data.length, total = from ? n + 128 : n;
	// message + 0x80 + zeros + 128-bit big-endian bit length, padded to 128-byte blocks
	const len = (n + 144) & ~127;
	const m = new Uint8Array(len);
	m.set(data);
	m[n] = 0x80;
	const hiBits = Math.floor(total / 0x20000000), loBits = (total << 3) >>> 0;
	m[len - 8] = hiBits >>> 24; m[len - 7] = hiBits >>> 16; m[len - 6] = hiBits >>> 8; m[len - 5] = hiBits;
	m[len - 4] = loBits >>> 24; m[len - 3] = loBits >>> 16; m[len - 2] = loBits >>> 8; m[len - 1] = loBits;

	const H = new Uint32Array(from || iv);
	compress(H, m, len);
	const r = new Uint8Array(out);
	for (let i = 0; i < out; i++) r[i] = H[i >>> 2] >>> ((3 - (i & 3)) << 3);
	return r;
}

export function midstate512(block) {
	const H = new Uint32Array(IV512);
	compress(H, block, 128);
	return H;
}

// the 128-byte blocks of m[0, len) into the state H
function compress(H, m, len) {
	for (let p = 0; p < len; p += 128) {
		for (let i = 0; i < 32; i++) {
			const j = p + i * 4;
			W[i] = (m[j] << 24) | (m[j + 1] << 16) | (m[j + 2] << 8) | m[j + 3];
		}
		for (let i = 32; i < 160; i += 2) {
			// σ0(w[t-15]) = ROTR1 ^ ROTR8 ^ SHR7, σ1(w[t-2]) = ROTR19 ^ ROTR61 ^ SHR6
			const xh = W[i - 30], xl = W[i - 29], yh = W[i - 4], yl = W[i - 3];
			const s0h = ((xh >>> 1) | (xl << 31)) ^ ((xh >>> 8) | (xl << 24)) ^ (xh >>> 7);
			const s0l = ((xl >>> 1) | (xh << 31)) ^ ((xl >>> 8) | (xh << 24)) ^ ((xl >>> 7) | (xh << 25));
			const s1h = ((yh >>> 19) | (yl << 13)) ^ ((yl >>> 29) | (yh << 3)) ^ (yh >>> 6);
			const s1l = ((yl >>> 19) | (yh << 13)) ^ ((yh >>> 29) | (yl << 3)) ^ ((yl >>> 6) | (yh << 26));
			const lo = (s0l >>> 0) + (s1l >>> 0) + W[i - 13] + W[i - 31];
			const l = lo >>> 0;
			W[i + 1] = l;
			W[i] = s0h + s1h + W[i - 14] + W[i - 32] + (lo - l) / B;
		}

		let ah = H[0], al = H[1], bh = H[2], bl = H[3], ch = H[4], cl = H[5], dh = H[6], dl = H[7];
		let eh = H[8], el = H[9], fh = H[10], fl = H[11], gh = H[12], gl = H[13], hh = H[14], hl = H[15];

		for (let i = 0; i < 160; i += 2) {
			// Σ1(e) = ROTR14 ^ ROTR18 ^ ROTR41, ch(e, f, g)
			const S1h = ((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23));
			const S1l = ((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23));
			const chh = (eh & fh) ^ (~eh & gh), chl = (el & fl) ^ (~el & gl);
			let lo = hl + (S1l >>> 0) + (chl >>> 0) + K[i + 1] + W[i + 1];
			const t1l = lo >>> 0;
			const t1h = (hh + S1h + chh + K[i] + W[i] + (lo - t1l) / B) | 0;

			// Σ0(a) = ROTR28 ^ ROTR34 ^ ROTR39, maj(a, b, c)
			const S0h = ((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25));
			const S0l = ((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25));
			const mjh = (ah & bh) ^ (ah & ch) ^ (bh & ch), mjl = (al & bl) ^ (al & cl) ^ (bl & cl);

			hh = gh; hl = gl; gh = fh; gl = fl; fh = eh; fl = el;
			lo = dl + t1l;
			el = lo >>> 0;
			eh = (dh + t1h + (lo - el) / B) | 0;
			dh = ch; dl = cl; ch = bh; cl = bl; bh = ah; bl = al;
			lo = t1l + (S0l >>> 0) + (mjl >>> 0);
			al = lo >>> 0;
			ah = (t1h + S0h + mjh + (lo - al) / B) | 0;
		}

		const v = [ah, al, bh, bl, ch, cl, dh, dl, eh, el, fh, fl, gh, gl, hh, hl];
		for (let i = 0; i < 16; i += 2) {
			const lo = H[i + 1] + (v[i + 1] >>> 0);
			H[i + 1] = lo;
			H[i] = H[i] + v[i] + (lo >= B ? 1 : 0);
		}
	}
}

export function sha512(data, from) {
	return hash(data, IV512, 64, from);
}

export function sha384(data) {
	return hash(data, IV384, 48);
}

export function digest(alg, data) {
	return alg.name === 'SHA-384' ? sha384(data) : sha512(data);
}
