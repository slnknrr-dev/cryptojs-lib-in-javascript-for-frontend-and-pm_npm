// AES block cipher (FIPS 197) and the key operations shared by AES-CBC, AES-CTR, AES-GCM and AES-KW.
//
// expand(key bytes) → key schedule; encryptBlock / decryptBlock work on 16 bytes in place of
// any byte arrays at given offsets. Words are big-endian; rounds use four 256-entry tables
// built at load time from the S-box, which is computed from its definition (inverse in GF(2^8)
// followed by the affine map), so no constant tables are written out.
import { createKey, allow, error, KEY } from '../../index.js';
import { getRandomValues } from '../.getrandomvalues.js';
import { b64u, unb64u, check } from './jwk.js';

const SBOX = new Uint8Array(256), INV = new Uint8Array(256);
const E0 = new Int32Array(256), E1 = new Int32Array(256), E2 = new Int32Array(256), E3 = new Int32Array(256);
const D0 = new Int32Array(256), D1 = new Int32Array(256), D2 = new Int32Array(256), D3 = new Int32Array(256);

{
	// dbl[i] = i * 2 in GF(2^8); thr walks the inverses along the powers of 3
	const dbl = new Uint8Array(256), thr = new Uint8Array(256);
	for (let i = 0; i < 256; i++) thr[(dbl[i] = (i << 1) ^ ((i >> 7) * 283)) ^ i] = i;
	for (let x = 0, xi = 0, x2; !SBOX[x]; x ^= x2 || 1, xi = thr[xi] || 1) {
		let s = xi ^ (xi << 1) ^ (xi << 2) ^ (xi << 3) ^ (xi << 4);
		s = (s >> 8) ^ (s & 255) ^ 99;
		SBOX[x] = s;
		INV[s] = x;
		x2 = dbl[x];
		const x4 = dbl[x2], x8 = dbl[x4];
		let td = (x8 * 0x1010101) ^ (x4 * 0x10001) ^ (x2 * 0x101) ^ (x * 0x1010100);
		let te = (dbl[s] * 0x101) ^ (s * 0x1010100);
		te = (te << 24) ^ (te >>> 8); E0[x] = te; td = (td << 24) ^ (td >>> 8); D0[s] = td;
		te = (te << 24) ^ (te >>> 8); E1[x] = te; td = (td << 24) ^ (td >>> 8); D1[s] = td;
		te = (te << 24) ^ (te >>> 8); E2[x] = te; td = (td << 24) ^ (td >>> 8); D2[s] = td;
		te = (te << 24) ^ (te >>> 8); E3[x] = te; td = (td << 24) ^ (td >>> 8); D3[s] = td;
	}
}

// key: 16, 24 or 32 bytes → { enc, dec }: round keys as Int32Array
export function expand(key) {
	const nk = key.length >>> 2, total = 4 * nk + 28;
	const enc = new Int32Array(total), dec = new Int32Array(total);
	for (let i = 0; i < nk; i++) enc[i] = (key[i * 4] << 24) | (key[i * 4 + 1] << 16) | (key[i * 4 + 2] << 8) | key[i * 4 + 3];
	let rcon = 1;
	for (let i = nk; i < total; i++) {
		let t = enc[i - 1];
		if (i % nk === 0 || (nk === 8 && i % nk === 4)) {
			t = (SBOX[t >>> 24] << 24) ^ (SBOX[(t >> 16) & 255] << 16) ^ (SBOX[(t >> 8) & 255] << 8) ^ SBOX[t & 255];
			if (i % nk === 0) {
				t = (t << 8) ^ (t >>> 24) ^ (rcon << 24);
				rcon = (rcon << 1) ^ ((rcon >> 7) * 283);
			}
		}
		enc[i] = enc[i - nk] ^ t;
	}
	// decryption keys: reversed, inner rounds through InvMixColumns
	for (let j = 0, i = total; i; j++, i--) {
		const t = enc[j & 3 ? i : i - 4];
		dec[j] = i <= 4 || j < 4 ? t
			: D0[SBOX[t >>> 24]] ^ D1[SBOX[(t >> 16) & 255]] ^ D2[SBOX[(t >> 8) & 255]] ^ D3[SBOX[t & 255]];
	}
	return { enc: enc, dec: dec };
}

function word(b, i) {
	return (b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3];
}

function put(b, i, w) {
	b[i] = w >>> 24; b[i + 1] = w >>> 16; b[i + 2] = w >>> 8; b[i + 3] = w;
}

export function encryptBlock(ks, src, si, dst, di) {
	const k = ks.enc, inner = k.length / 4 - 2;
	let a = word(src, si) ^ k[0], b = word(src, si + 4) ^ k[1], c = word(src, si + 8) ^ k[2], d = word(src, si + 12) ^ k[3];
	let p = 4;
	for (let r = 0; r < inner; r++, p += 4) {
		const a2 = E0[a >>> 24] ^ E1[(b >> 16) & 255] ^ E2[(c >> 8) & 255] ^ E3[d & 255] ^ k[p];
		const b2 = E0[b >>> 24] ^ E1[(c >> 16) & 255] ^ E2[(d >> 8) & 255] ^ E3[a & 255] ^ k[p + 1];
		const c2 = E0[c >>> 24] ^ E1[(d >> 16) & 255] ^ E2[(a >> 8) & 255] ^ E3[b & 255] ^ k[p + 2];
		d = E0[d >>> 24] ^ E1[(a >> 16) & 255] ^ E2[(b >> 8) & 255] ^ E3[c & 255] ^ k[p + 3];
		a = a2; b = b2; c = c2;
	}
	put(dst, di, (SBOX[a >>> 24] << 24) ^ (SBOX[(b >> 16) & 255] << 16) ^ (SBOX[(c >> 8) & 255] << 8) ^ SBOX[d & 255] ^ k[p]);
	put(dst, di + 4, (SBOX[b >>> 24] << 24) ^ (SBOX[(c >> 16) & 255] << 16) ^ (SBOX[(d >> 8) & 255] << 8) ^ SBOX[a & 255] ^ k[p + 1]);
	put(dst, di + 8, (SBOX[c >>> 24] << 24) ^ (SBOX[(d >> 16) & 255] << 16) ^ (SBOX[(a >> 8) & 255] << 8) ^ SBOX[b & 255] ^ k[p + 2]);
	put(dst, di + 12, (SBOX[d >>> 24] << 24) ^ (SBOX[(a >> 16) & 255] << 16) ^ (SBOX[(b >> 8) & 255] << 8) ^ SBOX[c & 255] ^ k[p + 3]);
}

// The decryption schedule walks the columns the other way: words 1 and 3 swap places.
export function decryptBlock(ks, src, si, dst, di) {
	const k = ks.dec, inner = k.length / 4 - 2;
	let a = word(src, si) ^ k[0], b = word(src, si + 12) ^ k[1], c = word(src, si + 8) ^ k[2], d = word(src, si + 4) ^ k[3];
	let p = 4;
	for (let r = 0; r < inner; r++, p += 4) {
		const a2 = D0[a >>> 24] ^ D1[(b >> 16) & 255] ^ D2[(c >> 8) & 255] ^ D3[d & 255] ^ k[p];
		const b2 = D0[b >>> 24] ^ D1[(c >> 16) & 255] ^ D2[(d >> 8) & 255] ^ D3[a & 255] ^ k[p + 1];
		const c2 = D0[c >>> 24] ^ D1[(d >> 16) & 255] ^ D2[(a >> 8) & 255] ^ D3[b & 255] ^ k[p + 2];
		d = D0[d >>> 24] ^ D1[(a >> 16) & 255] ^ D2[(b >> 8) & 255] ^ D3[c & 255] ^ k[p + 3];
		a = a2; b = b2; c = c2;
	}
	put(dst, di, (INV[a >>> 24] << 24) ^ (INV[(b >> 16) & 255] << 16) ^ (INV[(c >> 8) & 255] << 8) ^ INV[d & 255] ^ k[p]);
	put(dst, di + 12, (INV[b >>> 24] << 24) ^ (INV[(c >> 16) & 255] << 16) ^ (INV[(d >> 8) & 255] << 8) ^ INV[a & 255] ^ k[p + 1]);
	put(dst, di + 8, (INV[c >>> 24] << 24) ^ (INV[(d >> 16) & 255] << 16) ^ (INV[(a >> 8) & 255] << 8) ^ INV[b & 255] ^ k[p + 2]);
	put(dst, di + 4, (INV[d >>> 24] << 24) ^ (INV[(a >> 16) & 255] << 16) ^ (INV[(b >> 8) & 255] << 8) ^ INV[c & 255] ^ k[p + 3]);
}

// Key operations of one AES mode. name: 'AES-GCM'…, mode: 'GCM'… (the JWK alg suffix),
// usages: the usages the mode allows, raw: the name of the raw format ('raw-secret' for AES-OCB). Returns { generateKey, importKey, exportKey, getKeyLength }.
export function keys(name, mode, usages, raw) {
	raw = raw || 'raw';
	function length(bits, err) {
		if (bits !== 128 && bits !== 192 && bits !== 256) throw error(err, 'AES key length must be 128, 192 or 256 bits');
		return bits;
	}
	return {
		generateKey(alg, extractable, list) {
			allow(list, usages);
			const bits = length(alg.length, 'OperationError');
			return createKey('secret', extractable, { name: name, length: bits }, list, getRandomValues(new Uint8Array(bits / 8)));
		},
		importKey(format, data, alg, extractable, list) {
			allow(list, usages);
			if (format === 'jwk') {
				check(data, 'oct', 'enc', list, extractable);
				if (data.k === undefined) throw error('DataError', 'JWK member k is required');
				const k = unb64u(data.k, 'k');
				length(k.length * 8, 'DataError');
				if (data.alg !== undefined && data.alg !== 'A' + k.length * 8 + mode) throw error('DataError', 'JWK member alg does not match the algorithm');
				data = k;
			} else if (format !== raw) throw error('NotSupportedError', name + ': format ' + format + ' is not supported');
			const bits = length(data.length * 8, 'DataError');
			return createKey('secret', extractable, { name: name, length: bits }, list, data);
		},
		exportKey(format, key) {
			const k = key[KEY];
			if (format === raw) return Uint8Array.from(k);
			if (format === 'jwk') {
				return { kty: 'oct', k: b64u(k), alg: 'A' + k.length * 8 + mode, key_ops: Array.from(key.usages), ext: key.extractable };
			}
			throw error('NotSupportedError', name + ': format ' + format + ' is not supported');
		},
		getKeyLength(alg) {
			return length(alg.length, 'OperationError');
		},
		// SubtleCrypto.supports: the parameter checks of generateKey
		validate(op, alg) {
			if (op === 'generateKey') length(alg.length, 'OperationError');
		},
	};
}
