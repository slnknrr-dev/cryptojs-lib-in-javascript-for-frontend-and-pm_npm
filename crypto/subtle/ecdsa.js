// ECDSA (FIPS 186-4) on P-256 / P-384 / P-521. The signature is r || s, each the size of the order.
// The nonce k is deterministic (RFC 6979, HMAC-DRBG over the private key and the hash): the
// signatures are ordinary ECDSA ones, and they do not depend on the quality of the random source.
import { hash } from '../../index.js';
import * as bn from './bn.js';
import { hmac } from './hmac.js';
import { CURVES, keys, needs, multiply, add, affine, jacobian } from './ec.js';

const JWK = { 'P-256': 'ES256', 'P-384': 'ES384', 'P-521': 'ES512' };
const k = keys('ECDSA', 'sig', c => JWK[c], ['verify'], ['sign']);
export const generateKey = k.generateKey, importKey = k.importKey, exportKey = k.exportKey, getPublicKey = k.getPublicKey, validate = k.validate;

// leftmost nbits of the hash as an integer (SEC 1, 4.1.3 step 5; RFC 6979 bits2int)
function bits2int(C, b) {
	const v = bn.fromBytes(b), extra = b.length * 8 - C.nbits;
	return extra > 0 ? bn.shr(v, extra) : v;
}

function concat() {
	let n = 0;
	for (let i = 0; i < arguments.length; i++) n += arguments[i].length;
	const r = new Uint8Array(n);
	for (let i = 0, p = 0; i < arguments.length; i++) { r.set(arguments[i], p); p += arguments[i].length; }
	return r;
}

export function sign(alg, key, data) {
	const kk = needs(key, 'private'), C = CURVES[key.algorithm.namedCurve], name = alg.hash.name;
	const h1 = hash(name).f(data), z = bits2int(C, h1), len = C.nsize;
	// RFC 6979, 3.2
	const x = bn.toBytes(kk.d, len), h = bn.toBytes(bn.mod(z, C.n), len), hl = hash(name).size;
	let V = new Uint8Array(hl).fill(1), K = new Uint8Array(hl);
	K = hmac(name, K, concat(V, [0], x, h)); V = hmac(name, K, V);
	K = hmac(name, K, concat(V, [1], x, h)); V = hmac(name, K, V);
	for (;;) {
		let T = new Uint8Array(0);
		while (T.length < len) { V = hmac(name, K, V); T = concat(T, V); }
		const kn = bits2int(C, T.subarray(0, len));
		if (kn.length && bn.cmp(kn, C.n) < 0) {
			const R = affine(C, multiply(C, kn, C.G));
			const r = bn.mod(R.x, C.n);
			if (r.length) {
				const ki = bn.powmod(kn, bn.sub(C.n, bn.fromInt(2)), C.n);
				const s = bn.mulmod(ki, bn.mod(bn.add(z, bn.mulmod(r, kk.d, C.n)), C.n), C.n);
				if (s.length) return concat(bn.toBytes(r, len), bn.toBytes(s, len));
			}
		}
		K = hmac(name, K, concat(V, [0])); V = hmac(name, K, V);
	}
}

export function verify(alg, key, signature, data) {
	const kk = needs(key, 'public'), C = CURVES[key.algorithm.namedCurve], len = C.nsize;
	if (signature.length !== 2 * len) return false;
	const r = bn.fromBytes(signature.subarray(0, len)), s = bn.fromBytes(signature.subarray(len));
	if (!r.length || !s.length || bn.cmp(r, C.n) >= 0 || bn.cmp(s, C.n) >= 0) return false;
	const z = bits2int(C, hash(alg.hash.name).f(data));
	const w = bn.powmod(s, bn.sub(C.n, bn.fromInt(2)), C.n);
	const u1 = bn.mulmod(bn.mod(z, C.n), w, C.n), u2 = bn.mulmod(r, w, C.n);
	const X = affine(C, add(C, multiply(C, u1, C.G), multiply(C, u2, jacobian(C, kk))));
	return !!X && !bn.cmp(bn.mod(X.x, C.n), r);
}
