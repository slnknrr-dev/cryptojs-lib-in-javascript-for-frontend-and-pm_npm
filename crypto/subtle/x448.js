// X448 (RFC 7748): the Montgomery ladder on curve448 over GF(2^448 - 2^224 - 1), in Montgomery form (bn.js).
import { error } from '../../index.js';
import * as bn from './bn.js';
import { okpKeys, needs, truncate, peer } from './ec.js';

const P = bn.fromHex('fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff');
const ctx = bn.mont(P);
const M = a => bn.tomont(a, ctx), mul = (a, b) => bn.montmul(a, b, ctx);
const add = (a, b) => bn.addmod(a, b, P), sub = (a, b) => bn.submod(a, b, P);
const ONE = M(bn.ONE), A24 = M(bn.fromInt(39081)), PM2 = bn.sub(P, bn.fromInt(2));
const FIVE = new Uint8Array(56);
FIVE[0] = 5;

// scalar k and u-coordinate u, both 56 bytes little-endian → 56 bytes
export function x448(k, u) {
	const kc = Uint8Array.from(k);
	kc[0] &= 252; kc[55] |= 128;
	const kn = bn.fromBytes(kc, true);
	const x1 = M(bn.mod(bn.fromBytes(u, true), P));
	let x2 = ONE, z2 = bn.ZERO, x3 = x1, z3 = ONE, swap = 0;
	for (let t = 447; t >= 0; t--) {
		const kt = bn.bit(kn, t);
		if (swap ^ kt) { let s = x2; x2 = x3; x3 = s; s = z2; z2 = z3; z3 = s; }
		swap = kt;
		const a = add(x2, z2), aa = mul(a, a), b = sub(x2, z2), bb = mul(b, b), e = sub(aa, bb);
		const c = add(x3, z3), d = sub(x3, z3), da = mul(d, a), cb = mul(c, b);
		const s1 = add(da, cb), s2 = sub(da, cb);
		x3 = mul(s1, s1);
		z3 = mul(x1, mul(s2, s2));
		x2 = mul(aa, bb);
		z2 = mul(e, add(aa, mul(A24, e)));
	}
	if (swap) { x2 = x3; z2 = z3; }
	const zi = bn.powmod(bn.frommont(z2, ctx), PM2, P, ctx);
	return bn.toBytes(bn.mulmod(bn.frommont(x2, ctx), zi, P), 56, true);
}

export function publicKeyOf(d) {
	return x448(d, FIVE);
}

// public X448 keys have no usages
const k = okpKeys('X448', '1.3.101.111', 'enc', null, undefined, [], ['deriveKey', 'deriveBits'], publicKeyOf, 56);
export const generateKey = k.generateKey, importKey = k.importKey, exportKey = k.exportKey, getPublicKey = k.getPublicKey;

export function deriveBits(alg, key, length) {
	const kk = needs(key, 'private'), pub = peer(alg, key);
	const s = x448(kk.d, pub.x);
	let any = 0;
	for (let i = 0; i < 56; i++) any |= s[i];
	if (!any) throw error('OperationError', 'X448: the shared secret is all zero');
	return truncate(s, length);
}
