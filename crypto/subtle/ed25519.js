// Ed25519 (RFC 8032): -x^2 + y^2 = 1 + d x^2 y^2 over GF(2^255 - 19), extended coordinates
// [X, Y, Z, T] in Montgomery form (bn.js). The addition formula is complete, so it also doubles.
import * as bn from './bn.js';
import { sha512 } from './sha-512.js';
import { okpKeys, needs } from './ec.js';

const P = bn.fromHex('7f' + 'f'.repeat(60) + 'ed'), ctx = bn.mont(P);
const L = bn.fromHex('1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed');
const M = a => bn.tomont(a, ctx), mul = (a, b) => bn.montmul(a, b, ctx);
const add = (a, b) => bn.addmod(a, b, P), sub = (a, b) => bn.submod(a, b, P);
const ONE = M(bn.ONE);
const inv = a => M(bn.powmod(bn.frommont(a, ctx), bn.sub(P, bn.fromInt(2)), P, ctx));
const D = M(bn.mulmod(bn.sub(P, bn.fromInt(121665)), bn.invmod(bn.fromInt(121666), P), P)); // -121665 / 121666
const D2 = add(D, D);
const SQRT_M1 = M(bn.powmod(bn.fromInt(2), bn.shr(bn.sub(P, bn.ONE), 2), P));   // 2^((p-1)/4)
const EXP = bn.shr(bn.sub(P, bn.fromInt(5)), 3);                                 // (p-5)/8
const ZERO_POINT = [bn.ZERO, ONE, ONE, bn.ZERO];

function padd(p, q) {
	const a = mul(sub(p[1], p[0]), sub(q[1], q[0])), b = mul(add(p[1], p[0]), add(q[1], q[0]));
	const c = mul(mul(p[3], D2), q[3]), zz = mul(p[2], q[2]), d = add(zz, zz);
	const e = sub(b, a), f = sub(d, c), g = add(d, c), h = add(b, a);
	return [mul(e, f), mul(g, h), mul(f, g), mul(e, h)];
}

// k * Q, fixed 4-bit window
function smul(k, Q) {
	const tbl = [ZERO_POINT, Q];
	for (let i = 2; i < 16; i++) tbl[i] = padd(tbl[i - 1], Q);
	let R = ZERO_POINT;
	for (let i = ((bn.bitLength(k) + 3) >>> 2) - 1; i >= 0; i--) {
		R = padd(R, R); R = padd(R, R); R = padd(R, R); R = padd(R, R);
		const w = (k[i >>> 3] >>> ((i & 7) << 2)) & 15;
		if (w) R = padd(R, tbl[w]);
	}
	return R;
}

// 32 bytes: y little-endian, the top bit is the sign (parity) of x
function encode(p) {
	const zi = inv(p[2]), x = bn.frommont(mul(p[0], zi), ctx), y = bn.frommont(mul(p[1], zi), ctx);
	const r = bn.toBytes(y, 32, true);
	r[31] |= (x.length ? x[0] & 1 : 0) << 7;
	return r;
}

// RFC 8032, 5.1.3; null when the bytes are not a point
function decode(b) {
	const yb = Uint8Array.from(b), sign = yb[31] >>> 7;
	yb[31] &= 127;
	const yn = bn.fromBytes(yb, true);
	if (bn.cmp(yn, P) >= 0) return null;
	const y = M(yn), y2 = mul(y, y), u = sub(y2, ONE), v = add(mul(D, y2), ONE);
	const v3 = mul(mul(v, v), v), v7 = mul(mul(v3, v3), v);
	let x = mul(mul(u, v3), M(bn.powmod(bn.frommont(mul(u, v7), ctx), EXP, P, ctx)));
	const vx2 = mul(v, mul(x, x));
	if (bn.cmp(vx2, u)) {
		if (bn.cmp(vx2, sub(bn.ZERO, u))) return null;
		x = mul(x, SQRT_M1);
	}
	let xn = bn.frommont(x, ctx);
	if (!xn.length && sign) return null;
	if ((xn.length ? xn[0] & 1 : 0) !== sign) xn = bn.sub(P, xn);
	x = M(xn);
	return [x, y, ONE, mul(x, y)];
}

// the base point: y = 4/5, x even; its encoding is 58 66 66 … 66 (little-endian)
const B = decode(bn.toBytes(bn.fromHex('6666666666666666666666666666666666666666666666666666666666666658'), 32, true));

// the secret scalar and the prefix from the 32-byte seed
function expand(seed) {
	const h = sha512(seed), a = h.slice(0, 32);
	a[0] &= 248; a[31] &= 127; a[31] |= 64;
	return { s: bn.fromBytes(a, true), prefix: h.subarray(32) };
}

function concat(a, b, c) {
	const r = new Uint8Array(a.length + b.length + c.length);
	r.set(a); r.set(b, a.length); r.set(c, a.length + b.length);
	return r;
}

function scalarOf(h) {
	return bn.mod(bn.fromBytes(h, true), L);
}

export function publicKeyOf(seed) {
	return encode(smul(expand(seed).s, B));
}

const k = okpKeys('Ed25519', '1.3.101.112', 'sig', ['Ed25519', 'EdDSA'], 'Ed25519', ['verify'], ['sign'], publicKeyOf);
export const generateKey = k.generateKey, importKey = k.importKey, exportKey = k.exportKey, getPublicKey = k.getPublicKey;

export function sign(alg, key, data) {
	const kk = needs(key, 'private'), e = expand(kk.d), A = kk.x;
	const r = scalarOf(sha512(concat(e.prefix, data, new Uint8Array(0))));
	const R = encode(smul(r, B));
	const h = scalarOf(sha512(concat(R, A, data)));
	const S = bn.mod(bn.add(r, bn.mul(h, e.s)), L);
	const sig = new Uint8Array(64);
	sig.set(R);
	sig.set(bn.toBytes(S, 32, true), 32);
	return sig;
}

// [S]B = R + [k]A, compared by encodings
export function verify(alg, key, signature, data) {
	const kk = needs(key, 'public');
	if (signature.length !== 64) return false;
	const A = decode(kk.x), Rb = signature.subarray(0, 32), R = decode(Rb);
	if (!A || !R) return false;
	const S = bn.fromBytes(signature.subarray(32), true);
	if (bn.cmp(S, L) >= 0) return false;
	const h = scalarOf(sha512(concat(Rb, kk.x, data)));
	const left = encode(smul(S, B)), right = encode(padd(R, smul(h, A)));
	let diff = 0;
	for (let i = 0; i < 32; i++) diff |= left[i] ^ right[i];
	return diff === 0;
}
