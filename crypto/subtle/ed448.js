// Ed448 (RFC 8032, 5.2): x^2 + y^2 = 1 + d x^2 y^2 over GF(2^448 - 2^224 - 1), d = -39081,
// extended coordinates [X, Y, Z, T] in Montgomery form (bn.js). The addition formula is complete
// (a = 1 is a square, d is not), so it also doubles. Hash: SHAKE256 with dom4 and the context.
import { error } from '../../index.js';
import * as bn from './bn.js';
import { shake } from './keccak.js';
import { okpKeys, needs } from './ec.js';

const P = bn.fromHex('fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff');
const L = bn.fromHex('3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3');
const ctx = bn.mont(P);
const M = a => bn.tomont(a, ctx), mul = (a, b) => bn.montmul(a, b, ctx);
const add = (a, b) => bn.addmod(a, b, P), sub = (a, b) => bn.submod(a, b, P);
const ONE = M(bn.ONE), D = M(bn.sub(P, bn.fromInt(39081)));
const inv = a => M(bn.powmod(bn.frommont(a, ctx), bn.sub(P, bn.fromInt(2)), P, ctx));
const EXP = bn.shr(bn.sub(P, bn.fromInt(3)), 2);                                 // (p-3)/4
const ZERO_POINT = [bn.ZERO, ONE, ONE, bn.ZERO];

function padd(p, q) {
	const a = mul(p[0], q[0]), b = mul(p[1], q[1]), c = mul(mul(p[3], D), q[3]), d = mul(p[2], q[2]);
	const e = sub(sub(mul(add(p[0], p[1]), add(q[0], q[1])), a), b);
	const f = sub(d, c), g = add(d, c), h = sub(b, a);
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

// 57 bytes: y little-endian, bit 455 is the parity of x
function encode(p) {
	const zi = inv(p[2]), x = bn.frommont(mul(p[0], zi), ctx), y = bn.frommont(mul(p[1], zi), ctx);
	const r = bn.toBytes(y, 57, true);
	r[56] |= (x.length ? x[0] & 1 : 0) << 7;
	return r;
}

// RFC 8032, 5.2.3; null when the bytes are not a point
function decode(b) {
	if (b.length !== 57) return null;
	const yb = Uint8Array.from(b), sign = yb[56] >>> 7;
	yb[56] &= 127;
	const yn = bn.fromBytes(yb, true);
	if (bn.cmp(yn, P) >= 0) return null;
	const y = M(yn), y2 = mul(y, y), u = sub(y2, ONE), v = sub(mul(D, y2), ONE);
	// x = u^3 v (u^5 v^3)^((p-3)/4)
	const u2 = mul(u, u), u3 = mul(u2, u), v3 = mul(mul(v, v), v);
	let x = mul(mul(u3, v), M(bn.powmod(bn.frommont(mul(mul(u3, u2), v3), ctx), EXP, P, ctx)));
	if (bn.cmp(mul(v, mul(x, x)), u)) return null;
	let xn = bn.frommont(x, ctx);
	if (!xn.length && sign) return null;
	if ((xn.length ? xn[0] & 1 : 0) !== sign) xn = bn.sub(P, xn);
	x = M(xn);
	return [x, y, ONE, mul(x, y)];
}

// the base point: x even
const B = decode(bn.toBytes(bn.fromHex('693f46716eb6bc248876203756c9c7624bea73736ca3984087789c1e05a0c2d73ad3ff1ce67c39c4fdbd132c4ed7c8ad9808795bf230fa14'), 57, true));

// the secret scalar and the prefix from the 57-byte private key
function expand(seed) {
	const h = shake(256, seed, 114), a = h.slice(0, 57);
	a[0] &= 252; a[55] |= 128; a[56] = 0;
	return { s: bn.fromBytes(a, true), prefix: h.subarray(57) };
}

function concat() {
	let n = 0;
	for (const a of arguments) n += a.length;
	const r = new Uint8Array(n);
	n = 0;
	for (const a of arguments) { r.set(a, n); n += a.length; }
	return r;
}

const SIG_ED448 = Uint8Array.of(0x53, 0x69, 0x67, 0x45, 0x64, 0x34, 0x34, 0x38); // "SigEd448"

// dom4(0, context): pure Ed448
function dom4(context) {
	return concat(SIG_ED448, Uint8Array.of(0, context.length), context);
}

const H = function () { return bn.mod(bn.fromBytes(shake(256, concat.apply(null, arguments), 114), true), L); };

export function publicKeyOf(seed) {
	return encode(smul(expand(seed).s, B));
}

const k = okpKeys('Ed448', '1.3.101.113', 'sig', ['Ed448', 'EdDSA'], 'Ed448', ['verify'], ['sign'], publicKeyOf, 57);
export const generateKey = k.generateKey, importKey = k.importKey, exportKey = k.exportKey, getPublicKey = k.getPublicKey;

function context(alg) {
	const c = alg.context || new Uint8Array(0);
	if (c.length > 255) throw error('OperationError', 'Ed448: context must be at most 255 bytes');
	return c;
}

export function validate(op, alg) {
	if (op === 'sign' || op === 'verify') context(alg);
}

export function sign(alg, key, data) {
	const c = context(alg), kk = needs(key, 'private'), e = expand(kk.d), dom = dom4(c);
	const r = H(dom, e.prefix, data), R = encode(smul(r, B));
	const S = bn.mod(bn.add(r, bn.mul(H(dom, R, kk.x, data), e.s)), L);
	return concat(R, bn.toBytes(S, 57, true));
}

// [S]B = R + [k]A, compared by encodings
export function verify(alg, key, signature, data) {
	const c = context(alg), kk = needs(key, 'public');
	if (signature.length !== 114) return false;
	const A = decode(kk.x), Rb = signature.subarray(0, 57), R = decode(Rb);
	if (!A || !R) return false;
	const S = bn.fromBytes(signature.subarray(57), true);
	if (bn.cmp(S, L) >= 0) return false;
	const h = H(dom4(c), Rb, kk.x, data);
	const left = encode(smul(S, B)), right = encode(padd(R, smul(h, A)));
	let diff = 0;
	for (let i = 0; i < 57; i++) diff |= left[i] ^ right[i];
	return diff === 0;
}
