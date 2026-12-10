// Elliptic curves: P-256, P-384, P-521 (y^2 = x^3 - 3x + b, SEC 2 / FIPS 186-4) on bn.js,
// and the key operations shared by ECDSA / ECDH (kty EC) and by Ed25519 / X25519 (kty OKP).
//
// Field elements are bn numbers in Montgomery form; points are Jacobian [X, Y, Z], Z empty = infinity.
// Key material: { x, y } (affine, plain bn) for a public EC key, plus d for a private one;
// { x } for a public OKP key, plus d for a private one (32 bytes; Ed448 57, X448 56).
import { createKey, allow, error, publicKey, KEY } from '../../index.js';
import { getRandomValues } from '../.getrandomvalues.js';
import * as bn from './bn.js';
import * as der from './der.js';
import { b64u, unb64u, check } from './jwk.js';

const EC_OID = '1.2.840.10045.2.1';

function curve(name, oid, p, b, n, gx, gy) {
	const P = bn.fromHex(p), ctx = bn.mont(P), N = bn.fromHex(n);
	const C = {
		name: name, oid: oid, p: P, ctx: ctx, n: N,
		size: (bn.bitLength(P) + 7) >>> 3, nbits: bn.bitLength(N), nsize: (bn.bitLength(N) + 7) >>> 3,
		one: bn.tomont(bn.ONE, ctx), b: bn.tomont(bn.fromHex(b), ctx),
		sqrtExp: bn.shr(bn.add(P, bn.ONE), 2), // (p + 1) / 4: p = 3 mod 4 for all three curves
	};
	C.G = [bn.tomont(bn.fromHex(gx), ctx), bn.tomont(bn.fromHex(gy), ctx), C.one];
	return C;
}

export const CURVES = {
	'P-256': curve('P-256', '1.2.840.10045.3.1.7',
		'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
		'5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
		'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
		'6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296',
		'4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5'),
	'P-384': curve('P-384', '1.3.132.0.34',
		'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff',
		'b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef',
		'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973',
		'aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7',
		'3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f'),
	'P-521': curve('P-521', '1.3.132.0.35',
		'1' + 'f'.repeat(130),
		'0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00',
		'01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409',
		'00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66',
		'011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650'),
};

// point arithmetic (Jacobian, a = -3)

export function double(C, P) {
	const x = P[0], y = P[1], z = P[2], p = C.p, c = C.ctx;
	if (!z.length || !y.length) return [C.one, C.one, bn.ZERO];
	const mul = (a, b) => bn.montmul(a, b, c), add = (a, b) => bn.addmod(a, b, p), sub = (a, b) => bn.submod(a, b, p);
	const delta = mul(z, z), gamma = mul(y, y), beta = mul(x, gamma);
	const t = mul(sub(x, delta), add(x, delta)), alpha = add(add(t, t), t);
	const beta4 = add(add(beta, beta), add(beta, beta)), beta8 = add(beta4, beta4);
	const x3 = sub(mul(alpha, alpha), beta8);
	const yz = add(y, z), z3 = sub(sub(mul(yz, yz), gamma), delta);
	let g2 = mul(gamma, gamma);
	g2 = add(g2, g2); g2 = add(g2, g2); g2 = add(g2, g2);
	const y3 = sub(mul(alpha, sub(beta4, x3)), g2);
	return [x3, y3, z3];
}

export function add(C, P, Q) {
	if (!P[2].length) return Q;
	if (!Q[2].length) return P;
	const p = C.p, c = C.ctx;
	const mul = (a, b) => bn.montmul(a, b, c), plus = (a, b) => bn.addmod(a, b, p), sub = (a, b) => bn.submod(a, b, p);
	const z1z1 = mul(P[2], P[2]), z2z2 = mul(Q[2], Q[2]);
	const u1 = mul(P[0], z2z2), u2 = mul(Q[0], z1z1);
	const s1 = mul(mul(P[1], Q[2]), z2z2), s2 = mul(mul(Q[1], P[2]), z1z1);
	const h = sub(u2, u1), r = sub(s2, s1);
	if (!h.length) return r.length ? [C.one, C.one, bn.ZERO] : double(C, P);
	const h2 = plus(h, h), i = mul(h2, h2), j = mul(h, i), r2 = plus(r, r), v = mul(u1, i);
	const x3 = sub(sub(mul(r2, r2), j), plus(v, v));
	const s1j = mul(s1, j);
	const y3 = sub(mul(r2, sub(v, x3)), plus(s1j, s1j));
	const zz = plus(P[2], Q[2]);
	const z3 = mul(sub(sub(mul(zz, zz), z1z1), z2z2), h);
	return [x3, y3, z3];
}

// k * P, k a plain bn; fixed 4-bit window
export function multiply(C, k, P) {
	const tbl = [[C.one, C.one, bn.ZERO], P];
	for (let i = 2; i < 16; i++) tbl[i] = add(C, tbl[i - 1], P);
	let R = tbl[0];
	for (let i = ((bn.bitLength(k) + 3) >>> 2) - 1; i >= 0; i--) {
		R = double(C, double(C, double(C, double(C, R))));
		const w = (k[i >>> 3] >>> ((i & 7) << 2)) & 15;
		if (w) R = add(C, R, tbl[w]);
	}
	return R;
}

// Jacobian → affine plain { x, y }, or null for infinity
export function affine(C, P) {
	if (!P[2].length) return null;
	const c = C.ctx, z = bn.frommont(P[2], c);
	const zi = bn.tomont(bn.powmod(z, bn.sub(C.p, bn.fromInt(2)), C.p, c), c);
	const zi2 = bn.montmul(zi, zi, c);
	return { x: bn.frommont(bn.montmul(P[0], zi2, c), c), y: bn.frommont(bn.montmul(P[1], bn.montmul(zi2, zi, c), c), c) };
}

export function jacobian(C, A) {
	return [bn.tomont(A.x, C.ctx), bn.tomont(A.y, C.ctx), C.one];
}

// y^2 = x^3 - 3x + b with x, y < p
function onCurve(C, A) {
	if (bn.cmp(A.x, C.p) >= 0 || bn.cmp(A.y, C.p) >= 0) return false;
	const c = C.ctx, x = bn.tomont(A.x, c), y = bn.tomont(A.y, c);
	const x3 = bn.montmul(bn.montmul(x, x, c), x, c);
	const rhs = bn.addmod(bn.submod(x3, bn.addmod(bn.addmod(x, x, C.p), x, C.p), C.p), C.b, C.p);
	return !bn.cmp(bn.montmul(y, y, c), rhs);
}

// SEC 1, 2.3.4: uncompressed (04) or compressed (02 / 03) point → affine; DataError otherwise
export function decodePoint(C, b) {
	const s = C.size;
	if (b.length === 2 * s + 1 && b[0] === 4) {
		const A = { x: bn.fromBytes(b.subarray(1, 1 + s)), y: bn.fromBytes(b.subarray(1 + s)) };
		if (!onCurve(C, A)) throw error('DataError', C.name + ': the point is not on the curve');
		return A;
	}
	if (b.length === s + 1 && (b[0] === 2 || b[0] === 3)) {
		const x = bn.fromBytes(b.subarray(1));
		if (bn.cmp(x, C.p) >= 0) throw error('DataError', C.name + ': bad point');
		const c = C.ctx, xm = bn.tomont(x, c);
		const rhs = bn.addmod(bn.submod(bn.montmul(bn.montmul(xm, xm, c), xm, c), bn.addmod(bn.addmod(xm, xm, C.p), xm, C.p), C.p), C.b, C.p);
		let y = bn.powmod(bn.frommont(rhs, c), C.sqrtExp, C.p, c);
		if ((y.length ? y[0] & 1 : 0) !== (b[0] & 1)) y = bn.sub(C.p, y);
		const A = { x: x, y: bn.mod(y, C.p) };
		if (!onCurve(C, A)) throw error('DataError', C.name + ': the point is not on the curve');
		return A;
	}
	throw error('DataError', C.name + ': bad point encoding');
}

export function encodePoint(C, A) {
	const r = new Uint8Array(1 + 2 * C.size);
	r[0] = 4;
	r.set(bn.toBytes(A.x, C.size), 1);
	r.set(bn.toBytes(A.y, C.size), 1 + C.size);
	return r;
}

// random scalar in [1, n - 1]
export function randomScalar(C) {
	const top = C.nbits - (C.nsize - 1) * 8;
	for (;;) {
		const b = getRandomValues(new Uint8Array(C.nsize));
		b[0] &= (1 << top) - 1;
		const d = bn.fromBytes(b);
		if (d.length && bn.cmp(d, C.n) < 0) return d;
	}
}

export function publicOf(C, d) {
	return affine(C, multiply(C, d, C.G));
}

// the key type an operation needs; InvalidAccessError otherwise
export function needs(key, type) {
	if (key.type !== type) throw error('InvalidAccessError', key.algorithm.name + ': the operation needs a ' + type + ' key');
	return key[KEY];
}

// deriveBits: the first `length` bits of the secret (null: all); OperationError when longer
export function truncate(secret, length) {
	if (length === null) return secret;
	if (length > secret.length * 8) throw error('OperationError', 'deriveBits: length is larger than the secret');
	const r = secret.slice(0, (length + 7) >>> 3);
	if (length & 7) r[r.length - 1] &= 0xff << (8 - (length & 7));
	return r;
}

// ECDH / X25519 deriveBits checks on algorithm.public (spec order): public key, same algorithm, same curve
export function peer(alg, key) {
	const pub = alg.public;
	if (pub.type !== 'public') throw error('InvalidAccessError', key.algorithm.name + ': algorithm.public must be a public key');
	if (pub.algorithm.name !== key.algorithm.name) throw error('InvalidAccessError', key.algorithm.name + ': key algorithm mismatch');
	if (pub.algorithm.namedCurve !== key.algorithm.namedCurve) throw error('InvalidAccessError', key.algorithm.name + ': named curve mismatch');
	return pub[KEY];
}

function curveOf(alg) {
	const C = CURVES[alg.namedCurve];
	if (!C) throw error('NotSupportedError', alg.name + ': unsupported namedCurve ' + alg.namedCurve);
	return C;
}

// EC key operations. name: 'ECDSA' | 'ECDH'; use: JWK use; jwkAlg: namedCurve → JWK alg, or null to ignore alg;
// pub / priv: usages allowed for the public and the private key. Returns { generateKey, getPublicKey, importKey, exportKey }.
export function keys(name, use, jwkAlg, pub, priv) {
	const algorithm = C => ({ name: name, namedCurve: C.name });
	function privateFrom(C, d, A) {
		if (!d.length || bn.cmp(d, C.n) >= 0) throw error('DataError', name + ': bad private key');
		const Q = publicOf(C, d);
		if (A && (bn.cmp(A.x, Q.x) || bn.cmp(A.y, Q.y))) throw error('DataError', name + ': the public key does not match the private key');
		return { x: Q.x, y: Q.y, d: d };
	}
	return {
		generateKey(alg, extractable, usages) {
			allow(usages, pub.concat(priv));
			const C = curveOf(alg), d = randomScalar(C), Q = publicOf(C, d);
			return {
				publicKey: createKey('public', true, algorithm(C), usages.filter(u => pub.indexOf(u) >= 0), { x: Q.x, y: Q.y }),
				privateKey: createKey('private', extractable, algorithm(C), usages.filter(u => priv.indexOf(u) >= 0), { x: Q.x, y: Q.y, d: d }),
			};
		},
		getPublicKey(key, usages) {
			const k = key[KEY];
			return publicKey(key, usages, pub, { x: k.x, y: k.y });
		},
		validate(op, alg) {
			if (op === 'generateKey' || op === 'importKey') curveOf(alg);
		},
		importKey(format, data, alg, extractable, usages) {
			const C = curveOf(alg);
			let k, type = 'public';
			if (format === 'raw') {
				allow(usages, pub);
				k = decodePoint(C, data);
			} else if (format === 'spki') {
				allow(usages, pub);
				const top = der.children(data, der.root(data, 0x30));
				if (top.length !== 2) throw error('DataError', name + ': bad SubjectPublicKeyInfo');
				curveOfAlgorithmIdentifier(data, top[0], C);
				k = decodePoint(C, der.bitstring(data, top[1]));
			} else if (format === 'pkcs8') {
				allow(usages, priv);
				type = 'private';
				const top = der.children(data, der.root(data, 0x30));
				if (top.length < 3) throw error('DataError', name + ': bad PrivateKeyInfo');
				curveOfAlgorithmIdentifier(data, top[1], C);
				const sk = der.octetstring(data, top[2]), f = der.children(sk, der.root(sk, 0x30));
				if (f.length < 2 || der.uint(sk, f[0]).length !== 1 || der.uint(sk, f[0])[0] !== 1) throw error('DataError', name + ': bad ECPrivateKey');
				let A = null;
				for (let i = 2; i < f.length; i++) {
					if (f[i].tag === 0xa0) {
						const o = der.children(sk, f[i]);
						if (o.length !== 1 || der.oidOf(sk, o[0]) !== C.oid) throw error('DataError', name + ': named curve mismatch');
					} else if (f[i].tag === 0xa1) {
						const o = der.children(sk, f[i]);
						if (o.length !== 1) throw error('DataError', name + ': bad ECPrivateKey public key');
						A = decodePoint(C, der.bitstring(sk, o[0]));
					} else throw error('DataError', name + ': bad ECPrivateKey');
				}
				k = privateFrom(C, bn.fromBytes(der.octetstring(sk, f[1])), A);
			} else if (format === 'jwk') {
				type = data.d !== undefined ? 'private' : 'public';
				allow(usages, type === 'private' ? priv : pub);
				check(data, 'EC', use, usages, extractable);
				if (data.crv !== C.name) throw error('DataError', 'JWK member crv does not match namedCurve');
				if (jwkAlg && data.alg !== undefined && data.alg !== jwkAlg(C.name)) throw error('DataError', 'JWK member alg does not match the algorithm');
				if (data.x === undefined || data.y === undefined) throw error('DataError', 'JWK members x and y are required');
				const x = unb64u(data.x, 'x'), y = unb64u(data.y, 'y');
				if (x.length !== C.size || y.length !== C.size) throw error('DataError', 'JWK members x and y have a wrong length');
				const A = { x: bn.fromBytes(x), y: bn.fromBytes(y) };
				if (!onCurve(C, A)) throw error('DataError', name + ': the point is not on the curve');
				if (type === 'private') {
					const d = unb64u(data.d, 'd');
					if (d.length !== C.nsize) throw error('DataError', 'JWK member d has a wrong length');
					k = privateFrom(C, bn.fromBytes(d), A);
				} else k = A;
			} else throw error('NotSupportedError', name + ': format ' + format + ' is not supported');
			return createKey(type, extractable, algorithm(C), usages, k);
		},
		exportKey(format, key) {
			const C = CURVES[key.algorithm.namedCurve], k = key[KEY];
			const only = t => { if (key.type !== t) throw error('InvalidAccessError', name + ': only a ' + t + ' key exports as ' + format); };
			const algId = () => der.seq(der.oid(EC_OID), der.oid(C.oid));
			if (format === 'raw') { only('public'); return encodePoint(C, k); }
			if (format === 'spki') { only('public'); return der.seq(algId(), der.bits(encodePoint(C, k))); }
			if (format === 'pkcs8') {
				only('private');
				const ecpk = der.seq(der.int(Uint8Array.of(1)), der.octets(bn.toBytes(k.d, C.nsize)), der.tlv(0xa1, der.bits(encodePoint(C, k))));
				return der.seq(der.int(Uint8Array.of(0)), algId(), der.octets(ecpk));
			}
			if (format === 'jwk') {
				const j = { kty: 'EC', crv: C.name, x: b64u(bn.toBytes(k.x, C.size)), y: b64u(bn.toBytes(k.y, C.size)) };
				if (key.type === 'private') j.d = b64u(bn.toBytes(k.d, C.nsize));
				j.key_ops = Array.from(key.usages);
				j.ext = key.extractable;
				return j;
			}
			throw error('NotSupportedError', name + ': format ' + format + ' is not supported');
		},
	};
}

// AlgorithmIdentifier { id-ecPublicKey, namedCurve } must name curve C
function curveOfAlgorithmIdentifier(b, n, C) {
	const a = der.children(b, n);
	if (n.tag !== 0x30 || a.length !== 2 || der.oidOf(b, a[0]) !== EC_OID) throw error('DataError', 'not an EC key');
	if (a[1].tag !== 0x06 || der.oidOf(b, a[1]) !== C.oid) throw error('DataError', 'named curve mismatch');
}

// OKP key operations (RFC 8410 / 8037). name: 'Ed25519' | 'X25519'; oid; use: JWK use;
// jwkAlgs: accepted JWK alg values (null: ignored), exportAlg: alg written on export (or undefined);
// derive(seed bytes) → public key bytes; size: key length in bytes (32 by default).
// Returns { generateKey, getPublicKey, importKey, exportKey }.
export function okpKeys(name, oid, use, jwkAlgs, exportAlg, pub, priv, derive, size) {
	size = size || 32;
	const algorithm = () => ({ name: name });
	function exact(b, what) {
		if (b.length !== size) throw error('DataError', name + ': ' + what + ' must be ' + size + ' bytes');
		return Uint8Array.from(b);
	}
	function checkAlgorithmIdentifier(b, n) {
		const a = der.children(b, n);
		if (n.tag !== 0x30 || a.length !== 1 || der.oidOf(b, a[0]) !== oid) throw error('DataError', 'not an ' + name + ' key');
	}
	return {
		generateKey(alg, extractable, usages) {
			allow(usages, pub.concat(priv));
			const d = getRandomValues(new Uint8Array(size)), x = derive(d);
			return {
				publicKey: createKey('public', true, algorithm(), usages.filter(u => pub.indexOf(u) >= 0), { x: x }),
				privateKey: createKey('private', extractable, algorithm(), usages.filter(u => priv.indexOf(u) >= 0), { x: x, d: d }),
			};
		},
		getPublicKey(key, usages) {
			return publicKey(key, usages, pub, { x: key[KEY].x });
		},
		importKey(format, data, alg, extractable, usages) {
			let k, type = 'public';
			if (format === 'raw') {
				allow(usages, pub);
				k = { x: exact(data, 'raw key') };
			} else if (format === 'spki') {
				allow(usages, pub);
				const top = der.children(data, der.root(data, 0x30));
				if (top.length !== 2) throw error('DataError', name + ': bad SubjectPublicKeyInfo');
				checkAlgorithmIdentifier(data, top[0]);
				k = { x: exact(der.bitstring(data, top[1]), 'public key') };
			} else if (format === 'pkcs8') {
				allow(usages, priv);
				type = 'private';
				const top = der.children(data, der.root(data, 0x30));
				if (top.length < 3) throw error('DataError', name + ': bad PrivateKeyInfo');
				checkAlgorithmIdentifier(data, top[1]);
				const o = der.octetstring(data, top[2]);
				const d = exact(der.octetstring(o, der.root(o, 0x04)), 'private key');
				k = { x: derive(d), d: d };
			} else if (format === 'jwk') {
				type = data.d !== undefined ? 'private' : 'public';
				allow(usages, type === 'private' ? priv : pub);
				check(data, 'OKP', use, usages, extractable);
				if (data.crv !== name) throw error('DataError', 'JWK member crv must be ' + name);
				if (jwkAlgs && data.alg !== undefined && jwkAlgs.indexOf(data.alg) < 0) throw error('DataError', 'JWK member alg does not match the algorithm');
				if (data.x === undefined) throw error('DataError', 'JWK member x is required');
				const x = exact(unb64u(data.x, 'x'), 'x');
				if (type === 'private') {
					const d = exact(unb64u(data.d, 'd'), 'd'), q = derive(d);
					for (let i = 0; i < size; i++) if (q[i] !== x[i]) throw error('DataError', name + ': the public key does not match the private key');
					k = { x: x, d: d };
				} else k = { x: x };
			} else throw error('NotSupportedError', name + ': format ' + format + ' is not supported');
			return createKey(type, extractable, algorithm(), usages, k);
		},
		exportKey(format, key) {
			const k = key[KEY];
			const only = t => { if (key.type !== t) throw error('InvalidAccessError', name + ': only a ' + t + ' key exports as ' + format); };
			const algId = () => der.seq(der.oid(oid));
			if (format === 'raw') { only('public'); return Uint8Array.from(k.x); }
			if (format === 'spki') { only('public'); return der.seq(algId(), der.bits(k.x)); }
			if (format === 'pkcs8') { only('private'); return der.seq(der.int(Uint8Array.of(0)), algId(), der.octets(der.octets(k.d))); }
			if (format === 'jwk') {
				const j = { kty: 'OKP', crv: name, x: b64u(k.x) };
				if (key.type === 'private') j.d = b64u(k.d);
				if (exportAlg) j.alg = exportAlg;
				j.key_ops = Array.from(key.usages);
				j.ext = key.extractable;
				return j;
			}
			throw error('NotSupportedError', name + ': format ' + format + ' is not supported');
		},
	};
}
