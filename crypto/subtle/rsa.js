// RSA (RFC 8017) on bn.js: key generation, the public and private (CRT) operations, MGF1,
// and the key operations shared by RSA-OAEP, RSA-PSS and RSASSA-PKCS1-v1_5.
//
// Key material: { n, e } for a public key, { n, e, d, p, q, dp, dq, qi } for a private one,
// all bn numbers (Uint32Array, see bn.js).
import { createKey, allow, error, hash, publicKey, KEY } from '../../index.js';
import { getRandomValues } from '../.getrandomvalues.js';
import * as bn from './bn.js';
import * as der from './der.js';
import { b64u, unb64u, check } from './jwk.js';

const RSA_OID = '1.2.840.113549.1.1.1';
const PRIVATE = ['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'];

// primes below 8000 for trial division
const SMALL = [];
for (let i = 3; i < 8000; i += 2) {
	let prime = true;
	for (let j = 0; SMALL[j] * SMALL[j] <= i; j++) if (i % SMALL[j] === 0) { prime = false; break; }
	if (prime) SMALL.push(i);
}

function random(bytes) {
	return getRandomValues(new Uint8Array(bytes));
}

// odd number of exactly `bits` bits with the two top bits set, so p * q has exactly the sum of bits
function candidate(bits) {
	const len = (bits + 7) >>> 3, b = random(len), top = bits - (len - 1) * 8;
	b[0] &= (1 << top) - 1;
	if (top >= 2) b[0] |= 3 << (top - 2);
	else { b[0] |= 1; b[1] |= 0x80; }
	b[len - 1] |= 1;
	return bn.fromBytes(b);
}

// Miller-Rabin rounds for a 2^-100 error bound (FIPS 186-4, table C.3)
function rounds(bits) {
	return bits >= 1536 ? 4 : bits >= 1024 ? 5 : bits >= 512 ? 7 : 10;
}

function probablePrime(c) {
	for (const p of SMALL) if (bn.modInt(c, p) === 0) return false;
	const c1 = bn.sub(c, bn.ONE), ctx = bn.mont(c), len = (bn.bitLength(c) + 7) >>> 3;
	let s = 0;
	while (!bn.bit(c1, s)) s++;
	const d = bn.shr(c1, s), c3 = bn.sub(c, bn.fromInt(3));
	for (let r = rounds(bn.bitLength(c)); r > 0; r--) {
		const a = bn.add(bn.mod(bn.fromBytes(random(len)), c3), bn.fromInt(2));
		let x = bn.powmod(a, d, c, ctx);
		if ((x.length === 1 && x[0] === 1) || !bn.cmp(x, c1)) continue;
		let composite = true;
		for (let i = 1; i < s && composite; i++) {
			x = bn.mulmod(x, x, c);
			if (!bn.cmp(x, c1)) composite = false;
		}
		if (composite) return false;
	}
	return true;
}

function prime(bits, e) {
	for (;;) {
		const c = candidate(bits);
		if (probablePrime(c)) {
			const g = bn.gcd(e, bn.sub(c, bn.ONE));
			if (g.length === 1 && g[0] === 1) return c;
		}
	}
}

// modulus of exactly `bits` bits, public exponent e (odd, >= 3)
export function generate(bits, e) {
	for (;;) {
		let p = prime(bits - (bits >>> 1), e), q = prime(bits >>> 1, e);
		if (!bn.cmp(p, q)) continue;
		if (bn.cmp(p, q) < 0) { const t = p; p = q; q = t; }
		const n = bn.mul(p, q);
		if (bn.bitLength(n) !== bits) continue;
		const p1 = bn.sub(p, bn.ONE), q1 = bn.sub(q, bn.ONE);
		const lambda = bn.divmod(bn.mul(p1, q1), bn.gcd(p1, q1))[0];
		const d = bn.invmod(e, lambda);
		if (!d) continue;
		return { n: n, e: e, d: d, p: p, q: q, dp: bn.mod(d, p1), dq: bn.mod(d, q1), qi: bn.invmod(q, p) };
	}
}

// x^e mod n
export function publicOp(k, x) {
	return bn.powmod(x, k.e, k.n);
}

// x^d mod n through the CRT; the result is checked with the public exponent (fault attacks)
export function privateOp(k, x) {
	const m1 = bn.powmod(bn.mod(x, k.p), k.dp, k.p);
	const m2 = bn.powmod(bn.mod(x, k.q), k.dq, k.q);
	const h = bn.mulmod(k.qi, bn.submod(m1, bn.mod(m2, k.p), k.p), k.p);
	const m = bn.add(m2, bn.mul(h, k.q));
	if (bn.cmp(publicOp(k, m), x)) throw error('OperationError', 'RSA: private key operation failed');
	return m;
}

// modulus length in bytes
export function size(k) {
	return (bn.bitLength(k.n) + 7) >>> 3;
}

// MGF1 (RFC 8017 B.2.1)
export function mgf1(hashName, seed, len) {
	const h = hash(hashName), out = new Uint8Array(len), m = new Uint8Array(seed.length + 4);
	m.set(seed);
	for (let c = 0, p = 0; p < len; c++, p += h.size) {
		const q = seed.length;
		m[q] = c >>> 24; m[q + 1] = c >>> 16; m[q + 2] = c >>> 8; m[q + 3] = c;
		const t = h.f(m);
		out.set(len - p < h.size ? t.subarray(0, len - p) : t, p);
	}
	return out;
}

// key operations

function parseSpki(b) {
	const top = der.children(b, der.root(b, 0x30));
	if (top.length !== 2) throw error('DataError', 'RSA: bad SubjectPublicKeyInfo');
	checkAlgorithm(b, top[0]);
	const pk = der.bitstring(b, top[1]);
	const ints = der.children(pk, der.root(pk, 0x30));
	if (ints.length !== 2) throw error('DataError', 'RSA: bad RSAPublicKey');
	return { n: bn.fromBytes(der.uint(pk, ints[0])), e: bn.fromBytes(der.uint(pk, ints[1])) };
}

function parsePkcs8(b) {
	const top = der.children(b, der.root(b, 0x30));
	if (top.length < 3 || top.length > 4 || der.uint(b, top[0]).length > 1 || der.uint(b, top[0])[0] > 1) {
		throw error('DataError', 'RSA: bad PrivateKeyInfo');
	}
	checkAlgorithm(b, top[1]);
	const sk = der.octetstring(b, top[2]);
	const ints = der.children(sk, der.root(sk, 0x30));
	// version 0 with 9 integers: multi-prime keys (version 1) are not supported
	if (ints.length !== 9 || der.uint(sk, ints[0]).length !== 1 || der.uint(sk, ints[0])[0] !== 0) {
		throw error('DataError', 'RSA: bad or multi-prime RSAPrivateKey');
	}
	const k = {};
	PRIVATE.forEach((name, i) => { k[name] = bn.fromBytes(der.uint(sk, ints[i + 1])); });
	return k;
}

function checkAlgorithm(b, n) {
	const a = der.children(b, n);
	if (n.tag !== 0x30 || !a.length || a.length > 2 || der.oidOf(b, a[0]) !== RSA_OID) throw error('DataError', 'RSA: not an rsaEncryption key');
	if (a.length === 2 && (a[1].tag !== 0x05 || a[1].end !== a[1].start)) throw error('DataError', 'RSA: algorithm parameters must be NULL');
}

function algorithmIdentifier() {
	return der.seq(der.oid(RSA_OID), der.nul());
}

function valid(k) {
	if (!k.n.length || !k.e.length) throw error('DataError', 'RSA: modulus and exponent cannot be zero');
	return k;
}

// name: 'RSA-OAEP'…; use: JWK use ('enc' | 'sig'); jwkAlg(hashName) → JWK alg;
// pub / priv: usages allowed for the public and the private key.
// Returns { generateKey, getPublicKey, importKey, exportKey }.
export function keys(name, use, jwkAlg, pub, priv) {
	function checkGen(bits, e) {
		if (bits < 512 || bits > 16384) throw error('OperationError', name + ': modulusLength must be between 512 and 16384');
		if (bn.bitLength(e) < 2 || !(e[0] & 1)) throw error('OperationError', name + ': publicExponent must be odd and at least 3');
	}
	function algorithm(k, hashName) {
		return { name: name, modulusLength: bn.bitLength(k.n), publicExponent: bn.toBytes(k.e), hash: { name: hashName } };
	}
	return {
		generateKey(alg, extractable, usages) {
			allow(usages, pub.concat(priv));
			const bits = alg.modulusLength, e = bn.fromBytes(alg.publicExponent);
			checkGen(bits, e);
			const k = generate(bits, e);
			return {
				publicKey: createKey('public', true, algorithm(k, alg.hash.name), usages.filter(u => pub.indexOf(u) >= 0), { n: k.n, e: k.e }),
				privateKey: createKey('private', extractable, algorithm(k, alg.hash.name), usages.filter(u => priv.indexOf(u) >= 0), k),
			};
		},
		getPublicKey(key, usages) {
			const k = key[KEY];
			return publicKey(key, usages, pub, { n: k.n, e: k.e });
		},
		validate(op, alg) {
			if (op === 'generateKey') checkGen(alg.modulusLength, bn.fromBytes(alg.publicExponent));
		},
		importKey(format, data, alg, extractable, usages) {
			let k, type;
			if (format === 'spki') {
				allow(usages, pub);
				k = parseSpki(data); type = 'public';
			} else if (format === 'pkcs8') {
				allow(usages, priv);
				k = parsePkcs8(data); type = 'private';
			} else if (format === 'jwk') {
				type = data.d !== undefined ? 'private' : 'public';
				allow(usages, type === 'private' ? priv : pub);
				check(data, 'RSA', use, usages, extractable);
				if (!jwkAlg(alg.hash.name)) throw error('NotSupportedError', name + ': JWK has no alg for ' + alg.hash.name);
				if (data.alg !== undefined && data.alg !== jwkAlg(alg.hash.name)) throw error('DataError', 'JWK member alg does not match the algorithm');
				if (data.oth !== undefined) throw error('DataError', 'RSA: multi-prime keys are not supported');
				k = {};
				for (const m of type === 'private' ? PRIVATE : ['n', 'e']) {
					if (data[m] === undefined) throw error('DataError', 'JWK member ' + m + ' is required');
					k[m] = bn.fromBytes(unb64u(data[m], m));
				}
			} else throw error('NotSupportedError', name + ': format ' + format + ' is not supported');
			return createKey(type, extractable, algorithm(valid(k), alg.hash.name), usages, k);
		},
		exportKey(format, key) {
			const k = key[KEY], t = x => bn.toBytes(x);
			if (format === 'spki') {
				if (key.type !== 'public') throw error('InvalidAccessError', name + ': only a public key exports as spki');
				return der.seq(algorithmIdentifier(), der.bits(der.seq(der.int(t(k.n)), der.int(t(k.e)))));
			}
			if (format === 'pkcs8') {
				if (key.type !== 'private') throw error('InvalidAccessError', name + ': only a private key exports as pkcs8');
				const ints = [der.int(Uint8Array.of(0))].concat(PRIVATE.map(m => der.int(t(k[m]))));
				return der.seq(der.int(Uint8Array.of(0)), algorithmIdentifier(), der.octets(der.seq.apply(null, ints)));
			}
			if (format === 'jwk') {
				const j = { kty: 'RSA' };
				for (const m of key.type === 'private' ? PRIVATE : ['n', 'e']) j[m] = b64u(t(k[m]));
				j.alg = jwkAlg(key.algorithm.hash.name);
				if (!j.alg) throw error('NotSupportedError', name + ': JWK has no alg for ' + key.algorithm.hash.name);
				j.key_ops = Array.from(key.usages);
				j.ext = key.extractable;
				return j;
			}
			throw error('NotSupportedError', name + ': format ' + format + ' is not supported');
		},
	};
}

// the key type an operation needs; InvalidAccessError otherwise
export function needs(key, type) {
	if (key.type !== type) throw error('InvalidAccessError', 'RSA: the operation needs a ' + type + ' key');
	return key[KEY];
}
