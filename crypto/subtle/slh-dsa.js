// SLH-DSA (FIPS 205): the 12 parameter sets, SHA2 and SHAKE; pure mode with a context, hedged signing.
// Keys: private SK.seed || SK.prf || PK.seed || PK.root (4n bytes), public PK.seed || PK.root (2n bytes).
// Tree indices up to 64 bits are kept as [high 32 bits, low 32 bits].
import { error, KEY } from '../../index.js';
import { getRandomValues } from '../.getrandomvalues.js';
import { sha256, midstate } from './sha-256.js';
import { sha512, midstate512 } from './sha-512.js';
import { shake } from './keccak.js';
import { hmac } from './hmac.js';
import { mgf1 } from './rsa.js';
import { akpKeys } from './akp.js';

// [n, h, d, h', a, k, m]
const SIZES = {
	'128s': [16, 63, 7, 9, 12, 14, 30], '128f': [16, 66, 22, 3, 6, 33, 34],
	'192s': [24, 63, 7, 9, 14, 17, 39], '192f': [24, 66, 22, 3, 8, 33, 42],
	'256s': [32, 64, 8, 8, 14, 22, 47], '256f': [32, 68, 17, 4, 9, 35, 49],
};
const SETS = {};
['SHA2-128s', 'SHA2-128f', 'SHA2-192s', 'SHA2-192f', 'SHA2-256s', 'SHA2-256f',
	'SHAKE-128s', 'SHAKE-128f', 'SHAKE-192s', 'SHAKE-192f', 'SHAKE-256s', 'SHAKE-256f'].forEach((s, i) => {
	const z = SIZES[s.slice(-4)], n = z[0];
	SETS['SLH-DSA-' + s] = {
		shake: s.slice(0, 5) === 'SHAKE', n: n, h: z[1], d: z[2], hp: z[3], a: z[4], k: z[5], m: z[6],
		len: 2 * n + 3, oid: '2.16.840.1.101.3.4.3.' + (20 + i),
		sigLength: n * (1 + z[5] * (1 + z[4]) + z[1] + z[2] * (2 * n + 3)),
	};
});

const WOTS_HASH = 0, WOTS_PK = 1, TREE = 2, FORS_TREE = 3, FORS_ROOTS = 4, WOTS_PRF = 5, FORS_PRF = 6;

function concat() {
	let n = 0;
	for (const a of arguments) n += a.length;
	const r = new Uint8Array(n);
	n = 0;
	for (const a of arguments) { r.set(a, n); n += a.length; }
	return r;
}

// ADRS (32 bytes), 4.2
const put32 = (A, o, v) => { A[o] = v >>> 24; A[o + 1] = v >>> 16; A[o + 2] = v >>> 8; A[o + 3] = v; };
const get32 = (A, o) => (A[o] << 24 | A[o + 1] << 16 | A[o + 2] << 8 | A[o + 3]) >>> 0;
const setLayer = (A, l) => put32(A, 0, l);
const setTree = (A, t) => { put32(A, 4, 0); put32(A, 8, t[0]); put32(A, 12, t[1]); };
const setType = (A, y) => { put32(A, 16, y); A.fill(0, 20); };
const setKeyPair = (A, i) => put32(A, 20, i);
const getKeyPair = A => get32(A, 20);
const setChain = (A, i) => put32(A, 24, i);
const setTreeHeight = setChain;
const setHash = (A, i) => put32(A, 28, i);
const setTreeIndex = setHash;
const getTreeIndex = A => get32(A, 28);

// The hash functions of a parameter set for one key (10.1, 11.1, 11.2):
// { F(A, m), H(A, m), T(A, m), PRF(A), Hmsg(R, M), PRFmsg(rand, M) }
export function suite(P, pkSeed, pkRoot, skSeed, skPrf) {
	const n = P.n;
	if (P.shake) {
		const f = (A, m) => shake(256, concat(pkSeed, A, m), n);
		return {
			F: f, H: f, T: f,
			PRF: A => shake(256, concat(pkSeed, A, skSeed), n),
			Hmsg: (R, M) => shake(256, concat(R, pkSeed, pkRoot, M), P.m),
			PRFmsg: (rand, M) => shake(256, concat(skPrf, rand, M), n),
		};
	}
	const block = new Uint8Array(64);
	block.set(pkSeed);
	const mid = midstate(block), c = A => concat(A.subarray(3, 4), A.subarray(8, 16), A.subarray(19, 20), A.subarray(20, 32));
	const f = (A, m) => sha256(concat(c(A), m), mid).subarray(0, n);
	const s = {
		F: f, H: f, T: f,
		PRF: A => sha256(concat(c(A), skSeed), mid).subarray(0, n),
		Hmsg: (R, M) => mgf1('SHA-256', concat(R, pkSeed, sha256(concat(R, pkSeed, pkRoot, M))), P.m),
		PRFmsg: (rand, M) => hmac('SHA-256', skPrf, concat(rand, M)).subarray(0, n),
	};
	if (n > 16) {
		const block2 = new Uint8Array(128);
		block2.set(pkSeed);
		const mid2 = midstate512(block2), g = (A, m) => sha512(concat(c(A), m), mid2).subarray(0, n);
		s.H = g; s.T = g;
		s.Hmsg = (R, M) => mgf1('SHA-512', concat(R, pkSeed, sha512(concat(R, pkSeed, pkRoot, M))), P.m);
		s.PRFmsg = (rand, M) => hmac('SHA-512', skPrf, concat(rand, M)).subarray(0, n);
	}
	return s;
}

// Algorithm 4: base_2b
function base2b(X, b, outLen) {
	const r = new Array(outLen);
	let i = 0, bits = 0, total = 0;
	for (let o = 0; o < outLen; o++) {
		while (bits < b) { total = (total << 8 | X[i++]) & 0xffffff; bits += 8; }
		bits -= b;
		r[o] = (total >>> bits) & ((1 << b) - 1);
	}
	return r;
}

// WOTS+ (5)
function chain(S, X, i, s, A) {
	let t = X;
	for (let j = i; j < i + s; j++) { setHash(A, j); t = S.F(A, t); }
	return t;
}

function wotsDigits(P, M) {
	const msg = base2b(M, 4, 2 * P.n);
	let csum = 0;
	for (const v of msg) csum += 15 - v;
	csum <<= 4;
	return msg.concat(base2b(Uint8Array.of(csum >>> 8, csum), 4, 3));
}

function wotsSecret(S, A, i) {
	const sk = Uint8Array.from(A);
	setType(sk, WOTS_PRF);
	setKeyPair(sk, getKeyPair(A));
	setChain(sk, i);
	return S.PRF(sk);
}

function wotsPublic(S, P, A, tmp) {
	const pk = Uint8Array.from(A);
	setType(pk, WOTS_PK);
	setKeyPair(pk, getKeyPair(A));
	return S.T(pk, concat.apply(null, tmp));
}

function wotsPkGen(S, P, A) {
	const tmp = [];
	for (let i = 0; i < P.len; i++) { const sk = wotsSecret(S, A, i); setChain(A, i); tmp.push(chain(S, sk, 0, 15, A)); }
	return wotsPublic(S, P, A, tmp);
}

function wotsSign(S, P, M, A) {
	const msg = wotsDigits(P, M), sig = [];
	for (let i = 0; i < P.len; i++) { const sk = wotsSecret(S, A, i); setChain(A, i); sig.push(chain(S, sk, 0, msg[i], A)); }
	return concat.apply(null, sig);
}

function wotsPkFromSig(S, P, sig, M, A) {
	const msg = wotsDigits(P, M), tmp = [], n = P.n;
	for (let i = 0; i < P.len; i++) { setChain(A, i); tmp.push(chain(S, sig.subarray(i * n, (i + 1) * n), msg[i], 15 - msg[i], A)); }
	return wotsPublic(S, P, A, tmp);
}

// XMSS (6)
function xmssNode(S, P, i, z, A) {
	if (z === 0) {
		setType(A, WOTS_HASH);
		setKeyPair(A, i);
		return wotsPkGen(S, P, A);
	}
	const l = xmssNode(S, P, 2 * i, z - 1, A), r = xmssNode(S, P, 2 * i + 1, z - 1, A);
	setType(A, TREE);
	setTreeHeight(A, z);
	setTreeIndex(A, i);
	return S.H(A, concat(l, r));
}

function xmssSign(S, P, M, idx, A) {
	const auth = [];
	for (let j = 0; j < P.hp; j++) auth.push(xmssNode(S, P, (idx >>> j) ^ 1, j, A));
	setType(A, WOTS_HASH);
	setKeyPair(A, idx);
	return concat(wotsSign(S, P, M, A), concat.apply(null, auth));
}

function xmssPkFromSig(S, P, idx, sig, M, A) {
	const n = P.n;
	setType(A, WOTS_HASH);
	setKeyPair(A, idx);
	let node = wotsPkFromSig(S, P, sig.subarray(0, P.len * n), M, A);
	setType(A, TREE);
	setTreeIndex(A, idx);
	for (let k = 0; k < P.hp; k++) {
		const auth = sig.subarray((P.len + k) * n, (P.len + k + 1) * n);
		setTreeHeight(A, k + 1);
		if (((idx >>> k) & 1) === 0) { setTreeIndex(A, getTreeIndex(A) / 2); node = S.H(A, concat(node, auth)); }
		else { setTreeIndex(A, (getTreeIndex(A) - 1) / 2); node = S.H(A, concat(auth, node)); }
	}
	return node;
}

// hypertree (7); tree: [hi, lo]
function shiftTree(t, b) {
	return [t[0] >>> b, (t[1] >>> b | t[0] << (32 - b)) >>> 0];
}

function htSign(S, P, M, tree, leaf) {
	const A = new Uint8Array(32), xs = P.n * (P.len + P.hp), parts = [];
	setTree(A, tree);
	let sig = xmssSign(S, P, M, leaf, A);
	parts.push(sig);
	let root = xmssPkFromSig(S, P, leaf, sig, M, A);
	for (let j = 1; j < P.d; j++) {
		leaf = tree[1] & ((1 << P.hp) - 1);
		tree = shiftTree(tree, P.hp);
		setLayer(A, j);
		setTree(A, tree);
		sig = xmssSign(S, P, root, leaf, A);
		parts.push(sig);
		if (j < P.d - 1) root = xmssPkFromSig(S, P, leaf, sig, root, A);
	}
	return concat.apply(null, parts);
}

function htVerify(S, P, M, sig, tree, leaf, pkRoot) {
	const A = new Uint8Array(32), xs = P.n * (P.len + P.hp);
	setTree(A, tree);
	let node = xmssPkFromSig(S, P, leaf, sig.subarray(0, xs), M, A);
	for (let j = 1; j < P.d; j++) {
		leaf = tree[1] & ((1 << P.hp) - 1);
		tree = shiftTree(tree, P.hp);
		setLayer(A, j);
		setTree(A, tree);
		node = xmssPkFromSig(S, P, leaf, sig.subarray(j * xs, (j + 1) * xs), node, A);
	}
	let d = 0;
	for (let i = 0; i < P.n; i++) d |= node[i] ^ pkRoot[i];
	return d === 0;
}

// FORS (8)
function forsSecret(S, A, idx) {
	const sk = Uint8Array.from(A);
	setType(sk, FORS_PRF);
	setKeyPair(sk, getKeyPair(A));
	setTreeIndex(sk, idx);
	return S.PRF(sk);
}

function forsNode(S, P, i, z, A) {
	if (z === 0) {
		const sk = forsSecret(S, A, i);
		setTreeHeight(A, 0);
		setTreeIndex(A, i);
		return S.F(A, sk);
	}
	const l = forsNode(S, P, 2 * i, z - 1, A), r = forsNode(S, P, 2 * i + 1, z - 1, A);
	setTreeHeight(A, z);
	setTreeIndex(A, i);
	return S.H(A, concat(l, r));
}

function forsSign(S, P, md, A) {
	const idx = base2b(md, P.a, P.k), parts = [];
	for (let i = 0; i < P.k; i++) {
		parts.push(forsSecret(S, A, i * (1 << P.a) + idx[i]));
		for (let j = 0; j < P.a; j++) parts.push(forsNode(S, P, i * (1 << (P.a - j)) + ((idx[i] >>> j) ^ 1), j, A));
	}
	return concat.apply(null, parts);
}

function forsPkFromSig(S, P, sig, md, A) {
	const idx = base2b(md, P.a, P.k), n = P.n, roots = [];
	for (let i = 0; i < P.k; i++) {
		const o = i * (P.a + 1) * n;
		setTreeHeight(A, 0);
		setTreeIndex(A, i * (1 << P.a) + idx[i]);
		let node = S.F(A, sig.subarray(o, o + n));
		for (let j = 0; j < P.a; j++) {
			const auth = sig.subarray(o + (j + 1) * n, o + (j + 2) * n);
			setTreeHeight(A, j + 1);
			if (((idx[i] >>> j) & 1) === 0) { setTreeIndex(A, getTreeIndex(A) / 2); node = S.H(A, concat(node, auth)); }
			else { setTreeIndex(A, (getTreeIndex(A) - 1) / 2); node = S.H(A, concat(auth, node)); }
		}
		roots.push(node);
	}
	const pk = Uint8Array.from(A);
	setType(pk, FORS_ROOTS);
	setKeyPair(pk, getKeyPair(A));
	return S.T(pk, concat.apply(null, roots));
}

// the message digest split into md, the tree index and the leaf index (Algorithm 19, 20)
function split(P, digest) {
	const mdLen = Math.ceil(P.k * P.a / 8), treeBits = P.h - P.h / P.d, treeLen = Math.ceil(treeBits / 8), leafBits = P.h / P.d;
	const md = digest.subarray(0, mdLen), tb = digest.subarray(mdLen, mdLen + treeLen), lb = digest.subarray(mdLen + treeLen, mdLen + treeLen + Math.ceil(leafBits / 8));
	let hi = 0, lo = 0;
	for (let i = 0; i < tb.length; i++) { hi = (hi << 8 | lo >>> 24) >>> 0; lo = (lo << 8 | tb[i]) >>> 0; }
	if (treeBits < 64) hi = treeBits <= 32 ? 0 : hi & (Math.pow(2, treeBits - 32) - 1);
	if (treeBits < 32) lo &= (1 << treeBits) - 1;
	let leaf = 0;
	for (let i = 0; i < lb.length; i++) leaf = leaf * 256 + lb[i];
	return { md: md, tree: [hi >>> 0, lo >>> 0], leaf: leaf % Math.pow(2, leafBits) };
}

// Algorithm 18: slh_keygen_internal
export function keyGen(P, skSeed, skPrf, pkSeed) {
	const S = suite(P, pkSeed, null, skSeed, skPrf), A = new Uint8Array(32);
	setLayer(A, P.d - 1);
	const root = xmssNode(S, P, 0, P.hp, A);
	return concat(skSeed, skPrf, pkSeed, root);
}

// Algorithm 19: slh_sign_internal(M, SK, addrnd)
export function signInternal(P, sk, M, addrnd) {
	const n = P.n, skSeed = sk.subarray(0, n), skPrf = sk.subarray(n, 2 * n), pkSeed = sk.subarray(2 * n, 3 * n), pkRoot = sk.subarray(3 * n, 4 * n);
	const S = suite(P, pkSeed, pkRoot, skSeed, skPrf);
	const R = S.PRFmsg(addrnd, M), x = split(P, S.Hmsg(R, M)), A = new Uint8Array(32);
	setTree(A, x.tree);
	setType(A, FORS_TREE);
	setKeyPair(A, x.leaf);
	const fors = forsSign(S, P, x.md, A), pkFors = forsPkFromSig(S, P, fors, x.md, A);
	return concat(R, fors, htSign(S, P, pkFors, x.tree, x.leaf));
}

// Algorithm 20: slh_verify_internal(M, SIG, PK)
export function verifyInternal(P, pk, M, sig) {
	const n = P.n;
	if (sig.length !== P.sigLength || pk.length !== 2 * n) return false;
	const pkSeed = pk.subarray(0, n), pkRoot = pk.subarray(n), S = suite(P, pkSeed, pkRoot, null, null);
	const R = sig.subarray(0, n), forsLen = P.k * (1 + P.a) * n, fors = sig.subarray(n, n + forsLen);
	const x = split(P, S.Hmsg(R, M)), A = new Uint8Array(32);
	setTree(A, x.tree);
	setType(A, FORS_TREE);
	setKeyPair(A, x.leaf);
	return htVerify(S, P, forsPkFromSig(S, P, fors, x.md, A), sig.subarray(n + forsLen), x.tree, x.leaf, pkRoot);
}

export function params(name) {
	return SETS[name];
}

// Web Crypto

const KEYS = {};
for (const name in SETS) {
	const P = SETS[name], n = P.n;
	KEYS[name] = akpKeys({
		name: name, oid: P.oid, use: 'sig', seeded: false, pub: ['verify'], priv: ['sign'],
		privateLength: 4 * n, publicLength: 2 * n,
		fromPrivate(sk) {
			return { pub: sk.slice(2 * n), expanded: sk };
		},
		generate() {
			const r = getRandomValues(new Uint8Array(3 * n));
			return keyGen(P, r.subarray(0, n), r.subarray(n, 2 * n), r.subarray(2 * n));
		},
	});
}

const keys = name => KEYS[name];

export function generateKey(alg, extractable, usages) { return keys(alg.name).generateKey(alg, extractable, usages); }
export function importKey(format, data, alg, extractable, usages) { return keys(alg.name).importKey(format, data, alg, extractable, usages); }
export function exportKey(format, key) { return keys(key.algorithm.name).exportKey(format, key); }
export function getPublicKey(key, usages) { return keys(key.algorithm.name).getPublicKey(key, usages); }

function context(alg) {
	const ctx = alg.context || new Uint8Array(0);
	if (ctx.length > 255) throw error('OperationError', alg.name + ': context must be at most 255 bytes');
	return ctx;
}

export function validate(op, alg) {
	if (op === 'sign' || op === 'verify') context(alg);
}

export function sign(alg, key, data) {
	const ctx = context(alg);
	if (key.type !== 'private') throw error('InvalidAccessError', alg.name + ': signing needs a private key');
	const P = SETS[alg.name];
	return signInternal(P, key[KEY].expanded, concat(Uint8Array.of(0, ctx.length), ctx, data), getRandomValues(new Uint8Array(P.n)));
}

// the specification has no context check in verify; a context over 255 bytes cannot be encoded: OperationError, as in sign
export function verify(alg, key, signature, data) {
	const ctx = context(alg);
	if (key.type !== 'public') throw error('InvalidAccessError', alg.name + ': verifying needs a public key');
	return verifyInternal(SETS[alg.name], key[KEY].pub, concat(Uint8Array.of(0, ctx.length), ctx, data), signature);
}
