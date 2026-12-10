// Hybrid KEMs MLKEM768-P256, MLKEM768-X25519, MLKEM1024-P384: the CG construction of
// draft-irtf-cfrg-hybrid-kems-12 (5.5) with the instances of draft-irtf-cfrg-concrete-hybrid-kems-04 (4):
// PRG SHAKE256, KDF SHA3-256, ML-KEM first, then the group. The private key is the 32-byte seed.
import { error, KEY } from '../../index.js';
import { getRandomValues } from '../.getrandomvalues.js';
import * as bn from './bn.js';
import { sha3, shake } from './keccak.js';
import * as mlKem from './ml-kem.js';
import { CURVES, multiply, affine, jacobian, decodePoint, encodePoint, publicOf } from './ec.js';
import { x25519 } from './x25519.js';
import { akpKeys } from './akp.js';

const ascii = s => Uint8Array.from(s, c => c.charCodeAt(0));

// nominal groups (concrete draft 3.1): seed bytes, element bytes, RandomScalar, Exp(g, x), Exp(element, x) → shared secret
function nist(name) {
	const C = CURVES[name], s = C.size;
	return {
		nseed: name === 'P-256' ? 128 : 48, nelem: 2 * s + 1,
		// rejection sampling over Nscalar-byte big-endian chunks
		scalar(seed) {
			for (let i = 0; i + s <= seed.length; i += s) {
				const d = bn.fromBytes(seed.subarray(i, i + s));
				if (d.length && bn.cmp(d, C.n) < 0) return d;
			}
			throw error('OperationError', name + ': no scalar in the seed');
		},
		base: d => encodePoint(C, publicOf(C, d)),
		shared(el, d) {
			let A;
			try { A = decodePoint(C, el); } catch (e) { throw error('OperationError', name + ': not a point of the curve'); }
			const S = affine(C, multiply(C, d, jacobian(C, A)));
			if (!S) throw error('OperationError', name + ': the shared point is at infinity');
			return bn.toBytes(S.x, s);
		},
	};
}

const NINE = new Uint8Array(32);
NINE[0] = 9;
const X25519 = {
	nseed: 32, nelem: 32,
	scalar: seed => Uint8Array.from(seed),
	base: d => x25519(d, NINE),
	shared: (el, d) => x25519(d, el),
};

const SETS = {
	'MLKEM768-P256': { kem: mlKem.params('ML-KEM-768'), group: nist('P-256'), label: ascii('MLKEM768-P256') },
	'MLKEM768-X25519': { kem: mlKem.params('ML-KEM-768'), group: X25519, label: Uint8Array.of(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c) },
	'MLKEM1024-P384': { kem: mlKem.params('ML-KEM-1024'), group: nist('P-384'), label: ascii('MLKEM1024-P384') },
};
for (const name in SETS) {
	const H = SETS[name];
	H.ekPQ = 384 * H.kem.k + 32;
	H.ctPQ = 32 * (H.kem.du * H.kem.k + H.kem.dv);
}

function concat() {
	let n = 0;
	for (const a of arguments) n += a.length;
	const r = new Uint8Array(n);
	n = 0;
	for (const a of arguments) { r.set(a, n); n += a.length; }
	return r;
}

// expandDecapsKeyG (hybrid-kems 5.1.1)
function expand(H, seed) {
	const full = shake(256, seed, 64 + H.group.nseed);
	const pq = mlKem.keyGen(H.kem, full.subarray(0, 32), full.subarray(32, 64));
	const dkT = H.group.scalar(full.subarray(64));
	return { ekPQ: pq.ek, dkPQ: pq.dk, dkT: dkT, ekT: H.group.base(dkT) };
}

const combine = (H, ssPQ, ssT, ctT, ekT) => sha3(256, concat(ssPQ, ssT, ctT, ekT, H.label));

// DeriveKeyPair(seed) → the encapsulation key
export function publicKeyOf(H, seed) {
	const k = expand(H, seed);
	return concat(k.ekPQ, k.ekT);
}

// Encaps (EncapsDerand with rnd: 32 bytes for ML-KEM, then the group seed)
export function encaps(H, ek, rnd) {
	if (ek.length !== H.ekPQ + H.group.nelem) throw error('OperationError', 'the encapsulation key has a wrong length');
	const ekPQ = ek.subarray(0, H.ekPQ), ekT = ek.subarray(H.ekPQ);
	if (!mlKem.checkEk(H.kem, ekPQ)) throw error('OperationError', 'the encapsulation key is not valid');
	rnd = rnd || getRandomValues(new Uint8Array(32 + H.group.nseed));
	const pq = mlKem.encaps(H.kem, ekPQ, rnd.subarray(0, 32));
	const skE = H.group.scalar(rnd.subarray(32)), ctT = H.group.base(skE), ssT = H.group.shared(ekT, skE);
	return { sharedKey: combine(H, pq.sharedKey, ssT, ctT, ekT), ciphertext: concat(pq.ciphertext, ctT) };
}

export function decaps(H, seed, ct) {
	if (ct.length !== H.ctPQ + H.group.nelem) throw error('OperationError', 'the ciphertext has a wrong length');
	const k = expand(H, seed), ctT = ct.subarray(H.ctPQ);
	const ssPQ = mlKem.decaps(H.kem, k.dkPQ, ct.subarray(0, H.ctPQ));
	return combine(H, ssPQ, H.group.shared(ctT, k.dkT), ctT, k.ekT);
}

export function params(name) {
	return SETS[name];
}

// Web Crypto

const KEYS = {};
for (const name in SETS) {
	const H = SETS[name];
	KEYS[name] = akpKeys({
		name: name, use: 'enc', seeded: true, noDer: true,
		pub: ['encapsulateKey', 'encapsulateBits'], priv: ['decapsulateKey', 'decapsulateBits'],
		privateLength: 32, publicLength: H.ekPQ + H.group.nelem,
		fromPrivate(seed) {
			return { pub: publicKeyOf(H, seed), expanded: seed };
		},
	});
}

const keys = name => KEYS[name];

export function generateKey(alg, extractable, usages) { return keys(alg.name).generateKey(alg, extractable, usages); }
export function importKey(format, data, alg, extractable, usages) { return keys(alg.name).importKey(format, data, alg, extractable, usages); }
export function exportKey(format, key) { return keys(key.algorithm.name).exportKey(format, key); }
export function getPublicKey(key, usages) { return keys(key.algorithm.name).getPublicKey(key, usages); }

export function encapsulate(alg, key) {
	if (key.type !== 'public') throw error('InvalidAccessError', alg.name + ': encapsulation needs a public key');
	return encaps(SETS[alg.name], key[KEY].pub);
}

export function decapsulate(alg, key, ciphertext) {
	if (key.type !== 'private') throw error('InvalidAccessError', alg.name + ': decapsulation needs a private key');
	return decaps(SETS[alg.name], key[KEY].priv, ciphertext);
}
