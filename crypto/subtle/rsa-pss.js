// RSA-PSS (RFC 8017, 8.1): EMSA-PSS with MGF1 over the key's hash, saltLength from the parameters.
import { error, hash } from '../../index.js';
import { getRandomValues } from '../.getrandomvalues.js';
import * as bn from './bn.js';
import { keys, needs, size, mgf1, publicOp, privateOp } from './rsa.js';

const JWK = { 'SHA-1': 'PS1', 'SHA-256': 'PS256', 'SHA-384': 'PS384', 'SHA-512': 'PS512' };
const k = keys('RSA-PSS', 'sig', h => JWK[h], ['verify'], ['sign']);
export const generateKey = k.generateKey, importKey = k.importKey, exportKey = k.exportKey, getPublicKey = k.getPublicKey, validate = k.validate;

// M' = 0^8 || mHash || salt
function digestOf(h, mHash, salt) {
	const m = new Uint8Array(8 + mHash.length + salt.length);
	m.set(mHash, 8);
	m.set(salt, 8 + mHash.length);
	return h.f(m);
}

export function sign(alg, key, data) {
	const kk = needs(key, 'private'), name = key.algorithm.hash.name, h = hash(name);
	const emBits = bn.bitLength(kk.n) - 1, emLen = (emBits + 7) >>> 3, sLen = alg.saltLength, hl = h.size;
	if (emLen < hl + sLen + 2) throw error('OperationError', 'RSA-PSS: saltLength is too large for the key');
	const salt = getRandomValues(new Uint8Array(sLen)), H = digestOf(h, h.f(data), salt);
	// EM = maskedDB || H || 0xbc, DB = PS || 0x01 || salt
	const db = new Uint8Array(emLen - hl - 1);
	db[db.length - sLen - 1] = 1;
	db.set(salt, db.length - sLen);
	const mask = mgf1(name, H, db.length);
	for (let i = 0; i < db.length; i++) db[i] ^= mask[i];
	db[0] &= 0xff >>> (8 * emLen - emBits);
	const em = new Uint8Array(emLen);
	em.set(db);
	em.set(H, db.length);
	em[emLen - 1] = 0xbc;
	return bn.toBytes(privateOp(kk, bn.fromBytes(em)), size(kk));
}

export function verify(alg, key, signature, data) {
	const kk = needs(key, 'public'), name = key.algorithm.hash.name, h = hash(name);
	const emBits = bn.bitLength(kk.n) - 1, emLen = (emBits + 7) >>> 3, sLen = alg.saltLength, hl = h.size;
	if (signature.length !== size(kk)) return false;
	const s = bn.fromBytes(signature);
	if (bn.cmp(s, kk.n) >= 0) return false;
	const m = publicOp(kk, s);
	if (bn.bitLength(m) > emBits || emLen < hl + sLen + 2) return false;
	const em = bn.toBytes(m, emLen);
	if (em[emLen - 1] !== 0xbc) return false;
	const db = em.slice(0, emLen - hl - 1), H = em.subarray(emLen - hl - 1, emLen - 1);
	if (db[0] & ~(0xff >>> (8 * emLen - emBits))) return false;
	const mask = mgf1(name, H, db.length);
	for (let i = 0; i < db.length; i++) db[i] ^= mask[i];
	db[0] &= 0xff >>> (8 * emLen - emBits);
	const ps = db.length - sLen - 1;
	for (let i = 0; i < ps; i++) if (db[i]) return false;
	if (db[ps] !== 1) return false;
	const H2 = digestOf(h, h.f(data), db.subarray(ps + 1));
	let diff = 0;
	for (let i = 0; i < hl; i++) diff |= H[i] ^ H2[i];
	return diff === 0;
}
