// RSA-OAEP (RFC 8017, 7.1): EME-OAEP with MGF1 over the key's hash, optional label.
import { error, hash } from '../../index.js';
import { getRandomValues } from '../.getrandomvalues.js';
import * as bn from './bn.js';
import { keys, needs, size, mgf1, publicOp, privateOp } from './rsa.js';

const JWK = { 'SHA-1': 'RSA-OAEP', 'SHA-256': 'RSA-OAEP-256', 'SHA-384': 'RSA-OAEP-384', 'SHA-512': 'RSA-OAEP-512' };
const k = keys('RSA-OAEP', 'enc', h => JWK[h], ['encrypt', 'wrapKey'], ['decrypt', 'unwrapKey']);
export const generateKey = k.generateKey, importKey = k.importKey, exportKey = k.exportKey, getPublicKey = k.getPublicKey, validate = k.validate;

export function encrypt(alg, key, data) {
	const kk = needs(key, 'public'), name = key.algorithm.hash.name, h = hash(name), n = size(kk), hl = h.size;
	if (data.length > n - 2 * hl - 2) throw error('OperationError', 'RSA-OAEP: message too long');
	// EM = 0x00 || maskedSeed || maskedDB, DB = lHash || PS || 0x01 || M
	const db = new Uint8Array(n - hl - 1);
	db.set(h.f(alg.label || new Uint8Array(0)));
	db[db.length - data.length - 1] = 1;
	db.set(data, db.length - data.length);
	const seed = getRandomValues(new Uint8Array(hl));
	const dbMask = mgf1(name, seed, db.length);
	for (let i = 0; i < db.length; i++) db[i] ^= dbMask[i];
	const seedMask = mgf1(name, db, hl);
	const em = new Uint8Array(n);
	for (let i = 0; i < hl; i++) em[1 + i] = seed[i] ^ seedMask[i];
	em.set(db, 1 + hl);
	return bn.toBytes(publicOp(kk, bn.fromBytes(em)), n);
}

export function decrypt(alg, key, data) {
	const kk = needs(key, 'private'), name = key.algorithm.hash.name, h = hash(name), n = size(kk), hl = h.size;
	const fail = () => error('OperationError', 'RSA-OAEP: decryption error');
	if (data.length !== n || n < 2 * hl + 2) throw fail();
	const c = bn.fromBytes(data);
	if (bn.cmp(c, kk.n) >= 0) throw fail();
	const em = bn.toBytes(privateOp(kk, c), n);
	const db = em.slice(1 + hl), seed = em.slice(1, 1 + hl);
	const seedMask = mgf1(name, db, hl);
	for (let i = 0; i < hl; i++) seed[i] ^= seedMask[i];
	const dbMask = mgf1(name, seed, db.length);
	for (let i = 0; i < db.length; i++) db[i] ^= dbMask[i];
	// all checks run to the end before one error, no early exit on the separator search
	const lHash = h.f(alg.label || new Uint8Array(0));
	let bad = em[0];
	for (let i = 0; i < hl; i++) bad |= db[i] ^ lHash[i];
	let sep = -1;
	for (let i = hl; i < db.length; i++) {
		if (sep < 0 && db[i] === 1) sep = i;
		else if (sep < 0 && db[i] !== 0) bad |= 1;
	}
	if (bad || sep < 0) throw fail();
	return db.slice(sep + 1);
}
