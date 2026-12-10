// RSASSA-PKCS1-v1_5 (RFC 8017, 8.2): EMSA-PKCS1-v1_5 with a DigestInfo of the key's hash.
import { error, hash } from '../../index.js';
import * as bn from './bn.js';
import { keys, needs, size, publicOp, privateOp } from './rsa.js';

const JWK = { 'SHA-1': 'RS1', 'SHA-256': 'RS256', 'SHA-384': 'RS384', 'SHA-512': 'RS512' };
const k = keys('RSASSA-PKCS1-v1_5', 'sig', h => JWK[h], ['verify'], ['sign']);
export const generateKey = k.generateKey, importKey = k.importKey, exportKey = k.exportKey, getPublicKey = k.getPublicKey, validate = k.validate;

// DER of DigestInfo up to the digest itself (RFC 8017, 9.2, note 1)
const PREFIX = {
	'SHA-1': [0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14],
	'SHA-256': [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20],
	'SHA-384': [0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30],
	'SHA-512': [0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40],
};

// EM = 0x00 || 0x01 || PS (0xff…) || 0x00 || DigestInfo; null when the key is too short
function encode(name, data, emLen) {
	const p = PREFIX[name], d = hash(name).f(data), tLen = p.length + d.length;
	if (emLen < tLen + 11) return null;
	const em = new Uint8Array(emLen).fill(0xff);
	em[0] = 0; em[1] = 1; em[emLen - tLen - 1] = 0;
	em.set(p, emLen - tLen);
	em.set(d, emLen - d.length);
	return em;
}

export function sign(alg, key, data) {
	const kk = needs(key, 'private'), n = size(kk), em = encode(key.algorithm.hash.name, data, n);
	if (!em) throw error('OperationError', 'RSASSA-PKCS1-v1_5: the key is too short for the hash');
	return bn.toBytes(privateOp(kk, bn.fromBytes(em)), n);
}

export function verify(alg, key, signature, data) {
	const kk = needs(key, 'public'), n = size(kk);
	if (signature.length !== n) return false;
	const s = bn.fromBytes(signature);
	if (bn.cmp(s, kk.n) >= 0) return false;
	const em = encode(key.algorithm.hash.name, data, n);
	if (!em) return false;
	const got = bn.toBytes(publicOp(kk, s), n);
	let diff = 0;
	for (let i = 0; i < n; i++) diff |= em[i] ^ got[i];
	return diff === 0;
}
