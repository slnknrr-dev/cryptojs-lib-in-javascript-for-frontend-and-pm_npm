// ECDH (SEC 1, 3.3.1) on P-256 / P-384 / P-521: the x coordinate of d * Q.
import { error } from '../../index.js';
import * as bn from './bn.js';
import { CURVES, keys, needs, multiply, affine, jacobian, truncate, peer } from './ec.js';

// public ECDH keys have no usages
const k = keys('ECDH', 'enc', null, [], ['deriveKey', 'deriveBits']);
export const generateKey = k.generateKey, importKey = k.importKey, exportKey = k.exportKey, getPublicKey = k.getPublicKey, validate = k.validate;

export function deriveBits(alg, key, length) {
	const kk = needs(key, 'private'), Q = peer(alg, key), C = CURVES[key.algorithm.namedCurve];
	const S = affine(C, multiply(C, kk.d, jacobian(C, Q)));
	if (!S) throw error('OperationError', 'ECDH: the shared point is at infinity');
	return truncate(bn.toBytes(S.x, C.size), length);
}
