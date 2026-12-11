// HMAC (RFC 2104) over SHA-1, SHA-2 and SHA-3.
// hmac(hashName, key, data) → Uint8Array: the reusable function for HKDF and PBKDF2.
// The rest: the operations of the HMAC algorithm for subtle.
import { createKey, allow, error, hash, KEY } from '../../index.js';
import { getRandomValues } from '../.getrandomvalues.js';
import { b64u, unb64u, check } from './jwk.js';

const USAGES = ['sign', 'verify'];
const JWK_ALG = { 'SHA-1': 'HS1', 'SHA-256': 'HS256', 'SHA-384': 'HS384', 'SHA-512': 'HS512' };
// The default key length exists only for these hashes; with SHA-3 the length must be given
const DEFAULT_LENGTH = { 'SHA-1': 512, 'SHA-256': 512, 'SHA-384': 1024, 'SHA-512': 1024 };

export function hmac(hashName, key, data) {
	const h = hash(hashName), B = h.block;
	const k = key.length > B ? h.f(key) : key;
	const ip = new Uint8Array(B + data.length), op = new Uint8Array(B + h.size);
	for (let i = 0; i < B; i++) {
		const b = i < k.length ? k[i] : 0;
		ip[i] = b ^ 0x36;
		op[i] = b ^ 0x5c;
	}
	ip.set(data, B);
	op.set(h.f(ip), B);
	return h.f(op);
}

// Key length in bits: the block size of the hash when absent. Whole bytes only, as in browsers.
function keyLength(alg, zero) {
	let length = alg.length;
	if (length === undefined) {
		length = DEFAULT_LENGTH[alg.hash.name];
		if (!length) throw error('NotSupportedError', 'HMAC with ' + alg.hash.name + ' needs an explicit length');
	}
	else if (!length) throw zero;
	if (length % 8) throw error('NotSupportedError', 'HMAC key length must be a multiple of 8');
	return length;
}

function algorithm(hashName, length) {
	return { name: 'HMAC', length: length, hash: { name: hashName } };
}

export function generateKey(alg, extractable, usages) {
	allow(usages, USAGES);
	const length = keyLength(alg, error('OperationError', 'HMAC key length cannot be 0'));
	const k = getRandomValues(new Uint8Array(length / 8));
	return createKey('secret', extractable, algorithm(alg.hash.name, length), usages, k);
}

export function importKey(format, data, alg, extractable, usages) {
	allow(usages, USAGES);
	if (format === 'jwk') {
		check(data, 'oct', 'sig', usages, extractable);
		if (data.k === undefined) throw error('DataError', 'JWK member k is required');
		if (!JWK_ALG[alg.hash.name]) throw error('NotSupportedError', 'HMAC: JWK has no alg for ' + alg.hash.name);
		if (data.alg !== undefined && data.alg !== JWK_ALG[alg.hash.name]) throw error('DataError', 'JWK member alg does not match the hash');
		data = unb64u(data.k, 'k');
	} else if (format !== 'raw') throw error('NotSupportedError', 'HMAC: format ' + format + ' is not supported');
	let length = data.length * 8;
	if (!length) throw error('DataError', 'HMAC key cannot be empty');
	if (alg.length !== undefined) {
		if (alg.length % 8) throw error('NotSupportedError', 'HMAC key length must be a multiple of 8');
		if (alg.length > length || alg.length <= length - 8) throw error('DataError', 'HMAC key length does not match the key data');
		length = alg.length;
	}
	return createKey('secret', extractable, algorithm(alg.hash.name, length), usages, data);
}

export function exportKey(format, key) {
	const k = key[KEY];
	if (format === 'raw') return Uint8Array.from(k);
	if (format === 'jwk') {
		if (!JWK_ALG[key.algorithm.hash.name]) throw error('NotSupportedError', 'HMAC: JWK has no alg for ' + key.algorithm.hash.name);
		return { kty: 'oct', k: b64u(k), alg: JWK_ALG[key.algorithm.hash.name], key_ops: Array.from(key.usages), ext: key.extractable };
	}
	throw error('NotSupportedError', 'HMAC: format ' + format + ' is not supported');
}

export function sign(alg, key, data) {
	return hmac(key.algorithm.hash.name, key[KEY], data);
}

// Compared without an early exit.
export function verify(alg, key, signature, data) {
	const mac = hmac(key.algorithm.hash.name, key[KEY], data);
	if (mac.length !== signature.length) return false;
	let diff = 0;
	for (let i = 0; i < mac.length; i++) diff |= mac[i] ^ signature[i];
	return diff === 0;
}

// For deriveKey: length 0 is a TypeError here, as in the specification.
export function validate(op, alg) {
	if (op === 'generateKey') keyLength(alg, error('OperationError', 'HMAC key length cannot be 0'));
	if (op === 'importKey' && alg.length !== undefined) keyLength(alg, error('DataError', 'HMAC key length cannot be 0'));
}

export function getKeyLength(alg) {
	return keyLength(alg, new TypeError('HmacImportParams.length cannot be 0'));
}
