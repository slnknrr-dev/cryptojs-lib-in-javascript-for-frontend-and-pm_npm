// KMAC128 / KMAC256 (NIST SP 800-185) for subtle. Byte-oriented: key and output lengths
// that are not whole bytes → NotSupportedError, as the specification allows.
import { createKey, allow, error, KEY } from '../../index.js';
import { getRandomValues } from '../.getrandomvalues.js';
import { b64u, unb64u, check } from './jwk.js';
import { kmac } from './keccak.js';

const USAGES = ['sign', 'verify'];

const bitsOf = name => name === 'KMAC128' ? 128 : 256;

function whole(bits, what) {
	if (bits % 8) throw error('NotSupportedError', what + ' must be a multiple of 8');
	return bits;
}

export function validate(op, alg) {
	if (op === 'sign' || op === 'verify') whole(alg.outputLength, alg.name + ': outputLength');
	if ((op === 'generateKey' || op === 'importKey') && alg.length !== undefined) whole(alg.length, alg.name + ': length');
}

function mac(alg, key, data) {
	validate('sign', alg);
	return kmac(bitsOf(alg.name), key[KEY], data, alg.outputLength / 8, alg.customization);
}

export function sign(alg, key, data) {
	return mac(alg, key, data);
}

export function verify(alg, key, signature, data) {
	const m = mac(alg, key, data);
	if (m.length !== signature.length) return false;
	let d = 0;
	for (let i = 0; i < m.length; i++) d |= m[i] ^ signature[i];
	return d === 0;
}

export function getKeyLength(alg) {
	return alg.length !== undefined ? alg.length : bitsOf(alg.name);
}

export function generateKey(alg, extractable, usages) {
	allow(usages, USAGES);
	const length = whole(getKeyLength(alg), alg.name + ': length');
	if (!length) throw error('OperationError', alg.name + ': length cannot be 0');
	return createKey('secret', extractable, { name: alg.name, length: length }, usages, getRandomValues(new Uint8Array(length / 8)));
}

export function importKey(format, data, alg, extractable, usages) {
	allow(usages, USAGES);
	if (format === 'jwk') {
		check(data, 'oct', 'sig', usages, extractable);
		if (data.k === undefined) throw error('DataError', 'JWK member k is required');
		const k = unb64u(data.k, 'k');
		if (data.alg !== undefined && data.alg !== (alg.name === 'KMAC128' ? 'K128' : 'K256')) throw error('DataError', 'JWK member alg does not match the algorithm');
		data = k;
	} else if (format !== 'raw-secret') throw error('NotSupportedError', alg.name + ': format ' + format + ' is not supported');
	let length = data.length * 8;
	if (alg.length !== undefined) {
		if (alg.length > length || alg.length <= length - 8) throw error('DataError', alg.name + ': length does not match the key data');
		length = whole(alg.length, alg.name + ': length');
	}
	return createKey('secret', extractable, { name: alg.name, length: length }, usages, data);
}

export function exportKey(format, key) {
	const k = key[KEY];
	if (format === 'raw-secret') return Uint8Array.from(k);
	if (format === 'jwk') {
		return { kty: 'oct', k: b64u(k), alg: key.algorithm.name === 'KMAC128' ? 'K128' : 'K256', key_ops: Array.from(key.usages), ext: key.extractable };
	}
	throw error('NotSupportedError', key.algorithm.name + ': format ' + format + ' is not supported');
}
