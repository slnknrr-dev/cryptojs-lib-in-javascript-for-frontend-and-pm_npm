import { getRandomValues } from './crypto/.getrandomvalues.js';
import { randomUUID } from './crypto/.randomuuid.js';

import { encrypt } from './crypto/subtle/.encrypt.js';
import { decrypt } from './crypto/subtle/.decrypt.js';
import { sign } from './crypto/subtle/.sign.js';
import { verify } from './crypto/subtle/.verify.js';
import { digest } from './crypto/subtle/.digest.js';
import { generateKey } from './crypto/subtle/.generatekey.js';
import { deriveKey } from './crypto/subtle/.derivekey.js';
import { deriveBits } from './crypto/subtle/.derivebits.js';
import { importKey } from './crypto/subtle/.importkey.js';
import { exportKey } from './crypto/subtle/.exportkey.js';
import { wrapKey } from './crypto/subtle/.wrapkey.js';
import { unwrapKey } from './crypto/subtle/.unwrapkey.js';
import { encapsulateKey } from './crypto/subtle/.encapsulatekey.js';
import { encapsulateBits } from './crypto/subtle/.encapsulatebits.js';
import { decapsulateKey } from './crypto/subtle/.decapsulatekey.js';
import { decapsulateBits } from './crypto/subtle/.decapsulatebits.js';
import { getPublicKey } from './crypto/subtle/.getpublickey.js';
import { supports } from './crypto/subtle/.supports.js';

import * as aesCbc from './crypto/subtle/aes-cbc.js';
import * as aesCtr from './crypto/subtle/aes-ctr.js';
import * as aesGcm from './crypto/subtle/aes-gcm.js';
import * as aesKw from './crypto/subtle/aes-kw.js';
import * as rsaOaep from './crypto/subtle/rsa-oaep.js';
import * as rsaPss from './crypto/subtle/rsa-pss.js';
import * as rsaPkcs1 from './crypto/subtle/rsassa-pkcs1-v1_5.js';
import * as ecdsa from './crypto/subtle/ecdsa.js';
import * as ecdh from './crypto/subtle/ecdh.js';
import * as ed25519 from './crypto/subtle/ed25519.js';
import * as x25519 from './crypto/subtle/x25519.js';
import * as ed448 from './crypto/subtle/ed448.js';
import * as x448 from './crypto/subtle/x448.js';
import * as sha1 from './crypto/subtle/sha-1.js';
import * as sha256 from './crypto/subtle/sha-256.js';
import * as sha512 from './crypto/subtle/sha-512.js';
import * as hmac from './crypto/subtle/hmac.js';
import * as hkdf from './crypto/subtle/hkdf.js';
import * as pbkdf2 from './crypto/subtle/pbkdf2.js';
import * as keccak from './crypto/subtle/keccak.js';
import * as kmac from './crypto/subtle/kmac.js';
import * as aesOcb from './crypto/subtle/aes-ocb.js';
import * as chacha from './crypto/subtle/chacha20-poly1305.js';
import * as argon2 from './crypto/subtle/argon2.js';
import * as mlKem from './crypto/subtle/ml-kem.js';
import * as mlDsa from './crypto/subtle/ml-dsa.js';
import * as slhDsa from './crypto/subtle/slh-dsa.js';
import * as hybridKem from './crypto/subtle/hybrid-kem.js';

// classes: only for compatibility (instanceof, illegal constructors)

const TOKEN = {};

export class SubtleCrypto {
	constructor(t) { if (t !== TOKEN) throw new TypeError('Illegal constructor'); }
	encrypt(...args) { return encrypt(...args) }
	decrypt(...args) { return decrypt(...args) }
	sign(...args) { return sign(...args) }
	verify(...args) { return verify(...args) }
	digest(...args) { return digest(...args) }
	generateKey(...args) { return generateKey(...args) }
	deriveKey(...args) { return deriveKey(...args) }
	deriveBits(...args) { return deriveBits(...args) }
	importKey(...args) { return importKey(...args) }
	exportKey(...args) { return exportKey(...args) }
	wrapKey(...args) { return wrapKey(...args) }
	unwrapKey(...args) { return unwrapKey(...args) }
	encapsulateKey(...args) { return encapsulateKey(...args) }
	encapsulateBits(...args) { return encapsulateBits(...args) }
	decapsulateKey(...args) { return decapsulateKey(...args) }
	decapsulateBits(...args) { return decapsulateBits(...args) }
	getPublicKey(...args) { return getPublicKey(...args) }
	static supports(...args) { return supports(...args) }
}

const subtle = new SubtleCrypto(TOKEN);

export class crypto {
	static get subtle() { return subtle }
	static randomUUID(...args) { return randomUUID(...args) }
	static getRandomValues(...args) { return getRandomValues(...args) }
}

// A key is any object { type, extractable, algorithm, usages } with the key material
// under KEY. CryptoKey instances come from createKey(); similar objects are accepted too.
export const KEY = Symbol.for('@slnknrr/webcryptoapi-impl.js/key');

export class CryptoKey {
	constructor(t) { if (t !== TOKEN) throw new TypeError('Illegal constructor'); }
}

// type: 'secret' | 'public' | 'private'; material: whatever the algorithm module keeps.
export function createKey(type, extractable, algorithm, usages, material) {
	const k = new CryptoKey(TOKEN);
	k.type = type;
	k.extractable = !!extractable;
	k.algorithm = algorithm;
	k.usages = usages;
	k[KEY] = material;
	return k;
}

// errors

// A DOMException with the given name; an Error with that name where DOMException is missing.
export function error(name, message) {
	if (typeof DOMException === 'function') return new DOMException(message, name);
	const e = new Error(message);
	e.name = name;
	return e;
}

// algorithms
//
// Per algorithm: the operations it supports and the parameter dictionary of each
// (null: plain { name }), as in the specification; impl: the module; raw: the format
// the algorithm also accepts under the name 'raw' (the algorithms before the
// "Modern Algorithms" draft: 'raw-secret' for secret keys, 'raw-public' for public ones).
// An operation listed here but missing in impl rejects with NotSupportedError.

const RSA = { generateKey: 'RsaHashedKeyGenParams', importKey: 'RsaHashedImportParams', exportKey: null };
const AES = { generateKey: 'AesKeyGenParams', importKey: null, exportKey: null, getKeyLength: 'AesDerivedKeyParams' };
const EC = { generateKey: 'EcKeyGenParams', importKey: 'EcKeyImportParams', exportKey: null };
const OKP = { generateKey: null, importKey: null, exportKey: null };
const KDF = { importKey: null, getKeyLength: null };
const ARGON2 = { deriveBits: 'Argon2Params', importKey: null, getKeyLength: null };
const KEM = { encapsulate: null, decapsulate: null, generateKey: null, importKey: null, exportKey: null };
const PQSIG = { sign: 'ContextParams', verify: 'ContextParams', generateKey: null, importKey: null, exportKey: null };
const KMAC = { sign: 'KmacParams', verify: 'KmacParams', generateKey: 'KmacKeyGenParams', importKey: 'KmacImportParams', exportKey: null, getKeyLength: 'KmacImportParams' };

function ops(base, own) { return Object.assign({}, base, own) }

const S = 'raw-secret', P = 'raw-public';
const ALGORITHMS = [
	['RSASSA-PKCS1-v1_5', ops(RSA, { sign: null, verify: null }), rsaPkcs1, P],
	['RSA-PSS', ops(RSA, { sign: 'RsaPssParams', verify: 'RsaPssParams' }), rsaPss, P],
	['RSA-OAEP', ops(RSA, { encrypt: 'RsaOaepParams', decrypt: 'RsaOaepParams' }), rsaOaep, P],
	['ECDSA', ops(EC, { sign: 'EcdsaParams', verify: 'EcdsaParams' }), ecdsa, P],
	['ECDH', ops(EC, { deriveBits: 'EcdhKeyDeriveParams' }), ecdh, P],
	['Ed25519', ops(OKP, { sign: null, verify: null }), ed25519, P],
	['X25519', ops(OKP, { deriveBits: 'EcdhKeyDeriveParams' }), x25519, P],
	['Ed448', ops(OKP, { sign: 'Ed448Params', verify: 'Ed448Params' }), ed448, P],
	['X448', ops(OKP, { deriveBits: 'EcdhKeyDeriveParams' }), x448, P],
	['AES-CTR', ops(AES, { encrypt: 'AesCtrParams', decrypt: 'AesCtrParams' }), aesCtr, S],
	['AES-CBC', ops(AES, { encrypt: 'AesCbcParams', decrypt: 'AesCbcParams' }), aesCbc, S],
	['AES-GCM', ops(AES, { encrypt: 'AesGcmParams', decrypt: 'AesGcmParams' }), aesGcm, S],
	['AES-KW', ops(AES, { wrapKey: null, unwrapKey: null }), aesKw, S],
	['HMAC', { sign: null, verify: null, generateKey: 'HmacKeyGenParams', importKey: 'HmacImportParams', exportKey: null, getKeyLength: 'HmacImportParams' }, hmac, S],
	['SHA-1', { digest: null }, sha1],
	['SHA-256', { digest: null }, sha256],
	['SHA-384', { digest: null }, sha512],
	['SHA-512', { digest: null }, sha512],
	['HKDF', ops(KDF, { deriveBits: 'HkdfParams' }), hkdf, S],
	['PBKDF2', ops(KDF, { deriveBits: 'Pbkdf2Params' }), pbkdf2, S],
	// Modern Algorithms in the Web Cryptography API (WICG draft)
	['SHA3-256', { digest: null }, keccak],
	['SHA3-384', { digest: null }, keccak],
	['SHA3-512', { digest: null }, keccak],
	['cSHAKE128', { digest: 'CShakeParams' }, keccak],
	['cSHAKE256', { digest: 'CShakeParams' }, keccak],
	['TurboSHAKE128', { digest: 'TurboShakeParams' }, keccak],
	['TurboSHAKE256', { digest: 'TurboShakeParams' }, keccak],
	['KT128', { digest: 'KangarooTwelveParams' }, keccak],
	['KT256', { digest: 'KangarooTwelveParams' }, keccak],
	['KMAC128', KMAC, kmac],
	['KMAC256', KMAC, kmac],
	['AES-OCB', ops(AES, { encrypt: 'AeadParams', decrypt: 'AeadParams' }), aesOcb],
	['ChaCha20-Poly1305', { encrypt: 'AeadParams', decrypt: 'AeadParams', generateKey: null, importKey: null, exportKey: null, getKeyLength: null }, chacha],
	['Argon2d', ARGON2, argon2],
	['Argon2i', ARGON2, argon2],
	['Argon2id', ARGON2, argon2],
	['ML-KEM-512', KEM, mlKem],
	['ML-KEM-768', KEM, mlKem],
	['ML-KEM-1024', KEM, mlKem],
	['MLKEM768-P256', KEM, hybridKem],
	['MLKEM768-X25519', KEM, hybridKem],
	['MLKEM1024-P384', KEM, hybridKem],
	['ML-DSA-44', PQSIG, mlDsa],
	['ML-DSA-65', PQSIG, mlDsa],
	['ML-DSA-87', PQSIG, mlDsa],
	['SLH-DSA-SHA2-128s', PQSIG, slhDsa],
	['SLH-DSA-SHAKE-128s', PQSIG, slhDsa],
	['SLH-DSA-SHA2-128f', PQSIG, slhDsa],
	['SLH-DSA-SHAKE-128f', PQSIG, slhDsa],
	['SLH-DSA-SHA2-192s', PQSIG, slhDsa],
	['SLH-DSA-SHAKE-192s', PQSIG, slhDsa],
	['SLH-DSA-SHA2-192f', PQSIG, slhDsa],
	['SLH-DSA-SHAKE-192f', PQSIG, slhDsa],
	['SLH-DSA-SHA2-256s', PQSIG, slhDsa],
	['SLH-DSA-SHAKE-256s', PQSIG, slhDsa],
	['SLH-DSA-SHA2-256f', PQSIG, slhDsa],
	['SLH-DSA-SHAKE-256f', PQSIG, slhDsa],
];

// Hash functions for the algorithms built on them, by the normalized name:
// { f: bytes → Uint8Array, block: block size in bytes, size: output size in bytes }.
const HASHES = {
	'SHA-1': { f: sha1.sha1, block: 64, size: 20 },
	'SHA-256': { f: sha256.sha256, block: 64, size: 32 },
	'SHA-384': { f: sha512.sha384, block: 128, size: 48 },
	'SHA-512': { f: sha512.sha512, block: 128, size: 64 },
	// SHA-3 (draft): the block is the sponge rate
	'SHA3-256': { f: d => keccak.sha3(256, d), block: 136, size: 32 },
	'SHA3-384': { f: d => keccak.sha3(384, d), block: 104, size: 48 },
	'SHA3-512': { f: d => keccak.sha3(512, d), block: 72, size: 64 },
};

export function hash(name) {
	return HASHES[name];
}

// Members of each dictionary, in the order WebIDL reads them (lexicographic).
// [member, type, required]
const DICTIONARIES = {
	RsaHashedKeyGenParams: [['hash', 'hash', 1], ['modulusLength', 'ulong', 1], ['publicExponent', 'bytes', 1]],
	RsaHashedImportParams: [['hash', 'hash', 1]],
	RsaPssParams: [['saltLength', 'ulong', 1]],
	RsaOaepParams: [['label', 'bytes', 0]],
	EcdsaParams: [['hash', 'hash', 1]],
	EcKeyGenParams: [['namedCurve', 'string', 1]],
	EcKeyImportParams: [['namedCurve', 'string', 1]],
	EcdhKeyDeriveParams: [['public', 'key', 1]],
	Ed448Params: [['context', 'bytes', 0]],
	AesCtrParams: [['counter', 'bytes', 1], ['length', 'octet', 1]],
	AesCbcParams: [['iv', 'bytes', 1]],
	AesGcmParams: [['additionalData', 'bytes', 0], ['iv', 'bytes', 1], ['tagLength', 'octet', 0]],
	AesKeyGenParams: [['length', 'ushort', 1]],
	AesDerivedKeyParams: [['length', 'ushort', 1]],
	HmacKeyGenParams: [['hash', 'hash', 1], ['length', 'ulong', 0]],
	HmacImportParams: [['hash', 'hash', 1], ['length', 'ulong', 0]],
	HkdfParams: [['hash', 'hash', 1], ['info', 'bytes', 1], ['salt', 'bytes', 1]],
	Pbkdf2Params: [['hash', 'hash', 1], ['iterations', 'ulong', 1], ['salt', 'bytes', 1]],
	// [EnforceRange] members: 'ulong!', 'octet!'
	ContextParams: [['context', 'bytes', 0]],
	AeadParams: [['additionalData', 'bytes', 0], ['iv', 'bytes', 1], ['tagLength', 'octet!', 0]],
	CShakeParams: [['customization', 'bytes', 0], ['functionName', 'bytes', 0], ['outputLength', 'ulong!', 1]],
	TurboShakeParams: [['domainSeparation', 'octet!', 0], ['outputLength', 'ulong!', 1]],
	KangarooTwelveParams: [['customization', 'bytes', 0], ['outputLength', 'ulong!', 1]],
	KmacKeyGenParams: [['length', 'ulong!', 0]],
	KmacImportParams: [['length', 'ulong!', 0]],
	KmacParams: [['customization', 'bytes', 0], ['outputLength', 'ulong!', 1]],
	Argon2Params: [['associatedData', 'bytes', 0], ['memory', 'ulong!', 1], ['nonce', 'bytes', 1], ['parallelism', 'ulong!', 1],
		['passes', 'ulong!', 1], ['secretValue', 'bytes', 0], ['version', 'octet!', 0]],
};

// Lookup by the name in ASCII upper case: names match case-insensitively, ASCII only.
const BY_NAME = {};
for (const a of ALGORITHMS) BY_NAME[upper(a[0])] = { name: a[0], ops: a[1], impl: a[2], raw: a[3] };

// The module of a registered algorithm (or undefined), for SubtleCrypto.supports.
export function module(name) {
	const a = BY_NAME[upper(String(name))];
	return a && a.impl;
}

function upper(s) {
	return s.replace(/[a-z]+/g, m => m.toUpperCase());
}

// Normalize an algorithm for an operation: a string or { name, ...params }
// becomes a fresh plain object with the registered name and converted members.
// Unknown name for the operation → NotSupportedError; a bad member → TypeError.
export function normalize(alg, op) {
	// AlgorithmIdentifier is (object or DOMString): anything but an object becomes a string name
	if (alg === null || typeof alg !== 'object' && typeof alg !== 'function') alg = { name: '' + alg };
	if (alg.name === undefined) throw new TypeError("Algorithm: required member name is undefined");
	const a = BY_NAME[upper(String(alg.name))];
	if (!a || a.ops[op] === undefined) throw error('NotSupportedError', 'Algorithm: unrecognized name');
	const r = { name: a.name };
	const dict = a.ops[op];
	if (dict) for (const m of DICTIONARIES[dict]) {
		const v = alg[m[0]];
		if (v === undefined) {
			if (m[2]) throw new TypeError(dict + ': required member ' + m[0] + ' is undefined');
			continue;
		}
		r[m[0]] = convert(v, m[1], dict + '.' + m[0]);
	}
	return r;
}

function convert(v, type, where) {
	switch (type) {
		case 'ulong': return integer(v, 4294967296);
		case 'ushort': return integer(v, 65536);
		case 'octet': return integer(v, 256);
		case 'ulong!': return enforce(v, 4294967295, where);
		case 'octet!': return enforce(v, 255, where);
		case 'string': return String(v);
		case 'bytes': return bytes(v, where);
		case 'hash': return normalize(v, 'digest');
		case 'key': return asKey(v, where);
	}
}

// WebIDL unsigned integer without [EnforceRange]: NaN and infinities → 0, truncated, mod 2^n.
function integer(v, mod) {
	let x = Number(v);
	if (!isFinite(x)) return 0;
	x = Math.trunc(x) % mod;
	return x < 0 ? x + mod : x;
}

// WebIDL [EnforceRange] unsigned integer: NaN, infinities and values out of 0..max → TypeError.
export function enforce(v, max, where) {
	const x = Number(v);
	if (!isFinite(x)) throw new TypeError((where || 'value') + ': not a finite number');
	const t = Math.trunc(x);
	if (t < 0 || t > max) throw new TypeError((where || 'value') + ': out of range');
	return t + 0;
}

// bytes and buffers

const toString = Object.prototype.toString;

// A copy of the bytes of a BufferSource, or of any array-like of bytes, as a Uint8Array.
export function bytes(v, where) {
	if (v !== null && typeof v === 'object') {
		if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength).slice();
		if (toString.call(v) === '[object ArrayBuffer]') return new Uint8Array(v.slice(0));
		if (typeof v.length === 'number') return Uint8Array.from(v);
	}
	throw new TypeError((where || 'data') + ': not a BufferSource or an array-like');
}

// The ArrayBuffer a method resolves with, from a Uint8Array or an ArrayBuffer of a module.
export function buffer(r) {
	if (!ArrayBuffer.isView(r)) return r;
	return r.byteOffset === 0 && r.byteLength === r.buffer.byteLength ? r.buffer : r.buffer.slice(r.byteOffset, r.byteOffset + r.byteLength);
}

// UTF-8, for JWK in wrapKey/unwrapKey. Annex B escape/unescape are ES5, TextEncoder is not ECMAScript.
export function utf8(s) {
	const b = unescape(encodeURIComponent(s)), r = new Uint8Array(b.length);
	for (let i = 0; i < b.length; i++) r[i] = b.charCodeAt(i);
	return r;
}

export function unutf8(b) {
	let s = '';
	for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode.apply(null, b.subarray(i, i + 8192));
	return decodeURIComponent(escape(s));
}

// keys and usages

export function asKey(k, where) {
	if (k === null || typeof k !== 'object' || !(KEY in k) || !k.algorithm || typeof k.algorithm.name !== 'string' || !k.usages) {
		throw new TypeError((where || 'key') + ": not of type 'CryptoKey'");
	}
	return k;
}

// The key must belong to the algorithm and allow the usage; InvalidAccessError otherwise.
export function usable(k, alg, usage, where) {
	asKey(k, where);
	if (k.algorithm.name !== alg.name) throw error('InvalidAccessError', 'The requested operation is not valid for the provided key');
	if (Array.prototype.indexOf.call(k.usages, usage) < 0) throw error('InvalidAccessError', 'key.usages does not permit this operation');
	return k;
}

const USAGES = ['encrypt', 'decrypt', 'sign', 'verify', 'deriveKey', 'deriveBits', 'wrapKey', 'unwrapKey',
	'encapsulateKey', 'encapsulateBits', 'decapsulateKey', 'decapsulateBits'];

const FORMATS = ['raw-public', 'raw-private', 'raw-seed', 'raw-secret', 'raw', 'spki', 'pkcs8', 'jwk'];

// A KeyFormat argument (TypeError otherwise), as the algorithm module of name expects it:
// the algorithms that knew only 'raw' get 'raw' for their alias ('raw-secret' or 'raw-public').
export function keyFormat(format, name) {
	format = String(format);
	if (FORMATS.indexOf(format) < 0) throw new TypeError("format: '" + format + "' is not a valid KeyFormat");
	const a = BY_NAME[upper(String(name))];
	return a && format === a.raw ? 'raw' : format;
}

// A copy of a key algorithm object: getPublicKey gives the public key its own.
function copy(v) {
	if (ArrayBuffer.isView(v)) return v.slice();
	if (v === null || typeof v !== 'object') return v;
	const r = {};
	for (const k of Object.keys(v)) r[k] = copy(v[k]);
	return r;
}

// For algorithm modules, getPublicKey: the public key of a private one, with the public material.
// usages outside pub → SyntaxError.
export function publicKey(key, list, pub, material) {
	allow(list, pub);
	return createKey('public', true, copy(key.algorithm), list, material);
}

// keyUsages argument: each must be a KeyUsage (TypeError otherwise).
// Result: no duplicates, in the canonical order above.
export function usages(list) {
	if (list === null || typeof list !== 'object' || typeof list.length !== 'number') {
		throw new TypeError('keyUsages: not a sequence');
	}
	const seen = {};
	for (let i = 0; i < list.length; i++) {
		const u = String(list[i]);
		if (USAGES.indexOf(u) < 0) throw new TypeError("keyUsages: '" + u + "' is not a valid KeyUsage");
		seen[u] = 1;
	}
	return USAGES.filter(u => seen[u]);
}

// For algorithm modules: usages outside allowed → SyntaxError.
export function allow(list, allowed) {
	for (const u of list) if (allowed.indexOf(u) < 0) throw error('SyntaxError', "Cannot create a key using the specified key usages");
}

// A new secret or private key must have usages (SyntaxError otherwise).
export function nonempty(result) {
	const k = result && result.privateKey ? result.privateKey : result;
	if ((k.type === 'secret' || k.type === 'private') && !k.usages.length) {
		throw error('SyntaxError', 'Usages cannot be empty when creating a key');
	}
	return result;
}

// The function of the algorithm module for an operation, or NotSupportedError.
export function implementation(name, op) {
	const a = BY_NAME[upper(String(name))];
	const f = a && a.ops[op] !== undefined && a.impl[op];
	if (typeof f !== 'function') throw error('NotSupportedError', (a ? a.name : name) + ': ' + op + ' is not supported');
	return f;
}
