// JSON Web Key (RFC 7517) helpers shared by the algorithm modules: base64url and the common import checks.
import { error } from '../../index.js';

const ABC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const REV = {};
for (let i = 0; i < 64; i++) REV[ABC[i]] = i;

// bytes → base64url without padding
export function b64u(b) {
	let s = '', i = 0;
	for (; i + 2 < b.length; i += 3) {
		const v = (b[i] << 16) | (b[i + 1] << 8) | b[i + 2];
		s += ABC[v >>> 18] + ABC[(v >>> 12) & 63] + ABC[(v >>> 6) & 63] + ABC[v & 63];
	}
	if (i + 1 === b.length) {
		const v = b[i] << 16;
		s += ABC[v >>> 18] + ABC[(v >>> 12) & 63];
	} else if (i + 2 === b.length) {
		const v = (b[i] << 16) | (b[i + 1] << 8);
		s += ABC[v >>> 18] + ABC[(v >>> 12) & 63] + ABC[(v >>> 6) & 63];
	}
	return s;
}

// base64url (no padding) → bytes; anything else → DataError
export function unb64u(s, member) {
	s = String(s);
	if (s.length % 4 === 1) throw error('DataError', 'JWK member ' + member + ' is not valid base64url');
	const r = new Uint8Array((s.length * 3) >>> 2);
	let v = 0, bits = 0, j = 0;
	for (let i = 0; i < s.length; i++) {
		const c = REV[s[i]];
		if (c === undefined) throw error('DataError', 'JWK member ' + member + ' is not valid base64url');
		v = (v << 6) | c;
		bits += 6;
		if (bits >= 8) { bits -= 8; r[j++] = v >>> bits; v &= (1 << bits) - 1; }
	}
	return r;
}

// Common checks of the specification for importing a JWK:
// kty; use (only when usages are requested); key_ops must contain every usage; ext false forbids extractable.
// use: 'sig' or 'enc'.
export function check(jwk, kty, use, usages, extractable) {
	if (jwk.kty !== kty) throw error('DataError', 'JWK member kty must be ' + kty);
	if (usages.length && jwk.use !== undefined && jwk.use !== use) throw error('DataError', 'JWK member use must be ' + use);
	if (jwk.key_ops !== undefined) {
		const ops = jwk.key_ops;
		if (!Array.isArray(ops)) throw error('DataError', 'JWK member key_ops must be an array');
		for (let i = 0; i < ops.length; i++) {
			if (typeof ops[i] !== 'string' || ops.indexOf(ops[i]) !== i) throw error('DataError', 'JWK member key_ops is invalid');
		}
		for (const u of usages) if (ops.indexOf(u) < 0) throw error('DataError', 'JWK member key_ops does not contain ' + u);
	}
	if (jwk.ext === false && extractable) throw error('DataError', 'JWK member ext is false but the key is requested as extractable');
}
