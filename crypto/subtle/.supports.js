import { normalize, module, enforce, keyFormat } from '../../index.js';

const OPERATIONS = ['encrypt', 'decrypt', 'sign', 'verify', 'digest', 'generateKey', 'deriveKey', 'deriveBits', 'importKey',
	'exportKey', 'wrapKey', 'unwrapKey', 'encapsulateKey', 'encapsulateBits', 'decapsulateKey', 'decapsulateBits', 'getPublicKey'];

// Sync, like the original (static SubtleCrypto.supports):
//   supports(operation, algorithm, length = null)
//   supports(operation, algorithm, additionalAlgorithm)
// Whether the operation would run with these parameters. The parameters are checked as the
// operation checks them; what depends on a key or data counts as supported. An algorithm module
// checks its own parameters in validate(op, alg, length), throwing as the operation would.
export function supports(operation, algorithm, extra) {
	operation = String(operation);
	const additional = extra !== undefined && extra !== null && (typeof extra === 'object' || typeof extra === 'function' || typeof extra === 'string');
	let length = null;
	if (!additional && extra !== undefined && extra !== null) length = enforce(extra, 4294967295, 'length');
	if (OPERATIONS.indexOf(operation) < 0) return false;
	if (!additional) return check(operation, algorithm, length);

	if (operation === 'deriveKey' || operation === 'unwrapKey') {
		if (!check('importKey', extra, null)) return false;
	} else if (operation === 'wrapKey') {
		if (!check('exportKey', extra, null)) return false;
	}
	if (operation === 'encapsulateKey' || operation === 'decapsulateKey') {
		// the shared key: 256 bits for every KEM, imported as raw-secret (one such import must work)
		if (!check('encapsulate', algorithm, null)) return false;
		if (!check('importKey', extra, null)) return false;
		const a = normalize(extra, 'importKey'), m = module(a.name);
		if (!attempt(() => (m.importKey(keyFormat('raw-secret', a.name), new Uint8Array(32), a, false, []), true))) return false;
	}
	if (operation === 'deriveKey') {
		const a = attempt(() => normalize(extra, 'getKeyLength'));
		const m = a && module(a.name);
		if (!m || typeof m.getKeyLength !== 'function') return false;
		const r = attempt(() => ({ length: m.getKeyLength(a) }));
		if (!r) return false;
		length = r.length;
		operation = 'deriveBits';
	}
	return check(operation, algorithm, length);
}

function attempt(f) {
	try { return f() } catch (e) { return undefined }
}

function check(op, alg, length) {
	if (op === 'encapsulateKey' || op === 'encapsulateBits') op = 'encapsulate';
	if (op === 'decapsulateKey' || op === 'decapsulateBits') op = 'decapsulate';
	if (op === 'getPublicKey') {
		const a = attempt(() => normalize(alg, 'exportKey'));
		return !!a && typeof module(a.name).getPublicKey === 'function';
	}
	const a = attempt(() => normalize(alg, op));
	if (!a) {
		if (op === 'wrapKey') return check('encrypt', alg, length);
		if (op === 'unwrapKey') return check('decrypt', alg, length);
		return false;
	}
	const m = module(a.name);
	if (typeof m[op] !== 'function') return false;
	if (typeof m.validate === 'function' && attempt(() => (m.validate(op, a, length), true)) === undefined) return false;
	return true;
}
