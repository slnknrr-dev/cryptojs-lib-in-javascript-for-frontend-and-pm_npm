// Key operations of the algorithms with JWK key type AKP (RFC 9964): ML-KEM, ML-DSA, SLH-DSA.
// Formats: spki, pkcs8 (not for the hybrid KEMs), raw-public, raw-seed (ML-KEM, ML-DSA, hybrids) or raw-private (SLH-DSA), jwk.
// Key material: { pub } for a public key; { pub, priv, expanded } for a private one, where priv is
// the seed (or the SLH-DSA private key) and expanded whatever the algorithm signs or decapsulates with.
import { createKey, allow, error, publicKey, KEY } from '../../index.js';
import { getRandomValues } from '../.getrandomvalues.js';
import * as der from './der.js';
import { b64u, unb64u, check } from './jwk.js';

// o: { name, oid, use ('enc' | 'sig'), pub, priv (usages), seeded (ML-*: PKCS#8 holds the seed),
//      privateLength, publicLength, fromPrivate(priv) → { pub, expanded }, generate() → priv (optional),
//      noDer: no spki / pkcs8 }
// Returns { generateKey, getPublicKey, importKey, exportKey }.
export function akpKeys(o) {
	const name = o.name, algorithm = () => ({ name: name });
	const privateFormat = o.seeded ? 'raw-seed' : 'raw-private';

	function privateFrom(priv) {
		if (priv.length !== o.privateLength) throw error('DataError', name + ': the private key must be ' + o.privateLength + ' bytes');
		const k = o.fromPrivate(priv);
		return { pub: k.pub, priv: Uint8Array.from(priv), expanded: k.expanded };
	}
	function publicFrom(pub) {
		if (pub.length !== o.publicLength) throw error('DataError', name + ': the public key must be ' + o.publicLength + ' bytes');
		return { pub: Uint8Array.from(pub) };
	}
	function algorithmIdentifier(b, n) {
		const a = der.children(b, n);
		if (n.tag !== 0x30 || !a.length || der.oidOf(b, a[0]) !== o.oid) throw error('DataError', 'not an ' + name + ' key');
		if (a.length !== 1) throw error('DataError', name + ': AlgorithmIdentifier parameters must be absent');
	}
	function same(a, b) {
		if (a.length !== b.length) return false;
		let d = 0;
		for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
		return d === 0;
	}
	// the privateKey OCTET STRING of PKCS#8: ML-KEM-…-PrivateKey / ML-DSA-…-PrivateKey, or the raw SLH-DSA key
	function pkcs8Private(p) {
		if (!o.seeded) return privateFrom(p);
		const n = der.node(p, 0, p.length);
		if (n.end !== p.length) throw error('DataError', name + ': bad private key');
		if (n.tag === 0x80) return privateFrom(der.value(p, n));
		if (n.tag === 0x04) throw error('NotSupportedError', name + ': the expandedKey format is not supported');
		if (n.tag !== 0x30) throw error('DataError', name + ': bad private key');
		const both = der.children(p, n);
		if (both.length !== 2 || both[0].tag !== 0x04 || both[1].tag !== 0x04) throw error('DataError', name + ': bad private key');
		const k = privateFrom(der.value(p, both[0]));
		if (!same(k.expanded, der.value(p, both[1]))) throw error('DataError', name + ': the seed does not match the expanded key');
		return k;
	}

	return {
		generateKey(alg, extractable, usages) {
			allow(usages, o.pub.concat(o.priv));
			const k = privateFrom(o.generate ? o.generate() : getRandomValues(new Uint8Array(o.privateLength)));
			return {
				publicKey: createKey('public', true, algorithm(), usages.filter(u => o.pub.indexOf(u) >= 0), { pub: k.pub }),
				privateKey: createKey('private', extractable, algorithm(), usages.filter(u => o.priv.indexOf(u) >= 0), k),
			};
		},
		getPublicKey(key, usages) {
			return publicKey(key, usages, o.pub, { pub: key[KEY].pub });
		},
		importKey(format, data, alg, extractable, usages) {
			let k, type = 'public';
			if (o.noDer && (format === 'spki' || format === 'pkcs8')) throw error('NotSupportedError', name + ': format ' + format + ' is not supported');
			if (format === 'spki') {
				allow(usages, o.pub);
				const top = der.children(data, der.root(data, 0x30));
				if (top.length !== 2) throw error('DataError', name + ': bad SubjectPublicKeyInfo');
				algorithmIdentifier(data, top[0]);
				k = publicFrom(der.bitstring(data, top[1]));
			} else if (format === 'pkcs8') {
				allow(usages, o.priv);
				type = 'private';
				const top = der.children(data, der.root(data, 0x30));
				if (top.length < 3 || top[0].tag !== 0x02) throw error('DataError', name + ': bad PrivateKeyInfo');
				algorithmIdentifier(data, top[1]);
				k = pkcs8Private(der.octetstring(data, top[2]));
			} else if (format === 'raw-public') {
				allow(usages, o.pub);
				k = publicFrom(data);
			} else if (format === privateFormat) {
				allow(usages, o.priv);
				type = 'private';
				k = privateFrom(data);
			} else if (format === 'jwk') {
				type = data.priv !== undefined ? 'private' : 'public';
				allow(usages, type === 'private' ? o.priv : o.pub);
				if (data.kty !== 'AKP') throw error('DataError', 'JWK member kty must be AKP');
				if (data.alg !== name) throw error('DataError', 'JWK member alg must be ' + name);
				check(data, 'AKP', o.use, usages, extractable);
				if (data.pub === undefined) throw error('DataError', 'JWK member pub is required');
				const pub = unb64u(data.pub, 'pub');
				if (type === 'private') {
					k = privateFrom(unb64u(data.priv, 'priv'));
					if (!same(k.pub, pub)) throw error('DataError', name + ': the public key does not match the private key');
				} else k = publicFrom(pub);
			} else throw error('NotSupportedError', name + ': format ' + format + ' is not supported');
			return createKey(type, extractable, algorithm(), usages, k);
		},
		exportKey(format, key) {
			const k = key[KEY];
			const only = t => { if (key.type !== t) throw error('InvalidAccessError', name + ': only a ' + t + ' key exports as ' + format); };
			const algId = () => der.seq(der.oid(o.oid));
			if (o.noDer && (format === 'spki' || format === 'pkcs8')) throw error('NotSupportedError', name + ': format ' + format + ' is not supported');
			if (format === 'spki') { only('public'); return der.seq(algId(), der.bits(k.pub)); }
			if (format === 'pkcs8') {
				only('private');
				const p = o.seeded ? der.tlv(0x80, k.priv) : k.priv;
				return der.seq(der.int(Uint8Array.of(0)), algId(), der.octets(p));
			}
			if (format === 'raw-public') { only('public'); return Uint8Array.from(k.pub); }
			if (format === privateFormat) { only('private'); return Uint8Array.from(k.priv); }
			if (format === 'jwk') {
				const j = { kty: 'AKP', alg: name, pub: b64u(k.pub) };
				if (key.type === 'private') j.priv = b64u(k.priv);
				j.key_ops = Array.from(key.usages);
				j.ext = key.extractable;
				return j;
			}
			throw error('NotSupportedError', name + ': format ' + format + ' is not supported');
		},
	};
}
