// ASN.1 DER (X.690), as much as SubjectPublicKeyInfo and PrivateKeyInfo (PKCS#8) need.
//
// Reading: node(bytes, offset) → { tag, start, end, value } where value is the content
// [start, end); children(bytes, node) → its nodes. Malformed input → DataError.
// Writing: tlv / seq / int / oid / nul / bits / octets build Uint8Arrays.
import { error } from '../../index.js';

function bad(what) {
	return error('DataError', 'DER: ' + what);
}

// One TLV at offset i: definite lengths only, minimal length encoding.
export function node(b, i, limit) {
	if (limit === undefined) limit = b.length;
	if (i + 2 > limit) throw bad('truncated');
	const tag = b[i];
	if ((tag & 0x1f) === 0x1f) throw bad('high tag numbers are not supported');
	let len = b[i + 1], p = i + 2;
	if (len & 0x80) {
		const n = len & 0x7f;
		if (!n || n > 4) throw bad('bad length');
		if (p + n > limit) throw bad('truncated');
		len = 0;
		for (let j = 0; j < n; j++) len = len * 256 + b[p + j];
		if (len < 128 || b[p] === 0) throw bad('length is not minimal');
		p += n;
	}
	if (p + len > limit) throw bad('truncated');
	return { tag: tag, start: p, end: p + len };
}

// The whole input must be exactly one TLV with this tag.
export function root(b, tag) {
	const n = node(b, 0);
	if (n.tag !== tag || n.end !== b.length) throw bad('unexpected structure');
	return n;
}

export function children(b, parent) {
	const r = [];
	for (let i = parent.start; i < parent.end;) {
		const n = node(b, i, parent.end);
		r.push(n);
		i = n.end;
	}
	return r;
}

export function value(b, n) {
	return b.subarray(n.start, n.end);
}

// INTEGER content → unsigned big-endian bytes; negative or non-minimal → DataError.
export function uint(b, n) {
	if (n.tag !== 0x02 || n.end === n.start) throw bad('expected INTEGER');
	let s = n.start;
	if (b[s] & 0x80) throw bad('negative INTEGER');
	if (b[s] === 0 && n.end - s > 1) {
		if (!(b[s + 1] & 0x80)) throw bad('INTEGER is not minimal');
		s++;
	}
	return b.subarray(s, n.end);
}

// BIT STRING content without the unused-bits byte (which must be 0).
export function bitstring(b, n) {
	if (n.tag !== 0x03 || n.end === n.start || b[n.start] !== 0) throw bad('expected BIT STRING');
	return b.subarray(n.start + 1, n.end);
}

export function octetstring(b, n) {
	if (n.tag !== 0x04) throw bad('expected OCTET STRING');
	return b.subarray(n.start, n.end);
}

// OBJECT IDENTIFIER content → dotted string
export function oidOf(b, n) {
	if (n.tag !== 0x06 || n.end === n.start) throw bad('expected OBJECT IDENTIFIER');
	const parts = [];
	let v = 0;
	for (let i = n.start; i < n.end; i++) {
		v = v * 128 + (b[i] & 0x7f);
		if (!(b[i] & 0x80)) {
			if (!parts.length) parts.push(v < 80 ? Math.floor(v / 40) : 2, v < 80 ? v % 40 : v - 80);
			else parts.push(v);
			v = 0;
		}
	}
	return parts.join('.');
}

// writing

export function tlv(tag, content) {
	const n = content.length;
	const head = n < 128 ? [tag, n] : n < 256 ? [tag, 0x81, n] : n < 65536 ? [tag, 0x82, n >>> 8, n & 255] : [tag, 0x83, n >>> 16, (n >>> 8) & 255, n & 255];
	const r = new Uint8Array(head.length + n);
	r.set(head);
	r.set(content, head.length);
	return r;
}

export function seq() {
	let n = 0;
	for (let i = 0; i < arguments.length; i++) n += arguments[i].length;
	const c = new Uint8Array(n);
	for (let i = 0, p = 0; i < arguments.length; i++) { c.set(arguments[i], p); p += arguments[i].length; }
	return tlv(0x30, c);
}

// unsigned big-endian bytes → INTEGER (minimal, with a leading 0 when the high bit is set)
export function int(bytes) {
	let s = 0;
	while (s < bytes.length - 1 && bytes[s] === 0) s++;
	const v = bytes.length ? bytes.subarray(s) : Uint8Array.of(0);
	if (v[0] & 0x80) {
		const c = new Uint8Array(v.length + 1);
		c.set(v, 1);
		return tlv(0x02, c);
	}
	return tlv(0x02, v);
}

export function oid(dotted) {
	const p = dotted.split('.').map(Number), out = [];
	const first = [p[0] * 40 + p[1]].concat(p.slice(2));
	for (const v of first) {
		const bytes = [v & 0x7f];
		for (let x = Math.floor(v / 128); x; x = Math.floor(x / 128)) bytes.unshift((x & 0x7f) | 0x80);
		out.push.apply(out, bytes);
	}
	return tlv(0x06, out);
}

export function nul() {
	return Uint8Array.of(0x05, 0x00);
}

export function bits(content) {
	const c = new Uint8Array(content.length + 1);
	c.set(content, 1);
	return tlv(0x03, c);
}

export function octets(content) {
	return tlv(0x04, content);
}
