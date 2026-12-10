// Unsigned big integers on Uint32Array.
//
// A number is a Uint32Array of 32-bit limbs, least significant limb first,
// with no leading zero limbs. Zero is an empty array.
// Numbers are immutable: no function changes its arguments,
// and a result may be one of its arguments.
//
// Only ES2015 built-ins are used, so the code stays the same after
// the build to .es6/. Products of two limbs are split into 16-bit halves,
// because a double holds integers only up to 2^53.

const B = 4294967296; // 2^32

export const ZERO = new Uint32Array(0);
export const ONE = Uint32Array.of(1);

// Multiply-accumulate x * y + z + c of 32-bit words is written inline in mul() and montmul():
//   m  = xh * yl + xl * yh               < 2^33
//   lo = xl * yl + (m & 0xffff) * 65536 + z + c   < 2^34, exact
//   low word  = lo >>> 0
//   high word = xh * yh + (m - (m & 0xffff)) / 65536 + (lo - low) / 2^32   < 2^32
// & and >>> take the value mod 2^32 first, which keeps the low bits exact.

function norm(a) {
	let n = a.length;
	while (n && !a[n - 1]) n--;
	return n === a.length ? a : a.slice(0, n);
}

// conversion

// n: an integer from 0 to 2^53 - 1.
export function fromInt(n) {
	return norm(Uint32Array.of(n % B, Math.floor(n / B)));
}

// bytes: any array-like of bytes, big-endian unless le.
export function fromBytes(bytes, le) {
	const len = bytes.length;
	const r = new Uint32Array((len + 3) >>> 2);
	for (let i = 0; i < len; i++) {
		r[i >>> 2] |= (bytes[le ? i : len - 1 - i] & 255) << ((i & 3) << 3);
	}
	return norm(r);
}

// len: the output length in bytes; minimal when omitted. RangeError when a does not fit.
export function toBytes(a, len, le) {
	if (len === undefined) len = (bitLength(a) + 7) >>> 3;
	else if (bitLength(a) > len * 8) throw new RangeError('bn: number does not fit in ' + len + ' bytes');
	const r = new Uint8Array(len);
	for (let i = 0, n = Math.min(len, a.length * 4); i < n; i++) {
		r[le ? i : len - 1 - i] = a[i >>> 2] >>> ((i & 3) << 3);
	}
	return r;
}

export function fromHex(s) {
	s = s.replace(/\s+/g, '');
	const r = new Uint32Array((s.length + 7) >>> 3);
	for (let i = 0, end = s.length; end > 0; i++, end -= 8) {
		const v = parseInt(s.slice(Math.max(0, end - 8), end), 16);
		if (v !== v) throw new SyntaxError('bn: not a hex string');
		r[i] = v;
	}
	return norm(r);
}

export function toHex(a) {
	let n = a.length;
	if (!n) return '0';
	let s = a[--n].toString(16);
	while (n) s += ('0000000' + a[--n].toString(16)).slice(-8);
	return s;
}

// comparison and bits

export function cmp(a, b) {
	if (a.length !== b.length) return a.length < b.length ? -1 : 1;
	for (let i = a.length - 1; i >= 0; i--) {
		if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
	}
	return 0;
}

export function bitLength(a) {
	const n = a.length;
	return n ? n * 32 - Math.clz32(a[n - 1]) : 0;
}

export function bit(a, i) {
	return (a[i >>> 5] >>> (i & 31)) & 1;
}

export function shl(a, n) {
	if (!a.length) return a;
	const w = n >>> 5, s = n & 31;
	const r = new Uint32Array(a.length + w + 1);
	if (!s) r.set(a, w);
	else for (let i = 0; i < a.length; i++) {
		r[i + w] |= a[i] << s;
		r[i + w + 1] = a[i] >>> (32 - s);
	}
	return norm(r);
}

export function shr(a, n) {
	const w = n >>> 5, s = n & 31, len = a.length - w;
	if (len <= 0) return ZERO;
	const r = new Uint32Array(len);
	for (let i = 0; i < len; i++) {
		r[i] = s ? (a[i + w] >>> s) | (a[i + w + 1] << (32 - s)) : a[i + w];
	}
	return norm(r);
}

// arithmetic

export function add(a, b) {
	if (a.length < b.length) { const t = a; a = b; b = t; }
	const r = new Uint32Array(a.length + 1);
	let c = 0;
	for (let i = 0; i < a.length; i++) {
		const s = a[i] + (i < b.length ? b[i] : 0) + c;
		r[i] = s;
		c = s >= B ? 1 : 0;
	}
	r[a.length] = c;
	return norm(r);
}

// a - b, where a >= b. RangeError otherwise.
export function sub(a, b) {
	if (a.length < b.length) throw new RangeError('bn: negative result');
	const r = new Uint32Array(a.length);
	let c = 0;
	for (let i = 0; i < a.length; i++) {
		let s = a[i] - (i < b.length ? b[i] : 0) - c;
		c = s < 0 ? 1 : 0;
		r[i] = s + c * B;
	}
	if (c) throw new RangeError('bn: negative result');
	return norm(r);
}

export function mul(a, b) {
	if (!a.length || !b.length) return ZERO;
	const r = new Uint32Array(a.length + b.length);
	for (let i = 0; i < a.length; i++) {
		const x = a[i];
		if (!x) continue;
		const xl = x & 0xffff, xh = x >>> 16;
		let c = 0;
		for (let j = 0; j < b.length; j++) {
			const y = b[j], yl = y & 0xffff, yh = y >>> 16;
			const m = xh * yl + xl * yh, ml = m & 0xffff;
			const lo = xl * yl + ml * 65536 + r[i + j] + c, l = lo >>> 0;
			r[i + j] = l;
			c = xh * yh + (m - ml) / 65536 + (lo - l) / B;
		}
		r[i + b.length] = c;
	}
	return norm(r);
}

// [a / b, a % b]. RangeError when b is zero.
export function divmod(a, b) {
	if (!b.length) throw new RangeError('bn: division by zero');
	if (cmp(a, b) < 0) return [ZERO, a];
	const k = bitLength(a) - bitLength(b), n = a.length;
	const r = Uint32Array.from(a);
	const d = new Uint32Array(n);
	d.set(shl(b, k));
	const q = new Uint32Array((k >>> 5) + 1);
	for (let i = k; i >= 0; i--) {
		// r >= d ?
		let j = n - 1;
		while (j > 0 && r[j] === d[j]) j--;
		if (r[j] >= d[j]) {
			let c = 0;
			for (let t = 0; t < n; t++) {
				const s = r[t] - d[t] - c;
				c = s < 0 ? 1 : 0;
				r[t] = s + c * B;
			}
			q[i >>> 5] |= 1 << (i & 31);
		}
		// d >>= 1
		for (let t = 0; t < n - 1; t++) d[t] = (d[t] >>> 1) | (d[t + 1] << 31);
		d[n - 1] >>>= 1;
	}
	return [norm(q), norm(r)];
}

export function mod(a, m) {
	return cmp(a, m) < 0 ? a : divmod(a, m)[1];
}

// a % n for a small n from 1 to 2^21, as a Number. Fast path for trial division.
export function modInt(a, n) {
	let r = 0;
	for (let i = a.length - 1; i >= 0; i--) r = (r * B + a[i]) % n;
	return r;
}

export function gcd(a, b) {
	while (b.length) { const t = mod(a, b); a = b; b = t; }
	return a;
}

// modular arithmetic: a, b < m

export function addmod(a, b, m) {
	const s = add(a, b);
	return cmp(s, m) < 0 ? s : sub(s, m);
}

export function submod(a, b, m) {
	return cmp(a, b) < 0 ? sub(add(a, m), b) : sub(a, b);
}

export function mulmod(a, b, m) {
	return mod(mul(a, b), m);
}

// a^-1 mod m for any m (even too), or null when gcd(a, m) != 1.
export function invmod(a, m) {
	let r0 = m, r1 = mod(a, m), t0 = ZERO, t1 = ONE;
	while (r1.length) {
		const qr = divmod(r0, r1);
		r0 = r1; r1 = qr[1];
		const t = submod(t0, mulmod(qr[0], t1, m), m);
		t0 = t1; t1 = t;
	}
	return r0.length === 1 && r0[0] === 1 ? t0 : null;
}

// Montgomery multiplication, for an odd modulus.
// mont(m) returns a plain object { m, n, minv, r2, ml, mh }; it can be reused across calls.

export function mont(m) {
	if (!(m[0] & 1)) throw new RangeError('bn: Montgomery modulus must be odd');
	const n = m.length;
	// -m^-1 mod 2^32 by Newton's method: m0 is its own inverse mod 8, each step doubles the bits.
	let x = m[0];
	for (let i = 0; i < 4; i++) x = Math.imul(x, 2 - Math.imul(m[0], x));
	const ml = new Uint32Array(n), mh = new Uint32Array(n);
	for (let j = 0; j < n; j++) { ml[j] = m[j] & 0xffff; mh[j] = m[j] >>> 16; }
	return { m: m, n: n, minv: (0 - x) >>> 0, r2: mod(shl(ONE, 64 * n), m), ml: ml, mh: mh };
}

// a * b / R mod m, where R = 2^(32n) and a, b < m.
export function montmul(a, b, ctx) {
	const m = ctx.m, n = ctx.n, minv = ctx.minv, ml16 = ctx.ml, mh16 = ctx.mh;
	// b and m split into 16-bit halves once per call
	const bl = new Uint32Array(n), bh = new Uint32Array(n);
	for (let j = 0; j < b.length; j++) { bl[j] = b[j] & 0xffff; bh[j] = b[j] >>> 16; }
	const t = new Uint32Array(n + 2);
	for (let i = 0; i < n; i++) {
		const x = i < a.length ? a[i] : 0, xl = x & 0xffff, xh = x >>> 16;
		let c = 0;
		for (let j = 0; j < n; j++) {
			const yl = bl[j], yh = bh[j];
			const p = xh * yl + xl * yh, pl = p & 0xffff;
			const lo = xl * yl + pl * 65536 + t[j] + c, l = lo >>> 0;
			t[j] = l;
			c = xh * yh + (p - pl) / 65536 + (lo - l) / B;
		}
		let s = t[n] + c;
		t[n] = s;
		t[n + 1] = s >= B ? 1 : 0;

		// t += u * m, then t >>= 32; the low word of t[0] + u * m[0] is zero by the choice of u
		const u = Math.imul(t[0], minv) >>> 0, ul = u & 0xffff, uh = u >>> 16;
		c = 0;
		for (let j = 0; j < n; j++) {
			const yl = ml16[j], yh = mh16[j];
			const p = uh * yl + ul * yh, pl = p & 0xffff;
			const lo = ul * yl + pl * 65536 + t[j] + c, l = lo >>> 0;
			if (j) t[j - 1] = l;
			c = uh * yh + (p - pl) / 65536 + (lo - l) / B;
		}
		s = t[n] + c;
		t[n - 1] = s;
		t[n] = t[n + 1] + (s >= B ? 1 : 0);
	}
	const r = norm(t.subarray(0, n + 1).slice());
	return cmp(r, m) < 0 ? r : sub(r, m);
}

export function tomont(a, ctx) {
	return montmul(mod(a, ctx.m), ctx.r2, ctx);
}

export function frommont(a, ctx) {
	return montmul(a, ONE, ctx);
}

// a^e mod m. ctx: an optional mont(m) for repeated calls with the same odd m.
export function powmod(a, e, m, ctx) {
	if (m.length === 1 && m[0] === 1) return ZERO;
	if (!(m[0] & 1)) {
		// even modulus: plain square-and-multiply
		let r = ONE;
		a = mod(a, m);
		for (let i = bitLength(e) - 1; i >= 0; i--) {
			r = mulmod(r, r, m);
			if (bit(e, i)) r = mulmod(r, a, m);
		}
		return r;
	}
	ctx = ctx || mont(m);
	// fixed 4-bit window: limbs hold exactly 8 nibbles, so a nibble never crosses a limb
	const tbl = [tomont(ONE, ctx), tomont(a, ctx)];
	for (let i = 2; i < 16; i++) tbl[i] = montmul(tbl[i - 1], tbl[1], ctx);
	let r = tbl[0];
	for (let i = ((bitLength(e) + 3) >>> 2) - 1; i >= 0; i--) {
		r = montmul(r, r, ctx); r = montmul(r, r, ctx);
		r = montmul(r, r, ctx); r = montmul(r, r, ctx);
		const w = (e[i >>> 3] >>> ((i & 7) << 2)) & 15;
		if (w) r = montmul(r, tbl[w], ctx);
	}
	return frommont(r, ctx);
}
