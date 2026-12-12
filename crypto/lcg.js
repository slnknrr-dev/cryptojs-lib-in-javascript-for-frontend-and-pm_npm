// 64-bit linear congruential generator: x = a * x + c mod 2^64 (Knuth, MMIX constants).
// Each step returns the high 32 bits: the low bits of a power-of-two LCG are weak.
//
// The state lives in the global object under a registered symbol, so every copy
// of the library on the page (separate bundles too) shares one sequence.
// It is a plain object { hi, lo } of two unsigned 32-bit words.

const B = 4294967296; // 2^32

// a = 0x5851F42D_4C957F2D, c = 0x14057B7E_F767814F
const AH = 0x5851f42d, AL = 0x4c957f2d;
const CH = 0x14057b7e, CL = 0xf767814f;

const KEY = Symbol.for('@slnknrr/webcryptoapi-impl.js/lcg');

// globalThis is ES2020; older engines name the global object differently.
const G = typeof globalThis !== 'undefined' ? globalThis
	: typeof self !== 'undefined' ? self
	: typeof window !== 'undefined' ? window
	: typeof global !== 'undefined' ? global
	: Function('return this')();

const S = G[KEY] || (G[KEY] = initial());

// Initial state: the best entropy at hand, mixed together. A native getRandomValues
// works without HTTPS too, so it is used for the seed when present.
function initial() {
	let hi = (Math.random() * B) >>> 0, lo = (Math.random() * B) >>> 0;
	const now = Date.now();
	hi ^= Math.floor(now / B);
	lo ^= now >>> 0;
	if (typeof performance !== 'undefined' && performance && typeof performance.now === 'function') {
		lo ^= (performance.now() * 1000) >>> 0;
	}
	const native = G.crypto;
	if (native && typeof native.getRandomValues === 'function') {
		try {
			const w = native.getRandomValues(new Uint32Array(2));
			hi ^= w[0]; lo ^= w[1];
		} catch (e) { /* not usable: keep the rest */ }
	}
	return { hi: hi >>> 0, lo: lo >>> 0 };
}

// Next 32 random bits as an unsigned integer.
export function lcg() {
	const h = S.hi, l = S.lo;
	// l * AL as a full 64-bit product: low word by imul, high word through 16-bit halves
	const xl = l & 0xffff, xh = l >>> 16;
	const m = xh * (AL & 0xffff) + xl * (AL >>> 16), ml = m & 0xffff;
	const p = xl * (AL & 0xffff) + ml * 65536;                 // < 2^33
	const plo = p >>> 0;
	const phi = xh * (AL >>> 16) + (m - ml) / 65536 + (p - plo) / B;
	const lo = plo + CL;
	S.lo = lo >>> 0;
	S.hi = (phi + Math.imul(h, AL) + Math.imul(l, AH) + CH + (lo >= B ? 1 : 0)) >>> 0;
	return S.hi;
}

// Set the state, e.g. for a reproducible sequence in tests. hi, lo: 32-bit words.
export function seed(hi, lo) {
	S.hi = hi >>> 0;
	S.lo = lo >>> 0;
}
