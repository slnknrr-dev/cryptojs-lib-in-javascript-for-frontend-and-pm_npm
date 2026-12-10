// Build .es6/index.js: index.js with everything it imports as one ES module, syntax lowered to ES2015.
// A build lowers syntax only, so the result is then checked for built-ins newer than ES2015,
// and a smoke test runs against it.
// usage: node build.mjs
import { build } from 'esbuild';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const OUT = '.es6/index.js';
const pkg = JSON.parse(readFileSync('package.json', 'utf8'));

await build({
	entryPoints: ['index.js'],
	bundle: true,
	format: 'esm',
	target: 'es2015',
	charset: 'utf8',
	legalComments: 'none',
	banner: { js: `// ${pkg.name} ${pkg.version}, ${pkg.license}. Built from index.js by build.mjs: do not edit.` },
	outfile: OUT,
	logLevel: 'warning',
});

const code = readFileSync(OUT, 'utf8');

// built-ins after ES2015 that a syntax build leaves as they are
const FORBIDDEN = [
	[/\.includes\(/, 'Array/String.prototype.includes (ES2016)'],
	[/\.pad(Start|End)\(/, 'String.prototype.padStart/padEnd (ES2017)'],
	[/\bObject\.(values|entries|fromEntries|hasOwn)\b/, 'Object.values/entries/fromEntries/hasOwn (ES2017+)'],
	[/\.flat(Map)?\(/, 'Array.prototype.flat/flatMap (ES2019)'],
	[/\bBigInt\s*\(|\b\d+n\b/, 'BigInt (ES2020)'],
	[/\.at\(/, '.at() (ES2022)'],
	[/\.replaceAll\(/, 'String.prototype.replaceAll (ES2021)'],
	[/\bPromise\.(allSettled|any)\b/, 'Promise.allSettled/any (ES2020+)'],
	[/\bstructuredClone\b|\bTextEncoder\b|\bTextDecoder\b|\batob\b|\bbtoa\b/, 'a web API that is not ECMAScript'],
];
const problems = [];
for (const [re, what] of FORBIDDEN) {
	const m = re.exec(code);
	if (m) problems.push(`${what}: "${code.slice(Math.max(0, m.index - 30), m.index + 30).replace(/\s+/g, ' ')}"`);
}
// globalThis (ES2020) only behind a typeof guard
for (const m of code.matchAll(/\bglobalThis\b/g)) {
	const before = code.slice(Math.max(0, m.index - 8), m.index);
	if (!/typeof $|\? $/.test(before)) problems.push(`unguarded globalThis: "${code.slice(m.index - 30, m.index + 30)}"`);
}
if (problems.length) {
	console.error(`${OUT}: built-ins newer than ES2015:\n  ` + problems.join('\n  '));
	process.exit(1);
}

// smoke test of the artifact
const { crypto, SubtleCrypto } = await import(pathToFileURL(OUT).href + '?' + Date.now());
const s = crypto.subtle, hex = b => Array.from(new Uint8Array(b), x => (x < 16 ? '0' : '') + x.toString(16)).join('');
const check = (name, ok) => { if (!ok) { console.error(`${OUT}: smoke test failed: ${name}`); process.exit(1); } };
check('randomUUID', /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(crypto.randomUUID()));
check('SHA-256', hex(await s.digest('SHA-256', [0x61, 0x62, 0x63])) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
const aes = await s.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']), iv = new Uint8Array(12);
check('AES-GCM', hex(await s.decrypt({ name: 'AES-GCM', iv }, aes, await s.encrypt({ name: 'AES-GCM', iv }, aes, [1, 2, 3]))) === '010203');
const ec = await s.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']), p = { name: 'ECDSA', hash: 'SHA-256' };
check('ECDSA', await s.verify(p, ec.publicKey, await s.sign(p, ec.privateKey, [1]), [1]));
const ed = await s.generateKey('Ed25519', false, ['sign', 'verify']);
check('Ed25519', await s.verify('Ed25519', ed.publicKey, await s.sign('Ed25519', ed.privateKey, [2]), [2]));
check('SHA3-256', hex(await s.digest('SHA3-256', [0x61, 0x62, 0x63])) === '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532');
const cc = await s.generateKey('ChaCha20-Poly1305', false, ['encrypt', 'decrypt']), ccp = { name: 'ChaCha20-Poly1305', iv };
check('ChaCha20-Poly1305', hex(await s.decrypt(ccp, cc, await s.encrypt(ccp, cc, [4, 5]))) === '0405');
const kem = await s.generateKey('ML-KEM-768', false, ['encapsulateBits', 'decapsulateBits']), enc = await s.encapsulateBits('ML-KEM-768', kem.publicKey);
check('ML-KEM-768', hex(await s.decapsulateBits('ML-KEM-768', kem.privateKey, enc.ciphertext)) === hex(enc.sharedKey));
const dsa = await s.generateKey('ML-DSA-65', false, ['sign', 'verify']);
check('ML-DSA-65', await s.verify('ML-DSA-65', dsa.publicKey, await s.sign('ML-DSA-65', dsa.privateKey, [3]), [3]));
check('supports', SubtleCrypto.supports('encapsulateKey', 'MLKEM768-X25519', 'AES-GCM') && !SubtleCrypto.supports('sign', 'ML-KEM-768'));

console.log(`${OUT}  ${(code.length / 1024).toFixed(1)} KB  ES2015, smoke test passed`);
