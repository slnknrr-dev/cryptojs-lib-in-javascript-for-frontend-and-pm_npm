// Run the test files, each in its own process, and sum up.
// usage: node test/run.mjs [name...]     names: api, random, sha2, keccak, hmac-kdf, aes, bn, rsa, ec,
//                                         sha3-hash, and the parts of modern: modern:keccak, modern:kmac, …
//        node test/run.mjs --fast        without RSA key generation and the slow SLH-DSA parameter sets
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const MODERN = ['keccak', 'kmac', 'glue', 'aead', 'argon2', 'mlkem', 'mldsa', 'slhdsa', 'hybrid', 'c448'];
const ALL = ['api', 'random', 'sha2', 'keccak', 'hmac-kdf', 'aes', 'bn', 'rsa', 'ec', 'sha3-hash', ...MODERN.map(p => 'modern:' + p)];
const SLOW = ['rsa', 'modern:slhdsa'];

const args = process.argv.slice(2), fast = args.includes('--fast');
const names = args.filter(a => a !== '--fast');
const list = (names.length ? ALL.filter(n => names.some(w => n === w || n.startsWith(w + ':'))) : ALL)
	.filter(n => !fast || SLOW.indexOf(n) < 0);
if (!list.length) { console.error('no such test: ' + names.join(' ') + '\nknown: ' + ALL.join(' ')); process.exit(2); }

let failed = 0;
for (const name of list) {
	const [file, part] = name.split(':');
	const t = Date.now();
	// Node marks its newer algorithms as experimental; the warnings say nothing about this library
	const r = spawnSync(process.execPath, ['--no-warnings', fileURLToPath(new URL(file + '.test.mjs', import.meta.url)), ...(part ? [part] : [])], { encoding: 'utf8' });
	const out = (r.stdout + r.stderr).trim().split('\n');
	const ok = r.status === 0;
	if (!ok) failed++;
	console.log(`${ok ? 'ok  ' : 'FAIL'} ${name.padEnd(16)} ${String(Date.now() - t).padStart(6)} ms  ${out[out.length - 1]}`);
	if (!ok) for (const line of out.slice(-12, -1)) console.log('       ' + line);
}
console.log(failed ? `\n${failed} of ${list.length} failed` : `\nall ${list.length} passed`);
process.exitCode = failed ? 1 : 0;
