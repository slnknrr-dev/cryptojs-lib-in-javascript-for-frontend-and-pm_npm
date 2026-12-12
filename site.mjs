// The pages as single files: DEMO.html and TOOLS.html with .es6/index.js put in.
// usage: node site.mjs pages | demo | tools | site      (or: npm run <mode>, node --run <mode>)
//   pages  _site/index.html, _site/tools.html, _site/sw.js: GitHub Pages
//   demo   dist/webcryptoapi-impl.js-demo.html    ┐ local builds: no redirect to Pages, no service worker,
//   tools  dist/webcryptoapi-impl.js-tools.html   │ open them straight from the disk; the same files as the
//   site   both                            ┘ Offline copy button of the pages saves
// Run node build.mjs first when the sources changed: .es6/index.js is what goes in.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { execSync } from 'node:child_process';

const PAGES = { demo: ['DEMO.html', 'index.html'], tools: ['TOOLS.html', 'tools.html'] };
const LIBRARY = '<!-- {{LIBRARY}} -->';
const mode = process.argv[2] || 'site';
if (['pages', 'demo', 'tools', 'site'].indexOf(mode) < 0) {
	console.error('usage: node site.mjs pages | demo | tools | site');
	process.exit(1);
}

const lib = readFileSync('.es6/index.js', 'utf8');
// inside <script type="text/plain"> these would end the element or change how it is parsed
if (/<\/script|<!--/i.test(lib)) throw new Error('.es6/index.js must not contain "</script" or "<!--"');

let build = (process.env.GITHUB_SHA || '').slice(0, 7);
if (!build) {
	try { build = execSync('git rev-parse --short HEAD', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); } catch (e) { build = 'local'; }
}

// a page as Pages serves it
function page(name) {
	const html = readFileSync(PAGES[name][0], 'utf8');
	if (html.indexOf(LIBRARY) < 0) throw new Error(PAGES[name][0] + ': ' + LIBRARY + ' not found');
	return html.replace(LIBRARY, () => `<script type="text/plain" id="webcryptoapi-impl">\n${lib}</script>`).replace('{{BUILD}}', build);
}

// the local build of a page: what offlineCopy() in the pages does
function offline(html) {
	const open = '<!--online-->', close = '<!--/online-->';
	let out = '', i = 0;
	for (;;) {
		const a = html.indexOf(open, i), b = a < 0 ? -1 : html.indexOf(close, a);
		if (b < 0) break;
		out += html.slice(i, a);
		i = b + close.length;
		if (html[i] === '\n') i++;
	}
	return (out + html.slice(i))
		.replace(/data-page="(demo|tools)" href="[^"]*"/g, (m, p) => 'data-page="' + p + '" href="webcryptoapi-impl.js-' + p + '.html"')
		.replace('<html lang="en">', '<html lang="en" data-offline>');
}

// Network first: a fresh page whenever the network answers in time, the cached copy otherwise.
// Only the two pages; caches of other sites on the same origin (other Pages repositories) are left alone.
const SW = `// Service worker of the webcryptoapi-impl.js pages, build ${build}: both pages keep working without a network.
const CACHE = 'webcryptoapi-impl-pages-${build}';
const PAGES = ['./', './tools.html'];
const URLS = PAGES.map(p => new URL(p, self.registration.scope).href);

self.addEventListener('install', e => {
	e.waitUntil(caches.open(CACHE).then(c => c.addAll(PAGES)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
	e.waitUntil(caches.keys()
		.then(keys => Promise.all(keys.filter(k => k.indexOf('webcryptoapi-impl-pages-') === 0 && k !== CACHE).map(k => caches.delete(k))))
		.then(() => self.clients.claim()));
});

// the cache key of a page: no query or fragment, index.html as its folder
function key(url) {
	const u = new URL(url);
	u.search = ''; u.hash = '';
	if (/\\/index\\.html$/.test(u.pathname)) u.pathname = u.pathname.slice(0, -10);
	return u.href;
}

function network(url) {
	return new Promise((resolve, reject) => {
		const t = setTimeout(() => reject(new Error('timeout')), 4000);
		fetch(url, { cache: 'no-cache' }).then(r => { clearTimeout(t); resolve(r); }, e => { clearTimeout(t); reject(e); });
	});
}

self.addEventListener('fetch', e => {
	const r = e.request;
	if (r.method !== 'GET' || r.mode !== 'navigate') return;
	const k = key(r.url);
	if (URLS.indexOf(k) < 0) return;
	e.respondWith(network(k)
		.then(res => {
			if (!res.ok) return res;
			const copy = res.clone();
			return caches.open(CACHE).then(c => c.put(k, copy)).then(() => res, () => res);
		})
		.catch(() => caches.match(k).then(m => m || Response.error())));
});
`;

if (mode === 'pages') {
	mkdirSync('_site', { recursive: true });
	for (const name in PAGES) writeFileSync('_site/' + PAGES[name][1], page(name));
	writeFileSync('_site/sw.js', SW);
	console.log(`_site/index.html, _site/tools.html, _site/sw.js  build ${build}`);
} else {
	mkdirSync('dist', { recursive: true });
	for (const name of mode === 'site' ? Object.keys(PAGES) : [mode]) {
		const out = 'dist/webcryptoapi-impl.js-' + name + '.html', html = offline(page(name));
		writeFileSync(out, html);
		console.log(`${out}  ${(html.length / 1024).toFixed(1)} KB  build ${build}`);
	}
}
