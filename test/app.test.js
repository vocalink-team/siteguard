import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { createRequire } from 'node:module';
import { openDb } from '../src/db.js';
import { createApp } from '../src/app.js';
import { createNet } from '../src/net.js';
import { scan } from '../src/scanner/index.js';
const { createProxy, createGuard } = createRequire(import.meta.url)('../guard/siteguard.cjs');

const HOST = 'shop.siteguard.dev';
const listen = async (s, p = 0) => { s.listen(p, '127.0.0.1'); await once(s, 'listening'); return s.address().port; };
const noTxt = async () => { throw Object.assign(new Error(), { code: 'ENODATA' }); };
const fakeNet = (ports, resolveTxt = noTxt) => createNet({ allowPrivate: true, resolve: async () => ['127.0.0.1'], resolveTxt, ports, timeout: 3000 });
const stop = (t, ...ss) => t.after(() => ss.forEach((s) => { s.closeAllConnections?.(); s.close(); }));

async function start(t, options = { guard: true }) {
  let token = '';
  const target = http.createServer((req, res) => {
    if (req.url === '/.well-known/siteguard-verify.txt') return res.end(token);
    if (req.url === '/.env') return res.end('DB_PASSWORD=topsecret\n');
    if (req.url === '/') { res.setHeader('content-type', 'text/html'); res.setHeader('set-cookie', 'sessionid=cookievalue'); return res.end('<input type="password">'); }
    res.end('<html>soft 404</html>'); // 何でも200を返すサイト
  });
  const http1 = await listen(target);
  const db = openDb(':memory:'), srv = http.createServer(), port = await listen(srv), base = `http://127.0.0.1:${port}`;
  const ports = { http: http1, https: 1 };
  srv.on('request', createApp({ db, publicUrl: base, net: fakeNet(ports), ...options }));
  stop(t, target, srv);
  const client = () => {
    let cookie = '';
    return async (p, body, headers = {}) => {
      const r = await fetch(base + p, { redirect: 'manual', method: body ? 'POST' : 'GET', headers: { cookie, ...(body ? { origin: base } : {}), ...headers }, body: body && new URLSearchParams(body) });
      const c = r.headers.get('set-cookie'); if (c) cookie = c.split(';')[0];
      return { status: r.status, loc: r.headers.get('location'), text: await r.text(), headers: r.headers };
    };
  };
  const register = async (email) => { const c = client(); assert.equal((await c('/register', { email, password: 'correct horse battery', agree: 'yes' })).loc, '/sites'); return c; };
  return { db, base, ports, http1, client, register, setToken: (v) => { token = v; } };
}
async function finish(c, loc) { for (let i = 0; i < 100; i++) { const r = await c(loc); if (!r.headers.get('refresh')) return r; await new Promise((k) => setTimeout(k, 50)); } throw new Error('timeout'); }

test('登録から所有確認、診断、結果表示まで', async (t) => {
  const s = await start(t), a = await s.register('a@siteguard.dev');
  assert.equal((await a('/sites', { host: 'http://127.0.0.1/' })).status, 400);
  const { loc } = await a('/sites', { host: `https://${HOST}/` });
  assert.equal((await a(`${loc}/scans`, { x: 1 })).status, 403, '未確認では診断できない');
  assert.equal((await a(`${loc}/verify`, { x: 1 })).status, 400);
  s.setToken(s.db.prepare('SELECT token FROM sites').get().token);
  assert.equal((await a(`${loc}/verify`, { x: 1 })).status, 303);
  const r = await finish(a, (await a(`${loc}/scans`, { x: 1 })).loc);
  assert.match(r.text, /環境設定ファイル/); assert.match(r.text, /HTTPSで接続できない/); assert.match(r.text, /パスワード入力欄が暗号化/);
  const row = s.db.prepare('SELECT * FROM scans').get();
  assert.equal(row.grade, 'F'); assert.doesNotMatch(row.findings, /topsecret|cookievalue/);
  assert.equal(JSON.parse(row.findings).filter((f) => f.id.startsWith('exposed:')).length, 1, '何でも200のサイトで誤検知しない');
  // 確認ファイルが消えたら診断しない
  s.setToken('gone');
  assert.match((await finish(a, (await a(`${loc}/scans`, { x: 1 })).loc)).text, /所有確認をやり直し/);
  assert.equal(s.db.prepare('SELECT verified_at FROM sites').get().verified_at, null);
});

test('他人のサイトを見たり操作したりできない', async (t) => {
  const s = await start(t), a = await s.register('a@siteguard.dev'), b = await s.register('b@siteguard.dev');
  const { loc } = await a('/sites', { host: HOST });
  for (const p of ['', '/guard', '/scans/1']) assert.equal((await b(loc + p)).status, 404);
  for (const p of ['/delete', '/verify', '/scans', '/guard/key', '/guard/config']) assert.equal((await b(loc + p, { x: 1 })).status, 404);
  assert.equal((await s.client()(loc)).loc, '/login');
  assert.equal((await a(loc)).status, 200);
});

test('CSRF、総当たり、XSSへの対策', async (t) => {
  const s = await start(t), a = await s.register('a@siteguard.dev');
  assert.equal((await a('/sites', { host: HOST }, { origin: 'https://evil.dev' })).status, 403);
  assert.equal((await a('/sites', { host: HOST }, { origin: 'null' })).status, 403);
  for (const site of ['cross-site', 'same-site', 'none']) assert.equal((await a('/sites', { host: HOST }, { origin: 'null', 'sec-fetch-site': site })).status, 403);
  assert.equal((await a('/sites', { host: HOST }, { origin: 'https://evil.dev', 'sec-fetch-site': 'same-origin' })).status, 403);
  assert.equal((await a('/sites', { host: HOST }, { origin: 'null', 'sec-fetch-site': 'same-origin' })).status, 303);
  const x = await a('/sites', { host: '"><script>alert(1)</script>' });
  assert.doesNotMatch(x.text, /<script>/);
  const c = s.client(); let last;
  for (let i = 0; i < 11; i++) last = await c('/login', { email: 'a@siteguard.dev', password: 'wrong' });
  assert.equal(last.status, 429);
  await a('/logout', { x: 1 }); assert.equal((await a('/sites')).loc, '/login');
});

test('防御プログラムと同期し、設定と記録が反映される', async (t) => {
  const s = await start(t), a = await s.register('a@siteguard.dev'), { loc } = await a('/sites', { host: HOST });
  assert.equal((await a(`${loc}/guard/key`, { x: 1 })).status, 403);
  s.setToken(s.db.prepare('SELECT token FROM sites').get().token); await a(`${loc}/verify`, { x: 1 });
  const key = /sg_[\w-]{40,}/.exec((await a(`${loc}/guard/key`, { x: 1 })).text)[0];
  assert.doesNotMatch((await a(`${loc}/guard`)).text, new RegExp(key));
  assert.equal((await a(`${loc}/guard/config`, { mode: 'block', rateLimit: '1', loginLimit: '5', loginPaths: '/login', blockedIps: '' })).status, 400);
  assert.equal((await a(`${loc}/guard/config`, { mode: 'block', rateLimit: '500', loginLimit: '5', loginPaths: '/login', blockedIps: '6.6.6.6' })).status, 303);
  const proxy = createProxy({ upstream: `http://127.0.0.1:${s.http1}`, endpoint: s.base, key }); const pp = await listen(proxy); stop(t, proxy);
  await proxy.guard.ready;
  assert.equal(proxy.guard.config.mode, 'block'); assert.deepEqual(proxy.guard.config.blockedIps, ['6.6.6.6']);
  assert.equal((await fetch(`http://127.0.0.1:${pp}/s?secretparam=<script>`)).status, 403);
  await proxy.guard.sync();
  const g = await a(`${loc}/guard`); assert.match(g.text, /遮断中/); assert.match(g.text, /query:secretparam/);
  // 防御が有効でも、自分の診断は遮断されず実際の状態を調べられる
  s.ports.http = pp;
  assert.match((await finish(a, (await a(`${loc}/scans`, { x: 1 })).loc)).text, /環境設定ファイル/);
  assert.equal((await fetch(`http://127.0.0.1:${pp}/.env`, { headers: { 'x-siteguard-scan': `${Date.now()}.${'0'.repeat(64)}` } })).status, 403);
  // 管理サーバーが止まっていても設定を保つ
  const warn = []; const g2 = createGuard({ endpoint: 'http://127.0.0.1:1', key, config: { mode: 'block' }, log: { warn: (m) => warn.push(m) } });
  await g2.ready; assert.equal(g2.config.mode, 'block'); assert.equal(warn.length, 1);
  assert.equal((await fetch(`${s.base}/api/guard/sync`, { method: 'POST', headers: { authorization: `Bearer sg_${'x'.repeat(43)}` } })).status, 401);
});

test('HTTPSサイトの証明書、暗号化方式、ヘッダー、CORSを調べる', async (t) => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-')); t.after(() => fs.rmSync(d, { recursive: true }));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${d}/k`, '-out', `${d}/c`, '-days', '5', '-subj', `/CN=${HOST}`], { stdio: 'ignore' });
  const cert = { key: fs.readFileSync(`${d}/k`), cert: fs.readFileSync(`${d}/c`) };
  const ids = async (tlsOptions, handler, txt) => {
    const web = https.createServer({ ...cert, ...tlsOptions }, handler), plain = http.createServer((q, r) => { r.writeHead(301, { location: `https://${HOST}${q.url}` }); r.end(); });
    const ports = { https: await listen(web), http: await listen(plain) }; stop(t, web, plain);
    return (await scan(fakeNet(ports, txt), HOST)).findings.map((f) => f.id);
  };
  const weak = await ids({ minVersion: 'TLSv1', ciphers: 'DEFAULT@SECLEVEL=0' }, (q, r) => { r.setHeader('content-type', 'text/html'); if (q.headers.origin) { r.setHeader('access-control-allow-origin', q.headers.origin); r.setHeader('access-control-allow-credentials', 'true'); } r.end('<script src="http://cdn.dev/jquery-3.4.1.min.js"></script><script src="https://unpkg.com/x"></script><form action="http://a.dev/">'); });
  for (const id of ['cert-invalid', 'cert-expiring', 'old-tls', 'hsts', 'csp', 'frame', 'nosniff', 'cors', 'mixed', 'sri', 'http-form', 'lib-jQuery', 'spf', 'dmarc']) assert.ok(weak.includes(id), id);
  assert.ok(!weak.includes('no-redirect') && !weak.includes('no-https'));
  // 同じサーバーにあるサイトだけ、証明書と転送を「判定できない」とする。別のサーバーなら今までどおり問題として出す
  for (const [ip, same] of [['127.0.0.1', true], ['127.0.0.2', false]]) {
    const web = https.createServer({ ...cert }, (q, r) => r.end('ok')), plain = http.createServer((q, r) => r.end('ok')), ports = { https: await listen(web), http: await listen(plain) }; stop(t, web, plain);
    const n = createNet({ allowPrivate: true, resolve: async (h) => [h === 'me.siteguard.dev' ? ip : '127.0.0.1'], resolveTxt: noTxt, ports, timeout: 3000 });
    const r = (await scan(n, HOST, { selfHost: 'me.siteguard.dev' })).findings.map((f) => f.id);
    assert.equal(r.includes('same-server'), same); for (const id of ['cert-invalid', 'cert-expiring', 'no-redirect']) assert.equal(r.includes(id), !same, id);
    assert.ok(r.includes('hsts') && r.includes('csp'), 'ほかの検査は続ける');
  }
  const good = await ids({ minVersion: 'TLSv1.2' }, (q, r) => {
    r.writeHead(q.url === '/' ? 200 : 404, { 'content-type': 'text/html', 'strict-transport-security': 'max-age=31536000', 'content-security-policy': "default-src 'self'; frame-ancestors 'none'", 'x-content-type-options': 'nosniff', 'referrer-policy': 'same-origin', 'set-cookie': 'sid=1; Secure; HttpOnly; SameSite=Lax' }); r.end('ok');
  }, async (n) => (n.startsWith('_dmarc') ? [['v=DMARC1; p=reject']] : [['v=spf1 -all']]));
  assert.deepEqual(good.sort(), ['cert-expiring', 'cert-invalid']);
  const down = await ids({}, (q, r) => r.end('ok'), async () => { throw Object.assign(new Error(), { code: 'ETIMEOUT' }); });
  assert.ok(!down.includes('spf') && !down.includes('dmarc'), 'DNS障害を未設定と報告しない');
  const parent = await ids({}, (q, r) => r.end('ok'), async (n) => { if (n === '_dmarc.siteguard.dev') return [['v=DMARC1; p=none']]; return noTxt(); });
  assert.ok(!parent.includes('dmarc') && parent.includes('spf'), '親ドメインのDMARCを見る');
  const flaky = await ids({}, (q, r) => r.end('ok'), async (n) => { if (n === '_dmarc.siteguard.dev') throw Object.assign(new Error(), { code: 'ETIMEOUT' }); return noTxt(); });
  assert.ok(!flaky.includes('dmarc'), '親のDNS障害も未設定と報告しない');
});

test('範囲外のホストへの転送は追わない', async (t) => {
  const plain = http.createServer((q, r) => { r.writeHead(302, { location: 'http://169.254.169.254/latest/' }); r.end(); });
  const hosts = []; const port = await listen(plain); stop(t, plain);
  const n = createNet({ allowPrivate: true, resolve: async (h) => { hosts.push(h); return ['127.0.0.1']; }, resolveTxt: noTxt, ports: { http: port, https: 1 } });
  const r = await scan(n, HOST);
  assert.ok(r.findings.some((f) => f.id === 'external')); assert.deepEqual([...new Set(hosts)], [HOST]);
});

test('防御機能が無効なら、画面にもAPIにも出ない', async (t) => {
  const s = await start(t, {}), a = await s.register('a@siteguard.dev'), { loc } = await a('/sites', { host: HOST });
  for (const p of ['/downloads/siteguard.cjs', `${loc}/guard`]) assert.equal((await a(p)).status, 404);
  for (const p of ['/api/guard/sync', `${loc}/guard/key`, `${loc}/guard/config`]) assert.equal((await a(p, { x: 1 })).status, 404);
  for (const p of ['/sites', loc]) assert.doesNotMatch((await a(p)).text, /防御|guard"/);
  assert.doesNotMatch((await s.client()('/')).text, /防御/);
});
test('招待コードがなければ登録できない', async (t) => {
  const s = await start(t, { inviteCode: 'himitsu' }), c = s.client(), f = { email: 'a@siteguard.dev', password: 'correct horse battery', agree: 'yes' };
  assert.match((await c('/register')).text, /name="invite"/);
  assert.equal((await c('/register', f)).status, 403); assert.equal((await c('/register', { ...f, invite: 'x' })).status, 403);
  assert.equal(s.db.prepare('SELECT COUNT(*) n FROM users').get().n, 0);
  assert.equal((await c('/register', { ...f, invite: ' himitsu ' })).loc, '/sites');
});
