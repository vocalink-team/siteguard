import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { createNet, proxyFromEnv } from '../src/net.js';
import { scan } from '../src/scanner/index.js';

const HOST = 'shop.siteguard.dev', listen = async (s) => { s.listen(0, '127.0.0.1'); await once(s, 'listening'); return s.address().port; };

test('中継サーバー経由で、検査済みのIPアドレスを指定して診断する', async (t) => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-')); t.after(() => fs.rmSync(d, { recursive: true }));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${d}/k`, '-out', `${d}/c`, '-days', '90', '-subj', `/CN=${HOST}`], { stdio: 'ignore' });
  const page = (q, r) => { r.statusCode = q.url === '/.env' ? 200 : q.url === '/' ? 200 : 404; r.end(q.url === '/.env' ? 'DB_PASSWORD=x\n' : 'ok'); };
  const web = https.createServer({ key: fs.readFileSync(`${d}/k`), cert: fs.readFileSync(`${d}/c`) }, page), plain = http.createServer(page);
  const ports = { https: await listen(web), http: await listen(plain) }, targets = []; let status = 200, auth;
  const proxy = http.createServer(); proxy.on('connect', (q, s) => {
    targets.push(q.url); auth = q.headers['proxy-authorization']; s.on('error', () => {});
    if (status !== 200) return s.end(`HTTP/1.1 ${status} X\r\n\r\n`);
    const [h, p] = q.url.split(':'); const up = net.connect(p, h, () => { s.write('HTTP/1.1 200 OK\r\n\r\n'); s.pipe(up).pipe(s); }); up.on('error', () => s.destroy()); s.on('close', () => up.destroy());
  });
  const pp = await listen(proxy); t.after(() => { for (const s of [web, plain, proxy]) { s.closeAllConnections(); s.close(); } });
  const make = (o = {}) => createNet({ allowPrivate: true, resolve: async () => ['127.0.0.1'], resolveTxt: async () => { throw Object.assign(new Error(), { code: 'ENODATA' }); }, ports, timeout: 3000, proxy: `http://us%40er:pw@127.0.0.1:${pp}`, ...o });
  const ids = (await scan(make(), HOST)).findings.map((f) => f.id);
  for (const id of ['cert-invalid', 'exposed:/.env', 'no-redirect', 'csp']) assert.ok(ids.includes(id), id);
  assert.ok(!ids.includes('no-https') && !ids.includes('incomplete'));
  assert.ok(targets.length > 10 && targets.every((x) => /^127\.0\.0\.1:\d+$/.test(x)));
  assert.equal(Buffer.from(auth.slice(6), 'base64').toString(), 'us@er:pw');
  // 内部IPは中継時も拒否する
  targets.length = 0; await assert.rejects(make({ allowPrivate: false }).request(`https://${HOST}/`), /公開されていない/); assert.equal(targets.length, 0);
  // 中継側の制限を、サイトの欠点として報告しない
  for (status of [403, 429]) await assert.rejects(scan(make(), HOST), /診断サーバーの通信制限/);
  status = 502; await assert.rejects(scan(make(), HOST), /サイトに接続できませんでした/);
  await assert.rejects(scan(make({ proxy: 'http://127.0.0.1:1' }), HOST), /診断サーバーの通信制限/);
  await assert.rejects(scan(make({ proxy: 'socks5://127.0.0.1:1' }), HOST), /対応していない種類/);
});
test('環境変数からプロキシを読み取る', () => {
  assert.equal(proxyFromEnv({}), null); assert.equal(proxyFromEnv({ http_proxy: 'http://a:1' }), 'http://a:1');
});
