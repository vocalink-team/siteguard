// サーバー会社(MWS)と約束した条件: 確認できたサイトだけに接続し、接続の数を抑える
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import { openDb } from '../src/db.js';
import { createApp } from '../src/app.js';
import { createSession } from '../src/auth.js';
import { createNet } from '../src/net.js';

const listen = async (t, h) => { const s = http.createServer(h); s.listen(0, '127.0.0.1'); await once(s, 'listening'); t.after(() => { s.closeAllConnections(); s.close(); }); return s.address().port; };

/** siteからtoへ転送するサイトを診断し、接続したホスト名の一覧と結果を返す */
async function visit(t, { site, to, dns = [], file = [], registered = [] }) {
  const hosts = [], db = openDb(':memory:');
  db.exec("INSERT INTO users (id,email,password,created_at) VALUES (1,'a','',1),(2,'b','',1)");
  const add = (user, host) => db.prepare('INSERT INTO sites (user_id,host,token,verified_at,created_at) VALUES (?,?,?,1,1)').run(user, host, `tok-${host}`);
  add(1, site); for (const [user, host] of registered) add(user, host);
  const web = await listen(t, (q, r) => {
    const h = q.headers.host;
    if (q.url.startsWith('/.well-known/')) return r.end(file.includes(h) ? `tok-${h}` : '');
    if (h === site) { r.writeHead(302, { location: `http://${to}/` }); return r.end(); }
    r.writeHead(q.url === '/' ? 200 : 404, { 'content-type': 'text/html' }); r.end('ok');
  });
  const net = createNet({ allowPrivate: true, resolve: async (h) => { hosts.push(h); return ['127.0.0.1']; }, ports: { http: web, https: 1 }, timeout: 3000,
    resolveTxt: async (n) => { const h = n.replace('_siteguard.', ''); if (n !== h && dns.includes(h)) return [[`tok-${h}`]]; throw Object.assign(new Error(), { code: 'ENODATA' }); } });
  const srv = http.createServer(), port = await new Promise((ok) => srv.listen(0, '127.0.0.1', () => ok(srv.address().port))), base = `http://127.0.0.1:${port}`;
  t.after(() => { srv.closeAllConnections(); srv.close(); }); srv.on('request', createApp({ db, publicUrl: base, net }));
  await fetch(`${base}/sites/1/scans`, { redirect: 'manual', method: 'POST', headers: { cookie: `sg=${createSession(db, 1)}`, origin: base }, body: new URLSearchParams({ x: 1 }) });
  let row; for (let i = 0; i < 100; i++) { row = db.prepare('SELECT * FROM scans').get(); if (['done', 'failed'].includes(row?.status)) break; await new Promise((k) => setTimeout(k, 30)); }
  assert.equal(row.status, 'done', row.error);
  return { hosts: new Set(hosts), ids: JSON.parse(row.findings).map((f) => f.id), count: hosts.length };
}

test('所有確認ができていないサイトには、転送されても接続しない', async (t) => {
  const A = 'siteguard.dev', W = 'www.siteguard.dev';
  for (const [name, o, reach] of [
    ['ファイルで確認したドメインから、未確認のwwwへ', { site: A, to: W, file: [A] }, false],
    ['DNSで確認したドメインから、そのwwwへ', { site: A, to: W, dns: [A] }, true],
    ['DNSで確認したwwwから、未確認の親ドメインへ', { site: W, to: A, dns: [W] }, false],
    ['本人が登録し、今も確認できるwwwへ', { site: A, to: W, file: [A, W], registered: [[1, W]] }, true],
    ['他人が登録したwwwへ', { site: A, to: W, file: [A, W], registered: [[2, W]] }, false],
    ['別のドメインへ', { site: A, to: 'other.dev', dns: [A] }, false],
    ['内部のアドレスへ', { site: A, to: 'localhost', dns: [A] }, false],
  ]) {
    const r = await visit(t, o);
    assert.equal(r.hosts.has(o.to), reach, name); assert.equal(r.ids.includes('external'), !reach, name);
    assert.ok(r.count <= 30, `1回の診断の接続は30件まで: ${r.count}`);
  }
  // 本人の登録でも、確認用の文字列が消えていれば診断しない(確認のための接続だけ行う)
  assert.ok((await visit(t, { site: A, to: W, file: [A], registered: [[1, W]] })).ids.includes('external'));
});

test('同じサイトの所有確認を繰り返せず、確認では転送を追わない', async (t) => {
  const hits = [], web = await listen(t, (q, r) => { hits.push(q.headers.host + q.url); r.writeHead(302, { location: 'http://localhost/secret' }); r.end(); });
  const db = openDb(':memory:'), srv = http.createServer(), port = await new Promise((ok) => srv.listen(0, '127.0.0.1', () => ok(srv.address().port))), base = `http://127.0.0.1:${port}`;
  t.after(() => { srv.closeAllConnections(); srv.close(); });
  srv.on('request', createApp({ db, publicUrl: base, net: createNet({ allowPrivate: true, resolve: async () => ['127.0.0.1'], resolveTxt: async () => { throw Object.assign(new Error(), { code: 'ENODATA' }); }, ports: { http: web, https: 1 }, timeout: 3000 }) }));
  const add = (id, user) => db.prepare("INSERT INTO sites (id,user_id,host,token,created_at) VALUES (?,?,'siteguard.dev','tok',1)").run(id, user);
  for (const u of [1, 2, 3]) { db.prepare("INSERT INTO users (id,email,password,created_at) VALUES (?,?,'',1)").run(u, `u${u}`); add(u, u); }
  const go = async (user, site) => (await fetch(`${base}/sites/${site}/verify`, { redirect: 'manual', method: 'POST', headers: { cookie: `sg=${createSession(db, user)}`, origin: base }, body: new URLSearchParams({ x: 1 }) })).status;
  for (let i = 0; i < 5; i++) assert.equal(await go(1, 1), 400);
  assert.equal(await go(1, 1), 429); db.exec('DELETE FROM sites WHERE id = 1'); add(9, 1); assert.equal(await go(1, 9), 429, '登録し直しても回数は戻らない');
  for (let i = 0; i < 5; i++) assert.equal(await go(2, 2), 400, 'ほかの利用者の確認は妨げない');
  assert.equal(await go(3, 3), 429, '全員の合計でも抑える');
  assert.equal(hits.length, 10); assert.deepEqual([...new Set(hits)], ['siteguard.dev/.well-known/siteguard-verify.txt'], '確認用ファイル以外にはアクセスしない');
});

test('どの1分間でも、新しい接続の数が上限を超えない', async (t) => {
  const at = [], port = await listen(t, (q, r) => { at.push(performance.now()); r.end('ok'); });
  const net = createNet({ allowPrivate: true, resolve: async () => ['127.0.0.1'], ports: { http: port, https: 1 }, perMinute: 4, windowMs: 300 });
  await Promise.all(Array.from({ length: 14 }, () => net.request('http://siteguard.dev/')));
  assert.equal(at.length, 14); at.sort((a, b) => a - b);
  assert.ok(at[13] - at[0] >= 850, '上限を超えた分は待つ');
  for (let i = 4; i < 14; i++) assert.ok(at[i] - at[i - 4] > 250, `${i}件目`);
});

test('SiteGuard自身の所有確認ファイルを公開し、ほかの隠しファイルは公開しない', async (t) => {
  const srv = http.createServer(), port = await new Promise((ok) => srv.listen(0, '127.0.0.1', () => ok(srv.address().port))), base = `http://127.0.0.1:${port}`;
  t.after(() => { srv.closeAllConnections(); srv.close(); }); srv.on('request', createApp({ db: openDb(':memory:'), publicUrl: base }));
  const r = await fetch(`${base}/.well-known/siteguard-verify.txt`); assert.equal(r.status, 200); assert.match((await r.text()).trim(), /^siteguard-verify=[\w-]{32}$/);
  for (const p of ['/.env', '/.git/HEAD', '/.well-known/../../.env.example', '/.well-known/%2e%2e/%2e%2e/.env.example', '/.well-known/']) assert.equal((await fetch(base + p)).status, 404, p);
});
