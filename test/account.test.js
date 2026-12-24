import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { once } from 'node:events';
import { openDb } from '../src/db.js';
import { createApp } from '../src/app.js';
import { createOidc, verifyIdToken } from '../src/oidc.js';
import { parseAdmins, adminStatus } from '../src/plans.js';
import { hashPassword, createSession } from '../src/auth.js';

const listen = async (s) => { s.listen(0, '127.0.0.1'); await once(s, 'listening'); return s.address().port; };
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-')); test.after(() => fs.rmSync(dir, { recursive: true }));
execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${dir}/k`, '-out', `${dir}/c`, '-days', '5', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'], { stdio: 'ignore' });
const cert = { key: fs.readFileSync(`${dir}/k`), cert: fs.readFileSync(`${dir}/c`) };
const newKey = (kid) => { const k = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); return { ...k, kid, jwk: { ...k.publicKey.export({ format: 'jwk' }), kid, alg: 'ES256' } }; };
const e64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const sign = (k, claims, alg = 'ES256') => { const b = `${e64({ alg, kid: k.kid })}.${e64(claims)}`; return `${b}.${crypto.sign('sha256', Buffer.from(b), { key: k.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`; };

async function setup(t, { inviteCode = 'himitsu', db = openDb(':memory:'), viaProxy = false, admins } = {}) {
  const idp = { key: newKey('k1'), user: { sub: 'u1', email: 'A@vocalink.dev', email_verified: true }, extra: {}, codes: new Map(), connects: [] };
  const issuerServer = https.createServer(cert, (q, r) => {
    const send = (c, o) => { r.writeHead(c, { 'content-type': 'application/json' }); r.end(JSON.stringify(o)); };
    if (q.url === '/auth/v1/.well-known/jwks.json') return send(200, { keys: [idp.key.jwk] });
    let b = ''; q.on('data', (c) => { b += c; }); q.on('end', () => {
      const p = new URLSearchParams(b), a = idp.codes.get(p.get('code')); idp.codes.delete(p.get('code'));
      if (q.headers.authorization !== `Basic ${Buffer.from('cid:sec').toString('base64')}` || !a || a.redirect_uri !== p.get('redirect_uri') || a.code_challenge !== crypto.createHash('sha256').update(p.get('code_verifier')).digest('base64url')) return send(400, { error: 'invalid_grant' });
      const now = Math.floor(Date.now() / 1000);
      send(200, { id_token: sign(idp.key, { iss: issuer, aud: 'cid', iat: now, exp: now + 600, nonce: a.nonce, ...idp.user, ...idp.extra }) });
    });
  });
  const issuer = `https://localhost:${await listen(issuerServer)}/auth/v1`;
  const proxy = http.createServer(); proxy.on('connect', (q, s) => { idp.connects.push(q.url); const [h, p] = q.url.split(':'); const u = net.connect(p, h, () => { s.write('HTTP/1.1 200 OK\r\n\r\n'); s.pipe(u).pipe(s); }); u.on('error', () => s.destroy()); s.on('error', () => u.destroy()); });
  const pp = await listen(proxy), srv = http.createServer(), base = `http://127.0.0.1:${await listen(srv)}`;
  const oidc = createOidc({ clientId: 'cid', clientSecret: 'sec', issuer, redirectUri: `${base}/auth/callback`, ca: cert.cert, proxy: viaProxy ? `http://127.0.0.1:${pp}` : null });
  srv.on('request', createApp({ db, publicUrl: base, oidc, inviteCode, admins }));
  t.after(() => { for (const s of [srv, issuerServer, proxy]) { s.closeAllConnections(); s.close(); } });
  const client = () => {
    const jar = new Map();
    const go = async (p, body) => {
      const r = await fetch(p.startsWith('http') ? p : base + p, { redirect: 'manual', method: body ? 'POST' : 'GET', headers: { cookie: [...jar].map((x) => x.join('=')).join('; '), ...(body ? { origin: base } : {}) }, body: body && new URLSearchParams(body) });
      for (const c of r.headers.getSetCookie()) { const [k, x] = c.split(';')[0].split('='); if (x) jar.set(k, x); else jar.delete(k); }
      return { status: r.status, loc: r.headers.get('location'), refresh: r.headers.get('refresh'), text: await r.text() };
    };
    // 利用者がVOCALINK ACCOUNTの画面で許可し、戻ってくる
    go.approve = (url) => { const q = Object.fromEntries(new URL(url).searchParams), code = crypto.randomUUID(); idp.codes.set(code, q); return `/auth/callback?${new URLSearchParams({ code, state: q.state })}`; };
    go.login = async () => go(go.approve((await go('/auth/start')).loc));
    go.register = async () => go(go.approve((await go('/register', { invite: inviteCode, agree: 'yes' })).refresh.slice(7)));
    return go;
  };
  return { idp, db, client, base };
}

test('VOCALINK ACCOUNTで登録、ログイン、退会ができる', async (t) => {
  const s = await setup(t, { viaProxy: true }), c = s.client();
  assert.match((await c('/login')).text, /VOCALINK ACCOUNTでログイン/);
  const first = await c.login(); assert.equal(first.status, 403); assert.match(first.text, /招待コードを入力/);
  assert.equal((await c('/register', { invite: 'x', agree: 'yes' })).status, 403);
  assert.equal((await c('/register', { invite: 'himitsu' })).status, 400);
  assert.equal(s.db.prepare('SELECT COUNT(*) n FROM users').get().n, 0);
  assert.equal((await c.register()).loc, '/sites'); assert.equal((await c('/sites')).status, 200);
  assert.ok(s.idp.connects.length && s.idp.connects.every((x) => x.startsWith('localhost:')));
  await c('/logout', { x: 1 }); assert.equal((await c('/sites')).loc, '/login');
  // 2回目以降は招待コード不要。鍵の更新とメールアドレスの変更にも追従する
  s.idp.key = newKey('k2'); s.idp.user.email = 'new@vocalink.dev';
  assert.equal((await c.login()).loc, '/sites');
  assert.match((await c('/account')).text, /new@vocalink\.dev/);
  await c('/sites', { host: 'shop.siteguard.dev' });
  assert.equal((await c('/account/delete', { email: 'wrong@vocalink.dev' })).status, 400);
  assert.equal(s.db.prepare('SELECT COUNT(*) n FROM sites').get().n, 1);
  assert.match((await c('/account/delete', { email: 'new@vocalink.dev' })).text, /退会しました/);
  for (const x of ['users', 'sites', 'sessions', 'scan_usage']) assert.equal(s.db.prepare(`SELECT COUNT(*) n FROM ${x}`).get().n, 0, x);
  assert.equal((await c('/sites')).loc, '/login');
  // パスワードでのログインは使えない
  assert.equal((await c('/login', { email: 'a', password: '' })).status, 404);
});
test('不正なログインの戻りを拒否する', async (t) => {
  const s = await setup(t), a = s.client(), b = s.client();
  const back = a.approve((await a('/auth/start')).loc);
  assert.equal((await b(back)).status, 400, '別のブラウザーでは完了できない');
  await a.register(); const used = a.approve((await a('/auth/start')).loc);
  assert.equal((await a(used)).status, 303); assert.equal((await a(used)).status, 400, '使い回しできない');
  const d = await a('/auth/start'), st = new URL(d.loc).searchParams.get('state');
  assert.match((await a(`/auth/callback?error=access_denied&state=${st}`)).text, /キャンセル/);
  for (const extra of [{ nonce: 'x' }, { aud: 'other' }, { iss: 'https://evil.dev' }, { exp: 1 }]) { s.idp.extra = extra; assert.equal((await a.login()).status, 502, JSON.stringify(extra)); }
  s.idp.extra = { email_verified: false }; assert.equal((await a.login()).status, 403);
  const k = newKey('k'), other = newKey('k'), ok = { issuer: 'i', clientId: 'c', nonce: 'n' }, claims = { iss: 'i', aud: 'c', nonce: 'n', sub: 's', exp: Date.now() / 1000 + 60, iat: Date.now() / 1000 };
  assert.equal(verifyIdToken(sign(k, claims), [k.jwk], ok).sub, 's');
  assert.throws(() => verifyIdToken(sign(other, claims), [k.jwk], ok), /署名が不正/);
  for (const alg of ['none', 'HS256']) assert.throws(() => verifyIdToken(sign(k, claims, alg), [k.jwk], ok), /対応していない/);
});
test('以前の版のデータベースと登録を引き継ぐ', async (t) => {
  const f = path.join(dir, 'old.db'), old = new DatabaseSync(f);
  old.exec('CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, password TEXT NOT NULL, created_at INTEGER NOT NULL)');
  old.prepare('INSERT INTO users VALUES (1,?,?,1)').run('a@vocalink.dev', await hashPassword('correct horse battery')); old.close();
  openDb(f).close(); const db = openDb(f);
  db.prepare("INSERT INTO sites (user_id, host, token, created_at) VALUES (1,'shop.siteguard.dev','t',1)").run();
  const stale = createSession(db, 1), s = await setup(t, { db }), c = s.client();
  assert.equal((await c.login()).loc, '/sites', '登録済みなら招待コードは不要');
  assert.match((await c('/sites')).text, /shop\.siteguard\.dev/);
  assert.equal((await fetch(`${s.base}/sites`, { redirect: 'manual', headers: { cookie: `sg=${stale}` } })).status, 303, '古いログインは切れる');
  // 同じメールアドレスでも、別のVOCALINK ACCOUNTには引き継がない
  s.idp.user.sub = 'u2'; assert.equal((await s.client().login()).status, 409);
});
test('連携を設定していない場合も、パスワード確認のうえ退会できる', async (t) => {
  const db = openDb(':memory:'), srv = http.createServer(), base = `http://127.0.0.1:${await listen(srv)}`; t.after(() => { srv.closeAllConnections(); srv.close(); });
  srv.on('request', createApp({ db, publicUrl: base }));
  db.prepare('INSERT INTO users (id,email,password,created_at) VALUES (1,?,?,1)').run('a@siteguard.dev', await hashPassword('correct horse battery'));
  const cookie = `sg=${createSession(db, 1)}`, del = async (password) => (await fetch(`${base}/account/delete`, { method: 'POST', headers: { cookie, origin: base }, body: new URLSearchParams({ email: 'a@siteguard.dev', password }) })).status;
  assert.equal(await del('wrong'), 403); assert.equal(await del('correct horse battery'), 200);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM users').get().n, 0);
});
test('プランごとの上限と、管理者だけのプラン切り替え', async (t) => {
  const s = await setup(t, { admins: parseAdmins('Boss@vocalink.dev') }), c = s.client(), boss = s.client();
  await c.register(); s.idp.user = { sub: 'boss', email: 'boss@vocalink.dev', email_verified: true }; await boss.register();
  // 以前の版からの利用者も含め、最初は無料プラン
  const { loc } = await c('/sites', { host: 'a.siteguard.dev' });
  assert.match((await c('/sites', { host: 'b.siteguard.dev' })).text, /無料プランで登録できるサイトは1件まで/);
  s.db.prepare('UPDATE sites SET verified_at = 1').run();
  for (let i = 0; i < 3; i++) s.db.prepare('INSERT INTO scan_usage VALUES (1, ?)').run(Date.now());
  assert.match((await c(`${loc}/scans`, { x: 1 })).text, /24時間に3回まで/);
  for (let i = 1; i <= 7; i++) s.db.prepare("INSERT INTO scans (id,site_id,status,score,grade,findings,created_at) VALUES (?,1,'done',100,'A','[]',?)").run(i, Date.now() - (i === 1 ? 400 * 864e5 : 0));
  const shown = async () => (await c(loc)).text.match(/scans\/\d+/g).length;
  assert.equal(await shown(), 5); assert.equal((await c(`${loc}/scans/2`)).status, 403); assert.equal((await c(`${loc}/scans/3`)).status, 200);
  // 管理者以外には管理画面が存在しない
  assert.equal((await c('/admin')).status, 404); assert.equal((await c('/admin/users/1/plan', { plan: 'paid' })).status, 404); assert.equal((await s.client()('/admin')).status, 404);
  assert.doesNotMatch((await c('/sites')).text, /\/admin/);
  assert.match((await boss('/admin')).text, /a@vocalink\.dev/);
  assert.equal((await boss('/admin/users/1/plan', { plan: 'constructor' })).status, 400);
  assert.equal((await boss('/admin/users/1/plan', { plan: 'paid' })).status, 303);
  assert.match((await c('/account')).text, /有料プラン/);
  assert.equal((await c('/sites', { host: 'b.siteguard.dev' })).status, 303);
  assert.equal(await shown(), 6, '1年より前の結果は出ない'); assert.equal((await c(`${loc}/scans/2`)).status, 200);
  // 無料に戻しても、データは消えない
  await boss('/admin/users/1/plan', { plan: 'free' });
  assert.equal(await shown(), 5); assert.equal(s.db.prepare('SELECT COUNT(*) n FROM sites').get().n, 2); assert.equal(s.db.prepare('SELECT COUNT(*) n FROM scans').get().n, 7);
});
test('メールアドレスを確認できないログインでは、管理者になれない', async (t) => {
  const db = openDb(':memory:'), srv = http.createServer(), base = `http://127.0.0.1:${await listen(srv)}`; t.after(() => { srv.closeAllConnections(); srv.close(); });
  srv.on('request', createApp({ db, publicUrl: base, admins: parseAdmins('boss@vocalink.dev') }));
  db.prepare("INSERT INTO users (id,email,password,created_at) VALUES (1,'boss@vocalink.dev','x',1)").run();
  assert.equal((await fetch(`${base}/admin`, { headers: { cookie: `sg=${createSession(db, 1)}` } })).status, 404);
});
test('管理者の設定の書き方の違いを吸収し、間違いをログで説明する', () => {
  for (const x of ['A@vocalink.dev', '「a@vocalink.dev」', '<a@vocalink.dev>', 'ａ＠vocalink.dev', ' a@vocalink.dev、b@vocalink.dev']) assert.ok(parseAdmins(x).has('a@vocalink.dev'), x);
  assert.equal(parseAdmins('').size, 0); assert.equal(parseAdmins(undefined).size, 0);
  const db = openDb(':memory:'), a = parseAdmins('a@vocalink.dev');
  assert.match(adminStatus(db, new Set(), {}), /設定されていない/); assert.match(adminStatus(db, a, null), /連携が設定/); assert.match(adminStatus(db, a, {}), /利用者がいません/);
  db.prepare("INSERT INTO users (email,password,created_at,vocalink_id) VALUES ('a@vocalink.dev','',1,'v')").run();
  assert.match(adminStatus(db, a, {}), /1人/); assert.doesNotMatch(adminStatus(db, a, {}), /@/);
});
