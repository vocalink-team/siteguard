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
import { openDb, forgetEmails } from '../src/db.js';
import { createApp } from '../src/app.js';
import { createOidc, verifyIdToken } from '../src/oidc.js';
import { EFFECTIVE } from '../src/legal.js';
import { parseList, adminStatus } from '../src/plans.js';
import { hashPassword, createSession } from '../src/auth.js';

const listen = async (s) => { s.listen(0, '127.0.0.1'); await once(s, 'listening'); return s.address().port; };
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-')); test.after(() => fs.rmSync(dir, { recursive: true }));
execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${dir}/k`, '-out', `${dir}/c`, '-days', '5', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'], { stdio: 'ignore' });
const cert = { key: fs.readFileSync(`${dir}/k`), cert: fs.readFileSync(`${dir}/c`) };
const newKey = (kid) => { const k = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); return { ...k, kid, jwk: { ...k.publicKey.export({ format: 'jwk' }), kid, alg: 'ES256' } }; };
const e64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const sign = (k, claims, alg = 'ES256') => { const b = `${e64({ alg, kid: k.kid })}.${e64(claims)}`; return `${b}.${crypto.sign('sha256', Buffer.from(b), { key: k.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`; };

async function setup(t, { inviteCode = 'himitsu', open, db = openDb(':memory:'), viaProxy = false, admins } = {}) {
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
  srv.on('request', createApp({ db, publicUrl: base, oidc, inviteCode, open, admins }));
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
  // 2回目以降は招待コード不要。鍵の更新にも追従する
  s.idp.key = newKey('k2');
  assert.equal((await c.login()).loc, '/sites');
  // 連携先が送ってきたとしても、メールアドレスは表示も保存もしない
  assert.doesNotMatch((await c('/account')).text, /@vocalink/i); assert.match((await c('/account')).text, /<dd class="host">u1</);
  assert.doesNotMatch(JSON.stringify(s.db.prepare('SELECT * FROM users').all()), /@/);
  assert.equal(new URL((await s.client()('/auth/start')).loc).searchParams.get('scope'), 'openid');
  await c('/sites', { host: 'shop.siteguard.dev' });
  assert.equal((await c('/account/delete', { confirm: 'x' })).status, 400);
  assert.equal(s.db.prepare('SELECT COUNT(*) n FROM sites').get().n, 1);
  assert.match((await c('/account/delete', { confirm: '退会' })).text, /退会しました/);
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
  const k = newKey('k'), other = newKey('k'), ok = { issuer: 'i', clientId: 'c', nonce: 'n' }, claims = { iss: 'i', aud: 'c', nonce: 'n', sub: 's', exp: Date.now() / 1000 + 60, iat: Date.now() / 1000 };
  assert.equal(verifyIdToken(sign(k, claims), [k.jwk], ok).sub, 's');
  assert.throws(() => verifyIdToken(sign(other, claims), [k.jwk], ok), /署名が不正/);
  for (const alg of ['none', 'HS256']) assert.throws(() => verifyIdToken(sign(k, claims, alg), [k.jwk], ok), /対応していない/);
});
test('以前の版で保存したメールアドレスを、ファイルからも消す', async (t) => {
  const f = path.join(dir, 'old.db'), old = new DatabaseSync(f);
  old.exec('CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, password TEXT NOT NULL, created_at INTEGER NOT NULL, vocalink_id TEXT)');
  for (const [i, m] of ['boss', 'taro'].entries()) old.prepare('INSERT INTO users VALUES (?,?,?,1,?)').run(i + 1, `${m}@vocalink.dev`, '', `u${i + 1}`);
  old.close();
  const db = openDb(f); db.prepare("INSERT INTO sites (user_id, host, token, created_at) VALUES (1,'shop.siteguard.dev','t',1)").run();
  assert.equal(forgetEmails(db, parseList('Boss@vocalink.dev')), 2);
  assert.equal(forgetEmails(db, new Set()), 0, '2回目は何もしない');
  for (const x of ['', '-wal']) if (fs.existsSync(f + x)) assert.ok(!fs.readFileSync(f + x).includes('@vocalink.dev'), `old.db${x}`);
  // サイトと管理者の権限は引き継ぐ
  const s = await setup(t, { db }), c = s.client(), d = s.client();
  assert.equal((await c.login()).loc, '/sites'); assert.match((await c('/sites')).text, /shop\.siteguard\.dev/); assert.equal((await c('/admin')).status, 200);
  s.idp.user = { sub: 'u2' }; await d.login(); assert.equal((await d('/admin')).status, 404);
});
test('連携を設定していない場合も、パスワード確認のうえ退会できる', async (t) => {
  const db = openDb(':memory:'), srv = http.createServer(), base = `http://127.0.0.1:${await listen(srv)}`; t.after(() => { srv.closeAllConnections(); srv.close(); });
  srv.on('request', createApp({ db, publicUrl: base }));
  db.prepare('INSERT INTO users (id,email,password,created_at) VALUES (1,?,?,1)').run('a@siteguard.dev', await hashPassword('correct horse battery'));
  const cookie = `sg=${createSession(db, 1)}`, del = async (password) => (await fetch(`${base}/account/delete`, { method: 'POST', headers: { cookie, origin: base }, body: new URLSearchParams({ confirm: '退会', password }) })).status;
  assert.equal(await del('wrong'), 403); assert.equal(await del('correct horse battery'), 200);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM users').get().n, 0);
});
test('プランごとの上限と、管理者だけのプラン切り替え', async (t) => {
  const s = await setup(t, { admins: parseList('BOSS') }), c = s.client(), boss = s.client();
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
  assert.match((await boss('/admin')).text, /href="\/admin\/users\/1">u1</);
  assert.equal((await boss('/admin/users/1/plan', { plan: 'constructor' })).status, 400);
  assert.equal((await boss('/admin/users/1/plan', { plan: 'paid' })).status, 303);
  assert.match((await c('/account')).text, /有料プラン/);
  assert.equal((await c('/sites', { host: 'b.siteguard.dev' })).status, 303);
  assert.equal(await shown(), 6, '1年より前の結果は出ない'); assert.equal((await c(`${loc}/scans/2`)).status, 200);
  // 無料に戻しても、データは消えない
  await boss('/admin/users/1/plan', { plan: 'free' });
  assert.equal(await shown(), 5); assert.equal(s.db.prepare('SELECT COUNT(*) n FROM sites').get().n, 2); assert.equal(s.db.prepare('SELECT COUNT(*) n FROM scans').get().n, 7);
});
test('本人を確認できないログインでは、管理者になれない', async (t) => {
  const db = openDb(':memory:'), srv = http.createServer(), base = `http://127.0.0.1:${await listen(srv)}`; t.after(() => { srv.closeAllConnections(); srv.close(); });
  srv.on('request', createApp({ db, publicUrl: base, admins: parseList('boss@vocalink.dev') }));
  db.prepare("INSERT INTO users (id,email,password,created_at,admin) VALUES (1,'boss@vocalink.dev','x',1,1)").run();
  assert.equal((await fetch(`${base}/admin`, { headers: { cookie: `sg=${createSession(db, 1)}` } })).status, 404);
});
test('管理者の設定の書き方の違いを吸収し、状態をログで説明する', () => {
  for (const x of ['ABC-1', '「abc-1」', '<abc-1>', 'ａｂｃ-1', ' abc-1、abc-2']) assert.ok(parseList(x).has('abc-1'), x);
  assert.equal(parseList('').size, 0); assert.equal(parseList(undefined).size, 0);
  const db = openDb(':memory:'), a = parseList('abc-1');
  assert.match(adminStatus(db, a, null), /連携が設定/); assert.match(adminStatus(db, a, {}), /まだいません/);
  db.prepare("INSERT INTO users (email,password,created_at,vocalink_id) VALUES ('vocalink:abc-1','',1,'abc-1')").run();
  assert.match(adminStatus(db, a, {}), /1人/);
});
test('管理者は利用者を検索、停止、削除できる', async (t) => {
  const s = await setup(t, { admins: parseList('boss') }), c = s.client(), boss = s.client(), n = (x) => s.db.prepare(`SELECT COUNT(*) n FROM ${x}`).get().n;
  await c.register(); await c('/sites', { host: 'shop.siteguard.dev' });
  s.db.prepare("INSERT INTO scans (site_id,status,score,grade,findings,created_at) VALUES (1,'done',10,'F',?,?)").run(JSON.stringify([{ severity: 'high', title: 'ひみつの弱点' }]), Date.now());
  s.db.prepare("INSERT INTO scans (site_id,status,error,created_at) VALUES (1,'failed','接続できませんでした',?)").run(Date.now());
  s.idp.user = { sub: 'boss' }; await boss.register();
  // 管理者以外は、どの操作も存在しない扱い
  for (const p of ['plan', 'memo', 'suspend', 'delete']) assert.equal((await c(`/admin/users/2/${p}`, { suspended: 1, confirm: '削除' })).status, 404, p);
  assert.equal((await c('/admin/users/1')).status, 404);
  const top = await boss('/admin'); assert.match(top.text, /接続できませんでした/); assert.match(top.text, /失敗 1回/);
  const one = await boss('/admin/users/1'); assert.match(one.text, /shop\.siteguard\.dev/);
  assert.doesNotMatch(top.text + one.text, /ひみつの弱点/, '診断結果は管理者にも見せない');
  await boss('/admin/users/1/memo', { memo: '<b>テスト店</b>' });
  assert.match((await boss('/admin?q=%E3%83%86%E3%82%B9%E3%83%88')).text, /&#60;b&#62;テスト店/); assert.match((await boss('/admin?q=%25')).text, /一致する利用者はいません/);
  assert.equal((await boss('/admin/users/99')).status, 404);
  // 停止するとすぐに使えなくなり、再開するとデータが残っている
  await boss('/admin/users/1/suspend', { suspended: 1 }); assert.equal((await c('/sites')).loc, '/login');
  s.idp.user = { sub: 'u1' }; const no = await c.login(); assert.equal(no.status, 403); assert.match(no.text, /利用を停止/); assert.equal((await c('/sites')).loc, '/login');
  await boss('/admin/users/1/suspend', { suspended: 0 }); await c.login(); assert.match((await c('/sites')).text, /shop/);
  assert.equal((await boss('/admin/users/1/delete', { confirm: 'x' })).status, 400); assert.equal(n('users'), 2);
  assert.equal((await boss('/admin/users/1/delete', { confirm: '削除' })).loc, '/admin');
  assert.equal((await c('/sites')).loc, '/login'); assert.deepEqual([n('users'), n('sites'), n('scans')], [1, 0, 0]);
  // 自分を締め出せない
  for (const p of ['suspend', 'delete']) assert.equal((await boss(`/admin/users/2/${p}`, { suspended: 1, confirm: '削除' })).status, 403);
  assert.equal((await boss('/admin')).status, 200);
});
test('規約の下書きは管理者だけに見える', async (t) => {
  const s = await setup(t, { admins: parseList('boss') }), c = s.client(), boss = s.client();
  await c.register(); s.idp.user = { sub: 'boss' }; await boss.register();
  for (const p of ['/terms', '/privacy']) {
    const r = await boss(p); assert.equal(r.status, 200);
    if (EFFECTIVE) { assert.equal((await s.client()(p)).status, 200); assert.doesNotMatch(r.text, /要確認|下書き/, '未確認の箇所を残したまま公開しない'); }
    else { assert.match(r.text, /下書き/); assert.equal((await c(p)).status, 404); assert.equal((await s.client()(p)).status, 404); }
  }
});

test('管理者が作った招待コードで、決めた人数だけ登録できる', async (t) => {
  const s = await setup(t, { admins: parseList('boss') }), boss = s.client();
  s.idp.user = { sub: 'boss' }; await boss.register();
  const make = async (o = {}) => /SG-[2-9A-Z]{4}-[2-9A-Z]{4}-[2-9A-Z]{4}/.exec((await boss('/admin/invites', { uses: '1', days: '7', memo: '<b>友人</b>', ...o })).text)[0];
  const start = async (sub, invite) => { const c = s.client(), r = await c('/register', { invite, agree: 'yes' }); return { status: r.status, finish: () => { s.idp.user = { sub }; return c(c.approve(r.refresh.slice(7))); } }; };
  const users = () => s.db.prepare('SELECT COUNT(*) n FROM users').get().n;
  const code = await make();
  assert.ok(!JSON.stringify(s.db.prepare('SELECT * FROM invites').all()).includes(code), 'コードそのものは保存しない');
  const list = (await boss('/admin/invites')).text; assert.ok(!list.includes(code)); assert.match(list, /&lt;b&gt;|&#60;b&#62;/); assert.doesNotMatch(list, /<b>友人/);
  // 1人用のコードで2人が同時に手続きを始めても、登録できるのは1人だけ。小文字や全角でも通る
  const a = await start('m1', code.toLowerCase().replaceAll('-', ' ')), b = await start('m2', code.replace('SG', 'ＳＧ'));
  assert.equal((await a.finish()).loc, '/sites'); const late = await b.finish(); assert.equal(late.status, 403); assert.match(late.text, /すでに使われています/); assert.equal(users(), 2);
  assert.equal((await start('m2', code)).status, 403);
  // 登録済みの人が使っても減らない
  const three = await make({ uses: '3' }); assert.equal((await (await start('m1', three)).finish()).loc, '/sites'); assert.equal(s.db.prepare('SELECT used FROM invites ORDER BY id DESC').get().used, 0);
  // 手続きの途中で止めたコードや、期限切れのコードでは登録できない
  const d = await start('m3', three), id = s.db.prepare('SELECT MAX(id) id FROM invites').get().id;
  await boss(`/admin/invites/${id}/stop`, { x: 1 }); assert.equal((await d.finish()).status, 403);
  const old = await make(); s.db.exec('UPDATE invites SET expires_at = 1'); assert.equal((await start('m3', old)).status, 403); assert.equal(users(), 2);
  for (const o of [{ uses: '2' }, { uses: '-1' }, { days: '9999' }, { days: '' }]) assert.equal((await boss('/admin/invites', { uses: '1', days: '7', ...o })).status, 400);
  // 管理者以外には使えない
  s.idp.user = { sub: 'm1' }; const m = s.client(); await m.login();
  assert.equal((await m('/admin/invites')).status, 404); assert.equal((await m('/admin/invites', { uses: '1', days: '7' })).status, 404); assert.equal((await m('/admin/invites/1/stop', { x: 1 })).status, 404);
});
test('共通の招待コードがなくても、誰でも登録できる状態にはならない', async (t) => {
  const s = await setup(t, { inviteCode: '', open: false }), c = s.client();
  assert.match((await c('/register')).text, /name="invite"/);
  for (const x of [{}, { invite: '' }, { invite: 'x' }]) assert.equal((await c('/register', { agree: 'yes', ...x })).status, 403);
});
