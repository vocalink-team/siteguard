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
import { openDb } from '../src/db.js';
import { createApp } from '../src/app.js';
import { createNet } from '../src/net.js';
import { createSession } from '../src/auth.js';
import { nextScanAt } from '../src/plans.js';
import { createDiscord, parseWebhook, describeScan } from '../src/discord.js';

const DAY = 864e5, HOOK = `https://discord.com/api/webhooks/123456789012345678/${'a'.repeat(68)}`;
const listen = async (s) => { s.listen(0, '127.0.0.1'); await once(s, 'listening'); return s.address().port; };
const until = async (f) => { for (let i = 0; i < 200; i++) { if (f()) return; await new Promise((r) => setTimeout(r, 25)); } throw new Error('timeout'); };

async function start(t) {
  const s = { sent: [], reply: { ok: true }, token: 'siteguard-verify=t', env: false };
  const target = http.createServer((q, r) => {
    if (q.url === '/.well-known/siteguard-verify.txt') return r.end(s.token);
    if (q.url === '/.env' && s.env) return r.end('DB_PASSWORD=topsecret\n');
    r.statusCode = q.url === '/' ? 200 : 404; r.end('ok');
  });
  const outbound = createNet({ allowPrivate: true, resolve: async () => ['127.0.0.1'], resolveTxt: async () => { throw Object.assign(new Error(), { code: 'ENODATA' }); }, ports: { http: await listen(target), https: 1 }, timeout: 3000 });
  s.db = openDb(':memory:'); const srv = http.createServer(), base = `http://127.0.0.1:${await listen(srv)}`;
  const app = createApp({ db: s.db, publicUrl: base, net: outbound, notify: async (url, text) => { s.sent.push([url, text]); return s.reply; } });
  srv.on('request', app); t.after(() => { for (const x of [srv, target]) { x.closeAllConnections(); x.close(); } });
  s.db.prepare("INSERT INTO users (id,email,password,created_at,plan) VALUES (1,'a','',1,'paid')").run();
  s.db.prepare("INSERT INTO sites (id,user_id,host,token,verified_at,created_at) VALUES (1,1,'shop.siteguard.dev',?,1,1)").run(s.token);
  const cookie = `sg=${createSession(s.db, 1)}`;
  s.go = async (p, body) => { const r = await fetch(base + p, { redirect: 'manual', method: body ? 'POST' : 'GET', headers: { cookie, ...(body ? { origin: base } : {}) }, body: body && new URLSearchParams(body) }); return { status: r.status, text: await r.text() }; };
  s.last = () => s.db.prepare('SELECT * FROM scans ORDER BY id DESC LIMIT 1').get();
  s.due = async (now) => { const n = app.locals.runDue(now); await until(() => !['queued', 'running'].includes(s.last()?.status)); await new Promise((r) => setTimeout(r, 30)); return n; };
  s.age = (d) => s.db.prepare('UPDATE scans SET created_at = ?').run(Date.now() - d * DAY);
  return s;
}

test('有料プランの確認済みサイトだけを、選んだ間隔で診断する', async (t) => {
  const s = await start(t), set = (sql) => s.db.exec(sql);
  for (const [off, on] of [["UPDATE users SET plan='free'", "UPDATE users SET plan='paid'"], ['UPDATE users SET suspended=1', 'UPDATE users SET suspended=0'], ['UPDATE sites SET verified_at=NULL', 'UPDATE sites SET verified_at=1'], ["UPDATE sites SET schedule='off'", "UPDATE sites SET schedule='weekly'"]]) { set(off); assert.equal(await (async () => { try { return await s.due(); } catch { return 0; } })(), 0, off); set(on); }
}, { timeout: 60e3 });

test('最後の診断から数え、回数の上限には含めない', async (t) => {
  const s = await start(t);
  assert.equal(await s.due(), 1); assert.equal(s.last().auto, 1); assert.equal(s.last().status, 'done');
  assert.equal(s.db.prepare('SELECT COUNT(*) n FROM scan_usage').get().n, 0);
  assert.equal(await s.due(), 0); s.age(6.9); assert.equal(await s.due(), 0); s.age(7.1); assert.equal(await s.due(), 1);
  assert.equal((await s.go('/sites/1/schedule', { schedule: 'constructor' })).status, 400);
  assert.equal((await s.go('/sites/1/schedule', { schedule: 'daily' })).status, 303);
  s.age(1.1); assert.equal(await s.due(), 1);
  s.db.exec("UPDATE sites SET schedule='weekly'; UPDATE scans SET status='failed', error='x'"); s.age(1.1); assert.equal(await s.due(), 1, '失敗したら翌日にやり直す');
  assert.match((await s.go('/sites/1')).text, /自動、/);
  s.db.exec("UPDATE users SET plan='free'"); assert.equal((await s.go('/sites/1/schedule', { schedule: 'daily' })).status, 403);
  assert.match((await s.go('/sites/1')).text, /有料プランで使えます/);
});

test('悪くなったときだけ通知し、弱点の名前や秘密は書かない', async (t) => {
  const s = await start(t);
  assert.equal((await s.go('/account/webhook', { webhook: 'https://evil.dev/api/webhooks/1/x' })).status, 400); assert.equal(s.sent.length, 0);
  s.reply = { ok: false, gone: true }; assert.equal((await s.go('/account/webhook', { webhook: HOOK })).status, 502); assert.equal(s.db.prepare('SELECT webhook FROM users').get().webhook, null);
  s.reply = { ok: true }; assert.equal((await s.go('/account/webhook', { webhook: HOOK })).status, 303);
  const page = (await s.go('/account')).text; assert.match(page, /登録済み/); assert.ok(!page.includes('a'.repeat(68)), 'URL全体は表示しない');
  s.sent.length = 0;
  await s.due(); assert.equal(s.sent.length, 1, '初回に問題があれば知らせる');
  s.age(8); await s.due(); assert.equal(s.sent.length, 1, '変わらなければ送らない');
  s.env = true; s.age(8); await s.due(); assert.equal(s.sent.length, 2);
  assert.equal(s.sent[1][0], HOOK); assert.match(s.sent[1][1], /緊急 1件/); assert.match(s.sent[1][1], /→/); assert.doesNotMatch(s.sent[1][1], /topsecret|環境設定|\.env/);
  // 手動の診断では送らない
  s.env = false; await s.go('/sites/1/scans', { x: 1 }); await until(() => s.last().status === 'done'); assert.equal(s.sent.length, 2);
  // Webhookが消されていたら登録を外して知らせる。所有確認の失敗も通知する
  s.token = 'gone'; s.reply = { ok: false, gone: true }; s.age(8); await s.due();
  assert.match(s.sent[2][1], /失敗しました/); assert.equal(s.db.prepare('SELECT webhook FROM users').get().webhook, null); assert.match((await s.go('/account')).text, /登録を外しました/);
  assert.equal(describeScan({ host: 'a', url: 'u', scan: { status: 'failed', error: 'x', auto: 1 }, last: { status: 'failed' } }), null, '失敗が続いても毎回は送らない');
});

test('「診断のたびに」を選ぶと、手動の診断や変化がないときも通知する', async (t) => {
  const s = await start(t), manual = async () => { const n = s.last()?.id; await s.go('/sites/1/scans', { x: 1 }); await until(() => s.last().id !== n && ['done', 'failed'].includes(s.last().status)); await new Promise((r) => setTimeout(r, 40)); };
  s.db.prepare('UPDATE users SET webhook = ?').run(HOOK); s.env = true;
  assert.equal((await s.go('/account/settings', { notify: 'constructor' })).status, 400); assert.equal((await s.go('/account/settings', { notify: 'always' })).status, 303);
  await manual(); assert.equal(s.sent.length, 1); assert.match(s.sent[0][1], /の診断で、新しい問題/); assert.doesNotMatch(s.sent[0][1], /topsecret|環境設定|\.env/);
  await manual(); assert.equal(s.sent.length, 2); assert.match(s.sent[1][1], /新しい問題はありません/); assert.match(s.sent[1][1], /合計: 緊急 1件/);
  s.age(8); await s.due(); assert.equal(s.sent.length, 3); assert.match(s.sent[2][1], /定期診断が終わりました/);
  s.db.exec("UPDATE users SET plan='free'"); await manual(); assert.equal(s.sent.length, 3, '無料プランでは送らない');
  s.db.exec("UPDATE users SET plan='paid'"); s.token = 'gone'; await manual(); assert.match(s.sent[3][1], /の診断に失敗しました/);
});

test('設定画面で、全サイトの間隔と通知をまとめて保存する', async (t) => {
  const s = await start(t), get = () => s.db.prepare('SELECT schedule FROM sites ORDER BY id').all().map((x) => x.schedule).join();
  s.db.exec("INSERT INTO users (id,email,password,created_at,plan) VALUES (2,'b','',1,'paid'); INSERT INTO sites (id,user_id,host,token,created_at) VALUES (2,1,'b.siteguard.dev','x',1),(3,2,'c.siteguard.dev','x',1)");
  s.db.prepare('UPDATE users SET webhook = ?').run(HOOK);
  const page = (await s.go('/account')).text; assert.match(page, /name="site_1"/); assert.match(page, /name="site_2"/); assert.doesNotMatch(page, /site_3|c\.siteguard/);
  assert.equal((await s.go('/account/settings', { site_1: 'daily', site_2: 'off', site_3: 'off', notify: 'always' })).status, 303);
  assert.equal(get(), 'daily,off,weekly', '他人のサイトは変えない'); assert.deepEqual(s.db.prepare('SELECT notify FROM users ORDER BY id').all().map((x) => x.notify), ['always', 'worse']);
  for (const bad of [{ site_1: 'off', site_2: 'x' }, { site_1: 'off', notify: 'toString' }]) assert.equal((await s.go('/account/settings', bad)).status, 400);
  assert.equal(get(), 'daily,off,weekly', '一部だけ保存しない');
  assert.match((await s.go('/account?saved=1')).text, /保存しました/);
  s.db.exec("UPDATE users SET plan='free'"); assert.equal((await s.go('/account/settings', { site_1: 'off' })).status, 403); assert.equal(get(), 'daily,off,weekly');
});

test('選んだ時刻(日本時間)に始める', async (t) => {
  const at = (x) => Date.parse(`${x}+09:00`), next = (schedule, last, hour, status = 'done') => nextScanAt({ schedule, verified_at: at('2026-12-01T10:00') }, last && { created_at: at(last), status }, hour);
  for (const [got, want, name] of [
    [next('daily', '2026-12-24T15:30', 9), '2026-12-25T09:00', '夕方に手動で診断しても、翌朝の時刻は変わらない'], [next('daily', '2026-12-25T09:01', 9), '2026-12-26T09:00', '始まりが遅れても、ずれていかない'],
    [next('daily', '2026-12-24T00:30', 0), '2026-12-25T00:00', '日付は日本時間で数える'], [next('daily', '2026-12-24T08:59', 23), '2026-12-25T23:00', '23時'], [next('weekly', '2026-12-24T15:30', 9), '2026-12-31T09:00', '毎週'],
    [next('weekly', '2026-12-24T09:00', 9, 'failed'), '2026-12-25T09:00', '失敗したら翌日'], [next('daily', '2026-12-24T15:30', null), '2026-12-25T15:30', '決めない'],
    [next('daily', null, 9), '2026-12-02T09:00', '初回は確認後の最初の時刻'], [next('daily', null, 11), '2026-12-01T11:00', '初回、同じ日']]) assert.equal(got, at(want), name);
  assert.equal(next('off', '2026-12-24T15:30', 9), null);
  const s = await start(t), hour = () => s.db.prepare('SELECT scan_hour h FROM users').get().h;
  assert.equal((await s.go('/account/settings', { hour: '9', site_1: 'daily' })).status, 303); assert.equal(hour(), 9);
  for (const x of ['24', '-1', '9.5', 'x', ' ']) { const r = await s.go('/account/settings', { hour: x }); assert.equal(hour(), 9, `${x} ${r.status}`); }
  s.db.prepare("INSERT INTO scans (site_id,status,findings,score,created_at) VALUES (1,'done','[]',100,?)").run(at('2026-12-24T15:30'));
  assert.equal(await s.due(at('2026-12-25T08:59')), 0); assert.equal(await s.due(at('2026-12-25T09:00')), 1); assert.equal(await s.due(at('2026-12-25T09:05')), 0);
  assert.equal((await s.go('/account/settings', { hour: 'any' })).status, 303); assert.equal(hour(), null);
});

test('Discordには検証済みの接続だけで送り、必要なら中継サーバーを使う', async (t) => {
  for (const x of ['http://discord.com/api/webhooks/123456789012345678/' + 'a'.repeat(68), HOOK.replace('discord.com', 'discord.com.evil.dev'), HOOK.replace('discord.com', 'x@evil.dev'), `${HOOK}?wait=true`, `${HOOK}/../x`]) assert.equal(parseWebhook(x), null, x);
  assert.equal(parseWebhook(` ${HOOK.replace('discord.com/api', 'ptb.discordapp.com/api/v10')}/ `), HOOK);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-')); t.after(() => fs.rmSync(dir, { recursive: true }));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${dir}/k`, '-out', `${dir}/c`, '-days', '5', '-subj', '/CN=discord.com', '-addext', 'subjectAltName=DNS:discord.com'], { stdio: 'ignore' });
  const cert = fs.readFileSync(`${dir}/c`), got = []; let status = 204;
  const d = https.createServer({ key: fs.readFileSync(`${dir}/k`), cert }, (q, r) => { let b = ''; q.on('data', (c) => { b += c; }); q.on('end', () => { got.push([q.url, JSON.parse(b)]); r.writeHead(status); r.end(); }); });
  const port = await listen(d), proxy = http.createServer(); let tunnels = 0;
  proxy.on('connect', (q, c) => { tunnels++; const u = net.connect(port, '127.0.0.1', () => { c.write('HTTP/1.1 200 OK\r\n\r\n'); c.pipe(u).pipe(c); }); u.on('error', () => c.destroy()); c.on('error', () => u.destroy()); });
  const pp = await listen(proxy); t.after(() => { for (const x of [d, proxy]) { x.closeAllConnections(); x.close(); } });
  const target = { host: '127.0.0.1', port };
  assert.equal((await createDiscord({ target, ca: cert })(HOOK, '@everyone a')).ok, true);
  assert.equal(got[0][0], new URL(HOOK).pathname); assert.deepEqual(got[0][1].allowed_mentions, { parse: [] });
  assert.equal((await createDiscord({ target })(HOOK, 'a')).ok, false); assert.equal(got.length, 1, '証明書を確認できない相手には送らない');
  assert.equal((await createDiscord({ target: { host: '127.0.0.1', port: 1 }, ca: cert, proxy: `http://127.0.0.1:${pp}` })(HOOK, 'b')).ok, true); assert.equal(tunnels, 1);
  status = 404; assert.equal((await createDiscord({ target, ca: cert })(HOOK, 'c')).gone, true);
});
