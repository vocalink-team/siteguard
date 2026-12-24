import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { once } from 'node:events';
import { openDb } from '../src/db.js';
import { createApp } from '../src/app.js';
import { createSession } from '../src/auth.js';
import { createBackup, decrypt, restoreIfRequested, validPassword, RESTORE_FILE } from '../src/backup.js';

const PW = 'correct-horse_battery1', tmp = (t) => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-')); t.after(() => fs.rmSync(d, { recursive: true })); return d; };
function seed(f) {
  const db = openDb(f);
  db.exec("INSERT INTO users (id,email,password,created_at,vocalink_id,plan,admin,webhook) VALUES (1,'vocalink:boss','',1,'boss','paid',1,'https://discord.com/x'),(2,'vocalink:u2','',1,'u2','free',0,NULL); INSERT INTO sites (id,user_id,host,token,verified_at,created_at,schedule) VALUES (1,1,'shop.siteguard.dev','tok',1,1,'daily'); INSERT INTO scans (site_id,status,score,grade,findings,created_at) VALUES (1,'done',90,'A','[]',5)");
  createSession(db, 1); return db;
}

test('バックアップから、別のサーバーに元どおり復元できる', async (t) => {
  const db = seed(path.join(tmp(t), 'a.db')), file = await createBackup(db, PW);
  for (const x of ['shop.siteguard.dev', 'discord.com', 'SQLite']) assert.ok(!file.includes(x), '中身は読めない');
  const dir = tmp(t), f = path.join(dir, 'siteguard.db'), put = () => fs.writeFileSync(path.join(dir, RESTORE_FILE), file);
  const other = openDb(f); other.exec("INSERT INTO users (id,email,password,created_at) VALUES (9,'x','',1)"); // 引っ越し先に残っていたデータ。WALに残ったままでも混ざらない
  put();
  await assert.rejects(restoreIfRequested(f, 'wrong-password-12345'), /パスワードが違う/); await assert.rejects(restoreIfRequested(f, ''), /RESTORE_PASSWORD/);
  assert.equal(other.prepare('SELECT id FROM users').get().id, 9, '失敗したら今のデータのまま'); other.close();
  assert.match(await restoreIfRequested(f, PW, 7), /復元しました/);
  const got = openDb(f);
  for (const q of ['users', 'sites', 'scans']) assert.deepEqual(got.prepare(`SELECT * FROM ${q}`).all(), db.prepare(`SELECT * FROM ${q}`).all(), q);
  assert.equal(got.prepare('SELECT COUNT(*) n FROM sessions').get().n, 0, 'ログインの記録は含めない');
  got.close();
  assert.match(await restoreIfRequested(f, PW), /不要/, '次の起動で繰り返さない'); assert.equal(await restoreIfRequested(f, ''), null);
  const before = openDb(`${f}.before-7`); assert.equal(before.prepare('SELECT id FROM users').get().id, 9, '以前のデータも残る'); before.close();
  assert.ok(!fs.existsSync(`${f}.restoring`)); assert.equal(db.prepare('SELECT COUNT(*) n FROM sessions').get().n, 1, '利用中のデータは変えない');
});

test('壊れたファイルや別のファイルは復元しない', async (t) => {
  const file = await createBackup(seed(':memory:'), PW);
  for (const i of [3, 10, 30, 200, file.length - 1]) { const bad = Buffer.from(file); bad[i] ^= 1; await assert.rejects(decrypt(bad, PW), undefined, String(i)); }
  await assert.rejects(decrypt(file.subarray(0, 40), PW), /バックアップファイルではありません/);
  for (const x of ['short', 'has space in password', 'にほんごのぱすわーどにほんごのぱすわーど', 'abcdefghijklmnop#1']) assert.equal(validPassword(x), false, x);
});

test('管理者だけがダウンロードできる', async (t) => {
  const db = seed(':memory:'), srv = http.createServer(); srv.listen(0, '127.0.0.1'); await once(srv, 'listening'); t.after(() => { srv.closeAllConnections(); srv.close(); });
  const base = `http://127.0.0.1:${srv.address().port}`; srv.on('request', createApp({ db, publicUrl: base, oidc: {} }));
  const call = (user, p, body, origin = base) => fetch(base + p, { redirect: 'manual', method: body ? 'POST' : 'GET', headers: { cookie: `sg=${createSession(db, user)}`, ...(body ? { origin } : {}) }, body: body && new URLSearchParams(body) });
  const ok = { password: PW, again: PW };
  assert.equal((await call(2, '/admin/backup')).status, 404); assert.equal((await call(2, '/admin/backup', ok)).status, 404); assert.equal((await call(1, '/admin/backup', ok, 'https://evil.dev')).status, 403);
  assert.equal((await call(1, '/admin/backup', { password: PW, again: 'x' })).status, 400); assert.equal((await call(1, '/admin/backup', { password: 'short', again: 'short' })).status, 400);
  assert.match(await (await call(1, '/admin')).text(), /まだ取っていません/);
  const r = await call(1, '/admin/backup', ok); assert.equal(r.status, 200); assert.match(r.headers.get('content-disposition'), /siteguard-\d{4}-\d\d-\d\d\.sgbackup/);
  assert.ok((await decrypt(Buffer.from(await r.arrayBuffer()), PW)).includes('shop.siteguard.dev'));
  assert.match(await (await call(1, '/admin')).text(), /最後に取ったのは/);
});
