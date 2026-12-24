// データ全体のバックアップと復元。全員の診断結果が入るので、必ずパスワードで暗号化する。
// 形式: 目印(6) + salt(16) + iv(12) + 暗号文(gzipしたSQLiteファイル) + 認証タグ(16)
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { promisify } from 'node:util';
import { DatabaseSync } from 'node:sqlite';

const MAGIC = Buffer.from('SGBK1\n'), HEAD = MAGIC.length + 28;
const MAX = 100 * 1024 * 1024;
export const RESTORE_FILE = 'restore.sgbackup';
/** .envに書いても壊れない文字だけにする */
export const validPassword = (s) => /^[A-Za-z0-9_-]{16,100}$/.test(s);
const keyOf = (password, salt) => promisify(crypto.scrypt)(password, salt, 32, { N: 2 ** 15, r: 8, p: 3, maxmem: 64 * 1024 * 1024 });

export async function encrypt(data, password) {
  const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12), head = Buffer.concat([MAGIC, salt, iv]);
  const c = crypto.createCipheriv('aes-256-gcm', await keyOf(password, salt), iv).setAAD(head);
  const body = c.update(await promisify(zlib.gzip)(data));
  return Buffer.concat([head, body, c.final(), c.getAuthTag()]);
}
export async function decrypt(file, password) {
  if (file.length < HEAD + 16 || !file.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error('SiteGuardのバックアップファイルではありません');
  const head = file.subarray(0, HEAD), d = crypto.createDecipheriv('aes-256-gcm', await keyOf(password, head.subarray(MAGIC.length, MAGIC.length + 16)), head.subarray(MAGIC.length + 16)).setAAD(head);
  d.setAuthTag(file.subarray(-16));
  let zipped;
  try { zipped = Buffer.concat([d.update(file.subarray(HEAD, -16)), d.final()]); } catch { throw new Error('パスワードが違うか、ファイルが壊れています'); }
  return promisify(zlib.gunzip)(zipped, { maxOutputLength: 2 * MAX });
}

/** 利用中のデータベースから、暗号化したバックアップを作る */
export async function createBackup(db, password) {
  if (db.prepare('PRAGMA page_count').get().page_count * db.prepare('PRAGMA page_size').get().page_size > MAX) throw new Error('データが大きすぎるため、この画面ではバックアップを作れません');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-backup-')), f = path.join(dir, 'copy.db');
  let data;
  try {
    db.prepare('VACUUM INTO ?').run(f);
    // ログインの記録は持ち出さない。復元後は全員ログインし直す
    const copy = new DatabaseSync(f);
    try { copy.exec('PRAGMA journal_mode = DELETE; DELETE FROM sessions; DELETE FROM logins; VACUUM'); } finally { copy.close(); }
    data = fs.readFileSync(f);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  return encrypt(data, password);
}

/**
 * データベースと同じフォルダーに restore.sgbackup があれば、起動時に入れ替える。
 * 今のデータは消さずに別名で残し、使ったファイルは名前を変えて、次の起動で繰り返さないようにする。
 */
export async function restoreIfRequested(dbPath, password, now = Date.now()) {
  const dir = path.dirname(dbPath), file = path.join(dir, RESTORE_FILE);
  if (!fs.existsSync(file)) return password ? 'RESTORE_PASSWORDは、復元が終わっていれば不要です。.envから削除してください' : null;
  if (!password) throw new Error(`${RESTORE_FILE}があります。復元するには.envにRESTORE_PASSWORDを設定してください`);
  const next = `${dbPath}.restoring`;
  try {
    fs.writeFileSync(next, await decrypt(fs.readFileSync(file), password), { mode: 0o600 });
    const db = new DatabaseSync(next, { readOnly: true });
    try {
      if (db.prepare('PRAGMA integrity_check').get().integrity_check !== 'ok') throw new Error('データが壊れています');
      for (const t of ['users', 'sites', 'scans']) db.prepare(`SELECT COUNT(*) FROM ${t}`).get();
    } finally { db.close(); }
    const old = `${dbPath}.before-${now}`;
    fs.renameSync(file, `${file}.used-${now}`);
    for (const x of ['-wal', '-shm', '']) if (fs.existsSync(dbPath + x)) fs.renameSync(dbPath + x, old + x);
    fs.renameSync(next, dbPath);
    return `バックアップから復元しました。以前のデータは${path.basename(old)}に残しています。.envのRESTORE_PASSWORDは削除してください`;
  } finally { fs.rmSync(next, { force: true }); }
}
