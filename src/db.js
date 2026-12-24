import { DatabaseSync } from 'node:sqlite';

export function openDb(path) {
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA secure_delete = ON;
    CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, password TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE, expires_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS sites (
      id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE, host TEXT NOT NULL, token TEXT NOT NULL,
      verified_at INTEGER, guard_key_hash TEXT UNIQUE, guard_config TEXT, guard_seen_at INTEGER, created_at INTEGER NOT NULL, UNIQUE (user_id, host));
    CREATE TABLE IF NOT EXISTS scans (
      id INTEGER PRIMARY KEY, site_id INTEGER NOT NULL REFERENCES sites ON DELETE CASCADE, status TEXT NOT NULL,
      score INTEGER, grade TEXT, findings TEXT, error TEXT, created_at INTEGER NOT NULL, finished_at INTEGER);
    CREATE INDEX IF NOT EXISTS scans_site ON scans (site_id, id);
    -- 診断回数の制限用。サイトを削除しても回数が戻らないよう、利用者に紐づける
    CREATE TABLE IF NOT EXISTS scan_usage (user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE, at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY, site_id INTEGER NOT NULL REFERENCES sites ON DELETE CASCADE, ref TEXT, at INTEGER NOT NULL,
      ip TEXT, method TEXT, path TEXT, rule TEXT NOT NULL, location TEXT, action TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS events_site ON events (site_id, at);
  `);
  // 以前の版で作られたデータベースにも列を足す
  if (!db.prepare('PRAGMA table_info(users)').all().some((c) => c.name === 'vocalink_id')) db.exec('ALTER TABLE users ADD COLUMN vocalink_id TEXT');
  if (!db.prepare('PRAGMA table_info(users)').all().some((c) => c.name === 'plan')) db.exec("ALTER TABLE users ADD COLUMN plan TEXT NOT NULL DEFAULT 'free'");
  for (const [table, name, type] of [
    ['sites', 'schedule', "TEXT NOT NULL DEFAULT 'weekly'"], ['scans', 'auto', 'INTEGER NOT NULL DEFAULT 0'],
    ['users', 'webhook', 'TEXT'], ['users', 'webhook_error', 'TEXT'], ['users', 'scan_hour', 'INTEGER'], ['users', 'notify', "TEXT NOT NULL DEFAULT 'worse'"],
    ['users', 'admin', 'INTEGER NOT NULL DEFAULT 0'], ['users', 'suspended', 'INTEGER NOT NULL DEFAULT 0'], ['users', 'memo', "TEXT NOT NULL DEFAULT ''"],
  ]) if (!db.prepare(`PRAGMA table_info(${table})`).all().some((c) => c.name === name)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${type}`);
  db.exec('PRAGMA secure_delete = ON'); // 消したデータをファイルの空き領域に残さない
  db.exec(`
    CREATE TABLE IF NOT EXISTS invites (
      id INTEGER PRIMARY KEY, code_hash TEXT NOT NULL UNIQUE, hint TEXT NOT NULL, memo TEXT NOT NULL DEFAULT '', max_uses INTEGER NOT NULL,
      used INTEGER NOT NULL DEFAULT 0, stopped INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE UNIQUE INDEX IF NOT EXISTS users_vocalink ON users (vocalink_id);
    CREATE TABLE IF NOT EXISTS logins (id TEXT PRIMARY KEY, verifier TEXT NOT NULL, nonce TEXT NOT NULL, may_register INTEGER NOT NULL, expires_at INTEGER NOT NULL);
  `);
  if (!db.prepare('PRAGMA table_info(logins)').all().some((c) => c.name === 'invite_id')) db.exec('ALTER TABLE logins ADD COLUMN invite_id INTEGER');
  db.prepare("UPDATE scans SET status='failed', error='サーバーの再起動により中断しました', finished_at=? WHERE status IN ('queued','running')").run(Date.now());
  return db;
}

/** VOCALINK ACCOUNTの利用者は番号だけで見分ける。email列は必須なので、番号から作った目印を入れる */
export const loginName = (vocalinkId) => `vocalink:${vocalinkId}`;
/** 以前の版で保存したメールアドレスを消す。その前に、メールアドレスで指定されていた管理者を引き継ぐ */
export function forgetEmails(db, adminEmails) {
  const rows = db.prepare("SELECT id, email, vocalink_id FROM users WHERE vocalink_id IS NOT NULL AND email <> 'vocalink:' || vocalink_id").all();
  if (!rows.length) return 0;
  db.exec('BEGIN');
  try {
    for (const u of rows) db.prepare('UPDATE users SET email = ?, admin = MAX(admin, ?) WHERE id = ?').run(loginName(u.vocalink_id), adminEmails.has(u.email) ? 1 : 0, u.id);
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  db.exec('VACUUM; PRAGMA wal_checkpoint(TRUNCATE)'); // ファイルの空き領域や記録にも残さない
  return rows.length;
}

export function cleanup(db, now = Date.now()) {
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(now);
  db.prepare('DELETE FROM logins WHERE expires_at < ?').run(now);
  db.prepare('DELETE FROM events WHERE at < ?').run(now - 30 * 864e5);
  db.prepare('DELETE FROM invites WHERE expires_at < ?').run(now - 90 * 864e5);
  db.prepare('DELETE FROM scan_usage WHERE at < ?').run(now - 864e5);
}
