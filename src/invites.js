// 管理者が作る招待コード。コードそのものは保存せず、作った直後に1回だけ表示する。
import crypto from 'node:crypto';
import { sha256 } from './auth.js';

const LETTERS = '23456789ABCDEFGHJKMNPQRSTUVWXYZ'; // 0とO、1とIとLなど、見間違えやすい文字を除く
export const INVITE_USES = [1, 3, 5, 10], INVITE_DAYS = [7, 30, 90], INVITE_MAX = 100;
/** 小文字、全角、区切りの有無の違いは無視する */
const normalize = (s) => String(s).normalize('NFKC').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 40);
const USABLE = 'stopped = 0 AND used < max_uses AND expires_at > ?';

export function createInvite(db, { uses, days, memo }, now = Date.now()) {
  if (db.prepare(`SELECT COUNT(*) n FROM invites WHERE ${USABLE}`).get(now).n >= INVITE_MAX) return null;
  const c = Array.from({ length: 12 }, () => LETTERS[crypto.randomInt(LETTERS.length)]).join(''), code = `SG-${c.slice(0, 4)}-${c.slice(4, 8)}-${c.slice(8)}`;
  db.prepare('INSERT INTO invites (code_hash, hint, memo, max_uses, created_at, expires_at) VALUES (?,?,?,?,?,?)').run(sha256(normalize(code)), c.slice(8), memo, uses, now, now + days * 864e5);
  return code;
}
/** 使えるコードならその番号、だめならnull */
export const findInvite = (db, code, now = Date.now()) => db.prepare(`SELECT id FROM invites WHERE code_hash = ? AND ${USABLE}`).get(sha256(normalize(code)), now)?.id ?? null;
export const listInvites = (db, now = Date.now()) => db.prepare('SELECT * FROM invites ORDER BY id DESC LIMIT 200').all()
  .map((i) => ({ ...i, state: i.stopped ? '停止' : i.used >= i.max_uses ? '使用済み' : i.expires_at <= now ? '期限切れ' : null }));
export const stopInvite = (db, id) => db.prepare('UPDATE invites SET stopped = 1 WHERE id = ?').run(id);

/** 利用者の登録と、招待コードの使用回数の記録を同時に行う。insertは追加した行の番号か、追加できなければnullを返す */
export function registerWith(db, inviteId, insert, now = Date.now()) {
  db.exec('BEGIN IMMEDIATE');
  try {
    if (inviteId !== null && !db.prepare(`UPDATE invites SET used = used + 1 WHERE id = ? AND ${USABLE}`).run(inviteId, now).changes) { db.exec('ROLLBACK'); return { error: 'invite' }; }
    const id = insert();
    db.exec(id === null ? 'ROLLBACK' : 'COMMIT');
    return id === null ? { error: 'exists' } : { id };
  } catch (e) { db.exec('ROLLBACK'); throw e; }
}
