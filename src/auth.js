import crypto from 'node:crypto';
import { promisify } from 'node:util';
const scrypt = promisify(crypto.scrypt);
const P = { N: 2 ** 15, r: 8, p: 3, maxmem: 64 * 1024 * 1024 };
export const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
export const randomToken = (n = 32) => crypto.randomBytes(n).toString('base64url');

export async function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  return `${salt.toString('base64')}:${(await scrypt(pw, salt, 32, P)).toString('base64')}`;
}
const dummy = hashPassword(randomToken());
/** storedがなくても同じ時間をかけ、登録の有無を応答時間から推測されないようにする */
export async function verifyPassword(pw, stored) {
  const [salt, hash] = (stored || await dummy).split(':').map((x) => Buffer.from(x, 'base64'));
  return crypto.timingSafeEqual(await scrypt(pw, salt, 32, P), hash) && Boolean(stored);
}

const TTL = 7 * 864e5;
export function createSession(db, userId) {
  const t = randomToken();
  db.prepare('INSERT INTO sessions VALUES (?, ?, ?)').run(sha256(t), userId, Date.now() + TTL);
  return t;
}
export const sessionUser = (db, t) => t && db.prepare('SELECT u.id, u.email, u.plan, u.vocalink_id, u.admin FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ? AND s.expires_at > ? AND u.suspended = 0').get(sha256(t), Date.now());
export const endSession = (db, t) => t && db.prepare('DELETE FROM sessions WHERE id = ?').run(sha256(t));

export class Limiter {
  constructor(max, windowMs) { this.max = max; this.w = windowMs; this.m = new Map(); }
  /** 上限内ならtrue */
  take(key) {
    const now = Date.now(); let e = this.m.get(key);
    if (!e || e.reset <= now) {
      if (this.m.size > 20000) for (const [k, v] of this.m) if (v.reset <= now) this.m.delete(k);
      this.m.set(key, e = { n: 0, reset: now + this.w });
    }
    return ++e.n <= this.max;
  }
}
