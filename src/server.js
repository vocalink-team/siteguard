import fs from 'node:fs';
import path from 'node:path';
import { openDb, cleanup, forgetEmails } from './db.js';
import { createApp } from './app.js';
import { createOidc, DEFAULT_ISSUER } from './oidc.js';
import { parseList, adminStatus } from './plans.js';
import { restoreIfRequested } from './backup.js';
import { createDiscord } from './discord.js';
import { createNet, proxyFromEnv } from './net.js';

const port = Number(process.env.PORT ?? 3000), host = process.env.HOST ?? '127.0.0.1';
const publicUrl = process.env.PUBLIC_URL ?? `http://localhost:${port}`;
if (process.env.NODE_ENV === 'production' && !publicUrl.startsWith('https:')) {
  console.error('本番環境では、PUBLIC_URLにhttps://で始まるURLを設定してください。'); process.exit(1);
}
const inviteCode = process.env.INVITE_CODE?.trim() ?? '';
// 本番では、OPEN_REGISTRATION=yesを設定しない限り、招待コードなしで登録できるようにはしない
const open = !inviteCode && (process.env.OPEN_REGISTRATION === 'yes' || process.env.NODE_ENV !== 'production');
if (!inviteCode && !open) console.log('INVITE_CODEは未設定です。管理者画面で作った招待コードだけで登録できます');
const dbPath = process.env.DB_PATH ?? 'data/siteguard.db';
fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
try {
  const done = await restoreIfRequested(dbPath, process.env.RESTORE_PASSWORD?.trim());
  if (done) console.log(`復元: ${done}`);
} catch (e) { console.error(`復元: 復元していません。今のデータのまま起動します。理由: ${e.message}`); }
const db = openDb(dbPath);
cleanup(db); setInterval(() => cleanup(db), 3600e3).unref();
const clientId = process.env.VOCALINK_CLIENT_ID?.trim(), clientSecret = process.env.VOCALINK_CLIENT_SECRET?.trim();
if (Boolean(clientId) !== Boolean(clientSecret)) {
  console.error('VOCALINK_CLIENT_IDとVOCALINK_CLIENT_SECRETは、両方とも設定してください。'); process.exit(1);
}
const proxy = proxyFromEnv();
const oidc = clientId ? createOidc({ clientId, clientSecret, issuer: process.env.VOCALINK_ISSUER ?? DEFAULT_ISSUER, redirectUri: `${new URL(publicUrl).origin}/auth/callback`, proxy }) : null;
const admins = parseList(process.env.ADMIN_IDS);
if (oidc) {
  const n = forgetEmails(db, parseList(process.env.ADMIN_EMAILS));
  if (n) console.log(`保存していたメールアドレスを${n}件消しました`);
  if (process.env.ADMIN_EMAILS) console.log('ADMIN_EMAILSは不要になりました。.envから削除してください');
  const old = db.prepare('SELECT COUNT(*) n FROM users WHERE vocalink_id IS NULL').get().n;
  if (old) console.log(`VOCALINK ACCOUNTと連携していない以前の登録が${old}件あり、メールアドレスが残っています`);
}
// 契約しているサーバーの制限(1分に約60件)を超えないようにする。ログインや通知の分を残して40件
const perMinute = Number(process.env.OUTBOUND_PER_MINUTE?.trim() || 40);
if (!Number.isInteger(perMinute) || perMinute < 0) { console.error('OUTBOUND_PER_MINUTEは0以上の整数で設定してください。'); process.exit(1); }
const app = createApp({ db, publicUrl, notify: createDiscord({ proxy }), oidc, admins, net: createNet({ proxy, perMinute }), inviteCode, open, guard: process.env.GUARD_ENABLED === 'yes', trustProxy: Number(process.env.TRUST_PROXY ?? 0) });
setInterval(() => { try { app.locals.runDue(); } catch (e) { console.error('定期診断:', e); } }, 60e3).unref();
app.listen(port, host, (e) => {
  if (e) throw e;
  console.log(`SiteGuard: ${publicUrl} (ログイン: ${oidc ? 'VOCALINK ACCOUNT' : 'パスワード'})`);
  console.log(`管理者: ${adminStatus(db, admins, oidc)}`);
});
