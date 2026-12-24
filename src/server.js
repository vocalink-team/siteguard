import fs from 'node:fs';
import path from 'node:path';
import { openDb, cleanup } from './db.js';
import { createApp } from './app.js';
import { createOidc, DEFAULT_ISSUER } from './oidc.js';
import { parseAdmins, adminStatus } from './plans.js';
import { createNet, proxyFromEnv } from './net.js';

const port = Number(process.env.PORT ?? 3000), host = process.env.HOST ?? '127.0.0.1';
const publicUrl = process.env.PUBLIC_URL ?? `http://localhost:${port}`;
if (process.env.NODE_ENV === 'production' && !publicUrl.startsWith('https:')) {
  console.error('本番環境では、PUBLIC_URLにhttps://で始まるURLを設定してください。'); process.exit(1);
}
const inviteCode = process.env.INVITE_CODE?.trim() ?? '';
if (process.env.NODE_ENV === 'production' && !inviteCode && process.env.OPEN_REGISTRATION !== 'yes') {
  console.error('INVITE_CODEを設定してください。誰でも登録できるようにする場合だけ、OPEN_REGISTRATION=yesを設定します。'); process.exit(1);
}
const dbPath = process.env.DB_PATH ?? 'data/siteguard.db';
fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
const db = openDb(dbPath);
cleanup(db); setInterval(() => cleanup(db), 3600e3).unref();
const clientId = process.env.VOCALINK_CLIENT_ID?.trim(), clientSecret = process.env.VOCALINK_CLIENT_SECRET?.trim();
if (Boolean(clientId) !== Boolean(clientSecret)) {
  console.error('VOCALINK_CLIENT_IDとVOCALINK_CLIENT_SECRETは、両方とも設定してください。'); process.exit(1);
}
const proxy = proxyFromEnv();
const oidc = clientId ? createOidc({ clientId, clientSecret, issuer: process.env.VOCALINK_ISSUER ?? DEFAULT_ISSUER, redirectUri: `${new URL(publicUrl).origin}/auth/callback`, proxy }) : null;
const admins = parseAdmins(process.env.ADMIN_EMAILS);
createApp({ db, publicUrl, oidc, admins, net: createNet({ proxy }), inviteCode, guard: process.env.GUARD_ENABLED === 'yes', trustProxy: Number(process.env.TRUST_PROXY ?? 0) }).listen(port, host, (e) => {
  if (e) throw e;
  console.log(`SiteGuard: ${publicUrl} (ログイン: ${oidc ? 'VOCALINK ACCOUNT' : 'パスワード'})`);
  console.log(`管理者: ${adminStatus(db, admins, oidc)}`);
});
