import fs from 'node:fs';
import path from 'node:path';
import { openDb, cleanup } from './db.js';
import { createApp } from './app.js';

const port = Number(process.env.PORT ?? 3000), host = process.env.HOST ?? '127.0.0.1';
const publicUrl = process.env.PUBLIC_URL ?? `http://localhost:${port}`;
if (process.env.NODE_ENV === 'production' && !publicUrl.startsWith('https:')) {
  console.error('本番環境では、PUBLIC_URLにhttps://で始まるURLを設定してください。'); process.exit(1);
}
const dbPath = process.env.DB_PATH ?? 'data/siteguard.db';
fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
const db = openDb(dbPath);
cleanup(db); setInterval(() => cleanup(db), 3600e3).unref();
createApp({ db, publicUrl, trustProxy: Number(process.env.TRUST_PROXY ?? 0) }).listen(port, host, (e) => {
  if (e) throw e;
  console.log(`SiteGuard: ${publicUrl}`);
});
