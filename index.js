// レンタル環境(PCSなど)用の起動ファイル。
// .envにPUBLIC_URLがなければ、サーバーの条件を調べる確認ページを表示する。
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

process.chdir(fileURLToPath(new URL('.', import.meta.url)));
const [major, minor] = process.versions.node.split('.').map(Number);
if (major < 22 || (major === 22 && minor < 13)) {
  console.error(`Node.js 22.13以降が必要です(現在は${process.versions.node})。サーバーの設定でバージョンを変更してください。`);
  process.exit(1);
}
if (!fs.existsSync('node_modules/express')) {
  console.error('部品が入っていません。先に npm install を実行してください。');
  process.exit(1);
}
if (fs.existsSync('.env')) process.loadEnvFile('.env');
process.env.HOST ||= '0.0.0.0';
process.env.PORT ||= process.env.SERVER_PORT || '3000';
if (process.env.PUBLIC_URL) {
  process.env.NODE_ENV = 'production'; // 外部に公開される前提なので、必ず本番の安全確認を通す
  await import('./src/server.js');
} else {
  const { startCheck } = await import('./src/check.js');
  startCheck({ port: Number(process.env.PORT), host: process.env.HOST });
}
