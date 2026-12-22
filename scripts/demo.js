// 動作見本。わざと弱く作ったサイトと管理画面を、このパソコンの中だけで動かす。
import http from 'node:http';
import { openDb } from '../src/db.js';
import { createApp } from '../src/app.js';
import { createNet, normalizeHost } from '../src/net.js';

const guard = process.env.GUARD_ENABLED === 'yes';
const HOST = 'demo.siteguard.dev', port = Number(process.env.PORT ?? 3000), db = openDb(':memory:');
const weak = http.createServer((req, res) => {
  const send = (t, b, h = {}) => { res.writeHead(200, { 'content-type': t, server: 'Apache/2.4.49', ...h }); res.end(b); };
  if (req.url === '/.well-known/siteguard-verify.txt') return send('text/plain', db.prepare('SELECT token FROM sites WHERE host = ? ORDER BY id DESC').get(HOST)?.token ?? '');
  if (req.url === '/.env') return send('text/plain', 'APP_ENV=production\nDB_PASSWORD=demo-only\n');
  if (req.url === '/') return send('text/html', '<html><script src="https://code.jquery.com/jquery-1.12.4.min.js"></script><form method="post" action="/login"><input name="user"><input type="password" name="pw"></form></html>', { 'set-cookie': 'sessionid=demo; Path=/', 'x-powered-by': 'PHP/7.4.3' });
  if (req.url === '/login' || req.url.startsWith('/search')) return send('text/html', 'ok');
  res.writeHead(404).end('not found');
});
weak.listen(4001, '127.0.0.1');
const net = createNet({ allowPrivate: true, resolve: async () => ['127.0.0.1'], resolveTxt: async () => { throw Object.assign(new Error(), { code: 'ENOTFOUND' }); }, ports: { http: 4001, https: 4002 } });
createApp({ db, guard, publicUrl: `http://localhost:${port}`, net, normalize: (s) => (normalizeHost(s) === HOST ? HOST : null) }).listen(port, '127.0.0.1', () => {
  console.log(`管理画面: http://localhost:${port}\n登録するサイト: ${HOST}\n(データはメモリ上だけにあり、終了すると消えます)`);
  if (guard) console.log('防御を試す: 画面で接続キーを発行し、別のターミナルで\n  SITEGUARD_KEY=キー node guard/siteguard.cjs --upstream http://127.0.0.1:4001 --endpoint http://localhost:' + port);
});
