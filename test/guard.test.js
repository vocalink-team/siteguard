import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { once } from 'node:events';
import { createRequire } from 'node:module';
const { inspect, createProxy, createGuard } = createRequire(import.meta.url)('../guard/siteguard.cjs');
const json = { 'content-type': 'application/json' }, form = { 'content-type': 'application/x-www-form-urlencoded' };

test('攻撃を検出する', () => {
  const q = (s) => ({ url: `/s?q=${encodeURIComponent(s)}` });
  for (const [r, rule] of [
    [q("' OR '1'='1"), 'sqli'], [q('1 UNION/**/SELECT password FROM users'), 'sqli'], [q("admin'-- "), 'sqli'], [{ url: '/s?q=1+union+all+select+1' }, 'sqli'],
    [q("1' and sleep(5)"), 'sqli'], [{ url: '/s?q=%2527%2520or%25201%253D1' }, 'sqli'],
    [q('<script>alert(1)</script>'), 'xss'], [q('<img src=x onerror=alert(1)>'), 'xss'], [q('<svg/onload=alert(1)>'), 'xss'], [q('javascript:alert(1)'), 'xss'],
    [{ url: '/f?p=../../../etc/passwd' }, 'traversal'], [{ url: '/..%2f..%2fetc' }, 'traversal'], [{ url: '/x%ff?f=%ff../../a' }, 'traversal'],
    [q('a; cat /etc/hosts'), 'command'], [q('$(curl evil)'), 'command'], [{ url: '/', headers: { 'user-agent': '${jndi:ldap://x/a}' } }, 'jndi'],
    [{ url: '/.env' }, 'probe'], [{ url: '/%2egit/config' }, 'probe'], [{ url: '/', headers: { 'user-agent': 'sqlmap/1.7' } }, 'scanner'],
    [{ headers: json, rawBody: Buffer.from('{"a":{"b":["\\u003cscript>"]}}') }, 'xss'], [{ headers: form, rawBody: Buffer.from('u=%27+or+1%3D1') }, 'sqli'],
    [{ headers: { 'content-type': 'multipart/form-data; boundary=B' }, rawBody: Buffer.from('--B\r\nContent-Disposition: form-data; name="c"\r\n\r\n<script>x\r\n--B--') }, 'xss'],
    [{ body: { c: "' or 1=1" } }, 'sqli'],
  ]) assert.equal(inspect(r)?.rule, rule, JSON.stringify(r.url ?? String(r.rawBody ?? '')));
});
test('普通の入力を誤検知しない', () => {
  for (const s of ["It's a select plan from the union list", "O'Reilly and sons", 'JavaScript: The Good Parts', '価格 < 1000 かつ 在庫 > 0', 'rock & roll; cats and dogs', "rock 'n' roll or jazz", 'Tom & Bash Bros', 'https://a.com/b?c=d&e=f', '100% off', "don't -- really", '<b>太字</b>', '../image.png', 'drop table reservations', 'a@b.com', 'P@ss;word|123', 'sleep (quality) tips'])
    assert.equal(inspect({ url: `/s?q=${encodeURIComponent(s)}`, headers: form, rawBody: Buffer.from(`c=${encodeURIComponent(s)}`) }), null, s);
  assert.equal(inspect({ url: '/environment/.well-known/x', headers: { 'user-agent': 'Mozilla/5.0 (X11; Linux) Chrome/120' } }), null);
});
test('巨大な入力でも検査時間が膨らまない', () => {
  for (const s of ['<a '.repeat(5e4), `<a${' '.repeat(1e5)}`, '<a on'.repeat(3e4), "' ".repeat(7e4), '/*'.repeat(7e4), '${'.repeat(7e4), '; '.repeat(7e4), '%25'.repeat(4e4), 'href='.repeat(3e4), ' '.repeat(1e5)]) {
    const t = performance.now(); inspect({ headers: json, rawBody: Buffer.from(JSON.stringify({ a: s })) });
    const ms = performance.now() - t; assert.ok(ms < 400, `${s.slice(0, 6)} ${ms}ms`);
  }
});

const listen = async (s) => { s.listen(0, '127.0.0.1'); await once(s, 'listening'); return s.address().port; };
async function setup(t, config, options = {}) {
  const seen = [];
  const up = http.createServer((req, res) => { const b = []; req.on('data', (c) => b.push(c)); req.on('end', () => { seen.push({ url: req.url, headers: req.headers, body: Buffer.concat(b).toString() }); res.end('upstream'); }); });
  up.on('upgrade', (req, s) => { s.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n'); s.pipe(s); });
  const upPort = await listen(up);
  const proxy = createProxy({ upstream: `http://127.0.0.1:${upPort}`, config, ...options });
  const port = await listen(proxy);
  t.after(() => { proxy.closeAllConnections(); proxy.close(); up.closeAllConnections(); up.close(); });
  return { seen, port, base: `http://127.0.0.1:${port}`, proxy };
}

test('プロキシ: 正常な通信は通し、攻撃は遮断する', async (t) => {
  const { seen, base } = await setup(t, { mode: 'block' });
  assert.equal(await (await fetch(`${base}/a?b=1`, { headers: { 'x-forwarded-for': '1.2.3.4' } })).text(), 'upstream');
  assert.equal(seen[0].headers['x-forwarded-for'], '127.0.0.1');
  assert.equal((await fetch(`${base}/`, { method: 'POST', headers: json, body: '{"q":"<script>"}' })).status, 403);
  const big = 'あ'.repeat(3e5);
  assert.equal((await fetch(`${base}/up`, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: big })).status, 200);
  assert.equal(seen.at(-1).body, big);
  const stream = new ReadableStream({ start(c) { for (let i = 0; i < 40; i++) c.enqueue(new Uint8Array(10000).fill(97)); c.close(); } });
  assert.equal((await fetch(`${base}/chunk`, { method: 'POST', body: stream, duplex: 'half' })).status, 200);
  assert.equal(seen.at(-1).body.length, 400000);
  assert.equal(seen.length, 3);
});
test('プロキシ: 本文付きGETの長さが明示される', async (t) => {
  const { seen, port } = await setup(t, { mode: 'block' });
  const s = net.connect(port, '127.0.0.1');
  s.write('GET /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n');
  s.resume(); await once(s, 'close');
  assert.equal(seen.length, 1); assert.equal(seen[0].body, 'hello'); assert.equal(seen[0].headers['content-length'], '5');
});
test('プロキシ: WebSocketを中継する', async (t) => {
  const { port } = await setup(t, { mode: 'block' });
  const s = net.connect(port, '127.0.0.1');
  s.write('GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n');
  assert.match(String((await once(s, 'data'))[0]), /^HTTP\/1\.1 101/);
  s.write('ping'); assert.equal(String((await once(s, 'data'))[0]), 'ping'); s.destroy();
});
test('記録のみモードでは遮断しない', async (t) => {
  const { base } = await setup(t, { mode: 'monitor', rateLimit: 2 });
  for (let i = 0; i < 5; i++) assert.equal((await fetch(`${base}/.env`)).status, 200);
});
test('総当たり、過剰アクセス、繰り返しの攻撃を止める', async (t) => {
  const a = await setup(t, { mode: 'block', loginLimit: 3 });
  const login = () => fetch(`${a.base}/Login/`, { method: 'POST', body: 'x' }).then((r) => r.status);
  assert.deepEqual([await login(), await login(), await login(), await login()], [200, 200, 200, 429]);
  assert.equal((await fetch(a.base)).status, 200);
  const b = await setup(t, { mode: 'block', rateLimit: 2 });
  await fetch(b.base); await fetch(b.base); const r = await fetch(b.base);
  assert.equal(r.status, 429); assert.ok(+r.headers.get('retry-after') > 0);
  const c = await setup(t, { mode: 'block' });
  for (let i = 0; i < 10; i++) await fetch(`${c.base}/.env`);
  assert.equal((await fetch(c.base)).status, 403);
});
test('X-Forwarded-Forは信頼するプロキシの段数だけ使う', () => {
  const req = { socket: { remoteAddress: '::ffff:10.0.0.1' }, headers: { 'x-forwarded-for': '6.6.6.6, 1.2.3.4' } };
  assert.equal(createGuard().clientIp(req), '10.0.0.1');
  assert.equal(createGuard({ trustProxy: 1 }).clientIp(req), '1.2.3.4');
});
