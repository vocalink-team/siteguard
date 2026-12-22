import test from 'node:test';
import assert from 'node:assert/strict';
import { isPublicIp, normalizeHost, createNet } from '../src/net.js';

test('内部向けのIPアドレスを拒否する', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '169.254.169.254', '192.168.0.1', '172.31.0.1', '100.64.0.1', '0.0.0.0', '::1', '::ffff:127.0.0.1', '::ffff:8.8.8.8', 'fe80::1', 'fd00::1', '64:ff9b::7f00:1', '2002:7f00:1::', '2001:db8::1', 'x']) assert.equal(isPublicIp(ip), false, ip);
  for (const ip of ['8.8.8.8', '172.32.0.1', '2606:4700::1111', '2404:6800::1']) assert.equal(isPublicIp(ip), true, ip);
});
test('ホスト名を正規化し、不正な入力を拒否する', () => {
  assert.equal(normalizeHost(' HTTPS://WWW.Example.COM/path?q=1 '), 'www.example.com');
  assert.equal(normalizeHost('日本語.jp'), 'xn--wgv71a119e.jp');
  for (const s of ['localhost', '127.0.0.1', '2130706433', '0x7f.1', '[::1]', 'a.com:8080', 'user@a.com', 'ftp://a.com', 'metadata.google.internal', 'a.local', '', null]) assert.equal(normalizeHost(s), null, String(s));
});
test('公開IPと内部IPが混在するホストには接続しない', async () => {
  const n = createNet({ resolve: async () => ['8.8.8.8', '127.0.0.1'] });
  await assert.rejects(n.request('http://a.com/'), /公開されていない/);
  await assert.rejects(n.tlsProbe('a.com'), /公開されていない/);
  await assert.rejects(n.request('http://127.0.0.1/'), /IPアドレス/);
  await assert.rejects(n.request('http://a.com:22/'), /許可されていない/);
});
test('細工された応答でも診断処理が止まらない', async () => {
  const { checkHtml, EXPOSED } = await import('../src/scanner/checks.js');
  const n = 512 * 1024, res = (s) => ({ url: 'https://a.com/', headers: { 'content-type': 'text/html' }, body: s.repeat(Math.ceil(n / s.length)).slice(0, n) });
  for (const s of ['<!--', '<script ', '<script', '\n', '<title>', '<input type=', '<link rel="stylesheet" ', '<a' + ' '.repeat(1900) + '>', '<script' + ' '.repeat(1900) + '>']) {
    const t = performance.now(); checkHtml(res(s));
    for (const e of EXPOSED) e[3]({ body: res(s).body.slice(0, 65536) });
    const ms = performance.now() - t; assert.ok(ms < 1000, `${JSON.stringify(s.slice(0, 12))} ${ms}ms`);
  }
});
