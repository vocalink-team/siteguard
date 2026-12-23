// 公開前の確認ページ。サーバーが必要な条件を満たすかを調べて表示する。登録や診断の機能は動かない。
import dns from 'node:dns/promises';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { openTunnel, proxyFromEnv } from './net.js';

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function countBoot(dir) {
  try {
    fs.mkdirSync(dir, { recursive: true });
    const f = path.join(dir, 'boot-count.txt');
    const n = (fs.existsSync(f) ? Number(fs.readFileSync(f, 'utf8')) || 0 : 0) + 1;
    fs.writeFileSync(f, String(n));
    return n;
  } catch { return 0; }
}
// 特定の相手だけの失敗か、全体の制限かを見分けるため、性質の違う相手を試す
const TARGETS = [['github.com', 443], ['www.google.com', 443], ['www.yahoo.co.jp', 443], ['www.google.com', 80], ['www.yahoo.co.jp', 80], ['1.1.1.1', 443], ['discord.com', 443]];
const REASON = { ETIMEDOUT: '応答なし', ECONNREFUSED: '拒否', ENOTFOUND: '名前解決に失敗', EAI_AGAIN: '名前解決に失敗', ENETUNREACH: '経路なし', EHOSTUNREACH: '経路なし', EACCES: '禁止', EPERM: '禁止', ECONNRESET: '切断' };
const connect = (host, port) => new Promise((ok) => {
  const s = net.connect({ host, port, family: 4 }), end = (r) => { clearTimeout(t); s.destroy(); ok(r); };
  const t = setTimeout(() => end('ETIMEDOUT'), 6000);
  s.on('connect', () => end('')); s.on('error', (e) => end(e.code ?? 'ERROR'));
});
async function probeAll() {
  const out = [];
  for (const [host, port] of TARGETS) out.push({ host, port, error: await connect(host, port) }); // 接続数の制限にかからないよう順番に試す
  return out;
}
// 中継サーバー経由の確認。IPアドレス指定が使えることが必須。証明書が本物かも調べ、中継側が通信を差し替えていないか確かめる
async function probeProxy(proxy = proxyFromEnv()) {
  if (!proxy) return null;
  const host = 'www.google.com', out = [];
  let ip; try { ip = (await dns.lookup(host, { family: 4 })).address; } catch { return [{ name: '名前解決', error: '失敗' }]; }
  for (const [name, to, port] of [['IP指定・443番', ip, 443], ['IP指定・80番', ip, 80], ['名前指定・443番', host, 443], ['名前指定・80番', host, 80]]) {
    try {
      const raw = await openTunnel(proxy, to, port, AbortSignal.timeout(8000));
      out.push({ name, error: await new Promise((ok) => {
        const s = port === 443 ? tls.connect({ socket: raw, servername: host, rejectUnauthorized: false }) : raw;
        const end = (r) => { clearTimeout(t); s.destroy(); raw.destroy(); ok(r); }, t = setTimeout(() => end('応答なし'), 8000);
        s.on('error', (e) => end(`通信に失敗 (${e.code ?? 'ERROR'})`)); s.on('close', () => end('切断'));
        if (port === 443) s.on('secureConnect', () => end(s.authorized ? '' : `証明書が差し替えられています (${s.authorizationError?.code ?? s.authorizationError})`));
        else { s.on('data', (c) => end(/^HTTP\/1/.test(String(c)) ? '' : '応答が不正')); s.write(`HEAD / HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`); s.resume(); }
      }) });
    } catch (e) { out.push({ name, error: e.message }); }
  }
  return out;
}
const canTxt = () => new dns.Resolver({ timeout: 4000, tries: 1 }).resolveTxt('google.com').then((r) => r.length > 0, () => false);

export function startCheck({ port, host, dir = path.dirname(process.env.DB_PATH ?? 'data/siteguard.db'), probes = { connections: probeAll, txt: canTxt, proxy: probeProxy } }) {
  const boots = countBoot(dir);
  // 閲覧のたびに外部へ通信しないよう、結果を30秒間使い回す
  let results, at = 0;
  const probe = () => { if (!results || Date.now() - at > 30_000) { at = Date.now(); results = Promise.all([probes.connections(), probes.txt(), probes.proxy()]); } return results; };
  probe();
  const server = http.createServer(async (req, res) => {
    const [conns, txt, via] = await probe();
    const open = (port) => conns.some((c) => c.port === port && !c.error && c.host !== 'discord.com');
    const viaOk = (port) => via?.some((x) => x.name === `IP指定・${port}番` && !x.error);
    const ready = (port) => (via ? viaOk(port) : open(port));
    const h = req.headers, proto = String(h['x-forwarded-proto'] ?? '').split(',')[0].trim();
    const secure = proto === 'https' || /"scheme":"https"/.test(h['cf-visitor'] ?? '');
    const name = String(h.host ?? '').replace(/:\d+$/, ''), domain = /[a-z]/i.test(name) && !name.startsWith('[') && name !== 'localhost';
    const hops = String(h['x-forwarded-for'] ?? '').split(',').filter((x) => x.trim()).length;
    const rows = [
      [true, 'Node.jsのバージョン', process.versions.node],
      [boots > 1 ? true : boots ? null : false, 'データの保存', boots > 1 ? `再起動後も残っています(起動${boots}回目)` : boots ? '書き込めました。サーバーを再起動し、このページを開き直してください' : '書き込めません'],
      [Boolean(ready(443) && ready(80)), '診断のための外部通信', `443番: ${ready(443) ? '可' : '不可'} / 80番: ${ready(80) ? '可' : '不可'}${via ? '(プロキシ経由)' : ''}`],
      ...(via ?? []).map((x) => [!x.error, `プロキシ ${x.name}`, x.error || '接続できました']),
      ...conns.map((c) => [c.error ? (via ? null : false) : true, `直接 ${c.host}:${c.port}`, c.error ? `${REASON[c.error] ?? '失敗'} (${c.error})` : '接続できました']),
      [null, 'プロキシの指定', via ? 'あり' : 'なし'],
      [txt, 'DNSの問い合わせ', txt ? '可' : '不可(DNSでの所有確認とメール設定の診断が使えません)'],
      [domain, 'ドメイン名でのアクセス', domain ? name : 'ドメイン名ではなくIPアドレスなどで開いています'],
      [secure, 'HTTPSでのアクセス', secure ? '可' : 'HTTPSを確認できません。アドレスがhttps://で始まる場合は、その旨を伝えてください'],
      [null, 'TRUST_PROXYの目安', String(hops)],
    ];
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'", 'x-content-type-options': 'nosniff', 'x-robots-tag': 'noindex' });
    res.end(`<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>公開前の確認</title>
<style>body{font:16px/1.7 sans-serif;max-width:720px;margin:0 auto;padding:32px 20px;color:#1b2622;background:#f6f7f5}td,th{text-align:left;padding:10px 12px 10px 0;border-bottom:1px solid #d9dfdb;vertical-align:top;overflow-wrap:anywhere}table{border-collapse:collapse;width:100%}.ng{color:#a3122b;font-weight:700}.ok{color:#0b6b50;font-weight:700}</style>
<h1>公開前の確認</h1><p>サーバーは起動しています。このページの画像を担当者に渡してください。</p><table>${rows.map(([ok, k, v]) => `<tr><td class="${ok ? 'ok' : ok === false ? 'ng' : ''}">${ok ? 'OK' : ok === false ? '要対応' : '確認'}</td><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join('')}</table></html>`);
  });
  server.listen(port, host, () => console.log(`確認ページを起動しました(ポート${server.address().port})。ブラウザーで開いてください。`));
  return server;
}
