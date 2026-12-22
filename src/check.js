// 公開前の確認ページ。サーバーが必要な条件を満たすかを調べて表示する。登録や診断の機能は動かない。
import dns from 'node:dns/promises';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';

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
const canConnect = (host, port) => new Promise((ok) => {
  const s = net.connect({ host, port, timeout: 5000 });
  s.on('connect', () => { s.destroy(); ok(true); }); s.on('error', () => ok(false)); s.on('timeout', () => { s.destroy(); ok(false); });
});
const canTxt = () => new dns.Resolver({ timeout: 4000, tries: 1 }).resolveTxt('google.com').then((r) => r.length > 0, () => false);

export function startCheck({ port, host, dir = path.dirname(process.env.DB_PATH ?? 'data/siteguard.db'), probes = { https: () => canConnect('github.com', 443), http: () => canConnect('github.com', 80), txt: canTxt } }) {
  const boots = countBoot(dir);
  // 閲覧のたびに外部へ通信しないよう、起動時に1回だけ調べる
  const results = Promise.all([probes.https(), probes.http(), probes.txt()]);
  const server = http.createServer(async (req, res) => {
    const [out443, out80, txt] = await results;
    const h = req.headers, proto = String(h['x-forwarded-proto'] ?? '').split(',')[0].trim();
    const secure = proto === 'https' || /"scheme":"https"/.test(h['cf-visitor'] ?? '');
    const name = String(h.host ?? '').replace(/:\d+$/, ''), domain = /[a-z]/i.test(name) && !name.startsWith('[') && name !== 'localhost';
    const hops = String(h['x-forwarded-for'] ?? '').split(',').filter((x) => x.trim()).length;
    const rows = [
      [true, 'Node.jsのバージョン', process.versions.node],
      [boots > 1 ? true : boots ? null : false, 'データの保存', boots > 1 ? `再起動後も残っています(起動${boots}回目)` : boots ? '書き込めました。サーバーを再起動し、このページを開き直してください' : '書き込めません'],
      [out443 && out80, '診断のための外部通信', `443番: ${out443 ? '可' : '不可'} / 80番: ${out80 ? '可' : '不可'}`],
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
