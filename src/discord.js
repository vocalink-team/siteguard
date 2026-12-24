// DiscordのWebhookへの通知。Webhook URLは知っている人なら誰でも投稿できる秘密の文字列なので、
// ログに出さず、証明書を必ず検証した接続だけで送る。
import http from 'node:http';
import net from 'node:net';
import tls from 'node:tls';
import { openTunnel } from './net.js';

/** DiscordのWebhook URLだけを受け付け、送信先をdiscord.comに固定する。違う形ならnull */
export function parseWebhook(input) {
  const m = /^https:\/\/(?:(?:ptb|canary)\.)?discord(?:app)?\.com\/api\/(?:v\d{1,2}\/)?webhooks\/(\d{15,22})\/([\w-]{50,120})\/?$/.exec(String(input ?? '').trim());
  return m && `https://discord.com/api/webhooks/${m[1]}/${m[2]}`;
}

/** target / ca はテスト専用 */
export function createDiscord({ proxy = null, target = { host: 'discord.com', port: 443 }, ca, timeout = 8000 } = {}) {
  const direct = () => new Promise((ok, ng) => {
    const s = net.connect({ ...target, signal: AbortSignal.timeout(timeout) });
    s.once('connect', () => ok(s)); s.on('error', ng);
  });
  const secure = (raw) => new Promise((ok, ng) => {
    const s = tls.connect({ socket: raw, servername: 'discord.com', ca, rejectUnauthorized: true });
    s.setTimeout(timeout, () => s.destroy(new Error('タイムアウト')));
    s.once('secureConnect', () => ok(s)); s.on('error', ng); raw.on('error', ng);
  });
  // 直接つながらない環境では中継サーバーを使う。送信前の失敗だけをやり直すので、二重には届かない
  const open = async () => {
    try { return await secure(await direct()); } catch (e) {
      if (!proxy) throw e;
      return secure(await openTunnel(proxy, target.host, target.port, AbortSignal.timeout(timeout)));
    }
  };
  /** 成功ならok、Webhookが消されていたらgone */
  return async function send(webhook, content) {
    try {
      const socket = await open(), body = JSON.stringify({ username: 'SiteGuard', content: content.slice(0, 1900), allowed_mentions: { parse: [] } });
      const status = await new Promise((ok, ng) => {
        const req = http.request({
          createConnection: () => socket, method: 'POST', path: new URL(webhook).pathname, signal: AbortSignal.timeout(timeout),
          headers: { host: 'discord.com', 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), 'user-agent': 'SiteGuard/1.0', connection: 'close' },
        }, (res) => { res.resume(); ok(res.statusCode); });
        req.on('error', ng); req.end(body);
      });
      return { ok: status >= 200 && status < 300, gone: status === 401 || status === 404, status };
    } catch (e) { return { ok: false, gone: false, status: 0, error: e.code ?? e.name }; }
  };
}

const LABEL = [['critical', '緊急'], ['high', '高'], ['medium', '中'], ['low', '低']];
/**
 * 前回より悪くなったときだけ通知文を作る。変わらなければnull。
 * チャンネルを見る全員に弱点を知らせないよう、問題の名前は書かず件数だけにする
 */
export function describeChange({ host, url, scan, before, last }) {
  if (scan.status === 'failed') return last?.status === 'failed' ? null : `**${host}** の定期診断に失敗しました。\n${scan.error}\n${url}`;
  const known = new Set(before ? JSON.parse(before.findings).map((f) => f.id) : []);
  const fresh = JSON.parse(scan.findings).filter((f) => f.severity !== 'info' && !known.has(f.id));
  const dropped = before && scan.score < before.score;
  if (!fresh.length && !dropped) return null;
  const counts = LABEL.map(([k, name]) => [name, fresh.filter((f) => f.severity === k).length]).filter(([, n]) => n).map(([name, n]) => `${name} ${n}件`).join('、');
  return [`**${host}** の定期診断で、${fresh.length ? '新しい問題が見つかりました' : '点数が下がりました'}。`, counts && `新しい問題: ${counts}`, `点数: ${before ? `${before.score}点 → ` : ''}${scan.score}点(${scan.grade})`, `詳しい内容と直し方: ${url}`].filter(Boolean).join('\n');
}
