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
export const NOTIFY = { worse: '自動の診断で悪くなったときだけ', always: '診断のたびに(手動も含む)' };
/**
 * 通知文を作る。知らせる必要がなければnull。
 * チャンネルを見る全員に弱点を知らせないよう、問題の名前は書かず件数だけにする
 */
export function describeScan({ host, url, scan, before, last, mode = 'worse' }) {
  const always = mode === 'always', kind = scan.auto ? '定期診断' : '診断';
  if (!always && !scan.auto) return null;
  if (scan.status === 'failed') return !always && last?.status === 'failed' ? null : `**${host}** の${kind}に失敗しました。\n${scan.error}\n${url}`;
  const count = (list) => LABEL.map(([k, name]) => [name, list.filter((f) => f.severity === k).length]).filter(([, n]) => n).map(([name, n]) => `${name} ${n}件`).join('、');
  const known = new Set(before ? JSON.parse(before.findings).map((f) => f.id) : []), found = JSON.parse(scan.findings).filter((f) => f.severity !== 'info');
  const fresh = found.filter((f) => !known.has(f.id)), dropped = before && scan.score < before.score;
  if (!always && !fresh.length && !dropped) return null;
  const head = fresh.length ? `の${kind}で、新しい問題が見つかりました。` : dropped ? `の${kind}で、点数が下がりました。` : `の${kind}が終わりました。${found.length ? '新しい問題はありません。' : '問題は見つかりませんでした。'}`;
  return [`**${host}** ${head}`, fresh.length && `新しい問題: ${count(fresh)}`, always && found.length > fresh.length && `今ある問題の合計: ${count(found)}`,
    `点数: ${before ? `${before.score}点 → ` : ''}${scan.score}点(${scan.grade})`, `詳しい内容と直し方: ${url}`].filter(Boolean).join('\n');
}
