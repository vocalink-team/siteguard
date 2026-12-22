// 外部サイトへの通信はすべてここを通す。
// 利用者が指定したホスト名で内部ネットワークへ接続されること(SSRF)を防ぐため、
// 名前解決の結果を検査し、検査済みのIPアドレスに固定して接続する。
import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';

const denied4 = new net.BlockList();
for (const [a, p] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
]) denied4.addSubnet(a, p, 'ipv4');

const global6 = new net.BlockList();
global6.addSubnet('2000::', 3, 'ipv6');
const denied6 = new net.BlockList();
for (const [a, p] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]]) denied6.addSubnet(a, p, 'ipv6');

export function isPublicIp(ip) {
  const v = net.isIP(ip);
  if (v === 4) return !denied4.check(ip, 'ipv4');
  if (v === 6) return global6.check(ip, 'ipv6') && !denied6.check(ip, 'ipv6');
  return false;
}

/** 入力(URLでもホスト名でも可)を検査対象のホスト名に正規化する。不正ならnull */
export function normalizeHost(input) {
  const s = String(input ?? '').trim();
  if (!s || s.length > 300) return null;
  let u;
  try { u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : `https://${s}`); } catch { return null; }
  if (!['http:', 'https:'].includes(u.protocol) || u.port || u.username || u.password) return null;
  const h = u.hostname.replace(/\.$/, '');
  if (h.length > 253 || net.isIP(h) || h.startsWith('[')) return null;
  if (!/^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(h)) return null;
  if (/\.(?:local|localhost|internal|intranet|lan|home|corp|test|example|invalid|onion|arpa)$/.test(h)) return null;
  return h;
}

export class NetError extends Error {}

/** allowPrivate / resolve / ports はテストとデモ専用。環境変数からは変更できない */
export function createNet({ allowPrivate = false, resolve, ports = { http: 80, https: 443 }, resolveTxt, timeout = 10_000 } = {}) {
  const lookupAll = resolve ?? (async (h) => (await dns.lookup(h, { all: true })).map((r) => r.address));

  async function pin(host) {
    if (net.isIP(host)) throw new NetError('IPアドレスには接続できません');
    let ips;
    try { ips = await lookupAll(host); } catch { throw new NetError(`${host} の名前解決に失敗しました`); }
    if (!ips.length) throw new NetError(`${host} の名前解決に失敗しました`);
    if (!allowPrivate && !ips.every(isPublicIp)) throw new NetError('公開されていないIPアドレスを指すホストには接続できません');
    return ips.find((i) => net.isIP(i) === 4) ?? ips[0];
  }

  async function request(url, { method = 'GET', headers = {}, maxBytes = 512 * 1024 } = {}) {
    const u = new URL(url);
    if (!['http:', 'https:'].includes(u.protocol) || u.port) throw new NetError('許可されていないURLです');
    const secure = u.protocol === 'https:';
    const ip = await pin(u.hostname);
    return new Promise((ok, ng) => {
      const req = (secure ? https : http).request({
        host: ip, port: secure ? ports.https : ports.http, servername: u.hostname,
        path: u.pathname + u.search, method, agent: false,
        rejectUnauthorized: false, // 証明書の異常はtlsProbeで別に報告する。秘密情報は送らない
        signal: AbortSignal.timeout(timeout),
        headers: { host: u.host, 'user-agent': 'SiteGuard/0.1 (security check requested by site owner)', accept: '*/*', 'accept-encoding': 'identity', ...headers },
      }, (res) => {
        const chunks = []; let size = 0;
        const done = () => ok({ url: u.href, status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).subarray(0, maxBytes).toString('utf8') });
        res.on('data', (c) => { chunks.push(c); size += c.length; if (size >= maxBytes) { done(); res.destroy(); } });
        res.on('end', done);
        res.on('error', ng);
      });
      req.on('error', (e) => ng(new NetError(e.name === 'AbortError' || e.name === 'TimeoutError' ? '応答がタイムアウトしました' : `接続できませんでした (${e.code ?? e.message})`)));
      req.end();
    });
  }

  async function tlsProbe(host, options = {}) {
    const ip = await pin(host);
    return new Promise((ok, ng) => {
      let s;
      try {
        s = tls.connect({ host: ip, port: ports.https, servername: host, rejectUnauthorized: false, ...options });
      } catch (e) { return ng(e); }
      s.setTimeout(timeout, () => s.destroy(new NetError('TLS接続がタイムアウトしました')));
      s.on('error', ng);
      s.on('secureConnect', () => {
        const cert = s.getPeerCertificate();
        ok({ protocol: s.getProtocol(), authorized: s.authorized, error: s.authorizationError ? String(s.authorizationError.code ?? s.authorizationError) : null, validTo: cert?.valid_to ? new Date(cert.valid_to) : null });
        s.destroy();
      });
    });
  }

  const txt = resolveTxt ?? ((name) => new dns.Resolver({ timeout: 5000, tries: 2 }).resolveTxt(name));
  /** レコードなしは[]、DNS障害はnull(「未設定」と誤判定しないため区別する) */
  async function getTxt(name) {
    try { return (await txt(name)).map((r) => r.join('')); } catch (e) { return ['ENOTFOUND', 'ENODATA'].includes(e.code) ? [] : null; }
  }
  return { request, tlsProbe, getTxt, pin };
}
