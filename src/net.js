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

/** infra=true は診断対象ではなく、こちらのサーバー側の通信制限が原因であることを示す */
export class NetError extends Error { constructor(message, infra = false) { super(message); this.infra = infra; } }

/** レンタル環境が指定する中継サーバー。未指定ならnull */
export function proxyFromEnv(env = process.env) {
  for (const n of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy']) if (env[n]) return env[n];
  return null;
}

/** 中継サーバーのCONNECTで、host:portまでの通信路を開く */
export function openTunnel(proxy, host, port, signal) {
  return new Promise((ok, ng) => {
    let p; try { p = new URL(proxy); } catch { return ng(new NetError('プロキシの指定を読み取れません', true)); }
    if (p.protocol !== 'http:') return ng(new NetError(`対応していない種類のプロキシです (${p.protocol.slice(0, -1)})`, true));
    const s = net.connect({ host: p.hostname.replace(/^\[|\]$/g, ''), port: Number(p.port || 80), signal });
    const target = `${net.isIP(host) === 6 ? `[${host}]` : host}:${port}`;
    let buf = Buffer.alloc(0), connected = false;
    const fail = (e) => { s.destroy(); ng(e); };
    const onError = (e) => fail(e.name === 'AbortError' && connected ? new NetError('応答がタイムアウトしました') : new NetError('プロキシとの通信に失敗しました', !connected));
    const onEnd = () => fail(new NetError('プロキシが接続を閉じました'));
    const onData = (c) => {
      buf = Buffer.concat([buf, c]);
      const i = buf.indexOf('\r\n\r\n');
      if (i < 0) { if (buf.length > 16384) fail(new NetError('プロキシの応答が不正です', true)); return; }
      const status = Number(/^HTTP\/1\.[01] (\d{3})/.exec(buf.toString('latin1', 0, 40))?.[1] ?? 0);
      // 403/407/429などは中継側の制限。502や504は相手につながらなかった場合
      if (status < 200 || status > 299) return fail(new NetError(`プロキシ経由で接続できませんでした (${status})`, ![502, 503, 504].includes(status)));
      s.off('data', onData); s.off('end', onEnd); s.off('error', onError); s.pause();
      if (buf.length > i + 4) s.unshift(buf.subarray(i + 4));
      ok(s);
    };
    s.on('error', onError); s.on('end', onEnd); s.on('data', onData);
    s.on('connect', () => {
      connected = true;
      const auth = p.username ? `Proxy-Authorization: Basic ${Buffer.from(`${decodeURIComponent(p.username)}:${decodeURIComponent(p.password)}`).toString('base64')}\r\n` : '';
      s.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n${auth}\r\n`);
    });
  });
}

/** allowPrivate / resolve / ports はテストとデモ専用。環境変数からは変更できない */
export function createNet({ allowPrivate = false, resolve, ports = { http: 80, https: 443 }, resolveTxt, timeout = 10_000, proxy = null, perMinute = 0, windowMs = 60_000 } = {}) {
  // 新しい接続の数を、どの1分間でもperMinute件までに抑える(0は無制限)。超えた分は、空くまで順番に待つ
  const opened = []; let turn = Promise.resolve();
  const slot = () => (turn = turn.then(async () => {
    if (!perMinute) return;
    while (opened.length >= perMinute) {
      const wait = opened[0] + windowMs - Date.now();
      if (wait > 0) await new Promise((ok) => setTimeout(ok, wait)); else opened.shift();
    }
    opened.push(Date.now());
  }));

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
    const ip = await pin(u.hostname); await slot();
    const signal = AbortSignal.timeout(timeout), port = secure ? ports.https : ports.http;
    // 中継時も検査済みのIPアドレスを指定する(名前で渡すと、中継側で別のIPに解決されるおそれがある)
    const raw = proxy && await openTunnel(proxy, ip, port, signal);
    const tlsOptions = { servername: u.hostname, rejectUnauthorized: false }; // 証明書の異常はtlsProbeで別に報告する。秘密情報は送らない
    return new Promise((ok, ng) => {
      const req = (secure && !raw ? https : http).request({
        host: ip, port, ...tlsOptions,
        path: u.pathname + u.search, method,
        ...(raw ? { createConnection: () => (secure ? tls.connect({ socket: raw, ...tlsOptions }) : raw) } : { agent: false }),
        signal,
        headers: { host: u.host, 'user-agent': 'SiteGuard/0.1 (security check requested by site owner)', accept: '*/*', 'accept-encoding': 'identity', ...headers },
      }, (res) => {
        const chunks = []; let size = 0;
        const done = () => ok({ url: u.href, status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).subarray(0, maxBytes).toString('utf8') });
        res.on('data', (c) => { chunks.push(c); size += c.length; if (size >= maxBytes) { done(); res.destroy(); } });
        res.on('end', done);
        res.on('error', ng);
      });
      if (raw && !secure) req.on('socket', (s) => s.resume()); // openTunnelが止めた受信を、受け取る準備ができてから再開する
      req.on('error', (e) => ng(new NetError(e.name === 'AbortError' || e.name === 'TimeoutError' ? '応答がタイムアウトしました' : `接続できませんでした (${e.code ?? e.message})`)));
      req.end();
    });
  }

  async function tlsProbe(host, options = {}) {
    const ip = await pin(host); await slot();
    const raw = proxy && await openTunnel(proxy, ip, ports.https, AbortSignal.timeout(timeout));
    return new Promise((ok, ng) => {
      let s;
      try {
        s = tls.connect({ ...(raw ? { socket: raw } : { host: ip, port: ports.https }), servername: host, rejectUnauthorized: false, ...options });
      } catch (e) { raw?.destroy(); return ng(e); }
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
