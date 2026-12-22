#!/usr/bin/env node
'use strict';
/*
 * SiteGuard 防御プログラム (依存パッケージなし / Node.js 18以降)
 *
 * 1) Node.jsアプリに組み込む (express.json()などの後、ルート定義の前に置く)
 *      const { siteguard } = require('./siteguard.cjs');
 *      app.use(siteguard({ endpoint: 'https://...', key: process.env.SITEGUARD_KEY }));
 *
 * 2) PHPやRubyなど、言語を問わずサイトの前に置く
 *      SITEGUARD_KEY=... node siteguard.cjs --upstream http://127.0.0.1:3000 --listen 8080 --endpoint https://...
 *
 * 管理サーバーに接続できない場合も、最後に受け取った設定で動き続ける。
 */
const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');

const DEFAULTS = { mode: 'monitor', rateLimit: 300, loginLimit: 10, loginPaths: ['/login', '/signin', '/wp-login.php'], blockedIps: [] };
const MAX_INSPECT = 128 * 1024;

// ---- 攻撃の検出 ---------------------------------------------------------
// 正規表現は、長い入力で処理が止まらないよう繰り返し回数に上限を付けている
const RULES = [
  ['sqli', /\bunion\s{1,9}(?:all\s{1,9}|distinct\s{1,9})?select\b/],
  ['sqli', /['"]\s{0,9}\)?\s{0,9}(?:or|and|\|\||&&)\s{0,9}\(?\s{0,9}['"]?\w{1,40}['"]?\s{0,9}(?:=|<|>|like\b)/],
  ['sqli', /['";]\s{0,9}(?:drop|truncate|alter)\s{1,9}table\b/],
  ['sqli', /;\s{0,9}(?:insert\s{1,9}into|delete\s{1,9}from|update\s{1,9}\w{1,60}\s{1,9}set)\b/],
  ['sqli', /\b(?:pg_sleep|benchmark|extractvalue|updatexml|load_file)\s{0,3}\(|['")]\s{0,9}(?:or|and|;)\s{0,9}sleep\s{0,3}\(|\bwaitfor\s{1,9}delay\b/],
  ['sqli', /\binformation_schema\s{0,3}\.|'\s{0,9}(?:--(?:\s|$)|#\s{0,9}$)/],
  ['xss', /<script[\s>/]/],
  ['xss', /<[a-z][^<>]{0,400}[\s/"']on[a-z]{3,24}\s{0,9}=/],
  ['xss', /(?:href|src|action|formaction)\s{0,9}=\s{0,9}["']?\s{0,9}javascript:|^\s{0,9}javascript:\S{0,200}[(`]/],
  ['xss', /<iframe[^<>]{0,400}\ssrcdoc\s{0,9}=/],
  ['traversal', /(?:\.\.[\\/]){2,}|\/etc\/(?:passwd|shadow)\b|\x00/],
  ['traversal', /\b(?:php:\/\/(?:filter|input)|file:\/\/\/|phar:\/\/|expect:\/\/)/],
  ['command', /[;|&`]\s{0,9}(?:cat|wget|curl|nc|bash|sh|powershell|whoami|uname)(?:\s{1,9}(?:[-/|;&]|https?:)|\s{0,9}$)/],
  ['command', /\$\(\s{0,9}(?:cat|curl|wget|id|whoami|bash|sh|uname)\b/],
  ['jndi', /\$\{\s{0,9}(?:jndi:|\$\{|(?:lower|upper|env|::-)[^}]{0,60}\})/],
];
const PROBE = /^\/+(?:\.env(?:\.|$)|\.git(?:\/|$)|\.svn\/|\.aws\/|\.ssh\/|wp-config\.php\.|phpinfo\.php$|(?:backup|dump|database)\.(?:sql|zip|tar\.gz)$|vendor\/phpunit\/)/;
const SCANNER_UA = /\b(?:sqlmap|nikto|masscan|acunetix|wpscan|dirbuster|gobuster|nuclei|havij)\b/i;

function decode(s) {
  let v = s;
  for (let i = 0; i < 2 && v.includes('%'); i++) {
    // 壊れた%表記が混ざっていても、読める部分は復号する
    const n = v.replace(/(?:%[0-9a-f]{2})+/gi, (m) => { try { return decodeURIComponent(m); } catch { return Buffer.from(m.replace(/%/g, ''), 'hex').toString('latin1'); } });
    if (n === v) break;
    v = n;
  }
  return v;
}
const normalize = (s) => decode(s).toLowerCase().replace(/\/\*.{0,200}?\*\//gs, ' ');

function matchValue(raw) {
  const s = normalize(String(raw));
  for (const [rule, re] of RULES) if (re.test(s)) return rule;
  return null;
}
function* leaves(v, key = '', depth = 0) {
  if (depth > 12) return;
  if (typeof v === 'string') yield [key, v];
  else if (v && typeof v === 'object') for (const k of Object.keys(v)) { yield [`${key}(name)`, k]; yield* leaves(v[k], key ? `${key}.${k}` : k, depth + 1); }
}
function* formPairs(text) {
  for (const p of text.split('&')) {
    const i = p.indexOf('='), dec = (x) => decode(x.replace(/\+/g, ' '));
    const k = dec(i < 0 ? p : p.slice(0, i));
    yield ['(name)', k];
    if (i >= 0) yield [k, dec(p.slice(i + 1))];
  }
}

/** @returns {{rule:string, where:string}|null} */
function inspect({ url = '/', headers = {}, body, rawBody }) {
  const q = url.indexOf('?');
  const path = q < 0 ? url : url.slice(0, q);
  if (PROBE.test(normalize(path))) return { rule: 'probe', where: 'path' };
  if (SCANNER_UA.test(headers['user-agent'] || '')) return { rule: 'scanner', where: 'user-agent' };
  let budget = MAX_INSPECT;
  const test = (where, value) => {
    if (budget <= 0) return null;
    const v = value.slice(0, budget); budget -= v.length;
    const rule = matchValue(v);
    return rule ? { rule, where: where.slice(0, 80) } : null;
  };
  let hit = test('path', path);
  if (hit) return hit;
  if (q >= 0) for (const [k, v] of formPairs(url.slice(q + 1))) if ((hit = test(`query:${k}`, v))) return hit;
  for (const h of ['user-agent', 'referer', 'x-forwarded-host', 'x-api-version']) {
    // Refererは正規のURLなので、JNDIだけを調べる
    if (headers[h] && RULES.at(-1)[1].test(normalize(String(headers[h]).slice(0, 4096)))) return { rule: 'jndi', where: h };
  }
  if (body && typeof body === 'object' && !Buffer.isBuffer(body)) {
    for (const [k, v] of leaves(body)) if ((hit = test(`body:${k}`, v))) return hit;
  } else if (rawBody && rawBody.length) {
    const type = headers['content-type'] || '', text = rawBody.toString('utf8');
    if (/json/i.test(type)) {
      let j; try { j = JSON.parse(text); } catch { return test('body', text); }
      if (typeof j === 'string') return test('body', j);
      for (const [k, v] of leaves(j)) if ((hit = test(`body:${k}`, v))) return hit;
    } else if (/x-www-form-urlencoded/i.test(type)) {
      for (const [k, v] of formPairs(text)) if ((hit = test(`body:${k}`, v))) return hit;
    } else if (/multipart\/form-data/i.test(type)) {
      // ファイルの中身は誤検知が多いので、通常の入力欄だけを調べる
      const b = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(type);
      if (b) for (const part of text.split(`--${b[1] || b[2]}`)) {
        const i = part.indexOf('\r\n\r\n'); if (i < 0) continue;
        const head = part.slice(0, i);
        const name = (/\bname="([^"]*)"/i.exec(head) || [])[1] || '';
        const file = (/\bfilename="([^"]*)"/i.exec(head) || [])[1];
        if ((hit = test(`body:${name}`, file === undefined ? part.slice(i + 4) : file))) return hit;
      }
    } else if (/^text\/|xml/i.test(type)) return test('body', text);
  }
  return null;
}

// ---- 回数制限 -----------------------------------------------------------
class Counter {
  constructor(windowMs, max = 50000) { this.w = windowMs; this.max = max; this.m = new Map(); }
  hit(key, now = Date.now()) {
    let e = this.m.get(key);
    if (!e || now >= e.reset) {
      if (this.m.size >= this.max) { for (const [k, v] of this.m) if (now >= v.reset) this.m.delete(k); if (this.m.size >= this.max) this.m.delete(this.m.keys().next().value); }
      e = { n: 0, reset: now + this.w }; this.m.set(key, e);
    }
    e.n++; return e;
  }
}
const cleanIp = (ip) => String(ip || '').trim().replace(/^::ffff:(?=\d+\.)/, '');
/** IPv6は1契約に/64が割り当てられるため、/64単位で数える */
function ipKey(ip) {
  if (!ip.includes(':')) return ip;
  const [a, b] = ip.split('::'); const l = a ? a.split(':') : [], r = b ? b.split(':') : [];
  const full = b === undefined ? l : [...l, ...Array(Math.max(0, 8 - l.length - r.length)).fill('0'), ...r];
  return `${full.slice(0, 4).map((x) => x.replace(/^0+(?=.)/, '')).join(':')}::/64`;
}

// ---- 本体 ---------------------------------------------------------------
function createGuard({ endpoint, key, trustProxy = 0, config = {}, syncMs = 15000, log = console } = {}) {
  let cfg = { ...DEFAULTS, ...config };
  const keyHash = key ? crypto.createHash('sha256').update(key).digest('hex') : null;
  const perMinute = new Counter(60e3), logins = new Counter(5 * 60e3), strikes = new Counter(10 * 60e3), banned = new Map();
  let queue = [], dropped = 0, warned = false;

  const clientIp = (req) => {
    const direct = cleanIp(req.socket.remoteAddress);
    if (!trustProxy) return direct;
    const list = String(req.headers['x-forwarded-for'] || '').split(',').map(cleanIp).filter(Boolean);
    return list[list.length - trustProxy] || direct;
  };
  const report = (e) => { if (queue.length < 1000) queue.push({ at: Date.now(), ...e }); else dropped++; };

  function ownScan(req) {
    const [ts, mac] = String(req.headers['x-siteguard-scan'] || '').split('.');
    if (!keyHash || !mac || !(Math.abs(Date.now() - Number(ts)) < 5 * 60e3)) return false;
    const host = String(req.headers.host || '').split(':')[0].toLowerCase();
    const want = Buffer.from(crypto.createHmac('sha256', keyHash).update(`${ts}.${host}`).digest('hex')), got = Buffer.from(mac);
    return got.length === want.length && crypto.timingSafeEqual(got, want);
  }

  /** 遮断する場合は{status, id, retry}、通す場合はnull */
  function check(req, { body, rawBody } = {}) {
    if (ownScan(req)) return null;
    const ip = clientIp(req), k = ipKey(ip), now = Date.now(), url = req.originalUrl || req.url || '/';
    const path = url.split('?')[0], blocking = cfg.mode === 'block';
    const deny = (rule, where, status, retry, quiet) => {
      const id = crypto.randomBytes(6).toString('hex');
      if (!quiet) report({ id, ip, method: req.method, path: path.slice(0, 300), rule, where, action: blocking ? 'block' : 'monitor' });
      return blocking ? { status, id, retry } : null;
    };
    if (cfg.blockedIps.includes(ip)) return deny('blocklist', 'ip', 403);
    const until = banned.get(k);
    if (until) { if (until > now && blocking) return { status: 403, id: 'banned' }; if (until <= now) banned.delete(k); }

    const r = perMinute.hit(k, now);
    if (r.n > cfg.rateLimit) { const d = deny('rate', 'ip', 429, Math.ceil((r.reset - now) / 1000), r.n !== cfg.rateLimit + 1); if (d) return d; }
    const p = decode(path).toLowerCase().replace(/\/+$/, '') || '/';
    if (req.method === 'POST' && cfg.loginPaths.some((x) => x.toLowerCase().replace(/\/+$/, '') === p)) {
      const l = logins.hit(k, now);
      if (l.n > cfg.loginLimit) { const d = deny('login', path.slice(0, 80), 429, Math.ceil((l.reset - now) / 1000), l.n !== cfg.loginLimit + 1); if (d) return d; }
    }
    const hit = inspect({ url, headers: req.headers, body, rawBody });
    if (!hit) return null;
    // 10分間に10回攻撃を検出したIPは、15分間すべて遮断する
    if (blocking && strikes.hit(k, now).n >= 10) {
      if (banned.size > 50000) banned.clear();
      banned.set(k, now + 15 * 60e3);
      report({ ip, method: req.method, path: path.slice(0, 300), rule: 'ban', where: 'ip', action: 'block' });
    }
    return deny(hit.rule, hit.where, 403);
  }

  function respond(res, d) {
    const msg = d.status === 429 ? 'アクセスが集中しています。しばらく待ってからお試しください。' : 'このリクエストは安全のため遮断されました。';
    const html = `<!doctype html><html lang="ja"><meta charset="utf-8"><title>${d.status}</title><p>${msg}</p><p>問い合わせ番号: ${d.id}</p></html>`;
    res.writeHead(d.status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(html), ...(d.retry ? { 'retry-after': String(d.retry) } : {}), connection: 'close' });
    res.end(html);
  }

  async function sync() {
    if (!endpoint || !key) return;
    const events = queue.splice(0, 200);
    try {
      const r = await fetch(`${endpoint.replace(/\/$/, '')}/api/guard/sync`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${key}` }, body: JSON.stringify({ events, dropped }), signal: AbortSignal.timeout(8000), redirect: 'error' });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const c = (await r.json()).config; dropped = 0; warned = false;
      cfg = {
        mode: c.mode === 'block' ? 'block' : 'monitor',
        rateLimit: c.rateLimit > 0 ? c.rateLimit : DEFAULTS.rateLimit, loginLimit: c.loginLimit > 0 ? c.loginLimit : DEFAULTS.loginLimit,
        loginPaths: Array.isArray(c.loginPaths) ? c.loginPaths.map(String) : DEFAULTS.loginPaths, blockedIps: Array.isArray(c.blockedIps) ? c.blockedIps.map(String) : [],
      };
    } catch (e) {
      queue = [...events, ...queue].slice(0, 1000);
      if (!warned) { warned = true; log.warn(`[siteguard] 管理サーバーと同期できません(現在の設定で継続します): ${e.message}`); }
    }
  }
  const timer = setInterval(sync, syncMs); timer.unref();
  const ready = sync();
  return { check, respond, sync, ready, clientIp, trustProxy, get config() { return cfg; }, close: () => clearInterval(timer) };
}

function siteguard(options) {
  const g = createGuard(options);
  const mw = (req, res, next) => {
    const d = g.check(req, { body: req.body });
    delete req.headers['x-siteguard-scan'];
    if (d) return g.respond(res, d);
    next();
  };
  mw.guard = g;
  return mw;
}

const HOP = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'proxy-connection'];
function strip(headers) {
  const h = { ...headers };
  for (const n of String(h.connection || '').split(',')) delete h[n.trim().toLowerCase()];
  for (const n of HOP) delete h[n];
  return h;
}

function createProxy({ upstream, ...options }) {
  const g = createGuard(options), up = new URL(upstream), lib = up.protocol === 'https:' ? https : http;
  const agent = new lib.Agent({ keepAlive: true, maxSockets: 256 });
  const target = (req, headers) => ({ protocol: up.protocol, hostname: up.hostname.replace(/^\[|\]$/g, ''), port: up.port, servername: up.hostname, method: req.method, path: req.url, headers });
  const forwardHeaders = (req) => {
    const h = strip(req.headers); delete h['x-siteguard-scan'];
    const ip = cleanIp(req.socket.remoteAddress);
    // 手前に信頼できるプロキシがなければ、利用者が送ったX-Forwarded系は捨てる
    h['x-forwarded-for'] = g.trustProxy && req.headers['x-forwarded-for'] ? `${req.headers['x-forwarded-for']}, ${ip}` : ip;
    if (!g.trustProxy) { delete h.forwarded; delete h['x-real-ip']; h['x-forwarded-proto'] = 'http'; h['x-forwarded-host'] = req.headers.host || ''; }
    return h;
  };
  const badGateway = (res) => { if (res.headersSent) return res.destroy(); res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' }); res.end('サイトに接続できませんでした。'); };

  const server = http.createServer(async (req, res) => {
    try {
      if (!req.url.startsWith('/')) { res.writeHead(400).end(); return; }
      // 検査に必要な分だけ溜め、残りはそのまま流す
      const chunks = []; let size = 0, ended = false;
      await new Promise((ok, ng) => {
        const data = (c) => { chunks.push(c); size += c.length; if (size >= MAX_INSPECT) { req.pause(); off(); ok(); } };
        const end = () => { ended = true; off(); ok(); };
        const err = (e) => { off(); ng(e || new Error('aborted')); };
        const off = () => { req.off('data', data); req.off('end', end); req.off('error', err); req.off('close', err); };
        req.on('data', data); req.on('end', end); req.on('error', err); req.on('close', err);
      });
      const rawBody = Buffer.concat(chunks);
      const d = g.check(req, { rawBody });
      if (d) return g.respond(res, d);
      const headers = forwardHeaders(req);
      // 本文の長さを必ず明示する(リクエストスマグリング対策)
      if (ended) { delete headers['content-length']; if (size || !['GET', 'HEAD', 'OPTIONS'].includes(req.method)) headers['content-length'] = String(size); }
      else if (!headers['content-length']) headers['transfer-encoding'] = 'chunked';
      const out = lib.request({ ...target(req, headers), agent }, (r) => {
        res.writeHead(r.statusCode, r.statusMessage, strip(r.headers));
        r.on('error', () => res.destroy()); r.on('aborted', () => res.destroy());
        r.pipe(res);
      });
      out.on('error', () => badGateway(res));
      res.on('close', () => { if (!res.writableFinished) out.destroy(); });
      if (ended) out.end(rawBody);
      else { out.write(rawBody); req.pipe(out); }
    } catch { badGateway(res); }
  });

  server.on('upgrade', (req, socket, head) => {
    socket.on('error', () => socket.destroy());
    if (!req.url.startsWith('/') || g.check(req)) return socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
    const out = lib.request(target(req, { ...forwardHeaders(req), connection: 'Upgrade', upgrade: req.headers.upgrade }));
    out.on('upgrade', (r, s, h) => {
      const raw = r.rawHeaders; let t = `HTTP/1.1 101 ${r.statusMessage}\r\n`;
      for (let i = 0; i < raw.length; i += 2) t += `${raw[i]}: ${raw[i + 1]}\r\n`;
      socket.write(`${t}\r\n`); if (h.length) socket.write(h); if (head.length) s.write(head);
      s.on('error', () => socket.destroy()); socket.on('close', () => s.destroy()); s.on('close', () => socket.destroy());
      s.pipe(socket).pipe(s);
    });
    out.on('response', (r) => { r.resume(); socket.end(`HTTP/1.1 ${r.statusCode} ${r.statusMessage}\r\nConnection: close\r\n\r\n`); });
    out.on('error', () => socket.destroy());
    out.end();
  });
  server.guard = g;
  server.on('close', () => { g.close(); agent.destroy(); });
  return server;
}

module.exports = { siteguard, createGuard, createProxy, inspect };

if (require.main === module) {
  const a = process.argv.slice(2), arg = (n, d) => { const i = a.indexOf(`--${n}`); return i >= 0 ? a[i + 1] : d; };
  const upstream = arg('upstream'), endpoint = arg('endpoint', process.env.SITEGUARD_ENDPOINT), key = process.env.SITEGUARD_KEY;
  if (!upstream || !endpoint || !key) {
    console.error('使い方: SITEGUARD_KEY=キー node siteguard.cjs --upstream http://127.0.0.1:3000 --endpoint https://管理サーバー [--listen 8080] [--host 127.0.0.1] [--trust-proxy 1]');
    process.exit(1);
  }
  const port = Number(arg('listen', 8080)), host = arg('host', '127.0.0.1');
  createProxy({ upstream, endpoint, key, trustProxy: Number(arg('trust-proxy', 0)) }).listen(port, host, () => console.log(`[siteguard] http://${host}:${port} -> ${upstream}`));
}
