import express from 'express';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { createNet, normalizeHost } from './net.js';
import { verifyOwnership } from './verify.js';
import { scan } from './scanner/index.js';
import { hashPassword, verifyPassword, createSession, sessionUser, endSession, sha256, randomToken, Limiter } from './auth.js';
import { PLANS, planOf } from './plans.js';
import * as v from './views.js';

const file = (p) => fileURLToPath(new URL(p, import.meta.url));
export const LIMITS = { eventsPerSite: 5000, concurrency: 3 };
export const GUARD_DEFAULTS = { mode: 'monitor', rateLimit: 300, loginLimit: 10, loginPaths: ['/login', '/signin', '/wp-login.php'], blockedIps: [] };
const RULES = ['sqli', 'xss', 'traversal', 'command', 'jndi', 'probe', 'scanner', 'rate', 'login', 'blocklist', 'ban'];

export function createApp({ db, publicUrl, trustProxy = 0, net: outbound = createNet(), normalize = normalizeHost, guard = false, inviteCode = '', oidc = null, admins = new Set() }) {
  const app = express(), secure = publicUrl.startsWith('https:'), origin = new URL(publicUrl).origin;
  const COOKIE = secure ? '__Host-sg' : 'sg';
  app.disable('x-powered-by');
  app.set('trust proxy', trustProxy);

  app.use((req, res, next) => {
    res.set({
      'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
      'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', 'X-Frame-Options': 'DENY', 'Cross-Origin-Opener-Policy': 'same-origin',
      ...(secure ? { 'Strict-Transport-Security': 'max-age=31536000' } : {}),
    });
    next();
  });
  app.use(express.static(file('../public'), { index: false }));
  // 防御機能は準備中。guardが無効な間は、関係する画面もAPIも存在しないものとして扱う
  if (!guard) app.use(['/downloads', '/api/guard', '/sites/:id/guard'], (req, res) => res.status(404).send(v.message('ページが見つかりません', 'URLを確認してください。')));
  app.get('/downloads/siteguard.cjs', (req, res) => res.download(file('../guard/siteguard.cjs')));
  app.get('/healthz', (req, res) => res.send('ok'));

  // ---- 防御プログラムとの同期(キー認証。Cookieは使わない) ----
  const syncLimit = new Limiter(30, 60e3), badKey = new Limiter(30, 60e3);
  const insertEvent = db.prepare('INSERT INTO events (site_id, ref, at, ip, method, path, rule, location, action) VALUES (?,?,?,?,?,?,?,?,?)');
  app.post('/api/guard/sync', (req, res, next) => {
    const key = /^Bearer (sg_[\w-]{20,80})$/.exec(req.get('authorization') ?? '')?.[1];
    req.site = key && db.prepare('SELECT * FROM sites WHERE guard_key_hash = ?').get(sha256(key));
    if (!req.site) return res.status(badKey.take(req.ip) ? 401 : 429).json({ error: 'invalid key' });
    if (!syncLimit.take(req.site.id)) return res.status(429).json({ error: 'too many requests' });
    next();
  }, express.json({ limit: '512kb' }), (req, res) => {
    const now = Date.now(), str = (x, n) => (typeof x === 'string' ? x.slice(0, n) : '');
    const events = Array.isArray(req.body?.events) ? req.body.events.slice(0, 200) : [];
    db.exec('BEGIN');
    try {
      for (const e of events) {
        if (!RULES.includes(e?.rule)) continue;
        const at = Number.isFinite(e.at) ? Math.min(now, Math.max(now - 864e5, Math.trunc(e.at))) : now;
        insertEvent.run(req.site.id, str(e.id, 20), at, net.isIP(str(e.ip, 60)) ? e.ip : '', str(e.method, 10), str(e.path, 300), e.rule, str(e.where, 80), e.action === 'block' ? 'block' : 'monitor');
      }
      db.prepare('UPDATE sites SET guard_seen_at = ? WHERE id = ?').run(now, req.site.id);
      if (events.length) db.prepare('DELETE FROM events WHERE site_id = ? AND id NOT IN (SELECT id FROM events WHERE site_id = ? ORDER BY id DESC LIMIT ?)').run(req.site.id, req.site.id, LIMITS.eventsPerSite);
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    res.json({ config: guardConfig(req.site) });
  });

  // ---- 画面 ----
  app.use(express.urlencoded({ extended: false, limit: '20kb' }));
  app.use((req, res, next) => {
    // CSRF対策: 変更操作は自サイトの画面から送られたものだけを受け付ける
    // 公開環境がno-referrerを付け足すとOriginがnullになるため、ブラウザーが付け、ページからは偽れないSec-Fetch-Siteでも判定する
    const from = req.get('origin'), own = from === origin || ((!from || from === 'null') && req.get('sec-fetch-site') === 'same-origin');
    if (!['GET', 'HEAD'].includes(req.method) && !own) return res.status(403).send(v.message('操作を受け付けられませんでした', 'ページを開き直してから、もう一度お試しください。'));
    const m = new RegExp(`(?:^|;\\s*)${COOKIE}=([\\w-]+)`).exec(req.get('cookie') ?? '');
    req.token = m?.[1]; req.user = sessionUser(db, req.token);
    // メールアドレスの持ち主だと確認できるVOCALINK ACCOUNTでのログインに限る
    if (req.user) req.user.admin = Boolean(oidc && req.user.vocalink_id && admins.has(req.user.email));
    res.set('Cache-Control', 'no-store');
    next();
  });
  const setCookie = (res, t) => res.cookie(COOKIE, t, { httpOnly: true, secure, sameSite: 'lax', path: '/', maxAge: 7 * 864e5 });
  const field = (req, n) => (typeof req.body?.[n] === 'string' ? req.body[n] : '');

  app.get('/', (req, res) => (req.user ? res.redirect('/sites') : res.send(v.landing(guard))));
  const loginIp = new Limiter(30, 15 * 60e3), loginAccount = new Limiter(10, 15 * 60e3), registerIp = new Limiter(10, 3600e3);
  const inviteOk = (req) => !inviteCode || sha256(field(req, 'invite').trim()) === sha256(inviteCode);
  if (oidc) vocalinkLogin(); else passwordLogin();

  function vocalinkLogin() {
    const LOGIN = secure ? '__Host-sg-login' : 'sg-login', loginCookie = { httpOnly: true, secure, sameSite: 'lax', path: '/' };
    const page = (res, status, extra) => res.status(status).send(v.vocalinkForm({ invite: Boolean(inviteCode), ...extra }));
    // ログインを始めたブラウザーだけが完了できるよう、stateをCookieとも照合する
    const begin = (res, mayRegister) => {
      const state = randomToken(), nonce = randomToken(), verifier = randomToken();
      db.prepare('DELETE FROM logins WHERE expires_at < ?').run(Date.now());
      db.prepare('INSERT INTO logins VALUES (?,?,?,?,?)').run(sha256(state), verifier, nonce, mayRegister ? 1 : 0, Date.now() + 15 * 60e3);
      res.cookie(LOGIN, state, { ...loginCookie, maxAge: 15 * 60e3 });
      return oidc.authorizeUrl({ state, nonce, verifier });
    };
    app.get('/login', (req, res) => (req.user ? res.redirect('/sites') : page(res, 200, { kind: 'login' })));
    app.get('/register', (req, res) => (req.user ? res.redirect('/sites') : page(res, 200, { kind: 'register' })));
    app.get('/auth/start', (req, res) => {
      if (!loginIp.take(req.ip)) return page(res, 429, { kind: 'login', error: '試行回数が多すぎます。15分ほど待ってからお試しください。' });
      res.redirect(303, begin(res, false));
    });
    app.post('/register', (req, res) => {
      if (!registerIp.take(req.ip)) return page(res, 429, { kind: 'register', error: '登録の試行回数が多すぎます。1時間ほど待ってからお試しください。' });
      if (!inviteOk(req)) return page(res, 403, { kind: 'register', error: '招待コードが違います。' });
      if (field(req, 'agree') !== 'yes') return page(res, 400, { kind: 'register', error: '管理権限のあるサイトだけを登録することに同意してください。' });
      // フォーム送信からの外部転送はCSP(form-action)で止まるため、画面を1枚はさんで移動する
      const url = begin(res, true);
      res.set('Refresh', `0; url=${url}`).send(v.goVocalink(url));
    });
    app.get('/auth/callback', async (req, res) => {
      const q = (n) => (typeof req.query[n] === 'string' ? req.query[n] : ''), fail = (c, error, kind = 'login') => page(res, c, { kind, error });
      const state = q('state'), cookie = new RegExp(`(?:^|;\\s*)${LOGIN}=([\\w-]+)`).exec(req.get('cookie') ?? '')?.[1];
      res.clearCookie(LOGIN, loginCookie);
      const retry = 'ログインの受付期限が切れたか、別の画面で始めたログインです。もう一度お試しください。';
      if (!state || state !== cookie) return fail(400, retry);
      const l = db.prepare('DELETE FROM logins WHERE id = ? RETURNING *').get(sha256(state));
      if (!l || l.expires_at < Date.now()) return fail(400, retry);
      if (!q('code')) return fail(400, q('error') === 'access_denied' ? 'ログインをキャンセルしました。' : 'VOCALINK ACCOUNTでログインできませんでした。もう一度お試しください。');
      let c;
      try { c = await oidc.exchange({ code: q('code'), verifier: l.verifier, nonce: l.nonce }); } catch (e) {
        console.error('vocalink login:', e.message);
        return fail(502, 'VOCALINK ACCOUNTとの通信に失敗しました。時間をおいてもう一度お試しください。');
      }
      const email = typeof c.email === 'string' ? c.email.trim().toLowerCase() : '';
      if (!email || c.email_verified !== true) return fail(403, 'VOCALINK ACCOUNTのメールアドレスが確認されていません。確認を済ませてからお試しください。');
      let u = db.prepare('SELECT * FROM users WHERE vocalink_id = ?').get(c.sub);
      if (u) db.prepare('UPDATE OR IGNORE users SET email = ? WHERE id = ?').run(email, u.id);
      else {
        u = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
        if (u?.vocalink_id) return fail(409, 'このメールアドレスは、別のVOCALINK ACCOUNTで登録されています。管理者に連絡してください。');
        if (u) {
          // 以前のパスワード登録を引き継ぐ。メールを確認していない時期の登録なので、古いログインはすべて切る
          db.prepare("UPDATE users SET vocalink_id = ?, password = '' WHERE id = ?").run(c.sub, u.id);
          db.prepare('DELETE FROM sessions WHERE user_id = ?').run(u.id);
        } else {
          if (!l.may_register) return fail(403, inviteCode ? 'はじめて使う方は、招待コードを入力して登録してください。' : 'はじめて使う方は、内容を確認して登録してください。', 'register');
          u = { id: Number(db.prepare("INSERT INTO users (email, password, created_at, vocalink_id) VALUES (?,'',?,?)").run(email, Date.now(), c.sub).lastInsertRowid) };
        }
      }
      endSession(db, req.token);
      setCookie(res, createSession(db, u.id)); res.redirect(303, '/sites');
    });
  }

  // VOCALINK ACCOUNTとの連携を設定していない場合(開発時など)だけ使う
  function passwordLogin() {
  app.get('/login', (req, res) => (req.user ? res.redirect('/sites') : res.send(v.authForm('login'))));
  app.get('/register', (req, res) => (req.user ? res.redirect('/sites') : res.send(v.authForm('register', { invite: Boolean(inviteCode) }))));
  app.post('/login', async (req, res) => {
    const email = field(req, 'email').trim().toLowerCase(), pw = field(req, 'password').slice(0, 200);
    if (!loginIp.take(req.ip) || !loginAccount.take(`${req.ip}|${email}`)) return res.status(429).send(v.authForm('login', { email, error: '試行回数が多すぎます。15分ほど待ってからお試しください。' }));
    const u = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!(await verifyPassword(pw, u?.password))) return res.status(401).send(v.authForm('login', { email, error: 'メールアドレスかパスワードが違います。' }));
    setCookie(res, createSession(db, u.id)); res.redirect(303, '/sites');
  });
  app.post('/register', async (req, res) => {
    const email = field(req, 'email').trim().toLowerCase(), pw = field(req, 'password');
    const fail = (c, error) => res.status(c).send(v.authForm('register', { email, error, invite: Boolean(inviteCode) }));
    if (!registerIp.take(req.ip)) return fail(429, '登録の試行回数が多すぎます。1時間ほど待ってからお試しください。');
    if (!inviteOk(req)) return fail(403, '招待コードが違います。');
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail(400, 'メールアドレスの形式を確認してください。');
    if (pw.length < 12 || pw.length > 200) return fail(400, 'パスワードは12文字以上200文字以内にしてください。');
    if (field(req, 'agree') !== 'yes') return fail(400, '管理権限のあるサイトだけを登録することに同意してください。');
    const hash = await hashPassword(pw);
    const r = db.prepare('INSERT OR IGNORE INTO users (email, password, created_at) VALUES (?,?,?)').run(email, hash, Date.now());
    if (!r.changes) return fail(409, 'このメールアドレスでは登録できません。登録済みの場合はログインしてください。');
    setCookie(res, createSession(db, Number(r.lastInsertRowid))); res.redirect(303, '/sites');
  });
  }
  app.post('/logout', (req, res) => { endSession(db, req.token); res.clearCookie(COOKIE, { path: '/', secure, httpOnly: true, sameSite: 'lax' }); res.redirect(303, '/'); });

  // ---- 退会 ----
  const deleteLimit = new Limiter(10, 15 * 60e3);
  const siteCount = (id) => db.prepare('SELECT COUNT(*) n FROM sites WHERE user_id = ?').get(id).n;
  const scanCount = (id) => db.prepare('SELECT COUNT(*) n FROM scan_usage WHERE user_id = ? AND at > ?').get(id, Date.now() - 864e5).n;
  const accountPage = (req, error) => v.account(req.user, { vocalink: Boolean(oidc), error, sites: siteCount(req.user.id), scans: scanCount(req.user.id) });
  app.get('/account', (req, res) => (req.user ? res.send(accountPage(req)) : res.redirect('/login')));
  app.post('/account/delete', async (req, res) => {
    if (!req.user) return res.redirect(303, '/login');
    if (!deleteLimit.take(req.user.id)) return res.status(429).send(accountPage(req, '試行回数が多すぎます。15分ほど待ってからお試しください。'));
    if (field(req, 'email').trim().toLowerCase() !== req.user.email) return res.status(400).send(accountPage(req, 'メールアドレスが一致しません。退会していません。'));
    if (!oidc) {
      const { password } = db.prepare('SELECT password FROM users WHERE id = ?').get(req.user.id);
      if (!(await verifyPassword(field(req, 'password').slice(0, 200), password))) return res.status(403).send(accountPage(req, 'パスワードが違います。退会していません。'));
    }
    // サイト、診断結果、ログイン情報もまとめて消える(ON DELETE CASCADE)
    db.prepare('DELETE FROM users WHERE id = ?').run(req.user.id);
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    res.clearCookie(COOKIE, { path: '/', secure, httpOnly: true, sameSite: 'lax' });
    res.send(v.deleted(Boolean(oidc)));
  });

  // ---- 管理画面(管理者以外には、存在しないものとして扱う) ----
  app.use('/admin', (req, res, next) => (req.user?.admin ? next() : res.status(404).send(v.message('ページが見つかりません', 'URLを確認してください。', req.user))));
  app.get('/admin', (req, res) => res.send(v.admin(req.user, db.prepare('SELECT u.id, u.email, u.plan, u.created_at, (SELECT COUNT(*) FROM sites s WHERE s.user_id = u.id) AS sites FROM users u ORDER BY u.id DESC LIMIT 500').all())));
  app.post('/admin/users/:id/plan', (req, res) => {
    const plan = field(req, 'plan');
    if (!Object.hasOwn(PLANS, plan) || !/^\d{1,12}$/.test(req.params.id)) return res.status(400).send(v.message('変更できませんでした', '管理画面を開き直してください。', req.user));
    db.prepare('UPDATE users SET plan = ? WHERE id = ?').run(plan, Number(req.params.id));
    res.redirect(303, '/admin');
  });

  app.use('/sites', (req, res, next) => (req.user ? next() : res.redirect(303, '/login')));
  const lastScan = db.prepare('SELECT * FROM scans WHERE site_id = ? ORDER BY id DESC LIMIT 1');
  const siteList = (req, extra) => v.sites(req.user, db.prepare('SELECT * FROM sites WHERE user_id = ? ORDER BY id').all(req.user.id).map((s) => ({ ...s, guard, scan: lastScan.get(s.id), config: guardConfig(s) })), extra);
  app.get('/sites', (req, res) => res.send(siteList(req)));
  app.post('/sites', (req, res) => {
    const value = field(req, 'host'), host = normalize(value), fail = (error) => res.status(400).send(siteList(req, { error, value: value.slice(0, 300) }));
    if (!host) return fail('公開されているドメイン名を入力してください。IPアドレスやポート番号付きのURLは登録できません。');
    const plan = planOf(req.user);
    if (siteCount(req.user.id) >= plan.sites) return fail(`${plan.name}で登録できるサイトは${plan.sites}件までです。`);
    const r = db.prepare('INSERT OR IGNORE INTO sites (user_id, host, token, created_at) VALUES (?,?,?,?)').run(req.user.id, host, `siteguard-verify=${randomToken(24)}`, Date.now());
    if (!r.changes) return fail('このサイトは登録済みです。');
    res.redirect(303, `/sites/${r.lastInsertRowid}`);
  });

  app.param('site', (req, res, next, id) => {
    // 他人のサイトは、存在するかどうかも含めて見せない
    req.site = req.user && /^\d{1,12}$/.test(id) && db.prepare('SELECT * FROM sites WHERE id = ? AND user_id = ?').get(Number(id), req.user.id);
    if (req.site) req.site.guard = guard;
    return req.site ? next() : res.status(404).send(v.message('ページが見つかりません', 'URLを確認してください。', req.user));
  });

  // プランの範囲外になった診断結果は、消さずに見せないだけにする
  const history = (req) => {
    const p = planOf(req.user);
    return db.prepare('SELECT * FROM scans WHERE site_id = ? AND created_at > ? ORDER BY id DESC LIMIT ?').all(req.site.id, p.historyDays ? Date.now() - p.historyDays * 864e5 : 0, p.history);
  };
  const sitePage = (req, error) => v.site(req.user, req.site, history(req), { error });
  app.get('/sites/:site', (req, res) => res.send(sitePage(req)));
  app.post('/sites/:site/delete', (req, res) => { db.prepare('DELETE FROM sites WHERE id = ?').run(req.site.id); res.redirect(303, '/sites'); });

  const verifyLimit = new Limiter(20, 10 * 60e3);
  app.post('/sites/:site/verify', async (req, res) => {
    if (!verifyLimit.take(req.user.id)) return res.status(429).send(sitePage(req, '確認の回数が多すぎます。10分ほど待ってからお試しください。'));
    if (!(await verifyOwnership(outbound, req.site.host, req.site.token))) return res.status(400).send(sitePage(req, '確認用の文字列が見つかりませんでした。DNSの場合は、反映まで時間がかかることがあります。'));
    db.prepare('UPDATE sites SET verified_at = ? WHERE id = ?').run(Date.now(), req.site.id);
    res.redirect(303, `/sites/${req.site.id}`);
  });

  // ---- 診断の実行待ち ----
  const queue = []; let running = 0;
  async function pump() {
    while (running < LIMITS.concurrency && queue.length) {
      const id = queue.shift(); running++;
      runScan(id).catch((e) => console.error('scan', id, e)).finally(() => { running--; pump(); });
    }
  }
  async function runScan(id) {
    const site = db.prepare('SELECT s.* FROM sites s JOIN scans c ON c.site_id = s.id WHERE c.id = ?').get(id);
    if (!site) return;
    db.prepare("UPDATE scans SET status = 'running' WHERE id = ?").run(id);
    try {
      // 所有者が変わっている場合があるので、診断のたびに確認し直す
      if (!(await verifyOwnership(outbound, site.host, site.token))) {
        db.prepare('UPDATE sites SET verified_at = NULL WHERE id = ?').run(site.id);
        throw new Error('所有確認用の文字列が見つからないため、診断を中止しました。所有確認をやり直してください。');
      }
      const r = await scan(outbound, site.host, { guardKeyHash: site.guard_key_hash });
      db.prepare("UPDATE scans SET status='done', score=?, grade=?, findings=?, finished_at=? WHERE id=?").run(r.score, r.grade, JSON.stringify(r.findings), Date.now(), id);
    } catch (e) {
      db.prepare("UPDATE scans SET status='failed', error=?, finished_at=? WHERE id=?").run(String(e.message).slice(0, 300), Date.now(), id);
    }
  }
  app.post('/sites/:site/scans', (req, res) => {
    const fail = (c, m) => res.status(c).send(sitePage(req, m));
    if (!req.site.verified_at) return fail(403, '先に所有確認を完了してください。');
    const active = db.prepare("SELECT id FROM scans WHERE site_id = ? AND status IN ('queued','running')").get(req.site.id);
    if (active) return res.redirect(303, `/sites/${req.site.id}/scans/${active.id}`);
    const plan = planOf(req.user);
    if (scanCount(req.user.id) >= plan.scansPerDay) return fail(429, `${plan.name}で診断できるのは、24時間に${plan.scansPerDay}回までです。`);
    db.prepare('INSERT INTO scan_usage VALUES (?, ?)').run(req.user.id, Date.now());
    const id = Number(db.prepare("INSERT INTO scans (site_id, status, created_at) VALUES (?, 'queued', ?)").run(req.site.id, Date.now()).lastInsertRowid);
    queue.push(id); pump();
    res.redirect(303, `/sites/${req.site.id}/scans/${id}`);
  });
  app.get('/sites/:site/scans/:scan', (req, res) => {
    const s = /^\d{1,12}$/.test(req.params.scan) && db.prepare('SELECT * FROM scans WHERE id = ? AND site_id = ?').get(Number(req.params.scan), req.site.id);
    if (!s) return res.status(404).send(v.message('診断結果が見つかりません', 'URLを確認してください。', req.user));
    if (!history(req).some((x) => x.id === s.id)) return res.status(403).send(v.message('この診断結果は表示できません', `${planOf(req.user).name}で見られる履歴は${planOf(req.user).historyText}です。`, req.user));
    if (['queued', 'running'].includes(s.status)) res.set('Refresh', '2');
    res.send(v.scanResult(req.user, req.site, s));
  });

  // ---- 防御 ----
  const guardPage = (req, extra = {}) => {
    const site = db.prepare('SELECT * FROM sites WHERE id = ?').get(req.site.id), since = Date.now() - 864e5;
    return v.guard(req.user, { ...site, guard }, {
      config: guardConfig(site), publicUrl: origin,
      events: db.prepare('SELECT * FROM events WHERE site_id = ? ORDER BY at DESC, id DESC LIMIT 50').all(site.id),
      counts: db.prepare('SELECT rule, COUNT(*) n FROM events WHERE site_id = ? AND at > ? GROUP BY rule ORDER BY n DESC').all(site.id, since), ...extra,
    });
  };
  app.get('/sites/:site/guard', (req, res) => res.send(guardPage(req)));
  app.post('/sites/:site/guard/key', (req, res) => {
    if (!req.site.verified_at) return res.status(403).send(guardPage(req, { error: '先に所有確認を完了してください。' }));
    const key = `sg_${randomToken()}`;
    db.prepare('UPDATE sites SET guard_key_hash = ? WHERE id = ?').run(sha256(key), req.site.id);
    res.send(guardPage(req, { key }));
  });
  app.post('/sites/:site/guard/config', (req, res) => {
    const lines = (n) => [...new Set(field(req, n).split(/[\s,]+/).filter(Boolean))].slice(0, 200);
    const c = { mode: field(req, 'mode') === 'block' ? 'block' : 'monitor', rateLimit: Number(field(req, 'rateLimit')), loginLimit: Number(field(req, 'loginLimit')), loginPaths: lines('loginPaths'), blockedIps: lines('blockedIps') };
    const int = (n, lo, hi) => Number.isInteger(n) && n >= lo && n <= hi;
    const error = !int(c.rateLimit, 10, 100000) ? '1分あたりの上限は10〜100000の整数にしてください。'
      : !int(c.loginLimit, 3, 1000) ? 'ログイン試行の上限は3〜1000の整数にしてください。'
        : c.loginPaths.some((p) => !p.startsWith('/') || p.length > 200) ? 'ログインURLは「/」で始まるパスで入力してください。'
          : c.blockedIps.some((i) => !net.isIP(i)) ? '遮断するIPアドレスに、正しくない形式のものがあります。' : null;
    if (error) return res.status(400).send(guardPage(req, { error, config: c }));
    db.prepare('UPDATE sites SET guard_config = ? WHERE id = ?').run(JSON.stringify(c), req.site.id);
    res.redirect(303, `/sites/${req.site.id}/guard`);
  });

  app.use((req, res) => res.status(404).send(v.message('ページが見つかりません', 'URLを確認してください。', req.user)));
  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    const status = err.status >= 400 && err.status < 500 ? err.status : 500;
    if (status === 500) console.error(err);
    res.status(status).send(v.message(status === 500 ? 'エラーが発生しました' : '入力を受け付けられませんでした', 'もう一度お試しください。'));
  });
  return app;
}

function guardConfig(site) { return { ...GUARD_DEFAULTS, ...(site.guard_config ? JSON.parse(site.guard_config) : {}) }; }
