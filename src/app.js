import express from 'express';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { createNet, normalizeHost } from './net.js';
import { verifyOwnership } from './verify.js';
import { scan } from './scanner/index.js';
import { hashPassword, verifyPassword, createSession, sessionUser, endSession, sha256, randomToken, Limiter } from './auth.js';
import { createInvite, findInvite, listInvites, registerWith, stopInvite, INVITE_DAYS, INVITE_USES, INVITE_MAX } from './invites.js';
import { createBackup, validPassword } from './backup.js';
import { NOTIFY, parseWebhook, describeScan } from './discord.js';
import { EFFECTIVE } from './legal.js';
import { PLANS, SCHEDULES, nextScanAt, planOf } from './plans.js';
import { loginName } from './db.js';
import * as v from './views.js';

const file = (p) => fileURLToPath(new URL(p, import.meta.url));
export const LIMITS = { eventsPerSite: 5000, concurrency: 3 };
export const GUARD_DEFAULTS = { mode: 'monitor', rateLimit: 300, loginLimit: 10, loginPaths: ['/login', '/signin', '/wp-login.php'], blockedIps: [] };
const RULES = ['sqli', 'xss', 'traversal', 'command', 'jndi', 'probe', 'scanner', 'rate', 'login', 'blocklist', 'ban'];

export function createApp({ db, publicUrl, trustProxy = 0, net: outbound = createNet(), normalize = normalizeHost, guard = false, inviteCode = '', open = !inviteCode, oidc = null, admins = new Set(), notify = async () => ({ ok: false }) }) {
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
  app.use('/.well-known', express.static(file('../public/.well-known'), { index: false })); // SiteGuard自身を診断するための所有確認ファイル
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
    // 本人だと確認できるVOCALINK ACCOUNTでのログインに限る
    if (req.user) req.user.admin = Boolean(oidc && req.user.vocalink_id && (req.user.admin || admins.has(req.user.vocalink_id)));
    res.set('Cache-Control', 'no-store');
    next();
  });
  const setCookie = (res, t) => res.cookie(COOKIE, t, { httpOnly: true, secure, sameSite: 'lax', path: '/', maxAge: 7 * 864e5 });
  const field = (req, n) => (typeof req.body?.[n] === 'string' ? req.body[n] : '');

  app.get('/', (req, res) => (req.user ? res.redirect('/sites') : res.send(v.landing(guard))));
  const loginIp = new Limiter(30, 15 * 60e3), loginAccount = new Limiter(10, 15 * 60e3), registerIp = new Limiter(10, 3600e3);
  // 招待コードは、.envの共通のコードか、管理者画面で作ったコード。falseなら使えない。idは管理者が作ったコードの番号
  const checkInvite = (req) => {
    const code = field(req, 'invite').trim();
    if (open || (inviteCode && sha256(code) === sha256(inviteCode))) return { id: null };
    const id = code ? findInvite(db, code) : null;
    return id !== null && { id };
  };
  const BAD_INVITE = '招待コードが違うか、期限切れか、すでに使われています。招待した人に確認してください。';
  if (oidc) vocalinkLogin(); else passwordLogin();

  function vocalinkLogin() {
    const LOGIN = secure ? '__Host-sg-login' : 'sg-login', loginCookie = { httpOnly: true, secure, sameSite: 'lax', path: '/' };
    const page = (res, status, extra) => res.status(status).send(v.vocalinkForm({ invite: !open, ...extra }));
    // ログインを始めたブラウザーだけが完了できるよう、stateをCookieとも照合する
    const begin = (res, invite) => {
      const state = randomToken(), nonce = randomToken(), verifier = randomToken();
      db.prepare('DELETE FROM logins WHERE expires_at < ?').run(Date.now());
      db.prepare('INSERT INTO logins (id, verifier, nonce, may_register, expires_at, invite_id) VALUES (?,?,?,?,?,?)').run(sha256(state), verifier, nonce, invite ? 1 : 0, Date.now() + 15 * 60e3, invite?.id ?? null);
      res.cookie(LOGIN, state, { ...loginCookie, maxAge: 15 * 60e3 });
      return oidc.authorizeUrl({ state, nonce, verifier });
    };
    app.get('/login', (req, res) => (req.user ? res.redirect('/sites') : page(res, 200, { kind: 'login' })));
    app.get('/register', (req, res) => (req.user ? res.redirect('/sites') : page(res, 200, { kind: 'register' })));
    app.get('/auth/start', (req, res) => {
      if (!loginIp.take(req.ip)) return page(res, 429, { kind: 'login', error: '試行回数が多すぎます。15分ほど待ってからお試しください。' });
      res.redirect(303, begin(res, null));
    });
    app.post('/register', (req, res) => {
      if (!registerIp.take(req.ip)) return page(res, 429, { kind: 'register', error: '登録の試行回数が多すぎます。1時間ほど待ってからお試しください。' });
      const invite = checkInvite(req);
      if (!invite) return page(res, 403, { kind: 'register', error: BAD_INVITE });
      if (field(req, 'agree') !== 'yes') return page(res, 400, { kind: 'register', error: '管理権限のあるサイトだけを登録することに同意してください。' });
      // フォーム送信からの外部転送はCSP(form-action)で止まるため、画面を1枚はさんで移動する
      const url = begin(res, invite);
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
      let u = db.prepare('SELECT id, suspended FROM users WHERE vocalink_id = ?').get(c.sub);
      if (!u) {
        if (!l.may_register) return fail(403, !open ? 'はじめて使う方は、招待コードを入力して登録してください。' : 'はじめて使う方は、内容を確認して登録してください。', 'register');
        // ログインの途中でコードが使い切られたり、止められたりした場合は登録しない
        u = registerWith(db, l.invite_id, () => Number(db.prepare("INSERT INTO users (email, password, created_at, vocalink_id) VALUES (?,'',?,?)").run(loginName(c.sub), Date.now(), c.sub).lastInsertRowid));
        if (u.error) return fail(403, BAD_INVITE, 'register');
      }
      if (u.suspended) return fail(403, 'このアカウントは利用を停止されています。心当たりがない場合は、公式サイトのお問い合わせからご連絡ください。');
      endSession(db, req.token);
      setCookie(res, createSession(db, u.id)); res.redirect(303, '/sites');
    });
  }

  // VOCALINK ACCOUNTとの連携を設定していない場合(開発時など)だけ使う
  function passwordLogin() {
  app.get('/login', (req, res) => (req.user ? res.redirect('/sites') : res.send(v.authForm('login'))));
  app.get('/register', (req, res) => (req.user ? res.redirect('/sites') : res.send(v.authForm('register', { invite: !open }))));
  app.post('/login', async (req, res) => {
    const email = field(req, 'email').trim().toLowerCase(), pw = field(req, 'password').slice(0, 200);
    if (!loginIp.take(req.ip) || !loginAccount.take(`${req.ip}|${email}`)) return res.status(429).send(v.authForm('login', { email, error: '試行回数が多すぎます。15分ほど待ってからお試しください。' }));
    const u = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!(await verifyPassword(pw, u?.password))) return res.status(401).send(v.authForm('login', { email, error: 'メールアドレスかパスワードが違います。' }));
    setCookie(res, createSession(db, u.id)); res.redirect(303, '/sites');
  });
  app.post('/register', async (req, res) => {
    const email = field(req, 'email').trim().toLowerCase(), pw = field(req, 'password');
    const fail = (c, error) => res.status(c).send(v.authForm('register', { email, error, invite: !open }));
    if (!registerIp.take(req.ip)) return fail(429, '登録の試行回数が多すぎます。1時間ほど待ってからお試しください。');
    const invite = checkInvite(req);
    if (!invite) return fail(403, BAD_INVITE);
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return fail(400, 'メールアドレスの形式を確認してください。');
    if (pw.length < 12 || pw.length > 200) return fail(400, 'パスワードは12文字以上200文字以内にしてください。');
    if (field(req, 'agree') !== 'yes') return fail(400, '管理権限のあるサイトだけを登録することに同意してください。');
    const hash = await hashPassword(pw);
    const r = registerWith(db, invite.id, () => { const x = db.prepare('INSERT OR IGNORE INTO users (email, password, created_at) VALUES (?,?,?)').run(email, hash, Date.now()); return x.changes ? Number(x.lastInsertRowid) : null; });
    if (r.error === 'invite') return fail(403, BAD_INVITE);
    if (r.error) return fail(409, 'このメールアドレスでは登録できません。登録済みの場合はログインしてください。');
    setCookie(res, createSession(db, r.id)); res.redirect(303, '/sites');
  });
  }
  app.post('/logout', (req, res) => { endSession(db, req.token); res.clearCookie(COOKIE, { path: '/', secure, httpOnly: true, sameSite: 'lax' }); res.redirect(303, '/'); });

  // ---- 退会 ----
  const deleteLimit = new Limiter(10, 15 * 60e3);
  const siteCount = (id) => db.prepare('SELECT COUNT(*) n FROM sites WHERE user_id = ?').get(id).n;
  const scanCount = (id) => db.prepare('SELECT COUNT(*) n FROM scan_usage WHERE user_id = ? AND at > ?').get(id, Date.now() - 864e5).n;
  const lastScan = db.prepare('SELECT * FROM scans WHERE site_id = ? ORDER BY id DESC LIMIT 1');
  const ownSites = (req) => db.prepare('SELECT id, host, verified_at, schedule FROM sites WHERE user_id = ? ORDER BY id').all(req.user.id).map((s) => ({ ...s, last: lastScan.get(s.id) }));
  const accountPage = (req, error) => v.account(req.user, { vocalink: Boolean(oidc), error, sites: siteCount(req.user.id), scans: scanCount(req.user.id), ...db.prepare('SELECT webhook, webhook_error AS webhookError, notify, scan_hour AS hour FROM users WHERE id = ?').get(req.user.id), list: ownSites(req), saved: !error && req.query.saved === '1' });
  app.get('/account', (req, res) => (req.user ? res.send(accountPage(req)) : res.redirect('/login')));
  // ---- Discord通知の送り先 ----
  const webhookLimit = new Limiter(10, 15 * 60e3);
  app.post('/account/webhook', async (req, res) => {
    if (!req.user) return res.redirect(303, '/login');
    const fail = (c, m) => res.status(c).send(accountPage(req, m));
    if (!planOf(req.user).schedule) return fail(403, 'Discord通知は有料プランで使えます。');
    if (!webhookLimit.take(req.user.id)) return fail(429, '試行回数が多すぎます。15分ほど待ってからお試しください。');
    const url = parseWebhook(field(req, 'webhook'));
    if (!url) return fail(400, 'DiscordのWebhook URLを入力してください。「https://discord.com/api/webhooks/」で始まります。');
    // 実際に届くことを確かめてから登録する
    const r = await notify(url, 'SiteGuardの通知先に設定しました。診断の結果を、ここへお知らせします。');
    if (!r.ok) return fail(502, r.gone ? 'このWebhookはDiscordに見つかりません。URLを確認してください。' : `Discordに送信できませんでした(${r.status || r.error || '接続失敗'})。時間をおいてもう一度お試しください。`);
    db.prepare('UPDATE users SET webhook = ?, webhook_error = NULL WHERE id = ?').run(url, req.user.id);
    res.redirect(303, '/account');
  });
  app.post('/account/settings', (req, res) => {
    if (!req.user) return res.redirect(303, '/login');
    if (!planOf(req.user).schedule) return res.status(403).send(accountPage(req, '自動の定期診断とDiscord通知は、有料プランで使えます。'));
    // 送られてきた項目だけを変える。1つでもおかしければ、何も保存しない
    const changes = ownSites(req).map((s) => [s.id, field(req, `site_${s.id}`)]).filter(([, x]) => x), mode = field(req, 'notify'), hour = field(req, 'hour'); // hourは0〜23か、時刻を決めない場合のany
    if ((hour && hour !== 'any' && !/^(?:1?\d|2[0-3])$/.test(hour)) || changes.some(([, x]) => !Object.hasOwn(SCHEDULES, x)) || (mode && !Object.hasOwn(NOTIFY, mode))) return res.status(400).send(accountPage(req, '保存できませんでした。画面を開き直して、もう一度選んでください。'));
    db.exec('BEGIN');
    try {
      for (const [id, x] of changes) db.prepare('UPDATE sites SET schedule = ? WHERE id = ?').run(x, id);
      if (hour) db.prepare('UPDATE users SET scan_hour = ? WHERE id = ?').run(hour === 'any' ? null : Number(hour), req.user.id);
      if (mode) db.prepare('UPDATE users SET notify = ? WHERE id = ?').run(mode, req.user.id);
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    res.redirect(303, '/account?saved=1');
  });
  app.post('/account/webhook/delete', (req, res) => {
    if (!req.user) return res.redirect(303, '/login');
    db.prepare('UPDATE users SET webhook = NULL, webhook_error = NULL WHERE id = ?').run(req.user.id);
    res.redirect(303, '/account');
  });
  app.post('/account/delete', async (req, res) => {
    if (!req.user) return res.redirect(303, '/login');
    if (!deleteLimit.take(req.user.id)) return res.status(429).send(accountPage(req, '試行回数が多すぎます。15分ほど待ってからお試しください。'));
    if (field(req, 'confirm').trim() !== '退会') return res.status(400).send(accountPage(req, '「退会」と入力されていません。退会していません。'));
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

  // ---- 利用規約とプライバシーポリシー(下書きの間は管理者だけ) ----
  for (const kind of ['terms', 'privacy']) app.get(`/${kind}`, (req, res, next) => (EFFECTIVE || req.user?.admin ? res.send(v.legal(req.user, kind)) : next()));

  // ---- 管理画面(管理者以外には、存在しないものとして扱う) ----
  app.use('/admin', (req, res, next) => (req.user?.admin ? next() : res.status(404).send(v.message('ページが見つかりません', 'URLを確認してください。', req.user))));
  const isAdmin = (u) => Boolean(u.vocalink_id && (u.admin || admins.has(u.vocalink_id)));
  const USERS = 'SELECT u.id, u.email, u.vocalink_id, u.admin, u.plan, u.suspended, u.memo, u.created_at, (SELECT COUNT(*) FROM sites s WHERE s.user_id = u.id) AS sites FROM users u';
  const backupLimit = new Limiter(5, 15 * 60e3);
  app.post('/admin/backup', async (req, res) => {
    const pw = field(req, 'password'), fail = (c, error) => res.status(c).send(v.adminBackup(req.user, { error, last: lastBackup() }));
    if (!validPassword(pw)) return fail(400, 'パスワードは、半角の英数字と「-」「_」だけで16文字以上にしてください。');
    if (pw !== field(req, 'again')) return fail(400, '2つのパスワードが一致しません。');
    if (!backupLimit.take(req.user.id)) return fail(429, '回数が多すぎます。15分ほど待ってからお試しください。');
    let file;
    try { file = await createBackup(db, pw); } catch (e) { console.error('backup:', e); return fail(500, 'バックアップを作れませんでした。サーバーの空き容量を確認してください。'); }
    db.prepare("INSERT OR REPLACE INTO meta VALUES ('backup_at', ?)").run(String(Date.now()));
    res.attachment(`siteguard-${new Date(Date.now() + 9 * 3600e3).toISOString().slice(0, 10)}.sgbackup`).type('application/octet-stream').send(file);
  });
  const lastBackup = () => Number(db.prepare("SELECT value FROM meta WHERE key = 'backup_at'").get()?.value ?? 0);
  app.get('/admin/backup', (req, res) => res.send(v.adminBackup(req.user, { last: lastBackup() })));
  const invitePage = (req, extra) => v.adminInvites(req.user, { list: listInvites(db), shared: Boolean(inviteCode), open, ...extra });
  app.get('/admin/invites', (req, res) => res.send(invitePage(req)));
  app.post('/admin/invites', (req, res) => {
    const uses = Number(field(req, 'uses')), days = Number(field(req, 'days'));
    if (!INVITE_USES.includes(uses) || !INVITE_DAYS.includes(days)) return res.status(400).send(invitePage(req, { error: '使える人数と期限を選んでください。' }));
    const code = createInvite(db, { uses, days, memo: field(req, 'memo').trim().slice(0, 100) });
    if (!code) return res.status(400).send(invitePage(req, { error: `使えるコードは${INVITE_MAX}個までです。使わないコードを止めてください。` }));
    res.send(invitePage(req, { code })); // コードを見せるのはこの1回だけ
  });
  app.post('/admin/invites/:invite/stop', (req, res) => { if (/^\d{1,12}$/.test(req.params.invite)) stopInvite(db, Number(req.params.invite)); res.redirect(303, '/admin/invites'); });
  app.get('/admin', (req, res) => {
    const n = (sql, ...a) => db.prepare(`SELECT COUNT(*) n FROM ${sql}`).get(...a).n, day = Date.now() - 864e5;
    const q = (typeof req.query.q === 'string' ? req.query.q : '').trim().slice(0, 100);
    const list = db.prepare(`${USERS} WHERE ? = '' OR instr(lower(COALESCE(u.vocalink_id, u.email)), lower(?)) OR instr(lower(u.memo), lower(?)) ORDER BY u.id DESC LIMIT 201`).all(q, q, q);
    res.send(v.admin(req.user, {
      backup: lastBackup(), q, list: list.slice(0, 200), more: list.length > 200,
      stats: {
        users: n('users'), paid: n("users WHERE plan = 'paid'"), sites: n('sites'), verified: n('sites WHERE verified_at IS NOT NULL'),
        scans: n('scans WHERE created_at > ?', day), failed: n("scans WHERE status = 'failed' AND created_at > ?", day), active: n("scans WHERE status IN ('queued','running')"),
        memory: process.memoryUsage().rss, disk: db.prepare('PRAGMA page_count').get().page_count * db.prepare('PRAGMA page_size').get().page_size, since: Date.now() - process.uptime() * 1000,
      },
      // 診断結果は他人のサイトの弱点なので、管理者にも見せない。失敗した理由だけを出す
      failures: db.prepare("SELECT c.created_at, c.error, s.host, s.user_id FROM scans c JOIN sites s ON s.id = c.site_id WHERE c.status = 'failed' ORDER BY c.id DESC LIMIT 10").all(),
    }));
  });
  app.param('member', (req, res, next, id) => {
    req.member = /^\d{1,12}$/.test(id) && db.prepare(`${USERS} WHERE u.id = ?`).get(Number(id));
    if (!req.member) return res.status(404).send(v.message('利用者が見つかりません', '退会したか、削除された可能性があります。', req.user));
    req.member.isAdmin = isAdmin(req.member);
    next();
  });
  const memberPage = (req, error) => v.adminUser(req.user, req.member, { error, scans: scanCount(req.member.id), hosts: db.prepare('SELECT host, verified_at FROM sites WHERE user_id = ? ORDER BY id').all(req.member.id) });
  const back = (req, res) => res.redirect(303, `/admin/users/${req.member.id}`);
  app.get('/admin/users/:member', (req, res) => res.send(memberPage(req)));
  app.post('/admin/users/:member/plan', (req, res) => {
    const plan = field(req, 'plan');
    if (!Object.hasOwn(PLANS, plan)) return res.status(400).send(memberPage(req, 'プランを変更できませんでした。画面を開き直してください。'));
    db.prepare('UPDATE users SET plan = ? WHERE id = ?').run(plan, req.member.id);
    back(req, res);
  });
  app.post('/admin/users/:member/memo', (req, res) => { db.prepare('UPDATE users SET memo = ? WHERE id = ?').run(field(req, 'memo').trim().slice(0, 200), req.member.id); back(req, res); });
  // 自分やほかの管理者を締め出す操作はできない
  const notAdmin = (req, res, next) => (req.member.isAdmin ? res.status(403).send(memberPage(req, '管理者は停止や削除ができません。')) : next());
  app.post('/admin/users/:member/suspend', notAdmin, (req, res) => {
    const stop = field(req, 'suspended') === '1';
    db.prepare('UPDATE users SET suspended = ? WHERE id = ?').run(stop ? 1 : 0, req.member.id);
    if (stop) db.prepare('DELETE FROM sessions WHERE user_id = ?').run(req.member.id);
    back(req, res);
  });
  app.post('/admin/users/:member/delete', notAdmin, (req, res) => {
    if (field(req, 'confirm').trim() !== '削除') return res.status(400).send(memberPage(req, '「削除」と入力されていません。削除していません。'));
    db.prepare('DELETE FROM users WHERE id = ?').run(req.member.id);
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    res.redirect(303, '/admin');
  });

  app.use('/sites', (req, res, next) => (req.user ? next() : res.redirect(303, '/login')));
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
  const sitePage = (req, error) => v.site(req.user, req.site, history(req), { error, ...db.prepare('SELECT webhook IS NOT NULL AS webhook, scan_hour AS hour FROM users WHERE id = ?').get(req.user.id) });
  app.get('/sites/:site', (req, res) => res.send(sitePage(req)));
  app.post('/sites/:site/delete', (req, res) => { db.prepare('DELETE FROM sites WHERE id = ?').run(req.site.id); res.redirect(303, '/sites'); });

  app.post('/sites/:site/schedule', (req, res) => {
    if (!planOf(req.user).schedule) return res.status(403).send(sitePage(req, '自動の定期診断は有料プランで使えます。'));
    if (!Object.hasOwn(SCHEDULES, field(req, 'schedule'))) return res.status(400).send(sitePage(req, '定期診断の間隔を選んでください。'));
    db.prepare('UPDATE sites SET schedule = ? WHERE id = ?').run(field(req, 'schedule'), req.site.id);
    res.redirect(303, `/sites/${req.site.id}`);
  });

  // 確認前のサイトに何度もアクセスしないよう、同じサイトの確認は利用者ごとに5回、全員の合計でも10回までにする
  const verifyLimit = new Limiter(20, 10 * 60e3), verifySite = new Limiter(5, 10 * 60e3), verifyHost = new Limiter(10, 10 * 60e3);
  app.post('/sites/:site/verify', async (req, res) => {
    if (!verifyLimit.take(req.user.id) || !verifySite.take(`${req.user.id}|${req.site.host}`) || !verifyHost.take(req.site.host)) return res.status(429).send(sitePage(req, '確認の回数が多すぎます。10分ほど待ってからお試しください。'));
    if (!(await verifyOwnership(outbound, req.site.host, req.site.token))) return res.status(400).send(sitePage(req, '確認用の文字列が見つかりませんでした。DNSの場合は、反映まで時間がかかることがあります。'));
    db.prepare('UPDATE sites SET verified_at = ? WHERE id = ?').run(Date.now(), req.site.id);
    res.redirect(303, `/sites/${req.site.id}`);
  });

  // ---- 診断の実行待ち ----
  const queue = []; let running = 0;
  async function pump() {
    while (running < LIMITS.concurrency && queue.length) {
      const id = queue.shift(); running++;
      runScan(id).then(() => report(id)).catch((e) => console.error('scan', id, e)).finally(() => { running--; pump(); });
    }
  }
  async function runScan(id) {
    const site = db.prepare('SELECT s.* FROM sites s JOIN scans c ON c.site_id = s.id WHERE c.id = ?').get(id);
    if (!site) return;
    db.prepare("UPDATE scans SET status = 'running' WHERE id = ?").run(id);
    try {
      // 所有者が変わっている場合があるので、診断のたびに確認し直す
      const how = await verifyOwnership(outbound, site.host, site.token);
      if (!how) {
        db.prepare('UPDATE sites SET verified_at = NULL WHERE id = ?').run(site.id);
        throw new Error('所有確認用の文字列が見つからないため、診断を中止しました。所有確認をやり直してください。');
      }
      const r = await scan(outbound, site.host, {
        guardKeyHash: site.guard_key_hash, selfHost: new URL(origin).hostname,
        // DNSで確認したドメインは、そのwwwも同じ管理者とみなす。それ以外は、転送先も本人が登録して確認済みのときだけ追う
        mayVisit: async (h) => {
          if (how === 'dns' && h === `www.${site.host}`) return true;
          const other = db.prepare('SELECT host, token FROM sites WHERE user_id = ? AND host = ? AND verified_at IS NOT NULL').get(site.user_id, h);
          return Boolean(other && await verifyOwnership(outbound, other.host, other.token));
        },
      });
      db.prepare("UPDATE scans SET status='done', score=?, grade=?, findings=?, finished_at=? WHERE id=?").run(r.score, r.grade, JSON.stringify(r.findings), Date.now(), id);
    } catch (e) {
      db.prepare("UPDATE scans SET status='failed', error=?, finished_at=? WHERE id=?").run(String(e.message).slice(0, 300), Date.now(), id);
    }
  }
  /** 持ち主が選んだ条件に合えば、診断の結果をDiscordで知らせる */
  async function report(id) {
    const c = db.prepare('SELECT c.*, s.host, s.user_id, u.webhook, u.notify, u.plan FROM scans c JOIN sites s ON s.id = c.site_id JOIN users u ON u.id = s.user_id WHERE c.id = ?').get(id);
    if (!c?.webhook || !planOf(c).schedule) return;
    const prev = (extra) => db.prepare(`SELECT * FROM scans WHERE site_id = ? AND id < ? ${extra} ORDER BY id DESC LIMIT 1`).get(c.site_id, id);
    const text = describeScan({ host: c.host, url: `${origin}/sites/${c.site_id}/scans/${id}`, scan: c, before: prev("AND status = 'done'"), last: prev(''), mode: c.notify });
    if (!text) return;
    let r = await notify(c.webhook, text);
    if (!r.ok && !r.gone) r = await notify(c.webhook, text);
    // 送れなかったことは、設定画面で知らせる。消されたWebhookは登録を外す
    const problem = r.ok ? null : r.gone ? 'Discord側でWebhookが削除されたため、登録を外しました。もう一度登録してください。' : '前回の通知をDiscordに送信できませんでした。';
    db.prepare('UPDATE users SET webhook = ?, webhook_error = ? WHERE id = ? AND webhook = ?').run(r.gone ? null : c.webhook, problem, c.user_id, c.webhook);
  }
  /** 予定の時刻(nextScanAt)を過ぎたサイトを診断する。1分ごとに呼ばれる */
  app.locals.runDue = (now = Date.now()) => {
    const paid = Object.keys(PLANS).filter((k) => PLANS[k].schedule);
    const due = db.prepare(`SELECT s.id, s.schedule, s.verified_at, u.scan_hour, c.created_at, c.status FROM sites s JOIN users u ON u.id = s.user_id
      LEFT JOIN scans c ON c.id = (SELECT MAX(id) FROM scans WHERE site_id = s.id)
      WHERE s.verified_at IS NOT NULL AND u.suspended = 0 AND u.plan IN (${paid.map(() => '?').join(',')}) AND s.schedule <> 'off'
        AND (c.id IS NULL OR c.status NOT IN ('queued','running'))`).all(...paid)
      .map((s) => ({ id: s.id, at: nextScanAt(s, s.status ? s : null, s.scan_hour) })).filter((s) => s.at !== null && s.at <= now).sort((a, b) => a.at - b.at).slice(0, 20);
    for (const s of due) queue.push(Number(db.prepare("INSERT INTO scans (site_id, status, created_at, auto) VALUES (?, 'queued', ?, 1)").run(s.id, now).lastInsertRowid));
    pump();
    return due.length;
  };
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
