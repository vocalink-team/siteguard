// 応答の内容から問題を見つける純粋関数群。通信はしない。
const f = (id, severity, title, detail, fix, evidence) => ({ id, severity, title, detail, fix, ...(evidence ? { evidence: String(evidence).slice(0, 300) } : {}) });

/** HTMLのhead内のmetaタグで指定されたCSP。frame-ancestorsはmetaでは無効なので、呼び出し側で区別する */
function metaCsp(res) {
  if (!/html/i.test(res.headers['content-type'] ?? '')) return [];
  const html = stripComments(res.body ?? ''), end = html.search(/<\/head|<body/i);
  return (html.slice(0, end < 0 ? undefined : end).match(/<meta\b[^<>]{0,8000}>/gi) ?? [])
    .filter((t) => attr(t, 'http-equiv')?.trim().toLowerCase() === 'content-security-policy')
    .map((t) => (attr(t, 'content') ?? '').replace(/&#0?39;|&apos;/g, "'").toLowerCase()).filter((p) => p.trim());
}

export function checkHeaders(res) {
  const h = res.headers, out = [], https = res.url.startsWith('https:');
  const sent = [h['content-security-policy'] ?? ''].flat().join(',').toLowerCase().split(',').filter((p) => p.trim());
  const policies = [...sent, ...metaCsp(res)];
  if (https) {
    const m = /max-age\s*=\s*"?(\d+)/i.exec(h['strict-transport-security'] ?? '');
    if (!m || +m[1] < 15552000) out.push(f('hsts', 'medium', m ? 'HSTSの有効期間が短い' : 'HSTSが設定されていない', '利用者が最初にHTTPで接続したとき、通信を盗聴・改ざんされる余地があります。', '全ページがHTTPSで動くことを確かめてから、次のヘッダーを追加します。\nStrict-Transport-Security: max-age=31536000', h['strict-transport-security']));
  }
  if (!policies.length) out.push(f('csp', 'medium', 'CSP(Content-Security-Policy)がない', 'XSSの欠陥があった場合に、不正なスクリプトの実行を抑える仕組みがありません。', 'まずContent-Security-Policy-Report-Onlyで影響を確認し、その後に有効化します。\n例: Content-Security-Policy: default-src \'self\'; object-src \'none\'; base-uri \'self\'; frame-ancestors \'self\''));
  else {
    // ポリシーが複数あるとき、ブラウザはすべてを同時に適用する。1つでも制限していれば有効
    const src = (p, n) => new RegExp(`(?:^|;)\\s*${n}(?:\\s+([^;]*))?(?:;|$)`).exec(p);
    const scripts = policies.map((p) => src(p, 'script-src') ?? src(p, 'default-src')).filter(Boolean).map((m) => m[1] ?? '');
    if (!scripts.length) out.push(f('csp-script', 'low', 'CSPがスクリプトを制限していない', 'script-srcもdefault-srcもないため、XSS対策としては働きません。', 'script-src \'self\' などを追加します。'));
    else if (scripts.every((x) => x.includes("'unsafe-inline'") && !/'nonce-|'sha(?:256|384|512)-|'strict-dynamic'/.test(x))) out.push(f('csp-inline', 'low', "CSPで'unsafe-inline'が許可されている", '埋め込まれたインラインスクリプトが実行されるため、XSS対策の効果が大きく下がります。', 'インラインスクリプトを外部ファイルに移すか、nonce方式に切り替えます。'));
  }
  if (!h['x-frame-options'] && !sent.some((p) => p.includes('frame-ancestors'))) out.push(f('frame', 'medium', 'クリックジャッキング対策がない', '他のサイトに透明な枠として埋め込まれ、利用者が意図しない操作をさせられるおそれがあります。', '次のどちらかを追加します。\nX-Frame-Options: SAMEORIGIN\nContent-Security-Policy: frame-ancestors \'self\''));
  if (!/nosniff/i.test(h['x-content-type-options'] ?? '')) out.push(f('nosniff', 'low', 'X-Content-Type-Optionsがない', 'ブラウザがファイルの種類を推測し、画像などをスクリプトとして扱う場合があります。', 'X-Content-Type-Options: nosniff'));
  if (!h['referrer-policy']) out.push(f('referrer', 'info', 'Referrer-Policyがない', '多くのブラウザの初期設定は安全寄りですが、明示すると確実です。', 'Referrer-Policy: strict-origin-when-cross-origin'));
  const leak = [/\d/.test(h.server ?? '') && `Server: ${h.server}`, h['x-powered-by'] && `X-Powered-By: ${h['x-powered-by']}`, h['x-aspnet-version'] && `X-AspNet-Version: ${h['x-aspnet-version']}`].filter(Boolean);
  if (leak.length) out.push(f('version-leak', 'low', '使用ソフトの情報が公開されている', '攻撃者が、そのバージョンに合う攻撃を選びやすくなります。', 'サーバーの設定でバージョン表示を止めます(nginx: server_tokens off; / PHP: expose_php = Off)。', leak.join('\n')));
  return out;
}

export function checkCookies(res) {
  const out = [], https = res.url.startsWith('https:');
  for (const c of [res.headers['set-cookie'] ?? []].flat()) {
    const [pair, ...attrs] = c.split(';');
    const name = pair.split('=')[0].trim(); // 値は記録しない
    const has = (n) => attrs.some((a) => a.trim().toLowerCase().split('=')[0] === n);
    const session = /sess|sid|auth|token|login|jwt/i.test(name) && !/csrf|xsrf/i.test(name);
    const miss = [https && !has('secure') && 'Secure', session && !has('httponly') && 'HttpOnly', !has('samesite') && 'SameSite'].filter(Boolean);
    if (miss.length) out.push(f(`cookie:${name}`.slice(0, 80), session && miss.some((m) => m !== 'SameSite') ? 'medium' : 'low', `Cookie「${name.slice(0, 60)}」の保護が不足`, '盗聴、スクリプトによる盗み取り、他サイトからの不正な送信に弱くなります。', `Set-Cookieに次の属性を追加します: ${miss.join('; ')}${miss.includes('SameSite') ? '=Lax' : ''}`, `不足している属性: ${miss.join(', ')}`));
  }
  return out;
}

export function checkCors(res, origin) {
  if (res.headers['access-control-allow-origin'] !== origin) return [];
  const cred = String(res.headers['access-control-allow-credentials']).toLowerCase() === 'true';
  return [f('cors', cred ? 'high' : 'low', '任意のサイトからの読み取りを許可している(CORS)', cred ? 'ログイン中の利用者が悪意あるサイトを開くと、その利用者のデータを読み取られるおそれがあります。' : '送られてきたOriginをそのまま許可しています。公開データだけなら問題ありません。', 'Access-Control-Allow-Originは、許可するサイトの一覧と照合してから返します。', `Access-Control-Allow-Origin: ${origin}${cred ? '\nAccess-Control-Allow-Credentials: true' : ''}`)];
}

const attr = (tag, n) => { const m = new RegExp(`\\s${n}\\s{0,20}=\\s{0,20}(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(tag); return m ? m[1] ?? m[2] ?? m[3] : null; };
const older = (v, min) => { const a = v.split('.').map(Number), b = min.split('.').map(Number); for (let i = 0; i < 3; i++) if ((a[i] ?? 0) !== b[i]) return (a[i] ?? 0) < b[i]; return false; };
// [名前, ファイル名の書式, 既知の脆弱性が直った版, 内容]
const LIBS = [
  ['jQuery', /jquery(?:[@/-]|\.min[@-])v?(\d+\.\d+\.\d+)/i, '3.5.0', 'CVE-2020-11022 など(XSS)'],
  ['Lodash', /lodash(?:\.js)?[@/-]v?(\d+\.\d+\.\d+)/i, '4.17.21', 'CVE-2021-23337 など'],
  ['Moment.js', /moment(?:\.js)?[@/-]v?(\d+\.\d+\.\d+)/i, '2.29.4', 'CVE-2022-31129 など'],
];

// 診断対象のHTMLは信用できない。処理時間が入力の長さに比例する書き方にする
function stripComments(s) {
  let out = '', i = 0;
  for (;;) {
    const a = s.indexOf('<!--', i); if (a < 0) return out + s.slice(i);
    out += s.slice(i, a);
    const b = s.indexOf('-->', a + 4); if (b < 0) return out;
    i = b + 3;
  }
}

export function checkHtml(res) {
  if (!/html/i.test(res.headers['content-type'] ?? '')) return [];
  const out = [], https = res.url.startsWith('https:'), host = new URL(res.url).hostname;
  const html = stripComments(res.body);
  const tags = (n) => html.match(new RegExp(`<${n}\\b[^<>]{0,2000}>`, 'gi')) ?? [];
  const abs = (s) => { try { return new URL(s, res.url); } catch { return null; } };
  const scripts = tags('script').map((t) => [t, attr(t, 'src')]).filter(([, s]) => s).map(([t, s]) => [t, abs(s)]).filter(([, u]) => u);
  const styles = tags('link').filter((t) => /stylesheet/i.test(attr(t, 'rel') ?? '')).map((t) => [t, abs(attr(t, 'href') ?? '')]).filter(([, u]) => u);
  if (https) {
    const mixed = [...scripts, ...styles].filter(([, u]) => u.protocol === 'http:').map(([, u]) => u.origin + u.pathname);
    if (mixed.length) out.push(f('mixed', 'medium', 'HTTPSページがHTTPの部品を読み込んでいる', '通信途中で改ざんされるおそれがあり、ブラウザに遮断されて表示が崩れることもあります。', '読み込み先をhttps://に変更します。', mixed.slice(0, 5).join('\n')));
  }
  if (tags('input').some((t) => /^password$/i.test(attr(t, 'type') ?? '')) && !https) out.push(f('http-password', 'high', 'パスワード入力欄が暗号化されていないページにある', '入力されたパスワードを通信経路上で盗み見られます。', 'サイト全体をHTTPSにし、HTTPからは自動転送します。'));
  const insecure = https && tags('form').map((t) => abs(attr(t, 'action') ?? '')).find((u) => u?.protocol === 'http:');
  if (insecure) out.push(f('http-form', 'high', 'フォームの送信先が暗号化されていない', '入力内容が暗号化されずに送信されます。', '送信先をhttps://に変更します。', insecure.origin + insecure.pathname));
  const third = scripts.filter(([t, u]) => u.hostname !== host && !attr(t, 'integrity') && /(?:^|\.)(?:jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|code\.jquery\.com|bootstrapcdn\.com)$/.test(u.hostname));
  if (third.length) out.push(f('sri', 'low', '外部CDNのスクリプトに改ざん検知がない', 'CDN側が改ざんされると、不正なスクリプトがそのまま動きます。', 'バージョンを固定し、scriptタグにintegrity属性とcrossorigin="anonymous"を付けます。', third.slice(0, 5).map(([, u]) => u.origin + u.pathname).join('\n')));
  for (const [name, re, min, cve] of LIBS) for (const [, u] of scripts) {
    const v = re.exec(u.pathname)?.[1];
    if (v && older(v, min)) { out.push(f(`lib-${name}`, 'medium', `${name} ${v} に既知の脆弱性がある`, `${cve}。実際の影響は使い方によります。`, `${min}以降に更新します。`, u.origin + u.pathname)); break; }
  }
  if (/<title>\s*Index of \//i.test(html)) out.push(f('listing', 'medium', 'フォルダーの一覧が公開されている', '公開するつもりのないファイルまで見つけられます。', 'ディレクトリ一覧を無効にします(nginx: autoindex off; / Apache: Options -Indexes)。'));
  return out;
}

const notHtml = (r) => !/^\s*<(?:!doctype|html)/i.test(r.body);
// 200が返っただけでは判定せず、中身の特徴まで一致したときだけ報告する
export const EXPOSED = [
  ['/.env', 'critical', '環境設定ファイル(.env)', (r) => notHtml(r) && /^[ \t]{0,20}(?:export[ \t]{1,5})?[A-Z][A-Z0-9_]{1,60}[ \t]{0,20}=/m.test(r.body)],
  ['/.git/HEAD', 'critical', 'Gitリポジトリ', (r) => /^(?:ref: refs\/|[0-9a-f]{40}\s*$)/.test(r.body)],
  ['/.aws/credentials', 'critical', 'AWSの認証情報', (r) => /aws_access_key_id/i.test(r.body) && notHtml(r)],
  ['/wp-config.php.bak', 'critical', 'WordPress設定のバックアップ', (r) => /DB_PASSWORD/.test(r.body)],
  ['/backup.sql', 'critical', 'データベースのバックアップ', (r) => notHtml(r) && /(?:CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/i.test(r.body)],
  ['/dump.sql', 'critical', 'データベースのバックアップ', (r) => notHtml(r) && /(?:CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/i.test(r.body)],
  ['/phpinfo.php', 'high', 'PHPの詳細情報(phpinfo)', (r) => /<title>[^<]*phpinfo\(\)/i.test(r.body)],
  ['/server-status', 'medium', 'Apacheの稼働状況', (r) => /Apache Server Status/i.test(r.body)],
  ['/.svn/entries', 'high', 'Subversionの管理情報', (r) => /^\d{1,3}\s*\n/.test(r.body) && notHtml(r)],
  ['/.DS_Store', 'low', 'macOSのフォルダー情報(.DS_Store)', (r) => r.body.slice(0, 16).includes('Bud1')],
];
export const exposedFinding = ([path, sev, name]) => f(`exposed:${path}`, sev, `${name}が誰でも見られる状態`, sev === 'critical' ? 'パスワードや顧客情報などの流出に直結します。すでに見られた可能性があるものとして対応してください。' : '攻撃の手がかりになる情報が公開されています。', `${path} を公開フォルダーから削除し、サーバー設定でもアクセスを禁止します。${sev === 'critical' ? '含まれていたパスワードやAPIキーは、削除後にすべて再発行してください。' : ''}`, `${path} が内容の一致する応答を返しました(中身は保存していません)`);

export function checkTls(t, now = new Date()) {
  const out = [];
  if (t.validTo && t.validTo < now) out.push(f('cert-expired', 'critical', 'SSL証明書の期限が切れている', '利用者のブラウザに警告が出て、サイトを開けません。', '証明書を更新し、自動更新を設定します。', `期限: ${t.validTo.toISOString().slice(0, 10)}`));
  else {
    if (!t.authorized) out.push(f('cert-invalid', 'high', 'SSL証明書を信頼できない', '証明書の発行元、対象ドメイン、中間証明書のいずれかに問題があります。', '正規の認証局の証明書を、中間証明書も含めて設定します。', t.error));
    const days = t.validTo ? Math.floor((t.validTo - now) / 864e5) : 999;
    if (days < 14) out.push(f('cert-expiring', 'medium', `SSL証明書の期限まであと${days}日`, '期限が切れるとサイトを開けなくなります。', '自動更新が動いているか確認します。', `期限: ${t.validTo.toISOString().slice(0, 10)}`));
  }
  return out;
}
export const finding = f;
