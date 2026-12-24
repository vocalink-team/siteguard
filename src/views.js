import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { FILE_PATH, TXT_PREFIX } from './verify.js';
import { EFFECTIVE, LEGAL } from './legal.js';
import { INVITE_DAYS, INVITE_USES } from './invites.js';
import { NOTIFY } from './discord.js';
import { PLANS, SCHEDULES, nextScanAt, planOf } from './plans.js';
import { ACCOUNT_URL } from './oidc.js';

class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const render = (x) => (x instanceof Raw ? x.s : Array.isArray(x) ? x.map(render).join('') : x === null || x === undefined || x === false ? '' : esc(x));
/** 埋め込む値はすべて自動でエスケープされる */
const html = (parts, ...vals) => new Raw(parts.reduce((o, p, i) => o + render(vals[i - 1]) + p));

const when = (t) => new Intl.DateTimeFormat('ja-JP', { timeZone: 'Asia/Tokyo', month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit' }).format(t);
const SEV = { critical: '緊急', high: '高', medium: '中', low: '低', info: '参考' };
const RULE = { sqli: 'SQLインジェクション', xss: 'XSS', traversal: 'ファイルの不正参照', command: 'コマンド実行', jndi: 'JNDI攻撃(Log4Shell)', probe: '機密ファイルの探索', scanner: '攻撃ツール', rate: '過剰アクセス', login: 'ログイン総当たり', blocklist: '遮断リスト', ban: '一時的な全遮断' };
const STATUS = { queued: '順番待ち', running: '診断中', done: '完了', failed: '失敗' };

/** 中身から作った目印をURLに付け、更新後に古いCSSがブラウザーに残らないようにする */
const asset = (name) => `/${name}?v=${createHash('sha256').update(readFileSync(new URL(`../public/${name}`, import.meta.url))).digest('hex').slice(0, 10)}`;
const CSS = asset('style.css'), FIELD = asset('field.js');
const SITE = 'https://www.vocalink-team.com';
const LOGO = html`<svg viewBox="0 0 40 40" aria-hidden="true"><circle cx="20" cy="20" r="18.5" fill="none" stroke="#2457d6" stroke-width="1.5"/><path d="M11 13l6 14 6-14" fill="none" stroke="#0a0a0a" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/><path d="M25 13v14h5" fill="none" stroke="#2457d6" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg><span><span class="vl">VOCALINK </span>SiteGuard</span>`;
/** ほかのVOCALINKサービスへの切り替え。公式サイトとVOCAL CHECKのヘッダーにも同じ一覧がある */
const SWITCH = html`<details class="site-switch"><summary><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2 2h4v4H2zM10 2h4v4h-4zM2 10h4v4H2zM10 10h4v4h-4z" fill="currentColor"/></svg><span>サービスサイト</span></summary><ul><li><a href="${SITE}/">VOCALINK-TEAM<small>公式サイト</small></a></li><li><a href="/" aria-current="true">SiteGuard<small>Webサイトの診断</small></a></li><li><a href="https://vocal-check.vocalink-team.com/">VOCAL CHECK<small>歌唱データの確認</small></a></li><li><a href="https://bpm-check.vocalink-team.com/">VOCALINK BPM CHECK<small>曲のBPMとキーの確認</small></a></li></ul></details>`;
function layout(title, body, user) {
  return html`<!doctype html><html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#ffffff"><meta name="referrer" content="same-origin"><title>${title} | SiteGuard</title><link rel="stylesheet" href="${CSS}"><script src="${FIELD}" defer></script></head>
<body><canvas id="field" aria-hidden="true"></canvas><div class="bg-grid" aria-hidden="true"></div><div class="bg-glow" aria-hidden="true"></div><div class="bg-glow g2" aria-hidden="true"></div>
<header class="top"><div class="wrap nav"><a class="brand" href="/" aria-label="SiteGuard トップへ">${LOGO}</a>${user
    ? html`<nav aria-label="メニュー">${SWITCH}${user.admin && html`<a href="/admin">管理</a>`}<a href="/sites">サイト一覧</a><a href="/account">設定</a><form method="post" action="/logout"><button class="link">ログアウト</button></form></nav>`
    : html`<nav aria-label="メニュー">${SWITCH}<a class="cta" href="/register">新規登録</a><a class="outline" href="/login">ログイン</a></nav>`}</div></header><main>${body}</main>
<footer class="foot"><div class="wrap"><div class="foot-grid"><div><a class="brand" href="/" aria-label="SiteGuard トップへ">${LOGO}</a><p>運営：VOCALINK-TEAM</p></div>
<div><h2>VOCALINK-TEAM</h2><ul><li><a href="${SITE}/">公式サイト</a></li><li><a href="${ACCOUNT_URL}">VOCALINK ACCOUNT</a></li></ul></div>
<div><h2>お問い合わせ</h2><ul><li><a href="${SITE}/request.html">お問い合わせ</a></li><li><a href="${SITE}/privacy.html">公式サイトのプライバシーポリシー</a></li>${EFFECTIVE && html`<li><a href="/terms">SiteGuardの利用規約</a></li><li><a href="/privacy">SiteGuardのプライバシーポリシー</a></li>`}</ul></div></div>
<div class="foot-bottom">© VOCALINK-TEAM</div></div></footer></body></html>`.toString();
}
/** 公式サイトの下層ページと同じ見出し(英字のラベル+大きな題名+青い点) */
const head = (label, t) => html`<div class="eyebrow">${label}</div><h1>${t}<i aria-hidden="true">.</i></h1>`;
const alert = (m) => m && html`<p class="alert" role="alert">${m}</p>`;
export const message = (t, m, user) => layout(t, html`${head('SiteGuard', t)}<p>${m}</p><p><a href="/">トップへ戻る</a></p>`, user);

export const landing = (guard) => layout('サイトの診断', html`<section class="hero"><div class="eyebrow">Website security check</div><h1>サイトの弱点を、<i>攻撃される前に。</i></h1>
<p>ドメインを登録すると、危険な設定や公開されたままの機密ファイルを調べ、直し方と一緒に報告します。</p>
<div class="actions"><a class="button" href="/register">サイトを登録する <span aria-hidden="true">→</span></a><a class="button ghost" href="/login">ログイン</a></div></section>
<div class="cards"><section class="card"><h2>診断</h2><p>HTTPS、セキュリティヘッダー、Cookie、公開ファイル、外部スクリプト、メールの成りすまし対策を調べます。攻撃用のデータは送りません。</p></section>
${guard && html`<section class="card"><h2>防御</h2><p>SQLインジェクションやXSS、ログインの総当たり、過剰アクセスを検知します。最初は記録だけを行い、確認してから遮断に切り替えられます。</p></section>`}
<section class="card"><h2>所有確認</h2><p>診断できるのは、管理者であることを確認できたサイトだけです。知らない人に自分のサイトを調べられる心配はありません。</p></section></div>
<h2>使い方</h2><ol class="flow"><li class="card"><h3>登録する</h3><p>調べたいサイトのドメインを追加します。</p></li><li class="card"><h3>所有を確認する</h3><p>DNSかファイルで、管理者であることを示します。</p></li><li class="card"><h3>診断する</h3><p>ボタンを押すと、数十秒ほどで結果が出ます。</p></li><li class="card"><h3>直す</h3><p>危険度の高い順に、直し方を確認します。</p></li></ol>`);

export const authForm = (kind, { email = '', error, invite } = {}) => {
  const reg = kind === 'register', t = reg ? '新規登録' : 'ログイン';
  return layout(t, html`${head('SiteGuard', t)}<div class="panel">${alert(error)}<form method="post" action="/${kind}" class="stack">
<label>メールアドレス<input type="email" name="email" value="${email}" required autocomplete="username" maxlength="254"></label>
<label>パスワード${reg && html`<small>12文字以上</small>`}<input type="password" name="password" required ${reg && html`minlength="12"`} maxlength="200" autocomplete="${reg ? 'new-password' : 'current-password'}"></label>
${reg && invite && html`<label>招待コード<input name="invite" required maxlength="200" autocomplete="off" autocapitalize="none" spellcheck="false"></label>`}
${reg && AGREE}
<button class="button">${reg ? '登録する' : 'ログインする'}</button></form>
<p>${reg ? html`登録済みの方は<a href="/login">ログイン</a>` : html`はじめての方は<a href="/register">新規登録</a>`}</p></div>`);
};

const AGREE = html`<label class="check"><input type="checkbox" name="agree" value="yes" required><span>自分が管理しているか、管理者の許可を得たサイトだけを登録します</span></label>${EFFECTIVE && html`<p class="muted">登録すると、<a href="/terms">利用規約</a>と<a href="/privacy">プライバシーポリシー</a>に同意したことになります。</p>`}`;
export const vocalinkForm = ({ kind, invite, error }) => {
  const reg = kind === 'register', t = reg ? '新規登録' : 'ログイン';
  return layout(t, html`${head('VOCALINK ACCOUNT', t)}<div class="panel">${alert(error)}
${reg ? html`<p>SiteGuardは、VOCALINK ACCOUNTで利用します。お持ちでない方は、次の画面で作成できます。</p><form method="post" action="/register" class="stack">
${invite && html`<label>招待コード<input name="invite" required maxlength="200" autocomplete="off" autocapitalize="none" spellcheck="false"></label>`}${AGREE}
<button class="button">VOCALINK ACCOUNTで登録する</button></form><p>登録済みの方は<a href="/login">ログイン</a></p>`
    : html`<p><a class="button" href="/auth/start">VOCALINK ACCOUNTでログイン</a></p><p>パスワードを忘れた方は、<a href="${ACCOUNT_URL}">VOCALINK ACCOUNTの画面</a>で再設定できます。</p><p>はじめての方は<a href="/register">新規登録</a></p>`}</div>`);
};
const marked = (t) => t.split(/(【要確認[^】]*】)/).map((x) => (x.startsWith('【要確認') ? html`<mark>${x}</mark>` : x));
export const legal = (user, kind) => {
  const d = LEGAL[kind];
  return layout(d.title, html`${head('SiteGuard', d.title)}${EFFECTIVE ? html`<p>効力発生日: ${EFFECTIVE}</p>` : alert('これは下書きです。管理者だけに表示しています。まだ効力はありません。')}
<p>土台になる規約: <a href="${d.base[1]}">${d.base[0]}</a></p><div class="legal">${d.sections.map(([t, body]) => html`<h2>${t}</h2>${body.map((b) => (Array.isArray(b) ? html`<ul>${b.map((x) => html`<li>${marked(x)}</li>`)}</ul>` : html`<p>${marked(b)}</p>`))}`)}</div>`, user);
};
export const goVocalink = (url) => layout('移動しています', html`${head('VOCALINK ACCOUNT', '移動しています')}<div class="panel"><p>VOCALINK ACCOUNTに移動します。</p><p>自動で移動しない場合は、<a href="${url}">こちらから進んでください</a>。</p></div>`);
const userName = (u) => u.vocalink_id ?? u.email;
export const account = (user, { vocalink, error, sites, scans, webhook, webhookError, notify, hour, list, saved }) => layout('設定', html`${head('SiteGuard', '設定')}${alert(error)}${saved && html`<p class="saved" role="status">保存しました。</p>`}
${settingsPanel(user, list, webhook, notify, hour)}${webhookPanel(user, webhook, webhookError)}${planPanel(user, sites, scans)}<section class="panel"><h2>アカウント</h2>
<dl class="options-dl"><dt>${vocalink ? '利用者番号' : 'メールアドレス'}</dt><dd class="host">${userName(user)}</dd></dl>
${vocalink && html`<p>SiteGuardは、メールアドレスを受け取らず、この番号だけで利用者を見分けます。メールアドレスやパスワードの変更は、<a href="${ACCOUNT_URL}">VOCALINK ACCOUNTの画面</a>で行います。</p>`}
</section><section class="panel"><h2>退会</h2><p>登録したサイトと診断結果がすべて消え、元に戻せません。サーバー会社のバックアップには、その後もしばらく残ることがあります。${vocalink && 'VOCALINK ACCOUNT自体は残り、ほかのサービスで引き続き使えます。'}</p>
<form method="post" action="/account/delete" class="stack"><label>確認のため、「退会」と入力してください<input name="confirm" required autocomplete="off" maxlength="20"></label>
${!vocalink && html`<label>パスワード<input type="password" name="password" required autocomplete="current-password" maxlength="200"></label>`}
<button class="button red">退会してデータを削除する</button></form></section>`, user);
function planPanel(user, sites, scans) {
  const p = planOf(user);
  return html`<section class="panel"><h2>${p.name}</h2><dl class="options-dl plan"><dt>登録サイト</dt><dd>${sites} / ${p.sites}件</dd><dt>24時間以内の診断</dt><dd>${scans} / ${p.scansPerDay}回</dd><dt>診断の履歴</dt><dd>${p.historyText}</dd><dt>自動の定期診断と通知</dt><dd>${p.schedule ? 'あり' : 'なし'}</dd></dl>${p === PLANS.free && html`<p>有料プランは準備中です。</p>`}</section>`;
}
/** 全サイトの定期診断と通知を、1つのフォームでまとめて保存する */
const nextText = (s, last, hour) => { const t = nextScanAt(s, last, hour); return t === null ? '' : t <= Date.now() ? '次はまもなく' : `次は ${when(t)} ごろ`; };
function settingsPanel(user, list, webhook, notify, hour) {
  if (!planOf(user).schedule) return html`<section class="panel"><h2>定期診断と通知</h2><p>自動の定期診断とDiscord通知は、有料プランで使えます。</p></section>`;
  if (!list.length && !webhook) return html`<section class="panel"><h2>定期診断と通知</h2><p><a href="/sites">サイトを追加</a>すると、ここで定期診断の間隔を選べます。</p></section>`;
  return html`<section class="panel"><h2>定期診断と通知</h2><form method="post" action="/account/settings" class="stack">
${list.map((s) => html`<label class="site-row"><span class="host">${s.host}<small>${s.verified_at ? nextText(s, s.last, hour) : '所有確認が済むと始まります'}</small></span><select name="site_${s.id}">${Object.entries(SCHEDULES).map(([k, [name]]) => (s.schedule === k ? html`<option value="${k}" selected>${name}</option>` : html`<option value="${k}">${name}</option>`))}</select></label>`)}
${list.length > 0 && html`<label class="site-row"><span>始める時刻<small>日本時間。全サイト共通です</small></span><select name="hour"><option value="any">決めない</option>${Array.from({ length: 24 }, (_, h) => (h === hour ? html`<option value="${h}" selected>${h}時</option>` : html`<option value="${h}">${h}時</option>`))}</select></label>`}
${webhook && html`<fieldset class="choices"><legend>Discordに通知するとき</legend>${Object.entries(NOTIFY).map(([k, name]) => html`<label class="check"><input type="radio" name="notify" value="${k}" ${notify === k && html`checked`}><span>${name}</span></label>`)}</fieldset>`}
<button class="button">まとめて保存する</button></form></section>`;
}
function webhookPanel(user, webhook, problem) {
  if (!planOf(user).schedule && !webhook) return '';
  return html`<section class="panel"><h2>Discordの通知先</h2>${problem && alert(problem)}<p>診断の結果をDiscordでお知らせします。送るのは、点数と問題の件数です。問題の名前は書きません。</p>
${webhook ? html`<p><b>登録済み</b>(Webhook ID ${webhook.split('/').at(-2)})</p><form method="post" action="/account/webhook/delete"><button class="button ghost">通知をやめる</button></form>`
    : html`<form method="post" action="/account/webhook" class="stack"><label>Webhook URL<input type="password" name="webhook" required maxlength="300" autocomplete="off" placeholder="https://discord.com/api/webhooks/…"></label><p class="muted">Discordのチャンネルの設定で「連携サービス」、「ウェブフック」の順に開くと作れます。このURLを知っている人は誰でも投稿できるので、ほかの人に見せないでください。</p><button class="button">テスト送信して登録する</button></form>`}</section>`;
}
const mb = (n) => `${Math.max(1, Math.round(n / 1048576))}MB`;
const stat = (label, value, note) => html`<div class="card"><p class="muted">${label}</p><p class="value">${value}</p><p class="muted">${note}</p></div>`;
const planPill = (u) => pill([planOf(u) === PLANS.free ? 'off' : 'ok', planOf(u).name]);
export const admin = (user, { q, list, more, stats: s, failures, backup }) => layout('管理者画面', html`${head('Admin', '管理者画面')}
<div class="stats">${stat('利用者', `${s.users}人`, `有料 ${s.paid}人、無料 ${s.users - s.paid}人`)}${stat('登録サイト', `${s.sites}件`, `所有確認済み ${s.verified}件`)}${stat('24時間の診断', `${s.scans}回`, `失敗 ${s.failed}回、実行中 ${s.active}件`)}${stat('サーバーのメモリ', mb(s.memory), `データ ${mb(s.disk)}、${when(s.since)} に起動`)}</div>
<p><a class="button" href="/admin/invites">招待コードを作る</a></p><p class="note"><a href="/admin/backup">バックアップ</a>: ${backup ? `最後に取ったのは ${when(backup)}` : 'まだ取っていません'}</p>${!EFFECTIVE && html`<p>規約の下書き: <a href="/terms">利用規約</a>、<a href="/privacy">プライバシーポリシー</a>(管理者だけに表示)</p>`}<h2>利用者</h2><form method="get" action="/admin" class="inline"><label>利用者番号かメモで検索<input name="q" value="${q}" maxlength="100" autocapitalize="none" spellcheck="false"></label><button class="button ghost">検索する</button></form>
${list.length ? html`<ul class="rows users">${list.map((u) => html`<li><div class="grow"><a class="host" href="/admin/users/${u.id}">${u.memo || userName(u)}</a><span class="muted host">${u.memo && html`${userName(u)}<br>`}${u.id === user.id && 'あなた、'}サイト${u.sites}件、${when(u.created_at)} 登録</span></div>${u.suspended === 1 && pill(['warn', '停止中'])}${planPill(u)}</li>`)}</ul>` : html`<p class="empty">一致する利用者はいません。</p>`}
${more && html`<p class="muted">新しい順に200人まで表示しています。ほかの利用者は検索してください。</p>`}
<h2>最近の診断の失敗</h2>${failures.length ? html`<ul class="rows">${failures.map((f) => html`<li><div class="grow"><a class="host" href="/admin/users/${f.user_id}">${f.host}</a><span class="muted">${when(f.created_at)} ${f.error}</span></div></li>`)}</ul>` : html`<p class="empty">失敗した診断はありません。</p>`}`, user);

export const adminInvites = (user, { list, shared, open, code, error }) => layout('招待コード', html`<p class="crumb"><a href="/admin">← 管理者画面</a></p>${head('Admin', '招待コード')}${alert(error)}
${open && html`<p class="note">今は、招待コードがなくても誰でも登録できる設定です。</p>`}
${code && html`<div class="panel"><h2>コードを作りました</h2><p><code class="invite">${code}</code></p><p><strong>この画面を閉じると、もう表示できません。</strong>今のうちにコピーして、相手に直接伝えてください。</p></div>`}
<div class="panel"><h2>新しく作る</h2><form method="post" action="/admin/invites" class="stack">
<label>使える人数<select name="uses">${INVITE_USES.map((n) => html`<option value="${n}">${n}人</option>`)}</select></label>
<label>期限<select name="days">${INVITE_DAYS.map((n) => (n === 30 ? html`<option value="${n}" selected>${n}日</option>` : html`<option value="${n}">${n}日</option>`))}</select></label>
<label>メモ(任意)<small>どこに送ったかの目印。相手の氏名や連絡先は書かないでください</small><input name="memo" maxlength="100" autocomplete="off"></label>
<button class="button">コードを作る</button></form></div>
<h2>作ったコード</h2>${list.length ? html`<ul class="rows">${list.map((i) => html`<li><div class="grow"><span class="host">${i.memo || 'メモなし'}</span><span class="muted">末尾 ${i.hint}、${i.used}/${i.max_uses}人が使用、${when(i.expires_at)} まで</span></div>${i.state ? pill(['muted', i.state]) : html`${pill(['ok', '使えます'])}<form method="post" action="/admin/invites/${i.id}/stop"><button class="button ghost">止める</button></form>`}</li>`)}</ul>` : html`<p class="empty">まだ作っていません。</p>`}
<p class="muted">コードを止めても、すでに登録した人はそのまま使えます。期限から90日が過ぎたコードは、一覧から自動で消えます。</p>
${shared && html`<h2>共通の招待コード</h2><p><code>.env</code> の <code>INVITE_CODE</code> に書いたコードも使えます。人数や期限の制限はありません。やめるときは、<code>INVITE_CODE=</code> のあとを空にして再デプロイします。</p>`}`, user);
export const adminBackup = (user, { error, last }) => layout('バックアップ', html`<p class="crumb"><a href="/admin">← 管理者画面</a></p>${head('Admin', 'バックアップ')}${alert(error)}
<p>利用者、サイト、診断結果、設定のすべてを、暗号化した1つのファイルで保存します。${last ? `最後に取ったのは ${when(last)} です。` : 'まだ一度も取っていません。'}</p>
<div class="panel"><form method="post" action="/admin/backup" class="stack"><label>ファイルを開くためのパスワード<small>半角の英数字と「-」「_」で16文字以上</small><input type="password" name="password" required minlength="16" maxlength="100" autocomplete="new-password"></label>
<label>もう一度入力<input type="password" name="again" required minlength="16" maxlength="100" autocomplete="new-password"></label>
<p class="muted">パスワードはどこにも保存しません。忘れるとファイルを開けなくなるので、ファイルとは別の場所に控えてください。</p><button class="button">バックアップをダウンロードする</button></form></div>
<h2>ファイルの扱い</h2><p>全員の診断結果(サイトの弱点)とDiscordのWebhook URLが入っています。ほかの人に渡したり、GitHubに置いたりしないでください。<strong>取ってから90日を過ぎたファイルは消してください。</strong>退会した利用者の情報も含まれるため、プライバシーポリシーで90日以内に消すと約束します。</p>
<h2>復元のしかた</h2><ol class="steps"><li>ファイルの名前を <code>restore.sgbackup</code> に変え、サーバーのデータベース(<code>siteguard.db</code>)と同じフォルダーに置きます。</li><li><code>.env</code> に <code>RESTORE_PASSWORD=</code> の行を足し、<code>=</code> のあとにパスワードを書きます。</li><li>サーバーを再起動します。ログに「バックアップから復元しました」と出れば完了です。</li><li><code>.env</code> の <code>RESTORE_PASSWORD</code> の行を消します。</li></ol>
<p class="muted">今のデータがバックアップの時点に戻り、全員がログインし直しになります。戻す前のデータは、別の名前で同じフォルダーに残ります。</p>`, user);
export const adminUser = (user, u, { error, scans, hosts }) => {
  const p = planOf(u), free = p === PLANS.free;
  return layout('利用者', html`<p class="crumb"><a href="/admin">← 管理者画面</a></p><h1 class="host">${u.memo || '利用者'}</h1>${alert(error)}
<p class="state">${planPill(u)}${u.isAdmin && pill(['mon', '管理者'])}${u.suspended === 1 && pill(['warn', '停止中'])}</p>
<div class="options"><section><h3>利用状況</h3><dl><dt>${u.vocalink_id ? '利用者番号' : 'メールアドレス(以前のパスワード登録)'}</dt><dd class="host">${userName(u)}</dd><dt>登録日時</dt><dd>${when(u.created_at)}</dd><dt>登録サイト</dt><dd>${u.sites} / ${p.sites}件</dd><dt>24時間以内の診断</dt><dd>${scans} / ${p.scansPerDay}回</dd></dl></section>
<section><h3>プラン</h3><p>切り替えると、すぐに上限が変わります。無料に戻しても、登録済みのサイトと診断結果は消えません。</p><form method="post" action="/admin/users/${u.id}/plan"><input type="hidden" name="plan" value="${free ? 'paid' : 'free'}"><button class="button">${free ? '有料プランにする' : '無料プランに戻す'}</button></form></section></div>
<h2>メモ</h2><form method="post" action="/admin/users/${u.id}/memo" class="inline"><label>誰かを見分けるための覚え書き<small>管理者だけに見えます。本名や連絡先は書かないでください</small><input name="memo" value="${u.memo}" maxlength="200" autocomplete="off"></label><button class="button ghost">保存する</button></form>
<h2>登録サイト</h2>${hosts.length ? html`<ul class="rows">${hosts.map((h) => html`<li><span class="grow host">${h.host}</span>${pill(h.verified_at ? ['ok', '確認済み'] : ['off', '未確認'])}</li>`)}</ul><p class="muted">診断結果はサイトの弱点にあたるため、管理者にも表示しません。</p>` : html`<p class="empty">登録しているサイトはありません。</p>`}
${!u.isAdmin && html`<h2>利用停止</h2><p>${u.suspended ? '今はログインできません。再開すると、以前のデータのまま使えます。' : '停止するとすぐにログアウトさせ、再開するまでログインできなくします。データは残ります。'}</p><form method="post" action="/admin/users/${u.id}/suspend"><input type="hidden" name="suspended" value="${u.suspended ? 0 : 1}"><button class="button ghost">${u.suspended ? '利用を再開する' : '利用を停止する'}</button></form>
<details class="danger"><summary>この利用者を削除する</summary><p>登録したサイトと診断結果もすべて消え、元に戻せません。VOCALINK ACCOUNT自体は残ります。</p><form method="post" action="/admin/users/${u.id}/delete" class="inline"><label>確認のため、「削除」と入力してください<input name="confirm" required autocomplete="off" maxlength="20"></label><button class="button red">利用者を削除する</button></form></details>`}`, user);
};
export const deleted = (vocalink) => layout('退会しました', html`${head('SiteGuard', '退会しました')}<p>登録したサイトと診断結果を削除しました。</p>${vocalink && html`<p><a href="${ACCOUNT_URL}">VOCALINK ACCOUNTの画面</a>の「連携中のサービス」で、SiteGuardとの連携も解除できます。</p>`}<p><a href="/">トップへ戻る</a></p>`);

const gradeMark = (s) => (s?.status === 'done' ? html`<span class="grade g${s.grade}">${s.grade}</span>` : html`<span class="grade none">–</span>`);
const guardState = (s) => (!s.guard_seen_at ? ['off', '未設置'] : Date.now() - s.guard_seen_at > 5 * 60e3 ? ['warn', '通信なし'] : s.config?.mode === 'block' ? ['ok', '遮断中'] : ['mon', '記録のみ']);
const pill = ([c, t]) => html`<span class="pill ${c}">${t}</span>`;

export const sites = (user, list, { error, value = '' } = {}) => layout('サイト一覧', html`${head('SiteGuard', 'サイト一覧')}${alert(error)}
<form method="post" action="/sites" class="inline"><label>追加するサイト<input name="host" value="${value}" placeholder="www.your-site.jp" required maxlength="300" autocapitalize="none" spellcheck="false"></label><button class="button">追加する</button></form>
${list.length ? html`<ul class="rows">${list.map((s) => html`<li>${gradeMark(s.scan)}<div class="grow"><a class="host" href="/sites/${s.id}">${s.host}</a><span class="muted">${!s.verified_at ? '所有確認が必要です' : s.scan ? html`最新の診断: ${when(s.scan.created_at)} ${STATUS[s.scan.status]}` : 'まだ診断していません'}</span></div>${s.guard && html`<a class="side" href="/sites/${s.id}/guard">防御 ${pill(guardState(s))}</a>`}</li>`)}</ul>`
    : html`<p class="empty">まだサイトがありません。上の欄にドメイン名を入力して追加してください。</p>`}`, user);

const siteHead = (s, tab) => html`<p class="crumb"><a href="/sites">← サイト一覧</a></p><h1 class="host">${s.host}</h1>${s.guard && html`<nav class="tabs"><a href="/sites/${s.id}" ${tab === 'scan' && html`aria-current="page"`}>診断</a><a href="/sites/${s.id}/guard" ${tab === 'guard' && html`aria-current="page"`}>防御</a></nav>`}`;

function schedulePanel(user, s, last, webhook, hour) {
  if (!planOf(user).schedule) return html`<p class="muted note">自動の定期診断とDiscord通知は、有料プランで使えます。</p>`;
  return html`<h2>自動の定期診断</h2><form method="post" action="/sites/${s.id}/schedule" class="actionbar"><fieldset class="choices"><legend>間隔</legend>${Object.entries(SCHEDULES).map(([k, [name]]) => html`<label class="check"><input type="radio" name="schedule" value="${k}" ${s.schedule === k && html`checked`}><span>${name}</span></label>`)}</fieldset><button class="button ghost">保存する</button></form>
<p class="muted">${s.schedule === 'off' ? '自動では診断しません。' : html`${nextText(s, last, hour)}です。1日の診断回数には数えません。時刻は<a href="/account">設定画面</a>で選べます。`}${s.schedule !== 'off' && !webhook && html`結果をDiscordで受け取るには、<a href="/account">設定画面</a>でDiscord通知を登録してください。`}</p>`;
}
export const site = (user, s, scans, { error, webhook, hour = null } = {}) => layout(s.host, html`${siteHead(s, 'scan')}${alert(error)}
${s.verified_at ? html`<form method="post" action="/sites/${s.id}/scans" class="actionbar"><p>診断には数十秒かかることがあります。サイトの内容は変更しません。</p><button class="button">診断を始める</button></form>
${schedulePanel(user, s, scans[0], webhook, hour)}<h2>診断の履歴 <small>${planOf(user).historyText}まで表示</small></h2>${scans.length ? html`<ul class="rows">${scans.map((c) => html`<li>${gradeMark(c)}<div class="grow"><a href="/sites/${s.id}/scans/${c.id}">${when(c.created_at)} の診断</a><span class="muted">${c.auto === 1 && '自動、'}${c.status === 'done' ? `${c.score}点、改善点${JSON.parse(c.findings).filter((f) => f.severity !== 'info').length}件` : STATUS[c.status]}</span></div></li>`)}</ul>` : html`<p class="empty">まだ診断していません。</p>`}`
    : html`<h2>所有確認</h2><p>このサイトの管理者であることを確認します。次のどちらか一方を設定してください。確認後も診断のたびに調べるので、設定は残しておいてください。</p>
<div class="options"><section><h3>DNSに追加する</h3><dl><dt>種類</dt><dd><code>TXT</code></dd><dt>名前</dt><dd><code>${TXT_PREFIX}${s.host}</code></dd><dt>値</dt><dd><code>${s.token}</code></dd></dl></section>
<section><h3>ファイルを置く</h3><dl><dt>場所</dt><dd><code>${FILE_PATH}</code></dd><dt>内容</dt><dd><code>${s.token}</code></dd></dl></section></div>
<form method="post" action="/sites/${s.id}/verify"><button class="button">設定したので確認する</button></form>`}
<details class="danger"><summary>サイトを削除する</summary><p>診断結果もすべて消え、元に戻せません。</p><form method="post" action="/sites/${s.id}/delete"><button class="button red">${s.host} を削除する</button></form></details>`, user);

export const scanResult = (user, s, c) => {
  if (c.status !== 'done') return layout('診断', html`${siteHead(s, 'scan')}${c.status === 'failed' ? alert(`診断できませんでした。${c.error}`) : html`<p class="empty" role="status">${STATUS[c.status]}です。終わると結果が自動で表示されます。</p>`}`, user);
  const fs = JSON.parse(c.findings), n = (k) => fs.filter((f) => f.severity === k).length;
  return layout('診断結果', html`${siteHead(s, 'scan')}<section class="summary"><span class="grade big g${c.grade}">${c.grade}</span><div><p class="score">${c.score}<small> / 100点</small></p><p class="muted">${when(c.created_at)} の診断</p></div>
<ul class="counts">${Object.keys(SEV).map((k) => html`<li class="s-${k}"><b>${n(k)}</b>${SEV[k]}</li>`)}</ul></section>
${fs.length ? html`<h2>見つかった項目</h2>${fs.map((f, i) => html`<details class="finding s-${f.severity}" ${(i < 3 || f.severity === 'critical') && html`open`}><summary><span class="sev">${SEV[f.severity]}</span>${f.title}</summary><p>${f.detail}</p>${f.evidence && html`<h4>確認した内容</h4><pre>${f.evidence}</pre>`}<h4>直し方</h4><p class="pre">${f.fix}</p></details>`)}` : html`<p class="empty">検査した範囲では、問題は見つかりませんでした。</p>`}
<p class="muted note">この診断は外から見える設定を調べるものです。アプリ固有の欠陥(権限の確認漏れなど)がないことを保証するものではありません。</p>`, user);
};

export const guard = (user, s, { config: c, events, counts, key, error, publicUrl }) => {
  const max = Math.max(1, ...counts.map((x) => x.n));
  return layout('防御', html`${siteHead(s, 'guard')}${alert(error)}
<p class="state">現在の状態: ${pill(guardState({ ...s, config: c }))}${s.guard_seen_at && html`<span class="muted">最終通信 ${when(s.guard_seen_at)}</span>`}</p>
${key && html`<section class="key"><h2>接続キー</h2><p>この画面を離れると二度と表示できません。サーバーの環境変数 <code>SITEGUARD_KEY</code> に設定してください。</p><pre>${key}</pre></section>`}
<h2>24時間の検知</h2>${counts.length ? html`<table class="bars"><tbody>${counts.map((x) => html`<tr><th scope="row">${RULE[x.rule]}</th><td><meter min="0" max="${max}" value="${x.n}"></meter></td><td class="num">${x.n}件</td></tr>`)}</tbody></table>` : html`<p class="empty">検知した攻撃はありません。</p>`}
${events.length > 0 && html`<h2>最近の記録</h2><div class="scroll"><table><thead><tr><th>日時</th><th>種類</th><th>対応</th><th>送信元</th><th>対象</th><th>問い合わせ番号</th></tr></thead><tbody>${events.map((e) => html`<tr><td class="nw">${when(e.at)}</td><td class="nw">${RULE[e.rule]}</td><td class="nw">${e.action === 'block' ? '遮断' : '記録'}</td><td><code>${e.ip}</code></td><td><code>${e.method} ${e.path}</code>${e.location && html`<br><small>${e.location}</small>`}</td><td><code>${e.ref}</code></td></tr>`)}</tbody></table></div>`}
<h2>設定</h2><form method="post" action="/sites/${s.id}/guard/config" class="stack">
<fieldset><legend>動作</legend><label class="check"><input type="radio" name="mode" value="monitor" ${c.mode !== 'block' && html`checked`}><span>記録のみ<small>通常の利用者を誤って検知しないか、まずこちらで数日確認します</small></span></label><label class="check"><input type="radio" name="mode" value="block" ${c.mode === 'block' && html`checked`}><span>遮断する<small>検知したリクエストを止めます</small></span></label></fieldset>
<div class="two"><label>1つのIPからのアクセス上限<small>1分あたり</small><input type="number" name="rateLimit" min="10" max="100000" value="${c.rateLimit}" required></label><label>ログイン試行の上限<small>5分あたり</small><input type="number" name="loginLimit" min="3" max="1000" value="${c.loginLimit}" required></label></div>
<label>ログインURL<small>1行に1つ</small><textarea name="loginPaths" rows="3">${c.loginPaths.join('\n')}</textarea></label>
<label>常に遮断するIPアドレス<small>1行に1つ</small><textarea name="blockedIps" rows="3">${c.blockedIps.join('\n')}</textarea></label>
<button class="button">設定を保存する</button><p class="muted">保存した設定は15秒ほどで反映されます。</p></form>
<h2>設置方法</h2><ol class="steps"><li><form method="post" action="/sites/${s.id}/guard/key"><button class="button ghost">接続キーを${s.guard_key_hash ? '再発行' : '発行'}する</button></form>${s.guard_key_hash && html`<small>再発行すると、今のキーは使えなくなります。</small>`}</li>
<li><a href="/downloads/siteguard.cjs">siteguard.cjsをダウンロード</a>し、サイトのサーバーに置きます(Node.js 18以降が必要です)。</li>
<li>次のどちらかの方法で動かします。<h3>Node.js(Express)に組み込む</h3><pre>const { siteguard } = require('./siteguard.cjs');

app.use(express.json());
app.use(siteguard({
  endpoint: '${publicUrl}',
  key: process.env.SITEGUARD_KEY,
  trustProxy: 0, // nginxなどが前に1台あるなら1
}));</pre><h3>PHPやRubyなど、ほかのサイトの前に置く</h3><pre>node siteguard.cjs \\
  --upstream http://127.0.0.1:3000 \\
  --listen 8080 --trust-proxy 1 \\
  --endpoint ${publicUrl}</pre><p>nginxなどでHTTPSを受け、その転送先を8080番にします。nginxでは <code>proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;</code> も設定してください。</p></li></ol>`, user);
};
