import crypto from 'node:crypto';
import { EXPOSED, exposedFinding, checkHeaders, checkCookies, checkCors, checkHtml, checkTls, finding as f } from './checks.js';

const PENALTY = { critical: 45, high: 25, medium: 10, low: 3, info: 0 };
export function grade(findings) {
  const score = Math.max(0, 100 - findings.reduce((s, x) => s + PENALTY[x.severity], 0));
  let g = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  if (findings.some((x) => x.severity === 'critical')) g = 'F';
  return { score, grade: g };
}
const bare = (h) => h.replace(/^www\./, '');
const TEST_ORIGIN = 'https://siteguard-origin-check.invalid';

/** 自社の防御プログラムに診断を遮断されないための署名。キーのハッシュを鍵に使う */
export const scanSignature = (keyHash, host, now = Date.now()) => `${now}.${crypto.createHmac('sha256', keyHash).update(`${now}.${host}`).digest('hex')}`;

/** selfHost: SiteGuard自身のホスト名。同じサーバーにあるサイトを見分けるために使う */
/** mayVisit: www有無だけが違うホストへの転送を追ってよいか(所有確認が済んでいるか)を答える関数 */
export async function scan(net, host, { guardKeyHash, mayVisit = async () => false, selfHost = '' } = {}) {
  const findings = [];
  const headersFor = (h) => (h === host && guardKeyHash ? { 'x-siteguard-scan': scanSignature(guardKeyHash, host) } : {});
  const get = (url, extra = {}, maxBytes) => net.request(url, { headers: { ...headersFor(new URL(url).hostname), ...extra }, ...(maxBytes ? { maxBytes } : {}) });
  const attempt = (p) => p.then((v) => [v, null], (e) => [null, e]);

  // 転送は、所有確認が済んだホストの中だけ追う。確認できていないサイトには一切アクセスしない
  const visits = new Map([[host, true]]);
  const allowed = (h) => { if (!visits.has(h)) visits.set(h, bare(h) === bare(host) && mayVisit(h)); return visits.get(h); };
  async function follow(start, extra) {
    let url = start;
    for (let i = 0; i < 6; i++) {
      const r = await get(url, extra);
      if (![301, 302, 303, 307, 308].includes(r.status) || !r.headers.location) return { res: r };
      let next; try { next = new URL(r.headers.location, url); } catch { return { res: r }; }
      if (next.port || !/^https?:$/.test(next.protocol) || !(await allowed(next.hostname))) return { res: r, external: next.origin };
      url = next.href;
    }
    throw new Error('転送が繰り返されています');
  }

  const [[plain, plainErr], [secure, secureErr]] = await Promise.all([attempt(follow(`http://${host}/`)), attempt(follow(`https://${host}/`))]);
  // こちら側の通信制限を、相手のサイトの問題として報告しない
  const infra = [plainErr, secureErr].find((e) => e?.infra);
  if (infra) throw new Error(`診断サーバーの通信制限により、診断できませんでした: ${infra.message}`);
  if (!plain && !secure) throw new Error(`サイトに接続できませんでした: ${secureErr?.message ?? plainErr?.message}`);

  if (!secure) findings.push(f('no-https', 'high', 'HTTPSで接続できない', '通信内容が暗号化されず、盗聴や改ざんを受けるおそれがあります。', "Let's Encryptなどで証明書を取得し、HTTPSを有効にします。", secureErr?.message));
  else {
    if (plain && !plain.res.url.startsWith('https:') && !plain.external?.startsWith('https:')) findings.push(f('no-redirect', 'medium', 'HTTPからHTTPSへ転送されない', '暗号化されない接続のまま利用されるおそれがあります。', 'HTTPへのアクセスをすべてHTTPSへ301転送します。'));
    const [t] = await attempt(net.tlsProbe(host));
    if (t) findings.push(...checkTls(t));
    const [old] = await attempt(net.tlsProbe(host, { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' }));
    if (old) findings.push(f('old-tls', 'medium', `古い暗号化方式(${old.protocol})が有効`, 'TLS 1.0と1.1は安全性の問題から廃止されています。', 'サーバーの設定でTLS 1.2と1.3だけを許可します。'));
  }

  // 同じサーバーにあるサイトは、中からつなぐと外とは別の受け口に届き、本物と違う証明書が返る。
  // 正しい証明書が見えなかったときだけ、通信経路に関する判定をやめて、判定できなかったことを伝える
  if (findings.some((x) => ['cert-invalid', 'cert-expired'].includes(x.id)) && selfHost) {
    const [[mine], [theirs]] = await Promise.all([attempt(net.pin(selfHost)), attempt(net.pin(host))]);
    if (mine && mine === theirs) {
      const unsure = ['cert-invalid', 'cert-expired', 'cert-expiring', 'old-tls', 'no-redirect'];
      findings.splice(0, findings.length, ...findings.filter((x) => !unsure.includes(x.id)),
        f('same-server', 'info', '証明書とHTTPSへの転送は判定できない', 'このサイトはSiteGuardと同じサーバーで動いています。サーバーの中からは、外から見える証明書や転送の設定を調べられません。点数にも含めていません。', 'スマートフォンなど外部のブラウザーでサイトを開き、証明書の警告が出ないことと、http:// で開いてもhttps:// に変わることを確認してください。'));
    }
  }

  const main = secure ?? plain;
  if (main.external) findings.push(f('external', 'info', '別のサイトへ転送されている', '転送先は所有確認が済んでいないため、検査していません。点数には、転送先のページの状態が含まれていません。', '転送先もご自身のサイトなら、そのサイトを登録して所有確認をします。', main.external));
  else {
    const finalHost = new URL(main.res.url).hostname;
    if (finalHost !== host) findings.push(f('other-host', 'info', `${finalHost} へ転送されている`, `公開ファイルの検査は、所有確認が済んだ ${host} だけで行いました。`, `${finalHost} も登録して検査してください。`));
    if (main.res.status >= 400) findings.push(f('status', 'info', `トップページがエラー(${main.res.status})を返した`, '検査用アクセスが遮断されたか、サイトに障害が起きています。以下の結果は正確でない可能性があります。', 'サイトの状態と、WAFなどの遮断設定を確認します。'));
    findings.push(...checkHeaders(main.res), ...checkCookies(main.res), ...checkHtml(main.res));
    const [cors] = await attempt(get(main.res.url, { origin: TEST_ORIGIN }, 1024));
    if (cors) findings.push(...checkCors(cors, TEST_ORIGIN));
  }

  // 負荷をかけないよう1件ずつ確認する
  const base = `${secure ? 'https' : 'http'}://${host}`;
  let errors = 0; const failed = [];
  for (const e of EXPOSED) {
    const check = () => attempt(get(base + e[0], {}, 64 * 1024));
    let [r, err] = await check();
    if (!r) [r, err] = await check(); // 一時的な通信の失敗に備えて1回だけやり直す
    if (!r) { failed.push(`${e[0]}: ${err.message}`); if (++errors >= 3) break; continue; }
    if (r.status === 200 && e[3](r)) findings.push(exposedFinding(e));
  }
  if (errors) findings.push(f('incomplete', 'info', '公開ファイルの検査が一部完了しなかった', `${errors}件の確認で応答がありませんでした。${errors >= 3 ? '残りの確認は中止しました。' : ''}`, '時間をおいて再度診断します。', failed.join('\n')));

  // メールの成りすまし対策。DMARCは、自分になければ親ドメインの設定が適用される
  const mail = bare(host), isDmarc = (r) => /^v=DMARC1/i.test(r);
  async function findDmarc() {
    for (let d = mail; d.includes('.'); d = d.slice(d.indexOf('.') + 1)) {
      const rows = await net.getTxt(`_dmarc.${d}`);
      if (!rows) return null; // DNSの障害。未設定とは判断しない
      if (rows.some(isDmarc)) return d;
    }
    return '';
  }
  const [spf, dmarc] = await Promise.all([net.getTxt(mail), findDmarc()]);
  // サブドメインはCNAMEのことが多く、その場合はSPFを追加できない。親のDMARCで守られていれば参考情報にとどめる
  const inherited = Boolean(dmarc) && dmarc !== mail;
  if (spf && !spf.some((r) => /^v=spf1/i.test(r))) findings.push(inherited
    ? f('spf', 'info', 'サブドメインにSPFレコードがない', `このサブドメインには、親ドメイン ${dmarc} のDMARCの設定が適用されます。`, `メールを送らないサブドメインなら、急いで対応する必要はありません。CNAMEを設定している名前には、SPFのTXTレコードを追加できません。成りすましを防ぐには、${dmarc} のDMARCを段階的に厳しくします。`)
    : f('spf', 'low', 'SPFレコードがない', 'このドメインを装った迷惑メールを見分けにくくなります。', 'メールを送らないドメインなら、TXTレコードに「v=spf1 -all」を設定します。送る場合はメール事業者の指定に従います。'));
  if (dmarc === '') findings.push(f('dmarc', 'low', 'DMARCレコードがない', '成りすましメールの扱いを受信側に指示できていません。', `_dmarc.${mail} のTXTレコードに「v=DMARC1; p=none; rua=mailto:受信用アドレス」を設定し、様子を見て厳しくします。`));

  const order = Object.keys(PENALTY);
  findings.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  return { findings, ...grade(findings) };
}
