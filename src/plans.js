// プランごとの上限。料金や決済はまだ扱わず、切り替えは管理画面で手動で行う。
export const PLANS = {
  free: { name: '無料プラン', sites: 1, scansPerDay: 3, history: 5, historyDays: null, historyText: '最新5件', schedule: false },
  paid: { name: '有料プラン', sites: 10, scansPerDay: 20, history: 400, historyDays: 365, historyText: '1年分', schedule: true },
};
/** 自動の定期診断の間隔(日) */
export const SCHEDULES = { daily: ['毎日', 1], weekly: ['毎週', 7], off: ['しない', null] };
const DAY = 864e5, JST = 9 * 3600e3;
/**
 * 次に自動で診断する時刻。自動で診断しないサイトはnull。
 * 最後の診断(手動も含む)の日から数え、失敗したときは翌日にやり直す。hour(日本時間)を選んでいなければ、最後の診断と同じ時刻にする
 */
export function nextScanAt({ schedule, verified_at: verified }, last, hour = null) {
  const days = Object.hasOwn(SCHEDULES, schedule) ? SCHEDULES[schedule][1] : null;
  if (!days || !verified) return null;
  const at = (t) => Math.floor((t + JST) / DAY) * DAY - JST + hour * 3600e3; // tと同じ日の、選んだ時刻
  if (!last) return hour === null ? verified : at(verified) + (at(verified) < verified ? DAY : 0);
  const wait = (last.status === 'failed' ? 1 : days) * DAY;
  return hour === null ? last.created_at + wait : at(last.created_at) + wait;
}
/** 知らない値が入っていた場合は、無料プランとして扱う */
export const planOf = (user) => (Object.hasOwn(PLANS, user?.plan ?? '') ? PLANS[user.plan] : PLANS.free);
export const parseList = (s) => new Set(String(s ?? '').normalize('NFKC').split(/[\s,、"'「」<>]+/).filter(Boolean).map((x) => x.toLowerCase()));
/** 設定の間違いをログから見分けるための説明。利用者の情報は出さない */
export function adminStatus(db, admins, oidc) {
  if (!oidc) return 'VOCALINK ACCOUNTとの連携が設定されていないため、管理画面は使えません';
  const n = db.prepare('SELECT vocalink_id, admin FROM users WHERE vocalink_id IS NOT NULL').all().filter((u) => u.admin || admins.has(u.vocalink_id)).length;
  return n ? `管理画面を使える利用者は${n}人です` : 'まだいません。設定画面の利用者番号をADMIN_IDSに設定してください';
}
