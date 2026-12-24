// プランごとの上限。料金や決済はまだ扱わず、切り替えは管理画面で手動で行う。
export const PLANS = {
  free: { name: '無料プラン', sites: 1, scansPerDay: 3, history: 5, historyDays: null, historyText: '最新5件' },
  paid: { name: '有料プラン', sites: 10, scansPerDay: 20, history: 400, historyDays: 365, historyText: '1年分' },
};
/** 知らない値が入っていた場合は、無料プランとして扱う */
export const planOf = (user) => (Object.hasOwn(PLANS, user?.plan ?? '') ? PLANS[user.plan] : PLANS.free);
export const parseAdmins = (s) => new Set(String(s ?? '').normalize('NFKC').split(/[\s,、"'「」<>]+/).filter((x) => x.includes('@')).map((x) => x.toLowerCase()));
/** 設定の間違いをログから見分けるための説明。メールアドレス自体は出さない */
export function adminStatus(db, admins, oidc) {
  if (!admins.size) return 'ADMIN_EMAILSが設定されていないため、管理画面は使えません';
  if (!oidc) return 'VOCALINK ACCOUNTとの連携が設定されていないため、管理画面は使えません';
  const n = db.prepare('SELECT email FROM users WHERE vocalink_id IS NOT NULL').all().filter((u) => admins.has(u.email)).length;
  return n ? `管理画面を使える利用者は${n}人です` : 'ADMIN_EMAILSと同じメールアドレスの利用者がいません。アカウント画面に表示されるものと同じか確認してください';
}
