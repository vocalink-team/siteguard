// プランごとの上限。料金や決済はまだ扱わず、切り替えは管理画面で手動で行う。
export const PLANS = {
  free: { name: '無料プラン', sites: 1, scansPerDay: 3, history: 5, historyDays: null, historyText: '最新5件' },
  paid: { name: '有料プラン', sites: 10, scansPerDay: 20, history: 400, historyDays: 365, historyText: '1年分' },
};
/** 知らない値が入っていた場合は、無料プランとして扱う */
export const planOf = (user) => (Object.hasOwn(PLANS, user?.plan ?? '') ? PLANS[user.plan] : PLANS.free);
export const parseAdmins = (s) => new Set(String(s ?? '').split(/[\s,]+/).filter(Boolean).map((x) => x.toLowerCase()));
