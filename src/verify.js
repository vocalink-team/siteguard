// ドメイン所有確認。DNSのTXTレコードか、サイト直下の確認ファイルのどちらかで確認する。
export const TXT_PREFIX = '_siteguard.';
export const FILE_PATH = '/.well-known/siteguard-verify.txt';

export async function verifyOwnership(net, host, token) {
  const records = await net.getTxt(TXT_PREFIX + host);
  if (records?.some((r) => r.trim() === token)) return 'dns';
  for (const scheme of ['https', 'http']) {
    try {
      // リダイレクトは追わない(オープンリダイレクトを悪用した成りすましを防ぐ)
      const r = await net.request(`${scheme}://${host}${FILE_PATH}`, { maxBytes: 1024 });
      if (r.status === 200 && r.body.trim() === token) return 'file';
    } catch { /* 次の方法を試す */ }
  }
  return null;
}
