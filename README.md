# SiteGuard

サイトの診断と攻撃の防御を行うWebサービスです。Node.js 22.13以降で動きます。

## 動かす

動作見本(弱点のあるサイト付き。外部には接続しません):

```bash
npm install && npm run demo
```

通常の起動:

```bash
npm start
```

| 環境変数 | 内容 | 初期値 |
|---|---|---|
| `PUBLIC_URL` | 利用者が開くURL。本番ではhttps必須 | `http://localhost:3000` |
| `NODE_ENV` | 本番では `production` | なし |
| `PORT` / `HOST` | 待ち受け先 | `3000` / `127.0.0.1` |
| `TRUST_PROXY` | 手前にあるプロキシの台数 | `0` |
| `DB_PATH` | データベースの場所 | `data/siteguard.db` |

本番ではHTTPSを受けるプロキシの後ろに置きます。データベースと実行待ちの管理は1プロセス前提です。

## 構成

- `src/net.js` 外部への通信。内部ネットワークへの接続を防ぐ。診断の通信は必ずここを通す
- `src/verify.js` ドメインの所有確認
- `src/scanner/` 診断項目(`checks.js`)と実行手順(`index.js`)
- `src/app.js` / `src/views.js` 画面とAPI
- `guard/siteguard.cjs` 利用者のサーバーに置く防御プログラム
- `test/` テスト(`npm test`)

## 防御プログラムの限界

- 既知の攻撃パターンとの照合なので、すべての攻撃は防げません。アプリ側の修正の代わりにはなりません。
- 本文の検査は先頭の約128KBまでです。圧縮された本文とWebSocketの中身は検査しません。
- 回数制限はプロセスごとに数えます。大規模なDDoSにはCDNなどが必要です。
- Expressに組み込む場合、本文の検査には `express.json()` などを先に置く必要があります。
