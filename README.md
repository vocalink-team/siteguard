# SiteGuard

サイトの弱点を診断するWebサービスです。攻撃を防ぐ機能は準備中で、初期設定では無効です。Node.js 22.13以降で動きます。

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
| `ADMIN_IDS` | 管理画面(`/admin`)で利用者のプラン変更、停止、削除ができる人の利用者番号。アカウント画面に表示される。カンマ区切り | なし |
| `OUTBOUND_PER_MINUTE` | 診断で外部に新しく接続する回数の、1分あたりの上限。`0`で無制限 | `40` |
| `RESTORE_PASSWORD` | データベースと同じフォルダーの`restore.sgbackup`から復元するときだけ設定する | なし |
| `INVITE_CODE` | 全員共通の招待コード。最初の管理者が登録するときに使う。空にすると、管理者画面で作ったコードだけで登録できる | なし |
| `VOCALINK_CLIENT_ID` / `VOCALINK_CLIENT_SECRET` | VOCALINK ACCOUNTでのログイン。未設定なら独自のパスワードログインになる | なし |
| `OPEN_REGISTRATION` | `yes` で誰でも登録可能にする | なし |
| `GUARD_ENABLED` | `yes` で防御機能(準備中)を有効にする | なし |
| `DB_PATH` | データベースの場所 | `data/siteguard.db` |

## サーバーで公開する

DockerとDocker Composeが使えるサーバー、独自ドメイン、外部から届く80番と443番ポートが必要です。ドメインのAレコードをサーバーのIPアドレスに向けてから、次を実行します。HTTPSの証明書は自動で取得・更新されます。

```bash
cp .env.example .env
```

`.env` にドメインと招待コードを書き込みます。

```bash
docker compose up -d --build
```

更新するとき:

```bash
git pull && docker compose up -d --build
```

データは `siteguard-data` ボリュームに残ります。

### Dockerを使えない場合(PCSなど)

Node.js 22.13以降の環境に全ファイルを置き、`npm install` の後、起動ファイルに `index.js` を指定します。`.env` がなければ、サーバーが条件を満たすかを調べる確認ページが開きます。条件を満たしたら `.env` を作って再起動します。

```
PUBLIC_URL=https://公開するドメイン
INVITE_CODE=推測されにくい合言葉
TRUST_PROXY=確認ページに出た数
```

HTTPSを使えない環境では起動しません。データベースと実行待ちの管理は1プロセス前提です。

## VOCALINK ACCOUNTとの連携

1. 公式サイトのSupabaseプロジェクトで Authentication → OAuth Apps を開き、連携先を追加する。
   - 名前: `SiteGuard` / 種類: Confidential
   - Redirect URI: `PUBLIC_URLの値/auth/callback`
2. 表示されたClient IDとClient Secretを、サーバーの環境変数か `.env` に設定して再起動する。リポジトリやチャットには書かない。

SiteGuardはVOCALINK ACCOUNTからメールアドレスを受け取らず、利用者番号だけを保存します。以前の版で保存したメールアドレスは、起動時に消します。パスワードだけで登録していた利用者は、登録し直す必要があります。

## 構成

- `src/net.js` 外部への通信。内部ネットワークへの接続を防ぐ。診断の通信は必ずここを通す
- `src/oidc.js` VOCALINK ACCOUNTでのログイン
- `src/invites.js` 管理者が作る招待コード(人数と期限つき)
- `src/backup.js` 暗号化したバックアップと復元。手順は管理者画面の「バックアップ」に表示する
- `src/discord.js` Discordへの通知
- `src/plans.js` プランごとの上限と定期診断の間隔
- `src/legal.js` 利用規約とプライバシーポリシー。`EFFECTIVE`に日付を入れると公開される。保存する情報や期間を変えたら必ず直す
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
