# wrap-gmail

Gmail を Google アカウントで読み書きし、**送信は自分で登録した SMTP サーバー**から行う Web メールです。
Gmail の「別のアドレスから送信（外部 SMTP）」が使えなくなっても、外部ドメインのアドレス名義で送り続けるためのものです。

```
ブラウザ (SPA)
 ├─ 読み書き ──────────────► Gmail API（Google 認証のアクセストークン、ブラウザから直接）
 └─ 送信 ─► /api/send ─► Cloudflare Worker ─► 自分の SMTP サーバー（587 / 465）
                         └ Google トークンを検証して許可アカウントだけ通す
```

- **SPA**（`web/`）: Vite + TypeScript。フレームワークなし。メール本文は DOMPurify で無害化し、CSP 付きの sandbox iframe に表示（外部画像は既定でブロック）。
- **Worker**（`src/`）: `/api/send` だけを持つ SMTP 中継。ブラウザは生の TCP ソケットを開けないので、`cloudflare:sockets` を使う [worker-mailer](https://github.com/zou-yu/worker-mailer) で SMTP を話す。SPA の配信も同じ Worker が行う（同一オリジンなので CORS 設定は不要）。
- 送信後、Gmail API の `messages.insert`（`SENT` ラベル）で控えを「送信済み」に残す。

## セットアップ

本番の URL（`workers.dev`）はデプロイしないと分からず、Google の OAuth クライアントにはその URL が要るので、先にデプロイします。

### 1. Cloudflare に最初のデプロイをする（URL を得る）

```bash
npm install
npm run deploy
```

初回は Cloudflare へのログインと `workers.dev` サブドメインの登録を求められます。最後に出る URL（例: `https://wrap-gmail.<サブドメイン>.workers.dev`）を控えます。この時点では Google の設定がないので、開くと「GOOGLE_CLIENT_ID が設定されていません」と表示されます。

### 2. Google OAuth クライアントを作る

1. [Google Cloud Console](https://console.cloud.google.com/) でプロジェクトを作り、**Gmail API** を有効にする。
2. OAuth 同意画面を設定する（ユーザーの種類は「外部」、公開ステータスは「テスト」でよい）。**テストユーザーに自分のアカウントを追加**する。
3. 認証情報 → OAuth クライアント ID → 種類「ウェブ アプリケーション」。**承認済みの JavaScript 生成元**（Authorized JavaScript origins）に、手順 1 で控えた URL と、ローカル確認用の `http://localhost:8787` を入れる。パスや末尾の `/` は付けない。
4. クライアント ID を控える（client secret は使わない）。

> Gmail の読み書きに必要な `gmail.modify` は restricted scope です。自分や身内だけで使う（テストモード、最大 100 人）なら審査は不要ですが、不特定多数に公開するには Google のアプリ検証が必要です。テストモードの外部ユーザーは、同意が 7 日で切れることがあります。

### 3. 設定を入れて再デプロイする

```bash
npx wrangler secret put GOOGLE_CLIENT_ID   # 手順 2 のクライアント ID
npx wrangler secret put ALLOWED_EMAILS     # 使ってよい Google アカウント（カンマ区切り）
```

`wrangler secret put` は即時に反映されます。`ALLOWED_EMAILS` が空だと `/api/send` は全員拒否します（SMTP の踏み台にされないため）。

### 4. SMTP を登録する

サインイン後、左下の「SMTP 設定」にホスト・ポート・認証情報・差出人を入れます。パスワードはブラウザ内で AES-GCM 暗号化して保存され（鍵は取り出せない鍵として IndexedDB に置く）、Worker には保存されません。送信のたびに SPA が Worker へ渡し、Worker はそれを SMTP サーバーへの接続にだけ使います。

### ローカルで動かす（任意）

手順 2 の後なら、手元でも動かせます。

```bash
cat > .dev.vars <<'EOT'
GOOGLE_CLIENT_ID=xxxxxxxx.apps.googleusercontent.com
ALLOWED_EMAILS=you@gmail.com
EOT
npm run build
npx wrangler dev          # http://localhost:8787
```

画面だけを HMR で触りたいときは、`wrangler dev` を動かしたまま別のターミナルで `npm run dev:web`（`/api` は 8787 に中継される。この場合は `http://localhost:5173` も承認済み生成元に追加する）。

## セキュリティ上の設計

- `/api/send` は Google のアクセストークンを tokeninfo で検証し、①このアプリ（`aud`）宛て ②`gmail.modify` スコープ付き ③メールアドレス確認済み ④`ALLOWED_EMAILS` に含まれる、のすべてを満たすときだけ通す。
- SMTP の接続先は FQDN のみ。IP リテラル・`localhost`・内部向けの名前は拒否（SSRF 対策）。ポートは 465 / 587 / 2465 / 2525 のみ。
- worker-mailer はヘッダー値をそのまま流すため、件名・宛先・表示名・添付ファイル名の制御文字を拒否または除去し、追加できるヘッダーは `Message-ID` / `In-Reply-To` / `References` だけに限定している（ヘッダーインジェクション対策）。
- worker-mailer は、サーバーが STARTTLS を広告しないと平文のまま認証に進む。中間者が広告を消すだけでパスワードが漏れるため、TLS になっていない接続では認証させないようパッチしている（`src/worker.ts`）。ライブラリの内部構造が変わった場合は起動時にエラーにする。
- 送信は 1 アカウントあたり 10 分に 30 通まで。Worker のインスタンス単位のベストエフォートで、厳密な制限ではない。

## 制限

- 25 番ポートは Cloudflare Workers からは使えない（587 / 465 を使う）。
- 送信は構造化 JSON（text・添付）で、HTML 本文や下書き保存、複数アカウントには未対応。
- 「送信済み」に残す控えはヘッダーを揃えた近似で、実際に配送されたバイト列そのものではない。
- 差出人のドメインは、登録した SMTP サーバーから送信が許可されている（SPF/DKIM が通る）ものにする。`@gmail.com` を外部 SMTP から名乗ると、迷惑メール扱いや拒否の原因になる。
- アクセストークンは約 1 時間。リフレッシュトークンは持たず、期限切れ後はポップアップで再取得する。

## 開発

```bash
npm run typecheck   # Worker と SPA の型検査
npm test            # 入力検証のテスト（Node 22 以上）
```

Worker は `nodejs_compat` と `cloudflare:sockets` を使うため、Node.js 上では動かない。
