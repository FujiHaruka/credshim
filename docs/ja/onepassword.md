# 記録を残して 1Password の項目を渡す

作業によっては、API を呼ぶだけでなく、秘密の値そのものが要る。CI の設定に入れる秘密鍵や、HTTP を使わないツールのパスワードなど。CredShim は、管理者が登録した 1Password の項目の値を預かり、`credshim op` を通して開発ユーザーとそのエージェントに渡し、読み取りをすべて、彼らが変えることも消すこともできない場所に記録する。

**CredShim が本物の値をエージェントに渡すのは、ここだけ。** 渡したあとの値の使い道は何も制限できない。記録から分かるのは、誰がいつ受け取ったか。値を API の認証に使うだけなら、[ルール](configuration.md#ルールを書く)とダミーを使い、ここには残ったものだけを登録する。

## 項目を読む

`credshim op` は、1Password の `op` のよく使う形を受け付ける。名前でも ID でも指定できる。

```sh
credshim op item list
credshim op read "op://Example/Deploy key/password"
credshim op read --out-file deploy.pem "op://Example/Deploy key/private_key"
credshim op item get "Deploy key" --vault Example --fields username,password --reveal
credshim op item get "Deploy key" --format json --reveal
```

- `--reveal` がなければ、`item get` は隠すべき値とメモを出さない。それ以外の欄は表示し、読み取りとして記録する。
- `--account` は受け付けるが使わず、標準エラーにそう書く。
- `--out-file` はモード 0600 でファイルを作り（`--file-mode` で変えられる）、既にあるファイルは `--force` のときだけ置き換える。
- それ以外の `item create`、`run`、`inject`、ワンタイムパスワード、参照の `?attribute=` などは、無視せずエラーにする。CredShim は読むだけで、項目の変更は人が 1Password で行う。

`op` を呼ぶスクリプトや習慣のために、次の内容の `op` というファイルを、開発ユーザーの `PATH` の前のほうに置く。

```sh
#!/bin/sh
exec /Library/CredShim/bin/credshim op "$@"
```

Linux では、バイナリは `/usr/local/libexec/credshim/credshim`。

読み取りを断られたときは、次のどれなのかがメッセージに出る。

- **登録されていない**：項目を提案する（[項目を登録する](#項目を登録する)）。値が API 用なら、ルールを提案する。
- **値を取り込んでいない**：人が `credshim op import` を実行する（[値を取り込む](#値を取り込む)）。
- **オフになっている**、**上限を超えた**：ほかのルールと同じ（[スイッチ](configuration.md#スイッチ)）。
- **記録できなかった**：設定に `[audit]` の path がないか、ログに書けない。記録なしに値を渡すことはない。

## 項目を登録する

項目は、設定の `[[op_item]]` に書く。エージェントが書いて、ルールと同じように提案できる（[変更を提案する](configuration.md#変更を提案する)）。

```toml
[[op_item]]
name = "deploy-key"
item = "op://Example/Deploy key"
fields = ["username", "private_key"]
limits = { per_day = 20 }
off_by_default = true
```

- `name`：記録、スイッチ、上限で使う名前。
- `item`：`op://<保管庫>/<項目>`。名前か ID で、欄は書かない。
- `fields`（任意）：保存して渡す欄を、ラベルか ID、または `<セクション>/<ラベル>` で絞る。なければ、値のある欄すべて（ワンタイムパスワードを除く）。
- `limits`（任意）：`per_minute` と `per_day`。読み取り1回ごとに数える。
- `off_by_default`（任意）：管理者が `credshim-svc enable deploy-key --for 30m` を実行するまで読めない。

`review` と `config check` は、値がクライアントに渡るので、どの項目にも `!!` を付ける。ルールでは済まないことを確かめる。

個人の保管庫の項目は渡さない。`Private` か `Personal` という名前の保管庫は設定の時点で断り、取り込みのときには、1Password が個人用と答えた保管庫をすべて断る。例外は、会社のアカウントが各メンバーに用意する `Employee` で、取り込みが項目ごとに確認する。

## 値を取り込む

プロキシは 1Password と通信しない。人が値を CredShim の秘密ストアに写す。管理者のセッションで、`sudo` を**付けずに**実行する。そうすると、1Password はその人にロックの解除を求める。

```sh
/Library/CredShim/bin/credshim op import deploy-key
/Library/CredShim/bin/credshim op import --all
```

1Password の `op` を自分のユーザーで実行し、読んだ値を `sudo` で専用ユーザーとして保存する。値は画面にもコマンドラインにも出ない。プロキシは再読み込みなしで、すぐに新しい値を使う。

- **1Password で項目を変えたら、もう一度実行する。** それまで CredShim は古い値を渡す。
- ほかのユーザーが書き換えられる `op` は実行しない。`--op <ファイル>` で別の `op` を、`--account` で 1Password のアカウントを指定できる。
- 秘密ストアは CredShim が書き込めるもの（`age-file` か `keychain`。[秘密ストア](configuration.md#秘密ストア)）でなければならない。
- `credshim-svc op remove <名前>` は、保存した値を消す。`[[op_item]]` も消さないと、値のないまま登録が残る。

1Password アプリのコマンドライン連携などで、開発ユーザーがまだ本物の `op` を使えるうちは、エージェントはこの記録を通らずにどの項目でも読める。先にエージェントに要るものを取り込み、そのあとで連携を切り（1Password アプリの設定の「開発者」）、開発ユーザーのセッションの `op` もサインアウトする。

## 記録

読み取りは、値を渡す前に[監査ログ](configuration.md#監査ログと状態)に書き、ディスクに書き出す。`credshim-svc op log` で見られる。`--item <名前>` で1つの項目に絞れる。開発ユーザーは[ダッシュボード](dashboard.md)で見る。

```text
2026-09-30T03:31:37.5Z op_read     op://Example/Deploy key fields: private_key [deploy-key] by uid 501 in /Users/dev/src/app on /dev/ttys004 via op
2026-09-30T03:32:02.8Z deny        op://Example/Billing [] (not_registered) by uid 501 in /Users/dev/src/app via op
```

- 時刻、項目、欄、uid は、プロキシが見たもの。記録にはプロセス ID も入る。
- ディレクトリと端末は、クライアントの自己申告（`claimed_cwd`、`claimed_tty`）。どのセッションかを探す手がかりにはなるが、証拠にはならない。
- 断った読み取り、取り込み、削除も記録する。値は記録しない。

エージェントが記録に手を出せないのは、推奨構成で、開発ユーザーが管理者でないときだけ（[推奨構成の導入](install.md#1-開発ユーザーを管理者でなくする)）。管理者は専用ユーザーになって、ログを書き換えられる。
