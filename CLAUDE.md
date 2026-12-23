# CredShim

開発用クレデンシャル注入プロキシ。脅威モデルは `docs/threat-model.md`。

## ルール

- 秘密は必ず `secrecy` の型で持つ。`expose_secret()` を呼べるのは core の差し替え関数（`crates/core/src/inject.rs`）とスクラブ（`crates/core/src/scrub.rs`）、`crates/secrets/`、oauth の保管庫とトークン交換、SSH の鍵（`crates/ssh/src/key.rs`）、AWS の再署名（`crates/aws/src/resign.rs`）、ntfy への通知（`crates/aws/src/sso/notify.rs`）、EKS のトークンの発行（`crates/aws/src/eks.rs`）と出力（`crates/cli/src/eks.rs`）、登録した 1Password の項目の保存と出力（`crates/cli/src/op/item.rs`）、閲覧用ソケットで本物の値をプロキシに渡す型（`crates/mitm/src/handover.rs`）だけ。`scripts/check-secret-exposure.sh` がCIで検査する。許可先を増やすときはスクリプトの allowlist を変える。
- リクエスト／レスポンスのボディを丸ごと読み込まない。例外は oauth のトークンエンドポイント処理と、AWS の S3 以外への要求（署名にボディのハッシュが要る）と、ルールが名指すサインインのエンドポイント（`inject.form`・`inject.json`。そのパスへの `POST` だけ）だけで、必ずサイズ上限を付ける。
- ログ、エラー、パニックに秘密やトークンの値を出さない。テストでは `credshim_testkit::fake_secret` で偽秘密を作り、`capture_logs().assert_absent(..)` でログに出ていないことを検査する。
- 新しい挙動には統合テストを付ける。完了の条件は `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`scripts/check-secret-exposure.sh`、`scripts/verify-proofs.sh` がすべて通ること。
- 実運用の設定ディレクトリや秘密ストア（`~/.config/credshim`、`/var/lib/credshim`、キーチェーンの credshim 項目）を読まない・編集しない。開発中も本物の鍵は使わない。
- `docs/install.md` と `docs/ja/install.md` のインストールの1行は `scripts/install.sh` をコミットの SHA で指す。スクリプトを変えたら、CI の `stage-b` が通ったあとで両方の SHA をそのコミットに書き換える。README と `docs/ja/README.md` のお試し構成のバージョン（`v=`）は、リリースのたびに上げる。
- ユーザー向けドキュメントは英語が `README.md` と `docs/*.md`、日本語が `docs/ja/` で、内容を揃える。片方を変えたらもう片方も同じコミットで直す。両方から GitHub Pages のサイトを `scripts/build-docs-site.sh`（mdBook）で作り、main への push で `.github/workflows/docs-site.yml` がデプロイする。ページを足すときは `site/en/SUMMARY.md`、`site/ja/SUMMARY.md`、`site/llms.txt`、スクリプトの `pages`、`credshim docs` の表（`crates/cli/src/docs.rs` の `PAGES`）にも足す。
- 失敗はすべて、詳しく見る方法を示す。CredShim が止めた応答は `credshim-error` と理由と `details:`・`docs:` のコマンドを返し、CLI のエラーと `--help` は `credshim docs <トピック>` で終わり、`credshim doctor` は失敗したチェックの節を示す。新しい拒否・エラー・doctor のチェックを足したら、指す節を英日両方のドキュメントに書く。指す先は見出しのアンカーで、英語のアンカーは日本語版でも同じ位置の見出しに解決するので、英日の見出しの階層を揃える。`credshim` の単体テストが、バイナリが示すトピックがすべて両言語で解決することを確かめる。コマンドとオプションには必ず help の説明を付ける（単体テストが確かめる）。設定のエラーは、ファイルのセクションに応じた節を示す（`crates/cli/src/config.rs` の `SECTION_TOPICS`）。人が端末で打つ手順（`secret set`、`aws sso login`）は、エージェントが人に渡すコマンドをそのまま示す。`config check` は各キーの行き先を表にし、プリセットに無い宛先に `!!` を付ける。新しい種類の束縛を足したら、この表にも載せる。`credshim verify` は `scripts/stage-b/verify.sh` をバイナリに組み込んで実行するので、分離の確認はこのスクリプトに足す（CI の `stage-b` が実行する）。`docs/agent-setup.md` はエージェントが導入を進める手順で、コマンドや手順を変えたらここも直す。
- 差し込みの判定、パスの照合、スクラブ、回数の上限、スイッチ、SSH の署名の判定は `crates/verified` にあり、Verus で証明している。挙動を変えるときは証明も直し、証明を外したり `assume` などで信用させたりしない（`scripts/verify-proofs.sh` が検査する）。証明する性質や前提が変わったら `docs/development.md` の「Proofs」も直す。Verus を上げるときは、`crates/verified/Cargo.toml` の `vstd` とスクリプトのバージョン・SHA-256・ツールチェーンを一緒に変える。
- `testing` フィーチャー（上流の追加信頼アンカーとDNS上書き）はテスト専用。リリースビルドでは `compile_error!` で止まり、`scripts/check-release-excludes-testing.sh` が検査する。

## 構成

- `crates/core` ルール照合・差し替え・ダミー生成・スクラブ（I/Oなし）
- `crates/verified` Verus で証明した判定（I/Oなし、`core` と `ssh` から呼ぶ）
- `crates/mitm` CA、証明書キャッシュ、CONNECT、TLS終端、h1/h2中継、上流接続
- `crates/secrets` 秘密ストアのバックエンド
- `crates/oauth` トークン保管庫、トークンエンドポイント処理
- `crates/ssh` ssh-agent（session-bind の検証と署名の判定、鍵の生成）
- `crates/aws` SigV4 の解析と再署名、認証情報を発行する操作の拒否と操作の許可リスト（操作の表は `scripts/aws/credential-operations.py` で botocore から生成）
- `crates/testkit` テスト用CA、モック上流（echo・SSE・大容量・WebSocket、h1/h2）、モック AWS（SigV4 検証）、テスト用 sshd、ログキャプチャ
- `crates/cli` `credshim` バイナリ（設定ファイル、`config check`、`secret set/list`、`preset`、監査ログ、`docs`、1Password の項目を記録して渡す `op`）
- `crates/e2e` 実SDK（Python、Node）と `aws` CLI v2 の E2E。`#[ignore]` なので `mise exec -- cargo test -p credshim-e2e -- --ignored`（Node は先に `crates/e2e/sdk/node` で `npm ci`）

## 環境メモ

- Rust は rustup で `~/.cargo` に入っている。非対話シェルでは `. ~/.cargo/env` が要る。
- Node と `aws` CLI は mise 管理（`mise.toml`）。`mise exec -- node` で使い、SDK E2E は `mise exec -- cargo test -p credshim-e2e -- --ignored` で PATH に node と aws を載せる。Python の SDK E2E は `uv run --python 3.13` を使う（システムの python3 は 3.9）。
