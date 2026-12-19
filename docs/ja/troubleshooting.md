# うまく動かないとき

まず開発ユーザーのセッションで `credshim doctor` を実行する。CredShim が止めたリクエストは、応答に理由と、監査ログの記録を表示するコマンドが入る（[止められたリクエスト](#止められたリクエスト)）。すべてのリクエストを見るには、管理者のセッションで `credshim-svc tail`（お試し構成では `credshim tail`）を使う。`credshim-svc` は [導入手順の変数](install.md#変数を決める) を参照。症状（403、401、証明書のエラー）から原因をたどるには [リクエストが失敗したとき](agents.md#リクエストが失敗したとき)。

## credshim doctor

このシェルの環境のまま、PATH にある curl、python3、node、go、ssh、aws がプロキシを通り、開発用の CA を信頼できているかを確かめる。

```text
[ok  ] proxy    credshim.test answered through 127.0.0.1:8787 over h2; its certificate chains to /etc/credshim/ca.pem
[ok  ] env      HTTPS_PROXY=http://127.0.0.1:8787
[ok  ] env      SSL_CERT_FILE=/etc/credshim/bundle.pem includes the CA
[ok  ] curl     via the proxy, CA trusted, h2
[ok  ] python   via the proxy, CA trusted, http/1.1
[ok  ] node     via the proxy, CA trusted, http/1.1
[ok  ] go       via the proxy, CA trusted, h2
[ok  ] ssh      SSH_AUTH_SOCK=/var/lib/credshim-ssh/agent.sock is the credshim agent (rules: github)
[ok  ] openssh  /usr/bin/ssh is OpenSSH 9.9, which sends session-bind
[ok  ] aws      the aws CLI reached credshim.test through the proxy and trusted the CA
[ok  ] files    no leftover keys, tokens or logins found
```

`credshim.test` はプロキシ自身が答える予約ホスト名で、DNS には存在しない。そこへ届けばプロキシを通っている、TLS が通れば CA を信頼している、と分かる。各言語から同じことを確かめるワンライナー（requests、httpx、Node の fetch、Go）は `credshim doctor --snippets` で表示できる。

`fail` か `warn` の行にはチェックの名前があり、チェックごとに下に節がある。最後に、それらの節を表示するコマンドが出る。`credshim doctor --verbose` は、失敗した確認の出力もすべて表示する。

### `proxy`

プロキシ経由で `credshim.test` から応答が無かったか、証明書が CA につながらなかった。プロキシが動いているか（`credshim-svc status`、お試し構成では `credshim run` の端末）と、`HTTPS_PROXY` がそのアドレスを指しているかを確かめる。

### `env`

アプリに要る環境変数が無いか、違うファイルを指している。`. /etc/credshim/env`（お試し構成では `eval "$(credshim env)"`）で読み込む。`SSL_CERT_FILE`・`AWS_CA_BUNDLE`・`NIX_SSL_CERT_FILE`・`NIX_CONFIG` の `ssl-cert-file` の行は信頼ストアを置き換えるので、CA 単体ではなく結合バンドルを指す必要がある。

### `curl`

curl がプロキシを通って `credshim.test` に届かなかったか、CA を信頼しなかった。curl は `HTTPS_PROXY` と `SSL_CERT_FILE`（か `CURL_CA_BUNDLE`）を読む。

### `python`

Apple 同梱の `/usr/bin/python3` の ssl モジュールは `SSL_CERT_FILE` を読まない。requests と httpx は `REQUESTS_CA_BUNDLE`・`SSL_CERT_FILE` を自分で読むので動く。

### `node`

組み込みの fetch は `NODE_USE_ENV_PROXY=1`（Node 24 以降）がないと `HTTPS_PROXY` を見ない。古い Node では undici の `EnvHttpProxyAgent` を dispatcher に渡す。プロキシを通らずに失敗した（`ENOTFOUND credshim.test`）ときは、doctor がそう案内する。Node は `NODE_EXTRA_CA_CERTS` で CA を信頼する。

### `go`

Linux では `SSL_CERT_FILE` を読む。macOS では読まないことが多い（下の [macOS の Go 製ツール](#macos-の-go-製ツール)）。doctor は go.mod の無い一時ファイルを `go run` するので、macOS ではキーチェーンで CA を信頼させていない限り失敗と報告する。

### `ssh`

`SSH_AUTH_SOCK` の先のエージェントに鍵の一覧を求め、CredShim の鍵（コメントが `credshim:<ルール名>`）が無ければ、別のエージェントを指していると警告する。エージェントが応答しないときは、プロキシが動いているかと、この uid が `[ssh] client_uids` に入っているかを確かめる。

### `openssh`

PATH の `ssh` が OpenSSH 8.9 より前か、OpenSSH ではない。CredShim のエージェントは session-bind を要し、OpenSSH は 8.9 からそれを送る。

### `aws`

PATH の `aws` で `credshim.test` にダミーのキーのリクエストを送り、プロキシを通って CA を信頼しているかを見る。`AWS_CA_BUNDLE` は信頼ストアを置き換えるので、結合バンドルを指している必要がある。

### `files`

`~/.ssh` の秘密鍵、`~/.aws/credentials`・`~/.aws/config` の本物のアクセスキーと `credential_process`・SSO のプロファイル、`~/.aws/sso/cache`・`~/.aws/cli/cache`、`~/.config/gh/hosts.yml` の `gh` のログイン（トークンがファイルにあるか、システムのキーリングにあるか）、環境変数の本物の AWS のキーとセッショントークンと GitHub のトークンを、パスとプロファイル名とホストだけで報告する（値は出さない）。片付け方は [既存の認証情報を入れ替える](install.md#6-既存の認証情報を入れ替える)。

## 止められたリクエスト

CredShim がリクエストを止めると、上流へは何も送らずに自分で応答する。応答には、CredShim が止めたこと、理由、詳しく見るためのコマンドが入る。

```text
HTTP/1.1 403 Forbidden
credshim-error: not_allowed
credshim-request-id: 3f9c2a7b1e04
content-type: text/plain; charset=utf-8

credshim: POST /v1/files is outside the allow_methods or allow_paths of rule "openai"
details: sudo -u credshim /usr/local/libexec/credshim/credshim tail --config /var/lib/credshim/config.toml --id 3f9c2a7b1e04
docs: credshim docs troubleshooting#not_allowed
```

- `credshim-error` は止めた理由の種類で、種類ごとに下に節がある。
- `details` は、このリクエストの監査ログの記録をすべて表示するコマンド。推奨構成では監査ログを読めるのは管理者だけなので、エージェントはこの行を人に渡す。お試し構成では開発ユーザーがそのまま実行できる。監査ログを設定していなければ、この行がそう伝える。
- `docs` は、このページの該当する節を表示する。
- AWS の SDK と aws CLI には、同じ内容が AWS の形式のエラー（`CredShimOperationNotAllowed` など）のメッセージとして届く。
- ルールのあるホストを通った応答には、上流が答えたものも含めてすべて `credshim-request-id` が付く。上流に断られたリクエストも、本物の鍵に差し替わっていたかなどを引ける。

ルールのあるホストなのに `credshim-error` が付かず、アプリ側で TLS の証明書エラーになるときは、そのアプリがプロキシの環境変数か CA を読んでいない。`credshim doctor` で確かめる。

### `deny`

403（AWS の一部は 400 か 413）。ダミーが、そのルールの宛先ではないホストへ送られた。平文の HTTP でダミーを送った場合や、リンクローカル・クラウドのメタデータのアドレス、AWS のサインインや SSO のエンドポイントへの接続もこれ。どのルールのダミーでもないアクセスキー ID で EKS のトークンを求めた場合もこれ。サインインのルール（[フォームでサインインする](configuration.md#フォームでサインインする)）では、ダミーがルールの欄の値そのものでない、欄が2回以上ある、ボディのほかの場所にダミーがある、のどれか（ボディが 64 KiB を超えたときは 413）。宛先が正しいならルールの `host`・`port`・`path_prefix` を直す。AWS はメッセージに理由（認証情報を発行する操作、ルールの `services`・`regions` の外のサービスやリージョン、セッションを変えるパラメータを付けた `[[aws_assume_role]]` の `sts:AssumeRole` など）と、リクエストのサービス・リージョン・操作が出る。ルールが何を許可しているかは、ルールを読んで確かめる（[ルールを読む](configuration.md#ルールを読む)）。

### `not_allowed`

403。宛先は合っているが、`allow_methods`・`allow_paths`（AWS は `operations`、`credshim aws eks get-token` の EKS のトークンは `eks_clusters`。`--role-arn` を付けたなら、ロールは `source` がそのルールである `[[aws_assume_role]]` の `role_arn` でなければならない）の外。AWS はメッセージに、操作を `operations` の書き方（`<サービス>:<操作>`）で出す。リクエストを `/etc/credshim/policy.txt` のルールと見比べる（お試し構成では `credshim config policy <設定ファイル>`。[ルールを読む](configuration.md#ルールを読む)）。別のメソッドを求めるサインインのリクエスト（`X-HTTP-Method-Override` などや `_method`）もこれ。許可するべきものなら、CredShim を管理する人に、ルールの許可リストへ足すよう頼む。

### `off`

403。ルールがスイッチでオフになっている。普段はオフで誰もオンにしていない、誰かが `credshim disable` した、`enable` の期限が切れた、のどれか。1行目がルールの名前と `enable` のコマンドを示す。作業にそのルールが要るなら、そのコマンドを人に渡す。代わりに別の鍵を使ってはいけない。`credshim switches` で、どのルールがいつまでオンかを見られる（[スイッチ](configuration.md#スイッチ)）。

### `limited`

429。`limits` の上限（`per_minute`・`per_day`・`concurrent`）を超えた。1行目がどの上限か、いつ再試行できるかを言い、`Retry-After` が同じ待ち時間を秒で返す（`concurrent` には無い。そのルールのリクエストが1つ終われば再試行できる）。それより前に再試行しても同じく止まる。`credshim-svc status` でカウンタを見る。

### `misdirected`

421。接続を開いたホストと、リクエストの中の Host が食い違う。または base URL のリスナーへのリクエストが別のホストを名乗っている。

### `error`

403・500・502 のどれか。CredShim 自身の処理ができなかった。ルールの秘密が登録されていない・空、AWS SSO のロールの認証情報を取れなかった（`credshim aws sso login` が要るときはメッセージがそう言う）、`[[aws_assume_role]]` のロールを STS が引き受けさせなかった（403 `CredShimAssumeRoleRefused`。STS のコードとメッセージ付き。ロールの信頼ポリシーが元を許していないときなど）か STS につながらなかった（502 `CredShimAssumeRoleUnavailable`）、再署名できなかった、上流が圧縮した応答を返して秘密を消せなかった、のどれか。

### `upstream`

502。プロキシが上流へ繋げなかったか、上流へのリクエストが失敗した（名前解決できない、接続を拒否された、タイムアウト、上流の証明書を検証できない）。1行目にエラーが出る。監査ログでは、ルールの無いホストへの CONNECT は `tunnel` と記録される。EKS クラスタの API エンドポイントと EKS の OIDC 発行元への CONNECT も、そのホストを名指しするルールが無ければ `tunnel` と記録される。

### `rejected`

400、404、405、503。リクエストそのものを扱えなかった。プロキシへのリクエストとして正しくない、base URL のリスナーでどのルールの `base_url_prefix` もパスに合わない、AWS のリクエストボディのバッファが埋まっている（少し待って再試行する）、のどれか。

## macOS の Go 製ツール

Linux の Go は `SSL_CERT_FILE` を読むので、`gh` や Terraform などの Go 製ツールはそのまま動く。この節は macOS 向け。

開発用の CA が要るのは、ルールのあるホスト（AWS のルールがあれば `amazonaws.com` 全体）への通信だけ。それ以外のホストへの通信は中身を見ずに中継し、本物の証明書が届くので、Go 製ツールでもそのまま動く。たとえば Terraform のレジストリやプロバイダーのダウンロードは通るが、AWS のルールがあるときの AWS プロバイダーの API 呼び出しは、開発用の CA を信頼できずに失敗する。

macOS の Go は証明書の検証をキーチェーンに任せ、`SSL_CERT_FILE` を読まない。読むのは、Go 1.27 以降でビルドしたプログラムが go.mod の `go` 行が 1.27 以上のとき、または `GODEBUG=x509sslcertoverrideplatform=1` を付けて実行したときだけ。

次の順に試す。

1. ツールを `GODEBUG=x509sslcertoverrideplatform=1` を付けて実行する（`GODEBUG` にほかの設定があればカンマでつなぐ）。Go 1.27 以降でビルドされたツールならこれで動く。証明書のエラーが残るなら次へ進む。自分のプロジェクトなら、go.mod の `go` 行を 1.27 以上にすれば付けなくてよい。
2. ツールが API の接続先を変えられるなら、[base URL モード](configuration.md#base-url-モード) を使う（開発用の CA が要らない）。
3. どちらもできない場合（古い Go でビルドされた配布バイナリなど）に限り、開発ユーザーのログインキーチェーンで開発用の CA を信頼させる。管理者権限は要らず、パスワードの確認が出る。

```sh
security add-trusted-cert -r trustRoot -p ssl -k ~/Library/Keychains/login.keychain-db /etc/credshim/ca.pem
```

キーチェーンで信頼させると、守りの前提が変わる。

- ブラウザを含め、その開発ユーザーのすべてのアプリが開発用の CA を信頼する。CA の秘密鍵が漏れると、任意のサイトになりすまして、そのユーザーの HTTPS 通信を読み書きできる。環境変数で渡すだけなら、影響はその変数を読み込んだプロセスに留まる。
- 推奨構成に限る。CA の秘密鍵は専用ユーザーしか読めないので、開発ユーザーの権限で動くエージェントからは取り出せず、漏れるのは専用ユーザーか管理者の権限が奪われたときだけ。お試し構成では開発ユーザーが CA の秘密鍵を読めるので、エージェントが任意のサイトの証明書を作れてしまう。
- CA を作り直したら、古い CA の信頼を外してから新しいものを入れ直す。

```sh
security remove-trusted-cert /etc/credshim/ca.pem
security delete-certificate -c "credshim development CA" ~/Library/Keychains/login.keychain-db
```
