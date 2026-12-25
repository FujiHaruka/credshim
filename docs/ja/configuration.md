# 設定

設定ファイルは TOML。推奨構成では `/var/lib/credshim/config.toml`（専用ユーザーだけが読み書きできる）、お試し構成では `~/.config/credshim/config.toml`。

このページのコマンドは推奨構成で書いてあり、`$user`・`$bin`・`credshim-svc` は [導入手順の変数](install.md#変数を決める) を使う。お試し構成では [読み替え](install.md#お試し構成で読み替える) のとおりに読む。設定ファイルの編集は、管理者のセッションで `sudo -u $user vi /var/lib/credshim/config.toml` などで行う。開発ユーザーは設定を編集しない。[プリセットのルールを自分で足し](#プリセットを自分で足す)、ほかの変更は [提案](#変更を提案する) して、管理者がコマンド1つで反映する。

## ルールを書く

ルールは「どのダミーを、どの宛先へ向かうときだけ、どの本物に差し替えるか」を決める。プリセットの無い API は、ルールを自分で書く。

```toml
[[rule]]
name = "stripe"
host = "api.stripe.com"
secret = "stripe"                                  # 秘密ストアに登録する名前
dummy = "sk_credshim_stripe_0123456789abcdef"       # アプリに渡すダミー（自分でランダムな文字列にする。openssl rand -hex 16 など）
env = "STRIPE_API_KEY"                             # keys.env にダミーを載せる変数名
inject = { header = "authorization" }              # ダミーを探して差し替える場所
allow_methods = ["GET", "POST"]
allow_paths = ["/v1/charges", "/v1/customers"]
limits = { per_minute = 60, per_day = 1000 }
```

書いたら本物のキーを登録して反映する。

```sh
credshim-svc secret set stripe
sudo $bin service reload
```

| 項目 | 必須 | 意味 |
| --- | --- | --- |
| `name` | ○ | ルールの名前。英数字と `.`・`_`・`-` |
| `host` | ○ | 宛先のホスト名（小文字、ポートなし） |
| `extra_hosts` | | 同じダミーを受け付けるほかのホスト名。`port`・`path_prefix`・`inject`・許可リストは同じものを使う。GitHub の `api.github.com` と `uploads.github.com` のように、1つのトークンを複数のホストで使うサービス向け |
| `port` | | 宛先のポート。既定は 443 |
| `path_prefix` | | 宛先をこのパスの下に絞る（`/v1` なら `/v1/...` だけ）。照合のしかたは `allow_paths` と同じ |
| `secret` | ○ | 本物の値を入れる秘密ストアの名前。`credshim-svc secret set <名前>` で登録する |
| `dummy` | ○（`without_dummy` なら省略可） | アプリに渡すダミー。24〜256文字の英数字と `-`・`.`・`_`・`~`。ほかのルールのダミーを含んだり、含まれたりしてはいけない |
| `inject` | ○ | ダミーを探して差し替える場所。`header = "<ヘッダー名>"`（値の中のダミーだけを置き換えるので `Bearer <ダミー>` の形でよい）、`query = "<パラメーター名>"`、`basic = true`（Basic 認証）のうち1つ以上。`without_dummy` では、`basic` に `user = "<ユーザー名>"`、`header` に `prefix = "<前に付ける文字列>"` も書ける（[ダミーなしで付与する](#ダミーなしで付与する)）。または単独で、サインインのフォームのボディの1つの欄: `form = "<欄の名前>"` か `json = "<JSON ポインター>"` に `path = "<そのままのパス>"` を添える（[フォームでサインインする](#フォームでサインインする)） |
| `allow_methods` | | 許可する HTTP メソッド。省略するとすべて |
| `allow_paths` | | 許可するパス。前方一致で、パスの区切りの単位で照合する（`/v1/charges` は `/v1/charges/ch_1` に一致し、`/v1/chargesX` には一致しない）。`.` や `..` のセグメント、`\`、エンコードされた `.`・`/`・`\`・`;`（`%2e`・`%2f`・`%5c`・`%3b`。`%252e` のように重ねてエンコードしたものも）を含むパスは、どれにも一致しない。省略するとすべて |
| `limits` | | 回数の上限。`per_minute`・`per_day`・`concurrent`（同時に処理中のリクエスト数）。省略すると無制限 |
| `env` | | `keys.env` にダミーを載せる環境変数名。`_KEY`・`_TOKEN`・`_SECRET`・`_PASSWORD` のどれかで終わる名前に限る。`dummy` が要る |
| `base_url_prefix` | | [base URL モード](#base-url-モード) で使う接頭辞 |
| `off_by_default` | | `true` にすると、管理者が期限付きでオンにするまでルールはオフのまま（[スイッチ](#スイッチ)）。既定は `false` |
| `without_dummy` | | `true` にすると、宛先へのリクエストのうち認証情報を持たないものに、ダミーなしで本物を付ける（[ダミーなしで付与する](#ダミーなしで付与する)）。既定は `false` |

### ルールの効き方

- ダミーを本物に差し替えるのは、実際の接続先が `host` か `extra_hosts` のどれか、`port`（と `path_prefix`）に一致し、その宛先の TLS 証明書を OS の信頼ストアで検証できたときだけ（OS に入れた社内の CA も使える）。平文の HTTP には差し替えない。
- ダミーが別の宛先に向かえば、差し替えずに 403 を返す。上流には何も送らない。
- 宛先は合っていても、`allow_methods`・`allow_paths` の外なら 403、`limits` を超えれば 429。どちらも上流には送らない。
- 応答に本物の値が含まれていれば、クライアントに返す前にダミーに戻す（スクラブ）。`[scrub] enabled = false` で止められるが、止めない方がよい。
- ルールの無いホストへの通信は、中身を見ずにそのまま中継する。開発用の CA が要るのは、ルールのあるホストへの通信だけ。

### ダミーなしで付与する

アプリが送るのではなく人が入力する認証情報もある。ブラウザで開くステージング環境の Basic 認証などだ。そうしたものには、ダミーを持たないリクエストにルールが本物を付けられる。

```toml
[[rule]]
name = "staging"
host = "staging.example.com"
secret = "staging"                           # パスワード
inject = { basic = true, user = "alice" }    # alice とパスワードの Basic 認証として送る
without_dummy = true
allow_methods = ["GET", "HEAD"]
```

ヘッダーに付けるときは、ヘッダー名と値の前に付ける文字列を書く: `inject = { header = "authorization", prefix = "Bearer " }`。

- 付けるのは、プロキシ経由（CONNECT）で、ほかのルールと同じく検証できる HTTPS でルールの宛先へ向かい、そのヘッダー（`basic` なら `Authorization`）をまだ持たないリクエストだけ。自分の認証情報を持つリクエストはそのままサービスに届く。
- ブラウザが別サイトのページから送ったと印を付けたリクエスト（`Sec-Fetch-Site: cross-site`）には付けない。そのため別サイトのページは、認証済みの応答を読むことも、認証済みの WebSocket を開くこともできない。例外はタブでページを開くこと（`GET` か `HEAD` のナビゲーション）で、チャットや issue のリンクから開いても認証済みで開く。`Sec-Fetch-Site` が無く、`Origin` が宛先自身のものでないリクエストにも付けない。`curl` などのツールはどちらのヘッダーも送らないので付く。
- [base URL モード](#base-url-モード) のリクエストには付けず、このルールには `base_url_prefix` を書けない。ブラウザで開いたどのページからでも base URL のリスナーにリクエストを送れるため。平文の HTTP にも付けない。
- `inject` には `header` と `basic` のどちらか1つだけを書く。クエリパラメーターには付けられない。`basic` には `user` が要り、`user` に `:` は使えない。
- `dummy` は省略できる。書けば、それを持つリクエストはほかのルールと同じく扱う。`env` には `dummy` が要る。
- `allow_methods`・`allow_paths`・`limits` はほかのルールと同じく効く。ルールが認証を付けるはずのリクエストがその外なら、認証情報を持っていなくても 403 か 429 になる。`allow_methods = ["GET", "HEAD"]` なら、サイト自身からのフォームの `POST` や CORS のプリフライト（`OPTIONS`）も断られる。別サイトのページからのもの（別サイトが送り返すサインインのコールバックなど）には値を付けず、認証情報なしでサービスに届く。
- ルールがオフ（[スイッチ](#スイッチ)）の間は、付けずに通し、断りもしない。
- 1つのホストとポートに、このルールは1つしか書けない。同じホストとポートでほかのルールがダミーを差し替えるなら、そのダミーを持つリクエストにもこのルールの値が付き、このルールの `allow_methods`・`allow_paths`・`limits` にも収まる必要がある。
- 応答に本物の値が含まれていれば、ルールの `dummy` に、`dummy` が無ければ `credshim-scrubbed` に置き換える。8 バイトより短い値は探さないので、サービスが短いパスワードをそのまま返すと、それがクライアントに届く。
- `config check` はこのルールに `!!` を付ける。

引き換えになるもの: ダミーを使うルールが効くのは、ダミーを持つものだけ。このルールは、宛先へのプロキシ経由のリクエストすべてに効く。プロキシは接続元を確かめないので、プロキシを使うすべてのプロセスが対象で、同じマシンの別アカウントのものも含む。どのページのリンクやリダイレクトからでも宛先が認証済みで開くので、プロキシを使うブラウザで開いたすべてのページも対象になる。人に要る範囲に絞り（`allow_methods = ["GET", "HEAD"]` にし、開いても何も変わらないパスだけを許す）、共有のステージング用パスワードのように、それで構わない認証情報にだけ使う（[脅威モデル](threat-model.md)）。

### ブラウザから使う

ブラウザは、`HTTPS_PROXY` も CA も環境変数からは読まない。設定が2つ要る。

1. ルールのホストを、`HTTPS_PROXY` のアドレスのプロキシに送る。そのホストだけを送る PAC ファイルがよい。すべてをプロキシに通すと、プロキシが AWS のアクセスポータルとサインインのホストを断るので、ブラウザから AWS にサインインできなくなる。

   ```js
   function FindProxyForURL(url, host) {
     if (host === "staging.example.com" || host === "credshim.test") return "PROXY 127.0.0.1:8787";
     return "DIRECT";
   }
   ```

2. 開発用の CA を信頼させる。`NODE_EXTRA_CA_CERTS` が指すファイルで、推奨構成では `/etc/credshim/ca.pem`。

Firefox は両方をプロファイルの中に持てる。専用のプロファイルを作り、設定 → ネットワーク設定 →「自動プロキシ設定スクリプト URL」に PAC ファイル（`file:///…/credshim.pac`）を指定し、設定 → プライバシーとセキュリティ → 証明書を表示 → 認証局証明書 で CA を読み込んで「この認証局によるウェブサイトの識別を信頼する」を選ぶ。ほかのプロファイルやアプリには影響しない。

Chrome と Safari は、プロキシをシステムの設定から読み（Chrome は `--proxy-pac-url` でも指定できる）、これはユーザーのすべてのアプリに効く。CA は macOS のキーチェーンにあるものしか信頼しない。キーチェーンで信頼させる手順は [macOS の Go 製ツールの手順3](troubleshooting.md#macos-の-go-製ツール) で、そこに書いた影響を伴う。開発ユーザーのすべてのアプリが開発用の CA を信頼するようになる。

これで、ブラウザはパスワードを聞かれずにページを開ける。ブラウザがそのサイト用に自分の認証情報を保存していればそれを送り、ルールはそのリクエストに手を付けない。

#### ブラウザの設定を確かめる

`credshim doctor` が調べるのは環境変数とコマンドラインのツールで、ブラウザは調べない。ブラウザの設定は、そのブラウザで `https://credshim.test/` を開いて確かめる。このホストにはプロキシ自身が応答し、名前は DNS に存在しないので、プロキシを通ったときだけページが開く。上の例のように、PAC ファイルでこのホストもプロキシに送っておく。

| ブラウザの表示 | 意味 |
|---|---|
| 証明書の警告なしで `{"credshim":"doctor","via_proxy":true,…}` | プロキシを使い、CA を信頼している |
| 証明書の警告 | プロキシは使っているが、CA を信頼していない。警告を無視して進まない。進むと、この場合もページには `"ca_trusted":true` と出る |
| ホストが見つからない | このホストにプロキシを使っていない。PAC ファイルに書かれていないか、設定が効いていない |
| プロキシに接続を拒否された | プロキシが動いていないか、アドレスが違う |

続けて、ルールのホストのページを開く。

- 開発者ツールで見ると、応答に `credshim-request-id` ヘッダーが付き、証明書の発行者が `credshim development CA` になっている。なっていなければ、プロキシを通っていないか、そのホストを書いたルールが無い。
- ルールが本物の値を入れたリクエストは、監査ログ（`credshim dashboard` か `credshim-svc tail`）に `inject` と出る。`pass` なら、プロキシは通ったが何も変えていない。

### フォームでサインインする

サインインのフォームに入力したパスワードはリクエストのボディに入り、上の場所の指定では見ない。`inject.form` か `inject.json` を持つルールは、1つのサインインのエンドポイントの1つの欄で、ボディの中のダミーを差し替える。これでエージェントは、パスワードを知らないまま、ブラウザや `curl` からサイトにサインインできる。

```toml
[[rule]]
name = "staging-login"
host = "staging.example.com"
secret = "staging-login"                                        # パスワード
dummy = "credshim-staging-login-0123456789abcdef"
env = "STAGING_LOGIN_PASSWORD"                                  # エージェントが keys.env でダミーを見つけられるように
inject = { form = "user[password]", path = "/users/sign_in" }   # 欄と、フォームの送り先のそのままのパス
```

JSON を送るサインインでは、欄を JSON ポインターで指定する: `inject = { json = "/user/password", path = "/api/sign_in" }`。

- エージェントは、パスワードの欄にダミーを入力するか、その欄にダミーを入れて送り、ほかの欄はいつも通りに埋める。ブラウザにはプロキシと CA の設定が要る（[ブラウザから使う](#ブラウザから使う)）。
- プロキシがボディを読むのは、ルールの宛先の `path` そのものへの `POST` で、`Content-Type` が `form` なら `application/x-www-form-urlencoded`、`json` なら `application/json`、`Content-Encoding` が無いものだけ。読むのは 64 KiB まで。それより大きいボディは 413 で、上流には何も送らない。ほかのリクエストは読まずにそのまま流すので、同じホストへのアップロードには影響しない。
- ダミーは欄の値そのものでなければならず、その欄は1回だけ現れ、ボディのほかの場所にダミーがあってはならない。そうでなければ 403 で、上流には何も送らない。これが無いと、サインインに失敗したときにフォームを埋め直して返すサイトで、たとえばメールアドレスの欄にパスワードが表示されうる。
- 本物の値はボディに合わせて符号化する。フォームではパーセントエンコード、JSON ではエスケープする。ボディのほかの部分は送られたまま送る。
- 別のメソッドを求めるリクエスト（`X-HTTP-Method-Override` などや、クエリかフォームの `_method`）は 403。`allow_methods`・`allow_paths`・`limits`・`off_by_default` とスイッチは、ほかのルールと同じく効く。
- `form` と `json` は、互いに、また `header`・`basic`・`query` や `without_dummy` と組み合わせられない。そのホストへのリクエストのヘッダーやクエリにあるダミーは差し替えない。
- パスワードのほかにも要るサインイン（ワンタイムコード、パスキー、別のサイトでのサインイン）はこれでは通らない。`multipart/form-data` のフォームも通らない。
- `config check` は、ルールの下に欄とパスを示す。

引き換えになるもの: サインインしたあと、エージェントはサイトが返したセッションを持ち、ほかのルールの本物の権限と同じく、そのアカウントでできることは何でもできる。サインイン中のセッションで、今のパスワードを聞かずにパスワードを変えられるサイトなら、エージェントは自分の知るパスワードに変えられる。この用途のために作った、作業に要る最小限の権限のアカウントを使う（[脅威モデル](threat-model.md)）。

## 設定の反映

ルールや秘密を変えたら、管理者のセッションで `sudo $bin service reload` を実行する。プロセスは止まらない。

- 処理中のリクエスト（ストリーミングの応答や WebSocket を含む）は、読み直す前の設定のまま最後まで流れる。次のリクエストからは新しい設定を使う。開いたままの接続の上の次のリクエストも同じ。
- 上限のカウンタは引き継ぐ。
- `service reload` は先に、専用ユーザーとして設定と秘密を読めるかを確かめ（`run --check`）、読めなければ何も変えずに失敗する。プロキシ側で読み直しに失敗したときも、動いている設定のまま続ける。結果はサービスのログ（macOS は `/var/lib/credshim/credshim.log`、Linux は `journalctl -u credshim`）に出る。
- ルールの無かったホストへの開いたままの接続は中身を見ずに中継しているので、そのホストに足したルールは、クライアントが接続し直すまで効かない。

読み直しで反映される設定と、再起動が要る設定は次のとおり。再起動が要る設定を変えて reload すると、ログに警告が出る。

| すぐ反映される | 再起動が要る（`sudo $bin service install`。処理中の接続は切れる） |
| --- | --- |
| `[[rule]]`、`[scrub]`、AWS（`[aws]`、`[[aws_key]]`、`[[aws_sso_session]]`、`[[aws_sso_role]]`、`[[aws_assume_role]]`）、1Password の項目（`[[op_item]]`） | `[listen]`、`[ca]`、`[secrets]`、`[audit]`、`[status]`、`[view]`、`[ntfy]`、SSH（`[ssh]`、`[[ssh_key]]`）、OAuth（`[[oauth]]`、`[vault]`、`[limits]`） |

## プリセットを自分で足す

開発ユーザーは、HTTP のプリセット（`openai`・`anthropic`・`gemini`・`github`）のルールを、新しいキーとともに自分で足せる。管理者も再読み込みも要らない。

```sh
credshim add openai                                  # 発行元で作ったばかりのキーを打ち込む
credshim add openai --from-env-file .env             # またはプロジェクトの .env にあるキーを取り込む
credshim add github --name github-work               # 同じサービスの2つ目のキー
```

- `add` は閲覧用ソケットを通して、動いているプロキシにキーを渡す。プロキシはプリセットのルールをそのまま設定に書き、キーを保存し、すぐにルールを読み込む。`add` はダミーを表示し（`OPENAI_API_KEY='sk-credshim-openai-…'`）、`credshim env --keys` はすべてのダミーを表示する。`/etc/credshim/keys.env` と `policy.txt` は次の `service reload` で追いつく。
- できるのは追加だけ。ルール名と秘密の名前は新しいものに限る。設定が使っている名前、保存済みの秘密の名前、`credshim-` で始まる名前（CredShim 自身の秘密に使う）は断る。だから開発ユーザーは、管理者が保存したキーを置き換えたり、キーの行き先を変えたりできない。宛先はバイナリに入ったプリセットが決め、`add` を実行した人は選べない。キーの入れ替えとほかのルールは管理者の仕事のままで、[提案](#変更を提案する) する。
- `--from-env-file` のキーは、開発ユーザー（つまりそのエージェント）がそれまで読めたファイルから来る。プロキシは受け取るが、ルールに印を付ける。`config policy`・`policy.txt`・ダッシュボードは、管理者が `credshim-svc secret set <名前>` で新しいキーを保存するまで、そのルールに `!!` を付ける。ファイルのその行は、キーの代わりにダミーになる（`--var` でほかの変数を指せる）。できるだけ早く発行元で新しいキーを作り、古いキーを無効にする（[既存の認証情報を入れ替える](install.md#6-既存の認証情報を入れ替える)）。
- `--from-env-file` を付けなければ、端末の前の人がキーを打ち込むか貼り付ける。端末には1文字ごとに `*` が表示される。パイプからの入力は断る。
- ルールの環境変数はプリセットのものを使う（ほかのルールが使っていれば付けない）。base URL の接頭辞もプリセットのものを使う（ほかのルールが使っていれば `/<名前>`）。
- 追加は、ルール、プリセット、キーがファイルから来たか、追加した uid とともに監査ログに残り、設定にも同じことを書いたコメントが付く。
- `[view] developer_adds = false` で止められる。止めると `add` は代わりに `propose` を示す。`command` の秘密ストアは読み取り専用なので、`add` はそこにキーを保存できない。
- お試し構成では、`add` には設定の `[view] socket` が要る（[ダッシュボード](dashboard.md#閲覧用ソケット)）。

## 変更を提案する

それ以外のルールの変更は、提案として管理者に渡す。開発ユーザーとそのエージェントは、足すか置き換えるセクションだけを書いた下書きを作り、動いているプロキシに渡す。

```sh
credshim config check draft.toml                     # 誰でも: 行き先の表と、すべての問題
credshim propose draft.toml --note "アプリがモデル一覧を使う"
```

- 提案に書けるのは `[[rule]]`・`[[oauth]]`・`[[ssh_key]]`・`[[aws_key]]`・`[[aws_sso_session]]`・`[[aws_sso_role]]`・`[[aws_assume_role]]`・`[[op_item]]`（[1Password の項目](onepassword.md)）。設定にある名前と同じ名前の項目は、それを丸ごと置き換え、それ以外の項目は足す。`[secrets]` や `[view]` などほかのセクションは、管理者が設定そのものを編集する。ルールの削除は提案にできない。管理者が設定を編集する。
- プロキシは提案を設定全体と合わせて確かめ、読み込めない提案は、すべての問題とその節を示して断る。開発ユーザーが書けない場所に写しを持つので、あとで下書きを変えても何も変わらない。管理者が見るのは、提案されたそのもの。
- `propose` は行き先の表を表示し、置き換える項目を挙げ、最後に管理者が打つコマンドを1つ示す。ダッシュボードは待っている提案を「Proposals」のタブに並べる。同時に待てるのは20件まで、1件は 32 KiB まで。
- 提案は、その ID、挙げたルール、提案した uid とともに監査ログに残る。

## 提案を反映する

管理者は、管理者のセッションでコマンドを1つ打って提案を反映する。

```sh
sudo $bin review                                     # 待っている提案を並べる
sudo $bin review 1a2b3c4d                            # 1つを表示し、確認して反映し、再読み込みする
sudo $bin review 1a2b3c4d --reject                   # 1つを捨てる
```

- `review <ID>` は、プロキシが持つ写しの行き先の表と、置き換える項目の今の中身を表示してから確認を求める。`!!` の付いた宛先は、先にサービスのドキュメントで確かめる。
- 続けて、提案が挙げた秘密のうちまだ保存していないものを尋ね（`secret set` と同じく端末から入力し、1文字ごとに `*` が表示される）、まだ無い SSH の鍵を作り（公開鍵を表示する）、設定を書き、`service reload` を実行する。再読み込みの確認に失敗したら、元の設定に戻し、提案はそのまま待つ。最後に、新しい AWS SSO のセッションごとに `aws sso login` のコマンドを示す。
- OAuth や SSH のように再起動が要るセクションは、そのあと `sudo $bin service install` が要る（[設定の反映](#設定の反映)）。
- 反映と却下は、`admin` によるものとして監査ログに残る。
- お試し構成では自分で `credshim review` を実行する。再読み込みは実行せず、最後にそのコマンドを示す。

## スイッチ

どのルールも、設定を書き換えたりリロードしたりせずに、期限付きでオフやオンにできる。対象は `[[rule]]`・`[[oauth]]`・`[[ssh_key]]`・`[[aws_key]]`・`[[aws_sso_role]]`・`[[aws_assume_role]]`・`[[op_item]]` で、スイッチの名前はルールの名前と同じ。`[[aws_assume_role]]` には `off_by_default` がなく、誰かがオフにするまでオン。`off_by_default = true` のルールは、管理者がオンにするまでオフ。本番のキーや管理者のロールのように、人が決めたときだけ使わせたい鍵に使う。それ以外のルールは、誰かがオフにするまでオン。

```sh
# 管理者のセッション: 普段はオフのルールをオンにする（最長 24h）
credshim-svc enable stripe-live --for 30m --reason "チケット 123 の返金"

# 誰でも（エージェントも）: ルールをオフにする（最長 30d）、またはオンを早めに終える
credshim disable openai --for 2h
credshim disable stripe-live

# 誰でも: 何がオンでオフか、いつまでか
credshim switches
```

- 権限を与えられるのは管理者だけ。`enable` は、専用ユーザーしか開けない状態ソケットを通してプロキシと話す。`disable` と `switches` は開発ユーザーやエージェントからも、プロキシを通して使える（`/etc/credshim/env` の変数が要る）が、権限を取り上げることしかできない。これらの `disable` は、同じルールに先に掛かっている `disable` を短くしない。それを終わらせたり短くしたりできるのは管理者だけ。`enable` には `[status] socket` が要る（`service install` が作る設定には入っている）。
- オフのルールのダミーを使ったリクエストは、`credshim-error: off` 付きの 403 になり、人に渡す `enable` のコマンドが返る（[`off`](troubleshooting.md#off)）。上流へは何も送らない。SSH エージェントは署名を断り、オフの OAuth プロバイダはトークンエンドポイントと取り消しエンドポイントへのリクエストも断る。
- 期限が来ると、次のリクエストからルールは既定の状態に戻る。スイッチは `switches.json`（推奨構成では `/var/lib/credshim/switches.json`、お試し構成では `~/.config/credshim/switches.json`。`--config` でほかの場所のファイルを指しても同じ）に保存され、リロードや再起動をまたいで残る。再起動で早く終わったり延びたりはしない。
- ルールを既定から動かすときは `--for` が要る。既定に戻すとき（普段はオフのルールの `disable`、普段はオンのルールの `enable`）は要らない。
- スイッチの切り替えは、ルール、新しい状態、終わる時刻、誰がしたか（`admin` か `anyone`）、理由とともに監査ログに残る。
- `[[rule]]`・`[[ssh_key]]`・AWS のルールは同じ名前を持てる。その場合は1つのスイッチを共有し、`off_by_default` を揃える必要がある。
- `credshim config check` は、普段はオフのルールにその旨を示し、ほかのルールのダミーを引き継ぐ AWS のルールに `!!` を付ける。
- お試し構成ではプロキシを開発ユーザーが動かすので、エージェントも `enable` を実行できる。そこでのスイッチが防ぐのはうっかりした使用で、エージェントが意図して使うことは防がない（[脅威モデル](threat-model.md#スイッチ)）。
- AWS では、普段はオフのロールが、オンの間だけほかのルールのダミーを引き継げる。クライアントはプロファイルを変えずに強いロールを使える（[AWS](aws.md#しばらく強いロールに切り替える)）。

## 下書きを確かめる

`credshim config check <ファイル>` は、秘密ストア・CA・ファイルの権限を読まずに設定ファイルを確かめる。本物の設定を読めない開発ユーザーやコーディングエージェントでも、下書きに対して実行できる。下書きには足すセクションだけを書けばよい（`credshim preset` の出力など）。

```sh
credshim preset openai > draft.toml
credshim config check draft.toml
```

- 見つけた問題をまとめて挙げ、それぞれに読む `credshim docs` の節を添える。設定のエラーは、どのコマンドでも、ファイルのどのセクションにあるかに応じた節を示す。
- 下書きに問題が無ければ、各キーの行き先を表示する。ルールごとに、秘密、宛先、許可するメソッド・パス、上限。OAuth のプロバイダは、トークンエンドポイント、取り消しエンドポイント、各リソースホストを、それぞれが受け取るものと合わせて挙げる。プリセットに無い宛先と、どの AWS アカウントでも立てられる `execute-api` を呼べる AWS のキーやロール、プロキシを通さずに使えるトークンを発行する `eks_clusters` を書いた AWS のキーやロール、応答に秘密の値が入る操作（`secretsmanager:GetSecretValue`、`ssm:GetParameter`、`ssm:StartSession`、`kms:Decrypt`、`ecr:GetAuthorizationToken` など。`operations` の無いルールは、そのサービスのこうした操作をすべて呼べる）を呼べる AWS のキーやロールには `!!` が付くので、反映する前にサービスのドキュメントで確かめる。
- 確かめるのは、書いた人が変えられない下書きの写しに自分で実行した表で、反映するのもその写しにする。メッセージで中継された表や、書いた人がまだ書き換えられるファイルのチェックでは、何が反映されるかは分からない。`credshim propose` はその写しをプロキシの中に作り、`review` はその写しの表を表示する。出力の制御文字はエスケープして表示するので、下書きが表を描き直すことはできない。
- 続けて、下書きを渡す `credshim propose` と、手で反映する手順を表示する。手順は、登録する秘密、ログインする AWS SSO のセッション、再読み込みのコマンド。これらは管理者のセッションで実行する。`secret set` と `aws sso login` は端末の前の人が打つ。
- 今の設定にあるものとの衝突（ルール名の重複など）は分からない。`propose` は下書きを設定全体と合わせて確かめ、`service reload` は反映の前に設定全体を確かめ、失敗すれば動いている設定のまま続ける。

## ルールを読む

ルールは秘密ではない。秘密の名前は書かれているが、秘密やダミーの値は入っていない。開発ユーザーとそのエージェントは、ルールを読んで、拒否が CredShim によるものかサービスによるものかを見分けたり、ルールが何を許可すればよいかを考えたりできる。

- 推奨構成では、`service install` と `service reload` が `/etc/credshim/policy.txt` を書き出す。読めるのは開発ユーザーだけ。中身は、再読み込みで反映する設定について `config check` が表示する表と同じ。再読み込みのときにプロキシがその設定を受け付けなかった場合（`journalctl -u credshim`、macOS では `/var/lib/credshim/credshim.log`）、プロキシは前の設定のまま動き続け、次に再読み込みが成功するまで、このファイルのほうが先の内容になる。
- お試し構成では `credshim config policy ~/.config/credshim/config.toml` を実行する。
- `credshim config policy <ファイル>` は、任意の設定ファイルについて同じ表を表示する。`config check` が付け加える手順は表示しない。

拒否の応答は、ルール名とリクエストが送った内容を伝える。AWS のリクエストでは、サービス、リージョン、`operations` の書き方（`<サービス>:<操作>`）の操作。これをファイルのルールと見比べる。ルールがそのリクエストを許可しているなら、拒否は IAM などのサービスによるもの。そうでなければ、変更を提案して（`credshim propose`）、CredShim を管理する人に見てもらう。ルールを読めても、ルールを変えることはできない。

## base URL モード

プロキシの環境変数や独自の CA を扱えないクライアント向けのモード。`http://127.0.0.1:8788/openai/...` を `https://api.openai.com/...` に決まった対応で転送するリバースプロキシで、ルール（宛先、許可リスト、上限、スクラブ）はそのまま掛かる。開発用の CA は要らない。

```toml
[listen]
addr = "127.0.0.1:8787"
base_url_addr = "127.0.0.1:8788"
```

`[listen]` を変えたら `sudo $bin service install` で再起動する。プリセットのルールには `base_url_prefix`（`openai` なら `/openai`）が入っている。

```sh
OPENAI_BASE_URL=http://127.0.0.1:8788/openai/v1 OPENAI_API_KEY=sk-credshim-openai-... python app.py
```

`/etc/credshim/keys.env` には、使える base URL が `# base URL for openai: http://127.0.0.1:8788/openai` のようにコメントで入る。

- 対応表に無いパス、`..` や、`%2f` のようなエンコードされた区切りを含むパス、ループバック以外を名乗る Host は拒否する。
- ダミーを含まないリクエストはそのまま上流へ転送する（本物は使わない）。

## OAuth

OAuth のクライアントシークレットと、発行されたアクセストークン・リフレッシュトークンも、アプリにはダミーだけを見せる。

- アプリはダミーのクライアントシークレットでトークンエンドポイントを呼ぶ。プロキシが本物に差し替えて送る。
- トークンエンドポイントの応答のアクセストークンとリフレッシュトークンは、プロキシがダミーに置き換えてアプリに返す。本物は暗号化した保管庫（`[vault]`）に置く。
- アプリがダミーのアクセストークンを `Authorization` ヘッダーに入れて `resource_hosts` の API を呼ぶと、本物に差し替える。リフレッシュと失効（revoke）のリクエストも同じ。

```toml
[[oauth]]
name = "example"
token_endpoint = "https://oauth.example.com/token"
revoke_endpoint = "https://oauth.example.com/revoke"     # 省略できる
client_id = "your-client-id"
client_secret = { secret = "example-client", dummy = "credshim-example-client-0123456789abcdef" }
client_auth = "client_secret_post"                      # Basic 認証で送るなら "client_secret_basic"
resource_hosts = ["api.example.com"]                    # アクセストークンを差し替える API のホスト

[limits]
max_token_body_bytes = 65536                            # 省略できる。トークンエンドポイントで読むボディの上限（既定 64KiB）
```

本物のクライアントシークレットは `credshim-svc secret set example-client` で登録する。保管庫の暗号化の鍵は、初めて起動したときに秘密ストアに作られる。OAuth の設定を変えたら `sudo $bin service install` で再起動する。

## 秘密ストア

本物の値を置く場所は `[secrets]` で選ぶ。

| `backend` | 置き場所 | 既定になる構成 |
| --- | --- | --- |
| `age-file` | age で暗号化したファイル（`path`）。鍵は既定で同じ場所の `.key` | 推奨構成（`/var/lib/credshim/secrets.age`）、お試し構成の Linux |
| `keychain` | macOS のキーチェーン（サービス名は既定で `credshim`） | お試し構成の macOS |
| `command` | 外部コマンドの標準出力（`command = ["...", "{name}"]`、`{name}` は秘密の名前）。読み取り専用で、登録は外部のツールで行う | |

`credshim-svc secret list` で、登録した秘密の名前と更新時刻を見られる（値は出ない）。保存した秘密の値を取り出すコマンドは無い。渡すのは、読んでよいものとして登録した 1Password の項目だけで、記録が残る（[1Password の項目](onepassword.md)）。

## 監査ログと状態

`service install` が作る設定には、監査ログ `/var/lib/credshim/audit.jsonl` と状態のソケット `/var/lib/credshim/status.sock` が入っている。

```toml
[audit]
path = "/var/lib/credshim/audit.jsonl"

[status]
socket = "/var/lib/credshim/status.sock"
```

- `credshim-svc tail` は監査ログをライブで表示する。エージェントがいまどこを呼んでいるか、何が拒否されたかが分かる。
- `credshim-svc tail --id <id>` は1件のリクエストの記録をすべて表示する。CredShim が止めた応答には、その id とこのコマンドが入る（[止められたリクエスト](troubleshooting.md#止められたリクエスト)）。
- `credshim-svc status` はルールごとのカウンタを表示する。

どちらにも秘密やダミーの値は出ない。ファイルは専用ユーザーだけが読める場所に置いたままにする。監査ログ、カウンタ、ルールは、開発ユーザーとそのエージェントも閲覧用ソケットを通じて見てよい。`credshim dashboard` がブラウザで表示する（[ダッシュボード](dashboard.md)）。

```text
2026-09-30T03:31:37.5Z inject      200 POST https://api.openai.com:443/v1/chat/completions [openai] via connect id=8d41c07a2b9e
2026-09-30T03:31:40.1Z deny        403 POST https://attacker.example:443/collect [openai] via connect id=3f9c2a7b1e04
```
