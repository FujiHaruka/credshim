# AWS

`~/.aws` と環境変数にはダミーのアクセスキーだけを置く。`aws` コマンドや SDK はダミーで署名（SigV4）したリクエストをプロキシへ送り、CredShim はアクセスキー ID でルールを引いて、本物の認証情報で署名し直して AWS へ送る。ダミーのシークレットは送信されないので、何を書いてもよい。

本物の認証情報は、IAM ユーザーの静的なアクセスキーか、IAM Identity Center（SSO）のロールのどちらかで持つ。

このページのコマンドは推奨構成で書いてあり、`$user`・`$bin`・`credshim-svc` は [導入手順の変数](install.md#変数を決める) を使う。お試し構成では [読み替え](install.md#お試し構成で読み替える) のとおりに読む。

## 使えないもの

- 認証情報を発行する操作（`sts:AssumeRole`・`GetSessionToken`、`iam:CreateAccessKey`、`s3:CreateSession` など37操作）は、ルールによらず拒否する。本物の認証情報が応答で返ってしまうため。例外は `[[aws_assume_role]]` に書いたロールの `sts:AssumeRole` だけで、プロキシがダミーで答える（[AssumeRole で引き受けるロール](#assumerole-で引き受けるロール)）。
- SSO OIDC、SSO ポータル、`aws login` の signin のホストへの接続は、AWS の設定が無くても常に拒否する。そのため `aws sso login`（代わりに `credshim aws sso login` を使う）は動かない。
- `aws s3 presign` などクライアント側で署名するもの、S3 Express One Zone は動かない。複数のアカウントやロールを使うなら、それぞれに `[[aws_key]]` か `[[aws_sso_role]]` を1つずつ足し、AssumeRole で引き受けるロールには `[[aws_assume_role]]` を1つずつ足す。
- EKS クラスタの API エンドポイントと EKS の OIDC 発行元は手を加えずに通すので、Terraform や `kubectl` はクラスタ自身の証明書でつながる。`aws eks get-token` で得るクラスタ用のトークンはクライアント側でダミーで署名するため、クラスタはそれに 401（未認証）を返す。トークンは代わりに `credshim aws eks get-token` で得る（[Amazon EKS](#amazon-eks)）。

## 静的アクセスキー

```sh
# 管理者のセッション
$bin preset aws | sudo -u $user tee -a /var/lib/credshim/config.toml >/dev/null   # ダミーのアクセスキー ID は毎回ランダム
credshim-svc secret set aws-access-key-id      # 本物のアクセスキー ID
credshim-svc secret set aws-secret-access-key  # 本物のシークレット
sudo $bin service reload

# 開発ユーザーのセッション
. /etc/credshim/env                          # AWS_CA_BUNDLE が結合バンドルを指す
set -a; . /etc/credshim/keys.env; set +a     # ダミーの AWS_ACCESS_KEY_ID・AWS_SECRET_ACCESS_KEY
aws sts get-caller-identity
```

AWS のルールが2つ以上あるときは、環境変数ではなく、`/etc/credshim/keys.env` のコメントにあるプロファイルを `~/.aws/credentials` に書いて `AWS_PROFILE` で選ぶ。

### 使えるサービスと操作を絞る

```toml
[[aws_key]]
name = "aws"
dummy_access_key_id = "CREDSHIMAWS..."
access_key_id = "aws-access-key-id"          # 秘密ストアの名前
secret_access_key = "aws-secret-access-key"  # 秘密ストアの名前
services = ["sts", "s3", "dynamodb"]         # 省略すると全サービス（execute-api は明示したときだけ）
regions = ["ap-northeast-1"]                 # 省略すると全リージョン
operations = ["sts:GetCallerIdentity", "s3:GetObject", "s3:ListObjects*", "dynamodb:Describe*"]
limits = { per_minute = 120, per_day = 5000, concurrent = 8 }
eks_clusters = ["my-cluster"]                # EKS クラスタのトークン。省略すると発行しない（Amazon EKS を参照）
```

- `services` は署名のスコープに入るサービス名で照合する。
- `operations` は `<サービス>:<操作名>` の許可リスト。末尾の `*` は前方一致で、`s3:*` はそのサービスの全操作。許可リストに無い操作と、操作を特定できないリクエストは `CredShimOperationNotAllowed` の 403 になり、AWS には送らない。メッセージには、このリストの書き方で操作名が出る（`dynamodb:ListTables` など）。
- 応答に秘密の値が入る操作（`secretsmanager:GetSecretValue`、`ssm:GetParameter*`、`ssm:StartSession`、`kms:Decrypt`、`ecr:GetAuthorizationToken` など）を含む許可リストと、そうした操作を持つサービスに届く `operations` の無いルールには、`config check` が `!!` を付ける。こうした操作を通すと、エージェントは使うだけでなく値そのものを手にする。
- 許可リストを作るには、まず `operations` を書かずに使い、`credshim-svc tail` の `operation` に出る操作名を集めるとよい。
- 同じ形のリクエストに当てはまる操作が複数あるとき（たとえば `GetBucketLifecycle` と `GetBucketLifecycleConfiguration`）は、その両方を許可する必要がある。
- `limits` を超えると `CredShimLimitExceeded` の 429。
- `services`・`regions`・`operations`・`limits`・`eks_clusters` は SSO のロールにも書ける。
- `[aws] max_body_bytes` は、S3 以外で署名のために読むボディの上限（既定 16MiB）。

## AWS IAM Identity Center（SSO）

SSO でも、クライアントが持つのはダミーの静的アクセスキーだけ。ログインは `aws sso login` ではなく `credshim aws sso login` で人間が行う。SSO のトークンは秘密ストアに、ロールの認証情報はプロキシのメモリにだけ置く。プロキシは期限の10分前にロールの認証情報と SSO のトークンを取り直す（リフレッシュトークンがあれば）。

```sh
# 管理者のセッション
$bin preset aws-sso | sudo -u $user tee -a /var/lib/credshim/config.toml >/dev/null
sudo -u $user vi /var/lib/credshim/config.toml   # start_url、region、アカウント、ロールを書き換える
sudo $bin service reload
credshim-svc aws sso login sso   # 「sso」はセッション名。このコンピューターのブラウザに開いたページでアクセスを許可する

# 開発ユーザーのセッション
. /etc/credshim/env
set -a; . /etc/credshim/keys.env; set +a
aws sts get-caller-identity      # 認証情報はダミー（静的キーと同じ）

# 使い終わったら（管理者のセッション）
credshim-svc aws sso logout sso  # IAM Identity Center のセッションを終わらせ、保存したトークンを消す
```

```toml
[[aws_sso_session]]
name = "sso"
start_url = "https://your-portal.awsapps.com/start"
region = "us-east-1"                 # IAM Identity Center のリージョン

[[aws_sso_role]]
name = "aws-sso"
dummy_access_key_id = "CREDSHIMAWS..."
session = "sso"
account_id = "123456789012"
role_name = "Developer"
services = ["sts", "s3"]             # 省略すると全サービス（静的キーと同じ）
regions = ["ap-northeast-1"]
```

- ログインしていないか、SSO のトークンが切れて更新できないときは、リクエストを AWS へ送らずに `CredShimSsoLoginRequired` のエラー（`credshim aws sso login <session>` を促すメッセージ付き）を返し、監査ログに `sso_login_required` を残す。
- 動いているプロキシは、次の AWS のリクエストで新しいログインを読み込むので、ログインし直したあとの再起動は要らない。
- `logout` のあとも、プロキシがすでに持っているロールの認証情報は、取り直しの時期まで使われる。
- `login` は端末から実行する（標準入力が端末でなければ拒否する）。`sudo` は端末をそのまま渡すので、`credshim-svc` でも動く。
- `login` は既定で、同じコンピューターのブラウザで開く URL を表示する。macOS では、実行したセッションの既定のブラウザでその URL を開きもする。ページが開かなければ、表示された URL を自分で開く。アクセスを許可するとブラウザが `http://127.0.0.1:<port>/oauth/callback` に戻り、`login` はそれを最大10分待つ。推奨構成では、URL は管理者のセッションのブラウザで開く。
- ブラウザが `login` を実行しているコンピューターに戻れないとき（管理者のセッションが別のコンピューターからの SSH ログインのときなど）は、`--use-device-code` を付ける。`login` は、スマートフォンなどどこのブラウザでも承認できる URL とコードを表示する。
- 許可するのは、管理者のセッションで `login` を実行した直後にそのセッションのブラウザに開いたページか、`login` が表示した URL から自分で開いたページだけ。エージェントは自分でログインを始めて、見た目が同じページを開発ユーザーのブラウザに開けるので、開発ユーザーのブラウザに出たログインのページは許可しない。`--use-device-code` では、覚えのないデバイスコードを承認しない。[脅威モデル](threat-model.md#aws-認証情報) を参照。

### エージェントにログインを頼ませる

SSO のセッションは IAM Identity Center で決めた長さ（既定は8時間）で終わる。そのあとの AWS へのリクエストは、誰かがログインし直すまで `CredShimSsoLoginRequired` で失敗する。[ntfy](https://ntfy.sh) のトピックを用意すると、エージェントや開発ユーザーがプロキシにログインを頼み、人は管理者のセッションに行かずに、スマートフォンでそれを許可できる。

```toml
[ntfy]
server = "https://ntfy.sh"           # 既定値。JSON での投稿を受け付ける ntfy のサーバーならどれでもよい
```

```sh
# 管理者のセッション
sudo -u $user vi /var/lib/credshim/config.toml   # [ntfy] を足す
sudo $bin service install                        # [ntfy] は再起動で効く
credshim-svc ntfy topic                          # ランダムなトピックを作って保存し、一度だけ表示する

# 開発ユーザーのセッション（エージェントが実行する）
credshim aws sso request sso --wait
```

- `ntfy topic` は、ランダムなトピック名を秘密ストアに `credshim-ntfy-topic` として保存し、一度だけ表示する。スマートフォンの ntfy のアプリでそれを購読する。もう一度実行するとトピックが入れ替わり、古いトピックには依頼が届かなくなる。プロキシは依頼のたびにトピックを読むので、入れ替えても再起動は要らない。`login` と同じく、端末からしか実行できない。
- `request` は閲覧用ソケットを通る。プロキシが自分で IAM Identity Center とデバイスコードでのログインを始め、トピックに通知を1つ送る。通知には、セッション、頼んだ uid、AWS のページに出るはずのコード、そのページへのリンクが入る。`request` への答えには、リンクもコードもトピックも入らない。`--wait` を付けると、ログインが許可されるか、失敗するか、期限が切れる（約10分）まで待つ。
- プロキシがログインを始めるのは、セッションに本当にログインが要るときだけ。ログイン済みなら `request` はそう答えて何も送らない。ログインが待っている間に頼み直しても何も送らず、終わったあとは60秒たてば次を頼める。依頼とその結果は監査ログに残る。
- スマートフォンで許可するのは、その ntfy の通知から開いたログインで、AWS のページに通知と同じコードが出ているときだけ。エージェントがチャットに貼ったり、ほかの方法で送ったりしたログインのリンクは開かない。エージェントは自分でもログインを始められ、2つを見分けられるのはトピックだけ。
- ほかの誰かがトピックに投稿できないのは、トピック名を知らないからにすぎない。名前を知る者は誰でも（ntfy のサーバーの運営者も）、CredShim のものに見える通知を送れる。開発ユーザーからは隠しておく。開発ユーザーのブラウザでは購読せず、ほかの通知には使わない。アクセストークンが無ければ、プロキシは24文字より短いトピックを拒否する。予約したトピックとアクセストークン（ntfy.sh の有料プランや自前のサーバー）を使うと、投稿にはトークンも要る。トークンは `credshim-svc secret set credshim-ntfy-token` で保存し、プロキシはそれを Bearer トークンとして送る。
- `[ntfy]` があると、`CredShimSsoLoginRequired` のメッセージは `credshim aws sso request <session> --wait` も示す。
- `[ntfy]` には `[view] socket` が要る。お試し構成ではエージェントが秘密ストアを読めるので、ここでの守りは無い。[脅威モデル](threat-model.md#aws-認証情報) を参照。

### しばらく強いロールに切り替える

普段のロールは読み取り専用の許可セットのように弱くしておき、管理者が期限付きで、同じダミーキーを強い許可セットに切り替えられるようにする。クライアントはプロファイルをそのまま使い、プロファイルを固定した Terraform もそのまま動く。変わるのは CredShim が署名に使うロールだけ。

```toml
[[aws_sso_role]]
name = "prod"
dummy_access_key_id = "CREDSHIMAWS..."
session = "sso"
account_id = "123456789012"
role_name = "ReadOnlyAccess"

[[aws_sso_role]]
name = "prod-admin"
takes_over = "prod"                  # オンの間は "prod" のダミーを引き継ぐ
off_by_default = true                # takes_over には必須
session = "sso"
account_id = "123456789012"
role_name = "AdministratorAccess"
```

```sh
# 管理者のセッション
credshim-svc enable prod-admin --for 30m --reason "RDS のパラメータグループを変える"
credshim-svc disable prod-admin      # 早めに終える
```

- `prod-admin` がオンの間、`prod` のダミーのリクエストは `AdministratorAccess` で署名する。オフになるか期限が来ると、次のリクエストから `ReadOnlyAccess` に戻る。ロールごとに認証情報のキャッシュを持つ。
- オンの間は、`prod` ではなく `prod-admin` の `services`・`regions`・`operations`・`limits` で確かめ、監査ログにも `prod-admin` が残る。
- `takes_over` を書くルールは自分の `dummy_access_key_id` を持たず、`off_by_default = true` が必須。指す先は、自分のダミーを持つ `[[aws_key]]` か `[[aws_sso_role]]`。1つのルールを引き継げるのは1つのルールだけ。`[[aws_key]]` にも `takes_over` を書ける。
- `prod` 自体がオフなら、`prod-admin` がオンでも、そのダミーは拒否する。
- `credshim aws eks get-token` は、引き継ぐロールではなく常に `prod` で署名する。クラスタのトークンはプロキシの外で約15分使えるので、スイッチより長く残ってしまうため。
- 弱いロールでの拒否は CredShim ではなく AWS が返す（`AccessDenied`）ので、`credshim-error` は付かない。`AccessDenied` が読み取り専用のロールを示していたら、人に `enable` のコマンドを頼む。`prod-admin` がオンかどうかは `credshim switches` で見られる。
- スイッチのそのほかのことは [設定](configuration.md#スイッチ) にある。

## AssumeRole で引き受けるロール

すでにあるルールから `sts:AssumeRole` で引き受けるロール（Terraform の AWS プロバイダの `assume_role` ブロック、`role_arn` と `source_profile` のあるプロファイル、`aws eks get-token --role-arn`）は、そのロールを書いた `[[aws_assume_role]]` を足す。プロキシは元のルールの本物の認証情報でロールを自分で引き受け、一時的な認証情報をメモリにだけ置き、期限の16分前（`duration_seconds` が32分より短いなら期間の半分が過ぎたとき）に取り直す。Python の SDK や `aws` コマンドのように期限の15分前に取り直すクライアントも、受け取った認証情報をそのまま使い続けられる。本物の値はクライアントに渡さない。

- 元のルールのダミーで署名した、`role_arn` の `sts:AssumeRole` には、AWS へ送らずにプロキシが答える。答えのアクセスキー ID は `[[aws_assume_role]]` の `dummy_access_key_id` で、シークレットアクセスキーとセッショントークンはダミーの値。クライアントがそれで署名したリクエストは、ほかのルールと同じく、ロールの本物の一時的な認証情報で署名し直す。
- `credshim aws eks get-token --role-arn <role_arn>` で、ロールの認証情報で署名したクラスタ用のトークンを得る（[Amazon EKS](#amazon-eks)）。
- 引き受けられるのはここに書いたロールだけ。ほかのロールの、ほかのルールからの、`[[aws_assume_role]]` のダミーで署名した（ロールの連鎖の）`sts:AssumeRole` は、これまでどおり拒否する（`credential_operation`）。

```toml
[[aws_assume_role]]
name = "stg-eks-owner"
dummy_access_key_id = "CREDSHIMAWS..."
source = "aws-sso"                   # [[aws_key]] か [[aws_sso_role]] の名前
role_arn = "arn:aws:iam::123456789012:role/stg-EKSOwnerRole"
role_session_name = "credshim-stg-eks-owner"   # 既定は credshim-<name>
duration_seconds = 3600              # 既定は3600（900..=43200）
eks_clusters = ["stg-eks"]           # services・regions・operations・limits もほかのルールと同じ
```

- `role_session_name` は AWS が CloudTrail に残すセッション名。クライアントが送る名前は使わない。どのクライアントも一組の一時的な認証情報を共有するため。
- SSO のロールから引き受けるのはロールの連鎖で、AWS が1時間までに制限するので、元が `[[aws_sso_role]]` なら `duration_seconds` は既定のままにする。
- クライアントが送る `sts:AssumeRole` は元のルールの呼び出しとして確かめる。元のルールの `services`・`regions`・`operations`・`limits` が効く。`operations` を書いているなら `sts:AssumeRole` を足す。`[[aws_assume_role]]` 自身の `services`・`regions`・`operations`・`limits`・`eks_clusters` は、そのダミーで署名したリクエストと `credshim aws eks get-token --role-arn` に効く。この二つはクライアントの `sts:AssumeRole` なしにロールを引き受けるので、元のルールの制限は効かない。ロールを許すのは `[[aws_assume_role]]` そのもので、ロールを使わせないときはそれを消す。
- 呼び出しに付けてよいのは `RoleArn`・`RoleSessionName`・`DurationSeconds` だけ。セッションを変えるパラメータ（`Policy`・`PolicyArns`・`Tags`・`TransitiveTagKeys`・`ExternalId`・`SerialNumber`・`TokenCode`・`SourceIdentity`・`ProvidedContexts`）は 403（`assume_role_parameters`）。共有する認証情報はそれに合わせられず、無視すると頼んだより広い権限をクライアントに渡すことになるため。
- プロキシは `us-east-1` の STS に頼む（`aws-cn` のロールは `cn-north-1`、`aws-us-gov` は `us-gov-west-1`）。ロールの信頼ポリシーが元を許していないなどで STS が断ると、リクエストには STS のコードとメッセージ付きの 403 `CredShimAssumeRoleRefused` を返し、監査ログに `assume_role_refused` を残す。STS につながらないときは 502 `CredShimAssumeRoleUnavailable`（`assume_role_unavailable`）。失敗したあと、プロキシは5秒待ってから STS に頼み直す。
- `[[aws_assume_role]]` は自分のスイッチを持ち、元のルールがオフの間もオフになる（[スイッチ](configuration.md#スイッチ)）。
- `source` に `takes_over` のあるルールは書けない。元のルールを引き継ぐルールがオンの間も、元のルールのダミーで署名した `sts:AssumeRole` は元のルールで確かめ、元のルールの認証情報でロールを引き受ける。EKS のトークンと同じ（[しばらく強いロールに切り替える](#しばらく強いロールに切り替える)）。
- 答えた `sts:AssumeRole` はすべて、判定 `assume_role` と `[[aws_assume_role]]` の名前とともに監査ログに残る。
- `/etc/credshim/keys.env` には `[[aws_assume_role]]` のプロファイルも載るので、クライアントは引き受ける代わりにそのプロファイルでロールを直接使うこともできる。`[[aws_assume_role]]` もそこでは AWS のルールに数えるので、元のルールが一つでも引き受けるロールを足すと keys.env は `AWS_ACCESS_KEY_ID` を設定しなくなり、[ルールが二つ以上](#静的アクセスキー)のときと同じく `AWS_PROFILE` でプロファイルを選ぶ。

Terraform や `aws` コマンドは変えなくてよい。`AWS_PROFILE` を元のルールのプロファイルにすれば、AWS プロバイダの `assume_role { role_arn = ... }` ブロックや、[Amazon EKS](#amazon-eks) のラッパーを通した `aws eks get-token --role-arn ...` の `exec` はそのまま動く。

## Amazon EKS

`aws eks get-token` はクラスタ用のトークンを自分で作る。持っているアクセスキーで `sts:GetCallerIdentity` の URL に署名し、クラスタは誰が署名したかを STS に問い合わせる。ダミーで署名したトークンは拒否され、クラスタのエンドポイントはクライアントが証明書をピン留めするトンネルなので、プロキシが途中でトークンを差し替えることもできない。そこで `credshim aws eks get-token` がプロキシにトークンを頼む。プロキシはルールの本物の認証情報で署名し、クライアントに渡す。クライアントが本物の認証情報から作った値を受け取るのはここだけなので、ルールにクラスタを書かない限り発行しない。

```toml
[[aws_sso_role]]                     # [[aws_key]] でもよい
name = "aws-sso"
dummy_access_key_id = "CREDSHIMAWS..."
session = "sso"
account_id = "123456789012"
role_name = "Developer"
eks_clusters = ["my-cluster"]        # このルールでトークンを発行してよいクラスタの名前
```

- トークンは期限まで、プロキシを通さなくてもクラスタに使える。クラスタが受け付けるのは約15分で、出力の期限は `aws eks get-token` と同じく14分後で、署名に使った引き受けたロールの認証情報がそれより早く切れるなら、その時刻。中身は本物のアクセスキー ID と、SSO のロールや引き受けたロールなら本物のセッショントークンで、シークレットアクセスキーは含まない。署名が有効なのは、そのクラスタ名での `sts:GetCallerIdentity` だけなので、別のアカウントやリージョンにある同じ名前のクラスタも、その IAM のアイデンティティが使えるなら受け付ける。クラスタの名前を分けるか、クラスタ側でアイデンティティの権限を絞る。[脅威モデル](threat-model.md#aws-認証情報) を参照。
- プロキシは要求を、クラスタのリージョンでの `sts:GetCallerIdentity` の呼び出しとして確かめる。`services`・`regions`・`operations`・`limits` が効く。`operations` を書いているなら `sts:GetCallerIdentity` を足す。`eks_clusters` に無いクラスタは 403（`not_allowed`）。
- 発行したトークンはすべて、判定 `eks_token`、ルール、クラスタ、リージョンとともに監査ログに残る。トークン自体はログに出さない。
- `credshim config check` は、クラスタを書いたルールに `!!` を付ける。
- `[[aws_assume_role]]` のロールのトークンは、ロールの認証情報で署名し、ロールの `eks_clusters` にクラスタが要る。`--role-arn` が、`source` がそのルールである `[[aws_assume_role]]` の `role_arn` でなければ 403（`not_allowed`、`role_not_assumable`）。

```sh
# 開発ユーザーのセッション
. /etc/credshim/env
set -a; . /etc/credshim/keys.env; set +a
credshim aws eks get-token --cluster-name my-cluster --region ap-northeast-1
```

- ルールはダミーのアクセスキー ID で決まる。探し方は `aws` コマンドと同じで、`AWS_ACCESS_KEY_ID`、次にプロファイル（`--profile`、`AWS_PROFILE`、なければ `default`）を `AWS_SHARED_CREDENTIALS_FILE`（既定 `~/.aws/credentials`）、`AWS_CONFIG_FILE`（既定 `~/.aws/config`）の順に見る。`--profile` を付けると `AWS_ACCESS_KEY_ID` は見ない。
- リージョンは `--region`、`AWS_REGION`、`AWS_DEFAULT_REGION`、プロファイルの `region` の順。
- `--role-arn` を付けると、`aws eks get-token` と同じくそのロールとしてトークンを得る。元のルールはダミーのアクセスキーで決まり、ロールは `source` がそのルールである `[[aws_assume_role]]` の `role_arn` でなければならない（[AssumeRole で引き受けるロール](#assumerole-で引き受けるロール)）。
- プロキシには `HTTPS_PROXY` でつなぎ、CA は `AWS_CA_BUNDLE`（なければ `NODE_EXTRA_CA_CERTS`、`SSL_CERT_FILE`）のものを信頼する。どれも `/etc/credshim/env` が設定する。
- 出力の `apiVersion` は `aws eks get-token` と同じく `KUBERNETES_EXEC_INFO` に従う（既定は `client.authentication.k8s.io/v1beta1`）。
- プロキシが `credshim` コマンドより古いと、トークンの代わりに doctor の応答を返し、コマンドは `the proxy did not answer with an ExecCredential` で止まる。`sudo $bin service install` でプロキシを再起動する。

kubeconfig や、Terraform の kubernetes・helm・kubectl プロバイダの `exec` ブロックでは、`aws` の代わりにこれを実行する。

```yaml
users:
- name: my-cluster
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: credshim
      args: [aws, eks, get-token, --cluster-name, my-cluster, --region, ap-northeast-1]
      env:
      - name: AWS_PROFILE
        value: aws-sso
```

設定が `command: aws` で変えられないときは、`PATH` の前のほうに `aws` という名前のラッパーを置く。`eks get-token`（2語が隣り合うもの）のときは残りの引数（`--region`・`--profile` などのグローバルオプションも含め、順番は問わない）で `credshim aws eks get-token` を実行し、それ以外は本物の `aws` を実行する。

```sh
#!/usr/bin/env bash
set -euo pipefail
real_aws=/usr/local/bin/aws
rest=() prev= get_token=0
for arg in "$@"; do
  if [ "$get_token:$prev:$arg" = 0:eks:get-token ]; then
    get_token=1
    unset "rest[$((${#rest[@]} - 1))]"
  else
    rest+=("$arg")
  fi
  prev=$arg
done
if [ "$get_token" = 1 ]; then
  exec credshim aws eks get-token "${rest[@]}"
fi
exec "$real_aws" "$@"
```

## Session Manager（SSM）

`aws ssm start-session` はプロキシ経由で動く。ポートフォワード（`AWS-StartPortForwardingSession`、`AWS-StartPortForwardingSessionToRemoteHost`）も同じ。`aws` コマンドが `ssm:StartSession` を呼び、続いて `session-manager-plugin` が `ssmmessages.<リージョン>.amazonaws.com` への WebSocket を、持っているアクセスキーで署名して開く（バージョン 1.2.688.0 と 1.2.764.0 以降。ほかのバージョンは署名せずに送り、そのままプロキシを通る）。プロキシはこの要求を、操作 `ssmmessages:OpenDataChannel` として他の要求と同じく署名し直し、そのあとの WebSocket は中身を見ずに中継する。

- `services` を書くなら `ssm` と `ssmmessages` の両方を挙げる。`operations` を書くなら `ssm:StartSession`、`ssm:TerminateSession`、`ssmmessages:OpenDataChannel` を、再接続するなら `ssm:ResumeSession` も足す。`limits` はデータチャネルを開くたびに数え、開いたままのものは `concurrent` に数えない。プロキシが WebSocket を拒否すると、`session-manager-plugin` は `Starting session with SessionId` のあと、バージョンによって再試行を続けるかエラーで止まる。拒否は `credshim-svc tail` に出る。
- `ssm:StartSession` と `ssm:ResumeSession` の応答にはセッショントークンが入る。持っている者は、セッションが終了するか時間切れになるまで、プロキシを通さず署名も無しにそのセッションのデータチャネルを開ける。`ecs:ExecuteCommand`（`aws ecs execute-command`。これも `session-manager-plugin` を使う）も同じ。そのため `credshim config check` は、これらを呼べるルールに `!!` を付ける。関門はこれらの呼び出しで、署名の無いデータチャネルはダミーを含まないので検査されずにプロキシを通る。`operations` から `ssmmessages:OpenDataChannel` を外しても、トークンを持つ者は止められない。ロールがセッションを始められるインスタンスとドキュメントは、CredShim が無いときと同じく IAM で絞る。[脅威モデル](threat-model.md#aws-認証情報) を参照。
- `session-manager-plugin` は Go のプログラムで、macOS では開発用 CA をキーチェーン経由でしか信頼しない（[macOS の Go 製ツール](troubleshooting.md#macos-の-go-製ツール)）。
