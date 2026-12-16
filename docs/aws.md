# AWS

Put only dummy access keys in `~/.aws` and in environment variables. The `aws` command and the SDKs sign requests with the dummy (SigV4) and send them to the proxy. CredShim looks up the rule by the access key ID, signs the request again with the real credentials, and sends it to AWS. The dummy secret is never sent, so it can be anything.

The real credentials are either a static access key of an IAM user or a role in IAM Identity Center (SSO).

The commands on this page are for the recommended setup. `$user`, `$bin`, and `credshim-svc` are [the install variables](install.md#set-the-variables). For the trial setup, read them as described in [adapting the commands](install.md#adapting-the-commands-to-the-trial-setup).

## What does not work

- Operations that issue credentials (37 operations, such as `sts:AssumeRole`, `GetSessionToken`, `iam:CreateAccessKey`, and `s3:CreateSession`) are denied regardless of the rules, because the response would contain real credentials.
- Connections to the SSO OIDC, SSO portal, and `aws login` signin hosts are always denied, even with no AWS configuration. So `aws sso login` does not work (use `credshim aws sso login` instead).
- Profiles that use AssumeRole, client-side signing such as `aws s3 presign`, and S3 Express One Zone do not work. For several accounts or roles, add one `[[aws_key]]` or `[[aws_sso_role]]` for each.
- EKS cluster API endpoints and the EKS OIDC issuer are passed through untouched, so Terraform and `kubectl` reach them with the cluster's own certificate. The cluster token from `aws eks get-token` is signed on the client side with the dummy, so the cluster answers 401 (unauthorized) to it. Get the token from `credshim aws eks get-token` instead ([Amazon EKS](#amazon-eks)).

## Static access keys

```sh
# admin session
$bin preset aws | sudo -u $user tee -a /var/lib/credshim/config.toml >/dev/null   # the dummy access key ID is random each time
credshim-svc secret set aws-access-key-id      # real access key ID
credshim-svc secret set aws-secret-access-key  # real secret
sudo $bin service reload

# developer session
. /etc/credshim/env                          # AWS_CA_BUNDLE points to the combined bundle
set -a; . /etc/credshim/keys.env; set +a     # dummy AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY
aws sts get-caller-identity
```

When there are two or more AWS rules, do not use the environment variables. Write the profiles from the comments in `/etc/credshim/keys.env` into `~/.aws/credentials` and select one with `AWS_PROFILE`.

### Restricting services and operations

```toml
[[aws_key]]
name = "aws"
dummy_access_key_id = "CREDSHIMAWS..."
access_key_id = "aws-access-key-id"          # name in the secret store
secret_access_key = "aws-secret-access-key"  # name in the secret store
services = ["sts", "s3", "dynamodb"]         # all services if omitted (execute-api only when listed)
regions = ["ap-northeast-1"]                 # all regions if omitted
operations = ["sts:GetCallerIdentity", "s3:GetObject", "s3:ListObjects*", "dynamodb:Describe*"]
limits = { per_minute = 120, per_day = 5000, concurrent = 8 }
eks_clusters = ["my-cluster"]                # EKS cluster tokens; none if omitted (see Amazon EKS)
```

- `services` matches the service name in the signing scope.
- `operations` is an allowlist of `<service>:<operation>`. A trailing `*` is a prefix match, and `s3:*` is every operation of that service. An operation that is not in the allowlist, and a request whose operation cannot be identified, get a 403 `CredShimOperationNotAllowed` and are not sent to AWS. The message names the operation as an entry for this list (for example `dynamodb:ListTables`).
- An allowlist that includes operations whose responses carry secret values (`secretsmanager:GetSecretValue`, `ssm:GetParameter*`, `kms:Decrypt`, `ecr:GetAuthorizationToken`, and others), or a rule without `operations` whose services have them, is marked `!!` by `config check`. Through such an operation the agent gets the value itself, not only its use.
- To build the allowlist, first use it without `operations` and collect the operation names shown in `operation` in `credshim-svc tail`.
- When more than one operation matches the same request shape (for example `GetBucketLifecycle` and `GetBucketLifecycleConfiguration`), you must allow both.
- Exceeding `limits` gives a 429 `CredShimLimitExceeded`.
- `services`, `regions`, `operations`, `limits`, and `eks_clusters` can also be set on SSO roles.
- `[aws] max_body_bytes` limits the body read for signing, for services other than S3 (default 16 MiB).

## AWS IAM Identity Center (SSO)

With SSO too, clients hold only a dummy static access key. A human logs in with `credshim aws sso login`, not `aws sso login`. The SSO token is kept in the secret store, and the role credentials only in the proxy's memory. The proxy fetches new role credentials and a new SSO token 10 minutes before they expire (if there is a refresh token).

```sh
# admin session
$bin preset aws-sso | sudo -u $user tee -a /var/lib/credshim/config.toml >/dev/null
sudo -u $user vi /var/lib/credshim/config.toml   # change start_url, region, account, and role
sudo $bin service reload
credshim-svc aws sso login sso   # "sso" is the session name. Allow the access on the page that opens in a browser on this computer

# developer session
. /etc/credshim/env
set -a; . /etc/credshim/keys.env; set +a
aws sts get-caller-identity      # the credentials are dummies (same as static keys)

# when you are done (admin session)
credshim-svc aws sso logout sso  # end the IAM Identity Center session and delete the saved token
```

```toml
[[aws_sso_session]]
name = "sso"
start_url = "https://your-portal.awsapps.com/start"
region = "us-east-1"                 # IAM Identity Center region

[[aws_sso_role]]
name = "aws-sso"
dummy_access_key_id = "CREDSHIMAWS..."
session = "sso"
account_id = "123456789012"
role_name = "Developer"
services = ["sts", "s3"]             # all services if omitted (same as static keys)
regions = ["ap-northeast-1"]
```

- If you are not logged in, or the SSO token has expired and cannot be refreshed, the proxy does not send the request to AWS. It returns a `CredShimSsoLoginRequired` error (with a message that asks you to run `credshim aws sso login <session>`) and writes `sso_login_required` to the audit log.
- A running proxy reads the new login on the next AWS request, so you do not need to restart after you log in again.
- After `logout`, role credentials that the proxy already holds are still used until they are due to be fetched again.
- Run `login` from a terminal (it refuses to run if standard input is not a terminal). `sudo` passes the terminal through, so it also works with `credshim-svc`.
- By default `login` prints a URL to open in a browser on the same computer. On macOS it also opens the URL in the default browser of the session that runs it; if no page opens, open the printed URL yourself. After you allow the access, the browser comes back to `http://127.0.0.1:<port>/oauth/callback`, where `login` waits for up to 10 minutes. In the recommended setup, open the URL in the admin session's browser.
- When the browser cannot come back to the computer that runs `login` (for example, the admin session is an SSH login from another computer), add `--use-device-code`. `login` then shows a URL and a code that you can approve in a browser anywhere, such as on a phone.
- Allow only a page that opened in the admin session's browser right after you ran `login` there, or that you opened yourself from the URL that `login` printed. An agent can start a login of its own and open a page that looks the same in the developer user's browser, so never allow a login page that appears in the developer user's browser. With `--use-device-code`, do not approve a device code you do not recognize. See the [threat model](threat-model.md#aws-credentials).

### Switching to a stronger role for a while

Keep the everyday role weak, such as a read-only permission set, and let the admin switch the same dummy key to a stronger permission set for a limited time. Clients keep their profiles and Terraform keeps its pinned profile; only the role that CredShim signs with changes.

```toml
[[aws_sso_role]]
name = "prod"
dummy_access_key_id = "CREDSHIMAWS..."
session = "sso"
account_id = "123456789012"
role_name = "ReadOnlyAccess"

[[aws_sso_role]]
name = "prod-admin"
takes_over = "prod"                  # uses the dummy of "prod" while it is on
off_by_default = true                # required with takes_over
session = "sso"
account_id = "123456789012"
role_name = "AdministratorAccess"
```

```sh
# admin session
credshim-svc enable prod-admin --for 30m --reason "change the RDS parameter group"
credshim-svc disable prod-admin      # end it early
```

- While `prod-admin` is on, requests with the dummy of `prod` are signed with `AdministratorAccess`. When it goes off, or its time runs out, the next request is signed with `ReadOnlyAccess` again. Each role has its own cached credentials.
- While it is on, the request is checked against the `services`, `regions`, `operations`, and `limits` of `prod-admin`, not those of `prod`, and the audit log names `prod-admin`.
- A rule with `takes_over` has no `dummy_access_key_id` of its own, must set `off_by_default = true`, and names an `[[aws_key]]` or `[[aws_sso_role]]` that has its own dummy. A rule can be taken over by one rule only. `[[aws_key]]` takes `takes_over` too.
- If `prod` itself is off, its dummy is refused even while `prod-admin` is on.
- `credshim aws eks get-token` always signs with `prod`, never with the role that takes over, because a cluster token works outside the proxy for about 15 minutes and would outlive the switch.
- A denial from the weak role comes from AWS (`AccessDenied`), not from CredShim, so it has no `credshim-error`. When an `AccessDenied` names the read-only role, ask the person to run the `enable` command. `credshim switches` shows whether `prod-admin` is on.
- Everything else about switches is in [Configuration](configuration.md#switches).

## Amazon EKS

`aws eks get-token` makes the cluster token itself: it signs a `sts:GetCallerIdentity` URL with the access key it holds, and the cluster asks STS who signed it. A token signed with a dummy is refused, and the cluster endpoint is a tunnel whose certificate clients pin, so the proxy cannot swap the token on the way. Instead, `credshim aws eks get-token` asks the proxy for the token. The proxy signs it with the rule's real credentials and gives it to the client. This is the one place where the client gets a value made from the real credentials, so it is off unless the rule lists the cluster.

```toml
[[aws_sso_role]]                     # or [[aws_key]]
name = "aws-sso"
dummy_access_key_id = "CREDSHIMAWS..."
session = "sso"
account_id = "123456789012"
role_name = "Developer"
eks_clusters = ["my-cluster"]        # names of the clusters this rule may get tokens for
```

- The token works against the cluster without the proxy until it expires. The cluster accepts it for about 15 minutes, and the output says it expires in 14, as `aws eks get-token` does. It holds the real access key ID and, for an SSO role, the real session token, but not the secret access key. Its signature is good only for `sts:GetCallerIdentity` with that cluster name, so a cluster with the same name in another account or region also accepts it when the IAM identity has access there; give clusters distinct names, or limit the identity on the cluster side. See the [threat model](threat-model.md#aws-credentials).
- The proxy checks the request as a `sts:GetCallerIdentity` call in the cluster's region: `services`, `regions`, `operations`, and `limits` apply. With an `operations` list, add `sts:GetCallerIdentity` to it. A cluster that is not in `eks_clusters` gets 403 (`not_allowed`).
- Every token is in the audit log with the decision `eks_token`, the rule, the cluster, and the region. The token itself is not logged.
- `credshim config check` marks the rules that list clusters with `!!`.

```sh
# developer session
. /etc/credshim/env
set -a; . /etc/credshim/keys.env; set +a
credshim aws eks get-token --cluster-name my-cluster --region ap-northeast-1
```

- The dummy access key ID picks the rule. It is looked up the way the `aws` command looks up keys: `AWS_ACCESS_KEY_ID`, then the profile (`--profile`, `AWS_PROFILE`, or `default`) in `AWS_SHARED_CREDENTIALS_FILE` (default `~/.aws/credentials`) and then in `AWS_CONFIG_FILE` (default `~/.aws/config`). `--profile` skips `AWS_ACCESS_KEY_ID`.
- The region is `--region`, `AWS_REGION`, `AWS_DEFAULT_REGION`, or the profile's `region`, in that order.
- The command reaches the proxy through `HTTPS_PROXY` and trusts the CA in `AWS_CA_BUNDLE` (or `NODE_EXTRA_CA_CERTS`, then `SSL_CERT_FILE`). `/etc/credshim/env` sets all of them.
- The output's `apiVersion` follows `KUBERNETES_EXEC_INFO`, as in `aws eks get-token` (default `client.authentication.k8s.io/v1beta1`).
- A proxy older than the `credshim` command answers with the doctor report instead of a token, and the command stops with `the proxy did not answer with an ExecCredential`. Restart the proxy with `sudo $bin service install`.

In a kubeconfig, or in the `exec` block of the Terraform kubernetes, helm, and kubectl providers, run it in place of `aws`:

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

When the configuration says `command: aws` and you cannot change it, put a wrapper named `aws` earlier on `PATH`. For `eks get-token` (the two words next to each other) it runs `credshim aws eks get-token` with the other arguments (global options such as `--region` and `--profile` included, in any order); for everything else it runs the real `aws`:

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
