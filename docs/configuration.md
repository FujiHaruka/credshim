# Configuration

The configuration file is TOML. In the recommended setup it is `/var/lib/credshim/config.toml` (only the service user can read and write it). In the trial setup it is `~/.config/credshim/config.toml`.

The commands on this page are for the recommended setup. `$user`, `$bin`, and `credshim-svc` are [the install variables](install.md#set-the-variables). For the trial setup, read them as described in [adapting the commands](install.md#adapting-the-commands-to-the-trial-setup). Edit the configuration file in the admin session, for example with `sudo -u $user vi /var/lib/credshim/config.toml`. The developer user does not edit it: it [adds preset rules](#adding-a-preset-yourself) itself and [proposes](#proposing-a-change) other changes, which the admin applies with one command.

## Writing rules

A rule says which dummy to replace with which real value, and only when the request goes to which destination. For an API that has no preset, write the rule yourself.

```toml
[[rule]]
name = "stripe"
host = "api.stripe.com"
secret = "stripe"                                  # name registered in the secret store
dummy = "sk_credshim_stripe_0123456789abcdef"      # dummy given to the app (make it your own random string, for example with openssl rand -hex 16)
env = "STRIPE_API_KEY"                             # variable in keys.env that carries the dummy
inject = { header = "authorization" }              # where to look for the dummy and replace it
allow_methods = ["GET", "POST"]
allow_paths = ["/v1/charges", "/v1/customers"]
limits = { per_minute = 60, per_day = 1000 }
```

After you write it, register the real key and apply the change.

```sh
credshim-svc secret set stripe
sudo $bin service reload
```

| Field | Required | Meaning |
| --- | --- | --- |
| `name` | yes | Rule name. Letters, digits, `.`, `_`, and `-` |
| `host` | yes | Destination host name (lowercase, no port) |
| `extra_hosts` | | More host names that take the same dummy, with the same `port`, `path_prefix`, `inject`, and allow lists. For a service that splits one token across hosts, such as GitHub's `api.github.com` and `uploads.github.com` |
| `port` | | Destination port. Default 443 |
| `path_prefix` | | Limits the destination to paths under this prefix (with `/v1`, only `/v1/...`). Paths are matched as in `allow_paths` |
| `secret` | yes | Name in the secret store that holds the real value. Register it with `credshim-svc secret set <name>` |
| `dummy` | yes, unless `without_dummy` | Dummy given to the app. 24 to 256 characters: letters, digits, `-`, `.`, `_`, and `~`. It must not contain, or be contained in, another rule's dummy |
| `inject` | yes | Where to look for the dummy and replace it. One or more of `header = "<header name>"` (only the dummy inside the value is replaced, so `Bearer <dummy>` works), `query = "<parameter name>"`, and `basic = true` (Basic authentication). With `without_dummy`, also `user = "<user name>"` for `basic` and `prefix = "<text>"` for `header` ([Attaching without a dummy](#attaching-without-a-dummy)). Or, alone, one field in the body of a sign-in form: `form = "<field name>"` or `json = "<JSON pointer>"` with `path = "<exact path>"` ([Signing in with a form](#signing-in-with-a-form)) |
| `allow_methods` | | Allowed HTTP methods. All if omitted |
| `allow_paths` | | Allowed paths. Prefix match on path segment boundaries (`/v1/charges` matches `/v1/charges/ch_1` and does not match `/v1/chargesX`). A path with `.` or `..` segments, `\`, or an encoded `.`, `/`, `\`, or `;` (`%2e`, `%2f`, `%5c`, `%3b`, also when encoded more than once, as in `%252e`) matches nothing. All if omitted |
| `limits` | | Request count limits: `per_minute`, `per_day`, and `concurrent` (requests in progress at the same time). No limit if omitted |
| `env` | | Environment variable name that carries the dummy in `keys.env`. The name must end in `_KEY`, `_TOKEN`, `_SECRET`, or `_PASSWORD`. Needs `dummy` |
| `base_url_prefix` | | Prefix used in [base URL mode](#base-url-mode) |
| `off_by_default` | | `true` keeps the rule off until the admin turns it on for a while ([Switches](#switches)). Default `false` |
| `without_dummy` | | `true` attaches the real value to requests to the destination that carry no credential, without a dummy ([Attaching without a dummy](#attaching-without-a-dummy)). Default `false` |

### How rules apply

- The dummy is replaced with the real value only when the actual destination matches `host` or one of `extra_hosts`, and `port` (and `path_prefix`), and the destination's TLS certificate verifies against the OS trust store (a private CA installed in the OS is accepted). Plain HTTP is never replaced.
- If the dummy goes to another destination, the proxy returns 403 and does not replace it. Nothing is sent upstream.
- If the destination matches but the request is outside `allow_methods` or `allow_paths`, the response is 403. If it exceeds `limits`, the response is 429. In both cases nothing is sent upstream.
- If a response contains the real value, the proxy changes it back to the dummy before it returns the response to the client (scrub). `[scrub] enabled = false` turns this off, but leave it on.
- Traffic to a host with no rule is relayed as is, without looking inside. The development CA is needed only for traffic to hosts that have a rule.

### Attaching without a dummy

Some credentials are not sent by an app but typed by a person, such as the Basic authentication of a staging site that you open in a browser. For those, a rule can attach the real value itself, to requests that carry no dummy:

```toml
[[rule]]
name = "staging"
host = "staging.example.com"
secret = "staging"                           # the password
inject = { basic = true, user = "alice" }    # sent as Basic authentication of alice and the password
without_dummy = true
allow_methods = ["GET", "HEAD"]
```

For a header, name it and the text that goes before the value: `inject = { header = "authorization", prefix = "Bearer " }`.

- The value is attached only to a request that comes through the proxy (CONNECT), goes to the rule's destination over HTTPS that verifies as in other rules, and does not carry that header already (`Authorization` for `basic`). A request with credentials of its own reaches the service unchanged.
- A request that the browser marks as sent by a page on another site (`Sec-Fetch-Site: cross-site`) gets nothing, so a page on another site can neither read a signed-in response nor open a signed-in WebSocket. The exception is opening a page in a tab (a `GET` or `HEAD` navigation), so a link to the site from chat or an issue still opens it signed in. A request without `Sec-Fetch-Site` whose `Origin` is not the destination's own gets nothing either. Tools such as `curl` send neither header and are signed in.
- Requests through [base URL mode](#base-url-mode) never get it, and the rule cannot have `base_url_prefix`: any page open in a browser can send requests to the base URL listener. Plain HTTP never gets it either.
- `inject` names exactly one of `header` and `basic`; a query parameter cannot be attached. `basic` needs `user`, which must not contain `:`.
- `dummy` is optional. With one, a request that carries it is handled as in any other rule. `env` needs a dummy.
- `allow_methods`, `allow_paths`, and `limits` apply as in other rules: a request that the rule would sign in but that is outside them gets 403 or 429, even though it carries no credential. With `allow_methods = ["GET", "HEAD"]`, a form `POST` or a CORS preflight (`OPTIONS`) from the site itself is refused. One from a page on another site, such as a sign-in callback that another site posts back, gets no value and reaches the service without credentials.
- While the rule is off ([Switches](#switches)), requests pass without the value and are not refused.
- Only one such rule may cover a host and port. Where another rule replaces a dummy on the same host and port, a request carrying that dummy also gets this rule's value, and must fit this rule's `allow_methods`, `allow_paths` and `limits` too.
- If a response contains the real value, the proxy changes it to the rule's `dummy`, or to `credshim-scrubbed` when the rule has none. Values shorter than 8 bytes are not looked for, so a short password that the service echoes reaches the client as it is.
- `config check` marks the rule with `!!`.

What it trades: a rule with a dummy works only for whoever holds the dummy. This one works for every request through the proxy to its destination: from every process that uses the proxy, including those of other accounts on the same machine, because the proxy does not check who connects, and from every page open in a browser that uses the proxy, because a link or a redirect on any page opens the host signed in. Keep it to what a person needs (`allow_methods = ["GET", "HEAD"]`, and only paths where opening them changes nothing), and use it only for credentials where that is acceptable, such as a shared staging password ([Threat model](threat-model.md)).

### Using it from a browser

Browsers read neither `HTTPS_PROXY` nor the CA from environment variables. They need two settings.

1. Send the rule's hosts to the proxy, at the address in `HTTPS_PROXY`. Prefer a PAC file that sends only those hosts. A browser that sends everything through the proxy cannot sign in to AWS, because the proxy refuses the AWS access portal and sign-in hosts.

   ```js
   function FindProxyForURL(url, host) {
     if (host === "staging.example.com" || host === "credshim.test") return "PROXY 127.0.0.1:8787";
     return "DIRECT";
   }
   ```

2. Trust the development CA: the file that `NODE_EXTRA_CA_CERTS` points to (`/etc/credshim/ca.pem` in the recommended setup).

Firefox keeps both in a profile: create a profile for this, set Settings → Network Settings → "Automatic proxy configuration URL" to the PAC file (`file:///…/credshim.pac`), and import the CA in Settings → Privacy & Security → View Certificates → Authorities, with "Trust this CA to identify websites". Other profiles and apps are not affected.

Chrome and Safari take the proxy from the system settings (Chrome also from `--proxy-pac-url`), which apply to every app of the user, and trust only CAs in the macOS keychain. Trusting the CA there is [step 3 of Go tools on macOS](troubleshooting.md#go-tools-on-macos), with the consequences listed there: every app of the developer user then trusts the development CA.

The browser then gets the page signed in and never asks for a password. If it has credentials of its own stored for the site, it sends them, and the rule leaves the request alone.

#### Checking the browser's settings

`credshim doctor` checks the environment variables and command-line tools, not the browser. To check the browser, open `https://credshim.test/` in it. The proxy answers this host itself, and the name does not exist in DNS, so the page opens only through the proxy. The PAC file has to send it to the proxy too, as the one above does.

| The browser shows | Meaning |
|---|---|
| `{"credshim":"doctor","via_proxy":true,…}`, with no certificate warning | The browser uses the proxy and trusts the CA |
| A certificate warning | The browser uses the proxy but does not trust the CA. Do not click through it: the page then says `"ca_trusted":true` all the same |
| The host is not found | The browser does not use the proxy for this host: the PAC file does not name it, or the setting is not in effect |
| The proxy refuses the connection | The proxy is not running, or the address is wrong |

Then open a page on the rule's host:

- In the developer tools, the response has a `credshim-request-id` header, and the certificate is issued by `credshim development CA`. Without them, the request did not go through the proxy, or no rule names the host.
- The request is `inject` in the audit log (`credshim dashboard`, or `credshim-svc tail`) when the rule put the real value in. `pass` means that it went through the proxy unchanged.

### Signing in with a form

A password typed into a sign-in form travels in the request body, where the locations above do not look. A rule with `inject.form` or `inject.json` replaces a dummy there, in one field of one sign-in endpoint, so an agent can sign in to a site from a browser or with `curl` without knowing the password.

```toml
[[rule]]
name = "staging-login"
host = "staging.example.com"
secret = "staging-login"                                        # the password
dummy = "credshim-staging-login-0123456789abcdef"
env = "STAGING_LOGIN_PASSWORD"                                  # so the agent finds the dummy in keys.env
inject = { form = "user[password]", path = "/users/sign_in" }   # the field and the exact path the form is sent to
```

For a sign-in that sends JSON, name the field with a JSON pointer: `inject = { json = "/user/password", path = "/api/sign_in" }`.

- The agent types the dummy into the password field, or sends it in that field, and fills in the rest of the form as usual. A browser needs the proxy and the CA ([Using it from a browser](#using-it-from-a-browser)).
- The proxy reads the body only of a `POST` to exactly `path` at the rule's destination, with `Content-Type` `application/x-www-form-urlencoded` for `form` or `application/json` for `json`, without `Content-Encoding`. It reads at most 64 KiB: a larger body gets 413, and nothing is sent upstream. Every other request streams through unread, so uploads to the same host are not affected.
- The dummy must be the whole value of the field, the field must appear once, and the dummy must appear nowhere else in the body. Otherwise the response is 403 and nothing is sent upstream. Without this, a site that fills in the form again after a failed sign-in could show the password in, for example, the e-mail field.
- The real value is encoded for the body: percent-encoded in a form, escaped in JSON. The rest of the body is sent as it was.
- A request that asks for another method (`X-HTTP-Method-Override` and the like, or `_method` in the query or the form) gets 403. `allow_methods`, `allow_paths`, `limits`, `off_by_default` and the switches apply as in other rules.
- `form` and `json` cannot be combined with each other, with `header`, `basic` or `query`, or with `without_dummy`. The dummy in a header or the query of a request to the host is not replaced.
- Sign-ins that need more than a password (a one-time code, a passkey, signing in with another site) do not go through this, and neither does a `multipart/form-data` form.
- `config check` lists the field and the path under the rule.

What it trades: once signed in, the agent holds the session the site gives back and can do whatever the account can, as with any rule's real permissions. If the site lets a signed-in session change the password without asking for the current one, the agent can set a password of its own. Use an account made for this, with as few permissions as the task needs ([Threat model](threat-model.md)).

## Applying changes

After you change rules or secrets, run `sudo $bin service reload` in the admin session. The process keeps running.

- Requests in progress (including streaming responses and WebSockets) run to the end on the configuration from before the reload. The next request uses the new configuration. This includes the next request on a connection that stays open.
- Limit counters carry over.
- `service reload` first checks that the service user can read the configuration and every secret it names, SSH keys and OAuth client secrets included (`run --check`). If it cannot, the reload fails and changes nothing. If the proxy fails to reload, it also keeps running on its current configuration. The result goes to the service log (`/var/lib/credshim/credshim.log` on macOS, `journalctl -u credshim` on Linux).
- An open connection to a host that had no rule is relayed without looking inside, so a rule added for that host does not apply until the client reconnects.

The table shows which settings apply on reload and which need a restart. If you change a setting that needs a restart and then reload, the log shows a warning.

| Applies immediately | Needs a restart (`sudo $bin service install`; connections in progress are closed) |
| --- | --- |
| `[[rule]]`, `[scrub]`, AWS (`[aws]`, `[[aws_key]]`, `[[aws_sso_session]]`, `[[aws_sso_role]]`, `[[aws_assume_role]]`), 1Password items (`[[op_item]]`) | `[listen]`, `[ca]`, `[secrets]`, `[audit]`, `[status]`, `[view]`, `[ntfy]`, SSH (`[ssh]`, `[[ssh_key]]`), OAuth (`[[oauth]]`, `[vault]`, `[limits]`) |

## Adding a preset yourself

The developer user can add a rule from one of the HTTP presets (`openai`, `anthropic`, `gemini`, `github`) with a new key, without the admin and without a reload:

```sh
credshim add openai                                  # type a key you just created at the provider
credshim add openai --from-env-file .env             # or take the key a project's .env holds now
credshim add github --name github-work               # a second key for the same service
```

- `add` hands the key to the running proxy through the view socket. The proxy writes the preset's rule to the config as it is, stores the key, and loads the rule at once. `add` prints the dummy (`OPENAI_API_KEY='sk-credshim-openai-…'`), and `credshim env --keys` prints them all. `/etc/credshim/keys.env` and `policy.txt` catch up at the next `service reload`.
- It only adds. The rule name and the secret name must be new: a name the config uses, a secret that is stored, or a name that starts with `credshim-` (kept for CredShim's own secrets) is refused. So the developer user cannot replace a key the admin stored or change where a key goes, and the destination comes from the preset built into the binary, not from whoever runs `add`. Replacing a key and every other rule stay with the admin: [propose](#proposing-a-change) them.
- With `--from-env-file`, the key comes from a file that the developer user, and so its agents, could read before. The proxy takes it but marks the rule: `config policy`, `policy.txt` and the dashboard show it with `!!` until the admin stores a new key with `credshim-svc secret set <name>`. The line in the file gets the dummy in place of the key (`--var` names another variable). If the file sets the variable on more than one line, `add` names the lines and changes nothing; leave only the line with the key in use. Create a new key at the provider and revoke the old one when you can ([Replace existing credentials](install.md#6-replace-existing-credentials)).
- Without `--from-env-file`, a person types or pastes the key at a terminal, which shows a `*` for each character; `add` refuses a pipe.
- The rule gets the preset's environment variable unless another rule has it, and the preset's base URL prefix unless another rule has it (then `/<name>`).
- Each addition is in the audit log with the rule, the preset, whether the key came from a file, and the uid that added it, and the config gets a comment that says the same.
- `[view] developer_adds = false` turns this off; `add` then names `propose` instead. The `command` secret store is read-only, so `add` cannot store a key in it.
- In the trial setup, `add` needs `[view] socket` in the config ([Dashboard](dashboard.md#the-view-socket)).

## Proposing a change

Any other change to the rules goes to the admin as a proposal. The developer user and its agents write a draft with only the sections to add or replace, and hand it to the running proxy:

```sh
credshim config check draft.toml                     # anyone: the table of destinations and every problem
credshim propose draft.toml --note "the app lists models"
```

- A proposal may hold `[[rule]]`, `[[oauth]]`, `[[ssh_key]]`, `[[aws_key]]`, `[[aws_sso_session]]`, `[[aws_sso_role]]`, `[[aws_assume_role]]` and `[[op_item]]` ([1Password items](onepassword.md)). An entry with the name of one the config has replaces it whole, and any other entry is added. Other sections, such as `[secrets]` or `[view]`, are for the admin to edit in the config itself. Removing a rule is not a proposal: the admin edits the config.
- The proxy checks the proposal against the whole config and refuses one that would not load, with every problem and its docs. It keeps a copy where the developer user cannot write, so changing the draft afterwards changes nothing: what the admin reviews is what was proposed.
- `propose` prints the table of destinations, names the entries it replaces, and ends with the one command for the admin. The dashboard lists the waiting proposals on its Proposals tab. At most 20 wait at a time, each at most 32 KiB.
- Each proposal is in the audit log with its id, the rules it names and the uid that proposed it.

## Reviewing a proposal

The admin applies a proposal with one command, in the admin session:

```sh
sudo $bin review                                     # list the waiting proposals
sudo $bin review 1a2b3c4d                            # show one, confirm, apply and reload
sudo $bin review 1a2b3c4d --reject                   # drop one
```

- `review <id>` prints the table of destinations for the proxy's copy, and what each entry it replaces is now, then asks for confirmation. Check every destination marked `!!` with the service first.
- It then asks for each secret the proposal names that is not stored yet (typed at the terminal, which shows a `*` for each character, as with `secret set`), generates each SSH key it names that does not exist yet (printing the public key), writes the config, and runs `service reload`. If the reload's check fails, it puts the old config back and the proposal keeps waiting. It ends with the `aws sso login` command for each new AWS SSO session.
- Sections that need a restart, such as OAuth and SSH, still need `sudo $bin service install` afterwards ([Applying changes](#applying-changes)); `review` names them at the end.
- `review` runs as root and does not write through a symbolic link. If `config.toml` is one, replace it with the file it points to.
- Applying and rejecting are in the audit log, by `admin`.
- In the trial setup, run `credshim review` as yourself; it ends with the reload command instead of running it.

## Switches

Every rule can be turned off or on for a while without editing the configuration or reloading. This covers `[[rule]]`, `[[oauth]]`, `[[ssh_key]]`, `[[aws_key]]`, `[[aws_sso_role]]`, `[[aws_assume_role]]`, and `[[op_item]]`; the switch has the name of the rule. An `[[aws_assume_role]]` has no `off_by_default` and is on until someone turns it off. A rule with `off_by_default = true` is off until the admin turns it on, for a key that should be used only when a person decides, such as a production key or an administrator role. Any other rule is on until someone turns it off.

```sh
# admin session: turn on a rule that is off by default (at most 24h)
credshim-svc enable stripe-live --for 30m --reason "refund for ticket 123"

# anyone, including an agent: turn a rule off (at most 30d), or end an enable early
credshim disable openai --for 2h
credshim disable stripe-live

# anyone: what is on and off, and until when
credshim switches
```

- Only the admin can give access: `enable` talks to the proxy through the status socket, which only the service user can open. `disable` and `switches` work for the developer user and agents too, through the proxy (they need the variables from `/etc/credshim/env`), and can only take access away. A `disable` from them does not shorten an earlier `disable` of the same rule; only the admin can end or shorten it. `enable` needs `[status] socket`, which the configuration that `service install` writes has.
- A request with the dummy of a rule that is off gets a 403 with `credshim-error: off` and the `enable` command to hand to a person ([`off`](troubleshooting.md#off)). Nothing is sent upstream. The SSH agent refuses to sign, and an OAuth provider that is off also refuses its token and revoke endpoints.
- When the time runs out, the rule goes back to its default on the next request. The switches are saved in `switches.json` (`/var/lib/credshim/switches.json` in the recommended setup, `~/.config/credshim/switches.json` in the trial setup, also when `--config` names a file elsewhere) and stay across reloads and restarts; a restart does not end them early or extend them.
- A `--for` is needed whenever the change moves a rule away from its default. Moving it back (`disable` of a rule that is off by default, `enable` of a rule that is on by default) needs none.
- Turning a switch on or off is written to the audit log with the rule, the new state, the time it ends, who did it (`admin` or `anyone`), and the reason.
- A `[[rule]]`, an `[[ssh_key]]`, and an AWS rule can share a name; they then share one switch and must agree on `off_by_default`.
- `credshim config check` marks each rule that is off by default, and marks `!!` an AWS rule that takes over another's dummy.
- In the trial setup the developer user runs the proxy, so an agent can run `enable` too; switches limit what happens by accident there, not what an agent can do on purpose ([Threat model](threat-model.md#switches)).
- For AWS, a role that is off by default can take over another rule's dummy while it is on, so that clients use the stronger role without changing profiles ([AWS](aws.md#switching-to-a-stronger-role-for-a-while)).

## Checking a draft

`credshim config check <file>` checks a config file without reading the secret store, the CA, or file permissions. Anyone can run it on a draft, including the developer user and a coding agent, which cannot read the real config. A draft can hold only the sections to add, such as the output of `credshim preset`.

```sh
credshim preset openai > draft.toml
credshim config check draft.toml
```

- It lists every problem it finds at once, each with the `credshim docs` section to read. An error in the config, from any command, points to the section for the part of the file it is in.
- When the draft is valid, it prints where it lets each real key go: for each rule, the secret, the destination, and the allowed methods, paths, and limits. An OAuth provider lists its token endpoint, its revoke endpoint, and each resource host, with what each receives. A destination that does not come from a preset is marked `!!`, and so is an AWS key or role that may call `execute-api`, whose endpoints any AWS account can run, or that lists `eks_clusters`, whose tokens work without the proxy, or that can call operations whose responses carry secret values (`secretsmanager:GetSecretValue`, `ssm:GetParameter`, `ssm:StartSession`, `kms:Decrypt`, `ecr:GetAuthorizationToken`, and others; a rule without `operations` can call all of those of its services); confirm them with the service before applying.
- Review the table that your own run prints, on a copy of the draft that its author cannot change, and apply that copy. A table relayed in a message, or a check of a file the author can still edit, does not show what will be applied. `credshim propose` makes that copy in the proxy, and `review` prints the table for it. Control characters in the output are printed escaped, so a draft cannot redraw the table.
- It then names `credshim propose` for the draft, and the steps that apply it by hand: the secrets to store, the AWS SSO sessions to log in to, and the reload command. Run them in the admin session. A person types `secret set` and `aws sso login` at a terminal.
- It cannot see clashes with what is already in the config, such as a rule name used twice. `propose` checks the draft against the whole config, and `service reload` checks the whole config before it applies anything and keeps the running config if the check fails.

## Reading the rules

The rules are not secret: they name secrets but hold no secret or dummy value. The developer user and its agents can read them to tell whether a refusal comes from CredShim or from the service, and to work out what a rule would have to allow.

- In the recommended setup, `service install` and `service reload` write `/etc/credshim/policy.txt`, which only the developer user can read. It is the table that `config check` prints, for the config that the reload applies. If the proxy refuses that config at reload (`journalctl -u credshim`, or `/var/lib/credshim/credshim.log` on macOS), it keeps running the previous one, and the file is ahead of it until the next successful reload.
- In the trial setup, run `credshim config policy ~/.config/credshim/config.toml`.
- `credshim config policy <file>` prints the same table for any config file, without the steps that `config check` adds.

A refusal names the rule and what the request sent: for an AWS request, the service, region, and operation as an `operations` entry (`<service>:<operation>`). Compare them with the rule in the file. If the rule allows the request, the refusal came from the service, for example IAM. Otherwise, propose the change (`credshim propose`) for the person who runs CredShim to review. Reading the rules does not let anyone change them.

## Base URL mode

A mode for clients that cannot use the proxy environment variables or a custom CA. It is a reverse proxy that forwards `http://127.0.0.1:8788/openai/...` to `https://api.openai.com/...` by a fixed mapping. Rules (destination, allowlists, limits, scrub) still apply. The development CA is not needed.

```toml
[listen]
addr = "127.0.0.1:8787"
base_url_addr = "127.0.0.1:8788"
```

After you change `[listen]`, restart with `sudo $bin service install`. Preset rules include `base_url_prefix` (`/openai` for `openai`).

```sh
OPENAI_BASE_URL=http://127.0.0.1:8788/openai/v1 OPENAI_API_KEY=sk-credshim-openai-... python app.py
```

`/etc/credshim/keys.env` lists the available base URLs as comments, such as `# base URL for openai: http://127.0.0.1:8788/openai`.

- The proxy rejects paths that are not in the mapping, paths that contain `..` or an encoded separator such as `%2f`, and a Host that names anything other than loopback.
- A request that contains no dummy is forwarded upstream as is (the real value is not used).

## OAuth

For OAuth, the app also sees only dummies for the client secret and for the access tokens and refresh tokens that are issued.

- The app calls the token endpoint with the dummy client secret. The proxy replaces it with the real one and sends the request.
- The proxy replaces the access token and the refresh token in the token endpoint response with dummies and returns them to the app. The real tokens are kept in an encrypted vault (`[vault]`).
- When the app calls an API in `resource_hosts` with the dummy access token in the `Authorization` header, the proxy replaces it with the real one. The same applies to refresh and revoke requests.

```toml
[[oauth]]
name = "example"
token_endpoint = "https://oauth.example.com/token"
revoke_endpoint = "https://oauth.example.com/revoke"    # optional
client_id = "your-client-id"
client_secret = { secret = "example-client", dummy = "credshim-example-client-0123456789abcdef" }
client_auth = "client_secret_post"                      # "client_secret_basic" to send it with Basic authentication
resource_hosts = ["api.example.com"]                    # API hosts where the access token is replaced

[limits]
max_token_body_bytes = 65536                            # optional. Limit on the body read at the token endpoint (default 64KiB)
```

Register the real client secret with `credshim-svc secret set example-client`. The vault encryption key is created in the secret store on the first start. After you change the OAuth settings, restart with `sudo $bin service install`.

## Secret stores

`[secrets]` selects where the real values are kept.

| `backend` | Storage | Default in |
| --- | --- | --- |
| `age-file` | A file encrypted with age (`path`). The key defaults to `.key` in the same location | Recommended setup (`/var/lib/credshim/secrets.age`), trial setup on Linux |
| `keychain` | The macOS keychain (service name `credshim` by default) | Trial setup on macOS |
| `command` | Standard output of an external command (`command = ["...", "{name}"]`, where `{name}` is the secret name). Read-only. Register secrets with the external tool | |

`credshim-svc secret list` shows the names of the registered secrets and when they were updated (not the values). No command prints a stored secret; only the 1Password items registered to be read are handed out, with a record ([1Password items](onepassword.md)).

## Audit log and status

The configuration that `service install` writes includes the audit log `/var/lib/credshim/audit.jsonl` and the status socket `/var/lib/credshim/status.sock`.

```toml
[audit]
path = "/var/lib/credshim/audit.jsonl"

[status]
socket = "/var/lib/credshim/status.sock"
```

- `credshim-svc tail` shows the audit log live. You can see where the agent is calling now and what was denied.
- `credshim-svc tail --id <id>` prints the whole entry of one request. A response that CredShim refused gives its id and this command (see [Refused requests](troubleshooting.md#refused-requests)).
- `credshim-svc status` shows the counters for each rule.

Neither shows secret or dummy values. The files stay where only the service user can read them. The developer user and its agents may see the audit log, the counters, and the rules too, through the view socket: `credshim dashboard` shows them in a browser ([Dashboard](dashboard.md)).

```text
2026-09-30T03:31:37.5Z inject      200 POST https://api.openai.com:443/v1/chat/completions [openai] via connect id=8d41c07a2b9e
2026-09-30T03:31:40.1Z deny        403 POST https://attacker.example:443/collect [openai] via connect id=3f9c2a7b1e04
```
