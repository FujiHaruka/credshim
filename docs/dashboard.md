# Dashboard

`credshim dashboard` opens a page in the browser that shows what the running proxy does: the requests it refused and why, the audit log, the rules, and the switches. The developer user runs it, in its own session, so the person working on a project can tell a refusal by CredShim from one by the service, and see what a rule would have to allow.

It changes nothing that only the admin may change. It can turn a rule off for a while, which anyone can already do with `credshim disable`. Turning a rule on, editing the config, and storing secrets stay in the admin's terminal.

## Opening it

In the developer session, with the variables from `/etc/credshim/env`:

```sh
. /etc/credshim/env
credshim dashboard
```

It listens on `127.0.0.1` at a free port, prints a link, and opens it in the browser. The link works once: opening it starts a session in that browser. For another browser or tab, press Enter in the terminal for a new link. Ctrl-C stops the dashboard.

- `--no-open` prints the link without opening a browser.
- `--port <port>` listens on that port instead of a free one.
- `--socket <path>` uses that view socket instead of `$CREDSHIM_VIEW_SOCKET`.

In the trial setup, where the proxy runs as your own user, add a [view socket](#the-view-socket) to the config, restart `credshim run`, and run `credshim dashboard`: it finds the socket in the config.

## What it shows

### Refusals

The requests CredShim refused, grouped by why: the rule, the decision, and for AWS the service, operation, and region. Pick one to see the reason CredShim gave, the last request, and its `credshim-request-id`s.

For a refusal a rule can fix, it shows the change. When an AWS rule refused an operation, service, or region, it shows the rule's `operations`, `services`, or `regions` line with the request's value added, ready to copy. Check first that the role or permission set allows it too: if the service would refuse it as well, the change does not help. The admin applies it: they edit the config, check it with `credshim config check`, and reload ([Applying changes](configuration.md#applying-changes)).

A request that failed but is not in the list was refused by the service, not by CredShim. For AWS, that is IAM or the SSO permission set.

### Activity

The audit log, newest first, following new entries. Filter by what happened (refused, used a key, passed) or by text. Pick an entry to see all its fields.

### Rules

The running proxy's rules, as `credshim config policy` prints them: where each real key may go, what each rule allows, whether its switch is on, and how many requests it has used, denied, or refused. Lines that `config check` marks with `!!` are marked ⚠. A reload of the proxy shows here too.

### Proposals

The changes the developer user or an agent proposed with `credshim propose` and that wait for the admin: who proposed each and when, its note, and where it lets each real key go, with ⚠ on the lines `config check` marks `!!` and the entries it replaces marked. Each shows the one command the admin runs, `sudo $bin review <id>`. The page cannot apply a proposal ([Proposing a change](configuration.md#proposing-a-change)).

### Switches

Each switch, whether it is on, its default, and until when. **Turn off** turns a rule off for a while, with a reason for the audit log, like `credshim disable`. For a rule that is off, it shows the command the admin runs to turn it on.

## The view socket

The dashboard reads from the proxy through the view socket. It answers only these requests: the counters, the switches, the rules, and the waiting proposals; entries of the audit log; turning a switch off; asking for an AWS SSO login, which `credshim aws sso request` uses ([Letting agents ask for a login](aws.md#letting-agents-ask-for-a-login)); reading the registered 1Password items, which `credshim op` uses and which is recorded ([1Password items with a record](onepassword.md)); and the changes that do no harm whoever makes them, which `credshim add`, `credshim propose` and `credshim env --keys` use ([Changes from the developer user](threat-model.md#changes-from-the-developer-user)). It has no request that turns a switch on or applies a proposal. The status socket, which only the service user can open, turns switches on, and `review` applies proposals.

The configuration that `service install` writes has it:

```toml
[view]
socket = "/var/lib/credshim-view/view.sock"
client_uids = [1000]
```

- `client_uids` lists the users, besides the service user and root, that may connect. `service install --user <development-user>` writes that user's uid. Without it, the socket is closed to everyone else (mode 0600). The proxy checks the peer's uid on each connection (`SO_PEERCRED` / `getpeereid`).
- `credshim env` exports the path as `CREDSHIM_VIEW_SOCKET`, so `/etc/credshim/env` carries it.
- `developer_adds = false` refuses `credshim add`, so only the admin adds rules ([Adding a preset yourself](configuration.md#adding-a-preset-yourself)). It is read at each `add`.
- `[view]` takes effect when the proxy restarts, not on a reload.

An install from before this section existed does not have it. `service install` and `service upgrade` print a note with the lines to add to `/var/lib/credshim/config.toml`. Add them, then restart the service with `sudo credshim service install`.

## Who can see it

Everything the dashboard shows, the developer user and its agents may read: the rules name secrets but hold no secret or dummy value, and the audit log records the requests they sent ([Threat model](threat-model.md)). So the dashboard has no login. It still keeps out other web pages and other accounts on the machine:

- It listens only on `127.0.0.1`, and answers only a request whose `Host` is `127.0.0.1` or `localhost` with its port, so a web page cannot reach it through a name of its own (DNS rebinding).
- The link carries a random token that works once. Opening it gives the browser a session cookie (`HttpOnly`, `SameSite=Strict`) and the token stops working. The page and its API answer only with that cookie.
- Turning a switch off needs the page's own `Origin` and a JSON body, so another site cannot do it from a form.
- The page loads no script, style, or font from anywhere else, and its Content Security Policy allows none.

## When it does not open

- **`no view socket`**: `CREDSHIM_VIEW_SOCKET` is not set and no config names one. Load `/etc/credshim/env`. If it has no `CREDSHIM_VIEW_SOCKET`, the config has no `[view]` section: see [The view socket](#the-view-socket).
- **`could not use the view socket`**: the proxy is not running, or it started before `[view]` was added (restart it), or your uid is not in `[view] client_uids`. The proxy's log says `view socket connection refused` for a uid it does not admit.
- **`This link was used already or is not valid`**: each link works once. Press Enter in the terminal running `credshim dashboard` for a new one.
- **`The proxy has no [audit] path`**: the dashboard shows the rules and switches, but there is no audit log to read. Add `[audit] path` ([Audit log and status](configuration.md#audit-log-and-status)).
