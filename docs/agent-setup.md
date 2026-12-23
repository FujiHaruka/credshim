# Setting up with a coding agent

A coding agent can do most of the work of setting up CredShim: it finds which APIs and credentials your projects use, writes the configuration, checks it, and verifies the result. You keep the parts the agent must not do: anything that needs admin rights, typing the real keys, and checking where each key is allowed to go.

## For the person

Give the agent this one line, in the developer user's session where it normally works:

```text
Set up CredShim on this machine by following https://fujiharuka.github.io/credshim/en/agent-setup.md
```

The agent asks you one combined question. If CredShim is not installed yet, it first hands you the install commands and waits. Then it hands you a short list of commands to run in the admin session (see [Two sessions](install.md#two-sessions)). Before you run them:

- Check the draft yourself. The agent proposes it to the proxy, which keeps a copy the agent cannot change, and the command it hands you, `review`, prints that copy's "Where it lets each real key go" table in your terminal. Read that table, not a table in the agent's message. A line marked `!!` names a destination that does not come from a preset. Confirm with the service's own documentation that the host, or the SSH host keys, really belong to it. A wrong host here sends a real key to that host. A `!!` on an AWS rule's line marks something else to confirm, such as operations whose responses carry secret values: allow those only if the task needs the value itself. Answer `y` only after that.
- Create new keys with each service for the keys `review` asks for. Keys that were on this machine before should be treated as already read by an agent (see [Replace existing credentials](install.md#6-replace-existing-credentials)).

## For the agent

You are working as the developer user. Follow the steps in order. Show the person your findings and your plan, and do not skip the review in step 4.

### Rules

- Never read, print, copy, or ask for the value of a real key. When you look for credentials, collect names and file paths only.
- Do not run `sudo` or anything that needs admin rights. Give those commands to the person. The only exception is the `sudo -n true` check in step 1, which changes nothing.
- Do not register existing keys. The person creates new ones.
- Do not apply the configuration yourself, even where you could, as in the trial setup. Propose it; the person applies it after reviewing where each key goes. Do not run `credshim add`: it takes a real key.
- When a command fails, read the `docs:` line it prints and run that command.

### 1. Survey

Collect the following without changing anything:

- The OS and architecture (`uname -sm`), the developer user (`id -un`), and whether it can administer the machine: `id -Gn` lists `sudo`, `wheel`, or `admin`, or `sudo -n true` succeeds. In the recommended setup it must not; step 4 hands the fix to the person.
- Whether CredShim is installed: `/usr/local/libexec/credshim/credshim --version` on Linux, `/Library/CredShim/bin/credshim --version` on macOS.
- The APIs the projects (the repository you work in, and any the person names) call: SDKs in the dependency files (for example `openai`, `anthropic` or `@anthropic-ai/sdk`, `@google/genai`, `boto3` or `@aws-sdk/*`), base URLs in the code, and the paths the code calls.
- The names of credentials in use, without values. For example, `env | cut -d= -f1 | grep -E '_(KEY|TOKEN|SECRET|PASSWORD)$'`, and `grep -ohE '^[A-Za-z_]+_(KEY|TOKEN|SECRET|PASSWORD)=' .env*` in each project.
- AWS profile names (`grep '^\[' ~/.aws/config`) and whether they use SSO. EKS clusters the projects reach through `aws eks get-token` (a kubeconfig `exec`, or the `exec` block of a Terraform kubernetes, helm, or kubectl provider): their names, for the rule's `eks_clusters` ([Amazon EKS](aws.md#amazon-eks)). Roles the projects assume from those profiles (a Terraform AWS provider's `assume_role` block, `role_arn` in `~/.aws/config`, `--role-arn` of `aws eks get-token`): their ARNs and the profile they are assumed from, for an `[[aws_assume_role]]` each ([Assumed roles](aws.md#assumed-roles)). Whether the projects or the person use `aws ssm start-session` (port forwarding to a database, for example): a rule with `services` or `operations` then needs `ssmmessages` and `ssmmessages:OpenDataChannel` as well ([Session Manager](aws.md#session-manager-ssm)). Git remotes that use SSH (`git remote -v`). Whether `gh` is logged in: `grep -E '^[^ #]' ~/.config/gh/hosts.yml` lists the hosts (the file can hold a real token, so do not read the rest, and do not run `gh auth token`).
- Where the projects' scripts and docs call 1Password's `op` (`grep -rn "op read\|op item get\|op://"`), without running it. A value that authenticates requests to an API becomes a rule; one that the task needs itself becomes an `[[op_item]]` ([1Password items with a record](onepassword.md)).

To draft and check the configuration before CredShim is installed, download the release binary as in the [trial setup](../README.md#trial-setup), but keep it in a directory of your own (for example `~/.cache/credshim-setup`) instead of moving it onto `PATH`, and call it by that path. Use it only for `docs`, `preset`, and `config check`. If CredShim is already installed, use the installed binary.

### 2. Ask once

Summarize what you found in a table: each service, the preset or hand-written rule you propose, and the evidence (a dependency, a variable name, a remote). Then ask the person one question that covers everything:

- Which services to put behind CredShim, and which to leave out.
- For a service without a preset, its API host and the paths the projects need.
- The developer user's name, if it is not the account you run as.

The presets are `openai`, `anthropic`, `gemini`, `github` (the `gh` CLI), `github-ssh`, `aws`, and `aws-sso` (`credshim preset --help`).

### 3. Draft and check

Write the rules into a file of your own, for example `draft.toml`. Use `credshim preset <name>` for presets and write the others by hand (`credshim docs configuration#writing-rules`). Keep `allow_methods` and `allow_paths` to what the projects use. Then run:

```sh
credshim config check draft.toml
```

Fix every problem it lists until it reports a valid config.

### 4. Hand over

1. If the developer user can administer the machine, or CredShim is not installed, first give the person [step 1 of the installation](install.md#1-make-the-developer-user-a-non-admin) as needed and the install one-liner from [step 2](install.md#2-install-admin-session), with `--user` set to the developer user. Wait until they say it is installed.
2. Load the proxy's environment and propose the draft with the installed binary (`$bin` in [the install variables](install.md#set-the-variables)):

   ```sh
   . /etc/credshim/env
   $bin propose draft.toml --note "<one line: which projects need these rules>"
   ```

   The proxy checks it against its config and keeps its own copy, which you cannot change. Fix every problem it reports and propose again. It prints the proposal's id and the one command for the person, `sudo $bin review <id>`.
3. Give the person one message with:
   - That `review` command, to run in the admin session with [the install variables](install.md#set-the-variables) set.
   - A request to read the "Where it lets each real key go" table that `review` prints in their terminal, confirm every line marked `!!`, and only then answer `y`. It then asks them for each new key, generates SSH keys, applies the config and reloads.
   - The `aws sso login` commands, if the draft has AWS SSO sessions: `review` prints them at the end too. If the person would rather allow later logins on their phone when you ask for them, point them to `credshim docs aws#letting-agents-ask-for-a-login`.
   - The `op import` command, if the draft has 1Password items: `review` prints it at the end too. The person runs it in the admin session without `sudo`.

   Do not put the table in the message: the person reads the one `review` prints for the proxy's copy.

### 5. Verify

In the developer user's session:

```sh
. /etc/credshim/env
export PATH="/Library/CredShim/bin:$PATH"    # on Linux, /usr/local/libexec/credshim
credshim verify    # the developer user cannot reach the real keys, and the proxy refuses what it must
credshim doctor    # the tools in this shell go through the proxy and trust its CA
```

For each failure, run the `credshim docs` command it points to, and give the person any fix that needs admin rights.

### 6. Finish

- Give the projects the dummy keys: by default, copy the lines each project needs into its .env ([Giving the dummy keys to a project](install.md#giving-the-dummy-keys-to-a-project)).
- Add [the note for the agent's instructions](agents.md#a-note-for-the-agents-instructions) to the project's `AGENTS.md` or `CLAUDE.md`.
- Give the person the old credentials that `credshim doctor` still finds on the machine, so they can revoke them ([Replace existing credentials](install.md#6-replace-existing-credentials)).

You are done when `credshim verify` passes and the person has the list of what `credshim doctor` still reports.
