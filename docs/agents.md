# Coding agents

This page is for a coding agent that runs behind CredShim, and for the person who sets it up. It covers what the agent holds, how to tell what happened when a request fails, how to propose a change to the configuration, and a short note to put in the agent's instructions.

## What the agent holds

The API keys, AWS access keys, and SSH agent that the agent sees are CredShim's. The keys are dummies; most contain `credshim` (for example, `sk-credshim-openai-...`). CredShim swaps in the real key only for the destinations, paths, and operations that its rules allow. In the recommended setup, the real values are out of the agent's reach, so there is nothing to find by searching files or the environment.

Every CredShim failure says how to see more. A response that CredShim refused gives the reason and the commands to run, `credshim doctor` lists the docs for each failed check, and every CLI error and `--help` ends with a `credshim docs` command. `credshim docs` prints the docs of the installed version without network access or any config.

## When a request fails

Go down this list and stop at the first case that fits.

1. **The response has a `credshim-error` header, or the body starts with `credshim:`.** CredShim stopped the request and sent nothing upstream. AWS SDKs and the aws CLI show the same text as the message of a `CredShim...` error code.
   - The first line is the reason.
   - `docs:` is the command that explains this kind of refusal (`credshim docs troubleshooting#<kind>`).
   - `details:` is the command that prints the request's whole audit log entry. In the recommended setup it needs the admin (it starts with `sudo -u`), so pass that line to the person instead of running it.
   - For `off`, the rule is switched off. Do not look for another key; if the task needs it, give the person the `enable` command from the message and wait.
   - For `limited`, do not retry in a loop. For `deny` and `not_allowed`, do not work around it by calling another host or using another key; if the request should be allowed, ask the person to change the rule. The rules are in `/etc/credshim/policy.txt` (in the trial setup, `credshim config policy <config>`): compare the request with the rule the message names to see what the change would be.
2. **The API itself answered with an error (401, 403, 429, and so on), and the response has `credshim-request-id` but no `credshim-error`.** The request went through CredShim and the upstream refused it. Ask the person to look up the id with the `tail --id` command: `inject` means the real key was sent, so the problem is the key's permissions or the request itself; `pass` means CredShim found no dummy where the rule expects it (for example, the key went in a different header); for a rule that attaches without a dummy, it means the request already carried its own credential, the browser marked it as sent by a page on another site, or the rule is switched off.
3. **A 401 that says the key is invalid, and no `credshim-request-id`.** CredShim did not inspect the request. Either the tool bypassed the proxy (it ignores `HTTPS_PROXY`, or the environment variables are not loaded in this shell; run `credshim doctor`), or the host has no rule, so the dummy went through as is (ask the person to check the rule's `host` and `port`).
4. **A TLS certificate error for a host that has a rule.** The tool does not trust the development CA. Run `credshim doctor`; for Go tools on macOS, see `credshim docs troubleshooting#go-tools-on-macos`.
5. **SSH says `agent refused operation`.** The CredShim agent refused to sign for that host or user, or the key is switched off. `credshim switches` shows which rules are off; see `credshim docs ssh`.
6. **AWS says `AccessDenied` for a role that is meant to be weak.** The role works as configured. If the configuration has a stronger role that takes over this one ([AWS](aws.md#switching-to-a-stronger-role-for-a-while)), ask the person to turn it on for the task.

When you are done with a rule that the person turned on for you, turn it off with `credshim disable <rule>`.

## Changing the configuration

In the recommended setup the agent can read neither the config file nor the secrets, only the rules in `/etc/credshim/policy.txt`, and a real key must never pass through it. When a task needs a new rule, a wider allowlist, or another key, the agent prepares the change and a person applies it. Leave it to the person in the trial setup too, even though the agent could edit the config there.

1. Write the sections to add in a file of your own. `credshim preset <name>` prints a ready-made rule for common APIs; for others, see `credshim docs configuration#writing-rules`.
2. Run `credshim config check <file>` and fix every problem it lists. Each comes with the docs section to read.
3. Propose it: `credshim propose <file> --note "<why>"`. The proxy keeps a copy you cannot change and prints the one command for the person, `sudo ... review <id>`. Give the person that command; it shows them where each key goes, asks them for any new key, applies the change and reloads (`credshim docs configuration#proposing-a-change`).

Do not run `credshim add`, and do not pipe a value into `review`, `secret set` or `aws sso login` or fake a terminal for them: they take real keys from a person.

When a task needs a key that CredShim does not hold, do not read the real value from a password manager (`op read`, `op item get --reveal` and the like) or anywhere else. Ask the person to register a key with CredShim instead: for an API with a preset (`credshim preset` lists them), hand them `credshim add <preset>`; for any other, propose a rule as above. Then use its dummy.

When a task needs the value itself and no request could carry a dummy for it, such as a private key to put into a CI setting, read it with `credshim op read`, which records the read. If the item is not registered, propose an `[[op_item]]` and give the person the commands `propose` and `review` print. Do not read more fields than the task needs, and do not print the value or write it anywhere else (`credshim docs onepassword`).

To sign in to a site that has a sign-in rule, type the rule's dummy into the field the rule names, or send it in that field. The rule in `/etc/credshim/policy.txt` shows the field and the path (`credshim docs configuration#signing-in-with-a-form`).

When an AWS request fails with `CredShimSsoLoginRequired` and the message names `credshim aws sso request`, run `credshim aws sso request <session> --wait` and tell the person to allow the login on their phone from the ntfy notification. Never send them a login link yourself, and do not start a login any other way (`credshim docs aws#letting-agents-ask-for-a-login`).

## A note for the agent's instructions

Put this in the project's `AGENTS.md` or `CLAUDE.md` (or the agent's own instructions).

```markdown
## Credentials (CredShim)

API keys in this environment are CredShim dummies. CredShim swaps in the real key only for
the destinations its rules allow; do not look for real keys or work around a refusal.

- A response with a `credshim-error` header or a body starting with `credshim:` was refused
  by CredShim. Read its first line, run its `docs:` command, and do not retry a `limited`
  refusal in a loop. If its `details:` command starts with `sudo`, ask me to run it.
- A rule that is switched off (`off`) needs me: give me its `enable` command. When the task
  is done, turn it back off with `credshim disable <rule>`.
- When a tool cannot connect or gets a certificate error, run `credshim doctor`.
- CredShim's rules are in /etc/credshim/policy.txt. To change them, write a draft, check it
  with `credshim config check <file>`, propose it with `credshim propose <file>`, and give me
  the `review` command it prints.
- Do not read real keys from a password manager (`op read`, `op item get --reveal`) or anywhere
  else. When a task needs a key CredShim does not hold, ask me to register one: give me
  `credshim add <preset>` for a preset, or propose a rule. Only when the task needs the value
  itself, read a registered item with `credshim op read` (`credshim docs onepassword`).
- To sign in to a site with a sign-in rule, put the rule's dummy in the field policy.txt names.
- `credshim docs` prints the CredShim docs for this version.
```
