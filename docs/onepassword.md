# 1Password items with a record

Some tasks need a secret's value itself, not an API call made with it: a private key to put into a CI setting, a password for a tool that does not speak HTTP. CredShim can hold the values of 1Password items that the admin registered, hand them to the developer user and its agents through `credshim op`, and record every read where they cannot change or delete it.

**This is the one place where CredShim gives a real value to an agent.** Once a value is out, nothing limits what happens to it; the record says who took it and when. If the value only authenticates requests to an API, use a [rule](configuration.md#writing-rules) and its dummy instead, and register here only what is left.

## Reading an item

`credshim op` takes the common forms of 1Password's `op`, by name or by id:

```sh
credshim op item list
credshim op read "op://Example/Deploy key/password"
credshim op read --out-file deploy.pem "op://Example/Deploy key/private_key"
credshim op item get "Deploy key" --vault Example --fields username,password --reveal
credshim op item get "Deploy key" --format json --reveal
```

- Without `--reveal`, `item get` leaves out concealed values and notes. Every other field is printed, and recorded as a read.
- `--account` is accepted and not used, with a note on stderr.
- `--out-file` creates the file with mode 0600 (`--file-mode` changes it) and replaces one only with `--force`.
- Anything else, such as `item create`, `run`, `inject`, one-time passwords and `?attribute=` in a reference, is an error, never ignored. CredShim only reads; a person changes items in 1Password.

For scripts and habits that call `op`, put this file named `op` early in the developer user's `PATH`:

```sh
#!/bin/sh
exec /Library/CredShim/bin/credshim op "$@"
```

On Linux the binary is `/usr/local/libexec/credshim/credshim`.

When a read is refused, the message says which of these it is:

- **Not registered**: propose the item ([Registering an item](#registering-an-item)), or a rule if the value is for an API.
- **Not imported**: the person runs `credshim op import` ([Importing the values](#importing-the-values)).
- **Switched off** or **over its limit**: as for any rule ([Switches](configuration.md#switches)).
- **Could not be recorded**: the config has no `[audit]` path, or the log cannot be written. No value leaves without a record.

## Registering an item

An item is an `[[op_item]]` in the config. An agent can write it and propose it like a rule ([Proposing a change](configuration.md#proposing-a-change)):

```toml
[[op_item]]
name = "deploy-key"
item = "op://Example/Deploy key"
fields = ["username", "private_key"]
limits = { per_day = 20 }
off_by_default = true
```

- `name`: the name in the record, for the switch and the limits.
- `item`: `op://<vault>/<item>`, by name or id, without a field.
- `fields` (optional): the only fields to store and hand out, by label or id, or `<section>/<label>`. Without it, every field that has a value, except one-time passwords.
- `limits` (optional): `per_minute` and `per_day`, counted per read.
- `off_by_default` (optional): no read until the admin runs `credshim-svc enable deploy-key --for 30m`.

`review` and `config check` mark each item with `!!`, because its values go to the client. Confirm that a rule cannot do the job.

Items in a private vault are never handed out: a vault named `Private` or `Personal` is refused in the config, and at the import any vault that 1Password reports as personal. The exception is `Employee`, the vault a company account gives each member: the import asks about each item in it.

## Importing the values

The proxy does not talk to 1Password. A person copies the values into CredShim's secret store, in the admin session and **without** `sudo`, so that 1Password asks that person to unlock it:

```sh
/Library/CredShim/bin/credshim op import deploy-key
/Library/CredShim/bin/credshim op import --all
```

It runs 1Password's `op` as you, then `sudo` to store what it read as the service user. The values reach neither the screen nor a command line. The proxy uses them at once, without a reload.

- **Run it again after the item changes in 1Password.** Until then CredShim hands out the old value.
- It refuses an `op` that another user could have changed. `--op <file>` names another copy, and `--account` chooses the 1Password account.
- The secret store must be one CredShim can write to (`age-file` or `keychain`; [Secret stores](configuration.md#secret-stores)).
- `credshim-svc op remove <name>` deletes the stored values. Remove the `[[op_item]]` too, or the item stays registered without values.

As long as the developer user can still use the real `op`, for example through the 1Password app's command-line integration, an agent can read any item around this record. Import what the agents need first, then turn that integration off (1Password app, Settings, Developer) and sign `op` out in the developer user's session.

## The record

Each read is written to the [audit log](configuration.md#audit-log-and-status) and flushed to disk before the value leaves. `credshim-svc op log` shows them, `--item <name>` those of one item, and the developer user sees them in the [dashboard](dashboard.md):

```text
2026-09-30T03:31:37.5Z op_read     op://Example/Deploy key fields: private_key [deploy-key] by uid 501 in /Users/dev/src/app on /dev/ttys004 via op
2026-09-30T03:32:02.8Z deny        op://Example/Billing [] (not_registered) by uid 501 in /Users/dev/src/app via op
```

- The time, the item, the fields and the uid are what the proxy saw. The entry also has the process id.
- The directory and the terminal are what the client said about itself (`claimed_cwd`, `claimed_tty`). They help to find the session, but prove nothing.
- Refused reads, imports and removals are recorded too. Values never are.

The record is out of the agents' reach only in the recommended setup, with a developer user who is not an administrator ([Installing the recommended setup](install.md#1-make-the-developer-user-a-non-admin)). An administrator can become the service user and edit the log.
