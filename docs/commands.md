---
icon: lucide/terminal
---

# Commands

| Command | Unlocks | Use it to |
|---|---:|---|
| `init [EXISTING_KEY]` | 0 | Generate or import a PQ key; create the backup with two passphrase prompts. Add `--no-op` to skip 1Password. |
| `set NAME --stdin` | 0 | Encrypt bytes using only public keys. Also supports files and batches. |
| `edit NAME [NAME ...]` | 1 | Edit files with `$VISUAL` / `$EDITOR`. `vi`, Vim, and Neovim start without user config or persistent history; other editors get a warning. `--no-diff` suppresses the final decrypted diff. |
| `rekey [NAME ...]` | 1 | Rotate existing ciphertexts to their current rules and report recipient changes per file. `--stale-only` limits writes to detected drift and warns about skipped unverified ciphertexts. |
| `install` | 0 personal | Install only opted-in TOML secrets for one host as persistent plaintext under your home directory. |
| `capture [PATH ...]` | 0–1 | Encrypt changes from installed files back into the repository. Even `--dry-run` unlocks for comparison. |
| `decrypt NAME --stdout` or `decrypt NAME -o FILE` | 1 | Explicitly release plaintext. File output must be new, is owner-only, and cannot target a managed ciphertext. |
| `diff [GIT_ARGS...]` / `git [GIT_ARGS...]` | 0–1 | Decrypted textconv only for `diff` or `git diff/log/show/blame/grep`. Decrypted diffs reject `--output`. Other Git commands, including `commit -v`, do not unlock. No textconv cache. |
| `status` / `list` | 0 | Inspect public shape and optional lockfile drift. |
| `check` / `verify` | 1 | Inspect and authenticate all existing rule files without printing plaintext. |
| `doctor` | 0 | Diagnose dependencies, Git config, rules, recipients, and ciphertext headers. Warns when no lockfile is present at the repository root. |
| `exec -- CMD [ARGS...]` / `shell` | 1 | Reuse an unlocked identity in a command tree or an interactive shell. |

Use `agesecrets COMMAND --help` for examples and flags. `init`, `edit`, `set`, `rekey`, `install`, and `capture` support `--dry-run`. `NAME` accepts an exact rule path, the `secrets/NAME.age` shortcut, or a unique suffix. Rule paths are relative to the rules file. `capture` takes local paths instead.

## Install secrets on one host

[Install agesecrets](getting-started.md#install-agesecrets) 0.3.0 or later wherever you manage or install these secrets.

In `secrets.toml`, add a host recipient and opt in **per file** with `path`. Re-encrypt existing secrets with `rekey` after changing recipients. Nothing is installed automatically.

```toml
[groups]
laptop = [{ file = "recipients/laptop.txt" }]

[files."secrets/app/token.age"]
recipients = ["laptop", { file = "recipients/personal.txt" }]
path = ".config/app/token"

[files."secrets/app/state.age"]
recipients = ["laptop"]
path = ".config/app/state"
preserve = true
```

Run as the destination user, **never as root**. Installation ignores personal identities, backups and 1Password.

`--identity` takes one owner-only plaintext host key. Use its real path, without symlinks in any component. Preview the installation first:

```sh
agesecrets install --identity /path/to/host.key --dry-run
```

**Review all paths in a trusted checkout** before installing. Ordinary files are replaced, plaintext persists, and removing a rule never deletes installed files.

```sh
agesecrets install --identity /path/to/host.key --no-input --json
```

Without `--identity`, selection uses the regular file `/etc/age/host-pq.pub` (not a symlink) and decryption uses `/etc/age/host-pq.key`. Only explicit `--sudo` can elevate age for that fixed system key; never combine it with `--identity`.

`path` is relative to home, not the checkout.

- `mode` defaults to `"0400"`; `"0500"` and `"0600"` are also allowed.
- `preserve = true` seeds a file only when absent and enforces `0600` without replacing existing contents. It cannot be combined with `public_key`.
- An optional `public_key = "public/ssh/app.pub"` copies that public file to `path` plus `.pub` with mode `0644`.

## Capture local edits

`capture` is available on `main`, not in PyPI 0.3.0. It compares local bytes with the authenticated, decrypted repository copy. **It can't tell which side changed.** Pulling newer ciphertext and then capturing a stale local file can undo someone else's edit.

Pull **before** you start editing. Review the TOML rules, paths and recipients, then make sure your installed files are current. Never run `install` over unsaved local edits. If both sides changed, reconcile them privately before proceeding.

Only TOML rules with a `path` and this host's public recipient qualify. The default is `/etc/age/host-pq.pub`. For the laptop above, use `--host-recipient` with its verified public key. Comparison uses one personal unlock per command, even in a dry run. `--identity FILE` supplies the decryption key, not the host selector. There is no `--sudo`.

Relative `PATH` arguments always start at your current working directory. A relative `--host-recipient FILE` starts at `--repo` (or `AGESECRETS_REPO`), defaulting to your current working directory.

Suppose you replaced the laptop token. Before capture, verify that everyone on the rule should receive it. Prefer an explicit path:

```sh
agesecrets capture --host-recipient recipients/laptop.txt --dry-run ~/.config/app/token
agesecrets capture --host-recipient recipients/laptop.txt ~/.config/app/token
```

Capture encrypts only changed files to their current rule recipients. It leaves home files untouched and never stages, commits or pushes. Review the **plaintext diff in a private terminal**. Stage only the intended ciphertext and any corresponding `agesecrets.lock.json` update:

```sh
agesecrets diff -- secrets/app/token.age
git add -- secrets/app/token.age
agesecrets diff --cached
```

If the staged changes look right, run `git commit`.

Pass one or more installed paths, for example `agesecrets capture ~/.ssh/config` if mapped. With no paths, `agesecrets capture` encrypts all eligible changes, skipping missing local files and `preserve = true` seeds. Naming either explicitly is an error. Capture ignores public companions. Add `--json` for structured results. Neither output format includes plaintext or plaintext hashes.

## Automation

```sh
agesecrets --no-input set app/token --from-file /path/to/input --json
agesecrets --no-input set --entry app/token=/path/to/input --entry app/config=/path/to/config
agesecrets --no-input set --batch-json - --json < batch.json
agesecrets check --no-input --identity /path/to/test.key --json
```

`--batch-json -` accepts `[ {"name": "app/token", "text": "..."} ]` on stdin. Use `--stdin` or `--from-file` for raw bytes. Never put plaintext directly in command arguments. `--no-input` disables 1Password and passphrase prompts; a verified plaintext identity is required for reads. `set` never needs one. Batch validation and encryption finish before any ciphertext is replaced.

Structured commands emit one versioned JSON envelope on stdout. Exit codes: **0** success, **1** runtime, **2** usage/config, **3** check failure, **4** authentication, **5** missing dependency, **130** interrupted. `exec` and `shell` return the child status or **125** if setup fails. Streaming commands (`decrypt`, `diff`, `git`, `exec`, `shell`) do not support JSON.

For the full set of flags and examples, see the [CLI Reference](cli-reference.md).
