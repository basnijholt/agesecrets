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
| `decrypt NAME --stdout` or `decrypt NAME -o FILE` | 1 | Explicitly release plaintext. File output must be new, is owner-only, and cannot target a managed ciphertext. |
| `diff [GIT_ARGS...]` / `git [GIT_ARGS...]` | 0–1 | Decrypted textconv only for `diff` or `git diff/log/show/blame/grep`. Decrypted diffs reject `--output`. Other Git commands, including `commit -v`, do not unlock. No textconv cache. |
| `status` / `list` | 0 | Inspect public shape and optional lockfile drift. |
| `check` / `verify` | 1 | Inspect and authenticate all existing rule files without printing plaintext. |
| `doctor` | 0 | Diagnose dependencies, Git config, rules, recipients, and ciphertext headers. Warns when no lockfile is present at the repository root. |
| `exec -- CMD [ARGS...]` / `shell` | 1 | Reuse an unlocked identity in a command tree or an interactive shell. |

Use `agesecrets COMMAND --help` for examples and flags. `init`, `edit`, `set`, `rekey`, and `install` support `--dry-run`. Targets accept exact rule paths, the `secrets/NAME.age` shortcut, or a unique suffix. Rule paths are relative to the rules file.

## Install secrets on one host

This feature is available on `main`, not yet in the PyPI release. Use the [local checkout or Nix instructions](getting-started.md#install-agesecrets).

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
