---
icon: lucide/rocket
---

# Getting Started

Set up a personal key, encrypt an API token and a config file, then review a change in Git. Use sample values while you try it out.

## Install agesecrets

- **PyPI:** `uv tool install agesecrets` (requires `age` ≥ 1.3 and Git).
- **Nix:** Try `nix run github:basnijholt/agesecrets -- --help`, or install with `nix profile install github:basnijholt/agesecrets`. The Nix package supplies `age` and a Git fallback.
- **Local checkout:** Run `scripts/agesecrets` (requires `uv`, `age` ≥ 1.3, and Git).

If using `nix run`, replace `agesecrets` in each command with `nix run github:basnijholt/agesecrets --`.

## Create a personal key

Start at the root of a new, trusted Git repository. Choose a strong passphrase and enter it twice when prompted. The `--no-op` flag skips 1Password for that command.

```sh
agesecrets init --no-op
```

This creates a public recipient in `recipients/personal.txt`, saves a passphrase-encrypted key backup in `keys/personal-pq.key.age` and sets up `.gitattributes` for decrypted diffs.

## Choose who can decrypt each file

Create `secrets.toml` at the repository root. These rules give your new key access to both files without Nix:

```toml
[files."secrets/app/token.age"]
recipients = [{ file = "recipients/personal.txt" }]

[files."secrets/app/config.age"]
recipients = [{ file = "recipients/personal.txt" }]
```

If you use agenix, put the equivalent rules in `secrets.nix` instead:

```nix
{
  "secrets/app/token.age".publicKeys = [ (builtins.readFile ./recipients/personal.txt) ];
  "secrets/app/config.age".publicKeys = [ (builtins.readFile ./recipients/personal.txt) ];
}
```

## Encrypt both files

Run `doctor` to check your tools, rules, recipients and Git settings. You can start without the optional lockfile or 1Password.

Use the short names from your rules when editing. For example, `app/token` means `secrets/app/token.age`.

```sh
agesecrets doctor
agesecrets edit --no-op app/token app/config
```

Enter your passphrase once. Type some sample text in each file, then save and close it.

Run `check` to authenticate both files without printing their contents. This is a separate command, so it asks for your passphrase again:

```sh
agesecrets check --no-op
```

## Review a change

Git needs to track the encrypted files before it can show a diff. Stage them, then change one or both in your editor:

```sh
git add secrets/app/token.age secrets/app/config.age
agesecrets edit --no-op app/token app/config
```

After you close the editor, agesecrets shows the changes against the staged versions in plain text in your terminal. Use `--no-diff` to skip this step.

Stage the encrypted files again to include your latest changes. Commit them along with the rules, public recipient and `.gitattributes`. **Never commit plaintext secrets or private keys.**

See [Commands](commands.md) for other workflows, [Configuration](configuration.md) for rules discovery and drift checks, and [Security](security.md) for handling decrypted data.
