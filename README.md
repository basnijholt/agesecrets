<p align="center">
  <img src="assets/logo.svg" width="88" height="88" alt="agesecrets logo">
</p>

<h1 align="center">agesecrets</h1>

<p align="center">
  Keep secrets encrypted in Git with <a href="https://age-encryption.org/">age</a>. Read the diff in plain text.
</p>

<p align="center">
  <a href="https://pypi.org/project/agesecrets/"><img src="https://img.shields.io/pypi/v/agesecrets" alt="PyPI version"></a>
  <a href="https://github.com/basnijholt/agesecrets/actions/workflows/ci.yml"><img src="https://github.com/basnijholt/agesecrets/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
</p>

<p align="center">
  <a href="https://basnijholt.github.io/agesecrets/">Docs</a> ·
  <a href="https://basnijholt.github.io/agesecrets/commands/">Commands</a> ·
  <a href="https://basnijholt.github.io/agesecrets/security/">Security</a>
</p>

## Edit two files together

Change the API token and endpoint in your editor. Unlock your personal key **once per command**, not once per file.

```sh
agesecrets edit token config
```

For tracked files, `edit` shows a decrypted diff like this:

```diff
-endpoint = "https://old.example"
+endpoint = "https://new.example"
```

Use `--no-diff` to skip the plaintext preview.

## Get started

You'll need Git, age 1.3 or newer (including `age-keygen`), and Python 3.11+. Install with [uv](https://docs.astral.sh/uv/):

```sh
uv tool install agesecrets
```

### Create a personal key

Start with sample data in a new, trusted Git repository.

```sh
git init app-secrets
cd app-secrets
agesecrets init --no-op
```

Choose a strong, unique passphrase and confirm it. `init` generates a post-quantum age key, encrypts a backup with your passphrase and sets up `.gitattributes` for Git diffs.

`--no-op` skips 1Password **for that command only**. Repeat it to keep using the passphrase. To store the key in 1Password too, sign in to its CLI and omit the flag from the start.

### Choose who can decrypt each file

Create `secrets.toml` at the repository root. Both files share the `app` group, initially just your public key. Recipients need post-quantum keys by default.

```toml
[groups]
app = [
  {file="recipients/personal.txt"},
]

[files."secrets/app/token.age"]
recipients = ["app"]

[files."secrets/app/config.age"]
recipients = ["app"]
```

### Write and check the secrets

`doctor` checks your tools, rules and Git settings. The lockfile and 1Password are optional.

```sh
agesecrets doctor
agesecrets edit --no-op \
  app/token app/config
agesecrets check --no-op
```

Enter a sample token in the first file and `endpoint = "https://old.example"` in the second. The shortcuts `token` and `config` work when unambiguous.

`check` unlocks again to verify both files without printing their contents.

### Make the first commit

Commit the **encrypted** key backup, never the unencrypted private key. Anyone with the backup can try passphrases offline. Keep plaintext secrets out of Git.

```sh
git add secrets.toml .gitattributes
git add recipients/personal.txt
git add keys/personal-pq.key.age
git add secrets/app/token.age
git add secrets/app/config.age
git commit -m "Encrypt app secrets"
```

## Review a change

Change the endpoint to `https://new.example`. Now that Git tracks the file, `edit` shows the diff above. Review the staged change before committing:

```sh
agesecrets edit --no-op app/config
git add secrets/app/config.age
agesecrets --no-op diff --cached
```

If it looks right, run `git commit`. Git's text conversion cache stays off, but your terminal or pager can still record the diff.

## Give a laptop access

Save the laptop's verified public age key in `recipients/laptop.txt`. Keep its private key on the laptop. Replace just the `[groups]` section in `secrets.toml`:

```toml
[groups]
app = [
  {file="recipients/personal.txt"},
  {file="recipients/laptop.txt"},
]
```

Apply the new rules to both existing files:

```sh
agesecrets rekey --no-op
```

Commit `recipients/laptop.txt`, `secrets.toml` and both updated `.age` files together. If you later remove a recipient, rekey and rotate the token. **Rekeying can't revoke access to old commits.**

## Other workflows

**[Inspect without unlocking](https://basnijholt.github.io/agesecrets/configuration/#what-the-checks-prove).** `agesecrets status --json` checks ciphertext headers and optional lockfile records. Use `check` to verify decryption.

**[Automation](https://basnijholt.github.io/agesecrets/commands/#automation).** In CI, `set` encrypts using only public keys. Pass secrets through files or stdin, never command arguments.

```sh
agesecrets --no-input set app/token \
  --from-file /run/secrets/token
```

**[Existing agenix rules](https://basnijholt.github.io/agesecrets/getting-started/).** Keep `secrets.nix` or `agenix-rules.nix` if you use Nix. TOML works without Nix.

**[Install on one host](https://basnijholt.github.io/agesecrets/commands/#install-secrets-on-one-host).** Use agesecrets 0.3.0 or later on both machines.

Add `path = ".config/app/token"` to the token rule. On the laptop, preview as the destination user with the owner-only plaintext host key:

```sh
agesecrets install --dry-run \
  --identity /path/to/laptop.key
```

The dry run only reports counts. Review the paths in `secrets.toml` before dropping `--dry-run`. Installation can overwrite files and leaves **persistent plaintext** in your home directory.

**[Capture local edits](https://basnijholt.github.io/agesecrets/commands/#capture-local-edits)** (agesecrets 0.4.0 or later). If the laptop's token changed, review the rule, path and recipients first. `agesecrets capture --dry-run --host-recipient recipients/laptop.txt ~/.config/app/token` unlocks to compare without writing. Capture can't tell which copy is newer.
