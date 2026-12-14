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

Install with [uv](https://docs.astral.sh/uv/). You'll need Git and age 1.3 or newer.

```sh
uv tool install agesecrets
```

Choose who can decrypt each file in `secrets.toml`. Recipients need post-quantum keys by default. Only agenix rules require Nix.

**[Quickstart: encrypt your first two files →](https://basnijholt.github.io/agesecrets/getting-started/)**

Keep plaintext secrets and private keys out of Git and off the command line.

> Opt-in [host installation](https://basnijholt.github.io/agesecrets/commands/#install-secrets-on-one-host) writes plaintext under your home directory (`main` only, not yet on PyPI).
