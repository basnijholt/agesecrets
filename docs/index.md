---
icon: lucide/shield
---

# agesecrets

<div style="text-align: center; margin: 2rem 0;">
  <img src="assets/logo.svg" alt="agesecrets logo" width="192" height="192">
  <p><strong>Edit, rotate or review encrypted files with one unlock per command.</strong></p>
</div>

agesecrets manages `.age` files in Git. Choose who can decrypt each file in `secrets.toml` or use existing agenix rules in `secrets.nix` or `agenix-rules.nix`.

By default, rules require post-quantum (PQ) recipients. agesecrets supports age's hybrid **ML-KEM-768 + X25519** (`age1pq1…`) and **ML-KEM-768 + P-256 tag** (`age1tagpq1…`) recipients.

<div markdown="1" style="text-align: center; margin: 2rem 0;">
[Get started](getting-started.md){ .md-button .md-button--primary }
[View on GitHub](https://github.com/basnijholt/agesecrets){ .md-button }
</div>

## Requirements

agesecrets uses Python 3.11+ and the standard library, with `age` ≥ 1.3 and Git as external tools. Nix is only needed for Nix rules. The 1Password CLI is optional.

## How it works

```mermaid
flowchart LR
    K[Personal PQ identity] --> P[Public recipient]
    K --> B[Passphrase-encrypted backup]
    K --> O[Optional 1Password document]
    B --> S[Temporary verified session]
    O --> S
    P --> R[TOML or Nix rules]
    R --> C[Ciphertexts]
    S --> C
```
