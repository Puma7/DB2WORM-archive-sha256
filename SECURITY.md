# Security Policy

> **Language:** English (`en`) primary · [Deutsch](#sicherheitsrichtlinie-deutsch)

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` / `1.0.0-rc.1` | Yes |
| `< 1.0.0` (`0.1.0-poc`) | No |

## Security Design Guarantees

DB2WORM is engineered with **Defense in Depth** for ransomware-resilient database backups:

1. **Memory & Language Safety:** `#![forbid(unsafe_code)]` across the entire 12-crate Rust workspace.
2. **Zero Plaintext Secrets in Configuration:** Passwords and API keys are never written to `db2worm.toml` or logs; they are passed exclusively via environment variables / OS secret stores and wrapped in `zeroize`-backed `SecretString`.
3. **No Homegrown Cryptography:** Encryption is delegated to hash-verified official 7-Zip (`7z.exe` / `7zz`) using AES-256 with full header encryption (`-mhe=on`), preventing even filename inspection without the recovery key.
4. **Zero OS Mounts:** Pure-Rust SMB3 (`smb`) and AWS SigV4 S3 Object Lock clients eliminate persistent Windows/Linux network drive mounts that ransomware could enumerate.
5. **Honest WORM Protection Levels:** DB2WORM never overstates immutability — storage without verifiable file-level WORM (e.g., standard SMB shares or non-ENAS UniFi UNAS) is explicitly downgraded and labeled.
6. **Mandatory Recovery Key Gate:** Production mode with encryption refuses to activate until `recovery_key_confirmed = true` is explicitly confirmed by the operator.
7. **Safe-by-Default Restores:** Generated MS SQL and PostgreSQL restore scripts require a `_RestoreTest` target suffix unless `--allow-overwrite` is explicitly supplied.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, use **GitHub Private Vulnerability Reporting** on this repository (`Security` -> `Advisories` -> `Report a vulnerability`) at <https://github.com/Puma7/DB2WORM/security/advisories/new>.

Please include:
- Affected binary/crate and version (`db2wormd`, `db2worm-watch`, `db2worm-restore`, or library crate)
- Clear reproduction steps or proof-of-concept
- Potential impact (e.g., WORM bypass, credential leakage, SQL/command injection, chain corruption)

We aim to acknowledge reports within **72 hours** and provide a coordinated fix and release advisory.

---

## Sicherheitsrichtlinie (Deutsch)

Bitte melde Sicherheitslücken **nicht** über öffentliche GitHub-Issues, sondern vertraulich über **GitHub Private Vulnerability Reporting**: <https://github.com/Puma7/DB2WORM/security/advisories/new>.

Bitte gib betroffene Version/Komponente, reproduzierbare Schritte und die mögliche Auswirkung an. Wir bestätigen Meldungen in der Regel innerhalb von **72 Stunden** und veröffentlichen nach der Behebung ein koordiniertes Sicherheits-Update.
