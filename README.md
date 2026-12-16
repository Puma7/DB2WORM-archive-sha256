# DB2WORM

Lightweight, hardened open-source backup client written in **Rust** for **Microsoft SQL Server** (V1) and **PostgreSQL** (V2), targeting **WORM-capable NAS storage** (e.g., Synology WriteOnce, later S3 Object Lock & Ubiquiti UniFi ENAS) over **Tailscale** or an air-gapped LAN — with zero cloud subscription required.

> **Status:** Phase 0 — Technical Proof of Concept (`0.1.0-poc`)
> **License:** MIT (`Copyright (c) 2026 Puma7`)
> **Primary Language:** English (`en`), with German (`de`) fallback
> **Architecture & Standards:** [docs/MASTERPLAN.md](docs/MASTERPLAN.md) · [AGENTS.md](AGENTS.md) · [CHANGELOG.md](CHANGELOG.md)

## Core Promise

Always know — with automated proof — the exact point in time your databases can actually be restored to, stored immutably on your own hardware without cloud lock-in.

## Workspace Architecture (Phase 0)

| Crate | Responsibility |
|---|---|
| `db2worm-core` | Single source of truth: domain types, `BackupManifest`, 4-level `WormProtectionLevel`, `OperationId` + actionable errors, `en`/`de` i18n catalog, streaming SHA-256, dynamic `DiskGuard` |
| `db2worm-archiver` | Hash-verified official 7-Zip wrapper (`7z.exe` / `7zz`) with AES-256 + header encryption (`-mhe=on`), CPU thread limit, and low process priority |
| `db2worm-tailscale` | Tailscale pre-flight gate (`tailscale status --json`, tailnet IP check, peer online, key-expiry warnings, Windows Unattended Mode) + `OfflineLan` profile |
| `db2worm-storage` | `StorageBackend` trait, Pure-Rust SMB3 (`smb`, zero OS mounts), WORM-safe atomic upload (`.part` -> rename -> `.manifest.json`), circuit breaker (`>= 3` stuck `.part`), active WORM probe, manifest reconstruction |
| `db2worm-db-mssql` | MS SQL adapter (`tiberius-ng` with SQL Login & Windows Auth + named instances), `BACKUP` + `RESTORE VERIFYONLY`, column-name `HEADERONLY`, LSN restore chain resolver (including empty quiet-night logs & gap detection) |
| `db2worm-cli` | Phase-0 PoC CLI (`db2worm-poc`) to verify every live integration against your own NAS and SQL Server |

## Quickstart

```powershell
# Format check & strict Clippy
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Run full workspace unit & integration tests (includes real 7-Zip roundtrip if 7-Zip is installed)
cargo test --workspace

# Run offline end-to-end PoC self-test (no NAS or SQL Server needed)
cargo run -p db2worm-cli -- self-test
```

### Coverage & Mutation Testing Gates

DB2WORM enforces **>= 95 % overall coverage**, **100 % critical-path coverage**, and **mutation testing** in CI (`.github/workflows/ci.yml`). To run them locally:

```powershell
# One-time local install
rustup component add llvm-tools-preview
cargo install cargo-llvm-cov cargo-mutants

# Measure coverage
cargo llvm-cov --workspace --fail-under-lines 95

# Run mutation tests on critical crates
cargo mutants -p db2worm-core -p db2worm-tailscale -p db2worm-storage -p db2worm-db-mssql
```

### Live Infrastructure PoC Commands

```powershell
# 1. Tailscale pre-flight check against your NAS
cargo run -p db2worm-cli -- check-tailscale --target-ip 100.64.0.10

# 2. Hash-verified 7-Zip AES-256 (-mhe=on) roundtrip test
cargo run -p db2worm-cli -- test-7z --input .\README.md

# 3. Pure-Rust SMB3 atomic upload & optional WORM probe
$env:DB2WORM_SMB_PASSWORD = "YOUR_NAS_PASSWORD"
cargo run -p db2worm-cli -- test-smb --unc "\\100.64.0.10\sqlbackup" --username sqlbackup --subdir "db2worm-poc" --worm-probe-wait-secs 620

# 4. MS SQL Server discovery, service accounts, foreign-backup check, and optional backup+verify
cargo run -p db2worm-cli -- test-mssql --host 127.0.0.1 --instance WAWI --windows-auth
```

---

### Kurzübersicht (Deutsch / Fallback)

**DB2WORM** ist ein schlanker, gehärteter Open-Source-Backup-Client in **Rust** für **Microsoft SQL Server** (V1) und **PostgreSQL** (V2) auf **WORM-NAS-Speicher** (z. B. Synology WriteOnce) über **Tailscale** oder lokales Offline-LAN — ohne Cloud-Abo. Hauptsprache des Projekts ist Englisch (`en`), Deutsch (`de`) wird als zweite Sprache unterstützt. Details zu Architektur und Standards finden sich in [docs/MASTERPLAN.md](docs/MASTERPLAN.md) und [AGENTS.md](AGENTS.md).
