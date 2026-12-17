# DB2WORM

Lightweight, hardened open-source backup client written in **Rust** for **Microsoft SQL Server** and **PostgreSQL**, targeting **WORM-capable NAS & S3 storage** (Synology WriteOnce, S3 Object Lock, Ubiquiti UniFi Drive ENAS/UNAS, TrueNAS, Generic SMB3, Local/USB) over **Tailscale** or an air-gapped **Offline LAN** — with zero cloud subscription required.

> **Status:** `1.0.0-rc.1` — All roadmap phases (0–6) implemented in a 12-crate Rust workspace
> **License:** MIT (`Copyright (c) 2026 Puma7`)
> **Primary Language:** English (`en`), with German (`de`) fallback
> **Architecture & Standards:** [docs/MASTERPLAN.md](docs/MASTERPLAN.md) · [AGENTS.md](AGENTS.md) · [CHANGELOG.md](CHANGELOG.md) · [docker/README.md](docker/README.md)

## Core Promise

Always know — with automated proof — the exact point in time your databases can actually be restored to, stored immutably on your own hardware without cloud lock-in.

## Binaries & Workspace Architecture

### Three Focused Production Binaries (+ PoC Diagnostic CLI)

| Binary | Crate | Purpose |
|---|---|---|
| **`db2wormd`** | `db2worm-daemon` | Background backup daemon (`Windows Service` SCM & Linux `systemd`) with embedded local Web UI (`Askama + HTMX`, `en`/`de`, Light default + Dark mode), UTC scheduler, 3-step cutover guard, and CSV/TOML export |
| **`db2worm-watch`** | `db2worm-watch` | Independent NAS watcher binary & multi-stage Synology Docker image (one-shot or continuous `--interval-secs`): verifies SHA-256 checksums, MS SQL LSN chains, WORM read-only lock status, quota & freshness, writes `watcher_status.json`, and alerts via SMTP/Webhook/Dead-Man's-Switch even if the DB server dies |
| **`db2worm-restore`** | `db2worm-restore` | Portable zero-install disaster-recovery CLI (Local, SMB3, or S3 Object Lock): reconstructs timelines directly from NAS/S3 manifests without SQLite, verifies SHA-256, decrypts `.7z` chains, and emits safe MS SQL `STOPAT` + `DBCC CHECKDB` or PostgreSQL `pg_restore` scripts |
| **`db2worm-poc`** | `db2worm-cli` | Live diagnostic & pre-flight CLI (`self-test`, `check-tailscale`, `test-7z`, `test-smb`, `test-mssql`) |

### Supporting Library Crates

| Crate | Responsibility |
|---|---|
| `db2worm-core` | Single source of truth: `BackupManifest` (`schema_version = 1`), 4-level `WormProtectionLevel`, `SecretString` (`zeroize`), `OperationId` (`ULID`), `ActionableError`, `AuditEvent`, `en`/`de` i18n catalog, streaming SHA-256, dynamic `DiskGuard` |
| `db2worm-archiver` | Hash-verified official 7-Zip wrapper (`7z.exe` / `7zz`) with AES-256 + header encryption (`-mhe=on`), CPU thread cap, and low process priority |
| `db2worm-tailscale` | Tailscale pre-flight gate (`tailscale status --json`, `100.64.0.0/10` + `fd7a:115c:a1e0::/48`, peer online, key-expiry warnings, Windows Unattended Mode) + `OfflineLan` profile |
| `db2worm-storage` | `StorageBackend` trait, Pure-Rust SMB3 (`smb`, zero OS mount), Pure-Rust AWS SigV4 `S3ObjectLockBackend`, 7 honest `NasVendorProfile` presets (Synology, UniFi ENAS vs. UNAS, TrueNAS, S3, Generic SMB, Local/USB), atomic `.part` upload protocol, circuit breaker (`>= 3` locked `.part`), active WORM probe, SQLite-free manifest reconstruction |
| `db2worm-db-mssql` | MS SQL adapter (`tiberius-ng` with SQL Login, Windows Integrated Auth & `SqlBrowser` named instances), `BACKUP` + `RESTORE VERIFYONLY` + column-name `HEADERONLY`, LSN restore chain resolver (including quiet-night empty logs `FirstLSN == LastLSN` & gap detection) |
| `db2worm-db-postgres` | PostgreSQL adapter (`pg_dump -Fc -Z 0`, `pg_dumpall --globals-only`, `pg_restore --list`, `pg_basebackup` + `pg_verifybackup`, env-only `PGPASSWORD`) + WAL segment wraparound (`0xFF -> 0x00`) & gap-detecting PITR chain resolver |
| `db2worm-catalog` | SQLite WAL working catalog (`schema_migrations` v1), total-server-loss NAS manifest reconstruction, storage exhaustion forecast, and WORM- & chain-aware retention planner |
| `db2worm-notify` | SMTP/TLS (`lettre`), Webhooks, Dead-Man's-Switch (`PING_URL`), number-normalizing SHA-256 alert deduplication, reminder interval, automatic ALL CLEAR recovery, and night-window awareness |

## Quickstart

```powershell
# Format check, strict Clippy (-D warnings, #![forbid(unsafe_code)]), and full test + E2E chaos suite
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Run offline end-to-end self-test
cargo run -p db2worm-cli -- self-test

# Initialize starter config and start the local daemon + Web UI (http://127.0.0.1:8742)
cargo run -p db2worm-daemon -- init-config --output .\db2worm.toml
cargo run -p db2worm-daemon -- serve --config .\db2worm.toml

# Run non-destructive 6-barrier pre-flight diagnostic (no secrets ever printed)
cargo run -p db2worm-daemon -- doctor --config .\db2worm.toml

# Trigger a single immediate backup or automated restore test from CLI (prints JSON report)
cargo run -p db2worm-daemon -- run-once --config .\db2worm.toml --action full
cargo run -p db2worm-daemon -- run-once --config .\db2worm.toml --action restore-test

# Generate hardened Linux systemd unit or Windows Service (sc.exe) setup commands
cargo run -p db2worm-daemon -- print-systemd
cargo run -p db2worm-daemon -- print-windows-service

# Scan a NAS or S3 Object Lock backup folder with portable zero-SQLite disaster recovery
cargo run -p db2worm-restore -- --local-dir .\nas-root scan
cargo run -p db2worm-restore -- --s3-endpoint https://s3.eu-central-1.amazonaws.com --s3-bucket db2worm-immutable scan
```

### Packaging & Releases

Tagging `v*` triggers `.github/workflows/release.yml` to build and publish:
- **Windows Server (`x64`):** WiX v4 MSI installer (`installer/wix/db2worm.wxs`, installs the `DB2WORM` Windows Service + SHA-256-verified official 7-Zip `24.09`) and portable `.zip`
- **Linux (`x64`):** `.tar.gz` archive containing `db2wormd`, `db2worm-restore`, `db2worm-watch`, SHA-256-verified `7zz`, and `packaging/linux/install.sh` (hardened `systemd` service)
- **`SHA256SUMS.txt`** covering every published artifact

### Multi-System Docker Test Environment

See [docker/README.md](docker/README.md) and [docker/docker-compose.test.yml](docker/docker-compose.test.yml) to spin up real local **MS SQL Server 2022**, **PostgreSQL 17**, **Samba SMB3**, and the **`db2worm-watch`** container.

### Coverage & Mutation Testing Gates

DB2WORM enforces **>= 95 % coverage on core/logic modules**, **100 % critical-path coverage**, and **mutation testing** in GitHub Actions (`.github/workflows/ci.yml`). To run them locally:

```powershell
rustup component add llvm-tools-preview
cargo install cargo-llvm-cov cargo-mutants

cargo llvm-cov --workspace --fail-under-lines 95
cargo mutants -p db2worm-core -p db2worm-storage -p db2worm-db-mssql -p db2worm-db-postgres -p db2worm-catalog -p db2worm-notify -p db2worm-daemon
```

---

### Kurzübersicht (Deutsch / Fallback)

**DB2WORM** ist ein kompakter, gehärteter Open-Source-Backup-Client in **Rust** für **Microsoft SQL Server** und **PostgreSQL** auf **WORM-NAS- & S3-Speicher** (Synology WriteOnce, S3 Object Lock, Ubiquiti UniFi ENAS/UNAS, TrueNAS, generisches SMB3, lokal/USB) über **Tailscale** oder lokales Offline-LAN — komplett ohne Cloud-Abo. Hauptsprache des Projekts ist Englisch (`en`), Deutsch (`de`) wird in CLI, Fehlermeldungen und der eingebetteten Weboberfläche (`db2wormd`, Hellmodus als Standard + Dunkelmodus) als zweite Sprache unterstützt. Details zu Architektur, Testmatrix und Standards finden sich in [docs/MASTERPLAN.md](docs/MASTERPLAN.md), [docker/README.md](docker/README.md) und [AGENTS.md](AGENTS.md).
