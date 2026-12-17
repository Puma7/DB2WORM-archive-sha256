# Changelog

All notable changes to **DB2WORM** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.0.0-rc.1] - 2026-12-16

### Added
- **Hardening, Web UI DB Management & Doctor CLI (`db2worm-db-mssql`, `db2worm-daemon`):**
  - Added MS SQL readiness guard (`evaluate_database_readiness`: catches offline DBs, `SIMPLE` recovery model on `LOG` backups, and pseudo-simple databases before `DIFF`/`LOG`) and bounded weekly-slice `msdb` history cleanup (`plan_msdb_weekly_slices` + `MsSqlClient::cleanup_msdb_history_weekly`).
  - Added automatic `pg_dumpall --globals-only` cluster roles/tablespaces export inside `PostgresBackupProducer`.
  - Added browser-based database target management (`POST /settings/databases/add` & `/remove`) in the embedded Web UI plus the non-destructive `db2wormd doctor` 6-barrier pre-flight diagnostic CLI (strictly redacting secret values).
- **Live Multi-DB Execution, Producers & Guided Cutover (`db2worm-daemon`):**
  - Added backward-compatible `[[databases]]` target configuration (`DatabaseTargetConfig`) supporting live **Microsoft SQL Server** (`MsSqlBackupProducer` with Windows Integrated Auth / SQL Login + foreign-backup warning + `BACKUP`/`VERIFYONLY`/`HEADERONLY`) and **PostgreSQL** (`PostgresBackupProducer` via `pg_dump -Fc -Z 0` + `pg_restore --list`, env-only `PGPASSWORD`).
  - Wired the daemon background scheduler, `db2wormd run-once --action full|diff|log|restore-test` CLI, and interactive Web UI actions (`POST /actions/backup-now`, `POST /actions/restore-test`, and guided `POST /actions/cutover` enforcing `CutoverStateMachine`) directly to `execute_scheduled_action` with `db2worm-notify` deduplicated alerting, automatic `ALL CLEAR` recovery, and Dead-Man's-Switch pings.
- **End-to-End Backup & Automated Restore-Test Orchestrator (`db2worm-daemon/src/pipeline.rs`):** Wires the full backup lifecycle (`Tailscale/OfflineLan` gate -> dynamic `DiskGuard` -> `BackupProducer` -> hash-verified `7-Zip AES-256 -mhe=on` -> atomic WORM upload -> dual-check local staging cleanup -> SQLite catalog -> WORM/chain-aware retention) plus `execute_automated_restore_test` (reconstructs from NAS, verifies SHA-256, decrypts, generates `DBCC CHECKDB` T-SQL, measures RTO seconds, records proof).
- **Interactive Embedded Web UI Actions (`db2worm-daemon/src/web.rs`):** Added `POST /settings/save` (live TOML validation & persistence with `recovery_key_confirmed` gate), `POST /actions/reconstruct` (one-click NAS catalog recovery), and `POST /actions/worm-probe` (active WORM check), all emitting `operation_id`-linked audit events.
- **Packaging & Cross-Platform Release Pipeline (`installer/wix/db2worm.wxs`, `packaging/linux/install.sh`, `.github/workflows/release.yml`):** Automated Windows MSI (WiX v4, registering the `DB2WORM` service) and Linux `.tar.gz` (`systemd` installer) bundling SHA-256-verified official 7-Zip `24.09` + `SHA256SUMS.txt`.
- **CI Fix for SHA-256 Git Repositories (`.github/workflows/ci.yml`):** Configured `GIT_DEFAULT_HASH: sha256` for `actions/checkout@v4` on SHA-256 repositories.
- **Phase 1 — Daemon, Embedded Web UI & Working Catalog (`db2worm-daemon`, `db2worm-catalog`):**
  - `db2wormd`: background service binary with TOML configuration + mandatory `recovery_key_confirmed` gate for encrypted Production mode, deterministic UTC scheduler (`Test` = `COPY_ONLY` FULL; `Production` = FULL + DIFF + LOG + weekly RestoreTest), 3-step `CutoverStateMachine` with automatic rollback, native **Windows Service SCM** entrypoint (`run-service`, 100% safe Rust under `#![forbid(unsafe_code)]`), Linux `systemd` unit generator, and compact embedded `Askama + HTMX` Web UI (`en` default / `de` fallback, Light default / Dark mode, Overview, Restore Assistant, searchable Audit History, Settings, CSV & TOML exports, `/health`).
  - `db2worm-catalog`: SQLite WAL catalog with versioned `schema_migrations`, full NAS manifest reconstruction after total server loss, storage capacity exhaustion forecast (`compute_storage_forecast`), and WORM- & chain-aware retention planning (`plan_retention`).
- **Phase 2 & 3 — Independent NAS Watcher & Smart Alerting (`db2worm-watch`, `db2worm-notify`):**
  - `db2worm-notify`: SMTP/TLS (`lettre`), Webhooks, Dead-Man's-Switch (`PING_URL`), number-normalizing SHA-256 alert deduplication, configurable reminder intervals, automatic ALL CLEAR recovery notifications, and night-window DIFF tolerance.
  - `db2worm-watch`: standalone NAS audit binary & multi-stage Synology `Dockerfile`; verifies archive SHA-256 with `(path, size, mtime)`-keyed cache invalidation (detecting post-upload bit-rot while avoiding redundant multi-GB reads), counts WORM read-only archives, audits MS SQL LSN chains directly from NAS manifests, checks freshness/quota/stuck `.part` files, and dispatches deduplicated alerts + recovery + Dead-Man's-Switch pings.
- **Phase 4 — Portable Disaster Recovery & E2E Chaos Suite (`db2worm-restore`, `e2e_chaos`, `docker/`):**
  - `db2worm-restore`: zero-install disaster-recovery binary (`scan` & `prepare`); reconstructs timelines from NAS without SQLite, downloads/verifies SHA-256/decrypts `.7z` chains, and generates safe T-SQL `STOPAT` + `DBCC CHECKDB` restore scripts (enforcing `_RestoreTest` target suffix unless `--allow-overwrite` is explicitly passed).
  - Workspace E2E & chaos test suite (`crates/db2worm-daemon/tests/e2e_chaos.rs`) covering real 7-Zip AES-256 -> WORM upload -> watcher audit -> total SQLite loss -> NAS reconstruction -> portable restore, single-byte bit-rot + LSN gap + dedup + ALL CLEAR recovery, WORM circuit breaker + chain-preserving retention, cutover rollback, PostgreSQL WAL wraparound, and live daemon graceful shutdown.
  - Multi-system Docker test harness (`docker/docker-compose.test.yml` + `docker/README.md`) with MS SQL Server 2022, PostgreSQL 17, Samba SMB3 NAS, and `db2worm-watch`.
- **Phase 5 & 6 — PostgreSQL PITR, S3 Object Lock & Honest Multi-Vendor NAS Profiles (`db2worm-db-postgres`, `db2worm-storage`):**
  - `db2worm-db-postgres`: `pg_dump -Fc -Z 0`, `pg_dumpall --globals-only`, `pg_restore --list`, `pg_basebackup --manifest-checksums=SHA256` + `pg_verifybackup` (credentials via `PGPASSWORD` env only), plus WAL filename parser/wraparound (`0xFF -> log+1, 0x00`) and gap-detecting PITR chain resolver.
  - `db2worm-storage`: Pure-Rust AWS SigV4 `S3ObjectLockBackend` with `verify_object_lock` (`HEAD` -> `WormProtectionLevel::Verified`), plus 7 honest bilingual `NasVendorProfile` presets (`SynologyWriteOnce`, `UbiquitiUniFiEnas`, `UbiquitiUniFiUnas` honestly clamped to `SnapshotProtected`, `TrueNas`, `S3ObjectLock`, `GenericSmb`, `LocalOrUsb`).
- **CI & Engineering Standards (`.github/workflows/ci.yml`, `AGENTS.md`):**
  - Expanded cross-platform CI binary smoke checks, `cargo-llvm-cov` >= 95% coverage gate, and `cargo-mutants` mutation testing across all critical domain, chain, storage, catalog, notify, and scheduler modules.

## [0.1.0-poc] - 2026-12-16

### Added
- **Rust Workspace Foundation (`db2worm-*`):** Modular 6-crate workspace under MIT License with `#![forbid(unsafe_code)]`, strict Clippy lints, and `rustfmt.toml`.
- **`db2worm-core`:** Self-describing `BackupManifest` (`schema_version = 1`), 4-level `WormProtectionLevel`, memory-zeroized `SecretString`, 4 MiB streaming SHA-256 hashing, dynamic per-tier `DiskGuard`, `OperationId` (`ULID`), `ActionableError`, `AuditEvent`, and `Locale` (`en`/`de`) i18n catalog.
- **`db2worm-archiver`:** Hash-verified official 7-Zip wrapper (`7z.exe` / `7zz`) with AES-256 + header encryption (`-mhe=on`), CPU thread limit, low process priority, and real roundtrip verification test.
- **`db2worm-tailscale`:** Tailscale pre-flight gate (`tailscale status --json`, `100.64.0.0/10` + `fd7a:115c:a1e0::/48` checks, peer online check, key-expiry warnings, Windows Unattended Mode check) and `OfflineLan` profile.
- **`db2worm-storage`:** `StorageBackend` trait, Pure-Rust SMB3 client (`smb`, zero OS mounts), WORM-safe atomic upload protocol (`.part` -> remote size check -> atomic rename -> `.manifest.json`), stuck `.part` circuit breaker (`>= 3`), active WORM overwrite/delete probe, and SQLite-free manifest reconstruction.
- **`db2worm-db-mssql`:** `tiberius-ng` adapter supporting SQL Login and Windows Integrated Auth (including named instances via `SqlBrowser`), service account inspection, pseudo-simple detection, foreign backup check, `BACKUP` + `RESTORE VERIFYONLY` + column-name `RESTORE HEADERONLY`, and LSN restore chain resolver (handling quiet-night empty logs `FirstLSN == LastLSN`, `RecoveryForkID`, `IsDamaged`, and LSN gap detection).
- **`db2worm-cli` (`db2worm-poc`):** Phase-0 PoC CLI with `self-test`, `check-tailscale`, `test-7z`, `test-smb`, and `test-mssql`.
- **Documentation:** `README.md`, `CONTRIBUTING.md`, `AGENTS.md`, and `docs/MASTERPLAN.md`.
