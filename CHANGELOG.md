# Changelog

All notable changes to **DB2WORM** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Engineering & Agent Standards (`AGENTS.md`):** Established English-first (`en` primary, `de` fallback) localization policy, lean KISS/YAGNI focus (no mandatory API/MCP bloat), Issues-only external contribution workflow, structured `operation_id` observability, and 95% overall / 100% critical-path test coverage + mutation testing gates.
- **Observability & i18n Foundation (`db2worm-core`):** Added `OperationId` (`ULID`), structured `ActionableError` (problem + next step + `operation_id`), and `Locale` (`En` default, `De` fallback) translation catalog.
- **CI Quality Gates (`.github/workflows/ci.yml`):** Added automated `cargo-llvm-cov` coverage enforcement and `cargo-mutants` mutation testing jobs alongside cross-platform Windows/Ubuntu checks.

## [0.1.0-poc] - 2026-12-16

### Added
- **Rust Workspace Foundation (`db2worm-*`):** Modular 6-crate workspace under MIT License with `#![forbid(unsafe_code)]`, strict Clippy lints, and `rustfmt.toml`.
- **`db2worm-core`:** Self-describing `BackupManifest` (`schema_version = 1`), 4-level `WormProtectionLevel`, memory-zeroized `SecretString`, 4 MiB streaming SHA-256 hashing, and dynamic per-tier `DiskGuard`.
- **`db2worm-archiver`:** Hash-verified official 7-Zip wrapper (`7z.exe` / `7zz`) with AES-256 + header encryption (`-mhe=on`), CPU thread limit, low process priority, and real roundtrip verification test.
- **`db2worm-tailscale`:** Tailscale pre-flight gate (`tailscale status --json`, `100.64.0.0/10` + `fd7a:115c:a1e0::/48` checks, peer online check, key-expiry warnings, Windows Unattended Mode check) and `OfflineLan` profile.
- **`db2worm-storage`:** `StorageBackend` trait, Pure-Rust SMB3 client (`smb`, zero OS mounts), WORM-safe atomic upload protocol (`.part` -> remote size check -> atomic rename -> `.manifest.json`), stuck `.part` circuit breaker (`>= 3`), active WORM overwrite/delete probe, and SQLite-free manifest reconstruction.
- **`db2worm-db-mssql`:** `tiberius-ng` adapter supporting SQL Login and Windows Integrated Auth (including named instances via `SqlBrowser`), service account inspection, pseudo-simple detection, foreign backup check, `BACKUP` + `RESTORE VERIFYONLY` + column-name `RESTORE HEADERONLY`, and LSN restore chain resolver (handling quiet-night empty logs `FirstLSN == LastLSN`, `RecoveryForkID`, `IsDamaged`, and LSN gap detection).
- **`db2worm-cli` (`db2worm-poc`):** Phase-0 PoC CLI with `self-test`, `check-tailscale`, `test-7z`, `test-smb`, and `test-mssql`.
- **Documentation:** `README.md`, `CONTRIBUTING.md`, and `docs/MASTERPLAN.md`.
