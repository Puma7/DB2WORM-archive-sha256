# DB2WORM Engineering & Agent Standards

> Think generally, build for real needs, keep extensions open, work autonomously, and leave every project in a better state than you found it.

These standards are binding for all contributors and AI agents working on **DB2WORM**. Project-specific rules below explicitly override more general business-app defaults to keep DB2WORM **tiny, fast, simple, and rock-solid**.

---

## 1. Core Product Philosophy (KISS & YAGNI)

* **Do one job extraordinarily well:** Install once, configure a few clear settings, and back up databases reliably and immutably forever.
* **No speculative enterprise bloat:** A full Unified API, MCP server, bulk CSV importers, or complex RBAC are **not required** (optional read-only status/metrics endpoints may be considered later only if genuinely needed).
* **Minimal dependencies, maximum efficiency:** Single static Rust binary (`#![forbid(unsafe_code)]`), tiny RAM/CPU footprint, zero runtime dependencies.
* **No custom database dump engine or homegrown crypto:** Rely on native DB backup/verify tools (`BACKUP`/`RESTORE VERIFYONLY`/`CHECKDB`, `pg_dump`/`pg_basebackup`/`pg_verifybackup`) and hash-verified official 7-Zip (AES-256 + `-mhe=on`).

---

## 2. Language & Localization

* **Primary language: English (`en`).** All code, identifiers, comments, CLI output, error messages, logs, commit messages, issues, changelogs, and primary documentation are written in English.
* **Secondary / Fallback language: German (`de`).** User-facing UI and core docs support English (default) and German (`de`) from day one.

---

## 3. Architecture, UX & Observability

* **Stack:** Pure Rust workspace producing `db2wormd` (Windows Service / `systemd` + embedded `Askama + HTMX` local Web UI on `127.0.0.1`, zero Node.js build), `db2worm-watch` (optional NAS watcher), and `db2worm-restore` (portable disaster-recovery binary).
* **Single Source of Truth:** Business rules, validations, and data models live once in `db2worm-core`.
* **Backward Compatibility:** Version manifest schemas (`schema_version`) and SQLite migrations; never break existing backups or restore paths.
* **Simple, Clear Web UI (Phase 1+):**
  * English (`en`, default) + German (`de`) language toggle.
  * Light mode (default) + Dark mode toggle.
  * Clean, minimal settings and 5-second status readability ("Recoverable up to HH:MM", WORM level, storage forecast, last verified restore test).
  * Search/filter on growing event/backup history tables + JSON/CSV export of reports/config where useful.
* **Observability:**
  * Propagate a correlation **`operation_id` (`ULID`)** across logs, errors, and watcher checks.
  * Log timestamp (UTC), `operation_id`, action, outcome, and error cause — **never secrets or customer data**.
  * Every user-facing error states: **(1) the problem, (2) the concrete next step, and (3) the `operation_id`**.
* **Data Sovereignty:** Open `.7z` + `.manifest.json` artifacts; full restore works without the original server or SQLite catalog.

---

## 4. Testing & Quality Gates (Top Priority!)

Backup software only earns trust through relentless automated testing.

| Gate | Requirement | Tooling |
|---|---|---|
| **Formatting & Lints** | Zero diffs, zero warnings (`-D warnings`, `unsafe_code = "forbid"`) | `cargo fmt`, `cargo clippy` |
| **Overall Test Coverage** | **>= 95 %** line/region coverage on core & logic crates | `cargo-llvm-cov` |
| **Critical Module Coverage** | **100 %** coverage on critical paths: manifest validation, SHA-256 hashing, disk guard, WORM upload & circuit breaker, MS SQL LSN chain & SQL identifier quoting, Tailscale pre-flight evaluator | `cargo-llvm-cov` |
| **Mutation Testing** | Zero unaddressed surviving mutants in critical modules | `cargo-mutants` |
| **Multi-System E2E & Chaos** | Automated Docker matrix: real MS SQL Server versions, Samba/WORM simulation, PostgreSQL (V2), mid-upload disconnect, server crash, full disk, corrupt `.7z`, missing `.trn` gap, UTC/DST transitions, total server loss reconstruction | `cargo test` + Docker CI |
| **Performance Checks** | Measure runtime of critical operations (e.g., 1,000-log LSN chain resolution, large hashing/catalog queries) | Automated perf assertions |

---

## 5. License, Contributions & GitHub Workflow

* **License:** **Source-Available** under **PolyForm Noncommercial License 1.0.0** (`LICENSE`, Copyright (c) 2026 Puma7) — free for private use & noncommercial testing; commercial/business use requires a paid commercial license (**€5/month per company**, `COMMERCIAL-LICENSE.md`). No GPL/AGPL code in core dependencies.
* **External Contributions (Issues Only):** External contributions are accepted **exclusively via GitHub Issues**. Only the internal team and its agents open Pull Requests (linked to the originating Issue).
* **Branching & Hygiene:** Dedicated branch per task (`feature/*`, `fix/*`, `chore/*`), never commit directly to `main`, regular Conventional Commits & pushes, zero secrets or private IPs, continuous cleanup of temporary artifacts/containers/builds.
* **Changelog & Docs:** Update `CHANGELOG.md` and docs with every functional change; track open items in GitHub Issues.
* **Definition of Done & PR Loop:** Verify the complete end-to-end flow, tests, and docs; explicitly name any skipped or blocked checks; open PR (Draft -> Ready for review) -> Codex review & fix loop -> merge only when all checks, reviews, and repo rules pass. Report blockers openly.
