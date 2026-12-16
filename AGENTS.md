# DB2WORM Engineering & Agent Standards

> Think generally, build for real needs, keep extensions open, work autonomously, and leave every project in a better state than you found it.

These standards are binding for all contributors and AI agents working on **DB2WORM**. Project-specific rules below refine the general engineering baseline where explicitly noted.

---

## 1. Language & Localization

* **Primary language: English (`en`).** All code, identifiers, comments, CLI output, API schemas, error messages, logs, commit messages, issues, changelogs, and primary documentation are written in English.
* **Secondary / Fallback language: German (`de`).** User-facing UI and core user documentation support both English (default) and German (`de`) from day one.

---

## 2. Working Principles

* **Smart, simple, and durable (KISS & YAGNI):** Check the real goal, reuse proven primitives, and choose the simplest maintainable solution. Separate domain-specific details from the reusable core without building speculative features.
* **Escalate costly decisions early:** For major architectural or design choices, present alternatives, trade-offs, and a clear recommendation (with mockups or HTML demos for UI workflows where helpful).
* **Continuous cleanup:** Remove temporary scratch files, caches, stray builds, containers, and images during and at the end of tasks. Never destroy uncommitted work, foreign edits, shared resources, or persistent data.

---

## 3. Architecture & Technical Standards

* **Project stack (DB2WORM explicit scope):** Pure Rust workspace (`#![forbid(unsafe_code)]`) producing single-binary services (`db2wormd`, `db2worm-watch`, `db2worm-restore`) with embedded local Web UI (`Askama + HTMX`, zero Node.js build pipeline) and `SQLite` (WAL mode) as reconstructible working catalog.
* **Unified API + Agent/MCP Access:** Every domain capability is exposed through both the Web UI and the same documented backend API **plus** an MCP server interface (`db2worm mcp`). Humans, agents, and third-party systems share the same API surface with centralized per-account/per-token authorization checks.
* **Single Source of Truth:** Business rules, validations, schemas, and domain types live once in `db2worm-core` and are reused everywhere.
* **Backward Compatibility:** Preserve existing manifests (`schema_version`), APIs, configurations, and extensions. Clarify breaking changes upfront; document and test every migration.
* **Extensibility:** Keep database engines, storage backends, archivers, notifiers, and verification hooks behind clean documented traits and webhook/plugin interfaces.
* **No custom database dump engine or homegrown crypto:** Rely on native DB backup/verify tools (`BACKUP`/`RESTORE VERIFYONLY`/`CHECKDB`, `pg_dump`/`pg_basebackup`/`pg_verifybackup`) and hash-verified official 7-Zip (AES-256 + `-mhe=on`).

---

## 4. UX, Operations & Observability

* **UI Baseline (from Phase 1 onward):**
  * Bilingual **`en` (default) + `de`** switcher.
  * **Light mode (default) + Dark mode** switcher.
  * Search on all long lists and dropdowns; search, sort, and filter on growing data tables.
  * User-customizable table columns (add, hide, resize).
  * Export of the active view (respecting visible columns, filters, and sort order) plus bulk config/data import.
* **Observability:**
  * Every operation generates and propagates a correlation **`operation_id` (`ULID`)** across `db2wormd`, `db2worm-watch`, `db2worm-restore`, API, and MCP.
  * Structured logs record timestamp (UTC), `operation_id`, action, outcome, and error cause — **never secrets or sensitive customer payloads**.
  * Every user-facing error names: **(1) the problem, (2) the concrete next step, and (3) the `operation_id`**.
* **Data Sovereignty:** Authorized users can export, back up, and restore all configuration, manifests, and audit data in documented open formats. Restore paths must be continuously tested.

---

## 5. Testing & Quality Gates (Mandatory)

Backup software fails silently unless proven by automated tests.

| Gate | Requirement | Tooling |
|---|---|---|
| **Formatting & Lints** | Zero diffs, zero warnings (`-D warnings`, `unsafe_code = "forbid"`) | `cargo fmt`, `cargo clippy` |
| **Overall Test Coverage** | **>= 95 %** line/region coverage on core & logic crates | `cargo-llvm-cov` |
| **Critical Module Coverage** | **100 %** coverage on critical paths: manifest validation, SHA-256 hashing, disk guard, WORM upload & circuit breaker, MS SQL LSN chain & identifier quoting, Tailscale pre-flight evaluator | `cargo-llvm-cov` |
| **Mutation Testing** | Zero unaddressed surviving mutants in critical modules | `cargo-mutants` |
| **Multi-System E2E & Chaos** | Automated Docker matrix: real MS SQL Server (multiple versions), Samba/WORM simulation, PostgreSQL (V2), network drop mid-upload, server kill, full disk, corrupt archive, missing log, DST/UTC, total server loss reconstruction | `cargo test` + Docker CI |
| **Performance Checks** | Measure runtime of critical queries and large chain resolutions with realistic volumes | Benchmarks / integration timing |

---

## 6. License & Contribution Policy

* **License:** DB2WORM uses the existing **MIT License** (`LICENSE`, Copyright (c) 2026 Puma7). Existing repository licenses are always respected.
* **External Contributions (Issues Only):** External contributions are accepted **exclusively via GitHub Issues**. Only the internal team and its agents open Pull Requests. Accepted external proposals are implemented internally and linked to the originating Issue.

---

## 7. GitHub Workflow & Definition of Done

1. **Branching & Hygiene:** Work on a dedicated branch per task (`feature/*`, `fix/*`, `chore/*`). Never commit directly to `main`. Commit and push progress regularly using Conventional Commits. Keep all secrets and private infrastructure data out of Git.
2. **Documentation & Changelog:** Keep `README.md`, `docs/MASTERPLAN.md`, and `CHANGELOG.md` up to date. Track open tasks and findings in GitHub Issues.
3. **Definition of Done:** A feature is only complete when the end-to-end flow works, is tested, and is documented across Backend, API, Agent/MCP access, Permissions, Frontend/CLI, and Usability — including performance checks for critical queries. Explicitly list any skipped or failed checks.
4. **Pull Request & Review Loop:** Open a Pull Request (as Draft if work is in progress), mark it `Ready for review` once tests pass, request a Codex review if not triggered automatically, resolve every comment and bot finding, and re-run Codex review after each fix round.
5. **Merge Gate:** Auto-merge only when the Definition of Done is met, Codex has reviewed the current commit with zero open findings, all required checks pass, and repository rules/approvals are satisfied. Reviews never replace tests; silence is not approval. Report any blockers explicitly.
