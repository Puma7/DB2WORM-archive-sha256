# Masterplan: `DB2WORM` — Open-Source Rust Backup Client for MS SQL & PostgreSQL on WORM Storage

> **Project:** `DB2WORM` (`db2wormd`, `db2worm-watch`, `db2worm-restore`)
> **Repository:** <https://github.com/Puma7/DB2WORM>
> **License:** **MIT** (100% Open Source; external contributions via GitHub Issues only — see [CONTRIBUTING.md](../CONTRIBUTING.md))
> **Language:** English (`en`) primary, German (`de`) secondary/fallback
> **Core Promise:** *"Always know — with automated proof — the exact point in time your databases can actually be restored to, stored immutably on your own hardware without cloud lock-in."*

---

## 1. Core Principles (KISS, Security, Robustness, Data Sovereignty)

1. **No custom backup engine, no homegrown crypto:**
   * Native database engines handle backup & verification (MS SQL: `BACKUP DATABASE/LOG`, `CHECKSUM`, `RESTORE VERIFYONLY`, `DBCC CHECKDB`; PostgreSQL: `pg_dump` / `pg_basebackup` + WAL).
   * Official, **SHA-256 hash-verified `7zz`/`7z.exe`** handles LZMA2 compression and AES-256 encryption including encrypted headers (`-mhe=on`).
2. **Single binary, unified API + MCP + Web UI:**
   * Background service (`Windows Service` / `systemd`) with embedded local Web UI (`Askama + HTMX`, zero Node.js build pipeline) **plus** documented REST/OpenAPI backend API **plus** MCP server (`db2worm mcp`) sharing centralized per-account/per-token authorization checks.
3. **Open, tool-independent recovery format (Data Sovereignty):**
   * Standard `.7z` archives containing untouched native `.bak`/`.trn` (or PostgreSQL dumps) alongside human-readable `.manifest.json` files. Emergency restore works with any standard 7-Zip + SQL Server / PostgreSQL even if `DB2WORM` is gone.
4. **SQLite is never a Single Point of Failure:**
   * The local SQLite (WAL) catalog can be reconstructed completely from `.manifest.json` files on the NAS after total server loss.
5. **Single Source of Truth & Backward Compatibility:**
   * All domain models, validations, and rules live once in `db2worm-core`. Manifest schemas (`schema_version`) and SQLite migrations are versioned and tested for backward compatibility.

---

## 2. System Architecture

```mermaid
flowchart TB
    subgraph SRV["Database Server (Windows Service / Linux systemd)"]
        UI["Embedded Local Web UI (Askama + HTMX, en/de, Light default + Dark)"]
        API["Unified Backend API + MCP Server (127.0.0.1 + Central AuthZ)"]
        DAEMON["db2wormd (Rust Core, Scheduler, Disk-Guard, Forecast, OperationId)"]
        CAT["Local Catalog (SQLite WAL - reconstructible from NAS)"]
        DBMOD["Database Adapters (V1: MS SQL / V2: PostgreSQL)"]
        STAGE["Local Staging (.bak/.trn + Verify)"]
        SEVENZ["Hash-Verified 7-Zip (AES-256 -mhe=on, CPU Limit)"]
        SMB["Pure-Rust SMB3 Client (Zero OS Mount)"]
        RESTORE["Restore Engine & Automated Test Restores"]
    end

    subgraph NET["Network Profile"]
        TS["Tailscale / Headscale (Pre-Flight Gate) OR Air-Gapped Offline LAN"]
    end

    subgraph NAS_BOX["NAS (V1: Synology DSM WriteOnce / V2: S3 Object Lock / V3: UniFi ENAS)"]
        WORM["WORM Folder (.7z + .manifest.json)"]
        WATCH["db2worm-watch (Independent Watcher Container)"]
    end

    subgraph ALERT_CH["Independent Alerting"]
        NOTIFY["SMTP / Webhooks / Healthchecks.io / Uptime Kuma"]
    end

    UI <--> API
    API <--> DAEMON
    DAEMON <--> CAT
    DAEMON --> DBMOD
    DBMOD --> STAGE
    STAGE --> SEVENZ
    SEVENZ --> SMB
    SMB --> TS
    TS --> WORM
    WORM <--> WATCH
    WATCH --> NOTIFY
    DAEMON --> NOTIFY
    WORM --> RESTORE
```

### Three Focused Binaries from One Workspace
1. **`db2wormd`** (Primary Service): Background service, embedded Web UI, unified REST API + MCP server, scheduler, backup/verify/7z/SMB3, automated restore tests.
2. **`db2worm-watch`** (Independent NAS Watcher): Tiny Rust binary / Docker container running directly on the NAS. Independently verifies manifests, LSN continuity, actual WORM lock status, and freshness — alerting even if the database server is completely dead (works 100% offline).
3. **`db2worm-restore`** (Portable Disaster Recovery): Standalone zero-install executable. Launch on a fresh machine -> connect to NAS -> enter decryption key -> reconstruct catalog from manifests -> restore to exact point in time.

---

## 3. Six Security & Reliability Barriers ("Defense in Depth")

1. **Tailscale Pre-Flight Gate (or Explicit Offline-LAN Profile):**
   * Checks tailnet IP (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`), backend state `Running`, peer online status, Windows Unattended Mode, and Key Expiry (`< 30 days` warning).
   * `OfflineLan` profile operates 100% without internet using enforced SMB3 transport encryption and signing.
2. **Zero-OS-Mount Pure-Rust SMB3 (`smb`):**
   * Eliminates `net use`, `mount.cifs`, exposed Explorer shares, Windows error `1219`, and cross-job `SYSTEM` session drops between `FULL` and `LOG`.
3. **Honest 4-Level WORM Model & Atomic Upload Protocol:**
   * **`Verified`**: Per-file immutability confirmed via `db2worm-watch` (Synology) or S3 `HeadObject` (V2).
   * **`Configured`**: Active WORM probe passed (write -> auto-lock wait -> overwrite & delete rejected with `AccessDenied`).
   * **`SnapshotProtected`**: NAS snapshots without file-level WORM (e.g., non-ENAS UniFi UNAS, TrueNAS).
   * **`Standard`**: Mutable storage with visible risk banner.
   * **Atomic Protocol:** Unique `ULID` filenames, pack only after `VERIFY`, upload `.7z.part`, verify remote size, atomic rename to `.7z`, write `.manifest.json` last. **Circuit breaker** halts uploads when `>= 3` WORM-locked `.part` files accumulate.
4. **7-Zip AES-256 (`-mhe=on`) & Credential Hardening:**
   * Hash-verified official `7zz`/`7z.exe`, `-mmt` thread cap, low process priority, mandatory Recovery Key confirmation before activating jobs, OS-native secret store (Windows DPAPI service account / Linux `systemd-creds`) + `zeroize`.
5. **Database, Disk & Retention Guards:**
   * Dynamic `DiskGuard` for `FULL`, `DIFF`, and `LOG`.
   * Completeness check against `sys.databases`, `FULL` recovery model guard, pseudo-simple detection for new DBs, foreign backup detection (`DIFF` & `LOG`), 3-step guided cutover with rollback, weekly-slice `msdb` history cleanup, dual-check local cleanup, dependency-aware NAS retention, and storage exhaustion forecasting.
6. **Observability, Automated Restore Tests & Smart Alerting:**
   * End-to-end **`operation_id` (`ULID`)** across logs, API, MCP, and every actionable error message (problem + next step + `operation_id`), strictly redacting secrets.
   * Scheduled automated restore tests on an isolated instance (`DBCC CHECKDB` + Top-20 table row-count comparison + optional domain SQL checks + real RTO measurement).
   * Smart alerting with night-window awareness, deduplication, automatic recovery ("ALL CLEAR") notifications, and external Dead-Man's-Switch (`PING_URL`).

---

## 4. UX & UI Requirements (Phase 1+)

* **Languages:** English (`en`, default) + German (`de`).
* **Themes:** Light mode (default) + Dark mode.
* **Data-rich tables** (Databases, Backup History, Events, Restore Tests): search, sorting, filtering, user-customizable columns (show/hide/resize), export of the active filtered/sorted view (CSV/JSON), and bulk configuration import/export.
* **Core Dashboard:** "Recoverable up to HH:MM", database status matrix, last verified restore test + measured duration, WORM protection level, watcher status, and storage capacity forecast.
* **Point-in-Time Restore Wizard:** Choose DB + timestamp (`STOPAT`) -> automatic chain & integrity verification -> safe default "Restore as new test DB", script export, or double-confirmed production restore.

---

## 5. Testing & Quality Gates (Mandatory)

* **>= 95 % overall line/region coverage** (`cargo-llvm-cov`) enforced in CI.
* **100 % coverage in critical modules** (manifest validation, SHA-256, disk guard, WORM upload protocol & circuit breaker, MS SQL LSN chain & SQL quoting, Tailscale pre-flight evaluator).
* **Mutation testing (`cargo-mutants`)** enforced in CI on critical crates to eliminate weak assertions.
* **Multi-system E2E & chaos suite (Docker):** Real MS SQL Server versions, Samba/WORM simulation, PostgreSQL (V2), mid-upload disconnects, server crash, full disk, corrupt `.7z`, missing `.trn` gap, UTC/DST transitions, and total server loss reconstruction.
* **Performance measurements** for large LSN chains and catalog queries under realistic data volumes.

---

## 6. Phased Roadmap

* **Phase 0 (Done — `0.1.0-poc`):** 6-crate Rust workspace (`core`, `archiver`, `tailscale`, `storage`, `db-mssql`, `cli`), PoC CLI, CI with coverage & mutation gates.
* **Phase 1 (Foundation):** `db2wormd` (Windows Service), SQLite catalog + manifest reconstruction, unified REST API + MCP server (`db2worm mcp`), embedded Web UI (Askama + HTMX, `en`/`de`, Light/Dark, setup wizard, searchable/exportable tables).
* **Phase 2 (Backup Core):** MS SQL (SQL Login + Windows Auth) `FULL`/`DIFF`/`LOG` + `VERIFYONLY` + 7-Zip + Pure-Rust SMB3 + active WORM probe + Tailscale gate + guided cutover.
* **Phase 3 (Watcher & Operations):** Independent NAS container `db2worm-watch`, LSN gap auditing, storage forecast, dependency-aware retention, smart alerting + Dead-Man's-Switch.
* **Phase 4 (Restore & V1.0):** Graphical PITR restore wizard (`STOPAT`), portable `db2worm-restore`, automated restore tests, full Docker E2E & chaos suite, signed Windows installer with hash-verified 7-Zip.
* **Phase 5 (V2.0):** Linux (`systemd`, `.deb`/`.rpm`), PostgreSQL (`pg_dump` + `pg_basebackup`/WAL PITR), S3 Object Lock (Compliance Mode).
* **Phase 6 (V3.0):** Ubiquiti UniFi Drive (ENAS WORM vs. UNAS snapshot mode), TrueNAS, USB offline target.
