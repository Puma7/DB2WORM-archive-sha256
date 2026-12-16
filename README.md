# DB2Worm

Kleiner, robuster Open-Source-Backup-Client in Rust für **Microsoft SQL Server** (V1) und **PostgreSQL** (V2) auf **WORM-NAS-Speicher** (z. B. Synology WriteOnce, später S3 Object Lock & UniFi ENAS) über **Tailscale** oder ein abgeschottetes LAN — komplett ohne Cloud-Abo.

> **Status:** Phase 0 — Technischer Proof of Concept (`feature/phase0-poc`)
> **Lizenz:** MIT (`Copyright (c) 2026 Puma7`)
> **Architektur & Roadmap:** siehe [docs/MASTERPLAN.md](docs/MASTERPLAN.md)

## Architektur (Phase 0 Workspace)

| Crate | Verantwortung |
|---|---|
| `db2worm-core` | Domain-Typen, Manifest (`.manifest.json`), 4-Stufen-WORM-Modell, Disk-Guard, Circuit Breaker, UTC-Zeitführung |
| `db2worm-archiver` | Hash-verifizierter 7-Zip-Wrapper (AES-256 + Header-Verschlüsselung `-mhe=on`, CPU-Thread-Limit, niedrige Prozesspriorität) |
| `db2worm-tailscale` | Tailscale-Pre-Flight-Gate (`tailscale status --json`, Tailnet-IP-Prüfung, Key-Expiry-Warnung, Windows Unattended Mode) + Offline-LAN-Profil |
| `db2worm-storage` | `StorageBackend`-Trait, Pure-Rust SMB3 (`smb`), lokaler Test-Speicher, WORM-sicheres atomares Upload-Protokoll (`.part` -> Rename -> `.manifest.json`) & WORM-Probe |
| `db2worm-db-mssql` | MS-SQL-Anbindung (`tiberius-ng` mit SQL-Login & Windows-Auth), `BACKUP`/`RESTORE VERIFYONLY`, spaltennamensbasiertes `HEADERONLY`, LSN-Kettenauflösung (inkl. leerer Nacht-Logs) |
| `db2worm-cli` | PoC-Kommandozeile (`db2worm-poc`) zum direkten Prüfen aller 4 Schnittstellen gegen echte Infrastruktur |

## Schnellstart (Phase 0 PoC)

```powershell
# Alle Unit- & Integrationstests (inkl. echtem 7-Zip-Test, falls installiert)
cargo test --workspace

# Linting & Formatierung
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# PoC-CLI anzeigen
cargo run -p db2worm-cli -- --help
```

### Echte Schnittstellen testen

```powershell
# 1. Tailscale Pre-Flight gegen dein NAS prüfen
cargo run -p db2worm-cli -- check-tailscale --target-ip 100.64.0.10

# 2. Hash-verifiziertes 7-Zip (AES-256 + -mhe=on) testen
cargo run -p db2worm-cli -- test-7z --input .\README.md

# 3. WORM-sicheren SMB3-Upload & optionalen WORM-Probe gegen Synology testen
$env:DB2WORM_SMB_PASSWORD = "DEIN_NAS_PASSWORT"
cargo run -p db2worm-cli -- test-smb --unc "\\100.64.0.10\sqlbackup" --username sqlbackup --subdir "db2worm-poc"

# 4. MS-SQL-Verbindung, Fremd-Backup-Check & Recovery-Model prüfen
cargo run -p db2worm-cli -- test-mssql --host 127.0.0.1 --port 1433 --windows-auth

# 5. Offline-Gesamttest (ohne NAS/SQL Server)
cargo run -p db2worm-cli -- self-test
```
