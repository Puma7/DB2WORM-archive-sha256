<p align="center">
  <img src="docs/assets/hero-banner.jpg" alt="DB2WORM — Unveränderliche Datenbank-Backups auf eigener Hardware" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Puma7/DB2WORM/actions/workflows/ci.yml">
    <img src="https://github.com/Puma7/DB2WORM/actions/workflows/ci.yml/badge.svg" alt="CI Status" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/lizenz-PolyForm%20Noncommercial%201.0.0-f59e0b.svg" alt="PolyForm Noncommercial 1.0.0 (Source Available)" />
  </a>
  <img src="https://img.shields.io/badge/rust-100%25%20safe%20(%23!%5Bforbid(unsafe__code)%5D)-ea580c.svg" alt="100% Safe Rust" />
  <img src="https://img.shields.io/badge/coverage-%E2%89%A595%25%20Kernlogik-059669.svg" alt="Testabdeckung >= 95%" />
  <img src="https://img.shields.io/badge/mutationstests-7%20Crates%20%C2%B7%200%20%C3%BCberlebend-0284c7.svg" alt="Mutationstests" />
  <img src="https://img.shields.io/badge/datenbanken-MS%20SQL%20%26%20PostgreSQL-2563eb.svg" alt="MS SQL & PostgreSQL" />
  <img src="https://img.shields.io/badge/plattformen-Windows%20%26%20Linux-475569.svg" alt="Windows & Linux" />
</p>

<p align="center">
  <a href="README.md">English</a> ·
  <strong>Deutsch</strong> ·
  <a href="docs/MASTERPLAN.md">Masterplan</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="SECURITY.md">Sicherheit</a> ·
  <a href="CONTRIBUTING.md">Beiträge</a>
</p>

---

> ### Kernversprechen
> **Jederzeit — mit automatisiertem Nachweis — genau wissen, bis zu welchem Zeitpunkt sich die eigenen Datenbanken tatsächlich wiederherstellen lassen, unveränderlich gespeichert auf eigener Hardware ohne Cloud-Zwang.**

**DB2WORM** ist ein kompakter, gehärteter **Source-Available**-Backup-Client in **100 % sicherem Rust** für **Microsoft SQL Server** und **PostgreSQL**, entwickelt für **WORM-fähige NAS- und S3-Speicher** (Synology WriteOnce, S3 Object Lock, Ubiquiti UniFi ENAS, TrueNAS, generisches SMB3 oder lokale/USB-Laufwerke) über **Tailscale** oder ein abgeschottetes **Offline-LAN**.

Kein Cloud-Zwang. Keine permanent gemounteten Netzlaufwerke. Kein proprietäres Containerformat. Einfach ein kleiner, robuster Hintergrunddienst, den man einmal einrichtet und dem man im Notfall vertrauen kann.

---

## Warum DB2WORM?

| Klassische Skripte / Cloud-Backup-Tools | **DB2WORM** |
|---|---|
| Gemountete Windows-Laufwerke (`net use`) / `mount.cifs`, sichtbar für Ransomware | **Null OS-Mounts** — Pure-Rust-SMB3 (`smb`) & AWS-SigV4-S3-Object-Lock-Clients |
| Stille LSN-Lücken, halb hochgeladene WORM-Dateien oder kaputte Ketten | **Atomares `.7z.part`-Protokoll**, Circuit Breaker (`>= 3` gesperrte `.part`) & $O(N \log N)$-LSN-/WAL-Kettenprüfung |
| Proprietäre Formate, die im Notfall den Original-Server erfordern | **Offenes Notfallformat** — unveränderte native `.bak`/`.trn`/`.dump`-Dateien in AES-256-`.7z` (`-mhe=on`) + `.manifest.json` |
| Selbstüberwachung auf demselben Server, der beim Ausfall tot ist | **Unabhängiger NAS-Wächter (`db2worm-watch`)** + Dead-Man's-Switch (`PING_URL`) + SMTP/Webhooks |
| Lokale Katalog-DB verloren = Backups nicht mehr zuordenbar | **SQLite ist nie ein Single Point of Failure** — kompletter Katalog wird direkt aus NAS-/S3-Manifesten rekonstruiert (`db2worm-restore`) |
| Ungeprüfte Backups bis zum Ernstfall | **Automatisierter Warm-Standby-Mirror & nächtliche `DBCC CHECKDB`-Prüfung (`DATA_PURITY`)** — inkrementeller `FULL`/`DIFF`/`LOG`-Hotspare + isolierte `*_DB2WORM_Check`-Korruptionsprüfung, gemessene RTO & Notfall-Failover (`WITH RECOVERY`) |

---

## Defense-in-Depth-Architektur

<p align="center">
  <img src="docs/assets/architecture-overview.jpg" alt="DB2WORM Defense-in-Depth-Architektur" width="100%" />
</p>

---

## Eingebettete lokale Weboberfläche

`db2wormd` bringt eine winzige, direkt eingebettete lokale Weboberfläche (`Askama + HTMX`, standardmäßig `127.0.0.1:8742`, ohne Node.js) mit — auf **Englisch** (`en`, Standard) und **Deutsch** (`de`), im **Hellmodus** (Standard) und **Dunkelmodus**:

<p align="center">
  <img src="docs/assets/webui-preview.jpg" alt="Vorschau der eingebetteten DB2WORM-Weboberfläche" width="100%" />
</p>

- **Übersicht (Dashboard):** Letzter gesicherter Zeitpunkt (*„Wiederherstellbar bis“*), Statusmatrix aller Datenbanken, ehrliche WORM-Schutzstufen, Speicherprognose (Resttage) und Ergebnis samt Dauer des letzten Restore-Tests.
- **Zeitpunkt-Wiederherstellung, Warm-Standby & nächtliche `DBCC CHECKDB`-Prüfung (`/restore`):** Datenbank und UTC-Zeitpunkt (`STOPAT`) wählen oder einen autonomen **Warm-Standby-Hotspare-Server** betreiben (liest mit Read-Only-Zugang direkt vom WORM-Speicher ohne SQLite von Server A), inklusive isolierter `*_DB2WORM_Check`-Wiederherstellung + `DBCC CHECKDB (DATA_PURITY)`, sofortiger Alarmierung bei Korruption/LSN-Lücken und abgesichertem **Notfall-Failover (`WITH RECOVERY`)**. Auch per CLI: `db2wormd run-standby --config db2worm.toml --task <id> [--verify-now]`.
- **Durchsuchbarer Verlauf & Datenhoheit (`/history`):** Suche nach `operation_id` (`ULID`), Aktion oder Detail sowie 1-Klick-Export von Backups (`CSV`), Restore-Testberichten (`JSON`) und bereinigter Konfiguration (`TOML`).
- **Fokussierte Einstellungen & geführter Cutover (`/settings`):** Verwaltung von Datenbankzielen, Netzwerkprofil, NAS-/S3-Speicher, Zeitplänen, Webhook/Dead-Man's-Switch, WORM-Probe, NAS-Katalogrekonstruktion und 3-stufiger `Test -> Produktion`-Umstellung — Passwörter landen niemals im Klartext in der TOML-Datei.

---

## Sechs Sicherheits- & Zuverlässigkeitsbarrieren

1. **Tailscale Pre-Flight Gate (oder explizites Offline-LAN):** Prüft Tailnet-IP (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`), Zustand `Running`, Peer-Erreichbarkeit, Windows-Unattended-Mode und Schlüsselablauf (`< 30 Tage` Warnung). `OfflineLan` läuft komplett ohne Internet.
2. **Speicherzugriff ohne OS-Mounts:** Pure-Rust-SMB3 (`smb`) und AWS-SigV4-S3-Object-Lock (`ListObjectsV2`, Compliance/Governance-Header, `HEAD`-Sperrprüfung) ohne offene Netzlaufwerke.
3. **Atomarer WORM-Upload & Circuit Breaker:** Eindeutige `ULID`-Dateinamen -> Packen erst nach nativer Verifikation -> Upload als `.7z.part` -> Remote-Größenprüfung -> atomares Rename zu `.7z` -> `.manifest.json` zuletzt. Stoppt automatisch ab `>= 3` gesperrten `.part`-Dateien.
4. **Hash-verifiziertes 7-Zip AES-256 (`-mhe=on`) & Geheimnisschutz:** Prüft den SHA-256-Hash des offiziellen `7z.exe`/`7zz`-Binaries vor jedem Lauf, begrenzt CPU-Threads (`-mmt`), läuft mit niedriger Priorität, hält Geheimnisse ausschließlich in Umgebungsvariablen (`zeroize`) und sperrt verschlüsselten Produktionsbetrieb bis `recovery_key_confirmed = true`.
5. **Datenbank-, Festplatten- & Aufbewahrungswächter:** Dynamischer `DiskGuard`, MS-SQL-Readiness-Prüfung (`ONLINE`, `SIMPLE`-Schutz bei `LOG`, Pseudo-Simple-Erkennung vor `DIFF`/`LOG`), Fremdbackup-Erkennung, wochenweise `msdb`-Bereinigung, doppelte Remote-Prüfung vor lokalem Staging-Aufräumen, ketten- & WORM-bewusste Retention und Kapazitätsprognose.
6. **Unabhängige Prüfung & intelligente Alarmierung:** `db2worm-watch` prüft SHA-256-Prüfsummen mit `(Pfad, Größe, mtime)`-Cache (erkennt nachträglichen Bit-Rot), zählt WORM-Schreibschutzsperren, auditiert MS-SQL-LSN-Lücken direkt auf dem NAS und sendet deduplizierte Alarme, Erinnerungen, automatische `ALL CLEAR`-Entwarnungen sowie Dead-Man's-Switch-Pings (`PING_URL`).

---

## Ehrliches 4-Stufen-WORM-Modell & unterstützte Hardware

DB2WORM verspricht niemals mehr Unveränderlichkeit, als die zugrundeliegende Hardware tatsächlich garantiert:

| Symbol | Stufe | Bedeutung |
|---|---|---|
| 🟢 | **Unveränderlichkeit bestätigt (`Verified`)** | Sperrstatus pro Datei nachgewiesen über `db2worm-watch` (Synology) oder S3-`HeadObject` |
| 🟡 | **Unveränderlichkeit konfiguriert (`Configured`)** | Aktive WORM-Probe bestanden (Überschreiben & Löschen mit `AccessDenied` blockiert) |
| 🟠 | **Snapshot-geschützt (`SnapshotProtected`)** | Schutz nur über NAS-Snapshots — keine dateibasierte WORM-Sperre |
| ⚪ | **Standardspeicher (`Standard`)** | Veränderbarer Speicher — klarer Risikohinweis in UI & `doctor` |

| Speicher-Hardware / Profil | Max. ehrliche Stufe | Protokoll | Hinweis |
|---|---|---|---|
| **Synology DSM WriteOnce** | 🟢 `Verified` | Pure-Rust SMB3 + `db2worm-watch` | Compliance-Modus (`>= 30 Tage`), Auto-Lock `>= 10 Min.` für atomares `.part`-Rename |
| **S3 Object Lock (AWS / B2 / MinIO / Garage)** | 🟢 `Verified` | Pure-Rust AWS SigV4 | Compliance-/Governance-Header + `HEAD`-Prüfung + `ListObjectsV2` |
| **Ubiquiti UniFi ENAS (Drive 4.6+)** | 🟡 `Configured` | Pure-Rust SMB3 | Hardware-WORM im Compliance-Modus + Auto-Lock-Karenzzeit |
| **Ubiquiti UniFi UNAS (ohne ENAS)** | 🟠 `SnapshotProtected` | Pure-Rust SMB3 | Bewusst begrenzt — Admin-entsperrbare Snapshots werden niemals als echtes WORM ausgegeben |
| **TrueNAS SCALE / CORE** | 🟠 `SnapshotProtected` | Pure-Rust SMB3 | Unveränderliche ZFS-Snapshots |
| **Generisches SMB3-NAS** | ⚪ `Standard` | Pure-Rust SMB3 | Standard-SMB3-Freigabe |
| **Lokale / Offline-USB-Festplatte** | ⚪ `Standard` | Lokales Dateisystem | Air-Gapped Offline-Kopie |

---

## Drei fokussierte Binaries & 11-Crate-Workspace

| Binary | Crate | Aufgabe |
|---|---|---|
| **`db2wormd`** | `db2worm-daemon` | Hintergrunddienst (`Windows Service` SCM & Linux `systemd`), UTC-Zeitplan, Live-MS-SQL- & PostgreSQL-Producer, automatische Restore-Tests, 6-Barrieren-`doctor`, `test-storage`-WORM-Test und eingebettete lokale Web-UI |
| **`db2worm-watch`** | `db2worm-watch` | Unabhängiger NAS-Wächter & Synology-Docker-Container (Einzellauf oder Dauerbetrieb `--interval-secs`): Bit-Rot-Prüfung, LSN-Lücken-Audit, WORM-Zähler, `watcher_status.json`, SMTP-/Webhook-/Dead-Man's-Switch-Alarme |
| **`db2worm-restore`** | `db2worm-restore` | Portables Notfall-Wiederherstellungswerkzeug ohne Installation (Lokal, SMB3 oder S3 Object Lock): rekonstruiert Zeitleisten ohne SQLite, prüft SHA-256, entschlüsselt `.7z` und erzeugt sichere MS-SQL- (`STOPAT` + `DBCC CHECKDB`) oder PostgreSQL-Skripte (`pg_restore` + `globals.sql`) |

---

## Schnellstart

### In 60 Sekunden testen (auf jedem PC — ohne Datenbankserver)

1. **`db2worm-*-windows-x64.zip`** (oder Linux `.tar.gz`) aus den [GitHub Releases](https://github.com/Puma7/DB2WORM/releases) herunterladen.
2. Entpacken und **`Start-DB2WORM.cmd`** doppelklicken (unter Linux: `./db2wormd init-config --output ./db2worm.toml && ./db2wormd serve --config ./db2worm.toml`).
3. Sobald `/health` bereit ist, öffnet der Browser **`http://127.0.0.1:8742/settings`**. Dort einstellen:
   - **Netzwerkprofil:** Ohne Tailscale **`Air-Gapped Offline LAN`** wählen — **oder** bei **`Tailscale Strict`** die **Tailscale Ziel-IP** auf die echte Tailscale-IP deines NAS (`100.x.y.z`) setzen.
   - **Speicherziel & Passwort-Tresor:** SMB-UNC (`\\<nas-ip>\<share>`), SMB-Benutzer und Unterordner eintragen (oder S3 Object Lock), das SMB-/S3-/7-Zip-/DB-/SMTP-Passwort per **Passwort sicher speichern** AES-256-GCM verschlüsselt im lokalen Tresor (`<data_dir>/secrets.enc.json`, niemals im Klartext in `db2worm.toml`; Umgebungsvariablen haben weiterhin Vorrang) ablegen und **Einstellungen speichern**.
4. Im Abschnitt **Schnelltest** auf **WORM-Testdatei senden** klicken (lädt atomar eine SHA-256-geprüfte Testdatei in `<subdir>/_worm_probes/` hoch) und direkt daneben per **WORM-Probe ausführen** die Unveränderlichkeit prüfen (alternativ über das optionale Einmal-Passwort im RAM).
5. **Produktivbetrieb & manuelle Updates:** Klick auf das **`TEST`**-Badge oben links (oder Abschnitt 6) führt zur Umstellung auf **`PRODUCTION`** (entweder **Direkt-Aktivierung für neue Server** oder **geführte 3-Schritt-Migration**). In Abschnitt **8. Software-Updates** wählst du zwischen **Stable** und **Release Candidate** und kannst Updates manuell prüfen, gegen `SHA256SUMS.txt` verifizieren und installieren.

*(CLI-Hinweis: `db2wormd test-storage --file ...` lädt maximal 16 MiB unverschlüsselt im Klartext in `_worm_probes/` hoch — auf einem WORM-Ziel gilt die konfigurierte Sperrfrist.)*

### Aus dem Quellcode bauen & prüfen

```bash
# 1. Formatierung, striktes Clippy (-D warnings, #![forbid(unsafe_code)]) & alle Tests ausführen
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Startkonfiguration erzeugen (startet sicher im Test-Modus mit COPY_ONLY FULL)
cargo run -p db2worm-daemon -- init-config --output ./db2worm.toml

# 3. Nicht-destruktive 6-Barrieren-Vorprüfung ausführen (gibt niemals Geheimnisse aus)
cargo run -p db2worm-daemon -- doctor --config ./db2worm.toml --lang de

# 4. Dienst + lokale Weboberfläche starten (http://127.0.0.1:8742/?lang=de)
cargo run -p db2worm-daemon -- serve --config ./db2worm.toml

# 5. Portables Notfall-Restore ohne SQLite (Lokal, SMB3 oder S3 Object Lock)
db2worm-restore --local-dir /mnt/worm-nas scan
db2worm-restore --local-dir /mnt/worm-nas prepare --database eazybusiness --output-dir ./restore-kit
```

---

## Paketierung, Docker & Qualitäts-Gates

- **Automatisierte Releases (`.github/workflows/release.yml`):** Ein gepushtes Tag (`v1.0.0-rc.x` -> automatisch **Pre-release**; `v1.0.0` -> automatisch **Latest**) baut und veröffentlicht:
  - **Windows Server & Desktop (`x64`):** WiX-v4-MSI-Installer (`installer/wix/db2worm.wxs`, registriert & startet `DB2WORM` mit `DelayedAutoStart`, In-Place-Upgrades unter Erhalt benutzerdefinierter Dienstkonten & `db2worm.toml`, Startmenü-Verknüpfungen für Web-UI & `db2worm-service.log` sowie standardmäßig aktivierter Finish-Checkbox zum direkten Öffnen von `http://127.0.0.1:8742` bei interaktiven Installationen — voll still bei `/qn`) & portables `.zip` (inkl. `Start-DB2WORM.cmd`) mit SHA-256-verifiziertem offiziellem **7-Zip `26.06`**
  - **Linux (`x64`):** `.tar.gz` mit `db2wormd`, `db2worm-watch`, `db2worm-restore`, SHA-256-verifiziertem **`7zz` `26.06`** und gehärtetem `systemd`-Installer (`packaging/linux/install.sh`)
  - **`SHA256SUMS.txt`** für alle veröffentlichten Dateien
- **Multi-System-Docker-Testumgebung:** Echtes **MS SQL Server 2022**, **PostgreSQL 17**, **Samba SMB3** und **`db2worm-watch`** via [docker/docker-compose.test.yml](docker/docker-compose.test.yml) (Anleitung in [docker/README.md](docker/README.md)).
- **10-Job-CI-Qualitätsmatrix (`.github/workflows/ci.yml`):**
  - Cross-Platform-Builds, Clippy (`-D warnings`), Unit-, Integrations- & E2E-Chaos-Tests auf **`windows-latest`** und **`ubuntu-latest`**
  - **`>= 95 %` Zeilen-Testabdeckung** (`cargo-llvm-cov`) auf der gesamten Kern-, Ketten-, Speicher-, Katalog-, Alarm-, Watcher- & Restore-Logik
  - **Parallele Mutationstests über 7 kritische Crates** (`cargo-mutants`) mit **0 überlebenden Mutanten**

---

## Masterplan-Status (`1.0.0-rc.7`)

Alle 7 Phasen aus [docs/MASTERPLAN.md](docs/MASTERPLAN.md) sind vollständig umgesetzt und durch CI verifiziert:

- [x] **Phase 0:** Sicheres Rust-Fundament, Coverage- & Mutations-CI
- [x] **Phase 1:** `db2wormd` (Windows SCM & Linux `systemd`), SQLite-WAL-Katalog + NAS-Rekonstruktion, eingebettete Web-UI (`en`/`de`, Hell/Dunkel)
- [x] **Phase 2:** MS SQL `FULL`/`DIFF`/`LOG` + `VERIFYONLY` + Readiness-Guard + wochenweise `msdb`-Bereinigung + 7-Zip + Pure-Rust-SMB3 + Tailscale-Gate + geführter Cutover + `doctor`-CLI
- [x] **Phase 3:** Unabhängiger `db2worm-watch`-Daemon/Container, Bit-Rot-Cache, LSN-Lücken-Audit, Speicherprognose, Ketten-/WORM-Retention & `db2worm-notify`
- [x] **Phase 4:** Grafischer PITR-Assistent, portables `db2worm-restore`, automatische Restore-Tests + JSON-Export, Offline-E2E-Chaos-Suite, Docker-Stack & MSI-/Linux-Release-Pipeline
- [x] **Phase 5:** Gehärteter Linux-`systemd`-Installer, PostgreSQL (`pg_dump` + `globals.sql` + `pg_basebackup` + WAL-PITR) & Pure-Rust-AWS-SigV4-`S3ObjectLockBackend` (`ListObjectsV2` + Object Lock)
- [x] **Phase 6:** Ehrliche 7-Hersteller-`NasVendorProfile`-Matrix (Synology, UniFi ENAS vs. UNAS, TrueNAS, S3 Object Lock, generisches SMB3, Lokal/USB)

---

## Lizenz & Beiträge

- **Source-Available-Lizenz (kostenlos privat & zum Testen):** [PolyForm Noncommercial License 1.0.0](LICENSE) (`Copyright (c) 2026 Puma7`) — kostenlos für private Nutzung, nicht-kommerzielle Tests, Forschung, Bildung und gemeinnützige Organisationen.
- **Kommerzielle Lizenz (5 €/Monat pro Firma):** Für gewerbliche / geschäftliche Nutzung in Unternehmen ist eine kommerzielle Lizenz erforderlich — siehe [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md).
- **Beiträge:** Externe Beiträge werden **ausschließlich als GitHub Issues** angenommen (Fehlerberichte, Funktionswünsche und Architekturvorschläge) — siehe [CONTRIBUTING.md](CONTRIBUTING.md).
- **Sicherheit:** Sicherheitslücken bitte vertraulich über GitHub Security Advisories melden — siehe [SECURITY.md](SECURITY.md).
