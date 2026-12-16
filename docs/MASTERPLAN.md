# Masterplan: `DB2WORM` — Open-Source Backup-Client in Rust für MS SQL & PostgreSQL auf WORM-Speicher

> **Projektname:** `DB2WORM` (`db2wormd`, `db2worm-watch`, `db2worm-restore`)
> **Repository:** <https://github.com/Puma7/DB2WORM>
> **Lizenz:** **MIT** (100 % Open Source, keine bezahlten Pro-/Enterprise-Editionen)
> **Kernversprechen:** *„Klein, einfach, robust — jederzeit nachweisbar wissen, bis zu welchem Zeitpunkt deine Datenbanken unveränderlich und tatsächlich wiederherstellbar gesichert sind, komplett ohne Cloud-Abo.“*

---

## 1. Leitprinzipien (KISS, Sicherheit, Robustheit)

1. **Keine eigene Backup-Engine, keine eigene Krypto:**
   * Sicherung & Prüfung machen die Datenbanken selbst (MS SQL: `BACKUP DATABASE/LOG`, `CHECKSUM`, `RESTORE VERIFYONLY`, `DBCC CHECKDB`; PostgreSQL: `pg_dump` / `pg_basebackup` + WAL).
   * Komprimierung & Verschlüsselung übernimmt das offizielle, per **SHA-256 hash-verifizierte `7zz`/`7z.exe`** (AES-256 inkl. Header-Verschlüsselung `-mhe=on`).
2. **Ein Binary, überall bedienbar:** Hintergrunddienst (`Windows Service` / `systemd`) mit **eingebetteter lokaler Web-UI** (Askama + HTMX auf `127.0.0.1`, reines `cargo build` ohne Node.js). Läuft auf Windows-Servern wie auf Headless-Linux identisch.
3. **Offenes, werkzeugunabhängiges Backup-Format:** Auf dem NAS liegen standardisierte `.7z`-Archive (enthalten unveränderte `.bak`/`.trn` bzw. PG-Dumps) + menschenlesbare `.manifest.json`-Dateien. Im Notfall genügt jedes Standard-7-Zip + SQL Server / PostgreSQL.
4. **SQLite ist niemals Single Point of Failure:** Der lokale Katalog lässt sich nach komplettem Serververlust in Sekunden vollständig aus den `.manifest.json`-Dateien auf dem NAS rekonstruieren.

---

## 2. Systemarchitektur

```mermaid
flowchart TB
    subgraph SRV["Datenbankserver (Windows Service / Linux systemd)"]
        UI["Eingebettete lokale Web-UI (Askama + HTMX, nur 127.0.0.1 + Auth)"]
        DAEMON["db2wormd (Rust Core, Scheduler, Disk-Guard, Prognose)"]
        CAT["Lokaler Katalog (SQLite WAL - aus NAS rekonstruierbar)"]
        DBMOD["Datenbankmodule (V1: MS SQL / V2: PostgreSQL)"]
        STAGE["Lokales Staging (.bak/.trn + Verify)"]
        SEVENZ["Hash-verifiziertes 7-Zip (AES-256 -mhe=on, CPU-Limit)"]
        SMB["Pure-Rust SMB3 Client (Zero OS-Mount)"]
        RESTORE["Wiederherstellung & automatischer Restore-Test"]
    end

    subgraph NET["Netzwerkprofil"]
        TS["Tailscale / Headscale (Pre-Flight-Gate) ODER Offline-LAN"]
    end

    subgraph NAS_BOX["NAS (V1: Synology DSM WriteOnce / später S3 & UniFi ENAS)"]
        WORM["WORM-Ordner (.7z + .manifest.json)"]
        WATCH["db2worm-watch (Unabhängiger Wächter-Container)"]
    end

    subgraph ALERT_CH["Unabhängige Alarmierung"]
        NOTIFY["SMTP / Webhook / Healthchecks.io / Uptime Kuma"]
    end

    UI <--> DAEMON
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

### Drei schlanke Binaries aus einem Rust-Workspace
1. **`db2wormd`** (Hauptdienst): Hintergrundservice + eingebettete lokale Web-UI (Askama + HTMX) + Scheduler + Backup/Verify/7z/SMB3 + Restore-Tests.
2. **`db2worm-watch`** (Unabhängiger Wächter): Winziges Rust-Binary / Docker-Image für das NAS. Prüft Manifest-Vollständigkeit, LSN-Lücken, **tatsächlichen WORM-Sperrstatus** und Aktualität — meldet Ausfälle selbst dann, wenn der DB-Server komplett tot ist (funktioniert 100 % offline/lokal).
3. **`db2worm-restore`** (Portabler Notfallmodus): Eigenständiges Einzel-Binary ohne Installation. Auf einem fremden Rechner starten → NAS verbinden → Schlüssel eingeben → Katalog aus Manifesten rekonstruieren → Zeitpunkt wiederherstellen.

---

## 3. Die 6 Sicherheitsbarrieren

1. **Tailscale-Pre-Flight-Gate (oder explizites Offline-LAN-Profil):**
   * Im Tailscale-Profil prüft `db2wormd` vor jedem Upload: Tunnel aktiv, Ziel-IP im Tailnet (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`), Peer online, **Windows Unattended Mode** aktiv und **Key-Expiry-Warnung** (`< 30 Tage`).
   * Im Offline-LAN-Profil läuft alles komplett ohne Internet mit erzwungener SMB3-Verschlüsselung & Signierung.
2. **Zero-OS-Mount über Pure-Rust SMB3 (`smb`):**
   * Kein `net use`, kein `mount.cifs`, kein gemountetes Laufwerk für Ransomware im Explorer, keine Windows-Fehler `1219` und keine abgerissenen SMB-Sessions zwischen `FULL` und `LOG`.
3. **Ehrliches 4-Stufen-WORM-Modell & atomares Schreibprotokoll:**
   * **Verified:** Konkreter Dateisperrstatus über `db2worm-watch` bzw. S3-`HeadObject` (V2) verifiziert.
   * **Configured:** Aktiver periodischer WORM-Probe-Test (Datei anlegen → Auto-Lock abwarten → Überschreiben & Löschen scheitern mit `ACCESS_DENIED`).
   * **SnapshotProtected:** NAS-Snapshots ohne echte Datei-WORM-Sperre (z. B. kleines UniFi UNAS, TrueNAS).
   * **Standard:** Generisches SMB-NAS ohne WORM (sichtbares Risiko-Banner).
   * **WORM-sicheres Schreiben:** Eindeutige Backup-ID (`ULID`), Packen erst nach lokalem `VERIFY`, Upload als `.7z.part`, Remote-Größenprüfung, atomares Rename nach `.7z` und abschließendes `.manifest.json`. **Circuit Breaker** stoppt ab `>= 3` gesperrten `.part`-Dateien.
4. **7-Zip AES-256 (`-mhe=on`) & Schlüssel-Schutz:**
   * Hash-verifiziertes offizielles `7zz`/`7z.exe`, CPU-Thread-Limit (`-mmt`), niedrige Prozesspriorität (`BELOW_NORMAL` / `nice 19`), moderates Level (`-mx=3`).
   * **Recovery-Key-Pflicht:** Jobs lassen sich erst aktivieren, nachdem die Sicherung des Schlüssels aktiv bestätigt wurde.
5. **Datenbank-, Speicher- & Aufbewahrungs-Schutz:**
   * **Dynamischer Disk-Guard** für `FULL`, `DIFF` und `LOG`.
   * **Vollständigkeits-, Recovery-Model- & Fremd-Backup-Guard (MS SQL):** Prüft gegen `sys.databases` und `msdb.dbo.backupset`, erkennt Pseudo-Simple-Mode neuer DBs und schützt vor parallelen Fremd-Backups inkl. geführtem Cutover.
   * **Wochenscheiben-Cleanup für `msdb`**, doppelte Löschsicherung (lokal nur löschen, wenn NAS-Datei noch existiert) und abhängigkeitsbewusste Retention + Speicherprognose.
6. **Automatische Wiederherstellungstests & intelligente Alarmierung:**
   * Periodischer Restore-Test auf isolierter Test-Instanz (Hash-Check → Entpacken → Restore inkl. leerer Nacht-Logs `FirstLSN == LastLSN` → `DBCC CHECKDB` + Top-20-Tabellenvergleich → RTO-Messung → Bericht).
   * Alarm-Deduplizierung, geplante Nachtfenster, automatische **„ENTWARNUNG“-Meldung** sowie Dead-Man’s-Switch (`PING_URL`) + `db2worm-watch`.

---

## 4. Roadmap

* **Phase 0 (Erledigt — `0.1.0-poc`):** Rust-Workspace (`db2worm-core`, `db2worm-archiver`, `db2worm-tailscale`, `db2worm-storage`, `db2worm-db-mssql`, `db2worm-cli`), 18 automatisierte Tests, PoC-CLI inkl. End-to-End-`self-test`.
* **Phase 1 (Fundament):** `db2wormd` (Windows Service), SQLite-Katalog + Manifest-Rekonstruktion, lokale Web-UI (Askama + HTMX) + Einrichtungs-Wizard.
* **Phase 2 (Backup-Kern):** MS SQL (SQL-Login & Windows-Auth) `FULL` / `DIFF` / `LOG` + `VERIFYONLY` + 7-Zip + Pure-Rust SMB3 + WORM-Probe + Tailscale-Gate + 1-Klick-Cutover.
* **Phase 3 (Wächter & Betrieb):** Unabhängiger NAS-Container `db2worm-watch`, LSN-Lückenprüfung, Speicherprognose, abhängigkeitsbewusste Retention, Alarmierung.
* **Phase 4 (Restore & V1.0-Release):** Grafischer Restore-Assistent (`STOPAT`), portables `db2worm-restore`, automatische Restore-Tests, Chaos-CI-Suite, Windows-Installer inkl. hash-verifiziertem 7-Zip.
* **Phase 5 (V2.0):** Linux (`systemd`, `.deb`/`.rpm`), PostgreSQL (`pg_dump` + später `pg_basebackup`/WAL), S3 Object Lock.
* **Phase 6 (V3.0):** Ubiquiti UniFi Drive (ENAS WORM vs. UNAS Snapshot-Modus), TrueNAS, USB-Offline-Kopie.
