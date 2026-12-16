# Contributing to DB2Worm

Vielen Dank für dein Interesse an **DB2Worm**!

## Lizenz & Urheberrecht

DB2Worm steht unter der **MIT License** (siehe `LICENSE`).

* Alle Beiträge werden unter derselben Lizenz (`MIT`) eingereicht.
* Mitwirkende bestätigen per **Developer Certificate of Origin (DCO)** (`git commit -s`), dass sie berechtigt sind, ihren Beitrag unter der Projektlizenz einzureichen.

## Entwicklungs-Standards

1. **KISS & YAGNI:** Verständlicher, modularer Code schlägt clevere Abstraktionen.
2. **Branching:** Niemals direkt auf `main` arbeiten (`feature/*`, `fix/*`, `chore/*`).
3. **Conventional Commits:** `feat:`, `fix:`, `docs:`, `test:`, `chore:`.
4. **Green Build vor jedem PR:**
   ```powershell
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
5. **Keine Secrets committen:** Zugangsdaten, `.bak`/`.trn`/`.7z`-Dateien und lokale Testdaten bleiben strikt außerhalb von Git.
