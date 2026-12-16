# Contributing to DB2WORM

Thank you for your interest in **DB2WORM**!

## External Contributions: Issues Only

External contributions are accepted **exclusively as GitHub Issues** (bug reports, feature requests, security hardening ideas, or architectural proposals).

* **Pull Requests are created only by the internal team and its agents.**
* Accepted community proposals are implemented internally and linked directly to the originating GitHub Issue.
* External Pull Requests may be closed with a link to an Issue so the idea can be tracked and implemented cleanly.

## License

DB2WORM is licensed under the **MIT License** (see [LICENSE](LICENSE)).

## Quality Bar (Internal Team & Agents)

Every change must satisfy the standards in [AGENTS.md](AGENTS.md):

1. Dedicated branch per task (`feature/*`, `fix/*`, `chore/*`) — never push directly to `main`.
2. Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
3. **English** primary language for all code, messages, and docs (with German `de` i18n fallback).
4. **Green Build + Quality Gates:**
   ```powershell
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo llvm-cov --workspace --fail-under-lines 95
   cargo mutants --workspace
   ```
5. Never commit secrets, real IPs, credentials, or backup files.

---

### Kurzfassung (Deutsch / Fallback)

Externe Beiträge zu **DB2WORM** werden ausschließlich als **GitHub Issues** angenommen. Pull Requests werden nur vom internen Team und dessen Agenten erstellt und mit dem jeweiligen Issue verknüpft. Das Projekt steht unter der **MIT-Lizenz** ([LICENSE](LICENSE)); alle verbindlichen Entwicklungs- und Teststandards stehen in [AGENTS.md](AGENTS.md).
