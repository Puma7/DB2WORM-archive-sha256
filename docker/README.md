# DB2WORM Multi-System Test Environment

This Docker Compose stack spins up real local instances of **Microsoft SQL Server 2022**, **PostgreSQL 17**, a **Samba SMB3 NAS share**, and the **DB2WORM NAS Watcher (`db2worm-watch`)** for live integration testing.

> All ports bind strictly to `127.0.0.1` and use throwaway local test credentials. Never expose these containers to a public network.

## Quick Start

```bash
# Start MS SQL 2022, PostgreSQL 17, and Samba SMB3 NAS
docker compose -f docker/docker-compose.test.yml up -d

# Wait until MS SQL and PostgreSQL report healthy
docker compose -f docker/docker-compose.test.yml ps

# Create a starter config and test atomic SMB3 upload into _worm_probes/ (no DB needed)
cargo run -p db2worm-daemon -- init-config --output ./tmp-test.toml
# Edit ./tmp-test.toml (network_profile = "offline_lan", smb_unc = "\\\\127.0.0.1\\sqlbackup")
DB2WORM_SMB_PASSWORD="Db2Worm_Smb!2026" \
  cargo run -p db2worm-daemon -- test-storage --config ./tmp-test.toml

# Run the live 6-barrier pre-flight check (MS SQL / PostgreSQL / storage / secrets)
DB2WORM_7Z_PASSWORD="Test-Key-2026!" \
DB2WORM_SMB_PASSWORD="Db2Worm_Smb!2026" \
DB2WORM_MSSQL_PASSWORD="Db2Worm_Test!2026" \
DB2WORM_PG_PASSWORD="Db2Worm_Pg!2026" \
  cargo run -p db2worm-daemon -- doctor --config ./tmp-test.toml

# Run a single one-shot independent NAS audit via Docker watcher image (override interval to 0)
docker compose -f docker/docker-compose.test.yml --profile watch run --rm \
  -e DB2WORM_WATCH_INTERVAL_SECS=0 \
  watcher

# Tear down and clean up all test volumes
docker compose -f docker/docker-compose.test.yml down -v
rm -f ./tmp-test.toml
```
