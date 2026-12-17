# DB2WORM Multi-System Test Environment

This Docker Compose stack spins up real local instances of **Microsoft SQL Server 2022**, **PostgreSQL 17**, a **Samba SMB3 NAS share**, and the **DB2WORM NAS Watcher (`db2worm-watch`)** for live integration testing.

> All ports bind strictly to `127.0.0.1` and use throwaway local test credentials. Never expose these containers to a public network.

## Quick Start

```bash
# Start MS SQL 2022, PostgreSQL 17, and Samba SMB3 NAS
docker compose -f docker/docker-compose.test.yml up -d

# Wait until MS SQL and PostgreSQL report healthy
docker compose -f docker/docker-compose.test.yml ps

# Verify MS SQL connectivity with db2worm-poc (passwords passed via environment variables, never CLI args)
DB2WORM_MSSQL_PASSWORD="Db2Worm_Test!2026" \
  cargo run -p db2worm-cli -- test-mssql \
    --host 127.0.0.1 \
    --port 14330 \
    --username sa \
    --trust-server-certificate

# Verify SMB3 upload & active WORM probe against the Samba container (writes strictly under _worm_probes)
DB2WORM_SMB_PASSWORD="Db2Worm_Smb!2026" \
  cargo run -p db2worm-cli -- test-smb \
    --unc "\\\\127.0.0.1\\sqlbackup" \
    --username sqlbackup

# Run a single one-shot independent NAS audit via Docker watcher image (override interval to 0)
docker compose -f docker/docker-compose.test.yml --profile watch run --rm \
  -e DB2WORM_WATCH_INTERVAL_SECS=0 \
  watcher

# Tear down and clean up all test volumes
docker compose -f docker/docker-compose.test.yml down -v
```
