# DB2WORM Multi-System Test Environment

This Docker Compose stack spins up real local instances of **Microsoft SQL Server 2022** (`127.0.0.1:14330`), **PostgreSQL 17** (`127.0.0.1:54320`), a **Samba SMB3 NAS share** (`127.0.0.1:4450`), and the **DB2WORM NAS Watcher (`db2worm-watch`)** for live integration testing.

> All ports bind strictly to `127.0.0.1` and use throwaway local test credentials. Never expose these containers to a public network.
>
> **Note on SMB port:** `Smb3StorageBackend` connects on standard SMB port `445`. To avoid colliding with a host OS SMB service, `docker-compose.test.yml` publishes Samba on `127.0.0.1:4450` (for container-to-container tests on port 445, or remap `127.0.0.1:445:445` locally if port 445 is free). For fast host-side testing against MS SQL & PostgreSQL below, use `local_path`.

## Quick Start

```bash
# 1. Start MS SQL 2022, PostgreSQL 17, and Samba SMB3 NAS
docker compose -f docker/docker-compose.test.yml up -d
docker compose -f docker/docker-compose.test.yml ps

# 2. Generate a starter config and configure Offline LAN + local_path + Docker DB targets
cargo run -p db2worm-daemon -- init-config --output ./tmp-test.toml
# In ./tmp-test.toml set:
#   network_profile = "offline_lan"
#   [storage] local_path = "./tmp-nas"  (and comment out smb_unc)
#   [[databases]] name = "db2worm_test", engine = "postgresql", host = "127.0.0.1", port = 54320, username = "postgres", password_env = "DB2WORM_PG_PASSWORD"
#   [[databases]] name = "master", engine = "mssql", host = "127.0.0.1", port = 14330, username = "sa", password_env = "DB2WORM_MSSQL_PASSWORD", trust_server_certificate = true

# 3. Verify atomic storage upload & SHA-256 read-back into _worm_probes/ (no DB needed)
cargo run -p db2worm-daemon -- test-storage --config ./tmp-test.toml

# 4. Run the live 6-barrier pre-flight check (MS SQL, PostgreSQL, storage & secrets)
DB2WORM_7Z_PASSWORD="Test-Key-2026!" \
DB2WORM_MSSQL_PASSWORD="Db2Worm_Test!2026" \
DB2WORM_PG_PASSWORD="Db2Worm_Pg!2026" \
  cargo run -p db2worm-daemon -- doctor --config ./tmp-test.toml

# 5. Run a single one-shot independent NAS audit via Docker watcher image (override interval to 0)
docker compose -f docker/docker-compose.test.yml --profile watch run --rm \
  -e DB2WORM_WATCH_INTERVAL_SECS=0 \
  watcher

# 6. Tear down and clean up all test volumes
docker compose -f docker/docker-compose.test.yml down -v
rm -rf ./tmp-test.toml ./tmp-nas
```
