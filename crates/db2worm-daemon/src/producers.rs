use std::path::{Path, PathBuf};

use async_trait::async_trait;
use db2worm_core::{
    BackupKind, DatabaseEngine, PgGlobalsStatus, SecretString, sanitize_identifier,
};
use db2worm_db_mssql::{MsSqlClient, MsSqlConfig, evaluate_database_readiness};
use db2worm_db_postgres::{
    DEFAULT_POSTGRES_PORT, PgConfig, dump_database_and_verify, dump_globals_with_fallback,
};
use tracing::{info, warn};

use crate::config::DatabaseTargetConfig;
use crate::pipeline::{BackupProducer, PipelineError, ProducedBackup};

/// Computes a stable source identity (`engine:host:port:instance:db`) so same-name or
/// normalization-colliding databases across hosts never merge into one timeline (#14).
#[must_use]
pub fn build_source_id(target: &DatabaseTargetConfig, database_name: &str) -> String {
    let eng = match target.engine {
        DatabaseEngine::MsSql => "mssql",
        DatabaseEngine::PostgreSql => "postgres",
    };
    let port = target
        .port
        .map(|p| p.to_string())
        .unwrap_or_else(|| "default".to_string());
    let inst = target.instance_name.as_deref().unwrap_or("-");
    format!("{eng}:{}:{port}:{inst}:{database_name}", target.host.trim())
}

/// Resolves both daemon-side and SQL-Server-side absolute staging paths (#24).
/// When `sql_server_staging_dir` is configured (e.g., remote host or Docker SQL container),
/// the per-operation leaf directory is appended cleanly under the server-side root.
pub fn resolve_mssql_staging_paths(
    target: &DatabaseTargetConfig,
    daemon_staging_dir: &Path,
) -> Result<(PathBuf, PathBuf, PathBuf), PipelineError> {
    let abs_daemon = if daemon_staging_dir.is_absolute() {
        daemon_staging_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(daemon_staging_dir)
    };
    let daemon_root = abs_daemon
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| abs_daemon.clone());

    if let Some(ref server_root) = target.sql_server_staging_dir {
        let op_leaf = abs_daemon
            .file_name()
            .ok_or_else(|| PipelineError::Producer("staging_dir missing leaf".to_string()))?;
        let server_op_dir = server_root.join(op_leaf);
        Ok((abs_daemon, server_op_dir, server_root.clone()))
    } else {
        Ok((abs_daemon.clone(), abs_daemon, daemon_root))
    }
}

/// Live Microsoft SQL Server backup producer (`BACKUP` + `RESTORE VERIFYONLY` + `RESTORE HEADERONLY` + `FILELISTONLY`).
pub struct MsSqlBackupProducer {
    target: DatabaseTargetConfig,
}

impl MsSqlBackupProducer {
    pub fn new(target: DatabaseTargetConfig) -> Self {
        Self { target }
    }

    pub fn build_client_config(&self) -> Result<MsSqlConfig, PipelineError> {
        let mut cfg = if self.target.windows_auth {
            MsSqlConfig::with_windows_integrated(
                self.target.host.clone(),
                self.target.port,
                self.target.instance_name.clone(),
            )
        } else {
            let user = self.target.username.as_deref().ok_or_else(|| {
                PipelineError::Producer(format!(
                    "MS SQL database '{}' requires `username` when `windows_auth = false`",
                    self.target.name
                ))
            })?;
            let env_key = self
                .target
                .password_env
                .as_deref()
                .unwrap_or("DB2WORM_DB_PASSWORD");
            let raw_pw = std::env::var(env_key).map_err(|_| {
                PipelineError::Producer(format!(
                    "MS SQL password env var '{env_key}' is not set for '{}'",
                    self.target.name
                ))
            })?;
            MsSqlConfig::with_sql_login(
                self.target.host.clone(),
                self.target.port,
                self.target.instance_name.clone(),
                user,
                SecretString::new(raw_pw),
            )
        };
        cfg.trust_server_certificate = self.target.trust_server_certificate;
        cfg.ca_cert_path = self.target.ca_cert_path.clone();
        Ok(cfg)
    }
}

#[async_trait]
impl BackupProducer for MsSqlBackupProducer {
    async fn produce_backup(
        &self,
        database_name: &str,
        backup_kind: BackupKind,
        copy_only: bool,
        staging_dir: &Path,
    ) -> Result<ProducedBackup, PipelineError> {
        let cfg = self.build_client_config()?;
        let mut client = MsSqlClient::connect(&cfg)
            .await
            .map_err(|e| PipelineError::Producer(format!("MS SQL connect failed: {e}")))?;

        // Inspect sys.databases readiness (ONLINE, recovery model, master DIFF guard, pseudo-simple guard).
        let dbs = client.discover_databases().await.map_err(|e| {
            PipelineError::Producer(format!("MS SQL discover_databases failed: {e}"))
        })?;
        if let Some(db_info) = dbs
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(database_name))
        {
            evaluate_database_readiness(db_info, backup_kind)
                .map_err(|issue| PipelineError::Producer(issue.to_string()))?;
        }

        let (daemon_dir, server_dir, server_staging_root) =
            resolve_mssql_staging_paths(&self.target, staging_dir)?;
        std::fs::create_dir_all(&daemon_dir)?;

        // Detect competing foreign backup tools (e.g. SqlBak) scoped to this DB & stable staging root (#35)!
        if matches!(backup_kind, BackupKind::Diff | BackupKind::Log) {
            match client
                .check_foreign_backups(
                    Some(database_name),
                    &server_staging_root.to_string_lossy(),
                    1,
                )
                .await
            {
                Ok(foreign) if !foreign.is_empty() => {
                    warn!(
                        database = database_name,
                        foreign_count = foreign.len(),
                        "Detected recent non-copy-only foreign backup outside DB2WORM staging root"
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    warn!(
                        database = database_name,
                        error = %err,
                        "Foreign backup history check unavailable (msdb query failed)"
                    );
                }
            }
        }

        let ext = backup_kind.native_mssql_extension();
        let file_name = format!(
            "{}_{}.{ext}",
            sanitize_identifier(database_name),
            backup_kind.as_str()
        );
        let server_file_path = server_dir.join(&file_name);
        let daemon_file_path = daemon_dir.join(&file_name);
        let server_out_str = server_file_path.to_string_lossy().into_owned();

        let header = client
            .backup_and_verify(
                database_name,
                backup_kind,
                &server_out_str,
                copy_only,
                self.target.sql_compress,
            )
            .await
            .map_err(|e| PipelineError::Producer(format!("MS SQL backup/verify failed: {e}")))?;

        let original_size_bytes = std::fs::metadata(&daemon_file_path)
            .map_err(|e| {
                PipelineError::Producer(format!(
                    "SQL Server wrote '{}' but daemon cannot read '{}' (check shared staging / sql_server_staging_dir, #24): {e}",
                    server_file_path.display(),
                    daemon_file_path.display()
                ))
            })?
            .len();

        Ok(ProducedBackup {
            engine: DatabaseEngine::MsSql,
            database_name: database_name.to_string(),
            backup_kind,
            is_copy_only: header.is_copy_only,
            local_file_path: daemon_file_path,
            sidecar_files: Vec::new(),
            original_file_name: file_name,
            original_size_bytes,
            mssql_lsn: Some(header.to_manifest_lsn()),
            source_id: Some(build_source_id(&self.target, database_name)),
            pg_globals_status: None,
        })
    }
}

/// Live PostgreSQL backup producer (`pg_dump -Fc -Z 0` + `pg_restore --file <null>`, password via `PGPASSWORD` env).
pub struct PostgresBackupProducer {
    target: DatabaseTargetConfig,
}

impl PostgresBackupProducer {
    pub fn new(target: DatabaseTargetConfig) -> Self {
        Self { target }
    }

    pub fn build_pg_config(&self) -> Result<PgConfig, PipelineError> {
        let user = self.target.username.as_deref().ok_or_else(|| {
            PipelineError::Producer(format!(
                "PostgreSQL database '{}' requires `username`",
                self.target.name
            ))
        })?;
        let pw = self
            .target
            .password_env
            .as_deref()
            .and_then(|key| std::env::var(key).ok())
            .map(SecretString::new);
        Ok(PgConfig::new(
            self.target.host.clone(),
            self.target.port.unwrap_or(DEFAULT_POSTGRES_PORT),
            user,
            pw,
        ))
    }
}

#[async_trait]
impl BackupProducer for PostgresBackupProducer {
    async fn produce_backup(
        &self,
        database_name: &str,
        backup_kind: BackupKind,
        copy_only: bool,
        staging_dir: &Path,
    ) -> Result<ProducedBackup, PipelineError> {
        let pg_cfg = self.build_pg_config()?;
        let file_name = format!(
            "{}_{}.dump",
            sanitize_identifier(database_name),
            backup_kind.as_str()
        );
        let out_path = staging_dir.join(&file_name);

        dump_database_and_verify(&pg_cfg, database_name, &out_path)
            .await
            .map_err(|e| PipelineError::Producer(format!("PostgreSQL dump/verify failed: {e}")))?;

        // Export cluster globals (`roles`, `tablespaces`) with restricted `--no-role-passwords` fallback
        // and record exact outcome in the manifest (#72).
        let globals_path = staging_dir.join(format!(
            "{}_globals.sql",
            sanitize_identifier(database_name)
        ));
        let mut sidecar_files: Vec<PathBuf> = Vec::new();
        let globals_status = dump_globals_with_fallback(&pg_cfg, &globals_path)
            .await
            .unwrap_or_else(|e| PgGlobalsStatus::Missing {
                reason: e.to_string(),
            });

        match &globals_status {
            PgGlobalsStatus::Included | PgGlobalsStatus::IncludedNoRolePasswords => {
                info!(
                    database = database_name,
                    status = ?globals_status,
                    path = %globals_path.display(),
                    "Exported PostgreSQL cluster globals"
                );
                sidecar_files.push(globals_path);
            }
            PgGlobalsStatus::Missing { reason } => {
                warn!(
                    database = database_name,
                    reason = %reason,
                    "PostgreSQL cluster globals could not be exported; recorded in manifest"
                );
                if self.target.require_pg_globals {
                    return Err(PipelineError::Producer(format!(
                        "PostgreSQL globals export failed for '{}' and `require_pg_globals = true`: {reason}",
                        database_name
                    )));
                }
            }
            PgGlobalsStatus::Skipped => {}
        }

        let original_size_bytes = std::fs::metadata(&out_path)?.len();
        Ok(ProducedBackup {
            engine: DatabaseEngine::PostgreSql,
            database_name: database_name.to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: copy_only,
            local_file_path: out_path,
            sidecar_files,
            original_file_name: file_name,
            original_size_bytes,
            mssql_lsn: None,
            source_id: Some(build_source_id(&self.target, database_name)),
            pg_globals_status: Some(globals_status),
        })
    }
}

/// Runs weekly-slice `msdb` backup history cleanup for a configured MS SQL Server target
/// ONLY when explicitly enabled via `msdb_cleanup_retention_days` (#36).
pub async fn cleanup_mssql_msdb_history(
    target: &DatabaseTargetConfig,
    retention_days: u32,
) -> Result<usize, PipelineError> {
    if target.engine != DatabaseEngine::MsSql || retention_days == 0 {
        return Ok(0);
    }
    let producer = MsSqlBackupProducer::new(target.clone());
    let cfg = producer.build_client_config()?;
    let mut client = MsSqlClient::connect(&cfg).await.map_err(|e| {
        PipelineError::Producer(format!("MS SQL connect for msdb cleanup failed: {e}"))
    })?;
    client
        .cleanup_msdb_history_weekly(i64::from(retention_days))
        .await
        .map_err(|e| PipelineError::Producer(format!("msdb weekly cleanup failed: {e}")))
}

/// Builds the appropriate live database producer for a configured `DatabaseTargetConfig`.
pub fn build_producer(target: &DatabaseTargetConfig) -> Box<dyn BackupProducer> {
    match target.engine {
        DatabaseEngine::MsSql => Box::new(MsSqlBackupProducer::new(target.clone())),
        DatabaseEngine::PostgreSql => Box::new(PostgresBackupProducer::new(target.clone())),
    }
}
