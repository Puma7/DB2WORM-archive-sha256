use std::path::{Path, PathBuf};

use async_trait::async_trait;
use db2worm_core::{BackupKind, DatabaseEngine, SecretString, sanitize_identifier};
use db2worm_db_mssql::{MsSqlClient, MsSqlConfig, evaluate_database_readiness};
use db2worm_db_postgres::{
    DEFAULT_POSTGRES_PORT, PgConfig, dump_database_and_verify, dump_globals,
};
use tracing::{info, warn};

use crate::config::DatabaseTargetConfig;
use crate::pipeline::{BackupProducer, PipelineError, ProducedBackup};

/// Live Microsoft SQL Server backup producer (`BACKUP` + `RESTORE VERIFYONLY` + `RESTORE HEADERONLY`).
pub struct MsSqlBackupProducer {
    target: DatabaseTargetConfig,
}

impl MsSqlBackupProducer {
    pub fn new(target: DatabaseTargetConfig) -> Self {
        Self { target }
    }

    fn build_client_config(&self) -> Result<MsSqlConfig, PipelineError> {
        if self.target.windows_auth {
            return Ok(MsSqlConfig::with_windows_integrated(
                self.target.host.clone(),
                self.target.port,
                self.target.instance_name.clone(),
            ));
        }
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
        Ok(MsSqlConfig::with_sql_login(
            self.target.host.clone(),
            self.target.port,
            self.target.instance_name.clone(),
            user,
            SecretString::new(raw_pw),
        ))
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

        // Inspect sys.databases readiness (ONLINE, recovery model, pseudo-simple guard).
        if let Ok(dbs) = client.discover_databases().await
            && let Some(db_info) = dbs
                .iter()
                .find(|d| d.name.eq_ignore_ascii_case(database_name))
        {
            evaluate_database_readiness(db_info, backup_kind)
                .map_err(|issue| PipelineError::Producer(issue.to_string()))?;
        }

        // Detect competing foreign backup tools (e.g. SqlBak) before taking LOG/DIFF backups.
        if matches!(backup_kind, BackupKind::Diff | BackupKind::Log)
            && let Ok(foreign) = client
                .check_foreign_backups(&staging_dir.to_string_lossy(), 1)
                .await
            && !foreign.is_empty()
        {
            warn!(
                database = database_name,
                foreign_count = foreign.len(),
                "Detected recent foreign backup outside DB2WORM staging directory"
            );
        }

        let ext = backup_kind.native_mssql_extension();
        let file_name = format!(
            "{}_{}.{ext}",
            sanitize_identifier(database_name),
            backup_kind.as_str()
        );
        let out_path = staging_dir.join(&file_name);
        let out_str = out_path.to_string_lossy().into_owned();

        let header = client
            .backup_and_verify(
                database_name,
                backup_kind,
                &out_str,
                copy_only,
                self.target.sql_compress,
            )
            .await
            .map_err(|e| PipelineError::Producer(format!("MS SQL backup/verify failed: {e}")))?;

        let original_size_bytes = std::fs::metadata(&out_path)?.len();
        Ok(ProducedBackup {
            engine: DatabaseEngine::MsSql,
            database_name: database_name.to_string(),
            backup_kind,
            is_copy_only: header.is_copy_only,
            local_file_path: out_path,
            sidecar_files: Vec::new(),
            original_file_name: file_name,
            original_size_bytes,
            mssql_lsn: Some(header.to_manifest_lsn()),
        })
    }
}

/// Live PostgreSQL backup producer (`pg_dump -Fc -Z 0` + `pg_restore --list`, password via `PGPASSWORD` env).
pub struct PostgresBackupProducer {
    target: DatabaseTargetConfig,
}

impl PostgresBackupProducer {
    pub fn new(target: DatabaseTargetConfig) -> Self {
        Self { target }
    }

    fn build_pg_config(&self) -> Result<PgConfig, PipelineError> {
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

        // Also export cluster globals (`roles`, `tablespaces`) alongside the dump when permitted.
        let globals_path = staging_dir.join(format!(
            "{}_globals.sql",
            sanitize_identifier(database_name)
        ));
        let mut sidecar_files: Vec<PathBuf> = Vec::new();
        if let Err(err) = dump_globals(&pg_cfg, &globals_path).await {
            warn!(database = database_name, error = %err, "Optional pg_dumpall --globals-only skipped");
        } else {
            info!(database = database_name, path = %globals_path.display(), "Exported PostgreSQL cluster globals");
            sidecar_files.push(globals_path);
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
        })
    }
}

/// Runs weekly-slice `msdb` backup history cleanup for a configured MS SQL Server target.
pub async fn cleanup_mssql_msdb_history(
    target: &DatabaseTargetConfig,
    retention_days: u32,
) -> Result<usize, PipelineError> {
    if target.engine != DatabaseEngine::MsSql {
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
