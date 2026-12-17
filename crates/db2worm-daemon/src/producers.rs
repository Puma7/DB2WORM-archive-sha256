use std::path::{Path, PathBuf};

use async_trait::async_trait;
use db2worm_core::{
    BackupKind, DatabaseEngine, MsSqlLogicalFile, PgGlobalsStatus, SecretString,
    sanitize_identifier,
};
use db2worm_db_mssql::{
    CheckDbReport, MsSqlBackupOptions, MsSqlClient, MsSqlConfig, MsSqlStepRecovery,
    SqlCompressionArg, TargetDbState, build_mssql_restore_step_sql, evaluate_database_readiness,
};
use db2worm_db_postgres::{
    DEFAULT_POSTGRES_PORT, PgConfig, dump_database_and_verify, dump_globals_with_fallback,
    restore_database_and_verify,
};
use tracing::{info, warn};

use crate::config::DatabaseTargetConfig;
use crate::jobs::{
    BrokenChainBehavior, DbmsConnectionConfig, JobOptionsConfig, SqlServerCompressionMode,
};
use crate::pipeline::{BackupProducer, LiveRestoreVerifier, PipelineError, ProducedBackup};
use crate::standby::StandbyTargetExecutor;

/// Runtime per-job execution overrides passed to database backup producers (#89).
#[derive(Debug, Clone)]
pub struct ProducerExecutionOptions {
    pub encrypt_connection: bool,
    pub checksum: bool,
    pub verify_after_backup: bool,
    pub sql_compression: SqlServerCompressionMode,
    pub ignore_offline_databases: bool,
    pub broken_chain_behavior: BrokenChainBehavior,
    pub before_backup_sql: Option<String>,
    pub after_backup_sql: Option<String>,
    pub secrets_data_dir: Option<PathBuf>,
}

impl ProducerExecutionOptions {
    #[must_use]
    pub fn from_legacy_target(target: &DatabaseTargetConfig) -> Self {
        Self {
            encrypt_connection: true,
            checksum: true,
            verify_after_backup: true,
            sql_compression: if target.sql_compress {
                SqlServerCompressionMode::Compress
            } else {
                SqlServerCompressionMode::DoNotCompress
            },
            ignore_offline_databases: false,
            broken_chain_behavior: BrokenChainBehavior::GenerateWarning,
            before_backup_sql: None,
            after_backup_sql: None,
            secrets_data_dir: None,
        }
    }
}

fn resolve_db_secret(secrets_data_dir: Option<&Path>, key: &str) -> Option<SecretString> {
    if let Some(dir) = secrets_data_dir {
        crate::secrets::resolve_secret(dir, key)
    } else {
        std::env::var(key)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(SecretString::new)
    }
}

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

fn join_remote_server_path(base: &Path, child: &str) -> PathBuf {
    let base_str = base.to_string_lossy();
    if base_str.starts_with('/') {
        let trimmed = base_str.trim_end_matches('/');
        PathBuf::from(format!("{trimmed}/{child}"))
    } else {
        base.join(child)
    }
}

/// Resolves both daemon-side and SQL-Server-side absolute staging paths (#24, #103).
/// When `sql_server_staging_dir` is configured (e.g., remote host or Linux SQL container),
/// the per-operation leaf directory is appended using the target OS path separator.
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
            .and_then(|n| n.to_str())
            .ok_or_else(|| PipelineError::Producer("staging_dir missing leaf".to_string()))?;
        let server_op_dir = join_remote_server_path(server_root, op_leaf);
        Ok((abs_daemon, server_op_dir, server_root.clone()))
    } else {
        Ok((abs_daemon.clone(), abs_daemon, daemon_root))
    }
}

/// Live Microsoft SQL Server backup producer (`BACKUP` + `RESTORE VERIFYONLY` + `RESTORE HEADERONLY` + `FILELISTONLY`).
pub struct MsSqlBackupProducer {
    target: DatabaseTargetConfig,
    options: ProducerExecutionOptions,
}

impl MsSqlBackupProducer {
    pub fn new(target: DatabaseTargetConfig) -> Self {
        let options = ProducerExecutionOptions::from_legacy_target(&target);
        Self { target, options }
    }

    pub fn with_options(target: DatabaseTargetConfig, options: ProducerExecutionOptions) -> Self {
        Self { target, options }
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
            let pw = resolve_db_secret(self.options.secrets_data_dir.as_deref(), env_key)
                .ok_or_else(|| {
                    PipelineError::Producer(format!(
                        "MS SQL password '{env_key}' is not set in env or Secret Vault for '{}'",
                        self.target.name
                    ))
                })?;
            MsSqlConfig::with_sql_login(
                self.target.host.clone(),
                self.target.port,
                self.target.instance_name.clone(),
                user,
                pw,
            )
        };
        cfg.encrypt_connection = self.options.encrypt_connection;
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
        let mut effective_kind = backup_kind;
        if let Some(db_info) = dbs
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(database_name))
        {
            if self.options.ignore_offline_databases
                && !db_info.state.eq_ignore_ascii_case("ONLINE")
            {
                info!(
                    database = database_name,
                    state = %db_info.state,
                    "Skipping non-ONLINE database because ignore_offline_databases = true (#89)"
                );
                return Err(PipelineError::DatabaseSkippedOffline(format!(
                    "{database_name} (state={})",
                    db_info.state
                )));
            }
            evaluate_database_readiness(db_info, effective_kind)
                .map_err(|issue| PipelineError::Producer(issue.to_string()))?;
        }

        let (daemon_dir, server_dir, server_staging_root) =
            resolve_mssql_staging_paths(&self.target, staging_dir)?;
        std::fs::create_dir_all(&daemon_dir)?;

        // Detect competing foreign backup tools (e.g. SqlBak) scoped to this DB & stable staging root (#35, #89)!
        if matches!(effective_kind, BackupKind::Diff | BackupKind::Log) {
            let lookback_hours = if effective_kind == BackupKind::Diff {
                24
            } else {
                1
            };
            match client
                .check_foreign_backups(
                    Some(database_name),
                    &server_staging_root.to_string_lossy(),
                    lookback_hours,
                )
                .await
            {
                Ok(foreign) if !foreign.is_empty() => match self.options.broken_chain_behavior {
                    BrokenChainBehavior::GenerateWarning => {
                        warn!(
                            database = database_name,
                            foreign_count = foreign.len(),
                            "Detected recent non-copy-only foreign backup outside DB2WORM staging root"
                        );
                    }
                    BrokenChainBehavior::GenerateError => {
                        return Err(PipelineError::Producer(format!(
                            "Broken backup chain detected for '{database_name}': {} competing non-copy-only backup(s) found outside DB2WORM staging root (#89)",
                            foreign.len()
                        )));
                    }
                    BrokenChainBehavior::MakeFullBackup => {
                        warn!(
                            database = database_name,
                            foreign_count = foreign.len(),
                            "Broken backup chain detected; auto-upgrading backup tier to FULL per broken_chain_behavior = make_full_backup (#89)"
                        );
                        effective_kind = BackupKind::Full;
                    }
                },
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

        // Optional Before-Backup SQL script (#89)
        if let Some(ref pre_sql) = self.options.before_backup_sql
            && !pre_sql.trim().is_empty()
        {
            let scoped_sql = format!(
                "USE {};\n{}",
                db2worm_db_mssql::quote_ident(database_name)
                    .map_err(|e| PipelineError::Producer(e.to_string()))?,
                pre_sql
            );
            client
                .execute_sql_batch(&scoped_sql)
                .await
                .map_err(|e| PipelineError::Producer(format!("Before-backup SQL failed: {e}")))?;
        }

        let ext = effective_kind.native_mssql_extension();
        let file_name = format!(
            "{}_{}.{ext}",
            sanitize_identifier(database_name),
            effective_kind.as_str()
        );
        let server_file_path = join_remote_server_path(&server_dir, &file_name);
        let daemon_file_path = daemon_dir.join(&file_name);
        let server_out_str = server_file_path.to_string_lossy().into_owned();

        let sql_comp = match self.options.sql_compression {
            SqlServerCompressionMode::Compress => SqlCompressionArg::Compress,
            SqlServerCompressionMode::DoNotCompress => SqlCompressionArg::DoNotCompress,
            SqlServerCompressionMode::ServerDefault => SqlCompressionArg::ServerDefault,
        };
        let header = client
            .backup_with_options(
                database_name,
                effective_kind,
                &server_out_str,
                MsSqlBackupOptions {
                    copy_only,
                    compression: sql_comp,
                    checksum: self.options.checksum,
                    verify_after_backup: self.options.verify_after_backup,
                },
            )
            .await
            .map_err(|e| PipelineError::Producer(format!("MS SQL backup/verify failed: {e}")))?;

        // Optional After-Backup SQL script (#89)
        if let Some(ref post_sql) = self.options.after_backup_sql
            && !post_sql.trim().is_empty()
        {
            let scoped_sql = format!(
                "USE {};\n{}",
                db2worm_db_mssql::quote_ident(database_name)
                    .map_err(|e| PipelineError::Producer(e.to_string()))?,
                post_sql
            );
            client
                .execute_sql_batch(&scoped_sql)
                .await
                .map_err(|e| PipelineError::Producer(format!("After-backup SQL failed: {e}")))?;
        }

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
            backup_kind: effective_kind,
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
    options: ProducerExecutionOptions,
}

impl PostgresBackupProducer {
    pub fn new(target: DatabaseTargetConfig) -> Self {
        let options = ProducerExecutionOptions::from_legacy_target(&target);
        Self { target, options }
    }

    pub fn with_options(target: DatabaseTargetConfig, options: ProducerExecutionOptions) -> Self {
        Self { target, options }
    }

    pub fn build_pg_config(&self) -> Result<PgConfig, PipelineError> {
        let user = self.target.username.as_deref().ok_or_else(|| {
            PipelineError::Producer(format!(
                "PostgreSQL database '{}' requires `username`",
                self.target.name
            ))
        })?;
        let pw = if let Some(key) = self
            .target
            .password_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match resolve_db_secret(self.options.secrets_data_dir.as_deref(), key) {
                Some(secret) => Some(secret),
                None => {
                    return Err(PipelineError::Producer(format!(
                        "PostgreSQL password '{key}' is not set in env or Secret Vault for '{}'",
                        self.target.name
                    )));
                }
            }
        } else {
            resolve_db_secret(
                self.options.secrets_data_dir.as_deref(),
                "DB2WORM_DB_PASSWORD",
            )
        };
        let mut pg_cfg = PgConfig::new(
            self.target.host.clone(),
            self.target.port.unwrap_or(DEFAULT_POSTGRES_PORT),
            user,
            pw,
        );
        if !self.options.encrypt_connection {
            pg_cfg.ssl_mode = "disable".to_string();
        }
        pg_cfg.ca_cert_path = self.target.ca_cert_path.clone();
        Ok(pg_cfg)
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
    cleanup_mssql_msdb_history_with_data_dir(target, retention_days, None).await
}

pub async fn cleanup_mssql_msdb_history_with_data_dir(
    target: &DatabaseTargetConfig,
    retention_days: u32,
    secrets_data_dir: Option<&Path>,
) -> Result<usize, PipelineError> {
    if target.engine != DatabaseEngine::MsSql || retention_days == 0 {
        return Ok(0);
    }
    let mut opts = ProducerExecutionOptions::from_legacy_target(target);
    opts.secrets_data_dir = secrets_data_dir.map(Path::to_path_buf);
    let producer = MsSqlBackupProducer::with_options(target.clone(), opts);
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
    build_producer_with_options(target, ProducerExecutionOptions::from_legacy_target(target))
}

/// Builds a live database producer honoring full per-job execution overrides (#89).
pub fn build_producer_with_options(
    target: &DatabaseTargetConfig,
    options: ProducerExecutionOptions,
) -> Box<dyn BackupProducer> {
    match target.engine {
        DatabaseEngine::MsSql => {
            Box::new(MsSqlBackupProducer::with_options(target.clone(), options))
        }
        DatabaseEngine::PostgreSql => Box::new(PostgresBackupProducer::with_options(
            target.clone(),
            options,
        )),
    }
}

/// Live MS SQL / PostgreSQL executor powering automated Warm-Standby mirroring,
/// isolated `DBCC CHECKDB` verification, and Emergency Failover (`WITH RECOVERY`).
pub struct LiveStandbyExecutor {
    conn: DbmsConnectionConfig,
    data_dir: PathBuf,
}

impl LiveStandbyExecutor {
    #[must_use]
    pub fn new(conn: DbmsConnectionConfig, data_dir: PathBuf) -> Self {
        Self { conn, data_dir }
    }

    fn build_mssql_config(&self) -> Result<MsSqlConfig, String> {
        let dummy = self
            .conn
            .to_database_target("master", &JobOptionsConfig::default());
        let opts = ProducerExecutionOptions {
            encrypt_connection: self.conn.encrypt_connection,
            secrets_data_dir: Some(self.data_dir.clone()),
            ..ProducerExecutionOptions::from_legacy_target(&dummy)
        };
        MsSqlBackupProducer::with_options(dummy, opts)
            .build_client_config()
            .map_err(|e| e.to_string())
    }

    fn build_pg_config(&self) -> Result<PgConfig, String> {
        let dummy = self
            .conn
            .to_database_target("postgres", &JobOptionsConfig::default());
        let opts = ProducerExecutionOptions {
            encrypt_connection: self.conn.encrypt_connection,
            secrets_data_dir: Some(self.data_dir.clone()),
            ..ProducerExecutionOptions::from_legacy_target(&dummy)
        };
        PostgresBackupProducer::with_options(dummy, opts)
            .build_pg_config()
            .map_err(|e| e.to_string())
    }

    async fn connect_mssql(&self) -> Result<MsSqlClient, String> {
        let cfg = self.build_mssql_config()?;
        MsSqlClient::connect(&cfg)
            .await
            .map_err(|e| format!("MS SQL standby connect to '{}' failed: {e}", self.conn.name))
    }
}

#[async_trait]
impl StandbyTargetExecutor for LiveStandbyExecutor {
    async fn query_mssql_db_state(&self, db_name: &str) -> Result<TargetDbState, String> {
        let mut client = self.connect_mssql().await?;
        client
            .query_database_state(db_name)
            .await
            .map_err(|e| e.to_string())
    }

    async fn query_mssql_default_dirs(&self) -> Result<(String, String), String> {
        let mut client = self.connect_mssql().await?;
        client
            .query_default_data_paths()
            .await
            .map_err(|e| e.to_string())
    }

    async fn read_mssql_filelist(
        &self,
        server_backup_path: &str,
    ) -> Result<Vec<MsSqlLogicalFile>, String> {
        let mut client = self.connect_mssql().await?;
        client
            .read_backup_filelist(server_backup_path)
            .await
            .map_err(|e| e.to_string())
    }

    async fn disconnect_mssql_sessions(&self, db_name: &str) -> Result<(), String> {
        let mut client = self.connect_mssql().await?;
        client
            .disconnect_database_sessions(db_name)
            .await
            .map_err(|e| e.to_string())
    }

    async fn execute_mssql_sql(&self, sql: &str) -> Result<(), String> {
        let mut client = self.connect_mssql().await?;
        client
            .execute_sql_batch(sql)
            .await
            .map_err(|e| e.to_string())
    }

    async fn run_mssql_checkdb(&self, db_name: &str) -> Result<CheckDbReport, String> {
        let mut client = self.connect_mssql().await?;
        client.run_checkdb(db_name).await.map_err(|e| e.to_string())
    }

    async fn drop_mssql_database(&self, db_name: &str) -> Result<(), String> {
        let mut client = self.connect_mssql().await?;
        client
            .drop_database_if_exists(db_name)
            .await
            .map_err(|e| e.to_string())
    }

    async fn promote_mssql_database(&self, db_name: &str) -> Result<(), String> {
        let mut client = self.connect_mssql().await?;
        client
            .promote_standby_database(db_name)
            .await
            .map_err(|e| e.to_string())
    }

    fn translate_mssql_backup_path(&self, daemon_local_path: &Path, work_dir: &Path) -> String {
        let abs_local = if daemon_local_path.is_absolute() {
            daemon_local_path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|c| c.join(daemon_local_path))
                .unwrap_or_else(|_| daemon_local_path.to_path_buf())
        };
        let Some(ref server_root) = self.conn.sql_server_staging_dir else {
            return abs_local.to_string_lossy().into_owned();
        };
        let abs_work = if work_dir.is_absolute() {
            work_dir.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|c| c.join(work_dir))
                .unwrap_or_else(|_| work_dir.to_path_buf())
        };
        let op_leaf = abs_work
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("standby");
        let rel = abs_local
            .strip_prefix(&abs_work)
            .unwrap_or(&abs_local)
            .to_string_lossy();
        let root_str = server_root.to_string_lossy();
        if root_str.starts_with('/') {
            let clean_rel = rel.replace('\\', "/");
            format!(
                "{}/{op_leaf}/{}",
                root_str.trim_end_matches('/'),
                clean_rel.trim_start_matches('/')
            )
        } else {
            let clean_rel = rel.replace('/', "\\");
            format!(
                "{}\\{op_leaf}\\{}",
                root_str.trim_end_matches(['\\', '/']),
                clean_rel.trim_start_matches(['\\', '/'])
            )
        }
    }

    async fn restore_and_verify_postgres(
        &self,
        target_db: &str,
        dump_path: &Path,
        overwrite_existing: bool,
        drop_after: bool,
    ) -> Result<String, String> {
        let pg_cfg = self.build_pg_config()?;
        restore_database_and_verify(
            &pg_cfg,
            target_db,
            dump_path,
            overwrite_existing,
            drop_after,
        )
        .await
        .map_err(|e| e.to_string())
    }
}

/// Live `LiveRestoreVerifier` executing real isolated `RESTORE` + `DBCC CHECKDB` (MS SQL)
/// or `pg_restore` (PostgreSQL) with guaranteed cleanup for automated restore tests.
pub struct LiveDbRestoreVerifier {
    executor: LiveStandbyExecutor,
    relocate_data_dir: Option<PathBuf>,
}

impl LiveDbRestoreVerifier {
    #[must_use]
    pub fn new(
        conn: DbmsConnectionConfig,
        data_dir: PathBuf,
        relocate_data_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            executor: LiveStandbyExecutor::new(conn, data_dir),
            relocate_data_dir,
        }
    }
}

#[async_trait]
impl LiveRestoreVerifier for LiveDbRestoreVerifier {
    async fn verify_mssql_restore(
        &self,
        target_db: &str,
        steps: &[(BackupKind, String)],
        _script_sql: &str,
    ) -> Result<String, PipelineError> {
        if steps.is_empty() {
            return Err(PipelineError::Producer(
                "No backup files provided for live MS SQL restore verification".to_string(),
            ));
        }
        let work_root = Path::new(&steps[0].1)
            .parent()
            .and_then(Path::parent)
            .unwrap_or_else(|| Path::new("."));
        let (data_dir, log_dir) = if let Some(ref reloc) = self.relocate_data_dir {
            let s = reloc.to_string_lossy().trim().to_string();
            (s.clone(), s)
        } else {
            self.executor
                .query_mssql_default_dirs()
                .await
                .unwrap_or_else(|_| (r"C:\SQLRestore".to_string(), r"C:\SQLRestore".to_string()))
        };
        let first_server = self
            .executor
            .translate_mssql_backup_path(Path::new(&steps[0].1), work_root);
        let logical_files = self
            .executor
            .read_mssql_filelist(&first_server)
            .await
            .map_err(PipelineError::Producer)?;

        if self
            .executor
            .query_mssql_db_state(target_db)
            .await
            .unwrap_or(TargetDbState::NotFound)
            != TargetDbState::NotFound
        {
            let _ = self.executor.drop_mssql_database(target_db).await;
        }

        let inner = async {
            for (idx, (kind, local_path)) in steps.iter().enumerate() {
                let is_first = idx == 0;
                let is_last = idx + 1 == steps.len();
                let recovery = if is_last {
                    MsSqlStepRecovery::Recovery
                } else {
                    MsSqlStepRecovery::NoRecovery
                };
                let server_path = self
                    .executor
                    .translate_mssql_backup_path(Path::new(local_path), work_root);
                let sql = build_mssql_restore_step_sql(
                    target_db,
                    *kind,
                    &server_path,
                    &recovery,
                    is_first,
                    if is_first {
                        logical_files.as_slice()
                    } else {
                        &[]
                    },
                    Some(&data_dir),
                    Some(&log_dir),
                )
                .map_err(|e| PipelineError::Producer(e.to_string()))?;
                self.executor
                    .execute_mssql_sql(&sql)
                    .await
                    .map_err(PipelineError::Producer)?;
            }
            self.executor
                .run_mssql_checkdb(target_db)
                .await
                .map_err(PipelineError::Producer)
        }
        .await;

        // Always drop temporary restore-test DB even if restore or CHECKDB failed.
        if let Err(err) = self.executor.drop_mssql_database(target_db).await {
            warn!(target_db, error = %err, "Failed dropping temporary restore-test database");
        }

        let report = inner?;
        if !report.passed {
            return Err(PipelineError::Producer(format!(
                "DBCC CHECKDB corruption detected on '{target_db}' ({} issue(s)): {}",
                report.issues.len(),
                report.summary
            )));
        }
        Ok(report.summary)
    }

    async fn verify_postgres_restore(
        &self,
        target_db: &str,
        dump_path: &str,
        _globals_path: Option<&str>,
    ) -> Result<String, PipelineError> {
        self.executor
            .restore_and_verify_postgres(target_db, Path::new(dump_path), true, true)
            .await
            .map_err(PipelineError::Producer)
    }
}
