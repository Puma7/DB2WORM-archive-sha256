use std::time::Duration;

use chrono::{DateTime, NaiveDateTime, Utc};
use db2worm_core::{BackupKind, MsSqlLogicalFile};
use tiberius::{AuthMethod, Client, Config, EncryptionLevel, Row, SqlBrowser};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};
use tracing::info;
use uuid::Uuid;

use crate::chain::BackupHeaderInfo;
use crate::config::{DEFAULT_MSSQL_PORT, MsSqlAuth, MsSqlConfig};
use crate::error::MsSqlError;
use crate::sql::{
    CheckDbIssue, CheckDbReport, DatabaseInfo, ForeignBackupRecord, MsSqlBackupOptions,
    SqlCompressionArg, SqlServiceInfo, TargetDbState, build_mssql_checkdb_sql,
    build_mssql_drop_db_sql, build_mssql_kick_sessions_sql, build_mssql_promote_sql,
    build_sql_like_prefix_pattern, decode_backup_type_code, evaluate_checkdb_rows,
    naive_server_local_to_utc, quote_ident, quote_literal,
};

pub struct MsSqlClient {
    inner: Client<Compat<TcpStream>>,
    metadata_timeout: Duration,
    backup_timeout: Duration,
}

impl MsSqlClient {
    pub async fn connect(cfg: &MsSqlConfig) -> Result<Self, MsSqlError> {
        let connect_timeout_secs = cfg.connect_timeout_secs.max(1);
        let connect_timeout = Duration::from_secs(connect_timeout_secs);
        let mut tcfg = Config::new();
        tcfg.host(&cfg.host);
        if let Some(port) = cfg.port {
            tcfg.port(port);
        } else if cfg.instance_name.is_none() {
            tcfg.port(DEFAULT_MSSQL_PORT);
        }
        if let Some(instance) = &cfg.instance_name {
            tcfg.instance_name(instance);
        }
        tcfg.encryption(if cfg.encrypt_connection {
            EncryptionLevel::Required
        } else {
            EncryptionLevel::Off
        });
        if cfg.trust_server_certificate {
            tcfg.trust_cert();
        } else if let Some(ca_path) = &cfg.ca_cert_path {
            tcfg.trust_cert_ca(ca_path.to_string_lossy().as_ref());
        }
        if let Some(ref cert_host) = cfg.hostname_in_certificate
            && !cert_host.trim().is_empty()
        {
            tcfg.hostname_in_certificate(cert_host.trim());
        }
        // Always connect to `master` so RESTORE / DROP / CHECKDB never hold a lock on a target DB (#113).
        tcfg.database("master");
        tcfg.application_name("DB2Worm");

        match &cfg.auth {
            MsSqlAuth::SqlLogin { username, password } => {
                tcfg.authentication(AuthMethod::sql_server(username, password.expose()));
            }
            MsSqlAuth::WindowsIntegrated => {
                #[cfg(windows)]
                {
                    tcfg.authentication(AuthMethod::Integrated);
                }
                #[cfg(not(windows))]
                {
                    return Err(MsSqlError::UnsupportedAuth(
                        "WindowsIntegrated requires Windows SSPI (or GSSAPI feature on Unix)"
                            .to_string(),
                    ));
                }
            }
            MsSqlAuth::WindowsCredentials { username, password } => {
                #[cfg(windows)]
                {
                    tcfg.authentication(AuthMethod::windows(username, password.expose()));
                }
                #[cfg(not(windows))]
                {
                    let _ = (username, password);
                    return Err(MsSqlError::UnsupportedAuth(
                        "WindowsCredentials requires Windows SSPI".to_string(),
                    ));
                }
            }
        }

        let inner = tokio::time::timeout(connect_timeout, async {
            // Only invoke UDP SQL Server Browser when instance_name is set WITHOUT an explicit static port (#103).
            let use_browser = cfg.instance_name.is_some() && cfg.port.is_none();
            let tcp = connect_tcp(&tcfg, use_browser).await?;
            tcp.set_nodelay(true)?;
            let client = Client::connect(tcfg, tcp.compat_write()).await?;
            Ok::<_, MsSqlError>(client)
        })
        .await
        .map_err(|_| MsSqlError::Timeout {
            operation: format!("connect({})", cfg.host),
            timeout_secs: connect_timeout_secs,
        })??;

        Ok(Self {
            inner,
            metadata_timeout: Duration::from_secs(cfg.metadata_timeout_secs.max(1)),
            backup_timeout: Duration::from_secs(cfg.backup_timeout_secs.max(1)),
        })
    }

    /// Checks whether the connected login has BOTH `BACKUP DATABASE` and `BACKUP LOG` permissions on `db_name` (#64, #103).
    pub async fn check_backup_privileges(&mut self, db_name: &str) -> Result<bool, MsSqlError> {
        let q_db = quote_literal(db_name)?;
        let timeout_secs = self.metadata_timeout.as_secs();
        let sql = format!(
            "SELECT CAST(CASE WHEN ISNULL(IS_SRVROLEMEMBER('sysadmin'), 0) = 1 \
             OR (ISNULL(HAS_PERMS_BY_NAME({q_db}, 'DATABASE', 'BACKUP DATABASE'), 0) = 1 \
                 AND ISNULL(HAS_PERMS_BY_NAME({q_db}, 'DATABASE', 'BACKUP LOG'), 0) = 1) \
             THEN 1 ELSE 0 END AS int) AS can_backup;"
        );
        let row = tokio::time::timeout(self.metadata_timeout, async {
            self.inner.simple_query(sql).await?.into_row().await
        })
        .await
        .map_err(|_| MsSqlError::Timeout {
            operation: "check_backup_privileges".to_string(),
            timeout_secs,
        })??
        .ok_or_else(|| MsSqlError::MissingBackupHeader("check_backup_privileges".to_string()))?;
        Ok(row.try_get::<i32, _>("can_backup")?.unwrap_or(0) == 1)
    }

    /// Queries SQL Server version string and current login info.
    pub async fn server_banner(&mut self) -> Result<(String, String, bool), MsSqlError> {
        let timeout_secs = self.metadata_timeout.as_secs();
        let row = tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(
                    "SELECT CAST(@@VERSION AS nvarchar(4000)) AS ver, \
                     CAST(SUSER_SNAME() AS nvarchar(256)) AS login_name, \
                     CAST(ISNULL(IS_SRVROLEMEMBER('sysadmin'), 0) AS int) AS is_sysadmin;",
                )
                .await?
                .into_row()
                .await
        })
        .await
        .map_err(|_| MsSqlError::Timeout {
            operation: "server_banner".to_string(),
            timeout_secs,
        })??
        .ok_or_else(|| MsSqlError::MissingBackupHeader("server_banner".to_string()))?;

        let ver = row
            .try_get::<&str, _>("ver")?
            .unwrap_or("unknown")
            .to_string();
        let login = row
            .try_get::<&str, _>("login_name")?
            .unwrap_or("unknown")
            .to_string();
        let is_sysadmin = row.try_get::<i32, _>("is_sysadmin")?.unwrap_or(0) == 1;
        Ok((ver, login, is_sysadmin))
    }

    /// Queries the SQL Server instance's exact local UTC offset in minutes via `DATEPART(TZOFFSET, SYSDATETIMEOFFSET())`
    /// (free of `DATEDIFF` minute-boundary jitter, #22, #41, #103).
    pub async fn server_utc_offset_minutes(&mut self) -> Result<i32, MsSqlError> {
        let timeout_secs = self.metadata_timeout.as_secs();
        let row = tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query("SELECT CAST(DATEPART(TZOFFSET, SYSDATETIMEOFFSET()) AS int) AS off;")
                .await?
                .into_row()
                .await
        })
        .await
        .map_err(|_| MsSqlError::Timeout {
            operation: "server_utc_offset_minutes".to_string(),
            timeout_secs,
        })??
        .ok_or_else(|| MsSqlError::MissingBackupHeader("server_utc_offset".to_string()))?;
        Ok(row.try_get::<i32, _>("off")?.unwrap_or(0))
    }

    /// Lists online databases with their recovery model, data size, and pseudo-simple detection
    /// across both `FULL` (1) and `BULK_LOGGED` (2), avoiding non-sysadmin NULL false positives (#40).
    pub async fn discover_databases(&mut self) -> Result<Vec<DatabaseInfo>, MsSqlError> {
        let timeout_secs = self.metadata_timeout.as_secs();
        let rows = tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(
                    "SELECT d.name, d.recovery_model_desc, d.state_desc, \
                     ISNULL((SELECT SUM(CAST(mf.size AS bigint)) * 8192 \
                             FROM sys.master_files AS mf \
                             WHERE mf.database_id = d.database_id AND mf.type = 0), 0) AS data_bytes, \
                     CASE WHEN d.recovery_model IN (1, 2) \
                               AND r.database_id IS NOT NULL \
                               AND r.last_log_backup_lsn IS NULL THEN 1 ELSE 0 END AS pseudo_simple \
                     FROM sys.databases AS d \
                     LEFT JOIN sys.database_recovery_status AS r ON r.database_id = d.database_id \
                     WHERE d.name <> N'tempdb' AND d.source_database_id IS NULL \
                     ORDER BY d.name;",
                )
                .await?
                .into_first_result()
                .await
        })
        .await
        .map_err(|_| MsSqlError::Timeout {
            operation: "discover_databases".to_string(),
            timeout_secs,
        })??;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(DatabaseInfo {
                name: row
                    .try_get::<&str, _>("name")?
                    .unwrap_or_default()
                    .to_string(),
                recovery_model: row
                    .try_get::<&str, _>("recovery_model_desc")?
                    .unwrap_or_default()
                    .to_string(),
                state: row
                    .try_get::<&str, _>("state_desc")?
                    .unwrap_or_default()
                    .to_string(),
                data_size_bytes: row
                    .try_get::<i64, _>("data_bytes")?
                    .unwrap_or(0)
                    .max(0)
                    .cast_unsigned(),
                is_pseudo_simple: row.try_get::<i32, _>("pseudo_simple")?.unwrap_or(0) == 1,
            });
        }
        Ok(out)
    }

    /// Reads actual Windows service accounts from `sys.dm_server_services` (eliminates hardcoded `NT SERVICE\...` bugs).
    pub async fn inspect_server_services(&mut self) -> Result<Vec<SqlServiceInfo>, MsSqlError> {
        let timeout_secs = self.metadata_timeout.as_secs();
        let rows = tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(
                    "SELECT servicename, service_account, status_desc, startup_type_desc \
                     FROM sys.dm_server_services;",
                )
                .await?
                .into_first_result()
                .await
        })
        .await
        .map_err(|_| MsSqlError::Timeout {
            operation: "inspect_server_services".to_string(),
            timeout_secs,
        })??;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(SqlServiceInfo {
                service_name: row
                    .try_get::<&str, _>("servicename")?
                    .unwrap_or_default()
                    .to_string(),
                service_account: row
                    .try_get::<&str, _>("service_account")?
                    .unwrap_or_default()
                    .to_string(),
                status: row
                    .try_get::<&str, _>("status_desc")?
                    .unwrap_or_default()
                    .to_string(),
                startup_type: row
                    .try_get::<&str, _>("startup_type_desc")?
                    .unwrap_or_default()
                    .to_string(),
            });
        }
        Ok(out)
    }

    /// Detects competing non-copy-only foreign backups (e.g. SqlBak) for `database_name` (or all DBs when `None`)
    /// writing outside the stable `own_staging_root` within the last `lookback_hours` (#35).
    pub async fn check_foreign_backups(
        &mut self,
        database_name: Option<&str>,
        own_staging_root: &str,
        lookback_hours: i32,
    ) -> Result<Vec<ForeignBackupRecord>, MsSqlError> {
        let like_pattern = build_sql_like_prefix_pattern(own_staging_root);
        let db_filter = database_name.unwrap_or("");
        let timeout_secs = self.metadata_timeout.as_secs();
        let rows = tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .query(
                    "SELECT TOP (50) b.database_name, b.type, m.physical_device_name, \
                     CONVERT(nvarchar(30), b.backup_finish_date, 126) AS finish_iso, \
                     CAST(b.is_copy_only AS bit) AS is_copy_only \
                     FROM msdb.dbo.backupset AS b WITH (NOLOCK) \
                     JOIN msdb.dbo.backupmediafamily AS m WITH (NOLOCK) ON m.media_set_id = b.media_set_id \
                     WHERE b.backup_finish_date > DATEADD(HOUR, -@P1, GETDATE()) \
                       AND b.is_copy_only = 0 \
                       AND (@P3 = N'' OR b.database_name = @P3) \
                       AND m.physical_device_name NOT LIKE @P2 ESCAPE N'!' \
                     ORDER BY b.backup_finish_date DESC;",
                    &[&lookback_hours, &like_pattern.as_str(), &db_filter],
                )
                .await?
                .into_first_result()
                .await
        })
        .await
        .map_err(|_| MsSqlError::Timeout {
            operation: "check_foreign_backups".to_string(),
            timeout_secs,
        })??;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(ForeignBackupRecord {
                database_name: row
                    .try_get::<&str, _>("database_name")?
                    .unwrap_or_default()
                    .to_string(),
                backup_type: row
                    .try_get::<&str, _>("type")?
                    .unwrap_or_default()
                    .to_string(),
                device_path: row
                    .try_get::<&str, _>("physical_device_name")?
                    .unwrap_or_default()
                    .to_string(),
                finish_date: row
                    .try_get::<&str, _>("finish_iso")?
                    .unwrap_or_default()
                    .to_string(),
                is_copy_only: row.try_get::<bool, _>("is_copy_only")?.unwrap_or(false),
            });
        }
        Ok(out)
    }

    /// Executes native SQL Server `BACKUP` (`FORMAT, INIT` so staging files always hold exactly 1 backup set, #40),
    /// immediately verifies via `RESTORE VERIFYONLY WITH CHECKSUM`, reads `RESTORE HEADERONLY` (asserting 1 row),
    /// and captures `RESTORE FILELISTONLY` + server UTC offset for safe `WITH MOVE` / local-TZ `STOPAT` (#22, #41).
    pub async fn backup_and_verify(
        &mut self,
        database_name: &str,
        kind: BackupKind,
        target_file_path: &str,
        copy_only: bool,
        compress: bool,
    ) -> Result<BackupHeaderInfo, MsSqlError> {
        self.backup_with_options(
            database_name,
            kind,
            target_file_path,
            MsSqlBackupOptions {
                copy_only,
                compression: if compress {
                    SqlCompressionArg::Compress
                } else {
                    SqlCompressionArg::DoNotCompress
                },
                checksum: true,
                verify_after_backup: true,
            },
        )
        .await
    }

    /// Executes native SQL Server `BACKUP` with full job options (`CHECKSUM`, `VERIFYONLY`, `COPY_ONLY`,
    /// and tri-state SQL Server backup compression: `DoNotCompress` / `Compress` / `ServerDefault`).
    pub async fn backup_with_options(
        &mut self,
        database_name: &str,
        kind: BackupKind,
        target_file_path: &str,
        opts: MsSqlBackupOptions,
    ) -> Result<BackupHeaderInfo, MsSqlError> {
        let quoted_db = quote_ident(database_name)?;
        let quoted_path = quote_literal(target_file_path)?;

        let mut options = Vec::new();
        if opts.checksum {
            options.push("CHECKSUM");
        }
        options.push("FORMAT");
        options.push("INIT");
        options.push("STATS = 10");
        if kind == BackupKind::Diff {
            options.push("DIFFERENTIAL");
        }
        if opts.copy_only && kind != BackupKind::Diff {
            options.push("COPY_ONLY");
        }
        match opts.compression {
            SqlCompressionArg::Compress => options.push("COMPRESSION"),
            SqlCompressionArg::DoNotCompress => options.push("NO_COMPRESSION"),
            SqlCompressionArg::ServerDefault => {}
        }

        let backup_verb = match kind {
            BackupKind::Full | BackupKind::Diff => "BACKUP DATABASE",
            BackupKind::Log => "BACKUP LOG",
        };
        let backup_sql = format!(
            "{backup_verb} {quoted_db} TO DISK = {quoted_path} WITH {};",
            options.join(", ")
        );

        info!(
            db = database_name,
            kind = kind.as_str(),
            target = target_file_path,
            copy_only = opts.copy_only,
            compression = ?opts.compression,
            checksum = opts.checksum,
            "Executing native SQL Server backup"
        );
        let b_timeout_secs = self.backup_timeout.as_secs();
        let backup_res = tokio::time::timeout(self.backup_timeout, async {
            self.inner
                .simple_query(&backup_sql)
                .await?
                .into_results()
                .await
        })
        .await;
        match backup_res {
            Ok(inner_res) => inner_res?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: format!("BACKUP {database_name}"),
                    timeout_secs: b_timeout_secs,
                });
            }
        };

        if opts.verify_after_backup {
            let verify_sql = if opts.checksum {
                format!("RESTORE VERIFYONLY FROM DISK = {quoted_path} WITH CHECKSUM;")
            } else {
                format!("RESTORE VERIFYONLY FROM DISK = {quoted_path};")
            };
            info!(target = target_file_path, "Running RESTORE VERIFYONLY");
            let verify_res = tokio::time::timeout(self.backup_timeout, async {
                self.inner
                    .simple_query(&verify_sql)
                    .await?
                    .into_results()
                    .await
            })
            .await;
            match verify_res {
                Ok(inner_res) => inner_res?,
                Err(_) => {
                    self.cancel_timed_out_query().await;
                    return Err(MsSqlError::Timeout {
                        operation: format!("RESTORE VERIFYONLY {database_name}"),
                        timeout_secs: b_timeout_secs,
                    });
                }
            };
        }

        let offset_mins = self.server_utc_offset_minutes().await?;
        let mut header = self
            .read_backup_header_with_offset(target_file_path, offset_mins)
            .await?;
        // Capture logical filelist for FULL, DIFF, and LOG so newly added `.ndf`/`.ldf` files
        // are always available for `WITH MOVE` relocation (#122).
        header.logical_files = self.read_backup_filelist(target_file_path).await?;
        Ok(header)
    }

    async fn cancel_timed_out_query(&mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(3), self.inner.cancel_query()).await;
    }

    /// Executes an operator-configured T-SQL script (custom Pre/Post hook or standby RESTORE batch).
    pub async fn execute_sql_batch(&mut self, sql: &str) -> Result<(), MsSqlError> {
        let timeout_secs = self.backup_timeout.as_secs();
        let res = tokio::time::timeout(self.backup_timeout, async {
            self.inner.simple_query(sql).await?.into_results().await
        })
        .await;
        match res {
            Ok(inner_res) => {
                inner_res?;
                Ok(())
            }
            Err(_) => {
                self.cancel_timed_out_query().await;
                Err(MsSqlError::Timeout {
                    operation: "execute_sql_batch".to_string(),
                    timeout_secs,
                })
            }
        }
    }

    /// Queries the live state (`NotFound`, `Online`, `Restoring`, `Standby`) of `database_name`.
    pub async fn query_database_state(
        &mut self,
        database_name: &str,
    ) -> Result<TargetDbState, MsSqlError> {
        let timeout_secs = self.metadata_timeout.as_secs();
        let row = tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .query(
                    "SELECT state_desc, is_in_standby FROM sys.databases WHERE name = @P1;",
                    &[&database_name],
                )
                .await?
                .into_row()
                .await
        })
        .await
        .map_err(|_| MsSqlError::Timeout {
            operation: format!("query_database_state({database_name})"),
            timeout_secs,
        })??;
        let Some(r) = row else {
            return Ok(TargetDbState::NotFound);
        };
        let state_desc = r.try_get::<&str, _>("state_desc")?.unwrap_or("UNKNOWN");
        let is_standby = r.try_get::<bool, _>("is_in_standby")?.unwrap_or(false);
        Ok(TargetDbState::from_sys_databases(state_desc, is_standby))
    }

    /// Reads the SQL Server instance's default data and log directories for automatic `WITH MOVE`
    /// relocation (SQL Server 2019 / 2022 / 2025 on Windows and Linux).
    pub async fn query_default_data_paths(&mut self) -> Result<(String, String), MsSqlError> {
        let timeout_secs = self.metadata_timeout.as_secs();
        let row = tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(
                    "SELECT CAST(SERVERPROPERTY('InstanceDefaultDataPath') AS nvarchar(4000)) AS data_dir, \
                     CAST(SERVERPROPERTY('InstanceDefaultLogPath') AS nvarchar(4000)) AS log_dir;",
                )
                .await?
                .into_row()
                .await
        })
        .await
        .map_err(|_| MsSqlError::Timeout {
            operation: "query_default_data_paths".to_string(),
            timeout_secs,
        })??
        .ok_or_else(|| MsSqlError::MissingBackupHeader("InstanceDefaultDataPath".to_string()))?;
        let data_dir = row
            .try_get::<&str, _>("data_dir")?
            .unwrap_or_default()
            .trim()
            .to_string();
        let log_dir = row
            .try_get::<&str, _>("log_dir")?
            .unwrap_or_default()
            .trim()
            .to_string();
        let effective_log = if log_dir.is_empty() {
            data_dir.clone()
        } else {
            log_dir
        };
        Ok((data_dir, effective_log))
    }

    /// Disconnects active read-only sessions on `database_name` (needed before restoring onto an
    /// `ONLINE` or `STANDBY` database).
    pub async fn disconnect_database_sessions(
        &mut self,
        database_name: &str,
    ) -> Result<(), MsSqlError> {
        let sql = build_mssql_kick_sessions_sql(database_name)?;
        self.execute_sql_batch(&sql).await
    }

    /// Executes `DBCC CHECKDB ([database_name]) WITH NO_INFOMSGS, ALL_ERRORMSGS, DATA_PURITY, TABLERESULTS`
    /// and returns a structured corruption report.
    pub async fn run_checkdb(&mut self, database_name: &str) -> Result<CheckDbReport, MsSqlError> {
        let sql = build_mssql_checkdb_sql(database_name)?;
        let timeout_secs = self.backup_timeout.as_secs();
        info!(
            db = database_name,
            "Running live DBCC CHECKDB WITH DATA_PURITY"
        );
        let results = match tokio::time::timeout(self.backup_timeout, async {
            self.inner.simple_query(&sql).await?.into_results().await
        })
        .await
        {
            Ok(inner_res) => inner_res?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: format!("DBCC CHECKDB({database_name})"),
                    timeout_secs,
                });
            }
        };

        let mut issues = Vec::new();
        for set in results {
            for row in set {
                // SQL Server returns `Level`/`State` as `tinyint`/`smallint`/`int` depending on version;
                // decode all integer widths fail-closed so corruption rows can never coerce to 0 (#122).
                let error = extract_sql_int(&row, "Error", database_name)?;
                let level = extract_sql_int(&row, "Level", database_name)?;
                let state = extract_sql_int(&row, "State", database_name)?;
                let message = row
                    .try_get::<&str, _>("MessageText")?
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let repair_level = row
                    .try_get::<&str, _>("RepairLevel")?
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if error != 0 || level >= 11 || repair_level.is_some() || !message.is_empty() {
                    issues.push(CheckDbIssue {
                        error,
                        level,
                        state,
                        message,
                        repair_level,
                    });
                }
            }
        }
        Ok(evaluate_checkdb_rows(database_name, issues))
    }

    /// Drops a temporary verification database cleanly if it exists.
    pub async fn drop_database_if_exists(&mut self, database_name: &str) -> Result<(), MsSqlError> {
        let sql = build_mssql_drop_db_sql(database_name)?;
        self.execute_sql_batch(&sql).await
    }

    /// Promotes a warm-standby database (`RESTORING` or `STANDBY`) online via `WITH RECOVERY`.
    pub async fn promote_standby_database(
        &mut self,
        database_name: &str,
    ) -> Result<(), MsSqlError> {
        let sql = build_mssql_promote_sql(database_name)?;
        self.execute_sql_batch(&sql).await
    }

    /// Reads `RESTORE HEADERONLY` strictly by column name (version-independent across SQL 2019/2022/2025)
    /// and asserts that the media file contains exactly 1 backup set (#40).
    pub async fn read_backup_header(
        &mut self,
        file_path: &str,
    ) -> Result<BackupHeaderInfo, MsSqlError> {
        let offset_mins = self.server_utc_offset_minutes().await?;
        self.read_backup_header_with_offset(file_path, offset_mins)
            .await
    }

    async fn read_backup_header_with_offset(
        &mut self,
        file_path: &str,
        server_utc_offset_minutes: i32,
    ) -> Result<BackupHeaderInfo, MsSqlError> {
        let quoted_path = quote_literal(file_path)?;
        let sql = format!("RESTORE HEADERONLY FROM DISK = {quoted_path};");
        let timeout_secs = self.metadata_timeout.as_secs();
        let rows = tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(&sql)
                .await?
                .into_first_result()
                .await
        })
        .await
        .map_err(|_| MsSqlError::Timeout {
            operation: "RESTORE HEADERONLY".to_string(),
            timeout_secs,
        })??;

        if rows.len() != 1 {
            return Err(MsSqlError::MissingBackupHeader(format!(
                "{file_path}: expected exactly 1 backup set in staging file, found {}",
                rows.len()
            )));
        }

        parse_header_row(file_path, &rows[0], server_utc_offset_minutes)
    }

    /// Reads `RESTORE FILELISTONLY` to capture logical names and file types for safe `WITH MOVE` (#41).
    pub async fn read_backup_filelist(
        &mut self,
        file_path: &str,
    ) -> Result<Vec<MsSqlLogicalFile>, MsSqlError> {
        let quoted_path = quote_literal(file_path)?;
        let sql = format!("RESTORE FILELISTONLY FROM DISK = {quoted_path};");
        let timeout_secs = self.metadata_timeout.as_secs();
        let rows = tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(&sql)
                .await?
                .into_first_result()
                .await
        })
        .await
        .map_err(|_| MsSqlError::Timeout {
            operation: "RESTORE FILELISTONLY".to_string(),
            timeout_secs,
        })??;

        let mut files = Vec::with_capacity(rows.len());
        for row in rows {
            let logical_name = row
                .try_get::<&str, _>("LogicalName")?
                .unwrap_or_default()
                .to_string();
            let physical_name = row
                .try_get::<&str, _>("PhysicalName")?
                .unwrap_or_default()
                .to_string();
            let file_type = row.try_get::<&str, _>("Type")?.unwrap_or("D").to_string();
            if !logical_name.is_empty() {
                files.push(MsSqlLogicalFile {
                    logical_name,
                    physical_name,
                    file_type,
                });
            }
        }
        Ok(files)
    }

    /// Prunes old `msdb` backup history in bounded 7-day slices via parameterized `sp_delete_backuphistory`
    /// anchored to SQL Server's own local clock (`GETDATE()`, #36) with strict timeout (#103).
    pub async fn cleanup_msdb_history_weekly(
        &mut self,
        keep_days: i64,
    ) -> Result<usize, MsSqlError> {
        let meta_secs = self.metadata_timeout.as_secs();
        let oldest_row = tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(
                    "SELECT MIN(backup_finish_date) AS oldest_dt, GETDATE() AS server_now \
                     FROM msdb.dbo.backupset WITH (NOLOCK);",
                )
                .await?
                .into_row()
                .await
        })
        .await
        .map_err(|_| MsSqlError::Timeout {
            operation: "cleanup_msdb_history_weekly.query_bounds".to_string(),
            timeout_secs: meta_secs,
        })??;

        let Some(row) = oldest_row else {
            return Ok(0);
        };
        let Ok(Some(oldest_naive)) = row.try_get::<NaiveDateTime, _>("oldest_dt") else {
            return Ok(0);
        };
        let server_now = row
            .try_get::<NaiveDateTime, _>("server_now")?
            .map(|dt| dt.and_utc())
            .unwrap_or_else(Utc::now);

        let slices = crate::maintenance::plan_msdb_weekly_slices(
            oldest_naive.and_utc(),
            keep_days,
            server_now,
        );
        let slice_secs = self.backup_timeout.as_secs();
        for slice_dt in &slices {
            let naive_param = slice_dt.naive_utc();
            let slice_res = tokio::time::timeout(self.backup_timeout, async {
                self.inner
                    .query(
                        "EXEC msdb.dbo.sp_delete_backuphistory @oldest_date = @P1;",
                        &[&naive_param],
                    )
                    .await?
                    .into_results()
                    .await
            })
            .await;
            match slice_res {
                Ok(inner_res) => inner_res?,
                Err(_) => {
                    self.cancel_timed_out_query().await;
                    return Err(MsSqlError::Timeout {
                        operation: "cleanup_msdb_history_weekly.sp_delete_backuphistory"
                            .to_string(),
                        timeout_secs: slice_secs,
                    });
                }
            };
        }
        Ok(slices.len())
    }
}

async fn connect_tcp(config: &Config, has_instance: bool) -> Result<TcpStream, MsSqlError> {
    // Cross-platform UDP SQL Server Browser resolution (works on both Windows & Linux, #40).
    if has_instance {
        return Ok(TcpStream::connect_named(config).await?);
    }
    Ok(TcpStream::connect(config.get_addr()).await?)
}

fn parse_header_row(
    file_path: &str,
    row: &Row,
    server_utc_offset_minutes: i32,
) -> Result<BackupHeaderInfo, MsSqlError> {
    // `BackupType` is documented as `smallint` (`i16`); decode fallibly without ever panicking (#5).
    let raw_type = if let Ok(Some(v)) = row.try_get::<i16, _>("BackupType") {
        v
    } else if let Ok(Some(v)) = row.try_get::<u8, _>("BackupType") {
        i16::from(v)
    } else if let Ok(Some(v)) = row.try_get::<i32, _>("BackupType") {
        i16::try_from(v).unwrap_or(0)
    } else {
        return Err(MsSqlError::MissingBackupHeader(format!(
            "{file_path}: BackupType column missing or unreadable"
        )));
    };
    let backup_kind = decode_backup_type_code(raw_type, file_path)?;

    let database_name = row
        .try_get::<&str, _>("DatabaseName")?
        .unwrap_or_default()
        .to_string();
    if database_name.trim().is_empty() {
        return Err(MsSqlError::MissingBackupHeader(format!(
            "{file_path}: DatabaseName is empty"
        )));
    }

    let first_lsn = extract_lsn(row, "FirstLSN", file_path)?;
    let last_lsn = extract_lsn(row, "LastLSN", file_path)?;
    let checkpoint_lsn = extract_lsn(row, "CheckpointLSN", file_path)?;
    let database_backup_lsn = extract_lsn(row, "DatabaseBackupLSN", file_path)?;

    let backup_set_guid = row
        .try_get::<Uuid, _>("BackupSetGUID")?
        .map(|u| u.to_string())
        .ok_or_else(|| {
            MsSqlError::MissingBackupHeader(format!("{file_path}: BackupSetGUID missing"))
        })?;
    let differential_base_guid = row
        .try_get::<Uuid, _>("DifferentialBaseGUID")?
        .map(|u| u.to_string());
    let recovery_fork_id = row
        .try_get::<Uuid, _>("RecoveryForkID")?
        .map(|u| u.to_string())
        .ok_or_else(|| {
            MsSqlError::MissingBackupHeader(format!("{file_path}: RecoveryForkID missing"))
        })?;

    let backup_start_utc =
        extract_datetime_utc(row, "BackupStartDate", server_utc_offset_minutes, file_path)?;
    let backup_finish_utc = extract_datetime_utc(
        row,
        "BackupFinishDate",
        server_utc_offset_minutes,
        file_path,
    )?;

    let has_backup_checksums = if let Ok(Some(b)) = row.try_get::<bool, _>("HasBackupChecksums") {
        Some(b)
    } else if let Ok(Some(v)) = row.try_get::<u8, _>("HasBackupChecksums") {
        Some(v != 0)
    } else if let Ok(Some(v)) = row.try_get::<i16, _>("HasBackupChecksums") {
        Some(v != 0)
    } else if let Ok(Some(v)) = row.try_get::<i32, _>("HasBackupChecksums") {
        Some(v != 0)
    } else {
        None
    };

    Ok(BackupHeaderInfo {
        file_path: file_path.to_string(),
        database_name,
        backup_kind,
        is_copy_only: row.try_get::<bool, _>("IsCopyOnly")?.unwrap_or(false),
        is_damaged: row.try_get::<bool, _>("IsDamaged")?.unwrap_or(false),
        first_lsn,
        last_lsn,
        checkpoint_lsn,
        database_backup_lsn,
        backup_set_guid,
        differential_base_guid,
        recovery_fork_id,
        backup_start_utc,
        backup_finish_utc,
        server_utc_offset_minutes: Some(server_utc_offset_minutes),
        logical_files: Vec::new(),
        has_backup_checksums,
    })
}

/// Fail-closed integer decoder supporting SQL Server `int`, `smallint`, `tinyint`, and `bigint`
/// columns (`DBCC CHECKDB WITH TABLERESULTS` uses `int`/`smallint`/`tinyint` across versions, #122).
fn extract_sql_int(row: &Row, col: &str, context: &str) -> Result<i32, MsSqlError> {
    if let Ok(opt) = row.try_get::<i32, _>(col) {
        return Ok(opt.unwrap_or(0));
    }
    if let Ok(opt) = row.try_get::<i16, _>(col) {
        return Ok(opt.map(i32::from).unwrap_or(0));
    }
    if let Ok(opt) = row.try_get::<u8, _>(col) {
        return Ok(opt.map(i32::from).unwrap_or(0));
    }
    if let Ok(opt) = row.try_get::<i64, _>(col) {
        return Ok(opt.and_then(|v| i32::try_from(v).ok()).unwrap_or(i32::MAX));
    }
    Err(MsSqlError::MissingBackupHeader(format!(
        "{context}: failed to decode integer column '{col}' from DBCC CHECKDB output"
    )))
}

fn extract_lsn(row: &Row, col: &str, file_path: &str) -> Result<u128, MsSqlError> {
    if let Ok(Some(num)) = row.try_get::<tiberius::numeric::Numeric, _>(col) {
        if num.int_part() < 0 {
            return Err(MsSqlError::MissingBackupHeader(format!(
                "{file_path}: negative LSN in {col}"
            )));
        }
        return Ok(num.int_part().cast_unsigned());
    }
    if let Ok(Some(s)) = row.try_get::<&str, _>(col) {
        return s.trim().parse::<u128>().map_err(|_| {
            MsSqlError::MissingBackupHeader(format!("{file_path}: non-numeric LSN '{s}' in {col}"))
        });
    }
    Err(MsSqlError::MissingBackupHeader(format!(
        "{file_path}: required LSN column '{col}' missing or NULL"
    )))
}

fn extract_datetime_utc(
    row: &Row,
    col: &str,
    server_utc_offset_minutes: i32,
    file_path: &str,
) -> Result<DateTime<Utc>, MsSqlError> {
    if let Ok(Some(dt)) = row.try_get::<NaiveDateTime, _>(col) {
        return Ok(naive_server_local_to_utc(dt, server_utc_offset_minutes));
    }
    Err(MsSqlError::MissingBackupHeader(format!(
        "{file_path}: required timestamp column '{col}' missing or NULL"
    )))
}
