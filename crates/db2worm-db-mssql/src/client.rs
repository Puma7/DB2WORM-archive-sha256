use chrono::{DateTime, NaiveDateTime, Utc};
use db2worm_core::BackupKind;
use serde::{Deserialize, Serialize};
use tiberius::{AuthMethod, Client, Config, EncryptionLevel, Row};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};
use tracing::info;
use uuid::Uuid;

use crate::chain::BackupHeaderInfo;
use crate::config::{DEFAULT_MSSQL_PORT, MsSqlAuth, MsSqlConfig};
use crate::error::MsSqlError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseInfo {
    pub name: String,
    pub recovery_model: String,
    pub state: String,
    pub data_size_bytes: u64,
    /// True if DB is in `FULL` recovery model but still has no non-copy-only FULL base (`last_log_backup_lsn IS NULL`).
    pub is_pseudo_simple: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqlServiceInfo {
    pub service_name: String,
    pub service_account: String,
    pub status: String,
    pub startup_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForeignBackupRecord {
    pub database_name: String,
    pub backup_type: String,
    pub device_path: String,
    pub finish_date: String,
    pub is_copy_only: bool,
}

pub struct MsSqlClient {
    inner: Client<Compat<TcpStream>>,
}

impl MsSqlClient {
    pub async fn connect(cfg: &MsSqlConfig) -> Result<Self, MsSqlError> {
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
        tcfg.encryption(EncryptionLevel::Required);
        if cfg.trust_server_certificate {
            tcfg.trust_cert();
        }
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

        let tcp = connect_tcp(&tcfg, cfg.instance_name.is_some()).await?;
        tcp.set_nodelay(true)?;
        let inner = Client::connect(tcfg, tcp.compat_write()).await?;
        Ok(Self { inner })
    }

    /// Queries SQL Server version string and current login info.
    pub async fn server_banner(&mut self) -> Result<(String, String, bool), MsSqlError> {
        let row = self
            .inner
            .simple_query(
                "SELECT CAST(@@VERSION AS nvarchar(4000)) AS ver, \
                 CAST(SUSER_SNAME() AS nvarchar(256)) AS login_name, \
                 CAST(ISNULL(IS_SRVROLEMEMBER('sysadmin'), 0) AS int) AS is_sysadmin;",
            )
            .await?
            .into_row()
            .await?
            .ok_or_else(|| MsSqlError::MissingBackupHeader("server_banner".to_string()))?;

        let ver = row.get::<&str, _>("ver").unwrap_or("unknown").to_string();
        let login = row
            .get::<&str, _>("login_name")
            .unwrap_or("unknown")
            .to_string();
        let is_sysadmin = row.get::<i32, _>("is_sysadmin").unwrap_or(0) == 1;
        Ok((ver, login, is_sysadmin))
    }

    /// Lists online databases with their recovery model, data size, and pseudo-simple detection.
    pub async fn discover_databases(&mut self) -> Result<Vec<DatabaseInfo>, MsSqlError> {
        let rows = self
            .inner
            .simple_query(
                "SELECT d.name, d.recovery_model_desc, d.state_desc, \
                 ISNULL((SELECT SUM(CAST(mf.size AS bigint)) * 8192 \
                         FROM sys.master_files AS mf \
                         WHERE mf.database_id = d.database_id AND mf.type = 0), 0) AS data_bytes, \
                 CASE WHEN d.recovery_model = 1 AND r.last_log_backup_lsn IS NULL THEN 1 ELSE 0 END AS pseudo_simple \
                 FROM sys.databases AS d \
                 LEFT JOIN sys.database_recovery_status AS r ON r.database_id = d.database_id \
                 WHERE d.name <> N'tempdb' AND d.source_database_id IS NULL \
                 ORDER BY d.name;",
            )
            .await?
            .into_first_result()
            .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(DatabaseInfo {
                name: row.get::<&str, _>("name").unwrap_or_default().to_string(),
                recovery_model: row
                    .get::<&str, _>("recovery_model_desc")
                    .unwrap_or_default()
                    .to_string(),
                state: row
                    .get::<&str, _>("state_desc")
                    .unwrap_or_default()
                    .to_string(),
                data_size_bytes: row
                    .get::<i64, _>("data_bytes")
                    .unwrap_or(0)
                    .max(0)
                    .cast_unsigned(),
                is_pseudo_simple: row.get::<i32, _>("pseudo_simple").unwrap_or(0) == 1,
            });
        }
        Ok(out)
    }

    /// Reads actual Windows service accounts from `sys.dm_server_services` (eliminates hardcoded `NT SERVICE\...` bugs).
    pub async fn inspect_server_services(&mut self) -> Result<Vec<SqlServiceInfo>, MsSqlError> {
        let rows = self
            .inner
            .simple_query(
                "SELECT servicename, service_account, status_desc, startup_type_desc \
                 FROM sys.dm_server_services;",
            )
            .await?
            .into_first_result()
            .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(SqlServiceInfo {
                service_name: row
                    .get::<&str, _>("servicename")
                    .unwrap_or_default()
                    .to_string(),
                service_account: row
                    .get::<&str, _>("service_account")
                    .unwrap_or_default()
                    .to_string(),
                status: row
                    .get::<&str, _>("status_desc")
                    .unwrap_or_default()
                    .to_string(),
                startup_type: row
                    .get::<&str, _>("startup_type_desc")
                    .unwrap_or_default()
                    .to_string(),
            });
        }
        Ok(out)
    }

    /// Detects foreign backup tools (e.g. SqlBak) writing outside `own_directory_prefix` within the last `lookback_hours`.
    pub async fn check_foreign_backups(
        &mut self,
        own_directory_prefix: &str,
        lookback_hours: i32,
    ) -> Result<Vec<ForeignBackupRecord>, MsSqlError> {
        let like_pattern = format!("{}%", own_directory_prefix.trim_end_matches('\\'));
        let rows = self
            .inner
            .query(
                "SELECT TOP (50) b.database_name, b.type, m.physical_device_name, \
                 CONVERT(nvarchar(30), b.backup_finish_date, 126) AS finish_iso, \
                 CAST(b.is_copy_only AS bit) AS is_copy_only \
                 FROM msdb.dbo.backupset AS b WITH (NOLOCK) \
                 JOIN msdb.dbo.backupmediafamily AS m WITH (NOLOCK) ON m.media_set_id = b.media_set_id \
                 WHERE b.backup_finish_date > DATEADD(HOUR, -@P1, GETDATE()) \
                   AND m.physical_device_name NOT LIKE @P2 \
                 ORDER BY b.backup_finish_date DESC;",
                &[&lookback_hours, &like_pattern.as_str()],
            )
            .await?
            .into_first_result()
            .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(ForeignBackupRecord {
                database_name: row
                    .get::<&str, _>("database_name")
                    .unwrap_or_default()
                    .to_string(),
                backup_type: row.get::<&str, _>("type").unwrap_or_default().to_string(),
                device_path: row
                    .get::<&str, _>("physical_device_name")
                    .unwrap_or_default()
                    .to_string(),
                finish_date: row
                    .get::<&str, _>("finish_iso")
                    .unwrap_or_default()
                    .to_string(),
                is_copy_only: row.get::<bool, _>("is_copy_only").unwrap_or(false),
            });
        }
        Ok(out)
    }

    /// Executes native SQL Server `BACKUP`, immediately verifies via `RESTORE VERIFYONLY WITH CHECKSUM`,
    /// and reads back LSN metadata via column-name-based `RESTORE HEADERONLY`.
    pub async fn backup_and_verify(
        &mut self,
        database_name: &str,
        kind: BackupKind,
        target_file_path: &str,
        copy_only: bool,
        compress: bool,
    ) -> Result<BackupHeaderInfo, MsSqlError> {
        let quoted_db = quote_ident(database_name)?;
        let quoted_path = quote_literal(target_file_path)?;

        let mut options = vec!["CHECKSUM", "NOFORMAT", "NOINIT", "STATS = 10"];
        if kind == BackupKind::Diff {
            options.push("DIFFERENTIAL");
        }
        if copy_only && kind != BackupKind::Diff {
            options.push("COPY_ONLY");
        }
        if compress {
            options.push("COMPRESSION");
        } else {
            options.push("NO_COMPRESSION");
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
            copy_only,
            compress,
            "Executing native SQL Server backup"
        );
        self.inner
            .simple_query(&backup_sql)
            .await?
            .into_results()
            .await?;

        let verify_sql = format!("RESTORE VERIFYONLY FROM DISK = {quoted_path} WITH CHECKSUM;");
        info!(target = target_file_path, "Running RESTORE VERIFYONLY");
        self.inner
            .simple_query(&verify_sql)
            .await?
            .into_results()
            .await?;

        self.read_backup_header(target_file_path).await
    }

    /// Reads `RESTORE HEADERONLY` strictly by column name (version-independent across SQL 2019/2022/2025).
    pub async fn read_backup_header(
        &mut self,
        file_path: &str,
    ) -> Result<BackupHeaderInfo, MsSqlError> {
        let quoted_path = quote_literal(file_path)?;
        let sql = format!("RESTORE HEADERONLY FROM DISK = {quoted_path};");
        let row = self
            .inner
            .simple_query(&sql)
            .await?
            .into_row()
            .await?
            .ok_or_else(|| MsSqlError::MissingBackupHeader(file_path.to_string()))?;

        parse_header_row(file_path, &row)
    }

    /// Prunes old `msdb` backup history in bounded 7-day slices via `sp_delete_backuphistory`.
    pub async fn cleanup_msdb_history_weekly(
        &mut self,
        keep_days: i64,
    ) -> Result<usize, MsSqlError> {
        let oldest_row = self
            .inner
            .simple_query(
                "SELECT MIN(backup_finish_date) AS oldest_dt FROM msdb.dbo.backupset WITH (NOLOCK);",
            )
            .await?
            .into_row()
            .await?;

        let Some(row) = oldest_row else {
            return Ok(0);
        };
        let Ok(Some(naive)) = row.try_get::<NaiveDateTime, _>("oldest_dt") else {
            return Ok(0);
        };

        let slices =
            crate::maintenance::plan_msdb_weekly_slices(naive.and_utc(), keep_days, Utc::now());
        for slice_utc in &slices {
            let iso = slice_utc.format("%Y-%m-%dT%H:%M:%S").to_string();
            let sql = format!("EXEC msdb.dbo.sp_delete_backuphistory @oldest_date = N'{iso}';");
            self.inner.simple_query(&sql).await?.into_results().await?;
        }
        Ok(slices.len())
    }
}

async fn connect_tcp(config: &Config, has_instance: bool) -> Result<TcpStream, MsSqlError> {
    #[cfg(windows)]
    if has_instance {
        use tiberius::SqlBrowser;
        return Ok(TcpStream::connect_named(config).await?);
    }
    let _ = has_instance;
    Ok(TcpStream::connect(config.get_addr()).await?)
}

fn parse_header_row(file_path: &str, row: &Row) -> Result<BackupHeaderInfo, MsSqlError> {
    let raw_type = row.get::<u8, _>("BackupType").unwrap_or(0);
    let backup_kind = match raw_type {
        1 => BackupKind::Full,
        2 => BackupKind::Log,
        5 => BackupKind::Diff,
        other => {
            return Err(MsSqlError::MissingBackupHeader(format!(
                "{file_path}: unsupported BackupType={other}"
            )));
        }
    };

    let database_name = row
        .get::<&str, _>("DatabaseName")
        .unwrap_or_default()
        .to_string();

    let first_lsn = extract_lsn(row, "FirstLSN");
    let last_lsn = extract_lsn(row, "LastLSN");
    let checkpoint_lsn = extract_lsn(row, "CheckpointLSN");
    let database_backup_lsn = extract_lsn(row, "DatabaseBackupLSN");

    let backup_set_guid = row
        .get::<Uuid, _>("BackupSetGUID")
        .map(|u| u.to_string())
        .unwrap_or_default();
    let differential_base_guid = row
        .get::<Uuid, _>("DifferentialBaseGUID")
        .map(|u| u.to_string());
    let recovery_fork_id = row
        .get::<Uuid, _>("RecoveryForkID")
        .map(|u| u.to_string())
        .unwrap_or_default();

    let backup_start_utc = extract_datetime_utc(row, "BackupStartDate");
    let backup_finish_utc = extract_datetime_utc(row, "BackupFinishDate");

    Ok(BackupHeaderInfo {
        file_path: file_path.to_string(),
        database_name,
        backup_kind,
        is_copy_only: row.get::<bool, _>("IsCopyOnly").unwrap_or(false),
        is_damaged: row.get::<bool, _>("IsDamaged").unwrap_or(false),
        first_lsn,
        last_lsn,
        checkpoint_lsn,
        database_backup_lsn,
        backup_set_guid,
        differential_base_guid,
        recovery_fork_id,
        backup_start_utc,
        backup_finish_utc,
    })
}

fn extract_lsn(row: &Row, col: &str) -> u128 {
    if let Ok(Some(num)) = row.try_get::<tiberius::numeric::Numeric, _>(col) {
        return num.int_part().max(0).cast_unsigned();
    }
    if let Ok(Some(s)) = row.try_get::<&str, _>(col) {
        return s.trim().parse::<u128>().unwrap_or(0);
    }
    0
}

fn extract_datetime_utc(row: &Row, col: &str) -> DateTime<Utc> {
    if let Ok(Some(dt)) = row.try_get::<NaiveDateTime, _>(col) {
        return dt.and_utc();
    }
    Utc::now()
}

/// Quotes a SQL Server identifier safely with brackets (`[foo]]bar]`).
pub fn quote_ident(name: &str) -> Result<String, MsSqlError> {
    if name.trim().is_empty() || name.contains('\0') {
        return Err(MsSqlError::InvalidInput(name.to_string()));
    }
    Ok(format!("[{}]", name.replace(']', "]]")))
}

/// Quotes a Unicode SQL Server string literal safely (`N'...'`).
pub fn quote_literal(value: &str) -> Result<String, MsSqlError> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(MsSqlError::InvalidInput(value.to_string()));
    }
    Ok(format!("N'{}'", value.replace('\'', "''")))
}
