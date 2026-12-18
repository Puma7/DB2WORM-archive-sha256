use chrono::{DateTime, FixedOffset, NaiveDateTime, TimeZone, Utc};
use db2worm_core::{BackupKind, MsSqlLogicalFile, sanitize_identifier};
use serde::{Deserialize, Serialize};

use crate::error::MsSqlError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseInfo {
    pub name: String,
    pub recovery_model: String,
    pub state: String,
    pub data_size_bytes: u64,
    /// True if DB is in `FULL` or `BULK_LOGGED` recovery model without a regular FULL base (`last_log_backup_lsn IS NULL`).
    pub is_pseudo_simple: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqlServiceInfo {
    pub service_name: String,
    pub service_account: String,
    pub status: String,
    pub startup_type: String,
}

impl SqlServiceInfo {
    /// Returns a non-sensitive static classification of the SQL Server service account so logs
    /// and diagnostics never emit raw identity names (satisfies CodeQL `rust/cleartext-logging`).
    #[must_use]
    pub fn account_class(&self) -> &'static str {
        let lower = self.service_account.trim().to_ascii_lowercase();
        if lower.starts_with(r"nt service\") {
            "NT Service (virtual account)"
        } else if lower.contains("localsystem") || lower == "system" {
            "LocalSystem"
        } else if lower.contains("networkservice") || lower.contains("network service") {
            "NetworkService"
        } else if lower.contains("localservice") || lower.contains("local service") {
            "LocalService"
        } else if lower.is_empty() {
            "unspecified"
        } else {
            "custom domain/local account"
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForeignBackupRecord {
    pub database_name: String,
    pub backup_type: String,
    pub device_path: String,
    pub finish_date: String,
    pub is_copy_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlCompressionArg {
    DoNotCompress,
    Compress,
    ServerDefault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsSqlBackupOptions {
    pub copy_only: bool,
    pub compression: SqlCompressionArg,
    pub checksum: bool,
    pub verify_after_backup: bool,
}

impl Default for MsSqlBackupOptions {
    fn default() -> Self {
        Self {
            copy_only: false,
            compression: SqlCompressionArg::DoNotCompress,
            checksum: true,
            verify_after_backup: true,
        }
    }
}

/// Decodes Microsoft's documented `RESTORE HEADERONLY` `BackupType` (`smallint` / `i16`) safely (#5).
pub fn decode_backup_type_code(raw: i16, file_path: &str) -> Result<BackupKind, MsSqlError> {
    match raw {
        1 => Ok(BackupKind::Full),
        2 => Ok(BackupKind::Log),
        5 => Ok(BackupKind::Diff),
        other => Err(MsSqlError::MissingBackupHeader(format!(
            "{file_path}: unsupported BackupType={other}"
        ))),
    }
}

/// Converts a SQL Server naive local `DATETIME` into UTC using the server's UTC offset in minutes (#22).
#[must_use]
pub fn naive_server_local_to_utc(naive: NaiveDateTime, utc_offset_minutes: i32) -> DateTime<Utc> {
    let offset_secs = utc_offset_minutes.saturating_mul(60);
    if let Some(fixed) = FixedOffset::east_opt(offset_secs)
        && let Some(local_dt) = fixed.from_local_datetime(&naive).single()
    {
        return local_dt.with_timezone(&Utc);
    }
    naive.and_utc()
}

/// Escapes `%`, `_`, `[`, and `!` and appends the directory separator so a staging root prefix
/// cannot falsely match sibling directories like `C:\staging_other` (`LIKE ... ESCAPE '!'`, #35, #103).
#[must_use]
pub fn build_sql_like_prefix_pattern(own_staging_root: &str) -> String {
    let trimmed = own_staging_root.trim_end_matches(['\\', '/']);
    let sep = if trimmed.starts_with('/') { '/' } else { '\\' };
    let mut escaped = String::with_capacity(trimmed.len() + 5);
    for ch in trimmed.chars() {
        if matches!(ch, '!' | '%' | '_' | '[') {
            escaped.push('!');
        }
        escaped.push(ch);
    }
    if !trimmed.is_empty() {
        escaped.push(sep);
    }
    escaped.push('%');
    escaped
}

/// Quotes a SQL Server identifier safely with brackets (`[foo]]bar]`).
/// Rejects empty strings and all ASCII control characters (`\r`, `\n`, `\0`, ...) to prevent `sqlcmd` `!!` injection (#48).
pub fn quote_ident(name: &str) -> Result<String, MsSqlError> {
    if name.trim().is_empty() || name.chars().any(char::is_control) {
        return Err(MsSqlError::InvalidInput(name.to_string()));
    }
    Ok(format!("[{}]", name.replace(']', "]]")))
}

/// Quotes a Unicode SQL Server string literal safely (`N'...'`).
/// Rejects empty strings and all ASCII control characters (`\r`, `\n`, `\0`, ...) to prevent `sqlcmd` `!!` injection (#48).
pub fn quote_literal(value: &str) -> Result<String, MsSqlError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(MsSqlError::InvalidInput(value.to_string()));
    }
    Ok(format!("N'{}'", value.replace('\'', "''")))
}

/// Live state of a target database on a standby/verification SQL Server instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetDbState {
    NotFound,
    Online,
    Restoring,
    Standby,
    Other(String),
}

impl TargetDbState {
    #[must_use]
    pub fn from_sys_databases(state_desc: &str, is_in_standby: bool) -> Self {
        let upper = state_desc.trim().to_ascii_uppercase();
        if upper == "ONLINE" && is_in_standby {
            return Self::Standby;
        }
        match upper.as_str() {
            "ONLINE" => Self::Online,
            "RESTORING" => Self::Restoring,
            other => Self::Other(other.to_string()),
        }
    }

    /// Returns `true` when incremental `RESTORE DIFF` / `RESTORE LOG` can be applied on top.
    #[must_use]
    pub const fn accepts_incremental_restore(&self) -> bool {
        matches!(self, Self::Restoring | Self::Standby)
    }
}

/// Recovery clause for a single live `RESTORE DATABASE` / `RESTORE LOG` step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsSqlStepRecovery {
    NoRecovery,
    Recovery,
    Standby { undo_file_path: String },
}

/// One diagnostic row returned by `DBCC CHECKDB (...) WITH NO_INFOMSGS, ALL_ERRORMSGS, DATA_PURITY, TABLERESULTS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckDbIssue {
    pub error: i32,
    pub level: i32,
    pub state: i32,
    pub message: String,
    pub repair_level: Option<String>,
}

/// Structured outcome of a live `DBCC CHECKDB` run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckDbReport {
    pub database_name: String,
    pub passed: bool,
    pub issues: Vec<CheckDbIssue>,
    pub summary: String,
}

/// Evaluates structured `DBCC CHECKDB ... WITH TABLERESULTS` rows.
/// Only rows with `level >= 11` or a non-empty `repair_level` indicate corruption; informational
/// Level <= 10 messages (even with a non-zero SQL message number like 8989) do not cause false alarms (#122).
#[must_use]
pub fn evaluate_checkdb_rows(database_name: &str, rows: Vec<CheckDbIssue>) -> CheckDbReport {
    let errors: Vec<CheckDbIssue> = rows
        .into_iter()
        .filter(|r| {
            r.level >= 11
                || r.repair_level
                    .as_deref()
                    .is_some_and(|rep| !rep.trim().is_empty())
        })
        .collect();
    if errors.is_empty() {
        CheckDbReport {
            database_name: database_name.to_string(),
            passed: true,
            issues: Vec::new(),
            summary: format!(
                "DBCC CHECKDB ({database_name}) passed with 0 physical/logical corruption errors"
            ),
        }
    } else {
        let preview = errors
            .iter()
            .take(3)
            .map(|e| match e.repair_level.as_deref() {
                Some(rep) if !rep.is_empty() => {
                    format!("Err {} (L{}): {} [{}]", e.error, e.level, e.message, rep)
                }
                _ => format!("Err {} (L{}): {}", e.error, e.level, e.message),
            })
            .collect::<Vec<_>>()
            .join(" | ");
        CheckDbReport {
            database_name: database_name.to_string(),
            passed: false,
            summary: format!(
                "DBCC CHECKDB ({database_name}) detected {} corruption error(s): {preview}",
                errors.len()
            ),
            issues: errors,
        }
    }
}

/// Computes a collision-free filesystem stem for `target_db` when generating `WITH MOVE` paths (#122).
/// Preserves clean readable names when `target_db` is already safe ASCII, and appends an 8-hex FNV-1a
/// suffix whenever sanitization altered characters (e.g. `Sales.EU` vs `Sales EU`).
#[must_use]
pub fn build_relocate_file_stem(target_db: &str) -> String {
    let safe_db = sanitize_identifier(target_db);
    if safe_db == target_db {
        safe_db
    } else {
        let mut h: u32 = 0x811c_9dc5;
        for b in target_db.as_bytes() {
            h ^= u32::from(*b);
            h = h.wrapping_mul(0x0100_0193);
        }
        format!("{safe_db}_{h:08x}")
    }
}

/// Builds a `WITH MOVE` destination path for a single logical file entry, handling Data (`D`),
/// Log (`L`), FILESTREAM / In-Memory OLTP (`S`), and Full-Text (`F`) containers cleanly (#122).
#[must_use]
pub fn build_relocate_dest_path(
    target_db: &str,
    idx: usize,
    lf: &MsSqlLogicalFile,
    data_dir: &str,
    log_dir: &str,
    saw_primary_data: &mut bool,
) -> String {
    let is_log = lf.file_type.eq_ignore_ascii_case("L");
    let is_container_dir =
        lf.file_type.eq_ignore_ascii_case("S") || lf.file_type.eq_ignore_ascii_case("F");
    let dir = if is_log { log_dir } else { data_dir };
    let sep = if dir.starts_with('/') { '/' } else { '\\' };
    let clean_dir = dir.trim_end_matches(['\\', '/']);
    let stem = build_relocate_file_stem(target_db);
    if is_container_dir {
        format!("{clean_dir}{sep}{stem}_{idx}_fs")
    } else if is_log {
        format!("{clean_dir}{sep}{stem}_{idx}.ldf")
    } else if !*saw_primary_data {
        *saw_primary_data = true;
        format!("{clean_dir}{sep}{stem}_{idx}.mdf")
    } else {
        format!("{clean_dir}{sep}{stem}_{idx}.ndf")
    }
}

/// Builds a single safe T-SQL `RESTORE DATABASE` / `RESTORE LOG` statement for live execution
/// against SQL Server 2019 / 2022 / 2025 with `USE [master];`, optional `CHECKSUM`, optional
/// `WITH MOVE` relocation (including FILESTREAM/In-Memory OLTP containers and DIFF/LOG new files),
/// and exact `NORECOVERY` / `STANDBY` / `RECOVERY` clause (#113, #122).
#[allow(clippy::too_many_arguments)]
pub fn build_mssql_restore_step_sql(
    target_db: &str,
    backup_kind: BackupKind,
    disk_path: &str,
    recovery: &MsSqlStepRecovery,
    allow_replace: bool,
    logical_files: &[MsSqlLogicalFile],
    relocate_data_dir: Option<&str>,
    relocate_log_dir: Option<&str>,
) -> Result<String, MsSqlError> {
    build_mssql_restore_step_sql_with_checksum(
        target_db,
        backup_kind,
        disk_path,
        recovery,
        allow_replace,
        true,
        logical_files,
        relocate_data_dir,
        relocate_log_dir,
    )
}

/// Same as `build_mssql_restore_step_sql`, allowing callers to omit `CHECKSUM` when restoring
/// a backup taken with `checksum = false` (`HasBackupChecksums = 0`, preventing SQL Server Msg 3187, #122).
#[allow(clippy::too_many_arguments)]
pub fn build_mssql_restore_step_sql_with_checksum(
    target_db: &str,
    backup_kind: BackupKind,
    disk_path: &str,
    recovery: &MsSqlStepRecovery,
    allow_replace: bool,
    with_checksum: bool,
    logical_files: &[MsSqlLogicalFile],
    relocate_data_dir: Option<&str>,
    relocate_log_dir: Option<&str>,
) -> Result<String, MsSqlError> {
    let q_db = quote_ident(target_db)?;
    let q_disk = quote_literal(disk_path)?;
    let rec_clause = match recovery {
        MsSqlStepRecovery::NoRecovery => "NORECOVERY".to_string(),
        MsSqlStepRecovery::Recovery => "RECOVERY".to_string(),
        MsSqlStepRecovery::Standby { undo_file_path } => {
            format!("STANDBY = {}", quote_literal(undo_file_path)?)
        }
    };

    let mut clauses = vec![rec_clause];
    if with_checksum {
        clauses.push("CHECKSUM".to_string());
    }
    if backup_kind == BackupKind::Full && allow_replace {
        clauses.push("REPLACE".to_string());
    }
    if !logical_files.is_empty()
        && let Some(data_dir) = relocate_data_dir.map(str::trim).filter(|s| !s.is_empty())
    {
        let log_dir = relocate_log_dir
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(data_dir);
        let mut saw_primary_data = false;
        for (idx, lf) in logical_files.iter().enumerate() {
            let dest = build_relocate_dest_path(
                target_db,
                idx,
                lf,
                data_dir,
                log_dir,
                &mut saw_primary_data,
            );
            clauses.push(format!(
                "MOVE {} TO {}",
                quote_literal(&lf.logical_name)?,
                quote_literal(&dest)?
            ));
        }
    }

    let verb = match backup_kind {
        BackupKind::Full | BackupKind::Diff => "RESTORE DATABASE",
        BackupKind::Log => "RESTORE LOG",
    };
    Ok(format!(
        "USE [master]; {verb} {q_db} FROM DISK = {q_disk} WITH {};",
        clauses.join(", ")
    ))
}

/// Builds `DBCC CHECKDB ([db]) WITH NO_INFOMSGS, ALL_ERRORMSGS, DATA_PURITY, TABLERESULTS;`.
pub fn build_mssql_checkdb_sql(database_name: &str) -> Result<String, MsSqlError> {
    let q_db = quote_ident(database_name)?;
    Ok(format!(
        "DBCC CHECKDB ({q_db}) WITH NO_INFOMSGS, ALL_ERRORMSGS, DATA_PURITY, TABLERESULTS;"
    ))
}

/// Builds a safe idempotent drop statement for isolated verification databases (`*_DB2WORM_Check`).
/// Executes from `[master]` and guards `SET SINGLE_USER` behind `Status = 'ONLINE'` so databases
/// stuck in `RESTORING` after an aborted mid-chain restore are still dropped cleanly (#113).
pub fn build_mssql_drop_db_sql(database_name: &str) -> Result<String, MsSqlError> {
    let q_db = quote_ident(database_name)?;
    let q_lit = quote_literal(database_name)?;
    Ok(format!(
        "USE [master]; IF DB_ID({q_lit}) IS NOT NULL BEGIN \
         IF DATABASEPROPERTYEX({q_lit}, 'Status') = 'ONLINE' \
         ALTER DATABASE {q_db} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; \
         DROP DATABASE {q_db}; END;"
    ))
}

/// Disconnects active user sessions on a `STANDBY` / `ONLINE` target DB using `KILL` via
/// `sys.dm_exec_sessions` from `[master]` — NEVER flipping `SET SINGLE_USER` so `STANDBY` and
/// promoted production DBs are never left locked out in single-user mode (#113).
pub fn build_mssql_kick_sessions_sql(database_name: &str) -> Result<String, MsSqlError> {
    let q_lit = quote_literal(database_name)?;
    Ok(format!(
        "USE [master]; IF DB_ID({q_lit}) IS NOT NULL BEGIN \
         DECLARE @kill nvarchar(max) = N''; \
         SELECT @kill = @kill + N'KILL ' + CAST(session_id AS nvarchar(10)) + N';' \
         FROM sys.dm_exec_sessions \
         WHERE database_id = DB_ID({q_lit}) AND session_id <> @@SPID AND is_user_process = 1; \
         IF LEN(@kill) > 0 EXEC sp_executesql @kill; END;"
    ))
}

/// Promotes a warm-standby (`RESTORING` or `STANDBY`) database to `ONLINE` (`WITH RECOVERY`) from
/// `[master]` and guarantees `MULTI_USER` access so applications can connect immediately (#113).
pub fn build_mssql_promote_sql(database_name: &str) -> Result<String, MsSqlError> {
    let q_db = quote_ident(database_name)?;
    let q_lit = quote_literal(database_name)?;
    Ok(format!(
        "USE [master]; RESTORE DATABASE {q_db} WITH RECOVERY; \
         IF DATABASEPROPERTYEX({q_lit}, 'UserAccess') <> 'MULTI_USER' \
         ALTER DATABASE {q_db} SET MULTI_USER WITH ROLLBACK IMMEDIATE;"
    ))
}
