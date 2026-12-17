use chrono::{DateTime, FixedOffset, NaiveDateTime, TimeZone, Utc};
use db2worm_core::BackupKind;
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
