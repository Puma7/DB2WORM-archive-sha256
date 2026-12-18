use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::types::{BackupId, BackupKind, DatabaseEngine, WormProtectionLevel};

pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const PART_FILE_SUFFIX: &str = ".part";
pub const MANIFEST_FILE_SUFFIX: &str = ".manifest.json";

/// Reserved internal directory names under the storage subdir that never contain user DB backups (#11).
/// User databases beginning with `_` (e.g. `_ERP` or sanitized `Öl`) are NOT skipped!
pub const INTERNAL_STORAGE_DIRS: &[&str] =
    &["_worm_probes", "_probe", "_staging", "_restore_tests"];

#[must_use]
pub fn is_internal_storage_dir(name: &str) -> bool {
    INTERNAL_STORAGE_DIRS
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(name))
}

/// Logical/physical file entry returned by SQL Server `RESTORE FILELISTONLY` for `WITH MOVE` (#41).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsSqlLogicalFile {
    pub logical_name: String,
    pub physical_name: String,
    /// `"D"` for data files (`.mdf`/`.ndf`), `"L"` for transaction log files (`.ldf`), etc.
    pub file_type: String,
}

/// Export status for PostgreSQL cluster globals (`pg_dumpall --globals-only`, #72).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PgGlobalsStatus {
    Included,
    IncludedNoRolePasswords,
    Missing { reason: String },
    Skipped,
}

/// SQL Server LSN, recovery-fork, native boundary, timezone offset & filelist metadata embedded
/// in the manifest so a restore chain can be rebuilt from the NAS even after total server loss.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsSqlLsnMetadata {
    pub first_lsn: String,
    pub last_lsn: String,
    pub checkpoint_lsn: String,
    pub database_backup_lsn: String,
    pub backup_set_guid: String,
    pub differential_base_guid: Option<String>,
    pub recovery_fork_id: String,
    pub is_damaged: bool,
    /// Native SQL Server `BackupStartDate` converted to UTC using server offset (#22).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_start_utc: Option<DateTime<Utc>>,
    /// Native SQL Server `BackupFinishDate` converted to UTC using server offset (#22).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_finish_utc: Option<DateTime<Utc>>,
    /// Source SQL Server local timezone offset in minutes from UTC (`DATEDIFF(MINUTE, GETUTCDATE(), GETDATE())`, #41).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_utc_offset_minutes: Option<i32>,
    /// Logical database files captured via `RESTORE FILELISTONLY` for safe `WITH MOVE` generation (#41).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logical_files: Vec<MsSqlLogicalFile>,
    /// Native SQL Server `RESTORE HEADERONLY` `HasBackupChecksums` flag so `RESTORE` omits `CHECKSUM`
    /// on backups taken with `checksum = false` (preventing Msg 3187, #122). `None` preserves legacy default (`true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_backup_checksums: Option<bool>,
}

/// Self-describing backup manifest stored next to every uploaded `.7z` archive on the NAS.
/// A backup artifact is ONLY considered valid once its matching manifest exists and validates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub schema_version: u32,
    pub backup_id: BackupId,
    pub engine: DatabaseEngine,
    pub database_name: String,
    pub backup_kind: BackupKind,
    pub is_copy_only: bool,
    pub created_at_utc: DateTime<Utc>,
    pub created_at_epoch: i64,
    pub archive_file_name: String,
    pub archive_size_bytes: u64,
    pub archive_sha256: String,
    pub original_file_name: String,
    pub original_size_bytes: u64,
    pub encrypted: bool,
    pub header_encrypted: bool,
    pub compression_level: u8,
    pub server_free_bytes: u64,
    pub worm_level_at_upload: WormProtectionLevel,
    pub mssql_lsn: Option<MsSqlLsnMetadata>,
    pub tool_version: String,
    /// Optional stable source identity (`engine:host:port:instance:db`) to disambiguate colliding DB names (#14).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    /// Export outcome of PostgreSQL `pg_dumpall --globals-only` (#72).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg_globals_status: Option<PgGlobalsStatus>,
}

impl BackupManifest {
    /// Generates a deterministic, WORM-safe base filename containing DB, kind, UTC timestamp, and ULID.
    #[must_use]
    pub fn build_base_name(
        database_name: &str,
        backup_kind: BackupKind,
        created_at_utc: DateTime<Utc>,
        backup_id: BackupId,
    ) -> String {
        let sanitized_db = sanitize_identifier(database_name);
        let stamp = created_at_utc.format("%Y%m%dT%H%M%SZ");
        format!(
            "{sanitized_db}_{}_{stamp}_{backup_id}",
            backup_kind.as_str()
        )
    }

    #[must_use]
    pub fn manifest_file_name(&self) -> String {
        format!("{}{MANIFEST_FILE_SUFFIX}", self.archive_file_name)
    }

    #[must_use]
    pub fn part_file_name(archive_file_name: &str) -> String {
        format!("{archive_file_name}{PART_FILE_SUFFIX}")
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(CoreError::InvalidManifest(format!(
                "unsupported schema_version {} (expected {MANIFEST_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        if self.database_name.trim().is_empty() {
            return Err(CoreError::InvalidManifest(
                "database_name must not be empty".to_string(),
            ));
        }
        validate_single_filename(&self.archive_file_name, "archive_file_name")?;
        validate_single_filename(&self.original_file_name, "original_file_name")?;
        if self.archive_size_bytes == 0 {
            return Err(CoreError::InvalidManifest(
                "archive_size_bytes must be greater than zero".to_string(),
            ));
        }
        if self.archive_sha256.len() != 64
            || !self.archive_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(CoreError::InvalidManifest(
                "archive_sha256 must be a 64-character hex string".to_string(),
            ));
        }
        if let Some(lsn) = &self.mssql_lsn {
            if lsn.is_damaged {
                return Err(CoreError::InvalidManifest(
                    "MSSQL backup header reports is_damaged = true".to_string(),
                ));
            }
            for (field, raw) in [
                ("first_lsn", lsn.first_lsn.as_str()),
                ("last_lsn", lsn.last_lsn.as_str()),
                ("checkpoint_lsn", lsn.checkpoint_lsn.as_str()),
                ("database_backup_lsn", lsn.database_backup_lsn.as_str()),
            ] {
                if raw.parse::<u128>().is_err() {
                    return Err(CoreError::InvalidManifest(format!(
                        "mssql_lsn.{field} must be a valid unsigned integer (got '{raw}')"
                    )));
                }
            }
            if lsn.backup_set_guid.trim().is_empty() || lsn.recovery_fork_id.trim().is_empty() {
                return Err(CoreError::InvalidManifest(
                    "mssql_lsn.backup_set_guid and recovery_fork_id must not be empty".to_string(),
                ));
            }
        }
        Ok(())
    }

    pub fn to_pretty_json(&self) -> Result<String, CoreError> {
        self.validate()?;
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(raw: &str) -> Result<Self, CoreError> {
        let parsed: Self = serde_json::from_str(raw)?;
        parsed.validate()?;
        Ok(parsed)
    }
}

const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validates that `name` is a single safe filename with no traversal, separators, drive/ADS colons,
/// control characters, leading/trailing whitespace, trailing dots (including `.` and `..`),
/// or Windows reserved device names.
pub fn validate_single_filename(name: &str, field: &str) -> Result<(), CoreError> {
    if name.is_empty()
        || name != name.trim()
        || name.ends_with('.')
        || name.chars().any(|c| {
            matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*') || c.is_control()
        })
    {
        return Err(CoreError::InvalidManifest(format!(
            "{field} must be a safe single filename without path traversal or control characters"
        )));
    }
    let stem = name.split('.').next().unwrap_or("").trim_end();
    if WINDOWS_RESERVED_DEVICES
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
    {
        return Err(CoreError::InvalidManifest(format!(
            "{field} must not use a reserved Windows device name"
        )));
    }
    Ok(())
}

/// Replaces unsafe filename characters so database names cannot cause path traversal,
/// collide with Windows reserved device names (`CON`, `AUX`, `NUL`, ...), or collide
/// with internal DB2WORM storage directories (`_staging`, `_probe`, `_worm_probes`, ...).
#[must_use]
pub fn sanitize_identifier(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        return "unnamed".to_string();
    }
    if WINDOWS_RESERVED_DEVICES
        .iter()
        .any(|reserved| cleaned.eq_ignore_ascii_case(reserved))
        || is_internal_storage_dir(&cleaned)
    {
        return format!("db_{cleaned}");
    }
    cleaned
}
