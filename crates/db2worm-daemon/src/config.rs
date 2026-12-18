use std::path::{Path, PathBuf};

use db2worm_core::{DatabaseEngine, Locale, NetworkProfile};
use db2worm_notify::NotifyConfig;
use db2worm_storage::{NasVendorProfile, S3ObjectLockMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::jobs::{
    BackupJobConfig, DbmsConnectionConfig, RestoreMirrorTaskConfig, ServerIdentityConfig,
    validate_multi_server_config,
};

pub const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8742";
pub const DEFAULT_UPDATE_REPO: &str = "Puma7/DB2WORM";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    #[default]
    Stable,
    Prerelease,
}

impl UpdateChannel {
    #[must_use]
    pub fn parse_or_default(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("prerelease") {
            Self::Prerelease
        } else {
            Self::Stable
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Prerelease => "prerelease",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateConfig {
    #[serde(default)]
    pub channel: UpdateChannel,
    #[serde(default = "default_update_repo")]
    pub repo: String,
}

fn default_update_repo() -> String {
    DEFAULT_UPDATE_REPO.to_string()
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            channel: UpdateChannel::Stable,
            repo: default_update_repo(),
        }
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Configuration I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Invalid TOML configuration: {0}")]
    TomlRead(#[from] toml::de::Error),

    #[error("Failed to serialize TOML configuration: {0}")]
    TomlWrite(#[from] toml::ser::Error),

    #[error("Configuration validation failed: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    Light,
    Dark,
}

impl Theme {
    #[must_use]
    pub fn parse_or_default(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("dark") {
            Self::Dark
        } else {
            Self::Light
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperatingMode {
    /// Safe parallel test mode: runs COPY_ONLY FULL only; DIFF and LOG remain disabled.
    #[default]
    Test,
    /// Full production mode: regular FULL + DIFF + LOG + automated restore tests.
    Production,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleConfig {
    pub full_hour_utc: u32,
    pub full_minute_utc: u32,
    pub diff_start_hour_utc: u32,
    pub diff_end_hour_utc: u32,
    pub diff_interval_hours: u32,
    pub diff_minute_utc: u32,
    pub log_interval_minutes: u32,
    pub log_offset_minute: u32,
    /// ISO weekday (1 = Mon .. 7 = Sun).
    pub restore_test_weekday: u32,
    pub restore_test_hour_utc: u32,
    pub restore_test_minute_utc: u32,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            full_hour_utc: 1,
            full_minute_utc: 5,
            diff_start_hour_utc: 5,
            diff_end_hour_utc: 21,
            diff_interval_hours: 4,
            diff_minute_utc: 5,
            log_interval_minutes: 10,
            log_offset_minute: 5,
            restore_test_weekday: 7, // Sunday
            restore_test_hour_utc: 6,
            restore_test_minute_utc: 5,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageTargetConfig {
    pub target_id: String,
    pub vendor_profile: NasVendorProfile,
    pub smb_unc: Option<String>,
    pub smb_username: Option<String>,
    pub local_path: Option<PathBuf>,
    #[serde(default)]
    pub s3_endpoint: Option<String>,
    #[serde(default)]
    pub s3_region: Option<String>,
    #[serde(default)]
    pub s3_bucket: Option<String>,
    #[serde(default)]
    pub s3_access_key_env: Option<String>,
    #[serde(default)]
    pub s3_secret_key_env: Option<String>,
    #[serde(default)]
    pub s3_object_lock_mode: Option<S3ObjectLockMode>,
    pub subdir: String,
    pub quota_gb: u64,
    pub retention_days: u32,
    pub worm_lock_days: u32,
}

impl Default for StorageTargetConfig {
    fn default() -> Self {
        Self {
            target_id: "primary-nas".to_string(),
            vendor_profile: NasVendorProfile::SynologyWriteOnce,
            smb_unc: Some(r"\\100.64.0.10\sqlbackup".to_string()),
            smb_username: Some("sqlbackup".to_string()),
            local_path: None,
            s3_endpoint: None,
            s3_region: None,
            s3_bucket: None,
            s3_access_key_env: None,
            s3_secret_key_env: None,
            s3_object_lock_mode: None,
            subdir: "DB2WORM".to_string(),
            quota_gb: 4096,
            retention_days: 35,
            worm_lock_days: 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseTargetConfig {
    pub name: String,
    pub engine: DatabaseEngine,
    pub host: String,
    pub port: Option<u16>,
    /// Optional MS SQL named instance (e.g., `WAWI` for `MSSQL$WAWI`).
    pub instance_name: Option<String>,
    pub username: Option<String>,
    /// Environment variable name holding the database password (never store plaintext passwords in TOML).
    pub password_env: Option<String>,
    /// Use Windows Integrated Authentication (SSPI) for MS SQL Server.
    #[serde(default)]
    pub windows_auth: bool,
    /// Trust self-signed SQL Server TLS certificate (defaults to `false` for security, #48).
    #[serde(default)]
    pub trust_server_certificate: bool,
    /// Optional CA certificate file path for SQL Server TLS verification (#48).
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
    /// Optional SQL-Server-side path corresponding to the daemon staging dir for remote/containerized SQL (#24).
    #[serde(default)]
    pub sql_server_staging_dir: Option<PathBuf>,
    /// Optional explicit instance-wide `msdb` backup-history retention horizon in days (`None` = disabled, #36).
    #[serde(default)]
    pub msdb_cleanup_retention_days: Option<u32>,
    /// Fail PostgreSQL backup if `pg_dumpall --globals-only` cannot export cluster roles/tablespaces (#72).
    #[serde(default)]
    pub require_pg_globals: bool,
    /// Enable SQL Server native backup compression (default `false` so 7-Zip performs single-pass compression).
    #[serde(default)]
    pub sql_compress: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    pub bind_addr: String,
    pub locale: Locale,
    pub theme: Theme,
    pub data_dir: PathBuf,
    pub mode: OperatingMode,
    pub encrypt_archives: bool,
    /// Must be explicitly set to `true` after the operator exports and verifies the 7-Zip recovery key.
    pub recovery_key_confirmed: bool,
    pub network_profile: NetworkProfile,
    pub tailscale_target_ip: Option<String>,
    pub storage: StorageTargetConfig,
    #[serde(default)]
    pub databases: Vec<DatabaseTargetConfig>,
    pub schedule: ScheduleConfig,
    pub notify: NotifyConfig,
    #[serde(default)]
    pub server: ServerIdentityConfig,
    #[serde(default)]
    pub connections: Vec<DbmsConnectionConfig>,
    #[serde(default)]
    pub jobs: Vec<BackupJobConfig>,
    #[serde(default)]
    pub restore_tasks: Vec<RestoreMirrorTaskConfig>,
    #[serde(default)]
    pub updates: UpdateConfig,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            bind_addr: DEFAULT_BIND_ADDR.to_string(),
            locale: Locale::En,
            theme: Theme::Light,
            data_dir: PathBuf::from("./db2worm-data"),
            mode: OperatingMode::Test,
            encrypt_archives: true,
            recovery_key_confirmed: false,
            network_profile: NetworkProfile::TailscaleStrict,
            tailscale_target_ip: Some("100.64.0.10".to_string()),
            storage: StorageTargetConfig::default(),
            databases: Vec::new(),
            schedule: ScheduleConfig::default(),
            notify: NotifyConfig {
                reminder_hours: db2worm_notify::DEFAULT_REMINDER_HOURS,
                ..Default::default()
            },
            server: ServerIdentityConfig::default(),
            connections: Vec::new(),
            jobs: Vec::new(),
            restore_tasks: Vec::new(),
            updates: UpdateConfig::default(),
        }
    }
}

impl DaemonConfig {
    /// Creates a starter configuration whose `data_dir` is anchored to `explicit_data_dir` or
    /// the config file's parent directory (never writing into `System32` or `/` under SCM/systemd, #23, #46).
    #[must_use]
    pub fn for_config_path(cfg_path: &Path, explicit_data_dir: Option<PathBuf>) -> Self {
        let mut cfg = Self::default();
        if let Some(dir) = explicit_data_dir {
            cfg.data_dir = dir;
        } else if let Some(parent) = non_empty_parent(cfg_path) {
            cfg.data_dir = parent.join("data");
        }
        cfg
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Saves configuration atomically via sibling temp file + `sync_all` + rename (#47).
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        if let Some(parent) = non_empty_parent(path) {
            std::fs::create_dir_all(parent)?;
        }
        let body = self.to_pretty_toml()?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("db2worm.toml");
        let tmp_path =
            path.with_file_name(format!(".{name}.{}.tmp", db2worm_core::OperationId::new()));
        {
            use std::io::Write;
            #[cfg(unix)]
            let mut f = {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp_path)?
            };
            #[cfg(not(unix))]
            let mut f = std::fs::File::create(&tmp_path)?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
        }
        db2worm_core::atomic_replace_file(&tmp_path, path)?;
        Ok(())
    }

    pub fn to_pretty_toml(&self) -> Result<String, ConfigError> {
        Ok(toml::to_string_pretty(self)?)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.bind_addr.trim().is_empty() {
            return Err(ConfigError::Validation(
                "bind_addr must not be empty".to_string(),
            ));
        }
        let any_encryption_active =
            self.encrypt_archives || self.jobs.iter().any(|j| j.enabled && j.compression.encrypt);
        if self.mode == OperatingMode::Production
            && any_encryption_active
            && !self.recovery_key_confirmed
        {
            return Err(ConfigError::Validation(
                "Production mode with encryption requires recovery_key_confirmed = true after exporting the 7-Zip recovery key."
                    .to_string(),
            ));
        }
        if self.schedule.full_hour_utc > 23 || self.schedule.full_minute_utc > 59 {
            return Err(ConfigError::Validation(
                "full schedule hour/minute out of range".to_string(),
            ));
        }
        if self.schedule.diff_start_hour_utc > 23
            || self.schedule.diff_end_hour_utc > 23
            || self.schedule.diff_minute_utc > 59
        {
            return Err(ConfigError::Validation(
                "diff schedule hour/minute out of range (0..=23 / 0..=59)".to_string(),
            ));
        }
        if self.schedule.log_offset_minute > 59 {
            return Err(ConfigError::Validation(
                "log_offset_minute must be 0..=59".to_string(),
            ));
        }
        if self.schedule.restore_test_hour_utc > 23 || self.schedule.restore_test_minute_utc > 59 {
            return Err(ConfigError::Validation(
                "restore_test schedule hour/minute out of range (0..=23 / 0..=59)".to_string(),
            ));
        }
        if self.schedule.diff_interval_hours == 0 || self.schedule.diff_interval_hours > 24 {
            return Err(ConfigError::Validation(
                "diff_interval_hours must be 1..=24".to_string(),
            ));
        }
        if self.schedule.log_interval_minutes == 0 || self.schedule.log_interval_minutes > 1440 {
            return Err(ConfigError::Validation(
                "log_interval_minutes must be 1..=1440".to_string(),
            ));
        }
        if !(1..=7).contains(&self.schedule.restore_test_weekday) {
            return Err(ConfigError::Validation(
                "restore_test_weekday must be 1 (Mon) .. 7 (Sun)".to_string(),
            ));
        }
        if self.storage.quota_gb == 0 || self.storage.retention_days == 0 {
            return Err(ConfigError::Validation(
                "storage.quota_gb and storage.retention_days must be >= 1".to_string(),
            ));
        }
        if !self.storage.subdir.trim().is_empty() {
            db2worm_storage::normalize_rel_path(&self.storage.subdir)
                .map_err(|err| ConfigError::Validation(format!("Invalid storage.subdir: {err}")))?;
        }
        if let Some(ep) = self.storage.s3_endpoint.as_deref()
            && !ep.trim().is_empty()
            && self
                .storage
                .s3_bucket
                .as_deref()
                .is_none_or(|b| b.trim().is_empty())
        {
            return Err(ConfigError::Validation(
                "storage.s3_bucket is required when storage.s3_endpoint is configured".to_string(),
            ));
        }
        if let Some(bucket) = self.storage.s3_bucket.as_deref()
            && !bucket.trim().is_empty()
            && self
                .storage
                .s3_endpoint
                .as_deref()
                .is_none_or(|ep| ep.trim().is_empty())
        {
            return Err(ConfigError::Validation(
                "storage.s3_endpoint is required when storage.s3_bucket is configured".to_string(),
            ));
        }
        let mut seen_names = std::collections::HashSet::new();
        for db in &self.databases {
            if db.name.trim().is_empty() || db.host.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "database name and host must not be empty".to_string(),
                ));
            }
            if !seen_names.insert(db.name.trim().to_ascii_lowercase()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate database name '{}' in [[databases]]",
                    db.name
                )));
            }
            if let Some(pw_env) = db.password_env.as_deref() {
                crate::jobs::validate_db_password_env_name(pw_env)
                    .map_err(ConfigError::Validation)?;
            }
            if db.engine == DatabaseEngine::PostgreSql
                && db.username.as_deref().is_none_or(|u| u.trim().is_empty())
            {
                return Err(ConfigError::Validation(format!(
                    "PostgreSQL database '{}' requires a non-empty username",
                    db.name
                )));
            }
        }
        if let Some(ref smtp) = self.notify.smtp {
            if smtp.host.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "notify.smtp.host must not be empty".to_string(),
                ));
            }
            if smtp.port == 0 {
                return Err(ConfigError::Validation(
                    "notify.smtp.port must be 1..=65535".to_string(),
                ));
            }
            if smtp.from.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "notify.smtp.from must not be empty".to_string(),
                ));
            }
            if !smtp.to.iter().any(|r| !r.trim().is_empty()) {
                return Err(ConfigError::Validation(
                    "notify.smtp.to must contain at least one non-empty recipient".to_string(),
                ));
            }
            if smtp.tls_mode == db2worm_notify::SmtpTlsMode::None
                && !smtp.username.trim().is_empty()
            {
                return Err(ConfigError::Validation(
                    "notify.smtp.tls_mode = none cannot be combined with SMTP authentication username (use start_tls or implicit_tls)".to_string(),
                ));
            }
        }
        validate_multi_server_config(
            &self.server,
            &self.connections,
            &self.jobs,
            &self.restore_tasks,
        )
        .map_err(ConfigError::Validation)?;
        Ok(())
    }
}

/// Returns `true` ONLY when `bind_addr` listens strictly on a loopback address (`127.x.x.x`, `::1`, or `localhost`, #47).
#[must_use]
pub fn is_loopback_bind(bind_addr: &str) -> bool {
    let trimmed = bind_addr.trim();
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return sock.ip().is_loopback();
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        trimmed.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Returns `Some(parent)` only when `path` has a non-empty parent directory (prevents `create_dir_all("")` errors).
#[must_use]
pub fn non_empty_parent(path: &Path) -> Option<&Path> {
    path.parent().filter(|p| !p.as_os_str().is_empty())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use db2worm_notify::{SmtpConfig, SmtpTlsMode};

    use super::*;

    fn valid_smtp() -> SmtpConfig {
        SmtpConfig {
            host: "mail.example.com".to_string(),
            port: 587,
            username: "alerts@example.com".to_string(),
            password: None,
            from: "db2worm@example.com".to_string(),
            to: vec!["ops@example.com".to_string()],
            tls_mode: SmtpTlsMode::StartTls,
        }
    }

    fn sample_conn() -> DbmsConnectionConfig {
        DbmsConnectionConfig {
            id: "c1".to_string(),
            name: "Main SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        }
    }

    #[test]
    fn smtp_validation_checks_host_port_from_to_and_tls_auth_barriers() {
        let mut cfg = DaemonConfig::default();
        cfg.notify.smtp = Some(valid_smtp());
        assert!(cfg.validate().is_ok());

        // Blank host rejected
        cfg.notify.smtp = Some(SmtpConfig {
            host: "   ".to_string(),
            ..valid_smtp()
        });
        assert!(cfg.validate().is_err());

        // Port 0 rejected
        cfg.notify.smtp = Some(SmtpConfig {
            port: 0,
            ..valid_smtp()
        });
        assert!(cfg.validate().is_err());

        // Blank from rejected
        cfg.notify.smtp = Some(SmtpConfig {
            from: "  ".to_string(),
            ..valid_smtp()
        });
        assert!(cfg.validate().is_err());

        // Empty or whitespace-only recipients rejected
        cfg.notify.smtp = Some(SmtpConfig {
            to: vec!["   ".to_string()],
            ..valid_smtp()
        });
        assert!(cfg.validate().is_err());
        cfg.notify.smtp = Some(SmtpConfig {
            to: Vec::new(),
            ..valid_smtp()
        });
        assert!(cfg.validate().is_err());

        // Plaintext SMTP (`tls_mode = None`) MUST reject non-empty username, allow empty username
        cfg.notify.smtp = Some(SmtpConfig {
            tls_mode: SmtpTlsMode::None,
            username: "authuser".to_string(),
            ..valid_smtp()
        });
        assert!(cfg.validate().is_err());

        cfg.notify.smtp = Some(SmtpConfig {
            tls_mode: SmtpTlsMode::None,
            username: "   ".to_string(),
            ..valid_smtp()
        });
        assert!(cfg.validate().is_ok());

        cfg.notify.smtp = Some(SmtpConfig {
            tls_mode: SmtpTlsMode::ImplicitTls,
            username: "authuser".to_string(),
            ..valid_smtp()
        });
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validation_checks_encrypted_jobs_s3_endpoint_and_storage_subdir() {
        let mut cfg = DaemonConfig {
            mode: OperatingMode::Production,
            encrypt_archives: false,
            recovery_key_confirmed: false,
            connections: vec![sample_conn()],
            ..Default::default()
        };
        assert!(cfg.validate().is_ok());

        // Disabled encrypted job does NOT require recovery_key_confirmed.
        let mut job = BackupJobConfig {
            id: "j1".to_string(),
            name: "Nightly".to_string(),
            connection_id: "c1".to_string(),
            enabled: false,
            ..Default::default()
        };
        job.compression.encrypt = true;
        cfg.jobs = vec![job.clone()];
        assert!(cfg.validate().is_ok());

        // Enabled unencrypted job does NOT require recovery_key_confirmed.
        job.enabled = true;
        job.compression.encrypt = false;
        cfg.jobs = vec![job.clone()];
        assert!(cfg.validate().is_ok());

        // Enabled encrypted job in Production MUST require recovery_key_confirmed.
        job.compression.encrypt = true;
        cfg.jobs = vec![job];
        assert!(cfg.validate().is_err());
        cfg.recovery_key_confirmed = true;
        assert!(cfg.validate().is_ok());

        // storage.s3_bucket without storage.s3_endpoint rejected; blank bucket allowed; both allowed.
        cfg.storage.s3_bucket = Some("worm-bucket".to_string());
        cfg.storage.s3_endpoint = None;
        assert!(cfg.validate().is_err());
        cfg.storage.s3_endpoint = Some("   ".to_string());
        assert!(cfg.validate().is_err());
        cfg.storage.s3_endpoint = Some("https://s3.example.com".to_string());
        assert!(cfg.validate().is_ok());
        cfg.storage.s3_bucket = Some("   ".to_string());
        cfg.storage.s3_endpoint = None;
        assert!(cfg.validate().is_ok());
        cfg.storage.s3_bucket = None;

        // storage.subdir validated via normalize_rel_path when non-empty.
        cfg.storage.subdir = "../escape".to_string();
        assert!(cfg.validate().is_err());
        cfg.storage.subdir = String::new();
        assert!(cfg.validate().is_ok());
        cfg.storage.subdir = "DB2WORM/Prod".to_string();
        assert!(cfg.validate().is_ok());
    }
}
