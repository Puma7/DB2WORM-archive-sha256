use std::collections::HashSet;
use std::path::PathBuf;

use chrono::{DateTime, Datelike, Timelike, Utc};
use db2worm_core::{BackupKind, DatabaseEngine, sanitize_identifier};
use serde::{Deserialize, Serialize};

use crate::config::{DatabaseTargetConfig, OperatingMode};
use crate::scheduler::ScheduledAction;

const fn default_true() -> bool {
    true
}

fn default_server_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "DB2WORM-Server".to_string())
}

fn default_timezone() -> String {
    "UTC".to_string()
}

const fn default_min_free_disk_gb() -> u64 {
    20
}

/// Host identity, timezone, and health-check alert thresholds displayed on the Server Overview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerIdentityConfig {
    pub server_name: String,
    pub timezone: String,
    pub health_check_enabled: bool,
    pub min_free_disk_gb: u64,
    pub alert_on_server_down: bool,
    pub alert_on_db_health_error: bool,
}

impl Default for ServerIdentityConfig {
    fn default() -> Self {
        Self {
            server_name: default_server_name(),
            timezone: default_timezone(),
            health_check_enabled: true,
            min_free_disk_gb: default_min_free_disk_gb(),
            alert_on_server_down: true,
            alert_on_db_health_error: true,
        }
    }
}

/// A named Database Management System connection on this server (supports multiple MS SQL / PostgreSQL instances per host).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbmsConnectionConfig {
    pub id: String,
    pub name: String,
    pub engine: DatabaseEngine,
    pub host: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub instance_name: Option<String>,
    #[serde(default)]
    pub windows_auth: bool,
    #[serde(default)]
    pub username: Option<String>,
    /// Environment variable name holding the password (never stored plaintext in TOML).
    #[serde(default)]
    pub password_env: Option<String>,
    #[serde(default = "default_true")]
    pub encrypt_connection: bool,
    #[serde(default)]
    pub trust_server_certificate: bool,
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
    #[serde(default)]
    pub sql_server_staging_dir: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl DbmsConnectionConfig {
    /// Materializes a concrete `DatabaseTargetConfig` for a single database on this DBMS connection.
    #[must_use]
    pub fn to_database_target(
        &self,
        database_name: &str,
        options: &JobOptionsConfig,
    ) -> DatabaseTargetConfig {
        DatabaseTargetConfig {
            name: database_name.trim().to_string(),
            engine: self.engine,
            host: self.host.clone(),
            port: self.port,
            instance_name: self.instance_name.clone(),
            username: self.username.clone(),
            password_env: self.password_env.clone(),
            windows_auth: self.engine == DatabaseEngine::MsSql && self.windows_auth,
            trust_server_certificate: self.trust_server_certificate,
            ca_cert_path: self.ca_cert_path.clone(),
            sql_server_staging_dir: self.sql_server_staging_dir.clone(),
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            sql_compress: options.sql_compression == SqlServerCompressionMode::Compress,
            enabled: self.enabled,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseSelectionMode {
    /// Automatically discovers and backs up every non-system database on the DBMS connection.
    AllNonSystem,
    /// Backs up only the explicitly checked databases in `selected_databases`.
    #[default]
    Selected,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    /// Official external 7-Zip `.7z` (LZMA2 + AES-256 + `-mhe=on` header encryption; LGPL/BSD-3-Clause CLI).
    #[default]
    SevenZip,
    /// Standard `.zip` archive via 7-Zip (`-tzip`, AES-256 when encrypted).
    Zip,
    /// Store native database backup uncompressed without wrapping in an archive.
    None,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionPriority {
    Low,
    #[default]
    BelowNormal,
    Normal,
    High,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SqlServerCompressionMode {
    #[default]
    DoNotCompress,
    Compress,
    ServerDefault,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokenChainBehavior {
    GenerateWarning,
    #[default]
    GenerateError,
    /// Automatically self-heal a broken DIFF/LOG chain by taking a fresh regular FULL backup.
    MakeFullBackup,
}

fn default_compression_level() -> u8 {
    3
}

fn default_filename_template() -> String {
    "{db}_{kind}_{timestamp}".to_string()
}

fn default_password_env() -> String {
    "DB2WORM_7Z_PASSWORD".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CompressionOptions {
    pub format: ArchiveFormat,
    /// Compression level `0` (Store) .. `9` (Ultra).
    pub level: u8,
    pub priority: CompressionPriority,
    /// Optional split volume size in MiB (e.g., `4096` -> `-v4096m`).
    pub split_volume_mb: Option<u64>,
    /// Safe filename pattern supporting `{db}`, `{kind}`, `{timestamp}`, `{host}`, `{job}`.
    pub filename_template: String,
    /// Allowlist-validated extra 7-Zip compression tuning switches (e.g., `-m0=lzma2`, `-mmt=6`).
    pub custom_7z_switches: Vec<String>,
    pub encrypt: bool,
    pub password_env: String,
}

impl Default for CompressionOptions {
    fn default() -> Self {
        Self {
            format: ArchiveFormat::SevenZip,
            level: default_compression_level(),
            priority: CompressionPriority::BelowNormal,
            split_volume_mb: None,
            filename_template: default_filename_template(),
            custom_7z_switches: Vec::new(),
            encrypt: true,
            password_env: default_password_env(),
        }
    }
}

const fn default_script_timeout_secs() -> u64 {
    300
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomScriptsConfig {
    /// Explicit opt-in switch before executing any custom SQL or OS hook script.
    pub enabled: bool,
    pub before_backup_sql: Option<String>,
    pub after_backup_sql: Option<String>,
    /// Path to `.cmd`, `.bat`, `.ps1`, `.sh`, or executable script run before the job.
    pub before_backup_script: Option<String>,
    /// Path to `.cmd`, `.bat`, `.ps1`, `.sh`, or executable script run after the job.
    pub after_backup_script: Option<String>,
    pub timeout_secs: u64,
}

impl Default for CustomScriptsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            before_backup_sql: None,
            after_backup_sql: None,
            before_backup_script: None,
            after_backup_script: None,
            timeout_secs: default_script_timeout_secs(),
        }
    }
}

fn default_all_weekdays() -> Vec<u32> {
    vec![1, 2, 3, 4, 5, 6, 7]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct JobScheduleConfig {
    pub full_interval_hours: u32,
    pub full_hour_utc: u32,
    pub full_minute_utc: u32,
    pub diff_enabled: bool,
    pub diff_interval_hours: u32,
    pub diff_start_hour_utc: u32,
    pub diff_end_hour_utc: u32,
    pub diff_minute_utc: u32,
    pub log_enabled: bool,
    pub log_interval_minutes: u32,
    pub log_offset_minute: u32,
    /// ISO weekdays (1 = Mon .. 7 = Sun).
    pub run_weekdays: Vec<u32>,
    /// Optional specific days of the month (1..=31). Empty means every day.
    pub days_of_month: Vec<u32>,
    /// Optional earliest UTC timestamp before scheduled runs begin.
    pub first_full_start_utc: Option<DateTime<Utc>>,
    /// Coalesced catch-up when a scheduled window was missed during downtime.
    pub run_missed_backups: bool,
    pub restore_test_enabled: bool,
    pub restore_test_weekday: u32,
    pub restore_test_hour_utc: u32,
    pub restore_test_minute_utc: u32,
}

impl Default for JobScheduleConfig {
    fn default() -> Self {
        Self {
            full_interval_hours: 24,
            full_hour_utc: 1,
            full_minute_utc: 5,
            diff_enabled: true,
            diff_interval_hours: 4,
            diff_start_hour_utc: 5,
            diff_end_hour_utc: 21,
            diff_minute_utc: 5,
            log_enabled: true,
            log_interval_minutes: 10,
            log_offset_minute: 5,
            run_weekdays: default_all_weekdays(),
            days_of_month: Vec::new(),
            first_full_start_utc: None,
            run_missed_backups: true,
            restore_test_enabled: true,
            restore_test_weekday: 7,
            restore_test_hour_utc: 6,
            restore_test_minute_utc: 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct JobOptionsConfig {
    /// Custom temporary staging folder on the server (auto-cleaned after upload).
    pub temp_staging_dir: Option<PathBuf>,
    /// Place each database into its own `<subdir>/<db>/` subfolder.
    pub subfolder_per_database: bool,
    /// Backup one DB -> compress -> encrypt -> upload -> clean -> repeat (recommended default).
    pub one_db_at_a_time: bool,
    pub checksum: bool,
    pub verify_after_backup: bool,
    pub copy_only: bool,
    pub ignore_offline_databases: bool,
    pub sql_compression: SqlServerCompressionMode,
    pub broken_chain_behavior: BrokenChainBehavior,
    /// Optional secondary local backup folder destination alongside primary WORM storage.
    pub local_backup_copy_dir: Option<PathBuf>,
}

impl Default for JobOptionsConfig {
    fn default() -> Self {
        Self {
            temp_staging_dir: None,
            subfolder_per_database: true,
            one_db_at_a_time: true,
            checksum: true,
            verify_after_backup: true,
            copy_only: false,
            ignore_offline_databases: false,
            sql_compression: SqlServerCompressionMode::DoNotCompress,
            broken_chain_behavior: BrokenChainBehavior::GenerateError,
            local_backup_copy_dir: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct JobNotificationConfig {
    pub notify_on_failure: bool,
    pub notify_on_success: bool,
    pub send_email_confirmation: bool,
    pub dead_man_switch_url: Option<String>,
}

impl Default for JobNotificationConfig {
    fn default() -> Self {
        Self {
            notify_on_failure: true,
            notify_on_success: false,
            send_email_confirmation: false,
            dead_man_switch_url: None,
        }
    }
}

/// Complete named Backup Job tying together a DBMS Connection, database checklist, destinations,
/// schedule, compression/encryption, custom scripts, job options, and alerts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupJobConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub connection_id: String,
    pub selection_mode: DatabaseSelectionMode,
    pub selected_databases: Vec<String>,
    pub show_system_databases: bool,
    pub destination_label: String,
    pub schedule: JobScheduleConfig,
    pub compression: CompressionOptions,
    pub scripts: CustomScriptsConfig,
    pub options: JobOptionsConfig,
    pub notifications: JobNotificationConfig,
}

impl Default for BackupJobConfig {
    fn default() -> Self {
        Self {
            id: "default-job".to_string(),
            name: "Primary WORM Backup".to_string(),
            enabled: true,
            connection_id: String::new(),
            selection_mode: DatabaseSelectionMode::Selected,
            selected_databases: Vec::new(),
            show_system_databases: false,
            destination_label: "primary-nas".to_string(),
            schedule: JobScheduleConfig::default(),
            compression: CompressionOptions::default(),
            scripts: CustomScriptsConfig::default(),
            options: JobOptionsConfig::default(),
            notifications: JobNotificationConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreMirrorMode {
    /// `WITH RECOVERY` — database is immediately online and readable/writable on the target server.
    #[default]
    Recovery,
    /// `WITH NORECOVERY` — warm-standby mirror ready to apply subsequent DIFF/LOG backups continuously.
    NoRecovery,
    /// `WITH STANDBY` — read-only warm-standby mirror that can still apply subsequent DIFF/LOG backups.
    Standby,
}

/// Automated Restore / Warm-Standby Mirror task that restores fresh backups from WORM storage
/// onto a secondary database or mirror DBMS server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RestoreMirrorTaskConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// Optional job ID that triggers this restore task right after backup completion.
    pub source_job_id: Option<String>,
    /// Database name to restore (`*` for all databases found in the source folder/job).
    pub source_database: String,
    /// WORM storage subdirectory to monitor/restore from (defaults to primary `storage.subdir`).
    pub source_worm_subdir: String,
    /// Target DBMS connection ID (standby/mirror server).
    pub target_connection_id: String,
    /// Optional target database rename (e.g. `eazybusiness_Mirror`). Empty keeps source name.
    pub target_database_name: Option<String>,
    pub restore_mode: RestoreMirrorMode,
    pub relocate_data_dir: Option<PathBuf>,
    pub overwrite_existing: bool,
    pub run_after_backup: bool,
    /// Optional polling interval (minutes) when running as a dedicated standby mirror server (`0` = manual/post-backup only).
    pub poll_interval_minutes: u32,
    /// Run isolated `RESTORE ... WITH RECOVERY` + `DBCC CHECKDB` (or PostgreSQL `pg_restore` check)
    /// and alert immediately on any physical/logical corruption.
    #[serde(default = "default_true")]
    pub verify_checkdb: bool,
    /// Optional nightly UTC hour (`0..=23`) to run isolated `DBCC CHECKDB` verification (`None` = verify every new FULL).
    #[serde(default)]
    pub checkdb_hour_utc: Option<u32>,
}

impl Default for RestoreMirrorTaskConfig {
    fn default() -> Self {
        Self {
            id: "standby-mirror".to_string(),
            name: "Warm Standby Mirror".to_string(),
            enabled: false,
            source_job_id: None,
            source_database: "*".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: String::new(),
            target_database_name: None,
            restore_mode: RestoreMirrorMode::NoRecovery,
            relocate_data_dir: None,
            overwrite_existing: true,
            run_after_backup: true,
            poll_interval_minutes: 0,
            verify_checkdb: true,
            checkdb_hour_utc: None,
        }
    }
}

/// Converts a free-form display name into a clean lowercase URL/config identifier.
#[must_use]
pub fn slugify_id(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_end_matches('-').to_string();
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed
    }
}

/// Strictly validates user-supplied 7-Zip tuning switches (e.g., `-m0=lzma2 -mmt=6 -md=64m`).
/// Rejects password overrides (`-p`), listfiles (`@`), path traversal, and any non-method switch.
pub fn parse_and_validate_7z_switches(raw: &str) -> Result<Vec<String>, String> {
    const ALLOWED_PREFIXES: &[&str] = &[
        "-m0=", "-m1=", "-m2=", "-mmt=", "-md=", "-ms=", "-mfb=", "-mx=", "-mqs=", "-mtc=",
        "-mta=", "-mtm=", "-mm=", "-mf=",
    ];
    let mut switches = Vec::new();
    for token in raw.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        let allowed = ALLOWED_PREFIXES.iter().any(|p| lower.starts_with(p));
        let chars_ok = token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '=' | ':' | '_'));
        if !allowed || !chars_ok || token.len() > 64 {
            return Err(format!(
                "Unsupported or unsafe 7-Zip switch '{token}'. Allowed compression tuning switches: -m0=, -mmt=, -md=, -ms=, -mfb=, -mx=, -mqs=, -mf= (alphanumeric/=/:/_ only)."
            ));
        }
        switches.push(token.to_string());
    }
    Ok(switches)
}

/// Renders a safe backup base filename from a template (`{db}`, `{kind}`, `{timestamp}`, `{host}`, `{job}`).
#[must_use]
pub fn render_backup_filename(
    template: &str,
    db: &str,
    kind: BackupKind,
    host: &str,
    job_id: &str,
    ts_utc: DateTime<Utc>,
) -> String {
    let base = if template.trim().is_empty() {
        default_filename_template()
    } else {
        template.trim().to_string()
    };
    let rendered = base
        .replace("{db}", &sanitize_identifier(db))
        .replace("{kind}", kind.as_str())
        .replace("{timestamp}", &ts_utc.format("%Y%m%dT%H%M%SZ").to_string())
        .replace("{host}", &sanitize_identifier(host))
        .replace("{job}", &sanitize_identifier(job_id));
    sanitize_identifier(&rendered)
}

/// Evaluates whether a single `target` action is due at `now_utc` without allocating a `Vec` (#104).
fn job_action_matches_at(
    sched: &JobScheduleConfig,
    mode: OperatingMode,
    target: ScheduledAction,
    now_utc: DateTime<Utc>,
) -> bool {
    if let Some(first_start) = sched.first_full_start_utc
        && now_utc < first_start
    {
        return false;
    }
    let hour = now_utc.hour();
    let minute = now_utc.minute();
    let weekday = now_utc.weekday().number_from_monday();

    if target == ScheduledAction::RestoreTest {
        return sched.restore_test_enabled
            && weekday == sched.restore_test_weekday
            && hour == sched.restore_test_hour_utc
            && minute == sched.restore_test_minute_utc;
    }

    let day = now_utc.day();
    let weekday_allowed = sched.run_weekdays.is_empty() || sched.run_weekdays.contains(&weekday);
    let dom_allowed = sched.days_of_month.is_empty() || sched.days_of_month.contains(&day);
    if !weekday_allowed || !dom_allowed {
        return false;
    }

    match target {
        ScheduledAction::FullCopyOnly | ScheduledAction::FullRegular => {
            let expected_full = match mode {
                OperatingMode::Test => ScheduledAction::FullCopyOnly,
                OperatingMode::Production => ScheduledAction::FullRegular,
            };
            if target != expected_full {
                return false;
            }
            if sched.full_interval_hours <= 24 {
                let interval = sched.full_interval_hours.max(1);
                let hours_since_anchor = (hour + 24 - sched.full_hour_utc) % 24;
                minute == sched.full_minute_utc && hours_since_anchor.is_multiple_of(interval)
            } else {
                let mut weekday_mask: u8 = 0;
                for &w in &sched.run_weekdays {
                    if (1..=7).contains(&w) {
                        weekday_mask |= 1 << (w - 1);
                    }
                }
                let strict_weekday_subset = weekday_mask != 0 && weekday_mask != 0b0111_1111;
                let use_calendar_anchor = sched.first_full_start_utc.is_none()
                    && ((sched.full_interval_hours == 168
                        && (strict_weekday_subset || !sched.days_of_month.is_empty()))
                        || (sched.full_interval_hours >= 672 && !sched.days_of_month.is_empty()));
                if use_calendar_anchor {
                    // Weekly (168h) with a strict subset of weekdays (< 7 unique days) or explicit
                    // days-of-month, and Monthly (>=672h) with explicit days-of-month honor those
                    // calendar selectors directly instead of intersecting against epoch Monday (#88, #124).
                    hour == sched.full_hour_utc && minute == sched.full_minute_utc
                } else {
                    let interval_days = i64::from(sched.full_interval_hours.div_ceil(24));
                    let epoch_days = now_utc.timestamp().div_euclid(86_400);
                    // Anchor Monday (1970-01-05 = epoch day 4) when no explicit first_full_start_utc is set (#88).
                    let anchor_days = sched
                        .first_full_start_utc
                        .map_or(4, |dt| dt.timestamp().div_euclid(86_400));
                    hour == sched.full_hour_utc
                        && minute == sched.full_minute_utc
                        && (epoch_days - anchor_days).rem_euclid(interval_days) == 0
                }
            }
        }
        ScheduledAction::Diff => {
            if mode != OperatingMode::Production
                || !sched.diff_enabled
                || sched.diff_interval_hours == 0
            {
                return false;
            }
            let in_window = if sched.diff_start_hour_utc <= sched.diff_end_hour_utc {
                hour >= sched.diff_start_hour_utc && hour <= sched.diff_end_hour_utc
            } else {
                hour >= sched.diff_start_hour_utc || hour <= sched.diff_end_hour_utc
            };
            let hours_since_start = (hour + 24 - sched.diff_start_hour_utc) % 24;
            in_window
                && hours_since_start.is_multiple_of(sched.diff_interval_hours)
                && minute == sched.diff_minute_utc
        }
        ScheduledAction::Log => {
            if mode != OperatingMode::Production
                || !sched.log_enabled
                || sched.log_interval_minutes == 0
            {
                return false;
            }
            let minute_of_day = hour * 60 + minute;
            (minute_of_day % sched.log_interval_minutes)
                == (sched.log_offset_minute % sched.log_interval_minutes)
        }
        ScheduledAction::RestoreTest => false,
    }
}

/// Pure, deterministic UTC evaluator for a rich `JobScheduleConfig` (supports weekdays, days of month,
/// `first_full_start_utc`, custom `full_interval_hours`, overnight DIFF windows, and minute-of-day LOGs).
#[must_use]
pub fn due_job_actions_at(
    sched: &JobScheduleConfig,
    mode: OperatingMode,
    now_utc: DateTime<Utc>,
) -> Vec<ScheduledAction> {
    let full_action = match mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    let mut actions = Vec::new();
    for candidate in [
        full_action,
        ScheduledAction::Diff,
        ScheduledAction::Log,
        ScheduledAction::RestoreTest,
    ] {
        if job_action_matches_at(sched, mode, candidate, now_utc) {
            actions.push(candidate);
        }
    }
    actions
}

/// Evaluates coalesced scheduled actions across `(after_exclusive_utc, through_inclusive_utc]`.
/// When `run_missed_backups` is `false`, evaluates only `through_inclusive_utc`.
#[must_use]
pub fn due_job_actions_in_range(
    sched: &JobScheduleConfig,
    mode: OperatingMode,
    after_exclusive_utc: DateTime<Utc>,
    through_inclusive_utc: DateTime<Utc>,
) -> Vec<ScheduledAction> {
    if through_inclusive_utc <= after_exclusive_utc {
        return Vec::new();
    }
    let prev_min = after_exclusive_utc.timestamp().div_euclid(60);
    let end_min = through_inclusive_utc.timestamp().div_euclid(60);
    if end_min <= prev_min {
        return Vec::new();
    }
    if !sched.run_missed_backups {
        return due_job_actions_at(sched, mode, through_inclusive_utc);
    }
    let start_min = prev_min + 1;
    let capped_start = start_min.max(end_min - 1439);
    let mut actions = Vec::new();
    for m in capped_start..=end_min {
        if let Some(ts) = DateTime::<Utc>::from_timestamp(m * 60, 0) {
            for act in due_job_actions_at(sched, mode, ts) {
                if !actions.contains(&act) {
                    actions.push(act);
                }
            }
        }
    }
    actions
}

/// Computes the next scheduled UTC timestamp strictly after `after_utc` for `target` (searches up to 366 days).
/// Skips disallowed days and fixed non-matching minutes in O(1) without heap allocation (#104, #124).
#[must_use]
pub fn next_job_action_after(
    sched: &JobScheduleConfig,
    mode: OperatingMode,
    target: ScheduledAction,
    after_utc: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    // O(1) fast-exit for actions disabled by mode or schedule flags.
    let impossible = match target {
        ScheduledAction::FullCopyOnly => mode != OperatingMode::Test,
        ScheduledAction::FullRegular => mode != OperatingMode::Production,
        ScheduledAction::Diff => {
            mode != OperatingMode::Production
                || !sched.diff_enabled
                || sched.diff_interval_hours == 0
        }
        ScheduledAction::Log => {
            mode != OperatingMode::Production
                || !sched.log_enabled
                || sched.log_interval_minutes == 0
        }
        ScheduledAction::RestoreTest => !sched.restore_test_enabled,
    };
    if impossible {
        return None;
    }

    let min_after = after_utc.timestamp().div_euclid(60) + 1;
    let start_min = match sched.first_full_start_utc {
        Some(first) if first > after_utc => {
            let ts = first.timestamp();
            let floored = ts.div_euclid(60);
            let candidate = if ts.rem_euclid(60) == 0 {
                floored
            } else {
                floored + 1
            };
            candidate.max(min_after)
        }
        _ => min_after,
    };
    let end_min = start_min + 366 * 1440;
    let mut cur_min = start_min;

    while cur_min < end_min {
        let Some(ts) = DateTime::<Utc>::from_timestamp(cur_min * 60, 0) else {
            break;
        };
        if job_action_matches_at(sched, mode, target, ts) {
            return Some(ts);
        }
        let weekday = ts.weekday().number_from_monday();
        let minute_of_day = i64::from(ts.hour() * 60 + ts.minute());
        if target == ScheduledAction::RestoreTest {
            let target_mod =
                i64::from(sched.restore_test_hour_utc * 60 + sched.restore_test_minute_utc);
            if weekday == sched.restore_test_weekday && minute_of_day < target_mod {
                cur_min += target_mod - minute_of_day;
            } else {
                cur_min += 1440 - minute_of_day;
            }
            continue;
        }
        let weekday_allowed =
            sched.run_weekdays.is_empty() || sched.run_weekdays.contains(&weekday);
        let dom_allowed = sched.days_of_month.is_empty() || sched.days_of_month.contains(&ts.day());
        if !weekday_allowed || !dom_allowed {
            // Jump straight to 00:00 UTC of the next day.
            cur_min += 1440 - minute_of_day;
            continue;
        }
        if matches!(
            target,
            ScheduledAction::FullCopyOnly | ScheduledAction::FullRegular
        ) && sched.full_interval_hours > 24
        {
            let target_mod = i64::from(sched.full_hour_utc * 60 + sched.full_minute_utc);
            if minute_of_day < target_mod {
                cur_min += target_mod - minute_of_day;
            } else {
                cur_min += 1440 - minute_of_day;
            }
            continue;
        }
        cur_min += 1;
    }
    None
}

/// Validates that a database `password_env` variable name is well-formed and does NOT reference
/// reserved non-database daemon or cloud secrets (#92).
pub fn validate_db_password_env_name(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.len() > 128
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        || trimmed.starts_with(|c: char| c.is_ascii_digit())
    {
        return Err(format!(
            "Invalid password_env name '{trimmed}': must match [A-Za-z_][A-Za-z0-9_]*"
        ));
    }
    let upper = trimmed.to_ascii_uppercase();
    const FORBIDDEN_EXACT: &[&str] = &[
        "DB2WORM_7Z_PASSWORD",
        "DB2WORM_SMB_PASSWORD",
        "DB2WORM_S3_ACCESS_KEY",
        "DB2WORM_S3_SECRET_KEY",
        "DB2WORM_SMTP_PASSWORD",
        "DB2WORM_ADMIN_TOKEN",
        "DB2WORM_SCRIPTS_DIR",
    ];
    const FORBIDDEN_PREFIXES: &[&str] = &["AWS_", "AZURE_", "GOOGLE_", "GCP_", "GITHUB_", "SSH_"];
    if FORBIDDEN_EXACT.contains(&upper.as_str())
        || FORBIDDEN_PREFIXES.iter().any(|p| upper.starts_with(p))
    {
        return Err(format!(
            "password_env '{trimmed}' is reserved for non-database secrets and cannot be used as a database password variable (#92)"
        ));
    }
    Ok(())
}

/// Validates multi-server identity, DBMS connections, backup jobs, and restore/mirror tasks.
pub fn validate_multi_server_config(
    server: &ServerIdentityConfig,
    connections: &[DbmsConnectionConfig],
    jobs: &[BackupJobConfig],
    restore_tasks: &[RestoreMirrorTaskConfig],
) -> Result<(), String> {
    if server.server_name.trim().is_empty() {
        return Err("server.server_name must not be empty".to_string());
    }

    let mut conn_enabled = std::collections::HashMap::new();
    for conn in connections {
        if conn.id.trim().is_empty() || conn.name.trim().is_empty() || conn.host.trim().is_empty() {
            return Err("DBMS connection id, name, and host must not be empty".to_string());
        }
        let cid = conn.id.trim().to_ascii_lowercase();
        if conn_enabled.insert(cid, conn.enabled).is_some() {
            return Err(format!("duplicate DBMS connection id '{}'", conn.id));
        }
        if let Some(pw_env) = conn.password_env.as_deref() {
            validate_db_password_env_name(pw_env)?;
        }
        if conn.engine == DatabaseEngine::PostgreSql
            && conn.username.as_deref().is_none_or(|u| u.trim().is_empty())
        {
            return Err(format!(
                "PostgreSQL connection '{}' requires a non-empty username",
                conn.name
            ));
        }
    }

    let mut job_ids = HashSet::new();
    for job in jobs {
        if job.id.trim().is_empty() || job.name.trim().is_empty() {
            return Err("Backup job id and name must not be empty".to_string());
        }
        if !job_ids.insert(job.id.trim().to_ascii_lowercase()) {
            return Err(format!("duplicate backup job id '{}'", job.id));
        }
        if job.enabled && job.connection_id.trim().is_empty() {
            return Err(format!(
                "Enabled backup job '{}' must select a DBMS connection",
                job.name
            ));
        }
        if !job.connection_id.trim().is_empty() {
            let key = job.connection_id.trim().to_ascii_lowercase();
            match conn_enabled.get(&key) {
                None => {
                    return Err(format!(
                        "Backup job '{}' references unknown connection_id '{}'",
                        job.name, job.connection_id
                    ));
                }
                Some(false) if job.enabled => {
                    return Err(format!(
                        "Enabled backup job '{}' references disabled connection_id '{}'",
                        job.name, job.connection_id
                    ));
                }
                _ => {}
            }
        }
        if job.selected_databases.iter().any(|db| db.trim().is_empty()) {
            return Err(format!(
                "Backup job '{}': selected_databases must not contain blank entries",
                job.name
            ));
        }
        validate_job_schedule(&job.name, &job.schedule)?;
        if job.compression.level > 9 {
            return Err(format!(
                "Backup job '{}' compression level {} out of range (0..=9)",
                job.name, job.compression.level
            ));
        }
        if job.compression.split_volume_mb.is_some() {
            return Err(format!(
                "Backup job '{}': split_volume_mb is not supported yet (WORM manifests require single-file archives; SMB3 streaming & S3 Multipart already support arbitrarily large single archives, #90)",
                job.name
            ));
        }
        if job.compression.format == ArchiveFormat::None && job.compression.encrypt {
            return Err(format!(
                "Backup job '{}': encrypt = true cannot be combined with archive_format = none (use 7z or zip for AES-256 encryption, or disable encrypt explicitly, #89)",
                job.name
            ));
        }
        if job.compression.encrypt {
            if job.compression.password_env.trim().is_empty() {
                if job.enabled {
                    return Err(format!(
                        "Enabled backup job '{}' with encryption enabled requires a non-empty password_env",
                        job.name
                    ));
                }
            } else {
                crate::secrets::validate_secret_key(&job.compression.password_env).map_err(
                    |err| {
                        format!(
                            "Backup job '{}' has invalid compression.password_env '{}': {err}",
                            job.name, job.compression.password_env
                        )
                    },
                )?;
            }
        }
        if job.scripts.enabled && job.scripts.timeout_secs == 0 {
            return Err(format!(
                "Backup job '{}': scripts.timeout_secs must be >= 1",
                job.name
            ));
        }
        for sw in &job.compression.custom_7z_switches {
            if sw.is_empty() || sw.chars().any(char::is_whitespace) {
                return Err(format!(
                    "Backup job '{}': custom_7z_switches entry '{}' must be a single non-empty token without whitespace",
                    job.name, sw
                ));
            }
            parse_and_validate_7z_switches(sw)?;
        }
    }

    let mut rt_ids = HashSet::new();
    for task in restore_tasks {
        if task.id.trim().is_empty() || task.name.trim().is_empty() {
            return Err("Restore task id and name must not be empty".to_string());
        }
        if !rt_ids.insert(task.id.trim().to_ascii_lowercase()) {
            return Err(format!("duplicate restore task id '{}'", task.id));
        }
        if task.enabled && task.target_connection_id.trim().is_empty() {
            return Err(format!(
                "Enabled restore task '{}' must select a target_connection_id",
                task.name
            ));
        }
        if !task.target_connection_id.trim().is_empty() {
            let key = task.target_connection_id.trim().to_ascii_lowercase();
            match conn_enabled.get(&key) {
                None => {
                    return Err(format!(
                        "Restore task '{}' references unknown target_connection_id '{}'",
                        task.name, task.target_connection_id
                    ));
                }
                Some(false) if task.enabled => {
                    return Err(format!(
                        "Enabled restore task '{}' references disabled target_connection_id '{}'",
                        task.name, task.target_connection_id
                    ));
                }
                _ => {}
            }
        }
        if let Some(ref sj) = task.source_job_id
            && !sj.trim().is_empty()
            && !job_ids.contains(&sj.trim().to_ascii_lowercase())
        {
            return Err(format!(
                "Restore task '{}' references unknown source_job_id '{}'",
                task.name, sj
            ));
        }
        if !task.source_worm_subdir.trim().is_empty() {
            db2worm_storage::normalize_rel_path(&task.source_worm_subdir).map_err(|err| {
                format!(
                    "Restore task '{}' has invalid source_worm_subdir '{}': {err}",
                    task.name, task.source_worm_subdir
                )
            })?;
        }
        if let Some(h) = task.checkdb_hour_utc
            && h > 23
        {
            return Err(format!(
                "Restore task '{}': checkdb_hour_utc must be 0..=23 (got {h})",
                task.name
            ));
        }
    }

    Ok(())
}

fn validate_job_schedule(job_name: &str, s: &JobScheduleConfig) -> Result<(), String> {
    if s.full_interval_hours == 0 || s.full_interval_hours > 744 {
        return Err(format!(
            "Job '{job_name}': full_interval_hours must be 1..=744"
        ));
    }
    if s.full_hour_utc > 23 || s.full_minute_utc > 59 {
        return Err(format!(
            "Job '{job_name}': full_hour_utc/full_minute_utc out of range"
        ));
    }
    if s.diff_start_hour_utc > 23 || s.diff_end_hour_utc > 23 || s.diff_minute_utc > 59 {
        return Err(format!(
            "Job '{job_name}': diff schedule hour/minute out of range"
        ));
    }
    if s.diff_interval_hours == 0 || s.diff_interval_hours > 24 {
        return Err(format!(
            "Job '{job_name}': diff_interval_hours must be 1..=24"
        ));
    }
    if s.log_interval_minutes == 0 || s.log_interval_minutes > 1440 || s.log_offset_minute > 59 {
        return Err(format!(
            "Job '{job_name}': log schedule interval/offset out of range"
        ));
    }
    if s.run_weekdays.iter().any(|w| !(1..=7).contains(w)) {
        return Err(format!("Job '{job_name}': run_weekdays must be 1..=7"));
    }
    if s.days_of_month.iter().any(|d| !(1..=31).contains(d)) {
        return Err(format!("Job '{job_name}': days_of_month must be 1..=31"));
    }
    if !(1..=7).contains(&s.restore_test_weekday)
        || s.restore_test_hour_utc > 23
        || s.restore_test_minute_utc > 59
    {
        return Err(format!(
            "Job '{job_name}': restore_test schedule out of range"
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn utc(y: i32, mo: u32, d: u32, h: u32, m: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, m, 0).unwrap()
    }

    #[test]
    fn slugify_filename_and_7z_switch_allowlist_work() {
        assert_eq!(
            slugify_id("Local SQL Server (WAWI)"),
            "local-sql-server-wawi"
        );
        assert_eq!(slugify_id("   !!!  "), "item");

        let ok = parse_and_validate_7z_switches("-m0=lzma2 -mmt=6 -md=64m -ms=off").unwrap();
        assert_eq!(ok, vec!["-m0=lzma2", "-mmt=6", "-md=64m", "-ms=off"]);
        for bad in [
            "-pSecret",
            "@list.txt",
            "-o/tmp/evil",
            "-m0=lzma2;calc",
            "-m0=a/b",
        ] {
            assert!(
                parse_and_validate_7z_switches(bad).is_err(),
                "must reject {bad}"
            );
        }

        let ts = utc(2026, 12, 17, 1, 5);
        let name = render_backup_filename(
            "{host}_{job}_{db}_{kind}_{timestamp}",
            "eazybusiness",
            BackupKind::Full,
            "SRV-01",
            "nightly",
            ts,
        );
        assert_eq!(name, "SRV-01_nightly_eazybusiness_FULL_20261217T010500Z");
        let fallback = render_backup_filename("", "db1", BackupKind::Log, "h", "j", ts);
        assert_eq!(fallback, "db1_LOG_20261217T010500Z");
    }

    #[test]
    fn rich_job_scheduler_honors_weekdays_days_of_month_first_start_and_missed_backups() {
        let mut sched = JobScheduleConfig {
            full_interval_hours: 12,
            full_hour_utc: 1,
            full_minute_utc: 5,
            diff_start_hour_utc: 22,
            diff_end_hour_utc: 4,
            diff_interval_hours: 2,
            diff_minute_utc: 15,
            log_interval_minutes: 10,
            log_offset_minute: 5,
            run_weekdays: vec![1, 3, 5], // Mon, Wed, Fri
            days_of_month: vec![16, 18], // 2026-12-16 is Wed, 2026-12-18 is Fri
            first_full_start_utc: Some(utc(2026, 12, 16, 1, 0)),
            run_missed_backups: true,
            restore_test_enabled: true,
            restore_test_weekday: 7,
            restore_test_hour_utc: 6,
            restore_test_minute_utc: 5,
            ..Default::default()
        };

        // Before first_full_start_utc -> nothing fires
        assert!(
            due_job_actions_at(&sched, OperatingMode::Production, utc(2026, 12, 16, 0, 55))
                .is_empty()
        );

        // Wed Dec 16 01:05 -> FULL + LOG (both match :05)
        let due_am = due_job_actions_at(&sched, OperatingMode::Production, utc(2026, 12, 16, 1, 5));
        assert!(due_am.contains(&ScheduledAction::FullRegular));
        assert!(due_am.contains(&ScheduledAction::Log));

        // 12-hour interval -> 13:05 also fires FULL!
        assert!(
            due_job_actions_at(&sched, OperatingMode::Production, utc(2026, 12, 16, 13, 5))
                .contains(&ScheduledAction::FullRegular)
        );

        // Overnight DIFF window 22..04 -> 00:15 fires DIFF
        assert!(
            due_job_actions_at(&sched, OperatingMode::Production, utc(2026, 12, 16, 2, 15))
                .contains(&ScheduledAction::Diff)
        );

        // Thu Dec 17 -> excluded by both weekday & day-of-month
        assert!(
            due_job_actions_at(&sched, OperatingMode::Production, utc(2026, 12, 17, 1, 5))
                .is_empty()
        );

        // Test mode produces FullCopyOnly and never DIFF/LOG
        let due_test = due_job_actions_at(&sched, OperatingMode::Test, utc(2026, 12, 16, 1, 5));
        assert_eq!(due_test, vec![ScheduledAction::FullCopyOnly]);

        // Missed backup catch-up coalesces intervening slots
        let missed = due_job_actions_in_range(
            &sched,
            OperatingMode::Production,
            utc(2026, 12, 16, 1, 0),
            utc(2026, 12, 16, 1, 20),
        );
        assert!(missed.contains(&ScheduledAction::FullRegular));
        assert!(missed.contains(&ScheduledAction::Log));
        assert!(
            due_job_actions_in_range(
                &sched,
                OperatingMode::Production,
                utc(2026, 12, 16, 1, 20),
                utc(2026, 12, 16, 1, 20),
            )
            .is_empty()
        );

        // run_missed_backups = false evaluates only the exact end minute
        sched.run_missed_backups = false;
        let no_catchup = due_job_actions_in_range(
            &sched,
            OperatingMode::Production,
            utc(2026, 12, 16, 1, 0),
            utc(2026, 12, 16, 1, 20),
        );
        assert!(no_catchup.is_empty());

        // Next due action finds Fri Dec 18 01:05 and Sun Dec 20 06:05 (RestoreTest)
        let next_full = next_job_action_after(
            &sched,
            OperatingMode::Production,
            ScheduledAction::FullRegular,
            utc(2026, 12, 16, 13, 10),
        );
        assert_eq!(next_full, Some(utc(2026, 12, 18, 1, 5)));
        let next_rt = next_job_action_after(
            &sched,
            OperatingMode::Production,
            ScheduledAction::RestoreTest,
            utc(2026, 12, 16, 13, 10),
        );
        assert_eq!(next_rt, Some(utc(2026, 12, 20, 6, 5)));
        // Same-day jump before RestoreTest minute + disabled/impossible action fast-exits (#104)
        assert_eq!(
            next_job_action_after(
                &sched,
                OperatingMode::Production,
                ScheduledAction::RestoreTest,
                utc(2026, 12, 20, 5, 0),
            ),
            Some(utc(2026, 12, 20, 6, 5))
        );
        assert_eq!(
            next_job_action_after(
                &sched,
                OperatingMode::Test,
                ScheduledAction::FullRegular,
                utc(2026, 12, 16, 0, 0),
            ),
            None
        );
        assert_eq!(
            next_job_action_after(
                &sched,
                OperatingMode::Production,
                ScheduledAction::FullCopyOnly,
                utc(2026, 12, 16, 0, 0),
            ),
            None
        );
        assert_eq!(
            next_job_action_after(
                &sched,
                OperatingMode::Test,
                ScheduledAction::Diff,
                utc(2026, 12, 16, 0, 0),
            ),
            None
        );
        assert_eq!(
            next_job_action_after(
                &sched,
                OperatingMode::Test,
                ScheduledAction::Log,
                utc(2026, 12, 16, 0, 0),
            ),
            None
        );
        let mut no_rt = sched.clone();
        no_rt.restore_test_enabled = false;
        assert_eq!(
            next_job_action_after(
                &no_rt,
                OperatingMode::Production,
                ScheduledAction::RestoreTest,
                utc(2026, 12, 16, 0, 0),
            ),
            None
        );

        // Multi-day interval (>24h, e.g. 48h)
        sched.full_interval_hours = 48;
        sched.run_weekdays.clear();
        sched.days_of_month.clear();
        assert!(
            due_job_actions_at(&sched, OperatingMode::Test, utc(2026, 12, 16, 1, 5))
                .contains(&ScheduledAction::FullCopyOnly)
        );
        assert!(
            due_job_actions_at(&sched, OperatingMode::Test, utc(2026, 12, 17, 1, 5)).is_empty()
        );
        assert!(
            due_job_actions_at(&sched, OperatingMode::Test, utc(2026, 12, 18, 1, 5))
                .contains(&ScheduledAction::FullCopyOnly)
        );
    }

    #[test]
    fn multi_server_validation_and_target_conversion_cover_all_guardrails() {
        let server = ServerIdentityConfig::default();
        let conn = DbmsConnectionConfig {
            id: "mssql-main".to_string(),
            name: "Local SQL (WAWI)".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: None,
            instance_name: Some("WAWI".to_string()),
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        let opts = JobOptionsConfig {
            sql_compression: SqlServerCompressionMode::Compress,
            ..Default::default()
        };
        let target = conn.to_database_target("eazybusiness", &opts);
        assert_eq!(target.name, "eazybusiness");
        assert!(target.windows_auth);
        assert!(target.sql_compress);
        assert!(target.trust_server_certificate);

        let mut job = BackupJobConfig {
            id: "job-wawi".to_string(),
            name: "WAWI Nightly".to_string(),
            connection_id: "mssql-main".to_string(),
            ..Default::default()
        };
        job.compression.custom_7z_switches = vec!["-m0=lzma2".to_string()];

        let rt = RestoreMirrorTaskConfig {
            id: "rt-1".to_string(),
            name: "Standby Mirror".to_string(),
            target_connection_id: "mssql-main".to_string(),
            ..Default::default()
        };

        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                std::slice::from_ref(&job),
                std::slice::from_ref(&rt)
            )
            .is_ok()
        );

        // Error branches
        let mut bad_srv = server.clone();
        bad_srv.server_name.clear();
        assert!(validate_multi_server_config(&bad_srv, &[], &[], &[]).is_err());

        let dup_conns = vec![conn.clone(), conn.clone()];
        assert!(validate_multi_server_config(&server, &dup_conns, &[], &[]).is_err());

        let pg_no_user = DbmsConnectionConfig {
            id: "pg-1".to_string(),
            name: "PG".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "127.0.0.1".to_string(),
            port: Some(5432),
            instance_name: None,
            windows_auth: false,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        assert!(validate_multi_server_config(&server, &[pg_no_user], &[], &[]).is_err());

        let mut bad_job = job.clone();
        bad_job.connection_id = "missing-conn".to_string();
        assert!(
            validate_multi_server_config(&server, std::slice::from_ref(&conn), &[bad_job], &[])
                .is_err()
        );

        let mut bad_lvl = job.clone();
        bad_lvl.compression.level = 12;
        assert!(
            validate_multi_server_config(&server, std::slice::from_ref(&conn), &[bad_lvl], &[])
                .is_err()
        );

        let mut bad_split = job.clone();
        bad_split.compression.split_volume_mb = Some(4096);
        assert!(
            validate_multi_server_config(&server, std::slice::from_ref(&conn), &[bad_split], &[])
                .is_err()
        );

        let mut bad_none_enc = job.clone();
        bad_none_enc.compression.format = ArchiveFormat::None;
        bad_none_enc.compression.encrypt = true;
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[bad_none_enc],
                &[]
            )
            .is_err()
        );

        // Standby CHECKDB verification defaults & hour bounds validation
        assert!(rt.verify_checkdb);
        assert!(rt.checkdb_hour_utc.is_none());
        let mut valid_rt_hour = rt.clone();
        valid_rt_hour.checkdb_hour_utc = Some(23);
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                std::slice::from_ref(&job),
                &[valid_rt_hour]
            )
            .is_ok()
        );
        let mut bad_rt_hour = rt.clone();
        bad_rt_hour.checkdb_hour_utc = Some(24);
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                std::slice::from_ref(&job),
                &[bad_rt_hour]
            )
            .is_err()
        );

        // Regression tests for #88: no 30s double-firing when run_missed_backups = false,
        // and weekly FULL (168h) + Sunday weekday without first_full_start_utc MUST fire!
        let no_missed_sched = JobScheduleConfig {
            run_missed_backups: false,
            ..Default::default()
        };
        let t1 = Utc.with_ymd_and_hms(2026, 12, 17, 1, 5, 10).unwrap();
        let t2 = Utc.with_ymd_and_hms(2026, 12, 17, 1, 5, 40).unwrap();
        assert!(
            due_job_actions_in_range(&no_missed_sched, OperatingMode::Production, t1, t2)
                .is_empty()
        );
        let t0 = Utc.with_ymd_and_hms(2026, 12, 17, 1, 4, 40).unwrap();
        assert!(
            due_job_actions_in_range(&no_missed_sched, OperatingMode::Production, t0, t1)
                .contains(&ScheduledAction::FullRegular)
        );

        let weekly_sun = JobScheduleConfig {
            full_interval_hours: 168,
            full_hour_utc: 2,
            full_minute_utc: 0,
            run_weekdays: vec![7], // Sunday only
            first_full_start_utc: None,
            ..Default::default()
        };
        let sun = Utc.with_ymd_and_hms(2026, 12, 20, 2, 0, 0).unwrap(); // 2026-12-20 is Sunday
        assert!(
            due_job_actions_at(&weekly_sun, OperatingMode::Production, sun)
                .contains(&ScheduledAction::FullRegular)
        );
        let next_sun = next_job_action_after(
            &weekly_sun,
            OperatingMode::Production,
            ScheduledAction::FullRegular,
            Utc.with_ymd_and_hms(2026, 12, 17, 0, 0, 0).unwrap(),
        );
        assert_eq!(next_sun, Some(sun));

        let mut bad_sched = job.clone();
        bad_sched.schedule.days_of_month = vec![32];
        assert!(
            validate_multi_server_config(&server, std::slice::from_ref(&conn), &[bad_sched], &[])
                .is_err()
        );

        let mut bad_rt = rt.clone();
        bad_rt.target_connection_id = "nope".to_string();
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                std::slice::from_ref(&job),
                &[bad_rt]
            )
            .is_err()
        );

        // Tightened validation checks (#96, #101, #103)
        let mut enabled_no_conn = job.clone();
        enabled_no_conn.enabled = true;
        enabled_no_conn.connection_id.clear();
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[enabled_no_conn],
                &[]
            )
            .is_err()
        );

        let mut blank_pw_env = job.clone();
        blank_pw_env.enabled = true;
        blank_pw_env.compression.encrypt = true;
        blank_pw_env.compression.password_env = "   ".to_string();
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[blank_pw_env],
                &[]
            )
            .is_err()
        );

        let mut zero_timeout = job.clone();
        zero_timeout.scripts.enabled = true;
        zero_timeout.scripts.timeout_secs = 0;
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[zero_timeout],
                &[]
            )
            .is_err()
        );

        let mut enabled_rt_no_conn = rt.clone();
        enabled_rt_no_conn.enabled = true;
        enabled_rt_no_conn.target_connection_id.clear();
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                std::slice::from_ref(&job),
                &[enabled_rt_no_conn]
            )
            .is_err()
        );

        let mut dangling_rt_job = rt.clone();
        dangling_rt_job.source_job_id = Some("deleted-job".to_string());
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[job],
                &[dangling_rt_job]
            )
            .is_err()
        );

        // validate_db_password_env_name rejects reserved daemon/cloud secrets & bad identifiers (#92)
        assert!(validate_db_password_env_name("").is_ok());
        assert!(validate_db_password_env_name("DB2WORM_DB_PASSWORD").is_ok());
        assert!(validate_db_password_env_name("ERP_SQL_PASS_1").is_ok());
        assert!(validate_db_password_env_name("123_BAD").is_err());
        assert!(validate_db_password_env_name("BAD-NAME").is_err());
        assert!(validate_db_password_env_name("DB2WORM_7Z_PASSWORD").is_err());
        assert!(validate_db_password_env_name("DB2WORM_S3_SECRET_KEY").is_err());
        assert!(validate_db_password_env_name("AWS_SECRET_ACCESS_KEY").is_err());
        let mut bad_conn_env = conn.clone();
        bad_conn_env.password_env = Some("DB2WORM_7Z_PASSWORD".to_string());
        assert!(validate_multi_server_config(&server, &[bad_conn_env], &[], &[]).is_err());

        // Regression tests for #124:
        // 1. Weekly (168h) & Monthly (720h) with default run_weekdays = [1..=7] must NOT fire daily!
        let weekly_default = JobScheduleConfig {
            full_interval_hours: 168,
            full_hour_utc: 2,
            full_minute_utc: 0,
            ..Default::default()
        };
        let mut weekly_hits = 0usize;
        for d in 14..=20 {
            if due_job_actions_at(
                &weekly_default,
                OperatingMode::Production,
                utc(2026, 12, d, 2, 0),
            )
            .contains(&ScheduledAction::FullRegular)
            {
                weekly_hits += 1;
            }
        }
        assert_eq!(
            weekly_hits, 1,
            "168h with default [1..=7] must fire once per 7 days"
        );

        let monthly_default = JobScheduleConfig {
            full_interval_hours: 720,
            full_hour_utc: 2,
            full_minute_utc: 0,
            ..Default::default()
        };
        let mut monthly_hits = 0usize;
        for d in 1..=30 {
            if due_job_actions_at(
                &monthly_default,
                OperatingMode::Production,
                utc(2026, 11, d, 2, 0),
            )
            .contains(&ScheduledAction::FullRegular)
            {
                monthly_hits += 1;
            }
        }
        assert_eq!(
            monthly_hits, 1,
            "720h with default [1..=7] must fire once per 30 days"
        );

        // 2. LOG with log_offset_minute >= log_interval_minutes fires cleanly post-midnight.
        let offset_log = JobScheduleConfig {
            log_interval_minutes: 10,
            log_offset_minute: 15,
            ..Default::default()
        };
        assert!(
            due_job_actions_at(
                &offset_log,
                OperatingMode::Production,
                utc(2026, 12, 16, 0, 5)
            )
            .contains(&ScheduledAction::Log)
        );
        assert!(
            !due_job_actions_at(
                &offset_log,
                OperatingMode::Production,
                utc(2026, 12, 16, 0, 6)
            )
            .contains(&ScheduledAction::Log)
        );

        // 3. next_job_action_after does NOT skip exact first_full_start_utc and supports >32d horizon.
        let exact_start = JobScheduleConfig {
            full_interval_hours: 24,
            full_hour_utc: 1,
            full_minute_utc: 5,
            first_full_start_utc: Some(utc(2026, 12, 16, 1, 5)),
            ..Default::default()
        };
        assert_eq!(
            next_job_action_after(
                &exact_start,
                OperatingMode::Production,
                ScheduledAction::FullRegular,
                utc(2026, 12, 16, 0, 0),
            ),
            Some(utc(2026, 12, 16, 1, 5))
        );
        // Day 31 + Monday (Jan 31, 2027 is Sun; Mar 31, 2027 is Wed; May 31, 2027 is Mon -> >150 days out!)
        let rare_dom = JobScheduleConfig {
            full_interval_hours: 720,
            full_hour_utc: 3,
            full_minute_utc: 0,
            run_weekdays: vec![1],
            days_of_month: vec![31],
            ..Default::default()
        };
        assert_eq!(
            next_job_action_after(
                &rare_dom,
                OperatingMode::Production,
                ScheduledAction::FullRegular,
                utc(2027, 1, 1, 0, 0),
            ),
            Some(utc(2027, 5, 31, 3, 0))
        );

        // 4. Per-element custom_7z_switches, blank selected_databases, disabled conn, compression.password_env & source_worm_subdir.
        let mut ws_switch_job = BackupJobConfig {
            id: "j-sw".to_string(),
            name: "SW".to_string(),
            connection_id: "mssql-main".to_string(),
            ..Default::default()
        };
        ws_switch_job.compression.custom_7z_switches = vec!["-m0=lzma2 -mmt=2".to_string()];
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[ws_switch_job],
                &[]
            )
            .is_err()
        );

        let mut blank_db_job = BackupJobConfig {
            id: "j-db".to_string(),
            name: "DB".to_string(),
            connection_id: "mssql-main".to_string(),
            selected_databases: vec!["ok".to_string(), "  ".to_string()],
            ..Default::default()
        };
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[blank_db_job.clone()],
                &[]
            )
            .is_err()
        );
        blank_db_job.selected_databases = vec!["ok".to_string()];
        blank_db_job.compression.password_env = "DB2WORM_ADMIN_TOKEN".to_string();
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[blank_db_job.clone()],
                &[]
            )
            .is_err()
        );

        let mut disabled_conn = conn.clone();
        disabled_conn.enabled = false;
        let ok_job = BackupJobConfig {
            id: "j-ok".to_string(),
            name: "OK".to_string(),
            connection_id: "mssql-main".to_string(),
            ..Default::default()
        };
        assert!(
            validate_multi_server_config(&server, &[disabled_conn.clone()], &[ok_job], &[])
                .is_err()
        );
        let mut enabled_rt = rt.clone();
        enabled_rt.enabled = true;
        assert!(
            validate_multi_server_config(&server, &[disabled_conn], &[], &[enabled_rt]).is_err()
        );

        let mut bad_sub_rt = rt.clone();
        bad_sub_rt.source_worm_subdir = "../escape".to_string();
        assert!(
            validate_multi_server_config(&server, std::slice::from_ref(&conn), &[], &[bad_sub_rt])
                .is_err()
        );
    }
}
