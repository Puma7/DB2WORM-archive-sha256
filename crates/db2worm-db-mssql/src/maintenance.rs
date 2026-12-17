use chrono::{DateTime, Duration, Utc};
use db2worm_core::BackupKind;
use thiserror::Error;

use crate::client::DatabaseInfo;

/// Weekly slice width for `msdb.dbo.sp_delete_backuphistory` to prevent table locks and log bloat.
pub const MSDB_SLICE_DAYS: i64 = 7;
/// Safety upper bound on slices per single cleanup pass (~10 years of history).
pub const MAX_MSDB_SLICES_PER_RUN: usize = 520;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MsSqlReadinessIssue {
    #[error("Database '{name}' is not ONLINE (state: {state}); skipping backup")]
    DatabaseOffline { name: String, state: String },

    #[error(
        "Database '{name}' uses SIMPLE recovery model; transaction LOG backups require FULL or BULK_LOGGED recovery model"
    )]
    LogBackupOnSimpleModel { name: String },

    #[error(
        "Database '{name}' is in pseudo-simple state (no initial regular FULL backup yet); run a regular FULL backup before DIFF or LOG"
    )]
    PseudoSimpleNeedsFull { name: String },

    #[error("SQL Server does not support differential (DIFF) backups on the 'master' database")]
    DiffBackupOnMaster,
}

/// Evaluates whether a SQL Server database is ready for the requested backup tier
/// before executing `BACKUP DATABASE` / `BACKUP LOG`.
pub fn evaluate_database_readiness(
    db: &DatabaseInfo,
    kind: BackupKind,
) -> Result<(), MsSqlReadinessIssue> {
    if !db.state.eq_ignore_ascii_case("ONLINE") {
        return Err(MsSqlReadinessIssue::DatabaseOffline {
            name: db.name.clone(),
            state: db.state.clone(),
        });
    }
    if kind == BackupKind::Diff && db.name.eq_ignore_ascii_case("master") {
        return Err(MsSqlReadinessIssue::DiffBackupOnMaster);
    }
    if kind == BackupKind::Log && db.recovery_model.eq_ignore_ascii_case("SIMPLE") {
        return Err(MsSqlReadinessIssue::LogBackupOnSimpleModel {
            name: db.name.clone(),
        });
    }
    if kind != BackupKind::Full && db.is_pseudo_simple {
        return Err(MsSqlReadinessIssue::PseudoSimpleNeedsFull {
            name: db.name.clone(),
        });
    }
    Ok(())
}

/// Computes bounded 7-day cutoff slices for `msdb.dbo.sp_delete_backuphistory`
/// so multi-year backup histories are pruned smoothly without locking `msdb`.
#[must_use]
pub fn plan_msdb_weekly_slices(
    oldest_history_utc: DateTime<Utc>,
    keep_days: i64,
    now_utc: DateTime<Utc>,
) -> Vec<DateTime<Utc>> {
    if keep_days <= 0 {
        return Vec::new();
    }
    let cutoff = now_utc - Duration::days(keep_days);
    if oldest_history_utc >= cutoff {
        return Vec::new();
    }
    let step = Duration::days(MSDB_SLICE_DAYS);
    let mut slices = Vec::new();
    let mut cursor = oldest_history_utc;
    for _ in 0..MAX_MSDB_SLICES_PER_RUN {
        let next = (cursor + step).min(cutoff);
        slices.push(next);
        cursor = next;
        if cursor >= cutoff {
            break;
        }
    }
    slices
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn sample_db(name: &str, state: &str, model: &str, pseudo_simple: bool) -> DatabaseInfo {
        DatabaseInfo {
            name: name.to_string(),
            recovery_model: model.to_string(),
            state: state.to_string(),
            data_size_bytes: 1024,
            is_pseudo_simple: pseudo_simple,
        }
    }

    #[test]
    fn readiness_guard_detects_offline_simple_master_diff_and_pseudo_simple_states() {
        let healthy = sample_db("eazybusiness", "ONLINE", "FULL", false);
        assert_eq!(
            evaluate_database_readiness(&healthy, BackupKind::Full),
            Ok(())
        );
        assert_eq!(
            evaluate_database_readiness(&healthy, BackupKind::Diff),
            Ok(())
        );
        assert_eq!(
            evaluate_database_readiness(&healthy, BackupKind::Log),
            Ok(())
        );

        // `master` permits FULL, rejects DIFF (SQL Server Error 3024, #40)
        let master = sample_db("master", "ONLINE", "SIMPLE", false);
        assert_eq!(
            evaluate_database_readiness(&master, BackupKind::Full),
            Ok(())
        );
        assert_eq!(
            evaluate_database_readiness(&master, BackupKind::Diff),
            Err(MsSqlReadinessIssue::DiffBackupOnMaster)
        );

        // Offline database rejected for all tiers
        let offline = sample_db("eazybusiness", "RESTORING", "FULL", false);
        assert_eq!(
            evaluate_database_readiness(&offline, BackupKind::Full),
            Err(MsSqlReadinessIssue::DatabaseOffline {
                name: "eazybusiness".to_string(),
                state: "RESTORING".to_string(),
            })
        );

        // SIMPLE model permits FULL/DIFF (non-master) but rejects LOG
        let simple = sample_db("eazybusiness", "ONLINE", "SIMPLE", false);
        assert_eq!(
            evaluate_database_readiness(&simple, BackupKind::Full),
            Ok(())
        );
        assert_eq!(
            evaluate_database_readiness(&simple, BackupKind::Diff),
            Ok(())
        );
        assert_eq!(
            evaluate_database_readiness(&simple, BackupKind::Log),
            Err(MsSqlReadinessIssue::LogBackupOnSimpleModel {
                name: "eazybusiness".to_string(),
            })
        );

        // Pseudo-simple (FULL/BULK_LOGGED without first regular FULL) permits FULL, rejects DIFF & LOG
        let pseudo = sample_db("eazybusiness", "ONLINE", "BULK_LOGGED", true);
        assert_eq!(
            evaluate_database_readiness(&pseudo, BackupKind::Full),
            Ok(())
        );
        assert_eq!(
            evaluate_database_readiness(&pseudo, BackupKind::Diff),
            Err(MsSqlReadinessIssue::PseudoSimpleNeedsFull {
                name: "eazybusiness".to_string(),
            })
        );
        assert_eq!(
            evaluate_database_readiness(&pseudo, BackupKind::Log),
            Err(MsSqlReadinessIssue::PseudoSimpleNeedsFull {
                name: "eazybusiness".to_string(),
            })
        );
    }

    #[test]
    fn msdb_weekly_slices_prune_smoothly_in_7_day_increments() {
        let now = Utc.with_ymd_and_hms(2026, 12, 16, 12, 0, 0).unwrap();

        assert!(plan_msdb_weekly_slices(now - Duration::days(100), 0, now).is_empty());
        assert!(plan_msdb_weekly_slices(now - Duration::days(100), -5, now).is_empty());

        let cutoff = now - Duration::days(90);
        assert!(plan_msdb_weekly_slices(cutoff, 90, now).is_empty());
        assert!(plan_msdb_weekly_slices(cutoff + Duration::days(1), 90, now).is_empty());

        let one_day = plan_msdb_weekly_slices(now - Duration::days(2), 1, now);
        assert_eq!(one_day, vec![now - Duration::days(1)]);

        let oldest = cutoff - Duration::days(16);
        let slices = plan_msdb_weekly_slices(oldest, 90, now);
        assert_eq!(
            slices,
            vec![
                oldest + Duration::days(7),
                oldest + Duration::days(14),
                cutoff,
            ]
        );
    }
}
