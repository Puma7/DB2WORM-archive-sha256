pub mod chain;
pub mod client;
pub mod config;
pub mod error;
pub mod maintenance;

pub use chain::{BackupHeaderInfo, RestorePlan, resolve_restore_chain};
pub use client::{
    DatabaseInfo, ForeignBackupRecord, MsSqlClient, SqlServiceInfo, quote_ident, quote_literal,
};
pub use config::{DEFAULT_MSSQL_PORT, MsSqlAuth, MsSqlConfig};
pub use error::MsSqlError;
pub use maintenance::{
    MSDB_SLICE_DAYS, MsSqlReadinessIssue, evaluate_database_readiness, plan_msdb_weekly_slices,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn quotes_sql_identifiers_and_literals_safely() {
        assert_eq!(quote_ident("eazybusiness").unwrap(), "[eazybusiness]");
        assert_eq!(quote_ident("bad]name").unwrap(), "[bad]]name]");
        assert!(quote_ident("").is_err());
        assert!(quote_ident("null\0byte").is_err());

        assert_eq!(
            quote_literal(r"C:\SQLBackup\o'clock.bak").unwrap(),
            r"N'C:\SQLBackup\o''clock.bak'"
        );
        assert!(quote_literal("").is_err());
        assert!(quote_literal("bad\0path").is_err());

        let sql_cfg = MsSqlConfig::with_sql_login(
            "127.0.0.1",
            Some(DEFAULT_MSSQL_PORT),
            None,
            "backup_svc",
            db2worm_core::SecretString::new("pw"),
        );
        assert_eq!(sql_cfg.port, Some(1433));
        assert!(sql_cfg.trust_server_certificate);

        let win_cfg =
            MsSqlConfig::with_windows_integrated("127.0.0.1", None, Some("WAWI".to_string()));
        assert_eq!(win_cfg.instance_name.as_deref(), Some("WAWI"));
        assert!(matches!(win_cfg.auth, MsSqlAuth::WindowsIntegrated));
    }
}
