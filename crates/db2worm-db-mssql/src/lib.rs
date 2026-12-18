pub mod chain;
#[cfg(feature = "client")]
pub mod client;
pub mod config;
pub mod error;
pub mod maintenance;
pub mod sql;

pub use chain::{
    BackupHeaderInfo, BestReachablePlan, RestorePlan, resolve_best_reachable_chain,
    resolve_restore_chain,
};
#[cfg(feature = "client")]
pub use client::MsSqlClient;
pub use config::{DEFAULT_MSSQL_PORT, MsSqlAuth, MsSqlConfig};
pub use error::MsSqlError;
pub use maintenance::{
    MSDB_SLICE_DAYS, MsSqlReadinessIssue, evaluate_database_readiness, plan_msdb_weekly_slices,
};
pub use sql::{
    DatabaseInfo, ForeignBackupRecord, MsSqlBackupOptions, SqlCompressionArg, SqlServiceInfo,
    build_sql_like_prefix_pattern, decode_backup_type_code, naive_server_local_to_utc, quote_ident,
    quote_literal,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::NaiveDate;
    use db2worm_core::BackupKind;

    use super::*;

    #[test]
    fn quotes_sql_identifiers_literals_and_validates_tls_and_header_decoders() {
        assert_eq!(quote_ident("eazybusiness").unwrap(), "[eazybusiness]");
        assert_eq!(quote_ident("bad]name").unwrap(), "[bad]]name]");
        assert!(quote_ident("").is_err());
        assert!(quote_ident("null\0byte").is_err());
        // sqlcmd `!!` newline OS command injection must be blocked (#48)
        assert!(quote_ident("db\n!!calc.exe").is_err());
        assert!(quote_ident("db\r\n!!whoami").is_err());

        assert_eq!(
            quote_literal(r"C:\SQLBackup\o'clock.bak").unwrap(),
            r"N'C:\SQLBackup\o''clock.bak'"
        );
        assert!(quote_literal("").is_err());
        assert!(quote_literal("bad\0path").is_err());
        assert!(quote_literal("a.bak'\n!!whoami\n--").is_err());

        // TLS validation enabled by default (#48), opt-in trust & CA cert supported
        let sql_cfg = MsSqlConfig::with_sql_login(
            "127.0.0.1",
            Some(DEFAULT_MSSQL_PORT),
            None,
            "backup_svc",
            db2worm_core::SecretString::new("pw"),
        );
        assert_eq!(sql_cfg.port, Some(1433));
        assert!(!sql_cfg.trust_server_certificate);
        let trusted = sql_cfg
            .clone()
            .with_trust_server_certificate(true)
            .with_ca_cert_path("/etc/ssl/sql-ca.pem");
        assert!(trusted.trust_server_certificate);
        assert!(trusted.ca_cert_path.is_some());

        let win_cfg =
            MsSqlConfig::with_windows_integrated("127.0.0.1", None, Some("WAWI".to_string()));
        assert_eq!(win_cfg.instance_name.as_deref(), Some("WAWI"));
        assert!(!win_cfg.trust_server_certificate);
        assert!(matches!(win_cfg.auth, MsSqlAuth::WindowsIntegrated));

        // BackupType i16 decoding (#5)
        assert_eq!(
            decode_backup_type_code(1, "f.bak").unwrap(),
            BackupKind::Full
        );
        assert_eq!(
            decode_backup_type_code(2, "l.trn").unwrap(),
            BackupKind::Log
        );
        assert_eq!(
            decode_backup_type_code(5, "d.bak").unwrap(),
            BackupKind::Diff
        );
        assert!(decode_backup_type_code(4, "x.bak").is_err());

        // Server local datetime -> UTC conversion (#22/#41)
        let local_cest = NaiveDate::from_ymd_opt(2026, 7, 15)
            .unwrap()
            .and_hms_opt(14, 30, 0)
            .unwrap();
        let utc_dt = naive_server_local_to_utc(local_cest, 120);
        assert_eq!(utc_dt.to_rfc3339(), "2026-07-15T12:30:00+00:00");

        // SQL LIKE prefix escaping with directory boundary separator (#35, #103)
        assert_eq!(
            build_sql_like_prefix_pattern(r"C:\SQL_Backup\100%[a]!\"),
            r"C:\SQL!_Backup\100!%![a]!!\%"
        );
        assert_eq!(
            build_sql_like_prefix_pattern(r"C:\staging"),
            r"C:\staging\%"
        );
        assert_eq!(
            build_sql_like_prefix_pattern("/var/opt/mssql/staging"),
            "/var/opt/mssql/staging/%"
        );

        // SqlServiceInfo::account_class & MsSqlBackupOptions::default coverage (#104)
        let make_svc = |acct: &str| SqlServiceInfo {
            service_name: "MSSQLSERVER".to_string(),
            service_account: acct.to_string(),
            status: "Running".to_string(),
            startup_type: "Automatic".to_string(),
        };
        assert_eq!(
            make_svc(r"NT Service\MSSQLSERVER").account_class(),
            "NT Service (virtual account)"
        );
        assert_eq!(make_svc("LocalSystem").account_class(), "LocalSystem");
        assert_eq!(make_svc("SYSTEM").account_class(), "LocalSystem");
        assert_eq!(
            make_svc(r"NT AUTHORITY\NetworkService").account_class(),
            "NetworkService"
        );
        assert_eq!(
            make_svc(r"NT AUTHORITY\Local Service").account_class(),
            "LocalService"
        );
        assert_eq!(make_svc("").account_class(), "unspecified");
        assert_eq!(
            make_svc(r"CORP\svc_sql").account_class(),
            "custom domain/local account"
        );
        let def_opts = MsSqlBackupOptions::default();
        assert!(!def_opts.copy_only);
        assert_eq!(def_opts.compression, SqlCompressionArg::DoNotCompress);
        assert!(def_opts.checksum);
        assert!(def_opts.verify_after_backup);
    }

    #[cfg(feature = "client")]
    #[tokio::test]
    async fn silent_tcp_listener_times_out_instead_of_hanging_scheduler() {
        // Regression test for #60: unresponsive SQL Server TCP peer MUST time out cleanly!
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        });

        let cfg = MsSqlConfig::with_sql_login(
            "127.0.0.1",
            Some(addr.port()),
            None,
            "sa",
            db2worm_core::SecretString::new("pw"),
        )
        .with_connect_timeout_secs(1);

        let started = std::time::Instant::now();
        let err = match MsSqlClient::connect(&cfg).await {
            Ok(_) => panic!("expected timeout against silent TCP listener"),
            Err(e) => e,
        };
        assert!(matches!(
            err,
            MsSqlError::Timeout {
                timeout_secs: 1,
                ..
            }
        ));
        assert!(started.elapsed() < std::time::Duration::from_secs(4));
        server.abort();
    }
}
