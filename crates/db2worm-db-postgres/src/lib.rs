pub mod chain;
pub mod client;
pub mod error;

pub use chain::{
    DEFAULT_PG_WAL_SEGSIZE_BYTES, PgBaseBackupInfo, PgRestorePlan, PgWalSegmentInfo,
    format_wal_filename, next_wal_coords, next_wal_coords_with_segsize, parse_wal_filename,
    resolve_pg_pitr_chain,
};
pub use client::{
    DEFAULT_PG_COMMAND_TIMEOUT_SECS, DEFAULT_POSTGRES_PORT, PgConfig, PgDatabaseInfo,
    build_pg_basebackup_args, build_pg_dump_args, build_pg_dumpall_globals_args,
    build_pg_dumpall_globals_no_passwords_args, build_pg_restore_live_args,
    build_pg_restore_verify_args, build_psql_discover_args, check_pg_tool_version,
    discover_postgres_databases, dump_database_and_verify, dump_globals,
    dump_globals_with_fallback, parse_psql_discover_output, restore_database_and_verify,
    run_basebackup_and_verify, validate_pg_database_name,
};
pub use error::PgError;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::Path;

    use chrono::{DateTime, TimeZone, Utc};
    use db2worm_core::SecretString;

    use super::*;

    fn utc(hour: u32, min: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 16, hour, min, 0).unwrap()
    }

    #[test]
    fn wal_filename_parsing_formatting_and_wraparound() {
        assert_eq!(DEFAULT_PG_WAL_SEGSIZE_BYTES, 16_777_216);
        assert_eq!(
            parse_wal_filename("000000010000000A000000FE").unwrap(),
            (1, 0xA, 0xFE)
        );
        assert_eq!(
            format_wal_filename(1, 0xA, 0xFE),
            "000000010000000A000000FE"
        );
        assert_eq!(next_wal_coords(1, 0xA, 0xFE), (1, 0xA, 0xFF));
        assert_eq!(next_wal_coords(1, 0xA, 0xFF), (1, 0xB, 0x00));
        // Custom 64 MiB WAL segment size wraps at 0x3F (64 segments per 4 GiB log_id)
        assert_eq!(
            next_wal_coords_with_segsize(1, 0xA, 0x3E, 64 * 1024 * 1024),
            (1, 0xA, 0x3F)
        );
        assert_eq!(
            next_wal_coords_with_segsize(1, 0xA, 0x3F, 64 * 1024 * 1024),
            (1, 0xB, 0x00)
        );
        // Exact 4 GiB max boundary (`max_seg = 0`) wraps immediately; zero / oversized safely default to 16 MiB (`0xFF`)
        assert_eq!(
            next_wal_coords_with_segsize(1, 0xA, 0x00, 0x1_0000_0000),
            (1, 0xB, 0x00)
        );
        assert_eq!(
            next_wal_coords_with_segsize(1, 0xA, 0x00, 0x1_0000_0001),
            (1, 0xA, 0x01)
        );
        assert_eq!(
            next_wal_coords_with_segsize(1, 0xA, 0xFF, 0),
            (1, 0xB, 0x00)
        );
        assert!(matches!(
            parse_wal_filename("000000010000000A"),
            Err(PgError::InvalidWalFilename(_))
        ));
        assert!(matches!(
            parse_wal_filename("ZZZZZZZZ0000000000000001"),
            Err(PgError::InvalidWalFilename(_))
        ));
    }

    #[test]
    fn pg_pitr_chain_resolves_across_wraparound_rejects_delayed_arrival_and_detects_gaps() {
        let base = PgBaseBackupInfo {
            backup_id: "b1".to_string(),
            path: "base/b1".to_string(),
            timeline_id: 1,
            start_wal: "0000000100000001000000FE".to_string(),
            stop_wal: "0000000100000001000000FF".to_string(),
            finished_at_utc: utc(2, 0),
            verified: true,
        };
        let wals = vec![
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FE".to_string(),
                path: "wal/FE".to_string(),
                archived_at_utc: utc(1, 55),
                last_commit_utc: Some(utc(1, 55)),
            },
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FF".to_string(),
                path: "wal/FF".to_string(),
                archived_at_utc: utc(2, 1),
                last_commit_utc: Some(utc(2, 1)),
            },
            PgWalSegmentInfo {
                file_name: "000000010000000200000000".to_string(),
                path: "wal/00".to_string(),
                archived_at_utc: utc(2, 15),
                last_commit_utc: Some(utc(2, 15)),
            },
            PgWalSegmentInfo {
                file_name: "000000010000000200000001".to_string(),
                path: "wal/01".to_string(),
                archived_at_utc: utc(2, 30),
                last_commit_utc: Some(utc(2, 30)),
            },
        ];

        let plan =
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &wals, Some(utc(2, 20))).unwrap();
        assert_eq!(plan.wal_segments.len(), 4);
        assert_eq!(plan.covered_until_utc, utc(2, 30));
        assert!(plan.commit_coverage_verified);

        // Regression test for #19: delayed archival receipt (`archived_at_utc = 04:00`) WITHOUT
        // verified `last_commit_utc` MUST NOT claim coverage beyond `base.finished_at_utc` (`02:00`)!
        let delayed_only = vec![
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FE".to_string(),
                path: "wal/FE".to_string(),
                archived_at_utc: utc(4, 0),
                last_commit_utc: None,
            },
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FF".to_string(),
                path: "wal/FF".to_string(),
                archived_at_utc: utc(4, 0),
                last_commit_utc: None,
            },
        ];
        assert!(matches!(
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &delayed_only, Some(utc(3, 59))),
            Err(PgError::TargetTimeNotCovered { .. })
        ));
        let unverified_latest =
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &delayed_only, None).unwrap();
        assert_eq!(unverified_latest.covered_until_utc, utc(2, 0));
        assert!(!unverified_latest.commit_coverage_verified);
        let at_base_only =
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &delayed_only, Some(utc(2, 0)))
                .unwrap();
        assert!(at_base_only.commit_coverage_verified);
        let base_window_commit =
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &wals[..2], None).unwrap();
        assert_eq!(base_window_commit.covered_until_utc, utc(2, 1));
        assert!(base_window_commit.commit_coverage_verified);

        // Extra WAL segment on another timeline (2) is ignored; stopping early when target already covered works!
        let mut wals_with_extra = wals.clone();
        wals_with_extra.push(PgWalSegmentInfo {
            file_name: "0000000200000001000000FE".to_string(),
            path: "wal/tl2".to_string(),
            archived_at_utc: utc(2, 5),
            last_commit_utc: Some(utc(2, 5)),
        });
        wals_with_extra.push(PgWalSegmentInfo {
            file_name: "000000010000000200000002".to_string(),
            path: "wal/02".to_string(),
            archived_at_utc: utc(2, 45),
            last_commit_utc: Some(utc(2, 45)),
        });
        let early = resolve_pg_pitr_chain(
            std::slice::from_ref(&base),
            &wals_with_extra,
            Some(utc(2, 15)),
        )
        .unwrap();
        assert_eq!(early.wal_segments.len(), 3);
        assert_eq!(early.covered_until_utc, utc(2, 15));

        // Requesting basebackup finish time (`utc(2, 0)`) still MUST include BOTH start_wal (FE) and stop_wal (FF)!
        let at_base =
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &wals, Some(utc(2, 0))).unwrap();
        assert_eq!(at_base.wal_segments.len(), 2);
        assert_eq!(at_base.covered_until_utc, utc(2, 1));

        // Requesting a time beyond latest WAL MUST return TargetTimeNotCovered!
        assert!(matches!(
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &wals, Some(utc(3, 0))),
            Err(PgError::TargetTimeNotCovered { .. })
        ));

        // Missing WAL inside basebackup start..=stop range MUST report exact expected & next_available!
        let missing_start = vec![
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FD".to_string(),
                path: "wal/FD".to_string(),
                archived_at_utc: utc(1, 50),
                last_commit_utc: Some(utc(1, 50)),
            },
            wals[1].clone(),
            wals[2].clone(),
        ];
        assert!(matches!(
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &missing_start, None),
            Err(PgError::WalGapDetected {
                timeline: 1,
                expected,
                next_available,
            }) if expected == "0000000100000001000000FE"
                && next_available == "0000000100000001000000FF"
        ));

        // Timeline mismatch on ONLY stop_wal OR ONLY start_wal MUST fail!
        let mut wrong_stop_tl = base.clone();
        wrong_stop_tl.stop_wal = "0000000200000001000000FF".to_string();
        assert!(matches!(
            resolve_pg_pitr_chain(&[wrong_stop_tl], &wals, None),
            Err(PgError::InvalidWalFilename(_))
        ));
        let mut wrong_start_tl = base.clone();
        wrong_start_tl.start_wal = "0000000200000001000000FE".to_string();
        assert!(matches!(
            resolve_pg_pitr_chain(&[wrong_start_tl], &wals, None),
            Err(PgError::InvalidWalFilename(_))
        ));

        // Remove middle segment 000000010000000200000000 -> MUST fail with WalGapDetected!
        let broken = vec![wals[0].clone(), wals[1].clone(), wals[3].clone()];
        let err = resolve_pg_pitr_chain(std::slice::from_ref(&base), &broken, None).unwrap_err();
        assert!(matches!(err, PgError::WalGapDetected { timeline: 1, .. }));

        // Unverified base backup must be ignored -> NoBaseBackupFound.
        let mut unverified = base;
        unverified.verified = false;
        assert!(matches!(
            resolve_pg_pitr_chain(&[unverified], &wals, None),
            Err(PgError::NoBaseBackupFound)
        ));
    }

    #[test]
    fn pg_cli_argument_builders_harden_tls_conninfo_and_data_block_verify() {
        let cfg = PgConfig::new(
            "127.0.0.1",
            DEFAULT_POSTGRES_PORT,
            "postgres",
            Some(SecretString::new("super-secret-pg")),
        );
        assert_eq!(cfg.ssl_mode, "require");
        cfg.validate().unwrap();

        let dump = build_pg_dump_args(&cfg, "shopdb", Path::new("/tmp/shopdb.dump"));
        assert!(dump.contains(&"--format=custom".to_string()));
        assert!(dump.contains(&"--compress=0".to_string()));
        assert!(dump.contains(&"--".to_string()));
        assert!(!dump.iter().any(|a| a.contains("super-secret-pg")));

        let globals = build_pg_dumpall_globals_args(&cfg, Path::new("/tmp/globals.sql"));
        assert!(globals.contains(&"--globals-only".to_string()));
        let globals_no_pw =
            build_pg_dumpall_globals_no_passwords_args(&cfg, Path::new("/tmp/globals.sql"));
        assert!(globals_no_pw.contains(&"--no-role-passwords".to_string()));

        // Data-block verification (`pg_restore --file <null> -- <dump>`, #54) & live restore `--no-privileges` (#122)
        let verify = build_pg_restore_verify_args(Path::new("/tmp/shopdb.dump"));
        assert_eq!(verify[0], "--file");
        assert_eq!(verify[2], "--");
        assert_eq!(verify[3], "/tmp/shopdb.dump");
        let live_restore =
            build_pg_restore_live_args(&cfg, "shopdb_check", Path::new("/tmp/shopdb.dump"));
        assert!(live_restore.contains(&"--no-owner".to_string()));
        assert!(live_restore.contains(&"--no-privileges".to_string()));
        assert!(live_restore.contains(&"--exit-on-error".to_string()));

        // Tar format prevents same-host custom tablespace collisions (#54)
        let base = build_pg_basebackup_args(&cfg, Path::new("/tmp/base"));
        assert!(base.contains(&"--format=tar".to_string()));
        assert!(base.contains(&"--manifest-checksums=SHA256".to_string()));

        // Reject libpq conninfo/URI hijacking, option injection, and invalid SSL modes (#48)
        for bad_db in [
            "",
            "-h",
            "host=evil.com dbname=x",
            "postgresql://evil/db",
            "db\nnewline",
        ] {
            assert!(validate_pg_database_name(bad_db).is_err());
        }
        assert!(validate_pg_database_name("shop_db-01").is_ok());

        let bad_cfg = PgConfig::new("", 5432, "postgres", None);
        assert!(matches!(bad_cfg.validate(), Err(PgError::InvalidConfig(_))));
        let mut bad_ssl = cfg.clone();
        bad_ssl.ssl_mode = "insecure-bogus".to_string();
        assert!(matches!(bad_ssl.validate(), Err(PgError::InvalidConfig(_))));
        let bad_host = PgConfig::new("-evil", 5432, "postgres", None);
        assert!(matches!(
            bad_host.validate(),
            Err(PgError::InvalidConfig(_))
        ));
        let bad_user = PgConfig::new("127.0.0.1", 5432, "bad user", None);
        assert!(matches!(
            bad_user.validate(),
            Err(PgError::InvalidConfig(_))
        ));

        let psql_args = build_psql_discover_args(&cfg);
        assert!(psql_args.contains(&"--tuples-only".to_string()));
        assert!(
            psql_args
                .iter()
                .any(|a| a.contains("has_database_privilege(datname, 'CONNECT')"))
        );
        assert!(!psql_args.iter().any(|a| a.contains("super-secret-pg")));
        let parsed = parse_psql_discover_output("\npostgres|8540219\nshop_prod|104857600\n|0\n");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "postgres");
        assert_eq!(parsed[0].size_bytes, 8_540_219);
        assert_eq!(parsed[1].name, "shop_prod");
        assert_eq!(parsed[1].size_bytes, 104_857_600);
    }
}
