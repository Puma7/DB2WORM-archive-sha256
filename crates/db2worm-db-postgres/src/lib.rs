pub mod chain;
pub mod client;
pub mod error;

pub use chain::{
    PgBaseBackupInfo, PgRestorePlan, PgWalSegmentInfo, format_wal_filename, next_wal_coords,
    parse_wal_filename, resolve_pg_pitr_chain,
};
pub use client::{
    DEFAULT_POSTGRES_PORT, PgConfig, build_pg_basebackup_args, build_pg_dump_args,
    build_pg_dumpall_globals_args, build_pg_restore_verify_args, dump_database_and_verify,
    dump_globals, run_basebackup_and_verify,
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
    fn pg_pitr_chain_resolves_across_segment_wraparound_and_detects_gaps() {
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
            },
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FF".to_string(),
                path: "wal/FF".to_string(),
                archived_at_utc: utc(2, 1),
            },
            PgWalSegmentInfo {
                file_name: "000000010000000200000000".to_string(),
                path: "wal/00".to_string(),
                archived_at_utc: utc(2, 15),
            },
            PgWalSegmentInfo {
                file_name: "000000010000000200000001".to_string(),
                path: "wal/01".to_string(),
                archived_at_utc: utc(2, 30),
            },
        ];

        let plan =
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &wals, Some(utc(2, 20))).unwrap();
        assert_eq!(plan.wal_segments.len(), 4);
        assert_eq!(plan.covered_until_utc, utc(2, 30));

        // Extra WAL segment on another timeline (2) is ignored; stopping early when target already covered works!
        let mut wals_with_extra = wals.clone();
        wals_with_extra.push(PgWalSegmentInfo {
            file_name: "0000000200000001000000FE".to_string(),
            path: "wal/tl2".to_string(),
            archived_at_utc: utc(2, 5),
        });
        wals_with_extra.push(PgWalSegmentInfo {
            file_name: "000000010000000200000002".to_string(),
            path: "wal/02".to_string(),
            archived_at_utc: utc(2, 45),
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

        // Missing WAL inside basebackup start..=stop range MUST report exact expected & next_available (ignoring earlier WAL FD)!
        let missing_start = vec![
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FD".to_string(),
                path: "wal/FD".to_string(),
                archived_at_utc: utc(1, 50),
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
    fn pg_cli_argument_builders_never_expose_passwords_on_cmdline() {
        let cfg = PgConfig::new(
            "127.0.0.1",
            DEFAULT_POSTGRES_PORT,
            "postgres",
            Some(SecretString::new("super-secret-pg")),
        );
        cfg.validate().unwrap();

        let dump = build_pg_dump_args(&cfg, "shopdb", Path::new("/tmp/shopdb.dump"));
        assert!(dump.contains(&"--format=custom".to_string()));
        assert!(dump.contains(&"--compress=0".to_string()));
        assert!(!dump.iter().any(|a| a.contains("super-secret-pg")));

        let globals = build_pg_dumpall_globals_args(&cfg, Path::new("/tmp/globals.sql"));
        assert!(globals.contains(&"--globals-only".to_string()));

        let verify = build_pg_restore_verify_args(Path::new("/tmp/shopdb.dump"));
        assert_eq!(verify, vec!["--list", "/tmp/shopdb.dump"]);

        let base = build_pg_basebackup_args(&cfg, Path::new("/tmp/base"));
        assert!(base.contains(&"--manifest-checksums=SHA256".to_string()));

        let bad_cfg = PgConfig::new("", 5432, "postgres", None);
        assert!(matches!(bad_cfg.validate(), Err(PgError::InvalidConfig(_))));
    }
}
