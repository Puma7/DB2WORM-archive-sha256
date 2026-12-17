pub mod channels;
pub mod dedup;
pub mod error;

pub use channels::{
    DispatchReport, NotificationMessage, Notifier, NotifyConfig, SmtpConfig, SmtpTlsMode,
    redact_url_for_log, resolve_smtp_tls_mode, validate_notification_url,
};
pub use dedup::{
    AlertDecision, AlertState, DEFAULT_REMINDER_HOURS, MAX_REMINDER_HOURS, ProblemKey,
    ScopedIncident, diff_max_age_minutes, diff_max_age_minutes_in_window, evaluate_alert_state,
    fingerprint_problem_keys, fingerprint_problems, non_empty_parent, plan_alert_transition,
    plan_scoped_alert_transition,
};
pub use error::NotifyError;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::{Duration, TimeZone, Utc};
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn dedup_sends_new_suppresses_ulids_and_numbers_reminds_and_recovers() {
        let mut state = AlertState::default();
        let t0 = Utc.with_ymd_and_hms(2026, 12, 16, 10, 0, 0).unwrap();

        assert_eq!(
            evaluate_alert_state(&mut state, &[], 6, t0),
            AlertDecision::HealthyNoOp
        );

        let p1 = vec!["Only 240 GB (92%) free on backup server".to_string()];
        let first = evaluate_alert_state(&mut state, &p1, 6, t0);
        assert!(matches!(first, AlertDecision::SendNewAlert { .. }));

        // Slightly different number/percentage 1 hour later -> same normalized fingerprint -> suppress!
        let p2 = vec!["Only 238 GB (93%) free on backup server".to_string()];
        let second = evaluate_alert_state(&mut state, &p2, 6, t0 + Duration::hours(1));
        assert_eq!(second, AlertDecision::SuppressDuplicate);

        // ULID staging paths, compact timestamps & full RFC3339 (+00:00 / fractional) timestamps MUST deduplicate cleanly (#69, #118)!
        let u1 = db2worm_core::OperationId::new();
        let u2 = db2worm_core::OperationId::new();
        let ulid_msg1 = vec![format!(
            "Cannot open backup device 'C:\\data\\staging\\{u1}\\eazy_LOG_20261217T101500Z_{u1}.trn' at 2026-12-17T10:15:00+00:00 and 2026-12-17T10:15:00.123456Z"
        )];
        let ulid_msg2 = vec![format!(
            "Cannot open backup device 'C:\\data\\staging\\{u2}\\eazy_LOG_20261217T102500Z_{u2}.trn' at 2026-12-17T10:25:00+02:00 and 2026-12-17T10:25:00.999999Z"
        )];
        assert_eq!(
            fingerprint_problems(&ulid_msg1),
            fingerprint_problems(&ulid_msg2)
        );
        // Duplicate normalized problem lines MUST collapse via dedup (#118)
        assert_eq!(
            fingerprint_problems(&[
                "Timeout after 10 sec".to_string(),
                "Timeout after 25 sec".to_string(),
            ]),
            fingerprint_problems(&["Timeout after 99 sec".to_string()])
        );
        // Malformed compact-length timestamps with letters MUST NOT collapse with valid compact timestamps
        assert_ne!(
            fingerprint_problems(&["2026121aT101500Z".to_string()]),
            fingerprint_problems(&["2026121bT101500Z".to_string()])
        );
        assert_ne!(
            fingerprint_problems(&["20261217T10150aZ".to_string()]),
            fingerprint_problems(&["20261217T10150bZ".to_string()])
        );
        // Non-ULID 26-char tokens (no digit, no uppercase, non-alnum) & 25-char tokens must NOT collapse with ULIDs
        for non_ulid in [
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "0123456789abcdefghijklmno0",
            "01JQ8XYZABCDEFGHJKLMNPQR-1",
            "01JQ8XYZABCDEFGHJKLMNPQRS",
        ] {
            assert_ne!(
                fingerprint_problems(&[non_ulid.to_string()]),
                fingerprint_problems(&[u1.to_string()]),
                "token '{non_ulid}' should not normalize as ULID"
            );
        }
        // Non-numeric / non-timestamp tokens with matching length/suffixes MUST keep distinct fingerprints
        // (kills is_numeric_or_timestamp_token -> true and `&&` -> `||` mutants on iso_stamp)!
        assert_ne!(
            fingerprint_problems(&["Error alpha".to_string()]),
            fingerprint_problems(&["Error beta".to_string()])
        );
        for (a, b) in [
            ("Backup1234567890", "OtherX1234567890"), // len=16, digit, no 'Z', no 'T'
            ("Err1Z", "Err2Z"),                       // ends with 'Z', digit, no 'T'
            ("Host1T", "Host2T"),                     // contains 'T', digit, no 'Z'
            ("202612170000000Z", "202612180000000Z"), // len=16, ends with 'Z', NO 'T'
        ] {
            assert_ne!(
                fingerprint_problems(&[a.to_string()]),
                fingerprint_problems(&[b.to_string()]),
                "non-timestamp tokens '{a}' and '{b}' must not collapse"
            );
        }

        // Structured ProblemKey fingerprinting (#69) & per-scope isolation (#17)
        let k1 = vec![ProblemKey::new("eazybusiness", "Log", "E_BACKUP")];
        let k2 = vec![ProblemKey::new("eazybusiness", "Log", "E_DISK")];
        assert_ne!(fingerprint_problem_keys(&k1), fingerprint_problem_keys(&k2));
        // Order & duplicate invariance
        assert_eq!(
            fingerprint_problem_keys(&[k1[0].clone(), k2[0].clone(), k1[0].clone()]),
            fingerprint_problem_keys(&[k2[0].clone(), k1[0].clone()])
        );

        // Scoped alert isolation (#17): failed RestoreTest MUST NOT be cleared by healthy Log!
        let mut scoped_state = AlertState::default();
        let (d_rt, s_rt) = plan_scoped_alert_transition(
            &scoped_state,
            "RestoreTest",
            &[ProblemKey::new("shopdb", "RestoreTest", "E_RESTORE")],
            0, // reminder_hours == 0 MUST clamp to >= 1 (#52)
            t0,
        );
        assert!(matches!(d_rt, AlertDecision::SendNewAlert { .. }));
        scoped_state = s_rt;

        // 30 min later, reminder_hours=0 clamped to 1h -> MUST suppress, NOT spam!
        let (d_dup, _) = plan_scoped_alert_transition(
            &scoped_state,
            "RestoreTest",
            &[ProblemKey::new("shopdb", "RestoreTest", "E_RESTORE")],
            0,
            t0 + Duration::minutes(30),
        );
        assert_eq!(d_dup, AlertDecision::SuppressDuplicate);

        // 1h later -> reminder fires!
        let (d_rem, _) = plan_scoped_alert_transition(
            &scoped_state,
            "RestoreTest",
            &[ProblemKey::new("shopdb", "RestoreTest", "E_RESTORE")],
            0,
            t0 + Duration::hours(1),
        );
        assert!(matches!(d_rem, AlertDecision::SendReminder { .. }));

        // Unrelated scope `Log` runs cleanly -> HealthyNoOp, RestoreTest incident stays active!
        let (d_log, s_after_log) =
            plan_scoped_alert_transition(&scoped_state, "Log", &[], 6, t0 + Duration::minutes(40));
        assert_eq!(d_log, AlertDecision::HealthyNoOp);
        assert!(s_after_log.scoped.contains_key("RestoreTest"));

        // Now RestoreTest succeeds -> SendRecovery for RestoreTest only!
        let (d_rec, s_rec) = plan_scoped_alert_transition(
            &s_after_log,
            "RestoreTest",
            &[],
            6,
            t0 + Duration::hours(2),
        );
        assert_eq!(d_rec, AlertDecision::SendRecovery);
        assert!(!s_rec.scoped.contains_key("RestoreTest"));

        // Order independence & number normalization of fingerprint_problems
        assert_eq!(
            fingerprint_problems(&["Disk 10 GB".to_string(), "Log 2 min".to_string()]),
            fingerprint_problems(&["Log 99 min".to_string(), "Disk 500 GB".to_string()])
        );

        // Exact reminder boundary: 5h59m59s suppresses, 6h00m00s reminds!
        assert_eq!(
            evaluate_alert_state(
                &mut state,
                &p2,
                6,
                t0 + Duration::hours(6) - Duration::seconds(1)
            ),
            AlertDecision::SuppressDuplicate
        );
        // Huge reminder_hours clamps to MAX_REMINDER_HOURS without panicking (#118)
        assert_eq!(
            evaluate_alert_state(&mut state, &p2, i64::MAX, t0 + Duration::hours(1)),
            AlertDecision::SuppressDuplicate
        );
        // Backward clock skew within reminder window suppresses; huge backward jump fires reminder (#118)
        assert_eq!(
            evaluate_alert_state(&mut state, &p2, 6, t0 - Duration::minutes(30)),
            AlertDecision::SuppressDuplicate
        );
        assert!(matches!(
            evaluate_alert_state(&mut state, &p2, 6, t0 - Duration::hours(7)),
            AlertDecision::SendReminder { .. }
        ));
        // Restore last_notified_utc back to t0 for the forward boundary check
        state.last_notified_utc = Some(t0);
        // After 6 hours -> send reminder!
        let third = evaluate_alert_state(&mut state, &p2, 6, t0 + Duration::hours(6));
        assert!(matches!(third, AlertDecision::SendReminder { .. }));

        // Different problem -> immediate new alert!
        let p3 = vec!["Checksum mismatch on manifest".to_string()];
        let fourth = evaluate_alert_state(&mut state, &p3, 6, t0 + Duration::hours(7));
        assert!(matches!(fourth, AlertDecision::SendNewAlert { .. }));

        // All cleared -> ALL CLEAR recovery alert!
        let rec = evaluate_alert_state(&mut state, &[], 6, t0 + Duration::hours(8));
        assert_eq!(rec, AlertDecision::SendRecovery);
        assert!(state.active_fingerprint.is_none());

        // Subsequent healthy check -> silent no-op!
        assert_eq!(
            evaluate_alert_state(&mut state, &[], 6, t0 + Duration::hours(9)),
            AlertDecision::HealthyNoOp
        );
    }

    #[test]
    fn alert_state_persists_atomically_and_night_window_handles_evening_and_wraparound() {
        let dir = tempdir().unwrap();
        let state_file = dir.path().join("state").join("alert.json");
        assert_eq!(
            AlertState::load(&state_file).unwrap(),
            AlertState::default()
        );

        let saved = AlertState {
            active_fingerprint: Some("abc".to_string()),
            last_notified_utc: Some(Utc::now()),
            scoped: Default::default(),
        };
        saved.save(&state_file).unwrap();
        // Second save overwrites existing file atomically (#52)
        let saved2 = AlertState {
            active_fingerprint: Some("def".to_string()),
            last_notified_utc: saved.last_notified_utc,
            scoped: Default::default(),
        };
        saved2.save(&state_file).unwrap();
        assert_eq!(AlertState::load(&state_file).unwrap(), saved2);

        // Daytime window 07..=21: 06 is night, 07..=21 is day, 22 is night (#52)!
        assert_eq!(diff_max_age_minutes(6, 7, 360, 660), 660);
        assert_eq!(diff_max_age_minutes(7, 7, 360, 660), 360);
        assert_eq!(diff_max_age_minutes(21, 7, 360, 660), 360);
        assert_eq!(diff_max_age_minutes(22, 7, 360, 660), 660);

        // Wraparound window 22..=04 (e.g. non-UTC daytime window): 22, 0, 4 are daytime; 5 and 21 are night (#52)!
        assert_eq!(diff_max_age_minutes_in_window(21, 22, 4, 180, 600), 600);
        assert_eq!(diff_max_age_minutes_in_window(22, 22, 4, 180, 600), 180);
        assert_eq!(diff_max_age_minutes_in_window(0, 22, 4, 180, 600), 180);
        assert_eq!(diff_max_age_minutes_in_window(4, 22, 4, 180, 600), 180);
        assert_eq!(diff_max_age_minutes_in_window(5, 22, 4, 180, 600), 600);

        // NotifyConfig default reminder_hours MUST be 6, not 0 (#52), and minimal JSON/TOML without webhook_urls MUST deserialize!
        assert_eq!(
            NotifyConfig::default().reminder_hours,
            DEFAULT_REMINDER_HOURS
        );
        let minimal_notify: NotifyConfig =
            serde_json::from_str(r#"{"reminder_hours": 12}"#).unwrap();
        assert_eq!(minimal_notify.reminder_hours, 12);
        assert!(minimal_notify.webhook_urls.is_empty());
        // Typos like `webhook_url` MUST fail closed instead of silently disabling alerts!
        assert!(
            serde_json::from_str::<NotifyConfig>(
                r#"{"webhook_url": ["https://hooks.example.com/a"]}"#
            )
            .is_err()
        );
        assert_eq!(
            resolve_smtp_tls_mode(SmtpTlsMode::Auto, 465),
            SmtpTlsMode::ImplicitTls
        );
        assert_eq!(
            resolve_smtp_tls_mode(SmtpTlsMode::Auto, 587),
            SmtpTlsMode::StartTls
        );
        assert_eq!(
            resolve_smtp_tls_mode(SmtpTlsMode::None, 25),
            SmtpTlsMode::None
        );

        // URL validation & token redaction (#52, #92)
        assert!(validate_notification_url("https://hooks.example.com/secret/token", false).is_ok());
        assert!(validate_notification_url("http://hooks.example.com/secret", false).is_err());
        assert!(
            validate_notification_url("https://169.254.169.254/latest/meta-data", true).is_err()
        );
        // IPv4-mapped, IPv4-compatible, NAT64, AWS IPv6 IMDS, Alibaba IMDS, 0.0.0.0/8, multicast & broadcast MUST be rejected (#92, #118)!
        for forbidden_url in [
            "https://[::ffff:169.254.169.254]/latest/meta-data",
            "https://[::169.254.169.254]/latest/meta-data",
            "https://[64:ff9b::169.254.169.254]/latest/meta-data",
            "https://[64:ff9b:1::169.254.169.254]/latest/meta-data",
            "https://[fd00:ec2::254]/latest/meta-data",
            "https://100.100.100.200/latest/meta-data",
            "https://0.0.0.1/hook",
            "https://224.0.0.1/hook",
            "https://255.255.255.255/hook",
            "https://[ff02::1]/hook",
            "https://[fe80::1]/hook",
        ] {
            assert!(
                validate_notification_url(forbidden_url, true).is_err(),
                "expected SSRF block for {forbidden_url}"
            );
        }
        assert!(validate_notification_url("https://[::ffff:127.0.0.1]/hook", false).is_err());
        assert!(validate_notification_url("http://[::ffff:127.0.0.1]:8080/hook", true).is_ok());
        assert!(validate_notification_url("https://[64:ff9b::127.0.0.1]/hook", false).is_err());
        assert!(validate_notification_url("https://localhost./hook", false).is_err());
        assert!(validate_notification_url("https://sub.localhost/hook", false).is_err());
        assert!(
            validate_notification_url("https://metadata.google.internal/computeMetadata", true)
                .is_err()
        );
        assert!(validate_notification_url("https://127.0.0.1/hook", false).is_err());
        assert!(validate_notification_url("http://127.0.0.1:8080/hook", true).is_ok());
        assert_eq!(
            redact_url_for_log("https://hc-ping.com/super-secret-uuid?token=xyz"),
            "https://hc-ping.com"
        );

        // Bare relative filenames must never trigger create_dir_all("") (#57)
        assert_eq!(non_empty_parent(std::path::Path::new("alert.json")), None);
        assert_eq!(
            non_empty_parent(std::path::Path::new("sub/alert.json")),
            Some(std::path::Path::new("sub"))
        );
    }

    #[tokio::test]
    async fn notifier_handles_empty_config_and_reports_non_2xx_webhook_errors_without_leaking_tokens()
     {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let notifier = Notifier::new(NotifyConfig::default()).unwrap();
        assert!(!notifier.has_alert_channels());
        let op = db2worm_core::OperationId::new();
        assert!(!notifier.ping_dead_man_switch(op).await.unwrap());
        let errs = notifier
            .dispatch(&NotificationMessage {
                operation_id: op,
                severity: "INFO".to_string(),
                title: "Test".to_string(),
                body: "Body".to_string(),
            })
            .await;
        assert!(errs.is_empty());

        // Regression test for #34 & #52: HTTP 503 MUST fail dispatch (not be swallowed!) & never leak token!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut count = 0usize;
            while let Ok((mut sock, _)) = listener.accept().await {
                count += 1;
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = if count == 1 {
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .as_slice()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice()
                };
                let _ = sock.write_all(resp).await;
                if count >= 2 {
                    break;
                }
            }
        });

        let wh_notifier = Notifier::new(NotifyConfig {
            webhook_urls: vec![format!("http://{addr}/secret-webhook-token-xyz")],
            allow_insecure_local_urls: true,
            ..Default::default()
        })
        .unwrap();
        let msg = NotificationMessage {
            operation_id: op,
            severity: "CRITICAL".to_string(),
            title: "Alert".to_string(),
            body: "Detail".to_string(),
        };
        let r1 = wh_notifier.dispatch_report(&msg).await;
        assert!(!r1.all_succeeded());
        assert_eq!(r1.delivered_count, 0);
        let err_text = r1.errors[0].to_string();
        assert!(err_text.contains("503"));
        assert!(!err_text.contains("secret-webhook-token-xyz"));

        // Second attempt returns 200 OK -> succeeds cleanly!
        let r2 = wh_notifier.dispatch_report(&msg).await;
        assert!(r2.all_succeeded());
        assert_eq!(r2.delivered_count, 1);

        // SMTP hardening regressions (#118): empty `to` reports has_alert_channels=false & errors on dispatch,
        // cleartext SmtpTlsMode::None rejects auth credentials, and metadata SMTP host is blocked!
        let empty_to_smtp = Notifier::new(NotifyConfig {
            smtp: Some(SmtpConfig {
                host: "127.0.0.1".to_string(),
                port: 25,
                username: String::new(),
                password: None,
                from: "ops@example.com".to_string(),
                to: vec!["  ".to_string()],
                tls_mode: SmtpTlsMode::None,
            }),
            allow_insecure_local_urls: true,
            ..Default::default()
        })
        .unwrap();
        assert!(!empty_to_smtp.has_alert_channels());
        let r_empty = empty_to_smtp.dispatch_report(&msg).await;
        assert!(!r_empty.all_succeeded());
        assert!(
            r_empty.errors[0]
                .to_string()
                .contains("no non-empty recipient")
        );

        let cleartext_auth_smtp = Notifier::new(NotifyConfig {
            smtp: Some(SmtpConfig {
                host: "127.0.0.1".to_string(),
                port: 25,
                username: "mailer".to_string(),
                password: Some(db2worm_core::SecretString::new("super-secret")),
                from: "ops@example.com".to_string(),
                to: vec!["admin@example.com".to_string()],
                tls_mode: SmtpTlsMode::None,
            }),
            allow_insecure_local_urls: true,
            ..Default::default()
        })
        .unwrap();
        assert!(cleartext_auth_smtp.has_alert_channels());
        let r_clear = cleartext_auth_smtp.dispatch_report(&msg).await;
        assert!(!r_clear.all_succeeded());
        assert!(r_clear.errors[0].to_string().contains("cleartext"));

        let ssrf_smtp = Notifier::new(NotifyConfig {
            smtp: Some(SmtpConfig {
                host: "169.254.169.254".to_string(),
                port: 25,
                username: String::new(),
                password: None,
                from: "ops@example.com".to_string(),
                to: vec!["admin@example.com".to_string()],
                tls_mode: SmtpTlsMode::None,
            }),
            allow_insecure_local_urls: true,
            ..Default::default()
        })
        .unwrap();
        let r_ssrf = ssrf_smtp.dispatch_report(&msg).await;
        assert!(!r_ssrf.all_succeeded());
        assert!(r_ssrf.errors[0].to_string().contains("SMTP host rejected"));

        // Fail-closed DNS validation: non-existent domain MUST fail (never fail-open!)
        let bad_dns = Notifier::new(NotifyConfig {
            webhook_urls: vec!["https://nonexistent.invalid/hook".to_string()],
            ..Default::default()
        })
        .unwrap();
        let r_dns = bad_dns.dispatch_report(&msg).await;
        assert!(!r_dns.all_succeeded());

        server.abort();
    }
}
