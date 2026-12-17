pub mod channels;
pub mod dedup;
pub mod error;

pub use channels::{NotificationMessage, Notifier, NotifyConfig, SmtpConfig};
pub use dedup::{
    AlertDecision, AlertState, DEFAULT_REMINDER_HOURS, diff_max_age_minutes, evaluate_alert_state,
    fingerprint_problems, non_empty_parent,
};
pub use error::NotifyError;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::{Duration, TimeZone, Utc};
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn dedup_sends_new_suppresses_fluctuating_numbers_reminds_and_recovers() {
        let mut state = AlertState::default();
        let t0 = Utc.with_ymd_and_hms(2026, 12, 16, 10, 0, 0).unwrap();

        assert_eq!(
            evaluate_alert_state(&mut state, &[], 6, t0),
            AlertDecision::HealthyNoOp
        );

        let p1 = vec!["Only 240 GB free on backup server".to_string()];
        let first = evaluate_alert_state(&mut state, &p1, 6, t0);
        assert!(matches!(first, AlertDecision::SendNewAlert { .. }));

        // Slightly different number 1 hour later -> same normalized fingerprint -> suppress!
        let p2 = vec!["Only 238 GB free on backup server".to_string()];
        let second = evaluate_alert_state(&mut state, &p2, 6, t0 + Duration::hours(1));
        assert_eq!(second, AlertDecision::SuppressDuplicate);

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
    fn alert_state_persists_to_disk_and_night_window_works() {
        let dir = tempdir().unwrap();
        let state_file = dir.path().join("state").join("alert.json");
        assert_eq!(
            AlertState::load(&state_file).unwrap(),
            AlertState::default()
        );

        let saved = AlertState {
            active_fingerprint: Some("abc".to_string()),
            last_notified_utc: Some(Utc::now()),
        };
        saved.save(&state_file).unwrap();
        let loaded = AlertState::load(&state_file).unwrap();
        assert_eq!(loaded, saved);

        assert_eq!(diff_max_age_minutes(6, 7, 360, 660), 660);
        assert_eq!(diff_max_age_minutes(7, 7, 360, 660), 360);
        assert_eq!(diff_max_age_minutes(15, 7, 360, 660), 360);

        // Bare relative filenames must never trigger create_dir_all("") (#57)
        assert_eq!(non_empty_parent(std::path::Path::new("alert.json")), None);
        assert_eq!(
            non_empty_parent(std::path::Path::new("sub/alert.json")),
            Some(std::path::Path::new("sub"))
        );
    }

    #[tokio::test]
    async fn notifier_handles_empty_config_cleanly() {
        let notifier = Notifier::new(NotifyConfig::default()).unwrap();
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
    }
}
