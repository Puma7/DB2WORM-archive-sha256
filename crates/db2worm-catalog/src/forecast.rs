use chrono::{DateTime, Duration, Utc};
use db2worm_core::BackupManifest;
use serde::{Deserialize, Serialize};

/// Rolling observation window in days used to compute daily backup growth.
pub const FORECAST_WINDOW_DAYS: i64 = 14;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageForecast {
    pub used_bytes: u64,
    pub quota_bytes: u64,
    pub free_bytes: u64,
    pub usage_percent: u8,
    pub avg_daily_bytes: u64,
    pub estimated_days_remaining: Option<u64>,
    pub retention_days: u32,
    pub projected_retention_bytes: u64,
    pub recommended_extra_bytes: u64,
}

/// Computes storage capacity exhaustion forecast from real manifest sizes.
/// Especially important for WORM storage where locked backups cannot be freed early.
#[must_use]
pub fn compute_storage_forecast(
    manifests: &[BackupManifest],
    used_bytes: u64,
    quota_bytes: u64,
    retention_days: u32,
    now_utc: DateTime<Utc>,
) -> StorageForecast {
    let free_bytes = quota_bytes.saturating_sub(used_bytes);
    let usage_percent = used_bytes
        .saturating_mul(100)
        .checked_div(quota_bytes)
        .map_or(100, |pct| u8::try_from(pct.min(100)).unwrap_or(100));

    let window_start = now_utc - Duration::days(FORECAST_WINDOW_DAYS);
    let recent: Vec<&BackupManifest> = manifests
        .iter()
        .filter(|m| m.created_at_utc >= window_start && m.created_at_utc <= now_utc)
        .collect();

    let avg_daily_bytes = if recent.is_empty() {
        0
    } else {
        let total_recent: u64 = recent
            .iter()
            .fold(0u64, |acc, m| acc.saturating_add(m.archive_size_bytes));
        let earliest = recent
            .iter()
            .map(|m| m.created_at_utc)
            .min()
            .unwrap_or(window_start);
        let span_secs = (now_utc - earliest).num_seconds().max(86_400);
        let span_days = (span_secs as f64) / 86_400.0;
        ((total_recent as f64) / span_days).round() as u64
    };

    let estimated_days_remaining = free_bytes.checked_div(avg_daily_bytes);

    let projected_retention_bytes = avg_daily_bytes.saturating_mul(u64::from(retention_days));
    let recommended_extra_bytes = projected_retention_bytes.saturating_sub(quota_bytes);

    StorageForecast {
        used_bytes,
        quota_bytes,
        free_bytes,
        usage_percent,
        avg_daily_bytes,
        estimated_days_remaining,
        retention_days,
        projected_retention_bytes,
        recommended_extra_bytes,
    }
}
