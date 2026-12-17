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

/// Computes storage capacity exhaustion forecast from lightweight `(created_at_epoch, archive_size_bytes)`
/// SQL samples without deserializing full manifest JSON (#104).
#[must_use]
pub fn compute_storage_forecast_from_samples(
    samples: &[(i64, u64)],
    used_bytes: u64,
    quota_bytes: u64,
    retention_days: u32,
    now_utc: DateTime<Utc>,
) -> StorageForecast {
    let free_bytes = quota_bytes.saturating_sub(used_bytes);
    let usage_percent = u128::from(used_bytes)
        .saturating_mul(100)
        .checked_div(u128::from(quota_bytes))
        .map_or(100, |pct| u8::try_from(pct.min(100)).unwrap_or(100));

    let now_epoch = now_utc.timestamp();
    let window_start_epoch = (now_utc - Duration::days(FORECAST_WINDOW_DAYS)).timestamp();
    let recent: Vec<(i64, u64)> = samples
        .iter()
        .copied()
        .filter(|&(ts, _)| ts >= window_start_epoch && ts <= now_epoch)
        .collect();

    let avg_daily_bytes = if recent.is_empty() {
        0
    } else {
        let total_recent: u64 = recent
            .iter()
            .fold(0u64, |acc, &(_, sz)| acc.saturating_add(sz));
        let earliest_epoch = recent
            .iter()
            .map(|&(ts, _)| ts)
            .min()
            .unwrap_or(window_start_epoch);
        let span_secs = (now_epoch - earliest_epoch).max(86_400);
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
    let samples: Vec<(i64, u64)> = manifests
        .iter()
        .map(|m| (m.created_at_utc.timestamp(), m.archive_size_bytes))
        .collect();
    compute_storage_forecast_from_samples(
        &samples,
        used_bytes,
        quota_bytes,
        retention_days,
        now_utc,
    )
}
