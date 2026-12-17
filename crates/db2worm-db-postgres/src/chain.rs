use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::PgError;

/// Default PostgreSQL WAL segment size (16 MiB).
pub const DEFAULT_PG_WAL_SEGSIZE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgBaseBackupInfo {
    pub backup_id: String,
    pub path: String,
    pub timeline_id: u32,
    pub start_wal: String,
    pub stop_wal: String,
    pub finished_at_utc: DateTime<Utc>,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgWalSegmentInfo {
    pub file_name: String,
    pub path: String,
    /// When the WAL file arrived in the archive store (NOT transaction commit time!).
    pub archived_at_utc: DateTime<Utc>,
    /// Verified latest transaction commit timestamp recorded inside this WAL segment (#19).
    #[serde(default)]
    pub last_commit_utc: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgRestorePlan {
    pub base_backup: PgBaseBackupInfo,
    pub wal_segments: Vec<PgWalSegmentInfo>,
    pub covered_until_utc: DateTime<Utc>,
    pub target_utc: Option<DateTime<Utc>>,
    /// True only when commit timestamps confirm coverage beyond the base backup finish boundary (#19).
    pub commit_coverage_verified: bool,
}

/// Parses a standard 24-hex-digit PostgreSQL WAL segment filename (`TTTTTTTTLLLLLLLLSSSSSSSS`).
pub fn parse_wal_filename(name: &str) -> Result<(u32, u32, u32), PgError> {
    let trimmed = name.trim();
    if trimmed.len() != 24 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PgError::InvalidWalFilename(name.to_string()));
    }
    let timeline = u32::from_str_radix(&trimmed[0..8], 16)
        .map_err(|_| PgError::InvalidWalFilename(name.to_string()))?;
    let log_id = u32::from_str_radix(&trimmed[8..16], 16)
        .map_err(|_| PgError::InvalidWalFilename(name.to_string()))?;
    let seg_id = u32::from_str_radix(&trimmed[16..24], 16)
        .map_err(|_| PgError::InvalidWalFilename(name.to_string()))?;
    Ok((timeline, log_id, seg_id))
}

#[must_use]
pub fn format_wal_filename(timeline: u32, log_id: u32, seg_id: u32) -> String {
    format!("{timeline:08X}{log_id:08X}{seg_id:08X}")
}

/// Advances a PostgreSQL WAL segment coordinate by one for a given `wal_segsize_bytes`
/// (power-of-two in `1 MiB..=1 GiB`; defaults to 16 MiB where wrap occurs at `0xFF`).
#[must_use]
pub const fn next_wal_coords_with_segsize(
    timeline: u32,
    log_id: u32,
    seg_id: u32,
    wal_segsize_bytes: u64,
) -> (u32, u32, u32) {
    let segs_per_log: u64 = if wal_segsize_bytes == 0 || wal_segsize_bytes > 0x1_0000_0000 {
        0x100
    } else {
        0x1_0000_0000 / wal_segsize_bytes
    };
    let max_seg = (segs_per_log.saturating_sub(1)) as u32;
    if seg_id >= max_seg {
        (timeline, log_id.saturating_add(1), 0)
    } else {
        (timeline, log_id, seg_id + 1)
    }
}

/// Advances a standard 16 MiB PostgreSQL WAL segment coordinate by one (wrapping `seg_id` at `0xFF`).
#[must_use]
pub const fn next_wal_coords(timeline: u32, log_id: u32, seg_id: u32) -> (u32, u32, u32) {
    next_wal_coords_with_segsize(timeline, log_id, seg_id, DEFAULT_PG_WAL_SEGSIZE_BYTES)
}

/// Resolves a gap-free PostgreSQL physical PITR chain (`pg_basebackup` + contiguous WAL segments).
/// Never treats delayed WAL arrival (`archived_at_utc`) as proof of transaction commit coverage (#19):
/// recovery coverage advances strictly on `last_commit_utc` when available.
pub fn resolve_pg_pitr_chain(
    base_backups: &[PgBaseBackupInfo],
    wal_segments: &[PgWalSegmentInfo],
    target_utc: Option<DateTime<Utc>>,
) -> Result<PgRestorePlan, PgError> {
    let limit = target_utc.unwrap_or(DateTime::<Utc>::MAX_UTC);

    let base = base_backups
        .iter()
        .filter(|b| b.verified && b.finished_at_utc <= limit)
        .max_by_key(|b| b.finished_at_utc)
        .ok_or(PgError::NoBaseBackupFound)?;

    let (start_tl, start_log, start_seg) = parse_wal_filename(&base.start_wal)?;
    let (stop_tl, stop_log, stop_seg) = parse_wal_filename(&base.stop_wal)?;
    if start_tl != base.timeline_id || stop_tl != base.timeline_id {
        return Err(PgError::InvalidWalFilename(base.start_wal.clone()));
    }

    let mut wal_by_coords: HashMap<(u32, u32, u32), &PgWalSegmentInfo> = HashMap::new();
    let mut timeline_wals: Vec<((u32, u32, u32), &PgWalSegmentInfo)> = Vec::new();
    for wal in wal_segments {
        let coords = parse_wal_filename(&wal.file_name)?;
        if coords.0 == base.timeline_id {
            wal_by_coords.insert(coords, wal);
            timeline_wals.push((coords, wal));
        }
    }
    timeline_wals.sort_by_key(|(coords, _)| *coords);

    let mut chosen = Vec::new();
    let mut cur = (start_tl, start_log, start_seg);
    let mut covered_until = base.finished_at_utc;
    let mut any_commit_ts = false;

    // 1) Require every WAL segment from start_wal through stop_wal (mandatory for consistent basebackup recovery).
    let mut reached_stop = false;
    for _ in 0..=wal_segments.len() {
        let Some(seg) = wal_by_coords.get(&cur) else {
            let next_avail = timeline_wals
                .iter()
                .find(|(c, _)| cur.cmp(c).is_lt())
                .map_or_else(|| "<none>".to_string(), |(_, w)| w.file_name.clone());
            return Err(PgError::WalGapDetected {
                timeline: base.timeline_id,
                expected: format_wal_filename(cur.0, cur.1, cur.2),
                next_available: next_avail,
            });
        };
        chosen.push((*seg).clone());
        if let Some(commit_ts) = seg.last_commit_utc {
            covered_until = covered_until.max(commit_ts);
            any_commit_ts = true;
        }
        if cur == (stop_tl, stop_log, stop_seg) {
            reached_stop = true;
            break;
        }
        cur = next_wal_coords(cur.0, cur.1, cur.2);
    }
    if !reached_stop {
        return Err(PgError::WalGapDetected {
            timeline: base.timeline_id,
            expected: format_wal_filename(cur.0, cur.1, cur.2),
            next_available: "<none>".to_string(),
        });
    }

    // 2) Walk contiguous WAL segments beyond stop_wal up to limit (or latest contiguous WAL).
    let mut next_cur = next_wal_coords(cur.0, cur.1, cur.2);
    for _ in 0..=wal_segments.len() {
        if covered_until >= limit {
            break;
        }
        if let Some(seg) = wal_by_coords.get(&next_cur) {
            chosen.push((*seg).clone());
            if let Some(commit_ts) = seg.last_commit_utc {
                covered_until = covered_until.max(commit_ts);
                any_commit_ts = true;
            }
            next_cur = next_wal_coords(next_cur.0, next_cur.1, next_cur.2);
        } else {
            if let Some((_, detached)) = timeline_wals.iter().find(|(c, _)| next_cur.cmp(c).is_lt())
            {
                return Err(PgError::WalGapDetected {
                    timeline: base.timeline_id,
                    expected: format_wal_filename(next_cur.0, next_cur.1, next_cur.2),
                    next_available: detached.file_name.clone(),
                });
            }
            break;
        }
    }

    if let Some(requested) = target_utc
        && covered_until < requested
    {
        return Err(PgError::TargetTimeNotCovered {
            covered_until: covered_until.to_rfc3339(),
            requested: requested.to_rfc3339(),
        });
    }

    Ok(PgRestorePlan {
        base_backup: base.clone(),
        wal_segments: chosen,
        covered_until_utc: covered_until,
        target_utc,
        commit_coverage_verified: any_commit_ts || target_utc == Some(base.finished_at_utc),
    })
}
