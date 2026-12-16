use db2worm_core::{Locale, WormProtectionLevel};
use serde::{Deserialize, Serialize};

/// Supported NAS and storage hardware profiles with honest WORM classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NasVendorProfile {
    /// Synology DSM WriteOnce (Compliance/Enterprise mode) + optional `db2worm-watch` container.
    SynologyWriteOnce,
    /// Ubiquiti UniFi Drive 4.6+ on Enterprise NAS (ENAS) with real WORM share locks.
    UbiquitiUniFiEnas,
    /// Ubiquiti UniFi Drive on standard UNAS (snapshots only; admin can unlock).
    UbiquitiUniFiUnas,
    /// TrueNAS SCALE / CORE with ZFS immutable snapshots.
    TrueNas,
    /// S3-compatible object storage with Compliance/Governance Object Lock.
    S3ObjectLock,
    /// Generic SMB3 share without verified WORM support.
    GenericSmb,
    /// Local disk or offline USB backup drive.
    LocalUsbOffline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileAssessment {
    pub profile: NasVendorProfile,
    pub max_achievable_level: WormProtectionLevel,
    pub supports_file_level_worm: bool,
    pub recommended_autolock_secs: Option<u64>,
    pub guidance: String,
}

impl NasVendorProfile {
    /// Returns honest, vendor-specific WORM capability metadata and setup guidance.
    #[must_use]
    pub fn assess(self, locale: Locale) -> ProfileAssessment {
        match (self, locale) {
            (Self::SynologyWriteOnce, Locale::En) => ProfileAssessment {
                profile: self,
                max_achievable_level: WormProtectionLevel::Verified,
                supports_file_level_worm: true,
                recommended_autolock_secs: Some(600),
                guidance: "Enable WriteOnce (Compliance Mode, 30+ days, Auto-Lock = 10 minutes so atomic .part rename succeeds), set a folder quota, and run db2worm-watch on DSM.".to_string(),
            },
            (Self::SynologyWriteOnce, Locale::De) => ProfileAssessment {
                profile: self,
                max_achievable_level: WormProtectionLevel::Verified,
                supports_file_level_worm: true,
                recommended_autolock_secs: Some(600),
                guidance: "WriteOnce (Compliance-Modus, 30+ Tage, Auto-Lock = 10 Minuten für atomares .part-Rename) aktivieren, Ordnerkontingent setzen und db2worm-watch im DSM ausführen.".to_string(),
            },
            (Self::UbiquitiUniFiEnas, Locale::En) => ProfileAssessment {
                profile: self,
                max_achievable_level: WormProtectionLevel::Configured,
                supports_file_level_worm: true,
                recommended_autolock_secs: Some(600),
                guidance: "Requires UniFi Drive 4.6+ on Enterprise NAS (ENAS) with WORM Compliance Mode and Auto-Lock grace window (>= 10 minutes) plus dedicated SMB user.".to_string(),
            },
            (Self::UbiquitiUniFiEnas, Locale::De) => ProfileAssessment {
                profile: self,
                max_achievable_level: WormProtectionLevel::Configured,
                supports_file_level_worm: true,
                recommended_autolock_secs: Some(600),
                guidance: "Benötigt UniFi Drive 4.6+ auf Enterprise NAS (ENAS) im WORM-Compliance-Modus mit Auto-Lock-Frist (>= 10 Minuten) und dediziertem SMB-Benutzer.".to_string(),
            },
            (Self::UbiquitiUniFiUnas, Locale::En) => ProfileAssessment {
                profile: self,
                max_achievable_level: WormProtectionLevel::SnapshotProtected,
                supports_file_level_worm: false,
                recommended_autolock_secs: None,
                guidance: "WARNING: Standard UniFi UNAS has no true file-level WORM; an administrator can lift snapshot locks. Treated honestly as SnapshotProtected only.".to_string(),
            },
            (Self::UbiquitiUniFiUnas, Locale::De) => ProfileAssessment {
                profile: self,
                max_achievable_level: WormProtectionLevel::SnapshotProtected,
                supports_file_level_worm: false,
                recommended_autolock_secs: None,
                guidance: "WARNUNG: Das kleinere UniFi UNAS bietet kein echtes Datei-WORM; ein Administrator kann Snapshot-Sperren wieder aufheben. Ehrlich nur als Snapshot-geschützt eingestuft.".to_string(),
            },
            (Self::TrueNas, Locale::En) => ProfileAssessment {
                profile: self,
                max_achievable_level: WormProtectionLevel::SnapshotProtected,
                supports_file_level_worm: false,
                recommended_autolock_secs: None,
                guidance: "Use isolated ZFS periodic snapshots with administrative holds on the TrueNAS dataset; SMB credentials must not have TrueNAS admin access.".to_string(),
            },
            (Self::TrueNas, Locale::De) => ProfileAssessment {
                profile: self,
                max_achievable_level: WormProtectionLevel::SnapshotProtected,
                supports_file_level_worm: false,
                recommended_autolock_secs: None,
                guidance: "Isolierte periodische ZFS-Snapshots mit Hold auf dem TrueNAS-Dataset nutzen; SMB-Benutzer darf keinen TrueNAS-Admin-Zugriff haben.".to_string(),
            },
            (Self::S3ObjectLock, Locale::En) => ProfileAssessment {
                profile: self,
                max_achievable_level: WormProtectionLevel::Verified,
                supports_file_level_worm: true,
                recommended_autolock_secs: None,
                guidance: "Enable S3 Bucket Versioning + Object Lock in Compliance Mode; DB2WORM verifies per-object lock headers via HeadObject.".to_string(),
            },
            (Self::S3ObjectLock, Locale::De) => ProfileAssessment {
                profile: self,
                max_achievable_level: WormProtectionLevel::Verified,
                supports_file_level_worm: true,
                recommended_autolock_secs: None,
                guidance: "S3-Bucket-Versionierung + Object Lock im Compliance-Modus aktivieren; DB2WORM bestätigt jede Datei einzeln über HeadObject.".to_string(),
            },
            (Self::GenericSmb, Locale::En) => ProfileAssessment {
                profile: self,
                max_achievable_level: WormProtectionLevel::Standard,
                supports_file_level_worm: false,
                recommended_autolock_secs: None,
                guidance: "WARNING: Generic SMB share without confirmed WORM protection. Combine with an immutable offsite target or WORM NAS.".to_string(),
            },
            (Self::GenericSmb, Locale::De) => ProfileAssessment {
                profile: self,
                max_achievable_level: WormProtectionLevel::Standard,
                supports_file_level_worm: false,
                recommended_autolock_secs: None,
                guidance: "WARNUNG: Generische SMB-Freigabe ohne bestätigten WORM-Schutz. Mit WORM-NAS oder S3 Object Lock kombinieren.".to_string(),
            },
            (Self::LocalUsbOffline, Locale::En) => ProfileAssessment {
                profile: self,
                max_achievable_level: WormProtectionLevel::Standard,
                supports_file_level_worm: false,
                recommended_autolock_secs: None,
                guidance: "Disconnect offline USB media after backup completion for true air-gap protection.".to_string(),
            },
            (Self::LocalUsbOffline, Locale::De) => ProfileAssessment {
                profile: self,
                max_achievable_level: WormProtectionLevel::Standard,
                supports_file_level_worm: false,
                recommended_autolock_secs: None,
                guidance: "Offline-USB-Datenträger nach Abschluss der Sicherung physisch trennen (echter Air-Gap).".to_string(),
            },
        }
    }

    /// Caps a detected protection level so weaker hardware is never falsely shown as Verified WORM.
    #[must_use]
    pub fn clamp_level(self, detected: WormProtectionLevel) -> WormProtectionLevel {
        fn rank(level: WormProtectionLevel) -> u8 {
            match level {
                WormProtectionLevel::Standard => 0,
                WormProtectionLevel::SnapshotProtected => 1,
                WormProtectionLevel::Configured => 2,
                WormProtectionLevel::Verified => 3,
            }
        }
        let max = self.assess(Locale::En).max_achievable_level;
        if rank(detected) <= rank(max) {
            detected
        } else {
            max
        }
    }
}
