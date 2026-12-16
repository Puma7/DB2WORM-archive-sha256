use std::fmt;

use serde::{Deserialize, Serialize};
use ulid::Ulid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Supported database engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseEngine {
    MsSql,
    PostgreSql,
}

/// Backup tier in the recovery chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum BackupKind {
    Full,
    Diff,
    Log,
}

impl BackupKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "FULL",
            Self::Diff => "DIFF",
            Self::Log => "LOG",
        }
    }

    #[must_use]
    pub const fn native_mssql_extension(self) -> &'static str {
        match self {
            Self::Full | Self::Diff => "bak",
            Self::Log => "trn",
        }
    }
}

/// Transparent 4-level WORM protection classification (see Masterplan).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WormProtectionLevel {
    /// Lock status of the specific backup artifact was actively confirmed (e.g. via watcher / S3 HeadObject).
    Verified,
    /// WORM folder is active and passed the write+auto-lock+delete-denied probe, but per-file lock not yet API-confirmed.
    Configured,
    /// Protected via NAS snapshots only (e.g. UniFi UNAS / TrueNAS) without file-level WORM lock.
    SnapshotProtected,
    /// Standard mutable storage without verified immutability.
    Standard,
}

impl WormProtectionLevel {
    #[must_use]
    pub const fn label(self, locale: crate::i18n::Locale) -> &'static str {
        let key = match self {
            Self::Verified => crate::i18n::MessageKey::WormLevelVerified,
            Self::Configured => crate::i18n::MessageKey::WormLevelConfigured,
            Self::SnapshotProtected => crate::i18n::MessageKey::WormLevelSnapshotProtected,
            Self::Standard => crate::i18n::MessageKey::WormLevelStandard,
        };
        crate::i18n::translate(locale, key)
    }
}

impl fmt::Display for WormProtectionLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label(crate::i18n::Locale::En))
    }
}

/// Network transport policy chosen by the administrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProfile {
    /// Enforce Tailscale/Headscale tailnet IP (`100.64.0.0/10`), peer reachability, Unattended Mode, and Key-Expiry checks.
    TailscaleStrict,
    /// Air-gapped / local LAN without internet or Tailscale dependency (requires SMB3 encryption/signing).
    OfflineLan,
}

/// Lexicographically sortable, collision-free backup identifier (`ULID`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BackupId(Ulid);

impl BackupId {
    #[must_use]
    pub fn new() -> Self {
        Self(Ulid::new())
    }

    #[must_use]
    pub fn as_ulid(self) -> Ulid {
        self.0
    }
}

impl Default for BackupId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for BackupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Memory-zeroized secret wrapper that never leaks its value in `Debug` output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}
