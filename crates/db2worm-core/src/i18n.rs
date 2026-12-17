use serde::{Deserialize, Serialize};

/// Supported UI and CLI locales. English (`En`) is primary; German (`De`) is secondary/fallback.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Locale {
    #[default]
    En,
    De,
}

impl Locale {
    /// Parses a BCP-47 / short language tag (`en`, `en-US`, `de`, `de-DE`), defaulting to English.
    #[must_use]
    pub fn parse_or_default(tag: &str) -> Self {
        let lower = tag.trim().to_ascii_lowercase();
        if lower == "de" || lower.starts_with("de-") || lower.starts_with("de_") {
            Self::De
        } else {
            Self::En
        }
    }

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::De => "de",
        }
    }
}

/// Exhaustive compile-time message keys ensuring parity between English (`en`) and German (`de`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageKey {
    WormLevelVerified,
    WormLevelConfigured,
    WormLevelSnapshotProtected,
    WormLevelStandard,
    SelfTestPassed,
    NextStepCheckLogs,
    NextStepCheckTailscale,
    NextStepCheckWormConfig,
    NextStepCheckMssqlAuth,
}

/// Translates a `MessageKey` into the requested locale (English primary, German secondary).
#[must_use]
pub const fn translate(locale: Locale, key: MessageKey) -> &'static str {
    match (locale, key) {
        (Locale::En, MessageKey::WormLevelVerified) => "VERIFIED (Immutability confirmed)",
        (Locale::De, MessageKey::WormLevelVerified) => "VERIFIZIERT (Unveränderlichkeit bestätigt)",

        (Locale::En, MessageKey::WormLevelConfigured) => {
            "CONFIGURED (WORM folder active / probe passed)"
        }
        (Locale::De, MessageKey::WormLevelConfigured) => {
            "KONFIGURIERT (WORM-Ordner aktiv / Probe bestanden)"
        }

        (Locale::En, MessageKey::WormLevelSnapshotProtected) => {
            "SNAPSHOT_PROTECTED (Snapshots only, no file-level WORM)"
        }
        (Locale::De, MessageKey::WormLevelSnapshotProtected) => {
            "SNAPSHOT_GESCHÜTZT (Nur Snapshots, kein Datei-WORM)"
        }

        (Locale::En, MessageKey::WormLevelStandard) => "STANDARD (No confirmed immutability)",
        (Locale::De, MessageKey::WormLevelStandard) => {
            "STANDARD (Keine bestätigte Unveränderlichkeit)"
        }

        (Locale::En, MessageKey::SelfTestPassed) => "ALL DB2WORM Phase-0 self-test checks PASSED.",
        (Locale::De, MessageKey::SelfTestPassed) => {
            "ALLE DB2WORM Phase-0 Selbsttest-Prüfungen BESTANDEN."
        }

        (Locale::En, MessageKey::NextStepCheckLogs) => {
            "Inspect structured logs with the operation_id and verify prerequisites."
        }
        (Locale::De, MessageKey::NextStepCheckLogs) => {
            "Strukturierte Logs anhand der operation_id prüfen und Voraussetzungen kontrollieren."
        }

        (Locale::En, MessageKey::NextStepCheckTailscale) => {
            "Verify Tailscale is running (`tailscale status`), Unattended Mode is enabled, and the target peer is online."
        }
        (Locale::De, MessageKey::NextStepCheckTailscale) => {
            "Prüfe Tailscale (`tailscale status`), aktiviere Unattended Mode und stelle sicher, dass der Ziel-Peer online ist."
        }

        (Locale::En, MessageKey::NextStepCheckWormConfig) => {
            "Verify NAS WORM Auto-Lock grace period (e.g. 10 minutes), share permissions, and folder quota."
        }
        (Locale::De, MessageKey::NextStepCheckWormConfig) => {
            "Prüfe NAS-WORM-Auto-Lock-Frist (z. B. 10 Minuten), Freigaberechte und Ordner-Kontingent."
        }

        (Locale::En, MessageKey::NextStepCheckMssqlAuth) => {
            "Verify SQL Server host/instance, firewall port, TLS setting, and login/service account permissions."
        }
        (Locale::De, MessageKey::NextStepCheckMssqlAuth) => {
            "Prüfe SQL-Server-Host/Instanz, Firewall-Port, TLS-Einstellung sowie Login-/Dienstkonto-Rechte."
        }
    }
}
