pub mod chain;
pub mod client;
pub mod config;
pub mod error;

pub use chain::{BackupHeaderInfo, RestorePlan, resolve_restore_chain};
pub use client::{
    DatabaseInfo, ForeignBackupRecord, MsSqlClient, SqlServiceInfo, quote_ident, quote_literal,
};
pub use config::{DEFAULT_MSSQL_PORT, MsSqlAuth, MsSqlConfig};
pub use error::MsSqlError;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn quotes_sql_identifiers_and_literals_safely() {
        assert_eq!(quote_ident("eazybusiness").unwrap(), "[eazybusiness]");
        assert_eq!(quote_ident("bad]name").unwrap(), "[bad]]name]");
        assert!(quote_ident("").is_err());
        assert!(quote_ident("null\0byte").is_err());

        assert_eq!(
            quote_literal(r"C:\SQLBackup\o'clock.bak").unwrap(),
            r"N'C:\SQLBackup\o''clock.bak'"
        );
    }
}
