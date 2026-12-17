use std::path::PathBuf;

use db2worm_core::SecretString;

pub const DEFAULT_MSSQL_PORT: u16 = 1433;

#[derive(Debug, Clone)]
pub enum MsSqlAuth {
    SqlLogin {
        username: String,
        password: SecretString,
    },
    /// Uses the current Windows user / service account via SSPI (Trusted Connection).
    WindowsIntegrated,
    /// Uses explicit Windows credentials via SSPI.
    WindowsCredentials {
        username: String,
        password: SecretString,
    },
}

#[derive(Debug, Clone)]
pub struct MsSqlConfig {
    pub host: String,
    pub port: Option<u16>,
    /// Optional SQL Server named instance (e.g. `WAWI` for `MSSQL$WAWI`).
    pub instance_name: Option<String>,
    pub auth: MsSqlAuth,
    /// Trust self-signed SQL Server TLS certificates. Defaults to `false` (verify cert/CA, #48).
    pub trust_server_certificate: bool,
    /// Optional path to a custom CA certificate (PEM/DER) for SQL Server TLS verification (#48).
    pub ca_cert_path: Option<PathBuf>,
    /// Optional expected server hostname in the SQL Server TLS certificate (#48).
    pub hostname_in_certificate: Option<String>,
}

impl MsSqlConfig {
    #[must_use]
    pub fn with_sql_login(
        host: impl Into<String>,
        port: Option<u16>,
        instance_name: Option<String>,
        username: impl Into<String>,
        password: SecretString,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            instance_name,
            auth: MsSqlAuth::SqlLogin {
                username: username.into(),
                password,
            },
            trust_server_certificate: false,
            ca_cert_path: None,
            hostname_in_certificate: None,
        }
    }

    #[must_use]
    pub fn with_windows_integrated(
        host: impl Into<String>,
        port: Option<u16>,
        instance_name: Option<String>,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            instance_name,
            auth: MsSqlAuth::WindowsIntegrated,
            trust_server_certificate: false,
            ca_cert_path: None,
            hostname_in_certificate: None,
        }
    }

    #[must_use]
    pub fn with_trust_server_certificate(mut self, trust: bool) -> Self {
        self.trust_server_certificate = trust;
        self
    }

    #[must_use]
    pub fn with_ca_cert_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.ca_cert_path = Some(path.into());
        self
    }
}
