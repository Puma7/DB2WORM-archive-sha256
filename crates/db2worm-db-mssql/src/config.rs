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
    /// Trust self-signed SQL Server TLS certificates (common on local LAN / JTL-Wawi servers).
    pub trust_server_certificate: bool,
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
            trust_server_certificate: true,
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
            trust_server_certificate: true,
        }
    }
}
