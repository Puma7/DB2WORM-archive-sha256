use std::path::{Path, PathBuf};
use std::process::Stdio;

use db2worm_core::SecretString;
use tokio::process::Command;
use tracing::info;

use crate::error::PgError;

pub const DEFAULT_POSTGRES_PORT: u16 = 5432;

#[derive(Debug, Clone)]
pub struct PgConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<SecretString>,
    pub ssl_mode: String,
    pub pg_bin_dir: Option<PathBuf>,
}

impl PgConfig {
    #[must_use]
    pub fn new(
        host: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        password: Option<SecretString>,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            username: username.into(),
            password,
            ssl_mode: "prefer".to_string(),
            pg_bin_dir: None,
        }
    }

    pub fn validate(&self) -> Result<(), PgError> {
        if self.host.trim().is_empty() || self.username.trim().is_empty() {
            return Err(PgError::InvalidConfig(
                "host and username must not be empty".to_string(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn resolve_tool(&self, tool: &str) -> PathBuf {
        let exe = if cfg!(windows) && !tool.ends_with(".exe") {
            format!("{tool}.exe")
        } else {
            tool.to_string()
        };
        if let Some(dir) = &self.pg_bin_dir {
            return dir.join(exe);
        }
        PathBuf::from(exe)
    }
}

/// Builds `pg_dump` arguments using Custom format (`-Fc`) with `-Z 0` (uncompressed, letting 7-Zip handle single-pass compression + AES-256).
#[must_use]
pub fn build_pg_dump_args(cfg: &PgConfig, database: &str, output_file: &Path) -> Vec<String> {
    vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--format=custom".to_string(),
        "--compress=0".to_string(),
        "--file".to_string(),
        output_file.to_string_lossy().into_owned(),
        database.to_string(),
    ]
}

/// Builds `pg_dumpall --globals-only` arguments (roles, tablespaces, grants).
#[must_use]
pub fn build_pg_dumpall_globals_args(cfg: &PgConfig, output_file: &Path) -> Vec<String> {
    vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--globals-only".to_string(),
        "--file".to_string(),
        output_file.to_string_lossy().into_owned(),
    ]
}

/// Builds `pg_restore --list` verification arguments to confirm a Custom-format dump is readable.
#[must_use]
pub fn build_pg_restore_verify_args(dump_file: &Path) -> Vec<String> {
    vec![
        "--list".to_string(),
        dump_file.to_string_lossy().into_owned(),
    ]
}

/// Builds `pg_basebackup` arguments with SHA-256 manifest enabled (`--manifest-checksums=SHA256`).
#[must_use]
pub fn build_pg_basebackup_args(cfg: &PgConfig, output_dir: &Path) -> Vec<String> {
    vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--pgdata".to_string(),
        output_dir.to_string_lossy().into_owned(),
        "--format=plain".to_string(),
        "--wal-method=stream".to_string(),
        "--checkpoint=fast".to_string(),
        "--manifest-checksums=SHA256".to_string(),
    ]
}

/// Runs `pg_dump -Fc -Z 0` and immediately verifies the archive via `pg_restore --list`.
pub async fn dump_database_and_verify(
    cfg: &PgConfig,
    database: &str,
    output_file: &Path,
) -> Result<(), PgError> {
    cfg.validate()?;
    let dump_args = build_pg_dump_args(cfg, database, output_file);
    run_pg_command(cfg, "pg_dump", &dump_args).await?;

    let verify_args = build_pg_restore_verify_args(output_file);
    run_pg_command(cfg, "pg_restore", &verify_args).await?;

    info!(database, output = %output_file.display(), "PostgreSQL dump created and verified");
    Ok(())
}

/// Runs `pg_dumpall --globals-only` to preserve cluster roles and tablespaces.
pub async fn dump_globals(cfg: &PgConfig, output_file: &Path) -> Result<(), PgError> {
    cfg.validate()?;
    let args = build_pg_dumpall_globals_args(cfg, output_file);
    run_pg_command(cfg, "pg_dumpall", &args).await?;
    info!(output = %output_file.display(), "PostgreSQL cluster globals exported");
    Ok(())
}

/// Runs `pg_basebackup` with SHA-256 manifest and immediately verifies via `pg_verifybackup`.
pub async fn run_basebackup_and_verify(cfg: &PgConfig, output_dir: &Path) -> Result<(), PgError> {
    cfg.validate()?;
    let args = build_pg_basebackup_args(cfg, output_dir);
    run_pg_command(cfg, "pg_basebackup", &args).await?;
    run_pg_command(
        cfg,
        "pg_verifybackup",
        &[output_dir.to_string_lossy().into_owned()],
    )
    .await?;
    info!(output = %output_dir.display(), "PostgreSQL base backup created and verified");
    Ok(())
}

async fn run_pg_command(cfg: &PgConfig, tool: &str, args: &[String]) -> Result<(), PgError> {
    let bin = cfg.resolve_tool(tool);
    let mut cmd = Command::new(&bin);
    cmd.args(args)
        .env("PGSSLMODE", &cfg.ssl_mode)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Pass password ONLY via process environment (never on CLI arguments).
    if let Some(secret) = &cfg.password
        && !secret.is_empty()
    {
        cmd.env("PGPASSWORD", secret.expose());
    }

    let output = cmd.output().await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            PgError::ToolNotFound(bin.display().to_string())
        } else {
            PgError::Io(err)
        }
    })?;

    if !output.status.success() {
        return Err(PgError::CommandFailed {
            tool: tool.to_string(),
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(())
}
