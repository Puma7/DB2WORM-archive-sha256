use std::path::Path;

pub const WINDOWS_SERVICE_NAME: &str = "DB2WORM";

/// Generates a hardened Linux `systemd` service unit file for `db2wormd` (#23, #62).
/// Places both `data_dir` and the configuration directory inside `ReadWritePaths`, runs as the
/// dedicated non-root `db2worm` account, sets `WorkingDirectory`, loads optional secrets via
/// `EnvironmentFile=-/etc/db2worm/db2worm.env`, and allows graceful drain (`TimeoutStopSec=120`).
#[must_use]
pub fn render_systemd_unit(binary_path: &Path, config_path: &Path, data_dir: &Path) -> String {
    let cfg_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/etc/db2worm"));
    format!(
        r#"[Unit]
Description=DB2WORM Immutable Database Backup Daemon
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
Type=simple
User=db2worm
Group=db2worm
WorkingDirectory={data}
EnvironmentFile=-/etc/db2worm/db2worm.env
ExecStart={bin} serve --config {cfg}
Restart=on-failure
RestartSec=15
TimeoutStopSec=120
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths={data} {cfg_dir}
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
"#,
        bin = binary_path.display(),
        cfg = config_path.display(),
        data = data_dir.display(),
        cfg_dir = cfg_dir.display(),
    )
}

/// Returns clean copy/paste commands to install `db2wormd` as a Windows Service (`sc.exe`).
#[must_use]
pub fn render_windows_service_commands(binary_path: &Path, config_path: &Path) -> String {
    format!(
        "sc.exe create {svc} binPath= \"\\\"{bin}\\\" run-service --config \\\"{cfg}\\\"\" start= delayed-auto DisplayName= \"DB2WORM Backup Service\"\nsc.exe failure {svc} reset= 86400 actions= restart/60000/restart/60000/restart/60000\nsc.exe start {svc}\n",
        svc = WINDOWS_SERVICE_NAME,
        bin = binary_path.display(),
        cfg = config_path.display(),
    )
}

#[cfg(windows)]
mod windows_scm {
    use std::path::PathBuf;
    use std::sync::OnceLock;
    use std::time::Duration;

    use db2worm_core::OperationId;
    use tokio::sync::watch;
    use tracing::error;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_dispatcher;

    use super::WINDOWS_SERVICE_NAME;

    static SERVICE_CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

    /// Registers `db2wormd` with the Windows Service Control Manager (SCM) without any `unsafe` code.
    pub fn start_windows_service(config_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
        let _ = SERVICE_CONFIG_PATH.set(config_path);
        service_dispatcher::start(WINDOWS_SERVICE_NAME, service_main_entry)?;
        Ok(())
    }

    extern "system" fn service_main_entry(_argc: u32, _argv: *mut *mut u16) {
        if let Err(err) = run_service_body() {
            error!("Windows service exited with error: {err}");
        }
    }

    fn run_service_body() -> Result<(), Box<dyn std::error::Error>> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = shutdown_tx.send(true);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let status_handle = service_control_handler::register(WINDOWS_SERVICE_NAME, event_handler)?;

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })?;

        let cfg_path = SERVICE_CONFIG_PATH
            .get()
            .cloned()
            .unwrap_or_else(|| PathBuf::from("db2worm.toml"));

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        let run_result = runtime.block_on(crate::run_daemon_server(
            cfg_path,
            OperationId::new(),
            shutdown_rx,
        ));

        let exit_code = if run_result.is_ok() {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::ServiceSpecific(1)
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        run_result
    }
}

#[cfg(windows)]
pub use windows_scm::start_windows_service;

#[cfg(not(windows))]
pub fn start_windows_service(
    _config_path: std::path::PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    Err("`run-service` is only used by the Windows Service Control Manager. On Linux, run `db2wormd serve --config ...` via systemd.".into())
}
