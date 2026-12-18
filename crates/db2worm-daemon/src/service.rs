use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::Utc;

pub const WINDOWS_SERVICE_NAME: &str = "DB2WORM";
/// Rotate `db2worm-service.log` once it reaches 5 MiB, keeping one `.log.old` archive (#102).
pub const MAX_SERVICE_LOG_BYTES: u64 = 5 * 1024 * 1024;

static SERVICE_LOG_STATE: Mutex<Option<(PathBuf, std::fs::File)>> = Mutex::new(None);

/// Maps daemon startup/runtime error messages to meaningful Win32 exit codes so Windows SCM
/// and Event Viewer show the real failure class instead of misleading `ServiceSpecific(1)`
/// ("Incorrect function" / "Unzulässige Funktion").
#[must_use]
pub fn classify_service_error_win32(err_msg: &str) -> u32 {
    let lower = err_msg.to_ascii_lowercase();
    if lower.contains("not found") && lower.contains("configuration file") {
        // ERROR_FILE_NOT_FOUND
        2
    } else if lower.contains("10048")
        || lower.contains("address already in use")
        || lower.contains("addrinuse")
        || lower.contains("only one usage of each socket address")
    {
        // WSAEADDRINUSE
        10_048
    } else if lower.contains("db2worm_admin_token")
        || lower.contains("access is denied")
        || lower.contains("permission denied")
        || lower.contains("refusing to bind")
    {
        // ERROR_ACCESS_DENIED (must precede generic `failed to bind web ui`, #125)
        5
    } else if lower.contains("failed to bind web ui") {
        // WSAEADDRINUSE fallback for generic bind failure
        10_048
    } else if lower.contains("invalid toml")
        || lower.contains("configuration validation failed")
        || lower.contains("toml parse error")
    {
        // ERROR_INVALID_DATA
        13
    } else {
        // ERROR_EXCEPTION_IN_SERVICE
        1_064
    }
}

/// Resolves the persistent Windows Service diagnostic log file (`<config_dir>/db2worm-service.log`).
#[must_use]
pub fn service_log_path_for_config(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(
            || std::env::temp_dir().join("db2worm-service.log"),
            |dir| dir.join("db2worm-service.log"),
        )
}

/// Rotates `log_path` to `<log_path>.old` when its byte length reaches `max_bytes` (#102, #125).
pub fn rotate_service_log_if_needed(log_path: &Path, max_bytes: u64) {
    let mut guard = SERVICE_LOG_STATE.lock().unwrap_or_else(|p| p.into_inner());
    rotate_service_log_locked(&mut guard, log_path, max_bytes);
}

fn rotate_service_log_locked(
    state: &mut Option<(PathBuf, std::fs::File)>,
    log_path: &Path,
    max_bytes: u64,
) {
    if max_bytes == 0 {
        return;
    }
    let Ok(meta) = std::fs::metadata(log_path) else {
        return;
    };
    if meta.len() < max_bytes {
        return;
    }
    // Release any open cached handle to `log_path` before renaming on Windows (#125).
    if state.as_ref().is_some_and(|(p, _)| p == log_path) {
        *state = None;
    }
    let mut old_name = log_path.as_os_str().to_os_string();
    old_name.push(".old");
    let old_path = PathBuf::from(old_name);
    let _ = db2worm_core::atomic_replace_file(log_path, &old_path);
}

fn write_service_log_bytes(config_path: &Path, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let mut state = SERVICE_LOG_STATE.lock().unwrap_or_else(|p| p.into_inner());
    let primary = service_log_path_for_config(config_path);
    rotate_service_log_locked(&mut state, &primary, MAX_SERVICE_LOG_BYTES);

    // Reuse cached file handle when it points to the active primary log and still exists on disk.
    let need_reopen = match state.as_ref() {
        Some((cached_path, _)) => cached_path != &primary || !primary.exists(),
        None => true,
    };
    if need_reopen {
        *state = None;
        if let Some(parent) = primary.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&primary)
        {
            *state = Some((primary, f));
        } else {
            let fallback = std::env::temp_dir().join("db2worm-service.log");
            rotate_service_log_locked(&mut state, &fallback, MAX_SERVICE_LOG_BYTES);
            if let Ok(f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&fallback)
            {
                *state = Some((fallback, f));
            }
        }
    }
    if let Some((_, ref mut f)) = *state {
        let _ = f.write_all(bytes);
    }
}

/// Appends a timestamped diagnostic line to `<config_dir>/db2worm-service.log` (rotating at 5 MiB, #102).
pub fn append_service_log(config_path: &Path, level: &str, message: &str) {
    let ts = Utc::now().to_rfc3339();
    let line = format!("{ts} [{level}] {message}\n");
    write_service_log_bytes(config_path, line.as_bytes());
}

/// `tracing_subscriber` writer that routes runtime logs into the rotating Windows Service log file
/// when running headless under SCM (where stdout/stderr are discarded, #102).
#[derive(Debug, Clone)]
pub struct ServiceLogMakeWriter {
    config_path: PathBuf,
}

impl ServiceLogMakeWriter {
    #[must_use]
    pub const fn new(config_path: PathBuf) -> Self {
        Self { config_path }
    }
}

pub struct ServiceLogGuard {
    config_path: PathBuf,
}

impl Write for ServiceLogGuard {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        write_service_log_bytes(&self.config_path, buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut state = SERVICE_LOG_STATE.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((_, ref mut f)) = *state {
            let _ = f.flush();
        }
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ServiceLogMakeWriter {
    type Writer = ServiceLogGuard;

    fn make_writer(&'a self) -> Self::Writer {
        ServiceLogGuard {
            config_path: self.config_path.clone(),
        }
    }
}

fn quote_systemd_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace(['\r', '\n'], "");
    if raw
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '$'))
    {
        let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        raw
    }
}

/// Generates a hardened Linux `systemd` service unit file for `db2wormd` (#23, #62, #125).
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
        bin = quote_systemd_path(binary_path),
        cfg = quote_systemd_path(config_path),
        data = quote_systemd_path(data_dir),
        cfg_dir = quote_systemd_path(cfg_dir),
    )
}

/// Returns clean copy/paste commands to install `db2wormd` as a Windows Service (`sc.exe` in elevated cmd.exe).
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

    use super::{WINDOWS_SERVICE_NAME, append_service_log, classify_service_error_win32};

    static SERVICE_CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

    /// Registers `db2wormd` with the Windows Service Control Manager (SCM) without any `unsafe` code.
    pub fn start_windows_service(config_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
        let _ = SERVICE_CONFIG_PATH.set(config_path.clone());
        let panic_cfg = config_path.clone();
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            append_service_log(
                &panic_cfg,
                "PANIC",
                &format!("Unhandled panic in Windows service: {info}"),
            );
            prev_hook(info);
        }));
        if let Err(err) = service_dispatcher::start(WINDOWS_SERVICE_NAME, service_main_entry) {
            append_service_log(
                &config_path,
                "ERROR",
                &format!("Windows SCM service_dispatcher::start failed: {err}"),
            );
            return Err(Box::new(err));
        }
        Ok(())
    }

    extern "system" fn service_main_entry(_argc: u32, _argv: *mut *mut u16) {
        if let Err(err) = run_service_body() {
            error!("Windows service exited with error: {err}");
        }
    }

    fn run_service_body() -> Result<(), Box<dyn std::error::Error>> {
        let cfg_path = SERVICE_CONFIG_PATH
            .get()
            .cloned()
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\DB2WORM\db2worm.toml"));
        let op_id = OperationId::new();
        append_service_log(
            &cfg_path,
            "INFO",
            &format!(
                "Starting Windows service '{}' (op={op_id}, config={})",
                WINDOWS_SERVICE_NAME,
                cfg_path.display()
            ),
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let stop_cfg_path = cfg_path.clone();
        let stop_status_handle: std::sync::Arc<
            std::sync::Mutex<Option<service_control_handler::ServiceStatusHandle>>,
        > = std::sync::Arc::new(std::sync::Mutex::new(None));
        let stopped_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_handle_cb = std::sync::Arc::clone(&stop_status_handle);
        let stopped_cb = std::sync::Arc::clone(&stopped_flag);
        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    append_service_log(
                        &stop_cfg_path,
                        "INFO",
                        "SCM stop/shutdown signal received; reporting StopPending (35s drain hint)",
                    );
                    // Report StopPending immediately & pulse periodic checkpoints until Stopped (#102, #125).
                    if let Ok(guard) = stop_handle_cb.lock()
                        && let Some(handle) = *guard
                    {
                        let _ = handle.set_service_status(ServiceStatus {
                            service_type: ServiceType::OWN_PROCESS,
                            current_state: ServiceState::StopPending,
                            controls_accepted: ServiceControlAccept::empty(),
                            exit_code: ServiceExitCode::Win32(0),
                            checkpoint: 1,
                            wait_hint: Duration::from_secs(35),
                            process_id: None,
                        });
                        let hb_stopped = std::sync::Arc::clone(&stopped_cb);
                        let _ = std::thread::Builder::new()
                            .name("scm-stop-checkpoint".to_string())
                            .spawn(move || {
                                let mut checkpoint = 2u32;
                                while !hb_stopped.load(std::sync::atomic::Ordering::SeqCst)
                                    && checkpoint <= 10
                                {
                                    std::thread::sleep(Duration::from_secs(5));
                                    if hb_stopped.load(std::sync::atomic::Ordering::SeqCst) {
                                        break;
                                    }
                                    let _ = handle.set_service_status(ServiceStatus {
                                        service_type: ServiceType::OWN_PROCESS,
                                        current_state: ServiceState::StopPending,
                                        controls_accepted: ServiceControlAccept::empty(),
                                        exit_code: ServiceExitCode::Win32(0),
                                        checkpoint,
                                        wait_hint: Duration::from_secs(15),
                                        process_id: None,
                                    });
                                    checkpoint += 1;
                                }
                            });
                    }
                    let _ = shutdown_tx.send(true);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let status_handle = service_control_handler::register(WINDOWS_SERVICE_NAME, event_handler)?;
        if let Ok(mut guard) = stop_status_handle.lock() {
            *guard = Some(status_handle);
        }

        // Report StartPending while loading config, opening SQLite, and binding Web UI port.
        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StartPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: Duration::from_secs(15),
            process_id: None,
        })?;

        let run_result: Result<(), Box<dyn std::error::Error>> =
            match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => {
                    let ready_handle = status_handle;
                    let ready_cfg = cfg_path.clone();
                    let on_ready = Box::new(move || {
                        let _ = ready_handle.set_service_status(ServiceStatus {
                            service_type: ServiceType::OWN_PROCESS,
                            current_state: ServiceState::Running,
                            controls_accepted: ServiceControlAccept::STOP
                                | ServiceControlAccept::SHUTDOWN,
                            exit_code: ServiceExitCode::Win32(0),
                            checkpoint: 0,
                            wait_hint: Duration::default(),
                            process_id: None,
                        });
                        append_service_log(
                            &ready_cfg,
                            "INFO",
                            &format!("Windows service entered Running state (op={op_id})"),
                        );
                    });
                    let res = runtime.block_on(crate::run_daemon_server_with_ready(
                        cfg_path.clone(),
                        op_id,
                        shutdown_rx,
                        Some(on_ready),
                    ));
                    // Never block indefinitely in Runtime::drop on stuck blocking threads before
                    // reporting ServiceState::Stopped to Windows SCM (#125).
                    runtime.shutdown_timeout(Duration::from_secs(5));
                    res
                }
                Err(err) => Err(Box::new(err)),
            };

        stopped_flag.store(true, std::sync::atomic::Ordering::SeqCst);

        let exit_code = match &run_result {
            Ok(()) => {
                append_service_log(
                    &cfg_path,
                    "INFO",
                    &format!("Windows service stopped cleanly (op={op_id})"),
                );
                ServiceExitCode::Win32(0)
            }
            Err(err) => {
                let err_str = err.to_string();
                let win32 = classify_service_error_win32(&err_str);
                append_service_log(
                    &cfg_path,
                    "ERROR",
                    &format!(
                        "Windows service startup/runtime failed (op={op_id}, win32={win32}): {err_str}"
                    ),
                );
                ServiceExitCode::Win32(win32)
            }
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn classify_service_error_maps_known_classes_and_never_returns_invalid_function() {
        let cases = [
            (
                "Configuration file 'C:\\ProgramData\\DB2WORM\\db2worm.toml' not found.",
                2,
            ),
            (
                "Failed to bind Web UI on '127.0.0.1:8742': Only one usage of each socket address (os error 10048)",
                10_048,
            ),
            (
                "Refusing to bind Web UI on non-loopback address '0.0.0.0:8742' without DB2WORM_ADMIN_TOKEN set.",
                5,
            ),
            (
                "Failed to bind Web UI on '127.0.0.1:80': Permission denied (os error 13)",
                5,
            ),
            ("Access is denied while opening catalog.db", 5),
            (
                "Invalid TOML configuration: unknown field `webhook_url`",
                13,
            ),
            (
                "Configuration validation failed: bind_addr must not be empty",
                13,
            ),
            ("Unexpected SQLite I/O failure", 1_064),
        ];

        for (msg, expected) in cases {
            let code = classify_service_error_win32(msg);
            assert_eq!(code, expected, "unexpected win32 code for: {msg}");
            assert_ne!(
                code, 1,
                "must never map to Win32 ERROR_INVALID_FUNCTION (1) for: {msg}"
            );
        }
    }

    #[test]
    fn service_log_path_and_append_write_to_config_directory() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let log_path = service_log_path_for_config(&cfg_path);
        assert_eq!(log_path, dir.path().join("db2worm-service.log"));

        append_service_log(&cfg_path, "INFO", "Starting service check");
        append_service_log(&cfg_path, "ERROR", "Simulated port 8742 bind failure");

        let body = std::fs::read_to_string(&log_path).unwrap();
        assert!(body.contains("[INFO] Starting service check"));
        assert!(body.contains("[ERROR] Simulated port 8742 bind failure"));

        // Bare filename without parent falls back to system temp dir.
        let bare_log = service_log_path_for_config(Path::new("db2worm.toml"));
        assert_eq!(bare_log, std::env::temp_dir().join("db2worm-service.log"));

        // Log rotation moves oversized log to .old and opens fresh active file (#102).
        rotate_service_log_if_needed(&log_path, 16);
        let old_path = dir.path().join("db2worm-service.log.old");
        assert!(old_path.is_file());
        assert!(!log_path.exists());

        // ServiceLogMakeWriter writes tracing lines cleanly into the active log file (#102).
        let mw = ServiceLogMakeWriter::new(cfg_path);
        {
            use tracing_subscriber::fmt::MakeWriter;
            let mut w = mw.make_writer();
            w.write_all(b"traced-service-line\n").unwrap();
            w.flush().unwrap();
        }
        assert!(
            std::fs::read_to_string(&log_path)
                .unwrap()
                .contains("traced-service-line")
        );

        let spaced_unit = render_systemd_unit(
            Path::new("/opt/my tools/db2wormd"),
            Path::new("/etc/my db2worm/db2worm.toml"),
            Path::new("/var/lib/my backups"),
        );
        assert!(spaced_unit.contains("WorkingDirectory=\"/var/lib/my backups\""));
        assert!(spaced_unit.contains(
            "ExecStart=\"/opt/my tools/db2wormd\" serve --config \"/etc/my db2worm/db2worm.toml\""
        ));
        assert!(spaced_unit.contains("ReadWritePaths=\"/var/lib/my backups\" \"/etc/my db2worm\""));
    }

    #[tokio::test]
    async fn run_daemon_server_with_ready_anchors_relative_data_dir_and_fires_ready_only_on_bind() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let missing_cfg = dir.path().join("does-not-exist.toml");
        let ready_called = Arc::new(AtomicBool::new(false));
        let ready_flag = Arc::clone(&ready_called);
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let missing_err = crate::run_daemon_server_with_ready(
            missing_cfg,
            db2worm_core::OperationId::new(),
            rx,
            Some(Box::new(move || {
                ready_flag.store(true, Ordering::SeqCst);
            })),
        )
        .await
        .unwrap_err();
        assert!(!ready_called.load(Ordering::SeqCst));
        assert_eq!(classify_service_error_win32(&missing_err.to_string()), 2);

        // Relative data_dir must anchor to config directory, not process CWD, and trigger on_ready after bind.
        let cfg_path = dir.path().join("db2worm.toml");
        let cfg = crate::DaemonConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            data_dir: PathBuf::from("./rel-service-state"),
            ..Default::default()
        };
        cfg.save(&cfg_path).unwrap();

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let bound = Arc::new(AtomicBool::new(false));
        let bound_flag = Arc::clone(&bound);
        let stop_on_ready = shutdown_tx.clone();
        let res = crate::run_daemon_server_with_ready(
            cfg_path,
            db2worm_core::OperationId::new(),
            shutdown_rx,
            Some(Box::new(move || {
                bound_flag.store(true, Ordering::SeqCst);
                let _ = stop_on_ready.send(true);
            })),
        )
        .await;
        assert!(res.is_ok(), "server should stop cleanly: {res:?}");
        assert!(bound.load(Ordering::SeqCst));
        assert!(
            dir.path()
                .join("rel-service-state")
                .join("catalog.db")
                .is_file(),
            "relative data_dir must resolve under config parent directory"
        );
    }
}
