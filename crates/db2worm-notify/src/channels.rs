use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

use db2worm_core::{OperationId, SecretString};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::dedup::DEFAULT_REMINDER_HOURS;
use crate::error::NotifyError;

const HTTP_TIMEOUT_SECS: u64 = 15;

/// SMTP TLS negotiation mode (`Auto` picks implicit TLS on port 465 and STARTTLS otherwise, #52).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
    #[default]
    Auto,
    StartTls,
    ImplicitTls,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(skip)]
    pub password: Option<SecretString>,
    pub from: String,
    pub to: Vec<String>,
    #[serde(default)]
    pub tls_mode: SmtpTlsMode,
}

fn default_reminder_hours() -> i64 {
    DEFAULT_REMINDER_HOURS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyConfig {
    pub smtp: Option<SmtpConfig>,
    pub webhook_urls: Vec<String>,
    /// Dead-Man's-Switch URL (e.g., Healthchecks.io / Uptime Kuma) pinged ONLY on healthy runs.
    pub dead_man_switch_url: Option<String>,
    #[serde(default = "default_reminder_hours")]
    pub reminder_hours: i64,
    /// Opt-in escape hatch allowing plaintext `http://` or loopback webhook/heartbeat URLs (e.g. local LAN/tests, #52).
    #[serde(default)]
    pub allow_insecure_local_urls: bool,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            smtp: None,
            webhook_urls: Vec::new(),
            dead_man_switch_url: None,
            reminder_hours: DEFAULT_REMINDER_HOURS,
            allow_insecure_local_urls: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NotificationMessage {
    pub operation_id: OperationId,
    pub severity: String,
    pub title: String,
    pub body: String,
}

#[derive(Debug, Default)]
pub struct DispatchReport {
    pub delivered_count: usize,
    pub errors: Vec<NotifyError>,
}

impl DispatchReport {
    #[must_use]
    pub fn all_succeeded(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Strips path, query string, and userinfo from a URL before logging so webhook/ping tokens never leak (#52).
#[must_use]
pub fn redact_url_for_log(raw: &str) -> String {
    match reqwest::Url::parse(raw.trim()) {
        Ok(url) => match (url.host_str(), url.port()) {
            (Some(host), Some(port)) => format!("{}://{host}:{port}", url.scheme()),
            (Some(host), None) => format!("{}://{host}", url.scheme()),
            _ => "<redacted-url>".to_string(),
        },
        Err(_) => "<invalid-url>".to_string(),
    }
}

fn validate_ip_addr(
    ip: IpAddr,
    host_display: &str,
    allow_insecure_local: bool,
) -> Result<(), NotifyError> {
    // Normalize IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254, ::ffff:127.0.0.1) (#92).
    let normalized = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    let is_metadata_or_link_local = match normalized {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80,
    };
    if is_metadata_or_link_local {
        return Err(NotifyError::InvalidUrl(format!(
            "link-local/metadata host '{host_display}' is forbidden"
        )));
    }
    if normalized.is_loopback() && !allow_insecure_local {
        return Err(NotifyError::InvalidUrl(format!(
            "loopback host '{host_display}' blocked unless allow_insecure_local_urls = true"
        )));
    }
    Ok(())
}

/// Validates a webhook or Dead-Man's-Switch URL against SSRF (blocks metadata/link-local always,
/// including IPv4-mapped IPv6 and trailing-dot localhost, and requires HTTPS + non-loopback unless
/// `allow_insecure_local` is explicitly enabled, #52, #92).
pub fn validate_notification_url(
    raw: &str,
    allow_insecure_local: bool,
) -> Result<reqwest::Url, NotifyError> {
    let url = reqwest::Url::parse(raw.trim())
        .map_err(|_| NotifyError::InvalidUrl("unparseable URL".to_string()))?;
    match url.scheme() {
        "https" => {}
        "http" if allow_insecure_local => {}
        other => {
            return Err(NotifyError::InvalidUrl(format!(
                "scheme '{other}' rejected (HTTPS required)"
            )));
        }
    }
    let host = url
        .host_str()
        .ok_or_else(|| NotifyError::InvalidUrl("URL missing host".to_string()))?;
    let host_clean = host.trim_matches(['[', ']']).trim_end_matches('.');
    if host_clean.is_empty() {
        return Err(NotifyError::InvalidUrl("URL missing host".to_string()));
    }

    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        validate_ip_addr(ip, host_clean, allow_insecure_local)?;
    } else {
        let lower = host_clean.to_ascii_lowercase();
        if lower == "metadata.google.internal" || lower == "metadata.goog" {
            return Err(NotifyError::InvalidUrl(format!(
                "link-local/metadata host '{host_clean}' is forbidden"
            )));
        }
        if (lower == "localhost" || lower.ends_with(".localhost")) && !allow_insecure_local {
            return Err(NotifyError::InvalidUrl(
                "localhost blocked unless allow_insecure_local_urls = true".to_string(),
            ));
        }
    }

    Ok(url)
}

/// Resolves DNS for a notification URL and validates every resolved IP against SSRF rules (#92).
async fn validate_resolved_notification_target(
    url: &reqwest::Url,
    allow_insecure_local: bool,
) -> Result<(), NotifyError> {
    let host = url
        .host_str()
        .ok_or_else(|| NotifyError::InvalidUrl("URL missing host".to_string()))?;
    let host_clean = host.trim_matches(['[', ']']).trim_end_matches('.');
    if host_clean.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let port = url.port_or_known_default().unwrap_or(443);
    if let Ok(addrs) = tokio::net::lookup_host((host_clean, port)).await {
        for addr in addrs {
            validate_ip_addr(addr.ip(), host_clean, allow_insecure_local)?;
        }
    }
    Ok(())
}

fn shared_http_client() -> Result<&'static reqwest::Client, NotifyError> {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    if let Some(existing) = CLIENT.get() {
        return Ok(existing);
    }
    let built = reqwest::Client::builder()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    Ok(CLIENT.get_or_init(|| built))
}

pub struct Notifier {
    config: NotifyConfig,
}

impl Notifier {
    pub fn new(config: NotifyConfig) -> Result<Self, NotifyError> {
        // Lazily reuse a single process-wide reqwest::Client only when HTTP webhooks/DMS are called (#105).
        Ok(Self { config })
    }

    #[must_use]
    pub fn has_alert_channels(&self) -> bool {
        !self.config.webhook_urls.is_empty() || self.config.smtp.is_some()
    }

    /// Sends a notification to all configured webhooks and SMTP recipients, returning
    /// both delivery count and every per-channel / per-recipient failure (#34, #52).
    pub async fn dispatch_report(&self, msg: &NotificationMessage) -> DispatchReport {
        let mut report = DispatchReport::default();

        for raw_url in &self.config.webhook_urls {
            let safe_host = redact_url_for_log(raw_url);
            let url =
                match validate_notification_url(raw_url, self.config.allow_insecure_local_urls) {
                    Ok(u) => u,
                    Err(err) => {
                        report.errors.push(err);
                        continue;
                    }
                };
            if let Err(err) =
                validate_resolved_notification_target(&url, self.config.allow_insecure_local_urls)
                    .await
            {
                report.errors.push(err);
                continue;
            }
            let payload = serde_json::json!({
                "text": format!("[{}] {} (operation_id={})\n{}", msg.severity, msg.title, msg.operation_id, msg.body),
                "severity": msg.severity,
                "title": msg.title,
                "body": msg.body,
                "operation_id": msg.operation_id.to_string(),
            });
            let http = match shared_http_client() {
                Ok(c) => c,
                Err(err) => {
                    report.errors.push(err);
                    continue;
                }
            };
            match http.post(url).json(&payload).send().await {
                Ok(resp) if resp.status().is_success() => {
                    report.delivered_count += 1;
                    info!(operation_id = %msg.operation_id, host = %safe_host, "Webhook alert delivered");
                }
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    warn!(operation_id = %msg.operation_id, host = %safe_host, status, "Webhook returned non-2xx status");
                    report.errors.push(NotifyError::HttpStatus {
                        host: safe_host,
                        status,
                    });
                }
                Err(err) => {
                    report.errors.push(NotifyError::HttpTransport {
                        host: safe_host,
                        detail: err.without_url().to_string(),
                    });
                }
            }
        }

        if let Some(smtp) = &self.config.smtp {
            let (sent, smtp_errs) = send_smtp(smtp, msg).await;
            report.delivered_count += sent;
            report.errors.extend(smtp_errs);
        }

        report
    }

    /// Sends a notification to all configured webhooks and SMTP recipients.
    /// Collects errors without stopping remaining channels.
    pub async fn dispatch(&self, msg: &NotificationMessage) -> Vec<NotifyError> {
        self.dispatch_report(msg).await.errors
    }

    /// Pings the configured Dead-Man's-Switch heartbeat URL (`PING_URL`) after a fully healthy run.
    pub async fn ping_dead_man_switch(&self, op_id: OperationId) -> Result<bool, NotifyError> {
        let Some(raw_url) = &self.config.dead_man_switch_url else {
            return Ok(false);
        };
        let safe_host = redact_url_for_log(raw_url);
        let url = validate_notification_url(raw_url, self.config.allow_insecure_local_urls)?;
        validate_resolved_notification_target(&url, self.config.allow_insecure_local_urls).await?;
        let http = shared_http_client()?;
        let resp = http
            .get(url)
            .send()
            .await
            .map_err(|err| NotifyError::HttpTransport {
                host: safe_host.clone(),
                detail: err.without_url().to_string(),
            })?;
        let ok = resp.status().is_success();
        if ok {
            info!(operation_id = %op_id, host = %safe_host, "Dead-Man's-Switch heartbeat sent");
        } else {
            warn!(operation_id = %op_id, host = %safe_host, status = %resp.status(), "Dead-Man's-Switch returned non-2xx");
        }
        Ok(ok)
    }
}

pub fn resolve_smtp_tls_mode(mode: SmtpTlsMode, port: u16) -> SmtpTlsMode {
    match mode {
        SmtpTlsMode::Auto if port == 465 => SmtpTlsMode::ImplicitTls,
        SmtpTlsMode::Auto => SmtpTlsMode::StartTls,
        explicit => explicit,
    }
}

async fn send_smtp(cfg: &SmtpConfig, msg: &NotificationMessage) -> (usize, Vec<NotifyError>) {
    let mut errors = Vec::new();
    let effective_mode = resolve_smtp_tls_mode(cfg.tls_mode, cfg.port);

    let builder_res = match effective_mode {
        SmtpTlsMode::ImplicitTls => AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.host),
        SmtpTlsMode::StartTls | SmtpTlsMode::Auto => {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host)
        }
        SmtpTlsMode::None => Ok(AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(
            &cfg.host,
        )),
    };
    let mut builder = match builder_res {
        Ok(b) => b
            .port(cfg.port)
            .timeout(Some(Duration::from_secs(HTTP_TIMEOUT_SECS))),
        Err(e) => {
            errors.push(NotifyError::Smtp(e.to_string()));
            return (0, errors);
        }
    };

    if let Some(pw) = &cfg.password
        && !pw.is_empty()
    {
        builder = builder.credentials(Credentials::new(
            cfg.username.clone(),
            pw.expose().to_string(),
        ));
    }

    let mailer = builder.build();
    let from_mbox: lettre::message::Mailbox = match cfg.from.parse() {
        Ok(m) => m,
        Err(e) => {
            errors.push(NotifyError::Smtp(format!("invalid 'from' address: {e}")));
            return (0, errors);
        }
    };

    let mut sent = 0usize;
    for recipient in &cfg.to {
        let to_mbox: lettre::message::Mailbox = match recipient.parse() {
            Ok(m) => m,
            Err(e) => {
                errors.push(NotifyError::Smtp(format!(
                    "invalid 'to' address '{recipient}': {e}"
                )));
                continue;
            }
        };
        let email = match Message::builder()
            .from(from_mbox.clone())
            .to(to_mbox)
            .subject(format!("[DB2WORM {}] {}", msg.severity, msg.title))
            .header(ContentType::TEXT_PLAIN)
            .body(format!("{}\n\noperation_id={}", msg.body, msg.operation_id))
        {
            Ok(e) => e,
            Err(e) => {
                errors.push(NotifyError::Smtp(e.to_string()));
                continue;
            }
        };

        match mailer.send(email).await {
            Ok(_) => sent += 1,
            Err(e) => errors.push(NotifyError::Smtp(format!("recipient '{recipient}': {e}"))),
        }
    }
    (sent, errors)
}
