use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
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

fn extract_embedded_ipv4(v6: std::net::Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let segs = v6.segments();
    // Deprecated IPv4-compatible IPv6 (`::a.b.c.d`, excluding `::` and `::1`).
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        ));
    }
    // Well-known NAT64 prefix (`64:ff9b::/96`) and local-use NAT64 (`64:ff9b:1::/48`, RFC 8215).
    let is_nat64_wk = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0];
    let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
    if is_nat64_wk || is_nat64_local {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        ));
    }
    None
}

pub(crate) fn validate_ip_addr(
    ip: IpAddr,
    host_display: &str,
    allow_insecure_local: bool,
) -> Result<(), NotifyError> {
    // Normalize IPv4-mapped, IPv4-compatible, and NAT64 IPv6 addresses to their embedded IPv4 (#92, #118).
    let normalized = match ip {
        IpAddr::V6(v6) => extract_embedded_ipv4(v6).map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    let is_forbidden = match normalized {
        IpAddr::V4(v4) => {
            v4.is_link_local()
                || v4.is_unspecified()
                || v4.octets()[0] == 0 // 0.0.0.0/8 ("this network")
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4 == Ipv4Addr::new(100, 100, 100, 200) // Alibaba Cloud IMDS
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_unspecified()
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || v6.is_multicast()
                || (segs[0] == 0xfd00 && segs[1] == 0x0ec2) // AWS EC2 IPv6 IMDS (fd00:ec2::254)
        }
    };
    if is_forbidden {
        return Err(NotifyError::InvalidUrl(format!(
            "link-local/metadata/reserved host '{host_display}' is forbidden"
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

/// Fail-closed DNS resolution & SSRF validation used both for pinned HTTP connects (zero DNS-rebinding TOCTOU)
/// and SMTP target host verification (#92, #118).
async fn resolve_and_validate_host(
    host: &str,
    port: u16,
    allow_insecure_local: bool,
) -> Result<Vec<SocketAddr>, NotifyError> {
    let host_clean = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
    if host_clean.is_empty() {
        return Err(NotifyError::InvalidUrl("target host is empty".to_string()));
    }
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
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        validate_ip_addr(ip, host_clean, allow_insecure_local)?;
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host_clean, port))
        .await
        .map_err(|err| NotifyError::HttpTransport {
            host: host_clean.to_string(),
            detail: format!("DNS resolution failed: {err}"),
        })?
        .collect();
    if resolved.is_empty() {
        return Err(NotifyError::HttpTransport {
            host: host_clean.to_string(),
            detail: "DNS resolution returned zero addresses".to_string(),
        });
    }
    for addr in &resolved {
        validate_ip_addr(addr.ip(), host_clean, allow_insecure_local)?;
    }
    Ok(resolved)
}

/// Custom `reqwest` DNS resolver that validates every resolved IP address at connect time and passes
/// the exact validated `SocketAddr`s directly to Hyper, closing DNS-rebinding TOCTOU completely (#118).
struct SsrfValidatingResolver {
    allow_insecure_local: bool,
}

impl reqwest::dns::Resolve for SsrfValidatingResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let allow_local = self.allow_insecure_local;
        Box::pin(async move {
            let addrs = resolve_and_validate_host(&host, 0, allow_local)
                .await
                .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })?;
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

fn shared_http_client(allow_insecure_local: bool) -> Result<&'static reqwest::Client, NotifyError> {
    static STRICT_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    static LOCAL_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    let slot = if allow_insecure_local {
        &LOCAL_CLIENT
    } else {
        &STRICT_CLIENT
    };
    if let Some(existing) = slot.get() {
        return Ok(existing);
    }
    let built = reqwest::Client::builder()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(SsrfValidatingResolver {
            allow_insecure_local,
        }))
        .build()?;
    Ok(slot.get_or_init(|| built))
}

fn classify_reqwest_error(safe_host: String, err: reqwest::Error) -> NotifyError {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(&err);
    while let Some(src) = cur {
        if let Some(NotifyError::InvalidUrl(msg)) = src.downcast_ref::<NotifyError>() {
            return NotifyError::InvalidUrl(msg.clone());
        }
        cur = src.source();
    }
    NotifyError::HttpTransport {
        host: safe_host,
        detail: err.without_url().to_string(),
    }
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
        let has_webhook = self
            .config
            .webhook_urls
            .iter()
            .any(|u| !u.trim().is_empty());
        let has_smtp = self.config.smtp.as_ref().is_some_and(|s| {
            !s.host.trim().is_empty() && s.to.iter().any(|r| !r.trim().is_empty())
        });
        has_webhook || has_smtp
    }

    /// Sends a notification to all configured webhooks and SMTP recipients, returning
    /// both delivery count and every per-channel / per-recipient failure (#34, #52).
    pub async fn dispatch_report(&self, msg: &NotificationMessage) -> DispatchReport {
        let mut report = DispatchReport::default();

        for raw_url in &self.config.webhook_urls {
            if raw_url.trim().is_empty() {
                continue;
            }
            let safe_host = redact_url_for_log(raw_url);
            let url =
                match validate_notification_url(raw_url, self.config.allow_insecure_local_urls) {
                    Ok(u) => u,
                    Err(err) => {
                        report.errors.push(err);
                        continue;
                    }
                };
            let payload = serde_json::json!({
                "text": format!("[{}] {} (operation_id={})\n{}", msg.severity, msg.title, msg.operation_id, msg.body),
                "severity": msg.severity,
                "title": msg.title,
                "body": msg.body,
                "operation_id": msg.operation_id.to_string(),
            });
            let http = match shared_http_client(self.config.allow_insecure_local_urls) {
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
                    report.errors.push(classify_reqwest_error(safe_host, err));
                }
            }
        }

        if let Some(smtp) = &self.config.smtp {
            let (sent, smtp_errs) =
                send_smtp(smtp, self.config.allow_insecure_local_urls, msg).await;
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
        let Some(raw_url) = self
            .config
            .dead_man_switch_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(false);
        };
        let safe_host = redact_url_for_log(raw_url);
        let url = validate_notification_url(raw_url, self.config.allow_insecure_local_urls)?;
        let http = shared_http_client(self.config.allow_insecure_local_urls)?;
        let resp = http
            .get(url)
            .send()
            .await
            .map_err(|err| classify_reqwest_error(safe_host.clone(), err))?;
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

async fn send_smtp(
    cfg: &SmtpConfig,
    allow_insecure_local: bool,
    msg: &NotificationMessage,
) -> (usize, Vec<NotifyError>) {
    let mut errors = Vec::new();
    let recipients: Vec<&str> = cfg
        .to
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .collect();
    if recipients.is_empty() {
        errors.push(NotifyError::Smtp(
            "SMTP configuration has no non-empty recipient addresses in 'to'".to_string(),
        ));
        return (0, errors);
    }
    if let Err(err) = resolve_and_validate_host(&cfg.host, cfg.port, allow_insecure_local).await {
        errors.push(NotifyError::Smtp(format!("SMTP host rejected: {err}")));
        return (0, errors);
    }

    let effective_mode = resolve_smtp_tls_mode(cfg.tls_mode, cfg.port);
    let username = cfg.username.trim();
    let has_auth = !username.is_empty() && cfg.password.as_ref().is_some_and(|p| !p.is_empty());
    if has_auth && effective_mode == SmtpTlsMode::None {
        errors.push(NotifyError::Smtp(
            "Refusing to send SMTP credentials in cleartext when tls_mode = none (use start_tls or implicit_tls)".to_string(),
        ));
        return (0, errors);
    }

    let builder_res = match effective_mode {
        SmtpTlsMode::ImplicitTls => AsyncSmtpTransport::<Tokio1Executor>::relay(cfg.host.trim()),
        SmtpTlsMode::StartTls | SmtpTlsMode::Auto => {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(cfg.host.trim())
        }
        SmtpTlsMode::None => Ok(AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(
            cfg.host.trim(),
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

    if has_auth && let Some(pw) = &cfg.password {
        builder = builder.credentials(Credentials::new(
            username.to_string(),
            pw.expose().to_string(),
        ));
    }

    let mailer = builder.build();
    let from_mbox: lettre::message::Mailbox = match cfg.from.trim().parse() {
        Ok(m) => m,
        Err(e) => {
            errors.push(NotifyError::Smtp(format!("invalid 'from' address: {e}")));
            return (0, errors);
        }
    };

    let mut sent = 0usize;
    for recipient in recipients {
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
