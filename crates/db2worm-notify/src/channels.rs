use std::time::Duration;

use db2worm_core::{OperationId, SecretString};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::error::NotifyError;

const HTTP_TIMEOUT_SECS: u64 = 15;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(skip)]
    pub password: Option<SecretString>,
    pub from: String,
    pub to: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NotifyConfig {
    pub smtp: Option<SmtpConfig>,
    pub webhook_urls: Vec<String>,
    /// Dead-Man's-Switch URL (e.g., Healthchecks.io / Uptime Kuma) pinged ONLY on healthy runs.
    pub dead_man_switch_url: Option<String>,
    pub reminder_hours: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotificationMessage {
    pub operation_id: OperationId,
    pub severity: String,
    pub title: String,
    pub body: String,
}

pub struct Notifier {
    config: NotifyConfig,
    http: reqwest::Client,
}

impl Notifier {
    pub fn new(config: NotifyConfig) -> Result<Self, NotifyError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
            .build()?;
        Ok(Self { config, http })
    }

    /// Sends a notification to all configured webhooks and SMTP recipients.
    /// Collects errors without stopping remaining channels.
    pub async fn dispatch(&self, msg: &NotificationMessage) -> Vec<NotifyError> {
        let mut errors = Vec::new();

        for url in &self.config.webhook_urls {
            let payload = serde_json::json!({
                "text": format!("[{}] {} (operation_id={})\n{}", msg.severity, msg.title, msg.operation_id, msg.body),
                "severity": msg.severity,
                "title": msg.title,
                "body": msg.body,
                "operation_id": msg.operation_id.to_string(),
            });
            match self.http.post(url).json(&payload).send().await {
                Ok(resp) if resp.status().is_success() => {
                    info!(operation_id = %msg.operation_id, "Webhook alert delivered");
                }
                Ok(resp) => {
                    warn!(status = %resp.status(), "Webhook returned non-success status");
                }
                Err(err) => errors.push(NotifyError::Http(err)),
            }
        }

        if let Some(smtp) = &self.config.smtp
            && let Err(err) = send_smtp(smtp, msg).await
        {
            errors.push(err);
        }

        errors
    }

    /// Pings the configured Dead-Man's-Switch heartbeat URL (`PING_URL`) after a fully healthy run.
    pub async fn ping_dead_man_switch(&self, op_id: OperationId) -> Result<bool, NotifyError> {
        let Some(url) = &self.config.dead_man_switch_url else {
            return Ok(false);
        };
        let resp = self.http.get(url).send().await?;
        let ok = resp.status().is_success();
        if ok {
            info!(operation_id = %op_id, "Dead-Man's-Switch heartbeat sent");
        } else {
            warn!(operation_id = %op_id, status = %resp.status(), "Dead-Man's-Switch returned non-2xx");
        }
        Ok(ok)
    }
}

async fn send_smtp(cfg: &SmtpConfig, msg: &NotificationMessage) -> Result<(), NotifyError> {
    let mut builder = AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host)
        .map_err(|e| NotifyError::Smtp(e.to_string()))?
        .port(cfg.port);

    if let Some(pw) = &cfg.password
        && !pw.is_empty()
    {
        builder = builder.credentials(Credentials::new(
            cfg.username.clone(),
            pw.expose().to_string(),
        ));
    }

    let mailer = builder.build();
    let from_mbox: lettre::message::Mailbox = cfg
        .from
        .parse()
        .map_err(|e| NotifyError::Smtp(format!("invalid 'from' address: {e}")))?;

    for recipient in &cfg.to {
        let to_mbox: lettre::message::Mailbox = recipient
            .parse()
            .map_err(|e| NotifyError::Smtp(format!("invalid 'to' address '{recipient}': {e}")))?;
        let email = Message::builder()
            .from(from_mbox.clone())
            .to(to_mbox)
            .subject(format!("[DB2WORM {}] {}", msg.severity, msg.title))
            .header(ContentType::TEXT_PLAIN)
            .body(format!("{}\n\noperation_id={}", msg.body, msg.operation_id))
            .map_err(|e| NotifyError::Smtp(e.to_string()))?;

        mailer
            .send(email)
            .await
            .map_err(|e| NotifyError::Smtp(e.to_string()))?;
    }
    Ok(())
}
