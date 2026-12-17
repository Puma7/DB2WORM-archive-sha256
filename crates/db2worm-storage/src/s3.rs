use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use db2worm_core::{SecretString, WormProtectionLevel};
use hmac::{Hmac, Mac};
use reqwest::header::{AUTHORIZATION, CONTENT_LENGTH, HOST, HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::backend::{RemoteEntry, StorageBackend, join_rel, normalize_rel_path};
use crate::error::StorageError;

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_S3_TIMEOUT_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum S3ObjectLockMode {
    Compliance,
    Governance,
}

impl S3ObjectLockMode {
    #[must_use]
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::Compliance => "COMPLIANCE",
            Self::Governance => "GOVERNANCE",
        }
    }
}

#[derive(Debug, Clone)]
pub struct S3Config {
    /// Base endpoint URL, e.g. `https://s3.eu-central-003.backblazeb2.com` or `http://100.64.0.10:8333`.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    pub object_lock_mode: Option<S3ObjectLockMode>,
    pub retention_days: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectLockStatus {
    pub mode: Option<S3ObjectLockMode>,
    pub retain_until_utc: Option<DateTime<Utc>>,
    pub level: WormProtectionLevel,
}

/// Lightweight Pure-Rust S3-compatible client with AWS SigV4 signing & S3 Object Lock verification.
pub struct S3ObjectLockBackend {
    config: S3Config,
    http: reqwest::Client,
    host_header: String,
}

impl S3ObjectLockBackend {
    pub fn new(config: S3Config) -> Result<Self, StorageError> {
        let host_header = extract_host_from_endpoint(&config.endpoint)?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(DEFAULT_S3_TIMEOUT_SECS))
            .build()
            .map_err(|e| StorageError::Smb(format!("S3 HTTP client init failed: {e}")))?;
        Ok(Self {
            config,
            http,
            host_header,
        })
    }

    /// Queries per-object lock headers via `HEAD` to cryptographically confirm `WormProtectionLevel::Verified`.
    pub async fn verify_object_lock(
        &self,
        rel_path: &str,
    ) -> Result<ObjectLockStatus, StorageError> {
        let key = self.object_key(rel_path)?;
        let path = format!("/{}/{}", self.config.bucket, key);
        let url = format!("{}{}", self.config.endpoint.trim_end_matches('/'), path);
        let empty_hash = sha256_hex(b"");
        let headers = build_sigv4_headers(
            "HEAD",
            &path,
            "",
            &self.host_header,
            &self.config.region,
            &self.config.access_key_id,
            self.config.secret_access_key.expose(),
            &empty_hash,
            &[],
            Utc::now(),
        )?;

        let resp = self
            .http
            .head(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| StorageError::Smb(format!("S3 HEAD failed: {e}")))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StorageError::NotFound(rel_path.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StorageError::Smb(format!(
                "S3 HEAD returned HTTP {}",
                resp.status()
            )));
        }

        let mode = resp
            .headers()
            .get("x-amz-object-lock-mode")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| match s {
                "COMPLIANCE" => Some(S3ObjectLockMode::Compliance),
                "GOVERNANCE" => Some(S3ObjectLockMode::Governance),
                _ => None,
            });
        let retain_until_utc = resp
            .headers()
            .get("x-amz-object-lock-retain-until-date")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc));

        let level = if mode.is_some() && retain_until_utc.is_some_and(|t| t > Utc::now()) {
            WormProtectionLevel::Verified
        } else {
            WormProtectionLevel::Standard
        };

        Ok(ObjectLockStatus {
            mode,
            retain_until_utc,
            level,
        })
    }

    fn object_key(&self, rel_path: &str) -> Result<String, StorageError> {
        let norm_prefix = normalize_rel_path(&self.config.prefix)?;
        let norm_rel = normalize_rel_path(rel_path)?;
        Ok(join_rel(&norm_prefix, &norm_rel))
    }

    async fn put_object(&self, rel_dest: &str, data: Vec<u8>) -> Result<(), StorageError> {
        let key = self.object_key(rel_dest)?;
        let path = format!("/{}/{}", self.config.bucket, key);
        let url = format!("{}{}", self.config.endpoint.trim_end_matches('/'), path);
        let payload_hash = sha256_hex(&data);
        let now = Utc::now();

        let mut extra = Vec::new();
        if let Some(mode) = self.config.object_lock_mode
            && self.config.retention_days > 0
            && !rel_dest.ends_with(db2worm_core::PART_FILE_SUFFIX)
        {
            let until = now + chrono::Duration::days(i64::from(self.config.retention_days));
            extra.push((
                "x-amz-object-lock-mode".to_string(),
                mode.as_header_value().to_string(),
            ));
            extra.push((
                "x-amz-object-lock-retain-until-date".to_string(),
                until.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            ));
        }

        let headers = build_sigv4_headers(
            "PUT",
            &path,
            "",
            &self.host_header,
            &self.config.region,
            &self.config.access_key_id,
            self.config.secret_access_key.expose(),
            &payload_hash,
            &extra,
            now,
        )?;

        let resp = self
            .http
            .put(&url)
            .headers(headers)
            .body(data)
            .send()
            .await
            .map_err(|e| StorageError::Smb(format!("S3 PUT failed: {e}")))?;

        if resp.status() == reqwest::StatusCode::FORBIDDEN {
            return Err(StorageError::AccessDenied {
                path: rel_dest.to_string(),
                detail: "S3 returned 403 Forbidden (Object Lock / IAM policy)".to_string(),
            });
        }
        if !resp.status().is_success() {
            return Err(StorageError::Smb(format!(
                "S3 PUT returned HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl StorageBackend for S3ObjectLockBackend {
    async fn ensure_dir(&self, _rel_dir: &str) -> Result<(), StorageError> {
        // S3 keys are flat namespaces; virtual prefixes require no directory creation.
        Ok(())
    }

    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
        let base = self.object_key(rel_dir)?;
        let prefix = if base.is_empty() {
            String::new()
        } else {
            format!("{base}/")
        };
        let path = format!("/{}", self.config.bucket);
        let empty_hash = sha256_hex(b"");

        let mut all_entries = Vec::new();
        let mut continuation: Option<String> = None;

        for _ in 0..1_000 {
            let mut params: Vec<(&str, &str)> = Vec::with_capacity(4);
            if let Some(ref tok) = continuation {
                params.push(("continuation-token", tok.as_str()));
            }
            params.push(("delimiter", "/"));
            params.push(("list-type", "2"));
            if !prefix.is_empty() {
                params.push(("prefix", prefix.as_str()));
            }
            params.sort_by(|a, b| a.0.cmp(b.0));

            let canonical_query = params
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        rfc3986_percent_encode(k),
                        rfc3986_percent_encode(v)
                    )
                })
                .collect::<Vec<_>>()
                .join("&");

            let headers = build_sigv4_headers(
                "GET",
                &path,
                &canonical_query,
                &self.host_header,
                &self.config.region,
                &self.config.access_key_id,
                self.config.secret_access_key.expose(),
                &empty_hash,
                &[],
                Utc::now(),
            )?;

            let url = format!(
                "{}{}?{}",
                self.config.endpoint.trim_end_matches('/'),
                path,
                canonical_query
            );
            let resp = self
                .http
                .get(&url)
                .headers(headers)
                .send()
                .await
                .map_err(|e| StorageError::Smb(format!("S3 ListObjectsV2 failed: {e}")))?;

            if resp.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(Vec::new());
            }
            if !resp.status().is_success() {
                return Err(StorageError::Smb(format!(
                    "S3 ListObjectsV2 returned HTTP {}",
                    resp.status()
                )));
            }

            let xml = resp
                .text()
                .await
                .map_err(|e| StorageError::Smb(format!("S3 list body read failed: {e}")))?;
            let page = parse_list_objects_v2_xml(&xml, &prefix);
            all_entries.extend(page.entries);

            match page.next_continuation_token {
                Some(next) if !next.is_empty() => continuation = Some(next),
                _ => break,
            }
        }

        all_entries.sort_by(|a, b| a.name.cmp(&b.name));
        all_entries.dedup_by(|a, b| a.name == b.name && a.is_dir == b.is_dir);
        Ok(all_entries)
    }

    async fn write_file_from_local(
        &self,
        local_path: &Path,
        rel_dest: &str,
    ) -> Result<u64, StorageError> {
        let data = tokio::fs::read(local_path).await?;
        let len = data.len() as u64;
        self.put_object(rel_dest, data).await?;
        Ok(len)
    }

    async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
        self.put_object(rel_dest, data.to_vec()).await
    }

    async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
        let key = self.object_key(rel_path)?;
        let path = format!("/{}/{}", self.config.bucket, key);
        let url = format!("{}{}", self.config.endpoint.trim_end_matches('/'), path);
        let headers = build_sigv4_headers(
            "GET",
            &path,
            "",
            &self.host_header,
            &self.config.region,
            &self.config.access_key_id,
            self.config.secret_access_key.expose(),
            &sha256_hex(b""),
            &[],
            Utc::now(),
        )?;
        let resp = self
            .http
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| StorageError::Smb(format!("S3 GET failed: {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StorageError::NotFound(rel_path.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StorageError::Smb(format!(
                "S3 GET returned HTTP {}",
                resp.status()
            )));
        }
        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| StorageError::Smb(format!("S3 body read failed: {e}")))
    }

    async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
        let key = self.object_key(rel_path)?;
        let path = format!("/{}/{}", self.config.bucket, key);
        let url = format!("{}{}", self.config.endpoint.trim_end_matches('/'), path);
        let headers = build_sigv4_headers(
            "HEAD",
            &path,
            "",
            &self.host_header,
            &self.config.region,
            &self.config.access_key_id,
            self.config.secret_access_key.expose(),
            &sha256_hex(b""),
            &[],
            Utc::now(),
        )?;
        let resp = self
            .http
            .head(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| StorageError::Smb(format!("S3 HEAD failed: {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(StorageError::Smb(format!(
                "S3 HEAD returned HTTP {}",
                resp.status()
            )));
        }
        let size = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        Ok(size)
    }

    async fn rename_no_replace(&self, from_rel: &str, to_rel: &str) -> Result<(), StorageError> {
        let data = self.read_bytes(from_rel).await?;
        self.put_object(to_rel, data).await?;
        let _ = self.delete_file(from_rel).await;
        Ok(())
    }

    async fn overwrite_existing(&self, rel_path: &str, data: &[u8]) -> Result<(), StorageError> {
        self.put_object(rel_path, data.to_vec()).await
    }

    async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
        let key = self.object_key(rel_path)?;
        let path = format!("/{}/{}", self.config.bucket, key);
        let url = format!("{}{}", self.config.endpoint.trim_end_matches('/'), path);
        let headers = build_sigv4_headers(
            "DELETE",
            &path,
            "",
            &self.host_header,
            &self.config.region,
            &self.config.access_key_id,
            self.config.secret_access_key.expose(),
            &sha256_hex(b""),
            &[],
            Utc::now(),
        )?;
        let resp = self
            .http
            .delete(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| StorageError::Smb(format!("S3 DELETE failed: {e}")))?;
        if resp.status() == reqwest::StatusCode::FORBIDDEN {
            return Err(StorageError::AccessDenied {
                path: rel_path.to_string(),
                detail: "S3 Object Lock blocked deletion (403 Forbidden)".to_string(),
            });
        }
        if !resp.status().is_success() {
            return Err(StorageError::Smb(format!(
                "S3 DELETE returned HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }
}

pub fn extract_host_from_endpoint(endpoint: &str) -> Result<String, StorageError> {
    let stripped = endpoint
        .trim()
        .strip_prefix("https://")
        .or_else(|| endpoint.trim().strip_prefix("http://"))
        .ok_or_else(|| StorageError::InvalidPath(format!("missing http(s):// in '{endpoint}'")))?;
    let host = stripped.split('/').next().unwrap_or("");
    if host.is_empty() {
        return Err(StorageError::InvalidPath(endpoint.to_string()));
    }
    Ok(host.to_string())
}

#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Pure, deterministic AWS Signature Version 4 header signer for S3-compatible Object Lock APIs.
#[allow(clippy::too_many_arguments)]
pub fn build_sigv4_headers(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    host: &str,
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    payload_sha256_hex: &str,
    extra_headers: &[(String, String)],
    now_utc: DateTime<Utc>,
) -> Result<HeaderMap, StorageError> {
    let amz_date = now_utc.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now_utc.format("%Y%m%d").to_string();

    let mut all: Vec<(String, String)> = vec![
        ("host".to_string(), host.to_string()),
        (
            "x-amz-content-sha256".to_string(),
            payload_sha256_hex.to_string(),
        ),
        ("x-amz-date".to_string(), amz_date.clone()),
    ];
    for (k, v) in extra_headers {
        all.push((k.to_ascii_lowercase(), v.trim().to_string()));
    }
    all.sort_by(|a, b| a.0.cmp(&b.0));

    let canonical_headers: String = all.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers: String = all
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{secret_access_key}").as_bytes(),
        date_stamp.as_bytes(),
    )?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let auth_value = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    let mut map = HeaderMap::new();
    map.insert(
        HOST,
        HeaderValue::from_str(host).map_err(|e| StorageError::InvalidPath(e.to_string()))?,
    );
    map.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&auth_value).map_err(|e| StorageError::InvalidPath(e.to_string()))?,
    );
    for (k, v) in &all {
        if k == "host" {
            continue;
        }
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| StorageError::InvalidPath(e.to_string()))?;
        let val = HeaderValue::from_str(v).map_err(|e| StorageError::InvalidPath(e.to_string()))?;
        map.insert(name, val);
    }

    Ok(map)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<Vec<u8>, StorageError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| StorageError::Smb(format!("HMAC error: {e}")))?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Parsed page from an S3 `ListObjectsV2` XML response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListObjectsPage {
    pub entries: Vec<RemoteEntry>,
    pub next_continuation_token: Option<String>,
}

/// RFC 3986 percent-encoding required by AWS Signature Version 4 canonical query strings.
#[must_use]
pub fn rfc3986_percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Parses an S3 `ListObjectsV2` XML response into direct child directories (`<CommonPrefixes>`)
/// and files (`<Contents>`), stripping `expected_prefix`.
#[must_use]
pub fn parse_list_objects_v2_xml(xml: &str, expected_prefix: &str) -> ListObjectsPage {
    let mut entries = Vec::new();

    for block in extract_xml_blocks(xml, "CommonPrefixes") {
        if let Some(raw_prefix) = extract_xml_tag(block, "Prefix") {
            let unescaped = xml_unescape(raw_prefix);
            let rel = unescaped
                .strip_prefix(expected_prefix)
                .unwrap_or(&unescaped)
                .trim_end_matches('/');
            if !rel.is_empty() && !rel.contains('/') {
                entries.push(RemoteEntry {
                    name: rel.to_string(),
                    is_dir: true,
                    size_bytes: 0,
                });
            }
        }
    }

    for block in extract_xml_blocks(xml, "Contents") {
        if let Some(raw_key) = extract_xml_tag(block, "Key") {
            let unescaped = xml_unescape(raw_key);
            let rel = unescaped
                .strip_prefix(expected_prefix)
                .unwrap_or(&unescaped);
            if rel.is_empty() || rel.ends_with('/') || rel.contains('/') {
                continue;
            }
            let size_bytes = extract_xml_tag(block, "Size")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            entries.push(RemoteEntry {
                name: rel.to_string(),
                is_dir: false,
                size_bytes,
            });
        }
    }

    let is_truncated =
        extract_xml_tag(xml, "IsTruncated").is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let next_continuation_token = if is_truncated {
        extract_xml_tag(xml, "NextContinuationToken")
            .map(xml_unescape)
            .filter(|t| !t.is_empty())
    } else {
        None
    };

    ListObjectsPage {
        entries,
        next_continuation_token,
    }
}

fn extract_xml_blocks<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut blocks = Vec::new();
    let mut cursor = xml;
    while let Some(start) = cursor.find(&open) {
        let after_open = &cursor[start + open.len()..];
        let Some(end) = after_open.find(&close) else {
            break;
        };
        blocks.push(&after_open[..end]);
        cursor = &after_open[end + close.len()..];
    }
    blocks
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(&rest[..end])
}

fn xml_unescape(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}
