use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use db2worm_core::{SecretString, WormProtectionLevel};
use hmac::{Hmac, Mac};
use quick_xml::Reader;
use quick_xml::events::Event;
use reqwest::Url;
use reqwest::header::{AUTHORIZATION, CONTENT_LENGTH, HOST, HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::warn;
use zeroize::Zeroizing;

use crate::backend::{
    RemoteEntry, StorageBackend, join_rel, normalize_rel_path, temp_download_path,
};
use crate::error::StorageError;

type HmacSha256 = Hmac<Sha256>;

/// Connect timeout for establishing an S3 TLS/TCP session.
const DEFAULT_S3_CONNECT_TIMEOUT_SECS: u64 = 30;
/// Idle read timeout per HTTP chunk/response (allows slow multi-GB links without a fixed 60s total cap, #27).
const DEFAULT_S3_READ_TIMEOUT_SECS: u64 = 300;
/// Default S3 multipart part size (8 MiB: above AWS's 5 MiB minimum and bounded RAM, #27).
pub const DEFAULT_S3_MULTIPART_PART_BYTES: usize = 8 * 1024 * 1024;
const MAX_S3_MULTIPART_PARTS: u64 = 10_000;
const MAX_S3_PART_BYTES: u64 = 5 * db2worm_core::GIB;
const MAX_S3_OBJECT_BYTES: u64 = 5 * 1024 * db2worm_core::GIB;
const MAX_S3_COPY_OBJECT_BYTES: u64 = 5 * db2worm_core::GIB;
const MAX_S3_RETENTION_DAYS: u32 = 365_000;
const MAX_LIST_PAGES: usize = 1_000;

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
    /// Base endpoint URL, e.g. `https://s3.eu-central-003.backblazeb2.com` or `https://nas.local/s3`.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    pub object_lock_mode: Option<S3ObjectLockMode>,
    pub retention_days: u32,
    /// Must be explicitly `true` to permit plaintext `http://` endpoints (e.g. local Tailscale/test mocks, #43).
    pub allow_insecure_http: bool,
    /// Part size in bytes for streaming S3 Multipart Uploads (defaults to 8 MiB, #27).
    pub multipart_part_size_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectLockStatus {
    pub mode: Option<S3ObjectLockMode>,
    pub retain_until_utc: Option<DateTime<Utc>>,
    pub level: WormProtectionLevel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEndpoint {
    pub origin: String,
    pub host_header: String,
    /// Leading slash + trimmed path segments (empty string when endpoint has no base path).
    pub base_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectVersionEntry {
    pub key: String,
    pub version_id: String,
    pub is_delete_marker: bool,
}

/// Parses and validates an S3 endpoint via `reqwest::Url`, preserving base paths and enforcing HTTPS
/// unless `allow_insecure_http` is explicitly enabled (#43).
pub fn parse_s3_endpoint(
    endpoint: &str,
    allow_insecure_http: bool,
) -> Result<ParsedEndpoint, StorageError> {
    let url = Url::parse(endpoint.trim())
        .map_err(|e| StorageError::InvalidPath(format!("invalid S3 endpoint '{endpoint}': {e}")))?;
    match url.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        "http" => {
            return Err(StorageError::InvalidPath(format!(
                "insecure http:// S3 endpoint '{endpoint}' rejected (use https:// or set allow_insecure_http)"
            )));
        }
        other => {
            return Err(StorageError::InvalidPath(format!(
                "unsupported S3 scheme '{other}' in '{endpoint}'"
            )));
        }
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(StorageError::InvalidPath(format!(
            "S3 endpoint '{endpoint}' must not contain query or fragment components"
        )));
    }
    let Some(host) = url.host_str() else {
        return Err(StorageError::InvalidPath(endpoint.to_string()));
    };
    let host_header = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let origin = format!("{}://{host_header}", url.scheme());
    // `Url::path()` is already percent-encoded; avoid double-encoding `%20` -> `%2520` (#120).
    let raw_path = url.path().trim_end_matches('/');
    let base_path = if raw_path.is_empty() || raw_path == "/" {
        String::new()
    } else {
        let mut rebuilt = String::new();
        for seg in raw_path.split('/').filter(|s| !s.is_empty()) {
            if seg == "." || seg == ".." || seg.chars().any(char::is_control) {
                return Err(StorageError::InvalidPath(format!(
                    "S3 endpoint '{endpoint}' contains invalid base path segment '{seg}'"
                )));
            }
            rebuilt.push('/');
            rebuilt.push_str(seg);
        }
        rebuilt
    };
    Ok(ParsedEndpoint {
        origin,
        host_header,
        base_path,
    })
}

/// Backwards-compatible host extractor (enforces `https://` or explicit local/test URLs via `parse_s3_endpoint`).
pub fn extract_host_from_endpoint(endpoint: &str) -> Result<String, StorageError> {
    Ok(parse_s3_endpoint(endpoint, true)?.host_header)
}

/// Lightweight Pure-Rust S3-compatible client with AWS SigV4 signing, Multipart Uploads,
/// Object Lock checksums, version-aware deletion, and namespace-aware XML parsing.
pub struct S3ObjectLockBackend {
    config: S3Config,
    http: reqwest::Client,
    endpoint: ParsedEndpoint,
    encoded_bucket: String,
    part_size: usize,
}

impl S3ObjectLockBackend {
    pub fn new(config: S3Config) -> Result<Self, StorageError> {
        let endpoint = parse_s3_endpoint(&config.endpoint, config.allow_insecure_http)?;
        let bucket = config.bucket.trim();
        if bucket.is_empty()
            || bucket == "."
            || bucket == ".."
            || bucket.contains('/')
            || bucket.contains('\\')
            || bucket.chars().any(char::is_control)
        {
            return Err(StorageError::InvalidPath(format!(
                "invalid S3 bucket '{}'",
                config.bucket
            )));
        }
        let encoded_bucket = rfc3986_percent_encode(bucket);
        let part_size = if config.multipart_part_size_bytes == 0 {
            DEFAULT_S3_MULTIPART_PART_BYTES
        } else {
            config.multipart_part_size_bytes
        };
        // Disable redirects (prevents credential/SSRF leakage, #43) and use connect + idle read timeouts (#27).
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(DEFAULT_S3_CONNECT_TIMEOUT_SECS))
            .read_timeout(Duration::from_secs(DEFAULT_S3_READ_TIMEOUT_SECS))
            .build()
            .map_err(|e| StorageError::Smb(format!("S3 HTTP client init failed: {e}")))?;
        Ok(Self {
            config,
            http,
            endpoint,
            encoded_bucket,
            part_size,
        })
    }

    fn object_key(&self, rel_path: &str) -> Result<String, StorageError> {
        let norm_prefix = normalize_rel_path(&self.config.prefix)?;
        let norm_rel = normalize_rel_path(rel_path)?;
        Ok(join_rel(&norm_prefix, &norm_rel))
    }

    fn canonical_bucket_uri(&self) -> String {
        format!("{}/{}", self.endpoint.base_path, self.encoded_bucket)
    }

    fn canonical_object_uri(&self, key: &str) -> String {
        let encoded_key = rfc3986_percent_encode_path(key);
        if encoded_key.is_empty() {
            self.canonical_bucket_uri()
        } else {
            format!(
                "{}/{}/{}",
                self.endpoint.base_path, self.encoded_bucket, encoded_key
            )
        }
    }

    fn full_url(&self, canonical_uri: &str, canonical_query: &str) -> String {
        if canonical_query.is_empty() {
            format!("{}{canonical_uri}", self.endpoint.origin)
        } else {
            format!("{}{canonical_uri}?{canonical_query}", self.endpoint.origin)
        }
    }

    fn object_lock_headers(&self, rel_dest: &str, now: DateTime<Utc>) -> Vec<(String, String)> {
        let mut extra = Vec::new();
        if let Some(mode) = self.config.object_lock_mode
            && self.config.retention_days > 0
            && !rel_dest.ends_with(db2worm_core::PART_FILE_SUFFIX)
        {
            let clamped_days = i64::from(self.config.retention_days.min(MAX_S3_RETENTION_DAYS));
            if let Some(delta) = chrono::Duration::try_days(clamped_days)
                && let Some(until) = now.checked_add_signed(delta)
            {
                extra.push((
                    "x-amz-object-lock-mode".to_string(),
                    mode.as_header_value().to_string(),
                ));
                extra.push((
                    "x-amz-object-lock-retain-until-date".to_string(),
                    until.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                ));
            }
        }
        extra
    }

    /// Queries per-object lock headers via `HEAD` to cryptographically confirm WORM protection.
    /// Only `COMPLIANCE` mode with future retention qualifies for `WormProtectionLevel::Verified` (#28/#43).
    pub async fn verify_object_lock(
        &self,
        rel_path: &str,
    ) -> Result<ObjectLockStatus, StorageError> {
        let key = self.object_key(rel_path)?;
        let uri = self.canonical_object_uri(&key);
        let url = self.full_url(&uri, "");
        let empty_hash = sha256_hex(b"");
        let headers = build_sigv4_headers(
            "HEAD",
            &uri,
            "",
            &self.endpoint.host_header,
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

        check_s3_status("S3 HEAD", rel_path, resp.status())?;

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

        let active = retain_until_utc.is_some_and(|t| t > Utc::now());
        let level = match (mode, active) {
            (Some(S3ObjectLockMode::Compliance), true) => WormProtectionLevel::Verified,
            // GOVERNANCE can be bypassed by privileged IAM roles, so never claim Verified!
            (Some(S3ObjectLockMode::Governance), true) => WormProtectionLevel::Configured,
            _ => WormProtectionLevel::Standard,
        };

        Ok(ObjectLockStatus {
            mode,
            retain_until_utc,
            level,
        })
    }

    async fn head_version_id(&self, key: &str) -> Result<Option<String>, StorageError> {
        let uri = self.canonical_object_uri(key);
        let url = self.full_url(&uri, "");
        let headers = build_sigv4_headers(
            "HEAD",
            &uri,
            "",
            &self.endpoint.host_header,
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
        check_s3_status("S3 HEAD", key, resp.status())?;
        Ok(resp
            .headers()
            .get("x-amz-version-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty() && *s != "null")
            .map(ToString::to_string))
    }

    /// Lists all object versions and delete markers for the exact key on versioned S3 buckets (#28),
    /// paginating cleanly across `KeyMarker` / `VersionIdMarker` and skipping `"null"` version IDs (#120).
    pub async fn list_object_versions(
        &self,
        rel_path: &str,
    ) -> Result<Vec<ObjectVersionEntry>, StorageError> {
        let key = self.object_key(rel_path)?;
        let uri = self.canonical_bucket_uri();
        let mut all_versions = Vec::new();
        let mut key_marker: Option<String> = None;
        let mut version_id_marker: Option<String> = None;
        let mut exhausted = true;

        for _ in 0..MAX_LIST_PAGES {
            let mut params: Vec<(&str, String)> = Vec::with_capacity(4);
            if let Some(ref km) = key_marker {
                params.push(("key-marker", km.clone()));
            }
            params.push(("prefix", key.clone()));
            if let Some(ref vm) = version_id_marker {
                params.push(("version-id-marker", vm.clone()));
            }
            params.push(("versions", String::new()));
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

            let url = self.full_url(&uri, &canonical_query);
            let headers = build_sigv4_headers(
                "GET",
                &uri,
                &canonical_query,
                &self.endpoint.host_header,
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
                .map_err(|e| StorageError::Smb(format!("S3 ListObjectVersions failed: {e}")))?;
            if resp.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(Vec::new());
            }
            check_s3_status("S3 ListObjectVersions", rel_path, resp.status())?;
            let xml = resp
                .text()
                .await
                .map_err(|e| StorageError::Smb(format!("S3 versions body read failed: {e}")))?;
            let page = parse_list_object_versions_page_xml(&xml, &key)?;
            all_versions.extend(page.versions);
            if let Some(next_km) = page.next_key_marker {
                key_marker = Some(next_km);
                version_id_marker = page.next_version_id_marker;
            } else {
                exhausted = false;
                break;
            }
        }
        if exhausted {
            return Err(StorageError::Smb(format!(
                "S3 ListObjectVersions remained truncated after {MAX_LIST_PAGES} pages"
            )));
        }
        Ok(all_versions)
    }

    async fn delete_key_version(
        &self,
        rel_path: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<(), StorageError> {
        let uri = self.canonical_object_uri(key);
        let canonical_query = match version_id {
            Some(vid) => format!("versionId={}", rfc3986_percent_encode(vid)),
            None => String::new(),
        };
        let url = self.full_url(&uri, &canonical_query);
        let headers = build_sigv4_headers(
            "DELETE",
            &uri,
            &canonical_query,
            &self.endpoint.host_header,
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
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StorageError::NotFound(rel_path.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StorageError::Smb(format!(
                "S3 DELETE returned HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn put_object_with_mode(
        &self,
        rel_dest: &str,
        data: Vec<u8>,
        no_replace: bool,
        expected_sha256: Option<&str>,
    ) -> Result<(), StorageError> {
        let key = self.object_key(rel_dest)?;
        let uri = self.canonical_object_uri(&key);
        let url = self.full_url(&uri, "");
        let (payload_hash, checksum_b64) = sha256_hex_and_base64(&data);
        if let Some(exp) = expected_sha256
            && !payload_hash.eq_ignore_ascii_case(exp)
        {
            return Err(StorageError::RemoteChecksumMismatch {
                path: rel_dest.to_string(),
                expected: exp.to_string(),
                actual: payload_hash,
            });
        }
        let now = Utc::now();

        // Always send `x-amz-checksum-sha256` so AWS S3 Object Lock PUTs satisfy mandatory checksum rules (#26).
        let mut extra = vec![
            (
                "x-amz-sdk-checksum-algorithm".to_string(),
                "SHA256".to_string(),
            ),
            ("x-amz-checksum-sha256".to_string(), checksum_b64),
        ];
        if no_replace {
            extra.push(("if-none-match".to_string(), "*".to_string()));
        }
        extra.extend(self.object_lock_headers(rel_dest, now));

        let headers = build_sigv4_headers(
            "PUT",
            &uri,
            "",
            &self.endpoint.host_header,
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

        map_put_status(rel_dest, resp.status())
    }

    async fn upload_file_multipart(
        &self,
        local_path: &Path,
        rel_dest: &str,
        file_len: u64,
        expected_sha256: Option<&str>,
    ) -> Result<u64, StorageError> {
        let effective_part_size = compute_effective_part_size(file_len, self.part_size)?;
        let key = self.object_key(rel_dest)?;
        let uri = self.canonical_object_uri(&key);
        let now = Utc::now();

        // Step 1: InitiateMultipartUpload (`POST ?uploads=`)
        let init_query = "uploads=";
        let init_url = self.full_url(&uri, init_query);
        let mut init_extra = vec![("x-amz-checksum-algorithm".to_string(), "SHA256".to_string())];
        init_extra.extend(self.object_lock_headers(rel_dest, now));

        let init_headers = build_sigv4_headers(
            "POST",
            &uri,
            init_query,
            &self.endpoint.host_header,
            &self.config.region,
            &self.config.access_key_id,
            self.config.secret_access_key.expose(),
            &sha256_hex(b""),
            &init_extra,
            now,
        )?;
        let init_resp = self
            .http
            .post(&init_url)
            .headers(init_headers)
            .send()
            .await
            .map_err(|e| StorageError::Smb(format!("S3 InitiateMultipartUpload failed: {e}")))?;
        check_s3_status("S3 InitiateMultipartUpload", rel_dest, init_resp.status())?;
        let init_xml = init_resp.text().await.map_err(|e| {
            StorageError::Smb(format!("S3 InitiateMultipartUpload body read failed: {e}"))
        })?;
        check_s3_xml_error("S3 InitiateMultipartUpload", rel_dest, &init_xml)?;
        let upload_id = parse_single_xml_text(&init_xml, "UploadId")?.ok_or_else(|| {
            StorageError::Smb("S3 InitiateMultipartUpload response missing <UploadId>".to_string())
        })?;

        // Step 2: Stream file in bounded `effective_part_size` chunks, computing full SHA-256 and
        // aborting multipart upload on any error or checksum mismatch (#27, #120).
        let upload_res: Result<u64, StorageError> = async {
            let mut reader = tokio::fs::File::open(local_path).await?;
            let mut part_number: usize = 0;
            let mut total_bytes: u64 = 0;
            let mut full_hasher = Sha256::new();
            let mut completed_parts: Vec<(usize, String, String)> = Vec::new();

            loop {
                // Allocate one buffer per part and move it directly into the HTTP body without an extra memcpy (#105).
                let mut part_bytes = vec![0u8; effective_part_size];
                let mut filled = 0usize;
                while filled < part_bytes.len() {
                    let n = reader.read(&mut part_bytes[filled..]).await?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                if filled == 0 {
                    break;
                }
                part_bytes.truncate(filled);
                part_number += 1;
                if (part_number as u64) > MAX_S3_MULTIPART_PARTS {
                    return Err(StorageError::Smb(format!(
                        "S3 multipart upload exceeded {MAX_S3_MULTIPART_PARTS} parts for '{rel_dest}'"
                    )));
                }
                total_bytes = total_bytes.saturating_add(filled as u64);
                full_hasher.update(&part_bytes);

                let (part_hex, part_b64) = sha256_hex_and_base64(&part_bytes);
                let part_query = format!(
                    "partNumber={part_number}&uploadId={}",
                    rfc3986_percent_encode(&upload_id)
                );
                let part_url = self.full_url(&uri, &part_query);
                let part_extra = vec![
                    (
                        "x-amz-sdk-checksum-algorithm".to_string(),
                        "SHA256".to_string(),
                    ),
                    ("x-amz-checksum-sha256".to_string(), part_b64.clone()),
                ];
                let part_headers = build_sigv4_headers(
                    "PUT",
                    &uri,
                    &part_query,
                    &self.endpoint.host_header,
                    &self.config.region,
                    &self.config.access_key_id,
                    self.config.secret_access_key.expose(),
                    &part_hex,
                    &part_extra,
                    Utc::now(),
                )?;
                let part_resp = self
                    .http
                    .put(&part_url)
                    .headers(part_headers)
                    .body(part_bytes)
                    .send()
                    .await
                    .map_err(|e| {
                        StorageError::Smb(format!("S3 UploadPart {part_number} failed: {e}"))
                    })?;
                map_put_status(rel_dest, part_resp.status())?;
                let etag = part_resp
                    .headers()
                    .get("etag")
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        StorageError::Smb(format!(
                            "S3 UploadPart {part_number} returned missing or empty ETag for '{rel_dest}'"
                        ))
                    })?
                    .to_string();
                completed_parts.push((part_number, etag, part_b64));
            }

            if let Some(exp) = expected_sha256 {
                let actual_full_sha = hex::encode(full_hasher.finalize());
                if !actual_full_sha.eq_ignore_ascii_case(exp) {
                    return Err(StorageError::RemoteChecksumMismatch {
                        path: rel_dest.to_string(),
                        expected: exp.to_string(),
                        actual: actual_full_sha,
                    });
                }
            }

            // Step 3: CompleteMultipartUpload (`POST ?uploadId=...`)
            let mut body_xml = String::from("<CompleteMultipartUpload>");
            for (num, etag, checksum) in &completed_parts {
                let clean_etag = xml_escape_text(etag);
                body_xml.push_str(&format!(
                    "<Part><PartNumber>{num}</PartNumber><ETag>{clean_etag}</ETag><ChecksumSHA256>{checksum}</ChecksumSHA256></Part>"
                ));
            }
            body_xml.push_str("</CompleteMultipartUpload>");
            let body_bytes = body_xml.into_bytes();
            let body_hash = sha256_hex(&body_bytes);

            let complete_query = format!("uploadId={}", rfc3986_percent_encode(&upload_id));
            let complete_url = self.full_url(&uri, &complete_query);
            let complete_extra = vec![("if-none-match".to_string(), "*".to_string())];
            let complete_headers = build_sigv4_headers(
                "POST",
                &uri,
                &complete_query,
                &self.endpoint.host_header,
                &self.config.region,
                &self.config.access_key_id,
                self.config.secret_access_key.expose(),
                &body_hash,
                &complete_extra,
                Utc::now(),
            )?;
            let complete_resp = self
                .http
                .post(&complete_url)
                .headers(complete_headers)
                .body(body_bytes.clone())
                .send()
                .await
                .map_err(|e| StorageError::Smb(format!("S3 CompleteMultipartUpload failed: {e}")))?;
            // Older S3-compatible servers (older MinIO/Ceph/B2) may reject `If-None-Match: *` on
            // CompleteMultipartUpload with 400/501; verify key absence via HEAD and retry once (#105).
            let final_resp = if matches!(
                complete_resp.status(),
                reqwest::StatusCode::BAD_REQUEST | reqwest::StatusCode::NOT_IMPLEMENTED
            ) {
                if self.file_size(rel_dest).await?.is_some() {
                    return Err(StorageError::AlreadyExists(rel_dest.to_string()));
                }
                let retry_headers = build_sigv4_headers(
                    "POST",
                    &uri,
                    &complete_query,
                    &self.endpoint.host_header,
                    &self.config.region,
                    &self.config.access_key_id,
                    self.config.secret_access_key.expose(),
                    &body_hash,
                    &[],
                    Utc::now(),
                )?;
                self.http
                    .post(&complete_url)
                    .headers(retry_headers)
                    .body(body_bytes)
                    .send()
                    .await
                    .map_err(|e| {
                        StorageError::Smb(format!(
                            "S3 CompleteMultipartUpload fallback retry failed: {e}"
                        ))
                    })?
            } else {
                complete_resp
            };
            map_put_status(rel_dest, final_resp.status())?;
            // S3 may return HTTP 200 OK with an XML `<Error>` payload on CompleteMultipartUpload (#120)!
            let complete_xml = final_resp.text().await.map_err(|e| {
                StorageError::Smb(format!("S3 CompleteMultipartUpload body read failed: {e}"))
            })?;
            verify_s3_success_result(
                "S3 CompleteMultipartUpload",
                rel_dest,
                &complete_xml,
                "CompleteMultipartUploadResult",
            )?;
            Ok(total_bytes)
        }
        .await;

        if let Err(err) = upload_res {
            // Abort incomplete multipart upload so orphaned parts never leak S3 storage (#27/#28).
            let abort_query = format!("uploadId={}", rfc3986_percent_encode(&upload_id));
            let abort_url = self.full_url(&uri, &abort_query);
            if let Ok(abort_headers) = build_sigv4_headers(
                "DELETE",
                &uri,
                &abort_query,
                &self.endpoint.host_header,
                &self.config.region,
                &self.config.access_key_id,
                self.config.secret_access_key.expose(),
                &sha256_hex(b""),
                &[],
                Utc::now(),
            ) {
                let _ = self
                    .http
                    .delete(&abort_url)
                    .headers(abort_headers)
                    .send()
                    .await;
            }
            return Err(err);
        }

        upload_res
    }
}

fn check_s3_status(op: &str, path: &str, status: reqwest::StatusCode) -> Result<(), StorageError> {
    if status == reqwest::StatusCode::FORBIDDEN {
        return Err(StorageError::AccessDenied {
            path: path.to_string(),
            detail: format!("{op} returned 403 Forbidden (Object Lock / IAM policy)"),
        });
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(StorageError::NotFound(path.to_string()));
    }
    if !status.is_success() {
        return Err(StorageError::Smb(format!("{op} returned HTTP {status}")));
    }
    Ok(())
}

/// Scales the multipart part size dynamically for archives above `10_000 * configured_part_size`
/// (up to S3's 5 GiB part / 5 TiB object limits, #120).
pub fn compute_effective_part_size(
    file_len: u64,
    configured_part_size: usize,
) -> Result<usize, StorageError> {
    if file_len > MAX_S3_OBJECT_BYTES {
        return Err(StorageError::Smb(format!(
            "file size ({file_len} B) exceeds S3 5 TiB object limit"
        )));
    }
    let base = configured_part_size.max(1) as u64;
    let min_for_limit = file_len.div_ceil(MAX_S3_MULTIPART_PARTS);
    let chosen = base.max(min_for_limit);
    if chosen > MAX_S3_PART_BYTES {
        return Err(StorageError::Smb(format!(
            "required S3 part size ({chosen} B) exceeds 5 GiB S3 part limit"
        )));
    }
    usize::try_from(chosen).map_err(|_| {
        StorageError::Smb(format!(
            "required S3 part size ({chosen} B) exceeds addressable memory"
        ))
    })
}

fn map_put_status(rel_dest: &str, status: reqwest::StatusCode) -> Result<(), StorageError> {
    if status == reqwest::StatusCode::FORBIDDEN {
        return Err(StorageError::AccessDenied {
            path: rel_dest.to_string(),
            detail: "S3 returned 403 Forbidden (Object Lock / IAM policy)".to_string(),
        });
    }
    if status == reqwest::StatusCode::PRECONDITION_FAILED || status == reqwest::StatusCode::CONFLICT
    {
        return Err(StorageError::AlreadyExists(rel_dest.to_string()));
    }
    if !status.is_success() {
        return Err(StorageError::Smb(format!("S3 PUT returned HTTP {status}")));
    }
    Ok(())
}

#[async_trait]
impl StorageBackend for S3ObjectLockBackend {
    async fn ensure_dir(&self, _rel_dir: &str) -> Result<(), StorageError> {
        Ok(())
    }

    async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
        let base = self.object_key(rel_dir)?;
        let prefix = if base.is_empty() {
            String::new()
        } else {
            format!("{base}/")
        };
        let uri = self.canonical_bucket_uri();
        let empty_hash = sha256_hex(b"");

        let mut all_entries = Vec::new();
        let mut continuation: Option<String> = None;
        let mut exhausted_without_completion = true;

        for _ in 0..MAX_LIST_PAGES {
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
                &uri,
                &canonical_query,
                &self.endpoint.host_header,
                &self.config.region,
                &self.config.access_key_id,
                self.config.secret_access_key.expose(),
                &empty_hash,
                &[],
                Utc::now(),
            )?;

            let url = self.full_url(&uri, &canonical_query);
            let resp = self
                .http
                .get(&url)
                .headers(headers)
                .send()
                .await
                .map_err(|e| StorageError::Smb(format!("S3 ListObjectsV2 failed: {e}")))?;

            if resp.status() == reqwest::StatusCode::NOT_FOUND {
                return Err(StorageError::NotFound(format!(
                    "S3 bucket or prefix not found: '{}'",
                    self.config.bucket
                )));
            }
            check_s3_status("S3 ListObjectsV2", rel_dir, resp.status())?;

            let xml = resp
                .text()
                .await
                .map_err(|e| StorageError::Smb(format!("S3 list body read failed: {e}")))?;
            let page = parse_list_objects_v2_xml(&xml, &prefix)?;
            all_entries.extend(page.entries);

            match page.next_continuation_token {
                Some(next) if !next.is_empty() => continuation = Some(next),
                _ => {
                    exhausted_without_completion = false;
                    break;
                }
            }
        }

        if exhausted_without_completion {
            return Err(StorageError::Smb(format!(
                "S3 ListObjectsV2 response remained truncated after {MAX_LIST_PAGES} pages"
            )));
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
        self.write_file_from_local_checked(local_path, rel_dest, None)
            .await
    }

    async fn write_file_from_local_checked(
        &self,
        local_path: &Path,
        rel_dest: &str,
        expected_sha256: Option<&str>,
    ) -> Result<u64, StorageError> {
        let meta = tokio::fs::metadata(local_path).await?;
        let file_len = meta.len();
        if file_len > self.part_size as u64 {
            return self
                .upload_file_multipart(local_path, rel_dest, file_len, expected_sha256)
                .await;
        }
        let data = tokio::fs::read(local_path).await?;
        let len = data.len() as u64;
        self.put_object_with_mode(rel_dest, data, true, expected_sha256)
            .await?;
        Ok(len)
    }

    async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
        self.put_object_with_mode(rel_dest, data.to_vec(), true, None)
            .await
    }

    async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
        let key = self.object_key(rel_path)?;
        let uri = self.canonical_object_uri(&key);
        let url = self.full_url(&uri, "");
        let headers = build_sigv4_headers(
            "GET",
            &uri,
            "",
            &self.endpoint.host_header,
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
        check_s3_status("S3 GET", rel_path, resp.status())?;
        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| StorageError::Smb(format!("S3 body read failed: {e}")))
    }

    async fn read_bytes_capped(
        &self,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, StorageError> {
        let key = self.object_key(rel_path)?;
        let uri = self.canonical_object_uri(&key);
        let url = self.full_url(&uri, "");
        let headers = build_sigv4_headers(
            "GET",
            &uri,
            "",
            &self.endpoint.host_header,
            &self.config.region,
            &self.config.access_key_id,
            self.config.secret_access_key.expose(),
            &sha256_hex(b""),
            &[],
            Utc::now(),
        )?;
        let mut resp = self
            .http
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| StorageError::Smb(format!("S3 GET failed: {e}")))?;
        check_s3_status("S3 GET", rel_path, resp.status())?;
        if let Some(cl) = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            && cl > max_bytes as u64
        {
            return Err(StorageError::RemoteManifestInvalid {
                path: rel_path.to_string(),
                detail: format!(
                    "remote object size ({cl} B) exceeds {max_bytes} byte safety limit"
                ),
            });
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| StorageError::Smb(format!("S3 stream read failed: {e}")))?
        {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(StorageError::RemoteManifestInvalid {
                    path: rel_path.to_string(),
                    detail: format!("remote object exceeded {max_bytes} byte safety limit"),
                });
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    async fn read_file_to_local(
        &self,
        rel_path: &str,
        local_dest: &Path,
    ) -> Result<u64, StorageError> {
        let key = self.object_key(rel_path)?;
        let uri = self.canonical_object_uri(&key);
        let url = self.full_url(&uri, "");
        let headers = build_sigv4_headers(
            "GET",
            &uri,
            "",
            &self.endpoint.host_header,
            &self.config.region,
            &self.config.access_key_id,
            self.config.secret_access_key.expose(),
            &sha256_hex(b""),
            &[],
            Utc::now(),
        )?;
        let mut resp = self
            .http
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| StorageError::Smb(format!("S3 GET failed: {e}")))?;
        check_s3_status("S3 GET", rel_path, resp.status())?;
        if let Some(parent) = local_dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp_dest = temp_download_path(local_dest);
        let dl_res: Result<u64, StorageError> = async {
            let mut writer = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_dest)
                .await?;
            let mut total: u64 = 0;
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| StorageError::Smb(format!("S3 stream read failed: {e}")))?
            {
                writer.write_all(&chunk).await?;
                total = total.saturating_add(chunk.len() as u64);
            }
            writer.sync_all().await?;
            drop(writer);
            tokio::fs::rename(&tmp_dest, local_dest).await?;
            Ok(total)
        }
        .await;
        if dl_res.is_err() {
            let _ = tokio::fs::remove_file(&tmp_dest).await;
        }
        dl_res
    }

    async fn compute_remote_sha256(&self, rel_path: &str) -> Result<(String, u64), StorageError> {
        let key = self.object_key(rel_path)?;
        let uri = self.canonical_object_uri(&key);
        let url = self.full_url(&uri, "");
        let headers = build_sigv4_headers(
            "GET",
            &uri,
            "",
            &self.endpoint.host_header,
            &self.config.region,
            &self.config.access_key_id,
            self.config.secret_access_key.expose(),
            &sha256_hex(b""),
            &[],
            Utc::now(),
        )?;
        let mut resp = self
            .http
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| StorageError::Smb(format!("S3 GET failed: {e}")))?;
        check_s3_status("S3 GET", rel_path, resp.status())?;
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| StorageError::Smb(format!("S3 stream read failed: {e}")))?
        {
            hasher.update(&chunk);
            total = total.saturating_add(chunk.len() as u64);
        }
        Ok((hex::encode(hasher.finalize()), total))
    }

    async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
        let key = self.object_key(rel_path)?;
        let uri = self.canonical_object_uri(&key);
        let url = self.full_url(&uri, "");
        let headers = build_sigv4_headers(
            "HEAD",
            &uri,
            "",
            &self.endpoint.host_header,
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
        check_s3_status("S3 HEAD", rel_path, resp.status())?;
        let size = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| {
                StorageError::Smb(format!(
                    "S3 HEAD returned 200 OK without valid Content-Length header for '{rel_path}'"
                ))
            })?;
        Ok(Some(size))
    }

    async fn rename_no_replace(&self, from_rel: &str, to_rel: &str) -> Result<(), StorageError> {
        // Server-side CopyObject avoids downloading multi-GB objects into client RAM (#27),
        // but S3 CopyObject is capped at 5 GiB and can signal errors inside HTTP 200 XML (#120).
        let Some(src_size) = self.file_size(from_rel).await? else {
            return Err(StorageError::NotFound(from_rel.to_string()));
        };
        if src_size > MAX_S3_COPY_OBJECT_BYTES {
            return Err(StorageError::Smb(format!(
                "S3 CopyObject source '{from_rel}' ({src_size} B) exceeds 5 GiB single-copy limit"
            )));
        }
        if self.file_size(to_rel).await?.is_some() {
            return Err(StorageError::AlreadyExists(to_rel.to_string()));
        }
        let from_key = self.object_key(from_rel)?;
        let to_key = self.object_key(to_rel)?;
        let to_uri = self.canonical_object_uri(&to_key);
        let url = self.full_url(&to_uri, "");
        let copy_source = format!(
            "/{}/{}",
            self.encoded_bucket,
            rfc3986_percent_encode_path(&from_key)
        );
        let now = Utc::now();
        let mut extra = vec![
            ("x-amz-copy-source".to_string(), copy_source),
            ("if-none-match".to_string(), "*".to_string()),
        ];
        extra.extend(self.object_lock_headers(to_rel, now));
        let headers = build_sigv4_headers(
            "PUT",
            &to_uri,
            "",
            &self.endpoint.host_header,
            &self.config.region,
            &self.config.access_key_id,
            self.config.secret_access_key.expose(),
            &sha256_hex(b""),
            &extra,
            now,
        )?;
        let resp = self
            .http
            .put(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| StorageError::Smb(format!("S3 CopyObject failed: {e}")))?;
        map_put_status(to_rel, resp.status())?;
        // MUST verify HTTP 200 XML contains `<CopyObjectResult><ETag>...</ETag>` and NO `<Error>`
        // BEFORE deleting source versions (#120)!
        let copy_xml = resp
            .text()
            .await
            .map_err(|e| StorageError::Smb(format!("S3 CopyObject body read failed: {e}")))?;
        verify_s3_success_result("S3 CopyObject", to_rel, &copy_xml, "CopyObjectResult")?;
        if let Err(err) = self.delete_all_versions(from_rel).await {
            warn!(path = %from_rel, error = %err, "Failed to purge source versions after S3 copy");
        }
        Ok(())
    }

    async fn overwrite_existing(&self, rel_path: &str, data: &[u8]) -> Result<(), StorageError> {
        // Propagate NotFound and transport errors so active WORM probes never silently create new
        // WORM-locked objects when testing missing paths (#120).
        let lock = self.verify_object_lock(rel_path).await?;
        if lock.level == WormProtectionLevel::Verified {
            return Err(StorageError::AccessDenied {
                path: rel_path.to_string(),
                detail: "S3 Object Lock COMPLIANCE protects existing version from overwrite"
                    .to_string(),
            });
        }
        self.put_object_with_mode(rel_path, data.to_vec(), false, None)
            .await
    }

    async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
        let key = self.object_key(rel_path)?;
        // On versioned buckets, include exact `versionId` so Object Lock returns 403 instead of adding a 204 delete marker (#28).
        let version_id = self.head_version_id(&key).await?;
        self.delete_key_version(rel_path, &key, version_id.as_deref())
            .await
    }

    async fn delete_all_versions(&self, rel_path: &str) -> Result<usize, StorageError> {
        let key = self.object_key(rel_path)?;
        match self.list_object_versions(rel_path).await {
            Ok(versions) if !versions.is_empty() => {
                let mut removed = 0;
                for v in versions {
                    self.delete_key_version(rel_path, &key, Some(&v.version_id))
                        .await?;
                    removed += 1;
                }
                Ok(removed)
            }
            Ok(_) | Err(StorageError::NotFound(_)) => {
                self.delete_file(rel_path).await?;
                Ok(1)
            }
            Err(err) => Err(err),
        }
    }

    fn supports_atomic_direct_put(&self) -> bool {
        true
    }

    fn supports_server_side_sha256(&self) -> bool {
        true
    }

    async fn verify_artifact_protection(
        &self,
        rel_path: &str,
    ) -> Result<Option<WormProtectionLevel>, StorageError> {
        let status = self.verify_object_lock(rel_path).await?;
        Ok(Some(status.level))
    }
}

#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

#[must_use]
pub fn sha256_hex_and_base64(data: &[u8]) -> (String, String) {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    (hex::encode(digest), BASE64_STANDARD.encode(digest))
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

    // BTreeMap deduplicates and lexicographically sorts header keys so `signed_headers` & `HeaderMap` never desync (#43).
    let mut all: BTreeMap<String, String> = BTreeMap::new();
    all.insert("host".to_string(), host.to_string());
    all.insert(
        "x-amz-content-sha256".to_string(),
        payload_sha256_hex.to_string(),
    );
    all.insert("x-amz-date".to_string(), amz_date.clone());
    for (k, v) in extra_headers {
        all.insert(k.to_ascii_lowercase(), v.trim().to_string());
    }

    let canonical_headers: String = all.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers: String = all.keys().map(String::as_str).collect::<Vec<_>>().join(";");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let mut aws4_secret = Zeroizing::new(Vec::with_capacity(4 + secret_access_key.len()));
    aws4_secret.extend_from_slice(b"AWS4");
    aws4_secret.extend_from_slice(secret_access_key.as_bytes());

    let k_date = Zeroizing::new(hmac_sha256(&aws4_secret, date_stamp.as_bytes())?);
    let k_region = Zeroizing::new(hmac_sha256(&k_date, region.as_bytes())?);
    let k_service = Zeroizing::new(hmac_sha256(&k_region, b"s3")?);
    let k_signing = Zeroizing::new(hmac_sha256(&k_service, b"aws4_request")?);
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

/// RFC 3986 percent-encoding required by AWS Signature Version 4 query parameters & segments.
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

/// Percent-encodes each `/` segment of an S3 object key while preserving `/` separators (#43).
#[must_use]
pub fn rfc3986_percent_encode_path(path: &str) -> String {
    path.split('/')
        .map(rfc3986_percent_encode)
        .collect::<Vec<_>>()
        .join("/")
}

fn xml_escape_text(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Checks whether an S3 XML payload is an `<Error>` response (which S3 can emit even on HTTP 200 OK
/// during `CompleteMultipartUpload` or `CopyObject`, #120).
pub fn check_s3_xml_error(op: &str, path: &str, xml: &str) -> Result<(), StorageError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut saw_root = false;
    let mut is_error_root = false;
    let mut current_tag: Option<String> = None;
    let mut text_buf = String::new();
    let mut code = String::new();
    let mut message = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if !saw_root {
                    saw_root = true;
                    is_error_root = local == "Error";
                    if !is_error_root {
                        return Ok(());
                    }
                } else {
                    current_tag = Some(local);
                    text_buf.clear();
                }
            }
            Ok(Event::Text(e)) if is_error_root && current_tag.is_some() => {
                let decoded = e
                    .unescape()
                    .map_err(|err| StorageError::Smb(format!("{op} XML unescape failed: {err}")))?;
                text_buf.push_str(&decoded);
            }
            Ok(Event::End(e)) if is_error_root => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                match local.as_str() {
                    "Code" => code = text_buf.trim().to_string(),
                    "Message" => message = text_buf.trim().to_string(),
                    _ => {}
                }
                current_tag = None;
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(StorageError::Smb(format!(
                    "{op} returned malformed XML: {err}"
                )));
            }
            _ => {}
        }
    }

    if is_error_root {
        let detail = if message.is_empty() {
            format!("{op} returned S3 XML error '{code}'")
        } else {
            format!("{op} returned S3 XML error '{code}': {message}")
        };
        return match code.as_str() {
            "AccessDenied" => Err(StorageError::AccessDenied {
                path: path.to_string(),
                detail,
            }),
            "PreconditionFailed" => Err(StorageError::AlreadyExists(path.to_string())),
            "NoSuchKey" | "NoSuchBucket" => Err(StorageError::NotFound(path.to_string())),
            _ => Err(StorageError::Smb(detail)),
        };
    }
    Ok(())
}

/// Validates that an S3 HTTP 200 `CompleteMultipartUpload` or `CopyObject` XML response is NOT an
/// `<Error>` and actually contains `<expected_root>` with a non-empty `<ETag>` (#120).
fn verify_s3_success_result(
    op: &str,
    path: &str,
    xml: &str,
    expected_root: &str,
) -> Result<(), StorageError> {
    check_s3_xml_error(op, path, xml)?;
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut root_matched = false;
    let mut saw_root = false;
    let mut in_etag = false;
    let mut etag = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if !saw_root {
                    saw_root = true;
                    root_matched = local == expected_root;
                } else if local == "ETag" {
                    in_etag = true;
                    etag.clear();
                }
            }
            Ok(Event::Text(e)) if in_etag => {
                let decoded = e
                    .unescape()
                    .map_err(|err| StorageError::Smb(format!("{op} XML unescape failed: {err}")))?;
                etag.push_str(&decoded);
            }
            Ok(Event::End(e)) => {
                if e.local_name().as_ref() == b"ETag" {
                    in_etag = false;
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(StorageError::Smb(format!(
                    "{op} returned malformed XML: {err}"
                )));
            }
            _ => {}
        }
    }
    if !root_matched || etag.trim().is_empty() {
        return Err(StorageError::Smb(format!(
            "{op} response for '{path}' missing expected <{expected_root}> with <ETag>"
        )));
    }
    Ok(())
}

/// Parses an S3 `ListObjectsV2` XML response using namespace-aware `quick-xml` (#43, #120):
/// matches local tag names, propagates XML/unescape errors, rejects `<Error>` payloads and
/// truncated responses without `<NextContinuationToken>`, and filters by `expected_prefix`.
pub fn parse_list_objects_v2_xml(
    xml: &str,
    expected_prefix: &str,
) -> Result<ListObjectsPage, StorageError> {
    check_s3_xml_error("S3 ListObjectsV2", expected_prefix, xml)?;
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut entries = Vec::new();
    let mut is_truncated = false;
    let mut next_token: Option<String> = None;
    let mut saw_root = false;
    let mut open_depth: usize = 0;

    let mut in_common_prefixes = false;
    let mut in_contents = false;
    let mut text_buf = String::new();

    let mut cur_key: Option<String> = None;
    let mut cur_size: u64 = 0;
    let mut cur_modified: Option<DateTime<Utc>> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                saw_root = true;
                open_depth = open_depth.saturating_add(1);
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                text_buf.clear();
                match local.as_str() {
                    "CommonPrefixes" => in_common_prefixes = true,
                    "Contents" => {
                        in_contents = true;
                        cur_key = None;
                        cur_size = 0;
                        cur_modified = None;
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(_)) => {
                saw_root = true;
            }
            Ok(Event::Text(e)) => {
                let decoded = e.unescape().map_err(|err| {
                    StorageError::Smb(format!("S3 ListObjectsV2 XML unescape failed: {err}"))
                })?;
                text_buf.push_str(&decoded);
            }
            Ok(Event::CData(e)) => {
                text_buf.push_str(&String::from_utf8_lossy(e.as_ref()));
            }
            Ok(Event::End(e)) => {
                open_depth = open_depth.saturating_sub(1);
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if in_common_prefixes && local == "Prefix" {
                    if let Some(stripped) = text_buf.strip_prefix(expected_prefix) {
                        let rel = stripped.trim_end_matches('/');
                        if !rel.is_empty() && !rel.contains('/') {
                            entries.push(RemoteEntry {
                                name: rel.to_string(),
                                is_dir: true,
                                size_bytes: 0,
                                modified_at_utc: None,
                            });
                        }
                    }
                } else if in_contents {
                    match local.as_str() {
                        "Key" => cur_key = Some(text_buf.clone()),
                        "Size" => cur_size = text_buf.trim().parse::<u64>().unwrap_or(0),
                        "LastModified" => {
                            cur_modified = DateTime::parse_from_rfc3339(text_buf.trim())
                                .ok()
                                .map(|d| d.with_timezone(&Utc));
                        }
                        "Contents" => {
                            if let Some(raw_key) = cur_key.take()
                                && let Some(rel) = raw_key.strip_prefix(expected_prefix)
                                && !rel.is_empty()
                                && !rel.ends_with('/')
                                && !rel.contains('/')
                            {
                                entries.push(RemoteEntry {
                                    name: rel.to_string(),
                                    is_dir: false,
                                    size_bytes: cur_size,
                                    modified_at_utc: cur_modified,
                                });
                            }
                            in_contents = false;
                        }
                        _ => {}
                    }
                } else {
                    match local.as_str() {
                        "CommonPrefixes" => in_common_prefixes = false,
                        "IsTruncated" => {
                            is_truncated = text_buf.trim().eq_ignore_ascii_case("true")
                        }
                        "NextContinuationToken" if !text_buf.is_empty() => {
                            next_token = Some(text_buf.clone());
                        }
                        _ => {}
                    }
                }
                if local == "CommonPrefixes" {
                    in_common_prefixes = false;
                }
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(StorageError::Smb(format!(
                    "S3 ListObjectsV2 XML parse failed: {err}"
                )));
            }
            _ => {}
        }
    }

    if !saw_root || open_depth != 0 {
        return Err(StorageError::Smb(
            "S3 ListObjectsV2 returned incomplete or truncated XML".to_string(),
        ));
    }

    if is_truncated && next_token.is_none() {
        return Err(StorageError::Smb(
            "S3 ListObjectsV2 returned IsTruncated=true without NextContinuationToken".to_string(),
        ));
    }

    Ok(ListObjectsPage {
        entries,
        next_continuation_token: if is_truncated { next_token } else { None },
    })
}

struct ObjectVersionsPage {
    versions: Vec<ObjectVersionEntry>,
    next_key_marker: Option<String>,
    next_version_id_marker: Option<String>,
}

fn parse_list_object_versions_page_xml(
    xml: &str,
    expected_key: &str,
) -> Result<ObjectVersionsPage, StorageError> {
    check_s3_xml_error("S3 ListObjectVersions", expected_key, xml)?;
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut out = Vec::new();
    let mut saw_root = false;
    let mut open_depth: usize = 0;
    let mut in_block: Option<bool> = None; // Some(false) = Version, Some(true) = DeleteMarker
    let mut text_buf = String::new();
    let mut cur_key: Option<String> = None;
    let mut cur_vid: Option<String> = None;
    let mut is_truncated = false;
    let mut next_key_marker: Option<String> = None;
    let mut next_version_id_marker: Option<String> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                saw_root = true;
                open_depth = open_depth.saturating_add(1);
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                text_buf.clear();
                match local.as_str() {
                    "Version" => {
                        in_block = Some(false);
                        cur_key = None;
                        cur_vid = None;
                    }
                    "DeleteMarker" => {
                        in_block = Some(true);
                        cur_key = None;
                        cur_vid = None;
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(_)) => {
                saw_root = true;
            }
            Ok(Event::Text(e)) => {
                let decoded = e.unescape().map_err(|err| {
                    StorageError::Smb(format!("S3 ListObjectVersions XML unescape failed: {err}"))
                })?;
                text_buf.push_str(&decoded);
            }
            Ok(Event::End(e)) => {
                open_depth = open_depth.saturating_sub(1);
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if let Some(is_dm) = in_block {
                    match local.as_str() {
                        "Key" => cur_key = Some(text_buf.clone()),
                        "VersionId" => cur_vid = Some(text_buf.trim().to_string()),
                        "Version" | "DeleteMarker" => {
                            if let (Some(k), Some(vid)) = (cur_key.take(), cur_vid.take())
                                && k == expected_key
                                && !vid.is_empty()
                                && vid != "null"
                            {
                                out.push(ObjectVersionEntry {
                                    key: k,
                                    version_id: vid,
                                    is_delete_marker: is_dm,
                                });
                            }
                            in_block = None;
                        }
                        _ => {}
                    }
                } else {
                    match local.as_str() {
                        "IsTruncated" => {
                            is_truncated = text_buf.trim().eq_ignore_ascii_case("true");
                        }
                        "NextKeyMarker" if !text_buf.is_empty() => {
                            next_key_marker = Some(text_buf.clone());
                        }
                        "NextVersionIdMarker" if !text_buf.trim().is_empty() => {
                            let v = text_buf.trim().to_string();
                            if v != "null" {
                                next_version_id_marker = Some(v);
                            }
                        }
                        _ => {}
                    }
                }
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(StorageError::Smb(format!(
                    "S3 ListObjectVersions XML parse failed: {err}"
                )));
            }
            _ => {}
        }
    }

    if !saw_root || open_depth != 0 {
        return Err(StorageError::Smb(
            "S3 ListObjectVersions returned incomplete or truncated XML".to_string(),
        ));
    }

    if is_truncated && next_key_marker.is_none() {
        return Err(StorageError::Smb(
            "S3 ListObjectVersions returned IsTruncated=true without NextKeyMarker".to_string(),
        ));
    }

    Ok(ObjectVersionsPage {
        versions: out,
        next_key_marker: if is_truncated { next_key_marker } else { None },
        next_version_id_marker: if is_truncated {
            next_version_id_marker
        } else {
            None
        },
    })
}

/// Parses an S3 `ListObjectVersions` XML response using namespace-aware `quick-xml`,
/// filtering strictly to the exact `expected_key` and skipping `"null"` version IDs (#28, #43, #120).
pub fn parse_list_object_versions_xml(
    xml: &str,
    expected_key: &str,
) -> Result<Vec<ObjectVersionEntry>, StorageError> {
    Ok(parse_list_object_versions_page_xml(xml, expected_key)?.versions)
}

fn parse_single_xml_text(xml: &str, target_local: &str) -> Result<Option<String>, StorageError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut capturing = false;
    let mut buf = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if e.local_name().as_ref() == target_local.as_bytes() {
                    capturing = true;
                    buf.clear();
                }
            }
            Ok(Event::Text(e)) if capturing => {
                let decoded = e.unescape().map_err(|err| {
                    StorageError::Smb(format!(
                        "S3 XML unescape failed for <{target_local}>: {err}"
                    ))
                })?;
                buf.push_str(&decoded);
            }
            Ok(Event::End(e))
                if capturing && e.local_name().as_ref() == target_local.as_bytes() =>
            {
                return Ok(Some(buf));
            }
            Ok(Event::Eof) => return Ok(None),
            Err(err) => {
                return Err(StorageError::Smb(format!(
                    "S3 XML parse failed for <{target_local}>: {err}"
                )));
            }
            _ => {}
        }
    }
}
