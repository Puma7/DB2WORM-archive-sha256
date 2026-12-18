use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::time::Duration;

use db2worm_core::{OperationId, atomic_replace_file, sanitize_identifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::AsyncWriteExt;

use crate::config::{DaemonConfig, UpdateChannel, UpdateConfig};

pub const GITHUB_API_BASE_URL: &str = "https://api.github.com";
pub const MAX_UPDATE_ASSET_BYTES: u64 = 200 * 1024 * 1024;
const MAX_SUMS_BYTES: u64 = 1024 * 1024;
const MAX_RELEASES_JSON_BYTES: u64 = 4 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const MAX_RELEASE_NOTES_CHARS: usize = 4_000;
const HTTP_TIMEOUT_SECS: u64 = 30;
const DOWNLOAD_TIMEOUT_SECS: u64 = 300;

const ALLOWED_DOWNLOAD_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
];

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("Invalid GitHub repository identifier: {0}")]
    InvalidRepo(String),

    #[error("Refusing untrusted update URL: {0}")]
    UntrustedUrl(String),

    #[error("Cannot apply update while {0} backup/restore job(s) are running")]
    BackupInProgress(usize),

    #[error("No matching release found for channel '{0}'")]
    NoMatchingRelease(String),

    #[error("Release '{tag}' does not match requested tag '{expected}'")]
    TagMismatch { expected: String, tag: String },

    #[error("Release '{target}' is not newer than running version '{current}'")]
    NotNewer { current: String, target: String },

    #[error("Release '{0}' is missing a compatible platform installer or SHA256SUMS.txt")]
    MissingAsset(String),

    #[error("Update asset exceeds maximum allowed size ({0} bytes)")]
    AssetTooLarge(u64),

    #[error("SHA-256 verification failed for '{asset}': {detail}")]
    ChecksumMismatch { asset: String, detail: String },

    #[error("HTTP request failed: {0}")]
    Http(String),

    #[error("Update I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreId {
    Numeric(u64),
    Alpha(String),
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::Alpha(_)) => Ordering::Less,
            (Self::Alpha(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::Alpha(a), Self::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<PreId>,
}

impl SemVer {
    #[must_use]
    pub fn is_prerelease(&self) -> bool {
        !self.prerelease.is_empty()
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parses standard SemVer 2.0.0 tags with optional leading `v`/`V` (e.g., `v1.0.0-rc.7` or `1.0.0`).
#[must_use]
pub fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let no_build = stripped.split('+').next().unwrap_or(stripped);
    let (core, pre) = match no_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (no_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let prerelease = match pre {
        Some(p) if !p.is_empty() => {
            if p.split('.').any(str::is_empty) {
                return None;
            }
            p.split('.')
                .map(|seg| match seg.parse::<u64>() {
                    Ok(n) => PreId::Numeric(n),
                    Err(_) => PreId::Alpha(seg.to_ascii_lowercase()),
                })
                .collect()
        }
        Some(_) => return None,
        None => Vec::new(),
    };
    Some(SemVer {
        major,
        minor,
        patch,
        prerelease,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetPlatform {
    WindowsMsi,
    WindowsPortable,
    LinuxTarGz,
}

impl TargetPlatform {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WindowsMsi => "windows_msi",
            Self::WindowsPortable => "windows_portable",
            Self::LinuxTarGz => "linux_tarball",
        }
    }
}

/// Detects whether this daemon runs as a Windows MSI install, Windows portable ZIP, or Linux tarball.
#[must_use]
pub fn detect_platform_install_mode(config_path: &Path) -> TargetPlatform {
    #[cfg(windows)]
    {
        let exe_in_prog_files = std::env::current_exe().ok().is_some_and(|p| {
            let s = p.to_string_lossy().to_ascii_lowercase();
            s.contains("\\program files\\db2worm")
        });
        let cfg_in_prog_data = config_path
            .to_string_lossy()
            .to_ascii_lowercase()
            .contains("\\programdata\\db2worm");
        if exe_in_prog_files || cfg_in_prog_data {
            TargetPlatform::WindowsMsi
        } else {
            TargetPlatform::WindowsPortable
        }
    }
    #[cfg(not(windows))]
    {
        let _ = config_path;
        TargetPlatform::LinuxTarGz
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GitHubAsset {
    pub name: String,
    pub browser_download_url: String,
    #[serde(default)]
    pub size: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GitHubRelease {
    pub tag_name: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub assets: Vec<GitHubAsset>,
}

#[derive(Debug, Clone)]
pub struct SelectedRelease {
    pub release: GitHubRelease,
    pub version: SemVer,
    pub asset: Option<GitHubAsset>,
    pub sha256sums_asset: Option<GitHubAsset>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub channel: UpdateChannel,
    pub repo: String,
    pub update_available: bool,
    pub latest_tag: Option<String>,
    pub latest_name: Option<String>,
    pub is_prerelease: bool,
    pub published_at: Option<String>,
    pub release_url: Option<String>,
    pub release_notes: String,
    pub asset_name: Option<String>,
    pub asset_size_bytes: Option<u64>,
    pub sha256sums_available: bool,
    pub can_auto_install: bool,
    pub install_mode: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateApplyResult {
    pub tag: String,
    pub asset_name: String,
    pub sha256: String,
    pub verified: bool,
    pub downloaded_path: String,
    pub installer_launched: bool,
    pub next_step: String,
}

/// Validates a GitHub `owner/repo` string against path traversal or URL injection.
pub fn validate_github_repo(raw: &str) -> Result<String, UpdateError> {
    let trimmed = raw.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(UpdateError::InvalidRepo(
            "expected 'owner/repo' format".to_string(),
        ));
    };
    let valid_seg = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && !s.contains("..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if !valid_seg(owner) || !valid_seg(name) || name.contains('/') {
        return Err(UpdateError::InvalidRepo(format!(
            "'{trimmed}' contains invalid repository characters"
        )));
    }
    Ok(format!("{owner}/{name}"))
}

/// Enforces HTTPS and strict GitHub host allowlist on release/asset URLs.
pub fn validate_download_url(url: &str, allow_loopback_http: bool) -> Result<(), UpdateError> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|e| UpdateError::UntrustedUrl(format!("malformed URL: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(UpdateError::UntrustedUrl(
            "URL credentials are not allowed".to_string(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| UpdateError::UntrustedUrl("missing host".to_string()))?;
    if allow_loopback_http
        && parsed.scheme() == "http"
        && (host == "127.0.0.1" || host == "localhost")
    {
        return Ok(());
    }
    if parsed.scheme() != "https" {
        return Err(UpdateError::UntrustedUrl(format!(
            "HTTPS is required (got '{}')",
            parsed.scheme()
        )));
    }
    if !ALLOWED_DOWNLOAD_HOSTS
        .iter()
        .any(|allowed| host.eq_ignore_ascii_case(allowed))
    {
        return Err(UpdateError::UntrustedUrl(format!(
            "host '{host}' is not in the GitHub release allowlist"
        )));
    }
    Ok(())
}

/// Selects the highest-version non-draft release matching `channel` and picks platform assets.
#[must_use]
pub fn select_latest_release(
    releases: &[GitHubRelease],
    channel: UpdateChannel,
    platform: TargetPlatform,
) -> Option<SelectedRelease> {
    let mut best: Option<(&GitHubRelease, SemVer)> = None;
    for rel in releases {
        if rel.draft {
            continue;
        }
        let Some(ver) = parse_semver(&rel.tag_name) else {
            continue;
        };
        let is_pre = rel.prerelease || ver.is_prerelease();
        if channel == UpdateChannel::Stable && is_pre {
            continue;
        }
        if best.as_ref().is_none_or(|(_, cur)| ver > *cur) {
            best = Some((rel, ver));
        }
    }
    let (rel, ver) = best?;
    let asset = pick_platform_asset(&rel.assets, platform).cloned();
    let sha256sums_asset = rel
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        .cloned();
    Some(SelectedRelease {
        release: rel.clone(),
        version: ver,
        asset,
        sha256sums_asset,
    })
}

fn pick_platform_asset(assets: &[GitHubAsset], platform: TargetPlatform) -> Option<&GitHubAsset> {
    let by_suffix = |suffix: &str| {
        assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().ends_with(suffix))
    };
    match platform {
        TargetPlatform::WindowsMsi => by_suffix("-windows-x64.msi")
            .or_else(|| by_suffix(".msi"))
            .or_else(|| by_suffix("-windows-x64.zip")),
        TargetPlatform::WindowsPortable => {
            by_suffix("-windows-x64.zip").or_else(|| by_suffix("-windows-x64.msi"))
        }
        TargetPlatform::LinuxTarGz => {
            by_suffix("-linux-x64.tar.gz").or_else(|| by_suffix(".tar.gz"))
        }
    }
}

/// Verifies `actual_sha256_hex` against a standard `sha256sum` manifest (`SHA256SUMS.txt`).
pub fn verify_sha256sums_entry(
    sums_txt: &str,
    asset_name: &str,
    actual_sha256_hex: &str,
) -> Result<(), UpdateError> {
    let expected =
        find_sha256_in_sums(sums_txt, asset_name).ok_or_else(|| UpdateError::ChecksumMismatch {
            asset: asset_name.to_string(),
            detail: "asset entry missing from SHA256SUMS.txt".to_string(),
        })?;
    let actual_norm = actual_sha256_hex.trim().to_ascii_lowercase();
    if expected != actual_norm {
        return Err(UpdateError::ChecksumMismatch {
            asset: asset_name.to_string(),
            detail: format!("expected {expected}, got {actual_norm}"),
        });
    }
    Ok(())
}

fn validate_asset_name(raw: &str) -> Result<&str, UpdateError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(UpdateError::MissingAsset(raw.to_string()));
    }
    Ok(trimmed)
}

fn sanitize_release_url(raw: Option<&str>, repo: &str) -> Option<String> {
    let url = raw?.trim();
    let parsed = reqwest::Url::parse(url).ok()?;
    if parsed.scheme() != "https"
        || !parsed
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("github.com"))
    {
        return None;
    }
    let expected_prefix = format!("/{}/", repo.to_ascii_lowercase());
    if !parsed
        .path()
        .to_ascii_lowercase()
        .starts_with(&expected_prefix)
    {
        return None;
    }
    Some(parsed.to_string())
}

fn find_sha256_in_sums(sums_txt: &str, asset_name: &str) -> Option<String> {
    for line in sums_txt.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(hash) = parts.next().map(str::trim) else {
            continue;
        };
        let Some(rest) = parts.next().map(str::trim) else {
            continue;
        };
        let file = rest.trim_start_matches('*').trim_start_matches("./");
        let base = file.rsplit(['/', '\\']).next().unwrap_or(file);
        if hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
            && base.eq_ignore_ascii_case(asset_name)
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Checks GitHub Releases manually for newer versions on the requested channel.
pub async fn check_for_updates(
    cfg: &UpdateConfig,
    current_version: &str,
    channel_override: Option<UpdateChannel>,
    platform: TargetPlatform,
) -> Result<UpdateCheckResult, UpdateError> {
    check_for_updates_with_base_url(
        cfg,
        current_version,
        channel_override,
        platform,
        GITHUB_API_BASE_URL,
        false,
    )
    .await
}

async fn check_for_updates_with_base_url(
    cfg: &UpdateConfig,
    current_version: &str,
    channel_override: Option<UpdateChannel>,
    platform: TargetPlatform,
    api_base: &str,
    allow_loopback_http: bool,
) -> Result<UpdateCheckResult, UpdateError> {
    let channel = channel_override.unwrap_or(cfg.channel);
    let repo = validate_github_repo(&cfg.repo)?;
    let selected =
        fetch_and_select_release(api_base, &repo, channel, platform, allow_loopback_http).await?;
    let current_ver = parse_semver(current_version);

    let Some(sel) = selected else {
        return Ok(UpdateCheckResult {
            current_version: current_version.to_string(),
            channel,
            repo,
            update_available: false,
            latest_tag: None,
            latest_name: None,
            is_prerelease: false,
            published_at: None,
            release_url: None,
            release_notes: String::new(),
            asset_name: None,
            asset_size_bytes: None,
            sha256sums_available: false,
            can_auto_install: false,
            install_mode: platform.as_str().to_string(),
            summary: format!("No published {} release found yet.", channel.as_str()),
        });
    };

    let update_available = current_ver.as_ref().is_none_or(|cur| sel.version > *cur);
    let is_pre = sel.release.prerelease || sel.version.is_prerelease();
    let notes = truncate_notes(sel.release.body.as_deref().unwrap_or(""));
    let sha_ok = sel.sha256sums_asset.is_some();
    let asset_ok = sel.asset.is_some();
    let can_auto_install = update_available && sha_ok && asset_ok;
    let summary = if update_available {
        format!(
            "Update available: {} (current: v{})",
            sel.release.tag_name,
            current_version.trim_start_matches('v')
        )
    } else {
        format!(
            "Up to date (v{}, latest on {} channel: {})",
            current_version.trim_start_matches('v'),
            channel.as_str(),
            sel.release.tag_name
        )
    };

    let release_url = sanitize_release_url(sel.release.html_url.as_deref(), &repo);
    Ok(UpdateCheckResult {
        current_version: current_version.to_string(),
        channel,
        repo,
        update_available,
        latest_tag: Some(sel.release.tag_name),
        latest_name: sel.release.name,
        is_prerelease: is_pre,
        published_at: sel.release.published_at,
        release_url,
        release_notes: notes,
        asset_name: sel.asset.as_ref().map(|a| a.name.clone()),
        asset_size_bytes: sel.asset.as_ref().map(|a| a.size),
        sha256sums_available: sha_ok,
        can_auto_install,
        install_mode: platform.as_str().to_string(),
        summary,
    })
}

/// Downloads, SHA-256 verifies against `SHA256SUMS.txt`, and stages/applies an update.
pub async fn apply_verified_update(
    cfg: &DaemonConfig,
    config_path: &Path,
    channel_override: Option<UpdateChannel>,
    expected_tag: Option<&str>,
    running_jobs: usize,
) -> Result<UpdateApplyResult, UpdateError> {
    let platform = detect_platform_install_mode(config_path);
    apply_verified_update_with_options(
        cfg,
        env!("CARGO_PKG_VERSION"),
        channel_override,
        expected_tag,
        running_jobs,
        platform,
        GITHUB_API_BASE_URL,
        false,
        MAX_UPDATE_ASSET_BYTES,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn apply_verified_update_with_options(
    cfg: &DaemonConfig,
    current_version: &str,
    channel_override: Option<UpdateChannel>,
    expected_tag: Option<&str>,
    running_jobs: usize,
    platform: TargetPlatform,
    api_base: &str,
    allow_loopback_http: bool,
    max_asset_bytes: u64,
) -> Result<UpdateApplyResult, UpdateError> {
    if running_jobs > 0 {
        return Err(UpdateError::BackupInProgress(running_jobs));
    }
    let channel = channel_override.unwrap_or(cfg.updates.channel);
    let repo = validate_github_repo(&cfg.updates.repo)?;
    let sel = fetch_and_select_release(api_base, &repo, channel, platform, allow_loopback_http)
        .await?
        .ok_or_else(|| UpdateError::NoMatchingRelease(channel.as_str().to_string()))?;

    if let Some(cur) = parse_semver(current_version)
        && sel.version <= cur
    {
        return Err(UpdateError::NotNewer {
            current: current_version.to_string(),
            target: sel.release.tag_name,
        });
    }

    if let Some(exp) = expected_tag.map(str::trim).filter(|s| !s.is_empty())
        && !sel.release.tag_name.eq_ignore_ascii_case(exp)
    {
        return Err(UpdateError::TagMismatch {
            expected: exp.to_string(),
            tag: sel.release.tag_name,
        });
    }

    let asset = sel
        .asset
        .ok_or_else(|| UpdateError::MissingAsset(sel.release.tag_name.clone()))?;
    let sums_asset = sel
        .sha256sums_asset
        .ok_or_else(|| UpdateError::MissingAsset(sel.release.tag_name.clone()))?;

    if asset.size > max_asset_bytes {
        return Err(UpdateError::AssetTooLarge(asset.size));
    }

    validate_download_url(&sums_asset.browser_download_url, allow_loopback_http)?;
    validate_download_url(&asset.browser_download_url, allow_loopback_http)?;

    let safe_tag = sanitize_identifier(&sel.release.tag_name);
    let safe_asset_name = validate_asset_name(&asset.name)?;

    let client = build_http_client(DOWNLOAD_TIMEOUT_SECS, allow_loopback_http)?;
    let sums_resp = client
        .get(&sums_asset.browser_download_url)
        .send()
        .await
        .map_err(|e| UpdateError::Http(format!("downloading SHA256SUMS.txt failed: {e}")))?;
    if !sums_resp.status().is_success() {
        return Err(UpdateError::Http(format!(
            "SHA256SUMS.txt HTTP {}",
            sums_resp.status()
        )));
    }
    let sums_bytes =
        read_response_bytes_capped(sums_resp, MAX_SUMS_BYTES, "SHA256SUMS.txt").await?;
    let sums_txt = String::from_utf8(sums_bytes)
        .map_err(|e| UpdateError::Http(format!("SHA256SUMS.txt is not valid UTF-8: {e}")))?;

    let update_dir = cfg.data_dir.join("updates").join(&safe_tag);
    tokio::fs::create_dir_all(&update_dir).await?;
    let dest_path = update_dir.join(safe_asset_name);
    let tmp_path = update_dir.join(format!(".{safe_asset_name}.{}.part", OperationId::new()));
    let mut tmp_guard = TempPathGuard::new(tmp_path.clone());

    let asset_resp = client
        .get(&asset.browser_download_url)
        .send()
        .await
        .map_err(|e| UpdateError::Http(format!("downloading '{}' failed: {e}", asset.name)))?;
    if !asset_resp.status().is_success() {
        return Err(UpdateError::Http(format!(
            "asset download HTTP {}",
            asset_resp.status()
        )));
    }

    let actual_sha256 =
        download_asset_streaming(asset_resp, &tmp_path, max_asset_bytes, safe_asset_name).await?;
    verify_sha256sums_entry(&sums_txt, safe_asset_name, &actual_sha256)?;
    atomic_replace_file(&tmp_path, &dest_path)?;
    tmp_guard.disarm();

    let (installer_launched, next_step) =
        launch_or_describe_install(platform, &dest_path, &update_dir, !allow_loopback_http)?;

    Ok(UpdateApplyResult {
        tag: sel.release.tag_name,
        asset_name: safe_asset_name.to_string(),
        sha256: actual_sha256,
        verified: true,
        downloaded_path: dest_path.display().to_string(),
        installer_launched,
        next_step,
    })
}

struct TempPathGuard(Option<PathBuf>);

impl TempPathGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

async fn read_response_bytes_capped(
    mut resp: reqwest::Response,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, UpdateError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes
    {
        return Err(UpdateError::AssetTooLarge(len));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| UpdateError::Http(format!("reading '{label}' failed: {e}")))?
    {
        let next_len = (out.len() as u64).saturating_add(chunk.len() as u64);
        if next_len > max_bytes {
            return Err(UpdateError::AssetTooLarge(next_len));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn download_asset_streaming(
    mut resp: reqwest::Response,
    tmp_path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<String, UpdateError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes
    {
        return Err(UpdateError::AssetTooLarge(len));
    }
    #[cfg(unix)]
    let mut file = {
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        opts.open(tmp_path).await?
    };
    #[cfg(not(unix))]
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)
        .await?;

    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| UpdateError::Http(format!("reading '{label}' failed: {e}")))?
    {
        written = written.saturating_add(chunk.len() as u64);
        if written > max_bytes {
            return Err(UpdateError::AssetTooLarge(written));
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await?;
    }
    file.sync_all().await?;
    Ok(hex::encode(hasher.finalize()))
}

fn posix_shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

#[cfg(any(windows, test))]
fn strip_verbatim_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

#[cfg(any(windows, test))]
fn resolve_windows_msiexec() -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    PathBuf::from(root).join("System32").join("msiexec.exe")
}

fn launch_or_describe_install(
    platform: TargetPlatform,
    asset_path: &Path,
    update_dir: &Path,
    allow_spawn_installer: bool,
) -> Result<(bool, String), UpdateError> {
    match platform {
        TargetPlatform::WindowsMsi => {
            #[cfg(windows)]
            if allow_spawn_installer
                && asset_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("msi"))
            {
                let abs_asset = std::fs::canonicalize(asset_path)
                    .map(|p| strip_verbatim_path(&p))
                    .unwrap_or_else(|_| strip_verbatim_path(asset_path));
                let abs_log = std::fs::canonicalize(update_dir)
                    .map(|p| strip_verbatim_path(&p).join("msi-update.log"))
                    .unwrap_or_else(|_| strip_verbatim_path(&update_dir.join("msi-update.log")));
                std::process::Command::new(resolve_windows_msiexec())
                    .arg("/i")
                    .arg(&abs_asset)
                    .arg("/qn")
                    .arg("/norestart")
                    .arg("/l*v")
                    .arg(&abs_log)
                    .spawn()?;
                return Ok((
                    true,
                    format!(
                        "Windows MSI upgrade launched in background (log: {}). The DB2WORM service will restart automatically in ~15 seconds — reload this page shortly.",
                        abs_log.display()
                    ),
                ));
            }
            let _ = (update_dir, allow_spawn_installer);
            Ok((
                false,
                format!(
                    "Verified MSI package saved at '{}'. Run it as Administrator to complete the upgrade.",
                    asset_path.display()
                ),
            ))
        }
        TargetPlatform::WindowsPortable => Ok((
            false,
            format!(
                "Verified portable ZIP saved at '{}'. Stop DB2WORM, extract the updated binaries over your portable folder, and start Start-DB2WORM.cmd.",
                asset_path.display()
            ),
        )),
        TargetPlatform::LinuxTarGz => {
            let quoted = posix_shell_single_quote(&asset_path.display().to_string());
            Ok((
                false,
                format!(
                    "Verified Linux archive saved at '{}'. Apply as root: d=$(mktemp -d) && tar -xzf {quoted} -C \"$d\" && sudo \"$d/install.sh\"; rm -rf \"$d\"",
                    asset_path.display()
                ),
            ))
        }
    }
}

async fn fetch_and_select_release(
    api_base: &str,
    repo: &str,
    channel: UpdateChannel,
    platform: TargetPlatform,
    allow_loopback_http: bool,
) -> Result<Option<SelectedRelease>, UpdateError> {
    let releases = fetch_github_releases(api_base, repo, allow_loopback_http).await?;
    if let Some(sel) = select_latest_release(&releases, channel, platform) {
        return Ok(Some(sel));
    }
    if channel == UpdateChannel::Stable
        && let Some(latest) =
            fetch_github_latest_release(api_base, repo, allow_loopback_http).await?
    {
        return Ok(select_latest_release(&[latest], channel, platform));
    }
    Ok(None)
}

async fn fetch_github_releases(
    api_base: &str,
    repo: &str,
    allow_loopback_http: bool,
) -> Result<Vec<GitHubRelease>, UpdateError> {
    let url = format!(
        "{}/repos/{repo}/releases?per_page=100",
        api_base.trim_end_matches('/')
    );
    validate_download_url(&url, allow_loopback_http)?;
    let client = build_http_client(HTTP_TIMEOUT_SECS, allow_loopback_http)?;
    let resp = client
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| UpdateError::Http(format!("GitHub Releases API unreachable: {e}")))?;
    if !resp.status().is_success() {
        return Err(UpdateError::Http(format!(
            "GitHub Releases API returned HTTP {}",
            resp.status()
        )));
    }
    let body = read_response_bytes_capped(resp, MAX_RELEASES_JSON_BYTES, "releases.json").await?;
    serde_json::from_slice::<Vec<GitHubRelease>>(&body)
        .map_err(|e| UpdateError::Http(format!("invalid GitHub Releases JSON: {e}")))
}

async fn fetch_github_latest_release(
    api_base: &str,
    repo: &str,
    allow_loopback_http: bool,
) -> Result<Option<GitHubRelease>, UpdateError> {
    let url = format!(
        "{}/repos/{repo}/releases/latest",
        api_base.trim_end_matches('/')
    );
    validate_download_url(&url, allow_loopback_http)?;
    let client = build_http_client(HTTP_TIMEOUT_SECS, allow_loopback_http)?;
    let resp = client
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| UpdateError::Http(format!("GitHub latest release API unreachable: {e}")))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(UpdateError::Http(format!(
            "GitHub latest release API returned HTTP {}",
            resp.status()
        )));
    }
    let body =
        read_response_bytes_capped(resp, MAX_RELEASES_JSON_BYTES, "latest-release.json").await?;
    let rel = serde_json::from_slice::<GitHubRelease>(&body)
        .map_err(|e| UpdateError::Http(format!("invalid GitHub latest release JSON: {e}")))?;
    Ok(Some(rel))
}

fn build_http_client(
    timeout_secs: u64,
    allow_loopback_http: bool,
) -> Result<reqwest::Client, UpdateError> {
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error("too many HTTP redirects");
        }
        if let Err(err) = validate_download_url(attempt.url().as_str(), allow_loopback_http) {
            return attempt.error(err);
        }
        attempt.follow()
    });
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(policy)
        .user_agent(format!("DB2WORM/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| UpdateError::Http(format!("HTTP client init failed: {e}")))
}

fn truncate_notes(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= MAX_RELEASE_NOTES_CHARS {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(MAX_RELEASE_NOTES_CHARS).collect();
    out.push_str("\n…");
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::response::Redirect;
    use axum::routing::get;

    #[test]
    fn semver_parsing_and_ordering_matches_semver_2() {
        let rc2 = parse_semver("v1.0.0-rc.2").expect("rc2");
        let rc10 = parse_semver("1.0.0-rc.10").expect("rc10");
        let stable = parse_semver("V1.0.0").expect("stable");
        let beta = parse_semver("v1.0.0-beta.1").expect("beta");
        let alpha_num = parse_semver("v1.0.0-1").expect("num pre");
        let next_rc = parse_semver("v1.0.1-rc.1+build.5").expect("next rc");

        assert!(beta < rc2);
        assert!(alpha_num < beta);
        assert!(beta > alpha_num);
        assert_eq!(
            PreId::Alpha("rc".to_string()).partial_cmp(&PreId::Numeric(1)),
            Some(Ordering::Greater)
        );
        assert!(rc2 < rc10);
        assert!(rc10 < stable);
        assert!(stable > rc10);
        assert!(stable < next_rc);
        assert!(rc2.is_prerelease());
        assert!(!stable.is_prerelease());
        assert_eq!(
            stable.cmp(&parse_semver("1.0.0").expect("eq")),
            Ordering::Equal
        );
        assert_eq!(rc2.partial_cmp(&rc10), Some(Ordering::Less));
        assert!(parse_semver("1.0").is_none());
        assert!(parse_semver("1.0.0.1").is_none());
        assert!(parse_semver("v1.0.0-").is_none());
        assert!(parse_semver("v1.0.0-rc..1").is_none());
        assert!(parse_semver("v1.0.0-.1").is_none());
    }

    #[test]
    fn repo_url_and_sha256sums_validation_enforce_security_barriers() {
        assert_eq!(
            validate_github_repo(" Puma7/DB2WORM ").expect("valid repo"),
            "Puma7/DB2WORM"
        );
        assert!(validate_github_repo("noslash").is_err());
        assert!(validate_github_repo("a/b/c").is_err());
        assert!(validate_github_repo("../evil/repo").is_err());

        assert!(
            validate_download_url("https://api.github.com/repos/Puma7/DB2WORM/releases", false)
                .is_ok()
        );
        assert!(
            validate_download_url("https://objects.githubusercontent.com/file.msi", false).is_ok()
        );
        assert!(validate_download_url("http://github.com/file.msi", false).is_err());
        assert!(validate_download_url("https://evil.example.com/file.msi", false).is_err());
        assert!(validate_download_url("https://user:pass@github.com/file.msi", false).is_err());
        assert!(validate_download_url("data:text/plain,hello", false).is_err());
        assert!(validate_download_url("not-a-url", false).is_err());
        assert!(validate_download_url("http://127.0.0.1:9999/test", true).is_ok());

        assert_eq!(
            validate_asset_name("db2worm-v1.0.0-linux-x64.tar.gz").expect("valid asset"),
            "db2worm-v1.0.0-linux-x64.tar.gz"
        );
        assert!(validate_asset_name("").is_err());
        assert!(validate_asset_name(".hidden.msi").is_err());
        assert!(validate_asset_name("a..b.msi").is_err());
        assert!(validate_asset_name("bad'name.tar.gz").is_err());
        assert!(validate_asset_name("bad name.tar.gz").is_err());

        assert_eq!(
            sanitize_release_url(
                Some("https://github.com/Puma7/DB2WORM/releases/tag/v1.0.0"),
                "Puma7/DB2WORM"
            )
            .as_deref(),
            Some("https://github.com/Puma7/DB2WORM/releases/tag/v1.0.0")
        );
        assert!(sanitize_release_url(Some("javascript:alert(1)"), "Puma7/DB2WORM").is_none());
        assert!(
            sanitize_release_url(
                Some("https://github.com/Other/Repo/releases/tag/v1.0.0"),
                "Puma7/DB2WORM"
            )
            .is_none()
        );
        assert!(
            sanitize_release_url(Some("https://evil.example/Puma7/DB2WORM"), "Puma7/DB2WORM")
                .is_none()
        );

        let hash = "a".repeat(64);
        // Single-token header line must be skipped, not abort scanning.
        let sums = format!("# comment\nSHA256SUMS\n{hash}  ./db2worm-v1.0.0-linux-x64.tar.gz\n");
        assert!(
            verify_sha256sums_entry(
                &sums,
                "db2worm-v1.0.0-linux-x64.tar.gz",
                &hash.to_uppercase()
            )
            .is_ok()
        );
        assert!(
            verify_sha256sums_entry(&sums, "db2worm-v1.0.0-linux-x64.tar.gz", &"b".repeat(64))
                .is_err()
        );
        assert!(verify_sha256sums_entry(&sums, "other.msi", &hash).is_err());

        assert_eq!(
            strip_verbatim_path(Path::new(r"\\?\C:\ProgramData\DB2WORM\up.msi")),
            PathBuf::from(r"C:\ProgramData\DB2WORM\up.msi")
        );
        assert_eq!(
            strip_verbatim_path(Path::new(r"\\?\UNC\nas\share\up.msi")),
            PathBuf::from(r"\\nas\share\up.msi")
        );
        assert!(
            resolve_windows_msiexec()
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with("msiexec.exe")
        );
        assert_eq!(posix_shell_single_quote("a'b"), "'a'\"'\"'b'");

        let long = "x".repeat(MAX_RELEASE_NOTES_CHARS + 50);
        let trunc = truncate_notes(&long);
        assert!(trunc.ends_with('…'));
        assert!(trunc.chars().count() <= MAX_RELEASE_NOTES_CHARS + 2);
    }

    #[test]
    fn channel_selection_and_platform_matching() {
        let mk_rel = |tag: &str, pre: bool, draft: bool| GitHubRelease {
            tag_name: tag.to_string(),
            name: Some(tag.to_string()),
            prerelease: pre,
            draft,
            published_at: Some("2026-12-17T12:00:00Z".to_string()),
            html_url: Some(format!(
                "https://github.com/Puma7/DB2WORM/releases/tag/{tag}"
            )),
            body: Some("Notes".to_string()),
            assets: vec![
                GitHubAsset {
                    name: format!("db2worm-{tag}-windows-x64.msi"),
                    browser_download_url: format!(
                        "https://github.com/Puma7/DB2WORM/releases/download/{tag}/db2worm-{tag}-windows-x64.msi"
                    ),
                    size: 1024,
                },
                GitHubAsset {
                    name: format!("db2worm-{tag}-windows-x64.zip"),
                    browser_download_url: format!(
                        "https://github.com/Puma7/DB2WORM/releases/download/{tag}/db2worm-{tag}-windows-x64.zip"
                    ),
                    size: 1024,
                },
                GitHubAsset {
                    name: format!("db2worm-{tag}-linux-x64.tar.gz"),
                    browser_download_url: format!(
                        "https://github.com/Puma7/DB2WORM/releases/download/{tag}/db2worm-{tag}-linux-x64.tar.gz"
                    ),
                    size: 1024,
                },
                GitHubAsset {
                    name: "SHA256SUMS.txt".to_string(),
                    browser_download_url: format!(
                        "https://github.com/Puma7/DB2WORM/releases/download/{tag}/SHA256SUMS.txt"
                    ),
                    size: 128,
                },
            ],
        };
        let list = vec![
            mk_rel("v1.0.0-rc.8", true, false),
            mk_rel("v2.0.0", false, true), // draft ignored
            mk_rel("not-semver", false, false),
            mk_rel("v0.9.5", false, false),
        ];
        let stable =
            select_latest_release(&list, UpdateChannel::Stable, TargetPlatform::WindowsMsi)
                .expect("stable");
        assert_eq!(stable.release.tag_name, "v0.9.5");
        assert!(stable.asset.expect("msi").name.ends_with(".msi"));

        let rc = select_latest_release(
            &list,
            UpdateChannel::Prerelease,
            TargetPlatform::WindowsPortable,
        )
        .expect("rc");
        assert_eq!(rc.release.tag_name, "v1.0.0-rc.8");
        assert!(rc.asset.expect("zip").name.ends_with(".zip"));

        let linux =
            select_latest_release(&list, UpdateChannel::Prerelease, TargetPlatform::LinuxTarGz)
                .expect("linux");
        assert!(linux.asset.expect("tar").name.ends_with(".tar.gz"));

        // Fallback asset matching when preferred suffix is absent.
        let zip_only = vec![GitHubRelease {
            tag_name: "v1.0.0".to_string(),
            name: None,
            prerelease: false,
            draft: false,
            published_at: None,
            html_url: None,
            body: None,
            assets: vec![GitHubAsset {
                name: "db2worm-v1.0.0-windows-x64.zip".to_string(),
                browser_download_url: "https://github.com/Puma7/DB2WORM/releases/download/v1.0.0/db2worm-v1.0.0-windows-x64.zip".to_string(),
                size: 512,
            }],
        }];
        let msi_fb =
            select_latest_release(&zip_only, UpdateChannel::Stable, TargetPlatform::WindowsMsi)
                .expect("msi fallback to zip");
        assert!(msi_fb.asset.expect("zip").name.ends_with(".zip"));

        let msi_only = vec![GitHubRelease {
            tag_name: "v1.0.0".to_string(),
            name: None,
            prerelease: false,
            draft: false,
            published_at: None,
            html_url: None,
            body: None,
            assets: vec![
                GitHubAsset {
                    name: "custom.msi".to_string(),
                    browser_download_url: "https://github.com/Puma7/DB2WORM/releases/download/v1.0.0/custom.msi".to_string(),
                    size: 512,
                },
                GitHubAsset {
                    name: "db2worm-v1.0.0-windows-x64.msi".to_string(),
                    browser_download_url: "https://github.com/Puma7/DB2WORM/releases/download/v1.0.0/db2worm-v1.0.0-windows-x64.msi".to_string(),
                    size: 512,
                },
                GitHubAsset {
                    name: "alt.tar.gz".to_string(),
                    browser_download_url: "https://github.com/Puma7/DB2WORM/releases/download/v1.0.0/alt.tar.gz".to_string(),
                    size: 512,
                },
            ],
        }];
        assert!(
            select_latest_release(
                &msi_only,
                UpdateChannel::Stable,
                TargetPlatform::WindowsPortable
            )
            .expect("portable fallback")
            .asset
            .expect("msi")
            .name
            .ends_with(".msi")
        );
        assert_eq!(
            select_latest_release(&msi_only, UpdateChannel::Stable, TargetPlatform::LinuxTarGz)
                .expect("linux fallback")
                .asset
                .expect("tar.gz")
                .name,
            "alt.tar.gz"
        );

        assert_eq!(TargetPlatform::WindowsMsi.as_str(), "windows_msi");
        assert_eq!(TargetPlatform::WindowsPortable.as_str(), "windows_portable");
        assert_eq!(TargetPlatform::LinuxTarGz.as_str(), "linux_tarball");
        let _ = detect_platform_install_mode(Path::new("/etc/db2worm/db2worm.toml"));
    }

    #[tokio::test]
    async fn mock_github_check_and_verified_download_enforce_sha256_and_job_lock() {
        let payload = b"db2worm-verified-update-payload-v1.0.0-rc.9";
        let good_sha = hex::encode(Sha256::digest(payload));
        let bad_sha = "0".repeat(64);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let base = format!("http://{addr}");

        let rel_json = serde_json::json!([
            {
                "tag_name": "v1.0.0-rc.9",
                "name": "DB2WORM v1.0.0-rc.9",
                "prerelease": true,
                "draft": false,
                "published_at": "2026-12-17T20:00:00Z",
                "html_url": "https://github.com/Puma7/DB2WORM/releases/tag/v1.0.0-rc.9",
                "body": "Includes Secret Vault & Manual Updater",
                "assets": [
                    {
                        "name": "db2worm-v1.0.0-rc.9-linux-x64.tar.gz",
                        "browser_download_url": format!("{base}/dl/linux.tar.gz"),
                        "size": payload.len()
                    },
                    {
                        "name": "db2worm-v1.0.0-rc.9-windows-x64.msi",
                        "browser_download_url": format!("{base}/dl/win.msi"),
                        "size": payload.len()
                    },
                    {
                        "name": "db2worm-v1.0.0-rc.9-windows-x64.zip",
                        "browser_download_url": format!("{base}/dl/win.zip"),
                        "size": payload.len()
                    },
                    {
                        "name": "SHA256SUMS.txt",
                        "browser_download_url": format!("{base}/dl/SHA256SUMS.txt"),
                        "size": 200
                    }
                ]
            }
        ])
        .to_string();
        let bad_rel_json = rel_json.replace("/dl/SHA256SUMS.txt", "/dl/SHA256SUMS_BAD.txt");

        let good_sums = format!(
            "{good_sha}  db2worm-v1.0.0-rc.9-linux-x64.tar.gz\n{good_sha}  db2worm-v1.0.0-rc.9-windows-x64.msi\n{good_sha}  db2worm-v1.0.0-rc.9-windows-x64.zip\n"
        );
        let bad_sums = format!("{bad_sha}  db2worm-v1.0.0-rc.9-linux-x64.tar.gz\n");

        let app = Router::new()
            .route(
                "/repos/Puma7/DB2WORM/releases",
                get({
                    let body = rel_json.clone();
                    move || async move { body.clone() }
                }),
            )
            .route(
                "/repos/Puma7/BADSHA/releases",
                get({
                    let body = bad_rel_json.clone();
                    move || async move { body.clone() }
                }),
            )
            .route("/repos/Puma7/EMPTY/releases", get(|| async { "[]" }))
            .route(
                "/repos/Puma7/ERR500/releases",
                get(|| async { (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "boom") }),
            )
            .route(
                "/repos/Puma7/BADJSON/releases",
                get(|| async { "not-json" }),
            )
            .route(
                "/repos/Puma7/NOASSET/releases",
                get(|| async {
                    serde_json::json!([{
                        "tag_name": "v2.0.0",
                        "prerelease": false,
                        "draft": false,
                        "assets": []
                    }])
                    .to_string()
                }),
            )
            .route(
                "/repos/Puma7/NOSUMS/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [{
                                    "name": "db2worm-v2.0.0-linux-x64.tar.gz",
                                    "browser_download_url": format!("{b}/dl/linux.tar.gz"),
                                    "size": 100
                                }]
                            }])
                            .to_string()
                        }
                    }
                }),
            )
            .route(
                "/repos/Puma7/TOOBIG/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [
                                    {
                                        "name": "db2worm-v2.0.0-linux-x64.tar.gz",
                                        "browser_download_url": format!("{b}/dl/linux.tar.gz"),
                                        "size": MAX_UPDATE_ASSET_BYTES + 1
                                    },
                                    {
                                        "name": "SHA256SUMS.txt",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt"),
                                        "size": 100
                                    }
                                ]
                            }])
                            .to_string()
                        }
                    }
                }),
            )
            .route(
                "/repos/Puma7/SUMS404/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [
                                    {
                                        "name": "db2worm-v2.0.0-linux-x64.tar.gz",
                                        "browser_download_url": format!("{b}/dl/linux.tar.gz"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt",
                                        "browser_download_url": format!("{b}/dl/missing-sums"),
                                        "size": 100
                                    }
                                ]
                            }])
                            .to_string()
                        }
                    }
                }),
            )
            .route(
                "/repos/Puma7/DL500/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [
                                    {
                                        "name": "db2worm-v2.0.0-linux-x64.tar.gz",
                                        "browser_download_url": format!("{b}/dl/broken-asset"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt"),
                                        "size": 100
                                    }
                                ]
                            }])
                            .to_string()
                        }
                    }
                }),
            )
            .route(
                "/dl/broken-asset",
                get(|| async { (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "dl fail") }),
            )
            .route(
                "/dl/linux.tar.gz",
                get(move || async move { payload.as_slice() }),
            )
            .route(
                "/dl/win.msi",
                get(move || async move { payload.as_slice() }),
            )
            .route(
                "/dl/win.zip",
                get(move || async move { payload.as_slice() }),
            )
            .route(
                "/dl/SHA256SUMS.txt",
                get(move || async move { good_sums.clone() }),
            )
            .route(
                "/dl/SHA256SUMS_BAD.txt",
                get(move || async move { bad_sums.clone() }),
            )
            .route(
                "/repos/Puma7/LATEST_FALLBACK/releases",
                get({
                    let body = rel_json.clone();
                    move || async move { body.clone() }
                }),
            )
            .route(
                "/repos/Puma7/LATEST_FALLBACK/releases/latest",
                get(|| async {
                    serde_json::json!({
                        "tag_name": "v0.9.9",
                        "name": "DB2WORM v0.9.9",
                        "prerelease": false,
                        "draft": false,
                        "html_url": "https://github.com/Puma7/LATEST_FALLBACK/releases/tag/v0.9.9",
                        "assets": []
                    })
                    .to_string()
                }),
            )
            .route(
                "/repos/Puma7/REDIR_EVIL/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [
                                    {
                                        "name": "db2worm-v2.0.0-linux-x64.tar.gz",
                                        "browser_download_url": format!("{b}/dl/evil-redirect"),
                                        "size": 100
                                    },
                                    {
                                        "name": "SHA256SUMS.txt",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt"),
                                        "size": 100
                                    }
                                ]
                            }])
                            .to_string()
                        }
                    }
                }),
            )
            .route(
                "/dl/evil-redirect",
                get(|| async { Redirect::temporary("https://evil.example.com/payload.tar.gz") }),
            )
            .route(
                "/repos/Puma7/STREAM_OVERFLOW/releases",
                get({
                    let b = base.clone();
                    move || {
                        let b = b.clone();
                        async move {
                            serde_json::json!([{
                                "tag_name": "v2.0.0",
                                "prerelease": false,
                                "draft": false,
                                "assets": [
                                    {
                                        "name": "db2worm-v2.0.0-linux-x64.tar.gz",
                                        "browser_download_url": format!("{b}/dl/linux.tar.gz"),
                                        "size": 5
                                    },
                                    {
                                        "name": "SHA256SUMS.txt",
                                        "browser_download_url": format!("{b}/dl/SHA256SUMS.txt"),
                                        "size": 100
                                    }
                                ]
                            }])
                            .to_string()
                        }
                    }
                }),
            );

        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ucfg = UpdateConfig::default();

        // 1. Stable channel sees no stable release yet (only rc.9 exists, /releases/latest 404s).
        let stable_res = check_for_updates_with_base_url(
            &ucfg,
            "1.0.0-rc.7",
            Some(UpdateChannel::Stable),
            TargetPlatform::LinuxTarGz,
            &base,
            true,
        )
        .await
        .expect("stable check");
        assert!(!stable_res.update_available);
        assert!(stable_res.latest_tag.is_none());

        // 1b. Stable channel falls back to /releases/latest when /releases only holds prereleases.
        let latest_fb_cfg = UpdateConfig {
            channel: UpdateChannel::Stable,
            repo: "Puma7/LATEST_FALLBACK".to_string(),
        };
        let fb_res = check_for_updates_with_base_url(
            &latest_fb_cfg,
            "0.9.0",
            Some(UpdateChannel::Stable),
            TargetPlatform::LinuxTarGz,
            &base,
            true,
        )
        .await
        .expect("stable latest fallback");
        assert!(fb_res.update_available);
        assert_eq!(fb_res.latest_tag.as_deref(), Some("v0.9.9"));

        // 2. Prerelease channel detects v1.0.0-rc.9 > 1.0.0-rc.7.
        let rc_res = check_for_updates_with_base_url(
            &ucfg,
            "1.0.0-rc.7",
            Some(UpdateChannel::Prerelease),
            TargetPlatform::LinuxTarGz,
            &base,
            true,
        )
        .await
        .expect("rc check");
        assert!(rc_res.update_available);
        assert!(rc_res.can_auto_install);
        assert_eq!(rc_res.latest_tag.as_deref(), Some("v1.0.0-rc.9"));

        // 3. Already at v1.0.0-rc.9 reports up-to-date.
        let same_res = check_for_updates_with_base_url(
            &ucfg,
            "1.0.0-rc.9",
            Some(UpdateChannel::Prerelease),
            TargetPlatform::LinuxTarGz,
            &base,
            true,
        )
        .await
        .expect("same check");
        assert!(!same_res.update_available);

        // 4. Applying while jobs are running is blocked.
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        cfg.updates.channel = UpdateChannel::Prerelease;
        let busy = apply_verified_update_with_options(
            &cfg,
            "1.0.0-rc.7",
            None,
            Some("v1.0.0-rc.9"),
            1,
            TargetPlatform::LinuxTarGz,
            &base,
            true,
            MAX_UPDATE_ASSET_BYTES,
        )
        .await;
        assert!(matches!(busy, Err(UpdateError::BackupInProgress(1))));

        // 4b. Downgrade / same-version apply is rejected.
        let downgrade = apply_verified_update_with_options(
            &cfg,
            "1.0.0-rc.9",
            Some(UpdateChannel::Prerelease),
            Some("v1.0.0-rc.9"),
            0,
            TargetPlatform::LinuxTarGz,
            &base,
            true,
            MAX_UPDATE_ASSET_BYTES,
        )
        .await;
        assert!(matches!(downgrade, Err(UpdateError::NotNewer { .. })));

        // 5. Tag mismatch rejected.
        let mismatch = apply_verified_update_with_options(
            &cfg,
            "1.0.0-rc.7",
            None,
            Some("v9.9.9"),
            0,
            TargetPlatform::LinuxTarGz,
            &base,
            true,
            MAX_UPDATE_ASSET_BYTES,
        )
        .await;
        assert!(matches!(mismatch, Err(UpdateError::TagMismatch { .. })));

        // 6. Verified download succeeds across Linux, Windows MSI & Windows Portable modes.
        for platform in [
            TargetPlatform::LinuxTarGz,
            TargetPlatform::WindowsMsi,
            TargetPlatform::WindowsPortable,
        ] {
            let applied = apply_verified_update_with_options(
                &cfg,
                "1.0.0-rc.7",
                Some(UpdateChannel::Prerelease),
                Some("v1.0.0-rc.9"),
                0,
                platform,
                &base,
                true,
                MAX_UPDATE_ASSET_BYTES,
            )
            .await
            .expect("verified apply");
            assert!(applied.verified);
            assert_eq!(applied.sha256, good_sha);
            assert!(Path::new(&applied.downloaded_path).exists());
            if platform == TargetPlatform::LinuxTarGz {
                assert!(applied.next_step.contains("mktemp -d"));
                assert!(!applied.next_step.contains("/tmp/db2worm-upd"));
            }
        }

        // 6b. Streaming size cap rejects oversized payload mid-stream and cleans temp file.
        cfg.updates.repo = "Puma7/STREAM_OVERFLOW".to_string();
        let too_large_stream = apply_verified_update_with_options(
            &cfg,
            "1.0.0-rc.7",
            Some(UpdateChannel::Stable),
            Some("v2.0.0"),
            0,
            TargetPlatform::LinuxTarGz,
            &base,
            true,
            16,
        )
        .await;
        assert!(matches!(
            too_large_stream,
            Err(UpdateError::AssetTooLarge(_))
        ));
        cfg.updates.repo = "Puma7/DB2WORM".to_string();

        // 6c. HTTP redirect to an untrusted host is blocked by the custom redirect policy.
        cfg.updates.repo = "Puma7/REDIR_EVIL".to_string();
        let redir = apply_verified_update_with_options(
            &cfg,
            "1.0.0-rc.7",
            Some(UpdateChannel::Stable),
            None,
            0,
            TargetPlatform::LinuxTarGz,
            &base,
            true,
            MAX_UPDATE_ASSET_BYTES,
        )
        .await;
        assert!(matches!(redir, Err(UpdateError::Http(_))));

        // 7. Bad SHA-256 deletes temporary file and fails cleanly.
        cfg.updates.repo = "Puma7/BADSHA".to_string();
        let bad = apply_verified_update_with_options(
            &cfg,
            "1.0.0-rc.7",
            Some(UpdateChannel::Prerelease),
            None,
            0,
            TargetPlatform::LinuxTarGz,
            &base,
            true,
            MAX_UPDATE_ASSET_BYTES,
        )
        .await;
        assert!(matches!(bad, Err(UpdateError::ChecksumMismatch { .. })));

        // 8. Empty releases returns NoMatchingRelease on apply.
        cfg.updates.repo = "Puma7/EMPTY".to_string();
        let none = apply_verified_update_with_options(
            &cfg,
            "1.0.0-rc.7",
            Some(UpdateChannel::Prerelease),
            None,
            0,
            TargetPlatform::LinuxTarGz,
            &base,
            true,
            MAX_UPDATE_ASSET_BYTES,
        )
        .await;
        assert!(matches!(none, Err(UpdateError::NoMatchingRelease(_))));

        // 9. Error branches: HTTP 500, invalid JSON, missing asset, missing SHA256SUMS, oversized asset, 404 sums, 500 download.
        let mut err_ucfg = UpdateConfig {
            channel: UpdateChannel::Stable,
            repo: "Puma7/ERR500".to_string(),
        };
        assert!(matches!(
            check_for_updates_with_base_url(
                &err_ucfg,
                "1.0.0",
                None,
                TargetPlatform::LinuxTarGz,
                &base,
                true
            )
            .await,
            Err(UpdateError::Http(_))
        ));
        err_ucfg.repo = "Puma7/BADJSON".to_string();
        assert!(matches!(
            check_for_updates_with_base_url(
                &err_ucfg,
                "1.0.0",
                None,
                TargetPlatform::LinuxTarGz,
                &base,
                true
            )
            .await,
            Err(UpdateError::Http(_))
        ));

        for (repo, expect_kind) in [
            ("Puma7/NOASSET", "missing"),
            ("Puma7/NOSUMS", "missing"),
            ("Puma7/TOOBIG", "toobig"),
            ("Puma7/SUMS404", "http"),
            ("Puma7/DL500", "http"),
        ] {
            cfg.updates.repo = repo.to_string();
            let res = apply_verified_update_with_options(
                &cfg,
                "1.0.0-rc.7",
                Some(UpdateChannel::Stable),
                None,
                0,
                TargetPlatform::LinuxTarGz,
                &base,
                true,
                MAX_UPDATE_ASSET_BYTES,
            )
            .await;
            match expect_kind {
                "missing" => assert!(matches!(res, Err(UpdateError::MissingAsset(_))), "{repo}"),
                "toobig" => assert!(matches!(res, Err(UpdateError::AssetTooLarge(_))), "{repo}"),
                _ => assert!(matches!(res, Err(UpdateError::Http(_))), "{repo}"),
            }
        }

        // 10. Public wrappers reject invalid repo / active jobs before any network call.
        let bad_repo_cfg = UpdateConfig {
            channel: UpdateChannel::Stable,
            repo: "invalid-no-slash".to_string(),
        };
        assert!(matches!(
            check_for_updates(&bad_repo_cfg, "1.0.0", None, TargetPlatform::LinuxTarGz).await,
            Err(UpdateError::InvalidRepo(_))
        ));
        assert!(matches!(
            apply_verified_update(&cfg, Path::new("/etc/db2worm/db2worm.toml"), None, None, 2)
                .await,
            Err(UpdateError::BackupInProgress(2))
        ));

        srv.abort();
    }
}
