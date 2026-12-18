use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use db2worm_core::{OperationId, SecretString, atomic_replace_file};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

pub const VAULT_FILE_NAME: &str = "secrets.enc.json";
pub const VAULT_KEY_FILE_NAME: &str = ".vault.key";
const VAULT_LOCK_FILE_NAME: &str = ".vault.lock";

const VAULT_FORMAT_VERSION: u8 = 1;
const MASTER_KEY_LEN: usize = 32;
const VAULT_AAD: &[u8] = b"db2worm-secret-vault-v1";

static VAULT_IO_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("Invalid secret key name: {0}")]
    InvalidKey(String),

    #[error("Secret value must not be empty")]
    EmptyValue,

    #[error("Secret vault I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Secret vault data is corrupt or unsupported: {0}")]
    Corrupt(String),

    #[error("Secret vault encryption/decryption failed (wrong key or tampered file)")]
    Crypto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretSource {
    Env,
    Vault,
    Missing,
}

impl SecretSource {
    #[must_use]
    pub const fn is_configured(self) -> bool {
        !matches!(self, Self::Missing)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::Vault => "vault",
            Self::Missing => "missing",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultEnvelope {
    version: u8,
    nonce_b64: String,
    ciphertext_b64: String,
}

/// Encrypted local secret store anchored inside `data_dir` (`secrets.enc.json` + `.vault.key`).
///
/// Never writes plaintext secrets into `db2worm.toml` or logs. Protected by both an in-process
/// mutex and a cross-process OS advisory lock (`.vault.lock`). On Windows, explicit NTFS DACLs
/// restrict `.vault.key` and `secrets.enc.json` to `SYSTEM`, `Administrators`, and the owning
/// account; on Unix `data_dir` is set to `0700` and vault files are created with mode `0600`.
#[derive(Debug, Default)]
pub struct SecretVault {
    entries: BTreeMap<String, String>,
}

impl Drop for SecretVault {
    fn drop(&mut self) {
        for val in self.entries.values_mut() {
            val.zeroize();
        }
    }
}

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl SecretVault {
    /// Loads and decrypts `<data_dir>/secrets.enc.json`, returning an empty vault when absent.
    pub fn load(data_dir: &Path) -> Result<Self, VaultError> {
        let _guard = VAULT_IO_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        if !vault_file_path(data_dir).exists() {
            return Ok(Self::default());
        }
        let _file_lock = acquire_vault_file_lock(data_dir)?;
        Self::load_unlocked(data_dir)
    }

    fn load_unlocked(data_dir: &Path) -> Result<Self, VaultError> {
        let vault_path = vault_file_path(data_dir);
        if !vault_path.exists() {
            return Ok(Self::default());
        }
        let raw_envelope = std::fs::read_to_string(&vault_path)?;
        let env: VaultEnvelope = serde_json::from_str(&raw_envelope)
            .map_err(|e| VaultError::Corrupt(format!("invalid envelope JSON: {e}")))?;
        if env.version != VAULT_FORMAT_VERSION {
            return Err(VaultError::Corrupt(format!(
                "unsupported vault version {}",
                env.version
            )));
        }
        let nonce_bytes = BASE64
            .decode(env.nonce_b64.trim())
            .map_err(|e| VaultError::Corrupt(format!("invalid nonce base64: {e}")))?;
        let nonce_arr: [u8; NONCE_LEN] = nonce_bytes
            .try_into()
            .map_err(|_| VaultError::Corrupt(format!("nonce length must be {NONCE_LEN} bytes")))?;
        let mut ciphertext = BASE64
            .decode(env.ciphertext_b64.trim())
            .map_err(|e| VaultError::Corrupt(format!("invalid ciphertext base64: {e}")))?;

        let mut key_bytes = read_master_key(data_dir)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| VaultError::Crypto);
        key_bytes.zeroize();
        let key = LessSafeKey::new(unbound?);

        let parsed = match key.open_in_place(
            Nonce::assume_unique_for_key(nonce_arr),
            Aad::from(VAULT_AAD),
            &mut ciphertext,
        ) {
            Ok(plaintext) => serde_json::from_slice::<BTreeMap<String, String>>(plaintext)
                .map_err(|e| VaultError::Corrupt(format!("invalid vault payload JSON: {e}"))),
            Err(_) => Err(VaultError::Crypto),
        };
        ciphertext.zeroize();
        let raw_entries = parsed?;
        let mut entries = BTreeMap::new();
        for (k, v) in raw_entries {
            let canonical = k.trim().to_ascii_uppercase();
            if let Some(mut prev) = entries.insert(canonical, v) {
                prev.zeroize();
            }
        }
        Ok(Self { entries })
    }

    fn save_unlocked(&self, data_dir: &Path) -> Result<(), VaultError> {
        ensure_private_dir(data_dir)?;
        let mut key_bytes = read_or_create_master_key(data_dir)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| VaultError::Crypto);
        key_bytes.zeroize();
        let key = LessSafeKey::new(unbound?);

        let mut nonce_arr = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_arr)
            .map_err(|e| VaultError::Corrupt(format!("OS CSPRNG unavailable: {e}")))?;

        let mut in_out = serde_json::to_vec(&self.entries)
            .map_err(|e| VaultError::Corrupt(format!("serialize vault entries failed: {e}")))?;
        let seal_res = key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_arr),
            Aad::from(VAULT_AAD),
            &mut in_out,
        );
        if seal_res.is_err() {
            in_out.zeroize();
            return Err(VaultError::Crypto);
        }

        let env = VaultEnvelope {
            version: VAULT_FORMAT_VERSION,
            nonce_b64: BASE64.encode(nonce_arr),
            ciphertext_b64: BASE64.encode(&in_out),
        };
        in_out.zeroize();

        let body = serde_json::to_vec_pretty(&env)
            .map_err(|e| VaultError::Corrupt(format!("serialize envelope failed: {e}")))?;
        write_private_atomic(&vault_file_path(data_dir), &body)
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<SecretString> {
        let canonical = key.trim().to_ascii_uppercase();
        self.entries
            .get(&canonical)
            .filter(|v| !v.trim().is_empty())
            .cloned()
            .map(SecretString::new)
    }

    #[must_use]
    pub fn contains(&self, key: &str) -> bool {
        let canonical = key.trim().to_ascii_uppercase();
        self.entries
            .get(&canonical)
            .is_some_and(|v| !v.trim().is_empty())
    }

    #[must_use]
    pub fn keys(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// Resolves a secret using process environment first, then this loaded vault snapshot.
    #[must_use]
    pub fn resolve(&self, key: &str) -> Option<SecretString> {
        self.resolve_with(key, |k| std::env::var(k).ok())
    }

    /// Reports secret source using process environment first, then this loaded vault snapshot.
    #[must_use]
    pub fn source_for(&self, key: &str) -> SecretSource {
        self.source_for_with(key, |k| std::env::var(k).ok())
    }

    fn resolve_with<F>(&self, key: &str, env_lookup: F) -> Option<SecretString>
    where
        F: Fn(&str) -> Option<String>,
    {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(raw) = lookup_env_case_fallback(trimmed, &env_lookup) {
            return Some(SecretString::new(raw));
        }
        self.get(trimmed)
    }

    fn source_for_with<F>(&self, key: &str, env_lookup: F) -> SecretSource
    where
        F: Fn(&str) -> Option<String>,
    {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return SecretSource::Missing;
        }
        if lookup_env_case_fallback(trimmed, &env_lookup).is_some() {
            return SecretSource::Env;
        }
        if self.contains(trimmed) {
            return SecretSource::Vault;
        }
        SecretSource::Missing
    }
}

fn lookup_env_case_fallback<F>(trimmed: &str, env_lookup: &F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw) = env_lookup(trimmed)
        && !raw.trim().is_empty()
    {
        return Some(raw);
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper != trimmed
        && let Some(raw) = env_lookup(&upper)
        && !raw.trim().is_empty()
    {
        return Some(raw);
    }
    None
}

/// Validates and canonicalizes (uppercase ASCII) a secret variable name so the vault cannot
/// shadow sensitive host/auth controls.
pub fn validate_secret_key(raw: &str) -> Result<String, VaultError> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || trimmed.len() > 128 {
        return Err(VaultError::InvalidKey(
            "key name must be 2..=128 ASCII characters".to_string(),
        ));
    }
    let mut chars = trimmed.chars();
    let first = chars.next().unwrap_or('\0');
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(VaultError::InvalidKey(
            "key name may only contain ASCII letters, digits, and '_' (starting with a letter or '_')"
                .to_string(),
        ));
    }
    const FORBIDDEN: &[&str] = &[
        "DB2WORM_ADMIN_TOKEN",
        "DB2WORM_SCRIPTS_DIR",
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "SYSTEMROOT",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
    ];
    if FORBIDDEN.iter().any(|f| trimmed.eq_ignore_ascii_case(f)) {
        return Err(VaultError::InvalidKey(format!(
            "'{trimmed}' is reserved and cannot be stored in the Web UI secret vault"
        )));
    }
    Ok(trimmed.to_ascii_uppercase())
}

/// Encrypts and persists a single secret inside `<data_dir>/secrets.enc.json`.
pub fn save_secret(data_dir: &Path, key: &str, value: &str) -> Result<String, VaultError> {
    let clean_key = validate_secret_key(key)?;
    if value.trim().is_empty() {
        return Err(VaultError::EmptyValue);
    }
    let _guard = VAULT_IO_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    ensure_private_dir(data_dir)?;
    let _file_lock = acquire_vault_file_lock(data_dir)?;
    let mut vault = SecretVault::load_unlocked(data_dir)?;
    if let Some(mut old) = vault.entries.insert(clean_key.clone(), value.to_string()) {
        old.zeroize();
    }
    vault.save_unlocked(data_dir)?;
    Ok(clean_key)
}

/// Removes a stored secret from `<data_dir>/secrets.enc.json`. Returns `true` if a value existed.
pub fn delete_secret(data_dir: &Path, key: &str) -> Result<bool, VaultError> {
    let clean_key = validate_secret_key(key)?;
    let _guard = VAULT_IO_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if !vault_file_path(data_dir).exists() {
        return Ok(false);
    }
    let _file_lock = acquire_vault_file_lock(data_dir)?;
    let mut vault = SecretVault::load_unlocked(data_dir)?;
    let removed = vault.entries.remove(&clean_key).map(|mut old| {
        old.zeroize();
        true
    });
    if removed.is_some() {
        vault.save_unlocked(data_dir)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Lists all secret key names stored in the local encrypted vault (never returns values).
#[must_use]
pub fn list_vault_keys(data_dir: &Path) -> Vec<String> {
    match SecretVault::load(data_dir) {
        Ok(v) => v.keys(),
        Err(err) => {
            tracing::warn!(
                data_dir = %data_dir.display(),
                error = %err,
                "Failed to load local secret vault while listing keys"
            );
            Vec::new()
        }
    }
}

/// Resolves a secret with priority: process environment variable > encrypted local vault.
#[must_use]
pub fn resolve_secret(data_dir: &Path, key: &str) -> Option<SecretString> {
    resolve_secret_with(data_dir, key, |k| std::env::var(k).ok())
}

/// Reports where a secret is currently sourced from without ever returning its value.
#[must_use]
pub fn secret_source(data_dir: &Path, key: &str) -> SecretSource {
    secret_source_with(data_dir, key, |k| std::env::var(k).ok())
}

fn resolve_secret_with<F>(data_dir: &Path, key: &str, env_lookup: F) -> Option<SecretString>
where
    F: Fn(&str) -> Option<String>,
{
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(raw) = lookup_env_case_fallback(trimmed, &env_lookup) {
        return Some(SecretString::new(raw));
    }
    match SecretVault::load(data_dir) {
        Ok(v) => v.get(trimmed),
        Err(err) => {
            tracing::warn!(
                data_dir = %data_dir.display(),
                error = %err,
                "Failed to load local secret vault while resolving secret"
            );
            None
        }
    }
}

fn secret_source_with<F>(data_dir: &Path, key: &str, env_lookup: F) -> SecretSource
where
    F: Fn(&str) -> Option<String>,
{
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return SecretSource::Missing;
    }
    if lookup_env_case_fallback(trimmed, &env_lookup).is_some() {
        return SecretSource::Env;
    }
    match SecretVault::load(data_dir) {
        Ok(v) if v.contains(trimmed) => SecretSource::Vault,
        Ok(_) => SecretSource::Missing,
        Err(err) => {
            tracing::warn!(
                data_dir = %data_dir.display(),
                error = %err,
                "Failed to load local secret vault while checking secret source"
            );
            SecretSource::Missing
        }
    }
}

#[must_use]
pub fn vault_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(VAULT_FILE_NAME)
}

#[must_use]
pub fn vault_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(VAULT_KEY_FILE_NAME)
}

fn ensure_private_dir(dir: &Path) -> Result<(), VaultError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn acquire_vault_file_lock(data_dir: &Path) -> Result<std::fs::File, VaultError> {
    let lock_path = data_dir.join(VAULT_LOCK_FILE_NAME);
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)?
    };
    #[cfg(not(unix))]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    file.lock()?;
    Ok(file)
}

#[cfg(windows)]
fn restrict_windows_file_acl(path: &Path) {
    use std::sync::OnceLock;
    static CURRENT_USER_SID: OnceLock<Option<String>> = OnceLock::new();
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let sys32 = PathBuf::from(&system_root).join("System32");
    let user_sid = CURRENT_USER_SID.get_or_init(|| {
        let out = std::process::Command::new(sys32.join("whoami.exe"))
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let line = String::from_utf8_lossy(&out.stdout);
        let sid = line.trim().rsplit(',').next()?.trim().trim_matches('"');
        sid.starts_with("S-1-").then(|| sid.to_string())
    });
    let mut cmd = std::process::Command::new(sys32.join("icacls.exe"));
    cmd.arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg("*S-1-5-18:(F)")
        .arg("/grant:r")
        .arg("*S-1-5-32-544:(F)");
    if let Some(sid) = user_sid.as_deref()
        && !sid.eq_ignore_ascii_case("S-1-5-18")
    {
        cmd.arg("/grant:r").arg(format!("*{sid}:(F)"));
    }
    match cmd.output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => tracing::warn!(
            path = %path.display(),
            status = ?out.status.code(),
            "Failed to tighten Windows NTFS ACL on secret vault file"
        ),
        Err(err) => tracing::warn!(
            path = %path.display(),
            error = %err,
            "Unable to execute icacls.exe to tighten Windows NTFS ACL on secret vault file"
        ),
    }
}

fn read_master_key(data_dir: &Path) -> Result<[u8; MASTER_KEY_LEN], VaultError> {
    let key_path = vault_key_path(data_dir);
    if !key_path.exists() {
        return Err(VaultError::Corrupt(format!(
            "vault master key '{}' is missing",
            key_path.display()
        )));
    }
    let mut raw = std::fs::read(&key_path)?;
    if raw.len() != MASTER_KEY_LEN {
        let len = raw.len();
        raw.zeroize();
        return Err(VaultError::Corrupt(format!(
            "vault master key must be {MASTER_KEY_LEN} bytes (got {len})"
        )));
    }
    let mut arr = [0u8; MASTER_KEY_LEN];
    arr.copy_from_slice(&raw);
    raw.zeroize();
    Ok(arr)
}

fn read_or_create_master_key(data_dir: &Path) -> Result<[u8; MASTER_KEY_LEN], VaultError> {
    let key_path = vault_key_path(data_dir);
    if key_path.exists() {
        return read_master_key(data_dir);
    }
    ensure_private_dir(data_dir)?;
    let mut key = [0u8; MASTER_KEY_LEN];
    getrandom::fill(&mut key)
        .map_err(|e| VaultError::Corrupt(format!("OS CSPRNG unavailable: {e}")))?;

    #[cfg(unix)]
    let open_res = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_path)
    };
    #[cfg(not(unix))]
    let open_res = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&key_path);

    let mut file = match open_res {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            key.zeroize();
            return read_master_key(data_dir);
        }
        Err(e) => {
            key.zeroize();
            return Err(VaultError::Io(e));
        }
    };

    let mut guard = TempFileGuard::new(key_path.clone());
    #[cfg(windows)]
    restrict_windows_file_acl(&key_path);
    if let Err(e) = file.write_all(&key).and_then(|()| file.sync_all()) {
        drop(file);
        key.zeroize();
        return Err(VaultError::Io(e));
    }
    guard.disarm();
    Ok(key)
}

fn write_private_atomic(dest: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_dir(parent)?;
    }
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.tmp");
    let tmp_path = dest.with_file_name(format!(".{name}.{}.tmp", OperationId::new()));
    let mut guard = TempFileGuard::new(tmp_path.clone());
    {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?
        };
        #[cfg(not(unix))]
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        #[cfg(windows)]
        restrict_windows_file_acl(&tmp_path);
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    atomic_replace_file(&tmp_path, dest)?;
    guard.disarm();
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn key_validation_rejects_bad_and_reserved_names() {
        assert_eq!(
            validate_secret_key("  DB2WORM_SMB_PASSWORD  ").expect("valid"),
            "DB2WORM_SMB_PASSWORD"
        );
        assert_eq!(
            validate_secret_key("SQL_PROD_PW_1").expect("valid"),
            "SQL_PROD_PW_1"
        );
        assert!(validate_secret_key("").is_err());
        assert!(validate_secret_key("A").is_err());
        assert!(validate_secret_key(&"A".repeat(129)).is_err());
        assert!(validate_secret_key("1BAD_START").is_err());
        assert!(validate_secret_key("BAD-DASH").is_err());
        assert!(validate_secret_key("DB2WORM_ADMIN_TOKEN").is_err());
        assert!(validate_secret_key("db2worm_scripts_dir").is_err());
        assert!(validate_secret_key("LD_PRELOAD").is_err());
    }

    #[test]
    fn vault_roundtrip_encryption_overwrite_delete_and_env_precedence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path();

        // Missing vault loads empty without creating files.
        let empty = SecretVault::load(data_dir).expect("empty load");
        assert!(empty.keys().is_empty());
        assert_eq!(
            secret_source_with(data_dir, "", |_| None),
            SecretSource::Missing
        );
        assert!(resolve_secret_with(data_dir, "", |_| None).is_none());
        assert_eq!(
            secret_source_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| None),
            SecretSource::Missing
        );
        assert!(!SecretSource::Missing.is_configured());
        assert_eq!(SecretSource::Missing.as_str(), "missing");

        // Blank values are rejected.
        assert!(matches!(
            save_secret(data_dir, "DB2WORM_SMB_PASSWORD", "   "),
            Err(VaultError::EmptyValue)
        ));

        // Save two secrets and verify ciphertext file does not contain plaintext.
        save_secret(data_dir, "DB2WORM_SMB_PASSWORD", "Sup3r-Secret-SMB!").expect("save smb");
        save_secret(data_dir, "DB2WORM_7Z_PASSWORD", "Archive-Key-42").expect("save 7z");

        let raw_on_disk = std::fs::read_to_string(vault_file_path(data_dir)).expect("read vault");
        assert!(!raw_on_disk.contains("Sup3r-Secret-SMB!"));
        assert!(!raw_on_disk.contains("Archive-Key-42"));
        assert!(!raw_on_disk.contains("DB2WORM_SMB_PASSWORD"));

        assert_eq!(
            list_vault_keys(data_dir),
            vec![
                "DB2WORM_7Z_PASSWORD".to_string(),
                "DB2WORM_SMB_PASSWORD".to_string()
            ]
        );
        assert_eq!(
            secret_source_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| None),
            SecretSource::Vault
        );
        assert!(SecretSource::Vault.is_configured());
        assert_eq!(SecretSource::Vault.as_str(), "vault");
        assert_eq!(
            resolve_secret_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| None)
                .expect("from vault")
                .expose(),
            "Sup3r-Secret-SMB!"
        );

        // Env takes precedence over vault without exposing vault override.
        assert_eq!(
            secret_source_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| Some(
                "FromEnv".to_string()
            )),
            SecretSource::Env
        );
        assert!(SecretSource::Env.is_configured());
        assert_eq!(SecretSource::Env.as_str(), "env");
        assert_eq!(
            resolve_secret_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| Some(
                "FromEnv".to_string()
            ))
            .expect("from env")
            .expose(),
            "FromEnv"
        );
        // Blank env falls through to vault.
        assert_eq!(
            resolve_secret_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| Some(
                "   ".to_string()
            ))
            .expect("vault fallback")
            .expose(),
            "Sup3r-Secret-SMB!"
        );

        // Overwrite existing secret & verify public wrappers.
        save_secret(data_dir, "DB2WORM_SMB_PASSWORD", "Rotated-SMB-2026").expect("rotate");
        assert_eq!(
            resolve_secret(data_dir, "DB2WORM_SMB_PASSWORD")
                .expect("resolved")
                .expose(),
            "Rotated-SMB-2026"
        );
        assert!(secret_source(data_dir, "DB2WORM_SMB_PASSWORD").is_configured());

        // Delete existing & non-existing secrets.
        assert!(delete_secret(data_dir, "DB2WORM_SMB_PASSWORD").expect("delete"));
        assert!(!delete_secret(data_dir, "DB2WORM_SMB_PASSWORD").expect("delete again"));
        assert_eq!(
            list_vault_keys(data_dir),
            vec!["DB2WORM_7Z_PASSWORD".to_string()]
        );
    }

    #[test]
    fn vault_detects_tampering_bad_version_and_missing_or_corrupt_master_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path();
        save_secret(data_dir, "DB2WORM_SMB_PASSWORD", "TopSecret!").expect("save");

        // 1. Corrupt ciphertext bit -> AES-GCM authentication tag MUST reject.
        let vpath = vault_file_path(data_dir);
        let original = std::fs::read_to_string(&vpath).expect("read");
        let mut env: VaultEnvelope = serde_json::from_str(&original).expect("parse");
        let mut ct = BASE64.decode(&env.ciphertext_b64).expect("decode ct");
        ct[0] ^= 0xFF;
        env.ciphertext_b64 = BASE64.encode(&ct);
        std::fs::write(&vpath, serde_json::to_vec(&env).expect("ser")).expect("write tampered");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Crypto)
        ));

        // 2. Unsupported version rejected.
        let mut bad_ver: VaultEnvelope = serde_json::from_str(&original).expect("parse");
        bad_ver.version = 99;
        std::fs::write(&vpath, serde_json::to_vec(&bad_ver).expect("ser")).expect("write");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Corrupt(_))
        ));

        // 3. Invalid nonce length rejected.
        let mut bad_nonce: VaultEnvelope = serde_json::from_str(&original).expect("parse");
        bad_nonce.nonce_b64 = BASE64.encode([1u8; 4]);
        std::fs::write(&vpath, serde_json::to_vec(&bad_nonce).expect("ser")).expect("write");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Corrupt(_))
        ));

        // 4. Restore valid vault, corrupt master key length -> rejected.
        std::fs::write(&vpath, &original).expect("restore");
        let kpath = vault_key_path(data_dir);
        let orig_key = std::fs::read(&kpath).expect("read key");
        std::fs::write(&kpath, b"short").expect("write short key");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Corrupt(_))
        ));

        // 5. Remove master key completely -> rejected.
        std::fs::remove_file(&kpath).expect("remove key");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Corrupt(_))
        ));

        // 6. Invalid envelope JSON, invalid nonce base64, invalid ciphertext base64 -> Corrupt.
        std::fs::write(&vpath, "not-valid-json").expect("bad json");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Corrupt(_))
        ));
        assert!(list_vault_keys(data_dir).is_empty());

        let mut bad_nb64: VaultEnvelope = serde_json::from_str(&original).expect("parse");
        bad_nb64.nonce_b64 = "!!!not-base64!!!".to_string();
        std::fs::write(&vpath, serde_json::to_vec(&bad_nb64).expect("ser")).expect("write");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Corrupt(_))
        ));

        let mut bad_cb64: VaultEnvelope = serde_json::from_str(&original).expect("parse");
        bad_cb64.ciphertext_b64 = "!!!not-base64!!!".to_string();
        std::fs::write(&vpath, serde_json::to_vec(&bad_cb64).expect("ser")).expect("write");
        assert!(matches!(
            SecretVault::load(data_dir),
            Err(VaultError::Corrupt(_))
        ));

        // 7. Restore key & vault -> loads cleanly again; invalid key rejected by save/delete.
        std::fs::write(&vpath, &original).expect("restore");
        std::fs::write(&kpath, &orig_key).expect("restore key");
        assert!(save_secret(data_dir, "BAD-KEY", "val").is_err());
        assert!(delete_secret(data_dir, "BAD-KEY").is_err());
        assert!(resolve_secret(data_dir, "DB2WORM_NONEXISTENT_TEST_KEY_999").is_none());
        assert_eq!(
            secret_source(data_dir, "DB2WORM_NONEXISTENT_TEST_KEY_999"),
            SecretSource::Missing
        );
        let loaded = SecretVault::load(data_dir).expect("reload");
        assert_eq!(
            loaded.get("DB2WORM_SMB_PASSWORD").expect("val").expose(),
            "TopSecret!"
        );
    }

    #[test]
    fn vault_canonicalizes_case_snapshots_and_preserves_existing_master_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path();

        // Deleting from absent vault returns Ok(false) without creating files.
        assert!(!delete_secret(data_dir, "db2worm_smb_password").expect("absent delete"));
        assert!(!vault_file_path(data_dir).exists());

        // Case-insensitive save, lookup, snapshot resolve/source_for, and delete.
        assert_eq!(
            validate_secret_key("db2worm_smb_password").expect("canonical"),
            "DB2WORM_SMB_PASSWORD"
        );
        let saved_key =
            save_secret(data_dir, "db2worm_smb_password", "CaseSecret1").expect("save lowercase");
        assert_eq!(saved_key, "DB2WORM_SMB_PASSWORD");
        let key_before = std::fs::read(vault_key_path(data_dir)).expect("read master key");

        // Overwrite with mixed case rotates value without changing master key.
        save_secret(data_dir, "Db2Worm_Smb_Password", "CaseSecret2").expect("overwrite mixed");
        let key_after = std::fs::read(vault_key_path(data_dir)).expect("read master key again");
        assert_eq!(key_before, key_after);

        let snap = SecretVault::load(data_dir).expect("load snapshot");
        assert!(snap.contains("db2worm_smb_password"));
        assert_eq!(
            snap.get("db2worm_smb_password").expect("get").expose(),
            "CaseSecret2"
        );
        assert_eq!(
            snap.source_for_with("db2worm_smb_password", |_| None),
            SecretSource::Vault
        );
        assert_eq!(
            snap.source_for_with("db2worm_smb_password", |k| {
                (k == "DB2WORM_SMB_PASSWORD").then(|| "EnvUpper".to_string())
            }),
            SecretSource::Env
        );
        assert_eq!(
            snap.resolve_with("db2worm_smb_password", |k| {
                (k == "DB2WORM_SMB_PASSWORD").then(|| "EnvUpper".to_string())
            })
            .expect("env fallback")
            .expose(),
            "EnvUpper"
        );
        assert_eq!(
            snap.resolve("db2worm_smb_password")
                .expect("snap resolve")
                .expose(),
            "CaseSecret2"
        );
        assert_eq!(snap.source_for(""), SecretSource::Missing);
        assert!(snap.resolve("").is_none());
        assert_eq!(
            snap.source_for("DB2WORM_MISSING_KEY_XYZ"),
            SecretSource::Missing
        );

        // Corrupt vault triggers warn path cleanly in wrappers without panicking.
        std::fs::write(vault_file_path(data_dir), "{bad").expect("corrupt");
        assert!(resolve_secret_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| None).is_none());
        assert_eq!(
            secret_source_with(data_dir, "DB2WORM_SMB_PASSWORD", |_| None),
            SecretSource::Missing
        );
        assert!(list_vault_keys(data_dir).is_empty());

        // TempFileGuard deletes orphaned temp file on Drop.
        let orphan = data_dir.join("orphan.tmp");
        std::fs::write(&orphan, b"tmp").expect("write orphan");
        {
            let _g = TempFileGuard::new(orphan.clone());
        }
        assert!(!orphan.exists());
    }
}
