//! Embeds a standard Win32 PE `VS_VERSION_INFO` resource into `db2wormd.exe` on Windows MSVC
//! without external crates or `rc.exe` so MSI `MajorUpgrade` (`afterInstallExecute`) always
//! replaces executables reliably (#125).

use std::env;
use std::fs;
use std::path::PathBuf;

const FILE_DESCRIPTION: &str = "DB2WORM Immutable Database Backup Daemon";
const INTERNAL_NAME: &str = "db2wormd";
const ORIGINAL_FILENAME: &str = "db2wormd.exe";

fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");
    if env::var("CARGO_CFG_WINDOWS").is_err() {
        return;
    }
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    let Ok(out_dir) = env::var("OUT_DIR") else {
        return;
    };
    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
    let (maj, min, build, is_pre) = encode_monotonic_win32_version(&pkg_ver);
    let file_ver_str = format!("{maj}.{min}.{build}.0");
    let res_bytes = build_win32_version_res(
        maj,
        min,
        build,
        0,
        is_pre,
        &file_ver_str,
        &pkg_ver,
        FILE_DESCRIPTION,
        INTERNAL_NAME,
        ORIGINAL_FILENAME,
    );
    let res_path = PathBuf::from(out_dir).join("version_info.res");
    if let Err(err) = fs::write(&res_path, res_bytes) {
        eprintln!("Failed to write Win32 version resource: {err}");
        std::process::exit(1);
    }
    println!("cargo:rustc-link-arg-bins={}", res_path.display());
}

fn encode_monotonic_win32_version(pkg_ver: &str) -> (u16, u16, u16, bool) {
    let clean = pkg_ver.trim().trim_start_matches(['v', 'V']);
    let no_build = clean.split('+').next().unwrap_or(clean);
    let (core, pre_part) = match no_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (no_build, None),
    };
    let mut parts = core.split('.');
    let maj = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let min = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let pat = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);

    let (build, is_pre) = if let Some(pre) = pre_part {
        let lower = pre.to_ascii_lowercase();
        let (stage_offset, rest) = if let Some(r) = lower.strip_prefix("alpha") {
            (100u32, r)
        } else if let Some(r) = lower.strip_prefix("beta") {
            (200u32, r)
        } else if let Some(r) = lower.strip_prefix("rc") {
            (300u32, r)
        } else {
            (0u32, lower.as_str())
        };
        let pre_num = rest
            .trim_start_matches('.')
            .parse::<u32>()
            .unwrap_or(0)
            .min(99);
        (pat.saturating_mul(1000) + stage_offset + pre_num, true)
    } else {
        (pat.saturating_mul(1000) + 999, false)
    };
    (maj, min, build.min(u32::from(u16::MAX)) as u16, is_pre)
}

fn push_utf16_nul(buf: &mut Vec<u8>, s: &str) {
    for unit in s.encode_utf16() {
        buf.extend_from_slice(&unit.to_le_bytes());
    }
    buf.extend_from_slice(&0u16.to_le_bytes());
}

fn pad4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn build_string_entry(key: &str, value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let val_words = (value.encode_utf16().count() + 1) as u16;
    out.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    out.extend_from_slice(&val_words.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // wType = text
    push_utf16_nul(&mut out, key);
    pad4(&mut out);
    push_utf16_nul(&mut out, value);
    let len = out.len() as u16;
    out[0..2].copy_from_slice(&len.to_le_bytes());
    out
}

fn build_container(key: &str, w_type: u16, value: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(&w_type.to_le_bytes());
    push_utf16_nul(&mut out, key);
    pad4(&mut out);
    if !value.is_empty() {
        out.extend_from_slice(value);
        if !children.is_empty() {
            pad4(&mut out);
        }
    }
    for (idx, child) in children.iter().enumerate() {
        out.extend_from_slice(child);
        if idx + 1 < children.len() {
            pad4(&mut out);
        }
    }
    let len = out.len() as u16;
    out[0..2].copy_from_slice(&len.to_le_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
fn build_win32_version_res(
    maj: u16,
    min: u16,
    build: u16,
    rev: u16,
    is_pre: bool,
    file_ver_str: &str,
    product_ver_str: &str,
    file_desc: &str,
    internal_name: &str,
    original_filename: &str,
) -> Vec<u8> {
    let ver_ms = (u32::from(maj) << 16) | u32::from(min);
    let ver_ls = (u32::from(build) << 16) | u32::from(rev);
    let file_flags: u32 = if is_pre { 0x0000_0002 } else { 0 };
    let fixed_words: [u32; 13] = [
        0xFEEF_04BD, // dwSignature
        0x0001_0000, // dwStrucVersion
        ver_ms,      // dwFileVersionMS
        ver_ls,      // dwFileVersionLS
        ver_ms,      // dwProductVersionMS
        ver_ls,      // dwProductVersionLS
        0x0000_003F, // dwFileFlagsMask
        file_flags,  // dwFileFlags
        0x0004_0004, // dwFileOS (VOS_NT_WINDOWS32)
        0x0000_0001, // dwFileType (VFT_APP)
        0,           // dwFileSubtype
        0,           // dwFileDateMS
        0,           // dwFileDateLS
    ];
    let mut fixed = Vec::with_capacity(52);
    for w in fixed_words {
        fixed.extend_from_slice(&w.to_le_bytes());
    }

    let strings = vec![
        build_string_entry("CompanyName", "Puma7 (DB2WORM)"),
        build_string_entry("FileDescription", file_desc),
        build_string_entry("FileVersion", file_ver_str),
        build_string_entry("InternalName", internal_name),
        build_string_entry("OriginalFilename", original_filename),
        build_string_entry("ProductName", "DB2WORM"),
        build_string_entry("ProductVersion", product_ver_str),
    ];
    let string_table = build_container("040904B0", 1, &[], &strings);
    let string_file_info = build_container("StringFileInfo", 1, &[], &[string_table]);

    let translation_val = [0x09u8, 0x04, 0xB0, 0x04];
    let var_entry = build_container("Translation", 0, &translation_val, &[]);
    let var_file_info = build_container("VarFileInfo", 1, &[], &[var_entry]);

    let vs_version_info = build_container(
        "VS_VERSION_INFO",
        0,
        &fixed,
        &[string_file_info, var_file_info],
    );

    let mut res = Vec::new();
    // 1. Standard 32-byte Win32 .res empty marker header.
    res.extend_from_slice(&0u32.to_le_bytes()); // DataSize = 0
    res.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize = 32
    res.extend_from_slice(&[0xFF, 0xFF, 0x00, 0x00]); // Type = 0
    res.extend_from_slice(&[0xFF, 0xFF, 0x00, 0x00]); // Name = 0
    res.extend_from_slice(&[0u8; 16]);

    // 2. RT_VERSION (16), ID 1 (VS_VERSION_INFO), Language 0x0409 (en-US).
    res.extend_from_slice(&(vs_version_info.len() as u32).to_le_bytes());
    res.extend_from_slice(&32u32.to_le_bytes());
    res.extend_from_slice(&[0xFF, 0xFF, 16, 0x00]); // RT_VERSION
    res.extend_from_slice(&[0xFF, 0xFF, 1, 0x00]); // VS_VERSION_INFO
    res.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    res.extend_from_slice(&0x0030u16.to_le_bytes()); // MemoryFlags (MOVEABLE | PURE)
    res.extend_from_slice(&0x0409u16.to_le_bytes()); // LanguageId (en-US)
    res.extend_from_slice(&0u32.to_le_bytes()); // Version
    res.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    res.extend_from_slice(&vs_version_info);
    pad4(&mut res);
    res
}
