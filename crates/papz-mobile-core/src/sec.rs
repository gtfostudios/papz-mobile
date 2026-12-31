//! Pure-Rust `#![forbid(unsafe_code)]` security primitives backed by `aws-lc-rs`:
//! SHA-256 hex, CSPRNG tokens, constant-time equality, atomic `0600` file writes,
//! path confinement, and untrusted UI / logcat secret & bidi scrubbing.

use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

/// Computes lowercase 64-char hex SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let out = digest(&SHA256, data);
    let mut s = String::with_capacity(64);
    for b in out.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Fills a 32-byte array from the OS CSPRNG via `aws-lc-rs`.
#[must_use]
pub fn random_bytes_32() -> [u8; 32] {
    let mut buf = [0u8; 32];
    let rng = SystemRandom::new();
    rng.fill(&mut buf).expect("OS CSPRNG unavailable");
    buf
}

/// Generates a URL-safe unpadded Base64 CSPRNG token of `num_bytes` random bytes.
#[must_use]
pub fn random_token_b64url(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes.max(16)];
    let rng = SystemRandom::new();
    rng.fill(&mut buf).expect("OS CSPRNG unavailable");
    URL_SAFE_NO_PAD.encode(&buf)
}

/// Constant-time string comparison via SHA-256 digest XOR fold (eliminates length & byte timing leaks).
#[must_use]
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    let da = digest(&SHA256, a.as_bytes());
    let db = digest(&SHA256, b.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u8;
    for (&x, &y) in da.as_ref().iter().zip(db.as_ref().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Atomically writes `data` to `path` via a sibling temp file, setting `mode` (e.g. `0o600`) on Unix.
pub fn atomic_write_file(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let rand_suffix = &sha256_hex(&random_bytes_32())[..12];
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{fname}.{rand_suffix}.tmp"));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(mode));
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Ensures an output path is confined inside `root`, rejecting `..` traversal or symlink escapes.
pub fn ensure_confined_output_path(root: &Path, target: &Path) -> std::io::Result<PathBuf> {
    let canon_root = std::fs::canonicalize(root)?;
    let full = if target.is_absolute() {
        target.to_path_buf()
    } else {
        canon_root.join(target)
    };

    let mut normalized = PathBuf::new();
    for comp in full.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "path escapes confined root",
                    ));
                }
            }
            Component::Normal(seg) => normalized.push(seg),
        }
    }

    if !normalized.starts_with(&canon_root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "output path {} escapes allowed root {}",
                normalized.display(),
                canon_root.display()
            ),
        ));
    }

    // Check existing ancestor symlinks so a symlink inside root cannot escape outside root.
    if let Some(parent) = normalized.parent() {
        let mut cursor = parent;
        while !cursor.exists() {
            match cursor.parent() {
                Some(p) => cursor = p,
                None => break,
            }
        }
        if cursor.exists() {
            let resolved = std::fs::canonicalize(cursor)?;
            if !resolved.starts_with(&canon_root) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "output path symlink escapes confined root",
                ));
            }
        }
    }

    Ok(normalized)
}

/// Strips Unicode bidi overrides, zero-width spoofing codepoints, and control chars from untrusted UI text.
#[must_use]
pub fn scrub_untrusted_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        let is_bidi = matches!(
            code,
            0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C
        );
        let is_zw = matches!(code, 0x200B..=0x200D | 0xFEFF);
        let is_ctrl = ch.is_control() && ch != '\n' && ch != '\t';
        if !is_bidi && !is_zw && !is_ctrl {
            out.push(ch);
        }
    }
    out
}

/// Redacts common bearer tokens, API keys, JWTs, and password/secret assignments from logcat/UI text.
#[must_use]
pub fn redact_secrets(input: &str) -> String {
    let mut out = input.to_string();

    // 1. Redact Bearer / Basic authorization headers.
    out = redact_after_prefix_ci(&out, "bearer ");
    out = redact_after_prefix_ci(&out, "basic ");

    // 2. Redact well-known provider key prefixes (GitHub, OpenAI, Google, AWS, Slack).
    for prefix in [
        "ghp_", "gho_", "ghu_", "ghs_", "github_pat_", "sk-", "AIza", "AKIA", "xoxb-", "xoxp-",
        "eyJ",
    ] {
        out = redact_token_prefix(&out, prefix);
    }

    // 3. Redact key=value / key: value secrets.
    for key in [
        "password=",
        "passwd=",
        "secret=",
        "token=",
        "api_key=",
        "apikey=",
        "client_token=",
        "private_key=",
    ] {
        out = redact_after_prefix_ci(&out, key);
    }

    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn redact_after_prefix_ci(input: &str, needle_lower: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();
    while let Some(pos) = lower[i..].find(needle_lower) {
        let abs = i + pos;
        let val_start = abs + needle_lower.len();
        out.push_str(&input[i..val_start]);
        let mut end = val_start;
        while end < bytes.len() && is_token_char(bytes[end]) {
            end += 1;
        }
        if end.saturating_sub(val_start) >= 6 {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(&input[val_start..end]);
        }
        i = end;
    }
    out.push_str(&input[i..]);
    out
}

fn redact_token_prefix(input: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();
    while let Some(pos) = input[i..].find(prefix) {
        let abs = i + pos;
        let mut end = abs + prefix.len();
        while end < bytes.len() && is_token_char(bytes[end]) {
            end += 1;
        }
        // Only redact tokens long enough to be real credentials (>= 14 chars).
        if end.saturating_sub(abs) >= 14 {
            out.push_str(&input[i..abs]);
            out.push_str("[REDACTED]");
        } else {
            out.push_str(&input[i..end]);
        }
        i = end;
    }
    out.push_str(&input[i..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_bearer_and_tokens() {
        let s = "Authorization: Bearer supersecret_token_99999 and ghp_abcdefghijklmnopqrstuvwxyz1234";
        let r = redact_secrets(s);
        assert!(!r.contains("supersecret_token_99999"));
        assert!(!r.contains("ghp_abcdef"));
        assert!(r.contains("[REDACTED]"));
    }

    #[test]
    fn strips_bidi_controls() {
        let dirty = "safe\u{202E}evil\u{200B}text";
        assert_eq!(scrub_untrusted_text(dirty), "safeeviltext");
    }

    #[test]
    fn constant_time_equals_works() {
        assert!(ct_eq_str("abc123", "abc123"));
        assert!(!ct_eq_str("abc123", "abc124"));
        assert!(!ct_eq_str("abc", "abcd"));
    }
}
