//! Local append-only run history (`runs.jsonl`) and named visual-regression baseline store.
//!
//! Zero external database dependencies: all records live under `$XDG_DATA_HOME/papz-mobile`
//! (or `$HOME/.local/share/papz-mobile`) as human-inspectable JSONL and atomic PNG + JSON files.

use crate::sec::{atomic_write_file, random_bytes_32, sha256_hex};
use crate::session_lease::now_unix_secs;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Errors returned by [`RunHistoryStore`] and [`BaselineStore`].
#[derive(Debug, Error)]
pub enum HistoryError {
    #[error("invalid baseline name '{0}': must contain at least one ASCII letter or digit and no path separators")]
    InvalidBaselineName(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Resolves the default user data directory for persistent `papz-mobile` history and baselines.
///
/// Precedence:
/// 1. `$XDG_DATA_HOME/papz-mobile`
/// 2. `$HOME/.local/share/papz-mobile`
/// 3. `<std::env::temp_dir()>/papz-mobile-data`
#[must_use]
pub fn default_data_dir() -> PathBuf {
    resolve_data_dir(
        std::env::var("XDG_DATA_HOME").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
        std::env::temp_dir(),
    )
}

fn resolve_data_dir(xdg_data: Option<&str>, home: Option<&str>, temp_dir: PathBuf) -> PathBuf {
    if let Some(dir) = xdg_data.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(dir).join("papz-mobile");
    }
    if let Some(home_dir) = home.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(home_dir)
            .join(".local")
            .join("share")
            .join("papz-mobile");
    }
    temp_dir.join("papz-mobile-data")
}

/// Default JSONL run-history log path (`<data_dir>/history/runs.jsonl`).
#[must_use]
pub fn default_history_path() -> PathBuf {
    default_data_dir().join("history").join("runs.jsonl")
}

/// Default named visual-baseline directory (`<data_dir>/baselines`).
#[must_use]
pub fn default_baselines_dir() -> PathBuf {
    default_data_dir().join("baselines")
}

/// Generates a compact, sortable run identifier (`run-<unix_secs>-<6-hex>`).
#[must_use]
pub fn generate_run_id() -> String {
    let ts = now_unix_secs();
    let rnd = random_bytes_32();
    format!("run-{ts}-{:02x}{:02x}{:02x}", rnd[0], rnd[1], rnd[2])
}

/// Validates and normalizes a user-supplied baseline name into a filesystem-safe slug
/// (`[a-z0-9_-]`), rejecting path traversal or empty inputs.
pub fn normalize_baseline_name(raw: &str) -> Result<String, HistoryError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return Err(HistoryError::InvalidBaselineName(raw.to_string()));
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut last_sep = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_sep = false;
        } else if (ch == '-' || ch == '_' || ch == ' ' || ch == '.') && !out.is_empty() && !last_sep
        {
            out.push(if ch == '_' { '_' } else { '-' });
            last_sep = true;
        }
    }
    let cleaned = out.trim_matches(|c| c == '-' || c == '_').to_string();
    if cleaned.is_empty() || !cleaned.chars().any(|c| c.is_ascii_alphanumeric()) {
        return Err(HistoryError::InvalidBaselineName(raw.to_string()));
    }
    Ok(cleaned)
}

/// One persisted QA/test/visual-regression run entry in `runs.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RunHistoryEntry {
    pub run_id: String,
    pub timestamp_unix: u64,
    /// Run category: `"test"`, `"qa-matrix"`, or `"baseline-diff"`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    pub passed: usize,
    pub failed: usize,
    pub ok: bool,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mean_ssim: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<String>,
}

/// Append-only JSONL store of local test and visual-regression runs.
#[derive(Debug, Clone)]
pub struct RunHistoryStore {
    path: PathBuf,
}

impl RunHistoryStore {
    /// Opens a history store backed by `path`.
    #[must_use]
    pub const fn open(path: PathBuf) -> Self {
        Self { path }
    }

    /// Opens the default user run-history store (`default_history_path()`).
    #[must_use]
    pub fn default_store() -> Self {
        Self::open(default_history_path())
    }

    /// Path to the underlying `runs.jsonl` file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one run entry to `runs.jsonl`, creating parent directories and restricting
    /// file permissions to `0600` on Unix.
    pub fn append(&self, entry: &RunHistoryEntry) -> Result<RunHistoryEntry, HistoryError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }

        let mut normalized = entry.clone();
        if normalized.run_id.trim().is_empty() {
            normalized.run_id = generate_run_id();
        }
        if normalized.timestamp_unix == 0 {
            normalized.timestamp_unix = now_unix_secs();
        }

        let mut line = serde_json::to_string(&normalized)?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        file.write_all(line.as_bytes())?;
        file.flush()?;
        Ok(normalized)
    }

    /// Reads matching history entries in newest-first order (up to `limit`, or all if `limit == 0`).
    /// Malformed or blank lines are skipped gracefully so partial writes never break history queries.
    pub fn list(
        &self,
        limit: usize,
        device_filter: Option<&str>,
        kind_filter: Option<&str>,
    ) -> Result<Vec<RunHistoryEntry>, HistoryError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.path)?;
        let dev_q = device_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let kind_q = kind_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let mut entries: Vec<RunHistoryEntry> = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|line| serde_json::from_str::<RunHistoryEntry>(line).ok())
            .filter(|entry| {
                if let Some(ref d) = dev_q {
                    let matches_dev = entry
                        .device
                        .as_deref()
                        .is_some_and(|v| v.to_ascii_lowercase().contains(d));
                    if !matches_dev {
                        return false;
                    }
                }
                if let Some(ref k) = kind_q {
                    if !entry.kind.eq_ignore_ascii_case(k) {
                        return false;
                    }
                }
                true
            })
            .collect();

        entries.reverse();
        if limit > 0 && entries.len() > limit {
            entries.truncate(limit);
        }
        Ok(entries)
    }

    /// Looks up a single run entry by exact `run_id` (or unique prefix match).
    pub fn get(&self, run_id: &str) -> Result<Option<RunHistoryEntry>, HistoryError> {
        let q = run_id.trim();
        if q.is_empty() {
            return Ok(None);
        }
        let all = self.list(0, None, None)?;
        if let Some(exact) = all.iter().find(|e| e.run_id == q) {
            return Ok(Some(exact.clone()));
        }
        Ok(all.into_iter().find(|e| e.run_id.starts_with(q)))
    }

    /// Clears the history log file and returns the number of entries removed.
    pub fn clear(&self) -> Result<usize, HistoryError> {
        let count = self.list(0, None, None)?.len();
        if self.path.exists() {
            fs::remove_file(&self.path)?;
        }
        Ok(count)
    }
}

/// Metadata persisted alongside a named visual-regression baseline image.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BaselineMetadata {
    pub name: String,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen: Option<String>,
    pub bytes: usize,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<PathBuf>,
}

/// File-backed store of named visual-regression PNG baselines and JSON metadata.
#[derive(Debug, Clone)]
pub struct BaselineStore {
    dir: PathBuf,
}

impl BaselineStore {
    /// Opens a baseline store rooted at `dir`.
    #[must_use]
    pub const fn open(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Opens the default user baseline store (`default_baselines_dir()`).
    #[must_use]
    pub fn default_store() -> Self {
        Self::open(default_baselines_dir())
    }

    /// Directory where baseline `.png` and `.json` files are stored.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Resolves the normalized `.png` path for baseline `name`.
    pub fn image_path(&self, name: &str) -> Result<PathBuf, HistoryError> {
        let slug = normalize_baseline_name(name)?;
        Ok(self.dir.join(format!("{slug}.png")))
    }

    /// Resolves the normalized `.json` metadata path for baseline `name`.
    pub fn meta_path(&self, name: &str) -> Result<PathBuf, HistoryError> {
        let slug = normalize_baseline_name(name)?;
        Ok(self.dir.join(format!("{slug}.json")))
    }

    /// Saves or updates a named baseline image and writes its JSON metadata atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn save(
        &self,
        name: &str,
        png_bytes: &[u8],
        device: Option<String>,
        platform: Option<String>,
        package: Option<String>,
        screen: Option<String>,
    ) -> Result<BaselineMetadata, HistoryError> {
        let slug = normalize_baseline_name(name)?;
        fs::create_dir_all(&self.dir)?;
        let img_path = self.dir.join(format!("{slug}.png"));
        let meta_path = self.dir.join(format!("{slug}.json"));

        let now = now_unix_secs();
        let created_at_unix = self
            .get(&slug)?
            .map_or(now, |existing| existing.created_at_unix);

        atomic_write_file(&img_path, png_bytes, 0o600)?;

        let meta = BaselineMetadata {
            name: slug,
            created_at_unix,
            updated_at_unix: now,
            device,
            platform,
            package,
            screen,
            bytes: png_bytes.len(),
            sha256: sha256_hex(png_bytes),
            image_path: Some(img_path),
        };
        let meta_json = serde_json::to_vec_pretty(&meta)?;
        atomic_write_file(&meta_path, &meta_json, 0o600)?;
        Ok(meta)
    }

    /// Loads metadata for a single named baseline if present.
    pub fn get(&self, name: &str) -> Result<Option<BaselineMetadata>, HistoryError> {
        let slug = normalize_baseline_name(name)?;
        let img_path = self.dir.join(format!("{slug}.png"));
        let meta_path = self.dir.join(format!("{slug}.json"));
        if meta_path.exists() {
            let raw = fs::read_to_string(&meta_path)?;
            let mut meta: BaselineMetadata = serde_json::from_str(&raw)?;
            meta.image_path = Some(img_path);
            return Ok(Some(meta));
        }
        if img_path.exists() {
            let bytes = fs::read(&img_path)?;
            return Ok(Some(BaselineMetadata {
                name: slug,
                created_at_unix: 0,
                updated_at_unix: 0,
                device: None,
                platform: None,
                package: None,
                screen: None,
                bytes: bytes.len(),
                sha256: sha256_hex(&bytes),
                image_path: Some(img_path),
            }));
        }
        Ok(None)
    }

    /// Lists all named baselines in alphabetical order.
    pub fn list(&self) -> Result<Vec<BaselineMetadata>, HistoryError> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = std::collections::BTreeSet::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
                continue;
            };
            if ext.eq_ignore_ascii_case("png") || ext.eq_ignore_ascii_case("json") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    names.insert(stem.to_string());
                }
            }
        }
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            if let Ok(Some(meta)) = self.get(&name) {
                out.push(meta);
            }
        }
        Ok(out)
    }

    /// Deletes both the `.png` image and `.json` metadata for `name`.
    /// Returns `true` if at least one file existed and was removed.
    pub fn delete(&self, name: &str) -> Result<bool, HistoryError> {
        let img_path = self.image_path(name)?;
        let meta_path = self.meta_path(name)?;
        let mut removed = false;
        if img_path.exists() {
            fs::remove_file(&img_path)?;
            removed = true;
        }
        if meta_path.exists() {
            fs::remove_file(&meta_path)?;
            removed = true;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_baseline_name_sanitizes_and_rejects_traversal() {
        assert_eq!(normalize_baseline_name("Home Screen").unwrap(), "home-screen");
        assert_eq!(normalize_baseline_name("login_v2.dark").unwrap(), "login_v2-dark");
        assert!(normalize_baseline_name("../escape").is_err());
        assert!(normalize_baseline_name("a/b").is_err());
        assert!(normalize_baseline_name("   ").is_err());
    }

    #[test]
    fn run_history_append_list_filter_get_and_clear() {
        let dir = std::env::temp_dir().join(format!(
            "papz-history-test-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        let store = RunHistoryStore::open(dir.join("runs.jsonl"));
        assert!(store.list(10, None, None).unwrap().is_empty());

        let e1 = store
            .append(&RunHistoryEntry {
                run_id: "run-100-aaa".to_string(),
                timestamp_unix: 100,
                kind: "test".to_string(),
                name: Some("smoke".to_string()),
                device: Some("pixel-8a".to_string()),
                platform: Some("android".to_string()),
                passed: 4,
                failed: 0,
                ok: true,
                duration_ms: 1200,
                mean_ssim: None,
                artifacts: vec![],
            })
            .unwrap();
        let e2 = store
            .append(&RunHistoryEntry {
                run_id: "run-200-bbb".to_string(),
                timestamp_unix: 200,
                kind: "baseline-diff".to_string(),
                name: Some("home".to_string()),
                device: Some("ipad".to_string()),
                platform: Some("ios".to_string()),
                passed: 1,
                failed: 0,
                ok: true,
                duration_ms: 450,
                mean_ssim: Some(0.994),
                artifacts: vec!["/tmp/diff.png".to_string()],
            })
            .unwrap();

        let all = store.list(10, None, None).unwrap();
        assert_eq!(all.len(), 2);
        // Newest-first order.
        assert_eq!(all[0].run_id, e2.run_id);
        assert_eq!(all[1].run_id, e1.run_id);

        let only_ipad = store.list(10, Some("ipad"), None).unwrap();
        assert_eq!(only_ipad.len(), 1);
        assert_eq!(only_ipad[0].run_id, e2.run_id);

        let only_test = store.list(10, None, Some("test")).unwrap();
        assert_eq!(only_test.len(), 1);
        assert_eq!(only_test[0].run_id, e1.run_id);

        assert_eq!(store.get("run-100").unwrap().unwrap().run_id, e1.run_id);
        assert_eq!(store.clear().unwrap(), 2);
        assert!(store.list(10, None, None).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn baseline_store_save_update_list_and_delete() {
        let dir = std::env::temp_dir().join(format!(
            "papz-baseline-test-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        let store = BaselineStore::open(dir.clone());
        let png = b"\x89PNG\r\n\x1a\nfake-png-bytes";

        let saved = store
            .save(
                "Login Screen",
                png,
                Some("pixel-8a".to_string()),
                Some("android".to_string()),
                Some("com.example.app".to_string()),
                Some("1080x2400".to_string()),
            )
            .unwrap();
        assert_eq!(saved.name, "login-screen");
        assert_eq!(saved.bytes, png.len());
        assert!(store.image_path("Login Screen").unwrap().exists());

        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].sha256, saved.sha256);

        assert!(store.delete("login-screen").unwrap());
        assert!(!store.delete("login-screen").unwrap());
        assert!(store.list().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
