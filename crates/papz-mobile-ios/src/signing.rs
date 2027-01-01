//! Pure-Rust iOS `.ipa` provisioning profile inspection and signing tool detection.
//!
//! Scans signed `.ipa` archives (ZIP Central Directory + Local File Header, Stored and DEFLATE
//! entries) without `unsafe` code to locate `Payload/*.app/embedded.mobileprovision`, parses
//! certificate/team/expiration metadata via [`parse_mobileprovision_expiry`], probes the host
//! environment for common iOS signing tools (`plumesign`, `zsign`, `codesign`, `ideviceinstaller`),
//! and produces actionable guidance for both 7-day free Apple ID renewal and paid Apple Developer
//! (`.p12` + `.mobileprovision`) workflows.

use crate::error::IosError;
use crate::host::installer::{
    parse_mobileprovision_expiry, parse_mobileprovision_expiry_at, ProvisioningProfileInfo,
};
use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};

/// ZIP End of Central Directory (EOCD) record signature (`PK\x05\x06`).
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
/// ZIP Central Directory file header signature (`PK\x01\x02`).
const ZIP_CD_HEADER_SIG: u32 = 0x0201_4b50;
/// ZIP Local File Header signature (`PK\x03\x04`).
const ZIP_LOCAL_HEADER_SIG: u32 = 0x0403_4b50;
/// ZIP compression method 0: Stored (uncompressed).
const ZIP_METHOD_STORE: u16 = 0;
/// ZIP compression method 8: Raw DEFLATE.
const ZIP_METHOD_DEFLATE: u16 = 8;
/// Minimum EOCD record length in bytes.
const ZIP_EOCD_MIN_LEN: usize = 22;
/// Maximum ZIP comment length allowed by the APPNOTE specification.
const ZIP_MAX_COMMENT_LEN: usize = 65_535;
/// Safety upper bound for decompressed `embedded.mobileprovision` size (8 MiB) to guard against
/// malformed/zip-bomb archives.
pub const MAX_MOBILEPROVISION_BYTES: usize = 8 * 1024 * 1024;
/// Heuristic upper bound (in days) for identifying a 7-day free personal-team provisioning profile.
const FREE_APPLE_ID_PROFILE_MAX_DAYS: i64 = 10;

/// Detection result for a single host iOS signing or installation CLI binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedSigningTool {
    pub name: String,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
}

/// Optional explicit binary path overrides for [`detect_signing_tools_with_overrides`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosSigningToolOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plumesign: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zsign: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codesign: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ideviceinstaller: Option<PathBuf>,
}

/// Availability summary of local iOS signing and sideloading tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosSigningToolStatus {
    pub plumesign: DetectedSigningTool,
    pub zsign: DetectedSigningTool,
    pub codesign: DetectedSigningTool,
    pub ideviceinstaller: DetectedSigningTool,
    pub host_os: String,
}

impl IosSigningToolStatus {
    /// Returns `true` if at least one `.ipa`/app signing binary (`plumesign`, `zsign`, or
    /// `codesign`) is available on this host.
    #[must_use]
    pub const fn has_any_signer(&self) -> bool {
        self.plumesign.available || self.zsign.available || self.codesign.available
    }

    /// Returns the preferred detected tool for 7-day free Apple ID re-signing, if present.
    #[must_use]
    pub fn preferred_free_apple_id_tool(&self) -> Option<&str> {
        if self.plumesign.available {
            Some("plumesign")
        } else {
            None
        }
    }

    /// Returns the preferred detected tool for paid Apple Developer `.p12` + `.mobileprovision`
    /// signing, if present.
    #[must_use]
    pub fn preferred_paid_cert_tool(&self) -> Option<&str> {
        if self.zsign.available {
            Some("zsign")
        } else if self.codesign.available {
            Some("codesign")
        } else {
            None
        }
    }
}

/// High-level health status of an inspected provisioning profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvisioningHealth {
    /// No provisioning profile was provided for inspection.
    Unknown,
    /// Profile is valid and not within the expiring-soon threshold.
    Valid,
    /// Profile is still valid but expires within [`crate::PROVISIONING_EXPIRING_SOON_DAYS`] days.
    ExpiringSoon,
    /// Profile has expired and iOS will refuse to launch the signed app/runner.
    Expired,
}

/// Structured, operator-actionable iOS signing and provisioning guidance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosSigningGuidance {
    pub profile_health: ProvisioningHealth,
    pub summary: String,
    pub likely_free_apple_id_profile: bool,
    pub warnings: Vec<String>,
    pub free_apple_id_workflow: Vec<String>,
    pub paid_developer_workflow: Vec<String>,
    pub install_notes: Vec<String>,
}

impl fmt::Display for IosSigningGuidance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.summary)?;
        for warning in &self.warnings {
            writeln!(f, "WARNING: {warning}")?;
        }
        writeln!(f, "\n7-day Free Apple ID workflow:")?;
        for (idx, step) in self.free_apple_id_workflow.iter().enumerate() {
            writeln!(f, "  {}. {step}", idx + 1)?;
        }
        writeln!(f, "\nPaid Apple Developer (.p12 + .mobileprovision) workflow:")?;
        for (idx, step) in self.paid_developer_workflow.iter().enumerate() {
            writeln!(f, "  {}. {step}", idx + 1)?;
        }
        if !self.install_notes.is_empty() {
            writeln!(f, "\nInstall notes:")?;
            for note in &self.install_notes {
                writeln!(f, "  - {note}")?;
            }
        }
        Ok(())
    }
}

/// Extracts raw `Payload/*.app/embedded.mobileprovision` bytes from an `.ipa` ZIP archive in
/// memory using a pure-Rust `#![forbid(unsafe_code)]` Central Directory + Local Header scanner.
///
/// Supports both Stored (method `0`) and DEFLATE (method `8`) ZIP entries, including archives
/// generated with streaming data descriptors (bit 3) where Local File Header sizes are zero.
///
/// # Errors
/// Returns [`IosError::Protocol`] if `ipa_bytes` is not a valid ZIP archive, has no matching
/// `Payload/*.app/embedded.mobileprovision` entry, uses an unsupported compression method, or
/// fails decompression / size bounds.
pub fn extract_mobileprovision_raw_from_ipa_bytes(ipa_bytes: &[u8]) -> Result<Vec<u8>, IosError> {
    // 1. Locate ZIP End of Central Directory (EOCD) record from the tail of the archive.
    let eocd_offset = find_zip_eocd(ipa_bytes).ok_or_else(|| {
        IosError::Protocol(
            "invalid .ipa archive: missing ZIP End of Central Directory (EOCD) signature"
                .to_string(),
        )
    })?;

    let entry_count = read_u16_le(ipa_bytes, eocd_offset + 10)? as usize;
    let cd_size = read_u32_le(ipa_bytes, eocd_offset + 12)? as usize;
    let cd_offset = read_u32_le(ipa_bytes, eocd_offset + 16)? as usize;
    let cd_end = cd_offset.checked_add(cd_size).ok_or_else(|| {
        IosError::Protocol("invalid .ipa archive: Central Directory offset overflow".to_string())
    })?;
    if cd_end > ipa_bytes.len() {
        return Err(IosError::Protocol(format!(
            "invalid .ipa archive: Central Directory ({cd_offset}..{cd_end}) exceeds archive size {}",
            ipa_bytes.len()
        )));
    }

    // 2. Walk Central Directory headers to find `Payload/<App>.app/embedded.mobileprovision`.
    // Prefer exact top-level `Payload/*.app/embedded.mobileprovision` over nested `.appex` plugins.
    let mut cursor = cd_offset;
    let mut matched_entry: Option<ZipCdEntry> = None;

    for _ in 0..entry_count {
        if cursor >= cd_end {
            break;
        }
        let sig = read_u32_le(ipa_bytes, cursor)?;
        if sig != ZIP_CD_HEADER_SIG {
            return Err(IosError::Protocol(format!(
                "invalid .ipa archive: unexpected Central Directory signature 0x{sig:08x} at offset {cursor}"
            )));
        }

        let compression_method = read_u16_le(ipa_bytes, cursor + 10)?;
        let compressed_size = read_u32_le(ipa_bytes, cursor + 20)? as usize;
        let uncompressed_size = read_u32_le(ipa_bytes, cursor + 24)? as usize;
        let name_len = read_u16_le(ipa_bytes, cursor + 28)? as usize;
        let extra_len = read_u16_le(ipa_bytes, cursor + 30)? as usize;
        let comment_len = read_u16_le(ipa_bytes, cursor + 32)? as usize;
        let local_header_offset = read_u32_le(ipa_bytes, cursor + 42)? as usize;

        let name_start = cursor + 46;
        let name_end = name_start.checked_add(name_len).ok_or_else(|| {
            IosError::Protocol("invalid .ipa archive: entry name length overflow".to_string())
        })?;
        let next_cursor = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| {
                IosError::Protocol(
                    "invalid .ipa archive: Central Directory entry length overflow".to_string(),
                )
            })?;
        if next_cursor > cd_end {
            return Err(IosError::Protocol(
                "invalid .ipa archive: truncated Central Directory entry".to_string(),
            ));
        }

        let name = String::from_utf8_lossy(&ipa_bytes[name_start..name_end]);
        if is_app_embedded_mobileprovision_path(&name) {
            matched_entry = Some(ZipCdEntry {
                compression_method,
                compressed_size,
                uncompressed_size,
                local_header_offset,
            });
            break;
        }

        cursor = next_cursor;
    }

    let entry = matched_entry.ok_or_else(|| {
        IosError::Protocol(
            "no Payload/*.app/embedded.mobileprovision entry found in .ipa archive".to_string(),
        )
    })?;

    if entry.uncompressed_size > MAX_MOBILEPROVISION_BYTES {
        return Err(IosError::Protocol(format!(
            "embedded.mobileprovision uncompressed size {} exceeds safety cap {MAX_MOBILEPROVISION_BYTES}",
            entry.uncompressed_size
        )));
    }

    // 3. Validate Local File Header and slice the compressed entry payload.
    let lh_off = entry.local_header_offset;
    let lh_sig = read_u32_le(ipa_bytes, lh_off)?;
    if lh_sig != ZIP_LOCAL_HEADER_SIG {
        return Err(IosError::Protocol(format!(
            "invalid .ipa archive: expected Local File Header signature at offset {lh_off}, got 0x{lh_sig:08x}"
        )));
    }
    let lh_name_len = read_u16_le(ipa_bytes, lh_off + 26)? as usize;
    let lh_extra_len = read_u16_le(ipa_bytes, lh_off + 28)? as usize;
    let data_start = lh_off
        .checked_add(30)
        .and_then(|v| v.checked_add(lh_name_len))
        .and_then(|v| v.checked_add(lh_extra_len))
        .ok_or_else(|| {
            IosError::Protocol("invalid .ipa archive: Local File Header offset overflow".to_string())
        })?;
    let data_end = data_start.checked_add(entry.compressed_size).ok_or_else(|| {
        IosError::Protocol("invalid .ipa archive: entry payload length overflow".to_string())
    })?;
    if data_end > ipa_bytes.len() {
        return Err(IosError::Protocol(format!(
            "invalid .ipa archive: embedded.mobileprovision payload ({data_start}..{data_end}) exceeds archive size {}",
            ipa_bytes.len()
        )));
    }
    let payload = &ipa_bytes[data_start..data_end];

    // 4. Decode Stored or DEFLATE entry bytes.
    match entry.compression_method {
        ZIP_METHOD_STORE => {
            if payload.len() > MAX_MOBILEPROVISION_BYTES {
                return Err(IosError::Protocol(format!(
                    "embedded.mobileprovision stored size {} exceeds safety cap {MAX_MOBILEPROVISION_BYTES}",
                    payload.len()
                )));
            }
            Ok(payload.to_vec())
        }
        ZIP_METHOD_DEFLATE => {
            miniz_oxide::inflate::decompress_to_vec_with_limit(payload, MAX_MOBILEPROVISION_BYTES)
                .map_err(|err| {
                    IosError::Protocol(format!(
                        "failed to DEFLATE-decompress embedded.mobileprovision: {err:?}"
                    ))
                })
        }
        other => Err(IosError::Protocol(format!(
            "unsupported ZIP compression method {other} for embedded.mobileprovision (expected Stored=0 or DEFLATE=8)"
        ))),
    }
}

/// Extracts `Payload/*.app/embedded.mobileprovision` from a signed `.ipa` byte buffer and parses
/// its provisioning identity and expiration relative to the current wall clock.
///
/// # Errors
/// Returns [`IosError::Protocol`] if the `.ipa` ZIP structure or provisioning entry is invalid,
/// or [`IosError::Plist`] if the extracted `.mobileprovision` XML plist cannot be parsed.
pub fn extract_mobileprovision_from_ipa_bytes(
    ipa_bytes: &[u8],
) -> Result<ProvisioningProfileInfo, IosError> {
    let raw = extract_mobileprovision_raw_from_ipa_bytes(ipa_bytes)?;
    parse_mobileprovision_expiry(&raw)
}

/// Deterministic variant of [`extract_mobileprovision_from_ipa_bytes`] evaluated against an
/// explicit `now_unix` timestamp (seconds since `1970-01-01T00:00:00Z`).
///
/// # Errors
/// Returns [`IosError::Protocol`] or [`IosError::Plist`] on invalid archive or profile data.
pub fn extract_mobileprovision_from_ipa_bytes_at(
    ipa_bytes: &[u8],
    now_unix: i64,
) -> Result<ProvisioningProfileInfo, IosError> {
    let raw = extract_mobileprovision_raw_from_ipa_bytes(ipa_bytes)?;
    parse_mobileprovision_expiry_at(&raw, now_unix)
}

/// Reads an `.ipa` file from disk and parses its embedded provisioning profile.
///
/// # Errors
/// Returns [`IosError::Io`] if the file cannot be read, or [`IosError::Protocol`] /
/// [`IosError::Plist`] if the `.ipa` or `embedded.mobileprovision` is malformed.
pub fn extract_mobileprovision_from_ipa_file(
    ipa_path: &Path,
) -> Result<ProvisioningProfileInfo, IosError> {
    let bytes = std::fs::read(ipa_path)?;
    extract_mobileprovision_from_ipa_bytes(&bytes)
}

/// Probes `PATH` for common iOS signing and sideloading tools (`plumesign`, `zsign`, `codesign`,
/// `ideviceinstaller`).
#[must_use]
pub fn detect_signing_tools() -> IosSigningToolStatus {
    detect_signing_tools_with_overrides(&IosSigningToolOverrides::default())
}

/// Probes optional explicit binary overrides first, then falls back to searching `PATH`, for
/// `plumesign`, `zsign`, `codesign`, and `ideviceinstaller`.
#[must_use]
pub fn detect_signing_tools_with_overrides(
    overrides: &IosSigningToolOverrides,
) -> IosSigningToolStatus {
    let path_var = env::var_os("PATH");
    let search_dirs: Vec<PathBuf> = path_var
        .as_deref()
        .map(|raw| env::split_paths(raw).collect())
        .unwrap_or_default();
    detect_signing_tools_in_dirs(&search_dirs, overrides)
}

/// Deterministic helper that searches explicit `search_dirs` (plus `overrides`) without reading
/// process-global `PATH`.
#[must_use]
pub fn detect_signing_tools_in_dirs(
    search_dirs: &[PathBuf],
    overrides: &IosSigningToolOverrides,
) -> IosSigningToolStatus {
    IosSigningToolStatus {
        plumesign: probe_tool("plumesign", overrides.plumesign.as_deref(), search_dirs),
        zsign: probe_tool("zsign", overrides.zsign.as_deref(), search_dirs),
        codesign: probe_tool("codesign", overrides.codesign.as_deref(), search_dirs),
        ideviceinstaller: probe_tool(
            "ideviceinstaller",
            overrides.ideviceinstaller.as_deref(),
            search_dirs,
        ),
        host_os: env::consts::OS.to_string(),
    }
}

/// Builds actionable iOS signing and provisioning renewal guidance based on detected host signing
/// tools and an optional parsed [`ProvisioningProfileInfo`].
///
/// Covers both the **7-day free Apple ID personal-team renewal** workflow and the **paid Apple
/// Developer `.p12` + `.mobileprovision`** workflow.
#[must_use]
pub fn build_signing_guidance(
    tools: &IosSigningToolStatus,
    profile: Option<&ProvisioningProfileInfo>,
) -> IosSigningGuidance {
    let mut warnings = Vec::new();
    let mut likely_free_apple_id_profile = false;

    let (profile_health, summary) = match profile {
        None => (
            ProvisioningHealth::Unknown,
            "No embedded.mobileprovision metadata provided; inspect a signed .ipa to verify certificate expiry."
                .to_string(),
        ),
        Some(info) => {
            if info.creation_date_unix > 0 && info.expiration_date_unix > info.creation_date_unix {
                let total_lifetime_days =
                    (info.expiration_date_unix - info.creation_date_unix).div_euclid(86_400);
                likely_free_apple_id_profile = total_lifetime_days <= FREE_APPLE_ID_PROFILE_MAX_DAYS;
            }

            let label = format_profile_label(info);
            if info.is_expired {
                warnings.push(format!(
                    "Provisioning profile for {label} expired ({} day(s) ago); iOS will refuse to launch the app or XCTest runner until re-signed.",
                    info.days_remaining.saturating_neg()
                ));
                (
                    ProvisioningHealth::Expired,
                    format!("Provisioning profile for {label} is EXPIRED and requires immediate re-signing."),
                )
            } else if info.is_expiring_soon {
                warnings.push(format!(
                    "Provisioning profile for {label} expires in {} day(s); re-sign and re-install soon to avoid interruption.",
                    info.days_remaining
                ));
                (
                    ProvisioningHealth::ExpiringSoon,
                    format!(
                        "Provisioning profile for {label} is expiring soon ({} day(s) remaining).",
                        info.days_remaining
                    ),
                )
            } else {
                (
                    ProvisioningHealth::Valid,
                    format!(
                        "Provisioning profile for {label} is valid ({} day(s) remaining).",
                        info.days_remaining
                    ),
                )
            }
        }
    };

    if likely_free_apple_id_profile {
        warnings.push(
            "Detected a <= 10-day provisioning lifetime typical of a free Apple ID Personal Team (7-day expiry, 3 active sideloaded app limit)."
                .to_string(),
        );
    }

    if !tools.has_any_signer() {
        warnings.push(
            "No local iOS signing CLI detected in PATH (plumesign, zsign, codesign). Install plumesign (free Apple ID) or zsign (paid .p12 + .mobileprovision)."
                .to_string(),
        );
    }

    let free_apple_id_workflow = if let Some(path) = &tools.plumesign.path {
        vec![
            format!(
                "Re-sign with detected plumesign ({}) using your free Apple ID account (automatically refreshes the 7-day provisioning profile and rewrites bundle IDs if needed).",
                path.display()
            ),
            "Keep <= 3 active sideloaded apps per free Apple ID (and trust the developer profile once under Settings -> General -> VPN & Device Management).".to_string(),
            "Repeat renewal every 7 days (or before days_remaining reaches 0) and re-install the freshly signed .ipa over USB.".to_string(),
        ]
    } else {
        vec![
            "Install `plumesign` (CLI) — or use Sideloadly / iloader / Xcode Personal Team — to sign the .ipa with a free Apple ID.".to_string(),
            "Free Apple ID profiles expire every 7 days and allow up to 3 active sideloaded apps; trust the certificate once under Settings -> General -> VPN & Device Management.".to_string(),
            "Re-sign and re-install the .ipa before the 7-day window elapses to keep the runner/app launchable.".to_string(),
        ]
    };

    let paid_developer_workflow = if let Some(path) = &tools.zsign.path {
        vec![
            "Export your Apple Development or Distribution certificate as a `.p12` bundle and download a matching `.mobileprovision` profile (1-year validity, no 3-app cap) from Apple Developer Portal.".to_string(),
            format!(
                "Sign cross-platform with detected zsign ({}): `zsign -k cert.p12 -p <password> -m profile.mobileprovision -o signed.ipa unsigned.ipa`.",
                path.display()
            ),
            "Install `signed.ipa` onto the registered UDID device over USB; re-signing is only required annually when the provisioning profile expires.".to_string(),
        ]
    } else if let Some(path) = &tools.codesign.path {
        vec![
            "Import your paid Apple Developer `.p12` certificate into the macOS keychain and embed the matching `.mobileprovision` profile inside `Payload/<App>.app/embedded.mobileprovision`.".to_string(),
            format!(
                "Re-sign on macOS with detected codesign ({}): `codesign -f -s \"<Developer Identity>\" --entitlements entitlements.plist Payload/<App>.app` and zip `Payload/` back into `signed.ipa`.",
                path.display()
            ),
            "For headless Linux/Windows CI signing, install `zsign` so the same `.p12` + `.mobileprovision` assets can be signed without macOS.".to_string(),
        ]
    } else {
        vec![
            "Obtain a paid Apple Developer `.p12` signing certificate and matching `.mobileprovision` profile (1-year lifetime, no 7-day renewal churn).".to_string(),
            "Install `zsign` (cross-platform Linux/macOS/Windows) and sign via `zsign -k cert.p12 -p <password> -m profile.mobileprovision -o signed.ipa unsigned.ipa`, or use Apple `codesign` on macOS.".to_string(),
            "Install the resulting `.ipa` over USB; verify expiry afterwards with `extract_mobileprovision_from_ipa_bytes`.".to_string(),
        ]
    };

    let mut install_notes = vec![
        "Pure-Rust USB installation is built into `papz-mobile-ios` when compiled with `--features idevice-host` (`install_ipa_usb`).".to_string(),
    ];
    if let Some(path) = &tools.ideviceinstaller.path {
        install_notes.push(format!(
            "External `ideviceinstaller` is also available at {} (`ideviceinstaller -i signed.ipa`).",
            path.display()
        ));
    } else {
        install_notes.push(
            "Optional fallback: install `ideviceinstaller` if you want an external libimobiledevice CLI installer alongside the built-in Rust installer.".to_string(),
        );
    }

    IosSigningGuidance {
        profile_health,
        summary,
        likely_free_apple_id_profile,
        warnings,
        free_apple_id_workflow,
        paid_developer_workflow,
        install_notes,
    }
}

#[derive(Debug, Clone, Copy)]
struct ZipCdEntry {
    compression_method: u16,
    compressed_size: usize,
    uncompressed_size: usize,
    local_header_offset: usize,
}

fn find_zip_eocd(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < ZIP_EOCD_MIN_LEN {
        return None;
    }
    let min_offset = bytes
        .len()
        .saturating_sub(ZIP_EOCD_MIN_LEN + ZIP_MAX_COMMENT_LEN);
    let max_offset = bytes.len() - ZIP_EOCD_MIN_LEN;
    for offset in (min_offset..=max_offset).rev() {
        if let Ok(sig) = read_u32_le(bytes, offset) {
            if sig == ZIP_EOCD_SIG {
                let comment_len = read_u16_le(bytes, offset + 20).ok()? as usize;
                if offset + ZIP_EOCD_MIN_LEN + comment_len == bytes.len() {
                    return Some(offset);
                }
            }
        }
    }
    None
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, IosError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| IosError::Protocol("invalid .ipa archive: unexpected EOF reading u16".to_string()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, IosError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| IosError::Protocol("invalid .ipa archive: unexpected EOF reading u32".to_string()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn is_app_embedded_mobileprovision_path(raw: &str) -> bool {
    let normalized = raw.replace('\\', "/");
    let trimmed = normalized.trim_start_matches("./").trim_start_matches('/');
    let mut parts = trimmed.split('/');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some("Payload"), Some(app_dir), Some("embedded.mobileprovision"), None)
            if app_dir.ends_with(".app") && app_dir.len() > 4
    )
}

fn probe_tool(
    name: &str,
    override_path: Option<&Path>,
    search_dirs: &[PathBuf],
) -> DetectedSigningTool {
    if let Some(custom) = override_path {
        if is_executable_file(custom) {
            return DetectedSigningTool {
                name: name.to_string(),
                available: true,
                path: Some(custom.to_path_buf()),
            };
        }
    }

    let candidate_names = executable_candidates(name);
    for dir in search_dirs {
        for cand in &candidate_names {
            let full = dir.join(cand);
            if is_executable_file(&full) {
                return DetectedSigningTool {
                    name: name.to_string(),
                    available: true,
                    path: Some(full),
                };
            }
        }
    }

    DetectedSigningTool {
        name: name.to_string(),
        available: false,
        path: None,
    }
}

fn executable_candidates(name: &str) -> Vec<String> {
    let mut out = vec![name.to_string()];
    let exe_ext = env::consts::EXE_EXTENSION;
    if !exe_ext.is_empty() && !name.ends_with(&format!(".{exe_ext}")) {
        out.push(format!("{name}.{exe_ext}"));
    }
    if cfg!(windows) {
        let lower = name.to_ascii_lowercase();
        for ext in [".exe", ".cmd", ".bat"] {
            if !lower.ends_with(ext) {
                let candidate = format!("{name}{ext}");
                if !out.contains(&candidate) {
                    out.push(candidate);
                }
            }
        }
    }
    out
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = OsStr::new("");
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = OsStr::new("");
        true
    }
}

fn format_profile_label(info: &ProvisioningProfileInfo) -> String {
    let app = info.app_id_name.as_deref().unwrap_or("unnamed app");
    match (&info.team_name, &info.team_identifier) {
        (Some(team), Some(id)) => format!("'{app}' (team {team} / {id})"),
        (Some(team), None) => format!("'{app}' (team {team})"),
        (None, Some(id)) => format!("'{app}' (team {id})"),
        (None, None) => format!("'{app}'"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_mobileprovision_blob(creation: &str, expiration: &str) -> Vec<u8> {
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>AppIDName</key>
  <string>Papz Runner</string>
  <key>TeamIdentifier</key>
  <array><string>ABCDE12345</string></array>
  <key>TeamName</key>
  <string>Example QA Team</string>
  <key>CreationDate</key>
  <date>{creation}</date>
  <key>ExpirationDate</key>
  <date>{expiration}</date>
</dict>
</plist>"#
        );
        let mut blob = vec![0x30, 0x82, 0x05, 0x00, 0x06, 0x09, 0x2a, 0x86];
        blob.extend_from_slice(xml.as_bytes());
        blob.extend_from_slice(&[0x31, 0x82, 0x01, 0x00, 0xde, 0xad, 0xbe, 0xef]);
        blob
    }

    /// Builds a minimal valid ZIP archive with explicit Stored (`0`) or DEFLATE (`8`) entries.
    fn build_test_zip(entries: &[(&str, &[u8], u16)]) -> Vec<u8> {
        let mut archive = Vec::new();
        let mut cd_entries: Vec<(Vec<u8>, u16, u32, u32, u32)> = Vec::new();

        for &(name, raw_data, method) in entries {
            let local_offset = archive.len() as u32;
            let payload = match method {
                ZIP_METHOD_STORE => raw_data.to_vec(),
                ZIP_METHOD_DEFLATE => miniz_oxide::deflate::compress_to_vec(raw_data, 6),
                other => panic!("unsupported test method {other}"),
            };
            let name_bytes = name.as_bytes();

            // Local File Header (30 bytes + name)
            archive.extend_from_slice(&ZIP_LOCAL_HEADER_SIG.to_le_bytes());
            archive.extend_from_slice(&20u16.to_le_bytes()); // version needed
            archive.extend_from_slice(&0u16.to_le_bytes()); // flags
            archive.extend_from_slice(&method.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes()); // mod time
            archive.extend_from_slice(&0u16.to_le_bytes()); // mod date
            archive.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unused by reader)
            archive.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            archive.extend_from_slice(&(raw_data.len() as u32).to_le_bytes());
            archive.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes()); // extra len
            archive.extend_from_slice(name_bytes);
            archive.extend_from_slice(&payload);

            cd_entries.push((
                name_bytes.to_vec(),
                method,
                payload.len() as u32,
                raw_data.len() as u32,
                local_offset,
            ));
        }

        let cd_offset = archive.len() as u32;
        for (name_bytes, method, comp_len, uncomp_len, local_offset) in &cd_entries {
            archive.extend_from_slice(&ZIP_CD_HEADER_SIG.to_le_bytes());
            archive.extend_from_slice(&20u16.to_le_bytes()); // version made by
            archive.extend_from_slice(&20u16.to_le_bytes()); // version needed
            archive.extend_from_slice(&0u16.to_le_bytes()); // flags
            archive.extend_from_slice(&method.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes()); // mod time
            archive.extend_from_slice(&0u16.to_le_bytes()); // mod date
            archive.extend_from_slice(&0u32.to_le_bytes()); // crc32
            archive.extend_from_slice(&comp_len.to_le_bytes());
            archive.extend_from_slice(&uncomp_len.to_le_bytes());
            archive.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes()); // extra len
            archive.extend_from_slice(&0u16.to_le_bytes()); // comment len
            archive.extend_from_slice(&0u16.to_le_bytes()); // disk number
            archive.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            archive.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            archive.extend_from_slice(&local_offset.to_le_bytes());
            archive.extend_from_slice(name_bytes);
        }
        let cd_size = (archive.len() as u32) - cd_offset;

        // End of Central Directory (22 bytes)
        archive.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes()); // disk num
        archive.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
        archive.extend_from_slice(&(cd_entries.len() as u16).to_le_bytes());
        archive.extend_from_slice(&(cd_entries.len() as u16).to_le_bytes());
        archive.extend_from_slice(&cd_size.to_le_bytes());
        archive.extend_from_slice(&cd_offset.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes()); // comment len
        archive
    }

    #[test]
    fn extracts_stored_and_deflated_mobileprovision_from_ipa_bytes() {
        let blob = sample_mobileprovision_blob("2026-06-01T00:00:00Z", "2026-06-08T00:00:00Z");
        // 2026-06-07T00:00:00Z -> 1 day remaining (expiring soon)
        let now_unix = 1_780_790_400i64;

        let stored_ipa = build_test_zip(&[
            ("Payload/PapzIosRunner.app/Info.plist", b"<plist/>", ZIP_METHOD_STORE),
            (
                "Payload/PapzIosRunner.app/PlugIns/Ext.appex/embedded.mobileprovision",
                b"ignored plugin profile",
                ZIP_METHOD_STORE,
            ),
            (
                "Payload/PapzIosRunner.app/embedded.mobileprovision",
                &blob,
                ZIP_METHOD_STORE,
            ),
        ]);
        let info_stored =
            extract_mobileprovision_from_ipa_bytes_at(&stored_ipa, now_unix).unwrap();
        assert_eq!(info_stored.app_id_name.as_deref(), Some("Papz Runner"));
        assert_eq!(info_stored.team_identifier.as_deref(), Some("ABCDE12345"));
        assert_eq!(info_stored.team_name.as_deref(), Some("Example QA Team"));
        assert_eq!(info_stored.days_remaining, 1);
        assert!(!info_stored.is_expired);
        assert!(info_stored.is_expiring_soon);

        let deflated_ipa = build_test_zip(&[
            (
                "Payload/PapzIosRunner.app/embedded.mobileprovision",
                &blob,
                ZIP_METHOD_DEFLATE,
            ),
        ]);
        let info_deflated =
            extract_mobileprovision_from_ipa_bytes_at(&deflated_ipa, now_unix).unwrap();
        assert_eq!(info_deflated, info_stored);
    }

    #[test]
    fn rejects_ipa_without_embedded_mobileprovision_or_invalid_zip() {
        let not_zip = b"this is definitely not a zip archive";
        assert!(matches!(
            extract_mobileprovision_from_ipa_bytes(not_zip),
            Err(IosError::Protocol(_))
        ));

        let missing_profile = build_test_zip(&[
            ("Payload/Demo.app/Info.plist", b"<plist/>", ZIP_METHOD_STORE),
        ]);
        let err = extract_mobileprovision_from_ipa_bytes(&missing_profile).unwrap_err();
        assert!(err.to_string().contains("embedded.mobileprovision"));
    }

    #[test]
    fn detects_signing_tools_from_search_dirs_and_overrides() {
        let temp_root = std::env::temp_dir().join(format!(
            "papz-signing-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp_root);
        let bin_dir = temp_root.join("bin");
        let override_dir = temp_root.join("override");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&override_dir).unwrap();

        let zsign_path = bin_dir.join("zsign");
        let plumesign_override = override_dir.join("plumesign-custom");
        std::fs::write(&zsign_path, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(&plumesign_override, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&zsign_path, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&plumesign_override, std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }

        let overrides = IosSigningToolOverrides {
            plumesign: Some(plumesign_override.clone()),
            ..Default::default()
        };
        let status = detect_signing_tools_in_dirs(&[bin_dir], &overrides);
        assert!(status.plumesign.available);
        assert_eq!(status.plumesign.path.as_deref(), Some(plumesign_override.as_path()));
        assert!(status.zsign.available);
        assert_eq!(status.zsign.path.as_deref(), Some(zsign_path.as_path()));
        assert!(!status.codesign.available);
        assert!(!status.ideviceinstaller.available);
        assert!(status.has_any_signer());
        assert_eq!(status.preferred_free_apple_id_tool(), Some("plumesign"));
        assert_eq!(status.preferred_paid_cert_tool(), Some("zsign"));

        let _ = std::fs::remove_dir_all(&temp_root);
    }

    #[test]
    fn builds_guidance_for_expired_free_profile_and_paid_workflow() {
        let tools = IosSigningToolStatus {
            plumesign: DetectedSigningTool {
                name: "plumesign".to_string(),
                available: false,
                path: None,
            },
            zsign: DetectedSigningTool {
                name: "zsign".to_string(),
                available: true,
                path: Some(PathBuf::from("/usr/local/bin/zsign")),
            },
            codesign: DetectedSigningTool {
                name: "codesign".to_string(),
                available: false,
                path: None,
            },
            ideviceinstaller: DetectedSigningTool {
                name: "ideviceinstaller".to_string(),
                available: false,
                path: None,
            },
            host_os: "linux".to_string(),
        };

        let expired_7day = ProvisioningProfileInfo {
            app_id_name: Some("Papz Runner".to_string()),
            team_identifier: Some("TEAM123456".to_string()),
            team_name: Some("Personal Team".to_string()),
            creation_date_unix: 1_780_000_000,
            expiration_date_unix: 1_780_000_000 + 7 * 86_400,
            days_remaining: -2,
            is_expired: true,
            is_expiring_soon: false,
        };

        let guidance = build_signing_guidance(&tools, Some(&expired_7day));
        assert_eq!(guidance.profile_health, ProvisioningHealth::Expired);
        assert!(guidance.likely_free_apple_id_profile);
        assert!(guidance.summary.contains("EXPIRED"));
        assert!(guidance.warnings.iter().any(|w| w.contains("7-day expiry")));
        assert!(guidance
            .free_apple_id_workflow
            .iter()
            .any(|s| s.contains("plumesign")));
        assert!(guidance
            .paid_developer_workflow
            .iter()
            .any(|s| s.contains("zsign") && s.contains(".p12") && s.contains(".mobileprovision")));
        let rendered = guidance.to_string();
        assert!(rendered.contains("7-day Free Apple ID workflow"));
        assert!(rendered.contains("Paid Apple Developer"));

        // Verify valid paid 365-day profile without any local signers warns about missing CLI.
        let no_tools = IosSigningToolStatus {
            plumesign: DetectedSigningTool {
                name: "plumesign".to_string(),
                available: false,
                path: None,
            },
            zsign: DetectedSigningTool {
                name: "zsign".to_string(),
                available: false,
                path: None,
            },
            codesign: DetectedSigningTool {
                name: "codesign".to_string(),
                available: false,
                path: None,
            },
            ideviceinstaller: DetectedSigningTool {
                name: "ideviceinstaller".to_string(),
                available: false,
                path: None,
            },
            host_os: "linux".to_string(),
        };
        let paid_365 = ProvisioningProfileInfo {
            app_id_name: Some("Prod App".to_string()),
            team_identifier: Some("PAID987654".to_string()),
            team_name: Some("Org Inc.".to_string()),
            creation_date_unix: 1_780_000_000,
            expiration_date_unix: 1_780_000_000 + 365 * 86_400,
            days_remaining: 300,
            is_expired: false,
            is_expiring_soon: false,
        };
        let paid_guidance = build_signing_guidance(&no_tools, Some(&paid_365));
        assert_eq!(paid_guidance.profile_health, ProvisioningHealth::Valid);
        assert!(!paid_guidance.likely_free_apple_id_profile);
        assert!(paid_guidance
            .warnings
            .iter()
            .any(|w| w.contains("No local iOS signing CLI detected")));
    }
}
