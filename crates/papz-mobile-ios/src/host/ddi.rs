//! Personalized Developer Disk Image (`DDI`) mounter (`mobile_image_mounter` + `tss`) and
//! `amfi` Developer Mode check/reveal helpers.

use crate::error::IosError;
use crate::host::HostProviderConfig;
use crate::rsd::ddi_cache_dir;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Expected image type string for Personalized Developer Disk Images (iOS 17+).
pub const PERSONALIZED_IMAGE_TYPE: &str = "Personalized";

/// Resolved on-disk Personalized DDI bundle (`Image.dmg`, `BuildManifest.plist`, `*.trustcache`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalizedDdiAssets {
    pub image_dmg: PathBuf,
    pub build_manifest: PathBuf,
    pub trustcache: PathBuf,
}

/// Developer Mode query result from `com.apple.amfi.lockdown[.shim.remote]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeveloperModeStatus {
    pub enabled: bool,
    pub via_rsd: bool,
}

/// Outcome of a Personalized DDI mount check / mount operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DdiMountReport {
    pub already_mounted: bool,
    pub mounted_via_rsd: bool,
    pub image_type: String,
    pub unique_chip_id: u64,
    pub assets: PersonalizedDdiAssets,
}

/// Locates the three required Personalized DDI artifacts (`Image.dmg`, `BuildManifest.plist`,
/// and `*.trustcache`) inside `dir` (recursing up to depth 3).
///
/// # Errors
/// Returns [`IosError::Protocol`] with the exact missing file(s) if `dir` does not exist or is
/// incomplete.
pub fn locate_personalized_ddi_assets(dir: &Path) -> Result<PersonalizedDdiAssets, IosError> {
    if !dir.exists() {
        return Err(IosError::Protocol(format!(
            "Personalized DDI directory does not exist: {}",
            dir.display()
        )));
    }

    let mut image_dmg = None;
    let mut build_manifest = None;
    let mut trustcache = None;
    scan_ddi_dir(dir, 0, &mut image_dmg, &mut build_manifest, &mut trustcache);

    let mut missing = Vec::new();
    if image_dmg.is_none() {
        missing.push("Image.dmg");
    }
    if build_manifest.is_none() {
        missing.push("BuildManifest.plist");
    }
    if trustcache.is_none() {
        missing.push("Image.dmg.trustcache / *.trustcache");
    }

    if !missing.is_empty() {
        return Err(IosError::Protocol(format!(
            "Personalized DDI directory '{}' is missing required file(s): {}",
            dir.display(),
            missing.join(", ")
        )));
    }

    Ok(PersonalizedDdiAssets {
        image_dmg: image_dmg.expect("checked above"),
        build_manifest: build_manifest.expect("checked above"),
        trustcache: trustcache.expect("checked above"),
    })
}

fn scan_ddi_dir(
    current: &Path,
    depth: usize,
    image_dmg: &mut Option<PathBuf>,
    build_manifest: &mut Option<PathBuf>,
    trustcache: &mut Option<PathBuf>,
) {
    if depth > 3 || (image_dmg.is_some() && build_manifest.is_some() && trustcache.is_some()) {
        return;
    }
    let Ok(entries) = fs::read_dir(current) else {
        return;
    };
    let mut sorted: Vec<_> = entries.filter_map(Result::ok).collect();
    sorted.sort_by_key(fs::DirEntry::file_name);

    for entry in sorted {
        let path = entry.path();
        if path.is_dir() {
            scan_ddi_dir(&path, depth + 1, image_dmg, build_manifest, trustcache);
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if image_dmg.is_none() && (lower == "image.dmg" || lower.ends_with(".dmg")) {
            *image_dmg = Some(path);
        } else if build_manifest.is_none() && lower == "buildmanifest.plist" {
            *build_manifest = Some(path);
        } else if trustcache.is_none() && lower.ends_with(".trustcache") {
            *trustcache = Some(path);
        }
    }
}

/// Queries Developer Mode status over USB Lockdown (`com.apple.amfi.lockdown`).
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host`.
pub async fn query_developer_mode_status(
    udid: Option<&str>,
    config: &HostProviderConfig,
) -> Result<DeveloperModeStatus, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        use idevice::IdeviceService as _;
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let mut amfi = idevice::amfi::AmfiClient::connect(&provider)
            .await
            .map_err(|e| IosError::from_idevice("AMFI connect", e))?;
        let enabled = amfi
            .get_developer_mode_status()
            .await
            .map_err(|e| IosError::from_idevice("AMFI get_developer_mode_status", e))?;
        Ok(DeveloperModeStatus {
            enabled,
            via_rsd: false,
        })
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, config);
        Err(IosError::idevice_host_disabled(
            "AMFI Developer Mode status query",
        ))
    }
}

/// Reveals the `Settings -> Privacy & Security -> Developer Mode` toggle on the device UI.
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host`.
pub async fn reveal_developer_mode_in_ui(
    udid: Option<&str>,
    config: &HostProviderConfig,
) -> Result<(), IosError> {
    #[cfg(feature = "idevice-host")]
    {
        use idevice::IdeviceService as _;
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let mut amfi = idevice::amfi::AmfiClient::connect(&provider)
            .await
            .map_err(|e| IosError::from_idevice("AMFI connect", e))?;
        amfi.reveal_developer_mode_option_in_ui()
            .await
            .map_err(|e| IosError::from_idevice("AMFI reveal_developer_mode_option_in_ui", e))
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, config);
        Err(IosError::idevice_host_disabled(
            "AMFI reveal Developer Mode UI",
        ))
    }
}

/// Requests enabling Developer Mode via `amfi` (may prompt for confirmation/reboot on device).
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host`.
pub async fn enable_developer_mode(
    udid: Option<&str>,
    config: &HostProviderConfig,
) -> Result<(), IosError> {
    #[cfg(feature = "idevice-host")]
    {
        use idevice::IdeviceService as _;
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let mut amfi = idevice::amfi::AmfiClient::connect(&provider)
            .await
            .map_err(|e| IosError::from_idevice("AMFI connect", e))?;
        amfi.enable_developer_mode()
            .await
            .map_err(|e| IosError::from_idevice("AMFI enable_developer_mode", e))
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, config);
        Err(IosError::idevice_host_disabled("AMFI enable Developer Mode"))
    }
}

/// Queries Developer Mode status over an active [`crate::host::tunnel::UserspaceTunnelSession`].
#[cfg(feature = "idevice-host")]
pub async fn query_developer_mode_status_rsd(
    session: &mut crate::host::tunnel::UserspaceTunnelSession,
) -> Result<DeveloperModeStatus, IosError> {
    use idevice::RsdService as _;
    let (adapter, handshake) = session.adapter_and_handshake_mut();
    let mut amfi = idevice::amfi::AmfiClient::connect_rsd(adapter, handshake)
        .await
        .map_err(|e| IosError::from_idevice("AMFI RSD connect", e))?;
    let enabled = amfi
        .get_developer_mode_status()
        .await
        .map_err(|e| IosError::from_idevice("AMFI RSD get_developer_mode_status", e))?;
    Ok(DeveloperModeStatus {
        enabled,
        via_rsd: true,
    })
}

/// Mounts a Personalized Developer Disk Image (`Image.dmg` + `BuildManifest.plist` + `*.trustcache`)
/// over an active RSD userspace tunnel using `mobile_image_mounter::mount_personalized_rsd` + TSS.
///
/// Checks both `LookupImage("Personalized")` and `CopyDevices` before uploading so already-mounted
/// devices (including iOS 27.0 where `LookupImage` may return empty) are handled idempotently.
#[cfg(feature = "idevice-host")]
pub async fn mount_personalized_ddi_rsd(
    session: &mut crate::host::tunnel::UserspaceTunnelSession,
    ddi_dir: &Path,
) -> Result<DdiMountReport, IosError> {
    use idevice::RsdService as _;

    // 1. Validate local Personalized DDI bundle before touching device or Apple TSS.
    let assets = locate_personalized_ddi_assets(ddi_dir)?;
    let unique_chip_id = session.unique_chip_id().ok_or_else(|| {
        IosError::Protocol(
            "RSD handshake did not report UniqueChipID (ECID) required for TSS personalization"
                .to_string(),
        )
    })?;

    // 2. Connect mobile_image_mounter over RSD and check whether a DDI is already mounted.
    let (adapter, handshake) = session.adapter_and_handshake_mut();
    let mut mounter = idevice::mobile_image_mounter::ImageMounter::connect_rsd(adapter, handshake)
        .await
        .map_err(|e| IosError::from_idevice("ImageMounter RSD connect", e))?;

    let lookup_present = mounter
        .lookup_image(PERSONALIZED_IMAGE_TYPE)
        .await
        .map(|sig| !sig.is_empty())
        .unwrap_or(false);
    let devices_present = if lookup_present {
        true
    } else {
        // iOS 27.0 quirk: LookupImage can return empty even while a Personalized DDI is mounted.
        mounter
            .copy_devices()
            .await
            .map(|entries| !entries.is_empty())
            .unwrap_or(false)
    };
    if devices_present {
        return Ok(DdiMountReport {
            already_mounted: true,
            mounted_via_rsd: true,
            image_type: PERSONALIZED_IMAGE_TYPE.to_string(),
            unique_chip_id,
            assets,
        });
    }

    // 3. Load DDI artifacts and run Personalized TSS mount over RSD.
    let image = tokio::fs::read(&assets.image_dmg).await?;
    let trustcache = tokio::fs::read(&assets.trustcache).await?;
    let build_manifest = tokio::fs::read(&assets.build_manifest).await?;

    mounter
        .mount_personalized_rsd(
            adapter,
            handshake,
            image,
            trustcache,
            &build_manifest,
            None,
            unique_chip_id,
        )
        .await
        .map_err(|e| IosError::from_idevice("mount_personalized_rsd", e))?;

    Ok(DdiMountReport {
        already_mounted: false,
        mounted_via_rsd: true,
        image_type: PERSONALIZED_IMAGE_TYPE.to_string(),
        unique_chip_id,
        assets,
    })
}

/// Convenience wrapper that opens a userspace tunnel and ensures a Personalized DDI is mounted
/// from `ddi_dir` (defaulting to [`crate::rsd::ddi_cache_dir()`]).
///
/// # Errors
/// Returns [`IosError::Protocol`] if local DDI files are missing, or [`IosError::Unsupported`]
/// when compiled without `--features idevice-host`.
pub async fn ensure_personalized_ddi_mounted(
    udid: Option<&str>,
    ddi_dir: Option<&Path>,
    config: &HostProviderConfig,
) -> Result<DdiMountReport, IosError> {
    let resolved_dir = ddi_dir.map_or_else(ddi_cache_dir, Path::to_path_buf);
    #[cfg(feature = "idevice-host")]
    {
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let mut session = crate::host::tunnel::UserspaceTunnelSession::establish(&provider).await?;
        mount_personalized_ddi_rsd(&mut session, &resolved_dir).await
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, config);
        // Validate local assets first so missing-DDI guidance is clear even without idevice-host.
        let _ = locate_personalized_ddi_assets(&resolved_dir)?;
        Err(IosError::idevice_host_disabled(
            "Personalized DDI mounting (mobile_image_mounter + TSS)",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locate_personalized_ddi_assets_finds_nested_files() {
        let dir = std::env::temp_dir().join(format!(
            "papz-ddi-test-{}",
            std::process::id()
        ));
        let nested = dir.join("27C47");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("Image.dmg"), b"dmg").unwrap();
        fs::write(nested.join("BuildManifest.plist"), b"plist").unwrap();
        fs::write(nested.join("Image.dmg.trustcache"), b"tc").unwrap();

        let assets = locate_personalized_ddi_assets(&dir).unwrap();
        assert_eq!(assets.image_dmg, nested.join("Image.dmg"));
        assert_eq!(assets.build_manifest, nested.join("BuildManifest.plist"));
        assert_eq!(assets.trustcache, nested.join("Image.dmg.trustcache"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn locate_personalized_ddi_assets_reports_missing_files() {
        let dir = std::env::temp_dir().join(format!(
            "papz-ddi-missing-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Image.dmg"), b"dmg").unwrap();

        let err = locate_personalized_ddi_assets(&dir).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("BuildManifest.plist"));
        assert!(msg.contains("trustcache"));

        let _ = fs::remove_dir_all(&dir);
    }
}
