//! Personalized Developer Disk Image (`DDI`) mounter (`mobile_image_mounter` + `tss`) and
//! `amfi` Developer Mode check/reveal helpers.

use crate::error::IosError;
use crate::host::HostProviderConfig;
use crate::rsd::{ddi_cache_dir, RsdHandshake};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Expected image type string for Personalized Developer Disk Images (iOS 17+).
pub const PERSONALIZED_IMAGE_TYPE: &str = "Personalized";
/// RSD service whose advertisement confirms DVT / Instruments services are active.
///
/// Note: on live iPadOS 17.7.12, `dtservicehub` is already advertised BEFORE Personalized DDI is
/// mounted, so it must NOT be used alone as a Personalized DDI / XCTest readiness check.
pub const DTSERVICEHUB_RSD_SERVICE: &str = "com.apple.instruments.dtservicehub";
/// Primary RSD service advertised ONLY AFTER Personalized DDI is mounted (required by XCTest).
pub const TESTMANAGERD_RSD_SERVICE: &str = "com.apple.dt.testmanagerd.remote";
/// Automation RSD companion service advertised alongside `testmanagerd.remote` after DDI mount.
pub const TESTMANAGERD_AUTOMATION_RSD_SERVICE: &str = "com.apple.dt.testmanagerd.remote.automation";

/// Returns `true` when `rsd` advertises `com.apple.instruments.dtservicehub` (for DVT-only callers).
///
/// Do NOT use this alone to decide whether Personalized DDI is mounted for XCTest: on live
/// iPadOS 17.7.12, `dtservicehub` is advertised even before DDI mount, whereas
/// [`rsd_has_testmanagerd`] accurately reflects Personalized DDI + XCTest readiness.
#[must_use]
pub fn rsd_has_dtservicehub(rsd: &RsdHandshake) -> bool {
    rsd.has_service(DTSERVICEHUB_RSD_SERVICE)
}

/// Returns `true` when `rsd` advertises `com.apple.dt.testmanagerd.remote` or
/// `com.apple.dt.testmanagerd.remote.automation`.
///
/// On live iPadOS 17.7.12, `dtservicehub` is already present before Personalized DDI mount,
/// whereas `testmanagerd.remote` (and `.automation`) only appear AFTER Personalized DDI is
/// mounted and `XCUITestService` can connect.
#[must_use]
pub fn rsd_has_testmanagerd(rsd: &RsdHandshake) -> bool {
    rsd.has_service(TESTMANAGERD_RSD_SERVICE)
        || rsd.has_service(TESTMANAGERD_AUTOMATION_RSD_SERVICE)
}

/// Pure predicate deciding whether a Personalized DDI is already mounted and XCTest-ready.
///
/// Combines:
/// - `LookupImage("Personalized")` non-empty signature
/// - `CopyDevices` non-empty list (iOS 27.0 quirk where `LookupImage` can return empty)
/// - RSD `com.apple.dt.testmanagerd.remote` / `.automation` advertisement (confirms Personalized
///   DDI is mounted and XCTest-ready without triggering a redundant ~19.5 MiB upload; `dtservicehub`
///   alone is NOT sufficient because iPadOS 17.7.12 advertises it prior to DDI mount)
#[must_use]
pub const fn is_ddi_already_mounted(
    lookup_present: bool,
    devices_present: bool,
    testmanagerd_advertised: bool,
) -> bool {
    lookup_present || devices_present || testmanagerd_advertised
}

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
/// Checks RSD `com.apple.dt.testmanagerd.remote` (or `.automation`), `LookupImage("Personalized")`,
/// and `CopyDevices` before uploading so already-mounted devices (including iOS 27.0 where
/// `LookupImage` may return empty) are handled idempotently without uploading a ~19.5 MiB image.
/// (`com.apple.instruments.dtservicehub` alone is intentionally NOT treated as DDI-mounted because
/// iPadOS 17.7.12 advertises it before Personalized DDI mounting.)
///
/// # `usbip` + `usbmuxd 1.1.1` bulk-transfer quirk
/// Streaming a ~19.5 MiB Personalized DDI through the `jktcp` RSD tunnel (`mtu=16000`) over
/// `usbip` + `usbmuxd 1.1.1` can trigger a `usbmuxd` 49152-byte bulk mux desync
/// (`handleMuxInput expected 49152 bytes, received 49398`) that wedges `usbmuxd`. Prefer
/// [`mount_personalized_ddi_usb`] (plain USB Lockdown `ImageMounter::connect`) when mounting a
/// fresh DDI over `usbip` + `usbmuxd 1.1.1`.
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

    // 2. Fast-path: if testmanagerd.remote is already advertised over RSD, Personalized DDI is
    // mounted and XCTest-ready; skip ImageMounter and avoid uploading ~19.5 MiB over jktcp.
    if is_ddi_already_mounted(false, false, rsd_has_testmanagerd(session.rsd())) {
        return Ok(DdiMountReport {
            already_mounted: true,
            mounted_via_rsd: true,
            image_type: PERSONALIZED_IMAGE_TYPE.to_string(),
            unique_chip_id,
            assets,
        });
    }

    // 3. Connect mobile_image_mounter over RSD and check whether a DDI is already mounted.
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
    if is_ddi_already_mounted(lookup_present, devices_present, false) {
        return Ok(DdiMountReport {
            already_mounted: true,
            mounted_via_rsd: true,
            image_type: PERSONALIZED_IMAGE_TYPE.to_string(),
            unique_chip_id,
            assets,
        });
    }

    // 4. Load DDI artifacts and run Personalized TSS mount over RSD.
    // Note: over usbip + usbmuxd 1.1.1, this ~19.5 MiB upload across jktcp (mtu=16000) can hit
    // `handleMuxInput expected 49152 bytes, received 49398`; callers on usbip should prefer
    // `mount_personalized_ddi_usb` to stream directly over plain USB Lockdown.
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

/// Internal plain-USB Lockdown Personalized DDI mounter reusing an existing `UsbmuxdProvider`
/// and optional ECID hint (avoiding a redundant Lockdown query when RSD already supplied ECID).
#[cfg(feature = "idevice-host")]
async fn mount_personalized_ddi_with_provider(
    provider: &idevice::provider::UsbmuxdProvider,
    assets: PersonalizedDdiAssets,
    unique_chip_id_hint: Option<u64>,
) -> Result<DdiMountReport, IosError> {
    use idevice::provider::IdeviceProvider as _;
    use idevice::IdeviceService as _;

    // 1. Resolve UniqueChipID (ECID) via paired USB Lockdown when not provided by caller.
    let unique_chip_id = match unique_chip_id_hint {
        Some(ecid) => ecid,
        None => {
            let mut lockdown = idevice::lockdown::LockdownClient::connect(provider)
                .await
                .map_err(|e| IosError::from_idevice("Lockdown connect", e))?;
            let pairing_file = provider
                .get_pairing_file()
                .await
                .map_err(|e| IosError::from_idevice("usbmuxd get_pairing_file", e))?;
            lockdown
                .start_session(&pairing_file)
                .await
                .map_err(|e| IosError::from_idevice("Lockdown start_session", e))?;
            lockdown
                .get_value(Some("UniqueChipID"), None)
                .await
                .map_err(|e| IosError::from_idevice("Lockdown GetValue(UniqueChipID)", e))?
                .as_unsigned_integer()
                .ok_or_else(|| {
                    IosError::Protocol(
                        "Lockdown GetValue(UniqueChipID) did not return an unsigned integer"
                            .to_string(),
                    )
                })?
        }
    };

    // 2. Connect mobile_image_mounter directly over plain USB Lockdown (no jktcp tunnel).
    let mut mounter = idevice::mobile_image_mounter::ImageMounter::connect(provider)
        .await
        .map_err(|e| IosError::from_idevice("ImageMounter USB Lockdown connect", e))?;

    let lookup_present = mounter
        .lookup_image(PERSONALIZED_IMAGE_TYPE)
        .await
        .map(|sig| !sig.is_empty())
        .unwrap_or(false);
    let devices_present = if lookup_present {
        true
    } else {
        mounter
            .copy_devices()
            .await
            .map(|entries| !entries.is_empty())
            .unwrap_or(false)
    };
    if is_ddi_already_mounted(lookup_present, devices_present, false) {
        return Ok(DdiMountReport {
            already_mounted: true,
            mounted_via_rsd: false,
            image_type: PERSONALIZED_IMAGE_TYPE.to_string(),
            unique_chip_id,
            assets,
        });
    }

    // 3. Stream Personalized DDI directly over USB Lockdown to avoid jktcp bulk mux desyncs.
    let image = tokio::fs::read(&assets.image_dmg).await?;
    let trustcache = tokio::fs::read(&assets.trustcache).await?;
    let build_manifest = tokio::fs::read(&assets.build_manifest).await?;

    mounter
        .mount_personalized(
            provider,
            image,
            trustcache,
            &build_manifest,
            None,
            unique_chip_id,
        )
        .await
        .map_err(|e| IosError::from_idevice("mount_personalized (USB Lockdown)", e))?;

    Ok(DdiMountReport {
        already_mounted: false,
        mounted_via_rsd: false,
        image_type: PERSONALIZED_IMAGE_TYPE.to_string(),
        unique_chip_id,
        assets,
    })
}

/// Mounts a Personalized Developer Disk Image (`Image.dmg` + `BuildManifest.plist` + `*.trustcache`)
/// directly over plain USB Lockdown (`com.apple.mobile.mobile_image_mounter`) via `UsbmuxdProvider`,
/// bypassing the `CoreDeviceProxy` + `jktcp` userspace tunnel.
///
/// # Why a plain-USB Lockdown path exists (`usbip` / `usbmuxd 1.1.1` quirk)
/// On iPadOS 17.7.12 over `usbip` + `usbmuxd 1.1.1`, uploading a ~19.5 MiB Personalized DDI
/// through the `jktcp` RSD tunnel (`mtu=16000`) triggered a `usbmuxd` 49152-byte bulk mux desync
/// (`handleMuxInput expected 49152 bytes, received 49398`) that wedged `usbmuxd`. Connecting
/// `ImageMounter::connect` directly over USB Lockdown avoids the `jktcp` tunnel for the bulk
/// write.
///
/// # Errors
/// Returns [`IosError::Protocol`] if local DDI files are missing or `UniqueChipID` cannot be read,
/// or [`IosError::Unsupported`] when compiled without `--features idevice-host`.
pub async fn mount_personalized_ddi_usb(
    udid: Option<&str>,
    ddi_dir: &Path,
    config: &HostProviderConfig,
) -> Result<DdiMountReport, IosError> {
    let assets = locate_personalized_ddi_assets(ddi_dir)?;
    #[cfg(feature = "idevice-host")]
    {
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        mount_personalized_ddi_with_provider(&provider, assets, None).await
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, config, assets);
        Err(IosError::idevice_host_disabled(
            "Personalized DDI USB Lockdown mounting (mobile_image_mounter + TSS)",
        ))
    }
}

/// Convenience wrapper that opens a userspace tunnel and ensures a Personalized DDI is mounted
/// from `ddi_dir` (defaulting to [`crate::rsd::ddi_cache_dir()`]).
///
/// Returns immediately without uploading if `com.apple.dt.testmanagerd.remote` (or `.automation`)
/// is already advertised over RSD. When a fresh upload is required, prefers plain USB Lockdown
/// (`mount_personalized_ddi_usb` path) to avoid `usbip`/`usbmuxd 1.1.1` `jktcp` 49152-byte bulk
/// mux desyncs, falling back to [`mount_personalized_ddi_rsd`] if plain USB Lockdown fails.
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
        let assets = locate_personalized_ddi_assets(&resolved_dir)?;
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let mut session = crate::host::tunnel::UserspaceTunnelSession::establish(&provider).await?;

        // Fast-path: testmanagerd.remote is already live over RSD — Personalized DDI is mounted.
        if is_ddi_already_mounted(false, false, rsd_has_testmanagerd(session.rsd())) {
            let unique_chip_id = session.unique_chip_id().unwrap_or_default();
            return Ok(DdiMountReport {
                already_mounted: true,
                mounted_via_rsd: true,
                image_type: PERSONALIZED_IMAGE_TYPE.to_string(),
                unique_chip_id,
                assets,
            });
        }

        // Prefer plain USB Lockdown for the ~19.5 MiB upload (avoids jktcp + usbmuxd 1.1.1 mux
        // desync on usbip), falling back to RSD mounter if Lockdown image mounter is unavailable.
        match mount_personalized_ddi_with_provider(&provider, assets, session.unique_chip_id())
            .await
        {
            Ok(report) => Ok(report),
            Err(_) => mount_personalized_ddi_rsd(&mut session, &resolved_dir).await,
        }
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

    #[test]
    fn is_ddi_already_mounted_combines_lookup_devices_and_testmanagerd() {
        assert!(!is_ddi_already_mounted(false, false, false));
        assert!(is_ddi_already_mounted(true, false, false));
        assert!(is_ddi_already_mounted(false, true, false));
        assert!(is_ddi_already_mounted(false, false, true));
        assert!(is_ddi_already_mounted(true, true, true));
    }

    #[test]
    fn rsd_has_dtservicehub_and_testmanagerd_distinguish_pre_and_post_ddi_mount() {
        use crate::host::tunnel::{
            convert_discovery_to_rsd_handshake, RawRsdDiscovery, RawRsdServiceEntry,
        };

        let make_rsd = |service_names: &[&str]| {
            convert_discovery_to_rsd_handshake(&RawRsdDiscovery {
                udid: "366f289a64655dcecf87a71e64602831350095b1".to_string(),
                product_version: "17.7.12".to_string(),
                build_version: Some("21H472".to_string()),
                product_type: Some("iPad7,6".to_string()),
                unique_chip_id: Some(7_425_629_299_015_718),
                protocol_version: 3,
                peer_uuid: "peer".to_string(),
                services: service_names
                    .iter()
                    .enumerate()
                    .map(|(i, name)| RawRsdServiceEntry {
                        name: (*name).to_string(),
                        entitlement: None,
                        port: 49216 + i as u16,
                        uses_remote_xpc: false,
                        features: vec![],
                        service_version: None,
                    })
                    .collect(),
            })
        };

        // Pre-DDI iPadOS 17.7.12 state: dtservicehub is already live, testmanagerd is NOT.
        let pre_ddi = make_rsd(&[DTSERVICEHUB_RSD_SERVICE]);
        assert!(rsd_has_dtservicehub(&pre_ddi));
        assert!(!rsd_has_testmanagerd(&pre_ddi));
        assert!(!is_ddi_already_mounted(
            false,
            false,
            rsd_has_testmanagerd(&pre_ddi)
        ));

        // Post-DDI state: testmanagerd.remote advertised.
        let post_ddi = make_rsd(&[DTSERVICEHUB_RSD_SERVICE, TESTMANAGERD_RSD_SERVICE]);
        assert!(rsd_has_dtservicehub(&post_ddi));
        assert!(rsd_has_testmanagerd(&post_ddi));
        assert!(is_ddi_already_mounted(
            false,
            false,
            rsd_has_testmanagerd(&post_ddi)
        ));

        // Automation companion service alone also proves DDI mounted.
        let automation_only = make_rsd(&[TESTMANAGERD_AUTOMATION_RSD_SERVICE]);
        assert!(!rsd_has_dtservicehub(&automation_only));
        assert!(rsd_has_testmanagerd(&automation_only));

        // Neither service advertised.
        let base_only = make_rsd(&["com.apple.coredevice.appservice"]);
        assert!(!rsd_has_dtservicehub(&base_only));
        assert!(!rsd_has_testmanagerd(&base_only));
    }
}
