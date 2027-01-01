//! `.papztrace` failure replay bundles — secret-redacted POSIX ustar `.tar.zst` archives
//! compressed and bomb-capped via pure-Rust `sqwsh::http` Zstd streaming codecs.

use crate::MediaError;
use bytes::BytesMut;
use papz_mobile_core::sec::{atomic_write_file, redact_secrets};
use serde::{Deserialize, Serialize};
use sqwsh::http::{HttpCompressionPreset, HttpDecodeLimits, HttpDecoder, HttpEncoder, HttpEncoding};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Current `.papztrace` archive schema version.
pub const PAPZTRACE_VERSION: u32 = 1;

/// Hard decompression cap (128 MiB) enforced when reading `.papztrace` bundles.
const MAX_TRACE_UNCOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
const TAR_BLOCK_SIZE: usize = 512;

/// Metadata stored at `manifest.json` inside every `.papztrace` bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PapzTraceManifest {
    pub version: u32,
    pub created_at_ms: u64,
    pub device_serial: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    pub reason: String,
    pub has_video: bool,
    pub has_screenshot: bool,
    pub has_ui_tree: bool,
    pub crash_count: usize,
}

/// Complete failure replay bundle inputs written by [`write_papztrace`].
///
/// All text fields (`reason`, `ui_tree`, `crashes_json`, `report_json`, `device_serial`, `package`)
/// are automatically scrubbed via [`papz_mobile_core::sec::redact_secrets`] before archiving.
#[derive(Debug, Clone, Default)]
pub struct PapzTraceBundle {
    pub device_serial: String,
    pub package: Option<String>,
    pub reason: String,
    pub created_at_ms: Option<u64>,
    pub crash_count: usize,
    pub replay_mp4: Option<Vec<u8>>,
    pub screenshot_webp: Option<Vec<u8>>,
    pub ui_tree: Option<String>,
    pub crashes_json: Option<String>,
    pub report_json: Option<String>,
}

/// Writes a secret-redacted, Zstd-compressed `.papztrace` POSIX ustar archive to `path`,
/// returning the number of compressed bytes written.
pub fn write_papztrace(path: &Path, bundle: &PapzTraceBundle) -> Result<u64, MediaError> {
    let created_at_ms = bundle.created_at_ms.unwrap_or_else(now_epoch_ms);
    let mtime_secs = created_at_ms / 1000;

    // 1. Secret-redact every textual artifact before serialization.
    let redacted_ui_tree = bundle.ui_tree.as_deref().map(redact_secrets);
    let redacted_crashes = bundle.crashes_json.as_deref().map(redact_secrets);
    let redacted_report = bundle.report_json.as_deref().map(redact_secrets);

    let manifest = PapzTraceManifest {
        version: PAPZTRACE_VERSION,
        created_at_ms,
        device_serial: redact_secrets(&bundle.device_serial),
        package: bundle.package.as_deref().map(redact_secrets),
        reason: redact_secrets(&bundle.reason),
        has_video: bundle.replay_mp4.as_ref().is_some_and(|b| !b.is_empty()),
        has_screenshot: bundle
            .screenshot_webp
            .as_ref()
            .is_some_and(|b| !b.is_empty()),
        has_ui_tree: redacted_ui_tree.as_ref().is_some_and(|s| !s.is_empty()),
        crash_count: bundle.crash_count,
    };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| MediaError::Trace(format!("serialize manifest: {e}")))?;

    // 2. Pack POSIX ustar TAR archive in memory.
    let mut tar_buf = Vec::with_capacity(manifest_bytes.len() + 4096);
    append_tar_entry(&mut tar_buf, "manifest.json", &manifest_bytes, mtime_secs)?;
    if let Some(mp4) = &bundle.replay_mp4 {
        if !mp4.is_empty() {
            append_tar_entry(&mut tar_buf, "replay.mp4", mp4, mtime_secs)?;
        }
    }
    if let Some(webp) = &bundle.screenshot_webp {
        if !webp.is_empty() {
            append_tar_entry(&mut tar_buf, "screenshot.webp", webp, mtime_secs)?;
        }
    }
    if let Some(tree) = &redacted_ui_tree {
        if !tree.is_empty() {
            append_tar_entry(&mut tar_buf, "ui_tree.txt", tree.as_bytes(), mtime_secs)?;
        }
    }
    if let Some(crashes) = &redacted_crashes {
        if !crashes.is_empty() {
            append_tar_entry(&mut tar_buf, "crashes.json", crashes.as_bytes(), mtime_secs)?;
        }
    }
    if let Some(report) = &redacted_report {
        if !report.is_empty() {
            append_tar_entry(&mut tar_buf, "report.json", report.as_bytes(), mtime_secs)?;
        }
    }
    // Two 512-byte zero blocks terminate a POSIX TAR archive.
    tar_buf.resize(tar_buf.len() + TAR_BLOCK_SIZE * 2, 0);

    // 3. Compress with `sqwsh` Zstd streaming encoder and write atomically (0600).
    let compressed = zstd_compress(&tar_buf)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    atomic_write_file(path, &compressed, 0o600)
        .map_err(|e| MediaError::Trace(format!("write papztrace {}: {e}", path.display())))?;

    Ok(compressed.len() as u64)
}

/// Reads and parses `manifest.json` from a `.papztrace` archive.
pub fn read_papztrace_manifest(path: &Path) -> Result<PapzTraceManifest, MediaError> {
    let raw = read_papztrace_entry(path, "manifest.json")?.ok_or_else(|| {
        MediaError::Trace("missing manifest.json inside .papztrace archive".to_string())
    })?;
    serde_json::from_slice(&raw)
        .map_err(|e| MediaError::Trace(format!("invalid manifest.json in .papztrace: {e}")))
}

/// Extracts a single named file entry (e.g. `"replay.mp4"`, `"ui_tree.txt"`) from a `.papztrace`.
pub fn read_papztrace_entry(path: &Path, entry_name: &str) -> Result<Option<Vec<u8>>, MediaError> {
    let compressed = std::fs::read(path)?;
    let tar_bytes = zstd_decompress(&compressed)?;
    find_tar_entry(&tar_bytes, entry_name)
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn zstd_compress(input: &[u8]) -> Result<Vec<u8>, MediaError> {
    let mut encoder = HttpEncoder::new(HttpEncoding::Zstd, HttpCompressionPreset::WebDynamic)
        .map_err(|e| MediaError::Trace(format!("sqwsh zstd init: {e}")))?;
    let mut out = BytesMut::with_capacity(input.len() / 2 + 64);
    encoder
        .push_chunk(input, &mut out)
        .map_err(|e| MediaError::Trace(format!("sqwsh zstd compress: {e}")))?;
    encoder
        .finish(&mut out)
        .map_err(|e| MediaError::Trace(format!("sqwsh zstd finish: {e}")))?;
    Ok(out.to_vec())
}

fn zstd_decompress(input: &[u8]) -> Result<Vec<u8>, MediaError> {
    let limits = HttpDecodeLimits {
        max_output_bytes: MAX_TRACE_UNCOMPRESSED_BYTES,
        max_ratio: 100.0,
        ratio_grace_bytes: 2 * 1024 * 1024,
    };
    let mut decoder = HttpDecoder::new(HttpEncoding::Zstd, limits)
        .map_err(|e| MediaError::Trace(format!("sqwsh zstd decoder init: {e}")))?;
    let mut out = BytesMut::new();
    decoder
        .push_chunk(input, &mut out)
        .map_err(|e| MediaError::Trace(format!("sqwsh zstd decompress: {e}")))?;
    decoder
        .finish(&mut out)
        .map_err(|e| MediaError::Trace(format!("sqwsh zstd finish: {e}")))?;
    Ok(out.to_vec())
}

fn append_tar_entry(
    out: &mut Vec<u8>,
    name: &str,
    data: &[u8],
    mtime_secs: u64,
) -> Result<(), MediaError> {
    if name.len() > 100 || !name.is_ascii() {
        return Err(MediaError::Trace(format!(
            "invalid tar entry name '{name}'"
        )));
    }
    let mut header = [0u8; TAR_BLOCK_SIZE];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");

    let size_oct = format!("{:011o}\0", data.len());
    if size_oct.len() != 12 {
        return Err(MediaError::Trace(format!(
            "tar entry '{name}' size exceeds octal field"
        )));
    }
    header[124..136].copy_from_slice(size_oct.as_bytes());

    let mtime_oct = format!("{:011o}\0", mtime_secs & 0o777_7777_7777);
    header[136..148].copy_from_slice(mtime_oct.as_bytes());

    // Checksum field is filled with ASCII spaces during checksum calculation.
    header[148..156].fill(b' ');
    header[156] = b'0'; // regular file
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let cksum_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(cksum_str.as_bytes());

    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    let rem = data.len() % TAR_BLOCK_SIZE;
    if rem != 0 {
        out.resize(out.len() + (TAR_BLOCK_SIZE - rem), 0);
    }
    Ok(())
}

fn find_tar_entry(tar_bytes: &[u8], target: &str) -> Result<Option<Vec<u8>>, MediaError> {
    let mut pos = 0usize;
    while pos + TAR_BLOCK_SIZE <= tar_bytes.len() {
        let header = &tar_bytes[pos..pos + TAR_BLOCK_SIZE];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        // Validate header checksum.
        let stored_cksum = parse_octal(&header[148..156])?;
        let computed_cksum: u64 = header
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    u64::from(b' ')
                } else {
                    u64::from(b)
                }
            })
            .sum();
        if stored_cksum != computed_cksum {
            return Err(MediaError::Trace(format!(
                "corrupt tar header checksum at offset {pos}"
            )));
        }

        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&header[..name_end])
            .map_err(|_| MediaError::Trace("non-UTF-8 tar entry name".to_string()))?;
        let size = usize::try_from(parse_octal(&header[124..136])?)
            .map_err(|_| MediaError::Trace("tar entry size overflow".to_string()))?;

        let data_start = pos + TAR_BLOCK_SIZE;
        let data_end = data_start
            .checked_add(size)
            .ok_or_else(|| MediaError::Trace("tar entry offset overflow".to_string()))?;
        if data_end > tar_bytes.len() {
            return Err(MediaError::Trace(format!(
                "truncated tar entry '{name}'"
            )));
        }
        if name == target {
            return Ok(Some(tar_bytes[data_start..data_end].to_vec()));
        }

        let padded = size.div_ceil(TAR_BLOCK_SIZE) * TAR_BLOCK_SIZE;
        pos = data_start + padded;
    }
    Ok(None)
}

fn parse_octal(field: &[u8]) -> Result<u64, MediaError> {
    let trimmed = std::str::from_utf8(field)
        .map_err(|_| MediaError::Trace("invalid UTF-8 in tar octal field".to_string()))?
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8)
        .map_err(|e| MediaError::Trace(format!("invalid tar octal '{trimmed}': {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn papztrace_roundtrips_manifest_and_redacts_secrets() {
        let path = std::env::temp_dir().join(format!(
            "papz_mobile_trace_{}.papztrace",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);

        let bundle = PapzTraceBundle {
            device_serial: "emulator-5554".to_string(),
            package: Some("com.example.shop".to_string()),
            reason: "Checkout failed with Authorization: Bearer topsecret_token_999".to_string(),
            created_at_ms: Some(1_735_689_600_000),
            crash_count: 2,
            replay_mp4: Some(vec![0, 0, 0, 20, b'f', b't', b'y', b'p']),
            screenshot_webp: Some(b"RIFF\x10\x00\x00\x00WEBP".to_vec()),
            ui_tree: Some("EditText password=hunter2_secret api_key=sk-live1234567890".to_string()),
            crashes_json: Some(r#"[{"msg":"token=ghp_abc1234567890secret"}]"#.to_string()),
            report_json: Some(r#"{"status":"failed","jwt":"eyJhbGciOiJIUzI1NiJ9.payload.sig"}"#.to_string()),
        };

        let written = write_papztrace(&path, &bundle).expect("write_papztrace");
        assert!(written > 0);

        let manifest = read_papztrace_manifest(&path).expect("read_papztrace_manifest");
        assert_eq!(manifest.version, PAPZTRACE_VERSION);
        assert_eq!(manifest.created_at_ms, 1_735_689_600_000);
        assert_eq!(manifest.device_serial, "emulator-5554");
        assert_eq!(manifest.package.as_deref(), Some("com.example.shop"));
        assert!(manifest.has_video);
        assert!(manifest.has_screenshot);
        assert!(manifest.has_ui_tree);
        assert_eq!(manifest.crash_count, 2);
        assert!(
            !manifest.reason.contains("topsecret_token_999"),
            "manifest reason must redact bearer tokens"
        );

        let ui_tree = String::from_utf8(
            read_papztrace_entry(&path, "ui_tree.txt")
                .expect("read ui_tree")
                .expect("present"),
        )
        .expect("utf8");
        assert!(!ui_tree.contains("hunter2_secret"));
        assert!(!ui_tree.contains("sk-live1234567890"));

        let crashes = String::from_utf8(
            read_papztrace_entry(&path, "crashes.json")
                .expect("read crashes")
                .expect("present"),
        )
        .expect("utf8");
        assert!(!crashes.contains("ghp_abc1234567890secret"));

        let report = String::from_utf8(
            read_papztrace_entry(&path, "report.json")
                .expect("read report")
                .expect("present"),
        )
        .expect("utf8");
        assert!(!report.contains("eyJhbGciOiJIUzI1NiJ9"));

        let mp4 = read_papztrace_entry(&path, "replay.mp4")
            .expect("read mp4")
            .expect("present");
        assert_eq!(mp4, vec![0, 0, 0, 20, b'f', b't', b'y', b'p']);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn end_to_end_ring_buffer_mp4_mux_to_papztrace() {
        use crate::mp4_mux::mux_h264_mp4;
        use crate::video::{
            GopRingBuffer, Pmv1Packet, PMV1_CODEC_H264, PMV1_FLAG_CODEC_CONFIG, PMV1_FLAG_DELTA,
            PMV1_FLAG_KEYFRAME,
        };

        let mut ring = GopRingBuffer::default();
        ring.push(Pmv1Packet::stream_info(PMV1_CODEC_H264, 720, 1280));
        ring.push(Pmv1Packet::new(
            PMV1_FLAG_CODEC_CONFIG,
            PMV1_CODEC_H264,
            0,
            vec![
                0, 0, 0, 1, 0x67, 0x42, 0xC0, 0x1E, 0xD9, 0, 0, 1, 0x68, 0xCE, 0x38, 0x80,
            ],
        ));
        ring.push(Pmv1Packet::new(
            PMV1_FLAG_KEYFRAME,
            PMV1_CODEC_H264,
            100_000,
            vec![0, 0, 0, 1, 0x65, 0x88, 0x84, 0x21],
        ));
        ring.push(Pmv1Packet::new(
            PMV1_FLAG_DELTA,
            PMV1_CODEC_H264,
            133_333,
            vec![0, 0, 0, 1, 0x41, 0x9A, 0x24],
        ));

        let mp4 = mux_h264_mp4(&ring.snapshot()).expect("mux");
        let path = std::env::temp_dir().join(format!(
            "papz_mobile_e2e_{}.papztrace",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);

        let written = write_papztrace(
            &path,
            &PapzTraceBundle {
                device_serial: "R5CT123456".to_string(),
                package: Some("com.example.app".to_string()),
                reason: "assert_visible failed".to_string(),
                replay_mp4: Some(mp4.clone()),
                ..Default::default()
            },
        )
        .expect("write");
        assert!(written > 0);

        let manifest = read_papztrace_manifest(&path).expect("manifest");
        assert!(manifest.has_video);
        assert!(!manifest.has_screenshot);
        assert!(!manifest.has_ui_tree);
        let extracted = read_papztrace_entry(&path, "replay.mp4")
            .expect("entry")
            .expect("present");
        assert_eq!(extracted, mp4);

        let _ = std::fs::remove_file(&path);
    }
}
