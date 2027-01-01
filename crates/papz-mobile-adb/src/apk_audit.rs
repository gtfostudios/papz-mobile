//! Pure-Rust, `#![forbid(unsafe_code)]` Android 15/16/17 **16 KB page-size** ELF & ZIP auditor.
//!
//! Inspects `.apk`, `.aab`, and standalone `.so` artifacts using zero external binaries and zero
//! `unsafe` code:
//! - Minimal ZIP EOCD (including ZIP64) + Central Directory + Local File Header parser.
//! - Minimal RFC 1951 raw DEFLATE prefix inflater for compressed `.so` entries (common in `.aab`
//!   bundles and `extractNativeLibs="true"` APKs) with strict memory bounds against zip bombs.
//! - ELF64 and ELF32 Program Header (`PT_LOAD`) `p_align` verification against the Google Play
//!   16 KB page-size mandate for 64-bit ABIs (`arm64-v8a`, `x86_64`).
//! - Uncompressed `.apk` ZIP data-offset alignment check (`offset % 16384 == 0`), explicitly
//!   flagging legacy 4 KB-only alignment (`offset % 4096 == 0` but not `16384`) that breaks
//!   `extractNativeLibs="false"` on 16 KB Android devices.

use crate::wire::AdbError;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

/// Legacy Android 4 KB page size (bytes).
pub const PAGE_SIZE_4KB: u64 = 4_096;
/// Required Android 15/16/17 64-bit ELF & uncompressed APK `.so` alignment (bytes).
pub const PAGE_SIZE_16KB: u64 = 16_384;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELF_CLASS_32: u8 = 1;
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LSB: u8 = 1;
const PT_LOAD: u32 = 1;

const EM_386: u16 = 3;
const EM_ARM: u16 = 40;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const EM_RISCV: u16 = 243;

const ZIP_LFH_SIG: u32 = 0x0403_4b50;
const ZIP_CDH_SIG: u32 = 0x0201_4b50;
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;

const ZIP_METHOD_STORED: u16 = 0;
const ZIP_METHOD_DEFLATE: u16 = 8;

/// Safety caps so malformed or adversarial archives cannot exhaust host memory.
const MAX_EOCD_SEARCH_BYTES: u64 = 65_535 + 22;
const MAX_CENTRAL_DIR_BYTES: usize = 64 * 1024 * 1024;
const MAX_ELF_PHDR_TABLE_BYTES: usize = 2 * 1024 * 1024;
const INITIAL_DEFLATE_PREFIX_BYTES: usize = 8 * 1024;
const MAX_DEFLATE_HEADER_BYTES: usize = 4 * 1024 * 1024;
const MAX_COMPRESSED_READ_BYTES: usize = 32 * 1024 * 1024;

/// Type of binary artifact inspected by [`audit_artifact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    Apk,
    Aab,
    Elf,
}

/// Severity of an [`AuditFinding`] produced during 16 KB compliance auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    Error,
    Warning,
    Info,
}

/// Single human- and machine-readable diagnostic finding from an artifact audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    pub severity: AuditSeverity,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi: Option<String>,
    pub message: String,
}

/// Per-library ELF program-header and ZIP data-offset alignment result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeLibAudit {
    pub entry_path: String,
    pub abi: String,
    pub elf_class: u8,
    pub e_machine: u16,
    pub is_64bit: bool,
    pub requires_16kb: bool,
    pub load_segment_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_load_align: Option<u64>,
    pub elf_16kb_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression_method: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zip_data_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zip_16kb_aligned: Option<bool>,
    pub zip_4kb_only: bool,
    pub passed: bool,
}

/// Aggregate 16 KB page-size audit report for an `.apk`, `.aab`, or standalone `.so` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkAuditReport {
    pub path: String,
    pub artifact_kind: ArtifactKind,
    pub compliant_16kb: bool,
    pub total_native_libs: usize,
    pub checked_64bit_libs: usize,
    pub failed_libs: usize,
    pub exempt_32bit_libs: usize,
    pub libs: Vec<NativeLibAudit>,
    pub findings: Vec<AuditFinding>,
}

/// Audits a local `.apk`, `.aab`, or standalone `.so` file for Android 16 KB page-size compliance.
///
/// # Errors
/// Returns [`AdbError::LocalFile`] if the file cannot be read, is empty, or is neither a valid
/// ELF binary nor a valid ZIP archive.
pub fn audit_artifact(path: &Path) -> Result<ApkAuditReport, AdbError> {
    let mut file = File::open(path)
        .map_err(|e| AdbError::LocalFile(format!("failed to open {}: {e}", path.display())))?;
    let file_len = file
        .metadata()
        .map_err(|e| AdbError::LocalFile(format!("failed to stat {}: {e}", path.display())))?
        .len();
    if file_len < 4 {
        return Err(AdbError::LocalFile(format!(
            "artifact {} is too small ({file_len} bytes)",
            path.display()
        )));
    }

    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|e| AdbError::LocalFile(format!("failed to read {}: {e}", path.display())))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| AdbError::LocalFile(format!("failed to seek {}: {e}", path.display())))?;

    let display_path = path.display().to_string();

    // 1. Standalone ELF `.so` binary.
    if magic == ELF_MAGIC {
        let entry_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&display_path);
        let (lib, findings) = audit_elf_reader(&mut file, entry_name, file_len, None, None, ArtifactKind::Elf)?;
        return Ok(build_report(display_path, ArtifactKind::Elf, vec![lib], findings));
    }

    // 2. ZIP-backed `.apk` or `.aab` archive.
    let ext_is_aab = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("aab"));
    let kind = if ext_is_aab {
        ArtifactKind::Aab
    } else {
        ArtifactKind::Apk
    };

    audit_zip_reader(&mut file, &display_path, kind, file_len)
}

/// Audits an in-memory `.apk` or `.aab` archive byte slice (useful for tests and buffered inputs).
///
/// # Errors
/// Returns [`AdbError::LocalFile`] if `bytes` is not a valid ZIP archive.
pub fn audit_zip_bytes(
    label: &str,
    artifact_kind: ArtifactKind,
    bytes: &[u8],
) -> Result<ApkAuditReport, AdbError> {
    let mut cursor = Cursor::new(bytes);
    audit_zip_reader(&mut cursor, label, artifact_kind, bytes.len() as u64)
}

/// Audits standalone ELF64/ELF32 `.so` bytes for Android 16 KB `PT_LOAD` segment alignment.
///
/// # Errors
/// Returns [`AdbError::LocalFile`] if `bytes` is not a valid little-endian ELF32/ELF64 binary.
pub fn audit_elf_bytes(
    entry_path: &str,
    bytes: &[u8],
) -> Result<(NativeLibAudit, Vec<AuditFinding>), AdbError> {
    let mut cursor = Cursor::new(bytes);
    audit_elf_reader(
        &mut cursor,
        entry_path,
        bytes.len() as u64,
        None,
        None,
        ArtifactKind::Elf,
    )
}

// ============================================================================
// Report Aggregation & ABI Helpers
// ============================================================================

fn build_report(
    path: String,
    artifact_kind: ArtifactKind,
    libs: Vec<NativeLibAudit>,
    mut findings: Vec<AuditFinding>,
) -> ApkAuditReport {
    let total_native_libs = libs.len();
    let checked_64bit_libs = libs.iter().filter(|l| l.requires_16kb).count();
    let exempt_32bit_libs = libs.iter().filter(|l| !l.requires_16kb).count();
    let failed_libs = libs.iter().filter(|l| !l.passed).count();
    let has_error_finding = findings
        .iter()
        .any(|f| f.severity == AuditSeverity::Error);

    if total_native_libs == 0 && !has_error_finding {
        findings.push(AuditFinding {
            severity: AuditSeverity::Info,
            code: "NO_NATIVE_LIBS".to_string(),
            entry_path: None,
            abi: None,
            message: "No native .so libraries found; artifact is 16 KB page-size compliant."
                .to_string(),
        });
    }

    ApkAuditReport {
        path,
        artifact_kind,
        compliant_16kb: failed_libs == 0 && !has_error_finding,
        total_native_libs,
        checked_64bit_libs,
        failed_libs,
        exempt_32bit_libs,
        libs,
        findings,
    }
}

/// Extracts Android ABI from APK (`lib/<abi>/*.so`) or AAB (`<module>/lib/<abi>/*.so`) paths.
fn abi_from_entry_path(entry_path: &str) -> Option<&str> {
    let parts: Vec<&str> = entry_path.split('/').collect();
    // Match `lib/<abi>/<file>.so` or `<module>/lib/<abi>/<file>.so`.
    for window in parts.windows(3) {
        if window[0] == "lib" && !window[1].is_empty() && window[2].ends_with(".so") {
            return Some(window[1]);
        }
    }
    None
}

fn abi_from_elf_machine(e_machine: u16, elf_class: u8) -> String {
    match e_machine {
        EM_AARCH64 => "arm64-v8a".to_string(),
        EM_X86_64 => "x86_64".to_string(),
        EM_ARM => "armeabi-v7a".to_string(),
        EM_386 => "x86".to_string(),
        EM_RISCV if elf_class == ELF_CLASS_64 => "riscv64".to_string(),
        other => format!("unknown({other})"),
    }
}

fn abi_requires_16kb(abi: &str, is_64bit: bool) -> bool {
    match abi {
        "arm64-v8a" | "x86_64" | "riscv64" => true,
        "armeabi-v7a" | "x86" => false,
        _ => is_64bit,
    }
}

// ============================================================================
// ELF32 / ELF64 Program Header Parser
// ============================================================================

struct ElfHeaderInfo {
    elf_class: u8,
    e_machine: u16,
    e_phoff: u64,
    e_phentsize: u16,
    e_phnum: u16,
}

fn parse_elf_header(hdr: &[u8]) -> Result<ElfHeaderInfo, AdbError> {
    if hdr.len() < 52 || hdr[0..4] != ELF_MAGIC {
        return Err(AdbError::LocalFile("not a valid ELF binary".to_string()));
    }
    let elf_class = hdr[4];
    let elf_data = hdr[5];
    if elf_data != ELF_DATA_LSB {
        return Err(AdbError::LocalFile(format!(
            "unsupported ELF endianness EI_DATA={elf_data} (expected little-endian 1)"
        )));
    }
    let e_machine = read_u16_le(hdr, 18)?;

    match elf_class {
        ELF_CLASS_64 => {
            if hdr.len() < 64 {
                return Err(AdbError::LocalFile(
                    "truncated ELF64 header (< 64 bytes)".to_string(),
                ));
            }
            let e_phoff = read_u64_le(hdr, 32)?;
            let e_phentsize = read_u16_le(hdr, 54)?;
            let e_phnum = read_u16_le(hdr, 56)?;
            if e_phnum > 0 && e_phentsize < 56 {
                return Err(AdbError::LocalFile(format!(
                    "invalid ELF64 e_phentsize={e_phentsize} (expected >= 56)"
                )));
            }
            Ok(ElfHeaderInfo {
                elf_class,
                e_machine,
                e_phoff,
                e_phentsize,
                e_phnum,
            })
        }
        ELF_CLASS_32 => {
            let e_phoff = u64::from(read_u32_le(hdr, 28)?);
            let e_phentsize = read_u16_le(hdr, 42)?;
            let e_phnum = read_u16_le(hdr, 44)?;
            if e_phnum > 0 && e_phentsize < 32 {
                return Err(AdbError::LocalFile(format!(
                    "invalid ELF32 e_phentsize={e_phentsize} (expected >= 32)"
                )));
            }
            Ok(ElfHeaderInfo {
                elf_class,
                e_machine,
                e_phoff,
                e_phentsize,
                e_phnum,
            })
        }
        other => Err(AdbError::LocalFile(format!(
            "unsupported ELF class EI_CLASS={other}"
        ))),
    }
}

fn parse_load_alignments(info: &ElfHeaderInfo, phdr_bytes: &[u8]) -> Result<Vec<u64>, AdbError> {
    let ent_size = usize::from(info.e_phentsize);
    let phnum = usize::from(info.e_phnum);
    let mut aligns = Vec::new();
    for i in 0..phnum {
        let off = i
            .checked_mul(ent_size)
            .ok_or_else(|| AdbError::LocalFile("ELF program header offset overflow".to_string()))?;
        let p_type = read_u32_le(phdr_bytes, off)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_align = if info.elf_class == ELF_CLASS_64 {
            read_u64_le(phdr_bytes, off + 48)?
        } else {
            u64::from(read_u32_le(phdr_bytes, off + 28)?)
        };
        aligns.push(p_align);
    }
    Ok(aligns)
}

fn audit_elf_reader<R: Read + Seek>(
    reader: &mut R,
    entry_path: &str,
    elf_len: u64,
    compression_method: Option<u16>,
    zip_data_offset: Option<u64>,
    artifact_kind: ArtifactKind,
) -> Result<(NativeLibAudit, Vec<AuditFinding>), AdbError> {
    // 1. Read ELF header (up to 64 bytes).
    let header_read_len = usize::try_from(elf_len.min(64)).unwrap_or(64);
    let mut hdr_buf = vec![0u8; header_read_len];
    reader.seek(SeekFrom::Start(0)).map_err(|e| {
        AdbError::LocalFile(format!("failed to seek ELF header for {entry_path}: {e}"))
    })?;
    reader.read_exact(&mut hdr_buf).map_err(|e| {
        AdbError::LocalFile(format!("failed to read ELF header for {entry_path}: {e}"))
    })?;

    let info = parse_elf_header(&hdr_buf)?;

    // 2. Read only the Program Header Table slice (bounded by MAX_ELF_PHDR_TABLE_BYTES).
    let phdr_table_len = usize::from(info.e_phnum)
        .checked_mul(usize::from(info.e_phentsize))
        .ok_or_else(|| AdbError::LocalFile(format!("ELF phdr size overflow in {entry_path}")))?;
    if phdr_table_len > MAX_ELF_PHDR_TABLE_BYTES {
        return Err(AdbError::LocalFile(format!(
            "ELF program header table in {entry_path} exceeds safety cap ({phdr_table_len} bytes)"
        )));
    }
    let phdr_end = info
        .e_phoff
        .checked_add(phdr_table_len as u64)
        .ok_or_else(|| AdbError::LocalFile(format!("ELF phdr end overflow in {entry_path}")))?;
    if phdr_end > elf_len {
        return Err(AdbError::LocalFile(format!(
            "ELF program headers in {entry_path} extend past EOF ({phdr_end} > {elf_len})"
        )));
    }

    let mut phdr_buf = vec![0u8; phdr_table_len];
    if phdr_table_len > 0 {
        reader.seek(SeekFrom::Start(info.e_phoff)).map_err(|e| {
            AdbError::LocalFile(format!("failed to seek phdr table for {entry_path}: {e}"))
        })?;
        reader.read_exact(&mut phdr_buf).map_err(|e| {
            AdbError::LocalFile(format!("failed to read phdr table for {entry_path}: {e}"))
        })?;
    }

    let aligns = parse_load_alignments(&info, &phdr_buf)?;
    Ok(evaluate_native_lib(
        entry_path,
        &info,
        &aligns,
        compression_method,
        zip_data_offset,
        artifact_kind,
    ))
}

fn evaluate_native_lib(
    entry_path: &str,
    info: &ElfHeaderInfo,
    load_aligns: &[u64],
    compression_method: Option<u16>,
    zip_data_offset: Option<u64>,
    artifact_kind: ArtifactKind,
) -> (NativeLibAudit, Vec<AuditFinding>) {
    let mut findings = Vec::new();
    let machine_abi = abi_from_elf_machine(info.e_machine, info.elf_class);
    let path_abi = abi_from_entry_path(entry_path);
    let abi = path_abi.map_or_else(|| machine_abi.clone(), str::to_string);

    if let Some(p_abi) = path_abi {
        if !machine_abi.starts_with("unknown(") && p_abi != machine_abi {
            findings.push(AuditFinding {
                severity: AuditSeverity::Warning,
                code: "ABI_MISMATCH".to_string(),
                entry_path: Some(entry_path.to_string()),
                abi: Some(abi.clone()),
                message: format!(
                    "Entry path ABI '{p_abi}' does not match ELF e_machine ABI '{machine_abi}'."
                ),
            });
        }
    }

    let is_64bit = info.elf_class == ELF_CLASS_64;
    let requires_16kb = abi_requires_16kb(&abi, is_64bit);
    let load_segment_count = load_aligns.len();
    let min_load_align = load_aligns.iter().copied().min();

    // 1. Verify ELF PT_LOAD alignment against the 16 KB page-size mandate.
    let mut elf_16kb_ok = true;
    if requires_16kb {
        if load_segment_count == 0 {
            elf_16kb_ok = false;
            findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                code: "ELF_NO_PT_LOAD".to_string(),
                entry_path: Some(entry_path.to_string()),
                abi: Some(abi.clone()),
                message: format!(
                    "64-bit native library {entry_path} ({abi}) contains zero PT_LOAD segments."
                ),
            });
        } else {
            let bad_non_pow2 = load_aligns.iter().copied().find(|a| !a.is_power_of_two());
            let bad_small = load_aligns.iter().copied().find(|&a| a < PAGE_SIZE_16KB);

            if let Some(bad) = bad_non_pow2 {
                elf_16kb_ok = false;
                findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    code: "ELF_ALIGN_NOT_POW2".to_string(),
                    entry_path: Some(entry_path.to_string()),
                    abi: Some(abi.clone()),
                    message: format!(
                        "64-bit native library {entry_path} ({abi}) has non-power-of-two PT_LOAD p_align={bad}."
                    ),
                });
            } else if let Some(min_a) = min_load_align.filter(|_| bad_small.is_some()) {
                elf_16kb_ok = false;
                findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    code: "ELF_LOAD_ALIGN_LT_16KB".to_string(),
                    entry_path: Some(entry_path.to_string()),
                    abi: Some(abi.clone()),
                    message: format!(
                        "64-bit native library {entry_path} ({abi}) has min PT_LOAD p_align={min_a} (< 16384). Rebuild with -Wl,-z,max-page-size=16384 (NDK r28+)."
                    ),
                });
            }
        }
    }

    // 2. Verify uncompressed `.apk` ZIP data-offset alignment (extractNativeLibs="false").
    let is_stored = compression_method == Some(ZIP_METHOD_STORED);
    let mut zip_16kb_aligned: Option<bool> = None;
    let mut zip_4kb_only = false;
    let mut zip_check_ok = true;

    if is_stored {
        if let Some(offset) = zip_data_offset {
            let aligned_16k = offset % PAGE_SIZE_16KB == 0;
            let aligned_4k = offset % PAGE_SIZE_4KB == 0;
            zip_16kb_aligned = Some(aligned_16k);
            zip_4kb_only = aligned_4k && !aligned_16k;

            if artifact_kind == ArtifactKind::Apk && requires_16kb && !aligned_16k {
                zip_check_ok = false;
                if zip_4kb_only {
                    findings.push(AuditFinding {
                        severity: AuditSeverity::Error,
                        code: "APK_ZIP_OFFSET_4KB_ONLY".to_string(),
                        entry_path: Some(entry_path.to_string()),
                        abi: Some(abi.clone()),
                        message: format!(
                            "Uncompressed .so {entry_path} ({abi}) ZIP data offset {offset} (0x{offset:x}) is only 4 KB aligned (not 16 KB aligned); fails extractNativeLibs=\"false\" on 16 KB Android devices. Re-align with `zipalign -P 16 4` or AGP 8.5.1+."
                        ),
                    });
                } else {
                    findings.push(AuditFinding {
                        severity: AuditSeverity::Error,
                        code: "APK_ZIP_OFFSET_UNALIGNED".to_string(),
                        entry_path: Some(entry_path.to_string()),
                        abi: Some(abi.clone()),
                        message: format!(
                            "Uncompressed .so {entry_path} ({abi}) ZIP data offset {offset} (0x{offset:x}) is not 16 KB aligned (mod 16384 = {}). Re-align with `zipalign -P 16 4`.",
                            offset % PAGE_SIZE_16KB
                        ),
                    });
                }
            }
        }
    }

    let passed = if requires_16kb {
        elf_16kb_ok && zip_check_ok
    } else {
        true
    };

    let audit = NativeLibAudit {
        entry_path: entry_path.to_string(),
        abi,
        elf_class: info.elf_class,
        e_machine: info.e_machine,
        is_64bit,
        requires_16kb,
        load_segment_count,
        min_load_align,
        elf_16kb_ok,
        compression_method,
        zip_data_offset,
        zip_16kb_aligned,
        zip_4kb_only,
        passed,
    };

    (audit, findings)
}

// ============================================================================
// Minimal Pure-Rust ZIP (EOCD + ZIP64 + Central Directory + Local File Header)
// ============================================================================

struct ZipEntryMeta {
    name: String,
    compression_method: u16,
    compressed_size: u64,
    uncompressed_size: u64,
    local_header_offset: u64,
}

fn audit_zip_reader<R: Read + Seek>(
    reader: &mut R,
    label: &str,
    artifact_kind: ArtifactKind,
    file_len: u64,
) -> Result<ApkAuditReport, AdbError> {
    // 1. Locate End of Central Directory (and ZIP64 EOCD if sentinel values present).
    let (cd_offset, cd_size, cd_entries) = locate_central_directory(reader, file_len)?;

    // 2. Parse Central Directory entries and keep all `.so` native library entries.
    let so_entries = parse_central_directory_so_entries(reader, cd_offset, cd_size, cd_entries)?;

    // 3. Inspect each `.so` entry via its Local File Header and ELF program headers.
    let mut libs = Vec::with_capacity(so_entries.len());
    let mut findings = Vec::new();

    for entry in &so_entries {
        let data_offset = read_local_file_data_offset(reader, entry.local_header_offset, file_len)?;
        let data_end = data_offset
            .checked_add(entry.compressed_size)
            .ok_or_else(|| {
                AdbError::LocalFile(format!(
                    "ZIP entry {} data range overflow in {label}",
                    entry.name
                ))
            })?;
        if data_end > file_len {
            findings.push(AuditFinding {
                severity: AuditSeverity::Error,
                code: "ZIP_ENTRY_TRUNCATED".to_string(),
                entry_path: Some(entry.name.clone()),
                abi: abi_from_entry_path(&entry.name).map(str::to_string),
                message: format!(
                    "ZIP entry {} extends past archive EOF ({data_end} > {file_len}).",
                    entry.name
                ),
            });
            continue;
        }

        match entry.compression_method {
            ZIP_METHOD_STORED => {
                // Seek directly within the archive without copying the `.so` into memory.
                let mut slice_reader = SubRangeReader::new(reader, data_offset, entry.compressed_size);
                match audit_elf_reader(
                    &mut slice_reader,
                    &entry.name,
                    entry.compressed_size,
                    Some(ZIP_METHOD_STORED),
                    Some(data_offset),
                    artifact_kind,
                ) {
                    Ok((lib, mut lib_findings)) => {
                        libs.push(lib);
                        findings.append(&mut lib_findings);
                    }
                    Err(err) => {
                        findings.push(AuditFinding {
                            severity: AuditSeverity::Error,
                            code: "ELF_PARSE_ERROR".to_string(),
                            entry_path: Some(entry.name.clone()),
                            abi: abi_from_entry_path(&entry.name).map(str::to_string),
                            message: format!("Failed to parse {}: {err}", entry.name),
                        });
                    }
                }
            }
            ZIP_METHOD_DEFLATE => {
                match audit_deflated_elf_entry(reader, entry, data_offset, artifact_kind) {
                    Ok((lib, mut lib_findings)) => {
                        libs.push(lib);
                        findings.append(&mut lib_findings);
                    }
                    Err(err) => {
                        findings.push(AuditFinding {
                            severity: AuditSeverity::Error,
                            code: "ELF_DEFLATE_PARSE_ERROR".to_string(),
                            entry_path: Some(entry.name.clone()),
                            abi: abi_from_entry_path(&entry.name).map(str::to_string),
                            message: format!("Failed to inflate/parse {}: {err}", entry.name),
                        });
                    }
                }
            }
            other => {
                findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    code: "ZIP_UNSUPPORTED_COMPRESSION".to_string(),
                    entry_path: Some(entry.name.clone()),
                    abi: abi_from_entry_path(&entry.name).map(str::to_string),
                    message: format!(
                        "Unsupported ZIP compression method {other} for native library {}.",
                        entry.name
                    ),
                });
            }
        }
    }

    Ok(build_report(label.to_string(), artifact_kind, libs, findings))
}

fn audit_deflated_elf_entry<R: Read + Seek>(
    reader: &mut R,
    entry: &ZipEntryMeta,
    data_offset: u64,
    artifact_kind: ArtifactKind,
) -> Result<(NativeLibAudit, Vec<AuditFinding>), AdbError> {
    let comp_len = usize::try_from(entry.compressed_size).map_err(|_| {
        AdbError::LocalFile(format!("compressed entry {} too large", entry.name))
    })?;
    if comp_len > MAX_COMPRESSED_READ_BYTES {
        return Err(AdbError::LocalFile(format!(
            "compressed entry {} ({comp_len} bytes) exceeds safety cap",
            entry.name
        )));
    }

    reader.seek(SeekFrom::Start(data_offset)).map_err(|e| {
        AdbError::LocalFile(format!("failed to seek to {}: {e}", entry.name))
    })?;
    let mut comp_buf = vec![0u8; comp_len];
    reader.read_exact(&mut comp_buf).map_err(|e| {
        AdbError::LocalFile(format!("failed to read compressed {}: {e}", entry.name))
    })?;

    // 1. Inflate an initial 8 KiB prefix (covers ELF header + Program Headers for ~99.9% of .so).
    let initial_cap = usize::try_from(entry.uncompressed_size)
        .unwrap_or(INITIAL_DEFLATE_PREFIX_BYTES)
        .clamp(64, INITIAL_DEFLATE_PREFIX_BYTES);
    let mut inflated = inflate_raw_prefix(&comp_buf, initial_cap)?;
    let info = parse_elf_header(&inflated)?;

    let phdr_table_len = usize::from(info.e_phnum)
        .checked_mul(usize::from(info.e_phentsize))
        .ok_or_else(|| AdbError::LocalFile("ELF phdr size overflow".to_string()))?;
    let needed_u64 = info
        .e_phoff
        .checked_add(phdr_table_len as u64)
        .ok_or_else(|| AdbError::LocalFile("ELF phdr end overflow".to_string()))?;
    let needed = usize::try_from(needed_u64)
        .map_err(|_| AdbError::LocalFile("ELF phdr offset exceeds usize".to_string()))?;

    // 2. If Program Headers sit beyond the initial 8 KiB window, inflate up to `needed` (capped).
    if needed > inflated.len() {
        if needed > MAX_DEFLATE_HEADER_BYTES {
            return Err(AdbError::LocalFile(format!(
                "ELF program headers in {} sit at {needed} bytes (> {MAX_DEFLATE_HEADER_BYTES} safety cap)",
                entry.name
            )));
        }
        inflated = inflate_raw_prefix(&comp_buf, needed)?;
    }

    let phoff = usize::try_from(info.e_phoff)
        .map_err(|_| AdbError::LocalFile("ELF e_phoff overflow".to_string()))?;
    if inflated.len() < needed {
        return Err(AdbError::LocalFile(format!(
            "truncated deflated ELF {} (got {} bytes, needed {needed})",
            entry.name,
            inflated.len()
        )));
    }
    let aligns = parse_load_alignments(&info, &inflated[phoff..needed])?;
    Ok(evaluate_native_lib(
        &entry.name,
        &info,
        &aligns,
        Some(ZIP_METHOD_DEFLATE),
        Some(data_offset),
        artifact_kind,
    ))
}

fn locate_central_directory<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
) -> Result<(u64, u64, u64), AdbError> {
    if file_len < 22 {
        return Err(AdbError::LocalFile(
            "file is too small to be a valid ZIP/APK/AAB archive".to_string(),
        ));
    }
    let search_len = file_len.min(MAX_EOCD_SEARCH_BYTES);
    let search_start = file_len - search_len;
    reader.seek(SeekFrom::Start(search_start)).map_err(|e| {
        AdbError::LocalFile(format!("failed to seek ZIP tail: {e}"))
    })?;
    let mut tail = vec![0u8; usize::try_from(search_len).unwrap_or(0)];
    reader.read_exact(&mut tail).map_err(|e| {
        AdbError::LocalFile(format!("failed to read ZIP tail: {e}"))
    })?;

    // Scan backwards for valid EOCD signature where `eocd_pos + 22 + comment_len == tail.len()`.
    let mut eocd_rel: Option<usize> = None;
    let max_idx = tail.len().saturating_sub(22);
    for idx in (0..=max_idx).rev() {
        if read_u32_le(&tail, idx).ok() == Some(ZIP_EOCD_SIG) {
            let comment_len = usize::from(read_u16_le(&tail, idx + 20)?);
            if idx + 22 + comment_len == tail.len() {
                eocd_rel = Some(idx);
                break;
            }
        }
    }

    let rel = eocd_rel.ok_or_else(|| {
        AdbError::LocalFile("ZIP End of Central Directory (EOCD) record not found".to_string())
    })?;
    let eocd_abs = search_start + rel as u64;

    let mut cd_entries = u64::from(read_u16_le(&tail, rel + 10)?);
    let mut cd_size = u64::from(read_u32_le(&tail, rel + 12)?);
    let mut cd_offset = u64::from(read_u32_le(&tail, rel + 16)?);

    // Handle ZIP64 EOCD when 32-bit fields hold sentinel values.
    if (cd_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF)
        && eocd_abs >= 20
    {
        let mut loc = [0u8; 20];
        reader.seek(SeekFrom::Start(eocd_abs - 20)).map_err(|e| {
            AdbError::LocalFile(format!("failed to seek ZIP64 locator: {e}"))
        })?;
        reader.read_exact(&mut loc).map_err(|e| {
            AdbError::LocalFile(format!("failed to read ZIP64 locator: {e}"))
        })?;
        if read_u32_le(&loc, 0)? == ZIP64_LOCATOR_SIG {
            let z64_eocd_off = read_u64_le(&loc, 8)?;
            if z64_eocd_off.checked_add(56).is_some_and(|end| end <= file_len) {
                let mut z64 = [0u8; 56];
                reader.seek(SeekFrom::Start(z64_eocd_off)).map_err(|e| {
                    AdbError::LocalFile(format!("failed to seek ZIP64 EOCD: {e}"))
                })?;
                reader.read_exact(&mut z64).map_err(|e| {
                    AdbError::LocalFile(format!("failed to read ZIP64 EOCD: {e}"))
                })?;
                if read_u32_le(&z64, 0)? == ZIP64_EOCD_SIG {
                    cd_entries = read_u64_le(&z64, 32)?;
                    cd_size = read_u64_le(&z64, 40)?;
                    cd_offset = read_u64_le(&z64, 48)?;
                }
            }
        }
    }

    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| AdbError::LocalFile("ZIP Central Directory range overflow".to_string()))?;
    if cd_end > file_len {
        return Err(AdbError::LocalFile(format!(
            "ZIP Central Directory extends past EOF ({cd_end} > {file_len})"
        )));
    }
    Ok((cd_offset, cd_size, cd_entries))
}

fn parse_central_directory_so_entries<R: Read + Seek>(
    reader: &mut R,
    cd_offset: u64,
    cd_size: u64,
    cd_entries: u64,
) -> Result<Vec<ZipEntryMeta>, AdbError> {
    let cd_len = usize::try_from(cd_size).map_err(|_| {
        AdbError::LocalFile("ZIP Central Directory too large".to_string())
    })?;
    if cd_len > MAX_CENTRAL_DIR_BYTES {
        return Err(AdbError::LocalFile(format!(
            "ZIP Central Directory exceeds safety cap ({cd_len} bytes)"
        )));
    }

    reader.seek(SeekFrom::Start(cd_offset)).map_err(|e| {
        AdbError::LocalFile(format!("failed to seek Central Directory: {e}"))
    })?;
    let mut cd = vec![0u8; cd_len];
    reader.read_exact(&mut cd).map_err(|e| {
        AdbError::LocalFile(format!("failed to read Central Directory: {e}"))
    })?;

    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut count = 0u64;

    while pos + 46 <= cd.len() && count < cd_entries {
        if read_u32_le(&cd, pos)? != ZIP_CDH_SIG {
            return Err(AdbError::LocalFile(format!(
                "corrupt ZIP Central Directory header at offset {pos}"
            )));
        }
        let compression_method = read_u16_le(&cd, pos + 10)?;
        let mut compressed_size = u64::from(read_u32_le(&cd, pos + 20)?);
        let mut uncompressed_size = u64::from(read_u32_le(&cd, pos + 24)?);
        let name_len = usize::from(read_u16_le(&cd, pos + 28)?);
        let extra_len = usize::from(read_u16_le(&cd, pos + 30)?);
        let comment_len = usize::from(read_u16_le(&cd, pos + 32)?);
        let mut local_header_offset = u64::from(read_u32_le(&cd, pos + 42)?);

        let name_start = pos + 46;
        let name_end = name_start + name_len;
        let extra_end = name_end + extra_len;
        let next_pos = extra_end + comment_len;
        if next_pos > cd.len() {
            return Err(AdbError::LocalFile(
                "truncated ZIP Central Directory entry".to_string(),
            ));
        }

        // Parse ZIP64 Extended Information extra field (`0x0001`) if any 32-bit field is 0xFFFFFFFF.
        if uncompressed_size == 0xFFFF_FFFF
            || compressed_size == 0xFFFF_FFFF
            || local_header_offset == 0xFFFF_FFFF
        {
            parse_zip64_extra(
                &cd[name_end..extra_end],
                &mut uncompressed_size,
                &mut compressed_size,
                &mut local_header_offset,
            );
        }

        let name = String::from_utf8_lossy(&cd[name_start..name_end]).into_owned();
        if !name.ends_with('/') && name.ends_with(".so") {
            out.push(ZipEntryMeta {
                name,
                compression_method,
                compressed_size,
                uncompressed_size,
                local_header_offset,
            });
        }

        pos = next_pos;
        count += 1;
    }

    Ok(out)
}

fn parse_zip64_extra(
    extra: &[u8],
    uncompressed_size: &mut u64,
    compressed_size: &mut u64,
    local_header_offset: &mut u64,
) {
    let mut i = 0usize;
    while i + 4 <= extra.len() {
        let Ok(header_id) = read_u16_le(extra, i) else {
            break;
        };
        let Ok(data_len) = read_u16_le(extra, i + 2) else {
            break;
        };
        let field_start = i + 4;
        let field_end = field_start.saturating_add(usize::from(data_len));
        if field_end > extra.len() {
            break;
        }
        if header_id == 0x0001 {
            let mut cur = field_start;
            if *uncompressed_size == 0xFFFF_FFFF && cur + 8 <= field_end {
                if let Ok(v) = read_u64_le(extra, cur) {
                    *uncompressed_size = v;
                }
                cur += 8;
            }
            if *compressed_size == 0xFFFF_FFFF && cur + 8 <= field_end {
                if let Ok(v) = read_u64_le(extra, cur) {
                    *compressed_size = v;
                }
                cur += 8;
            }
            if *local_header_offset == 0xFFFF_FFFF && cur + 8 <= field_end {
                if let Ok(v) = read_u64_le(extra, cur) {
                    *local_header_offset = v;
                }
            }
            break;
        }
        i = field_end;
    }
}

fn read_local_file_data_offset<R: Read + Seek>(
    reader: &mut R,
    local_header_offset: u64,
    file_len: u64,
) -> Result<u64, AdbError> {
    if local_header_offset
        .checked_add(30)
        .is_none_or(|end| end > file_len)
    {
        return Err(AdbError::LocalFile(format!(
            "ZIP Local File Header at {local_header_offset} extends past EOF"
        )));
    }
    let mut lfh = [0u8; 30];
    reader
        .seek(SeekFrom::Start(local_header_offset))
        .map_err(|e| AdbError::LocalFile(format!("failed to seek Local File Header: {e}")))?;
    reader
        .read_exact(&mut lfh)
        .map_err(|e| AdbError::LocalFile(format!("failed to read Local File Header: {e}")))?;
    if read_u32_le(&lfh, 0)? != ZIP_LFH_SIG {
        return Err(AdbError::LocalFile(format!(
            "invalid ZIP Local File Header signature at offset {local_header_offset}"
        )));
    }
    let name_len = u64::from(read_u16_le(&lfh, 26)?);
    let extra_len = u64::from(read_u16_le(&lfh, 28)?);
    // Exact data offset (critical: zipalign pads LFH extra_len independently of Central Directory).
    local_header_offset
        .checked_add(30)
        .and_then(|v| v.checked_add(name_len))
        .and_then(|v| v.checked_add(extra_len))
        .ok_or_else(|| AdbError::LocalFile("ZIP data offset overflow".to_string()))
}

/// Bounded read/seek window over a stored ZIP entry inside a larger `Read + Seek` stream.
struct SubRangeReader<'a, R> {
    inner: &'a mut R,
    base: u64,
    len: u64,
    pos: u64,
}

impl<'a, R: Read + Seek> SubRangeReader<'a, R> {
    fn new(inner: &'a mut R, base: u64, len: u64) -> Self {
        Self {
            inner,
            base,
            len,
            pos: 0,
        }
    }
}

impl<R: Read + Seek> Read for SubRangeReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let remaining = usize::try_from(self.len - self.pos).unwrap_or(usize::MAX);
        let to_read = buf.len().min(remaining);
        self.inner.seek(SeekFrom::Start(self.base + self.pos))?;
        let n = self.inner.read(&mut buf[..to_read])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for SubRangeReader<'_, R> {
    fn seek(&mut self, style: SeekFrom) -> std::io::Result<u64> {
        let next: i128 = match style {
            SeekFrom::Start(off) => i128::from(off),
            SeekFrom::End(delta) => i128::from(self.len) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if next < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek before start of ZIP entry",
            ));
        }
        self.pos = u64::try_from(next).unwrap_or(self.len);
        Ok(self.pos)
    }
}

// ============================================================================
// Minimal Pure-Rust RFC 1951 Raw DEFLATE Prefix Inflater (Zero External Deps)
// ============================================================================

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, AdbError> {
        while self.bit_count < n {
            let b = *self
                .data
                .get(self.byte_pos)
                .ok_or_else(|| AdbError::LocalFile("unexpected EOF in DEFLATE stream".into()))?;
            self.byte_pos += 1;
            self.bit_buf |= u32::from(b) << self.bit_count;
            self.bit_count += 8;
        }
        let mask = if n == 32 { u32::MAX } else { (1u32 << n) - 1 };
        let val = self.bit_buf & mask;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let drop_bits = self.bit_count % 8;
        self.bit_buf >>= drop_bits;
        self.bit_count -= drop_bits;
    }

    fn read_aligned_u16(&mut self) -> Result<u16, AdbError> {
        let lo = self.read_bits(8)?;
        let hi = self.read_bits(8)?;
        Ok((lo | (hi << 8)) as u16)
    }

    fn read_aligned_bytes(&mut self, count: usize, out: &mut Vec<u8>, max_out: usize) -> Result<(), AdbError> {
        for _ in 0..count {
            let b = self.read_bits(8)? as u8;
            if out.len() < max_out {
                out.push(b);
            }
        }
        Ok(())
    }
}

struct HuffmanTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, AdbError> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(AdbError::LocalFile("invalid DEFLATE Huffman code length".into()));
            }
            if len > 0 {
                counts[usize::from(len)] += 1;
            }
        }

        // Verify canonical tree is not over-subscribed.
        let mut left: i32 = 1;
        for &c in &counts[1..=15] {
            left = (left << 1) - i32::from(c);
            if left < 0 {
                return Err(AdbError::LocalFile(
                    "over-subscribed DEFLATE Huffman tree".into(),
                ));
            }
        }

        let mut offsets = [0usize; 16];
        let mut total = 0usize;
        for len in 1..=15 {
            offsets[len] = total;
            total += usize::from(counts[len]);
        }

        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[usize::from(len)];
                symbols[idx] = sym as u16;
                offsets[usize::from(len)] += 1;
            }
        }

        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, AdbError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for len in 1..=15 {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                return Ok(self.symbols[index + (code - first) as usize]);
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(AdbError::LocalFile("invalid DEFLATE Huffman symbol".into()))
    }
}

/// Inflates up to `max_output` bytes of an RFC 1951 raw DEFLATE stream.
fn inflate_raw_prefix(compressed: &[u8], max_output: usize) -> Result<Vec<u8>, AdbError> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let mut reader = BitReader::new(compressed);
    let mut out = Vec::with_capacity(max_output.min(64 * 1024));

    loop {
        if out.len() >= max_output {
            break;
        }
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;

        match btype {
            // Uncompressed stored block.
            0 => {
                reader.align_to_byte();
                let len = reader.read_aligned_u16()?;
                let nlen = reader.read_aligned_u16()?;
                if len != !nlen {
                    return Err(AdbError::LocalFile(
                        "corrupt DEFLATE stored block length check".into(),
                    ));
                }
                reader.read_aligned_bytes(usize::from(len), &mut out, max_output)?;
            }
            // Fixed or dynamic Huffman block.
            1 | 2 => {
                let (litlen_table, dist_table) = if btype == 1 {
                    let mut ll = [0u8; 288];
                    ll[0..=143].fill(8);
                    ll[144..=255].fill(9);
                    ll[256..=279].fill(7);
                    ll[280..=287].fill(8);
                    let dl = [5u8; 32];
                    (
                        HuffmanTable::from_lengths(&ll)?,
                        HuffmanTable::from_lengths(&dl)?,
                    )
                } else {
                    let hlit = reader.read_bits(5)? as usize + 257;
                    let hdist = reader.read_bits(5)? as usize + 1;
                    let hclen = reader.read_bits(4)? as usize + 4;
                    if hlit > 286 || hdist > 30 {
                        return Err(AdbError::LocalFile(
                            "invalid DEFLATE dynamic Huffman header counts".into(),
                        ));
                    }
                    let mut cl_lens = [0u8; 19];
                    for &idx in CL_ORDER.iter().take(hclen) {
                        cl_lens[idx] = reader.read_bits(3)? as u8;
                    }
                    let cl_table = HuffmanTable::from_lengths(&cl_lens)?;
                    let total_codes = hlit + hdist;
                    let mut all_lens = Vec::with_capacity(total_codes);
                    while all_lens.len() < total_codes {
                        let sym = cl_table.decode(&mut reader)?;
                        match sym {
                            0..=15 => all_lens.push(sym as u8),
                            16 => {
                                let prev = *all_lens.last().ok_or_else(|| {
                                    AdbError::LocalFile(
                                        "DEFLATE repeat-prev code at start of table".into(),
                                    )
                                })?;
                                let repeat = reader.read_bits(2)? as usize + 3;
                                all_lens.resize(all_lens.len() + repeat, prev);
                            }
                            17 => {
                                let repeat = reader.read_bits(3)? as usize + 3;
                                all_lens.resize(all_lens.len() + repeat, 0);
                            }
                            18 => {
                                let repeat = reader.read_bits(7)? as usize + 11;
                                all_lens.resize(all_lens.len() + repeat, 0);
                            }
                            _ => {
                                return Err(AdbError::LocalFile(
                                    "invalid DEFLATE code-length symbol".into(),
                                ));
                            }
                        }
                    }
                    if all_lens.len() != total_codes {
                        return Err(AdbError::LocalFile(
                            "DEFLATE dynamic code-length table overflow".into(),
                        ));
                    }
                    (
                        HuffmanTable::from_lengths(&all_lens[..hlit])?,
                        HuffmanTable::from_lengths(&all_lens[hlit..])?,
                    )
                };

                loop {
                    if out.len() >= max_output {
                        return Ok(out);
                    }
                    let sym = litlen_table.decode(&mut reader)?;
                    match sym {
                        0..=255 => out.push(sym as u8),
                        256 => break,
                        257..=285 => {
                            let idx = usize::from(sym - 257);
                            let length = usize::from(LEN_BASE[idx])
                                + reader.read_bits(LEN_EXTRA[idx])? as usize;
                            let dist_sym = usize::from(dist_table.decode(&mut reader)?);
                            if dist_sym >= 30 {
                                return Err(AdbError::LocalFile(
                                    "invalid DEFLATE distance symbol".into(),
                                ));
                            }
                            let dist = usize::from(DIST_BASE[dist_sym])
                                + reader.read_bits(DIST_EXTRA[dist_sym])? as usize;
                            if dist == 0 || dist > out.len() {
                                return Err(AdbError::LocalFile(
                                    "invalid DEFLATE back-reference distance".into(),
                                ));
                            }
                            for _ in 0..length {
                                if out.len() >= max_output {
                                    return Ok(out);
                                }
                                let b = out[out.len() - dist];
                                out.push(b);
                            }
                        }
                        _ => {
                            return Err(AdbError::LocalFile(
                                "invalid DEFLATE literal/length symbol".into(),
                            ));
                        }
                    }
                }
            }
            _ => {
                return Err(AdbError::LocalFile(
                    "reserved DEFLATE block type 3".into(),
                ));
            }
        }

        if bfinal != 0 {
            break;
        }
    }

    Ok(out)
}

// ============================================================================
// Safe Little-Endian Primitive Readers
// ============================================================================

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, AdbError> {
    let slice = buf
        .get(off..off + 2)
        .ok_or_else(|| AdbError::LocalFile("unexpected EOF reading u16".into()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, AdbError> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| AdbError::LocalFile("unexpected EOF reading u32".into()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, AdbError> {
    let slice = buf
        .get(off..off + 8)
        .ok_or_else(|| AdbError::LocalFile("unexpected EOF reading u64".into()))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    /// Builds a minimal synthetic little-endian ELF64 binary with the given `e_machine` and
    /// `PT_LOAD` `p_align` values (plus a trailing `PT_DYNAMIC` segment to confirm non-LOAD
    /// segments are ignored).
    fn build_synthetic_elf64(e_machine: u16, load_aligns: &[u64]) -> Vec<u8> {
        let phoff: u64 = 64;
        let phentsize: u16 = 56;
        let phnum: u16 = (load_aligns.len() + 1) as u16;
        let mut buf = vec![0u8; 64 + usize::from(phnum) * usize::from(phentsize)];

        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELF_CLASS_64;
        buf[5] = ELF_DATA_LSB;
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        buf[32..40].copy_from_slice(&phoff.to_le_bytes());
        buf[54..56].copy_from_slice(&phentsize.to_le_bytes());
        buf[56..58].copy_from_slice(&phnum.to_le_bytes());

        for (i, &align) in load_aligns.iter().enumerate() {
            let off = 64 + i * 56;
            buf[off..off + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            buf[off + 48..off + 56].copy_from_slice(&align.to_le_bytes());
        }
        // Add a PT_DYNAMIC (p_type = 2) with p_align = 8 to verify only PT_LOAD is checked.
        let dyn_off = 64 + load_aligns.len() * 56;
        buf[dyn_off..dyn_off + 4].copy_from_slice(&2u32.to_le_bytes());
        buf[dyn_off + 48..dyn_off + 56].copy_from_slice(&8u64.to_le_bytes());
        buf
    }

    /// Builds a minimal synthetic little-endian ELF32 binary with the given `e_machine` and
    /// `PT_LOAD` `p_align` values.
    fn build_synthetic_elf32(e_machine: u16, load_aligns: &[u32]) -> Vec<u8> {
        let phoff: u32 = 52;
        let phentsize: u16 = 32;
        let phnum: u16 = load_aligns.len() as u16;
        let mut buf = vec![0u8; 52 + usize::from(phnum) * usize::from(phentsize)];

        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELF_CLASS_32;
        buf[5] = ELF_DATA_LSB;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        buf[28..32].copy_from_slice(&phoff.to_le_bytes());
        buf[42..44].copy_from_slice(&phentsize.to_le_bytes());
        buf[44..46].copy_from_slice(&phnum.to_le_bytes());

        for (i, &align) in load_aligns.iter().enumerate() {
            let off = 52 + i * 32;
            buf[off..off + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            buf[off + 28..off + 32].copy_from_slice(&align.to_le_bytes());
        }
        buf
    }

    struct SyntheticZipEntry<'a> {
        name: &'a str,
        method: u16,
        data: &'a [u8],
        uncompressed_len: u32,
        /// Optional target alignment for the Local File Header data offset (emulating `zipalign`).
        align_data_to: Option<usize>,
    }

    /// Builds a valid minimal ZIP archive with optional LFH extra-field padding to test exact
    /// 4 KB vs 16 KB uncompressed `.so` data offsets.
    fn build_synthetic_zip(entries: &[SyntheticZipEntry<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();

        for entry in entries {
            let lfh_offset = out.len() as u32;
            let name_bytes = entry.name.as_bytes();
            let base_data_off = out.len() + 30 + name_bytes.len();
            let extra_pad_len = match entry.align_data_to {
                Some(align) if align > 0 => {
                    let rem = base_data_off % align;
                    if rem == 0 { 0 } else { align - rem }
                }
                _ => 0,
            };

            // Local File Header
            out.extend_from_slice(&ZIP_LFH_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&entry.method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unused by header auditor)
            out.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&entry.uncompressed_len.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&(extra_pad_len as u16).to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.resize(out.len() + extra_pad_len, 0);
            out.extend_from_slice(entry.data);

            // Central Directory Header
            cd.extend_from_slice(&ZIP_CDH_SIG.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&entry.method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
            cd.extend_from_slice(&0u32.to_le_bytes()); // crc32
            cd.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&entry.uncompressed_len.to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len (intentionally 0 unlike LFH!)
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk number
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attr
            cd.extend_from_slice(&0u32.to_le_bytes()); // external attr
            cd.extend_from_slice(&lfh_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        // End of Central Directory
        out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out
    }

    /// Encodes `payload` into a valid RFC 1951 raw DEFLATE stored block (BTYPE=00) to test the
    /// DEFLATE pipeline without external compression crates.
    fn deflate_stored_block(payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u16;
        let nlen = !len;
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(0x01); // BFINAL=1, BTYPE=00
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Encodes `payload` into a valid RFC 1951 fixed-Huffman (BTYPE=01) raw DEFLATE stream
    /// (literal symbols only) to exercise the Huffman bit decoder.
    fn deflate_fixed_huffman_literals(payload: &[u8]) -> Vec<u8> {
        struct BitWriter {
            out: Vec<u8>,
            buf: u32,
            bits: u8,
        }
        impl BitWriter {
            fn write_lsb(&mut self, val: u32, count: u8) {
                self.buf |= val << self.bits;
                self.bits += count;
                while self.bits >= 8 {
                    self.out.push((self.buf & 0xFF) as u8);
                    self.buf >>= 8;
                    self.bits -= 8;
                }
            }
            fn write_huffman_msb(&mut self, code: u32, len: u8) {
                // Huffman codes are emitted MSB-first into the LSB-first bitstream.
                for shift in (0..len).rev() {
                    self.write_lsb((code >> shift) & 1, 1);
                }
            }
            fn finish(mut self) -> Vec<u8> {
                if self.bits > 0 {
                    self.out.push((self.buf & 0xFF) as u8);
                }
                self.out
            }
        }

        let mut bw = BitWriter {
            out: Vec::new(),
            buf: 0,
            bits: 0,
        };
        bw.write_lsb(1, 1); // BFINAL = 1
        bw.write_lsb(1, 2); // BTYPE = 01 (fixed Huffman)
        for &b in payload {
            let sym = u32::from(b);
            if sym <= 143 {
                bw.write_huffman_msb(0b0011_0000 + sym, 8);
            } else {
                bw.write_huffman_msb(0b1_1001_0000 + (sym - 144), 9);
            }
        }
        // End-of-block symbol 256 -> 7-bit code 0000000
        bw.write_huffman_msb(0, 7);
        bw.finish()
    }

    #[test]
    fn elf64_arm64_16kb_aligned_passes() {
        let elf = build_synthetic_elf64(EM_AARCH64, &[16_384, 65_536]);
        let (lib, findings) =
            audit_elf_bytes("lib/arm64-v8a/libpapz_jni.so", &elf).expect("parse elf64");
        assert_eq!(lib.abi, "arm64-v8a");
        assert_eq!(lib.elf_class, 2);
        assert_eq!(lib.e_machine, 183);
        assert!(lib.is_64bit);
        assert!(lib.requires_16kb);
        assert_eq!(lib.load_segment_count, 2);
        assert_eq!(lib.min_load_align, Some(16_384));
        assert!(lib.elf_16kb_ok);
        assert!(lib.passed);
        assert!(findings.is_empty());
    }

    #[test]
    fn elf64_arm64_4kb_aligned_fails_16kb_mandate() {
        let elf = build_synthetic_elf64(EM_AARCH64, &[16_384, 4_096]);
        let (lib, findings) =
            audit_elf_bytes("lib/arm64-v8a/liblegacy.so", &elf).expect("parse elf64");
        assert_eq!(lib.abi, "arm64-v8a");
        assert!(lib.requires_16kb);
        assert_eq!(lib.min_load_align, Some(4_096));
        assert!(!lib.elf_16kb_ok);
        assert!(!lib.passed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, AuditSeverity::Error);
        assert_eq!(findings[0].code, "ELF_LOAD_ALIGN_LT_16KB");
        assert!(findings[0].message.contains("4096"));
    }

    #[test]
    fn elf32_armeabi_v7a_is_exempt_from_16kb_mandate() {
        let elf = build_synthetic_elf32(EM_ARM, &[4_096, 4_096]);
        let (lib, findings) =
            audit_elf_bytes("lib/armeabi-v7a/libpapz_jni.so", &elf).expect("parse elf32");
        assert_eq!(lib.abi, "armeabi-v7a");
        assert_eq!(lib.elf_class, 1);
        assert_eq!(lib.e_machine, 40);
        assert!(!lib.is_64bit);
        assert!(!lib.requires_16kb);
        assert_eq!(lib.min_load_align, Some(4_096));
        assert!(lib.passed);
        assert!(findings.is_empty());
    }

    #[test]
    fn standalone_elf_derives_abi_from_e_machine() {
        let x64_elf = build_synthetic_elf64(EM_X86_64, &[16_384]);
        let (lib, _) = audit_elf_bytes("libengine.so", &x64_elf).expect("parse x86_64");
        assert_eq!(lib.abi, "x86_64");
        assert!(lib.passed);

        let x86_elf = build_synthetic_elf32(EM_386, &[4_096]);
        let (lib32, _) = audit_elf_bytes("libengine32.so", &x86_elf).expect("parse x86");
        assert_eq!(lib32.abi, "x86");
        assert!(!lib32.requires_16kb);
        assert!(lib32.passed);
    }

    #[test]
    fn apk_uncompressed_so_16kb_vs_4kb_zip_alignment() {
        let elf16 = build_synthetic_elf64(EM_AARCH64, &[16_384, 16_384]);
        let elf32 = build_synthetic_elf32(EM_ARM, &[4_096]);

        // 1. Compliant APK: 64-bit stored `.so` aligned to 16384 bytes + 32-bit exempt `.so`.
        let good_apk = build_synthetic_zip(&[
            SyntheticZipEntry {
                name: "lib/arm64-v8a/libpapz_jni.so",
                method: ZIP_METHOD_STORED,
                data: &elf16,
                uncompressed_len: elf16.len() as u32,
                align_data_to: Some(16_384),
            },
            SyntheticZipEntry {
                name: "lib/armeabi-v7a/libpapz_jni.so",
                method: ZIP_METHOD_STORED,
                data: &elf32,
                uncompressed_len: elf32.len() as u32,
                align_data_to: Some(4_096),
            },
        ]);
        let good_report =
            audit_zip_bytes("good.apk", ArtifactKind::Apk, &good_apk).expect("audit good apk");
        assert!(good_report.compliant_16kb);
        assert_eq!(good_report.total_native_libs, 2);
        assert_eq!(good_report.checked_64bit_libs, 1);
        assert_eq!(good_report.exempt_32bit_libs, 1);
        assert_eq!(good_report.failed_libs, 0);
        assert_eq!(good_report.libs[0].zip_16kb_aligned, Some(true));
        assert!(!good_report.libs[0].zip_4kb_only);

        // 2. Failing APK: ELF is 16 KB aligned internally, but ZIP data offset is only 4 KB aligned
        //    (4096 mod 16384 != 0) — fails Play Store extractNativeLibs="false" on 16 KB devices.
        let bad_apk = build_synthetic_zip(&[SyntheticZipEntry {
            name: "lib/arm64-v8a/libpapz_jni.so",
            method: ZIP_METHOD_STORED,
            data: &elf16,
            uncompressed_len: elf16.len() as u32,
            align_data_to: Some(4_096),
        }]);
        let bad_report =
            audit_zip_bytes("bad_4k_zip.apk", ArtifactKind::Apk, &bad_apk).expect("audit bad apk");
        assert!(!bad_report.compliant_16kb);
        assert_eq!(bad_report.failed_libs, 1);
        assert!(bad_report.libs[0].elf_16kb_ok);
        assert_eq!(bad_report.libs[0].zip_16kb_aligned, Some(false));
        assert!(bad_report.libs[0].zip_4kb_only);
        assert!(bad_report
            .findings
            .iter()
            .any(|f| f.code == "APK_ZIP_OFFSET_4KB_ONLY"));
    }

    #[test]
    fn aab_deflated_entries_support_stored_and_fixed_huffman_blocks() {
        let elf16 = build_synthetic_elf64(EM_AARCH64, &[16_384]);
        let elf4 = build_synthetic_elf64(EM_X86_64, &[4_096]);

        let comp_stored = deflate_stored_block(&elf16);
        let comp_huff = deflate_fixed_huffman_literals(&elf4);

        let aab = build_synthetic_zip(&[
            SyntheticZipEntry {
                name: "base/lib/arm64-v8a/libpapz_jni.so",
                method: ZIP_METHOD_DEFLATE,
                data: &comp_stored,
                uncompressed_len: elf16.len() as u32,
                align_data_to: None,
            },
            SyntheticZipEntry {
                name: "feature_voice/lib/x86_64/libvoice_jni.so",
                method: ZIP_METHOD_DEFLATE,
                data: &comp_huff,
                uncompressed_len: elf4.len() as u32,
                align_data_to: None,
            },
        ]);

        let report =
            audit_zip_bytes("app-release.aab", ArtifactKind::Aab, &aab).expect("audit aab");
        assert!(!report.compliant_16kb);
        assert_eq!(report.total_native_libs, 2);
        assert_eq!(report.checked_64bit_libs, 2);
        assert_eq!(report.failed_libs, 1);
        assert!(report.libs[0].passed);
        assert_eq!(report.libs[0].abi, "arm64-v8a");
        assert!(!report.libs[1].passed);
        assert_eq!(report.libs[1].abi, "x86_64");
        assert_eq!(report.libs[1].min_load_align, Some(4_096));
    }

    #[test]
    fn audit_artifact_reads_standalone_so_and_apk_from_disk() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "papz_apk_audit_test_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);

        let so_path = tmp_dir.join("libpapz_jni.so");
        let elf16 = build_synthetic_elf64(EM_AARCH64, &[16_384]);
        std::fs::File::create(&so_path)
            .unwrap()
            .write_all(&elf16)
            .unwrap();

        let so_report = audit_artifact(&so_path).expect("audit standalone .so");
        assert_eq!(so_report.artifact_kind, ArtifactKind::Elf);
        assert!(so_report.compliant_16kb);
        assert_eq!(so_report.libs[0].abi, "arm64-v8a");

        let apk_path = tmp_dir.join("sample.apk");
        let apk_bytes = build_synthetic_zip(&[SyntheticZipEntry {
            name: "lib/arm64-v8a/libpapz_jni.so",
            method: ZIP_METHOD_STORED,
            data: &elf16,
            uncompressed_len: elf16.len() as u32,
            align_data_to: Some(16_384),
        }]);
        std::fs::File::create(&apk_path)
            .unwrap()
            .write_all(&apk_bytes)
            .unwrap();

        let apk_report = audit_artifact(&apk_path).expect("audit disk apk");
        assert_eq!(apk_report.artifact_kind, ArtifactKind::Apk);
        assert!(apk_report.compliant_16kb);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn pure_kotlin_apk_without_native_libs_and_non_pow2_align_checks() {
        let dex_stub = b"dex\n039\0";
        let apk = build_synthetic_zip(&[SyntheticZipEntry {
            name: "classes.dex",
            method: ZIP_METHOD_STORED,
            data: dex_stub,
            uncompressed_len: dex_stub.len() as u32,
            align_data_to: None,
        }]);
        let report = audit_zip_bytes("pure.apk", ArtifactKind::Apk, &apk).expect("audit pure apk");
        assert!(report.compliant_16kb);
        assert_eq!(report.total_native_libs, 0);
        assert!(report.findings.iter().any(|f| f.code == "NO_NATIVE_LIBS"));

        let bad_pow2 = build_synthetic_elf64(EM_AARCH64, &[24_576]);
        let (lib, findings) =
            audit_elf_bytes("lib/arm64-v8a/libweird.so", &bad_pow2).expect("parse elf64");
        assert!(!lib.elf_16kb_ok);
        assert!(!lib.passed);
        assert!(findings.iter().any(|f| f.code == "ELF_ALIGN_NOT_POW2"));
    }

    #[test]
    fn deflate_fixed_and_dynamic_huffman_lz77_inflate_correctly() {
        // 1. RFC 1951 raw DEFLATE fixed-Huffman encoding of "hello hello!" (zlib wbits=-15).
        let compressed: &[u8] = &[
            0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x00, 0x91, 0x8a, 0x00,
        ];
        let out = inflate_raw_prefix(compressed, 64).expect("inflate lz77");
        assert_eq!(out, b"hello hello!");

        // 2. Real zlib dynamic-Huffman (BTYPE=10) raw DEFLATE stream of a 2210-byte 16 KB ELF64
        //    `arm64-v8a` binary with 2 PT_LOAD segments, tested end-to-end inside a synthetic AAB.
        let dyn_elf64: &[u8] = &[
            0xa5, 0xd2, 0xc1, 0x4a, 0xc3, 0x40, 0x14, 0x85, 0xe1, 0xa4, 0xee, 0x7c, 0x9a, 0xb9,
            0xf7, 0xce, 0x4c, 0xd3, 0x5d, 0x11, 0x74, 0x21, 0xbe, 0xc3, 0x10, 0x6a, 0x28, 0x42,
            0x82, 0x52, 0x41, 0x74, 0xe5, 0x63, 0xf9, 0x7a, 0x42, 0x72, 0x85, 0x13, 0x28, 0x73,
            0x02, 0xce, 0xaa, 0xd0, 0x93, 0xcd, 0xfd, 0xfe, 0xef, 0xfb, 0xa7, 0x87, 0x5d, 0xdb,
            0x36, 0x7f, 0xef, 0xa6, 0xf9, 0x69, 0xf0, 0x1d, 0x9b, 0x6b, 0xaf, 0x6b, 0x76, 0xfe,
            0xab, 0xbd, 0xfa, 0x7f, 0xe5, 0x1d, 0xff, 0xf7, 0xdd, 0xfb, 0xd7, 0x54, 0x42, 0x08,
            0xe5, 0xb1, 0xff, 0xe8, 0xcb, 0xe9, 0x75, 0x2a, 0xc3, 0x67, 0x3f, 0xbd, 0x8d, 0x43,
            0xb9, 0xbb, 0xbc, 0x3c, 0x9f, 0x87, 0x72, 0xea, 0xc7, 0xb1, 0x84, 0xd2, 0x5f, 0xce,
            0x25, 0xdc, 0x2e, 0x63, 0xa9, 0x8f, 0x65, 0x1e, 0x8b, 0x8f, 0xb5, 0x3e, 0xd6, 0x79,
            0xac, 0x3e, 0xb6, 0xfa, 0xd8, 0xe6, 0xb1, 0xf9, 0x38, 0xd6, 0xc7, 0x71, 0x1e, 0x47,
            0x1f, 0xa7, 0xfa, 0x38, 0xcd, 0xe3, 0xe4, 0xe3, 0x5c, 0x1f, 0xe7, 0x79, 0x9c, 0x7d,
            0xbc, 0xdf, 0x72, 0xba, 0xbd, 0x8f, 0xbb, 0x2d, 0xa7, 0xeb, 0x7c, 0x7c, 0xd8, 0x72,
            0xba, 0xc3, 0x32, 0x16, 0x22, 0xb8, 0x9c, 0x4e, 0x9c, 0x50, 0x08, 0xe1, 0x72, 0x3b,
            0x71, 0x43, 0x21, 0x86, 0xcb, 0xf1, 0xc4, 0x11, 0x85, 0x20, 0x66, 0x6c, 0x49, 0x08,
            0x62, 0xc0, 0x96, 0x84, 0x20, 0x0a, 0xb6, 0x24, 0x04, 0x51, 0xb1, 0x25, 0x21, 0x88,
            0x86, 0x2d, 0x09, 0x41, 0x8c, 0xd8, 0x92, 0x10, 0xc4, 0x84, 0x2d, 0x29, 0x41, 0xcc,
            0xd8, 0x92, 0x12, 0xc3, 0x80, 0x2d, 0x29, 0x21, 0x14, 0x6c, 0x49, 0x89, 0xa0, 0xae,
            0x5a, 0x52, 0x42, 0x68, 0xab, 0x96, 0x94, 0x18, 0xc6, 0x55, 0x4b, 0x4a, 0x10, 0x13,
            0xb6, 0xa4, 0x04, 0x31, 0x63, 0x4b, 0x4a, 0x10, 0x03, 0xb6, 0xa4, 0x04, 0x51, 0xb0,
            0x25, 0x23, 0x88, 0x8a, 0x2d, 0x19, 0x41, 0x34, 0x6c, 0xc9, 0x08, 0x62, 0xc4, 0x96,
            0x8c, 0x20, 0x26, 0x6c, 0xc9, 0x88, 0x61, 0xc6, 0x96, 0x8c, 0x10, 0x06, 0x6c, 0xc9,
            0x88, 0xa0, 0xac, 0x5a, 0x32, 0x42, 0xa8, 0xab, 0x96, 0x8c, 0x18, 0xda, 0xaa, 0x25,
            0x23, 0x88, 0x11, 0x5b, 0x8a, 0x04, 0x31, 0x61, 0x4b, 0x91, 0x20, 0x66, 0x6c, 0x29,
            0x12, 0xc4, 0x80, 0x2d, 0x45, 0x82, 0x28, 0xd8, 0x52, 0x24, 0x88, 0xea, 0x2d, 0xfd,
            0x02,
        ];
        assert_eq!((dyn_elf64[0] >> 1) & 3, 2, "must exercise BTYPE=10 dynamic Huffman");
        let aab = build_synthetic_zip(&[SyntheticZipEntry {
            name: "base/lib/arm64-v8a/libdynamic_jni.so",
            method: ZIP_METHOD_DEFLATE,
            data: dyn_elf64,
            uncompressed_len: 2210,
            align_data_to: None,
        }]);
        let report = audit_zip_bytes("dynamic.aab", ArtifactKind::Aab, &aab)
            .expect("audit dynamic-huffman aab");
        assert!(report.compliant_16kb);
        assert_eq!(report.libs.len(), 1);
        assert_eq!(report.libs[0].abi, "arm64-v8a");
        assert_eq!(report.libs[0].load_segment_count, 2);
        assert_eq!(report.libs[0].min_load_align, Some(16_384));
    }
}
