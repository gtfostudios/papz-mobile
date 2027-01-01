//! Unrooted Android performance telemetry, stability, and system health collectors.
//!
//! Covers crash/ANR collection (dropbox + crash logcat with secret redaction),
//! windowed `gfxinfo framestats` jank/percentiles (with `PROFILEDATA` fallback),
//! `am start -W` startup latency benchmarks, `meminfo` snapshots, battery/thermal
//! health, and Wireless-ADB-safe connectivity toggles.

use crate::client::{
    classify_adb_transport, validate_android_component, validate_android_ident, AndroidDevice,
};
use crate::wire::AdbError;
use papz_mobile_core::sec::{redact_secrets, scrub_untrusted_text};
use papz_mobile_core::{
    CrashEntry, CrashKind, GfxStats, LaunchState, MemInfoMetrics, StartupMetrics, SystemHealth,
    TelemetrySummary, ThermalStatus, Transport,
};

/// Default maximum number of crash/ANR entries returned by `collect_crashes`.
pub const DEFAULT_CRASH_LIMIT: usize = 10;
const MAX_CRASH_LIMIT: usize = 200;
const MAX_STACK_EXCERPT_LINES: usize = 20;
const MAX_STACK_EXCERPT_CHARS: usize = 1600;
const DEFAULT_FRAME_BUDGET_MS: f64 = 16.666_667;

fn sanitize_telemetry_text(input: &str) -> String {
    redact_secrets(&scrub_untrusted_text(input))
}

fn is_transport_error(err: &AdbError) -> bool {
    matches!(
        err,
        AdbError::Connect { .. } | AdbError::Io(_) | AdbError::Timeout { .. }
    )
}

// ============================================================================
// 1. Crash & ANR Collector (dropbox + crash logcat)
// ============================================================================

/// Collects recent app crashes, ANRs, and native crashes from Android dropbox and crash logcat.
///
/// All returned text fields are scrubbed and redacted with `papz_mobile_core::sec::redact_secrets`.
pub async fn collect_crashes(
    device: &AndroidDevice,
    package: Option<&str>,
    limit: Option<usize>,
) -> Result<Vec<CrashEntry>, AdbError> {
    if let Some(pkg) = package {
        validate_android_ident(pkg)?;
    }
    let cap = limit.unwrap_or(DEFAULT_CRASH_LIMIT).min(MAX_CRASH_LIMIT);
    if cap == 0 {
        return Ok(Vec::new());
    }

    // 1. Query dropbox for persisted crash/ANR/native tombstones.
    let dropbox_res = match device
        .exec_text("dumpsys dropbox --print data_app_crash data_app_anr data_app_native_crash")
        .await
    {
        Ok(raw) => Ok(raw),
        Err(err) if is_transport_error(&err) => return Err(err),
        Err(err) => Err(err),
    };

    // 2. Query ring-buffer crash logcat for very recent crashes not yet flushed to dropbox.
    let logcat_res = match device.exec_text("logcat -b crash -d -t 80").await {
        Ok(raw) => Ok(raw),
        Err(err) if is_transport_error(&err) => return Err(err),
        Err(err) => Err(err),
    };

    // 3. Parse, deduplicate, redact, filter, and cap newest-first.
    let (dropbox_entries, logcat_entries) = match (dropbox_res, logcat_res) {
        (Err(err), Err(_)) => return Err(err),
        (db, lc) => (
            db.as_deref().map(parse_dropbox_crashes).unwrap_or_default(),
            lc.as_deref().map(parse_logcat_crashes).unwrap_or_default(),
        ),
    };

    Ok(merge_and_filter_crashes(
        dropbox_entries,
        logcat_entries,
        package,
        cap,
    ))
}

/// Parses `dumpsys dropbox --print data_app_crash data_app_anr data_app_native_crash` output.
#[must_use]
pub fn parse_dropbox_crashes(raw: &str) -> Vec<CrashEntry> {
    let mut entries = Vec::new();
    let mut current: Option<(CrashKind, String, Vec<&str>)> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("========") {
            if let Some((kind, ts, body)) = current.take() {
                if let Some(entry) = finalize_dropbox_entry(kind, ts, &body) {
                    entries.push(entry);
                }
            }
            continue;
        }
        if let Some((kind, ts)) = parse_dropbox_header(trimmed) {
            if let Some((prev_kind, prev_ts, prev_body)) = current.take() {
                if let Some(entry) = finalize_dropbox_entry(prev_kind, prev_ts, &prev_body) {
                    entries.push(entry);
                }
            }
            current = Some((kind, ts, Vec::new()));
            continue;
        }
        if let Some((_, _, ref mut body)) = current {
            body.push(line);
        }
    }

    if let Some((kind, ts, body)) = current.take() {
        if let Some(entry) = finalize_dropbox_entry(kind, ts, &body) {
            entries.push(entry);
        }
    }

    entries
}

fn parse_dropbox_header(line: &str) -> Option<(CrashKind, String)> {
    // Format: `2026-04-12 14:23:05 data_app_crash (text, 2145 bytes)`
    let mut parts = line.split_whitespace();
    let date = parts.next()?;
    let time = parts.next()?;
    let tag = parts.next()?;
    if date.len() != 10
        || date.as_bytes().get(4) != Some(&b'-')
        || date.as_bytes().get(7) != Some(&b'-')
        || !time.contains(':')
    {
        return None;
    }
    let kind = match tag {
        "data_app_crash" => CrashKind::Crash,
        "data_app_anr" => CrashKind::Anr,
        "data_app_native_crash" => CrashKind::NativeCrash,
        _ => return None,
    };
    Some((kind, format!("{date} {time}")))
}

fn finalize_dropbox_entry(kind: CrashKind, timestamp: String, body: &[&str]) -> Option<CrashEntry> {
    // 1. Extract metadata headers (Package, Process, Subject) before stack body.
    let mut package = String::new();
    let mut process = String::new();
    let mut subject = String::new();
    let mut native_signal = String::new();
    let mut abort_msg = String::new();
    let mut first_exception = String::new();
    let mut body_start_idx: Option<usize> = None;

    for (idx, &raw_line) in body.iter().enumerate() {
        let trimmed = raw_line.trim();
        if let Some(rest) = trimmed.strip_prefix("Package:") {
            if let Some(pkg) = rest.split_whitespace().next() {
                if package.is_empty() {
                    package = normalize_process_to_package(pkg);
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Process:") {
            if let Some(proc_name) = rest.split_whitespace().next() {
                if process.is_empty() {
                    process = normalize_process_to_package(proc_name);
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Subject:") {
            if subject.is_empty() {
                subject = rest.trim().to_string();
            }
            continue;
        }
        if package.is_empty() {
            if let Some(pkg) = extract_tombstone_package(trimmed) {
                package = pkg;
            } else if let Some(rest) = trimmed.strip_prefix("Cmd line:") {
                let candidate = rest.trim();
                if !candidate.is_empty() {
                    package = normalize_process_to_package(candidate);
                }
            }
        }
        if native_signal.is_empty() && trimmed.starts_with("signal ") {
            native_signal = trimmed.to_string();
        }
        if abort_msg.is_empty() && trimmed.starts_with("Abort message:") {
            abort_msg = trimmed.to_string();
        }

        if body_start_idx.is_none() && is_crash_body_start(kind, trimmed) {
            body_start_idx = Some(idx);
        }
        if first_exception.is_empty() && looks_like_java_exception(trimmed) {
            first_exception = trimmed.to_string();
        }
    }

    if package.is_empty() {
        package = if !process.is_empty() {
            process
        } else {
            "unknown".to_string()
        };
    }

    // 2. Choose the clearest 1-line summary by event kind.
    let summary = match kind {
        CrashKind::Anr => {
            if !subject.is_empty() {
                subject
            } else if !first_exception.is_empty() {
                first_exception
            } else {
                first_non_header_line(body).unwrap_or_else(|| "Application Not Responding".into())
            }
        }
        CrashKind::NativeCrash => {
            if !native_signal.is_empty() && !abort_msg.is_empty() {
                format!("{native_signal}; {abort_msg}")
            } else if !native_signal.is_empty() {
                native_signal
            } else if !abort_msg.is_empty() {
                abort_msg
            } else {
                first_non_header_line(body).unwrap_or_else(|| "Native crash".into())
            }
        }
        CrashKind::Crash => {
            if !first_exception.is_empty() {
                first_exception
            } else {
                first_non_header_line(body).unwrap_or_else(|| "Application crash".into())
            }
        }
    };

    // 3. Build bounded stack excerpt from the most informative trace lines.
    let excerpt = build_stack_excerpt(body, body_start_idx);

    if package == "unknown" && summary.is_empty() && excerpt.is_empty() {
        return None;
    }

    Some(CrashEntry {
        kind,
        timestamp: sanitize_telemetry_text(&timestamp),
        package: sanitize_telemetry_text(&package),
        summary: sanitize_telemetry_text(&summary),
        stack_excerpt: sanitize_telemetry_text(&excerpt),
    })
}

/// Parses `logcat -b crash -d -t 80` output into Java and native `CrashEntry` records.
#[must_use]
pub fn parse_logcat_crashes(raw: &str) -> Vec<CrashEntry> {
    let mut entries = Vec::new();
    let mut cur_kind: Option<CrashKind> = None;
    let mut cur_ts = String::new();
    let mut cur_lines: Vec<String> = Vec::new();

    let flush = |entries: &mut Vec<CrashEntry>,
                 cur_kind: &mut Option<CrashKind>,
                 cur_ts: &mut String,
                 cur_lines: &mut Vec<String>| {
        if let Some(kind) = cur_kind.take() {
            let ts = std::mem::take(cur_ts);
            let lines = std::mem::take(cur_lines);
            if let Some(entry) = finalize_logcat_entry(kind, ts, &lines) {
                entries.push(entry);
            }
        }
    };

    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with("---------") {
            continue;
        }
        let (ts, tag, msg) = parse_logcat_threadtime_line(trimmed);

        let is_java_start = msg.starts_with("FATAL EXCEPTION:");
        let is_native_banner = msg.starts_with("*** *** *** ***");
        let is_fatal_signal = tag == "libc" && msg.starts_with("Fatal signal ");

        if is_java_start {
            flush(&mut entries, &mut cur_kind, &mut cur_ts, &mut cur_lines);
            cur_kind = Some(CrashKind::Crash);
            cur_ts = ts.to_string();
            cur_lines.push(msg.to_string());
            continue;
        }
        if is_native_banner {
            flush(&mut entries, &mut cur_kind, &mut cur_ts, &mut cur_lines);
            cur_kind = Some(CrashKind::NativeCrash);
            cur_ts = ts.to_string();
            cur_lines.push(msg.to_string());
            continue;
        }
        if is_fatal_signal {
            flush(&mut entries, &mut cur_kind, &mut cur_ts, &mut cur_lines);
            cur_kind = Some(CrashKind::NativeCrash);
            cur_ts = ts.to_string();
            cur_lines.push(msg.to_string());
            continue;
        }

        if let Some(kind) = cur_kind {
            let belongs = match kind {
                CrashKind::Crash => tag == "AndroidRuntime" || tag.is_empty(),
                CrashKind::NativeCrash => {
                    tag == "DEBUG" || tag == "libc" || tag == "tombstoned" || tag.is_empty()
                }
                CrashKind::Anr => true,
            };
            if belongs {
                cur_lines.push(msg.to_string());
            } else {
                flush(&mut entries, &mut cur_kind, &mut cur_ts, &mut cur_lines);
            }
        }
    }

    flush(&mut entries, &mut cur_kind, &mut cur_ts, &mut cur_lines);
    entries
}

fn parse_logcat_threadtime_line(line: &str) -> (&str, &str, &str) {
    // Threadtime: `04-12 14:23:05.123 12345 12345 E AndroidRuntime: FATAL EXCEPTION: main`
    let mut toks = line.split_whitespace();
    let Some(date) = toks.next() else {
        return ("", "", line);
    };
    let Some(time) = toks.next() else {
        return ("", "", line);
    };
    if date.len() == 5 && date.as_bytes()[2] == b'-' && time.contains(':') {
        let ts_end = line.find(time).map_or(0, |i| i + time.len());
        let ts = &line[..ts_end];
        let after_ts = line[ts_end..].trim_start();
        // Skip PID, TID, and Level (`E`/`F`/`W`/`I`/`D`/`V`).
        let mut rest_iter = after_ts.splitn(4, char::is_whitespace);
        let _pid = rest_iter.next();
        let rest_after_pid = after_ts
            .split_whitespace()
            .nth(2)
            .and_then(|lvl| {
                // Find the level token after pid and tid.
                let mut cursor = after_ts;
                for _ in 0..2 {
                    cursor = cursor.trim_start();
                    let next_ws = cursor.find(char::is_whitespace)?;
                    cursor = &cursor[next_ws..];
                }
                cursor = cursor.trim_start();
                cursor.strip_prefix(lvl).map(str::trim_start)
            });
        if let Some(tag_and_msg) = rest_after_pid {
            if let Some((tag, msg)) = tag_and_msg.split_once(':') {
                return (ts, tag.trim(), msg.strip_prefix(' ').unwrap_or(msg));
            }
            return (ts, "", tag_and_msg);
        }
        return (ts, "", after_ts);
    }
    ("", "", line)
}

fn finalize_logcat_entry(
    kind: CrashKind,
    timestamp: String,
    lines: &[String],
) -> Option<CrashEntry> {
    if lines.is_empty() {
        return None;
    }
    let mut package = String::new();
    let mut summary = String::new();

    for line in lines {
        let trimmed = line.trim();
        if package.is_empty() {
            if let Some(rest) = trimmed.strip_prefix("Process:") {
                let proc_tok = rest
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .find(|s| !s.is_empty())
                    .unwrap_or("");
                if !proc_tok.is_empty() {
                    package = normalize_process_to_package(proc_tok);
                }
            } else if let Some(pkg) = extract_tombstone_package(trimmed) {
                package = pkg;
            } else if kind == CrashKind::NativeCrash {
                if let Some(pkg) = extract_parenthesized_package(trimmed) {
                    package = pkg;
                }
            }
        }
        if summary.is_empty() {
            match kind {
                CrashKind::Crash if looks_like_java_exception(trimmed) => {
                    summary = trimmed.to_string();
                }
                CrashKind::NativeCrash
                    if trimmed.starts_with("signal ")
                        || trimmed.starts_with("Fatal signal ")
                        || trimmed.starts_with("Abort message:") =>
                {
                    summary = trimmed.to_string();
                }
                _ => {}
            }
        }
    }

    if package.is_empty() {
        package = "unknown".to_string();
    }
    if summary.is_empty() {
        summary = lines
            .iter()
            .map(|s| s.trim())
            .find(|s| !s.is_empty() && !s.starts_with("*** ***"))
            .unwrap_or("Crash")
            .to_string();
    }

    let line_refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let excerpt = build_stack_excerpt(&line_refs, Some(0));

    Some(CrashEntry {
        kind,
        timestamp: sanitize_telemetry_text(&timestamp),
        package: sanitize_telemetry_text(&package),
        summary: sanitize_telemetry_text(&summary),
        stack_excerpt: sanitize_telemetry_text(&excerpt),
    })
}

/// Merges dropbox and logcat crashes newest-first, deduplicating identical events,
/// redacting secrets, filtering by optional `package`, and truncating to `limit`.
#[must_use]
pub fn merge_and_filter_crashes(
    dropbox: Vec<CrashEntry>,
    logcat: Vec<CrashEntry>,
    package: Option<&str>,
    limit: usize,
) -> Vec<CrashEntry> {
    if limit == 0 {
        return Vec::new();
    }

    let mut combined: Vec<CrashEntry> = Vec::with_capacity(dropbox.len() + logcat.len());

    // Dropbox prints oldest-to-newest; iterate in reverse so newest crashes come first.
    for entry in dropbox.into_iter().rev() {
        combined.push(redact_crash_entry(entry));
    }

    for entry in logcat.into_iter().rev() {
        let clean = redact_crash_entry(entry);
        let is_dup = combined.iter().any(|existing| {
            existing.kind == clean.kind
                && existing.package == clean.package
                && (existing.summary == clean.summary
                    || (!clean.summary.is_empty() && existing.summary.contains(&clean.summary))
                    || (!existing.summary.is_empty() && clean.summary.contains(&existing.summary)))
        });
        if !is_dup {
            combined.push(clean);
        }
    }

    if let Some(pkg) = package {
        combined.retain(|e| e.package == pkg);
    }

    combined.truncate(limit);
    combined
}

fn redact_crash_entry(entry: CrashEntry) -> CrashEntry {
    CrashEntry {
        kind: entry.kind,
        timestamp: sanitize_telemetry_text(&entry.timestamp),
        package: sanitize_telemetry_text(&entry.package),
        summary: sanitize_telemetry_text(&entry.summary),
        stack_excerpt: sanitize_telemetry_text(&entry.stack_excerpt),
    }
}

fn normalize_process_to_package(proc_name: &str) -> String {
    // Strip Android multi-process suffix (e.g. `com.example.app:worker` -> `com.example.app`).
    proc_name
        .split(':')
        .next()
        .unwrap_or(proc_name)
        .trim_end_matches(',')
        .trim()
        .to_string()
}

fn extract_tombstone_package(line: &str) -> Option<String> {
    // Example: `pid: 14100, tid: 14122, name: RenderThread  >>> com.example.nativeapp <<<`
    let start = line.find(">>>")? + 3;
    let rest = &line[start..];
    let end = rest.find("<<<")?;
    let pkg = normalize_process_to_package(rest[..end].trim());
    if pkg.is_empty() {
        None
    } else {
        Some(pkg)
    }
}

fn extract_parenthesized_package(line: &str) -> Option<String> {
    // Only extract from native `Fatal signal ... pid <N> (<pkg>)` lines so Java stack
    // frames like `at android.os.Parcel.createExceptionOrNull(Parcel.java:3375)` never match.
    if line.starts_with("at ") || !line.contains("pid ") {
        return None;
    }
    let open = line.rfind('(')?;
    let close = line[open + 1..].find(')')?;
    let inner = line[open + 1..open + 1 + close].trim();
    if inner.contains('.')
        && inner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':'))
    {
        let pkg = normalize_process_to_package(inner);
        let lower = pkg.to_ascii_lowercase();
        let looks_like_source_file = [".java", ".kt", ".so", ".cpp", ".c", ".rs", ".dex", ".jar"]
            .iter()
            .any(|ext| lower.ends_with(ext));
        if !pkg.is_empty() && !looks_like_source_file {
            return Some(pkg);
        }
    }
    None
}

fn looks_like_java_exception(trimmed: &str) -> bool {
    if trimmed.is_empty()
        || trimmed.starts_with("at ")
        || trimmed.starts_with("Crash-Handler:")
        || trimmed.starts_with("FATAL EXCEPTION:")
    {
        return false;
    }
    let head = trimmed.split(':').next().unwrap_or("");
    head.ends_with("Exception")
        || head.ends_with("Error")
        || trimmed.starts_with("Caused by:")
}

fn is_crash_body_start(kind: CrashKind, trimmed: &str) -> bool {
    match kind {
        CrashKind::Crash => looks_like_java_exception(trimmed) || trimmed.starts_with("at "),
        CrashKind::Anr => {
            trimmed.starts_with("\"main\"")
                || trimmed.starts_with("DALVIK THREADS")
                || trimmed.starts_with("Subject:")
        }
        CrashKind::NativeCrash => {
            trimmed.starts_with("signal ")
                || trimmed.starts_with("Abort message:")
                || trimmed.starts_with("backtrace:")
                || trimmed.starts_with("#00 ")
        }
    }
}

fn is_dropbox_metadata_line(trimmed: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "Process:",
        "PID:",
        "UID:",
        "Frozen:",
        "Flags:",
        "Package:",
        "Foreground:",
        "Process-Runtime:",
        "Build:",
        "Crash-Handler:",
        "Loading-Progress:",
        "Dropped-Count:",
        "System-Uptime:",
    ];
    PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

fn first_non_header_line(body: &[&str]) -> Option<String> {
    body.iter()
        .map(|l| l.trim())
        .find(|l| !l.is_empty() && !is_dropbox_metadata_line(l) && !l.starts_with("*** ***"))
        .map(str::to_string)
}

fn build_stack_excerpt(body: &[&str], start_idx: Option<usize>) -> String {
    let start = start_idx.unwrap_or(0);
    let mut out = String::new();
    let mut kept = 0usize;

    for raw_line in body.iter().skip(start) {
        let trimmed = raw_line.trim_end();
        if trimmed.trim().is_empty() {
            continue;
        }
        if start_idx.is_none() && is_dropbox_metadata_line(trimmed.trim()) {
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        if out.len() + trimmed.len() > MAX_STACK_EXCERPT_CHARS {
            let remaining = MAX_STACK_EXCERPT_CHARS.saturating_sub(out.len());
            let cut = trimmed
                .char_indices()
                .take_while(|(i, _)| *i < remaining)
                .map(|(i, ch)| i + ch.len_utf8())
                .last()
                .unwrap_or(0);
            out.push_str(&trimmed[..cut]);
            break;
        }
        out.push_str(trimmed);
        kept += 1;
        if kept >= MAX_STACK_EXCERPT_LINES {
            break;
        }
    }
    out
}

// ============================================================================
// 2. Windowed Frame-Jank (`dumpsys gfxinfo <pkg> reset|framestats`)
// ============================================================================

/// Resets Android's rolling `gfxinfo` frame statistics for `package`.
pub async fn reset_gfxinfo(device: &AndroidDevice, package: &str) -> Result<(), AdbError> {
    validate_android_ident(package)?;
    let out = device
        .exec_text(&format!("dumpsys gfxinfo {package} reset"))
        .await?;
    if out.contains("No process found for:") {
        return Err(AdbError::ProtocolFail(out.trim().to_string()));
    }
    Ok(())
}

/// Collects windowed frame timing and jank statistics from `dumpsys gfxinfo <package> framestats`.
pub async fn collect_gfxinfo(device: &AndroidDevice, package: &str) -> Result<GfxStats, AdbError> {
    validate_android_ident(package)?;
    let out = device
        .exec_text(&format!("dumpsys gfxinfo {package} framestats"))
        .await?;
    parse_gfxinfo_stats(package, &out)
}

/// Parses `dumpsys gfxinfo <package> framestats` summary lines, falling back to
/// `---PROFILEDATA---` nanosecond frame timestamps if percentile lines are absent.
pub fn parse_gfxinfo_stats(package: &str, raw: &str) -> Result<GfxStats, AdbError> {
    if raw.contains("No process found for:") {
        return Err(AdbError::ProtocolFail(raw.trim().to_string()));
    }

    // 1. Parse summary metrics (carefully skipping `(legacy)` and `gpu percentile` lines).
    let mut saw_total_frames = false;
    let mut total_frames: u64 = 0;
    let mut janky_frames: u64 = 0;
    let mut janky_pct: Option<f32> = None;
    let mut p50_ms: Option<f32> = None;
    let mut p90_ms: Option<f32> = None;
    let mut p95_ms: Option<f32> = None;
    let mut p99_ms: Option<f32> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Total frames rendered:") {
            if let Some(n) = parse_first_u64(rest) {
                saw_total_frames = true;
                total_frames = n;
            }
        } else if let Some(rest) = trimmed.strip_prefix("Janky frames:") {
            // Exact prefix ignores Android 12+ `Janky frames (legacy):`.
            if let Some(n) = parse_first_u64(rest) {
                janky_frames = n;
            }
            if let Some(pct) = parse_parenthesized_pct(rest) {
                janky_pct = Some(pct);
            }
        } else if let Some(rest) = trimmed.strip_prefix("50th percentile:") {
            p50_ms = parse_ms_value(rest);
        } else if let Some(rest) = trimmed.strip_prefix("90th percentile:") {
            p90_ms = parse_ms_value(rest);
        } else if let Some(rest) = trimmed.strip_prefix("95th percentile:") {
            p95_ms = parse_ms_value(rest);
        } else if let Some(rest) = trimmed.strip_prefix("99th percentile:") {
            p99_ms = parse_ms_value(rest);
        }
    }

    // 2. Fall back to `---PROFILEDATA---` timestamps when percentiles or summary lines are missing.
    let need_profile_fallback =
        !saw_total_frames || p50_ms.is_none() || p90_ms.is_none() || p95_ms.is_none() || p99_ms.is_none();

    let mut profile_frames = Vec::new();
    let mut profile_janky = 0u64;
    if need_profile_fallback {
        let (durations, janky) = parse_gfxinfo_profiledata(raw);
        profile_frames = durations;
        profile_janky = janky;
    }

    if !saw_total_frames && profile_frames.is_empty() {
        return Err(AdbError::MalformedResponse(format!(
            "could not parse gfxinfo summary or PROFILEDATA for {package}"
        )));
    }

    if !saw_total_frames && !profile_frames.is_empty() {
        total_frames = profile_frames.len() as u64;
        janky_frames = profile_janky;
    }

    if !profile_frames.is_empty() {
        profile_frames.sort_by(f64::total_cmp);
        if p50_ms.is_none() {
            p50_ms = Some(nearest_rank_percentile(&profile_frames, 0.50));
        }
        if p90_ms.is_none() {
            p90_ms = Some(nearest_rank_percentile(&profile_frames, 0.90));
        }
        if p95_ms.is_none() {
            p95_ms = Some(nearest_rank_percentile(&profile_frames, 0.95));
        }
        if p99_ms.is_none() {
            p99_ms = Some(nearest_rank_percentile(&profile_frames, 0.99));
        }
    }

    let computed_janky_pct = janky_pct.unwrap_or(if total_frames == 0 {
        0.0
    } else {
        ((janky_frames as f64 / total_frames as f64) * 100.0) as f32
    });

    Ok(GfxStats {
        package: package.to_string(),
        total_frames,
        janky_frames,
        janky_pct: computed_janky_pct,
        p50_ms,
        p90_ms,
        p95_ms,
        p99_ms,
    })
}

fn parse_gfxinfo_profiledata(raw: &str) -> (Vec<f64>, u64) {
    let mut durations_ms = Vec::new();
    let mut janky_count = 0u64;
    let mut in_block = false;

    // Column indices default to legacy Android 6-11 layout until a CSV header row updates them.
    let mut idx_flags: usize = 0;
    let mut idx_intended_vsync: usize = 1;
    let mut idx_frame_completed: usize = 13;
    let mut idx_frame_deadline: Option<usize> = None;
    let mut idx_frame_interval: Option<usize> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "---PROFILEDATA---" {
            in_block = !in_block;
            continue;
        }
        if !in_block || trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("Flags,") {
            let cols: Vec<&str> = trimmed.split(',').collect();
            idx_flags = cols.iter().position(|&c| c == "Flags").unwrap_or(0);
            idx_intended_vsync = cols.iter().position(|&c| c == "IntendedVsync").unwrap_or(1);
            idx_frame_completed = cols
                .iter()
                .position(|&c| c == "FrameCompleted")
                .unwrap_or(13);
            idx_frame_deadline = cols.iter().position(|&c| c == "FrameDeadline");
            idx_frame_interval = cols.iter().position(|&c| c == "FrameInterval");
            continue;
        }

        let fields: Vec<&str> = trimmed.split(',').collect();
        let needed = idx_flags.max(idx_intended_vsync).max(idx_frame_completed);
        if fields.len() <= needed {
            continue;
        }
        let Ok(flags) = fields[idx_flags].trim().parse::<u64>() else {
            continue;
        };
        // Non-zero Flags bit 0 marks outlier/first-frame rows per Android framestats spec.
        if (flags & 0x1) != 0 {
            continue;
        }
        let Ok(intended_ns) = fields[idx_intended_vsync].trim().parse::<u64>() else {
            continue;
        };
        let Ok(completed_ns) = fields[idx_frame_completed].trim().parse::<u64>() else {
            continue;
        };
        if intended_ns == 0 || completed_ns <= intended_ns {
            continue;
        }
        let dur_ms = (completed_ns - intended_ns) as f64 / 1_000_000.0;
        if !(0.0..60_000.0).contains(&dur_ms) {
            continue;
        }
        durations_ms.push(dur_ms);

        let is_jank = if let Some(dl_idx) = idx_frame_deadline {
            fields
                .get(dl_idx)
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|&dl| dl > 0)
                .map_or(dur_ms > DEFAULT_FRAME_BUDGET_MS, |dl| completed_ns > dl)
        } else if let Some(iv_idx) = idx_frame_interval {
            fields
                .get(iv_idx)
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|&iv| iv > 0)
                .map_or(dur_ms > DEFAULT_FRAME_BUDGET_MS, |iv| {
                    dur_ms > (iv as f64 / 1_000_000.0)
                })
        } else {
            dur_ms > DEFAULT_FRAME_BUDGET_MS
        };
        if is_jank {
            janky_count += 1;
        }
    }

    (durations_ms, janky_count)
}

fn nearest_rank_percentile(sorted: &[f64], p: f64) -> f32 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    let rank = (p * n as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(n - 1);
    sorted[idx] as f32
}

fn parse_first_u64(s: &str) -> Option<u64> {
    s.split_whitespace().next()?.parse::<u64>().ok()
}

fn parse_parenthesized_pct(s: &str) -> Option<f32> {
    let open = s.find('(')?;
    let close = s[open + 1..].find(')')?;
    let inner = s[open + 1..open + 1 + close].trim().trim_end_matches('%');
    inner.parse::<f32>().ok()
}

fn parse_ms_value(s: &str) -> Option<f32> {
    let tok = s.split_whitespace().next()?;
    tok.trim_end_matches("ms").parse::<f32>().ok()
}

// ============================================================================
// 3. Startup Benchmark (`am start -W [-S]`)
// ============================================================================

/// Measures app startup latency via `am start -W [-S] <component_or_pkg>`.
///
/// If only a package name is provided (no `/`), resolves the launcher component via
/// `cmd package resolve-activity --brief <pkg>` first.
pub async fn measure_startup(
    device: &AndroidDevice,
    component_or_pkg: &str,
    cold_stop: bool,
) -> Result<StartupMetrics, AdbError> {
    let component = if let Some((pkg, act)) = component_or_pkg.split_once('/') {
        validate_android_ident(pkg)?;
        validate_android_component(act)?;
        component_or_pkg.to_string()
    } else {
        validate_android_ident(component_or_pkg)?;
        let resolved_raw = device
            .exec_text(&format!(
                "cmd package resolve-activity --brief {component_or_pkg}"
            ))
            .await?;
        parse_resolved_activity(&resolved_raw).ok_or_else(|| {
            AdbError::ProtocolFail(format!(
                "could not resolve launcher activity for package {component_or_pkg:?}: {}",
                resolved_raw.trim()
            ))
        })?
    };

    let cmd = if cold_stop {
        format!("am start -W -S {component} 2>&1")
    } else {
        format!("am start -W {component} 2>&1")
    };
    let out = device.exec_text(&cmd).await?;
    parse_startup_metrics(&component, &out)
}

/// Extracts `<package>/<activity>` from `cmd package resolve-activity --brief <pkg>` output.
#[must_use]
pub fn parse_resolved_activity(raw: &str) -> Option<String> {
    if raw.contains("No activity found") {
        return None;
    }
    for line in raw.lines().rev() {
        let trimmed = line.trim();
        if let Some((pkg, act)) = trimmed.split_once('/') {
            if validate_android_ident(pkg).is_ok() && validate_android_component(act).is_ok() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Parses `am start -W [-S]` output into `StartupMetrics`.
pub fn parse_startup_metrics(component: &str, raw: &str) -> Result<StartupMetrics, AdbError> {
    if raw.contains("Error type")
        || raw.contains("does not exist")
        || raw.contains("SecurityException")
        || raw.lines().any(|l| l.trim_start().starts_with("Error:"))
    {
        return Err(AdbError::ProtocolFail(raw.trim().to_string()));
    }

    let mut resolved_comp = component.to_string();
    let mut launch_state = LaunchState::Unknown;
    let mut total_time_ms: Option<u64> = None;
    let mut wait_time_ms: Option<u64> = None;
    let mut this_time_ms: Option<u64> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Activity:") {
            let act = rest.trim();
            if !act.is_empty() {
                resolved_comp = act.to_string();
            }
        } else if let Some(rest) = trimmed.strip_prefix("LaunchState:") {
            launch_state = match rest.trim().to_ascii_uppercase().as_str() {
                "COLD" => LaunchState::Cold,
                "WARM" => LaunchState::Warm,
                "HOT" => LaunchState::Hot,
                _ => LaunchState::Unknown,
            };
        } else if let Some(rest) = trimmed.strip_prefix("TotalTime:") {
            total_time_ms = parse_first_u64(rest);
        } else if let Some(rest) = trimmed.strip_prefix("WaitTime:") {
            wait_time_ms = parse_first_u64(rest);
        } else if let Some(rest) = trimmed.strip_prefix("ThisTime:") {
            this_time_ms = parse_first_u64(rest);
        }
    }

    let total = total_time_ms.or(this_time_ms).or(wait_time_ms).ok_or_else(|| {
        AdbError::MalformedResponse(format!(
            "am start -W did not report TotalTime/WaitTime/ThisTime for {component}: {}",
            raw.trim()
        ))
    })?;

    Ok(StartupMetrics {
        component: resolved_comp,
        launch_state,
        total_time_ms: total,
        wait_time_ms,
        this_time_ms,
    })
}

// ============================================================================
// 4. Memory Snapshot (`dumpsys meminfo <pkg>`)
// ============================================================================

/// Collects a process memory and object count snapshot via `dumpsys meminfo <package>`.
pub async fn collect_meminfo(
    device: &AndroidDevice,
    package: &str,
) -> Result<MemInfoMetrics, AdbError> {
    validate_android_ident(package)?;
    let out = device.exec_text(&format!("dumpsys meminfo {package}")).await?;
    parse_meminfo(package, &out)
}

/// Parses `dumpsys meminfo <package>` output into `MemInfoMetrics`.
pub fn parse_meminfo(package: &str, raw: &str) -> Result<MemInfoMetrics, AdbError> {
    if raw.contains("No process found for:") {
        return Err(AdbError::ProtocolFail(raw.trim().to_string()));
    }

    let mut total_pss_kb: Option<u64> = None;
    let mut total_rss_kb: Option<u64> = None;
    let mut java_heap_kb: Option<u64> = None;
    let mut native_heap_kb: Option<u64> = None;
    let mut table_total_pss: Option<u64> = None;
    let mut table_total_rss: Option<u64> = None;
    let mut table_native_heap: Option<u64> = None;
    let mut table_dalvik_heap: Option<u64> = None;
    let mut views: Option<u64> = None;
    let mut activities: Option<u64> = None;
    let mut app_contexts: Option<u64> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // App Summary lines (`TOTAL PSS: ... TOTAL RSS: ...`).
        if let Some(v) = extract_labeled_u64(trimmed, "TOTAL PSS:") {
            total_pss_kb = Some(v);
        }
        if let Some(v) = extract_labeled_u64(trimmed, "TOTAL RSS:") {
            total_rss_kb = Some(v);
        }
        if let Some(v) = extract_labeled_u64(trimmed, "Java Heap:") {
            java_heap_kb = Some(v);
        }
        if let Some(v) = extract_labeled_u64(trimmed, "Native Heap:") {
            native_heap_kb = Some(v);
        }

        // Objects section (two pairs per line; boundary check prevents `WebViews:` matching `Views:`).
        if let Some(v) = extract_labeled_u64(trimmed, "Views:") {
            views = Some(v);
        }
        if let Some(v) = extract_labeled_u64(trimmed, "Activities:") {
            activities = Some(v);
        }
        if let Some(v) = extract_labeled_u64(trimmed, "AppContexts:") {
            app_contexts = Some(v);
        }

        // Fallback top-table rows (`TOTAL   134050 ...`, `Native Heap   42180 ...`).
        if table_total_pss.is_none() && trimmed.starts_with("TOTAL ") {
            let nums: Vec<u64> = trimmed
                .split_whitespace()
                .skip(1)
                .filter_map(|t| t.parse::<u64>().ok())
                .collect();
            if let Some(&pss) = nums.first() {
                table_total_pss = Some(pss);
            }
            if let Some(&rss) = nums.get(4) {
                table_total_rss = Some(rss);
            }
        } else if table_native_heap.is_none()
            && trimmed.starts_with("Native Heap")
            && !trimmed.contains(':')
        {
            table_native_heap = trimmed
                .strip_prefix("Native Heap")
                .and_then(parse_first_u64);
        } else if table_dalvik_heap.is_none()
            && trimmed.starts_with("Dalvik Heap")
            && !trimmed.contains(':')
        {
            table_dalvik_heap = trimmed
                .strip_prefix("Dalvik Heap")
                .and_then(parse_first_u64);
        }
    }

    let final_pss = total_pss_kb.or(table_total_pss).ok_or_else(|| {
        AdbError::MalformedResponse(format!("could not find TOTAL PSS in dumpsys meminfo {package}"))
    })?;

    Ok(MemInfoMetrics {
        package: package.to_string(),
        total_pss_kb: final_pss,
        total_rss_kb: total_rss_kb.or(table_total_rss),
        java_heap_kb: java_heap_kb.or(table_dalvik_heap),
        native_heap_kb: native_heap_kb.or(table_native_heap),
        views,
        activities,
        app_contexts,
    })
}

/// Finds `label` on a word/whitespace boundary in `line` and parses the immediately following `u64`.
fn extract_labeled_u64(line: &str, label: &str) -> Option<u64> {
    let mut offset = 0usize;
    while let Some(pos) = line[offset..].find(label) {
        let abs = offset + pos;
        let boundary_ok = abs == 0
            || line[..abs]
                .chars()
                .next_back()
                .is_some_and(char::is_whitespace);
        if boundary_ok {
            let after = &line[abs + label.len()..];
            if let Some(v) = parse_first_u64(after) {
                return Some(v);
            }
        }
        offset = abs + label.len();
    }
    None
}

// ============================================================================
// 5. Battery / Thermal Health & Wireless-ADB-Safe Network Controls
// ============================================================================

/// Collects battery metrics (`dumpsys battery`) and thermal throttling status
/// (`cmd thermalservice`, falling back to `dumpsys thermalservice`).
pub async fn collect_system_health(device: &AndroidDevice) -> Result<SystemHealth, AdbError> {
    let battery_raw = device.exec_text("dumpsys battery").await?;
    let mut health = parse_battery_dumpsys(&battery_raw);

    let cmd_thermal_raw = device.exec_text("cmd thermalservice 2>&1").await?;
    let mut thermal = parse_thermal_status(&cmd_thermal_raw);
    if thermal == ThermalStatus::Unknown {
        let dumpsys_thermal_raw = device.exec_text("dumpsys thermalservice").await?;
        thermal = parse_thermal_status(&dumpsys_thermal_raw);
    }
    health.thermal_status = thermal;
    Ok(health)
}

/// Parses `dumpsys battery` into a `SystemHealth` struct (`thermal_status` defaults to `Unknown`).
#[must_use]
pub fn parse_battery_dumpsys(raw: &str) -> SystemHealth {
    let mut level_raw: Option<u32> = None;
    let mut scale_raw: Option<u32> = None;
    let mut temp_c: Option<f32> = None;
    let mut status: Option<String> = None;
    let mut plugged_source: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        let Some((key, val)) = trimmed.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "AC powered" if val.eq_ignore_ascii_case("true") => {
                plugged_source = Some("ac".to_string());
            }
            "USB powered" if val.eq_ignore_ascii_case("true") => {
                if plugged_source.is_none() {
                    plugged_source = Some("usb".to_string());
                }
            }
            "Wireless powered" if val.eq_ignore_ascii_case("true") => {
                if plugged_source.is_none() {
                    plugged_source = Some("wireless".to_string());
                }
            }
            "Dock powered" if val.eq_ignore_ascii_case("true") => {
                if plugged_source.is_none() {
                    plugged_source = Some("dock".to_string());
                }
            }
            "level" => {
                level_raw = val.parse::<u32>().ok();
            }
            "scale" => {
                scale_raw = val.parse::<u32>().ok();
            }
            "temperature" => {
                // Android reports battery temperature in tenths of a degree Celsius (e.g. 315 -> 31.5 C).
                if val.contains('.') {
                    temp_c = val.parse::<f32>().ok();
                } else if let Ok(tenths) = val.parse::<i32>() {
                    temp_c = Some(tenths as f32 / 10.0);
                }
            }
            "status" => {
                status = Some(match val {
                    "1" => "unknown".to_string(),
                    "2" => "charging".to_string(),
                    "3" => "discharging".to_string(),
                    "4" => "not_charging".to_string(),
                    "5" => "full".to_string(),
                    other => other.to_ascii_lowercase(),
                });
            }
            _ => {}
        }
    }

    let battery_level_pct = level_raw.map(|lvl| {
        let scaled = match scale_raw {
            Some(scale) if scale > 0 && scale != 100 => (lvl.saturating_mul(100)) / scale,
            _ => lvl,
        };
        scaled.min(100) as u8
    });

    SystemHealth {
        battery_level_pct,
        battery_temp_c: temp_c,
        battery_status: status,
        plugged: plugged_source.is_some(),
        plugged_source,
        thermal_status: ThermalStatus::Unknown,
    }
}

/// Parses thermal throttling severity from `cmd thermalservice` or `dumpsys thermalservice`.
#[must_use]
pub fn parse_thermal_status(raw: &str) -> ThermalStatus {
    // 1. Prefer explicit `Thermal Status:` / `Current thermal status:` header lines.
    for line in raw.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        for prefix in [
            "thermal status:",
            "thermalstatus:",
            "current thermal status:",
            "current status:",
        ] {
            if let Some(rest) = lower.strip_prefix(prefix) {
                let parsed = parse_thermal_token(rest.trim());
                if parsed != ThermalStatus::Unknown {
                    return parsed;
                }
            }
        }
        if let Some(idx) = trimmed.find("THERMAL_STATUS_") {
            let tok = &trimmed[idx + "THERMAL_STATUS_".len()..];
            let word = tok
                .split(|c: char| !c.is_ascii_alphanumeric())
                .next()
                .unwrap_or("");
            let parsed = parse_thermal_token(word);
            if parsed != ThermalStatus::Unknown {
                return parsed;
            }
        }
    }

    // 2. Accept a bare single-line status response (e.g. `NONE` or `2`), ignoring multi-line help text.
    let non_empty: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty.len() == 1 {
        return parse_thermal_token(non_empty[0]);
    }

    ThermalStatus::Unknown
}

fn parse_thermal_token(token: &str) -> ThermalStatus {
    let first = token
        .split(|c: char| c.is_whitespace() || c == '(' || c == ')' || c == ',')
        .find(|s| !s.is_empty())
        .unwrap_or("");
    match first.to_ascii_uppercase().as_str() {
        "0" | "NONE" => ThermalStatus::None,
        "1" | "LIGHT" => ThermalStatus::Light,
        "2" | "MODERATE" => ThermalStatus::Moderate,
        "3" | "SEVERE" => ThermalStatus::Severe,
        "4" | "CRITICAL" => ThermalStatus::Critical,
        "5" | "EMERGENCY" => ThermalStatus::Emergency,
        "6" | "SHUTDOWN" => ThermalStatus::Shutdown,
        _ => ThermalStatus::Unknown,
    }
}

/// Returns `true` when `serial` identifies a network/Wireless ADB endpoint (`host:port`,
/// `adb-*._adb-tls-connect*`, or mDNS `._tcp`).
#[must_use]
pub fn is_wireless_adb_serial(serial: &str) -> bool {
    if serial.starts_with("emulator-") {
        return false;
    }
    classify_adb_transport(serial) == Transport::WirelessTcp
        || serial.contains("_adb-tls-connect")
        || serial.contains("._tcp")
}

/// Refuses to disable Wi-Fi or enable Airplane Mode over Wireless ADB unless `force == true`.
///
/// Prevents remote test runs from accidentally severing their own ADB transport.
pub fn check_network_state_safety(
    serial: &str,
    wifi: Option<bool>,
    airplane_mode: Option<bool>,
    force: bool,
) -> Result<(), AdbError> {
    if force || !is_wireless_adb_serial(serial) {
        return Ok(());
    }
    let drops_wifi = wifi == Some(false);
    let enables_airplane = airplane_mode == Some(true);
    if drops_wifi || enables_airplane {
        let action = match (drops_wifi, enables_airplane) {
            (true, true) => "disabling Wi-Fi and enabling airplane mode",
            (true, false) => "disabling Wi-Fi",
            (false, true) => "enabling airplane mode",
            (false, false) => unreachable!(),
        };
        return Err(AdbError::ProtocolFail(format!(
            "refusing {action} on Wireless ADB device {serial:?}: this would drop the active \
             Wireless ADB connection (re-run with force=true to override)"
        )));
    }
    Ok(())
}

/// Toggles Wi-Fi, mobile data, and/or airplane mode on the device.
///
/// Enforces `check_network_state_safety` before running any shell command.
pub async fn set_network_state(
    device: &AndroidDevice,
    wifi: Option<bool>,
    mobile_data: Option<bool>,
    airplane_mode: Option<bool>,
    force: bool,
) -> Result<(), AdbError> {
    // 1. Atomic safety guard before mutating any radio state.
    check_network_state_safety(device.serial(), wifi, airplane_mode, force)?;

    // 2. Apply airplane mode first so turning it off allows subsequent Wi-Fi/data toggles.
    if let Some(enabled) = airplane_mode {
        let arg = if enabled { "enable" } else { "disable" };
        let out = device
            .exec_text(&format!("cmd connectivity airplane-mode {arg} 2>&1"))
            .await?;
        check_shell_cmd_output("cmd connectivity airplane-mode", &out)?;
    }
    if let Some(enabled) = wifi {
        let arg = if enabled { "enable" } else { "disable" };
        let out = device.exec_text(&format!("svc wifi {arg} 2>&1")).await?;
        check_shell_cmd_output("svc wifi", &out)?;
    }
    if let Some(enabled) = mobile_data {
        let arg = if enabled { "enable" } else { "disable" };
        let out = device.exec_text(&format!("svc data {arg} 2>&1")).await?;
        check_shell_cmd_output("svc data", &out)?;
    }
    Ok(())
}

fn check_shell_cmd_output(cmd: &str, out: &str) -> Result<(), AdbError> {
    let trimmed = out.trim();
    if trimmed.contains("Exception")
        || trimmed.contains("Unknown command")
        || trimmed.contains("Can't find service")
        || trimmed.contains("No shell command")
        || trimmed.contains("Error:")
        || trimmed.starts_with("Error ")
    {
        return Err(AdbError::ProtocolFail(format!("{cmd} failed: {trimmed}")));
    }
    Ok(())
}

// ============================================================================
// 6. Combined Telemetry Summary (`TelemetrySummary`)
// ============================================================================

/// Combines `GfxStats`, `MemInfoMetrics`, and recent crash count into a `TelemetrySummary`.
///
/// When `package` is `None`, attempts to resolve the current foreground package first.
/// Missing per-process metrics (e.g. app not running) degrade to `None`, while transport
/// errors are propagated.
pub async fn collect_telemetry_summary(
    device: &AndroidDevice,
    package: Option<&str>,
) -> Result<TelemetrySummary, AdbError> {
    let resolved_pkg = match package {
        Some(pkg) => {
            validate_android_ident(pkg)?;
            Some(pkg.to_string())
        }
        None => device
            .foreground_app()
            .await?
            .map(|(pkg, _)| pkg),
    };

    let (gfx, mem) = if let Some(ref pkg) = resolved_pkg {
        let gfx = match collect_gfxinfo(device, pkg).await {
            Ok(stats) => Some(stats),
            Err(err) if is_transport_error(&err) => return Err(err),
            Err(_) => None,
        };
        let mem = match collect_meminfo(device, pkg).await {
            Ok(info) => Some(info),
            Err(err) if is_transport_error(&err) => return Err(err),
            Err(_) => None,
        };
        (gfx, mem)
    } else {
        (None, None)
    };

    let crashes = collect_crashes(device, resolved_pkg.as_deref(), Some(50)).await?;

    Ok(TelemetrySummary {
        package: resolved_pkg,
        janky_frame_pct: gfx.as_ref().map(|g| g.janky_pct),
        p50_ms: gfx.as_ref().and_then(|g| g.p50_ms),
        p90_ms: gfx.as_ref().and_then(|g| g.p90_ms),
        p95_ms: gfx.as_ref().and_then(|g| g.p95_ms),
        p99_ms: gfx.as_ref().and_then(|g| g.p99_ms),
        total_pss_kb: mem.as_ref().map(|m| m.total_pss_kb),
        recent_crashes: crashes.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::AdbClient;
    use crate::wire::AdbWire;
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    const SAMPLE_DROPBOX: &str = "\
Drop box contents: 3 entries
Max entries: 1000

========================================
2026-04-12 14:23:05 data_app_crash (text, 2145 bytes)
Process: com.example.shop:checkout
PID: 12345
UID: 10234
Package: com.example.shop v104 (1.0.4)
Foreground: Yes
Build: google/akita/akita:15/AP3A.241005.015/12366759:user/release-keys

java.lang.IllegalStateException: Auth failed for Bearer supersecret_token_99999
\tat com.example.shop.AuthRepo.login(AuthRepo.kt:42)
\tat com.example.shop.MainActivity.onCreate(MainActivity.kt:19)

========================================
2026-04-12 14:25:11 data_app_anr (text, 18902 bytes)
Process: com.example.shop
PID: 12490
Package: com.example.shop v104 (1.0.4)
Subject: Input dispatching timed out (com.example.shop/com.example.shop.MainActivity not responding)

\"main\" prio=5 tid=1 Blocked
  at com.example.shop.DbHelper.query(DbHelper.java:88)
  - waiting to lock <0x0a1b2c3d> (api_key=ghp_abcdefghijklmnopqrstuvwxyz1234)

========================================
2026-04-12 14:30:00 data_app_native_crash (text, 8192 bytes)
Process: com.example.game
PID: 14100
Package: com.example.game v12 (2.1.0)

*** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***
ABI: 'arm64'
pid: 14100, tid: 14122, name: RenderThread  >>> com.example.game <<<
signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0000000000000018
backtrace:
      #00 pc 000000000004a120  /data/app/base.apk!/lib/arm64-v8a/libengine.so (render_frame+32)
      #01 pc 000000000004b200  /data/app/base.apk!/lib/arm64-v8a/libengine.so (loop+12)
";

    const SAMPLE_LOGCAT_CRASH: &str = concat!(
        "--------- beginning of crash\n",
        "04-12 14:23:05.123 12345 12345 E AndroidRuntime: FATAL EXCEPTION: main\n",
        "04-12 14:23:05.123 12345 12345 E AndroidRuntime: Process: com.example.shop, PID: 12345\n",
        "04-12 14:23:05.123 12345 12345 E AndroidRuntime: java.lang.IllegalStateException: Auth failed for Bearer supersecret_token_99999\n",
        "04-12 14:23:05.123 12345 12345 E AndroidRuntime: \tat com.example.shop.AuthRepo.login(AuthRepo.kt:42)\n",
        "04-12 14:31:02.456 15000 15000 E AndroidRuntime: FATAL EXCEPTION: pool-1\n",
        "04-12 14:31:02.456 15000 15000 E AndroidRuntime: Process: com.example.shop, PID: 15000\n",
        "04-12 14:31:02.456 15000 15000 E AndroidRuntime: java.lang.NullPointerException: ",
        "password=",
        "my_ultra_secret_pw99\n",
        "04-12 14:31:02.456 15000 15000 E AndroidRuntime: \tat com.example.shop.Cart.clear(Cart.kt:12)\n",
    );

    const SAMPLE_GFXINFO_ANDROID_16: &str = "\
Applications Graphics Acceleration Info:
Uptime: 14567890 Realtime: 14567890

** Graphics info for pid 23456 [com.example.shop] **

Stats since: 14500123456789ns
Total frames rendered: 120
Janky frames: 9 (7.50%)
Janky frames (legacy): 8 (6.67%)
50th percentile: 6ms
90th percentile: 12ms
95th percentile: 15ms
99th percentile: 24ms
50th gpu percentile: 4ms
90th gpu percentile: 8ms
95th gpu percentile: 10ms
99th gpu percentile: 14ms
HISTOGRAM: 5ms=42 6ms=28
";

    const SAMPLE_GFXINFO_PROFILEDATA_FALLBACK: &str = "\
Applications Graphics Acceleration Info:
** Graphics info for pid 23456 [com.example.shop] **
Stats since: 14500123456789ns
Total frames rendered: 5
Janky frames: 1 (20.00%)
---PROFILEDATA---
Flags,FrameTimelineVsyncId,IntendedVsync,Vsync,InputEventId,HandleInputStart,AnimationStart,PerformTraversalsStart,DrawStart,FrameDeadline,FrameStartTime,FrameInterval,SyncQueued,SyncStart,IssueDrawCommandsStart,SwapBuffers,FrameCompleted,DequeueBufferDuration,QueueBufferDuration,GpuCompleted,SwapBuffersCompleted,DisplayPresentTime,CommandSubmissionCompleted,
1,100,1000000000,1000000000,0,0,0,0,0,1016666666,1000000000,16666666,0,0,0,0,1099000000,0,0,0,0,0,0,
0,101,2000000000,2000000000,0,0,0,0,0,2016666666,2000000000,16666666,0,0,0,0,2005000000,0,0,0,0,0,0,
0,102,3000000000,3000000000,0,0,0,0,0,3016666666,3000000000,16666666,0,0,0,0,3008000000,0,0,0,0,0,0,
0,103,4000000000,4000000000,0,0,0,0,0,4016666666,4000000000,16666666,0,0,0,0,4010000000,0,0,0,0,0,0,
0,104,5000000000,5000000000,0,0,0,0,0,5016666666,5000000000,16666666,0,0,0,0,5012000000,0,0,0,0,0,0,
0,105,6000000000,6000000000,0,0,0,0,0,6016666666,6000000000,16666666,0,0,0,0,6025000000,0,0,0,0,0,0,
---PROFILEDATA---
";

    const SAMPLE_MEMINFO_ANDROID_16: &str = "\
Applications Memory Usage (in Kilobytes):
Uptime: 14567890 Realtime: 14567890

** MEMINFO in pid 23456 [com.example.shop] **
                   Pss  Private  Private  SwapPss      Rss     Heap     Heap     Heap
                 Total    Dirty    Clean    Dirty    Total     Size    Alloc     Free
                ------   ------   ------   ------   ------   ------   ------   ------
  Native Heap    42180    42100        0     1024    44512    68096    51200    14200
  Dalvik Heap    18432    18100        0      512    21504    32768    24576     8192
        TOTAL   134050    91252    30036     1664   223200   100864    75776    22392

 App Summary
                       Pss(KB)                        Rss(KB)
                        ------                         ------
           Java Heap:    22300                          34304
         Native Heap:    42100                          44512
                Code:    29132                         113240
               Stack:     1420                           1428
            Graphics:    16384                          16384

           TOTAL PSS:   134050            TOTAL RSS:   223200       TOTAL SWAP PSS:     1664

 Objects
               Views:       84         ViewRootImpl:        1
         AppContexts:        4           Activities:        2
              Assets:       15        AssetManagers:        0
    Death Recipients:        3             WebViews:        1
";

    const SAMPLE_BATTERY: &str = "\
Current Battery Service state:
  AC powered: false
  USB powered: true
  Wireless powered: false
  Dock powered: false
  status: 2
  health: 2
  present: true
  level: 78
  scale: 100
  voltage: 4185
  temperature: 315
  technology: Li-ion
";

    const SAMPLE_THERMAL_DUMPSYS: &str = "\
IsStatusOverride: false
ThermalEventListeners:
ThermalStatusListeners:
Thermal Status: 2
Cached temperatures:
  Temperature{mValue=39.2, mType=3, mName=SKIN, mStatus=2}
";

    #[test]
    fn parse_and_redact_dropbox_and_logcat_crashes() {
        let dropbox = parse_dropbox_crashes(SAMPLE_DROPBOX);
        assert_eq!(dropbox.len(), 3);
        assert_eq!(dropbox[0].kind, CrashKind::Crash);
        assert_eq!(dropbox[0].package, "com.example.shop");
        assert!(!dropbox[0].summary.contains("supersecret_token_99999"));
        assert!(dropbox[0].summary.contains("[REDACTED]"));

        assert_eq!(dropbox[1].kind, CrashKind::Anr);
        assert!(dropbox[1].summary.contains("Input dispatching timed out"));
        assert!(!dropbox[1].stack_excerpt.contains("ghp_abcdef"));
        assert!(dropbox[1].stack_excerpt.contains("[REDACTED]"));

        assert_eq!(dropbox[2].kind, CrashKind::NativeCrash);
        assert_eq!(dropbox[2].package, "com.example.game");
        assert!(dropbox[2].summary.contains("SIGSEGV"));

        let logcat = parse_logcat_crashes(SAMPLE_LOGCAT_CRASH);
        assert_eq!(logcat.len(), 2);
        assert!(!logcat[1].summary.contains("my_ultra_secret_pw99"));
        assert!(logcat[1].summary.contains("[REDACTED]"));

        // Merge deduplicates the duplicate IllegalStateException and filters by package.
        let merged_all = merge_and_filter_crashes(dropbox.clone(), logcat.clone(), None, 10);
        assert_eq!(merged_all.len(), 4);
        assert_eq!(merged_all[0].kind, CrashKind::NativeCrash); // newest dropbox first

        let merged_shop =
            merge_and_filter_crashes(dropbox, logcat, Some("com.example.shop"), 2);
        assert_eq!(merged_shop.len(), 2);
        assert!(merged_shop.iter().all(|c| c.package == "com.example.shop"));
    }

    #[test]
    fn parse_gfxinfo_ignores_legacy_and_gpu_percentiles() {
        let stats = parse_gfxinfo_stats("com.example.shop", SAMPLE_GFXINFO_ANDROID_16)
            .expect("parsed gfxinfo");
        assert_eq!(stats.package, "com.example.shop");
        assert_eq!(stats.total_frames, 120);
        assert_eq!(stats.janky_frames, 9);
        assert!((stats.janky_pct - 7.5).abs() < 0.01);
        assert_eq!(stats.p50_ms, Some(6.0));
        assert_eq!(stats.p90_ms, Some(12.0));
        assert_eq!(stats.p95_ms, Some(15.0));
        assert_eq!(stats.p99_ms, Some(24.0));
    }

    #[test]
    fn parse_gfxinfo_computes_percentiles_from_profiledata_fallback() {
        let stats = parse_gfxinfo_stats("com.example.shop", SAMPLE_GFXINFO_PROFILEDATA_FALLBACK)
            .expect("parsed fallback");
        // Flags=1 outlier (99ms) must be excluded; remaining 5 frames are [5, 8, 10, 12, 25] ms.
        assert_eq!(stats.total_frames, 5);
        assert_eq!(stats.janky_frames, 1);
        assert!((stats.janky_pct - 20.0).abs() < 0.01);
        assert!((stats.p50_ms.unwrap() - 10.0).abs() < 0.01);
        assert!((stats.p90_ms.unwrap() - 25.0).abs() < 0.01);
        assert!((stats.p95_ms.unwrap() - 25.0).abs() < 0.01);
        assert!((stats.p99_ms.unwrap() - 25.0).abs() < 0.01);
    }

    #[test]
    fn parse_gfxinfo_rejects_missing_process() {
        let err = parse_gfxinfo_stats("com.missing.app", "No process found for: com.missing.app")
            .unwrap_err();
        assert!(err.to_string().contains("No process found"));
    }

    #[test]
    fn parse_resolved_activity_and_startup_metrics() {
        let resolved = parse_resolved_activity(
            "priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=true\n\
             com.example.shop/com.example.shop.MainActivity\n",
        );
        assert_eq!(
            resolved.as_deref(),
            Some("com.example.shop/com.example.shop.MainActivity")
        );
        assert_eq!(parse_resolved_activity("No activity found\n"), None);

        let am_out = "\
Stopping: com.example.shop
Starting: Intent { cmp=com.example.shop/.MainActivity }
Status: ok
LaunchState: COLD
Activity: com.example.shop/.MainActivity
ThisTime: 412
TotalTime: 412
WaitTime: 438
Complete
";
        let m = parse_startup_metrics("com.example.shop/.MainActivity", am_out)
            .expect("parsed startup");
        assert_eq!(m.component, "com.example.shop/.MainActivity");
        assert_eq!(m.launch_state, LaunchState::Cold);
        assert_eq!(m.total_time_ms, 412);
        assert_eq!(m.wait_time_ms, Some(438));
        assert_eq!(m.this_time_ms, Some(412));

        let err = parse_startup_metrics(
            "com.example.shop/.Bad",
            "Error type 3\nError: Activity class {com.example.shop/.Bad} does not exist.\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not exist"));
    }

    #[test]
    fn parse_meminfo_extracts_summary_and_objects_without_webview_collision() {
        let mem = parse_meminfo("com.example.shop", SAMPLE_MEMINFO_ANDROID_16)
            .expect("parsed meminfo");
        assert_eq!(mem.package, "com.example.shop");
        assert_eq!(mem.total_pss_kb, 134_050);
        assert_eq!(mem.total_rss_kb, Some(223_200));
        assert_eq!(mem.java_heap_kb, Some(22_300));
        assert_eq!(mem.native_heap_kb, Some(42_100));
        // Must be 84 (Views), NOT 1 (WebViews).
        assert_eq!(mem.views, Some(84));
        assert_eq!(mem.activities, Some(2));
        assert_eq!(mem.app_contexts, Some(4));
    }

    #[test]
    fn parse_battery_and_thermal_status_formats() {
        let health = parse_battery_dumpsys(SAMPLE_BATTERY);
        assert_eq!(health.battery_level_pct, Some(78));
        assert!((health.battery_temp_c.unwrap() - 31.5).abs() < 0.01);
        assert_eq!(health.battery_status.as_deref(), Some("charging"));
        assert!(health.plugged);
        assert_eq!(health.plugged_source.as_deref(), Some("usb"));

        assert_eq!(parse_thermal_status(SAMPLE_THERMAL_DUMPSYS), ThermalStatus::Moderate);
        assert_eq!(parse_thermal_status("Thermal Status: 0\n"), ThermalStatus::None);
        assert_eq!(parse_thermal_status("THERMAL_STATUS_SEVERE\n"), ThermalStatus::Severe);
        assert_eq!(parse_thermal_status("CRITICAL\n"), ThermalStatus::Critical);
        // Help usage output from `cmd thermalservice` must return Unknown so dumpsys fallback triggers.
        let help = "Thermal service (thermalservice) commands:\n  help\n  override-status STATUS\n  reset\n";
        assert_eq!(parse_thermal_status(help), ThermalStatus::Unknown);
    }

    #[test]
    fn wireless_adb_safety_guard_blocks_self_lockout_unless_forced() {
        for serial in [
            "192.0.2.10:45115",
            "adb-R5CW30ABCDE-xyz123._adb-tls-connect._tcp",
            "adb-R5CW30ABCDE-xyz123._adb-tls-connect._tcp.",
            "[fe80::1]:5555",
        ] {
            assert!(is_wireless_adb_serial(serial), "expected wireless: {serial}");
            assert!(check_network_state_safety(serial, Some(false), None, false).is_err());
            assert!(check_network_state_safety(serial, None, Some(true), false).is_err());
            assert!(check_network_state_safety(serial, Some(false), Some(true), false).is_err());
            // Enabling Wi-Fi or disabling airplane mode is safe.
            assert!(check_network_state_safety(serial, Some(true), Some(false), false).is_ok());
            // Mobile data toggle alone is safe over Wi-Fi ADB.
            assert!(check_network_state_safety(serial, None, None, false).is_ok());
            // Explicit force=true overrides the guard.
            assert!(check_network_state_safety(serial, Some(false), Some(true), true).is_ok());
        }

        // USB and emulator transports are never blocked.
        for serial in ["R5CW30ABCDE", "emulator-5554"] {
            assert!(!is_wireless_adb_serial(serial), "expected local: {serial}");
            assert!(check_network_state_safety(serial, Some(false), Some(true), false).is_ok());
        }
    }

    /// Spawns a mock ADB smart-socket server expecting an ordered list of `(exec_cmd, stdout)` pairs.
    async fn spawn_mock_adb(
        expected_serial: &'static str,
        script: Vec<(&'static str, &'static str)>,
    ) -> (AdbClient, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let queue = Arc::new(Mutex::new(VecDeque::from(script)));
        let q_clone = Arc::clone(&queue);

        let handle = tokio::spawn(async move {
            loop {
                let next_pair = { q_clone.lock().await.pop_front() };
                let Some((expected_cmd, reply_body)) = next_pair else {
                    break;
                };
                let (mut sock, _) = listener.accept().await.expect("accept");

                // 1. Read `host:transport:<serial>`
                let transport_cmd = read_adb_frame(&mut sock).await;
                assert_eq!(transport_cmd, format!("host:transport:{expected_serial}"));
                sock.write_all(b"OKAY").await.unwrap();

                // 2. Read `exec:<cmd>`
                let exec_cmd = read_adb_frame(&mut sock).await;
                assert_eq!(exec_cmd, format!("exec:{expected_cmd}"));
                sock.write_all(b"OKAY").await.unwrap();
                sock.write_all(reply_body.as_bytes()).await.unwrap();
                sock.shutdown().await.unwrap();
            }
        });

        let client = AdbClient::with_wire(AdbWire::new(
            "127.0.0.1",
            port,
            Duration::from_secs(2),
            Duration::from_secs(2),
            false,
        ));
        (client, handle)
    }

    async fn read_adb_frame(sock: &mut tokio::net::TcpStream) -> String {
        let mut len_buf = [0u8; 4];
        sock.read_exact(&mut len_buf).await.expect("frame len");
        let len = usize::from_str_radix(std::str::from_utf8(&len_buf).unwrap(), 16).unwrap();
        let mut body = vec![0u8; len];
        sock.read_exact(&mut body).await.expect("frame body");
        String::from_utf8(body).unwrap()
    }

    #[tokio::test]
    async fn mock_device_system_health_falls_back_to_dumpsys_thermalservice() {
        let (client, server) = spawn_mock_adb(
            "R5CW30ABCDE",
            vec![
                ("dumpsys battery", SAMPLE_BATTERY),
                (
                    "cmd thermalservice 2>&1",
                    "Thermal service (thermalservice) commands:\n  help\n  reset\n",
                ),
                ("dumpsys thermalservice", SAMPLE_THERMAL_DUMPSYS),
            ],
        )
        .await;

        let dev = client.device("R5CW30ABCDE");
        let health = dev.collect_system_health().await.expect("system health");
        assert_eq!(health.battery_level_pct, Some(78));
        assert_eq!(health.thermal_status, ThermalStatus::Moderate);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn mock_device_measure_startup_resolves_package_and_runs_am_start() {
        let (client, server) = spawn_mock_adb(
            "R5CW30ABCDE",
            vec![
                (
                    "cmd package resolve-activity --brief com.example.shop",
                    "priority=0 isDefault=true\ncom.example.shop/.MainActivity\n",
                ),
                (
                    "am start -W -S com.example.shop/.MainActivity 2>&1",
                    "Status: ok\nLaunchState: COLD\nActivity: com.example.shop/.MainActivity\nThisTime: 350\nTotalTime: 350\nWaitTime: 375\n",
                ),
            ],
        )
        .await;

        let dev = client.device("R5CW30ABCDE");
        let metrics = dev
            .measure_startup("com.example.shop", true)
            .await
            .expect("startup metrics");
        assert_eq!(metrics.launch_state, LaunchState::Cold);
        assert_eq!(metrics.total_time_ms, 350);
        assert_eq!(metrics.wait_time_ms, Some(375));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn mock_device_set_network_state_guard_short_circuits_wireless_adb() {
        // No mock server even needed: guard must fail BEFORE opening any ADB socket.
        let client = AdbClient::with_wire(AdbWire::new(
            "127.0.0.1",
            1,
            Duration::from_millis(200),
            Duration::from_millis(200),
            false,
        ));
        let wireless_dev = client.device("192.0.2.10:45115");
        let err = wireless_dev
            .set_network_state(Some(false), Some(false), None, false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Wireless ADB"));
        assert!(err.to_string().contains("force=true"));
    }

    #[tokio::test]
    async fn mock_device_collect_telemetry_summary_combines_gfx_mem_and_crashes() {
        let (client, server) = spawn_mock_adb(
            "R5CW30ABCDE",
            vec![
                (
                    "dumpsys gfxinfo com.example.shop framestats",
                    SAMPLE_GFXINFO_ANDROID_16,
                ),
                ("dumpsys meminfo com.example.shop", SAMPLE_MEMINFO_ANDROID_16),
                (
                    "dumpsys dropbox --print data_app_crash data_app_anr data_app_native_crash",
                    SAMPLE_DROPBOX,
                ),
                ("logcat -b crash -d -t 80", SAMPLE_LOGCAT_CRASH),
            ],
        )
        .await;

        let dev = client.device("R5CW30ABCDE");
        let summary = dev
            .collect_telemetry_summary(Some("com.example.shop"))
            .await
            .expect("telemetry summary");
        assert_eq!(summary.package.as_deref(), Some("com.example.shop"));
        assert!((summary.janky_frame_pct.unwrap() - 7.5).abs() < 0.01);
        assert_eq!(summary.p50_ms, Some(6.0));
        assert_eq!(summary.p99_ms, Some(24.0));
        assert_eq!(summary.total_pss_kb, Some(134_050));
        // 3 unique crashes for com.example.shop (1 dropbox crash deduped with logcat + 1 ANR + 1 logcat NPE).
        assert_eq!(summary.recent_crashes, 3);
        server.await.unwrap();
    }

    #[test]
    fn parse_logcat_native_tombstone_and_meminfo_table_fallback() {
        let logcat_native = "\
--------- beginning of crash
04-12 14:35:00.789 19001 19001 F DEBUG   : *** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***
04-12 14:35:00.789 19001 19001 F DEBUG   : pid: 18990, tid: 19001, name: Thread-2  >>> com.example.audio <<<
04-12 14:35:00.789 19001 19001 F DEBUG   : signal 6 (SIGABRT), code -1 (SI_QUEUE)
04-12 14:35:00.789 19001 19001 F DEBUG   : Abort message: 'bad token=eyJhbGciOiJIUzI1NiJ9.payload.sig'
04-12 14:35:00.789 19001 19001 F DEBUG   :       #00 pc 0000000000012345  /system/lib64/libc.so (abort+164)
";
        let crashes = parse_logcat_crashes(logcat_native);
        assert_eq!(crashes.len(), 1);
        assert_eq!(crashes[0].kind, CrashKind::NativeCrash);
        assert_eq!(crashes[0].package, "com.example.audio");
        assert!(crashes[0].summary.contains("SIGABRT"));
        assert!(!crashes[0].stack_excerpt.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(crashes[0].stack_excerpt.contains("[REDACTED]"));

        // Minimal meminfo without App Summary falls back to TOTAL / Native Heap / Dalvik Heap table rows.
        let minimal_mem = "\
  Native Heap    12000    11000        0        0    14000
  Dalvik Heap     8000     7500        0        0     9500
        TOTAL    45000    30000     5000      500    70000
";
        let mem = parse_meminfo("com.example.audio", minimal_mem).expect("table fallback");
        assert_eq!(mem.total_pss_kb, 45_000);
        assert_eq!(mem.total_rss_kb, Some(70_000));
        assert_eq!(mem.native_heap_kb, Some(12_000));
        assert_eq!(mem.java_heap_kb, Some(8_000));
    }

    #[tokio::test]
    async fn mock_device_reset_gfxinfo_and_forced_network_toggle() {
        let (client, server) = spawn_mock_adb(
            "192.0.2.10:45115",
            vec![
                (
                    "dumpsys gfxinfo com.example.shop reset",
                    "Applications Graphics Acceleration Info:\nStats reset.\n",
                ),
                ("cmd connectivity airplane-mode enable 2>&1", ""),
                ("svc wifi disable 2>&1", ""),
                ("svc data disable 2>&1", ""),
            ],
        )
        .await;

        let dev = client.device("192.0.2.10:45115");
        dev.reset_gfxinfo("com.example.shop")
            .await
            .expect("reset gfxinfo");
        dev.set_network_state(Some(false), Some(false), Some(true), true)
            .await
            .expect("forced network toggle");
        server.await.unwrap();
    }

    #[test]
    fn parse_logcat_java_crash_without_process_does_not_misread_stack_frames() {
        let app_process_crash = "\
--------- beginning of crash
04-12 19:32:10.100 22010 22010 E AndroidRuntime: FATAL EXCEPTION: main
04-12 19:32:10.100 22010 22010 E AndroidRuntime: java.lang.SecurityException: Permission denial
04-12 19:32:10.100 22010 22010 E AndroidRuntime: \tat android.os.Parcel.createExceptionOrNull(Parcel.java:3375)
04-12 19:32:10.100 22010 22010 E AndroidRuntime: \tat SpikeRunner.main(SpikeRunner.java:42)
04-12 19:33:00.200 22099 22099 F libc    : Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0 in tid 22099 (RenderThread), pid 22099 (com.example.audio)
04-12 19:33:01.300 22150 22150 F libc    : Fatal signal 6 (SIGABRT), code -1 (SI_QUEUE) from pid 22150 (com.example.voice)
";
        let crashes = parse_logcat_crashes(app_process_crash);
        assert_eq!(crashes.len(), 3);
        // Missing `Process:` line must fall back cleanly to `"unknown"`, never `Parcel.java` or `SpikeRunner.java`.
        assert_eq!(crashes[0].kind, CrashKind::Crash);
        assert_eq!(crashes[0].package, "unknown");
        assert!(crashes[0].summary.contains("SecurityException"));
        // Native `Fatal signal` with `pid <N> (<pkg>)` or `from pid <N> (<pkg>)` extracts the package.
        assert_eq!(crashes[1].kind, CrashKind::NativeCrash);
        assert_eq!(crashes[1].package, "com.example.audio");
        assert_eq!(crashes[2].kind, CrashKind::NativeCrash);
        assert_eq!(crashes[2].package, "com.example.voice");
    }
}
