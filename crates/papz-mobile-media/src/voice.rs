//! Pluggable TTS/STT traits and external subprocess / Apache-2.0 sidecar adapters.
//!
//! Licensing boundary: `papz-mobile-media` is MIT OR Apache-2.0 and NEVER links GPL libraries.
//! Optional third-party CLIs (`espeak-ng`, `piper`, `tinyasr`, `whisper-cli`) are supported
//! strictly as user-installed external subprocess executables discovered on `$PATH` or configured
//! via `PAPZ_TTS_CMD` / `PAPZ_STT_CMD`.

use crate::audio_dsp::{decode_wav, encode_wav, generate_sine_tone, resample_mono, Pcm16Buffer};
use crate::MediaError;
use papz_mobile_core::sec::{redact_secrets, scrub_untrusted_text};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const DEFAULT_SUBPROCESS_TIMEOUT_SECS: u64 = 30;
const ENV_TTS_CMD: &str = "PAPZ_TTS_CMD";
const ENV_STT_CMD: &str = "PAPZ_STT_CMD";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Synthesized PCM16 audio paired with provider metadata.
#[derive(Debug, Clone)]
pub struct VoiceSynthResult {
    pub audio: Pcm16Buffer,
    pub provider: String,
    pub elapsed_ms: u64,
}

/// Secret-redacted STT transcript paired with provider metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceTranscript {
    pub text: String,
    pub provider: String,
    pub elapsed_ms: u64,
}

/// Discovery record for a local TTS or STT provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceProviderInfo {
    pub name: String,
    pub kind: String,
    pub license: String,
    pub available: bool,
    pub binary_path: Option<String>,
}

/// Pluggable text-to-speech provider interface.
pub trait TtsProvider: Send + Sync {
    /// Canonical provider name (e.g. `"papz-voice-sidecar"`, `"espeak-ng"`, `"tone"`).
    fn name(&self) -> &str;

    /// Synthesizes `text` into mono PCM16 audio at `sample_rate` Hz.
    ///
    /// # Errors
    /// Returns [`MediaError::Voice`] or [`MediaError::Audio`] on synthesis or WAV decode failure.
    fn synthesize(
        &self,
        text: &str,
        voice: Option<&str>,
        sample_rate: u32,
    ) -> Result<VoiceSynthResult, MediaError>;
}

/// Pluggable speech-to-text provider interface.
pub trait SttProvider: Send + Sync {
    /// Canonical provider name (e.g. `"papz-voice-sidecar"`, `"whisper-cli"`).
    fn name(&self) -> &str;

    /// Transcribes `audio` into a secret-redacted [`VoiceTranscript`].
    ///
    /// # Errors
    /// Returns [`MediaError::Voice`] on execution or decoding failure.
    fn transcribe(&self, audio: &Pcm16Buffer) -> Result<VoiceTranscript, MediaError>;
}

/// Subprocess-backed [`TtsProvider`] delegating to a named or auto-discovered external CLI.
#[derive(Debug, Clone, Default)]
pub struct SubprocessTtsProvider {
    provider: Option<String>,
}

impl SubprocessTtsProvider {
    /// Creates a provider bound to a specific name, or `None` to auto-select the first available CLI.
    #[must_use]
    pub fn new(provider: Option<String>) -> Self {
        Self { provider }
    }
}

impl TtsProvider for SubprocessTtsProvider {
    fn name(&self) -> &str {
        self.provider.as_deref().unwrap_or("auto")
    }

    fn synthesize(
        &self,
        text: &str,
        voice: Option<&str>,
        sample_rate: u32,
    ) -> Result<VoiceSynthResult, MediaError> {
        synthesize_speech(text, self.provider.as_deref(), voice, sample_rate)
    }
}

/// Subprocess-backed [`SttProvider`] delegating to a named or auto-discovered external CLI.
#[derive(Debug, Clone, Default)]
pub struct SubprocessSttProvider {
    provider: Option<String>,
}

impl SubprocessSttProvider {
    /// Creates a provider bound to a specific name, or `None` to auto-select the first available CLI.
    #[must_use]
    pub fn new(provider: Option<String>) -> Self {
        Self { provider }
    }
}

impl SttProvider for SubprocessSttProvider {
    fn name(&self) -> &str {
        self.provider.as_deref().unwrap_or("auto")
    }

    fn transcribe(&self, audio: &Pcm16Buffer) -> Result<VoiceTranscript, MediaError> {
        transcribe_audio(audio, self.provider.as_deref())
    }
}

/// Inspects `$PATH` and environment overrides (no network calls) to report local TTS and STT providers.
#[must_use]
pub fn discover_voice_providers() -> Vec<VoiceProviderInfo> {
    let mut providers = Vec::with_capacity(11);

    // 1. TTS providers
    let tts_env = non_empty_env(ENV_TTS_CMD);
    providers.push(VoiceProviderInfo {
        name: ENV_TTS_CMD.to_owned(),
        kind: "tts".to_owned(),
        license: "user-configured".to_owned(),
        available: tts_env.is_some(),
        binary_path: tts_env,
    });

    for (name, license) in [
        ("papz-voice-sidecar", "Apache-2.0"),
        ("sherpa-onnx-offline-tts", "Apache-2.0"),
        ("piper", "user-installed-cli"),
        ("espeak-ng", "user-installed-cli"),
    ] {
        let found = find_in_path(name).map(|p| p.display().to_string());
        providers.push(VoiceProviderInfo {
            name: name.to_owned(),
            kind: "tts".to_owned(),
            license: license.to_owned(),
            available: found.is_some(),
            binary_path: found,
        });
    }

    providers.push(VoiceProviderInfo {
        name: "tone".to_owned(),
        kind: "tts".to_owned(),
        license: "MIT OR Apache-2.0".to_owned(),
        available: true,
        binary_path: None,
    });

    // 2. STT providers
    let stt_env = non_empty_env(ENV_STT_CMD);
    providers.push(VoiceProviderInfo {
        name: ENV_STT_CMD.to_owned(),
        kind: "stt".to_owned(),
        license: "user-configured".to_owned(),
        available: stt_env.is_some(),
        binary_path: stt_env,
    });

    for (name, license) in [
        ("papz-voice-sidecar", "Apache-2.0"),
        ("sherpa-onnx-offline", "Apache-2.0"),
        ("tinyasr", "user-installed-cli"),
        ("whisper-cli", "user-installed-cli"),
    ] {
        let found = find_in_path(name).map(|p| p.display().to_string());
        providers.push(VoiceProviderInfo {
            name: name.to_owned(),
            kind: "stt".to_owned(),
            license: license.to_owned(),
            available: found.is_some(),
            binary_path: found,
        });
    }

    providers
}

/// Synthesizes `text` into mono PCM16 audio at `sample_rate` Hz using the requested or first
/// available external TTS CLI.
///
/// # Errors
/// Returns an actionable [`MediaError::Voice`] if no TTS binary is installed (unless `"tone"` was
/// explicitly requested) or if the external subprocess fails.
pub fn synthesize_speech(
    text: &str,
    provider: Option<&str>,
    voice: Option<&str>,
    sample_rate: u32,
) -> Result<VoiceSynthResult, MediaError> {
    if text.trim().is_empty() {
        return Err(MediaError::Voice(
            "cannot synthesize empty speech text".to_owned(),
        ));
    }
    if sample_rate == 0 {
        return Err(MediaError::Voice(
            "sample_rate must be non-zero".to_owned(),
        ));
    }

    let started = Instant::now();

    // 1. Resolve target TTS provider (explicit or first available external CLI).
    let selected = resolve_tts_provider(provider)?;

    // Built-in deterministic tone fallback when explicitly requested.
    if selected == "tone" {
        let duration_ms = ((text.len() as u32).saturating_mul(60)).clamp(300, 3000);
        let audio = generate_sine_tone(440.0, duration_ms, sample_rate, 0.5);
        return Ok(VoiceSynthResult {
            audio,
            provider: "tone".to_owned(),
            elapsed_ms: started.elapsed().as_millis() as u64,
        });
    }

    // 2. Invoke external subprocess and retrieve raw WAV bytes.
    let wav_bytes = match selected.as_str() {
        ENV_TTS_CMD => run_env_tts_cmd(text, voice, sample_rate)?,
        "papz-voice-sidecar" => run_sidecar_tts(text, voice, sample_rate)?,
        "sherpa-onnx-offline-tts" => run_sherpa_tts(text, voice)?,
        "piper" => run_piper_tts(text, voice)?,
        "espeak-ng" => run_espeak_tts(text, voice)?,
        other => {
            return Err(MediaError::Voice(format!(
                "unknown TTS provider '{other}' (supported: PAPZ_TTS_CMD, papz-voice-sidecar, sherpa-onnx-offline-tts, piper, espeak-ng, tone)"
            )));
        }
    };

    // 3. Decode WAV and normalize to target mono sample rate.
    let decoded = decode_wav(&wav_bytes)?;
    let audio = resample_mono(&decoded, sample_rate);

    Ok(VoiceSynthResult {
        audio,
        provider: selected,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Transcribes `audio` using the requested or first available external STT CLI, returning
/// a secret-redacted [`VoiceTranscript`].
///
/// # Errors
/// Returns an actionable [`MediaError::Voice`] if no STT binary is installed or execution fails.
pub fn transcribe_audio(
    audio: &Pcm16Buffer,
    provider: Option<&str>,
) -> Result<VoiceTranscript, MediaError> {
    if audio.samples.is_empty() {
        return Err(MediaError::Voice(
            "cannot transcribe empty audio buffer".to_owned(),
        ));
    }

    let started = Instant::now();
    let selected = resolve_stt_provider(provider)?;

    // 1. Write audio to a scoped temp WAV file (auto-removed on drop).
    let tmp = TempFileGuard::new("stt", "wav")?;
    let wav_bytes = encode_wav(audio);
    std::fs::write(tmp.path(), &wav_bytes)?;

    // 2. Invoke external STT CLI.
    let raw_text = match selected.as_str() {
        ENV_STT_CMD => run_env_stt_cmd(tmp.path())?,
        "papz-voice-sidecar" => run_sidecar_stt(tmp.path())?,
        "sherpa-onnx-offline" => run_simple_stt("sherpa-onnx-offline", &[tmp.path_str()?])?,
        "tinyasr" => run_simple_stt("tinyasr", &[tmp.path_str()?])?,
        "whisper-cli" => run_simple_stt("whisper-cli", &["-nt", "-np", "-f", tmp.path_str()?])?,
        other => {
            return Err(MediaError::Voice(format!(
                "unknown STT provider '{other}' (supported: PAPZ_STT_CMD, papz-voice-sidecar, sherpa-onnx-offline, tinyasr, whisper-cli)"
            )));
        }
    };

    // 3. Scrub untrusted control chars and redact secrets before returning.
    let cleaned = redact_secrets(&scrub_untrusted_text(raw_text.trim()));

    Ok(VoiceTranscript {
        text: cleaned,
        provider: selected,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

fn resolve_tts_provider(requested: Option<&str>) -> Result<String, MediaError> {
    if let Some(req) = requested {
        let normalized = match req {
            "env" | "custom" | ENV_TTS_CMD => ENV_TTS_CMD,
            other => other,
        };
        if normalized == "tone" {
            return Ok("tone".to_owned());
        }
        if normalized == ENV_TTS_CMD {
            if non_empty_env(ENV_TTS_CMD).is_some() {
                return Ok(ENV_TTS_CMD.to_owned());
            }
            return Err(MediaError::Voice(
                "PAPZ_TTS_CMD was requested but is not set in environment".to_owned(),
            ));
        }
        if find_in_path(normalized).is_some() {
            return Ok(normalized.to_owned());
        }
        return Err(MediaError::Voice(format!(
            "requested TTS provider '{normalized}' was not found on PATH"
        )));
    }

    if non_empty_env(ENV_TTS_CMD).is_some() {
        return Ok(ENV_TTS_CMD.to_owned());
    }
    for bin in [
        "papz-voice-sidecar",
        "sherpa-onnx-offline-tts",
        "piper",
        "espeak-ng",
    ] {
        if find_in_path(bin).is_some() {
            return Ok(bin.to_owned());
        }
    }

    Err(MediaError::Voice(
        "no local TTS provider found on PATH. Install one of: `papz-voice-sidecar` (Apache-2.0), \
         `sherpa-onnx-offline-tts` (Apache-2.0), `piper`, or `espeak-ng`, set `PAPZ_TTS_CMD` \
         (e.g. `PAPZ_TTS_CMD='espeak-ng --stdout {text}'`), or pass `--wav` / `--tone-hz` instead."
            .to_owned(),
    ))
}

fn resolve_stt_provider(requested: Option<&str>) -> Result<String, MediaError> {
    if let Some(req) = requested {
        let normalized = match req {
            "env" | "custom" | ENV_STT_CMD => ENV_STT_CMD,
            other => other,
        };
        if normalized == ENV_STT_CMD {
            if non_empty_env(ENV_STT_CMD).is_some() {
                return Ok(ENV_STT_CMD.to_owned());
            }
            return Err(MediaError::Voice(
                "PAPZ_STT_CMD was requested but is not set in environment".to_owned(),
            ));
        }
        if find_in_path(normalized).is_some() {
            return Ok(normalized.to_owned());
        }
        return Err(MediaError::Voice(format!(
            "requested STT provider '{normalized}' was not found on PATH"
        )));
    }

    if non_empty_env(ENV_STT_CMD).is_some() {
        return Ok(ENV_STT_CMD.to_owned());
    }
    for bin in [
        "papz-voice-sidecar",
        "sherpa-onnx-offline",
        "tinyasr",
        "whisper-cli",
    ] {
        if find_in_path(bin).is_some() {
            return Ok(bin.to_owned());
        }
    }

    Err(MediaError::Voice(
        "no local STT provider found on PATH. Install one of: `papz-voice-sidecar` (Apache-2.0), \
         `sherpa-onnx-offline` (Apache-2.0), `tinyasr`, or `whisper-cli`, or set `PAPZ_STT_CMD` \
         (e.g. `PAPZ_STT_CMD='whisper-cli -nt -np -f {in}'`)."
            .to_owned(),
    ))
}

fn run_sidecar_tts(text: &str, voice: Option<&str>, sample_rate: u32) -> Result<Vec<u8>, MediaError> {
    let tmp = TempFileGuard::new("tts-sidecar", "wav")?;
    let rate_str = sample_rate.to_string();
    let mut args = vec![
        "tts".to_owned(),
        "--text".to_owned(),
        text.to_owned(),
        "--output".to_owned(),
        tmp.path_str()?.to_owned(),
        "--sample-rate".to_owned(),
        rate_str,
    ];
    if let Some(v) = voice {
        args.push("--voice".to_owned());
        args.push(v.to_owned());
    }
    let out = run_subprocess_bytes("papz-voice-sidecar", &args, None)?;
    if !out.success() {
        return Err(MediaError::Voice(format!(
            "papz-voice-sidecar tts failed (exit {}): {}",
            out.code,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(std::fs::read(tmp.path())?)
}

fn run_sherpa_tts(text: &str, voice: Option<&str>) -> Result<Vec<u8>, MediaError> {
    let tmp = TempFileGuard::new("tts-sherpa", "wav")?;
    let mut args = vec![format!("--output-filename={}", tmp.path_str()?)];
    if let Some(v) = voice {
        args.push(format!("--sid={v}"));
    }
    args.push(text.to_owned());
    let out = run_subprocess_bytes("sherpa-onnx-offline-tts", &args, None)?;
    if !out.success() {
        return Err(MediaError::Voice(format!(
            "sherpa-onnx-offline-tts failed (exit {}): {}",
            out.code,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(std::fs::read(tmp.path())?)
}

fn run_piper_tts(text: &str, voice: Option<&str>) -> Result<Vec<u8>, MediaError> {
    let tmp = TempFileGuard::new("tts-piper", "wav")?;
    let mut args = vec!["--output_file".to_owned(), tmp.path_str()?.to_owned()];
    if let Some(v) = voice {
        args.push("--model".to_owned());
        args.push(v.to_owned());
    }
    let out = run_subprocess_bytes("piper", &args, Some(text.as_bytes()))?;
    if !out.success() {
        return Err(MediaError::Voice(format!(
            "piper failed (exit {}): {}",
            out.code,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(std::fs::read(tmp.path())?)
}

fn run_espeak_tts(text: &str, voice: Option<&str>) -> Result<Vec<u8>, MediaError> {
    let mut args = vec!["--stdout".to_owned()];
    if let Some(v) = voice {
        args.push("-v".to_owned());
        args.push(v.to_owned());
    }
    args.push(text.to_owned());
    let out = run_subprocess_bytes("espeak-ng", &args, None)?;
    if !out.success() {
        return Err(MediaError::Voice(format!(
            "espeak-ng failed (exit {}): {}",
            out.code,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

fn run_env_tts_cmd(text: &str, voice: Option<&str>, sample_rate: u32) -> Result<Vec<u8>, MediaError> {
    let template = non_empty_env(ENV_TTS_CMD)
        .ok_or_else(|| MediaError::Voice("PAPZ_TTS_CMD is not set".to_owned()))?;
    let tokens = split_command_template(&template)?;
    let (program, raw_args) = tokens
        .split_first()
        .ok_or_else(|| MediaError::Voice("PAPZ_TTS_CMD is empty".to_owned()))?;

    let tmp = TempFileGuard::new("tts-env", "wav")?;
    let tmp_str = tmp.path_str()?.to_owned();
    let rate_str = sample_rate.to_string();
    let uses_out_placeholder = raw_args.iter().any(|a| a.contains("{out}"));

    let args: Vec<String> = raw_args
        .iter()
        .map(|arg| {
            arg.replace("{text}", text)
                .replace("{out}", &tmp_str)
                .replace("{voice}", voice.unwrap_or(""))
                .replace("{sample_rate}", &rate_str)
        })
        .collect();

    let out = run_subprocess_bytes(program, &args, None)?;
    if !out.success() {
        return Err(MediaError::Voice(format!(
            "PAPZ_TTS_CMD ('{program}') failed (exit {}): {}",
            out.code,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    if uses_out_placeholder {
        Ok(std::fs::read(tmp.path())?)
    } else {
        Ok(out.stdout)
    }
}

fn run_sidecar_stt(wav_path: &Path) -> Result<String, MediaError> {
    let wav_str = wav_path
        .to_str()
        .ok_or_else(|| MediaError::Voice("non-UTF8 temp WAV path".to_owned()))?;
    run_simple_stt("papz-voice-sidecar", &["stt", "--input", wav_str])
}

fn run_simple_stt(program: &str, args: &[&str]) -> Result<String, MediaError> {
    let owned_args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let out = run_subprocess_bytes(program, &owned_args, None)?;
    if !out.success() {
        return Err(MediaError::Voice(format!(
            "{program} failed (exit {}): {}",
            out.code,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run_env_stt_cmd(wav_path: &Path) -> Result<String, MediaError> {
    let template = non_empty_env(ENV_STT_CMD)
        .ok_or_else(|| MediaError::Voice("PAPZ_STT_CMD is not set".to_owned()))?;
    let tokens = split_command_template(&template)?;
    let (program, raw_args) = tokens
        .split_first()
        .ok_or_else(|| MediaError::Voice("PAPZ_STT_CMD is empty".to_owned()))?;

    let wav_str = wav_path
        .to_str()
        .ok_or_else(|| MediaError::Voice("non-UTF8 temp WAV path".to_owned()))?;

    let mut had_placeholder = false;
    let mut args: Vec<String> = raw_args
        .iter()
        .map(|arg| {
            if arg.contains("{in}") || arg.contains("{wav}") || arg.contains("{audio}") {
                had_placeholder = true;
            }
            arg.replace("{in}", wav_str)
                .replace("{wav}", wav_str)
                .replace("{audio}", wav_str)
        })
        .collect();
    if !had_placeholder {
        args.push(wav_str.to_owned());
    }

    let out = run_subprocess_bytes(program, &args, None)?;
    if !out.success() {
        return Err(MediaError::Voice(format!(
            "PAPZ_STT_CMD ('{program}') failed (exit {}): {}",
            out.code,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

struct SubprocessBytes {
    code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    timed_out: bool,
}

impl SubprocessBytes {
    const fn success(&self) -> bool {
        !self.timed_out && self.code == 0
    }
}

/// Runs an external binary directly (no shell) with bounded timeout and raw binary stdout capture.
fn run_subprocess_bytes(
    program: &str,
    args: &[String],
    stdin_payload: Option<&[u8]>,
) -> Result<SubprocessBytes, MediaError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| MediaError::Voice(format!("failed to spawn '{program}': {e}")))?;

    if let Some(payload) = stdin_payload {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload);
        }
    }

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = stdout_pipe.take() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = stderr_pipe.take() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + Duration::from_secs(DEFAULT_SUBPROCESS_TIMEOUT_SECS);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                return Err(MediaError::Voice(format!(
                    "failed waiting for '{program}': {e}"
                )));
            }
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    let code = status.and_then(|s| s.code()).unwrap_or(-1);
    Ok(SubprocessBytes {
        code,
        stdout,
        stderr,
        timed_out,
    })
}

/// Tokenizes a command template string without invoking a shell, honoring single and double quotes.
fn split_command_template(input: &str) -> Result<Vec<String>, MediaError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }

    if in_single || in_double {
        return Err(MediaError::Voice(
            "unterminated quote in voice command template".to_owned(),
        ));
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Ok(tokens)
}

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{binary}.exe"));
            if is_executable_file(&exe) {
                return Some(exe);
            }
        }
    }
    None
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
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// RAII temporary file guard ensuring audio scratch files are deleted even on error paths.
struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(tag: &str, ext: &str) -> Result<Self, MediaError> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("papz-voice-{tag}-{pid}-{seq}.{ext}"));
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn path_str(&self) -> Result<&str, MediaError> {
        self.path
            .to_str()
            .ok_or_else(|| MediaError::Voice("non-UTF8 temp file path".to_owned()))
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_voice_providers_lists_expected_tts_and_stt_entries() {
        let providers = discover_voice_providers();

        let tts_names: Vec<&str> = providers
            .iter()
            .filter(|p| p.kind == "tts")
            .map(|p| p.name.as_str())
            .collect();
        for required in [
            "PAPZ_TTS_CMD",
            "papz-voice-sidecar",
            "sherpa-onnx-offline-tts",
            "piper",
            "espeak-ng",
            "tone",
        ] {
            assert!(
                tts_names.contains(&required),
                "missing TTS provider {required} in {tts_names:?}"
            );
        }

        let stt_names: Vec<&str> = providers
            .iter()
            .filter(|p| p.kind == "stt")
            .map(|p| p.name.as_str())
            .collect();
        for required in [
            "PAPZ_STT_CMD",
            "papz-voice-sidecar",
            "sherpa-onnx-offline",
            "tinyasr",
            "whisper-cli",
        ] {
            assert!(
                stt_names.contains(&required),
                "missing STT provider {required} in {stt_names:?}"
            );
        }

        let tone = providers
            .iter()
            .find(|p| p.name == "tone" && p.kind == "tts")
            .expect("tone provider present");
        assert!(tone.available, "built-in tone fallback must be available");
    }

    #[test]
    fn synthesize_speech_tone_fallback_produces_valid_pcm16() {
        let res = synthesize_speech("hello world", Some("tone"), None, 16_000)
            .expect("tone synthesis succeeds");
        assert_eq!(res.provider, "tone");
        assert_eq!(res.audio.sample_rate, 16_000);
        assert_eq!(res.audio.channels, 1);
        assert!(res.audio.duration_ms() >= 300);
    }

    #[test]
    fn synthesize_speech_rejects_empty_text_and_unknown_provider() {
        assert!(synthesize_speech("   ", Some("tone"), None, 16_000).is_err());
        assert!(synthesize_speech("hello", Some("nonexistent-tts-bin-xyz"), None, 16_000).is_err());
    }

    #[test]
    fn split_command_template_handles_quotes_and_placeholders() {
        let tokens = split_command_template("espeak-ng -v 'en+f3' --stdout \"{text}\"")
            .expect("parse template");
        assert_eq!(tokens, vec!["espeak-ng", "-v", "en+f3", "--stdout", "{text}"]);
        assert!(split_command_template("unclosed 'quote").is_err());
    }

    #[test]
    fn trait_adapters_and_empty_stt_guard_behave_cleanly() {
        let tts = SubprocessTtsProvider::new(Some("tone".to_owned()));
        assert_eq!(tts.name(), "tone");
        let synth = tts
            .synthesize("check", None, 16_000)
            .expect("trait tone synth");
        assert_eq!(synth.provider, "tone");
        assert_eq!(synth.audio.sample_rate, 16_000);

        let stt = SubprocessSttProvider::new(Some("nonexistent-stt-bin-xyz".to_owned()));
        let empty = Pcm16Buffer {
            sample_rate: 16_000,
            channels: 1,
            samples: Vec::new(),
        };
        assert!(stt.transcribe(&empty).is_err());
    }
}
