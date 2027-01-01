//! Pure-Rust PCM16 audio DSP, RIFF `.wav` codec, acoustic verification metrics, and `PMA1`
//! wire stream framing.
//!
//! Wire contract for `PMA1` (shared byte-for-byte with on-device helper `dex-audio-policy`):
//! - 16-byte big-endian header:
//!   - `0..4`: ASCII `"PMA1"`
//!   - `4..8`: `sample_rate: u32` (BE)
//!   - `8..10`: `channels: u16` (BE)
//!   - `10..12`: `bits_per_sample: u16` (BE, `16`)
//!   - `12..16`: `reserved: u32` (`0`)
//! - Followed by raw interleaved little-endian signed 16-bit PCM frames.

use crate::MediaError;
use serde::{Deserialize, Serialize};
use std::f64::consts::PI;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 4-byte ASCII magic prefix for `PMA1` PCM audio streams.
pub const PMA1_MAGIC: [u8; 4] = *b"PMA1";
/// Fixed byte size of the `PMA1` stream header.
pub const PMA1_HEADER_LEN: usize = 16;
/// Digital silence floor in dBFS used instead of `-inf` so JSON serialization stays finite.
pub const SILENCE_FLOOR_DBFS: f32 = -120.0;

const PCM_FORMAT_INT: u16 = 1;
const PCM_FORMAT_EXTENSIBLE: u16 = 0xFFFE;
const DEFAULT_VAD_THRESHOLD_DBFS: f32 = -35.0;
const DEFAULT_VAD_MIN_SPEECH_MS: u32 = 120;
const DEFAULT_VAD_HANG_MS: u32 = 250;

/// 16-byte big-endian `PMA1` stream header shared with `dex-audio-policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pma1Header {
    pub sample_rate: u32,
    pub channels: u16,
    pub bits_per_sample: u16,
}

impl Pma1Header {
    /// Creates a standard 16-bit PCM `PMA1` header.
    #[must_use]
    pub const fn new(sample_rate: u32, channels: u16) -> Self {
        Self {
            sample_rate,
            channels,
            bits_per_sample: 16,
        }
    }

    /// Encodes the header into its exact 16-byte big-endian wire representation.
    #[must_use]
    pub fn encode(&self) -> [u8; PMA1_HEADER_LEN] {
        let mut out = [0u8; PMA1_HEADER_LEN];
        out[0..4].copy_from_slice(&PMA1_MAGIC);
        out[4..8].copy_from_slice(&self.sample_rate.to_be_bytes());
        out[8..10].copy_from_slice(&self.channels.to_be_bytes());
        out[10..12].copy_from_slice(&self.bits_per_sample.to_be_bytes());
        // Bytes 12..16 remain zeroed (reserved: u32 = 0).
        out
    }

    /// Decodes and validates a 16-byte `PMA1` stream header.
    ///
    /// # Errors
    /// Returns [`MediaError::InvalidProtocol`] if the magic does not match `"PMA1"`,
    /// `sample_rate` or `channels` is zero, or `bits_per_sample` is not `16`.
    pub fn decode(bytes: &[u8; PMA1_HEADER_LEN]) -> Result<Self, MediaError> {
        if bytes[0..4] != PMA1_MAGIC {
            return Err(MediaError::InvalidProtocol(format!(
                "invalid PMA1 magic: {:?}",
                &bytes[0..4]
            )));
        }
        let sample_rate = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let channels = u16::from_be_bytes([bytes[8], bytes[9]]);
        let bits_per_sample = u16::from_be_bytes([bytes[10], bytes[11]]);
        if sample_rate == 0 {
            return Err(MediaError::InvalidProtocol(
                "PMA1 sample_rate must be non-zero".to_owned(),
            ));
        }
        if channels == 0 {
            return Err(MediaError::InvalidProtocol(
                "PMA1 channels must be non-zero".to_owned(),
            ));
        }
        if bits_per_sample != 16 {
            return Err(MediaError::InvalidProtocol(format!(
                "unsupported PMA1 bits_per_sample: {bits_per_sample} (expected 16)"
            )));
        }
        Ok(Self {
            sample_rate,
            channels,
            bits_per_sample,
        })
    }

    /// Reads and decodes a `PMA1` header from an async byte stream.
    ///
    /// # Errors
    /// Returns [`MediaError::Io`] on EOF/read failure or [`MediaError::InvalidProtocol`] on invalid fields.
    pub async fn read_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self, MediaError> {
        let mut buf = [0u8; PMA1_HEADER_LEN];
        reader.read_exact(&mut buf).await?;
        Self::decode(&buf)
    }

    /// Writes this `PMA1` header to an async byte stream.
    ///
    /// # Errors
    /// Returns [`MediaError::Io`] if writing fails.
    pub async fn write_async<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<(), MediaError> {
        let buf = self.encode();
        writer.write_all(&buf).await?;
        Ok(())
    }
}

/// Converts signed 16-bit PCM samples to little-endian bytes.
#[must_use]
pub fn pcm_i16_to_le_bytes(samples: &[i16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(samples.len() * 2);
    for &sample in samples {
        out.extend_from_slice(&sample.to_le_bytes());
    }
    out
}

/// Converts little-endian PCM16 bytes to signed 16-bit samples.
/// Any trailing odd byte is ignored.
#[must_use]
pub fn le_bytes_to_pcm_i16(bytes: &[u8]) -> Vec<i16> {
    let (pairs, _remainder) = bytes.as_chunks::<2>();
    let mut out = Vec::with_capacity(pairs.len());
    for &pair in pairs {
        out.push(i16::from_le_bytes(pair));
    }
    out
}

/// Interleaved signed 16-bit PCM audio buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pcm16Buffer {
    pub sample_rate: u32,
    pub channels: u16,
    pub samples: Vec<i16>,
}

impl Pcm16Buffer {
    /// Returns total audio duration in milliseconds.
    #[must_use]
    pub fn duration_ms(&self) -> u64 {
        if self.sample_rate == 0 || self.channels == 0 {
            return 0;
        }
        let frames = (self.samples.len() as u64) / u64::from(self.channels);
        frames.saturating_mul(1000) / u64::from(self.sample_rate)
    }

    /// Returns the number of multi-channel sample frames.
    #[must_use]
    pub fn frame_count(&self) -> usize {
        if self.channels == 0 {
            return 0;
        }
        self.samples.len() / usize::from(self.channels)
    }

    /// Returns true if no samples are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }
}

/// Encodes a [`Pcm16Buffer`] into a canonical 44-byte-header RIFF/WAVE PCM16 `.wav` byte vector.
#[must_use]
pub fn encode_wav(buf: &Pcm16Buffer) -> Vec<u8> {
    let channels = buf.channels.max(1);
    let sample_rate = buf.sample_rate.max(1);
    let data_bytes_len = u32::try_from(buf.samples.len().saturating_mul(2)).unwrap_or(u32::MAX);
    let riff_chunk_size = 36u32.saturating_add(data_bytes_len);
    let block_align = channels.saturating_mul(2);
    let byte_rate = sample_rate.saturating_mul(u32::from(block_align));

    let mut out = Vec::with_capacity(44 + buf.samples.len().saturating_mul(2));
    // RIFF header
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_chunk_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    // fmt subchunk (16 bytes for PCM)
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&PCM_FORMAT_INT.to_le_bytes());
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    // data subchunk
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes_len.to_le_bytes());
    for &sample in &buf.samples {
        out.extend_from_slice(&sample.to_le_bytes());
    }
    out
}

/// Decodes a RIFF/WAVE PCM16 `.wav` byte slice, skipping auxiliary chunks (`LIST`, `JUNK`, `fact`, etc.).
///
/// Supports streaming-stdout WAV headers (such as `espeak-ng --stdout`) that emit placeholder
/// `0x7fff_xxxx` / `0xffff_xxxx` chunk lengths when stdout is not seekable.
///
/// # Errors
/// Returns [`MediaError::Audio`] on malformed RIFF/WAVE framing, unsupported formats, or missing chunks.
pub fn decode_wav(bytes: &[u8]) -> Result<Pcm16Buffer, MediaError> {
    // 1. Validate top-level RIFF/WAVE envelope.
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err(MediaError::Audio(
            "input is not a valid RIFF/WAVE file".to_owned(),
        ));
    }

    let mut fmt_sample_rate: Option<u32> = None;
    let mut fmt_channels: Option<u16> = None;
    let mut data_slice: Option<&[u8]> = None;

    // 2. Walk 2-byte-aligned RIFF subchunks until both `fmt ` and `data` are located.
    let mut offset = 12usize;
    while offset + 8 <= bytes.len() {
        let chunk_id = &bytes[offset..offset + 4];
        let chunk_size = u32::from_le_bytes([
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]) as usize;
        let payload_start = offset + 8;

        if chunk_id == b"fmt " {
            let payload_end = payload_start.saturating_add(chunk_size);
            if chunk_size < 16 || payload_end > bytes.len() {
                return Err(MediaError::Audio("truncated WAV fmt chunk".to_owned()));
            }
            let fmt = &bytes[payload_start..payload_end];
            let audio_format = u16::from_le_bytes([fmt[0], fmt[1]]);
            let channels = u16::from_le_bytes([fmt[2], fmt[3]]);
            let sample_rate = u32::from_le_bytes([fmt[4], fmt[5], fmt[6], fmt[7]]);
            let bits_per_sample = u16::from_le_bytes([fmt[14], fmt[15]]);

            let is_pcm = audio_format == PCM_FORMAT_INT
                || (audio_format == PCM_FORMAT_EXTENSIBLE
                    && fmt.len() >= 40
                    && u16::from_le_bytes([fmt[24], fmt[25]]) == PCM_FORMAT_INT);
            if !is_pcm {
                return Err(MediaError::Audio(format!(
                    "unsupported WAV audio format: {audio_format} (expected PCM 1)"
                )));
            }
            if bits_per_sample != 16 {
                return Err(MediaError::Audio(format!(
                    "unsupported WAV bit depth: {bits_per_sample} (expected 16-bit PCM)"
                )));
            }
            if channels == 0 || sample_rate == 0 {
                return Err(MediaError::Audio(
                    "invalid WAV fmt chunk: sample_rate and channels must be non-zero".to_owned(),
                ));
            }
            fmt_channels = Some(channels);
            fmt_sample_rate = Some(sample_rate);
        } else if chunk_id == b"data" {
            let payload_end = payload_start.saturating_add(chunk_size);
            if payload_end <= bytes.len() {
                data_slice = Some(&bytes[payload_start..payload_end]);
            } else if chunk_size >= 0x7FFF_0000 {
                // Streaming WAV producers (e.g. `espeak-ng --stdout`) write sentinel lengths.
                data_slice = Some(&bytes[payload_start..]);
            } else {
                return Err(MediaError::Audio(format!(
                    "truncated WAV data chunk: expected {chunk_size} bytes, only {} available",
                    bytes.len().saturating_sub(payload_start)
                )));
            }
        }

        if fmt_sample_rate.is_some() && data_slice.is_some() {
            break;
        }

        // RIFF chunks are padded to even byte boundaries.
        let padded_size = chunk_size.saturating_add(chunk_size & 1);
        let Some(next_offset) = payload_start.checked_add(padded_size) else {
            break;
        };
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }

    // 3. Reconstruct PCM16 buffer.
    let sample_rate =
        fmt_sample_rate.ok_or_else(|| MediaError::Audio("WAV missing fmt chunk".to_owned()))?;
    let channels =
        fmt_channels.ok_or_else(|| MediaError::Audio("WAV missing fmt chunk".to_owned()))?;
    let raw_data =
        data_slice.ok_or_else(|| MediaError::Audio("WAV missing data chunk".to_owned()))?;

    Ok(Pcm16Buffer {
        sample_rate,
        channels,
        samples: le_bytes_to_pcm_i16(raw_data),
    })
}

/// Downmixes a multi-channel [`Pcm16Buffer`] to mono by averaging channels per frame.
#[must_use]
pub fn to_mono(buf: &Pcm16Buffer) -> Pcm16Buffer {
    if buf.channels <= 1 {
        return Pcm16Buffer {
            sample_rate: buf.sample_rate,
            channels: 1,
            samples: buf.samples.clone(),
        };
    }
    let ch = usize::from(buf.channels);
    let mut mono = Vec::with_capacity(buf.samples.len() / ch);
    for frame in buf.samples.chunks_exact(ch) {
        let sum: i32 = frame.iter().map(|&s| i32::from(s)).sum();
        let avg = (sum / ch as i32).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        mono.push(avg);
    }
    Pcm16Buffer {
        sample_rate: buf.sample_rate,
        channels: 1,
        samples: mono,
    }
}

/// Converts audio to mono and resamples to `target_rate` Hz using clamped linear interpolation.
#[must_use]
pub fn resample_mono(buf: &Pcm16Buffer, target_rate: u32) -> Pcm16Buffer {
    let mono = to_mono(buf);
    if mono.samples.is_empty() || mono.sample_rate == 0 || target_rate == 0 {
        return Pcm16Buffer {
            sample_rate: target_rate,
            channels: 1,
            samples: Vec::new(),
        };
    }
    if mono.sample_rate == target_rate {
        return mono;
    }

    let in_len = mono.samples.len();
    let out_len = (((in_len as u128) * u128::from(target_rate)) / u128::from(mono.sample_rate))
        .max(1) as usize;
    let ratio = f64::from(mono.sample_rate) / f64::from(target_rate);
    let max_idx = in_len - 1;

    let mut out = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let src_pos = (i as f64) * ratio;
        let idx0 = (src_pos.floor() as usize).min(max_idx);
        let idx1 = (idx0 + 1).min(max_idx);
        let frac = src_pos - (idx0 as f64);
        let s0 = f64::from(mono.samples[idx0]);
        let s1 = f64::from(mono.samples[idx1]);
        let interp = (s0 + (s1 - s0) * frac)
            .round()
            .clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
        out.push(interp);
    }

    Pcm16Buffer {
        sample_rate: target_rate,
        channels: 1,
        samples: out,
    }
}

/// Prepends `pre_ms` and appends `post_ms` of digital silence (`0` samples).
#[must_use]
pub fn pad_silence(buf: &Pcm16Buffer, pre_ms: u32, post_ms: u32) -> Pcm16Buffer {
    let channels = buf.channels.max(1);
    let pre_frames = (u64::from(buf.sample_rate).saturating_mul(u64::from(pre_ms)) / 1000) as usize;
    let post_frames =
        (u64::from(buf.sample_rate).saturating_mul(u64::from(post_ms)) / 1000) as usize;
    let pre_samples = pre_frames.saturating_mul(usize::from(channels));
    let post_samples = post_frames.saturating_mul(usize::from(channels));

    let mut out = Vec::with_capacity(pre_samples + buf.samples.len() + post_samples);
    out.resize(pre_samples, 0i16);
    out.extend_from_slice(&buf.samples);
    out.resize(out.len() + post_samples, 0i16);

    Pcm16Buffer {
        sample_rate: buf.sample_rate,
        channels: buf.channels,
        samples: out,
    }
}

/// Generates a deterministic mono sine wave at `freq_hz` for `duration_ms` milliseconds.
#[must_use]
pub fn generate_sine_tone(
    freq_hz: f64,
    duration_ms: u32,
    sample_rate: u32,
    amplitude: f32,
) -> Pcm16Buffer {
    if sample_rate == 0 || duration_ms == 0 {
        return Pcm16Buffer {
            sample_rate,
            channels: 1,
            samples: Vec::new(),
        };
    }
    let total_samples =
        (u64::from(sample_rate).saturating_mul(u64::from(duration_ms)) / 1000) as usize;
    let scale = f64::from(amplitude.clamp(0.0, 1.0)) * f64::from(i16::MAX);
    let omega = 2.0 * PI * freq_hz / f64::from(sample_rate);

    let mut samples = Vec::with_capacity(total_samples);
    for i in 0..total_samples {
        let v = (omega * (i as f64)).sin() * scale;
        let s = v.round().clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
        samples.push(s);
    }

    Pcm16Buffer {
        sample_rate,
        channels: 1,
        samples,
    }
}

/// Mixes deterministic xorshift64 white noise into `buf` at the requested signal-to-noise ratio
/// (`snr_db`) for reproducible noisy-room QA testing.
#[must_use]
pub fn mix_white_noise_snr_db(buf: &Pcm16Buffer, snr_db: f32, seed: u64) -> Pcm16Buffer {
    if buf.samples.is_empty() {
        return buf.clone();
    }

    let mean_sq: f64 = buf
        .samples
        .iter()
        .map(|&s| {
            let x = f64::from(s) / 32768.0;
            x * x
        })
        .sum::<f64>()
        / (buf.samples.len() as f64);
    let sig_rms = mean_sq.sqrt();
    if sig_rms <= 0.0 {
        return buf.clone();
    }

    // Uniform white noise on [-1, 1] has RMS = 1 / sqrt(3); scale by sqrt(3) * target_noise_rms.
    let target_noise_rms = sig_rms / 10f64.powf(f64::from(snr_db) / 20.0);
    let noise_peak = target_noise_rms * 3f64.sqrt() * 32768.0;

    // Xorshift64 must never start at 0; substitute golden-ratio constant when seed == 0.
    let mut state = if seed == 0 {
        0x9E37_79B9_7F4A_7C15
    } else {
        seed
    };

    let mut mixed = Vec::with_capacity(buf.samples.len());
    for &sample in &buf.samples {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        // Map top 53 bits to uniform [-1.0, 1.0].
        let unit = ((state >> 11) as f64) * (1.0 / ((1u64 << 53) as f64));
        let noise = (unit * 2.0 - 1.0) * noise_peak;
        let combined = (f64::from(sample) + noise)
            .round()
            .clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
        mixed.push(combined);
    }

    Pcm16Buffer {
        sample_rate: buf.sample_rate,
        channels: buf.channels,
        samples: mixed,
    }
}

/// Computes root-mean-square level in dBFS (`SILENCE_FLOOR_DBFS` on silence or empty input).
#[must_use]
pub fn compute_rms_dbfs(samples: &[i16]) -> f32 {
    if samples.is_empty() {
        return SILENCE_FLOOR_DBFS;
    }
    let mean_sq: f64 = samples
        .iter()
        .map(|&s| {
            let x = f64::from(s) / 32768.0;
            x * x
        })
        .sum::<f64>()
        / (samples.len() as f64);
    if mean_sq <= 0.0 {
        return SILENCE_FLOOR_DBFS;
    }
    (10.0 * mean_sq.log10()).max(f64::from(SILENCE_FLOOR_DBFS)) as f32
}

/// Computes peak sample amplitude in dBFS (`SILENCE_FLOOR_DBFS` on silence or empty input).
#[must_use]
pub fn compute_peak_dbfs(samples: &[i16]) -> f32 {
    if samples.is_empty() {
        return SILENCE_FLOOR_DBFS;
    }
    let peak = samples
        .iter()
        .map(|&s| i32::from(s).unsigned_abs())
        .max()
        .unwrap_or(0);
    if peak == 0 {
        return SILENCE_FLOOR_DBFS;
    }
    (20.0 * (f64::from(peak) / 32768.0).log10()).max(f64::from(SILENCE_FLOOR_DBFS)) as f32
}

/// Computes the fraction `[0.0, 1.0]` of samples hitting full-scale digital clipping (`i16::MAX` or `i16::MIN`).
#[must_use]
pub fn compute_clipping_ratio(samples: &[i16]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    let clipped = samples
        .iter()
        .filter(|&&s| s == i16::MAX || s == i16::MIN)
        .count();
    (clipped as f32) / (samples.len() as f32)
}

/// Computes Hann-windowed Goertzel single-bin spectral power in dBFS at `target_hz`.
#[must_use]
pub fn goertzel_power_db(samples: &[i16], sample_rate: u32, target_hz: f64) -> f32 {
    let n = samples.len();
    if n == 0 || sample_rate == 0 || target_hz <= 0.0 || target_hz >= f64::from(sample_rate) / 2.0 {
        return SILENCE_FLOOR_DBFS;
    }

    let omega = 2.0 * PI * target_hz / f64::from(sample_rate);
    let coeff = 2.0 * omega.cos();
    let denom = if n > 1 { (n - 1) as f64 } else { 1.0 };

    let mut s1 = 0.0f64;
    let mut s2 = 0.0f64;
    let mut window_sum = 0.0f64;

    for (idx, &sample) in samples.iter().enumerate() {
        // Hann window minimizes spectral leakage across non-integer-cycle capture lengths.
        let w = if n > 1 {
            0.5 * (1.0 - (2.0 * PI * (idx as f64) / denom).cos())
        } else {
            1.0
        };
        window_sum += w;
        let x = (f64::from(sample) / 32768.0) * w;
        let s0 = x + coeff * s1 - s2;
        s2 = s1;
        s1 = s0;
    }

    if window_sum <= 0.0 {
        return SILENCE_FLOOR_DBFS;
    }

    let raw_power = (s1 * s1 + s2 * s2 - coeff * s1 * s2).max(0.0);
    // Normalize so a full-scale sine wave at target_hz measures ~ -3.01 dBFS (RMS).
    let norm_power = (2.0 * raw_power) / (window_sum * window_sum);
    if norm_power <= 0.0 {
        return SILENCE_FLOOR_DBFS;
    }
    (10.0 * norm_power.log10()).max(f64::from(SILENCE_FLOOR_DBFS)) as f32
}

/// Detected active speech / vocal energy interval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeechSegment {
    pub start_ms: u32,
    pub end_ms: u32,
    pub peak_dbfs: f32,
}

/// Energy-based voice activity detector (VAD) over 10 ms frames with configurable hangover.
#[must_use]
pub fn detect_speech_segments(
    samples: &[i16],
    sample_rate: u32,
    threshold_dbfs: f32,
    min_speech_ms: u32,
    hang_ms: u32,
) -> Vec<SpeechSegment> {
    if samples.is_empty() || sample_rate == 0 {
        return Vec::new();
    }

    let frame_ms: u32 = 10;
    let frame_len = (usize::try_from(sample_rate).unwrap_or(16_000) / 100).max(1);

    let mut segments = Vec::new();
    let mut in_speech = false;
    let mut seg_start_ms: u32 = 0;
    let mut last_active_end_ms: u32 = 0;
    let mut seg_peak_dbfs: f32 = SILENCE_FLOOR_DBFS;
    let mut hang_elapsed_ms: u32 = 0;

    for (frame_idx, frame) in samples.chunks(frame_len).enumerate() {
        let start_ms = (frame_idx as u32).saturating_mul(frame_ms);
        let actual_frame_ms = ((frame.len() as u64).saturating_mul(1000) / u64::from(sample_rate))
            .max(1) as u32;
        let end_ms = start_ms.saturating_add(actual_frame_ms);

        let rms = compute_rms_dbfs(frame);
        let peak = compute_peak_dbfs(frame);
        let active = rms >= threshold_dbfs;

        if !in_speech {
            if active {
                in_speech = true;
                seg_start_ms = start_ms;
                last_active_end_ms = end_ms;
                seg_peak_dbfs = peak;
                hang_elapsed_ms = 0;
            }
        } else if active {
            last_active_end_ms = end_ms;
            seg_peak_dbfs = seg_peak_dbfs.max(peak);
            hang_elapsed_ms = 0;
        } else {
            hang_elapsed_ms = hang_elapsed_ms.saturating_add(actual_frame_ms);
            if hang_elapsed_ms > hang_ms {
                if last_active_end_ms.saturating_sub(seg_start_ms) >= min_speech_ms {
                    segments.push(SpeechSegment {
                        start_ms: seg_start_ms,
                        end_ms: last_active_end_ms,
                        peak_dbfs: seg_peak_dbfs,
                    });
                }
                in_speech = false;
            }
        }
    }

    if in_speech && last_active_end_ms.saturating_sub(seg_start_ms) >= min_speech_ms {
        segments.push(SpeechSegment {
            start_ms: seg_start_ms,
            end_ms: last_active_end_ms,
            peak_dbfs: seg_peak_dbfs,
        });
    }

    segments
}

/// Summary acoustic QA report for captured or synthesized audio.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioVerificationReport {
    pub duration_ms: u64,
    pub sample_rate: u32,
    pub channels: u16,
    pub rms_dbfs: f32,
    pub peak_dbfs: f32,
    pub clipping_ratio: f32,
    pub speech_duration_ms: u64,
    pub speech_segments: Vec<SpeechSegment>,
    pub has_speech: bool,
    pub target_tone_hz: Option<f64>,
    pub target_tone_db: Option<f32>,
}

/// Runs RMS/peak/clipping, energy-VAD speech segmentation, and optional Goertzel tone verification.
#[must_use]
pub fn analyze_audio(buf: &Pcm16Buffer, verify_tone_hz: Option<f64>) -> AudioVerificationReport {
    let mono = to_mono(buf);
    let rms_dbfs = compute_rms_dbfs(&mono.samples);
    let peak_dbfs = compute_peak_dbfs(&mono.samples);
    let clipping_ratio = compute_clipping_ratio(&buf.samples);
    let speech_segments = detect_speech_segments(
        &mono.samples,
        mono.sample_rate,
        DEFAULT_VAD_THRESHOLD_DBFS,
        DEFAULT_VAD_MIN_SPEECH_MS,
        DEFAULT_VAD_HANG_MS,
    );
    let speech_duration_ms: u64 = speech_segments
        .iter()
        .map(|s| u64::from(s.end_ms.saturating_sub(s.start_ms)))
        .sum();
    let has_speech = !speech_segments.is_empty();
    let target_tone_db = verify_tone_hz.map(|hz| goertzel_power_db(&mono.samples, mono.sample_rate, hz));

    AudioVerificationReport {
        duration_ms: buf.duration_ms(),
        sample_rate: buf.sample_rate,
        channels: buf.channels,
        rms_dbfs,
        peak_dbfs,
        clipping_ratio,
        speech_duration_ms,
        speech_segments,
        has_speech,
        target_tone_hz: verify_tone_hz,
        target_tone_db,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pma1_header_encode_decode_matches_wire_layout() {
        let hdr = Pma1Header {
            sample_rate: 16_000,
            channels: 1,
            bits_per_sample: 16,
        };
        let encoded = hdr.encode();
        assert_eq!(&encoded[0..4], b"PMA1");
        assert_eq!(&encoded[4..8], &16_000u32.to_be_bytes());
        assert_eq!(&encoded[8..10], &1u16.to_be_bytes());
        assert_eq!(&encoded[10..12], &16u16.to_be_bytes());
        assert_eq!(&encoded[12..16], &0u32.to_be_bytes());

        let decoded = Pma1Header::decode(&encoded).expect("valid PMA1 header");
        assert_eq!(decoded, hdr);

        let mut bad = encoded;
        bad[0] = b'X';
        assert!(Pma1Header::decode(&bad).is_err());
    }

    #[tokio::test]
    async fn pma1_header_async_roundtrip() {
        let hdr = Pma1Header::new(48_000, 2);
        let mut wire = Vec::new();
        hdr.write_async(&mut wire).await.expect("write_async");
        assert_eq!(wire.len(), PMA1_HEADER_LEN);

        let mut cursor = std::io::Cursor::new(wire);
        let decoded = Pma1Header::read_async(&mut cursor)
            .await
            .expect("read_async");
        assert_eq!(decoded, hdr);
    }

    #[test]
    fn wav_roundtrip_and_extra_chunks_skipped() {
        let tone = generate_sine_tone(440.0, 250, 16_000, 0.5);
        assert_eq!(tone.duration_ms(), 250);
        let wav = encode_wav(&tone);
        let decoded = decode_wav(&wav).expect("decode canonical wav");
        assert_eq!(decoded, tone);

        // Inject a JUNK chunk and an odd-length LIST chunk before `data`.
        let mut with_extra = Vec::new();
        with_extra.extend_from_slice(&wav[0..36]); // RIFF + WAVE + fmt chunk (12 + 24)
        with_extra.extend_from_slice(b"JUNK");
        with_extra.extend_from_slice(&4u32.to_le_bytes());
        with_extra.extend_from_slice(&[1, 2, 3, 4]);
        with_extra.extend_from_slice(b"LIST");
        with_extra.extend_from_slice(&3u32.to_le_bytes());
        with_extra.extend_from_slice(b"abc");
        with_extra.push(0); // word-alignment pad byte
        with_extra.extend_from_slice(&wav[36..]); // data chunk

        let decoded_extra = decode_wav(&with_extra).expect("decode wav with JUNK/LIST");
        assert_eq!(decoded_extra, tone);
    }

    #[test]
    fn pcm_le_bytes_roundtrip() {
        let samples = vec![i16::MIN, -1234, 0, 1234, i16::MAX];
        let raw = pcm_i16_to_le_bytes(&samples);
        assert_eq!(raw.len(), samples.len() * 2);
        assert_eq!(le_bytes_to_pcm_i16(&raw), samples);
    }

    #[test]
    fn resample_mono_downsamples_cleanly() {
        let tone_48k = generate_sine_tone(440.0, 500, 48_000, 0.7);
        let resampled = resample_mono(&tone_48k, 16_000);
        assert_eq!(resampled.sample_rate, 16_000);
        assert_eq!(resampled.channels, 1);
        assert_eq!(resampled.duration_ms(), 500);

        let p440 = goertzel_power_db(&resampled.samples, 16_000, 440.0);
        let p1000 = goertzel_power_db(&resampled.samples, 16_000, 1000.0);
        assert!(
            p440 > p1000 + 30.0,
            "440Hz tone should survive 48k->16k resample: p440={p440}, p1000={p1000}"
        );
    }

    #[test]
    fn goertzel_440hz_dominates_1000hz() {
        let tone = generate_sine_tone(440.0, 500, 16_000, 0.8);
        let p440 = goertzel_power_db(&tone.samples, 16_000, 440.0);
        let p1000 = goertzel_power_db(&tone.samples, 16_000, 1000.0);
        assert!(
            p440 > -10.0,
            "expected strong 440Hz Goertzel power, got {p440}"
        );
        assert!(
            p440 > p1000 + 40.0,
            "expected 440Hz >> 1000Hz: p440={p440}, p1000={p1000}"
        );
    }

    #[test]
    fn white_noise_mixer_is_deterministic_and_tracks_snr() {
        let clean = generate_sine_tone(440.0, 500, 16_000, 0.5);
        let noisy_a = mix_white_noise_snr_db(&clean, 20.0, 42);
        let noisy_b = mix_white_noise_snr_db(&clean, 20.0, 42);
        assert_eq!(noisy_a, noisy_b, "noise injection must be deterministic");

        let noisy_low_snr = mix_white_noise_snr_db(&clean, 0.0, 42);
        let err_20: f64 = clean
            .samples
            .iter()
            .zip(&noisy_a.samples)
            .map(|(&a, &b)| (f64::from(a) - f64::from(b)).powi(2))
            .sum();
        let err_0: f64 = clean
            .samples
            .iter()
            .zip(&noisy_low_snr.samples)
            .map(|(&a, &b)| (f64::from(a) - f64::from(b)).powi(2))
            .sum();
        assert!(
            err_0 > err_20 * 50.0,
            "0 dB SNR must inject much more noise than 20 dB SNR"
        );
    }

    #[test]
    fn vad_detects_padded_speech_segments_and_report() {
        let burst = generate_sine_tone(300.0, 400, 16_000, 0.5);
        let padded = pad_silence(&burst, 300, 300);
        assert_eq!(padded.duration_ms(), 1000);

        let report = analyze_audio(&padded, Some(300.0));
        assert!(report.has_speech);
        assert_eq!(report.speech_segments.len(), 1);
        let seg = &report.speech_segments[0];
        assert!(
            (280..=320).contains(&seg.start_ms),
            "expected speech start near 300ms, got {}",
            seg.start_ms
        );
        assert!(
            (680..=720).contains(&seg.end_ms),
            "expected speech end near 700ms, got {}",
            seg.end_ms
        );
        assert_eq!(report.clipping_ratio, 0.0);
        assert!(report.target_tone_db.unwrap_or(SILENCE_FLOOR_DBFS) > -15.0);
    }

    #[test]
    fn clipping_ratio_detects_saturated_samples() {
        let samples = vec![i16::MAX, i16::MIN, 0, 1000];
        let ratio = compute_clipping_ratio(&samples);
        assert!((ratio - 0.5).abs() < 1e-6);
    }

    #[test]
    fn to_mono_averages_stereo_and_rms_peak_match_full_scale_sine() {
        let stereo = Pcm16Buffer {
            sample_rate: 16_000,
            channels: 2,
            samples: vec![1000, 3000, -2000, 2000],
        };
        let mono = to_mono(&stereo);
        assert_eq!(mono.channels, 1);
        assert_eq!(mono.samples, vec![2000, 0]);

        let sine = generate_sine_tone(440.0, 200, 16_000, 1.0);
        let rms = compute_rms_dbfs(&sine.samples);
        let peak = compute_peak_dbfs(&sine.samples);
        assert!((rms - (-3.01)).abs() < 0.2, "unexpected full-scale sine RMS: {rms}");
        assert!(peak > -0.1, "unexpected full-scale sine peak: {peak}");
        assert_eq!(compute_rms_dbfs(&[0, 0, 0]), SILENCE_FLOOR_DBFS);
        assert_eq!(compute_peak_dbfs(&[]), SILENCE_FLOOR_DBFS);
    }

    #[test]
    fn decode_wav_supports_streaming_sentinel_size_and_rejects_bad_headers() {
        let tone = generate_sine_tone(440.0, 100, 16_000, 0.5);
        let mut wav = encode_wav(&tone);
        // Simulate `espeak-ng --stdout` placeholder length in data chunk header (bytes 40..44).
        wav[40..44].copy_from_slice(&0x7FFF_F000u32.to_le_bytes());
        let decoded = decode_wav(&wav).expect("streaming sentinel WAV decodes");
        assert_eq!(decoded, tone);

        assert!(decode_wav(b"NOT_A_WAV_FILE").is_err());
    }
}
