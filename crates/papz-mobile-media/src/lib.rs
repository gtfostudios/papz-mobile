//! `papz-mobile-media` — `lemmein` `LMI1` live browser watch & human takeover server,
//! secret-redacted `.lmirec` (`LMIREC01`/`LMIREC02`) audit recordings, `PMV1` H.264 video
//! demuxing & bounded GOP ring buffer, pure-Rust ISO-BMFF `.mp4` muxing, compressed
//! `.papztrace` failure replay bundles, `PMA1` PCM16 audio DSP/WAV/verification,
//! pluggable TTS/STT subprocess voice providers, and GPX/KML route interpolation.

#![forbid(unsafe_code)]

use thiserror::Error;

/// Unified error type for video/audio wire protocols, muxing, DSP, voice providers, and routes.
#[derive(Debug, Error)]
pub enum MediaError {
    #[error("media I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid wire protocol frame: {0}")]
    InvalidProtocol(String),
    #[error("MP4 muxing error: {0}")]
    Mux(String),
    #[error("papztrace bundle error: {0}")]
    Trace(String),
    #[error("audio DSP/WAV error: {0}")]
    Audio(String),
    #[error("voice provider error: {0}")]
    Voice(String),
    #[error("route parse error: {0}")]
    Route(String),
}

pub mod audio_dsp;
pub mod gpx;
pub mod mp4_mux;
pub mod recorder;
pub mod trace;
pub mod video;
pub mod voice;
pub mod watch;

pub use audio_dsp::{
    analyze_audio, compute_clipping_ratio, compute_peak_dbfs, compute_rms_dbfs, decode_wav,
    detect_speech_segments, encode_wav, generate_sine_tone, goertzel_power_db, le_bytes_to_pcm_i16,
    mix_white_noise_snr_db, pad_silence, pcm_i16_to_le_bytes, resample_mono, to_mono,
    AudioVerificationReport, Pcm16Buffer, Pma1Header, SpeechSegment, PMA1_HEADER_LEN, PMA1_MAGIC,
    SILENCE_FLOOR_DBFS,
};
pub use gpx::{
    haversine_meters, initial_bearing_deg, interpolate_route, parse_gpx, parse_kml,
    parse_route_file, GeoFix, GeoWaypoint,
};
pub use mp4_mux::{
    mux_av_mp4, mux_h264_mp4, mux_h264_mp4_to_file, mux_video_mp4, mux_video_mp4_to_file,
    split_annex_b_nals, AudioTrackInput,
};
pub use recorder::{inspect_lmirec, MobileRecorder, ReplaySummary};
pub use trace::{
    read_papztrace_entry, read_papztrace_manifest, write_papztrace, PapzTraceBundle,
    PapzTraceManifest, PAPZTRACE_VERSION,
};
pub use video::{
    GopRingBuffer, GopSnapshot, Pma2Packet, Pmv1Packet, PMA2_CODEC_AAC, PMA2_CODEC_OPUS,
    PMA2_FLAG_CONFIG, PMA2_FLAG_FRAME, PMA2_HEADER_LEN, PMA2_MAGIC, PMV1_CODEC_AV1,
    PMV1_CODEC_H264, PMV1_CODEC_H265, PMV1_CODEC_VVC, PMV1_FLAG_CODEC_CONFIG, PMV1_FLAG_DELTA,
    PMV1_FLAG_KEYFRAME, PMV1_FLAG_STREAM_INFO, PMV1_HEADER_LEN, PMV1_MAGIC,
    PMV1_MAX_PAYLOAD_BYTES,
};
pub use voice::{
    discover_voice_providers, synthesize_speech, transcribe_audio, SttProvider,
    SubprocessSttProvider, SubprocessTtsProvider, TtsProvider, VoiceProviderInfo, VoiceSynthResult,
    VoiceTranscript,
};
pub use watch::{
    encode_lmi1_webp_frame, map_normalized_to_logical, run_watch_server,
    run_watch_server_with_config, serve_watch_backend, serve_watch_driver, start_watch_backend,
    start_watch_driver, start_watch_server, AndroidWatchBackend, ClearingHouseStatusProvider,
    DeviceDriverWatchBackend, DisplayChangeCallback, DisplayFrameProvider, TakeoverState,
    WatchBackend, WatchCaptureOutcome, WatchDisplayFrame, WatchError, WatchHandle, WatchOptions,
    WatchServerConfig, WatchVideoMode,
};
