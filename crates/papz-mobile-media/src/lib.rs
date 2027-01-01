//! `papz-mobile-media` — `lemmein` `LMI1` live browser watch & human takeover server,
//! secret-redacted `.lmirec` (`LMIREC01`/`LMIREC02`) audit recordings, `PMV1` H.264 video
//! demuxing & bounded GOP ring buffer, pure-Rust ISO-BMFF `.mp4` muxing, and compressed
//! `.papztrace` failure replay bundles.

#![forbid(unsafe_code)]

use thiserror::Error;

/// Unified error type for `PMV1` video demuxing, `.mp4` muxing, and `.papztrace` bundles.
#[derive(Debug, Error)]
pub enum MediaError {
    #[error("media I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid PMV1 wire protocol frame: {0}")]
    InvalidProtocol(String),
    #[error("MP4 muxing error: {0}")]
    Mux(String),
    #[error("papztrace bundle error: {0}")]
    Trace(String),
}

pub mod mp4_mux;
pub mod recorder;
pub mod trace;
pub mod video;
pub mod watch;

pub use mp4_mux::{mux_h264_mp4, mux_h264_mp4_to_file, split_annex_b_nals};
pub use recorder::{inspect_lmirec, MobileRecorder, ReplaySummary};
pub use trace::{
    read_papztrace_entry, read_papztrace_manifest, write_papztrace, PapzTraceBundle,
    PapzTraceManifest, PAPZTRACE_VERSION,
};
pub use video::{
    GopRingBuffer, GopSnapshot, Pmv1Packet, PMV1_CODEC_H264, PMV1_CODEC_H265,
    PMV1_FLAG_CODEC_CONFIG, PMV1_FLAG_DELTA, PMV1_FLAG_KEYFRAME, PMV1_FLAG_STREAM_INFO,
    PMV1_HEADER_LEN, PMV1_MAGIC, PMV1_MAX_PAYLOAD_BYTES,
};
pub use watch::{
    encode_lmi1_webp_frame, run_watch_server, run_watch_server_with_config, start_watch_server,
    WatchError, WatchHandle, WatchOptions, WatchServerConfig, WatchVideoMode,
};
