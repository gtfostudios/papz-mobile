//! `papz-mobile-media` — `lemmein` `LMI1` live browser watch & human takeover server,
//! and secret-redacted `.lmirec` (`LMIREC01`) audit recordings.

#![forbid(unsafe_code)]

pub mod recorder;
pub mod watch;

pub use recorder::{inspect_lmirec, MobileRecorder, ReplaySummary};
pub use watch::{encode_lmi1_webp_frame, run_watch_server, WatchError, WatchOptions};
