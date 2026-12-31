//! Secret-redacted `.lmirec` (`LMIREC01`) mobile session recorder & replay inspector
//! built directly on `lemmein-record` + `lemmein-proto`.

use bytes::Bytes;
use lemmein_proto::{Frame, TileCodec};
use lemmein_record::{RecordError, SessionPlayer, SessionRecorder};
use serde::Serialize;
use std::path::Path;

/// Records mobile WebP frames, touch taps, key presses, and redacted action notes into `.lmirec`.
pub struct MobileRecorder {
    inner: SessionRecorder,
}

impl MobileRecorder {
    pub fn create(path: &Path) -> Result<Self, RecordError> {
        let mut inner = SessionRecorder::create(path)?;
        inner.record_frame(&Frame::Hello {
            version: 1,
            capabilities: 0x0001,
        })?;
        Ok(Self { inner })
    }

    pub fn record_webp_frame(
        &mut self,
        width: u32,
        height: u32,
        webp_bytes: Vec<u8>,
    ) -> Result<(), RecordError> {
        self.inner.record_frame(&Frame::DisplayTile {
            x: 0,
            y: 0,
            width: width.min(u32::from(u16::MAX)) as u16,
            height: height.min(u32::from(u16::MAX)) as u16,
            codec: TileCodec::WebP,
            data: Bytes::from(webp_bytes),
        })
    }

    pub fn record_tap(&mut self, x: i32, y: i32) -> Result<(), RecordError> {
        self.inner.record_frame(&Frame::PointerEvent {
            x: x.clamp(0, i32::from(u16::MAX)) as u16,
            y: y.clamp(0, i32::from(u16::MAX)) as u16,
            buttons: 1,
        })
    }

    pub fn record_key(&mut self, keycode: u32) -> Result<(), RecordError> {
        self.inner.record_frame(&Frame::KeyEvent {
            keysym: keycode,
            down: true,
        })
    }

    /// Appends a note/action entry; `lemmein-record` automatically redacts embedded secrets.
    pub fn record_note(&mut self, note: &str) -> Result<(), RecordError> {
        self.inner
            .record_frame(&Frame::TermData(Bytes::from(note.as_bytes().to_vec())))
    }

    pub fn flush(&mut self) -> Result<(), RecordError> {
        self.inner.flush()
    }

    #[must_use]
    pub const fn frames_written(&self) -> u64 {
        self.inner.frames_written()
    }
}

/// Summary extracted by inspecting a `.lmirec` file via `lemmein-record::SessionPlayer`.
#[derive(Debug, Clone, Serialize)]
pub struct ReplaySummary {
    pub total_frames: u64,
    pub display_frames: u64,
    pub pointer_events: u64,
    pub key_events: u64,
    pub notes: u64,
    pub duration_ms: u64,
}

pub fn inspect_lmirec(path: &Path) -> Result<ReplaySummary, RecordError> {
    let mut player = SessionPlayer::open(path)?;
    let mut summary = ReplaySummary {
        total_frames: 0,
        display_frames: 0,
        pointer_events: 0,
        key_events: 0,
        notes: 0,
        duration_ms: 0,
    };
    while let Some((ts_us, frame)) = player.next_frame()? {
        summary.total_frames += 1;
        summary.duration_ms = ts_us / 1000;
        match frame {
            Frame::DisplayTile { .. } | Frame::TileBatch(_) | Frame::VideoChunk { .. } => {
                summary.display_frames += 1;
            }
            Frame::PointerEvent { .. } => summary.pointer_events += 1,
            Frame::KeyEvent { .. } => summary.key_events += 1,
            Frame::TermData(_) => summary.notes += 1,
            _ => {}
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_recorder_roundtrips_frames_and_inspects_summary() {
        let path = std::env::temp_dir().join(format!(
            "papz_mobile_rec_{}.lmirec",
            std::process::id()
        ));
        {
            let mut rec = MobileRecorder::create(&path).expect("create");
            rec.record_webp_frame(360, 720, vec![0x52, 0x49, 0x46, 0x46])
                .expect("frame");
            rec.record_tap(180, 360).expect("tap");
            rec.record_key(4).expect("key");
            rec.record_note("step=1 Authorization: Bearer supersecret1234567890")
                .expect("note");
            rec.flush().expect("flush");
            assert_eq!(rec.frames_written(), 5);
        }

        let summary = inspect_lmirec(&path).expect("inspect");
        assert_eq!(summary.total_frames, 5);
        assert_eq!(summary.display_frames, 1);
        assert_eq!(summary.pointer_events, 1);
        assert_eq!(summary.key_events, 1);
        assert_eq!(summary.notes, 1);
        let _ = std::fs::remove_file(&path);
    }
}
