//! Standalone pure-Rust `#![forbid(unsafe_code)]` `LMI1` binary framing and secret-redacted
//! `.lmirec` (`LMIREC01`) session recorder & player.

use bytes::{BufMut, Bytes, BytesMut};
use papz_mobile_core::redact_secrets;
use serde::Serialize;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::time::Instant;
use thiserror::Error;

const LMI1_MAGIC: &[u8; 4] = b"LMI1";
const LMIREC_MAGIC_V1: &[u8; 8] = b"LMIREC01";
const LMIREC_MAGIC_V2_LZ4: &[u8; 8] = b"LMIREC02";

const TAG_HELLO: u8 = 0x01;
const TAG_DISPLAY_TILE: u8 = 0x02;
const TAG_POINTER_EVENT: u8 = 0x03;
const TAG_KEY_EVENT: u8 = 0x04;
const TAG_TERM_DATA: u8 = 0x05;

#[derive(Debug, Error)]
pub enum RecordError {
    #[error("recording I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid recording header or frame: {0}")]
    Format(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TileCodec {
    Raw = 0,
    Png = 1,
    WebP = 2,
}

impl TileCodec {
    fn from_u8(b: u8) -> Result<Self, RecordError> {
        match b {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Png),
            2 => Ok(Self::WebP),
            _ => Err(RecordError::Format(format!("unknown tile codec {b}"))),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Frame {
    Hello {
        version: u16,
        capabilities: u32,
    },
    DisplayTile {
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        codec: TileCodec,
        data: Bytes,
    },
    PointerEvent {
        x: u16,
        y: u16,
        buttons: u8,
    },
    KeyEvent {
        keysym: u32,
        down: bool,
    },
    TermData(Bytes),
}

/// Stateless `LMI1` binary frame encoder (`MAGIC(4) | TAG(1) | LEN(4) | PAYLOAD`).
#[derive(Debug, Default)]
pub struct SessionEncoder {
    _compress: bool,
}

impl SessionEncoder {
    pub fn new(compress: bool) -> Result<Self, RecordError> {
        Ok(Self {
            _compress: compress,
        })
    }

    pub fn encode(&mut self, frame: &Frame) -> Result<Bytes, RecordError> {
        let mut payload = BytesMut::new();
        let tag = match frame {
            Frame::Hello {
                version,
                capabilities,
            } => {
                payload.put_u16(*version);
                payload.put_u32(*capabilities);
                TAG_HELLO
            }
            Frame::DisplayTile {
                x,
                y,
                width,
                height,
                codec,
                data,
            } => {
                payload.put_u16(*x);
                payload.put_u16(*y);
                payload.put_u16(*width);
                payload.put_u16(*height);
                payload.put_u8(*codec as u8);
                payload.extend_from_slice(data);
                TAG_DISPLAY_TILE
            }
            Frame::PointerEvent { x, y, buttons } => {
                payload.put_u16(*x);
                payload.put_u16(*y);
                payload.put_u8(*buttons);
                TAG_POINTER_EVENT
            }
            Frame::KeyEvent { keysym, down } => {
                payload.put_u32(*keysym);
                payload.put_u8(u8::from(*down));
                TAG_KEY_EVENT
            }
            Frame::TermData(bytes) => {
                // Scrub embedded secrets from audit notes before persisting.
                let text = String::from_utf8_lossy(bytes);
                let scrubbed = redact_secrets(&text);
                payload.extend_from_slice(scrubbed.as_bytes());
                TAG_TERM_DATA
            }
        };

        let mut out = BytesMut::with_capacity(9 + payload.len());
        out.extend_from_slice(LMI1_MAGIC);
        out.put_u8(tag);
        out.put_u32(payload.len() as u32);
        out.extend_from_slice(&payload);
        Ok(out.freeze())
    }
}

fn decode_frame(raw: &[u8]) -> Result<Frame, RecordError> {
    if raw.len() < 9 || &raw[..4] != LMI1_MAGIC {
        return Err(RecordError::Format("invalid LMI1 frame magic".to_string()));
    }
    let tag = raw[4];
    let len = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]) as usize;
    let payload = raw
        .get(9..9 + len)
        .ok_or_else(|| RecordError::Format("truncated LMI1 frame payload".to_string()))?;

    match tag {
        TAG_HELLO => {
            if payload.len() < 6 {
                return Err(RecordError::Format("truncated Hello frame".to_string()));
            }
            Ok(Frame::Hello {
                version: u16::from_be_bytes([payload[0], payload[1]]),
                capabilities: u32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]),
            })
        }
        TAG_DISPLAY_TILE => {
            if payload.len() < 9 {
                return Err(RecordError::Format("truncated DisplayTile frame".to_string()));
            }
            Ok(Frame::DisplayTile {
                x: u16::from_be_bytes([payload[0], payload[1]]),
                y: u16::from_be_bytes([payload[2], payload[3]]),
                width: u16::from_be_bytes([payload[4], payload[5]]),
                height: u16::from_be_bytes([payload[6], payload[7]]),
                codec: TileCodec::from_u8(payload[8])?,
                data: Bytes::copy_from_slice(&payload[9..]),
            })
        }
        TAG_POINTER_EVENT => {
            if payload.len() < 5 {
                return Err(RecordError::Format("truncated PointerEvent frame".to_string()));
            }
            Ok(Frame::PointerEvent {
                x: u16::from_be_bytes([payload[0], payload[1]]),
                y: u16::from_be_bytes([payload[2], payload[3]]),
                buttons: payload[4],
            })
        }
        TAG_KEY_EVENT => {
            if payload.len() < 5 {
                return Err(RecordError::Format("truncated KeyEvent frame".to_string()));
            }
            Ok(Frame::KeyEvent {
                keysym: u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]),
                down: payload[4] != 0,
            })
        }
        TAG_TERM_DATA => Ok(Frame::TermData(Bytes::copy_from_slice(payload))),
        _ => Err(RecordError::Format(format!("unknown LMI1 tag {tag}"))),
    }
}

/// Records mobile WebP frames, touch taps, key presses, and redacted action notes into `.lmirec`.
pub struct MobileRecorder {
    writer: BufWriter<File>,
    encoder: SessionEncoder,
    started: Instant,
    frames_written: u64,
}

impl MobileRecorder {
    pub fn create(path: &Path) -> Result<Self, RecordError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut writer = BufWriter::new(File::create(path)?);
        writer.write_all(LMIREC_MAGIC_V2_LZ4)?;
        let mut rec = Self {
            writer,
            encoder: SessionEncoder::new(false)?,
            started: Instant::now(),
            frames_written: 0,
        };
        rec.record_frame(&Frame::Hello {
            version: 1,
            capabilities: 0x0001,
        })?;
        Ok(rec)
    }

    fn record_frame(&mut self, frame: &Frame) -> Result<(), RecordError> {
        let encoded = self.encoder.encode(frame)?;
        // Compress frame payload with bomb-capped pure-Rust `sqwsh::lz4`.
        let compressed = sqwsh::lz4::compress_block(&encoded);
        let ts_us = self.started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
        self.writer.write_all(&ts_us.to_be_bytes())?;
        self.writer
            .write_all(&(compressed.len() as u32).to_be_bytes())?;
        self.writer.write_all(&compressed)?;
        self.frames_written += 1;
        Ok(())
    }

    pub fn record_webp_frame(
        &mut self,
        width: u32,
        height: u32,
        webp_bytes: Vec<u8>,
    ) -> Result<(), RecordError> {
        self.record_frame(&Frame::DisplayTile {
            x: 0,
            y: 0,
            width: width.min(u32::from(u16::MAX)) as u16,
            height: height.min(u32::from(u16::MAX)) as u16,
            codec: TileCodec::WebP,
            data: Bytes::from(webp_bytes),
        })
    }

    pub fn record_tap(&mut self, x: i32, y: i32) -> Result<(), RecordError> {
        self.record_frame(&Frame::PointerEvent {
            x: x.clamp(0, i32::from(u16::MAX)) as u16,
            y: y.clamp(0, i32::from(u16::MAX)) as u16,
            buttons: 1,
        })
    }

    pub fn record_key(&mut self, keycode: u32) -> Result<(), RecordError> {
        self.record_frame(&Frame::KeyEvent {
            keysym: keycode,
            down: true,
        })
    }

    /// Appends a note/action entry; embedded secrets are automatically redacted.
    pub fn record_note(&mut self, note: &str) -> Result<(), RecordError> {
        self.record_frame(&Frame::TermData(Bytes::from(note.as_bytes().to_vec())))
    }

    pub fn flush(&mut self) -> Result<(), RecordError> {
        self.writer.flush()?;
        Ok(())
    }

    #[must_use]
    pub const fn frames_written(&self) -> u64 {
        self.frames_written
    }
}

/// Summary extracted by inspecting a `.lmirec` file.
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
    let mut reader = BufReader::new(File::open(path)?);
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic)?;
    let lz4_compressed = if &magic == LMIREC_MAGIC_V2_LZ4 {
        true
    } else if &magic == LMIREC_MAGIC_V1 {
        false
    } else {
        return Err(RecordError::Format("invalid .lmirec file header".to_string()));
    };

    let mut summary = ReplaySummary {
        total_frames: 0,
        display_frames: 0,
        pointer_events: 0,
        key_events: 0,
        notes: 0,
        duration_ms: 0,
    };

    let mut header = [0u8; 12];
    loop {
        match reader.read_exact(&mut header) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(RecordError::Io(e)),
        }
        let ts_us = u64::from_be_bytes([
            header[0], header[1], header[2], header[3], header[4], header[5], header[6], header[7],
        ]);
        let len = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
        if len > 64 * 1024 * 1024 {
            return Err(RecordError::Format(format!("oversized frame ({len} bytes)")));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        let raw_frame = if lz4_compressed {
            sqwsh::lz4::decompress_block(&buf, 64 * 1024 * 1024)
                .map_err(|e| RecordError::Format(format!("sqwsh lz4 decompress: {e}")))?
        } else {
            buf
        };
        let frame = decode_frame(&raw_frame)?;
        summary.total_frames += 1;
        summary.duration_ms = ts_us / 1000;
        match frame {
            Frame::DisplayTile { .. } => summary.display_frames += 1,
            Frame::PointerEvent { .. } => summary.pointer_events += 1,
            Frame::KeyEvent { .. } => summary.key_events += 1,
            Frame::TermData(_) => summary.notes += 1,
            Frame::Hello { .. } => {}
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_recorder_roundtrips_frames_and_redacts_secrets() {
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

        let raw = std::fs::read(&path).expect("read");
        assert!(
            !String::from_utf8_lossy(&raw).contains("supersecret1234567890"),
            "bearer secret must be redacted on disk"
        );

        let summary = inspect_lmirec(&path).expect("inspect");
        assert_eq!(summary.total_frames, 5);
        assert_eq!(summary.display_frames, 1);
        assert_eq!(summary.pointer_events, 1);
        assert_eq!(summary.key_events, 1);
        assert_eq!(summary.notes, 1);
        let _ = std::fs::remove_file(&path);
    }
}
