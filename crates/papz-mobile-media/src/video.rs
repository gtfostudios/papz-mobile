//! `PMV1` H.264/H.265 wire protocol demuxer and bounded GOP-aligned ring buffer.
//!
//! Wire contract (shared byte-for-byte with on-device helper `dex-vdisplay-video`):
//! - 20-byte big-endian header:
//!   - `0..4`: ASCII `"PMV1"`
//!   - `4`: `flags: u8` (`0x01` = `CODEC_CONFIG`, `0x02` = `KEYFRAME`, `0x04` = `STREAM_INFO`, `0x00` = delta)
//!   - `5`: `codec: u8` (`1` = H.264 Annex-B, `2` = H.265 Annex-B)
//!   - `6..8`: `reserved: u16` (BE)
//!   - `8..16`: `pts_us: u64` (BE)
//!   - `16..20`: `payload_len: u32` (BE, capped at `PMV1_MAX_PAYLOAD_BYTES`)
//! - `20..(20 + payload_len)`: payload bytes

use crate::MediaError;
use bytes::{BufMut, Bytes, BytesMut};
use std::collections::VecDeque;
use tokio::io::{AsyncRead, AsyncReadExt};

/// 4-byte ASCII magic prefix for `PMV1` video packets.
pub const PMV1_MAGIC: [u8; 4] = *b"PMV1";
/// Fixed size in bytes of a `PMV1` packet header.
pub const PMV1_HEADER_LEN: usize = 20;
/// Hard sanity cap on a single packet payload (16 MiB) to guard against malformed streams.
pub const PMV1_MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Delta (non-keyframe) video frame flag.
pub const PMV1_FLAG_DELTA: u8 = 0x00;
/// Codec configuration payload (SPS+PPS Annex-B for H.264, VPS+SPS+PPS for H.265).
pub const PMV1_FLAG_CODEC_CONFIG: u8 = 0x01;
/// IDR keyframe flag.
pub const PMV1_FLAG_KEYFRAME: u8 = 0x02;
/// Stream metadata packet containing 4-byte `[width: u16 BE, height: u16 BE]`.
pub const PMV1_FLAG_STREAM_INFO: u8 = 0x04;

/// H.264 Annex-B codec identifier.
pub const PMV1_CODEC_H264: u8 = 1;
/// H.265 / HEVC Annex-B codec identifier.
pub const PMV1_CODEC_H265: u8 = 2;
/// AV1 OBU codec identifier.
pub const PMV1_CODEC_AV1: u8 = 3;
/// VVC / H.266 codec identifier (reserved for Android 18+ hardware encoders).
pub const PMV1_CODEC_VVC: u8 = 4;

/// 4-byte ASCII magic prefix for `PMA2` compressed audio packets (Opus / AAC).
pub const PMA2_MAGIC: [u8; 4] = *b"PMA2";
/// Fixed size in bytes of a `PMA2` packet header.
pub const PMA2_HEADER_LEN: usize = 20;
/// `PMA2` regular audio access unit flag.
pub const PMA2_FLAG_FRAME: u8 = 0x00;
/// `PMA2` codec configuration flag (`OpusHead` or AAC AudioSpecificConfig).
pub const PMA2_FLAG_CONFIG: u8 = 0x01;
/// `PMA2` Opus codec identifier.
pub const PMA2_CODEC_OPUS: u8 = 1;
/// `PMA2` AAC-LC codec identifier.
pub const PMA2_CODEC_AAC: u8 = 2;

/// Single decoded `PMA2` compressed audio packet (Opus or AAC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pma2Packet {
    pub flags: u8,
    pub codec: u8,
    pub channels: u8,
    pub pts_us: u64,
    pub payload: Bytes,
}

impl Pma2Packet {
    #[must_use]
    pub fn new(flags: u8, codec: u8, channels: u8, pts_us: u64, payload: impl Into<Bytes>) -> Self {
        Self {
            flags,
            codec,
            channels,
            pts_us,
            payload: payload.into(),
        }
    }

    #[must_use]
    pub const fn is_config(&self) -> bool {
        (self.flags & PMA2_FLAG_CONFIG) != 0
    }

    #[must_use]
    pub fn encode_bytes(&self) -> Bytes {
        let len = u32::try_from(self.payload.len()).unwrap_or(u32::MAX);
        let mut out = BytesMut::with_capacity(PMA2_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&PMA2_MAGIC);
        out.put_u8(self.flags);
        out.put_u8(self.codec);
        out.put_u8(self.channels);
        out.put_u8(0);
        out.put_u64(self.pts_us);
        out.put_u32(len);
        out.extend_from_slice(&self.payload);
        out.freeze()
    }

    pub fn decode_bytes(raw: &[u8]) -> Result<Self, MediaError> {
        if raw.len() < PMA2_HEADER_LEN {
            return Err(MediaError::InvalidProtocol(format!(
                "truncated PMA2 header ({} < {PMA2_HEADER_LEN} bytes)",
                raw.len()
            )));
        }
        if raw[0..4] != PMA2_MAGIC {
            return Err(MediaError::InvalidProtocol(format!(
                "bad PMA2 magic {:02x?}",
                &raw[0..4]
            )));
        }
        let flags = raw[4];
        let codec = raw[5];
        let channels = raw[6];
        let pts_us = u64::from_be_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        let payload_len = u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]) as usize;
        if payload_len > PMV1_MAX_PAYLOAD_BYTES || PMA2_HEADER_LEN + payload_len > raw.len() {
            return Err(MediaError::InvalidProtocol(format!(
                "invalid PMA2 payload_len {payload_len}"
            )));
        }
        Ok(Self {
            flags,
            codec,
            channels,
            pts_us,
            payload: Bytes::copy_from_slice(&raw[PMA2_HEADER_LEN..PMA2_HEADER_LEN + payload_len]),
        })
    }

    pub async fn read_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self, MediaError> {
        let mut hdr = [0u8; PMA2_HEADER_LEN];
        reader.read_exact(&mut hdr).await?;
        if hdr[0..4] != PMA2_MAGIC {
            return Err(MediaError::InvalidProtocol(format!(
                "bad PMA2 magic {:02x?}",
                &hdr[0..4]
            )));
        }
        let flags = hdr[4];
        let codec = hdr[5];
        let channels = hdr[6];
        let pts_us = u64::from_be_bytes([
            hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
        ]);
        let payload_len = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as usize;
        if payload_len > PMV1_MAX_PAYLOAD_BYTES {
            return Err(MediaError::InvalidProtocol(format!(
                "PMA2 payload_len {payload_len} exceeds cap"
            )));
        }
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            reader.read_exact(&mut payload).await?;
        }
        Ok(Self {
            flags,
            codec,
            channels,
            pts_us,
            payload: Bytes::from(payload),
        })
    }
}

/// Default maximum buffered duration in seconds for [`GopRingBuffer`].
pub const DEFAULT_GOP_MAX_DURATION_SECS: u64 = 20;
/// Default maximum buffered byte budget (16 MiB) for [`GopRingBuffer`].
pub const DEFAULT_GOP_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Single decoded `PMV1` wire packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pmv1Packet {
    pub flags: u8,
    pub codec: u8,
    pub reserved: u16,
    pub pts_us: u64,
    pub payload: Bytes,
}

impl Pmv1Packet {
    /// Constructs a new `PMV1` packet with `reserved = 0`.
    #[must_use]
    pub fn new(flags: u8, codec: u8, pts_us: u64, payload: impl Into<Bytes>) -> Self {
        Self {
            flags,
            codec,
            reserved: 0,
            pts_us,
            payload: payload.into(),
        }
    }

    /// Constructs a `STREAM_INFO` metadata packet carrying big-endian `[width, height]`.
    #[must_use]
    pub fn stream_info(codec: u8, width: u16, height: u16) -> Self {
        let mut buf = BytesMut::with_capacity(4);
        buf.put_u16(width);
        buf.put_u16(height);
        Self::new(PMV1_FLAG_STREAM_INFO, codec, 0, buf.freeze())
    }

    #[must_use]
    pub const fn is_codec_config(&self) -> bool {
        (self.flags & PMV1_FLAG_CODEC_CONFIG) != 0
    }

    #[must_use]
    pub const fn is_keyframe(&self) -> bool {
        (self.flags & PMV1_FLAG_KEYFRAME) != 0
    }

    #[must_use]
    pub const fn is_stream_info(&self) -> bool {
        (self.flags & PMV1_FLAG_STREAM_INFO) != 0
    }

    /// Parses `[width: u16 BE, height: u16 BE]` from a `STREAM_INFO` packet.
    #[must_use]
    pub fn parse_stream_info(&self) -> Option<(u16, u16)> {
        if !self.is_stream_info() || self.payload.len() < 4 {
            return None;
        }
        let width = u16::from_be_bytes([self.payload[0], self.payload[1]]);
        let height = u16::from_be_bytes([self.payload[2], self.payload[3]]);
        Some((width, height))
    }

    /// Serializes this packet to its exact 20-byte big-endian `PMV1` wire representation + payload.
    #[must_use]
    pub fn encode_bytes(&self) -> Bytes {
        let payload_len = u32::try_from(self.payload.len()).unwrap_or(u32::MAX);
        let mut out = BytesMut::with_capacity(PMV1_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&PMV1_MAGIC);
        out.put_u8(self.flags);
        out.put_u8(self.codec);
        out.put_u16(self.reserved);
        out.put_u64(self.pts_us);
        out.put_u32(payload_len);
        out.extend_from_slice(&self.payload);
        out.freeze()
    }

    /// Decodes a single `PMV1` packet from a complete in-memory byte slice.
    pub fn decode_bytes(raw: &[u8]) -> Result<Self, MediaError> {
        if raw.len() < PMV1_HEADER_LEN {
            return Err(MediaError::InvalidProtocol(format!(
                "truncated PMV1 header ({} < {PMV1_HEADER_LEN} bytes)",
                raw.len()
            )));
        }
        let (flags, codec, reserved, pts_us, payload_len) = parse_header(&raw[..PMV1_HEADER_LEN])?;
        let end = PMV1_HEADER_LEN + payload_len;
        if raw.len() < end {
            return Err(MediaError::InvalidProtocol(format!(
                "truncated PMV1 payload (need {payload_len} bytes, got {})",
                raw.len() - PMV1_HEADER_LEN
            )));
        }
        Ok(Self {
            flags,
            codec,
            reserved,
            pts_us,
            payload: Bytes::copy_from_slice(&raw[PMV1_HEADER_LEN..end]),
        })
    }

    /// Reads the next `PMV1` packet from an asynchronous stream.
    pub async fn read_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self, MediaError> {
        let mut hdr = [0u8; PMV1_HEADER_LEN];
        reader.read_exact(&mut hdr).await?;
        let (flags, codec, reserved, pts_us, payload_len) = parse_header(&hdr)?;

        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            reader.read_exact(&mut payload).await?;
        }

        Ok(Self {
            flags,
            codec,
            reserved,
            pts_us,
            payload: Bytes::from(payload),
        })
    }
}

fn parse_header(hdr: &[u8]) -> Result<(u8, u8, u16, u64, usize), MediaError> {
    if hdr[0..4] != PMV1_MAGIC {
        return Err(MediaError::InvalidProtocol(format!(
            "bad PMV1 magic {:02x?}",
            &hdr[0..4]
        )));
    }
    let flags = hdr[4];
    let codec = hdr[5];
    let reserved = u16::from_be_bytes([hdr[6], hdr[7]]);
    let pts_us = u64::from_be_bytes([
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
    ]);
    let payload_len = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as usize;
    if payload_len > PMV1_MAX_PAYLOAD_BYTES {
        return Err(MediaError::InvalidProtocol(format!(
            "PMV1 payload_len {payload_len} exceeds cap {PMV1_MAX_PAYLOAD_BYTES}"
        )));
    }
    Ok((flags, codec, reserved, pts_us, payload_len))
}

#[derive(Debug, Clone)]
struct Gop {
    frames: Vec<Pmv1Packet>,
    bytes: usize,
    start_pts_us: u64,
    end_pts_us: u64,
}

/// Clean, IDR-aligned snapshot exported from [`GopRingBuffer`] for `.mp4` muxing or replay.
#[derive(Debug, Clone)]
pub struct GopSnapshot {
    pub width: u16,
    pub height: u16,
    pub codec: u8,
    pub codec_config: Option<Bytes>,
    pub frames: Vec<Pmv1Packet>,
}

/// Bounded ring buffer of complete GOPs (each starting at an IDR keyframe) with automatic
/// oldest-GOP eviction by duration and memory ceiling.
#[derive(Debug, Clone)]
pub struct GopRingBuffer {
    max_duration_secs: u64,
    max_bytes: usize,
    width: u16,
    height: u16,
    codec: u8,
    codec_config: Option<Bytes>,
    gops: VecDeque<Gop>,
    total_bytes: usize,
}

impl Default for GopRingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_GOP_MAX_DURATION_SECS, DEFAULT_GOP_MAX_BYTES)
    }
}

impl GopRingBuffer {
    /// Creates a ring buffer bounded by `max_duration_secs` and `max_bytes`.
    #[must_use]
    pub fn new(max_duration_secs: u64, max_bytes: usize) -> Self {
        Self {
            max_duration_secs,
            max_bytes,
            width: 0,
            height: 0,
            codec: PMV1_CODEC_H264,
            codec_config: None,
            gops: VecDeque::new(),
            total_bytes: 0,
        }
    }

    /// Ingests a `PMV1` packet, updating stream info / codec config or appending to the active GOP.
    pub fn push(&mut self, packet: Pmv1Packet) {
        // 1. Metadata & codec configuration updates.
        if packet.is_stream_info() {
            if let Some((w, h)) = packet.parse_stream_info() {
                self.width = w;
                self.height = h;
                if packet.codec != 0 {
                    self.codec = packet.codec;
                }
            }
            return;
        }

        if packet.is_codec_config() {
            self.codec_config = Some(packet.payload.clone());
            if packet.codec != 0 {
                self.codec = packet.codec;
            }
            // Standalone SPS/PPS config packets are not appended as video frames.
            if !packet.is_keyframe() {
                return;
            }
        }

        if packet.codec != 0 {
            self.codec = packet.codec;
        }

        // 2. Append keyframe (new GOP) or delta frame (current GOP; drop leading orphans).
        let frame_bytes = packet.payload.len();
        if packet.is_keyframe() {
            let pts = packet.pts_us;
            self.gops.push_back(Gop {
                frames: vec![packet],
                bytes: frame_bytes,
                start_pts_us: pts,
                end_pts_us: pts,
            });
            self.total_bytes = self.total_bytes.saturating_add(frame_bytes);
        } else if let Some(current) = self.gops.back_mut() {
            current.end_pts_us = current.end_pts_us.max(packet.pts_us);
            current.bytes = current.bytes.saturating_add(frame_bytes);
            current.frames.push(packet);
            self.total_bytes = self.total_bytes.saturating_add(frame_bytes);
        } else {
            // Drop orphan P-frames arriving before the first IDR so snapshots stay decodable.
            return;
        }

        // 3. Enforce byte and duration bounds by evicting oldest complete GOPs.
        self.evict();
    }

    fn evict(&mut self) {
        let max_duration_us = self.max_duration_secs.saturating_mul(1_000_000);

        // Evict oldest complete GOPs while more than one GOP is buffered.
        while self.gops.len() > 1 {
            let over_bytes = self.total_bytes > self.max_bytes;
            let span_us = match (self.gops.front(), self.gops.back()) {
                (Some(oldest), Some(newest)) => newest.end_pts_us.saturating_sub(oldest.start_pts_us),
                _ => 0,
            };
            let over_duration = max_duration_us > 0 && span_us > max_duration_us;
            if over_bytes || over_duration {
                if let Some(evicted) = self.gops.pop_front() {
                    self.total_bytes = self.total_bytes.saturating_sub(evicted.bytes);
                }
            } else {
                break;
            }
        }

        // Keep the most recent GOP only if it fits within `max_bytes`.
        if self.gops.len() == 1 && self.total_bytes > self.max_bytes {
            if let Some(evicted) = self.gops.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.bytes);
            }
        }
    }

    /// Exports a clean, decodable snapshot starting from the oldest retained IDR keyframe.
    #[must_use]
    pub fn snapshot(&self) -> GopSnapshot {
        let total_frames: usize = self.gops.iter().map(|g| g.frames.len()).sum();
        let mut frames = Vec::with_capacity(total_frames);
        for gop in &self.gops {
            frames.extend(gop.frames.iter().cloned());
        }
        GopSnapshot {
            width: self.width,
            height: self.height,
            codec: self.codec,
            codec_config: self.codec_config.clone(),
            frames,
        }
    }

    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        self.total_bytes
    }

    #[must_use]
    pub fn gop_count(&self) -> usize {
        self.gops.len()
    }

    #[must_use]
    pub fn frame_count(&self) -> usize {
        self.gops.iter().map(|g| g.frames.len()).sum()
    }

    #[must_use]
    pub const fn dimensions(&self) -> (u16, u16) {
        (self.width, self.height)
    }

    #[must_use]
    pub fn codec_config(&self) -> Option<&Bytes> {
        self.codec_config.as_ref()
    }

    pub fn clear(&mut self) {
        self.gops.clear();
        self.total_bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn pmv1_packet_roundtrips_async_and_bytes() {
        let packets = vec![
            Pmv1Packet::stream_info(PMV1_CODEC_H264, 1080, 2400),
            Pmv1Packet::new(
                PMV1_FLAG_CODEC_CONFIG,
                PMV1_CODEC_H264,
                0,
                vec![0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1e],
            ),
            Pmv1Packet {
                flags: PMV1_FLAG_KEYFRAME,
                codec: PMV1_CODEC_H264,
                reserved: 0x1234,
                pts_us: 1_234_567_890,
                payload: Bytes::from_static(&[0, 0, 0, 1, 0x65, 0x88, 0x84]),
            },
            Pmv1Packet::new(
                PMV1_FLAG_DELTA,
                PMV1_CODEC_H265,
                1_234_601_223,
                vec![0, 0, 1, 0x02, 0xaa],
            ),
        ];

        let mut wire = Vec::new();
        for pkt in &packets {
            let encoded = pkt.encode_bytes();
            assert_eq!(&encoded[0..4], b"PMV1");
            assert_eq!(encoded.len(), PMV1_HEADER_LEN + pkt.payload.len());
            assert_eq!(Pmv1Packet::decode_bytes(&encoded).expect("decode"), *pkt);
            wire.extend_from_slice(&encoded);
        }

        let mut cursor = Cursor::new(wire);
        for expected in &packets {
            let decoded = Pmv1Packet::read_async(&mut cursor)
                .await
                .expect("read_async");
            assert_eq!(decoded, *expected);
        }

        assert_eq!(packets[0].parse_stream_info(), Some((1080, 2400)));
    }

    #[tokio::test]
    async fn pmv1_rejects_bad_magic_and_oversized_payload() {
        let mut bad_magic = vec![0u8; PMV1_HEADER_LEN];
        bad_magic[0..4].copy_from_slice(b"NOPE");
        assert!(Pmv1Packet::decode_bytes(&bad_magic).is_err());

        let mut oversized = vec![0u8; PMV1_HEADER_LEN];
        oversized[0..4].copy_from_slice(&PMV1_MAGIC);
        oversized[16..20].copy_from_slice(&((PMV1_MAX_PAYLOAD_BYTES as u32) + 1).to_be_bytes());
        let mut cursor = Cursor::new(oversized);
        assert!(Pmv1Packet::read_async(&mut cursor).await.is_err());
    }

    #[test]
    fn gop_ring_buffer_drops_orphans_and_evicts_by_bytes_preserving_idr_and_config() {
        let mut ring = GopRingBuffer::new(20, 120);
        ring.push(Pmv1Packet::stream_info(PMV1_CODEC_H264, 720, 1280));
        let cfg = Bytes::from_static(&[0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1e]);
        ring.push(Pmv1Packet::new(
            PMV1_FLAG_CODEC_CONFIG,
            PMV1_CODEC_H264,
            0,
            cfg.clone(),
        ));

        // Orphan P-frame before first IDR must be dropped.
        ring.push(Pmv1Packet::new(PMV1_FLAG_DELTA, PMV1_CODEC_H264, 1000, vec![1u8; 20]));
        assert_eq!(ring.frame_count(), 0);

        // GOP 1: 40 + 20 = 60 bytes
        ring.push(Pmv1Packet::new(PMV1_FLAG_KEYFRAME, PMV1_CODEC_H264, 1_000_000, vec![0x11; 40]));
        ring.push(Pmv1Packet::new(PMV1_FLAG_DELTA, PMV1_CODEC_H264, 1_033_333, vec![0x12; 20]));

        // GOP 2: 40 + 20 = 60 bytes (total 120 == max_bytes -> both kept)
        ring.push(Pmv1Packet::new(PMV1_FLAG_KEYFRAME, PMV1_CODEC_H264, 2_000_000, vec![0x21; 40]));
        ring.push(Pmv1Packet::new(PMV1_FLAG_DELTA, PMV1_CODEC_H264, 2_033_333, vec![0x22; 20]));
        assert_eq!(ring.gop_count(), 2);
        assert_eq!(ring.buffered_bytes(), 120);

        // GOP 3: 50 bytes -> total 170 > 120 -> GOP 1 (60B) evicted, leaving GOP 2 + GOP 3 (110B)
        ring.push(Pmv1Packet::new(PMV1_FLAG_KEYFRAME, PMV1_CODEC_H264, 3_000_000, vec![0x31; 50]));
        assert_eq!(ring.gop_count(), 2);
        assert_eq!(ring.buffered_bytes(), 110);

        let snap = ring.snapshot();
        assert_eq!((snap.width, snap.height), (720, 1280));
        assert_eq!(snap.codec_config, Some(cfg));
        assert_eq!(snap.frames.len(), 3);
        assert!(snap.frames[0].is_keyframe(), "snapshot must start on IDR");
        assert_eq!(snap.frames[0].pts_us, 2_000_000);
    }

    #[test]
    fn gop_ring_buffer_evicts_by_duration_and_keeps_latest_gop_if_it_fits() {
        let mut ring = GopRingBuffer::new(5, 1024);
        ring.push(Pmv1Packet::new(PMV1_FLAG_KEYFRAME, PMV1_CODEC_H264, 0, vec![1; 16]));
        ring.push(Pmv1Packet::new(PMV1_FLAG_DELTA, PMV1_CODEC_H264, 3_000_000, vec![2; 16]));
        ring.push(Pmv1Packet::new(PMV1_FLAG_KEYFRAME, PMV1_CODEC_H264, 4_000_000, vec![3; 16]));
        ring.push(Pmv1Packet::new(PMV1_FLAG_DELTA, PMV1_CODEC_H264, 6_000_000, vec![4; 16]));

        // Span 6s > 5s -> GOP 1 evicted, leaving GOP 2 (4s..6s = 2s).
        assert_eq!(ring.gop_count(), 1);
        let snap = ring.snapshot();
        assert!(snap.frames[0].is_keyframe());
        assert_eq!(snap.frames[0].pts_us, 4_000_000);

        // Even if the single remaining GOP spans > 5s, it stays because it fits in max_bytes.
        ring.push(Pmv1Packet::new(PMV1_FLAG_DELTA, PMV1_CODEC_H264, 12_000_000, vec![5; 16]));
        assert_eq!(ring.gop_count(), 1);
        assert_eq!(ring.frame_count(), 3);
    }
}
