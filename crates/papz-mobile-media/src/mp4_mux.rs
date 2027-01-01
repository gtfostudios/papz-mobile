//! Pure-Rust `#![forbid(unsafe_code)]`, zero-external-crate ISO-BMFF (`.mp4`) muxer for
//! H.264 Annex-B video snapshots exported from [`GopRingBuffer`](crate::video::GopRingBuffer).
//!
//! Emits a standards-compliant container:
//! `ftyp (isom/iso2/avc1/mp41)` -> `mdat` -> `moov (mvhd + trak [tkhd + mdia (mdhd, hdlr, minf
//! [vmhd, dinf/dref, stbl (stsd/avc1/avcC, stts, stss, stsc, stsz, stco)])])`.

use crate::video::{GopSnapshot, PMV1_CODEC_H264};
use crate::MediaError;
use std::path::Path;

/// Standard 90 kHz video clock timescale used across MP4 / MPEG-TS.
const TIMESCALE: u32 = 90_000;
/// Fallback per-frame duration (30 fps = 3000 ticks at 90 kHz) for the final frame or zero deltas.
const DEFAULT_FRAME_TICKS: u32 = 3_000;

const NAL_TYPE_IDR: u8 = 5;
const NAL_TYPE_SPS: u8 = 7;
const NAL_TYPE_PPS: u8 = 8;
const NAL_TYPE_AUD: u8 = 9;

/// Splits an Annex-B byte stream into raw NAL unit payloads (without start codes).
///
/// Handles both 3-byte (`00 00 01`) and 4-byte (`00 00 00 01`) start codes cleanly without
/// leaking the leading zero byte of a 4-byte start code onto the preceding NAL unit.
#[must_use]
pub fn split_annex_b_nals(data: &[u8]) -> Vec<&[u8]> {
    let mut nals = Vec::new();
    let len = data.len();
    let mut i = 0usize;
    let mut nal_start: Option<usize> = None;

    while i < len {
        // Check 4-byte start code before 3-byte so the leading 0x00 is never attached to the previous NAL.
        let sc_len = if i + 4 <= len && data[i..i + 4] == [0, 0, 0, 1] {
            4
        } else if i + 3 <= len && data[i..i + 3] == [0, 0, 1] {
            3
        } else {
            0
        };

        if sc_len > 0 {
            if let Some(start) = nal_start {
                if start < i {
                    nals.push(&data[start..i]);
                }
            }
            i += sc_len;
            nal_start = Some(i);
        } else {
            i += 1;
        }
    }

    if let Some(start) = nal_start {
        if start < len {
            nals.push(&data[start..len]);
        }
    }

    nals
}

struct AvccSample {
    data: Vec<u8>,
    pts_us: u64,
    is_sync: bool,
}

/// Muxes an H.264 Annex-B [`GopSnapshot`] into a complete, playable ISO-BMFF `.mp4` buffer.
pub fn mux_h264_mp4(snapshot: &GopSnapshot) -> Result<Vec<u8>, MediaError> {
    if snapshot.codec != PMV1_CODEC_H264 {
        return Err(MediaError::Mux(format!(
            "only H.264 (codec={PMV1_CODEC_H264}) is supported by mp4_mux, got codec={}",
            snapshot.codec
        )));
    }
    if snapshot.width == 0 || snapshot.height == 0 {
        return Err(MediaError::Mux(
            "video dimensions (width/height) must be non-zero".to_string(),
        ));
    }

    // 1. Collect unique SPS (type 7) & PPS (type 8) from codec_config and any inline frames.
    let mut sps_list: Vec<Vec<u8>> = Vec::new();
    let mut pps_list: Vec<Vec<u8>> = Vec::new();

    if let Some(cfg) = &snapshot.codec_config {
        collect_sps_pps(cfg, &mut sps_list, &mut pps_list);
    }
    for frame in &snapshot.frames {
        collect_sps_pps(&frame.payload, &mut sps_list, &mut pps_list);
    }

    let primary_sps = sps_list.first().ok_or_else(|| {
        MediaError::Mux("missing H.264 SPS NAL unit (nal_type=7) in snapshot".to_string())
    })?;
    if primary_sps.len() < 4 {
        return Err(MediaError::Mux(format!(
            "H.264 SPS too short ({} bytes, need >= 4)",
            primary_sps.len()
        )));
    }
    if pps_list.is_empty() {
        return Err(MediaError::Mux(
            "missing H.264 PPS NAL unit (nal_type=8) in snapshot".to_string(),
        ));
    }

    // 2. Convert Annex-B frames to 4-byte length-prefixed AVCC samples (stripping SPS/PPS/AUD).
    let mut samples: Vec<AvccSample> = Vec::with_capacity(snapshot.frames.len());
    let mut mdat_payload = Vec::new();

    for frame in &snapshot.frames {
        let nals = split_annex_b_nals(&frame.payload);
        let mut avcc = Vec::with_capacity(frame.payload.len());
        let mut has_idr = frame.is_keyframe();

        for nal in nals {
            if nal.is_empty() {
                continue;
            }
            let nal_type = nal[0] & 0x1F;
            if matches!(nal_type, NAL_TYPE_SPS | NAL_TYPE_PPS | NAL_TYPE_AUD) {
                continue;
            }
            if nal_type == NAL_TYPE_IDR {
                has_idr = true;
            }
            let nal_len = u32::try_from(nal.len())
                .map_err(|_| MediaError::Mux("NAL unit exceeds 4 GiB".to_string()))?;
            avcc.extend_from_slice(&nal_len.to_be_bytes());
            avcc.extend_from_slice(nal);
        }

        if avcc.is_empty() {
            continue;
        }
        mdat_payload.extend_from_slice(&avcc);
        samples.push(AvccSample {
            data: avcc,
            pts_us: frame.pts_us,
            is_sync: has_idr,
        });
    }

    if samples.is_empty() {
        return Err(MediaError::Mux(
            "no decodable H.264 video frames found in snapshot".to_string(),
        ));
    }

    // 3. Compute per-sample durations at 90 kHz timescale and run-length encode `stts`.
    let mut deltas = Vec::with_capacity(samples.len());
    for i in 0..samples.len() {
        let delta_ticks = if i + 1 < samples.len() {
            let next_pts = samples[i + 1].pts_us;
            let cur_pts = samples[i].pts_us;
            if next_pts > cur_pts {
                let delta_us = next_pts - cur_pts;
                let ticks = (u128::from(delta_us) * u128::from(TIMESCALE)) / 1_000_000;
                u32::try_from(ticks.clamp(1, u128::from(u32::MAX))).unwrap_or(u32::MAX)
            } else {
                DEFAULT_FRAME_TICKS
            }
        } else {
            DEFAULT_FRAME_TICKS
        };
        deltas.push(delta_ticks);
    }

    let total_duration_u64: u64 = deltas.iter().map(|&d| u64::from(d)).sum();
    let total_duration = u32::try_from(total_duration_u64).unwrap_or(u32::MAX);

    let mut stts_runs: Vec<(u32, u32)> = Vec::new();
    for delta in deltas {
        if let Some(last) = stts_runs.last_mut() {
            if last.1 == delta {
                last.0 = last.0.saturating_add(1);
                continue;
            }
        }
        stts_runs.push((1, delta));
    }

    // 4. Build `ftyp` and `mdat` so exact `mdat` data offset is known before building `stco`.
    let mut out = Vec::with_capacity(mdat_payload.len() + 2048);

    let mut ftyp_body = Vec::with_capacity(24);
    ftyp_body.extend_from_slice(b"isom");
    ftyp_body.extend_from_slice(&0x0000_0200u32.to_be_bytes());
    ftyp_body.extend_from_slice(b"isom");
    ftyp_body.extend_from_slice(b"iso2");
    ftyp_body.extend_from_slice(b"avc1");
    ftyp_body.extend_from_slice(b"mp41");
    write_box(&mut out, b"ftyp", &ftyp_body)?;

    // Exact offset of the first sample byte inside `mdat` (after ftyp + 8-byte mdat box header).
    let mdat_data_offset = u32::try_from(out.len() + 8)
        .map_err(|_| MediaError::Mux("mdat offset exceeds 32-bit stco".to_string()))?;
    write_box(&mut out, b"mdat", &mdat_payload)?;

    // 5. Assemble `moov` box hierarchy with exact `avcC`, `stts`, `stss`, `stsc`, `stsz`, `stco`.
    let avcc_box = build_avcc_box(primary_sps, &sps_list, &pps_list)?;
    let stsd_box = build_stsd_box(snapshot.width, snapshot.height, &avcc_box)?;
    let stts_box = build_stts_box(&stts_runs)?;
    let stss_box = build_stss_box(&samples)?;
    let stsc_box = build_stsc_box(samples.len() as u32)?;
    let stsz_box = build_stsz_box(&samples)?;
    let stco_box = build_stco_box(mdat_data_offset)?;

    let mut stbl_body = Vec::new();
    stbl_body.extend_from_slice(&stsd_box);
    stbl_body.extend_from_slice(&stts_box);
    stbl_body.extend_from_slice(&stss_box);
    stbl_body.extend_from_slice(&stsc_box);
    stbl_body.extend_from_slice(&stsz_box);
    stbl_body.extend_from_slice(&stco_box);
    let stbl_box = make_box(b"stbl", &stbl_body)?;

    let vmhd_box = make_full_box(b"vmhd", 0, 1, &[0u8; 8])?;
    let url_box = make_full_box(b"url ", 0, 1, &[])?;
    let mut dref_body = Vec::with_capacity(4 + url_box.len());
    dref_body.extend_from_slice(&1u32.to_be_bytes());
    dref_body.extend_from_slice(&url_box);
    let dref_box = make_full_box(b"dref", 0, 0, &dref_body)?;
    let dinf_box = make_box(b"dinf", &dref_box)?;

    let mut minf_body = Vec::new();
    minf_body.extend_from_slice(&vmhd_box);
    minf_body.extend_from_slice(&dinf_box);
    minf_body.extend_from_slice(&stbl_box);
    let minf_box = make_box(b"minf", &minf_body)?;

    let mdhd_box = build_mdhd_box(total_duration)?;
    let hdlr_box = build_hdlr_box()?;
    let mut mdia_body = Vec::new();
    mdia_body.extend_from_slice(&mdhd_box);
    mdia_body.extend_from_slice(&hdlr_box);
    mdia_body.extend_from_slice(&minf_box);
    let mdia_box = make_box(b"mdia", &mdia_body)?;

    let tkhd_box = build_tkhd_box(snapshot.width, snapshot.height, total_duration)?;
    let mut trak_body = Vec::new();
    trak_body.extend_from_slice(&tkhd_box);
    trak_body.extend_from_slice(&mdia_box);
    let trak_box = make_box(b"trak", &trak_body)?;

    let mvhd_box = build_mvhd_box(total_duration)?;
    let mut moov_body = Vec::new();
    moov_body.extend_from_slice(&mvhd_box);
    moov_body.extend_from_slice(&trak_box);
    write_box(&mut out, b"moov", &moov_body)?;

    Ok(out)
}

/// Muxes an H.264 [`GopSnapshot`] and writes the `.mp4` file to `path`, returning bytes written.
pub fn mux_h264_mp4_to_file(snapshot: &GopSnapshot, path: &Path) -> Result<usize, MediaError> {
    let mp4 = mux_h264_mp4(snapshot)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, &mp4)?;
    Ok(mp4.len())
}

fn collect_sps_pps(data: &[u8], sps_list: &mut Vec<Vec<u8>>, pps_list: &mut Vec<Vec<u8>>) {
    for nal in split_annex_b_nals(data) {
        if nal.is_empty() {
            continue;
        }
        match nal[0] & 0x1F {
            NAL_TYPE_SPS if !sps_list.iter().any(|existing| existing.as_slice() == nal) => {
                sps_list.push(nal.to_vec());
            }
            NAL_TYPE_PPS if !pps_list.iter().any(|existing| existing.as_slice() == nal) => {
                pps_list.push(nal.to_vec());
            }
            _ => {}
        }
    }
}

fn write_box(out: &mut Vec<u8>, box_type: &[u8; 4], body: &[u8]) -> Result<(), MediaError> {
    let size = u32::try_from(8 + body.len())
        .map_err(|_| MediaError::Mux("MP4 box exceeds 32-bit size".to_string()))?;
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(box_type);
    out.extend_from_slice(body);
    Ok(())
}

fn make_box(box_type: &[u8; 4], body: &[u8]) -> Result<Vec<u8>, MediaError> {
    let mut buf = Vec::with_capacity(8 + body.len());
    write_box(&mut buf, box_type, body)?;
    Ok(buf)
}

fn make_full_box(
    box_type: &[u8; 4],
    version: u8,
    flags: u32,
    body: &[u8],
) -> Result<Vec<u8>, MediaError> {
    let mut full_body = Vec::with_capacity(4 + body.len());
    full_body.push(version);
    full_body.push(((flags >> 16) & 0xFF) as u8);
    full_body.push(((flags >> 8) & 0xFF) as u8);
    full_body.push((flags & 0xFF) as u8);
    full_body.extend_from_slice(body);
    make_box(box_type, &full_body)
}

fn write_identity_matrix(out: &mut Vec<u8>) {
    let matrix: [u32; 9] = [
        0x0001_0000,
        0,
        0,
        0,
        0x0001_0000,
        0,
        0,
        0,
        0x4000_0000,
    ];
    for word in matrix {
        out.extend_from_slice(&word.to_be_bytes());
    }
}

fn build_mvhd_box(duration: u32) -> Result<Vec<u8>, MediaError> {
    let mut body = Vec::with_capacity(96);
    body.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    body.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    body.extend_from_slice(&TIMESCALE.to_be_bytes());
    body.extend_from_slice(&duration.to_be_bytes());
    body.extend_from_slice(&0x0001_0000i32.to_be_bytes()); // rate = 1.0
    body.extend_from_slice(&0x0100i16.to_be_bytes()); // volume = 1.0
    body.extend_from_slice(&[0u8; 10]); // reserved
    write_identity_matrix(&mut body);
    body.extend_from_slice(&[0u8; 24]); // pre_defined
    body.extend_from_slice(&2u32.to_be_bytes()); // next_track_id
    make_full_box(b"mvhd", 0, 0, &body)
}

fn build_tkhd_box(width: u16, height: u16, duration: u32) -> Result<Vec<u8>, MediaError> {
    let mut body = Vec::with_capacity(80);
    body.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    body.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    body.extend_from_slice(&1u32.to_be_bytes()); // track_id = 1
    body.extend_from_slice(&0u32.to_be_bytes()); // reserved
    body.extend_from_slice(&duration.to_be_bytes());
    body.extend_from_slice(&[0u8; 8]); // reserved
    body.extend_from_slice(&0i16.to_be_bytes()); // layer
    body.extend_from_slice(&0i16.to_be_bytes()); // alternate_group
    body.extend_from_slice(&0i16.to_be_bytes()); // volume (0 for video)
    body.extend_from_slice(&0u16.to_be_bytes()); // reserved
    write_identity_matrix(&mut body);
    body.extend_from_slice(&(u32::from(width) << 16).to_be_bytes());
    body.extend_from_slice(&(u32::from(height) << 16).to_be_bytes());
    // flags = 0x000003 (track_enabled | track_in_movie)
    make_full_box(b"tkhd", 0, 0x0000_0003, &body)
}

fn build_mdhd_box(duration: u32) -> Result<Vec<u8>, MediaError> {
    let mut body = Vec::with_capacity(20);
    body.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    body.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    body.extend_from_slice(&TIMESCALE.to_be_bytes());
    body.extend_from_slice(&duration.to_be_bytes());
    body.extend_from_slice(&0x55C4u16.to_be_bytes()); // ISO-639-2/T "und"
    body.extend_from_slice(&0u16.to_be_bytes()); // pre_defined
    make_full_box(b"mdhd", 0, 0, &body)
}

fn build_hdlr_box() -> Result<Vec<u8>, MediaError> {
    let mut body = Vec::with_capacity(33);
    body.extend_from_slice(&0u32.to_be_bytes()); // pre_defined
    body.extend_from_slice(b"vide");
    body.extend_from_slice(&[0u8; 12]); // reserved
    body.extend_from_slice(b"VideoHandler\0");
    make_full_box(b"hdlr", 0, 0, &body)
}

fn build_avcc_box(
    primary_sps: &[u8],
    sps_list: &[Vec<u8>],
    pps_list: &[Vec<u8>],
) -> Result<Vec<u8>, MediaError> {
    if sps_list.len() > 31 {
        return Err(MediaError::Mux("too many SPS NAL units (>31)".to_string()));
    }
    if pps_list.len() > 255 {
        return Err(MediaError::Mux("too many PPS NAL units (>255)".to_string()));
    }
    let mut body = Vec::with_capacity(64);
    body.push(1); // configurationVersion = 1
    body.push(primary_sps[1]); // AVCProfileIndication
    body.push(primary_sps[2]); // profile_compatibility
    body.push(primary_sps[3]); // AVCLevelIndication
    body.push(0xFF); // reserved(6 bits = 1) | lengthSizeMinusOne(3 => 4-byte AVCC)
    body.push(0xE0 | (sps_list.len() as u8));
    for sps in sps_list {
        let len = u16::try_from(sps.len())
            .map_err(|_| MediaError::Mux("SPS exceeds u16 length".to_string()))?;
        body.extend_from_slice(&len.to_be_bytes());
        body.extend_from_slice(sps);
    }
    body.push(pps_list.len() as u8);
    for pps in pps_list {
        let len = u16::try_from(pps.len())
            .map_err(|_| MediaError::Mux("PPS exceeds u16 length".to_string()))?;
        body.extend_from_slice(&len.to_be_bytes());
        body.extend_from_slice(pps);
    }
    make_box(b"avcC", &body)
}

fn build_stsd_box(width: u16, height: u16, avcc_box: &[u8]) -> Result<Vec<u8>, MediaError> {
    let mut avc1_body = Vec::with_capacity(78 + avcc_box.len());
    avc1_body.extend_from_slice(&[0u8; 6]); // reserved
    avc1_body.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index = 1
    avc1_body.extend_from_slice(&0u16.to_be_bytes()); // pre_defined
    avc1_body.extend_from_slice(&0u16.to_be_bytes()); // reserved
    avc1_body.extend_from_slice(&[0u8; 12]); // pre_defined[3]
    avc1_body.extend_from_slice(&width.to_be_bytes());
    avc1_body.extend_from_slice(&height.to_be_bytes());
    avc1_body.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // horizresolution = 72 dpi
    avc1_body.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // vertresolution = 72 dpi
    avc1_body.extend_from_slice(&0u32.to_be_bytes()); // reserved
    avc1_body.extend_from_slice(&1u16.to_be_bytes()); // frame_count = 1
    avc1_body.extend_from_slice(&[0u8; 32]); // compressorname
    avc1_body.extend_from_slice(&0x0018u16.to_be_bytes()); // depth = 24-bit
    avc1_body.extend_from_slice(&(-1i16).to_be_bytes()); // pre_defined = -1
    avc1_body.extend_from_slice(avcc_box);
    let avc1_box = make_box(b"avc1", &avc1_body)?;

    let mut stsd_body = Vec::with_capacity(4 + avc1_box.len());
    stsd_body.extend_from_slice(&1u32.to_be_bytes()); // entry_count = 1
    stsd_body.extend_from_slice(&avc1_box);
    make_full_box(b"stsd", 0, 0, &stsd_body)
}

fn build_stts_box(runs: &[(u32, u32)]) -> Result<Vec<u8>, MediaError> {
    let mut body = Vec::with_capacity(4 + runs.len() * 8);
    body.extend_from_slice(&(runs.len() as u32).to_be_bytes());
    for &(count, delta) in runs {
        body.extend_from_slice(&count.to_be_bytes());
        body.extend_from_slice(&delta.to_be_bytes());
    }
    make_full_box(b"stts", 0, 0, &body)
}

fn build_stss_box(samples: &[AvccSample]) -> Result<Vec<u8>, MediaError> {
    let sync_indices: Vec<u32> = samples
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.is_sync.then_some((i + 1) as u32))
        .collect();
    let mut body = Vec::with_capacity(4 + sync_indices.len() * 4);
    body.extend_from_slice(&(sync_indices.len() as u32).to_be_bytes());
    for idx in sync_indices {
        body.extend_from_slice(&idx.to_be_bytes());
    }
    make_full_box(b"stss", 0, 0, &body)
}

fn build_stsc_box(sample_count: u32) -> Result<Vec<u8>, MediaError> {
    let mut body = Vec::with_capacity(16);
    body.extend_from_slice(&1u32.to_be_bytes()); // entry_count = 1
    body.extend_from_slice(&1u32.to_be_bytes()); // first_chunk = 1
    body.extend_from_slice(&sample_count.to_be_bytes());
    body.extend_from_slice(&1u32.to_be_bytes()); // sample_description_index = 1
    make_full_box(b"stsc", 0, 0, &body)
}

fn build_stsz_box(samples: &[AvccSample]) -> Result<Vec<u8>, MediaError> {
    let mut body = Vec::with_capacity(8 + samples.len() * 4);
    body.extend_from_slice(&0u32.to_be_bytes()); // sample_size = 0 (variable)
    body.extend_from_slice(&(samples.len() as u32).to_be_bytes());
    for sample in samples {
        body.extend_from_slice(&(sample.data.len() as u32).to_be_bytes());
    }
    make_full_box(b"stsz", 0, 0, &body)
}

fn build_stco_box(mdat_data_offset: u32) -> Result<Vec<u8>, MediaError> {
    let mut body = Vec::with_capacity(8);
    body.extend_from_slice(&1u32.to_be_bytes()); // entry_count = 1
    body.extend_from_slice(&mdat_data_offset.to_be_bytes());
    make_full_box(b"stco", 0, 0, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::video::{Pmv1Packet, PMV1_FLAG_DELTA, PMV1_FLAG_KEYFRAME};
    use bytes::Bytes;

    fn parse_top_level_boxes(data: &[u8]) -> Vec<([u8; 4], usize, usize)> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos + 8 <= data.len() {
            let size = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
                as usize;
            let mut tag = [0u8; 4];
            tag.copy_from_slice(&data[pos + 4..pos + 8]);
            assert!(size >= 8 && pos + size <= data.len(), "valid box bounds");
            out.push((tag, pos, size));
            pos += size;
        }
        assert_eq!(pos, data.len(), "no trailing unparsed bytes");
        out
    }

    fn find_box<'a>(haystack: &'a [u8], tag: &[u8; 4]) -> Option<&'a [u8]> {
        let mut pos = 0usize;
        while pos + 8 <= haystack.len() {
            let size = u32::from_be_bytes([
                haystack[pos],
                haystack[pos + 1],
                haystack[pos + 2],
                haystack[pos + 3],
            ]) as usize;
            if size < 8 || pos + size > haystack.len() {
                break;
            }
            if &haystack[pos + 4..pos + 8] == tag {
                return Some(&haystack[pos..pos + size]);
            }
            pos += size;
        }
        None
    }

    #[test]
    fn split_annex_b_handles_3_and_4_byte_start_codes() {
        let stream = [
            0, 0, 0, 1, 0x67, 0x42, 0xC0, 0x1E, // 4-byte SC + SPS
            0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, // 3-byte SC + PPS
            0, 0, 0, 1, 0x65, 0x88, 0x84, // 4-byte SC + IDR
        ];
        let nals = split_annex_b_nals(&stream);
        assert_eq!(nals.len(), 3);
        assert_eq!(nals[0], &[0x67, 0x42, 0xC0, 0x1E]);
        assert_eq!(nals[1], &[0x68, 0xCE, 0x3C, 0x80]);
        assert_eq!(nals[2], &[0x65, 0x88, 0x84]);
    }

    #[test]
    fn mux_h264_mp4_builds_valid_iso_bmff_boxes_and_exact_stco_offset() {
        let sps = [0x67, 0x42, 0xC0, 0x1E, 0xD9, 0x00, 0xA0, 0x47, 0xFE];
        let pps = [0x68, 0xCE, 0x38, 0x80];
        let mut config = Vec::new();
        config.extend_from_slice(&[0, 0, 0, 1]);
        config.extend_from_slice(&sps);
        config.extend_from_slice(&[0, 0, 1]);
        config.extend_from_slice(&pps);

        let idr_nal = [0x65, 0x88, 0x84, 0x21, 0xA0, 0x55];
        let p_nal = [0x41, 0x9A, 0x24, 0x6C];
        let idr2_nal = [0x65, 0x88, 0x84, 0x99, 0x77];

        let mut f0 = vec![0, 0, 0, 1];
        f0.extend_from_slice(&idr_nal);
        let mut f1 = vec![0, 0, 1];
        f1.extend_from_slice(&p_nal);
        let mut f2 = vec![0, 0, 0, 1];
        f2.extend_from_slice(&idr2_nal);

        let snap = GopSnapshot {
            width: 720,
            height: 1280,
            codec: PMV1_CODEC_H264,
            codec_config: Some(Bytes::from(config)),
            frames: vec![
                Pmv1Packet::new(PMV1_FLAG_KEYFRAME, PMV1_CODEC_H264, 1_000_000, f0),
                Pmv1Packet::new(PMV1_FLAG_DELTA, PMV1_CODEC_H264, 1_033_333, f1),
                Pmv1Packet::new(PMV1_FLAG_KEYFRAME, PMV1_CODEC_H264, 1_066_666, f2),
            ],
        };

        let mp4 = mux_h264_mp4(&snap).expect("mux mp4");
        let top = parse_top_level_boxes(&mp4);
        assert_eq!(top.len(), 3);
        assert_eq!(&top[0].0, b"ftyp");
        assert_eq!(&top[1].0, b"mdat");
        assert_eq!(&top[2].0, b"moov");

        let mdat_pos = top[1].1;
        let expected_mdat_data_offset = (mdat_pos + 8) as u32;
        // Verify first sample at expected_mdat_data_offset is 4-byte AVCC length + IDR NAL.
        let off = expected_mdat_data_offset as usize;
        assert_eq!(
            u32::from_be_bytes([mp4[off], mp4[off + 1], mp4[off + 2], mp4[off + 3]]),
            idr_nal.len() as u32
        );
        assert_eq!(&mp4[off + 4..off + 4 + idr_nal.len()], &idr_nal);

        // Drill down moov -> trak -> mdia -> minf -> stbl and verify avcC, stss, stco.
        let moov = &mp4[top[2].1 + 8..top[2].1 + top[2].2];
        let trak = find_box(moov, b"trak").expect("trak");
        let mdia = find_box(&trak[8..], b"mdia").expect("mdia");
        let minf = find_box(&mdia[8..], b"minf").expect("minf");
        let stbl = find_box(&minf[8..], b"stbl").expect("stbl");

        let stco = find_box(&stbl[8..], b"stco").expect("stco");
        let stco_offset = u32::from_be_bytes([stco[16], stco[17], stco[18], stco[19]]);
        assert_eq!(stco_offset, expected_mdat_data_offset);

        let stss = find_box(&stbl[8..], b"stss").expect("stss");
        let sync_count = u32::from_be_bytes([stss[12], stss[13], stss[14], stss[15]]);
        assert_eq!(sync_count, 2);
        let sync1 = u32::from_be_bytes([stss[16], stss[17], stss[18], stss[19]]);
        let sync2 = u32::from_be_bytes([stss[20], stss[21], stss[22], stss[23]]);
        assert_eq!((sync1, sync2), (1, 3));

        let stsd = find_box(&stbl[8..], b"stsd").expect("stsd");
        let avc1 = find_box(&stsd[16..], b"avc1").expect("avc1");
        let avcc = find_box(&avc1[8 + 78..], b"avcC").expect("avcC");
        assert_eq!(avcc[8], 1); // version
        assert_eq!(&avcc[9..12], &sps[1..4]); // profile/compat/level
        assert_eq!(avcc[12], 0xFF); // 4-byte AVCC length prefix

        // Verify file output helper works cleanly.
        let path = std::env::temp_dir().join(format!("papz_mp4_mux_{}.mp4", std::process::id()));
        let written = mux_h264_mp4_to_file(&snap, &path).expect("write mp4");
        assert_eq!(written, mp4.len());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mux_h264_mp4_extracts_inline_sps_pps_and_rejects_invalid_snapshots() {
        let mut inline_idr = Vec::new();
        inline_idr.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28, 0xAC]);
        inline_idr.extend_from_slice(&[0, 0, 0, 1, 0x68, 0xEE, 0x3C, 0x80]);
        inline_idr.extend_from_slice(&[0, 0, 0, 1, 0x65, 0x88, 0x84, 0x11]);

        let snap = GopSnapshot {
            width: 1080,
            height: 2400,
            codec: PMV1_CODEC_H264,
            codec_config: None,
            frames: vec![Pmv1Packet::new(
                PMV1_FLAG_KEYFRAME,
                PMV1_CODEC_H264,
                0,
                inline_idr,
            )],
        };
        let mp4 = mux_h264_mp4(&snap).expect("inline sps/pps mux");
        let top = parse_top_level_boxes(&mp4);
        assert_eq!(top.len(), 3);

        // Missing SPS/PPS or zero dimensions must fail cleanly.
        let mut bad_dim = snap.clone();
        bad_dim.width = 0;
        assert!(mux_h264_mp4(&bad_dim).is_err());

        let no_cfg = GopSnapshot {
            width: 640,
            height: 480,
            codec: PMV1_CODEC_H264,
            codec_config: None,
            frames: vec![Pmv1Packet::new(
                PMV1_FLAG_KEYFRAME,
                PMV1_CODEC_H264,
                0,
                vec![0, 0, 0, 1, 0x65, 0x88],
            )],
        };
        assert!(mux_h264_mp4(&no_cfg).is_err());
    }
}
