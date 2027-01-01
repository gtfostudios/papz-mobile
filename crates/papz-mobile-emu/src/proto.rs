//! Pure-Rust minimal Protobuf wire encoder/decoder and gRPC length-prefixed framing
//! for Android `EmulatorController` RPC messages (`#![forbid(unsafe_code)]`, zero `protoc`).
//!
//! Field tags mirror AOSP `emulator_controller.proto` (`android.emulation.control`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Protobuf wire types per the Protocol Buffers binary encoding spec.
pub const WIRE_TYPE_VARINT: u8 = 0;
pub const WIRE_TYPE_FIXED64: u8 = 1;
pub const WIRE_TYPE_LENGTH_DELIMITED: u8 = 2;
pub const WIRE_TYPE_FIXED32: u8 = 5;

/// Android Emulator gRPC service and method paths (`emulator_controller.proto`).
pub const GRPC_SERVICE: &str = "android.emulation.control.EmulatorController";
pub const GRPC_METHOD_SET_GPS: &str = "/android.emulation.control.EmulatorController/setGps";
pub const GRPC_METHOD_SET_SENSOR: &str = "/android.emulation.control.EmulatorController/setSensor";
pub const GRPC_METHOD_SET_PHYSICAL_MODEL: &str =
    "/android.emulation.control.EmulatorController/setPhysicalModel";
pub const GRPC_METHOD_SEND_FINGERPRINT: &str =
    "/android.emulation.control.EmulatorController/sendFingerprint";
pub const GRPC_METHOD_INJECT_AUDIO: &str =
    "/android.emulation.control.EmulatorController/injectAudio";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("unexpected EOF while decoding protobuf/gRPC bytes")]
    UnexpectedEof,
    #[error("varint exceeded 10-byte u64 limit")]
    VarintOverflow,
    #[error("invalid gRPC compression flag byte: {0:#04x}")]
    InvalidGrpcFlag(u8),
    #[error("gRPC frame declares {declared} bytes but only {available} remain")]
    TruncatedGrpcFrame { declared: usize, available: usize },
}

/// Decoded gRPC length-prefixed message frame (`1B compressed + 4B BE length + payload`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrpcFrame<'a> {
    pub compressed: bool,
    pub payload: &'a [u8],
}

/// Encodes an unsigned 64-bit integer as a protobuf base-128 varint.
pub fn encode_varint(mut value: u64, buf: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
            buf.push(byte);
        } else {
            buf.push(byte);
            break;
        }
    }
}

/// Decodes a protobuf base-128 varint from `data`, returning `(value, bytes_consumed)`.
pub fn decode_varint(data: &[u8]) -> Result<(u64, usize), WireError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for (idx, &byte) in data.iter().enumerate() {
        if idx >= 10 {
            return Err(WireError::VarintOverflow);
        }
        value |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok((value, idx + 1));
        }
        shift += 7;
    }
    Err(WireError::UnexpectedEof)
}

/// Encodes a protobuf field key `(field_number << 3) | wire_type`.
pub fn encode_tag(field_number: u32, wire_type: u8, buf: &mut Vec<u8>) {
    let key = (u64::from(field_number) << 3) | u64::from(wire_type & 0x07);
    encode_varint(key, buf);
}

/// Encodes a protobuf `bool` field (varint wire type 0).
pub fn encode_bool_field(field_number: u32, value: bool, buf: &mut Vec<u8>) {
    encode_tag(field_number, WIRE_TYPE_VARINT, buf);
    encode_varint(u64::from(value), buf);
}

/// Encodes a protobuf `int32` / enum field (varint wire type 0; negative values sign-extend to 64 bits).
pub fn encode_i32_field(field_number: u32, value: i32, buf: &mut Vec<u8>) {
    encode_tag(field_number, WIRE_TYPE_VARINT, buf);
    encode_varint(i64::from(value) as u64, buf);
}

/// Encodes a protobuf `uint64` field (varint wire type 0).
pub fn encode_u64_field(field_number: u32, value: u64, buf: &mut Vec<u8>) {
    encode_tag(field_number, WIRE_TYPE_VARINT, buf);
    encode_varint(value, buf);
}

/// Encodes a protobuf `float` field (wire type 5, 32-bit IEEE 754 little-endian).
pub fn encode_f32_field(field_number: u32, value: f32, buf: &mut Vec<u8>) {
    encode_tag(field_number, WIRE_TYPE_FIXED32, buf);
    buf.extend_from_slice(&value.to_le_bytes());
}

/// Encodes a protobuf `double` field (wire type 1, 64-bit IEEE 754 little-endian).
pub fn encode_f64_field(field_number: u32, value: f64, buf: &mut Vec<u8>) {
    encode_tag(field_number, WIRE_TYPE_FIXED64, buf);
    buf.extend_from_slice(&value.to_le_bytes());
}

/// Encodes a protobuf length-delimited `bytes` or embedded message field (wire type 2).
pub fn encode_bytes_field(field_number: u32, value: &[u8], buf: &mut Vec<u8>) {
    encode_tag(field_number, WIRE_TYPE_LENGTH_DELIMITED, buf);
    encode_varint(value.len() as u64, buf);
    buf.extend_from_slice(value);
}

/// Encodes a protobuf UTF-8 `string` field (wire type 2).
pub fn encode_string_field(field_number: u32, value: &str, buf: &mut Vec<u8>) {
    encode_bytes_field(field_number, value.as_bytes(), buf);
}

/// Encodes a protobuf proto3 packed `repeated float` field (wire type 2).
pub fn encode_packed_f32_field(field_number: u32, values: &[f32], buf: &mut Vec<u8>) {
    if values.is_empty() {
        return;
    }
    encode_tag(field_number, WIRE_TYPE_LENGTH_DELIMITED, buf);
    encode_varint((values.len() * 4) as u64, buf);
    for &v in values {
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

/// Wraps a serialized protobuf payload in a 5-byte gRPC Length-Prefixed-Message frame.
#[must_use]
pub fn encode_grpc_frame(payload: &[u8], compressed: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(u8::from(compressed));
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&payload[..(len as usize)]);
    out
}

/// Decodes the leading gRPC Length-Prefixed-Message frame from `data`, returning
/// `(GrpcFrame, total_bytes_consumed)`.
pub fn decode_grpc_frame(data: &[u8]) -> Result<(GrpcFrame<'_>, usize), WireError> {
    if data.len() < 5 {
        return Err(WireError::UnexpectedEof);
    }
    let compressed = match data[0] {
        0 => false,
        1 => true,
        other => return Err(WireError::InvalidGrpcFlag(other)),
    };
    let declared = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
    let available = data.len() - 5;
    if available < declared {
        return Err(WireError::TruncatedGrpcFrame {
            declared,
            available,
        });
    }
    let frame = GrpcFrame {
        compressed,
        payload: &data[5..5 + declared],
    };
    Ok((frame, 5 + declared))
}

/// Protobuf `android.emulation.control.GpsState`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpsState {
    pub passive_update: bool,
    pub latitude: f64,
    pub longitude: f64,
    pub speed: f64,
    pub heading: f64,
    pub elevation: f64,
    pub satellites: i32,
}

impl GpsState {
    #[must_use]
    pub fn new(latitude: f64, longitude: f64, elevation: f64, speed: f64) -> Self {
        Self {
            passive_update: false,
            latitude,
            longitude,
            speed,
            heading: 0.0,
            elevation,
            satellites: 4,
        }
    }

    /// Encodes `GpsState` into protobuf wire bytes (proto3 field numbers 1..=7).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(64);
        if self.passive_update {
            encode_bool_field(1, true, &mut buf);
        }
        if self.latitude != 0.0 {
            encode_f64_field(2, self.latitude, &mut buf);
        }
        if self.longitude != 0.0 {
            encode_f64_field(3, self.longitude, &mut buf);
        }
        if self.speed != 0.0 {
            encode_f64_field(4, self.speed, &mut buf);
        }
        if self.heading != 0.0 {
            encode_f64_field(5, self.heading, &mut buf);
        }
        if self.elevation != 0.0 {
            encode_f64_field(6, self.elevation, &mut buf);
        }
        if self.satellites != 0 {
            encode_i32_field(7, self.satellites, &mut buf);
        }
        buf
    }
}

/// Protobuf `android.emulation.control.ParameterValue` (`repeated float data = 1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParameterValue {
    pub data: Vec<f32>,
}

impl ParameterValue {
    #[must_use]
    pub fn new(data: Vec<f32>) -> Self {
        Self { data }
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(2 + self.data.len() * 4);
        encode_packed_f32_field(1, &self.data, &mut buf);
        buf
    }
}

/// Protobuf `SensorValue.SensorType` enum values from AOSP `emulator_controller.proto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum SensorType {
    Acceleration = 0,
    Gyroscope = 1,
    MagneticField = 2,
    Orientation = 3,
    Temperature = 4,
    Proximity = 5,
    Light = 6,
    Pressure = 7,
    Humidity = 8,
    MagneticFieldUncalibrated = 9,
    GyroscopeUncalibrated = 10,
    HingeAngle0 = 11,
    HingeAngle1 = 12,
    HingeAngle2 = 13,
}

/// Protobuf `android.emulation.control.SensorValue`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensorValue {
    pub target: SensorType,
    pub value: ParameterValue,
}

impl SensorValue {
    #[must_use]
    pub fn new(target: SensorType, values: &[f32]) -> Self {
        Self {
            target,
            value: ParameterValue::new(values.to_vec()),
        }
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(32);
        let target_i32 = self.target as i32;
        if target_i32 != 0 {
            encode_i32_field(1, target_i32, &mut buf);
        }
        let param_bytes = self.value.encode();
        if !param_bytes.is_empty() {
            encode_bytes_field(2, &param_bytes, &mut buf);
        }
        buf
    }
}

/// Protobuf `PhysicalModelValue.PhysicalType` enum values from AOSP `emulator_controller.proto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum PhysicalType {
    Position = 0,
    Rotation = 1,
    MagneticField = 2,
    Temperature = 3,
    Proximity = 4,
    Light = 5,
    Pressure = 6,
    Humidity = 7,
    Velocity = 8,
    AmbientMotion = 9,
    HingeAngle0 = 10,
    HingeAngle1 = 11,
    HingeAngle2 = 12,
}

/// Protobuf `android.emulation.control.PhysicalModelValue`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhysicalModelValue {
    pub target: PhysicalType,
    pub value: ParameterValue,
}

impl PhysicalModelValue {
    #[must_use]
    pub fn new(target: PhysicalType, values: &[f32]) -> Self {
        Self {
            target,
            value: ParameterValue::new(values.to_vec()),
        }
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(32);
        let target_i32 = self.target as i32;
        if target_i32 != 0 {
            encode_i32_field(1, target_i32, &mut buf);
        }
        let param_bytes = self.value.encode();
        if !param_bytes.is_empty() {
            encode_bytes_field(2, &param_bytes, &mut buf);
        }
        buf
    }
}

/// Protobuf `android.emulation.control.Fingerprint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    pub is_touching: bool,
    pub touch_id: i32,
}

impl Fingerprint {
    #[must_use]
    pub const fn new(touch_id: i32, is_touching: bool) -> Self {
        Self {
            is_touching,
            touch_id,
        }
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(16);
        if self.is_touching {
            encode_bool_field(1, true, &mut buf);
        }
        if self.touch_id != 0 {
            encode_i32_field(2, self.touch_id, &mut buf);
        }
        buf
    }
}

/// Protobuf `AudioFormat.Channels`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum AudioChannels {
    Mono = 0,
    Stereo = 1,
}

/// Protobuf `AudioFormat.SampleFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum SampleFormat {
    U8 = 0,
    S16 = 1,
}

/// Protobuf `AudioFormat.DeliveryMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum DeliveryMode {
    Unspecified = 0,
    RealTime = 1,
    Batch = 2,
}

/// Protobuf `android.emulation.control.AudioFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioFormat {
    pub sampling_rate: u64,
    pub channels: AudioChannels,
    pub format: SampleFormat,
    pub mode: DeliveryMode,
}

impl AudioFormat {
    /// Standard 16 kHz mono signed 16-bit real-time PCM format for emulator microphone injection.
    #[must_use]
    pub const fn pcm_16k_mono() -> Self {
        Self {
            sampling_rate: 16_000,
            channels: AudioChannels::Mono,
            format: SampleFormat::S16,
            mode: DeliveryMode::RealTime,
        }
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(16);
        if self.sampling_rate != 0 {
            encode_u64_field(1, self.sampling_rate, &mut buf);
        }
        if self.channels as i32 != 0 {
            encode_i32_field(2, self.channels as i32, &mut buf);
        }
        if self.format as i32 != 0 {
            encode_i32_field(3, self.format as i32, &mut buf);
        }
        if self.mode as i32 != 0 {
            encode_i32_field(4, self.mode as i32, &mut buf);
        }
        buf
    }
}

/// Protobuf `android.emulation.control.AudioPacket`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioPacket {
    pub format: Option<AudioFormat>,
    pub timestamp_us: u64,
    pub audio: Vec<u8>,
}

impl AudioPacket {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(32 + self.audio.len());
        if let Some(fmt) = &self.format {
            let fmt_bytes = fmt.encode();
            if !fmt_bytes.is_empty() {
                encode_bytes_field(1, &fmt_bytes, &mut buf);
            }
        }
        if self.timestamp_us != 0 {
            encode_u64_field(2, self.timestamp_us, &mut buf);
        }
        if !self.audio.is_empty() {
            encode_bytes_field(3, &self.audio, &mut buf);
        }
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip() {
        for &val in &[0u64, 1, 127, 128, 300, 16_000, u32::MAX as u64, u64::MAX] {
            let mut buf = Vec::new();
            encode_varint(val, &mut buf);
            let (decoded, consumed) = decode_varint(&buf).expect("decode varint");
            assert_eq!(decoded, val);
            assert_eq!(consumed, buf.len());
        }
    }

    #[test]
    fn encodes_gps_state_wire_bytes() {
        let gps = GpsState::new(-33.8688, 151.2093, 42.5, 1.5);
        let bytes = gps.encode();
        // Field 2 (latitude, fixed64): tag = (2 << 3) | 1 = 0x11
        assert_eq!(bytes[0], 0x11);
        assert_eq!(&bytes[1..9], &(-33.8688f64).to_le_bytes());
        // Field 3 (longitude, fixed64): tag = (3 << 3) | 1 = 0x19
        assert_eq!(bytes[9], 0x19);
        assert_eq!(&bytes[10..18], &(151.2093f64).to_le_bytes());
        // Field 4 (speed, fixed64): tag = (4 << 3) | 1 = 0x21
        assert_eq!(bytes[18], 0x21);
        assert_eq!(&bytes[19..27], &(1.5f64).to_le_bytes());
        // Field 6 (elevation, fixed64): tag = (6 << 3) | 1 = 0x31
        assert_eq!(bytes[27], 0x31);
        assert_eq!(&bytes[28..36], &(42.5f64).to_le_bytes());
        // Field 7 (satellites = 4, varint): tag = (7 << 3) | 0 = 0x38, val = 0x04
        assert_eq!(&bytes[36..38], &[0x38, 0x04]);
    }

    #[test]
    fn encodes_fingerprint_touch_and_remove() {
        let touch = Fingerprint::new(7, true).encode();
        // field 1 bool true -> [0x08, 0x01]; field 2 int32 7 -> [0x10, 0x07]
        assert_eq!(touch, vec![0x08, 0x01, 0x10, 0x07]);

        let remove = Fingerprint::new(7, false).encode();
        // proto3 omits false bool; only field 2 remains
        assert_eq!(remove, vec![0x10, 0x07]);
    }

    #[test]
    fn encodes_sensor_value_and_physical_model_value() {
        let sensor = SensorValue::new(SensorType::HingeAngle0, &[135.0, 0.0, 0.0]);
        let bytes = sensor.encode();
        // Field 1: target = 11 (HingeAngle0) -> [0x08, 0x0b]
        assert_eq!(&bytes[0..2], &[0x08, 11]);
        // Field 2: length-delimited ParameterValue (packed 3 floats = 14 bytes: 0x0a 0x0c + 12B)
        assert_eq!(bytes[2], 0x12);
        assert_eq!(bytes[3], 14);
        assert_eq!(bytes[4], 0x0a);
        assert_eq!(bytes[5], 12);
        assert_eq!(&bytes[6..10], &135.0f32.to_le_bytes());

        let phys = PhysicalModelValue::new(PhysicalType::HingeAngle0, &[90.0]);
        let pbytes = phys.encode();
        assert_eq!(&pbytes[0..2], &[0x08, 10]);
        assert_eq!(pbytes[2], 0x12);
    }

    #[test]
    fn encodes_audio_packet_wire_bytes() {
        let pcm = vec![0x34, 0x12, 0x78, 0x56];
        let pkt = AudioPacket {
            format: Some(AudioFormat::pcm_16k_mono()),
            timestamp_us: 30_000,
            audio: pcm.clone(),
        };
        let bytes = pkt.encode();
        // Field 1 (format) present
        assert_eq!(bytes[0], 0x0a);
        // Trailing bytes must contain field 3 (0x1a, len 4) + pcm
        let tail = &bytes[bytes.len() - 6..];
        assert_eq!(&tail[..2], &[0x1a, 4]);
        assert_eq!(&tail[2..], pcm.as_slice());
    }

    #[test]
    fn grpc_frame_round_trip_and_errors() {
        let payload = GpsState::new(37.422, -122.084, 10.0, 0.0).encode();
        let framed = encode_grpc_frame(&payload, false);
        assert_eq!(framed.len(), 5 + payload.len());
        assert_eq!(framed[0], 0);
        assert_eq!(
            u32::from_be_bytes([framed[1], framed[2], framed[3], framed[4]]) as usize,
            payload.len()
        );

        let (decoded, consumed) = decode_grpc_frame(&framed).expect("decode grpc frame");
        assert!(!decoded.compressed);
        assert_eq!(decoded.payload, payload.as_slice());
        assert_eq!(consumed, framed.len());

        // Compressed flag = 1 round-trip
        let comp = encode_grpc_frame(b"abc", true);
        let (cframe, _) = decode_grpc_frame(&comp).expect("decode compressed");
        assert!(cframe.compressed);
        assert_eq!(cframe.payload, b"abc");

        // Error cases
        assert_eq!(decode_grpc_frame(&[0, 0, 0]), Err(WireError::UnexpectedEof));
        assert_eq!(
            decode_grpc_frame(&[2, 0, 0, 0, 0]),
            Err(WireError::InvalidGrpcFlag(2))
        );
        assert_eq!(
            decode_grpc_frame(&[0, 0, 0, 0, 10, 1, 2]),
            Err(WireError::TruncatedGrpcFrame {
                declared: 10,
                available: 2,
            })
        );
    }

    #[test]
    fn encodes_scalar_string_and_f32_helpers() {
        let mut buf = Vec::new();
        encode_string_field(1, "emu", &mut buf);
        encode_f32_field(2, 9.81, &mut buf);
        assert_eq!(&buf[0..5], &[0x0a, 3, b'e', b'm', b'u']);
        assert_eq!(buf[5], 0x15); // (2 << 3) | 5
        assert_eq!(&buf[6..10], &9.81f32.to_le_bytes());
    }
}
