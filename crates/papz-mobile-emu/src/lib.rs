//! `papz-mobile-emu` — Clean-room Android Emulator discovery, protobuf/gRPC wire framing,
//! and Emulator Console TCP controller (`#![forbid(unsafe_code)]`, zero `protoc`/C deps).
//!
//! Covers:
//! - Auto-discovery of running Android Emulators via `pid_<PID>.ini` runtime descriptors.
//! - Minimal pure-Rust protobuf wire primitives + gRPC length-prefixed framing for Android
//!   `EmulatorController` messages (`GpsState`, `SensorValue`, `PhysicalModelValue`,
//!   `Fingerprint`, `AudioPacket`).
//! - Authenticated Emulator Console TCP control for biometric fingerprint touch/remove, GPS
//!   coordinates, 3-axis and scalar sensors, deterministic shake gesture macro, foldable hinge
//!   posture, battery/AC state, 16kHz PCM audio chunking, and Linux `v4l2loopback` camera hints.

#![forbid(unsafe_code)]

pub mod client;
pub mod discovery;
pub mod proto;

pub use client::{
    build_inject_audio_packets, v4l2_camera_hint, EmuError, EmulatorClient, EmulatorSensor,
};
pub use discovery::{
    discover_emulators, discover_emulators_in_dir, discover_emulators_in_dirs,
    find_emulator_for_serial, parse_emulator_ini, runtime_search_dirs, EmulatorInstance,
};
pub use proto::{
    decode_grpc_frame, decode_varint, encode_bool_field, encode_bytes_field, encode_f32_field,
    encode_f64_field, encode_grpc_frame, encode_i32_field, encode_packed_f32_field,
    encode_string_field, encode_u64_field, encode_varint, AudioChannels, AudioFormat, AudioPacket,
    DeliveryMode, Fingerprint, GpsState, GrpcFrame, ParameterValue, PhysicalModelValue,
    PhysicalType, SampleFormat, SensorType, SensorValue, WireError,
};
