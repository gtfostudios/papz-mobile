//! `papz-mobile-jni`: Thin Android JNI `cdylib` + host-testable `rlib` bridge exposing
//! `papz-mobile-core` CIDR, pairing-code, and SHA-256 certificate pin helpers to
//! `com.gtfostudios.papzmobile.jni.PapzRustBridge`.
//!
//! Safety boundary: all business logic lives in `#[forbid(unsafe_code)] pub mod ops`, and every
//! exported `extern "system"` JNI entrypoint is wrapped in a single `std::panic::catch_unwind`
//! barrier so Rust panics can never unwind across JNI into ART.

#![deny(unsafe_op_in_unsafe_fn)]

#[forbid(unsafe_code)]
pub mod ops;

pub use ops::{dispatch_bytes, dispatch_op, error_envelope, ABI_CONTRACT_VERSION};

use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jbyteArray, jstring};
use jni::JNIEnv;

fn read_jstring<'local>(
    env: &mut JNIEnv<'local>,
    input: &JString<'local>,
    field_name: &str,
) -> Result<String, String> {
    if input.is_null() {
        return Err(format!("{field_name} must not be null"));
    }
    env.get_string(input)
        .map(String::from)
        .map_err(|err| format!("failed to read JNI string {field_name}: {err}"))
}

/// JNI entrypoint for `com.gtfostudios.papzmobile.jni.PapzRustBridge.nativeInvoke(op, payloadJson)`.
///
/// Always returns a JSON envelope (`{"ok":true,"data":...}` or `{"ok":false,"error":"..."}`), or
/// null only if JNI string allocation fails or a panic is trapped at the boundary.
// SAFETY: Exported symbol matches `com.gtfostudios.papzmobile.jni.PapzRustBridge.nativeInvoke`.
// The entire body runs inside a single `std::panic::catch_unwind` barrier so no Rust panic can
// unwind across the FFI boundary into ART.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_gtfostudios_papzmobile_jni_PapzRustBridge_nativeInvoke<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    op: JString<'local>,
    payload_json: JString<'local>,
) -> jstring {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let response = match (
            read_jstring(&mut env, &op, "op"),
            read_jstring(&mut env, &payload_json, "payload_json"),
        ) {
            (Ok(op_str), Ok(payload_str)) => ops::dispatch_op(&op_str, &payload_str),
            (Err(err), _) | (_, Err(err)) => ops::error_envelope(&err),
        };
        env.new_string(&response)
            .map(JString::into_raw)
            .unwrap_or(std::ptr::null_mut())
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// JNI entrypoint for `com.gtfostudios.papzmobile.jni.PapzRustBridge.nativeInvokeBytes(op, payload)`.
///
/// Returns the raw output byte array (e.g. 32-byte SHA-256 digest for `"sha256_cert_pin"`), or
/// null on invalid arguments, unknown op, JNI allocation error, or trapped panic.
// SAFETY: Exported symbol matches `com.gtfostudios.papzmobile.jni.PapzRustBridge.nativeInvokeBytes`.
// The entire body runs inside a single `std::panic::catch_unwind` barrier so no Rust panic can
// unwind across the FFI boundary into ART.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_gtfostudios_papzmobile_jni_PapzRustBridge_nativeInvokeBytes<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    op: JString<'local>,
    payload: JByteArray<'local>,
) -> jbyteArray {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Ok(op_str) = read_jstring(&mut env, &op, "op") else {
            return std::ptr::null_mut();
        };
        if payload.is_null() {
            return std::ptr::null_mut();
        }
        let Ok(bytes) = env.convert_byte_array(&payload) else {
            return std::ptr::null_mut();
        };
        match ops::dispatch_bytes(&op_str, &bytes) {
            Ok(out) => env
                .byte_array_from_slice(&out)
                .map(JByteArray::into_raw)
                .unwrap_or(std::ptr::null_mut()),
            Err(_) => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}
