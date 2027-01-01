//! Error types for the pure-Rust `papz-mobile-ios` backend.

use thiserror::Error;

/// Unified error type across `usbmuxd`, `lockdownd`, RSD/DDI, `simctl`, and the Papz iOS runner.
#[derive(Debug, Error)]
pub enum IosError {
    /// Local `usbmuxd` daemon socket or TCP endpoint is unavailable or not running.
    #[error("usbmuxd unavailable: {0}")]
    UsbmuxdUnavailable(String),

    /// Underlying socket or filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Network, IPC, or subprocess operation exceeded its deadline.
    #[error("operation timed out: {0}")]
    Timeout(String),

    /// XML plist parsing or encoding failed.
    #[error("plist error: {0}")]
    Plist(String),

    /// Wire protocol framing or response schema error.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// `lockdownd` returned a structured error code (e.g. `PasswordProtected`, `InvalidService`).
    #[error("lockdownd error: {error}")]
    Lockdown { error: String },

    /// `xcrun simctl` is unavailable (non-macOS host or Xcode CLI tools absent).
    #[error("simctl unavailable: {0}")]
    SimctlUnavailable(String),

    /// `xcrun simctl` exited with a non-zero status code.
    #[error("simctl '{command}' failed (exit {code}): {stderr}")]
    SimctlCommand {
        command: String,
        code: i32,
        stderr: String,
    },

    /// `PapzIosRunner` companion HTTP server could not be reached.
    #[error("PapzIosRunner unavailable: {0}")]
    RunnerUnavailable(String),

    /// `PapzIosRunner` responded with a non-success HTTP status code.
    #[error("PapzIosRunner returned HTTP {status}: {body}")]
    RunnerHttp { status: u16, body: String },

    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Requested capability is unsupported on the bound iOS target or OS version.
    #[error("unsupported on this iOS target: {0}")]
    Unsupported(String),
}
