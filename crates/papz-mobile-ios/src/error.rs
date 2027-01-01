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

    /// Host-side iOS protocol error returned by the optional `idevice` adapter layer.
    #[error("iOS host stack error ({context}): {message}")]
    HostStack {
        context: &'static str,
        message: String,
    },
}

impl IosError {
    /// Returns a consistent diagnostic error when a runtime `idevice-host` operation is invoked
    /// without `--features idevice-host` compiled in.
    #[must_use]
    pub fn idevice_host_disabled(operation: &str) -> Self {
        Self::Unsupported(format!(
            "{operation} requires the `idevice-host` Cargo feature (rebuild with `--features idevice-host`)"
        ))
    }

    /// Maps an `idevice::IdeviceError` into [`IosError`] while preserving timeout and
    /// `usbmuxd`-availability semantics.
    #[cfg(feature = "idevice-host")]
    pub(crate) fn from_idevice(context: &'static str, err: idevice::IdeviceError) -> Self {
        match err {
            idevice::IdeviceError::Socket(io_err)
                if io_err.kind() == std::io::ErrorKind::TimedOut =>
            {
                Self::Timeout(format!("{context}: {io_err}"))
            }
            idevice::IdeviceError::Socket(io_err) => Self::Io(io_err),
            idevice::IdeviceError::XcTestTimeout(secs) => {
                Self::Timeout(format!("{context}: XCTest timed out after {secs:.1}s"))
            }
            idevice::IdeviceError::TestRunnerTimeout => {
                Self::Timeout(format!("{context}: test runner timed out"))
            }
            idevice::IdeviceError::Usbmuxd(usbmux_err) => {
                Self::UsbmuxdUnavailable(format!("{context}: {usbmux_err}"))
            }
            other => Self::HostStack {
                context,
                message: other.to_string(),
            },
        }
    }
}
