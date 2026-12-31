//! Pure-Rust `#![forbid(unsafe_code)]` OS helpers: exclusive RAII lockfiles and bounded
//! external subprocess execution (used for `adb start-server` / `adb pair`).

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Output returned by [`run_cmd`].
#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

impl CmdOutput {
    #[must_use]
    pub const fn success(&self) -> bool {
        !self.timed_out && self.code == 0
    }
}

/// Runs a subprocess without a shell, enforcing a wall-clock timeout in seconds.
pub fn run_cmd(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    timeout_secs: u64,
) -> Result<CmdOutput, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn '{program}': {e}"))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = stdout_pipe.take() {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = stderr_pipe.take() {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("wait error for '{program}': {e}")),
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    let code = status.and_then(|s| s.code()).unwrap_or(-1);
    Ok(CmdOutput {
        code,
        stdout,
        stderr,
        timed_out,
    })
}

/// Exclusive non-blocking RAII file lock using atomic `create_new` lockfiles with stale-PID recovery.
pub struct FileLock {
    path: PathBuf,
    _file: File,
}

impl FileLock {
    /// Attempts a non-blocking exclusive lock at `path`.
    /// Returns `Ok(Some(lock))` if acquired, `Ok(None)` if held by an active process.
    pub fn try_acquire(path: &Path) -> Result<Option<Self>, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create lock dir {}: {e}", parent.display()))?;
            }
        }

        for attempt in 0..2 {
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(mut f) => {
                    let _ = writeln!(f, "{}", std::process::id());
                    return Ok(Some(Self {
                        path: path.to_path_buf(),
                        _file: f,
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // On first collision, check if the lockfile belongs to a dead PID (Unix).
                    if attempt == 0 && is_stale_lockfile(path) {
                        let _ = std::fs::remove_file(path);
                        continue;
                    }
                    return Ok(None);
                }
                Err(e) => {
                    return Err(format!("failed to open lock {}: {e}", path.display()));
                }
            }
        }
        Ok(None)
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn is_stale_lockfile(path: &Path) -> bool {
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        // Recover 0-byte lockfiles left behind by SIGKILL or prior flock-based versions.
        return std::fs::metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|age| age > Duration::from_secs(2))
            .unwrap_or(false);
    }
    let pid: u32 = match trimmed.parse() {
        Ok(p) if p > 0 => p,
        _ => return false,
    };
    if pid == std::process::id() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        !Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}
