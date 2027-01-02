//! Pure-Rust async ADB smart-socket wire protocol (`127.0.0.1:5037`).
//!
//! Reference: Android `platform/packages/modules/adb/OVERVIEW.TXT` & `SERVICES.TXT`.
//! Framing: 4-hex-digit ASCII length prefix + command bytes -> `OKAY` or `FAIL<4-hex-len><msg>`.

use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Hard ceiling on single binary ADB payloads such as raw PNG screencaps (32 MiB).
pub const MAX_BINARY_PAYLOAD_BYTES: usize = 32 * 1024 * 1024;
/// Hard ceiling on text shell/XML/logcat responses (8 MiB).
pub const MAX_TEXT_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
/// ADB `sync:SEND` chunk limit (64 KiB per protocol spec).
const SYNC_CHUNK_MAX: usize = 64 * 1024;

/// Metadata returned by native binary ADB `sync:STAT` (zero shell fork).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncStat {
    pub mode: u32,
    pub size: u32,
    pub mtime: u32,
}

impl SyncStat {
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        (self.mode & 0o170000) == 0o040000
    }

    #[must_use]
    pub const fn is_file(&self) -> bool {
        (self.mode & 0o170000) == 0o100000
    }
}

/// Directory entry returned by native binary ADB `sync:LIST` (zero shell fork).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncDirEntry {
    pub name: String,
    pub mode: u32,
    pub size: u32,
    pub mtime: u32,
}

#[derive(Debug, Error)]
pub enum AdbError {
    #[error("could not connect to ADB server at {addr}: {source}")]
    Connect {
        addr: String,
        #[source]
        source: std::io::Error,
    },
    #[error("ADB I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ADB command timed out after {timeout_ms} ms")]
    Timeout { timeout_ms: u64 },
    #[error("ADB server rejected command: {0}")]
    ProtocolFail(String),
    #[error("malformed ADB wire response: {0}")]
    MalformedResponse(String),
    #[error("ADB payload exceeded safety cap of {limit} bytes")]
    PayloadTooLarge { limit: usize },
    #[error("local file error: {0}")]
    LocalFile(String),
    #[error("ADB helper command failed: {0}")]
    HelperFailed(String),
}

/// Resolves the preferred `adb` binary, prioritizing Android SDK `platform-tools/adb`
/// over older distro `/usr/bin/adb` packages (which often break Wireless ADB pairing).
#[must_use]
pub fn resolve_adb_binary() -> String {
    let mut candidates = Vec::new();
    for env_key in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Ok(sdk) = std::env::var(env_key) {
            if !sdk.trim().is_empty() {
                candidates.push(std::path::PathBuf::from(sdk).join("platform-tools/adb"));
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(std::path::PathBuf::from(home).join("Android/Sdk/platform-tools/adb"));
    }
    for path in candidates {
        if path.is_file() {
            return path.to_string_lossy().into_owned();
        }
    }
    "adb".to_string()
}

/// Low-level connection factory for the local ADB smart-socket server.
#[derive(Debug, Clone)]
pub struct AdbWire {
    pub host: String,
    pub port: u16,
    pub connect_timeout: Duration,
    pub command_timeout: Duration,
    pub auto_start_server: bool,
}

impl AdbWire {
    #[must_use]
    pub fn new(
        host: impl Into<String>,
        port: u16,
        connect_timeout: Duration,
        command_timeout: Duration,
        auto_start_server: bool,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            connect_timeout,
            command_timeout,
            auto_start_server,
        }
    }

    #[must_use]
    pub fn addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Opens a fresh TCP connection to the ADB server (auto-starting local `adb` once if enabled).
    pub async fn connect_stream(&self) -> Result<TcpStream, AdbError> {
        let addr = self.addr();
        match timeout(self.connect_timeout, TcpStream::connect(&addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                Ok(stream)
            }
            Ok(Err(err))
                if self.auto_start_server
                    && (self.host == "127.0.0.1" || self.host == "localhost") =>
            {
                // Best-effort bounded start of local ADB server, then retry TCP connect once.
                let _ = tokio::task::spawn_blocking(|| {
                    let adb_bin = resolve_adb_binary();
                    papz_mobile_core::run_cmd(&adb_bin, &["start-server"], None, 10)
                })
                .await;
                match timeout(self.connect_timeout, TcpStream::connect(&addr)).await {
                    Ok(Ok(stream)) => {
                        let _ = stream.set_nodelay(true);
                        Ok(stream)
                    }
                    Ok(Err(e2)) => Err(AdbError::Connect { addr, source: e2 }),
                    Err(_) => Err(AdbError::Connect { addr, source: err }),
                }
            }
            Ok(Err(source)) => Err(AdbError::Connect { addr, source }),
            Err(_) => Err(AdbError::Timeout {
                timeout_ms: self.connect_timeout.as_millis() as u64,
            }),
        }
    }

    /// Sends a `host:*` query that returns a 4-hex-length-prefixed UTF-8 payload.
    pub async fn host_query(&self, cmd: &str) -> Result<String, AdbError> {
        let mut stream = self.connect_stream().await?;
        self.with_timeout(async {
            send_command(&mut stream, cmd).await?;
            read_status(&mut stream).await?;
            read_length_prefixed_string(&mut stream, MAX_TEXT_PAYLOAD_BYTES).await
        })
        .await
    }

    /// Sends a `host:*` command that returns only `OKAY` (no trailing length-prefixed payload).
    pub async fn host_command_ok(&self, cmd: &str) -> Result<(), AdbError> {
        let mut stream = self.connect_stream().await?;
        self.with_timeout(async {
            send_command(&mut stream, cmd).await?;
            read_status(&mut stream).await
        })
        .await
    }

    /// Sends a `host-serial:<serial>:forward:...` command that returns two `OKAY` statuses
    /// (transport selection + forward setup) followed by a 4-hex-length-prefixed payload.
    pub async fn host_double_okay_query(&self, cmd: &str) -> Result<String, AdbError> {
        let mut stream = self.connect_stream().await?;
        self.with_timeout(async {
            send_command(&mut stream, cmd).await?;
            read_status(&mut stream).await?;
            read_status(&mut stream).await?;
            read_length_prefixed_string(&mut stream, MAX_TEXT_PAYLOAD_BYTES).await
        })
        .await
    }

    /// Sends a `host-serial:<serial>:*` command that returns two `OKAY` statuses and no payload.
    pub async fn host_double_okay_cmd(&self, cmd: &str) -> Result<(), AdbError> {
        let mut stream = self.connect_stream().await?;
        self.with_timeout(async {
            send_command(&mut stream, cmd).await?;
            read_status(&mut stream).await?;
            read_status(&mut stream).await
        })
        .await
    }

    /// Opens a transport stream switched to `serial`, sends `service`, and reads raw bytes until EOF.
    pub async fn device_service_bytes(
        &self,
        serial: &str,
        service: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, AdbError> {
        let mut stream = self.connect_stream().await?;
        self.with_timeout(async {
            select_transport(&mut stream, serial).await?;
            send_command(&mut stream, service).await?;
            read_status(&mut stream).await?;
            read_to_end_capped(&mut stream, max_bytes).await
        })
        .await
    }

    /// Opens a transport stream switched to `serial`, runs `service`, and decodes UTF-8 output.
    pub async fn device_service_string(
        &self,
        serial: &str,
        service: &str,
    ) -> Result<String, AdbError> {
        let bytes = self
            .device_service_bytes(serial, service, MAX_TEXT_PAYLOAD_BYTES)
            .await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Sends a device-transport command (e.g. `reverse:forward:...` / `reverse:killforward:...`)
    /// that returns two `OKAY` statuses (service open + reverse setup) and no payload.
    pub async fn device_double_okay_cmd(
        &self,
        serial: &str,
        service: &str,
    ) -> Result<(), AdbError> {
        let mut stream = self.connect_stream().await?;
        self.with_timeout(async {
            select_transport(&mut stream, serial).await?;
            send_command(&mut stream, service).await?;
            read_status(&mut stream).await?;
            read_status(&mut stream).await
        })
        .await
    }

    /// Sends a device-transport command (e.g. `reverse:forward:tcp:0;tcp:<local>`) returning two
    /// `OKAY` statuses followed by a 4-hex-length-prefixed string payload.
    pub async fn device_double_okay_query(
        &self,
        serial: &str,
        service: &str,
    ) -> Result<String, AdbError> {
        let mut stream = self.connect_stream().await?;
        self.with_timeout(async {
            select_transport(&mut stream, serial).await?;
            send_command(&mut stream, service).await?;
            read_status(&mut stream).await?;
            read_status(&mut stream).await?;
            read_length_prefixed_string(&mut stream, MAX_TEXT_PAYLOAD_BYTES).await
        })
        .await
    }

    /// Sends a device-transport command (e.g. `reverse:list-forward`) returning one `OKAY` status
    /// followed by a 4-hex-length-prefixed string payload.
    pub async fn device_length_prefixed_query(
        &self,
        serial: &str,
        service: &str,
    ) -> Result<String, AdbError> {
        let mut stream = self.connect_stream().await?;
        self.with_timeout(async {
            select_transport(&mut stream, serial).await?;
            send_command(&mut stream, service).await?;
            read_status(&mut stream).await?;
            read_length_prefixed_string(&mut stream, MAX_TEXT_PAYLOAD_BYTES).await
        })
        .await
    }

    /// Opens an abstract UNIX socket (`localabstract:<socket_name>`) on `serial`, sends `request`,
    /// and reads the framed helper reply: 1-byte status (`0`=OK, `1`=ERR) + 4-byte BE length + body.
    pub async fn device_abstract_exchange(
        &self,
        serial: &str,
        socket_name: &str,
        request: &[u8],
        max_bytes: usize,
    ) -> Result<(bool, Vec<u8>), AdbError> {
        let mut stream = self.connect_stream().await?;
        self.with_timeout(async {
            select_transport(&mut stream, serial).await?;
            send_command(&mut stream, &format!("localabstract:{socket_name}")).await?;
            read_status(&mut stream).await?;
            stream.write_all(request).await?;
            stream.flush().await?;

            let mut hdr = [0u8; 5];
            stream.read_exact(&mut hdr).await?;
            let ok = hdr[0] == 0;
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            if len > max_bytes {
                return Err(AdbError::PayloadTooLarge { limit: max_bytes });
            }
            let mut body = vec![0u8; len];
            if len > 0 {
                stream.read_exact(&mut body).await?;
            }
            Ok((ok, body))
        })
        .await
    }

    /// Pushes in-memory bytes to `remote_path` on the device using native ADB `sync:SEND`.
    pub async fn sync_push_bytes(
        &self,
        serial: &str,
        data: &[u8],
        remote_path: &str,
        mode: u32,
    ) -> Result<u64, AdbError> {
        let total = data.len() as u64;
        let mtime = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);

        let mut stream = self.connect_stream().await?;
        let push_timeout = self.command_timeout.saturating_mul(4);
        timeout(push_timeout, async {
            select_transport(&mut stream, serial).await?;
            send_command(&mut stream, "sync:").await?;
            read_status(&mut stream).await?;

            let spec = format!("{remote_path},{mode}");
            let spec_bytes = spec.as_bytes();
            let mut header = Vec::with_capacity(8 + spec_bytes.len());
            header.extend_from_slice(b"SEND");
            header.extend_from_slice(&(spec_bytes.len() as u32).to_le_bytes());
            header.extend_from_slice(spec_bytes);
            stream.write_all(&header).await?;

            for chunk in data.chunks(SYNC_CHUNK_MAX) {
                stream.write_all(b"DATA").await?;
                stream
                    .write_all(&(chunk.len() as u32).to_le_bytes())
                    .await?;
                stream.write_all(chunk).await?;
            }

            stream.write_all(b"DONE").await?;
            stream.write_all(&mtime.to_le_bytes()).await?;
            stream.flush().await?;

            let mut resp = [0u8; 4];
            stream.read_exact(&mut resp).await?;
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).await?;
            let msg_len = u32::from_le_bytes(len_buf) as usize;
            if &resp == b"OKAY" {
                Ok(total)
            } else if &resp == b"FAIL" {
                let capped = msg_len.min(4096);
                let mut err_buf = vec![0u8; capped];
                stream.read_exact(&mut err_buf).await?;
                Err(AdbError::ProtocolFail(
                    String::from_utf8_lossy(&err_buf).into_owned(),
                ))
            } else {
                Err(AdbError::MalformedResponse(format!(
                    "unexpected sync reply: {:?}",
                    String::from_utf8_lossy(&resp)
                )))
            }
        })
        .await
        .map_err(|_| AdbError::Timeout {
            timeout_ms: push_timeout.as_millis() as u64,
        })?
    }

    /// Pushes a local file to `remote_path` on the device using the native ADB `sync:SEND` protocol.
    pub async fn sync_push_file(
        &self,
        serial: &str,
        local_path: &Path,
        remote_path: &str,
        mode: u32,
    ) -> Result<u64, AdbError> {
        let data = tokio::fs::read(local_path)
            .await
            .map_err(|e| AdbError::LocalFile(format!("{}: {e}", local_path.display())))?;
        self.sync_push_bytes(serial, &data, remote_path, mode).await
    }

    /// Pulls a remote file from the device using the native ADB `sync:RECV` protocol.
    /// Enforces `max_bytes` to prevent OOM on runaway files.
    pub async fn sync_pull_bytes(
        &self,
        serial: &str,
        remote_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, AdbError> {
        let mut stream = self.connect_stream().await?;
        let pull_timeout = self.command_timeout.saturating_mul(4);
        timeout(pull_timeout, async {
            select_transport(&mut stream, serial).await?;
            send_command(&mut stream, "sync:").await?;
            read_status(&mut stream).await?;

            let path_bytes = remote_path.as_bytes();
            let mut req = Vec::with_capacity(8 + path_bytes.len());
            req.extend_from_slice(b"RECV");
            req.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
            req.extend_from_slice(path_bytes);
            stream.write_all(&req).await?;
            stream.flush().await?;

            let mut out = Vec::with_capacity(64 * 1024);
            loop {
                let mut tag = [0u8; 4];
                stream.read_exact(&mut tag).await?;
                let mut len_buf = [0u8; 4];
                stream.read_exact(&mut len_buf).await?;
                let chunk_len = u32::from_le_bytes(len_buf) as usize;
                match &tag {
                    b"DATA" => {
                        if out.len() + chunk_len > max_bytes {
                            return Err(AdbError::PayloadTooLarge { limit: max_bytes });
                        }
                        let start = out.len();
                        out.resize(start + chunk_len, 0);
                        stream.read_exact(&mut out[start..]).await?;
                    }
                    b"DONE" => break,
                    b"FAIL" => {
                        let capped = chunk_len.min(4096);
                        let mut err_buf = vec![0u8; capped];
                        stream.read_exact(&mut err_buf).await?;
                        return Err(AdbError::ProtocolFail(
                            String::from_utf8_lossy(&err_buf).into_owned(),
                        ));
                    }
                    other => {
                        return Err(AdbError::MalformedResponse(format!(
                            "unexpected sync RECV tag: {:?}",
                            String::from_utf8_lossy(other)
                        )));
                    }
                }
            }
            Ok(out)
        })
        .await
        .map_err(|_| AdbError::Timeout {
            timeout_ms: pull_timeout.as_millis() as u64,
        })?
    }

    /// Streams a remote file directly to `local_path` over native ADB `sync:RECV` via a sibling
    /// temp file + atomic rename, avoiding RAM buffering for large recordings.
    pub async fn sync_pull_to_file(
        &self,
        serial: &str,
        remote_path: &str,
        local_path: &Path,
        max_bytes: usize,
        min_bytes: usize,
    ) -> Result<usize, AdbError> {
        let parent = local_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| AdbError::LocalFile(format!("{}: {e}", parent.display())))?;

        let rand_suffix = &papz_mobile_core::sha256_hex(&papz_mobile_core::random_bytes_32())[..12];
        let fname = local_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");
        let tmp_path = parent.join(format!(".{fname}.{rand_suffix}.tmp"));

        let pull_timeout = self
            .command_timeout
            .saturating_mul(8)
            .max(Duration::from_secs(120));

        let stream_res: Result<usize, AdbError> = async {
            let mut opts = tokio::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                opts.mode(0o644);
            }
            let mut file = opts
                .open(&tmp_path)
                .await
                .map_err(|e| AdbError::LocalFile(format!("{}: {e}", tmp_path.display())))?;

            let mut stream = self.connect_stream().await?;
            let total = timeout(pull_timeout, async {
                select_transport(&mut stream, serial).await?;
                send_command(&mut stream, "sync:").await?;
                read_status(&mut stream).await?;

                let path_bytes = remote_path.as_bytes();
                let mut req = Vec::with_capacity(8 + path_bytes.len());
                req.extend_from_slice(b"RECV");
                req.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
                req.extend_from_slice(path_bytes);
                stream.write_all(&req).await?;
                stream.flush().await?;

                let mut buf = vec![0u8; SYNC_CHUNK_MAX];
                let mut total: usize = 0;
                loop {
                    let mut tag = [0u8; 4];
                    stream.read_exact(&mut tag).await?;
                    let mut len_buf = [0u8; 4];
                    stream.read_exact(&mut len_buf).await?;
                    let chunk_len = u32::from_le_bytes(len_buf) as usize;
                    match &tag {
                        b"DATA" => {
                            if total.saturating_add(chunk_len) > max_bytes {
                                return Err(AdbError::PayloadTooLarge { limit: max_bytes });
                            }
                            if buf.len() < chunk_len {
                                buf.resize(chunk_len, 0);
                            }
                            stream.read_exact(&mut buf[..chunk_len]).await?;
                            file.write_all(&buf[..chunk_len]).await.map_err(|e| {
                                AdbError::LocalFile(format!("{}: {e}", tmp_path.display()))
                            })?;
                            total += chunk_len;
                        }
                        b"DONE" => break,
                        b"FAIL" => {
                            let capped = chunk_len.min(4096);
                            let mut err_buf = vec![0u8; capped];
                            stream.read_exact(&mut err_buf).await?;
                            return Err(AdbError::ProtocolFail(
                                String::from_utf8_lossy(&err_buf).into_owned(),
                            ));
                        }
                        other => {
                            return Err(AdbError::MalformedResponse(format!(
                                "unexpected sync RECV tag: {:?}",
                                String::from_utf8_lossy(other)
                            )));
                        }
                    }
                }
                file.flush()
                    .await
                    .map_err(|e| AdbError::LocalFile(format!("{}: {e}", tmp_path.display())))?;
                file.sync_all()
                    .await
                    .map_err(|e| AdbError::LocalFile(format!("{}: {e}", tmp_path.display())))?;
                Ok(total)
            })
            .await
            .map_err(|_| AdbError::Timeout {
                timeout_ms: pull_timeout.as_millis() as u64,
            })??;

            if total < min_bytes {
                return Err(AdbError::MalformedResponse(format!(
                    "pulled file is empty or truncated ({total} bytes, expected >= {min_bytes})"
                )));
            }
            drop(file);
            tokio::fs::rename(&tmp_path, local_path)
                .await
                .map_err(|e| AdbError::LocalFile(format!("{}: {e}", local_path.display())))?;
            Ok(total)
        }
        .await;

        if stream_res.is_err() {
            let _ = tokio::fs::remove_file(&tmp_path).await;
        }
        stream_res
    }

    /// Opens a persistent stream to `localabstract:<socket_name>` on `serial` (for keep-alive pooling).
    pub async fn device_abstract_connect(
        &self,
        serial: &str,
        socket_name: &str,
    ) -> Result<TcpStream, AdbError> {
        let mut stream = self.connect_stream().await?;
        self.with_timeout(async {
            select_transport(&mut stream, serial).await?;
            send_command(&mut stream, &format!("localabstract:{socket_name}")).await?;
            read_status(&mut stream).await?;
            Ok::<(), AdbError>(())
        })
        .await?;
        Ok(stream)
    }

    /// Queries remote path metadata via native binary ADB `sync:STAT` (zero shell fork).
    /// Returns `Ok(None)` when the path does not exist (`mode == 0 && size == 0 && mtime == 0`).
    pub async fn sync_stat(
        &self,
        serial: &str,
        remote_path: &str,
    ) -> Result<Option<SyncStat>, AdbError> {
        let mut stream = self.connect_stream().await?;
        self.with_timeout(async {
            select_transport(&mut stream, serial).await?;
            send_command(&mut stream, "sync:").await?;
            read_status(&mut stream).await?;

            let pbytes = remote_path.as_bytes();
            let mut req = Vec::with_capacity(8 + pbytes.len());
            req.extend_from_slice(b"STAT");
            req.extend_from_slice(&(pbytes.len() as u32).to_le_bytes());
            req.extend_from_slice(pbytes);
            stream.write_all(&req).await?;
            stream.flush().await?;

            let mut resp = [0u8; 16];
            stream.read_exact(&mut resp).await?;
            if &resp[0..4] != b"STAT" {
                return Err(AdbError::MalformedResponse(format!(
                    "expected sync STAT reply, got {:?}",
                    String::from_utf8_lossy(&resp[0..4])
                )));
            }
            let mode = u32::from_le_bytes([resp[4], resp[5], resp[6], resp[7]]);
            let size = u32::from_le_bytes([resp[8], resp[9], resp[10], resp[11]]);
            let mtime = u32::from_le_bytes([resp[12], resp[13], resp[14], resp[15]]);
            if mode == 0 && size == 0 && mtime == 0 {
                Ok(None)
            } else {
                Ok(Some(SyncStat { mode, size, mtime }))
            }
        })
        .await
    }

    /// Lists a remote Android directory via native binary ADB `sync:LIST` (zero shell fork).
    pub async fn sync_list(
        &self,
        serial: &str,
        remote_dir: &str,
    ) -> Result<Vec<SyncDirEntry>, AdbError> {
        let mut stream = self.connect_stream().await?;
        self.with_timeout(async {
            select_transport(&mut stream, serial).await?;
            send_command(&mut stream, "sync:").await?;
            read_status(&mut stream).await?;

            let pbytes = remote_dir.as_bytes();
            let mut req = Vec::with_capacity(8 + pbytes.len());
            req.extend_from_slice(b"LIST");
            req.extend_from_slice(&(pbytes.len() as u32).to_le_bytes());
            req.extend_from_slice(pbytes);
            stream.write_all(&req).await?;
            stream.flush().await?;

            let mut entries = Vec::new();
            loop {
                let mut hdr = [0u8; 20];
                stream.read_exact(&mut hdr).await?;
                match &hdr[0..4] {
                    b"DENT" => {
                        let mode = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                        let size = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                        let mtime = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
                        let name_len = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as usize;
                        if name_len > 4096 {
                            return Err(AdbError::PayloadTooLarge { limit: 4096 });
                        }
                        let mut name_buf = vec![0u8; name_len];
                        if name_len > 0 {
                            stream.read_exact(&mut name_buf).await?;
                        }
                        let name = String::from_utf8_lossy(&name_buf).into_owned();
                        if name != "." && name != ".." {
                            entries.push(SyncDirEntry {
                                name,
                                mode,
                                size,
                                mtime,
                            });
                        }
                    }
                    b"DONE" => break,
                    b"FAIL" => {
                        let msg_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                        let mut extra = vec![0u8; msg_len.min(4096)];
                        let already = 12usize.min(extra.len());
                        extra[..already].copy_from_slice(&hdr[8..8 + already]);
                        if extra.len() > already {
                            stream.read_exact(&mut extra[already..]).await?;
                        }
                        return Err(AdbError::ProtocolFail(
                            String::from_utf8_lossy(&extra).into_owned(),
                        ));
                    }
                    other => {
                        return Err(AdbError::MalformedResponse(format!(
                            "unexpected sync LIST tag: {:?}",
                            String::from_utf8_lossy(other)
                        )));
                    }
                }
            }
            Ok(entries)
        })
        .await
    }

    /// Streams an APK directly from host disk into Android's `PackageInstaller` via native ADB
    /// `exec:cmd package install -r -t [-g] -S <size>` (zero `/data/local/tmp` flash copy!).
    pub async fn exec_stream_install_apk(
        &self,
        serial: &str,
        local_apk: &Path,
        grant_permissions: bool,
    ) -> Result<String, AdbError> {
        let meta = tokio::fs::metadata(local_apk)
            .await
            .map_err(|e| AdbError::LocalFile(format!("{}: {e}", local_apk.display())))?;
        let apk_size = meta.len();
        if apk_size == 0 {
            return Err(AdbError::LocalFile("APK file is empty".to_string()));
        }
        let mut file = tokio::fs::File::open(local_apk)
            .await
            .map_err(|e| AdbError::LocalFile(format!("{}: {e}", local_apk.display())))?;

        let flags = if grant_permissions { "-r -t -g" } else { "-r -t" };
        let service = format!("exec:cmd package install {flags} -S {apk_size}");
        let mut stream = self.connect_stream().await?;
        let install_timeout = self
            .command_timeout
            .saturating_mul(6)
            .max(Duration::from_secs(90));

        timeout(install_timeout, async {
            select_transport(&mut stream, serial).await?;
            send_command(&mut stream, &service).await?;
            read_status(&mut stream).await?;

            // Stream APK in 64 KiB chunks directly into PackageInstaller stdin.
            let mut buf = vec![0u8; SYNC_CHUNK_MAX];
            loop {
                let n = file
                    .read(&mut buf)
                    .await
                    .map_err(|e| AdbError::LocalFile(format!("{}: {e}", local_apk.display())))?;
                if n == 0 {
                    break;
                }
                stream.write_all(&buf[..n]).await?;
            }
            stream.flush().await?;
            let _ = stream.shutdown().await;

            let out = read_to_end_capped(&mut stream, 64 * 1024).await?;
            let text = String::from_utf8_lossy(&out).trim().to_string();
            if text.contains("Success") {
                Ok(text)
            } else {
                Err(AdbError::ProtocolFail(if text.is_empty() {
                    "streaming package install returned empty output".to_string()
                } else {
                    text
                }))
            }
        })
        .await
        .map_err(|_| AdbError::Timeout {
            timeout_ms: install_timeout.as_millis() as u64,
        })?
    }

    async fn with_timeout<F, T>(&self, fut: F) -> Result<T, AdbError>
    where
        F: std::future::Future<Output = Result<T, AdbError>>,
    {
        timeout(self.command_timeout, fut)
            .await
            .map_err(|_| AdbError::Timeout {
                timeout_ms: self.command_timeout.as_millis() as u64,
            })?
    }
}

async fn select_transport(stream: &mut TcpStream, serial: &str) -> Result<(), AdbError> {
    let cmd = format!("host:transport:{serial}");
    send_command(stream, &cmd).await?;
    read_status(stream).await
}

async fn send_command(stream: &mut TcpStream, cmd: &str) -> Result<(), AdbError> {
    let len = cmd.len();
    if len > 0xFFFF {
        return Err(AdbError::MalformedResponse(
            "ADB command exceeds 65535-byte smart-socket frame limit".to_string(),
        ));
    }
    let framed = format!("{len:04x}{cmd}");
    stream.write_all(framed.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_status(stream: &mut TcpStream) -> Result<(), AdbError> {
    let mut status = [0u8; 4];
    stream.read_exact(&mut status).await?;
    match &status {
        b"OKAY" => Ok(()),
        b"FAIL" => {
            let msg = read_length_prefixed_string(stream, 16 * 1024).await?;
            Err(AdbError::ProtocolFail(msg))
        }
        other => Err(AdbError::MalformedResponse(format!(
            "expected OKAY/FAIL, got {:?}",
            String::from_utf8_lossy(other)
        ))),
    }
}

async fn read_length_prefixed_string(
    stream: &mut TcpStream,
    max_bytes: usize,
) -> Result<String, AdbError> {
    let mut len_hex = [0u8; 4];
    stream.read_exact(&mut len_hex).await?;
    let hex_str = std::str::from_utf8(&len_hex)
        .map_err(|_| AdbError::MalformedResponse("non-UTF8 hex length".to_string()))?;
    let len = usize::from_str_radix(hex_str, 16)
        .map_err(|_| AdbError::MalformedResponse(format!("invalid hex length: {hex_str:?}")))?;
    if len > max_bytes {
        return Err(AdbError::PayloadTooLarge { limit: max_bytes });
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(String::from_utf8_lossy(&payload).into_owned())
}

async fn read_to_end_capped(stream: &mut TcpStream, max_bytes: usize) -> Result<Vec<u8>, AdbError> {
    let mut out = Vec::with_capacity(4096);
    // Heap-allocate the 16 KiB scratch buffer to keep nested async state machines off the stack.
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if out.len() + n > max_bytes {
            return Err(AdbError::PayloadTooLarge { limit: max_bytes });
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}
