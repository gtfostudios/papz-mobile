//! Universal LAN APK & `version.json` update server (`papz-mobile serve-apk`).
//!
//! Serves a local `.apk` plus a SHA-256-verified `version.json` manifest over local LAN
//! (enforcing a `gtfo-net` `CidrSet` allowlist on every request) so any developer can
//! sideload or test the Beta self-updater over Wi-Fi with zero cloud dependencies.

use crate::discover::detect_primary_lan_ipv4;
use crate::pairing::PairingError;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use gtfo_net::CidrSet;
use gtfo_sec::sha256_hex;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Notify;

pub const SERVE_APK_DEFAULT_PORT: u16 = 8468;
const MAX_APK_BYTES: usize = 200 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ServeApkOptions {
    pub apk_path: PathBuf,
    pub bind_addr: String,
    pub version_code: u32,
    pub version_name: String,
    pub release_notes: String,
    pub allowed_cidrs: Vec<String>,
    /// Optional shutdown hook (mainly for automated tests).
    pub shutdown: Option<Arc<Notify>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version_code: u32,
    pub version_name: String,
    pub apk_url: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub release_notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServeApkInfo {
    pub bind_addr: String,
    pub lan_ip: String,
    pub port: u16,
    pub landing_url: String,
    pub feed_url: String,
    pub apk_url: String,
    pub apk_filename: String,
    pub version_code: u32,
    pub version_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub allowed_cidrs: Vec<String>,
}

struct ServeApkState {
    cidrs: CidrSet,
    apk_bytes: Arc<Vec<u8>>,
    apk_filename: String,
    manifest: UpdateManifest,
}

fn default_lan_cidrs() -> Vec<String> {
    vec![
        "127.0.0.1/32".to_string(),
        "::1/128".to_string(),
        "10.0.0.0/8".to_string(),
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
    ]
}

fn check_peer_allowed(cidrs: &CidrSet, peer: SocketAddr) -> bool {
    let ip = match peer.ip() {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    cidrs.contains(ip)
}

async fn handle_index(
    State(st): State<Arc<ServeApkState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if !check_peer_allowed(&st.cidrs, peer) {
        return (StatusCode::FORBIDDEN, "Peer IP outside allowed LAN CIDRs").into_response();
    }
    let m = &st.manifest;
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Papz Mobile Beta v{ver}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background:#0b1120; color:#e2e8f0; margin:0; padding:24px; }}
    .card {{ max-width:520px; margin:24px auto; background:#111827; border:1px solid #1e293b; border-radius:16px; padding:24px; }}
    h1 {{ margin:0 0 8px; font-size:22px; color:#38bdf8; }}
    .meta {{ font-family: ui-monospace, monospace; font-size:12px; color:#94a3b8; word-break:break-all; }}
    a.btn {{ display:block; text-align:center; background:#0284c7; color:#fff; text-decoration:none; font-weight:700; padding:14px 18px; border-radius:12px; margin:18px 0; }}
    code {{ background:#1e293b; padding:2px 6px; border-radius:6px; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Papz Mobile Beta v{ver}</h1>
    <p>Build <code>#{code}</code> · {kb} KB</p>
    <a class="btn" href="/{fname}">Download APK ({fname})</a>
    <p class="meta"><strong>SHA-256:</strong> {sha}</p>
    <p class="meta"><strong>In-App Update Feed:</strong> <code>/version.json</code></p>
  </div>
</body>
</html>"#,
        ver = html_escape(&m.version_name),
        code = m.version_code,
        kb = m.size_bytes / 1024,
        fname = html_escape(&st.apk_filename),
        sha = html_escape(&m.sha256),
    );
    Html(html).into_response()
}

async fn handle_manifest(
    State(st): State<Arc<ServeApkState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if !check_peer_allowed(&st.cidrs, peer) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "peer IP outside allowed LAN CIDRs" })),
        )
            .into_response();
    }
    Json(st.manifest.clone()).into_response()
}

async fn handle_apk(
    State(st): State<Arc<ServeApkState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if !check_peer_allowed(&st.cidrs, peer) {
        return (StatusCode::FORBIDDEN, "Peer IP outside allowed LAN CIDRs").into_response();
    }
    let disp = format!("attachment; filename=\"{}\"", st.apk_filename);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/vnd.android.package-archive".to_string()),
            (header::CONTENT_DISPOSITION, disp),
            (
                header::HeaderName::from_static("x-content-sha256"),
                st.manifest.sha256.clone(),
            ),
        ],
        st.apk_bytes.as_ref().clone(),
    )
        .into_response()
}

fn html_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Starts the LAN-CIDR-restricted APK & `version.json` update server until Ctrl-C or `shutdown`.
pub async fn run_serve_apk_server<F>(
    opts: ServeApkOptions,
    on_ready: F,
) -> Result<ServeApkInfo, PairingError>
where
    F: FnOnce(&ServeApkInfo),
{
    // 1. Load & hash APK file (bounded size check)
    let apk_bytes = tokio::fs::read(&opts.apk_path).await?;
    if apk_bytes.is_empty() {
        return Err(PairingError::Parse(format!(
            "APK file is empty: {}",
            opts.apk_path.display()
        )));
    }
    if apk_bytes.len() > MAX_APK_BYTES {
        return Err(PairingError::Parse(format!(
            "APK exceeds {} MB safety limit",
            MAX_APK_BYTES / (1024 * 1024)
        )));
    }
    let sha256 = sha256_hex(&apk_bytes);
    let size_bytes = apk_bytes.len() as u64;
    let apk_filename = "papz-mobile-beta.apk".to_string();

    // 2. Compile LAN CIDR allowlist
    let cidr_list = if opts.allowed_cidrs.is_empty() {
        default_lan_cidrs()
    } else {
        opts.allowed_cidrs.clone()
    };
    let cidrs = CidrSet::from_entries(&cidr_list)
        .map_err(|e| PairingError::Parse(format!("invalid allowed CIDR: {e}")))?;

    let manifest = UpdateManifest {
        version_code: opts.version_code,
        version_name: opts.version_name.clone(),
        apk_url: apk_filename.clone(),
        sha256: sha256.clone(),
        size_bytes,
        release_notes: opts.release_notes.clone(),
    };

    let state = Arc::new(ServeApkState {
        cidrs,
        apk_bytes: Arc::new(apk_bytes),
        apk_filename: apk_filename.clone(),
        manifest,
    });

    // 3. Bind TCP listener & emit connection coordinates
    let listener = tokio::net::TcpListener::bind(&opts.bind_addr)
        .await
        .map_err(|e| PairingError::Bind(format!("{}: {e}", opts.bind_addr)))?;
    let local_addr = listener.local_addr()?;
    let lan_ip = if local_addr.ip().is_unspecified() {
        detect_primary_lan_ipv4()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "127.0.0.1".to_string())
    } else {
        local_addr.ip().to_string()
    };
    let port = local_addr.port();

    let info = ServeApkInfo {
        bind_addr: local_addr.to_string(),
        lan_ip: lan_ip.clone(),
        port,
        landing_url: format!("http://{lan_ip}:{port}/"),
        feed_url: format!("http://{lan_ip}:{port}/version.json"),
        apk_url: format!("http://{lan_ip}:{port}/{apk_filename}"),
        apk_filename,
        version_code: opts.version_code,
        version_name: opts.version_name,
        sha256,
        size_bytes,
        allowed_cidrs: cidr_list,
    };
    on_ready(&info);

    let app = Router::new()
        .route("/", get(handle_index))
        .route("/version.json", get(handle_manifest))
        .route("/papz-mobile-beta.apk", get(handle_apk))
        .route("/app.apk", get(handle_apk))
        .with_state(state);

    let shutdown = opts.shutdown;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        if let Some(notify) = shutdown {
            notify.notified().await;
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    })
    .await
    .map_err(|e| PairingError::Bind(e.to_string()))?;

    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn serve_apk_serves_manifest_and_apk_with_sha256() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "papz-serve-apk-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let apk_path = tmp_dir.join("sample.apk");
        let payload = b"PK\x03\x04fake-apk-payload-bytes";
        std::fs::write(&apk_path, payload).unwrap();

        let notify = Arc::new(Notify::new());
        let shutdown = Arc::clone(&notify);
        let (tx, rx) = tokio::sync::oneshot::channel::<ServeApkInfo>();

        let server = tokio::spawn(run_serve_apk_server(
            ServeApkOptions {
                apk_path: apk_path.clone(),
                bind_addr: "127.0.0.1:0".to_string(),
                version_code: 9,
                version_name: "0.1.5".to_string(),
                release_notes: "test release".to_string(),
                allowed_cidrs: vec!["127.0.0.1/32".to_string()],
                shutdown: Some(shutdown),
            },
            move |info| {
                let _ = tx.send(info.clone());
            },
        ));

        let info = rx.await.expect("server ready");
        assert_eq!(info.sha256, sha256_hex(payload));
        assert_eq!(info.size_bytes, payload.len() as u64);

        let mut stream = tokio::net::TcpStream::connect(&info.bind_addr)
            .await
            .expect("connect");
        stream
            .write_all(b"GET /version.json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("200 OK"), "resp={resp}");
        assert!(resp.contains(&info.sha256), "resp={resp}");
        assert!(resp.contains("\"version_code\":9"), "resp={resp}");

        notify.notify_one();
        let _ = server.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
