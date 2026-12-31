//! `papz-mobile` — Native Rust mobile automation MCP server & three-mode QA CLI
//! (Human / `--json` / `--ai` per `AGENT_CLI_OUTPUT_STANDARD`).

#![forbid(unsafe_code)]

mod mcp;
mod session;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use mcp::{run_stdio_server, McpMode};
use papz_mobile_core::{MobileConfig, SwipeDirection};
use papz_mobile_media::{inspect_lmirec, run_watch_server, WatchOptions};
use serde_json::json;
use session::MobileSession;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    Human,
    Json,
    Ai,
}

#[derive(Debug, Parser)]
#[command(
    name = "papz-mobile",
    version,
    about = "Rust mobile automation MCP server and QA CLI for Android (USB/Wireless) and future iOS dev devices"
)]
struct Cli {
    /// Explicit TOML v1.1 config file path
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Target device serial (USB serial, Wireless IP:port, or emulator-5554)
    #[arg(long, short = 's', global = true)]
    serial: Option<String>,

    /// Enforce read-only inspection mode (blocks all taps, typing, installs, and launches)
    #[arg(long, global = true)]
    read_only: bool,

    /// Machine-readable JSON output
    #[arg(long, global = true, conflicts_with = "ai")]
    json: bool,

    /// Token-lean Agent CLI output (AGENT_CLI_OUTPUT_STANDARD)
    #[arg(long, global = true, conflicts_with = "json")]
    ai: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the stdio JSON-RPC 2.0 MCP server
    Mcp {
        /// MCP tool profile: "standard" (18 tools) or "code" (2-tool batch mode)
        #[arg(long)]
        mode: Option<String>,
    },
    /// Verify ADB daemon connectivity, active config, and attached dev devices
    Doctor,
    /// List connected USB, Wireless ADB, and Emulator devices
    Devices,
    /// Connect to a Wireless ADB dev phone (LAN CIDRs only)
    Connect {
        /// Target LAN host:port (e.g. 192.168.1.50:41889)
        address: String,
    },
    /// Disconnect a Wireless ADB dev phone
    Disconnect {
        /// Target host:port
        address: String,
    },
    /// Pair an Android 11+ Wireless Debugging phone (LAN CIDRs only)
    Pair {
        /// Pairing host:port displayed on the phone
        address: String,
        /// 6-digit pairing code
        code: String,
    },
    /// Inspect model, Android OS version, screen size, DPI, and foreground app
    Info,
    /// Capture a compact ref-addressed semantic accessibility snapshot
    Snap {
        #[arg(long)]
        all: bool,
        #[arg(long)]
        max_chars: Option<usize>,
    },
    /// Capture a downscaled WebP/PNG screenshot
    Shot {
        #[arg(long, short = 'o')]
        out: PathBuf,
        #[arg(long)]
        format: Option<String>,
        #[arg(long)]
        quality: Option<u8>,
        #[arg(long)]
        max_dimension: Option<u32>,
        #[arg(long)]
        settle: bool,
    },
    /// Capture a Set-of-Mark [1]..[N] annotated screenshot
    Annotate {
        #[arg(long, short = 'o')]
        out: PathBuf,
        #[arg(long)]
        format: Option<String>,
        #[arg(long)]
        max_dimension: Option<u32>,
        #[arg(long, default_value_t = 40)]
        max_marks: usize,
    },
    /// Tap raw (x, y) pixel coordinates (optional --long-press-ms)
    Tap {
        x: i32,
        y: i32,
        #[arg(long)]
        long_press_ms: Option<u32>,
    },
    /// Type text into the currently focused field
    Type {
        text: String,
        #[arg(long)]
        submit: bool,
    },
    /// Swipe by direction (up|down|left|right)
    Swipe {
        direction: String,
        #[arg(long, default_value_t = 300)]
        duration_ms: u32,
    },
    /// Send a hardware/navigation key (back, home, recents, enter, del, power)
    Key { key: String },
    /// Launch a package or deep-link URI
    Launch {
        #[arg(long)]
        package: Option<String>,
        #[arg(long)]
        activity: Option<String>,
        #[arg(long)]
        uri: Option<String>,
    },
    /// Force-stop a package
    Stop { package: String },
    /// Push and install a local .apk via pure-Rust ADB sync
    Install {
        apk: PathBuf,
        #[arg(long)]
        grant_permissions: bool,
    },
    /// Read recent secret-redacted logcat lines
    Logcat {
        #[arg(long, default_value_t = 80)]
        lines: usize,
        #[arg(long)]
        package: Option<String>,
        #[arg(long)]
        level: Option<String>,
    },
    /// Audit screen for <48dp touch targets, unlabeled controls, clipped bounds, and overlaps
    Audit,
    /// Compare live screen against a baseline PNG using 8x8 SSIM heatmaps
    VisualRegression {
        #[arg(long)]
        baseline: PathBuf,
        #[arg(long)]
        update_baseline: bool,
        #[arg(long)]
        heatmap: Option<PathBuf>,
        #[arg(long, default_value_t = 0.98)]
        min_ssim: f64,
    },
    /// List debuggable Android WebView / Chrome DevTools sockets for papz CDP handoff
    Webviews,
    /// Forward an Android WebView DevTools socket to a local TCP port for papz CDP inspection
    WebviewForward {
        #[arg(long)]
        socket: Option<String>,
        #[arg(long, default_value_t = 0)]
        local_port: u16,
    },
    /// Inspect a running Flutter app's live Widget tree via Dart VM Service
    FlutterTree {
        #[arg(long)]
        ws_uri: Option<String>,
        #[arg(long, default_value_t = 16)]
        max_depth: u16,
        #[arg(long, default_value_t = 150)]
        max_nodes: usize,
    },
    /// Trigger Flutter Hot Reload (or --restart reassemble) via Dart VM Service
    FlutterReload {
        #[arg(long)]
        ws_uri: Option<String>,
        #[arg(long)]
        restart: bool,
        #[arg(long)]
        force: bool,
    },
    /// Record a hardware-encoded H.264 .mp4 screen video and pull via pure-Rust ADB sync
    RecordVideo {
        #[arg(long, short = 'o')]
        out: PathBuf,
        #[arg(long, default_value_t = 8)]
        duration: u32,
        #[arg(long, default_value_t = 4_000_000)]
        bitrate: u32,
        #[arg(long)]
        size: Option<String>,
    },
    /// Start the live browser watch & human takeover server (with optional .lmirec recording)
    Watch {
        #[arg(long, default_value = "127.0.0.1:8465")]
        bind: String,
        #[arg(long, default_value_t = 4.0)]
        fps: f32,
        #[arg(long, default_value_t = 720)]
        max_dimension: u32,
        #[arg(long, default_value_t = 75)]
        quality: u8,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        record: Option<PathBuf>,
    },
    /// Inspect a secret-redacted .lmirec session recording
    ReplayInfo { file: PathBuf },
    /// Sweep light/dark themes x font scales, capturing WebP screenshots and UI audits
    QaMatrix {
        #[arg(long, short = 'o')]
        out_dir: PathBuf,
        /// Comma-separated font scales (default: 1.0,1.3)
        #[arg(long, default_value = "1.0,1.3")]
        font_scales: String,
    },
    /// Print active configuration as redacted TOML
    DumpConfig,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let env_ai = std::env::var("GTFO_OUTPUT")
        .map(|v| v.eq_ignore_ascii_case("ai"))
        .unwrap_or(false);
    let mode = if cli.json {
        OutputMode::Json
    } else if cli.ai || env_ai {
        OutputMode::Ai
    } else {
        OutputMode::Human
    };

    if let Err(err) = run(cli, mode).await {
        let full = format!("{err:#}");
        match mode {
            OutputMode::Ai => {
                let single = sanitize_field(&full);
                eprintln!("!err runtime_error: {single}");
            }
            OutputMode::Json => {
                let payload = json!({ "error": full });
                eprintln!("{}", payload);
            }
            OutputMode::Human => {
                eprintln!("error: {full}");
            }
        }
        std::process::exit(1);
    }
}

async fn run(cli: Cli, mode: OutputMode) -> Result<()> {
    let mut loaded = MobileConfig::load(cli.config.as_deref())?;
    if cli.read_only {
        loaded.config.policy.read_only = true;
    }

    if let Commands::DumpConfig = cli.command {
        println!("{}", loaded.config.dump_redacted_toml());
        return Ok(());
    }

    if let Commands::Mcp { mode: mcp_mode_arg } = cli.command {
        let effective = mcp_mode_arg
            .as_deref()
            .unwrap_or(&loaded.config.mcp.mode);
        let mcp_mode = McpMode::from_str_lossy(effective);
        let sess = Arc::new(Mutex::new(MobileSession::new(loaded.config, cli.serial)?));
        return run_stdio_server(sess, mcp_mode).await;
    }

    let mut sess = MobileSession::new(loaded.config, cli.serial)?;

    match cli.command {
        Commands::Doctor => {
            let ver = sess.adb.server_version().await.ok();
            let devices = sess.list_devices().await.unwrap_or_default();
            let online = devices
                .iter()
                .filter(|d| d.state == papz_mobile_core::DeviceState::Online)
                .count();
            let cfg_src = loaded
                .source_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "defaults".to_string());
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "adb_addr": sess.adb.addr(),
                        "adb_protocol_version": ver,
                        "config_source": cfg_src,
                        "read_only": sess.policy.read_only,
                        "devices_total": devices.len(),
                        "devices_online": online,
                        "devices": devices
                    }))?
                ),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=doctor ver={} adb={} adb_proto={} devices={} online={} ro={}",
                        env!("CARGO_PKG_VERSION"),
                        sess.adb.addr(),
                        ver.map(|v| v.to_string()).unwrap_or_else(|| "down".to_string()),
                        devices.len(),
                        online,
                        sess.policy.read_only
                    );
                    println!("#devices[{}/{}]\tserial\tplatform\ttransport\tstate\tmodel", devices.len(), devices.len());
                    for d in &devices {
                        println!(
                            "{}\t{}\t{}\t{}\t{}",
                            sanitize_field(&d.serial),
                            d.platform,
                            d.transport,
                            d.state,
                            sanitize_field(d.model.as_deref().unwrap_or("-"))
                        );
                    }
                }
                OutputMode::Human => {
                    println!("papz-mobile v{}", env!("CARGO_PKG_VERSION"));
                    println!("  config: {}", cfg_src);
                    println!(
                        "  adb:    {} (protocol: {})",
                        sess.adb.addr(),
                        ver.map(|v| v.to_string())
                            .unwrap_or_else(|| "unreachable".to_string())
                    );
                    println!("  policy: read_only={}", sess.policy.read_only);
                    println!("  devices: {} total ({} online)", devices.len(), online);
                    for d in &devices {
                        println!(
                            "    - {} [{} / {} / {}] model={}",
                            d.serial,
                            d.platform,
                            d.transport,
                            d.state,
                            d.model.as_deref().unwrap_or("-")
                        );
                    }
                }
            }
        }
        Commands::Devices => {
            let devices = sess.list_devices().await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&devices)?),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=devices total={} adb={}",
                        devices.len(),
                        sess.adb.addr()
                    );
                    println!(
                        "#devices[{}/{}]\tserial\tplatform\ttransport\tstate\tmodel",
                        devices.len(),
                        devices.len()
                    );
                    for d in &devices {
                        println!(
                            "{}\t{}\t{}\t{}\t{}",
                            sanitize_field(&d.serial),
                            d.platform,
                            d.transport,
                            d.state,
                            sanitize_field(d.model.as_deref().unwrap_or("-"))
                        );
                    }
                }
                OutputMode::Human => {
                    if devices.is_empty() {
                        println!("No connected devices.");
                    } else {
                        for d in &devices {
                            println!(
                                "{:<24} {:<8} {:<10} {:<12} {}",
                                d.serial,
                                d.platform,
                                d.transport,
                                d.state,
                                d.model.as_deref().unwrap_or("-")
                            );
                        }
                    }
                }
            }
        }
        Commands::Connect { address } => {
            let reply = sess.connect_wireless(&address).await?;
            print_simple(mode, "connect", &reply, json!({ "address": address, "reply": reply }))?;
        }
        Commands::Disconnect { address } => {
            let reply = sess.disconnect_wireless(&address).await?;
            print_simple(mode, "disconnect", &reply, json!({ "address": address, "reply": reply }))?;
        }
        Commands::Pair { address, code } => {
            let reply = sess.pair_wireless(&address, &code).await?;
            print_simple(mode, "pair", &reply, json!({ "address": address, "reply": reply }))?;
        }
        Commands::Info => {
            let details = sess.probe_details(None).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&details)?),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=info serial={} os={} api={} screen={}x{} dpi={} pkg={}",
                        sanitize_field(&details.info.serial),
                        sanitize_field(details.os_version.as_deref().unwrap_or("-")),
                        details.api_level.map(|v| v.to_string()).unwrap_or_else(|| "-".to_string()),
                        details.screen_width.unwrap_or(0),
                        details.screen_height.unwrap_or(0),
                        details.density_dpi.unwrap_or(0),
                        sanitize_field(details.foreground_package.as_deref().unwrap_or("-"))
                    );
                }
                OutputMode::Human => println!("{}", serde_json::to_string_pretty(&details)?),
            }
        }
        Commands::Snap { all, max_chars } => {
            let (snap, text) = sess.snapshot(None, false, all, max_chars).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&snap)?),
                OutputMode::Ai | OutputMode::Human => print!("{text}"),
            }
        }
        Commands::Shot {
            out,
            format,
            quality,
            max_dimension,
            settle,
        } => {
            let img = sess
                .screenshot(
                    None,
                    format.as_deref(),
                    quality,
                    max_dimension,
                    settle,
                    Some(&out),
                )
                .await?;
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "path": out,
                        "width": img.width,
                        "height": img.height,
                        "mime": img.mime_type,
                        "bytes": img.bytes.len(),
                        "dhash": img.dhash
                    }))?
                ),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=shot path={} w={} h={} mime={} bytes={} dhash={}",
                    sanitize_field(&out.display().to_string()),
                    img.width,
                    img.height,
                    img.mime_type,
                    img.bytes.len(),
                    img.dhash
                ),
                OutputMode::Human => println!(
                    "Saved {} ({}x{}, {}, {} bytes, dhash={})",
                    out.display(),
                    img.width,
                    img.height,
                    img.mime_type,
                    img.bytes.len(),
                    img.dhash
                ),
            }
        }
        Commands::Annotate {
            out,
            format,
            max_dimension,
            max_marks,
        } => {
            let (_, annotated) = sess
                .annotate(None, format.as_deref(), None, max_dimension, max_marks, Some(&out))
                .await?;
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "path": out,
                        "width": annotated.image.width,
                        "height": annotated.image.height,
                        "marks": annotated.marks
                    }))?
                ),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=annotate path={} w={} h={} marks={}",
                        sanitize_field(&out.display().to_string()),
                        annotated.image.width,
                        annotated.image.height,
                        annotated.marks.len()
                    );
                    println!(
                        "#marks[{}/{}]\tmark\tref\trole\tlabel\tx\ty",
                        annotated.marks.len(),
                        annotated.marks.len()
                    );
                    for m in &annotated.marks {
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}",
                            m.mark,
                            m.ref_id,
                            m.role,
                            sanitize_field(&m.label),
                            m.center_x,
                            m.center_y
                        );
                    }
                }
                OutputMode::Human => {
                    println!(
                        "Saved {} ({}x{}, {} marks)",
                        out.display(),
                        annotated.image.width,
                        annotated.image.height,
                        annotated.marks.len()
                    );
                    for m in &annotated.marks {
                        println!(
                            "  [{}] ({}) {} {:?} @({},{})",
                            m.mark, m.ref_id, m.role, m.label, m.center_x, m.center_y
                        );
                    }
                }
            }
        }
        Commands::Tap { x, y, long_press_ms } => {
            let (tx, ty) = sess.tap(None, None, Some((x, y)), long_press_ms).await?;
            print_simple(mode, "tap", &format!("tapped ({tx},{ty})"), json!({ "x": tx, "y": ty }))?;
        }
        Commands::Type { text, submit } => {
            sess.type_text(None, None, &text, submit).await?;
            print_simple(
                mode,
                "type",
                &format!("typed {} chars", text.chars().count()),
                json!({ "chars": text.chars().count(), "submit": submit }),
            )?;
        }
        Commands::Swipe {
            direction,
            duration_ms,
        } => {
            let dir = SwipeDirection::parse(&direction)
                .ok_or_else(|| anyhow::anyhow!("invalid direction '{direction}' (use up|down|left|right)"))?;
            let (x1, y1, x2, y2) = sess.swipe(None, Some(dir), None, duration_ms).await?;
            print_simple(
                mode,
                "swipe",
                &format!("({x1},{y1})->({x2},{y2}) {duration_ms}ms"),
                json!({ "x1": x1, "y1": y1, "x2": x2, "y2": y2, "duration_ms": duration_ms }),
            )?;
        }
        Commands::Key { key } => {
            let parsed = sess.press_key(None, &key).await?;
            print_simple(mode, "key", &format!("{parsed:?}"), json!({ "key": format!("{parsed:?}") }))?;
        }
        Commands::Launch {
            package,
            activity,
            uri,
        } => {
            let out = sess
                .launch(None, package.as_deref(), activity.as_deref(), uri.as_deref())
                .await?;
            print_simple(mode, "launch", &out, json!({ "output": out }))?;
        }
        Commands::Stop { package } => {
            sess.stop_app(None, &package).await?;
            print_simple(mode, "stop", &format!("stopped {package}"), json!({ "package": package }))?;
        }
        Commands::Install {
            apk,
            grant_permissions,
        } => {
            let out = sess.install_apk(None, &apk, grant_permissions).await?;
            print_simple(mode, "install", &out, json!({ "apk": apk, "output": out }))?;
        }
        Commands::Logcat {
            lines,
            package,
            level,
        } => {
            let text = sess
                .logcat(None, lines, package.as_deref(), level.as_deref())
                .await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&json!({ "logcat": text }))?),
                OutputMode::Ai | OutputMode::Human => print!("{text}"),
            }
        }
        Commands::Audit => {
            let report = sess.audit(None).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=audit dpi={} interactive={} errors={} warnings={}",
                        report.density_dpi,
                        report.interactive_nodes,
                        report.errors,
                        report.warnings
                    );
                    println!(
                        "#findings[{}/{}]\tseverity\trule\tref\tdetail",
                        report.findings.len(),
                        report.findings.len()
                    );
                    for f in &report.findings {
                        println!(
                            "{:?}\t{}\t{}\t{}",
                            f.severity,
                            f.rule,
                            f.ref_id,
                            sanitize_field(&f.detail)
                        );
                    }
                }
                OutputMode::Human => {
                    println!(
                        "Audit (dpi={}, interactive={}): {} errors, {} warnings",
                        report.density_dpi, report.interactive_nodes, report.errors, report.warnings
                    );
                    for f in &report.findings {
                        println!("  [{:?}] {} ({}): {}", f.severity, f.rule, f.ref_id, f.detail);
                    }
                }
            }
        }
        Commands::VisualRegression {
            baseline,
            update_baseline,
            heatmap,
            min_ssim,
        } => {
            let outcome = sess
                .visual_regression(None, &baseline, update_baseline, heatmap.as_deref())
                .await?;
            let pass = outcome.baseline_updated || outcome.mean_ssim >= min_ssim;
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "pass": pass,
                        "baseline_updated": outcome.baseline_updated,
                        "mean_ssim": outcome.mean_ssim,
                        "min_block_ssim": outcome.min_block_ssim,
                        "changed_blocks": outcome.changed_blocks,
                        "total_blocks": outcome.total_blocks,
                        "heatmap": outcome.heatmap_path
                    }))?
                ),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=visual-regression pass={} updated={} mean_ssim={:.5} min_ssim={:.5} changed={}/{}",
                    pass,
                    outcome.baseline_updated,
                    outcome.mean_ssim,
                    outcome.min_block_ssim,
                    outcome.changed_blocks,
                    outcome.total_blocks
                ),
                OutputMode::Human => println!(
                    "Visual regression: pass={} updated={} mean_ssim={:.5} changed_blocks={}/{}",
                    pass,
                    outcome.baseline_updated,
                    outcome.mean_ssim,
                    outcome.changed_blocks,
                    outcome.total_blocks
                ),
            }
            if !pass {
                bail!(
                    "SSIM {:.5} fell below threshold {:.5}",
                    outcome.mean_ssim,
                    min_ssim
                );
            }
        }
        Commands::Webviews => {
            let sockets = sess.list_webview_sockets(None).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&sockets)?),
                OutputMode::Ai => {
                    println!("@papz-mobile cmd=webviews total={}", sockets.len());
                    println!("#sockets[{}/{}]\tname", sockets.len(), sockets.len());
                    for s in &sockets {
                        println!("{}", sanitize_field(s));
                    }
                }
                OutputMode::Human => {
                    if sockets.is_empty() {
                        println!("No debuggable WebView DevTools sockets found.");
                    } else {
                        for s in &sockets {
                            println!("  localabstract:{s}");
                        }
                    }
                }
            }
        }
        Commands::WebviewForward { socket, local_port } => {
            let info = sess
                .forward_webview_cdp(None, socket.as_deref(), local_port)
                .await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&info)?),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=webview-forward serial={} socket={} port={} url={}",
                    sanitize_field(&info.serial),
                    sanitize_field(&info.socket),
                    info.local_port,
                    info.cdp_http_url
                ),
                OutputMode::Human => println!(
                    "Forwarded localabstract:{} -> {} (connect papz CDP here)",
                    info.socket, info.cdp_http_url
                ),
            }
        }
        Commands::FlutterTree {
            ws_uri,
            max_depth,
            max_nodes,
        } => {
            let (summary, nodes, formatted) = sess
                .flutter_tree(None, ws_uri.as_deref(), max_depth, max_nodes)
                .await?;
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "vm": summary, "widgets": nodes }))?
                ),
                OutputMode::Ai | OutputMode::Human => print!("{formatted}"),
            }
        }
        Commands::FlutterReload {
            ws_uri,
            restart,
            force,
        } => {
            let report = sess
                .flutter_reload(None, ws_uri.as_deref(), restart, force)
                .await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=flutter-reload mode={} ok={} reloaded={}/{}",
                    report.mode,
                    report.success,
                    report.reloaded_libraries,
                    report.total_libraries
                ),
                OutputMode::Human => println!(
                    "Flutter {} ok={} ({}/{} libraries)",
                    report.mode, report.success, report.reloaded_libraries, report.total_libraries
                ),
            }
        }
        Commands::RecordVideo {
            out,
            duration,
            bitrate,
            size,
        } => {
            let outcome = sess
                .record_video(None, duration, bitrate, size.as_deref(), &out)
                .await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&outcome)?),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=record-video path={} secs={} bytes={}",
                    sanitize_field(&outcome.path.display().to_string()),
                    outcome.duration_secs,
                    outcome.bytes
                ),
                OutputMode::Human => println!(
                    "Saved {} ({}s, {} bytes)",
                    outcome.path.display(),
                    outcome.duration_secs,
                    outcome.bytes
                ),
            }
        }
        Commands::Watch {
            bind,
            fps,
            max_dimension,
            quality,
            token,
            record,
        } => {
            let dev = sess.active_device(None).await?;
            let opts = WatchOptions {
                bind_addr: bind,
                fps,
                max_dimension,
                quality,
                read_only: sess.policy.read_only,
                token,
                record_lmirec: record,
            };
            run_watch_server(dev, opts).await?;
        }
        Commands::ReplayInfo { file } => {
            let summary = inspect_lmirec(&file)?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&summary)?),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=replay-info path={} frames={} display={} taps={} keys={} notes={} dur_ms={}",
                    sanitize_field(&file.display().to_string()),
                    summary.total_frames,
                    summary.display_frames,
                    summary.pointer_events,
                    summary.key_events,
                    summary.notes,
                    summary.duration_ms
                ),
                OutputMode::Human => println!("{}", serde_json::to_string_pretty(&summary)?),
            }
        }
        Commands::QaMatrix {
            out_dir,
            font_scales,
        } => {
            let scales: Vec<f32> = font_scales
                .split(',')
                .filter_map(|s| s.trim().parse::<f32>().ok())
                .collect();
            let scales = if scales.is_empty() {
                vec![1.0, 1.3]
            } else {
                scales
            };
            let entries = sess.qa_matrix(None, &out_dir, &scales).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&entries)?),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=qa-matrix dir={} runs={}",
                        sanitize_field(&out_dir.display().to_string()),
                        entries.len()
                    );
                    println!(
                        "#matrix[{}/{}]\ttheme\tscale\tpath\terrors\twarnings",
                        entries.len(),
                        entries.len()
                    );
                    for e in &entries {
                        println!(
                            "{}\t{:.2}\t{}\t{}\t{}",
                            e.theme,
                            e.font_scale,
                            sanitize_field(&e.screenshot_path.display().to_string()),
                            e.errors,
                            e.warnings
                        );
                    }
                }
                OutputMode::Human => {
                    for e in &entries {
                        println!(
                            "  [{:<5} {:.2}x] {} -> {} errors, {} warnings",
                            e.theme,
                            e.font_scale,
                            e.screenshot_path.display(),
                            e.errors,
                            e.warnings
                        );
                    }
                }
            }
        }
        Commands::Mcp { .. } | Commands::DumpConfig => unreachable!(),
    }

    Ok(())
}

fn print_simple(mode: OutputMode, cmd: &str, text: &str, json_val: serde_json::Value) -> Result<()> {
    match mode {
        OutputMode::Json => println!("{}", serde_json::to_string_pretty(&json_val)?),
        OutputMode::Ai => println!("@papz-mobile cmd={cmd} ok=true msg={}", sanitize_field(text)),
        OutputMode::Human => println!("{text}"),
    }
    Ok(())
}

fn sanitize_field(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\t' | '\n' | '\r' => ' ',
            other => other,
        })
        .collect::<String>()
        .trim()
        .to_string()
}
