//! 3-tier LAN and mobile port discovery for `papz-mobile`:
//! - Tier 1: Pure-Rust RFC 6762 mDNS (`_papz-mobile._tcp`, `_papz-farm._tcp`, `_adb-tls-connect._tcp`, `_adb-tls-pairing._tcp`)
//! - Tier 2: Fixed-port `8466` (Companion App) + `5555` (TCP ADB) parallel `/24` sweep + optional `stickybeak --json`
//! - Tier 3: Opt-in paced single-host Wireless ADB ephemeral port finder (`30000..=49151`, CIDR-guarded)

use papz_mobile_core::{CidrSet, IpCidr};
use papz_mobile_core::PolicyGuard;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Fixed default TCP port for the `papz-mobile` Companion App listener.
pub const COMPANION_DEFAULT_PORT: u16 = 8466;
/// Fixed TCP port for `adb tcpip 5555`.
pub const ADB_FIXED_PORT: u16 = 5555;
/// Default lower bound for Android 11+ Wireless Debugging ephemeral ports.
pub const ADB_WIRELESS_PORT_MIN: u16 = 30_000;
/// Default upper bound for Android 11+ Wireless Debugging ephemeral ports.
pub const ADB_WIRELESS_PORT_MAX: u16 = 49_151;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    MdnsCompanion,
    MdnsFarm,
    MdnsAdbConnect,
    MdnsAdbPair,
    CompanionPort,
    AdbTcp5555,
    Stickybeak,
    AdbPortProbe,
}

impl DiscoverySource {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MdnsCompanion => "mdns_companion",
            Self::MdnsFarm => "mdns_farm",
            Self::MdnsAdbConnect => "mdns_adb_connect",
            Self::MdnsAdbPair => "mdns_adb_pair",
            Self::CompanionPort => "companion_8466",
            Self::AdbTcp5555 => "adb_5555",
            Self::Stickybeak => "stickybeak",
            Self::AdbPortProbe => "adb_port_probe",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredEndpoint {
    pub ip: String,
    pub port: u16,
    pub source: DiscoverySource,
    pub device_name: String,
    pub platform: String,
    /// If discovered via the Companion App (`NsdManager`), its reported live Wireless ADB port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adb_connect_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adb_pair_port: Option<u16>,
    #[serde(default)]
    pub pairing_open: bool,
    /// Optional 16-hex SHA-256 leaf cert pin prefix advertised by `_papz-farm._tcp.local` TXT records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub farm_pin_prefix: Option<String>,
    /// Optional host label advertised by `_papz-farm._tcp.local` TXT records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverReport {
    pub elapsed_ms: u64,
    pub tiers_run: Vec<String>,
    pub stickybeak_used: bool,
    pub endpoints: Vec<DiscoveredEndpoint>,
}

#[derive(Debug, Clone)]
pub struct DiscoverOptions {
    /// Optional explicit IPv4 CIDR to sweep for Tier 2 (e.g. `192.168.1.0/24`).
    pub subnet: Option<String>,
    /// Optional single private LAN IP to probe for randomized Wireless ADB ports (Tier 3).
    pub probe_adb_host: Option<String>,
    /// Wireless ADB port range lower bound for Tier 3.
    pub adb_port_min: u16,
    /// Wireless ADB port range upper bound for Tier 3.
    pub adb_port_max: u16,
    /// Skip Tier 1 mDNS wait (useful in unit tests or headless CI).
    pub skip_mdns: bool,
    /// Skip optional `stickybeak --json` lookup.
    pub skip_stickybeak: bool,
    /// Companion App TCP port to check in Tier 2 (defaults to `8466`).
    pub companion_port: u16,
    /// Optional known LAN IPs (e.g. previously paired phones) to include in Tier 2 fixed-port check.
    pub known_ips: Vec<String>,
}

impl Default for DiscoverOptions {
    fn default() -> Self {
        Self {
            subnet: None,
            probe_adb_host: None,
            adb_port_min: ADB_WIRELESS_PORT_MIN,
            adb_port_max: ADB_WIRELESS_PORT_MAX,
            skip_mdns: false,
            skip_stickybeak: false,
            companion_port: COMPANION_DEFAULT_PORT,
            known_ips: Vec::new(),
        }
    }
}

/// Runs the 3-tier LAN mobile discovery waterfall, strictly constrained by `policy` LAN CIDRs.
pub async fn discover_devices(
    opts: &DiscoverOptions,
    policy: &PolicyGuard,
    allowed_cidrs: &CidrSet,
) -> Result<DiscoverReport, String> {
    let t0 = Instant::now();
    let mut tiers_run = Vec::new();
    let mut by_key: BTreeMap<(String, u16), DiscoveredEndpoint> = BTreeMap::new();
    let mut stickybeak_used = false;

    // 0. Tier 0: Fast parallel fixed-port probe of known paired / inventory seed IPs (<30 ms even across WSL2 NAT).
    let mut seed_ips: BTreeSet<Ipv4Addr> = BTreeSet::new();
    for raw in &opts.known_ips {
        if let Ok(ip) = raw.trim().parse::<Ipv4Addr>() {
            if ip.is_loopback() || allowed_cidrs.contains(IpAddr::V4(ip)) {
                seed_ips.insert(ip);
            }
        }
    }
    if !seed_ips.is_empty() {
        let seed_vec: Vec<Ipv4Addr> = seed_ips.iter().copied().collect();
        tiers_run.push(format!("seed({})", seed_vec.len()));
        for ep in sweep_fixed_ports(&seed_vec, opts.companion_port).await {
            by_key.entry((ep.ip.clone(), ep.port)).or_insert(ep);
        }
    }

    // 1. Tier 1: Pure-Rust mDNS browse (fast, zero noise on bare-metal LANs).
    if !opts.skip_mdns {
        tiers_run.push("mdns".to_string());
        for ep in probe_mdns_services(Duration::from_millis(350)).await {
            if let Ok(ip) = ep.ip.parse::<IpAddr>() {
                if allowed_cidrs.contains(ip) {
                    by_key.insert((ep.ip.clone(), ep.port), ep);
                }
            }
        }
    }

    // 2. Tier 2: Companion App fixed port (8466) + ADB 5555 across target /24 (+ optional stickybeak).
    let mut candidate_ips = collect_tier2_ips(opts, allowed_cidrs, &mut stickybeak_used).await?;
    candidate_ips.retain(|ip| !seed_ips.contains(ip));
    if !candidate_ips.is_empty() {
        tiers_run.push(format!("subnet_sweep({})", candidate_ips.len()));
        let found = sweep_fixed_ports(&candidate_ips, opts.companion_port).await;
        for ep in found {
            by_key.entry((ep.ip.clone(), ep.port)).or_insert(ep);
        }
    }

    // 3. Tier 3: Explicit single-host Wireless ADB ephemeral port probe (`30000..=49151`).
    if let Some(host) = opts.probe_adb_host.as_deref() {
        let ip = resolve_and_validate_single_host(host, policy, allowed_cidrs)?;
        tiers_run.push(format!(
            "adb_probe({}:{}..={})",
            ip, opts.adb_port_min, opts.adb_port_max
        ));
        let ports = probe_single_host_adb_ports(ip, opts.adb_port_min, opts.adb_port_max).await;
        for port in ports {
            by_key
                .entry((ip.to_string(), port))
                .or_insert(DiscoveredEndpoint {
                    ip: ip.to_string(),
                    port,
                    source: DiscoverySource::AdbPortProbe,
                    device_name: host.to_string(),
                    platform: "android".to_string(),
                    adb_connect_port: Some(port),
                    adb_pair_port: None,
                    pairing_open: false,
                    farm_pin_prefix: None,
                    host_name: None,
                });
        }
    }

    Ok(DiscoverReport {
        elapsed_ms: t0.elapsed().as_millis() as u64,
        tiers_run,
        stickybeak_used,
        endpoints: by_key.into_values().collect(),
    })
}

/// Validates a single explicit LAN IPv4 address (or hostname resolving to one) against `allowed_cidrs`.
fn resolve_and_validate_single_host(
    host: &str,
    policy: &PolicyGuard,
    allowed_cidrs: &CidrSet,
) -> Result<Ipv4Addr, String> {
    let trimmed = host.trim();
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        policy
            .validate_wireless_target(&format!("{ip}:5555"))
            .map_err(|e| e.to_string())?;
        if !allowed_cidrs.contains(IpAddr::V4(ip)) {
            return Err(format!("IP {ip} is outside allowed_wireless_cidrs"));
        }
        return Ok(ip);
    }
    // Resolve hostname (e.g. `pixel-8a.lan`) via OS resolver, then strictly check CIDR before probing.
    let addrs = std::net::ToSocketAddrs::to_socket_addrs(&(trimmed, 5555))
        .map_err(|e| format!("failed to resolve host {trimmed:?}: {e}"))?;
    for sock in addrs {
        if let IpAddr::V4(v4) = sock.ip() {
            if allowed_cidrs.contains(IpAddr::V4(v4)) {
                return Ok(v4);
            }
        }
    }
    Err(format!(
        "host {trimmed:?} did not resolve to any allowed private LAN IPv4 address"
    ))
}

/// Paced, bounded-concurrency TCP probe for open Wireless ADB ports on ONE explicit LAN IP.
/// On a local LAN, closed ports immediately return TCP RST (<1 ms), allowing ~19k ports to finish
/// in ~1.5–2.5 seconds without saturating phone conntrack tables.
pub async fn probe_single_host_adb_ports(ip: Ipv4Addr, port_min: u16, port_max: u16) -> Vec<u16> {
    let lo = port_min.max(1);
    let hi = port_max.max(lo);
    let sem = Arc::new(Semaphore::new(128));
    let mut handles = Vec::new();
    let open_ports = Arc::new(tokio::sync::Mutex::new(Vec::<u16>::new()));

    for port in lo..=hi {
        let Ok(permit) = sem.clone().acquire_owned().await else {
            break;
        };
        let open_ref = Arc::clone(&open_ports);
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
            if let Ok(Ok(stream)) = timeout(Duration::from_millis(220), TcpStream::connect(addr)).await
            {
                drop(stream);
                open_ref.lock().await.push(port);
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }

    let mut ports = open_ports.lock().await.clone();
    ports.sort_unstable();
    ports.dedup();
    ports
}

async fn collect_tier2_ips(
    opts: &DiscoverOptions,
    allowed_cidrs: &CidrSet,
    stickybeak_used: &mut bool,
) -> Result<Vec<Ipv4Addr>, String> {
    let mut ips = BTreeSet::new();

    // Include known previously-paired LAN IPs first (instant across WSL2 NAT / multi-subnet setups).
    for raw in &opts.known_ips {
        if let Ok(ip) = raw.trim().parse::<Ipv4Addr>() {
            if ip.is_loopback() || allowed_cidrs.contains(IpAddr::V4(ip)) {
                ips.insert(ip);
            }
        }
    }

    // Optional `stickybeak --json` fast LAN host inventory (reuses GTFO's ARP + mDNS scanner).
    if !opts.skip_stickybeak && opts.subnet.is_none() {
        if let Some(sb_ips) = query_stickybeak_lan_ips(allowed_cidrs).await {
            *stickybeak_used = true;
            for ip in sb_ips {
                ips.insert(ip);
            }
        }
    }

    // Explicit `--subnet <cidr>` or local interface `/24` fallback (capped at /24 = 254 hosts).
    if let Some(raw_cidr) = opts.subnet.as_deref() {
        let parsed = IpCidr::parse(raw_cidr)
            .ok_or_else(|| format!("invalid --subnet CIDR {raw_cidr:?}"))?;
        for ip in expand_ipv4_cidr_capped(parsed, 254)? {
            if allowed_cidrs.contains(IpAddr::V4(ip)) {
                ips.insert(ip);
            }
        }
    } else if ips.is_empty() {
        if let Some(local_v4) = detect_primary_lan_ipv4() {
            let o = local_v4.octets();
            let prefix = format!("{}.{}.{}.0/24", o[0], o[1], o[2]);
            if let Some(parsed) = IpCidr::parse(&prefix) {
                if let Ok(expanded) = expand_ipv4_cidr_capped(parsed, 254) {
                    for ip in expanded {
                        if ip != local_v4 && allowed_cidrs.contains(IpAddr::V4(ip)) {
                            ips.insert(ip);
                        }
                    }
                }
            }
        }
    }

    Ok(ips.into_iter().collect())
}

fn expand_ipv4_cidr_capped(cidr: IpCidr, max_hosts: usize) -> Result<Vec<Ipv4Addr>, String> {
    let IpAddr::V4(net) = cidr.network() else {
        return Err("only IPv4 subnets are supported for LAN sweep".to_string());
    };
    let prefix = cidr.prefix_len();
    if prefix < 24 {
        return Err(format!(
            "subnet /{prefix} is too wide for interactive sweep (use /24 or narrower)"
        ));
    }
    let host_bits = 32 - prefix;
    let count = 1u32 << host_bits;
    let base = u32::from(net);
    let mut out = Vec::with_capacity((count as usize).min(max_hosts));
    for offset in 0..count {
        if count > 2 && (offset == 0 || offset == count - 1) {
            continue;
        }
        out.push(Ipv4Addr::from(base + offset));
        if out.len() >= max_hosts {
            break;
        }
    }
    Ok(out)
}

async fn sweep_fixed_ports(ips: &[Ipv4Addr], companion_port: u16) -> Vec<DiscoveredEndpoint> {
    let sem = Arc::new(Semaphore::new(128));
    let results = Arc::new(tokio::sync::Mutex::new(Vec::<DiscoveredEndpoint>::new()));
    let mut handles = Vec::new();

    for &ip in ips {
        for (port, is_companion) in [(companion_port, true), (ADB_FIXED_PORT, false)] {
            if port == 0 {
                continue;
            }
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let res_ref = Arc::clone(&results);
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
                let Ok(Ok(stream)) =
                    timeout(Duration::from_millis(160), TcpStream::connect(addr)).await
                else {
                    return;
                };
                if is_companion {
                    drop(stream);
                    if let Some(ep) = probe_companion_hello(ip, port).await {
                        res_ref.lock().await.push(ep);
                    } else {
                        res_ref.lock().await.push(DiscoveredEndpoint {
                            ip: ip.to_string(),
                            port,
                            source: DiscoverySource::CompanionPort,
                            device_name: ip.to_string(),
                            platform: "android".to_string(),
                            adb_connect_port: None,
                            adb_pair_port: None,
                            pairing_open: false,
                            farm_pin_prefix: None,
                            host_name: None,
                        });
                    }
                } else {
                    drop(stream);
                    res_ref.lock().await.push(DiscoveredEndpoint {
                        ip: ip.to_string(),
                        port,
                        source: DiscoverySource::AdbTcp5555,
                        device_name: ip.to_string(),
                        platform: "android".to_string(),
                        adb_connect_port: Some(port),
                        adb_pair_port: None,
                        pairing_open: false,
                        farm_pin_prefix: None,
                        host_name: None,
                    });
                }
            }));
        }
    }

    for h in handles {
        let _ = h.await;
    }
    let out = results.lock().await.clone();
    out
}

async fn probe_companion_hello(ip: Ipv4Addr, port: u16) -> Option<DiscoveredEndpoint> {
    let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
    let hello = crate::companion::probe_hello_addr(addr).await?;
    if !hello.service.contains("papz-mobile") {
        return None;
    }
    Some(DiscoveredEndpoint {
        ip: ip.to_string(),
        port,
        source: DiscoverySource::CompanionPort,
        device_name: if hello.device_name.is_empty() {
            ip.to_string()
        } else {
            hello.device_name
        },
        platform: if hello.platform.is_empty() {
            "android".to_string()
        } else {
            hello.platform
        },
        adb_connect_port: None,
        adb_pair_port: None,
        pairing_open: hello.pairing_open,
        farm_pin_prefix: None,
        host_name: None,
    })
}

async fn query_stickybeak_lan_ips(allowed_cidrs: &CidrSet) -> Option<Vec<Ipv4Addr>> {
    // Bounded invocation of GTFO's `stickybeak --json` (gracefully skipped if not installed).
    let res = tokio::task::spawn_blocking(|| {
        papz_mobile_core::run_cmd("stickybeak", &["--json", "--quick"], None, 4)
    })
    .await
    .ok()?
    .ok()?;
    if !res.success() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(&res.stdout).ok()?;
    let devices = val.get("devices")?.as_array()?;
    let mut ips = Vec::new();
    for dev in devices {
        if let Some(ip_str) = dev.get("ip").and_then(|v| v.as_str()) {
            if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                if allowed_cidrs.contains(IpAddr::V4(ip)) {
                    ips.push(ip);
                }
            }
        }
    }
    Some(ips)
}

/// Detects the primary outbound LAN IPv4 address using a non-transmitting UDP route lookup.
#[must_use]
pub fn detect_primary_lan_ipv4() -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    // Does not send packets; asks kernel routing table for preferred outbound interface.
    sock.connect("192.168.1.1:53").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() => Some(v4),
        _ => None,
    }
}

/// Pure-Rust RFC 6762 mDNS PTR probe for Companion App, LAN Farm hosts, & Android Wireless ADB services.
async fn probe_mdns_services(listen_window: Duration) -> Vec<DiscoveredEndpoint> {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return Vec::new();
    };
    let mcast = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353));
    let services = [
        ("_papz-mobile._tcp.local", DiscoverySource::MdnsCompanion),
        (crate::farm::FARM_MDNS_SERVICE, DiscoverySource::MdnsFarm),
        ("_adb-tls-connect._tcp.local", DiscoverySource::MdnsAdbConnect),
        ("_adb-tls-pairing._tcp.local", DiscoverySource::MdnsAdbPair),
    ];
    for (svc, _) in services {
        let pkt = build_mdns_ptr_query(svc);
        let _ = sock.send_to(&pkt, mcast).await;
    }

    let deadline = Instant::now() + listen_window;
    let mut buf = [0u8; 4096];
    let mut out = Vec::new();
    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                if let IpAddr::V4(sender_ip) = src.ip() {
                    out.extend(parse_mdns_response(&buf[..n], sender_ip));
                }
            }
            _ => break,
        }
    }
    out
}

fn build_mdns_ptr_query(service_name: &str) -> Vec<u8> {
    // DNS header: ID=0, Flags=0, QDCOUNT=1, AN=0, NS=0, AR=0
    let mut pkt = vec![0u8; 12];
    pkt[5] = 1;
    for label in service_name.split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    // QTYPE = PTR (12), QCLASS = IN | QU-bit (0x8001) so responders can unicast back cleanly.
    pkt.extend_from_slice(&[0x00, 0x0c, 0x80, 0x01]);
    pkt
}

/// Minimal safe RFC 1035/6762 answer/additional SRV+TXT+A parser for mDNS service discovery.
pub(crate) fn parse_mdns_response(pkt: &[u8], fallback_ip: Ipv4Addr) -> Vec<DiscoveredEndpoint> {
    if pkt.len() < 12 {
        return Vec::new();
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let ns = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let ar = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qd {
        let Some((_, next)) = read_dns_name(pkt, pos, 0) else {
            return Vec::new();
        };
        if next + 4 > pkt.len() {
            return Vec::new();
        }
        pos = next + 4;
    }

    let mut srv_records: Vec<(String, u16, String)> = Vec::new();
    let mut a_records: BTreeMap<String, Ipv4Addr> = BTreeMap::new();
    let mut txt_records: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

    for _ in 0..(an + ns + ar) {
        let Some((name, next)) = read_dns_name(pkt, pos, 0) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start.saturating_add(rdlen);
        if rdata_end > pkt.len() {
            break;
        }
        match rtype {
            1 if rdlen == 4 => {
                // A record
                let ip = Ipv4Addr::new(
                    pkt[rdata_start],
                    pkt[rdata_start + 1],
                    pkt[rdata_start + 2],
                    pkt[rdata_start + 3],
                );
                a_records.insert(name.to_ascii_lowercase(), ip);
            }
            16 => {
                // TXT record: sequence of length-prefixed character strings (RFC 1035 §3.3.14).
                let kv = parse_dns_txt_rdata(&pkt[rdata_start..rdata_end]);
                if !kv.is_empty() {
                    txt_records
                        .entry(name.to_ascii_lowercase())
                        .or_default()
                        .extend(kv);
                }
            }
            33 if rdlen >= 7 => {
                // SRV record: priority(2) weight(2) port(2) target(name)
                let port = u16::from_be_bytes([pkt[rdata_start + 4], pkt[rdata_start + 5]]);
                if let Some((target, _)) = read_dns_name(pkt, rdata_start + 6, 0) {
                    srv_records.push((name, port, target));
                }
            }
            _ => {}
        }
        pos = rdata_end;
    }

    let mut out = Vec::new();
    for (svc_name, port, target) in srv_records {
        let lower = svc_name.to_ascii_lowercase();
        let source = if lower.contains("_papz-mobile._tcp") {
            DiscoverySource::MdnsCompanion
        } else if lower.contains("_papz-farm._tcp") {
            DiscoverySource::MdnsFarm
        } else if lower.contains("_adb-tls-connect._tcp") {
            DiscoverySource::MdnsAdbConnect
        } else if lower.contains("_adb-tls-pairing._tcp") {
            DiscoverySource::MdnsAdbPair
        } else {
            continue;
        };
        let ip = a_records
            .get(&target.to_ascii_lowercase())
            .copied()
            .unwrap_or(fallback_ip);
        let txt = txt_records.get(&lower);
        let txt_host = txt
            .and_then(|m| m.get("host"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let txt_pin = txt
            .and_then(|m| m.get("pin"))
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let fallback_name = svc_name.split('.').next().unwrap_or(&target).to_string();
        let device_name = txt_host.clone().unwrap_or(fallback_name);
        let platform = if source == DiscoverySource::MdnsFarm {
            "farm".to_string()
        } else {
            "android".to_string()
        };
        out.push(DiscoveredEndpoint {
            ip: ip.to_string(),
            port,
            source,
            device_name,
            platform,
            adb_connect_port: if source == DiscoverySource::MdnsAdbConnect {
                Some(port)
            } else {
                None
            },
            adb_pair_port: if source == DiscoverySource::MdnsAdbPair {
                Some(port)
            } else {
                None
            },
            pairing_open: false,
            farm_pin_prefix: if source == DiscoverySource::MdnsFarm {
                txt_pin
            } else {
                None
            },
            host_name: if source == DiscoverySource::MdnsFarm {
                txt_host
            } else {
                None
            },
        });
    }
    out
}

fn parse_dns_txt_rdata(rdata: &[u8]) -> BTreeMap<String, String> {
    let mut kv = BTreeMap::new();
    let mut pos = 0usize;
    while pos < rdata.len() {
        let len = rdata[pos] as usize;
        pos += 1;
        let end = pos.saturating_add(len);
        if end > rdata.len() {
            break;
        }
        if let Ok(entry) = std::str::from_utf8(&rdata[pos..end]) {
            if let Some((k, v)) = entry.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                if !key.is_empty() {
                    kv.insert(key, v.trim().to_string());
                }
            }
        }
        pos = end;
    }
    kv
}

fn read_dns_name(pkt: &[u8], start: usize, depth: u8) -> Option<(String, usize)> {
    if depth > 8 || start >= pkt.len() {
        return None;
    }
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_pos = None;

    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let (rest, _) = read_dns_name(pkt, ptr, depth + 1)?;
            if !rest.is_empty() {
                labels.push(rest);
            }
            break;
        }
        let l = len as usize;
        let next = pos + 1 + l;
        if next > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[pos + 1..next]).into_owned());
        pos = next;
    }
    Some((labels.join("."), end_pos.unwrap_or(pos)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn single_host_probe_finds_ephemeral_listener_on_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let bound_port = listener.local_addr().unwrap().port();
        let _accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let lo = bound_port.saturating_sub(3);
        let hi = bound_port.saturating_add(3);
        let found = probe_single_host_adb_ports(Ipv4Addr::LOCALHOST, lo, hi).await;
        assert!(
            found.contains(&bound_port),
            "expected port {bound_port} in {found:?}"
        );
    }

    #[test]
    fn mdns_query_builder_encodes_qu_ptr_question() {
        let pkt = build_mdns_ptr_query("_adb-tls-connect._tcp.local");
        assert_eq!(pkt[5], 1); // QDCOUNT=1
        assert!(pkt.ends_with(&[0x00, 0x00, 0x0c, 0x80, 0x01]));
    }

    #[test]
    fn mdns_farm_response_roundtrip_parses_srv_txt_and_a_records() {
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let ip = Ipv4Addr::new(10, 0, 0, 42);
        let pkt = crate::farm::build_farm_mdns_response("mac-studio", ip, 8469, pin);
        let endpoints = parse_mdns_response(&pkt, Ipv4Addr::LOCALHOST);
        assert_eq!(endpoints.len(), 1);
        let ep = &endpoints[0];
        assert_eq!(ep.source, DiscoverySource::MdnsFarm);
        assert_eq!(ep.source.as_str(), "mdns_farm");
        assert_eq!(ep.ip, "10.0.0.42");
        assert_eq!(ep.port, 8469);
        assert_eq!(ep.host_name.as_deref(), Some("mac-studio"));
        assert_eq!(ep.device_name, "mac-studio");
        assert_eq!(ep.farm_pin_prefix.as_deref(), Some("0123456789abcdef"));
        assert_eq!(ep.platform, "farm");
    }

    #[test]
    fn discovered_endpoint_json_remains_backwards_compatible() {
        let legacy_json = r#"{
            "ip": "10.0.0.5",
            "port": 8466,
            "source": "mdns_companion",
            "device_name": "Pixel 9",
            "platform": "android",
            "pairing_open": false
        }"#;
        let parsed: DiscoveredEndpoint = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.source, DiscoverySource::MdnsCompanion);
        assert_eq!(parsed.farm_pin_prefix, None);
        assert_eq!(parsed.host_name, None);
        let serialized = serde_json::to_string(&parsed).unwrap();
        assert!(!serialized.contains("farm_pin_prefix"));
        assert!(!serialized.contains("host_name"));
    }
}
