//! Pure-safe JSON-envelope and binary operation dispatcher for `papz-mobile-jni`.
//! Reuses `papz-mobile-core` as the single source of truth for CIDR parsing, IP allowlist
//! evaluation, and SHA-256 certificate pin digests.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use papz_mobile_core::{parse_ip, sha256_hex, IpCidr};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Current JNI JSON-envelope ABI contract version.
pub const ABI_CONTRACT_VERSION: u32 = 1;

#[derive(Debug, Serialize)]
struct OkEnvelope<T: Serialize> {
    ok: bool,
    data: T,
}

#[derive(Debug, Serialize)]
struct ErrEnvelope<'a> {
    ok: bool,
    error: &'a str,
}

#[derive(Debug, Serialize)]
struct PingData {
    version: &'static str,
    engine: &'static str,
    abi_contract: u32,
}

#[derive(Debug, Deserialize)]
struct ValidateCidrRequest {
    cidr: String,
}

#[derive(Debug, Serialize)]
struct ValidateCidrData {
    valid: bool,
    normalized: String,
    is_loopback: bool,
    is_private: bool,
    prefix_len: u8,
}

#[derive(Debug, Deserialize)]
struct CheckIpAllowedRequest {
    ip: String,
    cidrs: Vec<String>,
}

#[derive(Debug, Serialize)]
struct CheckIpAllowedData {
    allowed: bool,
    matched_cidr: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ValidatePairingCodeRequest {
    code: String,
}

#[derive(Debug, Serialize)]
struct ValidatePairingCodeData {
    valid: bool,
    normalized: String,
}

#[derive(Debug, Deserialize)]
struct Sha256HexRequest {
    base64: String,
}

#[derive(Debug, Serialize)]
struct Sha256HexData {
    sha256_hex: String,
    byte_len: usize,
}

/// Formats a `{"ok":false,"error":"..."}` JSON envelope.
#[must_use]
pub fn error_envelope(message: &str) -> String {
    serde_json::to_string(&ErrEnvelope {
        ok: false,
        error: message,
    })
    .unwrap_or_else(|_| r#"{"ok":false,"error":"internal serialization error"}"#.to_string())
}

fn ok_envelope<T: Serialize>(data: T) -> String {
    serde_json::to_string(&OkEnvelope { ok: true, data })
        .unwrap_or_else(|_| error_envelope("internal serialization error"))
}

/// Dispatches a JSON-encoded bridge operation and always returns a valid JSON envelope:
/// `{"ok":true,"data":...}` or `{"ok":false,"error":"..."}`.
#[must_use]
pub fn dispatch_op(op: &str, payload_json: &str) -> String {
    match op {
        "ping" => ok_envelope(PingData {
            version: env!("CARGO_PKG_VERSION"),
            engine: "papz-mobile-jni",
            abi_contract: ABI_CONTRACT_VERSION,
        }),
        "validate_cidr" => handle_validate_cidr(payload_json),
        "check_ip_allowed" => handle_check_ip_allowed(payload_json),
        "validate_pairing_code" => handle_validate_pairing_code(payload_json),
        "sha256_hex" => handle_sha256_hex(payload_json),
        _ => error_envelope(&format!("unknown op: {op}")),
    }
}

/// Dispatches a raw binary bridge operation (e.g. `"sha256_cert_pin"` -> 32-byte SHA-256 digest).
///
/// # Errors
/// Returns an error string if `op` is unknown or internal digest conversion fails.
pub fn dispatch_bytes(op: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    match op {
        "sha256_cert_pin" => {
            let hex = sha256_hex(payload);
            decode_hex_32(&hex)
        }
        _ => Err(format!("unknown bytes op: {op}")),
    }
}

fn handle_validate_cidr(payload_json: &str) -> String {
    let req: ValidateCidrRequest = match serde_json::from_str(payload_json) {
        Ok(r) => r,
        Err(err) => return error_envelope(&format!("invalid validate_cidr payload: {err}")),
    };

    match IpCidr::parse(&req.cidr) {
        Some(cidr) => ok_envelope(ValidateCidrData {
            valid: true,
            normalized: cidr.canonical_string(),
            is_loopback: cidr_is_loopback(cidr),
            is_private: cidr_is_private(cidr),
            prefix_len: cidr.prefix_len(),
        }),
        None => ok_envelope(ValidateCidrData {
            valid: false,
            normalized: String::new(),
            is_loopback: false,
            is_private: false,
            prefix_len: 0,
        }),
    }
}

fn handle_check_ip_allowed(payload_json: &str) -> String {
    let req: CheckIpAllowedRequest = match serde_json::from_str(payload_json) {
        Ok(r) => r,
        Err(err) => return error_envelope(&format!("invalid check_ip_allowed payload: {err}")),
    };

    // 1. Parse and normalize target IP (including ::ffff: IPv4-mapped IPv6 and bracketed IPv6).
    let Some(ip) = parse_ip(&req.ip) else {
        return error_envelope(&format!("invalid IP address: {:?}", req.ip));
    };

    // 2. Fail-closed validation of every allowlist CIDR entry (matches papz_mobile_core::CidrSet).
    let mut parsed_cidrs = Vec::with_capacity(req.cidrs.len());
    for raw in &req.cidrs {
        match IpCidr::parse(raw) {
            Some(cidr) => parsed_cidrs.push(cidr),
            None => return error_envelope(&format!("invalid CIDR entry: {raw:?}")),
        }
    }

    // 3. Evaluate allowlist and return the first matching canonical CIDR.
    let matched = parsed_cidrs
        .iter()
        .find(|cidr| cidr.contains(ip))
        .map(IpCidr::canonical_string);

    ok_envelope(CheckIpAllowedData {
        allowed: matched.is_some(),
        matched_cidr: matched,
    })
}

fn handle_validate_pairing_code(payload_json: &str) -> String {
    let req: ValidatePairingCodeRequest = match serde_json::from_str(payload_json) {
        Ok(r) => r,
        Err(err) => {
            return error_envelope(&format!("invalid validate_pairing_code payload: {err}"));
        }
    };

    let cleaned: String = req
        .code
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace() && *ch != '-')
        .collect();

    if cleaned.len() == 6 && cleaned.bytes().all(|b| b.is_ascii_digit()) {
        ok_envelope(ValidatePairingCodeData {
            valid: true,
            normalized: cleaned,
        })
    } else {
        ok_envelope(ValidatePairingCodeData {
            valid: false,
            normalized: String::new(),
        })
    }
}

fn handle_sha256_hex(payload_json: &str) -> String {
    let req: Sha256HexRequest = match serde_json::from_str(payload_json) {
        Ok(r) => r,
        Err(err) => return error_envelope(&format!("invalid sha256_hex payload: {err}")),
    };

    let trimmed = req.base64.trim();
    let bytes = match STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
    {
        Ok(b) => b,
        Err(err) => return error_envelope(&format!("invalid base64 payload: {err}")),
    };

    let digest = sha256_hex(&bytes);
    ok_envelope(Sha256HexData {
        sha256_hex: digest,
        byte_len: bytes.len(),
    })
}

/// Returns true iff every IP covered by `cidr` lies within loopback (`127.0.0.0/8` or `::1/128`).
fn cidr_is_loopback(cidr: IpCidr) -> bool {
    match cidr {
        IpCidr::V4 { network, prefix } => {
            prefix >= 8 && Ipv4Addr::from(network).octets()[0] == 127
        }
        IpCidr::V6 { network, prefix } => prefix == 128 && Ipv6Addr::from(network).is_loopback(),
    }
}

/// Returns true iff every IP covered by `cidr` lies inside a non-routable private/local range:
/// RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), RFC 6598 CGNAT (`100.64/10`),
/// RFC 3927 IPv4 link-local (`169.254/16`), RFC 4193 IPv6 ULA (`fc00::/7`),
/// or RFC 4291 IPv6 link-local unicast (`fe80::/10`).
fn cidr_is_private(cidr: IpCidr) -> bool {
    match cidr {
        IpCidr::V4 { network, prefix } => {
            let [a, b, _, _] = Ipv4Addr::from(network).octets();
            (prefix >= 8 && a == 10)
                || (prefix >= 12 && a == 172 && (16..=31).contains(&b))
                || (prefix >= 16 && a == 192 && b == 168)
                || (prefix >= 10 && a == 100 && (64..=127).contains(&b))
                || (prefix >= 16 && a == 169 && b == 254)
        }
        IpCidr::V6 { network, prefix } => {
            let first = Ipv6Addr::from(network).segments()[0];
            (prefix >= 7 && (first & 0xfe00) == 0xfc00)
                || (prefix >= 10 && (first & 0xffc0) == 0xfe80)
        }
    }
}

fn decode_hex_32(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(format!("expected 64-char SHA-256 hex, got {}", bytes.len()));
    }
    let mut out = Vec::with_capacity(32);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: 0x{b:02x}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn parse_envelope(raw: &str) -> Value {
        serde_json::from_str(raw).expect("dispatch_op must always return valid JSON")
    }

    #[test]
    fn ping_returns_version_engine_and_abi_contract() {
        let env = parse_envelope(&dispatch_op("ping", "{}"));
        assert_eq!(env["ok"], true);
        assert_eq!(env["data"]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(env["data"]["engine"], "papz-mobile-jni");
        assert_eq!(env["data"]["abi_contract"], 1);
    }

    #[test]
    fn validate_cidr_handles_valid_ipv4_and_ipv6_ranges() {
        // Host address inside /24 normalizes to network boundary.
        let private_v4 = parse_envelope(&dispatch_op(
            "validate_cidr",
            r#"{"cidr":"192.168.1.42/24"}"#,
        ));
        assert_eq!(private_v4["ok"], true);
        assert_eq!(private_v4["data"]["valid"], true);
        assert_eq!(private_v4["data"]["normalized"], "192.168.1.0/24");
        assert_eq!(private_v4["data"]["is_loopback"], false);
        assert_eq!(private_v4["data"]["is_private"], true);
        assert_eq!(private_v4["data"]["prefix_len"], 24);

        // Bare loopback IPv4 defaults to /32.
        let loopback_v4 = parse_envelope(&dispatch_op("validate_cidr", r#"{"cidr":"127.0.0.1"}"#));
        assert_eq!(loopback_v4["ok"], true);
        assert_eq!(loopback_v4["data"]["valid"], true);
        assert_eq!(loopback_v4["data"]["normalized"], "127.0.0.1/32");
        assert_eq!(loopback_v4["data"]["is_loopback"], true);
        assert_eq!(loopback_v4["data"]["is_private"], false);
        assert_eq!(loopback_v4["data"]["prefix_len"], 32);

        // Over-broad CIDR (/0 or /8 covering 192.168) must never be flagged private/loopback.
        let wide_v4 = parse_envelope(&dispatch_op("validate_cidr", r#"{"cidr":"0.0.0.0/0"}"#));
        assert_eq!(wide_v4["data"]["valid"], true);
        assert_eq!(wide_v4["data"]["is_loopback"], false);
        assert_eq!(wide_v4["data"]["is_private"], false);

        // Public RFC 5737 documentation subnet is valid but neither loopback nor private.
        let public_v4 = parse_envelope(&dispatch_op(
            "validate_cidr",
            r#"{"cidr":"198.51.100.10/24"}"#,
        ));
        assert_eq!(public_v4["data"]["valid"], true);
        assert_eq!(public_v4["data"]["normalized"], "198.51.100.0/24");
        assert_eq!(public_v4["data"]["is_loopback"], false);
        assert_eq!(public_v4["data"]["is_private"], false);

        // IPv6 loopback and ULA private ranges.
        let loopback_v6 = parse_envelope(&dispatch_op("validate_cidr", r#"{"cidr":"::1/128"}"#));
        assert_eq!(loopback_v6["data"]["valid"], true);
        assert_eq!(loopback_v6["data"]["normalized"], "::1/128");
        assert_eq!(loopback_v6["data"]["is_loopback"], true);
        assert_eq!(loopback_v6["data"]["is_private"], false);
        assert_eq!(loopback_v6["data"]["prefix_len"], 128);

        let ula_v6 = parse_envelope(&dispatch_op(
            "validate_cidr",
            r#"{"cidr":"fd12:3456:789a::1/48"}"#,
        ));
        assert_eq!(ula_v6["data"]["valid"], true);
        assert_eq!(ula_v6["data"]["normalized"], "fd12:3456:789a::/48");
        assert_eq!(ula_v6["data"]["is_loopback"], false);
        assert_eq!(ula_v6["data"]["is_private"], true);
        assert_eq!(ula_v6["data"]["prefix_len"], 48);
    }

    #[test]
    fn validate_cidr_rejects_malformed_inputs() {
        for bad in ["", "not-a-cidr", "999.0.0.1/24", "10.0.0.0/33", "::1/129"] {
            let payload = serde_json::json!({ "cidr": bad }).to_string();
            let env = parse_envelope(&dispatch_op("validate_cidr", &payload));
            assert_eq!(env["ok"], true, "input={bad}");
            assert_eq!(env["data"]["valid"], false, "input={bad}");
            assert_eq!(env["data"]["normalized"], "", "input={bad}");
            assert_eq!(env["data"]["is_loopback"], false, "input={bad}");
            assert_eq!(env["data"]["is_private"], false, "input={bad}");
            assert_eq!(env["data"]["prefix_len"], 0, "input={bad}");
        }
    }

    #[test]
    fn check_ip_allowed_matches_ipv4_ipv6_and_mapped_v6() {
        let cidrs = ["127.0.0.1/32", "192.168.1.0/24", "fd00::/8", "::1/128"];

        // IPv4 match
        let hit_v4 = parse_envelope(&dispatch_op(
            "check_ip_allowed",
            &serde_json::json!({ "ip": "192.168.1.55", "cidrs": cidrs }).to_string(),
        ));
        assert_eq!(hit_v4["ok"], true);
        assert_eq!(hit_v4["data"]["allowed"], true);
        assert_eq!(hit_v4["data"]["matched_cidr"], "192.168.1.0/24");

        // IPv4-mapped IPv6 normalizes to IPv4 and matches IPv4 CIDR
        let hit_mapped = parse_envelope(&dispatch_op(
            "check_ip_allowed",
            &serde_json::json!({ "ip": "::ffff:192.168.1.77", "cidrs": cidrs }).to_string(),
        ));
        assert_eq!(hit_mapped["ok"], true);
        assert_eq!(hit_mapped["data"]["allowed"], true);
        assert_eq!(hit_mapped["data"]["matched_cidr"], "192.168.1.0/24");

        // IPv6 match (bracketed literal)
        let hit_v6 = parse_envelope(&dispatch_op(
            "check_ip_allowed",
            &serde_json::json!({ "ip": "[fd12::42]", "cidrs": cidrs }).to_string(),
        ));
        assert_eq!(hit_v6["ok"], true);
        assert_eq!(hit_v6["data"]["allowed"], true);
        assert_eq!(hit_v6["data"]["matched_cidr"], "fd00::/8");

        // Public IP denied
        let denied = parse_envelope(&dispatch_op(
            "check_ip_allowed",
            &serde_json::json!({ "ip": "198.51.100.9", "cidrs": cidrs }).to_string(),
        ));
        assert_eq!(denied["ok"], true);
        assert_eq!(denied["data"]["allowed"], false);
        assert!(denied["data"]["matched_cidr"].is_null());

        // Invalid IP and invalid CIDR return fail-closed error envelopes
        let bad_ip = parse_envelope(&dispatch_op(
            "check_ip_allowed",
            &serde_json::json!({ "ip": "not-an-ip", "cidrs": cidrs }).to_string(),
        ));
        assert_eq!(bad_ip["ok"], false);

        let bad_cidr = parse_envelope(&dispatch_op(
            "check_ip_allowed",
            &serde_json::json!({ "ip": "127.0.0.1", "cidrs": ["bad/cidr"] }).to_string(),
        ));
        assert_eq!(bad_cidr["ok"], false);
    }

    #[test]
    fn validate_pairing_code_normalizes_and_validates() {
        for (raw, expected) in [
            ("123456", "123456"),
            ("123-456", "123456"),
            (" 004 291 ", "004291"),
            ("12-34-56", "123456"),
        ] {
            let env = parse_envelope(&dispatch_op(
                "validate_pairing_code",
                &serde_json::json!({ "code": raw }).to_string(),
            ));
            assert_eq!(env["ok"], true);
            assert_eq!(env["data"]["valid"], true, "raw={raw}");
            assert_eq!(env["data"]["normalized"], expected, "raw={raw}");
        }

        for bad in ["", "12345", "1234567", "12345a", "123_456", "abcdef"] {
            let env = parse_envelope(&dispatch_op(
                "validate_pairing_code",
                &serde_json::json!({ "code": bad }).to_string(),
            ));
            assert_eq!(env["ok"], true);
            assert_eq!(env["data"]["valid"], false, "bad={bad}");
            assert_eq!(env["data"]["normalized"], "", "bad={bad}");
        }
    }

    #[test]
    fn sha256_hex_and_cert_pin_bytes_match_core_digest() {
        let cert_der = b"synthetic-x509-der-certificate-bytes";
        let expected_hex = papz_mobile_core::sha256_hex(cert_der);

        // JSON base64 op
        let b64 = STANDARD.encode(cert_der);
        let env = parse_envelope(&dispatch_op(
            "sha256_hex",
            &serde_json::json!({ "base64": b64 }).to_string(),
        ));
        assert_eq!(env["ok"], true);
        assert_eq!(env["data"]["sha256_hex"], expected_hex);
        assert_eq!(env["data"]["byte_len"], cert_der.len());

        // Raw binary op returns 32 bytes whose lowercase hex matches core sha256_hex
        let raw_digest = dispatch_bytes("sha256_cert_pin", cert_der).expect("sha256_cert_pin");
        assert_eq!(raw_digest.len(), 32);
        let mut rebuilt_hex = String::with_capacity(64);
        for byte in &raw_digest {
            use std::fmt::Write as _;
            let _ = write!(&mut rebuilt_hex, "{byte:02x}");
        }
        assert_eq!(rebuilt_hex, expected_hex);

        // Invalid base64 returns error envelope
        let bad_b64 = parse_envelope(&dispatch_op("sha256_hex", r#"{"base64":"!!!not-b64!!!"}"#));
        assert_eq!(bad_b64["ok"], false);
    }

    #[test]
    fn unknown_ops_and_malformed_json_return_error_envelope() {
        let unknown = parse_envelope(&dispatch_op("does_not_exist", "{}"));
        assert_eq!(unknown["ok"], false);
        assert!(unknown["error"]
            .as_str()
            .unwrap_or_default()
            .contains("unknown op"));

        let bad_json = parse_envelope(&dispatch_op("validate_cidr", "{not json"));
        assert_eq!(bad_json["ok"], false);

        assert!(dispatch_bytes("unknown_bytes_op", b"abc").is_err());
    }
}
