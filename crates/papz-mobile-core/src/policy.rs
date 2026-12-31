//! Dev-phone safety policy: Read-Only lock, LAN-only Wireless ADB CIDR guard,
//! package allowlist matching, and untrusted text/logcat secret scrubbing.

use crate::config::{NetworkConfig, PolicyConfig};
use crate::net::{normalize_ip, parse_ip, CidrSet};
use crate::sec::{redact_secrets, scrub_untrusted_text};
use crate::session_lease::{now_unix_secs, LeaseScope, SignedSessionLease};
use std::net::{IpAddr, ToSocketAddrs};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("mutating action '{action}' blocked: papz-mobile is in read-only mode")]
    ReadOnly { action: String },
    #[error("mutating action '{action}' blocked: foreground package '{package}' is not in policy.allowed_packages")]
    PackageNotAllowed { action: String, package: String },
    #[error("mutating action '{action}' blocked: could not verify foreground package while enforce_package_allowlist is enabled")]
    UnknownForegroundPackage { action: String },
    #[error("wireless target '{target}' rejected: {reason}")]
    WirelessTargetDenied { target: String, reason: String },
    #[error("action '{action}' requires a valid signed Session Lease (run `papz-mobile request-lease --scope {required_scope} --wait`)")]
    LeaseRequired {
        action: String,
        required_scope: LeaseScope,
    },
    #[error("action '{action}' denied by active Session Lease: {reason}")]
    LeaseDenied { action: String, reason: String },
}

/// Runtime policy enforcer constructed from `MobileConfig`.
#[derive(Debug, Clone)]
pub struct PolicyGuard {
    pub read_only: bool,
    pub enforce_package_allowlist: bool,
    pub require_lease: bool,
    pub require_biometric_lease: bool,
    pub allowed_packages: Vec<String>,
    pub scrub_passwords: bool,
    pub redact_secrets: bool,
    pub active_lease: Option<SignedSessionLease>,
    wireless_cidrs: CidrSet,
}

impl PolicyGuard {
    pub fn new(policy: &PolicyConfig, network: &NetworkConfig) -> Result<Self, PolicyError> {
        let wireless_cidrs = CidrSet::from_entries(&network.allowed_wireless_cidrs).map_err(
            |reason| PolicyError::WirelessTargetDenied {
                target: "network.allowed_wireless_cidrs".to_string(),
                reason,
            },
        )?;
        Ok(Self {
            read_only: policy.read_only,
            enforce_package_allowlist: policy.enforce_package_allowlist,
            require_lease: policy.require_lease,
            require_biometric_lease: policy.require_biometric_lease,
            allowed_packages: policy.allowed_packages.clone(),
            scrub_passwords: policy.scrub_passwords,
            redact_secrets: policy.redact_secrets,
            active_lease: None,
            wireless_cidrs,
        })
    }

    /// Attaches a verified Approver-signed Session Lease to this guard.
    pub fn set_active_lease(&mut self, lease: Option<SignedSessionLease>) {
        self.active_lease = lease;
    }

    /// Checks whether a mutating device action is allowed under Read-Only, package policy,
    /// and any active (or required) Approver-signed Session Lease.
    pub fn check_mutation(
        &self,
        action: &str,
        foreground_package: Option<&str>,
    ) -> Result<(), PolicyError> {
        self.check_scoped_action(action, LeaseScope::Control, foreground_package)
    }

    /// Scope-aware policy check (`Control` for taps/typing/launch, `Install` for APK installs, etc.).
    pub fn check_scoped_action(
        &self,
        action: &str,
        required_scope: LeaseScope,
        foreground_package: Option<&str>,
    ) -> Result<(), PolicyError> {
        if self.read_only && required_scope > LeaseScope::ReadOnly {
            return Err(PolicyError::ReadOnly {
                action: action.to_string(),
            });
        }
        if self.enforce_package_allowlist && required_scope > LeaseScope::ReadOnly {
            let pkg = foreground_package.ok_or_else(|| PolicyError::UnknownForegroundPackage {
                action: action.to_string(),
            })?;
            if !self.is_package_allowed(pkg) {
                return Err(PolicyError::PackageNotAllowed {
                    action: action.to_string(),
                    package: pkg.to_string(),
                });
            }
        }
        // Enforce active Session Lease if present OR mandatory via `require_lease`.
        // App-Package Fence (`lease.claims.allowed_packages`) is enforced on ALL scopes including
        // ReadOnly (screenshots/snapshots) so a self-signed lease on a personal phone can never
        // capture screens outside the scoped app under test.
        if let Some(lease) = &self.active_lease {
            let now = now_unix_secs();
            if !lease.claims.allowed_packages.is_empty()
                && foreground_package.is_none()
                && required_scope != LeaseScope::Install
            {
                return Err(PolicyError::UnknownForegroundPackage {
                    action: action.to_string(),
                });
            }
            lease
                .check_authorization(
                    required_scope,
                    if required_scope == LeaseScope::Install {
                        None
                    } else {
                        foreground_package
                    },
                    self.require_biometric_lease,
                    now,
                )
                .map_err(|e| PolicyError::LeaseDenied {
                    action: action.to_string(),
                    reason: e.to_string(),
                })?;
        } else if self.require_lease {
            return Err(PolicyError::LeaseRequired {
                action: action.to_string(),
                required_scope,
            });
        }
        Ok(())
    }

    /// Matches a package name against simple glob patterns (`com.gtfostudios.*`, exact match, or `*`).
    #[must_use]
    pub fn is_package_allowed(&self, package: &str) -> bool {
        let pkg = package.trim();
        if pkg.is_empty() {
            return false;
        }
        self.allowed_packages
            .iter()
            .any(|pattern| wildcard_match(pattern.trim(), pkg))
    }

    /// Validates a Wireless ADB `host:port` endpoint against the configured LAN/loopback `CidrSet`.
    /// Prevents accidentally pairing or connecting to public internet addresses.
    pub fn validate_wireless_target(&self, host_port: &str) -> Result<String, PolicyError> {
        let trimmed = host_port.trim();
        let (host, port_str) =
            split_host_port(trimmed).ok_or_else(|| PolicyError::WirelessTargetDenied {
                target: trimmed.to_string(),
                reason: "expected host:port (e.g. 192.168.1.50:5555)".to_string(),
            })?;
        let port: u16 = port_str
            .parse()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| PolicyError::WirelessTargetDenied {
                target: trimmed.to_string(),
                reason: "invalid TCP port (must be 1..=65535)".to_string(),
            })?;

        // Fast-path direct IP literals, otherwise resolve and verify EVERY resolved IP is in CidrSet.
        if let Some(ip) = parse_ip(host) {
            self.check_ip_allowed(trimmed, ip)?;
            return Ok(format_host_port(ip, port));
        }

        let resolved: Vec<IpAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| PolicyError::WirelessTargetDenied {
                target: trimmed.to_string(),
                reason: format!("DNS resolution failed: {e}"),
            })?
            .map(|sa| normalize_ip(sa.ip()))
            .collect();

        if resolved.is_empty() {
            return Err(PolicyError::WirelessTargetDenied {
                target: trimmed.to_string(),
                reason: "hostname resolved to zero addresses".to_string(),
            });
        }
        for ip in &resolved {
            self.check_ip_allowed(trimmed, *ip)?;
        }
        // Pin to the first verified IP so ADB never re-resolves to a different address (TOCTOU guard).
        Ok(format_host_port(resolved[0], port))
    }

    fn check_ip_allowed(&self, target: &str, ip: IpAddr) -> Result<(), PolicyError> {
        let norm = normalize_ip(ip);
        if !self.wireless_cidrs.contains(norm) {
            return Err(PolicyError::WirelessTargetDenied {
                target: target.to_string(),
                reason: format!("IP {norm} is outside allowed_wireless_cidrs"),
            });
        }
        Ok(())
    }

    /// Scrubs Trojan-Source bidi/zero-width/tag characters and optionally redacts secrets.
    #[must_use]
    pub fn sanitize_untrusted(&self, raw: &str) -> String {
        let scrubbed = scrub_untrusted_text(raw);
        if self.redact_secrets {
            redact_secrets(&scrubbed)
        } else {
            scrubbed
        }
    }
}

fn split_host_port(s: &str) -> Option<(&str, &str)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once("]:")?;
        Some((host, after))
    } else {
        let (host, port) = s.rsplit_once(':')?;
        if host.contains(':') {
            return None;
        }
        Some((host, port))
    }
}

fn format_host_port(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return text.starts_with(prefix);
    }
    pattern == text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireless_cidr_guard_allows_lan_and_blocks_public_ips() {
        let guard = PolicyGuard::new(&PolicyConfig::default(), &NetworkConfig::default())
            .expect("guard");
        assert_eq!(
            guard.validate_wireless_target("192.168.1.50:5555").expect("lan"),
            "192.168.1.50:5555"
        );
        assert_eq!(
            guard.validate_wireless_target("127.0.0.1:5555").expect("loopback"),
            "127.0.0.1:5555"
        );
        assert!(guard.validate_wireless_target("8.8.8.8:5555").is_err());
        assert!(guard.validate_wireless_target("192.168.1.50:0").is_err());
    }

    #[test]
    fn read_only_and_package_allowlist_enforce_mutations() {
        let mut policy = PolicyConfig {
            enforce_package_allowlist: true,
            ..PolicyConfig::default()
        };
        let guard = PolicyGuard::new(&policy, &NetworkConfig::default()).expect("guard");

        guard
            .check_mutation("tap", Some("com.gtfostudios.radio"))
            .expect("allowed prefix");
        assert!(guard
            .check_mutation("tap", Some("com.android.vending"))
            .is_err());
        assert!(guard.check_mutation("tap", None).is_err());

        policy.read_only = true;
        let ro_guard = PolicyGuard::new(&policy, &NetworkConfig::default()).expect("ro guard");
        assert!(ro_guard
            .check_mutation("tap", Some("com.gtfostudios.radio"))
            .is_err());
    }

    #[test]
    fn sanitize_untrusted_strips_bidi_and_redacts_tokens() {
        let guard = PolicyGuard::new(&PolicyConfig::default(), &NetworkConfig::default())
            .expect("guard");
        let dirty = "hello\u{202E}world Authorization: Bearer supersecrettoken123456";
        let clean = guard.sanitize_untrusted(dirty);
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains("supersecrettoken123456"));
    }

    #[test]
    fn lease_package_fence_blocks_readonly_screenshots_outside_app() {
        use crate::session_lease::{LeaseAuthLevel, SessionLeaseClaims, SignedSessionLease};
        let mut guard = PolicyGuard::new(&PolicyConfig::default(), &NetworkConfig::default())
            .expect("guard");
        let now = now_unix_secs();
        guard.set_active_lease(Some(SignedSessionLease {
            claims: SessionLeaseClaims {
                lease_id: "ls-fence".to_string(),
                approver_id: "apr-self".to_string(),
                target_device_id: "mob-self".to_string(),
                host_id: "*".to_string(),
                scope: LeaseScope::Control,
                allowed_packages: vec!["com.example.myapp".to_string()],
                auth_level: LeaseAuthLevel::BiometricStrong,
                issued_at: now - 5,
                expires_at: now + 900,
                nonce: "deadbeef12345678".to_string(),
            },
            signature_b64: "sig".to_string(),
        }));

        // Allowed inside scoped package
        guard
            .check_scoped_action("screenshot", LeaseScope::ReadOnly, Some("com.example.myapp"))
            .expect("scoped app allowed");
        // Blocked outside scoped package (e.g. Gmail or banking) and when foreground is unknown
        assert!(guard
            .check_scoped_action("screenshot", LeaseScope::ReadOnly, Some("com.google.android.gm"))
            .is_err());
        assert!(guard
            .check_scoped_action("screenshot", LeaseScope::ReadOnly, None)
            .is_err());
    }
}
