//! Pure-Rust `#![forbid(unsafe_code)]` IPv4/IPv6 CIDR matching and GCRA rate limiting.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:192.168.1.1`) to plain IPv4.
#[must_use]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Parses a bare IP or bracketed IPv6 literal (`[::1]`), normalizing IPv4-mapped IPv6.
#[must_use]
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    stripped.parse::<IpAddr>().ok().map(normalize_ip)
}

/// A parsed IPv4 or IPv6 CIDR block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl IpCidr {
    /// Parses `"192.168.1.0/24"`, `"127.0.0.1"`, `"::1/128"`, or `"::1"`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let (addr_part, prefix_part) = match trimmed.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (trimmed, None),
        };
        let ip = parse_ip(addr_part)?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_part {
                    Some(p) => p.parse::<u8>().ok()?,
                    None => 32,
                };
                if prefix > 32 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                Some(Self::V4 {
                    network: u32::from(v4) & mask,
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_part {
                    Some(p) => p.parse::<u8>().ok()?,
                    None => 128,
                };
                if prefix > 128 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                Some(Self::V6 {
                    network: u128::from(v6) & mask,
                    prefix,
                })
            }
        }
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let norm = normalize_ip(ip);
        match (*self, norm) {
            (Self::V4 { network, prefix }, IpAddr::V4(v4)) => {
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                (u32::from(v4) & mask) == network
            }
            (Self::V6 { network, prefix }, IpAddr::V6(v6)) => {
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                (u128::from(v6) & mask) == network
            }
            _ => false,
        }
    }

    #[must_use]
    pub fn network(&self) -> IpAddr {
        match *self {
            Self::V4 { network, .. } => IpAddr::V4(Ipv4Addr::from(network)),
            Self::V6 { network, .. } => IpAddr::V6(Ipv6Addr::from(network)),
        }
    }

    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        match *self {
            Self::V4 { prefix, .. } | Self::V6 { prefix, .. } => prefix,
        }
    }

    #[must_use]
    pub fn canonical_string(&self) -> String {
        match *self {
            Self::V4 { network, prefix } => format!("{}/{prefix}", Ipv4Addr::from(network)),
            Self::V6 { network, prefix } => format!("{}/{prefix}", Ipv6Addr::from(network)),
        }
    }
}

/// Collection of allowed CIDR ranges for fast LAN / loopback enforcement.
#[derive(Debug, Clone, Default)]
pub struct CidrSet {
    entries: Vec<IpCidr>,
}

impl CidrSet {
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn from_entries<S: AsRef<str>>(entries: &[S]) -> Result<Self, String> {
        let mut parsed = Vec::with_capacity(entries.len());
        for raw in entries {
            let s = raw.as_ref();
            let cidr = IpCidr::parse(s).ok_or_else(|| format!("invalid CIDR entry: {s:?}"))?;
            parsed.push(cidr);
        }
        Ok(Self { entries: parsed })
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let norm = normalize_ip(ip);
        self.entries.iter().any(|c| c.contains(norm))
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Result returned by [`GcraLimiter::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcraDecision {
    allowed: bool,
}

impl GcraDecision {
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        self.allowed
    }
}

/// Thread-safe per-key Generic Cell Rate Algorithm (GCRA) leaky-bucket rate limiter.
#[derive(Debug)]
pub struct GcraLimiter<K: Eq + Hash> {
    emission_interval: Duration,
    delay_tolerance: Duration,
    max_keys: usize,
    tat: Mutex<HashMap<K, Instant>>,
}

impl<K: Eq + Hash> GcraLimiter<K> {
    #[must_use]
    pub fn new(rate_per_sec: f64, burst: u32, max_keys: usize) -> Self {
        let safe_rate = if rate_per_sec.is_finite() && rate_per_sec > 0.0 {
            rate_per_sec
        } else {
            1.0
        };
        let emission = Duration::from_secs_f64(1.0 / safe_rate);
        let burst_n = burst.max(1) as f64;
        let tolerance = Duration::from_secs_f64((burst_n - 1.0).max(0.0) / safe_rate);
        Self {
            emission_interval: emission,
            delay_tolerance: tolerance,
            max_keys: max_keys.max(16),
            tat: Mutex::new(HashMap::new()),
        }
    }

    /// Checks whether a request for `key` is permitted under the GCRA rate/burst limit.
    #[must_use]
    pub fn check(&self, key: K) -> GcraDecision {
        let now = Instant::now();
        let mut map = self.tat.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= self.max_keys && !map.contains_key(&key) {
            map.retain(|_, &mut t| t > now);
            if map.len() >= self.max_keys {
                map.clear();
            }
        }
        let tat = map.get(&key).copied().unwrap_or(now);
        let allow_at = tat.checked_sub(self.delay_tolerance).unwrap_or(now);
        if now < allow_at {
            return GcraDecision { allowed: false };
        }
        let next_tat = tat.max(now) + self.emission_interval;
        map.insert(key, next_tat);
        GcraDecision { allowed: true }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_set_matches_v4_and_mapped_v6() {
        let set = CidrSet::from_entries(&["127.0.0.1/32", "192.168.0.0/16", "::1/128"]).unwrap();
        assert!(set.contains("127.0.0.1".parse().unwrap()));
        assert!(set.contains("192.168.42.9".parse().unwrap()));
        assert!(set.contains("::ffff:192.168.42.9".parse().unwrap()));
        assert!(!set.contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn gcra_enforces_burst_limit() {
        let lim = GcraLimiter::new(0.2, 3, 64);
        assert!(lim.check("10.0.0.5").is_allowed());
        assert!(lim.check("10.0.0.5").is_allowed());
        assert!(lim.check("10.0.0.5").is_allowed());
        assert!(!lim.check("10.0.0.5").is_allowed());
    }
}
