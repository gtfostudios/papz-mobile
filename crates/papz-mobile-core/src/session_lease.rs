//! Cryptographically signed, time-boxed & package-scoped Session Leases (`papz-lease-v1`)
//! and signed remote Admin commands (`papz-admin-v1`) using ECDSA P-256 (SHA256withECDSA ASN.1 DER).
//!
//! Interop contract:
//! - Android Controller/Approver Mode signs with `AndroidKeyStore` ECDSA P-256 (`SHA256withECDSA`,
//!   biometric-bound via `BiometricPrompt.CryptoObject` when screen lock/biometrics are enrolled).
//! - Rust host & Dev Target verify signatures against pinned X.509 SPKI DER public keys using
//!   `aws-lc-rs` (`ECDSA_P256_SHA256_ASN1`), with zero unsafe code.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1,
    ECDSA_P256_SHA256_ASN1_SIGNING,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use crate::sec::{atomic_write_file, random_bytes_32, sha256_hex};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Fixed 26-byte X.509 SubjectPublicKeyInfo DER header for `id-ecPublicKey` + `prime256v1` (P-256).
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

#[derive(Debug, Error)]
pub enum SessionLeaseError {
    #[error("invalid P-256 public key (expected base64url X.509 SPKI DER or 65-byte uncompressed point): {0}")]
    InvalidPublicKey(String),
    #[error("invalid base64url signature: {0}")]
    InvalidSignatureEncoding(String),
    #[error("ECDSA P-256 signature verification failed")]
    SignatureInvalid,
    #[error("lease '{lease_id}' expired at unix {expires_at} (now {now})")]
    Expired {
        lease_id: String,
        expires_at: u64,
        now: u64,
    },
    #[error("lease '{lease_id}' is not yet valid (issued_at {issued_at} > now {now})")]
    NotYetValid {
        lease_id: String,
        issued_at: u64,
        now: u64,
    },
    #[error("lease '{lease_id}' is bound to device '{expected}', not '{actual}'")]
    TargetDeviceMismatch {
        lease_id: String,
        expected: String,
        actual: String,
    },
    #[error("lease '{lease_id}' scope '{have}' does not permit '{need}'")]
    InsufficientScope {
        lease_id: String,
        have: LeaseScope,
        need: LeaseScope,
    },
    #[error("lease '{lease_id}' auth_level '{have}' does not satisfy biometric requirement")]
    BiometricRequired {
        lease_id: String,
        have: LeaseAuthLevel,
    },
    #[error("lease '{lease_id}' does not permit package '{package}'")]
    PackageDenied { lease_id: String, package: String },
    #[error("approver '{approver_id}' is not in the trusted approvers list")]
    UntrustedApprover { approver_id: String },
    #[error("lease signing error: {0}")]
    Signing(String),
    #[error("lease store I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("lease store parse error: {0}")]
    Parse(String),
}

/// Hierarchical capability scope granted by an Approver-signed Session Lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseScope {
    ReadOnly = 0,
    Control = 1,
    Install = 2,
    Admin = 3,
}

impl LeaseScope {
    #[must_use]
    pub fn as_wire(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Control => "control",
            Self::Install => "install",
            Self::Admin => "admin",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read_only" | "readonly" | "read" => Some(Self::ReadOnly),
            "control" | "tap" | "interact" => Some(Self::Control),
            "install" | "apk" => Some(Self::Install),
            "admin" | "full" => Some(Self::Admin),
            _ => None,
        }
    }

    #[must_use]
    pub fn permits(self, required: Self) -> bool {
        self >= required
    }
}

impl fmt::Display for LeaseScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_wire())
    }
}

/// Cryptographic authentication strength asserted by the signing Approver device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseAuthLevel {
    /// Hardware AndroidKeyStore key unlocked via `BiometricPrompt.CryptoObject` (BIOMETRIC_STRONG).
    BiometricStrong,
    /// Hardware key unlocked via device PIN/pattern/passkey (`DEVICE_CREDENTIAL`).
    DeviceCredential,
    /// Dev phone or workstation key with no biometric lock enrolled (explicitly tagged so strict policies reject it).
    DevUnlocked,
}

impl LeaseAuthLevel {
    #[must_use]
    pub fn as_wire(self) -> &'static str {
        match self {
            Self::BiometricStrong => "biometric_strong",
            Self::DeviceCredential => "device_credential",
            Self::DevUnlocked => "dev_unlocked",
        }
    }

    #[must_use]
    pub fn satisfies_biometric_policy(self) -> bool {
        matches!(self, Self::BiometricStrong | Self::DeviceCredential)
    }
}

impl fmt::Display for LeaseAuthLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_wire())
    }
}

/// Trusted Approver identity (e.g. user's personal phone in Controller/Approver Mode, or local workstation key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedApprover {
    pub approver_id: String,
    pub approver_name: String,
    /// Base64URL (no padding) of standard 91-byte X.509 SPKI DER ECDSA P-256 public key.
    pub pubkey_spki_b64: String,
    #[serde(default)]
    pub added_at_unix: u64,
}

impl TrustedApprover {
    /// Short 12-hex-char SHA-256 fingerprint of the SPKI public key for human/AI display.
    #[must_use]
    pub fn pubkey_fingerprint_short(&self) -> String {
        let fp = sha256_hex(self.pubkey_spki_b64.as_bytes());
        fp.chars().take(12).collect()
    }
}

/// Signed claims of a time-boxed, package-scoped AI Session Lease (`papz-lease-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLeaseClaims {
    pub lease_id: String,
    pub approver_id: String,
    pub target_device_id: String,
    #[serde(default = "default_star")]
    pub host_id: String,
    pub scope: LeaseScope,
    #[serde(default)]
    pub allowed_packages: Vec<String>,
    pub auth_level: LeaseAuthLevel,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce: String,
}

fn default_star() -> String {
    "*".to_string()
}

impl SessionLeaseClaims {
    /// Deterministic newline-delimited canonical signing string shared across Rust & Kotlin.
    #[must_use]
    pub fn canonical_signing_string(&self) -> String {
        let mut pkgs: Vec<&str> = self
            .allowed_packages
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        pkgs.sort_unstable();
        pkgs.dedup();
        let pkg_str = if pkgs.is_empty() {
            "*".to_string()
        } else {
            pkgs.join(",")
        };
        let host = if self.host_id.trim().is_empty() {
            "*"
        } else {
            self.host_id.trim()
        };
        format!(
            "papz-lease-v1\nlease_id={}\napprover_id={}\ntarget_device_id={}\nhost_id={}\nscope={}\npackages={}\nauth_level={}\nissued_at={}\nexpires_at={}\nnonce={}",
            self.lease_id.trim(),
            self.approver_id.trim(),
            self.target_device_id.trim(),
            host,
            self.scope.as_wire(),
            pkg_str,
            self.auth_level.as_wire(),
            self.issued_at,
            self.expires_at,
            self.nonce.trim(),
        )
    }

    #[must_use]
    pub fn remaining_secs(&self, now_unix: u64) -> u64 {
        self.expires_at.saturating_sub(now_unix)
    }

    #[must_use]
    pub fn is_package_allowed(&self, package: &str) -> bool {
        if self.allowed_packages.is_empty() {
            return true;
        }
        let pkg = package.trim();
        if pkg.is_empty() {
            return false;
        }
        self.allowed_packages.iter().any(|pat| {
            let p = pat.trim();
            if p == "*" {
                true
            } else if let Some(prefix) = p.strip_suffix('*') {
                pkg.starts_with(prefix)
            } else {
                p == pkg
            }
        })
    }
}

/// Complete Session Lease envelope (`claims` + Base64URL ASN.1 DER `SHA256withECDSA` signature).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSessionLease {
    pub claims: SessionLeaseClaims,
    pub signature_b64: String,
}

impl SignedSessionLease {
    /// Verifies the ECDSA P-256 signature against `pubkey_spki_b64` plus clock & target checks.
    pub fn verify(
        &self,
        pubkey_spki_b64: &str,
        expected_target_device_id: Option<&str>,
        now_unix: u64,
    ) -> Result<(), SessionLeaseError> {
        verify_ecdsa_p256_spki(
            pubkey_spki_b64,
            self.claims.canonical_signing_string().as_bytes(),
            &self.signature_b64,
        )?;
        // Allow 60s of clock skew between personal phone, dev phone, and workstation.
        const SKEW_SECS: u64 = 60;
        if self.claims.issued_at > now_unix.saturating_add(SKEW_SECS) {
            return Err(SessionLeaseError::NotYetValid {
                lease_id: self.claims.lease_id.clone(),
                issued_at: self.claims.issued_at,
                now: now_unix,
            });
        }
        if now_unix > self.claims.expires_at {
            return Err(SessionLeaseError::Expired {
                lease_id: self.claims.lease_id.clone(),
                expires_at: self.claims.expires_at,
                now: now_unix,
            });
        }
        if let Some(expected) = expected_target_device_id {
            if self.claims.target_device_id != "*" && self.claims.target_device_id != expected {
                return Err(SessionLeaseError::TargetDeviceMismatch {
                    lease_id: self.claims.lease_id.clone(),
                    expected: expected.to_string(),
                    actual: self.claims.target_device_id.clone(),
                });
            }
        }
        Ok(())
    }

    /// Verifies against a list of trusted approvers by matching `claims.approver_id`.
    pub fn verify_with_approvers(
        &self,
        approvers: &[TrustedApprover],
        expected_target_device_id: Option<&str>,
        now_unix: u64,
    ) -> Result<(), SessionLeaseError> {
        let approver = approvers
            .iter()
            .find(|a| a.approver_id == self.claims.approver_id)
            .ok_or_else(|| SessionLeaseError::UntrustedApprover {
                approver_id: self.claims.approver_id.clone(),
            })?;
        self.verify(&approver.pubkey_spki_b64, expected_target_device_id, now_unix)
    }

    /// Checks whether this verified lease authorizes `required_scope` and optional foreground `package`.
    pub fn check_authorization(
        &self,
        required_scope: LeaseScope,
        package: Option<&str>,
        require_biometric: bool,
        now_unix: u64,
    ) -> Result<(), SessionLeaseError> {
        if now_unix > self.claims.expires_at {
            return Err(SessionLeaseError::Expired {
                lease_id: self.claims.lease_id.clone(),
                expires_at: self.claims.expires_at,
                now: now_unix,
            });
        }
        if require_biometric && !self.claims.auth_level.satisfies_biometric_policy() {
            return Err(SessionLeaseError::BiometricRequired {
                lease_id: self.claims.lease_id.clone(),
                have: self.claims.auth_level,
            });
        }
        if !self.claims.scope.permits(required_scope) {
            return Err(SessionLeaseError::InsufficientScope {
                lease_id: self.claims.lease_id.clone(),
                have: self.claims.scope,
                need: required_scope,
            });
        }
        if let Some(pkg) = package {
            if !self.claims.is_package_allowed(pkg) {
                return Err(SessionLeaseError::PackageDenied {
                    lease_id: self.claims.lease_id.clone(),
                    package: pkg.to_string(),
                });
            }
        }
        Ok(())
    }
}

/// Signed remote Admin command (`papz-admin-v1`) sent from Controller/Approver Mode to Dev Target `:8466`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminCommandClaims {
    pub approver_id: String,
    pub target_device_id: String,
    /// One of: `pause`, `resume`, `add_cidr`, `remove_cidr`, `revoke_host`, `deny_request`, `set_require_lease`.
    pub action: String,
    #[serde(default)]
    pub arg: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce: String,
}

impl AdminCommandClaims {
    #[must_use]
    pub fn canonical_signing_string(&self) -> String {
        format!(
            "papz-admin-v1\napprover_id={}\ntarget_device_id={}\naction={}\narg={}\nissued_at={}\nexpires_at={}\nnonce={}",
            self.approver_id.trim(),
            self.target_device_id.trim(),
            self.action.trim(),
            self.arg.trim(),
            self.issued_at,
            self.expires_at,
            self.nonce.trim(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAdminCommand {
    pub claims: AdminCommandClaims,
    pub signature_b64: String,
}

impl SignedAdminCommand {
    pub fn verify(
        &self,
        pubkey_spki_b64: &str,
        expected_target_device_id: &str,
        now_unix: u64,
    ) -> Result<(), SessionLeaseError> {
        verify_ecdsa_p256_spki(
            pubkey_spki_b64,
            self.claims.canonical_signing_string().as_bytes(),
            &self.signature_b64,
        )?;
        if now_unix > self.claims.expires_at {
            return Err(SessionLeaseError::Expired {
                lease_id: self.claims.nonce.clone(),
                expires_at: self.claims.expires_at,
                now: now_unix,
            });
        }
        if self.claims.target_device_id != expected_target_device_id {
            return Err(SessionLeaseError::TargetDeviceMismatch {
                lease_id: self.claims.nonce.clone(),
                expected: expected_target_device_id.to_string(),
                actual: self.claims.target_device_id.clone(),
            });
        }
        Ok(())
    }
}

/// Local ECDSA P-256 Approver keypair (used for workstation local approval fallback & automated tests).
pub struct LocalApproverKey {
    pub approver_id: String,
    pub approver_name: String,
    keypair: EcdsaKeyPair,
    pubkey_spki_b64: String,
}

impl LocalApproverKey {
    /// Generates a fresh ECDSA P-256 keypair and returns `(LocalApproverKey, pkcs8_der_bytes)`.
    pub fn generate(approver_name: impl Into<String>) -> Result<(Self, Vec<u8>), SessionLeaseError> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|e| SessionLeaseError::Signing(e.to_string()))?;
        let pkcs8_bytes = pkcs8.as_ref().to_vec();
        let key = Self::from_pkcs8(approver_name, &pkcs8_bytes)?;
        Ok((key, pkcs8_bytes))
    }

    pub fn from_pkcs8(
        approver_name: impl Into<String>,
        pkcs8_der: &[u8],
    ) -> Result<Self, SessionLeaseError> {
        let keypair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_der)
            .map_err(|e| SessionLeaseError::Signing(e.to_string()))?;
        let raw_pub = keypair.public_key().as_ref();
        if raw_pub.len() != 65 || raw_pub[0] != 0x04 {
            return Err(SessionLeaseError::InvalidPublicKey(
                "generated P-256 public key was not 65-byte uncompressed SEC1".to_string(),
            ));
        }
        let mut spki = Vec::with_capacity(P256_SPKI_PREFIX.len() + raw_pub.len());
        spki.extend_from_slice(&P256_SPKI_PREFIX);
        spki.extend_from_slice(raw_pub);
        let pubkey_spki_b64 = URL_SAFE_NO_PAD.encode(&spki);
        let fp = sha256_hex(&spki);
        let approver_id = format!("apr-{}", &fp[..12]);
        Ok(Self {
            approver_id,
            approver_name: approver_name.into(),
            keypair,
            pubkey_spki_b64,
        })
    }

    /// Loads or creates the workstation local approver key at `path` (`0600`).
    pub fn load_or_create(path: &Path, approver_name: &str) -> Result<Self, SessionLeaseError> {
        if path.exists() {
            let bytes = std::fs::read(path)?;
            return Self::from_pkcs8(approver_name, &bytes);
        }
        let (key, pkcs8) = Self::generate(approver_name)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        atomic_write_file(path, &pkcs8, 0o600)?;
        Ok(key)
    }

    #[must_use]
    pub fn pubkey_spki_b64(&self) -> &str {
        &self.pubkey_spki_b64
    }

    #[must_use]
    pub fn trusted_record(&self) -> TrustedApprover {
        TrustedApprover {
            approver_id: self.approver_id.clone(),
            approver_name: self.approver_name.clone(),
            pubkey_spki_b64: self.pubkey_spki_b64.clone(),
            added_at_unix: now_unix_secs(),
        }
    }

    pub fn sign_lease(
        &self,
        mut claims: SessionLeaseClaims,
    ) -> Result<SignedSessionLease, SessionLeaseError> {
        claims.approver_id = self.approver_id.clone();
        if claims.lease_id.trim().is_empty() {
            claims.lease_id = format!("ls-{}", &sha256_hex(&random_bytes_32())[..12]);
        }
        if claims.nonce.trim().is_empty() {
            claims.nonce = sha256_hex(&random_bytes_32())[..16].to_string();
        }
        let rng = SystemRandom::new();
        let sig = self
            .keypair
            .sign(&rng, claims.canonical_signing_string().as_bytes())
            .map_err(|e| SessionLeaseError::Signing(e.to_string()))?;
        Ok(SignedSessionLease {
            claims,
            signature_b64: URL_SAFE_NO_PAD.encode(sig.as_ref()),
        })
    }

    pub fn sign_admin(
        &self,
        mut claims: AdminCommandClaims,
    ) -> Result<SignedAdminCommand, SessionLeaseError> {
        claims.approver_id = self.approver_id.clone();
        if claims.nonce.trim().is_empty() {
            claims.nonce = sha256_hex(&random_bytes_32())[..16].to_string();
        }
        let rng = SystemRandom::new();
        let sig = self
            .keypair
            .sign(&rng, claims.canonical_signing_string().as_bytes())
            .map_err(|e| SessionLeaseError::Signing(e.to_string()))?;
        Ok(SignedAdminCommand {
            claims,
            signature_b64: URL_SAFE_NO_PAD.encode(sig.as_ref()),
        })
    }
}

/// Verifies a Base64URL ASN.1 DER `SHA256withECDSA` signature using a Base64URL X.509 SPKI P-256 public key.
pub fn verify_ecdsa_p256_spki(
    pubkey_spki_b64: &str,
    message: &[u8],
    signature_b64: &str,
) -> Result<(), SessionLeaseError> {
    let raw_point = decode_p256_uncompressed_point(pubkey_spki_b64)?;
    let sig_bytes = decode_b64_flexible(signature_b64)
        .map_err(|e| SessionLeaseError::InvalidSignatureEncoding(e.to_string()))?;
    let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, raw_point);
    verifier
        .verify(message, &sig_bytes)
        .map_err(|_| SessionLeaseError::SignatureInvalid)
}

fn decode_p256_uncompressed_point(pubkey_b64: &str) -> Result<Vec<u8>, SessionLeaseError> {
    let bytes = decode_b64_flexible(pubkey_b64)
        .map_err(|e| SessionLeaseError::InvalidPublicKey(e.to_string()))?;
    if bytes.len() == 91 && bytes.starts_with(&P256_SPKI_PREFIX) && bytes[26] == 0x04 {
        return Ok(bytes[26..].to_vec());
    }
    if bytes.len() == 65 && bytes[0] == 0x04 {
        return Ok(bytes);
    }
    Err(SessionLeaseError::InvalidPublicKey(format!(
        "unexpected key length {} bytes",
        bytes.len()
    )))
}

fn decode_b64_flexible(input: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let trimmed = input.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LeaseStoreFile {
    #[serde(default)]
    leases: Vec<SignedSessionLease>,
}

/// File-backed store of active verified Session Leases (`~/.config/papz-mobile/leases.toml`, `0600`).
#[derive(Debug, Clone)]
pub struct SessionLeaseStore {
    path: PathBuf,
}

impl SessionLeaseStore {
    #[must_use]
    pub fn open(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn list(&self) -> Result<Vec<SignedSessionLease>, SessionLeaseError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&self.path)?;
        let parsed: LeaseStoreFile =
            toml::from_str(&raw).map_err(|e| SessionLeaseError::Parse(e.to_string()))?;
        Ok(parsed.leases)
    }

    pub fn upsert(&self, lease: SignedSessionLease) -> Result<(), SessionLeaseError> {
        let now = now_unix_secs();
        let mut leases = self.list()?;
        // Prune expired leases while updating.
        leases.retain(|l| l.claims.expires_at > now && l.claims.lease_id != lease.claims.lease_id);
        leases.push(lease);
        self.save(&leases)
    }

    pub fn revoke(&self, lease_id: &str) -> Result<bool, SessionLeaseError> {
        let mut leases = self.list()?;
        let before = leases.len();
        leases.retain(|l| l.claims.lease_id != lease_id);
        let removed = leases.len() != before;
        if removed {
            self.save(&leases)?;
        }
        Ok(removed)
    }

    pub fn clear_all(&self) -> Result<(), SessionLeaseError> {
        self.save(&[])
    }

    /// Finds the strongest unexpired, cryptographically valid lease for `target_device_id`
    /// signed by any trusted approver in `approvers`.
    pub fn find_valid_lease(
        &self,
        target_device_id: Option<&str>,
        approvers: &[TrustedApprover],
        now_unix: u64,
    ) -> Result<Option<SignedSessionLease>, SessionLeaseError> {
        let leases = self.list()?;
        let mut best: Option<SignedSessionLease> = None;
        for lease in leases {
            if lease
                .verify_with_approvers(approvers, target_device_id, now_unix)
                .is_ok()
            {
                let replace = match &best {
                    None => true,
                    Some(cur) => {
                        (lease.claims.scope, lease.claims.expires_at)
                            > (cur.claims.scope, cur.claims.expires_at)
                    }
                };
                if replace {
                    best = Some(lease);
                }
            }
        }
        Ok(best)
    }

    fn save(&self, leases: &[SignedSessionLease]) -> Result<(), SessionLeaseError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = LeaseStoreFile {
            leases: leases.to_vec(),
        };
        let encoded =
            toml::to_string_pretty(&file).map_err(|e| SessionLeaseError::Parse(e.to_string()))?;
        atomic_write_file(&self.path, encoded.as_bytes(), 0o600)?;
        Ok(())
    }
}

/// Default active lease ledger path (`$XDG_CONFIG_HOME/papz-mobile/leases.toml`).
#[must_use]
pub fn default_lease_store_path() -> PathBuf {
    config_dir().join("leases.toml")
}

/// Default workstation local approver key path (`$XDG_CONFIG_HOME/papz-mobile/local_approver.p8`).
#[must_use]
pub fn default_local_approver_key_path() -> PathBuf {
    config_dir().join("local_approver.p8")
}

fn config_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("papz-mobile");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".config/papz-mobile");
        }
    }
    PathBuf::from(".")
}

/// Parses a human duration like `"15m"`, `"2h"`, `"90s"`, or raw seconds `"900"`.
pub fn parse_duration_secs(raw: &str) -> Option<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Some(num) = s.strip_suffix('s') {
        return num.trim().parse::<u64>().ok().filter(|v| *v > 0);
    }
    if let Some(num) = s.strip_suffix('m') {
        return num
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|v| *v > 0)
            .map(|v| v.saturating_mul(60));
    }
    if let Some(num) = s.strip_suffix('h') {
        return num
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|v| *v > 0)
            .map(|v| v.saturating_mul(3600));
    }
    s.parse::<u64>().ok().filter(|v| *v > 0)
}

#[must_use]
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_p256_lease_sign_verify_and_tamper_rejection() {
        let (key, _pkcs8) = LocalApproverKey::generate("My Pixel Personal").expect("keygen");
        let now = 1_750_000_000;
        let claims = SessionLeaseClaims {
            lease_id: "ls-test001".to_string(),
            approver_id: key.approver_id.clone(),
            target_device_id: "mob-dev123".to_string(),
            host_id: "host-pc01".to_string(),
            scope: LeaseScope::Control,
            allowed_packages: vec!["com.gtfostudios.*".to_string()],
            auth_level: LeaseAuthLevel::BiometricStrong,
            issued_at: now,
            expires_at: now + 1800,
            nonce: "abcdef1234567890".to_string(),
        };

        let signed = key.sign_lease(claims).expect("sign");
        signed
            .verify(key.pubkey_spki_b64(), Some("mob-dev123"), now + 60)
            .expect("valid signature");

        // Scope & package authorization checks.
        signed
            .check_authorization(
                LeaseScope::Control,
                Some("com.gtfostudios.radio"),
                true,
                now + 60,
            )
            .expect("control on allowed package");
        assert!(matches!(
            signed.check_authorization(LeaseScope::Install, None, true, now + 60),
            Err(SessionLeaseError::InsufficientScope { .. })
        ));
        assert!(matches!(
            signed.check_authorization(
                LeaseScope::Control,
                Some("com.android.settings"),
                true,
                now + 60
            ),
            Err(SessionLeaseError::PackageDenied { .. })
        ));

        // Tampering with scope or expiry MUST invalidate signature.
        let mut tampered = signed.clone();
        tampered.claims.scope = LeaseScope::Admin;
        assert!(matches!(
            tampered.verify(key.pubkey_spki_b64(), Some("mob-dev123"), now + 60),
            Err(SessionLeaseError::SignatureInvalid)
        ));

        // Expired lease MUST fail.
        assert!(matches!(
            signed.verify(key.pubkey_spki_b64(), Some("mob-dev123"), now + 1801),
            Err(SessionLeaseError::Expired { .. })
        ));

        // Wrong target device MUST fail.
        assert!(matches!(
            signed.verify(key.pubkey_spki_b64(), Some("mob-other"), now + 60),
            Err(SessionLeaseError::TargetDeviceMismatch { .. })
        ));
    }

    #[test]
    fn signed_admin_command_roundtrip_and_biometric_policy() {
        let (key, _) = LocalApproverKey::generate("Personal Phone").expect("keygen");
        let now = 1_750_000_000;
        let cmd = key
            .sign_admin(AdminCommandClaims {
                approver_id: key.approver_id.clone(),
                target_device_id: "mob-dev123".to_string(),
                action: "pause".to_string(),
                arg: String::new(),
                issued_at: now,
                expires_at: now + 60,
                nonce: "nonce123".to_string(),
            })
            .expect("sign admin");
        cmd.verify(key.pubkey_spki_b64(), "mob-dev123", now + 10)
            .expect("admin verified");

        let dev_unlocked = key
            .sign_lease(SessionLeaseClaims {
                lease_id: "ls-dev".to_string(),
                approver_id: key.approver_id.clone(),
                target_device_id: "mob-dev123".to_string(),
                host_id: "*".to_string(),
                scope: LeaseScope::Control,
                allowed_packages: vec![],
                auth_level: LeaseAuthLevel::DevUnlocked,
                issued_at: now,
                expires_at: now + 900,
                nonce: "n2".to_string(),
            })
            .expect("sign");
        assert!(matches!(
            dev_unlocked.check_authorization(LeaseScope::Control, None, true, now + 10),
            Err(SessionLeaseError::BiometricRequired { .. })
        ));
        dev_unlocked
            .check_authorization(LeaseScope::Control, None, false, now + 10)
            .expect("dev_unlocked permitted when biometric not mandatory");
    }

    #[test]
    fn parse_duration_handles_units() {
        assert_eq!(parse_duration_secs("15m"), Some(900));
        assert_eq!(parse_duration_secs("2h"), Some(7200));
        assert_eq!(parse_duration_secs("45s"), Some(45));
        assert_eq!(parse_duration_secs("600"), Some(600));
        assert_eq!(parse_duration_secs("0m"), None);
    }
}
