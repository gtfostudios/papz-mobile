//! Pure-Rust `lockdownd` (TCP port `62078` over `usbmuxd`) protocol client.
//!
//! Exchanges big-endian 4-byte length-prefixed XML property lists to query device identity
//! (`QueryType`, `GetValue`) and launch on-device services (`StartService`) without requiring
//! `libimobiledevice` or any C FFI bindings.

use crate::error::IosError;
use crate::plist::PlistValue;
use crate::usbmux::{self, UsbmuxStream};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

/// Standard TCP port for Apple's `lockdownd` service inside an iOS device.
pub const LOCKDOWN_PORT: u16 = 62078;
/// Safety upper bound for a single `lockdownd` XML plist frame (8 MiB).
pub const MAX_LOCKDOWN_FRAME_LEN: usize = 8 * 1024 * 1024;
/// Client label sent in `lockdownd` requests.
const LOCKDOWN_CLIENT_LABEL: &str = "papz-mobile";

/// Core device metadata queried from `lockdownd` `GetValue` (default domain).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosDeviceDetails {
    pub udid: String,
    pub name: String,
    pub product_type: String,
    pub product_version: String,
    pub build_version: String,
    pub device_class: String,
}

/// Service endpoint metadata returned by `lockdownd` `StartService`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockdownServiceDescriptor {
    pub service: String,
    pub port: u16,
    pub enable_service_ssl: bool,
}

/// Encodes a [`PlistValue`] as a `lockdownd` wire frame (`u32 BE len` + XML plist bytes).
///
/// # Errors
/// Returns [`IosError::Protocol`] if the encoded XML exceeds [`MAX_LOCKDOWN_FRAME_LEN`].
pub fn encode_lockdown_frame(plist: &PlistValue) -> Result<Vec<u8>, IosError> {
    let xml = plist.to_xml_bytes();
    if xml.len() > MAX_LOCKDOWN_FRAME_LEN {
        return Err(IosError::Protocol(format!(
            "lockdownd frame length {} exceeds max {MAX_LOCKDOWN_FRAME_LEN}",
            xml.len()
        )));
    }
    let len = xml.len() as u32;
    let mut out = Vec::with_capacity(4 + xml.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&xml);
    Ok(out)
}

/// Writes one length-prefixed XML plist frame to a `lockdownd` stream.
pub async fn write_lockdown_plist<S>(
    stream: &mut S,
    plist: &PlistValue,
    io_timeout: Duration,
) -> Result<(), IosError>
where
    S: AsyncWrite + Unpin,
{
    let frame = encode_lockdown_frame(plist)?;
    timeout(io_timeout, stream.write_all(&frame))
        .await
        .map_err(|_| IosError::Timeout("lockdownd write timed out".to_string()))??;
    timeout(io_timeout, stream.flush())
        .await
        .map_err(|_| IosError::Timeout("lockdownd flush timed out".to_string()))??;
    Ok(())
}

/// Reads one length-prefixed XML plist frame from a `lockdownd` stream.
pub async fn read_lockdown_plist<S>(
    stream: &mut S,
    io_timeout: Duration,
) -> Result<PlistValue, IosError>
where
    S: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    timeout(io_timeout, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| IosError::Timeout("lockdownd length read timed out".to_string()))??;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_LOCKDOWN_FRAME_LEN {
        return Err(IosError::Protocol(format!(
            "invalid lockdownd frame length: {frame_len}"
        )));
    }
    let mut payload = vec![0u8; frame_len];
    timeout(io_timeout, stream.read_exact(&mut payload))
        .await
        .map_err(|_| IosError::Timeout("lockdownd body read timed out".to_string()))??;
    PlistValue::from_xml_bytes(&payload)
}

/// Extracts [`IosDeviceDetails`] from the `Value` dictionary returned by `lockdownd` `GetValue`.
#[must_use]
pub fn parse_device_values(value_plist: &PlistValue) -> IosDeviceDetails {
    let dict_val = value_plist.get("Value").unwrap_or(value_plist);
    IosDeviceDetails {
        udid: dict_val
            .get_str("UniqueDeviceID")
            .unwrap_or_default()
            .to_string(),
        name: dict_val
            .get_str("DeviceName")
            .unwrap_or_default()
            .to_string(),
        product_type: dict_val
            .get_str("ProductType")
            .unwrap_or_default()
            .to_string(),
        product_version: dict_val
            .get_str("ProductVersion")
            .unwrap_or_default()
            .to_string(),
        build_version: dict_val
            .get_str("BuildVersion")
            .unwrap_or_default()
            .to_string(),
        device_class: dict_val
            .get_str("DeviceClass")
            .unwrap_or_default()
            .to_string(),
    }
}

/// Async client bound to an iOS `lockdownd` session stream.
#[derive(Debug)]
pub struct LockdownClient<S = UsbmuxStream> {
    stream: S,
    io_timeout: Duration,
}

impl LockdownClient<UsbmuxStream> {
    /// Connects to `lockdownd` (port `62078`) on a USB-attached iOS device via `usbmuxd`.
    pub async fn connect_usb(device_id: u32) -> Result<Self, IosError> {
        let stream = usbmux::connect_device_port(device_id, LOCKDOWN_PORT).await?;
        Ok(Self::from_stream(stream))
    }
}

impl<S> LockdownClient<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Wraps an already-connected transport stream in a [`LockdownClient`].
    #[must_use]
    pub fn from_stream(stream: S) -> Self {
        Self {
            stream,
            io_timeout: Duration::from_secs(5),
        }
    }

    /// Overrides the per-request read/write timeout.
    #[must_use]
    pub fn with_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout;
        self
    }

    /// Sends a raw `lockdownd` plist request and validates that no `Error` key was returned.
    pub async fn send_request(&mut self, request: &PlistValue) -> Result<PlistValue, IosError> {
        write_lockdown_plist(&mut self.stream, request, self.io_timeout).await?;
        let resp = read_lockdown_plist(&mut self.stream, self.io_timeout).await?;
        if let Some(err_code) = resp.get_str("Error") {
            return Err(IosError::Lockdown {
                error: err_code.to_string(),
            });
        }
        Ok(resp)
    }

    /// Sends `QueryType` and returns the daemon type string (typically `"com.apple.mobile.lockdown"`).
    pub async fn query_type(&mut self) -> Result<String, IosError> {
        let mut map = BTreeMap::new();
        map.insert(
            "Label".to_string(),
            PlistValue::String(LOCKDOWN_CLIENT_LABEL.to_string()),
        );
        map.insert(
            "Request".to_string(),
            PlistValue::String("QueryType".to_string()),
        );
        let resp = self.send_request(&PlistValue::Dict(map)).await?;
        resp.get_str("Type")
            .map(ToString::to_string)
            .ok_or_else(|| IosError::Protocol("lockdownd QueryType missing Type field".to_string()))
    }

    /// Queries an arbitrary `lockdownd` value (or full default domain dictionary when both are `None`).
    pub async fn get_value(
        &mut self,
        domain: Option<&str>,
        key: Option<&str>,
    ) -> Result<PlistValue, IosError> {
        let mut map = BTreeMap::new();
        map.insert(
            "Label".to_string(),
            PlistValue::String(LOCKDOWN_CLIENT_LABEL.to_string()),
        );
        map.insert(
            "Request".to_string(),
            PlistValue::String("GetValue".to_string()),
        );
        if let Some(d) = domain {
            map.insert("Domain".to_string(), PlistValue::String(d.to_string()));
        }
        if let Some(k) = key {
            map.insert("Key".to_string(), PlistValue::String(k.to_string()));
        }
        let resp = self.send_request(&PlistValue::Dict(map)).await?;
        resp.get("Value")
            .cloned()
            .ok_or_else(|| IosError::Protocol("lockdownd GetValue missing Value field".to_string()))
    }

    /// Fetches core iOS device metadata (`udid`, `name`, `product_type`, `product_version`,
    /// `build_version`, `device_class`).
    pub async fn get_device_values(&mut self) -> Result<IosDeviceDetails, IosError> {
        let values = self.get_value(None, None).await?;
        Ok(parse_device_values(&values))
    }

    /// Requests `lockdownd` to spawn `service_name` and returns its listening port + SSL flag.
    pub async fn start_service(
        &mut self,
        service_name: &str,
        escrow_bag: Option<&[u8]>,
    ) -> Result<LockdownServiceDescriptor, IosError> {
        let mut map = BTreeMap::new();
        map.insert(
            "Label".to_string(),
            PlistValue::String(LOCKDOWN_CLIENT_LABEL.to_string()),
        );
        map.insert(
            "Request".to_string(),
            PlistValue::String("StartService".to_string()),
        );
        map.insert(
            "Service".to_string(),
            PlistValue::String(service_name.to_string()),
        );
        if let Some(bag) = escrow_bag {
            map.insert("EscrowBag".to_string(), PlistValue::Data(bag.to_vec()));
        }
        let resp = self.send_request(&PlistValue::Dict(map)).await?;
        let port = resp
            .get("Port")
            .and_then(PlistValue::as_u16)
            .ok_or_else(|| {
                IosError::Protocol(format!(
                    "lockdownd StartService '{service_name}' missing valid Port"
                ))
            })?;
        let enable_service_ssl = resp.get_bool("EnableServiceSSL").unwrap_or(false);
        let service = resp
            .get_str("Service")
            .unwrap_or(service_name)
            .to_string();
        Ok(LockdownServiceDescriptor {
            service,
            port,
            enable_service_ssl,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lockdown_query_values_and_start_service_over_duplex() {
        let (client_stream, mut server_stream) = tokio::io::duplex(16 * 1024);

        let server = tokio::spawn(async move {
            let timeout = Duration::from_secs(2);
            // 1. QueryType
            let req1 = read_lockdown_plist(&mut server_stream, timeout).await.unwrap();
            assert_eq!(req1.get_str("Request"), Some("QueryType"));
            let mut r1 = BTreeMap::new();
            r1.insert(
                "Type".to_string(),
                PlistValue::String("com.apple.mobile.lockdown".to_string()),
            );
            write_lockdown_plist(&mut server_stream, &PlistValue::Dict(r1), timeout)
                .await
                .unwrap();

            // 2. GetValue
            let req2 = read_lockdown_plist(&mut server_stream, timeout).await.unwrap();
            assert_eq!(req2.get_str("Request"), Some("GetValue"));
            let mut vals = BTreeMap::new();
            vals.insert(
                "UniqueDeviceID".to_string(),
                PlistValue::String("00008130-0011223344556677".to_string()),
            );
            vals.insert(
                "DeviceName".to_string(),
                PlistValue::String("QA iPhone".to_string()),
            );
            vals.insert(
                "ProductType".to_string(),
                PlistValue::String("iPhone16,1".to_string()),
            );
            vals.insert(
                "ProductVersion".to_string(),
                PlistValue::String("18.2".to_string()),
            );
            vals.insert(
                "BuildVersion".to_string(),
                PlistValue::String("22C152".to_string()),
            );
            vals.insert(
                "DeviceClass".to_string(),
                PlistValue::String("iPhone".to_string()),
            );
            let mut r2 = BTreeMap::new();
            r2.insert("Value".to_string(), PlistValue::Dict(vals));
            write_lockdown_plist(&mut server_stream, &PlistValue::Dict(r2), timeout)
                .await
                .unwrap();

            // 3. StartService
            let req3 = read_lockdown_plist(&mut server_stream, timeout).await.unwrap();
            assert_eq!(req3.get_str("Request"), Some("StartService"));
            assert_eq!(
                req3.get_str("Service"),
                Some("com.apple.mobile.screenshotr")
            );
            let mut r3 = BTreeMap::new();
            r3.insert(
                "Service".to_string(),
                PlistValue::String("com.apple.mobile.screenshotr".to_string()),
            );
            r3.insert("Port".to_string(), PlistValue::Integer(49152));
            r3.insert("EnableServiceSSL".to_string(), PlistValue::Bool(true));
            write_lockdown_plist(&mut server_stream, &PlistValue::Dict(r3), timeout)
                .await
                .unwrap();

            // 4. Error response
            let _req4 = read_lockdown_plist(&mut server_stream, timeout).await.unwrap();
            let mut r4 = BTreeMap::new();
            r4.insert(
                "Error".to_string(),
                PlistValue::String("PasswordProtected".to_string()),
            );
            write_lockdown_plist(&mut server_stream, &PlistValue::Dict(r4), timeout)
                .await
                .unwrap();
        });

        let mut client = LockdownClient::from_stream(client_stream);
        assert_eq!(
            client.query_type().await.unwrap(),
            "com.apple.mobile.lockdown"
        );

        let details = client.get_device_values().await.unwrap();
        assert_eq!(details.udid, "00008130-0011223344556677");
        assert_eq!(details.name, "QA iPhone");
        assert_eq!(details.product_type, "iPhone16,1");
        assert_eq!(details.product_version, "18.2");
        assert_eq!(details.build_version, "22C152");
        assert_eq!(details.device_class, "iPhone");

        let svc = client
            .start_service("com.apple.mobile.screenshotr", None)
            .await
            .unwrap();
        assert_eq!(svc.port, 49152);
        assert!(svc.enable_service_ssl);

        let err = client
            .start_service("com.apple.mobile.afc", None)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            IosError::Lockdown { ref error } if error == "PasswordProtected"
        ));

        server.await.unwrap();
    }
}
