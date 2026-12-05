//! Direct binder access to the device's `IRemotelyProvisionedComponent` HAL.
//!
//! This replaces Duck-ToolBox's Java `app_process` bridge: it uses the same
//! vendored rsbinder stack the rest of ommega uses, so no Android SDK / d8 is
//! required at build time.
//!
//! The AIDL `RpcHardwareInfo` parcelable grew fields across Android releases and
//! cannot be decoded version-independently from a frozen client.  This client
//! therefore never calls `getHardwareInfo()`; it tries the P-256 EEK first and
//! then the X25519 EEK.  Both are local HAL calls with no persistent side
//! effects, so a rejected attempt is free to retry on the other curve.

use anyhow::{anyhow, bail, Result};
use rsbinder::{hub, Strong};

use crate::android::hardware::security::keymint::{
    DeviceInfo::DeviceInfo, IRemotelyProvisionedComponent::IRemotelyProvisionedComponent,
    MacedPublicKey::MacedPublicKey, ProtectedData::ProtectedData,
};

const SERVICE: &str = "android.hardware.security.keymint.IRemotelyProvisionedComponent/default";
/// Max size of a single request field, matching the HAL's buffer bound.
const MAX_FIELD: usize = 0xa000;
const MAX_REQUEST: usize = 4 * (4 + MAX_FIELD);
const MAX_CHAIN: usize = 0xa000;

/// Read-only availability check.  `true` only means the default RKP service is
/// registered; the firmware may still reject a CSR.
pub fn available() -> bool {
    // The CLI may check availability before any transaction ran; initialize the
    // binder process state here so `check_interface` does not fail spuriously.
    let _ = rsbinder::ProcessState::init_default();
    hub::check_interface::<dyn IRemotelyProvisionedComponent>(SERVICE).is_ok()
}

/// Run one V1 AIDL exchange.  `encoded_request` is the four-field frame built
/// by `local_rkp::v1`: challenge, MacedPublicKey, P-256 EEK, X25519 EEK.
/// The reply uses the same status/mac/device/protected framing the Java bridge
/// produced, so `v1::parse_bridge` is unchanged.
pub fn exchange(encoded_request: &[u8]) -> Result<Vec<u8>> {
    let [challenge, maced, p256_eek, x25519_eek] = parse_request(encoded_request)?;

    if unsafe { libc::geteuid() } != 0 {
        bail!("RKP AIDL bridge requires root");
    }
    rsbinder::ProcessState::init_default()
        .map_err(|error| anyhow!("init binder process state: {error}"))?;
    let service: Strong<dyn IRemotelyProvisionedComponent> =
        hub::check_interface(SERVICE).map_err(|_| anyhow!("RKP default service is unavailable"))?;

    let keys = [MacedPublicKey {
        macedKey: maced.to_vec(),
    }];
    let mut last_error = None;
    for eek in [p256_eek, x25519_eek]
        .into_iter()
        .filter(|eek| !eek.is_empty())
    {
        let mut device = DeviceInfo {
            deviceInfo: Vec::new(),
        };
        let mut protected = ProtectedData {
            protectedData: Vec::new(),
        };
        match service.r#generateCertificateRequest(
            false,
            &keys,
            eek,
            challenge,
            &mut device,
            &mut protected,
        ) {
            Ok(mac) => {
                if mac.len() != 32 {
                    bail!("invalid keysToSign MAC length from the RKP HAL");
                }
                if device.deviceInfo.is_empty()
                    || device.deviceInfo.len() > MAX_CHAIN
                    || protected.protectedData.is_empty()
                    || protected.protectedData.len() > MAX_CHAIN
                {
                    bail!("invalid DeviceInfo/ProtectedData length from the RKP HAL");
                }
                return Ok(frame(&mac, &device.deviceInfo, &protected.protectedData));
            }
            Err(error) => {
                // Do not echo arbitrary HAL/JVM text into the WebUI; keep the
                // binder status only.
                last_error = Some(error);
            }
        }
    }
    let status = last_error
        .map(|error| format!(" (last status: {error})"))
        .unwrap_or_default();
    bail!("firmware rejected both EEK curves{status}; this AIDL path may be unsupported")
}

fn parse_request(request: &[u8]) -> Result<[&[u8]; 4]> {
    if request.len() > MAX_REQUEST {
        bail!("RKP AIDL request exceeds its size limit");
    }
    let mut offset = 0usize;
    let mut fields: [&[u8]; 4] = [&[]; 4];
    for field in &mut fields {
        let header_end = offset
            .checked_add(4)
            .ok_or_else(|| anyhow!("invalid RKP AIDL request length"))?;
        let header = request
            .get(offset..header_end)
            .ok_or_else(|| anyhow!("truncated RKP AIDL request header"))?;
        let length = u32::from_be_bytes(header.try_into()?) as usize;
        if length > MAX_FIELD {
            bail!("RKP AIDL request field exceeds its size limit");
        }
        let end = header_end
            .checked_add(length)
            .ok_or_else(|| anyhow!("invalid RKP AIDL request field length"))?;
        let value = request
            .get(header_end..end)
            .ok_or_else(|| anyhow!("truncated RKP AIDL request field"))?;
        *field = value;
        offset = end;
    }
    if offset != request.len() {
        bail!("trailing RKP AIDL request data");
    }
    let [challenge, maced, _, _] = fields;
    if challenge.is_empty() || challenge.len() > 64 || maced.is_empty() {
        bail!("invalid RKP AIDL challenge or MacedPublicKey");
    }
    Ok(fields)
}

fn frame(mac: &[u8], device: &[u8], protected: &[u8]) -> Vec<u8> {
    let mut reply = Vec::with_capacity(4 + 4 + mac.len() + 4 + device.len() + 4 + protected.len());
    reply.extend_from_slice(&0u32.to_be_bytes());
    for field in [mac, device, protected] {
        reply.extend_from_slice(&(field.len() as u32).to_be_bytes());
        reply.extend_from_slice(field);
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(fields: [&[u8]; 4]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for field in fields {
            bytes.extend_from_slice(&(field.len() as u32).to_be_bytes());
            bytes.extend_from_slice(field);
        }
        bytes
    }

    #[test]
    fn accepts_a_bounded_four_field_exchange() {
        let bytes = request([b"challenge", b"maced", b"p256", b""]);
        assert_eq!(
            parse_request(&bytes).unwrap(),
            [b"challenge".as_slice(), b"maced", b"p256", b""]
        );
    }

    #[test]
    fn rejects_truncated_oversized_and_empty_fields() {
        for invalid in [
            vec![0, 0, 0],
            request([b"challenge", b"maced", b"p256", b""])
                .into_iter()
                .chain([0])
                .collect(),
            request([b"challenge", b"", b"p256", b""]),
            request([b"", b"maced", b"p256", b""]),
        ] {
            assert!(parse_request(&invalid).is_err());
        }
        let mut oversized = Vec::new();
        oversized.extend_from_slice(&((MAX_FIELD as u32) + 1).to_be_bytes());
        oversized.extend_from_slice(b"challenge");
        assert!(parse_request(&oversized).is_err());
    }

    #[test]
    fn reply_framing_is_big_endian_length_prefixed() {
        assert_eq!(
            frame(&[1; 32], &[2, 3], &[4]),
            [
                0, 0, 0, 0, 0, 0, 0, 32, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 2, 2, 3, 0, 0, 0, 1, 4
            ]
        );
    }
}
