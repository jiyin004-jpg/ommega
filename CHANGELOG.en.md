# A-side module changelog

[中文](CHANGELOG.md)

## 1.8.1

- Underlying encryption and decryption were upgraded for better stability and compatibility.
- SOTER takeover now supports more processors: any device that supports SOTER with takeover enabled will be handled.
- Fixed SOTER key preparation failures and signing sessions not running on some devices.
- Fixed occasional SOTER record write failures and abnormal state after takeover.
- Improved stealth after SOTER takeover, reducing detectable traces.
- Server certificate and encryption handling were upgraded for stability.
- B side is released alongside; no functional changes.

## 1.7.18

- Fixed one-off keystore2 restarts and read-only database errors that could appear on the first detection run or after an upgrade.
- Fixed self-signed certificate signing when generating RSA keys locally, so RSA-PSS attestation keys can be created again.
- Fixed server-side RSA-OAEP SHA-256 decryption when MGF1 uses SHA-1.
- Creating RSA keys no longer waits for on-the-spot key generation.
- Remote attestation picks the attestation identity matching the key algorithm again, so RSA and EC are signed separately.
- Panel colours and copy polished; keybox repair text now covers Traditional Chinese, Japanese, Korean and Russian.
- SOTER records with an abnormal timestamp show "time unavailable" instead of 1971.
- The panel supports a light theme with a one-tap switch in the header.
- The panel is reorganised into Overview, Apps and Settings pages.
- Fixed intermittent key operation failures caused by the key service restarting on its own; debug logs are no longer cleared repeatedly.
- Device information used for device ID attestation is now read from the live system values, so device ID attestation no longer fails after changing the model or after the remote identity changes.
- The device identity declared by the remote side is now written to this device correctly.
- Fixed the display of model entries on the spoofing settings page.
- Key access rate limiting follows the system standard.
- Toggling the local SOTER service now takes over or releases it completely, applying immediately without a restart.
- Fixed SOTER key preparation failing on Qualcomm platforms.
- Upgrading the module no longer clears the saved server address, token or managed app list.
- Attestation data is completed and made consistent; TEE verdicts in some checks are no longer off.
- Key time authorizations are now enforced at the standard point of the key lifecycle.
- Stability and compatibility improvements.
