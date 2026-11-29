# A-side module changelog

## 1.8.1

- Underlying encryption and decryption were upgraded for better stability and compatibility.
- SOTER takeover now supports more processors: any device that supports SOTER with takeover enabled will be handled.
- Fixed SOTER key preparation failures and signing sessions not running on some devices.
- Fixed occasional SOTER record write failures and abnormal state after takeover.
- Improved stealth after SOTER takeover, reducing detectable traces.
- Server certificate and encryption handling were upgraded for stability.
- B side is released alongside; no functional changes.
