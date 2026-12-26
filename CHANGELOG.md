# A 端模块更新日志

## 1.8.4

### 中文

- 支持导入由证明密钥保护的远程包装密钥。
- 修正高通平台 SOTER 未经过生物认证时仍返回签名的问题，按系统行为返回错误。
- 修正无效操作句柄等错误回复的格式，与系统行为保持一致。
- 同步最新 PIF 设备表与机型配置。
- 修正证明证书补丁级别与密钥特征不一致的问题。
- 优化远程证明模式：远端可用时优先由远端签发，不可用时自动回退本地处理，离线也能正常签名。
- 补齐远程签发时的证书序列号与使用次数限制等证明字段。

### English

- Added support for importing wrapped keys protected by a remotely attested wrapping key.
- Fixed Qualcomm SOTER signing without biometric authentication; requests now fail with the expected error instead of returning a signature.
- Aligned invalid-operation-handle and related error replies with system behavior.
- Synced the latest PIF device catalog and device profiles.
- Fixed mismatches between attestation certificate patch levels and key characteristics.
- Improved remote attestation: remote issuance is preferred, with automatic local fallback so signing works offline.
- Added missing attestation fields such as certificate serial and usage limits for remote issuance.
