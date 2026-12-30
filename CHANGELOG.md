# A 端模块更新日志

## 1.8.5

### 中文

- 内置 zygote 注入，不再依赖 Zygisk 环境。
- 界面新增旧版格式，并做了一些体验优化。
- 支持仅 PIF 日期设置，补全旧版面板的日期同步与未保存提示。
- 支持在真机中继模式下导入本地私钥并由真机 TEE 出证，同时保留自动回退。
- 修正切换出证模式或伪装参数后部分已有密钥无法签名的问题。
- 同步系统构建日期与安全补丁级别，保持两者一致。
- 同步最新 PIF 设备表与机型配置。

### English

- Built-in zygote injection without depending on Zygisk.
- Added the legacy UI style and made some experience improvements.
- Added date-only PIF configuration and completed date sync and unsaved-change prompts in the legacy panel.
- Supports importing local private keys on the relay path with real-device TEE attestation and automatic fallback.
- Fixed some existing keys failing to sign after switching attestation modes or spoof settings.
- Synced system build dates with security patch levels.
- Synced the latest PIF device catalog and profiles.
