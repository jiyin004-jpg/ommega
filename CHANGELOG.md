# A 端模块更新日志

## 1.8.3-2

### 中文

- 内置 PIF 引擎更新，支持更多机型。
- PIF 机型配置由服务器统一下发，面板显示对应补丁级别；应用后系统属性与证书补丁保持一致。
- 改进 Zygisk 运行状态识别。
- PIF 设备表改由自己的服务器提供，面板不再访问 GitHub；配置里可用 `pif_base` 指定地址。
- 模块包默认只打 arm64-v8a，包体积明显减小。
- 开机对齐启动链状态位，减少系统日志里与本模块相关的记录。
- 新增 Magisk DenyList 同步，不改变「强制执行」开关。
- 面板：PIF 卡片显示当前补丁级别；「刷新列表」成功后提示完成；Zygisk 未启用时显示提示。

### English

- Built-in PIF engine updated with broader device support.
- PIF device configuration is served centrally, the panel shows its patch level, and applied properties stay consistent with the attestation patch level.
- Improved Zygisk running-state detection.
- The PIF device catalog is served by our own server instead of GitHub; `pif_base` overrides the address.
- Module packages now build for arm64-v8a only; the zip is much smaller.
- Boot chain state properties are aligned at boot and module-related system log traces are reduced.
- Added Magisk DenyList sync for the GMS and Play Store processes; the enforce toggle is left untouched.
- Panel: the PIF card shows the current patch level; refreshing the list reports success; the settings page shows a hint when Zygisk is not enabled.
