# A 端模块更新日志

## 1.8.3

### 中文

- 模块包默认只打 arm64-v8a，包体积明显减小。
- 开机对齐启动链状态位（vendor.boot.*、warranty_bit、veritymode.managed）：只改已存在的属性，不新建、不删除，属性区不再出现空洞。
- PIF 进程内伪装补齐 ro.build.description 与 ro.build.version.real_security_patch，系统属性保持真值。
- 新增日志痕迹处理：静音自身 log tag，并定期清理 ANR / tombstone 中提及本模块的行。
- 新增 Magisk DenyList 同步：把 GMS 与商店进程加入列表，不改变「强制执行」开关。
- PIF 设备表改由自己的服务器提供，面板不再访问 GitHub；配置里可用 `pif_base` 指定地址。
- 面板：PIF 卡片显示当前补丁级别；「刷新列表」成功后提示完成；Zygisk 未启用时在设置页显示提示。

### English

- Module packages now build for arm64-v8a only; the zip is much smaller.
- Boot chain state properties (vendor.boot.*, warranty_bit, veritymode.managed) are aligned at boot; only existing properties are written, nothing is created or deleted, so the property area keeps no holes.
- PIF in-process spoofing now also covers ro.build.description and ro.build.version.real_security_patch; system properties keep their real values.
- Added log hygiene: own log tags are silenced and module references are periodically removed from ANR / tombstone files.
- Added Magisk DenyList sync for the GMS and Play Store processes; the enforce toggle is left untouched.
- The PIF device catalog is now served by our own server instead of GitHub; `pif_base` overrides the address.
- Panel: the PIF card shows the current patch level; refreshing the list reports success; the settings page shows a hint when Zygisk is not enabled.
