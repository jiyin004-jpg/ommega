# A 端模块更新日志

## 1.8.3

### 中文

- 模块包默认只构建 arm64-v8a，体积更小。
- 开机时对齐系统启动状态相关属性，仅调整已存在的项，不新增或删除属性。
- PIF 在目标进程内伪装系统指纹与产品信息，系统属性保持真值。
- 新增运行痕迹清理：静音模块自身日志标签，并定期清理系统诊断日志中与本模块相关的记录。
- 支持在 Magisk 下自动将 GMS 与 Play 商店加入 DenyList，不改变「强制执行」开关。
- PIF 设备表改由项目服务器提供，面板不再访问 GitHub，可在配置中自定义数据源地址。
- 面板：PIF 卡片显示当前补丁级别；「刷新列表」成功后给出提示；未启用 Zygisk 时在设置页显示提示。

### English

- Module packages now build for arm64-v8a only, reducing package size.
- Boot-time startup state properties are aligned; only existing entries are adjusted, nothing is added or removed.
- PIF spoofs system fingerprint and product information inside target processes while system properties remain genuine.
- Added trace cleanup: silences the module's own log tags and periodically removes module-related entries from system diagnostic logs.
- Supports automatically adding GMS and the Play Store to Magisk DenyList without changing the enforce toggle.
- The PIF device catalog is now served by the project server instead of GitHub; the data source address can be customized in configuration.
- Panel: the PIF card shows the current patch level, refreshing the list reports completion, and a hint appears when Zygisk is not enabled.
