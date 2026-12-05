# A 端模块更新日志

## 1.8.2

### 中文

- 新增内置 PIF：在面板里从每日设备表选择机型，只在 GMS 与 Play 商店进程内伪装机型、品牌和系统指纹（需自行启用 Zygisk Next）。
- 新增本机 RKP Keybox 签发：通过设备自身的硬件 RKP 向 Google 申请证书链，结果先暂存、确认后导入。
- 导入 RKP 结果时重新校验 Google 根、有效期、私钥匹配与 CA 约束。
- 修复三处安全补丁级别（系统 / 厂商 / 启动）在伪装参数、PIF 与设备真值之间可能不一致的问题，证书与设备属性现在取同一份结果。
- 三处补丁的日期统一为当月 1 号，PIF 进程内伪装与证书、系统属性保持一致。
- 面板打开 PIF 页不再等待网络，设备表先读本地缓存；「暂存结果」列表可正常上下滑动；PIF 开关不再每次进页面先显示关闭。

### English

- Added built-in PIF: pick a model from the daily device catalog; spoofing happens only inside GMS and Play Store (Zygisk Next required).
- Added local RKP Keybox issuance through the device's own hardware RKP; results are staged and imported after confirmation.
- Import revalidates the Google root, validity dates, private-key match and CA constraints.
- Fixed the three security patch levels (system / vendor / boot) disagreeing between spoofed parameters, PIF and the real device values; certificates and device properties now come from one result.
- Patch dates are normalized to the first of the month, and PIF's in-process spoofing now matches the certificate and system properties.
- The PIF page no longer waits on the network, the staged-result list scrolls, and the PIF switch no longer starts off on every visit.
