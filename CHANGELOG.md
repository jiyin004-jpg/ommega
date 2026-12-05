# A 端模块更新日志

## 未发布

### 中文

- 新增内置 PIF：可在面板里从每日设备表选择 Pixel，只在 GMS unstable 与 Play Store 进程内伪装机型、品牌和系统指纹。需要自行启用 Zygisk Next。
- 新增本机 RKP Keybox 签发：通过设备自身的硬件 RKP（AIDL V1 / 高通 native V1、V2）向 Google 申请证书链，结果先暂存，确认后导入 `keybox_tee.xml`。
- 导入 RKP 结果时会重新校验 Google 根、有效期、私钥匹配与 CA 约束。
- WebUI 设置页新增 PIF 分页与 RKP 签发卡片。

### English

- Added built-in PIF: pick a Pixel from the daily device catalog and spoof the model, brand and build fingerprint only inside GMS unstable and Play Store. Requires Zygisk Next.
- Added local RKP Keybox issuance: obtains a certificate chain from Google through the device's hardware RKP (AIDL V1, Qualcomm native V1/V2). Results are staged first and imported into `keybox_tee.xml` after confirmation.
- Import revalidates the Google root, validity dates, private-key match and CA constraints.
- The WebUI settings page gained a PIF tab and an RKP issuance card.

## 1.8.1

### 中文

- 修复 Android 16/17 上自带 sepolicy 工具解析内核 policy 失败：新增的 policy capability（`netif_wildcard` / `genfs_seclabel_wildcard` / `functionfs_seclabel`）不再导致整份规则被拒。
- 修复 service 阶段 `OMMEGA_POLICY_RUNTIME` 变量在部分 sh 下没有传进函数、导致规则未应用的问题。
- 修复 `sepolicy.rule` 里一条 allow 写多个类的写法无法被自带策略工具解析的问题。
- 补齐 Android 16/17 的 `system_app_36` / `platform_app_36` / `priv_app_36` 域。
- 底层加解密全面升级，运行更稳定，兼容性更好。
- SOTER 接管适配更多处理器，只要设备支持 SOTER 并开启接管就能正常工作。
- 修复部分设备 SOTER 密钥准备失败、签名会话无法执行的问题。
- 修复 SOTER 记录偶发写入失败、接管后状态异常的问题。
- 提升 SOTER 接管后的隐蔽性，减少被检测识别的特征。
- 服务端证书与加解密处理同步升级，稳定性提升。
- B 端随同版本发布，无功能性改动。
- 购卡页和 A / B 端「关于」面板补上 Telegram 频道 @OMMEGA6 的入口。

### English

- Fixed the bundled sepolicy tool rejecting Android 16/17 kernel policies that use the new policy capabilities (`netif_wildcard` / `genfs_seclabel_wildcard` / `functionfs_seclabel`).
- Fixed `OMMEGA_POLICY_RUNTIME` not reaching the apply function on some shells, which left the rules unapplied at the service stage.
- Fixed the multi-class allow syntax in `sepolicy.rule` that the bundled policy tool could not parse.
- Added the Android 16/17 `system_app_36` / `platform_app_36` / `priv_app_36` domains.
- Underlying encryption and decryption were upgraded for better stability and compatibility.
- SOTER takeover now supports more processors: any device that supports SOTER with takeover enabled will be handled.
- Fixed SOTER key preparation failures and signing sessions not running on some devices.
- Fixed occasional SOTER record write failures and abnormal state after takeover.
- Improved stealth after SOTER takeover, reducing detectable traces.
- Server certificate and encryption handling were upgraded for stability.
- B side is released alongside; no functional changes.
- The card store page and the A / B side About panels now link to the Telegram channel @OMMEGA6.
