//! 三处补丁级别（os / vendor / boot）的唯一解析与落盘实现。
//!
//! 以前这套优先级散在三个地方各写一遍：daemon 的 `normalize_boot_patch` /
//! `normalize_patch_props`、上报路径的 `patch_levels_from_config`、还有开机脚本
//! 里的 props.conf 覆盖。改一处就得同时想另外两处，结果就是"这个值到底谁写的"
//! 说不清（远端证书刷属性 → 上报读属性 → 又刷回去这类自锁）。
//!
//! 现在只有这里解析，顺序固定：
//!
//! 1. **PIF**：内置补丁伪装开着（profile 里 `spoof_props` 没关）时，三个补丁
//!    全用它的 `security_patch`。
//! 2. **仅 PIF 日期**：与 PIF 互斥，三项补丁各自用配置里的年月（日取 01）。
//! 3. **面板伪装参数**（`props.conf`）：逐项独立，缺的往下落。
//! 4. **config.toml 的显式值**（`boot_patchlevel` 等，`auto`/`latest` 不算）。
//! 5. **设备真值**：boot 走 AVB → vendor → 编译日期；os/vendor 走 build.prop。
//!
//! 结果写进 `patch.state`（三行 + `source`），远程上报、本地出证消费这一份。
//! 系统属性不走这一份：只在 PIF 未启用、且 `props.conf` 写了对应补丁项时
//! 才用 resetprop 同步；清空或开启 PIF 时恢复为设备真值。

use std::fs;

use pif_common::PifDateProfile;

use crate::{
    consts, flat_conf,
    plat::{resetprop, vbmeta},
};

/// daemon 归一后的最终值（出证、上报都读它）。
pub const STATE_PATH: &str = consts::PATCH_STATE;

/// 系统补丁属性名（伪装参数里也用它当键）。
pub const OS_PROP: &str = "ro.build.version.security_patch";
/// 厂商补丁属性名。
pub const VENDOR_PROP: &str = "ro.vendor.build.security_patch";
/// boot 补丁在 ROM 上的三个变体，写的时候一个都不能漏。
pub const BOOT_PROPS: [&str; 3] = [
    "ro.boot.image.build.security_patch",
    "ro.boot.build.security_patch",
    "ro.vendor.boot_security_patch",
];

/// 三处补丁的最终值。`None` 表示这一项没有任何来源。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatchLevels {
    pub os: Option<String>,
    pub vendor: Option<String>,
    pub boot: Option<String>,
}

/// 这次结果来自哪一档，只用于日志和 `patch.state` 里的 `source`。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PatchSource {
    #[default]
    None,
    Pif,
    PifDate,
    Authored,
    Config,
    Truth,
}

impl PatchSource {
    pub fn as_str(self) -> &'static str {
        match self {
            PatchSource::None => "none",
            PatchSource::Pif => "pif",
            PatchSource::PifDate => "pif_date",
            PatchSource::Authored => "props.conf",
            PatchSource::Config => "config.toml",
            PatchSource::Truth => "device",
        }
    }

    /// 档位序号，越大越优先；用来给三处里最高的一档命名。
    fn rank(self) -> u8 {
        match self {
            PatchSource::None => 0,
            PatchSource::Truth => 1,
            PatchSource::Config => 2,
            PatchSource::Authored => 3,
            PatchSource::PifDate => 4,
            PatchSource::Pif => 5,
        }
    }
}

/// 解析所需的全部候选值。采集（IO）和决策（纯函数）分开，方便单测。
#[derive(Debug, Default, Clone)]
pub struct Candidates {
    /// PIF profile 里的 `security_patch`（已校验过属性伪装开关）。
    pub pif: Option<String>,
    /// 仅 PIF 日期配置（与 PIF 互斥）。
    pub pif_date: Option<PifDateProfile>,
    pub authored_os: Option<String>,
    pub authored_vendor: Option<String>,
    pub authored_boot: Option<String>,
    pub declared_os: Option<String>,
    pub declared_vendor: Option<String>,
    pub declared_boot: Option<String>,
    pub truth_os: Option<String>,
    pub truth_vendor: Option<String>,
    pub truth_boot: Option<String>,
}

/// 纯函数：按 PIF → 伪装 → config → 真值 逐项回落。
///
/// 三处各自独立回落，但 `source` 取实际用到的最高一档，日志里一眼能看出
/// "这次是谁说了算"。
pub fn resolve(c: &Candidates) -> (PatchLevels, PatchSource) {
    if let Some(pif) = c.pif.as_deref().and_then(clean) {
        // PIF 一档管三个补丁：证书、属性、上报必须同一套日期。
        // 日一律抹成 01（见 `normalize_*`），和下面几档口径一致。
        let levels = PatchLevels {
            os: normalize_os(&pif),
            vendor: normalize_day(&pif),
            boot: normalize_day(&pif),
        };
        return (levels, PatchSource::Pif);
    }
    if let Some(date) = c.pif_date.as_ref() {
        let levels = PatchLevels {
            os: normalize_os(&date.os_patch),
            vendor: normalize_day(&date.vendor_patch),
            boot: normalize_day(&date.boot_patch),
        };
        return (levels, PatchSource::PifDate);
    }
    let pick = |authored: &Option<String>, declared: &Option<String>, truth: &Option<String>| {
        if let Some((value, source)) = authored
            .as_deref()
            .and_then(clean)
            .map(|v| (v, PatchSource::Authored))
        {
            return (Some(value), source);
        }
        if let Some((value, source)) = declared
            .as_deref()
            .and_then(clean)
            .map(|v| (v, PatchSource::Config))
        {
            return (Some(value), source);
        }
        match truth.as_deref().and_then(clean) {
            Some(value) => (Some(value), PatchSource::Truth),
            None => (None, PatchSource::None),
        }
    };

    let (os, os_source) = pick(&c.authored_os, &c.declared_os, &c.truth_os);
    let (vendor, vendor_source) = pick(&c.authored_vendor, &c.declared_vendor, &c.truth_vendor);
    let (boot, boot_source) = pick(&c.authored_boot, &c.declared_boot, &c.truth_boot);
    // 统一形状：os 只到月（tag 706 本来就是 YYYYMM），vendor/boot 的日固定 01。
    let os = os.and_then(|value| normalize_os(&value));
    let vendor = vendor.and_then(|value| normalize_day(&value));
    let boot = boot.and_then(|value| normalize_day(&value));
    let source = [os_source, vendor_source, boot_source]
        .into_iter()
        .max_by_key(|s| s.rank())
        .unwrap_or(PatchSource::None);
    (PatchLevels { os, vendor, boot }, source)
}

/// 补丁日期只认 `YYYY-MM-DD` / `YYYYMMDD` / `YYYY-MM`，其它（带注释、缺位、
/// `auto`）一律当没写：脏值落进 patch.state 会让出证侧解析失败，连 KeyMint
/// 都起不来。
fn clean(value: &str) -> Option<String> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    let digits = text.bytes().filter(|b| b.is_ascii_digit()).count();
    let dashes = text.bytes().filter(|b| *b == b'-').count();
    if digits + dashes != text.len() || digits == 0 {
        return None;
    }
    let shaped = match text.len() {
        10 => text.as_bytes().get(4) == Some(&b'-') && text.as_bytes().get(7) == Some(&b'-'),
        8 => dashes == 0,
        7 => text.as_bytes().get(4) == Some(&b'-'),
        _ => false,
    };
    shaped.then(|| text.to_string())
}

/// 落到证书里的三元组：`(os: YYYYMM, vendor: YYYYMMDD, boot: YYYYMMDD)`。
///
/// 缺项按相邻档补齐，全缺返回 `None`（调用方保留 HAL 启动时的值）。
pub fn wire_levels(levels: &PatchLevels) -> Option<(u32, u32, u32)> {
    let os = levels
        .os
        .as_deref()
        .and_then(crate::remote::patch_level_to_yyyymm);
    let vendor = levels
        .vendor
        .as_deref()
        .and_then(crate::remote::patch_level_to_yyyymmdd)
        .or(os);
    let boot = levels
        .boot
        .as_deref()
        .and_then(crate::remote::patch_level_to_yyyymmdd)
        .or(vendor);
    os.zip(vendor).zip(boot).map(|((o, v), b)| (o, v, b))
}

/// 补丁日期拆成 (年, 月, 日)；输入支持 `YYYY-MM-DD`、`YYYYMMDD`、`YYYY-MM`。
fn parts(value: &str) -> Option<(u32, u32, u32)> {
    let text = value.trim();
    if !text.contains('-') {
        if text.len() != 8 {
            return None;
        }
        return Some((
            text[0..4].parse().ok()?,
            text[4..6].parse().ok()?,
            text[6..8].parse().ok()?,
        ));
    }
    let mut fields = text.split('-');
    let year: u32 = fields.next()?.parse().ok()?;
    let month: u32 = fields.next()?.parse().ok()?;
    let day: u32 = fields.next().and_then(|d| d.parse().ok()).unwrap_or(1);
    if fields.next().is_some() {
        return None;
    }
    Some((year, month, day))
}

/// 补丁日期统一成 `YYYY-MM-01`：日一律取 01（安全补丁的惯例）。
///
/// 出证时按 tag 各自截断：706 只要 `YYYYMM`，718/719 用 `YYYYMMDD`；属性那边
/// 保持完整的 `YYYY-MM-DD`，和 ROM 里的写法一致。
fn normalize_os(value: &str) -> Option<String> {
    let (year, month, _) = parts(value)?;
    (1..=12)
        .contains(&month)
        .then(|| format!("{year:04}-{month:02}-01"))
}

/// 同 `normalize_os`，用于厂商/启动补丁（718/719）。
fn normalize_day(value: &str) -> Option<String> {
    let (year, month, _) = parts(value)?;
    (1..=12)
        .contains(&month)
        .then(|| format!("{year:04}-{month:02}-01"))
}

/// 采集 daemon 侧的全部候选值（读文件、读属性、读 AVB）。
pub fn collect() -> Candidates {
    let props = flat_conf::props_text();
    // config.toml 走正式解析，不再手写行匹配：带注释、多行、转义都能正确落地，
    // 脏值（比如 `"2026-07-01"  # 手改`）也不会被当成日期。
    let trust = fs::read_to_string(consts::CONFIG_TOML)
        .ok()
        .and_then(|text| toml::from_str::<crate::config::ConfigFile>(&text).ok())
        .map(|file| file.trust);
    let zygisk_running = crate::zygisk::running();
    let pif = if zygisk_running {
        pif_patchlevel()
    } else {
        None
    };
    let pif_date = if zygisk_running && pif.is_none() {
        crate::pif_date::load().ok().flatten()
    } else {
        None
    };
    // boot 真值：AVB 是镜像事实，读不到退 vendor，再退编译日期（只信年月）。
    let truth_boot = vbmeta::boot_image_patchlevel_date()
        .ok()
        .or_else(|| {
            property("ro.vendor.build.security_patch").filter(|value| clean(value).is_some())
        })
        .or_else(vbmeta::bootimage_date_patchlevel);
    Candidates {
        // zygisk 没跑就没有进程内注入，PIF 只是面板上一份配置，不能算补丁来源：
        // 否则会出现「证书/属性用着 PIF 的日期，但 PIF 实际上根本没生效」。
        pif,
        pif_date,
        authored_os: flat_conf::value(&props, OS_PROP),
        authored_vendor: flat_conf::value(&props, VENDOR_PROP),
        authored_boot: BOOT_PROPS
            .iter()
            .find_map(|key| flat_conf::value(&props, key)),
        declared_os: trust.as_ref().and_then(|t| explicit(&t.os_patchlevel)),
        declared_vendor: trust.as_ref().and_then(|t| explicit(&t.vendor_patchlevel)),
        declared_boot: trust.as_ref().and_then(|t| explicit(&t.boot_patchlevel)),
        truth_os: vbmeta::build_prop_value(OS_PROP).or_else(|| property(OS_PROP)),
        truth_vendor: vbmeta::build_prop_value(VENDOR_PROP).or_else(|| property(VENDOR_PROP)),
        truth_boot,
    }
}

/// config.toml 里的值：`auto` / `latest` 等于没写。
fn explicit(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && !matches!(value, "auto" | "latest")).then(|| value.to_string())
}

/// PIF 当前生效的补丁日期：属性伪装关掉时不算（那时属性还是真值，证书也不能改）。
pub fn pif_patchlevel() -> Option<String> {
    crate::pif_profile::load()
        .ok()
        .flatten()
        .and_then(|loaded| loaded.patch_date())
}

/// PIF 界面是否启用（内置 PIF 或仅 PIF 日期）。
pub fn pif_ui_enabled() -> bool {
    crate::pif_date::file_exists()
        || crate::pif_profile::load()
            .ok()
            .flatten()
            .is_some_and(|loaded| loaded.enabled())
}

/// `props.conf` 里明确写出的补丁覆盖项，缺项保持 None。
pub fn authored_levels_from_props(props: &str) -> PatchLevels {
    let os = flat_conf::value(props, OS_PROP)
        .and_then(|value| clean(&value))
        .and_then(|value| normalize_os(&value));
    let vendor = flat_conf::value(props, VENDOR_PROP)
        .and_then(|value| clean(&value))
        .and_then(|value| normalize_day(&value));
    let boot = BOOT_PROPS
        .iter()
        .find_map(|key| flat_conf::value(props, key))
        .and_then(|value| clean(&value))
        .and_then(|value| normalize_day(&value));
    PatchLevels { os, vendor, boot }
}

/// 设备真值（ROM 属性/AVB），用于清空伪装参数或开启 PIF 后的属性恢复。
/// 同一开机内不变，首次读取后缓存，避免每秒读 boot 分区。
pub fn truth_levels() -> PatchLevels {
    static TRUTH: std::sync::OnceLock<PatchLevels> = std::sync::OnceLock::new();
    TRUTH
        .get_or_init(|| {
            let os = vbmeta::build_prop_value(OS_PROP)
                .or_else(|| property(OS_PROP))
                .and_then(|value| normalize_os(&value));
            let vendor = vbmeta::build_prop_value(VENDOR_PROP)
                .or_else(|| property(VENDOR_PROP))
                .and_then(|value| normalize_day(&value));
            let boot = vbmeta::boot_image_patchlevel_date()
                .ok()
                .or_else(|| {
                    vbmeta::build_prop_value(VENDOR_PROP).filter(|value| clean(value).is_some())
                })
                .or_else(vbmeta::bootimage_date_patchlevel);
            PatchLevels {
                os,
                vendor,
                boot: boot.and_then(|value| normalize_day(&value)),
            }
        })
        .clone()
}
/// 把最终值落进 `patch.state`。三行 + 来源，消费方只读这里。
pub fn write_state(levels: &PatchLevels, source: PatchSource) -> std::io::Result<bool> {
    let mut body = String::new();
    if let Some(value) = &levels.os {
        body.push_str(&format!("os_patch_level={value}\n"));
    }
    if let Some(value) = &levels.vendor {
        body.push_str(&format!("vendor_patch_level={value}\n"));
    }
    if let Some(value) = &levels.boot {
        // 字段名保持 `boot_patchlevel`：老的出证侧按这个名字读。
        body.push_str(&format!("boot_patchlevel={value}\n"));
    }
    body.push_str(&format!("source={}\n", source.as_str()));
    if fs::read_to_string(STATE_PATH).ok().as_deref() == Some(body.as_str()) {
        return Ok(false);
    }
    fs::write(STATE_PATH, body.as_bytes())?;
    // keystore 域要读这份；守护 umask 若是 077，写出来就是 0600 root。
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(STATE_PATH, fs::Permissions::from_mode(0o644));
    Ok(true)
}

/// 读回 `patch.state`。老格式只有 `boot_patchlevel` + `source` 两行，照样认。
pub fn read_state() -> Option<PatchLevels> {
    let text = fs::read_to_string(STATE_PATH).ok()?;
    let mut levels = PatchLevels::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key.trim() {
            "os_patch_level" => levels.os = Some(value.to_string()),
            "vendor_patch_level" => levels.vendor = Some(value.to_string()),
            "boot_patchlevel" => levels.boot = Some(value.to_string()),
            _ => {}
        }
    }
    (levels.os.is_some() || levels.vendor.is_some() || levels.boot.is_some()).then_some(levels)
}

/// `patch.state` 里记的来源，只用于日志。
pub fn state_source() -> Option<String> {
    let text = fs::read_to_string(STATE_PATH).ok()?;
    text.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "source").then(|| value.trim().to_string())
    })
}

/// boot 补丁日期转 epoch 秒：写 `ro.bootimage.build.date.utc` 用（检测器会拿它换算）。
pub fn boot_epoch(value: &str) -> Option<i64> {
    let text = value.trim();
    let (y, m, d) = match text.split_once('-') {
        Some((y, rest)) => {
            let (m, d) = rest.split_once('-')?;
            (y, m, d)
        }
        None if text.len() == 8 => (&text[0..4], &text[4..6], &text[6..8]),
        _ => return None,
    };
    let y: i64 = y.parse().ok()?;
    let m: i64 = m.parse().ok()?;
    let d: i64 = d.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86_400)
}

/// 公历日期 → 1970-01-01 起的天数（Howard Hinnant 的算法，无时区）。
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn property(name: &str) -> Option<String> {
    resetprop::read_string_property(name).filter(|value| !value.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(pif: Option<&str>) -> Candidates {
        Candidates {
            pif: pif.map(str::to_string),
            ..Candidates::default()
        }
    }

    #[test]
    fn pif_beats_everything_and_fills_all_three() {
        let mut candidates = c(Some("2026-09-01"));
        candidates.authored_boot = Some("2026-08-01".into());
        candidates.truth_boot = Some("2026-08-01".into());
        let (levels, source) = resolve(&candidates);
        assert_eq!(source, PatchSource::Pif);
        assert_eq!(levels.os.as_deref(), Some("2026-09-01"));
        assert_eq!(levels.vendor.as_deref(), Some("2026-09-01"));
        assert_eq!(levels.boot.as_deref(), Some("2026-09-01"));
    }

    #[test]
    fn authored_beats_config_and_truth_per_item() {
        let mut candidates = c(None);
        candidates.authored_boot = Some("2026-07-01".into());
        candidates.declared_boot = Some("2026-06-01".into());
        candidates.truth_boot = Some("2026-05-01".into());
        candidates.declared_vendor = Some("2026-04-01".into());
        candidates.truth_vendor = Some("2026-03-01".into());
        candidates.truth_os = Some("2026-02-01".into());
        let (levels, source) = resolve(&candidates);
        assert_eq!(levels.boot.as_deref(), Some("2026-07-01"));
        assert_eq!(levels.vendor.as_deref(), Some("2026-04-01"));
        assert_eq!(levels.os.as_deref(), Some("2026-02-01"));
        assert_eq!(source, PatchSource::Authored);
    }

    #[test]
    fn patch_days_are_normalized_to_first() {
        let mut candidates = c(None);
        candidates.authored_boot = Some("2026-09-15".into());
        candidates.truth_vendor = Some("2026-08-07".into());
        candidates.truth_os = Some("2026-07-23".into());
        let (levels, _) = resolve(&candidates);
        assert_eq!(levels.boot.as_deref(), Some("2026-09-01"));
        assert_eq!(levels.vendor.as_deref(), Some("2026-08-01"));
        assert_eq!(levels.os.as_deref(), Some("2026-07-01"));
    }

    #[test]
    fn dirty_values_fall_through_instead_of_being_written() {
        let mut candidates = c(None);
        candidates.authored_boot = Some("2026-07-01  # 手改".into());
        candidates.truth_boot = Some("2026-05-01".into());
        let (levels, _) = resolve(&candidates);
        assert_eq!(levels.boot.as_deref(), Some("2026-05-01"));
    }

    #[test]
    fn pif_date_overrides_authored_and_keeps_three_months() {
        let mut candidates = c(None);
        candidates.pif_date = Some(PifDateProfile::new("2026-12", "2026-11", "2026-10").unwrap());
        candidates.authored_boot = Some("2026-08-01".into());
        let (levels, source) = resolve(&candidates);
        assert_eq!(source, PatchSource::PifDate);
        assert_eq!(levels.os.as_deref(), Some("2026-12-01"));
        assert_eq!(levels.vendor.as_deref(), Some("2026-11-01"));
        assert_eq!(levels.boot.as_deref(), Some("2026-10-01"));
    }

    #[test]
    fn full_pif_beats_pif_date() {
        let mut candidates = c(Some("2026-09-05"));
        candidates.pif_date = Some(PifDateProfile::new("2026-12", "2026-11", "2026-10").unwrap());
        let (levels, source) = resolve(&candidates);
        assert_eq!(source, PatchSource::Pif);
        assert_eq!(levels.boot.as_deref(), Some("2026-09-01"));
    }

    #[test]
    fn authored_levels_keep_only_explicit_props_conf_items() {
        let props = "ro.build.version.security_patch: 2026-07-15\nro.vendor.build.security_patch: 2026-06-20\n";
        let levels = authored_levels_from_props(props);
        assert_eq!(levels.os.as_deref(), Some("2026-07-01"));
        assert_eq!(levels.vendor.as_deref(), Some("2026-06-01"));
        assert_eq!(levels.boot, None);
        let empty = authored_levels_from_props("");
        assert_eq!(empty.os, None);
        assert_eq!(empty.vendor, None);
        assert_eq!(empty.boot, None);
    }

    #[test]
    fn empty_pif_profile_does_not_override() {
        let mut candidates = c(Some(""));
        candidates.truth_boot = Some("2026-05-01".into());
        let (levels, source) = resolve(&candidates);
        assert_eq!(levels.boot.as_deref(), Some("2026-05-01"));
        assert_eq!(source, PatchSource::Truth);
    }

    #[test]
    fn state_round_trip_keeps_three_levels() {
        let levels = PatchLevels {
            os: Some("2026-09-01".into()),
            vendor: Some("2026-09-01".into()),
            boot: Some("2026-09-01".into()),
        };
        assert!(write_state(&levels, PatchSource::Pif).unwrap());
        let read = read_state().unwrap();
        assert_eq!(read, levels);
        assert_eq!(state_source().as_deref(), Some("pif"));
    }
}
