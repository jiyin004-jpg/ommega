use kmr_common::consts::{AID_APP_START, AID_USER_OFFSET};
use std::sync::OnceLock;

use crate::config::FilterConfig;

/// Whether `uid` may drive keystore's *global* state interfaces
/// (`IKeystoreMaintenance` / `IKeystoreAuthorization`).
///
/// Both of those interfaces are platform entry points (init, system_server, the
/// keystore updater, vold) that a third-party app cannot reach through
/// keystore2's own nodes.  The injector used to pick the maintenance /
/// authorization branch from the parcel's interface token alone, so an app
/// could dial a maintenance-token transaction into the *service* node and still
/// be handed a maintenance-shaped (and state-changing) reply, while the real
/// keystore2 answers BAD_TYPE and changes nothing.  That divergence is directly
/// observable from an app - TrustAttestor reports it as
/// `hardware.attestation.interface_token_dispatch` ("wrong interface token
/// dispatched to a Keystore maintenance transaction").
///
/// The token therefore never decides on its own: both branches additionally
/// require a non-app caller, exactly like the system-backend rule in
/// [`evaluate`].  The uid comes from the binder header (`sender_euid`), which the
/// kernel fills in, so a caller cannot forge it.
pub fn is_global_state_caller(uid: i64) -> bool {
    u32::try_from(uid).is_ok_and(|uid| uid % AID_USER_OFFSET < AID_APP_START)
}

#[derive(Debug, Clone)]
pub enum PackageResolution {
    Known(Vec<String>),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterReason {
    Disabled,
    Allowed,
    /// `filter.global_scope` is on: an ordinary app or a built-in always component
    /// is handled by ommega.
    GlobalScope,
    RejectedAndroidPackage,
    RejectedNotInScope,
    RejectedUnknownPackage,
    /// Global scope is on, but the caller is an unlisted ROM system package, so it
    /// keeps using the system backend.
    RejectedSystemPackage,
}

/// 默认永远接管的组件（`FilterConfig::always` 的默认值）：GMS/商店、一加工程模式、
/// 小屏互联那四套。前缀以 `.` 结尾，其余按精确包名匹配。
pub const DEFAULT_ALWAYS: &[&str] = &[
    "com.google.",
    "com.android.vending",
    "com.oplus.engineermode",
    "com.xiaomi.mi_connect_service",
    "com.miui.mishare.connectivity",
    "com.xiaomi.mirror",
    "com.xiaomi.continuity.sdkapp",
    "com.xiaomi.trustservice",
];

/// `always` 表命中：前缀项以 `.` 结尾，其余精确匹配。
fn always_matches(always: &[String], package: &str) -> bool {
    always.iter().any(|entry| {
        if entry.ends_with('.') {
            package.starts_with(entry.as_str())
        } else {
            package == entry
        }
    })
}

/// Package-name prefixes of ROM/vendor system components.  Global scope leaves
/// these on the system backend: they hold keys minted before ommega ran, and a
/// ROM service losing access to them can restart the whole system.
const SYSTEM_PACKAGE_PREFIXES: &[&str] = &[
    // "android" 精确匹配裸系统包；"android." 前缀不能省掉点号，否则
    // androidx.* 这类应用包也会被 starts_with("android") 误判成 ROM 组件。
    "android",
    "android.",
    "com.android.",
    "com.zte.",
    "com.qualcomm.",
    "com.mediatek.",
    "com.oplus.",
    "com.oneplus.",
    "com.coloros.",
    "com.miui.",
    "com.xiaomi.",
    "com.samsung.",
    "com.sec.",
    "com.huawei.",
    "com.hihonor.",
    "com.vivo.",
    "com.bbk.",
    "com.nubia.",
    "cn.nubia.",
    "com.meizu.",
    "com.motorola.",
    "com.transsion.",
    "com.sony.",
    "com.lge.",
    "org.codeaurora.",
];

fn builtin_always() -> &'static [String] {
    static BUILTIN_ALWAYS: OnceLock<Vec<String>> = OnceLock::new();
    BUILTIN_ALWAYS.get_or_init(|| DEFAULT_ALWAYS.iter().map(|s| s.to_string()).collect())
}

/// Best-effort classification of a package as a system/ROM component using only
/// the built-in always table and ROM prefix list.
fn is_system_package_name(package: &str) -> bool {
    if always_matches(builtin_always(), package) {
        return false;
    }
    SYSTEM_PACKAGE_PREFIXES.iter().any(|prefix| {
        // 带点的项才是前缀；不带点的（目前只有裸的 "android"）只能精确匹配，
        // 否则 starts_with("android") 会把 androidx.* / androidauto.* 这些
        // 应用包一起当 ROM 组件吞掉。
        if prefix.ends_with('.') {
            package.starts_with(prefix)
        } else {
            package == *prefix
        }
    })
}

#[derive(Debug, Clone)]
pub struct FilterDecision {
    pub allowed: bool,
    pub reason: FilterReason,
    pub packages: Vec<String>,
}

/// 系统 uid 认不出 pid 时的内置身份兜底：SELinux 域前缀 -> 包名。
///
/// `getKeyAttestationApplicationId` 对 uid 1000 返回空，包名解析不出来，按包
/// 判定的名单就永远命不中；这里把域映射回包名，后面照常走 scope 判定。
const BUILTIN_SID_PACKAGES: &[(&str, &[&str])] = &[("engineermode", &["com.oplus.engineermode"])];

pub fn sid_mapped_packages(sid: &str) -> Vec<String> {
    let domain = sid.split(':').nth(2).unwrap_or("");
    if domain.is_empty() {
        return Vec::new();
    }
    BUILTIN_SID_PACKAGES
        .iter()
        .filter(|(prefix, _)| !prefix.is_empty() && domain.contains(*prefix))
        .flat_map(|(_, packages)| packages.iter().map(|pkg| (*pkg).to_string()))
        .collect()
}

pub fn evaluate(
    target_packages: &[String],
    config: &FilterConfig,
    uid: u32,
    resolution: PackageResolution,
) -> FilterDecision {
    evaluate_with_sid(target_packages, config, uid, "", resolution)
}

/// [`evaluate`] 带调用方 SELinux 上下文：系统 uid 认不出 pid 时用域→包兜底。
pub fn evaluate_with_sid(
    target_packages: &[String],
    config: &FilterConfig,
    uid: u32,
    sid: &str,
    resolution: PackageResolution,
) -> FilterDecision {
    let mut resolution = resolution;
    // 系统 uid 的 ROM app：uid 1000 解析出来的是「所有系统包 + android」，直接按它
    // 判定两头不占好——`android` 前缀会把每笔调用当平台流量拒掉，target.txt 里也永远
    // 对不上。sid 命中映射时就用映射的包名整个换掉，之后照常走 scope 判定。
    let mapped = sid_mapped_packages(sid);
    if !mapped.is_empty() {
        resolution = PackageResolution::Known(mapped);
    }

    if !config.enabled {
        // 主开关关着：放行普通应用和认出身份的系统调用方，其余走系统后端。
        let app_uid = uid % AID_USER_OFFSET >= AID_APP_START;
        let allowed = app_uid || matches!(resolution, PackageResolution::Known(_));
        return FilterDecision {
            allowed,
            reason: if allowed {
                FilterReason::Disabled
            } else {
                FilterReason::RejectedAndroidPackage
            },
            packages: match resolution {
                PackageResolution::Known(packages) => packages,
                PackageResolution::Unknown => Vec::new(),
            },
        };
    }

    // Non-app callers (uid < AID_APP_START: init, system_server, keystore
    // itself, root, shell) with an unresolved identity stay on the system
    // backend; intercepting them during boot makes the system restart.
    let system_uid_unresolved =
        uid % AID_USER_OFFSET < AID_APP_START && matches!(resolution, PackageResolution::Unknown);
    if system_uid_unresolved {
        return FilterDecision {
            allowed: false,
            reason: FilterReason::RejectedAndroidPackage,
            packages: match resolution {
                PackageResolution::Known(packages) => packages,
                PackageResolution::Unknown => Vec::new(),
            },
        };
    }

    // 全局作用域：不读任何用户配置，只按内置 always 表与 ROM 系统包前缀判定。
    if config.global_scope {
        let packages = match resolution {
            PackageResolution::Known(packages) => packages,
            PackageResolution::Unknown => Vec::new(),
        };
        let system_like = packages.iter().any(|pkg| is_system_package_name(pkg));
        let allowed = !system_like;
        return FilterDecision {
            allowed,
            reason: if allowed {
                FilterReason::GlobalScope
            } else {
                FilterReason::RejectedSystemPackage
            },
            packages,
        };
    }

    let packages = match resolution {
        PackageResolution::Known(packages) => packages,
        PackageResolution::Unknown => {
            return FilterDecision {
                allowed: false,
                reason: FilterReason::RejectedUnknownPackage,
                packages: Vec::new(),
            };
        }
    };

    let reason = if packages
        .iter()
        .any(|pkg| pkg == "android" || pkg.starts_with("android."))
    {
        FilterReason::RejectedAndroidPackage
    } else if !packages.iter().any(|pkg| target_packages.contains(pkg)) {
        FilterReason::RejectedNotInScope
    } else {
        FilterReason::Allowed
    };

    FilterDecision {
        allowed: reason == FilterReason::Allowed,
        reason,
        packages,
    }
}

#[cfg(test)]
mod tests;
