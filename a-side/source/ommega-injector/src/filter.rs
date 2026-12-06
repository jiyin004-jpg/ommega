use kmr_common::consts::{AID_APP_START, AID_USER_OFFSET};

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
    /// `filter.global_scope` is on: an ordinary app (or an explicitly listed
    /// component) is handled by ommega even though it is not in `scoop`.
    GlobalScope,
    RejectedAndroidPackage,
    RejectedByDenylist,
    RejectedNotInScope,
    RejectedUnknownPackage,
    /// Global scope is on, but the caller is a ROM system package that was not
    /// listed explicitly, so it keeps using the system backend.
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
pub fn always_matches(always: &[String], package: &str) -> bool {
    always.iter().any(|entry| {
        if entry.ends_with('.') {
            package.starts_with(entry.as_str())
        } else {
            package == entry
        }
    })
}

/// Package-name prefixes of ROM/vendor system components.  Global scope leaves
/// these on the system backend (unless listed in `scoop`): they hold keys minted
/// before ommega ran, and a ROM service losing access to them can restart the
/// whole system.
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

/// Best-effort classification of a package as a system/ROM component.  Package
/// names are all the filter has (the caller's ApplicationInfo is not reachable
/// from inside keystore2), so this is a prefix heuristic; `scoop` overrides it,
/// and `GLOBAL_SCOPE_ALWAYS` wins over the heuristic.
fn is_system_package_name(package: &str, always: &[String]) -> bool {
    if always_matches(always, package) {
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

/// 系统 uid 认不出 pid 时的身份兜底（见 [`FilterConfig::sid_fallback`]）。
///
/// `getKeyAttestationApplicationId` 对 uid 1000 返回空，包名解析不出来，按包
/// 判定的 scope 就永远命不中；这里把域映射回包名，后面照常走 scope 判定。
pub fn sid_mapped_packages(sid: &str, config: &FilterConfig) -> Vec<String> {
    let domain = sid.split(':').nth(2).unwrap_or("");
    if domain.is_empty() {
        return Vec::new();
    }
    config
        .sid_fallback
        .iter()
        .filter(|(prefix, _)| !prefix.is_empty() && domain.contains(prefix.as_str()))
        .flat_map(|(_, packages)| packages.iter().cloned())
        .collect()
}

pub fn evaluate(
    scoop: &[String],
    config: &FilterConfig,
    uid: u32,
    resolution: PackageResolution,
) -> FilterDecision {
    evaluate_with_sid(scoop, config, uid, "", resolution)
}

/// [`evaluate`] 带调用方 SELinux 上下文：系统 uid 认不出 pid 时用域→包兜底。
pub fn evaluate_with_sid(
    scoop: &[String],
    config: &FilterConfig,
    uid: u32,
    sid: &str,
    resolution: PackageResolution,
) -> FilterDecision {
    let mut resolution = resolution;
    // 系统 uid 的 ROM app：uid 1000 解析出来的是「所有系统包 + android」，直接按它
    // 判定两头不占好——`android` 前缀会把每笔调用当平台流量拒掉，scoop 里也永远
    // 对不上。sid 命中映射时就用映射的包名整个换掉，之后照常走 scope 判定。
    let mapped = sid_mapped_packages(sid, config);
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
    // itself, root, shell) always stay on the system backend, global scope or
    // not.  Intercepting system_server's own keystore traffic during boot makes
    // the system take a reply it cannot use and restart - observed on-device as
    // "boots and immediately powers off/reboots" with `global_scope: true`.
    // 系统 uid 的闸门：认不出身份就整片放行到系统后端（system_server、keystore 自己
    // 的流量接管了会开机重启）。认出来了（比如按 pid 读到 com.xiaomi.mi_connect_service）
    // 就照下面的 scope 规则统一判，不再有系统 uid 专属的旁路。
    let system_uid_unresolved =
        uid % AID_USER_OFFSET < AID_APP_START && matches!(resolution, PackageResolution::Unknown);
    if config.block_android_package && system_uid_unresolved {
        return FilterDecision {
            allowed: false,
            reason: FilterReason::RejectedAndroidPackage,
            packages: match resolution {
                PackageResolution::Known(packages) => packages,
                PackageResolution::Unknown => Vec::new(),
            },
        };
    }
    // 全局作用域：接管普通应用、scoop 显式列出的组件、`always` 表里的组件；其余
    // ROM 系统包留在系统后端。deny_packages 优先以上全部。
    if config.global_scope {
        let packages = match resolution {
            PackageResolution::Known(packages) => packages,
            PackageResolution::Unknown => Vec::new(),
        };
        let explicitly_in_scope =
            !scoop.is_empty() && packages.iter().any(|pkg| scoop.iter().any(|s| s == pkg));
        let denied = packages
            .iter()
            .any(|pkg| config.deny_packages.contains(pkg));
        let system_like = packages
            .iter()
            .any(|pkg| is_system_package_name(pkg, &config.always));
        let allowed = !denied && (explicitly_in_scope || !system_like);
        return FilterDecision {
            allowed,
            reason: if allowed {
                FilterReason::GlobalScope
            } else if denied {
                FilterReason::RejectedByDenylist
            } else {
                FilterReason::RejectedSystemPackage
            },
            packages,
        };
    }

    // 系统 uid 的闸门：认不出身份就整片放行到系统后端（system_server、keystore 自己
    // 的流量接管了会开机重启）。认出来了（比如按 pid 读到 com.xiaomi.mi_connect_service）
    // 就照下面的 scope 规则统一判，不再有系统 uid 专属的旁路。
    let system_uid_unresolved =
        uid % AID_USER_OFFSET < AID_APP_START && matches!(resolution, PackageResolution::Unknown);
    if config.block_android_package && system_uid_unresolved {
        return FilterDecision {
            allowed: false,
            reason: FilterReason::RejectedAndroidPackage,
            packages: match resolution {
                PackageResolution::Known(packages) => packages,
                PackageResolution::Unknown => Vec::new(),
            },
        };
    }

    let packages = match resolution {
        PackageResolution::Known(packages) => packages,
        PackageResolution::Unknown => {
            let allowed = config.allow_unknown_package;
            return FilterDecision {
                allowed,
                reason: if allowed {
                    FilterReason::Allowed
                } else {
                    FilterReason::RejectedUnknownPackage
                },
                packages: Vec::new(),
            };
        }
    };

    let reason = if config.block_android_package
        && packages
            .iter()
            .any(|pkg| pkg == "android" || pkg.starts_with("android."))
    {
        FilterReason::RejectedAndroidPackage
    } else if packages
        .iter()
        .any(|pkg| config.deny_packages.contains(pkg))
    {
        FilterReason::RejectedByDenylist
    } else if !packages.iter().any(|pkg| scoop.contains(pkg)) {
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
