//! Panel-side Play Integrity Fix profile management.
//!
//! Downloads the device catalog and a single Pixel profile from the fixed
//! PlayIntegrityFix feed, validates it, and stores the canonical JSON that the
//! daemon/TA read, plus the engine config in COPG-VD field format that the
//! bundled Zygisk module reads through its root companion.  The module's
//! default scope is the Google apps (GMS and Play Store).

use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use kmr_common::{
    consts::{KEYSTORE_GID, KEYSTORE_UID},
    runtime::fs::atomic_replace_preserving_metadata,
};
use pif_common::{
    parse_catalog, validate_product, DeviceEntry, PifProfile, MAX_BUILD_PROP_BYTES,
    MAX_CATALOG_BYTES, MAX_PROFILE_BYTES,
};
use serde::Serialize;

use crate::ommega_data;

/// 面板写、TA 与 app 读的 profile（绝对路径见 `consts::PIF_PROFILE`）。
const PROFILE_RELATIVE: &str = "pif_fingerprint.json";
/// 内置 PIF 引擎（COPG-VD 格式）读的配置，root companion 直接从这份文件取值。
const ENGINE_PROFILE_RELATIVE: &str = "pif_engine.json";
/// 服务器下发的完整 build.prop，引擎通过 root companion 读取并全量注入。
const BUILD_PROP_RELATIVE: &str = "pif_build.prop";
/// 单个机型的源 build.prop 缓存：网络不通时退到上次下到的那份。
const PROFILE_CACHE_PREFIX: &str = "pif_profile_cache_v3_";
/// 设备表与机型 profile 由我们自己服务器提供；config 里可用 `pif_base` 覆盖。
///
/// 默认走 HTTP：国内环境下这台服务器的 443 对部分网络不通（实测直连超时），
/// 而 `http://110.40.170.96/pif/...` 是通的；指纹是公开数据，不需要 TLS。
const PIF_BASE_DEFAULT: &str = "http://110.40.170.96/pif";
/// 机型 profile 的本地缓存有效期：过期才联网，避免反复应用时被网络拖住。
const PROFILE_CACHE_TTL: Duration = Duration::from_secs(6 * 60 * 60);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// PIF 会注入的包：GMS 整包（含 `.unstable` 这些点子进程）和 Play 商店。开关变化时
/// 把这些包下的进程都刷掉，免得进程内已经打上的补丁留到下次重启。
const TARGET_PACKAGES: [&str; 2] = ["com.google.android.gms", "com.android.vending"];

#[derive(Debug, Clone)]
enum FeedResource {
    Catalog,
    Profile(String),
}

impl FeedResource {
    fn relative_path(&self) -> String {
        match self {
            Self::Catalog => "device_list.json".to_string(),
            Self::Profile(product) => format!("device_prop/{product}.prop"),
        }
    }

    fn max_bytes(&self) -> usize {
        match self {
            Self::Catalog => MAX_CATALOG_BYTES,
            Self::Profile(_) => MAX_BUILD_PROP_BYTES,
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Catalog => "PIF device catalog",
            Self::Profile(_) => "PIF device profile",
        }
    }
}

#[derive(Debug, Serialize)]
struct DisabledState {
    enabled: bool,
}

#[derive(Debug, Serialize)]
struct EnabledState<'a> {
    enabled: bool,
    model: &'a str,
    product: &'a str,
    fingerprint: &'a str,
    security_patch: &'a str,
    device_initial_sdk_int: i32,
    spoof_build: bool,
    spoof_props: bool,
    spoof_vending_build: bool,
    patch_day01: bool,
}

pub fn list_devices(refresh: bool) -> Result<String> {
    // 不刷新时优先用缓存：打开面板不该为了一个每天才变的列表去连 GitHub。
    // 缓存太旧（上游每天换指纹，旧的会失效）才联网一次；联网失败继续用旧的。
    let entries = match (refresh, cached_catalog()) {
        (false, Some(entries)) => {
            if !catalog_cache_is_stale() {
                entries
            } else {
                match download_catalog() {
                    Ok(fresh) => fresh,
                    Err(error) => {
                        log::warn!("PIF catalog cache is stale and refresh failed: {error:#}");
                        entries
                    }
                }
            }
        }
        _ => download_catalog()?,
    };
    serde_json::to_string(&entries).context("serialize PIF device catalog")
}

pub fn fingerprint_state() -> Result<String> {
    if let Err(error) = sync_engine_config_from_profile() {
        log::warn!("PIF engine config sync failed: {error:#}");
    }
    let loaded = crate::pif_profile::load()?;
    state_json(loaded.as_ref().map(|loaded| &loaded.profile))
}

/// 让引擎配置和当前 profile 对齐（升级后首次启动、文件被删时补回来）。
pub fn sync_engine_config_from_profile() -> Result<()> {
    let loaded = crate::pif_profile::load()?;
    match loaded.as_ref().map(|loaded| &loaded.profile) {
        Some(profile) => {
            let contents = profile.engine_config_json().map_err(anyhow::Error::msg)?;
            let path = engine_config_path();
            let same = fs::read_to_string(&path)
                .map(|text| text == contents)
                .unwrap_or(false);
            if same {
                return Ok(());
            }
            let _lock = ommega_data::lock_data_operation(true)?;
            persist_engine_config(&contents)?;
        }
        None => {
            let path = engine_config_path();
            if fs::symlink_metadata(&path).is_ok() {
                let _lock = ommega_data::lock_data_operation(true)?;
                remove_engine_config()?;
            }
        }
    }
    Ok(())
}

pub fn apply_fingerprint(
    product: &str,
    spoof_build: bool,
    spoof_props: bool,
    spoof_vending_build: bool,
    patch_day01: bool,
) -> Result<String> {
    validate_product(product).map_err(anyhow::Error::msg)?;
    // 选中的机型必须在设备表里；缓存里没有就联网重拉一次。
    let catalog = match cached_catalog() {
        Some(entries) if entries.iter().any(|entry| entry.product == product) => entries,
        _ => download_catalog()?,
    };
    let selected = catalog
        .iter()
        .find(|entry| entry.product == product)
        .ok_or_else(|| {
            anyhow!("所选机型已不在服务器设备表里，请点「刷新列表」后重新选择（{product}）")
        })?;
    // 源 profile 每次都试最新的；连不上时退到上次缓存的那份，面板不至于“点应用就报错”。
    let contents = match fresh_cached_profile(product) {
        Some(cached) => cached,
        None => match download_feed(&FeedResource::Profile(product.to_string())) {
            Ok(contents) => {
                if let Err(error) = write_cache(&profile_cache_path(product), &contents) {
                    log::warn!("PIF profile cache not written: {error:#}");
                }
                contents
            }
            Err(error) => cached_profile_source(product).with_context(|| {
                format!("download PIF profile and no cached copy available: {error:#}")
            })?,
        },
    };
    let mut profile = PifProfile::from_source(selected, contents.as_bytes())
        .map_err(anyhow::Error::msg)
        .context("downloaded PIF profile failed validation")?;
    profile.spoof_build = spoof_build;
    profile.spoof_props = spoof_props;
    profile.spoof_vending_build = spoof_vending_build;
    profile.patch_day01 = patch_day01;

    let _lock = ommega_data::lock_data_operation(true)?;
    let engine_contents = profile.engine_config_json().map_err(anyhow::Error::msg)?;
    // 已经是这份配置：不写盘、不杀 GMS/商店进程（重复点应用不该反复打断系统）
    let engine_same = fs::read_to_string(engine_config_path())
        .map(|text| text == engine_contents)
        .unwrap_or(false);
    let build_prop_same = fs::read(build_prop_path())
        .map(|text| text == contents.as_bytes())
        .unwrap_or(false);
    if load_profile(&profile_path())?.as_ref() == Some(&profile) && engine_same && build_prop_same {
        return state_json(Some(&profile));
    }
    persist_profile(&profile)?;
    persist_engine_config(&engine_contents)?;
    persist_build_prop(contents.as_bytes())?;
    ommega_data::kill_package_processes(&TARGET_PACKAGES)
        .context("refresh processes after PIF update")?;
    state_json(Some(&profile))
}

pub fn disable_fingerprint() -> Result<String> {
    let _lock = ommega_data::lock_data_operation(true)?;
    remove_profile()?;
    remove_engine_config()?;
    remove_build_prop()?;
    ommega_data::kill_package_processes(&TARGET_PACKAGES)
        .context("refresh processes after PIF update")?;
    state_json(None)
}

fn profile_path() -> std::path::PathBuf {
    ommega_data::data_path(PROFILE_RELATIVE)
}

fn engine_config_path() -> std::path::PathBuf {
    ommega_data::data_path(ENGINE_PROFILE_RELATIVE)
}

fn build_prop_path() -> std::path::PathBuf {
    ommega_data::data_path(BUILD_PROP_RELATIVE)
}

fn download_catalog() -> Result<Vec<DeviceEntry>> {
    let contents = download_feed(&FeedResource::Catalog)?;
    let entries = parse_catalog(contents.as_bytes()).map_err(anyhow::Error::msg)?;
    // 落一份缓存：设备表一天一变，没必要每次打开面板都联网。
    if let Err(error) = write_cache(crate::consts::PIF_CATALOG_CACHE, &contents) {
        log::warn!("PIF catalog cache not written: {error:#}");
    }
    Ok(entries)
}

fn cached_catalog() -> Option<Vec<DeviceEntry>> {
    parse_catalog(&fs::read(crate::consts::PIF_CATALOG_CACHE).ok()?).ok()
}

/// 缓存是否已经旧到该主动去拉新的：读不到修改时间也当旧（宁可多联一次）。
fn catalog_cache_is_stale() -> bool {
    const TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
    match fs::metadata(crate::consts::PIF_CATALOG_CACHE).and_then(|meta| meta.modified()) {
        Ok(modified) => modified.elapsed().map(|age| age > TTL).unwrap_or(true),
        Err(_) => true,
    }
}

fn profile_cache_path(product: &str) -> String {
    crate::consts::data_path(&format!("{PROFILE_CACHE_PREFIX}{product}.json"))
}

/// 缓存还在有效期内就用它，不再联网。
fn fresh_cached_profile(product: &str) -> Option<String> {
    let path = profile_cache_path(product);
    let modified = fs::metadata(&path).ok()?.modified().ok()?;
    if modified.elapsed().ok()? > PROFILE_CACHE_TTL {
        return None;
    }
    cached_profile_source(product)
}

fn cached_profile_source(product: &str) -> Option<String> {
    let path = profile_cache_path(product);
    String::from_utf8(fs::read(path).ok()?).ok()
}

/// 缓存放数据根：只给面板自己的命令行读，不参与出证。
fn write_cache(path: &str, contents: &str) -> Result<()> {
    fs::write(path, contents).with_context(|| format!("write PIF cache {path}"))
}

/// 取自 config 的 `pif_base`，没写就用默认那台。
fn pif_base() -> String {
    crate::flat_conf::value(&crate::flat_conf::config_text(), "pif_base")
        .map(|value| value.trim().trim_end_matches('/').to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| PIF_BASE_DEFAULT.to_string())
}

fn download_feed(resource: &FeedResource) -> Result<String> {
    let relative = resource.relative_path();
    let base = pif_base();
    let primary = format!("{base}/{relative}");
    let fallback = primary.clone();
    let _ = &fallback;
    fetch_text(&primary, resource)
}

fn fetch_text(url: &str, resource: &FeedResource) -> Result<String> {
    validate_feed_url(url, resource)?;
    // pif_base 是 http 时不能强制 https_only，否则请求在客户端就被拒掉
    let client = reqwest::blocking::Client::builder()
        .https_only(pif_base().starts_with("https://"))
        .redirect(reqwest::redirect::Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .user_agent("ommegaclient-a/1.3")
        .build()
        .context("build PIF feed client")?;
    let response = client
        .get(url)
        .send()
        .with_context(|| format!("fetch {}", resource.label()))?;
    if !response.status().is_success() {
        bail!(
            "{} fetch returned HTTP {}",
            resource.label(),
            response.status().as_u16()
        );
    }
    let limit = resource.max_bytes() as u64;
    let mut bytes = Vec::new();
    response
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", resource.label()))?;
    if bytes.len() > resource.max_bytes() {
        bail!("{} exceeds its size limit", resource.label());
    }
    String::from_utf8(bytes).with_context(|| format!("{} is not valid UTF-8", resource.label()))
}

fn validate_feed_url(url: &str, resource: &FeedResource) -> Result<()> {
    let parsed = reqwest::Url::parse(url).context("parse PIF feed URL")?;
    let base = reqwest::Url::parse(&pif_base()).context("parse pif_base")?;
    let base_https = base.scheme() == "https";
    let want_port = base.port_or_known_default();

    if parsed.scheme() != base.scheme()
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.port_or_known_default() != want_port
    {
        bail!("{} URL is outside the fixed feed path", resource.label());
    }
    // https 时端口只能是 443（普通端口不能跑 TLS）；http 时端口跟随 pif_base
    if base_https && parsed.port().is_some_and(|port| port != 443) {
        bail!("{} URL is outside the fixed feed path", resource.label());
    }

    let want_host = base.host_str().unwrap_or_default();
    let want_path = format!(
        "{}/{}",
        base.path().trim_end_matches('/'),
        resource.relative_path()
    );
    let host = parsed.host_str().unwrap_or_default();
    if !host.eq_ignore_ascii_case(want_host) || parsed.path() != want_path {
        bail!("{} URL is outside the fixed feed path", resource.label());
    }
    Ok(())
}

fn state_json(profile: Option<&PifProfile>) -> Result<String> {
    match profile {
        Some(profile) => {
            profile.validate().map_err(anyhow::Error::msg)?;
            serde_json::to_string(&EnabledState {
                enabled: true,
                model: &profile.model,
                product: &profile.product,
                fingerprint: &profile.fingerprint,
                security_patch: &profile.security_patch,
                device_initial_sdk_int: profile.initial_sdk_int(),
                spoof_build: profile.spoof_build,
                spoof_props: profile.spoof_props,
                spoof_vending_build: profile.spoof_vending_build,
                patch_day01: profile.patch_day01,
            })
        }
        None => serde_json::to_string(&DisabledState { enabled: false }),
    }
    .context("serialize PIF fingerprint state")
}

fn load_profile(path: &Path) -> Result<Option<PifProfile>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("inspect PIF profile {}", path.display()))
        }
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        bail!("PIF profile path is not a regular file: {}", path.display());
    }
    if metadata.len() > MAX_PROFILE_BYTES as u64 {
        bail!("PIF profile exceeds the 4 KiB limit");
    }
    let contents =
        fs::read(path).with_context(|| format!("read PIF profile {}", path.display()))?;
    let profile = PifProfile::from_json(&contents).map_err(anyhow::Error::msg)?;
    let canonical = profile.to_canonical_json().map_err(anyhow::Error::msg)?;
    if contents != canonical.as_bytes() {
        bail!("PIF profile is not canonical JSON");
    }
    Ok(Some(profile))
}

fn persist_profile(profile: &PifProfile) -> Result<()> {
    let contents = profile.to_canonical_json().map_err(anyhow::Error::msg)?;
    let path = profile_path();
    validate_profile_target(&path)?;
    atomic_replace_preserving_metadata(
        &path,
        contents.as_bytes(),
        0o600,
        KEYSTORE_UID,
        KEYSTORE_GID,
    )
    .with_context(|| format!("atomically replace PIF profile {}", path.display()))?;
    validate_profile_target(&path)?;
    enforce_profile_metadata(&path)?;
    let saved = load_profile(&path)?.ok_or_else(|| anyhow!("PIF profile vanished after write"))?;
    if &saved != profile {
        bail!("PIF profile read-back does not match the requested profile");
    }
    Ok(())
}

fn persist_engine_config(contents: &str) -> Result<()> {
    let path = engine_config_path();
    validate_profile_target(&path)?;
    atomic_replace_preserving_metadata(
        &path,
        contents.as_bytes(),
        0o600,
        KEYSTORE_UID,
        KEYSTORE_GID,
    )
    .with_context(|| format!("atomically replace PIF engine config {}", path.display()))?;
    validate_profile_target(&path)?;
    enforce_profile_metadata(&path)?;
    let saved = fs::read_to_string(&path)
        .with_context(|| format!("read back PIF engine config {}", path.display()))?;
    if saved != contents {
        bail!("PIF engine config read-back does not match the requested profile");
    }
    Ok(())
}

fn persist_build_prop(contents: &[u8]) -> Result<()> {
    let path = build_prop_path();
    validate_profile_target(&path)?;
    atomic_replace_preserving_metadata(&path, contents, 0o600, KEYSTORE_UID, KEYSTORE_GID)
        .with_context(|| format!("atomically replace PIF build.prop {}", path.display()))?;
    validate_profile_target(&path)?;
    enforce_profile_metadata(&path)?;
    let saved =
        fs::read(&path).with_context(|| format!("read back PIF build.prop {}", path.display()))?;
    if saved != contents {
        bail!("PIF build.prop read-back does not match the downloaded contents");
    }
    Ok(())
}

fn validate_profile_target(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("PIF profile path has no parent"))?;
    let parent_metadata = fs::symlink_metadata(parent)
        .with_context(|| format!("inspect PIF state directory {}", parent.display()))?;
    if parent_metadata.file_type().is_symlink() || !parent_metadata.file_type().is_dir() {
        bail!(
            "PIF state parent is not a real directory: {}",
            parent.display()
        );
    }
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            bail!("PIF profile path is not a regular file: {}", path.display());
        }
    }
    Ok(())
}

fn enforce_profile_metadata(path: &Path) -> Result<()> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("reopen PIF state file {}", path.display()))?;
    if unsafe { libc::fchown(file.as_raw_fd(), KEYSTORE_UID, KEYSTORE_GID) } != 0 {
        return Err(std::io::Error::last_os_error()).context("set PIF state file owner");
    }
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        return Err(std::io::Error::last_os_error()).context("set PIF state file mode");
    }
    file.sync_all().context("sync PIF state file metadata")?;
    Ok(())
}

fn remove_state_file(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.file_type().is_file() => {
            bail!("PIF state path is not a regular file: {}", path.display())
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect PIF state file before removal"),
    }
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("PIF state path has no parent"))?;
    fs::remove_file(path).with_context(|| format!("remove PIF state file {}", path.display()))?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .context("sync PIF state directory after removal")
}

fn remove_profile() -> Result<()> {
    remove_state_file(&profile_path())
}

fn remove_engine_config() -> Result<()> {
    remove_state_file(&engine_config_path())
}

fn remove_build_prop() -> Result<()> {
    remove_state_file(&build_prop_path())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feed_url_allowlist_rejects_lookalikes() {
        let catalog = FeedResource::Catalog;
        assert!(validate_feed_url("http://110.40.170.96/pif/device_list.json", &catalog).is_ok());
        for url in [
            "https://110.40.170.96/pif/device_list.json",
            "http://evil.example/pif/device_list.json",
            "http://110.40.170.96/other/device_list.json",
            "http://110.40.170.96/pif/device_list.json?x=1",
            "http://user@110.40.170.96/pif/device_list.json",
        ] {
            assert!(validate_feed_url(url, &catalog).is_err(), "{url}");
        }
        let profile = FeedResource::Profile("oriole_beta".to_string());
        assert!(validate_feed_url(
            "http://110.40.170.96/pif/device_prop/oriole_beta.prop",
            &profile
        )
        .is_ok());
    }

    #[test]
    fn package_processes_cover_dot_and_colon_subprocesses() {
        for (name, package, expected) in [
            ("com.google.android.gms", "com.google.android.gms", true),
            (
                "com.google.android.gms.unstable",
                "com.google.android.gms",
                true,
            ),
            ("com.google.android.gms:ui", "com.google.android.gms", true),
            ("com.android.vending", "com.android.vending", true),
            ("com.android.vending:instant", "com.android.vending", true),
            ("com.android.vending.foo", "com.google.android.gms", false),
            (
                "com.google.android.gms.unstable",
                "com.android.vending",
                false,
            ),
        ] {
            assert_eq!(
                ommega_data::process_in_package(name, package),
                expected,
                "{name} / {package}"
            );
        }
    }

    #[test]
    fn process_names_match_only_exact_and_subprocesses() {
        assert!(ommega_data::process_name_matches(
            "com.android.vending",
            "com.android.vending"
        ));
        assert!(ommega_data::process_name_matches(
            "com.android.vending:background",
            "com.android.vending"
        ));
        assert!(!ommega_data::process_name_matches(
            "com.android.vending.evil",
            "com.android.vending"
        ));
        assert!(!ommega_data::process_name_matches(
            "com.google.android.gms",
            "com.google.android.gms.unstable"
        ));
    }
}
