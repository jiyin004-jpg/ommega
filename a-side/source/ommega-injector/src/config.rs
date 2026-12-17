use kmr_common::consts::{KEYSTORE_GID, KEYSTORE_UID};
use kmr_common::runtime::{
    file_watch::{self, WatchTrigger},
    fs::atomic_replace_preserving_metadata,
    retry::{retry_read_race, ReadRaceErrorKind, RetryOutcome},
};
use log::LevelFilter;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

pub const DEFAULT_CONFIG_PATH: &str = "/data/misc/keystore/ommega/injector.toml";
/// 面板维护的唯一接管包名来源：每行一个包名（可选 `!`/`?` 后缀）。
/// 数据目录与面板通过 `/data/adb/ommega/ommegadata` 软链写的是同一份。
const CLIENTA_TARGET_PATH: &str = "/data/misc/keystore/ommega/target.txt";
/// Legacy A-side flat config (same directory as `target.txt`), written by the
/// webroot UI and read by the keymint daemon.  The injector reads only its
/// `global_scope` key; the rest belongs to the daemon's own parser.
const CLIENTA_CONFIG_PATH: &str = "/data/misc/keystore/ommega/config";
/// 日志开关，由 daemon-injector 按真配置写入：`log_flag: 1` / `log_flag: 0`。
/// 必须落在 `/data/misc` 下：SOTER 宿主是 uid 1000 的 system_app，进不去
/// `/data/adb`（0700 root）；`/data/misc/keystore/ommega` 是 system_data_file，读得动。
const CLIENTA_LOG_FLAG_PATH: &str = "/data/misc/keystore/ommega/log_flag";
const CURRENT_CONFIG_VERSION: u32 = 2;
const REPLACE_SAVE_RETRY_INTERVAL: Duration = Duration::from_millis(100);
const REPLACE_SAVE_RETRY_LIMIT: usize = 10;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InjectorConfig {
    pub version: u32,
    pub main: MainConfig,
    pub filter: FilterConfig,
    pub intercept: InterceptConfig,
    /// 运行时从 `target.txt` 读入的接管名单；不进 `injector.toml`。
    #[serde(skip)]
    pub target_packages: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct MainConfig {
    pub enabled: bool,
    pub log_level: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct FilterConfig {
    pub enabled: bool,
    /// 全局作用域：按内置规则接管普通应用，忽略 target.txt，来自 A 端 WebUI。
    pub global_scope: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct InterceptConfig {
    pub get_security_level: bool,
    pub get_key_entry: bool,
    pub update_subcomponent: bool,
    pub list_entries: bool,
    pub delete_key: bool,
    pub grant: bool,
    pub ungrant: bool,
    pub get_number_of_entries: bool,
    pub list_entries_batched: bool,
    pub get_supplementary_attestation_info: bool,
}

impl Default for InjectorConfig {
    fn default() -> Self {
        Self {
            version: CURRENT_CONFIG_VERSION,
            main: MainConfig::default(),
            filter: FilterConfig::default(),
            intercept: InterceptConfig::default(),
            target_packages: Vec::new(),
        }
    }
}

impl Default for MainConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            log_level: "debug".to_string(),
        }
    }
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            global_scope: true,
        }
    }
}

impl Default for InterceptConfig {
    fn default() -> Self {
        Self {
            get_security_level: true,
            get_key_entry: true,
            update_subcomponent: true,
            list_entries: true,
            delete_key: true,
            grant: true,
            ungrant: true,
            get_number_of_entries: true,
            list_entries_batched: true,
            get_supplementary_attestation_info: true,
        }
    }
}

#[derive(Debug)]
enum LoadError {
    Missing(io::Error),
    Io(io::Error),
    Parse(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(error) | Self::Io(error) => write!(f, "{error}"),
            Self::Parse(error) => write!(f, "{error}"),
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum LoadContext {
    Startup,
    Reload(WatchTrigger),
}

#[derive(Deserialize)]
struct ConfigVersion {
    version: Option<toml::Spanned<i64>>,
}

#[derive(Serialize)]
struct WritableConfig<'a> {
    version: u32,
    main: &'a MainConfig,
    filter: &'a FilterConfig,
    intercept: &'a InterceptConfig,
}

#[derive(Deserialize)]
struct LegacyInjectorConfig {
    #[serde(default)]
    main: MainConfig,
    #[serde(default)]
    filter: LegacyFilterConfig,
    #[serde(default)]
    intercept: InterceptConfig,
}

#[derive(Deserialize)]
struct LegacyFilterConfig {
    enabled: bool,
    global_scope: bool,
}

impl Default for LegacyFilterConfig {
    fn default() -> Self {
        let defaults = FilterConfig::default();
        Self {
            enabled: defaults.enabled,
            global_scope: defaults.global_scope,
        }
    }
}

static CONFIG: OnceLock<RwLock<Arc<InjectorConfig>>> = OnceLock::new();
static WATCHER_STARTED: OnceLock<()> = OnceLock::new();
static CONFIG_FILE_WRITE_LOCK: Mutex<()> = Mutex::new(());

impl LoadContext {
    fn label(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Reload(trigger) => trigger.label(),
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static TEST_CONFIG: std::cell::RefCell<Option<Arc<InjectorConfig>>> = const { std::cell::RefCell::new(None) };
}

/// Scoped, thread-local configuration for routing unit tests. Never reads or
/// seeds a device's live configuration, and restores a nested override on drop.
#[cfg(test)]
pub(crate) struct TestConfigGuard {
    previous: Option<Arc<InjectorConfig>>,
    _thread_bound: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(test)]
pub(crate) fn test_config_guard(config: InjectorConfig) -> TestConfigGuard {
    let previous = TEST_CONFIG.with(|slot| slot.replace(Some(Arc::new(config))));
    TestConfigGuard {
        previous,
        _thread_bound: std::marker::PhantomData,
    }
}

#[cfg(test)]
impl Drop for TestConfigGuard {
    fn drop(&mut self) {
        TEST_CONFIG.with(|slot| {
            slot.replace(self.previous.take());
        });
    }
}

pub fn get() -> Arc<InjectorConfig> {
    #[cfg(test)]
    if let Some(config) = TEST_CONFIG.with(|slot| slot.borrow().clone()) {
        return config;
    }
    if CONFIG.get().is_none() || WATCHER_STARTED.get().is_none() {
        ensure_initialized();
    }
    let base = Arc::clone(
        &CONFIG
            .get()
            .expect("injector config should be initialized")
            .read()
            .expect("injector config lock poisoned"),
    );
    apply_clienta_overrides(base)
}

/// legacy 文件（`target.txt` / 扁平 `config`）的复查间隔：`get()` 在每笔 binder
/// 调用路上，文件改动远慢于调用频率，最多每 200ms 重看一次。
const CLIENTA_OVERRIDE_TTL: Duration = Duration::from_millis(200);

struct ClientaOverrides {
    /// `target.txt` 里的包名（已去重、已脱掉 `!`/`?` 后缀）；文件不存在或读不出来为空。
    target: Vec<String>,
    scope_override: Option<bool>,
}

static CLIENTA_OVERRIDE_CACHE: Mutex<Option<(Instant, Arc<ClientaOverrides>)>> = Mutex::new(None);

fn clienta_overrides() -> Arc<ClientaOverrides> {
    {
        let guard = CLIENTA_OVERRIDE_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((stamp, cached)) = guard.as_ref() {
            if stamp.elapsed() < CLIENTA_OVERRIDE_TTL {
                return Arc::clone(cached);
            }
        }
    }
    // 读文件放在锁外，别让一次慢读把别的 binder 线程堵在这把锁上。
    let fresh = Arc::new(ClientaOverrides {
        target: read_clienta_target(),
        scope_override: clienta_global_scope_override(),
    });
    let mut guard = CLIENTA_OVERRIDE_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = Some((Instant::now(), Arc::clone(&fresh)));
    fresh
}

/// 把面板文件叠加到有效配置上：`target.txt` 是唯一的接管包名来源，扁平 `config`
/// 的 `global_scope` 键切换全局模式（有该键时覆盖 `injector.toml`）。
fn apply_clienta_overrides(base: Arc<InjectorConfig>) -> Arc<InjectorConfig> {
    let overrides = clienta_overrides();
    let scope_changed = overrides
        .scope_override
        .is_some_and(|value| value != base.filter.global_scope);
    if overrides.target.is_empty() && !scope_changed {
        return base;
    }
    let mut merged = (*base).clone();
    if let Some(value) = overrides.scope_override {
        merged.filter.global_scope = value;
    }
    merged.target_packages = overrides.target.clone();
    Arc::new(merged)
}

/// `target.txt` 里的包名（只做内部去重并保留顺序）；文件不存在或读不出来为空。
fn read_clienta_target() -> Vec<String> {
    read_target_file(Path::new(CLIENTA_TARGET_PATH)).unwrap_or_default()
}

/// 读数据根里的一份配置/开关文件。
///
/// 数据根现在是 `/data/misc/keystore/ommega`（自身 0770，父目录 0700），SOTER 宿主那种
/// app 域根本进不去 —— 本地读失败就按文件名走 daemon 的 `readState`，否则宿主永远
/// 只能看到「文件不存在」，日志开关和全局范围全都跟着丢。
///
/// 只有真在数据根里的才走 RPC：`/data/adb/ommega/conf/log_flag` 这类另一处路径的同名文件
/// 不能被悄悄换成数据根里那份。
fn read_config_file(path: &Path) -> Option<String> {
    if let Ok(text) = fs::read_to_string(path) {
        return Some(text);
    }
    let parent = path.parent()?.to_string_lossy();
    if parent != crate::state::ROOT {
        return None;
    }
    let name = path.file_name()?.to_string_lossy().into_owned();
    crate::state::read(&name)
}

fn read_target_file(path: &Path) -> Option<Vec<String>> {
    let contents = read_config_file(path)?;
    let mut extras: Vec<String> = Vec::new();
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        // Strip the legacy `!` (force GENERATE) / `?` (force PATCH) suffixes.
        let pkg = line.trim_end_matches(['!', '?']).trim();
        if pkg.is_empty() {
            continue;
        }
        if !extras.iter().any(|s| s == pkg) {
            extras.push(pkg.to_string());
        }
    }
    Some(extras)
}

/// The flat A-side config's `global_scope` value, or `None` when the file or
/// key is absent.  Truthy spellings are `1` / `true` / `yes` / `on`
/// (case-insensitive); the webroot UI writes `true`/`false`.
fn clienta_global_scope_override() -> Option<bool> {
    clienta_config_bool(Path::new(CLIENTA_CONFIG_PATH), &["global_scope"])
}

/// The flat A-side config's log switch (`debug_logging` / `debug` / `verbose`), or
/// `None` when the file or key is absent.  Read from the file directly: logging is
/// initialised before the config, and a target that cannot open the flat file
/// (SOTER host, uid 1000) keeps logging off.
pub fn clienta_debug_logging() -> Option<bool> {
    // 开关只有一份（daemon-injector 写的 log_flag），没有第二份副本；读不到才回落到
    // 真配置本身的 debug 键。
    if let Some(value) = clienta_config_bool(Path::new(CLIENTA_LOG_FLAG_PATH), &["log_flag"]) {
        return Some(value);
    }
    clienta_config_bool(
        Path::new(CLIENTA_CONFIG_PATH),
        &["debug_logging", "debug", "verbose"],
    )
}

/// Reads one boolean key out of a flat `key: value` config file.  `None` when the
/// file is unreadable or the key is missing; a present key always wins, so `false`
/// has to be spelled out to turn something off.  Same format as `parse_flat_config`
/// on the keymint side, so change both.
fn clienta_config_bool(path: &Path, keys: &[&str]) -> Option<bool> {
    let contents = read_config_file(path)?;
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(idx) = line.find(':') else {
            continue;
        };
        let key = line[..idx].trim();
        if !keys.iter().any(|want| key.eq_ignore_ascii_case(want)) {
            continue;
        }
        return Some(matches!(
            line[idx + 1..].trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ));
    }
    None
}

fn ensure_initialized() {
    let path = config_path();
    CONFIG.get_or_init(|| {
        RwLock::new(Arc::new(
            load_or_seed(&path, LoadContext::Startup)
                .expect("startup config loading always returns a fallback"),
        ))
    });
    WATCHER_STARTED.get_or_init(|| start_watcher(path));
}

fn config_path() -> PathBuf {
    if let Some(path) = std::env::var_os("OMMEGA_INJECTOR_CONFIG_PATH") {
        return PathBuf::from(path);
    }
    // 只有一份：keystore 域和 SOTER 宿主域读同一个路径（/data/misc/keystore/ommega 是
    // system_data_file，两边的 sepolicy 都放行了）。
    PathBuf::from(DEFAULT_CONFIG_PATH)
}

fn load_from_path(path: &Path, allow_migration: bool) -> Result<InjectorConfig, LoadError> {
    let _write_guard = CONFIG_FILE_WRITE_LOCK
        .lock()
        .map_err(|_| LoadError::Io(io::Error::other("config file write lock poisoned")))?;
    let contents = fs::read_to_string(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            LoadError::Missing(error)
        } else {
            LoadError::Io(error)
        }
    })?;
    let (config, migrated_contents) =
        parse_versioned_config(&contents, allow_migration).map_err(LoadError::Parse)?;
    if let Some(migrated_contents) = migrated_contents {
        let (default_uid, default_gid) = default_owner(path);
        atomic_replace_preserving_metadata(
            path,
            migrated_contents.as_bytes(),
            0o600,
            default_uid,
            default_gid,
        )
        .map_err(LoadError::Io)?;
        log::info!("migrated injector.toml to version {CURRENT_CONFIG_VERSION}");
    }
    Ok(config)
}

fn load_with_context(
    path: &Path,
    context: LoadContext,
) -> Result<RetryOutcome<InjectorConfig>, LoadError> {
    match context {
        LoadContext::Reload(trigger) if trigger.should_retry_reads() => load_with_read_race_retry(
            path,
            context,
            |path| load_from_path(path, false),
            std::thread::sleep,
        ),
        LoadContext::Startup => {
            load_from_path(path, true).map(|value| RetryOutcome { value, retries: 0 })
        }
        LoadContext::Reload(_) => {
            load_from_path(path, false).map(|value| RetryOutcome { value, retries: 0 })
        }
    }
}

fn load_or_seed(path: &Path, context: LoadContext) -> Option<InjectorConfig> {
    match load_with_context(path, context) {
        Ok(loaded) => {
            if loaded.retries > 0 {
                log::info!(
                    "{} config load from {} succeeded after {} retr{}",
                    context.label(),
                    path.display(),
                    loaded.retries,
                    if loaded.retries == 1 { "y" } else { "ies" }
                );
            }
            if matches!(context, LoadContext::Startup) {
                log::info!(
                    "loaded config from {} via {}",
                    path.display(),
                    context.label()
                );
            }
            Some(loaded.value)
        }
        Err(LoadError::Missing(error)) if matches!(context, LoadContext::Startup) => {
            log::warn!(
                "config missing at {} during startup: {}; seeding defaults",
                path.display(),
                error
            );
            let mut config = InjectorConfig::default();
            if let Err(write_error) = write_config(path, &config) {
                log::error!(
                    "failed to seed config at {}: {}; disabling injector",
                    path.display(),
                    write_error
                );
                config.main.enabled = false;
            }
            Some(config)
        }
        Err(error) => {
            log::warn!(
                "load from {} via {} failed: {}; keeping current config",
                path.display(),
                context.label(),
                error
            );
            if matches!(context, LoadContext::Startup) {
                // 启动时读不到（典型：payload 落进读不到 keystore 目录的域，比如
                // SOTER 宿主 uid 1000）就关掉注入——宁可什么都不做，也别拿默认配置去拦。
                let mut config = current_config_snapshot();
                config.main.enabled = false;
                log::warn!(
                    "config at {} is out of reach from this domain; injector disabled here",
                    path.display()
                );
                Some(config)
            } else {
                None
            }
        }
    }
}

fn current_config_snapshot() -> InjectorConfig {
    match CONFIG.get() {
        Some(lock) => match lock.read() {
            Ok(config) => config.as_ref().clone(),
            Err(error) => {
                log::error!("current config lock poisoned while snapshotting: {}", error);
                InjectorConfig::default()
            }
        },
        None => InjectorConfig::default(),
    }
}

fn write_config(path: &Path, config: &InjectorConfig) -> io::Result<()> {
    let _write_guard = CONFIG_FILE_WRITE_LOCK
        .lock()
        .map_err(|_| io::Error::other("config file write lock poisoned"))?;
    let contents = render_config(config)?;
    let (default_uid, default_gid) = default_owner(path);
    atomic_replace_preserving_metadata(path, contents.as_bytes(), 0o600, default_uid, default_gid)?;
    log::info!("wrote config to {}", path.display());
    Ok(())
}

fn default_owner(path: &Path) -> (u32, u32) {
    if path == Path::new(DEFAULT_CONFIG_PATH) {
        (KEYSTORE_UID, KEYSTORE_GID)
    } else {
        (unsafe { libc::geteuid() }, unsafe { libc::getegid() })
    }
}

fn render_config(config: &InjectorConfig) -> io::Result<String> {
    let mut contents = String::from(
        "# `target.txt` is the only interception package list (written by the panel).\n\
         # With `[filter].enabled = true`, non-global mode intercepts packages listed there.\n\n",
    );
    let base = toml::to_string_pretty(&WritableConfig {
        version: config.version,
        main: &config.main,
        filter: &config.filter,
        intercept: &config.intercept,
    })
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    contents.push_str(&base);
    Ok(contents)
}

#[cfg(test)]
fn parse_config(contents: &str) -> Result<InjectorConfig, String> {
    parse_versioned_config(contents, true).map(|(config, _)| config)
}

/// 旧配置的 `[scoop.<pkg>]` / `[scoop_details.<pkg>]` 段会与 `scoop = [...]` 数组在
/// TOML 层冲突；迁移时改名为忽略的顶层表名，只保留仍然有效的配置项。
fn preprocess_legacy_config(contents: &str) -> String {
    let mut out = String::with_capacity(contents.len());
    for line in contents.split_inclusive('\n') {
        let trimmed = line.trim_start();
        let leading = &line[..line.len() - trimmed.len()];
        if trimmed.starts_with("[scoop_details.") {
            out.push_str(leading);
            out.push_str("[legacy");
            out.push_str(&trimmed[1..]);
        } else if trimmed.starts_with("[scoop.") {
            out.push_str(leading);
            out.push_str("[legacy_");
            out.push_str(&trimmed[1..]);
        } else {
            out.push_str(line);
        }
    }
    out
}

fn parse_versioned_config(
    contents: &str,
    allow_migration: bool,
) -> Result<(InjectorConfig, Option<String>), String> {
    let body = contents.strip_prefix('\u{feff}').unwrap_or(contents);
    let legacy_body = preprocess_legacy_config(body);
    let version: ConfigVersion = toml::from_str(&legacy_body).map_err(|error| error.to_string())?;
    match version.version.as_ref().map(|value| *value.get_ref()) {
        None | Some(0) | Some(1) => {
            if !allow_migration {
                return Err(
                    "legacy injector config requires an injector restart to migrate".into(),
                );
            }
            let legacy: LegacyInjectorConfig =
                toml::from_str(&legacy_body).map_err(|error| error.to_string())?;
            let config = InjectorConfig {
                version: CURRENT_CONFIG_VERSION,
                main: legacy.main,
                filter: FilterConfig {
                    enabled: legacy.filter.enabled,
                    global_scope: legacy.filter.global_scope,
                },
                intercept: legacy.intercept,
                target_packages: Vec::new(),
            };
            let rendered = render_config(&config).map_err(|error| error.to_string())?;
            Ok((config, Some(rendered)))
        }
        Some(version) if version < 0 => {
            Err(format!("config version must not be negative: {version}"))
        }
        Some(version) if version == i64::from(CURRENT_CONFIG_VERSION) => {
            let parsed: InjectorConfig = toml::from_str(body).map_err(|error| error.to_string())?;
            Ok((parsed, None))
        }
        Some(version) => Err(format!(
            "config version {version} is newer than supported version {CURRENT_CONFIG_VERSION}"
        )),
    }
}

fn start_watcher(path: PathBuf) {
    let reload_path = path.clone();
    if let Err(error) =
        file_watch::spawn_path_watcher("injector-config-watch", path, move |trigger| {
            reload_runtime_config(&reload_path, trigger);
        })
    {
        log::error!("failed to start config watcher thread: {}", error);
    }
}

fn reload_runtime_config(path: &Path, trigger: WatchTrigger) {
    let Some(config) = load_or_seed(path, LoadContext::Reload(trigger)) else {
        return;
    };
    if let Some(lock) = CONFIG.get() {
        match lock.write() {
            Ok(mut guard) => {
                let level = config.main.log_level_filter();
                *guard = Arc::new(config);
                crate::logging::apply_level(level);
                log::info!(
                    "reloaded config from {} via {}",
                    path.display(),
                    trigger.label()
                );
            }
            Err(error) => {
                log::error!(
                    "failed to apply config reload from {}: {}",
                    path.display(),
                    error
                );
            }
        }
    }
}

fn load_with_read_race_retry<F, S>(
    path: &Path,
    context: LoadContext,
    mut loader: F,
    sleeper: S,
) -> Result<RetryOutcome<InjectorConfig>, LoadError>
where
    F: FnMut(&Path) -> Result<InjectorConfig, LoadError>,
    S: FnMut(Duration),
{
    retry_read_race(
        || loader(path),
        |error| match error {
            LoadError::Missing(_) | LoadError::Io(_) => ReadRaceErrorKind::Retryable,
            LoadError::Parse(_) => ReadRaceErrorKind::Fatal,
        },
        REPLACE_SAVE_RETRY_LIMIT,
        REPLACE_SAVE_RETRY_INTERVAL,
        sleeper,
        |retries, error, interval| {
            log::warn!(
                "{} config load from {} hit read-side race on retry {}/{}: {}; waiting {} ms",
                context.label(),
                path.display(),
                retries,
                REPLACE_SAVE_RETRY_LIMIT,
                error,
                interval.as_millis()
            );
        },
    )
}

pub fn parse_level_filter(value: &str) -> Option<LevelFilter> {
    match value.trim().to_ascii_lowercase().as_str() {
        "off" => Some(LevelFilter::Off),
        "error" => Some(LevelFilter::Error),
        "warn" | "warning" => Some(LevelFilter::Warn),
        "info" => Some(LevelFilter::Info),
        "debug" => Some(LevelFilter::Debug),
        "trace" => Some(LevelFilter::Trace),
        _ => None,
    }
}

impl MainConfig {
    pub fn log_level_filter(&self) -> LevelFilter {
        parse_level_filter(&self.log_level).unwrap_or(LevelFilter::Debug)
    }
}

#[cfg(test)]
mod tests;
