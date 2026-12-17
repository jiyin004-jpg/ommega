use super::*;
use std::ops::Deref;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempConfigPath(PathBuf);

impl Deref for TempConfigPath {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for TempConfigPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        if let (Some(parent), Some(file_name)) = (self.0.parent(), self.0.file_name()) {
            let temp = parent.join(format!(
                ".{}.tmp-{}",
                file_name.to_string_lossy(),
                std::process::id()
            ));
            let _ = fs::remove_file(temp);
        }
    }
}

fn temp_config_path(name: &str) -> TempConfigPath {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time should move forward")
        .as_nanos();
    TempConfigPath(std::env::temp_dir().join(format!("ommega-injector-{name}-{unique}.toml")))
}

#[test]
fn scoped_test_config_is_nested_and_thread_local() {
    assert!(TEST_CONFIG.with(|slot| slot.borrow().is_none()));
    let mut disabled = InjectorConfig::default();
    disabled.main.enabled = false;
    let outer = test_config_guard(disabled);
    assert!(!get().main.enabled);
    {
        let _inner = test_config_guard(InjectorConfig::default());
        assert!(get().main.enabled);
        assert!(
            std::thread::spawn(|| TEST_CONFIG.with(|slot| slot.borrow().is_none()))
                .join()
                .unwrap()
        );
    }
    assert!(!get().main.enabled);
    drop(outer);
    assert!(TEST_CONFIG.with(|slot| slot.borrow().is_none()));
}

#[test]
fn config_defaults_and_log_levels_match_contract() {
    let config = InjectorConfig::default();
    assert_eq!(config.version, CURRENT_CONFIG_VERSION);
    assert!(config.main.enabled);
    assert_eq!(config.main.log_level_filter(), LevelFilter::Debug);
    assert!(config.filter.enabled);
    assert!(config.filter.global_scope);
    assert!(config.target_packages.is_empty());
    assert!(config.intercept.get_security_level);
    assert!(config.intercept.get_key_entry);
    assert!(config.intercept.update_subcomponent);
    assert!(config.intercept.list_entries);
    assert!(config.intercept.delete_key);
    assert!(config.intercept.grant);
    assert!(config.intercept.ungrant);
    assert!(config.intercept.get_number_of_entries);
    assert!(config.intercept.list_entries_batched);
    assert!(config.intercept.get_supplementary_attestation_info);

    assert_eq!(parse_level_filter("warn"), Some(LevelFilter::Warn));
    assert_eq!(parse_level_filter("WARNING"), Some(LevelFilter::Warn));
    assert_eq!(parse_level_filter("trace"), Some(LevelFilter::Trace));
    assert_eq!(parse_level_filter("unknown"), None);
}

#[test]
fn parses_current_config_schema() {
    let parsed = parse_config(
        r#"
version = 2

[main]
enabled = false
log_level = "trace"

[filter]
enabled = true
global_scope = false

[intercept]
get_security_level = false
get_key_entry = true
update_subcomponent = false
list_entries = false
delete_key = false
grant = false
ungrant = false
get_number_of_entries = false
list_entries_batched = false
get_supplementary_attestation_info = true
"#,
    )
    .expect("config should parse");

    assert_eq!(parsed.main.log_level_filter(), LevelFilter::Trace);
    assert!(!parsed.main.enabled);
    assert!(parsed.filter.enabled);
    assert!(!parsed.filter.global_scope);
    assert!(!parsed.intercept.get_security_level);
    assert!(parsed.intercept.get_key_entry);
    assert!(!parsed.intercept.update_subcomponent);
    assert!(!parsed.intercept.list_entries);
    assert!(!parsed.intercept.delete_key);
    assert!(!parsed.intercept.grant);
    assert!(!parsed.intercept.ungrant);
    assert!(!parsed.intercept.get_number_of_entries);
    assert!(!parsed.intercept.list_entries_batched);
    assert!(parsed.intercept.get_supplementary_attestation_info);
}

#[test]
fn current_schema_rejects_removed_config_fields() {
    for contents in [
        "version = 2\n[filter]\ndeny_packages = [\"com.blocked\"]\n",
        "version = 2\n[filter]\nallow_packages = [\"com.legacy.app\"]\n",
        "version = 2\n[filter]\nalways = []\n",
        "version = 2\n[filter.sid_fallback]\nengineermode = []\n",
        "version = 2\nscoop = [\"com.example.app\"]\n",
    ] {
        let error = parse_config(contents).expect_err("removed field should be rejected");
        assert!(error.contains("unknown field"), "{error}");
    }
}

#[test]
fn rendered_config_round_trips() {
    let mut config = InjectorConfig::default();
    config.main.log_level = "trace".to_string();
    config.filter.global_scope = false;
    config.intercept.get_security_level = false;

    let rendered = render_config(&config).expect("config should render");
    assert!(rendered.contains("version = 2"));
    assert!(!rendered.contains("scoop"));
    assert!(!rendered.contains("deny_packages"));
    assert!(!rendered.contains("sid_fallback"));
    let reparsed = parse_config(&rendered).expect("rendered config should parse");
    assert_eq!(reparsed.main.log_level, "trace");
    assert!(!reparsed.filter.global_scope);
    assert!(!reparsed.intercept.get_security_level);
}

#[test]
fn missing_config_is_seeded_but_invalid_startup_config_is_untouched() {
    let path = temp_config_path("missing");

    let loaded = load_or_seed(&path, LoadContext::Startup).unwrap();
    assert!(path.exists(), "missing config should be written to disk");
    assert_eq!(loaded.version, CURRENT_CONFIG_VERSION);

    let on_disk = fs::read_to_string(&*path).expect("written config should be readable");
    let reparsed = parse_config(&on_disk).expect("written config should parse");
    assert_eq!(reparsed.version, loaded.version);

    let path = temp_config_path("invalid");
    let invalid = "[main\nbroken";
    fs::write(&*path, invalid).expect("invalid config should be written");

    let loaded = load_or_seed(&path, LoadContext::Startup).unwrap();
    assert!(
        !loaded.main.enabled,
        "invalid startup config must disable injection"
    );
    assert_eq!(fs::read_to_string(&*path).unwrap(), invalid);
    assert!(!PathBuf::from(format!("{}.bak", path.display())).exists());
}

#[test]
fn v1_config_migrates_to_current_and_drops_removed_fields() {
    let path = temp_config_path("v1-migration");
    let v1 = "\u{feff}version = 1\r\n\
              scoop = [\"com.example.app\"]\r\n\r\n\
              [scoop.com.example.app]\r\nmode = \"strict\"\r\n\r\n\
              [main]\r\nenabled = false\r\nlog_level = \"trace\"\r\n\r\n\
              [filter]\r\nenabled = true\r\nglobal_scope = false\r\n\
              deny_packages = [\"com.blocked\"]\r\n\
              block_android_package = false\r\nallow_unknown_package = true\r\n\
              always = []\r\n\r\n\
              [filter.sid_fallback]\r\nengineermode = [\"com.oplus.engineermode\"]\r\n\r\n\
              [intercept]\r\nget_security_level = false\r\n";
    fs::write(&*path, v1).unwrap();
    fs::set_permissions(&*path, fs::Permissions::from_mode(0o640)).unwrap();

    let loaded = load_from_path(&path, true).expect("v1 config should migrate");
    assert_eq!(loaded.version, CURRENT_CONFIG_VERSION);
    assert!(!loaded.main.enabled);
    assert_eq!(loaded.main.log_level, "trace");
    assert!(loaded.filter.enabled);
    assert!(!loaded.filter.global_scope);
    assert!(!loaded.intercept.get_security_level);

    let migrated = fs::read_to_string(&*path).unwrap();
    for removed in [
        "scoop",
        "deny_packages",
        "block_android_package",
        "allow_unknown_package",
        "sid_fallback",
        "always =",
    ] {
        assert!(!migrated.contains(removed), "{removed} should be gone");
    }
    let reparsed = parse_config(&migrated).expect("migrated config should parse");
    assert_eq!(reparsed.version, CURRENT_CONFIG_VERSION);
    assert_eq!(fs::metadata(&*path).unwrap().mode() & 0o777, 0o640);
}

#[test]
fn v0_config_migrates_to_current() {
    let (config, migrated) =
        parse_versioned_config("scoop = [\"com.example.app\"]\n", true).expect("v0 should migrate");
    assert_eq!(config.version, CURRENT_CONFIG_VERSION);
    assert!(config.main.enabled);
    assert!(config.filter.enabled);
    assert!(config.filter.global_scope);
    let rendered = migrated.expect("v0 should be rewritten");
    assert!(rendered.contains("version = 2"));
    assert!(!rendered.contains("scoop"));
}

#[test]
fn reload_rejects_legacy_without_rewriting() {
    let path = temp_config_path("reload-v1");
    let v1 = "version = 1\n[filter]\ndeny_packages = [\"com.blocked\"]\n";
    fs::write(&*path, v1).unwrap();

    assert!(load_or_seed(&path, LoadContext::Reload(WatchTrigger::CloseWrite)).is_none());
    assert_eq!(fs::read_to_string(&*path).unwrap(), v1);
}

#[test]
fn unsupported_versions_are_rejected_without_rewriting() {
    for contents in ["version = -1\n", "version = 99\n", "version = \"2\"\n"] {
        assert!(parse_config(contents).is_err());
    }

    let path = temp_config_path("future-version");
    let future = "version = 99\n";
    fs::write(&*path, future).unwrap();
    let loaded = load_or_seed(&path, LoadContext::Startup).unwrap();
    assert!(!loaded.main.enabled);
    assert_eq!(fs::read_to_string(&*path).unwrap(), future);
}

#[test]
fn template_matches_current_schema() {
    let template = include_str!("../../../template/injector.toml");
    let parsed = parse_config(template).expect("template injector config should parse");
    assert_eq!(parsed.version, CURRENT_CONFIG_VERSION);
    assert!(parsed.filter.enabled);
    assert!(parsed.filter.global_scope);
    for removed in [
        "deny_packages",
        "allow_unknown_package",
        "block_android_package",
        "sid_fallback",
        "always =",
        "scoop =",
    ] {
        assert!(
            !template.contains(removed),
            "{removed} should not be in template"
        );
    }
}

#[test]
fn replace_save_retry_only_retries_read_failures() {
    let path = temp_config_path("replace-save-retry");
    let mut attempts = 0usize;
    let mut sleeps = Vec::new();

    let loaded = load_with_read_race_retry(
        &path,
        LoadContext::Reload(WatchTrigger::ReplaceSave),
        |_path| {
            attempts += 1;
            match attempts {
                1 => Err(LoadError::Io(io::Error::from(io::ErrorKind::NotFound))),
                2 => Err(LoadError::Io(io::Error::from(
                    io::ErrorKind::PermissionDenied,
                ))),
                _ => Ok(InjectorConfig::default()),
            }
        },
        |duration| sleeps.push(duration),
    )
    .expect("replace-save retry should eventually succeed");

    assert_eq!(loaded.retries, 2);
    assert_eq!(attempts, 3);
    assert_eq!(sleeps.len(), 2);
    assert!(sleeps
        .iter()
        .all(|duration| *duration == REPLACE_SAVE_RETRY_INTERVAL));

    let path = temp_config_path("replace-save-parse");
    let mut sleeps = Vec::new();

    let error = load_with_read_race_retry(
        &path,
        LoadContext::Reload(WatchTrigger::ReplaceSave),
        |_path| Err(LoadError::Parse("broken".to_string())),
        |duration| sleeps.push(duration),
    )
    .expect_err("parse failures should bypass replace-save retries");

    assert!(matches!(error, LoadError::Parse(_)));
    assert!(sleeps.is_empty());
}

#[test]
fn flat_config_bool_reads_the_webroot_spellings() {
    let path = temp_config_path("flat-bool");
    fs::write(
        &*path,
        "# comment\nurl: http://example\ndebug_logging: on\nglobal_scope: false\n",
    )
    .expect("flat config should be writable");

    assert_eq!(
        clienta_config_bool(&path, &["debug_logging", "debug", "verbose"]),
        Some(true),
        "`on` 是开"
    );
    assert_eq!(
        clienta_config_bool(&path, &["global_scope"]),
        Some(false),
        "写了 false 就是明确的关"
    );
    assert_eq!(
        clienta_config_bool(&path, &["soter_inject"]),
        None,
        "缺键返回 None，调用处才合并得上默认值"
    );

    fs::write(&*path, "Global_Scope:  1\n").expect("flat config should be writable");
    assert_eq!(
        clienta_config_bool(&path, &["global_scope"]),
        Some(true),
        "键大小写和 1 都要认"
    );

    assert_eq!(
        clienta_config_bool(
            Path::new("/definitely/not/there/config"),
            &["debug_logging"]
        ),
        None,
        "文件读不到就是 None，由调用处决定要不要当关"
    );
}

#[test]
fn target_file_tells_unset_from_empty() {
    let path = temp_config_path("target-empty");
    fs::write(&*path, "").expect("target file should be writable");
    assert_eq!(
        read_target_file(&path),
        Some(Vec::new()),
        "面板一个都没勾：空文件是明确的空名单"
    );

    fs::write(
        &*path,
        "com.foo\ncom.bar!\ncom.baz?\n# comment\n[scope]\ncom.foo\n\n",
    )
    .expect("target file should be writable");
    assert_eq!(
        read_target_file(&path),
        Some(vec![
            "com.foo".to_string(),
            "com.bar".to_string(),
            "com.baz".to_string()
        ]),
        "脱掉 !/? 后缀、去重、跳过注释和段名"
    );

    assert_eq!(
        read_target_file(Path::new("/definitely/not/there/target.txt")),
        None,
        "文件不存在返回 None，调用处按空名单处理"
    );
}
