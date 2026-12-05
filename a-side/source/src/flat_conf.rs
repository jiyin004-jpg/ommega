//! 平铺配置（一行一项，`键: 值`）的唯一解析实现。
//!
//! `config` 和 `props.conf` 是同一种格式：`#` 开头是注释、`键: 值`、空值表示
//! 不覆盖。以前这份解析散在 daemon 的 `config_value` / `config_flag` 和
//! `patch_policy` 的 `conf_value` 三处，去空白、大小写、空值处理各写各的，
//! 于是"面板写了到底算不算数"在不同路径上会得出不同答案。
//!
//! 这里只做解析，不决定任何业务优先级。

use std::fs;

use crate::consts;

/// 读整个文件；不存在或读不了就当空配置（调用方按"什么都没写"处理）。
pub fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

/// `config` 的全文（每次读，桌面端改完即时生效）。
pub fn config_text() -> String {
    read(consts::CONF_FILE)
}

/// 面板「伪装参数」的全文。
pub fn props_text() -> String {
    read(consts::PROPS_CONF)
}

/// 取一个键的值：跳过空行和 `#` 注释，值去首尾空白，空串算没写。
///
/// 键名不区分大小写：配置文件都是小写，但手改出大写也不该静默失效。
pub fn value(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((left, right)) = line.split_once(':') else {
            continue;
        };
        if !left.trim().eq_ignore_ascii_case(key) {
            continue;
        }
        let value = right.trim();
        if value.is_empty() {
            continue;
        }
        return Some(value.to_string());
    }
    None
}

/// 开关：`1` / `true` / `yes` / `on` 为真，其余（含没写）为假。
pub fn flag(text: &str, key: &str) -> bool {
    value(text, key).is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "# 注释\ndebug_logging: 1\nremote: true\nempty:\nspace :  x y  \n";

    #[test]
    fn reads_trimmed_value_and_skips_comments() {
        assert_eq!(value(SAMPLE, "remote").as_deref(), Some("true"));
        assert_eq!(value(SAMPLE, "space").as_deref(), Some("x y"));
        assert_eq!(value(SAMPLE, "missing"), None);
    }

    #[test]
    fn empty_value_counts_as_unset() {
        assert_eq!(value(SAMPLE, "empty"), None);
    }

    #[test]
    fn key_match_is_case_insensitive() {
        assert_eq!(value(SAMPLE, "REMOTE").as_deref(), Some("true"));
    }

    #[test]
    fn flags_accept_the_usual_spellings() {
        assert!(flag(SAMPLE, "debug_logging"));
        assert!(flag(SAMPLE, "remote"));
        assert!(!flag(SAMPLE, "empty"));
        assert!(!flag(SAMPLE, "missing"));
    }
}
