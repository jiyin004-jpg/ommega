//! Shared SOTER key store for direct access and maintenance RPC.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

pub const PATH: &str = "/data/misc/keystore/ommega/soter_asks.json";
pub const ASK_SECTION: &str = "asks";
pub const AUTH_SECTION: &str = "authkeys";
pub const GONE_SECTION: &str = "gone";
const ATTK_FIELD: &str = "attk";
const MAX_AUTH_KEYS: usize = 1024;
const AUTH_KEYS_KEEP: usize = MAX_AUTH_KEYS * 3 / 4;

#[derive(Deserialize, Serialize)]
pub enum Change {
    PutAsk {
        uid: i32,
        pem: String,
        replace: bool,
    },
    PutAuth {
        uid: i32,
        alias: String,
        pem: String,
        replace: bool,
    },
    RemoveUid {
        uid: i32,
    },
    RemoveAuth {
        uid: i32,
        alias: String,
    },
}

pub fn auth_id(uid: i32, alias: &str) -> String {
    format!("{uid}|{alias}")
}

pub fn ask_gone_key(uid: i32) -> String {
    format!("ask:{uid}")
}

/// Preserve the distinction between a missing store and a failed read.
pub fn load(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn parse(text: Option<&str>, attk: &str) -> io::Result<Map<String, Value>> {
    let Some(text) = text else {
        return Ok(Map::new());
    };
    let mut map = serde_json::from_str::<Map<String, Value>>(text)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    // The oldest files stored ASK PEMs directly under their numeric UIDs.
    if !map.is_empty() && map.keys().all(|key| key.parse::<i32>().is_ok()) {
        return Ok(Map::from_iter([(
            ASK_SECTION.to_string(),
            Value::Object(map),
        )]));
    }
    if map.get(ATTK_FIELD).and_then(Value::as_str) != Some(attk) {
        return Ok(Map::new());
    }
    map.retain(|key, _| {
        matches!(
            key.as_str(),
            ASK_SECTION | AUTH_SECTION | GONE_SECTION | ATTK_FIELD
        )
    });
    Ok(map)
}

pub fn read_entry(path: &Path, attk: &str, section: &str, key: &str) -> io::Result<Option<String>> {
    let text = load(path)?;
    let store = parse(text.as_deref(), attk)?;
    let value = store
        .get(section)
        .and_then(Value::as_object)
        .and_then(|entries| entries.get(key))
        .and_then(Value::as_str);
    Ok(value.map(str::to_string))
}

fn section<'a>(map: &'a mut Map<String, Value>, name: &str) -> &'a mut Map<String, Value> {
    let entry = map.entry(name).or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    entry
        .as_object_mut()
        .expect("store section must be an object")
}

/// Serialize the entire read-modify-write across direct and RPC writers. Lock
/// the containing directory, whose inode stays stable across store replacements.
/// Returns false when a create-only operation finds an existing slot.
pub fn update(path: &Path, attk: &str, change: &Change) -> io::Result<bool> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let directory = File::open(parent)?;
    directory.lock()?;

    let text = load(path)?;
    let mut store = parse(text.as_deref(), attk)?;
    match change {
        Change::PutAsk { uid, pem, replace } => {
            let asks = section(&mut store, ASK_SECTION);
            let key = uid.to_string();
            if !*replace && asks.get(&key).and_then(Value::as_str).is_some() {
                return Ok(false);
            }
            asks.insert(key, Value::String(pem.clone()));
            section(&mut store, GONE_SECTION).remove(&ask_gone_key(*uid));
        }
        Change::PutAuth {
            uid,
            alias,
            pem,
            replace,
        } => {
            let auth = section(&mut store, AUTH_SECTION);
            let key = auth_id(*uid, alias);
            if !*replace && auth.get(&key).and_then(Value::as_str).is_some() {
                return Ok(false);
            }
            auth.insert(key.clone(), Value::String(pem.clone()));
            if auth.len() > MAX_AUTH_KEYS {
                let victims: Vec<_> = auth
                    .keys()
                    .filter(|existing| existing.as_str() != key.as_str())
                    .take(auth.len() - AUTH_KEYS_KEEP)
                    .cloned()
                    .collect();
                for victim in victims {
                    auth.remove(&victim);
                }
            }
            section(&mut store, GONE_SECTION).remove(&format!("auth:{key}"));
        }
        Change::RemoveUid { uid } => {
            section(&mut store, ASK_SECTION).remove(&uid.to_string());
            let prefix = format!("{uid}|");
            section(&mut store, AUTH_SECTION).retain(|key, _| !key.starts_with(&prefix));
            section(&mut store, GONE_SECTION).insert(ask_gone_key(*uid), Value::String("1".into()));
        }
        Change::RemoveAuth { uid, alias } => {
            let key = auth_id(*uid, alias);
            section(&mut store, AUTH_SECTION).remove(&key);
            section(&mut store, GONE_SECTION)
                .insert(format!("auth:{key}"), Value::String("1".into()));
        }
    }
    store.insert(ATTK_FIELD.to_string(), Value::String(attk.to_string()));
    replace_store(path, &serde_json::to_vec_pretty(&store)?)?;
    directory.sync_all()?;
    Ok(true)
}

fn replace_store(path: &Path, contents: &[u8]) -> io::Result<()> {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let temp = path.with_extension(format!(
        "json.{}.{}.tmp",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| {
        file.write_all(contents)?;
        file.set_permissions(fs::Permissions::from_mode(0o640))?;
        file.sync_all()?;
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}
