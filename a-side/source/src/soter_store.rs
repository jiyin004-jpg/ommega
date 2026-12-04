//! SOTER state files served by maintenance RPC.

use kmr_common::soter_store as store;
use openssl::pkey::{Id, PKey, Private};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Mutex;

/// 数据根：料库和那几份小件都在这个目录里。
pub const DATA_ROOT: &str = "/data/misc/keystore/ommega";
pub const ATTK_STATE_NAME: &str = "soter_attk.pem";

/// Imports can include metadata lines such as `cpu_id`. OpenSSL accepts both
/// PKCS#8 and PKCS#1 PEM after those lines are removed.
pub fn parse_rsa_private_key(pem: &str) -> Option<PKey<Private>> {
    let mut block = String::with_capacity(pem.len());
    let mut inside = false;
    for line in pem.lines() {
        if line.contains("-----BEGIN") {
            inside = true;
        }
        if inside {
            block.push_str(line);
            block.push('\n');
        }
        if line.contains("-----END") {
            inside = false;
        }
    }
    let key = PKey::private_key_from_pem(block.trim().as_bytes()).ok()?;
    (key.id() == Id::RSA).then_some(key)
}

pub(crate) fn effective_attk() -> io::Result<String> {
    effective_attk_at(Path::new(DATA_ROOT), kmr_common::consts::KEYSTORE_UID)
}

fn effective_attk_at(root: &Path, owner: u32) -> io::Result<String> {
    let import = root.join(ATTK_STATE_NAME);
    match fs::read_to_string(&import) {
        Ok(pem) if parse_rsa_private_key(&pem).is_some() => return Ok(pem),
        Ok(_) => log::warn!(
            "ignoring unusable imported SOTER ATTK at {}",
            import.display()
        ),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            log::warn!("ignoring unreadable PEM in imported SOTER ATTK: {error}");
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }

    // The keystore-owned data directory survives upgrades. Its inode also
    // serializes initial generation if two maintenance servers briefly overlap.
    let parent = root.join("data");
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&parent)?;
    let metadata = directory.metadata()?;
    if metadata.uid() != owner || metadata.mode() & 0o007 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe SOTER ATTK directory permissions",
        ));
    }
    directory.lock()?;

    let path = parent.join("soter_local_attk.pem");
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(mut file) => {
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.uid() != owner || metadata.mode() & 0o7777 != 0o600 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "unsafe SOTER ATTK file permissions",
                ));
            }
            let mut pem = String::new();
            file.read_to_string(&mut pem)?;
            return parse_rsa_private_key(&pem).map(|_| pem).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "saved SOTER ATTK is invalid")
            });
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }

    let pem = openssl::rsa::Rsa::generate(2048)
        .and_then(PKey::from_rsa)
        .and_then(|key| key.private_key_to_pem_pkcs8())
        .map_err(io::Error::other)?;
    kmr_common::runtime::fs::atomic_replace_preserving_metadata(
        &path,
        &pem,
        0o600,
        owner,
        metadata.gid(),
    )?;
    String::from_utf8(pem).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// 按名取数据根里的文件路径。只认单层文件名（字母数字和 `. _ -`），`/`、`..` 一律拒。
pub fn named_path(name: &str) -> Option<std::path::PathBuf> {
    if name.is_empty() || name.len() > 64 || name == "." || name == ".." {
        return None;
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return None;
    }
    Some(std::path::Path::new(DATA_ROOT).join(name))
}

/// 读数据根里的一份文件。不存在、读不动都是 `None`。
pub fn read_named(name: &str) -> Option<String> {
    let path = named_path(name)?;
    std::fs::read_to_string(path).ok()
}

/// 写数据根里的一份文件：临时文件 + rename，落盘统一 0666。
pub fn write_named(name: &str, text: &str) -> bool {
    match named_path(name) {
        Some(path) => write_at(&path.to_string_lossy(), text),
        None => false,
    }
}

pub fn read() -> io::Result<Option<String>> {
    store::load(Path::new(store::PATH))
}

pub fn update(attk: &str, text: &str) -> io::Result<bool> {
    if attk.len() != 64 || !attk.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid ATTK fingerprint",
        ));
    }
    let change = serde_json::from_str(text)?;
    store::update(Path::new(store::PATH), attk, &change)
}

pub fn read_entry(attk: &str, section: &str, key: &str) -> io::Result<Option<String>> {
    store::read_entry(Path::new(store::PATH), attk, section, key)
}

/// 某个 uid 的下一个 counter。
///
/// app 域（进不去数据根）自己开不了这个文件，但 counter 必须单调递增 —— 两边都写同一份
/// 文本、都得拿同一把 flock，所以加减在这里做，注入器那边只负责把结果报给 App。
///
/// 返回 `None` = 文件开不了/锁不上，调用方应当只留内存，**不要**回写。
pub fn bump_counter(uid: i32, memory_floor: u64) -> Option<u64> {
    use kmr_common::soter_counter::{counter_for, next_counter, set_counter};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::PermissionsExt;

    let path = named_path("soter_counter")?;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .ok()?;
    let _guard = WRITE_LOCK.lock().ok()?;
    let _lock = file.lock(); // 锁跟着 fd，文件关闭（drop）时自动释放
    let mut text = String::new();
    let _ = file.read_to_string(&mut text);
    let next = next_counter(counter_for(&text, uid), memory_floor);
    let updated = set_counter(&text, uid, next);
    let _ = file.seek(SeekFrom::Start(0));
    // 先写后截：反过来一旦 write_all 失败（ENOSPC/EDQUOT）文件就空了，所有 uid 的
    // 计数一起丢，下轮全部从 1 开始。
    if file.write_all(updated.as_bytes()).is_ok() {
        let _ = file.set_len(updated.len() as u64);
    }
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666));
    Some(next)
}

static WRITE_LOCK: Mutex<()> = Mutex::new(());

fn write_at(path: &str, text: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;

    if let Some(dir) = std::path::Path::new(path).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    // 这个文件由几个域一起写，落盘完统一 0666。临时名带 pid + 序号：几个域并发写同一个
    // 文件时，固定的 `.tmp` 会被下一个写者踩掉。
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = format!(
        "{path}.rpc.{}.{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let mut fail = None;
    match std::fs::write(&tmp, text.as_bytes()) {
        Ok(()) => {
            if let Err(error) =
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o666))
            {
                fail = Some(format!("chmod {tmp}: {error}"));
            }
            if fail.is_none() {
                if let Err(error) = std::fs::rename(&tmp, path) {
                    fail = Some(format!("rename {tmp} -> {path}: {error}"));
                }
            }
        }
        Err(error) => fail = Some(format!("write {tmp}: {error}")),
    }
    if fail.is_none() {
        return true;
    }
    // 目录不可写（只有文件本身可写）时改回就地把内容盖掉：掉电可能留半个 json，
    // 但总比「一个字都落不下去」强。
    let _ = std::fs::remove_file(&tmp);
    match std::fs::write(path, text.as_bytes()) {
        Ok(()) => {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666));
            true
        }
        Err(error) => {
            log::warn!(
                "failed to write the soter ask store at {path}: {}; in-place: {error}",
                fail.unwrap_or_default()
            );
            false
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use kmr_common::soter_store::Change;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Barrier;

    #[test]
    fn concurrent_initialization_preserves_the_attk_and_ask_store() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        fs::create_dir(&data).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o770)).unwrap();
        let owner = data.metadata().unwrap().uid();
        let barrier = Barrier::new(2);
        let pem = std::thread::scope(|scope| {
            let load = || {
                barrier.wait();
                effective_attk_at(root.path(), owner).unwrap()
            };
            let first = scope.spawn(load);
            let second = scope.spawn(load);
            let pem = first.join().unwrap();
            assert!(pem == second.join().unwrap());
            pem
        });
        let fingerprint = |pem: &str| {
            let public = parse_rsa_private_key(pem)
                .unwrap()
                .public_key_to_pem()
                .unwrap();
            hex::encode(openssl::sha::sha256(&public))
        };
        let store_path = root.path().join("asks.json");
        let change = Change::PutAsk {
            uid: 101,
            pem: "saved ASK fixture".into(),
            replace: false,
        };
        assert!(store::update(&store_path, &fingerprint(&pem), &change).unwrap());
        let reloaded = effective_attk_at(root.path(), owner).unwrap();
        assert!(reloaded == pem);
        let ask = store::read_entry(
            &store_path,
            &fingerprint(&reloaded),
            store::ASK_SECTION,
            "101",
        );
        assert_eq!(ask.unwrap().as_deref(), Some("saved ASK fixture"));
        let path = data.join("soter_local_attk.pem");
        assert_eq!(path.metadata().unwrap().mode() & 0o7777, 0o600);
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            effective_attk_at(root.path(), owner).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn imported_attk_takes_priority_and_invalid_saved_attk_is_preserved() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        fs::create_dir(&data).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o770)).unwrap();
        let owner = data.metadata().unwrap().uid();
        let path = data.join("soter_local_attk.pem");
        fs::write(&path, "invalid saved PEM").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let imported = root.path().join(ATTK_STATE_NAME);
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let pem = String::from_utf8(rsa.private_key_to_pem().unwrap()).unwrap();
        let import = format!("cpu_id: fixture\n{pem}");
        fs::write(&imported, &import).unwrap();
        assert!(effective_attk_at(root.path(), owner).unwrap() == import);

        fs::write(imported, [0xff]).unwrap();
        assert_eq!(
            effective_attk_at(root.path(), owner).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(fs::read_to_string(path).unwrap(), "invalid saved PEM");
    }

    #[test]
    fn concurrent_updates_keep_both_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        let barrier = Barrier::new(2);
        std::thread::scope(|scope| {
            for uid in [101, 102] {
                let path = &path;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    for index in 0..8 {
                        let change = Change::PutAuth {
                            uid,
                            alias: format!("key{index}"),
                            pem: format!("key for {uid}"),
                            replace: false,
                        };
                        assert!(store::update(path, "attk", &change).unwrap());
                    }
                });
            }
        });
        for uid in [101, 102] {
            for index in 0..8 {
                let key = store::auth_id(uid, &format!("key{index}"));
                let stored = store::read_entry(&path, "attk", store::AUTH_SECTION, &key).unwrap();
                assert_eq!(stored, Some(format!("key for {uid}")));
            }
        }
    }

    #[test]
    fn invalid_store_fails_the_update_and_preserves_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        std::fs::write(&path, b"{").unwrap();
        let change = Change::PutAuth {
            uid: 1,
            alias: "auth".to_string(),
            pem: "key".to_string(),
            replace: false,
        };

        assert_eq!(
            store::update(&path, "attk", &change).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{");
    }

    #[test]
    fn writes_the_text_and_leaves_the_file_writable_for_every_domain() {
        let dir = std::env::temp_dir().join(format!("ommega-store-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        std::fs::write(&path, b"{\"old\":1}").unwrap();
        // 别的写者留下的 0644 不能一直带下去，否者 uid 不同的那几家就写不动了。
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o644);
        std::fs::set_permissions(&path, permissions).unwrap();

        let path_text = path.to_str().unwrap().to_string();
        assert!(write_at(&path_text, "{\"new\":2}"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"new\":2}");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o666);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_directory_is_created() {
        let dir = std::env::temp_dir().join(format!("ommega-store-new-{}", std::process::id()));
        let path = dir.join("nested").join("store.json");
        assert!(write_at(path.to_str().unwrap(), "{}"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
