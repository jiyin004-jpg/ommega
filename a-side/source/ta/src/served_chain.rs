//! 把发出去过的证明链里的 CA 部分（叶子之后那张到最后一张）攒一份到
//! `/data/misc/keystore/ommega/data/served_chain.pem`。
//!
//! 本地软件 keybox 出的链和远端 B 铸回来的链都从这里过，两边用的 CA 不一样，所以
//! 这里是「见过就留着」的并集（按 DER 去重、有上限），zygisk 那个资源数组 hook
//! 读的就是它，数组里跟的也就是我们发过的这些签发者。叶子不记：它每把钥匙各一张，
//! 还会随进程启动时机错位。

use base64::{engine::general_purpose::STANDARD, Engine};
use kmr_wire::keymint::Certificate;
use std::sync::Mutex;

const SERVED_CHAIN_PATH: &str = "/data/misc/keystore/ommega/data/served_chain.pem";
const MAX_SERVED_CERTS: usize = 12;
const CERT_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const CERT_END: &str = "-----END CERTIFICATE-----";

/// 见过的 CA（DER，老的在前）；第一次用到时从盘上那份恢复。
static SEEN_CAS: Mutex<Option<Vec<Vec<u8>>>> = Mutex::new(None);

/// 记下刚发出去那条链的 CA。写不进去只当没有，不影响出证。
pub(crate) fn record(chain: &[Certificate]) {
    if cfg!(test) {
        return;
    }
    let Ok(mut seen) = SEEN_CAS.lock() else {
        return;
    };
    let cas = seen.get_or_insert_with(load_existing);
    let mut changed = false;
    // 第 1 张是这把钥匙自己的叶子证书，不是签发者，跳过。
    for cert in chain.iter().skip(1) {
        let der = &cert.encoded_certificate;
        if der.is_empty() || cas.iter().any(|known| known == der) {
            continue;
        }
        cas.push(der.clone());
        changed = true;
    }
    while cas.len() > MAX_SERVED_CERTS {
        cas.remove(0);
        changed = true;
    }
    if !changed {
        return;
    }
    let text = render(cas);
    if let Err(error) = write_atomically(&text) {
        log::warn!("failed to record the served attestation chain: {error}");
    }
}

fn render(cas: &[Vec<u8>]) -> String {
    let mut text = String::new();
    for der in cas {
        text.push_str(CERT_BEGIN);
        text.push(' ');
        text.push_str(&STANDARD.encode(der));
        text.push(' ');
        text.push_str(CERT_END);
        text.push('\n');
    }
    text
}

fn load_existing() -> Vec<Vec<u8>> {
    let Ok(contents) = std::fs::read_to_string(SERVED_CHAIN_PATH) else {
        return Vec::new();
    };
    let mut cas = Vec::new();
    for line in contents.lines() {
        let Some(body) = line
            .strip_prefix(CERT_BEGIN)
            .and_then(|rest| rest.strip_suffix(CERT_END))
        else {
            continue;
        };
        let body: String = body.split_whitespace().collect();
        if let Ok(der) = STANDARD.decode(body) {
            cas.push(der);
        }
    }
    cas.truncate(MAX_SERVED_CERTS);
    cas
}

fn write_atomically(text: &str) -> std::io::Result<()> {
    let tmp = format!("{SERVED_CHAIN_PATH}.tmp");
    std::fs::write(&tmp, text.as_bytes())?;
    std::fs::rename(&tmp, SERVED_CHAIN_PATH)
}
