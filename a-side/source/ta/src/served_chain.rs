//! 把这一次真正发给客户端的证明链（叶子在前，DER）落一份到
//! `/data/misc/keystore/ommega/data/served_chain.pem`。
//!
//! 本地软件 keybox 出的链和远端 B 铸回来的链都从这里过，所以文件里永远是
//! 当前这套链；zygisk 那个资源数组 hook 读的就是它，数组里跟的也就是当前链。

use base64::{engine::general_purpose::STANDARD, Engine};
use kmr_wire::keymint::Certificate;
use std::sync::Mutex;

const SERVED_CHAIN_PATH: &str = "/data/misc/keystore/ommega/data/served_chain.pem";
const MAX_SERVED_CERTS: usize = 16;
const CERT_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const CERT_END: &str = "-----END CERTIFICATE-----";

/// 上一次写下去的内容；一样就不再碰盘（每次建钥都会走到这里）。
static LAST_WRITTEN: Mutex<Option<String>> = Mutex::new(None);

/// 记下刚发出去的那条链。写不进去只当没有，不影响出证。
pub(crate) fn record(chain: &[Certificate]) {
    if cfg!(test) {
        return;
    }
    let mut text = String::new();
    for cert in chain.iter().take(MAX_SERVED_CERTS) {
        if cert.encoded_certificate.is_empty() {
            continue;
        }
        text.push_str(CERT_BEGIN);
        text.push(' ');
        text.push_str(&STANDARD.encode(&cert.encoded_certificate));
        text.push(' ');
        text.push_str(CERT_END);
        text.push('\n');
    }
    if text.is_empty() {
        return;
    }
    if let Ok(mut last) = LAST_WRITTEN.lock() {
        if last.as_deref() == Some(text.as_str()) {
            return;
        }
        *last = Some(text.clone());
    }
    if let Err(error) = write_atomically(&text) {
        log::warn!("failed to record the served attestation chain: {error}");
    }
}

fn write_atomically(text: &str) -> std::io::Result<()> {
    let tmp = format!("{SERVED_CHAIN_PATH}.tmp");
    std::fs::write(&tmp, text.as_bytes())?;
    std::fs::rename(&tmp, SERVED_CHAIN_PATH)
}
