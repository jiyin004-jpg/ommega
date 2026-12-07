//! 经 keystore2 拿 StrongBox 链。
//!
//! RKP-only 的机型（Android 14 之后主流）SE 里没有 batch 证明密钥，直接打
//! `IKeyMintDevice/strongbox.generateKey` 恒回 -74 (AttestationKeysNotProvisioned)。
//! 系统自己的 StrongBox 链是 keystore2 走 RKP 拿到的 —— 本模块作为 keystore2 的
//! 普通客户端，用同一套 AIDL 让它替我们铸一把、取出证书链、再删掉。
//!
//! 这条路径与「app 用 Android Keystore API」完全等价，只是不经 Java 层。

use anyhow::{anyhow, bail, Context, Result};
use rsbinder::{hub, Strong};

use crate::android::hardware::security::keymint::SecurityLevel::SecurityLevel as KmSecurityLevel;
use crate::android::hardware::security::keymint::Tag::Tag as KmTag;
use crate::android::system::keystore2::{
    Domain::Domain as KsDomain, IKeystoreSecurityLevel::IKeystoreSecurityLevel,
    IKeystoreService::IKeystoreService, KeyDescriptor::KeyDescriptor,
};

use crate::keymaster::tee_ops::{build_attestation_params, KeySpec};

/// keystore2 在 servicemanager 里的名字（默认实例）。
/// 设备上注册的名字带 `/default` 实例：`android.system.keystore2.IKeystoreService/default`。
const KEYSTORE2_SERVICE: &str = "android.system.keystore2.IKeystoreService/default";

/// 用 keystore2 铸一把 StrongBox 键并取回证书链，然后立刻删掉这把键。
///
/// 私钥留在 SE 里、铸完即删；调用方只拿链。
pub fn mint_strongbox(
    alias: &str,
    challenge: &[u8],
    app_id_der: &[u8],
    spec: &KeySpec,
) -> Result<Vec<Vec<u8>>> {
    let service: Strong<dyn IKeystoreService> =
        hub::check_interface(KEYSTORE2_SERVICE).context("bind keystore2")?;
    // 调试开关：OMMEGA_KS2_LEVEL=1 时改走 TEE，用来对照「参数对不对」和「SB 缺 AK」
    // 这两件事（TEE 有 batch key，keystore2 能直接签叶子）。
    let want = match std::env::var("OMMEGA_KS2_LEVEL").as_deref() {
        Ok("1") => KmSecurityLevel::TRUSTED_ENVIRONMENT,
        _ => KmSecurityLevel::STRONGBOX,
    };
    let level: Strong<dyn IKeystoreSecurityLevel> = service
        .r#getSecurityLevel(want)
        .map_err(|e| anyhow!("keystore2 getSecurityLevel(STRONGBOX) 失败: {e}"))?;

    // 参数用跟直连 HAL 完全相同的那一套（用途/摘要/曲线/挑战/appid/认证标签…），
    // 唯一区别是 keystore2 会自己补 CREATION_DATETIME。
    // `build_attestation_params` 产出的已经是 AIDL 的 KeyParameter。
    // 但 CREATION_DATETIME 不能带：keystore2 自己会补，带上会被它拒
    // （security_level.rs: "Specifying Tag::CREATION_DATETIME is not allowed"）。
    let aidl_params: Vec<_> = build_attestation_params(app_id_der, challenge, spec, 400)?
        .into_iter()
        .filter(|p| p.r#tag != KmTag::CREATION_DATETIME)
        .collect();

    let key = KeyDescriptor {
        r#domain: KsDomain::APP,
        // 0 = 「本进程的 uid」，keystore2 会自己归一化。
        r#nspace: 0,
        r#alias: Some(alias.to_string()),
        r#blob: None,
    };

    // StrongBox 的 per-key 叶子要由 SE 用 rkpd 放进去的 RKP 证明密钥签；不给 AK 时
    // keystore2 只会把 RKP 组件证书当链返回（叶子没有 challenge/AAID）。所以先向 rkpd
    // 要一把 AK 的 keyblob 带下去；拿不到就退回原行为。
    let rkpc_irpc = if matches!(want, KmSecurityLevel::STRONGBOX) {
        "android.hardware.security.keymint.IRemotelyProvisionedComponent/strongbox"
    } else {
        "android.hardware.security.keymint.IRemotelyProvisionedComponent/default"
    };
    let ak = match crate::keymaster::rkp_client::rkp_key_blob(rkpc_irpc, 0) {
        Ok(blob) => {
            log::info!(
                "keystore2: 拿到 RKP 证明密钥（{}B），用它签叶子",
                blob.len()
            );
            Some(KeyDescriptor {
                r#domain: KsDomain::APP,
                r#nspace: 0,
                r#alias: None,
                r#blob: Some(blob),
            })
        }
        Err(e) => {
            log::warn!("keystore2: 取 RKP 证明密钥失败（{e:#}），这一笔不带 AK");
            None
        }
    };
    let metadata = level
        .r#generateKey(&key, ak.as_ref(), &aidl_params, 0, &[])
        .map_err(|e| anyhow!("keystore2 generateKey(STRONGBOX) 失败: {e}"))?;

    // 铸完立刻删：这把键只为拿链，私钥不该在 SE 里留着。
    let _ = service.r#deleteKey(&key);

    let chain_der = metadata
        .r#certificateChain
        .ok_or_else(|| anyhow!("keystore2 没有返回证书链"))?;
    let chain = split_der_chain(&chain_der)?;
    if chain.is_empty() {
        bail!("keystore2 返回的证书链解析为空");
    }
    Ok(chain)
}

/// keystore2 的 `certificateChain` 是「多张 DER 首尾相接」的一整块，按 TLV 切开。
fn split_der_chain(mut data: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        if data.len() < 2 {
            bail!("证书链尾部残字节: {}B", data.len());
        }
        let (len_len, len) = if data[1] & 0x80 == 0 {
            (2usize, data[1] as usize)
        } else {
            let n = (data[1] & 0x7f) as usize;
            if n == 0 || n > 4 || data.len() < 2 + n {
                bail!("证书长度字段异常");
            }
            let mut l = 0usize;
            for i in 0..n {
                l = (l << 8) | data[2 + i] as usize;
            }
            (2 + n, l)
        };
        let total = len_len + len;
        if total > data.len() {
            bail!("证书长度 {} 超过剩余 {}B", total, data.len());
        }
        out.push(data[..total].to_vec());
        data = &data[total..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_concatenated_der() {
        // 两个最小 DER：SEQUENCE { OCTET STRING("ab") }
        let one = vec![0x30u8, 0x04, 0x04, 0x02, b'a', b'b'];
        let mut two = one.clone();
        two.extend_from_slice(&one);
        let got = split_der_chain(&two).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], one);
        assert_eq!(got[1], one);
    }

    #[test]
    fn rejects_truncated_chain() {
        let one = vec![0x30u8, 0x04, 0x04, 0x02, b'a', b'b'];
        assert!(split_der_chain(&one[..4]).is_err());
        assert!(split_der_chain(&[0x30u8]).is_err());
    }
}
