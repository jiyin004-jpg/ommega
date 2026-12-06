//! 认证扩展里授权列表的分侧规则。
//!
//! AOSP 把 key 的特征分成「KeyMint 强制」和「Keystore 强制」两类
//! （`system/keymint/common/src/tag/info.rs` 的 `KEYMINT_ENFORCED_CHARACTERISTICS` /
//! `KEYSTORE_ENFORCED_CHARACTERISTICS`）。写证书时前者进 `teeEnforced`，后者进
//! `softwareEnforced`；`KeyInfo` 只看 keyblob 里的 KeyMint 级特征，所以 Keystore
//! 强制的那几条它在外面看不到。
//!
//! 这个 crate 只放**数字**，不依赖任何其它 crate：A 端（Rust TA）和服务端的出证器
//! 都从这一份表取规则，避免两边各抄一份然后慢慢跑偏（506/509 就是这么漏出去的）。

/// AOSP 归为 KeystoreEnforced、写证书时必须落在 `softwareEnforced` 的 tag。
///
/// 只列我们可能写进证书的那些：ACTIVE_DATETIME(400)、ORIGINATION_EXPIRE(401)、
/// USAGE_EXPIRE(402)、USER_ID(501)、ALLOW_WHILE_ON_BODY(506)、
/// UNLOCKED_DEVICE_REQUIRED(509)、CREATION_DATETIME(701)。
///
/// AOSP 表里还有 MAX_BOOT_LEVEL，我们不出证这个 tag，暂不列。
pub const KEYSTORE_ENFORCED_TAGS: &[u64] = &[400, 401, 402, 501, 506, 509, 701];

/// 这个 tag 是否归 `softwareEnforced`。
///
/// `user_auth_side` / 出证器都走这里，别再在调用点写 `matches!(tag, 506 | 509)`
/// 这种散落判断。
pub fn is_keystore_enforced(tag: u64) -> bool {
    KEYSTORE_ENFORCED_TAGS.contains(&tag)
}

/// 这个 tag 是否归 `teeEnforced`。
///
/// 只是 `!is_keystore_enforced` 的语义糖，方便调用点读起来像 AOSP 的说法。
pub fn is_keymint_enforced(tag: u64) -> bool {
    !is_keystore_enforced(tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_sides() {
        // Keystore 强制：真机写在 softwareEnforced。
        for tag in [400u64, 401, 402, 501, 506, 509, 701] {
            assert!(is_keystore_enforced(tag), "{tag} 应归 softwareEnforced");
            assert!(!is_keymint_enforced(tag));
        }
        // KeyMint 强制：留在 teeEnforced。
        for tag in [
            1u64, 2, 3, 5, 6, 10, 200, 203, 503, 504, 505, 507, 508, 702, 704, 705, 706, 718, 719,
        ] {
            assert!(is_keymint_enforced(tag), "{tag} 应归 teeEnforced");
        }
    }
}
