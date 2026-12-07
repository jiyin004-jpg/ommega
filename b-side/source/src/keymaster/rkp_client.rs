//! 向 rkpd 要一把 RKP 证明密钥（RKP-only 机型 SB 出证的唯一来源）。
//!
//! keystore2 在 StrongBox 上签 per-key 叶子时，用的是 rkpd 放进 SE 的那把 RKP 密钥。
//! 我们作为 keystore2 的客户端，只能通过 rkpd 拿到这把钥匙的 keyblob，再以
//! `attestationKey` 的形式交回 `generateKey`，keystore2 才会让 SE 用它在叶子上签名
//! （否则只会把 RKP 组件证书当链返回，叶子没有 challenge/AAID）。
//!
//! rkpd 的接口是 oneway + 回调，所以这里要自己起一个 binder 服务端实现回调。

use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{anyhow, Result};
use rsbinder::{hub, BinderResult, Interface, Strong};

use crate::android::security::rkp::{
    IGetKeyCallback::{
        BnGetKeyCallback, Error::Error, IGetKeyCallback, IGetKeyCallbackAsyncService,
    },
    IGetRegistrationCallback::{
        BnGetRegistrationCallback, IGetRegistrationCallback, IGetRegistrationCallbackAsyncService,
    },
    IRegistration::IRegistration,
    IRemoteProvisioning::IRemoteProvisioning,
    RemotelyProvisionedKey::RemotelyProvisionedKey,
};

/// rkpd 在 servicemanager 里的名字（`service list` 里叫 `remote_provisioning`）。
const RKPD_SERVICE: &str = "remote_provisioning";
/// 回调等待上限：rkpd 可能要联网向 Google 要证（首次），给宽一点。
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(25);

type KeyResult = std::result::Result<RemotelyProvisionedKey, String>;

struct KeyCallback {
    tx: Mutex<Option<Sender<KeyResult>>>,
}

impl Interface for KeyCallback {}

#[async_trait::async_trait]
impl IGetKeyCallbackAsyncService for KeyCallback {
    async fn r#onSuccess(&self, key: &RemotelyProvisionedKey) -> BinderResult<()> {
        if let Ok(mut g) = self.tx.lock() {
            if let Some(tx) = g.take() {
                let _ = tx.send(Ok(RemotelyProvisionedKey {
                    r#keyBlob: key.r#keyBlob.clone(),
                    r#encodedCertChain: key.r#encodedCertChain.clone(),
                }));
            }
        }
        Ok(())
    }
    async fn r#onProvisioningNeeded(&self) -> BinderResult<()> {
        // 正在联网申请，继续等（超时由调用方兜）
        Ok(())
    }
    async fn r#onCancel(&self) -> BinderResult<()> {
        if let Ok(mut g) = self.tx.lock() {
            if let Some(tx) = g.take() {
                let _ = tx.send(Err("rkpd cancelled".to_string()));
            }
        }
        Ok(())
    }
    async fn r#onError(
        &self,
        error: crate::android::security::rkp::IGetKeyCallback::Error::Error,
        description: &str,
    ) -> BinderResult<()> {
        if let Ok(mut g) = self.tx.lock() {
            if let Some(tx) = g.take() {
                let _ = tx.send(Err(format!("rkpd error {error:?}: {description}")));
            }
        }
        Ok(())
    }
}

struct RegistrationCallback {
    tx: Mutex<Option<Sender<std::result::Result<Strong<dyn IRegistration>, String>>>>,
}

impl Interface for RegistrationCallback {}

#[async_trait::async_trait]
impl IGetRegistrationCallbackAsyncService for RegistrationCallback {
    async fn r#onSuccess(&self, registration: &Strong<dyn IRegistration>) -> BinderResult<()> {
        if let Ok(mut g) = self.tx.lock() {
            if let Some(tx) = g.take() {
                let _ = tx.send(Ok(registration.clone()));
            }
        }
        Ok(())
    }
    async fn r#onCancel(&self) -> BinderResult<()> {
        if let Ok(mut g) = self.tx.lock() {
            if let Some(tx) = g.take() {
                let _ = tx.send(Err("rkpd cancelled getRegistration".to_string()));
            }
        }
        Ok(())
    }
    async fn r#onError(&self, error: &str) -> BinderResult<()> {
        if let Ok(mut g) = self.tx.lock() {
            if let Some(tx) = g.take() {
                let _ = tx.send(Err(format!("rkpd getRegistration error: {error}")));
            }
        }
        Ok(())
    }
}

/// 取一把 RKP 证明密钥的 keyblob。`irpc` 是 IRemotelyProvisionedComponent 的服务名
/// （强强强用 `.../strongbox`），`key_id` 用来区分调用方用途。
pub fn rkp_key_blob(irpc: &str, key_id: i32) -> Result<Vec<u8>> {
    let svc: Strong<dyn IRemoteProvisioning> =
        hub::check_interface(RKPD_SERVICE).map_err(|e| anyhow!("bind rkpd 失败: {e}"))?;

    // 回调服务端需要 async 运行时；用当前线程 runtime 就够（回调里只塞 channel）。
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| anyhow!("建 tokio runtime 失败: {e}"))?;
    let handler1 = rsbinder::TokioRuntime(rt.handle().clone());

    // rkpd 只认 keystore2 这个调用方（它平时由 system_server 代理，接口里的
    // callerUid 参数就是为此）。我们是 root，可以用 seteuid/setfsuid 把这一线程
    // 的凭据切成 keystore 的 uid（1017）再发 binder 调用 —— binder 驱动取的是
    // 发起线程的 fsuid。切完立刻还原。
    const KEYSTORE_UID: u32 = 1017;
    let saved_euid = unsafe { libc::geteuid() };
    let saved_fsuid = unsafe { libc::setfsuid(KEYSTORE_UID) };
    unsafe { libc::seteuid(KEYSTORE_UID) };

    let (reg_tx, reg_rx) = channel();
    let reg_cb: Strong<dyn IGetRegistrationCallback> = BnGetRegistrationCallback::new_async_binder(
        RegistrationCallback {
            tx: Mutex::new(Some(reg_tx)),
        },
        handler1,
    );
    svc.r#getRegistration(0, irpc, &reg_cb)
        .map_err(|e| anyhow!("rkpd getRegistration 调用失败: {e}"))?;
    let registration = recv(reg_rx, "getRegistration")?;

    let handler2 = rsbinder::TokioRuntime(rt.handle().clone());
    let (key_tx, key_rx) = channel();
    let key_cb: Strong<dyn IGetKeyCallback> = BnGetKeyCallback::new_async_binder(
        KeyCallback {
            tx: Mutex::new(Some(key_tx)),
        },
        handler2,
    );
    registration
        .r#getKey(key_id, &key_cb)
        .map_err(|e| anyhow!("rkpd getKey 调用失败: {e}"))?;
    let key = recv(key_rx, "getKey")?;
    unsafe {
        libc::seteuid(saved_euid);
        libc::setfsuid(saved_fsuid as u32);
    }
    if key.r#keyBlob.is_empty() {
        return Err(anyhow!("rkpd 返回了空 keyBlob"));
    }
    Ok(key.r#keyBlob)
}

fn recv<T>(rx: Receiver<std::result::Result<T, String>>, what: &str) -> Result<T> {
    match rx.recv_timeout(CALLBACK_TIMEOUT) {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(anyhow!("{what}: {e}")),
        Err(_) => Err(anyhow!("{what}: {CALLBACK_TIMEOUT:?} 内没有回调")),
    }
}
