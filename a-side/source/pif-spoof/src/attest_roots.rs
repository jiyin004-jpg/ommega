//! 进程内替换 framework 的资源数组 `array/vendor_required_attestation_certificates`
//! (0x01070137)：读到的仍是原有条目，后面补上我们自己的证书链。
//!
//! 这个数组在真机上被 GMS 的 RRO overlay 覆盖，改 framework-res 或自签 overlay
//! 都过不了开机扫描，只能在本进程里换掉 `AssetManager.nativeGetResourceStringArray`
//! 的 JNI 入口。

use std::ffi::CString;
use std::fs;
use std::mem::size_of;
use std::os::raw::c_void;
use std::ptr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicPtr, Ordering};

use jni::JNIEnv;
use jni::objects::{JObject, JObjectArray, JString};
use jni::sys::{jclass, jint, jlong, jobjectArray};

/// com.android.internal.R.array.vendor_required_attestation_certificates
pub const VENDOR_ROOTS_ARRAY: jint = 0x0107_0137;

const METHOD_NAME: &str = "nativeGetResourceStringArray";
const METHOD_SIGNATURE: &str = "(JI)[Ljava/lang/String;";
const ASSET_MANAGER_CLASS: &str = "android/content/res/AssetManager";

/// ArtMethod 开头：declaring_class_(4) access_flags_(4) dex_method_index_(4)
/// method_index_(2) hotness_(2)，紧接着才是 ptr_sized_fields_（data_ 在前）。
const ART_METHOD_ACCESS_FLAGS_OFFSET: usize = 0x04;
const ART_METHOD_DATA_OFFSET: usize = 0x10;
#[cfg(target_pointer_width = "64")]
const ART_METHOD_ENTRY_OFFSET: usize = 0x18;
#[cfg(not(target_pointer_width = "64"))]
const ART_METHOD_ENTRY_OFFSET: usize = 0x14;

/// kAccNative
const ACC_NATIVE: u32 = 0x0100;

type GetResourceStringArray =
    unsafe extern "system" fn(*mut jni::sys::JNIEnv, jclass, jlong, jint) -> jobjectArray;

/// 原来的 JNI 入口，hook 里非目标 id 全部原样转过去。
static ORIGINAL_ENTRY: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
/// 要追加的证书，每份是压成一行的 PEM。
static APPENDED_CERTS: OnceLock<Vec<CString>> = OnceLock::new();

/// 把 `AssetManager.nativeGetResourceStringArray` 的 JNI 入口换成我们的实现，
/// 并把证书准备好。失败时什么都不改，调用方原样继续跑。
pub fn install(env: &mut JNIEnv<'_>, certs: Vec<CString>) -> Result<usize, String> {
    if certs.is_empty() {
        return Err("没有可用的证书".to_string());
    }
    let class = match env.find_class(ASSET_MANAGER_CLASS) {
        Ok(class) => class,
        Err(error) => {
            return Err(with_pending_exception(
                env,
                format!("找不到 AssetManager: {error}"),
            ));
        }
    };
    let method = match env.get_static_method_id(&class, METHOD_NAME, METHOD_SIGNATURE) {
        Ok(method) => method,
        Err(error) => {
            return Err(with_pending_exception(
                env,
                format!("找不到 {METHOD_NAME}{METHOD_SIGNATURE}: {error}"),
            ));
        }
    };
    let art_method = method.into_raw() as *mut u8;

    let flags = unsafe {
        ptr::read_unaligned(art_method.add(ART_METHOD_ACCESS_FLAGS_OFFSET) as *const u32)
    };
    if flags & ACC_NATIVE == 0 {
        return Err(format!(
            "{METHOD_NAME} 不是 native 方法（flags={flags:#x}）"
        ));
    }
    let original = unsafe { read_pointer(art_method, ART_METHOD_DATA_OFFSET) };
    let trampoline = unsafe { read_pointer(art_method, ART_METHOD_ENTRY_OFFSET) };
    if original.is_null() || trampoline.is_null() {
        return Err("原有的 JNI 入口是空的".to_string());
    }

    // 认一下这段内存是不是真的 JNI 方法：data_ 是可执行代码，落在某个 native 库里，
    // 且和快速入口不在同一个模块（入口在 boot image 的 oat 里属于正常）。对不上就不动。
    let trampoline_map = mapping_of(trampoline as usize).unwrap_or_default();
    let original_map = mapping_of(original as usize).unwrap_or_default();
    if !original_map.1 || original_map.0.is_empty() {
        return Err(format!("JNI 实现位置可疑（{}），不敢改", original_map.0));
    }
    if original_map.0 == trampoline_map.0 {
        return Err(format!(
            "JNI 实现和快速入口在同一个模块（{}），不敢改",
            original_map.0
        ));
    }
    crate::log_android(&format!(
        "attestation roots hook target: jni={} trampoline={}",
        original_map.0, trampoline_map.0
    ));
    let hook = hooked_get_resource_string_array as *const () as *mut c_void;
    let count = certs.len();
    if APPENDED_CERTS.set(certs).is_err() {
        return Err("证书已经装过了".to_string());
    }
    ORIGINAL_ENTRY.store(original, Ordering::Release);
    patch_native_entry(art_method, hook)?;
    Ok(count)
}

/// 把 hook 地址写进 ArtMethod 的 data_ 字段。这段内存可能来自只读的 boot image，
/// 先对所在页放开写权限（MAP_PRIVATE，只影响本进程）。
fn patch_native_entry(art_method: *mut u8, hook: *mut c_void) -> Result<(), String> {
    let field = unsafe { art_method.add(ART_METHOD_DATA_OFFSET) } as usize;
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    if page == 0 {
        return Err("拿不到系统页大小".to_string());
    }
    let start = field & !(page - 1);
    let end = (field + size_of::<*mut c_void>() + page - 1) & !(page - 1);
    let result = unsafe {
        libc::mprotect(
            start as *mut c_void,
            end - start,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
        )
    };
    if result != 0 {
        return Err(format!(
            "放开 ArtMethod 所在页失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    unsafe { ptr::write_volatile(field as *mut *mut c_void, hook) };
    Ok(())
}

/// 把当前挂着的 Java 异常读成一句话，顺手清掉，别把异常留给目标进程。
fn take_pending_exception(env: &mut JNIEnv<'_>) -> Option<String> {
    if !env.exception_check().unwrap_or(false) {
        return None;
    }
    let throwable = env.exception_occurred().ok()?;
    env.exception_clear().ok()?;
    let message = match env
        .call_method(&throwable, "toString", "()Ljava/lang/String;", &[])
        .ok()
        .and_then(|value| value.l().ok())
    {
        Some(value) => {
            let text = JString::from(value);
            env.get_string(&text)
                .map(|text| text.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "<读不出异常内容>".to_string())
        }
        None => "<读不出异常内容>".to_string(),
    };
    let _ = env.exception_clear();
    Some(message)
}

fn with_pending_exception(env: &mut JNIEnv<'_>, message: String) -> String {
    match take_pending_exception(env) {
        Some(exception) => format!("{message}: {exception}"),
        None => message,
    }
}

unsafe fn read_pointer(base: *mut u8, offset: usize) -> *mut c_void {
    unsafe { ptr::read_unaligned(base.add(offset) as *const *mut c_void) }
}

/// 地址落在本进程哪个映射里：返回映射的路径（匿名映射是空串）和是否可执行。
fn mapping_of(address: usize) -> Option<(String, bool)> {
    let maps = fs::read_to_string("/proc/self/maps").ok()?;
    for line in maps.lines() {
        // start-end perms offset dev inode pathname
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let Some((start, end)) = parts[0].split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(start, 16),
            usize::from_str_radix(end, 16),
        ) else {
            continue;
        };
        if address < start || address >= end {
            continue;
        }
        let executable = parts[1].contains('x');
        return Some((
            parts.get(5).copied().unwrap_or_default().to_string(),
            executable,
        ));
    }
    None
}

unsafe extern "system" fn hooked_get_resource_string_array(
    env: *mut jni::sys::JNIEnv,
    class: jclass,
    manager: jlong,
    res_id: jint,
) -> jobjectArray {
    let original = ORIGINAL_ENTRY.load(Ordering::Acquire);
    if original.is_null() {
        return ptr::null_mut();
    }
    let original: GetResourceStringArray = unsafe { std::mem::transmute(original) };
    let base = unsafe { original(env, class, manager, res_id) };
    if res_id != VENDOR_ROOTS_ARRAY {
        return base;
    }
    let Some(certs) = APPENDED_CERTS.get() else {
        return base;
    };
    match unsafe { append_certs(env, base, certs) } {
        Some(array) => array,
        None => {
            // 拼接失败只退回原数组，但绝不留挂起异常给调用方。
            if let Ok(env) = unsafe { JNIEnv::from_raw(env) }
                && env.exception_check().unwrap_or(false)
            {
                let _ = env.exception_clear();
            }
            base
        }
    }
}

/// 原有条目照抄，后面接上我们的证书。
unsafe fn append_certs(
    env: *mut jni::sys::JNIEnv,
    base: jobjectArray,
    certs: &[CString],
) -> Option<jobjectArray> {
    if base.is_null() {
        return None;
    }
    let mut env = unsafe { JNIEnv::from_raw(env) }.ok()?;
    let base = unsafe { JObjectArray::from_raw(base) };
    let base_len = env.get_array_length(&base).ok()?;
    let string_class = env.find_class("java/lang/String").ok()?;
    let array = env
        .new_object_array(
            base_len + certs.len() as i32,
            &string_class,
            JObject::null(),
        )
        .ok()?;

    for index in 0..base_len {
        let item = env.get_object_array_element(&base, index).ok()?;
        env.set_object_array_element(&array, index, &item).ok()?;
        let _ = env.delete_local_ref(item);
    }
    for (offset, cert) in certs.iter().enumerate() {
        let text = cert.to_str().ok()?;
        let item = env.new_string(text).ok()?;
        env.set_object_array_element(&array, base_len + offset as i32, &item)
            .ok()?;
        let _ = env.delete_local_ref(item);
    }
    env.delete_local_ref(string_class).ok()?;
    Some(array.into_raw())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn art_method_offsets_match_the_art_layout() {
        // data_ 就在 ptr_sized_fields_ 的第一个位置，entry 紧跟其后。
        assert_eq!(ART_METHOD_DATA_OFFSET, 0x10);
        assert_eq!(
            ART_METHOD_ENTRY_OFFSET,
            ART_METHOD_DATA_OFFSET + size_of::<*mut c_void>()
        );
    }

    #[test]
    fn mapping_of_finds_the_running_image() {
        let (_, executable) =
            mapping_of(mapping_of as *const () as usize).expect("自己得在某个映射里");
        // 单测二进制跑在 /data/local/tmp 里，名字不一定带 .so。
        assert!(executable);
        assert!(mapping_of(0).is_none());
    }
}
