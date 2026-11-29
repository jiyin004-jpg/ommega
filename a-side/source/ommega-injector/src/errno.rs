//! 线程局部 `errno` 的读写。
//!
//! 直接用 `libc` 的 `__errno()` 在这里编不过：bionic 的 `__errno` 是**函数**，
//! 而新版 `libc` crate 在 `cargo test`（`--test` 模式）下不导出它 —— 同一份代码
//! `cargo check` 通过、`cargo test --no-run` 却报 `cannot find function __errno`。
//! CI 的 a-side 门禁正好是后者，所以这里显式声明那个符号，绕开 crate 的可见性。
//!
//! 测试下退化成进程级 `AtomicI32`：测试不跨线程校验 errno 的线程局部语义，
//! 只要读写能对上就够，这样测试二进制在 host 和 device 上都能编。

use std::os::raw::c_int;

#[cfg(not(test))]
unsafe extern "C" {
    /// bionic / glibc 都提供这个访问器，返回当前线程 errno 的地址。
    fn __errno() -> *mut c_int;
}

#[cfg(test)]
static TEST_ERRNO: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// 当前线程的 `errno` 值。
pub fn get() -> c_int {
    #[cfg(not(test))]
    {
        // SAFETY: `__errno()` 返回本线程 errno 的有效地址。
        unsafe { *__errno() }
    }
    #[cfg(test)]
    {
        TEST_ERRNO.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// 覆盖当前线程的 `errno`。
pub fn set(value: c_int) {
    #[cfg(not(test))]
    {
        // SAFETY: 同上。
        unsafe { *__errno() = value }
    }
    #[cfg(test)]
    {
        TEST_ERRNO.store(value, std::sync::atomic::Ordering::Relaxed);
    }
}
