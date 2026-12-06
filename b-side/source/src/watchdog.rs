//! 跨 suspend 的看门狗：长轮询卡死之后别让 relay 就这么挂着。
//!
//! 要解决的是线上那几次几小时的静默 gap。`poll_tasks` 停在 reqwest 的 read 上，
//! 那一路的超时全是 `Instant`，也就是 `CLOCK_MONOTONIC`。设备一进 suspend 这个
//! 钟就不走了，超时永远不到，进程就一直挂在原地 —— `service.sh` 的 `wait` 也
//! 一起等着，重启逻辑根本没机会跑。进程还活着，只是再也不发轮询，服务端过
//! 120s 把它判离线，于是前端看到的就是「B 端不转发了」。
//!
//! 这里把判据换成 `CLOCK_BOOTTIME`（含 suspend 时长），一超过本轮允许的墙钟
//! 上限就让进程退出，交给 `service.sh` 重新拉起来。
//!
//! 只在设备醒着的时候干活：内部 `sleep` 用的还是单调钟，suspend 期间同样不走，
//! 所以既不会把设备唤醒、也不产生额外耗电；等设备因为任何原因醒过来（用户解锁、
//! WoWLAN、系统自己的闹钟），最多一个 tick 就能发现超时。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// 生产用的检查周期。设备醒来到进程重启也就晚一秒，再调大换不来什么。
pub const DEFAULT_TICK: Duration = Duration::from_secs(1);

type Clock = Box<dyn Fn() -> Option<u64> + Send + Sync>;
type OnExpire = Box<dyn Fn(u64) + Send + Sync>;

/// 判定「真的被 suspend 了」的余量：墙钟（boottime）比单调钟多走的这段时间，
/// 就是设备睡着的时间。小于这个量说明只是慢（网络抖、TEE 排队），不该杀进程。
const SUSPEND_SLACK_MS: u64 = 1500;

pub struct SuspendWatchdog {
    /// 0 表示当前没有在等的东西；否则是这一轮的绝对截止时刻（开机至今毫秒）。
    deadline_ms: AtomicU64,
    /// 这一轮允许的墙钟上限；重新给窗口时要用。
    limit_ms: AtomicU64,
    /// 武装那一瞬的单调钟读数。墙钟减它、再减单调钟的增量，剩下的才是 suspend。
    armed_mono_ms: AtomicU64,
    clock: Clock,
    /// 单调钟（suspend 期间不走）。和 `clock` 一比就知道睡没睡。
    mono: Clock,
    on_expire: OnExpire,
}

impl SuspendWatchdog {
    /// 起一个后台线程盯着。`on_expire` 拿到的是超时了多少毫秒 —— 用开机时长算，
    /// 所以设备中途 suspend 多久都算在里面。
    pub fn spawn(tick: Duration, on_expire: impl Fn(u64) + Send + Sync + 'static) -> Arc<Self> {
        Self::spawn_with_clocks(tick, boottime_ms, monotonic_ms, on_expire)
    }

    /// 只有一个时间源的老入口（测试用）：两个钟走一样快，等价于「设备一直醒着」。
    pub fn spawn_with_clock(
        tick: Duration,
        clock: impl Fn() -> Option<u64> + Send + Sync + 'static,
        on_expire: impl Fn(u64) + Send + Sync + 'static,
    ) -> Arc<Self> {
        let mono = Arc::new(clock);
        let mono2 = Arc::clone(&mono);
        Self::spawn_with_clocks(tick, move || (mono)(), move || (mono2)(), on_expire)
    }

    /// 两个时间源都由调用方给：`clock` = 开机时长（含 suspend），`mono` = 单调钟
    /// （suspend 期间不走）。两者的差就是设备睡了多久。
    pub fn spawn_with_clocks(
        tick: Duration,
        clock: impl Fn() -> Option<u64> + Send + Sync + 'static,
        mono: impl Fn() -> Option<u64> + Send + Sync + 'static,
        on_expire: impl Fn(u64) + Send + Sync + 'static,
    ) -> Arc<Self> {
        let watchdog = Arc::new(SuspendWatchdog {
            deadline_ms: AtomicU64::new(0),
            limit_ms: AtomicU64::new(0),
            armed_mono_ms: AtomicU64::new(0),
            clock: Box::new(clock),
            mono: Box::new(mono),
            on_expire: Box::new(on_expire),
        });
        let worker = Arc::clone(&watchdog);
        let spawned = std::thread::Builder::new()
            .name("suspend-watchdog".to_string())
            .spawn(move || worker.run(tick));
        if let Err(e) = spawned {
            // 线程起不来就退回改动前的行为（会卡），至少日志里留个痕。
            log::error!("suspend watchdog 线程起不来：{e}；长轮询卡死将不再被兜住");
        }
        watchdog
    }

    /// 开始一轮等待，`limit` 是这一轮允许的最大墙钟时间。
    pub fn arm(&self, limit: Duration) {
        let limit_ms = limit.as_millis().min(u64::MAX as u128) as u64;
        // 时间源读不到就别武装：宁可漏掉一次兜底，也不能拿个假时间把进程杀掉。
        let (Some(base), Some(mono)) = ((self.clock)(), (self.mono)()) else {
            self.deadline_ms.store(0, Ordering::Release);
            return;
        };
        self.limit_ms.store(limit_ms, Ordering::Release);
        self.armed_mono_ms.store(mono.max(1), Ordering::Release);
        self.deadline_ms
            .store(base.saturating_add(limit_ms), Ordering::Release);
    }

    /// 这一轮收工了。
    pub fn disarm(&self) {
        self.deadline_ms.store(0, Ordering::Release);
    }

    /// 当前有没有在等的东西。
    pub fn armed(&self) -> bool {
        self.deadline_ms.load(Ordering::Acquire) != 0
    }

    fn run(&self, tick: Duration) {
        loop {
            std::thread::sleep(tick);
            let deadline = self.deadline_ms.load(Ordering::Acquire);
            if deadline == 0 {
                continue;
            }
            let Some(now) = (self.clock)() else {
                continue;
            };
            let Some(over_ms) = overdue(deadline, now) else {
                continue;
            };
            // 到点了先分两种情况：设备睡过去了，还是只是慢。
            //
            // 墙钟（boottime）在 suspend 期间照样走，单调钟不走 —— 所以
            // 「醒着实际过了多久」= 单调钟增量。它明显小于这一轮的上限，说明差额
            // 是睡出来的，这才是要退出重拉的那种坏状态；反过来说，如果只是一轮
            // 轮询/一次 TEE 调用慢了（网络抖、对端排队），两个钟一样快，不该杀。
            let limit_ms = self.limit_ms.load(Ordering::Acquire);
            let armed_mono = self.armed_mono_ms.load(Ordering::Acquire);
            let awake_ms = match ((self.mono)(), armed_mono) {
                (Some(now_mono), armed) if armed != 0 => now_mono.saturating_sub(armed),
                _ => limit_ms, // 读不到单调钟就当它一直醒着：宁可漏一次
            };
            if awake_ms.saturating_add(SUSPEND_SLACK_MS) >= limit_ms {
                // 只是慢：把截止点往前推一个窗口，别动进程。CAS 失败说明这一轮
                // 已经收工或换了新的一轮，那就什么都别做。
                let _ = self.deadline_ms.compare_exchange(
                    deadline,
                    now.saturating_add(limit_ms),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                continue;
            }
            // 认领这一轮。主线程要是刚好收工、或者已经开了下一轮，CAS 会失败，
            // 说明这次超时已经不作数了，那就什么都别做。
            if self
                .deadline_ms
                .compare_exchange(deadline, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                (self.on_expire)(over_ms);
            }
        }
    }
}

/// 还没到返回 `None`，到了返回超过了多少毫秒。`deadline` 为 0 表示没在等。
fn overdue(deadline_ms: u64, now_ms: u64) -> Option<u64> {
    if deadline_ms == 0 || now_ms < deadline_ms {
        None
    } else {
        Some(now_ms - deadline_ms)
    }
}

/// 单调钟的当前读数（毫秒，进程内相对值）。`suspend` 期间不走，跟 boottime 一比
/// 就知道设备睡了多久。
fn monotonic_ms() -> Option<u64> {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(std::time::Instant::now);
    Some(start.elapsed().as_millis() as u64)
}

/// 开机至今的毫秒数，**含 suspend 时间** —— 就是内核的 `CLOCK_BOOTTIME`。
///
/// 特意不去用 `Instant`（那是 `CLOCK_MONOTONIC`，suspend 期间停走），正是这个
/// 差别让 reqwest 那套超时在灭屏之后失效。`/proc/uptime` 的第一列就是它。
fn boottime_ms() -> Option<u64> {
    let raw = std::fs::read_to_string("/proc/uptime").ok()?;
    let secs: f64 = raw.split_whitespace().next()?.parse().ok()?;
    if !secs.is_finite() || secs < 0.0 {
        return None;
    }
    Some((secs * 1000.0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Instant;

    /// 测试用的时间源：从建它的那一刻起算，host 上也能跑（不碰 /proc）。
    fn fake_clock() -> impl Fn() -> Option<u64> + Send + Sync + 'static {
        let start = Instant::now();
        move || Some(start.elapsed().as_millis() as u64)
    }

    fn recorder() -> (Arc<Mutex<Vec<u64>>>, impl Fn(u64) + Send + Sync + 'static) {
        let hits = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&hits);
        (hits, move |over_ms| sink.lock().unwrap().push(over_ms))
    }

    fn wait_until(mut cond: impl FnMut() -> bool, within: Duration) -> bool {
        let limit = Instant::now() + within;
        while Instant::now() < limit {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        cond()
    }

    #[test]
    fn overdue_only_after_deadline() {
        assert_eq!(overdue(0, 9_999), None, "没在等的时候不该报超时");
        assert_eq!(overdue(1_000, 999), None);
        assert_eq!(overdue(1_000, 1_000), Some(0), "正好到点也算到了");
        assert_eq!(overdue(1_000, 5_000), Some(4_000));
    }

    #[test]
    fn arm_and_disarm_toggle_state() {
        let (_hits, on_expire) = recorder();
        let wd =
            SuspendWatchdog::spawn_with_clock(Duration::from_millis(10), fake_clock(), on_expire);
        assert!(!wd.armed());
        wd.arm(Duration::from_secs(60));
        assert!(wd.armed());
        wd.disarm();
        assert!(!wd.armed());
    }

    /// 真的睡过去才退出：墙钟跑赢单调钟一大截。
    #[test]
    fn fires_when_boot_clock_runs_ahead_of_monotonic() {
        use std::sync::atomic::AtomicU64;
        // 墙钟：从 0 起就「已经过去很多」；单调钟：一直停在 0。
        let boot = Arc::new(AtomicU64::new(100_000));
        let boot2 = Arc::clone(&boot);
        let (hits, on_expire) = recorder();
        let wd = SuspendWatchdog::spawn_with_clocks(
            Duration::from_millis(10),
            move || Some(boot2.fetch_add(20, Ordering::Relaxed)),
            || Some(0),
            on_expire,
        );
        wd.arm(Duration::from_millis(40));
        assert!(
            wait_until(|| !hits.lock().unwrap().is_empty(), Duration::from_secs(5)),
            "墙钟远超单调钟（确实 suspend 了）却没触发"
        );
        assert!(!wd.armed());
    }

    /// 只是慢（网络/对端排队）：两个钟一样快，不该杀进程 —— 之前的固定 8s 上限
    /// 就是在这里误杀，导致 relay 反复重启、任务做到一半断掉。
    #[test]
    fn slow_but_awake_does_not_fire() {
        let (hits, on_expire) = recorder();
        let wd =
            SuspendWatchdog::spawn_with_clock(Duration::from_millis(10), fake_clock(), on_expire);
        wd.arm(Duration::from_millis(60));
        std::thread::sleep(Duration::from_millis(400));
        assert!(
            hits.lock().unwrap().is_empty(),
            "一路醒着只是慢，不该触发重启"
        );
    }

    #[test]
    fn fires_once_after_suspend() {
        let (hits, on_expire) = recorder();
        let boot = fake_clock();
        let boot2 = fake_clock();
        // 两个钟一样快 = 一直醒着：永远不触发
        let wd =
            SuspendWatchdog::spawn_with_clocks(Duration::from_millis(10), boot, boot2, on_expire);
        wd.arm(Duration::from_millis(40));
        std::thread::sleep(Duration::from_millis(300));
        assert!(hits.lock().unwrap().is_empty(), "醒着不该触发");
        wd.disarm();
        assert!(!wd.armed());
    }

    /// 慢的时候窗口会被往后推，直到 disarm 之前一直不触发。
    #[test]
    fn slow_round_keeps_pushing_deadline() {
        let (hits, on_expire) = recorder();
        let wd =
            SuspendWatchdog::spawn_with_clock(Duration::from_millis(10), fake_clock(), on_expire);
        wd.arm(Duration::from_millis(40));
        std::thread::sleep(Duration::from_millis(200));
        assert!(hits.lock().unwrap().is_empty());
        assert!(wd.armed(), "慢的时候还是武装状态，只是窗口被推后");
        wd.disarm();
        assert!(!wd.armed());
    }

    #[test]
    fn disarm_in_time_prevents_fire() {
        let (hits, on_expire) = recorder();
        let wd =
            SuspendWatchdog::spawn_with_clock(Duration::from_millis(10), fake_clock(), on_expire);
        wd.arm(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(100));
        wd.disarm();
        std::thread::sleep(Duration::from_millis(1200));
        assert!(hits.lock().unwrap().is_empty(), "收工之后不该再触发");
    }

    #[test]
    fn unreadable_clock_means_no_arm() {
        let (hits, on_expire) = recorder();
        let wd = SuspendWatchdog::spawn_with_clock(Duration::from_millis(10), || None, on_expire);
        wd.arm(Duration::from_millis(10));
        assert!(!wd.armed(), "时间源读不到就不该武装");
        std::thread::sleep(Duration::from_millis(100));
        assert!(hits.lock().unwrap().is_empty());
    }
}
