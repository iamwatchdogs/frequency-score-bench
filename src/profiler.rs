use std::alloc::{GlobalAlloc, Layout, System};
use std::path::Path;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use rusqlite::{Connection, ffi};
use serde::Serialize;

/// Counting allocator wrapping `System`. Tracks Rust heap allocations only.
/// SQLite C allocations are tracked separately via `sqlite3_status64`.
pub struct CountingAlloc;

static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static DEALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static REALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static BYTES_ALLOCATED: AtomicU64 = AtomicU64::new(0);
static LIVE_BYTES: AtomicI64 = AtomicI64::new(0);
static PEAK_LIVE_BYTES: AtomicI64 = AtomicI64::new(0);

#[inline]
fn update_peak(current: i64) {
    let mut peak = PEAK_LIVE_BYTES.load(Ordering::Relaxed);
    while current > peak {
        match PEAK_LIVE_BYTES.compare_exchange_weak(
            peak,
            current,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => peak = actual,
        }
    }
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let size = layout.size() as i64;
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            BYTES_ALLOCATED.fetch_add(layout.size() as u64, Ordering::Relaxed);
            let live = LIVE_BYTES.fetch_add(size, Ordering::Relaxed) + size;
            update_peak(live);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        DEALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        LIVE_BYTES.fetch_sub(layout.size() as i64, Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            REALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            let old = layout.size() as i64;
            let new = new_size as i64;
            if new > old {
                BYTES_ALLOCATED.fetch_add((new - old) as u64, Ordering::Relaxed);
            }
            let live = LIVE_BYTES.fetch_add(new - old, Ordering::Relaxed) + (new - old);
            update_peak(live);
        }
        new_ptr
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct AllocSnapshot {
    pub allocs: u64,
    pub deallocs: u64,
    pub reallocs: u64,
    pub bytes_allocated: u64,
    pub live_bytes: i64,
    pub peak_live_bytes: i64,
}

impl AllocSnapshot {
    pub fn capture() -> Self {
        Self {
            allocs: ALLOC_COUNT.load(Ordering::Relaxed),
            deallocs: DEALLOC_COUNT.load(Ordering::Relaxed),
            reallocs: REALLOC_COUNT.load(Ordering::Relaxed),
            bytes_allocated: BYTES_ALLOCATED.load(Ordering::Relaxed),
            live_bytes: LIVE_BYTES.load(Ordering::Relaxed),
            peak_live_bytes: PEAK_LIVE_BYTES.load(Ordering::Relaxed),
        }
    }

    pub fn reset_peak() {
        let live = LIVE_BYTES.load(Ordering::Relaxed);
        PEAK_LIVE_BYTES.store(live, Ordering::Relaxed);
    }

    pub fn delta(self, start: Self) -> Self {
        Self {
            allocs: self.allocs.saturating_sub(start.allocs),
            deallocs: self.deallocs.saturating_sub(start.deallocs),
            reallocs: self.reallocs.saturating_sub(start.reallocs),
            bytes_allocated: self.bytes_allocated.saturating_sub(start.bytes_allocated),
            live_bytes: self.live_bytes - start.live_bytes,
            peak_live_bytes: (self.peak_live_bytes - start.live_bytes).max(0),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct ProcessMetrics {
    pub user_us: u64,
    pub sys_us: u64,
    pub max_rss_bytes: u64,
    pub minflt: i64,
    pub majflt: i64,
    pub nvcsw: i64,
    pub nivcsw: i64,
}

impl ProcessMetrics {
    #[cfg(unix)]
    pub fn capture() -> Self {
        let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
        if rc != 0 {
            return Self::default();
        }
        let user_us = (ru.ru_utime.tv_sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(ru.ru_utime.tv_usec as u64);
        let sys_us = (ru.ru_stime.tv_sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add(ru.ru_stime.tv_usec as u64);
        #[cfg(target_os = "macos")]
        let max_rss_bytes = ru.ru_maxrss as u64;
        #[cfg(not(target_os = "macos"))]
        let max_rss_bytes = (ru.ru_maxrss as u64).saturating_mul(1024);

        Self {
            user_us,
            sys_us,
            max_rss_bytes,
            minflt: ru.ru_minflt as i64,
            majflt: ru.ru_majflt as i64,
            nvcsw: ru.ru_nvcsw as i64,
            nivcsw: ru.ru_nivcsw as i64,
        }
    }

    #[cfg(windows)]
    pub fn capture() -> Self {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::ProcessStatus::{
            GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

        fn ft_to_us(ft: FILETIME) -> u64 {
            let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
            // FILETIME is in 100-nanosecond intervals.
            ticks / 10
        }

        let proc = unsafe { GetCurrentProcess() };
        let mut creation: FILETIME = unsafe { std::mem::zeroed() };
        let mut exit: FILETIME = unsafe { std::mem::zeroed() };
        let mut kernel: FILETIME = unsafe { std::mem::zeroed() };
        let mut user: FILETIME = unsafe { std::mem::zeroed() };
        let (user_us, sys_us) = if unsafe {
            GetProcessTimes(proc, &mut creation, &mut exit, &mut kernel, &mut user)
        } != 0
        {
            (ft_to_us(user), ft_to_us(kernel))
        } else {
            (0, 0)
        };

        let mut pmc: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let (max_rss_bytes, page_faults) = if unsafe {
            GetProcessMemoryInfo(
                proc,
                &mut pmc,
                std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            )
        } != 0
        {
            (pmc.PeakWorkingSetSize as u64, pmc.PageFaultCount as i64)
        } else {
            (0, 0)
        };

        Self {
            user_us,
            sys_us,
            max_rss_bytes,
            minflt: page_faults,
            majflt: 0,
            nvcsw: 0,
            nivcsw: 0,
        }
    }

    pub fn delta(self, start: Self) -> Self {
        Self {
            user_us: self.user_us.saturating_sub(start.user_us),
            sys_us: self.sys_us.saturating_sub(start.sys_us),
            max_rss_bytes: self.max_rss_bytes,
            minflt: self.minflt - start.minflt,
            majflt: self.majflt - start.majflt,
            nvcsw: self.nvcsw - start.nvcsw,
            nivcsw: self.nivcsw - start.nivcsw,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct FileSizes {
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub shm_bytes: u64,
}

impl FileSizes {
    pub fn capture(db_path: &Path) -> Self {
        let len = |p: &Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        let base = db_path.to_string_lossy();
        Self {
            db_bytes: len(db_path),
            wal_bytes: len(Path::new(&format!("{base}-wal"))),
            shm_bytes: len(Path::new(&format!("{base}-shm"))),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct SqliteDbCounters {
    pub total_changes: i64,
    pub mem_used_bytes: i64,
    pub mem_highwater_bytes: i64,
    pub cache_used_bytes: i32,
    pub cache_hit: i32,
    pub cache_miss: i32,
    pub cache_write: i32,
    pub page_count: i64,
    pub page_size: i64,
    pub freelist_count: i64,
}

impl SqliteDbCounters {
    pub fn capture(conn: &Connection, reset_counters: bool) -> Self {
        let reset = if reset_counters { 1 } else { 0 };
        let mut mem_used = 0i64;
        let mut hi64 = 0i64;
        let mut cache_used = 0i32;
        let mut cache_hit = 0i32;
        let mut cache_miss = 0i32;
        let mut cache_write = 0i32;
        let mut hi = 0i32;

        let handle = unsafe { conn.handle() };
        let total_changes = unsafe { ffi::sqlite3_total_changes64(handle) };
        unsafe {
            ffi::sqlite3_status64(
                ffi::SQLITE_STATUS_MEMORY_USED,
                &mut mem_used,
                &mut hi64,
                0,
            );
            ffi::sqlite3_db_status(
                handle,
                ffi::SQLITE_DBSTATUS_CACHE_USED,
                &mut cache_used,
                &mut hi,
                0,
            );
            ffi::sqlite3_db_status(
                handle,
                ffi::SQLITE_DBSTATUS_CACHE_HIT,
                &mut cache_hit,
                &mut hi,
                reset,
            );
            ffi::sqlite3_db_status(
                handle,
                ffi::SQLITE_DBSTATUS_CACHE_MISS,
                &mut cache_miss,
                &mut hi,
                reset,
            );
            ffi::sqlite3_db_status(
                handle,
                ffi::SQLITE_DBSTATUS_CACHE_WRITE,
                &mut cache_write,
                &mut hi,
                reset,
            );
        }

        let page_count: i64 = conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap_or(0);
        let page_size: i64 = conn
            .query_row("PRAGMA page_size", [], |r| r.get(0))
            .unwrap_or(0);
        let freelist_count: i64 = conn
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .unwrap_or(0);

        Self {
            total_changes,
            mem_used_bytes: mem_used,
            mem_highwater_bytes: hi64,
            cache_used_bytes: cache_used,
            cache_hit,
            cache_miss,
            cache_write,
            page_count,
            page_size,
            freelist_count,
        }
    }

    pub fn delta_changes(self, start: Self) -> i64 {
        self.total_changes - start.total_changes
    }
}

pub fn sqlite_version() -> String {
    unsafe {
        let ptr = ffi::sqlite3_libversion();
        std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
    }
}

pub fn sqlite_compile_options(conn: &Connection) -> Vec<String> {
    let Ok(mut stmt) = conn.prepare("PRAGMA compile_options") else {
        return Vec::new();
    };
    stmt.query_map([], |r| r.get::<_, String>(0))
        .ok()
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
}

pub fn sqlite_has_math_functions(conn: &Connection) -> bool {
    conn.query_row("SELECT ln(2.0) + exp(0.0)", [], |r| r.get::<_, f64>(0))
        .is_ok()
}

pub fn sqlite_has_fts5(conn: &Connection) -> bool {
    conn.execute_batch("CREATE VIRTUAL TABLE temp._fts5_probe USING fts5(x); DROP TABLE temp._fts5_probe;")
        .is_ok()
}

pub fn wal_checkpoint_truncate(conn: &Connection) -> (i32, i32) {
    let mut log_frames = 0i32;
    let mut checkpointed = 0i32;
    unsafe {
        let handle = conn.handle();
        ffi::sqlite3_wal_checkpoint_v2(
            handle,
            std::ptr::null(),
            ffi::SQLITE_CHECKPOINT_TRUNCATE,
            &mut log_frames,
            &mut checkpointed,
        );
    }
    (log_frames, checkpointed)
}

#[derive(Debug, Clone, Serialize)]
pub struct HostInfo {
    pub os: String,
    pub arch: String,
    pub logical_cpus: usize,
    pub pointer_width: usize,
    pub endian: String,
    pub sqlite_version: String,
    pub sqlite_math_functions: bool,
    pub sqlite_fts5: bool,
    pub compiler_backend: String,
}

impl HostInfo {
    pub fn capture(conn: &Connection, backend_label: String) -> Self {
        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            logical_cpus: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
            pointer_width: std::mem::size_of::<usize>() * 8,
            endian: if cfg!(target_endian = "little") {
                "little"
            } else {
                "big"
            }
            .to_string(),
            sqlite_version: sqlite_version(),
            sqlite_math_functions: sqlite_has_math_functions(conn),
            sqlite_fts5: sqlite_has_fts5(conn),
            compiler_backend: backend_label,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct TimingStats {
    pub iters: usize,
    pub min_us: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
    pub mean_us: f64,
    pub stddev_us: f64,
}

impl TimingStats {
    pub fn from_samples_us(mut samples: Vec<f64>) -> Self {
        if samples.is_empty() {
            return Self::default();
        }
        samples.sort_by(|a, b| a.total_cmp(b));
        let n = samples.len();
        let sum: f64 = samples.iter().sum();
        let mean = sum / (n as f64);
        let var = if n > 1 {
            samples.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / ((n - 1) as f64)
        } else {
            0.0
        };
        let pct = |p: f64| -> f64 {
            let idx = ((p / 100.0) * ((n - 1) as f64)).round() as usize;
            samples[idx.min(n - 1)]
        };
        Self {
            iters: n,
            min_us: samples[0],
            p50_us: pct(50.0),
            p95_us: pct(95.0),
            p99_us: pct(99.0),
            max_us: samples[n - 1],
            mean_us: mean,
            stddev_us: var.sqrt(),
        }
    }
}
