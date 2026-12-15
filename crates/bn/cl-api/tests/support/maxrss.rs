// Process high-water mark for `hoodi_scale_list`.
//
// Included from the unit test, outside `src/`, so the production-source scan
// does not see `unsafe`. `ru_maxrss` does not fall when a buffer is freed.
// It is bytes on macOS and KiB on Linux.

#[allow(unsafe_code)]
fn high_water_bytes() -> u64 {
    // SAFETY: zeroed `rusage` is valid, `usage` is live, and `getrusage` writes that object.
    let mut usage = unsafe { std::mem::zeroed::<libc::rusage>() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    assert_eq!(rc, 0, "getrusage");
    let rss = u64::try_from(usage.ru_maxrss).expect("ru_maxrss");
    if cfg!(target_os = "linux") {
        rss.saturating_mul(1024)
    } else {
        rss
    }
}
