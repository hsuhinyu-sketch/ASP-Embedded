// Diagnostic build only. No I/O until graceful shutdown. One slot per submission.
use std::{
    io::{self, Write},
    sync::{OnceLock, atomic::{AtomicU64, AtomicUsize, Ordering}},
    time::Instant,
};
const MAX: usize = 16384;
static EPOCH: OnceLock<Instant> = OnceLock::new();
static TRACE: OnceLock<Vec<[AtomicU64; 16]>> = OnceLock::new();
static NEXT: AtomicUsize = AtomicUsize::new(0);

pub(super) fn init() {
    EPOCH.get_or_init(Instant::now);
    TRACE.get_or_init(|| (0..MAX).map(|_| Default::default()).collect());
}
pub(super) fn slot() -> usize {
    NEXT.fetch_add(1, Ordering::Relaxed)
}
pub(super) fn ns(t: Instant) -> u64 {
    t.duration_since(*EPOCH.get_or_init(Instant::now)).as_nanos() as u64
}
pub(super) fn now() -> u64 {
    ns(Instant::now())
}
pub(super) fn put(i: usize, k: usize, v: u64) {
    if let Some(row) = TRACE.get().and_then(|t| t.get(i)) {
        row[k].store(v, Ordering::Release);
    }
}
pub(crate) fn dump() -> io::Result<()> {
    let Some(path) = std::env::var_os("ARCH456_TRACE") else { return Ok(()) };
    let n = NEXT.load(Ordering::Acquire);
    if n > MAX { return Err(io::Error::other("trace overflow")); }
    let mut out = io::BufWriter::new(std::fs::File::create_new(path)?);
    for row in TRACE.get().ok_or_else(|| io::Error::other("no trace"))?.iter().take(n) {
        let values = row.each_ref().map(|x| x.load(Ordering::Acquire));
        serde_json::to_writer(&mut out, &values)?;
        writeln!(out)?;
    }
    out.flush()
}
