//! `VICTORY_MEM_PROBE=<s>`: every so many seconds, how fast the CPU reads and
//! writes a 64 MB buffer of the PC's memory that the card also sees (made as
//! the title's host copies are), beside the same size of plain memory, with the
//! process's page faults over that time.
//!
//! Runs of the same exe step once from fast to slow, at wall 167-240 s, and
//! never back; at the step the passes over that memory slow about 2.3 times on
//! the card and on the CPU alike. If the shared buffer slows here and the plain
//! one does not, the step is in how the system backs the shared memory.

use std::time::{Duration, Instant};

const SIZE: usize = 64 << 20;

pub(crate) fn start() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    let Some(every) = std::env::var("VICTORY_MEM_PROBE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&s| s > 0)
    else {
        return;
    };
    STARTED.call_once(|| {
        let _ = std::thread::Builder::new()
            .name("victory-mem-probe".into())
            .spawn(move || run(Duration::from_secs(every)));
    });
}

fn faults() -> u64 {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let mut c = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    // SAFETY: our own process and a sized structure.
    unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) };
    u64::from(c.PageFaultCount)
}

/// GB/s to read `p` (a sum of every eighth byte word, so nothing is skipped
/// by the compiler) and then to write it, with the page faults taken.
fn pace(p: *mut u8) -> (f64, f64, u64) {
    let words = SIZE / 8;
    let p = p.cast::<u64>();
    let f0 = faults();
    let t = Instant::now();
    let mut sum = 0u64;
    for i in 0..words {
        // SAFETY: `p` holds SIZE bytes, mapped for the life of the probe.
        sum = sum.wrapping_add(unsafe { p.add(i).read_volatile() });
    }
    let read = t.elapsed().as_secs_f64();
    std::hint::black_box(sum);
    let t = Instant::now();
    for i in 0..words {
        // SAFETY: as above; the probe's own buffer, nobody else reads it.
        unsafe { p.add(i).write_volatile(i as u64) };
    }
    let write = t.elapsed().as_secs_f64();
    let gb = SIZE as f64 / 1e9;
    (gb / read, gb / write, faults() - f0)
}

fn run(every: Duration) {
    let shared = loop {
        if let Some(h) = crate::host::host() {
            break h.shared_buffer(SIZE as u64);
        }
        std::thread::sleep(Duration::from_secs(1));
    };
    let Some((_buffer, mapped)) = shared else {
        tracing::warn!("VICTORY_MEM_PROBE: no shared buffer");
        return;
    };
    let mut plain = vec![1u64; SIZE / 8];
    let start = Instant::now();
    let mut last = faults();
    loop {
        std::thread::sleep(every);
        let (sr, sw, sf) = pace(mapped);
        let (pr, pw, pf) = pace(plain.as_mut_ptr().cast());
        let now = faults();
        let cpu = {
            // SAFETY: a plain query.
            unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessorNumber() }
        };
        tracing::info!(
            "memory probe at {:.0} s (VICTORY_MEM_PROBE): shared with the card read {sr:.2} GB/s, write {sw:.2} GB/s, {sf} faults; \
             plain read {pr:.2} GB/s, write {pw:.2} GB/s, {pf} faults; the process took {} page faults since the last probe; on CPU {cpu}",
            start.elapsed().as_secs_f64(),
            now - last
        );
        last = now;
    }
}
