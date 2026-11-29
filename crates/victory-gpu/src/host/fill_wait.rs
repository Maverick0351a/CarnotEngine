//! Diagnostics, `VICTORY_FILL_WAIT_CHECK=1`: whether the wait for flights
//! a fill under their shader writes stands behind changes the bytes it fills
//! with. The fills of a waiting submission whose source flights may write are
//! read before the wait and again after it; per source, how often they were
//! the same. A fill that never changes across its wait waited for nothing.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use super::{HostList, Step, touches};

pub(super) fn on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_FILL_WAIT_CHECK").is_some_and(|v| v == "1"))
}

/// Longer fills are not read (bytes).
const LONGEST: usize = 0x1000;

/// Fills of `runs` that `written` may change: source, bytes, what is there now.
pub(super) fn before(written: &[(usize, usize)], runs: &[&HostList]) -> Vec<(usize, usize, Vec<u8>)> {
    let mut seen = Vec::new();
    for list in runs {
        for step in &list.deferred().copies {
            if let &Step::Fill(_, src, len, _) = step
                && len <= LONGEST
                && touches(written, src, src + len)
            {
                seen.push((src, len, read(src, len)));
            }
        }
    }
    seen
}

fn read(src: usize, len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    // SAFETY: title memory a fill of a list being submitted reads.
    unsafe { std::ptr::copy_nonoverlapping(src as *const u8, bytes.as_mut_ptr(), len) };
    bytes
}

/// By source and bytes: fills read, the same after the wait, bytes changed.
static SEEN: Mutex<Option<HashMap<(usize, usize), (u64, u64, u64)>>> = Mutex::new(None);

/// After the wait: compares.
pub(super) fn after(seen: Vec<(usize, usize, Vec<u8>)>) {
    if seen.is_empty() {
        return;
    }
    let mut all = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    let all = all.get_or_insert_with(Default::default);
    for (src, len, was) in seen {
        let now = read(src, len);
        let changed = was.iter().zip(&now).filter(|(a, b)| a != b).count() as u64;
        let e = all.entry((src, len)).or_default();
        *e = (e.0 + 1, e.1 + u64::from(changed == 0), e.2 + changed);
    }
}

/// For the frame-rate line: the five read most.
pub(super) fn log(frames: f64) {
    let all = SEEN.lock().unwrap_or_else(|e| e.into_inner()).take().unwrap_or_default();
    if all.is_empty() {
        return;
    }
    let (n, same) = all.values().fold((0, 0), |s, e| (s.0 + e.0, s.1 + e.1));
    let mut most: Vec<_> = all.into_iter().collect();
    most.sort_unstable_by_key(|(_, e)| std::cmp::Reverse(e.0));
    let most: Vec<String> = most
        .into_iter()
        .take(5)
        .map(|((src, len), (n, same, bytes))| format!("{src:#x}+{len:#x} {same} of {n} same ({bytes} bytes changed)"))
        .collect();
    tracing::info!(
        "fills waited for under flights' writes (VICTORY_FILL_WAIT_CHECK), per frame: {:.1} read, {:.1} the same after the wait; {}",
        n as f64 / frames,
        same as f64 / frames,
        most.join(", ")
    );
}
