//! `VICTORY_BARRIER_STATS=1`: what the host list's barriers are, and how many of the title's UAV barriers
//! are provably unnecessary. Diagnostics only: off by default, and then one cached flag read per
//! `ResourceBarrier` call and per dispatch.
//!
//! Every `ResourceBarrier` the layer records goes through [`rb`] (counted by kind). The title's own
//! UAV-type waits (its barriers, enhanced barrier groups and pipeline syncs: the places that record a
//! global or per-resource UAV barrier) and its dispatches are followed per command list by [`Track`].
//!
//! The estimate of redundant UAV barriers, per list, is conservative: a title wait between two
//! dispatches is redundant only if the later dispatch touches nothing the work since the last
//! *needed* wait touched, unless both only read it (reads and writes both count, so
//! read-after-write, write-after-write and write-after-read are all hazards). What a dispatch touches
//! is read from its bindings: the descriptor-table entries its shader names, its root views, and an
//! indirect dispatch's argument and count ranges. Anything else (bindings by title address, shaders
//! that index descriptors dynamically, views over memory the title placed, resources that alias
//! memory) is unknown, and an unknown dispatch, a draw, a copy or the start of a list in between
//! counts the wait as needed.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use windows::Win32::Graphics::Direct3D12::*;

/// Whether `VICTORY_BARRIER_STATS` is on (read once).
#[inline]
pub(crate) fn on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| crate::switch::on("VICTORY_BARRIER_STATS"))
}

const CALLS: usize = 0;
const GLOBAL_UAV: usize = 1;
const RES_UAV: usize = 2;
const TRANSITION: usize = 3;
const ALIASING: usize = 4;
const ENH_CALLS: usize = 5;
const ENH_GLOBAL: usize = 6;
const ENH_BUFFER: usize = 7;
const ENH_TEXTURE: usize = 8;
const DISPATCH_DIRECT: usize = 9;
const DISPATCH_INDIRECT: usize = 10;
const TITLE_WAITS: usize = 11;
const REDUNDANT: usize = 12;
const NEEDED: usize = 13;
const BACK_TO_BACK: usize = 14;
const UNKNOWN_BINDING: usize = 15;
const UNKNOWN_BETWEEN: usize = 16;
const UNKNOWN_END: usize = 17;
const COUNTERS: usize = 18;
/// Run histograms follow the counters: seven buckets each.
const BUCKETS: usize = 7;
const RUNS: usize = COUNTERS;
const RUNS_IF_DROPPED: usize = COUNTERS + BUCKETS;
const SLOTS: usize = COUNTERS + 2 * BUCKETS;

static COUNT: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];

fn add(slot: usize, n: u64) {
    COUNT[slot].fetch_add(n, Relaxed);
}

fn bucket(run: u32) -> usize {
    match run {
        0..=1 => 0,
        2 => 1,
        3..=4 => 2,
        5..=8 => 3,
        9..=16 => 4,
        17..=32 => 5,
        _ => 6,
    }
}

/// Records `barriers` on `list`, counted by kind when the statistics are on.
///
/// # Safety
/// As `ID3D12GraphicsCommandList::ResourceBarrier`.
pub(crate) unsafe fn rb(list: &ID3D12GraphicsCommandList, barriers: &[D3D12_RESOURCE_BARRIER]) {
    if on() {
        add(CALLS, 1);
        for b in barriers {
            match b.Type {
                D3D12_RESOURCE_BARRIER_TYPE_TRANSITION => add(TRANSITION, 1),
                D3D12_RESOURCE_BARRIER_TYPE_ALIASING => add(ALIASING, 1),
                D3D12_RESOURCE_BARRIER_TYPE_UAV => {
                    // SAFETY: the type says which member is set.
                    if unsafe { &b.Anonymous.UAV }.pResource.is_none() {
                        add(GLOBAL_UAV, 1);
                    } else {
                        add(RES_UAV, 1);
                    }
                }
                _ => {}
            }
        }
    }
    // SAFETY: the caller's.
    unsafe { list.ResourceBarrier(barriers) };
}

/// An enhanced `Barrier` call with this many global, buffer and texture barriers.
pub(crate) fn enhanced(globals: usize, buffers: usize, textures: usize) {
    if on() {
        add(ENH_CALLS, 1);
        add(ENH_GLOBAL, globals as u64);
        add(ENH_BUFFER, buffers as u64);
        add(ENH_TEXTURE, textures as u64);
    }
}

/// Something a dispatch touches: a range of title memory, or a host texture.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Key {
    Range(u64, u64),
    Texture(usize),
}

impl Key {
    fn overlaps(self, other: Key) -> bool {
        match (self, other) {
            (Key::Range(a, b), Key::Range(c, d)) => a < d && c < b,
            (Key::Texture(a), Key::Texture(b)) => a == b,
            _ => false,
        }
    }
}

/// What a dispatch reads and writes (`true`: writes).
#[derive(Default)]
pub(crate) struct Access(pub(crate) Vec<(Key, bool)>);

impl Access {
    /// A range of title memory; at least one byte.
    pub(crate) fn range(&mut self, at: u64, len: u64, write: bool) {
        self.0.push((Key::Range(at, at.saturating_add(len.max(1))), write));
    }
}

/// Why a wait could not be judged.
#[derive(Clone, Copy)]
enum Why {
    Binding,
    Between,
    End,
}

/// The title's waits and dispatches in one command list.
pub(crate) struct Track {
    /// What dispatches touched since the last wait found needed.
    pending: Vec<(Key, bool)>,
    /// Work not seen, or a dispatch not understood, since that wait (a new list starts so: what ran before
    /// is unknown).
    unknown: bool,
    /// Title waits since the last dispatch or draw, and whether one of them waits for all resources.
    waiting: u32,
    waiting_global: bool,
    /// Dispatches since the last title wait; and since the last one found needed.
    run: u32,
    run_if_dropped: u32,
}

impl Default for Track {
    fn default() -> Self {
        Track { pending: Vec::new(), unknown: true, waiting: 0, waiting_global: false, run: 0, run_if_dropped: 0 }
    }
}

impl Track {
    /// The title waits for earlier shader writes (all resources, or one).
    pub(crate) fn wait(&mut self, global: bool) {
        add(TITLE_WAITS, 1);
        if self.run > 0 {
            add(RUNS + bucket(self.run), 1);
            self.run = 0;
        }
        self.waiting += 1;
        self.waiting_global |= global;
    }

    /// A dispatch (`None`: what it touches is not known).
    pub(crate) fn dispatch(&mut self, access: Option<Access>, indirect: bool) {
        add(if indirect { DISPATCH_INDIRECT } else { DISPATCH_DIRECT }, 1);
        if self.waiting > 0 {
            match &access {
                None => self.settle(Some(Why::Binding)),
                Some(_) if self.unknown => self.settle(Some(Why::Between)),
                Some(a) => {
                    let conflict = a.0.iter().any(|&(k, w)| self.pending.iter().any(|&(p, pw)| (w || pw) && k.overlaps(p)));
                    if conflict {
                        self.settle(None);
                    } else {
                        add(REDUNDANT, u64::from(self.waiting));
                        self.waiting = 0;
                    }
                }
            }
        }
        self.run += 1;
        self.run_if_dropped += 1;
        match access {
            Some(a) => {
                for (k, w) in a.0 {
                    match self.pending.iter_mut().find(|(p, _)| *p == k) {
                        Some(p) => p.1 |= w,
                        None => self.pending.push((k, w)),
                    }
                }
                // Too many to follow: from here on, unknown.
                if self.pending.len() > 512 {
                    self.pending.clear();
                    self.unknown = true;
                }
            }
            None => self.unknown = true,
        }
    }

    /// Work other than a dispatch that may touch anything (a draw, a copy).
    pub(crate) fn other_work(&mut self) {
        if self.waiting > 0 {
            self.settle(Some(Why::Between));
        }
        self.unknown = true;
    }

    /// The waits since the last dispatch are over: the first is needed (`why`: not provably, and for what
    /// reason), the others repeat it.
    fn settle(&mut self, why: Option<Why>) {
        let n = u64::from(self.waiting);
        match why {
            None => add(NEEDED, 1),
            Some(Why::Binding) => add(UNKNOWN_BINDING, 1),
            Some(Why::Between) => add(UNKNOWN_BETWEEN, 1),
            Some(Why::End) => add(UNKNOWN_END, 1),
        }
        add(BACK_TO_BACK, n - 1);
        if self.waiting_global {
            self.pending.clear();
            self.unknown = false;
        }
        if self.run_if_dropped > 0 {
            add(RUNS_IF_DROPPED + bucket(self.run_if_dropped), 1);
            self.run_if_dropped = 0;
        }
        self.waiting = 0;
        self.waiting_global = false;
    }
}

impl Drop for Track {
    fn drop(&mut self) {
        if !on() {
            return;
        }
        if self.waiting > 0 {
            self.settle(Some(Why::End));
        }
        if self.run > 0 {
            add(RUNS + bucket(self.run), 1);
        }
        if self.run_if_dropped > 0 {
            add(RUNS_IF_DROPPED + bucket(self.run_if_dropped), 1);
        }
    }
}

/// The line of the frame-rate report: since the last, per frame.
pub(crate) fn log(frames: f64) {
    if !on() {
        return;
    }
    let c: Vec<f64> = COUNT.iter().map(|c| c.swap(0, Relaxed) as f64 / frames).collect();
    let hist = |at: usize| {
        const NAMES: [&str; BUCKETS] = ["1", "2", "3-4", "5-8", "9-16", "17-32", "33+"];
        (0..BUCKETS).map(|i| format!("{}:{:.1}", NAMES[i], c[at + i])).collect::<Vec<_>>().join(" ")
    };
    tracing::info!(
        "barrier stats per frame (VICTORY_BARRIER_STATS=1): ResourceBarrier calls {:.0} with barriers: global UAV {:.0}, \
         per-resource UAV {:.0}, transition {:.0}, aliasing {:.0}; enhanced Barrier calls {:.0} with global {:.0}, buffer {:.0}, \
         texture {:.0}; dispatches {:.0} direct + {:.0} indirect; title UAV-type waits (barrier, barrier group, pipeline sync) \
         {:.0}: redundant {:.0} (the next dispatch touches nothing the dispatches since the last needed wait touched, unless \
         both only read it; hazards counted: read after write, write after write, write after read), needed {:.0} (it does), \
         unknown {:.0} bindings + {:.0} draw/copy/list start between + {:.0} at list end (counted as needed), back-to-back \
         repeats of a needed wait {:.0}; dispatches per run with no title wait between: [{}]; if redundant waits were \
         dropped: [{}]; unknown = by-address, dynamically indexed or placed views; host-made waits (clamp passes, copies) \
         are in the counts but not judged",
        c[CALLS],
        c[GLOBAL_UAV],
        c[RES_UAV],
        c[TRANSITION],
        c[ALIASING],
        c[ENH_CALLS],
        c[ENH_GLOBAL],
        c[ENH_BUFFER],
        c[ENH_TEXTURE],
        c[DISPATCH_DIRECT],
        c[DISPATCH_INDIRECT],
        c[TITLE_WAITS],
        c[REDUNDANT],
        c[NEEDED],
        c[UNKNOWN_BINDING],
        c[UNKNOWN_BETWEEN],
        c[UNKNOWN_END],
        c[BACK_TO_BACK],
        hist(RUNS),
        hist(RUNS_IF_DROPPED),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch(at: u64, write: bool) -> Option<Access> {
        let mut a = Access::default();
        a.range(at, 16, write);
        Some(a)
    }

    fn counter(slot: usize) -> u64 {
        COUNT[slot].load(Relaxed)
    }

    #[test]
    fn a_wait_before_unrelated_dispatches_is_redundant_and_before_a_reader_of_a_write_needed() {
        let (r0, n0, u0) = (counter(REDUNDANT), counter(NEEDED), counter(UNKNOWN_BETWEEN));
        let mut t = Track::default();
        // The list's start is unknown: the first wait is not judged redundant.
        t.wait(true);
        t.dispatch(touch(0, true), false);
        assert_eq!(counter(UNKNOWN_BETWEEN) - u0, 1);
        // Reads of something else: redundant.
        t.wait(true);
        t.dispatch(touch(1000, false), false);
        assert_eq!(counter(REDUNDANT) - r0, 1);
        // Reads what the first dispatch wrote, with the redundant wait left out meanwhile: needed.
        t.wait(true);
        t.dispatch(touch(8, false), false);
        assert_eq!(counter(NEEDED) - n0, 1);
        // Two reads of one thing need no wait between them.
        t.wait(true);
        t.dispatch(touch(8, false), false);
        assert_eq!(counter(REDUNDANT) - r0, 2);
    }
}
