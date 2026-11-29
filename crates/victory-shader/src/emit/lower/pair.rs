//! The two host waves of one console wave meeting where one may leave or run out
//! (the meetings count arrivals on one LDS dword per console wave, `Lower::meeting_index`).
//!
//! A console wave64 program of a group of several console waves on a host of
//! 32-lane waves runs each console wave as two host waves that meet on their
//! own ([`with_pair_meetings`]): a group barrier would wait for threads of
//! console waves that took another branch. The wait is bounded
//! (`MEETING_POLLS`). What a half does when its bound runs out is what this
//! module changes:
//!
//! - **A half that ran out stops writing.** Before, it went on with the other
//!   half's values from an older meeting, computed from them and stored the
//!   result, through addresses made of them. Now it notes its program for the
//!   host (the root UAV [`SLOT_PAIR_MISSES`], read back by `victory-gpu`'s
//!   `pairmiss`), marks its console wave, and leaves the program, the whole
//!   host wave together. A half that finds its partner marked leaves too. That
//!   group's output is missing for the frame, never stale.
//! - **A half that left is not waited for.** Each console wave counts the
//!   lanes of each half that have left the program (at its end or at the loop
//!   limit's exit); a half with all 32 gone is gone, and its partner does not
//!   wait for it, and reads 0 for what it would have given, as the console
//!   gives for lanes that have left.
//!
//! Both only where [`Lower::pair_safe`]: not in a dispatch counted in threads,
//! whose threads past the count leave before the counts are made.
//!
//! Which programs take the form at all: see `emit::widen` and the ladder in
//! `emit_once`. `VICTORY_WAVE_PAIR=0` leaves the form out, and
//! `VICTORY_WAVE_PAIR_NOT=<hash>,...` keeps the named programs out of it.

use super::*;
use crate::emit::shader::{PAIR_MISS_ENTRIES, SLOT_PAIR_MISSES};

/// Whether the console waves of a group meet through [`Lower::meet_pair`] at
/// all: on unless `VICTORY_WAVE_PAIR=0`.
pub(crate) fn pair_on() -> bool {
    #[cfg(test)]
    if let Some(on) = TEST_WAVE_PAIR.get() {
        return on;
    }
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_WAVE_PAIR").is_none_or(|v| v != "0"))
}

#[cfg(test)]
thread_local! {
    /// A test's choice for [`pair_on`], for its thread only.
    pub(crate) static TEST_WAVE_PAIR: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

thread_local! {
    /// Whether the program being translated on this thread is kept out of
    /// the pair form ([`keep_out`]).
    static KEPT_OUT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The program being translated on this thread, by [`program_key`]
    /// (`emit::translate` sets it): what a run-out is noted by.
    pub(crate) static PROGRAM_KEY: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Whether the program being translated may take the pair form: the switch on
/// and the program not named by `VICTORY_WAVE_PAIR_NOT`.
pub(crate) fn pair_allowed() -> bool {
    pair_on() && !KEPT_OUT.get()
}

/// `VICTORY_WAVE_PAIR_NOT=<hash>,...`: the programs, by the 16 hex digits of
/// their container's hash the layer's log names them by (or a prefix), that
/// skip the pair form and are refused or translated otherwise, as without it.
/// For a program whose halves still run out: both live, meeting a different
/// number of times, which no bound makes right. Sets the choice for the
/// container being translated on this thread.
pub(crate) fn keep_out(container: &[u8]) {
    static LIST: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let list = LIST.get_or_init(|| std::env::var("VICTORY_WAVE_PAIR_NOT").unwrap_or_default());
    KEPT_OUT.set(listed(list, container));
}

/// Whether `list` (hashes or prefixes, split by commas, semicolons or spaces)
/// names `container` by its hash as the layer's log gives it. Pure, for
/// testing.
pub(crate) fn listed(list: &str, container: &[u8]) -> bool {
    let mut names = list.split([',', ' ', ';']).map(str::trim).filter(|h| !h.is_empty()).peekable();
    if names.peek().is_none() {
        return false;
    }
    let hash = blake3::hash(container).to_hex();
    names.any(|h| hash.starts_with(h.to_lowercase().as_str()))
}

/// The LDS dwords per console wave this module adds past the counters and the
/// exchange buffers: the lanes of each half that have left, and the mark of a
/// pair that ran out.
pub(super) const AREA_DWORDS: u32 = 3;

impl Lower<'_> {
    /// The LDS dword `k` of this console wave's area (0 and 1 the halves'
    /// counts of lanes that left, 2 the mark): made in the entry block.
    fn area_ptr(&mut self, k: V) -> V {
        let first = self.pairs.expect("console waves meeting on their own");
        let e = self.s.entry;
        let thread = self.console_thread();
        let six = self.s.m.i32(6);
        let wave = self.s.m.bin(e, Bin::LShr, thread, six);
        let width = self.s.m.i32(AREA_DWORDS);
        let at = self.s.m.bin(e, Bin::Mul, wave, width);
        let base = self.s.m.i32(first + 9 * self.pair_waves);
        let at = self.s.m.bin(e, Bin::Add, at, base);
        let at = self.s.m.bin(e, Bin::Add, at, k);
        let lds = self.s.lds();
        self.s.m.element(e, lds, at)
    }

    /// This thread's half of its console wave (0, 1) and the other (made in
    /// the entry block).
    fn pair_halves(&mut self) -> (V, V) {
        let e = self.s.entry;
        let cl = self.console_lane();
        let five = self.s.m.i32(5);
        let half = self.s.m.bin(e, Bin::LShr, cl, five);
        let one = self.s.m.i32(1);
        let other = self.s.m.bin(e, Bin::Xor, half, one);
        (half, other)
    }

    /// Before the entry block's group barrier: this thread zeroes the area's
    /// dword of its number (the last one for the threads past them), so that
    /// every count starts at 0 and nothing else has to be waited for.
    pub(super) fn pair_zero(&mut self, e: usize) {
        let Some(first) = self.pairs else { return };
        let i32t = self.s.t.i32;
        let flat = self.s.op(e, "flattenedThreadIdInGroup.i32", Attr::ReadNone, i32t, 96, &[]);
        let dwords = AREA_DWORDS * self.pair_waves;
        let last = self.s.m.i32(dwords - 1);
        let past = self.s.m.cmp(e, pred::IUGT, flat, last);
        let n = self.s.m.select(e, past, last, flat);
        let base = self.s.m.i32(first + 9 * self.pair_waves);
        let at = self.s.m.bin(e, Bin::Add, base, n);
        let lds = self.s.lds();
        let ptr = self.s.m.element(e, lds, at);
        let zero = self.s.m.i32(0);
        self.s.m.store(e, ptr, zero);
    }

    /// A lane leaves the program in `block` (its end, or the loop limit's
    /// exit): its half has one lane fewer. With all 32 gone, the other half
    /// stops waiting for it.
    pub(super) fn pair_leave(&mut self, block: usize) {
        if self.pairs.is_none() || !self.pair_safe {
            return;
        }
        let (half, _) = self.pair_halves();
        let left = self.area_ptr(half);
        let one = self.s.m.i32(1);
        self.s.m.atomic(block, Rmw::Add, left, one);
    }

    /// The other half has no lane in the program any more: read in `at`, the
    /// same in every lane of the host wave.
    fn other_gone(&mut self, at: usize) -> V {
        let (_, other) = self.pair_halves();
        let left = self.area_ptr(other);
        let i32t = self.s.t.i32;
        let n = self.s.m.load(at, left);
        let n = self.s.op(at, "waveReadLaneFirst.i32", Attr::NoUnwind, i32t, 118, &[n]);
        let all = self.s.m.i32(32);
        self.s.m.cmp(at, pred::IUGE, n, all)
    }

    /// `value` as one half gave it, where it is the half `owner`'s (0, 1) and
    /// the other half did not meet: 0, as the console gives for lanes that have
    /// left. `absent` is what [`Self::meet`] returned. In [`Self::cur`].
    pub(super) fn zero_if_absent(&mut self, absent: Option<V>, owner: V, value: V) -> V {
        let Some(absent) = absent else { return value };
        let c = self.cur;
        let (_, other) = self.pair_halves();
        let theirs = self.s.m.cmp(c, pred::EQ, owner, other);
        let zero = self.s.m.i32(0);
        let drop = self.s.m.bin(c, Bin::And, absent, theirs);
        self.s.m.select(c, drop, zero, value)
    }

    /// The two host waves of this thread's console wave meet, as they are to
    /// when their group is several console waves: the wave's first lane
    /// counts it in on the console wave's LDS counter (two a meeting), and the
    /// wave reads the counter (one load every lane shares, behind a fence so
    /// that it is read again) until it reaches the next even number, at most
    /// `MEETING_POLLS` times. The code after it is in a new block
    /// ([`Self::cur`]).
    ///
    /// Where [`Self::pair_safe`], the wait ends early when the other half has
    /// left (all its lanes) or is marked, and what a half does when its polls
    /// run out is [`the module's`](self). Returns whether the other half was
    /// not met because it had left: what it wrote for this meeting is old and
    /// is read as 0 ([`Self::zero_if_absent`]).
    pub(super) fn meet_pair(&mut self) -> Option<V> {
        let (i1t, i32t, void) = (self.s.t.i1, self.s.t.i32, self.s.t.void);
        let fence = self.s.m.i32(8);
        let head = self.cur;
        self.s.op(head, "barrier", Attr::NoDuplicate, void, 80, &[fence]);
        if crate::emit::group_sync() == 0 {
            return None;
        }
        let safe = self.pair_safe;
        let index = self.meeting_index();
        let lds = self.s.lds();
        let ptr = self.s.m.element(head, lds, index);
        let (zero, one) = (self.s.m.i32(0), self.s.m.i32(1));
        // (one lane of the host wave counts it in; every lane learns what it found)
        let first = self.s.op(head, "waveIsFirstLane", Attr::NoUnwind, i1t, 110, &[]);
        self.s.flags |= flags::WAVE_OPS;
        // (a half that had left before this meeting is not met by it)
        let gone_before = if safe { Some(self.other_gone(head)) } else { None };
        let at = self.begin_guarded(Some(first));
        let old = self.s.m.atomic(self.cur, Rmw::Add, ptr, one);
        let none = self.s.m.undef(i32t);
        let old = self.end_guarded(at, &[(old, none)])[0];
        let c = self.cur;
        let old = self.s.op(c, "waveReadLaneFirst.i32", Attr::NoUnwind, i32t, 118, &[old]);
        let (even, two) = (self.s.m.i32(!1u32), self.s.m.i32(2));
        let base = self.s.m.bin(c, Bin::And, old, even);
        let target = self.s.m.bin(c, Bin::Add, base, two);
        let (my_left, mark) = if safe {
            let (half, _) = self.pair_halves();
            let k2 = self.s.m.i32(2);
            (Some(self.area_ptr(half)), Some(self.area_ptr(k2)))
        } else {
            (None, None)
        };
        let (wait, done) = (self.s.m.new_block(), self.s.m.new_block());
        self.s.m.terminate(c, Term::Br(wait));
        let n = self.s.m.phi(wait, i32t);
        self.s.op(wait, "barrier", Attr::NoDuplicate, void, 80, &[fence]);
        let now = self.s.m.load(wait, ptr);
        let now = self.s.op(wait, "waveReadLaneFirst.i32", Attr::NoUnwind, i32t, 118, &[now]);
        let short = self.s.m.bin(wait, Bin::Sub, now, target);
        let early = self.s.m.cmp(wait, pred::SLT, short, zero);
        let n1 = self.s.m.bin(wait, Bin::Add, n, one);
        let limit = self.s.m.i32(MEETING_POLLS);
        let more = self.s.m.cmp(wait, pred::IULT, n1, limit);
        // still waiting: short of the other half, which is neither gone nor marked
        let (waiting, gone, quit) = match mark {
            Some(mark) => {
                let gone = self.other_gone(wait);
                let m = self.s.m.load(wait, mark);
                let m = self.s.op(wait, "waveReadLaneFirst.i32", Attr::NoUnwind, i32t, 118, &[m]);
                let quit = self.s.m.cmp(wait, pred::NE, m, zero);
                let t = self.s.m.bool(true);
                let (not_gone, not_quit) = (self.s.m.bin(wait, Bin::Xor, gone, t), self.s.m.bin(wait, Bin::Xor, quit, t));
                let waiting = self.s.m.bin(wait, Bin::And, early, not_gone);
                let waiting = self.s.m.bin(wait, Bin::And, waiting, not_quit);
                (waiting, Some(gone), Some(quit))
            }
            None => (early, None, None),
        };
        let again = self.s.m.bin(wait, Bin::And, waiting, more);
        self.s.m.terminate(wait, Term::CondBr(again, wait, done));
        self.s.m.set_phi(n, vec![(zero, c), (n1, wait)]);
        self.cur = done;
        let (Some(my_left), Some(mark), Some(gone), Some(quit), Some(gone_before)) =
            (my_left, mark, gone, quit, gone_before)
        else {
            self.s.op(done, "barrier", Attr::NoDuplicate, void, 80, &[fence]);
            return None;
        };
        // not met: the other half left without coming (it had left before this meeting, or
        // while this half waited)
        let (t, never) = (self.s.m.bool(true), self.s.m.bin(done, Bin::And, early, gone));
        let absent = self.s.m.bin(done, Bin::Or, gone_before, never);
        // a half whose polls ran out: its first lane notes the program in `SLOT_PAIR_MISSES`
        // (the only global write, and only then)
        let not_more = self.s.m.bin(done, Bin::Xor, more, t);
        let missed = self.s.m.bin(done, Bin::And, waiting, not_more);
        let note = self.s.m.bin(done, Bin::And, missed, first);
        let (write, after) = (self.s.m.new_block(), self.s.m.new_block());
        self.s.m.terminate(done, Term::CondBr(note, write, after));
        let h = self.s.root_uav_handle(SLOT_PAIR_MISSES);
        let key = PROGRAM_KEY.get();
        let slot = self.s.m.i32(key % PAIR_MISS_ENTRIES * 8);
        let key = self.s.m.i32(key);
        let (iu, mask, align) = (self.s.m.undef(i32t), self.s.m.i8(1), self.s.m.i32(4));
        self.s
            .op(write, "rawBufferStore.i32", Attr::NoUnwind, void, 140, &[h, slot, iu, key, iu, iu, iu, mask, align]);
        let four = self.s.m.i32(4);
        let count = self.s.m.bin(write, Bin::Add, slot, four);
        self.s.op(write, "atomicBinOp.i32", Attr::NoUnwind, i32t, 78, &[h, zero, count, iu, iu, one]);
        self.s.m.terminate(write, Term::Br(after));
        // a pair one of whose halves ran out stores nothing more: this half marks the wave if
        // it ran out, counts all its lanes as gone, and leaves (the whole host wave at once: the
        // values are the same in every lane)
        let leave = self.s.m.bin(after, Bin::Or, missed, quit);
        let (away, cont) = (self.s.m.new_block(), self.s.m.new_block());
        self.s.m.terminate(after, Term::CondBr(leave, away, cont));
        let marks = self.s.m.cast(away, Cast::ZExt, missed, i32t);
        self.s.m.atomic(away, Rmw::Or, mark, marks);
        let all = self.s.m.i32(32);
        self.s.m.store(away, my_left, all);
        self.s.op(away, "barrier", Attr::NoDuplicate, void, 80, &[fence]);
        self.s.m.terminate(away, Term::Ret);
        self.cur = cont;
        self.s.op(cont, "barrier", Attr::NoDuplicate, void, 80, &[fence]);
        Some(absent)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_program_is_kept_out_of_the_pair_form_by_the_hash_the_log_names_it_by() {
        let container = b"not a container, but bytes to hash";
        let hash = blake3::hash(container).to_hex()[..16].to_uppercase();
        assert!(super::listed(&format!("0123456789abcdef, {hash}"), container));
        assert!(super::listed(&hash[..6], container));
        assert!(!super::listed("0123456789abcdef", container));
        assert!(!super::listed(" , ", container));
    }
}