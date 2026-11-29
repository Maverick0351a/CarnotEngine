//! The title's buffer copies, done on the card at their place in the list
//! (`VICTORY_COPIES_IN_PLACE`, on by default; `0`: all at submission, on the
//! CPU, as before).
//!
//! A buffer copy was done in title memory when its list was submitted, before
//! any draw of the submission ran, and the host copies refreshed after it.
//! That is another order than the list's: draws ahead of the copy read what
//! it put; of two copies to the same bytes with a draw behind each, both
//! draws read the second; a source that a dispatch of the same submission
//! writes first was read as it was before it; and a destination the
//! submissions in the air still read changed under them (where its host copy
//! has one side only, `crate::shadow::card_all`).
//!
//! Now the list copies, in the destination's host copy: out of the source's
//! host copy where shaders write that one, else out of upload memory of the
//! list that takes the source's bytes when the list is submitted (a source
//! shaders never wrote is the title's CPU's, or a copy's put there earlier in
//! the submission). What is written there is a shader's write from then on:
//! the bytes are declared, and what the card made of them is put into title
//! memory before the title is told of the submission.
//!
//! Title memory takes the copy at submission as well, as it did: fills of
//! upload memory, textures and host copies that lie over the same bytes read
//! it there. The reference of the destination's host copy takes the same
//! bytes ([`Shadow::placed_copy`]), so what the landing finds is what the card
//! made of them afterwards (a counter copied to zero and counted up; a source
//! that a shader wrote in between), and nothing is sent up over it. Where
//! flights in the air may write the source or the destination this is left to
//! the landing: what they wrote is not in title memory yet, and what they
//! will put there must not stand over this copy's bytes. If a step of the
//! submission reads the destination on the CPU, it waits for them instead
//! ([`Placed::waits`]).
//!
//! Copies to memory that has no host copy yet are done as before: nothing on
//! the card has read or written it. So are those of more than 8 MiB out of
//! memory shaders do not write (streaming). With `VICTORY_BVH_SIZE_COPY=1`,
//! a small one out of the ray-tracing builder's compacted sizes is done when
//! its list has run instead ([`late_size_copy`]).

use super::*;
use crate::shadow::Shadow;

pub(super) fn on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_COPIES_IN_PLACE").is_none_or(|v| v != "0"))
}

/// The most bytes copied out of memory shaders do not write.
const MOST: usize = 8 << 20;

/// Since the last frame-rate line: copies at their place, their bytes, those
/// out of a host copy, texture copies out of one, and fills that took a
/// copy's bytes ([`forwards`]).
pub(super) static STATS: [std::sync::atomic::AtomicU64; 5] = [const { std::sync::atomic::AtomicU64::new(0) }; 5];

/// Constants read on the card directly from a placed copy's host copy.
pub(super) static CONSTANTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Whether constant buffers reading bytes written earlier in the same list by
/// [`HostList::place_copy`] are snapshotted on the GPU (`VICTORY_PLACED_CONSTANTS=0`: off).
fn placed_constants() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| on() && std::env::var_os("VICTORY_PLACED_CONSTANTS").is_none_or(|v| v != "0"))
}

/// Sub-mode bitflags for `VICTORY_NARROW_BARRIERS` (off by default).
///
/// Accepts `1`/`all`/`on`/`true` to enable all paths, `0`/`off`/`false`/`none`
/// (or empty/unset) to disable, or a comma-separated combination of
/// `place`, `groups`, `legacy`, and `sync` to isolate individual paths.
const NARROW_PLACE: u8 = 1 << 0;
const NARROW_GROUPS: u8 = 1 << 1;
const NARROW_LEGACY: u8 = 1 << 2;
const NARROW_SYNC: u8 = 1 << 3;
const NARROW_ALL: u8 = NARROW_PLACE | NARROW_GROUPS | NARROW_LEGACY | NARROW_SYNC;

fn parse_narrow_barriers(raw: Option<&str>) -> u8 {
    let Some(raw) = raw else {
        return 0;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("0")
        || trimmed.eq_ignore_ascii_case("off")
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return 0;
    }
    if trimmed == "1"
        || trimmed.eq_ignore_ascii_case("all")
        || trimmed.eq_ignore_ascii_case("on")
        || trimmed.eq_ignore_ascii_case("true")
    {
        return NARROW_ALL;
    }
    let mut mask = 0u8;
    for token in trimmed.split([',', '+']) {
        match token.trim().to_ascii_lowercase().as_str() {
            "place" => mask |= NARROW_PLACE,
            "groups" => mask |= NARROW_GROUPS,
            "legacy" => mask |= NARROW_LEGACY,
            "sync" => mask |= NARROW_SYNC,
            "all" | "1" => mask |= NARROW_ALL,
            _ => {}
        }
    }
    mask
}

/// Active sub-mode bitmask for `VICTORY_NARROW_BARRIERS`.
pub(crate) fn narrow_mask() -> u8 {
    static MASK: OnceLock<u8> = OnceLock::new();
    *MASK.get_or_init(|| {
        let raw = std::env::var("VICTORY_NARROW_BARRIERS").ok();
        parse_narrow_barriers(raw.as_deref())
    })
}

/// Whether placed-copy barriers in `place.rs` are narrowed (`place` sub-mode).
pub(crate) fn narrow_place() -> bool {
    narrow_mask() & NARROW_PLACE != 0
}

/// Whether enhanced `Barrier()` groups in `list.rs`/`list/thin.rs` are narrowed (`groups` sub-mode).
pub(crate) fn narrow_groups() -> bool {
    narrow_mask() & NARROW_GROUPS != 0
}

/// Whether legacy buffer `ResourceBarrier` calls in `list.rs` are narrowed (`legacy` sub-mode).
pub(crate) fn narrow_legacy() -> bool {
    narrow_mask() & NARROW_LEGACY != 0
}

/// Whether console pipeline `sync()` calls in `list.rs` are narrowed (`sync` sub-mode).
pub(crate) fn narrow_sync() -> bool {
    narrow_mask() & NARROW_SYNC != 0
}

/// Since the last frame-rate line (when `VICTORY_NARROW_BARRIERS` is enabled):
/// `[0]` place buffer barriers narrowed,
/// `[1..4]` enhanced barrier groups (skipped, narrowed, global fallback),
/// `[4..7]` legacy buffer barriers (skipped, narrowed, global fallback),
/// `[7..9]` pipeline syncs (skipped, global).
pub(crate) static NARROW_STATS: [std::sync::atomic::AtomicU64; 9] = [const { std::sync::atomic::AtomicU64::new(0) }; 9];

pub(super) fn log_narrow(frames: f64) {
    let mask = narrow_mask();
    if mask == 0 {
        return;
    }
    let s: Vec<f64> = NARROW_STATS.iter().map(|c| c.swap(0, Ordering::Relaxed) as f64 / frames).collect();
    tracing::info!(
        "narrow barriers per frame (VICTORY_NARROW_BARRIERS mask={mask:#x}): place {:.1} narrowed; groups {:.1} skipped, {:.1} narrowed, {:.1} global; \
         legacy_buf {:.1} skipped, {:.1} narrowed, {:.1} global; sync {:.1} skipped, {:.1} global",
        s[0],
        s[1],
        s[2],
        s[3],
        s[4],
        s[5],
        s[6],
        s[7],
        s[8],
    );
}

/// Whether the host D3D12 device supports Enhanced Barriers (`Options12`).
pub(crate) fn enhanced_barriers(host: &Host) -> bool {
    static ENHANCED: OnceLock<bool> = OnceLock::new();
    *ENHANCED.get_or_init(|| {
        let mut o = D3D12_FEATURE_DATA_D3D12_OPTIONS12::default();
        // SAFETY: a feature structure of its size.
        let known = unsafe {
            host.device.CheckFeatureSupport(
                D3D12_FEATURE_D3D12_OPTIONS12,
                (&raw mut o).cast(),
                size_of::<D3D12_FEATURE_DATA_D3D12_OPTIONS12>() as u32,
            )
        };
        known.is_ok() && o.EnhancedBarriersSupported.as_bool()
    })
}

/// Emits enhanced buffer barriers scoped only to `barriers`.
///
/// # Safety
/// `list` is open; every resource inside `barriers` is live for the list's run.
unsafe fn buffer_barriers(list: &ID3D12GraphicsCommandList, barriers: &[D3D12_BUFFER_BARRIER]) -> bool {
    let Ok(list7) = list.cast::<ID3D12GraphicsCommandList7>() else {
        return false;
    };
    let group = [D3D12_BARRIER_GROUP {
        Type: D3D12_BARRIER_TYPE_BUFFER,
        NumBarriers: barriers.len() as u32,
        Anonymous: D3D12_BARRIER_GROUP_0 {
            pBufferBarriers: barriers.as_ptr(),
        },
    }];
    // SAFETY: caller guarantees open list and live buffer resources.
    unsafe { list7.Barrier(&group) };
    NARROW_STATS[0].fetch_add(barriers.len() as u64, Ordering::Relaxed);
    true
}

fn buf_barrier(
    resource: &ID3D12Resource,
    sync_before: D3D12_BARRIER_SYNC,
    sync_after: D3D12_BARRIER_SYNC,
    access_before: D3D12_BARRIER_ACCESS,
    access_after: D3D12_BARRIER_ACCESS,
) -> D3D12_BUFFER_BARRIER {
    D3D12_BUFFER_BARRIER {
        SyncBefore: sync_before,
        SyncAfter: sync_after,
        AccessBefore: access_before,
        AccessAfter: access_after,
        pResource: std::mem::ManuallyDrop::new(Some(resource.clone())),
        Offset: 0,
        Size: u64::MAX,
    }
}

/// Releases the cloned COM pointers held inside `ManuallyDrop` entries of `barriers`.
fn drop_buf_barriers(barriers: &mut [D3D12_BUFFER_BARRIER]) {
    for b in barriers {
        // SAFETY: each entry was created with `ManuallyDrop::new(Some(resource.clone()))` once.
        unsafe { std::mem::ManuallyDrop::drop(&mut b.pResource) };
    }
}

/// What the CPU does at submission for a copy at its place in a list.
pub(super) struct Placed {
    pub(super) dst: usize,
    pub(super) src: usize,
    pub(super) len: usize,
    /// The destination's host copy.
    pub(super) shadow: std::sync::Arc<Shadow>,
    /// Upload memory the list copies from, to be given the source's bytes.
    from: Option<usize>,
}

impl Placed {
    /// Whether flights that write `written` are waited for.
    pub(super) fn waits(&self, written: &[(usize, usize)]) -> Waits {
        let source = touches(written, self.src, self.src + self.len);
        if source && self.from.is_some() {
            return Waits::Yes;
        }
        match source || touches(written, self.dst, self.dst + self.len) {
            true => Waits::ForReaders,
            false => Waits::No,
        }
    }

    /// At submission, in the order of the steps: the list's upload memory
    /// takes the source's bytes and, if `free` (no flight in the air may write
    /// source or destination), title memory at the destination does. Gives
    /// the bytes if it took them (always if `keep`), and whether title memory
    /// holds them.
    pub(super) fn prepare(&self, free: bool, keep: bool) -> Option<(Vec<u8>, bool)> {
        if !free && self.from.is_none() && !keep {
            return None;
        }
        let mut bytes = vec![0u8; self.len];
        // (What is not there reads as zeros, as any copy's source.)
        copy_mapped(bytes.as_mut_ptr(), self.src as *const u8, self.len, false);
        if let Some(to) = self.from {
            // SAFETY: the list's own upload memory of that many bytes.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), to as *mut u8, self.len) };
        }
        if !free {
            return Some((bytes, false));
        }
        copy_mapped(self.dst as *mut u8, bytes.as_ptr(), self.len, true);
        crate::watch::wrote(self.dst, self.len);
        // Title memory that is not all there was left alone.
        let mut there = vec![0u8; self.len];
        let held = read_into(self.dst as *const u8, &mut there) && there == bytes;
        Some((bytes, held))
    }
}

/// Whether a copy waits for flights before its submission is prepared: not;
/// yes, as it takes a source on the CPU that they may write; or only if
/// another step of the submission reads its destination on the CPU.
pub(super) enum Waits {
    No,
    ForReaders,
    Yes,
}

/// Whether a step of `runs` reads one of `ranges` on the CPU (fills of
/// `forwards` read a copy's bytes instead).
pub(super) fn read_by(runs: &[&HostList], mut ranges: Vec<(usize, usize)>, forwards: &[Forward]) -> bool {
    join_ranges(&mut ranges, []);
    runs.iter().enumerate().any(|(n, list)| {
        list.deferred().copies.iter().enumerate().any(|(i, step)| match step {
            &Step::Copy(_, src, len) => touches(&ranges, src, src + len),
            &Step::Fill(_, src, len, _) => !forwarded(forwards, n, i) && touches(&ranges, src, src + len),
            Step::Texture(staging) => {
                let (at, len) = staging.memory();
                touches(&ranges, at, at + len)
            }
            &Step::Plane((at, len), _) => touches(&ranges, at, at.saturating_add(len)),
            Step::Host(_, (from, to)) => touches(&ranges, *from, *to),
            Step::Placed(p) => p.from.is_some() && touches(&ranges, p.src, p.src + p.len),
            _ => false,
        })
    })
}

/// Fills of upload memory that read only bytes an earlier copy at its place
/// in the submission put take the bytes the copy took at submission
/// (`VICTORY_FORWARD_PLACED=1`; off by default: from title memory, as
/// before). From title memory such a fill waited for flights that may write
/// the copy's destination, although the copy stands over what they write
/// (two of the three longest waits in one run). A copy out of a host copy
/// counts where no flight may write its source: title memory there is what
/// the wait would have found.
pub(super) fn forward_on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_FORWARD_PLACED").is_some_and(|v| v == "1"))
}

/// A fill that takes its bytes from a copy at its place: each by its list's
/// place in the submission and its own in the list; `at`, where in the copy
/// the fill's bytes begin.
pub(super) struct Forward {
    pub(super) fill: (usize, usize),
    pub(super) copy: (usize, usize),
    pub(super) at: usize,
}

/// The fills of `runs` that read only what a copy at its place put in front
/// of them, with no step between that writes there. `written`: what flights
/// may write.
pub(super) fn forwards(written: &[(usize, usize)], runs: &[&HostList]) -> Vec<Forward> {
    let mut found = Vec::new();
    if !on() || !forward_on() {
        return found;
    }
    let mut standing = Standing::default();
    for (n, list) in runs.iter().enumerate() {
        for (i, step) in list.deferred().copies.iter().enumerate() {
            match step {
                &Step::Fill(_, src, len, _) => found.extend(standing.fill((n, i), src, len)),
                &Step::Copy(dst, _, len) => standing.written(dst, len),
                Step::Placed(p) => {
                    let known = p.from.is_some() || !touches(written, p.src, p.src + p.len);
                    standing.copy((n, i), p.dst, p.len, known);
                }
                Step::Run(_) => standing.0.clear(),
                _ => {}
            }
        }
    }
    found
}

/// Copies at their place whose bytes stand, in the order of the steps:
/// destination, its end, the copy.
#[derive(Default)]
struct Standing(Vec<(usize, usize, (usize, usize))>);

impl Standing {
    fn written(&mut self, dst: usize, len: usize) {
        self.0.retain(|s| !(s.0 < dst + len && dst < s.1));
    }

    /// `known`: its bytes are known at submission.
    fn copy(&mut self, copy: (usize, usize), dst: usize, len: usize, known: bool) {
        self.written(dst, len);
        if known && len > 0 {
            self.0.push((dst, dst + len, copy));
        }
    }

    fn fill(&self, fill: (usize, usize), src: usize, len: usize) -> Option<Forward> {
        let &(dst, _, copy) = self.0.iter().find(|s| len > 0 && s.0 <= src && src + len <= s.1)?;
        Some(Forward { fill, copy, at: src - dst })
    }
}

/// Whether step `i` of the `n`th list is a fill of `forwards`.
pub(super) fn forwarded(forwards: &[Forward], n: usize, i: usize) -> bool {
    forwards.iter().any(|f| f.fill == (n, i))
}

/// Everything recorded so far is done, and seen, before what follows.
///
/// # Safety
/// An open list.
unsafe fn wait_for_all(host: &Host, list: &ID3D12GraphicsCommandList) {
    let enhanced = enhanced_barriers(host);
    // SAFETY: the caller's.
    unsafe {
        if enhanced && let Ok(list) = list.cast::<ID3D12GraphicsCommandList7>() {
            let all = [D3D12_GLOBAL_BARRIER {
                SyncBefore: D3D12_BARRIER_SYNC_ALL,
                SyncAfter: D3D12_BARRIER_SYNC_ALL,
                AccessBefore: D3D12_BARRIER_ACCESS_COMMON,
                AccessAfter: D3D12_BARRIER_ACCESS_COMMON,
            }];
            crate::barstat::enhanced(1, 0, 0);
            list.Barrier(&[D3D12_BARRIER_GROUP {
                Type: D3D12_BARRIER_TYPE_GLOBAL,
                NumBarriers: 1,
                Anonymous: D3D12_BARRIER_GROUP_0 {
                    pGlobalBarriers: all.as_ptr(),
                },
            }]);
            return;
        }
        let alias = D3D12_RESOURCE_BARRIER {
            Type: D3D12_RESOURCE_BARRIER_TYPE_ALIASING,
            Flags: D3D12_RESOURCE_BARRIER_FLAG_NONE,
            Anonymous: D3D12_RESOURCE_BARRIER_0 {
                Aliasing: std::mem::ManuallyDrop::new(D3D12_RESOURCE_ALIASING_BARRIER {
                    pResourceBefore: std::mem::ManuallyDrop::new(None),
                    pResourceAfter: std::mem::ManuallyDrop::new(None),
                }),
            },
        };
        let uav = D3D12_RESOURCE_BARRIER {
            Type: D3D12_RESOURCE_BARRIER_TYPE_UAV,
            Flags: D3D12_RESOURCE_BARRIER_FLAG_NONE,
            Anonymous: D3D12_RESOURCE_BARRIER_0 {
                UAV: std::mem::ManuallyDrop::new(D3D12_RESOURCE_UAV_BARRIER {
                    pResource: std::mem::ManuallyDrop::new(None),
                }),
            },
        };
        crate::barstat::rb(list, &[alias, uav]);
    }
}

/// The host copy of `[src, src + len)` if shaders write it: what it holds at
/// a place in a list is not what title memory holds at submission.
fn shaders_own(src: usize, len: usize) -> Option<std::sync::Arc<Shadow>> {
    crate::shadow::peek(src as u64, len as u64).filter(|s| owned(s.written(), s.in_place(), s.stores_kept(), by_address_sources()))
}

/// `VICTORY_BVH_SIZE_COPY=1` (off unless asked for): a source that shaders
/// store in by address without declaring it (the ray-tracing structure
/// builder's compacted sizes, which the title copies from where the builder
/// put them to its own structures in the same list) is copied out of its host
/// copy on the card at the copy's place, as a declared one is. Off, such a
/// source counts as the title's CPU's, and the copy takes the bytes title
/// memory has at submission: the sizes from before the builder stored them.
pub(crate) fn by_address_sources() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_BVH_SIZE_COPY").is_some_and(|v| v == "1"))
}

/// Whether a source's host copy is the shaders' ([`shaders_own`]): written by
/// declared shader writes, or (`by_address`, [`by_address_sources`]) stored in
/// by address; never one that is title memory itself. Pure, for testing.
fn owned(written: bool, in_place: bool, stores_kept: bool, by_address: bool) -> bool {
    !in_place && (written || (by_address && stores_kept))
}

/// With [`by_address_sources`]: a copy of at most this many bytes out of a
/// buffer the builder stores in by address, into memory without a host copy,
/// goes behind the list ([`late_size_copy`]).
const LATE_MOST: usize = 64;

/// `VICTORY_BVH_SIZE_COPY=1`: whether a copy that cannot be placed is one of
/// the builder's sizes into memory the card does not hold (the title's own
/// objects, which its CPU reads): then it is done when the list has run, as a
/// bottom-of-pipe write, from title memory, which by then has what the card
/// stored. Otherwise it stays at submission.
pub(crate) fn late_size_copy(dst: usize, src: usize, len: usize) -> bool {
    if !by_address_sources() || len > LATE_MOST {
        return false;
    }
    let dst_copy = crate::shadow::peek(dst as u64, len as u64).is_some_and(|s| !s.in_place());
    let source = crate::shadow::peek(src as u64, len as u64).map(|s| (s.written(), s.in_place(), s.stores_kept()));
    late(true, len, dst_copy, source, || crate::memory::in_size_pages(src as u64, len as u64))
}

/// [`late_size_copy`] of what was found: the switch, the length, whether the
/// destination has a host copy (not in place), the source's host copy
/// (written, in place, stores kept) if it has one, and whether its range lies
/// in the builder's size pages. Pure, for testing.
fn late(on: bool, len: usize, dst_copy: bool, source: Option<(bool, bool, bool)>, in_size_pages: impl FnOnce() -> bool) -> bool {
    if !on || len > LATE_MOST || dst_copy {
        return false;
    }
    match source {
        // (A size the builder stored there comes back with the landing of its
        // list: `crate::memory::small` declares it.)
        None => in_size_pages(),
        Some((written, in_place, kept)) => owned(written, in_place, kept, true),
    }
}

impl HostList {
    /// Copies `len` bytes of title memory at `src` to `dst`, at this place of
    /// the list (see the file). `false` if it is to be done at submission.
    pub(crate) fn place_copy(&self, dst: usize, src: usize, len: usize) -> bool {
        if !on() {
            return false;
        }
        let Some(host) = host() else {
            return false;
        };
        let Some(to) = crate::shadow::peek(dst as u64, len as u64).filter(|s| !s.in_place()) else {
            return false;
        };
        let own = shaders_own(src, len);
        let scratch = match &own {
            Some(_) => None,
            None if len <= MOST => match self.scratch_at(len as u64) {
                Some(scratch) => Some(scratch),
                None => return false,
            },
            None => return false,
        };
        let at = to.offset(dst as u64);
        // What the title's CPU wrote around and under it so far goes first.
        to.refresh(self, dst as u64, len as u64);
        let narrow = narrow_place() && enhanced_barriers(host);
        // SAFETY (both): an open list; live buffers (the list holds the
        // copies and its scratch memory), ranges inside them.
        if narrow {
            let mut pre = Vec::with_capacity(2);
            if let Some(from) = &own {
                if from.buffer.as_raw() == to.buffer.as_raw() {
                    pre.push(buf_barrier(
                        &to.buffer,
                        D3D12_BARRIER_SYNC_ALL,
                        D3D12_BARRIER_SYNC_COPY,
                        D3D12_BARRIER_ACCESS_COMMON,
                        D3D12_BARRIER_ACCESS_COPY_SOURCE,
                    ));
                } else {
                    pre.push(buf_barrier(
                        &from.buffer,
                        D3D12_BARRIER_SYNC_ALL,
                        D3D12_BARRIER_SYNC_COPY,
                        D3D12_BARRIER_ACCESS_COMMON,
                        D3D12_BARRIER_ACCESS_COPY_SOURCE,
                    ));
                    pre.push(buf_barrier(
                        &to.buffer,
                        D3D12_BARRIER_SYNC_ALL,
                        D3D12_BARRIER_SYNC_COPY,
                        D3D12_BARRIER_ACCESS_COMMON,
                        D3D12_BARRIER_ACCESS_COPY_DEST,
                    ));
                }
            } else {
                pre.push(buf_barrier(
                    &to.buffer,
                    D3D12_BARRIER_SYNC_ALL,
                    D3D12_BARRIER_SYNC_COPY,
                    D3D12_BARRIER_ACCESS_COMMON,
                    D3D12_BARRIER_ACCESS_COPY_DEST,
                ));
            }
            let ok = unsafe { buffer_barriers(&self.list, &pre) };
            drop_buf_barriers(&mut pre);
            if !ok {
                unsafe { wait_for_all(host, &self.list) };
            }
        } else {
            unsafe { wait_for_all(host, &self.list) };
        }
        match (&own, &scratch) {
            (Some(from), _) => {
                from.refresh(self, src as u64, len as u64);
                let offset = from.offset(src as u64);
                if from.buffer.as_raw() == to.buffer.as_raw() {
                    let Some(between) = self.between(host, len as u64) else {
                        return false;
                    };
                    unsafe {
                        self.list.CopyBufferRegion(&between, 0, &from.buffer, offset, len as u64);
                        if narrow {
                            let mut mid = [
                                buf_barrier(
                                    &between,
                                    D3D12_BARRIER_SYNC_COPY,
                                    D3D12_BARRIER_SYNC_COPY,
                                    D3D12_BARRIER_ACCESS_COPY_DEST,
                                    D3D12_BARRIER_ACCESS_COPY_SOURCE,
                                ),
                                buf_barrier(
                                    &to.buffer,
                                    D3D12_BARRIER_SYNC_COPY,
                                    D3D12_BARRIER_SYNC_COPY,
                                    D3D12_BARRIER_ACCESS_COPY_SOURCE,
                                    D3D12_BARRIER_ACCESS_COPY_DEST,
                                ),
                            ];
                            let ok = buffer_barriers(&self.list, &mid);
                            drop_buf_barriers(&mut mid);
                            if !ok {
                                crate::barstat::rb(&self.list, &[transition(
                                    &between,
                                    D3D12_RESOURCE_STATE_COPY_DEST,
                                    D3D12_RESOURCE_STATE_COPY_SOURCE,
                                )]);
                                wait_for_all(host, &self.list);
                            }
                        } else {
                            crate::barstat::rb(&self.list, &[transition(&between, D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_COPY_SOURCE)]);
                            wait_for_all(host, &self.list);
                        }
                        self.list.CopyBufferRegion(&to.buffer, at, &between, 0, len as u64);
                    }
                } else {
                    unsafe { self.list.CopyBufferRegion(&to.buffer, at, &from.buffer, offset, len as u64) };
                }
                STATS[2].fetch_add(1, Ordering::Relaxed);
            }
            (None, Some((from, offset, _))) => unsafe {
                self.list.CopyBufferRegion(&to.buffer, at, from, *offset, len as u64);
            },
            (None, None) => return false,
        }
        if narrow {
            let mut post = Vec::with_capacity(2);
            post.push(buf_barrier(
                &to.buffer,
                D3D12_BARRIER_SYNC_COPY,
                D3D12_BARRIER_SYNC_ALL,
                D3D12_BARRIER_ACCESS_COPY_DEST,
                D3D12_BARRIER_ACCESS_COMMON,
            ));
            // Order subsequent writes to `from.buffer` after this copy finishes reading it (WAR).
            if let Some(from) = &own
                && from.buffer.as_raw() != to.buffer.as_raw()
            {
                post.push(buf_barrier(
                    &from.buffer,
                    D3D12_BARRIER_SYNC_COPY,
                    D3D12_BARRIER_SYNC_ALL,
                    D3D12_BARRIER_ACCESS_COPY_SOURCE,
                    D3D12_BARRIER_ACCESS_COMMON,
                ));
            }
            // SAFETY: an open list; live destination (and source) buffers.
            let ok = unsafe { buffer_barriers(&self.list, &post) };
            drop_buf_barriers(&mut post);
            if !ok {
                // SAFETY: an open list.
                unsafe { wait_for_all(host, &self.list) };
            }
        } else {
            // SAFETY: an open list.
            unsafe { wait_for_all(host, &self.list) };
        }
        STATS[0].fetch_add(1, Ordering::Relaxed);
        STATS[1].fetch_add(len as u64, Ordering::Relaxed);
        to.gpu_writes(self, dst as u64, len as u64);
        let mut deferred = self.deferred();
        deferred.placed_written.push((dst, dst + len, to.clone()));
        deferred.copies.push(Step::Placed(Placed {
            dst,
            src,
            len,
            shadow: to,
            from: scratch.map(|s| s.2 as usize),
        }));
        deferred.title_written();
        self.has_placed.store(true, Ordering::Relaxed);
        self.changed_something();
        true
    }

    /// Snapshots `[src, src + len)` on the card when the most recent write to
    /// those bytes in this recording is a [`HostList::place_copy`] that
    /// covers the whole range, returning `(buffer, gpu_address)` in
    /// `D3D12_RESOURCE_STATE_GENERIC_READ`.
    pub(crate) fn place_constant(&self, src: usize, len: usize) -> Option<(ID3D12Resource, u64)> {
        if !placed_constants() || len == 0 || !self.has_placed.load(Ordering::Relaxed) {
            return None;
        }
        let end = src.checked_add(len)?;
        let host = host()?;
        let alloc = (len as u64).next_multiple_of(256);
        let (from, mut cbv_slot) = {
            let mut deferred = self.deferred();
            let mut matched = None;
            for (p_dst, p_end, shadow) in deferred.placed_written.iter().rev() {
                if *p_end <= src || *p_dst >= end {
                    continue;
                }
                if *p_dst <= src && end <= *p_end {
                    let (start, shadow_len) = shadow.span();
                    if !shadow.in_place() && (src as u64) >= start && (end as u64) <= start + shadow_len {
                        matched = Some(shadow.clone());
                    }
                }
                break;
            }
            let from = matched?;
            let slot = match deferred.placed_cbv.as_mut() {
                Some((buf, cap, used)) if *used + alloc <= *cap => {
                    let at = *used;
                    *used += alloc;
                    Some((buf.clone(), at, true))
                }
                _ => None,
            };
            (from, slot)
        };
        if cbv_slot.is_none() {
            let cap = alloc.max(64 << 10);
            let buf = host.uav_buffer(cap)?;
            name(&buf, || "placed constants on the card".into());
            let old = {
                let mut deferred = self.deferred();
                match deferred.placed_cbv.as_mut() {
                    Some((existing, existing_cap, used)) if *used + alloc <= *existing_cap => {
                        let at = *used;
                        *used += alloc;
                        cbv_slot = Some((existing.clone(), at, true));
                        None
                    }
                    _ => {
                        cbv_slot = Some((buf.clone(), 0, false));
                        deferred.placed_cbv.replace((buf, cap, alloc)).map(|(b, _, _)| b)
                    }
                }
            };
            if let Some(old) = old {
                self.keep(&old);
            }
        }
        let (cbv_buf, at, was_used) = cbv_slot?;
        // SAFETY: `self.list` is open; `cbv_buf` is kept alive in `Deferred`
        // until reset, `from` is a live host copy covering `[src, end)`, and
        // `at..at + len` fits in `cbv_buf`.
        unsafe {
            if was_used {
                crate::barstat::rb(&self.list, &[transition(
                    &cbv_buf,
                    D3D12_RESOURCE_STATE_GENERIC_READ,
                    D3D12_RESOURCE_STATE_COPY_DEST,
                )]);
            }
            wait_for_all(host, &self.list);
            self.list.CopyBufferRegion(&cbv_buf, at, &from.buffer, from.offset(src as u64), len as u64);
            crate::barstat::rb(&self.list, &[transition(
                &cbv_buf,
                D3D12_RESOURCE_STATE_COPY_DEST,
                D3D12_RESOURCE_STATE_GENERIC_READ,
            )]);
            let gpu = cbv_buf.GetGPUVirtualAddress() + at;
            CONSTANTS.fetch_add(1, Ordering::Relaxed);
            Some((cbv_buf, gpu))
        }
    }

    /// For a copy of `[src, src + len)` into a texture: a buffer (readable by
    /// copies) that holds what shaders wrote there, at this place of the list.
    /// `None` where shaders do not write it.
    pub(crate) fn place_source(&self, src: usize, len: usize) -> Option<ID3D12Resource> {
        if !on() {
            return None;
        }
        let host = host()?;
        let from = shaders_own(src, len)?;
        let between = self.between(host, len as u64)?;
        from.refresh(self, src as u64, len as u64);
        STATS[3].fetch_add(1, Ordering::Relaxed);
        let narrow = narrow_place() && enhanced_barriers(host);
        // SAFETY: an open list; live buffers, ranges inside them.
        unsafe {
            if narrow {
                let mut pre = [buf_barrier(
                    &from.buffer,
                    D3D12_BARRIER_SYNC_ALL,
                    D3D12_BARRIER_SYNC_COPY,
                    D3D12_BARRIER_ACCESS_COMMON,
                    D3D12_BARRIER_ACCESS_COPY_SOURCE,
                )];
                let ok = buffer_barriers(&self.list, &pre);
                drop_buf_barriers(&mut pre);
                if !ok {
                    wait_for_all(host, &self.list);
                }
                self.list.CopyBufferRegion(&between, 0, &from.buffer, from.offset(src as u64), len as u64);
                let mut post = [
                    buf_barrier(
                        &between,
                        D3D12_BARRIER_SYNC_COPY,
                        D3D12_BARRIER_SYNC_COPY,
                        D3D12_BARRIER_ACCESS_COPY_DEST,
                        D3D12_BARRIER_ACCESS_COPY_SOURCE,
                    ),
                    // Order subsequent writes to `from.buffer` after this copy finishes reading it (WAR).
                    buf_barrier(
                        &from.buffer,
                        D3D12_BARRIER_SYNC_COPY,
                        D3D12_BARRIER_SYNC_ALL,
                        D3D12_BARRIER_ACCESS_COPY_SOURCE,
                        D3D12_BARRIER_ACCESS_COMMON,
                    ),
                ];
                let ok = buffer_barriers(&self.list, &post);
                drop_buf_barriers(&mut post);
                if !ok {
                    crate::barstat::rb(&self.list, &[transition(&between, D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_COPY_SOURCE)]);
                    wait_for_all(host, &self.list);
                }
            } else {
                wait_for_all(host, &self.list);
                self.list.CopyBufferRegion(&between, 0, &from.buffer, from.offset(src as u64), len as u64);
                crate::barstat::rb(&self.list, &[transition(&between, D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_COPY_SOURCE)]);
                wait_for_all(host, &self.list);
            }
        }
        Some(between)
    }

    /// A buffer on the card for this recording alone.
    pub(super) fn between(&self, host: &Host, len: u64) -> Option<ID3D12Resource> {
        let size = uav_pool::uav_bucket_size(len);
        let buffer = uav_pool::take_uav(host, size)?;
        name(&buffer, || "bytes between copies".into());
        self.deferred().between_uavs.push((buffer.clone(), size));
        Some(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::{Forward, Standing};

    #[test]
    fn a_size_copy_goes_behind_its_list_only_when_each_condition_holds() {
        use super::late;
        let yes = || true;
        let no = || false;
        // Switch off.
        assert!(!late(false, 8, false, None, yes));
        // Longer than a size.
        assert!(!late(true, 65, false, None, yes));
        assert!(late(true, 64, false, None, yes));
        // The destination has a host copy (not in place).
        assert!(!late(true, 8, true, None, yes));
        // No source copy: only out of the builder's size pages.
        assert!(!late(true, 8, false, None, no));
        assert!(late(true, 8, false, None, yes));
        // A source copy: the shaders' (written or stores kept), never in place;
        // the size pages are not asked.
        assert!(late(true, 8, false, Some((false, false, true)), no));
        assert!(late(true, 8, false, Some((true, false, false)), no));
        assert!(!late(true, 8, false, Some((false, false, false)), yes));
        assert!(!late(true, 8, false, Some((true, true, true)), yes));
    }

    #[test]
    fn by_address_sources_are_the_shaders_only_when_asked() {
        // (written, in place, stores kept, switch)
        assert!(super::owned(true, false, false, false));
        assert!(!super::owned(true, true, false, false));
        assert!(!super::owned(false, false, true, false));
        assert!(super::owned(false, false, true, true));
        assert!(!super::owned(false, true, true, true));
        assert!(!super::owned(false, false, false, true));
    }

    #[test]
    fn narrow_barriers_submode_parsing() {
        use super::{NARROW_ALL, NARROW_GROUPS, NARROW_LEGACY, NARROW_PLACE, NARROW_SYNC, parse_narrow_barriers};
        assert_eq!(parse_narrow_barriers(None), 0);
        assert_eq!(parse_narrow_barriers(Some("")), 0);
        assert_eq!(parse_narrow_barriers(Some("0")), 0);
        assert_eq!(parse_narrow_barriers(Some("off")), 0);
        assert_eq!(parse_narrow_barriers(Some("none")), 0);
        assert_eq!(parse_narrow_barriers(Some("1")), NARROW_ALL);
        assert_eq!(parse_narrow_barriers(Some("all")), NARROW_ALL);
        assert_eq!(parse_narrow_barriers(Some("place")), NARROW_PLACE);
        assert_eq!(parse_narrow_barriers(Some("groups")), NARROW_GROUPS);
        assert_eq!(parse_narrow_barriers(Some("legacy")), NARROW_LEGACY);
        assert_eq!(parse_narrow_barriers(Some("sync")), NARROW_SYNC);
        assert_eq!(parse_narrow_barriers(Some("place, sync")), NARROW_PLACE | NARROW_SYNC);
        assert_eq!(parse_narrow_barriers(Some("GROUPS+legacy")), NARROW_GROUPS | NARROW_LEGACY);
    }

    /// A fill takes a copy's bytes only if all it reads is that copy's, and
    /// nothing wrote over them in between.
    #[test]
    fn fills_take_the_bytes_of_the_copy_in_front() {
        let found = |s: &Standing, src, len| s.fill((9, 9), src, len).map(|f: Forward| (f.copy, f.at));
        let mut s = Standing::default();
        assert_eq!(found(&s, 2000, 8), None);
        s.copy((0, 1), 2000, 64, true);
        assert_eq!(found(&s, 2000, 64), Some(((0, 1), 0)));
        assert_eq!(found(&s, 2032, 16), Some(((0, 1), 32)));
        assert_eq!(found(&s, 2032, 64), None);
        assert_eq!(found(&s, 1990, 16), None);
        // A later copy over part of it: the bytes there are its.
        s.copy((1, 0), 2040, 8, true);
        assert_eq!(found(&s, 2000, 8), None);
        assert_eq!(found(&s, 2040, 8), Some(((1, 0), 0)));
        // One whose source flights may write.
        s.copy((1, 1), 2040, 8, false);
        assert_eq!(found(&s, 2040, 8), None);
        s.copy((1, 2), 3000, 16, true);
        s.written(3008, 1);
        assert_eq!(found(&s, 3000, 4), None);
    }

    /// What copies with two sides cost to make (ignored: a measurement for
    /// `VICTORY_CARD_ALL`): buffers of 64 KiB on the card and in the PC's
    /// memory.
    #[test]
    #[ignore]
    fn small_buffers_cost() {
        let Some(host) = super::host() else {
            return;
        };
        const N: usize = 1000;
        let used = || host.video_memory().map_or(0, |m| m[1] >> 20);
        let before = used();
        let t = std::time::Instant::now();
        let card: Vec<_> = (0..N).map(|_| host.uav_buffer(1 << 16)).collect();
        let card_us = t.elapsed().as_micros() as f64 / N as f64;
        let after = used();
        let t = std::time::Instant::now();
        let pc: Vec<_> = (0..N).map(|_| host.shared_buffer(1 << 16)).collect();
        let pc_us = t.elapsed().as_micros() as f64 / N as f64;
        println!(
            "{N} buffers of 64 KiB: on the card {card_us:.0} us each, {} MB of its memory; in the PC's memory {pc_us:.0} us each",
            after.saturating_sub(before)
        );
        drop((card, pc));
    }

    #[test]
    fn place_constant_reads_what_place_copy_wrote() {
        use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree};
        let Some(host) = super::host() else {
            return;
        };
        const LEN: usize = 64 << 10;
        // SAFETY: fresh 64 KiB page-aligned allocation for the test.
        let base = unsafe { VirtualAlloc(std::ptr::null(), LEN, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) } as usize;
        assert!(base != 0);
        // Initialize source bytes outside the destination range.
        let src = base + 4096;
        let dst = base + 8192;
        // SAFETY: `base..base + LEN` is committed read-write memory.
        unsafe {
            for i in 0..512 {
                ((src + i) as *mut u8).write((i.wrapping_mul(37) ^ 0xa5) as u8);
            }
        }
        crate::shadow::register(0x501a_ce01, base as u64, LEN as u64);
        let _shadow = crate::shadow::find(dst as u64, 512).expect("shadow for registered range");
        let list = host.new_list().unwrap();
        assert!(list.place_copy(dst, src, 512));
        // Partial overlap or disjoint ranges must bail out cleanly.
        assert!(list.place_constant(dst - 16, 64).is_none());
        assert!(list.place_constant(dst + 480, 64).is_none());
        assert!(list.place_constant(base + 16384, 64).is_none());
        let (buf1, gpu1) = list.place_constant(dst, 256).expect("first slice inside placed copy");
        let (buf2, gpu2) = list.place_constant(dst + 256, 256).expect("second slice inside placed copy");
        assert_eq!(gpu1 % 256, 0);
        assert_eq!(gpu2 % 256, 0);
        assert!(!list.deferred().copies.iter().any(|s| matches!(s, super::Step::Fill(..))));

        let (out, out_ptr) = host.shared_buffer(512).unwrap();
        // SAFETY: `list` is open; offsets match `gpu1`/`gpu2` inside `buf1`/`buf2`.
        unsafe {
            let off1 = gpu1 - buf1.GetGPUVirtualAddress();
            let off2 = gpu2 - buf2.GetGPUVirtualAddress();
            list.list.CopyBufferRegion(&out, 0, &buf1, off1, 256);
            list.list.CopyBufferRegion(&out, 256, &buf2, off2, 256);
        }
        list.close();
        host.execute(&[&list]);
        assert_eq!(host.log_messages(), None);
        // SAFETY: `out_ptr` is a 512-byte shared buffer mapping, and `src` is inside `base..base + LEN`.
        let got = unsafe { std::slice::from_raw_parts(out_ptr, 512) };
        let expected = unsafe { std::slice::from_raw_parts(src as *const u8, 512) };
        assert_eq!(got, expected);
        crate::shadow::unregister(0x501a_ce01, base as u64);
        // SAFETY: `base` was allocated with `VirtualAlloc` and `list` has finished.
        unsafe {
            VirtualFree(base as *mut _, 0, MEM_RELEASE);
        }
    }
}
