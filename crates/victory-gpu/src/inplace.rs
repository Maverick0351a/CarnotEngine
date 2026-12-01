//! Title memory as the card's own memory: a host heap opened on memory
//! the title already has, and a buffer placed in it, so that shaders read
//! and write the title's bytes themselves and no host copy stands between
//! (the console's one memory). This file holds the two openings Direct3D
//! has, a probe that says what this PC's driver makes of them
//! (`VICTORY_INPLACE_PROBE`), and a census of which title memory could be
//! opened.
//!
//! What the Direct3D runtime and the kernel answer, measured on this PC
//! with the software adapter (the rules are theirs, not the adapter's;
//! what the card's driver adds is what the probe is for):
//!
//! - `OpenExistingHeapFromAddress` takes the base address of a whole
//!   `VirtualAlloc` allocation and nothing inside it; every page must be
//!   committed and have one protection. Opening locks every page into the
//!   PC's memory at once (256 MiB never touched: 70 ms and 256 MB of
//!   working set).
//! - `OpenExistingHeapFromAddress1` (`ID3D12Device13`) takes any committed
//!   part of an allocation, with the same rule for its pages; parts may
//!   overlap, and the whole may be opened beside them. It also takes a
//!   committed view of a section.
//! - `OpenExistingHeapFromFileMapping` takes a section made with
//!   `SEC_COMMIT` and refuses one made with `SEC_RESERVE` (how `xmem`
//!   makes the title's page pool today). The heap is the section, not a
//!   view of it: views may be unmapped, mapped elsewhere or made
//!   read-only, and the section's handle closed, with the heap alive.
//!   Opening it locks nothing (256 MiB: 0.2 ms, no working set).
//! - The heap is a custom heap in the PC's memory (write-back pages, pool
//!   L0), shared and cross-adapter shared, 64 KiB aligned. A buffer in it
//!   must have `ALLOW_CROSS_ADAPTER`; unordered access beside it is taken.
//!   A texture must be row-major with one level. Tile mappings into such
//!   a heap are refused and REMOVE THE DEVICE: never call them.
//! - While a heap opened from an address stands, the title cannot
//!   decommit, release or protect the pages in it (`VirtualFree` and
//!   `VirtualProtect` fail with error 87), nor unmap a view in it. Pages
//!   outside the opened part are free to change.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Graphics::Direct3D::Fxc::D3DCompile;
use windows::Win32::Graphics::Direct3D::ID3DBlob;
use windows::Win32::Graphics::Direct3D12::*;
use windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC;
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows::core::{Interface, s};
use windows_sys::Win32::System::Memory as mem;

/// The unit heaps and placed buffers are cut on, and the console's page.
const K64: usize = 64 << 10;
/// The host's write watching (not in windows-sys' memory module).
const MEM_WRITE_WATCH: u32 = 0x20_0000;

/// `VICTORY_INPLACE_PROBE`: 0 (unset) nothing; 1 the probe on memory of
/// its own at the first sweep, and the census 30 and 150 seconds later;
/// 2 also opens one part of the title's own memory for a moment at the
/// first census.
pub(crate) fn probe_level() -> u8 {
    static LEVEL: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    *LEVEL.get_or_init(|| std::env::var("VICTORY_INPLACE_PROBE").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0))
}

/// `VICTORY_INPLACE`: 0 (unset) off. 1: a window of title memory outside
/// buffers that lies in private memory committed whole is not copied: a
/// part of the title's allocation is opened as a host heap and the window
/// is a buffer placed over it ([`place_for`]). 2: title buffers too,
/// except the big ones in the card's memory. With the launcher's
/// `VICTORY_CARD_BUFFERS_MIN_KB=64` (or `VICTORY_CARD_ALL`) every registered
/// title buffer is one of those big ones, so stage 2 then places windows
/// only; it does not place buffers as its name suggests.
///
/// What stage 1 covers is private memory (`XMemVirtualAlloc`'s). View
/// memory (the page pool) is turned down here: its section is made
/// reserved, which the host refuses, and what a view shows changes when
/// the title maps pages.
///
/// What it assumes, for 2: nothing reads title memory that a submission
/// not yet run writes through such a buffer. With every submission waited
/// for that holds; with submissions in the air (the relay, on by default)
/// it does not, since the flights' rules know shader writes only by the
/// ranges copies declare. Do not combine 2 with late submissions: the host
/// warns at startup when it sees the combination, but nothing gates it.
///
/// shortcut: while a window is in place the title cannot decommit, free
/// or protect its pages (the call fails with error 87; the probe shows
/// it). The title's heaps are allocated once and kept, and nothing of the
/// kind was seen; [`title_memory_freeing`] is there for the runtime to
/// call before such a call once it takes them over.
pub(crate) fn level() -> u8 {
    static LEVEL: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    *LEVEL.get_or_init(|| std::env::var("VICTORY_INPLACE").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0))
}

/// `VICTORY_INPLACE_VIEW`: 0 (unset) off. 1: a window of title memory outside buffers that
/// lies in view memory (one contiguous run of one page-pool section) is placed over our own view
/// of that run instead of being copied - only where the window would otherwise be a copy in
/// system memory. The placed copy declares its shader writes to the copy machinery (Phase 5 of
/// `docs/copy-bridges.md`), so there is no flight gate. 2: title buffers too.
pub(crate) fn view_on() -> u8 {
    static ON: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("VICTORY_INPLACE_VIEW").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0))
}

/// The most title memory in place at once, in bytes
/// (`VICTORY_INPLACE_MB`, 4096): opening locks the pages into the PC's
/// memory, also those the title never touched.
fn most() -> u64 {
    static MOST: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *MOST.get_or_init(|| std::env::var("VICTORY_INPLACE_MB").ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(4096) << 20)
}

/// What kind of backing `[start, start + len)` has for a direct placement, without opening
/// anything. The two openings the layer has (see the module comment) decide what a placement can
/// use: a committed part of one private allocation, or one run of one section through a view of
/// ours. A backing is not a virtual address: keying a decision by address alone is wrong once the
/// title remaps pages, so callers re-ask this after every mapping change.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Openability {
    /// Private memory, every page committed read-write in one allocation: [`place_part`] can
    /// open a part of it.
    Private,
    /// Title view memory whose bytes are one run of one section: our own view of that run could
    /// be opened (the mechanism `crate::port` uses for the sub-4-GiB graphics heap).
    View { section: usize, offset: u64 },
    /// Nothing can be opened over it; why.
    Refused(NotOpenable),
}

/// Why `[`Openability::Refused`]`: the range is not openable as a heap.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum NotOpenable {
    /// No view of title pages there, and not private memory committed read-write (reserved,
    /// decommitted, guarded, or memory of another kind).
    Unmapped,
    /// View memory whose pages are not one contiguous run of one section.
    Scattered,
    /// View memory with pages that are not mapped at all.
    Holes,
}

/// `[`Openability`]` of title memory `[start, start + len)`, as the view registry and Windows
/// report it now; no host object is created and the property is not reserved.
pub(crate) fn openability(start: u64, len: u64) -> Openability {
    let len = len.max(1);
    match cover(start as usize, len as usize) {
        Cover::Run(section, offset) => Openability::View { section, offset },
        Cover::Scattered => Openability::Refused(NotOpenable::Scattered),
        Cover::Holes => Openability::Refused(NotOpenable::Holes),
        Cover::None => {
            if private_whole(start as usize, len as usize) {
                Openability::Private
            } else {
                Openability::Refused(NotOpenable::Unmapped)
            }
        }
    }
}

/// In place now: windows and their bytes, title buffers and their bytes;
/// then, since the start: asks turned down because the memory is a view
/// or not private memory committed whole, because the host refused,
/// because of [`most`]; and what was let go because its memory changed.
static STATS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
/// Bytes currently pinned or reserved in-flight against [`most`] (`VICTORY_INPLACE_MB`).
static CAP_USED: AtomicU64 = AtomicU64::new(0);
/// Unified count of in-progress placement builds PLUS live placed `Shadow`s so
/// [`holds_any`] has a race-free handoff from construction through destruction.
static ACTIVE_PLACES: AtomicU64 = AtomicU64::new(0);
/// Count of live cached section-run heaps in [`REGIONS`].
static REGIONS_COUNT: AtomicU64 = AtomicU64::new(0);
/// Count of threads currently opening/installing a placement (for `port::forget`).
static IN_PROGRESS: AtomicU64 = AtomicU64::new(0);

struct PlaceGate {
    /// Active in-flight `(thread_id, lo, hi)` 64 KiB-aligned builder spans.
    inflight: Vec<(std::thread::ThreadId, u64, u64)>,
    /// Active `(thread_id, at, end)` spans inside [`title_memory_freeing`] so
    /// new overlapping builders decline placement instead of opening a heap.
    freeing: Vec<(std::thread::ThreadId, u64, u64)>,
}

static PLACE_GATE: (std::sync::Mutex<PlaceGate>, std::sync::Condvar) = (
    std::sync::Mutex::new(PlaceGate {
        inflight: Vec::new(),
        freeing: Vec::new(),
    }),
    std::sync::Condvar::new(),
);

pub(crate) struct InProgressPlace {
    tid: std::thread::ThreadId,
    lo: u64,
    hi: u64,
}

impl InProgressPlace {
    /// Registers an in-flight `[lo, hi)` placement build and snapshots
    /// [`crate::shadow::placed_epoch`] atomically under [`PLACE_GATE`], returning
    /// `None` if an overlapping [`title_memory_freeing`] call is under way.
    pub(crate) fn try_begin(lo: u64, hi: u64) -> Option<(Self, u64)> {
        let tid = std::thread::current().id();
        let mut gate = PLACE_GATE.0.lock().unwrap_or_else(|e| e.into_inner());
        if gate
            .freeing
            .iter()
            .any(|&(f_tid, f_lo, f_hi)| f_tid != tid && lo < f_hi && hi > f_lo)
        {
            return None;
        }
        let epoch = crate::shadow::placed_epoch();
        gate.inflight.push((tid, lo, hi));
        ACTIVE_PLACES.fetch_add(1, Ordering::SeqCst);
        IN_PROGRESS.fetch_add(1, Ordering::SeqCst);
        Some((Self { tid, lo, hi }, epoch))
    }
}

pub(crate) fn in_progress() -> bool {
    IN_PROGRESS.load(Ordering::SeqCst) != 0
}

pub(crate) struct PlacedActive(());

impl PlacedActive {
    pub(crate) fn begin() -> Self {
        ACTIVE_PLACES.fetch_add(1, Ordering::SeqCst);
        Self(())
    }
}

impl Drop for PlacedActive {
    fn drop(&mut self) {
        ACTIVE_PLACES.fetch_sub(1, Ordering::SeqCst);
    }
}

struct FreeingPlaceGuard {
    tid: std::thread::ThreadId,
    at: u64,
    end: u64,
}

impl FreeingPlaceGuard {
    fn begin_and_drain(at: u64, len: u64) -> Self {
        let tid = std::thread::current().id();
        let end = at.saturating_add(len);
        let mut gate = PLACE_GATE.0.lock().unwrap_or_else(|e| e.into_inner());
        gate.freeing.push((tid, at, end));
        // Lock hierarchy: `PLACE_GATE.0` -> `PLACED`. Every builder already in
        // `gate.inflight` sampled an earlier `placed_epoch()`, while any later
        // overlapping builder sees `gate.freeing` and declines placement.
        crate::shadow::record_placed_free(at, len);
        while gate
            .inflight
            .iter()
            .any(|&(b_tid, lo, hi)| b_tid != tid && lo < end && hi > at)
        {
            gate = PLACE_GATE.1.wait(gate).unwrap_or_else(|e| e.into_inner());
        }
        Self { tid, at, end }
    }
}

impl Drop for FreeingPlaceGuard {
    fn drop(&mut self) {
        let mut gate = PLACE_GATE.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = gate
            .freeing
            .iter()
            .position(|&(tid, lo, hi)| tid == self.tid && lo == self.at && hi == self.end)
        {
            gate.freeing.swap_remove(pos);
        }
    }
}

pub(crate) fn may_place(start: u64, len: u64, window: bool) -> bool {
    let min_level = if window { 1 } else { 2 };
    level() >= min_level || view_on() >= min_level || crate::port::wanted(start, len)
}

impl Drop for InProgressPlace {
    fn drop(&mut self) {
        {
            let mut gate = PLACE_GATE.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pos) = gate
                .inflight
                .iter()
                .position(|&(tid, lo, hi)| tid == self.tid && lo == self.lo && hi == self.hi)
            {
                gate.inflight.swap_remove(pos);
            }
            IN_PROGRESS.fetch_sub(1, Ordering::SeqCst);
            ACTIVE_PLACES.fetch_sub(1, Ordering::SeqCst);
        }
        PLACE_GATE.1.notify_all();
    }
}

pub(crate) struct CapGuard {
    counter: &'static AtomicU64,
    reserved: u64,
}

impl CapGuard {
    pub(crate) fn try_reserve(charge: u64, limit: u64) -> Option<Self> {
        Self::try_reserve_in(&CAP_USED, charge, limit)
    }

    pub(crate) fn try_reserve_in(counter: &'static AtomicU64, charge: u64, limit: u64) -> Option<Self> {
        let mut cur = counter.load(Ordering::Relaxed);
        loop {
            let next = cur.checked_add(charge).filter(|&n| n <= limit)?;
            match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return Some(Self { counter, reserved: charge }),
                Err(actual) => cur = actual,
            }
        }
    }

    fn into_raw(mut self) -> u64 {
        std::mem::replace(&mut self.reserved, 0)
    }
}

impl Drop for CapGuard {
    fn drop(&mut self) {
        if self.reserved != 0 {
            self.counter.fetch_sub(self.reserved, Ordering::AcqRel);
        }
    }
}

/// A buffer placed over title memory, and its heap.
pub(crate) struct Placed {
    pub(crate) buffer: ID3D12Resource,
    pub(crate) heap: ID3D12Heap,
    /// The host GPU address of the title memory's first byte.
    pub(crate) gpu: u64,
    /// Bytes from the buffer's first byte to the title memory's first.
    pub(crate) bias: u64,
    /// Bytes charged directly to [`CAP_USED`] for this placement (`0` when a
    /// shared [`SectionView`] owns the region's cap lease instead).
    pub(crate) cap_bytes: u64,
    /// Our own view of the section when the heap was opened on one (not on private memory):
    /// held for as long as the placed buffer lives, and unmapped after it. The heap is the field
    /// above, so it is released before the view.
    pub(crate) keep: Option<std::sync::Arc<SectionView>>,
}

/// Our own mapping of one run of a title section, kept so that a heap opened on it outlives the
/// title's own views of the same pages: the title may unmap, remap or reprotect those freely
/// while our view stands, and our heap reads the section's committed pages through it. The view
/// is unmapped when the last placed buffer that holds it is dropped, after that buffer's heap.
pub(crate) struct SectionView {
    base: usize,
    cap_bytes: u64,
}

impl SectionView {
    /// Maps `bytes` of `section` from `offset` at an address of ours. The pages must be
    /// committed (the caller checks it first); no heap is opened here.
    pub(crate) fn map(section: usize, offset: u64, bytes: usize) -> Option<std::sync::Arc<SectionView>> {
        Self::map_with_cap(section, offset, bytes, None)
    }

    fn map_with_cap(
        section: usize,
        offset: u64,
        bytes: usize,
        cap: Option<CapGuard>,
    ) -> Option<std::sync::Arc<SectionView>> {
        // SAFETY: the handle of a section the runtime made and still has a view of; a view of
        // our own of a committed range (`crate::port::open_region` asks `committed` first).
        let base = unsafe { mem::MapViewOfFile(section as _, mem::FILE_MAP_WRITE, (offset >> 32) as u32, offset as u32, bytes) }.Value as usize;
        if base == 0 {
            tracing::warn!(section = format_args!("{section:#x}"), offset, bytes, error = %std::io::Error::last_os_error(), "no view of the title's pages beside its own");
            return None;
        }
        let cap_bytes = cap.map_or(0, CapGuard::into_raw);
        Some(std::sync::Arc::new(SectionView { base, cap_bytes }))
    }

    pub(crate) fn base(&self) -> usize {
        self.base
    }
}

impl Drop for SectionView {
    fn drop(&mut self) {
        // SAFETY: our own view; every heap opened on it was released before this (the field
        // order of `Placed` and `Shadow::place` keeps the heap first).
        unsafe { mem::UnmapViewOfFile(mem::MEMORY_MAPPED_VIEW_ADDRESS { Value: self.base as *mut c_void }) };
        if self.cap_bytes != 0 {
            CAP_USED.fetch_sub(self.cap_bytes, Ordering::AcqRel);
        }
    }
}

// SAFETY: a mapping may be made and unmapped on any thread.
unsafe impl Send for SectionView {}
// SAFETY: as above.
unsafe impl Sync for SectionView {}

/// Opens the 64 KiB pages that hold title memory `[start, start + len)`
/// as a heap of their own and places one buffer over all of them. `Err`
/// with nothing if the memory is not private memory committed whole
/// (nothing was asked of the host), with the host's error if it refused.
pub(crate) fn place_part(device: &ID3D12Device, start: u64, len: u64) -> Result<Placed, Option<windows::core::Error>> {
    let at = start & !(K64 as u64 - 1);
    let Some(end) = start
        .checked_add(len.max(1))
        .and_then(|e| e.checked_next_multiple_of(K64 as u64))
    else {
        return Err(None);
    };
    let bytes = end - at;
    if !private_whole(at as usize, bytes as usize) {
        return Err(None);
    }
    let heap = open(device, From::Part(at as usize, bytes as usize)).map_err(Some)?;
    let buffer = place(device, &heap, 0, bytes).map_err(Some)?;
    // SAFETY: a live buffer.
    let gpu = unsafe { buffer.GetGPUVirtualAddress() } + (start - at);
    Ok(Placed { buffer, heap, gpu, bias: start - at, cap_bytes: 0, keep: None })
}

/// Title memory `[start, start + len)` in place, for a window outside
/// buffers or a title buffer, if [`level`] asks for it and the memory can
/// be opened; `None` leaves the caller to make a copy, as before.
///
/// This is the first mechanism's policy (`VICTORY_INPLACE=1`, `=2`), which places a copy
/// wherever the memory can be opened. `=3` and more is the fallback policy
/// ([`place_fallback`]): it places only where the copy would otherwise stay in system memory,
/// so it must not also be taken by this path for a copy a device-local side would have served.
pub(crate) fn place_for(start: u64, len: u64, window: bool) -> Option<Placed> {
    let level = level();
    if level >= 3 || level < if window { 1 } else { 2 } {
        return None;
    }
    place_private(start, len, window)
}

/// Private title memory in place, if it can be opened; `None` leaves the caller to make a copy.
/// No switch here: the callers that ask it have done that ([`place_for`], [`place_fallback`]).
fn place_private(start: u64, len: u64, window: bool) -> Option<Placed> {
    // What the backing is, without opening anything. Only private memory is opened by this
    // stage; view memory is turned down here (a later stage opens a view of a section run) and
    // costs nothing to classify: the view registry already knows.
    match openability(start, len) {
        Openability::Private => {}
        Openability::View { section, offset } => {
            STATS[4].fetch_add(1, Ordering::Relaxed);
            crate::residency::direct_refused(len, crate::residency::NoDirect::NotOpenable);
            if STATS[4].load(Ordering::Relaxed) <= 8 {
                tracing::debug!(
                    start = format_args!("{start:#x}"),
                    len,
                    section = format_args!("{section:#x}"),
                    offset,
                    "title memory is a view of a section run: not opened by this stage"
                );
            }
            return None;
        }
        Openability::Refused(why) => {
            STATS[4].fetch_add(1, Ordering::Relaxed);
            crate::residency::direct_refused(len, crate::residency::NoDirect::NotOpenable);
            if STATS[4].load(Ordering::Relaxed) <= 8 {
                tracing::debug!(start = format_args!("{start:#x}"), len, ?why, "title memory cannot be opened: a copy instead");
            }
            return None;
        }
    }
    let at = start & !(K64 as u64 - 1);
    let Some(end) = start
        .checked_add(len.max(1))
        .and_then(|e| e.checked_next_multiple_of(K64 as u64))
    else {
        STATS[4].fetch_add(1, Ordering::Relaxed);
        crate::residency::direct_refused(len, crate::residency::NoDirect::NotOpenable);
        return None;
    };
    let pinned_bytes = end - at;
    let Some(cap) = CapGuard::try_reserve(pinned_bytes, most()) else {
        STATS[6].fetch_add(1, Ordering::Relaxed);
        crate::residency::direct_refused(pinned_bytes, crate::residency::NoDirect::Cap);
        return None;
    };
    let Some(host) = crate::host::host() else {
        crate::residency::direct_refused(len, crate::residency::NoDirect::HostUnavailable);
        return None;
    };
    if !part_opening(&host.device) {
        crate::residency::direct_refused(len, crate::residency::NoDirect::HostUnavailable);
        return None;
    }
    match place_part(&host.device, start, len) {
        Ok(mut placed) => {
            placed.cap_bytes = cap.into_raw();
            counted_logical(window, len);
            Some(placed)
        }
        Err(None) => {
            STATS[4].fetch_add(1, Ordering::Relaxed);
            crate::residency::direct_refused(len, crate::residency::NoDirect::NotOpenable);
            None
        }
        Err(Some(e)) => {
            crate::residency::direct_refused(len, crate::residency::NoDirect::HostRefused);
            if STATS[5].fetch_add(1, Ordering::Relaxed) < 8 {
                tracing::warn!(start = format_args!("{start:#x}"), len, error = %e, "title memory not opened in place: a copy instead");
            }
            None
        }
    }
}

/// Whether the device has the part-opening call (`ID3D12Device13`,
/// `OpenExistingHeapFromAddress1`), asked once per process: without it every placement is refused
/// as `HostUnavailable` and the copy is made as before, without a failed host call per ask.
pub(crate) fn part_opening(device: &ID3D12Device) -> bool {
    static CAPABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CAPABLE.get_or_init(|| device.cast::<ID3D12Device13>().is_ok())
}

/// The most bytes of one section run opened as a shared region: opening locks all its pages into
/// the PC's memory, so a run larger than this is cut to the placement that asked for it.
const REGION_MOST: u64 = 512 << 20;

/// A heap opened on our own view of one run of a section, shared by the placements whose title
/// addresses fall in it: one view and one heap per run, not per copy. The view is held here and by
/// every placed buffer made over it; the run is forgotten when the title shows other pages there.
struct Region {
    /// The title addresses the run is shown at, 64 KiB aligned.
    start: u64,
    end: u64,
    heap: ID3D12Heap,
    view: std::sync::Arc<SectionView>,
}

static REGIONS: std::sync::Mutex<Vec<Region>> = std::sync::Mutex::new(Vec::new());

/// How many section runs are open right now (for the tests).
#[cfg(test)]
pub(crate) fn region_count() -> usize {
    REGIONS.lock().unwrap_or_else(|e| e.into_inner()).len()
}

/// The heap and our view of the section run that holds `[at, end)` (64 KiB aligned), opened if
/// none does, and the title address the run starts at.
fn region_for(
    device: &ID3D12Device,
    at: u64,
    end: u64,
    capped: bool,
) -> Result<(ID3D12Heap, std::sync::Arc<SectionView>, u64), (crate::residency::NoDirect, String)> {
    use crate::residency::NoDirect;
    let mut regions = REGIONS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(r) = regions.iter().find(|r| r.start <= at && end <= r.end) {
        return Ok((r.heap.clone(), r.view.clone(), r.start));
    }
    // The whole run of the title's views, if it is one and small enough to keep open; else only
    // the part asked for.
    // The duplicated handle is alive until the mapping is made: it is the exact section
    // generation the eligibility check was made against.
    let Some(stretch) = native_stretch(at as usize, (end - at) as usize) else {
        return Err((NoDirect::NotOpenable, format!("not one run of one section: {:?}", cover(at as usize, (end - at) as usize))));
    };
    let (first, run_bytes, run_offset) = (stretch.first, stretch.bytes, stretch.offset);
    let run_section = stretch.section as usize;
    let whole_limit = if capped { REGION_MOST.min(most()) } else { REGION_MOST };
    let (area_start, area_bytes, section_offset) = if run_bytes as u64 <= whole_limit {
        (first as u64, run_bytes as u64, run_offset)
    } else {
        let Cover::Run(section, offset) = cover(at as usize, (end - at) as usize) else {
            return Err((NoDirect::NotOpenable, "not one run of one section".to_owned()));
        };
        debug_assert_eq!(section, run_section);
        (at, end - at, offset)
    };
    let cap = if capped {
        let Some(cap) = CapGuard::try_reserve(area_bytes, most()) else {
            return Err((NoDirect::Cap, area_bytes.to_string()));
        };
        Some(cap)
    } else {
        None
    };
    let area_bytes = area_bytes as usize;
    let Some(view) = SectionView::map_with_cap(run_section, section_offset, area_bytes, cap) else {
        return Err((NoDirect::HostRefused, "no view of the run".to_owned()));
    };
    if !committed(view.base(), area_bytes) {
        return Err((NoDirect::NotOpenable, "pages of the run are not committed".to_owned()));
    }
    let heap = match open(device, From::Part(view.base(), area_bytes)) {
        Ok(heap) => heap,
        Err(e) => return Err((NoDirect::HostRefused, format!("refused by the host: {e}"))),
    };
    regions.push(Region { start: area_start, end: area_start + area_bytes as u64, heap: heap.clone(), view: view.clone() });
    REGIONS_COUNT.store(regions.len() as u64, Ordering::SeqCst);
    Ok((heap, view, area_start))
}

/// The title shows other pages at `[at, at + len)`: the region heaps there are dropped (what was
/// placed over them is let go by the caller); a view stays mapped while a placed buffer holds it.
fn forget_regions(at: usize, len: usize) {
    let (at, end) = (at as u64, (at as u64).saturating_add(len as u64));
    let mut regions = REGIONS.lock().unwrap_or_else(|e| e.into_inner());
    regions.retain(|r| r.end <= at || r.start >= end);
    REGIONS_COUNT.store(regions.len() as u64, Ordering::SeqCst);
}

/// [`place_view_checked`]'s work: the shared heap of the section run that holds
/// `[start, start + len)`, and one buffer placed in it over the aligned range. `Err` is the
/// reason a copy must be made and what the registry said.
#[cfg(test)]
fn place_view_part(device: &ID3D12Device, start: u64, len: u64) -> Result<Placed, (crate::residency::NoDirect, String)> {
    place_view_part_inner(device, start, len, false)
}

fn place_view_part_inner(
    device: &ID3D12Device,
    start: u64,
    len: u64,
    capped: bool,
) -> Result<Placed, (crate::residency::NoDirect, String)> {
    use crate::residency::NoDirect;
    let at = start & !(K64 as u64 - 1);
    let Some(end) = start
        .checked_add(len.max(1))
        .and_then(|e| e.checked_next_multiple_of(K64 as u64))
    else {
        return Err((NoDirect::NotOpenable, "address range overflow".to_owned()));
    };
    let bytes = end - at;
    let (heap, view, region_start) = region_for(device, at, end, capped)?;
    let buffer = match place(device, &heap, at - region_start, bytes) {
        Ok(buffer) => buffer,
        Err(e) => return Err((NoDirect::HostRefused, format!("no buffer placed in the heap: {e}"))),
    };
    // SAFETY: a live buffer.
    let gpu = unsafe { buffer.GetGPUVirtualAddress() } + (start - at);
    Ok(Placed { buffer, heap, gpu, bias: start - at, cap_bytes: 0, keep: Some(view) })
}

/// [`place_fallback`]'s view-memory path, without the switch: our own view
/// of the aligned run of the section that holds `[start, start + len)`, a heap on it and a buffer
/// placed over it, with the in-place byte cap and the refusals counted.
fn place_view_checked(start: u64, len: u64, window: bool) -> Option<Placed> {
    use crate::residency::NoDirect;
    let at = start & !(K64 as u64 - 1);
    let Some(end) = start
        .checked_add(len.max(1))
        .and_then(|e| e.checked_next_multiple_of(K64 as u64))
    else {
        STATS[4].fetch_add(1, Ordering::Relaxed);
        crate::residency::direct_refused(len, NoDirect::NotOpenable);
        return None;
    };
    let bytes = end - at;
    let Some(host) = crate::host::host() else {
        crate::residency::direct_refused(bytes, NoDirect::HostUnavailable);
        return None;
    };
    if !part_opening(&host.device) {
        crate::residency::direct_refused(bytes, NoDirect::HostUnavailable);
        return None;
    }
    match place_view_part_inner(&host.device, start, len, true) {
        Ok(placed) => {
            counted_logical(window, len);
            Some(placed)
        }
        Err((NoDirect::Cap, refused_bytes)) => {
            let refused = refused_bytes.parse::<u64>().unwrap_or(bytes);
            STATS[6].fetch_add(1, Ordering::Relaxed);
            crate::residency::direct_refused(refused, NoDirect::Cap);
            None
        }
        Err((why, message)) => {
            let stat = if matches!(why, NoDirect::HostRefused) { 5 } else { 4 };
            let n = STATS[stat].fetch_add(1, Ordering::Relaxed) + 1;
            if n <= 8 || n.is_power_of_two() {
                tracing::warn!(start = format_args!("{start:#x}"), len, window, %message, "title memory not in place: a copy instead");
            }
            crate::residency::direct_refused(len, why);
            None
        }
    }
}

/// Which direct-placement paths a copy that was refused a device-local side may take, in order:
/// the page pool's view memory (`VICTORY_INPLACE_VIEW`), then private memory
/// (`VICTORY_INPLACE=3` and more, the fallback substitution). Pure, so the policy can be tested
/// without a device or the environment.
fn fallback_paths(level: u8, view: u8, window: bool) -> (bool, bool) {
    let view = view >= if window { 1 } else { 2 };
    let private = level >= 3;
    (view, private)
}

/// A direct placement where the policy refused the copy a device-local side: first the page
/// pool's view memory, then private memory. Those are exactly the copies that would otherwise
/// stay in system memory, so the memory class does not change; a carded copy is never replaced.
///
/// `None` leaves the caller to make the copy as before, which is the behaviour with the switches
/// off. Every refusal of an asked-for path is counted with its reason.
pub(crate) fn place_fallback(start: u64, len: u64, window: bool) -> Option<Placed> {
    let (view, private) = fallback_paths(level(), view_on(), window);
    if view && let Some(placed) = place_view_checked(start, len, window) {
        return Some(placed);
    }
    if private && let Some(placed) = place_private(start, len, window) {
        return Some(placed);
    }
    None
}

/// Something placed elsewhere (`crate::port`) in the same form: counted as
/// [`place_for`] counts, so that [`gone`] takes it off again.
pub(crate) fn counted(window: bool, bytes: u64, cap_bytes: u64) {
    if cap_bytes != 0 {
        CAP_USED.fetch_add(cap_bytes, Ordering::AcqRel);
    }
    counted_logical(window, bytes);
}

fn counted_logical(window: bool, bytes: u64) {
    let at = if window { 0 } else { 2 };
    STATS[at].fetch_add(1, Ordering::Relaxed);
    STATS[at + 1].fetch_add(bytes, Ordering::Relaxed);
}

/// What [`place_for`] gave is gone.
pub(crate) fn gone(window: bool, bytes: u64, cap_bytes: u64) {
    let at = if window { 0 } else { 2 };
    STATS[at].fetch_sub(1, Ordering::Relaxed);
    STATS[at + 1].fetch_sub(bytes, Ordering::Relaxed);
    if cap_bytes != 0 {
        CAP_USED.fetch_sub(cap_bytes, Ordering::AcqRel);
    }
}

/// Whether anything is in place at all (a quick atomic look with no DXGI calls,
/// safe inside `VirtualFree` hooks).
pub(crate) fn holds_any() -> bool {
    ACTIVE_PLACES.load(Ordering::SeqCst) != 0
        || REGIONS_COUNT.load(Ordering::SeqCst) != 0
        || crate::port::holds_any()
}

/// Title memory `[at, at + len)` is about to show something else, or the
/// title is about to decommit, free or protect it: what is in place there
/// is let go (the tables forget it; its heap goes when the last list and
/// slot that hold it do). Called for memory the runtime maps anew, and
/// before the title's own `VirtualFree` (`crate::watch::title_memory_freed`).
pub fn title_memory_freeing(at: usize, len: usize) {
    let (at_u64, len_u64) = (at as u64, len as u64);
    let _freeing = FreeingPlaceGuard::begin_and_drain(at_u64, len_u64);
    // Our shared region heaps there: the title's addresses show other pages now.
    forget_regions(at, len);
    // Renderer port 1's regions there: no longer what the title shows.
    crate::port::forget(at, len);
    let gone = crate::shadow::evict_placed_overlapping(at_u64, len_u64);
    STATS[7].fetch_add(gone, Ordering::Relaxed);
}

/// The line of what is in place, every ten seconds while [`level`] is on.
fn say() {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = crate::host::now_ms();
    let last = LAST.load(Ordering::Relaxed);
    if now < last + 10_000 || LAST.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_err() {
        return;
    }
    let s: Vec<u64> = STATS.iter().map(|s| s.load(Ordering::Relaxed)).collect();
    tracing::info!(
        "title memory in place: {} windows {} MB, {} title buffers {} MB (no copy, no refresh, no copy-back); turned down: {} not private memory committed whole or not one section run, \
         {} refused by the host, {} over VICTORY_INPLACE_MB; {} let go because their memory changed",
        s[0],
        s[1] >> 20,
        s[2],
        s[3] >> 20,
        s[4],
        s[5],
        s[6],
        s[7]
    );
}

/// What a heap is opened on.
pub(crate) enum From {
    /// A whole `VirtualAlloc` allocation, by its base address.
    Region(usize),
    /// A committed part of one: address and bytes.
    Part(usize, usize),
    /// A section made with `SEC_COMMIT`, by its handle.
    Section(usize),
}

/// Opens a heap on memory the process has.
pub(crate) fn open(device: &ID3D12Device, from: From) -> windows::core::Result<ID3D12Heap> {
    // SAFETY: the calls take an address or a handle and check both
    // themselves; a refusal is an error code.
    unsafe {
        match from {
            From::Region(at) => device.cast::<ID3D12Device3>()?.OpenExistingHeapFromAddress(at as *const c_void),
            From::Part(at, bytes) => device.cast::<ID3D12Device13>()?.OpenExistingHeapFromAddress1(at as *const c_void, bytes),
            From::Section(handle) => device.cast::<ID3D12Device3>()?.OpenExistingHeapFromFileMapping(HANDLE(handle as *mut c_void)),
        }
    }
}

fn buffer_desc(size: u64, flags: D3D12_RESOURCE_FLAGS) -> D3D12_RESOURCE_DESC {
    D3D12_RESOURCE_DESC {
        Dimension: D3D12_RESOURCE_DIMENSION_BUFFER,
        Width: size.max(1),
        Height: 1,
        DepthOrArraySize: 1,
        MipLevels: 1,
        SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
        Layout: D3D12_TEXTURE_LAYOUT_ROW_MAJOR,
        Flags: flags,
        ..Default::default()
    }
}

/// A buffer of `size` bytes at `offset` (a multiple of 64 KiB) of an
/// opened heap, which shaders may read and write, in the common state.
pub(crate) fn place(device: &ID3D12Device, heap: &ID3D12Heap, offset: u64, size: u64) -> windows::core::Result<ID3D12Resource> {
    let mut placed: Option<ID3D12Resource> = None;
    // The heap is cross-adapter shared, so the buffer must say so too.
    let flags = D3D12_RESOURCE_FLAG_ALLOW_CROSS_ADAPTER | D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS;
    // SAFETY: plain creation in a live heap.
    unsafe { device.CreatePlacedResource(heap, offset, &buffer_desc(size, flags), D3D12_RESOURCE_STATE_COMMON, None, &mut placed)? };
    placed.ok_or_else(windows::core::Error::empty)
}

// The title's views of its physical pages, as the runtime maps them: the
// census needs them to say which view memory is one run of a section (one
// placed buffer could show it) and which is scattered pages.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SectionIdentity {
    handle: usize,
    generation: u64,
    native_importable: bool,
}

struct Views {
    /// By address: bytes, the section's handle, the offset in it.
    views: BTreeMap<usize, (usize, usize, u64)>,
    /// The exact section generation each view names. Kept separately so
    /// the existing alias bookkeeping remains keyed by the host handle.
    identities: BTreeMap<usize, SectionIdentity>,
    /// By section and byte offset of a 64 KiB page: the address of that
    /// page in every view that shows it. A write through one view of a
    /// page is a write of the bytes every other view shows
    /// (`crate::watch` guards them all).
    pages: BTreeMap<(usize, u64), Vec<usize>>,
    /// Of those, how many are shown more than once.
    pages_twice: usize,
    /// Sections by handle: bytes, whether native GPU imports are safe, and
    /// a generation that distinguishes a recycled numeric handle.
    sections: Vec<(usize, u64, bool, u64)>,
    next_generation: u64,
    /// Our own view of a whole section, by its handle (0: the host gave
    /// none), made when first asked for ([`beside`]) and kept.
    whole: Vec<(usize, usize)>,
}

/// Read by many threads at once (write faults, landings), changed when the
/// runtime maps or unmaps.
static VIEWS: std::sync::RwLock<Views> = std::sync::RwLock::new(Views {
    views: BTreeMap::new(),
    identities: BTreeMap::new(),
    pages: BTreeMap::new(),
    pages_twice: 0,
    sections: Vec::new(),
    next_generation: 0,
    whole: Vec::new(),
});

static VIEWS_MIN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(usize::MAX);
static VIEWS_MAX: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static PAGES_TWICE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn sync_view_bounds(v: &Views) {
    let min = v.views.first_key_value().map_or(usize::MAX, |(&base, _)| base);
    let max = v.views.last_key_value().map_or(0, |(&base, &(bytes, _, _))| base.saturating_add(bytes));
    VIEWS_MIN.store(min, Ordering::Release);
    VIEWS_MAX.store(max, Ordering::Release);
    PAGES_TWICE.store(v.pages_twice, Ordering::Release);
}

fn views() -> std::sync::RwLockReadGuard<'static, Views> {
    VIEWS.read().unwrap_or_else(|e| e.into_inner())
}

fn views_mut() -> std::sync::RwLockWriteGuard<'static, Views> {
    VIEWS.write().unwrap_or_else(|e| e.into_inner())
}

/// The runtime made a section of `bytes` for physical pages;
/// `native_importable` says this exact backing may be opened as a host heap.
/// In particular, disk-backed mappings under Wine are never eligible even
/// when the host import API itself returns success.
pub fn title_memory_section(section: usize, bytes: u64, native_importable: bool) {
    let mut v = views_mut();
    v.sections.retain(|s| s.0 != section);
    // A handle's number given out again: keep old views tied to their old
    // generation so they cannot inherit this section's eligibility.
    v.whole.retain(|w| w.0 != section);
    v.next_generation = v.next_generation.wrapping_add(1).max(1);
    let generation = v.next_generation;
    v.sections.push((section, bytes, native_importable, generation));
}

/// The runtime lets go of a section, and of its handle: no view the title
/// sees is of it any more, and [`beside`]'s view goes.
pub fn title_memory_section_gone(section: usize) {
    crate::alias_rt::section_gone(section);
    // Nothing of ours may outlive the section: the port's regions over it are forgotten here
    // (their views stay mapped only while placed buffers hold them).
    crate::port::section_gone(section);
    let whole = {
        let mut v = views_mut();
        v.sections.retain(|s| s.0 != section);
        let at = v.whole.iter().position(|w| w.0 == section);
        at.map(|i| v.whole.swap_remove(i).1)
    };
    if let Some(base) = whole.filter(|&base| base != 0) {
        // SAFETY: a view of ours. Who writes through it found the section
        // in a view the title saw and holds off its unmapping
        // (`crate::watch::title_memory_reading`), which came before this.
        unsafe { mem::UnmapViewOfFile(mem::MEMORY_MAPPED_VIEW_ADDRESS { Value: base as *mut c_void }) };
    }
}

/// The runtime mapped `[at, at + len)` as a view of `section` from
/// `offset` on. Call after [`crate::title_memory_remapped`] of the range.
pub fn title_memory_view(at: usize, len: usize, section: usize, offset: u64) {
    {
        let mut v = views_mut();
        v.views.insert(at, (len, section, offset));
        let identity = v
            .sections
            .iter()
            .find(|s| s.0 == section)
            .map(|s| SectionIdentity {
                handle: section,
                generation: s.3,
                native_importable: s.2,
            })
            .unwrap_or(SectionIdentity {
                handle: section,
                generation: 0,
                native_importable: false,
            });
        v.identities.insert(at, identity);
        for k in 0..len.div_ceil(K64) {
            let shown = v.pages.entry((section, offset + (k * K64) as u64)).or_default();
            shown.push(at + k * K64);
            let twice = shown.len() == 2;
            v.pages_twice += usize::from(twice);
        }
        sync_view_bounds(&v);
    }
    // This view is writable from now on: a guard over the same bytes at
    // another view must look at them again, and the pages are noted written
    // there (`crate::watch`).
    crate::watch::views_mapped(section, offset, len);
}

/// What `[at, at + len)` showed is gone ([`crate::title_memory_remapped`]):
/// the views that touch it are forgotten (the runtime tells again those it
/// maps anew).
pub(crate) fn views_gone(at: usize, len: usize) {
    // The hooked view heap's way to our view there goes too.
    crate::heap_hooks::views_gone(at, len);
    let mut v = views_mut();
    if v.views.is_empty() {
        return;
    }
    let end = at.saturating_add(len);
    let first = v.views.range(..=at).next_back().filter(|(base, view)| *base + view.0 > at).map(|(base, _)| *base);
    let gone: Vec<usize> = first.into_iter().chain(v.views.range(at.saturating_add(1)..end).map(|(base, _)| *base)).collect();
    for base in gone {
        let Some((bytes, section, offset)) = v.views.remove(&base) else {
            continue;
        };
        v.identities.remove(&base);
        for k in 0..bytes.div_ceil(K64) {
            let key = (section, offset + (k * K64) as u64);
            if let Some(pages) = v.pages.get_mut(&key) {
                let page = base + k * K64;
                let before = pages.len();
                pages.retain(|&shown| shown != page);
                let after = pages.len();
                if after == 0 {
                    v.pages.remove(&key);
                }
                v.pages_twice = v.pages_twice.saturating_sub(usize::from(before >= 2 && after < 2));
            }
        }
    }
    sync_view_bounds(&v);
}

/// The 64 KiB pages of `[start, end)` that the title shows at other
/// addresses too, in address order, each with those; not the ones it shows
/// in very many views (`crate::watch::MANY_VIEWS`).
pub(crate) fn shown_elsewhere(start: usize, end: usize) -> Vec<(usize, Vec<usize>)> {
    shown_elsewhere_in([(start, end)])
}

/// Resolves all of a landing job's spans under one view-table read lock.
pub(crate) fn shown_elsewhere_in(spans: impl IntoIterator<Item = (usize, usize)>) -> Vec<(usize, Vec<usize>)> {
    if PAGES_TWICE.load(Ordering::Acquire) == 0 {
        return Vec::new();
    }
    let min = VIEWS_MIN.load(Ordering::Acquire);
    let max = VIEWS_MAX.load(Ordering::Acquire);
    if min >= max {
        return Vec::new();
    }
    let v = views();
    let mut out = Vec::new();
    if v.pages_twice == 0 {
        return out;
    }
    for (start, end) in spans {
        if start >= end || end <= min || start >= max {
            continue;
        }
        let first = v.views.range(..=start).next_back().filter(|(base, view)| *base + view.0 > start).map(|(base, _)| *base);
        for (&base, &(bytes, section, offset)) in v.views.range(first.unwrap_or(start)..end) {
            let from = start.max(base) & !(K64 - 1);
            for page in (from..end.min(base + bytes)).step_by(K64) {
                let Some(shown) = v.pages.get(&(section, offset + (page - base) as u64)) else {
                    continue;
                };
                if (2..=crate::watch::MANY_VIEWS).contains(&shown.len()) {
                    out.push((page, shown.iter().copied().filter(|&at| at != page).collect()));
                }
            }
        }
    }
    out
}

/// If `[start, start + len)` (rounded up to 64 KiB pages) is completely mapped
/// from one physical `Section` and at least one of its pages is currently
/// aliased at another virtual address (`shown.len() >= 2`), returns
/// `(section_handle, section_bytes, page_indices)`.
pub(crate) fn aliased_section_pages(start: usize, len: usize) -> Option<(usize, u64, Vec<u32>)> {
    if len == 0 || PAGES_TWICE.load(Ordering::Acquire) == 0 {
        return None;
    }
    let end = start.checked_add(len)?;
    if end <= VIEWS_MIN.load(Ordering::Acquire) || start >= VIEWS_MAX.load(Ordering::Acquire) {
        return None;
    }
    let v = views();
    if v.pages_twice == 0 {
        return None;
    }
    let page_start = start & !(K64 - 1);
    let page_end = start.checked_add(len)?.next_multiple_of(K64);
    let count = (page_end - page_start) / K64;
    let mut pages = Vec::with_capacity(count);
    let mut section_id: Option<usize> = None;
    let mut any_aliased = false;
    for at in (page_start..page_end).step_by(K64) {
        let (&base, &(_bytes, section, offset)) = v
            .views
            .range(..=at)
            .next_back()
            .filter(|(base, view)| at < *base + view.0)?;
        match section_id {
            None => section_id = Some(section),
            Some(prev) if prev != section => return None,
            Some(_) => {}
        }
        let page_off = offset + (at - base) as u64;
        if !any_aliased && v.pages.get(&(section, page_off)).is_some_and(|shown| shown.len() >= 2) {
            any_aliased = true;
        }
        pages.push((page_off / K64 as u64) as u32);
    }
    if !any_aliased {
        return None;
    }
    let section = section_id?;
    let section_bytes = v.sections.iter().find(|s| s.0 == section).map(|s| s.1)?;
    Some((section, section_bytes, pages))
}

/// The address of the 64 KiB page shown at `page` in every title view that
/// shows it, `page`'s own address included; empty if `page` is not a view.
pub(crate) fn pages_of(page: usize) -> Vec<usize> {
    let v = views();
    let Some((&base, &(bytes, section, offset))) = v.views.range(..=page).next_back() else {
        return Vec::new();
    };
    let within = page.wrapping_sub(base);
    if within >= bytes || !within.is_multiple_of(K64) {
        return Vec::new();
    }
    v.pages.get(&(section, offset + within as u64)).cloned().unwrap_or_default()
}

/// The title views that show any of the physical bytes `[offset, offset +
/// len)` of `section`, as `(address, bytes)` ranges in address order; not
/// those of a page shown in very many views (`MANY_VIEWS`).
pub(crate) fn views_of_section(section: usize, offset: u64, len: usize) -> Vec<(usize, usize)> {
    if len == 0 {
        return Vec::new();
    }
    let v = views();
    let end = offset.saturating_add(len as u64);
    let mut pages: Vec<usize> = Vec::new();
    let mut at = offset - offset % K64 as u64;
    while at < end {
        if let Some(shown) = v.pages.get(&(section, at))
            && shown.len() <= crate::watch::MANY_VIEWS
        {
            pages.extend(shown.iter().copied());
        }
        match at.checked_add(K64 as u64) {
            Some(next) => at = next,
            None => break,
        }
    }
    pages.sort_unstable();
    pages.dedup();
    let mut runs: Vec<(usize, usize)> = Vec::with_capacity(pages.len());
    for page in pages {
        match runs.last_mut() {
            Some((first, bytes)) if *first + *bytes == page => *bytes += K64,
            _ => runs.push((page, K64)),
        }
    }
    runs
}

/// How many bytes of `[at, at + len)` views of physical pages show; `None`
/// if no view touches it (nothing is mapped there, or memory of another
/// kind). The runtime's own record of what it mapped: no question to the
/// host.
pub(crate) fn shown_bytes(at: usize, len: usize) -> Option<u64> {
    let end = at.saturating_add(len);
    let v = views();
    let first = v.views.range(..=at).next_back();
    let rest = v.views.range(at.saturating_add(1)..end.max(at.saturating_add(1)));
    let (mut there, mut any) = (0u64, false);
    for (&base, view) in first.into_iter().chain(rest) {
        let (from, to) = (base.max(at), base.saturating_add(view.0).min(end));
        if from < to {
            there += (to - from) as u64;
            any = true;
        }
    }
    any.then_some(there)
}

/// What of `[at, at + len)` views of physical pages show, in order, pieces
/// that touch as one: (address, bytes). Empty: nothing, or memory of another
/// kind.
pub(crate) fn shown_runs(at: usize, len: usize) -> Vec<(usize, usize)> {
    let end = at.saturating_add(len);
    let v = views();
    let first = v.views.range(..=at).next_back();
    let rest = v.views.range(at.saturating_add(1)..end.max(at.saturating_add(1)));
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for (&base, view) in first.into_iter().chain(rest) {
        let (from, to) = (base.max(at), base.saturating_add(view.0).min(end));
        if from >= to {
            continue;
        }
        match runs.last_mut() {
            Some((run, bytes)) if *run + *bytes == from => *bytes += to - from,
            _ => runs.push((from, to - from)),
        }
    }
    runs
}

/// How the views cover `[at, at + len)`.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Cover {
    /// No view holds its first byte.
    None,
    /// Views hold a part of it only.
    Holes,
    /// Views hold all of it, from more than one place.
    Scattered,
    /// All of it is one run of one section: the section and the offset of
    /// `at` in it.
    Run(usize, u64),
}

fn cover_in(views: &BTreeMap<usize, (usize, usize, u64)>, at: usize, len: usize) -> Cover {
    let end = at + len.max(1);
    let Some((&base, &(bytes, section, offset))) = views.range(..=at).next_back().filter(|(base, view)| *base + view.0 > at) else {
        return Cover::None;
    };
    let first = (section, offset + (at - base) as u64);
    let (mut reached, mut one) = (base + bytes, true);
    while reached < end {
        let Some(&(bytes, s, o)) = views.get(&reached) else {
            return Cover::Holes;
        };
        one &= s == first.0 && o == first.1 + (reached - at) as u64;
        reached += bytes;
    }
    if one { Cover::Run(first.0, first.1) } else { Cover::Scattered }
}

/// [`Cover`] of `[at, at + len)` by the title's views as they are now.
pub(crate) fn cover(at: usize, len: usize) -> Cover {
    cover_in(&views().views, at, len)
}

/// Diagnostics: the views over `[at, at + len)` as runs (address, bytes,
/// section, offset), joined where one continues the last; the first 24.
pub(crate) fn cover_layout(at: usize, len: usize) -> String {
    let v = views();
    let end = at + len;
    let mut runs: Vec<(usize, usize, usize, u64)> = Vec::new();
    let start = v.views.range(..=at).next_back().map_or(at, |(&b, _)| b);
    for (&base, &(bytes, section, offset)) in v.views.range(start..end) {
        if base + bytes <= at {
            continue;
        }
        match runs.last_mut() {
            Some(r) if r.0 + r.1 == base && r.2 == section && r.3 + r.1 as u64 == offset => r.1 += bytes,
            _ => runs.push((base, bytes, section, offset)),
        }
    }
    let shown: Vec<String> = runs.iter().take(24).map(|r| format!("{:#x}+{:#x}=s{:#x}@{:#x}", r.0, r.1, r.2, r.3)).collect();
    format!("{} runs: {}", runs.len(), shown.join(" "))
}

/// The whole stretch of views around `[at, at + len)` that follow one
/// another in memory and in one section alike, if the range is one run of a
/// section ([`Cover::Run`]): its first address, its bytes, the section and
/// the offset of its first byte in it.
fn stretch_in(views: &BTreeMap<usize, (usize, usize, u64)>, at: usize, len: usize) -> Option<(usize, usize, usize, u64)> {
    let Cover::Run(section, offset) = cover_in(views, at, len) else {
        return None;
    };
    // Every view of the stretch has the same address less section offset.
    let delta = at as i128 - offset as i128;
    let follows = |a: usize, s: usize, o: u64| s == section && a as i128 - o as i128 == delta;
    let (&first, &(n, _, _)) = views.range(..=at).next_back()?;
    let mut start = first;
    for (&a, &(n, s, o)) in views.range(..first).rev() {
        if a + n != start || !follows(a, s, o) {
            break;
        }
        start = a;
    }
    let mut stop = first + n;
    for (&a, &(n, s, o)) in views.range(first + 1..) {
        if a != stop || !follows(a, s, o) {
            break;
        }
        stop = a + n;
    }
    Some((start, stop - start, section, (start as i128 - delta) as u64))
}

/// A duplicated handle to one exact, native-import-eligible section
/// generation. Keeping the duplicate through the mapping call prevents
/// handle reuse between checking eligibility and importing the backing.
pub(crate) struct NativeStretch {
    pub(crate) first: usize,
    pub(crate) bytes: usize,
    pub(crate) section: windows_sys::Win32::Foundation::HANDLE,
    pub(crate) offset: u64,
}

impl Drop for NativeStretch {
    fn drop(&mut self) {
        // SAFETY: the duplicate made by [`native_stretch`].
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.section) };
    }
}

fn importable_stretch_in(v: &Views, at: usize, len: usize) -> Option<(usize, usize, usize, u64)> {
    let found @ (first, bytes, section, _) = stretch_in(&v.views, at, len)?;
    let identity = *v.identities.get(&first)?;
    let current = v
        .sections
        .iter()
        .find(|s| s.0 == section && s.3 == identity.generation)?;
    if identity.handle != section || !identity.native_importable || !current.2 {
        return None;
    }
    let stop = first.checked_add(bytes)?;
    if v
        .views
        .range(first..stop)
        .any(|(&base, _)| v.identities.get(&base) != Some(&identity))
    {
        return None;
    }
    Some(found)
}

/// A whole stretch of views, only when every contributing view belongs to
/// the same currently registered, native-import-eligible section. The
/// returned section handle is a duplicate tied to that object, not merely
/// its recyclable numeric handle.
pub(crate) fn native_stretch(at: usize, len: usize) -> Option<NativeStretch> {
    let v = views();
    let (first, bytes, section, offset) = importable_stretch_in(&v, at, len)?;
    // SAFETY: a process pseudo-handle needs no closing.
    let process = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() };
    let mut duplicate: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    // SAFETY: the registered handle remains open while its title view
    // exists; source and target are this process.
    let copied = unsafe {
        windows_sys::Win32::Foundation::DuplicateHandle(
            process,
            section as _,
            process,
            &mut duplicate,
            0,
            0,
            windows_sys::Win32::Foundation::DUPLICATE_SAME_ACCESS,
        )
    };
    if copied == 0 {
        return None;
    }
    Some(NativeStretch {
        first,
        bytes,
        section: duplicate,
        offset,
    })
}

/// Another address of the title memory `[at, at + len)`, if it is a view of
/// the title's pages, all of it one run of a section: in a view of ours of
/// the whole section, which is never guarded (`crate::watch`) nor changed.
///
/// The section's pages are reserved and the runtime commits each before it
/// shows it, which holds for every view of the section. The caller holds
/// `crate::watch::title_memory_reading`: until it lets go the title sees
/// the same pages at `at`.
pub(crate) fn beside(at: usize, len: usize) -> Option<usize> {
    let end = at.saturating_add(len.max(1));
    if end <= VIEWS_MIN.load(Ordering::Acquire) || at >= VIEWS_MAX.load(Ordering::Acquire) {
        return None;
    }
    let known = {
        let v = views();
        let Cover::Run(section, offset) = cover_in(&v.views, at, len) else {
            return None;
        };
        v.whole.iter().find(|w| w.0 == section).map(|w| (w.1, offset))
    };
    if let Some((base, offset)) = known {
        return (base != 0).then(|| base + offset as usize);
    }
    let mut v = views_mut();
    let Cover::Run(section, offset) = cover_in(&v.views, at, len) else {
        return None;
    };
    let base = match v.whole.iter().find(|w| w.0 == section) {
        Some(w) => w.1,
        None => {
            let &(_, bytes, _, _) = v.sections.iter().find(|s| s.0 == section)?;
            // SAFETY: the whole of a section the runtime made; a view the
            // title sees is of it, so its handle is open.
            let base = unsafe { mem::MapViewOfFile(section as _, mem::FILE_MAP_WRITE, 0, 0, bytes as usize) }.Value as usize;
            if base == 0 {
                tracing::warn!(error = %std::io::Error::last_os_error(), "no view of the title's pages beside its own");
            }
            v.whole.push((section, base));
            base
        }
    };
    (base != 0).then(|| base + offset as usize)
}

/// Our own address of the 64 KiB page the title sees at `page` ([`beside`]),
/// and every address the title sees it at (0: no more); `None` if the page is
/// in no view of a section, or in very many. While the caller holds
/// `crate::watch::title_memory_reading`.
pub(crate) fn beside_page(page: usize) -> Option<(usize, [usize; 8])> {
    if page.saturating_add(K64) <= VIEWS_MIN.load(Ordering::Acquire) || page >= VIEWS_MAX.load(Ordering::Acquire) {
        return None;
    }
    for asked in [false, true] {
        {
            let v = views();
            let (&base, &(bytes, section, offset)) = v.views.range(..=page).next_back()?;
            let within = page.wrapping_sub(base);
            if within >= bytes || !within.is_multiple_of(K64) {
                return None;
            }
            let offset = offset + within as u64;
            if let Some(whole) = v.whole.iter().find(|w| w.0 == section) {
                let mut shown = [0; 8];
                let all = v.pages.get(&(section, offset))?;
                shown.get_mut(..all.len())?.copy_from_slice(all);
                return (whole.1 != 0).then(|| (whole.1 + offset as usize, shown));
            }
        }
        if asked || beside(page, K64).is_none() {
            return None;
        }
    }
    None
}

/// Whether every page of `[at, at + len)` is committed. `at` may be an address of the title's or
/// of a view of ours: a view's pages are committed as a section's pages are.
pub(crate) fn committed(at: usize, len: usize) -> bool {
    let mut here = at;
    while here < at.saturating_add(len) {
        // SAFETY: plain data filled in by the query.
        let mut info: mem::MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: a valid out pointer of the right size.
        if unsafe { mem::VirtualQuery(here as *const c_void, &mut info, size_of_val(&info)) } == 0 || info.State != mem::MEM_COMMIT {
            return false;
        }
        here = (info.BaseAddress as usize).saturating_add(info.RegionSize);
    }
    true
}

/// Whether `[at, at + len)` is private memory, all committed and
/// read-write: what [`From::Part`] takes. One question to Windows (it
/// walks the page tables to the end of the pages that share the first
/// one's state: a millisecond in the title's big blocks, so ask when a
/// copy is made, not when it is used).
pub(crate) fn private_whole(at: usize, len: usize) -> bool {
    // SAFETY: plain data filled in by the query.
    let mut info: mem::MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out pointer of the right size.
    let n = unsafe { mem::VirtualQuery(at as *const c_void, &mut info, size_of_val(&info)) };
    n != 0
        && info.State == mem::MEM_COMMIT
        && info.Type == mem::MEM_PRIVATE
        && info.Protect == mem::PAGE_READWRITE
        && (info.BaseAddress as usize).saturating_add(info.RegionSize) >= at.saturating_add(len)
}

fn hr<T>(result: &windows::core::Result<T>) -> String {
    match result {
        Ok(_) => "ok".to_owned(),
        Err(e) => format!("REFUSED {:#010x} ({})", e.code().0, e.message().trim()),
    }
}

/// A queue, a list and a fence of the probe's own on `device`: nothing of
/// the host's submissions is touched.
pub(crate) struct Rig {
    device: ID3D12Device,
    queue: ID3D12CommandQueue,
    allocator: ID3D12CommandAllocator,
    list: ID3D12GraphicsCommandList,
    fence: ID3D12Fence,
    done: u64,
    event: HANDLE,
}

impl Drop for Rig {
    fn drop(&mut self) {
        // SAFETY: our event.
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.event);
        }
    }
}

impl Rig {
    pub(crate) fn new(device: &ID3D12Device) -> windows::core::Result<Rig> {
        // SAFETY: plain creation of objects of our own.
        unsafe {
            let queue: ID3D12CommandQueue =
                device.CreateCommandQueue(&D3D12_COMMAND_QUEUE_DESC { Type: D3D12_COMMAND_LIST_TYPE_DIRECT, ..Default::default() })?;
            let allocator: ID3D12CommandAllocator = device.CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT)?;
            let list: ID3D12GraphicsCommandList = device.CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, &allocator, None)?;
            list.Close()?;
            let fence: ID3D12Fence = device.CreateFence(0, D3D12_FENCE_FLAG_NONE)?;
            let event = CreateEventW(None, false, false, None)?;
            Ok(Rig { device: device.clone(), queue, allocator, list, fence, done: 0, event })
        }
    }

    /// Records with `record`, runs it and waits (ten seconds at most).
    fn run(&mut self, record: impl FnOnce(&ID3D12GraphicsCommandList)) -> windows::core::Result<()> {
        // SAFETY: our own list and queue, one run at a time.
        unsafe {
            self.allocator.Reset()?;
            self.list.Reset(&self.allocator, None)?;
            record(&self.list);
            self.list.Close()?;
            crate::host::before_send(&self.queue);
            self.queue.ExecuteCommandLists(&[Some(self.list.cast()?)]);
            self.done += 1;
            self.queue.Signal(&self.fence, self.done)?;
            self.fence.SetEventOnCompletion(self.done, self.event)?;
            if WaitForSingleObject(self.event, 10_000).0 != 0 {
                return Err(windows::core::Error::from_hresult(windows::Win32::Foundation::E_FAIL));
            }
            self.device.GetDeviceRemovedReason()
        }
    }

    fn committed(&self, kind: D3D12_HEAP_TYPE, size: u64, state: D3D12_RESOURCE_STATES) -> windows::core::Result<ID3D12Resource> {
        let heap = D3D12_HEAP_PROPERTIES { Type: kind, ..Default::default() };
        let mut buffer: Option<ID3D12Resource> = None;
        // SAFETY: plain creation.
        unsafe {
            self.device
                .CreateCommittedResource(&heap, D3D12_HEAP_FLAG_NONE, &buffer_desc(size, D3D12_RESOURCE_FLAG_NONE), state, None, &mut buffer)?
        };
        buffer.ok_or_else(windows::core::Error::empty)
    }

    /// What the GPU reads of `size` bytes of `resource` from `offset`.
    pub(crate) fn fetch(&mut self, resource: &ID3D12Resource, offset: u64, size: usize) -> windows::core::Result<Vec<u8>> {
        let back = self.committed(D3D12_HEAP_TYPE_READBACK, size as u64, D3D12_RESOURCE_STATE_COPY_DEST)?;
        // SAFETY: two live buffers, the range inside both.
        self.run(|list| unsafe { list.CopyBufferRegion(&back, 0, resource, offset, size as u64) })?;
        let mut data = std::ptr::null_mut();
        // SAFETY: the mapping holds `size` bytes until unmapped.
        unsafe {
            back.Map(0, None, Some(&mut data))?;
            let bytes = std::slice::from_raw_parts(data.cast::<u8>(), size).to_vec();
            back.Unmap(0, None);
            Ok(bytes)
        }
    }

    /// The GPU writes `bytes` at `offset` of `resource` (a copy).
    pub(crate) fn store(&mut self, resource: &ID3D12Resource, offset: u64, bytes: &[u8]) -> windows::core::Result<()> {
        let up = self.committed(D3D12_HEAP_TYPE_UPLOAD, bytes.len() as u64, D3D12_RESOURCE_STATE_GENERIC_READ)?;
        let mut data = std::ptr::null_mut();
        // SAFETY: the mapping holds the buffer's bytes until unmapped.
        unsafe {
            up.Map(0, None, Some(&mut data))?;
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), data.cast::<u8>(), bytes.len());
            up.Unmap(0, None);
        }
        // SAFETY: two live buffers, the range inside both.
        self.run(|list| unsafe { list.CopyBufferRegion(resource, offset, &up, 0, bytes.len() as u64) })
    }

    /// A compute shader stores, through a root unordered-access view at
    /// `gpu`, the sum of the buffer's first two words in its third.
    fn shade(&mut self, gpu: u64) -> windows::core::Result<()> {
        const SOURCE: &str = "#define RS \"UAV(u0)\"\nRWByteAddressBuffer b : register(u0);\n[RootSignature(RS)]\n[numthreads(1, 1, 1)]\nvoid main() { b.Store(8, b.Load(0) + b.Load(4)); }\n";
        let mut code: Option<ID3DBlob> = None;
        // SAFETY: the source and names live through the call; then the
        // blob's own bytes, which hold the root signature too.
        let (root, pso): (ID3D12RootSignature, ID3D12PipelineState) = unsafe {
            D3DCompile(SOURCE.as_ptr().cast(), SOURCE.len(), s!("inplace"), None, None, s!("main"), s!("cs_5_1"), 0, 0, &mut code, None)?;
            let code = code.ok_or_else(windows::core::Error::empty)?;
            let bytes = std::slice::from_raw_parts(code.GetBufferPointer().cast::<u8>(), code.GetBufferSize());
            let root: ID3D12RootSignature = self.device.CreateRootSignature(0, bytes)?;
            let pso = self.device.CreateComputePipelineState(&D3D12_COMPUTE_PIPELINE_STATE_DESC {
                pRootSignature: std::mem::transmute_copy(&root),
                CS: D3D12_SHADER_BYTECODE { pShaderBytecode: bytes.as_ptr().cast(), BytecodeLength: bytes.len() },
                ..Default::default()
            })?;
            (root, pso)
        };
        // SAFETY: an open list of ours; the view names a live buffer.
        self.run(|list| unsafe {
            list.SetComputeRootSignature(&root);
            list.SetPipelineState(&pso);
            list.SetComputeRootUnorderedAccessView(0, gpu);
            list.Dispatch(1, 1, 1);
        })
    }

    /// Milliseconds the card takes to copy `bytes` of `from` into its own
    /// memory, the best of three.
    fn copy_ms(&mut self, from: &ID3D12Resource, bytes: u64) -> windows::core::Result<f64> {
        let heap = D3D12_HEAP_PROPERTIES { Type: D3D12_HEAP_TYPE_DEFAULT, ..Default::default() };
        let mut to: Option<ID3D12Resource> = None;
        // SAFETY: plain creation.
        unsafe {
            self.device.CreateCommittedResource(&heap, D3D12_HEAP_FLAG_NONE, &buffer_desc(bytes, D3D12_RESOURCE_FLAG_NONE), D3D12_RESOURCE_STATE_COMMON, None, &mut to)?
        };
        let to = to.ok_or_else(windows::core::Error::empty)?;
        let mut best = f64::MAX;
        for _ in 0..3 {
            let started = std::time::Instant::now();
            // SAFETY: two live buffers of `bytes` bytes or more.
            self.run(|list| unsafe { list.CopyBufferRegion(&to, 0, from, 0, bytes) })?;
            best = best.min(started.elapsed().as_secs_f64() * 1000.0);
        }
        Ok(best)
    }
}

fn fill(at: *mut u8, len: usize, seed: u8) {
    for i in 0..len {
        // SAFETY: the caller's own committed memory of `len` bytes.
        unsafe { at.add(i).write((i as u8).wrapping_mul(31).wrapping_add(seed)) };
    }
}

fn same(at: *const u8, bytes: &[u8]) -> bool {
    // SAFETY: the caller's own committed memory of that length.
    unsafe { std::slice::from_raw_parts(at, bytes.len()) == bytes }
}

/// The process's working set in MB.
fn working_set_mb() -> u64 {
    use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    let mut counters = PROCESS_MEMORY_COUNTERS { cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32, ..Default::default() };
    // SAFETY: our own process and a sized structure.
    unsafe { K32GetProcessMemoryInfo(windows_sys::Win32::System::Threading::GetCurrentProcess(), &mut counters, counters.cb) };
    counters.WorkingSetSize as u64 >> 20
}

/// What the probe found. The lines are the whole account; the flags are
/// what the stages build on.
#[derive(Default)]
pub(crate) struct Probe {
    pub(crate) lines: Vec<String>,
    /// A part of private, write-watched memory opens, a buffer in it shows
    /// the memory's bytes to the GPU, also those the CPU wrote afterwards.
    pub(crate) part_reads: bool,
    /// What the GPU writes there (a copy, and a shader through unordered
    /// access) the CPU reads at the memory's address.
    pub(crate) part_writes: bool,
    /// The same two for a committed section, through a view of it.
    pub(crate) section_reads: bool,
    pub(crate) section_writes: bool,
    /// The section's heap outlives the view: the GPU's write with no view
    /// mapped shows in a view mapped afterwards.
    pub(crate) section_outlives_views: bool,
    /// A section made with `SEC_RESERVE` (as `xmem` makes the page pool)
    /// was refused.
    pub(crate) reserved_section_refused: bool,
}

/// Tries the openings on memory of the probe's own, made the way `xmem`
/// makes title memory, with a queue of its own on `device`; `memory`
/// gives the card's memory account (`Host::video_memory`) where there is
/// one. Nothing of the title's is touched. `mb` is the size of the cost
/// measurement (0 leaves it out).
pub(crate) fn probe(device: &ID3D12Device, memory: &dyn Fn() -> Option<[u64; 4]>, mb: usize) -> Probe {
    let mut p = Probe::default();
    let mut rig = match Rig::new(device) {
        Ok(rig) => rig,
        Err(e) => {
            p.lines.push(format!("no queue of its own: {e}"));
            return p;
        }
    };
    let mut options = D3D12_FEATURE_DATA_D3D12_OPTIONS::default();
    // SAFETY: a plain query that fills our structure.
    let _ = unsafe { device.CheckFeatureSupport(D3D12_FEATURE_D3D12_OPTIONS, (&raw mut options).cast(), size_of_val(&options) as u32) };
    p.lines.push(format!(
        "the device: ID3D12Device3 {}, ID3D12Device13 {} (parts of an allocation); cross-adapter row-major textures {}; heap tier {}",
        device.cast::<ID3D12Device3>().is_ok(),
        device.cast::<ID3D12Device13>().is_ok(),
        options.CrossAdapterRowMajorTextureSupported.as_bool(),
        options.ResourceHeapTier.0
    ));
    // SAFETY: memory of the probe's own, made and released here; every
    // address used lies inside it.
    unsafe {
        private(&mut p, &mut rig);
        section(&mut p, &mut rig);
        if mb > 0 {
            cost(&mut p, &mut rig, memory, mb);
        }
    }
    p.lines.push(format!(
        "VERDICT: private memory in place: reads {}, writes {}; the page pool's section in place: reads {}, writes {}, whatever the views do {}; \
         a reserved section is refused {} (the pool must be made committed to be opened)",
        p.part_reads, p.part_writes, p.section_reads, p.section_writes, p.section_outlives_views, p.reserved_section_refused
    ));
    p
}

fn describe(heap: &ID3D12Heap) -> String {
    // SAFETY: a plain query.
    let d = unsafe { heap.GetDesc() };
    format!(
        "heap of {} KiB: type {} (4 = custom), CPU pages {} (3 = write-back), pool {} (1 = the PC's memory), alignment {}, flags {:#x} (0x1 shared, 0x20 cross-adapter, 0x200 write watch, 0x400 shader atomics)",
        d.SizeInBytes >> 10,
        d.Properties.Type.0,
        d.Properties.CPUPageProperty.0,
        d.Properties.MemoryPoolPreference.0,
        d.Alignment,
        d.Flags.0
    )
}

/// Private memory, reserved as `xmem` reserves the title's heaps
/// (committed, read-write, write-watched): a part of it opened.
unsafe fn private(p: &mut Probe, rig: &mut Rig) {
    const SIZE: usize = 64 * K64;
    // SAFETY (the whole function): the allocation below, `SIZE` bytes.
    unsafe {
        let base = mem::VirtualAlloc(std::ptr::null(), SIZE, mem::MEM_RESERVE | mem::MEM_COMMIT | MEM_WRITE_WATCH, mem::PAGE_READWRITE).cast::<u8>();
        if base.is_null() {
            p.lines.push("private memory: none to try with".to_owned());
            return;
        }
        // The part: 16 pages from the 16th on.
        let (at, bytes) = (base.add(16 * K64), 16 * K64);
        let whole = open(&rig.device, From::Region(base as usize));
        p.lines.push(format!("private memory, the whole allocation (OpenExistingHeapFromAddress): {}", hr(&whole)));
        drop(whole);
        let opened = open(&rig.device, From::Part(at as usize, bytes));
        p.lines.push(format!("private memory, a part of it (OpenExistingHeapFromAddress1): {}", hr(&opened)));
        if let Ok(heap) = &opened {
            p.lines.push(format!("  {}", describe(heap)));
            let placed = place(&rig.device, heap, K64 as u64, 4 * K64 as u64);
            p.lines.push(format!("  a buffer placed in it (cross-adapter, unordered access): {}", hr(&placed)));
            if let Ok(buffer) = &placed {
                let memory = at.add(K64);
                fill(memory, 4 * K64, 1);
                let first = rig.fetch(buffer, 0, 4 * K64).is_ok_and(|got| same(memory, &got));
                fill(memory, 4 * K64, 77);
                let second = rig.fetch(buffer, 0, 4 * K64).is_ok_and(|got| same(memory, &got));
                p.part_reads = first && second;
                p.lines.push(format!("  the GPU reads the memory's bytes: {first}; and those the CPU wrote afterwards, with no call in between: {second}"));
                mem::ResetWriteWatch(base.cast(), SIZE);
                let new: Vec<u8> = (0..K64).map(|i| (i as u8) ^ 0x5a).collect();
                let copied = rig.store(buffer, 4096, &new).is_ok() && same(memory.add(4096), &new);
                let (mut found, mut count, mut granularity) = ([0usize; 64], 64usize, 0u32);
                let watched = mem::GetWriteWatch(0, base.cast(), SIZE, found.as_mut_ptr().cast(), &mut count, &mut granularity) == 0;
                memory.cast::<[u32; 3]>().write([40, 2, 0]);
                let shaded = rig.shade(buffer.GetGPUVirtualAddress());
                let shader = shaded.is_ok() && memory.cast::<[u32; 3]>().read()[2] == 42;
                p.part_writes = copied && shader;
                p.lines.push(format!(
                    "  the CPU reads at the memory's address what the GPU wrote: by a copy {copied}; by a shader through unordered access {shader} ({}); \
                     write watching saw {} of the copy's 16 pages{}",
                    hr(&shaded),
                    if watched { count } else { 0 },
                    if watched { "" } else { " (the asking failed)" }
                ));
            }
            // What the title can still do with the pages while the heap stands.
            let mut old = 0;
            let protect_in = mem::VirtualProtect(at.add(8 * K64).cast(), K64, mem::PAGE_READONLY, &mut old) != 0;
            if protect_in {
                mem::VirtualProtect(at.add(8 * K64).cast(), K64, mem::PAGE_READWRITE, &mut old);
            }
            let decommit_in = mem::VirtualFree(at.add(9 * K64).cast(), K64, mem::MEM_DECOMMIT) != 0;
            let decommit_out = mem::VirtualFree(base.add(40 * K64).cast(), K64, mem::MEM_DECOMMIT) != 0;
            p.lines.push(format!(
                "  with the heap standing, the title's own calls: read-only inside the part {protect_in}, decommit inside {decommit_in}, decommit outside {decommit_out} \
                 (false inside means the heap must go before the title frees or guards those pages)"
            ));
            drop(placed);
        }
        drop(opened);
        let freed = mem::VirtualFree(base.cast(), 0, mem::MEM_RELEASE) != 0;
        p.lines.push(format!("  released after the heap went: {freed}"));
    }
}

/// A section and a view of it in a placeholder, as `xmem` maps physical
/// pages: reserved (as it is made today) and committed.
unsafe fn section(p: &mut Probe, rig: &mut Rig) {
    const SIZE: usize = 32 * K64;
    // SAFETY (the whole function): the sections, placeholder and views
    // made below.
    unsafe {
        let process = windows_sys::Win32::System::Threading::GetCurrentProcess();
        let invalid = windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        let reserved = mem::CreateFileMappingW(invalid, std::ptr::null(), mem::PAGE_READWRITE | mem::SEC_RESERVE, 0, SIZE as u32, std::ptr::null());
        if !reserved.is_null() {
            let opened = open(&rig.device, From::Section(reserved as usize));
            p.reserved_section_refused = opened.is_err();
            p.lines.push(format!("a section made reserved, as the page pool is today (OpenExistingHeapFromFileMapping): {}", hr(&opened)));
            drop(opened);
            windows_sys::Win32::Foundation::CloseHandle(reserved);
        }
        let handle = mem::CreateFileMappingW(invalid, std::ptr::null(), mem::PAGE_READWRITE | mem::SEC_COMMIT, 0, SIZE as u32, std::ptr::null());
        let hole = mem::VirtualAlloc2(process, std::ptr::null(), SIZE, mem::MEM_RESERVE | mem::MEM_RESERVE_PLACEHOLDER, mem::PAGE_NOACCESS, std::ptr::null_mut(), 0).cast::<u8>();
        if handle.is_null() || hole.is_null() {
            p.lines.push("a committed section: none to try with".to_owned());
            return;
        }
        // Pages 4..12 of the section at the placeholder's start.
        mem::VirtualFree(hole.cast(), 8 * K64, mem::MEM_RELEASE | mem::MEM_PRESERVE_PLACEHOLDER);
        let view = mem::MapViewOfFile3(handle, process, hole.cast(), (4 * K64) as u64, 8 * K64, mem::MEM_REPLACE_PLACEHOLDER, mem::PAGE_READWRITE, std::ptr::null_mut(), 0);
        let opened = open(&rig.device, From::Section(handle as usize));
        p.lines.push(format!("a section made committed (OpenExistingHeapFromFileMapping): {}", hr(&opened)));
        let mut unmapped = false;
        if let (Ok(heap), false) = (&opened, view.Value.is_null()) {
            p.lines.push(format!("  {}", describe(heap)));
            // The section's page 5 is the view's second page.
            let placed = place(&rig.device, heap, 5 * K64 as u64, 2 * K64 as u64);
            p.lines.push(format!("  a buffer placed at the section's offset of a view's pages: {}", hr(&placed)));
            if let Ok(buffer) = &placed {
                let memory = hole.add(K64);
                fill(memory, 2 * K64, 3);
                p.section_reads = rig.fetch(buffer, 0, 2 * K64).is_ok_and(|got| same(memory, &got));
                let new: Vec<u8> = (0..K64).map(|i| (i as u8) ^ 0x33).collect();
                p.section_writes = rig.store(buffer, 0, &new).is_ok() && same(memory, &new);
                // The guard of `watch.rs`: the view read-only.
                let mut old = 0;
                let guarded = mem::VirtualProtect(memory.cast(), K64, mem::PAGE_READONLY, &mut old) != 0;
                let new: Vec<u8> = (0..K64).map(|i| (i as u8) ^ 0x44).collect();
                let through = rig.store(buffer, 0, &new).is_ok() && same(memory, &new);
                // The view goes; the GPU writes; another view shows it.
                unmapped = mem::UnmapViewOfFile2(process, view, mem::MEM_PRESERVE_PLACEHOLDER) != 0;
                let new: Vec<u8> = (0..K64).map(|i| (i as u8) ^ 0x55).collect();
                let stored = rig.store(buffer, 0, &new).is_ok();
                let other = mem::MapViewOfFile(handle, mem::FILE_MAP_WRITE, 0, (5 * K64) as u32, K64);
                p.section_outlives_views = unmapped && stored && !other.Value.is_null() && same(other.Value.cast(), &new);
                p.lines.push(format!(
                    "  the GPU reads the view's bytes {}; the CPU reads through the view what the GPU wrote {}; the view made read-only under the heap {guarded}, \
                     and the GPU writes it all the same {through}; the view unmapped under the heap {unmapped}, the GPU's write then shows in a view mapped afterwards {}",
                    p.section_reads, p.section_writes, p.section_outlives_views
                ));
                if !other.Value.is_null() {
                    mem::UnmapViewOfFile(other);
                }
            }
        }
        drop(opened);
        if !unmapped && !view.Value.is_null() {
            mem::UnmapViewOfFile2(process, view, mem::MEM_PRESERVE_PLACEHOLDER);
        }
        windows_sys::Win32::Foundation::CloseHandle(handle);
        // The placeholder was split in two: each half is released.
        mem::VirtualFree(hole.cast(), 0, mem::MEM_RELEASE);
        mem::VirtualFree(hole.add(8 * K64).cast(), 0, mem::MEM_RELEASE);
    }
}

/// What opening costs, on `mb` MB each of private memory never touched
/// and of a committed section never touched: the time, the working set,
/// the card's account of the PC's memory shared with it; and how fast the
/// card copies out of such a heap against a shared buffer of today's kind.
unsafe fn cost(p: &mut Probe, rig: &mut Rig, memory: &dyn Fn() -> Option<[u64; 4]>, mb: usize) {
    let bytes = mb << 20;
    let shared = || memory().map_or(0, |m| m[3] >> 20);
    let ms = |speed: Option<f64>| speed.map_or("?".to_owned(), |ms| format!("{ms:.1}"));
    // SAFETY (the whole function): the allocation and the section below.
    unsafe {
        let base = mem::VirtualAlloc(std::ptr::null(), bytes, mem::MEM_RESERVE | mem::MEM_COMMIT | MEM_WRITE_WATCH, mem::PAGE_READWRITE).cast::<u8>();
        if !base.is_null() {
            let (set, account, started) = (working_set_mb(), shared(), std::time::Instant::now());
            let opened = open(&rig.device, From::Part(base as usize, bytes));
            let took = started.elapsed().as_secs_f64() * 1000.0;
            let placed = opened.as_ref().ok().and_then(|heap| place(&rig.device, heap, 0, bytes as u64).ok());
            let speed = placed.as_ref().and_then(|buffer| rig.copy_ms(buffer, bytes as u64).ok());
            p.lines.push(format!(
                "cost, {mb} MB of private memory never touched: {}; opened in {took:.1} ms; working set {set} -> {} MB; shared with the card {account} -> {} MB; \
                 the card copies it out in {} ms",
                hr(&opened),
                working_set_mb(),
                shared(),
                ms(speed)
            ));
            drop((placed, opened));
            mem::VirtualFree(base.cast(), 0, mem::MEM_RELEASE);
        }
        let invalid = windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        let handle = mem::CreateFileMappingW(invalid, std::ptr::null(), mem::PAGE_READWRITE | mem::SEC_COMMIT, (bytes as u64 >> 32) as u32, bytes as u32, std::ptr::null());
        if !handle.is_null() {
            let (set, account, started) = (working_set_mb(), shared(), std::time::Instant::now());
            let opened = open(&rig.device, From::Section(handle as usize));
            let took = started.elapsed().as_secs_f64() * 1000.0;
            let (set_opened, account_opened) = (working_set_mb(), shared());
            let placed = opened.as_ref().ok().and_then(|heap| place(&rig.device, heap, 0, bytes as u64).ok());
            let speed = placed.as_ref().and_then(|buffer| rig.copy_ms(buffer, bytes as u64).ok());
            p.lines.push(format!(
                "cost, {mb} MB of a committed section never touched: {}; opened in {took:.1} ms; working set {set} -> {set_opened} -> after the card read all of it {} MB; \
                 shared with the card {account} -> {account_opened} -> {} MB; the card copies it out in {} ms",
                hr(&opened),
                working_set_mb(),
                shared(),
                ms(speed)
            ));
            drop((placed, opened));
            windows_sys::Win32::Foundation::CloseHandle(handle);
        }
        // Today's kind of host copy, for the comparison.
        let heap = D3D12_HEAP_PROPERTIES {
            Type: D3D12_HEAP_TYPE_CUSTOM,
            CPUPageProperty: D3D12_CPU_PAGE_PROPERTY_WRITE_BACK,
            MemoryPoolPreference: D3D12_MEMORY_POOL_L0,
            ..Default::default()
        };
        let mut buffer: Option<ID3D12Resource> = None;
        let made = rig.device.CreateCommittedResource(
            &heap,
            D3D12_HEAP_FLAG_NONE,
            &buffer_desc(bytes as u64, D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS),
            D3D12_RESOURCE_STATE_COMMON,
            None,
            &mut buffer,
        );
        if let (Ok(()), Some(buffer)) = (made, buffer) {
            let speed = rig.copy_ms(&buffer, bytes as u64).ok();
            p.lines.push(format!("cost, for comparison: the card copies {mb} MB out of a shared buffer of today's kind in {} ms", ms(speed)));
        }
    }
}

// The census: which of the title memory that has host copies today could
// be opened, and by which opening.

/// Counts and bytes by kind, in the order of [`KINDS`].
#[derive(Default, Clone, Copy)]
struct Tally([(u64, u64); 6]);

const KINDS: [&str; 6] = [
    "private, committed whole (a part can be opened)",
    "view memory, one run of a section (one placed buffer)",
    "view memory, scattered pages",
    "view memory with unmapped pages",
    "private but not committed whole, or guarded",
    "other",
];

fn kind_of(at: usize, len: usize, known: &mut Vec<(usize, usize)>) -> usize {
    match cover(at, len) {
        Cover::Run(..) => return 1,
        Cover::Scattered => return 2,
        Cover::Holes => return 3,
        Cover::None => {}
    }
    let end = at + len;
    if known.iter().any(|&(from, to)| from <= at && end <= to) {
        return 0;
    }
    // SAFETY: plain data filled in by the query.
    let mut info: mem::MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out pointer of the right size.
    let n = unsafe { mem::VirtualQuery(at as *const c_void, &mut info, size_of_val(&info)) };
    if n == 0 {
        return 5;
    }
    let reach = (info.BaseAddress as usize).saturating_add(info.RegionSize);
    if info.Type == mem::MEM_PRIVATE && info.State == mem::MEM_COMMIT && info.Protect == mem::PAGE_READWRITE {
        known.push((info.BaseAddress as usize, reach));
        return if reach >= end { 0 } else { 4 };
    }
    match info.Type {
        mem::MEM_PRIVATE => 4,
        mem::MEM_MAPPED => 3,
        _ => 5,
    }
}

/// The census lines for `spans` (start, bytes, whether a window outside
/// buffers).
fn census_of(spans: &[(u64, u64, bool)]) -> Vec<String> {
    let mut known = Vec::new();
    let (mut buffers, mut windows) = (Tally::default(), Tally::default());
    for &(start, len, window) in spans {
        let kind = kind_of(start as usize, len as usize, &mut known);
        let tally = if window { &mut windows } else { &mut buffers };
        tally.0[kind].0 += 1;
        tally.0[kind].1 += len;
    }
    let mut lines = Vec::new();
    for (name, tally) in [("title buffers", buffers), ("windows outside buffers", windows)] {
        let all = tally.0.iter().fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
        lines.push(format!("census, {name}: {} of {} MB", all.0, all.1 >> 20));
        for (kind, &(n, bytes)) in KINDS.iter().zip(&tally.0) {
            if n > 0 {
                lines.push(format!("census,   {kind}: {n} of {} MB", bytes >> 20));
            }
        }
    }
    let v = views();
    let (count, bytes) = (v.views.len(), v.views.values().map(|view| view.0 as u64).sum::<u64>());
    let pages = v.views.values().filter(|view| view.0 == K64).count();
    let big = v.views.values().map(|view| view.0).max().unwrap_or(0);
    lines.push(format!(
        "census, the title's views of physical pages: {count} of {} MB; {pages} of them one 64 KiB page; the longest {} MB",
        bytes >> 20,
        big >> 20
    ));
    for &(_, bytes, native_importable, _) in &v.sections {
        lines.push(format!(
            "census, a section of {} MB, {}",
            bytes >> 20,
            if native_importable {
                "eligible to be opened as one native heap"
            } else {
                "excluded from native heap imports by its backing"
            }
        ));
    }
    lines
}

/// With [`probe_level`] 2: one part of the title's own private memory
/// (the start of the biggest such title buffer, 4 MiB at most) is opened
/// for a moment, a buffer placed, 64 KiB read by the GPU and compared
/// with what the CPU reads there (the title may be writing it meanwhile:
/// the count of equal bytes is given), and all of it released. While the
/// heap stands (milliseconds) a `VirtualFree` of the title's on those
/// pages would fail.
fn real_part(spans: &[(u64, u64, bool)]) -> Vec<String> {
    let Some(host) = crate::host::host() else {
        return Vec::new();
    };
    let mut known = Vec::new();
    let found = spans
        .iter()
        .filter(|s| !s.2 && s.1 >= 2 * K64 as u64)
        .filter(|s| kind_of(s.0 as usize, s.1 as usize, &mut known) == 0)
        .max_by_key(|s| s.1);
    let Some(&(start, len, _)) = found else {
        return vec!["the title's memory: no title buffer in private, committed memory to try".to_owned()];
    };
    let at = (start as usize).next_multiple_of(K64);
    let bytes = ((start + len) as usize).saturating_sub(at).min(4 << 20) & !(K64 - 1);
    if bytes == 0 || !private_whole(at, bytes) {
        return vec!["the title's memory: the buffer found holds no whole 64 KiB page that is still committed".to_owned()];
    }
    let mut lines = Vec::new();
    let (set, started) = (working_set_mb(), std::time::Instant::now());
    let opened = open(&host.device, From::Part(at, bytes));
    lines.push(format!(
        "the title's memory, {} KiB at {at:#x} (of the title buffer {start:#x}+{len:#x}): {}; in {:.1} ms; working set {set} -> {} MB",
        bytes >> 10,
        hr(&opened),
        started.elapsed().as_secs_f64() * 1000.0,
        working_set_mb()
    ));
    if let Ok(heap) = &opened {
        let placed = place(&host.device, heap, 0, bytes as u64);
        lines.push(format!("  a buffer placed over it: {}", hr(&placed)));
        if let (Ok(buffer), Ok(mut rig)) = (&placed, Rig::new(&host.device)) {
            let mut before = vec![0u8; K64];
            crate::host::copy_mapped(before.as_mut_ptr(), at as *const u8, K64, false);
            let got = rig.fetch(buffer, 0, K64);
            let mut after = vec![0u8; K64];
            crate::host::copy_mapped(after.as_mut_ptr(), at as *const u8, K64, false);
            match got {
                Ok(got) => {
                    let equal = (0..K64).filter(|&i| got[i] == before[i] || got[i] == after[i]).count();
                    let zeros = got.iter().filter(|&&b| b == 0).count();
                    lines.push(format!(
                        "  the GPU read 64 KiB of the title's own bytes: {equal} of {K64} equal to what the CPU read just before or just after ({zeros} of them zero)"
                    ));
                }
                Err(e) => lines.push(format!("  the GPU's read failed: {e}")),
            }
        }
    }
    lines
}

/// Called once a second by the thread that submits, before a submission
/// (`host::sweep`): with [`probe_level`], the probe at the first call, the
/// census (on a thread of its own: it asks Windows about every copy) 30
/// and 150 seconds later.
pub(crate) fn tick() {
    if level() > 0 {
        say();
    }
    if probe_level() == 0 {
        return;
    }
    static STARTED: AtomicU64 = AtomicU64::new(0);
    static DONE: AtomicU64 = AtomicU64::new(0);
    let now = crate::host::now_ms().max(1);
    let started = match STARTED.compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => {
            let Some(host) = crate::host::host() else {
                return;
            };
            let mb = std::env::var("VICTORY_INPLACE_PROBE_MB").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(64usize);
            let took = std::time::Instant::now();
            let probe = probe(&host.device, &|| host.video_memory(), mb.min(1024));
            for line in &probe.lines {
                tracing::info!("in place probe: {line}");
            }
            tracing::info!("in place probe: took {:.0} ms", took.elapsed().as_secs_f64() * 1000.0);
            now
        }
        Err(started) => started,
    };
    let due = match DONE.load(Ordering::Relaxed) {
        0 => now >= started + 30_000,
        1 => now >= started + 150_000,
        _ => false,
    };
    if due {
        let which = DONE.fetch_add(1, Ordering::Relaxed);
        std::thread::spawn(move || {
            let spans = crate::shadow::spans();
            for line in census_of(&spans) {
                tracing::info!("in place {line}");
            }
            if which == 0 && probe_level() >= 2 {
                for line in real_part(&spans) {
                    tracing::info!("in place probe: {line}");
                }
            }
        });
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Views as the runtime tells them: a range inside one view, or over
    /// views that continue each other in one section, is one run; over
    /// views from elsewhere it is scattered; over a gap it has holes.
    #[test]
    fn the_views_say_how_much_of_a_range_is_there() {
        const K64: usize = 64 << 10;
        // Addresses nothing has: only the record is asked.
        let at = 0x7ff1_0000_0000_usize;
        for (block, blocks) in [(0, 1), (1, 1), (4, 2)] {
            super::title_memory_view(at + block * K64, blocks * K64, 7, 0);
        }
        let shown = |from: usize, len: usize| super::shown_bytes(at + from, len);
        assert_eq!(shown(0, 8 * K64), Some(4 * K64 as u64));
        assert_eq!(shown(100, K64), Some(K64 as u64));
        assert_eq!(shown(K64 + 100, 2 * K64), Some(K64 as u64 - 100));
        assert_eq!(shown(5 * K64 + 1, 10), Some(10));
        assert_eq!(shown(2 * K64, 2 * K64), None);
        assert_eq!(shown(6 * K64, 2 * K64), None);
        // The same as runs: views that touch are one, cut to the range.
        let runs = |from: usize, len: usize| super::shown_runs(at + from, len);
        assert_eq!(runs(0, 8 * K64), vec![(at, 2 * K64), (at + 4 * K64, 2 * K64)]);
        assert_eq!(runs(100, K64), vec![(at + 100, K64)]);
        assert_eq!(runs(5 * K64 + 1, 10), vec![(at + 5 * K64 + 1, 10)]);
        assert_eq!(runs(2 * K64, 2 * K64), vec![]);
        super::views_gone(at + K64, K64);
        assert_eq!(shown(0, 2 * K64), Some(K64 as u64));
        assert_eq!(runs(0, 2 * K64), vec![(at, K64)]);
        super::views_gone(at, 8 * K64);
        assert_eq!(shown(0, 8 * K64), None);
    }

    #[test]
    fn views_say_what_one_placed_buffer_could_show() {
        let mut views = BTreeMap::new();
        let at = 0x7_0000_0000usize;
        views.insert(at, (4 * K64, 9, 16 * K64 as u64));
        // Continues the first in the section.
        views.insert(at + 4 * K64, (2 * K64, 9, 20 * K64 as u64));
        // Follows in address, from elsewhere in the section.
        views.insert(at + 6 * K64, (K64, 9, 3 * K64 as u64));
        // After a gap of one page.
        views.insert(at + 8 * K64, (K64, 9, 4 * K64 as u64));
        assert_eq!(cover_in(&views, at + K64, 2 * K64), Cover::Run(9, 17 * K64 as u64));
        assert_eq!(cover_in(&views, at + K64, 5 * K64), Cover::Run(9, 17 * K64 as u64));
        assert_eq!(cover_in(&views, at, 7 * K64), Cover::Scattered);
        assert_eq!(cover_in(&views, at + 6 * K64, 3 * K64), Cover::Holes);
        assert_eq!(cover_in(&views, at + 7 * K64, K64), Cover::None);
        assert_eq!(cover_in(&views, at - K64, 2 * K64), Cover::None);
    }

    /// The stretch around a run: views on both sides that follow in memory
    /// and in the section, up to a view from elsewhere or a gap.
    #[test]
    fn a_stretch_is_the_views_around_a_run_that_follow_in_the_section() {
        let mut views = BTreeMap::new();
        let at = 0x7_2000_0000usize;
        // From elsewhere in the section, just below.
        views.insert(at - K64, (K64, 9, 40 * K64 as u64));
        for (k, n) in [(0usize, 2usize), (2, 3), (5, 1)] {
            views.insert(at + k * K64, (n * K64, 9, ((10 + k) * K64) as u64));
        }
        // Next in memory, of another section; then a gap.
        views.insert(at + 6 * K64, (K64, 8, 16 * K64 as u64));
        views.insert(at + 8 * K64, (K64, 9, 18 * K64 as u64));
        let whole = Some((at, 6 * K64, 9, 10 * K64 as u64));
        assert_eq!(stretch_in(&views, at + 3 * K64 + 5, 10), whole);
        assert_eq!(stretch_in(&views, at, 6 * K64), whole);
        assert_eq!(stretch_in(&views, at + 5 * K64, 2 * K64), None, "into the other section");
        assert_eq!(stretch_in(&views, at + 6 * K64, K64), Some((at + 6 * K64, K64, 8, 16 * K64 as u64)));
        assert_eq!(stretch_in(&views, at + 7 * K64, K64), None, "the gap");
    }

    /// What the runtime forgets when memory is mapped anew.
    #[test]
    fn remapped_memory_forgets_its_views() {
        let at = 0x7_4000_0000usize;
        title_memory_view(at, 4 * K64, 77, 0);
        title_memory_view(at + 4 * K64, K64, 77, 4 * K64 as u64);
        assert_eq!(cover(at, 5 * K64), Cover::Run(77, 0));
        // One page inside the first view goes: the whole view is forgotten
        // (the runtime maps and tells again what stays of it).
        views_gone(at + K64, K64);
        assert_eq!(cover(at, K64), Cover::None);
        assert_eq!(cover(at + 4 * K64, K64), Cover::Run(77, 4 * K64 as u64));
        views_gone(at + 4 * K64, K64);
        assert_eq!(cover(at + 4 * K64, K64), Cover::None);
    }

    #[test]
    fn native_import_requires_the_current_eligible_section_generation() {
        const AT: usize = 0x6d00_0000_0000;
        // SAFETY: a pagefile section owned and closed by this test.
        unsafe {
            let section = mem::CreateFileMappingW(
                windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE,
                std::ptr::null(),
                mem::PAGE_READWRITE | mem::SEC_COMMIT,
                0,
                (2 * K64) as u32,
                std::ptr::null(),
            );
            assert!(!section.is_null());
            let handle = section as usize;

            title_memory_section(handle, (2 * K64) as u64, false);
            title_memory_view(AT, K64, handle, 0);
            title_memory_view(AT + K64, K64, handle, K64 as u64);
            assert!(
                native_stretch(AT, 2 * K64).is_none(),
                "an ineligible backing must not reach a native import API"
            );

            // Reusing a numeric handle with different eligibility cannot
            // bless views that still identify the previous generation.
            title_memory_section(handle, (2 * K64) as u64, true);
            assert!(native_stretch(AT, 2 * K64).is_none());
            views_gone(AT, 2 * K64);

            // Independent eligible sections retain their existing import.
            title_memory_view(AT, 2 * K64, handle, 0);
            let duplicate = native_stretch(AT, 2 * K64).expect("eligible current section");
            assert!(!duplicate.section.is_null());
            drop(duplicate);

            // Once the section owner is gone, even an address record that
            // has not yet been retired cannot make a recycled handle valid.
            title_memory_section_gone(handle);
            assert!(native_stretch(AT, 2 * K64).is_none());
            views_gone(AT, 2 * K64);
            windows_sys::Win32::Foundation::CloseHandle(section);
        }
    }

    /// Only private memory committed whole, read-write, is taken for a part.
    #[test]
    fn only_private_memory_committed_whole_is_a_part() {
        // SAFETY: an allocation of the test's own.
        unsafe {
            let base = mem::VirtualAlloc(std::ptr::null(), 8 * K64, mem::MEM_RESERVE, mem::PAGE_NOACCESS).cast::<u8>();
            assert!(!base.is_null());
            assert!(!private_whole(base as usize, K64), "reserved only");
            mem::VirtualAlloc(base.cast(), 4 * K64, mem::MEM_COMMIT, mem::PAGE_READWRITE);
            assert!(private_whole(base as usize, 4 * K64));
            assert!(private_whole(base as usize + K64, 2 * K64));
            assert!(!private_whole(base as usize, 5 * K64), "reaches into the reserved half");
            let mut old = 0;
            mem::VirtualProtect(base.cast(), K64, mem::PAGE_READONLY, &mut old);
            assert!(!private_whole(base as usize, 2 * K64), "a guarded page");
            mem::VirtualFree(base.cast(), 0, mem::MEM_RELEASE);
        }
    }

    pub(crate) fn warp() -> Option<ID3D12Device> {
        use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_12_0;
        use windows::Win32::Graphics::Dxgi::*;
        // SAFETY: plain DXGI queries and device creation on the software
        // adapter; a card is never opened.
        unsafe {
            let factory: IDXGIFactory4 = CreateDXGIFactory2(DXGI_CREATE_FACTORY_FLAGS(0)).ok()?;
            let adapter: IDXGIAdapter = factory.EnumWarpAdapter().ok()?;
            let desc = adapter.cast::<IDXGIAdapter1>().ok()?.GetDesc1().ok()?;
            if desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32 == 0 {
                return None;
            }
            let mut device: Option<ID3D12Device> = None;
            D3D12CreateDevice(&adapter, D3D_FEATURE_LEVEL_12_0, &mut device).ok()?;
            device
        }
    }

    /// The probe, whole, on the software adapter: the same calls the card
    /// gets. The runtime's and the kernel's rules hold there; the card's
    /// driver is what a run with `VICTORY_INPLACE_PROBE=1` adds.
    #[test]
    fn warp_probe_opens_title_like_memory_and_the_gpu_sees_its_bytes() {
        let _turn = crate::indirect::tests::warp_turn();
        let Some(device) = warp() else { return };
        if device.cast::<ID3D12Device13>().is_err() {
            eprintln!("no ID3D12Device13 here: parts of an allocation cannot be opened");
            return;
        }
        let probe = probe(&device, &|| None, 4);
        for line in &probe.lines {
            eprintln!("in place probe: {line}");
        }
        assert!(probe.part_reads, "the GPU reads private memory in place");
        assert!(probe.part_writes, "GPU writes land in private memory");
        assert!(probe.section_reads && probe.section_writes, "a committed section in place");
        assert!(probe.section_outlives_views, "the section's heap does not depend on views");
        assert!(probe.reserved_section_refused, "a reserved section is refused");
    }

    /// Stage 1's own call on the software adapter: a title buffer that
    /// begins and ends off the 64 KiB lines is placed over its pages, the
    /// GPU reads the buffer's bytes at the offset the views use, and its
    /// write lands at the title's address. Memory that is not committed
    /// whole is turned down without asking the host.
    #[test]
    fn warp_a_title_buffer_in_place_shows_its_bytes_at_its_offset() {
        let _turn = crate::indirect::tests::warp_turn();
        let Some(device) = warp() else { return };
        if device.cast::<ID3D12Device13>().is_err() {
            return;
        }
        // SAFETY: an allocation of the test's own.
        unsafe {
            let base = mem::VirtualAlloc(std::ptr::null(), 8 * K64, mem::MEM_RESERVE | mem::MEM_COMMIT | MEM_WRITE_WATCH, mem::PAGE_READWRITE).cast::<u8>();
            let (start, len) = (base as u64 + K64 as u64 + 0x1230, 2 * K64 as u64 + 5);
            let placed = place_part(&device, start, len).unwrap_or_else(|e| panic!("not placed: {e:?}"));
            assert_eq!(placed.bias, 0x1230);
            assert_eq!(placed.gpu, placed.buffer.GetGPUVirtualAddress() + 0x1230);
            assert_eq!(placed.buffer.GetDesc().Width, 3 * K64 as u64, "the pages that hold the buffer");
            let mut rig = Rig::new(&device).unwrap();
            fill(start as *mut u8, len as usize, 7);
            let got = rig.fetch(&placed.buffer, placed.bias, len as usize).unwrap();
            assert!(same(start as *const u8, &got), "the GPU reads the title buffer's bytes");
            rig.store(&placed.buffer, placed.bias + 16, &[0xa5; 64]).unwrap();
            assert!(same((start + 16) as *const u8, &[0xa5; 64]), "the GPU's write is at the title's address");
            drop(placed);
            // Half of it decommitted: turned down, the host not asked.
            // The heap lets go of the pages a moment after its last
            // reference, if the adapter is busy with other tests' work.
            let gone = (0..500).any(|_| {
                let done = mem::VirtualFree(base.add(2 * K64).cast(), K64, mem::MEM_DECOMMIT) != 0;
                if !done {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                done
            });
            assert!(gone, "the heap keeps the pages");
            assert!(matches!(place_part(&device, start, len), Err(None)));
            mem::VirtualFree(base.cast(), 0, mem::MEM_RELEASE);
        }
    }

    /// The census names each kind of memory.
    #[test]
    fn census_tells_private_memory_from_views() {
        // SAFETY: an allocation of the test's own.
        unsafe {
            let base = mem::VirtualAlloc(std::ptr::null(), 8 * K64, mem::MEM_RESERVE | mem::MEM_COMMIT, mem::PAGE_READWRITE) as u64;
            let view = 0x7_8000_0000u64;
            title_memory_view(view as usize, 2 * K64, 5, 0);
            title_memory_view(view as usize + 2 * K64, K64, 5, 9 * K64 as u64);
            let lines = census_of(&[(base, 2 * K64 as u64, false), (base + 4 * K64 as u64, K64 as u64, true), (view, K64 as u64, true), (view, 3 * K64 as u64, false)]);
            let text = lines.join("\n");
            assert!(text.contains("census, title buffers: 2 of"), "{text}");
            assert!(text.contains("census,   private, committed whole (a part can be opened): 1 of"), "{text}");
            assert!(text.contains("census,   view memory, scattered pages: 1 of"), "{text}");
            assert!(text.contains("census,   view memory, one run of a section (one placed buffer): 1 of"), "{text}");
            views_gone(view as usize, 3 * K64);
            mem::VirtualFree(base as *mut c_void, 0, mem::MEM_RELEASE);
        }
    }

    /// The openability predicate names the two backing kinds a placement can use and the reasons
    /// the other ranges cannot be opened, without creating anything.
    #[test]
    fn openability_names_private_and_view_memory_and_the_refusals() {
        let _turn = crate::indirect::tests::warp_turn();
        const K: usize = 64 << 10;
        // SAFETY: allocations of the test's own.
        unsafe {
            let private = mem::VirtualAlloc(std::ptr::null(), 8 * K, mem::MEM_RESERVE | mem::MEM_COMMIT, mem::PAGE_READWRITE) as u64;
            assert_eq!(openability(private, 4 * K as u64), Openability::Private);
            let reserved = mem::VirtualAlloc(std::ptr::null(), 8 * K, mem::MEM_RESERVE, mem::PAGE_NOACCESS) as u64;
            assert_eq!(openability(reserved, K as u64), Openability::Refused(NotOpenable::Unmapped));
            mem::VirtualFree(private as *mut c_void, 0, mem::MEM_RELEASE);
            mem::VirtualFree(reserved as *mut c_void, 0, mem::MEM_RELEASE);
        }
        // A range only the view registry knows, at one section run; then adjacent views from
        // elsewhere (scattered) and a gap (holes).
        let at = 0x7_9000_0000usize;
        title_memory_view(at, 2 * K, 77, 8 * K as u64);
        assert_eq!(openability(at as u64, 2 * K as u64), Openability::View { section: 77, offset: 8 * K as u64 });
        title_memory_view(at + 2 * K, K, 78, 0);
        assert_eq!(openability(at as u64, 3 * K as u64), Openability::Refused(NotOpenable::Scattered));
        title_memory_view(at + 4 * K, K, 77, 9 * K as u64);
        assert_eq!(openability(at as u64, 5 * K as u64), Openability::Refused(NotOpenable::Holes));
        views_gone(at, 5 * K);
        assert_eq!(openability(at as u64, K as u64), Openability::Refused(NotOpenable::Unmapped));
    }

    /// Our own view of a section run is unmapped when the last placed buffer that holds it goes,
    /// and not before: a heap is opened on it, so it must outlive the heap.
    #[test]
    fn our_section_view_is_unmapped_with_its_last_holder() {
        let _turn = crate::indirect::tests::warp_turn();
        const K: usize = 64 << 10;
        // SAFETY (the whole test): the section, placeholder and views made here.
        unsafe {
            let process = windows_sys::Win32::System::Threading::GetCurrentProcess();
            let section = mem::CreateFileMappingW(
                windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE,
                std::ptr::null(),
                mem::PAGE_READWRITE | mem::SEC_RESERVE,
                0,
                8 * K as u32,
                std::ptr::null(),
            );
            assert!(!section.is_null());
            let hole = mem::VirtualAlloc2(
                process,
                std::ptr::null(),
                8 * K,
                mem::MEM_RESERVE | mem::MEM_RESERVE_PLACEHOLDER,
                mem::PAGE_NOACCESS,
                std::ptr::null_mut(),
                0,
            )
            .cast::<u8>();
            assert!(!hole.is_null());
            mem::VirtualFree(hole.cast(), 4 * K, mem::MEM_RELEASE | mem::MEM_PRESERVE_PLACEHOLDER);
            // A title view of the section's first four pages, committed as `xmem` commits them.
            let view = mem::MapViewOfFile3(
                section,
                process,
                hole.cast(),
                0,
                4 * K,
                mem::MEM_REPLACE_PLACEHOLDER,
                mem::PAGE_READWRITE,
                std::ptr::null_mut(),
                0,
            );
            assert!(!view.Value.is_null());
            assert!(!mem::VirtualAlloc(view.Value, 4 * K, mem::MEM_COMMIT, mem::PAGE_READWRITE).is_null());
            let state = |at: usize| {
                let mut info: mem::MEMORY_BASIC_INFORMATION = std::mem::zeroed();
                let n = mem::VirtualQuery(at as *const c_void, &mut info, std::mem::size_of_val(&info));
                if n == 0 { 0 } else { info.State }
            };
            let ours = super::SectionView::map(section as usize, 0, 2 * K).expect("a view of ours");
            let base = ours.base();
            assert_eq!(state(base), mem::MEM_COMMIT, "our view is a mapping");
            let second = ours.clone();
            drop(ours);
            assert_eq!(state(base), mem::MEM_COMMIT, "held by the second reference");
            drop(second);
            assert_ne!(state(base), mem::MEM_COMMIT, "unmapped with the last holder");
            assert_ne!(mem::UnmapViewOfFile2(process, view, mem::MEM_PRESERVE_PLACEHOLDER), 0);
            mem::VirtualFree(hole.cast(), 0, mem::MEM_RELEASE);
            mem::VirtualFree(hole.add(4 * K).cast(), 0, mem::MEM_RELEASE);
            windows_sys::Win32::Foundation::CloseHandle(section);
        }
    }

    /// A window of the page pool over more than one title view is placed through our own view of
    /// its run: the card reads and writes the title's bytes, the title's views stay free to
    /// change, and our view is unmapped with the last placed buffer.
    #[test]
    fn warp_a_page_pool_window_is_placed_over_our_view_of_its_run() {
        const K: usize = 64 << 10;
        let _turn = crate::indirect::tests::warp_turn();
        let Some(device) = warp() else { return; };
        if windows::core::Interface::cast::<ID3D12Device13>(&device).is_err() {
            return;
        }
        // SAFETY (the whole test): the section, placeholder and views made here.
        unsafe {
            let process = windows_sys::Win32::System::Threading::GetCurrentProcess();
            let section = mem::CreateFileMappingW(
                windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE,
                std::ptr::null(),
                mem::PAGE_READWRITE | mem::SEC_RESERVE,
                0,
                8 * K as u32,
                std::ptr::null(),
            );
            assert!(!section.is_null());
            // The runtime registers a section it makes with the in-place tables, with whether the
            // host may import this exact backing; a test makes its own and registers it so.
            title_memory_section(section as usize, 8 * K as u64, true);
            // Above 4 GiB where the host still has the address: the old port gate is not part
            // of this mechanism. Any free placeholder does if the hint is taken.
            let hint = 0x60_0000_0000usize as *const c_void;
            let mut hole = mem::VirtualAlloc2(process, hint, 8 * K, mem::MEM_RESERVE | mem::MEM_RESERVE_PLACEHOLDER, mem::PAGE_NOACCESS, std::ptr::null_mut(), 0).cast::<u8>();
            if hole.is_null() {
                hole = mem::VirtualAlloc2(process, std::ptr::null(), 8 * K, mem::MEM_RESERVE | mem::MEM_RESERVE_PLACEHOLDER, mem::PAGE_NOACCESS, std::ptr::null_mut(), 0).cast::<u8>();
            }
            assert!(!hole.is_null());
            let base = hole as u64;
            // Two title views that follow in memory and in the section: pages 0..3 and 3..8.
            mem::VirtualFree(hole.add(3 * K).cast(), 5 * K, mem::MEM_RELEASE | mem::MEM_PRESERVE_PLACEHOLDER);
            let mut views = Vec::new();
            for (page, n) in [(0usize, 3usize), (3, 5)] {
                let view = mem::MapViewOfFile3(
                    section,
                    process,
                    hole.add(page * K).cast(),
                    (page * K) as u64,
                    n * K,
                    mem::MEM_REPLACE_PLACEHOLDER,
                    mem::PAGE_READWRITE,
                    std::ptr::null_mut(),
                    0,
                );
                assert!(!view.Value.is_null(), "{}", std::io::Error::last_os_error());
                assert!(!mem::VirtualAlloc(view.Value, n * K, mem::MEM_COMMIT, mem::PAGE_READWRITE).is_null());
                title_memory_view(view.Value as usize, n * K, section as usize, (page * K) as u64);
                views.push(view);
            }
            let start = base + K as u64 + 0x40;
            let len = 5 * K as u64;
            let placed = place_view_part(&device, start, len).unwrap_or_else(|e| panic!("not placed: {e:?}"));
            assert_eq!(placed.bias, 0x40);
            let keep_base = placed.keep.as_ref().map(|view| view.base()).expect("our view is kept");
            // One region (one view and one heap) for the run, shared by the placements in it.
            assert_eq!(region_count(), 1);
            let mut rig = Rig::new(&device).unwrap();
            for (i, b) in std::slice::from_raw_parts_mut(start as *mut u8, len as usize).iter_mut().enumerate() {
                *b = (i * 7 + 3) as u8;
            }
            let got = rig.fetch(&placed.buffer, placed.bias, len as usize).unwrap();
            assert!(got == std::slice::from_raw_parts(start as *const u8, len as usize), "the card reads the title's bytes, across both views");
            rig.store(&placed.buffer, placed.bias + 3 * K as u64, &[0x5a; 256]).unwrap();
            assert!(std::slice::from_raw_parts((start + 3 * K as u64) as *const u8, 256).iter().all(|&b| b == 0x5a), "the card's write shows in the title's view");
            // The title's own views may change under the heap; ours is the section's.
            let mut old = 0;
            assert_ne!(mem::VirtualProtect(views[0].Value, 256, mem::PAGE_READONLY, &mut old), 0);
            assert_ne!(mem::VirtualProtect(views[0].Value, 256, mem::PAGE_READWRITE, &mut old), 0);
            let got = rig.fetch(&placed.buffer, placed.bias, len as usize).unwrap();
            assert!(got == std::slice::from_raw_parts(start as *const u8, len as usize), "the card still reads the section's pages");
            // A second placement in the same run shares its view and heap.
            let second = place_view_part(&device, base + 6 * K as u64, 100).unwrap_or_else(|e| panic!("not placed: {e:?}"));
            assert_eq!(region_count(), 1, "the second placement shares the run's heap");
            assert_eq!(rig.fetch(&second.buffer, second.bias, 100).unwrap().len(), 100);
            // The title showing other pages there forgets the region; what was placed keeps it
            // alive until it goes.
            crate::inplace::title_memory_freeing(base as usize, 8 * K);
            assert_eq!(region_count(), 0, "the run is forgotten");
            drop((placed, second));
            // Our view went with the last holder: the address is free again.
            let mut info: mem::MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let n = mem::VirtualQuery(keep_base as *const c_void, &mut info, std::mem::size_of_val(&info));
            assert!(n != 0 && info.State != mem::MEM_COMMIT, "our view is unmapped with the placed buffer");
            for view in views {
                assert_ne!(mem::UnmapViewOfFile2(process, view, mem::MEM_PRESERVE_PLACEHOLDER), 0);
            }
            crate::inplace::views_gone(base as usize, 8 * K);
            title_memory_section_gone(section as usize);
            mem::VirtualFree(hole.cast(), 0, mem::MEM_RELEASE);
            mem::VirtualFree(hole.add(3 * K).cast(), 0, mem::MEM_RELEASE);
            windows_sys::Win32::Foundation::CloseHandle(section);
        }
    }

    /// View memory that is not one run of one section, and private memory, are refused by the
    /// page-pool placement: the caller makes a copy as before.
    #[test]
    fn place_view_part_refuses_scattered_and_private_memory() {
        const K: usize = 64 << 10;
        let _turn = crate::indirect::tests::warp_turn();
        let Some(device) = warp() else { return; };
        if windows::core::Interface::cast::<ID3D12Device13>(&device).is_err() {
            return;
        }
        // SAFETY (the whole test): the sections, placeholder and views made here.
        unsafe {
            let process = windows_sys::Win32::System::Threading::GetCurrentProcess();
            let mut sections = Vec::new();
            for _ in 0..2 {
                let s = mem::CreateFileMappingW(
                    windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE,
                    std::ptr::null(),
                    mem::PAGE_READWRITE | mem::SEC_RESERVE,
                    0,
                    2 * K as u32,
                    std::ptr::null(),
                );
                assert!(!s.is_null());
                sections.push(s);
            }
            let hole = mem::VirtualAlloc2(process, std::ptr::null(), 4 * K, mem::MEM_RESERVE | mem::MEM_RESERVE_PLACEHOLDER, mem::PAGE_NOACCESS, std::ptr::null_mut(), 0).cast::<u8>();
            assert!(!hole.is_null());
            mem::VirtualFree(hole.cast(), 2 * K, mem::MEM_RELEASE | mem::MEM_PRESERVE_PLACEHOLDER);
            let mut views = Vec::new();
            for (i, section) in sections.iter().enumerate() {
                let view = mem::MapViewOfFile3(
                    *section,
                    process,
                    hole.add(i * 2 * K).cast(),
                    0,
                    2 * K,
                    mem::MEM_REPLACE_PLACEHOLDER,
                    mem::PAGE_READWRITE,
                    std::ptr::null_mut(),
                    0,
                );
                assert!(!view.Value.is_null(), "{}", std::io::Error::last_os_error());
                assert!(!mem::VirtualAlloc(view.Value, 2 * K, mem::MEM_COMMIT, mem::PAGE_READWRITE).is_null());
                title_memory_view(view.Value as usize, 2 * K, *section as usize, 0);
                views.push(view);
            }
            // Adjacent in address, from two sections: scattered.
            let refused = matches!(place_view_part(&device, hole as u64, 4 * K as u64), Err((crate::residency::NoDirect::NotOpenable, _)));
            assert!(refused, "a scattered range is refused");
            // Private memory is the other mechanism's; the page-pool placement refuses it too.
            let private = mem::VirtualAlloc(std::ptr::null(), 4 * K, mem::MEM_RESERVE | mem::MEM_COMMIT, mem::PAGE_READWRITE);
            assert!(!private.is_null());
            let refused = matches!(place_view_part(&device, private as u64, 2 * K as u64), Err((crate::residency::NoDirect::NotOpenable, _)));
            assert!(refused, "private memory is not page-pool memory");
            mem::VirtualFree(private, 0, mem::MEM_RELEASE);
            for view in views {
                assert_ne!(mem::UnmapViewOfFile2(process, view, mem::MEM_PRESERVE_PLACEHOLDER), 0);
            }
            crate::inplace::views_gone(hole as usize, 4 * K);
            mem::VirtualFree(hole.cast(), 0, mem::MEM_RELEASE);
            mem::VirtualFree(hole.add(2 * K).cast(), 0, mem::MEM_RELEASE);
            for section in sections {
                windows_sys::Win32::Foundation::CloseHandle(section);
            }
        }
    }

    /// Our view keeps a section's pages alive after the title's own view is unmapped and the
    /// section handle closed: a page-free or a section close cannot recycle the bytes under a
    /// placed heap.
    #[test]
    fn our_view_keeps_the_sections_pages_after_the_title_lets_go() {
        let _turn = crate::indirect::tests::warp_turn();
        const K: usize = 64 << 10;
        // SAFETY (the whole test): the section, placeholder and views made here.
        unsafe {
            let process = windows_sys::Win32::System::Threading::GetCurrentProcess();
            let section = mem::CreateFileMappingW(
                windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE,
                std::ptr::null(),
                mem::PAGE_READWRITE | mem::SEC_RESERVE,
                0,
                4 * K as u32,
                std::ptr::null(),
            );
            assert!(!section.is_null());
            let hole = mem::VirtualAlloc2(process, std::ptr::null(), 4 * K, mem::MEM_RESERVE | mem::MEM_RESERVE_PLACEHOLDER, mem::PAGE_NOACCESS, std::ptr::null_mut(), 0).cast::<u8>();
            assert!(!hole.is_null());
            let view = mem::MapViewOfFile3(section, process, hole.cast(), 0, 4 * K, mem::MEM_REPLACE_PLACEHOLDER, mem::PAGE_READWRITE, std::ptr::null_mut(), 0);
            assert!(!view.Value.is_null());
            assert!(!mem::VirtualAlloc(view.Value, 4 * K, mem::MEM_COMMIT, mem::PAGE_READWRITE).is_null());
            std::ptr::write_bytes(view.Value.cast::<u8>(), 0x5a, 4 * K);
            let ours = super::SectionView::map(section as usize, 0, 4 * K).expect("a view of ours");
            // The title lets go of its view, then of the section.
            assert_ne!(mem::UnmapViewOfFile2(process, view, mem::MEM_PRESERVE_PLACEHOLDER), 0);
            windows_sys::Win32::Foundation::CloseHandle(section);
            let bytes = std::slice::from_raw_parts(ours.base() as *const u8, 4 * K);
            assert!(bytes.iter().all(|&b| b == 0x5a), "the section's pages stay with our view");
            drop(ours);
            mem::VirtualFree(hole.cast(), 0, mem::MEM_RELEASE);
        }
    }

    /// The fallback policy: view memory first when its switch asks, private memory when
    /// `VICTORY_INPLACE=3` asks.
    #[test]
    fn the_fallback_paths_follow_the_switches() {
        // Nothing asked for: no path.
        assert_eq!(fallback_paths(0, 0, true), (false, false));
        assert_eq!(fallback_paths(2, 1, false), (false, false));
        // The legacy levels do not take the fallback path for a title buffer; =3 does, for both.
        assert_eq!(fallback_paths(2, 0, true), (false, false));
        assert_eq!(fallback_paths(2, 0, false), (false, false));
        assert_eq!(fallback_paths(3, 0, true), (false, true));
        assert_eq!(fallback_paths(3, 0, false), (false, true));
        // View memory: windows from level 1, title buffers from level 2.
        assert_eq!(fallback_paths(0, 1, true), (true, false));
        assert_eq!(fallback_paths(0, 1, false), (false, false));
        assert_eq!(fallback_paths(0, 2, false), (true, false));
        assert_eq!(fallback_paths(3, 2, false), (true, true));
    }
}
