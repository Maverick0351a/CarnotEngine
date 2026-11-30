//! Physical-page aliasing for transient render targets, depth buffers, and UAV
//! textures (`VICTORY_ALIAS_TARGETS=1`).
//!
//! Xbox Series X fits all transient render-graph targets (G-buffers, shadow
//! maps, compute scratch UAVs) inside a single 710 MiB physical page pool
//! (`XMemAllocatePhysicalPages` + `XMemMapPhysicalPages`), aliasing non-overlapping
//! pass lifetimes onto the same 64 KiB physical pages across distinct VAs.
//!
//! Without aliasing, each transient VA allocates an independent host
//! `CreateCommittedResource`, inflating 710 MiB to 1.5–3.1 GiB of local VRAM.
//! On D3D12 Heap Tier 2 + Tiled Resources Tier 2+ GPUs (all modern NVIDIA GPUs),
//! this module backs aliased transient targets with `CreateReservedResource`
//! mapped 1:1 onto lazy 16 MiB Tier-2 `ID3D12Heap` chunks indexed by the title's
//! physical `(section, page_index)`, matching console VRAM usage while emitting
//! D3D12 aliasing barriers on write transitions.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use windows::Win32::Graphics::Direct3D12::*;

use crate::host::Host;

/// Standard D3D12 tiled-resource tile size (matches Xbox 64 KiB physical pages).
const TILE_BYTES: u64 = 64 << 10;
/// Tiles per lazy heap chunk (16 MiB).
const CHUNK_TILES: u32 = 256;
const CHUNK_BYTES: u64 = CHUNK_TILES as u64 * TILE_BYTES;
/// Overflow tiles per private chunk (4 MiB) for minor PC vs console pitch padding.
const OVERFLOW_CHUNK_TILES: u32 = 64;
const MAX_OVERFLOW_TILES: usize = 32;
/// Ignore giant streaming pools (> 2 GiB); only alias transient target pools.
const MAX_SECTION_BYTES: u64 = 2 << 30;

/// Stats: aliased textures created, virtual bytes saved (sum of their nominal sizes),
/// physical heap bytes allocated, overflow tiles used, fallback count.
static STATS: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
const ST_COUNT: usize = 0;
const ST_VIRTUAL: usize = 1;
const ST_PHYSICAL: usize = 2;
const ST_OVERFLOW: usize = 3;
const ST_FALLBACK: usize = 4;

/// Whether physical-page transient RT aliasing is enabled (off by default:
/// it left block artifacts; `VICTORY_ALIAS_TARGETS=1` turns it on).
pub(crate) fn on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_ALIAS_TARGETS").is_some_and(|v| v == "1"))
}

/// Physical local VRAM bytes currently held by aliased RT heap chunks.
pub(crate) fn allocated_bytes() -> u64 {
    STATS[ST_PHYSICAL].load(Ordering::Relaxed)
}

/// Hardware support: `(heap_tier_2, tiled_tier)`.
fn tiers(device: &ID3D12Device) -> (bool, i32) {
    static TIERS: std::sync::OnceLock<(bool, i32)> = std::sync::OnceLock::new();
    *TIERS.get_or_init(|| {
        let mut opts = D3D12_FEATURE_DATA_D3D12_OPTIONS::default();
        // SAFETY: plain capability query into struct of matching size.
        let ok = unsafe {
            device.CheckFeatureSupport(
                D3D12_FEATURE_D3D12_OPTIONS,
                (&raw mut opts).cast(),
                std::mem::size_of_val(&opts) as u32,
            )
        }
        .is_ok();
        let heap2 = ok && opts.ResourceHeapTier.0 >= D3D12_RESOURCE_HEAP_TIER_2.0;
        let tiled = if ok { opts.TiledResourcesTier.0 } else { 0 };
        tracing::info!(
            enabled = on(),
            heap_tier = opts.ResourceHeapTier.0,
            tiled_tier = tiled,
            supported = heap2 && tiled >= D3D12_TILED_RESOURCES_TIER_2.0,
            "physical-page transient RT aliasing (VICTORY_ALIAS_TARGETS=0: off)"
        );
        (heap2, tiled)
    })
}

struct HeapChunk {
    heap: ID3D12Heap,
}

// SAFETY: `ID3D12Heap` is free-threaded in D3D12.
unsafe impl Send for HeapChunk {}

struct OverflowSlots {
    chunks: usize,
    next_tile: u32,
    free: Vec<(usize, u32)>,
}

impl OverflowSlots {
    fn new() -> Self {
        Self { chunks: 0, next_tile: OVERFLOW_CHUNK_TILES, free: Vec::new() }
    }

    fn pop_free(&mut self) -> Option<(usize, u32)> {
        self.free.pop()
    }

    fn needs_chunk(&self) -> bool {
        self.next_tile >= OVERFLOW_CHUNK_TILES
    }

    fn push_chunk(&mut self) {
        self.chunks += 1;
        self.next_tile = 0;
    }

    fn take_fresh(&mut self) -> (usize, u32) {
        let tile = self.next_tile;
        self.next_tile += 1;
        (self.chunks - 1, tile)
    }

    fn release(&mut self, tiles: &mut Vec<(usize, u32)>) {
        self.free.append(tiles);
    }
}

struct OverflowPool {
    heaps: Vec<ID3D12Heap>,
    slots: OverflowSlots,
}

// SAFETY: `ID3D12Heap` is free-threaded in D3D12.
unsafe impl Send for OverflowPool {}

/// RAII lease of overflow tiles from [`OverflowPool`]. Returned to the pool's
/// free list when the owning `HostTexture` drops (after GPU fence retirement)
/// or if [`try_create`] fails before constructing a `HostTexture`.
pub(crate) struct OverflowLease(Vec<(usize, u32)>);

impl Drop for OverflowLease {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            release_overflow_tiles(&mut self.0);
        }
    }
}

/// D3D12 states that write into an aliased render target, depth buffer, or UAV:
/// `RENDER_TARGET | UNORDERED_ACCESS | DEPTH_WRITE | COPY_DEST | RESOLVE_DEST`.
pub(crate) const WRITE_STATES: u32 = 0x4 | 0x8 | 0x10 | 0x400 | 0x1000;

/// Physical pages mapped into an aliased reserved texture, sorted and
/// coalesced into disjoint `(start_page, count)` runs inside `section`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AliasFootprint {
    pub(crate) section: usize,
    pub(crate) ranges: Vec<(u32, u32)>,
}

impl AliasFootprint {
    pub(crate) fn new(section: usize, pages: &[u32]) -> Self {
        let mut sorted = pages.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        Self { section, ranges: coalesce_runs(&sorted) }
    }
}

/// Process-wide physical-page write ownership table across command-list
/// submissions. Maps each physical `(section, page)` to the `HostTexture::serial`
/// of the last aliased resource written there (`0` = never written).
#[derive(Default)]
pub(crate) struct OwnerTable {
    sections: HashMap<usize, Vec<u64>>,
}

impl OwnerTable {
    /// Whether writing `serial` over `fp` overlaps any page currently owned by
    /// a different aliased resource.
    pub(crate) fn needs_barrier(&self, fp: &AliasFootprint, serial: u64) -> bool {
        let Some(owners) = self.sections.get(&fp.section) else {
            return false;
        };
        for &(start, count) in &fp.ranges {
            let lo = start as usize;
            let hi = lo.saturating_add(count as usize).min(owners.len());
            if lo < hi && owners[lo..hi].iter().any(|&o| o != 0 && o != serial) {
                return true;
            }
        }
        false
    }

    /// Marks every page of `fp` as currently owned by `serial`.
    pub(crate) fn set_owner(&mut self, fp: &AliasFootprint, serial: u64) {
        let max_end = fp
            .ranges
            .iter()
            .map(|&(s, c)| (s as usize).saturating_add(c as usize))
            .max()
            .unwrap_or(0);
        if max_end == 0 {
            return;
        }
        let owners = self.sections.entry(fp.section).or_default();
        if owners.len() < max_end {
            owners.resize(max_end, 0);
        }
        for &(start, count) in &fp.ranges {
            let lo = start as usize;
            let hi = lo.saturating_add(count as usize);
            owners[lo..hi].fill(serial);
        }
    }

    /// Drops all ownership records for a freed physical section.
    pub(crate) fn section_gone(&mut self, section: usize) {
        self.sections.remove(&section);
    }
}

/// One half-open physical page interval `[start, end)` touched inside a single
/// command list, tracking the last aliased resource that touched those pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span {
    section: usize,
    start: u32,
    end: u32,
    serial: u64,
}

struct FirstWrite<T> {
    serial: u64,
    footprint: AliasFootprint,
    handle: T,
}

struct FinalWrite {
    serial: u64,
    footprint: AliasFootprint,
}

/// Per-command-list tracker for aliased transient RTs.
///
/// Tracks physical-page touches during command-list recording so that:
/// - Read-only uses never emit an aliasing barrier (emitting one before a read
///   invalidates render-target/depth metadata and contents under D3D12).
/// - Repeated writes to the same resource with no intervening write/touch by a
///   different alias emit no spurious aliasing barrier.
/// - Intra-list handoffs (another alias touched overlapping pages earlier in the
///   same list, followed by a write to this resource) emit an aliasing barrier
///   immediately inside the list rather than in the prelude.
/// - Cross-list handoffs (this list's first touch of those pages is a write) are
///   checked against the global [`OwnerTable`] at submission time in the prelude.
pub(crate) struct ListAliasTracker<T = std::sync::Arc<crate::resource::HostTexture>> {
    touched: Vec<Span>,
    prelude_candidates: Vec<FirstWrite<T>>,
    writes: Vec<FinalWrite>,
}

impl<T> Default for ListAliasTracker<T> {
    fn default() -> Self {
        Self { touched: Vec::new(), prelude_candidates: Vec::new(), writes: Vec::new() }
    }
}

impl<T: Clone> ListAliasTracker<T> {
    pub(crate) fn clear(&mut self) {
        self.touched.clear();
        self.prelude_candidates.clear();
        self.writes.clear();
    }

    pub(crate) fn has_writes(&self) -> bool {
        !self.writes.is_empty() || !self.prelude_candidates.is_empty()
    }

    /// Records a state transition of aliased resource `(serial, handle)` covering
    /// `fp` to `wanted_state`. Returns `true` if the caller must emit an
    /// intra-list `D3D12_RESOURCE_BARRIER_TYPE_ALIASING` for `handle` right now.
    pub(crate) fn record_touch(
        &mut self,
        serial: u64,
        handle: &T,
        fp: &AliasFootprint,
        wanted_state: u32,
    ) -> bool {
        let is_write = wanted_state & WRITE_STATES != 0;
        let (mut had_other, mut had_same) = (false, false);
        for &(start, count) in &fp.ranges {
            if count == 0 {
                continue;
            }
            let end = start.saturating_add(count);
            for s in &self.touched {
                if s.section < fp.section {
                    continue;
                }
                if s.section > fp.section || s.start >= end {
                    break;
                }
                if s.end > start {
                    if s.serial == serial {
                        had_same = true;
                    } else {
                        had_other = true;
                    }
                }
            }
        }
        for &(start, count) in &fp.ranges {
            insert_range(&mut self.touched, fp.section, start, start.saturating_add(count), serial);
        }
        if !is_write {
            return false;
        }
        if self.writes.last().is_none_or(|w| w.serial != serial) {
            self.writes.push(FinalWrite { serial, footprint: fp.clone() });
        }
        if had_other {
            return true;
        }
        if !had_same {
            self.prelude_candidates.push(FirstWrite {
                serial,
                footprint: fp.clone(),
                handle: handle.clone(),
            });
        }
        false
    }

    /// Resolves which `prelude_candidates` need a prelude aliasing barrier against
    /// `owners`, then updates `owners` with every write recorded in this list.
    pub(crate) fn resolve_prelude(&self, owners: &mut OwnerTable) -> Vec<T> {
        let mut need = Vec::new();
        for cand in &self.prelude_candidates {
            if owners.needs_barrier(&cand.footprint, cand.serial) {
                need.push(cand.handle.clone());
            }
        }
        for w in &self.writes {
            owners.set_owner(&w.footprint, w.serial);
        }
        need
    }
}

fn insert_range(spans: &mut Vec<Span>, section: usize, start: u32, end: u32, serial: u64) {
    if start >= end {
        return;
    }
    let mut out = Vec::with_capacity(spans.len() + 2);
    let mut inserted = false;
    for &s in spans.iter() {
        if s.section < section || (s.section == section && s.end <= start) {
            out.push(s);
            continue;
        }
        if !inserted && (s.section > section || s.start >= end) {
            out.push(Span { section, start, end, serial });
            inserted = true;
        }
        if s.section > section || s.start >= end {
            out.push(s);
            continue;
        }
        if s.start < start {
            out.push(Span { section, start: s.start, end: start, serial: s.serial });
        }
        if !inserted {
            out.push(Span { section, start, end, serial });
            inserted = true;
        }
        if s.end > end {
            out.push(Span { section, start: end, end: s.end, serial: s.serial });
        }
    }
    if !inserted {
        out.push(Span { section, start, end, serial });
    }
    spans.clear();
    for s in out {
        match spans.last_mut() {
            Some(last)
                if last.section == s.section && last.end == s.start && last.serial == s.serial =>
            {
                last.end = s.end;
            }
            _ => spans.push(s),
        }
    }
}

/// Builds a `D3D12_RESOURCE_BARRIER_TYPE_ALIASING` (`NULL -> texture`) whose
/// borrowed pointer stays valid for the lifetime of `texture`.
pub(crate) fn aliasing_barrier(texture: &ID3D12Resource) -> D3D12_RESOURCE_BARRIER {
    D3D12_RESOURCE_BARRIER {
        Type: D3D12_RESOURCE_BARRIER_TYPE_ALIASING,
        Flags: D3D12_RESOURCE_BARRIER_FLAG_NONE,
        Anonymous: D3D12_RESOURCE_BARRIER_0 {
            Aliasing: std::mem::ManuallyDrop::new(D3D12_RESOURCE_ALIASING_BARRIER {
                pResourceBefore: std::mem::ManuallyDrop::new(None),
                // SAFETY: borrowed pointer held alive by the caller's list states.
                pResourceAfter: unsafe { std::mem::transmute_copy(texture) },
            }),
        },
    }
}

/// Resolves prelude aliasing barriers for a submitted command list and updates
/// global physical-page write ownership. Takes no lock when the list recorded
/// no writes to aliased textures.
pub(crate) fn resolve_prelude(
    tracker: &ListAliasTracker,
) -> Vec<std::sync::Arc<crate::resource::HostTexture>> {
    if !tracker.has_writes() {
        return Vec::new();
    }
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    tracker.resolve_prelude(&mut st.owners)
}

#[derive(Default)]
struct State {
    /// `section_handle -> (chunk_idx -> 16 MiB Tier-2 ID3D12Heap)`.
    sections: HashMap<usize, HashMap<u32, HeapChunk>>,
    overflow: Option<OverflowPool>,
    owners: OwnerTable,
}

static STATE: std::sync::LazyLock<Mutex<State>> = std::sync::LazyLock::new(Default::default);

/// Releases all heap chunks backing `section` when the title frees it.
pub(crate) fn section_gone(section: usize) {
    let removed = {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        st.owners.section_gone(section);
        st.sections.remove(&section)
    };
    if let Some(chunks) = removed {
        let bytes = chunks.len() as u64 * CHUNK_BYTES;
        STATS[ST_PHYSICAL].fetch_sub(bytes, Ordering::Relaxed);
        drop(chunks);
    }
}

fn create_tier2_heap(device: &ID3D12Device, size: u64) -> Option<ID3D12Heap> {
    let desc = D3D12_HEAP_DESC {
        SizeInBytes: size,
        Properties: D3D12_HEAP_PROPERTIES { Type: D3D12_HEAP_TYPE_DEFAULT, ..Default::default() },
        Alignment: 0,
        // Tier 2: allows Color RT, Depth-Stencil, UAV, and SRV textures to alias
        // the exact same 64 KiB physical tiles.
        Flags: D3D12_HEAP_FLAG_NONE | crate::host::not_resident(),
    };
    let mut heap: Option<ID3D12Heap> = None;
    // SAFETY: plain heap creation.
    if let Err(e) = unsafe { device.CreateHeap(&desc, &mut heap) } {
        crate::residency::allocation_error(&e);
        tracing::warn!(error = %e, size_mb = size >> 20, "alias_rt: failed to create Tier-2 heap chunk");
        return None;
    }
    let heap = heap?;
    // Render targets only: kept on the card before textures when it is full.
    crate::host::prioritise_target_heap(device, &heap);
    if let Err(e) = crate::host::resident(device, &heap).and_then(|()| crate::host::mapped(device)) {
        tracing::warn!(error = %e, "alias_rt: heap chunk failed residency");
        return None;
    }
    crate::host::name(&heap, || format!("aliased RT physical chunk ({} MiB)", size >> 20));
    Some(heap)
}

/// Ensures every chunk needed by `pages` exists and returns `(chunk_idx -> ID3D12Heap)`.
fn ensure_chunks(
    device: &ID3D12Device,
    section: usize,
    pages: &[u32],
) -> Option<HashMap<u32, ID3D12Heap>> {
    let mut needed: Vec<u32> = pages.iter().map(|&p| p / CHUNK_TILES).collect();
    needed.sort_unstable();
    needed.dedup();
    let mut out = HashMap::with_capacity(needed.len());
    let mut missing = Vec::new();
    {
        let st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sec) = st.sections.get(&section) {
            for &c in &needed {
                if let Some(chunk) = sec.get(&c) {
                    out.insert(c, chunk.heap.clone());
                } else {
                    missing.push(c);
                }
            }
        } else {
            missing = needed;
        }
    }
    if missing.is_empty() {
        return Some(out);
    }
    // Create missing heaps outside the lock so residency waits don't block other threads.
    let mut created = Vec::with_capacity(missing.len());
    for c in missing {
        let heap = create_tier2_heap(device, CHUNK_BYTES)?;
        created.push((c, heap));
    }
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let sec = st.sections.entry(section).or_default();
    let mut added_bytes = 0u64;
    for (c, heap) in created {
        if let Some(existing) = sec.get(&c) {
            out.insert(c, existing.heap.clone());
        } else {
            out.insert(c, heap.clone());
            sec.insert(c, HeapChunk { heap });
            added_bytes += CHUNK_BYTES;
        }
    }
    drop(st);
    if added_bytes > 0 {
        STATS[ST_PHYSICAL].fetch_add(added_bytes, Ordering::Relaxed);
    }
    Some(out)
}

fn release_overflow_tiles(tiles: &mut Vec<(usize, u32)>) {
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(pool) = st.overflow.as_mut() {
        let count = tiles.len() as u64;
        pool.slots.release(tiles);
        STATS[ST_OVERFLOW].fetch_sub(count, Ordering::Relaxed);
    }
}

/// Allocates `count` non-aliased overflow tiles (for minor NVIDIA vs console pitch padding),
/// reusing freed tiles from dropped aliased RTs before growing a new 4 MiB Tier-2 heap.
fn take_overflow_tiles(device: &ID3D12Device, count: usize) -> Option<(Vec<(usize, ID3D12Heap, u32)>, OverflowLease)> {
    if count == 0 {
        return Some((Vec::new(), OverflowLease(Vec::new())));
    }
    let mut out = Vec::with_capacity(count);
    let mut leased = Vec::with_capacity(count);
    {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        let pool = st.overflow.get_or_insert_with(|| OverflowPool {
            heaps: Vec::new(),
            slots: OverflowSlots::new(),
        });
        for _ in 0..count {
            let (heap_idx, tile) = if let Some(reused) = pool.slots.pop_free() {
                reused
            } else {
                if pool.slots.needs_chunk() {
                    let Some(heap) = create_tier2_heap(device, u64::from(OVERFLOW_CHUNK_TILES) * TILE_BYTES) else {
                        pool.slots.release(&mut leased);
                        return None;
                    };
                    STATS[ST_PHYSICAL].fetch_add(u64::from(OVERFLOW_CHUNK_TILES) * TILE_BYTES, Ordering::Relaxed);
                    pool.heaps.push(heap);
                    pool.slots.push_chunk();
                }
                pool.slots.take_fresh()
            };
            let heap = pool.heaps[heap_idx].clone();
            out.push((heap_idx, heap, tile));
            leased.push((heap_idx, tile));
        }
    }
    STATS[ST_OVERFLOW].fetch_add(count as u64, Ordering::Relaxed);
    Some((out, OverflowLease(leased)))
}

#[derive(Clone)]
struct TileTarget {
    heap_key: usize,
    heap: ID3D12Heap,
    tile: u32,
}

/// Coalesces consecutive tile indices inside a single heap into `(start_tile, count)` runs.
fn coalesce_runs(tiles: &[u32]) -> Vec<(u32, u32)> {
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for &t in tiles {
        match runs.last_mut() {
            Some(last) if last.0 + last.1 == t => last.1 += 1,
            _ => runs.push((t, 1)),
        }
    }
    runs
}

/// Attempts to create a reserved D3D12 texture backed by the exact physical-page
/// heap tiles aliased by `address..address+xbox_bytes`. Returns `None` to fall
/// back cleanly to `CreateCommittedResource`.
pub(crate) fn try_create(
    host: &Host,
    desc: &D3D12_RESOURCE_DESC,
    state: D3D12_RESOURCE_STATES,
    clear: Option<&D3D12_CLEAR_VALUE>,
    address: usize,
    xbox_bytes: u64,
) -> Option<(ID3D12Resource, AliasFootprint, OverflowLease)> {
    if !on() || address == 0 || xbox_bytes < TILE_BYTES || desc.SampleDesc.Count > 1 {
        return None;
    }
    let (heap2, tiled_tier) = tiers(&host.device);
    if !heap2 || tiled_tier < D3D12_TILED_RESOURCES_TIER_2.0 {
        return None;
    }
    match desc.Dimension {
        D3D12_RESOURCE_DIMENSION_TEXTURE2D => {}
        D3D12_RESOURCE_DIMENSION_TEXTURE3D if tiled_tier >= D3D12_TILED_RESOURCES_TIER_3.0 => {}
        _ => return None,
    }
    let (section, section_bytes, pages) = crate::inplace::aliased_section_pages(address, xbox_bytes as usize)?;
    if section_bytes == 0 || section_bytes > MAX_SECTION_BYTES || pages.is_empty() {
        return None;
    }
    let mut d = *desc;
    d.Layout = D3D12_TEXTURE_LAYOUT_64KB_UNDEFINED_SWIZZLE;
    d.Alignment = 0;
    let mut texture: Option<ID3D12Resource> = None;
    // SAFETY: plain reserved resource creation with valid description and optional clear value.
    let made = unsafe {
        host.device.CreateReservedResource(
            &d,
            state,
            clear.map(|c| c as *const D3D12_CLEAR_VALUE),
            &mut texture,
        )
    };
    if made.is_err() {
        STATS[ST_FALLBACK].fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let texture = texture?;

    // Query subresource tile layout.
    let subresource_count = u32::from(d.MipLevels.max(1))
        * if d.Dimension == D3D12_RESOURCE_DIMENSION_TEXTURE3D { 1 } else { u32::from(d.DepthOrArraySize.max(1)) };
    let mut total_tiles = 0u32;
    let mut packed = D3D12_PACKED_MIP_INFO::default();
    let mut tile_shape = D3D12_TILE_SHAPE::default();
    let mut num_sub = subresource_count;
    let mut tilings = vec![D3D12_SUBRESOURCE_TILING::default(); subresource_count as usize];
    // SAFETY: valid live reserved texture and properly sized output slice.
    unsafe {
        host.device.GetResourceTiling(
            &texture,
            Some(&mut total_tiles),
            Some(&mut packed),
            Some(&mut tile_shape),
            Some(&mut num_sub),
            0,
            tilings.as_mut_ptr(),
        );
    }
    if total_tiles == 0 {
        STATS[ST_FALLBACK].fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let total = total_tiles as usize;
    let overflow_needed = total.saturating_sub(pages.len());
    if overflow_needed > MAX_OVERFLOW_TILES {
        STATS[ST_FALLBACK].fetch_add(1, Ordering::Relaxed);
        tracing::debug!(
            total_tiles,
            xbox_pages = pages.len(),
            width = d.Width,
            height = d.Height,
            format = d.Format.0,
            "alias_rt: tile count exceeds xbox pages by >32, falling back to committed"
        );
        return None;
    }
    let chunks = ensure_chunks(&host.device, section, &pages[..total.min(pages.len())])?;
    let (overflow, overflow_lease) = take_overflow_tiles(&host.device, overflow_needed)?;
    let mut targets: Vec<TileTarget> = Vec::with_capacity(total);
    for &p in &pages[..total.min(pages.len())] {
        let c = p / CHUNK_TILES;
        let h = chunks.get(&c)?;
        targets.push(TileTarget { heap_key: c as usize, heap: h.clone(), tile: p % CHUNK_TILES });
    }
    for (heap_idx, h, tile) in overflow {
        let key = usize::MAX - heap_idx - 1;
        targets.push(TileTarget { heap_key: key, heap: h, tile });
    }

    // Build per-subresource tile mapping commands (standard mips + optional packed tail).
    struct SubPlan {
        subresource: u32,
        w: u32,
        h: u32,
        packed: bool,
        start_tile: usize,
        count: usize,
    }
    let mut plans: Vec<SubPlan> = Vec::new();
    let mut cursor = 0usize;
    let mips = u32::from(d.MipLevels.max(1));
    let slices = if d.Dimension == D3D12_RESOURCE_DIMENSION_TEXTURE3D { 1 } else { u32::from(d.DepthOrArraySize.max(1)) };
    let std_mips = u32::from(packed.NumStandardMips);
    for slice in 0..slices {
        for mip in 0..std_mips.min(mips) {
            let sub = slice * mips + mip;
            let t = tilings.get(sub as usize)?;
            let cnt = (t.WidthInTiles * u32::from(t.HeightInTiles) * u32::from(t.DepthInTiles)) as usize;
            if cnt > 0 && t.StartTileIndexInOverallResource != D3D12_PACKED_TILE {
                let start = t.StartTileIndexInOverallResource as usize;
                if start + cnt > total {
                    return None;
                }
                plans.push(SubPlan {
                    subresource: sub,
                    w: t.WidthInTiles.max(1),
                    h: u32::from(t.HeightInTiles).max(1),
                    packed: false,
                    start_tile: start,
                    count: cnt,
                });
                cursor = cursor.max(start + cnt);
            }
        }
        if packed.NumTilesForPackedMips > 0 && std_mips < mips {
            let sub = slice * mips + std_mips;
            let cnt = packed.NumTilesForPackedMips as usize;
            // For arrayed textures, each slice's packed tail sits right after its standard mips.
            let start = if slices == 1 {
                packed.StartTileIndexInOverallResource as usize
            } else {
                cursor
            };
            if start + cnt > total {
                return None;
            }
            plans.push(SubPlan {
                subresource: sub,
                w: cnt as u32,
                h: 1,
                packed: true,
                start_tile: start,
                count: cnt,
            });
            cursor = cursor.max(start + cnt);
        }
    }
    if plans.is_empty() {
        return None;
    }

    // Execute UpdateTileMappings synchronously on the dedicated COPY queue so
    // page-table entries are committed before any recording/direct queue touches `texture`.
    let mapped = crate::host::with_copy_queue_sync(&host.device, |queue| {
        for plan in &plans {
            let mut off = 0usize;
            while off < plan.count {
                let first = &targets[plan.start_tile + off];
                let key = first.heap_key;
                let mut span = 1usize;
                while off + span < plan.count && targets[plan.start_tile + off + span].heap_key == key {
                    span += 1;
                }
                let tile_indices: Vec<u32> = (0..span).map(|k| targets[plan.start_tile + off + k].tile).collect();
                let runs = coalesce_runs(&tile_indices);
                let flags = vec![D3D12_TILE_RANGE_FLAG_NONE; runs.len()];
                let starts: Vec<u32> = runs.iter().map(|r| r.0).collect();
                let counts: Vec<u32> = runs.iter().map(|r| r.1).collect();
                let (x, y, z) = if plan.packed {
                    (off as u32, 0, 0)
                } else {
                    let o = off as u32;
                    let wh = plan.w * plan.h;
                    (o % plan.w, (o / plan.w) % plan.h, o / wh)
                };
                let coord = D3D12_TILED_RESOURCE_COORDINATE {
                    X: x,
                    Y: y,
                    Z: z,
                    Subresource: plan.subresource,
                };
                let region = D3D12_TILE_REGION_SIZE {
                    NumTiles: span as u32,
                    UseBox: false.into(),
                    ..Default::default()
                };
                // SAFETY: live reserved texture, live Tier-2 heap chunk, valid coordinate and runs summing to `span`.
                unsafe {
                    queue.UpdateTileMappings(
                        &texture,
                        1,
                        Some(&raw const coord),
                        Some(&raw const region),
                        &first.heap,
                        runs.len() as u32,
                        Some(flags.as_ptr()),
                        Some(starts.as_ptr()),
                        Some(counts.as_ptr()),
                        D3D12_TILE_MAPPING_FLAG_NONE,
                    );
                }
                off += span;
            }
        }
    });
    if let Err(e) = mapped {
        tracing::warn!(error = %e, "alias_rt: UpdateTileMappings failed, falling back to committed");
        STATS[ST_FALLBACK].fetch_add(1, Ordering::Relaxed);
        return None;
    }

    let n = STATS[ST_COUNT].fetch_add(1, Ordering::Relaxed) + 1;
    let virt = STATS[ST_VIRTUAL].fetch_add(u64::from(total_tiles) * TILE_BYTES, Ordering::Relaxed)
        + u64::from(total_tiles) * TILE_BYTES;
    let phys = STATS[ST_PHYSICAL].load(Ordering::Relaxed);
    if n == 1 || n.is_power_of_two() || n.is_multiple_of(50) {
        tracing::info!(
            aliased_rts = n,
            virtual_mb = virt >> 20,
            physical_mb = phys >> 20,
            saved_mb = virt.saturating_sub(phys) >> 20,
            overflow_tiles = STATS[ST_OVERFLOW].load(Ordering::Relaxed),
            fallbacks = STATS[ST_FALLBACK].load(Ordering::Relaxed),
            "physical-page transient RT aliasing active"
        );
    }
    let footprint = AliasFootprint::new(section, &pages[..total.min(pages.len())]);
    Some((texture, footprint, overflow_lease))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTV: u32 = 0x4;
    const UAV: u32 = 0x8;
    const SRV: u32 = 0x80;
    const COPY_SRC: u32 = 0x800;

    #[test]
    fn overflow_slots_recycle_released_tiles_without_growing_chunks() {
        let mut slots = OverflowSlots::new();
        let mut batch = Vec::new();
        for _ in 0..8 {
            if let Some(reused) = slots.pop_free() {
                batch.push(reused);
            } else {
                if slots.needs_chunk() {
                    slots.push_chunk();
                }
                batch.push(slots.take_fresh());
            }
        }
        assert_eq!(slots.chunks, 1);
        assert_eq!(slots.next_tile, 8);
        slots.release(&mut batch);
        assert!(batch.is_empty());

        // Allocating 8 tiles again across many cycles reuses the freed tiles and never allocates a 2nd chunk.
        for _ in 0..100 {
            let mut next = Vec::new();
            for _ in 0..8 {
                next.push(slots.pop_free().expect("reused tile"));
            }
            assert_eq!(slots.chunks, 1);
            assert_eq!(slots.next_tile, 8);
            slots.release(&mut next);
        }
    }

    #[test]
    fn coalesce_runs_merges_contiguous_tile_ranges() {
        assert_eq!(coalesce_runs(&[]), vec![]);
        assert_eq!(coalesce_runs(&[5]), vec![(5, 1)]);
        assert_eq!(coalesce_runs(&[0, 1, 2, 10, 11, 3, 4]), vec![(0, 3), (10, 2), (3, 2)]);
        assert_eq!(coalesce_runs(&[7, 7, 8]), vec![(7, 1), (7, 2)]);
    }

    #[test]
    fn read_only_list_emits_no_aliasing_barrier() {
        let mut owners = OwnerTable::default();
        let fp = AliasFootprint::new(1, &[0, 1, 2, 3]);

        // List 1 writes resource A.
        let mut list1 = ListAliasTracker::<u64>::default();
        assert!(!list1.record_touch(10, &10, &fp, RTV));
        assert!(list1.resolve_prelude(&mut owners).is_empty());

        // List 2 only reads resource A (SRV / COPY_SOURCE): must emit zero
        // intra-list or prelude aliasing barriers so A's data/metadata stay intact.
        let mut list2 = ListAliasTracker::<u64>::default();
        assert!(!list2.record_touch(10, &10, &fp, SRV));
        assert!(!list2.record_touch(10, &10, &fp, COPY_SRC));
        assert!(!list2.has_writes());
        assert!(list2.resolve_prelude(&mut owners).is_empty());
    }

    #[test]
    fn same_resource_rmw_emits_no_spurious_aliasing_barrier() {
        let mut owners = OwnerTable::default();
        let fp = AliasFootprint::new(1, &[4, 5, 6, 7]);

        // Intra-list RTV -> SRV -> RTV on the same resource A.
        let mut list1 = ListAliasTracker::<u64>::default();
        assert!(!list1.record_touch(10, &10, &fp, RTV));
        assert!(!list1.record_touch(10, &10, &fp, SRV));
        assert!(!list1.record_touch(10, &10, &fp, RTV));
        assert!(list1.resolve_prelude(&mut owners).is_empty());

        // Cross-list second write to the same resource A with no other alias in between.
        let mut list2 = ListAliasTracker::<u64>::default();
        assert!(!list2.record_touch(10, &10, &fp, RTV));
        assert!(list2.resolve_prelude(&mut owners).is_empty());
    }

    #[test]
    fn cross_list_and_partial_overlap_handoffs_emit_prelude_barrier() {
        let mut owners = OwnerTable::default();
        let fp_a = AliasFootprint::new(1, &[0, 1, 2, 3]);
        let fp_b = AliasFootprint::new(1, &[2, 3, 4, 5]); // partial overlap with A
        let fp_c = AliasFootprint::new(1, &[6, 7]); // disjoint from A and B

        let mut list1 = ListAliasTracker::<u64>::default();
        assert!(!list1.record_touch(1, &1, &fp_a, RTV));
        assert!(list1.resolve_prelude(&mut owners).is_empty());

        // B overlaps pages 2..4 of A -> prelude barrier required for B; C is disjoint -> none.
        let mut list2 = ListAliasTracker::<u64>::default();
        assert!(!list2.record_touch(2, &2, &fp_b, UAV));
        assert!(!list2.record_touch(3, &3, &fp_c, RTV));
        assert_eq!(list2.resolve_prelude(&mut owners), vec![2]);

        // Now B owns 2..6 while A still owns 0..2; re-writing A overlaps 2..4 -> barrier for A.
        let mut list3 = ListAliasTracker::<u64>::default();
        assert!(!list3.record_touch(1, &1, &fp_a, RTV));
        assert_eq!(list3.resolve_prelude(&mut owners), vec![1]);

        // Freeing the section clears ownership.
        owners.section_gone(1);
        let mut list4 = ListAliasTracker::<u64>::default();
        assert!(!list4.record_touch(2, &2, &fp_b, RTV));
        assert!(list4.resolve_prelude(&mut owners).is_empty());
    }

    #[test]
    fn intra_list_read_then_alias_write_defers_barrier_past_read() {
        let mut owners = OwnerTable::default();
        let fp = AliasFootprint::new(7, &[10, 11]);

        // List 1 writes A.
        let mut list1 = ListAliasTracker::<u64>::default();
        assert!(!list1.record_touch(100, &100, &fp, RTV));
        assert!(list1.resolve_prelude(&mut owners).is_empty());

        // List 2 first reads A, then writes B on the same pages, then writes B again.
        // B must get an intra-list aliasing barrier AFTER A's read (not in prelude,
        // which would invalidate A before List 2 reads it), and B's second write needs none.
        let mut list2 = ListAliasTracker::<u64>::default();
        assert!(!list2.record_touch(100, &100, &fp, SRV));
        assert!(list2.record_touch(200, &200, &fp, RTV));
        assert!(!list2.record_touch(200, &200, &fp, SRV));
        assert!(!list2.record_touch(200, &200, &fp, RTV));
        assert!(list2.resolve_prelude(&mut owners).is_empty());

        // Subsequent List 3 writing A sees B as global owner -> prelude barrier for A.
        let mut list3 = ListAliasTracker::<u64>::default();
        assert!(!list3.record_touch(100, &100, &fp, RTV));
        assert_eq!(list3.resolve_prelude(&mut owners), vec![100]);

        // Reset clears per-list state cleanly.
        list2.clear();
        assert!(!list2.has_writes());
        assert!(!list2.record_touch(200, &200, &fp, SRV));
    }

    #[test]
    fn aliased_rt_read_after_write_and_handoff_on_d3d12() {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_12_0;
        use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_SAMPLE_DESC};
        use windows::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};

        let mut dev: Option<ID3D12Device> = None;
        // SAFETY: probe default D3D12 adapter; skip gracefully if unavailable.
        if unsafe { D3D12CreateDevice(None, D3D_FEATURE_LEVEL_12_0, &mut dev) }.is_err() {
            return;
        }
        let Some(device) = dev else { return };
        let mut opts = D3D12_FEATURE_DATA_D3D12_OPTIONS::default();
        // SAFETY: plain feature query.
        if unsafe {
            device.CheckFeatureSupport(
                D3D12_FEATURE_D3D12_OPTIONS,
                (&raw mut opts).cast(),
                std::mem::size_of_val(&opts) as u32,
            )
        }
        .is_err()
            || opts.ResourceHeapTier.0 < D3D12_RESOURCE_HEAP_TIER_2.0
            || opts.TiledResourcesTier.0 < D3D12_TILED_RESOURCES_TIER_2.0
        {
            return;
        }

        // SAFETY: self-contained synthetic D3D12 test exercising two reserved
        // 64x64 RGBA8 render targets aliased to the same 64 KiB Tier-2 heap tile.
        unsafe {
            let queue: ID3D12CommandQueue = device
                .CreateCommandQueue(&D3D12_COMMAND_QUEUE_DESC {
                    Type: D3D12_COMMAND_LIST_TYPE_DIRECT,
                    ..Default::default()
                })
                .expect("direct queue");
            let alloc: ID3D12CommandAllocator = device
                .CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT)
                .expect("allocator");
            let list: ID3D12GraphicsCommandList = device
                .CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, &alloc, None)
                .expect("command list");
            list.Close().expect("initial close");
            let fence: ID3D12Fence = device.CreateFence(0, D3D12_FENCE_FLAG_NONE).expect("fence");
            let event = CreateEventW(None, false, false, None).expect("event");
            let mut fence_val = 0u64;

            let mut heap: Option<ID3D12Heap> = None;
            device
                .CreateHeap(
                    &D3D12_HEAP_DESC {
                        SizeInBytes: TILE_BYTES,
                        Properties: D3D12_HEAP_PROPERTIES {
                            Type: D3D12_HEAP_TYPE_DEFAULT,
                            ..Default::default()
                        },
                        Flags: D3D12_HEAP_FLAG_NONE,
                        ..Default::default()
                    },
                    &mut heap,
                )
                .expect("tier-2 heap");
            let heap = heap.expect("heap");

            let rt_desc = D3D12_RESOURCE_DESC {
                Dimension: D3D12_RESOURCE_DIMENSION_TEXTURE2D,
                Width: 64,
                Height: 64,
                DepthOrArraySize: 1,
                MipLevels: 1,
                Format: DXGI_FORMAT_R8G8B8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                Layout: D3D12_TEXTURE_LAYOUT_64KB_UNDEFINED_SWIZZLE,
                Flags: D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET,
                ..Default::default()
            };
            let make_rt = |init_state| -> ID3D12Resource {
                let mut r: Option<ID3D12Resource> = None;
                device
                    .CreateReservedResource(&rt_desc, init_state, None, &mut r)
                    .expect("reserved RT");
                let r = r.expect("reserved RT");
                let coord = D3D12_TILED_RESOURCE_COORDINATE::default();
                let region = D3D12_TILE_REGION_SIZE { NumTiles: 1, ..Default::default() };
                let flag = D3D12_TILE_RANGE_FLAG_NONE;
                let start = 0u32;
                let count = 1u32;
                queue.UpdateTileMappings(
                    &r,
                    1,
                    Some(&raw const coord),
                    Some(&raw const region),
                    &heap,
                    1,
                    Some(&raw const flag),
                    Some(&raw const start),
                    Some(&raw const count),
                    D3D12_TILE_MAPPING_FLAG_NONE,
                );
                r
            };
            let rt_a = make_rt(D3D12_RESOURCE_STATE_RENDER_TARGET);
            let rt_b = make_rt(D3D12_RESOURCE_STATE_RENDER_TARGET);

            let rtv_heap: ID3D12DescriptorHeap = device
                .CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                    Type: D3D12_DESCRIPTOR_HEAP_TYPE_RTV,
                    NumDescriptors: 2,
                    ..Default::default()
                })
                .expect("rtv heap");
            let inc = device.GetDescriptorHandleIncrementSize(D3D12_DESCRIPTOR_HEAP_TYPE_RTV);
            let rtv_a = rtv_heap.GetCPUDescriptorHandleForHeapStart();
            let rtv_b = D3D12_CPU_DESCRIPTOR_HANDLE { ptr: rtv_a.ptr + inc as usize };
            device.CreateRenderTargetView(&rt_a, None, rtv_a);
            device.CreateRenderTargetView(&rt_b, None, rtv_b);

            let mut rb: Option<ID3D12Resource> = None;
            device
                .CreateCommittedResource(
                    &D3D12_HEAP_PROPERTIES { Type: D3D12_HEAP_TYPE_READBACK, ..Default::default() },
                    D3D12_HEAP_FLAG_NONE,
                    &D3D12_RESOURCE_DESC {
                        Dimension: D3D12_RESOURCE_DIMENSION_BUFFER,
                        Width: 256 * 64 * 2,
                        Height: 1,
                        DepthOrArraySize: 1,
                        MipLevels: 1,
                        SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                        Layout: D3D12_TEXTURE_LAYOUT_ROW_MAJOR,
                        ..Default::default()
                    },
                    D3D12_RESOURCE_STATE_COPY_DEST,
                    None,
                    &mut rb,
                )
                .expect("readback buffer");
            let rb = rb.expect("readback");

            let mut run = |f: &dyn Fn(&ID3D12GraphicsCommandList)| {
                alloc.Reset().expect("alloc reset");
                list.Reset(&alloc, None).expect("list reset");
                f(&list);
                list.Close().expect("list close");
                let cmd: ID3D12CommandList = windows::core::Interface::cast(&list).expect("cast");
                queue.ExecuteCommandLists(&[Some(cmd)]);
                fence_val += 1;
                queue.Signal(&fence, fence_val).expect("signal");
                if fence.GetCompletedValue() < fence_val {
                    fence.SetEventOnCompletion(fence_val, event).expect("event");
                    WaitForSingleObject(event, INFINITE);
                }
            };
            let copy_rt = |cmd: &ID3D12GraphicsCommandList, src: &ID3D12Resource, dst_off: u64| {
                let dst_loc = D3D12_TEXTURE_COPY_LOCATION {
                    pResource: std::mem::ManuallyDrop::new(Some(rb.clone())),
                    Type: D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT,
                    Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 {
                        PlacedFootprint: D3D12_PLACED_SUBRESOURCE_FOOTPRINT {
                            Offset: dst_off,
                            Footprint: D3D12_SUBRESOURCE_FOOTPRINT {
                                Format: DXGI_FORMAT_R8G8B8A8_UNORM,
                                Width: 64,
                                Height: 64,
                                Depth: 1,
                                RowPitch: 256,
                            },
                        },
                    },
                };
                let src_loc = D3D12_TEXTURE_COPY_LOCATION {
                    pResource: std::mem::ManuallyDrop::new(Some(src.clone())),
                    Type: D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX,
                    Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 { SubresourceIndex: 0 },
                };
                cmd.CopyTextureRegion(&dst_loc, 0, 0, 0, &src_loc, None);
                let _ = std::mem::ManuallyDrop::into_inner(dst_loc.pResource);
                let _ = std::mem::ManuallyDrop::into_inner(src_loc.pResource);
            };
            let trans = |r: &ID3D12Resource, before, after| D3D12_RESOURCE_BARRIER {
                Type: D3D12_RESOURCE_BARRIER_TYPE_TRANSITION,
                Flags: D3D12_RESOURCE_BARRIER_FLAG_NONE,
                Anonymous: D3D12_RESOURCE_BARRIER_0 {
                    Transition: std::mem::ManuallyDrop::new(D3D12_RESOURCE_TRANSITION_BARRIER {
                        // SAFETY: borrowed pointer live for the duration of `ResourceBarrier`.
                        pResource: std::mem::transmute_copy(r),
                        Subresource: D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES,
                        StateBefore: before,
                        StateAfter: after,
                    }),
                },
            };
            let read_pixel = |off: usize| -> [u8; 4] {
                let mut ptr = std::ptr::null_mut();
                rb.Map(0, None, Some(&mut ptr)).expect("map");
                let px = *(ptr.cast::<u8>().add(off) as *const [u8; 4]);
                rb.Unmap(0, None);
                px
            };
            let assert_px = |got: [u8; 4], exp: [u8; 4], label: &str| {
                for i in 0..4 {
                    assert!(
                        got[i].abs_diff(exp[i]) <= 1,
                        "{label}: got {got:?}, expected {exp:?}"
                    );
                }
            };

            let fp = AliasFootprint::new(1, &[0]);
            let mut owners = OwnerTable::default();

            // List 1: clear RT A and transition to COPY_SOURCE.
            let mut t1 = ListAliasTracker::<usize>::default();
            assert!(!t1.record_touch(1, &0, &fp, RTV));
            assert!(!t1.record_touch(1, &0, &fp, COPY_SRC));
            assert!(t1.resolve_prelude(&mut owners).is_empty());
            run(&|cmd| {
                cmd.ClearRenderTargetView(rtv_a, &[0.25, 0.5, 0.75, 1.0], None);
                let b = trans(&rt_a, D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATE_COPY_SOURCE);
                cmd.ResourceBarrier(&[b]);
            });

            // List 2: read-only copy from RT A -> zero aliasing barriers, exact pixels preserved.
            let mut t2 = ListAliasTracker::<usize>::default();
            assert!(!t2.record_touch(1, &0, &fp, COPY_SRC));
            assert!(t2.resolve_prelude(&mut owners).is_empty());
            run(&|cmd| copy_rt(cmd, &rt_a, 0));
            assert_px(read_pixel(0), [64, 128, 191, 255], "list 2 readback of RT A");

            // List 3: cross-list handoff to RT B -> prelude aliasing barrier emitted for RT B.
            let mut t3 = ListAliasTracker::<usize>::default();
            assert!(!t3.record_touch(2, &1, &fp, RTV));
            assert!(!t3.record_touch(2, &1, &fp, COPY_SRC));
            assert_eq!(t3.resolve_prelude(&mut owners), vec![1]);
            run(&|cmd| {
                cmd.ResourceBarrier(&[aliasing_barrier(&rt_b)]);
                cmd.ClearRenderTargetView(rtv_b, &[0.75, 0.25, 0.5, 1.0], None);
                let b = trans(&rt_b, D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATE_COPY_SOURCE);
                cmd.ResourceBarrier(&[b]);
            });

            // List 4: read-only copy from RT B -> zero aliasing barriers, exact pixels preserved.
            let mut t4 = ListAliasTracker::<usize>::default();
            assert!(!t4.record_touch(2, &1, &fp, COPY_SRC));
            assert!(t4.resolve_prelude(&mut owners).is_empty());
            run(&|cmd| copy_rt(cmd, &rt_b, 0));
            assert_px(read_pixel(0), [191, 64, 128, 255], "list 4 readback of RT B");

            // List 5: intra-list read(RT B) followed by write(RT A) on the same tile.
            // Prelude must be empty (preserving RT B for the read), while the write to RT A
            // emits an intra-list aliasing barrier right after RT B's read.
            let mut t5 = ListAliasTracker::<usize>::default();
            assert!(!t5.record_touch(2, &1, &fp, COPY_SRC));
            assert!(t5.record_touch(1, &0, &fp, RTV));
            assert!(!t5.record_touch(1, &0, &fp, COPY_SRC));
            assert!(t5.resolve_prelude(&mut owners).is_empty());
            run(&|cmd| {
                copy_rt(cmd, &rt_b, 0);
                cmd.ResourceBarrier(&[aliasing_barrier(&rt_a)]);
                let b1 = trans(&rt_a, D3D12_RESOURCE_STATE_COPY_SOURCE, D3D12_RESOURCE_STATE_RENDER_TARGET);
                cmd.ResourceBarrier(&[b1]);
                cmd.ClearRenderTargetView(rtv_a, &[0.1, 0.9, 0.2, 1.0], None);
                let b2 = trans(&rt_a, D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATE_COPY_SOURCE);
                cmd.ResourceBarrier(&[b2]);
                copy_rt(cmd, &rt_a, 256 * 64);
            });
            assert_px(read_pixel(0), [191, 64, 128, 255], "list 5 RT B read before handoff");
            assert_px(read_pixel(256 * 64), [26, 230, 51, 255], "list 5 RT A write after handoff");

            let _ = CloseHandle(event);
        }
    }
}
