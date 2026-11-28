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

/// Whether physical-page transient RT aliasing is enabled (on by default;
/// `VICTORY_ALIAS_TARGETS=0` disables).
pub(crate) fn on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_ALIAS_TARGETS").is_none_or(|v| v != "0"))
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

struct OverflowPool {
    heaps: Vec<ID3D12Heap>,
    next_tile: u32,
}

// SAFETY: `ID3D12Heap` is free-threaded in D3D12.
unsafe impl Send for OverflowPool {}

#[derive(Default)]
struct State {
    /// `section_handle -> (chunk_idx -> 16 MiB Tier-2 ID3D12Heap)`.
    sections: HashMap<usize, HashMap<u32, HeapChunk>>,
    overflow: Option<OverflowPool>,
}

static STATE: std::sync::LazyLock<Mutex<State>> = std::sync::LazyLock::new(Default::default);

/// Releases all heap chunks backing `section` when the title frees it.
pub(crate) fn section_gone(section: usize) {
    let removed = {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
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

/// Allocates `count` non-aliased overflow tiles (for minor NVIDIA vs console pitch padding).
fn take_overflow_tiles(device: &ID3D12Device, count: usize) -> Option<Vec<(usize, ID3D12Heap, u32)>> {
    if count == 0 {
        return Some(Vec::new());
    }
    let mut out = Vec::with_capacity(count);
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let pool = st.overflow.get_or_insert_with(|| OverflowPool { heaps: Vec::new(), next_tile: OVERFLOW_CHUNK_TILES });
    for _ in 0..count {
        if pool.next_tile >= OVERFLOW_CHUNK_TILES {
            let heap = create_tier2_heap(device, u64::from(OVERFLOW_CHUNK_TILES) * TILE_BYTES)?;
            STATS[ST_PHYSICAL].fetch_add(u64::from(OVERFLOW_CHUNK_TILES) * TILE_BYTES, Ordering::Relaxed);
            pool.heaps.push(heap);
            pool.next_tile = 0;
        }
        let heap_idx = pool.heaps.len() - 1;
        let heap = pool.heaps[heap_idx].clone();
        out.push((heap_idx, heap, pool.next_tile));
        pool.next_tile += 1;
    }
    STATS[ST_OVERFLOW].fetch_add(count as u64, Ordering::Relaxed);
    Some(out)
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
) -> Option<ID3D12Resource> {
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
    let overflow = take_overflow_tiles(&host.device, overflow_needed)?;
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
    Some(texture)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesce_runs_merges_contiguous_tile_ranges() {
        assert_eq!(coalesce_runs(&[]), vec![]);
        assert_eq!(coalesce_runs(&[5]), vec![(5, 1)]);
        assert_eq!(coalesce_runs(&[0, 1, 2, 10, 11, 3, 4]), vec![(0, 3), (10, 2), (3, 2)]);
        assert_eq!(coalesce_runs(&[7, 7, 8]), vec![(7, 1), (7, 2)]);
    }
}
