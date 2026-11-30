//! Host-memory admission for speculative texture work and reusable upload storage, and the
//! placement ledger: which heap class the API reports for the host buffers the layer creates, and
//! which copies had to stay in system memory.
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
static PRESSURED: AtomicBool = AtomicBool::new(false);
static HEADROOM: AtomicU64 = AtomicU64::new(u64::MAX);

pub(crate) fn memory_status() -> Option<MEMORYSTATUSEX> {
    // SAFETY: the API initializes the fields of a correctly sized structure.
    let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    // SAFETY: a sized structure.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) } != 0;
    // The free RAM the memory bench tells (`crate::host::FREE_RAM_SAID`).
    #[cfg(test)]
    if let Some(said) = crate::host::FREE_RAM_SAID
        .load(Ordering::Relaxed)
        .checked_sub(1)
    {
        status.ullAvailPhys = said;
    }
    ok.then_some(status)
}

/// What is left to commit, as the layer's decisions count it: what is left
/// under the system's commit limit now, plus what its pagefiles may still
/// grow by ([`commit_growth`]). The memory guard (`crate::memguard`) counts
/// the same.
pub(crate) fn available_commit(status: &MEMORYSTATUSEX) -> u64 {
    status.ullAvailPageFile.saturating_add(commit_growth(status))
}

/// How much more the system's commit limit can grow: Windows grows a
/// system-managed pagefile (the default) when commit reaches the limit, up to
/// three times the RAM (at least 4 GB) and an eighth of its volume, and a
/// custom one up to its maximum. Counting only the limit of the moment, the
/// layer declared "host memory pressure" with 0.9 GB left to commit while 23
/// GB of RAM was free (RTX 5070 Ti PC, 61.6 GB RAM, a 7.9 GB system-managed
/// pagefile that Windows grew to 13 GB in the same run), and then held
/// texture uploads to 16 MB a frame (textures late) and swept
/// every 1.5 s (stutter). What a pagefile can still grow by is also held to
/// the free space of its volume, less 8 GB. Read from `HKLM\SYSTEM\
/// CurrentControlSet\Control\Session Manager\Memory Management\PagingFiles`;
/// the free space is looked at again every 5 s.
/// `VICTORY_COMMIT_GROWTH=0`: the limit of the moment alone, as before.
fn commit_growth(status: &MEMORYSTATUSEX) -> u64 {
    static OFF: OnceLock<bool> = OnceLock::new();
    if *OFF.get_or_init(|| std::env::var_os("VICTORY_COMMIT_GROWTH").is_some_and(|v| v == "0")) {
        return 0;
    }
    static FILES: OnceLock<Vec<Pagefile>> = OnceLock::new();
    let files = FILES.get_or_init(|| {
        let files = pagefiles();
        let said: Vec<String> = files
            .iter()
            .map(|f| match f.max_mb {
                Some(mb) => format!("{} up to {mb} MB", f.root),
                None => format!("{} system-managed", f.root),
            })
            .collect();
        tracing::info!(
            pagefiles = ?said,
            commit_limit_mib = status.ullTotalPageFile >> 20,
            "pagefiles: commit can grow beyond the limit of the moment (VICTORY_COMMIT_GROWTH=0: not counted)"
        );
        files
    });
    if files.is_empty() {
        return 0;
    }
    static NEXT: AtomicU64 = AtomicU64::new(0);
    static GROWTH: AtomicU64 = AtomicU64::new(0);
    let now = crate::host::coarse_ms();
    let next = NEXT.load(Ordering::Relaxed);
    if now >= next && NEXT.compare_exchange(next, now.saturating_add(5000), Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        // The pagefiles' size now: the commit limit less the RAM (near enough).
        let size_now = status.ullTotalPageFile.saturating_sub(status.ullTotalPhys);
        let mut most = 0u64;
        let mut room = 0u64;
        let mut roots: Vec<&str> = Vec::new();
        for file in files {
            let Some((total, free)) = volume_space(&file.root) else { continue };
            most += match file.max_mb {
                Some(mb) => mb * MIB,
                None => (3 * status.ullTotalPhys).max(4 * GIB).min(total / 8),
            };
            if !roots.contains(&file.root.as_str()) {
                roots.push(&file.root);
                room += free.saturating_sub(8 * GIB);
            }
        }
        GROWTH.store(most.saturating_sub(size_now).min(room), Ordering::Relaxed);
    }
    GROWTH.load(Ordering::Relaxed)
}

/// A pagefile of the system's: its volume (`C:\`) and its largest size in MB
/// (`None`: system-managed).
struct Pagefile {
    root: String,
    max_mb: Option<u64>,
}

/// The system's pagefiles, from the registry (empty if it cannot be read).
fn pagefiles() -> Vec<Pagefile> {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_MULTI_SZ, RegGetValueW};
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let key = wide(r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management");
    let value = wide("PagingFiles");
    let mut bytes = 0u32;
    // SAFETY: a size query, then the read into a buffer of that size.
    let sized = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_MULTI_SZ,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut bytes,
        )
    };
    if sized != 0 || bytes == 0 {
        return Vec::new();
    }
    let mut buffer = vec![0u16; (bytes as usize).div_ceil(2)];
    // SAFETY: as above; the buffer holds `bytes` bytes.
    let read = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_MULTI_SZ,
            std::ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if read != 0 {
        return Vec::new();
    }
    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let len = (bytes as usize / 2).min(buffer.len());
    String::from_utf16_lossy(&buffer[..len]).split('\0').filter_map(|entry| parse_pagefile(entry, &system_drive)).collect()
}

/// One `PagingFiles` entry: `<path> [<initial MB> <max MB>]`. No sizes, or a
/// maximum of 0: system-managed; `?:\pagefile.sys`: managed automatically,
/// on the system drive.
fn parse_pagefile(entry: &str, system_drive: &str) -> Option<Pagefile> {
    let mut parts = entry.split_whitespace();
    let path = parts.next()?;
    let drive = path.get(..2).filter(|d| d.ends_with(':'))?;
    let drive = if drive.starts_with('?') { system_drive.get(..2)? } else { drive };
    let sizes: Vec<u64> = parts.filter_map(|p| p.parse().ok()).collect();
    let max_mb = match sizes.as_slice() {
        [_, max] if *max > 0 => Some(*max),
        _ => None,
    };
    Some(Pagefile { root: format!(r"{}\", drive.to_ascii_uppercase()), max_mb })
}

/// A volume's size and its free space, in bytes.
fn volume_space(root: &str) -> Option<(u64, u64)> {
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = root.encode_utf16().chain([0]).collect();
    let (mut free, mut total, mut total_free) = (0u64, 0u64, 0u64);
    // SAFETY: a path and three out-values of ours.
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, &mut total, &mut total_free) } != 0;
    ok.then_some((total, free))
}

// The texture sweep may run for seconds inside a single submitted frame.
static NEXT_COMMIT_SAMPLE: AtomicU64 = AtomicU64::new(0);
static AVAILABLE_COMMIT: AtomicU64 = AtomicU64::new(u64::MAX);
static RETRY_UPLOAD_AT: AtomicU64 = AtomicU64::new(0);

pub(crate) fn allocation_error(error: &windows::core::Error) {
    if error.code() == windows::Win32::Foundation::E_OUTOFMEMORY {
        RETRY_UPLOAD_AT.fetch_max(crate::host::coarse_ms().saturating_add(500), Ordering::Relaxed);
    }
}

thread_local! {
    static STAGING_DEFERRED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(crate) fn note_staging_deferred() {
    STAGING_DEFERRED.set(true);
}

pub(crate) fn take_staging_deferred() -> bool {
    STAGING_DEFERRED.replace(false)
}

pub(crate) fn upload_refused() -> bool {
    crate::host::coarse_ms() < RETRY_UPLOAD_AT.load(Ordering::Relaxed)
}

fn sample_commit(now: u64) -> u64 {
    let next = NEXT_COMMIT_SAMPLE.load(Ordering::Relaxed);
    if now >= next
        && NEXT_COMMIT_SAMPLE
            .compare_exchange(next, now.saturating_add(32), Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        && let Some(status) = memory_status()
    {
        AVAILABLE_COMMIT.store(available_commit(&status), Ordering::Relaxed);
    }
    AVAILABLE_COMMIT.load(Ordering::Relaxed)
}

/// Whether the shared GPU memory budget is under 10 GiB (7.2 GB on a
/// 16 GB PC) and card memory can be mapped by the CPU. Then windows and sends
/// default to card memory (`VICTORY_WINDOWS_BAR_MB=4096`, `VICTORY_SEND_BAR=1`).
pub(crate) fn shared_is_small() -> bool {
    static SMALL: OnceLock<bool> = OnceLock::new();
    *SMALL.get_or_init(|| {
        let Some(host) = crate::host::host() else { return false };
        let small = host.video_memory().is_some_and(|[_, _, budget, _]| small_budget(budget)) && host.mapped_card_memory();
        if small {
            tracing::info!("small shared GPU memory budget: windows go to card memory (VICTORY_WINDOWS_BAR_MB=0 to opt out; sends stay in PC memory unless VICTORY_SEND_BAR=1)");
        }
        small
    })
}

fn small_budget(budget: u64) -> bool {
    budget != 0 && budget < 10 * GIB
}

fn has_upload_reserve(commit: u64, bake: bool) -> bool {
    // Keep a protective floor against Rust/game OOM aborts without starving
    // bindless world textures or one-shot ped decoration bakes when steady-state
    // commit headroom sits in the 1-4 GiB range on 32 GiB hosts.
    commit >= if bake { 256 * MIB } else { 512 * MIB }
}

fn has_growth_reserve(commit: u64, bake: bool) -> bool {
    // Growing a fresh 64 MiB upload block for speculative bindless prefetch
    // requires more headroom than reusing slices already committed inside the
    // staging pool.
    commit >= if bake { 256 * MIB } else { 1024 * MIB }
}

/// Leave commit for game allocations and submissions already in flight while
/// still letting bindless textures and one-shot material bakes upload.
pub(crate) fn admit_texture_pass(bake: bool) -> bool {
    let now = crate::host::coarse_ms();
    if now < RETRY_UPLOAD_AT.load(Ordering::Relaxed) {
        return false;
    }
    has_upload_reserve(sample_commit(now), bake)
}

/// Whether the staging allocator may commit a brand-new OS upload buffer
/// (reusing existing free ranges in already-committed pool blocks stays open
/// whenever `admit_texture_pass` is true).
pub(crate) fn allow_staging_growth(bake: bool) -> bool {
    let now = crate::host::coarse_ms();
    if now < RETRY_UPLOAD_AT.load(Ordering::Relaxed) {
        return false;
    }
    has_growth_reserve(sample_commit(now), bake)
}

pub(crate) fn limited_host_ram() -> bool {
    static LIMITED: OnceLock<bool> = OnceLock::new();
    *LIMITED.get_or_init(|| memory_status().is_some_and(|s| s.ullTotalPhys <= 32 * GIB))
}

/// PCs with under 24 GiB of RAM. Windows lets a card share at most half the
/// RAM, and the L0 caches of ours — the pools of upload and shared buffers,
/// the submission send spares, the buffers made ahead — add up past what is
/// left over for the game there: a 16 GB PC reached the 8 GiB shared cap in
/// ~95 s of world load and died on a host command list (`0x8007000E`,
/// issue #1520; the launcher's auto cap for them, 85a529b, was lost when the
/// script became a shim). Every default sized by this keeps its switch, and
/// an explicit switch decides as before. RAM that cannot be read is not
/// small: nothing is scaled then, as the launcher did before.
pub(crate) fn small_host_ram() -> bool {
    static SMALL: OnceLock<bool> = OnceLock::new();
    *SMALL.get_or_init(|| memory_status().is_some_and(|s| s.ullTotalPhys < 24 * GIB))
}

/// The default of a switch whose size follows [`small_host_ram`]: the value
/// read decides when given, else the small host's value or the large one's.
pub(crate) fn scaled_default(found: Option<u64>, small: u64, large: u64) -> u64 {
    scaled_default_with(small_host_ram(), found, small, large)
}

/// [`scaled_default`] with the host size a parameter, so a test can replay it.
fn scaled_default_with(small_ram: bool, found: Option<u64>, small: u64, large: u64) -> u64 {
    found.unwrap_or(if small_ram { small } else { large })
}

fn next_pressure(was: bool, physical: u64, commit: u64) -> bool {
    if was {
        physical < 5 * GIB || commit < 6 * GIB
    } else {
        physical <= 3 * GIB || commit <= 4 * GIB
    }
}

/// Called by the once-per-second submission sweep. A failed sample keeps the last good state.
pub(crate) fn refresh() {
    let Some(status) = memory_status() else { return };
    let (physical, commit) = (status.ullAvailPhys, available_commit(&status));
    HEADROOM.store(physical.min(commit), Ordering::Relaxed);
    let was = pressured();
    let pressure = next_pressure(was, physical, commit);
    if pressure != was {
        PRESSURED.store(pressure, Ordering::Relaxed);
        if pressure {
            tracing::warn!(
                pid = std::process::id(),
                frame = crate::frame::current(),
                physical_free_mib = physical >> 20,
                available_commit_mib = commit >> 20,
                buffer_mirror_span_mib = crate::shadow::live_span_bytes() >> 20,
                texture_staging_mib = crate::texture::live_staging_bytes() >> 20,
                spare_scratch_mib = crate::host::ALIVE[4].load(Ordering::Relaxed) >> 20,
                game_filled_gpu_texture_mib = crate::resource::KINDS[1].load(Ordering::Relaxed) >> 20,
                "host memory pressure: limiting texture prefetch and idle upload storage"
            );
        } else {
            tracing::info!(physical_free_mib = physical >> 20, available_commit_mib = commit >> 20, "host memory pressure cleared");
        }
    }
}

pub(crate) fn headroom() -> Option<u64> {
    let bytes = HEADROOM.load(Ordering::Relaxed);
    (bytes != u64::MAX).then_some(bytes)
}

/// The PC's memory free now, in bytes (0 if Windows does not say).
pub(crate) fn physical_free() -> u64 {
    memory_status().map_or(0, |s| s.ullAvailPhys)
}

pub(crate) fn pressured() -> bool {
    PRESSURED.load(Ordering::Relaxed)
}

/// How long host copies of placed textures whose title memory is no longer
/// mapped may stay cached, when the PC's own memory is tight: 5 s below a
/// quarter of RAM (at most 16 GiB left), 1 s below 8 GiB. `None`: enough
/// host memory, keep the card's 10-minute rule.
///
/// The card's rule ([`crate::host::vram_keep_below`]) only looks at VRAM;
/// on a 64 GB host with 14 GB left it kept 12.8 GB of host textures, 5.2 GB
/// of them for title memory that was unmapped. Only unmapped copies are
/// taken, so mapped, hot textures keep the full cache.
/// `VICTORY_HOST_TEXTURE_SWEEP=0` restores the card-only rule.
pub(crate) fn host_texture_idle_ms() -> Option<u64> {
    static ON: OnceLock<bool> = OnceLock::new();
    if !*ON.get_or_init(|| std::env::var_os("VICTORY_HOST_TEXTURE_SWEEP").is_none_or(|v| v != "0")) {
        return None;
    }
    host_texture_idle_for(headroom()?, total_physical())
}

pub(crate) fn host_room_low() -> bool {
    host_texture_idle_ms().is_some()
}

fn total_physical() -> u64 {
    static TOTAL: OnceLock<u64> = OnceLock::new();
    *TOTAL.get_or_init(|| memory_status().map_or(0, |s| s.ullTotalPhys))
}

fn host_texture_idle_for(head: u64, total: u64) -> Option<u64> {
    if total == 0 {
        return None;
    }
    let line = (total / 4).min(16 * GIB);
    if head < 8 * GIB {
        Some(1_000)
    } else if head < line {
        Some(5_000)
    } else {
        None
    }
}

/// True when OS commit headroom is critically low (< 1.5 GiB) or an allocation
/// just failed with `E_OUTOFMEMORY`, requiring emergency throttling.
pub(crate) fn critical_commit() -> bool {
    let now = crate::host::coarse_ms();
    now < RETRY_UPLOAD_AT.load(Ordering::Relaxed) || sample_commit(now) < 1536 * MIB
}

/// A soft per-frame admission limit. A single texture can cross it. The
/// queue retains unserved slots so they can be retried on later frames.
pub(crate) fn prefetch_limit(bytes: u64, pressure: bool, critical: bool, limited: bool, staging: u64) -> u64 {
    if critical {
        bytes.min(16 << 20)
    } else if pressure || (limited && staging >= GIB) {
        bytes.min(64 << 20)
    } else {
        bytes
    }
}

// --- Where the copies went -------------------------------------------------
//
// The admission rules above decide how much host memory the layer may take. What the copy
// machinery (shadow.rs) and the host buffer creators (host.rs) then do is recorded here: the heap
// class the API reports for every host buffer made, and the copies that had to stay in system
// memory because no device-local side was available. This changes no behaviour; it is the ledger
// the separation work is measured with (`docs/memory-separation.md`).

use windows::Win32::Graphics::Direct3D12::{
    D3D12_CPU_PAGE_PROPERTY_WRITE_BACK, D3D12_HEAP_PROPERTIES, D3D12_HEAP_TYPE_CUSTOM, D3D12_HEAP_TYPE_DEFAULT,
    D3D12_HEAP_TYPE_GPU_UPLOAD, D3D12_HEAP_TYPE_READBACK, D3D12_HEAP_TYPE_UPLOAD, D3D12_MEMORY_POOL_L0, ID3D12Resource,
};

/// The heap class the API reports for a host buffer, from
/// `ID3D12Resource::GetHeapProperties` (what the source asked for, before a driver's answer).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum HeapClass {
    /// `DEFAULT`: GPU-owned, device-local memory as the system accounts it.
    DeviceLocal,
    /// `CUSTOM`/WRITE_BACK/L0: system memory the CPU maps and shaders reach.
    CpuVisible,
    /// `UPLOAD`: CPU-written staging.
    Staging,
    /// `READBACK`: GPU-to-CPU staging.
    Readback,
    /// `GPU_UPLOAD`: VRAM the CPU maps (resizable BAR).
    MappedVram,
    /// Anything else: the API answered differently than the creation site asked.
    Other,
}

const CLASSES: usize = 6;

impl HeapClass {
    fn index(self) -> usize {
        match self {
            HeapClass::DeviceLocal => 0,
            HeapClass::CpuVisible => 1,
            HeapClass::Staging => 2,
            HeapClass::Readback => 3,
            HeapClass::MappedVram => 4,
            HeapClass::Other => 5,
        }
    }
}

/// Buffers made since the start, as (count, bytes), by the class the API reports.
static MADE_BY_CLASS: [[AtomicU64; 2]; CLASSES] = [const { [const { AtomicU64::new(0) }; 2] }; CLASSES];

fn class_of_properties(props: &D3D12_HEAP_PROPERTIES) -> HeapClass {
    if props.Type == D3D12_HEAP_TYPE_DEFAULT {
        HeapClass::DeviceLocal
    } else if props.Type == D3D12_HEAP_TYPE_UPLOAD {
        HeapClass::Staging
    } else if props.Type == D3D12_HEAP_TYPE_READBACK {
        HeapClass::Readback
    } else if props.Type == D3D12_HEAP_TYPE_GPU_UPLOAD {
        HeapClass::MappedVram
    } else if props.Type == D3D12_HEAP_TYPE_CUSTOM
        && props.CPUPageProperty == D3D12_CPU_PAGE_PROPERTY_WRITE_BACK
        && props.MemoryPoolPreference == D3D12_MEMORY_POOL_L0
    {
        HeapClass::CpuVisible
    } else {
        HeapClass::Other
    }
}

/// The class of a host buffer, as the API reports it now.
pub(crate) fn class_of(resource: &ID3D12Resource) -> HeapClass {
    let mut props = D3D12_HEAP_PROPERTIES::default();
    // SAFETY: a live resource, and an out structure of the right type.
    match unsafe { resource.GetHeapProperties(Some(&raw mut props), None) } {
        Ok(()) => class_of_properties(&props),
        Err(_) => HeapClass::Other,
    }
}

/// A host buffer was created: count it by the class the API reports.
pub(crate) fn placed(resource: &ID3D12Resource, bytes: u64) {
    let [count, total] = &MADE_BY_CLASS[class_of(resource).index()];
    count.fetch_add(1, Ordering::Relaxed);
    total.fetch_add(bytes, Ordering::Relaxed);
}

/// Why a copy has no device-local side (see `shadow::card_admission` and
/// `shadow::window_admission`): the copy's GPU-visible side is system memory.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Fallback {
    /// The switch that makes device-local sides is off.
    SwitchOff,
    /// Too small, too big, or the path does not apply to it.
    NotEligible,
    /// The host compare machinery or the device is missing.
    HostUnavailable,
    /// The DXGI budget line refused it.
    Budget,
    /// The path's own byte cap refused it.
    Cap,
    /// D3D12 refused the allocation.
    AllocationFailed,
    /// A copy that is never given a device-local side by design (a view's own bytes).
    ViewCopy,
}

const FALLBACKS: usize = 7;

impl Fallback {
    fn index(self) -> usize {
        match self {
            Fallback::SwitchOff => 0,
            Fallback::NotEligible => 1,
            Fallback::HostUnavailable => 2,
            Fallback::Budget => 3,
            Fallback::Cap => 4,
            Fallback::AllocationFailed => 5,
            Fallback::ViewCopy => 6,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Fallback::SwitchOff => "switch off",
            Fallback::NotEligible => "not eligible",
            Fallback::HostUnavailable => "host unavailable",
            Fallback::Budget => "budget",
            Fallback::Cap => "cap",
            Fallback::AllocationFailed => "allocation failed",
            Fallback::ViewCopy => "view copy",
        }
    }
}

/// Copies alive whose GPU-visible side is system memory, as (count, bytes), by reason; and those
/// made since the start.
static FALLBACK_LIVE: [[AtomicU64; 2]; FALLBACKS] = [const { [const { AtomicU64::new(0) }; 2] }; FALLBACKS];
static FALLBACK_TOTAL: [[AtomicU64; 2]; FALLBACKS] = [const { [const { AtomicU64::new(0) }; 2] }; FALLBACKS];

/// A copy without a device-local side was made: count it while it lives.
pub(crate) fn fallback_add(bytes: u64, why: Fallback) {
    if bytes == 0 {
        return;
    }
    let i = why.index();
    FALLBACK_LIVE[i][0].fetch_add(1, Ordering::Relaxed);
    FALLBACK_LIVE[i][1].fetch_add(bytes, Ordering::Relaxed);
    FALLBACK_TOTAL[i][0].fetch_add(1, Ordering::Relaxed);
    FALLBACK_TOTAL[i][1].fetch_add(bytes, Ordering::Relaxed);
}

/// Bytes of copies alive now whose GPU-visible side is system memory.
pub(crate) fn fallback_live_bytes() -> u64 {
    let mut bytes = 0u64;
    for reason in [
        Fallback::SwitchOff,
        Fallback::NotEligible,
        Fallback::HostUnavailable,
        Fallback::Budget,
        Fallback::Cap,
        Fallback::AllocationFailed,
        Fallback::ViewCopy,
    ] {
        bytes += FALLBACK_LIVE[reason.index()][1].load(Ordering::Relaxed);
    }
    bytes
}

/// Such a copy went.
pub(crate) fn fallback_freed(bytes: u64, why: Fallback) {
    if bytes == 0 {
        return;
    }
    let i = why.index();
    FALLBACK_LIVE[i][0].fetch_sub(1, Ordering::Relaxed);
    FALLBACK_LIVE[i][1].fetch_sub(bytes, Ordering::Relaxed);
}

/// Directly backed copies: not copies at all, but buffers placed over the title's own memory
/// (`crate::inplace`, `crate::port`), so the GPU reads and writes the original backing bytes and
/// no mirror, refresh, send, compare or copy-back exists for them. Counted while they live and
/// since the start, windows and title buffers.
const DIRECT: usize = 2;
static DIRECT_LIVE: [[AtomicU64; 2]; DIRECT] = [const { [const { AtomicU64::new(0) }; 2] }; DIRECT];
static DIRECT_TOTAL: [[AtomicU64; 2]; DIRECT] = [const { [const { AtomicU64::new(0) }; 2] }; DIRECT];

fn direct_slot(window: bool) -> usize {
    usize::from(!window)
}

/// A copy was placed directly over title memory: count it while it lives.
pub(crate) fn direct_add(window: bool, bytes: u64) {
    let slot = &DIRECT_LIVE[direct_slot(window)];
    slot[0].fetch_add(1, Ordering::Relaxed);
    slot[1].fetch_add(bytes, Ordering::Relaxed);
    let slot = &DIRECT_TOTAL[direct_slot(window)];
    slot[0].fetch_add(1, Ordering::Relaxed);
    slot[1].fetch_add(bytes, Ordering::Relaxed);
}

/// A directly backed copy went.
pub(crate) fn direct_freed(window: bool, bytes: u64) {
    let slot = &DIRECT_LIVE[direct_slot(window)];
    slot[0].fetch_sub(1, Ordering::Relaxed);
    slot[1].fetch_sub(bytes, Ordering::Relaxed);
}

/// Bytes of copies alive now that the GPU reaches through the title's own backing.
pub(crate) fn direct_live_bytes() -> u64 {
    DIRECT_LIVE.iter().map(|slot| slot[1].load(Ordering::Relaxed)).sum()
}

/// Why a copy that asked for direct backing did not get it (the copy then went the old way).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum NoDirect {
    /// The title memory is not openable: not private memory committed whole, or view memory
    /// that is not one contiguous run of one section (scattered, holes, unmapped).
    NotOpenable,
    /// The in-place byte cap (`VICTORY_INPLACE_MB`) refused it.
    Cap,
    /// The device or driver refused the opening or the placed resource.
    HostRefused,
    /// No host device, or no `ID3D12Device13` for the part-opening call.
    HostUnavailable,
}

const NO_DIRECT: usize = 4;

impl NoDirect {
    fn index(self) -> usize {
        match self {
            NoDirect::NotOpenable => 0,
            NoDirect::Cap => 1,
            NoDirect::HostRefused => 2,
            NoDirect::HostUnavailable => 3,
        }
    }

}

/// Direct-backing asks refused since the start, as (count, bytes), by reason.
static NO_DIRECT_TOTAL: [[AtomicU64; 2]; NO_DIRECT] = [const { [const { AtomicU64::new(0) }; 2] }; NO_DIRECT];

/// A copy asked for direct backing and was refused: count it and its bytes with the reason.
pub(crate) fn direct_refused(bytes: u64, why: NoDirect) {
    let slot = &NO_DIRECT_TOTAL[why.index()];
    slot[0].fetch_add(1, Ordering::Relaxed);
    slot[1].fetch_add(bytes, Ordering::Relaxed);
}

/// The MB figures the placement line prints for fallback bytes. Split out so a unit slip (the line
/// once printed raw bytes as MB) has a test.
fn fallback_mib(bytes: u64) -> u64 {
    bytes >> 20
}

/// The placement line: what the API reported for the host buffers made since the start, the copies
/// still living in system memory because no device-local side was available and why, and the
/// system's DXGI groups to compare with. Logged every 5 seconds while `VICTORY_MEMORY_REPORT=1` is
/// set or a fallback copy is alive.
pub(crate) fn placement_line(memory: Option<[[u64; 4]; 2]>) {
    /// Most useful first.
    const ORDER: [Fallback; FALLBACKS] = [
        Fallback::Budget,
        Fallback::Cap,
        Fallback::AllocationFailed,
        Fallback::HostUnavailable,
        Fallback::NotEligible,
        Fallback::SwitchOff,
        Fallback::ViewCopy,
    ];
    // `VICTORY_MEMORY_REPORT=0` silences the line; =1 forces it when no copy is in system memory;
    // unset prints it only while such a copy is alive.
    let asked = std::env::var_os("VICTORY_MEMORY_REPORT");
    if asked.as_deref().is_some_and(|v| v == "0") {
        return;
    }
    let forced = asked.is_some();
    let live_bytes = fallback_live_bytes();
    // Also while copies are directly backed: the line is then the measurement of how much of the
    // copy machinery the direct path replaced (VICTORY_INPLACE / VICTORY_PORT_CONSTANTS runs).
    let live_direct = direct_live_bytes();
    if !forced && live_bytes == 0 && live_direct == 0 {
        return;
    }
    let (mut live_count, mut total_count, mut total_bytes) = (0u64, 0u64, 0u64);
    let mut reasons = String::new();
    for reason in ORDER {
        let i = reason.index();
        let n = FALLBACK_LIVE[i][0].load(Ordering::Relaxed);
        let b = FALLBACK_LIVE[i][1].load(Ordering::Relaxed);
        live_count += n;
        total_count += FALLBACK_TOTAL[i][0].load(Ordering::Relaxed);
        total_bytes += FALLBACK_TOTAL[i][1].load(Ordering::Relaxed);
        if n != 0 {
            reasons.push_str(&format!("{} {} MB, ", reason.name(), b >> 20));
        }
    }
    if reasons.ends_with(", ") {
        reasons.truncate(reasons.len() - 2);
    }
    let ((dw_n, dw_b), (db_n, db_b)) = (
        (DIRECT_LIVE[0][0].load(Ordering::Relaxed), DIRECT_LIVE[0][1].load(Ordering::Relaxed)),
        (DIRECT_LIVE[1][0].load(Ordering::Relaxed), DIRECT_LIVE[1][1].load(Ordering::Relaxed)),
    );
    let direct_total = (
        DIRECT_TOTAL[0][0].load(Ordering::Relaxed) + DIRECT_TOTAL[1][0].load(Ordering::Relaxed),
        DIRECT_TOTAL[0][1].load(Ordering::Relaxed) + DIRECT_TOTAL[1][1].load(Ordering::Relaxed),
    );
    let refused: Vec<String> = (0..NO_DIRECT)
        .filter_map(|i| {
            let n = NO_DIRECT_TOTAL[i][0].load(Ordering::Relaxed);
            (n != 0).then(|| format!("{} {n}", ["not openable", "cap", "host refused", "host unavailable"][i]))
        })
        .collect();
    let direct_detail = format!(
        "; directly backed copies (title memory in place, no host copy): alive {} windows {} MB, title buffers {} MB, {} MB in all; {} made since the start, {} MB{}",
        dw_n + db_n,
        dw_b >> 20,
        db_b >> 20,
        live_direct >> 20,
        direct_total.0,
        direct_total.1 >> 20,
        if refused.is_empty() { String::new() } else { format!("; no direct backing: {}", refused.join(", ")) }
    );
    let made = |class: HeapClass| {
        let [count, bytes] = &MADE_BY_CLASS[class.index()];
        (count.load(Ordering::Relaxed), bytes.load(Ordering::Relaxed) >> 20)
    };
    let (dl_n, dl_mb) = made(HeapClass::DeviceLocal);
    let (cv_n, cv_mb) = made(HeapClass::CpuVisible);
    let (up_n, up_mb) = made(HeapClass::Staging);
    let (rb_n, rb_mb) = made(HeapClass::Readback);
    let (mv_n, mv_mb) = made(HeapClass::MappedVram);
    let (ot_n, ot_mb) = made(HeapClass::Other);
    let (local_used, local_budget, shared_used, shared_budget) = match memory {
        Some([[budget, used, ..], [shared_budget, shared_used, ..]]) => {
            (used >> 20, budget >> 20, shared_used >> 20, shared_budget >> 20)
        }
        None => (0, 0, 0, 0),
    };
    let (live_mb, total_mb) = (fallback_mib(live_bytes), fallback_mib(total_bytes));
    let detail = if reasons.is_empty() { String::new() } else { format!(": {reasons}") };
    tracing::info!(
        "memory placement: host buffers the copy and transfer machinery made since the start, as the API reports them: \
         device-local {dl_n} ({dl_mb} MB), CPU-visible {cv_n} ({cv_mb} MB), staging {up_n} ({up_mb} MB), \
         readback {rb_n} ({rb_mb} MB), CPU-mapped VRAM {mv_n} ({mv_mb} MB), other {ot_n} ({ot_mb} MB); copies whose \
         GPU-visible side is system memory, alive {live_count} ({live_mb} MB){detail}, {total_count} ({total_mb} MB) \
         made since the start{direct_detail}; DXGI local {local_used}/{local_budget} MB, shared {shared_used}/{shared_budget} MB"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heap_classes_come_from_the_heap_the_api_reports() {
        use windows::Win32::Graphics::Direct3D12::*;
        let of = |props: D3D12_HEAP_PROPERTIES| class_of_properties(&props);
        assert_eq!(
            of(D3D12_HEAP_PROPERTIES {
                Type: D3D12_HEAP_TYPE_DEFAULT,
                ..Default::default()
            }),
            HeapClass::DeviceLocal
        );
        assert_eq!(
            of(D3D12_HEAP_PROPERTIES {
                Type: D3D12_HEAP_TYPE_UPLOAD,
                ..Default::default()
            }),
            HeapClass::Staging
        );
        assert_eq!(
            of(D3D12_HEAP_PROPERTIES {
                Type: D3D12_HEAP_TYPE_READBACK,
                ..Default::default()
            }),
            HeapClass::Readback
        );
        assert_eq!(
            of(D3D12_HEAP_PROPERTIES {
                Type: D3D12_HEAP_TYPE_GPU_UPLOAD,
                ..Default::default()
            }),
            HeapClass::MappedVram
        );
        assert_eq!(
            of(D3D12_HEAP_PROPERTIES {
                Type: D3D12_HEAP_TYPE_CUSTOM,
                CPUPageProperty: D3D12_CPU_PAGE_PROPERTY_WRITE_BACK,
                MemoryPoolPreference: D3D12_MEMORY_POOL_L0,
                ..Default::default()
            }),
            HeapClass::CpuVisible
        );
        // A custom heap that is not the CPU-visible write-back one is not classified
        // as system memory the shaders reach.
        assert_eq!(
            of(D3D12_HEAP_PROPERTIES {
                Type: D3D12_HEAP_TYPE_CUSTOM,
                CPUPageProperty: D3D12_CPU_PAGE_PROPERTY_NOT_AVAILABLE,
                MemoryPoolPreference: D3D12_MEMORY_POOL_L0,
                ..Default::default()
            }),
            HeapClass::Other
        );
    }

    #[test]
    fn fallback_bytes_are_printed_in_mib() {
        assert_eq!(fallback_mib(0), 0);
        assert_eq!(fallback_mib((1 << 20) - 1), 0);
        assert_eq!(fallback_mib(1 << 20), 1);
        assert_eq!(fallback_mib(4 << 20), 4);
        assert_eq!(fallback_mib(3 << 30), 3 * 1024);
    }

    #[test]
    fn a_fallback_copy_is_counted_while_it_lives_and_after() {
        let live = || FALLBACK_LIVE[Fallback::Cap.index()][1].load(Ordering::Relaxed);
        let made = || FALLBACK_TOTAL[Fallback::Cap.index()][1].load(Ordering::Relaxed);
        let (live_before, made_before) = (live(), made());
        fallback_add(1 << 20, Fallback::Cap);
        assert_eq!(live(), live_before + (1 << 20));
        assert_eq!(made(), made_before + (1 << 20));
        fallback_freed(1 << 20, Fallback::Cap);
        assert_eq!(live(), live_before);
        assert_eq!(made(), made_before + (1 << 20), "what was made stays counted");
    }

    #[test]
    fn pagefile_entries_say_their_volume_and_largest_size() {
        let f = parse_pagefile(r"?:\pagefile.sys", "C:").unwrap();
        assert_eq!((f.root.as_str(), f.max_mb), (r"C:\", None));
        let f = parse_pagefile(r"d:\pagefile.sys 0 0", "C:").unwrap();
        assert_eq!((f.root.as_str(), f.max_mb), (r"D:\", None));
        let f = parse_pagefile(r"C:\pagefile.sys 16384 49152", "C:").unwrap();
        assert_eq!((f.root.as_str(), f.max_mb), (r"C:\", Some(49152)));
        assert!(parse_pagefile("", "C:").is_none());
    }

    #[test]
    fn bake_and_lookahead_leave_room_for_live_game_allocations() {
        for (commit, bake, lookahead, growth) in [
            (128 * MIB, false, false, false),
            (256 * MIB, true, false, false),
            (512 * MIB, true, true, false),
            (768 * MIB, true, true, false),
            (1024 * MIB, true, true, true),
        ] {
            assert_eq!(has_upload_reserve(commit, true), bake);
            assert_eq!(has_upload_reserve(commit, false), lookahead);
            assert_eq!(has_growth_reserve(commit, false), growth);
        }
    }

    #[test]
    fn a_budget_of_a_16_gb_pc_is_small_and_one_of_32_is_not() {
        assert!(small_budget(7224 * MIB));
        assert!(!small_budget(16 * GIB));
        assert!(!small_budget(0), "no answer is not a small budget");
    }

    #[test]
    fn either_constraint_enters_pressure_and_both_must_recover() {
        assert!(next_pressure(false, 12 * GIB, 4 * GIB));
        assert!(next_pressure(false, 3 * GIB, 16 * GIB));
        assert!(next_pressure(true, 4 * GIB, 7 * GIB));
        assert!(next_pressure(true, 6 * GIB, 5 * GIB));
        assert!(!next_pressure(true, 5 * GIB, 6 * GIB));
        assert!(!next_pressure(false, 4 * GIB, 5 * GIB));
    }

    #[test]
    fn prefetch_respects_existing_budgets_and_resumes_after_recovery() {
        assert_eq!(prefetch_limit(512 << 20, false, false, true, GIB), 64 << 20);
        assert_eq!(prefetch_limit(512 << 20, false, false, true, GIB - 1), 512 << 20);
        assert_eq!(prefetch_limit(512 << 20, false, false, false, 2 * GIB), 512 << 20);
        assert_eq!(prefetch_limit(0, true, true, false, 0), 0);
        assert_eq!(prefetch_limit(8 << 20, true, true, false, 0), 8 << 20);
        assert_eq!(prefetch_limit(512 << 20, true, false, false, 0), 64 << 20);
        assert_eq!(prefetch_limit(512 << 20, true, true, false, 0), 16 << 20);
        assert_eq!(prefetch_limit(192 << 20, false, false, false, 0), 192 << 20);
    }

    #[test]
    fn host_texture_idle_follows_host_commit_not_only_the_card() {
        assert_eq!(host_texture_idle_for(20 * GIB, 64 * GIB), None);
        assert_eq!(host_texture_idle_for(16 * GIB, 64 * GIB), None);
        assert_eq!(host_texture_idle_for(15 * GIB, 64 * GIB), Some(5_000));
        assert_eq!(host_texture_idle_for(8 * GIB, 64 * GIB), Some(5_000));
        assert_eq!(host_texture_idle_for(7 * GIB, 64 * GIB), Some(1_000));
        assert_eq!(host_texture_idle_for(9 * GIB, 32 * GIB), None);
        assert_eq!(host_texture_idle_for(7 * GIB, 32 * GIB), Some(1_000));
        assert_eq!(host_texture_idle_for(GIB, 0), None);
    }

    #[test]
    fn a_scaled_default_takes_the_switch_and_falls_back_by_host_size() {
        // An explicit value decides on any host, 0 included.
        assert_eq!(scaled_default_with(true, Some(0), 128, 1024), 0);
        assert_eq!(scaled_default_with(false, Some(7), 128, 1024), 7);
        // Unset: the small host's value under 24 GiB of RAM, the large one's on
        // bigger machines.
        assert_eq!(scaled_default_with(true, None, 128, 1024), 128);
        assert_eq!(scaled_default_with(false, None, 128, 1024), 1024);
    }
}
