//! The device titles get from device creation, laid out as their inlined
//! code expects: the object header, then device fields. Its table starts
//! like the PC device interface (IUnknown, the object methods, then the
//! device methods in PC order); console additions follow. Methods we have
//! not written log their table offset and fail, so a run shows what to
//! write next.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::c_void;

use crate::object::{
    self, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, HRESULT, Iid, Object, S_FALSE, S_OK, Table, This,
    guid, guid_text,
};
use crate::{
    descriptor, dxgi, fence, frame, list, pipeline, query, queue, resource, root, signature,
};

/// What D3D returns when none of the requested feature levels is supported.
const UNSUPPORTED: HRESULT = 0x887A_0004_u32 as i32;

/// The device interface id (the same as on PC). Titles also import it as
/// data.
pub static IID: Iid = guid(
    0x189819f1,
    0x1db6,
    0x4b57,
    [0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7],
);

/// The levels the device answers to, as on PC: `ID3D12Device1` to
/// `ID3D12Device11`, which the title creates its device as (on PC it
/// derives from `ID3D12Device10`, which derives from `ID3D12Device9`).
/// Each level's table is the one before plus its methods. The ids are the
/// Windows SDK's (d3d12.h).
const LEVEL_IIDS: [Iid; 11] = [
    guid(
        0x77acce80,
        0x638e,
        0x4e65,
        [0x88, 0x95, 0xc1, 0xf2, 0x33, 0x86, 0x86, 0x3e],
    ),
    guid(
        0x30baa41e,
        0xb15b,
        0x475c,
        [0xa0, 0xbb, 0x1a, 0xf5, 0xc5, 0xb6, 0x43, 0x28],
    ),
    guid(
        0x81dadc15,
        0x2bad,
        0x4392,
        [0x93, 0xc5, 0x10, 0x13, 0x45, 0xc4, 0xaa, 0x98],
    ),
    guid(
        0xe865df17,
        0xa9ee,
        0x46f9,
        [0xa4, 0x63, 0x30, 0x98, 0x31, 0x5a, 0xa2, 0xe5],
    ),
    guid(
        0x8b4f173b,
        0x2fea,
        0x4b80,
        [0x8f, 0x58, 0x43, 0x07, 0x19, 0x1a, 0xb9, 0x5d],
    ),
    guid(
        0xc70b221b,
        0x40e4,
        0x4a17,
        [0x89, 0xaf, 0x02, 0x5a, 0x07, 0x27, 0xa6, 0xdc],
    ),
    guid(
        0x5c014b53,
        0x68a1,
        0x4b9b,
        [0x8b, 0xd1, 0xdd, 0x60, 0x46, 0xb9, 0x35, 0x8b],
    ),
    guid(
        0x728f1fa2,
        0xea11,
        0x4a9f,
        [0x9b, 0x52, 0x9b, 0x42, 0xa4, 0x84, 0xd5, 0xc9],
    ),
    guid(
        0x4c80e962,
        0xf032,
        0x4f60,
        [0xbc, 0x9e, 0xeb, 0xc2, 0xcf, 0xa1, 0xd8, 0x3c],
    ),
    guid(
        0x517f8718,
        0xaa66,
        0x49f9,
        [0xb0, 0x2b, 0xa7, 0xab, 0x89, 0xc0, 0x60, 0x31],
    ),
    guid(
        0x5405c344,
        0xd457,
        0x444e,
        [0xb4, 0xdd, 0x23, 0x66, 0xe4, 0x5a, 0xee, 0x39],
    ),
];

/// `ID3D12Device11` in [`LEVEL_IIDS`].
const DEVICE11: usize = 10;

/// Whether `iid` names the device: its first interface or a newer level.
pub(crate) fn is_device(iid: *const Iid) -> bool {
    object::is(iid, &[IID]) || object::is(iid, &LEVEL_IIDS)
}

/// The interface version these layouts were checked against (2.4). Both
/// Minecraft (March 2022) and the title (April 2026) pass it.
pub const CHECKED_VERSION: u32 = 0x0002_0004;

/// Feature level 12_2, what the console hardware supports.
const HIGHEST_FEATURE_LEVEL: u32 = 0xc200;

#[repr(C)]
pub struct Device {
    object: Object,
    /// GPU address of a null constant buffer; none yet.
    null_constant_buffer: u64,
    /// Byte 0 non-zero: calls the title would otherwise inline come to the
    /// table. The rest is reserved.
    out_of_line: [u32; 16],
}
const _: () = assert!(size_of::<Device>() == 0x58);

/// One device per process, as on the console.
pub(crate) static DEVICE: Device = Device {
    object: Object::new(&FUNCTIONS),
    null_constant_buffer: 0,
    out_of_line: [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
};

pub(crate) fn device() -> This {
    (&raw const DEVICE).cast()
}

/// Device creation: `(adapter, parameters, iid, out)`. The parameters start
/// with the interface version; the rest (ring and scratch sizes, features
/// to leave out) does not matter to us yet.
pub extern "system" fn create(
    _adapter: *const c_void,
    parameters: *const u32,
    iid: *const Iid,
    out: *mut This,
) -> HRESULT {
    if parameters.is_null() || iid.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null; the title passes its parameters and an id.
    let (version, iid) = unsafe { (parameters.read(), &*iid) };
    tracing::info!(version = format_args!("{version:#x}"), "D3D12.X device");
    if version != CHECKED_VERSION {
        tracing::warn!(
            version = format_args!("{version:#x}"),
            "device layouts were checked against {CHECKED_VERSION:#x} only"
        );
    }
    if !is_device(iid) {
        tracing::warn!(iid = %guid_text(iid), "device created as an unknown interface");
        return E_NOINTERFACE;
    }
    if out.is_null() {
        return S_FALSE;
    }
    let build = RUNTIME_BUILD.load(std::sync::atomic::Ordering::Relaxed);
    let newer = layout_is_newer(iid, build);
    tracing::info!(
        newer,
        runtime_build = format_args!("{}.{}", build >> 32, build & 0xffff_ffff),
        "list and queue layouts"
    );
    if newer {
        NEWER.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    object::answer(object::DEVICE, iid, Some(device()), out)
}

/// `d3d12_xs!D3D12CreateDevice(adapter, minimum feature level, iid, out)`:
/// the same device as [`create`] (there is one), made without the title's
/// creation parameters (the interface asked for is the device's). A minimum
/// level above the device's fails as on PC ([`UNSUPPORTED`]).
pub extern "system" fn create_with_level(
    adapter: *const c_void,
    minimum: u32,
    iid: *const Iid,
    out: *mut This,
) -> HRESULT {
    if minimum > HIGHEST_FEATURE_LEVEL {
        tracing::warn!(minimum = format_args!("{minimum:#x}"), "device asked for a feature level above ours");
        return UNSUPPORTED;
    }
    let version = CHECKED_VERSION;
    create(adapter, &version, iid, out)
}

/// Set when the device is created for a title whose lists and queues have
/// the newer layouts (two more methods each; see `list` and `queue`),
/// although the interface version stays 2.4. See [`layout_is_newer`].
static NEWER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The build of the game runtime stub linked into the title, as the first
/// `InitializeApiImpl*` call passes it (major in the high 32 bits, minor in
/// the low); 0 until then.
static RUNTIME_BUILD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The oldest runtime stub build known to come with the newer layouts:
/// 26100.7901, the title's (April 2026). Newer stubs
/// pass later builds, such as 26100.9661. Builds
/// between Minecraft's (March 2022, older layouts) and this one are not
/// known either way.
pub const NEWER_LAYOUT_BUILD: u64 = (26100 << 32) | 7901;

/// Records the runtime stub build the title initialised with (`xgameruntime`
/// calls this). The first one counts: the title's own image initialises the
/// runtime before the DLLs it loads do, and those may be built with other
/// stubs.
pub fn note_runtime_build(build: u64) {
    use std::sync::atomic::Ordering;
    let _ = RUNTIME_BUILD.compare_exchange(0, build, Ordering::Relaxed, Ordering::Relaxed);
}

/// Whether a device created as `iid`, for a title whose runtime stub is
/// `build` (0 when unknown), has the newer list and queue layouts: a stub
/// at least [`NEWER_LAYOUT_BUILD`], or the device asked for as
/// `ID3D12Device11` (which titles before the newer layouts did not do).
/// shortcut: for an older or unknown stub the creation interface is the
/// only sign we have.
fn layout_is_newer(iid: &Iid, build: u64) -> bool {
    build >= NEWER_LAYOUT_BUILD || *iid == LEVEL_IIDS[DEVICE11]
}

pub(crate) fn newer() -> bool {
    NEWER.load(std::sync::atomic::Ordering::Relaxed)
}

/// The device, or its DXGI side.
extern "system" fn query_interface(this: This, iid: *const Iid, out: *mut This) -> HRESULT {
    let found = if is_device(iid) {
        Some(this)
    } else if object::is(iid, &dxgi::DEVICE_IIDS) {
        Some(dxgi::device())
    } else {
        None
    };
    object::answer(object::DEVICE, iid, found, out)
}

/// What `D3D12ConfigureVirtualMemoryX` takes and fills in.
#[repr(C)]
pub struct VirtualMemory {
    flags: u32,
    /// GPU page table size in 4 MiB pages.
    page_table_pages: u32,
    /// Memory kept across title processes for the frame buffer.
    preserved_bytes: u32,
    /// Out: the range graphics addresses fall in.
    lowest: u64,
    highest: u64,
}
const _: () = assert!(size_of::<VirtualMemory>() == 0x20);

/// `d3d12_xs!D3D12ConfigureVirtualMemoryX`, called before any graphics
/// allocation. The inputs size console structures we do not have; the
/// range out is all of user space, since GPU addresses are CPU addresses.
pub extern "system" fn configure_virtual_memory(config: *mut VirtualMemory) -> HRESULT {
    // SAFETY: the title passes its configuration (null is tolerated).
    let Some(config) = (unsafe { config.as_mut() }) else {
        return E_INVALIDARG;
    };
    tracing::info!(
        flags = config.flags,
        page_table_pages = config.page_table_pages,
        preserved_bytes = config.preserved_bytes,
        "graphics virtual memory"
    );
    (config.lowest, config.highest) = user_space();
    S_OK
}

fn user_space() -> (u64, u64) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
        // SAFETY: plain data, filled in by the call.
        let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: a valid out pointer.
        unsafe { GetSystemInfo(&mut info) };
        (
            info.lpMinimumApplicationAddress as u64,
            info.lpMaximumApplicationAddress as u64,
        )
    }
    #[cfg(not(windows))]
    (0x1_0000, 0x7fff_fffe_ffff)
}

extern "system" fn node_count(_: This) -> u32 {
    1
}

/// Feature query 2: the highest of the requested feature levels we support.
#[repr(C)]
struct FeatureLevels {
    count: u32,
    requested: *const u32,
    highest: u32,
}

/// Feature query 0, what an RDNA 2 GPU reports. The console's layout has
/// one field more than PC's (index 11).
const OPTIONS: [u32; 16] = [
    1,  // double-precision shader operations
    1,  // output-merger logic operations
    2,  // minimum precision: 16-bit
    3,  // tiled resources tier
    3,  // resource binding tier
    1,  // stencil reference from pixel shaders
    1,  // typed UAV loads of more formats
    1,  // rasterizer-ordered views
    3,  // conservative rasterization tier
    40, // GPU address bits per resource
    0,  // 64 KiB standard swizzle
    0,  // console-only field
    0,  // cross-node sharing tier
    0,  // cross-adapter row-major textures
    1,  // viewport and render target index from any stage
    2,  // resource heap tier
];

extern "system" fn check_feature_support(
    _: This,
    feature: u32,
    data: *mut c_void,
    size: u32,
) -> HRESULT {
    const OPTIONS_QUERY: u32 = 0;
    const ARCHITECTURE: u32 = 1;
    const FEATURE_LEVELS: u32 = 2;
    const FORMAT_SUPPORT: u32 = 3;
    const MULTISAMPLE: u32 = 4;
    let expected = match feature {
        OPTIONS_QUERY => size_of_val(&OPTIONS),
        ARCHITECTURE => 16,
        FEATURE_LEVELS => size_of::<FeatureLevels>(),
        FORMAT_SUPPORT => 12,
        MULTISAMPLE => 16,
        _ => return more_features(feature, data, size),
    };
    if data.is_null() || size as usize != expected {
        return E_INVALIDARG;
    }
    match feature {
        OPTIONS_QUERY => {
            // SAFETY: checked size and non-null.
            unsafe { data.cast::<[u32; 16]>().write_unaligned(OPTIONS) };
            S_OK
        }
        ARCHITECTURE => {
            // SAFETY: checked size and non-null.
            let a = unsafe { &mut *data.cast::<[u32; 4]>() };
            if a[0] != 0 {
                return E_INVALIDARG; // one node only
            }
            // Not tile-based; unified, cache-coherent memory.
            a[1..].copy_from_slice(&[0, 1, 1]);
            S_OK
        }
        FORMAT_SUPPORT => {
            // SAFETY: checked size and non-null.
            let q = unsafe { &mut *data.cast::<[u32; 3]>() };
            let hr = format_support(q, host_format_support);
            log_format_query(q, hr);
            hr
        }
        MULTISAMPLE => {
            // SAFETY: checked size and non-null.
            let q = unsafe { &mut *data.cast::<[u32; 4]>() };
            // Format, sample count, flags in; one quality level out for the
            // counts the hardware has.
            q[3] = u32::from(matches!(q[1], 1 | 2 | 4 | 8));
            S_OK
        }
        _ => feature_levels(data),
    }
}

/// The queries past the first five, as the console answers them (the
/// console's layouts; values of the consoles' RDNA 2 GPUs, and what is
/// always so on Xbox). Each data block is 32-bit words: what the title
/// fills in is read, the rest written.
fn more_features(feature: u32, data: *mut c_void, size: u32) -> HRESULT {
    let words = |n: usize| -> Option<&mut [u32]> {
        // SAFETY: the title's `size` bytes at `data`, checked to be `n` words.
        (!data.is_null() && size as usize == n * 4).then(|| unsafe { std::slice::from_raw_parts_mut(data.cast::<u32>(), n) })
    };
    let answer = |n: usize, f: &dyn Fn(&mut [u32]) -> HRESULT| match words(n) {
        Some(w) => f(w),
        None => E_INVALIDARG,
    };
    let fixed = |values: &'static [u32]| {
        answer(values.len(), &|w| {
            w.copy_from_slice(values);
            S_OK
        })
    };
    match feature {
        // FORMAT_INFO: format in, plane count out (a byte; the word's other
        // three bytes are padding).
        5 => answer(2, &|w| match planes(w[0]) {
            Some(n) => {
                w[1] = n;
                S_OK
            }
            None => E_INVALIDARG,
        }),
        // GPU_VIRTUAL_ADDRESS_SUPPORT: bits per resource (as OPTIONS says)
        // and per process.
        6 => fixed(&[40, 44]),
        // SHADER_MODEL: the highest asked for, up to 6.7.
        7 => answer(1, &|w| {
            if w[0] < 0x51 {
                return E_INVALIDARG;
            }
            w[0] = w[0].min(0x67);
            S_OK
        }),
        // OPTIONS1: wave ops, 32 to 64 lanes, lanes in all (64 per compute
        // unit: 52 on Series X, 20 on Series S), expanded compute states,
        // 64-bit integers.
        8 => answer(6, &|w| {
            let units = match crate::console::current() {
                crate::console::Console::SeriesX => 52,
                crate::console::Console::SeriesS => 20,
            };
            w.copy_from_slice(&[1, 32, 64, units * 64, 1, 1]);
            S_OK
        }),
        // ROOT_SIGNATURE: the highest asked for, up to 1.1.
        12 => answer(1, &|w| {
            if w[0] == 0 {
                return E_INVALIDARG;
            }
            w[0] = w[0].min(2);
            S_OK
        }),
        // ARCHITECTURE1: one node; not tile-based, cache-coherent unified
        // memory, an isolated MMU.
        16 => answer(5, &|w| {
            if w[0] != 0 {
                return E_INVALIDARG;
            }
            w[1..].copy_from_slice(&[0, 1, 1, 1]);
            S_OK
        }),
        // OPTIONS2: depth bounds test, programmable sample positions tier 2.
        18 => fixed(&[1, 2]),
        // SHADER_CACHE: single pipelines and libraries.
        19 => fixed(&[0x1 | 0x2]),
        // COMMAND_QUEUE_PRIORITY: normal and high on every type, not global
        // realtime.
        20 => answer(3, &|w| {
            w[2] = u32::from(matches!(w[1], 0 | 100));
            S_OK
        }),
        // OPTIONS3: copy-queue timestamps, casting fully typed formats,
        // immediate buffer writes on direct, compute and copy lists, view
        // instancing tier 1, barycentrics.
        21 => fixed(&[1, 1, 0x1 | 0x4 | 0x8, 1, 1]),
        // EXISTING_HEAPS: not on the console.
        22 => fixed(&[0]),
        // OPTIONS4: 64 KiB-aligned MSAA textures, no shared resource tier,
        // native 16-bit shader operations.
        23 => fixed(&[1, 0, 1]),
        // OPTIONS5: SRV-only tiled resource tier 3, render passes tier 0,
        // ray tracing tier 1.1.
        27 => fixed(&[1, 0, 11]),
        // OPTIONS6, as the console has it: no additional shading
        // rates, per-primitive rates with viewport indexing, variable rate
        // shading tier 2, 8x8 shading rate tiles, no background processing.
        30 => fixed(&[0, 1, 2, 8, 0]),
        // OPTIONS7: mesh shaders tier 1, sampler feedback tier 1.0.
        32 => fixed(&[10, 100]),
        _ => {
            tracing::warn!(feature, size, "device feature query not implemented");
            E_NOTIMPL
        }
    }
}

/// `E_FAIL`: what D3D12 answers a format query for a format the device does
/// not support, with both support words zero.
const E_FAIL: HRESULT = 0x8000_4005_u32 as i32;

/// What the host device answers for a format: `None` without a host
/// device, `Some(None)` for a format it does not support.
type HostFormatSupport = fn(u32) -> Option<Option<(u32, u32)>>;

/// Formats the console has that PC's DXGI has not, or has as another
/// format (191 is PC's A4B4G4R4_UNORM): R10G10B10_7E3_A2_FLOAT,
/// R10G10B10_6E4_A2_FLOAT, R10G10B10_SNORM_A2_UNORM, R4G4_UNORM,
/// R24G8_UNORM. The host cannot be asked about them. (The 16-bit depth
/// with stencil ones are asked as their 24-bit stand-ins.)
const CONSOLE_ONLY_FORMATS: [u32; 5] = [116, 117, 189, 190, 191];

/// `D3D12_FEATURE_DATA_FORMAT_SUPPORT` (format in, `Support1`, `Support2`
/// out), from the host device. A format the host does not support fails
/// as D3D12 does. Where the host renders to a stand-in for the format
/// (`resource::target_format`), the stand-in's render target and unordered
/// access uses count too: those are what we give the title. Without a
/// host device, and for formats the host cannot be asked about, every use
/// is claimed, as before (shortcut: which uses the console's GPU has
/// for each format is not known).
fn format_support(q: &mut [u32; 3], host: HostFormatSupport) -> HRESULT {
    let format = q[0];
    let claim_all = |q: &mut [u32; 3]| {
        q[1] = 0x7fff_ffff;
        q[2] = 0xffff;
        S_OK
    };
    if CONSOLE_ONLY_FORMATS.contains(&format) {
        return claim_all(q);
    }
    let Some(found) = host(resource::pc_format(format)) else {
        return claim_all(q);
    };
    let Some((mut one, mut two)) = found else {
        q[1] = 0;
        q[2] = 0;
        return E_FAIL;
    };
    let stand_in = resource::target_format(format);
    if stand_in != format
        && let Some(Some((s1, s2))) = host(stand_in)
    {
        // RENDER_TARGET, BLENDABLE, MULTISAMPLE_RESOLVE and _RENDERTARGET,
        // TYPED_UNORDERED_ACCESS_VIEW; UAV typed load and store.
        one |= s1 & (0x4000 | 0x8000 | 0x4_0000 | 0x20_0000 | 0x200_0000);
        two |= s2 & (0x40 | 0x80);
    }
    q[1] = one;
    q[2] = two;
    S_OK
}

#[cfg(windows)]
fn host_format_support(format: u32) -> Option<Option<(u32, u32)>> {
    use windows::Win32::Graphics::Direct3D12::{
        D3D12_FEATURE_DATA_FORMAT_SUPPORT, D3D12_FEATURE_FORMAT_SUPPORT,
    };
    use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT;
    let host = crate::host::host()?;
    let mut support = D3D12_FEATURE_DATA_FORMAT_SUPPORT {
        Format: DXGI_FORMAT(format as i32),
        ..Default::default()
    };
    // SAFETY: a plain query into our own structure.
    let asked = unsafe {
        host.device.CheckFeatureSupport(
            D3D12_FEATURE_FORMAT_SUPPORT,
            (&raw mut support).cast(),
            size_of_val(&support) as u32,
        )
    };
    let words = (support.Support1.0 as u32, support.Support2.0 as u32);
    Some(asked.ok().map(|()| words))
}

#[cfg(not(windows))]
fn host_format_support(_: u32) -> Option<Option<(u32, u32)>> {
    None
}

/// Each format the title asks about, once (the first 64), with the answer.
fn log_format_query(q: &[u32; 3], hr: HRESULT) {
    static SEEN: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    if seen.len() < 64 && !seen.contains(&q[0]) {
        seen.push(q[0]);
        tracing::info!(
            format = q[0],
            support1 = format_args!("{:#x}", q[1]),
            support2 = format_args!("{:#x}", q[2]),
            hr = format_args!("{:#x}", hr),
            "format support asked"
        );
    }
}

/// `D3D12_FEATURE_DATA_FORMAT_INFO`'s plane count: two for depth with
/// stencil and the two-plane video formats, one for any other format.
pub(crate) fn planes(format: u32) -> Option<u32> {
    match format {
        0 => None,
        // R32G8X24_TYPELESS, D32_FLOAT_S8X24_UINT, R32_FLOAT_X8X24_TYPELESS,
        // X32_TYPELESS_G8X24_UINT, R24G8_TYPELESS, D24_UNORM_S8_UINT,
        // R24_UNORM_X8_TYPELESS, X24_TYPELESS_G8_UINT; NV12, P010, P016,
        // 420_OPAQUE, NV11, P208.
        19..=22 | 44..=47 | 103..=106 | 110 | 130 => Some(2),
        f if f < 0x1_0000 => Some(1),
        _ => None,
    }
}

fn feature_levels(data: *mut c_void) -> HRESULT {
    // SAFETY: the caller checked size and non-null.
    let query = unsafe { &mut *data.cast::<FeatureLevels>() };
    if query.requested.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the title passes `count` levels.
    let requested = unsafe { std::slice::from_raw_parts(query.requested, query.count as usize) };
    match requested
        .iter()
        .copied()
        .filter(|&l| l <= HIGHEST_FEATURE_LEVEL)
        .max()
    {
        Some(level) => {
            query.highest = level;
            S_OK
        }
        None => UNSUPPORTED,
    }
}

/// `VICTORY_DUMP_PSO=<dir>`: each of the first calls of the two unknown
/// pipeline methods as a file `<slot>-<call>.bin`, for reading their formats
/// away from the game: the description's 128 bytes, then for every
/// (address, size) pair in it, the address, the size and the bytes.
#[cfg(windows)]
fn dump_description(slot: usize, calls: u32, desc: *const u8) {
    use std::sync::OnceLock;
    const CALLS: u32 = 600;
    static DIR: OnceLock<Option<std::path::PathBuf>> = OnceLock::new();
    let Some(dir) = DIR.get_or_init(|| std::env::var_os("VICTORY_DUMP_PSO").map(Into::into)) else {
        return;
    };
    let mut head = [0u8; 128];
    if calls > CALLS || desc.is_null() || !crate::host::read_into(desc, &mut head) {
        return;
    }
    let mut file = head.to_vec();
    let words: Vec<u64> = head
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap_or_default()))
        .collect();
    for pair in words[1..].chunks_exact(2) {
        let (at, size) = (pair[0], pair[1]);
        if at == 0 || !(1..=1 << 20).contains(&size) {
            continue;
        }
        let mut bytes = vec![0u8; size as usize];
        if crate::host::read_into(at as *const u8, &mut bytes) {
            file.extend(at.to_le_bytes());
            file.extend(size.to_le_bytes());
            file.extend(bytes);
        }
    }
    let _ = std::fs::create_dir_all(dir);
    let _ = std::fs::write(dir.join(format!("{slot:#x}-{calls:05}.bin")), file);
}

/// Device methods 0x1c8 `DeserializeGraphicsPipelineStateX` and 0x218
/// `DeserializeComputePipelineStateX` (`SLOT`; the console's device method
/// table). The title calls both (title+0x2477578 and title+0x24800d5) to
/// load pipelines it cached from `Serialize*PipelineStateX`, asks for
/// `ID3D12PipelineState`, and on success draws with what `out` names; on
/// failure it goes without that pipeline, silently.
///
/// A description (`D3D12XBOX_DESERIALIZE_*_PIPELINE_STATE`) is a root
/// signature, the console driver's pipeline packet and metadata, then per
/// stage (graphics: PS, VS, GS, ES, HS, LS, FS; compute: CS) its native code
/// and metadata, each a pointer and a size. A compute description's parts
/// are the entries of an `FSPX` blob (`victory_shader::native`), and
/// `pipeline::deserialize_compute` loads it; this answers the graphics
/// ones, and compute ones with `VICTORY_DESERIALIZE_COMPUTE=0`. A graphics
/// description has a 388-byte packet of the driver's registers (blend,
/// rasterizer, depth and target state, in a form not decoded) and stage
/// metadata of another layout than compute's, and its parts are in the
/// title's packed data, not in an image to compare with. The calls fail,
/// with `out` null, and the first ones log the description's parts.
///
/// The metadata is the FSPX resource records behind a short header
/// (`victory_shader::loose_metadata`). The first calls log every part and
/// what parsing made of it. With `VICTORY_LOOSE_PIPELINES=1`, a 0x218 call
/// whose parts make an FSPX program (`victory_shader::loose_compute`) gets
/// a compute pipeline from that container.
/// shortcut: graphics pipelines are not made (the register block and input
/// layout are not decoded), nor compute ones by default: those calls fail
/// as they always did, with `out` null. Answering `S_OK` without making
/// the pipeline would hand the title whatever its stack held as an object.
pub(crate) extern "system" fn unknown_pipeline<const SLOT: usize>(
    this: This,
    desc: *const u8,
    iid: *const Iid,
    out: *mut This,
) -> HRESULT {
    use std::sync::atomic::{AtomicU32, Ordering};
    static CALLS: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
    static MAKE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let compute = SLOT == 0x218;
    let calls = CALLS[usize::from(compute)].fetch_add(1, Ordering::Relaxed) + 1;
    #[cfg(windows)]
    dump_description(SLOT, calls, desc);
    if !out.is_null() {
        // SAFETY: the title's out pointer (a local of its own).
        unsafe { *out = std::ptr::null() };
    }
    #[cfg(windows)]
    if let Some(dir) = std::env::var_os("VICTORY_DESERIALIZE_DUMP") {
        dump_description_dir(
            std::path::Path::new(&dir),
            desc,
            if compute { 1 } else { 7 },
        );
    }
    let make = SLOT == 0x218
        && *MAKE.get_or_init(|| std::env::var("VICTORY_LOOSE_PIPELINES").as_deref() == Ok("1"));
    // The opt-in trace (`pipeline::loose_trace`) takes the place of the
    // lines below.
    #[cfg(windows)]
    let traced = pipeline::loose_trace::rejected(SLOT, desc);
    #[cfg(not(windows))]
    let traced = false;
    let log = !traced && (calls <= 4 || calls.is_power_of_two());
    if !make && !log {
        return E_NOTIMPL;
    }
    // Title memory at `at`, read through the kernel: neither the
    // description nor its parts are known to be mapped.
    #[cfg(windows)]
    let read = |at: u64, size: u64| -> Option<Vec<u8>> {
        let mut bytes = vec![0u8; usize::try_from(size).ok().filter(|&n| n <= 1 << 20)?];
        (at != 0 && crate::host::read_into(at as *const u8, &mut bytes)).then_some(bytes)
    };
    #[cfg(not(windows))]
    let read = |_: u64, _: u64| None::<Vec<u8>>;
    let words: Vec<u64> = read(desc as u64, 128)
        .map(|b| b.as_chunks::<8>().0.iter().map(|c| u64::from_le_bytes(*c)).collect())
        .unwrap_or_default();
    let pairs = if SLOT == 0x218 { 4 } else { 6 };
    let parts: Vec<Option<Vec<u8>>> = (0..pairs)
        .map(|i| words.get(1 + 2 * i..3 + 2 * i).and_then(|w| read(w[0], w[1])))
        .collect();
    let part = |i: usize| parts.get(i).and_then(|p| p.as_deref());
    let built = (SLOT == 0x218).then(|| match (part(0), part(2), part(3)) {
        (Some(packet), Some(code), Some(meta)) => {
            victory_shader::loose_compute(packet, code, meta).map_err(|e| e.to_string())
        }
        _ => Err("a part is not readable".to_owned()),
    });
    if log {
        let hex = |p: Option<&[u8]>| {
            p.map(|b| {
                let shown: String = b.iter().take(0x400).map(|v| format!("{v:02x}")).collect();
                format!("{:#x} bytes: {shown}", b.len())
            })
        };
        let metadata: Vec<String> = (3..pairs)
            .step_by(2)
            .map(|i| {
                part(i).map_or("not readable".to_owned(), |m| {
                    match victory_shader::loose_metadata(m) {
                        Ok(m) => format!(
                            "v{} code dwords {:#x}, {} root parameters, {} resources",
                            m.version, m.code_dwords, m.layout.len(), m.used.len()
                        ),
                        Err(e) => e.to_string(),
                    }
                })
            })
            .collect();
        let stages = deserialize_parts(desc, if compute { 1 } else { 7 });
        tracing::warn!(
            method = if compute { "DeserializeComputePipelineStateX" } else { "DeserializeGraphicsPipelineStateX" },
            calls,
            description = format_args!("{words:x?}"),
            parts = format_args!("{:?}", parts.iter().map(|p| hex(p.as_deref())).collect::<Vec<_>>()),
            metadata = format_args!("{metadata:?}"),
            program = format_args!("{:?}", built.as_ref().map(|b| b.as_ref().map(Vec::len))),
            stages = format_args!("{stages}"),
            make,
            "a pipeline made from loose parts"
        );
    }
    match built {
        Some(Ok(container)) if make => {
            /// `pipeline::ComputeHead`'s layout.
            #[repr(C)]
            struct Head {
                root: This,
                code: *const u8,
                size: usize,
            }
            let head = Head {
                root: words.first().map_or(std::ptr::null(), |&w| w as This),
                code: container.as_ptr(),
                size: container.len(),
            };
            pipeline::create_compute(this, (&raw const head).cast(), iid, out)
        }
        _ => E_NOTIMPL,
    }
}

/// Saves a deserialize description's parts whole under `dir`
/// (`VICTORY_DESERIALIZE_DUMP`), so that the graphics layouts can be worked
/// out from many of them: one folder per distinct description, named by
/// the BLAKE3 of its parts, holding `packet`, `metadata` and each stage's
/// `<stage>.code` and `<stage>.meta`. Read through the kernel, as
/// [`deserialize_parts`] does; at most 4,096 descriptions.
#[cfg(windows)]
fn dump_description_dir(dir: &std::path::Path, desc: *const u8, stages: usize) {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SAVED: AtomicU32 = AtomicU32::new(0);
    if SAVED.load(Ordering::Relaxed) >= 4096 {
        return;
    }
    let read = |at: u64, len: u64| -> Option<Vec<u8>> {
        // A part is a few KiB; refuse what cannot be one.
        if at == 0 || len == 0 || len > 1 << 24 {
            return None;
        }
        let mut bytes = vec![0u8; len as usize];
        crate::host::read_into(at as *const u8, &mut bytes).then_some(bytes)
    };
    let Some(fields) = read(desc as u64, (5 + 4 * stages as u64) * 8) else {
        return;
    };
    let field =
        |i: usize| u64::from_le_bytes(fields[8 * i..8 * i + 8].try_into().expect("8 bytes"));
    let names: &[&str] = if stages == 1 {
        &["cs"]
    } else {
        &["ps", "vs", "gs", "es", "hs", "ls", "fs"]
    };
    let mut files = vec![
        ("packet".to_owned(), read(field(1), field(2))),
        ("metadata".to_owned(), read(field(3), field(4))),
    ];
    for (i, name) in names.iter().enumerate() {
        let at = 5 + 4 * i;
        files.push((format!("{name}.code"), read(field(at), field(at + 1))));
        files.push((format!("{name}.meta"), read(field(at + 2), field(at + 3))));
    }
    let mut hasher = blake3::Hasher::new();
    for (name, bytes) in &files {
        hasher.update(name.as_bytes());
        hasher.update(bytes.as_deref().unwrap_or_default());
    }
    let folder = dir.join(&hasher.finalize().to_hex()[..16]);
    if folder.exists() || std::fs::create_dir_all(&folder).is_err() {
        return;
    }
    SAVED.fetch_add(1, Ordering::Relaxed);
    for (name, bytes) in files {
        if let Some(bytes) = bytes {
            let _ = std::fs::write(folder.join(name), bytes);
        }
    }
}

/// The parts of a deserialize description with `stages` shaders, for the
/// log: each part's size and first words (read through the kernel: no
/// pointer of it is known to be mapped).
fn deserialize_parts(desc: *const u8, stages: usize) -> String {
    #[cfg(windows)]
    {
        let read = |at: usize, len: usize| -> Option<Vec<u8>> {
            let mut bytes = vec![0u8; len];
            (at != 0 && crate::host::read_into(at as *const u8, &mut bytes)).then_some(bytes)
        };
        let u64s = |b: &[u8]| -> Vec<u64> { b.as_chunks::<8>().0.iter().map(|c| u64::from_le_bytes(*c)).collect() };
        let u32s = |b: &[u8]| -> Vec<u32> { b.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect() };
        // Root signature, packet (pointer, size), metadata (pointer, size),
        // then four words a stage.
        let words = 5 + 4 * stages;
        let Some(fields) = read(desc as usize, words * 8).map(|b| u64s(&b)) else {
            return "(the description is not readable)".into();
        };
        let part = |name: &str, at: u64, size: u64| {
            let head = read(at as usize, (size as usize).min(32)).map(|b| u32s(&b));
            format!("{name} {size} B {head:x?}")
        };
        let mut out = vec![format!("root signature {:#x}", fields[0]), part("packet", fields[1], fields[2]), part("metadata", fields[3], fields[4])];
        let names: &[&str] = if stages == 1 { &["CS"] } else { &["PS", "VS", "GS", "ES", "HS", "LS", "FS"] };
        for (i, name) in names.iter().enumerate() {
            let s = &fields[5 + 4 * i..9 + 4 * i];
            if s[0] != 0 || s[1] != 0 {
                out.push(format!("{name}: {}, {}", part("code", s[0], s[1]), part("metadata", s[2], s[3])));
            }
        }
        out.join("; ")
    }
    #[cfg(not(windows))]
    {
        let _ = (desc, stages);
        String::new()
    }
}

/// The host device's state: the console's device is removed when the host's is
/// (VIctory 13185f5: the default answer, E_NOTIMPL, reads as a lost device).
extern "system" fn removed_reason(_: This) -> HRESULT {
    #[cfg(windows)]
    if let Some(host) = crate::host::host() {
        // SAFETY: a plain query.
        if let Err(e) = unsafe { host.device.GetDeviceRemovedReason() } {
            return e.code().0;
        }
    }
    S_OK
}

/// IUnknown 3, object methods 4, device methods 76 (0x18-0x290), then the
/// methods `ID3D12Device1` to `ID3D12Device8` add, in order: 3, 1, 3, 6, 9,
/// 1, 2, 9 (0x298-0x3a0, the console's own among them), then those of
/// `ID3D12Device9` to `ID3D12Device11`: 139 slots in all, as
/// the console's `ID3D12Device11` lays them out (the
/// test `device_slots_are_where_the_console_puts_them` names each one we fill).
/// Every slot exists so that a call to one we have not written logs it.
static FUNCTIONS: Table<160> = {
    let mut f = object::d3d12_object(object::missing_table::<{ object::DEVICE }, 160>());
    f[0] = query_interface as *const (); // 0x00
    f[7] = node_count as *const (); // 0x38
    f[8] = queue::create as *const (); // 0x40
    f[9] = list::create_allocator as *const (); // 0x48
    f[12] = list::create_list as *const (); // 0x60
    f[10] = pipeline::create_graphics as *const (); // 0x50
    f[11] = pipeline::create_compute as *const (); // 0x58
    f[13] = check_feature_support as *const (); // 0x68
    f[14] = descriptor::create_heap as *const (); // 0x70
    f[15] = descriptor::increment_size as *const (); // 0x78
    f[16] = root::create as *const (); // 0x80
    f[17] = descriptor::create_cbv as *const (); // 0x88
    f[18] = descriptor::create_srv as *const (); // 0x90
    f[19] = descriptor::create_uav as *const (); // 0x98
    f[20] = descriptor::create_rtv as *const (); // 0xa0
    f[21] = descriptor::create_dsv as *const (); // 0xa8
    f[22] = descriptor::create_sampler as *const (); // 0xb0
    f[23] = descriptor::copy as *const (); // 0xb8
    f[24] = descriptor::copy_simple as *const (); // 0xc0
    f[25] = resource::allocation_info as *const (); // 0xc8
    f[26] = resource::custom_heap_properties as *const (); // 0xd0
    f[27] = resource::create_committed as *const (); // 0xd8
    f[28] = resource::create_heap as *const (); // 0xe0
    f[29] = resource::create_placed as *const (); // 0xe8
    f[36] = fence::create as *const (); // 0x120
    f[37] = removed_reason as *const (); // 0x128
    f[38] = resource::copyable_footprints as *const (); // 0x130
    f[39] = query::create as *const (); // 0x138
    f[41] = signature::create as *const (); // 0x148
    f[48] = queue::create_x as *const (); // 0x180
    f[57] = unknown_pipeline::<0x1c8> as *const (); // 0x1c8 DeserializeGraphicsPipelineStateX
    f[61] = descriptor::create_sampler_x as *const (); // 0x1e8
    f[62] = pipeline::create_compute_x as *const (); // 0x1f0
    f[67] = pipeline::deserialize_compute as *const (); // 0x218 DeserializeComputePipelineStateX
    f[69] = object::ignore as *const (); // 0x228 debug error filter
    f[70] = descriptor::create_placed_srv as *const (); // 0x230
    f[71] = descriptor::create_placed_uav as *const (); // 0x238
    f[73] = list::create_list_x as *const (); // 0x248
    f[74] = resource::register_page_pool as *const (); // 0x250
    f[75] = resource::unregister_page_pool as *const (); // 0x258
    // CreateCommittedResourceX: its description is PC's plus DCC options,
    // which we have no use for (the AMD upscaler's, on Series S).
    f[76] = resource::create_committed as *const (); // 0x260
    f[78] = frame::set_interval as *const (); // 0x270
    f[79] = frame::schedule as *const (); // 0x278
    f[80] = frame::wait as *const (); // 0x280
    f[81] = frame::statistics as *const (); // 0x288
    f[86] = pipeline::create_stream as *const (); // 0x2b0
    f[108] = resource::allocation_info2 as *const (); // 0x360
    f[127] = resource::create_committed3 as *const (); // 0x3f8
    f[133] = resource::create_at_address as *const (); // 0x428
    Table(f)
};
const _: () = assert!(object::slots(&FUNCTIONS) >= object::console_slots::DEVICE);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::slot;

    /// Every slot the device fills sits where the console's `ID3D12Device11`
    /// puts the method it answers, named here by that
    /// method's name. The two deserialize slots are generic functions,
    /// whose address need not be unique, so they are called instead: both
    /// fail and leave no pipeline.
    #[test]
    fn device_slots_are_where_the_console_puts_them() {
        let at = |offset: usize| FUNCTIONS.0[offset / 8];
        #[rustfmt::skip]
        let slots = [
            (0x0, query_interface as *const (), "QueryInterface"),
            (0x8, object::add_ref as *const (), "AddRef"),
            (0x38, node_count as *const (), "GetNodeCount"),
            (0x40, queue::create as *const (), "CreateCommandQueue"),
            (0x48, list::create_allocator as *const (), "CreateCommandAllocator"),
            (0x50, pipeline::create_graphics as *const (), "CreateGraphicsPipelineState"),
            (0x58, pipeline::create_compute as *const (), "CreateComputePipelineState"),
            (0x60, list::create_list as *const (), "CreateCommandList"),
            (0x68, check_feature_support as *const (), "CheckFeatureSupport"),
            (0x70, descriptor::create_heap as *const (), "CreateDescriptorHeap"),
            (0x78, descriptor::increment_size as *const (), "GetDescriptorHandleIncrementSize"),
            (0x80, root::create as *const (), "CreateRootSignature"),
            (0x88, descriptor::create_cbv as *const (), "CreateConstantBufferView"),
            (0x90, descriptor::create_srv as *const (), "CreateShaderResourceView"),
            (0x98, descriptor::create_uav as *const (), "CreateUnorderedAccessView"),
            (0xa0, descriptor::create_rtv as *const (), "CreateRenderTargetView"),
            (0xa8, descriptor::create_dsv as *const (), "CreateDepthStencilView"),
            (0xb0, descriptor::create_sampler as *const (), "CreateSampler"),
            (0xb8, descriptor::copy as *const (), "CopyDescriptors"),
            (0xc0, descriptor::copy_simple as *const (), "CopyDescriptorsSimple"),
            (0xc8, resource::allocation_info as *const (), "GetResourceAllocationInfo"),
            (0xd0, resource::custom_heap_properties as *const (), "GetCustomHeapProperties"),
            (0xd8, resource::create_committed as *const (), "CreateCommittedResource"),
            (0xe0, resource::create_heap as *const (), "CreateHeap"),
            (0xe8, resource::create_placed as *const (), "CreatePlacedResource"),
            (0x120, fence::create as *const (), "CreateFence"),
            (0x128, removed_reason as *const (), "GetDeviceRemovedReason"),
            (0x130, resource::copyable_footprints as *const (), "GetCopyableFootprints"),
            (0x138, query::create as *const (), "CreateQueryHeap"),
            (0x148, signature::create as *const (), "CreateCommandSignature"),
            (0x180, queue::create_x as *const (), "CreateCommandQueueX"),
            (0x1e8, descriptor::create_sampler_x as *const (), "CreateSamplerX"),
            (0x1f0, pipeline::create_compute_x as *const (), "CreateComputePipelineStateX"),
            (0x228, object::ignore as *const (), "SetDebugErrorFilterX"),
            (0x230, descriptor::create_placed_srv as *const (), "CreatePlacedRawShaderResourceViewX"),
            (0x238, descriptor::create_placed_uav as *const (), "CreatePlacedRawUnorderedAccessViewX"),
            (0x248, list::create_list_x as *const (), "CreateCommandListX"),
            (0x250, resource::register_page_pool as *const (), "RegisterPagePoolX"),
            (0x258, resource::unregister_page_pool as *const (), "UnregisterPagePoolX"),
            (0x260, resource::create_committed as *const (), "CreateCommittedResourceX"),
            (0x270, frame::set_interval as *const (), "SetFrameIntervalX"),
            (0x278, frame::schedule as *const (), "ScheduleFrameEventX"),
            (0x280, frame::wait as *const (), "WaitFrameEventX"),
            (0x288, frame::statistics as *const (), "GetFrameStatisticsX"),
            (0x2b0, pipeline::create_stream as *const (), "CreatePipelineState"),
            (0x360, resource::allocation_info2 as *const (), "GetResourceAllocationInfo2"),
            (0x3f8, resource::create_committed3 as *const (), "CreateCommittedResource3"),
            (0x428, resource::create_at_address as *const (), "CreatePlacedResourceX1"),
        ];
        for (offset, method, name) in slots {
            assert_eq!(at(offset), method, "{name} at {offset:#x}");
        }
        type Deserialize = extern "system" fn(This, *const u8, *const Iid, *mut This) -> HRESULT;
        for (offset, name, refused) in [
            (0x1c8, "DeserializeGraphicsPipelineStateX", E_NOTIMPL),
            // Refused as unloaded while `VICTORY_DESERIALIZE_COMPUTE` is off (the default).
            (0x218, "DeserializeComputePipelineStateX", E_NOTIMPL),
        ] {
            // SAFETY: both slots take (device, description, iid, out).
            let f: Deserialize = unsafe { std::mem::transmute(at(offset)) };
            let mut out = std::ptr::dangling::<Object>();
            assert_eq!(
                f(std::ptr::null(), std::ptr::null(), &IID, &mut out),
                refused,
                "{name}"
            );
            assert!(out.is_null(), "{name} leaves no pipeline");
        }
    }

    fn create_as(iid: &Iid) -> (HRESULT, This) {
        let version = CHECKED_VERSION;
        let mut device = std::ptr::null();
        let hr = create(std::ptr::null(), &version, iid, &mut device);
        (hr, device)
    }

    #[test]
    fn creation_hands_out_the_device() {
        let (hr, device) = create_as(&IID);
        assert_eq!(hr, S_OK);
        assert_eq!(device, super::device());
        // The title tests byte 0x18 before inlining a device call.
        // SAFETY: the device is 0x58 bytes.
        assert_ne!(unsafe { device.cast::<u8>().add(0x18).read() }, 0);
        assert_eq!(create_as(&[0; 16]).0, E_NOINTERFACE);
        assert_eq!(
            slot::<extern "system" fn(This) -> u32>(device, 0x38)(device),
            1
        );
        let missing = slot::<extern "system" fn() -> HRESULT>(device, 0xf0);
        assert_eq!(missing(), E_NOTIMPL);
    }

    #[test]
    fn newer_device_levels_are_the_same_device() {
        // ID3D12Device11, as the title asks for it.
        let (hr, device) = create_as(&LEVEL_IIDS[DEVICE11]);
        assert_eq!((hr, device), (S_OK, super::device()));
        let mut same = std::ptr::null();
        assert_eq!(query_interface(device, &LEVEL_IIDS[4], &mut same), S_OK);
        assert_eq!(same, device);
        // ID3D12Device9 and 10, which Device11 derives from.
        for level in [8, 9] {
            let mut same = std::ptr::null();
            assert_eq!(query_interface(device, &LEVEL_IIDS[level], &mut same), S_OK);
            assert_eq!(same, device);
        }
        // A Device8 method we have not written fails without crashing.
        let missing = slot::<extern "system" fn() -> HRESULT>(device, 0x3a0);
        assert_eq!(missing(), E_NOTIMPL);
    }

    /// A title whose runtime stub is the title's build or newer (such as
    /// 26100.9661) gets the newer layouts whatever interface it creates the
    /// device as; an older or unknown stub only as `ID3D12Device11`.
    #[test]
    fn the_layouts_follow_the_runtime_build() {
        let stub_build = (26100 << 32) | 9661;
        assert!(layout_is_newer(&IID, stub_build));
        assert!(layout_is_newer(&LEVEL_IIDS[3], NEWER_LAYOUT_BUILD));
        assert!(!layout_is_newer(&IID, NEWER_LAYOUT_BUILD - 1));
        assert!(!layout_is_newer(&IID, 0));
        assert!(layout_is_newer(&LEVEL_IIDS[DEVICE11], 0));
        assert!(!layout_is_newer(&LEVEL_IIDS[DEVICE11 - 1], 0));
    }

    /// `D3D12CreateDevice` hands out the one device for levels up to 12_2.
    #[test]
    fn creation_by_feature_level() {
        let mut device = std::ptr::null();
        assert_eq!(create_with_level(std::ptr::null(), 0xc000, &IID, &mut device), S_OK);
        assert_eq!(device, super::device());
        let mut none = std::ptr::null();
        assert_eq!(create_with_level(std::ptr::null(), 0xc300, &IID, &mut none), UNSUPPORTED);
        assert!(none.is_null());
    }

    /// A device child, and the DXGI device, hand out the device as any
    /// interface the device itself answers to.
    #[test]
    fn the_device_is_found_at_every_level_through_others() {
        type Get = extern "system" fn(This, *const Iid, *mut This) -> HRESULT;
        let fence_iid = &crate::fence::FENCE_IIDS[0];
        let mut fence = std::ptr::null();
        assert_eq!(
            crate::fence::create(std::ptr::null(), 0, 0, fence_iid, &mut fence),
            S_OK
        );
        let get_device = slot::<Get>(fence, 0x38);
        let dxgi = dxgi::device();
        let query = slot::<Get>(dxgi, 0);
        for iid in std::iter::once(&IID).chain(&LEVEL_IIDS) {
            let mut found = std::ptr::null();
            assert_eq!(get_device(fence, iid, &mut found), S_OK, "{iid:02x?}");
            assert_eq!(found, device());
            let mut found = std::ptr::null();
            assert_eq!(query(dxgi, iid, &mut found), S_OK, "{iid:02x?}");
            assert_eq!(found, device());
        }
        // What the device is not, it is not through them either.
        let mut found = device();
        assert_eq!(get_device(fence, fence_iid, &mut found), E_NOINTERFACE);
        assert!(found.is_null());
        slot::<extern "system" fn(This) -> u32>(fence, 0x10)(fence);
    }

    /// The host's: a fence's `GetDevice` for `ID3D12Device5`.
    #[cfg(windows)]
    #[test]
    fn the_hosts_children_hand_out_newer_device_levels() {
        use windows::Win32::Graphics::Direct3D12::{
            D3D12_FENCE_FLAG_NONE, ID3D12Device5, ID3D12Fence,
        };
        let Some(host) = crate::host::host() else {
            return; // no host GPU here
        };
        // SAFETY: plain calls on the host device and its fence.
        unsafe {
            let fence: ID3D12Fence = host.device.CreateFence(0, D3D12_FENCE_FLAG_NONE).unwrap();
            let mut device: Option<ID3D12Device5> = None;
            assert!(fence.GetDevice(&mut device).is_ok());
            assert!(device.is_some());
        }
    }

    #[test]
    fn virtual_memory_configuration_reports_user_space() {
        let mut config = VirtualMemory {
            flags: 0,
            page_table_pages: 7,
            preserved_bytes: 0,
            lowest: 0,
            highest: 0,
        };
        assert_eq!(configure_virtual_memory(&mut config), S_OK);
        assert!(0 < config.lowest && config.lowest < config.highest);
        let heap = Box::new(0u8);
        assert!((config.lowest..=config.highest).contains(&(&raw const *heap as u64)));
        assert_eq!(configure_virtual_memory(std::ptr::null_mut()), E_INVALIDARG);
    }

    /// A cached pipeline is refused with `out` cleared, and its description
    /// is read as the console lays it out.
    #[cfg(windows)]
    #[test]
    fn deserialized_pipelines_are_refused_and_their_parts_named() {
        let packet = [0x11u32, 0x22];
        let meta = [0x403u32];
        let code = [0xbf81_0000u32; 3];
        let words: [u64; 9] = [
            0x1234,
            packet.as_ptr() as u64,
            8,
            meta.as_ptr() as u64,
            4,
            code.as_ptr() as u64,
            12,
            0,
            0,
        ];
        let parts = deserialize_parts(words.as_ptr().cast(), 1);
        assert!(parts.starts_with("root signature 0x1234; packet 8 B Some([11, 22]); metadata 4 B Some([403])"), "{parts}");
        assert!(parts.contains("CS: code 12 B"), "{parts}");
        let mut out: This = 1usize as This;
        let deserialize = unknown_pipeline::<0x218>;
        assert_eq!(deserialize(std::ptr::null(), words.as_ptr().cast(), std::ptr::null(), &mut out), E_NOTIMPL);
        assert!(out.is_null());
        assert_eq!(deserialize_parts(std::ptr::null(), 7), "(the description is not readable)");
    }

    /// A dumped description keeps every part whole, once.
    #[cfg(windows)]
    #[test]
    fn deserialize_descriptions_are_dumped_whole() {
        let (packet, meta, code, code_meta) = ([1u8; 388], [2u8; 188], [3u8; 512], [4u8; 208]);
        let mut words = vec![
            0x1234,
            packet.as_ptr() as u64,
            388,
            meta.as_ptr() as u64,
            188,
            code.as_ptr() as u64,
            512,
            code_meta.as_ptr() as u64,
            208,
        ];
        words.resize(5 + 4 * 7, 0);
        let dir = std::env::temp_dir().join(format!("victory-dump-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dump_description_dir(&dir, words.as_ptr().cast(), 7);
        dump_description_dir(&dir, words.as_ptr().cast(), 7);
        let folders: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(folders.len(), 1);
        let read = |name: &str| std::fs::read(folders[0].join(name)).unwrap();
        assert_eq!(read("packet"), packet);
        assert_eq!(read("metadata"), meta);
        assert_eq!(read("ps.code"), code);
        assert_eq!(read("ps.meta"), code_meta);
        assert!(!folders[0].join("vs.code").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The queries engines ask past the first five, answered as the console
    /// does, at the sizes of the console's structures.
    #[test]
    fn more_feature_queries_are_answered_as_the_console() {
        type Check = extern "system" fn(This, u32, *mut c_void, u32) -> HRESULT;
        let device = device();
        let check = slot::<Check>(device, 0x68);
        let ask = |feature: u32, mut words: Vec<u32>| {
            let hr = check(device, feature, words.as_mut_ptr().cast(), (words.len() * 4) as u32);
            (hr, words)
        };
        // Shader model and root signature: the highest asked, capped.
        assert_eq!(ask(7, vec![0x68]), (S_OK, vec![0x67]));
        assert_eq!(ask(7, vec![0x65]), (S_OK, vec![0x65]));
        assert_eq!(ask(12, vec![3]), (S_OK, vec![2]));
        // Two planes for depth with stencil and NV12, one for colour.
        assert_eq!(ask(5, vec![45, 0]).1[1], 2);
        assert_eq!(ask(5, vec![103, 0]).1[1], 2);
        assert_eq!(ask(5, vec![28, 0]).1[1], 1);
        assert_eq!(ask(5, vec![0, 0]).0, E_INVALIDARG);
        // Wave sizes 32 to 64; unified memory on node 0 only.
        let (hr, options1) = ask(8, vec![0; 6]);
        assert_eq!((hr, &options1[..3]), (S_OK, &[1, 32, 64][..]));
        assert_eq!(ask(16, vec![0, 9, 9, 9, 9]), (S_OK, vec![0, 0, 1, 1, 1]));
        assert_eq!(ask(16, vec![1, 0, 0, 0, 0]).0, E_INVALIDARG);
        // Normal and high queue priorities.
        assert_eq!(ask(20, vec![0, 100, 0]).1[2], 1);
        assert_eq!(ask(20, vec![0, 10_000, 1]).1[2], 0);
        // Ray tracing 1.1, mesh shaders and sampler feedback, VRS tier 2.
        assert_eq!(ask(27, vec![0; 3]).1[2], 11);
        assert_eq!(ask(32, vec![0; 2]), (S_OK, vec![10, 100]));
        assert_eq!(ask(30, vec![0; 5]).1[2], 2);
        // The wrong size is refused; an unknown query is not implemented.
        assert_eq!(ask(8, vec![0; 5]).0, E_INVALIDARG);
        assert_eq!(ask(43, vec![0; 4]).0, E_NOTIMPL);
    }

    /// Format support is the host device's: a format it lacks fails with
    /// nothing supported; without a host every use is claimed, as before.
    #[test]
    fn format_support_is_the_hosts() {
        let ask = |format: u32, host: HostFormatSupport| {
            let mut q = [format, 9, 9];
            let hr = format_support(&mut q, host);
            (hr, q[1], q[2])
        };
        let none: HostFormatSupport = |_| None;
        assert_eq!(ask(28, none), (S_OK, 0x7fff_ffff, 0xffff));
        let only_rgba8: HostFormatSupport = |f| Some((f == 28).then_some((0x4321, 0xc0)));
        assert_eq!(ask(28, only_rgba8), (S_OK, 0x4321, 0xc0));
        assert_eq!(ask(0x7777, only_rgba8), (E_FAIL, 0, 0));
        // 16-bit depth with stencil is asked as the 24-bit one.
        let d24s8: HostFormatSupport = |f| Some((f == 45).then_some((0x1_0000, 0)));
        assert_eq!(ask(118, d24s8), (S_OK, 0x1_0000, 0));
        // Formats PC does not have are not asked.
        let fail: HostFormatSupport = |_| Some(None);
        assert_eq!(ask(191, fail), (S_OK, 0x7fff_ffff, 0xffff));

        // The device's own answer, through its slot.
        type Check = extern "system" fn(This, u32, *mut c_void, u32) -> HRESULT;
        let device = device();
        let check = slot::<Check>(device, 0x68);
        let mut q = [28u32, 0, 0];
        let hr = check(device, 3, q.as_mut_ptr().cast(), 12);
        if host_format_support(28).is_none() {
            // No host GPU here.
            assert_eq!((hr, q[1], q[2]), (S_OK, 0x7fff_ffff, 0xffff));
            return;
        }
        // RGBA8: a 2D texture, a render target; an undefined format fails.
        assert_eq!(hr, S_OK);
        assert_eq!(q[1] & (0x20 | 0x4000), 0x20 | 0x4000, "{:#x}", q[1]);
        let mut q = [0x7777u32, 1, 1];
        assert_eq!(check(device, 3, q.as_mut_ptr().cast(), 12), E_FAIL);
        assert_eq!(q[1..], [0, 0]);
    }

    #[test]
    fn feature_levels_pick_the_highest_supported() {
        type Check = extern "system" fn(This, u32, *mut c_void, u32) -> HRESULT;
        let device = device();
        let check = slot::<Check>(device, 0x68);
        let query = |levels: &[u32], size| {
            let mut query = FeatureLevels {
                count: levels.len() as u32,
                requested: levels.as_ptr(),
                highest: 0,
            };
            let hr = check(device, 2, (&raw mut query).cast(), size);
            (hr, query.highest)
        };
        let levels = [0xb000, 0xb100, 0xc000, 0xc100, 0xd000];
        assert_eq!(query(&levels, 0x18), (S_OK, 0xc100));
        assert_eq!(query(&levels, 0x10).0, E_INVALIDARG);
        assert_eq!(query(&levels[4..], 0x18).0, UNSUPPORTED);
    }
}
