//! AMD FSR 3 frame generation (the FidelityFX API's frame generation and its
//! frame interpolation swap chain), for cards DLSS Frame Generation does not
//! run on. Off by default; loaded at run time from a folder of the user's.
//!
//! - `VICTORY_FSR_FRAMEGEN=1`: our swap chain is FidelityFX's frame
//!   interpolation swap chain, and every present is told the depth and motion
//!   vectors of the last upscaling submitted before it (the same inputs DLSS
//!   Frame Generation is given), so that one frame is generated between each
//!   two the title renders. With `VICTORY_FRAMEGEN=1` as well, DLSS Frame
//!   Generation is used where it runs, this where it does not; never both.
//! - `VICTORY_FIDELITYFX_DIR`: the folder of `amd_fidelityfx_loader_dx12.dll`
//!   and `amd_fidelityfx_framegeneration_dx12.dll` (AMD's signed DLLs of the
//!   FidelityFX SDK's `bin`; default: a `fidelityfx` folder beside our exe).
//!
//! Anything missing (the folder, a signature, the swap chain) leaves our plain
//! present as it was, with a warning in the log. Like DLSS Frame Generation,
//! it needs the line of submissions (`VICTORY_THIN=1` or
//! `VICTORY_ASYNC_SUBMIT=1`), and the title's upscaling has to run (its own
//! FidelityFX at the Series S sizes, or DLSS).

use std::ffi::{CStr, c_void};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::*};
use std::sync::{Mutex, OnceLock};

use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Direct3D12::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;
use windows::core::Interface;

use super::{Library, plan};

pub(crate) mod camera;

const GET_VERSIONS: u64 = 4;
const OVERRIDE_VERSION: u64 = 5;
const GET_PROVIDER_VERSION: u64 = 6;

const LOADER: &str = "amd_fidelityfx_loader_dx12.dll";
const FRAMEGEN: &str = "amd_fidelityfx_framegeneration_dx12.dll";

// Structure types (ffx_api.h, ffx_framegeneration.h, ffx_api_dx12.h,
// ffx_api_framegeneration_dx12.h of FidelityFX SDK 2.x).
const CREATE_BACKEND_DX12: u64 = 0x0000_0002;
const CREATE_FRAMEGENERATION: u64 = 0x0002_0001;
const CONFIGURE_FRAMEGENERATION: u64 = 0x0002_0002;
const DISPATCH_PREPARE_V2: u64 = 0x0002_000c;
const CREATE_FRAMEGENERATION_VERSION: u64 = 0x0002_000e;
/// `ffxCreateContextDescFrameGenerationHudless` (a header and one format, laid
/// out as [`Version`]).
const CREATE_FRAMEGENERATION_HUDLESS: u64 = 0x0002_0009;
const CREATE_SWAPCHAIN_FOR_HWND_DX12: u64 = 0x0003_0006;
const CREATE_SWAPCHAIN_VERSION_DX12: u64 = 0x0003_000b;
const DISPATCH_WAIT_FOR_PRESENTS_DX12: u64 = 0x0003_0007;
/// The versions our structures are those of.
const FRAMEGENERATION_VERSION: u32 = (4 << 22) | 2;
const SWAPCHAIN_VERSION: u32 = 4 << 22;

// Frame generation context creation flags.
const FG_DISPLAY_RESOLUTION_MV: u32 = 1 << 1;
const FG_MV_JITTER_CANCELLATION: u32 = 1 << 2;
const FG_DEPTH_INVERTED: u32 = 1 << 3;
const FG_DEPTH_INFINITE: u32 = 1 << 4;
const FG_HIGH_DYNAMIC_RANGE: u32 = 1 << 5;
/// Dispatch flag: draws the tear and pacing lines (`VICTORY_FSR_FRAMEGEN_DEBUG=1`).
const FG_DRAW_DEBUG_TEAR_LINES: u32 = 1 << 0;
const FG_DRAW_DEBUG_PACING_LINES: u32 = 1 << 4;

// Resource states and types.
const STATE_COMMON: u32 = 1 << 0;
const STATE_UNORDERED_ACCESS: u32 = 1 << 1;
const STATE_COMPUTE_READ: u32 = 1 << 2;
const STATE_PIXEL_READ: u32 = 1 << 3;
const STATE_COPY_SRC: u32 = 1 << 4;
const STATE_COPY_DEST: u32 = 1 << 5;
const STATE_RENDER_TARGET: u32 = 1 << 8;
const STATE_DEPTH_ATTACHMENT: u32 = 1 << 9;
const TYPE_TEXTURE2D: u32 = 2;
const USAGE_UAV: u32 = 1 << 1;
const USAGE_DEPTHTARGET: u32 = 1 << 2;
const USAGE_STENCILTARGET: u32 = 1 << 5;

const OK: u32 = 0;

#[repr(C)]
struct Header {
    kind: u64,
    next: *mut Header,
}

impl Header {
    fn new(kind: u64) -> Self {
        Header { kind, next: std::ptr::null_mut() }
    }
}

// SDK 2.4 ffx_api.h. Provider IDs are scoped to their effect.
#[repr(C)]
struct Versions {
    header: Header,
    effect: u64,
    device: *mut c_void,
    count: *mut u64,
    ids: *mut u64,
    names: *mut *const std::ffi::c_char,
}

#[repr(C)]
struct ProviderOverride {
    header: Header,
    id: u64,
}

#[repr(C)]
struct ProviderVersion {
    header: Header,
    id: u64,
    name: *const std::ffi::c_char,
}

const _: () = {
    assert!(size_of::<Versions>() == 56);
    assert!(size_of::<ProviderOverride>() == 24);
    assert!(size_of::<ProviderVersion>() == 32);
};

#[derive(Clone, Copy)]
struct MlProviders {
    generator: u64,
    swap_chain: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Dims {
    width: u32,
    height: u32,
}

impl From<[u32; 2]> for Dims {
    fn from([width, height]: [u32; 2]) -> Self {
        Dims { width, height }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Floats {
    x: f32,
    y: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    width: i32,
    height: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ResourceDescription {
    kind: u32,
    format: u32,
    width: u32,
    height: u32,
    depth: u32,
    mip_count: u32,
    flags: u32,
    usage: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Resource {
    resource: *mut c_void,
    description: ResourceDescription,
    state: u32,
}

impl Resource {
    const NONE: Resource =
        Resource { resource: std::ptr::null_mut(), description: ResourceDescription { kind: 0, format: 0, width: 0, height: 0, depth: 0, mip_count: 0, flags: 0, usage: 0 }, state: STATE_COMMON };

    /// `ffxApiGetResourceDX12` of a 2D texture in D3D12 state `state`.
    fn texture(texture: &ID3D12Resource, state: u32) -> Resource {
        // SAFETY: a live resource.
        let desc = unsafe { texture.GetDesc() };
        let usage = match desc.Format {
            DXGI_FORMAT_D16_UNORM | DXGI_FORMAT_D32_FLOAT => USAGE_DEPTHTARGET,
            DXGI_FORMAT_D24_UNORM_S8_UINT | DXGI_FORMAT_D32_FLOAT_S8X24_UINT => USAGE_DEPTHTARGET | USAGE_STENCILTARGET,
            _ => 0,
        } | if desc.Flags.contains(D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS) { USAGE_UAV } else { 0 };
        Resource {
            resource: texture.as_raw(),
            description: ResourceDescription {
                kind: TYPE_TEXTURE2D,
                format: surface_format(desc.Format),
                width: desc.Width as u32,
                height: desc.Height,
                depth: u32::from(desc.DepthOrArraySize),
                mip_count: u32::from(desc.MipLevels),
                flags: 0,
                usage,
            },
            state: ffx_state(state),
        }
    }
}

#[repr(C)]
struct CreateSwapChainForHwnd {
    header: Header,
    swap_chain: *mut *mut c_void,
    hwnd: HWND,
    desc: *const DXGI_SWAP_CHAIN_DESC1,
    fullscreen: *const c_void,
    factory: *mut c_void,
    queue: *mut c_void,
}

#[repr(C)]
struct Version {
    header: Header,
    version: u32,
}

#[repr(C)]
struct CreateFrameGeneration {
    header: Header,
    flags: u32,
    display_size: Dims,
    max_render_size: Dims,
    back_buffer_format: u32,
}

#[repr(C)]
struct CreateBackend {
    header: Header,
    device: *mut c_void,
}

type FrameGenerationCallback = unsafe extern "C" fn(params: *mut Header, user: *mut c_void) -> u32;

#[repr(C)]
struct ConfigureFrameGeneration {
    header: Header,
    swap_chain: *mut c_void,
    present_callback: *const c_void,
    present_callback_user: *mut c_void,
    frame_generation_callback: Option<FrameGenerationCallback>,
    frame_generation_callback_user: *mut c_void,
    frame_generation_enabled: bool,
    allow_async_workloads: bool,
    hudless_color: Resource,
    flags: u32,
    only_present_generated: bool,
    generation_rect: Rect,
    frame_id: u64,
}

#[repr(C)]
struct PrepareV2 {
    header: Header,
    frame_id: u64,
    flags: u32,
    command_list: *mut c_void,
    render_size: Dims,
    jitter_offset: Floats,
    motion_vector_scale: Floats,
    frame_time_delta: f32,
    reset: bool,
    camera_near: f32,
    camera_far: f32,
    camera_fov_angle_vertical: f32,
    view_space_to_meters_factor: f32,
    depth: Resource,
    motion_vectors: Resource,
    camera_position: [f32; 3],
    camera_up: [f32; 3],
    camera_right: [f32; 3],
    camera_forward: [f32; 3],
}

type Context = *mut c_void;
type Create = unsafe extern "C" fn(context: *mut Context, desc: *mut Header, memory: *const c_void) -> u32;
type Destroy = unsafe extern "C" fn(context: *mut Context, memory: *const c_void) -> u32;
type Configure = unsafe extern "C" fn(context: *mut Context, desc: *const Header) -> u32;
type Dispatch = unsafe extern "C" fn(context: *mut Context, desc: *const Header) -> u32;
type Query = unsafe extern "C" fn(context: *mut Context, desc: *mut Header) -> u32;

/// The loader's exports.
struct Ffx {
    _framegen: Library,
    _loader: Library,
    create: Create,
    destroy: Destroy,
    configure: Configure,
    dispatch: Dispatch,
    query: Option<Query>,
}

static FFX: OnceLock<Ffx> = OnceLock::new();
/// Our swap chain is FidelityFX's frame interpolation swap chain.
static SWAP_CHAIN: AtomicBool = AtomicBool::new(false);
static ML_ACTIVE: AtomicBool = AtomicBool::new(false);
static GENERATED_DISPATCHES: AtomicU64 = AtomicU64::new(0);
/// Frame generation ran on the last present.
static ON: AtomicBool = AtomicBool::new(false);
/// The class of the previous title present. On Game -> Movie the context is
/// retired once, so a generated frame from the last game frame cannot be
/// shown over the still letterbox edges of the first movie frame.
static LAST_VIDEO: AtomicBool = AtomicBool::new(false);
// Since the last frame-rate line: presents with frame generation on, off,
// and prepare dispatches that failed.
static PRESENTS_ON: AtomicU64 = AtomicU64::new(0);
static PRESENTS_OFF: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);
/// Presents with frame generation on given the colour without the interface.
static HUDLESS_GIVEN: AtomicU64 = AtomicU64::new(0);

/// What is kept from present to present: the contexts (boxed, for their
/// addresses are handed out: the frame generation one to the swap chain's
/// callback), the sizes the frame generation context was made for, and the
/// frame ids.
struct Live {
    swap_chain_context: Box<Context>,
    /// The swap chain (not a reference of ours: the presenter holds it).
    swap_chain: *mut c_void,
    /// The context and what it was made for: display and largest render size,
    /// back buffer format, flags, and the format of the colour without the
    /// interface (unknown: none was known).
    framegen: Option<(Box<Context>, [u32; 2], [u32; 2], DXGI_FORMAT, u32, DXGI_FORMAT)>,
    frame_id: u64,
    /// The frame generation context could not be made for these sizes.
    refused: Option<([u32; 2], [u32; 2])>,
    ml: Option<MlProviders>,
    missing_camera: camera::MissingCameraWarning,
    reset_history: bool,
    first_present_count: Option<u32>,
    generated_start: u64,
    prepare_start: u64,
    reported_presents: bool,
    /// The generation rectangle (`VICTORY_FG_RECT`; the whole back buffer by default).
    bars: super::fg_rect::Bars,
}

// SAFETY: FidelityFX contexts, used under the lock by one thread at a time.
unsafe impl Send for Live {}

static LIVE: Mutex<Option<Live>> = Mutex::new(None);

fn live() -> std::sync::MutexGuard<'static, Option<Live>> {
    LIVE.lock().unwrap_or_else(|e| e.into_inner())
}

/// `VICTORY_FSR_FRAMEGEN=1`.
pub(crate) fn asked_from_env() -> bool {
    std::env::var("VICTORY_FSR_FRAMEGEN").is_ok_and(|v| matches!(v.trim(), "1" | "4"))
}

pub(crate) fn ml_requested() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("VICTORY_FSR_FRAMEGEN").is_ok_and(|v| v.trim() == "4"))
}

pub(crate) fn loaded() -> bool {
    FFX.get().is_some()
}

pub(crate) fn ml_active() -> bool {
    ML_ACTIVE.load(Acquire)
}

/// `VICTORY_FIDELITYFX_DIR`, or a `fidelityfx` folder beside our exe.
pub(crate) fn dir_from_env() -> PathBuf {
    match std::env::var_os("VICTORY_FIDELITYFX_DIR").filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|d| d.join("fidelityfx")))
            .unwrap_or_else(|| PathBuf::from("fidelityfx")),
    }
}

/// Loads AMD's DLLs from `dir` (signatures checked first); whether they are in.
pub(crate) fn init(dir: &Path) -> bool {
    match load(dir) {
        Ok(ffx) => {
            let _ = FFX.set(ffx);
            tracing::info!(folder = %dir.display(), ml = ml_requested(), "FidelityFX frame generation: signed SDK libraries loaded");
            true
        }
        Err(why) => {
            tracing::warn!(folder = %dir.display(), "FSR 3 frame generation: {why}; it stays off");
            false
        }
    }
}

fn load(dir: &Path) -> Result<Ffx, String> {
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    let open = |name: &str| -> Result<Library, String> {
        let path = dir.join(name);
        if !path.is_file() {
            return Err(format!("{} is missing", path.display()));
        }
        super::verify_signature(&path)?;
        let file = super::wide(&path);
        // Its own folder and System32 only, never the current folder.
        // SAFETY: a NUL-terminated full path.
        let module = unsafe {
            LoadLibraryExW(file.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
        };
        if module.is_null() {
            return Err(format!("{name} did not load ({})", std::io::Error::last_os_error()));
        }
        Ok(Library(module))
    };
    // The effect first, by its full path: the loader then finds it in.
    let framegen = open(FRAMEGEN)?;
    let loader = open(LOADER)?;
    let module = loader.0;
    let find = |name: &CStr| {
        // SAFETY: a loaded module and a NUL-terminated name.
        unsafe { GetProcAddress(module, name.as_ptr().cast()) }
            .map(|f| f as *const c_void)
            .ok_or_else(|| format!("{LOADER} has no {}", name.to_string_lossy()))
    };
    macro_rules! get {
        ($name:literal, $t:ty) => {
            // SAFETY: the export of that name has the header's signature.
            unsafe { std::mem::transmute::<*const c_void, $t>(find($name)?) }
        };
    }
    Ok(Ffx {
        create: get!(c"ffxCreateContext", Create),
        destroy: get!(c"ffxDestroyContext", Destroy),
        configure: get!(c"ffxConfigure", Configure),
        dispatch: get!(c"ffxDispatch", Dispatch),
        // SAFETY: the installed SDK's optional query export uses this ABI.
        query: find(c"ffxQuery").ok().map(|f| unsafe {
            std::mem::transmute::<*const c_void, Query>(f)
        }),
        _loader: loader,
        _framegen: framegen,
    })
}

fn provider(query: Query, device: &ID3D12Device, effect: u64, wanted: &[u8]) -> Option<u64> {
    let mut count = 0;
    let mut versions = Versions {
        header: Header::new(GET_VERSIONS),
        effect, device: device.as_raw(), count: &mut count,
        ids: std::ptr::null_mut(), names: std::ptr::null_mut(),
    };
    // SAFETY: a null context enumerates versions for the named device.
    if unsafe { query(std::ptr::null_mut(), &mut versions.header) } != OK || !(1..=64).contains(&count) {
        return None;
    }
    let mut ids = vec![0; count as usize];
    let mut names = vec![std::ptr::null(); count as usize];
    versions.ids = ids.as_mut_ptr();
    versions.names = names.as_mut_ptr();
    // SAFETY: both output arrays have the input capacity in 'count'.
    if unsafe { query(std::ptr::null_mut(), &mut versions.header) } != OK || count as usize > ids.len() {
        return None;
    }
    ids.into_iter().zip(names).take(count as usize).find_map(|(id, name)| {
        if id == 0 || name.is_null() {
            return None;
        }
        // SAFETY: the SDK returns static, nul-terminated version names.
        (unsafe { CStr::from_ptr(name) }.to_bytes() == wanted).then_some(id)
    })
}

fn active_provider(query: Query, context: &mut Context, id: u64, version: &[u8]) -> bool {
    let mut asked = ProviderVersion {
        header: Header::new(GET_PROVIDER_VERSION), id: 0, name: std::ptr::null(),
    };
    // SAFETY: a live context slot and a writable version descriptor.
    if unsafe { query(context, &mut asked.header) } != OK || asked.id != id || asked.name.is_null() {
        return false;
    }
    // SAFETY: the query returned a static, nul-terminated name.
    unsafe { CStr::from_ptr(asked.name) }.to_bytes() == version
}

/// Whether the title's upscalings are to be noted for us: the DLLs are in and
/// DLSS Frame Generation does not have the presents.
pub(crate) fn noting() -> bool {
    FFX.get().is_some() && !super::FG_READY.load(Acquire)
}

/// Whether the presents go through FidelityFX's swap chain (frame generation
/// can be switched while the title runs).
pub(crate) fn live_swap_chain() -> bool {
    SWAP_CHAIN.load(Acquire)
}

/// Frames shown for each one rendered: 2 while frame generation runs.
pub(crate) fn shown_per_frame() -> Option<u32> {
    (SWAP_CHAIN.load(Relaxed) && ON.load(Relaxed)).then_some(2)
}

/// Our swap chain, made by FidelityFX for `hwnd` on `queue` (the frame
/// interpolation swap chain); `None` to make it as before (FSR 3 frame
/// generation not asked or not loaded, DLSS Frame Generation has it, or it
/// failed: then logged).
pub(crate) fn swap_chain(
    factory: &IDXGIFactory2,
    device: &ID3D12Device,
    queue: &ID3D12CommandQueue,
    hwnd: HWND,
    desc: &DXGI_SWAP_CHAIN_DESC1,
) -> Option<IDXGISwapChain3> {
    let ffx = FFX.get()?;
    if super::FG_READY.load(Acquire) {
        tracing::info!("FSR 3 frame generation stays off: DLSS Frame Generation runs on this card");
        return None;
    }
    let ml = if ml_requested() {
        let selected = ffx.query.and_then(|query| {
            Some(MlProviders {
                generator: provider(query, device, CREATE_FRAMEGENERATION, b"4.0.2")?,
                swap_chain: provider(query, device, CREATE_SWAPCHAIN_FOR_HWND_DX12, b"4.0.0")?,
            })
        });
        let Some(selected) = selected else {
            tracing::warn!("FSR 4 frame generation: the adapter does not expose both the 4.0.2 generator and 4.0.0 swap chain; using ordinary presents");
            return None;
        };
        if desc.Format != DXGI_FORMAT_R8G8B8A8_UNORM {
            tracing::warn!(format = desc.Format.0, "FSR 4 frame generation: only the donor's SDR swap-chain format is supported; using ordinary presents");
            return None;
        }
        Some(selected)
    } else {
        None
    };
    if let Some(proxy) = super::fsr_present_factory(factory) {
        if let Some(chain) = make_swap_chain(ffx, &proxy, queue, hwnd, desc, ml) {
            tracing::info!("FSR 3 frame generation: the display swap chain was created through Streamline's DXGI factory");
            return Some(chain);
        }
        tracing::warn!("FSR 3 frame generation: Streamline's DXGI factory was refused; retrying with the native factory");
    }
    let chain = make_swap_chain(ffx, factory, queue, hwnd, desc, ml);
    if chain.is_none() {
        tracing::warn!("FSR 3 frame generation: FidelityFX did not make the swap chain; made as before, frame generation off");
    }
    chain
}

fn make_swap_chain(
    ffx: &Ffx,
    factory: &IDXGIFactory2,
    queue: &ID3D12CommandQueue,
    hwnd: HWND,
    desc: &DXGI_SWAP_CHAIN_DESC1,
    ml: Option<MlProviders>,
) -> Option<IDXGISwapChain3> {
    let mut made: *mut c_void = std::ptr::null_mut();
    let mut version = Version { header: Header::new(CREATE_SWAPCHAIN_VERSION_DX12), version: SWAPCHAIN_VERSION };
    let mut create = CreateSwapChainForHwnd {
        header: Header::new(CREATE_SWAPCHAIN_FOR_HWND_DX12),
        swap_chain: &mut made,
        hwnd,
        desc,
        fullscreen: std::ptr::null(),
        factory: factory.as_raw(),
        queue: queue.as_raw(),
    };
    let mut selected = ProviderOverride {
        header: Header { kind: OVERRIDE_VERSION, next: &raw mut version.header },
        id: ml.map_or(0, |providers| providers.swap_chain),
    };
    create.header.next = if ml.is_some() { &raw mut selected.header } else { &raw mut version.header };
    let mut context: Box<Context> = Box::new(std::ptr::null_mut());
    // SAFETY: filled descriptions that live through the call.
    let code = unsafe { (ffx.create)(&mut *context, (&raw mut create).cast(), std::ptr::null()) };
    if code != OK {
        tracing::warn!(code, "FSR 3 frame generation: FidelityFX swap chain creation failed");
        return None;
    }
    if made.is_null() {
        // SAFETY: creation succeeded, so the context must be retired before retrying.
        unsafe { (ffx.destroy)(&mut *context, std::ptr::null()) };
        return None;
    }
    // SAFETY: the swap chain FidelityFX made, with the reference it gave us.
    let swap_chain = unsafe { IDXGISwapChain4::from_raw(made) };
    let swap_chain = match swap_chain.cast::<IDXGISwapChain3>() {
        Ok(s) => s,
        Err(e) => {
            // SAFETY: the context just created and an interpolation swap chain still held here.
            unsafe { (ffx.destroy)(&mut *context, std::ptr::null()) };
            tracing::warn!(error = %e, "FSR 3 frame generation: the swap chain has no IDXGISwapChain3");
            return None;
        }
    };
    if let Some(ml) = ml {
        let valid = ffx.query.is_some_and(|query| active_provider(query, &mut context, ml.swap_chain, b"4.0.0"));
        if !valid {
            tracing::warn!("FSR 4 frame generation: the created proxy did not confirm provider 4.0.0; using ordinary presents");
            // SAFETY: the just-created proxy has no presents or callbacks queued.
            unsafe { (ffx.destroy)(&mut *context, std::ptr::null()) };
            return None;
        }
        tracing::info!("FSR 4 frame generation: FidelityFX confirmed swap-chain provider 4.0.0");
    }
    camera::clear();
    // Prevent DXGI's exclusive fullscreen Alt+Enter transition, which freezes
    // FidelityFX's frame interpolation swap chain (same rule as Streamline).
    // SAFETY: valid factory and HWND from swap chain creation.
    unsafe {
        let _ = factory.MakeWindowAssociation(hwnd, windows::Win32::Graphics::Dxgi::DXGI_MWA_NO_ALT_ENTER);
    }
    *live() = Some(Live {
        swap_chain_context: context, swap_chain: swap_chain.as_raw(), framegen: None,
        frame_id: 0, refused: None, ml, missing_camera: Default::default(), reset_history: true,
        first_present_count: None, generated_start: 0, prepare_start: 0, reported_presents: false,
        bars: super::fg_rect::Bars::new(),
    });
    ML_ACTIVE.store(ml.is_some(), Release);
    SWAP_CHAIN.store(true, Release);
    // The colour without the interface is copied in front of the title's interface composite, as for DLSS
    // Frame Generation (`VICTORY_FRAMEGEN_HUDLESS=0`: not).
    let hudless = std::env::var("VICTORY_FRAMEGEN_HUDLESS").map_or(true, |v| v.trim() != "0");
    super::HUDLESS_WANTED.store(hudless, Release);
    tracing::info!(
        width = desc.Width,
        height = desc.Height,
        format = desc.Format.0,
        "FSR 3 frame generation: our swap chain is FidelityFX's frame interpolation swap chain"
    );
    Some(swap_chain)
}

/// The swap chain's buffers are about to be made again (everything sent has
/// run): the frame generation context goes, and is made again for the new
/// size at the next present with an upscaling.
pub(crate) fn resizing() {
    camera::clear();
    let Some(ffx) = FFX.get() else { return };
    let mut live = live();
    if let Some(live) = live.as_mut()
        && retire(ffx, live)
    {
        tracing::info!("FSR 3 frame generation: its context goes with the swap chain's buffers");
    }
}

/// Shut down the diagnostic's FidelityFX contexts while the host still
/// owns the interpolation swap chain and before Streamline shuts down.
pub(crate) fn drop_swap_chain() {
    let Some(ffx) = FFX.get() else { return };
    let Some(mut live) = live().take() else { return };
    retire(ffx, &mut live);
    // SAFETY: all presents have settled, and frame generation has retired.
    let code = unsafe { (ffx.destroy)(&mut *live.swap_chain_context, std::ptr::null()) };
    tracing::info!(code, "FSR 3 frame generation: destroyed the diagnostic's swap chain context");
    SWAP_CHAIN.store(false, Release);
}

/// The frame generation context goes: the swap chain is told to stop calling
/// it and its presents in flight are waited for first. Whether there was one.
fn retire(ffx: &Ffx, live: &mut Live) -> bool {
    live.reset_history = true;
    live.first_present_count = None;
    let Some((context, ..)) = live.framegen.as_mut() else { return false };
    live.frame_id += 1;
    let off = ConfigureFrameGeneration {
        header: Header::new(CONFIGURE_FRAMEGENERATION),
        swap_chain: live.swap_chain,
        present_callback: std::ptr::null(),
        present_callback_user: std::ptr::null_mut(),
        frame_generation_callback: None,
        frame_generation_callback_user: std::ptr::null_mut(),
        frame_generation_enabled: false,
        allow_async_workloads: false,
        hudless_color: Resource::NONE,
        flags: 0,
        only_present_generated: false,
        generation_rect: Rect::default(),
        frame_id: live.frame_id,
    };
    let mut wait = Header::new(DISPATCH_WAIT_FOR_PRESENTS_DX12);
    // SAFETY: our contexts and filled descriptions; nothing of ours uses the
    // frame generation context after this.
    let (disabled, drained) = unsafe {
        ((ffx.configure)(&mut **context, &off.header),
         (ffx.dispatch)(&mut *live.swap_chain_context, &raw mut wait))
    };
    if disabled != OK || drained != OK {
        tracing::warn!(disabled, drained, "FidelityFX could not drain generation; keeping its context alive");
        return false;
    }
    // SAFETY: the proxy has disabled generation and drained every queued present.
    unsafe { (ffx.destroy)(&mut **context, std::ptr::null()) };
    live.framegen = None;
    live.refused = None;
    ON.store(false, Relaxed);
    true
}

unsafe extern "C" fn generate(params: *mut Header, user: *mut c_void) -> u32 {
    let Some(ffx) = FFX.get() else { return 1 };
    // SAFETY: `user` is the boxed frame generation context the configuration
    // named; `params` the swap chain's dispatch description.
    let code = unsafe { (ffx.dispatch)(user.cast(), params) };
    if code == OK && ml_active() {
        GENERATED_DISPATCHES.fetch_add(1, Relaxed);
    }
    code
}

/// Into `list` (the last list before our Present, on the same queue): with a
/// fresh upscaling, the frame's prepare dispatch from its depth and motion
/// vectors, and the frame's configuration (frame generation on or off), for
/// the back buffer of `size` and `format`.
///
/// `base` is the texture presented and its state; `two_planes`: the interface
/// is a plane of its own composed over it (Series S), so `base` is the colour
/// without the interface. Otherwise (Series X) that is the copy taken in front
/// of the title's interface composite. FidelityFX tells the interface (and our
/// panel and menu, drawn after) from the scene by it and does not move it with
/// the scene. A movie class is still taken and logged at the title's Present,
/// but FSR 3 is deliberately not gated on it: retiring the context at every
/// cutscene and re-arming it later cost frames and often left generation off
/// for the rest of the run. The letterbox borders are accepted for now.
#[allow(clippy::too_many_arguments)]
pub(crate) fn before_present(
    device: &ID3D12Device,
    swap_chain: &IDXGISwapChain3,
    list: &ID3D12GraphicsCommandList,
    size: [u32; 2],
    format: DXGI_FORMAT,
    base: (&ID3D12Resource, u32),
    two_planes: bool,
    _video: bool,
) {
    // Always generate: no movie retire, no held-off presents.
    let video = false;
    if !SWAP_CHAIN.load(Acquire) {
        return;
    }
    let Some(ffx) = FFX.get() else { return };
    // (Taken at every present: the copies of a texture not presented go.)
    let hudless: Option<(ID3D12Resource, u32)> = if two_planes {
        Some((base.0.clone(), base.1))
    } else if super::hudless_wanted() {
        super::hudless_for(base.0).map(|copy| (copy, D3D12_RESOURCE_STATE_COPY_DEST.0 as u32))
    } else {
        None
    };
    // Of the back buffer's size only (FidelityFX compares the two pixel by pixel).
    let hudless = hudless.filter(|(t, _)| {
        // SAFETY: a live texture.
        let desc = unsafe { t.GetDesc() };
        let same = [desc.Width as u32, desc.Height] == size;
        if !same {
            once!(warn, hudless = ?[desc.Width as u32, desc.Height], back_buffer = ?size, "FSR 3 frame generation: the colour without the interface is not the back buffer's size; the interface moves with the scene");
        }
        same
    });
    let hudless_format = hudless.as_ref().map_or(DXGI_FORMAT_UNKNOWN, |(t, _)| {
        // SAFETY: a live texture.
        unsafe { t.GetDesc() }.Format
    });
    let was_video = LAST_VIDEO.swap(video, Relaxed);
    let mut guard = live();
    let Some(live) = guard.as_mut() else { return };
    if video && !was_video && live.framegen.is_some() {
        // Everything sent so far has run before the swap chain is told to
        // stop calling the old context; the first movie frame is then shown
        // without a generated frame from the game frame before it.
        crate::host::settle_now(crate::host::WHY_SYNC);
        if retire(ffx, live) {
            tracing::info!(frame_id = live.frame_id, "FSR 3 frame generation: its context was retired for a movie present");
        }
    }
    // The textures' states are those the submissions before this present
    // left: only the line of submissions orders the two.
    let line = crate::queue::line_on() || super::CHECKING.load(Relaxed);
    if !line {
        once!(warn, "FSR 3 frame generation: the line of submissions did not start; frame generation stays off");
    }
    if video && line && super::framegen_wanted() != 0 {
        once!(info, "FSR 3 frame generation: held off for a movie plane letterbox");
    }
    let wanted = super::framegen_wanted() != 0 && line && !video;
    // Take the newest inputs even while held off: leaving them queued would
    // let the first present after the movie generate from stale movie frames.
    let mut fresh = super::fresh_inputs().filter(|_| wanted);
    if live.ml.is_some() {
        if let Some(inputs) = &fresh {
            once!(info, pose = inputs.pose.is_some(), view_space_to_meters = inputs.view_space_to_meters,
                "FSR 4: first submitted upscale reached the presenter");
        }
        if let Some(inputs) = &fresh
            && live.missing_camera.observe(inputs.pose.is_some())
        {
            tracing::warn!("FSR 4 frame generation: no matching velocity-pass camera; using ordinary presents");
        }
        fresh = fresh.filter(|inputs| inputs.pose.is_some());
        if fresh.is_none() {
            camera::clear();
            live.reset_history = true;
            live.first_present_count = None;
        }
    }
    // The context, made at the first upscaling (its sizes are the title's)
    // and again when they change.
    if let Some(inputs) = &fresh {
        let render = inputs.camera.render;
        let made_for = live.framegen.as_ref().map(|(_, s, r, f, flags, h)| (*s, *r, *f, *flags, *h));
        let flags = create_flags(&inputs.camera, format);
        // (A frame without its copy keeps the context as it is.)
        let stale = made_for.is_some_and(|(s, r, f, fl, h)| {
            s != size || r[0] < render[0] || r[1] < render[1] || f != format || fl != flags || (hudless_format != DXGI_FORMAT_UNKNOWN && h != hudless_format)
        });
        if stale {
            // (Everything sent so far is waited for: what was recorded with
            // the old context has run.)
            crate::host::settle_now(crate::host::WHY_SYNC);
            if !retire(ffx, live) {
                return;
            }
            tracing::info!(display = ?size, max_render = ?render, "FSR 3 frame generation: its context is made again for other sizes");
        }
        if live.framegen.is_none() && live.refused != Some((size, render)) {
            match create_context(ffx, device, size, render, (format, hudless_format), flags, live.ml) {
                Some(context) => {
                    tracing::info!(
                        display = ?size,
                        max_render = ?render,
                        format = format.0,
                        hudless_format = hudless_format.0,
                        flags = format_args!("{flags:#x}"),
                        "FSR 3 frame generation: its context was made"
                    );
                    live.framegen = Some((context, size, render, format, flags, hudless_format));
                    live.refused = None;
                }
                None => live.refused = Some((size, render)),
            }
        }
    }
    let Some((context, ..)) = live.framegen.as_mut() else {
        PRESENTS_OFF.fetch_add(1, Relaxed);
        return;
    };
    live.frame_id += 1;
    let frame_id = live.frame_id;
    let debug = debug_flags();
    let mut prepared = false;
    if let Some(inputs) = &fresh {
        let camera = inputs.camera;
        let pose = if live.ml.is_some() {
            inputs.pose.expect("ML inputs were filtered for a matched pose")
        } else {
            camera::Pose::LEGACY
        };
        let depth = Resource::texture(&inputs.depth.0, inputs.depth.1);
        let motion = Resource::texture(&inputs.motion.0, inputs.motion.1);
        live.bars.before_prepare(list, &camera, size, (&inputs.depth.0, inputs.depth.1), (&inputs.motion.0, inputs.motion.1));
        // SAFETY: live textures.
        let (depth_desc, motion_desc) = unsafe { (inputs.depth.0.GetDesc(), inputs.motion.0.GetDesc()) };
        live.bars.note(size, [depth_desc.Width as u32, depth_desc.Height], [motion_desc.Width as u32, motion_desc.Height]);
        let mut prepare = PrepareV2 {
            header: Header::new(DISPATCH_PREPARE_V2),
            frame_id,
            flags: debug,
            command_list: list.as_raw(),
            render_size: camera.render.into(),
            jitter_offset: Floats { x: camera.jitter[0], y: camera.jitter[1] },
            motion_vector_scale: Floats { x: camera.motion_scale[0], y: camera.motion_scale[1] },
            frame_time_delta: inputs.frame_ms,
            reset: camera.reset || (live.ml.is_some() && live.reset_history),
            // As the title gives them to its upscaler (FidelityFX's terms).
            camera_near: camera.near,
            camera_far: camera.far,
            camera_fov_angle_vertical: camera.fov_y,
            view_space_to_meters_factor: if live.ml.is_some() { view_scale(inputs.view_space_to_meters) } else { 1.0 },
            depth,
            motion_vectors: motion,
            camera_position: pose.position,
            camera_up: pose.up,
            camera_right: pose.right,
            camera_forward: pose.forward,
        };
        // SAFETY: our context and a filled description of live textures in
        // the states they are in when `list` runs.
        let code = unsafe { (ffx.dispatch)(&mut **context, (&raw mut prepare).cast()) };
        if code == OK {
            prepared = true;
            once!(
                info,
                render = ?camera.render,
                output = ?camera.output,
                back_buffer = ?size,
                depth_size = ?[depth_desc.Width as u32, depth_desc.Height],
                motion_size = ?[motion_desc.Width as u32, motion_desc.Height],
                generation_rect = ?live.bars.band(),
                depth_state = format_args!("{:#x}", inputs.depth.1),
                motion_state = format_args!("{:#x}", inputs.motion.1),
                near = camera.near,
                far = camera.far,
                fov = camera.fov_y,
                jitter = ?camera.jitter,
                mvec_scale = ?camera.motion_scale,
                frame_ms = inputs.frame_ms,
                "FSR 3 frame generation: first frame prepared from depth and motion vectors"
            );
        } else {
            FAILED.fetch_add(1, Relaxed);
            once!(warn, code, "FSR 3 frame generation: the prepare dispatch failed");
        }
    }
    let on = prepared && wanted;
    let mut configure = ConfigureFrameGeneration {
        header: Header::new(CONFIGURE_FRAMEGENERATION),
        swap_chain: swap_chain.as_raw(),
        present_callback: std::ptr::null(),
        present_callback_user: std::ptr::null_mut(),
        frame_generation_callback: Some(generate),
        frame_generation_callback_user: (&raw mut **context).cast(),
        frame_generation_enabled: on,
        allow_async_workloads: false,
        hudless_color: match (&hudless, on) {
            (Some((texture, state)), true) => Resource::texture(texture, *state),
            _ => Resource::NONE,
        },
        flags: debug,
        only_present_generated: false,
        generation_rect: {
            let (top, bottom) = live.bars.band().unwrap_or((0, size[1]));
            Rect { left: 0, top: top as i32, width: size[0] as i32, height: (bottom - top) as i32 }
        },
        frame_id,
    };
    // SAFETY: our context and a filled description.
    let code = unsafe { (ffx.configure)(&mut **context, (&raw mut configure).cast()) };
    if code != OK {
        once!(warn, code, "FSR 3 frame generation: the configuration failed");
    }
    let on = on && code == OK;
    if live.ml.is_some() {
        live.reset_history = !on;
        if on && live.first_present_count.is_none() && !live.reported_presents {
            // SAFETY: this is the live swap chain and presents are serialized.
            live.first_present_count = unsafe { swap_chain.GetLastPresentCount() }.ok();
            live.generated_start = GENERATED_DISPATCHES.load(Relaxed);
            live.prepare_start = frame_id;
        }
    }
    if ON.swap(on, Relaxed) != on {
        tracing::info!(on, frame_id, "FSR 3 frame generation switched");
    }
    if on {
        PRESENTS_ON.fetch_add(1, Relaxed);
        if hudless.is_some() {
            HUDLESS_GIVEN.fetch_add(1, Relaxed);
            once!(info, two_planes, "FSR 3 frame generation: first frame with the colour without the interface");
        }
    } else {
        PRESENTS_OFF.fetch_add(1, Relaxed);
    }
}

/// Once the ML generation callback has run, log the proxy's completed present count too.
pub(crate) fn presented(swap_chain: &IDXGISwapChain3, frame: u64) {
    if !ml_active() { return; }
    let Some(ffx) = FFX.get() else { return };
    let mut guard = live();
    let Some(live) = guard.as_mut() else { return };
    let Some(baseline) = live.first_present_count else { return };
    let generated = GENERATED_DISPATCHES.load(Relaxed).saturating_sub(live.generated_start);
    if live.reported_presents || generated < 3 {
        return;
    }
    let wait = Header::new(DISPATCH_WAIT_FOR_PRESENTS_DX12);
    // SAFETY: this proxy belongs to the current presenter and the context is live.
    let code = unsafe { (ffx.dispatch)(&mut *live.swap_chain_context, &wait) };
    if code == OK {
        // SAFETY: this is the live proxy after waiting for its queued presents.
        if let Ok(presents) = unsafe { swap_chain.GetLastPresentCount() } {
            let generated_dispatches = GENERATED_DISPATCHES.load(Relaxed).saturating_sub(live.generated_start);
            let rendered = live.frame_id.saturating_sub(live.prepare_start) + 1;
            tracing::info!(frame, rendered, generated_dispatches, proxy_presents = presents.saturating_sub(baseline),
                "FSR 4 frame generation: proxy presentation counters");
            live.reported_presents = true;
        }
    }
}

fn create_context(
    ffx: &Ffx,
    device: &ID3D12Device,
    size: [u32; 2],
    render: [u32; 2],
    formats: (DXGI_FORMAT, DXGI_FORMAT),
    flags: u32,
    ml: Option<MlProviders>,
) -> Option<Box<Context>> {
    let (format, hudless_format) = formats;
    let mut backend = CreateBackend { header: Header::new(CREATE_BACKEND_DX12), device: device.as_raw() };
    // The colour without the interface in a format of its own (else the back buffer's is assumed).
    let mut hudless = Version { header: Header::new(CREATE_FRAMEGENERATION_HUDLESS), version: surface_format(hudless_format) };
    if hudless_format != DXGI_FORMAT_UNKNOWN && hudless_format != format {
        hudless.header.next = (&raw mut backend).cast();
    }
    let first_after_version: *mut Header =
        if hudless_format != DXGI_FORMAT_UNKNOWN && hudless_format != format { (&raw mut hudless).cast() } else { (&raw mut backend).cast() };
    let mut version = Version { header: Header::new(CREATE_FRAMEGENERATION_VERSION), version: FRAMEGENERATION_VERSION };
    let mut create = CreateFrameGeneration {
        header: Header::new(CREATE_FRAMEGENERATION),
        flags,
        display_size: size.into(),
        max_render_size: render.into(),
        back_buffer_format: surface_format(format),
    };
    version.header.next = first_after_version;
    let mut selected = ProviderOverride {
        header: Header { kind: OVERRIDE_VERSION, next: &raw mut version.header },
        id: ml.map_or(0, |providers| providers.generator),
    };
    create.header.next = if ml.is_some() { &raw mut selected.header } else { &raw mut version.header };
    let mut context: Box<Context> = Box::new(std::ptr::null_mut());
    // SAFETY: filled descriptions that live through the call.
    let code = unsafe { (ffx.create)(&mut *context, (&raw mut create).cast(), std::ptr::null()) };
    if code != OK || context.is_null() {
        tracing::warn!(code, display = ?size, max_render = ?render, format = format.0, "FSR 3 frame generation: its context was not made; presents stay plain");
        return None;
    }
    if let Some(ml) = ml {
        let valid = ffx.query.is_some_and(|query| active_provider(query, &mut context, ml.generator, b"4.0.2"));
        if !valid {
            tracing::warn!("FSR 4 frame generation: the created generator did not confirm provider 4.0.2; using ordinary presents");
            // SAFETY: no callback has been registered for this new context.
            unsafe { (ffx.destroy)(&mut *context, std::ptr::null()) };
            return None;
        }
        tracing::info!("FSR 4 frame generation: FidelityFX confirmed generator provider 4.0.2");
    }
    Some(context)
}

fn view_scale(scale: f32) -> f32 {
    // The title leaves this unset. Use FidelityFX's unit-scale default.
    if scale.is_finite() && scale > 0.0 { scale } else { 1.0 }
}

/// The frame generation context's flags from the title's upscaler's (the
/// same meanings, other bits) and our back buffer.
fn create_flags(camera: &plan::Camera, format: DXGI_FORMAT) -> u32 {
    let mut flags = 0;
    if camera.flags & plan::FFX_DISPLAY_RESOLUTION_MOTION_VECTORS != 0 {
        flags |= FG_DISPLAY_RESOLUTION_MV;
    }
    if camera.flags & plan::FFX_MOTION_VECTORS_JITTER_CANCELLATION != 0 {
        flags |= FG_MV_JITTER_CANCELLATION;
    }
    if camera.flags & plan::FFX_DEPTH_INVERTED != 0 {
        flags |= FG_DEPTH_INVERTED;
    }
    if camera.flags & plan::FFX_DEPTH_INFINITE != 0 {
        flags |= FG_DEPTH_INFINITE;
    }
    // (The title's upscaler takes the scene before its tone mapping; what we
    // present is after it: high dynamic range only for a float back buffer.)
    if format == DXGI_FORMAT_R16G16B16A16_FLOAT {
        flags |= FG_HIGH_DYNAMIC_RANGE;
    }
    flags
}

/// `VICTORY_FSR_FRAMEGEN_DEBUG=1`: tear and pacing lines drawn.
fn debug_flags() -> u32 {
    static FLAGS: OnceLock<u32> = OnceLock::new();
    *FLAGS.get_or_init(|| {
        if std::env::var("VICTORY_FSR_FRAMEGEN_DEBUG").is_ok_and(|v| v.trim() == "1") {
            FG_DRAW_DEBUG_TEAR_LINES | FG_DRAW_DEBUG_PACING_LINES
        } else {
            0
        }
    })
}

/// A D3D12 state as FidelityFX names it.
fn ffx_state(state: u32) -> u32 {
    let s = D3D12_RESOURCE_STATES(state as i32);
    if s == D3D12_RESOURCE_STATE_COMMON {
        return STATE_COMMON;
    }
    let mut out = 0;
    if s.contains(D3D12_RESOURCE_STATE_UNORDERED_ACCESS) {
        out |= STATE_UNORDERED_ACCESS;
    }
    if s.contains(D3D12_RESOURCE_STATE_NON_PIXEL_SHADER_RESOURCE) {
        out |= STATE_COMPUTE_READ;
    }
    if s.contains(D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE) {
        out |= STATE_PIXEL_READ;
    }
    if s.contains(D3D12_RESOURCE_STATE_COPY_SOURCE) {
        out |= STATE_COPY_SRC;
    }
    if s.contains(D3D12_RESOURCE_STATE_COPY_DEST) {
        out |= STATE_COPY_DEST;
    }
    if s.contains(D3D12_RESOURCE_STATE_RENDER_TARGET) {
        out |= STATE_RENDER_TARGET;
    }
    if s.contains(D3D12_RESOURCE_STATE_DEPTH_WRITE) || s.contains(D3D12_RESOURCE_STATE_DEPTH_READ) {
        out |= STATE_DEPTH_ATTACHMENT;
    }
    if out == 0 { STATE_COMMON } else { out }
}

/// `ffxApiGetSurfaceFormatDX12`.
fn surface_format(format: DXGI_FORMAT) -> u32 {
    match format {
        DXGI_FORMAT_R32G32B32A32_TYPELESS => 1,
        DXGI_FORMAT_R32G32B32A32_UINT => 2,
        DXGI_FORMAT_R32G32B32A32_FLOAT => 3,
        DXGI_FORMAT_R16G16B16A16_FLOAT => 4,
        DXGI_FORMAT_R32G32_FLOAT => 6,
        DXGI_FORMAT_R8_UINT | DXGI_FORMAT_X32_TYPELESS_G8X24_UINT | DXGI_FORMAT_X24_TYPELESS_G8_UINT => 7,
        DXGI_FORMAT_R32_UINT | DXGI_FORMAT_R24G8_TYPELESS | DXGI_FORMAT_D24_UNORM_S8_UINT | DXGI_FORMAT_R24_UNORM_X8_TYPELESS => 8,
        DXGI_FORMAT_R8G8B8A8_TYPELESS => 9,
        DXGI_FORMAT_R8G8B8A8_UNORM => 10,
        DXGI_FORMAT_R8G8B8A8_SNORM => 11,
        DXGI_FORMAT_R8G8B8A8_UNORM_SRGB => 12,
        DXGI_FORMAT_B8G8R8A8_TYPELESS => 13,
        DXGI_FORMAT_B8G8R8A8_UNORM => 14,
        DXGI_FORMAT_B8G8R8A8_UNORM_SRGB => 15,
        DXGI_FORMAT_R11G11B10_FLOAT => 16,
        DXGI_FORMAT_R10G10B10A2_UNORM => 17,
        DXGI_FORMAT_R16G16_FLOAT => 18,
        DXGI_FORMAT_R16G16_UINT => 19,
        DXGI_FORMAT_R16_FLOAT => 21,
        DXGI_FORMAT_R16_UINT => 22,
        DXGI_FORMAT_R16_UNORM | DXGI_FORMAT_D16_UNORM => 23,
        DXGI_FORMAT_R16_SNORM => 24,
        DXGI_FORMAT_R8_UNORM | DXGI_FORMAT_A8_UNORM => 25,
        DXGI_FORMAT_R8G8_UNORM => 26,
        DXGI_FORMAT_R8G8_UINT => 27,
        DXGI_FORMAT_R32_FLOAT | DXGI_FORMAT_D32_FLOAT | DXGI_FORMAT_R32G8X24_TYPELESS | DXGI_FORMAT_D32_FLOAT_S8X24_UINT | DXGI_FORMAT_R32_FLOAT_X8X24_TYPELESS => 28,
        DXGI_FORMAT_R9G9B9E5_SHAREDEXP => 29,
        DXGI_FORMAT_R16G16B16A16_TYPELESS => 30,
        DXGI_FORMAT_R32G32_TYPELESS => 31,
        DXGI_FORMAT_R10G10B10A2_TYPELESS => 32,
        DXGI_FORMAT_R16G16_TYPELESS => 33,
        DXGI_FORMAT_R16_TYPELESS => 34,
        DXGI_FORMAT_R8_TYPELESS => 35,
        DXGI_FORMAT_R8G8_TYPELESS => 36,
        DXGI_FORMAT_R32_TYPELESS => 37,
        DXGI_FORMAT_R8_SNORM => 39,
        _ => 0,
    }
}

/// For the frame-rate line: presents with FSR 3 frame generation on and off
/// since the last one, and prepare dispatches that failed; `None` if it is
/// not in use.
pub(crate) fn line_counts() -> Option<(u64, u64, u64, u64)> {
    // (Every tenth frame-rate line: about every ten seconds.)
    static LINES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let due = LINES.fetch_add(1, Relaxed) % 10 == 9;
    (SWAP_CHAIN.load(Relaxed) && due).then(|| {
        (PRESENTS_ON.swap(0, Relaxed), PRESENTS_OFF.swap(0, Relaxed), FAILED.swap(0, Relaxed), HUDLESS_GIVEN.swap(0, Relaxed))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_view_scale_uses_the_fidelityfx_default() {
        assert_eq!(view_scale(0.0), 1.0);
        assert_eq!(view_scale(0.01), 0.01);
    }

    #[test]
    fn layouts_match_the_headers() {
        // x64 sizes of the C structures (FidelityFX SDK 2.x headers).
        assert_eq!(size_of::<Header>(), 16);
        assert_eq!(size_of::<ResourceDescription>(), 32);
        assert_eq!(size_of::<Resource>(), 48);
        assert_eq!(size_of::<CreateFrameGeneration>(), 40);
        assert_eq!(size_of::<CreateSwapChainForHwnd>(), 64);
        assert_eq!(std::mem::offset_of!(ConfigureFrameGeneration, hudless_color), 64);
        assert_eq!(std::mem::offset_of!(ConfigureFrameGeneration, generation_rect), 120);
        assert_eq!(std::mem::offset_of!(ConfigureFrameGeneration, frame_id), 136);
        assert_eq!(size_of::<ConfigureFrameGeneration>(), 144);
        assert_eq!(std::mem::offset_of!(PrepareV2, command_list), 32);
        assert_eq!(std::mem::offset_of!(PrepareV2, frame_time_delta), 64);
        assert_eq!(std::mem::offset_of!(PrepareV2, camera_near), 72);
        assert_eq!(std::mem::offset_of!(PrepareV2, depth), 88);
        assert_eq!(std::mem::offset_of!(PrepareV2, camera_position), 184);
        assert_eq!(size_of::<PrepareV2>(), 232);
    }

    fn facts(dlss: bool, dlss_fg_supported: bool, fsr_loaded: bool, _series_s: bool) -> super::super::Facts {
        super::super::Facts {
            adapter: "NVIDIA GeForce RTX 3080".into(),
            no_dlss: if dlss { None } else { Some(super::super::NoDlss::Card) },
            no_dlss_fg: if dlss_fg_supported { None } else { Some(super::super::NoDlssFg::Card) },
            dlss_fg_asked: true,
            dlss_fg_supported,
            mfg_loaded: false,
            fsr_asked: true,
            fsr_loaded,
            fsr_needs_dlss: !dlss,
        }
    }

    /// The start's notice: what runs and why, in lines the picture's box and font show.
    #[test]
    fn the_notice_says_what_the_card_does() {
        use super::super::{NoDlss, NoDlssFg, abi, dlssg_generated_frames, notice_of};
        let shown = |lines: &[String]| {
            for l in lines {
                assert!(l.len() <= 52, "{l}");
                assert!(l.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || b" .,:()/->+!?_=*".contains(&c)), "{l}");
            }
        };
        let lines = |f, dlss_live, fsr_live| {
            let l = notice_of(&f, dlss_live, fsr_live).into_iter().map(|l| l.to_ascii_uppercase()).collect::<Vec<_>>();
            shown(&l);
            l.join("|")
        };
        // RTX 40/50: DLSS frame generation.
        let mut rtx40 = facts(true, true, true, false);
        rtx40.adapter = "NVIDIA GeForce RTX 4070".into();
        let rtx40 = lines(rtx40, true, false);
        assert!(rtx40.contains("FRAME GEN: DLSS, SUPPORTED") && !rtx40.contains("MOD"), "{rtx40}");
        // A supported card can still be rejected for an OS or driver requirement (for
        // example, HAGS being disabled); do not misreport that as incompatible hardware.
        let mut rtx40_unavailable = facts(true, false, false, false);
        rtx40_unavailable.adapter = "NVIDIA GeForce RTX 4080".into();
        let rtx40_unavailable = lines(rtx40_unavailable, false, false);
        assert!(
            rtx40_unavailable.contains("UNAVAILABLE (CHECK HAGS AND LOG)")
                && !rtx40_unavailable.contains("NOT ON THIS CARD"),
            "{rtx40_unavailable}"
        );
        // RTX 40/50 with Windows HAGS disabled (Streamline code 4): blame HAGS, not the card.
        let mut hags_off = facts(true, false, false, false);
        hags_off.adapter = "NVIDIA GeForce RTX 4070 Ti".into();
        hags_off.no_dlss_fg = Some(NoDlssFg::from_code(Some(abi::RESULT_OS_DISABLED_HWS)));
        let hags_off = lines(hags_off, false, false);
        assert!(hags_off.contains("HAGS") && hags_off.contains("DISPLAY > GRAPHICS") && !hags_off.contains("NOT ON THIS CARD"), "{hags_off}");
        // Outdated NVIDIA driver (code 2): tell the user to update, not "not on this card".
        let mut old_drv = facts(true, false, false, false);
        old_drv.adapter = "NVIDIA GeForce RTX 5070 Ti".into();
        old_drv.no_dlss_fg = Some(NoDlssFg::from_code(Some(abi::RESULT_DRIVER_OUT_OF_DATE)));
        let old_drv = lines(old_drv, false, false);
        assert!(old_drv.contains("DRIVER IS OUT OF DATE") && !old_drv.contains("NOT ON THIS CARD"), "{old_drv}");
        // Outdated Windows version (code 3): say OS is out of date.
        let mut old_os = facts(true, false, false, false);
        old_os.no_dlss_fg = Some(NoDlssFg::from_code(Some(abi::RESULT_OS_OUT_OF_DATE)));
        let old_os = lines(old_os, false, false);
        assert!(old_os.contains("WINDOWS VERSION IS OUT OF DATE") && !old_os.contains("NOT ON THIS CARD"), "{old_os}");
        // Missing submission line or unexpected Streamline error: do not blame the card.
        let mut no_line = facts(true, false, false, false);
        no_line.no_dlss_fg = Some(NoDlssFg::NeedsSubmissionLine);
        let no_line = lines(no_line, false, false);
        assert!(no_line.contains("VICTORY_THIN=1") && !no_line.contains("NOT ON THIS CARD"), "{no_line}");
        let mut other_err = facts(true, false, false, false);
        other_err.no_dlss_fg = Some(NoDlssFg::from_code(Some(31)));
        let other_err = lines(other_err, false, false);
        assert!(other_err.contains("SEE THE LOG") && !other_err.contains("NOT ON THIS CARD"), "{other_err}");
        // RTX 20/30 with DLSS frame generation running: a mod unlocked it (MFG Unlocker).
        let unlocked = lines(facts(true, true, true, false), true, false);
        assert!(unlocked.contains("UNLOCKED BY A MOD") && !unlocked.contains("SUPPORTED HERE"), "{unlocked}");
        // RTX 20/30 on Series X with DLSS: FSR 3 instead, 2X.
        let rtx30 = lines(facts(true, false, true, false), false, true);
        assert!(rtx30.contains("NOT ON THIS CARD") && rtx30.contains("FSR 3") && rtx30.contains("2X"));
        // No DLSS at all, either console: FSR 3 stays off, as the title stops without DLSS.
        for series_s in [false, true] {
            let amd = lines(facts(false, false, false, series_s), false, false);
            assert!(amd.contains("HAS NO DLSS") && amd.contains("NEEDS DLSS"), "{amd}");
        }
        // DLSS refused due to outdated driver or OS: say so instead of blaming the card.
        let mut dlss_old_drv = facts(false, false, false, false);
        dlss_old_drv.no_dlss = Some(NoDlss::from_code(Some(abi::RESULT_DRIVER_OUT_OF_DATE)));
        let dlss_old_drv = lines(dlss_old_drv, false, false);
        assert!(dlss_old_drv.contains("DRIVER IS TOO OLD") && !dlss_old_drv.contains("HAS NO DLSS"), "{dlss_old_drv}");
        let mut dlss_old_os = facts(false, false, false, false);
        dlss_old_os.no_dlss = Some(NoDlss::from_code(Some(abi::RESULT_OS_OUT_OF_DATE)));
        let dlss_old_os = lines(dlss_old_os, false, false);
        assert!(dlss_old_os.contains("WINDOWS VERSION IS TOO OLD") && !dlss_old_os.contains("HAS NO DLSS"), "{dlss_old_os}");
        // A card with DLSS, only turned off: say so, not "this card".
        let mut off = facts(false, true, false, false);
        off.no_dlss = Some(NoDlss::TurnedOff);
        let off = lines(off, false, false);
        assert!(off.contains("DLSS UPSCALING IS OFF") && !off.contains("THIS CARD"), "{off}");
        let mut missing = facts(false, false, false, false);
        missing.no_dlss = Some(NoDlss::FilesMissing);
        missing.no_dlss_fg = Some(NoDlssFg::FilesMissing);
        let missing = lines(missing, false, false);
        assert!(missing.contains("FILES NOT FOUND") && !missing.contains("THIS CARD"), "{missing}");
        // Nothing asked: nothing said.
        let mut quiet = facts(true, true, true, false);
        (quiet.dlss_fg_asked, quiet.fsr_asked) = (false, false);
        assert!(notice_of(&quiet, false, false).is_empty());

        // DLSS-G frame count selection: turning off always sends 1 (even with 3x-6x selected
        // on an RTX 40), and turning on clamps 3x-6x to the card's reported max.
        for wanted in [0, 2, 3, 4, 5, 6] {
            let mut queried = false;
            let got = dlssg_generated_frames(false, wanted, || {
                queried = true;
                1
            });
            assert_eq!(got, (1, None), "off with wanted={wanted}");
            assert!(!queried, "turning off must not query get_state");
        }
        assert_eq!(dlssg_generated_frames(true, 2, || panic!("2x does not need get_state")), (1, None));
        assert_eq!(dlssg_generated_frames(true, 4, || 1), (1, Some(3)));
        assert_eq!(dlssg_generated_frames(true, 6, || 1), (1, Some(5)));
        assert_eq!(dlssg_generated_frames(true, 4, || 3), (3, None));
        assert_eq!(dlssg_generated_frames(true, 6, || 3), (3, Some(5)));
        assert_eq!(dlssg_generated_frames(true, 3, || 0), (1, Some(2)));
    }

    #[test]
    fn states_and_formats() {
        assert_eq!(ffx_state(0), STATE_COMMON);
        assert_eq!(ffx_state(0x8), STATE_UNORDERED_ACCESS);
        assert_eq!(ffx_state(0xC0), STATE_COMPUTE_READ | STATE_PIXEL_READ);
        assert_eq!(ffx_state(0x20), STATE_DEPTH_ATTACHMENT);
        assert_eq!(surface_format(DXGI_FORMAT_R8G8B8A8_UNORM), 10);
        assert_eq!(surface_format(DXGI_FORMAT_R10G10B10A2_UNORM), 17);
        assert_eq!(surface_format(DXGI_FORMAT_R32_TYPELESS), 37);
    }
}
