//! `victory`: the command-line front end.
//!
//! Every command reads the user's own files and writes only to stdout or to
//! the user's cache directory (outside the repository).

mod census;
mod inspect;
#[cfg(windows)]
mod play;
#[cfg(all(windows, feature = "diagnostics"))]
mod replay;
mod run;
mod shader;
mod translate;
#[cfg(windows)]
mod warm;

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

/// The Direct3D 12 runtime this program asks Windows for: Microsoft's D3D12
/// Agility SDK 1.614, from `D3D12\D3D12Core.dll` beside victory.exe where it
/// is there (exported by build.rs). Windows uses it only where its own is
/// older: Windows 10's stops at shader model 6.5, and the translated shaders
/// are 6.6 (`victory play` fetches it there; 2026-11-27, an RTX 3060 on
/// Windows 10 22H2 had every pipeline refused). Without the folder, nothing changes.
///
/// A `D3D12Core.dll` there of another version (other forks' guides put 1.618
/// or 1.620 there) made Windows refuse Direct3D 12 altogether, "the D3D12 SDK
/// version configuration of the host exe is invalid" (0x887E0003; 2026-11-27,
/// an RTX 5080 and an RTX 3080 Ti on Windows 11): [`match_d3d12_core`] asks
/// for the version of the file that is there, before Direct3D 12 is loaded.
///
/// Without the folder, it asks for [`os_runtime`]: Windows' own runtime,
/// whatever its version. Asking for 614 there made a Windows 11 whose own
/// runtime is older (22H2, build 22623, 11-27) look for 1.614 in the missing
/// folder and refuse Direct3D 12 the same way (0x887E0003; releases before
/// v2026.11.27.2, which asked for nothing, ran there).
/// Windows reads it when `d3d12.dll` is loaded, so build.rs has that load
/// wait for the first use: imported the usual way, it was loaded before
/// `main`, and v2026.11.27.4 and .5 asked for 614 whatever was set here.
/// (An atomic: the same bytes as a `u32`, in memory that can be written.)
#[cfg(windows)]
#[unsafe(no_mangle)]
#[used]
#[allow(non_upper_case_globals)]
pub static D3D12SDKVersion: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(614);

/// The Agility SDK version of a `D3D12Core.dll` (its file version is
/// `1.<sdk>.<patch>.0`, e.g. 1.614.1.0): from the file's VS_FIXEDFILEINFO.
fn agility_version(dll: &[u8]) -> Option<u32> {
    let signature = 0xFEEF_04BD_u32.to_le_bytes();
    let at = dll.windows(4).position(|w| w == signature)?;
    let most = u32::from_le_bytes(dll.get(at + 8..at + 12)?.try_into().ok()?);
    let (major, minor) = (most >> 16, most & 0xffff);
    (major == 1 && minor >= 600).then_some(minor)
}

/// The `D3D12SDKVersion` a `D3D12Core.dll` exports: Windows' own in
/// System32 says which version it is (616 on Windows 11 25H2), as Microsoft's do.
fn exported_sdk_version(dll: &[u8]) -> Option<u32> {
    let u16_at = |at: usize| Some(u16::from_le_bytes(dll.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(dll.get(at..at + 4)?.try_into().ok()?));
    let pe = u32_at(0x3c)? as usize;
    (dll.get(pe..pe + 4)? == b"PE\0\0").then_some(())?;
    let sections = usize::from(u16_at(pe + 6)?);
    let optional = pe + 24;
    let table = optional + usize::from(u16_at(pe + 20)?);
    // PE32+ only: the export directory is the first data directory, at 112.
    (u16_at(optional)? == 0x20b).then_some(())?;
    let offset = |rva: u32| -> Option<usize> {
        (0..sections).find_map(|i| {
            let s = table + i * 40;
            let (size, va, raw_size, raw) = (u32_at(s + 8)?, u32_at(s + 12)?, u32_at(s + 16)?, u32_at(s + 20)?);
            (va <= rva && rva < va + size.max(raw_size)).then(|| (rva - va + raw) as usize)
        })
    };
    let exports = offset(u32_at(optional + 112)?)?;
    // NumberOfNames, AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals
    let count = u32_at(exports + 24)? as usize;
    let functions_at = offset(u32_at(exports + 28)?)?;
    let names_at = offset(u32_at(exports + 32)?)?;
    let ordinals_at = offset(u32_at(exports + 36)?)?;
    (0..count).find_map(|i| {
        let name = offset(u32_at(names_at + 4 * i)?)?;
        if dll.get(name..name + 16)? != b"D3D12SDKVersion\0" {
            return None;
        }
        let ordinal = usize::from(u16_at(ordinals_at + 2 * i)?);
        u32_at(offset(u32_at(functions_at + 4 * ordinal)?)?)
    })
}

/// The version asked for where no `D3D12\D3D12Core.dll` is beside this
/// program: Windows' own runtime's (from System32's `D3D12Core.dll`), so
/// Windows keeps it, at most 614, the version the exe is tested with.
///
/// It was 4 (the first Agility SDK's) in v2026.11.27.5, but Windows then
/// turned off what came after it: once Direct3D 12 read the version set
/// here, frames held at 14 fps with a white window (Windows 11 25H2,
/// whose own is 616; muted runs, 2026-11-27). Where the file is missing or
/// unreadable (Windows older than 10 2004 reads no `D3D12SDKVersion`), 4.
#[cfg(windows)]
fn os_runtime() -> u32 {
    let system = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
    std::fs::read(system.join("System32").join("D3D12Core.dll"))
        .ok()
        .and_then(|dll| exported_sdk_version(&dll))
        .map_or(4, |v| v.min(614))
}

/// Windows' build number (19045 is Windows 10 22H2, 22000 and up Windows
/// 11), from `RtlGetVersion`, which no compatibility shim changes.
/// `VICTORY_WINDOWS_BUILD` stands in for it (to try Windows 10's path).
#[cfg(windows)]
pub(crate) fn windows_build() -> Option<u32> {
    if let Some(build) = std::env::var("VICTORY_WINDOWS_BUILD").ok().and_then(|v| v.trim().parse().ok()) {
        return Some(build);
    }
    #[repr(C)]
    struct OsVersionInfo {
        size: u32,
        major: u32,
        minor: u32,
        build: u32,
        platform: u32,
        service_pack: [u16; 128],
    }
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn RtlGetVersion(info: *mut OsVersionInfo) -> i32;
    }
    let mut info = OsVersionInfo { size: size_of::<OsVersionInfo>() as u32, major: 0, minor: 0, build: 0, platform: 0, service_pack: [0; 128] };
    // SAFETY: `info` is an OSVERSIONINFOW with its size set, as RtlGetVersion takes.
    (unsafe { RtlGetVersion(&mut info) } == 0).then_some(info.build)
}

/// Whether this runs under Wine (Proton included): its ntdll exports
/// `wine_get_version`. Wine reports Windows 10 by default, but its Direct3D
/// 12 is vkd3d-proton, not Microsoft's.
#[cfg(windows)]
pub(crate) fn on_wine() -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
        fn GetProcAddress(module: *mut core::ffi::c_void, name: *const u8) -> *const core::ffi::c_void;
    }
    let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
    // SAFETY: both names end in NUL; ntdll is loaded in every process.
    unsafe {
        let module = GetModuleHandleW(ntdll.as_ptr());
        !module.is_null() && !GetProcAddress(module, c"wine_get_version".as_ptr().cast()).is_null()
    }
}

/// Asks Windows for the Agility SDK version of the `D3D12\D3D12Core.dll`
/// beside this program, or for its own runtime where there is none. First
/// thing in `main`, and again after `victory play` fetched the file: Windows
/// reads `D3D12SDKVersion` when Direct3D 12 is first used.
#[cfg(windows)]
pub(crate) fn match_d3d12_core() {
    use std::sync::atomic::Ordering::Relaxed;
    let Some(core) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("D3D12").join("D3D12Core.dll")))
    else {
        return;
    };
    let Ok(bytes) = std::fs::read(&core) else {
        D3D12SDKVersion.store(os_runtime(), Relaxed);
        return;
    };
    match agility_version(&bytes) {
        Some(v) => {
            if v != 614 {
                println!("{} is the D3D12 Agility SDK 1.{v}: asking Windows for that version.", core.display());
            }
            D3D12SDKVersion.store(v, Relaxed);
        }
        None => {
            D3D12SDKVersion.store(os_runtime(), Relaxed);
            println!("{} is not a D3D12 Agility SDK runtime Windows can use: Windows' own is used.", core.display());
        }
    }
}

/// `D3D12SDKPath`'s value: a pointer to a C string.
#[cfg(windows)]
#[repr(transparent)]
pub struct SdkPath(*const std::ffi::c_char);
// SAFETY: it points at a string literal, never written.
#[cfg(windows)]
unsafe impl Sync for SdkPath {}

/// Where `D3D12Core.dll` is, from victory.exe's folder.
#[cfg(windows)]
#[unsafe(no_mangle)]
#[used]
#[allow(non_upper_case_globals)]
pub static D3D12SDKPath: SdkPath = SdkPath(c".\\D3D12\\".as_ptr());

/// delayimp.h's `DelayLoadInfo`, as far as [`delay_load_hook`] reads it (the
/// helper hands the whole record; the rest is not read).
#[cfg(windows)]
#[repr(C)]
pub struct DelayLoadInfo {
    _size: u32,
    _descriptor: *const std::ffi::c_void,
    _function: *mut *const std::ffi::c_void,
    dll: *const std::ffi::c_char,
}

/// delayimp.h's `dliNotePreLoadLibrary`: the hook may load the DLL itself.
#[cfg(windows)]
const DLI_NOTE_PRE_LOAD_LIBRARY: u32 = 1;

/// A copy of Windows' own Direct3D 12 lies beside this program
/// ([`check_d3d12_beside`]), so [`delay_load_hook`] loads System32's.
#[cfg(windows)]
static WINDOWS_COPY_BESIDE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether a delay-loaded DLL's name is Direct3D 12's (`d3d12.dll`, in any case).
#[cfg(windows)]
fn is_d3d12(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"d3d12.dll")
}

/// Whether [`delay_load_hook`] loads the DLL itself: Direct3D 12's, at its
/// pre-load notification, where a copy of Windows' own lies beside the program.
#[cfg(windows)]
fn loads_system32s(notify: u32, name: &[u8], windows_copy_beside: bool) -> bool {
    windows_copy_beside && notify == DLI_NOTE_PRE_LOAD_LIBRARY && is_d3d12(name)
}

/// The file version of a copy of Windows' own `d3d12.dll`: a version resource
/// in Windows' numbering (10.x) and from "Microsoft Corporation". `None` for
/// anything else, such as vkd3d-proton's `d3d12.dll`, which Wine setups put
/// beside the program on purpose, or a wrapper.
#[cfg(windows)]
fn windows_d3d12_version(dll: &[u8]) -> Option<[u32; 4]> {
    let signature = 0xFEEF_04BD_u32.to_le_bytes();
    let at = dll.windows(4).position(|w| w == signature)?;
    let word = |o: usize| Some(u32::from_le_bytes(dll.get(at + o..at + o + 4)?.try_into().ok()?));
    let (most, least) = (word(8)?, word(12)?);
    let company: Vec<u8> = "Microsoft Corporation".encode_utf16().flat_map(u16::to_le_bytes).collect();
    (most >> 16 == 10 && memchr::memmem::find(dll, &company).is_some())
        .then_some([most >> 16, most & 0xffff, least >> 16, least & 0xffff])
}

/// Called by the delay-load helper (build.rs's `/DELAYLOAD:d3d12.dll`) before
/// it loads a DLL. The helper's own search looks in the program's folder
/// first, and a game folder holding Windows 10 2004's `D3D12.dll`
/// (10.0.19041.423) kept Direct3D 12 at shader model 6.5 on Windows 11 with an
/// RTX 5060, deaf to `D3D12SDKVersion` and to Microsoft's newer runtime beside
/// it, so the start was refused (#1035). So where a copy of Windows' own lies
/// there, `d3d12.dll` is System32's. Anything else is left to the helper, as
/// before: a `d3d12.dll` there that is not Windows' (vkd3d-proton under Wine, a
/// wrapper) is loaded as it was. Null: the helper loads as it would.
///
/// # Safety
///
/// `info` is the helper's own record, valid for the call.
#[cfg(windows)]
unsafe extern "system" fn delay_load_hook(notify: u32, info: *const DelayLoadInfo) -> *mut std::ffi::c_void {
    if info.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: the helper's record; its DLL name is a NUL-terminated string.
    let dll = unsafe { (*info).dll };
    if dll.is_null() {
        return std::ptr::null_mut();
    }
    let name = unsafe { std::ffi::CStr::from_ptr(dll) }.to_bytes();
    let beside = WINDOWS_COPY_BESIDE.load(std::sync::atomic::Ordering::Relaxed);
    if !loads_system32s(notify, name, beside) {
        return std::ptr::null_mut();
    }
    system32_d3d12()
}

/// Windows' own `d3d12.dll`, from System32 only; null where it cannot be loaded
/// (the helper then loads as it would).
#[cfg(windows)]
fn system32_d3d12() -> *mut std::ffi::c_void {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(name: *const u16, file: *mut std::ffi::c_void, flags: u32) -> *mut std::ffi::c_void;
    }
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x800;
    let name: Vec<u16> = "d3d12.dll".encode_utf16().chain([0]).collect();
    // SAFETY: a NUL-terminated name, looked for in System32 only.
    unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) }
}

/// The delay-load helper's notification hook (delayimp.h's
/// `__pfnDliNotifyHook2`): this definition stands in for delayimp.lib's empty
/// one, as delayimp.h allows.
#[cfg(windows)]
#[unsafe(no_mangle)]
#[used]
#[allow(non_upper_case_globals)]
pub static __pfnDliNotifyHook2: Option<unsafe extern "system" fn(u32, *const DelayLoadInfo) -> *mut std::ffi::c_void> =
    Some(delay_load_hook);

/// Looks at a `d3d12.dll` beside this program before Direct3D 12 is loaded. A
/// copy of Windows' own is set aside for System32's ([`delay_load_hook`]), and
/// that is said; anything else there is loaded as before, unsaid.
#[cfg(windows)]
fn check_d3d12_beside() {
    let Some(beside) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("d3d12.dll"))) else {
        return;
    };
    let Some(v) = std::fs::read(&beside).ok().as_deref().and_then(windows_d3d12_version) else {
        return;
    };
    WINDOWS_COPY_BESIDE.store(true, std::sync::atomic::Ordering::Relaxed);
    println!(
        "{} is a copy of Windows' own Direct3D 12 ({}.{}.{}.{}): not used, Windows' own from System32 is. \
         Loaded from there, an older one held the shader model at 6.5, and even this PC's own failed; \
         it can be deleted.",
        beside.display(),
        v[0],
        v[1],
        v[2],
        v[3]
    );
}

#[derive(Parser)]
#[command(
    name = "victory",
    version,
    about = "Run an Xbox Series title natively on Windows"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

// Parsed once at start: the size of its largest variant does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Command {
    /// Summarise one PE image: headers, sections, imports, TLS, build id.
    Inspect {
        file: PathBuf,
        /// List every imported function.
        #[arg(long)]
        imports: bool,
        /// List every exported function.
        #[arg(long)]
        exports: bool,
    },
    /// Aggregate the imports of every PE image under the given paths and
    /// show which ones our runtime covers. Defaults to the configured
    /// game and test-title directories.
    Census {
        paths: Vec<PathBuf>,
        /// Do not count host pass-through as covered.
        #[arg(long)]
        strict: bool,
        /// List every missing `dll!function`, most used first.
        #[arg(long)]
        missing: bool,
    },
    /// List the `dll!export` pairs an import library describes.
    LibExports {
        lib: PathBuf,
        /// List every export, not just per-DLL counts.
        #[arg(long)]
        list: bool,
    },
    /// Find shader containers in files or directories (also inside engine
    /// archives, if uncompressed) and report their layout.
    ShaderInfo {
        paths: Vec<PathBuf>,
        /// Print one line per container found.
        #[arg(long)]
        verbose: bool,
        /// Also list the decoded native instructions (implies --verbose).
        #[arg(long)]
        disasm: bool,
    },
    /// Run every shader found (containers, SGD5 files) through the
    /// translator and report what it cannot handle yet.
    Translate {
        paths: Vec<PathBuf>,
        /// Check emitted DXIL with dxil.dll's validator (`VICTORY_DXIL`,
        /// else the newest Windows SDK's).
        #[arg(long)]
        validate: bool,
        /// Also create a host D3D12 pipeline for each emitted shader.
        #[arg(long)]
        pipelines: bool,
        /// Print one line per program and outcome.
        #[arg(long)]
        list: bool,
        /// Positive worker count (defaults to every logical core).
        #[arg(long)]
        jobs: Option<NonZeroUsize>,
        /// Warm the run's shader cache: a file of shader hashes (the 16
        /// hex digits a run's log names a shader by, anywhere in a line);
        /// the containers with those hashes are translated into the
        /// cache and nothing else is done. Set `VICTORY_HOST_WAVE` and
        /// `VICTORY_VIEW_LIMIT` to what the run's log says of the host.
        #[arg(long)]
        warm: Option<PathBuf>,
    },
    /// Translate every shader found (as `translate` finds them) into the
    /// shader cache, so that no run has to: a few minutes, once per change
    /// of the translator.
    Shaders {
        paths: Vec<PathBuf>,
        /// Positive worker count (defaults to every logical core).
        #[arg(long)]
        jobs: Option<NonZeroUsize>,
    },
    /// Make the host pipelines of every pipeline the title ever created
    /// (runs with `VICTORY_PIPELINE_BOOK=1` write them down), so that the
    /// driver's cache on disk has them before a run needs one: once per change
    /// of the translator or the driver. Goes on where it was stopped. One that
    /// ended a process is left out (`warm-bad.txt`) until the translator, the
    /// driver or the card changes; `VICTORY_WARM_BAD=0` tries those again too.
    #[cfg(windows)]
    Warm {
        /// Processes at once (default: two thirds of the logical cores).
        #[arg(long)]
        jobs: Option<usize>,
        /// At most this many pipelines.
        #[arg(long)]
        limit: Option<usize>,
        /// Those made before too, and those that ended a process.
        #[arg(long)]
        again: bool,
        /// Only the pipelines earlier runs drew with.
        #[arg(long)]
        used: bool,
        /// (What the processes it starts are given.)
        #[arg(long, hide = true)]
        these: Option<String>,
    },
    /// Preload: `shaders` and then `warm` over the title's folder, and the
    /// pipelines a run makes while it loads stored in the pipeline library
    /// the runs start with; what they say is shown as they go (the F1 menu's "PRELOAD SHADERS" has the
    /// launcher do this before the title starts). A while, maybe long on
    /// slower hardware; an update of the translator or the driver needs it
    /// again. Stopped, it goes on where it was the next time.
    #[cfg(windows)]
    Preload {
        /// The title's folder (default: the configured game folder).
        paths: Vec<PathBuf>,
        /// Threads and processes for each of its steps, to leave the rest of
        /// the PC free (default: `VICTORY_PRELOAD_JOBS`, else each step's
        /// own: every core to translate, two thirds of them to make).
        #[arg(long)]
        jobs: Option<usize>,
        /// Only the pipelines earlier runs drew with. This is also the
        /// default when an earlier run has written a used-pipeline list.
        #[arg(long, conflicts_with = "all")]
        used: bool,
        /// Warm every known pipeline, even when a used-pipeline list exists.
        #[arg(long)]
        all: bool,
    },
    /// Delete the shaders and pipelines made so far from the cache (the F1
    /// menu's "CLEAR SHADER CACHE" has the launcher do this before the title
    /// starts again). The translated title, settings, saves and logs stay;
    /// shaders are made again as the game goes, or with `preload`.
    #[cfg(windows)]
    ClearShaders,
    /// Play: the title with this fork's settings, as a start with no
    /// command at all does (a double click on the program beside the
    /// title's `game_scarlett_master.exe`). F1 in the game is the settings
    /// menu, F3 the stats panel.
    #[cfg(windows)]
    Play(play::Play),
    /// Fetch NVIDIA's DLSS and frame generation files from NVIDIA's GitHub
    /// (about 70 MB) to where `play` looks for them.
    #[cfg(windows)]
    GetDlss,
    /// Fetch AMD's FSR 3 frame generation files from AMD's GitHub (about
    /// 30 MB) to where `play` looks for them: frame generation on cards
    /// without DLSS frame generation.
    #[cfg(windows)]
    GetFsr,
    /// Fetch Microsoft's newer Direct3D 12 runtime (D3D12Core.dll, about
    /// 22 MB from nuget.org) into `D3D12` beside this program: Windows 10,
    /// whose own Direct3D 12 does not run the translated shaders. `play`
    /// does it by itself where it is needed.
    #[cfg(windows)]
    GetD3d12,
    /// Fetch MFG Unlocker (someone else's mod, github.com/dashdogy/MFG-Unlocker,
    /// about 5 MB): DLSS frame generation on RTX 20 and 30 cards, which NVIDIA
    /// does not support. `play` loads it with F1's MFG UNLOCKER on, and fetches
    /// it by itself then.
    #[cfg(windows)]
    GetMfg,
    /// Show the pads the game would read and, live, what each generic HID
    /// pad (a no-name USB pad and the like) sends: its button numbers, for
    /// `VICTORY_PAD_BUTTONS` in `victory-settings.txt`, its sticks and hat,
    /// and the console pad's buttons they make.
    #[cfg(windows)]
    Pads {
        /// How long to watch, in seconds.
        #[arg(long, default_value_t = 60)]
        seconds: u64,
    },
    /// Print the highest shader model the card the game runs on runs here
    /// (`play` asks it in a process of its own).
    #[cfg(windows)]
    #[command(hide = true)]
    ShaderModel,
    /// Prepare, map and bind a title executable; with --execute, run it.
    Run {
        exe: PathBuf,
        /// What unimplemented imports do when called.
        #[arg(long, value_enum, default_value_t = Unimplemented::Trap)]
        unimplemented: Unimplemented,
        /// Disable host pass-through (everything must be implemented by us).
        #[arg(long)]
        strict: bool,
        /// Actually start the title. Without it, stop after binding.
        #[arg(long)]
        execute: bool,
        /// The console model the title sees (device type, memory).
        #[arg(long, value_enum, default_value_t = Console::SeriesX)]
        console: Console,
        /// Arguments for the title, after `--` (it reads the whole command
        /// line; a title that relaunches itself passes some).
        #[arg(last = true)]
        title_args: Vec<String>,
    },
    /// Run a captured frame's GPU work again (diagnostics builds; see
    /// docs/replay.md).
    #[cfg(all(windows, feature = "diagnostics"))]
    Replay(replay::Replay),
    /// Show the resolved configuration and check it.
    Config,
    /// Check NVIDIA Streamline, DLSS and DLSS Frame Generation on this PC
    /// without the title (`VICTORY_STREAMLINE_DIR`, `VICTORY_DLSS_MODE`,
    /// `VICTORY_DLSS_PRESET`): what loads and what this GPU supports; with
    /// --device, the host device handed over and DLSS run three times on
    /// stand-in textures; with --present too, three seconds of presents with
    /// frame generation in a window of ours.
    #[cfg(windows)]
    UpscalerCheck {
        /// Validate deterministic SR input/output and measure synchronized host latency.
        #[arg(long, conflicts_with_all = ["present", "validate_framegen"])]
        validate: bool,
        /// Strict initialized FG probe; checks SDK frame counts, not physical scanout.
        #[arg(long, conflicts_with = "present")]
        validate_framegen: bool,
        /// Feed actual SR output into the FG probe (static synthetic fixture).
        #[arg(long, requires = "validate_framegen")]
        combined: bool,
        /// Exercise off/on, resize and swap-chain recreation in the FG probe.
        #[arg(long, requires = "validate_framegen")]
        lifecycle: bool,
        /// Base presents per FG phase, including 10 warm-up frames.
        #[arg(long, default_value_t = 90, requires = "validate_framegen", value_parser = clap::value_parser!(u32).range(30..=18000))]
        frames: u32,
        /// Seconds the FG probe keeps warming up for its window to be focused
        /// (DLSS-G makes no frames otherwise; click the window if Windows keeps it behind).
        #[arg(long, default_value_t = 20, requires = "validate_framegen", value_parser = clap::value_parser!(u32).range(0..=300))]
        focus_wait: u32,
        /// Evaluation count for --validate (3 warm-up evaluations, then measurements).
        #[arg(long, default_value_t = 12, requires = "validate", value_parser = clap::value_parser!(u32).range(4..=48))]
        iterations: u32,
        /// The output size, `<width>x<height>`.
        #[arg(long, default_value = "2560x1440")]
        output: String,
        /// Make the host device and run DLSS on it.
        #[arg(long)]
        device: bool,
        /// Present for three seconds with frame generation (with --device).
        #[arg(long)]
        present: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Unimplemented {
    Trap,
    Zero,
}

#[derive(Clone, Copy, ValueEnum)]
enum Console {
    SeriesX,
    SeriesS,
}

fn main() -> Result<()> {
    #[cfg(windows)]
    match_d3d12_core();
    #[cfg(windows)]
    check_d3d12_beside();
    // Before anything else can take the address space it needs.
    #[cfg(windows)]
    victory_hle::reserve_upload_space();
    #[cfg(windows)]
    victory_hle::modules::xmem::reserve_title_spare();
    // The audio recorder `run` starts for `VICTORY_AUDIO_CAPTURE`.
    #[cfg(all(windows, feature = "diagnostics"))]
    if std::env::var_os("VICTORY_AUDIO_CAPTURE").is_some() {
        victory_core::logging::init("info");
        if victory_hle::modules::audio::capture::child() {
            return Ok(());
        }
    }
    // Started with nothing after its name (a double click): play.
    let bare = std::env::args_os().len() == 1;
    let cli = if bare && cfg!(windows) { Cli::parse_from(["victory", "play"]) } else { Cli::parse() };
    // Play puts its settings into the environment and names its log file
    // before anything else is set up.
    #[cfg(windows)]
    if let Command::Play(options) = &cli.command {
        // (Read before `prepare` clears the `VICTORY_...` variables: the menu's restart sets it.)
        let preload = options.preload || std::env::var_os("VICTORY_PRELOAD").is_some_and(|v| v == "1");
        let clear = std::env::var_os("VICTORY_CLEAR_SHADERS").is_some_and(|v| v == "1");
        let named_cache = std::env::var_os("VICTORY_CACHE_DIR").is_some();
        let done = play::prepare(options).and_then(|ready| {
            // Shaders of an earlier translator are never read again: deleted (and the preload makes them).
            play::clear_stale_shaders(named_cache);
            // Not clearing is said and the start goes on: the game makes what it finds missing.
            if clear && let Err(e) = play::clear_shaders() {
                println!("The shader cache was not cleared: {e:#}. Starting the game.");
            }
            // An explicit request also runs when the automatic preload already completed.
            // (After the clearing above: a cache left without made pipelines is preloaded as well, #4176.)
            let mark = play::preload_needed(&ready);
            if preload || mark.is_some() {
                play::preload(&ready.exe, mark.as_deref());
            }
            victory_core::logging::init("info");
            // F1's MFG UNLOCKER: the mod, before the layer makes its device or loads Streamline.
            play::load_mfg();
            // Other mods, each in its own place: after MFG's slot, before the title runs.
            play::load_mods();
            let console = if ready.series_s { Console::SeriesS } else { Console::SeriesX };
            run::run(&ready.exe, Unimplemented::Trap, false, true, console)
        });
        if let Err(e) = &done
            && bare
        {
            eprintln!("Error: {e:#}");
            play::hold_window();
        }
        return done;
    }
    // Their shader cache key and pipelines must be the ones a start uses,
    // and standalone shaders/warm/preload clear stale translator artifacts and
    // stamp `translator.txt` so the next `victory play` keeps what they built.
    #[cfg(windows)]
    if matches!(cli.command, Command::Shaders { .. } | Command::Warm { .. } | Command::Preload { .. }) {
        let named_cache = std::env::var_os("VICTORY_CACHE_DIR").is_some();
        play::apply_defaults();
        if !matches!(cli.command, Command::Warm { these: Some(_), .. }) {
            play::clear_stale_shaders(named_cache);
        }
    }
    victory_core::logging::init("info");
    match cli.command {
        Command::Inspect {
            file,
            imports,
            exports,
        } => inspect::run(&file, imports, exports),
        Command::Census {
            paths,
            strict,
            missing,
        } => census::run(paths, strict, missing),
        Command::LibExports { lib, list } => inspect::lib_exports(&lib, list),
        Command::ShaderInfo {
            paths,
            verbose,
            disasm,
        } => shader::run(paths, verbose || disasm, disasm),
        Command::Translate {
            paths,
            validate,
            pipelines,
            list,
            jobs,
            warm,
        } => {
            // `VICTORY_VIEW_LIMIT=<null slot>`: translate as on a host whose view heap is capped
            if let Some(n) = std::env::var("VICTORY_VIEW_LIMIT").ok().and_then(|v| v.parse().ok()) {
                victory_shader::emit::set_view_heap_limit(n);
            }
            // `VICTORY_HOST_WAVE=32`: translate as for a GPU whose waves are at most 32 lanes
            if let Some(n) = std::env::var("VICTORY_HOST_WAVE").ok().and_then(|v| v.parse().ok()) {
                victory_shader::emit::set_host_max_wave(n);
            }
            let jobs = jobs.map(NonZeroUsize::get);
            if let Some(file) = warm {
                return translate::warm(paths, &file, jobs);
            }
            translate::run(paths, validate, pipelines, list, jobs)
        }
        Command::Shaders { paths, jobs } => {
            translate::precompile(paths, jobs.map(NonZeroUsize::get))
        }
        #[cfg(windows)]
        Command::Warm { jobs, limit, again, used, these } => warm::run(jobs, limit, again, used, these),
        #[cfg(windows)]
        Command::Preload { paths, jobs, used, all } => {
            // The launcher and the F1 menu's restart pass it as a switch.
            let jobs = jobs
                .or_else(|| std::env::var("VICTORY_PRELOAD_JOBS").ok()?.trim().parse().ok())
                .filter(|&n| n > 0);
            if let Some(n) = jobs {
                println!("Preloading on {n} threads at a time (VICTORY_PRELOAD_JOBS / --jobs).");
            }
            play::explain_preload();
            translate::precompile(paths, jobs)?;
            let recorded = warm::used_pipelines_recorded()?;
            let used = preload_used(used, all, recorded);
            println!(
                "Pipeline warm-up: {}",
                if used {
                    "only pipelines used by earlier runs (--all warms every known pipeline)"
                } else if recorded {
                    "every known pipeline (--all)"
                } else {
                    "every known pipeline (no earlier run left a list of enough pipelines; --used skips the full warm-up)"
                }
            );
            warm::run(jobs, None, false, used, None)?;
            warm::into_library(jobs)
        }
        #[cfg(windows)]
        Command::ClearShaders => play::clear_shaders(),
        #[cfg(windows)]
        Command::Play(_) => unreachable!("handled above"),
        #[cfg(windows)]
        Command::GetDlss => play::get_dlss(),
        #[cfg(windows)]
        Command::GetFsr => play::get_fsr(),
        #[cfg(windows)]
        Command::GetD3d12 => play::get_d3d12(),
        #[cfg(windows)]
        Command::GetMfg => play::get_mfg(),
        #[cfg(windows)]
        Command::Pads { seconds } => {
            play::pad_settings();
            victory_hle::modules::gameinput::monitor_pads(seconds);
            Ok(())
        }
        #[cfg(windows)]
        Command::ShaderModel => {
            // The card asked: the game's (`victory play` reads the last line, the model).
            if let Some(card) = victory_hle::streamline::adapter_name() {
                println!("card {card}");
            }
            let model = victory_hle::streamline::highest_shader_model();
            if let Some(core) = victory_hle::streamline::d3d12_core_path() {
                println!("runtime {}", core.display());
            }
            match model {
                Some((major, minor)) => println!("{major}.{minor}"),
                None => println!("none"),
            }
            Ok(())
        }
        Command::Run {
            exe,
            unimplemented,
            strict,
            execute,
            console,
            title_args,
        } => {
            victory_hle::runtime::set_title_args(title_args);
            // MFG Unlocker named by the script launcher (`play-nvidia.ps1 -ForceMfg` sets
            // VICTORY_MFG_UNLOCKER_DLL), loaded as `play` loads it: before the device and Streamline.
            // MFG Unlocker when the F1 menu (or victory-settings.txt) turned it on: `victory play`
            // names the DLL itself in `VICTORY_MFG_UNLOCKER_DLL`, while this path — what
            // scripts\play-nvidia.ps1 and the Steam program that runs it use — only ever set
            // `VICTORY_MFG_UNLOCKER=1`, so the mod was on in the settings and never loaded in the
            // game. Only a start that runs the title loads it (`victory run` without `--execute`
            // binds the image and stops).
            // (A DLL the launcher names wins: one MFG Unlocker, not two.)
            #[cfg(windows)]
            if execute {
                if std::env::var_os("VICTORY_MFG_UNLOCKER_DLL").is_some_and(|v| !v.is_empty()) {
                    play::load_mfg();
                } else {
                    play::load_mfg_from_menu();
                }
            }
            // The mods folder is every path's, not only play's: a script that runs the
            // title directly loads the same DLLs.
            play::load_mods();
            run::run(&exe, unimplemented, strict, execute, console)
        }
        #[cfg(all(windows, feature = "diagnostics"))]
        Command::Replay(options) => replay::run(options),
        Command::Config => show_config(),
        #[cfg(windows)]
        Command::UpscalerCheck { output, device, present, validate, iterations, validate_framegen, lifecycle, frames, focus_wait, combined } => {
            let size = output
                .split_once(['x', 'X'])
                .and_then(|(w, h)| Some([w.trim().parse().ok()?, h.trim().parse().ok()?]))
                .ok_or_else(|| anyhow::anyhow!("--output {output}: not <width>x<height>"))?;
            let lines = if combined {
                victory_hle::streamline::combined_check(size, frames, lifecycle, focus_wait).map_err(anyhow::Error::msg)?
            } else if validate_framegen {
                victory_hle::streamline::framegen_check(size, frames, lifecycle, focus_wait).map_err(anyhow::Error::msg)?
            } else if validate {
                victory_hle::streamline::verified_check(size, iterations).map_err(anyhow::Error::msg)?
            } else {
                victory_hle::streamline::check(size, device || present, present)
            };
            for line in lines {
                println!("{line}");
            }
            Ok(())
        }
    }
}

fn show_config() -> Result<()> {
    let cfg = victory_core::Config::load()?;
    let status = |p: &Option<PathBuf>| match p {
        Some(p) if p.exists() => format!("{}", p.display()),
        Some(p) => format!("{}  (does not exist)", p.display()),
        None => "(not set)".to_owned(),
    };
    println!(
        "config file : {}",
        cfg.source
            .as_ref()
            .map_or("(none)".into(), |p| p.display().to_string())
    );
    println!("game_dir    : {}", status(&cfg.game_dir));
    println!("cache_dir   : {}", cfg.cache_dir.display());
    println!("data_dir    : {}", cfg.data_dir.display());
    for t in &cfg.test_titles {
        println!("test_title  : {}", status(&Some(t.clone())));
    }
    report_policy_violations(
        cfg.game_dir
            .iter()
            .chain(&cfg.test_titles)
            .chain([&cfg.cache_dir, &cfg.data_dir]),
        |line| println!("{line}"),
    )
}

fn report_policy_violations<P: AsRef<Path>>(
    paths: impl IntoIterator<Item = P>,
    mut report: impl FnMut(&str),
) -> Result<()> {
    let mut violations = 0;
    for path in paths {
        if let Err(e) = victory_core::ensure_outside_repo(path.as_ref()) {
            report(&format!("POLICY VIOLATION: {e}"));
            violations += 1;
        }
    }
    anyhow::ensure!(
        violations == 0,
        "configuration has {violations} policy violation(s)"
    );
    Ok(())
}

#[cfg(windows)]
fn preload_used(requested: bool, all: bool, recorded: bool) -> bool {
    !all && (requested || recorded)
}

/// Paths given on the command line, or the configured game + test titles.
pub(crate) fn default_paths(paths: Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    if !paths.is_empty() {
        return Ok(paths);
    }
    let cfg = victory_core::Config::load()?;
    let all: Vec<PathBuf> = cfg.game_dir.into_iter().chain(cfg.test_titles).collect();
    anyhow::ensure!(
        !all.is_empty(),
        "no paths given and none configured (see victory.example.toml)"
    );
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::{Cli, Command};
    use clap::Parser;

    const SHADER_COMMANDS: &[&[&str]] = &[
        &["translate", "synthetic-input"],
        &["translate", "synthetic-input", "--warm", "synthetic-hashes"],
        &["shaders", "synthetic-input"],
    ];

    fn parse_shader_jobs(args: &[&str], job_args: &[&str]) -> Result<Option<usize>, clap::Error> {
        let cli = Cli::try_parse_from(
            std::iter::once("victory")
                .chain(args.iter().copied())
                .chain(job_args.iter().copied()),
        )?;
        match cli.command {
            Command::Translate { jobs, .. } | Command::Shaders { jobs, .. } => {
                Ok(jobs.map(usize::from))
            }
            _ => unreachable!("expected a shader command"),
        }
    }

    #[test]
    fn shader_jobs_reject_zero() {
        let mut accepted = Vec::new();
        for args in SHADER_COMMANDS {
            match parse_shader_jobs(args, &["--jobs", "0"]) {
                Ok(jobs) => accepted.push((args, jobs)),
                Err(error) => {
                    assert_eq!(error.exit_code(), 2, "{args:?}: {error}");
                    assert!(error.to_string().contains("--jobs"), "{error}");
                }
            }
        }
        assert!(accepted.is_empty(), "accepted --jobs 0: {accepted:?}");
    }

    #[test]
    fn shader_jobs_reject_negative_and_overflow() {
        let overflow = format!("{}0", usize::MAX);
        for args in SHADER_COMMANDS {
            for job_args in [&["--jobs=-1"][..], &["--jobs", &overflow]] {
                let error = parse_shader_jobs(args, job_args).expect_err("invalid worker count");
                assert_eq!(error.exit_code(), 2, "{args:?} {job_args:?}: {error}");
                assert!(error.to_string().contains("--jobs"), "{error}");
            }
            assert!(parse_shader_jobs(args, &["--jobs", "-1"]).is_err());
        }
    }

    #[test]
    fn shader_jobs_preserve_positive_values_and_defaults() {
        let maximum = usize::MAX.to_string();
        for args in SHADER_COMMANDS {
            assert_eq!(parse_shader_jobs(args, &[]).unwrap(), None, "{args:?}");
            for (value, expected) in [("1", 1), ("4", 4), (maximum.as_str(), usize::MAX)] {
                assert_eq!(
                    parse_shader_jobs(args, &["--jobs", value]).unwrap(),
                    Some(expected),
                    "{args:?}"
                );
            }
        }
    }

    use std::path::Path;

    #[test]
    fn config_policy_reports_all_violations() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let paths = [root.join("cache"), root.join("data")];
        let mut lines = Vec::new();
        let error = super::report_policy_violations(&paths, |line| {
            lines.push(line.to_owned());
        })
        .unwrap_err();

        assert_eq!(lines.len(), 2);
        assert!(lines
            .iter()
            .all(|line| line.starts_with("POLICY VIOLATION: ")));
        assert!(error.to_string().contains('2'));
    }

    #[test]
    fn config_policy_accepts_outside_paths() {
        let outside = std::env::temp_dir().join("victory-config-policy-outside");
        let mut lines = Vec::new();
        super::report_policy_violations([&outside], |line| lines.push(line.to_owned())).unwrap();
        assert!(lines.is_empty());
    }

    /// Real Windows is not Wine, so the Direct3D 12 check still runs here.
    #[test]
    fn windows_is_not_wine() {
        assert!(!super::on_wine());
    }

    /// A D3D12Core.dll's VS_FIXEDFILEINFO: signature, structure version, then
    /// the file version's high and low words (1.620.2.0 here).
    fn core_bytes(major: u32, minor: u32) -> Vec<u8> {
        let mut b = vec![0u8; 40];
        for w in [0xFEEF_04BD_u32, 0x0001_0000, (major << 16) | minor, 2 << 16] {
            b.extend_from_slice(&w.to_le_bytes());
        }
        b.extend_from_slice(&[0u8; 16]);
        b
    }

    #[test]
    fn agility_versions_are_read_from_the_file() {
        assert_eq!(super::agility_version(&core_bytes(1, 620)), Some(620));
        assert_eq!(super::agility_version(&core_bytes(1, 614)), Some(614));
        // Windows' own D3D12Core.dll (10.0.x) and files without the structure are not one.
        assert_eq!(super::agility_version(&core_bytes(10, 0)), None);
        assert_eq!(super::agility_version(&[0u8; 64]), None);
        assert_eq!(super::agility_version(&core_bytes(1, 620)[..48]), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_own_runtime_tells_its_version() {
        let system = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap();
        if let Ok(dll) = std::fs::read(system.join("System32").join("D3D12Core.dll")) {
            let v = super::exported_sdk_version(&dll).expect("System32's D3D12Core.dll exports D3D12SDKVersion");
            // Older Windows runtimes may export versions below 4.
            assert_eq!(super::os_runtime(), v.min(614));
        }
        assert_eq!(super::exported_sdk_version(&[0u8; 64]), None);
        assert_eq!(super::exported_sdk_version(b"MZ"), None);
    }

    /// A copy of Windows' own Direct3D 12 beside the program is set aside for
    /// System32's (#1035); a `d3d12.dll` there that is not Windows' (vkd3d-proton
    /// under Wine, a wrapper), other DLLs and other notifications are left to the
    /// delay-load helper, as before.
    #[cfg(windows)]
    #[test]
    fn a_copy_of_windows_own_direct3d_12_is_set_aside_for_system32s() {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetModuleFileNameW(module: *mut std::ffi::c_void, name: *mut u16, size: u32) -> u32;
        }
        let pre = super::DLI_NOTE_PRE_LOAD_LIBRARY;
        assert!(super::loads_system32s(pre, b"D3D12.dll", true) && super::loads_system32s(pre, b"d3d12.dll", true));
        assert!(!super::loads_system32s(pre, b"d3d12.dll", false), "nothing beside it, or not Windows' own");
        assert!(!super::loads_system32s(pre, b"dxgi.dll", true) && !super::loads_system32s(pre, b"D3D12Core.dll", true));
        assert!(!super::loads_system32s(0, b"d3d12.dll", true), "dliStartProcessing is not a load");

        // Windows' own file reads as one; a version resource of its numbering
        // without Microsoft's name, Microsoft's name in another numbering, and
        // no version resource do not.
        let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let own = std::fs::read(system.join("d3d12.dll")).unwrap();
        assert_eq!(super::windows_d3d12_version(&own).map(|v| v[0]), Some(10));
        let fixed = |v: [u32; 4]| -> Vec<u8> {
            let mut b = vec![0u8; 40];
            for w in [0xFEEF_04BD_u32, 0x0001_0000, (v[0] << 16) | v[1], (v[2] << 16) | v[3]] {
                b.extend_from_slice(&w.to_le_bytes());
            }
            b.extend_from_slice(&[0u8; 16]);
            b
        };
        let company: Vec<u8> = "Microsoft Corporation".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let windows_10_2004 = [fixed([10, 0, 19041, 423]), company.clone()].concat();
        assert_eq!(super::windows_d3d12_version(&windows_10_2004), Some([10, 0, 19041, 423]));
        assert_eq!(super::windows_d3d12_version(&fixed([10, 0, 19041, 423])), None);
        assert_eq!(super::windows_d3d12_version(&[fixed([2, 13, 0, 0]), company].concat()), None);
        assert_eq!(super::windows_d3d12_version(b"not a dll"), None);

        // and what the hook then loads is System32's
        let module = super::system32_d3d12();
        assert!(!module.is_null());
        let mut buf = [0u16; 1024];
        // SAFETY: a loaded module, its file name into a buffer of the given size.
        let len = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) } as usize;
        let path = String::from_utf16_lossy(&buf[..len]).to_ascii_lowercase();
        assert_eq!(path, system.join("d3d12.dll").to_string_lossy().to_ascii_lowercase());
    }

    #[cfg(windows)]
    #[test]
    fn preload_prefers_used_pipelines_once_a_list_exists() {
        assert!(!super::preload_used(false, false, false));
        assert!(super::preload_used(false, false, true));
        assert!(super::preload_used(true, false, false));
        assert!(!super::preload_used(false, true, true));
        assert!(!super::preload_used(true, true, true));
    }

    #[cfg(windows)]
    #[test]
    fn preload_used_and_all_are_mutually_exclusive() {
        use clap::Parser;

        assert!(super::Cli::try_parse_from(["victory", "preload", "--used", "--all"]).is_err());
    }

}
