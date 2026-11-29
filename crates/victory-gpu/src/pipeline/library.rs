//! Compiled host pipelines kept on disk, and the title pipelines worth
//! starting early (decision 0007, "Pipeline cache").
//!
//! 1. Every host pipeline goes into the host's pipeline library, named by
//!    a hash of all that its host description holds (the translated
//!    shaders' code, which changes when a translation does, our root
//!    signature, the graphics state). The library is saved under the cache
//!    folder for the active adapter. The host still checks compatibility
//!    with the adapter, driver and pipeline descriptions.
//! 2. The title pipelines a run drew or dispatched with are listed by a key
//!    known when the title creates them (their shader containers and
//!    graphics state); the next run hands those to the workers at
//!    creation, during loading.
//!
//! Library calls overlap: the host documents the library as safe to use
//! from several threads ("The pipeline library is thread-safe to use, and
//! will internally synchronize as necessary", `CreatePipelineLibrary`,
//! Thread Safety), with one exception kept here: two loads of the same
//! pipeline are made one after the other ([`same_name`]). Under one lock of
//! ours for every call, the eight workers made pipelines one at a time:
//! 87 to 96 of 110 looks at each worker found it waiting for that lock
//! (run 49), and an earlier run's 2,300 pipelines, all in the library, were
//! still being loaded 46 s into the opening cutscene.
//! `VICTORY_LIBRARY_LOCK=1`: one call at a time, as before.
//!
//! The library's file is mapped, not read into memory ([`Blob`]): the host
//! keeps pointing into the bytes it was made from for as long as it lives,
//! and read into a buffer they were 1,352 MB of the process's own memory
//! for the whole run (run 60), all of it in physical memory. Mapped, the
//! pages are the file's: only those the host reads are in memory, and the
//! system can drop them without writing them anywhere. A save writes the
//! new library through a mapping of the new file in the same way (a buffer
//! of the library's size was made, filled and written out at each save).
//! `VICTORY_LIBRARY_MAP=0`: read and written through buffers, as before.
//!
//! The mapped file's handle stays open for as long as the mapping lives
//! ([`holds`]). A save renames the new library over the file this run has
//! mapped, and with the handle closed Windows then gives up the old file's
//! contents: every page of the mapping that is not in memory at that
//! moment, or leaves memory later (the trim below, or Windows taking pages
//! back), reads as zeros from then on. The host's library reads such pages
//! as stored pipelines; the driver, handed a pipeline of zeros, removes the
//! device with DXGI_ERROR_DRIVER_INTERNAL_ERROR (runs 72, 73 and 82, each
//! within 5 ms of the first library call after a save and a trim; and the
//! library run 77 saved from such pages was refused by run 78). Measured
//! with a 64 MB file written past the system's cache, mapped and replaced:
//! 16,352 of 16,384 pages read zeros with the handle closed, none with it
//! open (the test below). `VICTORY_LIBRARY_HANDLE=0`: closed, as before.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock, RwLock};

use windows::Win32::Graphics::Direct3D12::*;
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory2, DXGI_ADAPTER_DESC1, DXGI_ADAPTER_FLAG_SOFTWARE, DXGI_CREATE_FACTORY_FLAGS, IDXGIAdapter1, IDXGIFactory4,
};
use windows::core::{HSTRING, Interface, PCWSTR};

static DIR: OnceLock<PathBuf> = OnceLock::new();

/// Sets the shared list directory and the root for adapter libraries.
pub fn use_pipeline_cache(dir: PathBuf) {
    let _ = DIR.set(dir);
}

/// The folder the library is kept in.
pub(super) fn folder() -> Option<PathBuf> {
    DIR.get().cloned()
}

/// The shared library folder configured by `VICTORY_LIBRARY_DIR`, if set
/// and non-empty.
fn shared_library_dir() -> Option<&'static std::path::Path> {
    static SHARED: OnceLock<Option<PathBuf>> = OnceLock::new();
    SHARED
        .get_or_init(|| std::env::var_os("VICTORY_LIBRARY_DIR").filter(|v| !v.is_empty()).map(PathBuf::from))
        .as_deref()
}

/// The folder of the library's file itself: `VICTORY_LIBRARY_DIR`, so that
/// runs with different cache folders share one library and pay for each
/// driver compile once (each folder made the same 1,300 slow pipelines
/// again, about 14 minutes). The early and slow lists stay per folder.
/// Two runs that both save keep the last one's library: the host cannot
/// list or merge another library's pipelines.
fn library_dir() -> Option<PathBuf> {
    shared_library_dir().map(PathBuf::from).or_else(folder)
}

/// The lock a run holds on [`LOCK_FILE`] in `dir` while it writes the
/// library's file there, so that two runs sharing it do not write one
/// temporary file at once. Tried for `wait`; `None` if another run still
/// holds it.
fn writer(dir: &std::path::Path, wait: std::time::Duration) -> Option<std::fs::File> {
    let file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(LOCK_FILE)).ok()?;
    let began = std::time::Instant::now();
    loop {
        #[allow(clippy::incompatible_msrv)]
        match file.try_lock() {
            Ok(()) => return Some(file),
            Err(std::fs::TryLockError::WouldBlock) if began.elapsed() < wait => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(_) => return None,
        }
    }
}

/// Host pipelines created, loaded from the library, and title pipelines
/// started at creation, since the start.
pub(crate) static MADE: AtomicU64 = AtomicU64::new(0);
pub(crate) static LOADED: AtomicU64 = AtomicU64::new(0);
pub(crate) static EARLY: AtomicU64 = AtomicU64::new(0);
/// Time spent in the loads from the library and in the makes, in µs (for the log).
pub(crate) static LOAD_US: AtomicU64 = AtomicU64::new(0);
pub(crate) static MAKE_US: AtomicU64 = AtomicU64::new(0);
/// For the memory lines: the bytes of the library's file, kept in memory
/// while the library lives, and the bytes the last save wrote (a buffer of
/// that size is made, filled and written every time pipelines were added,
/// at most every 20 s).
pub(crate) static BLOB: AtomicU64 = AtomicU64::new(0);
pub(crate) static SAVED: AtomicU64 = AtomicU64::new(0);

/// Whether the library's file is mapped ([`Blob`]) and saved through a
/// mapping. On by default; `VICTORY_LIBRARY_MAP=0` uses buffers, as before.
fn mapped() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_LIBRARY_MAP").is_none_or(|v| v != "0"))
}

/// Whether the mapped library file's handle is kept open while it is
/// mapped (see the module's notes: without it a save in the same run turns
/// the mapping's pages into zeros as they leave memory). On by default;
/// `VICTORY_LIBRARY_HANDLE=0` closes it after mapping, as before.
fn holds() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_LIBRARY_HANDLE").is_none_or(|v| v != "0"))
}

/// A whole file mapped into memory: read-only (the library's file) or
/// writable (the file a save fills). Unmapped when dropped.
struct Mapped {
    at: windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS,
    len: usize,
    /// The file, for a mapping made by [`Mapped::open`] ([`holds`]): open
    /// until after the view is unmapped, so that the file a rename took
    /// the name from keeps its contents for the view.
    _file: Option<std::fs::File>,
}

impl Mapped {
    /// Maps `file` (`len` bytes, not zero) for reading, or for reading and
    /// writing.
    fn map(file: &std::fs::File, len: usize, write: bool) -> Option<Mapped> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Memory::{
            CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, MapViewOfFile, PAGE_READONLY, PAGE_READWRITE,
        };
        if len == 0 {
            return None;
        }
        // SAFETY: a file we hold open; the view keeps the file's pages
        // after the mapping object and the file are closed.
        let at = unsafe {
            let mapping = CreateFileMappingW(
                file.as_raw_handle(),
                std::ptr::null(),
                if write { PAGE_READWRITE } else { PAGE_READONLY },
                0,
                0,
                std::ptr::null(),
            );
            if mapping.is_null() {
                return None;
            }
            let at = MapViewOfFile(mapping, if write { FILE_MAP_WRITE } else { FILE_MAP_READ }, 0, 0, 0);
            CloseHandle(mapping);
            at
        };
        (!at.Value.is_null()).then_some(Mapped { at, len, _file: None })
    }

    /// The file at `path`, mapped for reading; `None` if it is not there,
    /// is empty or cannot be mapped.
    fn open(path: &std::path::Path) -> Option<Mapped> {
        Mapped::open_holding(path, holds())
    }

    /// As [`Mapped::open`]; `hold` says whether the file stays open with
    /// the mapping.
    fn open_holding(path: &std::path::Path, hold: bool) -> Option<Mapped> {
        // Opened as the standard library opens a file to read: others may
        // read, write, rename and delete it meanwhile, so a save still
        // renames the new library over this one.
        let file = std::fs::File::open(path).ok()?;
        let len = usize::try_from(file.metadata().ok()?.len()).ok()?;
        let mut mapped = Mapped::map(&file, len, false)?;
        if hold {
            mapped._file = Some(file);
        }
        Some(mapped)
    }

    /// A new file of `len` bytes at `path` (replacing what is there),
    /// mapped for writing.
    fn create(path: &std::path::Path, len: usize) -> Option<Mapped> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .ok()?;
        file.set_len(len as u64).ok()?;
        Mapped::map(&file, len, true)
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: the view holds `len` readable bytes until dropped.
        unsafe { std::slice::from_raw_parts(self.at.Value.cast(), self.len) }
    }

    /// Only for a view made by [`Mapped::create`].
    fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: a writable view of `len` bytes, ours alone.
        unsafe { std::slice::from_raw_parts_mut(self.at.Value.cast(), self.len) }
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        // SAFETY: our view.
        unsafe { windows_sys::Win32::System::Memory::UnmapViewOfFile(self.at) };
    }
}

/// The bytes a library is made from: the host reads them for as long as
/// the library lives, so they are kept beside it.
enum Blob {
    /// No file (an empty library).
    None,
    /// The file read into memory (`VICTORY_LIBRARY_MAP=0`, tests, or a file
    /// that could not be mapped).
    Held(Vec<u8>),
    /// The file itself, mapped.
    Mapped(Mapped),
}

impl Blob {
    /// Distinguishes a missing library from one present but unreadable.
    /// An empty file counts as present.
    fn read(path: &Path) -> std::io::Result<Option<Blob>> {
        if mapped()
            && let Some(file) = Mapped::open(path)
        {
            return Ok(Some(Blob::Mapped(file)));
        }
        match std::fs::read(path) {
            Ok(bytes) => Ok(Some(if bytes.is_empty() { Blob::None } else { Blob::Held(bytes) })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Blob::None => &[],
            Blob::Held(bytes) => bytes,
            Blob::Mapped(file) => file.bytes(),
        }
    }
}

/// The mapped library file's view (address, bytes; 0: not mapped), when a
/// pipeline was last loaded from the library (`crate::host::now_ms`), and
/// whether the view's pages were let go since ([`trim`]).
static VIEW: [std::sync::atomic::AtomicUsize; 2] = [const { std::sync::atomic::AtomicUsize::new(0) }; 2];
static LOADED_AT: AtomicU64 = AtomicU64::new(0);
static TRIMMED: AtomicBool = AtomicBool::new(false);
/// The bytes of the view let go so far, for the memory line.
pub(crate) static TRIMMED_BYTES: AtomicU64 = AtomicU64::new(0);
/// When the view's pages were last let go (`crate::host::now_ms`), and how
/// often and when a save of this run last renamed a new library over the
/// mapped file: for [`removal_note`].
static TRIMMED_AT: AtomicU64 = AtomicU64::new(0);
static REPLACED: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// The library calls running now: thread, what (load, make, store,
/// serialise), the pipeline, and since when (`crate::host::now_us`).
static CALLS: Mutex<Vec<(u32, &'static str, String, u64)>> = Mutex::new(Vec::new());

thread_local! {
    /// The pipeline this thread is making (its shaders), for [`CALLS`].
    static LABEL: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    /// Whether the pipeline this thread makes has static samplers
    /// ([`with_static_samplers`]).
    static STATIC_SAMPLERS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The places of the static samplers of the pipeline this thread makes,
    /// where it may go into the library with them: part of its [`name`].
    static PLACES: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// The pipelines this thread makes while the guard lives have static
/// samplers (`samplers`): they are made, never loaded from or stored in the
/// library, unless their samplers hold the same places in every process
/// (`places`: those of `samplers::prime`, see `samplers::primed_places`),
/// or `VICTORY_LIBRARY_STATIC_SAMPLERS=1` keeps them all.
/// `VICTORY_LIBRARY_STATIC_SAMPLERS=0`: none of them, as before 2026-11-28.
///
/// Why: the card's driver (NVIDIA, 4070 SUPER) keeps static samplers in a
/// table of its own and puts their places in that table into the compiled
/// pipeline. A pipeline loaded from the library in another process keeps the
/// places of the process that stored it; where that process made other
/// static samplers first, they are other samplers. Measured
/// (`examples/lut3d_probe.rs`): a pipeline whose root signature has a point,
/// a linear and a trilinear sampler, stored, then loaded in a process that
/// made ten other static samplers before its own, sampled a 3D table
/// through the linear one unfiltered (every result a table entry); made in
/// that process instead, filtered. In the title, PS_CompositeNMB loaded so
/// read its colour-grading tables unfiltered: posterized light in steps of
/// 0.44 stops with green and magenta fringes (2026-11-26 runs; made in the
/// run, the image was smooth). Every loaded pipeline with static samplers
/// may read through another one's: other filters, address modes, levels
/// and comparisons.
/// shortcut: they are compiled every run, and the driver's cache on disk does
/// not always find them (an RTX 3060, driver 621.40: about 1,100 of them at
/// 2.2 s each, median, 4.5 minutes at 3.5 fps after every start). With the
/// samplers made first in one order (`samplers`), a sampler's place is its
/// line in the list in every process: loaded from the library, such a
/// pipeline reads through the samplers it was made with (`lut3d_probe`:
/// stored and loaded with the same ten samplers made first, every sample
/// filtered). Its places are in its name, so a list made again in another
/// order finds none of the pipelines stored before.
pub(crate) fn with_static_samplers(samplers: bool, places: Option<&[u32]>) -> StaticSamplers {
    let kept = samplers && static_samplers_kept().unwrap_or(places.is_some());
    let text = match places.filter(|_| kept) {
        Some(places) => format!("static samplers at {places:?}"),
        None => String::new(),
    };
    StaticSamplers(STATIC_SAMPLERS.replace(samplers && !kept), PLACES.replace(text))
}

/// While it lives, the pipelines this thread makes skip the library if they
/// have static samplers that may not go there ([`with_static_samplers`]);
/// the settings before it come back when it is dropped.
pub(crate) struct StaticSamplers(bool, String);

impl Drop for StaticSamplers {
    fn drop(&mut self) {
        STATIC_SAMPLERS.set(self.0);
        PLACES.replace(std::mem::take(&mut self.1));
    }
}

/// `VICTORY_LIBRARY_STATIC_SAMPLERS`: `1`, every pipeline with static
/// samplers is loaded from and stored in the library (as before 2026-11-26);
/// `0`, none is; unset (`None`), those whose samplers were primed are.
fn static_samplers_kept() -> Option<bool> {
    static ON: OnceLock<Option<bool>> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var("VICTORY_LIBRARY_STATIC_SAMPLERS").ok().map(|v| v.trim() == "1")
    })
}

/// Names the pipeline this thread makes next.
pub(crate) fn label(text: String) {
    LABEL.with(|l| *l.borrow_mut() = text);
}

/// A library call of this thread, listed in [`CALLS`] until dropped.
struct Call(u32, u64);

fn call(what: &'static str, name: &str) -> Call {
    let (thread, since) = (crate::host::thread_id(), crate::host::now_us());
    let label = LABEL.with(|l| l.borrow().clone());
    CALLS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((thread, what, format!("{name} {label}"), since));
    Call(thread, since)
}

impl Drop for Call {
    fn drop(&mut self) {
        CALLS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|c| (c.0, c.3) != (self.0, self.1));
    }
}

/// For the report when the host device is removed: the library calls
/// running at that moment, whether this run replaced the mapped file and
/// let its pages go, and how many pages of the mapping read as zeros now.
/// A library holds no page of zeros (the 259 MB one of run 83 has no run of
/// 2,048 zero bytes): each such page is one whose contents were lost (see
/// the module's notes), and a pipeline stored there is what the driver was
/// handed.
pub(crate) fn removal_note() -> String {
    use std::fmt::Write;
    let now = crate::host::now_us();
    let mut text = String::from("pipeline library: ");
    {
        let calls = CALLS.lock().unwrap_or_else(|e| e.into_inner());
        if calls.is_empty() {
            text.push_str("no call running");
        }
        for (i, (thread, what, name, since)) in calls.iter().enumerate() {
            let _ = write!(
                text,
                "{}{what} of {name} running for {:.1} ms on thread {thread}",
                if i == 0 { "" } else { ", " },
                now.saturating_sub(*since) as f64 / 1000.0
            );
        }
    }
    let (at, len) = (VIEW[0].load(Ordering::Relaxed), VIEW[1].load(Ordering::Relaxed));
    if at == 0 {
        text.push_str("; its file is not mapped");
        return text;
    }
    let ago = |ms: u64| crate::host::now_ms().saturating_sub(ms) as f64 / 1000.0;
    let _ = write!(
        text,
        "; its file is mapped ({len} bytes), the handle {}",
        if holds() { "kept open" } else { "closed (VICTORY_LIBRARY_HANDLE=0)" }
    );
    match REPLACED[0].load(Ordering::Relaxed) {
        0 => text.push_str("; this run has not replaced the file"),
        n => {
            let _ = write!(
                text,
                "; this run replaced the file under the mapping {n} times, last {:.1} s ago",
                ago(REPLACED[1].load(Ordering::Relaxed))
            );
        }
    }
    if TRIMMED_BYTES.load(Ordering::Relaxed) > 0 {
        let _ = write!(text, "; its pages were last let go {:.1} s ago", ago(TRIMMED_AT.load(Ordering::Relaxed)));
    }
    // Within two seconds: pages not in memory come from the disk.
    let started = std::time::Instant::now();
    // SAFETY: the view lives as long as the library, which is never dropped.
    let bytes = unsafe { std::slice::from_raw_parts(at as *const u8, len) };
    let (mut zero, mut looked, mut first) = (0u64, 0u64, None);
    for (n, page) in bytes.chunks(4096).enumerate() {
        if n % 4096 == 0 && started.elapsed() > std::time::Duration::from_secs(2) {
            break;
        }
        looked += 1;
        if page.iter().all(|&b| b == 0) {
            zero += 1;
            if first.is_none() {
                first = Some(n);
            }
        }
    }
    let _ = write!(text, "; {zero} of the {looked} pages looked at read as zeros now");
    if let Some(first) = first {
        let _ = write!(text, " (the first is page {first}): the library's contents were lost there");
    }
    text
}

/// Lets the mapped library file's pages go from the process's memory once
/// no pipeline has been loaded for ten seconds. The host reads nearly the
/// whole file while the early pipelines load (run 65: all 1,490 MB of it
/// were in the process's memory a minute in, and 1,300 MB still at the
/// end, on a PC with 2 GB free); after that it reads the file again only
/// when a new pipeline loads. Pages let go stay in Windows' file cache
/// while nothing else wants the memory, and come back on the next read.
/// Called once a second by the sweep; does its work on a thread of its own
/// (hundreds of thousands of pages), once after each burst of loads.
/// `VICTORY_LIBRARY_TRIM=0`: the pages stay until Windows takes them.
pub(crate) fn trim() {
    static ON: OnceLock<bool> = OnceLock::new();
    let (at, len) = (VIEW[0].load(Ordering::Relaxed), VIEW[1].load(Ordering::Relaxed));
    if at == 0
        || TRIMMED.load(Ordering::Relaxed)
        || !*ON.get_or_init(|| std::env::var_os("VICTORY_LIBRARY_TRIM").is_none_or(|v| v != "0"))
    {
        return;
    }
    let quiet_ms = crate::host::ram_idle_ms(crate::host::available_physical_ram());
    if crate::host::now_ms() < LOADED_AT.load(Ordering::Relaxed) + quiet_ms
        || TRIMMED.swap(true, Ordering::Relaxed)
    {
        return;
    }
    let work = move || {
        // SAFETY: the view lives as long as the library, which is never
        // dropped. Unlocking pages that are not locked fails, as expected,
        // and takes them out of the working set: the documented way to let
        // pages of a mapped file go.
        unsafe { windows_sys::Win32::System::Memory::VirtualUnlock(at as *const _, len) };
        TRIMMED_BYTES.fetch_add(len as u64, Ordering::Relaxed);
        TRIMMED_AT.store(crate::host::now_ms(), Ordering::Relaxed);
        crate::host::trail(|| format!("pipeline library: the mapped file's pages let go from memory ({len} bytes)"));
    };
    if std::thread::Builder::new().name("victory-library-trim".into()).spawn(work).is_err() {
        TRIMMED.store(false, Ordering::Relaxed);
    }
}

struct Library {
    library: ID3D12PipelineLibrary1,
    /// The blob the library was made from: it must outlive the library.
    _blob: Blob,
    /// The directory consulted when opening the library. An unidentified
    /// adapter or an unreadable scoped cache leaves this unset.
    cache: Option<PathBuf>,
    /// Only a mapped scoped file can be replaced by this run's saves.
    mapped_scoped: bool,
    /// Pipelines stored since the last save.
    added: AtomicU64,
    /// Stores share it and a save takes it alone: the size the library
    /// asks for must still be its size when it is written out.
    saving: RwLock<()>,
    /// Made from a saved library the host took ([`warm`]).
    warm: bool,
}

// SAFETY: D3D12 objects are free-threaded, and the library synchronises
// its own calls (see the module's notes); what it does not, two loads of
// one name, is serialised by `same_name`.
unsafe impl Send for Library {}
// SAFETY: as above; the other fields are an atomic and a lock.
unsafe impl Sync for Library {}

/// Held by a load of the pipeline named `name`: loads of the same name
/// wait for each other (the host's one exception to the library's thread
/// safety: such a load may change that pipeline's entry). Names share 64
/// locks, so two different names seldom wait.
fn same_name(name: &str) -> MutexGuard<'static, ()> {
    static LOADING: [Mutex<()>; 64] = [const { Mutex::new(()) }; 64];
    let at = name.bytes().fold(0usize, |h, b| h.wrapping_mul(31).wrapping_add(usize::from(b)));
    LOADING[at % LOADING.len()].lock().unwrap_or_else(|e| e.into_inner())
}

/// Set while a save serialises the library.
static SAVING: AtomicBool = AtomicBool::new(false);

/// `VICTORY_LIBRARY_LOADS=N`: at most N loads in the driver at once (with
/// many workers loading from one library, single loads blocked for
/// seconds). Unset, 0 or not a number: no limit.
fn load_turn() -> Option<LoadTurn> {
    static MOST: OnceLock<usize> = OnceLock::new();
    let most = *MOST.get_or_init(|| {
        std::env::var("VICTORY_LIBRARY_LOADS").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0)
    });
    if most == 0 {
        return None;
    }
    let mut loading = LOADING.lock().unwrap_or_else(|e| e.into_inner());
    while *loading >= most {
        loading = LOAD_DONE.wait(loading).unwrap_or_else(|e| e.into_inner());
    }
    *loading += 1;
    Some(LoadTurn)
}

static LOADING: Mutex<usize> = Mutex::new(0);
static LOAD_DONE: Condvar = Condvar::new();

struct LoadTurn;

impl Drop for LoadTurn {
    fn drop(&mut self) {
        *LOADING.lock().unwrap_or_else(|e| e.into_inner()) -= 1;
        LOAD_DONE.notify_one();
    }
}

/// `VICTORY_LIBRARY_LOAD_HOLD=1`: a load waits while a save serialises,
/// instead of going into the driver beside it (most slow loads we logged
/// overlapped a save).
fn hold_for_save() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_LIBRARY_LOAD_HOLD").is_some_and(|v| v == "1"))
}

/// `VICTORY_LIBRARY_SAVE_QUIET=ms`: a save on the clock waits until no
/// load has run for that long; the save at exit does not.
fn save_quiet_ms() -> u64 {
    static MS: OnceLock<u64> = OnceLock::new();
    *MS.get_or_init(|| std::env::var("VICTORY_LIBRARY_SAVE_QUIET").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0))
}

/// With `VICTORY_LIBRARY_LOCK=1`: held by every library call, as before.
fn one_call() -> Option<MutexGuard<'static, ()>> {
    static ON: OnceLock<bool> = OnceLock::new();
    static CALLING: Mutex<()> = Mutex::new(());
    ON.get_or_init(|| std::env::var_os("VICTORY_LIBRARY_LOCK").is_some_and(|v| v == "1"))
        .then(|| CALLING.lock().unwrap_or_else(|e| e.into_inner()))
}

const LIBRARY_FILE: &str = "host-pipelines.bin";
/// A saved library that could not replace [`LIBRARY_FILE`] while this run
/// had it mapped (a system that refuses to replace a mapped file): the next
/// start renames it over the library first ([`read_scoped`]).
const NEXT_FILE: &str = "host-pipelines.next";
/// Held locked by the run writing the library ([`writer`]).
const LOCK_FILE: &str = "host-pipelines.lock";
const EARLY_FILE: &str = "early-pipelines.txt";
/// Title pipelines listed for an early start, at most.
const EARLY_MAX: usize = 100_000;

fn device_adapter(device: &ID3D12Device) -> Option<DXGI_ADAPTER_DESC1> {
    // SAFETY: the queries use the live D3D12 device and DXGI adapters.
    unsafe {
        let factory: IDXGIFactory4 = CreateDXGIFactory2(DXGI_CREATE_FACTORY_FLAGS(0)).ok()?;
        let luid = device.GetAdapterLuid();
        let adapter: IDXGIAdapter1 = factory.EnumAdapterByLuid(luid)
            .or_else(|_| factory.EnumWarpAdapter()).ok()?;
        let desc = adapter.GetDesc1().ok()?;
        (desc.AdapterLuid.HighPart == luid.HighPart && desc.AdapterLuid.LowPart == luid.LowPart).then_some(desc)
    }
}

fn adapter_dir(root: &Path, adapter: &DXGI_ADAPTER_DESC1) -> PathBuf {
    // A LUID identifies the device for a DXGI query, and can change after reboot.
    let kind = if adapter.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32 != 0 { "software" } else { "hardware" };
    root.join("adapters").join(format!(
        "{kind}-{:04x}-{:04x}-{:08x}-{:02x}",
        adapter.VendorId, adapter.DeviceId, adapter.SubSysId, adapter.Revision,
    ))
}

fn read_scoped(dir: &Path) -> std::io::Result<Option<Blob>> {
    let path = dir.join(LIBRARY_FILE);
    let next = dir.join(NEXT_FILE);
    if next.try_exists()? {
        let Some(_writer) = writer(dir, std::time::Duration::ZERO) else {
            return match Blob::read(&next)? {
                Some(blob) => Ok(Some(blob)),
                None => Blob::read(&path),
            };
        };
        if next.try_exists()? {
            std::fs::rename(&next, &path)?;
        }
    }
    Blob::read(&path)
}

fn load_cache(root: &Path, scoped: Option<PathBuf>) -> (Blob, Option<PathBuf>, bool) {
    if let Some(dir) = &scoped {
        match read_scoped(dir) {
            Ok(Some(blob)) => return (blob, scoped, true),
            Ok(None) => {}
            Err(error) => {
                // Leave this adapter's cache intact even if it becomes readable later.
                tracing::warn!(%error, path = %dir.display(), "host pipeline cache could not be read");
                let blob = Blob::read(&dir.join(LIBRARY_FILE)).ok().flatten().unwrap_or(Blob::None);
                return (blob, None, false);
            }
        }
    }
    // The old cache may hold a pending save. Read it without promoting it:
    // an older executable or another adapter may still use these files.
    let legacy = Blob::read(&root.join(NEXT_FILE))
        .and_then(|blob| match blob {
            Some(_) => Ok(blob),
            None => Blob::read(&root.join(LIBRARY_FILE)),
        });
    match legacy {
        Ok(blob) => (blob.unwrap_or(Blob::None), scoped, false),
        Err(error) => {
            tracing::warn!(%error, "legacy host pipeline cache could not be read");
            (Blob::None, scoped, false)
        }
    }
}

fn library() -> Option<&'static Library> {
    static LIBRARY: OnceLock<Option<Library>> = OnceLock::new();
    LIBRARY
        .get_or_init(|| {
            let device = &crate::host::host()?.device;
            let pipeline_device = device.cast::<ID3D12Device1>().ok()?;
            let (blob, cache, loaded_scoped) = library_dir().as_deref().map_or((Blob::None, None, false), |root| {
                let scoped = device_adapter(device).map(|adapter| adapter_dir(root, &adapter));
                if scoped.is_none() {
                    tracing::warn!("host adapter could not be identified; pipeline library writes are disabled");
                }
                load_cache(root, scoped)
            });
            let library = open(&pipeline_device, blob).map(|mut library| {
                library.cache = cache;
                if library.warm {
                    LOADED_AT.store(crate::host::now_ms(), Ordering::Relaxed);
                }
                if let Blob::Mapped(file) = &library._blob {
                    library.mapped_scoped = loaded_scoped;
                    VIEW[1].store(file.len, Ordering::Relaxed);
                    VIEW[0].store(file.at.Value as usize, Ordering::Relaxed);
                }
                library
            });
            if library.is_none() {
                tracing::warn!("no host pipeline library: pipelines are not kept");
            }
            OPENED.store(if library.as_ref().is_some_and(|l| l.warm) { 2 } else { 1 }, Ordering::Relaxed);
            library
        })
        .as_ref()
}

/// vkd3d-proton refuses a zero-length blob whose pointer is not null; a Rust
/// empty slice's pointer never is.
fn null_when_empty(bytes: &[u8]) -> *const std::ffi::c_void {
    if bytes.is_empty() {
        return std::ptr::null();
    }
    bytes.as_ptr().cast()
}

/// A host library of `bytes`, which must outlive it.
fn make(device: &ID3D12Device1, bytes: &[u8]) -> windows::core::Result<ID3D12PipelineLibrary1> {
    let pointer = null_when_empty(bytes);
    let mut library: Option<ID3D12PipelineLibrary> = None;
    // SAFETY: the caller keeps the bytes beside the library.
    unsafe {
        (Interface::vtable(device).CreatePipelineLibrary)(
            Interface::as_raw(device),
            pointer,
            bytes.len(),
            &ID3D12PipelineLibrary::IID,
            (&raw mut library).cast(),
        )
        .ok()?;
    }
    library.ok_or_else(|| windows::core::Error::from(windows::Win32::Foundation::E_POINTER))?.cast()
}

/// The library in `blob`, or an empty one if the host rejects the blob (an
/// adapter or driver change, damage).
fn open(device: &ID3D12Device1, blob: Blob) -> Option<Library> {
    if !blob.bytes().is_empty() {
        match make(device, blob.bytes()) {
            Ok(library) => {
                let bytes = blob.bytes().len();
                BLOB.store(bytes as u64, Ordering::Relaxed);
                tracing::info!(bytes, mapped = matches!(blob, Blob::Mapped(_)), "host pipeline library loaded");
                return Some(Library {
                    library,
                    _blob: blob,
                    cache: None,
                    mapped_scoped: false,
                    added: AtomicU64::new(0),
                    saving: RwLock::new(()),
                    warm: true,
                });
            }
            Err(e) => tracing::info!(error = %e, "host pipeline library rejected; starting an empty one"),
        }
    } else {
        tracing::info!("no host pipeline library yet; starting an empty one");
    }
    // The rejected bytes are let go (a mapped file is unmapped) before the
    // empty library is made: nothing reads them any more.
    drop(blob);
    let library = make(device, &[]).ok()?;
    Some(Library {
        library,
        _blob: Blob::None,
        cache: None,
        mapped_scoped: false,
        added: AtomicU64::new(0),
        saving: RwLock::new(()),
        warm: false,
    })
}

/// This run's library: not open yet (0), new or refused (1), made from one
/// an earlier run saved that the host took (2: [`warm`]).
static OPENED: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Whether this run's library was made from one an earlier run saved, which
/// the host took (same adapter and driver): the pipelines earlier runs made
/// load from it in milliseconds, those once slow to make too. False until
/// the library is open (at the first pipeline a worker makes); it does not
/// open it.
pub(crate) fn warm() -> bool {
    OPENED.load(Ordering::Relaxed) == 2
}

/// `VICTORY_LIBRARY_SHARDS=n` (2 to 16): loads spread over `n` host
/// libraries by name, so that they do not all wait in one library object's
/// own synchronisation. The first is the library; the others are made from
/// its bytes when the library is loaded, read only. A name missing from its
/// copy (stored since the start) is loaded from the library, and stores and
/// saves only go to the library, so every load returns the pipeline the
/// library holds. Off by default (one library, as before). Measured: 16
/// workers in library loads of 8 to 57 s each, on about one core.
fn shard_count() -> usize {
    static N: OnceLock<usize> = OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("VICTORY_LIBRARY_SHARDS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .filter(|n| (2..=16).contains(n))
            .unwrap_or(1)
    })
}

struct Shard(ID3D12PipelineLibrary1);
// SAFETY: as for `Library`: a free-threaded D3D12 object.
unsafe impl Send for Shard {}
// SAFETY: as above.
unsafe impl Sync for Shard {}

static SHARDS: OnceLock<Vec<Shard>> = OnceLock::new();
static SHARD_LOADS: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
static SHARD_MISSES: AtomicU64 = AtomicU64::new(0);

/// The copies of the library besides the first, made once from its bytes.
fn shards(library: &'static Library) -> &'static [Shard] {
    SHARDS.get_or_init(|| {
        let n = shard_count();
        let bytes = library._blob.bytes();
        if n < 2 || bytes.is_empty() {
            return Vec::new();
        }
        let Some(device) = crate::host::host().and_then(|h| h.device.cast::<ID3D12Device1>().ok()) else {
            return Vec::new();
        };
        let mut all = Vec::new();
        let began = std::time::Instant::now();
        for _ in 1..n {
            // The library's bytes live as long as it does: for the run.
            match make(&device, bytes) {
                Ok(copy) => all.push(Shard(copy)),
                Err(e) => {
                    tracing::warn!(error = %e, made = all.len() + 1, "a copy of the host pipeline library was refused: fewer shards");
                    break;
                }
            }
        }
        tracing::info!(
            shards = all.len() + 1,
            bytes = bytes.len(),
            ms = began.elapsed().as_millis() as u64,
            "host pipeline library shards made (VICTORY_LIBRARY_SHARDS)"
        );
        all
    })
}

/// Which of the `n` libraries loads `name` (a hash in hex; 0: the library).
fn shard_of(name: &str, n: usize) -> usize {
    name.get(..8).and_then(|h| u32::from_str_radix(h, 16).ok()).map_or(0, |h| h as usize % n)
}

/// Loads `name` from its shard, or from the library when the shard does not
/// have it.
fn load_sharded(
    library: &'static Library,
    name: PCWSTR,
    text: &str,
    load: impl Fn(&ID3D12PipelineLibrary1, PCWSTR) -> windows::core::Result<ID3D12PipelineState>,
) -> windows::core::Result<ID3D12PipelineState> {
    let copies = shards(library);
    let at = shard_of(text, copies.len() + 1);
    let done = SHARD_LOADS[at].fetch_add(1, Ordering::Relaxed) + 1;
    if done.is_multiple_of(500) {
        let per: Vec<u64> = (0..=copies.len()).map(|i| SHARD_LOADS[i].load(Ordering::Relaxed)).collect();
        tracing::info!(?per, missed = SHARD_MISSES.load(Ordering::Relaxed), "host pipeline library shard loads");
    }
    if at == 0 {
        return load(&library.library, name);
    }
    load(&copies[at - 1].0, name).or_else(|_| {
        SHARD_MISSES.fetch_add(1, Ordering::Relaxed);
        load(&library.library, name)
    })
}

/// A pipeline's name in the library: the hash of what its host
/// description holds.
pub(crate) fn name(kind: &str, root: &[u8], code: &[&[u8]], state: &str) -> String {
    let mut h = blake3::Hasher::new();
    for part in [kind.as_bytes(), root].into_iter().chain(code.iter().copied()).chain([state.as_bytes()]) {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    }
    // The static samplers' places, where the pipeline may be kept with them
    // (nothing is added for the others: their names are as they were).
    PLACES.with(|p| {
        let p = p.borrow();
        if !p.is_empty() {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p.as_bytes());
        }
    });
    h.finalize().to_hex()[..32].to_owned()
}

/// `VICTORY_LIBRARY_LOADS=never`: nothing is loaded from the library, every
/// pipeline is made and stored, for telling the driver's loads apart from
/// its compiles when a run stalls in them. Unset: loads as before.
fn never_load() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("VICTORY_LIBRARY_LOADS").is_ok_and(|v| v.trim() == "never"))
}

thread_local! {
    /// While [`name_only`] runs on this thread: the first name [`pipeline`]
    /// was asked for (inside `Some`), and nothing is loaded or made.
    static NAME_ONLY: std::cell::RefCell<Option<Option<String>>> = const { std::cell::RefCell::new(None) };
}

/// Puts this thread back to making pipelines, even when `f` panics.
struct NameOnly;

impl Drop for NameOnly {
    fn drop(&mut self) {
        NAME_ONLY.with(|n| *n.borrow_mut() = None);
    }
}

/// Runs `f` with [`pipeline`] loading and making nothing on this thread:
/// the name of the first pipeline `f` asked for, which is what its host
/// description holds. `victory warm` marks what it made by this name, so a
/// change of the translator's settings makes again only the pipelines whose
/// code or root signature it changed.
pub(crate) fn name_only(f: impl FnOnce()) -> Option<String> {
    NAME_ONLY.with(|n| *n.borrow_mut() = Some(None));
    let _back = NameOnly;
    f();
    NAME_ONLY.with(|n| n.borrow_mut().take().flatten())
}

/// Whether this thread is inside [`name_only`]: a pipeline that did not come
/// is not refused, retried or reported.
pub(crate) fn naming_only() -> bool {
    NAME_ONLY.with(|n| n.borrow().is_some())
}

/// The pipeline named `name`: loaded from the library by `load` if it is
/// there with the same description, else made by `create` and stored.
pub(crate) fn pipeline(
    name: &str,
    load: impl Fn(&ID3D12PipelineLibrary1, PCWSTR) -> windows::core::Result<ID3D12PipelineState>,
    create: impl FnOnce() -> windows::core::Result<ID3D12PipelineState>,
) -> windows::core::Result<ID3D12PipelineState> {
    let named = NAME_ONLY.with(|n| match n.borrow_mut().as_mut() {
        Some(first) => {
            first.get_or_insert_with(|| name.to_owned());
            true
        }
        None => false,
    });
    if named {
        return Err(windows::core::Error::new(windows::Win32::Foundation::E_ABORT, "named only"));
    }
    let wide = HSTRING::from(name);
    let Some(library) = library().filter(|_| !STATIC_SAMPLERS.get()) else {
        // The driver's compiler takes gigabytes for a big program, and where
        // it finds no memory it ends the process: not started while the PC is
        // short (`crate::compilemem`); the maker is told, and makes the
        // pipeline again later.
        super::make::compile_begins();
        let Some(_permit) = crate::compilemem::begin(name) else {
            return Err(crate::memguard::refusal());
        };
        MADE.fetch_add(1, Ordering::Relaxed);
        return create();
    };
    let began = std::time::Instant::now();
    let (loaded, named, held, during_save) = if never_load() {
        let none = std::time::Duration::ZERO;
        (Err(windows::core::Error::new(windows::Win32::Foundation::E_INVALIDARG, "VICTORY_LIBRARY_LOADS=never")), none, none, false)
    } else {
        let loaded = {
            let _turn = load_turn();
            let _all = one_call();
            let _one = same_name(name);
            let named = began.elapsed();
            let _save = hold_for_save().then(|| library.saving.read().unwrap_or_else(|e| e.into_inner()));
            let held = began.elapsed();
            let during_save = SAVING.load(Ordering::Relaxed);
            let _call = call("load", name);
            let loaded = if shard_count() > 1 {
                load_sharded(library, PCWSTR(wide.as_ptr()), name, load)
            } else {
                load(&library.library, PCWSTR(wide.as_ptr()))
            };
            (loaded, named, held, during_save)
        };
        // The load read the library's file (see `trim`).
        LOADED_AT.store(crate::host::now_ms(), Ordering::Relaxed);
        TRIMMED.store(false, Ordering::Relaxed);
        loaded
    };
    let load_took = began.elapsed();
    if load_took >= std::time::Duration::from_secs(2) {
        // Splits a slow load into the wait for a turn and the same name,
        // the wait for a save, and the driver's own call.
        tracing::info!(
            name,
            ms = load_took.as_millis() as u64,
            name_wait_ms = named.as_millis() as u64,
            save_wait_ms = (held - named).as_millis() as u64,
            call_ms = (load_took - held).as_millis() as u64,
            during_save = during_save || SAVING.load(Ordering::Relaxed),
            loaded = loaded.is_ok(),
            "pipeline library: slow load"
        );
    }
    let refused = match loaded {
        Ok(pso) => {
            LOADED.fetch_add(1, Ordering::Relaxed);
            note_live(&wide, &pso);
            LOAD_US.fetch_add(began.elapsed().as_micros() as u64, Ordering::Relaxed);
            crate::host::trail(|| {
                let label = LABEL.with(|l| l.borrow().clone());
                format!("pipeline library: loaded {label} in {:.1} ms", began.elapsed().as_secs_f64() * 1e3)
            });
            return Ok(pso);
        }
        Err(e) => e,
    };
    // Compiled outside any lock: compiles take up to seconds. Draws waiting
    // for it wait no more (`make::compile_begins`).
    super::make::compile_begins();
    let pso = {
        let Some(_permit) = crate::compilemem::begin(name) else {
            return Err(crate::memguard::refusal());
        };
        let _call = call("make", name);
        create()?
    };
    MADE.fetch_add(1, Ordering::Relaxed);
    MAKE_US.fetch_add(began.elapsed().as_micros() as u64, Ordering::Relaxed);
    crate::host::trail(|| {
        let label = LABEL.with(|l| l.borrow().clone());
        format!(
            "pipeline library: made {label} in {:.1} ms (the library did not load it: {refused})",
            began.elapsed().as_secs_f64() * 1e3
        )
    });
    note_live(&wide, &pso);
    let _all = one_call();
    match library.saving.try_read() {
        Ok(_stores) => store(library, &wide, &pso),
        // A save is writing the library out: stored after it ([`store_later`]).
        Err(std::sync::TryLockError::WouldBlock) if store_later() => {
            LATER.lock().unwrap_or_else(|e| e.into_inner()).push((wide, Later(pso.clone())));
        }
        Err(_) => {
            let _stores = library.saving.read().unwrap_or_else(|e| e.into_inner());
            store(library, &wide, &pso);
        }
    }
    Ok(pso)
}

/// Whether a load from the library is running on any thread.
fn loads_running() -> bool {
    CALLS.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|c| c.1 == "load")
}

/// `VICTORY_LIBRARY_SAVE_AFTER_LOADS=1`: [`save_while_busy`] waits for a
/// moment no load runs. Off by default.
fn save_after_loads() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_LIBRARY_SAVE_AFTER_LOADS").is_some_and(|v| v == "1"))
}

/// As [`save`], from a worker while more pipelines are still queued.
///
/// Every save serialises the whole library (over a gigabyte once it is warm)
/// and, while it does, holds off every store; in the middle of a burst of new
/// pipelines (a new area, a cutscene) that is exactly when the title is
/// waiting on them, and the write competes with texture streaming for the
/// disk. Saves in a burst are kept to one every `VICTORY_LIBRARY_SAVE_BUSY_S`
/// seconds (default 180; 20 as before); the save when the queue runs dry and
/// the one at exit are as they were.
pub(crate) fn save_while_busy() {
    // Not while a load is in the driver: the serialise waits for it and every
    // load after waits behind the serialise. One run's second save held 20.8 s
    // for 26 MB and the title froze 15 s; its first, between loads, took
    // 35 ms. The save is left for a later pipeline, still due.
    if save_after_loads() && loads_running() {
        return;
    }
    static LAST: Mutex<Option<std::time::Instant>> = Mutex::new(None);
    static EVERY: OnceLock<std::time::Duration> = OnceLock::new();
    let every = *EVERY.get_or_init(|| {
        let secs = std::env::var("VICTORY_LIBRARY_SAVE_BUSY_S").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(180);
        std::time::Duration::from_secs(secs)
    });
    // A cold run is one burst from start to end, so it saved nothing until
    // its first 180 s: one made 708 pipelines, died 43 s into the game and
    // left the library as it was at launch (8,262 bytes), and the next run
    // was cold again. With VICTORY_LIBRARY_SAVE_MADE=N a library that was
    // under 64 MB at launch is saved in a burst too, once N pipelines were
    // added (at most every 20 s).
    static MADE_EVERY: OnceLock<u64> = OnceLock::new();
    let made_every = *MADE_EVERY.get_or_init(|| {
        let n = std::env::var("VICTORY_LIBRARY_SAVE_MADE").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0);
        if n == 0 {
            return 0;
        }
        let at_launch = library().map_or(0, |library| library._blob.bytes().len() as u64);
        if at_launch < 64 << 20 { n } else { 0 }
    });
    if made_every > 0 && library().is_some_and(|l| l.added.load(Ordering::Relaxed) >= made_every) {
        save(false);
        return;
    }
    {
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        match *last {
            // The first busy save of the run waits a full interval too.
            None => {
                *last = Some(std::time::Instant::now());
                return;
            }
            Some(t) if t.elapsed() < every => return,
            _ => *last = Some(std::time::Instant::now()),
        }
    }
    save(false);
}

/// Stores `pso` as `name`; the caller holds `library.saving` for reading.
fn store(library: &Library, name: &HSTRING, pso: &ID3D12PipelineState) {
    let _call = call("store", &name.to_string());
    // SAFETY: a live pipeline; a name already stored (a description that
    // differs) is refused, which leaves the library as it was.
    if unsafe { library.library.StorePipeline(PCWSTR(name.as_ptr()), pso) }.is_ok() {
        library.added.fetch_add(1, Ordering::Relaxed);
    }
}

/// Whether a pipeline made while a save writes the library out is stored
/// after the save, and handed to the draws that wait for it at once (on by
/// default; `VICTORY_LIBRARY_STORE_LATER=0`: its worker waits for the save,
/// as before). A save of a library of 4.78 GB (an RTX run of 2026-11-28)
/// takes seconds, and every pipeline made meanwhile, one a frame waits for
/// among them, waited for it before it was used.
fn store_later() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_LIBRARY_STORE_LATER").is_none_or(|v| v != "0"))
}

/// A pipeline made during a save, for [`LATER`].
struct Later(ID3D12PipelineState);
// SAFETY: D3D12 objects are free-threaded.
unsafe impl Send for Later {}

/// Pipelines made while a save wrote the library out, stored after it.
static LATER: Mutex<Vec<(HSTRING, Later)>> = Mutex::new(Vec::new());

/// Stores the pipelines made during a save ([`LATER`]).
fn store_waiting(library: &Library) {
    let waiting = std::mem::take(&mut *LATER.lock().unwrap_or_else(|e| e.into_inner()));
    if waiting.is_empty() {
        return;
    }
    let _stores = library.saving.read().unwrap_or_else(|e| e.into_inner());
    for (name, Later(pso)) in &waiting {
        store(library, name, pso);
    }
}

/// Saves the adapter's library and shared scheduling lists when they change,
/// at most once per save interval unless `now` is set.
///
/// Under host memory pressure ([`crate::residency::pressured`]) the interval
/// is `SAVE_EVERY_PRESSURED` instead: the serialised library (over a gigabyte
/// once warm) is written through the PC's memory, and on a 32 GB PC that ran
/// pressured for a whole session (log of 2026-11-27, commit headroom 3.4 GB)
/// those pages pushed the title's own out, and its threads stalled on page
/// faults. The save at exit (`now`) is unchanged, so nothing made is lost
/// unless the process ends without one.
pub(crate) fn save(now: bool) {
    static LAST: Mutex<Option<std::time::Instant>> = Mutex::new(None);
    const SAVE_EVERY_PRESSURED: std::time::Duration = std::time::Duration::from_secs(600);
    let Some(dir) = DIR.get() else { return };
    // Keep periodic and shutdown saves in order through publication.
    let mut last = if now {
        LAST.lock().unwrap_or_else(|e| e.into_inner())
    } else {
        match LAST.try_lock() {
            Ok(last) => last,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return,
        }
    };
    let every = if crate::residency::pressured() {
        SAVE_EVERY_PRESSURED
    } else {
        save_every(SAVED.load(Ordering::Relaxed).max(BLOB.load(Ordering::Relaxed)))
    };
    let quiet = save_quiet_ms();
    if !now && (last.is_some_and(|t| t.elapsed() < every)
        || quiet > 0 && crate::host::now_ms() < LOADED_AT.load(Ordering::Relaxed) + quiet)
    {
        return;
    }
    *last = Some(std::time::Instant::now());
    let library = library();
    if let Some(library) = library {
        store_waiting(library);
    }
    let saved = library.map_or(Ok(0), |library| save_library(library, now));
    if let Some(library) = library {
        store_waiting(library);
    }
    let bytes = match saved {
        Ok(bytes) => bytes,
        Err(error) => {
            tracing::warn!(%error, "host pipeline library not saved");
            0
        }
    };
    if !USED_CHANGED.swap(false, Ordering::Relaxed) && bytes == 0 {
        return;
    }
    // Both lists describe title pipelines and stay shared across adapters.
    let used: Vec<String> = used().iter().flatten().cloned().collect();
    let slow: Vec<String> = slow_ones().iter().flatten().map(|(key, ms)| format!("{key} {ms}")).collect();
    let written = std::fs::create_dir_all(dir)
        .and_then(|()| write_atomically(&dir.join(SLOW_FILE), slow.join("\n").as_bytes()))
        .and_then(|()| write_atomically(&dir.join(EARLY_FILE), used.join("\n").as_bytes()));
    match written {
        Ok(()) => tracing::info!(
            bytes,
            early = used.len(),
            made = MADE.load(Ordering::Relaxed),
            loaded = LOADED.load(Ordering::Relaxed),
            started_early = EARLY.load(Ordering::Relaxed),
            load_ms_each = LOAD_US.load(Ordering::Relaxed) / LOADED.load(Ordering::Relaxed).max(1) / 1000,
            make_ms_each = MAKE_US.load(Ordering::Relaxed) / MADE.load(Ordering::Relaxed).max(1) / 1000,
            "host pipeline library saved"
        ),
        Err(error) => {
            USED_CHANGED.store(true, Ordering::Relaxed);
            tracing::warn!(%error, "shared pipeline lists not saved");
        }
    }
}

fn save_library(library: &Library, now: bool) -> std::io::Result<usize> {
    let Some(dir) = library.cache.as_deref() else { return Ok(0) };
    let _all = one_call();
    // No store between asking the size and writing; loads go on.
    let _alone = library.saving.write().unwrap_or_else(|e| e.into_inner());
    if COMPACTED.load(Ordering::Relaxed) || library.added.load(Ordering::Relaxed) == 0 {
        return Ok(0);
    }
    std::fs::create_dir_all(dir)?;
    let wait = std::time::Duration::from_secs(if now { 30 } else { 0 });
    let Some(_writer) = writer(dir, wait) else {
        tracing::warn!("host pipeline library not saved this time: could not acquire the writer lock");
        return Ok(0);
    };
    let tmp = dir.join(format!("host-pipelines.tmp-{}", std::process::id()));
    // SAFETY: a plain query.
    let size = unsafe { library.library.GetSerializedSize() };
    let serialised = {
        let _call = call("serialise", "the whole library");
        SAVING.store(true, Ordering::Relaxed);
        let result = serialise(&library.library, &tmp, size);
        SAVING.store(false, Ordering::Relaxed);
        result
    };
    let in_place = match serialised.and_then(|()| replace_library(dir, &tmp)) {
        Ok(in_place) => in_place,
        Err(error) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(error);
        }
    };
    library.added.store(0, Ordering::Relaxed);
    SAVED.store(size as u64, Ordering::Relaxed);
    if in_place && library.mapped_scoped {
        REPLACED[1].store(crate::host::now_ms(), Ordering::Relaxed);
        REPLACED[0].fetch_add(1, Ordering::Relaxed);
    }
    crate::host::trail(|| {
        format!(
            "pipeline library: saved {size} bytes, {}",
            if in_place { "renamed over the library's file" } else { "left beside the library's file for the next start" }
        )
    });
    Ok(size)
}

/// Deduplicated set of live pipelines keyed by library name.
///
/// Keeping at most one entry per unique name bounds memory and COM reference
/// counts to the number of unique pipelines used in the run, avoids duplicate
/// work during [`compact`], and makes [`compacts`] count unique pipelines
/// rather than repeated loads of the same ones.
struct LivePipelines<T> {
    by_name: std::collections::BTreeMap<HSTRING, T>,
    again: usize,
}

impl<T> LivePipelines<T> {
    const fn new() -> Self {
        Self { by_name: std::collections::BTreeMap::new(), again: 0 }
    }

    /// Records `make()` under `name` if `name` has not been recorded yet.
    /// Returns `true` when inserted and `false` when `name` was already seen.
    fn record(&mut self, name: &HSTRING, make: impl FnOnce() -> T) -> bool {
        if self.by_name.contains_key(name) {
            self.again += 1;
            return false;
        }
        self.by_name.insert(name.clone(), make());
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_name.len()
    }

    #[cfg(test)]
    fn again(&self) -> usize {
        self.again
    }

    fn take(&mut self) -> (Vec<(HSTRING, T)>, usize) {
        let entries = std::mem::take(&mut self.by_name).into_iter().collect();
        let again = std::mem::take(&mut self.again);
        (entries, again)
    }
}

/// The pipelines this run loaded from the library or stored in it, by
/// name ([`compact`] keeps those).
static LIVE: Mutex<LivePipelines<Later>> = Mutex::new(LivePipelines::new());
/// The library was rebuilt at the end of the run ([`compact`]).
static COMPACTED: AtomicBool = AtomicBool::new(false);

fn note_live(name: &HSTRING, pso: &ID3D12PipelineState) {
    if keep_bytes() != 0 {
        LIVE.lock().unwrap_or_else(|e| e.into_inner()).record(name, || Later(pso.clone()));
    }
}

/// The library is rebuilt at the end of a title's run once it is larger
/// than this (`VICTORY_LIBRARY_KEEP_MB`, 1024; 0: never, it grows as
/// before). The host's library has no way to take a pipeline out, and
/// every change of a translation stores its pipelines under new names
/// beside the old ones: the library of an RTX run of 2026-11-28 held
/// 80,703 pipelines in 4.78 GB, of which the run loaded 986.
fn keep_bytes() -> u64 {
    static BYTES: OnceLock<u64> = OnceLock::new();
    *BYTES.get_or_init(|| {
        std::env::var("VICTORY_LIBRARY_KEEP_MB").ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(1024) << 20
    })
}

/// A run that used fewer pipelines than this (one that ended at the menu)
/// leaves the library as it is: rebuilt from those, it would lose the
/// world's. That RTX run used about 2,700.
const COMPACT_LEAST: usize = 1000;

/// Whether a library of `bytes`, at the end of a run that used `used`
/// pipelines, is rebuilt from those alone.
fn compacts(bytes: u64, used: usize, keep: u64) -> bool {
    keep != 0 && bytes > keep && used >= COMPACT_LEAST
}

/// What [`rebuild`] put in the new library: pipelines kept, names that
/// came again (a pipeline the title made twice is loaded twice), and
/// pipelines the new library refused.
#[derive(Debug, Default, PartialEq)]
struct Rebuilt {
    kept: usize,
    again: usize,
    refused: usize,
}

/// A new library holding `live` alone (each name once), and what it holds.
fn rebuild(
    device: &ID3D12Device1,
    live: &[(HSTRING, Later)],
) -> windows::core::Result<(ID3D12PipelineLibrary1, Rebuilt)> {
    // SAFETY: an empty library reads no bytes.
    let fresh: ID3D12PipelineLibrary1 = unsafe { device.CreatePipelineLibrary::<ID3D12PipelineLibrary>(&[])?.cast()? };
    let mut seen = HashSet::new();
    let mut rebuilt = Rebuilt::default();
    for (name, Later(pso)) in live {
        if !seen.insert(name.to_string()) {
            rebuilt.again += 1;
            continue;
        }
        // SAFETY: a live pipeline; a name stored twice is refused.
        if unsafe { fresh.StorePipeline(PCWSTR(name.as_ptr()), pso) }.is_ok() {
            rebuilt.kept += 1;
        } else {
            rebuilt.refused += 1;
        }
    }
    Ok((fresh, rebuilt))
}

/// Outcome of trying to write a rebuilt library under a directory's [`writer`]
/// lock.
#[derive(Debug, PartialEq, Eq)]
enum CompactWrite<T> {
    /// Rebuilt library written and installed under the lock.
    Written(T),
    /// Another run held [`LOCK_FILE`] past the wait window; nothing was written.
    Locked,
}

/// Ensures `target` exists, acquires [`writer`] for up to `wait`, populates
/// `host-pipelines.tmp` via `write_tmp`, and installs it with
/// [`replace_library`] while holding the lock. Marks `compacted` true only
/// when the replacement succeeds.
fn compact_to_dir<T>(
    target: &std::path::Path,
    wait: std::time::Duration,
    compacted: &AtomicBool,
    write_tmp: impl FnOnce(&std::path::Path) -> std::io::Result<T>,
) -> std::io::Result<CompactWrite<T>> {
    std::fs::create_dir_all(target)?;
    let Some(_lock) = writer(target, wait) else {
        return Ok(CompactWrite::Locked);
    };
    let tmp = target.join(LIBRARY_FILE).with_extension("tmp");
    let value = match write_tmp(&tmp) {
        Ok(value) => value,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    };
    if let Err(e) = replace_library(target, &tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    compacted.store(true, Ordering::Relaxed);
    Ok(CompactWrite::Written(value))
}

/// At the end of a title's run: a library grown past [`keep_bytes`] is
/// written anew with the pipelines this run used alone, in place of the
/// whole. The early list still names the title's other pipelines, so the
/// next run starts them at their creation, as before; those no longer in
/// the library are compiled then, which the driver's own cache on disk
/// makes quick where it holds them (`victory warm` fills it).
fn compact() {
    let (Some(library), Some(host)) = (library(), crate::host::host()) else {
        return;
    };
    let Some(dir) = library.cache.as_deref() else { return };
    let Ok(device) = host.device.cast::<ID3D12Device1>() else { return };
    let (live, skipped_again) = LIVE.lock().unwrap_or_else(|e| e.into_inner()).take();
    let _all = one_call();
    let _alone = library.saving.write().unwrap_or_else(|e| e.into_inner());
    // SAFETY: a plain query.
    let before = unsafe { library.library.GetSerializedSize() } as u64;
    if !compacts(before, live.len(), keep_bytes()) {
        if keep_bytes() != 0 && before > keep_bytes() {
            tracing::info!(
                bytes = before,
                used = live.len(),
                "host pipeline library not rebuilt: this run used too few pipelines"
            );
        }
        return;
    }
    let wait = std::time::Duration::from_secs(30);
    let written = compact_to_dir(dir, wait, &COMPACTED, |tmp| {
        let _call = call("rebuild", "the whole library");
        let (fresh, rebuilt) = rebuild(&device, &live).map_err(|e| std::io::Error::other(e.to_string()))?;
        // SAFETY: a plain query.
        let size = unsafe { fresh.GetSerializedSize() };
        serialise(&fresh, tmp, size)?;
        Ok((rebuilt, size))
    });
    match written {
        Ok(CompactWrite::Written((Rebuilt { kept, again, refused }, size))) => {
            library.added.store(0, Ordering::Relaxed);
            SAVED.store(size as u64, Ordering::Relaxed);
            if !dir.join(NEXT_FILE).exists() && library.mapped_scoped {
                REPLACED[1].store(crate::host::now_ms(), Ordering::Relaxed);
                REPLACED[0].fetch_add(1, Ordering::Relaxed);
            }
            tracing::info!(
                before,
                after = size,
                kept,
                again = again + skipped_again,
                refused,
                "host pipeline library rebuilt with the pipelines this run used (VICTORY_LIBRARY_KEEP_MB=0: never)"
            );
        }
        Ok(CompactWrite::Locked) => {
            tracing::warn!("host pipeline library not rebuilt: another run is saving it");
        }
        Err(e) => tracing::warn!(error = %e, "host pipeline library not rebuilt; saved whole"),
    }
}

/// At the end of a title's run: [`compact`], then [`save`] what is left.
/// (Not for the tools that fill the library, `victory preload`: their few
/// pipelines would take the place of the whole.)
pub(crate) fn finish() {
    compact();
    save(true);
}

/// How long a save waits after the last one while a run goes on, for a
/// library of `bytes`: 20 s up to 256 MB, and as much longer as it is
/// larger (6 min at 4.78 GB), so that saves write at most about 13 MB a
/// second on average. A save writes the whole library again, however few
/// pipelines were added: at 4.78 GB (an RTX run of 2026-11-28) that was
/// 4.78 GB of the file cache dirtied every 20 s while new pipelines came
/// in, beside the title's own streaming. The save at the end of a run is
/// not held back. `VICTORY_LIBRARY_SAVE_S=<seconds>`: that long whatever the size
/// (20: as before).
fn save_every(bytes: u64) -> std::time::Duration {
    static ASKED: OnceLock<Option<u64>> = OnceLock::new();
    let asked = *ASKED.get_or_init(|| std::env::var("VICTORY_LIBRARY_SAVE_S").ok().and_then(|v| v.trim().parse().ok()));
    save_every_for(bytes, asked)
}

fn save_every_for(bytes: u64, asked: Option<u64>) -> std::time::Duration {
    const BASE_S: u64 = 20;
    const BASE_BYTES: u64 = 256 << 20;
    std::time::Duration::from_secs(asked.unwrap_or_else(|| (BASE_S * bytes / BASE_BYTES).max(BASE_S)))
}

/// Writes the library's `size` serialised bytes to the file `tmp`: through
/// a mapping of that file, so that the bytes are the file's pages and not
/// 1.3 GB more of the process's own memory for the seconds a save takes;
/// through a buffer where the file cannot be mapped (and with
/// `VICTORY_LIBRARY_MAP=0`).
fn serialise(library: &ID3D12PipelineLibrary1, tmp: &std::path::Path, size: usize) -> std::io::Result<()> {
    let failed = |e: windows::core::Error| std::io::Error::other(e.to_string());
    if mapped()
        && let Some(mut file) = Mapped::create(tmp, size)
    {
        // SAFETY: a buffer of the size the library asks for.
        return unsafe { library.Serialize(file.bytes_mut()) }.map_err(failed);
    }
    // The library is about 1.7 GB on NVIDIA (each pipeline's machine code):
    // an allocation of that size that cannot fail aborted the whole process
    // ("memory allocation of 2650101862 bytes failed", RTX 4050 Laptop).
    // Refused, the save waits for a later one and the pipelines stay added.
    let mut bytes = zeroed(size).ok_or_else(|| std::io::Error::from(std::io::ErrorKind::OutOfMemory))?;
    // SAFETY: a buffer of the size the library asks for.
    unsafe { library.Serialize(&mut bytes) }.map_err(failed)?;
    std::fs::write(tmp, &bytes)
}

/// `n` zero bytes, or `None` when the host has no memory for them.
fn zeroed(n: usize) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).ok()?;
    v.resize(n, 0);
    Some(v)
}

/// Renames the written library `tmp` over the library's file in `dir`. This
/// run may have that file mapped: Windows 11 replaces a mapped file, and
/// the mapping goes on reading the old one for as long as a handle on it
/// is open ([`holds`]; with none, only the pages in memory at that moment
/// stay: the rest read as zeros). Where a system refuses, the new library
/// is left beside it as [`NEXT_FILE`] for the next start.
fn replace_library(dir: &Path, tmp: &Path) -> std::io::Result<bool> {
    let next = dir.join(NEXT_FILE);
    // An existing pending save would take precedence over the primary file.
    if !next.try_exists()? && std::fs::rename(tmp, dir.join(LIBRARY_FILE)).is_ok() {
        return Ok(true);
    }
    std::fs::rename(tmp, next).map(|()| false)
}

/// Writes `bytes` to a temporary file beside `path`, then renames it over
/// `path`: a reader never sees a part. Serialised so concurrent worker and
/// shutdown saves do not race on the same staging file or target rename.
fn write_atomically(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::sync::atomic::AtomicU64;
    static WRITING: Mutex<()> = Mutex::new(());
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let _guard = WRITING.lock().unwrap_or_else(|e| e.into_inner());
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".tmp-{}-{n}", std::process::id()));
    let tmp = path.with_file_name(name);
    let res = std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, path));
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// How long each title pipeline that took long to make took, in ms (beside
/// the early list; a key may be there more than once).
const SLOW_FILE: &str = "slow-pipelines.txt";
/// A pipeline that takes this long is one ([`slow`]).
pub(crate) const SLOW_MS: u64 = 1000;
static SLOW: Mutex<Option<std::collections::HashMap<String, u64>>> = Mutex::new(None);

fn slow_ones() -> std::sync::MutexGuard<'static, Option<std::collections::HashMap<String, u64>>> {
    let mut slow = SLOW.lock().unwrap_or_else(|e| e.into_inner());
    if slow.is_none() {
        let listed = DIR.get().and_then(|d| std::fs::read_to_string(d.join(SLOW_FILE)).ok()).unwrap_or_default();
        *slow = Some(
            listed
                .lines()
                .filter_map(|l| l.split_once(' '))
                .filter_map(|(key, ms)| Some((key.to_owned(), ms.parse().ok()?)))
                .collect(),
        );
    }
    slow
}

/// Whether making the title pipeline with `key` took [`SLOW_MS`] in this or
/// an earlier run.
pub(crate) fn slow(key: &str) -> bool {
    slow_ones().as_ref().is_some_and(|s| s.contains_key(key))
}

/// The longest making the title pipeline with `key` took, in ms (0 if it is
/// not a slow one).
pub(crate) fn slow_ms(key: &str) -> u64 {
    slow_ones().as_ref().and_then(|s| s.get(key).copied()).unwrap_or(0)
}

/// The title pipeline with `key` took `ms` to make. One listed as slow that
/// came quickly this time (loaded from the library, or found by the driver's
/// cache) leaves the list: listed, it would wait behind the quarter of the
/// workers that slow ones may have (`make::slow_limit`) at every start. With
/// the pipelines of static samplers in the library, 651 listed ones (median
/// 2.2 s when made) loaded two at a time kept the world's first minute at
/// 12-20 fps; taken in the title's order, the queue was empty 17 s after the
/// world's first frame (RTX 3060).
pub(crate) fn note_time(key: &str, ms: u64) {
    if ms < SLOW_MS {
        if slow_ones().as_mut().and_then(|s| s.remove(key)).is_some() {
            USED_CHANGED.store(true, Ordering::Relaxed);
        }
        return;
    }
    let mut slow = slow_ones();
    let known = slow.get_or_insert_default().entry(key.to_owned()).or_insert(0);
    if ms > *known {
        *known = ms;
        // With the next save of the early list.
        USED_CHANGED.store(true, Ordering::Relaxed);
    }
}

/// Title pipeline keys requested by draws or dispatches (this run and the last).
static USED: Mutex<Option<HashSet<String>>> = Mutex::new(None);
static USED_CHANGED: AtomicBool = AtomicBool::new(false);

fn used() -> std::sync::MutexGuard<'static, Option<HashSet<String>>> {
    let mut used = USED.lock().unwrap_or_else(|e| e.into_inner());
    if used.is_none() {
        let listed = DIR
            .get()
            .and_then(|d| std::fs::read_to_string(d.join(EARLY_FILE)).ok())
            .unwrap_or_default();
        let set: HashSet<String> = listed.lines().filter(|l| !l.is_empty()).map(str::to_owned).collect();
        tracing::info!(pipelines = set.len(), "title pipelines to start early");
        *used = Some(set);
    }
    used
}

/// Whether the title pipeline with `key` was requested in this or an earlier run.
///
/// `VICTORY_EARLY_ALL=1`: every title pipeline is started at creation,
/// requested before or not, so that the driver's own cache holds it for
/// later runs.
pub(crate) fn wanted_early(key: &str) -> bool {
    static ALL: OnceLock<bool> = OnceLock::new();
    if *ALL.get_or_init(|| std::env::var_os("VICTORY_EARLY_ALL").is_some_and(|v| v == "1")) {
        return true;
    }
    used().as_ref().is_some_and(|s| s.contains(key))
}

/// The keys of the early list: the pipelines earlier runs drew with.
pub(crate) fn early_keys() -> HashSet<String> {
    used().clone().unwrap_or_default()
}

/// A draw or dispatch requested the title pipeline with `key`.
pub(crate) fn note_used(key: &str) {
    let mut used = used();
    let set = used.get_or_insert_with(HashSet::new);
    if set.len() < EARLY_MAX && set.insert(key.to_owned()) {
        USED_CHANGED.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A size the host cannot give is refused, not fatal; others are zeros.
    #[test]
    fn a_save_buffer_the_host_cannot_give_is_refused() {
        assert!(zeroed(usize::MAX / 2).is_none());
        assert_eq!(zeroed(100).as_deref(), Some(&[0u8; 100][..]));
    }

    /// Names spread over the shards by their first hex digits; a name that
    /// is not hex, and one shard, go to the library.
    #[test]
    fn names_spread_over_the_shards() {
        let mut seen = [0u32; 4];
        for i in 0..400u32 {
            seen[shard_of(&name("graphics", &i.to_le_bytes(), &[], ""), 4)] += 1;
        }
        assert!(seen.iter().all(|&n| n > 60), "{seen:?}");
        assert_eq!(shard_of("not hex at all", 4), 0);
        assert_eq!(shard_of("ffffffff00", 1), 0);
    }

    #[test]
    fn only_large_libraries_of_runs_that_reached_the_world_are_rebuilt() {
        let gb = 1u64 << 30;
        assert!(compacts(5 * gb, 2700, gb));
        assert!(!compacts(gb / 2, 2700, gb), "small enough");
        assert!(!compacts(5 * gb, 200, gb), "a run that ended at the menu");
        assert!(!compacts(5 * gb, 2700, 0), "switched off");
    }

    /// A rebuilt library holds what it was given, each name once, and
    /// opens again from its bytes.
    #[test]
    fn a_rebuilt_library_holds_the_pipelines_it_was_given() {
        const CS: &str = "#define R \"RootFlags(0)\"\n[RootSignature(R)] [numthreads(1, 1, 1)] void main() {}";
        let Some(host) = crate::host::host() else {
            return; // no host GPU here
        };
        let device = host.device.cast::<ID3D12Device1>().unwrap();
        let code = crate::host::compile(CS, windows::core::s!("main"), windows::core::s!("cs_5_1")).unwrap();
        // SAFETY: plain object creation; the code lives through the calls,
        // the root signature is inside it.
        let pso: ID3D12PipelineState = unsafe {
            let root: ID3D12RootSignature = device.CreateRootSignature(0, &code).unwrap();
            device
                .CreateComputePipelineState(&D3D12_COMPUTE_PIPELINE_STATE_DESC {
                    pRootSignature: std::mem::transmute_copy(&root),
                    CS: D3D12_SHADER_BYTECODE {
                        pShaderBytecode: code.as_ptr().cast(),
                        BytecodeLength: code.len(),
                    },
                    ..Default::default()
                })
                .unwrap()
        };
        let name = HSTRING::from("rebuilt");
        let live = vec![(name.clone(), Later(pso.clone())), (name.clone(), Later(pso.clone()))];
        let (fresh, rebuilt) = rebuild(&device, &live).expect("rebuilt");
        assert_eq!(rebuilt, Rebuilt { kept: 1, again: 1, refused: 0 });
        // SAFETY: a live pipeline; the name is there already, so refused.
        assert!(unsafe { fresh.StorePipeline(PCWSTR(name.as_ptr()), &pso) }.is_err());
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("rebuilt.bin");
        // SAFETY: a plain query.
        let size = unsafe { fresh.GetSerializedSize() };
        serialise(&fresh, &tmp, size).unwrap();
        let reopened = open(&device, Blob::Held(std::fs::read(&tmp).unwrap())).expect("a library");
        assert!(!matches!(reopened._blob, Blob::None), "the rebuilt library was refused");
    }

    #[test]
    fn saves_of_large_libraries_wait_longer() {
        let s = |bytes, asked| save_every_for(bytes, asked).as_secs();
        assert_eq!(s(0, None), 20);
        assert_eq!(s(256 << 20, None), 20);
        assert_eq!(s(1 << 30, None), 80);
        assert_eq!(s(4_781_301_298, None), 356);
        assert_eq!(s(4_781_301_298, Some(20)), 20);
    }

    #[test]
    fn names_change_with_what_goes_into_the_pipeline() {
        let a = name("graphics", b"root", &[b"vs", b"ps"], "state");
        assert_eq!(a, name("graphics", b"root", &[b"vs", b"ps"], "state"));
        assert_ne!(a, name("graphics", b"root", &[b"vs", b"ps2"], "state"));
        assert_ne!(a, name("graphics", b"root", &[b"vs", b"ps"], "state2"));
        assert_ne!(a, name("graphics", b"root2", &[b"vs", b"ps"], "state"));
        assert_ne!(a, name("mesh", b"root", &[b"vs", b"ps"], "state"));
        // Parts do not run into each other.
        assert_ne!(a, name("graphics", b"root", &[b"vsp", b"s"], "state"));
    }

    /// Inside `name_only` nothing is loaded or made: the first name asked for
    /// comes back, and the thread makes pipelines again after it, also after a
    /// panic inside it.
    #[test]
    fn naming_only_makes_nothing_and_ends() {
        let asked = std::cell::Cell::new(0);
        let ask = |name: &str| {
            pipeline(
                name,
                |_, _| {
                    asked.set(asked.get() + 1);
                    Err(windows::core::Error::empty())
                },
                || {
                    asked.set(asked.get() + 1);
                    Err(windows::core::Error::empty())
                },
            )
        };
        let name = name_only(|| {
            assert!(naming_only());
            assert!(ask("first").is_err());
            assert!(ask("second").is_err());
        });
        assert_eq!(name.as_deref(), Some("first"));
        assert_eq!(asked.get(), 0, "the library or the driver was asked");
        assert!(!naming_only());
        assert_eq!(name_only(|| ()), None, "nothing asked for, no name");
        let panicked = std::panic::catch_unwind(|| name_only(|| panic!("inside")));
        assert!(panicked.is_err());
        assert!(!naming_only(), "a panic left the thread naming only");
    }

    /// A pipeline with static samplers is made, not looked up in the library
    /// (with or without a host); the guard gives the setting back.
    #[test]
    fn pipelines_with_static_samplers_skip_the_library() {
        let looked = std::cell::Cell::new(false);
        {
            let _guard = with_static_samplers(true, None);
            let made = pipeline(
                "with static samplers",
                |_, _| {
                    looked.set(true);
                    Err(windows::core::Error::empty())
                },
                || Err(windows::core::Error::empty()),
            );
            assert!(made.is_err());
            assert!(!looked.get(), "the library was asked");
            {
                let _inner = with_static_samplers(false, None);
                assert!(!STATIC_SAMPLERS.get());
            }
            assert!(STATIC_SAMPLERS.get());
        }
        assert!(!STATIC_SAMPLERS.get());
    }

    /// A pipeline that took long is listed as slow, and leaves the list when it
    /// comes quickly (loaded from the library); a quick one is never listed.
    #[test]
    fn a_slow_pipeline_that_comes_quickly_leaves_the_slow_list() {
        let key = "a slow pipeline that comes quickly (test)";
        note_time(key, 10);
        assert!(!slow(key));
        note_time(key, SLOW_MS + 1200);
        assert!(slow(key));
        note_time(key, SLOW_MS);
        assert!(slow(key), "as long as the limit: still slow");
        note_time(key, 3);
        assert!(!slow(key));
    }

    /// Static samplers in their primed places: the pipeline may use the library
    /// (unless `VICTORY_LIBRARY_STATIC_SAMPLERS=0`), under a name that holds the
    /// places; without samplers, or once the guard is gone, names are as before.
    #[test]
    fn primed_static_samplers_keep_the_library_under_their_places() {
        if static_samplers_kept().is_some() {
            return; // set from outside: not the default this checks
        }
        let plain = name("graphics", b"root", &[b"vs", b"ps"], "state");
        {
            let _guard = with_static_samplers(true, Some(&[0, 3]));
            assert!(!STATIC_SAMPLERS.get(), "skips the library");
            let at = name("graphics", b"root", &[b"vs", b"ps"], "state");
            assert_ne!(at, plain);
            {
                let _other = with_static_samplers(true, Some(&[1, 3]));
                assert_ne!(name("graphics", b"root", &[b"vs", b"ps"], "state"), at, "other places, another name");
            }
            assert_eq!(name("graphics", b"root", &[b"vs", b"ps"], "state"), at);
            {
                let _none = with_static_samplers(false, None);
                assert_eq!(name("graphics", b"root", &[b"vs", b"ps"], "state"), plain);
            }
        }
        assert_eq!(name("graphics", b"root", &[b"vs", b"ps"], "state"), plain);
    }

    #[test]
    fn a_rejected_blob_gives_an_empty_library() {
        let Some(device) = crate::host::host().and_then(|h| h.device.cast::<ID3D12Device1>().ok()) else {
            return; // no host GPU here
        };
        let library = open(&device, Blob::Held(b"not a pipeline library".repeat(16))).expect("an empty library");
        // SAFETY: a plain query on a live library.
        assert!(unsafe { library.library.GetSerializedSize() } > 0);
        assert!(matches!(library._blob, Blob::None));
    }

    #[test]
    fn switching_between_hardware_and_warp_preserves_each_cache() {
        use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_12_0;

        // SAFETY: DXGI queries and device creation with valid out parameters.
        let (hardware, warp) = unsafe {
            let factory: IDXGIFactory4 = CreateDXGIFactory2(DXGI_CREATE_FACTORY_FLAGS(0)).unwrap();
            let Ok(warp) = factory.EnumWarpAdapter::<IDXGIAdapter1>() else {
                return; // no WARP adapter here
            };
            let mut hardware: Option<ID3D12Device> = None;
            let mut software: Option<ID3D12Device> = None;
            let Ok(()) = D3D12CreateDevice(None, D3D_FEATURE_LEVEL_12_0, &mut hardware) else {
                return; // no D3D12 hardware device here
            };
            D3D12CreateDevice(&warp, D3D_FEATURE_LEVEL_12_0, &mut software).unwrap();
            (hardware.unwrap(), software.unwrap())
        };
        let hardware_adapter = device_adapter(&hardware).expect("identify the hardware device");
        if hardware_adapter.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32 != 0 {
            return; // the default device is WARP too
        }
        let warp_adapter = device_adapter(&warp).expect("identify WARP");
        if warp_adapter.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32 == 0 {
            return; // DXGI may return hardware under Proton
        }
        let root = tempfile::tempdir().unwrap();
        let hardware_path = adapter_dir(root.path(), &hardware_adapter);
        let warp_path = adapter_dir(root.path(), &warp_adapter);
        assert_ne!(hardware_path, warp_path);
        let save = |device: &ID3D12Device, path: &Path| {
            let mut library = open(&device.cast().unwrap(), Blob::None).expect("D3D12 pipeline library");
            library.cache = Some(path.to_path_buf());
            library.added.store(1, Ordering::Relaxed);
            assert!(save_library(&library, false).unwrap() > 0);
            std::fs::read(path.join(LIBRARY_FILE)).unwrap()
        };
        let hardware_bytes = save(&hardware, &hardware_path);
        let warp_bytes = save(&warp, &warp_path);
        for (device, path, contents) in [
            (&hardware, &hardware_path, &hardware_bytes),
            (&warp, &warp_path, &warp_bytes),
            (&hardware, &hardware_path, &hardware_bytes),
        ] {
            let (blob, save_to, scoped) = load_cache(root.path(), Some(path.clone()));
            assert_eq!(blob.bytes(), contents.as_slice());
            assert_eq!(save_to.as_ref(), Some(path));
            assert!(scoped);
            let library = open(&device.cast().unwrap(), blob).expect("reopen adapter library");
            assert_eq!(library._blob.bytes(), contents.as_slice());
        }
        eprintln!("verified D3D12 library switching between {:?} and {:?}", hardware_path.file_name(), warp_path.file_name());
        assert!(!root.path().join(LIBRARY_FILE).exists());
    }

    #[test]
    fn legacy_cache_is_read_only_and_an_unreadable_scope_is_protected() {
        let root = tempfile::tempdir().unwrap();
        let legacy = root.path().join(LIBRARY_FILE);
        let pending = root.path().join(NEXT_FILE);
        std::fs::write(&legacy, b"old").unwrap();
        std::fs::write(&pending, b"pending").unwrap();
        let scoped = root.path().join("adapters/hardware");
        let (blob, save_to, found) = load_cache(root.path(), Some(scoped.clone()));
        assert_eq!(blob.bytes(), b"pending");
        assert_eq!(save_to.as_ref(), Some(&scoped));
        assert!(!found);
        assert_eq!(std::fs::read(&legacy).unwrap(), b"old");
        assert_eq!(std::fs::read(&pending).unwrap(), b"pending");
        assert!(load_cache(root.path(), None).1.is_none());

        std::fs::create_dir_all(scoped.join(LIBRARY_FILE)).unwrap();
        let (blob, save_to, found) = load_cache(root.path(), Some(scoped.clone()));
        assert!(blob.bytes().is_empty());
        assert!(save_to.is_none());
        assert!(!found);

        std::fs::remove_dir(scoped.join(LIBRARY_FILE)).unwrap();
        std::fs::write(scoped.join(LIBRARY_FILE), b"").unwrap();
        let (blob, save_to, found) = load_cache(root.path(), Some(scoped.clone()));
        assert!(blob.bytes().is_empty());
        assert_eq!(save_to, Some(scoped));
        assert!(found);
    }

    #[test]
    fn a_new_save_supersedes_an_existing_pending_library() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(NEXT_FILE), b"stale pending").unwrap();
        let tmp = dir.path().join("test.tmp");
        std::fs::write(&tmp, b"new").unwrap();
        assert!(!replace_library(dir.path(), &tmp).unwrap());
        assert_eq!(read_scoped(dir.path()).unwrap().unwrap().bytes(), b"new");
        assert!(!dir.path().join(NEXT_FILE).exists());
    }

    /// A mapped file reads as the file's bytes, a file written through a
    /// mapping holds what was written, and the library's file can be
    /// replaced while it is mapped (or the new one waits as the next).
    #[test]
    fn the_library_file_is_mapped_and_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LIBRARY_FILE);
        assert!(read_scoped(dir.path()).unwrap().is_none(), "no file yet");
        std::fs::write(&path, b"").unwrap();
        assert!(matches!(read_scoped(dir.path()).unwrap(), Some(Blob::None)), "an empty file");
        let old: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        std::fs::write(&path, &old).unwrap();
        let blob = read_scoped(dir.path()).unwrap().unwrap();
        assert!(matches!(blob, Blob::Mapped(_)) || !mapped());
        assert_eq!(blob.bytes(), &old[..]);
        // A save while the old file is mapped.
        let tmp = path.with_extension("tmp");
        let new: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
        {
            let mut file = Mapped::create(&tmp, new.len()).expect("a new file, mapped");
            file.bytes_mut().copy_from_slice(&new);
        }
        assert_eq!(std::fs::read(&tmp).unwrap(), new);
        replace_library(dir.path(), &tmp).unwrap();
        assert!(!tmp.exists());
        // The mapping still reads the old library.
        assert_eq!(blob.bytes(), &old[..]);
        drop(blob);
        // The next start reads the new one, wherever the save left it.
        assert_eq!(read_scoped(dir.path()).unwrap().unwrap().bytes(), &new[..]);
        assert!(!dir.path().join(NEXT_FILE).exists());
    }

    /// The bytes at `at` of the pattern the test below writes.
    fn pattern(at: usize, out: &mut [u8]) {
        for (i, word) in out.chunks_exact_mut(4).enumerate() {
            let v = ((at / 4 + i) as u32).wrapping_mul(2_654_435_761).wrapping_add(1);
            word.copy_from_slice(&v.to_le_bytes());
        }
    }

    /// A file of `len` bytes (whole MiB) of [`pattern`], written past the
    /// system's cache: none of its pages is in memory afterwards. False
    /// where the folder's file system does not take such writes.
    fn write_uncached(path: &std::path::Path, len: usize) -> bool {
        use std::io::Write;
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH
        const UNCACHED: u32 = 0x2000_0000 | 0x8000_0000;
        const CHUNK: usize = 1 << 20;
        let Ok(mut file) = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(UNCACHED)
            .open(path)
        else {
            return false;
        };
        // Such writes want a buffer on a sector boundary.
        let mut store = vec![0u8; CHUNK + 4096];
        let start = store.as_ptr().align_offset(4096);
        for at in (0..len).step_by(CHUNK) {
            let chunk = &mut store[start..start + CHUNK];
            pattern(at, chunk);
            if file.write_all(chunk).is_err() {
                return false;
            }
        }
        true
    }

    /// The device loss of runs 72, 73 and 82: the library's file is
    /// replaced while it is mapped, and pages of the mapping that were not
    /// in memory then are read afterwards (in the runs: pages the trim let
    /// go and Windows gave to something else). With the file's handle kept
    /// open they still read as the old file. (With it closed, as before,
    /// all but the first few read as zeros on the PC this was found on.)
    #[test]
    fn a_replaced_library_file_still_reads_from_the_disk() {
        const LEN: usize = 8 << 20;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LIBRARY_FILE);
        if !write_uncached(&path, LEN) {
            return; // no uncached writes here: nothing to show
        }
        let mapped = Mapped::open_holding(&path, true).expect("the file, mapped");
        // A save: the new library, renamed over the mapped one.
        let tmp = path.with_extension("tmp");
        {
            let mut file = Mapped::create(&tmp, LEN).expect("a new file, mapped");
            file.bytes_mut().fill(0xEE);
        }
        replace_library(dir.path(), &tmp).unwrap();
        // Every page of the old mapping, read for the first time now.
        let mut expected = vec![0u8; 4096];
        for (page, bytes) in mapped.bytes().chunks(4096).enumerate() {
            pattern(page * 4096, &mut expected);
            assert!(bytes == &expected[..], "page {page} of the replaced library no longer reads as the old file");
        }
    }

    #[test]
    fn concurrent_write_atomically_never_fails_or_truncates() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("host-pipelines.bin");
        let threads: Vec<_> = (0..4)
            .map(|t| {
                let target = target.clone();
                std::thread::spawn(move || {
                    let payload = vec![b'a' + t as u8; 4096];
                    for _ in 0..30 {
                        write_atomically(&target, &payload).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let final_bytes = std::fs::read(&target).unwrap();
        assert_eq!(final_bytes.len(), 4096);
        assert!(final_bytes.iter().all(|&b| b == final_bytes[0]));
    }

    #[test]
    fn live_pipelines_deduplicates_by_name_without_pinning_duplicates() {
        use std::sync::Arc;

        let mut live: LivePipelines<Arc<u32>> = LivePipelines::new();
        let name_a = HSTRING::from("pipeline-a");
        let name_b = HSTRING::from("pipeline-b");
        let name_c = HSTRING::from("pipeline-c");

        let pso_a1 = Arc::new(1);
        let pso_a2 = Arc::new(2);
        let pso_b = Arc::new(3);
        let pso_c = Arc::new(4);

        assert!(live.record(&name_a, || Arc::clone(&pso_a1)));
        // Repeated recordings of the same name must not add entries or clone/pin
        // additional handles.
        assert!(!live.record(&name_a, || Arc::clone(&pso_a2)));
        assert!(!live.record(&name_a, || Arc::clone(&pso_a1)));
        assert_eq!(live.len(), 1);
        assert_eq!(live.again(), 2);
        assert_eq!(Arc::strong_count(&pso_a1), 2, "only one ref pinned in LIVE");
        assert_eq!(Arc::strong_count(&pso_a2), 1, "duplicate handle must not be retained");

        // Distinct names are stored separately.
        assert!(live.record(&name_b, || Arc::clone(&pso_b)));
        assert!(live.record(&name_c, || Arc::clone(&pso_c)));
        assert_eq!(live.len(), 3);
        assert_eq!(live.again(), 2);

        let (entries, skipped_again) = live.take();
        assert_eq!(skipped_again, 2);
        assert_eq!(entries.len(), 3);
        assert_eq!(live.len(), 0);
        assert_eq!(live.again(), 0);
        drop(entries);
        assert_eq!(Arc::strong_count(&pso_a1), 1);
        assert_eq!(Arc::strong_count(&pso_b), 1);
        assert_eq!(Arc::strong_count(&pso_c), 1);
    }

    #[test]
    fn compact_skips_cleanly_when_writer_lock_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let library_path = dir.path().join(LIBRARY_FILE);
        std::fs::write(&library_path, b"original-library").unwrap();

        // Simulate another process holding the shared directory's writer lock.
        let held_lock = writer(dir.path(), std::time::Duration::ZERO).expect("acquire writer lock");
        let compacted = AtomicBool::new(false);
        let write_invoked = AtomicBool::new(false);

        let outcome = compact_to_dir(dir.path(), std::time::Duration::ZERO, &compacted, |tmp| {
            write_invoked.store(true, Ordering::Relaxed);
            std::fs::write(tmp, b"clobbered")
        })
        .unwrap();

        assert_eq!(outcome, CompactWrite::Locked);
        assert!(!write_invoked.load(Ordering::Relaxed), "must not rebuild or write while locked");
        assert!(!compacted.load(Ordering::Relaxed), "COMPACTED must remain false when locked");
        assert_eq!(std::fs::read(&library_path).unwrap(), b"original-library");
        assert!(!library_path.with_extension("tmp").exists());

        // Once the other writer releases the lock, compaction succeeds.
        drop(held_lock);
        let outcome = compact_to_dir(dir.path(), std::time::Duration::ZERO, &compacted, |tmp| {
            std::fs::write(tmp, b"rebuilt-after-unlock")
        })
        .unwrap();

        assert_eq!(outcome, CompactWrite::Written(()));
        assert!(compacted.load(Ordering::Relaxed));
        assert_eq!(std::fs::read(&library_path).unwrap(), b"rebuilt-after-unlock");
    }

    #[test]
    fn compact_cleans_up_temp_and_keeps_uncompacted_on_write_error() {
        let dir = tempfile::tempdir().unwrap();
        let library_path = dir.path().join(LIBRARY_FILE);
        std::fs::write(&library_path, b"original-library").unwrap();

        let compacted = AtomicBool::new(false);
        let res: std::io::Result<CompactWrite<()>> =
            compact_to_dir(dir.path(), std::time::Duration::ZERO, &compacted, |tmp| {
                std::fs::write(tmp, b"partial-data")?;
                Err(std::io::Error::other("simulated serialise failure"))
            });

        assert!(res.is_err());
        assert!(!compacted.load(Ordering::Relaxed));
        assert_eq!(std::fs::read(&library_path).unwrap(), b"original-library");
        assert!(!library_path.with_extension("tmp").exists());
    }
}
