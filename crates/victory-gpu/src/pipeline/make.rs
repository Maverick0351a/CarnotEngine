//! Host pipelines are made by workers, not by the title thread that first
//! records a draw with them. Translating a shader and the host driver's
//! compile take from milliseconds to seconds each (structurisation of the
//! biggest compute programs ~0.4 s, some driver compiles 3.4 s), and
//! the title's first world frame wants over 1,200 new pipelines: made
//! on its recording threads, that frame took more than 30 s and the
//! title's GPU watchdog ended the run (decision 0007, "Pipelines made off
//! the title's threads").
//!
//! A first use queues the pipeline and waits for it within a budget per
//! frame, so the cheap ones (menus, one-off passes such as a colour-grading
//! bake) are there at once as before; past the budget a draw or dispatch
//! whose pipeline is not ready is dropped, as an untranslated one is.
//!
//! The default budget is half a second per title frame. A pass the title
//! runs only once and whose pipeline takes longer is lost. Passes over the
//! screen (no vertex input, no depth) have workers and a longer budget of
//! their own ([`screen_budget`]): the title fills its lighting tables with
//! such draws once, at the world's first frame, and behind a world's worth of
//! pipelines they were dropped; that run had no lamps and no diffuse light to
//! its end (run textures-d2, the first after a new translation; Belobug
//! 18e57db8 found the same).

use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT;

use super::Shader;
use super::host::{GraphicsState, HostPipeline};

/// What a host pipeline is made from, and the host pipeline once made.
pub(crate) struct Pending {
    shaders: Vec<Arc<Shader>>,
    pub(crate) graphics: Option<Box<GraphicsState>>,
    queue_state: AtomicU8,
    /// Taken by a worker from [`Queue::slow`].
    was_slow: AtomicBool,
    /// Taken by a worker from the early or the slow list ([`keep_free`]).
    was_unasked: AtomicBool,
    /// A compute one taken by a worker from [`Queue::early`] or
    /// [`Queue::slow`] while [`compute_kept`] is on.
    was_early_compute: AtomicBool,
    made: OnceLock<Option<HostPipeline>>,
    /// What identifies it across runs (shader containers and state), and
    /// whether a draw or dispatch has requested it yet.
    key: String,
    used: AtomicBool,
    /// A pass over the screen ([`GraphicsState::screen_pass`]) or a confirmed
    /// opening-scene / bake producer that must never sit behind cold RT shaders.
    screen: bool,
    /// A skinned mesh ([`GraphicsState::skinned`]): a person's skin, hair,
    /// or body, waited for like a pass over the screen ([`character_wait`]).
    character: bool,
    /// Confirmed first-scene / bake producer prepared early even on a cold cache.
    scene_input: bool,
    /// Why this pipeline is intentionally skipped (e.g. RT resolve without BVH).
    left_out: Option<&'static str>,
    /// A compute program known to take seconds to make ([`long_compute`]).
    long: bool,
    /// The last title frame a draw asked for it and found it not made
    /// ([`newest`]).
    asked_frame: AtomicU64,
    /// The worker thread making it now (its Windows thread id, and `1 << 32`
    /// for a worker of passes over the screen alone; 0: none), and how many
    /// draws are waiting for it this moment ([`boost`]).
    maker: AtomicU64,
    waiters: AtomicU32,
    /// One build at a time: a build the memory guard put off leaves `made`
    /// unset (so it is made again), which `OnceLock::get_or_init` alone cannot
    /// do.
    building: Mutex<()>,
    /// Until when (`crate::host::now_ms`) a compile put off for the PC's low
    /// memory is not tried again.
    retry_at: AtomicU64,
    /// This key exhausted memory inside D3D; its rebuilds share a rate limit.
    driver_oom: AtomicBool,
    /// The first frame whose draw of this pass over the screen was dropped
    /// after the whole wait (`u64::MAX`: none, or already drawn since).
    screen_dropped: AtomicU64,
    /// Draws dropped while it was not made yet ([`most_dropped`]).
    dropped_draws: AtomicU64,
    /// A pass over the screen whose wait ran out ([`screen_wait_once`]).
    ran_out: AtomicBool,
    /// Its build went past the library to the driver's compiler
    /// ([`compile_begins`]): a draw waits no more ([`waits_compiles`]).
    compiling: AtomicBool,
    /// When the last of those began (`host::now_ms`), for [`compile_grace`].
    compile_at: AtomicU64,
    /// A thread of its own makes it for a dispatch ([`hurry`]).
    hurried: AtomicBool,
}

/// Whether a draw keeps waiting for a pipeline the driver is compiling
/// (`VICTORY_PIPELINE_WAIT_COMPILES=1`; off by default). A load from the
/// pipeline library takes about 11 ms; a driver compile took 580 to 720 ms
/// on average (an RTX 4090): the frame's half second of waiting rarely
/// got it, and its draws were dropped all the same after a frame of about
/// 500 ms, often two in a row. Those were the hard stutters while driving
/// into streets not met before. Off, a draw waits through the translation
/// and the library's load as before and stops waiting when the compile
/// begins; its draws are dropped until a worker has made it, as they were
/// past the budget. Passes over the screen and dispatches wait
/// [`compile_grace`] into the compile; on, all wait as before (compute ones
/// made on the asking thread).
fn waits_compiles() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_PIPELINE_WAIT_COMPILES").is_some_and(|v| v == "1"))
}

thread_local! {
    /// The pending pipeline this thread is building ([`Pending::make_with`]).
    static BUILDING: std::cell::Cell<*const Pending> = const { std::cell::Cell::new(std::ptr::null()) };
}

/// Clears [`BUILDING`] when a build ends, a panicking one too.
struct Building;

impl Building {
    fn begin(p: &Pending) -> Building {
        BUILDING.with(|b| b.set(p));
        Building
    }
}

impl Drop for Building {
    fn drop(&mut self) {
        BUILDING.with(|b| b.set(std::ptr::null()));
    }
}

/// The library did not have the pipeline this thread is building, and the
/// driver compiles it now, or one of its shaders is translated afresh (not
/// from the translations on disk): draws waiting for it are woken
/// ([`waits_compiles`]); passes over the screen and dispatches wait out
/// [`compile_grace`] from now at most.
pub(crate) fn compile_begins() {
    let p = BUILDING.with(|b| b.get());
    if p.is_null() {
        return;
    }
    // SAFETY: set by `make_with` on this thread for the time of its build,
    // which is under way: the pending pipeline it borrows is alive.
    let p = unsafe { &*p };
    p.compile_at.store(crate::host::now_ms(), Ordering::SeqCst);
    if !p.compiling.swap(true, Ordering::SeqCst) && p.waiters.load(Ordering::SeqCst) > 0 {
        let (lock, done) = &DONE;
        let _held = lock.lock().unwrap_or_else(|e| e.into_inner());
        done.notify_all();
    }
}

fn named(shaders: &[Arc<Shader>], name: &[u8]) -> bool {
    shaders
        .iter()
        .any(|s| s.stage == "compute" && s.container.windows(name.len()).any(|w| w == name))
}

/// The compute programs that take 7 to 30 s each to make on a cold cache,
/// before the slow list knows any of them ([`compute_first`]).
fn long_compute(shaders: &[Arc<Shader>]) -> bool {
    named(shaders, b"CS_RaytracingResolve") || named(shaders, b"CS_GatherRaymarchedLocalLights")
}

/// Compute shader classes that only feed or walk ray-tracing structures and
/// produce unused work when the structure builder is off and every ray misses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeadRtKind {
    /// `CSComputeSkinning*`: poses animated meshes solely for BVH input.
    /// Non-RT skinning (`CS_PedStandardSkinning*`, `CS_PosOnlyLodSkinning*`,
    /// `computeclothSkinning`) uses different names and never matches.
    Skin,
    /// `CSGenerateHairVB`: generates hair geometry for BVH input.
    Hair,
    /// `CS_ScreenProbes_TraceRays*_BVH*`: traces screen probes against BVH
    /// (voxel and fallback forms do not walk BVH and must keep running).
    ProbeTraceBvh,
    /// `CS_RaytraceVBuffer*` (non-Voxels, non-Fallback): traces reflections
    /// against BVH.
    RaytraceVBuffer,
    /// `CS_Primary_GatherCopy`: primary probe gather/copy (opt-in skip via
    /// `VICTORY_RT_SKIP_GATHER_COPY=1`).
    PrimaryGatherCopy,
}

fn dead_rt_kind(container: &[u8]) -> Option<DeadRtKind> {
    let has = |needle: &[u8]| container.windows(needle.len()).any(|w| w == needle);
    if has(b"CSComputeSkinning") {
        Some(DeadRtKind::Skin)
    } else if has(b"CSGenerateHairVB") {
        Some(DeadRtKind::Hair)
    } else if has(b"CS_ScreenProbes_TraceRays")
        && has(b"_BVH")
        && !has(b"Voxels")
        && !has(b"Fallback")
    {
        Some(DeadRtKind::ProbeTraceBvh)
    } else if has(b"CS_RaytraceVBuffer") && !has(b"Voxels") && !has(b"Fallback") {
        Some(DeadRtKind::RaytraceVBuffer)
    } else if has(b"CS_Primary_GatherCopy") {
        Some(DeadRtKind::PrimaryGatherCopy)
    } else {
        None
    }
}

/// Configuration for opt-in skipping of ray-tracing compute passes while the
/// structure builder is off. Independently selectable from `VICTORY_BVH_NO_HIT`
/// so miss-only shaders and skipped producers can be A/B compared separately
/// against the same baseline; always off when `VICTORY_BVH_BUILDER=1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DeadRtPolicy {
    skip_dead: bool,
    skip_gather_copy: bool,
}

impl DeadRtPolicy {
    fn from_env(
        builder_env: Option<&std::ffi::OsStr>,
        skip_dead_env: Option<&std::ffi::OsStr>,
        skip_gather_copy_env: Option<&std::ffi::OsStr>,
    ) -> Self {
        let builder_on = builder_env.is_some_and(|v| v == "1");
        let skip_dead = !builder_on && skip_dead_env.is_some_and(|v| v == "1");
        let skip_gather_copy = !builder_on && skip_gather_copy_env.is_some_and(|v| v == "1");
        Self {
            skip_dead,
            skip_gather_copy,
        }
    }

    fn current() -> Self {
        static POLICY: OnceLock<DeadRtPolicy> = OnceLock::new();
        *POLICY.get_or_init(|| {
            let policy = Self::from_env(
                std::env::var_os("VICTORY_BVH_BUILDER").as_deref(),
                std::env::var_os("VICTORY_RT_SKIP_DEAD").as_deref(),
                std::env::var_os("VICTORY_RT_SKIP_GATHER_COPY").as_deref(),
            );
            if policy.skip_dead || policy.skip_gather_copy {
                tracing::info!(
                    skip_dead = policy.skip_dead,
                    skip_gather_copy = policy.skip_gather_copy,
                    "opt-in ray-tracing compute pass skipping enabled while BVH builder is off"
                );
            }
            policy
        })
    }
}

fn dead_rt_left_out(shaders: &[Arc<Shader>], policy: DeadRtPolicy) -> Option<&'static str> {
    if !policy.skip_dead && !policy.skip_gather_copy {
        return None;
    }
    for shader in shaders {
        if shader.stage != "compute" {
            continue;
        }
        match dead_rt_kind(&shader.container) {
            Some(DeadRtKind::Skin) if policy.skip_dead => {
                return Some("ray-tracing skinning pass without BVH, left out");
            }
            Some(DeadRtKind::Hair) if policy.skip_dead => {
                return Some("ray-tracing hair geometry pass without BVH, left out");
            }
            Some(DeadRtKind::ProbeTraceBvh) if policy.skip_dead => {
                return Some("screen-probe BVH trace pass without BVH, left out");
            }
            Some(DeadRtKind::RaytraceVBuffer) if policy.skip_dead => {
                return Some("ray-tracing vbuffer pass without BVH, left out");
            }
            Some(DeadRtKind::PrimaryGatherCopy) if policy.skip_gather_copy => {
                return Some("primary probe gather-copy pass without BVH, left out");
            }
            _ => {}
        }
    }
    None
}

/// Shader hashes whose pipelines are left out in every build
/// (`VICTORY_LEAVE_OUT=<16 hex digits>[,..]`; `VICTORY_SKIP_PIPELINES` does
/// the same in diagnostics builds only). The decal heap's
/// `CS_DefragHeap_ComputeRelocations` (02384a60fda6f2d0), translatable for
/// 32-lane hosts through host waves that meet by spinning, took 11.85 ms of
/// the card a frame in the first gameplay area (timing run, 2026-11-26).
fn leave_out() -> &'static [String] {
    static HASHES: OnceLock<Vec<String>> = OnceLock::new();
    HASHES.get_or_init(|| {
        std::env::var("VICTORY_LEAVE_OUT")
            .unwrap_or_default()
            .split(',')
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .collect()
    })
}

/// The light in the water's volume, in tiles (`water_shading:CS_TransmissionVolumetrics_Tiled`
/// and `_Tiled_LocalLights`, GTA VI 1.0.2.1): programs of one 64-lane wave a group, which a
/// host of 32-lane waves gets in the wave-wide form only (`victory_shader::emit`, 4 and 7
/// branches taken wave-wide). In that form they leave whole tiles of open water dark, around
/// boats, along shores and under bridges, and take about 15 ms of the card a frame (RTX 5070,
/// runs r_water1 and r_water3 of 2026-11-26: 25 fps with them, 30 without, the blocks gone;
/// fxceless/victory-fork's README of 2026-11-27 names the same two programs and form). Left
/// out there, the water has no light of its own depth (darker, bluer) and no blocks (#739);
/// `VICTORY_WATER_LIGHT=1` (or WATER LIGHT in the F1 menu) runs them again.
const WATER_LIGHT: [&str; 2] = ["5dc3b25986622949", "6f225b641c5b0708"];

fn water_light_left_out(shaders: &[Arc<Shader>]) -> bool {
    static ASKED: OnceLock<bool> = OnceLock::new();
    !*ASKED.get_or_init(|| std::env::var_os("VICTORY_WATER_LIGHT").is_some_and(|v| v == "1"))
        && victory_shader::emit::host_settings()[0] == 32
        && shaders.iter().any(|s| WATER_LIGHT.contains(&s.hash.as_str()))
}

fn left_out(shaders: &[Arc<Shader>], dead_rt: DeadRtPolicy) -> Option<&'static str> {
    if !leave_out().is_empty() && shaders.iter().any(|s| leave_out().contains(&s.hash)) {
        return Some("named in VICTORY_LEAVE_OUT, left out");
    }
    if water_light_left_out(shaders) {
        return Some("the water's tiled light on a host of 32-lane waves (dark blocks; VICTORY_WATER_LIGHT=1 runs it), left out");
    }
    static SKIP_RT_RESOLVE: OnceLock<bool> = OnceLock::new();
    let skip_rt = *SKIP_RT_RESOLVE.get_or_init(|| {
        let builder = std::env::var_os("VICTORY_BVH_BUILDER").is_some_and(|v| v == "1");
        if builder {
            return false;
        }
        // Without BVH, ~1,000 CS_RaytracingResolve shaders shade no hits while
        // clogging the cold compiler queue; skip unless VICTORY_RT_RESOLVE=1.
        std::env::var_os("VICTORY_RT_RESOLVE").is_none_or(|v| v == "0")
    });
    if skip_rt && named(shaders, b"CS_RaytracingResolve") {
        return Some("shades ray-tracing hits without BVH, left out");
    }
    // The screen probes' ray activation runs without the structure builder
    // too: left out, the probes kept stale values and surfaces lit mostly by
    // them took a magenta or violet cast (papers on a wall, irises), at no
    // frame-rate gain (bisected and measured by a tester, issue #2 of the
    // public repository, 2026-11-27). `VICTORY_ACTIVATE_RAYS=0`: left out,
    // as before.
    static SKIP_ACTIVATE_RAYS: OnceLock<bool> = OnceLock::new();
    let skip_activate =
        *SKIP_ACTIVATE_RAYS.get_or_init(|| std::env::var_os("VICTORY_ACTIVATE_RAYS").is_some_and(|v| v == "0"));
    if skip_activate && named(shaders, b"CS_ScreenProbes_ActivateRays") {
        return Some("ray activation shader without BVH, left out");
    }
    if let Some(reason) = dead_rt_left_out(shaders, dead_rt) {
        return Some(reason);
    }
    None
}

/// Confirmed first-scene producers. Prepare these at creation even on a cold
/// launch so cutscene lighting, tiling, and bakes never miss their first frame.
///
/// `61e54e90adccaf6a` is the compute program that builds the heads' blend-shape
/// map, which the title dispatches once: a dispatch dropped while its pipeline
/// was still being made left the faces without their skin, eyes and teeth
/// floating (the pipeline was made 29.8 s after its first bind on an RTX 4090,
/// TaynanGT/Vice-Tay#372; avatarmanz/VIctory-7900XTX#166). Made at creation it
/// was ready 48 s before that bind there.
fn scene_input(shaders: &[Arc<Shader>]) -> bool {
    shaders.iter().any(|s| {
        matches!(
            s.hash.as_str(),
            "970c4fbb3b017c0e"
                | "068c90badc86f1fd"
                | "e4a7e088c7780ce8"
                | "ebe4e53f031f5249"
                | "2cc4c197ee29e291"
                | "369cbe906ea72764"
                | HEAD_BLEND_SHAPE_MAP
        ) || crate::draw::BAKE_PIXEL_SHADERS.contains(&s.hash.as_str())
    })
}

/// The compute program that builds the heads' blend-shape map ([`scene_input`]).
const HEAD_BLEND_SHAPE_MAP: &str = "61e54e90adccaf6a";

// SAFETY: D3D12 objects are free-threaded; the graphics state (whose input
// elements point into its own names) is only read after creation.
unsafe impl Send for Pending {}
// SAFETY: as above.
unsafe impl Sync for Pending {}

impl Pending {
    pub(crate) fn new(shaders: Vec<Arc<Shader>>, graphics: Option<Box<GraphicsState>>) -> Pending {
        Self::new_with(shaders, graphics, DeadRtPolicy::current())
    }

    fn new_with(
        shaders: Vec<Arc<Shader>>,
        graphics: Option<Box<GraphicsState>>,
        dead_rt: DeadRtPolicy,
    ) -> Pending {
        let mut key = blake3::Hasher::new();
        for s in &shaders {
            key.update(s.stage.as_bytes());
            key.update(s.hash.as_bytes());
        }
        key.update(graphics.as_ref().map(|g| g.describe()).unwrap_or_default().as_bytes());
        let scene_input = scene_input(&shaders);
        let screen = (graphics.as_ref().is_some_and(|g| g.screen_pass())
            && shaders.iter().all(|s| s.stage != "mesh"))
            || scene_input;
        let character = character_wait() && graphics.as_ref().is_some_and(|g| g.skinned());
        if character {
            let n = CHARACTERS.fetch_add(1, Ordering::Relaxed) + 1;
            if n.is_power_of_two() {
                tracing::info!(n, "skinned pipelines, waited for as passes over the screen (VICTORY_CHARACTER_WAIT)");
            }
        }
        let left_out = left_out(&shaders, dead_rt);
        let long = long_compute(&shaders);
        Pending {
            screen,
            character,
            scene_input,
            left_out,
            long,
            shaders,
            graphics,
            queue_state: AtomicU8::new(NOT_QUEUED),
            was_slow: AtomicBool::new(false),
            was_unasked: AtomicBool::new(false),
            was_early_compute: AtomicBool::new(false),
            asked_frame: AtomicU64::new(0),
            screen_dropped: AtomicU64::new(u64::MAX),
            dropped_draws: AtomicU64::new(0),
            ran_out: AtomicBool::new(false),
            compiling: AtomicBool::new(false),
            compile_at: AtomicU64::new(0),
            hurried: AtomicBool::new(false),
            made: OnceLock::new(),
            key: key.finalize().to_hex()[..32].to_owned(),
            used: AtomicBool::new(false),
            maker: AtomicU64::new(0),
            waiters: AtomicU32::new(0),
            building: Mutex::new(()),
            retry_at: AtomicU64::new(0),
            driver_oom: AtomicBool::new(false),
        }
    }

    pub(super) fn key(&self) -> &str {
        &self.key
    }

    /// Whether it goes to the screen list and waits up to the screen's
    /// budget.
    fn waits_as_screen(&self) -> bool {
        (self.screen || self.character) && screens_first()
    }

    fn make(&self) {
        self.make_with(|driver_oom| {
            let began = Instant::now();
            let made = HostPipeline::build(&self.shaders, self.graphics.as_deref(), Some(driver_oom));
            super::library::note_time(&self.key, began.elapsed().as_millis() as u64);
            made
        });
    }

    fn make_with(&self, build: impl FnOnce(&mut bool) -> Option<HostPipeline>) {
        {
            let _one = self.building.lock().unwrap_or_else(|e| e.into_inner());
            if self.made.get().is_none() && self.retry_blocked() {
                // A queued worker or synchronous caller may arrive after another
                // has deferred this same object. Release the queue entry as well.
                let _ = self.queue_state.compare_exchange(MAKING, NOT_QUEUED, Ordering::Relaxed, Ordering::Relaxed);
            } else if self.made.get().is_none() {
                let mut driver_oom = false;
                crate::memguard::take_deferred();
                let _building = Building::begin(self);
                // A failed translation must complete this queue entry and wake its waiters:
                // a panic left `made` empty for ever and the worker thread gone with it.
                let (built, deferred) = match catch_unwind(AssertUnwindSafe(|| build(&mut driver_oom))) {
                    Ok(pipeline) => {
                        let guarded = crate::memguard::take_deferred();
                        if driver_oom && pipeline.is_none() {
                            self.driver_oom.store(true, Ordering::Relaxed);
                        }
                        (pipeline, guarded || driver_oom)
                    }
                    Err(_) => {
                        tracing::warn!(shaders = ?self.shaders, "host pipeline build panicked");
                        crate::memguard::take_deferred();
                        (None, false)
                    }
                };
                if !settle(&self.made, built, deferred) && self.made.get().is_none() {
                    self.defer(driver_oom);
                }
            }
        }
        let (lock, done) = &DONE;
        let _held = lock.lock().unwrap_or_else(|e| e.into_inner());
        done.notify_all();
    }
}

/// How long a pipeline whose compile the memory guard put off waits before it
/// is tried again.
const RETRY_AFTER_MS: u64 = 1000;

/// Across the process, at most four new attempts per second on keys previously
/// refused by D3D for memory. New keys and cache hits do not need a retry slot.
const DRIVER_RETRY_INTERVAL_MS: u64 = 250;
static NEXT_DRIVER_RETRY: AtomicU64 = AtomicU64::new(0);

fn reserve_driver_retry(next: &AtomicU64, now: u64) -> bool {
    let at = next.load(Ordering::Relaxed);
    now >= at && next.compare_exchange(at, now.saturating_add(DRIVER_RETRY_INTERVAL_MS),
                                       Ordering::Relaxed, Ordering::Relaxed).is_ok()
}

/// Records what a build gave in `slot`, once: true if it was recorded. A build
/// that gave nothing because the memory guard put off its compile (`deferred`)
/// is not recorded: the pipeline is not refused, only not made yet, and the
/// next ask makes it. (Other refusals are recorded for the run.)
fn settle<T>(slot: &OnceLock<Option<T>>, built: Option<T>, deferred: bool) -> bool {
    if deferred && built.is_none() {
        return false;
    }
    slot.set(built).is_ok()
}

impl Pending {
    /// Whether a compile the memory guard put off waits for its time to be
    /// tried again.
    fn retry_waits(&self) -> bool {
        let at = self.retry_at.load(Ordering::Relaxed);
        if at == 0 {
            return false;
        }
        let now = crate::host::now_ms();
        now < at || (self.driver_oom.load(Ordering::Relaxed) && now < NEXT_DRIVER_RETRY.load(Ordering::Relaxed))
    }

    /// Called under this pipeline's build lock, so duplicate worker/draw asks
    /// cannot bypass its pause or spend a second global retry token.
    fn retry_blocked(&self) -> bool {
        let at = self.retry_at.load(Ordering::Relaxed);
        if at == 0 {
            return false;
        }
        let now = crate::host::now_ms();
        now < at || (self.driver_oom.load(Ordering::Relaxed) && !reserve_driver_retry(&NEXT_DRIVER_RETRY, now))
    }

    /// The build was put off for the PC's low memory: queued again by the next
    /// ask after [`RETRY_AFTER_MS`], not recorded as refused.
    fn defer(&self, driver_oom: bool) {
        static GUARD: AtomicU64 = AtomicU64::new(0);
        static DRIVER: AtomicU64 = AtomicU64::new(0);
        let (counter, reason) = if driver_oom {
            (&DRIVER, "D3D12 returned E_OUTOFMEMORY")
        } else {
            (&GUARD, "memory guard")
        };
        let n = counter.fetch_add(1, Ordering::Relaxed) + 1;
        if n == 1 || n.is_power_of_two() {
            tracing::warn!(
                shaders = ?self.shaders,
                so_far = n, reason,
                "host pipeline not made: {reason}; it is tried again {RETRY_AFTER_MS} ms later, its draws are dropped until then"
            );
        }
        self.retry_at.store(crate::host::now_ms() + RETRY_AFTER_MS, Ordering::Relaxed);
        self.queue_state.store(NOT_QUEUED, Ordering::Relaxed);
        self.hurried.store(false, Ordering::Relaxed);
    }
}

/// Why a pipeline has no host pipeline (diagnostics): left out on purpose
/// ([`left_out`]), its shaders that do not translate, else "refused" or
/// "being made"; `None` if it has one. (A pipeline left out is never made:
/// it was counted as "being made" in every frame, some 630 indirect
/// ray-tracing resolves a frame in gameplay, while no pipeline was queued.)
#[cfg(feature = "diagnostics")]
pub(crate) fn missing(p: &Pending) -> Option<String> {
    if let Some(why) = p.left_out {
        return Some(format!("left out on purpose: {why}"));
    }
    match p.made.get() {
        Some(Some(_)) => None,
        None => Some("being made".into()),
        Some(None) => {
            let failed: Vec<String> = p
                .shaders
                .iter()
                .filter(|s| matches!(s.translated.get(), Some(None)))
                .map(|s| format!("{} {}", s.stage, s.hash))
                .collect();
            Some(if failed.is_empty() {
                format!("refused {:?}", p.shaders)
            } else {
                failed.join(" + ")
            })
        }
    }
}

/// The hashes of the shaders `p` is made of.
pub(crate) fn hashes(p: &Pending) -> String {
    let hashes: Vec<&str> = p.shaders.iter().map(|s| s.hash.as_str()).collect();
    hashes.join("+")
}

/// Signalled whenever a worker has made a pipeline.
static DONE: (Mutex<()>, Condvar) = (Mutex::new(()), Condvar::new());

/// Waiting allowed per title frame, over all threads.
fn wait_budget() -> Duration {
    static BUDGET: OnceLock<Duration> = OnceLock::new();
    *BUDGET.get_or_init(|| {
        let millis = std::env::var("VICTORY_PIPELINE_WAIT_MS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(500);
        tracing::info!(millis, "host pipeline wait budget per frame");
        Duration::from_millis(millis)
    })
}

/// As [`wait_budget`], for passes over the screen (`VICTORY_SCREEN_WAIT_MS`,
/// 10 s; 0: like the others). Below the title's 30 s watchdog.
fn screen_budget() -> Duration {
    static BUDGET: OnceLock<Duration> = OnceLock::new();
    *BUDGET.get_or_init(|| {
        let millis = std::env::var("VICTORY_SCREEN_WAIT_MS").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(10_000);
        Duration::from_millis(millis)
    })
}

/// Whether passes over the screen go before the others.
fn screens_first() -> bool {
    !screen_budget().is_zero()
}

/// `VICTORY_CHARACTER_WAIT=1`: draws of skinned meshes wait for their
/// pipeline as passes over the screen do, instead of being dropped past the
/// frame's budget. On a cold library a character's body was missing for
/// seconds while its pipeline was made. Off: they wait as other draws, as
/// before.
fn character_wait() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_CHARACTER_WAIT").is_some_and(|v| v == "1"))
}

/// Skinned pipelines seen ([`character_wait`]).
static CHARACTERS: AtomicU64 = AtomicU64::new(0);

/// `VICTORY_SCREEN_EARLY=1`: a pass over the screen goes in the screen list
/// when the title creates it, not only once a draw asks for it, so it is not
/// queued behind the slow list or behind the requests of other draws. Screen
/// passes had sat 104 s in the queue behind about 2,100 slow-list creates,
/// their waits ran out 10 s at a time, and the title's 30 s watchdog killed
/// it. Off by default.
fn screen_early() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_SCREEN_EARLY").is_some_and(|v| v == "1"))
}

/// Pipelines queued and not made yet.
static WAITING: AtomicU64 = AtomicU64::new(0);

/// Draws and dispatches (direct and indirect) asked of a pipeline left out on
/// purpose ([`left_out`]), since the last [`take_left_out`].
static LEFT_OUT: AtomicU64 = AtomicU64::new(0);

/// See [`LEFT_OUT`] (for the frame line).
pub(crate) fn take_left_out() -> u64 {
    LEFT_OUT.swap(0, Ordering::Relaxed)
}

/// Pipelines queued and not made yet (for the frame line).
pub(crate) fn waiting() -> u64 {
    WAITING.load(Ordering::Relaxed)
}

/// The host pipeline if it is made (or is made within the frame's budget);
/// queues it on first use.
pub(crate) fn ready(p: &Arc<Pending>) -> Option<&HostPipeline> {
    if p.left_out.is_some() {
        LEFT_OUT.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    // A still-pending pipeline was requested by the title too. Prewarm it
    // on the next launch, even if this run never got to use it.
    if !p.used.load(Ordering::Relaxed) && !p.used.swap(true, Ordering::Relaxed) {
        super::library::note_used(&p.key);
    }
    if p.made.get().is_none() {
        let frame = crate::frame::current();
        p.asked_frame.store(frame, Ordering::Relaxed);
        start(p, REQUESTED);
        // (A compile put off for memory is not waited for: nothing makes it
        // until its pause is over.)
        if !p.retry_waits() {
            if p.graphics.is_none() && compute_waits() && compute_room(frame) {
                let began = Instant::now();
                if waits_compiles() {
                    // Made here, or waited for while a worker makes it.
                    p.make();
                } else {
                    // Made at once by a thread of its own, and waited for
                    // until it is made, or [`compile_grace`] into a compile.
                    hurry(p);
                    wait_loop(p, compute_left(frame), Some(compile_grace()));
                    if p.made.get().is_none() {
                        dropped(p, frame);
                    }
                }
                compute_spent(frame, began.elapsed());
            } else {
                let frame = crate::frame::current();
                wait(p, frame);
                if p.graphics.is_some() && p.made.get().is_none() {
                    p.dropped_draws.fetch_add(1, Ordering::Relaxed);
                }
                if p.made.get().is_none() {
                    dropped(p, frame);
                }
            }
        }
    }
    if p.screen && p.screen_dropped.load(Ordering::Relaxed) != u64::MAX {
        screen_drawn(p);
    }
    p.made.get()?.as_ref()
}

/// The host pipeline if it is made; otherwise queues it (on first use) and
/// returns `None` at once, for a draw that has another pipeline to fall back
/// on meanwhile.
pub(crate) fn made_or_start(p: &Arc<Pending>) -> Option<&HostPipeline> {
    if p.left_out.is_some() {
        return None;
    }
    if !p.used.load(Ordering::Relaxed) && !p.used.swap(true, Ordering::Relaxed) {
        super::library::note_used(&p.key);
    }
    match p.made.get() {
        Some(made) => made.as_ref(),
        None => {
            start(p, REQUESTED);
            None
        }
    }
}

/// The pipelines a frame's draws were dropped for, logged when the next
/// frame drops one (at most 4 lines a second, `VICTORY_PIPELINE_DROP_LOG=0`:
/// none). A scene can drop hundreds of draws a frame for many frames in a
/// row; these say which pipelines they waited on.
#[derive(Default)]
struct Dropped {
    frame: u64,
    draws: u64,
    pipelines: std::collections::HashSet<usize>,
    keys: Vec<String>,
    logged_at: Option<Instant>,
    lines: u32,
    skipped: u64,
}

fn dropped(p: &Arc<Pending>, frame: u64) {
    static ON: OnceLock<bool> = OnceLock::new();
    if !*ON.get_or_init(|| std::env::var_os("VICTORY_PIPELINE_DROP_LOG").is_none_or(|v| v != "0")) {
        return;
    }
    static DROPPED: Mutex<Option<Dropped>> = Mutex::new(None);
    let mut d = DROPPED.lock().unwrap_or_else(|e| e.into_inner());
    let d = d.get_or_insert_with(Dropped::default);
    if d.frame != frame {
        if d.draws > 0 {
            let now = Instant::now();
            if d.logged_at.is_none_or(|at| now - at >= Duration::from_secs(1)) {
                d.logged_at = Some(now);
                d.lines = 0;
            }
            if d.lines < 4 {
                d.lines += 1;
                tracing::info!(
                    frame = d.frame,
                    draws = d.draws,
                    pipelines = d.pipelines.len(),
                    frames_not_logged = d.skipped,
                    keys = %d.keys.join(" "),
                    "draws dropped for pipelines not made yet"
                );
                d.skipped = 0;
            } else {
                d.skipped += 1;
            }
        }
        d.frame = frame;
        d.draws = 0;
        d.pipelines.clear();
        d.keys.clear();
    }
    d.draws += 1;
    if d.pipelines.insert(Arc::as_ptr(p) as usize) && d.keys.len() < 16 {
        d.keys.push(p.key.clone());
    }
}

/// Whether a dispatch waits for its compute pipeline until it is made,
/// whatever the frame's budget ([`wait_budget`]); a draw still waits within
/// the budget and is dropped while its pipeline is not there.
///
/// A dropped draw is drawn again in the next frame. A dropped dispatch may
/// not be: the title runs some compute passes once, when a scene changes
/// (a buffer reset or cleared), and what they leave is read for as long as
/// the scene lasts. In the prison corridor a compute program met for the
/// first time took 4.4 s to make on a 16 GB machine; its one dispatch was
/// dropped after the half second of budget, and the windows of the room
/// before stayed blended over the whole picture for minutes (run 195).
/// A wait of seconds once (the pipeline library has it on the next run)
/// against a picture wrong until the scene ends.
/// On by default; `VICTORY_PIPELINE_COMPUTE_WAIT=0`: within the budget, as
/// before.
fn compute_waits_most() -> Duration {
    static MOST: OnceLock<Duration> = OnceLock::new();
    *MOST.get_or_init(|| {
        let ms = std::env::var("VICTORY_PIPELINE_COMPUTE_WAIT_MS").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(3000);
        Duration::from_millis(ms)
    })
}

/// The frame [`compute_spent`] counts for, and what its dispatches waited
/// for their compute pipelines so far.
static COMPUTE_SPENT: Mutex<(u64, Duration)> = Mutex::new((u64::MAX, Duration::ZERO));

/// A delayed request or completion must leave a newer frame's budget intact.
fn time_for_frame(spent: &mut (u64, Duration), frame: u64) -> Option<&mut Duration> {
    if spent.0 == u64::MAX || frame > spent.0 {
        *spent = (frame, Duration::ZERO);
    }
    (spent.0 == frame).then_some(&mut spent.1)
}

/// Whether a dispatch of `frame` may still wait for its compute pipeline
/// until it is made: after completed waits reach [`compute_waits_most`]
/// (`VICTORY_PIPELINE_COMPUTE_WAIT_MS`, 3000), later dispatches use the ordinary
/// budget. An inline call can still run over the remaining time. On a first
/// run, with nothing in the pipeline library,
/// one frame of the prologue met dozens of compute programs and made them
/// one after the other for over 30 s; the title's own watchdog ends the game
/// when its frames stop that long (the access violation at
/// `+0x23cf683`, #1031, #1428).
fn compute_room(frame: u64) -> bool {
    !compute_left(frame).is_zero()
}

/// What is left of frame `frame`'s [`compute_waits_most`].
fn compute_left(frame: u64) -> Duration {
    let mut spent = COMPUTE_SPENT.lock().unwrap_or_else(|e| e.into_inner());
    time_for_frame(&mut spent, frame).map_or(Duration::ZERO, |time| compute_waits_most().saturating_sub(*time))
}

/// `VICTORY_PIPELINE_COMPILE_GRACE_MS` (default 50): how long a pass over the
/// screen or a dispatch still waits for its pipeline once the build has gone
/// to the driver's compiler or translates a shader afresh
/// ([`compile_begins`]), counted from then. A pipeline the driver keeps in
/// its cache on disk (`victory warm --waited`) comes within it; a compile of
/// its own does not, and the frame goes on without it. Waiting for those
/// froze the game for 3 to 11 s at a time on an RTX 4090: compute pipelines made
/// on the title's own thread (8.5 s in the driver for one of them), and a
/// pass over the screen waited its whole 10 s.
fn compile_grace() -> Duration {
    static GRACE: OnceLock<Duration> = OnceLock::new();
    *GRACE.get_or_init(|| {
        let ms = std::env::var("VICTORY_PIPELINE_COMPILE_GRACE_MS").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(50);
        Duration::from_millis(ms)
    })
}

/// Threads of their own making a compute pipeline a dispatch asked for
/// ([`hurry`]), and how many may at once.
static HURRYING: AtomicU64 = AtomicU64::new(0);
const HURRY_MOST: u64 = 4;

/// A dispatch asks for a compute pipeline no worker has taken yet: it is made
/// at once on a thread of its own, at the title's priority, as the title's own
/// thread made it before (which no longer does, so that a compile cannot hold
/// it), instead of after the workers' queue. A worker that takes it meanwhile
/// waits for that build and finds it made.
fn hurry(p: &Arc<Pending>) {
    if p.made.get().is_some() || p.maker.load(Ordering::SeqCst) != 0 || p.hurried.swap(true, Ordering::SeqCst) {
        return;
    }
    if HURRYING.fetch_add(1, Ordering::SeqCst) >= HURRY_MOST {
        HURRYING.fetch_sub(1, Ordering::SeqCst);
        p.hurried.store(false, Ordering::SeqCst);
        return;
    }
    let q = p.clone();
    let spawned = std::thread::Builder::new().name("victory-pipeline-asked".into()).spawn(move || {
        q.make();
        HURRYING.fetch_sub(1, Ordering::SeqCst);
    });
    if spawned.is_err() {
        HURRYING.fetch_sub(1, Ordering::SeqCst);
        p.hurried.store(false, Ordering::SeqCst);
    }
}

/// `took` was waited by a dispatch of `frame` for its compute pipeline.
fn compute_spent(frame: u64, took: Duration) {
    let mut spent = COMPUTE_SPENT.lock().unwrap_or_else(|e| e.into_inner());
    let Some(time) = time_for_frame(&mut spent, frame) else { return };
    *time += took;
    if *time >= compute_waits_most() && *time - took < compute_waits_most() {
        tracing::info!(frame, waited_ms = time.as_millis() as u64, "compute pipelines: this frame waited its most for them; the rest are made by the workers");
    }
}

fn compute_waits() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_PIPELINE_COMPUTE_WAIT").is_none_or(|v| v != "0"))
}

/// Makes `p` on this thread if it is not made yet (waiting for a worker
/// that is making it); whether it has a host pipeline.
pub(crate) fn now(p: &Arc<Pending>) -> bool {
    if p.left_out.is_some() {
        return false;
    }
    p.make();
    p.made.get().is_some_and(|made| made.is_some())
}

/// `VICTORY_PIPELINE_PREFETCH=0`: the early list's pipelines are started only
/// when the title creates them, as before.
fn prefetch_on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_PIPELINE_PREFETCH").is_none_or(|v| v != "0"))
}

/// The early list's pipelines by key, made ready from the book of known
/// pipelines (`known::recipes`) before the title creates them, or as the
/// title created them first: one for each key, kept for the run.
static PREFETCHED: Mutex<Option<std::collections::HashMap<String, Arc<Pending>>>> = Mutex::new(None);

/// The pending pipeline for a title pipeline just described: the one made
/// ready for its key if there is one (it may be made already), else `p`.
///
/// Why: the title creates about 900 of the early list's pipelines only when
/// it loads a save, seconds before the world's first frame; loaded from the
/// library then, at 0.2 s each while the title's threads run, 150 were still
/// queued at that frame and the world came in at 3 to 15 fps for 30 to 45 s
/// (RTX 3060). Started from the book at the title's first pipeline, they
/// are loaded during the logos and the menu.
pub(crate) fn adopt(p: Pending) -> Arc<Pending> {
    if !prefetch_on() || !super::library::wanted_early(&p.key) {
        return Arc::new(p);
    }
    let mut map = PREFETCHED.lock().unwrap_or_else(|e| e.into_inner());
    map.get_or_insert_default().entry(p.key.clone()).or_insert_with(|| Arc::new(p)).clone()
}

/// At the title's first pipeline: the early list's pipelines are described
/// from the book and started (once, on a thread of their own).
fn prefetch() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    if !prefetch_on() {
        return;
    }
    ONCE.call_once(|| {
        let Some(dir) = super::library::folder() else { return };
        let _ = std::thread::Builder::new().name("victory-pipeline-prefetch".into()).spawn(move || {
            let began = Instant::now();
            let wanted = super::library::early_keys();
            let recipes = super::known::recipes(&dir, &wanted);
            let described = recipes.len();
            let mut started = 0;
            for (shaders, graphics) in recipes {
                let p = adopt(Pending::new(shaders, graphics));
                if p.queue_state.load(Ordering::Relaxed) == NOT_QUEUED && p.made.get().is_none() {
                    started += 1;
                }
                early_start(&p);
            }
            tracing::info!(
                wanted = wanted.len(),
                described,
                started,
                ms = began.elapsed().as_millis() as u64,
                "the early list's pipelines started from the book (VICTORY_PIPELINE_PREFETCH=0: not)"
            );
        });
    });
}

/// At the title's creation of a pipeline: starts it at once if an earlier
/// run drew with it (during loading, so the world's first frames find it),
/// or if it is a confirmed opening-scene / bake producer.
pub(crate) fn early(p: &Arc<Pending>) {
    prefetch();
    early_start(p);
}

fn early_start(p: &Arc<Pending>) {
    if p.left_out.is_some() {
        return;
    }
    let screen = p.screen && screens_first() && screen_early();
    if !p.shaders.is_empty() && (p.scene_input || screen || super::library::wanted_early(&p.key)) {
        super::library::EARLY.fetch_add(1, Ordering::Relaxed);
        start(p, if p.scene_input { REQUESTED } else { EARLY });
    }
}

/// Whether the frame's budget is one for all threads together: a thread
/// that waits takes what is left of it and gives back what it did not
/// use. Counted only when a wait had ended, the budget was one per thread:
/// each of the title's five recording threads began its first wait of a
/// frame with nothing counted yet and waited the whole half second, 2.5 s
/// of waiting in every frame in which pipelines were being made (runs
/// 34-49: "2504 ms waiting for pipelines" in each such frame).
/// On by default; `VICTORY_PIPELINE_WAIT_SHARED=0` counts as before.
fn shared_budget() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_PIPELINE_WAIT_SHARED").is_none_or(|v| v != "0"))
}

/// Workers raised to the title's priority for a waiting draw, since the start.
static BOOSTED: AtomicU64 = AtomicU64::new(0);

/// Whether the worker making a pipeline a draw waits for runs at the title's
/// own priority while the draw waits. Workers run at the lowest priority
/// (`VICTORY_PIPELINE_LOWEST`), below every title thread: at world entry the
/// title keeps every core busy, and a recording thread waiting for a
/// pipeline (up to `VICTORY_PIPELINE_WAIT_MS` of its frame) can stall behind
/// a starved worker for what a library load does in milliseconds. The waiting
/// thread does nothing meanwhile, so the worker takes its share; the priority
/// goes back when the wait ends, or at the worker's next pipeline. On by
/// default; `VICTORY_PIPELINE_BOOST=0`: as before.
fn boosting() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_PIPELINE_BOOST").is_none_or(|v| v != "0"))
}

/// A worker's own priority between boosts.
fn base_priority(screens_only: bool) -> i32 {
    use windows_sys::Win32::System::Threading::{THREAD_PRIORITY_BELOW_NORMAL, THREAD_PRIORITY_LOWEST};
    let lowest = !screens_only && std::env::var_os("VICTORY_PIPELINE_LOWEST").is_none_or(|v| v != "0");
    if lowest { THREAD_PRIORITY_LOWEST } else { THREAD_PRIORITY_BELOW_NORMAL }
}

/// Sets the priority of the worker making `p`, if one is: the title's own
/// (`up`) or the worker's base again.
fn boost(p: &Pending, up: bool) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenThread, SetThreadPriority, THREAD_PRIORITY_NORMAL, THREAD_SET_LIMITED_INFORMATION,
    };
    if !boosting() {
        return;
    }
    let maker = p.maker.load(Ordering::SeqCst);
    if maker == 0 {
        return;
    }
    let (id, screens_only) = (maker as u32, maker >> 32 != 0);
    // SAFETY: a thread of this process by id; the handle is closed here. A
    // worker that moved on meanwhile takes its base again at its next
    // pipeline.
    unsafe {
        let thread = OpenThread(THREAD_SET_LIMITED_INFORMATION, 0, id);
        if thread.is_null() {
            return;
        }
        let priority = if up { THREAD_PRIORITY_NORMAL } else { base_priority(screens_only) };
        if SetThreadPriority(thread, priority) != 0 && up {
            BOOSTED.fetch_add(1, Ordering::Relaxed);
        }
        CloseHandle(thread);
    }
}

/// When a frame last reached our window, in microseconds from [`EPOCH`]
/// plus one (0: none yet), for [`held_room`].
static PRESENTED_US: AtomicU64 = AtomicU64::new(0);
static EPOCH: OnceLock<Instant> = OnceLock::new();
/// The present whose held frame was told of (one line per held frame).
static HELD_TOLD: AtomicU64 = AtomicU64::new(0);

fn since_epoch_us() -> u64 {
    EPOCH.get_or_init(Instant::now).elapsed().as_micros() as u64
}

/// A frame reached our window.
pub(crate) fn presented() {
    if held_limit().is_some() {
        PRESENTED_US.store(since_epoch_us() + 1, Ordering::Relaxed);
    }
}

/// How long the title may go without a present before pipeline waits stop
/// (`VICTORY_HELD_FRAME_MS`, off by default). The title's GPU watchdog (the
/// thread at image+0x2215a60) counts 30 one-second looks at the frame tick
/// and then writes to address 0. Budgets are per title frame, so on a cold
/// library one frame that is held can still wait a whole budget for each of
/// several passes and stay held past 30 s.
fn held_limit() -> Option<Duration> {
    static LIMIT: OnceLock<Option<Duration>> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        let millis = std::env::var("VICTORY_HELD_FRAME_MS")
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()?;
        tracing::info!(millis, "pipeline waits stop once a frame is held this long");
        (millis > 0).then(|| Duration::from_millis(millis))
    })
}

/// What is left of [`held_limit`] since the last present (`None`: no limit,
/// or nothing presented yet). Past it, says so once for that present.
fn held_room() -> Option<Duration> {
    let limit = held_limit()?;
    let at = PRESENTED_US.load(Ordering::Relaxed);
    if at == 0 {
        return None;
    }
    let held = Duration::from_micros(since_epoch_us().saturating_sub(at - 1));
    let room = limit.saturating_sub(held);
    if room.is_zero() && HELD_TOLD.swap(at, Ordering::Relaxed) != at {
        tracing::warn!(
            held_ms = held.as_millis() as u64,
            still_being_made = waiting(),
            "a frame held past VICTORY_HELD_FRAME_MS: its draws do not wait for pipelines until the next present"
        );
    }
    Some(room)
}

/// Whether a draw waits only for a pipeline a worker can make now: one
/// being made, or one queued while a worker is free. On a cold driver cache
/// the world's first 25 s had every worker in a driver compile of about
/// 10 s, 250 requested pipelines queued behind them, and each new one met
/// took the frame's whole 500 ms before its draws were dropped: 2 to 3 fps.
/// Its draws are dropped from the first frame on, as they were after the
/// wait. Passes over the screen keep waiting.
/// `VICTORY_PIPELINE_WAIT_FREE=1`: on. Off by default.
fn wait_free_only() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_PIPELINE_WAIT_FREE").is_some_and(|v| v == "1"))
}

/// Whether a pass over the screen whose wait ran out once is not waited for
/// again: its draws are dropped until a worker has made it, as other draws'
/// are past their budget. In one run's world loading every screen wait that
/// reached the 10 s budget ended without the pipeline (55 waits, 550 s) and
/// 34 of the 43 waits after such a one ran out again, while every wait under
/// 5 s got its pipeline. `VICTORY_SCREEN_WAIT_ONCE=1`; off by default.
fn screen_wait_once() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_SCREEN_WAIT_ONCE").is_some_and(|v| v == "1"))
}

/// Waits for a build or a memory deferral. Returns whether the budget ran out.
#[cfg(test)]
fn wait_for_pipeline(p: &Pending, started: Instant, budget: Duration) -> bool {
    wait_for_pipeline_graced(p, started, budget, None)
}

/// [`wait_for_pipeline`]; once `p`'s build has gone to the compiler
/// ([`compile_begins`]), until `grace` from then at most (`None`: no limit
/// but `budget`). True when the budget or the grace ran out.
fn wait_for_pipeline_graced(p: &Pending, started: Instant, budget: Duration, grace: Option<Duration>) -> bool {
    let (lock, done) = &DONE;
    let mut held = lock.lock().unwrap_or_else(|e| e.into_inner());
    // A driver-retry worker can release its claim because another key took the
    // shared slot. The cooldown can expire before the waiter runs again;
    // only a future demand can queue another attempt.
    while p.made.get().is_none()
        && !p.retry_waits()
        && !(p.driver_oom.load(Ordering::Relaxed) && p.queue_state.load(Ordering::Relaxed) == NOT_QUEUED)
    {
        let mut rest = budget.saturating_sub(started.elapsed());
        // (`compile_begins` sets it, then looks for waiters: SeqCst on both
        // sides, so either this sees it or that sees this waiter and wakes it.)
        if let Some(grace) = grace
            && p.compiling.load(Ordering::SeqCst)
        {
            let since = crate::host::now_ms().saturating_sub(p.compile_at.load(Ordering::SeqCst));
            rest = rest.min(grace.saturating_sub(Duration::from_millis(since)));
        }
        if rest.is_zero() {
            return true;
        }
        let _span = crate::timeline::span("wait for demanded pipeline");
        held = done.wait_timeout(held, rest).unwrap_or_else(|e| e.into_inner()).0;
    }
    false
}

/// The time a draw may wait, reserving it while the draw waits when the
/// frame's budget is shared between recording threads.
fn reserve_wait(spent: &mut (u64, Duration), frame: u64, budget: Duration, room: Option<Duration>, shared: bool) -> Duration {
    let Some(time) = time_for_frame(spent, frame) else { return Duration::ZERO };
    let left = budget.saturating_sub(*time).min(room.unwrap_or(Duration::MAX));
    if shared {
        *time += left;
    }
    left
}

/// Waits for `p` while frame `frame` has budget left.
fn wait(p: &Pending, frame: u64) {
    let screen = p.waits_as_screen();
    if screen && p.ran_out.load(Ordering::Relaxed) {
        return;
    }
    // A draw does not wait for the driver's compile ([`waits_compiles`]); a
    // pass over the screen only [`compile_grace`] into it.
    let grace = if waits_compiles() {
        None
    } else if screen {
        Some(compile_grace())
    } else {
        Some(Duration::ZERO)
    };
    if grace.is_some_and(|g| compile_over(p, g)) || p.retry_waits() {
        return;
    }
    let budget = if screen { screen_budget() } else { wait_budget() };
    let room = held_room();
    if budget.is_zero() || room.is_some_and(|r| r.is_zero()) {
        return;
    }
    if !screen
        && wait_free_only()
        && p.queue_state.load(Ordering::Relaxed) != MAKING
        && GENERAL_BUSY.load(Ordering::Relaxed) >= GENERAL_WORKERS.load(Ordering::Relaxed)
    {
        return;
    }
    // The frame the budget belongs to, and what was waited of it (or is
    // taken by a thread waiting now); of the passes over the screen too.
    static SPENT: [Mutex<(u64, Duration)>; 2] = [const { Mutex::new((u64::MAX, Duration::ZERO)) }; 2];
    let spent_of = &SPENT[usize::from(screen)];
    let shared = shared_budget();
    let left = {
        let mut spent = spent_of.lock().unwrap_or_else(|e| e.into_inner());
        reserve_wait(&mut spent, frame, budget, room, shared)
    };
    if left.is_zero() {
        return;
    }
    let started = Instant::now();
    let timed_out = wait_loop(p, left, grace);
    let waited = started.elapsed().min(left);
    if screen
        && timed_out
        && screen_wait_once()
        && p.made.get().is_none()
        && !p.ran_out.swap(true, Ordering::Relaxed)
    {
        tracing::info!(
            ms = waited.as_millis() as u64,
            shaders = ?p.shaders,
            "a pass over the screen ran out its wait: later frames draw without it until it is made (VICTORY_SCREEN_WAIT_ONCE)"
        );
    }
    if screen && waited > Duration::from_millis(500) {
        tracing::info!(
            ms = waited.as_millis() as u64,
            made = p.made.get().is_some(),
            frame,
            formats = ?target_formats(p),
            character = p.character,
            shaders = ?p.shaders,
            "a pass over the screen was waited for (VICTORY_SCREEN_WAIT_MS=0: dropped past half a second a frame)"
        );
    }
    if screen && p.made.get().is_none() {
        let _ = p.screen_dropped.compare_exchange(u64::MAX, frame, Ordering::Relaxed, Ordering::Relaxed);
    }
    {
        let mut spent = spent_of.lock().unwrap_or_else(|e| e.into_inner());
        // A frame that began meanwhile has its own budget.
        if spent.0 == frame {
            if shared {
                spent.1 = spent.1.saturating_sub(left - waited);
            } else {
                spent.1 += waited;
            }
        }
    }
    #[cfg(feature = "diagnostics")]
    crate::copystat::add(
        crate::copystat::C::PipelineWaitUs,
        started.elapsed().as_micros() as u64,
    );
}

/// Whether `p`'s build went to the compiler (or translates afresh) at least
/// `grace` ago ([`compile_begins`]).
fn compile_over(p: &Pending, grace: Duration) -> bool {
    p.compiling.load(Ordering::SeqCst)
        && crate::host::now_ms().saturating_sub(p.compile_at.load(Ordering::SeqCst)) >= grace.as_millis() as u64
}

/// Waits up to `left` for `p` to be made; once its build has gone to the
/// compiler, until `grace` from then at most (`None`: until it is made).
/// Never past a build put off for the PC's memory ([`Pending::defer`]):
/// nothing makes it until a later frame asks for it again, and the thread
/// that would ask is this one. A pass over the screen slept out its whole
/// 10 s for one put off 6 ms into its wait, then was made in 18 ms by the
/// next frame's ask.
fn wait_loop(p: &Pending, left: Duration, grace: Option<Duration>) -> bool {
    let started = Instant::now();
    // A draw waits: the worker making it runs at the title's priority
    // meanwhile ([`boost`]).
    if p.waiters.fetch_add(1, Ordering::SeqCst) == 0 {
        boost(p, true);
    }
    let timed_out = wait_for_pipeline_graced(p, started, left, grace);
    if p.waiters.fetch_sub(1, Ordering::SeqCst) == 1 && p.made.get().is_none() {
        boost(p, false);
    }
    timed_out
}

/// The formats a draw with `p` draws into.
fn target_formats(p: &Pending) -> &[DXGI_FORMAT] {
    p.graphics.as_ref().map_or(&[], |g| &g.targets.RTFormats[..g.targets.NumRenderTargets.min(8) as usize])
}

/// Logs the first draw of a pass over the screen that finds its pipeline
/// made after a frame had dropped it: whether the title draws such a pass
/// again or only once (a lighting table filled once and never again).
#[cold]
fn screen_drawn(p: &Pending) {
    if p.made.get().is_none_or(Option::is_none) {
        return;
    }
    let first = p.screen_dropped.swap(u64::MAX, Ordering::Relaxed);
    if first != u64::MAX {
        tracing::info!(
            dropped_at = first,
            frame = crate::frame::current(),
            formats = ?target_formats(p),
            shaders = ?p.shaders,
            "a pass over the screen dropped after its wait is drawn"
        );
    }
}

const NOT_QUEUED: u8 = 0;
const EARLY: u8 = 1;
const REQUESTED: u8 = 2;
const MAKING: u8 = 3;

/// How many workers may make pipelines at once that are known to take long
/// and that no draw has asked for: a quarter of them. On a fresh cache (a
/// change of the translator or the driver) the early list begins with
/// programs that take tens of seconds each: all 16 workers were in them
/// through the whole of the title's loading, 97 pipelines made in 20 s, and
/// the first minute and a half of the world ran at 0.5 to 1.6 s a frame,
/// dropping up to 2,900 draws a frame (run shaders-1).
/// `VICTORY_PIPELINE_SLOW=0`: in the order the title creates them, as before.
///
/// Not while a warm library serves the run ([`serving`]): the slow list only
/// grows (a pipeline once slow to make stays on it), and from a library the
/// slow ones load as quickly as the others. Keeping them throttled at a
/// quarter of the workers and lowest priority lets hundreds of cached early
/// pipelines spill into world entry, where draws wait up to 500 ms for them.
/// The limit still holds for cold starts (no library or rejected library),
/// until the library is open, and while the run makes many pipelines afresh.
/// `VICTORY_PIPELINE_SLOW=1`: the limit with a warm library too, as before.
fn slow_limit() -> usize {
    static COLD: OnceLock<usize> = OnceLock::new();
    let cold = *COLD.get_or_init(|| (worker_count(None, std::thread::available_parallelism().map_or(2, |n| n.get())) / 4).max(1));
    static ASKED: OnceLock<Option<bool>> = OnceLock::new();
    let asked = *ASKED.get_or_init(|| match std::env::var_os("VICTORY_PIPELINE_SLOW") {
        Some(v) if v == "0" => Some(false),
        Some(v) if v == "1" => Some(true),
        _ => None,
    });
    slow_limit_for(asked, serving(), cold)
}

/// Whether a warm library serves this run: it is one an earlier run saved
/// and the host took, and at most one pipeline in four of those that came in
/// so far was made afresh by the driver.
fn serving() -> bool {
    use super::library::{LOADED, MADE};
    super::library::warm() && MADE.load(Ordering::Relaxed) * 4 <= LOADED.load(Ordering::Relaxed)
}

/// [`slow_limit`] for the switch (`Some(false)`: no limit, `Some(true)`: the
/// limit always), a warm library or not, and the limit of a cold start.
fn slow_limit_for(asked: Option<bool>, warm: bool, cold: usize) -> usize {
    match asked {
        Some(false) => usize::MAX,
        Some(true) => cold,
        None if warm => usize::MAX,
        None => cold,
    }
}

/// `VICTORY_PIPELINE_KEEP_FREE=n`: early and slow pipelines, which no draw
/// has asked for, take at most all workers but `n`, so a pipeline a draw asks
/// for finds a free worker. On a cold driver cache early ones held every
/// worker in the minute before the world, 6 s each, and the ones the world
/// asked for queued behind them: every frame then waited its 500 ms in vain
/// for 25 s. Off (0) by default.
fn keep_free() -> usize {
    static N: OnceLock<usize> = OnceLock::new();
    *N.get_or_init(|| {
        let n = std::env::var("VICTORY_PIPELINE_KEEP_FREE").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0);
        n.min(GENERAL_WORKERS.load(Ordering::Relaxed).saturating_sub(1))
    })
}

/// How long nothing but known slow pipelines must have been queued before
/// [`quiet_slow_limit`] holds.
const QUIET: Duration = Duration::from_secs(2);

/// [`slow_limit`] while the title queues nothing else
/// (`VICTORY_PIPELINE_SLOW_QUIET`). `=all`: every worker; `=3/4`: three
/// quarters of them; unset or `=0`: a quarter at all times, as before. Once
/// the early list runs out, a quarter of the workers can sit on hundreds of
/// slow ones while the rest idle, and a drive later asks for them all at once.
fn quiet_slow_limit() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        let workers = worker_count(None, std::thread::available_parallelism().map_or(2, |n| n.get()));
        quiet_limit(std::env::var("VICTORY_PIPELINE_SLOW_QUIET").ok().as_deref(), workers, slow_limit())
    })
}

fn quiet_limit(asked: Option<&str>, workers: usize, slow: usize) -> usize {
    match asked.map(str::trim) {
        Some("all") => workers.max(slow),
        Some("3/4") => (workers * 3 / 4).max(slow),
        _ => slow,
    }
}

/// `VICTORY_PIPELINE_SLOW_FIRST=1`: the slow list's longest first (by the
/// longest each took before), and those of [`LONG_MS`] or more made at
/// normal priority, so one that takes minutes to translate is not started
/// last. Off by default: in the order queued.
fn longest_first() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_PIPELINE_SLOW_FIRST").is_some_and(|v| v == "1"))
}

const LONG_MS: u64 = 10_000;

/// The unclaimed entry of `list` that took longest by `ms` (the first among
/// equals); claimed ones are dropped from it.
fn longest(list: &mut VecDeque<Arc<Pending>>, ms: impl Fn(&str) -> u64) -> Option<Arc<Pending>> {
    list.retain(|p| p.queue_state.load(Ordering::Relaxed) == EARLY);
    let at = (0..list.len()).max_by_key(|&i| (ms(&list[i].key), std::cmp::Reverse(i)))?;
    list.remove(at)
}

struct Queue {
    /// Requested passes over the screen: before all others, and the only ones
    /// [`SCREEN_WORKERS`] take.
    screen: VecDeque<Arc<Pending>>,
    early: VecDeque<Arc<Pending>>,
    /// Those of the early ones known to take long, and how many of them are
    /// being made ([`slow_limit`]).
    slow: VecDeque<Arc<Pending>>,
    slow_now: usize,
    promotions_since_sweep: usize,
    requested: VecDeque<Arc<Pending>>,
    /// Early and slow pipelines being made ([`keep_free`]).
    unasked_now: usize,
    /// When a pipeline last went into a list other than the slow one.
    others_at: Option<Instant>,
    /// Compute ones being made that no draw asked for, and how many may be
    /// ([`compute_kept`]).
    early_compute_now: usize,
    early_compute_cap: usize,
    /// Compute ones being made by the workers ([`compute_ahead_places`]).
    compute_now: usize,
}

impl Queue {
    const fn new() -> Self {
        Self {
            screen: VecDeque::new(),
            early: VecDeque::new(),
            slow: VecDeque::new(),
            slow_now: 0,
            promotions_since_sweep: 0,
            requested: VecDeque::new(),
            unasked_now: 0,
            others_at: None,
            early_compute_now: 0,
            early_compute_cap: usize::MAX,
            compute_now: 0,
        }
    }

    /// How many slow pipelines may be made at once now.
    fn slow_cap(&self) -> usize {
        if self.others_at.is_none_or(|at| at.elapsed() >= QUIET) { quiet_slow_limit() } else { slow_limit() }
    }

    /// Queues an unrequested pipeline or promotes one queued at creation.
    /// Returns whether it is new to the queue, or `None` if nothing changed.
    fn push(&mut self, p: &Arc<Pending>, priority: u8) -> Option<bool> {
        let slow = slow_limit() != usize::MAX
            && super::library::slow(&p.key)
            && !(p.screen && screen_early());
        self.push_as(p, priority, slow)
    }

    fn push_as(&mut self, p: &Arc<Pending>, priority: u8, slow: bool) -> Option<bool> {
        let prev = p.queue_state.load(Ordering::Relaxed);
        if prev >= priority {
            return None;
        }
        p.queue_state.store(priority, Ordering::Relaxed);
        if priority == REQUESTED || !slow {
            self.others_at = Some(Instant::now());
        }
        if p.screen && screens_first() && screen_early() {
            // In the screen list since its creation.
            if prev == NOT_QUEUED {
                self.screen.push_back(p.clone());
            }
        } else if priority == REQUESTED && p.waits_as_screen() {
            self.screen.push_back(p.clone());
        } else if priority == REQUESTED {
            self.requested.push_back(p.clone());
        } else if slow {
            self.slow.push_back(p.clone());
        } else {
            self.early.push_back(p.clone());
        }
        if prev == EARLY {
            self.promotions_since_sweep += 1;
        }
        Some(prev == NOT_QUEUED)
    }

    #[allow(dead_code)]
    fn pop(&mut self, screens_only: bool, slow_limit: usize) -> Option<Arc<Pending>> {
        self.pop_in(screens_only, false, slow_limit)
    }

    /// As [`Queue::pop`]; `asked_only`: of what draws are waiting on alone
    /// ([`asked_workers`]), never the early or slow lists.
    fn pop_in(&mut self, screens_only: bool, asked_only: bool, slow_limit: usize) -> Option<Arc<Pending>> {
        // Requested work can keep stale early entries behind an unclaimed one.
        // Sweep on a worker, only after enough promotions to pay for this scan.
        let early_slots = self.early.len() + self.slow.len();
        if self.promotions_since_sweep != 0 && self.promotions_since_sweep >= early_slots.div_ceil(2) {
            let early = |p: &Arc<Pending>| p.queue_state.load(Ordering::Relaxed) == EARLY;
            self.early.retain(early);
            self.slow.retain(early);
            self.promotions_since_sweep = 0;
        }
        // An early entry can have been promoted and claimed already.
        // While early compute ones hold all they may, a graphics one only.
        let compute_free = self.early_compute_now < self.early_compute_cap;
        let unclaimed = |list: &mut VecDeque<Arc<Pending>>| {
            if compute_free {
                return std::iter::from_fn(|| list.pop_front()).find(|p| p.queue_state.load(Ordering::Relaxed) == EARLY);
            }
            let at = list.iter().position(|p| p.graphics.is_some() && p.queue_state.load(Ordering::Relaxed) == EARLY)?;
            list.remove(at)
        };
        let mut p = self.screen.pop_front();
        let mut unasked = false;
        if p.is_none() && !screens_only {
            if compute_first() && compute_ahead_places().is_none_or(|n| self.compute_now < n) {
                p = compute_ahead(&mut self.requested, super::library::slow_ms);
            }
            if p.is_none() {
                p = if most_dropped_first() { most_dropped(&mut self.requested) } else { newest(&mut self.requested) }
                    .map(|p| quickest(&mut self.requested, p));
            }
            let free = keep_free() == 0 || self.unasked_now + keep_free() < GENERAL_WORKERS.load(Ordering::Relaxed);
            let mut early = p.is_none() && free && !asked_only;
            if early {
                p = unclaimed(&mut self.early);
                unasked = p.is_some();
            }
            if p.is_none() && free && !asked_only && self.slow_now < slow_limit {
                p = if hits_first() {
                    shortest(&mut self.slow, super::library::slow_ms)
                } else if longest_first() {
                    longest(&mut self.slow, super::library::slow_ms)
                } else {
                    unclaimed(&mut self.slow)
                };
                if let Some(p) = &p {
                    p.was_slow.store(true, Ordering::Relaxed);
                    self.slow_now += 1;
                    unasked = true;
                }
            }
            early &= p.is_some();
            if let Some(p) = p.as_ref().filter(|p| early && p.graphics.is_none() && self.early_compute_cap != usize::MAX) {
                p.was_early_compute.store(true, Ordering::Relaxed);
                self.early_compute_now += 1;
            }
        }
        let p = p?;
        if unasked && keep_free() > 0 {
            p.was_unasked.store(true, Ordering::Relaxed);
            self.unasked_now += 1;
        }
        p.queue_state.store(MAKING, Ordering::Relaxed);
        if p.graphics.is_none() && compute_ahead_places().is_some() {
            self.compute_now += 1;
        }
        Some(p)
    }
}

/// `VICTORY_COMPUTE_FIRST=1`: compute pipelines dispatches have asked for go
/// ahead of the graphics requests, the one the slow list says is made
/// soonest first (in the order asked among equals). The long ray-tracing
/// resolves ([`long_compute`]) keep their place in the order asked. With
/// `VICTORY_PIPELINE_COMPUTE_WAIT=0` a dispatch waits only within the frame's
/// budget, and in a cold run CS_DepthCopy (a full-screen depth copy, 1 ms to
/// make) waited 245 s behind 7 to 25 s ray-tracing creates while the world
/// stayed black. Off by default.
fn compute_first() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_COMPUTE_FIRST").is_some_and(|v| v == "1"))
}

/// `VICTORY_COMPUTE_AHEAD=N`: [`compute_first`] takes compute ahead of the
/// graphics requests only while fewer than N compute pipelines are being
/// made; past that they go in the order asked. In a cold run the workers
/// made 377 compute pipelines and 26 graphics ones once the world began, and
/// 600 to 770 graphics requests waited. Unset: no limit.
fn compute_ahead_places() -> Option<usize> {
    static N: OnceLock<Option<usize>> = OnceLock::new();
    *N.get_or_init(|| std::env::var("VICTORY_COMPUTE_AHEAD").ok().and_then(|v| v.trim().parse().ok()).filter(|&n| n > 0))
}

/// For [`compute_first`]: the requested compute pipeline `ms` says is made
/// soonest, never a long one.
fn compute_ahead(list: &mut VecDeque<Arc<Pending>>, ms: impl Fn(&str) -> u64) -> Option<Arc<Pending>> {
    let at = (0..list.len()).filter(|&i| list[i].graphics.is_none() && !list[i].long).min_by_key(|&i| ms(&list[i].key))?;
    list.remove(at)
}

/// `VICTORY_PIPELINE_NOW_FIRST=1`: of the requested pipelines, the first
/// one a draw of this frame or the one before asked for, else the oldest.
/// In the order asked alone, a cold library had the world's requests waiting
/// 10 to 175 s behind requests of scenes the title had already left, and the
/// frame on screen got none of its own until those were made. Off: in the
/// order asked, as before.
fn now_first() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_PIPELINE_NOW_FIRST").is_some_and(|v| v == "1"))
}

fn newest(list: &mut VecDeque<Arc<Pending>>) -> Option<Arc<Pending>> {
    if !now_first() {
        return list.pop_front();
    }
    let since = crate::frame::current().saturating_sub(1);
    let at = list.iter().position(|p| p.asked_frame.load(Ordering::Relaxed) >= since);
    match at {
        Some(at) => list.remove(at),
        None => list.pop_front(),
    }
}

/// `VICTORY_PIPELINE_HITS_FIRST=1`: the slow list is taken shortest first
/// (by the longest each took before). A cold run puts on it library loads of
/// 0.2-0.7 s beside driver compiles of 4-13 s; taken in the order queued, the
/// loads waited 12-21 s behind the compiles while the game clock stood still.
/// Off by default: in the order queued.
fn hits_first() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_PIPELINE_HITS_FIRST").is_some_and(|v| v == "1"))
}

/// The unclaimed entry of `list` that took least by `ms` (the first among
/// equals), for [`hits_first`]; claimed ones are dropped.
fn shortest(list: &mut VecDeque<Arc<Pending>>, ms: impl Fn(&str) -> u64) -> Option<Arc<Pending>> {
    list.retain(|p| p.queue_state.load(Ordering::Relaxed) == EARLY);
    let at = (0..list.len()).min_by_key(|&i| (ms(&list[i].key), i))?;
    list.remove(at)
}

/// `VICTORY_PIPELINE_MOST_DROPPED=1`: of the requested pipelines, the one
/// most draws were dropped for so far is made first (in the order asked
/// among equals). In the order asked, on a cold library the world's depth
/// prepass and G-buffer pipelines were asked with some 600 others ahead,
/// which the workers took at about one a second: none was made a minute
/// later and the world stayed black, while thousands of draws were dropped
/// for each. Off: as [`newest`].
fn most_dropped_first() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var_os("VICTORY_PIPELINE_MOST_DROPPED").is_some_and(|v| v == "1")
    })
}

fn most_dropped(list: &mut VecDeque<Arc<Pending>>) -> Option<Arc<Pending>> {
    let at = (0..list.len())
        .max_by_key(|&i| (list[i].dropped_draws.load(Ordering::Relaxed), std::cmp::Reverse(i)))?;
    list.remove(at)
}

/// `VICTORY_PIPELINE_QUICK_FIRST=1`: when the next requested pipeline is a
/// compute one, the requested compute one the slow list says is made soonest
/// goes instead (one not on it first; in the order asked among equals). In a
/// cold run draws asked for 323 compute pipelines: 107 of them took the
/// driver 20 s or more each (2,989 s in all) and the other 216 616 s in all,
/// but in the order asked they waited behind the long ones, half of them
/// 160 s or more, their dispatches dropped all the while. Graphics keep their
/// order. Off: in the order asked, as before.
fn quick_first() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_PIPELINE_QUICK_FIRST").is_some_and(|v| v == "1"))
}

/// For [`quick_first`]: `p`, taken from `list`, or a quicker compute one
/// in its place.
fn quickest(list: &mut VecDeque<Arc<Pending>>, p: Arc<Pending>) -> Arc<Pending> {
    if !quick_first() || p.graphics.is_some() {
        return p;
    }
    quicker(list, p, super::library::slow_ms)
}

fn quicker(list: &mut VecDeque<Arc<Pending>>, p: Arc<Pending>, ms: impl Fn(&str) -> u64) -> Arc<Pending> {
    let at = (0..list.len()).filter(|&i| list[i].graphics.is_none()).min_by_key(|&i| ms(&list[i].key));
    match at {
        Some(at) if ms(&list[at].key) < ms(&p.key) => {
            let q = list.remove(at).expect("in the list");
            list.push_front(p);
            q
        }
        _ => p,
    }
}

static QUEUE: Mutex<Queue> = Mutex::new(Queue::new());
static AVAILABLE: Condvar = Condvar::new();

/// Start or promote work for a draw without waiting behind the entire early
/// list. Queue changes and worker claims happen under the same lock.
fn start(p: &Arc<Pending>, priority: u8) {
    if p.queue_state.load(Ordering::Relaxed) >= priority || p.retry_waits() {
        return;
    }
    if !workers() {
        if p.queue_state.swap(MAKING, Ordering::Relaxed) == NOT_QUEUED {
            p.make();
        }
        return;
    }
    let mut queue = QUEUE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(new) = queue.push(p, priority) {
        if new {
            PEAK.fetch_max(WAITING.fetch_add(1, Ordering::Relaxed) + 1, Ordering::Relaxed);
        }
        // (One woken could be a worker that takes passes over the screen
        // alone: it would leave the pipeline to nobody.)
        AVAILABLE.notify_all();
    }
}

/// `VICTORY_COMPUTE_KEEP=N`: compute pipelines no draw has asked for (early
/// and slow ones) take all workers but N, so that a compute one a dispatch
/// waits for finds a worker free; at least one stays open to them. In a cold
/// run the world stayed black for 245 s: early compute creates of 7 to 25 s
/// held every worker while CS_DepthCopy, a 1 ms create its dispatch asked
/// for, waited behind them. Off (0) by default.
fn compute_kept() -> usize {
    static N: OnceLock<usize> = OnceLock::new();
    *N.get_or_init(|| std::env::var("VICTORY_COMPUTE_KEEP").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0))
}

/// Workers that make passes over the screen alone, besides the others.
const SCREEN_WORKERS: usize = 2;

/// Workers that take any pipeline (not passes over the screen alone), and
/// how many of them are making one now ([`wait_free_only`]).
static GENERAL_WORKERS: AtomicUsize = AtomicUsize::new(0);
static GENERAL_BUSY: AtomicUsize = AtomicUsize::new(0);

/// `VICTORY_PIPELINE_ASKED_WORKERS=n` (0 to 8, default 0): n workers more
/// that make only what a draw is waiting on (passes over the screen first,
/// then the rest asked for), never the early or slow lists. A pass over the
/// screen had waited 184.6 s behind 2,111 slow-list jobs that held every
/// worker, 15 to 41 s each.
fn asked_workers() -> usize {
    static N: OnceLock<usize> = OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("VICTORY_PIPELINE_ASKED_WORKERS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
            .min(8)
    })
}

fn next(screens_only: bool, asked_only: bool) -> Arc<Pending> {
    let mut queue = QUEUE.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        let quiet = quiet_slow_limit() > slow_limit();
        let cap = if quiet { queue.slow_cap() } else { slow_limit() };
        if let Some(p) = queue.pop_in(screens_only, asked_only, cap) {
            return p;
        }
        if quiet {
            // (Woken again after QUIET: the slow list's limit can have risen.)
            queue = AVAILABLE.wait_timeout(queue, QUIET).unwrap_or_else(|e| e.into_inner()).0;
        } else {
            queue = AVAILABLE.wait(queue).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// How many workers make pipelines: `asked` (`VICTORY_PIPELINE_WORKERS`, 1 to
/// 64), else three quarters of the logical processors, 2 to 24. They run below
/// the title's own threads, and a cold cache queues hundreds at once. The
/// driver compiles each pipeline on one thread, so after a translator change
/// thousands of compute pipelines wait on the workers; with a warm library
/// they sit idle (two thirds, at most 16, before).
fn worker_count(asked: Option<usize>, processors: usize) -> usize {
    worker_count_for(asked, processors, false)
}

fn worker_count_for(asked: Option<usize>, processors: usize, limited_ram: bool) -> usize {
    match asked {
        Some(n) => n.clamp(1, 64),
        None if limited_ram => (processors * 3 / 4).clamp(2, 8),
        None => (processors * 3 / 4).clamp(2, 24),
    }
}

/// Starts the workers ([`worker_count`]) on first use.
fn workers() -> bool {
    static RUNNING: OnceLock<bool> = OnceLock::new();
    *RUNNING.get_or_init(|| {
        let mut running = false;
        crate::indirect::early();
        let workers = worker_count_for(
            std::env::var("VICTORY_PIPELINE_WORKERS")
                .ok()
                .and_then(|v| v.trim().parse().ok()),
            std::thread::available_parallelism().map_or(2, |n| n.get()),
            crate::residency::limited_host_ram(),
        );
        tracing::info!(workers, "pipeline workers");
        GENERAL_WORKERS.store(workers, Ordering::Relaxed);
        if compute_kept() > 0 {
            let cap = workers.saturating_sub(compute_kept()).max(1);
            tracing::info!(cap, "workers for compute pipelines no draw asked for (VICTORY_COMPUTE_KEEP)");
            QUEUE.lock().unwrap_or_else(|e| e.into_inner()).early_compute_cap = cap;
        }
        let screens = if screens_first() { SCREEN_WORKERS } else { 0 };
        for i in 0..workers + screens + asked_workers() {
            let screens_only = (workers..workers + screens).contains(&i);
            let asked_only = i >= workers + screens;
            let spawned = std::thread::Builder::new()
                .name(format!("victory-pipelines-{i}"))
                .spawn(move || {
                    use windows_sys::Win32::System::Threading::{
                        GetCurrentThread, GetCurrentThreadId, SetThreadPriority, THREAD_PRIORITY_NORMAL,
                    };
                    // Below the title's own threads (loading, recording),
                    // and the streaming one, which is below normal itself
                    // (`VICTORY_PIPELINE_LOWEST=0`: level with it, as before),
                    // except while a draw waits ([`boost`]).
                    if !screens_only {
                        crate::cores::keep_off_the_frames_cores("victory-pipelines");
                    }
                    // A worker for what draws wait on alone is never at the
                    // lowest: its maker word says so, as a screen worker's does.
                    let not_lowest = screens_only || asked_only;
                    let base = base_priority(not_lowest);
                    // SAFETY: plain calls on our own thread.
                    let me = unsafe { u64::from(GetCurrentThreadId()) } | (u64::from(not_lowest) << 32);
                    let set = |priority| {
                        // SAFETY: a plain call on our own thread.
                        unsafe { SetThreadPriority(GetCurrentThread(), priority) };
                    };
                    loop {
                        let p = next(screens_only, asked_only);
                        // Set at every pipeline: a waiting draw may have
                        // raised this thread during the last one ([`boost`]).
                        p.maker.store(me, Ordering::SeqCst);
                        let long = longest_first()
                            && p.was_slow.load(Ordering::Relaxed)
                            && super::library::slow_ms(&p.key) >= LONG_MS;
                        let waited = boosting() && p.waiters.load(Ordering::SeqCst) > 0;
                        if waited {
                            BOOSTED.fetch_add(1, Ordering::Relaxed);
                        }
                        set(if long || waited { THREAD_PRIORITY_NORMAL } else { base });
                        // (`LONG_MS` is also the slow-list time for a worker to be held on the fast cores.)
                        let hold = crate::cores::hold_long_on_fast_cores()
                            && p.was_slow.load(Ordering::Relaxed)
                            && super::library::slow_ms(&p.key) >= LONG_MS;
                        if hold {
                            crate::cores::hold_on_fast_cores(true);
                        }
                        if !screens_only && !asked_only {
                            GENERAL_BUSY.fetch_add(1, Ordering::Relaxed);
                        }
                        p.make();
                        p.maker.store(0, Ordering::SeqCst);
                        if !screens_only && !asked_only {
                            GENERAL_BUSY.fetch_sub(1, Ordering::Relaxed);
                        }
                        if hold {
                            crate::cores::hold_on_fast_cores(false);
                        }
                        if long {
                            set(base);
                        }
                        let slow = p.was_slow.swap(false, Ordering::Relaxed);
                        let unasked = p.was_unasked.swap(false, Ordering::Relaxed);
                        let early_compute = p.was_early_compute.swap(false, Ordering::Relaxed);
                        let compute = p.graphics.is_none() && compute_ahead_places().is_some();
                        if slow || unasked || early_compute || compute {
                            let mut queue = QUEUE.lock().unwrap_or_else(|e| e.into_inner());
                            queue.slow_now -= usize::from(slow);
                            queue.unasked_now -= usize::from(unasked);
                            queue.early_compute_now -= usize::from(early_compute);
                            queue.compute_now -= usize::from(compute);
                            AVAILABLE.notify_all();
                        }
                        if WAITING.fetch_sub(1, Ordering::Relaxed) == 1 {
                            drained();
                        } else {
                            super::library::save_while_busy();
                        }
                    }
                });
            if let Err(e) = spawned {
                tracing::warn!(error = %e, "no pipeline worker");
            } else {
                running = true;
            }
        }
        if let Some(every) = save_timer() {
            tracing::info!(secs = every.as_secs(), "pipeline library also saved on a timer");
            let saver = std::thread::Builder::new().name("victory-pipelines-save".into()).spawn(move || loop {
                std::thread::sleep(every);
                super::library::save(false);
            });
            if let Err(e) = saver {
                tracing::warn!(error = %e, "no pipeline library saver");
            }
        }
        running
    })
}

/// `VICTORY_LIBRARY_SAVE_TIMER_S=N`: the library is also saved every N
/// seconds (5 to 3600) on a thread of its own. The workers save only after a
/// pipeline is made, and the save when the queue runs dry is skipped inside
/// the 20 s window of the one before, so the last pipelines of a burst wait
/// for the next pipeline to be saved; with none made before the process ends
/// without an exit save, they are lost. A save with nothing added writes
/// nothing. Unset (the default): no timer.
fn save_timer() -> Option<Duration> {
    save_timer_from(std::env::var("VICTORY_LIBRARY_SAVE_TIMER_S").ok().as_deref())
}

fn save_timer_from(v: Option<&str>) -> Option<Duration> {
    let secs: u64 = v?.trim().parse().ok()?;
    (secs > 0).then(|| Duration::from_secs(secs.clamp(5, 3600)))
}

/// The most pipelines waiting at once since the workers last ran out.
static PEAK: AtomicU64 = AtomicU64::new(0);

/// The workers ran out of work: logged after a batch of 10 or more, and
/// the cache saved (at most every 20 s).
fn drained() {
    use super::library::{EARLY, LOADED, MADE};
    if PEAK.swap(0, Ordering::Relaxed) >= 10 {
        tracing::info!(
            made = MADE.load(Ordering::Relaxed),
            loaded = LOADED.load(Ordering::Relaxed),
            started_early = EARLY.load(Ordering::Relaxed),
            boosted = BOOSTED.load(Ordering::Relaxed),
            "host pipelines all made"
        );
    }
    super::refused::summary(false);
    super::library::save(false);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_late_draw_cannot_reopen_the_next_frames_pipeline_wait_budget() {
        for budget in [Duration::from_millis(500), Duration::from_secs(10)] {
            for shared in [true, false] {
                let mut spent = (u64::MAX, Duration::ZERO);
                assert_eq!(reserve_wait(&mut spent, 11, budget, None, shared), budget);
                if !shared {
                    // The first draw completed its wait. Shared waits charge on entry.
                    spent.1 += budget;
                }
                assert_eq!(reserve_wait(&mut spent, 10, budget, None, shared), Duration::ZERO);
                assert_eq!(spent, (11, budget));
                assert_eq!(reserve_wait(&mut spent, 11, budget, None, shared), Duration::ZERO);
                // Only a newer frame opens a fresh budget; its held-frame limit still applies.
                let room = Duration::from_millis(2);
                assert_eq!(reserve_wait(&mut spent, 12, budget, Some(room), shared), room);
            }
        }
    }

    /// The slow limit is lifted once a warm library serves the run, unless
    /// forced on (`VICTORY_PIPELINE_SLOW=1`).
    #[test]
    fn the_slow_limit_is_lifted_with_a_warm_library() {
        assert_eq!(slow_limit_for(None, false, 3), 3, "cold: a quarter of the workers");
        assert_eq!(slow_limit_for(None, true, 3), usize::MAX, "warm: no limit");
        assert_eq!(slow_limit_for(Some(true), true, 3), 3, "VICTORY_PIPELINE_SLOW=1: as before");
        assert_eq!(slow_limit_for(Some(false), false, 3), usize::MAX, "VICTORY_PIPELINE_SLOW=0: none");
        let new = || Arc::new(Pending::new(Vec::new(), None));
        let (a, b) = (new(), new());
        let mut queue = Queue::new();
        assert_eq!(queue.push_as(&a, EARLY, true), Some(true));
        assert_eq!(queue.push_as(&b, EARLY, true), Some(true));
        assert!(Arc::ptr_eq(&queue.pop(false, usize::MAX).unwrap(), &a));
        assert!(Arc::ptr_eq(&queue.pop(false, usize::MAX).unwrap(), &b));
    }

    /// A draw waiting for a pipeline raises the worker making it to normal
    /// priority, and the end of the wait lowers it again.
    #[test]
    fn a_waiting_draw_raises_the_worker_making_its_pipeline() {
        use windows_sys::Win32::System::Threading::{
            GetCurrentThread, GetCurrentThreadId, GetThreadPriority, SetThreadPriority, THREAD_PRIORITY_LOWEST,
            THREAD_PRIORITY_NORMAL,
        };
        if !boosting() {
            return;
        }
        let p = Arc::new(Pending::new(Vec::new(), None));
        let (to_test, from_worker) = std::sync::mpsc::channel::<i32>();
        let (to_worker, from_test) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            // SAFETY: plain calls on this thread.
            unsafe {
                SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST);
                to_test.send(GetCurrentThreadId() as i32).unwrap();
                for () in from_test {
                    to_test.send(GetThreadPriority(GetCurrentThread())).unwrap();
                }
            }
        });
        let id = from_worker.recv().unwrap() as u32;
        let ask = || {
            to_worker.send(()).unwrap();
            from_worker.recv().unwrap()
        };
        boost(&p, true);
        assert_eq!(ask(), THREAD_PRIORITY_LOWEST);
        p.maker.store(u64::from(id), Ordering::SeqCst);
        boost(&p, true);
        assert_eq!(ask(), THREAD_PRIORITY_NORMAL, "raised while a draw waits");
        boost(&p, false);
        assert_eq!(ask(), base_priority(false), "its own again after the wait");
        drop(to_worker);
        worker.join().unwrap();
    }

    /// The title's description of an early-list pipeline made ready before it
    /// gets the same pending pipeline; one not on the list gets its own.
    #[test]
    fn a_pipeline_made_ready_is_the_one_the_title_gets() {
        let graphics = || None;
        let first = adopt(Pending::new(Vec::new(), graphics()));
        let again = adopt(Pending::new(Vec::new(), graphics()));
        assert!(!Arc::ptr_eq(&first, &again), "not on the early list: each its own");
        super::super::library::note_used(&first.key);
        let ready = adopt(Pending::new(Vec::new(), graphics()));
        let title = adopt(Pending::new(Vec::new(), graphics()));
        assert!(Arc::ptr_eq(&ready, &title), "on the early list: one for its key");
    }

    #[test]
    fn save_timer_is_off_unless_asked() {
        assert_eq!(save_timer_from(None), None);
        assert_eq!(save_timer_from(Some("0")), None);
        assert_eq!(save_timer_from(Some("x")), None);
        assert_eq!(save_timer_from(Some("20")), Some(Duration::from_secs(20)));
        assert_eq!(save_timer_from(Some("1")), Some(Duration::from_secs(5)));
    }

    #[test]
    fn compute_budget_ignores_older_frames() {
        let mut spent = (u64::MAX, Duration::ZERO);
        assert_eq!(time_for_frame(&mut spent, 41).copied(), Some(Duration::ZERO));
        let exhausted = Duration::from_secs(3);
        *time_for_frame(&mut spent, 42).unwrap() = exhausted;
        assert!(time_for_frame(&mut spent, 41).is_none());
        assert_eq!(time_for_frame(&mut spent, 42).copied(), Some(exhausted));
        assert_eq!(time_for_frame(&mut spent, 43).copied(), Some(Duration::ZERO));
    }

    #[test]
    fn worker_count_follows_the_processors_and_the_switch() {
        assert_eq!(worker_count(None, 1), 2);
        assert_eq!(worker_count(None, 24), 18);
        assert_eq!(worker_count(None, 32), 24);
        assert_eq!(worker_count(None, 64), 24);
        assert_eq!(worker_count(Some(0), 24), 1);
        assert_eq!(worker_count(Some(20), 24), 20);
        assert_eq!(worker_count_for(None, 8, true), 6);
        assert_eq!(worker_count_for(None, 16, true), 8);
        assert_eq!(worker_count_for(None, 24, true), 8);
        assert_eq!(worker_count_for(Some(12), 8, true), 12);
    }

    /// A compile the memory guard put off is not recorded as refused: the
    /// pipeline is made again once the pause is over and the memory is back.
    #[test]
    fn a_compile_put_off_for_memory_is_tried_again_not_recorded() {
        let slot: OnceLock<Option<u32>> = OnceLock::new();
        // Put off for memory: nothing recorded, so a later build still can be.
        assert!(!settle(&slot, None, true));
        assert!(slot.get().is_none());
        // The memory is back: made, and recorded once.
        assert!(settle(&slot, Some(7), false));
        assert_eq!(slot.get(), Some(&Some(7)));
        assert!(!settle(&slot, Some(8), false), "recorded once");
        // A build that gave something is recorded even if a compile of
        // another pipeline was put off on the thread meanwhile.
        let other: OnceLock<Option<u32>> = OnceLock::new();
        assert!(settle(&other, Some(1), true));
        // The host's own refusal is recorded for the run, as before.
        let own: OnceLock<Option<u32>> = OnceLock::new();
        assert!(settle(&own, None, false));
        assert_eq!(own.get(), Some(&None));
    }

    #[test]
    fn a_deferred_compile_exits_the_wait_without_a_timeout() {
        let p = Pending::new(Vec::new(), None);
        assert!(wait_for_pipeline(&p, Instant::now(), Duration::ZERO));
        std::thread::scope(|threads| {
            let (starting, started) = std::sync::mpsc::channel();
            let (result, finished) = std::sync::mpsc::channel();
            let pipeline = &p;
            threads.spawn(move || {
                starting.send(()).unwrap();
                let timed_out = wait_for_pipeline(pipeline, Instant::now(), Duration::from_secs(5));
                result.send(timed_out).unwrap();
            });
            started.recv().unwrap();
            let (lock, done) = &DONE;
            let _held = lock.lock().unwrap_or_else(|error| error.into_inner());
            p.retry_at.store(u64::MAX, Ordering::Relaxed);
            done.notify_all();
            drop(_held);
            assert!(!finished.recv_timeout(Duration::from_secs(2)).expect("waiter left on deferral"));
            assert!(p.made.get().is_none());
        });
    }

    /// The same through [`Pending::make_with`]: the first build is put off for
    /// memory and leaves the pipeline unmade and unqueued, paused; after the
    /// pause the next build is made and recorded.
    #[test]
    fn a_pipeline_whose_compile_was_put_off_for_memory_is_made_later() {
        let p = Arc::new(Pending::new(Vec::new(), None));
        p.queue_state.store(MAKING, Ordering::Relaxed);
        p.make_with(|_| {
            // What the gate does on this thread when it will not start a compile.
            let low = Some(crate::memguard::Figures { physical: 1 << 35, free_physical: 1 << 36, free_commit: 1 << 30 });
            crate::memguard::refuse_compile("a test", crate::memguard::Verdict::Commit, low);
            None
        });
        assert!(p.made.get().is_none(), "not recorded as refused");
        assert_eq!(p.queue_state.load(Ordering::Relaxed), NOT_QUEUED, "the next ask queues it again");
        assert!(p.retry_waits(), "but not at once");
        assert!(!crate::memguard::deferred(), "the thread's flag is taken");
        // Not queued during the pause, and a draw does not wait for it.
        start(&p, REQUESTED);
        assert_eq!(p.queue_state.load(Ordering::Relaxed), NOT_QUEUED);
        let began = Instant::now();
        assert!(ready(&p).is_none());
        assert!(began.elapsed() < Duration::from_millis(400), "no budget spent waiting for a paused pipeline");
        // The pause is over and the memory is back: the build runs again.
        p.retry_at.store(0, Ordering::Relaxed);
        assert!(!p.retry_waits());
        let mut ran = false;
        p.make_with(|_| {
            ran = true;
            None
        });
        assert!(ran);
        assert!(matches!(p.made.get(), Some(None)), "now recorded (here: the host had no pipeline for no shaders)");
    }

    #[test]
    fn actual_driver_allocation_error_leaves_the_pipeline_retryable() {
        use windows::core::Error;
        use windows::Win32::Foundation::{E_INVALIDARG, E_OUTOFMEMORY};
        // The driver retry rate is shared between workers. Isolate this test.
        const CHILD: &str = "VICTORY_TEST_DRIVER_PSO_OOM";
        if std::env::var_os(CHILD).is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "pipeline::make::tests::actual_driver_allocation_error_leaves_the_pipeline_retryable", "--nocapture"])
                .env(CHILD, "1").output().unwrap();
            assert!(result.status.success(), "{}{}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
            return;
        }
        if crate::host::host().is_none() {
            return; // No D3D12 device on this test host.
        }
        let oom = Error::from_hresult(E_OUTOFMEMORY);
        assert!(!super::super::refused::failed("compute", &[], &oom, &[], None),
                "a caller without a pending retry must see the failure");
        let p = Pending::new(Vec::new(), None);
        p.make_with(|driver_oom| {
            super::super::refused::failed("compute", &[], &Error::from_hresult(E_OUTOFMEMORY), &[], Some(driver_oom));
            None
        });
        assert!(p.made.get().is_none(), "driver OOM permanently poisoned this pipeline");
        assert!(p.retry_waits());
        p.make_with(|_| panic!("immediate worker/draw duplicate reached compilation"));
        assert!(p.made.get().is_none());
        let deadline = Instant::now() + Duration::from_secs(2);
        while p.retry_waits() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut retried = false;
        p.make_with(|_| { retried = true; None });
        assert!(retried, "a later demand should be allowed to enter the compiler");
        let bad = Pending::new(Vec::new(), None);
        bad.make_with(|driver_oom| {
            super::super::refused::failed("mesh", &[], &Error::from_hresult(E_INVALIDARG), &[], Some(driver_oom));
            None
        });
        assert!(matches!(bad.made.get(), Some(None)));
    }

    #[test]
    fn driver_retry_slot_is_shared_across_contending_workers() {
        let next = AtomicU64::new(0);
        let until = super::DRIVER_RETRY_INTERVAL_MS;
        let granted = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..16 {
                scope.spawn(|| { if super::reserve_driver_retry(&next, 1000) { granted.fetch_add(1, Ordering::Relaxed); } });
            }
        });
        assert_eq!(granted.load(Ordering::Relaxed), 1);
        assert!(!super::reserve_driver_retry(&next, 1000 + until - 1));
        assert!(super::reserve_driver_retry(&next, 1000 + until));
    }

    #[test]
    fn an_already_admitted_builder_rechecks_after_the_first_builder_defers() {
        let p = Pending::new(Vec::new(), None);
        let first_holds_build_lock = std::sync::Barrier::new(2);
        let second_saw_no_cooldown = std::sync::Barrier::new(2);
        std::thread::scope(|threads| {
            let first = threads.spawn(|| p.make_with(|_| {
                first_holds_build_lock.wait();
                second_saw_no_cooldown.wait();
                crate::memguard::refuse_compile("test", crate::memguard::Verdict::Commit, None);
                None
            }));
            first_holds_build_lock.wait();
            assert!(!p.retry_waits());
            second_saw_no_cooldown.wait();
            let mut ran = false;
            p.make_with(|_| { ran = true; None });
            first.join().unwrap();
            assert!(!ran, "the second caller repeated the deferred build");
            assert!(p.made.get().is_none());
        });
    }

    #[test]
    fn a_queued_worker_honours_a_deferral_by_the_asking_thread() {
        let p = Arc::new(Pending::new(Vec::new(), None));
        let mut queue = Queue::new();
        assert_eq!(queue.push_as(&p, REQUESTED, false), Some(true));
        // A compute dispatch queued the job, then tried it on the asking thread.
        p.make_with(|_| {
            crate::memguard::refuse_compile("test", crate::memguard::Verdict::Commit, None);
            None
        });
        assert!(p.retry_waits());
        // Keep that pause in force independent of the test runner's scheduling.
        p.retry_at.store(u64::MAX, Ordering::Relaxed);
        let worker = queue.pop(false, 1).expect("the original queue entry");
        let mut attempts = 0;
        worker.make_with(|_| { attempts += 1; None });
        assert_eq!(attempts, 0, "a second builder ran during the cooldown");
        assert!(p.made.get().is_none(), "the result must stay retryable");

        // The stale worker claim must also be released, or future requests skip it.
        p.retry_at.store(0, Ordering::Relaxed);
        assert_eq!(queue.push_as(&p, REQUESTED, false), Some(true));
        queue.pop(false, 1).unwrap().make_with(|_| { attempts += 1; None });
        assert_eq!(attempts, 1);
        assert!(matches!(p.made.get(), Some(None)));
    }

    #[test]
    fn a_waiter_wakes_when_the_driver_defers_a_live_pipeline() {
        let p = Pending::new(Vec::new(), None);
        p.queue_state.store(MAKING, Ordering::Relaxed);
        std::thread::scope(|threads| {
            let (starting, started) = std::sync::mpsc::channel();
            let pending = &p;
            let waiter = threads.spawn(move || {
                starting.send(()).unwrap();
                super::wait_for_pipeline(pending, Instant::now(), Duration::from_secs(2))
            });
            started.recv().unwrap();
            p.make_with(|driver_oom| {
                *driver_oom = true;
                None
            });
            assert!(!waiter.join().unwrap(), "driver deferral should finish the wait before timeout");
        });
    }

    #[test]
    fn an_expired_global_driver_retry_with_no_worker_is_not_waited_for() {
        // Isolate the process-wide retry limiter from other pipeline tests.
        const CHILD: &str = "VICTORY_TEST_IDLE_DRIVER_RETRY";
        if std::env::var_os(CHILD).is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "pipeline::make::tests::an_expired_global_driver_retry_with_no_worker_is_not_waited_for"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stdout));
            return;
        }
        let p = Pending::new(Vec::new(), None);
        p.driver_oom.store(true, Ordering::Relaxed);
        p.retry_at.store(1, Ordering::Relaxed);
        while crate::host::now_ms() <= 1 {
            std::thread::yield_now();
        }
        p.queue_state.store(MAKING, Ordering::Relaxed);
        super::NEXT_DRIVER_RETRY.store(u64::MAX, Ordering::Relaxed);
        p.make_with(|_| panic!("a worker entered during another key's retry slot"));
        assert!(p.made.get().is_none());
        assert_eq!(p.queue_state.load(Ordering::Relaxed), NOT_QUEUED);
        // The caller resumes after the slot expired. No new request has queued a job.
        super::NEXT_DRIVER_RETRY.store(0, Ordering::Relaxed);
        assert!(!p.retry_waits());
        assert!(!super::wait_for_pipeline(&p, Instant::now(), Duration::ZERO),
                "an idle deferred key has no worker to wait for");
    }


    /// A panic after a compile was put off on the thread is a failure of its
    /// own, recorded, not a pause.
    #[test]
    fn a_panicking_build_is_recorded_even_after_a_put_off_compile() {
        let p = Arc::new(Pending::new(Vec::new(), None));
        p.make_with(|_| {
            crate::memguard::refuse_compile("a test", crate::memguard::Verdict::Commit, None);
            panic!("synthetic build panic after a compile was put off")
        });
        assert!(matches!(p.made.get(), Some(None)));
        assert!(!p.retry_waits());
    }

    /// A draw waits while its pipeline is translated or loaded and stops
    /// waiting when the driver's compile begins; a later draw does not wait
    /// for it at all. The compile still completes the pipeline.
    #[test]
    fn a_draw_stops_waiting_when_the_compile_begins() {
        if waits_compiles() {
            return;
        }
        let p = Arc::new(Pending::new(Vec::new(), None));
        assert!(!p.waits_as_screen());
        let (go, compile) = std::sync::mpsc::channel::<()>();
        let (finish, finished) = std::sync::mpsc::channel::<()>();
        let builder = {
            let p = p.clone();
            std::thread::spawn(move || {
                p.make_with(|_| {
                    compile.recv().unwrap();
                    compile_begins();
                    finished.recv().unwrap();
                    None
                });
                BUILDING.with(|b| b.get()).is_null()
            })
        };
        // Frames of their own: the budget is per frame, for all threads.
        let frame = u64::MAX - 7;
        let waiter = {
            let p = p.clone();
            std::thread::spawn(move || {
                let began = Instant::now();
                wait(&p, frame);
                began.elapsed()
            })
        };
        let began = Instant::now();
        while p.waiters.load(Ordering::SeqCst) == 0 && began.elapsed() < Duration::from_secs(5) {
            std::thread::yield_now();
        }
        assert_eq!(p.waiters.load(Ordering::SeqCst), 1, "the draw waits while the pipeline is not compiling");
        go.send(()).unwrap();
        let waited = waiter.join().unwrap();
        assert!(waited < wait_budget(), "woken by the compile, not by the end of the budget ({waited:?})");
        assert!(p.made.get().is_none(), "the compile is still running");
        let again = Instant::now();
        wait(&p, frame - 1);
        assert!(again.elapsed() < Duration::from_millis(100), "a later draw does not wait for the compile");
        finish.send(()).unwrap();
        assert!(builder.join().unwrap(), "the build's thread forgot it");
        assert!(matches!(p.made.get(), Some(None)), "made all the same");
    }

    /// A pass over the screen or a dispatch waits [`compile_grace`] into a
    /// compile, not for the compile.
    #[test]
    fn a_wait_ends_its_grace_into_the_compile() {
        let p = Arc::new(Pending::new(Vec::new(), None));
        let (finish, finished) = std::sync::mpsc::channel::<()>();
        let (begun, began) = std::sync::mpsc::channel::<()>();
        let builder = {
            let p = p.clone();
            std::thread::spawn(move || {
                p.make_with(|_| {
                    compile_begins();
                    begun.send(()).unwrap();
                    finished.recv().unwrap();
                    None
                })
            })
        };
        began.recv().unwrap();
        let grace = Duration::from_millis(50);
        let at = Instant::now();
        wait_loop(&p, Duration::from_secs(5), Some(grace));
        let waited = at.elapsed();
        assert!(waited < Duration::from_secs(1), "the grace, not the compile ({waited:?})");
        assert!(p.made.get().is_none(), "the compile is still running");
        assert!(compile_over(&p, Duration::ZERO));
        let at = Instant::now();
        wait_loop(&p, Duration::from_secs(5), Some(grace));
        assert!(at.elapsed() < Duration::from_millis(200), "a later wait has no grace of its own");
        finish.send(()).unwrap();
        builder.join().unwrap();
        assert!(matches!(p.made.get(), Some(None)), "made all the same");
    }

    /// A build put off for memory is not waited for: nothing makes it before
    /// a later ask.
    #[test]
    fn a_wait_ends_when_the_build_is_put_off() {
        let p = Arc::new(Pending::new(Vec::new(), None));
        p.defer(false);
        let at = Instant::now();
        wait_loop(&p, Duration::from_secs(5), None);
        assert!(at.elapsed() < Duration::from_millis(200), "returned at once");
        assert!(p.made.get().is_none());
    }

    /// A dispatch's compute pipeline is made at once by a thread of its own,
    /// once.
    #[test]
    fn a_dispatch_hurries_its_pipeline_once() {
        let p = Arc::new(Pending::new(Vec::new(), None));
        hurry(&p);
        hurry(&p);
        let at = Instant::now();
        while p.made.get().is_none() && at.elapsed() < Duration::from_secs(5) {
            std::thread::yield_now();
        }
        assert!(matches!(p.made.get(), Some(None)), "made by the hurried thread");
        assert!(p.hurried.load(Ordering::SeqCst));
    }

    /// A first use queues the pipeline and, within the budget, gets the
    /// worker's answer (here: no host pipeline for no shaders).
    #[test]
    fn first_use_is_made_by_a_worker() {
        let p = Arc::new(Pending::new(Vec::new(), None));
        assert!(ready(&p).is_none());
        assert_ne!(p.queue_state.load(Ordering::Relaxed), NOT_QUEUED);
        let started = Instant::now();
        while p.made.get().is_none() && started.elapsed() < Duration::from_secs(10) {
            std::thread::yield_now();
        }
        assert!(matches!(p.made.get(), Some(None)));
    }

    /// A panic inside a build must not take the worker thread with it, nor
    /// leave the queue entry open for ever.
    #[test]
    fn a_panicking_pipeline_is_refused_and_the_worker_continues() {
        let bad = Arc::new(Pending::new(Vec::new(), None));
        let good = Arc::new(Pending::new(Vec::new(), None));
        let failed = bad.clone();
        let next = good.clone();
        let worker = std::thread::spawn(move || {
            failed.make_with(|_| panic!("synthetic pipeline build panic"));
            next.make_with(|_| None);
        });

        worker.join().expect("the pipeline worker should survive");
        assert!(matches!(bad.made.get(), Some(None)));
        assert!(matches!(good.made.get(), Some(None)));

        bad.make_with(|_| panic!("the refused pipeline should stay complete"));
        assert!(matches!(bad.made.get(), Some(None)));
    }

    /// A pipeline left out on purpose (a ray-tracing resolve without the structure builder)
    /// is never queued, so never made: it is counted as left out, and named so, not as
    /// "being made" (some 630 indirect dispatches a frame were, in every gameplay frame).
    #[test]
    fn pipelines_left_out_are_counted_and_never_queued() {
        let mut p = Pending::new(Vec::new(), None);
        p.left_out = Some("shades ray-tracing hits without BVH, left out");
        let p = Arc::new(p);
        let before = LEFT_OUT.load(Ordering::Relaxed);
        assert!(ready(&p).is_none());
        assert!(ready(&p).is_none());
        assert!(!now(&p));
        assert_eq!(p.queue_state.load(Ordering::Relaxed), NOT_QUEUED);
        assert!(p.made.get().is_none());
        assert!(LEFT_OUT.load(Ordering::Relaxed) >= before + 2);
        #[cfg(feature = "diagnostics")]
        assert_eq!(
            missing(&p).as_deref(),
            Some("left out on purpose: shades ray-tracing hits without BVH, left out")
        );
    }

    /// The heads' blend-shape map is a first-scene producer: started when the
    /// title creates its pipeline, first in the workers' queue, and its dispatch
    /// waits with the passes over the screen's budget, not the ordinary one.
    #[test]
    fn the_most_dropped_is_taken_first() {
        let one = |(key, draws): (&str, u64)| {
            let mut p = Pending::new(Vec::new(), None);
            p.key = key.to_owned();
            p.dropped_draws.store(draws, Ordering::Relaxed);
            Arc::new(p)
        };
        let mut list: VecDeque<_> =
            [("a", 3), ("b", 0), ("c", 4013), ("d", 3), ("e", 40)].map(one).into();
        let taken: Vec<String> =
            std::iter::from_fn(|| most_dropped(&mut list)).map(|p| p.key.clone()).collect();
        assert_eq!(taken, ["c", "e", "a", "d", "b"]);
    }

    #[test]
    fn the_head_blend_shape_map_is_made_at_creation() {
        let shader = |hash: &str| {
            Arc::new(Shader {
                stage: "compute",
                hash: hash.to_owned(),
                container: Vec::new(),
                #[cfg(windows)]
                ambient: None,
                #[cfg(windows)]
                mirror: None,
                #[cfg(windows)]
                translated: OnceLock::new(),
                #[cfg(windows)]
                masked: false,
                #[cfg(windows)]
                masked_twin: OnceLock::new(),
            })
        };
        let head = Pending::new(vec![shader(HEAD_BLEND_SHAPE_MAP)], None);
        assert!(head.scene_input && head.screen, "made at creation, with the screen passes' budget");
        let other = Pending::new(vec![shader("0123456789abcdef")], None);
        assert!(!other.scene_input && !other.screen);
    }

    #[test]
    fn pending_pipeline_is_recorded_for_the_next_launch() {
        let mut p = Pending::new(Vec::new(), None);
        p.key = "pending-pipeline-test".to_owned();
        // Simulate a worker that has taken the job but cannot finish it yet.
        p.queue_state.store(MAKING, Ordering::Relaxed);
        let p = Arc::new(p);

        assert!(!super::super::library::wanted_early(&p.key));
        let r = ready(&p);
        if compute_waits() {
            // A compute pipeline is made on the asking thread (#243,
            // `VICTORY_PIPELINE_COMPUTE_WAIT`, on by default): nothing waits
            // for the next launch.
            assert!(p.made.get().is_some());
            return;
        }
        assert!(r.is_none());
        assert!(p.made.get().is_none());
        assert!(super::super::library::wanted_early(&p.key));
    }

    /// Kept workers go to compute ones a dispatch asked for, or to graphics.
    #[test]
    fn kept_workers_are_not_for_early_compute_ones() {
        let compute = || Arc::new(Pending::new(Vec::new(), None));
        let (early_a, early_b, long_c, asked) = (compute(), compute(), compute(), compute());
        let mut queue = Queue::new();
        queue.early_compute_cap = 1;
        queue.push_as(&early_a, EARLY, false);
        queue.push_as(&early_b, EARLY, false);
        queue.push_as(&long_c, EARLY, true);
        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &early_a));
        assert!(queue.pop(false, 1).is_none(), "the kept worker is not for early or slow ones");
        queue.push_as(&asked, REQUESTED, false);
        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &asked));
        assert_eq!(queue.early_compute_now, 1, "an asked-for one is not counted");
        queue.early_compute_now -= 1;
        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &early_b));
    }

    #[test]
    fn a_quicker_compute_one_goes_first() {
        let one = |key: &str| {
            let mut p = Pending::new(Vec::new(), None);
            p.key = key.to_owned();
            Arc::new(p)
        };
        let ms = |key: &str| match key {
            "long" => 20_000,
            "slow" => 3_000,
            _ => 0,
        };
        let (long, slow, quick, also_quick) = (one("long"), one("slow"), one("quick"), one("also quick"));
        let mut list: VecDeque<_> = [slow.clone(), quick.clone(), also_quick.clone()].into();
        assert!(Arc::ptr_eq(&quicker(&mut list, long.clone(), ms), &quick));
        assert!(Arc::ptr_eq(&list[0], &long), "the long one is next in line again");
        assert!(Arc::ptr_eq(&quicker(&mut list, quick.clone(), ms), &quick), "none is quicker");
        assert_eq!(list.len(), 3);
    }

    #[test]
    fn compute_ahead_takes_the_quickest_and_never_a_long_one() {
        let one = |key: &str, long: bool| {
            let mut p = Pending::new(Vec::new(), None);
            p.key = key.to_owned();
            p.long = long;
            Arc::new(p)
        };
        let ms = |key: &str| if key == "slow" { 3_000 } else { 0 };
        let (slow, resolve, quick, also_quick) =
            (one("slow", false), one("resolve", true), one("quick", false), one("also quick", false));
        let mut list: VecDeque<_> = [slow.clone(), resolve.clone(), quick.clone(), also_quick.clone()].into();
        assert!(Arc::ptr_eq(&compute_ahead(&mut list, ms).unwrap(), &quick));
        assert!(Arc::ptr_eq(&compute_ahead(&mut list, ms).unwrap(), &also_quick));
        assert!(Arc::ptr_eq(&compute_ahead(&mut list, ms).unwrap(), &slow));
        assert!(compute_ahead(&mut list, ms).is_none(), "the long one waits its turn");
        assert_eq!(list.len(), 1);
    }

    #[test]
    fn draws_promote_early_pipelines_without_claiming_them_twice() {
        let earlier = Arc::new(Pending::new(Vec::new(), None));
        let promoted = Arc::new(Pending::new(Vec::new(), None));
        let requested = Arc::new(Pending::new(Vec::new(), None));
        let mut queue = Queue::new();

        assert_eq!(queue.push(&earlier, EARLY), Some(true));
        assert_eq!(queue.push(&promoted, EARLY), Some(true));
        assert_eq!(queue.push(&requested, REQUESTED), Some(true));
        assert_eq!(queue.push(&promoted, REQUESTED), Some(false));
        assert_eq!(queue.push(&promoted, REQUESTED), None);

        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &requested));
        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &promoted));
        assert_eq!(queue.push(&promoted, REQUESTED), None);
        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &earlier));
        assert!(queue.pop(false, 1).is_none());
    }

    /// A worker of what draws wait on takes screen and asked ones, and
    /// leaves the early and slow lists to the others.
    #[test]
    fn asked_workers_leave_the_slow_list() {
        let of = |screen| {
            let mut p = Pending::new(Vec::new(), None);
            p.screen = screen;
            Arc::new(p)
        };
        let (slow, early, asked, screen) = (of(false), of(false), of(false), of(true));
        let mut queue = Queue::new();
        assert_eq!(queue.push_as(&slow, EARLY, true), Some(true));
        assert_eq!(queue.push_as(&early, EARLY, false), Some(true));
        assert_eq!(queue.push_as(&asked, REQUESTED, false), Some(true));
        assert_eq!(queue.push_as(&screen, REQUESTED, false), Some(true));
        assert!(Arc::ptr_eq(&queue.pop_in(false, true, 1).unwrap(), &screen));
        assert!(Arc::ptr_eq(&queue.pop_in(false, true, 1).unwrap(), &asked));
        assert!(queue.pop_in(false, true, 1).is_none());
        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &early));
        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &slow));
    }

    #[test]
    fn promoted_work_releases_its_early_references_while_requests_continue() {
        let mut queue = Queue::new();
        let new = || Arc::new(Pending::new(Vec::new(), None));
        let (regular, slow) = (new(), new());
        queue.push_as(&regular, EARLY, false);
        queue.push_as(&slow, EARLY, true);
        let mut completed = Vec::new();
        for i in 0..128 {
            let p = new();
            completed.push(Arc::downgrade(&p));
            assert_eq!(queue.push_as(&p, EARLY, i % 2 == 0), Some(true));
            assert_eq!(queue.push_as(&p, REQUESTED, false), Some(false));
            assert!(Arc::ptr_eq(&p, &queue.pop(false, 1).unwrap()));
        }
        let held = completed.iter().filter(|p| p.strong_count() != 0).count();
        assert!(held <= 2, "{held} completed jobs still held by early queues");
        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &regular));
        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &slow));
        assert!(queue.pop(false, 1).is_none());
    }

    #[test]
    fn pipelines_known_to_take_long_leave_workers_for_the_others() {
        let new = || Arc::new(Pending::new(Vec::new(), None));
        let (long, longer, asked, quick) = (new(), new(), new(), new());
        let mut queue = Queue::new();
        for p in [&long, &longer, &asked] {
            assert_eq!(queue.push_as(p, EARLY, true), Some(true));
        }
        assert_eq!(queue.push_as(&quick, EARLY, false), Some(true));
        // The quick one first, then one long one at a time; one a draw asks
        // for waits for nobody.
        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &quick));
        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &long));
        assert!(queue.pop(false, 1).is_none());
        assert_eq!(queue.push_as(&asked, REQUESTED, true), Some(false));
        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &asked));
        assert!(!asked.was_slow.load(Ordering::Relaxed));
        assert!(queue.pop(false, 1).is_none());
        queue.slow_now -= 1;
        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &longer));
        assert!(queue.pop(false, 1).is_none());
    }

    #[test]
    fn slow_pipelines_get_the_quiet_limit_while_nothing_else_is_queued() {
        let mut queue = Queue::new();
        assert_eq!(queue.slow_cap(), quiet_slow_limit());
        let long = Arc::new(Pending::new(Vec::new(), None));
        assert_eq!(queue.push_as(&long, EARLY, true), Some(true));
        assert_eq!(queue.slow_cap(), quiet_slow_limit());
        let quick = Arc::new(Pending::new(Vec::new(), None));
        assert_eq!(queue.push_as(&quick, EARLY, false), Some(true));
        assert_eq!(queue.slow_cap(), slow_limit());
        queue.others_at = Instant::now().checked_sub(QUIET);
        assert_eq!(queue.slow_cap(), quiet_slow_limit());
    }

    #[test]
    fn the_quiet_slow_limit_follows_its_switch() {
        assert_eq!(quiet_limit(None, 24, 6), 6);
        assert_eq!(quiet_limit(Some("0"), 24, 6), 6);
        assert_eq!(quiet_limit(Some("3/4"), 24, 6), 18);
        assert_eq!(quiet_limit(Some("3/4"), 4, 2), 3);
        assert_eq!(quiet_limit(Some("all"), 24, 6), 24);
        assert_eq!(quiet_limit(Some("all"), 1, 1), 1);
    }

    #[test]
    fn the_longest_unclaimed_is_taken_first() {
        let one = |key: &str| {
            let mut p = Pending::new(Vec::new(), None);
            p.key = key.to_owned();
            p.queue_state.store(EARLY, Ordering::Relaxed);
            Arc::new(p)
        };
        let ms = |key: &str| match key {
            "a" => 5_000,
            "b" | "c" | "d" => 130_000,
            _ => 0,
        };
        let mut list: VecDeque<_> = ["a", "b", "c", "d", "e"].map(one).into();
        list[1].queue_state.store(MAKING, Ordering::Relaxed);
        let taken: Vec<String> = std::iter::from_fn(|| longest(&mut list, ms)).map(|p| p.key.clone()).collect();
        assert_eq!(taken, ["c", "d", "a", "e"]);
    }

    #[test]
    fn the_shortest_unclaimed_is_taken_first() {
        let one = |key: &str| {
            let mut p = Pending::new(Vec::new(), None);
            p.key = key.to_owned();
            p.queue_state.store(EARLY, Ordering::Relaxed);
            Arc::new(p)
        };
        let ms = |key: &str| match key {
            "a" => 5_000,
            "b" | "c" => 1_200,
            "d" => 130_000,
            _ => 0,
        };
        let mut list: VecDeque<_> = ["a", "b", "c", "d", "e"].map(one).into();
        list[1].queue_state.store(MAKING, Ordering::Relaxed);
        let taken: Vec<String> = std::iter::from_fn(|| shortest(&mut list, ms)).map(|p| p.key.clone()).collect();
        assert_eq!(taken, ["e", "c", "a", "d"]);
    }

    /// Passes over the screen go before all others, and workers of their own
    /// take nothing else.
    #[test]
    fn passes_over_the_screen_go_first() {
        let of = |screen| {
            let mut p = Pending::new(Vec::new(), None);
            p.screen = screen;
            Arc::new(p)
        };
        let (world, screen) = (of(false), of(true));
        let mut queue = Queue::new();
        assert_eq!(queue.push(&world, REQUESTED), Some(true));
        assert_eq!(queue.push(&screen, REQUESTED), Some(true));
        assert!(Arc::ptr_eq(&queue.pop(true, 1).unwrap(), &screen));
        assert!(queue.pop(true, 1).is_none());
        assert!(Arc::ptr_eq(&queue.pop(false, 1).unwrap(), &world));
    }

    #[test]
    fn dead_rt_container_matcher_skips_only_rt_passes_and_never_non_rt_skinning() {
        assert_eq!(
            dead_rt_kind(b"..\0CSComputeSkinningRigidVelocity_1c34db0a_Wrapped\0.."),
            Some(DeadRtKind::Skin)
        );
        assert_eq!(
            dead_rt_kind(b"..\0CSComputeSkinningTreeAnimVelocity_a1b2c3d4_Wrapped\0.."),
            Some(DeadRtKind::Skin)
        );
        assert_eq!(
            dead_rt_kind(b"..\0CSComputeSkinningPedSecMotionVelocity_deadbeef_Wrapped\0.."),
            Some(DeadRtKind::Skin)
        );
        assert_eq!(
            dead_rt_kind(b"..\0CSGenerateHairVB_c88a8f19_Wrapped\0.."),
            Some(DeadRtKind::Hair)
        );

        // Non-RT raster/cloth skinning passes must NEVER match.
        assert_eq!(
            dead_rt_kind(b"..\0CS_PedStandardSkinning_3_00aa11bb_Wrapped\0.."),
            None
        );
        assert_eq!(
            dead_rt_kind(b"..\0CS_PosOnlyLodSkinning_01234567_Wrapped\0.."),
            None
        );
        assert_eq!(dead_rt_kind(b"..\0computeclothSkinning\0.."), None);
        assert_eq!(dead_rt_kind(b"..\0PS_PedSkin_0001\0.."), None);

        // BVH trace passes match, while Voxels / Fallback / TemporalResolve NEVER match.
        assert_eq!(
            dead_rt_kind(b"..\0CS_ScreenProbes_TraceRays_RayBinning_BVH_Mixed\0.."),
            Some(DeadRtKind::ProbeTraceBvh)
        );
        assert_eq!(
            dead_rt_kind(b"..\0CS_ScreenProbes_TraceRays_Voxels\0.."),
            None
        );
        assert_eq!(
            dead_rt_kind(b"..\0CS_ScreenProbes_TraceRays_Fallback\0.."),
            None
        );
        assert_eq!(
            dead_rt_kind(b"..\0CS_ScreenProbes_TemporalResolve_a911b49c_Wrapped\0.."),
            None
        );
        assert_eq!(
            dead_rt_kind(b"..\0CS_RaytraceVBuffer_ShaderBinning_WithFar\0.."),
            Some(DeadRtKind::RaytraceVBuffer)
        );
        assert_eq!(
            dead_rt_kind(b"..\0CS_RaytraceVBuffer_Voxels_RayBinning\0.."),
            None
        );
        assert_eq!(
            dead_rt_kind(b"..\0CS_RaytraceVBuffer_Fallback\0.."),
            None
        );

        // Primary gather-copy is classified separately (opt-in only).
        assert_eq!(
            dead_rt_kind(b"..\0CS_Primary_GatherCopy_00112233_Wrapped\0.."),
            Some(DeadRtKind::PrimaryGatherCopy)
        );
    }

    #[test]
    fn dead_rt_policy_is_opt_in_independent_and_blocked_when_builder_is_on() {
        use std::ffi::OsStr;
        let s = OsStr::new;

        assert_eq!(
            DeadRtPolicy::from_env(None, None, None),
            DeadRtPolicy {
                skip_dead: false,
                skip_gather_copy: false,
            }
        );
        assert_eq!(
            DeadRtPolicy::from_env(Some(s("0")), Some(s("0")), Some(s("0"))),
            DeadRtPolicy {
                skip_dead: false,
                skip_gather_copy: false,
            }
        );
        assert_eq!(
            DeadRtPolicy::from_env(None, Some(s("1")), None),
            DeadRtPolicy {
                skip_dead: true,
                skip_gather_copy: false,
            }
        );
        assert_eq!(
            DeadRtPolicy::from_env(None, None, Some(s("1"))),
            DeadRtPolicy {
                skip_dead: false,
                skip_gather_copy: true,
            }
        );
        assert_eq!(
            DeadRtPolicy::from_env(Some(s("0")), Some(s("1")), Some(s("1"))),
            DeadRtPolicy {
                skip_dead: true,
                skip_gather_copy: true,
            }
        );
        assert_eq!(
            DeadRtPolicy::from_env(Some(s("1")), Some(s("1")), Some(s("1"))),
            DeadRtPolicy {
                skip_dead: false,
                skip_gather_copy: false,
            }
        );
    }

    #[test]
    fn dead_rt_policy_gates_pending_pipelines_by_stage_and_opt_in() {
        let shader = |stage: &'static str, name: &[u8]| {
            Arc::new(Shader {
                stage,
                hash: "1122334455667788".to_owned(),
                container: name.to_vec(),
                ambient: None,
                mirror: None,
                translated: OnceLock::from(None),
                masked: false,
                masked_twin: OnceLock::new(),
            })
        };
        let skip_dead_only = DeadRtPolicy {
            skip_dead: true,
            skip_gather_copy: false,
        };
        let gather_only = DeadRtPolicy {
            skip_dead: false,
            skip_gather_copy: true,
        };
        let default_off = DeadRtPolicy {
            skip_dead: false,
            skip_gather_copy: false,
        };

        let rt_skin = Pending::new_with(
            vec![shader("compute", b"CSComputeSkinningRigidVelocity_1")],
            None,
            skip_dead_only,
        );
        assert!(rt_skin.left_out.is_some());

        let non_compute = Pending::new_with(
            vec![shader("vertex", b"CSComputeSkinningRigidVelocity_1")],
            None,
            skip_dead_only,
        );
        assert_eq!(non_compute.left_out, None);

        let ped_skin = Pending::new_with(
            vec![shader("compute", b"CS_PedStandardSkinning_3")],
            None,
            skip_dead_only,
        );
        assert_eq!(ped_skin.left_out, None);

        let gather_without_opt_in = Pending::new_with(
            vec![shader("compute", b"CS_Primary_GatherCopy_1")],
            None,
            skip_dead_only,
        );
        assert_eq!(gather_without_opt_in.left_out, None);

        let gather_independent = Pending::new_with(
            vec![shader("compute", b"CS_Primary_GatherCopy_1")],
            None,
            gather_only,
        );
        assert!(gather_independent.left_out.is_some());

        let rt_skin_under_gather_only = Pending::new_with(
            vec![shader("compute", b"CSComputeSkinningRigidVelocity_1")],
            None,
            gather_only,
        );
        assert_eq!(rt_skin_under_gather_only.left_out, None);

        let rt_skin_default = Pending::new_with(
            vec![shader("compute", b"CSComputeSkinningRigidVelocity_1")],
            None,
            default_off,
        );
        assert_eq!(rt_skin_default.left_out, None);
    }
}
