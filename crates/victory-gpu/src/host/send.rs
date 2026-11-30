//! What goes up to copies in the card's memory goes up as it was when its
//! submission was prepared (`VICTORY_SEND_OWN`, on by default; `0`: as
//! before).
//!
//! The sends were copies out of the copies' CPU sides, which the card makes
//! when it comes to the submission. By then later submissions are prepared
//! (two frames of them with `VICTORY_RELAY`), and their refreshes have
//! written the same CPU sides: the earlier submission's shaders then read a
//! later one's bytes. For what the title's CPU writes that is as on the
//! console (it does not write what the card still reads). But the title's
//! own buffer copies are commands in its lists, and those are done by us
//! when a submission is prepared: "a value to a buffer, a draw that reads
//! it" in one submission and the same with another value in the next is
//! ordinary, and both draws read the second value.
//!
//! So each submission's bytes are taken out of the CPU sides into memory of
//! the submission's own when they are taken from the dirty lists, and the
//! card copies them from there. Runs of a few words, which a refresh that
//! sends only what changed makes many of, go as pairs of offset and value,
//! stored by one dispatch per copy; the others as a copy each.

use super::*;
use crate::shadow::Shadow;

pub(crate) fn own() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_SEND_OWN").is_none_or(|v| v != "0"))
}

/// Runs up to this many bytes go as pairs.
const SHORT: usize = 256;

/// Whether a run of `len` bytes at offset `at` of a copy goes as pairs.
fn short(at: usize, len: usize) -> bool {
    len <= SHORT && at.is_multiple_of(4) && len.is_multiple_of(4)
}

/// Whether a run of `len` bytes at offset `at` of a copy in the card's memory
/// is no copy command of its own, but pairs of one dispatch.
pub(crate) fn goes_as_words(at: usize, len: usize) -> bool {
    own() && short(at, len)
}

/// Whether the title's bytes that go in under flights' writes
/// (`Shadow::merge_under_writes`) go in by whole words
/// (`VICTORY_UNDER_WORDS=0`: by the bytes that changed, as before).
///
/// By bytes nearly every run (a float's three low bytes) was a copy command
/// of its own, and a submission with more than 4,096 of them stood until the
/// flights had landed: 4 to 14 ms of a steady frame (session play-1125-0203:
/// "more changed runs than a submission sends up"), for some 20 KB. Whole
/// words are pairs of one dispatch, and are not counted.
///
/// A word is taken to be the title's or the shaders', not shared: where the
/// title changed a byte of a word of which a flight's shader writes another
/// byte, that byte is as it was before the flight. The landing rests on the
/// same ([`crate::shadow::exact_back`]).
pub(crate) fn words_under() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| own() && std::env::var_os("VICTORY_UNDER_WORDS").is_none_or(|v| v != "0"))
}

const SCATTER: &str = r#"
#define RS "RootConstants(num32BitConstants=2, b0), SRV(t0), UAV(u0)"
cbuffer Part : register(b0) { uint at; uint count; };
ByteAddressBuffer pairs : register(t0);
RWByteAddressBuffer card : register(u0);
[RootSignature(RS)]
[numthreads(64, 1, 1)]
void main(uint3 id : SV_DispatchThreadID) {
    if (id.x >= count) return;
    uint2 p = pairs.Load2(at + id.x * 8u);
    card.Store(p.x, p.y);
}
"#;

struct Pass {
    root: ID3D12RootSignature,
    pso: ID3D12PipelineState,
}

/// Whether the submitting thread leaves the pass to a thread of its own
/// (`VICTORY_SEND_PASS_AWAY=1`, or `VICTORY_SEND_PASS_ASIDE=1`, which asks
/// for the same; off by default): until it is made, the changed words go up
/// as copies, as with `VICTORY_SEND_OWN=0`.
///
/// Made by the submitting thread at its first use, the create can wait in
/// the driver for its shader cache while pipeline workers compile, longer
/// than 30 s in a run with an empty cache. The title's present waits on
/// the submitting thread (`Lane::wait_presents`), so its watchdog ends the
/// run.
fn away() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        ["VICTORY_SEND_PASS_AWAY", "VICTORY_SEND_PASS_ASIDE"].iter().any(|name| std::env::var_os(name).is_some_and(|v| v == "1"))
    })
}

fn pass(host: &Host) -> Option<&'static Pass> {
    static PASS: OnceLock<Option<Pass>> = OnceLock::new();
    if !away() {
        return PASS.get_or_init(|| make_pass(&host.device)).as_ref();
    }
    if let Some(made) = PASS.get() {
        return made.as_ref();
    }
    static ASKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !ASKED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        let device = host.device.clone();
        let began = std::time::Instant::now();
        let spawned = std::thread::Builder::new()
            .name("victory-send-pass".into())
            .spawn(move || {
                PASS.get_or_init(|| make_pass(&device));
                tracing::info!(
                    ms = began.elapsed().as_millis() as u64,
                    "the pass for changed words is made (VICTORY_SEND_PASS_AWAY)"
                );
            });
        if spawned.is_err() {
            return PASS.get_or_init(|| make_pass(&host.device)).as_ref();
        }
    }
    None
}

fn make_pass(device: &ID3D12Device) -> Option<Pass> {
    let code = compile(
        SCATTER,
        windows::core::s!("main"),
        windows::core::s!("cs_5_1"),
    )
    .ok()?;
    // SAFETY: the code lives through the calls; the root signature is
    // inside it.
    unsafe {
        let root: ID3D12RootSignature = device.CreateRootSignature(0, &code).ok()?;
        let pso: ID3D12PipelineState = device
            .CreateComputePipelineState(&D3D12_COMPUTE_PIPELINE_STATE_DESC {
                pRootSignature: std::mem::transmute_copy(&root),
                CS: D3D12_SHADER_BYTECODE {
                    pShaderBytecode: code.as_ptr().cast(),
                    BytecodeLength: code.len(),
                },
                ..Default::default()
            })
            .ok()?;
        name(&pso, || "victory: changed words sent to the card".into());
        Some(Pass { root, pso })
    }
}

/// Memory a submission's sends come from, mapped.
pub(super) struct Memory {
    buffer: ID3D12Resource,
    data: usize,
    size: u64,
    /// While a submission has it, not the spares: the bytes its request
    /// needed, at the size made for it ([`IN_USE`]).
    lent: Option<u64>,
}

// SAFETY: a D3D12 object (free-threaded) and its mapping, with one owner.
unsafe impl Send for Memory {}

impl Drop for Memory {
    fn drop(&mut self) {
        // A submission's that is let go without coming back (a plan given
        // up) is not in use any more either.
        if let Some(need) = self.lent {
            IN_USE.back(self.size, need);
        }
    }
}

/// What submissions that have run gave back.
static SPARE: Mutex<Vec<Memory>> = Mutex::new(Vec::new());

/// The least send memory made ([`made_for`]).
const LEAST: u64 = 8 << 20;

/// Send memory is made by doubles from [`LEAST`] up to this, and past it in
/// steps of it ([`made_for`]).
const STEP: u64 = 64 << 20;

/// Size classes of send memory, by doubles from [`LEAST`]: 8 MiB up to
/// 2 GiB, and the last for every one larger.
const CLASSES: usize = 10;

/// The class of `size` bytes of send memory: one not a double (made in
/// [`STEP`]s) is of the double below it.
fn class(size: u64) -> usize {
    ((size.max(LEAST).ilog2() - LEAST.ilog2()) as usize).min(CLASSES - 1)
}

/// What submissions have of send memory now, and the most they had at once
/// since the sweep before ([`InUse::roll`]): of each class, how many; and
/// the bytes their requests needed, at the sizes made for them.
struct InUse {
    now: [AtomicU32; CLASSES],
    most: [AtomicU32; CLASSES],
    need_now: std::sync::atomic::AtomicU64,
    need_most: std::sync::atomic::AtomicU64,
}

impl InUse {
    const fn new() -> Self {
        Self {
            now: [const { AtomicU32::new(0) }; CLASSES],
            most: [const { AtomicU32::new(0) }; CLASSES],
            need_now: std::sync::atomic::AtomicU64::new(0),
            need_most: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// A submission took memory of `size` bytes for a request that needed
    /// `need` ([`made_for`]; less than `size` when a bigger spare was free).
    fn lend(&self, size: u64, need: u64) {
        let class = class(size);
        let now = self.now[class].fetch_add(1, Ordering::Relaxed) + 1;
        self.most[class].fetch_max(now, Ordering::Relaxed);
        let need = self.need_now.fetch_add(need, Ordering::Relaxed) + need;
        self.need_most.fetch_max(need, Ordering::Relaxed);
    }

    /// Memory [`InUse::lend`] counted came back (or was let go).
    fn back(&self, size: u64, need: u64) {
        let _ = self.now[class(size)].fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
        let _ = self.need_now.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| Some(n.saturating_sub(need)));
    }

    /// The most in use at once since the last call; the next count starts
    /// from what is in use now.
    fn roll(&self) -> Sweep {
        Sweep {
            most: std::array::from_fn(|class| self.most[class].swap(self.now[class].load(Ordering::Relaxed), Ordering::Relaxed)),
            need: self.need_most.swap(self.need_now.load(Ordering::Relaxed), Ordering::Relaxed),
        }
    }
}

static IN_USE: InUse = InUse::new();

/// One sweep's [`InUse::roll`]: of each class the most in use at once, and
/// the most bytes needed at once.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Sweep {
    most: [u32; CLASSES],
    need: u64,
}

/// The last sweeps ([`tick`]), the newest last.
static SEEN: Mutex<std::collections::VecDeque<Sweep>> = Mutex::new(std::collections::VecDeque::new());

/// For how many sweeps (once a second) send memory in use is remembered
/// (`VICTORY_SEND_KEEP_SECONDS`, 10 by default): under pressure the spares
/// keep, of each class, as many as were in use at once in that time, within
/// [`trim_line`]'s bytes. `0`: none is, and they go down to the hot floor,
/// as before.
///
/// Ten is a choice, not a measurement: long enough that the busiest frames
/// of a walk or a drive, which do not come every second, find their memory
/// again, and short enough that what a scene left behind goes within
/// seconds.
fn keep_sweeps() -> usize {
    static SWEEPS: OnceLock<usize> = OnceLock::new();
    *SWEEPS.get_or_init(|| {
        std::env::var("VICTORY_SEND_KEEP_SECONDS").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(10).min(600)
    })
}

/// Since the last sweep: send memory made, its bytes; let go, its bytes.
static CHURN: [std::sync::atomic::AtomicU64; 4] = [const { std::sync::atomic::AtomicU64::new(0) }; 4];

/// Once a sweep, under pressure or not: what submissions had in use at once
/// since the sweep before is remembered for [`trim`]; what was made and let
/// go meanwhile is said.
pub(super) fn tick() {
    let sweep = IN_USE.roll();
    remember(&mut SEEN.lock().unwrap_or_else(|e| e.into_inner()), sweep, keep_sweeps());
    let [made, made_bytes, gone, gone_bytes] = std::array::from_fn(|i| CHURN[i].swap(0, Ordering::Relaxed));
    if made + gone > 0 {
        let spare: u64 = SPARE.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|m| m.size).sum();
        tracing::info!(
            made,
            made_mib = made_bytes >> 20,
            let_go = gone,
            let_go_mib = gone_bytes >> 20,
            spare_mib = spare >> 20,
            needed_at_once_mib = sweep.need >> 20,
            "submission send memory since the last sweep (VICTORY_SEND_OWN)"
        );
    }
}

/// [`tick`]'s window: `sweep` joins `seen`, which keeps the last `sweeps`.
fn remember(seen: &mut std::collections::VecDeque<Sweep>, sweep: Sweep, sweeps: usize) {
    seen.push_back(sweep);
    while seen.len() > sweeps {
        seen.pop_front();
    }
}

/// Of each class, the most in use at once in any sweep of `seen`.
fn wanted(seen: &std::collections::VecDeque<Sweep>) -> [u32; CLASSES] {
    seen.iter().fold([0; CLASSES], |most, sweep| std::array::from_fn(|class| most[class].max(sweep.most[class])))
}

/// The bytes of spares that stay under pressure whatever was in use lately,
/// the smallest ([`staying`]): 158d3177's hot floor.
const HOT_FLOOR: u64 = 16 << 20;

/// Free RAM from which the whole of [`kept`] may stay for what the window
/// needed ([`room`]); the copy sources' spares keep theirs from the same
/// line (`keeps_under_pressure` in `host.rs`).
const ROOMY: u64 = 8 << 30;

/// What may stay, beyond what the last sweep needed, under pressure: `cap`
/// (what [`kept`] allows) by the share of [`ROOMY`] that is `free`.
fn room(cap: u64, free: u64) -> u64 {
    (u128::from(cap) * u128::from(free.min(ROOMY)) / u128::from(ROOMY)) as u64
}

/// At most this much is kept (of the card's memory, with [`on_card`]); a
/// fraction of it on a small host: these sit in L0, and with under 24 GiB of
/// RAM the L0 caches of ours add up past the 8 GiB Windows gives the card
/// (issue #1520).
fn kept() -> u64 {
    match (on_card(), crate::residency::small_host_ram()) {
        (true, true) => 64 << 20,
        (true, false) => 256 << 20,
        (false, true) => 128 << 20,
        (false, false) => 768 << 20,
    }
}

/// Under host memory pressure the spares go down to those submissions had in
/// use lately (of each class, the most at once in the last [`keep_sweeps`]
/// sweeps) within [`trim_line`]'s bytes, or to a hot floor of the smallest,
/// whichever keeps more; all of them go when commit is critical (as the copy
/// sources' spares do, `spare_trim_to` in `host.rs`). The sweep calls this
/// with the others, and those let go are released on a thread of their own
/// ([`let_go`]).
///
/// Down to the hot floor alone (158d3177), a 32 GB PC lost them every
/// second: with the title at ~31 GB private, the free RAM stays under 5 GB
/// and the pressure never clears, and a frame sends ~46 MB, so the next
/// frames made them again. Walking (RTX 5080, Series X, 1440p) the trim took
/// ~71 ms of the sweep each second, single sweeps 79-98 ms of the submitting
/// thread; the card copies went from 3.4 to 6.6 ms a frame with the fresh
/// buffers counted there, and pages came in 2-4 times as often. What was in
/// use lately is made again within frames when it goes, so letting it go
/// saves nothing at the frame's peak: what goes now is what no frame of the
/// window used, as a scene's leftovers, and what a burst made past what the
/// free RAM allows; on a small host the spares stay within [`kept`] as
/// before.
pub(super) fn trim() {
    let critical = crate::residency::critical_commit();
    let free = if critical { 0 } else { crate::residency::physical_free() };
    let line = trim_line(critical, &SEEN.lock().unwrap_or_else(|e| e.into_inner()), free, kept());
    let going: Vec<Memory> = {
        let mut spare = SPARE.lock().unwrap_or_else(|e| e.into_inner());
        let sizes: Vec<u64> = spare.iter().map(|m| m.size).collect();
        let (stay, going): (Vec<_>, Vec<_>) =
            std::mem::take(&mut *spare).into_iter().zip(staying(&sizes, &line)).partition(|(_, stays)| *stays);
        *spare = stay.into_iter().map(|(m, _)| m).collect();
        going.into_iter().map(|(m, _)| m).collect()
    };
    let_go(going);
}

/// What a trim keeps ([`staying`]).
#[derive(Debug, PartialEq)]
struct Line {
    /// Of each class, at most this many.
    wanted: [u32; CLASSES],
    /// Those, the smallest first, while all that stays is within these bytes.
    most: u64,
    /// Then the smallest others while all that stays is within these.
    floor: u64,
}

/// [`trim`]'s line from the last sweeps `seen`, with `free` bytes of RAM
/// free and [`kept`]'s `cap`; nothing at all when commit is `critical`.
///
/// The bytes are what the last sweep's frames needed at once (each request at
/// the size made for it, so not a big spare a small request happened to
/// take), which the next frames make again if it goes; and of what the
/// window's busiest moment needed beyond that, as much as [`room`] allows.
/// That is the busiest frame's sends twice over with two frames in the air
/// (`VICTORY_RELAY`), and counts the frames in the air whatever their number.
/// A burst's buffers (at world load, or a scene's first frames: one sweep
/// made 640 MiB at once in a walk, which then stayed) are not kept for the
/// window with little RAM free.
fn trim_line(critical: bool, seen: &std::collections::VecDeque<Sweep>, free: u64, cap: u64) -> Line {
    if critical {
        return Line { wanted: [0; CLASSES], most: 0, floor: 0 };
    }
    let last = seen.back().map_or(0, |sweep| sweep.need);
    let busiest = seen.iter().map(|sweep| sweep.need).max().unwrap_or(0);
    Line { wanted: wanted(seen), most: last.max(busiest.min(room(cap, free))).max(HOT_FLOOR), floor: HOT_FLOOR }
}

/// [`trim`]'s rule over the spares' `sizes`: which stay. Of each class the
/// `wanted` many, the smallest classes first and the biggest of a class
/// first, while all that stays is within `most` bytes; then the smallest of
/// the others while it is within `floor`.
fn staying(sizes: &[u64], line: &Line) -> Vec<bool> {
    let mut stay = vec![false; sizes.len()];
    let mut order: Vec<usize> = (0..sizes.len()).collect();
    order.sort_by_key(|&i| (class(sizes[i]), std::cmp::Reverse(sizes[i])));
    let mut left = line.wanted;
    let mut kept = 0u64;
    for &i in &order {
        let class = class(sizes[i]);
        if left[class] > 0 && kept + sizes[i] <= line.most {
            left[class] -= 1;
            stay[i] = true;
            kept += sizes[i];
        }
    }
    order.sort_by_key(|&i| sizes[i]);
    for &i in &order {
        if !stay[i] && kept + sizes[i] <= line.floor {
            stay[i] = true;
            kept += sizes[i];
        }
    }
    stay
}

/// Lets spares go on a thread of their own, so that the submitting thread
/// (the sweep's, and the one giving memory back) does not wait while the
/// driver unmaps and frees each buffer; here if that thread cannot be had.
fn let_go(going: Vec<Memory>) {
    if going.is_empty() {
        return;
    }
    CHURN[2].fetch_add(going.len() as u64, Ordering::Relaxed);
    CHURN[3].fetch_add(going.iter().map(|m| m.size).sum(), Ordering::Relaxed);
    static FREE: OnceLock<Option<std::sync::mpsc::Sender<Vec<Memory>>>> = OnceLock::new();
    let free = FREE.get_or_init(|| {
        let (send, gone) = std::sync::mpsc::channel::<Vec<Memory>>();
        std::thread::Builder::new()
            .name("victory-send-free".into())
            .spawn(move || {
                for going in gone {
                    drop(going);
                }
            })
            .ok()
            .map(|_| send)
    });
    match free {
        Some(send) => {
            if let Err(back) = send.send(going) {
                drop(back.0);
            }
        }
        None => drop(going),
    }
}

/// Whether the memory lies in the card's memory, written by the CPU through
/// the bus (`VICTORY_SEND_BAR=1`): the copies on the card's drawing queue, which
/// nothing overlaps, then cross no bus. In a captured frame they took 5.4 ms of
/// the card's 30 (342 copies), and take 0.4 this way; but filling it takes the
/// submitting thread 8-9 ms a frame instead of 3 (73-93 MB, run card-3 against
/// card-1), so it is a loss while the card waits for that thread: off by
/// default.
fn on_card() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    // Unset: on when the shared budget is small.
    *ON.get_or_init(|| match std::env::var_os("VICTORY_SEND_BAR") {
        Some(v) => v == "1",
        None => crate::residency::shared_is_small(),
    })
}

/// Whether submission send buffers use CPU write-back (`L0`) memory instead of
/// write-combined upload memory (`VICTORY_SEND_WB=1`; off by default). Large
/// send buffers (16–64 MiB) can evict hotter CPU working sets from L3 when
/// write-back cached, so write-combined upload memory remains the default.
fn writeback() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_SEND_WB").is_some_and(|v| v == "1"))
}

/// The spare of `sizes` a submission of `size` bytes takes: the least that
/// holds it.
fn fit(sizes: impl Iterator<Item = u64>, size: u64) -> Option<usize> {
    sizes.enumerate().filter(|&(_, s)| s >= size).min_by_key(|&(_, s)| s).map(|(i, _)| i)
}

/// The size send memory for `size` bytes is made at: by doubles up to
/// [`STEP`], so that the next of about this size finds it (what submissions
/// send differs from frame to frame), and past it in steps of it. A frame of
/// a walk sends ~46 MB in all, but one sweep of a walk made 640 MiB in two
/// buffers (by doubles those can only be 512 and 128 MiB), and by doubles a
/// request just past 256 MiB is made at 512. In steps, at most 64 MiB more
/// than asked for is made.
///
/// shortcut: a submission's sends stay in one buffer. Split over buffers of
/// a step each they would never take more than a step past what they need,
/// but [`Own::record`], its scatter pass and the copy queue's copy of
/// [`Own::source`] (`upq`) each address one buffer.
fn made_for(size: u64) -> u64 {
    let size = size.max(LEAST);
    if size <= STEP { size.next_power_of_two() } else { size.next_multiple_of(STEP) }
}

fn memory(host: &Host, size: u64) -> Option<Memory> {
    let need = made_for(size);
    let taken = {
        let mut spare = SPARE.lock().unwrap_or_else(|e| e.into_inner());
        fit(spare.iter().map(|m| m.size), size).map(|i| spare.swap_remove(i))
    };
    let mut memory = match taken {
        Some(memory) => memory,
        None => {
            let size = need;
            let mapped = if on_card() { host.mapped_card_buffer(size, false) } else { None };
            let (buffer, data) = match mapped {
                Some(made) => made,
                None => {
                    let (b, d, _) = host.upload_buffer_maybe_wb(size, writeback())?;
                    (b, d)
                }
            };
            name(&buffer, || "bytes a submission sends up".into());
            CHURN[0].fetch_add(1, Ordering::Relaxed);
            CHURN[1].fetch_add(size, Ordering::Relaxed);
            Memory {
                buffer,
                data: data as usize,
                size,
                lent: None,
            }
        }
    };
    IN_USE.lend(memory.size, need);
    memory.lent = Some(need);
    Some(memory)
}

/// The submission has run.
pub(super) fn give_back(mut memory: Memory) {
    if let Some(need) = memory.lent.take() {
        IN_USE.back(memory.size, need);
    }
    let most = kept();
    let mut going = Vec::new();
    {
        let mut spare = SPARE.lock().unwrap_or_else(|e| e.into_inner());
        spare.push(memory);
        spare.sort_by_key(|m| std::cmp::Reverse(m.size));
        let mut bytes: u64 = spare.iter().map(|m| m.size).sum();
        while bytes > most && !spare.is_empty() {
            let gone = spare.remove(0);
            bytes -= gone.size;
            going.push(gone);
        }
    }
    let_go(going);
}

/// Since the last frame-rate line: bytes copied, runs copied, words stored,
/// microseconds of taking them out of the CPU sides.
pub(super) static STATS: [std::sync::atomic::AtomicU64; 4] = [const { std::sync::atomic::AtomicU64::new(0) }; 4];

/// One copy's sends: ranges copied (offset in the copy, in the memory,
/// bytes), and its pairs (where in the memory, how many).
struct Copy {
    runs: Vec<(usize, u64, usize)>,
    pairs: (u64, u32),
}

/// Where a submission's bytes are taken to.
pub(super) struct Own {
    memory: Memory,
    copies: Vec<Copy>,
    used: u64,
    /// The long runs, still being copied on the kept threads
    /// ([`beside`]); [`Own::copied`] waits for them.
    copying: std::sync::Mutex<Option<crate::shadow::Beside>>,
}

/// Whether a submission's long runs are copied into its memory on the kept
/// threads while the submitting thread records the list that sends them,
/// and waited for before that list is handed to the card or the memory is
/// read (`VICTORY_SEND_BESIDE=1`; off by default: copied before the list is
/// recorded).
fn beside() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| crate::switch::on("VICTORY_SEND_BESIDE"))
}

/// Runs whose pairs are one piece of work.
const RUNS_AT_A_TIME: usize = 4096;

/// Target byte size per parallel copy task into upload memory.
const COPY_TASK_BYTES: usize = 128 << 10;
/// Minimum total long-run copy bytes to parallelize when there is no scatter work.
const PARALLEL_COPY_MIN_BYTES: u64 = 256 << 10;
/// Minimum number of long runs to parallelize even when each is small.
const PARALLEL_COPY_MIN_RUNS: usize = 64;
/// Minimum bytes for the many-small-runs path to create at least two tasks.
const PARALLEL_COPY_SMALL_BYTES: u64 = COPY_TASK_BYTES as u64 + 1;

fn parallel_copy_work(beside: bool, moves: usize, total_run_bytes: u64, scatter: bool) -> bool {
    !beside
        && moves > 0
        && (scatter
            || total_run_bytes >= PARALLEL_COPY_MIN_BYTES
            || (moves >= PARALLEL_COPY_MIN_RUNS && total_run_bytes >= PARALLEL_COPY_SMALL_BYTES))
}

/// Slices large copy runs into [`COPY_TASK_BYTES`] pieces and packs smaller runs
/// into contiguous task ranges `(piece_start, piece_end)` of ~[`COPY_TASK_BYTES`]
/// so parallel workers fill upload memory concurrently without fine-grained
/// claiming overhead.
fn pack_copy_tasks(moves: &[(usize, usize, usize)]) -> (Vec<(usize, usize, usize)>, Vec<(usize, usize)>) {
    let mut pieces = Vec::with_capacity(moves.len());
    let mut tasks = Vec::new();
    let mut task_start = 0usize;
    let mut task_bytes = 0usize;
    for &(mut from, mut to, mut len) in moves {
        while len > COPY_TASK_BYTES {
            if task_bytes > 0 {
                tasks.push((task_start, pieces.len()));
                task_start = pieces.len();
                task_bytes = 0;
            }
            pieces.push((from, to, COPY_TASK_BYTES));
            tasks.push((task_start, pieces.len()));
            task_start = pieces.len();
            from += COPY_TASK_BYTES;
            to += COPY_TASK_BYTES;
            len -= COPY_TASK_BYTES;
        }
        if len > 0 {
            if task_bytes > 0 && task_bytes + len > COPY_TASK_BYTES {
                tasks.push((task_start, pieces.len()));
                task_start = pieces.len();
                task_bytes = 0;
            }
            pieces.push((from, to, len));
            task_bytes += len;
        }
    }
    if task_start < pieces.len() {
        tasks.push((task_start, pieces.len()));
    }
    (pieces, tasks)
}

/// Takes what `dirty` sends up out of the CPU sides.
pub(super) fn take(host: &Host, dirty: &[(std::sync::Arc<Shadow>, crate::shadow::DirtyRanges)]) -> Option<Own> {
    let began = std::time::Instant::now();
    pass(host)?;
    // Runs of whole words of the copy: only those are pairs. (A byte beside
    // them in a word may be the card's.)
    let short = |&(a, b): &(usize, usize)| short(a, b - a);
    let mut at = 0u64;
    let mut copies = Vec::with_capacity(dirty.len());
    let mut chunk_plans: Vec<(usize, usize, usize, u64)> = Vec::new();
    let mut total_run_bytes = 0u64;
    let mut total_moves = 0usize;
    let mut total_pair_words = 0u64;
    for (dirty_idx, (_, ranges)) in dirty.iter().enumerate() {
        let mut runs = Vec::new();
        let mut words = 0usize;
        let mut chunk_start = 0usize;
        let mut chunk_words = 0usize;
        let mut chunk_rel_words = 0usize;
        for (idx, &(a, b)) in ranges.iter().enumerate() {
            let len = b - a;
            if short(&(a, b)) {
                let w = len / 4;
                words += w;
                chunk_words += w;
            } else {
                runs.push((a, at, len));
                at += (len as u64).next_multiple_of(16);
                total_run_bytes += len as u64;
            }
            if idx + 1 - chunk_start == RUNS_AT_A_TIME || idx + 1 == ranges.len() {
                if chunk_words > 0 {
                    chunk_plans.push((dirty_idx, chunk_start, idx + 1, (chunk_rel_words * 8) as u64));
                    chunk_rel_words += chunk_words;
                    chunk_words = 0;
                }
                chunk_start = idx + 1;
            }
        }
        total_moves += runs.len();
        total_pair_words += words as u64;
        copies.push(Copy { runs, pairs: (at, words as u32) });
        at += (words as u64 * 8).next_multiple_of(16);
    }
    if at == 0 {
        return None;
    }
    let memory = memory(host, at)?;
    let mut moves: Vec<(usize, usize, usize)> = Vec::with_capacity(total_moves);
    for ((shadow, _), copy) in dirty.iter().zip(&copies) {
        if !copy.runs.is_empty() {
            let from = shadow.card_data() as usize;
            moves.extend(copy.runs.iter().map(|&(a, to, n)| (from + a, memory.data + to as usize, n)));
        }
    }
    let work: Vec<(usize, &[(usize, usize)], usize)> = chunk_plans
        .into_iter()
        .map(|(dirty_idx, start, end, rel_bytes)| {
            let (shadow, ranges) = &dirty[dirty_idx];
            let from = shadow.card_data() as usize;
            let to = memory.data + copies[dirty_idx].pairs.0 as usize + rel_bytes as usize;
            (from, &ranges[start..end], to)
        })
        .collect();
    let run_scatter = |i: usize| {
        let (from, ranges, to) = work[i];
        let mut to = to as *mut [u32; 2];
        for &(a, b) in ranges.iter().filter(|r| short(r)) {
            for offset in (a..b).step_by(4) {
                // SAFETY: inside the copy's mapping (its CPU side, which
                // the thread that asked, and waits, alone writes in these
                // ranges) and inside the memory, which has room for every
                // pair, a piece of work's behind the last one's.
                unsafe {
                    let word = ((from + offset) as *const u32).read_unaligned();
                    to.write([offset as u32, word]);
                    to = to.add(1);
                }
            }
        }
    };
    STATS[0].fetch_add(total_run_bytes, Ordering::Relaxed);
    STATS[1].fetch_add(moves.len() as u64, Ordering::Relaxed);
    let beside = beside();
    let parallelize_copies = parallel_copy_work(beside, moves.len(), total_run_bytes, !work.is_empty());
    let mut copying = None;
    if parallelize_copies {
        let (copy_pieces, copy_tasks) = pack_copy_tasks(&moves);
        let n_scatter = work.len();
        let total_tasks = n_scatter + copy_tasks.len();
        let one = |i: usize| {
            if i < n_scatter {
                run_scatter(i);
            } else {
                let (lo, hi) = copy_tasks[i - n_scatter];
                for &(from, to, len) in &copy_pieces[lo..hi] {
                    // SAFETY: disjoint non-overlapping destination slices in
                    // `memory.data` and read-only CPU-side source mappings.
                    unsafe { std::ptr::copy_nonoverlapping(from as *const u8, to as *mut u8, len) };
                }
            }
        };
        if total_tasks > 1 {
            crate::land::each_under(total_tasks, &one);
        } else if total_tasks == 1 {
            one(0);
        }
    } else {
        if !work.is_empty() {
            if work.len() > 1 {
                crate::land::each_under(work.len(), &run_scatter);
            } else {
                run_scatter(0);
            }
        }
        if beside {
            copying = Some(crate::shadow::copy_beside(moves));
        } else {
            for &(from, to, len) in &moves {
                // SAFETY: inside the CPU-side mapping and `memory.data`.
                unsafe { std::ptr::copy_nonoverlapping(from as *const u8, to as *mut u8, len) };
            }
        }
    }
    STATS[2].fetch_add(total_pair_words, Ordering::Relaxed);
    STATS[3].fetch_add(began.elapsed().as_micros() as u64, Ordering::Relaxed);
    Some(Own { memory, copies, used: at, copying: std::sync::Mutex::new(copying) })
}

impl Own {
    /// Used extent, including the packed scatter pairs, for the copy queue
    /// (the long runs copied first, [`Own::copied`]).
    pub(super) fn source(&self) -> (&ID3D12Resource, u64) {
        self.copied();
        (&self.memory.buffer, self.used)
    }

    /// Waits for the long runs still being copied into the memory; its time
    /// is counted with taking them.
    pub(super) fn copied(&self) {
        let copying = self.copying.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(copying) = copying {
            let began = std::time::Instant::now();
            copying.join();
            STATS[3].fetch_add(began.elapsed().as_micros() as u64, Ordering::Relaxed);
        }
    }

    /// Records the sends into `list`; the copies that `looked` says are in
    /// `COPY_DEST`, the others in the common state. Those with a "before" are
    /// left readable by compute shaders.
    ///
    /// # Safety
    /// An open list of ours, whose compute state is set anew behind this.
    pub(super) unsafe fn record(
        &self,
        host: &Host,
        list: &ID3D12GraphicsCommandList,
        dirty: &[(std::sync::Arc<Shadow>, crate::shadow::DirtyRanges)],
        looked: impl Fn(&Shadow) -> bool,
        from: Option<&ID3D12Resource>,
    ) {
        let source = from.unwrap_or(&self.memory.buffer);
        let read = D3D12_RESOURCE_STATE_NON_PIXEL_SHADER_RESOURCE;
        let write = D3D12_RESOURCE_STATE_UNORDERED_ACCESS;
        let dest = D3D12_RESOURCE_STATE_COPY_DEST;
        let (mut first, mut last) = (Vec::new(), Vec::new());
        for ((shadow, _), copy) in dirty.iter().zip(&self.copies) {
            for &(a, from, n) in &copy.runs {
                // SAFETY: the caller's; live buffers, ranges inside them.
                unsafe { list.CopyBufferRegion(&shadow.buffer, a as u64, source, from, n as u64) };
            }
            let mut state = (looked(shadow) || !copy.runs.is_empty()).then_some(dest);
            if copy.pairs.1 > 0 {
                if let Some(was) = state {
                    first.push(transition(&shadow.buffer, was, write));
                }
                state = Some(write);
            }
            let hashed = shadow.card_has_before();
            if let Some(was) = state
                && hashed
                && (!copy.runs.is_empty() || copy.pairs.1 > 0)
            {
                last.push(transition(&shadow.buffer, was, read));
            }
        }
        // SAFETY: the caller's; live objects.
        unsafe {
            if !first.is_empty() {
                crate::barstat::rb(list, &first);
            }
            if let Some(pass) = pass(host)
                && self.copies.iter().any(|c| c.pairs.1 > 0)
            {
                list.SetComputeRootSignature(&pass.root);
                list.SetPipelineState(&pass.pso);
                list.SetComputeRootShaderResourceView(1, source.GetGPUVirtualAddress());
                for ((shadow, _), copy) in dirty.iter().zip(&self.copies).filter(|(_, c)| c.pairs.1 > 0) {
                    list.SetComputeRootUnorderedAccessView(2, shadow.buffer_gpu());
                    const MOST: u32 = 64 * D3D12_CS_DISPATCH_MAX_THREAD_GROUPS_PER_DIMENSION;
                    let (at, words) = copy.pairs;
                    let mut done = 0;
                    while done < words {
                        let n = (words - done).min(MOST);
                        let constants = [at as u32 + done * 8, n];
                        list.SetComputeRoot32BitConstants(0, 2, constants.as_ptr().cast(), 0);
                        list.Dispatch(n.div_ceil(64), 1, 1);
                        done += n;
                    }
                }
            }
            if !last.is_empty() {
                crate::barstat::rb(list, &last);
            }
        }
    }

    /// The memory, to be kept until the submission has run.
    pub(super) fn memory(self) -> Memory {
        self.copied();
        self.memory
    }
}

#[cfg(test)]
mod tests {
    use super::{
        COPY_TASK_BYTES, PARALLEL_COPY_MIN_BYTES, PARALLEL_COPY_MIN_RUNS, PARALLEL_COPY_SMALL_BYTES,
        pack_copy_tasks, parallel_copy_work,
    };

    #[test]
    fn parallel_copy_threshold_requires_multiple_tasks() {
        assert!(!parallel_copy_work(
            false,
            PARALLEL_COPY_MIN_RUNS,
            COPY_TASK_BYTES as u64,
            false
        ));
        assert!(parallel_copy_work(
            false,
            PARALLEL_COPY_MIN_RUNS,
            PARALLEL_COPY_SMALL_BYTES,
            false
        ));
        assert!(!parallel_copy_work(
            false,
            PARALLEL_COPY_MIN_RUNS - 1,
            PARALLEL_COPY_SMALL_BYTES,
            false
        ));
        assert!(parallel_copy_work(false, 1, PARALLEL_COPY_MIN_BYTES, false));
        assert!(parallel_copy_work(false, 1, 0, true));
        assert!(!parallel_copy_work(true, PARALLEL_COPY_MIN_RUNS, u64::MAX, true));
    }

    #[test]
    fn pack_copy_tasks_splits_large_and_groups_small() {
        let moves = vec![
            (0x1000, 0x2000, 4096),
            (0x3000, 0x4000, 8192),
            (0x10_0000, 0x20_0000, COPY_TASK_BYTES * 2 + 5000),
            (0x90_0000, 0xa0_0000, 1024),
        ];
        let (pieces, tasks) = pack_copy_tasks(&moves);
        assert!(tasks.len() >= 3);
        let mut covered = 0usize;
        let mut reconstructed = Vec::new();
        for &(lo, hi) in &tasks {
            assert!(lo < hi);
            assert_eq!(lo, covered);
            covered = hi;
            for &p in &pieces[lo..hi] {
                reconstructed.push(p);
            }
        }
        assert_eq!(covered, pieces.len());
        let expected_bytes: usize = moves.iter().map(|m| m.2).sum();
        let actual_bytes: usize = reconstructed.iter().map(|m| m.2).sum();
        assert_eq!(actual_bytes, expected_bytes);
        // Verify contiguous reconstruction of the large split move
        assert_eq!(reconstructed[2], (0x10_0000, 0x20_0000, COPY_TASK_BYTES));
        assert_eq!(reconstructed[3], (0x10_0000 + COPY_TASK_BYTES, 0x20_0000 + COPY_TASK_BYTES, COPY_TASK_BYTES));
        assert_eq!(reconstructed[4], (0x10_0000 + COPY_TASK_BYTES * 2, 0x20_0000 + COPY_TASK_BYTES * 2, 5000));
    }

    #[test]
    fn pack_copy_tasks_handles_empty_exact_and_zero_length() {
        let (pieces, tasks) = pack_copy_tasks(&[]);
        assert!(pieces.is_empty());
        assert!(tasks.is_empty());

        let (pieces, tasks) = pack_copy_tasks(&[(0x1000, 0x2000, 0), (0x3000, 0x4000, 0)]);
        assert!(pieces.is_empty());
        assert!(tasks.is_empty());

        let (pieces, tasks) = pack_copy_tasks(&[
            (0x1000, 0x2000, 0),
            (0x10_0000, 0x20_0000, COPY_TASK_BYTES),
            (0x30_0000, 0x40_0000, 0),
        ]);
        assert_eq!(pieces, vec![(0x10_0000, 0x20_0000, COPY_TASK_BYTES)]);
        assert_eq!(tasks, vec![(0, 1)]);
    }

    use super::*;
    use std::collections::VecDeque;

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    /// What [`kept`] allows on a large host.
    const CAP: u64 = 768 * MIB;

    /// A line for `wanted` within `most` bytes.
    fn line(wanted: [u32; CLASSES], most: u64) -> Line {
        Line { wanted, most, floor: HOT_FLOOR }
    }

    /// The spares' sizes `line` leaves, as [`trim`] decides it.
    fn trimmed(spare: Vec<u64>, line: &Line) -> Vec<u64> {
        let stay = staying(&spare, line);
        spare.into_iter().zip(stay).filter(|&(_, stays)| stays).map(|(size, _)| size).collect()
    }

    /// A sweep that needed `need` bytes at once, and of the classes of `most`
    /// as many.
    fn sweep(need: u64, most: &[(u64, u32)]) -> Sweep {
        let mut sweep = Sweep { need, ..Sweep::default() };
        for &(size, n) in most {
            sweep.most[class(size)] = n;
        }
        sweep
    }

    #[test]
    fn send_memory_classes_are_doubles_from_8_mib() {
        assert_eq!(class(0), 0);
        assert_eq!(class(LEAST), 0);
        assert_eq!(class(16 * MIB - 1), 0);
        assert_eq!(class(16 * MIB), 1);
        assert_eq!(class(64 * MIB), 3);
        // One made in steps is of the double below it.
        assert_eq!(class(320 * MIB), class(256 * MIB));
        assert_eq!(class(2 * GIB), CLASSES - 2);
        assert_eq!(class(4 * GIB), CLASSES - 1);
        assert_eq!(class(u64::MAX), CLASSES - 1);
        // Which spare `memory` takes.
        assert_eq!(fit([64 * MIB, 16 * MIB, 32 * MIB].into_iter(), 12 * MIB), Some(1));
        assert_eq!(fit([8 * MIB].into_iter(), 12 * MIB), None);
    }

    #[test]
    fn send_memory_is_made_by_doubles_to_64_mib_and_in_64_mib_steps_past_it() {
        assert_eq!(made_for(1), LEAST);
        assert_eq!(made_for(30 * MIB), 32 * MIB);
        assert_eq!(made_for(STEP), STEP);
        assert_eq!(made_for(STEP + 1), 2 * STEP);
        // By doubles these were 512 MiB.
        assert_eq!(made_for(257 * MIB), 320 * MIB);
        assert_eq!(made_for(300 * MIB), 320 * MIB);
        assert_eq!(made_for(100 * MIB), 128 * MIB);
        // From the step on, less than a step more than asked for.
        for size in [65 * MIB, 200 * MIB + 1, 513 * MIB, 2 * GIB + 1] {
            assert!(made_for(size) >= size && made_for(size) - size < STEP, "{size}");
        }
        // Past 2 GiB not at 4 GiB, which one upload buffer may not be.
        assert!(made_for(2 * GIB + 1) < 4 * GIB);
    }

    #[test]
    fn in_use_counts_the_most_at_once_between_sweeps() {
        let used = InUse::new();
        used.lend(32 * MIB, 32 * MIB);
        used.lend(32 * MIB, 32 * MIB);
        // A small request in a big spare: of the spare's class, its own need.
        used.lend(128 * MIB, 8 * MIB);
        used.back(32 * MIB, 32 * MIB);
        used.back(32 * MIB, 32 * MIB);
        used.lend(32 * MIB, 32 * MIB);
        let s = used.roll();
        assert_eq!((s.most[class(32 * MIB)], s.most[class(128 * MIB)], s.need), (2, 1, 72 * MIB));
        // Still in use at the sweep: counted in the next one too.
        let s = used.roll();
        assert_eq!((s.most[class(32 * MIB)], s.most[class(128 * MIB)], s.need), (1, 1, 40 * MIB));
        used.back(32 * MIB, 32 * MIB);
        used.back(128 * MIB, 8 * MIB);
        // More given back than lent does not wrap.
        used.back(128 * MIB, 8 * MIB);
        assert_eq!(used.roll(), sweep(40 * MIB, &[(32 * MIB, 1), (128 * MIB, 1)]));
        assert_eq!(used.roll(), Sweep::default());
    }

    #[test]
    fn the_window_wants_the_most_of_each_class_in_its_sweeps() {
        let mut seen = VecDeque::new();
        let a = sweep(0, &[(8 * MIB, 3), (32 * MIB, 1)]);
        let b = sweep(0, &[(8 * MIB, 1), (64 * MIB, 2)]);
        remember(&mut seen, a, 2);
        remember(&mut seen, b, 2);
        let w = wanted(&seen);
        assert_eq!((w[0], w[2], w[3]), (3, 1, 2));
        // The oldest sweep falls out.
        remember(&mut seen, Sweep::default(), 2);
        let w = wanted(&seen);
        assert_eq!((w[0], w[2], w[3]), (1, 0, 2));
        // No window (`VICTORY_SEND_KEEP_SECONDS=0`): nothing is wanted.
        let mut none = VecDeque::new();
        remember(&mut none, a, 0);
        assert_eq!(wanted(&none), [0; CLASSES]);
        assert_eq!(wanted(&VecDeque::new()), [0; CLASSES]);
    }

    #[test]
    fn the_trim_line_keeps_the_last_sweeps_need_and_of_the_windows_what_free_ram_allows() {
        assert_eq!(room(CAP, 8 * GIB), CAP);
        assert_eq!(room(CAP, 32 * GIB), CAP);
        assert_eq!(room(CAP, 2 * GIB), 192 * MIB);
        assert_eq!(room(CAP, 0), 0);
        let steady = sweep(112 * MIB, &[]);
        let burst = sweep(560 * MIB, &[]);
        let seen = |sweeps: &[Sweep]| sweeps.iter().copied().collect::<VecDeque<_>>();
        // Steady: what the last sweep needed stays, whatever RAM is free (it
        // is made again at once if it goes).
        for free in [0, 2 * GIB, 16 * GIB] {
            assert_eq!(trim_line(false, &seen(&[steady, steady]), free, CAP).most, 112 * MIB);
        }
        // A burst in the window: as much of it as the free RAM allows.
        let window = seen(&[steady, burst, steady]);
        assert_eq!(trim_line(false, &window, 16 * GIB, CAP).most, 560 * MIB);
        assert_eq!(trim_line(false, &window, 2 * GIB, CAP).most, 192 * MIB);
        assert_eq!(trim_line(false, &window, 0, CAP).most, 112 * MIB);
        // A small host's cap is scaled the same.
        assert_eq!(trim_line(false, &window, 2 * GIB, 128 * MIB).most, 112 * MIB);
        // The burst was the last sweep: it stays for that one.
        assert_eq!(trim_line(false, &seen(&[steady, burst]), 0, CAP).most, 560 * MIB);
        // Nothing seen: the hot floor.
        assert_eq!(trim_line(false, &VecDeque::new(), 16 * GIB, CAP), line([0; CLASSES], HOT_FLOOR));
        // Critical commit: nothing.
        assert_eq!(trim_line(true, &window, 16 * GIB, CAP), Line { wanted: [0; CLASSES], most: 0, floor: 0 });
    }

    #[test]
    fn a_trim_keeps_what_was_in_use_lately_or_the_hot_floor() {
        let mut wanted = [0; CLASSES];
        wanted[class(64 * MIB)] = 1;
        wanted[class(32 * MIB)] = 1;
        wanted[class(8 * MIB)] = 1;
        // One of each wanted (104 MiB, past the floor), and nothing more.
        let sizes = [32 * MIB, 64 * MIB, 8 * MIB, 32 * MIB, 16 * MIB, 8 * MIB];
        assert_eq!(staying(&sizes, &line(wanted, CAP)), [true, true, true, false, false, false]);
        // What was wanted is under the floor: the smallest others fill it.
        let mut small = [0; CLASSES];
        small[class(8 * MIB)] = 1;
        assert_eq!(staying(&[16 * MIB, 8 * MIB, 8 * MIB], &line(small, CAP)), [false, true, true]);
        // More wanted than there are: all stay.
        let mut many = [0; CLASSES];
        many[class(32 * MIB)] = 5;
        assert_eq!(staying(&[32 * MIB, 32 * MIB], &line(many, CAP)), [true, true]);
        // Of one class the biggest stays first (one made in steps is of the
        // class below it).
        let mut one = [0; CLASSES];
        one[class(256 * MIB)] = 1;
        assert_eq!(staying(&[256 * MIB, 320 * MIB], &line(one, CAP)), [false, true]);
    }

    #[test]
    fn past_its_bytes_a_trim_lets_the_biggest_go_though_they_were_in_use() {
        // A burst's 320 and 128 MiB, in use in the window (as when a small
        // request took one while the smaller spares were out), and a walk's
        // set.
        let sizes = [320 * MIB, 128 * MIB, 32 * MIB, 16 * MIB, 8 * MIB];
        let mut wanted = [0; CLASSES];
        for &size in &sizes {
            wanted[class(size)] = 1;
        }
        assert_eq!(staying(&sizes, &line(wanted, 112 * MIB)), [false, false, true, true, true]);
        assert_eq!(staying(&sizes, &line(wanted, 192 * MIB)), [false, true, true, true, true]);
        assert_eq!(staying(&sizes, &line(wanted, CAP)), [true; 5]);
    }

    #[test]
    fn with_nothing_in_use_lately_a_trim_is_the_hot_floor_of_158d3177() {
        // The rule before: the biggest go while more than the floor is kept.
        fn before(mut spare: Vec<u64>, floor: u64) -> Vec<u64> {
            spare.sort_by_key(|&s| std::cmp::Reverse(s));
            while spare.iter().sum::<u64>() > floor && !spare.is_empty() {
                spare.remove(0);
            }
            spare
        }
        let nothing = trim_line(false, &VecDeque::new(), 16 * GIB, CAP);
        for spare in [vec![64 * MIB, 32 * MIB, 16 * MIB, 8 * MIB], vec![8 * MIB; 5], vec![16 * MIB, 8 * MIB], vec![32 * MIB], vec![]] {
            let mut now = trimmed(spare.clone(), &nothing);
            now.sort_by_key(|&s| std::cmp::Reverse(s));
            assert_eq!(now, before(spare, HOT_FLOOR));
        }
    }

    #[test]
    fn critical_commit_lets_every_spare_go() {
        let seen: VecDeque<_> = [sweep(64 * MIB, &[(32 * MIB, 4)])].into_iter().collect();
        assert!(trimmed(vec![32 * MIB, 8 * MIB], &trim_line(true, &seen, 16 * GIB, CAP)).is_empty());
        // Not critical: the one in use lately stays (the 8 MiB one is past
        // the floor with it).
        assert_eq!(trimmed(vec![32 * MIB, 8 * MIB], &trim_line(false, &seen, 16 * GIB, CAP)), [32 * MIB]);
    }

    /// Seven seconds of a walk under pressure that never clears, as
    /// `memory`, `give_back` and the sweep's `tick` and `trim` do it: 20
    /// frames a second, each sending ~46 MB in three submissions (30, 12 and
    /// 4 MB), its memory given back once `in_air` frames have taken theirs;
    /// the first frame of second 1 also sends `burst`. For each second: the
    /// send memories made, and the MiB of spares after its sweep.
    fn walk(sweeps: usize, in_air: usize, free: u64, burst: &[u64]) -> (Vec<usize>, Vec<u64>) {
        let used = InUse::new();
        let mut seen = VecDeque::new();
        let mut spare: Vec<u64> = Vec::new();
        let mut air: VecDeque<Vec<(u64, u64)>> = VecDeque::new();
        let (mut made, mut kept) = (Vec::new(), Vec::new());
        for second in 0..7 {
            remember(&mut seen, used.roll(), sweeps);
            spare = trimmed(spare, &trim_line(false, &seen, free, CAP));
            kept.push(spare.iter().sum::<u64>() / MIB);
            let mut n = 0;
            for frame in 0..20 {
                let mut sends = vec![30 * MIB, 12 * MIB, 4 * MIB];
                if second == 1 && frame == 0 {
                    sends.extend_from_slice(burst);
                }
                let mut taken = Vec::new();
                for size in sends {
                    let need = made_for(size);
                    let memory = match fit(spare.iter().copied(), size) {
                        Some(i) => spare.swap_remove(i),
                        None => {
                            n += 1;
                            need
                        }
                    };
                    used.lend(memory, need);
                    taken.push((memory, need));
                }
                air.push_back(taken);
                while air.len() >= in_air {
                    for (memory, need) in air.pop_front().unwrap_or_default() {
                        used.back(memory, need);
                        spare.push(memory);
                    }
                }
            }
            made.push(n);
        }
        (made, kept)
    }

    #[test]
    fn under_pressure_that_never_clears_a_steady_frame_makes_nothing_again() {
        assert_eq!(walk(10, 1, 16 * GIB, &[]).0, [3, 0, 0, 0, 0, 0, 0]);
        // Two frames in the air: twice as many, then nothing, with RAM free
        // or none.
        for free in [16 * GIB, 0] {
            assert_eq!(walk(10, 2, free, &[]), (vec![6, 0, 0, 0, 0, 0, 0], vec![0, 56, 56, 56, 56, 56, 56]));
        }
        // `VICTORY_SEND_KEEP_SECONDS=0`, the hot floor alone (158d3177): the
        // 32 and 16 MiB ones are made again every second.
        assert_eq!(walk(0, 1, 16 * GIB, &[]).0, [3, 2, 2, 2, 2, 2, 2]);
        assert_eq!(walk(0, 2, 16 * GIB, &[]).0, [6, 2, 2, 2, 2, 2, 2]);
    }

    #[test]
    fn a_bursts_buffers_stay_only_as_free_ram_allows_and_go_with_the_window() {
        // 300 and 100 MB more in one frame: 320 and 128 MiB made (512 and 128
        // by doubles), kept the sweep after, then within what the free RAM
        // allows, and gone once the window (3 sweeps here) has passed.
        let burst = [300 * MIB, 100 * MIB];
        assert_eq!(walk(3, 2, 16 * GIB, &burst), (vec![6, 2, 0, 0, 0, 0, 0], vec![0, 56, 504, 504, 504, 56, 56]));
        assert_eq!(walk(3, 2, 2 * GIB, &burst), (vec![6, 2, 0, 0, 0, 0, 0], vec![0, 56, 504, 184, 184, 56, 56]));
    }

    #[test]
    fn what_a_scene_left_behind_goes_once_the_window_has_passed() {
        let used = InUse::new();
        let mut seen = VecDeque::new();
        used.lend(64 * MIB, 64 * MIB);
        used.lend(8 * MIB, 8 * MIB);
        used.back(64 * MIB, 64 * MIB);
        used.back(8 * MIB, 8 * MIB);
        let mut spare = vec![64 * MIB, 8 * MIB];
        let mut left = Vec::new();
        for _sweep in 0..4 {
            remember(&mut seen, used.roll(), 2);
            spare = trimmed(spare, &trim_line(false, &seen, 16 * GIB, CAP));
            left.push(spare.len());
            // Only small sends from here.
            used.lend(8 * MIB, 8 * MIB);
            used.back(8 * MIB, 8 * MIB);
        }
        assert_eq!(left, [2, 2, 1, 1]);
    }

    /// A compiler that drops the embedded root signature must not silently
    /// turn submission-owned short uploads into missing writes.
    #[test]
    #[ignore = "requires a D3D12 adapter and a working helper-shader compiler"]
    fn scatter_updates_selected_words_and_keeps_the_rest() {
        let host = host().expect("a real D3D12 host is required");
        let pass = pass(host).expect("the submission-owned scatter shader must be available");
        let initial: [u32; 64] = std::array::from_fn(|i| 0x1234_0000 | i as u32);
        let updates = [(3usize, 0xdead_beefu32), (29, 0x0123_4567), (61, 0x89ab_cdef)];
        let mut expected = initial;
        for &(index, value) in &updates {
            expected[index] = value;
        }
        let (upload, data) = host.upload_buffer(296).expect("upload buffer");
        let output = host.uav_buffer(256).expect("scatter destination");
        let readback = host.read_back_buffer(256).expect("readback buffer");
        let commands = host.new_list().expect("command list");
        // SAFETY: all mappings and copies stay inside their owned buffers.
        // Every resource remains alive until the synchronous submission ends.
        let actual = unsafe {
            data.cast::<u32>().copy_from_nonoverlapping(initial.as_ptr(), initial.len());
            data.add(256).write_bytes(0, 40);
            for (i, &(index, value)) in updates.iter().enumerate() {
                let pair = data.add(272 + i * 8).cast::<u32>();
                pair.write((index * 4) as u32);
                pair.add(1).write(value);
            }
            commands.list.ResourceBarrier(&[transition(
                &output, D3D12_RESOURCE_STATE_COMMON, D3D12_RESOURCE_STATE_COPY_DEST,
            )]);
            commands.list.CopyBufferRegion(&output, 0, &upload, 0, 256);
            commands.list.ResourceBarrier(&[transition(
                &output, D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_UNORDERED_ACCESS,
            )]);
            commands.list.SetComputeRootSignature(&pass.root);
            commands.list.SetPipelineState(&pass.pso);
            let constants = [16u32, updates.len() as u32];
            commands.list.SetComputeRoot32BitConstants(0, 2, constants.as_ptr().cast(), 0);
            commands.list.SetComputeRootShaderResourceView(1, upload.GetGPUVirtualAddress() + 256);
            commands.list.SetComputeRootUnorderedAccessView(2, output.GetGPUVirtualAddress());
            commands.list.Dispatch(1, 1, 1);
            commands.list.ResourceBarrier(&[transition(
                &output, D3D12_RESOURCE_STATE_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_COPY_SOURCE,
            )]);
            commands.list.CopyBufferRegion(&readback, 0, &output, 0, 256);
            commands.list.Close().expect("close scatter list");
            host.execute_sync_internal(&commands);
            let mut mapped = std::ptr::null_mut();
            readback.Map(0, Some(&D3D12_RANGE { Begin: 0, End: 256 }), Some(&mut mapped))
                .expect("map completed readback");
            let words = *mapped.cast::<[u32; 64]>();
            readback.Unmap(0, Some(&D3D12_RANGE { Begin: 0, End: 0 }));
            host.device.GetDeviceRemovedReason().expect("device remains healthy");
            words
        };
        assert_eq!(actual, expected, "changed words and untouched neighbors");
    }
}
