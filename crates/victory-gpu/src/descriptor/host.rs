//! Host descriptor heaps behind the title's shader-visible heaps (decision
//! 0007, step 3). Translated shaders index the heaps directly at the
//! title's descriptor positions, so each host heap keeps the title heap's
//! order: slot `i` is made from what the title wrote at slot `i`, when it
//! writes it (view creation and descriptor copies) and again when a draw
//! reads it through a table and finds the slot changed.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use windows::Win32::Graphics::Direct3D12::*;
use windows::Win32::Graphics::Dxgi::Common::*;

use super::slots::DynamicSlots;
use super::{VIEW_TAG, View, view_at};
use crate::host::host;

/// The stride words occupy the start of the upload buffer. The aligned tail
/// is bound as its own root SRV when a shader reads guest view addresses.
pub(crate) const VIEW_ADDRESSES_OFFSET: u64 = victory_shader::emit::SLOT_STRIDES_COUNT as u64 * 4;

/// Bound dynamic raw views to their host buffer. Set VICTORY_RAW_VIEW_CLAMP=0
/// to use the requested range without querying the host width. From
/// fxceless/victory-fork pull request 1266 by lichenlang89 (dd5e8c9e), as
/// carried in CuteBooty/victory-8gb.
fn raw_view_clamp() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_RAW_VIEW_CLAMP").is_none_or(|v| v != "0"))
}

/// A set of a heap's slots, a bit for each: no lock (a pass that went through
/// a set of 70,000 under its lock kept everyone who writes slots waiting for
/// 5 ms of a frame, timeline thin-6).
struct Slots(Vec<std::sync::atomic::AtomicU64>);

impl Slots {
    fn new(count: usize) -> Self {
        let mut bits = Vec::new();
        bits.resize_with(count.div_ceil(64), Default::default);
        Slots(bits)
    }

    fn put(&self, slot: u32) {
        if let Some(bits) = self.0.get(slot as usize / 64) {
            let bit = 1u64 << (slot % 64);
            if bits.load(std::sync::atomic::Ordering::Acquire) & bit == 0 {
                bits.fetch_or(bit, std::sync::atomic::Ordering::AcqRel);
            }
        }
    }

    fn contains(&self, slot: u32) -> bool {
        self.0.get(slot as usize / 64).is_some_and(|bits| {
            bits.load(Ordering::Acquire) & (1 << (slot % 64)) != 0
        })
    }

    /// Whether it was there.
    fn remove(&self, slot: u32) -> bool {
        use std::sync::atomic::Ordering::{AcqRel, Acquire};
        let bit = 1 << (slot % 64);
        self.0.get(slot as usize / 64).is_some_and(|bits| {
            bits.load(Acquire) & bit != 0 && bits.fetch_and(!bit, AcqRel) & bit != 0
        })
    }

    fn of(n: usize, mut bits: u64, out: &mut Vec<u32>, which: &impl Fn(u32) -> bool) {
        while bits != 0 {
            let slot = n as u32 * 64 + bits.trailing_zeros();
            bits &= bits - 1;
            if which(slot) {
                out.push(slot);
            }
        }
    }

    /// Those selected by the word mask and predicate, in slot order.
    fn selected(&self, mask: u64, which: impl Fn(u32) -> bool) -> Vec<u32> {
        let mut out = Vec::new();
        for (n, bits) in self.0.iter().enumerate() {
            Self::of(n, bits.load(std::sync::atomic::Ordering::Acquire) & mask, &mut out, &which);
        }
        out
    }

    fn partition(&self, part: u32, parts: u32) -> Vec<u32> {
        if parts.is_power_of_two() && parts <= 64 && part < parts {
            // The same positions belong to this partition in every 64-slot word.
            let mask = (part..64).step_by(parts as usize).fold(0, |bits, i| bits | (1u64 << i));
            return self.selected(mask, |_| true);
        }
        self.selected(u64::MAX, |slot| slot % parts == part)
    }

    fn all(&self, which: impl Fn(u32) -> bool) -> Vec<u32> {
        self.selected(u64::MAX, which)
    }

    /// All of them, and none is left.
    fn take(&self) -> Vec<u32> {
        use std::sync::atomic::Ordering::{AcqRel, Acquire};
        let mut out = Vec::new();
        for (n, bits) in self.0.iter().enumerate() {
            if bits.load(Acquire) != 0 {
                Self::of(n, bits.swap(0, AcqRel), &mut out, &|_| true);
            }
        }
        out
    }
}

/// The record each slot of a heap was last made from, and a lock for every
/// few hundredth of the slots: whoever makes a slot holds its lock, and no
/// other.
///
/// One lock for the heap was what everything of a frame waited for once the
/// lists were translated by threads of ours: half of what those did, two
/// thirds of the heaps' records and half of the pass over the buffer views
/// (profile thin-2).
struct Made {
    keys: Vec<std::sync::atomic::AtomicU64>,
    locks: [Mutex<()>; Self::LOCKS],
}

impl Made {
    const LOCKS: usize = 512;

    fn new(count: usize) -> Self {
        let mut keys = Vec::new();
        keys.resize_with(count, Default::default);
        Made { keys, locks: [const { Mutex::new(()) }; Self::LOCKS] }
    }

    /// The lock slot `index` is made under. Neighbours have different ones.
    fn lock(&self, index: u32) -> std::sync::MutexGuard<'_, ()> {
        self.locks[index as usize % Self::LOCKS].lock().unwrap_or_else(|e| e.into_inner())
    }

    /// [`Made::lock`] if no other thread holds it now; `None` if one does.
    fn try_lock(&self, index: u32) -> Option<std::sync::MutexGuard<'_, ()>> {
        match self.locks[index as usize % Self::LOCKS].try_lock() {
            Ok(guard) => Some(guard),
            Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    fn get(&self, index: u32) -> Option<u64> {
        Some(self.keys.get(index as usize)?.load(std::sync::atomic::Ordering::Acquire))
    }

    /// Under the slot's lock.
    fn set(&self, index: u32, key: u64) {
        if let Some(k) = self.keys.get(index as usize) {
            k.store(key, std::sync::atomic::Ordering::Release);
        }
    }
}

static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub(crate) struct HostHeap {
    /// Identity of this host heap instance, checked by [`release`] so a stale
    /// list resetting after a title heap was replaced at the same address does
    /// not free slots belonging to the new heap.
    id: u64,
    pub(crate) buffer_sweep: Mutex<crate::draw::BufferSweep>,
    pub(crate) buffer_frame: std::sync::atomic::AtomicU64,
    pub(crate) heap: ID3D12DescriptorHeap,
    cpu: usize,
    gpu: u64,
    step: u32,
    /// Slots mirroring the title's; view heaps have `dynamic` more.
    count: u32,
    /// Dynamic slots past `count`: [`DYNAMIC`] in view heaps, none in
    /// sampler heaps. (Upstream falls back to 2^16 on a capped host heap;
    /// ours keeps 2^18 there: 2^16 and 2^17 both ran out in this title.)
    dynamic: u32,
    sampler: bool,
    /// Where the raw twins of the title's slots start
    /// (`victory_shader::emit::raw_views`; 0: there are none), and which of
    /// them are not null.
    raw: u32,
    twins: Vec<std::sync::atomic::AtomicBool>,
    /// When each slot was written last (with `crate::book`; else empty).
    #[cfg(feature = "diagnostics")]
    written: Vec<std::sync::atomic::AtomicU32>,
    /// The record (view index and generation) each slot was last made from.
    made: Made,
    /// The same for a slot whose descriptor is made and stays (else 0): what
    /// [`HostHeap::mirror`] asks first, without the lock. Changed under it.
    quick: Vec<std::sync::atomic::AtomicU64>,
    /// The records of the title's heap as the pass over records copied in
    /// as bytes last saw them ([`Copied::changes`]). Made on first
    /// use.
    copied: Mutex<Vec<u8>>,
    /// New ones of them that wait for a draw ([`HostHeap::copied_wait`]),
    /// by the frame they were found in.
    waiting: Mutex<std::collections::VecDeque<(u64, Vec<u32>)>>,
    /// The slots made from a texture whose memory was found away, with what
    /// they were made from and when that was
    /// ([`HostHeap::texture_slot_gone`]).
    away: Mutex<std::collections::HashMap<u32, (u64, u64)>>,
    /// The slots [`HostHeap::texture_slot_gone`] gave up as streamed out
    /// (shown the neutral texture), until their memory is noted as mapped
    /// again: then they go first in the queue ([`HostHeap::texture_slots_remapped`]).
    gone_slots: Mutex<std::collections::HashSet<u32>>,
    /// The host resource each slot views, held while the slot does: shaders
    /// index heaps directly, so a slot the title has not rewritten since it
    /// released the resource may still be read, and a freed host resource
    /// read there is a GPU page fault (the console reads stale memory).
    ///
    /// A lock for each slot: one for the heap was what the recording threads
    /// waited for most (5.6 % of their time, profile waits-1: each descriptor
    /// made for a draw takes it, and lets go of what the slot held under it).
    kept: Box<[Mutex<Option<ID3D12Resource>>]>,
    /// Lock-free mirror of the raw COM pointer currently stored in each
    /// `kept[i]` slot (`0` when `None`), updated under `kept[i]`'s mutex with
    /// `Release` ordering so identity checks in `keep`/`keep_ref` and scans in
    /// `take_kept`/`slots_showing`/`raw_in` avoid locking when unchanged/empty.
    kept_raw: Box<[std::sync::atomic::AtomicUsize]>,
    /// Two-level 64-bit bitmap allocator for dynamic slots (taken by lists
    /// not yet reset), with its next-fit cursor and `too_long` watermark.
    next: Mutex<DynamicSlots>,
    /// How many dynamic slots are free (mirrored from `next` under its lock
    /// so lock-free readers and tests can observe it without locking).
    free: std::sync::atomic::AtomicU32,
    /// View heaps: the bytes per element of the buffer view at each title
    /// slot, for shaders that pick a buffer by an index they compute
    /// (`victory_shader::emit::SLOT_STRIDES`): an upload buffer of
    /// `SLOT_STRIDES_COUNT` dwords followed by the guest view addresses,
    /// its GPU address and its mapping.
    strides: Option<(ID3D12Resource, u64, usize)>,
    strides_wb: bool,
    /// Title slots with a nonzero guest address, including views whose
    /// physical host descriptor is deferred. Used to clear overwritten slots.
    addressed: Slots,
    /// Title slots holding buffer views. Such a view gets its host slot
    /// (and its memory a host copy) only when something reads it: a draw
    /// through a table, or [`HostHeap::buffer_slots`] for shaders that pick
    /// buffers from the whole heap.
    buffers: Slots,
    /// Of those and of the slots that left the set: the ones written since
    /// [`HostHeap::buffer_changes`] last took them.
    changed: Slots,
    /// Title slots holding a view of a texture the title may fill itself (a
    /// placed texture, a texture object), with the frame from which they
    /// are due: such a texture is uploaded when a draw reads it through a
    /// table; one a shader picks by a computed index is brought up to date
    /// from here ([`HostHeap::texture_slots_due`]).
    textures: Mutex<TextureQueue>,
    /// Slots whose speculative texture recheck another pass is recording.
    checking: Mutex<std::collections::HashSet<u32>>,
    /// What `textures` holds, read without its lock ([`QueueMarks`]).
    marks: std::sync::Arc<QueueMarks>,
    /// Per-slot `(seq << 1) | keeps` generation bumped under `made.lock(index)`
    /// on every `TextureQueue` state change so published [`QueueBatch`] flushes
    /// drop superseded ops and stay linearizable with lock-free `marks` skips.
    slot_state: Box<[std::sync::atomic::AtomicU32]>,
    /// Capacity hints for [`Due`] (`again`, `fresh`, `checked`), pre-allocated
    /// before taking `textures`'s lock so steady-state passes avoid reallocs
    /// inside the critical section.
    due_hints: [std::sync::atomic::AtomicUsize; 3],
    /// Per title slot, the frame (plus one; 0: never) in which a draw last
    /// read it through a table, or made a table it lies in (with
    /// [`TABLED_READ`] set if the draw read it). The draw that
    /// reads such a slot brings its texture up to date itself and the slot
    /// then leaves `textures`; a write of a slot that was a table's within
    /// the last [`TABLED_FRAMES`] frames is due only [`TABLED_GRACE`]
    /// frames later, by when its draw has read it. A title that builds a
    /// table per draw writes thousands of texture views a frame into slots
    /// only tables read (the title: some 2,500 a frame in its
    /// opening cutscene, a few hundred textures over and over), and every
    /// one of them stood in the queue of textures picked by index, ahead
    /// of or behind the ones shaders do pick by index.
    tabled: Vec<std::sync::atomic::AtomicU32>,
    /// The title memory each placed texture view of this heap describes,
    /// by slot and by address ([`Spans`]): which slots a newer view of
    /// other memory there makes stale, and which to look at again when the
    /// runtime maps, unmaps or writes memory ([`remapped`]).
    placed: std::sync::Arc<Mutex<Spans>>,
    /// The slots that may be in `placed` (a slot noted there is put here
    /// under its lock, and taken out when it is forgotten there; a slot
    /// another's view made stale stays, which says only "may"): a write of
    /// any other view needs nothing of `placed` ([`spans_quick`]).
    spanned: Slots,
    /// Last remap processed by this heap. The lock also serializes its passes.
    remap_cursor: Mutex<u64>,
    /// Hardware ray tracing (`VICTORY_HW_RT=1`): the title's slots holding a
    /// ray-tracing structure's view, by the console structure's address, so
    /// [`HostHeap::refresh_tlas`] points them at the host structure when it
    /// is built or made again elsewhere. (Ported from
    /// Leslie-d-a/VIctory-NVIDIA-HWRT 61e389e0; original by dakisback2 ecc49d5b.)
    has_tlas_slots: std::sync::atomic::AtomicBool,
    tlas_slots: Mutex<std::collections::HashMap<u32, u64>>,
}

/// Since the last frame line: writes that left `placed` alone
/// ([`spans_quick`]), writes that took its lock.
pub(crate) static SPANS_QUICK: [std::sync::atomic::AtomicU64; 2] = [const { std::sync::atomic::AtomicU64::new(0) }; 2];

/// Whether a slot's write of no placed texture view leaves `placed` alone
/// when the slot is not in it ([`HostHeap::spanned`]; `VICTORY_SPANS_QUICK=0`:
/// off; on by default). Ported from Belobug/VIctory-Belobug-AMD a284ca7
/// (on by default there). Saved 4 of the 16 ms the submitting thread waited
/// for the records pass with six recording threads (run city4, timeline 113).
fn spans_quick() -> bool {
    #[cfg(any(feature = "diagnostics", feature = "ab"))]
    if let Some(on) = crate::ab::pick("VICTORY_SPANS_QUICK") {
        return on;
    }
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_SPANS_QUICK").is_none_or(|v| v != "0"))
}

/// The spans of every view heap made ([`HostHeap::placed`]), for the
/// texture code, which has no heap at hand ([`next_start`],
/// [`first_viewed`]).
static PLACED_SPANS: Mutex<Vec<std::sync::Weak<Mutex<Spans>>>> = Mutex::new(Vec::new());

/// Where the next texture placed inside `[start, end)` starts, past the
/// first bytes of the one at `start` ([`HEAD`]): what is there of the
/// texture at `start` ends there, whatever its full size. `None`: no view
/// in a slot shaders pick by index describes memory in that range.
pub(crate) fn next_start(start: u64, end: u64) -> Option<u64> {
    let heaps = PLACED_SPANS.lock().unwrap_or_else(|e| e.into_inner());
    heaps
        .iter()
        .filter_map(std::sync::Weak::upgrade)
        .filter_map(|spans| spans.lock().unwrap_or_else(|e| e.into_inner()).next_start(start, end))
        .min()
}

/// The lowest level that a view of the placed texture at `start` shows,
/// over the slots shaders pick by index that hold one now. The title
/// views a texture from the first level it holds. `None`: no such slot.
pub(crate) fn first_viewed(start: u64) -> Option<u32> {
    let heaps = PLACED_SPANS.lock().unwrap_or_else(|e| e.into_inner());
    heaps
        .iter()
        .filter_map(std::sync::Weak::upgrade)
        .filter_map(|spans| spans.lock().unwrap_or_else(|e| e.into_inner()).first_viewed(start))
        .min()
}

/// Levels on demand (`crate::tiles`): where the placed textures start
/// whose first level with memory changed since a texture pass last took
/// them ([`HostHeap::texture_views_remade`]).
static RESHOWN: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// The first level with memory of the placed texture at `start` changed:
/// its slots are made again at the next texture pass.
pub(crate) fn levels_changed(start: u64) {
    RESHOWN.lock().unwrap_or_else(|e| e.into_inner()).push(start);
}

/// [`levels_changed`] once the submissions begun so far (that of the list
/// whose step calls this among them) have run.
pub(crate) fn levels_changed_after(start: u64) {
    let after = crate::host::submissions().0;
    RESHOWN_AFTER.lock().unwrap_or_else(|e| e.into_inner()).push((after, start));
}

static RESHOWN_AFTER: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// Slots that show a placed texture from another level than the title's view
/// in them says now, and are made from that view when the upload it needs
/// has run ([`HostHeap::texture_slot_flip`]).
struct Flip {
    /// The submission to wait for.
    after: u64,
    /// The heap (its address), the slot, where its record is and which
    /// record it was.
    heap: usize,
    index: u32,
    handle: u64,
    key: u64,
    /// The frame it was asked in, of a slot that shows nothing of the
    /// texture until then ([`HostHeap::texture_slot_show_after`]).
    late: Option<u64>,
}

/// Whether a title slot shows a texture that is new to it only once the
/// submission with its upload has finished (`VICTORY_SHOW_AFTER=1`; off).
/// Shown at once, the lists already on the card read it by index while it is
/// made: all three losses whose report had the address book (n08, n11, n15)
/// were page faults in a texture made and shown in the last tenth of a
/// second.
pub(crate) fn show_after() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_SHOW_AFTER").is_some_and(|v| v != "0"))
}

/// Whether a title slot that would show a texture made while submissions
/// begun before it may still run shows it only once those have finished
/// (`VICTORY_SHOW_NEW_LATER=1`; off: at once, as before). Also an A/B switch
/// in diag builds (`VICTORY_AB`).
///
/// Ported from Belobug/VIctory-Belobug-AMD 4cd2d13 and 91018a5, where it is
/// on by default: [`show_after`] leaves out slots made "at once" from a
/// draw's table, the texture pass's paths that are no upload of theirs, and
/// the heap's own look at buffer views; that fork's device losses with the
/// texture pool (steps-ab2, start-3, a user's play-1125-2107 without ray
/// tracing) were all page faults at the first byte of a texture in a block
/// made that millisecond, its slot changed "at once" while lists sent before
/// read that slot by index. `HostHeap::mirror` then holds such a slot on what
/// it showed (or the neutral texture) and flips it when every submission
/// begun before the texture was made has finished.
pub(crate) fn show_new_later() -> bool {
    #[cfg(any(feature = "diagnostics", feature = "ab"))]
    if let Some(on) = crate::ab::pick("VICTORY_SHOW_NEW_LATER") {
        return on;
    }
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_SHOW_NEW_LATER").is_some_and(|v| v == "1"))
}

/// Slots [`show_new_later`] holds back now: heap, slot, record. (A slot
/// held back is held once, not again at each draw that reads it.)
static NEW_PENDING: std::sync::LazyLock<Mutex<std::collections::HashSet<(usize, u32, u64)>>> =
    std::sync::LazyLock::new(Default::default);

/// Slots held back by [`show_new_later`] since the start.
pub(crate) static NEW_LATER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The submissions begun when the host texture `view` shows was made, if
/// one begun before that may still run (`crate::pool::begun_before`). The
/// host texture is made here if it is not yet, as [`make`] would.
fn begun_before(view: &View) -> Option<u64> {
    // (Resolved first: the texture made here, a moment ago, is the case.)
    let shader = match view {
        View::Placed(false, resource, _) if resource[0] != 1 => placed_texture(view)?,
        View::Shader(..) => view.clone(),
        _ => return None,
    };
    let View::Shader(resource, _) = shader else {
        return None;
    };
    let texture = crate::resource::host_resource(resource as crate::object::This)?;
    crate::pool::begun_before(texture)
}

/// Slots shown late ([`show_after`]), the frames they waited, the longest;
/// those that were given the neutral texture meanwhile; those not shown any
/// more when their time came.
static LATE: [std::sync::atomic::AtomicU64; 5] = [const { std::sync::atomic::AtomicU64::new(0) }; 5];

/// What a texture slot showed before its last write: its record (0: null or
/// the neutral texture), when (ms), and the submissions begun and finished.
#[cfg(feature = "diagnostics")]
static BEFORE: Mutex<std::collections::BTreeMap<u32, (u64, u64, (u64, u64), &'static str)>> =
    Mutex::new(std::collections::BTreeMap::new());

#[cfg(feature = "diagnostics")]
fn note_before(index: u32, was: u64, by: &'static str) {
    if crate::book::on() {
        let entry = (was, crate::host::now_ms(), crate::host::submissions(), by);
        BEFORE.lock().unwrap_or_else(|e| e.into_inner()).insert(index, entry);
    }
}

/// The kinds of texture a gray stand-in is made for, in the place of one
/// that is not there yet ([`neutral_of`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Neutral {
    /// 1x1, for 2D views and arrays.
    Flat,
    /// 1 texel wide, for 1D views and arrays.
    Line,
    /// 1x1x1, for 3D views.
    Volume,
    /// 1x1 with six faces, for cube views and cube arrays.
    Cube,
}

/// Whether 1D, 3D and cube views get a neutral stand-in of their kind
/// too, not a null view (`VICTORY_NEUTRAL_ALL_KINDS`, on unless `=0`: as
/// before, only 2D views and arrays). A null view reads as zeros, so a
/// cube or volume a material samples while its texture is not there yet
/// (waiting, unmade, let go) reads black where a 2D one already reads
/// gray. Defensive: which in-game black blotches (if any) this accounts
/// for is not yet attributed; [`NEUTRAL_KINDS`] counts the slots it covers.
pub(crate) fn neutral_all_kinds() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_NEUTRAL_ALL_KINDS").is_none_or(|v| v != "0"))
}

/// The gray (0x80 in every channel) stand-in texture of `kind`, made once.
fn neutral_of(kind: Neutral) -> Option<&'static ID3D12Resource> {
    static TEXTURES: [std::sync::OnceLock<Option<ID3D12Resource>>; 4] = [const { std::sync::OnceLock::new() }; 4];
    TEXTURES[kind as usize].get_or_init(|| make_neutral(kind)).as_ref()
}

/// Makes the gray stand-in of `kind` ([`neutral_of`]): one level of
/// R8G8B8A8 0x80, every face of a cube filled.
fn make_neutral(kind: Neutral) -> Option<ID3D12Resource> {
    let (dimension, depth_or_array) = match kind {
        Neutral::Flat => (D3D12_RESOURCE_DIMENSION_TEXTURE2D, 1u16),
        Neutral::Line => (D3D12_RESOURCE_DIMENSION_TEXTURE1D, 1),
        Neutral::Volume => (D3D12_RESOURCE_DIMENSION_TEXTURE3D, 1),
        Neutral::Cube => (D3D12_RESOURCE_DIMENSION_TEXTURE2D, 6),
    };
    let host = host()?;
    let device = &host.device;
    let (from, data) = host.upload_buffer(256)?;
    // SAFETY: the buffer's mapping; plain creation and recording,
    // waited for before what it names goes.
    unsafe {
        std::ptr::write_bytes(data, 0x80, 256);
        let mut made: Option<ID3D12Resource> = None;
        device
            .CreateCommittedResource(
                &D3D12_HEAP_PROPERTIES { Type: D3D12_HEAP_TYPE_DEFAULT, ..Default::default() },
                D3D12_HEAP_FLAG_NONE,
                &D3D12_RESOURCE_DESC {
                    Dimension: dimension,
                    Width: 1,
                    Height: 1,
                    DepthOrArraySize: depth_or_array,
                    MipLevels: 1,
                    Format: DXGI_FORMAT_R8G8B8A8_UNORM,
                    SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                    ..Default::default()
                },
                D3D12_RESOURCE_STATE_COMMON,
                None,
                &mut made,
            )
            .ok()?;
        let made = made?;
        let queue: ID3D12CommandQueue = device
            .CreateCommandQueue(&D3D12_COMMAND_QUEUE_DESC { Type: D3D12_COMMAND_LIST_TYPE_COPY, ..Default::default() })
            .ok()?;
        let allocator: ID3D12CommandAllocator = device.CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_COPY).ok()?;
        let list: ID3D12GraphicsCommandList =
            device.CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_COPY, &allocator, None).ok()?;
        let footprint = D3D12_PLACED_SUBRESOURCE_FOOTPRINT {
            Offset: 0,
            Footprint: D3D12_SUBRESOURCE_FOOTPRINT {
                Format: DXGI_FORMAT_R8G8B8A8_UNORM,
                Width: 1,
                Height: 1,
                Depth: 1,
                RowPitch: 256,
            },
        };
        let source = D3D12_TEXTURE_COPY_LOCATION {
            pResource: std::mem::transmute_copy(&from),
            Type: D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT,
            Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 { PlacedFootprint: footprint },
        };
        // Every face of a cube from the same gray texel (3D: one slice).
        let subresources = if dimension == D3D12_RESOURCE_DIMENSION_TEXTURE3D { 1 } else { u32::from(depth_or_array) };
        for sub in 0..subresources {
            let to = D3D12_TEXTURE_COPY_LOCATION {
                pResource: std::mem::transmute_copy(&made),
                Type: D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX,
                Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 { SubresourceIndex: sub },
            };
            list.CopyTextureRegion(&to, 0, 0, 0, &source, None);
        }
        list.Close().ok()?;
        let fence: ID3D12Fence = device.CreateFence(0, D3D12_FENCE_FLAG_NONE).ok()?;
        crate::host::before_send(&queue);
        queue.ExecuteCommandLists(&[Some(windows::core::Interface::cast(&list).ok()?)]);
        queue.Signal(&fence, 1).ok()?;
        // (Without an event: this waits.)
        fence.SetEventOnCompletion(1, windows::Win32::Foundation::HANDLE::default()).ok()?;
        if kind != Neutral::Flat {
            tracing::info!("textures: gray stand-in made for {kind:?} views (VICTORY_NEUTRAL_ALL_KINDS=0: a null view)");
        }
        Some(made)
    }
}

/// Makes the descriptor of a neutral stand-in ([`neutral_of`]) for a slot
/// of `view` at `at`, if the view is a 2D texture's or an array's (with
/// [`neutral_all_kinds`] also a 1D, 3D or cube texture's, of a stand-in of
/// that kind); else a null one of its kind.
fn neutral_for(view: &View, at: D3D12_CPU_DESCRIPTOR_HANDLE) -> Option<ID3D12Resource> {
    const TEXTURE1D: u32 = 2;
    const TEXTURE1D_ARRAY: u32 = 3;
    const TEXTURE2D: u32 = 4;
    const TEXTURE2D_ARRAY: u32 = 5;
    const TEXTURE3D: u32 = 8;
    const TEXTURECUBE: u32 = 9;
    const TEXTURECUBE_ARRAY: u32 = 10;
    let dimension = match view {
        View::Shader(_, Some(desc)) => desc[1],
        View::Placed(false, resource, desc) if resource[0] != 1 => desc[1],
        _ => 0,
    };
    let all = neutral_all_kinds();
    let srv = |dimension, anonymous| D3D12_SHADER_RESOURCE_VIEW_DESC {
        Format: DXGI_FORMAT_R8G8B8A8_UNORM,
        ViewDimension: dimension,
        Shader4ComponentMapping: D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING,
        Anonymous: anonymous,
    };
    let (kind, desc) = match dimension {
        TEXTURE2D => (
            Neutral::Flat,
            srv(
                D3D12_SRV_DIMENSION_TEXTURE2D,
                D3D12_SHADER_RESOURCE_VIEW_DESC_0 { Texture2D: D3D12_TEX2D_SRV { MipLevels: 1, ..Default::default() } },
            ),
        ),
        TEXTURE2D_ARRAY => (
            Neutral::Flat,
            srv(
                D3D12_SRV_DIMENSION_TEXTURE2DARRAY,
                D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
                    Texture2DArray: D3D12_TEX2D_ARRAY_SRV { MipLevels: 1, ArraySize: 1, ..Default::default() },
                },
            ),
        ),
        TEXTURE1D if all => (
            Neutral::Line,
            srv(
                D3D12_SRV_DIMENSION_TEXTURE1D,
                D3D12_SHADER_RESOURCE_VIEW_DESC_0 { Texture1D: D3D12_TEX1D_SRV { MipLevels: 1, ..Default::default() } },
            ),
        ),
        TEXTURE1D_ARRAY if all => (
            Neutral::Line,
            srv(
                D3D12_SRV_DIMENSION_TEXTURE1DARRAY,
                D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
                    Texture1DArray: D3D12_TEX1D_ARRAY_SRV { MipLevels: 1, ArraySize: 1, ..Default::default() },
                },
            ),
        ),
        TEXTURE3D if all => (
            Neutral::Volume,
            srv(
                D3D12_SRV_DIMENSION_TEXTURE3D,
                D3D12_SHADER_RESOURCE_VIEW_DESC_0 { Texture3D: D3D12_TEX3D_SRV { MipLevels: 1, ..Default::default() } },
            ),
        ),
        TEXTURECUBE if all => (
            Neutral::Cube,
            srv(
                D3D12_SRV_DIMENSION_TEXTURECUBE,
                D3D12_SHADER_RESOURCE_VIEW_DESC_0 { TextureCube: D3D12_TEXCUBE_SRV { MipLevels: 1, ..Default::default() } },
            ),
        ),
        TEXTURECUBE_ARRAY if all => (
            Neutral::Cube,
            srv(
                D3D12_SRV_DIMENSION_TEXTURECUBEARRAY,
                D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
                    TextureCubeArray: D3D12_TEXCUBE_ARRAY_SRV { MipLevels: 1, NumCubes: 1, ..Default::default() },
                },
            ),
        ),
        _ => {
            null_for(view, at);
            return None;
        }
    };
    let (Some(texture), Some(host)) = (neutral_of(kind), host()) else {
        null_for(view, at);
        return None;
    };
    // SAFETY: a slot of our heap, a live texture of the view's kind.
    unsafe { host.device.CreateShaderResourceView(texture, Some(&desc), at) };
    NEUTRAL_KINDS[kind as usize].fetch_add(1, Ordering::Relaxed);
    Some(texture.clone())
}

/// Since the start: slots shown a gray stand-in by [`neutral_for`], by
/// kind ([`Neutral`]: 2D, 1D, 3D, cube). With `VICTORY_NEUTRAL_ALL_KINDS=0`
/// the last three stay 0 (those slots get a null view, as before).
pub(crate) static NEUTRAL_KINDS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

static FLIPS: Mutex<Vec<Flip>> = Mutex::new(Vec::new());

/// Deferred slot flips recorded into an open or not-yet-submitted command
/// list (`HostHeap::flip`), tracked so a one-shot decoration bake draw can
/// promote them out of the `neutral()` gray stand-in before sampling them.
pub(crate) struct PendingListFlip {
    id: u64,
    pub(crate) origin: (usize, u64),
    flip: Flip,
}

impl PendingListFlip {
    pub(crate) fn index(&self) -> u32 {
        self.flip.index
    }

    pub(crate) fn handle(&self) -> u64 {
        self.flip.handle
    }

    pub(crate) fn key(&self) -> u64 {
        self.flip.key
    }
}

static NEXT_PENDING_FLIP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static PENDING_LIST_FLIPS: Mutex<Vec<PendingListFlip>> = Mutex::new(Vec::new());
static PENDING_LIST_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn take_pending_list_flip(id: u64) -> Option<Flip> {
    if PENDING_LIST_COUNT.load(std::sync::atomic::Ordering::Acquire) == 0 {
        return None;
    }
    let mut pending = PENDING_LIST_FLIPS.lock().unwrap_or_else(|e| e.into_inner());
    let pos = pending.iter().position(|p| p.id == id)?;
    let entry = pending.swap_remove(pos);
    PENDING_LIST_COUNT.store(pending.len(), std::sync::atomic::Ordering::Release);
    Some(entry.flip)
}

fn remove_pending_list_flip(id: u64) {
    let _ = take_pending_list_flip(id);
}

/// Makes the slots whose new texture's upload has run
/// ([`HostHeap::texture_slots_flip`]); on any thread. Not if the heap is at
/// something else: the next texture pass does.
pub(crate) fn flip_now() {
    let _ = super::with_view_heap(HostHeap::texture_slots_flip);
}

/// Since the start: slots made from their new view after its upload had run,
/// and those the title had written again by then.
pub(crate) static FLIPPED: [std::sync::atomic::AtomicU64; 2] = [const { std::sync::atomic::AtomicU64::new(0) }; 2];

/// The key of the record at `handle`, a view's descriptor slot; 0: none.
fn record_key(handle: u64) -> u64 {
    // SAFETY: the handle is a descriptor slot in title memory.
    let [tag, i, generation] = unsafe { (handle as *const [u32; 3]).read_unaligned() };
    if tag == VIEW_TAG { u64::from(generation) << 32 | u64::from(i) } else { 0 }
}

/// Levels on demand (`crate::tiles`): where the placed textures start
/// whose last upload left a held level without tiles (the card had no
/// room, or no heap could be had), and when (`crate::host::moment`). A
/// texture pass makes their slots due again once the card has room
/// ([`HostHeap::texture_slots_waiting`]).
static WAITING: Mutex<std::collections::BTreeMap<u64, u64>> = Mutex::new(std::collections::BTreeMap::new());

/// The last upload of the placed texture at `start` left a held level
/// without tiles. A texture picked by index is uploaded once and then
/// only when its memory is found changed, and its staging buffer goes
/// with the upload: without this the level stayed empty (the texture
/// blurred, or black if no level had tiles) for as long as the title left
/// its memory alone, where a texture refused for want of room is tried
/// again.
pub(crate) fn levels_waiting(start: u64) {
    WAITING.lock().unwrap_or_else(|e| e.into_inner()).insert(start, crate::host::moment());
}

/// Placed textures (by the start of their memory) filled while the runtime
/// was remapping with less than was mapped of them
/// (`crate::texture::fill_unlocked`), whose slots the next texture pass
/// makes due again; and how often in a row that was, which ends it: memory
/// that is shown and cannot be read would be uploaded again every frame.
static SHORT: Mutex<(std::collections::BTreeSet<u64>, std::collections::BTreeMap<u64, u32>)> =
    Mutex::new((std::collections::BTreeSet::new(), std::collections::BTreeMap::new()));

/// Fillings in a row of one texture that got less than was mapped, after
/// which its slots wait for the next notice of its memory.
const SHORT_IN_A_ROW: u32 = 8;

/// The placed texture at `start` was filled with less than was mapped.
pub(crate) fn read_short(start: u64) {
    let mut short = SHORT.lock().unwrap_or_else(|e| e.into_inner());
    let times = short.1.entry(start).or_insert(0);
    *times += 1;
    if *times <= SHORT_IN_A_ROW {
        short.0.insert(start);
    }
}

/// The placed texture at `start` was filled with all that was mapped.
pub(crate) fn read_all(start: u64) {
    let mut short = SHORT.lock().unwrap_or_else(|e| e.into_inner());
    if !short.1.is_empty() {
        short.1.remove(&start);
    }
}

/// Title memory by the placed texture views that describe it: per span of
/// memory (its start, its end at full size) the title slots holding a
/// view of a texture that takes exactly that span. A console title need
/// not clear a descriptor when it streams a texture out, so a newer view
/// that cannot be there together with an older one is all that says the
/// older one is stale ([`Rule`] says when that is). Views of one span with
/// different descriptions (the formats of one family, say) are one
/// texture's.
///
/// Spans may overlap: a texture's smallest levels lie at the start of its
/// memory, and a title that holds only those puts the next texture where
/// the larger ones would be (the title: three 512x256 textures
/// of 0x2c000 bytes each whose starts are 0x2000 and 0x4000 apart, all
/// three read by the same frame's draws, run 188). What is there of a
/// texture ends where the next one starts.
/// No host heap is needed, so it is tested without one.
#[derive(Default)]
pub(crate) struct Spans {
    /// When a newer view makes an older one stale.
    rule: Rule,
    by_start: std::collections::BTreeMap<u64, (u64, std::collections::BTreeSet<u32>)>,
    by_slot: std::collections::HashMap<u32, u64>,
    /// The level each slot's view starts at, and where what it is read from
    /// ends ([`Spans::shows`]).
    first: std::collections::HashMap<u32, (u32, u64)>,
    /// The bytes a placed texture takes, by resource description: worked
    /// out once for each (a title writes the views of a few thousand
    /// descriptions, thousands of times a frame).
    sizes: std::collections::HashMap<[u32; 14], Option<u64>>,
}

/// When a view the title writes makes an older view of other memory stale.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Rule {
    /// When it starts where the older one starts: at the same address
    /// with another length, or within the older one's first [`HEAD`]
    /// bytes (or the older within its own). No two textures share the
    /// block of their smallest levels. A view that only reaches into the
    /// address range of an older texture's larger levels says nothing.
    /// A texture shorter than [`HEAD`] has no head past its end
    /// ([`heads_meet`]): the next one may start right after it. A view
    /// at address 0 describes no memory and is not looked at.
    #[default]
    Start,
    /// Whenever their spans at full size overlap (the rule until run
    /// 188, where it made null the slots of textures packed as above:
    /// each view written took its neighbours out of the queue and off the
    /// card, for good). `VICTORY_STALE_TEXTURES=overlap`.
    Overlap,
    /// Never; a view that would be stale under [`Rule::Overlap`] is left
    /// out of the spans instead. `VICTORY_STALE_TEXTURES=0`, as before.
    Never,
}

/// The first bytes of a placed texture that are its own under
/// [`Rule::Start`]: the 4 KiB block its smallest levels share. (Of 129
/// pairs of overlapping neighbours in the listings of runs 188 and 189,
/// none starts closer than 0x2000 to the one before it.)
const HEAD: u64 = 4096;

/// Whether one of two spans starts inside the other's head: its first
/// [`HEAD`] bytes, or all of it where it is shorter than that. The title
/// packs its smallest textures back to back (colour tables of 256 bytes,
/// sixteen to a 4 KiB block): they start well within [`HEAD`] of one
/// another and share no byte.
fn heads_meet(a: u64, a_end: u64, b: u64, b_end: u64) -> bool {
    let (low, low_end, high) = if a <= b { (a, a_end, b) } else { (b, b_end, a) };
    high < low.saturating_add(HEAD.min(low_end.saturating_sub(low)))
}

impl Spans {
    /// The bytes of title memory a placed texture with the resource
    /// description `desc` takes (`crate::resource::placed_bytes`).
    fn bytes(&mut self, desc: &[u32; 14]) -> Option<u64> {
        if let Some(&known) = self.sizes.get(desc) {
            return known;
        }
        let bytes = crate::resource::placed_bytes(desc);
        self.sizes.insert(*desc, bytes);
        bytes
    }

    /// The starts of the spans that overlap `[start, end)`, each taken to
    /// end where the next one starts: the last span that starts before
    /// `start`, if it reaches past it at full size, and every span that
    /// starts inside.
    fn overlapping(&self, start: u64, end: u64) -> Vec<u64> {
        let before = self
            .by_start
            .range(..start)
            .next_back()
            .filter(|(_, span)| span.0 > start)
            .map(|(at, _)| *at);
        before.into_iter().chain(self.by_start.range(start..end).map(|(at, _)| *at)).collect()
    }

    /// Slot `index` holds a view of a texture in `[start, end)`. `newer`:
    /// the title wrote it now, so the slots whose views cannot be there
    /// with it ([`Rule`]) are stale: they are returned, and forgotten.
    /// Otherwise (a draw made the slot from what it held), and under
    /// [`Rule::Never`], a view that clashes with other spans is left out.
    fn note(&mut self, index: u32, start: u64, end: u64, newer: bool) -> Vec<u32> {
        let same = |span: Option<&(u64, std::collections::BTreeSet<u32>)>| span.is_some_and(|s| s.0 == end);
        if self.by_slot.get(&index) == Some(&start) && same(self.by_start.get(&start)) {
            return Vec::new();
        }
        self.forget(index);
        // A view at address 0 describes no memory (the title writes views of
        // nothing, each with its own size): nothing can be there with it,
        // and it takes no other view's place.
        if end <= start || start == 0 {
            return Vec::new();
        }
        let rule = self.rule;
        // The spans the view cannot be there with.
        let clashing: Vec<u64> = match rule {
            Rule::Start => self
                .by_start
                .range(start.saturating_sub(HEAD - 1)..start.saturating_add(HEAD))
                .filter(|&(&at, span)| heads_meet(at, span.0, start, end))
                .map(|(at, _)| *at)
                .collect(),
            Rule::Overlap | Rule::Never => self.overlapping(start, end),
        };
        let mut stale = Vec::new();
        for at in clashing {
            if at == start && same(self.by_start.get(&at)) {
                continue;
            }
            if !newer || rule == Rule::Never {
                return stale;
            }
            if let Some((old_end, slots)) = self.by_start.remove(&at) {
                // The first of them are said with both spans, to tell a
                // replacement from a neighbour in one launch's log.
                static SAID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
                if SAID.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 48 {
                    tracing::info!(
                        slot = index,
                        start = format_args!("{start:#x}"),
                        end = format_args!("{end:#x}"),
                        stale_start = format_args!("{at:#x}"),
                        stale_end = format_args!("{old_end:#x}"),
                        stale_slots = slots.len(),
                        rule = ?rule,
                        "a placed texture view makes older views of other memory stale"
                    );
                }
                for slot in slots {
                    self.by_slot.remove(&slot);
                    stale.push(slot);
                }
            }
        }
        self.by_start.entry(start).or_insert_with(|| (end, Default::default())).1.insert(index);
        self.by_slot.insert(index, start);
        stale
    }

    /// The view in slot `index` starts at level `first` of its texture; the
    /// memory of that and the smaller levels ends at `end`.
    fn shows(&mut self, index: u32, first: u32, end: u64) {
        self.first.insert(index, (first, end));
    }

    /// Whether slot `index`'s view is read from memory at or past `start`.
    fn reaches(&self, index: u32, start: u64) -> bool {
        self.first.get(&index).is_none_or(|&(_, end)| end > start)
    }

    /// The lowest level a view of the texture at `start` starts at.
    fn first_viewed(&self, start: u64) -> Option<u32> {
        self.by_start.get(&start)?.1.iter().filter_map(|slot| self.first.get(slot)).map(|&(first, _)| first).min()
    }

    /// The first span that starts inside `[start, end)` past the first
    /// [`HEAD`] bytes of it.
    fn next_start(&self, start: u64, end: u64) -> Option<u64> {
        self.by_start.range(start.saturating_add(HEAD)..end).next().map(|(at, _)| *at)
    }

    /// The slots that hold a view of the texture at `start`.
    fn slots_at(&self, start: u64) -> Vec<u32> {
        self.by_start.get(&start).map(|span| span.1.iter().copied().collect()).unwrap_or_default()
    }

    /// Slot `index` holds no placed texture view any more.
    fn forget(&mut self, index: u32) {
        self.first.remove(&index);
        let Some(start) = self.by_slot.remove(&index) else {
            return;
        };
        if let Some(span) = self.by_start.get_mut(&start) {
            span.1.remove(&index);
            if span.1.is_empty() {
                self.by_start.remove(&start);
            }
        }
    }

    /// The slots whose texture's memory overlaps `[start, end)`.
    fn slots_in(&self, start: u64, end: u64) -> Vec<u32> {
        self.overlapping(start, end)
            .iter()
            .filter_map(|at| self.by_start.get(at))
            .flat_map(|span| span.1.iter().copied())
            .filter(|&slot| self.reaches(slot, start))
            .collect()
    }

    /// The slots of the textures that hold bytes of `[start, end)`, for a
    /// write there: as [`Spans::slots_in`], but when a texture starts at
    /// `start` itself the one before it is left out (it ends where that
    /// one starts, and a request that fills a texture begins at its first
    /// byte: `slots_in` would name its neighbour with every such write).
    fn slots_holding(&self, start: u64, end: u64) -> Vec<u32> {
        if end <= start {
            return Vec::new();
        }
        let before = if self.by_start.contains_key(&start) {
            None
        } else {
            self.by_start.range(..start).next_back().filter(|(_, span)| span.0 > start).map(|(_, span)| span)
        };
        before
            .into_iter()
            .chain(self.by_start.range(start..end).map(|(_, span)| span))
            .flat_map(|span| span.1.iter().copied())
            .filter(|&slot| self.reaches(slot, start))
            .collect()
    }
}

/// Title memory written behind the guards' back whose bytes are there
/// (DirectStorage's reads into physical pages, at the addresses the title
/// has them mapped; `crate::watch::title_memory_written`), since a texture
/// pass last took the ranges ([`page_written`]). Kept apart from
/// [`REMAPPED`] so that what such writes do is counted by itself.
static PAGE_WRITTEN: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());
/// Physical-page writes retained specifically for one-shot decoration/ped
/// texture bakes when `VICTORY_PAGE_WRITES` bit 2 is off (the default): normal
/// frames stay free of queue flooding while every bake still sees freshly
/// DirectStorage-streamed texture bytes immediately instead of waiting on
/// `RECHECK_FRAMES`.
static BAKE_PAGE_WRITTEN: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// Since the start: such ranges kept for a pass; ranges dropped because no
/// pass took them; slots of placed textures that held bytes of them when a
/// pass took them; of those, the slots whose texture had been uploaded
/// before the write (out of the queue, or in it after an upload): they are
/// the ones that kept the bytes from before, and the ones made due when
/// `VICTORY_PAGE_WRITES` asks for it.
pub(crate) static PAGE_WRITES: [std::sync::atomic::AtomicU64; 4] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 4];

/// Frames from the pass that takes a written range to the look at its
/// slots: the levels of one texture arrive in a few requests, and a look
/// two frames on takes those of the next frame with it.
const PAGE_WRITE_AFTER: u64 = 2;

/// The bytes of a write the guards do not see are in title memory `[at,
/// at + len)`: the placed textures there changed with no descriptor
/// written and nothing mapped. Kept for the next texture pass
/// ([`HostHeap::texture_slots_page_written`]), as [`remapped`] keeps its
/// ranges; locks one mutex and calls nothing.
pub(crate) fn page_written(at: usize, len: usize) {
    // The hooked view heap's slots there changed with no hooked write.
    crate::heap_hooks::changed(at, len);
    use std::sync::atomic::Ordering::Relaxed;
    /// Ranges kept until a pass takes them.
    const MOST: usize = 1 << 15;
    let (start, end) = (at as u64, at.saturating_add(len) as u64);
    if end <= SPANNED[0].load(Relaxed) || start >= SPANNED[1].load(Relaxed) {
        return;
    }
    let mut ranges = PAGE_WRITTEN.lock().unwrap_or_else(|e| e.into_inner());
    PAGE_WRITES[0].fetch_add(1, Relaxed);
    if let Some(last) = ranges.last_mut()
        && last.1 == start
    {
        last.1 = end;
        return;
    }
    if ranges.len() >= MOST {
        PAGE_WRITES[1].fetch_add(ranges.len() as u64, Relaxed);
        ranges.clear();
    }
    ranges.push((start, end));
}

/// Recent title memory mappings, unmaps and writes, shared by all view heaps.
static REMAPPED: Mutex<RemapQueue> = Mutex::new(RemapQueue::new());
const REMAP_LIMIT: usize = 1 << 15;

struct RemapQueue {
    ranges: VecDeque<(u64, (u64, u64))>,
    latest: u64,
    evicted: u64,
    published: u64,
    /// Earliest `latest` sequence at which full-queue unpublished compaction may
    /// run again after a non-shrinking or overflowing pass, bounding worst-case
    /// disjoint-write storms to amortized O(log N) under the global mutex.
    compact_after: u64,
    #[cfg(test)]
    compactions: usize,
}

impl RemapQueue {
    const fn new() -> Self {
        Self {
            ranges: VecDeque::new(),
            latest: 0,
            evicted: 0,
            published: 0,
            compact_after: 0,
            #[cfg(test)]
            compactions: 0,
        }
    }

    /// Coalesce overlapping or touching unpublished ranges until a heap takes
    /// a snapshot of the queue. When full, compact the unpublished suffix
    /// before evicting published history so multi-threaded bursts over the
    /// same texture regions do not force spurious full-heap rescans, while
    /// backing off compaction after non-shrinking passes so disjoint write
    /// storms stay amortized O(log N) instead of sorting `REMAP_LIMIT` entries
    /// on every record under `REMAPPED`.
    fn record(&mut self, start: u64, end: u64, limit: usize) -> bool {
        self.latest += 1;
        if limit == 0 {
            self.evicted = self.latest;
            return true;
        }
        if let Some((sequence, (last_start, last_end))) = self.ranges.back_mut()
            && *sequence > self.published
            && start <= *last_end
            && end >= *last_start
        {
            *sequence = self.latest;
            *last_start = (*last_start).min(start);
            *last_end = (*last_end).max(end);
            return false;
        }
        if self.ranges.len() == limit {
            if self.latest >= self.compact_after {
                let first_unpub = self.ranges.partition_point(|(seq, _)| *seq <= self.published);
                let unpub_len = self.ranges.len() - first_unpub;
                // When `unpub_len == 1`, the back-entry fast path above already
                // checked overlap with the sole unpublished range, so sorting
                // two guaranteed-disjoint ranges can never shrink the queue.
                if unpub_len >= 2 {
                    #[cfg(test)]
                    {
                        self.compactions += 1;
                    }
                    let mut unpub: Vec<(u64, u64)> = Vec::with_capacity(unpub_len + 1);
                    for (_, range) in self.ranges.drain(first_unpub..) {
                        unpub.push(range);
                    }
                    unpub.push((start, end));
                    join(&mut unpub);
                    let needed = first_unpub + unpub.len();
                    let mut overflow = false;
                    if needed > limit {
                        let drop_n = needed - limit;
                        for _ in 0..drop_n.min(self.ranges.len()) {
                            self.evicted = self.evicted.max(self.ranges.pop_front().unwrap().0);
                            overflow = true;
                        }
                        let room = limit.saturating_sub(self.ranges.len());
                        if unpub.len() > room {
                            self.evicted = self.latest;
                            overflow = true;
                            let keep_from = unpub.len() - room;
                            unpub.drain(..keep_from);
                        }
                    }
                    if overflow || unpub.len() * 4 > unpub_len * 3 {
                        let cooldown = unpub.len().max(2) as u64;
                        self.compact_after = self.latest.saturating_add(cooldown);
                    } else {
                        self.compact_after = 0;
                    }
                    for range in unpub {
                        self.ranges.push_back((self.latest, range));
                    }
                    return overflow;
                }
            }
            self.evicted = self.evicted.max(self.ranges.pop_front().unwrap().0);
            self.ranges.push_back((self.latest, (start, end)));
            return true;
        }
        self.ranges.push_back((self.latest, (start, end)));
        false
    }

    /// `None` means the heap missed an evicted range and must rescan.
    fn snapshot(&mut self, cursor: u64) -> Option<Vec<(u64, u64)>> {
        self.published = self.latest;
        self.compact_after = 0;
        if cursor < self.evicted {
            return None;
        }
        let first = self.ranges.partition_point(|(sequence, _)| *sequence <= cursor);
        Some(self.ranges.iter().skip(first).map(|&(_, range)| range).collect())
    }
}

/// The lowest start and the highest end of any span of [`Spans`] so far
/// (the start is `u64::MAX` until there is one): what the runtime does to
/// memory outside is none of the texture pass's business.
static SPANNED: [std::sync::atomic::AtomicU64; 2] = [
    std::sync::atomic::AtomicU64::new(u64::MAX),
    std::sync::atomic::AtomicU64::new(0),
];

/// Since the start: slots whose view a newer view of other memory there
/// made stale; ranges of memory noted as mapped, unmapped or written;
/// ranges dropped because no pass took them; slots made due by such
/// ranges; and made slots whose memory was found unmapped (made null).
pub(crate) static STALE: [std::sync::atomic::AtomicU64; 5] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 5];

/// Since the start: slots given up as streamed out that were shown the
/// neutral texture instead of a null view ([`HostHeap::texture_slot_gone`]),
/// and of them those put first in the queue when their memory was noted as
/// mapped again ([`HostHeap::texture_slots_remapped`]).
pub(crate) static GONE_NEUTRAL: [std::sync::atomic::AtomicU64; 2] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 2];

/// Whether a slot given up as streamed out shows the neutral texture and goes
/// first in the queue when its memory comes back (`VICTORY_GONE_NEUTRAL=0`: a
/// null view, and its place among the others, as before). A null view reads
/// black: shirts, walls and faces the title streamed out for a moment stayed
/// black until the pass got to their slots again (runs f-a3 and f-b1, 539 and
/// 952 such slots).
fn gone_neutral_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_GONE_NEUTRAL").is_none_or(|v| v != "0"))
}

/// When a view the title writes makes older views of other memory stale
/// ([`Rule`]): where it starts in the block of their smallest levels, by
/// default; `VICTORY_STALE_TEXTURES=0`: never, as before;
/// `VICTORY_STALE_TEXTURES=overlap`: wherever their spans overlap, the rule
/// until run 188.
fn stale_rule() -> Rule {
    static RULE: std::sync::OnceLock<Rule> = std::sync::OnceLock::new();
    *RULE.get_or_init(|| match std::env::var("VICTORY_STALE_TEXTURES").as_deref() {
        Ok("0") => Rule::Never,
        Ok("overlap") => Rule::Overlap,
        _ => Rule::Start,
    })
}

/// The runtime mapped or unmapped title memory `[at, at + len)`, or is
/// about to write it through the kernel (`crate::watch`): the placed
/// textures there may have arrived, gone, or changed with no descriptor
/// written. The range is kept for the next texture pass
/// ([`HostHeap::texture_slots_remapped`]). Called with the runtime's own
/// locks held: this locks one mutex of its own and calls nothing.
pub(crate) fn remapped(at: usize, len: usize) {
    // While this thread changes many mappings at once ([`remapped_gathered`])
    // the range waits for the queue until the end of them; the heap's slots
    // are noted now, as always.
    let kept = GATHERED.with_borrow_mut(|kept| match kept {
        Some(kept) => {
            kept.push((at, len));
            true
        }
        None => false,
    });
    if kept {
        crate::heap_hooks::changed(at, len);
        return;
    }
    remapped_ranges([(at, len)]);
}

thread_local! {
    /// The ranges [`remapped`] keeps for the queue while this thread is in
    /// [`remapped_gathered`]; `None` outside it.
    static GATHERED: std::cell::RefCell<Option<Vec<(usize, usize)>>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f`, which changes many mappings of title memory on this thread
/// (`VICTORY_MAP_ONCE=1`, the GPU's page-mapping copies): the ranges it
/// tells [`remapped`] of go into the queue at its end, in order, under one
/// taking of the queue's lock rather than one a range. The lock is the one
/// DirectStorage's workers take for every request they write
/// (`crate::watch::writing`). Nothing reads the queue for what `f` changes
/// before the title has its call back: the texture pass that takes them
/// runs at a later submission, or takes them at its next. Inside another
/// such call: as that one.
pub(crate) fn remapped_gathered<R>(f: impl FnOnce() -> R) -> R {
    /// At the end (or a panic): what was kept, into the queue.
    struct Flush;
    impl Drop for Flush {
        fn drop(&mut self) {
            if let Some(kept) = GATHERED.with_borrow_mut(Option::take) {
                record_ranges(kept);
            }
        }
    }
    if GATHERED.with_borrow(Option::is_some) {
        return f();
    }
    GATHERED.with_borrow_mut(|kept| *kept = Some(Vec::new()));
    let _flush = Flush;
    f()
}

/// Notes ranges in order while holding the texture invalidation queue once.
pub(crate) fn remapped_ranges(spans: impl IntoIterator<Item = (usize, usize)>) {
    let spans = spans.into_iter().inspect(|&(at, len)| {
        // The hooked view heap's slots there changed with no hooked write, and
        // what shows them may have (lock-free: `heap_hooks::changed`).
        crate::heap_hooks::changed(at, len);
    });
    record_ranges(spans);
}

/// [`remapped_ranges`] but for the heap's slots, which the caller noted.
fn record_ranges(spans: impl IntoIterator<Item = (usize, usize)>) {
    use std::sync::atomic::Ordering::Relaxed;
    // The queue's lock is taken once, for the first range that touches made
    // memory; each range is recorded as `remapped` did.
    let mut ranges = None;
    for (at, len) in spans {
        let (start, end) = (at as u64, at.saturating_add(len) as u64);
        if end <= SPANNED[0].load(Relaxed) || start >= SPANNED[1].load(Relaxed) {
            continue;
        }
        let ranges = ranges.get_or_insert_with(|| REMAPPED.lock().unwrap_or_else(|e| e.into_inner()));
        STALE[1].fetch_add(1, Relaxed);
        if ranges.record(start, end, REMAP_LIMIT) {
            STALE[2].fetch_add(1, Relaxed);
        }
    }
}

/// Ranges of memory, those that touch made one (DexNom/VIctory 921d8d3b:
/// several threads map and write, some 5,000 ranges a frame, the same
/// textures' over and over, and each was looked up).
fn join(ranges: &mut Vec<(u64, u64)>) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, last| {
        if next.0 > last.1 {
            return false;
        }
        last.1 = last.1.max(next.1);
        true
    });
}

/// Frames for which a slot a draw read through a table counts as a table's
/// slot ([`HostHeap::tabled`]).
const TABLED_FRAMES: u64 = 240;

/// Frames a write of a table's slot waits in the queue for the draw that
/// reads it, before the slot is taken for one shaders pick by index.
/// Frames as `crate::frame::current` counts them: in its opening cutscene
/// The title begins two or three of them per frame it presents
/// (435 begun in the 353 s of run 52's, for some 140 presented).
const TABLED_GRACE: u64 = 8;

/// Frames for which a record copied into a slot a draw read through a
/// table is left to such a draw ([`HostHeap::copied_tabled`]).
const COPIED_FRAMES: u32 = 8;

/// Frames a record copied into any other slot waits for one, before it is
/// taken for one shaders pick by index ([`HostHeap::copied_wait`]).
const COPIED_GRACE: u64 = 4;

/// In [`HostHeap::tabled`]: a draw read the slot in that frame.
const TABLED_READ: u32 = 1 << 31;

/// Whether a slot's table stamp ([`HostHeap::tabled`]: the frame a draw's
/// table last showed it, plus one, in 31 bits; 0 never) is later than frame
/// `cutoff`, seen from frame `frame`. A stamp without [`TABLED_READ`] counts
/// too (a table showed the slot; whether the shader read it then is not
/// known): the answer errs toward "used". For slot eviction
/// (`crate::resource::slot_evict`; memory stack by skornuta,
/// skornuta/victory-memory-stack 57fb136, GPL-3.0).
pub(crate) fn seen_since(stamp: u32, cutoff: u64, frame: u64) -> bool {
    let stamp = stamp & !TABLED_READ;
    if stamp == 0 {
        return false;
    }
    let mask = !TABLED_READ;
    let now = (frame as u32).wrapping_add(1) & mask;
    let cut = (cutoff as u32).wrapping_add(1) & mask;
    // Ages back from now, in the stamps' 31 bits.
    let age = now.wrapping_sub(stamp) & mask;
    let limit = now.wrapping_sub(cut) & mask;
    age < limit
}

/// Since the start: writes of texture views into slots that count as a
/// table's (due later), and slots that left the queue because a draw read
/// them through a table; of the latter, those a draw read again in the
/// frame of their first read ([`tabled_reread`]).
pub(crate) static TABLED_WRITES: [std::sync::atomic::AtomicU64; 3] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 3];

/// Whether slots draws read through tables leave the queue of textures
/// picked by index; `VICTORY_TABLED_TEXTURES=1` keeps them in it as
/// before.
fn tabled_out() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_TABLED_TEXTURES").is_none_or(|v| v != "1"))
}

/// Whether a table read of a slot the queue holds leaves it out also when
/// the slot was read through a table before in the same frame
/// (`VICTORY_TABLED_REREAD=1`; off: once a frame, as before).
///
/// A slot leaves the queue at its first table read of a frame only. The
/// title rewrites tables' slots while it records (a table per draw), so a
/// slot written after that read waits in the queue `TABLED_GRACE` frames
/// for a draw, and the draws that read it in the same frame do not take it
/// out: the pass takes it 8 frames later and finds it uploaded by those
/// draws, or nothing to do (17,000-58,000 slots in 5 s of a cutscene,
/// coolfox-20261126-223059; analysis 6.6). On, such a read takes it out
/// (asked by the queue's marks: needs `VICTORY_QUEUE_MARKS` on), and the
/// draw's gate for records it told of already (`Listed::tabled`) lets a
/// slot the queue holds through. Off by default: what a shader that picks
/// such a slot by index sees then comes from the draw's making of it, not
/// the pass's 8 frames later (a candidate of the flicker at scene loads,
/// analysis 6.12).
pub(crate) fn tabled_reread() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_TABLED_REREAD").is_some_and(|v| v == "1"))
}

type FastMap<K, V> = std::collections::HashMap<K, V, std::hash::BuildHasherDefault<crate::host::AddressHash>>;

/// Entry flag: the slot was uploaded whole and has a fingerprint in
/// [`TextureQueue::checked`] (`checked.2 != 0`).
const FLAG_CHECKED: u8 = 1 << 0;
/// Entry flag: the slot was uploaded in part and has a mapped-bytes count
/// (`>= 1`) in [`TextureQueue::mapped`].
const FLAG_MAPPED: u8 = 1 << 1;
/// Entry flag: a slot given up as streamed out whose memory came back
/// ([`TextureQueue::changed_soon`]): taken with the slots looked at before,
/// the first of a pass.
const FLAG_SOON: u8 = 1 << 2;
/// Sentinel index in [`Due::again`] meaning the slot has no [`Checked`] entry.
const NO_CHECKED: u32 = u32::MAX;

/// Hot per-slot record in [`TextureQueue::entries`]: packed to 32 bytes so
/// scanning the queue for due slots touches half as many cache lines, with
/// cold recheck/partial-mapped fields split into side maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    /// The frame from which the slot is due.
    due: u64,
    /// The frame it was written in.
    written: u64,
    /// Which write of the queue put it here: the pass hands it back with
    /// what it did, so a slot written again meanwhile stays as written.
    write: u64,
    /// The title descriptor slot index.
    index: u32,
    /// Looks in a row that found nothing to upload (its memory not mapped,
    /// or no more of it than at the last upload).
    looks: u8,
    /// Bitmask of [`FLAG_CHECKED`], [`FLAG_MAPPED`] and [`FLAG_SOON`].
    flags: u8,
}

const _: () = assert!(std::mem::size_of::<Entry>() == 32);

/// Which title slots the queue of textures picked by index holds, readable
/// without its lock: for each slot the write number of its entry (0: none),
/// plus the queue's monotonic write counter and whether any slots are held
/// back for lack of card room. Changed only by the queue itself, under its
/// lock; read without it by the places that would change nothing if they took
/// it: a slot's record noted that takes out a slot the queue does not hold,
/// or keeps one it holds (`seen`); a table read or a stale view that takes
/// out a slot it does not hold. Whoever reads a mark while the queue changes
/// it sees the slot as it was just before or just after: as if it had taken
/// the lock a moment earlier or later, which it may always have done.
///
/// The recording threads, the heaps' records thread and the draws note
/// every slot record they make here: the line split by place (18ff932) says
/// how many of the lock's takings changed nothing, and how long everyone
/// waited for it (33-44 s of other threads in a run of 150 s before, against
/// 3.8-5.2 s of the pass: coolfox-20261126-232343, -233017).
/// `VICTORY_QUEUE_MARKS=0`: the lock is taken every time, as before.
/// Number of descriptor heaps that currently hold texture slots back for lack
/// of card room, tracked lock-free so sampled-mark readback can accelerate while
/// visible textures are waiting to wake.
static HELD_HEAPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Whether any descriptor heap currently holds texture slots back for lack of card room.
pub(crate) fn any_held_textures() -> bool {
    HELD_HEAPS.load(std::sync::atomic::Ordering::Acquire) > 0
}

#[derive(Default)]
pub(crate) struct QueueMarks {
    slots: Box<[std::sync::atomic::AtomicU64]>,
    writes: std::sync::atomic::AtomicU64,
    has_held: std::sync::atomic::AtomicBool,
}

impl QueueMarks {
    fn new(count: usize) -> Self {
        QueueMarks {
            slots: (0..count).map(|_| std::sync::atomic::AtomicU64::new(0)).collect(),
            writes: std::sync::atomic::AtomicU64::new(0),
            has_held: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Under the queue's lock: slot `index` holds the entry of write
    /// `write` (0: none).
    fn set(&self, index: u32, write: u64) {
        if let Some(mark) = self.slots.get(index as usize) {
            mark.store(write, std::sync::atomic::Ordering::Release);
        }
    }

    /// The write of slot `index`'s entry (0: none); `None`: not known here
    /// (past the marks), the queue knows.
    fn get(&self, index: u32) -> Option<u64> {
        Some(self.slots.get(index as usize)?.load(std::sync::atomic::Ordering::Acquire))
    }

    /// Under the queue's lock: records the latest write counter.
    fn note_write(&self, write: u64) {
        self.writes.store(write, std::sync::atomic::Ordering::Release);
    }

    /// The queue's write counter, read without its lock.
    fn writes(&self) -> u64 {
        self.writes.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Under the queue's lock: records whether any slots are held back.
    fn set_held(&self, held: bool) {
        toggle_held_counter(&self.has_held, &HELD_HEAPS, held);
    }

    /// Whether any slots are currently held back for lack of card room.
    fn has_held(&self) -> bool {
        self.has_held.load(std::sync::atomic::Ordering::Acquire)
    }
}

fn toggle_held_counter(
    flag: &std::sync::atomic::AtomicBool,
    counter: &std::sync::atomic::AtomicUsize,
    held: bool,
) {
    let prev = flag.swap(held, std::sync::atomic::Ordering::AcqRel);
    if prev != held {
        if held {
            counter.fetch_add(1, std::sync::atomic::Ordering::Release);
        } else {
            counter.fetch_sub(1, std::sync::atomic::Ordering::Release);
        }
    }
}

impl Drop for QueueMarks {
    fn drop(&mut self) {
        if *self.has_held.get_mut() {
            HELD_HEAPS.fetch_sub(1, std::sync::atomic::Ordering::Release);
        }
    }
}

/// Whether the queue's marks ([`QueueMarks`]) spare its lock
/// (`VICTORY_QUEUE_MARKS=0`: not).
fn queue_marks() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_QUEUE_MARKS").is_none_or(|v| v != "0"))
}

/// The queue's lock was not taken at place `site` (`super::queue_site`), as
/// nothing would have changed: counted in `super::QUEUE_LOCK`, by the
/// thread in batches (these happen hundreds of thousands of times in five
/// seconds, on many threads at once).
fn not_taken(site: usize) {
    use super::queue_site::COUNT;
    const BATCH: u32 = 64;
    thread_local! {
        static NOT_TAKEN: std::cell::Cell<[u32; COUNT]> = const { std::cell::Cell::new([0; COUNT]) };
    }
    NOT_TAKEN.with(|n| {
        let mut counts = n.get();
        counts[site] += 1;
        if counts[site] >= BATCH {
            super::QUEUE_LOCK[3][site].fetch_add(u64::from(counts[site]), std::sync::atomic::Ordering::Relaxed);
            counts[site] = 0;
        }
        n.set(counts);
    });
}

/// Whether a slot's record of a texture object the host renders to or writes
/// (a target, depth or unordered access texture: not `resource::title_fills`)
/// is queued for the pass over textures picked by index, as any texture
/// (`VICTORY_QUEUE_HOST_TEXTURES=0`: it is not; the slot leaves the queue as
/// a buffer view's would).
///
/// The pass takes such a slot and finds nothing to bring up to date: it
/// neither makes nor uploads anything for it, and takes it out
/// (`draw.rs` `heap_textures`, the first of its "nothing to bring up to
/// date"). The title writes such views into its tables' slots every frame,
/// so they are queued again and again, take the queue's lock, and stand
/// among the slots due (58,978 of 90,699 slots the pass took in 5 s of a
/// cutscene found nothing to do, coolfox-20261126-233017 18:02:23; the line
/// of 18ff932 says how many of those were such views). Off by default: the
/// slots due are fewer, so a pass reaches others sooner, the catch-up budget
/// (`VICTORY_TEXTURE_CATCHUP`, by the count due) starts less often, and a
/// bake's pass is asked less often (the queue's write count).
pub(crate) fn queue_host_textures() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_QUEUE_HOST_TEXTURES").is_none_or(|v| v != "0"))
}

/// Records of textures the host writes left out of the queue
/// ([`queue_host_textures`]) since the start, counted by each thread in
/// batches.
pub(crate) static HOST_TEXTURES_LEFT_OUT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn host_texture_left_out() {
    const BATCH: u32 = 64;
    thread_local! {
        static N: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    N.with(|n| {
        let now = n.get() + 1;
        if now >= BATCH {
            HOST_TEXTURES_LEFT_OUT.fetch_add(u64::from(now), std::sync::atomic::Ordering::Relaxed);
            n.set(0);
        } else {
            n.set(now);
        }
    });
}

/// Whether [`TextureQueue`] indexes queued entries by their `due` frame in a
/// `BTreeMap<u64, Vec<Entry>>` with O(1)-maintained census counters
/// (`VICTORY_DUE_INDEX=1`; off by default: linear scan over `entries`).
///
/// Even with dense 32-byte [`Entry`] records, `collect_due_and_census` scans
/// every queued slot (25,000-33,000 entries, 800-1,060 KiB) under the queue
/// mutex on every pass, even when only a small subset has `due <= frame`.
/// Grouping the same 32-byte entries per `due` frame keeps each bucket
/// contiguous in cache while visiting only `due <= frame`.
///
/// A/B on RTX 3060 12 GB (1440p, release, same binary, warm cache, logs
/// 20261128-214143 vs 20261128-214522): `held taking the slots due` per 5 s
/// dropped from 75.0 ms median (72.8 mean, 100 max; 27-48 ms steady state) to
/// 41.0 ms median (38.2 mean, 60 max; 3-9 ms steady state); total queue-lock
/// wait dropped from 721.9 ms mean (1,120 max) to 593.3 ms (915 max); 3D
/// median/p95/longest frame times improved from 82.9/125.3/640.7 ms to
/// 77.8/108.9/268.7 ms (0 spikes >= 300 ms vs 2).
pub(crate) fn due_index() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| crate::switch::on("VICTORY_DUE_INDEX"))
}

/// Which global census bucket (`c[2]`, `c[3]`, `c[5]`) an [`Entry`] contributes
/// to, independent of the query frame:
/// - `Some(0)` -> `c[2]` (waiting for memory: `!mapped && !again && looks > 0`)
/// - `Some(1)` -> `c[3]` (uploaded in part: `mapped`)
/// - `Some(2)` -> `c[5]` (uploaded whole, waiting for recheck: `!mapped && again`)
#[inline]
fn entry_census_kind(e: &Entry) -> Option<usize> {
    if e.flags & FLAG_MAPPED != 0 {
        Some(1)
    } else if e.flags & FLAG_CHECKED != 0 {
        Some(2)
    } else if e.looks > 0 {
        Some(0)
    } else {
        None
    }
}

/// Per-`due`-frame bucketed storage for [`TextureQueue`] when
/// `VICTORY_DUE_INDEX=1`. Keeps 32-byte [`Entry`] values contiguous inside
/// each `due` frame bucket, with O(1) slot lookup and swap-remove via
/// `by_slot` and O(1)-maintained global census counters `[c[2], c[3], c[5]]`.
#[derive(Default)]
struct DueBuckets {
    by_due: std::collections::BTreeMap<u64, Vec<Entry>>,
    by_slot: FastMap<u32, (u64, u32)>,
    len: usize,
    counts: [u64; 3],
    /// Recycled empty bucket buffer so steady-state frame buckets do not
    /// re-allocate on every frame advance.
    spare: Option<Vec<Entry>>,
}

impl DueBuckets {
    const MAX_SPARE_CAP: usize = 8192;

    #[inline]
    fn add_count(&mut self, e: &Entry) {
        if let Some(k) = entry_census_kind(e) {
            self.counts[k] += 1;
        }
    }

    #[inline]
    fn sub_count(&mut self, e: &Entry) {
        if let Some(k) = entry_census_kind(e) {
            self.counts[k] -= 1;
        }
    }

    fn recycle_bucket(&mut self, mut bucket: Vec<Entry>) {
        if bucket.capacity() > 0 && bucket.capacity() <= Self::MAX_SPARE_CAP {
            bucket.clear();
            let replace = self.spare.as_ref().is_none_or(|cur| bucket.capacity() > cur.capacity());
            if replace {
                self.spare = Some(bucket);
            }
        }
    }

    fn push_into_due(&mut self, due: u64, entry: Entry) {
        let index = entry.index;
        let spare = &mut self.spare;
        let bucket = self
            .by_due
            .entry(due)
            .or_insert_with(|| spare.take().unwrap_or_default());
        let pos = bucket.len() as u32;
        bucket.push(entry);
        self.by_slot.insert(index, (due, pos));
    }

    fn remove_from_due(&mut self, due: u64, pos: u32) -> Entry {
        let bucket = self.by_due.get_mut(&due).expect("by_slot points to existing due bucket");
        let removed = bucket.swap_remove(pos as usize);
        if let Some(moved) = bucket.get(pos as usize) {
            self.by_slot.insert(moved.index, (due, pos));
        }
        if bucket.is_empty()
            && let Some(empty) = self.by_due.remove(&due)
        {
            self.recycle_bucket(empty);
        }
        removed
    }

    fn entry(&self, index: u32) -> Option<&Entry> {
        let &(due, pos) = self.by_slot.get(&index)?;
        Some(&self.by_due.get(&due)?[pos as usize])
    }

    fn contains(&self, index: u32) -> bool {
        self.by_slot.contains_key(&index)
    }

    fn has_same(&self, index: u32, write: u64) -> bool {
        self.entry(index).is_some_and(|e| e.write == write)
    }

    /// Inserts or overwrites `entry` for `index`. Returns the previous entry's
    /// flags (`0` if newly inserted) so the caller can clear cold side maps.
    fn put(&mut self, index: u32, entry: Entry) -> u8 {
        debug_assert_eq!(entry.index, index);
        if let Some(&(old_due, old_pos)) = self.by_slot.get(&index) {
            if old_due == entry.due {
                let old = {
                    let bucket = self.by_due.get_mut(&old_due).expect("by_slot points to due bucket");
                    std::mem::replace(&mut bucket[old_pos as usize], entry)
                };
                self.sub_count(&old);
                self.add_count(&entry);
                old.flags
            } else {
                let old = self.remove_from_due(old_due, old_pos);
                self.sub_count(&old);
                self.push_into_due(entry.due, entry);
                self.add_count(&entry);
                old.flags
            }
        } else {
            self.push_into_due(entry.due, entry);
            self.len += 1;
            self.add_count(&entry);
            0
        }
    }

    fn take_out(&mut self, index: u32) -> Option<Entry> {
        let (due, pos) = self.by_slot.remove(&index)?;
        let removed = self.remove_from_due(due, pos);
        debug_assert_eq!(removed.index, index);
        self.len -= 1;
        self.sub_count(&removed);
        Some(removed)
    }

    /// Mutates slot `index` in place if its write matches `write`, keeping
    /// `counts` and its `by_due` bucket consistent if flags, `looks` or `due`
    /// changed. Returns whether the slot matched.
    fn update_same(&mut self, index: u32, write: u64, f: impl FnOnce(&mut Entry)) -> bool {
        let Some(&(old_due, pos)) = self.by_slot.get(&index) else {
            return false;
        };
        let (old_kind, new_kind, new_due) = {
            let bucket = self.by_due.get_mut(&old_due).expect("by_slot points to due bucket");
            let e = &mut bucket[pos as usize];
            if e.write != write {
                return false;
            }
            let old_kind = entry_census_kind(e);
            f(e);
            (old_kind, entry_census_kind(e), e.due)
        };
        if old_kind != new_kind {
            if let Some(k) = old_kind {
                self.counts[k] -= 1;
            }
            if let Some(k) = new_kind {
                self.counts[k] += 1;
            }
        }
        if new_due != old_due {
            let moved = self.remove_from_due(old_due, pos);
            self.push_into_due(new_due, moved);
        }
        true
    }

    fn collect_due_and_census(
        &self,
        frame: u64,
        checked_map: &FastMap<u32, Checked>,
        held: &FastMap<u32, u64>,
        due: &mut Due,
        mut sampled_wake: impl FnMut(u32) -> bool,
    ) -> [u64; 6] {
        let mut c = [self.len as u64, 0, self.counts[0], self.counts[1], 0, self.counts[2]];
        let mut push_entry = |e: &Entry| {
            let mapped = e.flags & FLAG_MAPPED != 0;
            let again = e.flags & FLAG_CHECKED != 0;
            c[1] += 1;
            if !again {
                c[4] = c[4].max(frame.saturating_sub(e.written));
            }
            if e.looks > 0 || mapped || e.flags & FLAG_SOON != 0 {
                let checked_pos = if again {
                    if let Some(&checked) = checked_map.get(&e.index) {
                        let pos = due.checked.len() as u32;
                        due.checked.push(checked);
                        pos
                    } else {
                        NO_CHECKED
                    }
                } else {
                    NO_CHECKED
                };
                due.again.push((e.index, e.write, checked_pos));
            } else {
                due.fresh.push((e.index, e.write));
            }
        };
        for (_, bucket) in self.by_due.range(..=frame) {
            for e in bucket {
                push_entry(e);
            }
        }
        // Wake held slots with `e.due > frame` that a shader sampled recently.
        for (&index, &write) in held {
            if let Some(e) = self.entry(index)
                && e.write == write
                && e.due > frame
                && sampled_wake(index)
            {
                push_entry(e);
            }
        }
        c
    }

    fn census(&self, frame: u64) -> [u64; 6] {
        let mut c = [self.len as u64, 0, self.counts[0], self.counts[1], 0, self.counts[2]];
        for (_, bucket) in self.by_due.range(..=frame) {
            c[1] += bucket.len() as u64;
            for e in bucket {
                if e.flags & FLAG_CHECKED == 0 {
                    c[4] = c[4].max(frame.saturating_sub(e.written));
                }
            }
        }
        c
    }

    fn all_due(&self, frame: u64) -> Vec<(u32, bool)> {
        let mut out = Vec::new();
        for (_, bucket) in self.by_due.range(..=frame) {
            out.reserve(bucket.len());
            for e in bucket {
                out.push((e.index, e.flags & (FLAG_MAPPED | FLAG_CHECKED) != 0));
            }
        }
        out
    }
}

/// The queue of title slots whose texture view waits to be brought up to
/// date for shaders that pick textures by index: which are due, and in
/// which order (no host heap needed, so it is tested without one).
///
/// Dense `entries` + `by_slot` index keeps full-queue scans contiguous in
/// cache and slot updates O(1); cold recheck and partial-mapped metadata live
/// in side maps keyed by slot and guarded by entry flags. When
/// `VICTORY_DUE_INDEX=1`, entries instead live in `due_buckets` grouped by
/// their `due` frame so `collect_due_and_census` visits only `due <= frame`.
#[derive(Default)]
pub(crate) struct TextureQueue {
    /// Dense 32-byte hot entries; `by_slot[index] == pos` iff
    /// `entries[pos].index == index` (used when `due_buckets` is `None`).
    entries: Vec<Entry>,
    by_slot: FastMap<u32, u32>,
    /// Opt-in per-`due`-frame indexed storage (`VICTORY_DUE_INDEX=1`).
    due_buckets: Option<DueBuckets>,
    /// Cold metadata for slots uploaded whole and waiting for a look again;
    /// contains `index` iff the entry's [`FLAG_CHECKED`] bit is set (`c.2 != 0`).
    checked: FastMap<u32, Checked>,
    /// Cold metadata for slots uploaded in part (`>= 1` mapped bytes);
    /// contains `index` iff the entry's [`FLAG_MAPPED`] bit is set.
    mapped: FastMap<u32, u64>,
    /// Slots held back because the card had no room for the host copy
    /// they need ([`TextureQueue::hold`]), each with the write it was
    /// held as.
    held: FastMap<u32, u64>,
    writes: u64,
    /// What the queue holds, for reading without the lock (the host heap
    /// keeps the same; none in tests made without a heap).
    marks: std::sync::Arc<QueueMarks>,
}

impl TextureQueue {
    /// An empty queue whose marks are `marks` (default flat storage).
    #[cfg(test)]
    fn with_marks(marks: std::sync::Arc<QueueMarks>) -> Self {
        Self::with_marks_and_index(marks, false)
    }

    /// An empty queue whose marks are `marks`, optionally indexed by `due`
    /// frame (`VICTORY_DUE_INDEX=1`).
    fn with_marks_and_index(marks: std::sync::Arc<QueueMarks>, indexed: bool) -> Self {
        TextureQueue {
            marks,
            due_buckets: indexed.then(DueBuckets::default),
            ..Default::default()
        }
    }

    fn entry(&self, index: u32) -> Option<&Entry> {
        if let Some(buckets) = &self.due_buckets {
            return buckets.entry(index);
        }
        let &pos = self.by_slot.get(&index)?;
        Some(&self.entries[pos as usize])
    }

    fn contains(&self, index: u32) -> bool {
        if let Some(buckets) = &self.due_buckets {
            buckets.contains(index)
        } else {
            self.by_slot.contains_key(&index)
        }
    }

    /// Slot `index` holds fresh `entry` (`flags == 0`) now.
    fn put(&mut self, index: u32, entry: Entry) {
        debug_assert_eq!(entry.index, index);
        debug_assert_eq!(entry.flags, 0);
        self.marks.set(index, entry.write);
        if let Some(buckets) = &mut self.due_buckets {
            let old_flags = buckets.put(index, entry);
            if old_flags & FLAG_CHECKED != 0 {
                self.checked.remove(&index);
            }
            if old_flags & FLAG_MAPPED != 0 {
                self.mapped.remove(&index);
            }
            return;
        }
        if let Some(&pos) = self.by_slot.get(&index) {
            let slot = &mut self.entries[pos as usize];
            let old_flags = slot.flags;
            *slot = entry;
            if old_flags & FLAG_CHECKED != 0 {
                self.checked.remove(&index);
            }
            if old_flags & FLAG_MAPPED != 0 {
                self.mapped.remove(&index);
            }
        } else {
            let pos = self.entries.len() as u32;
            self.entries.push(entry);
            self.by_slot.insert(index, pos);
        }
    }

    /// Slot `index` leaves the queue; whether it was there.
    fn take_out(&mut self, index: u32) -> bool {
        let removed = if let Some(buckets) = &mut self.due_buckets {
            let Some(removed) = buckets.take_out(index) else {
                return false;
            };
            removed
        } else {
            let Some(pos) = self.by_slot.remove(&index) else {
                return false;
            };
            let removed = self.entries.swap_remove(pos as usize);
            debug_assert_eq!(removed.index, index);
            if let Some(moved) = self.entries.get(pos as usize) {
                self.by_slot.insert(moved.index, pos);
            }
            removed
        };
        if removed.flags & FLAG_CHECKED != 0 {
            self.checked.remove(&index);
        }
        if removed.flags & FLAG_MAPPED != 0 {
            self.mapped.remove(&index);
        }
        self.marks.set(index, 0);
        true
    }

    /// A texture view was written into slot `index` in `frame`, due from
    /// frame `due`. `seen`: it was not written, a draw or the pass made
    /// the host slot from a view the queue may hold already, which then
    /// stays as it is.
    fn written(&mut self, index: u32, frame: u64, due: u64, seen: bool) {
        let _ = self.written_returning(index, frame, due, seen);
    }

    fn written_returning(&mut self, index: u32, frame: u64, due: u64, seen: bool) -> Option<u64> {
        if seen && self.contains(index) {
            return None;
        }
        self.writes += 1;
        let write = self.writes;
        self.marks.note_write(write);
        self.put(index, Entry { due, written: frame, write, index, looks: 0, flags: 0 });
        Some(write)
    }

    fn remove(&mut self, index: u32) {
        self.take_out(index);
    }

    /// Up to `max` slots due at `frame`, each with its write number, in
    /// the order to serve them:
    /// - first the ones looked at before (their memory was not mapped, or
    ///   only part of it): the look is a query, and memory that has
    ///   arrived since is what the title streamed in last;
    /// - then the others, the newest write first and the oldest next, in
    ///   turns: slot order served the low slots of a backlog of
    ///   25,000-40,000 while the textures of the shot on screen waited
    ///   (run 52: 98% of the drawn pixels had no colour texture in the
    ///   first 3D frames).
    #[cfg(test)]
    fn due(&self, frame: u64, max: usize) -> Vec<(u32, u64)> {
        let (due, _) = self.due_and_census(frame);
        due.order(max)
    }

    /// [`TextureQueue::due`]'s slots, not in order yet, and
    /// [`TextureQueue::census`], in one look at every slot: what the queue's
    /// lock is held for. The order is made after it is let go
    /// ([`Due::ordered`]). Ordered under the lock, the queue of some 40,000
    /// slots in the first gameplay area kept it 1-5 ms a pass, and the
    /// title's recording threads, whose every descriptor copy notes its slot
    /// here, waited that long behind it (run timeline, 2026-11-26).
    fn collect_due_and_census(&self, frame: u64, due: &mut Due) -> [u64; 6] {
        let hot = crate::sampled::hot_lookup(30);
        self.collect_due_and_census_with(frame, due, |index| {
            hot.as_ref().is_some_and(|h| h.is_hot(index))
        })
    }

    fn collect_due_and_census_with(
        &self,
        frame: u64,
        due: &mut Due,
        mut sampled_wake: impl FnMut(u32) -> bool,
    ) -> [u64; 6] {
        if let Some(buckets) = &self.due_buckets {
            return buckets.collect_due_and_census(frame, &self.checked, &self.held, due, sampled_wake);
        }
        let mut c = [self.entries.len() as u64, 0, 0, 0, 0, 0];
        for e in &self.entries {
            let mapped = e.flags & FLAG_MAPPED != 0;
            let again = e.flags & FLAG_CHECKED != 0;
            if mapped {
                c[3] += 1;
            } else if again {
                c[5] += 1;
            } else if e.looks > 0 {
                c[2] += 1;
            }
            let wake = e.due > frame
                && self.held.get(&e.index) == Some(&e.write)
                && sampled_wake(e.index);
            if e.due <= frame || wake {
                c[1] += 1;
                if !again {
                    c[4] = c[4].max(frame.saturating_sub(e.written));
                }
                if e.looks > 0 || mapped || e.flags & FLAG_SOON != 0 {
                    // (Only these can wait for a look again: `recheck`
                    // leaves a look, `partly` some bytes mapped; and slots
                    // given up as streamed out go first when they come back.)
                    let checked_pos = if again {
                        if let Some(&checked) = self.checked.get(&e.index) {
                            let pos = due.checked.len() as u32;
                            due.checked.push(checked);
                            pos
                        } else {
                            NO_CHECKED
                        }
                    } else {
                        NO_CHECKED
                    };
                    due.again.push((e.index, e.write, checked_pos));
                } else {
                    due.fresh.push((e.index, e.write));
                }
            }
        }
        c
    }

    #[cfg(test)]
    fn due_and_census(&self, frame: u64) -> (Due, [u64; 6]) {
        let mut due = Due::default();
        let c = self.collect_due_and_census(frame, &mut due);
        (due, c)
    }

    /// Every queued slot due at `frame`, and whether it was already uploaded
    /// (in part, or whole and waiting for another look).
    fn all_due(&self, frame: u64) -> Vec<(u32, bool)> {
        if let Some(buckets) = &self.due_buckets {
            return buckets.all_due(frame);
        }
        self.entries
            .iter()
            .filter(|e| e.due <= frame)
            .map(|e| (e.index, e.flags & (FLAG_MAPPED | FLAG_CHECKED) != 0))
            .collect()
    }

    /// Whether slot `index` was already uploaded before (out of the queue, or
    /// queued after an upload in part or whole).
    fn was_uploaded(&self, index: u32) -> bool {
        self.entry(index).is_none_or(|e| e.flags & (FLAG_MAPPED | FLAG_CHECKED) != 0)
    }

    /// Diagnostic description of slot `index` at `frame`.
    #[cfg(feature = "diagnostics")]
    fn slot_state(&self, index: u32, frame: u64) -> String {
        match self.entry(index) {
            None => "not queued".into(),
            Some(e) => format!(
                "queued due={} written@{} looks={} part_mapped={} recheck={}",
                if e.due <= frame { "now".to_string() } else { format!("@{}", e.due) },
                e.written,
                e.looks,
                self.mapped(index),
                e.flags & FLAG_CHECKED != 0
            ),
        }
    }
}

/// What [`TextureQueue::recheck`] noted of a slot uploaded whole: where its
/// memory is (address, bytes), its fingerprint, the looks that found it
/// unchanged, the frame of the upload.
pub(crate) type Checked = (u64, u64, u64, u8, u64);

/// A speculative recheck owns the slot until its result is told to the queue.
pub(crate) struct TextureRecheck<'a> {
    checking: &'a Mutex<std::collections::HashSet<u32>>,
    index: u32,
}

impl Drop for TextureRecheck<'_> {
    fn drop(&mut self) {
        self.checking.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.index);
    }
}

/// What the pass over textures picked by index found of a slot it took, as
/// told to the queue ([`HostHeap::texture_slots_told`]).
#[derive(Clone, Copy, Debug)]
pub(crate) enum Told {
    /// Up to date ([`HostHeap::texture_slot_done`]): due again from frame
    /// `.0` with `.1` bytes of its memory there, or not until written.
    Done(Option<(u64, u64)>),
    /// Uploaded whole, looked at again ([`HostHeap::texture_slot_recheck`]):
    /// from frame, memory (address, bytes), fingerprint, looks, upload frame.
    Recheck(u64, (u64, u64), u64, u8, u64),
    /// Nothing to upload now ([`HostHeap::texture_slot_later`]): frame, most.
    Later(u64, u64),
    /// No room on the card ([`HostHeap::texture_slot_held`]): until frame.
    Held(u64),
}

/// The slots due, taken from the queue ([`TextureQueue::collect_due_and_census`]):
/// `(slot, write, checked_pos_or_NO_CHECKED)` of those looked at before,
/// `(slot, write)` of the others, and the side table of [`Checked`] records.
#[derive(Default)]
struct Due {
    again: Vec<(u32, u64, u32)>,
    fresh: Vec<(u32, u64)>,
    checked: Vec<Checked>,
}

const _: () = assert!(std::mem::size_of::<(u32, u64, u32)>() == 16);
const _: () = assert!(std::mem::size_of::<(u32, u64)>() == 16);

impl Due {
    fn with_capacity(again: usize, fresh: usize, checked: usize) -> Self {
        Due {
            again: Vec::with_capacity(again),
            fresh: Vec::with_capacity(fresh),
            checked: Vec::with_capacity(checked),
        }
    }

    /// Up to `max` of them, in the order [`TextureQueue::due`] serves them.
    #[cfg(test)]
    fn order(self, max: usize) -> Vec<(u32, u64)> {
        self.ordered(max).0
    }

    /// [`Due::order`], and beside it what [`TextureQueue::checked`] said of
    /// each when they were taken.
    fn ordered(self, max: usize) -> (Vec<(u32, u64)>, Vec<Option<Checked>>) {
        let hot = crate::sampled::hot_lookup(60);
        self.ordered_with(max, |index| hot.as_ref().is_some_and(|h| h.is_hot(index)))
    }

    fn ordered_with(
        self,
        max: usize,
        mut hot_slot: impl FnMut(u32) -> bool,
    ) -> (Vec<(u32, u64)>, Vec<Option<Checked>>) {
        if max == 0 {
            return (Vec::new(), Vec::new());
        }
        let Due { mut again, mut fresh, checked } = self;
        let cap = (again.len() + fresh.len()).min(max);
        let mut order: Vec<(u32, u64)> = Vec::with_capacity(cap);
        let mut known: Vec<Option<Checked>> = Vec::with_capacity(cap);

        // Missing or un-uploaded textures that shaders sampled recently go
        // first so speculative fingerprint rechecks (`FLAG_CHECKED`) never
        // starve visible scene textures out of a time-bounded pass.
        let mut hot = Vec::new();
        fresh.retain(|&(index, write)| {
            if hot_slot(index) {
                hot.push((index, write));
                false
            } else {
                true
            }
        });
        again.retain(|&(index, write, checked_pos)| {
            if checked_pos == NO_CHECKED && hot_slot(index) {
                hot.push((index, write));
                false
            } else {
                true
            }
        });
        if !hot.is_empty() {
            if hot.len() > max {
                hot.select_nth_unstable_by_key(max, |e| std::cmp::Reverse(e.1));
                hot.truncate(max);
            }
            hot.sort_unstable_by_key(|e| std::cmp::Reverse(e.1));
            order.extend(hot);
            known.resize(order.len(), None);
        }

        let need = max - order.len();
        if need > 0 && !again.is_empty() {
            // By the number of the write, counted over the run.
            if again.len() > need {
                again.select_nth_unstable_by_key(need, |e| std::cmp::Reverse(e.1));
                again.truncate(need);
            }
            again.sort_unstable_by_key(|e| std::cmp::Reverse(e.1));
            for &(index, write, checked_pos) in &again {
                order.push((index, write));
                known.push((checked_pos != NO_CHECKED).then(|| checked[checked_pos as usize]));
            }
        }

        let need = max - order.len();
        if need > 0 && !fresh.is_empty() {
            if fresh.len() > need {
                // Only select the `top_n` newest and `bot_n` oldest entries
                // instead of sorting the entire fresh backlog.
                let top_n = need.div_ceil(2);
                let bot_n = need / 2;
                fresh.select_nth_unstable_by_key(top_n, |e| std::cmp::Reverse(e.1));
                let (top, rest) = fresh.split_at_mut(top_n);
                top.sort_unstable_by_key(|e| std::cmp::Reverse(e.1));
                if bot_n > 0 {
                    rest.select_nth_unstable_by_key(bot_n, |e| e.1);
                    let bot = &mut rest[..bot_n];
                    bot.sort_unstable_by_key(|e| e.1);
                    for i in 0..bot_n {
                        order.push(top[i]);
                        order.push(bot[i]);
                    }
                }
                if top_n > bot_n {
                    order.push(top[bot_n]);
                }
            } else {
                fresh.sort_unstable_by_key(|e| std::cmp::Reverse(e.1));
                let (mut new, mut old) = (0, fresh.len());
                while new < old && order.len() < max {
                    order.push(fresh[new]);
                    new += 1;
                    if new < old && order.len() < max {
                        old -= 1;
                        order.push(fresh[old]);
                    }
                }
            }
        }
        known.resize(order.len(), None);
        (order, known)
    }
}

impl TextureQueue {
    /// Position of `index` in `self.entries` if it is still the write the pass
    /// was handed (flat storage path).
    fn same_pos(&self, index: u32, write: u64) -> Option<usize> {
        let &pos = self.by_slot.get(&index)?;
        (self.entries[pos as usize].write == write).then_some(pos as usize)
    }

    /// Mutates slot `index` if its write matches `write`, in either flat or
    /// `due_buckets` storage. Returns whether the slot matched.
    fn update_same(&mut self, index: u32, write: u64, f: impl FnOnce(&mut Entry)) -> bool {
        if let Some(buckets) = &mut self.due_buckets {
            return buckets.update_same(index, write, f);
        }
        let Some(pos) = self.same_pos(index, write) else {
            return false;
        };
        f(&mut self.entries[pos]);
        true
    }

    /// Slot `index` is up to date: out of the queue until written again.
    fn done(&mut self, index: u32, write: u64) {
        let _ = self.done_if(index, write);
    }

    fn done_if(&mut self, index: u32, write: u64) -> bool {
        let matched = if let Some(buckets) = &self.due_buckets {
            buckets.has_same(index, write)
        } else {
            self.same_pos(index, write).is_some()
        };
        if matched {
            self.take_out(index);
            true
        } else {
            false
        }
    }

    /// Nothing to upload at slot `index` now: looked at again after 1, 2,
    /// 4, ... frames, at most `most`.
    fn later(&mut self, index: u32, write: u64, frame: u64, most: u64) {
        let mut clear_checked = false;
        self.update_same(index, write, |e| {
            if e.flags & FLAG_CHECKED != 0 {
                e.flags &= !FLAG_CHECKED;
                clear_checked = true;
            }
            e.due = frame + (1u64 << e.looks.min(16)).min(most.max(1));
            e.looks = e.looks.saturating_add(1);
        });
        if clear_checked {
            self.checked.remove(&index);
        }
    }

    /// The card has no room for the host copy slot `index` needs: it is
    /// not handed out again before frame `due`, or before the card has
    /// room again ([`TextureQueue::room`]). Nothing else of it changes: it
    /// is not a slot "waiting for its memory", and when it is due it has
    /// its old place among the slots never looked at. (It stayed due, so
    /// every pass on a full card looked at the same few hundred slots
    /// again and stopped there, and the slots behind them were never
    /// reached: the ones whose host copy exists and only wants bringing up
    /// to date, and the ones whose memory went, which is what lets host
    /// copies go and makes room.)
    fn hold(&mut self, index: u32, write: u64, due: u64) {
        if self.update_same(index, write, |e| e.due = e.due.max(due)) {
            self.held.insert(index, write);
            self.marks.set_held(true);
        }
    }

    /// The card has room again at `frame`: the slots held back for lack of
    /// it are due now, as if they had never been held. Returns how many.
    fn room(&mut self, frame: u64) -> usize {
        if self.held.is_empty() {
            return 0;
        }
        let held = std::mem::take(&mut self.held);
        self.marks.set_held(false);
        let mut back = 0;
        for (index, write) in held {
            if self.update_same(index, write, |e| e.due = e.due.min(frame)) {
                back += 1;
            }
        }
        back
    }

    /// Slot `index` was uploaded with `mapped` bytes of its memory there,
    /// not all of it: looked at again from frame `due`.
    fn partly(&mut self, index: u32, write: u64, due: u64, mapped: u64) {
        // A whole-upload fingerprint cannot describe a partial upload.
        let mut clear_checked = false;
        if self.update_same(index, write, |e| {
            if e.flags & FLAG_CHECKED != 0 {
                e.flags &= !FLAG_CHECKED;
                clear_checked = true;
            }
            e.due = due;
            e.looks = 0;
            e.flags |= FLAG_MAPPED;
        }) {
            self.mapped.insert(index, mapped.max(1));
        }
        if clear_checked {
            self.checked.remove(&index);
        }
    }

    /// Slot `index` was uploaded whole from memory `at` (address, bytes)
    /// with fingerprint `print`: looked at again from frame `due`, for a
    /// title that fills a texture's memory after it wrote the view (the
    /// `looks`-th such look; `uploaded` is the upload's frame).
    #[allow(clippy::too_many_arguments)]
    fn recheck(&mut self, index: u32, write: u64, due: u64, at: (u64, u64), print: u64, looks: u8, uploaded: u64) {
        let mut clear_mapped = false;
        let mut clear_checked = false;
        if self.update_same(index, write, |e| {
            e.due = due;
            e.looks = 1;
            if e.flags & FLAG_MAPPED != 0 {
                e.flags &= !FLAG_MAPPED;
                clear_mapped = true;
            }
            if print != 0 {
                e.flags |= FLAG_CHECKED;
            } else if e.flags & FLAG_CHECKED != 0 {
                e.flags &= !FLAG_CHECKED;
                clear_checked = true;
            }
        }) {
            if clear_mapped {
                self.mapped.remove(&index);
            }
            if print != 0 {
                self.checked.insert(index, (at.0, at.1, print, looks, uploaded));
            } else if clear_checked {
                self.checked.remove(&index);
            }
        }
    }

    /// What [`TextureQueue::recheck`] noted of slot `index`, if it is
    /// waiting for such a look.
    fn checked(&self, index: u32) -> Option<(u64, u64, u64, u8, u64)> {
        self.checked.get(&index).copied()
    }

    /// The memory slot `index`'s texture lies in was mapped, unmapped or
    /// written in `frame`: the slot is looked at from frame `due` as one
    /// written now, whatever was known of it (a pass at work on it does
    /// not take it out).
    fn changed(&mut self, index: u32, frame: u64, due: u64) {
        self.writes += 1;
        let write = self.writes;
        self.marks.note_write(write);
        let due = self.entry(index).map_or(due, |e| e.due.min(due));
        self.put(index, Entry { due, written: frame, write, index, looks: 0, flags: 0 });
    }

    /// [`TextureQueue::changed`] of a slot given up as streamed out whose
    /// memory came back: taken first by the next pass that has it due.
    fn changed_soon(&mut self, index: u32, frame: u64, due: u64) {
        self.changed(index, frame, due);
        let write = self.writes;
        self.update_same(index, write, |e| e.flags |= FLAG_SOON);
    }

    /// Bytes of slot `index`'s memory that were mapped at its last upload
    /// (0: not uploaded, or all of it was).
    fn mapped(&self, index: u32) -> u64 {
        self.mapped.get(&index).copied().unwrap_or(0)
    }

    /// For the frame line (made with the slots due, by
    /// [`TextureQueue::collect_due_and_census`]): slots in the queue; of them due at `frame`;
    /// waiting for their memory (looked at, never uploaded); uploaded in
    /// part; the frames the oldest due one not uploaded yet has waited
    /// since its write; and the slots uploaded whole that wait for a look
    /// again ([`TextureQueue::recheck`]). (Those were counted as waiting
    /// for their memory, and their writes as the oldest: 19,023 of a
    /// cutscene's 19,277 "waiting for their memory" were such slots,
    /// coolfox-20261126-223059 17:02:04, where 1,700 looks in all had found
    /// memory not there.)
    fn census(&self, frame: u64) -> [u64; 6] {
        if let Some(buckets) = &self.due_buckets {
            return buckets.census(frame);
        }
        let mut c = [self.entries.len() as u64, 0, 0, 0, 0, 0];
        for e in &self.entries {
            let mapped = e.flags & FLAG_MAPPED != 0;
            let again = e.flags & FLAG_CHECKED != 0;
            if mapped {
                c[3] += 1;
            } else if again {
                c[5] += 1;
            } else if e.looks > 0 {
                c[2] += 1;
            }
            if e.due <= frame {
                c[1] += 1;
                if !again {
                    c[4] = c[4].max(frame.saturating_sub(e.written));
                }
            }
        }
        c
    }

    /// The pass serves slot `index` (as handed out with `write`) in
    /// `frame`: if it was not served before (not uploaded in part, not
    /// waiting for a look again), counted in [`SERVED`]: at its first look,
    /// by the frames it was due and not taken; after looks that found its
    /// memory not there, by the frames since its write.
    fn note_served(&self, index: u32, write: u64, frame: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        let Some(e) = self.entry(index).filter(|e| e.write == write) else {
            return;
        };
        if e.flags & (FLAG_MAPPED | FLAG_CHECKED) != 0 {
            return;
        }
        let (which, frames) = if e.looks == 0 {
            (0, frame.saturating_sub(e.due.max(e.written)))
        } else {
            (3, frame.saturating_sub(e.written))
        };
        SERVED[which].fetch_add(1, Relaxed);
        SERVED[which + 1].fetch_add(frames, Relaxed);
        SERVED[which + 2].fetch_max(frames, Relaxed);
    }
}

/// Deferred [`TextureQueue`] update buffered by [`QueueBatch`] to amortize
/// `WRITE` lock acquisitions across bulk descriptor mirroring loops.
#[derive(Clone, Copy, Debug)]
enum QueueOp {
    Write { index: u32, state: u32, frame: u64, due: u64, seen: bool },
    /// Conditional removal guarded by the `write` number and per-slot `state`
    /// observed under the slot's [`Made`] lock so a concurrent newer write is
    /// never clobbered.
    RemoveIf { index: u32, state: u32, write: u64, frame: u64 },
}

impl QueueOp {
    fn index(self) -> u32 {
        match self {
            QueueOp::Write { index, .. } | QueueOp::RemoveIf { index, .. } => index,
        }
    }
}

/// Per-loop buffer of [`TextureQueue`] `WRITE` operations flushed under a
/// single lock acquisition once [`QueueBatch::LIMIT`] ops accumulate or when
/// flushed explicitly (prefer [`QueueFlusher`] so early returns always flush).
#[derive(Default)]
pub(crate) struct QueueBatch {
    ops: Vec<QueueOp>,
    /// 64-bit bloom filter of `1u64 << (index & 63)` for buffered ops: zero
    /// false positives for sequential ranges up to [`Self::LIMIT`].
    seen_bits: u64,
}

/// The batch size for [QueueBatch]: ops accumulated before the texture
/// queue's lock is taken. `VICTORY_QUEUE_BATCH_MAX=N` (1-4096; default 64)
/// raises it to reduce lock acquisitions in descriptor-mirror loops.
fn queue_batch_max() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("VICTORY_QUEUE_BATCH_MAX")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|n| (1..=4096).contains(n))
            .unwrap_or(64)
    })
}

impl QueueBatch {
    #[allow(dead_code)] // referenced in test comments; flush trigger uses queue_batch_max()
    const LIMIT: usize = 64;

    fn has_slot(&self, index: u32) -> bool {
        let bit = 1u64 << (index & 63);
        self.seen_bits & bit != 0 && self.ops.iter().any(|op| op.index() == index)
    }

    fn push(&mut self, host: &HostHeap, op: QueueOp) {
        self.seen_bits |= 1u64 << (op.index() & 63);
        self.ops.push(op);
        if self.ops.len() >= queue_batch_max() {
            self.flush(host);
        }
    }

    fn apply(&mut self, textures: &mut TextureQueue, slot_state: &[std::sync::atomic::AtomicU32]) {
        use std::sync::atomic::Ordering::{Acquire, SeqCst};
        #[derive(Clone, Copy)]
        enum Applied {
            Write { index: u32, state: u32, write: u64 },
            Remove { index: u32, state: u32, frame: u64 },
        }
        let verify = |applied: &mut [Option<Applied>; Self::LIMIT], count: &mut usize, textures: &mut TextureQueue| {
            if *count == 0 {
                return;
            }
            std::sync::atomic::fence(SeqCst);
            for item in applied[..*count].iter().flatten().copied() {
                match item {
                    Applied::Write { index, state, write } => {
                        if let Some(a) = slot_state.get(index as usize) {
                            let after = a.load(Acquire);
                            if after != state && after & 1 == 0 {
                                textures.done(index, write);
                            }
                        }
                    }
                    Applied::Remove { index, state, frame } => {
                        if let Some(a) = slot_state.get(index as usize) {
                            let after = a.load(Acquire);
                            if after != state && after & 1 != 0 {
                                textures.written(index, frame, 0, false);
                            }
                        }
                    }
                }
            }
            *count = 0;
        };
        self.seen_bits = 0;
        let mut applied = [None; Self::LIMIT];
        let mut count = 0usize;
        for op in self.ops.drain(..) {
            let atom = slot_state.get(op.index() as usize);
            match op {
                QueueOp::Write { index, state, frame, due, seen } => {
                    if atom.is_some_and(|a| a.load(Acquire) != state) {
                        continue;
                    }
                    if let Some(write) = textures.written_returning(index, frame, due, seen)
                        && atom.is_some()
                    {
                        applied[count] = Some(Applied::Write { index, state, write });
                        count += 1;
                    }
                }
                QueueOp::RemoveIf { index, state, write, frame } => {
                    if atom.is_some_and(|a| a.load(Acquire) != state) {
                        continue;
                    }
                    if textures.done_if(index, write) && atom.is_some() {
                        applied[count] = Some(Applied::Remove { index, state, frame });
                        count += 1;
                    }
                }
            }
            if count == Self::LIMIT {
                verify(&mut applied, &mut count, textures);
            }
        }
        verify(&mut applied, &mut count, textures);
    }

    pub(crate) fn flush(&mut self, host: &HostHeap) {
        if self.ops.is_empty() {
            return;
        }
        let mut textures = host.queue(super::queue_site::WRITE);
        self.apply(&mut textures, &host.slot_state);
    }
}

/// Scoped guard pairing a [`QueueBatch`] with its [`HostHeap`], flushing any
/// buffered queue ops automatically on drop.
pub(crate) struct QueueFlusher<'a> {
    host: &'a HostHeap,
    batch: QueueBatch,
}

impl<'a> QueueFlusher<'a> {
    pub(crate) fn new(host: &'a HostHeap) -> Self {
        QueueFlusher { host, batch: QueueBatch::default() }
    }

    pub(crate) fn same_host(&self, host: &HostHeap) -> bool {
        std::ptr::eq(self.host, host)
    }

    pub(crate) fn mirror(&mut self, index: u32, handle: u64, for_draw: bool) -> Option<View> {
        self.host.mirror_batched(index, handle, for_draw, &mut self.batch)
    }

    pub(crate) fn mirror_tabled(&mut self, index: u32, handle: u64) -> Option<(View, bool)> {
        self.host.mirror_tabled_batched(index, handle, &mut self.batch)
    }

    /// [`HostHeap::mirror_for_pass`], batched as [`QueueFlusher::mirror`].
    pub(crate) fn mirror_for_pass(&mut self, index: u32, handle: u64) -> Option<View> {
        if !crate::asked_for!("VICTORY_HEAP_LOOK_QUIET") {
            return self.mirror(index, handle, true);
        }
        FOR_PASS.set(true);
        let view = self.mirror(index, handle, true);
        FOR_PASS.set(false);
        view
    }
}

impl Drop for QueueFlusher<'_> {
    fn drop(&mut self) {
        self.batch.flush(self.host);
    }
}

/// Slots of textures picked by index the pass served for the first time,
/// since the last 5-second line: at their first look, with the frames they
/// had been due before the pass took them (in all, and the most); after
/// looks that found their memory not there, with the frames since their
/// write (in all, and the most). ([`TextureQueue::note_served`].)
pub(crate) static SERVED: [std::sync::atomic::AtomicU64; 6] = [const { std::sync::atomic::AtomicU64::new(0) }; 6];

/// Whether `view` is of a texture the title may fill itself: a texture it
/// placed in memory, or a texture object.
pub(crate) fn is_texture_view(view: &View) -> bool {
    match view {
        View::Placed(false, resource, _) => resource[0] != 1,
        View::Shader(r, _) => crate::resource::buffer_bytes(*r as crate::object::This).is_none(),
        _ => false,
    }
}

/// FirstElement is a 64-bit dword index. Only NumElements can be shortened.
#[derive(Clone, Copy)]
struct RawRange {
    first: u64,
    elements: u32,
}

/// Why a request lost part of its range, for the counters below.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    /// The start is at a position with no complete dword left.
    Past,
    /// The buffer width or the 32-bit element count shortened the view.
    Length,
    /// The title named less than a dword: one element, as before this guard.
    Short,
    /// The start is not on the 16 bytes a raw view needs.
    Unaligned,
}

fn raw_range(size: u64, offset: u64, len: u64) -> (Option<RawRange>, Option<Cut>) {
    let words = size / 4;
    if !offset.is_multiple_of(16) {
        return (None, Some(Cut::Unaligned));
    }
    let asked = offset / 4;
    if asked >= words {
        return (None, Some(Cut::Past));
    }
    let avail = words - asked;
    // A length under a dword made one element before this guard. The floor is
    // kept because nothing was gathered about why the title would ask for less
    // than a dword; the buffer's end still caps it.
    let want = (len / 4).max(1);
    let elements = want.min(avail).min(u64::from(u32::MAX));
    let cut = if elements < want {
        Some(Cut::Length)
    } else if len < 4 {
        Some(Cut::Short)
    } else {
        None
    };
    (
        Some(RawRange {
            first: asked,
            elements: elements as u32,
        }),
        cut,
    )
}

// Since launch, in Cut order: past the end, shortened, sub-dword, unaligned.
static RAW_SRV_CUTS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static RAW_UAV_CUTS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

pub(crate) fn raw_view_counts() -> [[u64; 4]; 2] {
    [&RAW_SRV_CUTS, &RAW_UAV_CUTS].map(|cuts| cuts.each_ref().map(|n| n.load(Ordering::Relaxed)))
}

fn raw_view_range(
    buffer: &ID3D12Resource,
    offset: u64,
    len: u64,
    counts: &[AtomicU64; 4],
) -> Option<RawRange> {
    if !raw_view_clamp() {
        return Some(RawRange {
            first: offset / 4,
            elements: (len / 4).clamp(1, u64::from(u32::MAX)) as u32,
        });
    }
    // SAFETY: buffer is a live resource.
    let size = unsafe { buffer.GetDesc() }.Width;
    let (range, cut) = raw_range(size, offset, len);
    if let Some(cut) = cut {
        counts[cut as usize].fetch_add(1, Ordering::Relaxed);
    }
    range
}

/// Buffer views left null because the host would refuse them
/// ([`buffer_view_ok`]), since the start.
pub(crate) static REFUSED_VIEWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Whether the host device is gone, and why (the first time it is asked
/// after that): for passes that make many views, to name the one that did
/// it.
pub(crate) fn device_removed() -> Option<String> {
    let host = host()?;
    // SAFETY: a plain query.
    let reason = unsafe { host.device.GetDeviceRemovedReason() };
    reason.err().map(|e| e.to_string())
}

/// Writes of title view-heap slots with a placed texture view and with a
/// view of a texture object, since the start (diagnostic counts).
pub(crate) static PLACED_TEXTURE_SLOTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub(crate) static OBJECT_TEXTURE_SLOTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Bytes per element and typed integer format bits of a buffer view, decoded
/// in a single pass over the view descriptor; `(None, 0)` if not a buffer view.
fn view_stride_and_kind(view: &View) -> (Option<u32>, u32) {
    use victory_shader::emit::{VIEW_INTEGER, VIEW_SIGNED};
    let Some((stride, raw, format)) = view_elements(view) else {
        return (None, 0);
    };
    let bytes = if stride > 0 {
        stride
    } else if raw {
        1
    } else {
        crate::resource::element(format).map_or(0, |(bytes, _)| bytes as u32)
    };
    let kind = if stride == 0 && !raw {
        match format {
            3 | 7 | 12 | 17 | 25 | 30 | 36 | 42 | 50 | 57 | 62 => VIEW_INTEGER,
            4 | 8 | 14 | 18 | 32 | 38 | 43 | 52 | 59 | 64 => VIEW_INTEGER | VIEW_SIGNED,
            _ => 0,
        }
    } else {
        0
    };
    (Some(bytes), kind)
}

/// Packed [`victory_shader::emit::SLOT_STRIDES`] word for `view`.
fn view_stride_word(view: &View) -> u32 {
    let (stride, kind) = view_stride_and_kind(view);
    stride.unwrap_or(0) | kind
}

#[cfg(test)]
fn view_stride(view: &View) -> Option<u32> {
    view_stride_and_kind(view).0
}

#[cfg(test)]
fn view_kind(view: &View) -> u32 {
    view_stride_and_kind(view).1
}

/// A buffer view's structure stride, whether it is raw, and its format;
/// `None` if `view` is not a buffer view.
fn view_elements(view: &View) -> Option<(u32, bool, u32)> {
    const BUFFER: u32 = 1;
    let (words, unordered): (&[u32; 10], bool) = match view {
        View::Shader(_, Some(d)) if d[1] == BUFFER => (d, false),
        View::Unordered(_, _, Some(d)) if d[1] == BUFFER => (d, true),
        View::Placed(unordered, resource, d) if resource[0] == BUFFER => {
            (d[..10].try_into().ok()?, *unordered)
        }
        _ => return None,
    };
    // SAFETY: buffer views' union members.
    Some(unsafe {
        if unordered {
            let d = uav_desc(words);
            let b = d.Anonymous.Buffer;
            (b.StructureByteStride, b.Flags.0 & D3D12_BUFFER_UAV_FLAG_RAW.0 != 0, d.Format.0 as u32)
        } else {
            let d = srv_desc(words);
            let b = d.Anonymous.Buffer;
            (b.StructureByteStride, b.Flags.0 & D3D12_BUFFER_SRV_FLAG_RAW.0 != 0, d.Format.0 as u32)
        }
    })
}

/// Whether a buffer view that begins `offset` bytes into its host copy begins
/// where no host view can: raw views begin on 16 bytes, others on a multiple
/// of their elements (`stride` of a structured one, which is made raw where it
/// can be, `element` of a typed one). The console's begin on any dword, and
/// the title puts parameter blocks at ring positions: a raw view of 128 bytes
/// at 8 (the colour table bakes'), structured ones of elements that are no
/// divisor of their place (the culling's 456-byte constants). Such a view gets
/// a copy of its own bytes ([`crate::shadow::exact`]). (A typed view of
/// 12-byte elements at a multiple of 16 that is none of 12 is one of them: it
/// was passed over, and stayed null.)
fn off_elements(offset: u64, stride: u32, raw: bool, element: u64) -> bool {
    if raw {
        !offset.is_multiple_of(16)
    } else if stride > 0 {
        !offset.is_multiple_of(16) && !offset.is_multiple_of(u64::from(stride))
    } else {
        element > 0 && !offset.is_multiple_of(element)
    }
}

/// Whether `view` has a raw twin when its host slot is made ([`raw_twins`]):
/// a buffer view or a constant buffer's.
fn twinned(view: &View) -> bool {
    matches!(view, View::Constant(..)) || view_elements(view).is_some()
}

/// Whether views off their copy's elements get a copy of their own bytes. On by
/// default; `VICTORY_VIEW_BYTES=0` leaves them null, as before.
fn view_bytes() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_VIEW_BYTES").is_none_or(|v| v != "0"))
}

/// The copy the buffer view of `[start, start + len)` is made on: `shadow`, the one
/// its buffer has, or one of the view's own bytes ([`off_elements`]).
fn view_home(
    shadow: std::sync::Arc<crate::shadow::Shadow>,
    start: u64,
    len: u64,
    (stride, raw, format): (u32, bool, u32),
) -> std::sync::Arc<crate::shadow::Shadow> {
    let Some(offset) = shadow.offset_in(start).map(|_| shadow.offset(start)) else {
        return shadow;
    };
    if !view_bytes() {
        return shadow;
    }
    let element = crate::resource::element(format).map_or(0, |(bytes, _)| bytes);
    if !off_elements(offset, stride, raw, element) {
        return shadow;
    }
    crate::shadow::exact(start, len).unwrap_or(shadow)
}

/// For device-removed reports: what the slots of the title's view heap that
/// the words of user data may name hold now ([`crate::host::indirects`]).
#[cfg(feature = "diagnostics")]
pub(crate) fn describe_slots(words: &[u32]) -> Vec<(usize, u32, String)> {
    super::with_view_heap(|host| {
        crate::host::indirects::slots(words, host.count, 6)
            .into_iter()
            .take(24)
            .map(|(word, slot)| (word, slot, host.describe_slot(slot).unwrap_or_default()))
            .collect()
    })
    .unwrap_or_default()
}

/// For `crate::book`: the bytes of up to `n` descriptors of the view heap from
/// slot `at` on (from the first twin on, where `at` lies before it and past
/// the others), as the card's heap has them: the first slot, the bytes, and
/// the slot behind the last one worth reading.
#[cfg(feature = "diagnostics")]
pub(crate) fn shown_bytes(at: u32, n: u32) -> Option<(u32, Vec<u8>, u32)> {
    super::with_view_heap(|host| {
        let own = host.count + host.dynamic;
        let end = if host.raw == 0 { own } else { host.raw + own };
        let at = if at >= own && at < host.raw { host.raw } else { at };
        let stop = if at < own { own } else { end };
        let n = n.min(stop.saturating_sub(at));
        if n == 0 || host.step != 32 {
            return None;
        }
        let mut bytes = vec![0u8; n as usize * 32];
        crate::host::read_into(host.cpu(at).ptr as *const u8, &mut bytes).then_some((at, bytes, end))
    })?
}

/// For `crate::book`: what our books say of a slot of the view heap.
#[cfg(feature = "diagnostics")]
pub(crate) fn slot_story(slot: u32) -> String {
    use std::sync::atomic::Ordering::Relaxed;
    use windows::core::Interface;
    super::with_view_heap(|host| {
        let (index, twin) = if host.raw != 0 && slot >= host.raw { (slot - host.raw, true) } else { (slot, false) };
        let mut text = if index < host.count {
            format!("title slot {index}, made from {}", host.describe_slot(index).unwrap_or_default())
        } else {
            let taken = host.next.lock().unwrap_or_else(|e| e.into_inner()).is_taken(index - host.count);
            format!("dynamic slot {} (taken {taken:?})", index - host.count)
        };
        if twin {
            let made = host.twins.get(index as usize).map(|t| t.load(Relaxed));
            text.push_str(&format!(", its raw twin (made {made:?})"));
        }
        if let Some(at) = host.written.get(slot as usize) {
            text.push_str(&format!(", written last at {:.1} s", f64::from(at.load(Relaxed)) / 1e3));
        }
        let before = BEFORE.lock().unwrap_or_else(|e| e.into_inner()).get(&index).copied();
        if let Some((was, at, (started, finished), by)) = before {
            let what = match view_at(was as u32, (was >> 32) as u32) {
                _ if was == 0 => "nothing (or the neutral texture)".into(),
                None => "a view that is gone".into(),
                Some(view) => format!("{view:?}").chars().take(160).collect::<String>(),
            };
            text.push_str(&format!(
                ", changed ({by}) at {:.3} s with submissions {started} begun and {finished} finished, showed before: {what}",
                at as f64 / 1e3
            ));
        }
        let kept = host.kept_in(index);
        match kept {
            None => text.push_str(", holds nothing"),
            Some(resource) => {
                // SAFETY: a resource the slot holds.
                let d = unsafe { resource.GetDesc() };
                let gpu = if d.Dimension == D3D12_RESOURCE_DIMENSION_BUFFER {
                    // SAFETY: as above.
                    unsafe { resource.GetGPUVirtualAddress() }
                } else {
                    0
                };
                text.push_str(&format!(
                    ", holds {:#x}: dimension {} {}x{}x{} levels {} f{} at {gpu:#x}, {} references",
                    resource.as_raw() as usize,
                    d.Dimension.0,
                    d.Width,
                    d.Height,
                    d.DepthOrArraySize,
                    d.MipLevels,
                    d.Format.0,
                    crate::host::references(&resource)
                ));
            }
        }
        text
    })
    .unwrap_or_default()
}

/// Host heaps' GPU ranges (start, bytes, bytes per slot, sampler), for
/// device-removed reports: a shader indexing a heap past its end faults.
static GPU_RANGES: Mutex<Vec<(u64, u64, u64, bool)>> = Mutex::new(Vec::new());

/// For device-removed reports: where host GPU address `va` lies against
/// the host descriptor heaps.
pub(crate) fn near_heaps(va: u64) -> String {
    let ranges = GPU_RANGES.lock().unwrap_or_else(|e| e.into_inner());
    let mut text = String::new();
    for &(start, bytes, step, sampler) in ranges.iter() {
        let kind = if sampler { "sampler" } else { "view" };
        let place = if va < start {
            format!("{:#x} below", start - va)
        } else if va < start + bytes {
            format!("inside, slot {}", (va - start) / step)
        } else {
            format!("{:#x} past its end (slot {})", va - start - bytes, (va - start) / step)
        };
        text.push_str(&format!("; {kind} heap {start:#x}+{bytes:#x}: {place}"));
    }
    text
}

/// The host's limit for shader-visible view heaps on resource binding
/// tiers 1 and 2; tier 3 hardware may take more.
const PORTABLE_VIEWS: u32 = 1_000_000;

/// The size of every host view heap on a host that takes more than
/// [`PORTABLE_VIEWS`] (AMD): the title's heap (a little over 1,000,000
/// views in the retail game) plus [`DYNAMIC`] fits with room to spare, and
/// the last slot is the null slot every view index at or past it reads.
const UNCAPPED_VIEWS: u32 = 1 << 21;

/// Where the raw twins of the title's slots start in a heap that has them
/// ([`raw_twins`]): past every slot a title's heap and the dynamic ones take.
const RAW_TWINS: u32 = 1 << 21;

/// Whether view heaps keep a raw twin of every buffer view of the title's
/// slots, which shaders read that pick buffers by an index they compute
/// (`victory_shader::emit::raw_views` says why; `VICTORY_RAW_VIEWS=0`: they
/// read the title's slots themselves, as before). Needs a host that takes
/// heaps of 2^22 views.
fn raw_twins() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_RAW_VIEWS").is_none_or(|v| v != "0"))
}

/// Maximum shader-visible CBV/SRV/UAV descriptor heap size reported by `device`
/// (`OPTIONS19.MaxViewDescriptorHeapSize`, or `PORTABLE_VIEWS` below binding
/// tier 3); `None` when the runtime predates `OPTIONS19` on a tier 3 device.
pub(crate) fn max_shader_visible_views(device: &ID3D12Device) -> Option<u32> {
    let mut o19 = D3D12_FEATURE_DATA_D3D12_OPTIONS19::default();
    // SAFETY: writes `o19` of the given size; older runtimes return Err.
    if unsafe {
        device.CheckFeatureSupport(
            D3D12_FEATURE_D3D12_OPTIONS19,
            (&raw mut o19).cast(),
            size_of_val(&o19) as u32,
        )
    }
    .is_ok()
        && o19.MaxViewDescriptorHeapSize > 0
    {
        return Some(o19.MaxViewDescriptorHeapSize);
    }
    let mut o0 = D3D12_FEATURE_DATA_D3D12_OPTIONS::default();
    // SAFETY: writes `o0` of the given size.
    if unsafe {
        device.CheckFeatureSupport(
            D3D12_FEATURE_D3D12_OPTIONS,
            (&raw mut o0).cast(),
            size_of_val(&o0) as u32,
        )
    }
    .is_ok()
        && o0.ResourceBindingTier.0 < D3D12_RESOURCE_BINDING_TIER_3.0
    {
        return Some(PORTABLE_VIEWS);
    }
    None
}

/// Picks, once, the null slot at the end of every host view heap and tells
/// the translator now (`set_view_heap_limit`) instead of when the title's
/// heap is made: a shader keeps the limit it was translated with, and the
/// title makes 25 pipelines (their shaders translated at once) before it
/// makes its view heap. Called before a shader is translated and before a
/// view heap is made.
///
/// Every host clamps. A host that caps view heaps at [`PORTABLE_VIEWS`]
/// (NVIDIA) hung on a view index past the heap; one that does not (AMD
/// RDNA3, RX 7900 XT) took a page fault and removed the device on entering
/// the world: a compute program read view slot 16,777,088 (0xffff80) of a
/// heap of 1,507,328, past its end. Unclamped, that index is undefined on
/// any host.
pub(crate) fn probe_view_limit() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let Some(host) = host() else { return };
        let max_views = max_shader_visible_views(&host.device);
        let fits = |count: u32| {
            if max_views.is_some_and(|max| count > max) {
                return false;
            }
            // SAFETY: plain heap creation within the reported limit; released at once.
            let made: windows::core::Result<ID3D12DescriptorHeap> = unsafe {
                host.device
                    .CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                        Type: D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV,
                        NumDescriptors: count,
                        Flags: D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE,
                        NodeMask: 0,
                    })
            };
            made.is_ok()
        };
        let twins = raw_twins() && fits(2 * RAW_TWINS);
        if twins {
            victory_shader::emit::set_raw_views(RAW_TWINS);
        }
        // (The twins lie past the null slot.)
        let views = if twins {
            RAW_TWINS
        } else if fits(UNCAPPED_VIEWS) {
            UNCAPPED_VIEWS
        } else {
            PORTABLE_VIEWS
        };
        tracing::info!(
            views,
            raw_twins = twins,
            "host view heaps hold {views} views; view indices are clamped to the null slot at the end from the first shader on"
        );
        victory_shader::emit::set_view_heap_limit(views - 1);
    });
}

/// Slots past the title's in a view heap, for tables a draw needs made
/// afresh (constant buffers copied per draw). A list holds the slots it
/// took until it is reset (its submissions have run) or released.
/// 2^16 ran out in the world ("no free dynamic descriptor slots", run 11;
/// upstream PR #336 takes 2^18). On a host heap capped at 1,000,000 views
/// (NVIDIA) these come out of the title's slots, whose highest seen is
/// about 720,000: 2^17 left 868,000 of them, and ran out in the opening
/// cutscene (a frame asks for up to 16,000 tables while the frame before
/// still holds its own; a draw refused its table read slots never made
/// for it, and the card stopped within frames). 2^18 leaves 737,000; a
/// table past them is made afresh in these slots like any other.
pub(crate) const DYNAMIC: u32 = 1 << 18;

/// Maximum dynamic slots permitted on a host view heap capped at
/// [`PORTABLE_VIEWS`] (`1_000_000`, e.g. NVIDIA where `null == 999_999`):
/// `524_288`, leaving at least `475_711` title descriptor slots and ensuring
/// `null - extra` can never underflow.
const PORTABLE_DYNAMIC_CAP: u32 = DYNAMIC << 1;

/// The dynamic slots of a capped host heap without `VICTORY_DYNAMIC_SLOTS`:
/// 393,216, leaving the title 606,783. [`DYNAMIC`] ran out as a new area
/// streamed in (up to 1,900 draws dropped in five seconds: see-through
/// patches on the character and a ghosted picture); with these no draw was
/// dropped on the same walk, and no title slot past 475,711 was asked for.
const PORTABLE_DYNAMIC_DEFAULT: u32 = DYNAMIC + (DYNAMIC >> 1);

fn dynamic_slots_override() -> Option<u32> {
    static OVERRIDE: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *OVERRIDE.get_or_init(|| {
        std::env::var("VICTORY_DYNAMIC_SLOTS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
    })
}

/// Pure dynamic-slot sizing for a heap of `count` title slots whose null
/// sentinel is `null` (`0`: unprobed) and optional explicit
/// `VICTORY_DYNAMIC_SLOTS` override (`requested`).
///
/// Returns `(extra, clamped_override)` where `clamped_override` is true if an
/// explicit override exceeded the safe cap within [`PORTABLE_VIEWS`].
fn dynamic_slots_for(count: u32, null: u32, requested: Option<u32>) -> (u32, bool) {
    if null == 0 {
        let extra = requested.map_or(DYNAMIC, |req| req.clamp(DYNAMIC, DYNAMIC << 2));
        return (extra, false);
    }
    if null < PORTABLE_VIEWS {
        // On NVIDIA (`probe_view_limit` -> `PORTABLE_VIEWS = 1_000_000`),
        // `null == PORTABLE_VIEWS - 1 == 999_999 < PORTABLE_VIEWS`. Honoring
        // explicit `VICTORY_DYNAMIC_SLOTS` within `PORTABLE_DYNAMIC_CAP`
        // avoids hard-capping dynamic slots at 262,144.
        let ceiling = PORTABLE_DYNAMIC_CAP.min(null.saturating_sub(1));
        let floor = DYNAMIC.min(ceiling);
        return match requested {
            Some(req) => (req.clamp(floor, ceiling), req > ceiling),
            None => {
                // Without an explicit override, never shrink title slots below
                // `count`, while still granting unused headroom up to `ceiling`
                // (even count so dynamic pairs stay aligned).
                let spare = (null.saturating_sub(count) & !1).min(ceiling);
                (spare.max(PORTABLE_DYNAMIC_DEFAULT.min(ceiling)).max(floor), false)
            }
        };
    }
    let most = requested.unwrap_or(DYNAMIC << 2);
    let ceiling = null.saturating_sub(1);
    let extra = null.saturating_sub(count).min(most).max(DYNAMIC).min(ceiling);
    (extra, false)
}

/// [`DYNAMIC`] for a heap of `count` title slots whose null slot is `null`
/// (0: none): up to four times as many on uncapped hosts, and up to
/// [`PORTABLE_DYNAMIC_CAP`] on [`PORTABLE_VIEWS`]-capped hosts when requested
/// via `VICTORY_DYNAMIC_SLOTS` or when `count` leaves headroom.
fn dynamic_slots(count: u32, null: u32, requested: Option<u32>) -> u32 {
    let (extra, clamped) = dynamic_slots_for(count, null, requested);
    if clamped {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            tracing::warn!(
                requested = requested.unwrap_or(0),
                capped = extra,
                null,
                "VICTORY_DYNAMIC_SLOTS capped within PORTABLE_VIEWS to preserve title descriptor slots"
            );
        });
    }
    extra
}

impl HostHeap {
    pub(crate) fn new(sampler: bool, count: u32) -> Option<Self> {
        Self::new_with(sampler, count, None, dynamic_slots_override())
    }

    fn new_with(
        sampler: bool,
        count: u32,
        null_override: Option<u32>,
        requested_dynamic: Option<u32>,
    ) -> Option<Self> {
        let host = host()?;
        let kind = if sampler {
            D3D12_DESCRIPTOR_HEAP_TYPE_SAMPLER
        } else {
            D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV
        };
        let make = |count: u32| -> windows::core::Result<ID3D12DescriptorHeap> {
            // SAFETY: plain heap creation.
            unsafe {
                host.device
                    .CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                        Type: kind,
                        NumDescriptors: count,
                        Flags: D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE,
                        NodeMask: 0,
                    })
            }
        };
        // A view heap ends at the null slot shaders clamp view indices to
        // (`probe_view_limit`), whatever the title's own count: the title's
        // slots, then the dynamic ones, then null up to and with that slot.
        if !sampler && null_override.is_none() {
            probe_view_limit();
        }
        let null = if sampler {
            0
        } else {
            null_override.unwrap_or_else(victory_shader::emit::view_heap_limit)
        };
        let raw = if sampler || null_override.is_some() {
            0
        } else {
            victory_shader::emit::raw_views()
        };
        let extra = if sampler {
            0
        } else {
            dynamic_slots(count, null, requested_dynamic)
        };
        let (heap, count, size) = if null == 0 {
            match make(count + extra) {
                Ok(heap) => (heap, count, count + extra),
                Err(e) => {
                    tracing::warn!(error = %e, count, sampler, "no host descriptor heap");
                    return None;
                }
            }
        } else {
            let size = if raw == 0 { null + 1 } else { 2 * raw };
            let fitted = if count + extra <= null {
                count
            } else {
                // shortcut: descriptors past the host's limit are left out; a title that reaches
                // them needs remapping. They read the null slot instead.
                let fitted = null - extra;
                tracing::warn!(
                    count,
                    fitted,
                    dynamic = extra,
                    "host view heap capped at {size} ({fitted} title + {extra} dynamic slots); views past {fitted} read a null slot"
                );
                fitted
            };
            match make(size) {
                Ok(heap) => (heap, fitted, size),
                Err(e) => {
                    tracing::warn!(error = %e, count, size, "no host view heap");
                    return None;
                }
            }
        };
        // SAFETY: a live heap.
        let (cpu, step) = unsafe {
            (
                heap.GetCPUDescriptorHandleForHeapStart().ptr,
                host.device.GetDescriptorHandleIncrementSize(kind),
            )
        };
        tracing::debug!(count, sampler, "host descriptor heap");
        // SAFETY: a live shader-visible heap.
        let gpu = unsafe { heap.GetGPUDescriptorHandleForHeapStart().ptr };
        GPU_RANGES.lock().unwrap_or_else(|e| e.into_inner()).push((
            gpu,
            u64::from(size) * u64::from(step),
            u64::from(step),
            sampler,
        ));
        let (strides, strides_wb) = (!sampler)
            .then(|| {
                // Header, one address per fitted title slot, and a null sentinel.
                let bytes = VIEW_ADDRESSES_OFFSET + (u64::from(count) + 2) * 8;
                let (buffer, data, wb) = host.upload_buffer_maybe_wb(bytes, crate::host::scratch_wb(host))?;
                // SAFETY: the buffer's whole mapping; a live buffer.
                let gpu = unsafe {
                    std::ptr::write_bytes(data, 0, bytes as usize);
                    data.add(VIEW_ADDRESSES_OFFSET as usize).cast::<u64>().write(u64::from(count));
                    buffer.GetGPUVirtualAddress()
                };
                crate::host::name(&buffer, || "view strides and guest addresses by heap slot".to_owned());
                Some(((buffer, gpu, data as usize), wb))
            })
            .flatten()
            .map_or((None, false), |(s, wb)| (Some(s), wb));
        let marks = std::sync::Arc::new(QueueMarks::new(if sampler { 0 } else { count as usize }));
        let h = HostHeap {
            id: NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            buffer_sweep: Mutex::default(),
            buffer_frame: std::sync::atomic::AtomicU64::new(u64::MAX),
            heap,
            cpu,
            gpu,
            step,
            count,
            dynamic: extra,
            sampler,
            raw,
            twins: (0..if raw == 0 { 0 } else { count + extra }).map(|_| std::sync::atomic::AtomicBool::new(false)).collect(),
            #[cfg(feature = "diagnostics")]
            written: (0..if sampler || !crate::book::on() { 0 } else { size })
                .map(|_| std::sync::atomic::AtomicU32::new(0))
                .collect(),
            made: Made::new(count as usize),
            quick: (0..count).map(|_| std::sync::atomic::AtomicU64::new(0)).collect(),
            copied: Mutex::new(Vec::new()),
            waiting: Mutex::default(),
            away: Mutex::default(),
            gone_slots: Mutex::default(),
            kept: (0..count + extra).map(|_| Mutex::new(None)).collect(),
            kept_raw: (0..count + extra).map(|_| std::sync::atomic::AtomicUsize::new(0)).collect(),
            next: Mutex::new(DynamicSlots::new(extra)),
            free: std::sync::atomic::AtomicU32::new(extra),
            strides,
            strides_wb,
            addressed: Slots::new(if sampler { 0 } else { count as usize }),
            buffers: Slots::new(count as usize),
            changed: Slots::new(count as usize),
            textures: Mutex::new(TextureQueue::with_marks_and_index(marks.clone(), due_index())),
            checking: Mutex::new(std::collections::HashSet::new()),
            marks,
            slot_state: (0..if sampler { 0 } else { count as usize })
                .map(|_| std::sync::atomic::AtomicU32::new(0))
                .collect(),
            due_hints: [const { std::sync::atomic::AtomicUsize::new(0) }; 3],
            tabled: (0..if sampler { 0 } else { count })
                .map(|_| std::sync::atomic::AtomicU32::new(0))
                .collect(),
            placed: {
                let spans = std::sync::Arc::<Mutex<Spans>>::default();
                if !sampler {
                    PLACED_SPANS
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(std::sync::Arc::downgrade(&spans));
                }
                spans
            },
            spanned: Slots::new((count + extra) as usize),
            remap_cursor: Mutex::new(REMAPPED.lock().unwrap_or_else(|e| e.into_inner()).latest),
            has_tlas_slots: std::sync::atomic::AtomicBool::new(false),
            tlas_slots: Mutex::default(),
        };
        // A slot never written is undefined: shaders reading one (a slot
        // the title wrote in a way we do not know, or a table entry no
        // used-resource entry names) read a wild address. Every slot starts
        // null instead.
        let started = std::time::Instant::now();
        if let Err(e) = h.fill_null(kind, size) {
            tracing::warn!(error = %e, "host descriptor heap not made null");
        }
        tracing::debug!(ms = started.elapsed().as_millis(), "host descriptor heap made null");
        Some(h)
    }

    /// Makes the first `total` slots null: one null slot in a CPU-side heap,
    /// doubled by copies to a block, the block copied over the heap.
    fn fill_null(&self, kind: D3D12_DESCRIPTOR_HEAP_TYPE, total: u32) -> windows::core::Result<()> {
        const BLOCK: u32 = 1 << 16;
        let Some(host) = host() else { return Ok(()) };
        // SAFETY: plain heap creation and copies inside live heaps.
        unsafe {
            let block: ID3D12DescriptorHeap =
                host.device.CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                    Type: kind,
                    NumDescriptors: BLOCK,
                    ..Default::default()
                })?;
            let start = block.GetCPUDescriptorHandleForHeapStart();
            let at = |i: u32| D3D12_CPU_DESCRIPTOR_HANDLE {
                ptr: start.ptr + (i * self.step) as usize,
            };
            // (The twins are null buffer views.)
            let ends = if self.raw == 0 { [total, total] } else { [self.raw.min(total), total] };
            let mut done = 0;
            for (twin, end) in ends.into_iter().enumerate() {
                if done == end {
                    continue;
                }
                if self.sampler {
                    null_sampler(start);
                } else if twin == 1 {
                    null_buffer_view(start);
                } else {
                    null_view(start);
                }
                let mut filled = 1;
                while filled < BLOCK {
                    let n = filled.min(BLOCK - filled);
                    host.device.CopyDescriptorsSimple(n, at(filled), start, kind);
                    filled += n;
                }
                while done < end {
                    let n = BLOCK.min(end - done);
                    host.device.CopyDescriptorsSimple(n, self.cpu(done), start, kind);
                    done += n;
                }
            }
        }
        Ok(())
    }

    /// A plain point sampler at slot `index`, for sampler slots without a
    /// view.
    fn null_sampler(&self, index: u32) {
        null_sampler(self.at(index));
        self.put(index);
    }
}

/// A plain point sampler at `at`.
fn null_sampler(at: D3D12_CPU_DESCRIPTOR_HANDLE) {
    let Some(host) = host() else { return };
    let desc = D3D12_SAMPLER_DESC {
        Filter: D3D12_FILTER_MIN_MAG_MIP_POINT,
        AddressU: D3D12_TEXTURE_ADDRESS_MODE_CLAMP,
        AddressV: D3D12_TEXTURE_ADDRESS_MODE_CLAMP,
        AddressW: D3D12_TEXTURE_ADDRESS_MODE_CLAMP,
        MaxAnisotropy: 1,
        ComparisonFunc: D3D12_COMPARISON_FUNC_NEVER,
        ..Default::default()
    };
    // SAFETY: a slot of a sampler heap of ours.
    unsafe { host.device.CreateSampler(&desc, at) };
}

/// The queue of textures picked by index, locked by place `site`
/// (`super::queue_site`): for the places that hold it for many slots at a
/// time, how long it was held is counted when it is let go.
struct QueueGuard<'a> {
    queue: std::sync::MutexGuard<'a, TextureQueue>,
    held: Option<(usize, std::time::Instant)>,
}

impl std::ops::Deref for QueueGuard<'_> {
    type Target = TextureQueue;
    fn deref(&self) -> &TextureQueue {
        &self.queue
    }
}

impl std::ops::DerefMut for QueueGuard<'_> {
    fn deref_mut(&mut self) -> &mut TextureQueue {
        &mut self.queue
    }
}

impl Drop for QueueGuard<'_> {
    fn drop(&mut self) {
        if let Some((site, since)) = self.held {
            super::QUEUE_LOCK[2][site].fetch_add(since.elapsed().as_nanos() as u64, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

impl HostHeap {
    /// The queue of textures picked by index, locked by place `site`
    /// (`super::queue_site`); the lock taken, a wait for it, and how long
    /// the places that hold it for many slots held it are counted
    /// (`super::LOCK_WAITS`, `super::QUEUE_LOCK`).
    fn queue(&self, site: usize) -> QueueGuard<'_> {
        use super::queue_site::{DUE, MADE_DUE, STALE};
        use std::sync::atomic::Ordering::Relaxed;
        let queue = match self.textures.try_lock() {
            Ok(queue) => queue,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                let started = std::time::Instant::now();
                let queue = self.textures.lock().unwrap_or_else(|e| e.into_inner());
                super::QUEUE_LOCK[1][site].fetch_add(super::waited(0, started), Relaxed);
                queue
            }
        };
        super::QUEUE_LOCK[0][site].fetch_add(1, Relaxed);
        let held = matches!(site, DUE | MADE_DUE | STALE).then(|| (site, std::time::Instant::now()));
        QueueGuard { queue, held }
    }

    /// Whether the queue holds title slot `index`, by its marks
    /// ([`QueueMarks`]), without its lock; `None`: ask the queue (the marks
    /// are not used, or do not reach the slot).
    fn queued(&self, index: u32) -> Option<bool> {
        if !queue_marks() {
            return None;
        }
        self.marks.get(index).map(|write| write != 0)
    }

    /// `n` consecutive free dynamic slots (view heaps only), taken until
    /// [`HostHeap::release`]: the first's index.
    pub(crate) fn dynamic(&self, n: u32) -> Option<u32> {
        if self.sampler || n == 0 || n > self.dynamic {
            return None;
        }
        #[cfg(feature = "diagnostics")]
        let started = std::time::Instant::now();
        #[cfg(feature = "diagnostics")]
        crate::copystat::add(crate::copystat::C::DynamicAsked, 1);
        let mut slots = self.next.lock().unwrap_or_else(|e| e.into_inner());
        let Some(first) = slots.alloc(n) else {
            drop(slots);
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| tracing::warn!(n, "no free dynamic descriptor slots: a table is not made"));
            #[cfg(feature = "diagnostics")]
            {
                use crate::copystat::{C, add};
                add(C::DynamicRefused, 1);
                add(C::DynamicNs, started.elapsed().as_nanos() as u64);
            }
            return None;
        };
        self.free.store(slots.free(), std::sync::atomic::Ordering::Relaxed);
        drop(slots);
        #[cfg(feature = "diagnostics")]
        crate::copystat::add(crate::copystat::C::DynamicNs, started.elapsed().as_nanos() as u64);
        Some(self.count + first)
    }

    /// The title slots this heap has host slots for; fewer than the title's
    /// when the host caps its size.
    pub(crate) fn count(&self) -> u32 {
        self.count
    }

    /// The GPU address of the table of element strides by title slot (view
    /// heaps).
    pub(crate) fn strides_gpu(&self) -> Option<u64> {
        self.strides.as_ref().map(|s| s.1)
    }

    /// The table's buffer, for a list to hold.
    pub(crate) fn strides_buffer(&self) -> Option<&ID3D12Resource> {
        self.strides.as_ref().map(|s| &s.0)
    }

    /// Up to `max` title slots whose texture view is due at `frame`, each
    /// with its write number, in the order to serve them
    /// ([`TextureQueue::due`]), and the queue's counts
    /// ([`TextureQueue::census`]).
    #[cfg(test)]
    pub(crate) fn texture_slots_due(&self, frame: u64, max: usize) -> (Vec<(u32, u64)>, [u64; 6]) {
        let (order, _, census) = self.texture_slots_due_known(frame, max);
        (order, census)
    }

    /// Up to `max` title slots whose texture view is due at `frame`, each
    /// with its write number, in the order to serve them
    /// ([`TextureQueue::due`]); beside each slot what
    /// [`TextureQueue::checked`] said of it then, read in the same take of
    /// the lock (the pass asked it slot by slot, under the lock each time);
    /// and the queue's counts ([`TextureQueue::census`]).
    pub(crate) fn texture_slots_due_known(&self, frame: u64, max: usize) -> (Vec<(u32, u64)>, Vec<Option<Checked>>, [u64; 6]) {
        if max == 0 {
            let census = self.queue(super::queue_site::DUE).census(frame);
            return (Vec::new(), Vec::new(), census);
        }
        let hints = self.due_hints.each_ref().map(|h| h.load(Ordering::Relaxed));
        let mut due = Due::with_capacity(hints[0], hints[1], hints[2]);
        let census = {
            let textures = self.queue(super::queue_site::DUE);
            textures.collect_due_and_census(frame, &mut due)
        };
        let next_hint = |n: usize| if n == 0 { 0 } else { n.saturating_add((n >> 3).max(16)) };
        self.due_hints[0].store(next_hint(due.again.len()), Ordering::Relaxed);
        self.due_hints[1].store(next_hint(due.fresh.len()), Ordering::Relaxed);
        self.due_hints[2].store(next_hint(due.checked.len()), Ordering::Relaxed);
        let (order, known) = due.ordered(max);
        (order, known, census)
    }

    /// The write of the entry the queue holds for title slot `index`, by its
    /// marks (0: none; [`QueueMarks`]); `None`: not known so (ask the queue).
    pub(crate) fn texture_slot_write(&self, index: u32) -> Option<u64> {
        if !queue_marks() {
            return None;
        }
        self.marks.get(index)
    }

    /// A due snapshot may outlive both another pass and a mapping change.
    /// Check the current write, fingerprint and due time after claiming it.
    pub(crate) fn claim_texture_recheck(
        &self,
        index: u32,
        write: u64,
        frame: u64,
        expected: Checked,
    ) -> Option<TextureRecheck<'_>> {
        if !self.checking.lock().unwrap_or_else(|e| e.into_inner()).insert(index) {
            return None;
        }
        let claim = TextureRecheck { checking: &self.checking, index };
        let textures = self.queue(super::queue_site::DUE);
        // (Through `entry`, which also finds it with `VICTORY_DUE_INDEX=1`.)
        let entry = textures.entry(index).filter(|e| e.write == write)?;
        let current = entry.due <= frame && textures.checked(index) == Some(expected);
        drop(textures);
        current.then_some(claim)
    }

    /// Batched form of [`HostHeap::claim_texture_recheck`]: claims up to
    /// `candidates.len()` recheck slots under a single `checking` lock and a
    /// single [`TextureQueue`] (`DUE`) lock acquisition.
    pub(crate) fn claim_texture_rechecks(
        &self,
        candidates: &[(u32, u64, Checked)],
        frame: u64,
    ) -> Vec<Option<TextureRecheck<'_>>> {
        struct ReleaseRejected<'a> {
            checking: &'a Mutex<std::collections::HashSet<u32>>,
            slots: Vec<u32>,
        }
        impl Drop for ReleaseRejected<'_> {
            fn drop(&mut self) {
                if !self.slots.is_empty() {
                    let mut checking = self.checking.lock().unwrap_or_else(|e| e.into_inner());
                    for index in self.slots.drain(..) {
                        checking.remove(&index);
                    }
                }
            }
        }

        let mut out: Vec<Option<TextureRecheck<'_>>> = (0..candidates.len()).map(|_| None).collect();
        if candidates.is_empty() {
            return out;
        }
        let mut inserted: Vec<(usize, u32, u64, Checked)> = Vec::with_capacity(candidates.len());
        {
            let mut checking = self.checking.lock().unwrap_or_else(|e| e.into_inner());
            for (pos, &(index, write, expected)) in candidates.iter().enumerate() {
                if checking.insert(index) {
                    inserted.push((pos, index, write, expected));
                }
            }
        }
        if inserted.is_empty() {
            return out;
        }
        // Declared before `textures` so rejected indices release only after
        // the `TextureQueue` mutex is dropped (preserving lock order).
        let mut rejected = ReleaseRejected { checking: &self.checking, slots: Vec::new() };
        let mut pending: Vec<(usize, TextureRecheck<'_>, u64, Checked)> = inserted
            .into_iter()
            .map(|(pos, index, write, expected)| (pos, TextureRecheck { checking: &self.checking, index }, write, expected))
            .collect();
        {
            let textures = self.queue(super::queue_site::DUE);
            for (pos, claim, write, expected) in pending.drain(..) {
                let current = textures
                    .entry(claim.index)
                    .filter(|e| e.write == write)
                    .is_some_and(|e| e.due <= frame && textures.checked(claim.index) == Some(expected));
                if current {
                    out[pos] = Some(claim);
                } else {
                    rejected.slots.push(claim.index);
                    std::mem::forget(claim);
                }
            }
        }
        drop(rejected);
        out
    }

    /// What the pass found of slots it took, each with the write it was
    /// handed and the frame it was found in, told under one take of the
    /// lock, as [`HostHeap::texture_slot_done`], `_recheck`, `_later` and
    /// `_held` tell it one at a time. Leaves `told` empty.
    pub(crate) fn texture_slots_told(&self, told: &mut Vec<(u32, u64, u64, Told)>) {
        if told.is_empty() {
            return;
        }
        let mut textures = self.queue(super::queue_site::TELL);
        for (index, write, frame, what) in told.drain(..) {
            match what {
                Told::Done(again) => {
                    textures.note_served(index, write, frame);
                    match again {
                        Some((due, mapped)) => textures.partly(index, write, due, mapped),
                        None => textures.done(index, write),
                    }
                }
                Told::Recheck(due, at, print, looks, uploaded) => {
                    textures.note_served(index, write, frame);
                    textures.recheck(index, write, due, at, print, looks, uploaded);
                }
                Told::Later(at, most) => textures.later(index, write, at, most),
                Told::Held(due) => textures.hold(index, write, due),
            }
        }
    }

    /// A number that changes when a slot is written or made due anew, and
    /// whether memory was noted since this heap's pass last took the notes.
    pub(crate) fn texture_news(&self) -> (u64, bool) {
        let writes = if queue_marks() {
            self.marks.writes()
        } else {
            self.queue(super::queue_site::OTHER).writes
        };
        let noted = |ranges: &Mutex<Vec<(u64, u64)>>| !ranges.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
        // This heap's cursor, then the history under one lock in that order
        // (`refresh_remapped` does the same): a range another heap took is
        // still news here.
        let cursor = *self.remap_cursor.lock().unwrap_or_else(|e| e.into_inner());
        let remapped = {
            let history = REMAPPED.lock().unwrap_or_else(|e| e.into_inner());
            history.latest != cursor
        };
        (writes, remapped || noted(&PAGE_WRITTEN) || noted(&BAKE_PAGE_WRITTEN))
    }

    /// Every title slot of the queue that is due at `frame`, and whether
    /// it was uploaded before (in part, or whole and waiting for another
    /// look): for the card accounting line
    /// (`crate::resource::card_accounting`).
    pub(crate) fn texture_slots_all_due(&self, frame: u64) -> Vec<(u32, bool)> {
        let mut out = self.queue(super::queue_site::OTHER).all_due(frame);
        out.sort_unstable_by_key(|&(index, _)| index);
        out
    }

    /// The texture view of title slot `index` (as handed out with `write`)
    /// was brought up to date: due again from frame `again` (uploaded with
    /// that many bytes of its memory there, not all), or not until the
    /// slot is written again.
    pub(crate) fn texture_slot_done(&self, index: u32, write: u64, again: Option<(u64, u64)>) {
        let mut textures = self.queue(super::queue_site::TELL);
        textures.note_served(index, write, crate::frame::current());
        match again {
            Some((frame, mapped)) => textures.partly(index, write, frame, mapped),
            None => textures.done(index, write),
        }
    }

    /// Title slot `index` was uploaded whole: see [`TextureQueue::recheck`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn texture_slot_recheck(
        &self,
        index: u32,
        write: u64,
        due: u64,
        at: (u64, u64),
        print: u64,
        looks: u8,
        uploaded: u64,
    ) {
        let mut textures = self.queue(super::queue_site::TELL);
        textures.note_served(index, write, crate::frame::current());
        textures.recheck(index, write, due, at, print, looks, uploaded);
    }

    /// See [`TextureQueue::checked`].
    pub(crate) fn texture_slot_checked(&self, index: u32) -> Option<(u64, u64, u64, u8, u64)> {
        self.queue(super::queue_site::TELL).checked(index)
    }

    /// Nothing to upload at title slot `index` now (its memory is not
    /// mapped, or no more of it than before): looked at again after 1, 2,
    /// 4, ... frames, at most `most`.
    pub(crate) fn texture_slot_later(&self, index: u32, write: u64, frame: u64, most: u64) {
        let mut textures = self.queue(super::queue_site::TELL);
        textures.later(index, write, frame, most);
    }

    /// See [`TextureQueue::hold`].
    pub(crate) fn texture_slot_held(&self, index: u32, write: u64, due: u64) {
        self.queue(super::queue_site::TELL).hold(index, write, due);
    }

    /// See [`TextureQueue::room`].
    pub(crate) fn texture_slots_room(&self, frame: u64) -> usize {
        if queue_marks() && !self.marks.has_held() {
            return 0;
        }
        self.queue(super::queue_site::MADE_DUE).room(frame)
    }

    /// Bytes of title slot `index`'s memory that were mapped when it was
    /// last uploaded in part (0: not uploaded, or whole).
    pub(crate) fn texture_slot_mapped(&self, index: u32) -> u64 {
        self.queue(super::queue_site::TELL).mapped(index)
    }

    /// Takes the ranges of title memory the runtime mapped, unmapped or
    /// wrote since the last call ([`remapped`]) and makes the slots whose
    /// placed texture lies there due from the next frame (by when a write
    /// under way has landed): memory that arrived is uploaded, memory that
    /// went makes the slot null ([`HostHeap::texture_slot_gone`]), and a
    /// texture streamed into the place of another of the same description
    /// is uploaded although no descriptor says so. Slots tables read are
    /// left to their draws. A heap that lags behind the retained ranges
    /// rescans its placed slots once. Returns how many slots it made due.
    pub(crate) fn texture_slots_remapped(&self, frame: u64) -> usize {
        self.texture_slots_page_written(frame);
        self.refresh_remapped(&REMAPPED, frame)
    }

    fn refresh_remapped(&self, history: &Mutex<RemapQueue>, frame: u64) -> usize {
        use std::sync::atomic::Ordering::Relaxed;
        let mut cursor = self.remap_cursor.lock().unwrap_or_else(|e| e.into_inner());
        let (latest, mut ranges) = {
            let mut remapped = history.lock().unwrap_or_else(|e| e.into_inner());
            if remapped.latest == *cursor {
                return 0;
            }
            (remapped.latest, remapped.snapshot(*cursor))
        };
        // The history coalesces pages mapped one after the other, but what a
        // heap takes can still touch or overlap: one lookup each.
        if let Some(ranges) = ranges.as_mut() {
            join(ranges);
        }
        let mut slots: Vec<u32> = {
            let placed = self.placed.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ranges) = ranges {
                ranges.into_iter().flat_map(|(start, end)| placed.slots_in(start, end)).collect()
            } else {
                placed.by_slot.keys().copied().collect()
            }
        };
        slots.sort_unstable();
        slots.dedup();
        slots.retain(|&slot| !self.tabled_lately(slot, frame));
        *cursor = latest;
        if slots.is_empty() {
            return 0;
        }
        let mut gone = self.gone_slots.lock().unwrap_or_else(|e| e.into_inner());
        let mut textures = self.queue(super::queue_site::MADE_DUE);
        for &slot in &slots {
            if !gone.is_empty() && gone.remove(&slot) {
                textures.changed_soon(slot, frame, frame + 1);
                GONE_NEUTRAL[1].fetch_add(1, Relaxed);
            } else {
                textures.changed(slot, frame, frame + 1);
            }
        }
        drop(gone);
        STALE[3].fetch_add(slots.len() as u64, Relaxed);
        slots.len()
    }

    /// Makes the slots of the textures filled with less than was mapped
    /// ([`read_short`]) due from the next frame on. Returns how many.
    pub(crate) fn texture_slots_short(&self, frame: u64) -> usize {
        if self.sampler {
            return 0;
        }
        let starts = std::mem::take(&mut SHORT.lock().unwrap_or_else(|e| e.into_inner()).0);
        if starts.is_empty() {
            return 0;
        }
        let mut slots: Vec<u32> = {
            let placed = self.placed.lock().unwrap_or_else(|e| e.into_inner());
            starts.iter().flat_map(|&start| placed.slots_at(start)).collect()
        };
        slots.sort_unstable();
        slots.dedup();
        slots.retain(|&slot| !self.tabled_lately(slot, frame));
        if slots.is_empty() {
            return 0;
        }
        let mut textures = self.queue(super::queue_site::MADE_DUE);
        for &slot in &slots {
            textures.changed(slot, frame, frame + 1);
        }
        slots.len()
    }

    /// Takes the ranges of title memory written behind the guards' back
    /// since the last call ([`page_written`]) and finds the slots whose
    /// placed texture holds bytes of them ([`Spans::slots_holding`]). A
    /// slot whose texture was uploaded before the write shows the bytes
    /// from before: with `VICTORY_PAGE_WRITES` (`crate::watch::page_writes`,
    /// bit 2) it is due again [`PAGE_WRITE_AFTER`] frames on, as memory
    /// mapped under it would make it ([`HostHeap::texture_slots_remapped`]);
    /// its host copy exists, so the upload needs no room on the card. A
    /// slot still waiting for its first upload is left as it is: that
    /// upload takes the bytes that are there by then. Slots tables read
    /// are left to their draws. Counted either way; returns how many slots
    /// it made due.
    fn texture_slots_page_written(&self, frame: u64) -> usize {
        let ranges = std::mem::take(&mut *PAGE_WRITTEN.lock().unwrap_or_else(|e| e.into_inner()));
        if ranges.is_empty() {
            return 0;
        }
        let due = crate::watch::page_writes() & 2 != 0;
        let made_due = self.slots_written_under(&ranges, frame, due)[2];
        if !due {
            let mut kept = BAKE_PAGE_WRITTEN.lock().unwrap_or_else(|e| e.into_inner());
            kept.extend(ranges);
            if kept.len() > 256 {
                join(&mut kept);
                const MOST: usize = 1 << 14;
                if kept.len() > MOST {
                    let drop_n = kept.len() - MOST;
                    kept.drain(..drop_n);
                }
            }
        }
        made_due
    }

    /// Wakes uploaded placed-texture slots touched by recent physical-page
    /// writes (DirectStorage completions) immediately (`due = frame`) right
    /// before a one-shot ped/decoration bake draw.
    pub(crate) fn texture_slots_bake_written(&self, frame: u64) -> usize {
        let mut ranges = std::mem::take(&mut *BAKE_PAGE_WRITTEN.lock().unwrap_or_else(|e| e.into_inner()));
        if ranges.is_empty() {
            return 0;
        }
        join(&mut ranges);
        let mut slots: Vec<u32> = {
            let placed = self.placed.lock().unwrap_or_else(|e| e.into_inner());
            ranges.iter().flat_map(|&(start, end)| placed.slots_holding(start, end)).collect()
        };
        if slots.is_empty() {
            return 0;
        }
        slots.sort_unstable();
        slots.dedup();
        slots.retain(|&slot| !self.tabled_lately(slot, frame));
        if slots.is_empty() {
            return 0;
        }
        let mut textures = self.queue(super::queue_site::MADE_DUE);
        slots.retain(|&slot| textures.was_uploaded(slot));
        for &slot in &slots {
            textures.changed(slot, frame, frame);
        }
        slots.len()
    }

    /// [`HostHeap::texture_slots_page_written`] for `ranges` (start, end):
    /// the slots that held bytes of them, those of them uploaded before,
    /// and those made due (the latter, if `due`).
    fn slots_written_under(&self, ranges: &[(u64, u64)], frame: u64, due: bool) -> [usize; 3] {
        use std::sync::atomic::Ordering::Relaxed;
        let mut slots: Vec<u32> = {
            let placed = self.placed.lock().unwrap_or_else(|e| e.into_inner());
            ranges.iter().flat_map(|&(start, end)| placed.slots_holding(start, end)).collect()
        };
        slots.sort_unstable();
        slots.dedup();
        slots.retain(|&slot| !self.tabled_lately(slot, frame));
        let held = slots.len();
        if held == 0 {
            return [0, 0, 0];
        }
        let mut textures = self.queue(super::queue_site::MADE_DUE);
        // Uploaded before: out of the queue, or in it after an upload (in
        // part, or whole and being looked at again).
        slots.retain(|&slot| textures.was_uploaded(slot));
        PAGE_WRITES[2].fetch_add(held as u64, Relaxed);
        PAGE_WRITES[3].fetch_add(slots.len() as u64, Relaxed);
        if !due {
            return [held, slots.len(), 0];
        }
        for &slot in &slots {
            textures.changed(slot, frame, frame + PAGE_WRITE_AFTER);
        }
        [held, slots.len(), slots.len()]
    }

    /// Whether host slot `index` is made from the very record the title
    /// has at `handle` now. Its host texture then exists (a slot keeps what
    /// it views), so bringing that texture up to date takes no memory of
    /// the card.
    pub(crate) fn texture_slot_made_from(&self, index: u32, handle: u64) -> bool {
        if index >= self.count {
            return false;
        }
        // SAFETY: the handle is a descriptor slot in title memory.
        let [tag, i, generation] = unsafe { (handle as *const [u32; 3]).read_unaligned() };
        let key = u64::from(generation) << 32 | u64::from(i);
        if tag != VIEW_TAG {
            return false;
        }
        // And the slot holds a host resource: a slot is also noted as made
        // from a view the host could not make (`make` gave nothing, the
        // slot is null and keeps nothing). The host copy of such a
        // texture is held by no slot, may have been let go, and would be
        // made anew here, with the card full.
        if key == 0 || self.made.get(index) != Some(key) {
            return false;
        }
        let _made = self.made.lock(index);
        self.made.get(index) == Some(key) && self.kept_in(index).is_some()
    }

    /// Levels on demand (`crate::tiles`): makes again the host slots of the
    /// placed textures whose first level with memory changed since the
    /// last call ([`levels_changed`]), each from the view it was made
    /// from, so that it shows the texture from that level ([`make`]). Only
    /// slots that are made; a slot draws read through a table is made by
    /// its draw. Returns how many it made.
    /// shortcut: the starts are kept in one place for all heaps; the heap
    /// whose pass runs first takes them (a title has one view heap).
    /// Levels on demand (`crate::tiles`): the card has room, so the slots
    /// of up to [`Self::WAITING_A_PASS`] placed textures whose upload left
    /// a held level without tiles at least a second ago
    /// ([`levels_waiting`]) are due again from the next frame, as memory
    /// mapped under them would make them
    /// ([`HostHeap::texture_slots_remapped`]): the upload then gives the
    /// level its tiles. To be called only while the card has room: without
    /// it the upload would give nothing again. Slots tables read are left
    /// to their draws (`texture.rs` `upload` asks again for those). Returns
    /// how many slots it made due.
    /// shortcut: kept in one place for all heaps, as the starts below.
    pub(crate) fn texture_slots_waiting(&self, frame: u64) -> usize {
        if self.sampler {
            return 0;
        }
        let starts: Vec<u64> = {
            let mut waiting = WAITING.lock().unwrap_or_else(|e| e.into_inner());
            if waiting.is_empty() {
                return 0;
            }
            let starts: Vec<u64> = waiting
                .iter()
                .filter(|&(_, &since)| crate::host::long_ago(since, 1000, 2))
                .map(|(&start, _)| start)
                .take(Self::WAITING_A_PASS)
                .collect();
            for start in &starts {
                waiting.remove(start);
            }
            starts
        };
        if starts.is_empty() {
            return 0;
        }
        let mut slots: Vec<u32> = {
            let placed = self.placed.lock().unwrap_or_else(|e| e.into_inner());
            starts.iter().flat_map(|&start| placed.slots_at(start)).collect()
        };
        slots.sort_unstable();
        slots.dedup();
        slots.retain(|&slot| !self.tabled_lately(slot, frame));
        if slots.is_empty() {
            return 0;
        }
        let mut textures = self.queue(super::queue_site::MADE_DUE);
        for &slot in &slots {
            textures.changed(slot, frame, frame + 1);
        }
        crate::tiles::STATS[10].fetch_add(slots.len() as u64, std::sync::atomic::Ordering::Relaxed);
        slots.len()
    }

    /// Textures a pass asks again for their levels
    /// ([`HostHeap::texture_slots_waiting`]): the first ones given tiles
    /// may take the room the others were asked for, and an upload that
    /// gives nothing is a whole texture staged and copied for nothing.
    const WAITING_A_PASS: usize = 128;

    pub(crate) fn texture_views_remade(&self) -> usize {
        if self.sampler {
            return 0;
        }
        {
            let mut after = RESHOWN_AFTER.lock().unwrap_or_else(|e| e.into_inner());
            if !after.is_empty() {
                let finished = crate::host::submissions().1;
                let mut now = RESHOWN.lock().unwrap_or_else(|e| e.into_inner());
                after.retain(|&(at, start)| {
                    if at <= finished {
                        now.push(start);
                    }
                    at > finished
                });
            }
        }
        let starts = std::mem::take(&mut *RESHOWN.lock().unwrap_or_else(|e| e.into_inner()));
        if starts.is_empty() {
            return 0;
        }
        let slots: Vec<u32> = {
            let placed = self.placed.lock().unwrap_or_else(|e| e.into_inner());
            starts.iter().flat_map(|&start| placed.slots_at(start)).collect()
        };
        let mut remade = 0;
        for slot in slots {
            let _made = self.made.lock(slot);
            let Some(key) = self.made.get(slot).filter(|&key| key != 0) else {
                continue;
            };
            let Some(view) = view_at(key as u32, (key >> 32) as u32) else {
                continue;
            };
            if let Some(kept) = make(&view, self.at(slot)) {
                self.put(slot);
                self.keep(slot, kept);
                remade += 1;
            }
        }
        remade
    }

    /// The memory of the texture title slot `index` views is not mapped
    /// (any more): a host slot made from it becomes null again, so that
    /// the host copy can be let go (`crate::resource::let_go_idle`; a slot
    /// keeps what it views). True if the slot was made.
    ///
    /// Not at the first look: a title that moves a texture in its streaming
    /// memory unmaps it before it maps it again, and what was shown went
    /// black for the pictures in between (session play-1125-0127: faces,
    /// books, posters and sleeves for 0.3 to 2 s). Only when it is still
    /// away `AWAY_MS` after it was first found away
    /// (`VICTORY_TEXTURE_AWAY_MS`; 0: at once, as before).
    pub(crate) fn texture_slot_gone(&self, index: u32) -> bool {
        const AWAY_MS: u64 = 3000;
        static WAIT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        let wait = *WAIT.get_or_init(|| {
            std::env::var("VICTORY_TEXTURE_AWAY_MS").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(AWAY_MS)
        });
        let _made = self.made.lock(index);
        let Some(key) = self.made.get(index).filter(|&key| key != 0) else {
            return false;
        };
        let now = crate::host::now_ms();
        {
            let mut away = self.away.lock().unwrap_or_else(|e| e.into_inner());
            match away.get(&index) {
                Some(&(was, since)) if was == key && now.saturating_sub(since) < wait => return false,
                Some(&(was, _)) if was == key => {
                    away.remove(&index);
                }
                _ if wait == 0 => {}
                _ => {
                    away.insert(index, (key, now));
                    return false;
                }
            }
        }
        if gone_neutral_on() {
            self.unmake_neutral(index);
            self.gone_slots.lock().unwrap_or_else(|e| e.into_inner()).insert(index);
            GONE_NEUTRAL[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        } else {
            self.unmake(index);
        }
        STALE[4].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        true
    }

    /// Whether host slot `index` shows the placed texture the title's record
    /// at `handle` views, by an earlier view of it.
    pub(crate) fn texture_slot_shows_other(&self, index: u32, handle: u64) -> bool {
        let key = record_key(handle);
        let Some(shown) = self.made.get(index) else {
            return false;
        };
        if key == 0 || shown == 0 || shown == key {
            return false;
        }
        let view = |key: u64| view_at(key as u32, (key >> 32) as u32);
        matches!((view(shown), view(key)), (Some(a), Some(b)) if same_placed_texture(&a, &b))
    }

    /// Slot `index` is made from the record `key` at `handle`
    /// when `list`, which holds the upload of what that view shows, has run:
    /// until then it shows what it showed. (Made at once, the frames on the
    /// card read the new view before its levels were filled.)
    pub(crate) fn texture_slot_flip(&self, list: &crate::host::HostList, index: u32, handle: u64, key: u64) {
        self.flip(list, index, handle, key, None);
    }

    /// The same of a slot that shows nothing of the texture the record at
    /// `handle` views, or something else: until then it shows the neutral
    /// texture ([`show_after`]).
    pub(crate) fn texture_slot_show_after(&self, list: &crate::host::HostList, index: u32, handle: u64, key: u64) {
        if self.show_later(index, handle, key) {
            self.flip(list, index, handle, key, Some(crate::frame::current()));
        }
    }

    /// What slot `index` shows until the uploaded record `key` is shown.
    /// A changed record leaves the slot and its pending work alone.
    fn show_later(&self, index: u32, handle: u64, key: u64) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        let view = view_at(key as u32, (key >> 32) as u32);
        let (true, Some(view)) = (key != 0, view) else {
            return false;
        };
        let stale = {
            let _made = self.made.lock(index);
            let Some(shown) = self.made.get(index) else {
                return false;
            };
            if shown == key || record_key(handle) != key {
                return false;
            }
            // (As `mirror`.)
            let stale = self.note_buffer(index, Some(&view), true);
            let old = view_at(shown as u32, (shown >> 32) as u32);
            let kept = old.is_some_and(|old| kept_meanwhile(&old, &view));
            if shown == 0 || !kept {
                #[cfg(feature = "diagnostics")]
                note_before(index, shown, "neutral");
                self.quick_is(index, 0);
                self.made.set(index, 0);
                let kept = neutral_for(&view, self.at(index));
                self.put(index);
                self.clear_twin(index);
                LATE[3].fetch_add(u64::from(kept.is_some()), Relaxed);
                self.keep(index, kept);
            }
            stale
        };
        self.unmake_stale(index, stale);
        true
    }

    /// [`HostHeap::texture_slot_show_after`] of a texture whose upload `job`
    /// makes: shown when that has run.
    pub(crate) fn texture_slot_show_ahead(&self, job: &crate::texture::ahead::Job, index: u32, handle: u64, key: u64) {
        if !self.show_later(index, handle, key) {
            return;
        }
        let heap = std::ptr::from_ref(self) as usize;
        let late = Some(crate::frame::current());
        job.then(move || {
            let flip = Flip { after: 0, heap, index, handle, key, late };
            FLIPS.lock().unwrap_or_else(|e| e.into_inner()).push(flip);
        });
    }

    /// [`HostHeap::mirror`] of a slot whose table a draw read: a texture made
    /// a moment ago is shown after the draw's list ([`show_after`]; the draw
    /// reads the table's dynamic slots).
    pub(crate) fn mirror_after(&self, list: &crate::host::HostList, index: u32, handle: u64) {
        if show_after()
            && !crate::texture::BAKING.get()
            && index < self.count
            && !self.texture_slot_made_from(index, handle)
            && let Some((view, key)) = self.prepare_texture_slot(index, handle)
            && let Some(View::Shader(resource, _)) = placed_texture(&view).or(Some(view))
            && crate::resource::buffer_bytes(resource as crate::object::This).is_none()
            && crate::resource::host_resource(resource as crate::object::This).is_some_and(crate::pool::fresh)
            && !crate::texture::ahead::there(resource as crate::object::This)
        {
            return self.texture_slot_show_after(list, index, handle, key);
        }
        self.mirror(index, handle, true);
    }

    fn flip(&self, list: &crate::host::HostList, index: u32, handle: u64, key: u64, late: Option<u64>) {
        use std::sync::atomic::Ordering::{Relaxed, Release};
        let heap = std::ptr::from_ref(self) as usize;
        let id = NEXT_PENDING_FLIP.fetch_add(1, Relaxed);
        let origin = (std::ptr::from_ref(list) as usize, list.epoch());
        {
            let mut pending = PENDING_LIST_FLIPS.lock().unwrap_or_else(|e| e.into_inner());
            pending.push(PendingListFlip {
                id,
                origin,
                flip: Flip { after: 0, heap, index, handle, key, late },
            });
            PENDING_LIST_COUNT.store(pending.len(), Release);
        }
        struct PendingGuard(u64);
        impl PendingGuard {
            fn id(&self) -> u64 {
                self.0
            }
        }
        impl Drop for PendingGuard {
            fn drop(&mut self) {
                remove_pending_list_flip(self.0);
            }
        }
        let guard = PendingGuard(id);
        list.defer_host(move || {
            // Call a `&self` method so Rust 2021+ moves the whole `guard`
            // into this closure rather than copying `guard.0` and dropping
            // `guard` immediately at the end of `flip()`.
            let Some(mut flip) = take_pending_list_flip(guard.id()) else {
                return;
            };
            flip.after = crate::host::submissions().0;
            FLIPS.lock().unwrap_or_else(|e| e.into_inner()).push(flip);
        });
    }

    /// Whether any deferred slot flip or view remake for this heap requires
    /// settling in-flight GPU submissions before exposing real textures to a
    /// one-shot decoration bake draw.
    pub(crate) fn needs_gpu_settle_for_bake(&self) -> bool {
        let own = std::ptr::from_ref(self) as usize;
        let finished = crate::host::submissions().1;
        if PENDING_LIST_COUNT.load(std::sync::atomic::Ordering::Acquire) > 0 {
            let pending = PENDING_LIST_FLIPS.lock().unwrap_or_else(|e| e.into_inner());
            if pending.iter().any(|p| p.flip.heap == own) {
                return true;
            }
        }
        {
            let flips = FLIPS.lock().unwrap_or_else(|e| e.into_inner());
            if flips.iter().any(|f| f.heap == own && f.after > finished) {
                return true;
            }
        }
        let after = RESHOWN_AFTER.lock().unwrap_or_else(|e| e.into_inner());
        after.iter().any(|&(at, _)| at > finished)
    }

    /// Drains deferred flips still sitting in unsubmitted command lists for
    /// this heap so a decoration bake can mirror them out of `neutral()`.
    /// Entries that cannot be promoted yet (unmapped memory or deferred
    /// staging) must be returned via [`HostHeap::restore_pending_list_flip`].
    pub(crate) fn take_pending_list_flips(&self) -> Vec<PendingListFlip> {
        if PENDING_LIST_COUNT.load(std::sync::atomic::Ordering::Acquire) == 0 {
            return Vec::new();
        }
        let own = std::ptr::from_ref(self) as usize;
        let mut pending = PENDING_LIST_FLIPS.lock().unwrap_or_else(|e| e.into_inner());
        let (mine, rest): (Vec<PendingListFlip>, Vec<PendingListFlip>) =
            pending.drain(..).partition(|p| p.flip.heap == own);
        *pending = rest;
        PENDING_LIST_COUNT.store(pending.len(), std::sync::atomic::Ordering::Release);
        mine
    }

    /// Re-queues an unpromoted deferred flip drained by
    /// [`HostHeap::take_pending_list_flips`] so its originating command list
    /// still flips it out of `neutral()` once submitted.
    pub(crate) fn restore_pending_list_flip(&self, item: PendingListFlip) {
        let mut pending = PENDING_LIST_FLIPS.lock().unwrap_or_else(|e| e.into_inner());
        pending.push(item);
        PENDING_LIST_COUNT.store(pending.len(), std::sync::atomic::Ordering::Release);
    }

    /// Whether title descriptor slot `handle` still holds record `key`.
    pub(crate) fn slot_still_at(&self, handle: u64, key: u64) -> bool {
        key != 0 && record_key(handle) == key
    }

    /// Reads one record for both preparing an upload and publishing its view.
    /// The key identifies that upload even if the title later rewrites `handle`.
    pub(crate) fn prepare_texture_slot(&self, index: u32, handle: u64) -> Option<(View, u64)> {
        if index >= self.count {
            return None;
        }
        let key = record_key(handle);
        let view = (key != 0).then(|| view_at(key as u32, (key >> 32) as u32)).flatten()?;
        Some((view, key))
    }

    /// Exposes the real host descriptor for slot `index` after its synchronous
    /// bake upload has completed on the GPU, updating `Spans`/stride tracking
    /// without re-queuing the slot in `TextureQueue`.
    pub(crate) fn publish_uploaded_slot(&self, index: u32, handle: u64, key: u64) -> bool {
        if index >= self.count || key == 0 {
            return false;
        }
        let (published, stale) = {
            let _made = self.made.lock(index);
            if self.made.get(index) == Some(key) {
                return false;
            }
            if record_key(handle) != key {
                return false;
            }
            let Some(view) = view_at(key as u32, (key >> 32) as u32) else {
                return false;
            };
            let stale = self.note_buffer(index, Some(&view), true);
            if let Some(kept) = make(&view, self.at(index)) {
                self.put(index);
                self.quick_is(index, 0);
                self.clear_twin(index);
                self.made.set(index, key);
                self.keep(index, kept);
                (true, stale)
            } else {
                (false, stale)
            }
        };
        self.unmake_stale(index, stale);
        published
    }

    /// Makes the slots whose new view's upload has run
    /// ([`HostHeap::texture_slot_flip`]); returns how many.
    pub(crate) fn texture_slots_flip(&self) -> usize {
        use std::sync::atomic::Ordering::Relaxed;
        let finished = crate::host::submissions().1;
        let ready: Vec<Flip> = {
            let mut flips = FLIPS.lock().unwrap_or_else(|e| e.into_inner());
            if flips.is_empty() {
                return 0;
            }
            let own = std::ptr::from_ref(self) as usize;
            let (ready, wait): (Vec<Flip>, Vec<Flip>) =
                flips.drain(..).partition(|f| f.after <= finished && f.heap == own);
            *flips = wait;
            ready
        };
        // Held back by `show_new_later`: no longer once flipped.
        {
            let mut pending = NEW_PENDING.lock().unwrap_or_else(|e| e.into_inner());
            if !pending.is_empty() {
                for f in &ready {
                    pending.remove(&(f.heap, f.index, f.key));
                }
            }
        }
        let mut flipped = 0;
        let mut late_flipped = 0;
        for f in ready {
            let _made = self.made.lock(f.index);
            let Some(shown) = self.made.get(f.index) else {
                continue;
            };
            if shown == f.key {
                continue;
            }
            // Written again since, or made null: that write is in the queue.
            // (A slot shown late is null until now.)
            let view = view_at(f.key as u32, (f.key >> 32) as u32);
            let there = shown != 0 || f.late.is_some();
            let (true, true, Some(view)) = (f.key != 0 && record_key(f.handle) == f.key, there, view) else {
                FLIPPED[1].fetch_add(1, Relaxed);
                LATE[4].fetch_add(u64::from(f.late.is_some()), Relaxed);
                continue;
            };
            // Its memory went meanwhile: the texture pass finds that.
            if f.late.is_some()
                && let View::Placed(_, resource, desc) = &view
            {
                let address = u64::from(desc[10]) | u64::from(desc[11]) << 32;
                let len = crate::resource::placed_bytes(resource).unwrap_or(1);
                if crate::texture::mapped_bytes(address as *const u8, len as usize) == 0 {
                    LATE[4].fetch_add(1, Relaxed);
                    continue;
                }
            }
            if let Some(kept) = make(&view, self.at(f.index)) {
                #[cfg(feature = "diagnostics")]
                note_before(f.index, shown, if f.late.is_some() { "shown after its upload" } else { "flip" });
                self.put(f.index);
                #[cfg(feature = "diagnostics")]
                let was = shown;
                self.quick_is(f.index, 0);
                self.made.set(f.index, f.key);
                self.keep(f.index, kept);
                #[cfg(feature = "diagnostics")]
                if f.late.is_some() && was != 0 {
                    same_bytes(was, f.key);
                }
                if let Some(since) = f.late {
                    late_flipped += 1;
                    let frames = crate::frame::current().saturating_sub(since);
                    let n = LATE[0].fetch_add(1, Relaxed) + 1;
                    let all = LATE[1].fetch_add(frames, Relaxed) + frames;
                    let most = LATE[2].fetch_max(frames, Relaxed).max(frames);
                    if n == 1 || n.is_multiple_of(5000) {
                        tracing::info!(
                            "slots shown after their texture's upload (VICTORY_SHOW_AFTER=1), since the start: {n}, {:.2} frames after they were asked for, the longest {most}; the neutral texture meanwhile in {}; {} not shown any more by then",
                            all as f64 / n as f64,
                            LATE[3].load(Relaxed),
                            LATE[4].load(Relaxed)
                        );
                    }
                } else {
                    flipped += 1;
                }
            }
        }
        FLIPPED[0].fetch_add(flipped as u64, Relaxed);
        flipped + late_flipped
    }

    /// For `crate::resource::slot_evict` (`VICTORY_SLOT_EVICT=1`; memory
    /// stack by skornuta, skornuta/victory-memory-stack 57fb136, GPL-3.0):
    /// every slot (title or dynamic) showing one of the host textures `raws`
    /// (raw pointers), as (index, raw, whether letting it go is safe, whether
    /// a draw's table showed it after frame `cutoff`). Safe: a title slot a
    /// draw read through a table lately, which that draw makes again by
    /// itself (`HostHeap::mirror_after`). Slots only shaders pick by index
    /// (nothing would make them again) and dynamic ones (a list not yet
    /// reset) are not. The second answer is the slot's table stamp
    /// ([`seen_since`]): a texture a draw reads through a table every frame
    /// never asks for its host copy again, so its last use says nothing of
    /// that.
    pub(crate) fn slots_showing(
        &self,
        raws: &std::collections::HashSet<usize>,
        frame: u64,
        cutoff: u64,
    ) -> Vec<(u32, usize, u64, bool, bool, bool)> {
        self.kept
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| {
                let raw_hint = self.kept_raw[i].load(std::sync::atomic::Ordering::Acquire);
                if raw_hint == 0 || !raws.contains(&raw_hint) {
                    return None;
                }
                let i = i as u32;
                let (raw, key) = {
                    let r = slot.lock().unwrap_or_else(|e| e.into_inner());
                    let raw = windows::core::Interface::as_raw(r.as_ref()?) as usize;
                    if !raws.contains(&raw) {
                        return None;
                    }
                    // A concurrent write may still be in progress. The
                    // commit checks both fields under the Made lock. A
                    // dynamic slot (past `count`) has no `Made` key: it is
                    // still reported (with key 0), so that the texture it
                    // shows stays blocked as before.
                    (raw, self.made.get(i).unwrap_or(0))
                };
                let title = i < self.count && !self.sampler;
                let ok = title && tabled_out() && self.tabled_stamp(i) != 0;
                Some((i, raw, key, ok, seen_since(self.tabled_stamp(i), cutoff, frame), title && !ok))
            })
            .collect()
    }

    /// [`HostHeap::slots_showing`] again for one slot found there, when the
    /// look ran a while ago (`crate::resource` slot eviction aside,
    /// `VICTORY_SLOT_EVICT_ASIDE`; memory stack by skornuta,
    /// skornuta/victory-memory-stack 57fb136, GPL-3.0): it still keeps the
    /// host texture `raw`, no draw's table showed it after frame `cutoff`,
    /// and it is still of the kind it was found to be: a title slot a draw
    /// makes again by itself, or (`indexed`) one shaders pick by index.
    pub(crate) fn slot_still_evictable(&self, slot: &super::EvictionSlot, raw: usize, frame: u64, cutoff: u64) -> bool {
        let index = slot.index;
        let title = index < self.count && !self.sampler;
        let stamp = self.tabled_stamp(index);
        let ok = title && tabled_out() && stamp != 0;
        self.id == slot.heap_id && self.made.get(index) == Some(slot.key) && self.raw_in(index) == Some(raw)
            && !seen_since(stamp, cutoff, frame) && if slot.indexed { title && !ok } else { ok }
    }

    /// Title slot `index`, picked by index, was put back to null by slot
    /// eviction and a shader has read it since (`crate::sampled`): it is
    /// queued as a title write now is, so that the pass over textures
    /// picked by index makes its texture and the slot again.
    pub(crate) fn texture_slot_sampled_again(&self, index: u32) {
        let frame = crate::frame::current();
        self.bump_slot_state(index, true);
        self.queue(super::queue_site::WRITE).written(index, frame, 0, false);
    }

    #[cfg(test)]
    pub(crate) fn lock_made_for_test(&self, index: u32) -> std::sync::MutexGuard<'_, ()> {
        self.made.lock(index)
    }

    /// Title slot `index` goes back to null at once, its host copy about to
    /// be let go by `crate::resource::slot_evict` (memory stack by skornuta,
    /// skornuta/victory-memory-stack 57fb136, GPL-3.0): as
    /// [`HostHeap::texture_slot_gone`] without its wait, for the copy is
    /// there and goes now. True if the slot was reset. `None` if another
    /// thread holds the slot's lock or the slot no longer matches the plan.
    ///
    /// Not waited for: the caller holds the table of textures
    /// (`crate::resource::textures`), and a thread making a slot takes that
    /// table under the slot's lock (`mirror_inner` -> `begun_before` ->
    /// `texture_at` -> `hand_out_resource`). Waiting here, the two waited for
    /// each other for ever: an RTX 5070 Ti froze in a drive three minutes in,
    /// twice (2026-11-28, `VICTORY_SAMPLED_EVICT=1`; the stacks of the second
    /// had `victory-submit` here and `victory-views-1` in `hand_out_resource`).
    /// A slot being made is in use, so it is not one to let go.
    pub(crate) fn texture_slot_evicted(&self, slot: &super::EvictionSlot, raw: usize) -> Option<bool> {
        if self.id != slot.heap_id {
            return None;
        }
        let index = slot.index;
        let _made = self.made.try_lock(index)?;
        let key = self.made.get(index).unwrap_or(0);
        if key == 0 {
            // make_again can invalidate the key while retaining the old view.
            return (self.raw_in(index) != Some(raw)).then_some(false);
        }
        if key != slot.key || self.raw_in(index) != Some(raw) {
            return None;
        }
        // (A wait of `texture_slot_gone` begun for this slot is over.)
        self.texture_slot_here(index);
        self.unmake(index);
        Some(true)
    }

    /// [`HostHeap::texture_slot_evicted`] by index alone, for dead render
    /// targets' slots (`evict_dead_rt_slots`).
    /// When `expected_raw` is `Some(raw)`, the slot is only unmade if it still
    /// holds that exact `ID3D12Resource` pointer, preventing eviction of a new
    /// texture that concurrently reused the descriptor slot.
    pub(crate) fn texture_slot_evicted_raw(&self, index: u32, expected_raw: Option<usize>) -> Option<bool> {
        let _made = self.made.try_lock(index)?;
        if self.made.get(index).is_none_or(|key| key == 0) {
            return Some(false);
        }
        if let Some(expected) = expected_raw {
            let matches = self.kept.get(index as usize).is_some_and(|slot| {
                let r = slot.lock().unwrap_or_else(|e| e.into_inner());
                r.as_ref().map(|res| windows::core::Interface::as_raw(res) as usize) == Some(expected)
            });
            if !matches {
                return Some(false);
            }
        }
        // (A wait of `texture_slot_gone` begun for this slot is over.)
        self.texture_slot_here(index);
        self.unmake(index);
        Some(true)
    }

    /// The memory of the texture title slot `index` views is there (again):
    /// see [`HostHeap::texture_slot_gone`].
    pub(crate) fn texture_slot_here(&self, index: u32) {
        let mut away = self.away.lock().unwrap_or_else(|e| e.into_inner());
        if !away.is_empty() {
            away.remove(&index);
        }
    }

    /// Makes host slot `index` null again, as it is before its view is
    /// made: a null view of the kind it held. Under its lock ([`Made`]).
    fn unmake(&self, index: u32) {
        self.quick_is(index, 0);
        let Some(key) = self.made.get(index) else {
            return;
        };
        self.made.set(index, 0);
        if key == 0 {
            return;
        }
        let kept = match view_at(key as u32, (key >> 32) as u32) {
            Some(view) => neutral_for(&view, self.at(index)),
            None => {
                null_view(self.at(index));
                None
            }
        };
        self.put(index);
        self.clear_twin(index);
        self.write_stride(index, 0);
        self.keep(index, kept);
    }

    /// [`HostHeap::unmake`], but the slot shows the neutral texture (a 2D
    /// texture's or an array's; else a null view of its kind): what the pass
    /// shows while a texture's first upload runs, not black. Under its lock.
    fn unmake_neutral(&self, index: u32) {
        self.quick_is(index, 0);
        let Some(key) = self.made.get(index) else {
            return;
        };
        self.made.set(index, 0);
        if key == 0 {
            return;
        }
        let kept = match view_at(key as u32, (key >> 32) as u32) {
            Some(view) => neutral_for(&view, self.at(index)),
            None => {
                null_view(self.at(index));
                None
            }
        };
        self.put(index);
        self.clear_twin(index);
        self.write_stride(index, 0);
        self.keep(index, kept);
    }

    /// The slots [`HostHeap::note_buffer`] found stale for slot `index`, with
    /// what they were made from then, become null. None of their locks is
    /// held here; one made from another record meanwhile is left as it is.
    fn unmake_stale(&self, index: u32, stale: Vec<(u32, u64)>) {
        for (slot, key) in stale {
            if slot == index || key == 0 {
                continue;
            }
            let _made = self.made.lock(slot);
            if self.made.get(slot) == Some(key) {
                self.unmake(slot);
            }
        }
    }

    /// Title slot `index` is a table's ([`HostHeap::tabled`]). `read`: a
    /// draw read it through the table and brought what it views up to
    /// date, so the slot leaves the queue of textures picked by index; the
    /// caller makes the host slot in place ([`HostHeap::mirror`]), as the
    /// pass would have, for a shader that picks it by index all the same.
    pub(crate) fn texture_slot_tabled(&self, index: u32, read: bool) {
        self.tabled_in(index, read, crate::frame::current());
    }

    /// [`HostHeap::texture_slot_tabled`] in frame `frame`.
    fn tabled_in(&self, index: u32, read: bool, frame: u64) {
        self.tabled_in_as(index, read, frame, tabled_reread());
    }

    /// [`HostHeap::tabled_in`], with [`tabled_reread`] as `reread` says.
    fn tabled_in_as(&self, index: u32, read: bool, frame: u64, reread: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        let Some(stamp) = self.tabled.get(index as usize) else {
            return;
        };
        let now = (frame as u32).wrapping_add(1) & !TABLED_READ;
        let old = stamp.load(Relaxed);
        if !read {
            if old & !TABLED_READ != now {
                stamp.store(now, Relaxed);
            }
            return;
        }
        // Once per slot and frame: tables are read by every draw.
        if old != now | TABLED_READ {
            stamp.store(now | TABLED_READ, Relaxed);
            if tabled_out() {
                if self.slot_state_keeps(index) {
                    self.bump_slot_state(index, false);
                }
                // Not in the queue: nothing to take out.
                if self.queued(index) == Some(false) {
                    not_taken(super::queue_site::TABLE);
                    return;
                }
                let mut textures = self.queue(super::queue_site::TABLE);
                if textures.take_out(index) {
                    TABLED_WRITES[1].fetch_add(1, Relaxed);
                }
            }
        } else if tabled_out() && reread {
            if self.slot_state_keeps(index) {
                self.bump_slot_state(index, false);
            }
            if self.queued(index) == Some(true) {
                // Read again in the frame of its first read, and queued since
                // that read (the title wrote it again, due `TABLED_GRACE` frames
                // on): this draw brought it up to date too. Asked by the marks
                // alone (without them, every read would take the lock).
                let mut textures = self.queue(super::queue_site::TABLE);
                if textures.take_out(index) {
                    TABLED_WRITES[1].fetch_add(1, Relaxed);
                    TABLED_WRITES[2].fetch_add(1, Relaxed);
                }
            }
        }
    }

    /// Whether title slot `index` is in the queue of textures picked by
    /// index, by its marks ([`QueueMarks`]; false if they are not used).
    pub(crate) fn texture_slot_queued(&self, index: u32) -> bool {
        self.queued(index) == Some(true)
    }

    /// Whether title slot `index` was a table's within the last
    /// [`TABLED_FRAMES`] frames before `frame` (never, if such slots are
    /// to be queued as any other).
    fn tabled_lately(&self, index: u32, frame: u64) -> bool {
        let stamp = self.tabled_stamp(index) & !TABLED_READ;
        let now = (frame as u32).wrapping_add(1) & !TABLED_READ;
        tabled_out() && stamp != 0 && u64::from(now.wrapping_sub(stamp)) <= TABLED_FRAMES
    }

    /// What `tabled` holds for title slot `index`; 0: never a table's.
    fn tabled_stamp(&self, index: u32) -> u32 {
        self.tabled
            .get(index as usize)
            .map_or(0, |s| s.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// The queue's part of a write of title slot `index` in `frame`:
    /// `texture`, whether it now holds a view of a texture the title may
    /// fill; `seen` as for [`HostHeap::note_buffer`].
    #[cfg(test)]
    fn queue_texture(&self, index: u32, texture: bool, seen: bool, frame: u64) {
        self.queue_texture_inner(index, texture, seen, frame, None);
    }

    fn slot_state_keeps(&self, index: u32) -> bool {
        self.slot_state
            .get(index as usize)
            .is_some_and(|a| a.load(std::sync::atomic::Ordering::Acquire) & 1 != 0)
    }

    fn bump_slot_state(&self, index: u32, keeps: bool) -> u32 {
        let Some(atom) = self.slot_state.get(index as usize) else {
            return u32::from(keeps);
        };
        let mut prev = atom.load(std::sync::atomic::Ordering::Relaxed);
        loop {
            let next = (prev.wrapping_add(2) & !1) | u32::from(keeps);
            match atom.compare_exchange_weak(
                prev,
                next,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::Relaxed,
            ) {
                Ok(_) => {
                    // Pairs with `QueueBatch::apply`'s `SeqCst` fence so Dekker ordering holds
                    // against `QueueMarks` `Release`/`Acquire` accesses under the mutex.
                    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
                    return next;
                }
                Err(cur) => prev = cur,
            }
        }
    }

    fn queue_texture_inner(
        &self,
        index: u32,
        texture: bool,
        seen: bool,
        frame: u64,
        mut batch: Option<&mut QueueBatch>,
    ) {
        // If `batch` already buffers an earlier op for `index`, flush first so
        // `self.marks` and `self.queued` reflect that prior op before we decide.
        if let Some(batch) = batch.as_deref_mut()
            && batch.has_slot(index)
        {
            batch.flush(self);
        }
        let stamp = if tabled_out() { self.tabled_stamp(index) } else { 0 };
        let now = (frame as u32).wrapping_add(1) & !TABLED_READ;
        // A table's slot lately: the draw that reads it uploads its
        // texture, so its write waits for that draw.
        let lately = stamp != 0 && u64::from(now.wrapping_sub(stamp & !TABLED_READ)) <= TABLED_FRAMES;
        // Made now by a draw of this frame that read it through a table:
        // up to date.
        let read_now = seen && stamp == now | TABLED_READ;
        let keeps = texture && !read_now;
        // Nothing changes when a slot made (not written) is one the queue
        // holds: it stays as it is (`TextureQueue::written`); or when the
        // slot is to leave a queue that does not hold it. (A write always
        // changes the queue.)
        let unchanged_if_queued = match (keeps, seen) {
            (true, true) => Some(true),
            (true, false) => None,
            (false, _) => Some(false),
        };
        let slot_keeps_matches = self
            .slot_state
            .get(index as usize)
            .is_none_or(|a| (a.load(std::sync::atomic::Ordering::Acquire) & 1 != 0) == keeps);
        if slot_keeps_matches && unchanged_if_queued.is_some() && self.queued(index) == unchanged_if_queued {
            not_taken(super::queue_site::WRITE);
            return;
        }
        let state = self.bump_slot_state(index, keeps);
        if unchanged_if_queued.is_some() && self.queued(index) == unchanged_if_queued {
            not_taken(super::queue_site::WRITE);
            return;
        }
        if let Some(batch) = batch {
            if keeps {
                let due = if lately && !seen {
                    TABLED_WRITES[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    frame + TABLED_GRACE
                } else {
                    0
                };
                batch.push(self, QueueOp::Write { index, state, frame, due, seen });
                return;
            }
            // Capture the write number under the slot's `Made` lock so a
            // deferred removal can never clobber a newer concurrent write.
            match self.texture_slot_write(index) {
                Some(0) => {
                    not_taken(super::queue_site::WRITE);
                    return;
                }
                Some(write) => {
                    batch.push(self, QueueOp::RemoveIf { index, state, write, frame });
                    return;
                }
                None => {}
            }
        }
        let mut textures = self.queue(super::queue_site::WRITE);
        if keeps {
            let due = if lately && !seen {
                TABLED_WRITES[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                frame + TABLED_GRACE
            } else {
                0
            };
            textures.written(index, frame, due, seen);
        } else {
            textures.remove(index);
        }
    }

    /// Title slot `index` lies in a table a draw reads or had made afresh:
    /// what it holds is the draw's to make ([`HostHeap::copied_tabled`]).
    pub(crate) fn slot_tabled(&self, index: u32) {
        self.tabled_in(index, false, crate::frame::current());
    }

    /// The title slots that hold buffer views.
    pub(crate) fn buffer_slots(&self) -> Vec<u32> {
        self.buffers.all(|_| true)
    }

    /// Of [`HostHeap::buffer_slots`], those of one of `parts` parts: every
    /// slot is in the same part each time.
    pub(crate) fn buffer_slots_of(&self, part: u32, parts: u32) -> Vec<u32> {
        if crate::asked_for!("VICTORY_RYZEN_PREP") {
            self.buffers.partition(part, parts)
        } else {
            self.buffers.all(|slot| slot % parts == part)
        }
    }

    /// [`HostHeap::mirror`] for a draw, asked by the heap's buffer-view
    /// pass. With `VICTORY_HEAP_LOOK_QUIET=1` what it finds does not put the
    /// slot back in the written set, which would have the next pass look at
    /// it again for nothing (a title write leaves a buffer slot for later,
    /// and the pass's own look makes it).
    #[allow(dead_code)]
    pub(crate) fn mirror_for_pass(&self, index: u32, handle: u64) -> Option<View> {
        if !crate::asked_for!("VICTORY_HEAP_LOOK_QUIET") {
            return self.mirror(index, handle, true);
        }
        FOR_PASS.set(true);
        let view = self.mirror(index, handle, true);
        FOR_PASS.set(false);
        view
    }

    /// The title slots whose buffer view was written, or went, since the
    /// last call.
    pub(crate) fn buffer_changes(&self) -> Vec<u32> {
        self.changed.take()
    }

    /// Records what title slot `index` now holds for shaders that pick
    /// buffers from the heap: its element stride in the table, and whether
    /// it is a buffer view at all.
    /// `seen`: the slot was not written now, a draw or a pass made its
    /// host slot from what it held.
    /// Returns the title slots whose placed texture view the write made
    /// stale ([`Spans`]), each with the record its host slot is made from:
    /// out of the queue of textures already, their host slots are the
    /// caller's to make null when it has let go of its own slot's lock
    /// ([`HostHeap::unmake_stale`]).
    fn note_buffer(&self, index: u32, view: Option<&View>, seen: bool) -> Vec<(u32, u64)> {
        self.note_buffer_inner(index, view, seen, None)
    }

    fn note_buffer_inner(
        &self,
        index: u32,
        view: Option<&View>,
        seen: bool,
        batch: Option<&mut QueueBatch>,
    ) -> Vec<(u32, u64)> {
        self.note_buffer_at(index, view, seen, crate::frame::current(), batch)
    }

    fn note_buffer_at(
        &self,
        index: u32,
        view: Option<&View>,
        seen: bool,
        frame: u64,
        mut batch: Option<&mut QueueBatch>,
    ) -> Vec<(u32, u64)> {
        if self.sampler {
            return Vec::new();
        }
        // Measured for the texture side of the same gap (textures a shader
        // picks by a computed index are neither made, if placed, nor
        // uploaded): slots written with a placed texture view, and with a
        // view of a texture object.
        let texture = match view {
            Some(View::Placed(false, resource, _)) if resource[0] != 1 => {
                PLACED_TEXTURE_SLOTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                true
            }
            Some(View::Shader(r, _)) if crate::resource::buffer_bytes(*r as crate::object::This).is_none() => {
                OBJECT_TEXTURE_SLOTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                // A texture the host renders to or writes: nothing for the
                // pass to bring up to date ([`queue_host_textures`]).
                queue_host_textures() || crate::resource::title_fills(*r as crate::object::This) || {
                    host_texture_left_out();
                    false
                }
            }
            _ => false,
        };
        self.queue_texture_inner(index, texture, seen, frame, batch.as_deref_mut());
        // The memory a placed texture view describes. Not for a slot
        // tables read (thousands of writes a frame, each read by its
        // draw): no pass looks at it, and the same texture's view in a
        // slot shaders pick by index says what it says.
        let placed_view = match view {
            Some(View::Placed(false, resource, desc))
                if resource[0] != 1 && !self.tabled_lately(index, frame) =>
            {
                // (And the level the view starts at: word 4 of a texture
                // view's description, after format, dimension, mapping
                // and a pad.)
                let at = u64::from(desc[10]) | u64::from(desc[11]) << 32;
                let held = crate::resource::placed_bytes_from(resource, crate::resource::first_mip(desc));
                Some((resource, at, desc[4], held.map_or(u64::MAX, |held| at.saturating_add(held))))
            }
            _ => None,
        };
        // (Under the slot's lock, as every write of it: whether it is in
        // `spanned` changes only here.)
        let in_spans = |index: u32| {
            let bit = 1u64 << (index % 64);
            self.spanned.0.get(index as usize / 64).is_none_or(|w| w.load(std::sync::atomic::Ordering::Acquire) & bit != 0)
        };
        let stale = if placed_view.is_none() && !in_spans(index) && spans_quick() {
            SPANS_QUICK[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Vec::new()
        } else {
            use std::sync::atomic::Ordering::Relaxed;
            SPANS_QUICK[1].fetch_add(1, Relaxed);
            let mut placed = self.placed.lock().unwrap_or_else(|e| e.into_inner());
            let span = placed_view.and_then(|(resource, start, first, held)| {
                Some((start, start.saturating_add(placed.bytes(resource)?), first, held))
            });
            match span {
                Some((start, end, first, held)) => {
                    SPANNED[0].fetch_min(start, Relaxed);
                    SPANNED[1].fetch_max(end, Relaxed);
                    placed.rule = stale_rule();
                    self.spanned.put(index);
                    let stale = placed.note(index, start, end, !seen);
                    placed.shows(index, first, held);
                    // (Under the lock of `placed`: a later write of one of
                    // them comes by here before it makes the slot.)
                    stale.into_iter().map(|slot| (slot, self.made.get(slot).unwrap_or(0))).collect()
                }
                None => {
                    placed.forget(index);
                    self.spanned.remove(index);
                    Vec::new()
                }
            }
        };
        if !stale.is_empty() {
            // Flush any buffered writes from this batch before checking marks
            // and removing stale slots, so an earlier write in the same batch
            // cannot resurrect a stale slot after this removal.
            if let Some(batch) = batch {
                batch.flush(self);
            }
            STALE[0].fetch_add(stale.len() as u64, std::sync::atomic::Ordering::Relaxed);
            for &(slot, _) in &stale {
                if self.slot_state_keeps(slot) {
                    self.bump_slot_state(slot, false);
                }
            }
            // Only the ones the queue may hold.
            let queued: Vec<u32> = stale.iter().map(|&(slot, _)| slot).filter(|&slot| self.queued(slot) != Some(false)).collect();
            if queued.is_empty() {
                not_taken(super::queue_site::STALE);
            } else {
                let mut textures = self.queue(super::queue_site::STALE);
                for slot in queued {
                    textures.remove(slot);
                }
            }
        }
        let (stride, kind) = view.map_or((None, 0), view_stride_and_kind);
        self.write_stride(index, stride.unwrap_or(0) | kind);
        let was = if stride.is_some() {
            self.buffers.put(index);
            true
        } else {
            self.buffers.remove(index)
        };
        if was && !FOR_PASS.get() {
            self.changed.put(index);
        }
        stale
    }

    /// Writes `word` (stride | format kind) for view-heap slot `index` into
    /// the host's [`victory_shader::emit::SLOT_STRIDES`] table.
    #[inline]
    fn write_stride(&self, index: u32, word: u32) {
        if let Some((_, _, data)) = &self.strides
            && index < victory_shader::emit::SLOT_STRIDES_COUNT
        {
            // SAFETY: inside the mapping; shaders read it while we write (a
            // single aligned dword: either value is one the slot had, and
            // dynamic slots are exclusively owned until submission finishes).
            unsafe { (*data as *mut u32).add(index as usize).write_volatile(word) };
        }
    }

    /// Publishes the address from the guest record even when its D3D12 view
    /// has no backing resource (an acceleration structure). Under the slot lock.
    fn write_view_address(&self, index: u32, address: u64) {
        let Some((_, _, data)) = &self.strides else { return };
        if index >= self.count {
            return;
        }
        if address != 0 {
            self.addressed.put(index);
        } else if !self.addressed.remove(index) {
            return;
        }
        // SAFETY: mirror callers bound index to the title slots. The header
        // and entries are aligned u64s. The final null entry is never written.
        unsafe {
            if self.strides_wb {
                let table = (*data as *const u8).add(VIEW_ADDRESSES_OFFSET as usize).cast::<std::sync::atomic::AtomicU64>();
                (*table.add(index as usize + 1)).store(address, Ordering::Release);
            } else {
                let table = (*data as *mut u8).add(VIEW_ADDRESSES_OFFSET as usize).cast::<u64>();
                table.add(index as usize + 1).write_volatile(address);
            }
        }
    }

    /// A raw CPU copy can change the guest address before a draw needs the
    /// physical descriptor. Re-read the current record under the slot lock.
    #[cfg(test)]
    pub(super) fn copied_view_address(&self, index: u32, handle: u64) {
        let _held = self.made.lock(index);
        let mut record = [[0; 4]; 3];
        let (key, address) = if crate::host::read_into(handle as *const u8, record.as_flattened_mut())
            && let [VIEW_TAG, i, generation] = record.map(u32::from_le_bytes)
        {
            let address = if self.strides.is_some() && index < self.count {
                super::view_address_at(i, generation)
            } else {
                0
            };
            (u64::from(generation) << 32 | u64::from(i), address)
        } else {
            (0, 0)
        };
        if let Some(quick) = self.quick.get(index as usize) {
            let cur = quick.load(Ordering::Acquire);
            if cur != 0 && cur != key {
                quick.store(0, Ordering::Release);
            }
        }
        self.write_view_address(index, address);
    }

    pub(super) fn copied_view_address_sync(&self, index: u32, handle: u64, seen: [u32; 3], in_place: bool) {
        let seen_key = u64::from(seen[2]) << 32 | u64::from(seen[1]);
        let has_table = self.strides.is_some() && index < self.count;
        let quick_stale = self.quick.get(index as usize).is_some_and(|q| {
            let cur = q.load(Ordering::Acquire);
            cur != 0 && cur != seen_key
        });
        let seen_addr = if has_table {
            super::view_address_at(seen[1], seen[2])
        } else {
            0
        };
        // Non-addressable views (e.g. placed textures) with no stale quick key
        // and no previously published address need no lock or re-read.
        // On write-back metadata memory, unchanged addresses also skip the lock.
        if !quick_stale {
            if seen_addr == 0 && !self.addressed.contains(index) {
                return;
            }
            if self.strides_wb
                && let Some((_, _, data)) = &self.strides
                && index < self.count
            {
                // SAFETY: aligned u64 slot inside write-back mapped strides table.
                let cur = unsafe {
                    let table = (*data as *const u8).add(VIEW_ADDRESSES_OFFSET as usize).cast::<std::sync::atomic::AtomicU64>();
                    (*table.add(index as usize + 1)).load(Ordering::Acquire)
                };
                if cur == seen_addr && (seen_addr == 0 || self.addressed.contains(index)) {
                    return;
                }
            }
        }
        let _held = self.made.lock(index);
        let mut record = [[0u8; 4]; 3];
        let read_ok = if in_place && crate::safecopy::on() {
            // SAFETY: 12 writable stack bytes; `safecopy::copy` handles unmapped pages cleanly.
            unsafe { crate::safecopy::copy(record.as_mut_ptr().cast::<u8>(), handle as *const u8, 12) }
        } else {
            crate::host::read_into(handle as *const u8, record.as_flattened_mut())
        };
        let (key, address) = if read_ok && let [VIEW_TAG, i, generation] = record.map(u32::from_le_bytes) {
            let address = if !has_table {
                0
            } else if [VIEW_TAG, i, generation] == seen && (generation >> super::KIND_SHIFT) != 0 {
                seen_addr
            } else {
                super::view_address_at(i, generation)
            };
            (u64::from(generation) << 32 | u64::from(i), address)
        } else {
            (0, 0)
        };
        if let Some(quick) = self.quick.get(index as usize) {
            let cur = quick.load(Ordering::Acquire);
            if cur != 0 && cur != key {
                quick.store(0, Ordering::Release);
            }
        }
        self.write_view_address(index, address);
    }

    /// Identity of this host heap instance (see [`release`]).
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// Gives back `n` dynamic slots from `first` (an index [`dynamic`]
    /// returned), only if `id` matches this host heap. Retires the resources
    /// the slots were keeping when their recorded commands cannot run again.
    ///
    /// [`dynamic`]: HostHeap::dynamic
    pub(crate) fn release(&self, id: u64, first: u32, n: u32, retire_resources: bool) {
        if id != self.id {
            return;
        }
        let Some(at) = first.checked_sub(self.count) else {
            return;
        };
        let mut retired = Vec::new();
        {
            let mut slots = self.next.lock().unwrap_or_else(|e| e.into_inner());
            if retire_resources {
                self.take_kept(&slots, at, n, &mut retired);
            }
            slots.release(at, n);
            self.free.store(slots.free(), std::sync::atomic::Ordering::Relaxed);
        }
        // Use the normal submission retirement path with the slot locks
        // and allocator lock released.
        for resource in retired {
            crate::host::retire_resource(resource);
        }
    }

    /// Takes the resources the taken dynamic slots `at..at + n` keep into
    /// `retired`, before another allocation can publish a new one in them.
    fn take_kept(&self, slots: &DynamicSlots, at: u32, n: u32, retired: &mut Vec<ID3D12Resource>) {
        for slot in at..at.saturating_add(n).min(self.dynamic) {
            let idx = (self.count + slot) as usize;
            if slots.is_taken(slot) == Some(true)
                && self.kept_raw.get(idx).is_some_and(|r| r.load(std::sync::atomic::Ordering::Acquire) != 0)
                && let Some(kept) = self.kept.get(idx)
            {
                let taken = {
                    let mut guard = kept.lock().unwrap_or_else(|e| e.into_inner());
                    let res = guard.take();
                    self.kept_raw[idx].store(0, std::sync::atomic::Ordering::Release);
                    res
                };
                if let Some(resource) = taken {
                    retired.push(resource);
                }
            }
        }
    }

    /// Gives back a batch of `(first, n)` dynamic slot ranges belonging to
    /// `id` under a single lock acquisition, retiring what they keep as
    /// [`HostHeap::release`] does.
    pub(crate) fn release_batch(&self, id: u64, ranges: impl IntoIterator<Item = (u32, u32)>, retire_resources: bool) {
        if id != self.id {
            return;
        }
        let base = self.count;
        let ranges = ranges.into_iter().filter_map(|(first, n)| Some((first.checked_sub(base)?, n)));
        let mut retired = Vec::new();
        {
            let mut slots = self.next.lock().unwrap_or_else(|e| e.into_inner());
            if retire_resources {
                let ranges: Vec<(u32, u32)> = ranges.collect();
                for &(at, n) in &ranges {
                    self.take_kept(&slots, at, n, &mut retired);
                }
                slots.release_batch(ranges);
            } else {
                slots.release_batch(ranges);
            }
            self.free.store(slots.free(), std::sync::atomic::Ordering::Relaxed);
        }
        for resource in retired {
            crate::host::retire_resource(resource);
        }
    }

    /// Number of currently free dynamic slots (for tests).
    #[cfg(test)]
    pub(crate) fn free_dynamic(&self) -> u32 {
        self.free.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Makes slot `index` (a dynamic one) from `view`; a null view if the
    /// host cannot.
    pub(crate) fn make_at(&self, index: u32, view: &View) {
        let kept = make_twinned(view, self.at(index), self.twin(index));
        let stand_in = if kept.is_none() {
            neutral_for(view, self.at(index))
        } else {
            None
        };
        self.put(index);
        self.twin_made(index, kept.is_some() && twinned(view));
        self.write_stride(index, if kept.is_some() { view_stride_word(view) } else { 0 });
        self.keep(index, kept.flatten().or(stand_in));
    }

    /// Makes slot `index` (a dynamic one) the view the record `words` names,
    /// from this thread's descriptor of it if the recording `recording` has
    /// made one, else as [`HostHeap::make_at`] does, and keeps that
    /// ([`ListViews`]). What is known of the record in this recording;
    /// `None` (the slot is not made): not a view kept so.
    pub(crate) fn make_listed(&self, recording: u64, words: [u32; 3], index: u32) -> Option<Listed> {
        if self.sampler {
            return None;
        }
        LIST_VIEWS.with(|views| {
            let mut views = views.borrow_mut();
            if views.is_none() {
                *views = Some(ListViews::new()?);
            }
            let views = views.as_mut()?;
            if views.recording != recording {
                views.recording = recording;
                views.made.clear();
            }
            let twins = self.twins.get(index as usize).is_some();
            let emit = |made: &ListView, views: &ListViews| -> Listed {
                self.copy_from(index, views.slot(made.at));
                if made.twin && twins {
                    self.copy_from(self.raw + index, views.slot(made.at + 1));
                    self.twins[index as usize].store(true, std::sync::atomic::Ordering::Relaxed);
                } else {
                    self.clear_twin(index);
                }
                self.write_stride(index, made.stride_word);
                self.keep_ref(index, made.kept.as_ref());
                made.listed
            };
            if let Some(made) = views.made.get(&words) {
                return Some(emit(made, views));
            }
            let view = super::view_at(words[1], words[2])?;
            let at = 2 * views.made.len() as u32;
            // (A constant buffer's bytes are copied for each draw; the host
            // structure of a ray-tracing structure's view may change with a
            // build in the same list.)
            if at >= ListViews::SLOTS
                || matches!(view, View::Constant(..))
                || tlas_view_va(&view).is_some()
            {
                return None;
            }
            let twin = twinned(&view);
            let kept = make_twinned(&view, views.slot(at), Some(views.slot(at + 1)))?;
            let stride_word = view_stride_word(&view);
            let listed = Listed {
                kind: crate::draw::view_kind(&view),
                texture: is_texture_view(&view),
                ready: (0, 0, false),
                tabled: None,
            };
            let entry = ListView { view, at, twin, stride_word, kept, listed };
            let result = emit(&entry, views);
            views.made.insert(words, entry);
            Some(result)
        })
    }

    /// As [`HostHeap::copy_to`], from the slot `from`, which the card does not
    /// see.
    fn copy_from(&self, to: u32, from: D3D12_CPU_DESCRIPTOR_HANDLE) {
        #[cfg(feature = "diagnostics")]
        if let Some(written) = self.written.get(to as usize) {
            written.store(crate::host::coarse_ms() as u32, std::sync::atomic::Ordering::Relaxed);
        }
        let Some(host) = host() else { return };
        // SAFETY: a slot of our heap, and one of this thread's heap.
        unsafe { host.device.CopyDescriptorsSimple(1, self.cpu(to), from, D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV) };
    }

    /// Makes slot `index` read nothing: a null view, or a plain sampler.
    pub(crate) fn make_null(&self, index: u32) {
        if self.sampler {
            self.null_sampler(index);
        } else {
            null_view(self.at(index));
            self.put(index);
            self.write_stride(index, 0);
        }
        self.clear_twin(index);
        self.keep(index, None);
    }

    /// Where the raw twin of slot `index` is made.
    fn twin(&self, index: u32) -> Option<D3D12_CPU_DESCRIPTOR_HANDLE> {
        (index < self.twins.len() as u32).then(|| staged(self.sampler, 1).unwrap_or_else(|| self.cpu(self.raw + index)))
    }

    /// The raw twin of slot `index` was made by this thread ([`make_twinned`]),
    /// or is a null view if it was not.
    fn twin_made(&self, index: u32, made: bool) {
        if !made {
            return self.clear_twin(index);
        }
        if let Some(shown) = self.twins.get(index as usize) {
            self.put_twin(index);
            shown.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// The raw twin of slot `index` is a null view again.
    fn clear_twin(&self, index: u32) {
        if let Some(made) = self.twins.get(index as usize)
            && made.swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            null_buffer_view(self.at(self.raw + index));
            self.put(self.raw + index);
        }
    }

    /// Slot `index` now views `resource` (or nothing of the host's).
    fn keep(&self, index: u32, resource: Option<ID3D12Resource>) {
        use windows::core::Interface;
        let idx = index as usize;
        let Some(slot) = self.kept.get(idx) else {
            return;
        };
        let want = resource.as_ref().map_or(0, |r| Interface::as_raw(r) as usize);
        if self.kept_raw[idx].load(std::sync::atomic::Ordering::Acquire) == want {
            return;
        }
        let old = {
            let mut slot = slot.lock().unwrap_or_else(|e| e.into_inner());
            // The same again: nothing to retire.
            if slot.as_ref().map_or(0, |r| Interface::as_raw(r) as usize) == want {
                return;
            }
            let prev = std::mem::replace(&mut *slot, resource);
            self.kept_raw[idx].store(want, std::sync::atomic::Ordering::Release);
            prev
        };
        // A running submission may still read the old resource through
        // this slot.
        if let Some(old) = old {
            crate::host::retire_resource(old);
        }
    }

    /// As [`HostHeap::keep`], borrowing `resource` so a slot that already
    /// holds the same COM object returns without cloning (`AddRef`/`Release`).
    fn keep_ref(&self, index: u32, resource: Option<&ID3D12Resource>) {
        use windows::core::Interface;
        let idx = index as usize;
        let Some(slot) = self.kept.get(idx) else {
            return;
        };
        let want = resource.map_or(0, |r| Interface::as_raw(r) as usize);
        if self.kept_raw[idx].load(std::sync::atomic::Ordering::Acquire) == want {
            return;
        }
        let old = {
            let mut slot = slot.lock().unwrap_or_else(|e| e.into_inner());
            // The same again: nothing to clone or retire.
            if slot.as_ref().map_or(0, |r| Interface::as_raw(r) as usize) == want {
                return;
            }
            let prev = std::mem::replace(&mut *slot, resource.cloned());
            self.kept_raw[idx].store(want, std::sync::atomic::Ordering::Release);
            prev
        };
        // A running submission may still read the old resource through
        // this slot.
        if let Some(old) = old {
            crate::host::retire_resource(old);
        }
    }

    /// What slot `index` views.
    fn kept_in(&self, index: u32) -> Option<ID3D12Resource> {
        self.kept.get(index as usize)?.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Makes slot `index` (a dynamic one) a raw buffer view of `len` bytes
    /// of `buffer` from byte `offset` (a multiple of 16): a root SRV with a
    /// size, whose reads past it return zeros instead of reaching whatever
    /// the host placed after the buffer.
    pub(crate) fn raw_at(&self, index: u32, buffer: &ID3D12Resource, offset: u64, len: u64) {
        let Some(host) = host() else { return };
        let Some(range) = raw_view_range(buffer, offset, len, &RAW_SRV_CUTS) else {
            self.null_raw_at(index);
            return;
        };
        let desc = D3D12_SHADER_RESOURCE_VIEW_DESC {
            Format: DXGI_FORMAT_R32_TYPELESS,
            ViewDimension: D3D12_SRV_DIMENSION_BUFFER,
            Shader4ComponentMapping: D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING,
            Anonymous: D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
                Buffer: D3D12_BUFFER_SRV {
                    FirstElement: range.first,
                    NumElements: range.elements,
                    StructureByteStride: 0,
                    Flags: D3D12_BUFFER_SRV_FLAG_RAW,
                },
            },
        };
        // SAFETY: a slot of our heap and a live buffer covering the range.
        unsafe {
            host.device
                .CreateShaderResourceView(buffer, Some(&desc), self.at(index))
        };
        self.put(index);
        // (Bound by its handle, not read by index.)
        self.clear_twin(index);
        self.write_stride(index, 1);
        self.keep_ref(index, Some(buffer));
    }

    /// Makes slot `index` (a dynamic one) a raw buffer view that reads
    /// zeros.
    pub(crate) fn null_raw_at(&self, index: u32) {
        null_buffer_view(self.at(index));
        self.put(index);
        self.clear_twin(index);
        self.write_stride(index, 0);
        self.keep(index, None);
    }

    /// Makes slot `index` (a dynamic one) a raw unordered access view of
    /// `len` bytes of `buffer` from byte `offset` (a multiple of 16): a
    /// root UAV with a size, whose accesses past it do nothing instead of
    /// reaching whatever the host placed after the buffer.
    pub(crate) fn raw_uav_at(&self, index: u32, buffer: &ID3D12Resource, offset: u64, len: u64) {
        let Some(host) = host() else { return };
        let Some(range) = raw_view_range(buffer, offset, len, &RAW_UAV_CUTS) else {
            self.null_raw_uav_at(index);
            return;
        };
        let desc = D3D12_UNORDERED_ACCESS_VIEW_DESC {
            Format: DXGI_FORMAT_R32_TYPELESS,
            ViewDimension: D3D12_UAV_DIMENSION_BUFFER,
            Anonymous: D3D12_UNORDERED_ACCESS_VIEW_DESC_0 {
                Buffer: D3D12_BUFFER_UAV {
                    FirstElement: range.first,
                    NumElements: range.elements,
                    StructureByteStride: 0,
                    CounterOffsetInBytes: 0,
                    Flags: D3D12_BUFFER_UAV_FLAG_RAW,
                },
            },
        };
        // SAFETY: a slot of our heap and a live buffer covering the range.
        unsafe {
            host.device.CreateUnorderedAccessView(
                buffer,
                None::<&ID3D12Resource>,
                Some(&desc),
                self.at(index),
            )
        };
        self.put(index);
        self.clear_twin(index);
        self.write_stride(index, 1);
        self.keep_ref(index, Some(buffer));
    }

    /// Makes slot `index` (a dynamic one) a raw unordered access view of
    /// nothing: reads give zeros, writes are dropped.
    pub(crate) fn null_raw_uav_at(&self, index: u32) {
        let Some(host) = host() else { return };
        let desc = D3D12_UNORDERED_ACCESS_VIEW_DESC {
            Format: DXGI_FORMAT_R32_TYPELESS,
            ViewDimension: D3D12_UAV_DIMENSION_BUFFER,
            Anonymous: D3D12_UNORDERED_ACCESS_VIEW_DESC_0 {
                Buffer: D3D12_BUFFER_UAV {
                    NumElements: 1,
                    Flags: D3D12_BUFFER_UAV_FLAG_RAW,
                    ..Default::default()
                },
            },
        };
        // SAFETY: a slot of our heap; a null resource is allowed with a desc.
        unsafe {
            host.device.CreateUnorderedAccessView(
                None::<&ID3D12Resource>,
                None::<&ID3D12Resource>,
                Some(&desc),
                self.at(index),
            )
        };
        self.put(index);
        self.clear_twin(index);
        self.write_stride(index, 0);
        self.keep(index, None);
    }

    /// The shader-visible handle of slot `index`.
    pub(crate) fn gpu_handle(&self, index: u32) -> D3D12_GPU_DESCRIPTOR_HANDLE {
        D3D12_GPU_DESCRIPTOR_HANDLE {
            ptr: self.gpu + u64::from(index) * u64::from(self.step),
        }
    }

    /// Makes slot `index` (a dynamic one) a constant buffer view of host
    /// memory, `size` bytes at `gpu` of `buffer`, which the slot holds.
    ///
    /// The list holds it too, until it is reset; the slot shows it until it
    /// is made again, and a shader that picks the slot by an index it
    /// computes from wrong data reads it through there. The list's scratch
    /// chunks go back to the pool and are freed past its limit: session n02
    /// lost the device to a page fault in the memory of three freed ones.
    /// `VICTORY_SLOT_HOLDS=0`: only the list holds it, as before.
    pub(crate) fn constant_at(&self, index: u32, buffer: &ID3D12Resource, gpu: u64, size: u32) {
        // SAFETY: a live buffer.
        let buffer_gpu = unsafe { buffer.GetGPUVirtualAddress() };
        self.constant_at_with_base(index, buffer, buffer_gpu, gpu, size);
    }

    /// Like [`HostHeap::constant_at`], reusing an already-fetched `buffer_gpu`
    /// base address across a batch of slots targeting the same buffer.
    pub(crate) fn constant_at_with_base(
        &self,
        index: u32,
        buffer: &ID3D12Resource,
        buffer_gpu: u64,
        gpu: u64,
        size: u32,
    ) {
        static HOLDS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let holds = *HOLDS.get_or_init(|| std::env::var_os("VICTORY_SLOT_HOLDS").is_none_or(|v| v != "0"));
        let Some(host) = host() else { return };
        let desc = D3D12_CONSTANT_BUFFER_VIEW_DESC {
            BufferLocation: gpu,
            SizeInBytes: constant_bytes(size),
        };
        // SAFETY: a slot of our heap; the memory is the caller's.
        unsafe {
            host.device
                .CreateConstantBufferView(Some(&desc), self.at(index))
        };
        self.put(index);
        // A program that reads it as raw bytes reads its twin.
        let twin = self.twin(index).filter(|_| desc.SizeInBytes > 0);
        if let Some(twin) = twin {
            let first = (gpu - buffer_gpu) / 4;
            let raw = D3D12_SHADER_RESOURCE_VIEW_DESC {
                Format: DXGI_FORMAT_R32_TYPELESS,
                ViewDimension: D3D12_SRV_DIMENSION_BUFFER,
                Shader4ComponentMapping: D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING,
                Anonymous: D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
                    Buffer: D3D12_BUFFER_SRV {
                        FirstElement: first,
                        NumElements: desc.SizeInBytes / 4,
                        StructureByteStride: 0,
                        Flags: D3D12_BUFFER_SRV_FLAG_RAW,
                    },
                },
            };
            // SAFETY: as above, and a slot of our heaps.
            unsafe { host.device.CreateShaderResourceView(buffer, Some(&raw), twin) };
        }
        self.twin_made(index, twin.is_some());
        self.write_stride(index, 0);
        // After the descriptor: what it showed is let go when nothing shows
        // it any more.
        self.keep_ref(index, holds.then_some(buffer));
    }

    /// Renderer port 5 (`crate::port_cbv`): makes slot `index` (a dynamic
    /// one) show the constant buffer of `size` bytes at `gpu` of `buffer`
    /// (title memory in place) with nothing copied: its raw twin a raw view
    /// of those bytes, which translated shaders read; the slot itself a
    /// constant buffer view of them where that can be (on 256 bytes), else a
    /// null one. Whether the twin was made (`false`: the caller copies the
    /// bytes as before).
    pub(crate) fn constant_raw_at(&self, index: u32, buffer: &ID3D12Resource, gpu: u64, size: u32) -> bool {
        let Some(host) = host() else { return false };
        let Some(twin) = self.twin(index) else { return false };
        // SAFETY: a live buffer.
        let (base, width) = unsafe { (buffer.GetGPUVirtualAddress(), buffer.GetDesc().Width) };
        let Some((cbv, Some(raw))) = constant_descs(base, width, gpu, size) else {
            return false;
        };
        // SAFETY: slots of our heaps; the ranges lie in the live buffer (a
        // zero location makes a null constant buffer view).
        unsafe {
            host.device.CreateConstantBufferView(Some(&cbv), self.at(index));
            host.device.CreateShaderResourceView(buffer, Some(&raw), twin);
        }
        self.put(index);
        self.twin_made(index, true);
        self.write_stride(index, 0);
        self.keep(index, Some(buffer.clone()));
        true
    }

    /// Where a descriptor for slot `index` is made, then [`HostHeap::put`]:
    /// a slot of this thread's in a heap the card does not see
    /// ([`staged`]), or the slot itself.
    fn at(&self, index: u32) -> D3D12_CPU_DESCRIPTOR_HANDLE {
        staged(self.sampler, 0).unwrap_or_else(|| self.cpu(index))
    }

    /// The descriptor this thread made last ([`HostHeap::at`]) goes to slot
    /// `index`.
    fn put(&self, index: u32) {
        self.copy_to(index, 0);
    }

    /// The raw twin this thread made last goes to that of slot `index`.
    fn put_twin(&self, index: u32) {
        if self.twin(index).is_some() {
            self.copy_to(self.raw + index, 1);
        }
    }

    fn copy_to(&self, to: u32, which: u32) {
        #[cfg(feature = "diagnostics")]
        if let Some(written) = self.written.get(to as usize) {
            written.store(crate::host::coarse_ms() as u32, std::sync::atomic::Ordering::Relaxed);
        }
        let (Some(from), Some(host)) = (staged(self.sampler, which), host()) else {
            return; // made in place
        };
        let kind = if self.sampler {
            D3D12_DESCRIPTOR_HEAP_TYPE_SAMPLER
        } else {
            D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV
        };
        // SAFETY: a slot of our heap, and one of this thread's heap slots.
        unsafe { host.device.CopyDescriptorsSimple(1, self.cpu(to), from, kind) };
    }

    fn cpu(&self, index: u32) -> D3D12_CPU_DESCRIPTOR_HANDLE {
        // Lists already sent read the slot as it is: new memory a view
        // could show is waited for first (`VICTORY_RESIDENT_LATER`).
        crate::host::settle();
        D3D12_CPU_DESCRIPTOR_HANDLE {
            ptr: self.cpu + index as usize * self.step as usize,
        }
    }

    /// The records last seen of the title's heap, `step` bytes each, held for
    /// threads that compare what they read of its changed pages beside one
    /// another ([`Copied::changes`]; `super::sync_heaps`: the title copies
    /// records into its heap as bytes).
    ///
    /// The page says only that something on it was written, and `mirror`
    /// by itself would take every buffer or placed-texture record on it for
    /// newly written each time (it leaves such a slot unmade until a draw
    /// or a pass uses it): the texture queue's entry for the slot would
    /// start again, and the buffer pass would look at 2,048 slots for one
    /// that changed.
    pub(crate) fn copied_begin(&self, step: usize) -> Copied<'_> {
        let mut copied = self.copied.lock().unwrap_or_else(|e| e.into_inner());
        if copied.is_empty() {
            // Nothing there: a slot never looked at that holds nothing is
            // as it was.
            copied.resize(self.count as usize * step, 0);
        }
        let (at, len) = (copied.as_mut_ptr(), copied.len());
        Copied { at, len, step, _held: copied }
    }

    /// Whether new records of draws' tables are left to the draws
    /// (`VICTORY_HEAP_SYNC=all`: every new record is mirrored at once, as
    /// it first was).
    ///
    /// The title builds each draw's tables in its heap by copying records
    /// there as bytes: 60,000 to 210,000 a frame in its world (session
    /// play-1125-0127), 0.9 microseconds each on the submitting thread and
    /// 1.4 more in the buffer pass they were all handed to, 120 to 600 ms
    /// of every frame, and the draws make what they read of them anyway.
    pub(crate) fn copied_waits(&self) -> bool {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| std::env::var_os("VICTORY_HEAP_SYNC").is_none_or(|v| v != "all"))
    }

    /// Whether a draw read title slot `index` through a table within the
    /// last few frames before `frame` ([`HostHeap::tabled`]): what it holds
    /// is such a draw's to make.
    pub(crate) fn copied_tabled(&self, index: u32, frame: u64) -> bool {
        if !self.copied_waits() {
            return false;
        }
        let stamp = self.tabled_stamp(index) & !TABLED_READ;
        let now = (frame as u32).wrapping_add(1) & !TABLED_READ;
        stamp != 0 && now.wrapping_sub(stamp) & !TABLED_READ <= COPIED_FRAMES
    }

    /// New records the title copied into slots `slots` in `frame` wait for
    /// the draw that may read them through a table.
    pub(crate) fn copied_wait(&self, frame: u64, slots: Vec<u32>) {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner()).push_back((frame, slots));
    }

    /// The slots that have waited long enough at `frame`
    /// ([`HostHeap::copied_wait`]), each once.
    pub(crate) fn copied_before(&self, frame: u64) -> Vec<u32> {
        let mut waiting = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        while waiting.front().is_some_and(|(written, _)| written + COPIED_GRACE <= frame) {
            out.extend(waiting.pop_front().into_iter().flat_map(|(_, slots)| slots));
        }
        drop(waiting);
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Makes host slot `index` from the record the title has at `handle`
    /// if it changed since, and returns the view recorded there. Buffer
    /// views are made only for draws (`for_draw`), which also copy their
    /// data: a host copy of a buffer is made on first use.
    pub(crate) fn mirror(&self, index: u32, handle: u64, for_draw: bool) -> Option<View> {
        self.mirror_inner(index, handle, for_draw, false, None).map(|(v, _)| v)
    }

    /// As [`HostHeap::mirror`], buffering [`TextureQueue`] `WRITE` updates into
    /// `batch` to reduce lock contention across bulk descriptor loops.
    pub(crate) fn mirror_batched(
        &self,
        index: u32,
        handle: u64,
        for_draw: bool,
        batch: &mut QueueBatch,
    ) -> Option<View> {
        self.mirror_inner(index, handle, for_draw, false, Some(batch)).map(|(v, _)| v)
    }

    /// As [`HostHeap::mirror_batched`] for a draw reading slot `index` through a
    /// descriptor table: stamps `tabled` before queueing so a newly-mirrored
    /// texture slot does not enter `TextureQueue` only to be removed lines later.
    /// Returns `(view, already_tabled)`.
    pub(crate) fn mirror_tabled_batched(
        &self,
        index: u32,
        handle: u64,
        batch: &mut QueueBatch,
    ) -> Option<(View, bool)> {
        self.mirror_inner(index, handle, true, true, Some(batch))
    }

    fn stamp_tabled_atomic(&self, index: u32, read: bool, frame: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        let Some(stamp) = self.tabled.get(index as usize) else {
            return;
        };
        let now = (frame as u32).wrapping_add(1) & !TABLED_READ;
        if read {
            stamp.store(now | TABLED_READ, Relaxed);
        } else if stamp.load(Relaxed) & !TABLED_READ != now {
            stamp.store(now, Relaxed);
        }
    }

    fn mirror_inner(
        &self,
        index: u32,
        handle: u64,
        for_draw: bool,
        tabled_read: bool,
        batch: Option<&mut QueueBatch>,
    ) -> Option<(View, bool)> {
        if index >= self.count {
            // Diagnostic (NVIDIA heap cap): the highest title slot past the
            // host heap seen so far.
            static HIGHEST: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            if HIGHEST.fetch_max(index, std::sync::atomic::Ordering::Relaxed) < index {
                tracing::warn!(
                    index,
                    count = self.count,
                    for_draw,
                    "title slot past the host heap"
                );
            }
            return None;
        }
        // Made from this record, and nothing has changed it: most of the
        // asks, from five recording threads, behind one lock while another
        // held it to make a descriptor (15 % of a recording thread's time in
        // the opening, profile cpu-1).
        if quick_mirror()
            && let Some([_, i, generation]) = super::record_at(handle)
            && self.quick.get(index as usize).is_some_and(|k| {
                k.load(Ordering::Acquire) == (u64::from(generation) << 32 | u64::from(i))
            })
            && let Some(view) = view_at(i, generation)
        {
            return Some((view, false));
        }
        let held = self.made.lock(index);
        // A competing mirror may have published a newer record while we waited.
        // SAFETY: the handle is a descriptor slot in title memory.
        let [tag, i, generation] = unsafe { (handle as *const [u32; 3]).read_unaligned() };
        let key = u64::from(generation) << 32 | u64::from(i);
        let shown = self.made.get(index).unwrap_or(0);
        let record = (tag == VIEW_TAG).then(|| super::with_view_at(i, generation, |v| {
            (v.clone(), view_address(v).unwrap_or(0))
        })).flatten();
        self.write_view_address(index, record.as_ref().map_or(0, |r| r.1));
        let Some((view, _)) = record else {
            // Not a view of ours (never written, or of a resource the
            // title released): nothing to read.
            if shown != 0 {
                self.quick_is(index, 0);
                self.made.set(index, 0);
                self.make_null(index);
                self.note_tlas_slot(index, None);
                let _ = self.note_buffer_inner(index, None, false, batch);
            } else if for_draw {
                // Left for later and stale since: out of the sets and the stride table.
                let _ = self.note_buffer_inner(index, None, false, batch);
            }
            return None;
        };
        let mut already_tabled = false;
        if shown != key {
            let frame = crate::frame::current();
            if tabled_read {
                self.stamp_tabled_atomic(index, is_texture_view(&view), frame);
                already_tabled = true;
            }
            // Views of other textures in the memory this one describes
            // are stale: their host slots read nothing from here on, and
            // let go of the host copies they held.
            // (When this slot's lock is let go: a lock at a time.)
            let stale = self.note_buffer_at(index, Some(&view), for_draw, frame, batch);
            // A view of a texture object that has no host copy yet waits
            // for it, as buffer views wait for a draw: the slot is made
            // when the texture is first used (`super::make_waiting`), or
            // here when a draw reads the slot through a table.
            let waiting = if for_draw { None } else { view.waiting_texture() };
            if let Some(texture) = waiting {
                super::wait_for(texture, handle);
            }
            let later = !for_draw && (view.is_buffer() || waiting.is_some());
            // Another view of the placed texture the slot shows already (a
            // title that streams a texture in writes its view again with
            // more mips each time some arrive): the slot goes on showing
            // the old view until a draw or the texture pass makes the new
            // one and uploads what it shows. Made null here, the texture
            // read as nothing for as long as it waited in the queue, every
            // time it got sharper.
            if later
                && keep_views()
                && let Some(old) = view_at(shown as u32, (shown >> 32) as u32)
            {
                let kin = kin(&old, &view);
                if kin == Kin::Same {
                    KEPT_VIEWS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    drop(held);
                    self.unmake_stale(index, stale);
                    return Some((view, already_tabled));
                }
                // And of another texture that can stand for it
                // ([`keep_shown`]): black, then grey for a frame or two is
                // what popped.
                if is_texture_view(&old) {
                    let kept = kept_meanwhile(&old, &view);
                    rewritten(kin, kept);
                    if kept {
                        drop(held);
                        self.unmake_stale(index, stale);
                        return Some((view, already_tabled));
                    }
                }
            }
            // A texture made while lists sent before it may still run: those
            // read this slot by index, and must not find it ([`show_new_later`]).
            // The slot shows what it showed (or the neutral texture), and the
            // new view when they have all run.
            if !later
                && !self.sampler
                && show_new_later()
                && is_texture_view(&view)
                && let Some(after) = begun_before(&view)
            {
                // Asked again (each draw that reads the slot, each pass)
                // while it waits: nothing more to do.
                let own = (std::ptr::from_ref(self) as usize, index, key);
                if !NEW_PENDING.lock().unwrap_or_else(|e| e.into_inner()).insert(own) {
                    drop(held);
                    self.unmake_stale(index, stale);
                    return Some((view, already_tabled));
                }
                let old = view_at(shown as u32, (shown >> 32) as u32);
                let kept = old.is_some_and(|old| kept_meanwhile(&old, &view));
                if shown == 0 || !kept {
                    #[cfg(feature = "diagnostics")]
                    note_before(index, shown, "neutral, new texture");
                    self.quick_is(index, 0);
                    self.made.set(index, 0);
                    let kept = neutral_for(&view, self.at(index));
                    self.put(index);
                    self.clear_twin(index);
                    self.keep(index, kept);
                }
                let late = Some(crate::frame::current());
                let flip = Flip { after, heap: std::ptr::from_ref(self) as usize, index, handle, key, late };
                FLIPS.lock().unwrap_or_else(|e| e.into_inner()).push(flip);
                NEW_LATER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                drop(held);
                self.unmake_stale(index, stale);
                return Some((view, already_tabled));
            }
            #[cfg(feature = "diagnostics")]
            if !self.sampler && is_texture_view(&view) {
                note_before(index, shown, if later { "null, waits" } else { "at once" });
            }
            self.quick_is(index, 0);
            self.made.set(index, if later { 0 } else { key });
            let kept = if later {
                None
            } else {
                make_twinned(&view, self.at(index), self.twin(index))
            };
            let stand_in = if kept.is_none() && !self.sampler {
                neutral_for(&view, self.at(index))
            } else {
                None
            };
            if kept.is_some() || !self.sampler {
                self.put(index);
            }
            self.twin_made(index, kept.is_some() && twinned(&view));
            self.keep(index, kept.flatten().or(stand_in));
            self.note_tlas_slot(index, if later { None } else { tlas_view_va(&view) });
            self.quick_is(index, if later { 0 } else { key });
            drop(held);
            self.unmake_stale(index, stale);
        }
        Some((view, already_tabled))
    }

    /// Notes (or forgets) a slot holding a ray-tracing structure's view, for
    /// [`HostHeap::refresh_tlas`]. Only with hardware ray tracing.
    fn note_tlas_slot(&self, index: u32, console_va: Option<u64>) {
        use std::sync::atomic::Ordering::{Acquire, Release};
        if let Some(va) = console_va.filter(|_| crate::hwrt::active()) {
            let mut slots = self.tlas_slots.lock().unwrap_or_else(|e| e.into_inner());
            slots.insert(index, va);
            self.has_tlas_slots.store(true, Release);
        } else if self.has_tlas_slots.load(Acquire) {
            let mut slots = self.tlas_slots.lock().unwrap_or_else(|e| e.into_inner());
            slots.remove(&index);
            if slots.is_empty() {
                self.has_tlas_slots.store(false, Release);
            }
        }
    }

    /// Makes every slot whose view names the console structure at
    /// `console_va` a view of the host structure at `host_va` (just built,
    /// or made again in a larger buffer).
    pub(crate) fn refresh_tlas(&self, console_va: u64, host_va: u64, kept: &ID3D12Resource) {
        if self.sampler || !self.has_tlas_slots.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let matching: Vec<u32> = {
            let slots = self.tlas_slots.lock().unwrap_or_else(|e| e.into_inner());
            slots.iter().filter_map(|(&idx, &va)| (va == console_va).then_some(idx)).collect()
        };
        if matching.is_empty() {
            return;
        }
        let Some(host) = host() else { return };
        let desc = tlas_srv(host_va);
        for index in matching {
            let _held = self.made.lock(index);
            let still = {
                let slots = self.tlas_slots.lock().unwrap_or_else(|e| e.into_inner());
                slots.get(&index) == Some(&console_va)
            };
            if !still {
                continue;
            }
            // SAFETY: a slot of this heap and a live host structure.
            unsafe { host.device.CreateShaderResourceView(None::<&ID3D12Resource>, Some(&desc), self.at(index)) };
            self.put(index);
            self.keep(index, Some(kept.clone()));
        }
    }

    /// Whether slot `index` was made from no record: what [`HostHeap::mirror`]
    /// would find before it did nothing for one that holds no view.
    pub(crate) fn shows_none(&self, index: u32) -> bool {
        self.made.get(index).unwrap_or(0) == 0 && !self.addressed.contains(index)
    }

    /// Slot `index` is made from record `key` and stays so (0: not). Under
    /// the lock of `made`.
    fn quick_is(&self, index: u32, key: u64) {
        if let Some(quick) = self.quick.get(index as usize) {
            quick.store(key, std::sync::atomic::Ordering::Release);
        }
    }

    /// Whether slot `index` is backed by a made host descriptor (tests).
    #[cfg(test)]
    pub(crate) fn made(&self, index: u32) -> bool {
        self.made.get(index).is_some_and(|key| key != 0)
    }

    /// Whether host slot `index` shows `buffer`; `None` if it shows no
    /// resource (a buffer view's slot must show the host copy that is
    /// brought up to date for it: with growing windows the pass over the
    /// heap makes it again when it does not).
    pub(crate) fn shows(&self, index: u32, buffer: &ID3D12Resource) -> Option<bool> {
        use windows::core::Interface;
        Some(self.raw_in(index)? == buffer.as_raw() as usize)
    }

    fn raw_in(&self, index: u32) -> Option<usize> {
        let raw = self.kept_raw.get(index as usize)?.load(std::sync::atomic::Ordering::Acquire);
        (raw != 0).then_some(raw)
    }

    /// What slot `index` views (diagnostics).
    #[cfg(feature = "diagnostics")]
    pub(crate) fn shown(&self, index: u32) -> Option<ID3D12Resource> {
        self.kept_in(index)
    }

    /// Whether host slot `index` shows a window of title memory that a longer
    /// one took the place of (`crate::shadow::grow`).
    pub(crate) fn shows_taken_over(&self, index: u32) -> bool {
        crate::shadow::grow()
            && crate::shadow::any_taken_over()
            && self.kept_in(index).is_some_and(|shown| crate::shadow::taken_over(&shown))
    }

    /// Host slot `index` is made again by the next [`HostHeap::mirror`] of
    /// it, as if the title had written it: what it showed is retired when
    /// the new view is kept.
    pub(crate) fn make_again(&self, index: u32) {
        if index >= self.count {
            return;
        }
        let _held = self.made.lock(index);
        self.quick_is(index, 0);
        self.made.set(index, 0);
    }

    /// What the queue of textures picked by index knows of title slot
    /// `index` at `frame`, in a few words (diagnostics).
    #[cfg(feature = "diagnostics")]
    pub(crate) fn texture_slot_state(&self, index: u32, frame: u64) -> String {
        self.queue(super::queue_site::OTHER).slot_state(index, frame)
    }

    /// The view host slot `index` was made from, in a few words, with the
    /// title and host addresses of a buffer view (diagnostics). "null" for
    /// a slot never made or left null.
    #[cfg(feature = "diagnostics")]
    pub(crate) fn describe_slot(&self, index: u32) -> Option<String> {
        let key = self.made.get(index)?;
        if key == 0 {
            return Some("null".into());
        }
        let view = view_at(key as u32, (key >> 32) as u32)?;
        let mut text: String = format!("{view:?}").chars().take(120).collect();
        if let Some((address, len)) = buffer_range(&view) {
            let host = crate::shadow::find(address, len.max(1)).map(|s| s.gpu(address));
            text.push_str(&format!(" title {address:#x}+{len:#x} host {host:#x?}"));
        }
        Some(text)
    }
}

/// Slots of this thread's own in heaps the card does not see, two of views
/// and two of samplers (`which` 0 or 1): descriptors are made there and
/// copied whole into the heaps it does see. Made in place they are seen half
/// written: an RX 7900 XTX saw a texture of no size in 4 % of its reads of
/// slots whose views a thread made over and over (the driver clears the
/// descriptor and fills it step by step), and none in 8,500 million with the
/// same descriptors copied, three times as fast
/// (`indirect::tests::descriptors_written_under_readers`). Title threads and
/// our passes rewrite slots while submissions run whose shaders pick them;
/// three device losses of 2026-11-25 (play-1125-0203, n02, n03) were reads of
/// memory no view names. `VICTORY_VIEW_COPY=0`: made in place, as before.
fn staged(sampler: bool, which: u32) -> Option<D3D12_CPU_DESCRIPTOR_HANDLE> {
    /// Threads at a time that have slots; more make views in place.
    const THREADS: u32 = 4096;
    struct Stage {
        starts: [usize; 2],
        steps: [usize; 2],
        _heaps: [ID3D12DescriptorHeap; 2],
    }
    // SAFETY: descriptor heaps are free-threaded; each thread has slots of
    // its own.
    unsafe impl Send for Stage {}
    // SAFETY: as above.
    unsafe impl Sync for Stage {}
    static STAGE: std::sync::OnceLock<Option<Stage>> = std::sync::OnceLock::new();
    /// Places given back, and how many were ever given out.
    static PLACES: Mutex<(Vec<u32>, u32)> = Mutex::new((Vec::new(), 0));
    struct Place(Option<u32>);
    impl Drop for Place {
        fn drop(&mut self) {
            if let Some(place) = self.0 {
                PLACES.lock().unwrap_or_else(|e| e.into_inner()).0.push(place);
            }
        }
    }
    thread_local! {
        static PLACE: Place = {
            let mut places = PLACES.lock().unwrap_or_else(|e| e.into_inner());
            Place(places.0.pop().or_else(|| {
                (places.1 < THREADS).then(|| {
                    places.1 += 1;
                    places.1 - 1
                })
            }))
        };
    }
    let stage = STAGE
        .get_or_init(|| {
            if std::env::var_os("VICTORY_VIEW_COPY").is_some_and(|v| v == "0") {
                return None;
            }
            let host = host()?;
            let make = |kind: D3D12_DESCRIPTOR_HEAP_TYPE| -> Option<ID3D12DescriptorHeap> {
                // SAFETY: plain heap creation.
                unsafe {
                    host.device.CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                        Type: kind,
                        NumDescriptors: 2 * THREADS,
                        ..Default::default()
                    })
                }
                .inspect_err(|e| tracing::warn!(error = %e, "no heap to make views in: they are made in place"))
                .ok()
            };
            let kinds = [D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV, D3D12_DESCRIPTOR_HEAP_TYPE_SAMPLER];
            let heaps = [make(kinds[0])?, make(kinds[1])?];
            // SAFETY: live heaps, plain queries.
            let (starts, steps) = unsafe {
                (
                    [0, 1].map(|i: usize| heaps[i].GetCPUDescriptorHandleForHeapStart().ptr),
                    kinds.map(|kind| host.device.GetDescriptorHandleIncrementSize(kind) as usize),
                )
            };
            Some(Stage { starts, steps, _heaps: heaps })
        })
        .as_ref()?;
    // (A thread that is ending has none any more.)
    let place = PLACE.try_with(|p| p.0).ok().flatten()?;
    let kind = usize::from(sampler);
    Some(D3D12_CPU_DESCRIPTOR_HANDLE {
        ptr: stage.starts[kind] + (2 * place + which) as usize * stage.steps[kind],
    })
}

/// Logs `what` the first time it happens.
macro_rules! once {
    ($($arg:tt)*) => {{
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| tracing::warn!($($arg)*));
    }};
}

/// A view description from its words, with the format as the host has it.
fn srv_desc(words: &[u32; 10]) -> D3D12_SHADER_RESOURCE_VIEW_DESC {
    let mut words = *words;
    words[0] = crate::resource::pc_format(words[0]);
    // SAFETY: 40 bytes in the host's layout.
    unsafe {
        std::ptr::from_ref(&words)
            .cast::<D3D12_SHADER_RESOURCE_VIEW_DESC>()
            .read_unaligned()
    }
}

pub(crate) fn uav_desc(words: &[u32; 10]) -> D3D12_UNORDERED_ACCESS_VIEW_DESC {
    let mut words = *words;
    words[0] = crate::resource::pc_format(words[0]);
    // SAFETY: 40 bytes in the host's layout.
    unsafe {
        std::ptr::from_ref(&words)
            .cast::<D3D12_UNORDERED_ACCESS_VIEW_DESC>()
            .read_unaligned()
    }
}

/// A buffer view of title memory at `address` on its host copy: the first
/// element moves by the copy's offset.
/// Bytes per element of a buffer view.
fn element_size(desc: &D3D12_SHADER_RESOURCE_VIEW_DESC) -> u64 {
    // SAFETY: a buffer view's union member.
    let buffer = unsafe { desc.Anonymous.Buffer };
    if buffer.StructureByteStride > 0 {
        u64::from(buffer.StructureByteStride)
    } else if buffer.Flags.0 & D3D12_BUFFER_SRV_FLAG_RAW.0 != 0 {
        4
    } else {
        crate::resource::element(desc.Format.0 as u32).map_or(0, |(bytes, _)| bytes)
    }
}

/// The title memory a buffer shader or unordered access view reads: its
/// address and length.
pub(crate) fn buffer_range(view: &View) -> Option<(u64, u64)> {
    let (base, words): (u64, &[u32; 10]) = match view {
        View::Shader(r, Some(desc)) => (
            crate::resource::buffer_bytes(*r as crate::object::This)?.0 as u64,
            desc,
        ),
        View::Placed(false, resource, desc) if resource[0] == 1 => (
            u64::from(desc[10]) | u64::from(desc[11]) << 32,
            desc[..10].try_into().ok()?,
        ),
        View::Unordered(r, _, Some(desc)) => {
            let base = crate::resource::buffer_bytes(*r as crate::object::This)?.0 as u64;
            return unordered_range(base, desc);
        }
        View::Placed(true, resource, desc) if resource[0] == 1 => {
            let base = u64::from(desc[10]) | u64::from(desc[11]) << 32;
            return unordered_range(base, desc[..10].try_into().ok()?);
        }
        _ => return None,
    };
    let desc = srv_desc(words);
    let element = element_size(&desc);
    // SAFETY: a buffer view's union member.
    let buffer = unsafe { desc.Anonymous.Buffer };
    let address = base.checked_add(buffer.FirstElement.checked_mul(element)?)?;
    Some((address, u64::from(buffer.NumElements) * element))
}

/// The console structure's address in a ray-tracing structure's view (an
/// SRV of no resource whose description holds it), or none for any other view.
fn tlas_view_va(view: &View) -> Option<u64> {
    const STRUCTURE: u32 = D3D12_SRV_DIMENSION_RAYTRACING_ACCELERATION_STRUCTURE.0 as u32;
    match view {
        View::Shader(_, Some(desc)) if desc[1] == STRUCTURE => {
            Some(u64::from(desc[4]) | u64::from(desc[5]) << 32).filter(|&va| va != 0)
        }
        _ => None,
    }
}

/// A view of the host structure at `host_va`.
fn tlas_srv(host_va: u64) -> D3D12_SHADER_RESOURCE_VIEW_DESC {
    D3D12_SHADER_RESOURCE_VIEW_DESC {
        Format: DXGI_FORMAT_UNKNOWN,
        ViewDimension: D3D12_SRV_DIMENSION_RAYTRACING_ACCELERATION_STRUCTURE,
        Shader4ComponentMapping: D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING,
        Anonymous: D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
            RaytracingAccelerationStructure: D3D12_RAYTRACING_ACCELERATION_STRUCTURE_SRV {
                Location: host_va,
            },
        },
    }
}

/// The guest address where a constant buffer or buffer view starts,
/// or the location stored in a ray-tracing acceleration-structure SRV.
pub(crate) fn view_address(view: &View) -> Option<u64> {
    const STRUCTURE: u32 = D3D12_SRV_DIMENSION_RAYTRACING_ACCELERATION_STRUCTURE.0 as u32;
    let words = match view {
        View::Constant(address, _) => return Some(*address),
        View::Shader(_, Some(desc)) if desc[1] == STRUCTURE => &desc[..],
        View::Placed(false, _, desc) if desc[1] == STRUCTURE => &desc[..10],
        View::Shader(_, Some(desc)) | View::Unordered(_, _, Some(desc)) if desc[1] != 1 => return None,
        _ => return buffer_range(view).map(|range| range.0),
    };
    let address = u64::from(words[4]) | u64::from(words[5]) << 32;
    (address != 0).then_some(address)
}

pub(super) fn placed_shape_address_code(unordered: bool, resource: &[u32; 14], rest: &[u32; 14]) -> u64 {
    const STRUCTURE: u32 = D3D12_SRV_DIMENSION_RAYTRACING_ACCELERATION_STRUCTURE.0 as u32;
    if !unordered && rest[1] == STRUCTURE {
        return super::SHAPE_ADDR_FALLBACK;
    }
    if resource[0] != 1 {
        return super::SHAPE_ADDR_NONE;
    }
    let words: &[u32; 10] = match rest[..10].try_into() {
        Ok(w) => w,
        Err(_) => return super::SHAPE_ADDR_NONE,
    };
    let offset = if unordered {
        unordered_range(0, words).map(|(off, _)| off)
    } else {
        let desc = srv_desc(words);
        let element = element_size(&desc);
        // SAFETY: a buffer view's union member.
        let buffer = unsafe { desc.Anonymous.Buffer };
        buffer.FirstElement.checked_mul(element)
    };
    match offset {
        None => super::SHAPE_ADDR_NONE,
        Some(off) if off < (1u64 << 62) => (off << 2) | 3,
        Some(_) => super::SHAPE_ADDR_FALLBACK,
    }
}

/// The title memory the host slot of buffer view `view` is made on
/// (address, bytes): the whole buffer the view is of, which is what
/// [`make`] finds the host copy by. [`buffer_range`] is the part of it the
/// view reads.
pub(crate) fn buffer_extent(view: &View) -> Option<(u64, u64)> {
    match view {
        View::Shader(r, Some(_)) | View::Unordered(r, _, Some(_)) => {
            let (data, len) = crate::resource::buffer_bytes(*r as crate::object::This)?;
            Some((data as u64, len))
        }
        View::Placed(_, resource, desc) if resource[0] == 1 => Some((
            u64::from(desc[10]) | u64::from(desc[11]) << 32,
            u64::from(resource[4]) | u64::from(resource[5]) << 32,
        )),
        _ => None,
    }
}

/// Whether a buffer view is brought up to date in the host copy its slot
/// shows ([`buffer_copy`]). On by default; `VICTORY_VIEW_EXTENT=0` looks the
/// copy up by the view's range alone, as before.
fn view_extent() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_VIEW_EXTENT").is_none_or(|v| v != "0"))
}

/// The host copy buffer view `view` reads, and the title range (address,
/// bytes) it reads there; `None` for other views and empty ranges.
///
/// The copy is the one the view's slot shows: [`make`] finds it by the
/// whole buffer the view is of ([`buffer_extent`]). Looked up by the range
/// the view reads, as it was, the copy is another one wherever the two
/// lookups differ: for memory outside buffer objects, a view of a part of a
/// buffer that crosses a window line (the buffer's window is two cells, the
/// part's one), and for buffer objects, a part that also lies in a smaller
/// buffer object. The slot then showed a copy nothing brought up to date,
/// and what shaders wrote through it was looked for in the other copy.
pub(crate) fn buffer_copy(view: &View) -> Option<(std::sync::Arc<crate::shadow::Shadow>, u64, u64)> {
    let (address, len) = buffer_range(view)?;
    if len == 0 {
        return None;
    }
    if view_extent()
        && let Some((base, width)) = buffer_extent(view)
        // (The console is lax: a view may begin past its buffer's end.)
        && address >= base
        && address - base < width.max(1)
        && let Some(shadow) = crate::shadow::find(base, width)
    {
        return Some((view_home(shadow, address, len, view_elements(view)?), address, len));
    }
    let shadow = crate::shadow::find(address, len)?;
    Some((view_home(shadow, address, len, view_elements(view)?), address, len))
}

/// Whether buffer view `view` begins outside the buffer it is of: [`make`]
/// and [`buffer_copy`] then look the copy up differently (diagnostics).
#[cfg(feature = "diagnostics")]
pub(crate) fn view_outside_buffer(view: &View) -> bool {
    match (buffer_range(view), buffer_extent(view)) {
        (Some((address, _)), Some((base, width))) => address < base || address - base >= width.max(1),
        _ => false,
    }
}

/// [`buffer_range`] of an unordered access view of memory at `base`.
fn unordered_range(base: u64, words: &[u32; 10]) -> Option<(u64, u64)> {
    let desc = uav_desc(words);
    // SAFETY: a buffer view's union member.
    let buffer = unsafe { desc.Anonymous.Buffer };
    let element = if buffer.StructureByteStride > 0 {
        u64::from(buffer.StructureByteStride)
    } else if buffer.Flags.0 & D3D12_BUFFER_UAV_FLAG_RAW.0 != 0 {
        4
    } else {
        crate::resource::element(desc.Format.0 as u32)?.0
    };
    let address = base.checked_add(buffer.FirstElement.checked_mul(element)?)?;
    Some((address, u64::from(buffer.NumElements) * element))
}

/// The host resource a slot made by [`make`] views, if any.
type Kept = Option<ID3D12Resource>;

/// A structured buffer view (`first`, `count` elements of `stride` bytes,
/// `offset` bytes into its host copy) as a raw view of the same bytes:
/// its first dword and its dwords. Translated shaders read untyped buffers
/// as raw bytes at `element * stride + offset` (the stride from the
/// used-resource entry, or from the table by heap slot for a buffer picked
/// by index), and a raw read through a structured view gives zeros on
/// NVIDIA (reported upstream with PR #193; structured reads through raw
/// views were right there). So the host's view is raw whenever it can be:
/// the bytes must start on 16 (the host's raw view alignment) and be whole
/// dwords. A view that cannot stays structured.
fn raw_window(offset: u64, first: u64, count: u32, stride: u32) -> Option<(u64, u32)> {
    if stride == 0 {
        return None;
    }
    let start = first.checked_mul(u64::from(stride))?.checked_add(offset)?;
    let bytes = u64::from(count) * u64::from(stride);
    (start % 16 == 0 && bytes % 4 == 0)
        .then(|| u32::try_from(bytes / 4).ok().map(|dwords| (start / 4, dwords)))
        .flatten()
}

/// Whether the host accepts a buffer view with these fields of a buffer of
/// `width` bytes. It removes the device for one it does not (view creation
/// returns nothing), and the console is laxer: the title's heap holds
/// views past their memory's end, of no elements, of typeless formats
/// without the raw flag, with strides the host has no structured buffers
/// for. Since every buffer view of the heap is made for shaders that pick
/// them by index, one such view ended the run (2026-11-24, run 10).
fn buffer_view_ok(format: DXGI_FORMAT, first: u64, count: u32, stride: u32, raw: bool, width: u64, uav: bool) -> bool {
    use crate::resource::family;
    let f = format.0 as u32;
    let element = if raw {
        // raw: R32 typeless, counted in dwords, starting on 16 bytes
        if format != DXGI_FORMAT_R32_TYPELESS || stride != 0 || !first.is_multiple_of(4) {
            return false;
        }
        4
    } else if stride > 0 {
        // structured: no format, a stride the host takes
        if format != DXGI_FORMAT_UNKNOWN || stride > 2048 || !stride.is_multiple_of(4) {
            return false;
        }
        u64::from(stride)
    } else {
        // typed: a format with a size that is not typeless
        let typeless = family(f) == f && family(f + 1) == f;
        match crate::resource::element(f) {
            Some((bytes, 1)) if f != 0 && !typeless && bytes > 0 => bytes,
            _ => return false,
        }
    };
    count > 0
        && first
            .checked_add(u64::from(count))
            .and_then(|end| end.checked_mul(element))
            .is_some_and(|end| end <= width)
        && (raw || stride > 0 || {
            let required = if uav {
                D3D12_FORMAT_SUPPORT1_BUFFER | D3D12_FORMAT_SUPPORT1_TYPED_UNORDERED_ACCESS_VIEW
            } else {
                D3D12_FORMAT_SUPPORT1_BUFFER
            };
            buffer_format_support(format).0 & required.0 == required.0
        })
}

/// Typed buffer views need the device's format support as well as a legal
/// byte range. In particular, sRGB and depth formats have an element size
/// but no buffer support; some buffer formats support SRVs but not UAVs.
fn buffer_format_support(format: DXGI_FORMAT) -> D3D12_FORMAT_SUPPORT1 {
    // All formats whose size `resource::element` knows fit here. Each is
    // queried once for the process's host device, with no lock afterwards.
    static FORMATS: [std::sync::OnceLock<D3D12_FORMAT_SUPPORT1>; 256] =
        [const { std::sync::OnceLock::new() }; 256];
    let Some(slot) = FORMATS.get(format.0 as usize) else {
        return D3D12_FORMAT_SUPPORT1_NONE;
    };
    *slot.get_or_init(|| {
        let Some(host) = host() else {
            return D3D12_FORMAT_SUPPORT1_NONE;
        };
        let mut support = D3D12_FEATURE_DATA_FORMAT_SUPPORT {
            Format: format,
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
        if asked.is_ok() {
            support.Support1
        } else {
            D3D12_FORMAT_SUPPORT1_NONE
        }
    })
}

/// Raw twins ([`raw_twins`]) made since the last frame line, and those of them that
/// do not begin on 16 bytes, as a raw view must ([`move_raw`]), and those of
/// these that could not be moved there (null).
pub(crate) static TWINS: [std::sync::atomic::AtomicU64; 3] = [const { std::sync::atomic::AtomicU64::new(0) }; 3];

/// Whether `at` is a slot of this thread's own heaps the card does not see,
/// where a descriptor is plain memory that [`move_raw`] may read and change:
/// its staged twin slot ([`staged`]) or a slot of its list views
/// ([`ListViews`], whose twins are copied into the heap after). Before, only
/// the staged slot was taken, so every unaligned twin of a list's dynamic
/// views was left null: about 870 a frame in the world on an RX 9070 XT
/// (2026-11-28), among them the tree culling's batch lists.
fn beside(at: D3D12_CPU_DESCRIPTOR_HANDLE) -> bool {
    staged(false, 1).is_some_and(|s| s.ptr == at.ptr)
        || LIST_VIEW_SLOTS.with(|range| {
            let (start, end) = range.get();
            (start..end).contains(&at.ptr)
        })
}

/// Moves the raw view at `at`, a slot of our heaps the card does not see,
/// which shows `bytes` from `start` on (GPU address), `by` bytes on: for a
/// twin whose view begins between two multiples of 16, where the host makes
/// no raw view. An AMD descriptor of a raw buffer is its address (48 bits),
/// its bytes and flags; only one that says just that is changed, and only
/// where what the handle points at is the descriptor. False: not moved.
pub(crate) fn move_raw(at: D3D12_CPU_DESCRIPTOR_HANDLE, start: u64, bytes: u32, by: u32) -> bool {
    // (Off dwords too, as the typed view it stands for begins there: a view
    // of 16 bit values at an odd one.)
    if by >= bytes {
        return false;
    }
    let mut words = [0u8; 16];
    if !crate::host::read_into(at.ptr as *const u8, &mut words) {
        return false;
    }
    let word = |i: usize| u32::from_le_bytes([words[4 * i], words[4 * i + 1], words[4 * i + 2], words[4 * i + 3]]);
    let address = u64::from(word(0)) | u64::from(word(1)) << 32;
    if address != start || word(2) != bytes || start >> 48 != 0 {
        return false;
    }
    let moved = start + u64::from(by);
    // SAFETY: this thread's own slot (it has slots of its own: the caller
    // asks only for those), read just now.
    unsafe {
        let words = at.ptr as *mut u32;
        words.write(moved as u32);
        words.add(1).write((moved >> 32) as u32);
        words.add(2).write(bytes - by);
    }
    true
}

/// The bytes a buffer view the host takes ([`buffer_view_ok`]) shows as a raw
/// view (first dword, dwords, and the bytes past that dword it begins: a raw
/// view begins on 16 bytes); of a buffer of `width` bytes.
fn twin_window(format: DXGI_FORMAT, first: u64, count: u32, stride: u32, raw: bool, width: u64) -> Option<(u64, u32, u32)> {
    use std::sync::atomic::Ordering::Relaxed;
    TWINS[0].fetch_add(1, Relaxed);
    let element = if raw {
        4
    } else if stride > 0 {
        u64::from(stride)
    } else {
        crate::resource::element(format.0 as u32).map_or(0, |(bytes, _)| bytes)
    };
    let (start, end) = (first * element, ((first + u64::from(count)) * element).next_multiple_of(4));
    let end = end.min(width & !3);
    let from = start & !15;
    if end <= start {
        return None;
    }
    let dwords = u32::try_from((end - from) / 4).ok()?;
    if from != start {
        TWINS[1].fetch_add(1, Relaxed);
    }
    Some((from / 4, dwords, (start - from) as u32))
}

fn buffer_srv(
    address: u64,
    len: u64,
    mut desc: D3D12_SHADER_RESOURCE_VIEW_DESC,
    at: D3D12_CPU_DESCRIPTOR_HANDLE,
    twin: Option<D3D12_CPU_DESCRIPTOR_HANDLE>,
) -> Option<Kept> {
    let mut shadow = crate::shadow::find(address, len)?;
    let mut offset = shadow.offset(address);
    let unit = element_size(&desc);
    // SAFETY: a buffer view's union member.
    let own = unsafe { &mut desc.Anonymous.Buffer };
    let start = address + own.FirstElement * unit;
    let kind = (own.StructureByteStride, own.Flags.0 & D3D12_BUFFER_SRV_FLAG_RAW.0 != 0, desc.Format.0 as u32);
    let home = view_home(shadow.clone(), start, u64::from(own.NumElements) * unit, kind);
    if !std::sync::Arc::ptr_eq(&home, &shadow) {
        // Its own bytes: it begins where they do.
        (shadow, offset) = (home, 0);
        own.FirstElement = 0;
    }
    // A structured view as a raw view of the same bytes (see `raw_window`).
    // SAFETY: a buffer view's union member.
    let structured = unsafe { desc.Anonymous.Buffer };
    let window = (desc.Format == DXGI_FORMAT_UNKNOWN)
        .then(|| raw_window(offset, structured.FirstElement, structured.NumElements, structured.StructureByteStride))
        .flatten();
    if let Some((first, count)) = window {
        desc.Format = DXGI_FORMAT_R32_TYPELESS;
        desc.Anonymous.Buffer = D3D12_BUFFER_SRV {
            FirstElement: first,
            NumElements: count,
            StructureByteStride: 0,
            Flags: D3D12_BUFFER_SRV_FLAG_RAW,
        };
    }
    let element = element_size(&desc);
    // SAFETY: a buffer view's union member.
    let buffer = unsafe { &mut desc.Anonymous.Buffer };
    if window.is_none() {
        if element == 0 || offset % element != 0 {
            once!(
                offset,
                element,
                "buffer view not on an element of its host copy"
            );
            return None;
        }
        buffer.FirstElement += offset / element;
    }
    let (first, count, stride) = (buffer.FirstElement, buffer.NumElements, buffer.StructureByteStride);
    let raw = buffer.Flags.0 & D3D12_BUFFER_SRV_FLAG_RAW.0 != 0;
    let width = shadow.width();
    if !buffer_view_ok(desc.Format, first, count, stride, raw, width, false) {
        REFUSED_VIEWS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        once!(
            format = desc.Format.0,
            first,
            count,
            stride,
            raw,
            width,
            "buffer view the host would refuse left null"
        );
        return None;
    }
    // The console has no component mapping; one the host does not know is the default's.
    if desc.Shader4ComponentMapping != D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING {
        desc.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING;
    }
    let host = host()?;
    // SAFETY: a live buffer and a slot of our heap.
    unsafe {
        host.device
            .CreateShaderResourceView(&shadow.buffer, Some(&desc), at)
    };
    if let Some(twin) = twin {
        let window = twin_window(desc.Format, first, count, stride, raw, width);
        if let Some((first, count, by)) = window {
            desc.Format = DXGI_FORMAT_R32_TYPELESS;
            desc.Anonymous.Buffer = D3D12_BUFFER_SRV {
                FirstElement: first,
                NumElements: count,
                StructureByteStride: 0,
                Flags: D3D12_BUFFER_SRV_FLAG_RAW,
            };
            // SAFETY: a live buffer and a slot of our heap.
            let start = unsafe {
                host.device
                    .CreateShaderResourceView(&shadow.buffer, Some(&desc), twin);
                shadow.buffer.GetGPUVirtualAddress() + first * 4
            };
            if by > 0 && !(beside(twin) && move_raw(twin, start, count.saturating_mul(4), by)) {
                TWINS[2].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                null_buffer_view(twin);
            }
        } else {
            null_buffer_view(twin);
        }
    }
    Some(Some(shadow.buffer.clone()))
}

/// An unordered access view of title buffer memory at `address` (`len`
/// bytes) on its host copy, as [`buffer_srv`]; false if the copy cannot be
/// written by shaders (upload memory).
/// shortcut: what shaders write stays in the host copy; title memory (and
/// so the CPU, and copies run on the CPU) does not see it.
fn buffer_uav(
    address: u64,
    len: u64,
    mut desc: D3D12_UNORDERED_ACCESS_VIEW_DESC,
    at: D3D12_CPU_DESCRIPTOR_HANDLE,
    twin: Option<D3D12_CPU_DESCRIPTOR_HANDLE>,
) -> Option<Kept> {
    let mut shadow = crate::shadow::find(address, len)?;
    let unit = {
        // SAFETY: a buffer view's union member.
        let b = unsafe { desc.Anonymous.Buffer };
        if b.StructureByteStride > 0 {
            u64::from(b.StructureByteStride)
        } else if b.Flags.0 & D3D12_BUFFER_UAV_FLAG_RAW.0 != 0 {
            4
        } else {
            crate::resource::element(desc.Format.0 as u32).map_or(0, |(bytes, _)| bytes)
        }
    };
    // SAFETY: a buffer view's union member.
    let own = unsafe { &mut desc.Anonymous.Buffer };
    let start = address + own.FirstElement * unit;
    let kind = (own.StructureByteStride, own.Flags.0 & D3D12_BUFFER_UAV_FLAG_RAW.0 != 0, desc.Format.0 as u32);
    let home = view_home(shadow.clone(), start, u64::from(own.NumElements) * unit, kind);
    let mut address = address;
    if !std::sync::Arc::ptr_eq(&home, &shadow) {
        // Its own bytes: it begins where they do.
        (shadow, address) = (home, start);
        own.FirstElement = 0;
    }
    // SAFETY: a live buffer.
    let flags = unsafe { shadow.buffer.GetDesc() }.Flags;
    if flags.0 & D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS.0 == 0 {
        once!("unordered access to a buffer whose host copy shaders cannot write");
        return None;
    }
    // SAFETY: a buffer view's union member.
    let buffer = unsafe { &mut desc.Anonymous.Buffer };
    let element = if buffer.StructureByteStride > 0 {
        u64::from(buffer.StructureByteStride)
    } else if buffer.Flags.0 & D3D12_BUFFER_UAV_FLAG_RAW.0 != 0 {
        4
    } else {
        crate::resource::element(desc.Format.0 as u32).map_or(0, |(bytes, _)| bytes)
    };
    let offset = shadow.offset(address);
    // A structured view as a raw view of the same bytes (see `raw_window`).
    let window = (desc.Format == DXGI_FORMAT_UNKNOWN)
        .then(|| raw_window(offset, buffer.FirstElement, buffer.NumElements, buffer.StructureByteStride))
        .flatten();
    if let Some((first, count)) = window {
        buffer.FirstElement = first;
        buffer.NumElements = count;
        buffer.StructureByteStride = 0;
        buffer.Flags = D3D12_BUFFER_UAV_FLAG_RAW;
    } else {
        if element == 0 || offset % element != 0 {
            once!(offset, element, "unordered buffer view not on an element of its host copy");
            return None;
        }
        buffer.FirstElement += offset / element;
    }
    buffer.CounterOffsetInBytes = 0;
    let (first, count, stride) = (buffer.FirstElement, buffer.NumElements, buffer.StructureByteStride);
    let raw = buffer.Flags.0 & D3D12_BUFFER_UAV_FLAG_RAW.0 != 0;
    if window.is_some() {
        // (Left out at first: every structured unordered access view was then
        // refused by `buffer_view_ok` and left null, runs 15 and 16.)
        desc.Format = DXGI_FORMAT_R32_TYPELESS;
    }
    // SAFETY: a live buffer.
    let width = unsafe { shadow.buffer.GetDesc() }.Width;
    if !buffer_view_ok(desc.Format, first, count, stride, raw, width, true) {
        REFUSED_VIEWS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        once!(
            format = desc.Format.0,
            first,
            count,
            stride,
            raw,
            width,
            "unordered buffer view the host would refuse left null"
        );
        return None;
    }
    let host = host()?;
    // SAFETY: a live buffer and a slot of our heap.
    unsafe {
        host.device
            .CreateUnorderedAccessView(&shadow.buffer, None::<&ID3D12Resource>, Some(&desc), at)
    };
    if let Some(twin) = twin {
        let window = twin_window(desc.Format, first, count, stride, raw, width);
        if let Some((first, count, by)) = window {
            desc.Format = DXGI_FORMAT_R32_TYPELESS;
            desc.Anonymous.Buffer = D3D12_BUFFER_UAV {
                FirstElement: first,
                NumElements: count,
                StructureByteStride: 0,
                CounterOffsetInBytes: 0,
                Flags: D3D12_BUFFER_UAV_FLAG_RAW,
            };
            // SAFETY: a live buffer and a slot of our heap.
            let start = unsafe {
                host.device
                    .CreateUnorderedAccessView(&shadow.buffer, None::<&ID3D12Resource>, Some(&desc), twin);
                shadow.buffer.GetGPUVirtualAddress() + first * 4
            };
            if by > 0 && !(beside(twin) && move_raw(twin, start, count.saturating_mul(4), by)) {
                TWINS[2].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                null_buffer_view(twin);
            }
        } else {
            null_buffer_view(twin);
        }
    }
    Some(Some(shadow.buffer.clone()))
}

/// Whether the host can make a shader (or unordered access) view of
/// `texture` in `format` (none: the texture's own). The console allows any
/// view; the host refuses (and removes the device for) views without the
/// resource's permission, of typed depth, and in another format than a
/// typed resource's. A view of a typed texture in another format of its
/// family takes the texture's format.
/// shortcut: such a view (sRGB of UNORM, say) reads without its
/// conversion; cast with castable formats if colors come out wrong.
fn fits(texture: &ID3D12Resource, mut format: Option<&mut DXGI_FORMAT>, unordered: bool) -> bool {
    use crate::resource::{DEPTH_FORMATS, family};
    // SAFETY: a live resource.
    let d = unsafe { texture.GetDesc() };
    let allowed = if unordered {
        d.Flags.0 & D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS.0 != 0
    } else {
        d.Flags.0 & D3D12_RESOURCE_FLAG_DENY_SHADER_RESOURCE.0 == 0
    };
    let own = d.Format.0 as u32;
    if !allowed || DEPTH_FORMATS.iter().any(|&(typed, _)| typed == own) {
        if unordered {
            crate::resource::DEPTH_UNORDERED[3].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        once!(
            unordered,
            format = own,
            flags = d.Flags.0,
            "view the host does not allow"
        );
        return false;
    }
    // Every family has more than one format, its typeless one first.
    let typeless = family(own) == own && family(own + 1) == own;
    if let Some(format) = format.as_deref_mut()
        && unordered
        && let Some(&(_, linear)) = crate::resource::SRGB
            .iter()
            .find(|&&(s, _)| s == format.0 as u32)
    {
        format.0 = linear as i32;
    }
    let view = format.as_ref().map_or(0, |f| f.0 as u32);
    if view == 0 {
        return !typeless;
    }
    // A view of a target whose format the host refuses, in the title's
    // format: in the stand-in the host copy has.
    if view != own && crate::resource::target_format(view) == own {
        if let Some(format) = format {
            *format = d.Format;
        }
        return true;
    }
    if family(view) != family(own) {
        once!(view, own, "view format of another family");
        return false;
    }
    if let Some(format) = format
        && !typeless
    {
        crate::resource::note_cast(
            if unordered { "unordered access" } else { "shader resource" },
            own,
            view,
        );
        *format = d.Format;
    }
    true
}

/// The title's unordered access view of a depth texture, as a view of the
/// texture's colour twin `twin` ([`crate::resource::Twin`]): the same mip
/// and slices, in the colour format of the twin's family for a depth or
/// typeless format (R16_UNORM for 16-bit depth, R32_FLOAT for 32-bit; the
/// bits are the same). Without a description: mip 0 of every slice.
/// The twin of a stencil plane (R8) stands for the views of that plane
/// only, which become R8_UINT views of its one plane; `None` for a view of
/// the depth plane, which the twin does not stand for. The depth plane has
/// a twin of its own, viewed as a depth texture's without stencil: a view
/// in the format of the depth plane of a depth-stencil format (21, 46)
/// takes the twin's colour format too.
fn twin_uav(
    twin: &ID3D12Resource,
    desc: Option<&D3D12_UNORDERED_ACCESS_VIEW_DESC>,
) -> Option<D3D12_UNORDERED_ACCESS_VIEW_DESC> {
    // SAFETY: a live resource.
    let d = unsafe { twin.GetDesc() };
    let mut desc = desc.cloned().unwrap_or_else(|| {
        let mut all = D3D12_UNORDERED_ACCESS_VIEW_DESC {
            ViewDimension: D3D12_UAV_DIMENSION_TEXTURE2D,
            ..Default::default()
        };
        if d.DepthOrArraySize > 1 {
            all.ViewDimension = D3D12_UAV_DIMENSION_TEXTURE2DARRAY;
            all.Anonymous.Texture2DArray = D3D12_TEX2D_ARRAY_UAV {
                ArraySize: u32::from(d.DepthOrArraySize),
                ..Default::default()
            };
        }
        all
    });
    // A stencil plane's twin (R8 typeless, 60): the title's view is of the
    // stencil plane if it names plane 1 or a stencil view format (22, 47).
    if d.Format.0 == 60 {
        let mut plane = 0;
        match desc.ViewDimension {
            D3D12_UAV_DIMENSION_TEXTURE2D => {
                // SAFETY: the member the dimension names.
                let mut view = unsafe { desc.Anonymous.Texture2D };
                plane = std::mem::take(&mut view.PlaneSlice);
                desc.Anonymous.Texture2D = view;
            }
            D3D12_UAV_DIMENSION_TEXTURE2DARRAY => {
                // SAFETY: the member the dimension names.
                let mut view = unsafe { desc.Anonymous.Texture2DArray };
                plane = std::mem::take(&mut view.PlaneSlice);
                desc.Anonymous.Texture2DArray = view;
            }
            _ => {}
        }
        if plane != 1 && !matches!(desc.Format.0, 22 | 47) {
            return None;
        }
        desc.Format.0 = 62;
        return Some(desc);
    }
    // None, typeless and depth formats (R16: 0, 53, 55; R32: 0, 39, 40),
    // and those of a depth-stencil format's depth plane (19 to 21, 44 to
    // 46), for the twin of such a plane.
    desc.Format.0 = match (desc.Format.0, d.Format.0) {
        (0 | 53 | 55 | 19..=21 | 44..=46, 53) => 56,
        (0 | 39 | 40 | 19..=21 | 44..=46, 39) => 41,
        (other, _) => other,
    };
    Some(desc)
}

/// The bytes of the host's constant buffer view for a title's of `size`:
/// whole 256s, and at most the 64 KiB a shader can index. The host removes
/// the device for a larger view, and the title's heap holds such sizes in
/// slots it does not use.
fn constant_bytes(size: u32) -> u32 {
    const LARGEST: u32 = 64 << 10;
    size.min(LARGEST).next_multiple_of(256)
}

/// Host CBV and raw-SRV descriptions for a constant buffer of `size` bytes at
/// `gpu` inside a buffer starting at `base` of `width` bytes (`None`: `gpu` is
/// out of `[base, base + width)` or not 16-byte aligned).
fn constant_descs(
    base: u64,
    width: u64,
    gpu: u64,
    size: u32,
) -> Option<(D3D12_CONSTANT_BUFFER_VIEW_DESC, Option<D3D12_SHADER_RESOURCE_VIEW_DESC>)> {
    let offset = gpu.checked_sub(base).filter(|&o| o < width && crate::port_cbv::raw_ok(o))?;
    let room = width - offset;
    let want = u64::from(constant_bytes(size));
    let cbv_size = want.min(room & !255) as u32;
    let cbv = if gpu.is_multiple_of(256) && cbv_size > 0 {
        D3D12_CONSTANT_BUFFER_VIEW_DESC {
            BufferLocation: gpu,
            SizeInBytes: cbv_size,
        }
    } else {
        D3D12_CONSTANT_BUFFER_VIEW_DESC::default()
    };
    let bytes = want.min(room) & !3;
    let raw = (bytes > 0).then_some(D3D12_SHADER_RESOURCE_VIEW_DESC {
        Format: DXGI_FORMAT_R32_TYPELESS,
        ViewDimension: D3D12_SRV_DIMENSION_BUFFER,
        Shader4ComponentMapping: D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING,
        Anonymous: D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
            Buffer: D3D12_BUFFER_SRV {
                FirstElement: offset / 4,
                NumElements: (bytes / 4) as u32,
                StructureByteStride: 0,
                Flags: D3D12_BUFFER_SRV_FLAG_RAW,
            },
        },
    });
    Some((cbv, raw))
}

/// Renderer port 5 ([`crate::port_cbv`]): the constant buffer of `size` bytes
/// at `gpu` of `buffer` as a constant buffer view at `at` where it can be (on
/// 256 bytes; else a null one) and a raw view of its bytes at `twin`, which
/// translated shaders read. `false` (nothing made): not on 16 bytes.
fn constant_twinned(
    buffer: &ID3D12Resource,
    gpu: u64,
    size: u32,
    at: D3D12_CPU_DESCRIPTOR_HANDLE,
    twin: D3D12_CPU_DESCRIPTOR_HANDLE,
) -> bool {
    let Some(host) = host() else { return false };
    // SAFETY: a live buffer.
    let (base, width) = unsafe { (buffer.GetGPUVirtualAddress(), buffer.GetDesc().Width) };
    let Some((cbv, raw)) = constant_descs(base, width, gpu, size) else {
        return false;
    };
    // SAFETY: slots of our heaps; the ranges lie in the live buffer.
    unsafe {
        host.device.CreateConstantBufferView(Some(&cbv), at);
        match raw {
            Some(raw) => host.device.CreateShaderResourceView(buffer, Some(&raw), twin),
            None => null_buffer_view(twin),
        }
    }
    crate::port_cbv::twinned();
    true
}

/// Makes the host descriptor for `view` at `at`: the host resource it
/// views, or `None` if it cannot.
fn make(view: &View, at: D3D12_CPU_DESCRIPTOR_HANDLE) -> Option<Kept> {
    make_twinned(view, at, None)
}

/// [`make`]; `twin`: where the raw twin of a buffer view goes
/// ([`raw_twins`]; a constant buffer's is the same view again, other views
/// have none).
fn make_twinned(
    view: &View,
    at: D3D12_CPU_DESCRIPTOR_HANDLE,
    twin: Option<D3D12_CPU_DESCRIPTOR_HANDLE>,
) -> Option<Kept> {
    let host = host()?;
    let device = &host.device;
    match view {
        &View::Constant(address, size) => {
            let shadow = crate::shadow::find(address, u64::from(size))?;
            let gpu = shadow.gpu(address);
            if let Some(twin) = twin.filter(|_| crate::port_cbv::on()) {
                // Renderer port 5: shaders read constant buffers as raw bytes
                // through the twin; a constant buffer view there would be read
                // raw, with no end on AMD.
                return constant_twinned(&shadow.buffer, gpu, size, at, twin)
                    .then(|| Some(shadow.buffer.clone()));
            }
            if gpu % 256 != 0 {
                once!(
                    address = format_args!("{address:#x}"),
                    "constant buffer not 256-byte aligned on the host"
                );
                return None;
            }
            let desc = D3D12_CONSTANT_BUFFER_VIEW_DESC {
                BufferLocation: gpu,
                SizeInBytes: constant_bytes(size),
            };
            // SAFETY: slots of our heap; the range lies in the host copy.
            unsafe {
                device.CreateConstantBufferView(Some(&desc), at);
                if let Some(twin) = twin {
                    device.CreateConstantBufferView(Some(&desc), twin);
                }
            }
            Some(Some(shadow.buffer.clone()))
        }
        View::Shader(resource, desc) => {
            let resource = *resource as crate::object::This;
            // Hardware ray tracing: the view of a console structure is a view
            // of the host structure built for it (an empty one until then).
            // Never a raw twin: a shader picks it from the heap as a structure.
            if let Some(console_va) = tlas_view_va(view)
                && crate::hwrt::active()
            {
                let (host_va, kept) = crate::hwrt::tlas_for_descriptor(console_va)?;
                // SAFETY: a slot of our heap and a live host structure.
                unsafe { device.CreateShaderResourceView(None::<&ID3D12Resource>, Some(&tlas_srv(host_va)), at) };
                return Some(Some(kept));
            }
            if let Some(copy) = crate::resource::host_copy(resource) {
                let texture = &copy.texture;
                // The title's views of textures with a stencil plane, as it
                // describes them (format, dimension, component mapping, a
                // pad, then first level, levels, plane): each distinct one
                // once. They say how its shaders read the stencil plane
                // (the lighting takes each pixel's material class and its
                // "inside a room" bit from it).
                #[cfg(feature = "diagnostics")]
                {
                    // SAFETY: a live resource.
                    let own = unsafe { texture.GetDesc() }.Format.0;
                    if matches!(own, 19..=22 | 44..=47) {
                        static SEEN: Mutex<Vec<(i32, Option<[u32; 10]>)>> = Mutex::new(Vec::new());
                        let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
                        if seen.len() < 64 && !seen.contains(&(own, *desc)) {
                            seen.push((own, *desc));
                            tracing::info!(
                                ?resource,
                                texture_format = own,
                                view = ?desc,
                                "shader view of a depth-stencil texture"
                            );
                        }
                    }
                }
                let mut desc = desc.as_ref().map(srv_desc);
                if !fits(texture, desc.as_mut().map(|d| &mut d.Format), false) {
                    return None;
                }
                // Levels on demand (`crate::tiles`): a texture made level by
                // level is shown from the first level that is the title's
                // and has memory, if the title's view starts before it (a
                // level without memory reads zeros: a black texture). The
                // title's own view mostly starts there already.
                if let Some(first) = crate::resource::first_shown(resource)
                    && first > 0
                {
                    // SAFETY: a live resource.
                    let own = unsafe { texture.GetDesc() };
                    // The texture's own view (the title gave none): all of it.
                    let whole = D3D12_SHADER_RESOURCE_VIEW_DESC {
                        Format: own.Format,
                        ViewDimension: D3D12_SRV_DIMENSION_TEXTURE2D,
                        Shader4ComponentMapping: 5768,
                        Anonymous: D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
                            Texture2D: D3D12_TEX2D_SRV {
                                MostDetailedMip: 0,
                                MipLevels: u32::MAX,
                                PlaneSlice: 0,
                                ResourceMinLODClamp: 0.0,
                            },
                        },
                    };
                    crate::tiles::show_from(desc.get_or_insert(whole), first, u32::from(own.MipLevels));
                }
                if copy.base > 0
                    && let Some(desc) = &mut desc
                {
                    // SAFETY: a plain query of a live texture.
                    let levels = u32::from(unsafe { texture.GetDesc() }.MipLevels);
                    from_base(desc, copy.base, levels);
                }
                // SAFETY: a live texture and a slot of our heap.
                unsafe {
                    device.CreateShaderResourceView(
                        texture,
                        desc.as_ref().map(std::ptr::from_ref),
                        at,
                    )
                };
                Some(Some(texture.clone()))
            } else if let (Some((data, len)), Some(desc)) =
                (crate::resource::buffer_bytes(resource), desc)
            {
                buffer_srv(data as u64, len, srv_desc(desc), at, twin)
            } else {
                None
            }
        }
        View::Unordered(resource, _counter, desc) => {
            let resource = *resource as crate::object::This;
            let Some(texture) = crate::resource::host_resource(resource) else {
                return match (crate::resource::buffer_bytes(resource), desc) {
                    (Some((data, len)), Some(desc)) => {
                        buffer_uav(data as u64, len, uav_desc(desc), at, twin)
                    }
                    _ => None,
                };
            };
            // The first such views of depth textures are logged as the
            // title describes them (format, dimension, then mip, slices and
            // plane): they say which planes shaders write, and as what.
            if crate::resource::depth_and_unordered(resource) {
                static LOGGED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
                if LOGGED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 512 {
                    tracing::info!(
                        ?resource,
                        view = ?desc,
                        "unordered access view of a depth texture"
                    );
                }
            }
            let mut desc = desc.as_ref().map(uav_desc);
            // A depth texture's unordered access is its colour twin's: the
            // host gives a depth texture none.
            let twin = crate::resource::twin_resource(resource)
                .and_then(|twin| Some((twin, twin_uav(twin, desc.as_ref())?)))
                // A view of the depth plane of a texture with a stencil
                // plane: of that plane's own twin.
                .or_else(|| {
                    let twin = crate::resource::twin_plane_resource(resource)?;
                    Some((twin, twin_uav(twin, desc.as_ref())?))
                });
            let texture = match twin {
                Some((twin, view)) => {
                    desc = Some(view);
                    twin
                }
                None => texture,
            };
            if !fits(texture, desc.as_mut().map(|d| &mut d.Format), true) {
                return None;
            }
            // SAFETY: a live texture and a slot of our heap.
            unsafe {
                device.CreateUnorderedAccessView(
                    texture,
                    None::<&ID3D12Resource>,
                    desc.as_ref().map(std::ptr::from_ref),
                    at,
                )
            };
            Some(Some(texture.clone()))
        }
        View::Sampler(words) => {
            // SAFETY: 13 words in the host's layout.
            let desc = unsafe {
                std::ptr::from_ref(words)
                    .cast::<D3D12_SAMPLER_DESC>()
                    .read_unaligned()
            };
            // SAFETY: a slot of our sampler heap.
            unsafe { device.CreateSampler(&desc, at) };
            Some(None)
        }
        View::ConsoleSampler(words) => {
            let desc = crate::sampler::console(words, crate::sampler::aniso_point_mip(device));
            // SAFETY: a slot of our sampler heap.
            unsafe { device.CreateSampler(&desc, at) };
            Some(None)
        }
        View::Placed(unordered, resource, desc) => {
            if let Some(view) = placed_texture(view) {
                return make(&view, at);
            }
            const BUFFER: u32 = 1;
            if resource[0] != BUFFER {
                let at = u64::from(desc[10]) | u64::from(desc[11]) << 32;
                if *unordered || at != 0 {
                    // shortcut: unordered access to a texture the title placed
                    // itself is not mirrored; give it a resource as shader
                    // views of such textures get when a dispatch writes one.
                    // Each texture is said once (the first 64), with how many times
                    // such a view was asked for so far: what shaders write through
                    // them is lost.
                    static SAID: Mutex<std::collections::BTreeSet<u64>> = Mutex::new(std::collections::BTreeSet::new());
                    static TIMES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                    let times = TIMES.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                    let mut said = SAID.lock().unwrap_or_else(|e| e.into_inner());
                    if (said.len() < 64 && said.insert(at)) || times.is_power_of_two() {
                        tracing::warn!(
                            address = format_args!("{at:#x}"),
                            unordered = *unordered,
                            times,
                            "placed texture view not mirrored (null): resource {resource:?}, view {:?}",
                            &desc[..10]
                        );
                    }
                }
                return None;
            }
            // The resource description's width, after the alignment.
            let len = u64::from(resource[4]) | u64::from(resource[5]) << 32;
            let address = u64::from(desc[10]) | u64::from(desc[11]) << 32;
            let words: &[u32; 10] = desc[..10].try_into().unwrap_or(&[0; 10]);
            // An empty title buffer: nothing to view, and no host copy to
            // look for (#70: such views were in flight at device removals).
            if len == 0 {
                return None;
            }
            if *unordered {
                buffer_uav(address, len, uav_desc(words), at, twin)
            } else {
                buffer_srv(address, len, srv_desc(words), at, twin)
            }
        }
    }
}

/// The view `desc` of a texture, of a host copy of its levels from `base`
/// on (`crate::resource::held_only`, or made small for want of room:
/// `crate::resource::make_small`), which has `levels` levels. What it shows
/// of larger ones is left out: a view that starts above the copy starts at
/// its level 0 and shows as many levels fewer, never more than the copy
/// has (a view past them the host refuses, and the slot read nothing). Of a
/// 2D view or a 2D array view (the title views 2D textures either way).
fn from_base(desc: &mut D3D12_SHADER_RESOURCE_VIEW_DESC, base: u32, levels: u32) {
    let levels = levels.max(1);
    let shift = |most: &mut u32, mips: &mut u32, min_lod: &mut f32| {
        let lost = base.saturating_sub(*most);
        *most = most.saturating_sub(base).min(levels - 1);
        if *mips != u32::MAX {
            *mips = mips.saturating_sub(lost).max(1).min(levels - *most);
        }
        *min_lod = (*min_lod - base as f32).max(0.0);
    };
    match desc.ViewDimension {
        D3D12_SRV_DIMENSION_TEXTURE2D => {
            // SAFETY: the member its dimension says.
            let t = unsafe { &mut desc.Anonymous.Texture2D };
            shift(&mut t.MostDetailedMip, &mut t.MipLevels, &mut t.ResourceMinLODClamp);
        }
        D3D12_SRV_DIMENSION_TEXTURE2DARRAY => {
            // SAFETY: the member its dimension says.
            let t = unsafe { &mut desc.Anonymous.Texture2DArray };
            shift(&mut t.MostDetailedMip, &mut t.MipLevels, &mut t.ResourceMinLODClamp);
        }
        _ => {}
    }
}

/// Writes of a slot with another view of the placed texture it showed,
/// since the start: the slot kept showing the old view.
pub(crate) static KEPT_VIEWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Whether a slot written with another view of the placed texture it
/// shows keeps showing the old one until the new is made;
/// `VICTORY_KEEP_VIEWS=0` makes it null at once, as before.
fn keep_views() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_KEEP_VIEWS").is_none_or(|v| v != "0"))
}

/// What the texture view a slot is written with has to do with the one it
/// shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kin {
    /// A view of the same placed texture ([`same_placed_texture`]).
    Same,
    /// A texture of the same description placed elsewhere (moved, or one of
    /// its kind).
    Moved,
    /// One of the same format and shape in another size: the same texture
    /// with more or fewer levels, as a title streams it.
    Sized,
    /// A view of the same dimension, of another texture.
    Other,
    /// A view no shader that reads the one can read.
    None,
}

impl Kin {
    /// Whether the slot goes on showing what it shows, by [`keep_shown`].
    fn kept(self, keep: u8) -> bool {
        match self {
            Kin::Same => true,
            Kin::Moved | Kin::Sized => keep >= 1,
            Kin::Other => keep >= 2,
            Kin::None => false,
        }
    }
}

/// [`Kin`] of the view `old`, which a slot shows, and `new`.
fn kin(old: &View, new: &View) -> Kin {
    if same_placed_texture(old, new) {
        return Kin::Same;
    }
    if let (View::Placed(false, a, from), View::Placed(false, b, to)) = (old, new) {
        if a[0] == 1 || b[0] == 1 || from[1] != to[1] {
            return Kin::None;
        }
        // (Width, 64 bits, height, depth and levels, format: words 4 to 8.)
        if a[0] == b[0] && a[2..13] == b[2..13] {
            return Kin::Moved;
        }
        let (wide, high) = ([a[4], b[4]].map(u64::from), [a[6], b[6]].map(u64::from));
        return if from[0] == to[0] && a[0] == b[0] && wide[0] * high[1] == wide[1] * high[0] {
            Kin::Sized
        } else {
            Kin::Other
        };
    }
    let dimension = |view: &View| match view {
        View::Placed(false, resource, desc) if resource[0] != 1 => desc[1],
        View::Shader(r, Some(desc)) if crate::resource::buffer_bytes(*r as crate::object::This).is_none() => desc[1],
        _ => 0,
    };
    match (dimension(old), dimension(new)) {
        (0, _) | (_, 0) => Kin::None,
        (a, b) if a == b => Kin::Other,
        _ => Kin::None,
    }
}

/// Whether a slot that is written with a view of another texture goes on
/// showing the one it shows until the new one is made and its upload has run
/// (`VICTORY_KEEP_SHOWN`): 0: never, it reads as zeros, then as the neutral
/// texture; 1: one of the same kind in another place or size; 2: any of the
/// same dimension; `checked` (the default): as 1, except that a texture of
/// the same description placed elsewhere ([`Kin::Moved`]) is kept only when
/// both memories begin and end with the same 4 KiB.
fn keep_shown() -> u8 {
    #[cfg(any(feature = "diagnostics", feature = "ab"))]
    if let Some(on) = crate::ab::pick("VICTORY_KEEP_SHOWN") {
        return if on { 2 } else { 0 };
    }
    static KEEP: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    *KEEP.get_or_init(|| std::env::var("VICTORY_KEEP_SHOWN").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(1))
}

/// `VICTORY_KEEP_SHOWN=checked`, on unless the variable holds a number: as 1,
/// except that a slot written with a texture of the same description placed
/// elsewhere ([`Kin::Moved`]) goes on showing the old one only where both
/// memories begin and end with the same bytes, i.e. the title moved the
/// texture. Otherwise it shows the neutral texture until the new one's upload
/// has run.
///
/// Why: "the same kind elsewhere" also matches a streamer reusing a slot for
/// a different texture of the same size and format (e.g. an albedo where a
/// mask or another character's map was), which renders rainbow-noise texels on
/// the surface until the upload lands, or a shirt showing another character's
/// map of the same size, a different one each run.
fn keep_checked() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("VICTORY_KEEP_SHOWN").map_or(true, |v| v.trim() == "checked"))
}

/// Since the start, under `VICTORY_KEEP_SHOWN=checked`: `[0]` moved slots
/// whose memories began and ended alike (kept), `[1]` moved slots whose
/// memories differed or were unreadable (shown neutral).
static CHECKED: [std::sync::atomic::AtomicU64; 2] = [const { std::sync::atomic::AtomicU64::new(0) }; 2];

/// Whether `old` stays in a slot rewritten with `new` until `new`'s upload
/// runs ([`keep_shown`], [`keep_checked`]).
fn kept_meanwhile(old: &View, new: &View) -> bool {
    match kin(old, new) {
        Kin::Same => true,
        Kin::Moved if keep_checked() => {
            let same = moved_whole(old, new);
            CHECKED[usize::from(!same)].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            same
        }
        kin => kin.kept(keep_shown()),
    }
}

/// Whether the memories of two placed texture views of one description begin
/// and end with the same bytes (4 KiB each end; title memory read as the
/// texture pass reads it). False where either cannot be read.
fn moved_whole(old: &View, new: &View) -> bool {
    let (View::Placed(false, resource, from), View::Placed(false, _, to)) = (old, new) else {
        return false;
    };
    let at = |d: &[u32]| u64::from(d[10]) | u64::from(d[11]) << 32;
    let Some(bytes) = crate::resource::placed_bytes(resource) else {
        return false;
    };
    same_ends(at(from), at(to), bytes, |at, out| crate::host::read_into(at as *const u8, out))
}

/// Whether `[a, a + bytes)` and `[b, b + bytes)` hold the same first and last
/// 4 KiB (all of them under 8 KiB), read by `read` (false: unreadable).
fn same_ends(a: u64, b: u64, bytes: u64, read: impl Fn(u64, &mut [u8]) -> bool) -> bool {
    const END: u64 = 4096;
    if a == 0 || b == 0 || bytes == 0 {
        return false;
    }
    let ends = if bytes <= 2 * END { vec![(0, bytes)] } else { vec![(0, END), (bytes - END, END)] };
    let (mut x, mut y) = (vec![0u8; END as usize * 2], vec![0u8; END as usize * 2]);
    ends.into_iter().all(|(offset, len)| {
        let len = len as usize;
        read(a + offset, &mut x[..len]) && read(b + offset, &mut y[..len]) && x[..len] == y[..len]
    })
}

/// Slots that showed a texture and were written with a view of another,
/// since the start, by [`Kin`] (moved, sized, other, none), and those of
/// them that kept what they showed.
static REWRITTEN: [std::sync::atomic::AtomicU64; 5] = [const { std::sync::atomic::AtomicU64::new(0) }; 5];

fn rewritten(kin: Kin, kept: bool) {
    use std::sync::atomic::Ordering::Relaxed;
    let class = match kin {
        Kin::Moved | Kin::Same => 0,
        Kin::Sized => 1,
        Kin::Other => 2,
        Kin::None => 3,
    };
    REWRITTEN[class].fetch_add(1, Relaxed);
    REWRITTEN[4].fetch_add(u64::from(kept), Relaxed);
    let n: u64 = REWRITTEN[..4].iter().map(|n| n.load(Relaxed)).sum();
    if n.is_multiple_of(5000) {
        tracing::info!(
            "slots that showed a texture and were written with another, since the start: {} of the same kind elsewhere, {} of another size, {} others, {} of another dimension; {} of them kept what they showed meanwhile (VICTORY_KEEP_SHOWN); moved ones checked: {} with the same bytes kept, {} with other bytes shown neutral (VICTORY_KEEP_SHOWN=checked)",
            REWRITTEN[0].load(Relaxed),
            REWRITTEN[1].load(Relaxed),
            REWRITTEN[2].load(Relaxed),
            REWRITTEN[3].load(Relaxed),
            REWRITTEN[4].load(Relaxed),
            CHECKED[0].load(Relaxed),
            CHECKED[1].load(Relaxed)
        );
    }
}

/// Diagnostics: whether a texture that a slot showed until its new one came
/// holds the new one's bytes (the title moved it), by the bytes their host
/// copies were filled from: equal, different, not known.
#[cfg(feature = "diagnostics")]
fn same_bytes(old: u64, new: u64) {
    use std::sync::atomic::Ordering::Relaxed;
    static SEEN: [std::sync::atomic::AtomicU64; 6] = [const { std::sync::atomic::AtomicU64::new(0) }; 6];
    let view = |key: u64| view_at(key as u32, (key >> 32) as u32);
    let (Some(old), Some(new)) = (view(old), view(new)) else {
        return;
    };
    let held = |view: &View| {
        let View::Placed(false, resource, desc) = view else {
            return None;
        };
        let address = u64::from(desc[10]) | u64::from(desc[11]) << 32;
        crate::resource::texture_held(crate::resource::texture_at_made(address, resource)?)
    };
    let class = match kin(&old, &new) {
        Kin::Moved => 0,
        Kin::Same | Kin::None => return,
        _ => 3,
    };
    let which = match (held(&old), held(&new)) {
        (Some(a), Some(b)) if a == b => 0,
        (Some(a), Some(b)) if a.0 == b.0 => 1,
        _ => 2,
    };
    SEEN[class + which].fetch_add(1, Relaxed);
    let n: u64 = SEEN.iter().map(|n| n.load(Relaxed)).sum();
    if n.is_multiple_of(1000) {
        let seen: Vec<u64> = SEEN.iter().map(|n| n.load(Relaxed)).collect();
        tracing::info!(
            "slots that went on showing another texture until the new one came, since the start: of one of the same kind elsewhere {} had the new one's bytes, {} others, {} not known; of others {}, {}, {}",
            seen[0], seen[1], seen[2], seen[3], seen[4], seen[5]
        );
    }
}

/// For `crate::popwatch`, since the start: slots made null as they were
/// written with another texture, such that kept the old one, slots given the
/// neutral texture, slots made null as their memory was another's.
#[cfg(feature = "diagnostics")]
pub(crate) fn pop_causes() -> [u64; 4] {
    use std::sync::atomic::Ordering::Relaxed;
    let all: u64 = REWRITTEN[..4].iter().map(|n| n.load(Relaxed)).sum();
    let kept = REWRITTEN[4].load(Relaxed);
    [all.saturating_sub(kept), kept, LATE[3].load(Relaxed), STALE[0].load(Relaxed)]
}

/// Whether a slot already made from its record is told so without the lock
/// (`VICTORY_QUICK_MIRROR=0`: with it, as before).
fn quick_mirror() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_QUICK_MIRROR").is_none_or(|v| v != "0"))
}

/// The records last seen of a heap, held ([`HostHeap::copied_begin`]).
pub(crate) struct Copied<'a> {
    at: *mut u8,
    len: usize,
    step: usize,
    _held: std::sync::MutexGuard<'a, Vec<u8>>,
}

// SAFETY: the bytes are reached through `changes` alone, whose callers take
// parts apart from one another; the guard stays with the thread that has it.
unsafe impl Sync for Copied<'_> {}

impl Copied<'_> {
    /// The slots of `records` (as the title has them now, from slot `first`
    /// on) that are not the ones last seen, which they are from here on.
    /// (`records`: as the caller read them, through the kernel, which fails on
    /// a page the title unmapped meanwhile where a read in place would fault:
    /// the title unmaps heap pages too.)
    ///
    /// # Safety
    /// No other call beside this one has any of these slots.
    pub(crate) unsafe fn changes(&self, first: u32, records: &[u8], out: &mut Vec<u32>) {
        let at = first as usize * self.step;
        let end = (at + records.len()).min(self.len);
        if at >= end {
            return;
        }
        // SAFETY: within the records held; the caller's slots alone.
        let last = unsafe { std::slice::from_raw_parts_mut(self.at.add(at), end - at) };
        changed_records(last, &records[..end - at], self.step, first, out);
    }

    /// As [`Copied::changes`] for the `count` records of title memory at
    /// `title` (slot `first` on), 32 bytes each, read where they are, each
    /// once ([`crate::safecopy::changed`]); `bits` is room. False when a page
    /// of them could not be read: those before it are done, the others
    /// stay as last seen.
    ///
    /// # Safety
    /// As [`Copied::changes`]; `title` is title memory (read by a copy that
    /// fails where a page is not there).
    pub(crate) unsafe fn changes_in_place(&self, first: u32, title: *const u8, count: usize, bits: &mut Vec<u64>, out: &mut Vec<u32>) -> bool {
        let at = first as usize * self.step;
        let count = count.min(self.len.saturating_sub(at) / 32);
        if self.step != 32 || count == 0 {
            return true;
        }
        bits.clear();
        bits.resize(count.div_ceil(64), 0);
        // SAFETY: within the records held; the caller's slots alone.
        let whole = unsafe { crate::safecopy::changed(title, self.at.add(at), count, bits) };
        for (n, &word) in bits.iter().enumerate() {
            let mut word = word;
            while word != 0 {
                out.push(first + (n * 64) as u32 + word.trailing_zeros());
                word &= word - 1;
            }
        }
        whole
    }

    /// The `count` records last seen from slot `first` on (fewer where the
    /// heap ends).
    ///
    /// # Safety
    /// As [`Copied::changes`]: no other call beside this one has any of
    /// these slots.
    pub(crate) unsafe fn seen(&self, first: u32, count: usize) -> &[u8] {
        let at = (first as usize * self.step).min(self.len);
        let len = (count * self.step).min(self.len - at);
        // SAFETY: within the records held; the caller's slots alone.
        unsafe { std::slice::from_raw_parts(self.at.add(at), len) }
    }
}

/// The records (`step` bytes each, the first is slot `first`) that differ
/// between `last` and `records` (of one length) go into `out` and `last`.
/// Most of a changed page is as it was: it is looked at sixteen records at a
/// time.
fn changed_records(last: &mut [u8], records: &[u8], step: usize, first: u32, out: &mut Vec<u32>) {
    const AT_A_TIME: usize = 16;
    let block = AT_A_TIME * step;
    for (b, (old, new)) in last.chunks_mut(block).zip(records.chunks(block)).enumerate() {
        if old == new {
            continue;
        }
        for (n, (old, new)) in old.chunks_exact_mut(step).zip(new.chunks_exact(step)).enumerate() {
            if old != new {
                old.copy_from_slice(new);
                out.push(first + (b * AT_A_TIME + n) as u32);
            }
        }
    }
}

#[cfg(test)]
mod changed_records_tests {
    use super::changed_records;

    #[test]
    fn changed_records_are_those_that_differ_one_by_one() {
        for (step, count) in [(32usize, 128usize), (32, 2048), (16, 77), (32, 5), (32, 17)] {
            let mut seed = 7u64;
            let mut random = move || {
                seed = seed.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(0x1405_7B7E_F767_814F);
                (seed >> 33) as usize
            };
            let mut last: Vec<u8> = (0..step * count).map(|_| random() as u8).collect();
            let mut now = last.clone();
            let mut differ = Vec::new();
            for slot in 0..count {
                if random() % 9 == 0 {
                    now[slot * step + random() % step] ^= 1 + (random() % 255) as u8;
                    differ.push(1000 + slot as u32);
                }
            }
            let mut out = Vec::new();
            changed_records(&mut last, &now, step, 1000, &mut out);
            assert_eq!(out, differ);
            assert_eq!(last, now);
            out.clear();
            changed_records(&mut last, &now, step, 1000, &mut out);
            assert!(out.is_empty());
        }
    }
}

/// Whether both are shader views of one texture the title placed in
/// memory: the same address and the same resource description, whatever
/// part of it each shows.
fn same_placed_texture(a: &View, b: &View) -> bool {
    match (a, b) {
        (View::Placed(false, resource, desc), View::Placed(false, other, other_desc)) => {
            // (Words 1 and 13 are the filler of the description's layout, not
            // part of what a texture is: `crate::resource::texture_at`.)
            let same = |from: usize, to: usize| resource[from..to] == other[from..to];
            resource[0] != 1 && resource[0] == other[0] && same(2, 13) && desc[10..12] == other_desc[10..12]
        }
        _ => false,
    }
}

/// A shader view of a texture the title placed in memory itself, as a view
/// of the resource made for that memory (on first use).
pub(crate) fn placed_texture(view: &View) -> Option<View> {
    const BUFFER: u32 = 1;
    let View::Placed(false, resource, desc) = view else {
        return None;
    };
    if resource[0] == BUFFER {
        return None;
    }
    let address = u64::from(desc[10]) | u64::from(desc[11]) << 32;
    let texture = crate::resource::texture_at(address, resource)?;
    crate::resource::want_level(texture, crate::resource::first_mip(desc));
    Some(View::Shader(texture as usize, desc[..10].try_into().ok()))
}

/// A null view of the kind `view` is, for a slot whose view the host
/// cannot make: unordered access (to a buffer or a 2D texture) or a shader
/// view. Writes to it are dropped, reads give zeros.
fn null_for(view: &View, at: D3D12_CPU_DESCRIPTOR_HANDLE) {
    let Some(host) = host() else { return };
    let is_buffer = |r: &usize| crate::resource::buffer_bytes(*r as crate::object::This).is_some();
    // Unordered views: whether a buffer, and the title's view dimension.
    let (buffer, dimension) = match view {
        View::Unordered(r, _, desc) => (
            is_buffer(r) || desc.is_some_and(|d| d[1] == 1),
            desc.map(|d| d[1]),
        ),
        View::Placed(true, resource, desc) => (resource[0] == 1, Some(desc[1])),
        // Shader views of buffers read nothing through a null buffer view:
        // a null 2D view where the shader expects a buffer is a mismatch
        // the hardware does not survive in general (GPU-based validation
        // reports it).
        View::Shader(r, desc) if is_buffer(r) || desc.is_some_and(|d| d[1] == 1) => {
            return null_buffer_view(at);
        }
        View::Placed(false, resource, _) if resource[0] == 1 => return null_buffer_view(at),
        // Textures: a null view of the title's dimension (1D, arrays, 3D,
        // cubes), not always 2D.
        View::Shader(_, Some(desc)) => return null_like(desc, at),
        View::Placed(false, _, desc) => {
            return null_like(desc[..10].try_into().unwrap_or(&[0; 10]), at);
        }
        View::Constant(..) => {
            let desc = D3D12_CONSTANT_BUFFER_VIEW_DESC::default();
            // SAFETY: a slot of our heap; a zero location makes a null view.
            return unsafe { host.device.CreateConstantBufferView(Some(&desc), at) };
        }
        _ => return null_view(at),
    };
    let desc = if buffer {
        D3D12_UNORDERED_ACCESS_VIEW_DESC {
            Format: DXGI_FORMAT_R32_UINT,
            ViewDimension: D3D12_UAV_DIMENSION_BUFFER,
            ..Default::default()
        }
    } else {
        null_uav_desc(dimension)
    };
    // SAFETY: a slot of our heap; a null resource is allowed with a desc.
    unsafe {
        host.device.CreateUnorderedAccessView(
            None::<&ID3D12Resource>,
            None::<&ID3D12Resource>,
            Some(&desc),
            at,
        )
    };
}

/// A null texture UAV of the title's view dimension (1D, 1D or 2D arrays,
/// 3D), 2D if it names none: a 2D null view where the shader writes a 3D
/// texture is a mismatch GPU-based validation reports (the world's wind
/// field, CS_CopyWindFieldBeforeUpdateWithSmooth, 2026-11-24).
fn null_uav_desc(dimension: Option<u32>) -> D3D12_UNORDERED_ACCESS_VIEW_DESC {
    let mut desc = D3D12_UNORDERED_ACCESS_VIEW_DESC {
        Format: DXGI_FORMAT_R32_UINT,
        ViewDimension: D3D12_UAV_DIMENSION_TEXTURE2D,
        ..Default::default()
    };
    match dimension.map(|d| D3D12_UAV_DIMENSION(d as i32)) {
        Some(D3D12_UAV_DIMENSION_TEXTURE1D) => {
            desc.ViewDimension = D3D12_UAV_DIMENSION_TEXTURE1D;
        }
        Some(D3D12_UAV_DIMENSION_TEXTURE1DARRAY) => {
            desc.ViewDimension = D3D12_UAV_DIMENSION_TEXTURE1DARRAY;
            desc.Anonymous.Texture1DArray = D3D12_TEX1D_ARRAY_UAV {
                ArraySize: 1,
                ..Default::default()
            };
        }
        Some(D3D12_UAV_DIMENSION_TEXTURE2DARRAY) => {
            desc.ViewDimension = D3D12_UAV_DIMENSION_TEXTURE2DARRAY;
            desc.Anonymous.Texture2DArray = D3D12_TEX2D_ARRAY_UAV {
                ArraySize: 1,
                ..Default::default()
            };
        }
        Some(D3D12_UAV_DIMENSION_TEXTURE3D) => {
            desc.ViewDimension = D3D12_UAV_DIMENSION_TEXTURE3D;
            desc.Anonymous.Texture3D = D3D12_TEX3D_UAV {
                WSize: u32::MAX,
                ..Default::default()
            };
        }
        _ => {}
    }
    desc
}

/// A buffer view that reads zeros (raw, as translated shaders mostly read
/// buffers).
fn null_buffer_view(at: D3D12_CPU_DESCRIPTOR_HANDLE) {
    let Some(host) = host() else { return };
    let desc = D3D12_SHADER_RESOURCE_VIEW_DESC {
        Format: DXGI_FORMAT_R32_TYPELESS,
        ViewDimension: D3D12_SRV_DIMENSION_BUFFER,
        Shader4ComponentMapping: D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING,
        Anonymous: D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
            Buffer: D3D12_BUFFER_SRV {
                NumElements: 1,
                Flags: D3D12_BUFFER_SRV_FLAG_RAW,
                ..Default::default()
            },
        },
    };
    // SAFETY: a slot of our heap; a null resource is allowed with a desc.
    unsafe {
        host.device
            .CreateShaderResourceView(None::<&ID3D12Resource>, Some(&desc), at)
    };
}

/// A texture view that reads zeros with the dimension (and mip and array
/// counts) of the title's description `words`; 2D if it names none.
fn null_like(words: &[u32; 10], at: D3D12_CPU_DESCRIPTOR_HANDLE) {
    const TEXTURES: std::ops::RangeInclusive<u32> = 2..=10;
    if !TEXTURES.contains(&words[1]) {
        return null_view(at);
    }
    let Some(host) = host() else { return };
    // One mip, one slice or cube, plane 0: fields a null view still checks.
    let mut w = [0u32; 10];
    w[1] = words[1];
    match words[1] {
        6 => {}
        7 => w[5] = 1,
        3 | 5 | 10 => (w[5], w[7]) = (1, 1),
        _ => w[5] = 1,
    }
    let mut desc = srv_desc(&w);
    desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    desc.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING;
    // SAFETY: a slot of our heap; a null resource is allowed with a desc.
    unsafe {
        host.device
            .CreateShaderResourceView(None::<&ID3D12Resource>, Some(&desc), at)
    };
}

/// A view that reads zeros, for slots whose view the host cannot make.
/// shortcut: slots with no view at all (kind unknown) get this null 2D
/// view; null buffer views there did not stop the world's low-address
/// page faults (2026-11-24, run w10), so they are not the cause.
fn null_view(at: D3D12_CPU_DESCRIPTOR_HANDLE) {
    let Some(host) = host() else { return };
    let desc = D3D12_SHADER_RESOURCE_VIEW_DESC {
        Format: DXGI_FORMAT_R8G8B8A8_UNORM,
        ViewDimension: D3D12_SRV_DIMENSION_TEXTURE2D,
        Shader4ComponentMapping: D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING,
        Anonymous: D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
            Texture2D: D3D12_TEX2D_SRV {
                MipLevels: 1,
                ..Default::default()
            },
        },
    };
    // SAFETY: a slot of our heap; a null resource is allowed with a desc.
    unsafe {
        host.device
            .CreateShaderResourceView(None::<&ID3D12Resource>, Some(&desc), at)
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rr(size: u64, offset: u64, len: u64) -> (Option<(u64, u32)>, Option<Cut>) {
        let (range, cut) = raw_range(size, offset, len);
        (range.map(|v| (v.first, v.elements)), cut)
    }

    fn range(size: u64, offset: u64, len: u64) -> Option<(u64, u32)> {
        rr(size, offset, len).0
    }

    /// The table of the first review, plus the counterexample it found: 100
    /// bytes of buffer, an offset of 112 — the clamp this replaced viewed bytes
    /// 96 to 99, which the request had asked nothing about.
    #[test]
    fn the_range_stays_inside_the_buffer() {
        assert_eq!(range(1024, 0, 256), Some((0, 64)));
        assert_eq!(range(1024, 768, 512), Some((192, 64)));
        assert_eq!(range(1024, 1024, 16), None, "a start at the end");
        assert_eq!(range(1024, 1040, 16), None, "a start past the end");
        assert_eq!(range(100, 112, 16), None, "no intersection: never the tail");
        assert_eq!(range(100, 96, 16), Some((24, 1)), "the last dword");
        assert_eq!(range(100, 96, 4), Some((24, 1)));
        assert_eq!(range(0, 0, 16), None, "an empty buffer");
        assert_eq!(range(3, 0, 16), None, "no whole dword");
        assert_eq!(range(1024, 0, 0), Some((0, 1)), "the floor of one element stands");
        assert_eq!(range(1024, 0, 1), Some((0, 1)), "as does a length under a dword");
        assert_eq!(range(1024, 3, 16), None, "not on 16 bytes");
        assert_eq!(range(1024, u64::MAX, 16), None, "no wrap, no clamp back");
        assert_eq!(range(1024, 0, u64::MAX), Some((0, 256)), "the length is cut");
    }

    /// Why a request was refused or cut, which is what the counters report.
    #[test]
    fn the_cause_is_the_one_the_counters_would_report() {
        assert_eq!(rr(100, 112, 16), (None, Some(Cut::Past)));
        assert_eq!(rr(1024, 3, 16), (None, Some(Cut::Unaligned)));
        assert_eq!(rr(1024, 0, 0), (Some((0, 1)), Some(Cut::Short)));
        assert_eq!(rr(1024, 768, 512), (Some((192, 64)), Some(Cut::Length)));
        // Nothing cut, nothing refused: no counter is touched at all.
        assert_eq!(rr(1024, 0, 256), (Some((0, 64)), None));
        assert_eq!(rr(1024, 0, 1020), (Some((0, 255)), None), "255 of 256 dwords");
    }

    /// `FirstElement` is 64-bit: a start past the 32-bit element index is kept
    /// as it is, not narrowed to `u32::MAX`.
    #[test]
    fn a_start_past_32_bits_is_kept() {
        let size = 1u64 << 40;
        let offset = (u64::from(u32::MAX) + 10) * 16;
        let range = range(size, offset, 64).expect("inside the buffer");
        assert_eq!(range.0, offset / 4);
        assert!(range.0 > u64::from(u32::MAX));
        assert_eq!(range.1, 16);
    }

    /// `NumElements` is 32-bit: the length alone is cut at `u32::MAX`.
    #[test]
    fn the_length_is_cut_at_32_bits() {
        let size = 1u64 << 40;
        assert_eq!(range(size, 0, u64::MAX), Some((0, u32::MAX)));
    }

    /// An aligned start far past a buffer is still refused: alignment is not a
    /// reason to accept a request, and the check is not reached by the
    /// unaligned case first.
    #[test]
    fn an_aligned_start_past_the_buffer_is_refused() {
        let size = 1u64 << 40;
        assert_eq!(rr(size, 1u64 << 60, 64), (None, Some(Cut::Past)));
        assert_eq!(rr(size, size, 64), (None, Some(Cut::Past)));
        assert_eq!(rr(size, size - 16, 64), (Some((size / 4 - 4, 4)), Some(Cut::Length)));
    }

    /// Every accepted range holds the four things the patch promises, and no
    /// request that the input rules allow is turned away for no reason.
    #[test]
    fn accepted_ranges_hold_their_invariant() {
        let sizes = [0u64, 1, 3, 4, 100, 1024, 4096, 1 << 30];
        let offsets = [0u64, 4, 16, 48, 96, 112, 1024, 1040, 4096, u64::MAX];
        let lens = [0u64, 1, 3, 4, 16, 512, 1 << 20, u64::MAX];
        for size in sizes {
            for offset in offsets {
                for len in lens {
                    let (range, _) = raw_range(size, offset, len);
                    let aligned = offset.is_multiple_of(16);
                    let inside = offset / 4 < size / 4;
                    match range {
                        Some(range) => {
                            assert!(range.elements > 0, "{size} {offset} {len}");
                            assert_eq!(
                                range.first,
                                offset / 4,
                                "{size} {offset} {len}: the start moved"
                            );
                            assert_eq!(range.first % 4, 0, "a raw view starts on 16 bytes");
                            assert!(
                                range.first + u64::from(range.elements) <= size / 4,
                                "{size} {offset} {len}: {} + {} past the buffer",
                                range.first,
                                range.elements
                            );
                        }
                        None => assert!(
                            !(aligned && inside),
                            "{size} {offset} {len}: refused though the rules allow it"
                        ),
                    }
                }
            }
        }
    }

    /// A view of a host copy that begins at a later level shows the same
    /// levels of it.
    #[test]
    fn views_count_from_the_first_level_of_the_host_copy() {
        let view = |first, levels, clamp| {
            let mut desc = srv_desc(&[98, 4, 5768, 0, first, levels, 0, 0, 0, 0]);
            desc.Anonymous.Texture2D.ResourceMinLODClamp = clamp;
            from_base(&mut desc, 3, 9);
            // SAFETY: the member its dimension says.
            let t = unsafe { desc.Anonymous.Texture2D };
            (t.MostDetailedMip, t.MipLevels, t.ResourceMinLODClamp)
        };
        assert_eq!(view(3, 4, 0.0), (0, 4, 0.0));
        assert_eq!(view(5, u32::MAX, 5.5), (2, u32::MAX, 2.5));
        // (Two levels the copy has not.)
        assert_eq!(view(1, 4, 0.0), (0, 2, 0.0));
        // Never more levels than the copy has (9).
        assert_eq!(view(3, 12, 0.0), (0, 9, 0.0));
        // A copy made small for want of room (`resource::make_small`): the
        // title's level 8 on, 4 levels; a view of the whole texture shows
        // all of it, one of its last level that one.
        let small = |first, levels| {
            let mut desc = srv_desc(&[98, 4, 5768, 0, first, levels, 0, 0, 0, 0]);
            from_base(&mut desc, 8, 4);
            // SAFETY: the member its dimension says.
            let t = unsafe { desc.Anonymous.Texture2D };
            (t.MostDetailedMip, t.MipLevels)
        };
        assert_eq!(small(0, 12), (0, 4));
        assert_eq!(small(0, u32::MAX), (0, u32::MAX));
        assert_eq!(small(11, 1), (3, 1));
        assert_eq!(small(13, 1), (3, 1), "past the copy: its last level");
        // A 2D array view of it shifts the same way.
        let mut array = D3D12_SHADER_RESOURCE_VIEW_DESC {
            Format: DXGI_FORMAT_BC7_UNORM,
            ViewDimension: D3D12_SRV_DIMENSION_TEXTURE2DARRAY,
            Shader4ComponentMapping: 5768,
            Anonymous: D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
                Texture2DArray: D3D12_TEX2D_ARRAY_SRV {
                    MostDetailedMip: 2,
                    MipLevels: 10,
                    FirstArraySlice: 0,
                    ArraySize: 1,
                    PlaneSlice: 0,
                    ResourceMinLODClamp: 0.0,
                },
            },
        };
        from_base(&mut array, 8, 4);
        // SAFETY: the member its dimension says.
        let t = unsafe { array.Anonymous.Texture2DArray };
        assert_eq!((t.MostDetailedMip, t.MipLevels), (0, 4));
    }

    /// 2D textures and arrays have a neutral stand-in (1D, 3D and cubes too
    /// with `VICTORY_NEUTRAL_ALL_KINDS`), others a null view.
    #[test]
    fn a_texture_not_there_yet_has_a_neutral_stand_in() {
        let Some(host) = host() else { return };
        // SAFETY: plain heap creation and queries.
        unsafe {
            let heap: ID3D12DescriptorHeap = host
                .device
                .CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                    Type: D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV,
                    NumDescriptors: 1,
                    ..Default::default()
                })
                .unwrap();
            let at = heap.GetCPUDescriptorHandleForHeapStart();
            let view = |dimension| View::Shader(0, Some([98, dimension, 5768, 0, 0, 1, 0, 1, 0, 0]));
            assert!(neutral_for(&view(4), at).is_some());
            assert!(neutral_for(&view(5), at).is_some());
            // 1D, 3D and cube views: a stand-in of their kind
            // (`VICTORY_NEUTRAL_ALL_KINDS`), else a null view.
            for dimension in [2, 3, 8, 9, 10] {
                assert_eq!(neutral_for(&view(dimension), at).is_some(), neutral_all_kinds(), "dimension {dimension}");
            }
            // Multisampled views never.
            assert!(neutral_for(&view(6), at).is_none());
            assert!(host.device.GetDeviceRemovedReason().is_ok());
        }
    }

    /// Memory past the levels a slot's view shows is not its texture's.
    #[test]
    fn packed_little_textures_leave_their_neighbours_alone() {
        let mut spans = Spans::default();
        assert_eq!(spans.rule, Rule::Start);
        // Four 512-byte textures one after another in one 4 KiB block.
        let base = 0x7_2000_0000u64;
        let little = |n: u64| (base + n * 0x200, base + n * 0x200 + 0x200);
        for n in 0..4u32 {
            let (a, b) = little(u64::from(n));
            assert!(spans.note(10 + n, a, b, true).is_empty(), "texture {n}");
        }
        // Each written again: still nobody else made stale.
        for n in (0..4u32).rev() {
            let (a, b) = little(u64::from(n));
            assert!(spans.note(10 + n, a, b, true).is_empty());
        }
        assert_eq!(spans.slots_at(little(2).0), vec![12]);
        // A view starting inside one of them (not at its start) takes its
        // place, and only its while it ends inside it too; one reaching into
        // the next takes that one's as well.
        assert_eq!(spans.note(20, little(1).0 + 0x40, little(1).0 + 0x1c0, true), vec![11]);
        assert_eq!(spans.note(21, little(2).0 + 0x40, little(2).0 + 0x240, true), vec![12, 13]);
        assert_eq!(spans.slots_at(little(0).0), vec![10]);
        // A large texture keeps its whole 4 KiB head: a view 2 KiB in is
        // inside it, one 8 KiB in is not.
        let big = 0x7_3000_0000u64;
        assert!(spans.note(30, big, big + 0x40000, true).is_empty());
        assert_eq!(spans.note(31, big + 0x800, big + 0x40800, true), vec![30]);
        assert!(spans.note(32, big + 0x2000, big + 0x42000, true).is_empty());
    }

    /// The head rule's test: the later view begins within the earlier one's
    /// first 4 KiB, or within all of it if it is shorter.
    #[test]
    fn heads_meet_inside_the_shorter_head() {
        assert!(heads_meet(0x1000, 0x5000, 0x1800, 0x2000));
        assert!(heads_meet(0x1800, 0x2000, 0x1000, 0x5000), "either order");
        assert!(!heads_meet(0x1000, 0x5000, 0x2000, 0x3000), "past the 4 KiB head");
        assert!(!heads_meet(0x1000, 0x1100, 0x1100, 0x1200), "right after a short one");
        assert!(heads_meet(0x1000, 0x1100, 0x10ff, 0x1200));
        assert!(heads_meet(0x1000, 0x1100, 0x1000, 0x1080), "the same start");
    }

    /// Memory past the levels a slot's view shows is not its texture's.
    #[test]
    fn a_view_of_smaller_levels_is_not_told_of_memory_past_them() {
        let mut spans = Spans::default();
        spans.note(1, 0x10000, 0x50000, true);
        spans.shows(1, 3, 0x12000);
        spans.note(2, 0x10000, 0x50000, true);
        spans.shows(2, 0, 0x50000);
        assert_eq!(spans.slots_holding(0x11000, 0x11800), vec![1, 2]);
        assert_eq!(spans.slots_holding(0x20000, 0x21000), vec![2]);
        assert_eq!(spans.slots_in(0x20000, 0x21000), vec![2]);
        spans.forget(2);
        assert!(spans.slots_in(0x20000, 0x21000).is_empty());
        assert_eq!(spans.slots_in(0x0, 0x10001), vec![1]);
    }

    /// A texture filled with less than was mapped is looked at again, but
    /// not for ever: memory that is shown and cannot be read ends it, and a
    /// filling that got everything starts the count anew.
    #[test]
    fn a_short_filling_is_looked_at_again_a_few_times() {
        // An address no other test names.
        let start = 0x7fee_1234_0000u64;
        let pending = || super::SHORT.lock().unwrap().0.remove(&start);
        for _ in 0..super::SHORT_IN_A_ROW {
            super::read_short(start);
            assert!(pending());
        }
        super::read_short(start);
        assert!(!pending());
        super::read_all(start);
        super::read_short(start);
        assert!(pending());
        super::read_all(start);
    }

    /// A null texture UAV keeps the title's dimension (3D for the world's
    /// wind field), and is 2D when the title names none.
    #[test]
    fn null_uavs_keep_the_titles_dimension() {
        let d = null_uav_desc(Some(8));
        assert_eq!(d.ViewDimension, D3D12_UAV_DIMENSION_TEXTURE3D);
        // SAFETY: the member the dimension names.
        assert_eq!(unsafe { d.Anonymous.Texture3D.WSize }, u32::MAX);
        let d = null_uav_desc(Some(5));
        assert_eq!(d.ViewDimension, D3D12_UAV_DIMENSION_TEXTURE2DARRAY);
        // SAFETY: the member the dimension names.
        assert_eq!(unsafe { d.Anonymous.Texture2DArray.ArraySize }, 1);
        let dimension = |d| null_uav_desc(d).ViewDimension;
        assert_eq!(dimension(Some(2)), D3D12_UAV_DIMENSION_TEXTURE1D);
        assert_eq!(dimension(Some(4)), D3D12_UAV_DIMENSION_TEXTURE2D);
        assert_eq!(dimension(None), D3D12_UAV_DIMENSION_TEXTURE2D);
        // Multisampled UAVs need a cap; they stay 2D.
        assert_eq!(dimension(Some(6)), D3D12_UAV_DIMENSION_TEXTURE2D);
    }

    /// What the texture code asks of the spans (levels on demand): where
    /// the next texture starts inside a span, the lowest level a view of a
    /// texture shows, and a texture's slots.
    #[test]
    fn spans_say_the_next_start_and_the_lowest_level_viewed() {
        let mut spans = Spans::default();
        // A 512x512 texture of 0x56000 bytes viewed from levels 3 and 1,
        // and the next one 0x6000 after it (run 188).
        spans.note(1, 0x1_0000, 0x1_0000 + 0x5_6000, true);
        spans.shows(1, 3, u64::MAX);
        spans.note(2, 0x1_0000, 0x1_0000 + 0x5_6000, true);
        spans.shows(2, 1, u64::MAX);
        spans.note(3, 0x1_6000, 0x1_6000 + 0x5_6000, true);
        assert_eq!(spans.next_start(0x1_0000, 0x1_0000 + 0x5_6000), Some(0x1_6000));
        assert_eq!(spans.next_start(0x1_6000, 0x1_6000 + 0x5_6000), None);
        assert_eq!(spans.first_viewed(0x1_0000), Some(1));
        assert_eq!(spans.first_viewed(0x1_6000), None);
        assert_eq!(spans.slots_at(0x1_0000), vec![1, 2]);
        // The view from level 1 goes: the texture is viewed from level 3.
        spans.forget(2);
        assert_eq!(spans.first_viewed(0x1_0000), Some(3));
    }

    /// Views of one placed texture are told from views of others by the
    /// address and the resource description, not by what they show.
    #[test]
    fn views_of_one_placed_texture_are_told_by_address_and_description() {
        let texture = [3, 0, 0, 0, 512, 0, 512, 0x8_0001, 98, 1, 0, 0x105, 0, 0];
        let view = |resource: [u32; 14], first_mip: u32, address: u32| {
            let mut desc = [0u32; 16];
            (desc[0], desc[1], desc[4], desc[5], desc[10], desc[11]) = (98, 4, first_mip, 8 - first_mip, address, 0xb);
            View::Placed(false, resource, desc)
        };
        let low = view(texture, 3, 0x1000_0000);
        // more mips of the same texture
        assert!(same_placed_texture(&low, &view(texture, 0, 0x1000_0000)));
        // another address, another description, a buffer, an unordered view
        assert!(!same_placed_texture(&low, &view(texture, 3, 0x2000_0000)));
        let mut wider = texture;
        wider[4] = 1024;
        assert!(!same_placed_texture(&low, &view(wider, 3, 0x1000_0000)));
        let mut buffer = texture;
        buffer[0] = 1;
        assert!(!same_placed_texture(&view(buffer, 3, 0x1000_0000), &view(buffer, 3, 0x1000_0000)));
        let View::Placed(_, resource, desc) = low.clone() else { unreachable!() };
        assert!(!same_placed_texture(&low, &View::Placed(true, resource, desc)));
        assert!(!same_placed_texture(&low, &View::Shader(0, None)));
    }

    #[test]
    fn structure_views_report_their_location_as_view_address() {
        const STRUCTURE: u32 = 11;
        let location = 0x0000_0007_8000_1200u64;
        let mut srv = [0u32; 10];
        srv[1] = STRUCTURE;
        assert_eq!(view_address(&View::Shader(0, Some(srv))), None);
        srv[4] = location as u32;
        srv[5] = (location >> 32) as u32;
        assert_eq!(view_address(&View::Shader(0, Some(srv))), Some(location));

        let mut placed = [0u32; 16];
        placed[1] = STRUCTURE;
        assert_eq!(view_address(&View::Placed(false, [0; 14], placed)), None);
        placed[4] = location as u32;
        placed[5] = (location >> 32) as u32;
        assert_eq!(
            view_address(&View::Placed(false, [0; 14], placed)),
            Some(location)
        );
    }

    #[test]
    fn ranges_that_touch_are_one() {
        let mut ranges = vec![(40, 50), (30, 40), (35, 40), (10, 20), (45, 60), (60, 61), (1, 1)];
        join(&mut ranges);
        assert_eq!(ranges, [(1, 1), (10, 20), (30, 61)]);
        join(&mut ranges);
        assert_eq!(ranges.len(), 3);
    }

    /// Typed buffer views of integer formats are marked in the table of
    /// strides; float, normalized, raw and structured ones are not.
    #[test]
    fn integer_typed_buffer_views_are_marked_in_the_table_of_strides() {
        use victory_shader::emit::{VIEW_INTEGER, VIEW_SIGNED};
        // Format, dimension (buffer), first element, count, stride, counter, flags.
        let uav = |format, stride, flags| View::Unordered(0, 0, Some([format, 1, 0, 0, 64, stride, 0, 0, flags, 0]));
        assert_eq!(view_kind(&uav(12, 0, 0)), VIEW_INTEGER, "R16G16B16A16_UINT");
        assert_eq!(view_kind(&uav(59, 0, 0)), VIEW_INTEGER | VIEW_SIGNED, "R16_SINT");
        assert_eq!(view_kind(&uav(10, 0, 0)), 0, "R16G16B16A16_FLOAT");
        assert_eq!(view_kind(&uav(58, 0, 0)), 0, "R16_SNORM");
        assert_eq!(view_kind(&uav(39, 0, 1)), 0, "raw");
        assert_eq!(view_kind(&uav(0, 16, 0)), 0, "structured");
        assert_eq!(view_stride(&uav(12, 0, 0)), Some(8));
    }

    /// What may stand for a texture that is not there yet: one of its kind in
    /// another place or size; another one only if asked; nothing a shader
    /// cannot read in its place.
    #[test]
    fn a_slot_shows_on_what_can_stand_for_its_new_texture() {
        let texture = [3, 0, 0, 0, 512, 0, 256, 0x8_0001, 98, 1, 0, 0x105, 0, 0];
        let view = |resource: [u32; 14], format: u32, dimension: u32, address: u32| {
            let mut desc = [0u32; 16];
            (desc[0], desc[1], desc[10], desc[11]) = (format, dimension, address, 0xb);
            View::Placed(false, resource, desc)
        };
        let old = view(texture, 98, 4, 0x1000_0000);
        let mut twice = texture;
        (twice[4], twice[6], twice[7]) = (1024, 512, 0x9_0001);
        let mut square = texture;
        square[6] = 512;
        let mut buffer = texture;
        buffer[0] = 1;
        assert_eq!(kin(&old, &view(texture, 98, 4, 0x1000_0000)), Kin::Same);
        assert_eq!(kin(&old, &view(texture, 98, 4, 0x2000_0000)), Kin::Moved);
        assert_eq!(kin(&old, &view(twice, 98, 4, 0x2000_0000)), Kin::Sized);
        assert_eq!(kin(&old, &view(square, 98, 4, 0x2000_0000)), Kin::Other);
        assert_eq!(kin(&old, &view(twice, 83, 4, 0x2000_0000)), Kin::Other);
        assert_eq!(kin(&old, &view(texture, 98, 9, 0x2000_0000)), Kin::None);
        assert_eq!(kin(&old, &view(buffer, 98, 1, 0x2000_0000)), Kin::None);
        for (kin, kept) in [(Kin::Same, [true; 3]), (Kin::Moved, [false, true, true]), (Kin::Sized, [false, true, true]), (Kin::Other, [false, false, true]), (Kin::None, [false; 3])] {
            assert_eq!([0, 1, 2].map(|keep| kin.kept(keep)), kept, "{kin:?}");
        }
    }

    /// A constant buffer view larger than the host takes is cut to what it
    /// takes: the device, which such a view removes, stays.
    #[test]
    fn an_oversized_constant_buffer_view_leaves_the_device_alive() {
        let Some(host) = host() else {
            return; // no host GPU
        };
        let Some(heap) = HostHeap::new(false, 4) else {
            return;
        };
        // SAFETY: a plain device query.
        let alive = || unsafe { host.device.GetDeviceRemovedReason() }.is_ok();
        // Made first: an allocation that fails on a removed device must not
        // end the test early.
        let (buffer, _) = host.upload_buffer(1 << 20).expect("an upload buffer");
        let memory = vec![0u8; 2 << 20];
        let at = (memory.as_ptr() as u64).next_multiple_of(64 << 10);
        for size in [969_472u32, 896_256] {
            assert!(make(&View::Constant(at, size), heap.cpu(0)).is_some());
            assert!(alive(), "a view of {size} bytes");
        }
        // SAFETY: a live upload buffer.
        heap.constant_at(1, &buffer, unsafe { buffer.GetGPUVirtualAddress() }, 969_472);
        assert!(alive(), "a view of the list's own memory");
        assert_eq!(constant_bytes(480), 512);
        assert_eq!(constant_bytes(64 << 10), 64 << 10);
        assert_eq!(constant_bytes(u32::MAX), 64 << 10);
    }

    /// A null 3D UAV made on the real device leaves it alive.
    #[test]
    fn null_3d_uav_is_accepted_by_the_device() {
        let Some(host) = host() else {
            return; // no host GPU
        };
        let Some(heap) = HostHeap::new(false, 4) else {
            return;
        };
        let view = View::Unordered(0, 0, Some([28, 8, 0, 0, 0, 0, 0, 0, 0, 0]));
        null_for(&view, heap.cpu(0));
        // SAFETY: a plain device query.
        assert!(unsafe { host.device.GetDeviceRemovedReason() }.is_ok());
    }

    /// Dynamic slots stay taken until given back, and runs do not wrap.
    #[test]
    fn a_structured_view_made_raw_passes_the_host_check() {
        // 100 elements of 20 bytes from element 8, in a copy that starts 32
        // bytes before the view's memory: bytes 192..2192.
        let (first, count) = raw_window(32, 8, 100, 20).unwrap();
        assert_eq!((first, count), (48, 500));
        assert!(buffer_view_ok(DXGI_FORMAT_R32_TYPELESS, first, count, 0, true, 4096, false));
        // the format a raw view must name; the structured one's is refused
        assert!(!buffer_view_ok(DXGI_FORMAT_UNKNOWN, first, count, 0, true, 4096, false));
        // past the buffer, not on 16 bytes, no elements
        assert!(!buffer_view_ok(DXGI_FORMAT_R32_TYPELESS, first, count, 0, true, 2000, false));
        assert!(raw_window(4, 0, 100, 20).is_none());
        assert!(!buffer_view_ok(DXGI_FORMAT_R32_TYPELESS, 0, 0, 0, true, 4096, false));
        // a structured view the host takes as it is
        assert!(buffer_view_ok(DXGI_FORMAT_UNKNOWN, 1, 10, 12, false, 4096, false));
    }

    #[test]
    fn formats_without_buffer_support_fail_the_host_check() {
        let Some(host) = host() else {
            eprintln!("no host GPU; skipped");
            return;
        };
        for format in [DXGI_FORMAT_R8G8B8A8_UNORM_SRGB, DXGI_FORMAT_D32_FLOAT] {
            let mut support = D3D12_FEATURE_DATA_FORMAT_SUPPORT {
                Format: format,
                ..Default::default()
            };
            // SAFETY: a plain query into our own structure.
            unsafe {
                host.device.CheckFeatureSupport(
                    D3D12_FEATURE_FORMAT_SUPPORT,
                    (&raw mut support).cast(),
                    size_of_val(&support) as u32,
                )
            }
            .unwrap();
            assert_eq!(support.Support1.0 & D3D12_FORMAT_SUPPORT1_BUFFER.0, 0);
            assert!(
                !buffer_view_ok(format, 0, 16, 0, false, 4096, false),
                "format {} has no buffer support, but its view passed validation",
                format.0
            );
        }
    }

    #[test]
    fn a_srv_buffer_format_is_not_necessarily_a_uav_format() {
        let Some(host) = host() else {
            eprintln!("no host GPU; skipped");
            return;
        };
        let format = DXGI_FORMAT_R32G32B32_FLOAT;
        let mut support = D3D12_FEATURE_DATA_FORMAT_SUPPORT {
            Format: format,
            ..Default::default()
        };
        // SAFETY: a plain query into our own structure.
        unsafe {
            host.device.CheckFeatureSupport(
                D3D12_FEATURE_FORMAT_SUPPORT,
                (&raw mut support).cast(),
                size_of_val(&support) as u32,
            )
        }
        .unwrap();
        assert_ne!(support.Support1.0 & D3D12_FORMAT_SUPPORT1_BUFFER.0, 0);
        let uav = support.Support1.0 & D3D12_FORMAT_SUPPORT1_TYPED_UNORDERED_ACCESS_VIEW.0 != 0;
        assert!(buffer_view_ok(format, 0, 16, 0, false, 4096, false));
        assert_eq!(buffer_view_ok(format, 0, 16, 0, false, 4096, true), uav);
    }

    #[test]
    fn supported_typed_buffer_views_stay_available() {
        let Some(_) = host() else {
            eprintln!("no host GPU; skipped");
            return;
        };
        for format in [DXGI_FORMAT_R32_FLOAT, DXGI_FORMAT_R32_UINT] {
            for uav in [false, true] {
                assert!(buffer_view_ok(format, 2, 16, 0, false, 4096, uav));
                assert!(!buffer_view_ok(format, 1020, 16, 0, false, 4096, uav));
                assert!(!buffer_view_ok(format, 0, 0, 0, false, 4096, uav));
            }
        }
    }

    /// The raw twin of a view shows the same bytes: typed and structured ones
    /// that begin on 16 bytes, whole dwords, none past the buffer.
    #[test]
    fn raw_twins_show_the_views_bytes() {
        let (u16s, u32s, none) = (DXGI_FORMAT(57), DXGI_FORMAT(42), DXGI_FORMAT_UNKNOWN);
        assert_eq!(twin_window(u32s, 4, 10, 0, false, 4096), Some((4, 10, 0)));
        assert_eq!(twin_window(u16s, 8, 7, 0, false, 4096), Some((4, 4, 0)));
        // the last dword would reach past the buffer
        assert_eq!(twin_window(u16s, 8, 7, 0, false, 30), Some((4, 3, 0)));
        assert_eq!(twin_window(none, 2, 3, 24, false, 4096), Some((12, 18, 0)));
        assert_eq!(twin_window(DXGI_FORMAT_R32_TYPELESS, 8, 5, 0, true, 4096), Some((8, 5, 0)));
        // where no raw view begins: from the 16 bytes below
        assert_eq!(twin_window(none, 1, 3, 24, false, 4096), Some((4, 20, 8)));
        assert_eq!(twin_window(u32s, 1, 10, 0, false, 4096), Some((0, 11, 4)));
        assert_eq!(twin_window(u32s, 1, 10, 0, false, 4), None);
    }

    /// Renderer port 5 (`port_cbv`): constant buffer twins require 16-byte
    /// alignment, keep a null CBV when not 256-byte aligned (or under 256
    /// bytes of room), and clamp without overflowing 32-bit width.
    #[test]
    fn constant_buffer_raw_twins_respect_alignment_and_bounds() {
        let base = 0x1_0000_0000u64;
        // Not 16-byte aligned or outside the buffer -> rejected.
        assert!(constant_descs(base, 4096, base + 8, 64).is_none());
        assert!(constant_descs(base, 4096, base + 4096, 64).is_none());
        assert!(constant_descs(base, 4096, base - 16, 64).is_none());
        // 16-byte aligned (not 256): null CBV, raw SRV covers rounded CB bytes.
        let (cbv, raw) = constant_descs(base, 4096, base + 16, 64).unwrap();
        assert_eq!((cbv.BufferLocation, cbv.SizeInBytes), (0, 0));
        // SAFETY: `raw` is a buffer SRV initialized above.
        let buf = unsafe { raw.unwrap().Anonymous.Buffer };
        assert_eq!((buf.FirstElement, buf.NumElements, buf.Flags), (4, 64, D3D12_BUFFER_SRV_FLAG_RAW));
        // 256-byte aligned with >4 GiB remaining width: CBV is not truncated.
        let (cbv, raw) = constant_descs(base, 0x1_0000_1000, base + 256, 300).unwrap();
        assert_eq!((cbv.BufferLocation, cbv.SizeInBytes), (base + 256, 512));
        // SAFETY: `raw` is a buffer SRV initialized above.
        let buf = unsafe { raw.unwrap().Anonymous.Buffer };
        assert_eq!((buf.FirstElement, buf.NumElements), (64, 128));
        // 256-byte aligned with <256 bytes of room: null CBV, raw SRV clamped.
        let (cbv, raw) = constant_descs(base, 320, base + 256, 64).unwrap();
        assert_eq!((cbv.BufferLocation, cbv.SizeInBytes), (0, 0));
        // SAFETY: `raw` is a buffer SRV initialized above.
        let buf = unsafe { raw.unwrap().Anonymous.Buffer };
        assert_eq!((buf.FirstElement, buf.NumElements), (64, 16));
        // Zero-size CBV: null CBV, no raw SRV.
        let (cbv, raw) = constant_descs(base, 4096, base, 0).unwrap();
        assert_eq!((cbv.BufferLocation, cbv.SizeInBytes), (0, 0));
        assert!(raw.is_none());
    }

    /// Descriptor handles name opaque, driver-defined objects. Check the
    /// copied view by executing a shader rather than reading private bytes.
    #[test]
    fn views_are_made_beside_the_heap_and_copied_in() {
        let Some(host) = host() else {
            eprintln!("no D3D12 host; skipped");
            return;
        };

        let Some(heap) = HostHeap::new(false, 4) else {
            eprintln!("no descriptor heap; skipped");
            return;
        };

        let copy_enabled =
            std::env::var_os("VICTORY_VIEW_COPY")
                .is_none_or(|v| v != "0");

        if copy_enabled {
            let (Some(a), Some(b)) =
                (staged(false, 0), staged(false, 1))
            else {
                eprintln!("no staging descriptors; skipped");
                return;
            };

            assert_ne!(a.ptr, b.ptr);

            let other = std::thread::spawn(|| {
                staged(false, 0).map(|h| h.ptr)
            })
            .join()
            .unwrap()
            .expect("another thread's staging slot");

            assert_ne!(a.ptr, other);
        } else {
            assert!(staged(false, 0).is_none());
        }

        // Synthetic test data only. The CPU fills mapped system memory,
        // the GPU reads the SRV and writes four result dwords, and the CPU
        // examines those results after synchronous completion.
        const CS: &str = r#"
#define RS "DescriptorTable(SRV(t0, flags=DESCRIPTORS_VOLATILE)), UAV(u0)"

ByteAddressBuffer source : register(t0);
RWByteAddressBuffer output : register(u0);

[RootSignature(RS)]
[numthreads(1, 1, 1)]
void main() {
    uint size;
    source.GetDimensions(size);

    uint last = size >= 4 ? size - 4 : 0;

    output.Store(0, source.Load(0));
    output.Store(4, source.Load(last));
    output.Store(8, source.Load(size));
    output.Store(12, size);
}
"#;

        let code = crate::host::compile(
            CS,
            windows::core::s!("main"),
            windows::core::s!("cs_5_1"),
        )
        .expect("descriptor test shader");

        // SAFETY: compiled bytecode and a live device.
        let root: ID3D12RootSignature = unsafe {
            host.device.CreateRootSignature(0, &code)
        }
        .expect("descriptor test root signature");

        // SAFETY: the root signature and bytecode outlive the call.
        let pso: ID3D12PipelineState = unsafe {
            host.device.CreateComputePipelineState(
                &D3D12_COMPUTE_PIPELINE_STATE_DESC {
                    pRootSignature: std::mem::transmute_copy(&root),
                    CS: D3D12_SHADER_BYTECODE {
                        pShaderBytecode: code.as_ptr().cast(),
                        BytecodeLength: code.len(),
                    },
                    ..Default::default()
                }
            )
        }
        .expect("descriptor test pipeline");

        let (buffer, source_ptr) = host
            .shared_buffer(1 << 16)
            .expect("source buffer");

        let (output, output_ptr) = host
            .shared_buffer(256)
            .expect("output buffer");

        let index = heap.dynamic(1).expect("dynamic slot");

        // SAFETY: the source mapping contains 65536 writable bytes.
        unsafe {
            for i in 0..16384usize {
                source_ptr
                    .cast::<u32>()
                    .add(i)
                    .write_volatile(0xA500_0000u32 | i as u32);
            }
        }

        let read_descriptor = || -> [u32; 4] {
            let list = host.new_list().expect("descriptor test list");

            // SAFETY: live resources, mapped output and a valid slot.
            // Each earlier dispatch has completed before the next write.
            unsafe {
                for i in 0..4 {
                    output_ptr
                        .cast::<u32>()
                        .add(i)
                        .write_volatile(0xDEAD_BEEF);
                }

                list.list.SetDescriptorHeaps(
                    &[Some(heap.heap.clone())]
                );

                list.list.SetComputeRootSignature(&root);
                list.list.SetPipelineState(&pso);

                list.list.SetComputeRootDescriptorTable(
                    0,
                    heap.gpu_handle(index),
                );

                list.list.SetComputeRootUnorderedAccessView(
                    1,
                    output.GetGPUVirtualAddress(),
                );

                list.list.Dispatch(1, 1, 1);
            }

            list.close();
            host.execute(&[&list]);

            // SAFETY: synchronous execution has completed, and the
            // mapping contains at least four readable dwords.
            unsafe {
                std::array::from_fn(|i| {
                    output_ptr
                        .cast::<u32>()
                        .add(i)
                        .read_volatile()
                })
            }
        };

        // 256 dwords starting at dword 16.
        heap.raw_at(index, &buffer, 64, 1024);

        let first = read_descriptor();

        assert_eq!(
            first,
            [0xA500_0010, 0xA500_010F, 0, 1024],
            "initial view must preserve address, size and bounds"
        );

        // Rewrite the same slot with a different offset and length.
        // 128 dwords starting at dword 32.
        heap.raw_at(index, &buffer, 128, 512);

        let second = read_descriptor();

        assert_eq!(
            second,
            [0xA500_0020, 0xA500_009F, 0, 512],
            "rewritten view must not retain its old address or size"
        );

        // The null view must no longer expose the previous resource.
        // Do not require a particular reported null-view dimension.
        heap.null_raw_at(index);

        let null = read_descriptor();

        assert_eq!(
            &null[..3],
            &[0, 0, 0],
            "null descriptor must read zeros"
        );

        // SAFETY: a plain query on a live device.
        assert!(unsafe {
            host.device.GetDeviceRemovedReason()
        }.is_ok());
    }


    /// A raw view moved on by some dwords says so in its descriptor, on a
    /// card whose descriptors are what we take them for; on another nothing
    /// is changed.
    #[test]
    fn a_raw_view_is_moved_only_where_its_descriptor_says_where_it_is() {
        let (Some(host), Some(at)) = (host(), staged(false, 1)) else {
            return; // no host GPU here
        };
        let (buffer, _) = host.shared_buffer(1 << 16).unwrap();
        let desc = D3D12_SHADER_RESOURCE_VIEW_DESC {
            Format: DXGI_FORMAT_R32_TYPELESS,
            ViewDimension: D3D12_SRV_DIMENSION_BUFFER,
            Shader4ComponentMapping: D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING,
            Anonymous: D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
                Buffer: D3D12_BUFFER_SRV {
                    FirstElement: 8,
                    NumElements: 100,
                    StructureByteStride: 0,
                    Flags: D3D12_BUFFER_SRV_FLAG_RAW,
                },
            },
        };
        // SAFETY: this thread's slot, a live buffer.
        let start = unsafe {
            host.device.CreateShaderResourceView(&buffer, Some(&desc), at);
            buffer.GetGPUVirtualAddress() + 32
        };
        let words = || {
            let mut bytes = [0u8; 32];
            assert!(crate::host::read_into(at.ptr as *const u8, &mut bytes));
            bytes
        };
        let before = words();
        assert!(!move_raw(at, start + 16, 400, 8), "another address");
        assert!(!move_raw(at, start, 404, 8), "another size");
        assert!(!move_raw(at, start, 400, 400), "nothing left");
        assert_eq!(words(), before);
        if move_raw(at, start, 400, 8) {
            let moved = words();
            assert_eq!(moved[..8], (start + 8).to_le_bytes());
            assert_eq!(moved[8..12], 392u32.to_le_bytes());
            assert_eq!(moved[12..], before[12..]);
        } else {
            assert_eq!(words(), before);
        }
    }

    /// A list's own view slots, like the staged twin slot, are slots whose
    /// descriptors may be moved ([`beside`]); slots past them, and a slot of
    /// a heap the card sees, are not.
    #[test]
    fn a_list_views_twin_slot_may_be_moved() {
        let Some(views) = ListViews::new() else {
            return; // no host GPU here
        };
        assert!(beside(views.slot(1)), "a twin of the list's views");
        assert!(beside(views.slot(ListViews::SLOTS - 1)), "its last slot");
        let past = D3D12_CPU_DESCRIPTOR_HANDLE { ptr: views.slot(ListViews::SLOTS - 1).ptr + views.step };
        assert!(!beside(past), "past its slots");
        assert!(!beside(D3D12_CPU_DESCRIPTOR_HANDLE { ptr: 0 }), "no slot");
        if let Some(staged) = staged(false, 1) {
            assert!(beside(staged), "the staged twin slot, as before");
        }
    }

    /// A list's twin of a raw view 8 bytes off 16 is moved there, not left
    /// null, on a card whose descriptors [`move_raw`] knows.
    #[test]
    fn a_list_views_unaligned_twin_is_moved() {
        let (Some(host), Some(views)) = (host(), ListViews::new()) else {
            return; // no host GPU here
        };
        let (buffer, _) = host.shared_buffer(1 << 16).unwrap();
        let twin = views.slot(1);
        let desc = D3D12_SHADER_RESOURCE_VIEW_DESC {
            Format: DXGI_FORMAT_R32_TYPELESS,
            ViewDimension: D3D12_SRV_DIMENSION_BUFFER,
            Shader4ComponentMapping: D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING,
            Anonymous: D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
                Buffer: D3D12_BUFFER_SRV { FirstElement: 8, NumElements: 100, StructureByteStride: 0, Flags: D3D12_BUFFER_SRV_FLAG_RAW },
            },
        };
        // SAFETY: a slot of this thread's list views, a live buffer.
        let start = unsafe {
            host.device.CreateShaderResourceView(&buffer, Some(&desc), twin);
            buffer.GetGPUVirtualAddress() + 32
        };
        let mut before = [0u8; 16];
        assert!(crate::host::read_into(twin.ptr as *const u8, &mut before));
        let known = before[..8] == start.to_le_bytes() && before[8..12] == 400u32.to_le_bytes();
        assert_eq!(beside(twin) && move_raw(twin, start, 400, 8), known, "moved where the descriptor is known");
        if known {
            let mut after = [0u8; 16];
            assert!(crate::host::read_into(twin.ptr as *const u8, &mut after));
            assert_eq!(after[..8], (start + 8).to_le_bytes());
            assert_eq!(after[8..12], 392u32.to_le_bytes());
        }
    }

    /// Views that begin where no host view can: raw ones off 16 bytes,
    /// structured ones off their elements (and off 16 bytes, where they are
    /// made raw), typed ones off theirs.
    #[test]
    fn views_off_their_elements_are_told() {
        // the colour table bakes' parameter block: raw, 8 bytes into its window
        assert!(off_elements(8, 0, true, 4));
        assert!(!off_elements(0, 0, true, 4));
        assert!(!off_elements(48, 0, true, 4));
        // 456-byte elements: at one of them, on 16 bytes, at neither
        assert!(!off_elements(456, 456, false, 0));
        assert!(!off_elements(32, 456, false, 0));
        assert!(off_elements(100, 456, false, 0));
        // A typed view of 12-byte elements on 16 bytes and not on an element.
        assert!(off_elements(23_702_896, 0, false, 12));
        assert!(!off_elements(48, 0, false, 12));
        assert!(!off_elements(12, 0, false, 4));
        assert!(off_elements(12, 0, false, 8));
    }

    /// Such a view is made on a copy of its own bytes, and that copy is the one
    /// brought up to date for it; another's is its buffer's.
    #[test]
    fn views_off_their_elements_get_a_copy_of_their_bytes() {
        let Some(host) = host() else {
            return; // no host GPU here
        };
        // The host copy of this memory is the 4 MiB window over it
        // (`crate::shadow`), and a view is off its elements by where it lies
        // in that copy. The views are placed from a window's start, so that
        // this does not depend on where the allocator put `memory`: from a
        // page start, the 456-byte structured view at +8 lay on its elements
        // in some runs (about one in ten), and got the window.
        const WINDOW: u64 = 4 << 20;
        let memory = vec![0u64; (2 * WINDOW / 8) as usize];
        let start = (memory.as_ptr() as u64).next_multiple_of(WINDOW);
        // SAFETY: a plain CPU-side heap of one view.
        let cpu: ID3D12DescriptorHeap = unsafe {
            host.device.CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                Type: D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV,
                NumDescriptors: 1,
                ..Default::default()
            })
        }
        .unwrap();
        // SAFETY: a live heap.
        let at = unsafe { cpu.GetCPUDescriptorHandleForHeapStart() };
        // Memory placed at `address`, seen as the title passes it: raw, 32
        // dwords, or four 456-byte elements.
        let view = |address: u64, raw: bool| {
            let resource: [u32; 14] = [1, 0, 0, 0, 4 * 456, 0, 1, 1 | 1 << 16, 0, 1, 0, 1, 0, 0];
            let mut desc = [0u32; 16];
            let words = if raw {
                [39, 1, 5768, 0, 0, 0, 32, 0, 1, 0]
            } else {
                [0, 1, 5768, 0, 0, 0, 4, 456, 0, 0]
            };
            desc[..10].copy_from_slice(&words);
            (desc[10], desc[11]) = (address as u32, (address >> 32) as u32);
            View::Placed(false, resource, desc)
        };
        let width = |v: &View| {
            let made = make(v, at).expect("a view").expect("a buffer");
            // SAFETY: a live buffer.
            unsafe { made.GetDesc() }.Width
        };
        for (off, raw, len) in [(8, true, 128u64), (8, false, 4 * 456)] {
            let v = view(start + off, raw);
            assert_eq!(width(&v), crate::shadow::exact_alloc_size(len));
            let (copy, address, bytes) = buffer_copy(&v).unwrap();
            assert_eq!((copy.span(), address, bytes), ((start + off, len), start + off, len));
        }
        for (off, raw) in [(16, true), (32, false)] {
            let v = view(start + off, raw);
            let (copy, ..) = buffer_copy(&v).unwrap();
            assert_ne!(copy.span().0, start + off, "its buffer's copy");
            // SAFETY: a live buffer.
            assert_eq!(width(&v), unsafe { copy.buffer.GetDesc() }.Width);
        }
    }

    /// The queue of textures picked by index serves the slots looked at
    /// before first, then the newest write and the oldest in turns; a
    /// slot whose memory is not there is looked at again after
    /// 1, 2, 4 frames up to the limit; and what the pass reports about a
    /// slot written again meanwhile is dropped.
    /// A slot given up as streamed out whose memory comes back is taken
    /// first, ahead of slots written later and never looked at; one noted
    /// as changed the usual way keeps its place among them.
    #[test]
    fn a_streamed_out_slot_whose_memory_came_back_goes_first() {
        let mut q = TextureQueue::default();
        for i in 0..8u32 {
            q.written(10 + i, u64::from(i) + 1, 0, false);
        }
        q.changed_soon(3, 9, 9);
        q.changed(4, 9, 9);
        let order: Vec<u32> = q.due(9, 100).into_iter().map(|d| d.0).collect();
        assert_eq!(order[0], 3);
        assert_eq!(order.len(), 10);
        // Taken with a pass of one slot alone.
        assert_eq!(q.due(9, 1)[0].0, 3);
        // Written again the usual way, it loses its place in front: a slot
        // written after it goes first, as the newest write.
        q.changed(3, 10, 10);
        q.written(20, 11, 0, false);
        assert_eq!(q.due(11, 100)[0].0, 20);
    }

    #[test]
    fn the_texture_queue_serves_the_newest_writes_first() {
        let mut q = TextureQueue::default();
        // Slots 10..18 written in frames 1..9, slot 5 last.
        for i in 0..8u32 {
            q.written(10 + i, u64::from(i) + 1, 0, false);
        }
        q.written(5, 9, 0, false);
        let order: Vec<u32> = q.due(9, 100).into_iter().map(|d| d.0).collect();
        // newest, oldest, newest, oldest, and so on
        assert_eq!(order, [5, 10, 17, 11, 16, 12, 15, 13, 14]);
        assert_eq!(q.due(9, 2).len(), 2);
        assert_eq!(q.census(9), [9, 9, 0, 0, 8, 0]);
        // Slot 17's memory is not mapped: again next frame, then in 2, 4, 4.
        let write = |q: &TextureQueue, index: u32| q.due(u64::MAX, 100).iter().find(|d| d.0 == index).unwrap().1;
        let w17 = write(&q, 17);
        let mut frame = 9;
        for wait in [1, 2, 4, 4] {
            q.later(17, w17, frame, 4);
            assert!(!q.due(frame + wait - 1, 100).iter().any(|d| d.0 == 17));
            frame += wait;
            // Due again, and ahead of every slot never looked at.
            assert_eq!(q.due(frame, 100)[0].0, 17);
        }
        assert_eq!(q.census(9)[2], 1);
        // The census made with the slots due is the census.
        for at in [0, 9, frame, u64::MAX] {
            assert_eq!(q.due_and_census(at).1, q.census(at));
        }
        q.done(17, w17);
        assert!(!q.due(u64::MAX, 100).iter().any(|d| d.0 == 17));
        // Uploaded with part of its memory there: kept, with what was there.
        let w16 = write(&q, 16);
        q.partly(16, w16, 12, 4096);
        assert_eq!(q.mapped(16), 4096);
        assert_eq!(q.due(12, 100)[0].0, 16);
        // The title writes slot 16 again while the pass works on it: what
        // the pass then says about the old write changes nothing.
        q.written(16, 13, 0, false);
        q.done(16, w16);
        q.later(16, w16, 13, 4);
        assert_eq!(q.mapped(16), 0);
        assert_eq!(q.due(13, 100)[0].0, 16);
        // A draw that makes the host slot (`seen`) keeps what the queue knows,
        let w15 = write(&q, 15);
        q.partly(15, w15, 20, 8192);
        q.written(15, 14, 0, true);
        assert_eq!(q.mapped(15), 8192);
        // and queues a slot the queue did not hold.
        q.written(99, 14, 0, true);
        assert!(q.due(14, 100).iter().any(|d| d.0 == 99));
        // A write due later (a table's slot) is not handed out before.
        q.written(98, 14, 16, false);
        assert!(!q.due(15, 100).iter().any(|d| d.0 == 98));
        assert!(q.due(16, 100).iter().any(|d| d.0 == 98));
    }

    /// A slot uploaded whole that waits for a look again is counted apart:
    /// not as waiting for its memory, and not as the oldest due slot.
    #[test]
    fn slots_waiting_for_a_look_again_are_not_waiting_for_their_memory() {
        let mut q = TextureQueue::default();
        q.written(1, 1, 0, false);
        q.written(2, 5, 0, false);
        let write = |q: &TextureQueue, index: u32| q.due(u64::MAX, 100).iter().find(|d| d.0 == index).unwrap().1;
        let (w1, w2) = (write(&q, 1), write(&q, 2));
        // Slot 1 uploaded whole at frame 10, looked at again from frame 14;
        // slot 2's memory not there at frame 10.
        q.recheck(1, w1, 14, (0x1_0000, 4096), 7, 0, 10);
        q.later(2, w2, 10, 4);
        let c = q.census(20);
        assert_eq!((c[2], c[5]), (1, 1));
        assert_eq!(c[4], 15, "the oldest is slot 2's write, not slot 1's");
        for at in [0, 12, 20] {
            assert_eq!(q.due_and_census(at).1, q.census(at));
        }
    }

    /// Slots held back for lack of room on the card are not handed out
    /// until their frame, keep their place, are not counted as waiting
    /// for their memory, and all come back at once when the card has room;
    /// a slot written again meanwhile is the title's new write.
    #[test]
    fn slots_held_for_lack_of_room_come_back_when_there_is_room() {
        let mut q = TextureQueue::default();
        for i in 0..4u32 {
            q.written(20 + i, 1, 0, false);
        }
        let due = q.due(1, 100);
        assert_eq!(due.len(), 4);
        // The card is full: slots 20 and 21 are held back until frame 101.
        for &(index, write) in due.iter().filter(|d| d.0 < 22) {
            q.hold(index, write, 101);
        }
        let now: Vec<u32> = q.due(2, 100).into_iter().map(|d| d.0).collect();
        assert!(!now.contains(&20) && !now.contains(&21));
        assert!(now.contains(&22) && now.contains(&23));
        assert_eq!(q.census(2)[2], 0, "held slots do not wait for their memory");
        // Due again at their frame, in the order they had.
        assert_eq!(q.due(101, 100), due);
        // Slot 21 is written again while held: due as written.
        q.written(21, 3, 0, false);
        assert!(q.due(3, 100).iter().any(|d| d.0 == 21));
        // Room again at frame 5: slot 20 is due at once, and only it was
        // still held as it was.
        assert_eq!(q.room(5), 1);
        assert!(q.due(5, 100).iter().any(|d| d.0 == 20));
        assert_eq!(q.room(6), 0);
    }

    /// Textures smaller than the 4 KiB head, back to back: the colour tables
    /// far buildings take their walls' tint from are 256 bytes each (three of
    /// a run's log, where writing one made its neighbours null and the walls
    /// black). Writing any of them leaves the others; one written where
    /// another lies still takes its place.
    #[test]
    fn small_neighbours_stay() {
        let mut spans = Spans::default();
        assert_eq!(spans.rule, Rule::Start);
        let at = 0xc_042b_e000u64;
        let table = |from: u64| (at + from, at + from + 0x100);
        let (a, b, c) = (table(0), table(0x100), table(0xa00));
        assert!(spans.note(76_523, a.0, a.1, true).is_empty());
        assert!(spans.note(97_420, b.0, b.1, true).is_empty());
        assert!(spans.note(127_320, c.0, c.1, true).is_empty());
        assert!(spans.note(76_523, a.0, a.1, true).is_empty());
        assert_eq!(spans.slots_at(a.0), vec![76_523]);
        assert_eq!(spans.slots_at(b.0), vec![97_420]);
        // Inside another's bytes: that one is stale, its neighbour is not.
        assert_eq!(spans.note(5, a.0 + 0x80, a.0 + 0x180, true), vec![76_523, 97_420]);
        assert_eq!(spans.slots_at(c.0), vec![127_320]);
        // At the same start with another length, as before.
        assert_eq!(spans.note(6, c.0, c.0 + 0x400, true), vec![127_320]);
        // A larger texture's head is its first 4 KiB, as before.
        let big = 0xb_86bf_8000u64;
        assert!(spans.note(7, big, big + 0x2c000, true).is_empty());
        assert_eq!(spans.note(8, big + 0x800, big + 0x800 + 0x2c000, true), vec![7]);
        assert!(spans.note(9, big + 0x2800, big + 0x2800 + 0x2c000, true).is_empty());
    }

    /// Views at address 0 describe no memory: the title writes them one
    /// after the other, each of its own size, and none makes another stale
    /// (108,157 of a run's 139,485 stale views were these).
    #[test]
    fn views_of_no_memory_take_no_place() {
        let mut spans = Spans::default();
        assert!(spans.note(11_680, 0, 0x1000, true).is_empty());
        assert!(spans.note(11_681, 0, 0x4000, true).is_empty());
        assert!(spans.note(11_682, 0, 0xc0_0000, true).is_empty());
        assert!(spans.slots_at(0).is_empty());
        // One that had memory and is written with none is forgotten there.
        let at = 0xc_042b_e000u64;
        assert!(spans.note(3, at, at + 0x100, true).is_empty());
        assert!(spans.note(3, 0, 0x100, true).is_empty());
        assert!(spans.slots_at(at).is_empty());
    }

    /// Textures of which only the smallest levels are held, packed into
    /// one another's address range (the three of run 188: 0x2c000 bytes
    /// each at full size, their starts 0x2000 and 0x4000 apart): writing
    /// any of them, in any order and again, leaves the others.
    #[test]
    fn packed_neighbours_stay() {
        let mut spans = Spans::default();
        assert_eq!(spans.rule, Rule::Start);
        let at = 0xb_86bf_8000u64;
        let (a, b, c) = (at, at + 0x2000, at + 0x6000);
        assert!(spans.note(105_998, a, a + 0x2c000, true).is_empty());
        assert!(spans.note(106_004, b, b + 0x2c000, true).is_empty());
        assert!(spans.note(108_521, c, c + 0x2c000, true).is_empty());
        // The first written again (as a title does when levels arrive),
        // from another slot too: its span reaches over the other two.
        assert!(spans.note(7, a, a + 0x2c000, true).is_empty());
        assert!(spans.note(106_004, b, b + 0x2c000, true).is_empty());
        let mut all = spans.slots_in(0, u64::MAX);
        all.sort_unstable();
        assert_eq!(all, [7, 105_998, 106_004, 108_521]);
        // A draw makes a slot of the second texture: it is one of them.
        assert!(spans.note(9, b, b + 0x2c000, false).is_empty());
        assert_eq!(spans.by_slot.get(&9), Some(&b));
    }

    /// A texture written where another starts replaces it: at the same
    /// address with another length, or inside the block of its smallest
    /// levels. The packed neighbours of the one replaced stay.
    #[test]
    fn a_texture_written_at_the_start_of_another_replaces_it() {
        let mut spans = Spans::default();
        let at = 0x7_0000_0000u64;
        assert!(spans.note(1, at, at + 0x2c000, true).is_empty());
        assert!(spans.note(2, at + 0x2000, at + 0x2e000, true).is_empty());
        // Another length from the same start: slot 1 is stale, slot 2 not.
        assert_eq!(spans.note(3, at, at + 0xb000, true), [1]);
        // A start inside the first 4 KiB of slot 3's texture: stale too.
        assert_eq!(spans.note(4, at + 0x800, at + 0x1800, true), [3]);
        // And the other way: a texture that starts just before one.
        assert_eq!(spans.note(5, at + 0x1800, at + 0x4800, true), [2]);
        let mut left = spans.slots_in(0, u64::MAX);
        left.sort_unstable();
        assert_eq!(left, [4, 5]);
        // Exactly 4 KiB apart: both there.
        assert!(spans.note(6, at + 0x2800, at + 0x3800, true).is_empty());
        // A draw's view that clashes is left out, and nothing is stale.
        assert!(spans.note(8, at + 0x900, at + 0x2900, false).is_empty());
        assert_eq!(spans.by_slot.get(&8), None);
        assert_eq!(spans.by_slot.len(), 3);
    }

    /// A slot written with another texture leaves its old span; the same
    /// view written again changes nothing.
    #[test]
    fn a_slot_rewritten_moves_to_its_new_span() {
        let mut spans = Spans::default();
        assert!(spans.note(1, 0x10000, 0x3c000, true).is_empty());
        assert!(spans.note(2, 0x12000, 0x3e000, true).is_empty());
        assert!(spans.note(1, 0x10000, 0x3c000, true).is_empty());
        assert_eq!(spans.slots_in(0x10000, 0x10001), [1]);
        // Slot 1 now views a texture far away.
        assert!(spans.note(1, 0x90000, 0x91000, true).is_empty());
        assert_eq!(spans.slots_in(0x10000, 0x10001), [] as [u32; 0]);
        assert_eq!(spans.slots_in(0x12000, 0x12001), [2]);
        assert_eq!(spans.slots_in(0x90000, 0x90001), [1]);
        spans.forget(1);
        spans.forget(2);
        assert!(spans.by_start.is_empty() && spans.by_slot.is_empty());
    }

    /// Memory the runtime maps, unmaps or writes names the textures that
    /// are there: among packed neighbours the one whose held levels the
    /// range lies in (it ends where the next one starts), and the ones
    /// that start inside the range.
    #[test]
    fn memory_changed_under_packed_neighbours_names_the_ones_there() {
        let mut spans = Spans::default();
        let at = 0x7_0000_0000u64;
        assert!(spans.note(1, at, at + 0x2c000, true).is_empty());
        assert!(spans.note(2, at + 0x2000, at + 0x2e000, true).is_empty());
        assert!(spans.note(3, at + 0x6000, at + 0x32000, true).is_empty());
        // Inside the first one's held levels.
        assert_eq!(spans.slots_in(at + 0x1000, at + 0x2000), [1]);
        // Inside the second's: not the first, which ends where it starts.
        assert_eq!(spans.slots_in(at + 0x3000, at + 0x4000), [2]);
        // Past the last start: the last one.
        assert_eq!(spans.slots_in(at + 0x20000, at + 0x21000), [3]);
        // A range over all of them.
        assert_eq!(spans.slots_in(at, at + 0x8000), [1, 2, 3]);
        // Past the end of all: none.
        assert_eq!(spans.slots_in(at + 0x32000, at + 0x33000), [] as [u32; 0]);
    }

    /// A write names the textures that hold its bytes: the one that
    /// starts where the write starts, not the neighbour before it, whose
    /// held levels end there.
    #[test]
    fn a_write_at_the_start_of_a_packed_texture_names_it_alone() {
        let mut spans = Spans::default();
        let at = 0x7_0000_0000u64;
        assert!(spans.note(1, at, at + 0x2c000, true).is_empty());
        assert!(spans.note(2, at + 0x2000, at + 0x2e000, true).is_empty());
        assert!(spans.note(3, at + 0x6000, at + 0x32000, true).is_empty());
        // A request that fills the second texture's held levels.
        assert_eq!(spans.slots_in(at + 0x2000, at + 0x6000), [1, 2]);
        assert_eq!(spans.slots_holding(at + 0x2000, at + 0x6000), [2]);
        // From inside the first one's held levels on: both.
        assert_eq!(spans.slots_holding(at + 0x1000, at + 0x3000), [1, 2]);
        // A whole 64 KiB page: every texture that starts in it.
        assert_eq!(spans.slots_holding(at, at + 0x10000), [1, 2, 3]);
        // Past the last start, the last one; past all, or no bytes, none.
        assert_eq!(spans.slots_holding(at + 0x20000, at + 0x21000), [3]);
        assert_eq!(spans.slots_holding(at + 0x32000, at + 0x33000), [] as [u32; 0]);
        assert_eq!(spans.slots_holding(at + 0x2000, at + 0x2000), [] as [u32; 0]);
    }

    /// A write behind the guards' back under a placed texture: a slot
    /// waiting for its first upload is left alone, one uploaded before is
    /// counted, and made due two frames on when that is asked for. (The
    /// ranges are handed over here, not through the list all heaps share.)
    #[test]
    fn a_page_write_makes_an_uploaded_texture_slot_due_when_asked() {
        let Some(heap) = HostHeap::new(false, 8) else {
            return; // no host GPU
        };
        let slots = |at: u64| -> Vec<u32> { heap.texture_slots_due(at, 8).0.into_iter().map(|d| d.0).collect() };
        // 64x64 BC7, one mip, at an address no test and no title uses.
        let at = 0x7fed_0000_0000u64;
        let mut desc = [0u32; 16];
        (desc[10], desc[11]) = (at as u32, (at >> 32) as u32);
        let view = View::Placed(false, [3, 0, 0, 0, 64, 0, 64, 0x1_0001, 98, 1, 0, 0x105, 0, 0], desc);
        assert!(heap.note_buffer(1, Some(&view), false).is_empty());
        let written = [(at, at + 0x1000)];
        // Waiting for its first upload: held, not uploaded, nothing done.
        assert_eq!(heap.slots_written_under(&written, 50, true), [1, 0, 0]);
        let (queued, write) = heap.texture_slots_due(u64::MAX, 8).0[0];
        assert_eq!(queued, 1);
        heap.texture_slot_done(1, write, None);
        assert_eq!(slots(u64::MAX), []);
        // Uploaded and out of the queue. Memory elsewhere: nothing.
        assert_eq!(heap.slots_written_under(&[(at + 0x10_0000, at + 0x10_1000)], 60, true), [0, 0, 0]);
        // Under it, counted only: it stays out of the queue.
        assert_eq!(heap.slots_written_under(&written, 60, false), [1, 1, 0]);
        assert_eq!(slots(u64::MAX), []);
        // Under it, asked for: due two frames on, not before.
        assert_eq!(heap.slots_written_under(&written, 60, true), [1, 1, 1]);
        assert_eq!(slots(61), []);
        assert_eq!(slots(62), [1]);
    }

    #[test]
    fn a_speculative_recheck_is_claimed_once_and_old_snapshots_cannot_stage() {
        let Some(heap) = HostHeap::new(false, 8) else {
            return; // no host GPU
        };
        let (at, len, print) = (0x7fed_1200_0000, 0x1_0000, 9);
        heap.queue(super::super::queue_site::WRITE).written(1, 1, 2, false);
        let (_, write) = heap.texture_slots_due(2, 8).0[0];
        heap.texture_slot_recheck(1, write, 2, (at, len), print, 0, 1);
        let expected = (at, len, print, 0, 1);
        let claim = heap.claim_texture_recheck(1, write, 2, expected).unwrap();
        assert!(heap.claim_texture_recheck(1, write, 2, expected).is_none());
        drop(claim);
        // An abandoned pass can be retried.
        let claim = heap.claim_texture_recheck(1, write, 2, expected).unwrap();
        // A second snapshot taken before the first pass told the queue
        // cannot claim the new fingerprint or upload ahead of its due time.
        heap.texture_slot_recheck(1, write, 3, (at, len), print + 1, 0, 2);
        drop(claim);
        assert!(heap.claim_texture_recheck(1, write, 3, expected).is_none());
        let next = (at, len, print + 1, 0, 2);
        assert!(heap.claim_texture_recheck(1, write, 2, next).is_none());
        assert!(heap.claim_texture_recheck(1, write, 3, next).is_some());
        // A remap invalidates a checked entry even if the address is reused.
        heap.queue(super::super::queue_site::MADE_DUE).changed(1, 3, 4);
        assert!(heap.claim_texture_recheck(1, write, 4, next).is_none());
    }

    /// `VICTORY_STALE_TEXTURES=0`: nothing is ever stale, and a view that
    /// overlaps others is left out of the spans, as before.
    #[test]
    fn never_stale_leaves_overlapping_views_out() {
        let mut spans = Spans { rule: Rule::Never, ..Default::default() };
        assert!(spans.note(1, 0x1000, 0x3000, true).is_empty());
        assert!(spans.note(2, 0x2000, 0x4000, true).is_empty());
        assert!(spans.note(3, 0x1000, 0x2000, true).is_empty());
        assert_eq!(spans.slots_in(0, u64::MAX), [1]);
    }

    /// The rule until run 188 (`VICTORY_STALE_TEXTURES=overlap`): a view
    /// written over memory that older views describe otherwise makes
    /// those stale; views of the same span are one texture's.
    #[test]
    fn a_newer_view_of_other_memory_makes_the_older_stale() {
        let mut spans = Spans { rule: Rule::Overlap, ..Default::default() };
        // Three textures side by side, the first in two slots.
        assert!(spans.note(1, 0x1000, 0x3000, true).is_empty());
        assert!(spans.note(2, 0x1000, 0x3000, true).is_empty());
        assert!(spans.note(3, 0x3000, 0x4000, true).is_empty());
        assert!(spans.note(4, 0x8000, 0x9000, true).is_empty());
        // The same slot written with the same span again: nothing changes.
        assert!(spans.note(2, 0x1000, 0x3000, true).is_empty());
        assert_eq!(spans.slots_in(0x2000, 0x3800), [1, 2, 3]);
        assert_eq!(spans.slots_in(0x4000, 0x8000), [] as [u32; 0]);
        // A draw makes a slot whose view overlaps them: left out, nothing stale.
        assert!(spans.note(9, 0x2000, 0x3800, false).is_empty());
        assert_eq!(spans.slots_in(0x2000, 0x3800), [1, 2, 3]);
        // The title writes a texture over the end of the first and all of
        // the second: their three slots are stale.
        let mut stale = spans.note(5, 0x2000, 0x4000, true);
        stale.sort_unstable();
        assert_eq!(stale, [1, 2, 3]);
        assert_eq!(spans.slots_in(0, u64::MAX), [5, 4]);
        // Another start in the same memory: stale in turn. Another length
        // from the same start too.
        assert_eq!(spans.note(6, 0x2800, 0x3000, true), [5]);
        assert_eq!(spans.note(7, 0x2800, 0x2c00, true), [6]);
        // A slot that moves to another texture leaves its span behind.
        assert!(spans.note(7, 0x8000, 0x9000, true).is_empty());
        assert_eq!(spans.slots_in(0x2800, 0x2c00), [] as [u32; 0]);
        assert_eq!(spans.slots_in(0x8000, 0x8001), [4, 7]);
        spans.forget(4);
        spans.forget(7);
        assert!(spans.by_start.is_empty() && spans.by_slot.is_empty());
    }

    #[test]
    fn remap_history_delivers_extended_ranges_and_detects_eviction() {
        let mut history = RemapQueue::new();
        assert!(!history.record(10, 20, 2));
        assert!(!history.record(20, 30, 2));
        let captured = history.latest;
        assert_eq!(history.snapshot(0), Some(vec![(10, 30)]));
        assert!(!history.record(30, 40, 2));
        assert_eq!(history.snapshot(captured), Some(vec![(30, 40)]));
        assert!(history.record(60, 70, 2));
        assert_eq!(history.snapshot(0), None);
        assert_eq!(history.snapshot(captured), Some(vec![(30, 40), (60, 70)]));
        assert_eq!(history.snapshot(history.latest), Some(Vec::new()));
        assert_eq!(history.ranges.len(), 2);
    }

    #[test]
    fn claim_texture_rechecks_batches_valid_busy_and_stale_slots() {
        let Some(heap) = HostHeap::new(false, 8) else {
            return; // no host GPU
        };
        for slot in [1u32, 2, 3, 4] {
            heap.queue_texture(slot, true, false, 1);
        }
        let handed = heap.texture_slots_due(u64::MAX, 8).0;
        let write_of = |slot: u32| handed.iter().find(|d| d.0 == slot).unwrap().1;
        let w1 = write_of(1);
        let w2 = write_of(2);
        let w3 = write_of(3);
        let w4 = write_of(4);
        let e1 = (0x1000, 64, 11, 0, 1);
        let e2 = (0x2000, 64, 22, 0, 1);
        let e3 = (0x3000, 64, 33, 0, 1);
        let e4 = (0x4000, 64, 44, 0, 1);
        heap.texture_slot_recheck(1, w1, 2, (e1.0, e1.1), e1.2, e1.3, e1.4);
        heap.texture_slot_recheck(2, w2, 2, (e2.0, e2.1), e2.2, e2.3, e2.4);
        heap.texture_slot_recheck(3, w3, 5, (e3.0, e3.1), e3.2, e3.3, e3.4); // not due at frame 2
        heap.texture_slot_recheck(4, w4, 2, (e4.0, e4.1), e4.2, e4.3, e4.4);

        let held2 = heap.claim_texture_recheck(2, w2, 2, e2).expect("slot 2 busy");
        let claims = heap.claim_texture_rechecks(
            &[
                (1, w1, e1),              // valid
                (2, w2, e2),              // already claimed
                (3, w3, e3),              // due in future (rejected & released)
                (4, w4 + 1, e4),          // wrong write (rejected & released)
            ],
            2,
        );
        assert!(claims[0].is_some());
        assert!(claims[1].is_none());
        assert!(claims[2].is_none());
        assert!(claims[3].is_none());

        // Rejected slots (3, 4) must not remain stuck in `checking`.
        assert!(heap.claim_texture_recheck(3, w3, 5, e3).is_some());
        assert!(heap.claim_texture_recheck(4, w4, 2, e4).is_some());
        // Slot 1 is still claimed until `claims` drops.
        assert!(heap.claim_texture_recheck(1, w1, 2, e1).is_none());
        drop(claims);
        drop(held2);
        assert!(heap.claim_texture_recheck(1, w1, 2, e1).is_some());
        assert!(heap.claim_texture_recheck(2, w2, 2, e2).is_some());
    }

    #[test]
    fn remap_history_compacts_unpublished_bursts_without_evicting() {
        // 1. Overlapping, identical, and descending-adjacent back-to-back writes
        //    coalesce in O(1) without growing the queue.
        let mut history = RemapQueue::new();
        assert!(!history.record(20, 30, 4));
        assert!(!history.record(10, 20, 4)); // descending-adjacent
        assert!(!history.record(15, 25, 4)); // interior duplicate
        assert_eq!(history.ranges.len(), 1);
        let first_snap = history.latest;
        assert_eq!(history.snapshot(0), Some(vec![(10, 30)]));

        // 2. Interleaved multi-threaded bursts over the same two spans compact
        //    on overflow without evicting the already-published entry `(10, 30)`.
        for _ in 0..20 {
            assert!(!history.record(100, 200, 4));
            assert!(!history.record(300, 400, 4));
            assert!(!history.record(150, 250, 4));
        }
        assert_eq!(history.evicted, 0, "compacting unpublished tail must not evict");
        // Earlier cursor still sees published `(10, 30)` plus compacted unpublished spans.
        let mut from_zero = history.snapshot(0).expect("must not evict");
        join(&mut from_zero);
        assert_eq!(from_zero, vec![(10, 30), (100, 250), (300, 400)]);
        // Cursor that already saw `first_snap` gets only the compacted unpublished spans.
        let mut from_snap = history.snapshot(first_snap).expect("must not evict");
        join(&mut from_snap);
        assert_eq!(from_snap, vec![(100, 250), (300, 400)]);

        // 3. Truly exceeding `limit` with disjoint spans still sets `evicted`
        //    and signals overflow (`None` for lagged cursors).
        let mut small = RemapQueue::new();
        assert!(!small.record(10, 20, 2));
        assert!(!small.record(30, 40, 2));
        assert!(small.record(50, 60, 2));
        assert_eq!(small.snapshot(0), None);
        assert_eq!(small.ranges.len(), 2);
    }

    #[test]
    fn refresh_remapped_advances_cursor_when_no_slots_match() {
        let Some(heap) = HostHeap::new(false, 8) else {
            return;
        };
        let at = 0x7fec_0000_0000u64;
        let mut desc = [0u32; 16];
        (desc[10], desc[11]) = (at as u32, (at >> 32) as u32);
        let view = View::Placed(false, [3, 0, 0, 0, 64, 0, 64, 0x1_0001, 98, 1, 0, 0x105, 0, 0], desc);
        assert!(heap.note_buffer(1, Some(&view), false).is_empty());
        let (_, write) = heap.texture_slots_due(u64::MAX, 8).0[0];
        heap.texture_slot_done(1, write, None);

        let history = Mutex::new(RemapQueue::new());
        *heap.remap_cursor.lock().unwrap() = 0;
        // Record unrelated ranges that do not touch slot 1 -> `slots.is_empty()`.
        {
            let mut q = history.lock().unwrap();
            assert!(!q.record(at + 0x10_0000, at + 0x10_1000, 2));
            assert!(!q.record(at + 0x20_0000, at + 0x20_1000, 2));
        }
        assert_eq!(heap.refresh_remapped(&history, 10), 0);
        // Cursor must have advanced even though 0 slots matched!
        let cursor_after = *heap.remap_cursor.lock().unwrap();
        assert_eq!(cursor_after, history.lock().unwrap().latest);
        // Now push one more unrelated range so the oldest entry is evicted.
        // Because `cursor_after` advanced past the evicted entry, `refresh_remapped`
        // must NOT trigger a spurious full-heap rescan that marks slot 1 due.
        {
            let mut q = history.lock().unwrap();
            assert!(q.record(at + 0x30_0000, at + 0x30_1000, 2));
        }
        assert_eq!(heap.refresh_remapped(&history, 11), 0);
        assert!(heap.texture_slots_due(12, 8).0.is_empty(), "slot 1 must not be spuriously rescanned");
    }

    #[test]
    fn remap_history_does_not_thrash_compaction_on_disjoint_overflow_storm() {
        let mut history = RemapQueue::new();
        // Fill the queue to REMAP_LIMIT with disjoint spans, then publish them.
        for i in 0..REMAP_LIMIT as u64 {
            let start = i * 0x2000;
            assert!(!history.record(start, start + 0x1000, REMAP_LIMIT));
        }
        assert!(history.snapshot(0).is_some());
        assert_eq!(history.compactions, 0);

        // Now push 100,000 disjoint spans without another snapshot (simulating
        // sustained write-watch/landing storms when the queue stays full).
        let base = (REMAP_LIMIT as u64 + 1) * 0x2000;
        let mut evicted_prev = history.evicted;
        let started = std::time::Instant::now();
        for i in 0..100_000u64 {
            let start = base + i * 0x2000;
            assert!(history.record(start, start + 0x1000, REMAP_LIMIT));
            assert!(history.evicted >= evicted_prev, "evicted sequence must be monotonic");
            evicted_prev = history.evicted;
        }
        let elapsed = started.elapsed();
        assert_eq!(history.ranges.len(), REMAP_LIMIT);
        // Without cooldown backoff this ran ~100,000 O(N log N) compactions;
        // geometric backoff bounds it to O(log N + M / (N/2)).
        assert!(
            history.compactions <= 32,
            "expected bounded compactions under disjoint overflow storm, got {}",
            history.compactions
        );
        assert_eq!(history.snapshot(0), None, "lagging cursor must still observe overflow");
        assert_eq!(history.compact_after, 0, "snapshot must clear compaction cooldown");
        eprintln!(
            "remap_history disjoint storm: 100_000 records at REMAP_LIMIT={REMAP_LIMIT}, compactions={}, elapsed_ms={:.2}",
            history.compactions,
            elapsed.as_secs_f64() * 1000.0
        );

        // On the same queue after snapshot resets cooldown, a compressible burst
        // over two spans does not thrash once published ranges are evicted to make room.
        let mut small = RemapQueue::new();
        assert!(!small.record(10, 20, 4));
        assert!(small.snapshot(0).is_some());
        for _ in 0..16 {
            assert!(!small.record(100, 200, 4));
            assert!(!small.record(300, 400, 4));
            assert!(!small.record(150, 250, 4));
        }
        assert_eq!(small.evicted, 0);
        assert_eq!(small.compact_after, 0);
    }

    #[test]
    fn remap_history_repeated_overlapping_and_publish_cycles_never_evict() {
        let mut history = RemapQueue::new();
        let mut cursor_a = 0u64;
        let mut cursor_b = 0u64;
        // 8 publish cycles with `limit = 64`. Each cycle fills the remaining
        // slots plus one more with interleaved overlapping writes over 2 merged
        // spans, triggering compaction right before `snapshot()` so each cycle
        // leaves only 2 published entries (16 total << 64 across all 8 cycles).
        for cycle in 0..8u64 {
            let base = cycle * 0x10_0000;
            let count = (64usize - history.ranges.len()) + 1;
            for step in 0..count {
                let shift = ((step / 2) % 4) as u64 * 0x100;
                // Strictly alternate two disjoint intervals so the back-entry fast path
                // never coalesces consecutive writes and full-queue compaction runs every cycle.
                let (s, e) = if step % 2 == 0 {
                    (base + 0x1000 + shift, base + 0x2000 + shift)
                } else {
                    (base + 0x5000 + shift, base + 0x6000 + shift)
                };
                assert!(!history.record(s, e, 64), "cycle {cycle} step {step} must compact without evicting");
            }
            assert_eq!(history.evicted, 0, "compressible burst must never evict on cycle {cycle}");
            let mut seen_a = history.snapshot(cursor_a).expect("cursor_a must not miss entries");
            cursor_a = history.latest;
            join(&mut seen_a);
            assert_eq!(seen_a, vec![(base + 0x1000, base + 0x2300), (base + 0x5000, base + 0x6300)]);
            if cycle % 2 == 1 {
                let mut seen_b = history.snapshot(cursor_b).expect("cursor_b must stay valid across 2 cycles");
                cursor_b = history.latest;
                join(&mut seen_b);
                assert_eq!(seen_b.len(), 4);
            }
        }
        assert_eq!(history.evicted, 0);
        assert!(history.compactions >= 8, "expected at least one compaction per cycle, got {}", history.compactions);
    }

    #[test]
    fn remap_history_concurrent_overflow_storm_keeps_lock_contention_bounded() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        let queue = Arc::new(Mutex::new(RemapQueue::new()));
        {
            let mut q = queue.lock().unwrap();
            for i in 0..REMAP_LIMIT as u64 {
                let start = i * 0x2000;
                assert!(!q.record(start, start + 0x1000, REMAP_LIMIT));
            }
            assert!(q.snapshot(0).is_some());
        }

        let done = Arc::new(AtomicBool::new(false));
        let max_hold_us = Arc::new(AtomicU64::new(0));
        let total_started = std::time::Instant::now();

        let reader_q = Arc::clone(&queue);
        let reader_done = Arc::clone(&done);
        let reader = std::thread::spawn(move || {
            let mut cursor = 0u64;
            let mut snapshots = 0usize;
            while !reader_done.load(Ordering::Relaxed) {
                {
                    let mut q = reader_q.lock().unwrap();
                    let _ = q.snapshot(cursor);
                    cursor = q.latest;
                    snapshots += 1;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            snapshots
        });

        let mut workers = Vec::new();
        for tid in 0..4u64 {
            let q_arc = Arc::clone(&queue);
            let max_us = Arc::clone(&max_hold_us);
            workers.push(std::thread::spawn(move || {
                let thread_base = (tid + 1) * 0x1_0000_0000;
                for i in 0..25_000u64 {
                    let start = thread_base + i * 0x2000;
                    let t0 = std::time::Instant::now();
                    {
                        let mut q = q_arc.lock().unwrap();
                        let prev = q.evicted;
                        let _ = q.record(start, start + 0x1000, REMAP_LIMIT);
                        assert!(q.evicted >= prev, "evicted sequence must stay monotonic under concurrency");
                    }
                    let us = t0.elapsed().as_micros() as u64;
                    max_us.fetch_max(us, Ordering::Relaxed);
                }
            }));
        }

        for w in workers {
            w.join().expect("worker thread must not panic");
        }
        done.store(true, Ordering::Relaxed);
        let snapshots = reader.join().expect("reader thread must not panic");
        let total_ms = total_started.elapsed().as_secs_f64() * 1000.0;
        let q = queue.lock().unwrap();
        assert_eq!(q.ranges.len(), REMAP_LIMIT);
        assert!(q.evicted > 0);
        // 4 threads * 25,000 disjoint records = 100,000 records with periodic snapshots.
        // Each snapshot resets cooldown so a fresh burst can compact; geometric doubling
        // bounds compactions to O(log2(REMAP_LIMIT)) per snapshot (at most ~16 per snapshot)
        // instead of 100,000 O(N log N) sorts under the global mutex.
        let max_expected = (snapshots + 2) * 16;
        assert!(
            q.compactions <= max_expected,
            "concurrent overflow storm compacted too often: {} > {max_expected} (snapshots={snapshots})",
            q.compactions
        );
        eprintln!(
            "remap_history concurrent storm: 100_000 records (4 writers + reader), snapshots={snapshots}, compactions={}, total_ms={total_ms:.2}, max_lock_wait_ms={:.2}",
            q.compactions,
            max_hold_us.load(Ordering::Relaxed) as f64 / 1000.0
        );
    }

    /// Memory the runtime maps under a slot's texture makes the slot due
    /// again from the next frame; a stale slot leaves the queue.
    #[test]
    fn remapped_memory_makes_its_texture_slots_due() {
        let Some(heap) = HostHeap::new(false, 8) else {
            return; // no host GPU
        };
        let other = HostHeap::new(false, 8).expect("second view heap");
        let slots = |at: u64| -> Vec<u32> { heap.texture_slots_due(at, 8).0.into_iter().map(|d| d.0).collect() };
        // 64x64 BC7, one mip, at an address no test and no title uses.
        let at = 0x7fee_0000_0000u64;
        let view = |address: u64, width: u32| {
            let mut desc = [0u32; 16];
            (desc[10], desc[11]) = (address as u32, (address >> 32) as u32);
            View::Placed(false, [3, 0, 0, 0, width, 0, 64, 0x1_0001, 98, 1, 0, 0x105, 0, 0], desc)
        };
        let len = crate::resource::placed_bytes(&[3, 0, 0, 0, 64, 0, 64, 0x1_0001, 98, 1, 0, 0x105, 0, 0]).unwrap();
        assert!(heap.note_buffer(1, Some(&view(at, 64)), false).is_empty());
        let (queued, write) = heap.texture_slots_due(u64::MAX, 8).0[0];
        assert_eq!(queued, 1);
        heap.texture_slot_done(1, write, None);
        assert_eq!(slots(u64::MAX), []);
        assert!(other.note_buffer(3, Some(&view(at, 64)), false).is_empty());
        let (queued, write) = other.texture_slots_due(u64::MAX, 8).0[0];
        assert_eq!(queued, 3);
        other.texture_slot_done(3, write, None);
        // Memory elsewhere: nothing. Under the texture: due from the next frame.
        remapped_ranges([((at + 2 * len) as usize, 0x1000), (at as usize, 0x1000)]);
        assert_eq!(heap.texture_slots_remapped(50), 1);
        assert_eq!(other.texture_slots_remapped(50), 1);
        assert!(other.texture_slots_due(50, 8).0.is_empty());
        assert_eq!(other.texture_slots_due(51, 8).0[0].0, 3);
        assert_eq!(other.texture_slots_remapped(51), 0);
        assert_eq!(slots(50), []);
        assert_eq!(slots(51), [1]);
        heap.texture_slot_done(1, heap.texture_slots_due(51, 8).0[0].1, None);
        other.tabled_in(3, true, 51);
        assert!(other.note_buffer(4, Some(&view(at - 4 * len, 64)), false).is_empty());
        other.texture_slot_done(4, other.texture_slots_due(u64::MAX, 8).0[0].1, None);
        // Lose the relevant range behind a burst in a small, isolated history.
        let history = Mutex::new(RemapQueue::new());
        *heap.remap_cursor.lock().unwrap() = 0;
        *other.remap_cursor.lock().unwrap() = 0;
        {
            let mut ranges = history.lock().unwrap();
            ranges.record(at, at + 0x1000, 2);
            ranges.record(at + 4 * len, at + 4 * len + 0x1000, 2);
            ranges.record(at + 8 * len, at + 8 * len + 0x1000, 2);
        }
        // Both heaps catch up once. A draw-table-owned slot still waits for
        // its draw, even when its heap has to rescan all placed slots.
        assert_eq!(other.refresh_remapped(&history, 52), 1);
        assert_eq!(heap.refresh_remapped(&history, 52), 1);
        assert_eq!(other.refresh_remapped(&history, 53), 0);
        assert_eq!(other.texture_slots_due(53, 8).0[0].0, 4);
        assert_eq!(heap.refresh_remapped(&history, 53), 0);
        assert_eq!(slots(53), [1]);
        // A wider texture written at the same address: slot 1 is stale.
        assert_eq!(heap.note_buffer(2, Some(&view(at, 128)), false), [(1, 0)]);
        assert_eq!(slots(u64::MAX), [2]);
    }

    /// A write of no placed texture view forgets the slot in the spans
    /// whether it goes by their lock or not (`spans_quick`): slots that are
    /// in them stay marked, also one another's view made stale.
    #[test]
    fn writes_of_other_views_leave_the_spans_as_under_their_lock() {
        let Some(heap) = HostHeap::new(false, 8) else {
            return; // no host GPU
        };
        let marked = |slot: u32| heap.spanned.all(|_| true).contains(&slot);
        let at = 0x7fed_0000_0000u64;
        let view = |address: u64, width: u32| {
            let mut desc = [0u32; 16];
            (desc[10], desc[11]) = (address as u32, (address >> 32) as u32);
            View::Placed(false, [3, 0, 0, 0, width, 0, 64, 0x1_0001, 98, 1, 0, 0x105, 0, 0], desc)
        };
        assert!(heap.note_buffer(1, Some(&view(at, 64)), false).is_empty());
        assert!(marked(1) && !marked(2));
        // Slot 1 made stale by slot 2: out of `by_slot`, still in `first`.
        assert_eq!(heap.note_buffer(2, Some(&view(at, 128)), false), [(1, 0)]);
        assert!(marked(1) && marked(2));
        assert!(heap.placed.lock().unwrap().first.contains_key(&1));
        // Written with no view: forgotten, under the lock, and unmarked.
        assert!(heap.note_buffer(1, None, false).is_empty());
        assert!(!marked(1) && !heap.placed.lock().unwrap().first.contains_key(&1));
        // A slot never in the spans: nothing there to change.
        assert!(heap.note_buffer(3, None, false).is_empty());
        assert!(heap.note_buffer(2, None, false).is_empty());
        let spans = heap.placed.lock().unwrap();
        assert!(spans.by_slot.is_empty() && spans.by_start.is_empty() && spans.first.is_empty());
        assert!(heap.spanned.all(|_| true).is_empty());
    }

    #[test]
    fn a_set_of_slots_holds_what_was_put_in() {
        let set = Slots::new(200);
        for slot in [199, 0, 64, 63, 130, 64] {
            set.put(slot);
        }
        assert_eq!(set.all(|_| true), [0, 63, 64, 130, 199]);
        assert_eq!(set.all(|slot| slot % 2 == 0), [0, 64, 130]);
        assert!(set.remove(64) && !set.remove(64) && !set.remove(5));
        assert_eq!(set.take(), [0, 63, 130, 199]);
        assert!(set.take().is_empty());
    }

    #[test]
    fn masked_slot_partitions_match_the_full_scan_in_slot_order() {
        let set = Slots::new(200);
        for slot in [0, 1, 3, 63, 64, 65, 127, 128, 129, 199] {
            set.put(slot);
        }
        for parts in [1, 2, 3, 8, 32, 64, 65, 128] {
            for part in 0..parts {
                assert_eq!(set.partition(part, parts), set.all(|slot| slot % parts == part));
            }
        }
    }

    #[test]
    #[ignore = "benchmark"]
    fn bench_ryzen_slot_partitions() {
        let set = Slots::new(1 << 20);
        for slot in (0..1 << 20).step_by(13) {
            set.put(slot);
        }
        let mut samples = [Vec::new(), Vec::new()];
        for round in 0..12 {
            for mode in [round % 2, 1 - round % 2] {
                let start = std::time::Instant::now();
                for part in 0..8 {
                    let slots = if mode == 0 { set.all(|slot| slot % 8 == part) } else { set.partition(part, 8) };
                    std::hint::black_box(slots);
                }
                if round > 0 {
                    samples[mode].push(start.elapsed() / 8);
                }
            }
        }
        for (label, mut times) in ["full scan", "word mask"].into_iter().zip(samples) {
            times.sort_unstable();
            eprintln!("{label}: {:?} per partition (median)", times[times.len() / 2]);
        }
    }

    /// A slot a draw read through a table leaves the queue; the title's
    /// next write of it waits for its draw, and is due after the grace
    /// frames if none reads it.
    #[test]
    fn slots_read_through_tables_leave_the_texture_queue() {
        let Some(heap) = HostHeap::new(false, 8) else {
            return; // no host GPU
        };
        let frame = 100;
        let slots = |at: u64| -> Vec<u32> { heap.texture_slots_due(at, 8).0.into_iter().map(|d| d.0).collect() };
        let texture = View::Placed(false, [3, 0, 0, 0, 4, 0, 4, 0x1_0001, 28, 1, 0, 0x105, 0, 0], [0; 16]);
        assert!(is_texture_view(&texture));
        heap.queue_texture(2, true, false, frame);
        heap.queue_texture(3, true, false, frame);
        assert_eq!(slots(frame), [3, 2]);
        heap.tabled_in(3, true, frame);
        assert_eq!(slots(frame), [2]);
        // Made in place by the draw that read it: still out.
        heap.queue_texture(3, true, true, frame);
        assert_eq!(slots(frame), [2]);
        // Written again in the next frame: due once the grace frames have
        // passed without a draw that reads it.
        heap.queue_texture(3, true, false, frame + 1);
        assert_eq!(slots(frame + TABLED_GRACE), [2]);
        assert_eq!(slots(frame + 1 + TABLED_GRACE), [3, 2]);
        // The draw comes after all: out again.
        heap.tabled_in(3, true, frame + 1);
        assert_eq!(slots(u64::MAX), [2]);
        // A slot of a table no draw read stays queued; its next write waits.
        heap.tabled_in(2, false, frame + 1);
        assert_eq!(slots(frame + 1), [2]);
        heap.queue_texture(2, true, false, frame + 2);
        assert_eq!(slots(frame + 2), []);
        // Long after the last table, a write is due at once.
        heap.queue_texture(2, true, false, frame + 3 + TABLED_FRAMES);
        assert_eq!(slots(frame + 3 + TABLED_FRAMES), [2]);
        // Notes that change nothing (taken out of a queue that does not
        // hold the slot, made as the queue holds it) leave it as it is,
        // and its marks say what it holds.
        let marks = |heap: &HostHeap| (0..8).map(|i| heap.queued(i)).collect::<Vec<_>>();
        let held = |queued: &[u32]| (0..8).map(|i| queue_marks().then_some(queued.contains(&i))).collect::<Vec<_>>();
        assert_eq!(marks(&heap), held(&[2]));
        heap.queue_texture(5, false, false, frame + 4 + TABLED_FRAMES);
        heap.queue_texture(2, true, true, frame + 4 + TABLED_FRAMES);
        heap.tabled_in(6, true, frame + 4 + TABLED_FRAMES);
        assert_eq!(slots(u64::MAX), [2]);
        assert_eq!(marks(&heap), held(&[2]));
        heap.queue_texture(2, false, false, frame + 5 + TABLED_FRAMES);
        assert_eq!(slots(u64::MAX), []);
        assert_eq!(marks(&heap), held(&[]));
    }

    /// A slot written after its first table read of a frame waits for its
    /// grace frames; a later read in that frame takes it out only with
    /// `VICTORY_TABLED_REREAD=1` (`tabled_in_as`'s `reread`).
    #[test]
    fn a_slot_written_after_its_read_leaves_at_the_next_read_when_asked() {
        let Some(heap) = HostHeap::new(false, 8) else {
            return; // no host GPU
        };
        if !tabled_out() || !queue_marks() {
            return;
        }
        let frame = 200;
        let slots = |at: u64| -> Vec<u32> { heap.texture_slots_due(at, 8).0.into_iter().map(|d| d.0).collect() };
        heap.tabled_in_as(4, true, frame, true);
        heap.queue_texture(4, true, false, frame);
        assert_eq!(slots(frame + TABLED_GRACE - 1), []);
        assert_eq!(slots(frame + TABLED_GRACE), [4]);
        // Read again in that frame, as before: it stays.
        heap.tabled_in_as(4, true, frame, false);
        assert_eq!(slots(frame + TABLED_GRACE), [4]);
        // With the re-read: out, and counted.
        let before = TABLED_WRITES[2].load(std::sync::atomic::Ordering::Relaxed);
        heap.tabled_in_as(4, true, frame, true);
        assert_eq!(slots(u64::MAX), []);
        assert!(TABLED_WRITES[2].load(std::sync::atomic::Ordering::Relaxed) > before);
        assert!(!heap.texture_slot_queued(4));
        // A slot not queued: nothing to take out.
        heap.tabled_in_as(5, true, frame, true);
        heap.tabled_in_as(5, true, frame, true);
        assert_eq!(slots(u64::MAX), []);
    }

    #[test]
    fn mirror_tabled_batched_stamps_before_queueing_and_batches_removals() {
        let Some(heap) = HostHeap::new(false, 8) else {
            return; // no host GPU
        };
        if !tabled_out() || !queue_marks() {
            return;
        }
        let record = |view| {
            let [i, generation] = crate::descriptor::words_for(view);
            [VIEW_TAG, i, generation]
        };
        let mut tex_resource = [0u32; 14];
        tex_resource[0] = 3; // Texture2D (non-buffer placed texture)
        let mut tex_desc = [0u32; 16];
        tex_desc[0] = 28; // R8G8B8A8_UNORM
        tex_desc[1] = 4; // Texture2D SRV
        tex_desc[10] = 0x1000;
        let tex_rec1 = record(View::Placed(false, tex_resource, tex_desc));
        tex_desc[10] = 0x2000;
        let tex_rec2 = record(View::Placed(false, tex_resource, tex_desc));
        let buf_rec = record(View::Constant(0x0000_0010_0000_0000, 256));

        let frame = crate::frame::current();
        heap.queue_texture(2, true, false, frame);
        assert!(heap.texture_slot_queued(2));

        {
            let mut batch = QueueFlusher::new(&heap);
            let (_, already1) = batch.mirror_tabled(1, tex_rec1.as_ptr() as u64).unwrap();
            assert!(already1);
            assert!(!heap.texture_slot_queued(1));
            assert_ne!(heap.tabled_stamp(1) & TABLED_READ, 0);

            let (_, already2) = batch.mirror_tabled(2, tex_rec2.as_ptr() as u64).unwrap();
            assert!(already2);
            assert_ne!(heap.tabled_stamp(2) & TABLED_READ, 0);

            let (_, already3) = batch.mirror_tabled(3, buf_rec.as_ptr() as u64).unwrap();
            assert!(already3);
            assert_eq!(heap.tabled_stamp(3) & TABLED_READ, 0);
            assert_ne!(heap.tabled_stamp(3), 0);
        }

        assert!(!heap.texture_slot_queued(1));
        assert!(!heap.texture_slot_queued(2));
        assert_eq!(heap.texture_slots_due(u64::MAX, 8).0, []);
    }

    /// The slots due come in their order with what the queue knew of each
    /// (a slot uploaded whole and waiting for a look again), as asked slot
    /// by slot.
    #[test]
    fn the_slots_due_come_with_what_is_known_of_them() {
        let mut q = TextureQueue::default();
        for i in 0..4u32 {
            q.written(30 + i, 1, 0, false);
        }
        let write = |q: &TextureQueue, index: u32| q.due(u64::MAX, 100).iter().find(|d| d.0 == index).unwrap().1;
        let w31 = write(&q, 31);
        q.recheck(31, w31, 5, (0x2000, 4096), 9, 0, 2);
        let w32 = write(&q, 32);
        q.later(32, w32, 2, 4);
        let (order, known) = q.due_and_census(u64::MAX).0.ordered(100);
        assert_eq!(order, q.due(u64::MAX, 100));
        assert_eq!(known.len(), order.len());
        for (&(index, _), knew) in order.iter().zip(&known) {
            assert_eq!(*knew, q.checked(index));
        }
        assert_eq!(known.iter().filter(|k| k.is_some()).count(), 1);
        let (order, known) = q.due_and_census(u64::MAX).0.ordered(1);
        assert_eq!((order.len(), known.len()), (1, 1));
    }

    /// What the pass tells of several slots under one take of the lock ends
    /// as told slot by slot.
    #[test]
    fn slots_told_together_end_as_told_one_at_a_time() {
        let (Some(a), Some(b)) = (HostHeap::new(false, 8), HostHeap::new(false, 8)) else {
            return; // no host GPU
        };
        for heap in [&a, &b] {
            for i in 0..6 {
                heap.queue_texture(i, true, false, 10);
            }
        }
        let due = |heap: &HostHeap, at: u64| heap.texture_slots_due(at, 8).0;
        let handed = due(&a, u64::MAX);
        assert_eq!(handed, due(&b, u64::MAX));
        let w = |i: u32| handed.iter().find(|d| d.0 == i).unwrap().1;
        let what = [
            (0, Told::Done(None)),
            (1, Told::Done(Some((12, 4096)))),
            (2, Told::Recheck(14, (0x1000, 64), 7, 0, 10)),
            (3, Told::Later(10, 4)),
            (4, Told::Held(30)),
            // A write the queue does not hold any more: dropped.
            (5, Told::Done(None)),
        ];
        let mut told: Vec<_> = what.iter().map(|&(i, t)| (i, if i == 5 { 0 } else { w(i) }, 10, t)).collect();
        a.texture_slots_told(&mut told);
        assert!(told.is_empty());
        b.texture_slot_done(0, w(0), None);
        b.texture_slot_done(1, w(1), Some((12, 4096)));
        b.texture_slot_recheck(2, w(2), 14, (0x1000, 64), 7, 0, 10);
        b.texture_slot_later(3, w(3), 10, 4);
        b.texture_slot_held(4, w(4), 30);
        b.texture_slot_done(5, 0, None);
        for at in [10, 11, 12, 14, 30, u64::MAX] {
            assert_eq!(due(&a, at), due(&b, at), "due at {at}");
        }
        for i in 0..6 {
            assert_eq!(a.texture_slot_checked(i), b.texture_slot_checked(i));
            assert_eq!(a.texture_slot_mapped(i), b.texture_slot_mapped(i));
            assert_eq!(a.texture_slot_write(i).map(|w| w != 0), b.texture_slot_write(i).map(|w| w != 0));
        }
    }

    /// The queue's marks say which slots it holds, by the write of each
    /// entry: set by writes and memory made due, kept by looks, uploads in
    /// part and makes of a slot it holds, cleared when the slot leaves.
    #[test]
    fn the_texture_queue_marks_what_it_holds() {
        let marks = std::sync::Arc::new(QueueMarks::new(32));
        let mut q = TextureQueue::with_marks(marks.clone());
        let write = |q: &TextureQueue, index: u32| q.due(u64::MAX, 100).iter().find(|d| d.0 == index).unwrap().1;
        q.written(1, 1, 0, false);
        q.written(2, 1, 0, false);
        let w1 = write(&q, 1);
        assert_eq!(marks.get(1), Some(w1));
        // Made as it is held: the entry and its mark stay.
        q.written(1, 2, 0, true);
        assert_eq!(marks.get(1), Some(w1));
        q.done(1, w1);
        assert_eq!(marks.get(1), Some(0));
        // Written again; a done of the old write changes nothing.
        q.written(1, 3, 0, false);
        let w1b = write(&q, 1);
        q.done(1, w1);
        assert_eq!(marks.get(1), Some(w1b));
        // Made due by memory: the new write is marked.
        q.changed(1, 4, 5);
        assert_eq!(marks.get(1), Some(write(&q, 1)));
        assert_ne!(marks.get(1), Some(w1b));
        // Looks, uploads in part and looks again keep entry and mark.
        let w2 = write(&q, 2);
        q.later(2, w2, 4, 4);
        q.partly(2, w2, 6, 4096);
        q.recheck(2, w2, 8, (0x1000, 4096), 7, 0, 6);
        q.hold(2, w2, 9);
        assert_eq!(marks.get(2), Some(w2));
        q.remove(2);
        assert_eq!(marks.get(2), Some(0));
        assert!(q.take_out(1));
        assert!(!q.take_out(1));
        assert_eq!(marks.get(1), Some(0));
        // Past the marks: not known.
        assert_eq!(marks.get(32), None);
        // A queue made without marks works as one with them.
        let mut plain = TextureQueue::default();
        plain.written(40, 1, 0, false);
        assert!(plain.take_out(40));
    }

    /// Dense swap-remove, in-place overwrite, cold `checked` (both `print != 0`
    /// and `print == 0`) and `mapped` side maps, and lock-free `QueueMarks`
    /// shadows (`writes`, `has_held`) all stay strictly consistent.
    #[test]
    fn dense_texture_queue_invariants_and_cold_maps() {
        let marks = std::sync::Arc::new(QueueMarks::new(64));
        let mut q = TextureQueue::with_marks(marks.clone());
        let check_invariants = |q: &TextureQueue| {
            assert_eq!(q.entries.len(), q.by_slot.len());
            assert_eq!(q.marks.writes(), q.writes);
            assert_eq!(q.marks.has_held(), !q.held.is_empty());
            let mut checked_count = 0usize;
            let mut mapped_count = 0usize;
            for (pos, e) in q.entries.iter().enumerate() {
                assert_eq!(q.by_slot.get(&e.index), Some(&(pos as u32)));
                assert_eq!(q.marks.get(e.index), Some(e.write));
                if e.flags & FLAG_CHECKED != 0 {
                    checked_count += 1;
                    let c = q.checked.get(&e.index).expect("FLAG_CHECKED must be in checked map");
                    assert_ne!(c.2, 0);
                } else {
                    assert!(!q.checked.contains_key(&e.index));
                }
                if e.flags & FLAG_MAPPED != 0 {
                    mapped_count += 1;
                    let &m = q.mapped.get(&e.index).expect("FLAG_MAPPED must be in mapped map");
                    assert!(m >= 1);
                } else {
                    assert!(!q.mapped.contains_key(&e.index));
                }
            }
            assert_eq!(q.checked.len(), checked_count);
            assert_eq!(q.mapped.len(), mapped_count);
            for at in [0, 5, 10, 25, u64::MAX] {
                assert_eq!(q.due_and_census(at).1, q.census(at));
            }
        };

        for slot in [10u32, 20, 30, 40, 50] {
            q.written(slot, 1, 0, false);
        }
        check_invariants(&q);
        assert!(!marks.has_held());

        // `partly` sets FLAG_MAPPED; `recheck(print != 0)` clears FLAG_MAPPED and sets FLAG_CHECKED.
        let w10 = q.entry(10).unwrap().write;
        q.partly(10, w10, 6, 4096);
        assert_eq!(q.mapped(10), 4096);
        assert_eq!(q.checked(10), None);
        assert!(q.was_uploaded(10));
        check_invariants(&q);

        q.recheck(10, w10, 8, (0x1000, 4096), 0xabc, 1, 5);
        assert_eq!(q.mapped(10), 0);
        assert_eq!(q.checked(10), Some((0x1000, 4096, 0xabc, 1, 5)));
        check_invariants(&q);

        // A partial upload replaces the whole-upload recheck.
        q.partly(10, w10, 9, 8192);
        assert_eq!(q.mapped(10), 8192);
        assert_eq!(q.checked(10), None);
        let (due, known) = q.due_and_census(9).0.ordered(100);
        let pos = due.iter().position(|&(slot, _)| slot == 10).unwrap();
        assert_eq!(known[pos], None);
        check_invariants(&q);

        // In-place overwrite reuses slot position and clears both cold maps.
        let pos10 = q.by_slot[&10];
        q.written(10, 10, 10, false);
        assert_eq!(q.by_slot[&10], pos10);
        assert_eq!(q.mapped(10), 0);
        assert_eq!(q.checked(10), None);
        assert!(!q.was_uploaded(10));
        check_invariants(&q);

        // `recheck` with `print == 0` clears FLAG_CHECKED and removes from cold `checked` map.
        let w20 = q.entry(20).unwrap().write;
        q.recheck(20, w20, 12, (0x2000, 1024), 99, 0, 5);
        assert!(q.checked(20).is_some());
        q.later(20, w20, 12, 4);
        assert_eq!(q.checked(20), None);
        check_invariants(&q);
        q.recheck(20, w20, 13, (0x2000, 1024), 99, 0, 5);
        check_invariants(&q);
        q.recheck(20, w20, 14, (0x2000, 1024), 0, 1, 5);
        assert_eq!(q.checked(20), None);
        assert_eq!(q.entry(20).unwrap().flags & FLAG_CHECKED, 0);
        check_invariants(&q);

        // `hold` / `room` toggle `marks.has_held()`.
        let w30 = q.entry(30).unwrap().write;
        q.hold(30, w30, 100);
        assert!(marks.has_held());
        check_invariants(&q);
        assert_eq!(q.room(10), 1);
        assert!(!marks.has_held());
        check_invariants(&q);

        // `changed` overwrites in place, clears cold maps, and preserves min `due`.
        let w40 = q.entry(40).unwrap().write;
        q.partly(40, w40, 3, 2048);
        let pos40 = q.by_slot[&40];
        q.changed(40, 11, 20);
        assert_eq!(q.by_slot[&40], pos40);
        assert_eq!(q.entry(40).unwrap().due, 3);
        assert_eq!(q.mapped(40), 0);
        check_invariants(&q);

        // Swap-remove from front (moves last element into pos 0), middle, and back.
        let w50 = q.entry(50).unwrap().write;
        q.recheck(50, w50, 5, (0x5000, 512), 55, 0, 2);
        check_invariants(&q);
        assert!(q.take_out(10)); // front
        assert_eq!(marks.get(10), Some(0));
        check_invariants(&q);
        assert!(q.take_out(30)); // middle
        assert_eq!(marks.get(30), Some(0));
        check_invariants(&q);
        assert!(q.take_out(50)); // moved element with checked metadata
        assert_eq!(marks.get(50), Some(0));
        assert_eq!(q.checked(50), None);
        check_invariants(&q);
        assert!(q.take_out(40));
        assert!(q.take_out(20));
        assert!(!q.take_out(20));
        assert!(q.entries.is_empty());
        check_invariants(&q);
    }

    /// `Due::ordered` truncation matches a naive full-sort reference across
    /// `again.len() > max`, `fresh.len() > max`, mixed queues, and edge `max`.
    #[test]
    fn due_ordered_truncation_matches_full_sort() {
        let reference = |q: &TextureQueue, frame: u64, max: usize| -> (Vec<(u32, u64)>, Vec<Option<Checked>>) {
            let mut again: Vec<(u32, u64, Option<Checked>)> = Vec::new();
            let mut fresh: Vec<(u32, u64)> = Vec::new();
            for e in &q.entries {
                if e.due <= frame {
                    let mapped = e.flags & FLAG_MAPPED != 0;
                    if e.looks > 0 || mapped {
                        again.push((e.index, e.write, q.checked(e.index)));
                    } else {
                        fresh.push((e.index, e.write));
                    }
                }
            }
            again.sort_unstable_by_key(|e| std::cmp::Reverse(e.1));
            fresh.sort_unstable_by_key(|e| std::cmp::Reverse(e.1));
            let mut order: Vec<(u32, u64)> = again.iter().map(|&(i, w, _)| (i, w)).collect();
            let mut known: Vec<Option<Checked>> = again.iter().map(|a| a.2).collect();
            let (mut new, mut old) = (0, fresh.len());
            while new < old && order.len() < max {
                order.push(fresh[new]);
                new += 1;
                if new < old && order.len() < max {
                    old -= 1;
                    order.push(fresh[old]);
                }
            }
            order.truncate(max);
            known.resize(order.len(), None);
            (order, known)
        };

        // Mixed queue: 11 `again` (recheck, partly, later) + 17 `fresh`, scrambled write order.
        let mut mixed = TextureQueue::default();
        for i in 0..28u32 {
            mixed.written(100 + i, 1, 0, false);
        }
        // Rewrite a subset to scramble entry order vs write order.
        for i in [3u32, 19, 7, 25, 11, 0, 14] {
            mixed.written(100 + i, 2, 0, false);
        }
        for (k, i) in [0u32, 2, 5, 7, 9, 11, 13, 15, 17, 19, 21].into_iter().enumerate() {
            let slot = 100 + i;
            let w = mixed.entry(slot).unwrap().write;
            match k % 3 {
                0 => mixed.recheck(slot, w, 5, (0x1000 * (u64::from(i) + 1), 4096), u64::from(i) + 1, k as u8, 2),
                1 => mixed.partly(slot, w, 5, 1024 * (u64::from(i) + 1)),
                _ => mixed.later(slot, w, 3, 2),
            }
        }
        for max in 0..=32 {
            let got = mixed.due_and_census(20).0.ordered(max);
            let want = reference(&mixed, 20, max);
            assert_eq!(got, want, "mixed mismatch at max={max}");
        }

        // Pure fresh queue (`fresh.len() > max` for odd/even `max`, `max == 1`, etc.).
        let mut fresh_only = TextureQueue::default();
        for i in 0..23u32 {
            fresh_only.written(200 + ((i * 7) % 23), 1, 0, false);
        }
        for max in 0..=25 {
            let got = fresh_only.due_and_census(10).0.ordered(max);
            let want = reference(&fresh_only, 10, max);
            assert_eq!(got, want, "fresh-only mismatch at max={max}");
        }

        // Pure again queue (`again.len() > max`).
        let mut again_only = TextureQueue::default();
        for i in 0..15u32 {
            again_only.written(300 + i, 1, 0, false);
            let w = again_only.entry(300 + i).unwrap().write;
            again_only.recheck(300 + i, w, 4, (0x8000, 4096), u64::from(i) + 1, 0, 1);
        }
        for max in 0..=17 {
            let got = again_only.due_and_census(10).0.ordered(max);
            let want = reference(&again_only, 10, max);
            assert_eq!(got, want, "again-only mismatch at max={max}");
        }
    }

    /// `QueueBatch` safety: a deferred `RemoveIf` with a stale write number
    /// never removes a newer concurrent write, and batched `Write`/`RemoveIf`
    /// sequences match unbatched updates identically.
    #[test]
    fn queue_batch_remove_if_never_clobbers_newer_write_and_matches_unbatched() {
        let marks = std::sync::Arc::new(QueueMarks::new(32));
        let mut q = TextureQueue::with_marks(marks.clone());
        for slot in 1..=5u32 {
            q.written(slot, 10, 0, false);
        }
        let w2_old = marks.get(2).unwrap();
        let w3_cur = marks.get(3).unwrap();
        let w4_cur = marks.get(4).unwrap();

        // Concurrent newer write on slot 2 before the batch flushes.
        q.written(2, 11, 0, false);
        let w2_new = marks.get(2).unwrap();
        assert_ne!(w2_new, w2_old);

        let mut batch = QueueBatch::default();
        for op in [
            QueueOp::RemoveIf { index: 2, state: 0, write: w2_old, frame: 12 },
            QueueOp::RemoveIf { index: 3, state: 0, write: w3_cur, frame: 12 },
            QueueOp::Write { index: 4, state: 1, frame: 12, due: 0, seen: true },
            QueueOp::Write { index: 6, state: 1, frame: 12, due: 15, seen: false },
        ] {
            batch.seen_bits |= 1u64 << (op.index() & 63);
            batch.ops.push(op);
        }
        assert!(batch.has_slot(2) && batch.has_slot(6) && !batch.has_slot(7));
        batch.apply(&mut q, &[]);
        assert!(batch.ops.is_empty() && batch.seen_bits == 0);

        // Slot 2 survived because `w2_old != w2_new`; slot 3 was removed;
        // slot 4 kept its original write (`seen = true`); slot 6 was inserted.
        assert_eq!(marks.get(2), Some(w2_new));
        assert_eq!(marks.get(3), Some(0));
        assert_eq!(q.entry(3), None);
        assert_eq!(marks.get(4), Some(w4_cur));
        assert_eq!(q.entry(6).map(|e| e.due), Some(15));

        // Full batched vs unbatched parity through `HostHeap::queue_texture_inner`
        // across > `QueueBatch::LIMIT` ops including same-slot transitions.
        let (Some(a), Some(b)) = (HostHeap::new(false, 128), HostHeap::new(false, 128)) else {
            return; // no host GPU
        };
        let mut heap_batch = QueueBatch::default();
        for i in 0..100u32 {
            let slot = i % 80;
            let texture = i % 5 != 0;
            let seen = i % 7 == 0;
            let frame = 50 + u64::from(i / 20);
            a.queue_texture_inner(slot, texture, seen, frame, Some(&mut heap_batch));
            b.queue_texture_inner(slot, texture, seen, frame, None);
        }
        // Same-slot Write -> Remove -> Write within a single un-flushed batch.
        for &(slot, texture, seen) in &[
            (5u32, true, false),
            (5, false, false),
            (6, true, false),
            (6, true, true),
            (6, false, false),
            (6, true, false),
        ] {
            a.queue_texture_inner(slot, texture, seen, 60, Some(&mut heap_batch));
            b.queue_texture_inner(slot, texture, seen, 60, None);
        }
        heap_batch.flush(&a);

        for at in [50, 60, 100, u64::MAX] {
            let (oa, ka, ca) = a.texture_slots_due_known(at, 200);
            let (ob, kb, cb) = b.texture_slots_due_known(at, 200);
            assert_eq!(oa, ob, "order mismatch at frame {at}");
            assert_eq!(ka, kb, "known mismatch at frame {at}");
            assert_eq!(ca, cb, "census mismatch at frame {at}");
        }
        assert_eq!(a.texture_news().0, b.texture_news().0);
        for slot in 0..80u32 {
            assert_eq!(a.texture_slot_write(slot), b.texture_slot_write(slot));
        }
    }

    /// `VICTORY_DUE_INDEX=1` (`DueBuckets`) must match the default flat
    /// `TextureQueue` across randomized mixed operations, including `written`,
    /// `remove`, `done`, `later`, `hold`, `room`, `partly`, `recheck`
    /// (`print == 0` and `print != 0`), `changed`, and `QueueBatch::apply`.
    #[test]
    fn due_buckets_matches_flat_texture_queue() {
        let marks_flat = std::sync::Arc::new(QueueMarks::new(128));
        let marks_idx = std::sync::Arc::new(QueueMarks::new(128));
        let mut flat = TextureQueue::with_marks_and_index(marks_flat.clone(), false);
        let mut idx = TextureQueue::with_marks_and_index(marks_idx.clone(), true);

        let check_invariants = |q: &TextureQueue| {
            let b = q.due_buckets.as_ref().expect("indexed queue");
            assert!(q.entries.is_empty() && q.by_slot.is_empty());
            assert_eq!(b.len, b.by_slot.len());
            let mut total = 0usize;
            let mut counts = [0u64; 3];
            let mut checked_count = 0usize;
            let mut mapped_count = 0usize;
            for (&due_frame, bucket) in &b.by_due {
                assert!(!bucket.is_empty(), "empty bucket left in by_due at frame {due_frame}");
                for (pos, e) in bucket.iter().enumerate() {
                    total += 1;
                    assert_eq!(e.due, due_frame);
                    assert_eq!(b.by_slot.get(&e.index), Some(&(due_frame, pos as u32)));
                    assert_eq!(q.marks.get(e.index), Some(e.write));
                    if let Some(k) = entry_census_kind(e) {
                        counts[k] += 1;
                    }
                    if e.flags & FLAG_CHECKED != 0 {
                        checked_count += 1;
                        assert!(q.checked.contains_key(&e.index));
                    } else {
                        assert!(!q.checked.contains_key(&e.index));
                    }
                    if e.flags & FLAG_MAPPED != 0 {
                        mapped_count += 1;
                        assert!(q.mapped.contains_key(&e.index));
                    } else {
                        assert!(!q.mapped.contains_key(&e.index));
                    }
                }
            }
            assert_eq!(total, b.len);
            assert_eq!(counts, b.counts);
            assert_eq!(checked_count, q.checked.len());
            assert_eq!(mapped_count, q.mapped.len());
            assert_eq!(q.marks.writes(), q.writes);
            assert_eq!(q.marks.has_held(), !q.held.is_empty());
        };

        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for step in 0..4000u64 {
            let frame = 10 + step / 15;
            let slot = (next() % 112) as u32;
            let cur_write = flat.entry(slot).map_or(0, |e| e.write);
            let use_write = if next() % 6 == 0 { cur_write.wrapping_add(1) } else { cur_write };
            match next() % 11 {
                0 | 1 => {
                    let due = frame + (next() % 8);
                    let seen = next() % 3 == 0;
                    flat.written(slot, frame, due, seen);
                    idx.written(slot, frame, due, seen);
                }
                2 => {
                    flat.remove(slot);
                    idx.remove(slot);
                }
                3 => {
                    flat.done(slot, use_write);
                    idx.done(slot, use_write);
                }
                4 => {
                    let most = 1 + (next() % 32);
                    flat.later(slot, use_write, frame, most);
                    idx.later(slot, use_write, frame, most);
                }
                5 => {
                    let due = frame + 1 + (next() % 40);
                    flat.hold(slot, use_write, due);
                    idx.hold(slot, use_write, due);
                }
                6 => {
                    let r_flat = flat.room(frame);
                    let r_idx = idx.room(frame);
                    assert_eq!(r_flat, r_idx);
                }
                7 => {
                    let due = frame + (next() % 12);
                    let mapped = next() % 65536;
                    flat.partly(slot, use_write, due, mapped);
                    idx.partly(slot, use_write, due, mapped);
                }
                8 => {
                    let due = frame + (next() % 16);
                    let print = if next() % 4 == 0 { 0 } else { next() | 1 };
                    let looks = (next() % 5) as u8;
                    flat.recheck(slot, use_write, due, (0x1000 + u64::from(slot), 4096), print, looks, frame);
                    idx.recheck(slot, use_write, due, (0x1000 + u64::from(slot), 4096), print, looks, frame);
                }
                9 => {
                    let due = frame + (next() % 10);
                    flat.changed(slot, frame, due);
                    idx.changed(slot, frame, due);
                }
                _ => {
                    let mut b_flat = QueueBatch::default();
                    let mut b_idx = QueueBatch::default();
                    let op = if next() % 2 == 0 {
                        QueueOp::Write { index: slot, state: 0, frame, due: frame + (next() % 5), seen: next() % 2 == 0 }
                    } else {
                        QueueOp::RemoveIf { index: slot, state: 0, write: use_write, frame }
                    };
                    b_flat.ops.push(op);
                    b_idx.ops.push(op);
                    // (Every slot in state 0, as the ops say.)
                    let states: Vec<std::sync::atomic::AtomicU32> = (0..=slot).map(|_| std::sync::atomic::AtomicU32::new(0)).collect();
                    b_flat.apply(&mut flat, &states);
                    b_idx.apply(&mut idx, &states);
                }
            }

            if step % 25 == 0 {
                check_invariants(&idx);
                for probe in [0, frame.saturating_sub(2), frame, frame + 5, u64::MAX] {
                    let (df, cf) = flat.due_and_census(probe);
                    let (di, ci) = idx.due_and_census(probe);
                    assert_eq!(cf, ci, "census mismatch at step {step} probe {probe}");
                    assert_eq!(flat.census(probe), idx.census(probe), "census() mismatch at step {step}");
                    assert_eq!(df.ordered(17), di.ordered(17), "ordered(17) mismatch at step {step}");
                    let (df2, _) = flat.due_and_census(probe);
                    let (di2, _) = idx.due_and_census(probe);
                    assert_eq!(df2.ordered(200), di2.ordered(200), "ordered(200) mismatch at step {step}");
                    let mut af = flat.all_due(probe);
                    let mut ai = idx.all_due(probe);
                    af.sort_unstable();
                    ai.sort_unstable();
                    assert_eq!(af, ai, "all_due mismatch at step {step}");
                }
                for s in 0..112u32 {
                    assert_eq!(flat.checked(s), idx.checked(s));
                    assert_eq!(flat.mapped(s), idx.mapped(s));
                    assert_eq!(flat.was_uploaded(s), idx.was_uploaded(s));
                    assert_eq!(marks_flat.get(s), marks_idx.get(s));
                }
            }
        }
        check_invariants(&idx);
    }

    /// Verifies `DueBuckets` skips future buckets when nothing is due and
    /// recycles empty bucket capacity into `spare`.
    #[test]
    fn due_buckets_skips_future_and_recycles_spare() {
        let marks = std::sync::Arc::new(QueueMarks::new(32));
        let mut q = TextureQueue::with_marks_and_index(marks, true);
        for slot in 0..16u32 {
            q.written(slot, 10, 50, false);
        }
        let (due_early, census_early) = q.due_and_census(49);
        assert!(due_early.again.is_empty() && due_early.fresh.is_empty());
        assert_eq!(census_early, [16, 0, 0, 0, 0, 0]);
        assert_eq!(q.census(49), census_early);

        // Drain frame 50 completely: bucket is removed and its Vec capacity
        // is retained in `spare` for the next new bucket.
        for slot in 0..16u32 {
            let w = q.entry(slot).unwrap().write;
            q.done(slot, w);
        }
        let buckets = q.due_buckets.as_ref().unwrap();
        assert!(buckets.by_due.is_empty());
        assert!(buckets.spare.as_ref().is_some_and(|v| v.capacity() >= 16));

        // Inserting into frame 51 reuses `spare`.
        q.written(0, 51, 51, false);
        let buckets = q.due_buckets.as_ref().unwrap();
        assert!(buckets.spare.is_none());
        assert!(buckets.by_due[&51].capacity() >= 16);
    }

    #[test]
    fn due_buckets_matches_flat_on_sampled_wake_and_flag_soon() {
        let mut flat = TextureQueue::with_marks_and_index(std::sync::Arc::new(QueueMarks::new(32)), false);
        let mut idx = TextureQueue::with_marks_and_index(std::sync::Arc::new(QueueMarks::new(32)), true);
        for q in [&mut flat, &mut idx] {
            // Slot 1: held until frame 200, will be woken by sampled marks.
            q.written(1, 10, 10, false);
            let w1 = q.entry(1).unwrap().write;
            q.hold(1, w1, 200);
            // Slot 2: held until frame 200, NOT sampled.
            q.written(2, 11, 11, false);
            let w2 = q.entry(2).unwrap().write;
            q.hold(2, w2, 200);
            // Slot 3: held at write w3, then overwritten with a newer write due at 200 (stale hold).
            q.written(3, 12, 12, false);
            let w3 = q.entry(3).unwrap().write;
            q.hold(3, w3, 200);
            q.written(3, 15, 200, false);
            // Slot 4: streamed back in via `changed_soon`, due now -> must enter `again`.
            q.changed_soon(4, 15, 20);
        }
        let (mut df, mut di) = (Due::default(), Due::default());
        let wake = |slot: u32| slot == 1 || slot == 3;
        let cf = flat.collect_due_and_census_with(20, &mut df, wake);
        let ci = idx.collect_due_and_census_with(20, &mut di, wake);
        assert_eq!(cf, ci);
        assert_eq!(cf[1], 2, "only woken slot 1 and due slot 4");
        assert_eq!(df.fresh, vec![(1, 1)]);
        assert_eq!(di.fresh, vec![(1, 1)]);
        assert_eq!(df.again, vec![(4, 5, NO_CHECKED)]);
        assert_eq!(di.again, vec![(4, 5, NO_CHECKED)]);
    }

    #[test]
    fn hot_missing_textures_precede_checked_rechecks() {
        let mut q = TextureQueue::with_marks_and_index(std::sync::Arc::new(QueueMarks::new(32)), false);
        // Slot 10: already uploaded whole and waiting for speculative recheck.
        q.written(10, 1, 1, false);
        let w10 = q.entry(10).unwrap().write;
        q.recheck(10, w10, 10, (0x1000, 4096), 0xdead_beef, 1, 1);
        // Slot 11: previously unmapped retry (`NO_CHECKED`), sampled on screen.
        q.written(11, 2, 2, false);
        let w11 = q.entry(11).unwrap().write;
        q.later(11, w11, 9, 10);
        // Slot 12: brand-new fresh texture, sampled on screen.
        q.written(12, 3, 10, false);
        // Slot 13: brand-new cold texture, not sampled.
        q.written(13, 4, 10, false);

        let mut due = Due::default();
        let _ = q.collect_due_and_census_with(10, &mut due, |_| false);
        let (order, known) = due.ordered_with(3, |slot| slot == 11 || slot == 12);
        let slots: Vec<u32> = order.iter().map(|&(s, _)| s).collect();
        // Hot missing/un-uploaded (12 newest, then 11) come before checked recheck (10).
        assert_eq!(slots, vec![12, 11, 10]);
        assert_eq!(known[0], None);
        assert_eq!(known[1], None);
        assert_eq!(known[2], Some((0x1000, 4096, 0xdead_beef, 1, 1)));
    }

    #[test]
    fn held_heaps_counter_tracks_queue_marks_lifecycle() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Acquire};
        let flag = AtomicBool::new(false);
        let counter = AtomicUsize::new(0);
        toggle_held_counter(&flag, &counter, true);
        assert_eq!(counter.load(Acquire), 1);
        // Repeated true is a no-op; repeated false is a no-op.
        toggle_held_counter(&flag, &counter, true);
        assert_eq!(counter.load(Acquire), 1);
        toggle_held_counter(&flag, &counter, false);
        assert_eq!(counter.load(Acquire), 0);
        toggle_held_counter(&flag, &counter, false);
        assert_eq!(counter.load(Acquire), 0);

        let marks = std::sync::Arc::new(QueueMarks::new(8));
        let mut q = TextureQueue::with_marks_and_index(marks, false);
        q.written(1, 1, 1, false);
        let w1 = q.entry(1).unwrap().write;
        q.hold(1, w1, 50);
        assert!(any_held_textures());
        assert_eq!(q.room(10), 1);
    }

    #[test]
    fn queue_batch_concurrent_published_writes_and_removes_stay_consistent() {
        use std::sync::{Arc, atomic::Ordering::SeqCst};

        let Some(heap) = HostHeap::new(false, 64).map(Arc::new) else {
            return; // no host GPU
        };
        std::thread::scope(|s| {
            for tid in 0..8u32 {
                let heap = heap.clone();
                s.spawn(move || {
                    let mut batch = QueueBatch::default();
                    let mut x = 0x9e37_79b9u32.wrapping_mul(tid + 1);
                    for iter in 0..2000u32 {
                        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
                        let slot = (x >> 16) % 32;
                        let texture = (x & 1) != 0;
                        let seen = (x & 2) != 0;
                        let use_batch = (tid & 1) == 0 || (x & 4) != 0;
                        let frame = 100 + u64::from(iter / 250);
                        {
                            let _held = heap.made.lock(slot);
                            heap.queue_texture_inner(
                                slot,
                                texture,
                                seen,
                                frame,
                                use_batch.then_some(&mut batch),
                            );
                        }
                        if iter % 17 == 0 {
                            batch.flush(&heap);
                        }
                    }
                    batch.flush(&heap);
                });
            }
        });
        let textures = heap.textures.lock().unwrap_or_else(|e| e.into_inner());
        for slot in 0..32u32 {
            let want_queued = (heap.slot_state[slot as usize].load(SeqCst) & 1) != 0;
            let in_queue = textures.entry(slot).is_some();
            let marked = heap.marks.get(slot).unwrap_or(0) != 0;
            assert_eq!(in_queue, want_queued, "slot {slot} queue presence mismatch");
            assert_eq!(marked, want_queued, "slot {slot} mark presence mismatch");
        }
    }

    #[test]
    fn dynamic_slots_are_held_until_released() {
        let Some(heap) = HostHeap::new(false, 4) else {
            return; // no host GPU
        };
        let a = heap.dynamic(heap.dynamic - 100).unwrap();
        let b = heap.dynamic(60).unwrap();
        assert_eq!((a, b), (4, 4 + heap.dynamic - 100));
        // 40 left at the end: 50 do not fit until something is given back.
        assert_eq!(heap.dynamic(50), None);
        heap.release(heap.id(), a, 50, true);
        assert_eq!(heap.dynamic(50), Some(4));
        assert_eq!(heap.dynamic(40), Some(4 + heap.dynamic - 40));
    }

    #[test]
    fn dynamic_slots_are_given_back_only_to_the_heap_that_took_them() {
        let (Some(a), Some(b)) = (HostHeap::new(false, 4), HostHeap::new(false, 4)) else {
            return; // no host GPU
        };
        assert_ne!(a.id(), b.id());
        let first = a.dynamic(2).unwrap();
        let after_alloc = a.free.load(std::sync::atomic::Ordering::Relaxed);
        a.release(b.id(), first, 2, true);
        assert_eq!(
            a.free.load(std::sync::atomic::Ordering::Relaxed),
            after_alloc,
            "releasing with another heap's identity must not free slots"
        );
        a.release(a.id(), first, 2, true);
        assert_eq!(a.free.load(std::sync::atomic::Ordering::Relaxed), after_alloc + 2);
    }

    #[test]
    fn releasing_dynamic_slots_removes_only_their_resource_owners() {
        let (Some(host), Some(heap)) = (host(), HostHeap::new(false, 4)) else {
            eprintln!("no host descriptor heap; skipped");
            return;
        };
        let (buffer, _) = host.upload_buffer(256).expect("upload buffer");
        let first = heap.dynamic(2).expect("two dynamic slots");
        for slot in [0, first, first + 1] {
            heap.keep_ref(slot, Some(&buffer));
            assert!(heap.kept_in(slot).is_some());
        }

        heap.release(heap.id().wrapping_add(1), first, 1, true);
        assert!(heap.kept_in(first).is_some());
        heap.release(heap.id(), first, 1, true);
        assert!(heap.kept_in(first).is_none());

        heap.release(heap.id(), first, 1, true);
        assert!(heap.kept_in(0).is_some());
        assert!(heap.kept_in(first + 1).is_some());
        heap.release(heap.id(), first + 1, 1, true);
        assert!(heap.kept_in(first + 1).is_none());

        let attached = heap.dynamic(1).expect("a dynamic slot");
        heap.keep_ref(attached, Some(&buffer));
        heap.release(heap.id(), attached, 1, false);
        assert!(heap.kept_in(attached).is_some());
    }

    #[test]
    fn dynamic_search_can_find_a_run_across_the_cursor() {
        let Some(heap) = HostHeap::new(false, 4) else {
            eprintln!("no host descriptor heap; skipped");
            return;
        };
        let first = heap.dynamic(1).unwrap();
        let left = heap.dynamic(2).unwrap();
        let right = heap.dynamic(2).unwrap();
        let rest = heap.dynamic(heap.dynamic - 5).unwrap();
        assert_eq!((first, left, right, rest), (4, 5, 7, 9));

        // Reallocating the left half puts the cursor back in the middle.
        heap.release(heap.id(), left, 2, true);
        assert_eq!(heap.dynamic(2), Some(left));
        heap.release(heap.id(), left, 2, true);
        heap.release(heap.id(), right, 2, true);
        assert_eq!(heap.dynamic(4), Some(left));
        assert_eq!(heap.dynamic(1), None);

        // A free slot at each physical end does not form a two-slot range.
        heap.release(heap.id(), first, 1, true);
        let last = first + heap.dynamic - 1;
        heap.release(heap.id(), last, 1, true);
        assert_eq!(heap.dynamic(2), None);
    }

    #[test]
    fn guest_view_addresses_follow_title_records_and_deferred_copies() {
        let Some(heap) = HostHeap::new(false, 2) else { return };
        let (_, _, data) = heap.strides.as_ref().expect("mapped view metadata");
        let entry = |index: usize| {
            assert!(index <= heap.count as usize + 1);
            // SAFETY: header, title slots and sentinel in the mapped upload buffer.
            unsafe {
                ((*data as *const u8).add(VIEW_ADDRESSES_OFFSET as usize) as *const u64)
                    .add(index).read_volatile()
            }
        };
        let record = |view| {
            let [i, generation] = crate::descriptor::words_for(view);
            [VIEW_TAG, i, generation]
        };
        let acceleration = |address: u64| {
            let mut desc = [0; 10];
            desc[1] = D3D12_SRV_DIMENSION_RAYTRACING_ACCELERATION_STRUCTURE.0 as u32;
            desc[4] = address as u32;
            desc[5] = (address >> 32) as u32;
            record(View::Shader(0, Some(desc)))
        };
        let address = 0x0000_0012_3456_7800;
        let structure = acceleration(address);
        let constant = record(View::Constant(0x0000_0010_4321_0000, 256));
        let empty = [0u32; 3];
        assert_eq!([entry(0), entry(1), entry(2), entry(3)], [2, 0, 0, 0]);
        heap.mirror(1, structure.as_ptr() as u64, false);
        assert_eq!(entry(2), address);

        // Change just the logical record while its physical descriptor is deferred.
        heap.copied_view_address(1, constant.as_ptr() as u64);
        assert_eq!(entry(2), 0x0000_0010_4321_0000);
        heap.mirror(1, structure.as_ptr() as u64, false);
        assert_eq!(entry(2), address);
        heap.mirror(1, empty.as_ptr() as u64, false);
        assert_eq!(entry(2), 0);

        let mut resource = [0; 14];
        resource[0] = 1;
        let mut desc = [0; 16];
        desc[1] = 1; // buffer SRV, first element 3, stride 16
        desc[4] = 3;
        desc[7] = 16;
        desc[10] = address as u32;
        desc[11] = (address >> 32) as u32;
        let placed = record(View::Placed(false, resource, desc));
        heap.copied_view_address(0, placed.as_ptr() as u64);
        assert_eq!(entry(1), address + 48);
        assert!(!heap.shows_none(0));
        heap.mirror(0, empty.as_ptr() as u64, false);
        assert!(heap.shows_none(0));
        assert_eq!([entry(1), entry(2), entry(3)], [0, 0, 0]);
    }

    #[test]
    fn copied_view_address_sync_matches_view_address_across_placed_and_constant_views() {
        let record = |view| {
            let [i, generation] = crate::descriptor::words_for(view);
            [VIEW_TAG, i, generation]
        };
        let base = 0x0000_0012_3456_7000u64;

        let mut buf_res = [0u32; 14];
        buf_res[0] = 1;
        let mut srv_desc = [0u32; 16];
        srv_desc[1] = 1;
        srv_desc[4] = 5;
        srv_desc[7] = 16;
        srv_desc[10] = base as u32;
        srv_desc[11] = (base >> 32) as u32;
        let placed_srv = record(View::Placed(false, buf_res, srv_desc));
        assert_eq!(crate::descriptor::view_address_at(placed_srv[1], placed_srv[2]), base + 80);

        let mut uav_desc = [0u32; 16];
        uav_desc[1] = 1;
        uav_desc[2] = 7;
        uav_desc[5] = 32;
        uav_desc[10] = base as u32;
        uav_desc[11] = (base >> 32) as u32;
        let placed_uav = record(View::Placed(true, buf_res, uav_desc));
        assert_eq!(crate::descriptor::view_address_at(placed_uav[1], placed_uav[2]), base + 224);

        let mut tex_res = [0u32; 14];
        tex_res[0] = 3;
        let mut tex_desc = [0u32; 16];
        tex_desc[1] = 4;
        tex_desc[10] = base as u32;
        tex_desc[11] = (base >> 32) as u32;
        let placed_tex = record(View::Placed(false, tex_res, tex_desc));
        assert_eq!(crate::descriptor::view_address_at(placed_tex[1], placed_tex[2]), 0);

        let mut rt_desc = [0u32; 16];
        rt_desc[1] = D3D12_SRV_DIMENSION_RAYTRACING_ACCELERATION_STRUCTURE.0 as u32;
        let rt_addr = 0x0000_0024_68AC_F000u64;
        rt_desc[4] = rt_addr as u32;
        rt_desc[5] = (rt_addr >> 32) as u32;
        let placed_rt = record(View::Placed(false, tex_res, rt_desc));
        assert_eq!(crate::descriptor::view_address_at(placed_rt[1], placed_rt[2]), rt_addr);

        let constant = record(View::Constant(0x0000_0010_4321_0000, 256));
        assert_eq!(crate::descriptor::view_address_at(constant[1], constant[2]), 0x0000_0010_4321_0000);

        let Some(heap) = HostHeap::new(false, 2) else { return };
        let (_, _, data) = heap.strides.as_ref().expect("mapped view metadata");
        let entry = |index: usize| unsafe {
            ((*data as *const u8).add(VIEW_ADDRESSES_OFFSET as usize) as *const u64)
                .add(index)
                .read_volatile()
        };

        heap.copied_view_address_sync(0, placed_tex.as_ptr() as u64, placed_tex, true);
        assert_eq!(entry(1), 0);
        assert!(!heap.addressed.contains(0));

        heap.copied_view_address_sync(0, placed_srv.as_ptr() as u64, placed_srv, true);
        assert_eq!(entry(1), base + 80);
        assert!(heap.addressed.contains(0));

        heap.quick_is(0, u64::from(placed_srv[2]) << 32 | u64::from(placed_srv[1]));
        heap.copied_view_address_sync(0, placed_srv.as_ptr() as u64, placed_srv, true);
        assert_eq!(heap.quick[0].load(Ordering::Acquire), u64::from(placed_srv[2]) << 32 | u64::from(placed_srv[1]));

        heap.copied_view_address_sync(0, placed_tex.as_ptr() as u64, placed_tex, true);
        assert_eq!(entry(1), 0);
        assert!(!heap.addressed.contains(0));
        assert_eq!(heap.quick[0].load(Ordering::Acquire), 0);
    }

    #[test]
    fn dynamic_slots_populate_and_clear_stride_table() {
        use victory_shader::emit::{VIEW_INTEGER, VIEW_SIGNED};
        let Some(heap) = HostHeap::new(false, 4) else {
            return; // no host GPU
        };
        let Some((_, _, data)) = heap.strides else {
            panic!("view heap should allocate strides table");
        };
        let read_stride = |slot: u32| -> u32 {
            // SAFETY: inside `SLOT_STRIDES_COUNT` mapping of `heap.strides`.
            unsafe { *(data as *const u32).add(slot as usize) }
        };
        let memory = vec![0u64; 1 << 11];
        let addr = (memory.as_ptr() as u64).next_multiple_of(4096);
        let placed_typed = |uav: bool, dxgi_fmt: u32, elems: u32| {
            let resource: [u32; 14] = [1, 0, 0, 0, 4096, 0, 1, 1 | 1 << 16, 0, 1, 0, 1, 0, 0];
            let mut desc = [0u32; 16];
            // [format, dim=1 (buffer), mapping/pad, ..., num_elements @6, stride @7, flags @8]
            let words = if uav {
                [dxgi_fmt, 1, 0, 0, elems, 0, 0, 0, 0, 0]
            } else {
                [dxgi_fmt, 1, 5768, 0, 0, 0, elems, 0, 0, 0]
            };
            desc[..10].copy_from_slice(&words);
            (desc[10], desc[11]) = (addr as u32, (addr >> 32) as u32);
            View::Placed(uav, resource, desc)
        };

        let s0 = heap.dynamic(4).unwrap();
        // R16G16B16A16_UINT (12): 8 bytes + VIEW_INTEGER
        let u16x4 = placed_typed(true, 12, 64);
        heap.make_at(s0, &u16x4);
        assert_eq!(read_stride(s0), 8 | VIEW_INTEGER);

        // R16_SINT (59): 2 bytes + VIEW_INTEGER | VIEW_SIGNED
        let s16 = placed_typed(false, 59, 64);
        heap.make_at(s0 + 1, &s16);
        assert_eq!(read_stride(s0 + 1), 2 | VIEW_INTEGER | VIEW_SIGNED);

        // R16G16B16A16_FLOAT (10): 8 bytes, no integer bits
        let f16x4 = placed_typed(true, 10, 64);
        heap.make_at(s0 + 2, &f16x4);
        assert_eq!(read_stride(s0 + 2), 8);

        // Clearing / nulling / raw views overwrite stale bits cleanly.
        heap.make_null(s0);
        assert_eq!(read_stride(s0), 0);
        heap.null_raw_at(s0 + 1);
        assert_eq!(read_stride(s0 + 1), 0);
        heap.null_raw_uav_at(s0 + 2);
        assert_eq!(read_stride(s0 + 2), 0);

        // `make_listed` (both cold creation and cached copy hit) must populate strides.
        let mut slot_mem = [0u32; 8];
        crate::descriptor::record(slot_mem.as_mut_ptr() as u64, u16x4);
        let rec = [slot_mem[0], slot_mem[1], slot_mem[2]];
        assert!(heap.make_listed(0x1234, rec, s0).is_some());
        assert_eq!(read_stride(s0), 8 | VIEW_INTEGER);
        heap.make_null(s0 + 3);
        assert_eq!(read_stride(s0 + 3), 0);
        assert!(heap.make_listed(0x1234, rec, s0 + 3).is_some());
        assert_eq!(read_stride(s0 + 3), 8 | VIEW_INTEGER);
    }

    /// Regression test for the `null < PORTABLE_VIEWS` off-by-one bug: on
    /// NVIDIA `probe_view_limit` sets `null = PORTABLE_VIEWS - 1 = 999_999`.
    #[test]
    fn dynamic_slots_for_portable_and_uncapped_hosts() {
        let nvidia_null = PORTABLE_VIEWS - 1;
        assert_eq!(dynamic_slots_for(1_000_000, nvidia_null, None), (PORTABLE_DYNAMIC_DEFAULT, false));
        assert_eq!(dynamic_slots_for(1_048_576, nvidia_null, None), (PORTABLE_DYNAMIC_DEFAULT, false));
        assert_eq!(dynamic_slots_for(1_000_000, nvidia_null, Some(393_216)), (393_216, false));
        assert_eq!(dynamic_slots_for(1_000_000, nvidia_null, Some(524_288)), (524_288, false));
        assert_eq!(
            dynamic_slots_for(1_000_000, nvidia_null, Some(900_000)),
            (PORTABLE_DYNAMIC_CAP, true)
        );
        assert_eq!(dynamic_slots_for(600_000, nvidia_null, None), (399_998, false));
        assert_eq!(dynamic_slots_for(4, nvidia_null, None), (PORTABLE_DYNAMIC_CAP, false));

        let amd_null = UNCAPPED_VIEWS - 1;
        assert_eq!(dynamic_slots_for(1_000_000, amd_null, None), (DYNAMIC << 2, false));
        assert_eq!(dynamic_slots_for(1_000_000, amd_null, Some(524_288)), (524_288, false));

        assert_eq!(dynamic_slots_for(4, 0, None), (DYNAMIC, false));
        assert_eq!(dynamic_slots_for(4, 0, Some(393_216)), (393_216, false));
    }

    /// End-to-end `HostHeap` creation regression test under the NVIDIA
    /// `PORTABLE_VIEWS` cap (`null == 999_999`).
    #[test]
    fn host_heap_honors_dynamic_slots_within_portable_views_cap() {
        let nvidia_null = PORTABLE_VIEWS - 1;
        let Some(default_heap) = HostHeap::new_with(false, 1_000_000, Some(nvidia_null), None)
        else {
            return;
        };
        // SAFETY: live heap query.
        assert_eq!(unsafe { default_heap.heap.GetDesc().NumDescriptors }, PORTABLE_VIEWS);
        assert_eq!(default_heap.dynamic, PORTABLE_DYNAMIC_DEFAULT);
        assert_eq!(default_heap.count, nvidia_null - PORTABLE_DYNAMIC_DEFAULT);

        let raised = HostHeap::new_with(false, 1_000_000, Some(nvidia_null), Some(393_216))
            .expect("PORTABLE_VIEWS heap with 393,216 dynamic slots");
        // SAFETY: live heap query.
        assert_eq!(unsafe { raised.heap.GetDesc().NumDescriptors }, PORTABLE_VIEWS);
        assert_eq!(raised.dynamic, 393_216);
        assert_eq!(raised.count, nvidia_null - 393_216);
        assert_eq!(raised.dynamic(393_216), Some(raised.count));
        assert_eq!(raised.dynamic(1), None);

        let capped = HostHeap::new_with(false, 1_000_000, Some(nvidia_null), Some(900_000))
            .expect("PORTABLE_VIEWS heap with capped dynamic slots");
        assert_eq!(capped.dynamic, PORTABLE_DYNAMIC_CAP);
        assert_eq!(capped.count, nvidia_null - PORTABLE_DYNAMIC_CAP);
        assert_eq!(capped.dynamic(PORTABLE_DYNAMIC_CAP), Some(capped.count));
    }

    /// Subprocess regression test running real `HostHeap::new(false, 1_000_000)`
    /// with `VICTORY_DYNAMIC_SLOTS=393216` in the environment.
    #[test]
    fn host_heap_new_honors_env_dynamic_slots_on_host_device() {
        const CHILD: &str = "VICTORY_TEST_DYNAMIC_SLOTS_CHILD";
        if std::env::var_os(CHILD).is_some() {
            if let Some(heap) = HostHeap::new(false, 1_000_000) {
                println!("\nheap-dynamic={} heap-count={}", heap.dynamic, heap.count);
            } else {
                println!("\nheap-none");
            }
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "host_heap_new_honors_env_dynamic_slots_on_host_device",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .env("VICTORY_DYNAMIC_SLOTS", "393216")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        if stdout.contains("heap-none") {
            return;
        }
        let stats = stdout
            .split_once("heap-dynamic=")
            .map(|(_, rest)| rest.lines().next().unwrap_or(rest))
            .unwrap_or_else(|| panic!("child output missing heap stats: {stdout}"));
        assert!(
            stats.starts_with("393216 "),
            "HostHeap::new ignored VICTORY_DYNAMIC_SLOTS=393216: heap-dynamic={stats}"
        );
    }

    /// D3D12 hardware + WARP OOB raw-view clamp test exercising `raw_view_range`
    /// and `HostHeap::{raw_at, raw_uav_at}` with zero D3D12 debug layer errors.
    #[test]
    fn raw_view_clamp_bounds_srv_and_uav_on_hardware_and_warp() {
        use crate::host::transition;
        use crate::indirect::tests::WarpHarness;
        use windows::core::{Interface, s};

        const SHADER: &str = r#"
#define RS "DescriptorTable(SRV(t0), UAV(u0), UAV(u1))"
ByteAddressBuffer src : register(t0);
RWByteAddressBuffer dst : register(u0);
RWByteAddressBuffer out_buf : register(u1);
[RootSignature(RS)]
[numthreads(4, 1, 1)]
void main(uint3 tid : SV_DispatchThreadID) {
    uint i = tid.x;
    out_buf.Store(i * 4, src.Load(i * 4));
    dst.Store(i * 4, 0x11111111u * (i + 1));
}
"#;
        let debug = cfg!(feature = "diagnostics") && crate::switch::on("VICTORY_D3D12_DEBUG");
        if debug {
            let _ = host();
        }
        let code = crate::host::compile(SHADER, s!("main"), s!("cs_5_1"))
            .expect("raw clamp test shader compiles");

        let mut ran = 0;
        for (label, software) in [("hardware", false), ("warp", true)] {
            let Some(mut harness) = WarpHarness::on(software) else {
                eprintln!("no {label} D3D12 device; skipped");
                continue;
            };
            // SAFETY: plain D3D12 test resource, descriptor, and dispatch setup.
            unsafe {
                if let Ok(queue) = harness.device.cast::<ID3D12InfoQueue>() {
                    queue.ClearStoredMessages();
                }
                let root: ID3D12RootSignature =
                    harness.device.CreateRootSignature(0, &code).unwrap();
                let pso_desc = D3D12_COMPUTE_PIPELINE_STATE_DESC {
                    pRootSignature: std::mem::transmute_copy(&Some(root.clone())),
                    CS: D3D12_SHADER_BYTECODE {
                        pShaderBytecode: code.as_ptr().cast(),
                        BytecodeLength: code.len(),
                    },
                    ..Default::default()
                };
                let pso: ID3D12PipelineState =
                    harness.device.CreateComputePipelineState(&pso_desc).unwrap();

                let make_buf = |heap_type, width, flags, state| -> ID3D12Resource {
                    let mut res: Option<ID3D12Resource> = None;
                    harness
                        .device
                        .CreateCommittedResource(
                            &D3D12_HEAP_PROPERTIES {
                                Type: heap_type,
                                ..Default::default()
                            },
                            D3D12_HEAP_FLAG_NONE,
                            &D3D12_RESOURCE_DESC {
                                Dimension: D3D12_RESOURCE_DIMENSION_BUFFER,
                                Width: width,
                                Height: 1,
                                DepthOrArraySize: 1,
                                MipLevels: 1,
                                SampleDesc: DXGI_SAMPLE_DESC {
                                    Count: 1,
                                    Quality: 0,
                                },
                                Layout: D3D12_TEXTURE_LAYOUT_ROW_MAJOR,
                                Flags: flags,
                                ..Default::default()
                            },
                            state,
                            None,
                            &mut res,
                        )
                        .unwrap();
                    res.unwrap()
                };

                let src_buf = make_buf(
                    D3D12_HEAP_TYPE_DEFAULT,
                    100,
                    D3D12_RESOURCE_FLAG_NONE,
                    D3D12_RESOURCE_STATE_COPY_DEST,
                );
                let dst_buf = make_buf(
                    D3D12_HEAP_TYPE_DEFAULT,
                    100,
                    D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS,
                    D3D12_RESOURCE_STATE_COPY_DEST,
                );
                let out_buf = make_buf(
                    D3D12_HEAP_TYPE_DEFAULT,
                    64,
                    D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS,
                    D3D12_RESOURCE_STATE_UNORDERED_ACCESS,
                );
                let upload_src = make_buf(
                    D3D12_HEAP_TYPE_UPLOAD,
                    256,
                    D3D12_RESOURCE_FLAG_NONE,
                    D3D12_RESOURCE_STATE_GENERIC_READ,
                );
                let upload_dst = make_buf(
                    D3D12_HEAP_TYPE_UPLOAD,
                    256,
                    D3D12_RESOURCE_FLAG_NONE,
                    D3D12_RESOURCE_STATE_GENERIC_READ,
                );
                let readback = make_buf(
                    D3D12_HEAP_TYPE_READBACK,
                    256,
                    D3D12_RESOURCE_FLAG_NONE,
                    D3D12_RESOURCE_STATE_COPY_DEST,
                );

                let mut up_src_ptr = std::ptr::null_mut();
                upload_src.Map(0, None, Some(&mut up_src_ptr)).unwrap();
                let mut up_dst_ptr = std::ptr::null_mut();
                upload_dst.Map(0, None, Some(&mut up_dst_ptr)).unwrap();
                for i in 0..25u32 {
                    up_src_ptr.cast::<u32>().add(i as usize).write(0xAAAA_0000 + i);
                    up_dst_ptr.cast::<u32>().add(i as usize).write(0x5555_0000 + i);
                }

                let heap: ID3D12DescriptorHeap = harness
                    .device
                    .CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                        Type: D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV,
                        NumDescriptors: 3,
                        Flags: D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE,
                        NodeMask: 0,
                    })
                    .unwrap();
                let step = harness
                    .device
                    .GetDescriptorHandleIncrementSize(D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV)
                    as usize;
                let cpu0 = heap.GetCPUDescriptorHandleForHeapStart();
                let cpu_at = |i: usize| D3D12_CPU_DESCRIPTOR_HANDLE {
                    ptr: cpu0.ptr + i * step,
                };

                harness.list.CopyBufferRegion(&src_buf, 0, &upload_src, 0, 100);
                crate::barstat::rb(&harness.list, &[transition(
                    &src_buf,
                    D3D12_RESOURCE_STATE_COPY_DEST,
                    D3D12_RESOURCE_STATE_NON_PIXEL_SHADER_RESOURCE,
                )]);
                harness.submit_and_wait();

                let out_uav = D3D12_UNORDERED_ACCESS_VIEW_DESC {
                    Format: DXGI_FORMAT_R32_TYPELESS,
                    ViewDimension: D3D12_UAV_DIMENSION_BUFFER,
                    Anonymous: D3D12_UNORDERED_ACCESS_VIEW_DESC_0 {
                        Buffer: D3D12_BUFFER_UAV {
                            FirstElement: 0,
                            NumElements: 16,
                            Flags: D3D12_BUFFER_UAV_FLAG_RAW,
                            ..Default::default()
                        },
                    },
                };
                harness.device.CreateUnorderedAccessView(
                    &out_buf,
                    None::<&ID3D12Resource>,
                    Some(&out_uav),
                    cpu_at(2),
                );

                let cases: &[(&str, u64, u64, [u32; 4], &[(usize, u32)])] = &[
                    (
                        "shortened_tail",
                        96,
                        16,
                        [0xAAAA_0018, 0, 0, 0],
                        &[(24, 0x1111_1111)],
                    ),
                    ("past_end", 112, 16, [0, 0, 0, 0], &[]),
                    ("unaligned", 4, 16, [0, 0, 0, 0], &[]),
                    (
                        "in_bounds",
                        16,
                        16,
                        [0xAAAA_0004, 0xAAAA_0005, 0xAAAA_0006, 0xAAAA_0007],
                        &[
                            (4, 0x1111_1111),
                            (5, 0x2222_2222),
                            (6, 0x3333_3333),
                            (7, 0x4444_4444),
                        ],
                    ),
                ];

                let local_srv_counts = [const { AtomicU64::new(0) }; 4];
                let local_uav_counts = [const { AtomicU64::new(0) }; 4];

                for &(case_name, offset, len, want_read, want_writes) in cases {
                    match raw_view_range(&src_buf, offset, len, &local_srv_counts) {
                        Some(r) => {
                            let desc = D3D12_SHADER_RESOURCE_VIEW_DESC {
                                Format: DXGI_FORMAT_R32_TYPELESS,
                                ViewDimension: D3D12_SRV_DIMENSION_BUFFER,
                                Shader4ComponentMapping: D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING,
                                Anonymous: D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
                                    Buffer: D3D12_BUFFER_SRV {
                                        FirstElement: r.first,
                                        NumElements: r.elements,
                                        StructureByteStride: 0,
                                        Flags: D3D12_BUFFER_SRV_FLAG_RAW,
                                    },
                                },
                            };
                            harness
                                .device
                                .CreateShaderResourceView(&src_buf, Some(&desc), cpu_at(0));
                        }
                        None => {
                            let desc = D3D12_SHADER_RESOURCE_VIEW_DESC {
                                Format: DXGI_FORMAT_R32_TYPELESS,
                                ViewDimension: D3D12_SRV_DIMENSION_BUFFER,
                                Shader4ComponentMapping: D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING,
                                Anonymous: D3D12_SHADER_RESOURCE_VIEW_DESC_0 {
                                    Buffer: D3D12_BUFFER_SRV {
                                        NumElements: 1,
                                        Flags: D3D12_BUFFER_SRV_FLAG_RAW,
                                        ..Default::default()
                                    },
                                },
                            };
                            harness.device.CreateShaderResourceView(
                                None::<&ID3D12Resource>,
                                Some(&desc),
                                cpu_at(0),
                            );
                        }
                    }
                    match raw_view_range(&dst_buf, offset, len, &local_uav_counts) {
                        Some(r) => {
                            let desc = D3D12_UNORDERED_ACCESS_VIEW_DESC {
                                Format: DXGI_FORMAT_R32_TYPELESS,
                                ViewDimension: D3D12_UAV_DIMENSION_BUFFER,
                                Anonymous: D3D12_UNORDERED_ACCESS_VIEW_DESC_0 {
                                    Buffer: D3D12_BUFFER_UAV {
                                        FirstElement: r.first,
                                        NumElements: r.elements,
                                        StructureByteStride: 0,
                                        CounterOffsetInBytes: 0,
                                        Flags: D3D12_BUFFER_UAV_FLAG_RAW,
                                    },
                                },
                            };
                            harness.device.CreateUnorderedAccessView(
                                &dst_buf,
                                None::<&ID3D12Resource>,
                                Some(&desc),
                                cpu_at(1),
                            );
                        }
                        None => {
                            let desc = D3D12_UNORDERED_ACCESS_VIEW_DESC {
                                Format: DXGI_FORMAT_R32_TYPELESS,
                                ViewDimension: D3D12_UAV_DIMENSION_BUFFER,
                                Anonymous: D3D12_UNORDERED_ACCESS_VIEW_DESC_0 {
                                    Buffer: D3D12_BUFFER_UAV {
                                        NumElements: 1,
                                        Flags: D3D12_BUFFER_UAV_FLAG_RAW,
                                        ..Default::default()
                                    },
                                },
                            };
                            harness.device.CreateUnorderedAccessView(
                                None::<&ID3D12Resource>,
                                None::<&ID3D12Resource>,
                                Some(&desc),
                                cpu_at(1),
                            );
                        }
                    }

                    harness.list.CopyBufferRegion(&dst_buf, 0, &upload_dst, 0, 100);
                    crate::barstat::rb(&harness.list, &[transition(
                        &dst_buf,
                        D3D12_RESOURCE_STATE_COPY_DEST,
                        D3D12_RESOURCE_STATE_UNORDERED_ACCESS,
                    )]);

                    harness.list.SetDescriptorHeaps(&[Some(heap.clone())]);
                    harness.list.SetComputeRootSignature(&root);
                    harness.list.SetPipelineState(&pso);
                    harness.list.SetComputeRootDescriptorTable(
                        0,
                        heap.GetGPUDescriptorHandleForHeapStart(),
                    );
                    harness.list.Dispatch(1, 1, 1);

                    crate::barstat::rb(&harness.list, &[
                        transition(
                            &out_buf,
                            D3D12_RESOURCE_STATE_UNORDERED_ACCESS,
                            D3D12_RESOURCE_STATE_COPY_SOURCE,
                        ),
                        transition(
                            &dst_buf,
                            D3D12_RESOURCE_STATE_UNORDERED_ACCESS,
                            D3D12_RESOURCE_STATE_COPY_SOURCE,
                        ),
                    ]);
                    harness.list.CopyBufferRegion(&readback, 0, &out_buf, 0, 16);
                    harness.list.CopyBufferRegion(&readback, 16, &dst_buf, 0, 100);
                    crate::barstat::rb(&harness.list, &[
                        transition(
                            &out_buf,
                            D3D12_RESOURCE_STATE_COPY_SOURCE,
                            D3D12_RESOURCE_STATE_UNORDERED_ACCESS,
                        ),
                        transition(
                            &dst_buf,
                            D3D12_RESOURCE_STATE_COPY_SOURCE,
                            D3D12_RESOURCE_STATE_COPY_DEST,
                        ),
                    ]);
                    harness.submit_and_wait();

                    let mut rb_ptr = std::ptr::null_mut();
                    readback.Map(0, None, Some(&mut rb_ptr)).unwrap();
                    let got_read = std::slice::from_raw_parts(rb_ptr.cast::<u32>(), 4);
                    assert_eq!(got_read, want_read, "{label} {case_name}: SRV read mismatch");
                    let got_dst = std::slice::from_raw_parts(rb_ptr.cast::<u32>().add(4), 25);
                    for (idx, &val) in got_dst.iter().enumerate() {
                        let expected = want_writes
                            .iter()
                            .find(|&&(w_idx, _)| w_idx == idx)
                            .map_or(0x5555_0000 + idx as u32, |&(_, w_val)| w_val);
                        assert_eq!(val, expected, "{label} {case_name}: dst dword {idx} mismatch");
                    }
                    readback.Unmap(0, None);
                }

                assert_eq!(
                    local_srv_counts.each_ref().map(|c| c.load(Ordering::Relaxed)),
                    [1, 1, 0, 1],
                    "{label}: SRV clamp counts"
                );
                assert_eq!(
                    local_uav_counts.each_ref().map(|c| c.load(Ordering::Relaxed)),
                    [1, 1, 0, 1],
                    "{label}: UAV clamp counts"
                );

                if let Ok(queue) = harness.device.cast::<ID3D12InfoQueue>() {
                    let mut severities = [
                        D3D12_MESSAGE_SEVERITY_CORRUPTION,
                        D3D12_MESSAGE_SEVERITY_ERROR,
                    ];
                    let filter = D3D12_INFO_QUEUE_FILTER {
                        AllowList: D3D12_INFO_QUEUE_FILTER_DESC {
                            NumSeverities: severities.len() as u32,
                            pSeverityList: severities.as_mut_ptr(),
                            ..Default::default()
                        },
                        ..Default::default()
                    };
                    queue.PushRetrievalFilter(&filter).unwrap();
                    assert_eq!(
                        queue.GetNumStoredMessagesAllowedByRetrievalFilter(),
                        0,
                        "{label}: D3D12 debug layer errors"
                    );
                    queue.PopRetrievalFilter();
                } else {
                    assert!(
                        !debug,
                        "{label}: expected D3D12 info queue under VICTORY_D3D12_DEBUG=1"
                    );
                }
            }
            ran += 1;
        }
        assert!(ran > 0, "no D3D12 device available for raw view clamp test");

        if let (Some(h), Some(host_dev)) = (HostHeap::new(false, 4), host())
            && let Some(buf) = host_dev.uav_buffer(100)
        {
            let before = raw_view_counts();
            let slot = h.dynamic(2).expect("two dynamic slots");
            for (off, len) in [(112, 16), (96, 16), (0, 1), (4, 16)] {
                h.raw_at(slot, &buf, off, len);
                h.raw_uav_at(slot + 1, &buf, off, len);
            }
            let after = raw_view_counts();
            for kind in 0..2 {
                for cut in 0..4 {
                    assert!(
                        after[kind][cut] > before[kind][cut],
                        "raw_view_counts()[{kind}][{cut}] did not increment: before={before:?} after={after:?}"
                    );
                }
            }
            h.release(h.id(), slot, 2, true);
        }
    }
}

/// What is known of a record a list's tables hold, in that recording of the
/// list ([`HostHeap::make_listed`]).
#[derive(Clone, Copy)]
pub(crate) struct Listed {
    pub(crate) kind: Option<victory_shader::native::ResourceType>,
    pub(crate) texture: bool,
    /// Read at this epoch of the list ([`crate::host::HostList::epoch`]) with
    /// this depth target tested: up to date; and whether it is that target's.
    pub(crate) ready: (u64, usize, bool),
    /// The title's slot last noted for it, and whether the draw read it.
    pub(crate) tabled: Option<(u32, bool)>,
}

struct ListView {
    view: View,
    /// Its descriptor's slot in [`ListViews`]; its raw twin's is the next.
    at: u32,
    twin: bool,
    stride_word: u32,
    kept: Kept,
    listed: Listed,
}

/// The descriptors a thread made for one recording of a list, by the record
/// they were made from, in a heap the card does not see.
///
/// The title's culling and lighting dispatches each bind a table of their own
/// that differs in one constant buffer, and the same thirty views beside it:
/// each was found, checked, made and brought up to date anew for every
/// dispatch, some 2,500 indirect dispatches in the one recording job the
/// frame waits for last (timeline waits-2: 24 of 65 ms). Here a list makes a
/// view once, as it makes a table once (`crate::draw::State::tables`), and
/// copies its descriptor.
struct ListViews {
    recording: u64,
    heap: ID3D12DescriptorHeap,
    step: usize,
    start: usize,
    made: std::collections::HashMap<[u32; 3], ListView, std::hash::BuildHasherDefault<crate::host::AddressHash>>,
}

impl ListViews {
    const SLOTS: u32 = 8192;

    fn new() -> Option<ListViews> {
        let host = host()?;
        // SAFETY: plain object creation.
        unsafe {
            let heap: ID3D12DescriptorHeap = host
                .device
                .CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                    Type: D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV,
                    NumDescriptors: Self::SLOTS,
                    ..Default::default()
                })
                .ok()?;
            let step = host.device.GetDescriptorHandleIncrementSize(D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV) as usize;
            let start = heap.GetCPUDescriptorHandleForHeapStart().ptr;
            LIST_VIEW_SLOTS.with(|range| range.set((start, start + Self::SLOTS as usize * step)));
            Some(ListViews { recording: 0, heap, step, start, made: Default::default() })
        }
    }

    fn slot(&self, i: u32) -> D3D12_CPU_DESCRIPTOR_HANDLE {
        debug_assert!(i < Self::SLOTS && !windows::core::Interface::as_raw(&self.heap).is_null());
        D3D12_CPU_DESCRIPTOR_HANDLE { ptr: self.start + i as usize * self.step }
    }
}

thread_local! {
    static LIST_VIEWS: std::cell::RefCell<Option<ListViews>> = const { std::cell::RefCell::new(None) };
    /// The CPU addresses of this thread's [`ListViews`] slots ([`beside`]),
    /// kept apart so they can be asked while `LIST_VIEWS` is borrowed.
    static LIST_VIEW_SLOTS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

/// The view the record `words` names, as this thread made it for `recording`.
pub(crate) fn listed_view(recording: u64, words: [u32; 3]) -> Option<View> {
    LIST_VIEWS.with(|views| {
        let views = views.borrow();
        let views = views.as_ref().filter(|v| v.recording == recording)?;
        views.made.get(&words).map(|m| m.view.clone())
    })
}

/// Notes what is known of the record `words` in `recording`.
pub(crate) fn note_listed(recording: u64, words: [u32; 3], listed: Listed) {
    LIST_VIEWS.with(|views| {
        if let Some(views) = views.borrow_mut().as_mut().filter(|v| v.recording == recording)
            && let Some(made) = views.made.get_mut(&words)
        {
            made.listed = listed;
        }
    });
}

/// Whether a list makes a view its tables hold once (`VICTORY_LIST_VIEWS=0`:
/// for every table).
pub(crate) fn list_views() -> bool {
    crate::toggled!("VICTORY_LIST_VIEWS")
}

#[cfg(test)]
mod zero_alloc_tests {
    use super::*;

    /// A dynamic slot (past the title's `count`, with no `Made` key) that
    /// shows a host texture is still reported by `slots_showing`, not a
    /// title slot a draw makes again: slot eviction then counts the texture
    /// as blocked and leaves it, as before the key was carried.
    #[test]
    fn a_dynamic_slot_showing_a_texture_still_blocks_its_eviction() {
        use windows::core::Interface;

        let Some(h) = host() else {
            return; // no host GPU
        };
        let Some(heap) = HostHeap::new(false, 4) else {
            return;
        };
        let s0 = heap.dynamic(1).unwrap();
        assert!(s0 >= heap.count, "a dynamic slot lies past the title's");
        assert_eq!(heap.made.get(s0), None, "and has no Made key");
        let (buf, _) = h.upload_buffer(256).expect("upload buffer");
        let raw = buf.as_raw() as usize;
        heap.keep_ref(s0, Some(&buf));
        let found = heap.slots_showing(&std::collections::HashSet::from([raw]), 0, 0);
        assert_eq!(found.len(), 1, "the dynamic slot is reported");
        let (index, shown, key, ok, _, indexed) = found[0];
        assert_eq!((index, shown, key), (s0, raw, 0));
        assert!(!ok && !indexed, "neither made again by a draw nor picked by index: blocked");
        heap.keep_ref(s0, None);
    }

    #[test]
    fn keep_ref_skips_clone_on_identity_and_retires_on_replacement() {
        use windows::core::Interface;

        let Some(h) = host() else {
            return; // no host GPU
        };
        let Some(heap) = HostHeap::new(false, 4) else {
            return;
        };
        let s0 = heap.dynamic(1).unwrap();
        let (buf_a, _) = h.upload_buffer(256).expect("upload buffer A");
        let (buf_b, _) = h.upload_buffer(256).expect("upload buffer B");

        assert_eq!(crate::host::references(&buf_a), 1);
        assert_eq!(crate::host::references(&buf_b), 1);

        // First bind takes one COM reference into `kept[s0]`.
        heap.keep_ref(s0, Some(&buf_a));
        assert_eq!(crate::host::references(&buf_a), 2);
        assert_eq!(
            heap.kept_in(s0).as_ref().map(Interface::as_raw),
            Some(buf_a.as_raw())
        );
        #[cfg(feature = "diagnostics")]
        assert_eq!(heap.shows(s0, &buf_a), Some(true));

        // Repeated binds of the same COM resource short-circuit without cloning
        // or pushing duplicates into the retirement queue.
        for _ in 0..16 {
            heap.keep_ref(s0, Some(&buf_a));
        }
        assert_eq!(crate::host::references(&buf_a), 2);
        assert_eq!(
            heap.kept_in(s0).as_ref().map(Interface::as_raw),
            Some(buf_a.as_raw())
        );

        // Replacing with `buf_b` swaps the slot and retires `buf_a`.
        heap.keep_ref(s0, Some(&buf_b));
        assert_eq!(
            heap.kept_in(s0).as_ref().map(Interface::as_raw),
            Some(buf_b.as_raw())
        );
        assert_eq!(crate::host::references(&buf_b), 2);
        // `buf_a` is no longer held by the slot: refcount is 1 (dropped
        // immediately if bury_lag == 0) or 2 (local + retirement queue).
        assert!(matches!(crate::host::references(&buf_a), 1 | 2));
        #[cfg(feature = "diagnostics")]
        {
            assert_eq!(heap.shows(s0, &buf_b), Some(true));
            assert_eq!(heap.shows(s0, &buf_a), Some(false));
        }

        // Clearing to `None` retires `buf_b`; clearing again is a no-op.
        heap.keep_ref(s0, None);
        assert!(heap.kept_in(s0).is_none());
        heap.keep_ref(s0, None);
        assert!(heap.kept_in(s0).is_none());
        assert!(matches!(crate::host::references(&buf_b), 1 | 2));

        heap.release(heap.id(), s0, 1, true);
    }
}

#[cfg(test)]
mod bake_flip_tests {
    use super::*;

    #[test]
    fn stale_show_later_keeps_the_replacement_and_the_upload_key() {
        use crate::descriptor::{HEAP_IIDS, HeapDesc, Placement, SHADER_VISIBLE, VIEWS_KIND, create_heap, release};
        use crate::object::{S_OK, This};

        #[repr(C)]
        struct Extended(HeapDesc, Placement);

        struct TitleHeap(This);
        impl Drop for TitleHeap {
            fn drop(&mut self) {
                release(self.0);
            }
        }

        // This small null limit leaves one title slot and 14 dynamic slots.
        let (Some(device), Some(host_heap)) = (host(), HostHeap::new_with(false, 1, Some(15), None)) else {
            eprintln!("no host adapter or descriptor heap; skipped");
            return;
        };
        let extended = Extended(
            HeapDesc { kind: VIEWS_KIND, count: 1, flags: SHADER_VISIBLE, nodes: 1 },
            Placement { address: 0, size: 0 },
        );
        let mut raw = std::ptr::null();
        assert_eq!(create_heap(std::ptr::null(), &extended.0, &HEAP_IIDS[0], &mut raw), S_OK);
        let title = TitleHeap(raw);
        let guest = crate::descriptor::heap(title.0);
        let index = 0;
        let handle = guest.handle(index).expect("registered descriptor slot");

        // Two synthetic 2D views of equal shape, with different title backing.
        let view = |address: u32| {
            let mut desc = [0; 16];
            (desc[0], desc[1], desc[2], desc[5], desc[10]) = (98, 4, 5768, 1, address);
            View::Placed(false, [3, 0, 0, 0, 64, 0, 64, 0x1_0001, 98, 1, 0, 0x105, 0, 0], desc)
        };
        crate::descriptor::record(handle, view(0x10000));
        assert_eq!(crate::descriptor::view(handle), Some(view(0x10000)));
        let (_, uploaded) = host_heap.prepare_texture_slot(index, handle).expect("first placed view");
        crate::descriptor::record(handle, view(0x20000));
        assert_eq!(crate::descriptor::view(handle), Some(view(0x20000)));
        let (_, replacement) = host_heap.prepare_texture_slot(index, handle).expect("replacement placed view");
        assert_ne!(uploaded, replacement);

        // The title recorded both descriptors while its deferred host slot was empty.
        assert!(guest.host.set(Some(host_heap)).is_ok());
        let heap = guest.host().expect("test host heap");
        let list = device.new_list().expect("host list for a deferred flip");
        let owner = std::ptr::from_ref(heap) as usize;
        let list_address = std::ptr::from_ref(&list) as usize;
        let pending_flip = || {
            let pending = PENDING_LIST_FLIPS.lock().unwrap_or_else(|e| e.into_inner());
            pending.iter().find(|p| p.origin.0 == list_address && p.flip.heap == owner && p.flip.index == index)
                .map(|p| (p.id, p.flip.key))
        };

        // A newer guest record with an empty host slot must not inherit the old upload.
        assert_eq!(heap.made.get(index), Some(0));
        heap.texture_slot_show_after(&list, index, handle, uploaded);
        assert_eq!(pending_flip(), None);
        {
            let _made = heap.made.lock(index);
            heap.made.set(index, replacement);
            heap.quick_is(index, replacement);
        }
        heap.texture_slot_show_after(&list, index, handle, uploaded);
        assert_eq!(heap.made.get(index), Some(replacement));
        assert_eq!(heap.quick[index as usize].load(Ordering::Acquire), replacement);
        assert_eq!(pending_flip(), None);

        // An upload that only schedules a flip still belongs to the first key.
        heap.texture_slot_flip(&list, index, handle, uploaded);
        let (id, key) = pending_flip().expect("pending upload flip");
        assert_eq!(key, uploaded);
        let landed = take_pending_list_flip(id).expect("upload flip");
        FLIPS.lock().unwrap_or_else(|e| e.into_inner()).push(landed);
        assert_eq!(heap.texture_slots_flip(), 0);
        assert_eq!(heap.made.get(index), Some(replacement));
    }

    #[test]
    fn pending_list_flips_promote_once_and_clean_up() {
        let heap = 0xdead_beefusize;
        let id1 = NEXT_PENDING_FLIP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let id2 = NEXT_PENDING_FLIP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        {
            let mut pending = PENDING_LIST_FLIPS.lock().unwrap_or_else(|e| e.into_inner());
            pending.push(PendingListFlip {
                id: id1,
                origin: (1, 1),
                flip: Flip { after: 0, heap, index: 7, handle: 0, key: 11, late: Some(1) },
            });
            pending.push(PendingListFlip {
                id: id2,
                origin: (2, 1),
                flip: Flip { after: 0, heap, index: 8, handle: 0, key: 12, late: Some(1) },
            });
            PENDING_LIST_COUNT.store(pending.len(), std::sync::atomic::Ordering::Release);
        }
        let taken = take_pending_list_flip(id1).expect("id1 should be present");
        assert_eq!(taken.index, 7);
        assert!(take_pending_list_flip(id1).is_none(), "second take must be a no-op");
        remove_pending_list_flip(id2);
        assert!(take_pending_list_flip(id2).is_none(), "removed entry must be gone");
    }

    #[test]
    fn deferred_flip_closure_keeps_pending_entry_alive_until_called_or_dropped() {
        let heap = 0xcafe_babeusize;
        let id1 = NEXT_PENDING_FLIP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let id2 = NEXT_PENDING_FLIP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        {
            let mut pending = PENDING_LIST_FLIPS.lock().unwrap_or_else(|e| e.into_inner());
            for (id, idx) in [(id1, 10), (id2, 11)] {
                pending.push(PendingListFlip {
                    id,
                    origin: (3, 1),
                    flip: Flip { after: 0, heap, index: idx, handle: 0, key: 20, late: Some(1) },
                });
            }
            PENDING_LIST_COUNT.store(pending.len(), std::sync::atomic::Ordering::Release);
        }
        struct TestGuard(u64);
        impl TestGuard {
            fn id(&self) -> u64 {
                self.0
            }
        }
        impl Drop for TestGuard {
            fn drop(&mut self) {
                remove_pending_list_flip(self.0);
            }
        }
        let make_cb = |id: u64| -> Box<dyn Fn() -> Option<u32> + Send + 'static> {
            let guard = TestGuard(id);
            Box::new(move || take_pending_list_flip(guard.id()).map(|f| f.index))
        };
        let cb1 = make_cb(id1);
        let cb2 = make_cb(id2);
        // Must still be present after make_cb returns (guard moved, not dropped).
        assert_eq!(cb1(), Some(10));
        assert_eq!(cb1(), None);
        drop(cb2);
        assert!(take_pending_list_flip(id2).is_none(), "dropping uncalled closure cleans up entry");
    }

    /// `VICTORY_KEEP_SHOWN=checked`: a texture of the same description elsewhere stands for the
    /// new one only where both memories begin and end alike (a move), not where a streamer
    /// gave the slot another texture of that size and format, nor where a memory is unreadable.
    #[test]
    fn a_moved_texture_is_kept_only_with_the_same_ends() {
        let memory: Vec<u8> = (0..64 * 1024u32).map(|i| (i * 31 + i / 4096) as u8).collect();
        let mut moved = memory.clone();
        let mut other = memory.clone();
        // (The middle of a move may still differ: only the ends are compared.)
        moved[20_000] ^= 0xff;
        other[64 * 1024 - 1] ^= 1;
        let all = [memory.as_slice(), moved.as_slice(), other.as_slice()];
        let base = |i: usize| (i as u64 + 1) << 32;
        let read = |at: u64, out: &mut [u8]| {
            let Some(bytes) = all.get(((at >> 32) as usize).wrapping_sub(1)) else {
                return false;
            };
            let offset = (at & 0xffff_ffff) as usize;
            match bytes.get(offset..offset + out.len()) {
                Some(src) => {
                    out.copy_from_slice(src);
                    true
                }
                None => false,
            }
        };
        let len = memory.len() as u64;
        assert!(super::same_ends(base(0), base(1), len, read));
        assert!(!super::same_ends(base(0), base(2), len, read));
        // Unreadable (no such memory) or no address: not kept.
        assert!(!super::same_ends(base(0), base(7), len, read));
        assert!(!super::same_ends(0, base(1), len, read));
        // Under 8 KiB: compared whole.
        assert!(super::same_ends(base(0), base(1), 6000, read));
    }
}

#[cfg(all(test, windows))]
mod audit_regressions {
    use super::*;
    #[test]
    fn audit_shared_copy_table() {
        audit_shared_copy(false);
    }

    #[test]
    fn audit_shared_copy_stale() {
        audit_shared_copy(true);
    }

    fn audit_shared_copy(stale: bool) {
        use crate::descriptor::{
            FUNCTIONS, Heap, HeapDesc, SHADER_HEAPS, SHADER_VISIBLE, VIEW_TAG, mirror_range,
            words_for,
        };
        use crate::object::Object;
        let bytes = vec![0u8; 65536];
        let address = bytes.as_ptr() as u64;
        let view = |width| {
            let mut desc = [0; 16];
            (desc[10], desc[11]) = (address as u32, (address >> 32) as u32);
            View::Placed(
                false,
                [3, 0, 0, 0, width, 0, 64, 0x10001, 98, 1, 0, 0x105, 0, 0],
                desc,
            )
        };
        let words = words_for(view(64));
        let mut records = [0u32; 64];
        records[..3].copy_from_slice(&[VIEW_TAG, words[0], words[1]]);
        let start = records.as_ptr() as u64;
        let heap = Box::new(Heap {
            object: Object::new(&FUNCTIONS),
            desc: HeapDesc {
                kind: 0,
                count: 8,
                flags: SHADER_VISIBLE,
                nodes: 0,
            },
            start,
            memory: None,
            host: Default::default(),
            pending: Default::default(),
            written: None,
        });
        let Some(host_heap) = HostHeap::new(false, 8) else {
            return; // no host GPU
        };
        heap.host.set(Some(host_heap)).ok().unwrap();
        SHADER_HEAPS
            .write()
            .unwrap()
            .push((start, start + 256, &*heap as *const Heap as usize));
        let h = heap.host.get().unwrap().as_ref().unwrap();
        std::thread::scope(|s| {
            // Pause the copy at slot 1 so the observer runs after slot 0 was mirrored.
            let second = h.made.lock(1);
            let a = s.spawn(move || mirror_range(start, 2, 32));
            let limit = std::time::Instant::now() + std::time::Duration::from_secs(8);
            let mut reached = false;
            while std::time::Instant::now() < limit {
                if !h.spanned.all(|i| i == 0).is_empty() {
                    reached = true;
                    break;
                }
                std::thread::yield_now();
            }
            if reached {
                // Wait until the producer has released the first slot.
                drop(h.made.lock(0));
                if stale {
                    let victims = h.note_buffer(2, Some(&view(128)), false);
                    assert!(victims.iter().any(|&(slot, _)| slot == 0));
                    h.unmake_stale(2, victims);
                } else {
                    h.texture_slot_tabled(0, true);
                }
            }
            drop(second);
            a.join().unwrap();
            assert!(reached);
        });
        let order = h.texture_slots_due(u64::MAX, 16).0;
        assert!(
            !order.iter().any(|&(i, _)| i == 0),
            "shared bulk mirror left slot 0 queued: {order:?}"
        );
    }
}

#[cfg(test)]
mod view_limit_tests {
    use super::*;

    /// Verifies `max_shader_visible_views`, `probe_view_limit`, and
    /// `HostHeap::new` on the hardware adapter without triggering
    /// `D3D12_MESSAGE_ID_CREATE_DESCRIPTOR_HEAP_INVALID_DESC` (`id=645`).
    #[test]
    fn shader_visible_view_heap_stays_within_device_limit() {
        use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_12_0;
        use windows::core::Interface;

        // SAFETY: optional debug-layer enablement before creating a standalone test device.
        unsafe {
            let mut dbg: Option<ID3D12Debug> = None;
            // Only when asked: the layer turned on after the host device was made (an
            // earlier test in this process) removes that device, and every later GPU
            // test fails (VICTORY_TEST_DEBUG_LAYER=1, the test alone).
            if std::env::var_os("VICTORY_TEST_DEBUG_LAYER").is_some_and(|v| v == "1")
                && D3D12GetDebugInterface(&mut dbg).is_ok()
                && let Some(d) = &dbg
            {
                d.EnableDebugLayer();
            }
        }
        let Some((adapter, _, _)) = victory_shader::emit::host::hardware_adapter() else {
            return;
        };
        let mut device: Option<ID3D12Device> = None;
        // SAFETY: plain hardware device creation.
        if unsafe { D3D12CreateDevice(&adapter, D3D_FEATURE_LEVEL_12_0, &mut device) }.is_err() {
            return;
        }
        let Some(device) = device else { return };
        let info = device.cast::<ID3D12InfoQueue>().ok();
        if let Some(q) = &info {
            // SAFETY: clears startup messages before probing.
            unsafe { q.ClearStoredMessages() };
        }

        let max = max_shader_visible_views(&device);
        if let Some(limit) = max {
            assert!(limit >= PORTABLE_VIEWS, "unexpected view heap limit {limit}");
            // Creating a heap at the reported limit (or PORTABLE_VIEWS) must succeed cleanly.
            let probe_size = limit.min(2 * RAW_TWINS);
            // SAFETY: plain shader-visible heap creation within `limit`.
            let made: windows::core::Result<ID3D12DescriptorHeap> = unsafe {
                device.CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                    Type: D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV,
                    NumDescriptors: probe_size,
                    Flags: D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE,
                    NodeMask: 0,
                })
            };
            assert!(made.is_ok(), "heap of {probe_size} views within limit {limit} must succeed");
        }

        probe_view_limit();
        let chosen_null = victory_shader::emit::view_heap_limit();
        let chosen_raw = victory_shader::emit::raw_views();
        let chosen_total = if chosen_raw == 0 { chosen_null + 1 } else { 2 * chosen_raw };
        if let Some(limit) = max {
            assert!(
                chosen_total <= limit,
                "chosen host view heap size {chosen_total} exceeds device limit {limit}"
            );
        }
        let heap = HostHeap::new(false, 1024).expect("host view heap");
        assert!(heap.count() > 0);

        if let Some(q) = &info {
            let mut bad = Vec::new();
            // SAFETY: reads stored messages into buffers sized by `GetMessage`.
            unsafe {
                for i in 0..q.GetNumStoredMessages() {
                    let mut size = 0;
                    if q.GetMessage(i, None, &mut size).is_err() || size == 0 {
                        continue;
                    }
                    let mut buf = vec![0u64; size.div_ceil(8)];
                    let m = buf.as_mut_ptr().cast::<D3D12_MESSAGE>();
                    if q.GetMessage(i, Some(m), &mut size).is_ok()
                        && ((*m).Severity.0 <= D3D12_MESSAGE_SEVERITY_ERROR.0
                            || (*m).ID == D3D12_MESSAGE_ID_CREATE_DESCRIPTOR_HEAP_INVALID_DESC)
                    {
                        let text = std::slice::from_raw_parts((*m).pDescription, (*m).DescriptionByteLength);
                        bad.push(format!("id={} sev={}: {}", (*m).ID.0, (*m).Severity.0, String::from_utf8_lossy(text).trim_end_matches('\0')));
                    }
                }
                q.ClearStoredMessages();
            }
            assert!(bad.is_empty(), "unexpected D3D12 heap validation errors: {bad:?}");
        }
    }
}

thread_local! {
    /// Whether this thread is in [`HostHeap::mirror_for_pass`].
    static FOR_PASS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
