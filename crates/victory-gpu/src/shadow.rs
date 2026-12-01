//! Host copies of title buffers (decision 0007, step 3 and "Copies of title
//! memory"). Title buffers are title memory, which the host GPU cannot
//! read, so a buffer a draw uses gets a persistent host buffer of its size
//! on first use (system memory shaders may also write), and the ranges each
//! submission reads (vertex, index and constant data, buffer views) are
//! brought up to date from title memory before it runs: the 64 KiB pages
//! the title wrote since they were last copied ([`crate::watch`]: write
//! watching, or read-only guards on physical-page views), all of it where
//! neither works. A title GPU address inside the buffer is the same offset
//! in its copy. Ranges shaders write go back to title memory after the
//! submission ([`Shadow::gpu_writes`]).
//!
//! shortcut: only the ranges draws are known to read are brought up to
//! date (vertex and index buffer views, constant buffers in tables, root
//! descriptors, buffer views in tables); buffers read through directly
//! indexed heaps keep what their first use copied.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use windows::Win32::Graphics::Direct3D12::ID3D12Resource;

use crate::host::{HostList, host};
use crate::watch::PAGE;

/// Number of page-stripes for [`Shadow::merging`]. Must be a power of two <= 64.
const MERGE_STRIPES: usize = 64;

/// Bitmask of [`MERGE_STRIPES`] buckets touched by title pages `[first_page, last_page)`.
#[inline]
fn merge_mask(first_page: usize, last_page: usize) -> u64 {
    if first_page >= last_page {
        return 0;
    }
    if last_page - first_page >= MERGE_STRIPES {
        return u64::MAX;
    }
    let mut mask = 0u64;
    for page in first_page..last_page {
        mask |= 1u64 << (page & (MERGE_STRIPES - 1));
    }
    mask
}

/// A title buffer's host copy.
pub(crate) struct Shadow {
    /// Title memory's pages of 4 KiB (from the one `start` lies in on), a bit
    /// each, that what shaders wrote was put into since a refresh last looked
    /// at them ([`Shadow::take_landed`]); empty until then.
    landings: Mutex<Vec<u64>>,
    /// Whether any is.
    landing: std::sync::atomic::AtomicBool,
    /// The bytes of `buffer`, once asked.
    width: std::sync::OnceLock<u64>,
    pub(crate) buffer: ID3D12Resource,
    data: *mut u8,
    gpu: u64,
    /// Where the title buffer starts and how long it is.
    start: u64,
    len: u64,
    /// Serializes writers updating `copied` and `ranged` (`copy_stale`, `merge_under_writes`, `landed`).
    copy_lock: Mutex<()>,
    /// Per page of title memory from `start`'s on: the write-watch asking
    /// after which it was last copied (0: never). Written under `copy_lock`,
    /// read lock-free by [`Shadow::nothing_new_with`].
    copied: Box<[AtomicU64]>,
    /// Two ranges of title memory taken whole, the last one and the longest,
    /// and the asking after which each was ([`Shadow::copy_stale`]). A page
    /// a range holds in part cannot say so in `copied`. Written under
    /// `copy_lock`, read lock-free via SeqLock (`ranged_seq`).
    ranged_seq: AtomicU64,
    ranged: [(AtomicUsize, AtomicUsize, AtomicU64); 2],
    /// More ranges taken whole, one slot for each by its ends' hash
    /// ([`range_memo`], [`memo_slot`]), under the same lock and SeqLock as
    /// `ranged`; empty with `VICTORY_RANGE_MEMO=0` or for a copy of one
    /// 4 KiB page or less.
    memo: Box<[(AtomicUsize, AtomicUsize, AtomicU64)]>,
    /// Whether the memory is write-watched: unknown, yes, no.
    watched: AtomicU8,
    /// Ranges shaders of a submission not yet copied back may be writing:
    /// title memory there is older than the copy.
    pending: Mutex<Vec<(usize, usize)>>,
    /// Lock-free fast-path mirror of `!pending.is_empty()`, updated under `pending`'s lock.
    has_pending: std::sync::atomic::AtomicBool,
    /// With [`relay`]: how many submissions not yet copied back declared
    /// each range of `pending` ([`Flights`]). Locked inside `pending`'s
    /// lock.
    flights: Mutex<Flights>,
    /// The copy's bytes before the submission ran, for the ranges its
    /// shaders write (`pending`), each at its offset in the copy: what the
    /// GPU wrote differs. Room for the whole copy; only those ranges' bytes
    /// are set (and read).
    before: Mutex<Option<Vec<u8>>>,
    /// Page-striped locks (`page & (MERGE_STRIPES - 1)`) held shared while
    /// pieces of the copy are landed (`crate::land`) and exclusive while title
    /// bytes go in under shader writes ([`Shadow::merge_under_writes`]) or
    /// placed copies ([`Shadow::placed_copy`]). Always acquired in ascending
    /// stripe order ahead of `before`.
    merging: Box<[RwLock<()>; MERGE_STRIPES]>,
    /// With snapshots kept ([`keeps`]): which 64 KiB pieces of the snapshot
    /// hold the copy's bytes as they are now, and whether the snapshot is
    /// counted in [`KEPT_BYTES`].
    kept: Mutex<(Vec<bool>, bool)>,
    /// When the copy was last asked for (`crate::host::moment`): a window
    /// outside buffers nothing asked for in a while, and nothing holds, is
    /// let go ([`let_go_idle`]).
    used: AtomicU64,
    /// Of a window, the frames after the one it was made in that asked for
    /// it ([`card_late`]).
    frames: std::sync::atomic::AtomicU32,
    /// The lowest and highest title address asked for in the copy (a
    /// window is 4 MiB whatever was asked: measured for the memory line).
    asked: [AtomicU64; 2],
    /// Asks for the copy that gave no length (root views: they read from
    /// their address to the copy's end, whatever lies there).
    unsized_asks: AtomicU64,
    /// Whether shaders were ever declared to write it.
    written: std::sync::atomic::AtomicBool,
    /// A number no other copy has had. Its address is no name for a copy:
    /// one let go and another made may share it.
    id: u64,
    /// With [`cards`], for a big title buffer: `buffer` is in the card's
    /// own memory, and this is the rest of the copy.
    card: Option<Card>,
    /// A window of title memory outside buffers, not a title buffer's copy.
    window: bool,
    /// Of a copy with two sides: only the dwords the title changed go up,
    /// as with [`send_changed`] ([`by_address`]).
    changes_only: std::sync::atomic::AtomicBool,
    /// Whether its title memory is write-combined ([`Shadow::write_combined`]):
    /// 0 not known yet, 1 no, 2 yes.
    wc: AtomicU8,
    /// A window in card memory the CPU maps ([`window_mapped_for`]).
    mapped: bool,
    /// With `crate::inplace`: not a copy at all. `buffer` is placed in a
    /// heap opened on the title memory itself, so shaders read and write
    /// the title's own bytes and nothing is copied either way. The heap,
    /// and the bytes from the buffer's first byte to `start` (the heap
    /// begins on a 64 KiB line; a title buffer need not).
    place: Option<(windows::Win32::Graphics::Direct3D12::ID3D12Heap, u64)>,
    /// With `place`: the view of ours the heap was opened on, held so the section's pages stay
    /// alive while a placed buffer does ([`crate::inplace::SectionView`]).
    place_keep: Option<std::sync::Arc<crate::inplace::SectionView>>,
    /// Direct [`crate::inplace`] byte-cap charge held by this placed shadow.
    place_cap: u64,
    /// Dropped after `buffer`, `place`, and `place_keep` so [`crate::inplace::holds_any`]
    /// stays true until the underlying heap and section view are released.
    place_active: Option<crate::inplace::PlacedActive>,
    /// Bytes of this copy whose GPU-visible side is system memory because no device-local side
    /// was made, and why ([`crate::residency::Fallback`]); counted in [`crate::residency`] while
    /// the copy lives. 0 when the GPU-visible side is device-local (or the copy is placed).
    fallback: (u64, crate::residency::Fallback),
    /// With [`grow`]: the windows of the same memory this one took the place
    /// of, while anything still holds them (a descriptor slot made before, a
    /// pass's kept range, a list): what is brought up to date or written
    /// through this one is through them too, so whatever reads them reads
    /// the same bytes ([`Shadow::forward`]).
    before_me: Mutex<Vec<std::sync::Weak<Shadow>>>,
    /// With [`grow`]: a longer window took this one's place ([`TAKEN_OVER`]).
    taken_over: std::sync::atomic::AtomicBool,
}

/// From crossducking/RAZDA4A-XEN 76b58130 via vix0e0e/VIctory-LITE e66dcc25
/// and advantyx/VIctyx 7f5497c8. The GPU reads the submission's snapshot, so a two-sided
/// shadow's CPU mirror can use pageable process memory. Single-sided buffers
/// and the upload checker still need a D3D12 resource.
enum CardCpu {
    Shared(ID3D12Resource),
    Private { address: usize, size: u64 },
    File { _storage: crate::fileback::MappedStorage, size: u64 },
}

pub(crate) static PRIVATE_CPU_BYTES: AtomicU64 = AtomicU64::new(0);
pub(crate) static FILE_CPU_BYTES: AtomicU64 = AtomicU64::new(0);
static CPU_MIRROR_FILES: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

pub(crate) fn cpu_mirror_files(folder: std::path::PathBuf) -> std::io::Result<()> {
    if !folder.is_absolute() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "CPU mirror folder must be absolute"));
    }
    std::fs::create_dir_all(&folder)?;
    CPU_MIRROR_FILES.set(folder).map_err(|_| std::io::Error::new(std::io::ErrorKind::AlreadyExists, "CPU mirror folder already configured"))
}

impl CardCpu {
    fn private_enabled() -> bool {
        (CPU_MIRROR_FILES.get().is_some() || crate::asked_for!("VICTORY_CARD_CPU_HEAP"))
            && crate::host::own_sends() && !crate::host::upcheck::on()
    }

    fn allocate(size: u64) -> Option<(Self, *mut u8)> {
        use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc};
        if Self::private_enabled() {
            if let Some(folder) = CPU_MIRROR_FILES.get() {
                match crate::fileback::MappedStorage::new(folder, usize::try_from(size).ok()?) {
                    Ok(mut storage) => {
                        let data = storage.as_mut_ptr();
                        FILE_CPU_BYTES.fetch_add(size, Ordering::Relaxed);
                        return Some((Self::File { _storage: storage, size }, data));
                    }
                    Err(error) => {
                        static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
                        if !SAID.swap(true, Ordering::Relaxed) {
                            tracing::warn!(%error, "file-backed CPU mirror unavailable; falling back to private memory");
                        }
                    }
                }
            }
            // SAFETY: fresh, zero-filled process pages owned until this mirror drops.
            let data = unsafe { VirtualAlloc(std::ptr::null(), usize::try_from(size).ok()?, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
            if !data.is_null() {
                PRIVATE_CPU_BYTES.fetch_add(size, Ordering::Relaxed);
                return Some((Self::Private { address: data as usize, size }, data.cast()));
            }
        }
        let (buffer, data) = host()?.shared_buffer(size)?;
        Some((Self::Shared(buffer), data))
    }

    fn shared(&self) -> Option<&ID3D12Resource> {
        match self { Self::Shared(buffer) => Some(buffer), Self::Private { .. } | Self::File { .. } => None }
    }
}

impl Drop for CardCpu {
    fn drop(&mut self) {
        if let Self::Private { address, size } = self {
            use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
            // SAFETY: the base of this mirror's VirtualAlloc reservation, released once.
            unsafe { VirtualFree(*address as *mut _, 0, MEM_RELEASE) };
            PRIVATE_CPU_BYTES.fetch_sub(*size, Ordering::Relaxed);
        } else if let Self::File { size, .. } = self {
            FILE_CPU_BYTES.fetch_sub(*size, Ordering::Relaxed);
        }
    }
}

/// Allocate the GPU side first only for the private-mirror experiment. The
/// stock path keeps its allocation order and neither path allocates an unused mirror.
fn buffer_sides(size: u64, make_card: fn(u64) -> Option<ID3D12Resource>, counted: &AtomicU64)
    -> Option<(ID3D12Resource, *mut u8, Option<CardCpu>)>
{
    let host = host()?;
    if CardCpu::private_enabled() {
        if let Some(gpu) = make_card(size) {
            if let Some((cpu, data)) = CardCpu::allocate(size) {
                return Some((gpu, data, Some(cpu)));
            }
            if !std::ptr::eq(counted, &WINDOW_CARD_BYTES)
                || crate::residency::class_of(&gpu) == crate::residency::HeapClass::DeviceLocal
            {
                counted.fetch_sub(size, Ordering::Relaxed);
            }
            return None;
        }
        let (buffer, data) = host.shared_buffer(size)?;
        return Some((buffer, data, None));
    }
    let (buffer, data) = host.shared_buffer(size)?;
    Some(match make_card(size) {
        Some(gpu) => (gpu, data, Some(CardCpu::Shared(buffer))),
        None => (buffer, data, None),
    })
}

/// What a copy in the card's memory ([`cards`]) has beside the buffer
/// shaders see.
struct Card {
    /// The CPU mirror owns the storage that `data` points into. Title memory
    /// is copied into it as into any copy, and what changed in it goes to
    /// the card's side before the next submission.
    staging: CardCpu,
    /// What the card's side held when the submission's shaders started, as
    /// a hash of each 64 KiB piece ([`card_hash_bytes`]: 16 bytes a piece,
    /// not the bytes themselves), in the card's memory too, with its cached
    /// GPU virtual address: set once when shader writes are first declared
    /// for the copy, and compared with hashes of the card's side, on the card,
    /// after each submission that declares some.
    before: std::sync::OnceLock<(ID3D12Resource, u64)>,
    /// Serializes one-time creation of `before` in [`Shadow::card_make_before`].
    before_lock: Mutex<()>,
    /// Offsets of the copy whose bytes changed on the CPU's side and have
    /// not gone to the card's side yet.
    dirty: Mutex<Vec<(usize, usize)>>,
    /// With [`relay`]: the offsets that went from `dirty` to the card's
    /// side, each with the number of the send that took it
    /// ([`card_dirty`]), kept until a fetch sent after it has been merged.
    /// Locked inside `dirty`'s lock.
    sent: Mutex<SentRuns>,
    /// Whether something was put into `dirty` since it was last taken.
    touched: std::sync::atomic::AtomicBool,
    /// The copy itself, set once it is in an `Arc` ([`carded`]): put on
    /// [`TOUCHED`] when `touched` is set.
    me: std::sync::OnceLock<std::sync::Weak<Shadow>>,
    /// The buffers' bytes (the title buffer's, rounded up to 64 KiB).
    size: u64,
    /// Whether this is [`by_address`]'s copy of an arena, and where its card side lies: the bytes
    /// of those on the card are [`ARENA_CARD_BYTES`], not the windows' [`WINDOW_CARD_BYTES`].
    arena: Arena,
}

/// What a [`Card`] is of the ray-tracing arenas of title memory by address.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Arena {
    /// Not an arena's.
    No,
    /// An arena's, its card side in the card's memory.
    OnCard,
    /// An arena's, its card side in the PC's memory: nothing of the card's.
    Spilled,
}

/// Whether the host copies of big title buffers are in the card's own
/// memory (on by default since run 75 showed it holds: the BVH skinning
/// list went from 50.5 to 4.5 ms on the card; `VICTORY_CARD_BUFFERS=0`
/// keeps every copy in the PC's memory, as before. Read when a copy is
/// made, so it takes a fresh start).
///
/// Every host copy was a buffer in the PC's memory that the card reads
/// and writes over the bus, so that our code can fill it and compare it.
/// The title's shaders read almost all their buffer data from a few big
/// title buffers (in the gameplay frame of run 69, 190-330 MB of distinct
/// ranges of the 174 MB heap per list against 0-13 MB elsewhere), and a
/// skinning dispatch of ONE group of 32 threads took 1.8 ms on the card
/// (run 70): the time of some 170 loads one after the other, not of the
/// arithmetic.
///
/// With the switch, a title buffer of [`card_limits`]' size or more has two
/// sides. Shaders see `Shadow::buffer`, in the card's memory. The CPU's
/// side (`Card::staging`, what `Shadow::data` maps) takes title memory as
/// before, and the ranges that changed in it are copied to the card's side
/// before each submission (`Host::card_before`). What shaders wrote is
/// found on the card: after the submission's lists a compute pass of ours
/// compares each declared range, by 64 KiB piece, with the card side's
/// bytes from before (`Card::before`), and only the pieces that differ are
/// fetched and merged into title memory, byte by byte as
/// [`Shadow::copy_back`] does (`Host::card_back`, [`Shadow::card_merge`]).
/// No snapshot is taken and nothing is compared on the CPU for such a copy.
///
/// What it assumes is what [`keeps`] assumes: shaders write a copy only in
/// ranges declared as written. A write outside them is seen by later
/// shaders, as before, and goes back to the title the next time a declared
/// range holds its piece (before: never).
pub(crate) fn cards() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_CARD_BUFFERS").is_none_or(|v| v != "0"))
}

/// Default `(min_mb, max_mb)` for [`card_limits`] chosen from the adapter's
/// local VRAM budget (`DXGI_QUERY_VIDEO_MEMORY_INFO.Budget`), in bytes.
///
/// - Unknown (`None`, e.g. WARP): `(16, 512)` MiB.
/// - `<= 12 GiB` (8–12 GB cards, whose WDDM budget is below 12 GiB): 16 MiB,
///   and 18% of the budget between 512 and 2048 MiB. At 512 an RTX 4070
///   SUPER (budget 11,229 MB) kept 592 MB of copies on the card and 5.7 GB in
///   the PC's memory, which its shaders read over the bus: the opening
///   cutscene's six heaviest compute passes took 42, 32, 27, 22, 19 and 19 ms
///   and the card was 97% busy at 3 fps; at 2048 (1,979 MB on the card) the
///   three heaviest took 0.19, 0.25 and 0.41 ms, all of the title's commands
///   27-44 ms a frame, and the release build ran gameplay at 21-25 fps
///   (2026-11-26, logs coolfox-20261126-134258 / -140021 / -140546).
/// - `> 12 GiB` and `< 20 GiB` (16 GB cards, whose WDDM budget is typically
///   ~13.5–15.2 GiB): `(1, 2048)` MiB. It was `(4, 2048)`: on the RTX 5080
///   (budget 15,209 MB) the play run of 2026-11-26 made 57 copies in the
///   card's memory (925 MB of 2,048, none turned down for room), while the
///   CPU snapshotted 93-96 MB a frame and compared 105-132 MB, 82-100 MB of
///   it in copies of 1 to 4 MiB. Run play-b (50ca4bf41) named the top ones:
///   two copies of 2 MiB compared 4.8 times a frame, 10.1 MB each, with
///   0.03 MB and nothing written back, and two of 3.75 MiB twice a frame.
///   On the card those are a compute pass and a fetch of the pieces that
///   changed. `VICTORY_CARD_BUFFERS_MIN_MB=4` is the old line.
/// - `>= 20 GiB` (24–32+ GB cards): `(1, (budget_mb / 4).min(8192))` MiB,
///   capping at 25% of local budget (at most 8 GiB) so the copies
///   still leave headroom for textures and render targets.
fn default_card_limits_mb(local_vram_budget: Option<u64>) -> (u64, u64) {
    let Some(budget_bytes) = local_vram_budget else {
        return (16, 512);
    };
    let budget_mb = budget_bytes >> 20;
    const TWELVE_GIB_MB: u64 = 12 * 1024;
    const TWENTY_GIB_MB: u64 = 20 * 1024;
    if budget_mb <= TWELVE_GIB_MB {
        // Half a MiB, not sixteen: the copies between half a MiB and sixteen are most of what the
        // CPU searches for shader writes, and the line that counts them says so ("N MB in copies of
        // 1 MiB or more"). On an RTX 5070 Ti Laptop (budget 11,176 MB) at Series X in the dense
        // city the search is 377 MB a frame at 16, which costs 470.4 ms a frame, and 14.7 MB at
        // 0.5, which costs 188.6: eight draw-matched windows, and a 480 s soak at 181.2 median with
        // P90 at 188.4, VRAM 8.1 of 10.7 GB. The bytes the card keeps grow; the budget here caps
        // them and the CPU keeps what does not fit, so this only moves work off the CPU.
        // The floor `resolve_card_limits` applies is what sets this, so 0 says "half a MiB".
        (0, (budget_mb * 18 / 100).clamp(512, 2048))
    } else if budget_mb < TWENTY_GIB_MB {
        (1, 2048)
    } else {
        (1, (budget_mb / 4).min(8192))
    }
}

/// Resolve `(min_bytes, max_bytes)` from the adapter's local VRAM budget and
/// optional explicit MiB overrides from `VICTORY_CARD_BUFFERS_MIN_MB` /
/// `VICTORY_CARD_BUFFERS_MB`.
fn resolve_card_limits(
    local_vram_budget: Option<u64>,
    min_mb_override: Option<u64>,
    max_mb_override: Option<u64>,
) -> (u64, u64) {
    const MIB: u64 = 1 << 20;
    let (default_min_mb, default_max_mb) = default_card_limits_mb(local_vram_budget);
    // Half a MiB is the smallest copy worth handing to the card: below that the per-copy
    // bookkeeping costs more than the search it saves.
    let min_bytes = min_mb_override
        .unwrap_or(default_min_mb)
        .saturating_mul(MIB)
        .max(512 << 10);
    let max_bytes = max_mb_override.unwrap_or(default_max_mb).saturating_mul(MIB);
    (min_bytes, max_bytes)
}

/// The smallest title buffer whose copy goes to the card's memory, and the
/// most bytes of such copies (their "before" twins not counted: a copy
/// shaders write takes its size twice), both in bytes:
/// `VICTORY_CARD_BUFFERS_MIN_MB` and `VICTORY_CARD_BUFFERS_MB`.
/// Defaults scale with the adapter's local VRAM budget (16 MiB / 512 MiB on
/// `<= 12 GiB` budgets, 1 MiB / 2048 MiB on 16 GB cards, 1 MiB / up to 8192 MiB
/// on `>= 20 GiB` budgets), and explicit env vars always override.
fn card_limits() -> (u64, u64) {
    static LIMITS: std::sync::OnceLock<(u64, u64)> = std::sync::OnceLock::new();
    *LIMITS.get_or_init(|| {
        let env_mb = |name: &str| std::env::var(name).ok().and_then(|v| v.trim().parse::<u64>().ok());
        let vram_budget = crate::host::host().and_then(|h| h.video_memory()).map(|[budget, ..]| budget);
        let (mut min_bytes, max_bytes) = resolve_card_limits(
            vram_budget,
            env_mb("VICTORY_CARD_BUFFERS_MIN_MB"),
            env_mb("VICTORY_CARD_BUFFERS_MB"),
        );
        // `VICTORY_CARD_BUFFERS_MIN_KB` (after fxceless c36971b2) says the
        // least size in KiB, so that it can go under 1 MiB: 64 is every title
        // buffer. Copies under 1 MiB are nearly all there are and few bytes;
        // in the PC's memory every load, store and atomic a shader does on
        // them crosses the bus.
        if let Some(kib) = std::env::var("VICTORY_CARD_BUFFERS_MIN_KB").ok().and_then(|v| v.trim().parse::<u64>().ok())
            && kib > 0
        {
            min_bytes = kib << 10;
        }
        if card_all() {
            min_bytes = 0;
        }
        tracing::info!(
            vram_budget_mb = vram_budget.map(|b| b >> 20),
            card_buffers_min_kb = min_bytes >> 10,
            card_buffers_max_mb = max_bytes >> 20,
            "card buffer limits"
        );
        (min_bytes, max_bytes)
    })
}

/// Bytes alive of copies' card sides, and of their "before" twins.
static CARD_BYTES: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// Whether the texture queue leaves room on the card for the card copies
/// of title buffers that are not made yet
/// (`VICTORY_CARD_ROOM_FOR_BUFFERS=1`; off by default).
///
/// The copies are made in one burst when the world loads (run 189: 94 of
/// its 95 within two seconds, right before the first world frame), and
/// [`card_for`] makes one only while the card is under eight tenths of its
/// budget. That held as long as the textures picked by index filled the
/// card after the burst. Since the texture queue keeps packed neighbours
/// (52b8060) it fills the card while the world loads: 85% and more at the
/// burst in runs 190 to 192, so one copy of 95 was made, the CPU looked
/// for shader writes in 600 to 720 MB a frame where it had been 30, and
/// the frame went from about 240 to 370-470 ms.
///
/// With the switch, the texture queue's rule (`resource::room`) counts the
/// part of [`card_limits`]' second number that no copy has taken yet as
/// used, and a copy may be made up to nine tenths of the budget: the room
/// it takes was kept for it. After the burst what is kept is what the
/// burst left of the limit (87 MB of 1,024 in run 189).
///
/// On by default from the build after run 199
/// (`VICTORY_CARD_ROOM_FOR_BUFFERS=0`: off, as before). Run 193 had it on and still made 31 copies of 95: the copies
/// and the world's render targets (+1,603 MB) arrive in the same first
/// world frame and raced for the 448 MB left under the line, and a copy
/// turned down is not asked for again (`lookup` asks once), while its room
/// went on being kept (616 MB to the end of the run). So now: the texture
/// queue also keeps room for the targets (`resource::targets_room_kept`),
/// a copy is made up to 97 hundredths of the budget (its room was kept),
/// and the room of a copy turned down is given up ([`CARD_REFUSED`]).
fn card_room_kept_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_CARD_ROOM_FOR_BUFFERS").is_none_or(|v| v != "0"))
}

/// Title buffers big enough for a copy in the card's memory that were
/// turned down for want of room, since the start, and their bytes: their
/// copies stay in the PC's memory for as long as the title keeps the
/// buffers, so no room is kept for them any more.
static CARD_REFUSED: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// The bytes of the card's memory the texture queue leaves free for card
/// copies of title buffers not made yet ([`card_room_kept_on`]): 0 with
/// the switch off or without card copies.
pub(crate) fn card_room_kept() -> u64 {
    if !card_room_kept_on() || !cards() {
        return 0;
    }
    // Not more than such copies came to in any session, whatever they may
    // come to: on a card of 24 GB a quarter of its budget was kept for them,
    // 5 GB that never came (941 MB in 97 copies after fifteen minutes), and
    // no texture was made any more with 5 GB of the card free (session
    // play-1125-0127: 1,453 passes refused, the ground and people black).
    const SEEN: u64 = 1 << 30;
    card_limits().1.min(SEEN).saturating_sub(CARD_BYTES[0].load(Ordering::Relaxed) + CARD_REFUSED[1].load(Ordering::Relaxed))
}

/// The copies in the card's memory.
static CARDED: Mutex<Vec<std::sync::Weak<Shadow>>> = Mutex::new(Vec::new());

/// The copies in the card's memory whose `touched` was set since
/// [`card_dirty`] last took them (a copy may be on it twice). Before, each
/// submission looked at every copy (some 3,900 in the first gameplay area,
/// about 28 submissions a frame) to find the few dozen with changes.
static TOUCHED: Mutex<Vec<std::sync::Weak<Shadow>>> = Mutex::new(Vec::new());

/// `shadow`, just made with a card side, is noted among the copies in the
/// card's memory; the copies let go are dropped from the list once it has
/// doubled since that was last done.
fn carded(shadow: &Arc<Shadow>) {
    static KEPT: AtomicUsize = AtomicUsize::new(0);
    let Some(card) = &shadow.card else {
        return;
    };
    let _ = card.me.set(Arc::downgrade(shadow));
    let mut carded = CARDED.lock().unwrap_or_else(|e| e.into_inner());
    carded.push(Arc::downgrade(shadow));
    if carded.len() >= 2 * KEPT.load(Ordering::Relaxed).max(1024) {
        carded.retain(|weak| weak.strong_count() > 0);
        KEPT.store(carded.len(), Ordering::Relaxed);
    }
}

/// Since the last frame line: bytes copied to card sides and the ranges
/// they were; pieces compared on the card, pieces fetched and their
/// bytes; the waits for the card the fetches added and their microseconds.
pub(crate) static CARD_STATS: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];

pub(crate) fn live_span_bytes() -> u64 {
    CARD_BYTES[0].load(Ordering::Relaxed)
        + WINDOW_CARD_BYTES.load(Ordering::Relaxed)
        + ARENA_CARD_BYTES.load(Ordering::Relaxed)
        + WINDOW_MAPPED_BYTES.load(Ordering::Relaxed)
}

/// [`CARD_STATS`], taken; then the copies in the card's memory, their
/// bytes and their "before" twins' bytes.
pub(crate) fn card_stats() -> [u64; 10] {
    let mut out = [0u64; 10];
    for (i, stat) in CARD_STATS.iter().enumerate() {
        out[i] = stat.swap(0, Ordering::Relaxed);
    }
    out[7] = CARDED.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|w| w.strong_count() > 0).count() as u64;
    out[8] = CARD_BYTES[0].load(Ordering::Relaxed)
        + WINDOW_CARD_BYTES.load(Ordering::Relaxed)
        + ARENA_CARD_BYTES.load(Ordering::Relaxed)
        + WINDOW_MAPPED_BYTES.load(Ordering::Relaxed);
    out[9] = CARD_BYTES[1].load(Ordering::Relaxed);
    out
}

/// The bytes of the hashes kept on the card for a copy of `size` bytes: 16
/// for each 64 KiB piece (a copy that does not start on a piece boundary
/// has one piece more).
pub(crate) fn card_hash_bytes(size: u64) -> u64 {
    (size / PIECE as u64 + 2) * 16
}

/// A buffer of `size` bytes in the card's memory for a title buffer's
/// copy, if the copy is to be there: [`cards`] is on, the size is within
/// [`card_limits`] and below 1 GiB (the compare counts in 32 bits), and the
/// host has what it takes (`Host::card_ready`).
fn card_for(size: u64) -> Option<ID3D12Resource> {
    let there = card_room_for(size);
    if there.is_some() || !card_all() || size >= 1 << 30 {
        return there;
    }
    // Two sides all the same, the card's in the PC's memory.
    let host = host()?;
    if !cards() || !host.card_ready() {
        return None;
    }
    let (buffer, _) = host.shared_buffer(size)?;
    CARD_BYTES[0].fetch_add(size, Ordering::Relaxed);
    Some(buffer)
}

/// Whether every title buffer's copy has two sides, however small
/// (`VICTORY_CARD_ALL=1`; off by default).
///
/// A copy with one side, in the PC's memory, is what the card reads while
/// our refreshes write it: a submission that is prepared changes it under
/// the ones in the air ahead of it. The title's CPU does not write what they
/// still read, but its own buffer copies are done by us at preparing
/// (`crate::host::send` has the order of those right for copies with two
/// sides), and so are the bytes put in beside shaders' writes.
fn card_all() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_CARD_ALL").is_some_and(|v| v == "1"))
}

fn card_copy_size_allowed(size: u64, least: u64) -> bool {
    size >= least && size < 1 << 30
}

fn reserve_card_copy_bytes(bytes: &AtomicU64, size: u64, most: u64) -> bool {
    if bytes.fetch_add(size, Ordering::Relaxed) + size > most {
        bytes.fetch_sub(size, Ordering::Relaxed);
        return false;
    }
    true
}

/// Whether a title buffer's copy of `size` bytes is to have a device-local side, before one is
/// allocated ([`card_room_for`]): exactly the checks `card_for` makes, without allocating. `Err`
/// is why not: the copy then stays in system memory (or gets `VICTORY_CARD_ALL`'s second side),
/// counted in [`crate::residency`].
fn card_admission(size: u64) -> Result<(), crate::residency::Fallback> {
    use crate::residency::Fallback;
    if !cards() {
        return Err(Fallback::SwitchOff);
    }
    let (least, most) = card_limits();
    if !card_copy_size_allowed(size, least) {
        return Err(Fallback::NotEligible);
    }
    let Some(host) = host() else {
        return Err(Fallback::HostUnavailable);
    };
    if !host.card_ready() {
        return Err(Fallback::HostUnavailable);
    }
    let hundredths = if card_room_kept_on() { 97 } else { 80 };
    if let Some([budget, used, ..]) = host.video_memory()
        && used + size > budget / 100 * hundredths
    {
        return Err(Fallback::Budget);
    }
    if CARD_BYTES[0].load(Ordering::Relaxed) + size > most {
        return Err(Fallback::Cap);
    }
    Ok(())
}

/// [`card_for`] in the card's own memory.
fn card_room_for(size: u64) -> Option<ID3D12Resource> {
    if !cards() {
        return None;
    }
    let (least, most) = card_limits();
    if !card_copy_size_allowed(size, least) {
        return None;
    }
    let host = host()?;
    if !host.card_ready() {
        return None;
    }
    crate::ahead::want_card();
    // Only while the card has room: with this copy on it, a fifth of the
    // budget the system gives us must still be free. Copies are made when
    // the world loads, before the textures fill the card; the texture
    // queue's own rule (`resource::room`: nine tenths of the budget) counts
    // them, so the card's use stays where it was and the textures' share
    // shrinks by the copies' bytes, at most `card_limits`' second number.
    // (With `card_room_kept_on` the texture queue kept this copy's room
    // free, and the copy may go up to the queue's own line.)
    let hundredths = if card_room_kept_on() { 97 } else { 80 };
    if let Some([budget, used, ..]) = host.video_memory()
        && used + size > budget / 100 * hundredths
    {
        // Said, with the numbers it was decided by: run 193 made 31 copies
        // of 95 and no line named the others. The first 64, then every
        // 32nd.
        let n = CARD_REFUSED[0].fetch_add(1, Ordering::Relaxed) + 1;
        let bytes = CARD_REFUSED[1].fetch_add(size, Ordering::Relaxed) + size;
        if n <= 64 || n.is_multiple_of(32) {
            tracing::info!(
                "no card copy for a title buffer of {} KiB: the card has {} MB in use of a budget of {} MB and a copy is made up to \
                 {} MB; the copies made hold {} MB of at most {} MB; {} buffers turned down so far ({} MB), frame {}",
                size >> 10,
                used >> 20,
                budget >> 20,
                (budget / 100 * hundredths) >> 20,
                CARD_BYTES[0].load(Ordering::Relaxed) >> 20,
                most >> 20,
                n,
                bytes >> 20,
                crate::frame::current()
            );
        }
        return None;
    }
    if !reserve_card_copy_bytes(&CARD_BYTES[0], size, most) {
        return None;
    }
    // (one made ahead, if it is of that size and one is in store: `crate::ahead`)
    let ahead = if size == crate::ahead::SIZE { crate::ahead::card() } else { None };
    let buffer = ahead.or_else(|| host.uav_buffer(size));
    if buffer.is_none() {
        CARD_BYTES[0].fetch_sub(size, Ordering::Relaxed);
    }
    buffer
}

/// The most bytes of windows outside buffers whose copies go to the card's
/// memory (`VICTORY_CARD_WINDOWS_MB`; 0, the default, none).
///
/// Windows are two thirds of the PC memory the card shares (run 104: 861
/// windows, 3,552 MB of 5,400), and every draw that takes vertices, indices
/// or constants from the title's own allocator reads them over the bus.
/// Shaders write none of them (run 91: "0.0 MB compared in 0 ranges of
/// windows"), so a window on the card needs only what a card copy has
/// already: the CPU's side takes title memory as before, and what changed
/// in it goes up before each submission. No hashes, no compare, no fetch,
/// unless a shader does declare a write to it one day.
///
/// A window goes to the card while there is room under this number and
/// while the card's use is under [`window_line`] and the card has room
/// ([`crate::resource::card_copy_fits`]): textures keep their room, and once
/// they have filled the card later windows stay where they are. The CPU's
/// side stays in the PC's memory, so the memory shared with the card does
/// not shrink by this alone; what moves is what shaders read.
///
/// Unset, it follows the card's budget ([`default_window_card_mb`]).
fn window_card_most() -> u64 {
    // `VICTORY_HOT_AB` file: read at each placement; windows already placed stay where they are.
    if let Some(mb) = crate::hot::over("VICTORY_CARD_WINDOWS_MB").and_then(|v| v.trim().parse::<u64>().ok()) {
        return mb << 20;
    }
    static MOST: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *MOST.get_or_init(|| {
        let asked = std::env::var("VICTORY_CARD_WINDOWS_MB").ok().and_then(|v| v.trim().parse::<u64>().ok());
        let budget = || crate::host::host().and_then(|h| h.video_memory()).map(|[budget, ..]| budget);
        let mb = asked.unwrap_or_else(|| default_window_card_mb(budget()));
        tracing::info!(window_card_mb = mb, asked = asked.is_some(), "card room for windows");
        mb << 20
    })
}

/// The default of [`window_card_most`], in MiB, from the card's budget in
/// bytes: none when it is not known; 9% of it, at most 1024 MiB, from 8 GiB
/// on. 1024 on an RTX 4070 SUPER (budget 11,229 MB), with the copies of title
/// buffers at 2048 ([`default_card_limits_mb`]), moved the reads of the
/// title's allocator off the bus: the release build's gameplay went from
/// 3 to 21-25 fps (2026-11-26, log coolfox-20261126-140546).
///
/// Above 12 GiB, in the bands of [`default_card_limits_mb`], 2560 MiB (16 GB
/// cards) and from 20 GiB 5120 MiB (24 GB and more), as the 16 and 24 GB
/// tiers of crossducking/RAZDA4A-XEN (76b5813) have them. The windows came
/// to 3,552 MB in run 104, and the pages of title memory by address count
/// under this number too ([`by_address`]), so 1024 left most windows of a
/// 16 GB card in the PC's memory.
fn default_window_card_mb(local_vram_budget: Option<u64>) -> u64 {
    match local_vram_budget.map(|b| b >> 20) {
        Some(mb) if mb >= 20 * 1024 => 5120,
        Some(mb) if mb > 12 * 1024 => 2560,
        Some(mb) if mb >= 8 * 1024 => (mb * 9 / 100).min(1024),
        _ => 0,
    }
}

/// The share of the card's budget, in percent, that [`window_line`] starts
/// from: `VICTORY_CARD_WINDOWS_PERCENT` (50 to 97) if set, else
/// [`default_window_card_percent`] of `budget`.
fn window_card_percent(budget: u64) -> u64 {
    static SET: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    SET.get_or_init(|| {
        std::env::var("VICTORY_CARD_WINDOWS_PERCENT")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|percent| percent.clamp(50, 97))
    })
    .unwrap_or_else(|| default_window_card_percent(budget))
}

/// The default of [`window_card_percent`] for a budget of `budget` bytes:
/// 80 up to 12 GiB, as before; 89 above that and 91 from 20 GiB, as the 16
/// and 24 GB tiers of crossducking/RAZDA4A-XEN (76b5813) have them.
fn default_window_card_percent(budget: u64) -> u64 {
    match budget >> 20 {
        mb if mb >= 20 * 1024 => 91,
        mb if mb > 12 * 1024 => 89,
        _ => 80,
    }
}

/// The card's use, in bytes of a budget of `budget`, up to which a window
/// goes to the card: `percent` of the budget less `kept`, what the texture
/// queue keeps free for card copies of title buffers and for render targets
/// not made yet ([`card_room_kept`], `resource::targets_room_kept`), and
/// not over `cap`, the texture queue's own line (`resource::room_line`);
/// never under four fifths of the budget (or `percent` of it, if less), the
/// line windows had before. A line of 89 % with nothing kept takes the room
/// of the targets the world makes in its first frame, which are made with
/// no room test; once they are made and that room is given up, windows have
/// all of it. The cap keeps what play leaves free for frame generation
/// (`VICTORY_TEXTURE_ROOM_PERCENT` 86 or 80, 1.5 to 2 GB) free of windows
/// too.
fn window_line(budget: u64, percent: u64, kept: u64, cap: u64) -> u64 {
    let share = |percent: u64| budget / 100 * percent;
    share(percent).saturating_sub(kept).min(cap).max(share(percent.min(80)))
}

/// Whether a window of `size` bytes is to have a device-local side, before one is allocated
/// ([`window_room_for`]): exactly the checks it makes, without allocating. `Err` is why not.
fn window_admission(size: u64) -> Result<(), crate::residency::Fallback> {
    use crate::residency::Fallback;
    let most = window_card_most();
    if most == 0 || !cards() {
        return Err(Fallback::SwitchOff);
    }
    let Some(host) = host() else {
        return Err(Fallback::HostUnavailable);
    };
    if !host.card_ready() {
        return Err(Fallback::HostUnavailable);
    }
    let memory = host.video_memory();
    if let Some([budget, used, ..]) = memory
        && (used + size
            > window_line(
                budget,
                window_card_percent(budget),
                card_room_kept() + crate::resource::targets_room_kept(memory),
                crate::resource::room_line(budget),
            )
            || !crate::resource::card_copy_fits(budget, used, size))
    {
        return Err(Fallback::Budget);
    }
    if WINDOW_CARD_BYTES.load(Ordering::Relaxed) + size > most {
        return Err(Fallback::Cap);
    }
    Ok(())
}

/// Bytes alive of windows' card sides ([`window_card_most`]).
static WINDOW_CARD_BYTES: AtomicU64 = AtomicU64::new(0);

/// Bytes alive of the card sides of ray-tracing arenas of title memory by address
/// ([`by_address`]), held to their own most, not to [`window_card_most`]: they once were added to
/// [`WINDOW_CARD_BYTES`] and took the windows' room.
static ARENA_CARD_BYTES: AtomicU64 = AtomicU64::new(0);

/// Bytes alive of arenas whose card side is in the PC's memory instead.
static ARENA_SPILLED_BYTES: AtomicU64 = AtomicU64::new(0);

/// The most [`ARENA_CARD_BYTES`] may come to: 4 GiB unless `VICTORY_MEMORY_CARD_MB` says otherwise.
fn arena_card_most() -> u64 {
    static MOST: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *MOST.get_or_init(|| {
        let mb = std::env::var("VICTORY_MEMORY_CARD_MB").ok().and_then(|v| v.trim().parse::<u64>().ok());
        mb.unwrap_or(4096) << 20
    })
}

/// `(on the card, in the PC's memory, at most on the card)`, in bytes, of the arenas alive.
pub(crate) fn arena_bytes() -> (u64, u64, u64) {
    (ARENA_CARD_BYTES.load(Ordering::Relaxed), ARENA_SPILLED_BYTES.load(Ordering::Relaxed), arena_card_most())
}

/// Adds `len` to `counter` if the sum stays within `most`; otherwise leaves it as it was.
fn take_under(counter: &AtomicU64, len: u64, most: u64) -> bool {
    if counter.fetch_add(len, Ordering::Relaxed) + len > most {
        counter.fetch_sub(len, Ordering::Relaxed);
        return false;
    }
    true
}

/// A buffer in the card's memory for a window of `size` bytes, if it is to
/// be there ([`window_card_most`]).
fn window_card_for(size: u64) -> Option<ID3D12Resource> {
    let there = window_room_for(size);
    if there.is_some() || !windows_own() || !cards() {
        return there;
    }
    // Two sides all the same, the card's in the PC's memory.
    let host = host()?;
    if !host.card_ready() {
        return None;
    }
    // The second side is system memory: it is counted in the placement ledger, not against
    // the windows' device-local budget.
    let (buffer, _) = host.shared_buffer(size)?;
    Some(buffer)
}

/// The most bytes of windows outside buffers that lie in the card's memory
/// and are filled by the CPU through the bus (`VICTORY_WINDOWS_BAR_MB`; unset,
/// [`window_mapped_default`]): one buffer (`D3D12_HEAP_TYPE_GPU_UPLOAD`), no CPU's side, no
/// copy to send and no list of changes, unlike [`window_card_most`]. The CPU
/// only writes them, as no shader is declared to write a window; if one were,
/// its snapshot and compare would read through the bus, right but slow. In a
/// captured frame the lists take 26 ms of the card instead of 29, the frame 32
/// instead of 36; filling them costs the CPU what it did.
///
/// Windows go there while a fifth of the card's budget is free, as with
/// [`window_room_for`], which this comes before.
fn window_mapped_most() -> u64 {
    static MOST: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *MOST.get_or_init(|| {
        let big_card = host()
            .and_then(|host| host.video_memory())
            .is_some_and(|[budget, ..]| budget >= WINDOW_MAPPED_BIG_CARD);
        let unset = window_mapped_default(
            crate::residency::shared_is_small(),
            crate::residency::small_host_ram(),
            big_card,
        );
        std::env::var("VICTORY_WINDOWS_BAR_MB").ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(unset) << 20
    })
}

/// The card's own budget from which a host that is neither of the small ones
/// puts windows in card memory the CPU maps by itself: 16 GB cards (an RTX
/// 5080 reports 15,209 MB), not 12 or 8 GB ones, whose render targets,
/// texture floor and card copies arrive after the windows and need the room.
const WINDOW_MAPPED_BIG_CARD: u64 = 14 << 30;

/// [`window_mapped_most`] in MiB when `VICTORY_WINDOWS_BAR_MB` is unset.
/// 4096 when the shared budget is small and card memory can be mapped; else
/// 3072 on a small host, by itself: Windows lets a card share at most half
/// the RAM, and the windows filled that on a 16 GB PC (RTX 3060) about a
/// minute into the world: `0x8007000E` on a host command list, then a driver
/// fault (issue #1520; PR #6, the launcher's auto of 85a529b, lost when the
/// script became a shim). Else 4096 on a card with a big budget
/// ([`WINDOW_MAPPED_BIG_CARD`]): on an RTX 5080 16 GB with 32 GB of RAM the
/// process's shared GPU memory was 1.6-2.4 GB lower in the world and the
/// card's own 1.9-2.2 GB higher, with the picture unchanged. Other machines
/// keep them off, as before. An explicit
/// `VICTORY_WINDOWS_BAR_MB` (0 included) decides as before.
fn window_mapped_default(shared_small: bool, small_ram: bool, big_card: bool) -> u64 {
    if shared_small {
        4096
    } else if small_ram {
        3072
    } else if big_card {
        4096
    } else {
        0
    }
}

#[cfg(test)]
mod window_mapped_default_tests {
    use super::window_mapped_default;

    #[test]
    fn big_cards_get_windows_in_card_memory_small_hosts_as_before() {
        // The small hosts, whatever the card: as before.
        for big_card in [false, true] {
            assert_eq!(window_mapped_default(true, true, big_card), 4096);
            assert_eq!(window_mapped_default(true, false, big_card), 4096);
            assert_eq!(window_mapped_default(false, true, big_card), 3072);
        }
        // A bigger host: only with a big card.
        assert_eq!(window_mapped_default(false, false, true), 4096);
        assert_eq!(window_mapped_default(false, false, false), 0);
    }
}

/// Bytes alive of windows in card memory the CPU maps.
static WINDOW_MAPPED_BYTES: AtomicU64 = AtomicU64::new(0);

/// A buffer for a window of `size` bytes in card memory the CPU maps, if it is
/// to be there ([`window_mapped_most`]).
fn window_mapped_for(size: u64) -> Option<(ID3D12Resource, *mut u8)> {
    let most = window_mapped_most();
    if most == 0 {
        return None;
    }
    let host = host()?;
    // Nothing to ask for without card memory the CPU maps (no resizable BAR).
    if !host.mapped_card_memory() {
        return None;
    }
    if let Some([budget, used, ..]) = host.video_memory()
        && used + size > budget / 10 * 8
    {
        return None;
    }
    if WINDOW_MAPPED_BYTES.fetch_add(size, Ordering::Relaxed) + size > most {
        WINDOW_MAPPED_BYTES.fetch_sub(size, Ordering::Relaxed);
        return None;
    }
    let made = host.mapped_card_buffer(size, true);
    if made.is_none() {
        WINDOW_MAPPED_BYTES.fetch_sub(size, Ordering::Relaxed);
    }
    made
}

/// Whether windows outside buffers have two sides too, so that submissions
/// in the air read the bytes they were prepared with (`VICTORY_WINDOWS_OWN=1`;
/// off by default: it takes the windows' bytes again, 3.3 GB in capture
/// replay2, and what changes in them under submissions in the air is what the
/// title's CPU writes, which it does not while they read it).
fn windows_own() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_WINDOWS_OWN").is_some_and(|v| v == "1"))
}

/// Whether a window of `size` bytes fits under `window_line` and `room_line`
/// with `used` bytes of `budget` in use and `free_in_texture_blocks` bytes
/// lying free inside committed texture-pool blocks (`crate::pool::texture_room`).
///
/// `resource::room` credits `free_in_texture_blocks` when admitting textures up
/// to `room_line`, while guarding against allocations within 256 MiB of `budget`
/// (`VICTORY_ROOM_REAL`). Weighing raw `used` here let textures fill the card
/// past `window_line` as idle windows were swept, permanently locking new
/// windows out of VRAM (`CopyVRAM` fell from 5,234 MB to 2,395 MB over 12 min
/// on an RTX 5080 16 GB).
fn window_fits_in_vram(
    budget: u64,
    used: u64,
    free_in_texture_blocks: u64,
    size: u64,
    line: u64,
    room_line: u64,
) -> bool {
    const REAL_MARGIN: u64 = 256 << 20;
    let effective = if used.saturating_add(size) < budget.saturating_sub(REAL_MARGIN) {
        used.saturating_sub(free_in_texture_blocks)
    } else {
        used
    };
    effective.saturating_add(size) <= line.min(room_line)
}

/// [`window_card_for`] in the card's own memory.
fn window_room_for(size: u64) -> Option<ID3D12Resource> {
    let most = window_card_most();
    if most == 0 || !cards() {
        return None;
    }
    let host = host()?;
    if !host.card_ready() {
        return None;
    }
    // Windows stay under their line ([`window_line`]: a share of the budget by the card's
    // size, less the room kept) and never pass the texture line either.
    let memory = host.video_memory();
    if let Some([budget, used, ..]) = memory {
        let room_line = crate::resource::room_line(budget);
        let line = window_line(
            budget,
            window_card_percent(budget),
            card_room_kept() + crate::resource::targets_room_kept(memory),
            room_line,
        );
        if !window_fits_in_vram(budget, used, crate::pool::texture_room(), size, line, room_line) {
            WINDOW_ROOM_REFUSED[0].fetch_add(1, Ordering::Relaxed);
            WINDOW_ROOM_REFUSED[1].fetch_add(size, Ordering::Relaxed);
            return None;
        }
    }
    if WINDOW_CARD_BYTES.fetch_add(size, Ordering::Relaxed) + size > most {
        WINDOW_CARD_BYTES.fetch_sub(size, Ordering::Relaxed);
        WINDOW_ROOM_REFUSED[0].fetch_add(1, Ordering::Relaxed);
        WINDOW_ROOM_REFUSED[1].fetch_add(size, Ordering::Relaxed);
        return None;
    }
    let buffer = host.uav_buffer(size);
    if buffer.is_none() {
        WINDOW_CARD_BYTES.fetch_sub(size, Ordering::Relaxed);
    }
    buffer
}

pub(crate) type DirtyRanges = Arc<Vec<(usize, usize)>>;

/// Windows get their side in the card's own memory ([`window_room_for`])
/// only once asked for in this many frames after the one they were made in,
/// those asked for in the most frames first (`VICTORY_CARD_WINDOWS_LATE`;
/// "1" is 2 frames, another number that many; unset or 0, when made, as
/// before). Made with the window, the room went to whichever came first,
/// and many windows are read in one frame only.
fn card_late() -> u32 {
    static FRAMES: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *FRAMES.get_or_init(|| {
        match std::env::var("VICTORY_CARD_WINDOWS_LATE").ok().and_then(|v| v.trim().parse::<u32>().ok()) {
            Some(1) => 2,
            Some(frames) => frames,
            None => 0,
        }
    })
}

/// Most windows [`card_late_windows`] moves at one submission: each is a
/// buffer made on the card, and its window copied again and sent up whole.
const LATE_AT_ONCE: usize = 8;

/// Gives the windows due ([`card_late`]) their side on the card. The window
/// becomes a new copy whose CPU's side is the old copy's buffer, with the
/// same bytes: slots made earlier still show that buffer, and as the new
/// copy is brought up to date there they read what they read before, over
/// the bus. Slots made after, root views and the copy's own refreshes take
/// the new copy and its card side.
///
/// Only windows that only the table holds (no list, no pass), that were
/// asked for in the last frame, that shaders never wrote, and with no side
/// of their own. The buffers are made with no lock held; a window handed
/// out in the meantime stays as it is. Called by [`let_go_idle`].
fn card_late_windows() {
    let late = card_late();
    if late == 0 || !cards() || WINDOW_CARD_BYTES.load(Ordering::Relaxed) >= window_card_most() {
        return;
    }
    let frame = crate::host::moment() >> 32;
    let mut due: Vec<((u64, u64), Arc<Shadow>)> = {
        let map = LOOSE.read().unwrap_or_else(|e| e.into_inner());
        map.iter()
            .filter(|(_, s)| {
                s.window
                    && s.card.is_none()
                    && s.place.is_none()
                    && !s.mapped
                    && !s.written.load(Ordering::Relaxed)
                    && s.frames.load(Ordering::Relaxed) >= late
                    && frame.saturating_sub(s.used.load(Ordering::Relaxed) >> 32) <= 1
                    && Arc::strong_count(s) == 1
            })
            .map(|(key, s)| (*key, s.clone()))
            .collect()
    };
    if due.is_empty() {
        return;
    }
    due.sort_unstable_by_key(|(_, s)| std::cmp::Reverse(s.frames.load(Ordering::Relaxed)));
    due.truncate(LATE_AT_ONCE);
    let mut made = Vec::new();
    for (key, old) in due {
        let Some(on_card) = window_room_for(old.len) else {
            #[cfg(feature = "diagnostics")]
            crate::copystat::add(crate::copystat::C::CardLateRefused, 1);
            break;
        };
        let (start, len) = (old.start, old.len);
        crate::host::name(&on_card, || format!("title memory {start:#x}+{len:#x} on the card"));
        // SAFETY: a live buffer.
        let gpu = unsafe { on_card.GetGPUVirtualAddress() };
        let mut shadow = Shadow::new(on_card, old.data, gpu, start, len);
        shadow.window = true;
        shadow.card = Some(Card {
            staging: CardCpu::Shared(old.buffer.clone()),
            before: std::sync::OnceLock::new(),
            before_lock: Mutex::new(()),
            dirty: Mutex::default(),
            sent: Mutex::default(),
            touched: Default::default(),
            me: std::sync::OnceLock::new(),
            size: len,
            arena: Arena::No,
        });
        for (to, from) in [
            (&shadow.used, &old.used),
            (&shadow.asked[0], &old.asked[0]),
            (&shadow.asked[1], &old.asked[1]),
            (&shadow.unsized_asks, &old.unsized_asks),
        ] {
            to.store(from.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        shadow.frames.store(old.frames.load(Ordering::Relaxed), Ordering::Relaxed);
        made.push((key, old, Arc::new(shadow)));
    }
    let mut moved = Vec::new();
    let mut unused = Vec::new();
    {
        let mut map = LOOSE.write().unwrap_or_else(|e| e.into_inner());
        for (key, old, shadow) in made {
            // Ours and the table's: nothing took it since.
            if map.get(&key).is_some_and(|s| Arc::ptr_eq(s, &old)) && Arc::strong_count(&old) == 2 {
                carded(&shadow);
                map.insert(key, shadow);
                moved.push(old);
            } else {
                unused.push(shadow);
            }
        }
    }
    drop(unused);
    for old in moved {
        #[cfg(feature = "diagnostics")]
        {
            crate::copystat::add(crate::copystat::C::CardLateMoved, 1);
            crate::copystat::add(crate::copystat::C::CardLateMovedBytes, old.len);
        }
        crate::host::retire(old);
    }
}

/// Windows turned away from the card's memory since the start, by its budget
/// or by [`window_card_most`]: copies and bytes.
static WINDOW_ROOM_REFUSED: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// How long a window with a side in the card's memory may be held by no list
/// and no slot before it is let go, in milliseconds
/// (`VICTORY_CARD_WINDOWS_IDLE_MS`; 0, the default: as other windows, five
/// minutes while the PC has RAM free).
///
/// Windows get card room in the order draws first ask for them, until a fifth
/// of the card's budget is left. Most of the windows on the card can sit
/// idle for a long time while every window made after them is read over the
/// bus. One idle this long gives its room back to the next window made.
fn card_windows_idle_ms() -> u64 {
    static MS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *MS.get_or_init(|| {
        std::env::var("VICTORY_CARD_WINDOWS_IDLE_MS").ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(0)
    })
}

/// What went up, by send: its number, and the offsets, in order and joined
/// (a refresh sends thousands of runs of a few words).
#[derive(Default)]
struct SentRuns(Vec<(u64, DirtyRanges)>);

impl SentRuns {
    #[cfg(test)]
    fn note(&mut self, number: u64, ranges: Vec<(usize, usize)>) {
        self.note_joined(number, Arc::new(joined(ranges)));
    }

    /// `ranges` are in order and joined.
    fn note_joined(&mut self, number: u64, ranges: DirtyRanges) {
        if ranges.is_empty() {
            return;
        }
        match self.0.iter_mut().find(|s| s.0 == number) {
            Some((_, all)) => {
                let mut merged = Vec::with_capacity(all.len() + ranges.len());
                merged.extend_from_slice(all);
                merged.extend_from_slice(&ranges);
                *all = Arc::new(joined(merged));
            }
            None => self.0.push((number, ranges)),
        }
    }

    /// Sends up to `number` are of no use any more.
    fn forget(&mut self, number: u64) {
        self.0.retain(|s| s.0 > number);
    }

    /// Adds to `out` what sends after `number` took of `[from, to)`.
    fn near(&self, number: u64, from: usize, to: usize, out: &mut Vec<(usize, usize)>) {
        for (_, ranges) in self.0.iter().filter(|s| s.0 > number) {
            let first = ranges.partition_point(|r| r.1 <= from);
            out.extend(ranges[first..].iter().take_while(|r| r.0 < to).copied());
        }
    }

    #[cfg(test)]
    fn of(all: &[(usize, usize, u64)]) -> SentRuns {
        let mut sent = SentRuns::default();
        for &(a, b, number) in all {
            sent.note(number, vec![(a, b)]);
        }
        sent
    }
}

/// The copies in the card's memory whose CPU side changed since they were
/// last asked: each with the changed offsets, in order and joined where
/// they touch. The ranges are taken: the caller copies them to the card's
/// side (`Host::card_before`).
///
/// With [`relay`], `sent_as` is the number of the send that takes them
/// (`crate::host`'s order of the queue): each range is noted with it, in
/// the same lock that took it, so that a merge of pieces fetched before
/// that send knows the card did not hold these bytes yet
/// ([`Shadow::card_merge_relay`]). Notes of sends that every fetch still to
/// be merged came after are dropped.
pub(crate) fn card_dirty(sent_as: u64) -> Vec<(Arc<Shadow>, DirtyRanges)> {
    let mut out: Vec<(Arc<Shadow>, DirtyRanges)> = Vec::new();
    let mut touched = std::mem::take(&mut *TOUCHED.lock().unwrap_or_else(|e| e.into_inner()));
    touched.sort_unstable_by_key(|weak| weak.as_ptr() as usize);
    touched.dedup_by(|a, b| a.ptr_eq(b));
    let fetched = RELAY_FETCHED.load(Ordering::Acquire);
    for weak in touched {
        let Some(shadow) = weak.upgrade() else {
            continue;
        };
        let ranges = shadow
            .card
            .as_ref()
            .filter(|c| c.touched.swap(false, Ordering::AcqRel))
            .map(|c| {
                let mut dirty = c.dirty.lock().unwrap_or_else(|e| e.into_inner());
                let ranges = Arc::new(joined(std::mem::take(&mut *dirty)));
                if relay() {
                    let mut sent = c.sent.lock().unwrap_or_else(|e| e.into_inner());
                    sent.forget(fetched);
                    sent.note_joined(sent_as, Arc::clone(&ranges));
                }
                ranges
            });
        if let Some(ranges) = ranges
            && !ranges.is_empty()
        {
            out.push((shadow, ranges));
        }
    }
    out
}

/// Diagnostics (`crate::host::upcheck`, nothing in the air): copies whose
/// pages the write watch and the guards hold for unchanged since they were
/// taken, compared with title memory, `most` bytes a call in turn. `say` gets
/// the copy, the title address of a page that is not the same, the words that
/// differ and the first of them (its address, the copy's value, title
/// memory's). Returns the bytes compared.
pub(crate) fn stale_pages(most: usize, say: &mut dyn FnMut(&Shadow, usize, usize, (usize, u32, u32))) -> usize {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut all: Vec<Arc<Shadow>> = buffers_read().map.values().filter_map(|e| e.shadow.clone()).collect();
    all.extend(LOOSE.read().unwrap_or_else(|e| e.into_inner()).values().cloned());
    all.retain(|s| s.place.is_none() && s.watched.load(Ordering::Relaxed) == 1);
    all.sort_by_key(|s| s.id);
    let next = NEXT.load(Ordering::Relaxed);
    let turn = all.partition_point(|s| s.id < next);
    let mut done = 0;
    let mut title = vec![0u8; PAGE];
    for shadow in all[turn..].iter().chain(&all[..turn]) {
        if done >= most {
            NEXT.store(shadow.id, Ordering::Relaxed);
            break;
        }
        let (start, end) = (shadow.start as usize, (shadow.start + shadow.len) as usize);
        // (What it finds written stays noted for the next refresh.)
        let Some((_, written)) = crate::watch::writes(start, end, true) else {
            continue;
        };
        let written: std::collections::HashMap<usize, u64> = written.into_iter().collect();
        let copied: Vec<u64> = shadow.copied.iter().map(|a| a.load(Ordering::Acquire)).collect();
        for (i, &at) in copied.iter().enumerate() {
            let page = start / PAGE + i;
            if at == 0 || written.get(&page).is_some_and(|&w| w > at) {
                continue;
            }
            let (lo, hi) = ((page * PAGE).max(start), ((page + 1) * PAGE).min(end));
            let title = &mut title[..hi - lo];
            if !crate::host::read_into(lo as *const u8, title) {
                continue;
            }
            done += hi - lo;
            // SAFETY: inside the mapping; nothing is in the air and the
            // submission lock is held.
            let held = unsafe { std::slice::from_raw_parts(shadow.data.add(lo - start).cast_const(), hi - lo) };
            if held == title {
                continue;
            }
            let word = |b: &[u8], k: usize| u32::from_le_bytes([b[k], b[k + 1], b[k + 2], b[k + 3]]);
            let differ: Vec<usize> = (0..(hi - lo) & !3).step_by(4).filter(|&k| word(held, k) != word(title, k)).collect();
            // Written meanwhile: not stale, and the next refresh sees it.
            let again = crate::watch::writes(lo, hi, true).is_none_or(|(_, w)| w.iter().any(|&(p, w)| p == page && w > at));
            if let Some(&k) = differ.first()
                && !again
            {
                say(shadow, lo, differ.len(), (lo + k, word(held, k), word(title, k)));
            }
        }
    }
    done
}

/// A title buffer copy was done on the CPU into `[dst, dst + len)`: all of it
/// goes up to the copies in the card's memory that hold it, whether their
/// CPU side held the same before or not. Left out is what shaders in the air
/// may be writing (such a copy waits for them, or is done on the card).
pub(crate) fn send_copied(dst: usize, len: usize) {
    for shadow in carded_copies() {
        let (start, end) = (shadow.start as usize, (shadow.start + shadow.len) as usize);
        let (from, to) = (dst.max(start), (dst + len).min(end));
        if from >= to {
            continue;
        }
        let busy: Vec<(usize, usize)> =
            shadow.pending.lock().unwrap_or_else(|e| e.into_inner()).iter().copied().filter(|&(a, b)| a < to && b > from).collect();
        for (a, b) in outside(from, to, busy) {
            shadow.copy(a, b);
        }
    }
}

/// For the memory line: the windows outside buffers by where shaders read
/// them and whether they are idle (no draw asked for them for 10 s, and no
/// list or slot holds them). Copies and bytes, four times: on the card and in
/// use, on the card and idle, in the PC's memory and in use, there and idle.
/// Then the windows turned away from the card since the start.
#[cfg(feature = "diagnostics")]
pub(crate) fn windows_by_use() -> [u64; 10] {
    let mut out = [0u64; 10];
    {
        let loose = LOOSE.read().unwrap_or_else(|e| e.into_inner());
        let mut seen = std::collections::HashSet::new();
        for s in loose.values().filter(|s| seen.insert(Arc::as_ptr(s) as usize)) {
            let idle = crate::host::long_ago(s.used.load(Ordering::Relaxed), 10_000, 4)
                && Arc::strong_count(s) == 1
                && crate::host::references(&s.buffer) == 1;
            let at = (if s.card.is_some() || s.mapped { 0 } else { 4 }) + if idle { 2 } else { 0 };
            out[at] += 1;
            out[at + 1] += s.len;
        }
    }
    out[8] = WINDOW_ROOM_REFUSED[0].load(Ordering::Relaxed);
    out[9] = WINDOW_ROOM_REFUSED[1].load(Ordering::Relaxed);
    out
}

/// The copies in the card's memory (diagnostics: `crate::host::upcheck`).
pub(crate) fn carded_copies() -> Vec<Arc<Shadow>> {
    CARDED.lock().unwrap_or_else(|e| e.into_inner()).iter().filter_map(std::sync::Weak::upgrade).collect()
}

/// Ranges in order, those that overlap or touch as one.
fn joined(mut ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    if ranges.len() < 2 {
        return ranges;
    }
    // (The sort that finds what is in order already: they come as a few
    // stretches of tens of thousands in order, put behind one another.)
    if !ranges.is_sorted() {
        ranges.sort();
    }
    let mut out = 0;
    for i in 1..ranges.len() {
        let (from, to) = ranges[i];
        if from <= ranges[out].1 {
            ranges[out].1 = ranges[out].1.max(to);
        } else {
            out += 1;
            ranges[out] = (from, to);
        }
    }
    ranges.truncate(out + 1);
    ranges
}

/// Test-only reference for joining [`CardSpan`] piece runs in order so every
/// piece of `runs` appears once.
#[cfg(test)]
pub(crate) fn joined_piece_runs(mut runs: Vec<CardSpan>) -> Vec<CardSpan> {
    runs.sort_unstable_by_key(|r| r.first);
    let mut out: Vec<CardSpan> = Vec::new();
    for run in runs {
        match out.last_mut() {
            Some(last) if run.first <= last.first + last.pieces => {
                last.pieces = last.pieces.max(run.first + run.pieces - last.first);
                last.to = last.to.max(run.to);
            }
            _ => out.push(run),
        }
    }
    out
}

/// A declared range of a copy in the card's memory, as the compare on the
/// card takes it: its offsets in the copy, its first 64 KiB piece (pieces
/// are cut at multiples of 64 KiB of title memory; piece 0 holds offset
/// 0), how many pieces hold it, and where the copy starts in piece 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CardSpan {
    pub(crate) from: u32,
    pub(crate) to: u32,
    pub(crate) first: u32,
    pub(crate) pieces: u32,
    pub(crate) skew: u32,
}

/// [`CardSpan`] for offsets `[from, to)` (`from < to`) of a copy of title
/// memory from `start` on.
fn card_span_of(start: usize, from: usize, to: usize) -> CardSpan {
    let pieces = pieces_of(start, from, to);
    CardSpan {
        from: from as u32,
        to: to as u32,
        first: pieces.start as u32,
        pieces: pieces.len() as u32,
        skew: (start % PIECE) as u32,
    }
}

/// The offsets of piece `i` of `span` that lie in the span, for a copy of
/// `len` bytes of title memory from `start` on: what is fetched and merged
/// of a piece the compare found differing.
fn card_piece_of(start: usize, len: usize, span: &CardSpan, i: u32) -> (usize, usize) {
    let (lo, hi) = piece_at(start, len, (span.first + i) as usize);
    (lo.max(span.from as usize), hi.min(span.to as usize))
}

/// The offsets [`Shadow::card_hashed`] gives, for a card's buffer of `size`
/// bytes for title memory from `start` on.
fn card_hashed_of(start: usize, size: usize, piece: usize) -> (usize, usize) {
    let (lo, hi) = piece_at(start, size, piece);
    (lo & !15, hi.next_multiple_of(16))
}

/// Pieces of `ranges` as sorted disjoint runs (`from`/`to` are piece-aligned
/// bounds, unused by sync rehash passes).
fn card_piece_runs_of(start: usize, len: usize, ranges: &[(usize, usize)]) -> Vec<CardSpan> {
    if ranges.is_empty() || len == 0 {
        return Vec::new();
    }
    let first_base = start / PIECE;
    let total_pieces = (start + len - 1) / PIECE - first_base + 1;
    let words = total_pieces.div_ceil(64);
    let mut bits = vec![0u64; words];
    for &(a, b) in ranges {
        let to = b.min(len);
        if to == 0 {
            continue;
        }
        let from = a.min(to - 1);
        let p0 = (start + from) / PIECE - first_base;
        let p1 = (start + to - 1) / PIECE - first_base;
        if p0 == p1 {
            bits[p0 / 64] |= 1u64 << (p0 & 63);
        } else {
            let w0 = p0 / 64;
            let w1 = p1 / 64;
            if w0 == w1 {
                let count = p1 - p0 + 1;
                let mask = if count == 64 { u64::MAX } else { ((1u64 << count) - 1) << (p0 & 63) };
                bits[w0] |= mask;
            } else {
                bits[w0] |= u64::MAX << (p0 & 63);
                for w in &mut bits[w0 + 1..w1] {
                    *w = u64::MAX;
                }
                let tail = (p1 & 63) + 1;
                bits[w1] |= if tail == 64 { u64::MAX } else { (1u64 << tail) - 1 };
            }
        }
    }
    let skew = (start % PIECE) as u32;
    let mut out = Vec::new();
    let mut run_start: Option<usize> = None;
    let emit = |out: &mut Vec<CardSpan>, s: usize, end: usize| {
        let (lo, _) = piece_at(start, len, s);
        let (_, hi) = piece_at(start, len, end - 1);
        out.push(CardSpan {
            from: lo as u32,
            to: hi as u32,
            first: s as u32,
            pieces: (end - s) as u32,
            skew,
        });
    };
    for (wi, &word) in bits.iter().enumerate() {
        let base = wi * 64;
        if word == 0 {
            if let Some(s) = run_start.take() {
                emit(&mut out, s, base);
            }
            continue;
        }
        if word == u64::MAX {
            if run_start.is_none() {
                run_start = Some(base);
            }
            continue;
        }
        let mut rem = word;
        while rem != 0 {
            let tz = rem.trailing_zeros() as usize;
            let ones = (rem >> tz).trailing_ones() as usize;
            let seg_lo = base + tz;
            let seg_hi = seg_lo + ones;
            match run_start {
                Some(s) if seg_lo == base => {
                    if seg_hi < base + 64 {
                        emit(&mut out, s, seg_hi);
                        run_start = None;
                    }
                }
                Some(s) => {
                    emit(&mut out, s, base);
                    if seg_hi == base + 64 {
                        run_start = Some(seg_lo);
                    } else {
                        emit(&mut out, seg_lo, seg_hi);
                        run_start = None;
                    }
                }
                None => {
                    if seg_hi == base + 64 {
                        run_start = Some(seg_lo);
                    } else {
                        emit(&mut out, seg_lo, seg_hi);
                    }
                }
            }
            if tz + ones >= 64 {
                break;
            }
            rem &= u64::MAX << (tz + ones);
        }
    }
    if let Some(s) = run_start {
        emit(&mut out, s, total_pieces);
    }
    out
}

#[cfg(test)]
mod card_tests {
    use super::{CardSpan, PIECE, card_hashed_of, card_piece_of, card_piece_runs_of, card_span_of, joined, joined_piece_runs};

    #[test]
    fn card_piece_runs_bitset_matches_joined_piece_runs() {
        let check = |start: usize, len: usize, ranges: &[(usize, usize)]| {
            let want: Vec<(u32, u32)> = joined_piece_runs(
                ranges
                    .iter()
                    .filter_map(|&(a, b)| {
                        let to = b.min(len);
                        (to > 0).then(|| card_span_of(start, a.min(to - 1), to))
                    })
                    .collect(),
            )
            .into_iter()
            .map(|s| (s.first, s.pieces))
            .collect();
            let got: Vec<(u32, u32)> = card_piece_runs_of(start, len, ranges)
                .into_iter()
                .map(|s| (s.first, s.pieces))
                .collect();
            assert_eq!(got, want, "start={start:#x} len={len:#x} ranges={ranges:?}");
        };

        let start = 0x1000_1234usize;
        let len = PIECE * 200 + 777;
        check(
            start,
            len,
            &[
                (0, 16),
                (PIECE * 63 - 10, PIECE * 65 + 20),
                (PIECE * 66, PIECE * 135),
                (PIECE * 199, len + 1024),
                (PIECE * 3, PIECE * 3 + 4),
                (PIECE * 4, PIECE * 4 + 4),
                (PIECE * 3 + 12, PIECE * 3 + 16),
            ],
        );
        assert!(card_piece_runs_of(start, len, &[]).is_empty());
        assert!(card_piece_runs_of(start, 0, &[(0, 16)]).is_empty());
        assert!(card_piece_runs_of(start, len, &[(0, 0), (16, 0)]).is_empty());

        // `skew == 0`, `total_pieces % 64 == 0` with last bit set, full 64-bit
        // single-word run (`count == 64`), and odd `a >= b` / `a >= len` inputs.
        check(0x2000_0000, PIECE * 128, &[(0, PIECE * 64), (PIECE * 127, PIECE * 128)]);
        check(0x2000_0000, PIECE * 64, &[(0, PIECE * 64)]);
        check(0x2000_0000, PIECE * 64, &[(PIECE * 10, PIECE * 5), (PIECE * 90, PIECE * 99), (0, 0)]);

        // Fixed-seed randomized parity against `card_span_of` + `joined_piece_runs`.
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng as usize
        };
        for &(s, l) in &[
            (0x1000_0000usize, PIECE * 64),
            (0x1000_0000, PIECE * 128),
            (0x1000_1234, PIECE * 127 + 1),
            (0x1000_fff0, PIECE * 193 + 33),
            (0x0, PIECE * 3),
        ] {
            for _ in 0..32 {
                let n = next() % 24;
                let mut ranges = Vec::with_capacity(n);
                for _ in 0..n {
                    let a = next() % (l + PIECE * 2);
                    let b = match next() % 6 {
                        0 => a.saturating_add(next() % (PIECE * 80) + 1),
                        1 => next() % (l + PIECE * 2) + 1,
                        _ => a.saturating_add(next() % (PIECE * 3) + 1),
                    };
                    ranges.push((a, b));
                }
                check(s, l, &ranges);
            }
        }
    }

    /// Joined runs hold every piece of the runs given, once, and no other.
    #[test]
    fn piece_runs_join_without_losing_or_adding_pieces() {
        let run = |first: u32, pieces: u32| CardSpan {
            from: first * 65536,
            to: (first + pieces) * 65536,
            first,
            pieces,
            skew: 7,
        };
        let runs = vec![run(40, 1), run(3, 2), run(4, 1), run(5, 3), run(40, 1), run(9, 1), run(41, 2), run(100, 1)];
        let mut wanted: Vec<u32> = runs.iter().flat_map(|r| r.first..r.first + r.pieces).collect();
        wanted.sort_unstable();
        wanted.dedup();
        let joined = joined_piece_runs(runs);
        let got: Vec<u32> = joined.iter().flat_map(|r| r.first..r.first + r.pieces).collect();
        assert_eq!(got, wanted);
        assert_eq!(joined.iter().map(|r| (r.first, r.pieces)).collect::<Vec<_>>(), [(3, 5), (9, 1), (40, 3), (100, 1)]);
        assert!(joined.iter().all(|r| r.skew == 7));
        assert!(joined_piece_runs(Vec::new()).is_empty());
    }

    #[test]
    fn joined_in_place_handles_sorted_and_unsorted_ranges() {
        assert_eq!(joined(Vec::new()), Vec::new());
        assert_eq!(joined(vec![(4, 8)]), vec![(4, 8)]);
        assert_eq!(joined(vec![(0, 4), (4, 8), (12, 16), (14, 20)]), vec![(0, 8), (12, 20)]);
        assert_eq!(joined(vec![(20, 24), (4, 8), (6, 12), (24, 28), (0, 2)]), vec![(0, 2), (4, 12), (20, 28)]);
    }

    /// The offsets the compare's shader takes for a piece (`CARD_COMPARE`
    /// in host.rs), before it widens them to 16 bytes.
    fn shader_piece(span: &CardSpan, i: u32) -> (u32, u32) {
        let piece = span.first + i;
        let lo = piece * 65536;
        let lo = if lo > span.skew { lo - span.skew } else { 0 };
        let hi = (piece + 1) * 65536 - span.skew;
        (lo.max(span.from), hi.min(span.to))
    }

    /// The pieces of a span cover it without gaps, and the shader's
    /// arithmetic names the same bytes as ours.
    #[test]
    fn the_shader_and_the_merge_cut_the_same_pieces() {
        for start in [0usize, 4096, PIECE - 16, PIECE, 3 * PIECE + 0x1f00, 0xd_b790_df00] {
            let len = 5 * PIECE + 4096;
            for (from, to) in [(0, len), (0, 1), (16, PIECE), (PIECE - 4, PIECE + 4), (2 * PIECE, len), (12345, 4 * PIECE + 7)] {
                let span = card_span_of(start, from, to);
                let mut at = from;
                for i in 0..span.pieces {
                    let (lo, hi) = card_piece_of(start, len, &span, i);
                    assert_eq!(lo, at, "{start:#x} {from} {to} piece {i}");
                    assert!(hi > lo && hi - lo <= PIECE);
                    assert_eq!(shader_piece(&span, i), (lo as u32, hi as u32), "{start:#x} {from} {to} piece {i}");
                    at = hi;
                }
                assert_eq!(at, to, "{start:#x} {from} {to}");
            }
        }
    }

    /// Changed ranges are joined where they overlap or touch, and only there.
    /// What is fetched of a piece to hash it is what the shader hashes.
    #[test]
    fn a_piece_is_hashed_here_as_on_the_card() {
        for start in [0usize, 0x10_0000, 0xd_5edb_c780, 0x12_3456_7008] {
            for size in [1usize << 16, 5 << 16, 0x20_0000] {
                let span = card_span_of(start, 0, size);
                for i in 0..span.pieces {
                    // As `CARD_COMPARE` has it.
                    let (piece, skew, size) = (span.first + i, span.skew, size as u32);
                    let lo = (piece * 65536).saturating_sub(skew);
                    let hi = ((piece + 1) * 65536 - skew).min(size);
                    let shader = (lo & !15, (hi + 15) & !15);
                    let here = card_hashed_of(start, size as usize, piece as usize);
                    assert_eq!((here.0 as u32, here.1 as u32), shader, "start {start:#x} size {size:#x} piece {piece}");
                }
            }
        }
    }

    #[test]
    fn ranges_join_where_they_touch() {
        assert_eq!(joined(vec![(8, 12), (0, 4), (4, 6), (10, 20), (30, 31)]), [(0, 6), (8, 20), (30, 31)]);
        assert!(joined(Vec::new()).is_empty());
    }
}

/// Whether the copy-back of what shaders wrote runs on a thread of its own,
/// beside the submitting thread and outside the submission lock
/// (`VICTORY_RELAY=1` or `2`; on by default, at `2`; `0` turns it off; not with kept snapshots,
/// [`keeps`]). `crate::host::relay` says what it does; here it changes
/// what a copy keeps:
///
/// - the ranges shaders may be writing are counted per submission
///   ([`Flights`]): a range two flights declared stays closed to refreshes
///   until both have been copied back;
/// - the merge of what the card wrote never stores into memory the card
///   may be writing ([`merge_piece`]): what it learns goes into title
///   memory and into the copy's reference (the snapshot, or the CPU's side
///   of a copy in the card's memory), under that reference's lock;
/// - what goes up to a copy in the card's memory is numbered
///   ([`card_dirty`]), so that a merge can tell the title's bytes the card
///   had not received from bytes the card wrote.
pub(crate) fn relay() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    // On by default (stage 2, `crate::host::relay_exact`); `VICTORY_RELAY=0`
    // turns it off, `=1` asks for the first stage.
    // The crate's own tests run without it unless they ask: several of
    // them look at title memory right after a submission, which the
    // relay's landing thread may still be writing.
    *ON.get_or_init(|| std::env::var("VICTORY_RELAY").map_or(!cfg!(test), |v| v == "1" || v == "2") && !keeps())
}

/// The submission being prepared (its number among those started): what
/// [`Shadow::writing`] counts a declared range for ([`Flights`]).
static PREPARED: AtomicU64 = AtomicU64::new(0);

/// A submission's preparing begins (`crate::host`, under the submission
/// lock).
pub(crate) fn preparing(number: u64) {
    PREPARED.store(number, Ordering::Relaxed);
}

/// With [`relay`]: the number of the last send of changed ranges to the
/// card (`crate::host`'s order of the queue) that every fetch still to be
/// merged came after. Notes of sends up to it are of no use any more.
static RELAY_FETCHED: AtomicU64 = AtomicU64::new(0);

/// A fetch sent after send `number` is the oldest one that may still be
/// merged ([`RELAY_FETCHED`]).
pub(crate) fn relay_fetched(number: u64) {
    RELAY_FETCHED.fetch_max(number, Ordering::AcqRel);
}

/// With [`relay`]: how many submissions that are not copied back yet
/// declared each range shaders may be writing (range, count, the last
/// submission that declared it).
///
/// Without it a range declared by two flights was one entry, and the end
/// of the first flight's copy-back removed it while the second was still
/// writing: the next refresh would have put title bytes over what the
/// second flight's shaders were writing.
#[derive(Default)]
struct Flights(std::collections::HashMap<(usize, usize), (u32, u64)>);

impl Flights {
    /// Submission `number` declares `range`: counted once for it, however
    /// often it declares it.
    fn declare(&mut self, range: (usize, usize), number: u64) {
        let f = self.0.entry(range).or_insert((0, number));
        if f.0 == 0 || f.1 != number {
            *f = (f.0 + 1, number);
        }
    }

    /// One submission that declared `ranges` (each once) is copied back:
    /// the ranges no other submission still holds, in order.
    fn done(&mut self, ranges: &[(usize, usize)]) -> Vec<(usize, usize)> {
        let mut free = Vec::new();
        for range in ranges {
            match self.0.get_mut(range) {
                Some(f) if f.0 > 1 => f.0 -= 1,
                Some(_) => {
                    self.0.remove(range);
                    free.push(*range);
                }
                // Not counted (declared before anything counted): free.
                None => free.push(*range),
            }
        }
        free.sort_unstable();
        free
    }
}

/// The relay's merge of a stretch of a copy ([`relay`]). `now` is what the
/// card's memory holds, read once; `held` is the copy's reference for the
/// stretch (its snapshot, or the CPU's side of a copy in the card's
/// memory): what the card's memory held when it was last looked at;
/// `title` is title memory as just read. Every byte the card changed
/// (`now` differs from `held`) goes into `title` and into `held`; every
/// other byte of both stays as it is, so a byte the title wrote and the
/// card did not keeps the title's value. Whether `title` changed.
///
/// Nothing is stored into `now`'s source: the card may be writing it for a
/// later flight at this moment, and a store there, even of the value just
/// read, could undo that write. (The merge of a waited-for submission
/// stores every byte of a differing stretch back into the copy.)
fn merge_piece(now: &[u8], held: &mut [u8], title: &mut [u8]) -> bool {
    let mut differs = 0u8;
    for ((n, h), t) in now.iter().zip(held.iter_mut()).zip(title.iter_mut()) {
        let wrote = if *n != *h { 0xffu8 } else { 0 };
        let merged = (*t & !wrote) | (*n & wrote);
        differs |= merged ^ *t;
        *t = merged;
        *h = (*h & !wrote) | (*n & wrote);
    }
    differs != 0
}

/// `[from, to)` without the ranges of `skip`, in order.
fn outside(from: usize, to: usize, mut skip: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    skip.sort_unstable();
    let mut out = Vec::new();
    let mut at = from;
    for (a, b) in skip {
        if b <= at {
            continue;
        }
        if a >= to {
            break;
        }
        if a > at {
            out.push((at, a));
        }
        at = at.max(b);
    }
    if at < to {
        out.push((at, to));
    }
    out
}

/// `[from, to)` without the sorted, non-overlapping ranges of `skip`, written
/// into `out` as offsets relative to `from`.
fn outside_sorted_into(from: usize, to: usize, skip: &[(usize, usize)], out: &mut Vec<(usize, usize)>) {
    out.clear();
    let mut at = from;
    let first = skip.partition_point(|&(_, b)| b <= from);
    for &(a, b) in &skip[first..] {
        if a >= to {
            break;
        }
        if a > at {
            out.push((at - from, a - from));
        }
        at = at.max(b);
    }
    if at < to {
        out.push((at - from, to - from));
    }
}

fn push_dirty_runs(dirty: &mut Vec<(usize, usize)>, runs: impl IntoIterator<Item = (usize, usize)>) {
    for (from, to) in runs {
        if from >= to {
            continue;
        }
        match dirty.last_mut() {
            Some(last) if from <= last.1 && to >= last.0 => *last = (last.0.min(from), last.1.max(to)),
            _ => dirty.push((from, to)),
        }
    }
}

#[cfg(test)]
mod relay_tests {
    use super::{Flights, changed_runs, joined, merge_piece, outside, outside_sorted_into, push_dirty_runs};

    #[test]
    fn outside_sorted_into_matches_outside() {
        let raw = vec![(150, 200), (50, 120), (110, 140), (260, 300), (20, 40)];
        let sorted = joined(raw.clone());
        let mut out = Vec::new();
        for (from, to) in [(0, 320), (40, 260), (100, 210), (140, 150), (300, 400)] {
            outside_sorted_into(from, to, &sorted, &mut out);
            let expected: Vec<(usize, usize)> = outside(from, to, raw.clone())
                .into_iter()
                .map(|(a, b)| (a - from, b - from))
                .collect();
            assert_eq!(out, expected, "range {from}..{to}");
        }
        outside_sorted_into(64, 128, &[], &mut out);
        assert_eq!(out, vec![(0, 64)]);
    }

    #[test]
    fn push_dirty_runs_coalesces_adjacent_and_overlapping_ranges() {
        let mut dirty = Vec::new();
        push_dirty_runs(&mut dirty, [(10, 20), (20, 30), (25, 40), (50, 50), (60, 70), (55, 65)]);
        assert_eq!(dirty, vec![(10, 40), (55, 70)]);
    }

    /// A range two flights declared is free only when both are done, in
    /// either order; a submission that declares it many times counts once.
    #[test]
    fn a_range_stays_closed_until_every_flight_that_declared_it_is_done() {
        let (a, b) = ((0x1000, 0x2000), (0x1800, 0x3000));
        let mut flights = Flights::default();
        for _ in 0..3 {
            flights.declare(a, 7);
        }
        flights.declare(b, 7);
        flights.declare(a, 8);
        // Flight 7 lands: `a` is still flight 8's, `b` was only flight 7's.
        assert_eq!(flights.done(&[a, b]), vec![b]);
        // Declared again meanwhile by a third.
        flights.declare(a, 9);
        assert_eq!(flights.done(&[a]), vec![]);
        assert_eq!(flights.done(&[a]), vec![a]);
        assert!(flights.0.is_empty());
        // The later flight first: the same.
        flights.declare(a, 1);
        flights.declare(a, 2);
        assert_eq!(flights.done(&[a]), vec![]);
        assert_eq!(flights.done(&[a]), vec![a]);
        // A range never counted is free at once.
        assert_eq!(flights.done(&[b]), vec![b]);
    }

    /// The merge moves exactly the bytes the card changed, into title
    /// memory and into the reference, and stores nothing else.
    #[test]
    fn the_merge_stores_only_what_the_card_changed() {
        let held0: Vec<u8> = (0..200u32).map(|i| (i * 5 + 1) as u8).collect();
        let mut now = held0.clone();
        for at in [0usize, 3, 4, 5, 64, 199] {
            now[at] ^= 0x33;
        }
        // The title wrote other bytes meanwhile, and one the card wrote too.
        let mut title = held0.clone();
        for at in [1usize, 5, 100] {
            title[at] = 0xee;
        }
        let title0 = title.clone();
        let mut held = held0.clone();
        assert!(merge_piece(&now, &mut held, &mut title));
        for at in 0..200 {
            if now[at] != held0[at] {
                assert_eq!((title[at], held[at]), (now[at], now[at]), "the card's byte at {at}");
            } else {
                assert_eq!((title[at], held[at]), (title0[at], held0[at]), "untouched at {at}");
            }
        }
        // Again with nothing new: nothing changes and nothing is reported.
        let (title1, held1) = (title.clone(), held.clone());
        assert!(!merge_piece(&now, &mut held, &mut title));
        assert_eq!((title, held), (title1, held1));
    }

    #[test]
    fn ranges_are_cut_out() {
        assert_eq!(outside(10, 50, vec![]), vec![(10, 50)]);
        assert_eq!(outside(10, 50, vec![(0, 10), (50, 60)]), vec![(10, 50)]);
        assert_eq!(outside(10, 50, vec![(30, 35), (0, 12), (34, 40), (48, 99)]), vec![(12, 30), (40, 48)]);
        assert_eq!(outside(10, 50, vec![(0, 99)]), vec![]);
    }

    /// A model of a copy in the PC's memory under the relay: the card
    /// writes `copy` directly; `snap` is the snapshot; `title` is title
    /// memory. Flight A and flight B declare overlapping ranges and both
    /// are in the air; the title's CPU writes in between and its bytes are
    /// put in beside the flights' (`merge_under_writes`: into the copy and
    /// the snapshot); A lands while B is still writing; then B lands.
    #[test]
    fn two_flights_overlapping_ranges_and_a_cpu_write_in_between() {
        const N: usize = 64;
        let base: Vec<u8> = (0..N as u32).map(|i| i as u8).collect();
        let (mut copy, mut title) = (base.clone(), base.clone());
        // A declares [0, 40), B declares [24, 64): each byte's snapshot is
        // taken when the first range that holds it is declared.
        let (a, b) = ((0usize, 40usize), (24usize, 64usize));
        let mut snap = base.clone();
        // The card runs A: writes 4..12 and 30..34.
        for at in (4..12).chain(30..34) {
            copy[at] = 0xa0;
        }
        // The title's CPU writes 8..10 (over A's bytes), 20 and 50, after
        // A's refresh: the next submission's preparing finds them against
        // the snapshot and puts them in, into the copy and the snapshot.
        for at in [8usize, 9, 20, 50] {
            title[at] = 0x77;
        }
        for (at, n) in changed_runs(&title, &snap) {
            copy[at..at + n].copy_from_slice(&title[at..at + n]);
            snap[at..at + n].copy_from_slice(&title[at..at + n]);
        }
        // The card starts B: it has written 32..36 so far, over A's 32..34.
        for at in 32..36 {
            copy[at] = 0xb0;
        }
        // A lands (B still on the card): its range is merged. The copy is
        // read once and not written.
        let seen = copy.clone();
        {
            let mut t = title[a.0..a.1].to_vec();
            assert!(merge_piece(&seen[a.0..a.1], &mut snap[a.0..a.1], &mut t));
            title[a.0..a.1].copy_from_slice(&t);
        }
        assert_eq!(copy, seen, "the merge stores nothing into the copy");
        // A's bytes are in title memory, except where the title wrote
        // after A's shaders did (8, 9: the title's); B's first bytes came
        // along; nothing of B's range beyond A's was touched.
        for at in (4..8).chain(10..12).chain(30..32) {
            assert_eq!(title[at], 0xa0, "A's byte at {at}");
        }
        assert_eq!((title[8], title[9], title[20], title[50]), (0x77, 0x77, 0x77, 0x77));
        for at in 32..36 {
            assert_eq!(title[at], 0xb0, "B's byte so far at {at}");
        }
        // The card finishes B: 36..44.
        for at in 36..44 {
            copy[at] = 0xb1;
        }
        // The title's CPU writes 40 after B's shader did: found against
        // the snapshot at the next preparing, which is before B lands.
        title[40] = 0x55;
        for (at, n) in changed_runs(&title[b.0..b.1], &snap[b.0..b.1]) {
            let at = at + b.0;
            copy[at..at + n].copy_from_slice(&title[at..at + n]);
            snap[at..at + n].copy_from_slice(&title[at..at + n]);
        }
        // B lands.
        let seen = copy.clone();
        {
            let mut t = title[b.0..b.1].to_vec();
            assert!(merge_piece(&seen[b.0..b.1], &mut snap[b.0..b.1], &mut t));
            title[b.0..b.1].copy_from_slice(&t);
        }
        // B's results are there, never replaced by A's older ones.
        for at in 32..36 {
            assert_eq!(title[at], 0xb0);
        }
        for at in (36..40).chain(41..44) {
            assert_eq!(title[at], 0xb1, "B's byte at {at}");
        }
        assert_eq!(title[40], 0x55, "the title wrote it last");
        // In the declared ranges the copy, the snapshot and title memory
        // now agree byte for byte: nothing is left to hand back, and
        // nothing was lost.
        assert_eq!(copy[a.0..b.1], title[a.0..b.1]);
        assert_eq!(snap[a.0..b.1], title[a.0..b.1]);
        // A third merge finds nothing.
        let mut t = title.clone();
        assert!(!merge_piece(&copy, &mut snap, &mut t));
    }

    /// A model of a copy in the card's memory under the relay: `card` is
    /// the card's side, `cpu` the CPU's side, `title` title memory. The
    /// title's changed bytes go into the CPU's side at once and up to the
    /// card with a later send; pieces fetched before that send must not
    /// take the card's older bytes there for something the card wrote.
    #[test]
    fn title_bytes_not_yet_on_the_card_are_not_taken_for_shader_writes() {
        const N: usize = 48;
        let base: Vec<u8> = (0..N as u32).map(|i| (i + 100) as u8).collect();
        let (mut card, mut cpu, mut title) = (base.clone(), base.clone(), base.clone());
        // Flight A's shaders write 10..14 on the card.
        for at in 10..14 {
            card[at] = 0xa0;
        }
        // The title's CPU writes 12 (over A's) and 30; the preparing of
        // the next submission puts both into the CPU's side and notes them
        // to go up (send 5). They are not on the card yet.
        title[12] = 0x77;
        title[30] = 0x78;
        let mut noted = Vec::new();
        for (at, n) in changed_runs(&title, &cpu) {
            cpu[at..at + n].copy_from_slice(&title[at..at + n]);
            noted.push((at, at + n, 5u64));
        }
        // A's pieces are fetched after send 4, before send 5: the fetch
        // holds A's bytes and the card's old bytes at 12 and 30.
        let fetched = card.clone();
        let fetched_after = 4u64;
        // Send 5 goes up behind it.
        for &(a, b, _) in &noted {
            card[a..b].copy_from_slice(&cpu[a..b]);
        }
        // The merge leaves out what went up after the fetch.
        let skip: Vec<(usize, usize)> = noted.iter().filter(|s| s.2 > fetched_after).map(|s| (s.0, s.1)).collect();
        let mut changed = false;
        for (a, b) in outside(0, N, skip) {
            let mut t = title[a..b].to_vec();
            changed |= merge_piece(&fetched[a..b], &mut cpu[a..b], &mut t);
            title[a..b].copy_from_slice(&t);
        }
        assert!(changed);
        // A's bytes arrived; the title's two writes stand, in title memory
        // and on both sides of the copy.
        for at in [10usize, 11, 13] {
            assert_eq!((title[at], cpu[at]), (0xa0, 0xa0));
        }
        assert_eq!((title[12], cpu[12], card[12]), (0x77, 0x77, 0x77));
        assert_eq!((title[30], cpu[30], card[30]), (0x78, 0x78, 0x78));
        assert_eq!(card, cpu);
        assert_eq!(card, title);
        // Without the leaving out, the card's old byte at 30 would have
        // been taken for a shader write and put over the title's.
        let mut wrong_title = title.clone();
        let mut wrong_cpu = cpu.clone();
        merge_piece(&fetched, &mut wrong_cpu, &mut wrong_title);
        assert_eq!(wrong_title[30], base[30]);
    }
}

/// Snapshot memory kept for reuse (already touched, so no page faults).
static POOL: Mutex<SnapshotPool> = Mutex::new(SnapshotPool {
    idle: Vec::new(),
    critical: false,
});

struct IdleSnapshot {
    bytes: Vec<u8>,
    returned_ms: u64,
}

struct SnapshotPool {
    idle: Vec<IdleSnapshot>,
    critical: bool,
}

/// Keep a small warm set even after it ages out. Recently returned buffers
/// get three seconds to be reused between the roughly once-a-second sweeps.
const SNAPSHOT_WARM_BYTES: usize = 64 << 20;
const SNAPSHOT_IDLE_MS: u64 = 3_000;

impl SnapshotPool {
    fn take_fit(&mut self, n: usize) -> Option<Vec<u8>> {
        let most = n.saturating_mul(4).max(1 << 20);
        let (index, _) = self.idle
            .iter()
            .enumerate()
            .filter(|(_, v)| v.bytes.capacity() >= n && v.bytes.capacity() <= most)
            .min_by_key(|(_, v)| v.bytes.capacity())?;
        Some(self.idle.swap_remove(index).bytes)
    }

    /// Returns buffers to release once the caller has unlocked the pool.
    fn sweep(&mut self, now: u64, pressured: bool, critical: bool) -> Vec<IdleSnapshot> {
        self.critical = critical;
        if critical {
            return std::mem::take(&mut self.idle);
        }
        if !pressured || self.idle.iter().map(|v| v.bytes.capacity()).sum::<usize>() <= SNAPSHOT_WARM_BYTES {
            return Vec::new();
        }

        // Checkout uses swap_remove, so recompute smallest-first order here.
        // Prefer the recent buffer when two capacities match.
        self.idle.sort_unstable_by_key(|v| (v.bytes.capacity(), std::cmp::Reverse(v.returned_ms)));
        let mut warm_bytes = 0usize;
        self.idle.extract_if(.., |v| {
            let next = warm_bytes.saturating_add(v.bytes.capacity());
            if next <= SNAPSHOT_WARM_BYTES {
                warm_bytes = next;
                false
            } else {
                now.saturating_sub(v.returned_ms) >= SNAPSHOT_IDLE_MS
            }
        }).collect()
    }
}

/// An empty buffer with room for `n` bytes, from the pool if it has one
/// of about that size: a small copy's snapshot took the 174 MB buffer kept
/// for the big heap's, which then got another, until eight of them were
/// reserved (1.4 GB in run 24).
fn pooled(n: usize) -> Vec<u8> {
    let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
    let mut v = pool.take_fit(n).unwrap_or_else(|| Vec::with_capacity(n));
    v.clear();
    v
}

/// How many snapshot buffers are kept (`VICTORY_SNAPSHOT_POOL`; `8`: as
/// before).
///
/// A frame gives some 330 ranges of copies in the PC's memory to shaders, and
/// most are of copies of their own; with two or three frames in the air eight
/// buffers were the eight largest, and every other snapshot was memory fresh
/// from the kernel and given back to it: 11 % of the submitting thread in the
/// opening (profile cpu-1: `NtAllocateVirtualMemory` under
/// [`Shadow::writing`]), and the page faults of filling it.
fn snapshots_kept() -> usize {
    static MOST: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *MOST.get_or_init(|| std::env::var("VICTORY_SNAPSHOT_POOL").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(1024))
}

/// Returns a snapshot buffer to the pool: at most [`snapshots_kept`] kept,
/// the largest, and of those the largest one and the next ones up to `KEPT`
/// bytes in all.
fn give_back(v: Vec<u8>) {
    const KEPT: usize = 512 << 20;
    // An explicit LowSpec cap is strict, including the largest idle snapshot.
    // Without it the original retention rule (including one oversized buffer) remains.
    static CAP: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    let cap = *CAP.get_or_init(|| {
        std::env::var("VICTORY_LOWSPEC_SNAPSHOT_MB")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|mb| mb.min(512) << 20)
    });
    let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
    if pool.critical {
        drop(pool);
        return;
    }
    pool.idle.push(IdleSnapshot { bytes: v, returned_ms: crate::host::coarse_ms() });
    pool.idle.sort_by_key(|v| std::cmp::Reverse(v.bytes.capacity()));
    let (mut kept, mut total) = (0, 0usize);
    for v in pool.idle.iter().take(snapshots_kept()) {
        total = total.saturating_add(v.bytes.capacity());
        if cap.map_or(kept > 0 && total > KEPT, |cap| total > cap) {
            break;
        }
        kept += 1;
    }
    // (Given back to the kernel without the lock: milliseconds.)
    let gone = pool.idle.split_off(kept);
    drop(pool);
    drop(gone);
}

/// Reclaim idle snapshots under ordinary pressure while keeping recently used
/// buffers warm. Critical commit drains the pool and stops caching returns
/// until a later sweep clears the critical state.
pub(crate) fn trim_snapshot_pool(pressured: bool) {
    let critical = pressured && crate::residency::critical_commit();
    let mut pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
    let gone = pool.sweep(crate::host::coarse_ms(), pressured, critical);
    drop(pool);
    drop(gone);
}

#[cfg(test)]
mod snapshot_pool_tests {
    use super::*;

    const MIB: usize = 1 << 20;

    fn pool_with_sizes(sizes: &[usize]) -> SnapshotPool {
        SnapshotPool {
            idle: sizes.iter().map(|&size| IdleSnapshot {
                bytes: Vec::with_capacity(size * MIB),
                returned_ms: 0,
            }).collect(),
            critical: false,
        }
    }

    #[test]
    fn sweep_keeps_small_buffers_after_swap_remove() {
        let mut pool = pool_with_sizes(&[174, 96, 80, 4]);
        let active = pool.take_fit(174 * MIB).unwrap();
        assert_eq!(pool.sweep(SNAPSHOT_IDLE_MS, true, false).len(), 2);
        assert!(pool.take_fit(174 * MIB).is_none());
        assert_eq!(pool.take_fit(MIB).unwrap().capacity(), 4 * MIB);
        assert_eq!(active.capacity(), 174 * MIB);
    }

    #[test]
    fn sweep_keeps_repeated_large_requests_until_they_go_idle() {
        let mut pool = pool_with_sizes(&[174, 4]);
        for now in (1..=7).map(|second| second * 1_000) {
            assert!(pool.sweep(now, true, false).is_empty());
            assert!(pool.take_fit(8 * MIB).is_none());
            let bytes = pool.take_fit(174 * MIB).unwrap();
            pool.idle.push(IdleSnapshot { bytes, returned_ms: now });
        }

        assert_eq!(pool.sweep(7_000 + SNAPSHOT_IDLE_MS, true, false).len(), 1);
        assert!(pool.take_fit(174 * MIB).is_none());
        assert_eq!(pool.take_fit(MIB).unwrap().capacity(), 4 * MIB);
    }

    #[test]
    fn critical_sweep_drains_even_recent_buffers_and_clears_on_recovery() {
        let mut pool = pool_with_sizes(&[174, 4]);
        assert_eq!(pool.sweep(1_000, true, true).len(), 2);
        assert!(pool.idle.is_empty());
        assert!(pool.critical);
        assert!(pool.sweep(2_000, false, false).is_empty());
        assert!(!pool.critical);
    }
}


const NOT_WATCHED: u8 = 2;
/// Watched, not by the kernel but by the guards, when last asked about.
const GUARDED: u8 = 3;

// Fixed-size equality compiles to two SIMD comparisons on Windows x64.
// Only the first or last unequal chunk needs a byte-wise search.
const DIFF_CHUNK: usize = 32;

/// Where `a` and `b` first differ within their common length.
fn first_difference(a: &[u8], b: &[u8]) -> Option<usize> {
    let len = a.len().min(b.len());
    let (a_chunks, a_tail) = a[..len].as_chunks::<DIFF_CHUNK>();
    let (b_chunks, b_tail) = b[..len].as_chunks::<DIFF_CHUNK>();
    let (offset, a, b) = match a_chunks.iter().zip(b_chunks).position(|(x, y)| x != y) {
        Some(i) => (i * DIFF_CHUNK, &a_chunks[i][..], &b_chunks[i][..]),
        None => (len - a_tail.len(), a_tail, b_tail),
    };
    a.iter().zip(b).position(|(x, y)| x != y).map(|i| offset + i)
}

/// Where `a` and `b` last differ within their common length.
fn last_difference(a: &[u8], b: &[u8]) -> Option<usize> {
    let len = a.len().min(b.len());
    let (a_chunks, a_tail) = a[..len].as_chunks::<DIFF_CHUNK>();
    let (b_chunks, b_tail) = b[..len].as_chunks::<DIFF_CHUNK>();
    if let Some(i) = a_tail.iter().zip(b_tail).rposition(|(x, y)| x != y) {
        return Some(len - a_tail.len() + i);
    }
    let chunk = a_chunks.iter().zip(b_chunks).rposition(|(x, y)| x != y)?;
    a_chunks[chunk]
        .iter()
        .zip(&b_chunks[chunk])
        .rposition(|(x, y)| x != y)
        .map(|i| chunk * DIFF_CHUNK + i)
}

/// Cut backwards to a piece boundary inside the span being scanned. The
/// first cut of a span that does not start on a piece is the span's start:
/// subtracting its offset into the piece would run below it (and wrap).
fn scan_boundary(start: usize, from: usize, at: usize) -> usize {
    at.saturating_sub((start + at) % PIECE).max(from)
}

#[cfg(test)]
mod difference_tests {
    use super::{PIECE, first_difference, last_difference, scan_boundary};

    #[test]
    fn unaligned_parallel_scan_covers_the_first_piece() {
        let span = 48 << 20;
        for start in [0, 1, 31, PIECE - 1] {
            for from in [0, 1, 31, PIECE - 1, PIECE + 3] {
                let end = from + span;
                let cuts = [
                    scan_boundary(start, from, from),
                    scan_boundary(start, from, from + span / 3),
                    scan_boundary(start, from, from + 2 * span / 3),
                    end,
                ];
                assert_eq!(cuts[0], from);
                assert!(cuts.windows(2).all(|pair| pair[0] < pair[1]));
                assert_eq!((start + cuts[1]) % PIECE, 0);
                assert_eq!((start + cuts[2]) % PIECE, 0);
            }
        }
    }

    /// The chunk searches agree with a byte-wise scan across chunk boundaries.
    #[test]
    fn differences_are_found_as_byte_by_byte() {
        let base: Vec<u8> = (0..98u32).map(|i| (i * 7 + 3) as u8).collect();
        for len in [0, 1, 31, 32, 33, 63, 64, 65, 97] {
            let a = &base[1..1 + len];
            let same = a.to_vec();
            assert_eq!(first_difference(&same, a), None);
            assert_eq!(last_difference(&same, a), None);
            for at in 0..len {
                for other in at..len {
                    let mut b = a.to_vec();
                    b[at] ^= 0x80;
                    b[other] ^= 0x01;
                    let first = a.iter().zip(&b).position(|(x, y)| x != y);
                    let last = a.iter().zip(&b).rposition(|(x, y)| x != y);
                    assert_eq!(first_difference(a, &b), first, "{len} {at} {other}");
                    assert_eq!(last_difference(a, &b), last, "{len} {at} {other}");
                }
            }
        }
    }

    #[test]
    fn differences_ignore_bytes_past_the_shorter_slice() {
        let a = [0; 65];
        let mut b = [0; 67];
        b[65] = 1;
        assert_eq!(first_difference(&a, &b), None);
        assert_eq!(last_difference(&b, &a), None);
        b[32] = 1;
        b[64] = 1;
        assert_eq!(first_difference(&b, &a), Some(32));
        assert_eq!(last_difference(&a, &b), Some(64));
    }
}

/// The unit shader writes are looked for and put back in.
const PIECE: usize = 64 << 10;

/// Calls `f` with `[from, to)` cut at multiples of [`PIECE`].
fn for_pieces_of(from: usize, to: usize, mut f: impl FnMut(usize, usize)) {
    let mut at = from;
    while at < to {
        let next = ((at / PIECE + 1) * PIECE).min(to);
        f(at, next);
        at = next;
    }
}

/// Copies `len` bytes, on several threads if they are many: a snapshot of
/// the world's big heap is 100-170 MB per submission, 2-4 GB a frame, and
/// one thread copies some 8 GB/s.
///
/// # Safety
/// Both ranges are valid for `len` bytes and do not overlap.
unsafe fn copy_wide(src: *const u8, dst: *mut u8, len: usize) {
    const PER_THREAD: usize = 16 << 20;
    let threads = (len / PER_THREAD).clamp(1, 6);
    if threads == 1 {
        // SAFETY: the caller's.
        unsafe { std::ptr::copy_nonoverlapping(src, dst, len) };
        return;
    }
    let (src, dst, each) = (src as usize, dst as usize, len.div_ceil(threads));
    std::thread::scope(|s| {
        for i in 0..threads {
            let at = (i * each).min(len);
            let n = each.min(len - at);
            s.spawn(move || {
                // SAFETY: a part of the caller's ranges.
                unsafe { std::ptr::copy_nonoverlapping((src + at) as *const u8, (dst + at) as *mut u8, n) };
            });
        }
    });
}

/// Whether the snapshots of a submission's shader-written ranges, and the
/// compare that finds what the shaders wrote, run on several threads
/// across ranges (`VICTORY_WIDE_BACK`; on by default, `0` turns it off).
///
/// Both ran range by range on the submitting thread, a range on several
/// threads only if it was 16 MiB or more. The ranges left on the CPU's side
/// since the big buffers went to the card are small and many: in run 86,
/// 7,024 declared ranges a frame, 375 MB of them compared after the card
/// ran in 563 pieces of work, none of 16 MiB: 51 ms a frame of snapshots
/// and 35 ms of comparing, one thread, bound by one core's memory speed.
///
/// With the switch a submission's snapshots are noted as it is prepared
/// and taken together when its refreshes are done, just before it goes to
/// the card ([`take_snapshots`]), and the compares of everything declared
/// run together after the card ([`find_all`]), both cut into pieces of
/// work of about 1 MiB for a few threads that are kept ([`wide`]). The
/// bytes taken and the bytes compared are the same ones: a range's bytes
/// cannot change between the moment it is declared and the end of the
/// preparing (a declared range is left alone by every refresh, the title's
/// own copies write title memory and not the copy, and the card runs the
/// lists only afterwards).
pub(crate) fn wide_back() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    // On by default; `VICTORY_WIDE_BACK=0` turns it off.
    *ON.get_or_init(|| std::env::var_os("VICTORY_WIDE_BACK").is_none_or(|v| v != "0"))
}

type Job = Box<dyn FnOnce() + Send>;

#[derive(Clone, Copy)]
struct ScopedWork(*const (dyn Fn(usize, usize) + Sync));

// SAFETY: `wide_each_scoped` keeps the borrowed closure alive until every
// helper has left `help_scoped` (`running == 0`) and `work` is `None`.
unsafe impl Send for ScopedWork {}

struct ScopedTask {
    work: ScopedWork,
    len: usize,
    grain: usize,
    chunks: usize,
    panicked: bool,
}

struct WorkQueue {
    jobs: std::collections::VecDeque<Job>,
    scoped: Option<ScopedTask>,
    scoped_waiting: bool,
}

/// Threads kept for [`wide`]: what they are to do, and the word that there
/// is something.
struct Workers {
    queue: Mutex<WorkQueue>,
    more: std::sync::Condvar,
    idle: std::sync::Condvar,
    /// How many queued `Job`s there are, for [`spin`].
    there: std::sync::atomic::AtomicUsize,
    /// Unclaimed chunks of the active scoped task (> 0 while work remains).
    scoped_rem: std::sync::atomic::AtomicIsize,
    /// Helpers currently executing the active scoped task.
    scoped_running: AtomicUsize,
    /// How many [`Hot`] stand: while one does, an idle helper waits awake
    /// ([`passes_hot_us`]).
    hot: AtomicUsize,
    /// [`now_us`] of the last job begun or ended, or of the last [`hot`].
    busy_at: AtomicU64,
}

/// Microseconds since the first call (for [`Workers::busy_at`]).
fn now_us() -> u64 {
    static BASE: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    BASE.get_or_init(std::time::Instant::now).elapsed().as_micros() as u64
}

static HOT_US: AtomicU64 = AtomicU64::new(u64::MAX);

/// `VICTORY_PASSES_HOT` (read here; microseconds, `0` by default: off, as
/// before): while a submission is prepared ([`hot`], from its start to its
/// end) the helpers are woken at its start, and an idle one waits awake for
/// the next pass instead of sleeping, up to this long after the last work
/// or the start, giving way to other threads of its core now and then
/// (`yield_now`). A pass then finds them awake, and the waking at the start
/// overlaps the submission's asking and planning. Only when work starts
/// changes, not what is done nor by whom it may be done.
///
/// Measured in the title with `1` (the helpers woken at each submission's
/// start, back asleep soon after; RTX 4090, Ryzen 9 7950X3D, DLSS Quality,
/// the walking route through the first boat mission at the 30 fps cap): the
/// longest frame walking went from 525 to 145 ms, 29.1 to 29.3 fps. Longer
/// values keep cores spinning: in `wide_tests::pass_overhead` 2000 (with the
/// submitting thread also waiting awake at the join) cut a pass's cost
/// beyond its work from 18 to 3 us on an idle machine, but with more
/// threads busy than cores (40 on 32) it grew from 28 to 119 us, the
/// spinning helpers taking the cores the submitting thread and the title
/// need.
pub(crate) fn passes_hot_us() -> u64 {
    let v = HOT_US.load(Ordering::Relaxed);
    if v != u64::MAX {
        return v;
    }
    let v = std::env::var("VICTORY_PASSES_HOT").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    HOT_US.store(v, Ordering::Relaxed);
    v
}

/// Tests and benchmarks: [`passes_hot_us`] (`None`: as the environment
/// says).
#[cfg(test)]
pub(crate) fn set_passes_hot(hot: Option<u64>) {
    HOT_US.store(hot.unwrap_or(u64::MAX), Ordering::Relaxed);
}

/// While held, the helpers of [`wide`] are kept awake ([`passes_hot_us`]).
pub(crate) struct Hot(bool);

/// Keeps the helpers awake for a while ([`passes_hot_us`]): taken where a
/// submission's preparing begins, dropped where it ends.
pub(crate) fn hot() -> Hot {
    if passes_hot_us() == 0 {
        return Hot(false);
    }
    let workers = workers();
    workers.busy_at.store(now_us(), Ordering::Relaxed);
    if workers.hot.fetch_add(1, Ordering::AcqRel) == 0 {
        // Woken now, they are awake when the first pass comes.
        let _queue = workers.queue.lock().unwrap_or_else(|e| e.into_inner());
        workers.more.notify_all();
    }
    Hot(true)
}

impl Drop for Hot {
    fn drop(&mut self) {
        if self.0 {
            workers().hot.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// With [`hot`]: whether an idle helper is to stay awake.
fn stay_awake(workers: &Workers) -> bool {
    let most = passes_hot_us();
    most != 0
        && workers.hot.load(Ordering::Acquire) > 0
        && now_us().saturating_sub(workers.busy_at.load(Ordering::Relaxed)) < most
}

/// Waits awake until `there` says so, `VICTORY_WIDE_SPIN` microseconds at
/// most (0, the default: not at all): asleep, a thread is woken in 50 us and
/// more, 95 times a frame.
fn spin(there: impl Fn() -> bool) {
    static MOST: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let most = *MOST.get_or_init(|| std::env::var("VICTORY_WIDE_SPIN").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0));
    spin_for(most, there);
}

/// Waits awake until `there` says so, `most` microseconds at most (0: not at
/// all).
pub(crate) fn spin_for(most: u64, there: impl Fn() -> bool) {
    if most == 0 {
        return;
    }
    let began = std::time::Instant::now();
    while !there() && (began.elapsed().as_micros() as u64) < most {
        for _ in 0..16 {
            std::hint::spin_loop();
        }
    }
}

/// `VICTORY_WAIT_SPIN=<microseconds>` (0, the default: not at all): how long
/// the thread that spread work over helpers ([`wide`], `crate::land`'s
/// pools) waits awake for the last of it before it sleeps.
///
/// Why: that thread is the one a frame waits for (the submitting thread, 50
/// to 54 ms of a 57 ms frame in session 2026-11-28 00:45). It does its own
/// share, and then sleeps until a helper is done with its last piece, which
/// is microseconds away more often than not; woken, it is not running for 50
/// us and more (2 to 4 ms a frame of "woken, not running yet" on the frame's
/// chain, timeline of 2026-11-27). `VICTORY_WIDE_SPIN` keeps the helpers awake
/// too, after every job, on cores the title's threads want; this is the one
/// waiting thread, for a bounded time, and only while helpers are at work.
pub(crate) fn wait_spin() -> u64 {
    static MOST: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *MOST.get_or_init(|| {
        let most = std::env::var("VICTORY_WAIT_SPIN").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0u64).min(2000);
        if most > 0 {
            tracing::info!(
                micros = most,
                "the thread that spreads work over helpers waits awake for the last of it (VICTORY_WAIT_SPIN)"
            );
        }
        most
    })
}

/// How many threads are kept for [`wide`]: three eighths of the logical processors, 2 to 8
/// (`VICTORY_WIDE_THREADS=<n>`, 1 to 32, in its place). A quarter of them, 2 to 6, until
/// 2026-11-27: on 16 logical processors 4 threads; with 8, the opening's cutscenes had 13
/// seconds of 256 at 40 ms a frame or more in place of 28, and the stretch in which a scene
/// streams in 38.9 ms a frame in place of 41.6 (runs v5q, v6q; gameplay not measured, the
/// title's own threads want processors there, hence 6 of 16).
fn wide_threads() -> usize {
    static ASKED: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    let asked = *ASKED.get_or_init(|| {
        let n = std::env::var("VICTORY_WIDE_THREADS").ok()?.trim().parse::<usize>().ok()?.clamp(1, 32);
        tracing::info!(n, "threads kept for refreshes on several threads (VICTORY_WIDE_THREADS)");
        Some(n)
    });
    asked.unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get() * 3 / 8).clamp(2, 8))
}

fn run_scoped_helper(workers: &Workers, work: ScopedWork, len: usize, grain: usize, chunks: usize) {
    workers.busy_at.store(now_us(), Ordering::Relaxed);
    let _working = crate::timeline::span("a scoped job for another thread");
    let mut panicked = false;
    loop {
        let prev = workers.scoped_rem.fetch_sub(1, Ordering::Relaxed);
        if prev <= 0 {
            break;
        }
        let chunk_idx = chunks - prev as usize;
        let lo = chunk_idx * grain;
        let hi = (lo + grain).min(len);
        // SAFETY: counted in `scoped_running`, so `wide_each_scoped` has not returned.
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe { (*work.0)(lo, hi) }));
        if ran.is_err() {
            panicked = true;
            break;
        }
    }
    workers.busy_at.store(now_us(), Ordering::Relaxed);
    if panicked {
        let mut q = workers.queue.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = q.scoped.as_mut() {
            s.panicked = true;
        }
    }
    if workers.scoped_running.fetch_sub(1, Ordering::AcqRel) == 1 {
        let q = workers.queue.lock().unwrap_or_else(|e| e.into_inner());
        if q.scoped_waiting {
            workers.idle.notify_all();
        }
    }
}

fn workers() -> &'static Workers {
    static WORKERS: std::sync::OnceLock<Workers> = std::sync::OnceLock::new();
    static STARTED: std::sync::Once = std::sync::Once::new();
    let workers = WORKERS.get_or_init(|| Workers {
        queue: Mutex::new(WorkQueue {
            jobs: std::collections::VecDeque::new(),
            scoped: None,
            scoped_waiting: false,
        }),
        more: std::sync::Condvar::new(),
        idle: std::sync::Condvar::new(),
        there: std::sync::atomic::AtomicUsize::new(0),
        scoped_rem: std::sync::atomic::AtomicIsize::new(0),
        scoped_running: AtomicUsize::new(0),
        hot: AtomicUsize::new(0),
        busy_at: AtomicU64::new(0),
    });
    STARTED.call_once(|| {
        for i in 0..wide_threads() {
            let _ = std::thread::Builder::new().name(format!("victory-wide-{i}")).spawn(move || {
                crate::cores::keep_helper_on_fast_cores("victory-wide");
                let mut priority = crate::cores::Priority::new();
                let workers = WORKERS.get().expect("made above");
                enum Pick {
                    Job(Job),
                    Scoped(ScopedWork, usize, usize, usize),
                }
                loop {
                    priority.keep();
                    let pick = 'found: loop {
                        // A little while awake first: the next work comes
                        // within microseconds more often than not.
                        spin(|| workers.there.load(Ordering::Acquire) > 0 || workers.scoped_rem.load(Ordering::Acquire) > 0);
                        // While a submission is prepared: awake until work
                        // comes (`passes_hot_us`).
                        let mut turns = 0u32;
                        while workers.there.load(Ordering::Acquire) == 0
                            && workers.scoped_rem.load(Ordering::Acquire) <= 0
                            && stay_awake(workers)
                        {
                            for _ in 0..32 {
                                std::hint::spin_loop();
                            }
                            turns = turns.wrapping_add(1);
                            if turns.is_multiple_of(16) {
                                std::thread::yield_now();
                            }
                        }
                        let mut q = workers.queue.lock().unwrap_or_else(|e| e.into_inner());
                        loop {
                            if let Some(ref s) = q.scoped
                                && workers.scoped_rem.load(Ordering::Relaxed) > 0
                            {
                                let pick = Pick::Scoped(s.work, s.len, s.grain, s.chunks);
                                workers.scoped_running.fetch_add(1, Ordering::AcqRel);
                                break 'found pick;
                            }
                            if let Some(job) = q.jobs.pop_front() {
                                workers.there.fetch_sub(1, Ordering::AcqRel);
                                break 'found Pick::Job(job);
                            }
                            if stay_awake(workers) {
                                break;
                            }
                            q = workers.more.wait(q).unwrap_or_else(|e| e.into_inner());
                        }
                    };
                    match pick {
                        Pick::Scoped(work, len, grain, chunks) => run_scoped_helper(workers, work, len, grain, chunks),
                        Pick::Job(job) => {
                            workers.busy_at.store(now_us(), Ordering::Relaxed);
                            let _working = crate::timeline::span("a job for another thread");
                            job();
                            workers.busy_at.store(now_us(), Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });
    workers
}

/// Runs `jobs` on the kept threads and on this one, and returns when all
/// of them are done. The jobs copy and compare memory; they do not panic.
fn wide(jobs: Vec<Job>) {
    if jobs.len() < 2 {
        for job in jobs {
            job();
        }
        return;
    }
    let _wide = crate::timeline::span("work spread over threads");
    drop(Beside(Some(queued(jobs, 1))));
}

/// Jobs left of those [`queued`] put on the kept threads' queue: under the
/// lock, the count waited on, and the same count read without it.
type Left = (Arc<(Mutex<usize>, std::sync::Condvar)>, Arc<std::sync::atomic::AtomicUsize>);

/// Puts `jobs` on the kept threads' queue and wakes them, `here` of them
/// left for this thread to take first.
fn queued(jobs: Vec<Job>, here: usize) -> Left {
    let workers = workers();
    // Helpers woken: one for each job beyond the one this thread takes
    // first, at most all of them. All were woken for every call (4 for 2
    // jobs), and those that found nothing went back to sleep; a helper busy
    // meanwhile looks at the queue before it sleeps again, and this thread
    // takes what nobody took.
    let wake = jobs.len().saturating_sub(here).min(wide_threads());
    let left = Arc::new((Mutex::new(jobs.len()), std::sync::Condvar::new()));
    // Jobs not done yet, for [`wait_spin`]: read without the lock the helpers
    // take when they are done (the count under the lock is the one waited on).
    let undone = Arc::new(std::sync::atomic::AtomicUsize::new(jobs.len()));
    {
        let mut q = workers.queue.lock().unwrap_or_else(|e| e.into_inner());
        for job in jobs {
            let left = left.clone();
            let undone = undone.clone();
            workers.there.fetch_add(1, Ordering::AcqRel);
            q.jobs.push_back(Box::new(move || {
                job();
                undone.fetch_sub(1, Ordering::Release);
                let mut n = left.0.lock().unwrap_or_else(|e| e.into_inner());
                *n -= 1;
                if *n == 0 {
                    left.1.notify_all();
                }
            }));
        }
    }
    if wake >= wide_threads() {
        workers.more.notify_all();
    } else {
        (0..wake).for_each(|_| workers.more.notify_one());
    }
    (left, undone)
}

/// Copies going on on the kept threads while this one does other work.
/// Dropping it waits for them, this thread taking jobs off the queue
/// meanwhile.
pub(crate) struct Beside(Option<Left>);

impl Beside {
    /// Waits for the copies.
    pub(crate) fn join(self) {}
}

impl Drop for Beside {
    fn drop(&mut self) {
        let Some((left, undone)) = self.0.take() else {
            return;
        };
        let workers = workers();
        loop {
            let job = workers.queue.lock().unwrap_or_else(|e| e.into_inner()).jobs.pop_front();
            match job {
                Some(job) => {
                    workers.there.fetch_sub(1, Ordering::AcqRel);
                    job()
                }
                None => break,
            }
        }
        spin_for(wait_spin(), || undone.load(Ordering::Acquire) == 0);
        spin(|| left.0.try_lock().is_ok_and(|n| *n == 0));
        let mut n = left.0.lock().unwrap_or_else(|e| e.into_inner());
        while *n > 0 {
            n = left.1.wait(n).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// `copies` (from, to, bytes: apart) begun on the kept threads; the copies
/// are done when the result is dropped.
pub(crate) fn copy_beside(copies: Vec<(usize, usize, usize)>) -> Beside {
    if copies.is_empty() {
        return Beside(None);
    }
    Beside(Some(queued(copy_jobs(copies, false), 0)))
}

/// [`wide`], for the host's own work on host copies (a submission's
/// refreshes, the merge of what shaders wrote to card copies).
pub(crate) fn wide_run(jobs: Vec<Box<dyn FnOnce() + Send>>) {
    wide(jobs);
}

/// Whether a flush's copies are told they hold nothing new all at once, the
/// write journal read once for all of them ([`nothing_new_all`];
/// `VICTORY_NEW_BATCH=1`, off by default: each on its own, as many on the
/// threads as there are). Each copy is in a flush once, so its own locks are
/// still taken once each, but the journal is not read once a copy.
pub(crate) fn new_batch() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_NEW_BATCH").is_some_and(|v| v == "1"))
}

/// [`Shadow::nothing_new`] of each `(copy, from, to)`, the journal read once
/// ([`new_batch`]).
pub(crate) fn nothing_new_all<'a>(spans: impl Iterator<Item = (&'a Shadow, usize, usize)>) -> Vec<bool> {
    let mut same = Vec::new();
    let mut looks = Vec::new();
    let mut at = Vec::new();
    for (shadow, from, to) in spans {
        match shadow.new_look(from, to) {
            Ok(look) => {
                at.push(same.len());
                looks.push(look);
                same.push(false);
            }
            Err(known) => same.push(known),
        }
    }
    for (&i, (new, look)) in at.iter().zip(crate::watch::nothing_new_all(&looks).into_iter().zip(&looks)) {
        same[i] = new;
        #[cfg(feature = "diagnostics")]
        if new {
            use crate::copystat::{C, add};
            add(C::Checked, (look.1 - look.0) as u64);
            add(C::Unchanged, (look.1 - look.0) as u64);
        }
        #[cfg(not(feature = "diagnostics"))]
        let _ = look;
    }
    same
}

/// Zero-allocation scoped parallel chunked iteration over `0..len` in steps
/// of `grain`, running on the persistent `victory-wide` helpers and this thread.
/// Shares `workers.queue` directly (1 lock on entry, 0 locks on exit for
/// non-last helpers, 0 heap allocations). Falls back inline if nested.
pub(crate) fn wide_each_scoped(len: usize, grain: usize, f: &(dyn Fn(usize, usize) + Sync)) {
    let grain = grain.max(1);
    if len == 0 {
        return;
    }
    if len <= grain || wide_threads() == 0 {
        f(0, len);
        return;
    }
    let workers = workers();
    let _wide = crate::timeline::span("work spread over threads");
    // SAFETY: erased lifetime is strictly bounded by `q.scoped = None` after
    // `scoped_running == 0` below before this function returns or unwinds.
    let work = ScopedWork(unsafe {
        std::mem::transmute::<*const (dyn Fn(usize, usize) + Sync + '_), *const (dyn Fn(usize, usize) + Sync + 'static)>(f)
    });
    let chunks = len.div_ceil(grain);
    let claimed = {
        let mut q = workers.queue.lock().unwrap_or_else(|e| e.into_inner());
        if q.scoped.is_some() {
            false
        } else {
            q.scoped = Some(ScopedTask {
                work,
                len,
                grain,
                chunks,
                panicked: false,
            });
            q.scoped_waiting = false;
            workers.scoped_rem.store(chunks as isize, Ordering::Release);
            true
        }
    };
    if !claimed {
        let mut lo = 0;
        while lo < len {
            let hi = (lo + grain).min(len);
            f(lo, hi);
            lo = hi;
        }
        return;
    }
    let wake = (chunks - 1).min(wide_threads());
    if wake >= wide_threads() {
        workers.more.notify_all();
    } else {
        (0..wake).for_each(|_| workers.more.notify_one());
    }
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        loop {
            let prev = workers.scoped_rem.fetch_sub(1, Ordering::Relaxed);
            if prev <= 0 {
                break;
            }
            let chunk_idx = chunks - prev as usize;
            let lo = chunk_idx * grain;
            f(lo, (lo + grain).min(len));
        }
    }));
    workers.scoped_rem.store(0, Ordering::Release);
    workers.busy_at.store(now_us(), Ordering::Relaxed);
    spin(|| workers.scoped_running.load(Ordering::Acquire) == 0);
    let panicked = {
        let mut q = workers.queue.lock().unwrap_or_else(|e| e.into_inner());
        if workers.scoped_running.load(Ordering::Acquire) > 0 {
            q.scoped_waiting = true;
            while workers.scoped_running.load(Ordering::Acquire) > 0 {
                q = workers.idle.wait(q).unwrap_or_else(|e| e.into_inner());
            }
            q.scoped_waiting = false;
        }
        q.scoped.take().is_some_and(|s| s.panicked)
    };
    if let Err(panic) = ran {
        std::panic::resume_unwind(panic);
    }
    assert!(!panicked, "a scoped wide job panicked");
}

/// Calls `work` with every number under `n`, on the kept threads and on
/// this one, the next number to whichever is free: for thousands of small
/// pieces of work, where a job each ([`wide`]) is mostly the jobs' queue.
#[allow(dead_code)] // kept for wide_each_from and later callers (merged PRs)
pub(crate) fn wide_each(n: usize, work: impl Fn(usize) + Send + Sync + 'static) {
    if n == 0 {
        return;
    }
    if n == 1 {
        work(0);
        return;
    }
    let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let work = Arc::new(work);
    let threads = (wide_threads() + 1).min(n);
    // Claim small chunks per atomic fetch to avoid cross-core cache-line
    // bouncing on `next` when dispatching hundreds/thousands of tiny spans.
    let chunk = (n / (threads * 8)).clamp(1, 16);
    let jobs = (0..threads)
        .map(|_| {
            let (next, work) = (next.clone(), work.clone());
            Box::new(move || {
                loop {
                    let start = next.fetch_add(chunk, Ordering::Relaxed);
                    if start >= n {
                        break;
                    }
                    let end = (start + chunk).min(n);
                    for i in start..end {
                        work(i);
                    }
                }
            }) as Job
        })
        .collect();
    wide(jobs);
}

/// `VICTORY_WIDE_CHUNK=<n>` (1, the default: as before): a submission's
/// refreshes of copies go to the kept threads `n` at a time, and a thread is
/// woken for every `n` of them ([`wide_each_from`]).
///
/// Why: 9,584 refreshes a frame in 38 flushes, 8,438 of them known to copy
/// nothing and 9,086 of them told so on the threads (session 2026-11-28
/// 00:45): each took its number from one counter all the threads share, and
/// a flush of a few small ones woke as many threads as it had pieces.
#[allow(dead_code)]
pub(crate) fn wide_chunk() -> usize {
    static CHUNK: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CHUNK.get_or_init(|| {
        let chunk =
            std::env::var("VICTORY_WIDE_CHUNK").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(1usize).clamp(1, 256);
        if chunk > 1 {
            tracing::info!(chunk, "refreshes of copies go to the kept threads several at a time (VICTORY_WIDE_CHUNK)");
        }
        chunk
    })
}

/// [`wide_each`] for many small pieces behind a few long ones: the numbers
/// under `single` go one at a time (the long pieces: each may be a thread's
/// whole share), the others `chunk` at a time, and no more threads take part
/// than there are such shares. With `chunk` 1 it is [`wide_each`].
#[cfg(test)]
pub(crate) fn wide_each_from(n: usize, single: usize, chunk: usize, work: impl Fn(usize) + Send + Sync + 'static) {
    let (single, chunk) = (single.min(n), chunk.max(1));
    if chunk == 1 {
        return wide_each(n, work);
    }
    let threads = (wide_threads() + 1).min(shares(n, single, chunk));
    if threads < 2 {
        (0..n).for_each(work);
        return;
    }
    let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let work = Arc::new(work);
    let jobs = (0..threads)
        .map(|_| {
            let (next, work) = (next.clone(), work.clone());
            Box::new(move || {
                while let Some((from, to)) = claim(&next, n, single, chunk) {
                    (from..to).for_each(|i| work(i));
                }
            }) as Job
        })
        .collect();
    wide(jobs);
}

/// How many shares [`claim`] cuts `n` numbers into.
#[cfg(test)]
fn shares(n: usize, single: usize, chunk: usize) -> usize {
    let single = single.min(n);
    single + (n - single).div_ceil(chunk.max(1))
}

/// The next numbers under `n` for one thread, counted on in `next`: one while
/// they are under `single`, then up to `chunk`. `None`: all are taken.
#[cfg(test)]
fn claim(next: &std::sync::atomic::AtomicUsize, n: usize, single: usize, chunk: usize) -> Option<(usize, usize)> {
    let mut from = next.load(Ordering::Relaxed);
    loop {
        if from >= n {
            return None;
        }
        let to = if from < single { from + 1 } else { (from + chunk).min(n) };
        match next.compare_exchange_weak(from, to, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Some((from, to)),
            Err(now) => from = now,
        }
    }
}

/// About this many bytes to a piece of work for [`wide`].
const WIDE_JOB: usize = 1 << 20;

/// With [`wide_back`]: the snapshots noted while a submission is prepared
/// (from, to, bytes), taken by [`take_snapshots`].
static SNAPS: Mutex<Vec<(usize, usize, usize)>> = Mutex::new(Vec::new());

/// With [`wide_back`], when a submission's refreshes are done and before
/// its lists go to the card: takes the snapshots [`Shadow::writing`] noted.
/// Nothing to do without the switch.
pub(crate) fn take_snapshots() {
    let snaps = std::mem::take(&mut *SNAPS.lock().unwrap_or_else(|e| e.into_inner()));
    if snaps.is_empty() {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    let stream = crate::asked_for!("VICTORY_RYZEN_PREP") && std::is_x86_feature_detected!("avx");
    #[cfg(not(target_arch = "x86_64"))]
    let stream = false;
    wide(copy_jobs(snaps, stream));
}

/// A snapshot is read back after the GPU submission. Stream its complete
/// cache lines into system memory without first fetching their old contents.
///
/// # Safety
/// AVX must be available. The ranges are valid for `len` and do not overlap.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx")]
unsafe fn stream_snapshot(src: *const u8, dst: *mut u8, len: usize) {
    use std::arch::x86_64::{_mm_sfence, _mm256_loadu_si256, _mm256_stream_si256};
    let head = dst.align_offset(64).min(len);
    // SAFETY: only full aligned lines receive streaming stores. The ordinary
    // copies cover the edges, including any bytes shared with another job's line.
    unsafe {
        std::ptr::copy_nonoverlapping(src, dst, head);
        let mut at = head;
        while len - at >= 128 {
            for offset in [0, 32, 64, 96] {
                let bytes = _mm256_loadu_si256(src.add(at + offset).cast());
                _mm256_stream_si256(dst.add(at + offset).cast(), bytes);
            }
            at += 128;
        }
        std::ptr::copy_nonoverlapping(src.add(at), dst.add(at), len - at);
        // Publish the weakly ordered stores before this worker reports completion.
        _mm_sfence();
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn copy_snapshot_avx2(src: *const u8, dst: *mut u8, len: usize) {
    use std::arch::x86_64::{__m256i, _mm_sfence, _mm256_loadu_si256, _mm256_stream_si256};
    let mut s = src;
    let mut d = dst;
    let mut rem = len;
    let misalign = (d as usize) & 31;
    if misalign != 0 {
        let head = 32 - misalign;
        // SAFETY: `head < 32 <= len` and ranges do not overlap.
        unsafe { std::ptr::copy_nonoverlapping(s, d, head) };
        // SAFETY: advancing within bounds.
        unsafe {
            s = s.add(head);
            d = d.add(head);
        }
        rem -= head;
    }
    while rem >= 128 {
        // SAFETY: `d` is 32-byte aligned and `rem >= 128`.
        unsafe {
            let v0 = _mm256_loadu_si256(s as *const __m256i);
            let v1 = _mm256_loadu_si256(s.add(32) as *const __m256i);
            let v2 = _mm256_loadu_si256(s.add(64) as *const __m256i);
            let v3 = _mm256_loadu_si256(s.add(96) as *const __m256i);
            _mm256_stream_si256(d as *mut __m256i, v0);
            _mm256_stream_si256(d.add(32) as *mut __m256i, v1);
            _mm256_stream_si256(d.add(64) as *mut __m256i, v2);
            _mm256_stream_si256(d.add(96) as *mut __m256i, v3);
            s = s.add(128);
            d = d.add(128);
        }
        rem -= 128;
    }
    if rem > 0 {
        // SAFETY: remaining tail within bounds.
        unsafe { std::ptr::copy_nonoverlapping(s, d, rem) };
    }
    // SAFETY: ensure non-temporal stores are globally visible before job returns.
    _mm_sfence();
}

/// Copies `len` bytes from `src` to `dst`, using AVX2 non-temporal stores
/// (`VMOVNTDQ`) for large ranges (>= 64 KiB) so snapshot writes do not pollute
/// L2/L3 cache or incur read-for-ownership DRAM traffic.
///
/// # Safety
/// `src` and `dst` must be valid for `len` bytes and must not overlap.
#[inline]
unsafe fn copy_snapshot(src: *const u8, dst: *mut u8, len: usize) {
    #[cfg(target_arch = "x86_64")]
    if len >= 64 * 1024 && std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: AVX2 support verified at runtime; caller guarantees valid non-overlapping ranges.
        unsafe { copy_snapshot_avx2(src, dst, len) };
        return;
    }
    // SAFETY: caller guarantees valid non-overlapping `src` and `dst`.
    unsafe { std::ptr::copy_nonoverlapping(src, dst, len) };
}

/// [`take_snapshots`] begun on the kept threads: the snapshots noted so far
/// are taken by the time the result is dropped. Snapshots noted after this
/// call are the next call's.
pub(crate) fn snapshots_beside() -> Beside {
    copy_beside(std::mem::take(&mut *SNAPS.lock().unwrap_or_else(|e| e.into_inner())))
}

/// `copies` (from, to, bytes) as pieces of work of about [`WIDE_JOB`]
/// bytes each: long ones cut, short ones together.
fn copy_jobs(copies: Vec<(usize, usize, usize)>, stream: bool) -> Vec<Job> {
    // A small submission's mapping and snapshot can both stay in cache.
    // On a 3700X ordinary copies won up to 8 MiB, streaming from 10 MiB.
    let stream = stream && copies.iter().map(|c| c.2).sum::<usize>() >= 10 << 20;
    let mut jobs: Vec<Job> = Vec::new();
    let mut group: Vec<(usize, usize, usize)> = Vec::new();
    let mut bytes = 0;
    let flush = |group: &mut Vec<(usize, usize, usize)>, jobs: &mut Vec<Job>| {
        let group = std::mem::take(group);
        if !group.is_empty() {
            jobs.push(Box::new(move || {
                for (src, dst, len) in group {
                    // Small ranges are often reused from cache. Leave them
                    // on the native copy path, as well as non-snapshot copies.
                    #[cfg(target_arch = "x86_64")]
                    if stream && len >= 64 << 10 {
                        // SAFETY: take_snapshots checked AVX, and these are
                        // disjoint ranges of the mapping and its snapshot.
                        unsafe { stream_snapshot(src as *const u8, dst as *mut u8, len) };
                        continue;
                    }
                    // SAFETY: the caller's ranges: a host copy's mapping and
                    // its snapshot, which do not overlap.
                    unsafe { copy_snapshot(src as *const u8, dst as *mut u8, len) };
                }
            }));
        }
    };
    for (src, dst, len) in copies {
        let mut at = 0;
        while at < len {
            let n = (WIDE_JOB - bytes).min(len - at);
            group.push((src + at, dst + at, n));
            at += n;
            bytes += n;
            if bytes >= WIDE_JOB {
                flush(&mut group, &mut jobs);
                bytes = 0;
            }
        }
    }
    flush(&mut group, &mut jobs);
    jobs
}

/// With [`wide_back`]: for each of `work` (a copy not in the card's memory
/// and a range `[address, end)` its shaders may have written, declared and
/// not yet done), the 64 KiB pieces that differ from the snapshot, as
/// [`Shadow::copy_back_with`] takes them; found on several threads.
pub(crate) fn find_all(work: &[(Arc<Shadow>, usize, usize)]) -> Vec<Vec<(usize, usize)>> {
    let scans = work
        .iter()
        .map(|(shadow, address, end)| {
            let (from, to) = shadow.inside(*address, end.saturating_sub(*address));
            // The snapshot's memory stays until the range is done with
            // (`copy_back_done`), which comes after this.
            match shadow.before.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                Some(before) => (shadow.data as usize, before.as_ptr() as usize, shadow.start as usize, from, to),
                None => (0, 0, 0, 0, 0),
            }
        })
        .collect();
    find_pieces(scans)
}

/// For each of `scans` (where a copy's bytes are, where its snapshot's
/// are, the title address the copy starts at, offsets from and to): the
/// 64 KiB pieces (cut at multiples of 64 KiB of title memory, as
/// [`Shadow::differing`] cuts them) of `[from, to)` whose bytes differ, as
/// (offset, bytes) in order. On several threads ([`wide`]), in pieces of
/// work of about [`WIDE_JOB`] bytes that hold whole pieces.
fn find_pieces(scans: Vec<(usize, usize, usize, usize, usize)>) -> Vec<Vec<(usize, usize)>> {
    // What a job finds: (which scan, its place among that scan's jobs, the
    // pieces).
    type Found = Vec<(usize, usize, Vec<(usize, usize)>)>;
    // A job's part of a scan: the scan, then which and place.
    type Part = (usize, usize, usize, usize, usize, usize, usize);
    let found: Arc<Mutex<Found>> = Arc::default();
    let mut jobs: Vec<Job> = Vec::new();
    let mut group: Vec<Part> = Vec::new();
    let mut bytes = 0;
    let flush = |group: &mut Vec<Part>, jobs: &mut Vec<Job>| {
        let group = std::mem::take(group);
        if group.is_empty() {
            return;
        }
        let found = found.clone();
        jobs.push(Box::new(move || {
            let mut mine: Found = Vec::with_capacity(group.len());
            for (data, before, start, from, to, which, place) in group {
                let mut pieces = Vec::new();
                let mut at = from;
                while at < to {
                    let n = (PIECE - (start + at) % PIECE).min(to - at);
                    // SAFETY: inside the copy's mapping and its snapshot
                    // (which holds the copy's bytes at the copy's offsets);
                    // nothing writes either while a submission's results
                    // are compared.
                    let (now, old) = unsafe {
                        (
                            std::slice::from_raw_parts((data + at) as *const u8, n),
                            std::slice::from_raw_parts((before + at) as *const u8, n),
                        )
                    };
                    if now != old {
                        pieces.push((at, n));
                    }
                    at += n;
                }
                mine.push((which, place, pieces));
            }
            found.lock().unwrap_or_else(|e| e.into_inner()).extend(mine);
        }));
    };
    let count = scans.len();
    for (which, (data, before, start, from, to)) in scans.into_iter().enumerate() {
        let (mut at, mut place) = (from, 0);
        while at < to {
            // Cut where pieces end, so that every job sees whole pieces.
            let room = (WIDE_JOB - bytes).max(PIECE);
            let mut next = (at + room).min(to);
            if next < to {
                next -= (start + next) % PIECE;
                if next <= at {
                    next = (at + PIECE - (start + at) % PIECE).min(to);
                }
            }
            group.push((data, before, start, at, next, which, place));
            bytes += next - at;
            place += 1;
            at = next;
            if bytes >= WIDE_JOB {
                flush(&mut group, &mut jobs);
                bytes = 0;
            }
        }
    }
    flush(&mut group, &mut jobs);
    wide(jobs);
    let mut found = std::mem::take(&mut *found.lock().unwrap_or_else(|e| e.into_inner()));
    found.sort_unstable_by_key(|f| (f.0, f.1));
    let mut out = vec![Vec::new(); count];
    for (which, _, pieces) in found {
        out[which].extend(pieces);
    }
    out
}

/// Since the last frame-rate line, of the shader-written ranges looked for
/// on the CPU (copies not in the card's memory): bytes snapshotted in
/// windows outside buffers and in title buffers' copies; bytes compared in
/// windows, in buffers' copies, and of those in copies of 1 MiB or more;
/// ranges compared in windows and in buffers' copies.
static BACK_CLASS: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];

/// For the frame-rate line: where the CPU's search for shader writes goes
/// (per frame). A copy of a title buffer can go to the card's memory,
/// where the card does the search (`VICTORY_CARD_BUFFERS_MIN_MB`); a
/// window outside buffers cannot as the code stands.
pub(crate) fn back_line(frames: f64) {
    let c: Vec<f64> = BACK_CLASS.iter().map(|c| c.swap(0, Ordering::Relaxed) as f64 / frames).collect();
    if c.iter().all(|&v| v == 0.0) {
        return;
    }
    let mb = |v: f64| v / (1 << 20) as f64;
    tracing::info!(
        "shader writes looked for on the CPU per frame: {:.1} MB compared in {:.0} ranges of windows outside buffers ({:.1} MB \
         snapshotted), {:.1} MB in {:.0} ranges of title buffers' copies ({:.1} MB snapshotted), of them {:.1} MB in copies \
         of 1 MiB or more (VICTORY_CARD_BUFFERS_MIN_MB=1 would have the card look there)",
        mb(c[2]),
        c[5],
        mb(c[0]),
        mb(c[3]),
        c[6],
        mb(c[1]),
        mb(c[4]),
    );
}

#[cfg(test)]
mod wide_tests {
    use super::{Job, PIECE, WIDE_JOB, copy_jobs, find_pieces, wide};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn streaming_snapshot_preserves_unaligned_edges_and_surrounding_bytes() {
        if !std::is_x86_feature_detected!("avx") {
            return;
        }
        let len = (64 << 10) + 37;
        let src: Vec<u8> = (0..len + 64).map(|i| (i % 251) as u8).collect();
        for offset in [0, 1, 31, 32, 63] {
            let mut dst = vec![0xee; len + 128];
            // SAFETY: AVX is available, and the disjoint slices are valid for len bytes.
            unsafe { super::stream_snapshot(src[3..].as_ptr(), dst[offset..].as_mut_ptr(), len) };
            assert_eq!(&dst[offset..offset + len], &src[3..3 + len]);
            assert!(dst[..offset].iter().chain(&dst[offset + len..]).all(|&b| b == 0xee));
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    #[ignore = "benchmark"]
    fn bench_ryzen_snapshot_jobs() {
        if !std::is_x86_feature_detected!("avx") {
            return;
        }
        const SEGMENT: usize = 1 << 20;
        let src = vec![0x5a_u8; 144 * SEGMENT];
        let mut dst = vec![0xa5_u8; src.len()];
        let from = src.as_ptr() as usize;
        let to = dst.as_mut_ptr() as usize;
        let ranges: Vec<_> = (0..src.len()).step_by(SEGMENT).map(|i| (from + i, to + i, SEGMENT)).collect();
        let mut samples = [Vec::new(), Vec::new()];
        for round in 0..12 {
            for mode in [round % 2, 1 - round % 2] {
                let copies = ranges.clone();
                let start = std::time::Instant::now();
                wide(copy_jobs(copies, mode == 1));
                if round > 0 {
                    samples[mode].push(start.elapsed());
                }
                std::hint::black_box(&dst);
            }
        }
        assert_eq!(src, dst);
        for (label, mut times) in ["ordinary", "streaming"].into_iter().zip(samples) {
            times.sort_unstable();
            eprintln!("{label}: {:?} per 144 MiB batch (median)", times[times.len() / 2]);
        }
    }

    /// Waits awake `us` microseconds.
    fn busy(us: u64) {
        let began = std::time::Instant::now();
        while (began.elapsed().as_micros() as u64) < us {
            std::hint::spin_loop();
        }
    }

    #[test]
    fn wide_each_scoped_visits_every_index_once_and_handles_nesting() {
        for &(len, grain) in &[(0, 1), (1, 1), (7, 8), (64, 1), (1000, 8), (1003, 13)] {
            let hits: Vec<AtomicUsize> = (0..len).map(|_| AtomicUsize::new(0)).collect();
            super::wide_each_scoped(len, grain, &|lo, hi| {
                for slot in &hits[lo..hi] {
                    slot.fetch_add(1, Ordering::Relaxed);
                }
            });
            for (i, slot) in hits.iter().enumerate() {
                assert_eq!(slot.load(Ordering::Relaxed), 1, "len={len} grain={grain} index={i}");
            }
        }
        // Nested call inside an active scoped batch must fall back inline without deadlocking.
        let total = AtomicUsize::new(0);
        super::wide_each_scoped(32, 4, &|lo, hi| {
            super::wide_each_scoped(hi - lo, 2, &|a, b| {
                total.fetch_add(b - a, Ordering::Relaxed);
            });
        });
        assert_eq!(total.load(Ordering::Relaxed), 32);
    }

    /// What a pass costs beyond its work (`VICTORY_PASSES_HOT`): passes of
    /// as many pieces as there are threads, each 20 us of work, with 300 us
    /// of the submitting thread's own work between them (as between a
    /// submission's passes), as before (the helpers asleep between passes)
    /// and with the helpers kept awake. Run with `cargo test --release -p
    /// victory-gpu -- --ignored --nocapture pass_overhead`.
    #[test]
    #[ignore = "benchmark"]
    fn pass_overhead() {
        const WORK: u64 = 20;
        const PASSES: usize = 400;
        let pieces = super::wide_threads() + 1;
        // `VICTORY_BENCH_LOAD=n`: n threads busy beside, as the title's are.
        let load: usize = std::env::var("VICTORY_BENCH_LOAD").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let busy_threads: Vec<_> = (0..load)
            .map(|_| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let mut x = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        for i in 0..10_000u64 {
                            x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(i));
                        }
                    }
                })
            })
            .collect();
        for (name, hot) in [("as before", 0), ("helpers hot", 2000)] {
            super::set_passes_hot(Some(hot));
            let _hot = super::hot();
            let mut took: Vec<f64> = Vec::with_capacity(PASSES);
            for _ in 0..PASSES {
                busy(300);
                let began = std::time::Instant::now();
                super::wide_each(pieces, |_| busy(WORK));
                took.push(began.elapsed().as_secs_f64() * 1e6 - WORK as f64);
            }
            took.sort_by(f64::total_cmp);
            let mean = took.iter().sum::<f64>() / PASSES as f64;
            println!(
                "{name} ({load} threads busy beside): {pieces} pieces of {WORK} us on {} threads and this one: beyond the work \
                 {mean:.1} us a pass in the mean, median {:.1}, p90 {:.1}; for 24 passes {:.2} ms",
                super::wide_threads(),
                took[PASSES / 2],
                took[PASSES * 9 / 10],
                mean * 24.0 / 1000.0
            );
        }
        super::set_passes_hot(None);
        stop.store(true, Ordering::Relaxed);
        busy_threads.into_iter().for_each(|t| t.join().unwrap());
    }

    /// With the helpers kept awake ([`super::hot`]), every job still runs
    /// once, and `wide` returns only when all have.
    #[test]
    fn hot_helpers_run_every_job() {
        super::set_passes_hot(Some(2000));
        let hot = super::hot();
        for n in [2usize, 3, 7, 40, 1000] {
            let done = Arc::new(AtomicUsize::new(0));
            let seen = done.clone();
            super::wide_each(n, move |_| {
                seen.fetch_add(1, Ordering::Relaxed);
            });
            assert_eq!(done.load(Ordering::Relaxed), n);
        }
        drop(hot);
        super::set_passes_hot(None);
    }

    /// Every job runs once, however many there are, and `wide` returns
    /// only when all have.
    #[test]
    fn all_jobs_run_before_wide_returns() {
        for n in [0usize, 1, 2, 7, 300] {
            let ran = Arc::new(AtomicUsize::new(0));
            let jobs: Vec<Job> = (0..n)
                .map(|i| {
                    let ran = ran.clone();
                    Box::new(move || {
                        ran.fetch_add(i + 1, Ordering::Relaxed);
                    }) as Job
                })
                .collect();
            wide(jobs);
            assert_eq!(ran.load(Ordering::Relaxed), n * (n + 1) / 2, "{n} jobs");
        }
    }

    /// Copies cut into jobs copy every byte once: long ones, short ones
    /// and empty ones.
    #[test]
    fn copies_cut_into_jobs_copy_the_same_bytes() {
        let len = 3 * WIDE_JOB + 12345;
        let src: Vec<u8> = (0..len).map(|i| (i * 31 + i / 977) as u8).collect();
        let mut dst = vec![0u8; len];
        let (s, d) = (src.as_ptr() as usize, dst.as_mut_ptr() as usize);
        // Ranges of the buffer, each to the same offsets of the other.
        let cuts = [0, 1, 1, 4096, 70_000, WIDE_JOB + 3, 2 * WIDE_JOB + 3, 2 * WIDE_JOB + 9, len];
        let copies: Vec<(usize, usize, usize)> = cuts.windows(2).map(|w| (s + w[0], d + w[0], w[1] - w[0])).collect();
        let jobs = copy_jobs(copies, false);
        assert!(jobs.len() >= 3);
        wide(jobs);
        assert!(src == dst);
    }

    /// The pieces found on several threads are the ones a walk piece by
    /// piece finds, for copies that start anywhere in a 64 KiB piece of
    /// title memory and ranges that start and end anywhere.
    #[test]
    fn pieces_found_wide_are_those_found_one_by_one() {
        let len = 5 * WIDE_JOB / 2 + 777;
        let old: Vec<u8> = (0..len).map(|i| (i * 7 + i / 513) as u8).collect();
        let mut now = old.clone();
        // Changes: single bytes at piece edges, a run across two pieces,
        // the last byte, and nothing in between.
        for at in [0usize, 1, PIECE - 1, PIECE, 3 * PIECE + 5, WIDE_JOB - 1, WIDE_JOB, WIDE_JOB + PIECE / 2, 2 * WIDE_JOB + 9, len - 1] {
            now[at] ^= 0x5a;
        }
        for byte in &mut now[9 * PIECE - 40..9 * PIECE + 40] {
            *byte ^= 0x01;
        }
        let (data, before) = (now.as_ptr() as usize, old.as_ptr() as usize);
        let mut scans = Vec::new();
        let mut wanted = Vec::new();
        for start in [0usize, 4096, PIECE - 16, 0xd_b790_df00] {
            for (from, to) in [(0, len), (0, 1), (1, 2), (PIECE - 1, PIECE + 1), (3 * PIECE, 3 * PIECE), (12345, len - 1), (WIDE_JOB - 3, 2 * WIDE_JOB + 10)] {
                scans.push((data, before, start, from, to));
                let mut pieces = Vec::new();
                let mut at = from;
                while at < to {
                    let n = (PIECE - (start + at) % PIECE).min(to - at);
                    if now[at..at + n] != old[at..at + n] {
                        pieces.push((at, n));
                    }
                    at += n;
                }
                wanted.push(pieces);
            }
        }
        // A scan of nothing (a range whose snapshot is gone).
        scans.push((0, 0, 0, 0, 0));
        wanted.push(Vec::new());
        assert_eq!(find_pieces(scans), wanted);
    }
}

/// What [`Shadow::copy_back`] does with a piece that differs from the
/// snapshot: `host` is the copy's bytes there, `old` the snapshot's. From
/// the first byte that differs to the last, title memory is read into
/// `title` (scratch, sized to that stretch) by `read` (the stretch's offset
/// in the piece, where to), the GPU's bytes are put in and `host` takes the
/// result. The stretch's offset in the piece and its length if that changed
/// title memory; none if nothing differs or title memory is not there.
/// `runs` takes the runs of the stretch (offsets into `title`, lengths)
/// whose bytes are the GPU's and differ from the title's as read: only
/// those are to be written, so a title write that lands between the read
/// and the write elsewhere in the stretch stays (upstream VIctory #2009).
/// `mask` is scratch.
fn back_piece(
    host: &mut [u8],
    old: &[u8],
    title: &mut Vec<u8>,
    mask: &mut Vec<u8>,
    runs: &mut Vec<(usize, usize)>,
    read: impl FnOnce(usize, &mut [u8]) -> bool,
) -> Option<(usize, usize)> {
    runs.clear();
    // From the first byte that differs to the last: title memory is read
    // and written there only (a shader that sets a few words of a piece
    // cost a read, a walk and a write of all 64 KiB of it).
    let first = first_difference(host, old)?;
    let last = last_difference(host, old).unwrap_or(first);
    let n = last + 1 - first;
    let (host, old) = (&mut host[first..=last], &old[first..=last]);
    title.clear();
    title.resize(n, 0);
    if !read(first, title) {
        return None;
    }
    // Title memory with the GPU's bytes put in; the copy takes the title's
    // bytes in turn.
    // Without a branch, so the loop runs many bytes at a time: the GPU's
    // byte where the copy's byte is not what it was before the submission
    // and the title left its byte as it was, else the title's. (With the
    // two searches above this was 44 ms a frame for 970 pieces.)
    // Where the shader and the title both changed a byte while the GPU ran,
    // the title's stays: the shader computed its byte from the copy's older
    // data (one cleared a bit of a record the title had already replaced,
    // and copying it back broke the title's object: an access violation
    // through 0xffffffff00000000; PalmVIDev e0b70476, VIctory f39c6c2).
    mask.clear();
    mask.resize(n, 0);
    let mut differs = 0u8;
    for (((t, h), o), m) in title.iter_mut().zip(host.iter_mut()).zip(old).zip(mask.iter_mut()) {
        let gpu = if (*h != *o) & (*t == *o) { 0xffu8 } else { 0 };
        let merged = (*t & !gpu) | (*h & gpu);
        *m = merged ^ *t;
        differs |= *m;
        *t = merged;
        *h = merged;
    }
    if differs == 0 {
        return None;
    }
    let mut i = 0;
    while i < n {
        while i < n && mask[i] == 0 {
            i += 1;
        }
        let start = i;
        while i < n && mask[i] != 0 {
            i += 1;
        }
        if i > start {
            runs.push((start, i - start));
        }
    }
    Some((first, n))
}

/// Since the last frame-rate line, of [`Shadow::merge_under_writes`]: pages
/// compared, changed runs put in, and their bytes.
static MERGED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Why [`Shadow::merge_under_writes`] last left the caller to wait.
static STALE_WHY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn note_stale(why: usize) {
    STALE_WHY.store(why, Ordering::Relaxed);
}

/// [`STALE_WHY`] in words (diagnostics).
#[cfg(feature = "diagnostics")]
pub(crate) fn stale_why() -> &'static str {
    const WHY: [&str; 4] = [
        "the memory is not watched",
        "the journal does not say what was written",
        "more changed runs than a submission sends up",
        "no snapshot",
    ];
    WHY[STALE_WHY.load(Ordering::Relaxed).min(3)]
}

/// [`MERGED`], taken.
pub(crate) fn merged_stats() -> [u64; 3] {
    [0, 1, 2].map(|i| MERGED[i].swap(0, Ordering::Relaxed))
}

/// The runs of bytes where `now` differs from `was` (of one length), as
/// (offset, bytes) in order: every differing byte is in a run and no equal
/// byte is.
fn changed_runs(now: &[u8], was: &[u8]) -> Vec<(usize, usize)> {
    let n = now.len().min(was.len());
    let mut runs = Vec::new();
    let mut i = 0;
    while i < n {
        // Equal bytes, many at a time while they last (a page looked at
        // under a flight's writes hardly ever differs at all).
        while i + 512 <= n && now[i..i + 512] == was[i..i + 512] {
            i += 512;
        }
        while i + 8 <= n && now[i..i + 8] == was[i..i + 8] {
            i += 8;
        }
        while i < n && now[i] == was[i] {
            i += 1;
        }
        if i >= n {
            break;
        }
        let first = i;
        while i < n && now[i] != was[i] {
            i += 1;
        }
        runs.push((first, i - first));
    }
    runs
}

/// The kernel's page.
const KERNEL_PAGE: usize = 4096;

/// Whether a refresh looks if what counts as written is only what a landing
/// put there, and then sends nothing of it up (`VICTORY_LAND_ECHO=0`: it copies
/// and sends it, as before).
///
/// What shaders wrote comes down, goes into title memory and into the CPU's
/// side of the copy alike. In memory the kernel watches that is a write like
/// any other (it cannot be told as the guards' blocks can, `crate::land`), and
/// the next refresh of it copied the pages and sent them up again: in the dorm
/// 14.4 MB a frame of one copy of 90 MB whose 263 pieces were all fetched and
/// all sent, 28 of 72 MB over the bus in all (run submit-2). Only pages a
/// landing was noted in are compared, 4 KiB at a time: a page that is not the
/// same goes up whole, as before, and so does every other.
fn land_echo() -> bool {
    crate::toggled!("VICTORY_LAND_ECHO")
}

/// Whether a copy remembers more of the ranges it took whole than the last
/// one and the longest (`ranged`): a slot each in a small table of its own,
/// picked by the hash of the range's ends ([`memo_slot`]), so that a range
/// asked for again in the next submission, or the next frame, is known as
/// taken whole although other ranges of the copy were taken in between
/// (`VICTORY_RANGE_MEMO=0`: the two slots alone, as before).
///
/// Why: in the drive of 2026-11-30 (d.log) the frame line read "copies 23.3
/// ms 82.8 MB" a frame while the copies in the card's memory sent up only
/// 17.0 MB a frame of what was copied: some 60 MB a frame were read from
/// title memory (through the soft views' pages, "326487 reads of the GPU
/// side served from the pages (17239 MB)" in 10 s, 1.7 GB/s), compared, and
/// found as they were. The refreshes were 10,687 a frame in 33 flushes,
/// 8,959 known to copy nothing and 1,727 that copied, some 48 KB each. That
/// is what a page of 64 KiB that no refresh holds whole does: `copied`
/// notes a page only when a refresh holds all of it (a page held in part
/// "stays stale for the rest"), so a page of one of the title's big buffers
/// (the 174 MB heap, the vertex and constant pools) whose draws each read a
/// few KB of it is never noted, stays at 0 in `copied`, and `taken == 0`
/// copies it again at every refresh, written or not, unless the range is
/// one of the two `ranged` slots. With hundreds of ranges of a copy in a
/// submission those two slots are taken by others long before the same
/// range is asked for again by the next submission (19 a frame here): each
/// such range was read again at every one, the same bytes up to 19 times a
/// frame.
///
/// The memo says what the slots say, with the same proof: the range was
/// taken whole after that asking, and a page of it written since (an
/// asking's note above it) is copied again as before. Nothing takes a
/// copy's notes back (`copied` is only ever raised), so a note that lives
/// long is as good as one that lives short; a slot taken by another range
/// only forgets, which copies as before. Its slot is read and written under
/// `ranged`'s lock and SeqLock, three words more for each look.
fn range_memo() -> bool {
    crate::toggled!("VICTORY_RANGE_MEMO")
}

/// Slots of a copy's memo ([`range_memo`]): 64 of 24 bytes, some 7 MB for
/// the 4,565 host copies of the drive.
const MEMO_SLOTS: usize = 64;

/// The memo's slot of `[from, to)` among `slots` (a power of two, or 0).
fn memo_slot(from: usize, to: usize, slots: usize) -> usize {
    if slots == 0 {
        return 0;
    }
    let h = (from as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (to as u64).wrapping_mul(0xC2B2_AE3D_27D4_EB4F);
    ((h ^ (h >> 29)) as usize) & (slots - 1)
}

/// Since the last frame-rate line, what the memo saved ([`range_memo`]):
/// refreshes found to copy nothing only by it, their bytes (each would have
/// been read whole), and bytes of refreshes that did copy something that it
/// kept from being read again.
pub(crate) static MEMO_SAVED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Since the last frame-rate line: bytes found to be a landing's alone, and
/// bytes a landing was noted in that were the title's too.
pub(crate) static ECHO: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// Memory classes of title memory by the protection the title asked for
/// (GDK `XMemVirtualAlloc`, graphics memory overview): who may read what
/// the GPU writes there, on the console.
pub(crate) mod mem_class {
    /// No protection known for the address (not the title's XMem memory).
    pub const UNKNOWN: usize = 0;
    /// `PAGE_GRAPHICS_READONLY` / `EXECUTE` / `EXECUTE_READ`: shaders cannot write it.
    pub const GPU_READONLY: usize = 1;
    /// `PAGE_WRITECOMBINE` with a GPU-writable bit ("garlic"): the CPU writes
    /// it and reads it only uncached, which titles avoid.
    pub const WRITE_COMBINED: usize = 2;
    /// `PAGE_GRAPHICS_COHERENT` ("onion"): CPU cached and GPU coherent, the
    /// memory made for the CPU to read what the GPU wrote.
    pub const COHERENT: usize = 3;
    /// CPU cached, GPU-writable, not coherent ("cached garlic", 0x2004): the
    /// CPU may read GPU writes only after the title's own GPU L2 write-back.
    pub const NONCOHERENT: usize = 4;
    /// No GPU bits (`PAGE_READWRITE` alone, `PAGE_GRAPHICS_NOACCESS`): the
    /// GPU reaches it only through another mapping of the same pages.
    pub const CPU_ONLY: usize = 5;
    pub const COUNT: usize = 6;
    pub const NAMES: [&str; COUNT] = ["unknown", "gpu-ro", "wc", "coherent", "noncoherent", "cpu-only"];

    pub fn of_protection(p: u32) -> usize {
        const RO: u32 = 0x1000 | 0x4000 | 0x8000;
        const RW: u32 = 0x2000 | 0x1_0000;
        if p & RW != 0 {
            if p & 0x2_0000 != 0 {
                COHERENT
            } else if p & 0x400 != 0 {
                WRITE_COMBINED
            } else {
                NONCOHERENT
            }
        } else if p & RO != 0 {
            GPU_READONLY
        } else {
            CPU_ONLY
        }
    }
}

/// The protection the title last asked for each range of its memory, as
/// non-overlapping `start -> (end, protection)` ([`title_memory_protection`]).
static PROTECTIONS: RwLock<std::collections::BTreeMap<u64, (u64, u32)>> =
    RwLock::new(std::collections::BTreeMap::new());

/// The title asked for `[at, at + len)` with `protect` (the console's flags,
/// GPU bits included): a newer protection replaces older ones in the range.
pub fn title_memory_protection(at: usize, len: usize, protect: u32) {
    if len == 0 {
        return;
    }
    let (a, b) = (at as u64, at as u64 + len as u64);
    let mut all = PROTECTIONS.write().unwrap_or_else(|e| e.into_inner());
    cut_protections(&mut all, a, b);
    all.insert(a, (b, protect));
}

/// Takes `[a, b)` out of the records, keeping the parts of ranges outside it.
fn cut_protections(all: &mut std::collections::BTreeMap<u64, (u64, u32)>, a: u64, b: u64) {
    let hit: Vec<(u64, u64, u32)> =
        all.range(..b).rev().take_while(|(_, (e, _))| *e > a).map(|(&s, &(e, p))| (s, e, p)).collect();
    // (A range starting before `a` that ends before it stops the walk; one
    // further back cannot reach `a`, as the records do not overlap.)
    for (s, e, p) in hit {
        all.remove(&s);
        if s < a {
            all.insert(s, (a, p));
        }
        if e > b {
            all.insert(b, (e, p));
        }
    }
}

/// The title let go of `[at, at + len)` (`len` 0: of the record at `at`).
pub(crate) fn protection_freed(at: usize, len: usize) {
    let mut all = PROTECTIONS.write().unwrap_or_else(|e| e.into_inner());
    if len == 0 {
        all.remove(&(at as u64));
    } else {
        cut_protections(&mut all, at as u64, at as u64 + len as u64);
    }
}

/// `[address, address + len)` cut where its memory class changes.
pub(crate) fn class_pieces(address: u64, len: u64) -> Vec<(u64, u64, usize)> {
    let end = address.saturating_add(len);
    let all = PROTECTIONS.read().unwrap_or_else(|e| e.into_inner());
    let mut out: Vec<(u64, u64, usize)> = Vec::new();
    let mut push = |a: u64, b: u64, c: usize| {
        if a >= b {
            return;
        }
        match out.last_mut() {
            Some(last) if last.2 == c && last.1 == a => last.1 = b,
            _ => out.push((a, b, c)),
        }
    };
    let mut at = address;
    let first = all.range(..=address).next_back().filter(|(_, (e, _))| *e > address).map(|(&s, _)| s);
    for (&s, &(e, p)) in all.range(first.unwrap_or(address)..end) {
        if s > at {
            push(at, s.min(end), mem_class::UNKNOWN);
        }
        push(s.max(at), e.min(end), mem_class::of_protection(p));
        at = e.max(at);
        if at >= end {
            break;
        }
    }
    if at < end {
        push(at, end, mem_class::UNKNOWN);
    }
    out
}

/// Whether the per-class counters run (`VICTORY_UNIFIED_STATS=1`): each
/// looks the class up under a lock shared by every refreshing thread.
fn unified_stats() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_UNIFIED_STATS").is_some_and(|v| v == "1"))
}

/// Shader-written bytes per memory class since the last frame-rate line:
/// [0] declared, [1] given to the copy-back, [2] left on the card by
/// [`unified_back`].
static CLASS_BYTES: [[AtomicU64; mem_class::COUNT]; 3] =
    [const { [const { AtomicU64::new(0) }; mem_class::COUNT] }; 3];

/// Which memory classes still get shader writes copied back to title memory
/// (`VICTORY_UNIFIED_BACK`, a comma list of class names, `all`, or unset:
/// every class, as before). Classes left out keep what shaders wrote on
/// the host side: the title's CPU does not see it.
fn unified_back() -> Option<[bool; mem_class::COUNT]> {
    static KEEP: std::sync::OnceLock<Option<[bool; mem_class::COUNT]>> = std::sync::OnceLock::new();
    *KEEP.get_or_init(|| {
        // Hardware ray tracing: every shader write is copied back. With
        // writes left on the card, DXR lighting swapped between two states
        // every frame (dxr-1..3, 28-62 blinks per 1000 frames; 14 without).
        if crate::hwrt::requested() {
            if std::env::var_os("VICTORY_UNIFIED_BACK").is_some() {
                tracing::info!("VICTORY_UNIFIED_BACK: not used with hardware ray tracing (VICTORY_HW_RT=1)");
            }
            return None;
        }
        let v = std::env::var("VICTORY_UNIFIED_BACK").ok()?;
        if v.trim().is_empty() || v.trim() == "all" {
            return None;
        }
        let mut keep = [false; mem_class::COUNT];
        for name in v.split(',').map(str::trim) {
            match mem_class::NAMES.iter().position(|n| *n == name) {
                Some(i) => keep[i] = true,
                None => tracing::warn!(name, "VICTORY_UNIFIED_BACK: no such memory class"),
            }
        }
        tracing::info!(
            kept = mem_class::NAMES.iter().zip(keep).filter(|(_, k)| *k).map(|(n, _)| *n).collect::<Vec<_>>().join(","),
            "VICTORY_UNIFIED_BACK: shader writes copied back only in these memory classes"
        );
        Some(keep)
    })
}

/// Shader writes into `[address, address + len)`: counted per class; with
/// [`unified_back`], the pieces still to be copied back (all of it without).
/// `left`: the caller leaves all of it on the host side (counted only).
/// `wc_left`: the copy is one the write-combined rule leaves on the card
/// (`VICTORY_WC_NO_BACK`): its write-combined pieces stay there even when
/// the class is kept (small write-combined copies hold results the title
/// reads back, such as exposure: leaving all of them overexposed the opening).
///
/// `owner`: the copy the shaders write. A piece another host copy also holds
/// is copied back whatever its class (`VICTORY_UNIFIED_ALIAS`, on unless 0):
/// that copy is brought up to date from title memory, so a write left on
/// the card is lost to it. Faces came out with vertices pulled to one point
/// without this: data a pass writes into small write-combined buffers is
/// read by a later pass through another copy.
fn unified_pieces(address: u64, len: u64, left: bool, wc_left: bool, owner: Option<&Shadow>) -> Vec<(u64, u64)> {
    let keep = unified_back();
    if keep.is_none() && !unified_stats() {
        return if left { Vec::new() } else { vec![(address, address + len)] };
    }
    let pieces = class_pieces(address, len);
    let mut out = Vec::with_capacity(pieces.len());
    for (a, b, c) in pieces {
        CLASS_BYTES[0][c].fetch_add(b - a, Ordering::Relaxed);
        let left_here = left || !keep.is_none_or(|k| k[c]) || wc_left && c == mem_class::WRITE_COMBINED;
        let aliased = left_here
            && !left
            && unified_alias()
            && owner.is_some_and(|o| o.len < unified_alias_max() && shared_with_others(o, a, b));
        if aliased {
            ALIASED_BACK.fetch_add(b - a, Ordering::Relaxed);
        }
        if !left_here || aliased {
            CLASS_BYTES[1][c].fetch_add(b - a, Ordering::Relaxed);
            out.push((a, b));
        } else {
            CLASS_BYTES[2][c].fetch_add(b - a, Ordering::Relaxed);
        }
    }
    out
}

/// Whether [`unified_pieces`] copies back what another copy holds
/// (`VICTORY_UNIFIED_ALIAS`, on unless `0`).
fn unified_alias() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_UNIFIED_ALIAS").is_none_or(|v| v != "0"))
}

/// The copies [`unified_pieces`] looks for other holders of
/// (`VICTORY_UNIFIED_ALIAS_MAX`, bytes, 1 MiB unless given): smaller ones.
/// What lies over a skipped piece is always a window of 1 MiB or more; the
/// write-combined rule has left copies of 1 MiB and more under windows on
/// the card without a fault in the picture, the small ones under them carry
/// what faces are skinned with.
fn unified_alias_max() -> u64 {
    static MAX: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| {
        std::env::var("VICTORY_UNIFIED_ALIAS_MAX").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(1 << 20)
    })
}

/// Whether a host copy other than `owner` holds any of `[a, b)`.
fn shared_with_others(owner: &Shadow, a: u64, b: u64) -> bool {
    peek_overlapping(a, b - a).iter().any(|s| !std::ptr::eq(Arc::as_ptr(s), owner))
}

/// Bytes declared written that the class rule would have left on the card
/// but another copy holds, so they were copied back ([`unified_pieces`]).
static ALIASED_BACK: AtomicU64 = AtomicU64::new(0);

/// For the frame-rate line (`VICTORY_UNIFIED_STATS=1`): shader writes per
/// memory class, MB a frame: declared, given to the copy-back, left on the
/// host side; and those copied back because another copy holds them.
pub(crate) fn class_line(frames: f64) {
    if !unified_stats() {
        return;
    }
    let take = |k: usize| -> Vec<f64> {
        CLASS_BYTES[k].iter().map(|c| c.swap(0, Ordering::Relaxed) as f64 / frames / 1e6).collect()
    };
    let (declared, back, left) = (take(0), take(1), take(2));
    let aliased = ALIASED_BACK.swap(0, Ordering::Relaxed) as f64 / frames / 1e6;
    if declared.iter().all(|&v| v == 0.0) {
        return;
    }
    let row = |v: &[f64]| {
        mem_class::NAMES.iter().zip(v).map(|(n, v)| format!("{n} {v:.1}")).collect::<Vec<_>>().join(", ")
    };
    tracing::info!(
        "unified memory: shader writes per frame by memory class, MB: declared [{}]; to copy back [{}]; left on the host side [{}]; copied back as another copy holds them {aliased:.1}",
        row(&declared),
        row(&back),
        row(&left)
    );
}

#[cfg(test)]
mod unified_class_tests {
    use super::{class_pieces, mem_class as c, protection_freed, title_memory_protection};

    #[test]
    fn classes_follow_the_newest_protection_and_split_where_they_change() {
        // Far from anything else the tests record.
        let base = 0x7f00_0000_0000usize;
        title_memory_protection(base, 0x30000, 0x2404);
        title_memory_protection(base + 0x10000, 0x10000, 0x22004);
        let p = class_pieces(base as u64 - 0x1000, 0x32000);
        assert_eq!(
            p,
            vec![
                (base as u64 - 0x1000, base as u64, c::UNKNOWN),
                (base as u64, base as u64 + 0x10000, c::WRITE_COMBINED),
                (base as u64 + 0x10000, base as u64 + 0x20000, c::COHERENT),
                (base as u64 + 0x20000, base as u64 + 0x30000, c::WRITE_COMBINED),
                (base as u64 + 0x30000, base as u64 + 0x31000, c::UNKNOWN),
            ]
        );
        assert_eq!(c::of_protection(0x2004), c::NONCOHERENT);
        assert_eq!(c::of_protection(0x1404), c::GPU_READONLY);
        assert_eq!(c::of_protection(0x801), c::CPU_ONLY);
        assert_eq!(c::of_protection(0x42404), c::WRITE_COMBINED);
        protection_freed(base, 0x30000);
        assert_eq!(class_pieces(base as u64, 0x100), vec![(base as u64, base as u64 + 0x100, c::UNKNOWN)]);
    }
}

/// Title memory the title asked for write-combined (the console's 0x400
/// protection bit), as `[start, end)` ([`title_memory_write_combined`]).
static WRITE_COMBINED: RwLock<Vec<(u64, u64)>> = RwLock::new(Vec::new());

/// The title asked for `[at, at + len)` write-combined: its CPU writes the
/// memory and does not read it (reads of such memory are uncached on the
/// console, the GDK's read-back memory is cacheable).
pub fn title_memory_write_combined(at: usize, len: usize) {
    if len == 0 {
        return;
    }
    let mut all = WRITE_COMBINED.write().unwrap_or_else(|e| e.into_inner());
    all.push((at as u64, (at + len) as u64));
}

/// The title let go of `[at, at + len)` (`len` 0: of the allocation at `at`):
/// write-combined regions in it are forgotten.
pub(crate) fn write_combined_freed(at: usize, len: usize) {
    let (at, end) = (at as u64, at.saturating_add(len) as u64);
    let mut all = WRITE_COMBINED.write().unwrap_or_else(|e| e.into_inner());
    all.retain(|&(from, to)| {
        if len == 0 {
            from != at
        } else {
            to <= at || from >= end
        }
    });
}

/// Whether all of `[start, start + len)` lies in write-combined title memory
/// (in one region the title asked for so: regions are hundreds of MB to GB).
fn is_write_combined(start: u64, len: u64) -> bool {
    let all = WRITE_COMBINED.read().unwrap_or_else(|e| e.into_inner());
    all.iter()
        .any(|&(from, to)| from <= start && start + len <= to)
}

/// Title memory the title asked for with read-only GPU page protection
/// (`PAGE_GRAPHICS_READONLY` / `PAGE_GRAPHICS_EXECUTE` /
/// `PAGE_GRAPHICS_EXECUTE_READ`, without `PAGE_GRAPHICS_READWRITE` or
/// `PAGE_GRAPHICS_EXECUTE_READWRITE`). Kept sorted and merged as disjoint
/// `[start, end)` intervals.
///
/// On console hardware the GPU MMU forbids shader stores to these pages.
/// A title may still place one large buffer across adjacent regions of
/// different GPU protections (for example a CPU-written constant ring with
/// `PAGE_GRAPHICS_EXECUTE_READ` followed by GPU-written skinning pools with
/// `PAGE_GRAPHICS_READWRITE`) and bind one raw UAV over the whole buffer.
/// Subtracting these read-only intervals from shader UAV write declarations
/// avoids false read-after-write waits on CPU constant fills and skips
/// hashing/comparing pages shaders cannot write.
static GPU_READONLY: RwLock<Vec<(u64, u64)>> = RwLock::new(Vec::new());

/// Lowest start and highest end across `GPU_READONLY` (both 0 when empty), for
/// a lock-free fast path on hot shader write declarations.
static GPU_READONLY_BOUNDS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

fn update_gpu_ro_bounds(all: &[(u64, u64)]) {
    let (lo, hi) = match (all.first(), all.last()) {
        (Some(&(first, _)), Some(&(_, last))) => (first, last),
        _ => (0, 0),
    };
    GPU_READONLY_BOUNDS[0].store(lo, Ordering::Relaxed);
    GPU_READONLY_BOUNDS[1].store(hi, Ordering::Relaxed);
}

/// Whether shader UAV write declarations exclude GPU-read-only sub-ranges
/// (`VICTORY_GPU_RO_SKIP=0` disables it; `VICTORY_GPU_RO_CHECK=1` also leaves
/// full ranges declared so the compare pass can verify zero GPU writes hit
/// them). On by default.
pub(crate) fn gpu_ro_skip() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        !gpu_ro_check() && std::env::var_os("VICTORY_GPU_RO_SKIP").is_none_or(|v| v != "0")
    })
}

/// Verification mode (`VICTORY_GPU_RO_CHECK=1`, off by default): keeps full
/// UAV ranges declared and warns if any GPU compare pass ever sees a changed
/// 64 KiB piece inside a GPU-read-only region.
pub(crate) fn gpu_ro_check() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_GPU_RO_CHECK").is_some_and(|v| v == "1"))
}

/// Bytes of shader UAV write declarations clipped away as GPU-read-only since
/// the last frame-rate line.
pub(crate) static GPU_RO_LEFT: AtomicU64 = AtomicU64::new(0);

/// Records `[at, at + len)` as GPU-read-only title memory.
pub fn title_memory_gpu_readonly(at: usize, len: usize) {
    let Some(end) = (at as u64).checked_add(len as u64) else {
        return;
    };
    let start = at as u64;
    if len == 0 {
        return;
    }
    let mut all = GPU_READONLY.write().unwrap_or_else(|e| e.into_inner());
    let mut merged = Vec::with_capacity(all.len() + 1);
    let mut inserted = false;
    let (mut cur_s, mut cur_e) = (start, end);
    for &(a, b) in all.iter() {
        if b < cur_s {
            merged.push((a, b));
        } else if a > cur_e {
            if !inserted {
                merged.push((cur_s, cur_e));
                inserted = true;
            }
            merged.push((a, b));
        } else {
            cur_s = cur_s.min(a);
            cur_e = cur_e.max(b);
        }
    }
    if !inserted {
        merged.push((cur_s, cur_e));
    }
    *all = merged;
    update_gpu_ro_bounds(&all);
    drop(all);
    tracing::info!(
        start = format_args!("{start:#x}"),
        len = format_args!("{len:#x}"),
        "GPU-read-only title memory noted (VICTORY_GPU_RO_SKIP={})",
        u8::from(gpu_ro_skip())
    );
}

/// Removes `[at, at + len)` from GPU-read-only tracking (splitting any larger
/// interval that contains it).
pub fn title_memory_gpu_writable(at: usize, len: usize) {
    if len == 0 {
        return;
    }
    let start = at as u64;
    let end = start.saturating_add(len as u64);
    let hi = GPU_READONLY_BOUNDS[1].load(Ordering::Relaxed);
    if hi <= start || GPU_READONLY_BOUNDS[0].load(Ordering::Relaxed) >= end {
        return;
    }
    let mut all = GPU_READONLY.write().unwrap_or_else(|e| e.into_inner());
    let mut next = Vec::with_capacity(all.len() + 1);
    for &(a, b) in all.iter() {
        if b <= start || a >= end {
            next.push((a, b));
        } else {
            if a < start {
                next.push((a, start));
            }
            if b > end {
                next.push((end, b));
            }
        }
    }
    *all = next;
    update_gpu_ro_bounds(&all);
}

/// Lock-free check whether any GPU-read-only interval extends past `at`.
pub(crate) fn has_gpu_readonly_from(at: usize) -> bool {
    GPU_READONLY_BOUNDS[1].load(Ordering::Relaxed) > at as u64
}

/// The title let go of `[at, at + len)` (`len` 0: fallback when the caller
/// could not resolve an allocation extent): GPU-read-only intervals in it are
/// forgotten.
pub(crate) fn gpu_readonly_freed(at: usize, len: usize) {
    let start = at as u64;
    if GPU_READONLY_BOUNDS[1].load(Ordering::Relaxed) <= start {
        return;
    }
    if len != 0 {
        title_memory_gpu_writable(at, len);
        return;
    }
    let mut all = GPU_READONLY.write().unwrap_or_else(|e| e.into_inner());
    let before = all.len();
    all.retain(|&(a, _)| a != start);
    if all.len() != before {
        update_gpu_ro_bounds(&all);
    }
}

/// Whether `[start, start + len)` overlaps any GPU-read-only region.
pub(crate) fn overlaps_gpu_readonly(start: u64, len: u64) -> bool {
    let end = start.saturating_add(len);
    if len == 0
        || GPU_READONLY_BOUNDS[1].load(Ordering::Relaxed) <= start
        || GPU_READONLY_BOUNDS[0].load(Ordering::Relaxed) >= end
    {
        return false;
    }
    let all = GPU_READONLY.read().unwrap_or_else(|e| e.into_inner());
    let i = all.partition_point(|&(_, b)| b <= start);
    all.get(i).is_some_and(|&(a, _)| a < end)
}

/// Subtracts GPU-read-only regions from `[start, start + len)`.
/// Returns `None` when nothing overlaps (fast path, zero allocation), or
/// `Some(remaining)` with the GPU-writable sub-ranges inside `[start, end)`.
fn writable_subranges(start: u64, len: u64) -> Option<Vec<(u64, u64)>> {
    let end = start.saturating_add(len);
    if len == 0
        || GPU_READONLY_BOUNDS[1].load(Ordering::Relaxed) <= start
        || GPU_READONLY_BOUNDS[0].load(Ordering::Relaxed) >= end
    {
        return None;
    }
    let all = GPU_READONLY.read().unwrap_or_else(|e| e.into_inner());
    let mut i = all.partition_point(|&(_, b)| b <= start);
    if all.get(i).is_none_or(|&(a, _)| a >= end) {
        return None;
    }
    let mut out = Vec::new();
    let mut cursor = start;
    while let Some(&(a, b)) = all.get(i) {
        if a >= end {
            break;
        }
        if a > cursor {
            out.push((cursor, a));
        }
        cursor = cursor.max(b.min(end));
        if cursor >= end {
            break;
        }
        i += 1;
    }
    if cursor < end {
        out.push((cursor, end));
    }
    Some(out)
}

/// Whether what shaders write into copies in the card's memory of
/// write-combined title memory stays on the card and is not compared,
/// fetched and merged into title memory (`VICTORY_WC_NO_BACK=1`; off by
/// default: an experiment).
///
/// The write-back of shader writes (`Shadow::gpu_writes`: hashes after
/// sends, compare passes after the lists, fetches of the pieces that differ
/// and their merge into title memory) keeps title memory the newest for the
/// title's CPU. Of what the gameplay frame compared (log
/// coolfox-20261126-184458), seven of the eight largest ranges, about 360 of
/// 730 MB a frame, lie in the title's write-combined memory (protection
/// 0x2404: 2.2 and 3.2 GB), and 36 MB a frame of it came back.
///
/// What it risks, and why it may hold:
/// - The title's CPU reading what shaders wrote there reads older bytes.
///   Write-combined memory is what the CPU writes and the GPU reads; read
///   back it is uncached on the console too, and results the CPU reads go
///   to cacheable memory.
/// - A page the CPU writes goes up whole from title memory (as before) and
///   so takes back what shaders wrote in the same 4 KiB page since: mixed
///   pages lose the shaders' bytes (with the write-back they were in title
///   memory). Not the dwords alone (`send_changed`): the title writing a
///   value it wrote before (a counter set to 0 again) would not go up.
/// - Another host copy of the same bytes (a texture placed there) does not
///   see what shaders wrote through title memory.
fn wc_no_back() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| !crate::hwrt::requested() && std::env::var_os("VICTORY_WC_NO_BACK").is_some_and(|v| v == "1"))
}

/// With `VICTORY_UNIFIED_BACK`: whether the write-combined size rule takes
/// the write-combined pieces of any copy it applies to, not only copies all
/// of whose memory is write-combined (`VICTORY_WC_PIECES=1`). The title's
/// main graphics pool is one buffer over shader code, write-combined and
/// non-coherent regions: its copies were never left on the card.
fn wc_pieces() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_WC_PIECES").is_some_and(|v| v == "1" || v == "2"))
}

/// `VICTORY_WC_PIECES=2`: the size rule takes write-combined pieces of any
/// copy at least that big, in the card's memory or not.
fn wc_pieces_any() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_WC_PIECES").is_some_and(|v| v == "2"))
}

/// Whether [`wc_no_back`]'s size rule also takes copies in the PC's memory
/// (`VICTORY_WC_NO_BACK_PC=1`; off: only copies in the card's memory, as
/// before). What shaders write there stays in the copy as it does on the
/// card; the title's CPU does not see it.
fn wc_no_back_pc() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_WC_NO_BACK_PC").is_some_and(|v| v == "1"))
}

/// The smallest copy whose shader writes [`wc_no_back`] leaves on the card,
/// in bytes (`VICTORY_WC_NO_BACK_MIN_KB`, or `VICTORY_WC_NO_BACK_MIN_BYTES`; 0 unset: all). With every copy
/// left, the 4070 SUPER's cutscenes went near black (run xd-wcnoback,
/// 2026-11-26: small results the title reads back, such as exposure, came
/// back stale) while most of the saving is in a few ranges of hundreds of MB.
fn wc_no_back_min() -> u64 {
    static MIN: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *MIN.get_or_init(|| {
        // `VICTORY_WC_NO_BACK_MIN_BYTES` takes precedence: what the title
        // reads back from write-combined memory (exposure) lies in copies of
        // 64-256 bytes, so a floor of 256 bytes or more keeps it coming back
        // while the many small copies above it stay on the card.
        if let Some(bytes) = std::env::var("VICTORY_WC_NO_BACK_MIN_BYTES").ok().and_then(|v| v.trim().parse::<u64>().ok()) {
            return bytes;
        }
        std::env::var("VICTORY_WC_NO_BACK_MIN_KB").ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(0) * 1024
    })
}

/// The active cutoff for leaving a WC copy's shader writes on the card.
fn wc_no_back_cutoff() -> Option<u64> {
    wc_no_back().then(wc_no_back_min)
}

/// Bytes shaders were declared to write in write-combined copies and that
/// were left on the card ([`wc_no_back`]), since the last frame-rate line.
pub(crate) static WC_LEFT: AtomicU64 = AtomicU64::new(0);

/// Whether a title buffer in write-combined memory gets one copy, in card
/// memory the CPU maps (`D3D12_HEAP_TYPE_GPU_UPLOAD`: a resizable BAR, this
/// PC's 4070 SUPER has a 16 GiB one) instead of two sides
/// (`VICTORY_WC_BAR=1`; off by default). Honor the write-back size policy:
/// small shader results can feed title CPU reads or refreshes of other copies.
/// `VICTORY_WC_BAR=2` selects the original policy for comparison.
///
/// Refreshes write title memory into the mapping through the bus (as they
/// write a CPU's side now); shaders read and write the card's memory; there
/// is no CPU's side, no send of what changed (a copy on the card before each
/// submission), no hashes and no compare, and what shaders write stays
/// there as with [`wc_no_back`], whose risks it takes: the CPU reading the
/// mapping would cross the bus a few bytes at a time, so nothing of ours
/// reads it for shader writes. A refresh writes whole pages, so a page the
/// title writes takes back what shaders wrote in it.
///
/// What it costs: the same card memory as the card's side of a copy with
/// two sides, counted with them ([`card_limits`]) and made only while a
/// fifth of the budget is free; the PC's memory of the CPU's side is saved.
/// Copies already made, or turned down for room, keep their two sides or
/// stay in the PC's memory.
fn wc_bar(len: u64) -> bool {
    static MODE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    let mode = MODE.get_or_init(|| std::env::var("VICTORY_WC_BAR").ok());
    wc_bar_allowed(mode.as_deref(), wc_no_back_cutoff(), len)
}

fn wc_bar_allowed(mode: Option<&str>, cutoff: Option<u64>, len: u64) -> bool {
    match mode {
        Some("1") => cutoff.is_some_and(|min| len >= min),
        Some("2") => true,
        _ => false,
    }
}

/// A buffer of `size` bytes in card memory the CPU maps, for [`wc_bar`],
/// counted with the card sides of copies ([`card_limits`]).
fn wc_mapped_for(size: u64) -> Option<(ID3D12Resource, *mut u8)> {
    let (_, most) = card_limits();
    if size >= 1 << 30 {
        return None;
    }
    let host = host()?;
    if let Some([budget, used, ..]) = host.video_memory()
        && used + size > budget / 10 * 8
    {
        return None;
    }
    if CARD_BYTES[0].fetch_add(size, Ordering::Relaxed) + size > most {
        CARD_BYTES[0].fetch_sub(size, Ordering::Relaxed);
        return None;
    }
    let made = host.mapped_card_buffer(size, true);
    if made.is_none() {
        CARD_BYTES[0].fetch_sub(size, Ordering::Relaxed);
    }
    made
}

/// Whether a refresh of a copy in the card's memory takes, and sends up,
/// the dwords that title memory changed and no others
/// (`VICTORY_SEND_CHANGED=1`; off: the 64 KiB pages written since it last
/// took them, whole). Off since run tile1-0: the room lost its indirect light
/// and geometry exploded; run bis1-0, the same but for this, was right.
///
/// A page that counts as written is mostly not the title's doing, or not all
/// of it: a word the title wrote, and around it what shaders wrote and the
/// title never touched; or only what the relay put into title memory, which
/// the card and the CPU's side hold already ([`Shadow::card_merge_relay`]).
/// Sent up whole, such a page goes over whatever the card holds there that
/// did not come back yet, or never will (a write through a view nobody
/// declared): what stood on the card, newer, was gone.
///
/// What it rests on: the CPU's side is what the card's side was last known
/// to hold, for every range no shader may be writing (no refresh touches
/// the others). So a dword goes up only if title memory holds another value
/// of it than the CPU's side, which then holds it too; title memory is read
/// once, what is compared is what is stored and sent. Dwords, not bytes:
/// no shader writes less, and the title's bytes beside a changed one in its
/// dword are those the CPU's side holds.
///
/// A page never taken goes up whole as long as no shader's write was ever
/// declared for the copy. After that it is compared as any other: the CPU's
/// side and the card's began as zeros, both.
///
/// What it cannot know: that the title wrote a value over the same value.
/// Where a shader wrote in between, through a view nobody declared, the
/// shader's stays.
fn send_changed() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        #[cfg(feature = "diagnostics")]
        if crate::copystat::mode() != 0 {
            return false;
        }
        std::env::var_os("VICTORY_SEND_CHANGED").is_some_and(|v| v != "0")
    })
}

/// Since the last frame-rate line, of pages taken into copies in the
/// card's memory ([`send_changed`]): bytes compared, those of pages that
/// held the same, bytes to go up, and the runs they are.
static SEND: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// [`SEND`], taken.
#[cfg(feature = "diagnostics")]
pub(crate) fn send_stats() -> [u64; 4] {
    [0, 1, 2, 3].map(|i| SEND[i].swap(0, Ordering::Relaxed))
}

/// Whether what shaders wrote goes into title memory run by run
/// ([`put_changed`]; on by default, `VICTORY_EXACT_BACK=0` writes the whole
/// stretch from the first changed byte to the last, as before).
pub(crate) fn exact_back() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_EXACT_BACK").is_none_or(|v| v != "0"))
}

/// Since the last frame-rate line: pieces put back by [`put_changed`], the
/// writes they took, the bytes written, and the pieces whose runs were
/// joined over bytes that had not changed.
pub(crate) static PUT: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// The dwords (of title memory from `at` on) where `merged` differs from
/// `title`, as (offset, bytes) in order, joined where at most `gap` bytes
/// lie between.
fn dword_runs(at: usize, title: &[u8], merged: &[u8], gap: usize) -> Vec<(usize, usize)> {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for (from, n) in changed_runs(merged, title) {
        // Shaders write dwords: the whole of each.
        let lo = ((at + from) & !3).max(at) - at;
        let hi = ((at + from + n + 3) & !3).min(at + title.len()) - at;
        match runs.last_mut() {
            Some((a, len)) if lo <= *a + *len + gap => *len = (*len).max(hi - *a),
            _ => runs.push((lo, hi - lo)),
        }
    }
    runs
}

/// [`dword_runs`] with no gap, the fast way where it can be: a frame compares
/// 12 MB this way and finds 80,000 runs.
fn word_runs(at: usize, title: &[u8], held: &[u8]) -> Vec<(usize, usize)> {
    #[cfg(target_arch = "x86_64")]
    if at.is_multiple_of(4) && title.len().is_multiple_of(4) && title.len() == held.len() && std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: the processor has AVX2, and the lengths are the same.
        return unsafe { word_runs_avx2(title, held) };
    }
    dword_runs(at, title, held, 0)
}

/// # Safety
/// AVX2, and two slices of one length, whole words.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn word_runs_avx2(title: &[u8], held: &[u8]) -> Vec<(usize, usize)> {
    use std::arch::x86_64::*;
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut push = |from: usize, len: usize| match runs.last_mut() {
        Some((a, n)) if *a + *n == from => *n += len,
        _ => {
            if runs.is_empty() {
                runs.reserve(128);
            }
            runs.push((from, len));
        }
    };
    let n = title.len();
    let mut i = 0;
    while i + 256 <= n {
        let mut differ = 0u64;
        for k in 0..8 {
            // SAFETY: inside both slices (`i + 256 <= n`).
            let same = unsafe {
                _mm256_cmpeq_epi32(
                    _mm256_loadu_si256(title.as_ptr().add(i + 32 * k).cast()),
                    _mm256_loadu_si256(held.as_ptr().add(i + 32 * k).cast()),
                )
            };
            differ |= u64::from(!_mm256_movemask_ps(_mm256_castsi256_ps(same)) as u8) << (8 * k);
        }
        while differ != 0 {
            let first = differ.trailing_zeros();
            let count = (differ >> first).trailing_ones();
            push(i + 4 * first as usize, 4 * count as usize);
            if first + count >= 64 {
                break;
            }
            differ &= u64::MAX << (first + count);
        }
        i += 256;
    }
    while i + 4 <= n {
        if title[i..i + 4] != held[i..i + 4] {
            push(i, 4);
        }
        i += 4;
    }
    runs
}

/// Fused single-pass [`word_runs`] + in-place update of `held` from `title`:
/// writes each differing 32-byte AVX2 chunk into `held` during the compare
/// pass itself, avoiding a second pass and tens of thousands of tiny
/// `copy_from_slice` calls per frame.
fn word_runs_and_update(at: usize, title: &[u8], held: &mut [u8]) -> Vec<(usize, usize)> {
    #[cfg(target_arch = "x86_64")]
    if at.is_multiple_of(4) && title.len().is_multiple_of(4) && title.len() == held.len() && std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: the processor has AVX2, and the lengths are the same.
        return unsafe { word_runs_and_update_avx2(title, held) };
    }
    let runs = dword_runs(at, title, held, 0);
    for &(a, len) in &runs {
        held[a..a + len].copy_from_slice(&title[a..a + len]);
    }
    runs
}

/// # Safety
/// AVX2, and two slices of one length, whole words.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn word_runs_and_update_avx2(title: &[u8], held: &mut [u8]) -> Vec<(usize, usize)> {
    use std::arch::x86_64::*;
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut push = |from: usize, len: usize| match runs.last_mut() {
        Some((a, n)) if *a + *n == from => *n += len,
        _ => {
            if runs.is_empty() {
                runs.reserve(128);
            }
            runs.push((from, len));
        }
    };
    let n = title.len();
    let mut i = 0;
    while i + 256 <= n {
        let mut differ = 0u64;
        for k in 0..8 {
            // SAFETY: inside both slices (`i + 256 <= n`).
            let mask = unsafe {
                let tv = _mm256_loadu_si256(title.as_ptr().add(i + 32 * k).cast());
                let hp = held.as_mut_ptr().add(i + 32 * k).cast();
                let hv = _mm256_loadu_si256(hp);
                let same = _mm256_cmpeq_epi32(tv, hv);
                let m = !_mm256_movemask_ps(_mm256_castsi256_ps(same)) as u8;
                if m != 0 {
                    // Matching dwords in `tv` equal `hv`, so storing all 32
                    // bytes updates only the differing dwords in one instruction.
                    _mm256_storeu_si256(hp, tv);
                }
                m
            };
            differ |= u64::from(mask) << (8 * k);
        }
        while differ != 0 {
            let first = differ.trailing_zeros();
            let count = (differ >> first).trailing_ones();
            push(i + 4 * first as usize, 4 * count as usize);
            if first + count >= 64 {
                break;
            }
            differ &= u64::MAX << (first + count);
        }
        i += 256;
    }
    while i + 4 <= n {
        if title[i..i + 4] != held[i..i + 4] {
            held[i..i + 4].copy_from_slice(&title[i..i + 4]);
            push(i, 4);
        }
        i += 4;
    }
    runs
}

/// Whether the pages of [`Shadow::merge_under_writes`] are compared on several
/// threads (`VICTORY_UNDER_WIDE=0`: on the submitting one).
fn under_wide() -> bool {
    crate::toggled!("VICTORY_UNDER_WIDE")
}

/// What shaders wrote goes into title memory from `at` on: `title` is what
/// was read there, `merged` the same with their bytes put in. Only the
/// dwords that differ are written. The whole stretch from the first changed
/// byte to the last was: between the read and the write the title's own
/// threads, or data streamed in, may have written the bytes between (a heap
/// holds what shaders write beside what the CPU does), and those writes were
/// undone. Beside running title threads (the relay) that is a piece of
/// memory going back in time now and then: runs pool1, blame1 and seriess2
/// ended in the title decoding garbage.
///
/// shortcut: a piece with very many runs has them joined over small gaps,
/// where the old race is left.
fn put_changed(at: usize, title: &[u8], merged: &[u8]) -> usize {
    // A size answered at the builder's call stays: the builder's own store
    // lands frames later (`crate::dxr`).
    let kept = crate::dxr::keep_answers(at, title, merged);
    let merged = kept.as_deref().unwrap_or(merged);
    crate::watch::landing(at, title.len());
    if !exact_back() {
        crate::host::write_mapped(at as *mut u8, merged.as_ptr(), merged.len());
        return merged.len();
    }
    if crate::safecopy::on() {
        PUT[0].fetch_add(1, Ordering::Relaxed);
        PUT[2].fetch_add(merged.len() as u64, Ordering::Relaxed);
        let since = crate::watch::changes();
        // SAFETY: title memory; a page of it that is not there fails the
        // put, and the rest is put page by page.
        if unsafe { crate::safecopy::put_changed(at as *mut u8, title, merged) } {
            return merged.len();
        }
        let mut from = 0;
        while from < merged.len() {
            let n = (4096 - (at + from) % 4096).min(merged.len() - from);
            let (was, now) = (&title[from..from + n], &merged[from..from + n]);
            // SAFETY: as above.
            let put = || unsafe { crate::safecopy::put_changed((at + from) as *mut u8, was, now) };
            // A page that is away only while the runtime changes a mapping
            // beside it gets its bytes when that is done.
            if !put() && !crate::watch::again_after_change(since, put) {
                crate::watch::lost("what shaders wrote", at + from, n);
            }
            from += n;
        }
        return merged.len();
    }
    let mut runs = word_runs(at, title, merged);
    if runs.len() > 64 {
        runs = dword_runs(at, title, merged, 32);
        PUT[3].fetch_add(1, Ordering::Relaxed);
    }
    let mut written = 0;
    for &(from, n) in &runs {
        crate::host::write_mapped((at + from) as *mut u8, merged[from..].as_ptr(), n);
        written += n;
    }
    PUT[0].fetch_add(1, Ordering::Relaxed);
    PUT[1].fetch_add(runs.len() as u64, Ordering::Relaxed);
    PUT[2].fetch_add(written as u64, Ordering::Relaxed);
    written
}

/// For `crate::land`'s measurement: a piece as [`Shadow::card_merge_relay`]
/// lands it without `VICTORY_LAND`: `n` bytes at `now`, `held` what the CPU's
/// side held, both the caller's alone.
#[cfg(test)]
pub(crate) fn land_as_before(start: usize, now: usize, held: usize, n: usize, title: &mut Vec<u8>) {
    // SAFETY: the caller's.
    let (gpu, held) = unsafe { (std::slice::from_raw_parts(now as *const u8, n), std::slice::from_raw_parts_mut(held as *mut u8, n)) };
    let Some(first) = first_difference(gpu, held) else {
        return;
    };
    let last = last_difference(gpu, held).unwrap_or(first);
    let n = last + 1 - first;
    title.clear();
    title.resize(n, 0);
    assert!(crate::host::read_into((start + first) as *const u8, title));
    let was = title.clone();
    if merge_piece(&gpu[first..=last], &mut held[first..=last], title) {
        put_changed(start + first, &was, title);
    }
}

#[cfg(test)]
mod merge_tests {
    use super::{PIECE, back_piece, changed_runs, dword_runs, put_changed, word_runs};

    /// A piece put back takes the GPU's bytes where the copy changed and
    /// the title's everywhere else, reads and writes title memory only from
    /// the first change to the last, and its scratch holds that stretch and
    /// no more: not the 64 KiB per range it once was.
    #[test]
    fn a_piece_put_back_reads_only_its_stretch() {
        let old: Vec<u8> = (0..PIECE).map(|i| (i * 7 + i / 251) as u8).collect();
        // The title wrote 7 and 40,000 since the snapshot; the GPU wrote 5,
        // 9 and 40,000 (the GPU's byte wins where both wrote).
        let mut title_memory = old.clone();
        title_memory[7] ^= 0x11;
        title_memory[40_000] ^= 0x22;
        let mut host = old.clone();
        for at in [5, 9] {
            host[at] ^= 0x33;
        }
        let gpu = host.clone();
        let mut scratch = Vec::new();
        let (mut mask, mut runs) = (Vec::new(), Vec::new());
        let mut asked = None;
        let read = |first: usize, into: &mut [u8]| {
            asked = Some((first, into.len()));
            into.copy_from_slice(&title_memory[first..first + into.len()]);
            true
        };
        assert_eq!(back_piece(&mut host, &old, &mut scratch, &mut mask, &mut runs, read), Some((5, 5)));
        assert_eq!(asked, Some((5, 5)));
        let mut wanted = title_memory[5..10].to_vec();
        wanted[0] = gpu[5];
        wanted[4] = gpu[9];
        assert_eq!(scratch, wanted);
        assert_eq!(host[5..10], wanted);
        // Only the GPU's two bytes are written back (upstream #2009).
        assert_eq!(runs, [(0, 1), (4, 1)]);
        // The copy outside the stretch is left as it was.
        assert!(host[..5] == gpu[..5] && host[10..] == gpu[10..]);
        assert!(scratch.capacity() < PIECE / 2, "scratch of {} bytes for a stretch of 5", scratch.capacity());

        // Nothing differs: title memory is not read.
        let mut same = old.clone();
        assert_eq!(back_piece(&mut same, &old, &mut scratch, &mut mask, &mut runs, |_, _| unreachable!()), None);
        // Title memory not there: nothing to write, the copy unchanged.
        let mut host = gpu.clone();
        assert_eq!(back_piece(&mut host, &old, &mut scratch, &mut mask, &mut runs, |_, _| false), None);
        assert!(host == gpu);
        // The GPU wrote what the title holds already: nothing to write.
        let mut title_memory = old.clone();
        title_memory[5] = gpu[5];
        title_memory[9] = gpu[9];
        let mut host = gpu.clone();
        let read = |first: usize, into: &mut [u8]| {
            into.copy_from_slice(&title_memory[first..first + into.len()]);
            true
        };
        assert_eq!(back_piece(&mut host, &old, &mut scratch, &mut mask, &mut runs, read), None);
        // A whole piece changed: the scratch grows to it.
        let mut host: Vec<u8> = old.iter().map(|b| !b).collect();
        assert_eq!(back_piece(&mut host, &old, &mut scratch, &mut mask, &mut runs, |_, into| into.len() == PIECE), Some((0, PIECE)));
        assert_eq!(scratch.len(), PIECE);
    }

    /// A byte the shader and the title both changed while the GPU ran keeps
    /// the title's (the shader computed it from the copy's older data); a
    /// byte only the shader changed goes back, and only such bytes are in
    /// the runs to write (PalmVIDev e0b70476, upstream #2009).
    #[test]
    fn a_byte_both_changed_keeps_the_titles_and_only_gpu_bytes_are_written() {
        let old = vec![1u8, 2, 3, 4, 5, 6];
        let mut host = old.clone();
        host[1] = 20; // the GPU alone
        host[3] = 40; // both
        host[4] = 50; // the GPU alone
        let mut title_memory = old.clone();
        title_memory[3] = 44;
        title_memory[5] = 66; // the title alone
        let (mut scratch, mut mask, mut runs) = (Vec::new(), Vec::new(), Vec::new());
        let read = |first: usize, into: &mut [u8]| {
            into.copy_from_slice(&title_memory[first..first + into.len()]);
            true
        };
        assert_eq!(back_piece(&mut host, &old, &mut scratch, &mut mask, &mut runs, read), Some((1, 4)));
        assert_eq!(scratch, [20, 3, 44, 50], "the title's byte where both changed");
        assert_eq!(host[1..5], [20, 3, 44, 50], "the copy takes the result");
        assert_eq!(runs, [(0, 1), (3, 1)], "the GPU's bytes only");
    }


    /// What shaders wrote reaches a page that is away only while the runtime
    /// changes a mapping; a page that stays away loses it, and nothing else.
    #[test]
    fn a_put_waits_for_a_change_of_mapping() {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc, VirtualFree,
        };
        // SAFETY: a reservation of ours, nothing of it committed.
        let at = unsafe { VirtualAlloc(std::ptr::null(), 1 << 16, MEM_RESERVE, PAGE_NOACCESS) } as usize;
        assert_ne!(at, 0);
        put_changed(at, &[0; 64], &[3; 64]);
        let (began, wait) = std::sync::mpsc::channel();
        let change = std::thread::spawn(move || {
            let _changing = crate::watch::title_memory_remapping();
            began.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(50));
            // SAFETY: the reservation's first page.
            assert!(!unsafe { VirtualAlloc(at as _, 4096, MEM_COMMIT, PAGE_READWRITE) }.is_null());
        });
        wait.recv().unwrap();
        put_changed(at, &[0; 64], &[1; 64]);
        change.join().unwrap();
        // SAFETY: committed by now.
        assert_eq!(unsafe { std::slice::from_raw_parts(at as *const u8, 64) }, [1; 64]);
        // SAFETY: our reservation.
        unsafe { VirtualFree(at as _, 0, MEM_RELEASE) };
    }

    /// Whole dwords around every changed byte and no other, whatever the
    /// alignment; small gaps joined only when asked.
    #[test]
    fn dword_runs_hold_the_dwords_that_changed() {
        let title: Vec<u8> = (0..200u32).map(|i| (i * 7 + 3) as u8).collect();
        for at in [0x1000usize, 0x1001, 0x1002, 0x1003] {
            for changes in [vec![0], vec![199], vec![5, 6], vec![8, 12, 40, 41, 43, 120]] {
                let mut merged = title.clone();
                for &c in &changes {
                    merged[c] ^= 0x55;
                }
                let runs = dword_runs(at, &title, &merged, 0);
                let held: Vec<usize> = runs.iter().flat_map(|&(a, n)| a..a + n).collect();
                let mut expect: Vec<usize> = (0..200).filter(|i| changes.iter().any(|c| (at + c) / 4 == (at + i) / 4)).collect();
                expect.dedup();
                assert_eq!(held, expect, "{at:#x} {changes:?}");
                let joined = dword_runs(at, &title, &merged, 32);
                assert!(joined.len() <= runs.len());
                assert!(runs.iter().all(|r| joined.iter().any(|j| j.0 <= r.0 && r.0 + r.1 <= j.0 + j.1)));
            }
        }
        assert!(dword_runs(0, &title, &title, 0).is_empty());
    }

    /// The runs hold exactly the bytes that differ: putting them into the
    /// old bytes gives the new ones, and no run holds an equal byte.
    /// What looking at a page that did not change costs, against the look
    /// eight bytes at a time that it was (a frame has some 250 of them, on
    /// the submitting thread). Run with `--ignored --nocapture`.
    #[test]
    #[ignore]
    fn runs_of_equal_pages() {
        let (a, b) = (vec![7u8; 64 << 10], vec![7u8; 64 << 10]);
        let eights = || {
            let (now, was) = (std::hint::black_box(&a), std::hint::black_box(&b));
            let mut i = 0;
            while i + 8 <= now.len() && now[i..i + 8] == was[i..i + 8] {
                i += 8;
            }
            std::hint::black_box(i);
        };
        let best = |f: &dyn Fn()| {
            (0..500)
                .map(|_| {
                    let t = std::time::Instant::now();
                    f();
                    t.elapsed().as_secs_f64() * 1e6
                })
                .fold(f64::MAX, f64::min)
        };
        let runs = || drop(std::hint::black_box(changed_runs(std::hint::black_box(&a), std::hint::black_box(&b))));
        println!("64 KiB that are the same: {:.1} us by eights, {:.1} us now", best(&eights), best(&runs));
    }

    #[test]
    fn word_runs_are_the_dword_runs() {
        let mut seed = 7u32;
        let mut random = move || {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            seed >> 8
        };
        for round in 0..200 {
            let n = 4 * (random() as usize % 400);
            let was: Vec<u8> = (0..n).map(|_| random() as u8).collect();
            let mut now = was.clone();
            for _ in 0..random() % 200 {
                if n == 0 {
                    break;
                }
                let at = random() as usize % n;
                let len = (random() as usize % 24).min(n - at);
                for b in &mut now[at..at + len] {
                    *b = random() as u8;
                }
            }
            assert_eq!(word_runs(0x1000, &now, &was), dword_runs(0x1000, &now, &was, 0), "round {round}");
        }
    }

    #[test]
    fn word_runs_and_update_matches_word_runs_and_copies_exactly() {
        let mut seed = 19u32;
        let mut random = move || {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            seed >> 8
        };
        let check = |at: usize, title: &[u8], was: &[u8], tag: &str| {
            let expected_runs = word_runs(at, title, was);
            let mut held = was.to_vec();
            let got_runs = super::word_runs_and_update(at, title, &mut held);
            assert_eq!(got_runs, expected_runs, "runs mismatch ({tag})");
            assert_eq!(held, title, "updated bytes mismatch ({tag})");
        };
        for round in 0..200 {
            let n = 4 * (random() as usize % 512);
            let was: Vec<u8> = (0..n).map(|_| random() as u8).collect();
            let mut title = was.clone();
            for _ in 0..random() % 200 {
                if n == 0 {
                    break;
                }
                let at = random() as usize % n;
                let len = (random() as usize % 32).min(n - at);
                for b in &mut title[at..at + len] {
                    *b = random() as u8;
                }
            }
            check(0x1000, &title, &was, &format!("aligned round {round}"));
        }
        // Fallback path: unaligned `at` and odd lengths.
        for &(at, n) in &[(0x1001, 0), (0x1001, 1), (0x1001, 19), (0x1003, 275), (0x1000, 37)] {
            let was: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
            let title: Vec<u8> = was.iter().enumerate().map(|(i, &b)| if i % 3 == 0 { b ^ 0x5a } else { b }).collect();
            check(at, &title, &was, &format!("fallback at={at:#x} n={n}"));
        }
        // All-differ (exercises 64-word `first + count >= 64` break) and none-differ.
        for &n in &[0usize, 4, 256, 512, 772] {
            let was: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let all_diff: Vec<u8> = was.iter().map(|&b| b ^ 0xff).collect();
            check(0x1000, &all_diff, &was, &format!("all-differ n={n}"));
            check(0x1000, &was, &was, &format!("none-differ n={n}"));
        }
    }

    #[test]
    fn changed_runs_are_exactly_the_bytes_that_differ() {
        let was: Vec<u8> = (0..300u32).map(|i| (i * 13 + 5) as u8).collect();
        for changes in [vec![], vec![0], vec![299], vec![7, 8, 9], vec![7, 9], vec![15, 16, 17, 23, 24, 64, 65, 66, 67, 68, 69, 70, 71, 72, 298, 299]] {
            let mut now = was.clone();
            for &at in &changes {
                now[at] ^= 0x41;
            }
            let runs = changed_runs(&now, &was);
            let mut put = was.clone();
            let mut held = Vec::new();
            for &(at, n) in &runs {
                assert!(n > 0);
                put[at..at + n].copy_from_slice(&now[at..at + n]);
                held.extend(at..at + n);
            }
            assert_eq!(put, now, "{changes:?}");
            assert_eq!(held, changes, "{changes:?}");
            // Runs do not touch: two that did would be one.
            assert!(runs.windows(2).all(|w| w[0].0 + w[0].1 < w[1].0), "{changes:?}");
        }
        assert!(changed_runs(&[], &[]).is_empty());
    }
}

/// Host copies alive (also those only a list, a descriptor pass or a
/// snapshot still holds) and the bytes of title memory they copy.
static LIVE: [std::sync::atomic::AtomicU64; 2] = [const { std::sync::atomic::AtomicU64::new(0) }; 2];

impl Drop for Shadow {
    fn drop(&mut self) {
        if self.place.is_some() {
            // Never counted with the copies (`Shadow::placed`); counted as directly backed.
            crate::inplace::gone(self.window, self.len, self.place_cap);
            crate::residency::direct_freed(self.window, self.len);
            return;
        }
        crate::residency::fallback_freed(self.fallback.0, self.fallback.1);
        LIVE[0].fetch_sub(1, Ordering::Relaxed);
        LIVE[1].fetch_sub(self.len, Ordering::Relaxed);
        if self.kept.get_mut().unwrap_or_else(|e| e.into_inner()).1 {
            KEPT_BYTES.fetch_sub(self.len, Ordering::Relaxed);
        }
        let window = self.window;
        if self.mapped && window {
            WINDOW_MAPPED_BYTES.fetch_sub(self.len, Ordering::Relaxed);
        } else if self.mapped {
            // A write-combined buffer's (`wc_bar`), counted with card sides.
            CARD_BYTES[0].fetch_sub(self.width(), Ordering::Relaxed);
        }
        if let Some(card) = &mut self.card {
            if card.arena == Arena::OnCard {
                ARENA_CARD_BYTES.fetch_sub(card.size, Ordering::Relaxed);
            } else if card.arena == Arena::Spilled {
                ARENA_SPILLED_BYTES.fetch_sub(card.size, Ordering::Relaxed);
            } else if window && self.fallback.0 == 0 {
                // Only a device-local side is charged to the windows' budget: a window whose
                // second side is system memory is in the placement ledger instead.
                WINDOW_CARD_BYTES.fetch_sub(card.size, Ordering::Relaxed);
            } else if !window {
                CARD_BYTES[0].fetch_sub(card.size, Ordering::Relaxed);
            }
            if card.before.get_mut().is_some() {
                CARD_BYTES[1].fetch_sub(card_hash_bytes(card.size), Ordering::Relaxed);
            }
        }
    }
}

/// Whether a copy's snapshot is kept from one submission to the next and
/// only the pieces that changed in between are taken again
/// (`VICTORY_KEEP_SNAPSHOTS=1`; off by default).
///
/// A snapshot is the copy's bytes before a submission, to find what its
/// shaders wrote. Taken anew for every submission it is 1,050 MB of copying
/// a frame (72-86 ms in gameplay, runs 61 and 62) for buffers of which
/// 100 MB changed. Kept, a piece of it is taken again only after something
/// changed the copy there: a refresh from title memory ([`Shadow::copy`]),
/// shader writes found after a submission, or the bytes put back then
/// ([`Shadow::copy_back`]).
///
/// What it assumes, and why it is not on by default: that nothing else
/// writes a copy. A shader that writes a buffer through a view we did not
/// declare as written (we declare the unordered-access views of shaders
/// that can store) changes the copy unseen; with a fresh snapshot that
/// write is simply never put back, with a kept one it would be taken for a
/// write of a later submission and put back then, over whatever the title
/// wrote there since.
fn keeps() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_KEEP_SNAPSHOTS").is_some_and(|v| v == "1"))
}

/// Bytes of the snapshots kept, and the most that may be.
static KEPT_BYTES: AtomicU64 = AtomicU64::new(0);
/// `VICTORY_KEEP_SNAPSHOTS_MB`, 256 unless set (it was 768: run 80, with
/// kept snapshots beside copies in the card's memory, ran the PC out of
/// memory in 27 s; kept snapshots are the PC's memory, all of it resident).
fn kept_most() -> u64 {
    static MOST: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *MOST.get_or_init(|| {
        std::env::var("VICTORY_KEEP_SNAPSHOTS_MB").ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(256) << 20
    })
}

/// The 64 KiB pieces, cut at multiples of 64 KiB of title memory, that
/// hold offsets `[from, to)` of a copy of memory from `start` on
/// (`from < to`); piece 0 holds offset 0.
fn pieces_of(start: usize, from: usize, to: usize) -> std::ops::Range<usize> {
    let first = start / PIECE;
    (start + from) / PIECE - first..(start + to - 1) / PIECE - first + 1
}

/// The offsets that piece `piece` holds of a copy of `len` bytes of memory
/// from `start` on.
fn piece_at(start: usize, len: usize, piece: usize) -> (usize, usize) {
    let first = start / PIECE;
    let lo = ((first + piece) * PIECE).saturating_sub(start);
    let hi = ((first + piece + 1) * PIECE - start).min(len);
    (lo, hi)
}

#[cfg(test)]
mod piece_tests {
    use super::{PIECE, piece_at, pieces_of};

    /// The pieces cover a copy without gaps, each cut where the compare
    /// cuts (at multiples of 64 KiB of title memory).
    #[test]
    fn pieces_cover_the_copy_as_the_compare_cuts_it() {
        for start in [0usize, 1, 4096, PIECE - 1, PIECE, PIECE + 77, 5 * PIECE + 12345] {
            for len in [1usize, 100, PIECE - 1, PIECE, PIECE + 1, 3 * PIECE + 500] {
                let count = pieces_of(start, 0, len).end;
                let mut at = 0;
                for piece in 0..count {
                    let (lo, hi) = piece_at(start, len, piece);
                    assert_eq!(lo, at, "{start} {len} {piece}");
                    // As `Shadow::differing` cuts: to the next multiple.
                    let n = (PIECE - (start + at) % PIECE).min(len - at);
                    assert_eq!(hi, at + n, "{start} {len} {piece}");
                    assert_eq!(pieces_of(start, lo, hi), piece..piece + 1);
                    assert_eq!(pieces_of(start, hi - 1, hi), piece..piece + 1);
                    at = hi;
                }
                assert_eq!(at, len, "{start} {len}");
                assert_eq!(pieces_of(start, 0, len), 0..count);
            }
        }
    }
}

/// The pages of `[a, e)` (title addresses, `a < e`) that a copy whose
/// first page is `base` must take from title memory before it holds the
/// title's bytes: those it never took (`copied` 0), whether or not the
/// title wrote them since tracking began, and those `written` (as
/// `crate::watch::writes` gives it, by page in order) shows written after
/// the copy took them. As [`Shadow::copy_stale`] decides it.
///
/// [`Shadow::stale_under_writes`] and [`Shadow::merge_under_writes`] looked
/// at `written` alone, so a page of a range shaders may be writing that the
/// copy never took, and the title had not written lately, was neither
/// merged nor a reason to settle; the refresh leaves such ranges alone, and
/// shaders read zeros there (fxceless/victory-fork#206: missing geometry
/// with `VICTORY_LATE_WAIT`/`VICTORY_RELAY`).
#[cfg(test)]
fn stale_pages_in(base: usize, copied: &[u64], a: usize, e: usize, written: &[(usize, u64)]) -> Vec<usize> {
    let lo = (a / PAGE).max(base);
    let hi = e.div_ceil(PAGE).min(base + copied.len());
    if lo >= hi {
        return Vec::new();
    }
    // `written`: by page, each once.
    let mut wi = written.partition_point(|&(p, _)| p < lo);
    let mut out = Vec::new();
    for page in lo..hi {
        let at = copied[page - base];
        if at == 0 {
            out.push(page);
            continue;
        }
        while wi < written.len() && written[wi].0 < page {
            wi += 1;
        }
        if wi < written.len() && written[wi].0 == page && written[wi].1 > at {
            out.push(page);
        }
    }
    out
}

fn stale_pages_in_atomic(base: usize, copied: &[AtomicU64], a: usize, e: usize, written: &[(usize, u64)]) -> Vec<usize> {
    (a / PAGE..e.div_ceil(PAGE))
        .filter(|&page| page >= base)
        .filter(|&page| match copied.get(page - base).map(|a| a.load(Ordering::Acquire)) {
            None => false,
            Some(0) => true,
            Some(at) => written
                .binary_search_by_key(&page, |&(p, _)| p)
                .is_ok_and(|i| written[i].1 > at),
        })
        .collect()
}

/// `runs` (from, to, whether the copy held it before), cut in those of pages
/// held before (`pages`: page number and asking, in order) to the parts of
/// each page that were written since (`parts`: a bit for each 4 KiB).
fn by_parts(runs: Vec<(usize, usize, bool)>, pages: &[(usize, u64)], parts: &[u16]) -> Vec<(usize, usize, bool)> {
    const PART: usize = PAGE / 16;
    if parts.iter().all(|&p| p == u16::MAX) {
        return runs;
    }
    let mut out: Vec<(usize, usize, bool)> = Vec::with_capacity(runs.len() + pages.len());
    let mut pages = pages.iter().zip(parts).peekable();
    for (from, to, known) in runs {
        if !known {
            out.push((from, to, known));
            continue;
        }
        while let Some((&(page, _), &parts)) = pages.next_if(|((page, _), _)| page * PAGE < to) {
            for (first, past) in crate::watch::part_runs(parts) {
                let (a, b) = ((page * PAGE + first * PART).max(from), (page * PAGE + past * PART).min(to));
                if a >= b {
                    continue;
                }
                match out.last_mut() {
                    Some((_, end, true)) if *end == a => *end = b,
                    _ => out.push((a, b, true)),
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod landing_tests {
    use super::{KERNEL_PAGE, Shadow};

    /// A page that only a landing wrote is not sent up again; one the title
    /// wrote too is, and so is every page no landing was noted in.
    #[test]
    fn what_a_landing_wrote_is_not_sent_up_again() {
        const PAGES: usize = 6;
        let room = vec![7u8; (PAGES + 1) * KERNEL_PAGE];
        let title = room.as_ptr() as usize;
        let title = title.next_multiple_of(KERNEL_PAGE);
        let mut side = vec![7u8; PAGES * KERNEL_PAGE];
        let copy = Shadow::unbacked(title as u64, side.as_mut_ptr(), side.len() as u64, true);
        let write = |page: usize| {
            // SAFETY: in `room`.
            unsafe { ((title + page * KERNEL_PAGE + 9) as *mut u8).write_volatile(8) }
        };
        let page = |from: usize, to: usize| (title + from * KERNEL_PAGE, title + to * KERNEL_PAGE);
        copy.note_landing(KERNEL_PAGE, 4 * KERNEL_PAGE);
        // Page 2: the title's too.
        write(2);
        let (from, to) = page(0, 6);
        copy.take_landed(from, to);
        let mut dirty = copy.take_dirty();
        dirty.sort_unstable();
        let part = |a: usize, b: usize| (a * KERNEL_PAGE, b * KERNEL_PAGE);
        assert_eq!(super::joined(dirty), [part(0, 1), part(2, 3), part(4, 6)]);
        assert_eq!(side[2 * KERNEL_PAGE + 9], 8);
        // Looked at: from here on as any other.
        let (from, to) = page(1, 2);
        copy.take_landed(from, to);
        assert_eq!(copy.take_dirty(), [part(1, 2)]);
        // In part: looked at again when the rest is.
        copy.note_landing(3 * KERNEL_PAGE, 3 * KERNEL_PAGE + 1);
        let (from, to) = page(3, 4);
        copy.take_landed(from, from + 100);
        copy.take_landed(from, to);
        assert_eq!(copy.take_dirty(), []);
        drop(room);
    }

    #[test]
    fn take_batches_dirty_runs_for_whole_and_diff_paths() {
        use super::PAGE;
        const PAGES: usize = 3;
        let mut room = vec![0x11u8; (PAGES + 1) * PAGE];
        let title = (room.as_ptr() as usize).next_multiple_of(PAGE);
        let title_off = title - room.as_ptr() as usize;
        let mut side = vec![0u8; PAGES * PAGE];
        let copy = Shadow::unbacked(title as u64, side.as_mut_ptr(), side.len() as u64, true);
        copy.changes_only.store(true, std::sync::atomic::Ordering::Relaxed);

        // Whole path (`known == false`, `before` unset): marks entire range dirty in one run.
        copy.take(title, title + PAGES * PAGE, false);
        assert_eq!(copy.take_dirty(), [(0, PAGES * PAGE)]);
        assert!(side.iter().all(|&b| b == 0x11));

        // Diff path (`known == true`): modifies two dwords on separate pages.
        room[title_off + 64..title_off + 68].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        room[title_off + 2 * PAGE + 128..title_off + 2 * PAGE + 132].copy_from_slice(&0xCAFE_BABEu32.to_le_bytes());
        copy.take(title, title + PAGES * PAGE, true);
        let mut dirty = copy.take_dirty();
        dirty.sort_unstable();
        assert_eq!(dirty, [(64, 68), (2 * PAGE + 128, 2 * PAGE + 132)]);
        assert_eq!(&side[64..68], &0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(&side[2 * PAGE + 128..2 * PAGE + 132], &0xCAFE_BABEu32.to_le_bytes());

        // Unchanged diff path produces zero dirty runs.
        copy.take(title, title + PAGES * PAGE, true);
        assert_eq!(copy.take_dirty(), []);
    }
}

#[cfg(test)]
mod parts_tests {
    use super::{PAGE, by_parts};

    #[test]
    fn runs_are_cut_to_the_parts_written() {
        const P: usize = PAGE / 16;
        let at = |page: usize, part: usize| page * PAGE + part * P;
        // Pages 10 and 11 again (from the middle of 10's part 1 on), 12
        // never taken, 14 again.
        let runs = vec![
            (at(10, 1) + 100, at(12, 0), true),
            (at(12, 0), at(13, 0), false),
            (at(14, 0), at(14, 9) + 7, true),
        ];
        let pages = [(10, 5), (11, 5), (14, 6)];
        assert_eq!(by_parts(runs.clone(), &pages, &[u16::MAX; 3]), runs);
        assert_eq!(
            by_parts(runs, &pages, &[0b1000_0000_0000_0011, 0b11, 0b10_0000_0000]),
            [
                (at(10, 1) + 100, at(10, 2), true),
                (at(10, 15), at(11, 2), true),
                (at(12, 0), at(13, 0), false),
                (at(14, 9), at(14, 9) + 7, true),
            ]
        );
    }
}

#[cfg(test)]
mod stale_tests {
    use super::*;

    #[test]
    fn pages_never_taken_are_stale_written_or_not() {
        let base = 0x100;
        let copied = [5, 0, 5, 5];
        let at = |page: usize| page * PAGE;
        // Page 0x101 was never taken; page 0x102 was written after it was
        // taken, page 0x103 before.
        let written = [(0x102, 6), (0x103, 4)];
        assert_eq!(stale_pages_in(base, &copied, at(0x100), at(0x104), &written), [0x101, 0x102]);
        // Part of a page counts as the page; pages outside the copy do not.
        assert_eq!(stale_pages_in(base, &copied, at(0x101) + 8, at(0x101) + 16, &[]), [0x101]);
        assert!(stale_pages_in(base, &copied, at(0x104), at(0x106), &[(0x104, 9)]).is_empty());
        // Cursor skips entries below `lo`, gaps between written pages, and entries past `hi`.
        let copied6 = [5, 5, 0, 5, 5, 5];
        let sparse = [(0x0f0, 9), (0x0ff, 9), (0x100, 4), (0x103, 9), (0x105, 7), (0x110, 9)];
        assert_eq!(stale_pages_in(base, &copied6, at(0x100), at(0x106), &sparse), [0x102, 0x103, 0x105]);
    }
}

/// Copies of windows outside buffers let go since the start, and their
/// bytes.
static LET_GO: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// Asks of draws on the 4 MiB grid that took a longer window of their cell
/// there was already instead of making the cell's own, since the start, and
/// the bytes of the windows not made ([`find_any`]). Each would have been
/// more of the PC's memory shared with the card while both lived, and the
/// same memory copied twice.
static TAKEN: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// For the memory line: [`TAKEN`], then what windows cut nearer to what is
/// asked for would not hold of the windows alive ([`trim`]).
#[cfg(feature = "diagnostics")]
pub(crate) fn window_trim() -> [u64; 5] {
    let cut = {
        let loose = LOOSE.read().unwrap_or_else(|e| e.into_inner());
        trim(loose.iter().map(|(&(start, bytes), s)| {
            let asked = [s.asked[0].load(Ordering::Relaxed), s.asked[1].load(Ordering::Relaxed)];
            (start, bytes, asked, s.unsized_asks.load(Ordering::Relaxed) > 0)
        }))
    };
    [TAKEN[0].load(Ordering::Relaxed), TAKEN[1].load(Ordering::Relaxed), cut[0], cut[1], cut[2]]
}

/// Of `windows` (start, bytes, the lowest and highest address asked for,
/// whether an ask gave no length): the bytes below the tail step of the
/// lowest ask ([`TAIL_STEP`]), memory nothing ever asked for; of them, those
/// in windows asked for without a length, which `VICTORY_WINDOW_TAILS=1`
/// would not make; and the bytes past the 1 MiB line above the highest ask
/// in windows only asked for with a length, which `VICTORY_WINDOW_KB=1024`
/// would not make. Root views read to their cell's end, so nothing is cut
/// above theirs.
#[cfg_attr(not(any(test, feature = "diagnostics")), allow(dead_code))]
fn trim(windows: impl Iterator<Item = (u64, u64, [u64; 2], bool)>) -> [u64; 3] {
    let mut out = [0u64; 3];
    for (start, bytes, [low, high], unsized_ask) in windows {
        if low >= high {
            continue;
        }
        let below = (low & !(TAIL_STEP - 1)).saturating_sub(start).min(bytes);
        out[0] += below;
        if unsized_ask {
            out[1] += below;
        } else {
            out[2] += (start + bytes).saturating_sub(high.next_multiple_of(1 << 20).max(start + below));
        }
    }
    out
}

/// For the memory line: the windows let go since the start and their
/// bytes, and of the bytes of the windows alive, how many lie between the
/// lowest and the highest address ever asked for in each.
#[cfg(any(test, feature = "diagnostics"))]
pub(crate) fn windows() -> [u64; 3] {
    let asked: u64 = {
        let loose = LOOSE.read().unwrap_or_else(|e| e.into_inner());
        loose
            .values()
            .map(|s| {
                let low = s.asked[0].load(Ordering::Relaxed);
                let high = s.asked[1].load(Ordering::Relaxed);
                high.saturating_sub(low)
            })
            .sum()
    };
    [LET_GO[0].load(Ordering::Relaxed), LET_GO[1].load(Ordering::Relaxed), asked]
}

/// For the memory line, of the windows alive: the bytes of their pages
/// ever copied from title memory (the rest of each window is memory the
/// host zeroed and nothing read: what a window made no bigger than what is
/// read would not hold); the windows a descriptor slot shows and their
/// bytes (they stay until the title writes the slot again); the windows a
/// list or a pass over the heap holds and their bytes; the windows asked
/// for without a length (root views, which keep the 4 MiB grid) and their
/// bytes; and the window grid in bytes ([`window`]).
#[cfg(feature = "diagnostics")]
pub(crate) fn window_use() -> [u64; 8] {
    let mut out = [0u64; 8];
    let loose = LOOSE.read().unwrap_or_else(|e| e.into_inner());
    for s in loose.values() {
        let pages = s.copied.iter().filter(|at| at.load(Ordering::Relaxed) != 0).count() as u64;
        out[0] += (pages * PAGE as u64).min(s.len);
        if crate::host::references(&s.buffer) > 1 {
            out[1] += 1;
            out[2] += s.len;
        }
        if Arc::strong_count(s) > 1 {
            out[3] += 1;
            out[4] += s.len;
        }
        if s.unsized_asks.load(Ordering::Relaxed) > 0 {
            out[5] += 1;
            out[6] += s.len;
        }
    }
    out[7] = window();
    out
}

/// Lets go of the copies of windows outside buffers that nothing names any
/// more. They were never freed, and the world's streaming keeps asking for
/// new ones: 648 windows (2.8 GB) when the cutscene began, 974 (4.3 GB)
/// eight minutes later (run 24). A window goes when
/// - only the table of windows holds its copy: no list not yet reset reads
///   or writes it, no pass over the heap keeps its range, no submission is
///   comparing it;
/// - only the copy holds its host buffer: no descriptor slot views it (a
///   slot keeps the buffer it views, `HostHeap::kept`), so no draw can read
///   it through a slot made earlier;
/// - nothing asked for it for `IDLE_MS` and `IDLE_FRAMES` frames.
///
/// The next read of that memory makes a new copy and copies the window
/// again. Called before a submission starts, by the thread that submits.
pub(crate) fn let_go_idle() {
    const IDLE_FRAMES: u64 = 4;
    trim_exact_pool(crate::residency::pressured());
    let_go_taken_over();
    let gone: Vec<Arc<Shadow>> = {
        // Held from the look to the removal: `loose` hands a copy out
        // under the same lock, so none is handed out in between.
        let mut map = LOOSE.write().unwrap_or_else(|e| e.into_inner());
        if map.is_empty() {
            return;
        }
        let idle_ms = crate::host::ram_idle_ms(crate::host::available_physical_ram());
        let card_ms = card_windows_idle_ms();
        let idle: Vec<(u64, u64)> = map
            .iter()
            .filter(|(_, s)| {
                let ms = if card_ms > 0 && s.card.is_some() { idle_ms.min(card_ms) } else { idle_ms };
                Arc::strong_count(s) == 1
                    && crate::host::long_ago(s.used.load(Ordering::Relaxed), ms, IDLE_FRAMES)
                    && crate::host::references(&s.buffer) == 1
                    // Slots made before a window went to the card late
                    // show its CPU's side ([`card_late_windows`]).
                    && s.card.as_ref().is_none_or(|c| c.staging.shared().is_none_or(|b| crate::host::references(b) == 1))
            })
            .map(|(key, _)| *key)
            .collect();
        idle.into_iter().filter_map(|key| map.remove(&key)).collect()
    };
    card_late_windows();
    if !gone.is_empty() {
        let (went, bytes) = (gone.len(), gone.iter().map(|s| s.len).sum::<u64>());
        crate::host::trail(|| {
            format!("sweep: {went} host copies of windows of title memory let go ({} KiB), held by no list and no slot", bytes >> 10)
        });
    }
    for shadow in gone {
        LET_GO[0].fetch_add(1, Ordering::Relaxed);
        LET_GO[1].fetch_add(shadow.len, Ordering::Relaxed);
        // Nothing runs now and nothing names it: freed at once unless a
        // submission is running after all.
        crate::host::retire(shadow);
    }
}

/// Host copies alive and the bytes of title memory they copy (counters only:
/// the always-on process memory: line, crate::procmem).
pub(crate) fn live_copies() -> [u64; 2] {
    [LIVE[0].load(Ordering::Relaxed), LIVE[1].load(Ordering::Relaxed)]
}

/// For the memory line: host copies alive and their bytes, of them the
/// windows of memory outside buffers and their bytes, and the snapshot
/// buffers kept for reuse and the bytes they reserve.
#[cfg(any(test, feature = "diagnostics"))]
pub(crate) fn memory() -> [u64; 6] {
    #[cfg(feature = "diagnostics")]
    if census_due() {
        same_bytes();
    }
    let (windows, window_bytes) = {
        let loose = LOOSE.read().unwrap_or_else(|e| e.into_inner());
        // Each copy once: a window may stand under several keys.
        let mut seen = std::collections::HashSet::new();
        let bytes: u64 = loose
            .values()
            .filter(|s| seen.insert(Arc::as_ptr(s) as usize))
            .map(|s| s.len)
            .sum();
        (seen.len() as u64, bytes)
    };
    let (kept, kept_bytes) = {
        let pool = POOL.lock().unwrap_or_else(|e| e.into_inner());
        (
            pool.idle.len() as u64,
            pool.idle.iter().map(|v| v.bytes.capacity() as u64).sum::<u64>(),
        )
    };
    [
        LIVE[0].load(Ordering::Relaxed),
        LIVE[1].load(Ordering::Relaxed),
        windows,
        window_bytes,
        kept,
        kept_bytes,
    ]
}

/// Whether [`same_bytes`] is to run now: once, at the first memory line
/// `VICTORY_DUP_CENSUS` seconds or more after the first (off without it).
#[cfg(feature = "diagnostics")]
fn census_due() -> bool {
    static AFTER: std::sync::OnceLock<Option<(std::time::Instant, u64)>> = std::sync::OnceLock::new();
    static DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let Some((first, after)) = *AFTER.get_or_init(|| {
        let after = std::env::var("VICTORY_DUP_CENSUS").ok()?.parse().ok()?;
        Some((std::time::Instant::now(), after))
    }) else {
        return false;
    };
    first.elapsed().as_secs() >= after && !DONE.swap(true, Ordering::Relaxed)
}

/// Logs how much of the host copies of title memory holds the same bytes
/// as another copy: whole copies, and 64 KiB pieces (from each copy's
/// first byte) the same as a piece seen before or all zeros; the title
/// memory under more than one copy; and the bytes the host buffers take
/// beyond the title's (each is its own committed resource: 64 KiB lines,
/// and no buffer goes on the 4 KiB line, on any card). Windows in card
/// memory the CPU maps are not read (reads there are slow), copies placed
/// on title memory are no copies. A one-off: it reads every copy, about
/// 4 GB, on the thread of the memory line, and bytes changing meanwhile
/// only blur it.
#[cfg(feature = "diagnostics")]
fn same_bytes() {
    let started = std::time::Instant::now();
    let mut copies: Vec<Arc<Shadow>> = Vec::new();
    {
        let mut seen = std::collections::HashSet::new();
        let mut take = |s: &Arc<Shadow>| {
            if seen.insert(Arc::as_ptr(s) as usize) {
                copies.push(s.clone());
            }
        };
        BUFFERS.read().unwrap_or_else(|e| e.into_inner()).map.values().filter_map(|e| e.shadow.as_ref()).for_each(&mut take);
        LOOSE.read().unwrap_or_else(|e| e.into_inner()).values().for_each(&mut take);
        EXACT.map.read().unwrap_or_else(|e| e.into_inner()).values().for_each(|(s, _)| take(s));
    }
    copies.retain(|s| s.place.is_none());
    let mapped = copies.iter().filter(|s| s.mapped).count();
    copies.retain(|s| !s.mapped && !s.data.is_null());

    // Bytes: looked at, whole copies alike, pieces alike (windows,
    // buffers, card copies), pieces of zeros; then the host buffers'
    // width, of copies under 64 KiB their bytes, width and 4 KiB lines.
    let mut b = [0u64; 10];
    // Of the zeros and of the copies alike whole: bytes in windows, buffers
    // and card copies.
    let (mut zero_in, mut alike_in) = ([0u64; 3], [0u64; 3]);
    let mut alike_copies = 0u64;
    let mut small = 0u64;
    let mut wholes = std::collections::HashSet::new();
    let mut pieces = std::collections::HashSet::new();
    let mut zeros: std::collections::HashMap<usize, blake3::Hash> = std::collections::HashMap::new();
    let mut spans = Vec::with_capacity(copies.len());
    for s in &copies {
        let len = s.len as usize;
        let kind = if s.card.is_some() { 2 } else if s.window { 0 } else { 1 };
        // SAFETY: the copy is alive (held here) and its mapping `len` bytes.
        let bytes = unsafe { std::slice::from_raw_parts(s.data.cast_const(), len) };
        let mut whole = blake3::Hasher::new();
        for piece in bytes.chunks(PIECE) {
            let hash = blake3::hash(piece);
            whole.update(hash.as_bytes());
            let zero = *zeros.entry(piece.len()).or_insert_with(|| blake3::hash(&vec![0u8; piece.len()]));
            let n = piece.len() as u64;
            if hash == zero {
                b[4] += n;
                zero_in[kind] += n;
            } else if !pieces.insert((piece.len(), hash)) {
                b[1 + kind] += n;
            }
        }
        if !wholes.insert((len, whole.finalize())) {
            alike_copies += 1;
            b[5] += s.len;
            alike_in[kind] += s.len;
        }
        b[0] += s.len;
        b[6] += s.width();
        if s.len < PIECE as u64 {
            small += 1;
            b[7] += s.len;
            b[8] += s.width();
            b[9] += s.len.next_multiple_of(KERNEL_PAGE as u64);
        }
        spans.push((s.start, s.start + s.len));
    }
    spans.sort_unstable();
    let mut under = 0u64;
    let mut reach = 0u64;
    for (start, end) in spans {
        under += end.saturating_sub(start.max(reach));
        reach = reach.max(end);
    }
    let mb = |v: u64| v >> 20;
    tracing::info!(
        "memory, the same bytes in host copies of title memory (VICTORY_DUP_CENSUS, once, {} ms): {} copies {} MB read, \
         {mapped} windows in card memory the CPU maps not read; {alike_copies} copies the same as another whole, {} MB \
         ({} MB windows, {} MB buffers, {} MB card copies); of 64 KiB pieces, the same as another: {} MB in windows, \
         {} MB in buffers, {} MB in copies in the card's memory, and {} MB all zeros ({} MB windows, {} MB buffers, \
         {} MB card copies); title memory under more than one copy: {} MB; host buffers {} MB for {} MB of title memory, \
         of them {small} under 64 KiB {} MB for {} KB (on 4 KiB lines {} KB)",
        started.elapsed().as_millis(),
        copies.len(),
        mb(b[0]),
        mb(b[5]),
        mb(alike_in[0]),
        mb(alike_in[1]),
        mb(alike_in[2]),
        mb(b[1]),
        mb(b[2]),
        mb(b[3]),
        mb(b[4]),
        mb(zero_in[0]),
        mb(zero_in[1]),
        mb(zero_in[2]),
        mb(b[0] - under),
        mb(b[6]),
        mb(b[0]),
        mb(b[8]),
        b[7] >> 10,
        b[9] >> 10,
    );
}

// SAFETY: D3D12 resources are free-threaded; `data` is a persistent mapping
// written only on the submitting thread.
unsafe impl Send for Shadow {}
// SAFETY: as above.
unsafe impl Sync for Shadow {}

impl Shadow {
    /// The host GPU address of a title address inside the buffer.
    pub(crate) fn gpu(&self, address: u64) -> u64 {
        self.gpu + (address - self.start)
    }

    /// Cached GPU virtual address shaders bind for host and card copies
    /// (`self.buffer`'s own VA; in-place copies include their window offset).
    #[inline]
    pub(crate) fn buffer_gpu(&self) -> u64 {
        debug_assert!(self.place.is_none(), "buffer_gpu on an in-place copy");
        self.gpu
    }

    /// The title memory the copy is of: its start and length.
    pub(crate) fn span(&self) -> (u64, u64) {
        (self.start, self.len)
    }

    /// The offset of a title address in the copy, if it lies in it.
    pub(crate) fn offset_in(&self, address: u64) -> Option<u64> {
        address.checked_sub(self.start).filter(|&at| at < self.len)
    }

    /// Bytes from a title address to the buffer's end.
    pub(crate) fn left(&self, address: u64) -> u64 {
        (self.start + self.len).saturating_sub(address)
    }

    /// Whether the memory behind the copy turned out not to be write-watched:
    /// every refresh then copies its whole range.
    pub(crate) fn unwatched(&self) -> bool {
        self.watched.load(Ordering::Relaxed) == NOT_WATCHED
    }

    /// Whether a submission asks the kernel about the copy's ranges ahead:
    /// not of memory that is not watched, nor of view memory, which the
    /// kernel would refuse (and with it the ranges asked about together).
    pub(crate) fn asked_ahead(&self) -> bool {
        let watched = self.watched.load(Ordering::Relaxed);
        watched != NOT_WATCHED && (watched != GUARDED || !crate::watch::light())
    }

    /// The copy's own number (see the field).
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// Whether it is no copy but title memory in place (`crate::inplace`).
    pub(crate) fn in_place(&self) -> bool {
        self.place.is_some()
    }

    /// Offset of a title address from the buffer's start.
    pub(crate) fn offset(&self, address: u64) -> u64 {
        address - self.start + self.place.as_ref().map_or(0, |place| place.1)
    }

    /// Title memory `[start, start + len)` in place: `placed` is a buffer
    /// over it in a heap opened on it. Shaped as a copy so that everything
    /// that binds, views or keeps a copy works on it unchanged; what
    /// copies does nothing ([`Shadow::update`], [`Shadow::gpu_writes`]).
    fn placed(placed: crate::inplace::Placed, start: u64, len: u64, window: bool) -> Shadow {
        crate::host::name(&placed.buffer, || format!("title memory {start:#x}+{len:#x} in place"));
        let mut shadow = Shadow::new(placed.buffer, start as *mut u8, placed.gpu, start, len);
        // Not a copy: not counted with them, and nothing asks what the
        // title wrote there.
        LIVE[0].fetch_sub(1, Ordering::Relaxed);
        LIVE[1].fetch_sub(len, Ordering::Relaxed);
        *shadow.watched.get_mut() = NOT_WATCHED;
        shadow.window = window;
        shadow.place = Some((placed.heap, placed.bias));
        shadow.place_keep = placed.keep;
        shadow.place_cap = placed.cap_bytes;
        shadow.place_active = Some(crate::inplace::PlacedActive::begin());
        crate::residency::direct_add(window, len);
        shadow
    }

    /// Brings `len` bytes at `address` up to date when `list` is submitted,
    /// and keeps the copy alive until the list is reset.
    pub(crate) fn refresh(self: &Arc<Self>, list: &HostList, address: u64, len: u64) {
        let len = len.min(self.start + self.len - address);
        #[cfg(feature = "diagnostics")]
        crate::facewatch::asked(self.face_side(), address, len);
        list.defer_refresh(self, address as usize, len as usize);
        self.forward(address, len, |before, address, len| before.refresh(list, address, len));
    }

    /// With [`grow`]: `f` for each window this one took the place of that a
    /// descriptor slot still shows, with the part of `[address, address +
    /// len)` it holds. Only those: [`TAKEN_OVER`] holds each until it is let
    /// go, and forwarding to one no slot shows would put it in this list
    /// too, so that one in use every frame would keep it for good.
    fn forward(&self, address: u64, len: u64, f: impl Fn(&Arc<Shadow>, u64, u64)) {
        if !grow() {
            return;
        }
        let before: Vec<Arc<Shadow>> = {
            let mut before = self.before_me.lock().unwrap_or_else(|e| e.into_inner());
            if before.is_empty() {
                return;
            }
            before.retain(|w| w.strong_count() > 0);
            before
                .iter()
                .filter_map(std::sync::Weak::upgrade)
                .filter(|s| crate::host::references(&s.buffer) > 1)
                .collect()
        };
        for shadow in before {
            if let Some((from, bytes)) = overlap(address, len, shadow.start, shadow.len) {
                f(&shadow, from, bytes);
            }
        }
    }

    /// With [`grow`]: whether a longer window took this one's place.
    pub(crate) fn is_taken_over(&self) -> bool {
        self.taken_over.load(Ordering::Relaxed)
    }

    #[cfg(feature = "diagnostics")]
    fn face_side(&self) -> crate::facewatch::Side {
        crate::facewatch::Side {
            id: self.id,
            in_place: self.place.is_some(),
            window: self.window,
            card: self.card.is_some(),
            start: self.start,
            len: self.len,
        }
    }

    /// The bytes of the host buffer.
    pub(crate) fn width(&self) -> u64 {
        // SAFETY: a live buffer.
        *self.width.get_or_init(|| unsafe { self.buffer.GetDesc() }.Width)
    }

    fn new(buffer: ID3D12Resource, data: *mut u8, gpu: u64, start: u64, len: u64) -> Shadow {
        let pages = (start + len).div_ceil(PAGE as u64) - start / PAGE as u64;
        LIVE[0].fetch_add(1, Ordering::Relaxed);
        LIVE[1].fetch_add(len, Ordering::Relaxed);
        Shadow {
            landings: Mutex::default(),
            landing: Default::default(),
            width: Default::default(),
            buffer,
            data,
            gpu,
            start,
            len,
            copy_lock: Mutex::new(()),
            copied: (0..pages as usize).map(|_| AtomicU64::new(0)).collect(),
            ranged_seq: AtomicU64::new(0),
            ranged: [const { (AtomicUsize::new(0), AtomicUsize::new(0), AtomicU64::new(0)) }; 2],
            memo: (0..if range_memo() && len > 4096 { MEMO_SLOTS } else { 0 })
                .map(|_| (AtomicUsize::new(0), AtomicUsize::new(0), AtomicU64::new(0)))
                .collect(),
            watched: AtomicU8::new(0),
            pending: Mutex::default(),
            has_pending: std::sync::atomic::AtomicBool::new(false),
            flights: Mutex::default(),
            before: Mutex::default(),
            merging: Box::new(std::array::from_fn(|_| RwLock::default())),
            kept: Mutex::default(),
            used: AtomicU64::new(crate::host::moment()),
            frames: Default::default(),
            asked: [AtomicU64::new(u64::MAX), AtomicU64::new(0)],
            unsized_asks: AtomicU64::new(0),
            written: Default::default(),
            id: {
                static NEXT: AtomicU64 = AtomicU64::new(1);
                NEXT.fetch_add(1, Ordering::Relaxed)
            },
            card: None,
            window: false,
            changes_only: Default::default(),
            wc: AtomicU8::new(0),
            mapped: false,
            place: None,
            place_keep: None,
            place_cap: 0,
            place_active: None,
            fallback: (0, crate::residency::Fallback::ViewCopy),
            before_me: Mutex::default(),
            taken_over: Default::default(),
        }
    }

    /// `[address, address + len)` cut to the buffer, as offsets in the copy.
    fn inside(&self, address: usize, len: usize) -> (usize, usize) {
        let (start, end) = (self.start as usize, (self.start + self.len) as usize);
        let from = address.clamp(start, end);
        (from - start, (address + len).clamp(from, end) - start)
    }

    /// Acquires shared locks on every [`MERGE_STRIPES`] bucket covering
    /// title pages `[first_page, last_page)`, in strictly ascending stripe order.
    fn merge_read_pages(&self, first_page: usize, last_page: usize) -> Vec<std::sync::RwLockReadGuard<'_, ()>> {
        let mut mask = merge_mask(first_page, last_page);
        let mut guards = Vec::with_capacity(mask.count_ones() as usize);
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            guards.push(self.merging[idx].read().unwrap_or_else(|e| e.into_inner()));
            mask &= mask - 1;
        }
        guards
    }

    /// Acquires exclusive locks on every [`MERGE_STRIPES`] bucket covering
    /// title pages `[first_page, last_page)`, in strictly ascending stripe order.
    fn merge_write_pages(&self, first_page: usize, last_page: usize) -> Vec<std::sync::RwLockWriteGuard<'_, ()>> {
        let mut mask = merge_mask(first_page, last_page);
        let mut guards = Vec::with_capacity(mask.count_ones() as usize);
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            guards.push(self.merging[idx].write().unwrap_or_else(|e| e.into_inner()));
            mask &= mask - 1;
        }
        guards
    }

    /// Shaders of `list` may write `[address, address + len)` of the copy
    /// (unordered access): after the list's submission has run, the range
    /// is copied back into title memory, where the title reads it; until
    /// then no refresh copies title memory over it. Call after the
    /// [`Shadow::refresh`] that gives the shaders the title's data.
    ///
    /// shortcut: what shaders wrote is found by keeping the range's bytes
    /// before the submission (a copy per declared range and submission);
    /// a GPU-side dirty mask would save that if big ranges make it slow.
    pub(crate) fn gpu_writes(self: &Arc<Self>, list: &HostList, address: u64, len: u64) {
        // A slot made before a longer window took the place of this one's
        // window may be what the shaders write through.
        self.forward(address, len, |before, address, len| before.gpu_writes(list, address, len));
        #[cfg(feature = "diagnostics")]
        crate::facewatch::wrote(self.face_side(), address, len);
        // In place the shaders write title memory itself: no snapshot, no
        // compare, nothing to copy back, and no wait on its account.
        // shortcut: another host copy of the same bytes (a title buffer
        // inside this one with a copy of its own, a texture in it) is not
        // told: the card's writes are not seen by write watching.
        if self.place.is_some() {
            list.note_batch_write(address, len);
            // In place the shaders write title memory itself: no snapshot, no compare and nothing
            // to copy back. The range is still declared, so the copy machinery and the late waits
            // know a flight may write these title bytes: a CPU step that reads them (a refresh of
            // an overlapping copy, a fill of upload memory, a buffer copy) then waits for the
            // flight instead of reading ahead of the GPU's writes.
            // shortcut (pre-existing, not placement's): a host copy of the same bytes that a
            // shader writes through a *different* copy is not told: the card's writes are not
            // seen by write watching.
            self.written.store(true, Ordering::Relaxed);
            let len = len.min(self.left(address));
            list.defer_gpu_write(self, address as usize, len as usize);
            return;
        }
        // `VICTORY_UNIFIED_BACK`: the memory class of each piece decides.
        if unified_back().is_some() {
            self.written.store(true, Ordering::Relaxed);
            let wc_left = if wc_pieces_any() {
                wc_no_back_cutoff().is_some_and(|min| self.len >= min) || self.mapped && !self.window
            } else {
                (self.card.is_some() && wc_no_back_cutoff().is_some_and(|min| self.len >= min)
                    || self.mapped && !self.window)
                    && (wc_pieces() || self.write_combined())
            };
            for (a, b) in unified_pieces(address, len.min(self.left(address)), false, wc_left, Some(self)) {
                list.defer_gpu_write(self, a as usize, (b - a) as usize);
            }
            return;
        }
        // Write-combined title memory, which the title's CPU does not read
        // (`VICTORY_WC_NO_BACK`, and always for `VICTORY_WC_BAR`'s copies,
        // which the CPU would read through the bus): what shaders write stays
        // on the card.
        if (self.card.is_some() && wc_no_back_cutoff().is_some_and(|min| self.len >= min)
            || wc_no_back_pc() && self.card.is_none() && !self.mapped && wc_no_back_cutoff().is_some_and(|min| self.len >= min)
            || self.mapped && !self.window)
            && self.write_combined()
        {
            let clamped = len.min(self.left(address));
            list.note_batch_write(address, clamped);
            self.written.store(true, Ordering::Relaxed);
            WC_LEFT.fetch_add(clamped, Ordering::Relaxed);
            if unified_stats() {
                unified_pieces(address, clamped, true, false, None);
            }
            return;
        }
        self.written.store(true, Ordering::Relaxed);
        let len = len.min(self.left(address));
        if unified_stats() {
            unified_pieces(address, len, false, false, None);
        }
        list.defer_gpu_write(self, address as usize, len as usize);
    }

    /// Shaders of `list` may write `[address, address + len)` through an
    /// unordered-access view. Unlike [`Shadow::gpu_writes`] (which also serves
    /// explicit host-recorded `CopyBufferRegion` destinations), this subtracts
    /// sub-ranges whose title page protection forbids GPU writes
    /// ([`title_memory_gpu_readonly`]) when `VICTORY_GPU_RO_SKIP` is enabled.
    pub(crate) fn shader_writes(self: &Arc<Self>, list: &HostList, address: u64, len: u64, pipeline: usize) {
        let _ = pipeline;
        if self.place.is_some() {
            list.note_batch_write(address, len);
            return;
        }
        // `VICTORY_UNIFIED_BACK`: the memory class of each piece decides.
        if unified_back().is_some() {
            let len = len.min(self.left(address));
            if len == 0 {
                return;
            }
            self.written.store(true, Ordering::Relaxed);
            let wc_left = if wc_pieces_any() {
                wc_no_back() && self.len >= wc_no_back_min() || self.mapped && !self.window
            } else {
                (self.card.is_some() && wc_no_back() && self.len >= wc_no_back_min() || self.mapped && !self.window)
                    && (wc_pieces() || self.write_combined())
            };
            for (a, b) in unified_pieces(address, len, false, wc_left, Some(self)) {
                #[cfg(feature = "diagnostics")]
                crate::host::wide_write(a, b - a, pipeline);
                list.defer_gpu_write(self, a as usize, (b - a) as usize);
            }
            return;
        }
        if (self.card.is_some() && wc_no_back() && self.len >= wc_no_back_min()
            || wc_no_back_pc() && self.card.is_none() && !self.mapped && wc_no_back() && self.len >= wc_no_back_min()
            || self.mapped && !self.window)
            && self.write_combined()
        {
            let clamped = len.min(self.left(address));
            list.note_batch_write(address, clamped);
            self.written.store(true, Ordering::Relaxed);
            WC_LEFT.fetch_add(clamped, Ordering::Relaxed);
            if unified_stats() {
                unified_pieces(address, clamped, true, false, None);
            }
            return;
        }
        let len = len.min(self.left(address));
        if len == 0 {
            return;
        }
        if unified_stats() {
            unified_pieces(address, len, false, false, None);
        }
        if gpu_ro_skip()
            && let Some(ranges) = writable_subranges(address, len)
        {
            let kept: u64 = ranges.iter().map(|&(a, b)| b - a).sum();
            let clipped = len - kept;
            GPU_RO_LEFT.fetch_add(clipped, Ordering::Relaxed);
            {
                static LOGGED: Mutex<Option<std::collections::HashSet<(u64, u64)>>> = Mutex::new(None);
                let mut seen = LOGGED.lock().unwrap_or_else(|e| e.into_inner());
                let set = seen.get_or_insert_with(Default::default);
                if set.len() < 64 && set.insert((address, len)) {
                    let kept_desc: Vec<String> = ranges.iter().map(|&(a, b)| format!("{a:#x}..{b:#x}")).collect();
                    tracing::info!(
                        declared = format_args!("{address:#x}..{:#x}", address + len),
                        clipped_mb = format_args!("{:.1}", clipped as f64 / 1e6),
                        kept = kept_desc.join(", "),
                        "shader UAV write clipped GPU-read-only prefix/sub-range (VICTORY_GPU_RO_SKIP=0 disables)"
                    );
                }
            }
            if !ranges.is_empty() {
                self.written.store(true, Ordering::Relaxed);
                for (a, b) in ranges {
                    #[cfg(feature = "diagnostics")]
                    crate::host::wide_write(a, b - a, pipeline);
                    list.defer_gpu_write(self, a as usize, (b - a) as usize);
                }
            }
            return;
        }
        self.written.store(true, Ordering::Relaxed);
        #[cfg(feature = "diagnostics")]
        crate::host::wide_write(address, len, pipeline);
        list.defer_gpu_write(self, address as usize, len as usize);
    }

    /// Whether all of the copy's title memory was asked for write-combined
    /// ([`title_memory_write_combined`]); found once.
    fn write_combined(&self) -> bool {
        // 0 unknown, 1 no, 2 yes.
        match self.wc.load(Ordering::Relaxed) {
            1 => false,
            2 => true,
            _ => {
                let wc = is_write_combined(self.start, self.len);
                self.wc.store(if wc { 2 } else { 1 }, Ordering::Relaxed);
                if wc {
                    tracing::info!(
                        start = format_args!("{:#x}", self.start),
                        len = format_args!("{:#x}", self.len),
                        "write-combined title memory: what shaders write in its copy is not copied back (VICTORY_WC_NO_BACK)"
                    );
                }
                wc
            }
        }
    }

    /// At submission, after the range's refresh: a submitted list's shaders
    /// write this range. Its bytes are kept to tell later what the GPU wrote:
    /// one snapshot per copy and submission, each byte taken once, when the
    /// first range holding it is declared (the world declares overlapping
    /// views of its 174 MB heap dozens of times, from different offsets: a
    /// snapshot grown to cover each was copied whole every time), in reused
    /// memory (fresh snapshots cost ~2.3 million page faults per world
    /// frame).
    pub(crate) fn writing(&self, address: usize, len: usize) {
        if self.place.is_some() {
            return;
        }
        let range = (address, address + len);
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        // With the copy-back on its own thread: counted for this submission
        // (once), whether or not an earlier one still holds the range.
        if relay() {
            self.flights.lock().unwrap_or_else(|e| e.into_inner()).declare(range, PREPARED.load(Ordering::Relaxed));
        }
        // Dispatches declare the same ranges thousands of times.
        if pending.contains(&range) {
            return;
        }
        // In the card's memory: no snapshot. What shaders wrote is found on
        // the card (`Host::card_before` reads the declared ranges from the
        // lists).
        if self.card.is_some() {
            pending.push(range);
            self.has_pending.store(true, Ordering::Release);
            return;
        }
        // The parts no declared range holds yet: their bytes are taken now,
        // just after the range's refresh (a part declared earlier has not
        // been refreshed since, and keeps the bytes taken then).
        let mut parts = vec![self.inside(address, len)];
        for &(a, e) in pending.iter() {
            let (a, e) = self.inside(a, e - a);
            let mut rest = Vec::with_capacity(parts.len() + 1);
            for (from, to) in parts {
                if e <= from || a >= to {
                    rest.push((from, to));
                    continue;
                }
                if from < a {
                    rest.push((from, a));
                }
                if e < to {
                    rest.push((e, to));
                }
            }
            parts = rest;
        }
        pending.push(range);
        self.has_pending.store(true, Ordering::Release);
        let taken: usize = parts.iter().map(|&(from, to)| to.saturating_sub(from)).sum();
        BACK_CLASS[usize::from(!self.window)].fetch_add(taken as u64, Ordering::Relaxed);
        let total = self.len as usize;
        let mut before = self.before.lock().unwrap_or_else(|e| e.into_inner());
        let snapshot = before.get_or_insert_with(|| pooled(total));
        if keeps() {
            // Piece by piece, and only the pieces not known current. A
            // piece the part holds whole is current from now on; of a
            // piece it holds partly only the part's bytes are taken, as
            // without the switch, and it is taken again next time (the
            // rest of it may belong to a range declared earlier, whose
            // bytes stay as they were taken).
            let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
            if kept.0.is_empty() {
                kept.0 = vec![false; self.pieces(0, total.max(1)).end];
            }
            for (from, to) in parts {
                if from >= to {
                    continue;
                }
                for piece in self.pieces(from, to) {
                    if kept.0[piece] {
                        continue;
                    }
                    let (lo, hi) = self.piece(piece);
                    let whole = from <= lo && hi <= to;
                    let (lo, hi) = (lo.max(from), hi.min(to));
                    // SAFETY: as below; `hi <= total`.
                    unsafe {
                        std::ptr::copy_nonoverlapping(self.data.add(lo), snapshot.as_mut_ptr().add(lo), hi - lo);
                    }
                    kept.0[piece] = whole;
                }
            }
            return;
        }
        if wide_back() {
            // Noted, and taken with the submission's other snapshots when
            // its refreshes are done (`take_snapshots`): the range is
            // declared from here on, so nothing changes its bytes before
            // then. The snapshot's memory stays where it is until the
            // range is done with (`copy_back_done`).
            let mut snaps = SNAPS.lock().unwrap_or_else(|e| e.into_inner());
            let (data, snapshot) = (self.data as usize, snapshot.as_mut_ptr() as usize);
            snaps.extend(parts.into_iter().filter(|&(from, to)| from < to).map(|(from, to)| (data + from, snapshot + from, to - from)));
            return;
        }
        for (from, to) in parts {
            if from < to {
                // SAFETY: the copy's mapping and the snapshot's allocation
                // (`pooled`) both hold `total` bytes, and `to <= total`.
                unsafe {
                    copy_wide(self.data.add(from), snapshot.as_mut_ptr().add(from), to - from);
                }
            }
        }
    }

    /// After the submission ran: copies the bytes its shaders wrote back
    /// into title memory (unmapped pages left alone), and only those: the
    /// title's threads write the same buffers while the GPU runs (its
    /// command memory shares the big GPU heap with what shaders write), and
    /// putting back the copy's older bytes there broke the title's own
    /// records (a fence list read as -1, title+0x4e9b54a). Returns the bytes
    /// written. The range must lie in ranges declared with
    /// [`Shadow::writing`] and not yet done: `Host::execute` passes the
    /// union of a submission's ranges, each byte once, then calls
    /// [`Shadow::copy_back_done`].
    pub(crate) fn copy_back(&self, address: usize, len: usize) -> usize {
        self.copy_back_with(address, len, None)
    }

    /// Verification mode (`VICTORY_GPU_RO_CHECK=1`): warns if any GPU-to-title
    /// copy-back/merge writes changed bytes inside a GPU-read-only region.
    /// Covers card and non-card copies, compared and uncompared ranges, and
    /// both relay and synchronous paths.
    fn check_gpu_ro_merge(&self, title_at: usize, len: usize, path: &'static str) {
        if !gpu_ro_check() || len == 0 {
            return;
        }
        let at = title_at as u64;
        let len = len as u64;
        if overlaps_gpu_readonly(at, len) {
            static WARNED: AtomicU64 = AtomicU64::new(0);
            let n = WARNED.fetch_add(1, Ordering::Relaxed) + 1;
            if n <= 16 || n.is_power_of_two() {
                tracing::warn!(
                    hit = n,
                    path,
                    range = format_args!("{at:#x}..{:#x}", at + len),
                    shadow = format_args!("{:#x}+{:#x}", self.start, self.len),
                    card = self.card.is_some(),
                    "VICTORY_GPU_RO_CHECK: GPU write merged into a GPU-read-only region"
                );
            }
        }
    }

    /// [`Shadow::copy_back`]; `found`, if given, is the pieces of the range
    /// that differ from the snapshot, found beforehand ([`find_all`]).
    pub(crate) fn copy_back_with(&self, address: usize, len: usize, found: Option<Vec<(usize, usize)>>) -> usize {
        if self.place.is_some() {
            return 0;
        }
        let snapshot = self.before.lock().unwrap_or_else(|e| e.into_inner());
        let mut written = 0;
        let (from, to) = self.inside(address, len);
        let start = self.start as usize;
        self.compared(from, to);
        if let Some(before) = &*snapshot
            && from < to
        {
            // SAFETY: `writing` set the snapshot's bytes of every declared
            // range, at the copy's offsets.
            let before = unsafe { std::slice::from_raw_parts(before.as_ptr().add(from), to - from) };
            // By 64 KiB piece: the copy compared with its bytes before the
            // submission (on several threads: gigabytes a frame, bound by
            // memory speed), title memory read only where the GPU wrote.
            #[cfg(feature = "diagnostics")]
            let scanning = std::time::Instant::now();
            let differing = match found {
                Some(found) => found,
                None => self.differing(from, to, before),
            };
            #[cfg(feature = "diagnostics")]
            let syncing = {
                use crate::copystat::{C, add};
                add(C::BackScanUs, scanning.elapsed().as_micros() as u64);
                add(C::BackDiffer, differing.len() as u64);
                std::time::Instant::now()
            };
            // Where the copy changes (the GPU wrote, and below the title's
            // bytes come in), a kept snapshot is no longer current.
            for &(at, n) in &differing {
                self.changed(at, at + n);
            }
            // Sized to each stretch read (`back_piece`): a zeroed 64 KiB per
            // range, most of whose ranges differ nowhere, was most of the
            // work for small ranges.
            let (mut title, mut mask, mut runs) = (Vec::new(), Vec::new(), Vec::new());
            for (at, n) in differing {
                // SAFETY: inside the mapping; only the submitting thread
                // writes it.
                let host = unsafe { std::slice::from_raw_parts_mut(self.data.add(at), n) };
                let old = &before[at - from..at - from + n];
                let read = |first: usize, title: &mut [u8]| crate::host::read_into((start + at + first) as *const u8, title);
                let Some((first, n)) = back_piece(host, old, &mut title, &mut mask, &mut runs, read) else {
                    continue;
                };
                // Title memory as read, beside it with the card's bytes put
                // in: only the dwords that differ are written.
                let was: Vec<u8> = title.iter().zip(&mask).map(|(now, changed)| now ^ changed).collect();
                if !runs.is_empty() {
                    let put = put_changed(start + at + first, &was[..n], &title[..n]);
                    if put > 0 {
                        self.check_gpu_ro_merge(start + at + first, n, "copy_back");
                    }
                    written += put;
                }
            }
            // Our write shows as a title write at the copy's next refresh,
            // which copies those pages once more (some dozens of MB a
            // frame). Asking about the whole range here, to note them
            // current, cost more: 19-31 askings a frame over 110-174 MB of
            // view memory, each a walk of its guards.
            #[cfg(feature = "diagnostics")]
            crate::copystat::add(crate::copystat::C::BackSyncUs, syncing.elapsed().as_micros() as u64);
        }
        written
    }

    /// Offsets `[from, to)` of the copy are compared with the snapshot: for
    /// the frame line's counts.
    fn compared(&self, from: usize, to: usize) {
        #[cfg(feature = "diagnostics")]
        crate::copystat::add(crate::copystat::C::BackCompared, (to - from) as u64);
        let (bytes, ranges) = if self.window { (2, 5) } else { (3, 6) };
        BACK_CLASS[bytes].fetch_add((to - from) as u64, Ordering::Relaxed);
        BACK_CLASS[ranges].fetch_add(1, Ordering::Relaxed);
        if !self.window && self.len >= 1 << 20 {
            BACK_CLASS[4].fetch_add((to - from) as u64, Ordering::Relaxed);
        }
    }

    /// [`relay`]: the declared range `[address, address + len)` of a copy
    /// in the PC's memory is about to be looked through
    /// (`crate::shadow::find_all`) by the thread that settles: counted as
    /// [`Shadow::copy_back_with`] counts it.
    pub(crate) fn relay_compared(&self, address: usize, len: usize) {
        let (from, to) = self.inside(address, len);
        self.compared(from, to);
    }

    /// [`relay`], for a copy in the PC's memory: offsets `[at, at + n)`
    /// are a 64 KiB piece of a declared range that differed from the
    /// snapshot when it was looked through. What the card wrote there
    /// since the snapshot was last brought up goes into title memory, from
    /// the first to the last such byte, and into the snapshot, so that the
    /// next flight's merge finds only what the card writes from now on.
    /// The copy is read once and never written: a later flight's shaders
    /// may be writing it at this moment. Under the snapshot's lock, which
    /// [`Shadow::merge_under_writes`] holds while it reads title memory
    /// and puts the title's bytes into the copy and the snapshot: the two
    /// never see each other half done. `now` and `title` are scratch
    /// memory. Returns the bytes written to title memory.
    pub(crate) fn relay_merge(&self, at: usize, n: usize, now: &mut Vec<u8>, title: &mut Vec<u8>) -> usize {
        let start = self.start as usize;
        if self.card.is_some() || n == 0 || at + n > self.len as usize {
            return 0;
        }
        let mut snapshot = self.before.lock().unwrap_or_else(|e| e.into_inner());
        let Some(before) = snapshot.as_mut() else {
            return 0;
        };
        now.clear();
        now.reserve(n);
        // SAFETY: inside the copy's mapping (checked above), read into
        // room just reserved; the card may write the mapping meanwhile, and
        // each byte read is one it held at some moment.
        unsafe {
            std::ptr::copy_nonoverlapping(self.data.add(at), now.as_mut_ptr(), n);
            now.set_len(n);
        }
        // SAFETY: the snapshot's allocation holds the copy's length
        // (`writing`), and these offsets are in a range declared and not
        // done with, whose bytes it holds; nothing else touches them
        // without the lock held here.
        let held = unsafe { std::slice::from_raw_parts_mut(before.as_mut_ptr().add(at), n) };
        let Some(first) = first_difference(now, held) else {
            return 0;
        };
        #[cfg(feature = "diagnostics")]
        crate::copystat::add(crate::copystat::C::BackDiffer, 1);
        let last = last_difference(now, held).unwrap_or(first);
        let (at, n) = (at + first, last + 1 - first);
        let (now, held) = (&now[first..=last], &mut held[first..=last]);
        title.clear();
        title.resize(n, 0);
        // Title memory not there: looked at again when the next flight
        // that declared the range lands (the snapshot stays as it is).
        if !crate::host::read_into((start + at) as *const u8, title) {
            return 0;
        }
        let was = title.clone();
        if !merge_piece(now, held, title) {
            return 0;
        }
        let put = put_changed(start + at, &was, title);
        if put > 0 {
            self.check_gpu_ro_merge(start + at, n, "relay_merge");
        }
        put
    }

    /// The 64 KiB pieces (cut at multiples of 64 KiB of title memory) of
    /// `[from, to)` of the copy that differ from `before` (the bytes from
    /// `from` on), as (offset, bytes) in order; compared on several threads
    /// when the range is big.
    fn differing(&self, from: usize, to: usize, before: &[u8]) -> Vec<(usize, usize)> {
        let (start, data) = (self.start as usize, self.data as usize);
        let scan = |a: usize, b: usize| -> Vec<(usize, usize)> {
            let mut found = Vec::new();
            let mut at = a;
            while at < b {
                let n = (PIECE - (start + at) % PIECE).min(b - at);
                // SAFETY: inside the mapping, which nothing writes while a
                // submission's results are compared.
                let host = unsafe { std::slice::from_raw_parts((data + at) as *const u8, n) };
                if host != &before[at - from..at - from + n] {
                    found.push((at, n));
                }
                at += n;
            }
            found
        };
        const PER_THREAD: usize = 16 << 20;
        let threads = ((to - from) / PER_THREAD).clamp(1, 8);
        if threads == 1 {
            return scan(from, to);
        }
        // Cut on piece boundaries, so that every thread sees whole pieces.
        let cut = |i: usize| {
            if i == threads {
                return to;
            }
            let at = from + (to - from) / threads * i;
            scan_boundary(start, from, at)
        };
        let scan = &scan;
        std::thread::scope(|s| {
            let parts: Vec<_> = (0..threads)
                .map(|i| {
                    let (a, b) = (cut(i), cut(i + 1));
                    s.spawn(move || scan(a, b))
                })
                .collect();
            parts
                .into_iter()
                .flat_map(|part| match part.join() {
                    Ok(found) => found,
                    Err(panic) => std::panic::resume_unwind(panic),
                })
                .collect()
        })
    }

    /// After [`Shadow::copy_back`] of a submission's ranges: every submitted
    /// step that declared one of `ranges` (`(address, end)`, as declared) is
    /// done with it (one submission runs at a time), and the snapshot with
    /// the last range.
    ///
    /// With [`relay`] several submissions may hold a range: `ranges` are
    /// those of one of them (each once), and a range is done with when the
    /// last submission that declared it is ([`Flights`]).
    pub(crate) fn copy_back_done(&self, ranges: &[(usize, usize)]) {
        #[cfg(feature = "diagnostics")]
        crate::facewatch::landed(self.face_side(), ranges);
        if self.place.is_some() {
            return;
        }
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if relay() {
            let free = self.flights.lock().unwrap_or_else(|e| e.into_inner()).done(ranges);
            pending.retain(|r| free.binary_search(r).is_err());
        } else {
            pending.retain(|r| !ranges.contains(r));
        }
        self.has_pending.store(!pending.is_empty(), Ordering::Release);
        if !pending.is_empty() || self.card.is_some() {
            return;
        }
        if keeps() {
            // Kept for the next submission, if it is worth it (a megabyte
            // or more) and there is room.
            let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
            if !kept.1 && self.len >= 1 << 20 {
                if KEPT_BYTES.fetch_add(self.len, Ordering::Relaxed) + self.len <= kept_most() {
                    kept.1 = true;
                } else {
                    KEPT_BYTES.fetch_sub(self.len, Ordering::Relaxed);
                }
            }
            if kept.1 {
                return;
            }
            // Given back: nothing of it is current next time. (The lock
            // on the pieces ends here: `copy_back` takes it while it holds
            // the snapshot's.)
            kept.0.clear();
        }
        if let Some(bytes) = self.before.lock().unwrap_or_else(|e| e.into_inner()).take() {
            give_back(bytes);
        }
    }

    /// The 64 KiB pieces (cut at multiples of 64 KiB of title memory, as
    /// [`Shadow::differing`] cuts them) that hold offsets `[from, to)` of
    /// the copy; `from < to`.
    fn pieces(&self, from: usize, to: usize) -> std::ops::Range<usize> {
        pieces_of(self.start as usize, from, to)
    }

    /// The offsets in the copy that piece `piece` holds.
    fn piece(&self, piece: usize) -> (usize, usize) {
        piece_at(self.start as usize, self.len as usize, piece)
    }

    /// The copy's bytes at offsets `[from, to)` change: a kept snapshot is
    /// not current there any more.
    fn changed(&self, from: usize, to: usize) {
        if !keeps() || from >= to {
            return;
        }
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        if kept.0.is_empty() {
            return;
        }
        for piece in self.pieces(from, to) {
            kept.0[piece] = false;
        }
    }

    fn changed_runs(&self, runs: impl IntoIterator<Item = (usize, usize)>) {
        if !keeps() {
            return;
        }
        let mut runs = runs.into_iter().filter(|r| r.0 < r.1).peekable();
        if runs.peek().is_none() {
            return;
        }
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        if kept.0.is_empty() {
            return;
        }
        for (from, to) in runs {
            for piece in self.pieces(from, to) {
                kept.0[piece] = false;
            }
        }
    }

    /// Whether shaders of a submission not yet copied back may be writing
    /// the copy.
    pub(crate) fn writes_pending(&self) -> bool {
        self.has_pending.load(Ordering::Acquire)
    }

    /// Whether one of those submissions may be writing in title memory
    /// `[from, to)`.
    pub(crate) fn writes_pending_in(&self, from: usize, to: usize) -> bool {
        self.has_pending.load(Ordering::Acquire)
            && self.pending.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|&(a, e)| a < to && e > from)
    }

    /// Whether [`Shadow::update`] of `[address, address + len)` would leave
    /// title bytes behind: a range shaders may be writing holds a page the
    /// title wrote since the copy last took it. The answer comes from the
    /// write-watch journal alone, as the submission's one asking left it
    /// (`crate::watch::asked`); where the journal cannot say (memory not
    /// write-watched, a range not asked about) it is yes. A page the copy
    /// never took whole counts as written if the title ever wrote it.
    ///
    /// For submissions sent to the card without a wait
    /// (`crate::host::late`): the ranges are those of flights in the air,
    /// which are then settled before this refresh.
    pub(crate) fn stale_under_writes(&self, address: usize, len: usize) -> bool {
        let (start, end) = (self.start as usize, (self.start + self.len) as usize);
        let (from, to) = (address.max(start), (address + len).min(end));
        if from >= to {
            return false;
        }
        let busy: Vec<(usize, usize)> = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|&&(a, e)| a < to && e > from)
            .map(|&(a, e)| (a.max(from), e.min(to)))
            .collect();
        if busy.is_empty() {
            return false;
        }
        if self.watched.load(Ordering::Relaxed) == NOT_WATCHED {
            return true;
        }
        let base = start / PAGE;
        let _lock = self.copy_lock.lock().unwrap_or_else(|e| e.into_inner());
        busy.into_iter().any(|(a, e)| match crate::watch::asked(a, e) {
            Some((_, written)) => !stale_pages_in_atomic(base, &self.copied, a, e, &written).is_empty(),
            None => true,
        })
    }

    /// Where [`Shadow::stale_under_writes`] says yes: puts the bytes the
    /// title changed into the copy, in the ranges shaders may be writing,
    /// and only those bytes, so that what the shaders write beside them
    /// stays (`crate::host::late_exact`). For each page of such a range
    /// that the title wrote since the copy last took it, title memory as
    /// it is now is compared with what the copy held when the range was
    /// given to the shaders: the copy's CPU side for a copy in the card's
    /// memory (the changed runs go up before the next submission, each a
    /// copy of its own bytes, `runs_left` of them at most), the snapshot
    /// for the others (the changed bytes go into the copy and into the
    /// snapshot, so the compare after the card ran takes them for the
    /// title's and not the shaders').
    ///
    /// Whether the caller must still settle the flights: the journal
    /// cannot say what was written, a snapshot is missing, or `runs_left`
    /// ran out. Pages done before that stay done.
    pub(crate) fn merge_under_writes(&self, address: usize, len: usize, runs_left: &mut usize) -> bool {
        let (start, end) = (self.start as usize, (self.start + self.len) as usize);
        let (from, to) = (address.max(start), (address + len).min(end));
        if from >= to {
            return false;
        }
        let busy: Vec<(usize, usize)> = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|&&(a, e)| a < to && e > from)
            .map(|&(a, e)| (a.max(from), e.min(to)))
            .collect();
        if busy.is_empty() {
            return false;
        }
        if self.watched.load(Ordering::Relaxed) == NOT_WATCHED {
            note_stale(0);
            return true;
        }
        // The declared ranges overlap (views of the title's whole heap from
        // dozens of offsets): as one range each page is asked about and
        // compared once. Every byte of it is in a declared range, and of a
        // copy in the PC's memory in the snapshot.
        let busy = if crate::watch::light() { joined(busy) } else { busy };
        let base = start / PAGE;
        for (a, e) in busy {
            // As the refresh itself asks (`update_free`): the journal if
            // the submission's asking covered the range, else the kernel,
            // else the guards. The journal alone said nothing for copies
            // of view memory, which is guarded and not write-watched, and
            // those were all of run 99's cases: the flights were settled
            // 4-5 times a frame for "0 pages looked at".
            let Some((now, written)) = crate::watch::writes(a, e, true) else {
                note_stale(1);
                return true;
            };
            let stale: Vec<usize> = {
                let _lock = self.copy_lock.lock().unwrap_or_else(|e| e.into_inner());
                stale_pages_in_atomic(base, &self.copied, a, e, &written)
            };
            if stale.is_empty() {
                continue;
            }
            // The lock of the copy's reference (the snapshot, or the
            // CPU's side of a copy in the card's memory), from before
            // title memory is read until the title's bytes are in: with
            // the copy-back on its own thread ([`relay`]) that thread
            // puts what the card wrote into title memory and into the
            // reference under the same lock, and a page read before
            // such a merge and compared after it would take the card's
            // bytes for the title's.
            let merging = self.merge_write_pages(a / PAGE, e.div_ceil(PAGE));
            let mut before = self.before.lock().unwrap_or_else(|e| e.into_inner());
            let held = if self.card.is_some() {
                self.data as usize
            } else {
                before.as_mut().map_or(0, |snapshot| snapshot.as_mut_ptr() as usize)
            };
            if held == 0 {
                note_stale(3);
                return true;
            }
            // A page's part in the range, compared and put in: the runs it
            // changed; unread if the page is not there (left as it is, and
            // looked at again next time), or over if it had too many.
            enum PageMerge {
                Unread,
                Over,
                Merged(Vec<(usize, usize)>, u64),
            }
            struct UnderSlots(Vec<std::cell::UnsafeCell<PageMerge>>);
            // SAFETY: each worker writes exclusively to its own index `i`.
            unsafe impl Sync for UnderSlots {}
            impl UnderSlots {
                unsafe fn write(&self, index: usize, value: PageMerge) {
                    // SAFETY: caller guarantees exclusive access to `index`.
                    unsafe { *self.0[index].get() = value };
                }
            }
            let left = std::sync::atomic::AtomicI64::new(*runs_left as i64);
            let over = std::sync::atomic::AtomicBool::new(false);
            let done = UnderSlots((0..stale.len()).map(|_| std::cell::UnsafeCell::new(PageMerge::Unread)).collect());
            let page_of = |i: usize| -> (usize, usize) { ((stale[i] * PAGE).max(a), ((stale[i] + 1) * PAGE).min(e)) };
            let one = |i: usize| {
                let (lo, hi) = page_of(i);
                if lo < hi && !over.load(Ordering::Relaxed) {
                    // SAFETY: the reference holds the copy's bytes at the
                    // copy's offsets, and these are in a declared range; the
                    // locks held above keep out what else writes them, and
                    // no two pages are the same.
                    let outcome = match unsafe { self.merge_page_under_writes(lo, hi - lo, held as *mut u8, &left) } {
                        Ok(Some((runs, bytes))) => PageMerge::Merged(runs, bytes),
                        Ok(None) => PageMerge::Unread,
                        Err(()) => {
                            over.store(true, Ordering::Relaxed);
                            PageMerge::Over
                        }
                    };
                    // SAFETY: index `i` is written exclusively by this worker.
                    unsafe { done.write(i, outcome) };
                }
            };
            // (Not on the threads of `wide`: the thread that waits there
            // takes whatever work comes, and a landing's takes the lock.)
            if stale.len() > 2 && under_wide() {
                crate::land::each_under(stale.len(), &one);
            } else {
                (0..stale.len()).for_each(one);
            }
            *runs_left = left.into_inner().max(0) as usize;
            let done: Vec<PageMerge> = done.0.into_iter().map(std::cell::UnsafeCell::into_inner).collect();
            let mut total_runs = 0usize;
            for entry in &done {
                if let PageMerge::Merged(runs, _) = entry {
                    total_runs += runs.len();
                }
            }
            if total_runs > 0
                && let Some(card) = &self.card
            {
                let mut dirty = card.dirty.lock().unwrap_or_else(|e| e.into_inner());
                dirty.reserve(total_runs);
                for (i, entry) in done.iter().enumerate() {
                    let PageMerge::Merged(runs, _) = entry else {
                        continue;
                    };
                    if runs.is_empty() {
                        continue;
                    }
                    let lo = (stale[i] * PAGE).max(a);
                    let base_off = lo - start;
                    push_dirty_runs(&mut dirty, runs.iter().map(|&(r, m)| (base_off + r, base_off + r + m)));
                }
                // (Under the lock: what takes the list sees it or finds it set.)
                if !card.touched.swap(true, Ordering::AcqRel)
                    && let Some(me) = card.me.get()
                {
                    TOUCHED.lock().unwrap_or_else(|e| e.into_inner()).push(me.clone());
                }
            }
            drop(before);
            drop(merging);
            let mut pages_read = 0u64;
            let mut total_bytes = 0u64;
            {
                let _lock = self.copy_lock.lock().unwrap_or_else(|e| e.into_inner());
                for (i, entry) in done.iter().enumerate() {
                    match entry {
                        PageMerge::Unread => continue,
                        PageMerge::Over => {
                            pages_read += 1;
                            continue;
                        }
                        PageMerge::Merged(_, bytes) => {
                            pages_read += 1;
                            total_bytes += *bytes;
                        }
                    }
                    let (lo, hi) = ((stale[i] * PAGE).max(a), ((stale[i] + 1) * PAGE).min(e));
                    // Taken, if the range holds all of the page that is in the
                    // copy; else the rest of it is the refresh's, which notes
                    // only whole pages, and the page is looked at again.
                    if lo < hi
                        && (stale[i] * PAGE).max(start) >= a
                        && ((stale[i] + 1) * PAGE).min(end) <= e
                        && let Some(at) = self.copied.get(stale[i] - base)
                    {
                        at.store(now, Ordering::Release);
                    }
                }
            }
            if pages_read > 0 {
                MERGED[0].fetch_add(pages_read, Ordering::Relaxed);
            }
            if total_runs > 0 {
                MERGED[1].fetch_add(total_runs as u64, Ordering::Relaxed);
            }
            if total_bytes > 0 {
                MERGED[2].fetch_add(total_bytes, Ordering::Relaxed);
            }
            drop(done);
            if over.into_inner() {
                note_stale(2);
                return true;
            }
        }
        false
    }

    /// Of [`Shadow::merge_under_writes`]: title memory `[lo, lo + n)`, in one
    /// page, compared with the reference, which begins at `held`, and put in.
    /// The runs that changed and their total bytes, none if it cannot be read,
    /// and an error if there were more to copy one by one than `left`.
    ///
    /// # Safety
    /// The reference holds the copy's length, and nothing else writes these
    /// bytes of it during the call.
    unsafe fn merge_page_under_writes(
        &self,
        lo: usize,
        n: usize,
        held: *mut u8,
        left: &std::sync::atomic::AtomicI64,
    ) -> Result<Option<(Vec<(usize, usize)>, u64)>, ()> {
        thread_local! {
            static TITLE: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
        }
        TITLE.with_borrow_mut(|title| {
            title.resize(PAGE, 0);
            let title = &mut title[..n];
            if !crate::host::read_into(lo as *const u8, title) {
                return Ok(None);
            }
            let at = lo - self.start as usize;
            // SAFETY: the caller's.
            let held = unsafe { std::slice::from_raw_parts_mut(held.add(at), n) };
            if self.card.is_some() {
                // Whole words go up as pairs, all of them in one
                // dispatch: only what is a copy of its own counts.
                let words_under = crate::host::words_under();
                let runs = if words_under { word_runs(lo, title, held) } else { changed_runs(title, held) };
                let copies = if words_under {
                    runs.iter().filter(|&&(r, m)| !crate::host::goes_as_words(at + r, m)).count() as i64
                } else {
                    runs.len() as i64
                };
                if copies > 0 && left.fetch_sub(copies, Ordering::Relaxed) < copies {
                    return Err(());
                }
                let was = (!runs.is_empty() && crate::host::upcheck::on()).then(|| held.to_vec());
                let mut bytes = 0u64;
                for &(r, m) in &runs {
                    held[r..r + m].copy_from_slice(&title[r..r + m]);
                    bytes += m as u64;
                }
                if let Some(was) = was {
                    crate::host::upcheck::note(self.id, at, &was, held);
                }
                return Ok(Some((runs, bytes)));
            }
            let runs = changed_runs(title, held);
            let mut bytes = 0u64;
            for &(r, m) in &runs {
                // SAFETY: inside the copy's mapping. The card may be
                // writing the copy beside these bytes; they are
                // written here and nothing around them.
                unsafe { std::ptr::copy_nonoverlapping(title.as_ptr().add(r), self.data.add(at + r), m) };
                held[r..r + m].copy_from_slice(&title[r..r + m]);
                bytes += m as u64;
            }
            Ok(Some((runs, bytes)))
        })
    }

    /// At submission: copies what changed of `[address, address + len)`
    /// since it was last copied (all of it if the memory is not
    /// write-watched). Returns the bytes copied.
    pub(crate) fn update(&self, address: usize, len: usize) -> usize {
        let n = self.update_ranges(address, len);
        #[cfg(feature = "diagnostics")]
        crate::facewatch::looked(self.face_side(), address as u64, len as u64, self.data.cast_const());
        n
    }

    fn update_ranges(&self, address: usize, len: usize) -> usize {
        // In place: the card reads title memory itself.
        if self.place.is_some() {
            return 0;
        }
        let (start, end) = (self.start as usize, (self.start + self.len) as usize);
        let (from, to) = (address.max(start), (address + len).min(end));
        if from >= to {
            return 0;
        }
        if self.has_pending.load(Ordering::Acquire) {
            let mut busy: Vec<(usize, usize)> = self
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .copied()
                .filter(|&(a, e)| a < to && e > from)
                .collect();
            if !busy.is_empty() {
                // Around ranges shaders are writing: collect the free gaps and
                // ask `watch::writes` ONCE for their whole span instead of once
                // per gap (a large heap like 174 MB `0x28aa0000` can have 20+
                // pending ranges), then copy only the free gaps.
                busy.sort_unstable();
                let mut gaps: Vec<(usize, usize)> = Vec::with_capacity(busy.len() + 1);
                let mut at = from;
                for (a, e) in busy {
                    if a > at {
                        gaps.push((at, a));
                    }
                    at = at.max(e);
                }
                if at < to {
                    gaps.push((at, to));
                }
                return match gaps.as_slice() {
                    [] => 0,
                    &[(a, b)] => self.update_free(a, b),
                    _ => self.update_free_gaps(&gaps),
                };
            }
        }
        self.update_free(from, to)
    }

    /// Whether [`Shadow::update`] of `[address, address + len)` would copy
    /// nothing, and knows it without asking anything
    /// (`crate::watch::nothing_new`). `false` if it would have to ask.
    pub(crate) fn nothing_new(&self, address: usize, len: usize) -> bool {
        if self.place.is_some() {
            return true;
        }
        let (start, end) = (self.start as usize, (self.start + self.len) as usize);
        let (from, to) = (address.max(start), (address + len).min(end));
        if from >= to {
            return true;
        }
        if !matches!(self.watched.load(Ordering::Relaxed), 1 | GUARDED) {
            return false;
        }
        if self.has_pending.load(Ordering::Acquire)
            && self.pending.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|&(a, e)| a < to && e > from)
        {
            return false;
        }
        let (slots, memo) = self.ranged_lockfree_parts(from, to);
        let same = crate::watch::nothing_new_single(from, to, start / PAGE, &self.copied, slots.max(memo));
        // Diagnostics only: the count looks again with the slots alone.
        #[cfg(feature = "diagnostics")]
        if same {
            self.memo_answered(from, to, slots, memo, |slots| {
                crate::watch::nothing_new_single(from, to, start / PAGE, &self.copied, slots)
            });
        }
        #[cfg(feature = "diagnostics")]
        if same {
            use crate::copystat::{C, add};
            add(C::Checked, (to - from) as u64);
            add(C::Unchanged, (to - from) as u64);
        }
        same
    }

    /// What [`Shadow::nothing_new`] of `[from, to)` reads under this copy's
    /// locks: the answer, or the range cut to the buffer with its pages'
    /// notes from `copied`, for [`nothing_new_all`] to answer
    /// with others'. Notes copied out can only be older than the copy's, so
    /// the answer can only be `false` more often.
    fn new_look(&self, from: usize, to: usize) -> Result<(usize, usize, Vec<u64>, u64), bool> {
        if self.place.is_some() {
            return Err(true);
        }
        let (start, end) = (self.start as usize, (self.start + self.len) as usize);
        let (from, to) = (from.max(start), to.min(end));
        if from >= to {
            return Err(true);
        }
        if !matches!(self.watched.load(Ordering::Relaxed), 1 | GUARDED) {
            return Err(false);
        }
        if self.has_pending.load(Ordering::Acquire)
            && self.pending.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|&(a, e)| a < to && e > from)
        {
            return Err(false);
        }
        let (first, last, base) = (from / PAGE, to.div_ceil(PAGE), start / PAGE);
        // The notes as the lock-free readers take them ([`Shadow::nothing_new_with`]).
        let Some(taken) = first.checked_sub(base).and_then(|at| self.copied.get(at..last - base)) else {
            return Err(false);
        };
        Ok((from, to, taken.iter().map(|at| at.load(Ordering::Acquire)).collect(), self.ranged_lockfree(from, to)))
    }

    /// Lock-free [`Shadow::nothing_new`] using a pre-snapshotted `ahead` list
    /// from [`crate::watch::ahead_snapshot_into`]. Acquires zero locks on the
    /// common (no pending shader writes) path.
    #[allow(dead_code)] // the lock-free ask, not wired into the sweep yet
    pub(crate) fn nothing_new_with(&self, ahead: &[(usize, usize)], address: usize, len: usize) -> bool {
        if self.place.is_some() {
            return true;
        }
        let (start, end) = (self.start as usize, (self.start + self.len) as usize);
        let (from, to) = (address.max(start), (address + len).min(end));
        if from >= to {
            return true;
        }
        if !matches!(self.watched.load(Ordering::Relaxed), 1 | GUARDED) {
            return false;
        }
        // Around ranges shaders are writing the refresh asks gap by gap.
        if self.has_pending.load(Ordering::Acquire)
            && self.pending.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|&(a, e)| a < to && e > from)
        {
            return false;
        }
        let (slots, memo) = self.ranged_lockfree_parts(from, to);
        let same = crate::watch::nothing_new_with(ahead, from, to, start / PAGE, &self.copied, slots.max(memo));
        // Diagnostics only: the count looks again with the slots alone.
        #[cfg(feature = "diagnostics")]
        if same {
            self.memo_answered(from, to, slots, memo, |slots| {
                crate::watch::nothing_new_with(ahead, from, to, start / PAGE, &self.copied, slots)
            });
        }
        #[cfg(feature = "diagnostics")]
        if same {
            use crate::copystat::{C, add};
            add(C::Checked, (to - from) as u64);
            add(C::Unchanged, (to - from) as u64);
        }
        same
    }

    /// Lock-free SeqLock read of `ranged` (and the memo) for
    /// [`Shadow::nothing_new_with`].
    fn ranged_lockfree(&self, from: usize, to: usize) -> u64 {
        let (slots, memo) = self.ranged_lockfree_parts(from, to);
        slots.max(memo)
    }

    /// [`Shadow::ranged_lockfree`] as the two slots of `ranged` say it and
    /// as the memo's slot of the range says it.
    fn ranged_lockfree_parts(&self, from: usize, to: usize) -> (u64, u64) {
        loop {
            let s1 = self.ranged_seq.load(Ordering::Acquire);
            if s1 & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let found = self.ranged_parts(from, to);
            std::sync::atomic::fence(Ordering::Acquire);
            if self.ranged_seq.load(Ordering::Relaxed) == s1 {
                return found;
            }
        }
    }

    /// The latest asking after which a range that holds `[from, to)` was
    /// taken whole (0: none is known), in two parts whose greater it is: what
    /// the two slots say, and what the memo's slot
    /// of `[from, to)` says (0 where it holds another range, or none).
    fn ranged_parts(&self, from: usize, to: usize) -> (u64, u64) {
        let held = |slot: &(AtomicUsize, AtomicUsize, AtomicU64)| {
            let a = slot.0.load(Ordering::Relaxed);
            let b = slot.1.load(Ordering::Relaxed);
            let t = slot.2.load(Ordering::Relaxed);
            if a <= from && to <= b { t } else { 0 }
        };
        let slots = self.ranged.iter().map(held).max().unwrap_or(0);
        let memo = self.memo.get(memo_slot(from, to, self.memo.len())).map_or(0, held);
        (slots, memo)
    }

    /// Counts a look that found `[from, to)` as it was ([`Shadow::nothing_new`])
    /// only by the memo: with the two slots alone (`slots`) it would have
    /// been refreshed, and copied ([`MEMO_SAVED`]).
    #[cfg(feature = "diagnostics")]
    fn memo_answered(&self, from: usize, to: usize, slots: u64, memo: u64, same_without: impl FnOnce(u64) -> bool) {
        if memo > slots && !same_without(slots) {
            MEMO_SAVED[0].fetch_add(1, Ordering::Relaxed);
            MEMO_SAVED[1].fetch_add((to - from) as u64, Ordering::Relaxed);
        }
    }
    /// Coalesced [`Shadow::update_free`] over multiple non-overlapping gaps
    /// around pending shader-write ranges: asks [`crate::watch::writes`] ONCE
    /// for `[gaps[0].0, gaps.last().1)` and slices the returned page list per
    /// gap, avoiding dozens of redundant `GUARDS`/`ASKING`/`JOURNAL` lock
    /// round-trips on large heaps with many pending shader writes.
    fn update_free_gaps(&self, gaps: &[(usize, usize)]) -> usize {
        if self.watched.load(Ordering::Relaxed) == NOT_WATCHED {
            return gaps.iter().map(|&(a, b)| self.update_free(a, b)).sum();
        }
        let span_from = gaps[0].0;
        let span_to = gaps[gaps.len() - 1].1;
        let Some((now, written)) = crate::watch::writes(span_from, span_to, true) else {
            return gaps.iter().map(|&(a, b)| self.update_free(a, b)).sum();
        };
        let guarded = crate::watch::guarded(span_from, span_to) || self.watched.load(Ordering::Relaxed) == GUARDED;
        self.watched.store(if guarded { GUARDED } else { 1 }, Ordering::Relaxed);
        let mut total_copied = 0;
        for &(g_from, g_to) in gaps {
            let (first, last) = (g_from / PAGE, g_to.div_ceil(PAGE));
            let lo = written.partition_point(|&(p, _)| p < first);
            let hi = written.partition_point(|&(p, _)| p < last);
            let copied = self.copy_stale(g_from, g_to, now, &written[lo..hi]);
            total_copied += copied;
            self.refresh_check(g_from, g_to);
            #[cfg(feature = "diagnostics")]
            {
                use crate::copystat::{C, add};
                add(C::Checked, (g_to - g_from) as u64);
                add(C::Unchanged, (g_to - g_from).saturating_sub(copied) as u64);
            }
        }
        total_copied
    }

    /// [`Shadow::update`] of `[from, to)` (inside the buffer) where no
    /// shader writes.
    fn update_free(&self, from: usize, to: usize) -> usize {
        let prev = self.watched.load(Ordering::Relaxed);
        if prev != NOT_WATCHED {
            if let Some((now, written)) = crate::watch::writes(from, to, true) {
                // (A range whose blocks rest after a write has no guard now.)
                let next = if prev == GUARDED || crate::watch::guarded(from, to) { GUARDED } else { 1 };
                if next != prev {
                    self.watched.store(next, Ordering::Relaxed);
                }
                let copied = self.copy_stale(from, to, now, &written);
                self.refresh_check(from, to);
                #[cfg(feature = "diagnostics")]
                {
                    use crate::copystat::{C, add};
                    add(C::Checked, (to - from) as u64);
                    add(C::Unchanged, (to - from).saturating_sub(copied) as u64);
                }
                return copied;
            }
            self.watched.store(NOT_WATCHED, Ordering::Relaxed);
            #[cfg(feature = "diagnostics")]
            say_not_watched(from, to);
        }
        #[cfg(feature = "diagnostics")]
        crate::copystat::add(crate::copystat::C::WholeBytes, (to - from) as u64);
        #[cfg(feature = "diagnostics")]
        let started = std::time::Instant::now();
        self.copy(from, to);
        #[cfg(feature = "diagnostics")]
        crate::copystat::whole(from, to - from, started.elapsed().as_micros() as u64);
        to - from
    }

}

/// Diagnostics: what Windows says of memory a copy found not write-watched
/// (copied whole at every refresh), once for each of its first 16
/// allocations: where the allocation starts, its region, kind and
/// protections, to find who made it without write watching.
#[cfg(feature = "diagnostics")]
fn say_not_watched(from: usize, to: usize) {
    use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQuery};
    static SEEN: Mutex<Vec<usize>> = Mutex::new(Vec::new());
    // SAFETY: plain data the query fills in.
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out pointer of the right size.
    if unsafe { VirtualQuery(from as *const std::ffi::c_void, &mut info, size_of_val(&info)) } == 0 {
        return;
    }
    let base = info.AllocationBase as usize;
    {
        let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() >= 16 || seen.contains(&base) {
            return;
        }
        seen.push(base);
    }
    tracing::info!(
        range = format_args!("{from:#x}+{:#x}", to - from),
        allocation = format_args!("{base:#x}"),
        region = format_args!("{:#x}+{:#x}", info.BaseAddress as usize, info.RegionSize),
        kind = format_args!("{:#x}", info.Type),
        state = format_args!("{:#x}", info.State),
        protect = format_args!("{:#x}", info.Protect),
        allocation_protect = format_args!("{:#x}", info.AllocationProtect),
        "memory a copy found not write-watched (copied whole at every refresh)"
    );
}

impl Shadow {
    /// Diagnostic (`VICTORY_REFRESH_CHECK=1`; off by default): after a
    /// refresh of `[from, to)` that trusted the write watch or the guards,
    /// the first 256 bytes of every 64 KiB block of it are read from title
    /// memory and compared with the copy. A block that differs on three
    /// refreshes in a row was changed with nothing to tell of it (a write
    /// through another view of its pages, as DirectStorage's page
    /// destinations make) and the card reads old bytes there: said with
    /// the copy and the address. One that differs once is a write of the
    /// title's that arrived between the refresh and the look.
    fn refresh_check(&self, from: usize, to: usize) {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if !*ON.get_or_init(|| std::env::var_os("VICTORY_REFRESH_CHECK").is_some_and(|v| v == "1")) {
            return;
        }
        const SAMPLE: usize = 256;
        // Blocks found differing: how many refreshes in a row.
        static DIFFERING: Mutex<Option<std::collections::HashMap<usize, u32>>> = Mutex::new(None);
        static SAID: AtomicU64 = AtomicU64::new(0);
        let start = self.start as usize;
        let mut title = [0u8; SAMPLE];
        let mut at = from;
        while at < to {
            let n = SAMPLE.min(to - at);
            if crate::host::read_into(at as *const u8, &mut title[..n]) {
                // SAFETY: `[from, to)` lies inside the buffer (`update`),
                // so these bytes are inside the copy's mapping.
                let copy = unsafe { std::slice::from_raw_parts(self.data.add(at - start).cast_const(), n) };
                let mut map = DIFFERING.lock().unwrap_or_else(|e| e.into_inner());
                let map = map.get_or_insert_with(Default::default);
                if copy == &title[..n] {
                    map.remove(&at);
                } else {
                    let times = map.entry(at).or_insert(0);
                    *times += 1;
                    if *times == 3 {
                        let said = SAID.fetch_add(1, Ordering::Relaxed) + 1;
                        if said <= 64 || said.is_power_of_two() {
                            tracing::warn!(
                                said,
                                copy = self.id,
                                copy_start = format_args!("{start:#x}"),
                                copy_bytes = self.len,
                                address = format_args!("{at:#x}"),
                                refreshed = format_args!("{from:#x}..{to:#x}"),
                                on_the_card = self.card.is_some(),
                                window = self.window,
                                "a host copy of title memory is stale after its refresh, three times in a row:                                  the memory changed with nothing to tell of it (VICTORY_REFRESH_CHECK=1)"
                            );
                        }
                    }
                }
            }
            // The first bytes of the next 64 KiB block.
            at = (at / PAGE + 1) * PAGE;
        }
    }

    /// Copies the pages of `[from, to)` written after their last copy
    /// (`written`: last writes by page, in page order; `now`: this
    /// asking), whole pages within the buffer.
    fn copy_stale(&self, from: usize, to: usize, now: u64, written: &[(usize, u64)]) -> usize {
        let base = self.start as usize / PAGE;
        let _lock = self.copy_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut writes = written.iter().peekable();
        // Pages the range holds in part are never noted in `copied`, and
        // were copied again at every refresh of the range, written or not:
        // of the heap's buffer views alone two ends for each of 4,400
        // copies, every frame. A range that was taken whole, and not written
        // since, is as it was.
        let (ranged, ranged_slots) = if crate::watch::light() {
            let (slots, memo) = self.ranged_parts(from, to);
            (slots.max(memo), slots)
        } else {
            (0, 0)
        };
        // Bytes the memo keeps from being copied in this refresh: of pages
        // the two slots alone would have had copied ([`MEMO_SAVED`]).
        let mut memo_kept = 0usize;
        let (mut runs, mut run) = (Vec::new(), None::<(usize, bool)>);
        // Pages taken before and written since: in the order of their runs.
        let mut again_at: Vec<(usize, u64)> = Vec::new();
        // Whole pages whose copied epoch becomes `now` once `take_all` finishes:
        // lock-free `nothing_new_with` / `nothing_new_single` readers load `copied`
        // without `copy_lock`, so stamps must be published only after their bytes land.
        let mut stamp: Vec<usize> = Vec::new();
        let last = (to - 1) / PAGE;
        for page in from / PAGE..=last {
            let write = match writes.peek() {
                Some(&&(p, w)) if p == page => {
                    writes.next();
                    w
                }
                _ => 0,
            };
            let cur = self.copied[page - base].load(Ordering::Relaxed);
            let taken = cur.max(ranged);
            if ranged > ranged_slots && !(taken == 0 || write > taken) {
                let without = cur.max(ranged_slots);
                if without == 0 || write > without {
                    memo_kept += ((page + 1) * PAGE).min(to) - (page * PAGE).max(from);
                }
            }
            if taken == 0 || write > taken {
                // A page only partly in the range is copied in part: it
                // stays stale for the rest.
                let (start, end) = (self.start as usize, (self.start + self.len) as usize);
                if (page * PAGE).max(start) >= from && ((page + 1) * PAGE).min(end) <= to {
                    stamp.push(page - base);
                }
                // Cut where pages taken before meet pages never taken.
                let again = taken != 0;
                if again {
                    again_at.push((page, taken));
                }
                if let Some((first, known)) = run
                    && known != again
                {
                    runs.push(((first * PAGE).max(from), (page * PAGE).min(to), known));
                    run = None;
                }
                run.get_or_insert((page, again));
            } else if let Some((first, known)) = run.take() {
                runs.push(((first * PAGE).max(from), (page * PAGE).min(to), known));
            }
        }
        // Cut to the range: next to it shaders may be writing the copy.
        if let Some((first, known)) = run {
            runs.push(((first * PAGE).max(from), ((last + 1) * PAGE).min(to), known));
        }
        let bytes = if runs.is_empty() {
            0
        } else {
            let runs = if again_at.is_empty() {
                runs
            } else {
                let parts = crate::watch::parts_written(&again_at);
                by_parts(runs, &again_at, &parts)
            };
            self.take_all(runs)
        };
        for i in stamp {
            self.copied[i].store(now, Ordering::Release);
        }
        if crate::watch::light() {
            // All of the range is in the copy as of this asking.
            let prev1_len = self.ranged[1].1.load(Ordering::Relaxed).saturating_sub(self.ranged[1].0.load(Ordering::Relaxed));
            let update_longest = to - from >= prev1_len;
            let seq = self.ranged_seq.load(Ordering::Relaxed);
            self.ranged_seq.store(seq + 1, Ordering::Relaxed);
            std::sync::atomic::fence(Ordering::Release);
            self.ranged[0].0.store(from, Ordering::Relaxed);
            self.ranged[0].1.store(to, Ordering::Relaxed);
            self.ranged[0].2.store(now, Ordering::Relaxed);
            if update_longest {
                self.ranged[1].0.store(from, Ordering::Relaxed);
                self.ranged[1].1.store(to, Ordering::Relaxed);
                self.ranged[1].2.store(now, Ordering::Relaxed);
            }
            // And in the memo, in the range's own slot: the range the next
            // submission's draws ask for again is found there whatever
            // other ranges of the copy were taken since.
            if let Some(slot) = self.memo.get(memo_slot(from, to, self.memo.len())) {
                slot.0.store(from, Ordering::Relaxed);
                slot.1.store(to, Ordering::Relaxed);
                slot.2.store(now, Ordering::Relaxed);
            }
            self.ranged_seq.store(seq + 2, Ordering::Release);
        }
        if memo_kept != 0 {
            MEMO_SAVED[2].fetch_add(memo_kept as u64, Ordering::Relaxed);
        }
        bytes
    }

    /// [`Shadow::take`] of `runs` (from, to, known), on several threads if
    /// they are long: the big heap's copy has some 4 MB of them in each of
    /// 14 refreshes a frame, on one thread while the others had nothing.
    fn take_all(&self, runs: Vec<(usize, usize, bool)>) -> usize {
        const LONG: usize = 1 << 20;
        const PART: usize = 256 << 10;
        let bytes = runs.iter().map(|r| r.1 - r.0).sum();
        if bytes < LONG || !crate::watch::light() {
            for (from, to, known) in runs {
                self.take(from, to, known);
            }
            return bytes;
        }
        let mut parts = Vec::with_capacity(bytes / PART + runs.len());
        for (from, to, known) in runs {
            let mut at = from;
            while at < to {
                // Whole pages to a part.
                let next = ((at / PAGE) * PAGE + PART).min(to);
                parts.push((at, next, known));
                at = next;
            }
        }
        wide_each_scoped(parts.len(), 1, &|lo, hi| {
            for &(from, to, known) in &parts[lo..hi] {
                self.take(from, to, known);
            }
        });
        bytes
    }

    /// What shaders wrote in `[from, to)` (offsets) was put into title memory.
    fn note_landing(&self, from: usize, to: usize) {
        let first = self.start as usize / KERNEL_PAGE;
        let pages = (self.start as usize + from) / KERNEL_PAGE - first..(self.start as usize + to).div_ceil(KERNEL_PAGE) - first;
        let mut bits = self.landings.lock().unwrap_or_else(|e| e.into_inner());
        if bits.is_empty() {
            let all = (self.start + self.len).div_ceil(KERNEL_PAGE as u64) as usize - first;
            bits.resize(all.div_ceil(64), 0);
        }
        for page in pages {
            bits[page / 64] |= 1 << (page % 64);
        }
        self.landing.store(true, Ordering::Release);
    }

    /// [`Shadow::take`] of `[from, to)`, which the copy held before and which
    /// is written since: where it may be only the landing that wrote it, the
    /// 4 KiB that title memory and the CPU's side have alike are left as they
    /// are, and nothing of them is sent ([`land_echo`]).
    fn take_landed(&self, from: usize, to: usize) -> usize {
        thread_local! {
            static TITLE: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
        }
        let start = self.start as usize;
        let first = start / KERNEL_PAGE;
        // Runs of pages noted, and not noted (any more).
        let mut runs: Vec<(usize, usize, bool)> = Vec::new();
        {
            let mut bits = self.landings.lock().unwrap_or_else(|e| e.into_inner());
            let mut at = from;
            while at < to {
                let next = ((at / KERNEL_PAGE + 1) * KERNEL_PAGE).min(to);
                let page = at / KERNEL_PAGE - first;
                let noted = bits.get(page / 64).is_some_and(|word| word >> (page % 64) & 1 != 0);
                // (A page looked at in part is looked at again.)
                if noted && next - at == KERNEL_PAGE {
                    bits[page / 64] &= !(1 << (page % 64));
                }
                match runs.last_mut() {
                    Some(last) if last.2 == noted && next - last.0 <= PAGE => last.1 = next,
                    _ => runs.push((at, next, noted)),
                }
                at = next;
            }
        }
        let mut dirty_runs: Vec<(usize, usize)> = Vec::new();
        let (mut echo_same, mut echo_diff) = (0u64, 0u64);
        TITLE.with_borrow_mut(|title| {
            for (from, to, noted) in runs {
                if !noted {
                    self.copy(from, to);
                    continue;
                }
                title.resize(to - from, 0);
                // (Pages that are not there read as zeros.)
                crate::host::copy_mapped(title.as_mut_ptr(), from as *const u8, to - from, false);
                let mut at = from;
                while at < to {
                    let next = ((at / KERNEL_PAGE + 1) * KERNEL_PAGE).min(to);
                    let title = &title[at - from..next - from];
                    // SAFETY: inside the mapping of the copy's CPU side, which
                    // nothing else reads or writes there: no shader's range
                    // holds it, and the parts of a refresh lie apart.
                    let held = unsafe { std::slice::from_raw_parts_mut(self.data.add(at - start), next - at) };
                    if title == held {
                        echo_same += (next - at) as u64;
                    } else {
                        echo_diff += (next - at) as u64;
                        held.copy_from_slice(title);
                        let (lo, hi) = (at - start, next - start);
                        match dirty_runs.last_mut() {
                            Some((_, end)) if *end == lo => *end = hi,
                            _ => dirty_runs.push((lo, hi)),
                        }
                    }
                    at = next;
                }
            }
        });
        if echo_same != 0 {
            ECHO[0].fetch_add(echo_same, Ordering::Relaxed);
        }
        if echo_diff != 0 {
            ECHO[1].fetch_add(echo_diff, Ordering::Relaxed);
        }
        if !dirty_runs.is_empty() {
            self.changed_runs(dirty_runs.iter().copied());
            self.card_changed_runs(dirty_runs.into_iter());
        }
        to - from
    }

    /// Copies title memory `[from, to)` (inside the buffer) into the copy;
    /// `known`: the copy held it before ([`send_changed`]).
    fn take(&self, from: usize, to: usize, known: bool) -> usize {
        thread_local! {
            /// A page of title memory, as read.
            static TITLE: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
        }
        let Some(card) = self.card.as_ref().filter(|_| self.changes_only.load(Ordering::Relaxed) || send_changed()) else {
            if known && self.card.is_some() && self.landing.load(Ordering::Acquire) && land_echo() && !crate::host::upcheck::on() {
                return self.take_landed(from, to);
            }
            return self.copy(from, to);
        };
        let whole = !known && card.before.get().is_none();
        let start = self.start as usize;
        let upcheck = crate::host::upcheck::on();
        let (mut send_total, mut send_unchanged, mut send_bytes, mut send_runs) = (0u64, 0u64, 0u64, 0u64);
        let mut all_runs: Vec<(usize, usize)> = Vec::new();
        TITLE.with_borrow_mut(|title| {
            title.resize(PAGE, 0);
            let mut at = from;
            while at < to {
                let n = (PAGE - at % PAGE).min(to - at);
                let title = &mut title[..n];
                // (Pages that are not there read as zeros.)
                crate::host::copy_mapped(title.as_mut_ptr(), at as *const u8, n, false);
                // SAFETY: inside the mapping of the copy's CPU side, which
                // nothing else reads or writes there (the card copies from
                // it): no shader's range holds it, and the parts of a
                // refresh lie apart.
                let held = unsafe { std::slice::from_raw_parts_mut(self.data.add(at - start), n) };
                let was = upcheck.then(|| held.to_vec());
                if whole {
                    held.copy_from_slice(title);
                    send_bytes += n as u64;
                    send_runs += 1;
                } else {
                    let runs = word_runs_and_update(at, title, held);
                    if runs.is_empty() {
                        send_unchanged += n as u64;
                    } else {
                        send_runs += runs.len() as u64;
                        let base = at - start;
                        for (a, len) in runs {
                            send_bytes += len as u64;
                            all_runs.push((base + a, base + a + len));
                        }
                    }
                }
                if let Some(was) = was {
                    crate::host::upcheck::note(self.id, at - start, &was, held);
                }
                send_total += n as u64;
                at += n;
            }
        });
        if whole {
            self.changed(from - start, to - start);
            self.card_changed(from - start, to - start);
        } else if !all_runs.is_empty() {
            self.changed_runs(all_runs.iter().copied());
            self.card_changed_runs(all_runs.into_iter());
        }
        if send_total != 0 {
            SEND[0].fetch_add(send_total, Ordering::Relaxed);
        }
        if send_unchanged != 0 {
            SEND[1].fetch_add(send_unchanged, Ordering::Relaxed);
        }
        if send_bytes != 0 {
            SEND[2].fetch_add(send_bytes, Ordering::Relaxed);
        }
        if send_runs != 0 {
            SEND[3].fetch_add(send_runs, Ordering::Relaxed);
        }
        to - from
    }

    /// Copies title memory `[from, to)`, cut to the buffer, into the copy.
    fn copy(&self, from: usize, to: usize) -> usize {
        let (start, end) = (self.start as usize, (self.start + self.len) as usize);
        let (from, to) = (from.max(start), to.min(end));
        // SAFETY: inside the mapping (`from` and `to` are within the buffer).
        let at = unsafe { self.data.add(from - start) };
        if self.card.is_some() && from < to && crate::host::upcheck::on() {
            for_pieces_of(from - start, to - start, |a, b| {
                let was = self.card_held(a, b - a);
                // SAFETY: inside the mapping, as above.
                crate::host::copy_mapped(unsafe { self.data.add(a) }, (start + a) as *const u8, b - a, false);
                crate::host::upcheck::note(self.id, a, &was, &self.card_held(a, b - a));
            });
        } else {
            crate::host::copy_mapped(at, from as *const u8, to - from, false);
        }
        // After the bytes are in: a snapshot taken meanwhile is not current.
        self.changed(from - start, to - start);
        self.card_changed(from - start, to - start);
        to - from
    }

    /// Whether shaders read and write this copy in the card's own memory
    /// ([`cards`]).
    pub(crate) fn carded(&self) -> bool {
        self.card.is_some()
    }

    /// Shaders store in it what is not declared: from here on only the dwords
    /// the title changes go up ([`by_address`]).
    pub(crate) fn keep_stores(&self) {
        self.changes_only.store(true, Ordering::Relaxed);
    }

    /// Whether shaders store in it by address what is not declared
    /// ([`Shadow::keep_stores`], a window by address).
    pub(crate) fn stores_kept(&self) -> bool {
        self.changes_only.load(Ordering::Relaxed)
    }

    /// Offsets `[from, to)` go up again whole, as the CPU's side has them.
    pub(crate) fn resend(&self, from: usize, to: usize) {
        self.card_changed(from, to);
    }

    /// The CPU side's bytes at offsets `[from, to)` changed: they go to the
    /// card's side before the next submission.
    fn card_changed(&self, from: usize, to: usize) {
        self.card_changed_runs(std::iter::once((from, to)));
    }

    /// [`Shadow::card_changed`] of each of `runs`.
    fn card_changed_runs(&self, runs: impl Iterator<Item = (usize, usize)>) {
        let Some(card) = &self.card else {
            return;
        };
        let mut runs = runs.filter(|r| r.0 < r.1).peekable();
        if runs.peek().is_none() {
            return;
        }
        let mut dirty = card.dirty.lock().unwrap_or_else(|e| e.into_inner());
        push_dirty_runs(&mut dirty, runs);
        // (Under the lock: what takes the list sees it or finds it set.)
        if !card.touched.swap(true, Ordering::AcqRel)
            && let Some(me) = card.me.get()
        {
            TOUCHED.lock().unwrap_or_else(|e| e.into_inner()).push(me.clone());
        }
    }

    /// Whether shaders were ever declared to write it.
    pub(crate) fn written(&self) -> bool {
        self.written.load(Ordering::Relaxed)
    }

    /// `bytes` were put into title memory at `address`, and the submission
    /// being prepared copies the same to the copy at that copy's place in its
    /// list: the reference (the CPU's side of a copy in the card's memory, the
    /// snapshot) takes them and nothing is sent. What the card makes of them
    /// is then what differs from them when the submission has run. The range
    /// is declared written by it, and its sends are taken.
    pub(crate) fn placed_copy(&self, address: usize, bytes: &[u8]) {
        let (from, to) = self.inside(address, bytes.len());
        if from >= to || self.place.is_some() {
            return;
        }
        let bytes = &bytes[self.start as usize + from - address..][..to - from];
        let _merging = self.merge_write_pages(
            (self.start as usize + from) / PAGE,
            (self.start as usize + to).div_ceil(PAGE),
        );
        if self.card.is_some() {
            // SAFETY: inside the mapping of the CPU's side, in a range no
            // refresh writes; the lock keeps the landing out.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.data.add(from), bytes.len()) };
        } else if let Some(snapshot) = self.before.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            // SAFETY: the snapshot's allocation holds the copy's length.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), snapshot.as_mut_ptr().add(from), bytes.len()) };
        }
        self.changed(from, to);
    }

    /// Of a copy in the card's memory: where its CPU side is.
    pub(crate) fn card_data(&self) -> *const u8 {
        self.data
    }

    /// Diagnostics: of a copy in the card's memory, what its CPU side holds
    /// at offsets `[at, at + len)` (cut to the copy).
    pub(crate) fn card_held(&self, at: usize, len: usize) -> Vec<u8> {
        let to = (at + len).min(self.len as usize);
        if self.card.is_none() || at >= to {
            return Vec::new();
        }
        // SAFETY: inside the mapping; the caller holds the submission lock,
        // under which it is written but for what is being landed.
        unsafe { std::slice::from_raw_parts(self.data.add(at).cast_const(), to - at) }.to_vec()
    }

    /// Diagnostics: the offsets whose bytes have not gone to the card's side
    /// yet.
    pub(crate) fn card_dirty_now(&self) -> Vec<(usize, usize)> {
        self.card.as_ref().map_or_else(Vec::new, |c| c.dirty.lock().unwrap_or_else(|e| e.into_inner()).clone())
    }

    /// Of a copy in the card's memory: the CPU's side (PC memory), the
    /// card side's bytes from before if made yet, and their size.
    pub(crate) fn card_sides(&self) -> Option<(Option<&ID3D12Resource>, Option<&ID3D12Resource>, u64)> {
        let card = self.card.as_ref()?;
        let before = card.before.get().map(|(b, _)| b);
        Some((card.staging.shared(), before, card.size))
    }

    /// Lock-free check for whether this card copy has its hash-comparison
    /// `before` buffer created.
    #[inline]
    pub(crate) fn card_has_before(&self) -> bool {
        self.card.as_ref().is_some_and(|c| c.before.get().is_some())
    }

    /// Lock-free cached GPU virtual address of this card copy's `before`
    /// hash buffer, if created.
    #[inline]
    pub(crate) fn card_before_gpu(&self) -> Option<u64> {
        self.card.as_ref()?.before.get().map(|&(_, gpu)| gpu)
    }

    /// Shader writes are declared for a copy in the card's memory: makes
    /// its "before" twin with `make` (bytes to buffer) if it has none.
    /// Whether one was made now: the caller fills it, whole, from the
    /// card's side before the submission's lists run. Without one (no
    /// memory) every piece of a declared range is fetched.
    pub(crate) fn card_make_before(&self, make: impl FnOnce(u64) -> Option<ID3D12Resource>) -> bool {
        let Some(card) = &self.card else {
            return false;
        };
        if card.before.get().is_some() {
            return false;
        }
        // Defensive double-check lock (the sole current caller already holds `CARD_WORK`;
        // does not add reader-side ordering beyond `OnceLock`'s acquire/release).
        let _lock = card.before_lock.lock().unwrap_or_else(|e| e.into_inner());
        if card.before.get().is_some() {
            return false;
        }
        let Some(buf) = make(card.size) else {
            return false;
        };
        // SAFETY: `buf` is a live D3D12 buffer created by `make`.
        let gpu = unsafe { buf.GetGPUVirtualAddress() };
        let set = card.before.set((buf, gpu));
        debug_assert!(set.is_ok());
        CARD_BYTES[1].fetch_add(card_hash_bytes(card.size), Ordering::Relaxed);
        true
    }

    /// The declared range `[address, end)` as the compare on the card
    /// takes it; `None` if none of it lies in the copy.
    pub(crate) fn card_span(&self, address: usize, end: usize) -> Option<CardSpan> {
        let (from, to) = self.inside(address, end.saturating_sub(address));
        (from < to).then(|| card_span_of(self.start as usize, from, to))
    }

    /// The pieces that hold offsets `[from, to)` of the copy (cut to it),
    /// as the card's hashing takes them.
    pub(crate) fn card_run(&self, from: usize, to: usize) -> CardSpan {
        let to = to.min(self.len as usize);
        card_span_of(self.start as usize, from.min(to.saturating_sub(1)), to)
    }

    /// Pieces of `ranges` as sorted disjoint runs.
    pub(crate) fn card_piece_runs(&self, ranges: &[(usize, usize)]) -> Vec<CardSpan> {
        card_piece_runs_of(self.start as usize, self.len as usize, ranges)
    }

    /// The offsets of piece `i` of `span` that lie in the span.
    pub(crate) fn card_piece(&self, span: &CardSpan, i: u32) -> (usize, usize) {
        card_piece_of(self.start as usize, self.len as usize, span, i)
    }

    /// The piece that holds offset `at`.
    pub(crate) fn card_piece_of(&self, at: usize) -> u32 {
        self.pieces(at, at + 1).start as u32
    }

    /// The offsets the compare on the card hashes of a piece: what lies of
    /// it in the card's buffer (which may be longer than the copy), widened
    /// to 16 bytes.
    pub(crate) fn card_hashed(&self, piece: u32) -> (usize, usize) {
        let size = self.card_hash_size() as usize;
        card_hashed_of(self.start as usize, size, piece as usize)
    }

    /// The bytes of the copy the card's hashes cover: the title buffer's own,
    /// rounded up to the hash's 16-byte step. The card's buffer is the title
    /// buffer rounded up to 64 KiB, of which a title buffer of 288 bytes can
    /// give nothing back but those (after fxceless c36971b2).
    /// `VICTORY_CARD_HASH_LEN=0`: the whole buffer.
    pub(crate) fn card_hash_size(&self) -> u64 {
        static OWN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let size = self.card.as_ref().map_or(self.len, |c| c.size);
        if *OWN.get_or_init(|| std::env::var_os("VICTORY_CARD_HASH_LEN").is_none_or(|v| v != "0")) {
            self.len.next_multiple_of(16).min(size)
        } else {
            size
        }
    }

    /// The walls trace (`crate::host::walls_trace`): a piece of `fetched`
    /// bytes of this copy came back from the card and `written` of them
    /// went into title memory. Summed per buffer and logged once a frame:
    /// which shader-written buffers the title's CPU could see fresh in
    /// that frame, and how much of each changed.
    pub(crate) fn walls_merged(&self, fetched: usize, written: usize) {
        if !crate::host::walls_trace() {
            return;
        }
        static SEEN: Mutex<(u64, BTreeMap<u64, (u64, u32, u64, u64)>)> = Mutex::new((0, BTreeMap::new()));
        let frame = crate::frame::current();
        let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
        if seen.0 != frame {
            let buffers: Vec<String> = seen
                .1
                .iter()
                .map(|(at, v)| format!("{at:#x}+{:#x}: {} pieces, {} fetched, {} written", v.0, v.1, v.2, v.3))
                .take(32)
                .collect();
            if !buffers.is_empty() {
                tracing::info!(
                    frame = seen.0,
                    count = seen.1.len(),
                    buffers = ?buffers,
                    "walls trace: shader-written card buffers merged into title memory in this frame"
                );
            }
            seen.1.clear();
            seen.0 = frame;
        }
        let entry = seen.1.entry(self.start).or_insert((self.len, 0, 0, 0));
        entry.1 += 1;
        entry.2 += fetched as u64;
        entry.3 += written as u64;
    }

    /// After a submission, for a copy in the card's memory: `gpu` is what
    /// the card's side holds at offset `at` on, in a piece the compare
    /// found differing. The bytes shaders wrote (those that differ from the
    /// CPU's side, which is what the card's side held when they started)
    /// go into title memory, from the first to the last of them, as
    /// [`Shadow::copy_back`] puts them; the CPU's side takes the result and
    /// sends it up before the next submission. `title` is scratch memory.
    /// Returns the bytes written to title memory.
    pub(crate) fn card_merge(&self, at: usize, gpu: &[u8], title: &mut Vec<u8>) -> usize {
        let start = self.start as usize;
        if self.card.is_none() || at + gpu.len() > self.len as usize {
            return 0;
        }
        // SAFETY: inside the mapping (checked above); only the submitting
        // thread writes it.
        let old = unsafe { std::slice::from_raw_parts_mut(self.data.add(at), gpu.len()) };
        let Some(first) = first_difference(gpu, old) else {
            return 0;
        };
        #[cfg(feature = "diagnostics")]
        crate::copystat::add(crate::copystat::C::BackDiffer, 1);
        let last = last_difference(gpu, old).unwrap_or(first);
        let (at, n) = (at + first, last + 1 - first);
        let (gpu, old) = (&gpu[first..=last], &mut old[first..=last]);
        title.clear();
        title.resize(n, 0);
        let mut written = 0;
        if crate::host::read_into((start + at) as *const u8, title) {
            // The stretch as read: what the card did not change is the
            // title's, and may have been written again since.
            // As in `copy_back`: the card's byte where it is not what it
            // was before the submission, else the title's.
            let mut differs = 0u8;
            let was = title.clone();
            for ((t, g), o) in title.iter_mut().zip(gpu).zip(old.iter_mut()) {
                let wrote = if *g != *o { 0xffu8 } else { 0 };
                let merged = (*t & !wrote) | (*g & wrote);
                differs |= merged ^ *t;
                *t = merged;
                *o = merged;
            }
            if differs != 0 {
                written = put_changed(start + at, &was, title);
                if written > 0 {
                    self.check_gpu_ro_merge(start + at, n, "card_merge");
                }
            }
        } else {
            // Title memory is not mapped there: the copy keeps what the
            // card wrote, as before.
            old.copy_from_slice(gpu);
        }
        // The card's side and its "before" take the result.
        self.card_changed(at, at + n);
        written
    }

    /// [`relay`], for a copy in the card's memory: `gpu` is what the
    /// card's side held at offset `at` on when a fetch sent after send
    /// `fetched_after` (`crate::host`'s order of the queue) ran, in a piece
    /// the compare found differing. The bytes that differ from the CPU's
    /// side are what shaders wrote; they go into title memory, from the
    /// first to the last of them, and into the CPU's side. Nothing is sent
    /// up afterwards (the card holds these bytes or newer ones: sending
    /// them up could undo a later flight's write), and the title's other
    /// bytes are left to the refresh.
    ///
    /// Left out: bytes of the CPU's side that hold title bytes the card
    /// had not received when the fetch ran, those still to go up and those
    /// that went up with a later send. There the card's side is the older
    /// one, and taking it for a shader's write would put it over what the
    /// title wrote. Under the CPU side's lock (the snapshot's, which such
    /// a copy has no other use for), as [`Shadow::merge_under_writes`].
    /// `title` is scratch memory. Returns the bytes written to title
    /// memory.
    pub(crate) fn card_merge_relay(&self, at: usize, gpu: &[u8], fetched_after: u64, title: &mut Vec<u8>) -> usize {
        let start = self.start as usize;
        let Some(card) = &self.card else {
            return 0;
        };
        if at + gpu.len() > self.len as usize {
            return 0;
        }
        let _side = self.before.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: inside the mapping (checked above). The offsets are in a
        // range declared and not done with, which no refresh writes; what
        // does write it (the title's bytes put in under shader writes)
        // holds the lock held here.
        let held = unsafe { std::slice::from_raw_parts_mut(self.data.add(at), gpu.len()) };
        let Some(first) = first_difference(gpu, held) else {
            return 0;
        };
        #[cfg(feature = "diagnostics")]
        crate::copystat::add(crate::copystat::C::BackDiffer, 1);
        let last = last_difference(gpu, held).unwrap_or(first);
        let (at, n) = (at + first, last + 1 - first);
        let (gpu, held) = (&gpu[first..=last], &mut held[first..=last]);
        let skip: Vec<(usize, usize)> = {
            let dirty = card.dirty.lock().unwrap_or_else(|e| e.into_inner());
            let sent = card.sent.lock().unwrap_or_else(|e| e.into_inner());
            let mut skip: Vec<(usize, usize)> = dirty.iter().copied().filter(|&(a, b)| a < at + n && b > at).collect();
            sent.near(fetched_after, at, at + n, &mut skip);
            skip
        };
        title.clear();
        title.resize(n, 0);
        let mapped = crate::host::read_into((start + at) as *const u8, title);
        let was = title.clone();
        let mut changed = false;
        for (a, b) in outside(at, at + n, skip) {
            let (a, b) = (a - at, b - at);
            // Title memory that is not mapped: the CPU's side keeps what
            // the card wrote, as before; `title` is scratch then.
            changed |= merge_piece(&gpu[a..b], &mut held[a..b], &mut title[a..b]);
        }
        if !mapped || !changed {
            return 0;
        }
        let put = put_changed(start + at, &was, title);
        if put > 0 {
            self.check_gpu_ro_merge(start + at, n, "card_merge_relay");
        }
        put
    }
}

/// For tests: copies with no host buffer behind them.
#[cfg(test)]
impl Shadow {
    /// A copy at `data` of title memory `[start, start + len)`, with a card
    /// side if `card`. It is never let go: there is no buffer to release.
    pub(crate) fn unbacked(start: u64, data: *mut u8, len: u64, card: bool) -> Arc<Shadow> {
        // SAFETY: an interface pointer nothing calls.
        let none = || unsafe { std::mem::transmute::<usize, ID3D12Resource>(8) };
        let mut shadow = Shadow::new(none(), data, 0, start, len);
        if card {
            shadow.card = Some(Card {
                staging: CardCpu::Shared(none()),
                before: std::sync::OnceLock::new(),
                before_lock: Mutex::new(()),
                dirty: Mutex::default(),
                sent: Mutex::default(),
                touched: Default::default(),
                me: std::sync::OnceLock::new(),
                size: len.next_multiple_of(PIECE as u64),
                arena: Arena::No,
            });
        }
        let shadow = Arc::new(shadow);
        std::mem::forget(shadow.clone());
        shadow
    }

    /// What shaders wrote goes into title memory ([`put_changed`]).
    pub(crate) fn put(at: usize, title: &[u8], merged: &[u8]) {
        put_changed(at, title, merged);
    }

    /// What is to go up to the card, noted as sent with `number`, as
    /// [`card_dirty`] does; notes of sends up to `merged` go.
    pub(crate) fn send_up(&self, number: u64, merged: u64) -> Vec<(usize, usize)> {
        let card = self.card.as_ref().unwrap();
        let mut dirty = card.dirty.lock().unwrap();
        let ranges = std::mem::take(&mut *dirty);
        let mut sent = card.sent.lock().unwrap();
        sent.forget(merged);
        sent.note(number, ranges.clone());
        ranges
    }

    /// What is to go up to the card, taken.
    pub(crate) fn take_dirty(&self) -> Vec<(usize, usize)> {
        std::mem::take(&mut *self.card.as_ref().unwrap().dirty.lock().unwrap())
    }
}

impl Shadow {
    /// [`Shadow::card_merge_relay`] of several pieces, each within one
    /// 64 KiB block of title memory: from and to (offsets in the copy), and
    /// where the fetched bytes are. On any thread: several may land pieces
    /// of one copy, no two the same bytes. Returns the bytes put into title
    /// memory.
    ///
    /// What is left out is as there, asked once for all of them: the notes
    /// of bytes that went up (or are to go up) behind the fetch only move
    /// from `dirty` to `sent`, with a later number, and grow only by
    /// [`Shadow::merge_under_writes`], which the lock held here keeps out.
    ///
    /// # Safety
    /// The third of each piece is the address of its bytes, which stay as
    /// they are during the call.
    pub(crate) unsafe fn land_card(&self, pieces: &[(usize, usize, usize)], fetched_after: u64, notes: &mut crate::land::Notes) -> u64 {
        let Some(card) = &self.card else {
            return 0;
        };
        if pieces.is_empty() {
            return 0;
        }
        let (from, to) = pieces.iter().fold((usize::MAX, 0), |(a, b), p| (a.min(p.0), b.max(p.1)));
        let waiting = std::time::Instant::now();
        let _merging = self.merge_read_pages(
            (self.start as usize + from) / PAGE,
            (self.start as usize + to).div_ceil(PAGE),
        );
        crate::land::spent(crate::land::stat::LOCK, waiting);
        let skip: Vec<(usize, usize)> = {
            let dirty = card.dirty.lock().unwrap_or_else(|e| e.into_inner());
            let sent = card.sent.lock().unwrap_or_else(|e| e.into_inner());
            let mut skip: Vec<(usize, usize)> = dirty.iter().copied().filter(|&(a, b)| a < to && b > from).collect();
            sent.near(fetched_after, from, to, &mut skip);
            skip
        };
        let skip = if skip.is_empty() { skip } else { joined(skip) };
        let mut parts: Vec<(usize, usize)> = Vec::new();
        let mut put = 0;
        for &(lo, hi, now) in pieces {
            if lo >= hi || hi > self.len as usize {
                continue;
            }
            let slice: &[(usize, usize)] = if skip.is_empty() {
                &[(0, hi - lo)]
            } else {
                outside_sorted_into(lo, hi, &skip, &mut parts);
                &parts
            };
            // SAFETY: inside the mapping (checked above), in a range
            // declared and not done with, which no refresh writes; the
            // title's bytes are kept out by the lock; the caller's.
            // Where title memory is not mapped the CPU's side keeps what
            // the card wrote, as before.
            let merged =
                unsafe { crate::land::piece(self.start as usize + lo, now as *const u8, self.data.add(lo), slice, true, notes, self) };
            self.walls_merged(hi - lo, merged as usize);
            if merged > 0 {
                self.check_gpu_ro_merge(self.start as usize + lo, hi - lo, "land_card");
                self.note_landing(lo, hi);
            }
            put += merged;
        }
        put
    }

    /// [`Shadow::relay_merge`] of a piece `[at, at + n)` (within one 64 KiB
    /// block of title memory) of a copy in the PC's memory; on any thread,
    /// as [`Shadow::land_card`]. The copy is read once and never written.
    /// Returns the bytes put into title memory.
    pub(crate) fn land_back(&self, at: usize, n: usize, notes: &mut crate::land::Notes) -> u64 {
        if self.card.is_some() || n == 0 || at + n > self.len as usize {
            return 0;
        }
        let waiting = std::time::Instant::now();
        let _merging = self.merge_read_pages(
            (self.start as usize + at) / PAGE,
            (self.start as usize + at + n).div_ceil(PAGE),
        );
        crate::land::spent(crate::land::stat::LOCK, waiting);
        // The snapshot's memory stays where it is until the range is done
        // with (`copy_back_done`), which comes after this.
        let Some(held) = self.before.lock().unwrap_or_else(|e| e.into_inner()).as_mut().map(Vec::as_mut_ptr) else {
            return 0;
        };
        // SAFETY: inside the copy's mapping (checked above), which only the
        // card writes there, and inside the snapshot's allocation, which
        // holds the copy's length (`writing`): these offsets are in a range
        // declared and not done with, whose bytes it holds, and the lock
        // keeps out what else writes them. Title memory that is not there
        // is looked at again when the next flight that declared the range
        // lands.
        let merged =
            unsafe { crate::land::piece(self.start as usize + at, self.data.add(at), held.add(at), &[(0, n)], false, notes, self) };
        if merged > 0 {
            self.check_gpu_ro_merge(self.start as usize + at, n, "land_back");
        }
        merged
    }

    /// What shaders wrote in 64 KiB block `block` (of title memory) of this
    /// copy was put into title memory beside the guard, which was noted as a
    /// write with number `now`, `before` the number of the block's last write
    /// before. If the copy held title memory's bytes of the block ahead of
    /// that it holds them still, and is noted to ([`crate::land`] says why);
    /// whether it was.
    ///
    /// That it did: it took the whole block after that write, and no other
    /// came that is not noted yet. Looked at after the note, whatever comes
    /// later has a number above it: a write of the title's takes the block's
    /// bit, until an asking has noted it.
    pub(crate) fn landed(&self, block: usize, before: u64, now: u64) -> bool {
        let Some(page) = block.checked_sub(self.start as usize / PAGE) else {
            return false;
        };
        let _lock = self.copy_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(slot) = self.copied.get(page) else {
            return false;
        };
        let cur = slot.load(Ordering::Relaxed);
        let held = cur != 0 && cur >= before && crate::watch::block_published(block);
        if held {
            slot.store(cur.max(now), Ordering::Release);
        }
        held
    }
}

#[cfg(test)]
mod land_tests {
    use super::{Card, PIECE, Shadow};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    /// Run alone in fresh processes: shared, private, then file-backed.
    /// Each process retains and touches exactly the same eight CPU mirrors.
    #[test]
    #[ignore = "DXGI nonlocal memory measurement on a discrete adapter"]
    fn measure_cpu_mirror_nonlocal_usage() {
        use super::{CardCpu, FILE_CPU_BYTES, PRIVATE_CPU_BYTES};
        const MIB: usize = 1 << 20;
        const SIZE: usize = 32 * MIB;
        let expected_file = std::env::var("VICTORY_CARD_CPU_FILE").as_deref() == Ok("1");
        if expected_file {
            let folder = std::path::PathBuf::from(std::env::var_os("VICTORY_TEST_PAGE_DIR").expect("external test folder"));
            super::cpu_mirror_files(folder.join("mirrors")).unwrap();
        }
        let host = crate::host::host().expect("D3D12 device for this measurement");
        let expected_private = std::env::var("VICTORY_CARD_CPU_HEAP").as_deref() == Ok("1");
        let nonlocal = || host.video_memory_groups().expect("DXGI memory groups")[1][1];
        let before = nonlocal();
        let commit_free = || crate::residency::memory_status().expect("system commit counters").ullAvailPageFile;
        let free_before = commit_free();
        let mut mirrors = Vec::new();
        for tag in 1u8..=8 {
            let (mirror, data) = CardCpu::allocate(SIZE as u64).expect("allocate CPU mirror");
            assert_eq!(mirror.shared().is_none(), expected_private || expected_file);
            // SAFETY: the live mirror owns SIZE writable bytes and is exclusive to this test.
            unsafe { std::ptr::write_bytes(data, tag, SIZE) };
            mirrors.push((mirror, data, tag));
        }
        let live = nonlocal();
        let free_live = commit_free();
        for (_, data, tag) in &mirrors {
            // SAFETY: all eight allocations remain alive, initialized and unmodified.
            assert_eq!(unsafe { data.add(SIZE - 1).read_volatile() }, *tag);
        }
        let private = PRIVATE_CPU_BYTES.load(Ordering::Relaxed);
        let file = FILE_CPU_BYTES.load(Ordering::Relaxed);
        assert_eq!(private, if expected_private && !expected_file { 8 * SIZE as u64 } else { 0 });
        assert_eq!(file, if expected_file { 8 * SIZE as u64 } else { 0 });
        eprintln!("mirror bytes {}: nonlocal before {before}, live {live}, private {private}, file {file}; global free commit before {free_before}, live {free_live}", 8 * SIZE);
        drop(mirrors);
        assert_eq!(PRIVATE_CPU_BYTES.load(Ordering::Relaxed), 0);
        assert_eq!(FILE_CPU_BYTES.load(Ordering::Relaxed), 0);
    }

    /// A copy in the card's memory of title memory at `title` (its card side
    /// is never looked at here), all bytes 0 on the CPU's side.
    fn copy_of(title: usize, len: usize) -> Option<Shadow> {
        let (buffer, data) = crate::host::host()?.shared_buffer(len as u64)?;
        // SAFETY: the mapping, `len` bytes.
        unsafe { std::ptr::write_bytes(data, 0, len) };
        let mut shadow = Shadow::new(buffer.clone(), data, 0, title as u64, len as u64);
        super::CARD_BYTES[0].fetch_add(len as u64, Ordering::Relaxed);
        shadow.card = Some(Card {
            staging: super::CardCpu::Shared(buffer),
            before: std::sync::OnceLock::new(),
            before_lock: Mutex::new(()),
            dirty: Mutex::default(),
            sent: Mutex::default(),
                touched: Default::default(),
                me: std::sync::OnceLock::new(),
            size: len as u64,
            arena: super::Arena::No,
        });
        Some(shadow)
    }

    /// Memory that stays (`crate::watch` knows its addresses): private, or a
    /// view noted as the runtime notes the title's.
    fn memory(len: usize, view: bool) -> usize {
        use windows_sys::Win32::System::Memory as mem;
        // SAFETY: plain allocations of our own.
        unsafe {
            if !view {
                return mem::VirtualAlloc(std::ptr::null(), len, mem::MEM_RESERVE | mem::MEM_COMMIT, mem::PAGE_READWRITE) as usize;
            }
            let section = mem::CreateFileMappingW(-1isize as _, std::ptr::null(), mem::PAGE_READWRITE, 0, len as u32, std::ptr::null());
            let at = mem::MapViewOfFile(section, mem::FILE_MAP_WRITE, 0, 0, len).Value as usize;
            crate::inplace::title_memory_section(section as usize, len as u64, true);
            crate::title_memory_remapped(at, len);
            crate::inplace::title_memory_view(at, len, section as usize, 0);
            at
        }
    }

    fn random(seed: &mut u64) -> usize {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        (*seed >> 8) as usize
    }

    /// [`Shadow::land_card`] leaves title memory and the CPU's side as
    /// [`Shadow::card_merge_relay`] does, with title bytes that went up
    /// behind the fetch, or have not gone up, left out.
    #[test]
    fn pieces_land_as_the_merge_one_by_one_lands_them() {
        assert!(crate::safecopy::on());
        const LEN: usize = 3 * PIECE;
        let mut seed = 0x1234_5678_9abcu64;
        for view in [false, true] {
            let (a, b) = (memory(LEN, view), memory(LEN, view));
            let (Some(one), Some(many)) = (copy_of(a, LEN), copy_of(b, LEN)) else {
                return; // no host GPU
            };
            // SAFETY: the two memories and the two mappings.
            let bytes = |at: usize| unsafe { std::slice::from_raw_parts_mut(at as *mut u8, LEN) };
            for round in 0..40u32 {
                let base: Vec<u8> = (0..LEN).map(|_| random(&mut seed) as u8).collect();
                let (mut held, mut title, mut now) = (base.clone(), base.clone(), base);
                let (mut dirty, mut sent) = (Vec::new(), Vec::new());
                for k in 0..120 {
                    let at = random(&mut seed) % LEN / 4 * 4;
                    let n = (random(&mut seed) % 900 / 4 * 4).min(LEN - at);
                    match k % 4 {
                        0 | 1 => now[at..at + n].fill(random(&mut seed) as u8),
                        2 => title[at..at + n].fill(random(&mut seed) as u8),
                        // Title bytes put into the CPU's side meanwhile.
                        _ => {
                            let byte = random(&mut seed) as u8;
                            held[at..at + n].fill(byte);
                            title[at..at + n].fill(byte);
                            if k % 8 == 3 {
                                dirty.push((at, at + n));
                            } else {
                                sent.push((at, at + n, u64::from(round % 3) + (k as u64 / 16)));
                            }
                        }
                    }
                }
                let after = 4u64;
                for (shadow, at) in [(&one, a), (&many, b)] {
                    crate::watch::writing(at, LEN);
                    bytes(at).copy_from_slice(&title);
                    bytes(shadow.data as usize).copy_from_slice(&held);
                    let card = shadow.card.as_ref().expect("made with one");
                    *card.dirty.lock().unwrap() = dirty.clone();
                    *card.sent.lock().unwrap() = super::SentRuns::of(&sent);
                }
                let pieces: Vec<(usize, usize)> = (0..3).map(|p| (p * PIECE + 16, (p + 1) * PIECE - 4)).collect();
                let mut scratch = Vec::new();
                for &(lo, hi) in &pieces {
                    one.card_merge_relay(lo, &now[lo..hi], after, &mut scratch);
                }
                let addressed: Vec<(usize, usize, usize)> =
                    pieces.iter().map(|&(lo, hi)| (lo, hi, now.as_ptr() as usize + lo)).collect();
                let mut notes = crate::land::Notes::default();
                // SAFETY: the fetched bytes are `now`'s.
                unsafe { many.land_card(&addressed, after, &mut notes) };
                notes.flush();
                assert!(bytes(a) == bytes(b), "title memory, round {round}");
                assert!(bytes(one.data as usize) == bytes(many.data as usize), "the CPU's side, round {round}");
            }
        }
    }

    /// Landings of one copy on several threads, the title writing dwords of
    /// the same blocks, and the title's bytes put into the CPU's side under
    /// the shaders' writes ([`Shadow::merge_under_writes`]), all at once. The
    /// card has never received the title's bytes: what is fetched holds older
    /// ones there, which must not be taken for shaders' writes.
    #[test]
    fn landings_and_title_bytes_going_in_keep_each_others_bytes() {
        assert!(crate::safecopy::on());
        const BLOCKS: usize = 16;
        const LEN: usize = BLOCKS * PIECE;
        let title = memory(LEN, true);
        let Some(shadow) = copy_of(title, LEN) else {
            return; // no host GPU
        };
        shadow.pending.lock().unwrap().push((title, title + LEN));
        shadow.has_pending.store(true, Ordering::Release);
        // SAFETY: committed, aligned; touched as atomics or by the landing's
        // stores of whole dwords.
        let dword = |i: usize| unsafe { &*((title + i * 4) as *const AtomicU32) };
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            let writer = s.spawn(|| {
                let mut value = 1u32;
                while !stop.load(Ordering::Relaxed) {
                    for i in (1..LEN / 4).step_by(4 * 331) {
                        assert_eq!(dword(i).swap(value, Ordering::Relaxed), value - 1, "dword {i}: undone");
                    }
                    value += 1;
                    std::thread::sleep(std::time::Duration::from_micros(200));
                }
                value - 1
            });
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let mut runs = usize::MAX;
                    assert!(!shadow.merge_under_writes(title, LEN, &mut runs));
                    // Sent up, as the preparing of a submission would: noted
                    // with a number behind the fetches'.
                    let card = shadow.card.as_ref().expect("made with one");
                    let mut dirty = card.dirty.lock().unwrap();
                    let mut sent = card.sent.lock().unwrap();
                    sent.note(9, std::mem::take(&mut *dirty));
                }
            });
            let mut now = vec![0u8; LEN];
            for round in 1..200u32 {
                for block in (0..BLOCKS).filter(|b| !(*b as u32 * 5 + round).is_multiple_of(3)) {
                    for i in (block * PIECE / 4 + 3..(block + 1) * PIECE / 4).step_by(4) {
                        now[i * 4..i * 4 + 4].copy_from_slice(&(round << 20 | i as u32).to_le_bytes());
                    }
                }
                let at = now.as_ptr() as usize;
                crate::land::each(BLOCKS, &|b| {
                    let mut notes = crate::land::Notes::default();
                    let (lo, hi) = (b * PIECE, (b + 1) * PIECE);
                    // SAFETY: the fetched bytes are `now`'s; each block once.
                    unsafe { shadow.land_card(&[(lo, hi, at + lo)], 8, &mut notes) };
                    notes.flush();
                });
                for i in (3..LEN / 4).step_by(4 * 53) {
                    let expect = u32::from_le_bytes(now[i * 4..i * 4 + 4].try_into().expect("four"));
                    assert_eq!(dword(i).load(Ordering::Relaxed), expect, "round {round} dword {i}");
                }
            }
            stop.store(true, Ordering::Relaxed);
            let last = writer.join().expect("nothing undone");
            assert!((1..LEN / 4).step_by(4 * 331).all(|i| dword(i).load(Ordering::Relaxed) == last));
        });
    }
}

const BUFFER_OPS_RING: usize = 1024;

struct Entry {
    end: u64,
    shadow: Option<Arc<Shadow>>,
}

const _: () = assert!(std::mem::size_of::<Entry>() == 16);

struct Buffers {
    map: BTreeMap<(u64, usize), Entry>,
    /// Live registration count per buffer size, keeping `max_size()` exact
    /// in O(log n) across inserts, in-place replacements, and removals.
    sizes: BTreeMap<u64, usize>,
    /// Monotonic sequence and recent `(start, resource)` ring of removals,
    /// in-place overwrites, and placed evictions so unlocked first-touch builds
    /// detect same-key replacement in O(1) while keeping `Entry` at 16 bytes
    /// and ignoring unrelated fresh buffer registrations.
    op_seq: u64,
    ops: [(u64, usize); BUFFER_OPS_RING],
}

impl Buffers {
    const fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            sizes: BTreeMap::new(),
            op_seq: 0,
            ops: [(0, 0); BUFFER_OPS_RING],
        }
    }

    fn max_size(&self) -> u64 {
        self.sizes.keys().next_back().copied().unwrap_or(0)
    }

    fn record_op(&mut self, key: (u64, usize)) {
        self.op_seq = self.op_seq.wrapping_add(1);
        let slot = (self.op_seq as usize) & (BUFFER_OPS_RING - 1);
        self.ops[slot] = key;
    }

    fn key_untouched_since(&self, key: (u64, usize), since: u64) -> bool {
        let delta = self.op_seq.wrapping_sub(since);
        if delta == 0 {
            return true;
        }
        if delta > BUFFER_OPS_RING as u64 {
            return false;
        }
        for step in 1..=delta {
            let slot = (since.wrapping_add(step) as usize) & (BUFFER_OPS_RING - 1);
            if self.ops[slot] == key {
                return false;
            }
        }
        true
    }

    fn insert(&mut self, resource: usize, start: u64, len: u64) {
        if let Some(prev) = self.map.insert(
            (start, resource),
            Entry {
                end: start + len,
                shadow: None,
            },
        ) {
            self.record_op((start, resource));
            let old_len = prev.end - start;
            if old_len == len {
                return;
            }
            self.decrement_size(old_len);
        }
        *self.sizes.entry(len).or_insert(0) += 1;
    }

    fn remove(&mut self, resource: usize, start: u64) -> Option<Entry> {
        let removed = self.map.remove(&(start, resource))?;
        self.record_op((start, resource));
        self.decrement_size(removed.end - start);
        Some(removed)
    }

    fn decrement_size(&mut self, len: u64) {
        if let std::collections::btree_map::Entry::Occupied(mut entry) = self.sizes.entry(len) {
            if *entry.get() > 1 {
                *entry.get_mut() -= 1;
            } else {
                entry.remove();
            }
        }
    }
}

fn find_buffer_entry(
    map: &BTreeMap<(u64, usize), Entry>,
    max_size: u64,
    address: u64,
    end: u64,
) -> Option<((u64, usize), &Entry)> {
    let lowest = end.saturating_sub(max_size);
    if lowest > address {
        return None;
    }
    map.range((lowest, 0)..=(address, usize::MAX))
        .rev()
        .find(|(_, e)| e.end >= end)
        .map(|(&k, e)| (k, e))
}

#[cfg(test)]
fn find_buffer(
    map: &BTreeMap<(u64, usize), Entry>,
    max_size: u64,
    address: u64,
    end: u64,
) -> Option<(u64, usize)> {
    find_buffer_entry(map, max_size, address, end).map(|(k, _)| k)
}

enum BufferScan<'a> {
    Hit((u64, usize), &'a Entry),
    /// No buffer covers `[address, end)`. Contains `Some((gap_lo, gap_hi))`
    /// when no buffer in `map` covers any `[q_addr, q_end)` with
    /// `gap_lo <= q_addr < gap_hi` (for all `q_end > q_addr`).
    Miss(Option<(u64, u64)>),
}

fn scan_buffer(
    map: &BTreeMap<(u64, usize), Entry>,
    max_size: u64,
    address: u64,
    end: u64,
    want_gap: bool,
) -> BufferScan<'_> {
    if map.is_empty() {
        return BufferScan::Miss(want_gap.then_some((0, u64::MAX)));
    }
    if end.saturating_sub(max_size) > address {
        return BufferScan::Miss(None);
    }
    if !want_gap {
        return match find_buffer_entry(map, max_size, address, end) {
            Some((k, e)) => BufferScan::Hit(k, e),
            None => BufferScan::Miss(None),
        };
    }
    let page_lo = address & !0xFFFF;
    let lowest = page_lo.saturating_sub(max_size);
    let mut max_end = 0u64;
    for (&k, e) in map.range((lowest, 0)..=(address, usize::MAX)).rev() {
        if e.end >= end {
            return BufferScan::Hit(k, e);
        }
        max_end = max_end.max(e.end);
    }
    if max_end <= address {
        let gap_lo = max_end.max(page_lo);
        let gap_hi = address
            .checked_add(1)
            .and_then(|next| map.range((next, 0)..).next().map(|(&(s, _), _)| s))
            .unwrap_or(u64::MAX);
        if gap_lo < gap_hi {
            return BufferScan::Miss(Some((gap_lo, gap_hi)));
        }
    }
    BufferScan::Miss(None)
}

/// Title buffers by (start address, resource), with their copy once made.
///
/// Read by every view a draw names, on all recording threads at once, and
/// written when a buffer comes, goes or gets its copy: readers share it.
static BUFFERS: std::sync::RwLock<Buffers> = std::sync::RwLock::new(Buffers::new());

fn buffers() -> std::sync::RwLockWriteGuard<'static, Buffers> {
    let map = BUFFERS.write().unwrap_or_else(|e| e.into_inner());
    // What threads remember of it ([`FOUND`]) is of before.
    BUFFERS_CHANGED.fetch_add(1, Ordering::SeqCst);
    map
}

/// How often [`BUFFERS`] was taken to be changed.
static BUFFERS_CHANGED: AtomicU64 = AtomicU64::new(1);

/// [`BUFFERS_CHANGED`]: what [`find`] answers holds while it stays.
pub(crate) fn changes() -> u64 {
    BUFFERS_CHANGED.load(Ordering::SeqCst)
}

/// Answers a thread remembers.
const FOUND_MOST: usize = 1024;

/// An ask (address, bytes), the count of changes it was answered at, and the
/// answer.
type Found = (u64, u64, u64, std::sync::Weak<Shadow>);

thread_local! {
    /// The last answers of [`lookup`] out of [`BUFFERS`], by a hash of the
    /// ask: the same buffers are asked about draw after draw, from five
    /// threads, each time through the map's lock and a dozen of its nodes
    /// (7 % of the recording threads' time, profile waits-1).
    static FOUND: std::cell::RefCell<Vec<Found>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Whether [`FOUND`] is kept (`VICTORY_QUICK_FIND=0`: not).
fn quick_find() -> bool {
    crate::toggled!("VICTORY_QUICK_FIND")
}

fn found_at(address: u64, len: u64) -> usize {
    let h = (address ^ len.rotate_left(32)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (h >> 54) as usize % FOUND_MOST
}

/// What this thread remembers of an ask, if nothing changed since.
fn found(address: u64, len: u64) -> Option<Arc<Shadow>> {
    let changed = BUFFERS_CHANGED.load(Ordering::SeqCst);
    let shadow = FOUND.with(|f| {
        let f = f.borrow();
        let (a, n, at, shadow) = f.get(found_at(address, len))?;
        ((*a, *n, *at) == (address, len, changed)).then(|| shadow.upgrade()).flatten()
    })?;
    // Whoever takes the map to let a copy go that nobody holds finds it held
    // now, or had counted before: then it is not handed out.
    std::sync::atomic::fence(Ordering::SeqCst);
    (BUFFERS_CHANGED.load(Ordering::SeqCst) == changed).then_some(shadow)
}

/// Remembers an answer given while `changed` was the count.
fn remember(address: u64, len: u64, changed: u64, shadow: &Arc<Shadow>) {
    FOUND.with(|f| {
        let mut f = f.borrow_mut();
        if f.is_empty() {
            f.resize_with(FOUND_MOST, || (0, 0, 0, std::sync::Weak::new()));
        }
        f[found_at(address, len)] = (address, len, changed, Arc::downgrade(shadow));
    });
}

const MISS_GAPS_MOST: usize = 16;

/// `(gap_lo, gap_hi, changed)`: while `BUFFERS_CHANGED == changed`, no buffer
/// in [`BUFFERS`] covers any `[q_addr, q_end)` with `gap_lo <= q_addr < gap_hi`.
type MissGap = (u64, u64, u64);

thread_local! {
    // Recent buffer-free address spans observed on [`BUFFERS`] misses so
    // repeated loose-window and unaligned scratch-CBV lookups do not contend on
    // `BUFFERS.read()` or rescan `BTreeMap` nodes while `BUFFERS_CHANGED` stays.
    static MISS_GAPS: std::cell::RefCell<([MissGap; MISS_GAPS_MOST], usize)> =
        const { std::cell::RefCell::new(([(0, 0, 0); MISS_GAPS_MOST], 0)) };
}

fn found_miss(address: u64) -> bool {
    let changed = BUFFERS_CHANGED.load(Ordering::SeqCst);
    let hit = MISS_GAPS.with(|g| {
        let (gaps, _) = &*g.borrow();
        gaps.iter()
            .any(|&(lo, hi, at)| at == changed && lo <= address && address < hi)
    });
    if !hit {
        return false;
    }
    std::sync::atomic::fence(Ordering::SeqCst);
    BUFFERS_CHANGED.load(Ordering::SeqCst) == changed
}

fn remember_miss_gap(lo: u64, hi: u64, changed: u64) {
    MISS_GAPS.with(|g| {
        let (gaps, next) = &mut *g.borrow_mut();
        for slot in gaps.iter_mut() {
            if slot.2 == changed {
                if slot.0 <= lo && hi <= slot.1 {
                    return;
                }
                if lo <= slot.0 && slot.1 <= hi {
                    *slot = (lo, hi, changed);
                    return;
                }
            }
        }
        if let Some(stale) = gaps.iter_mut().find(|slot| slot.2 != changed) {
            *stale = (lo, hi, changed);
            return;
        }
        gaps[*next % MISS_GAPS_MOST] = (lo, hi, changed);
        *next = next.wrapping_add(1);
    });
}

fn buffers_read() -> std::sync::RwLockReadGuard<'static, Buffers> {
    BUFFERS.read().unwrap_or_else(|e| e.into_inner())
}

/// A title buffer exists at `start` (`len` bytes).
pub(crate) fn register(resource: usize, start: u64, len: u64) {
    buffers().insert(resource, start, len);
}

/// The title released it; lists that still hold its copy keep it alive.
pub(crate) fn unregister(resource: usize, start: u64) {
    buffers().remove(resource, start);
}

/// The title buffer holding `address`, as (start, length), without making
/// its copy (which buffer a dropped program's root view names, and what a dispatch's root views touch for `VICTORY_BARRIER_STATS`).
pub(crate) fn extent(address: u64) -> Option<(u64, u64)> {
    let end = address.checked_add(1)?;
    let state = buffers_read();
    let (key, entry) = find_buffer_entry(&state.map, state.max_size(), address, end)?;
    Some((key.0, entry.end - key.0))
}

/// Title memory `[at, at + len)` is about to show something else or be
/// given up: what is in place there (`crate::inplace`) is taken out of the
/// tables, so that the next ask makes a copy or opens the memory anew, and
/// goes when no list and no slot holds it any more. Returns how many.
/// The copies that are not copies but title memory in place (`crate::inplace`), weakest: the
/// registry does not keep one alive. A mapping change must let go of every placed copy over the
/// range, and the copies' own tables cannot be searched reliably for it: they are keyed by the
/// ask that made the copy, a placed copy can start far below the range (a big title buffer), and
/// any one scan is bounded. This list is short and exact: only placed copies are here.
const PLACED_EVENTS: usize = 256;

struct PlacedRegistry {
    epoch: u64,
    events: [(u64, u64); PLACED_EVENTS],
    entries: Vec<std::sync::Weak<Shadow>>,
}

impl PlacedRegistry {
    const fn new() -> Self {
        Self {
            epoch: 0,
            events: [(0, 0); PLACED_EVENTS],
            entries: Vec::new(),
        }
    }

    fn record_free(&mut self, at: u64, end: u64) -> u64 {
        self.epoch = self.epoch.wrapping_add(1);
        let slot = (self.epoch as usize) & (PLACED_EVENTS - 1);
        self.events[slot] = (at, end);
        self.epoch
    }

    fn accepts(&self, s_start: u64, s_end: u64, since: u64) -> bool {
        let delta = self.epoch.wrapping_sub(since);
        if delta > PLACED_EVENTS as u64 {
            return false;
        }
        for step in 1..=delta {
            let slot = (since.wrapping_add(step) as usize) & (PLACED_EVENTS - 1);
            let (ev_at, ev_end) = self.events[slot];
            if s_start < ev_end && s_end > ev_at {
                return false;
            }
        }
        true
    }
}

static PLACED: Mutex<PlacedRegistry> = Mutex::new(PlacedRegistry::new());
/// Fast atomic mirror of [`PlacedRegistry::epoch`] read before shadow
/// construction; range overlap and registration are verified atomically under
/// [`PLACED`] before installation.
static PLACED_EPOCH: AtomicU64 = AtomicU64::new(0);

fn placed_pinned_span(start: u64, len: u64) -> (u64, u64) {
    const K64: u64 = 64 << 10;
    let lo = start & !(K64 - 1);
    let hi = start
        .saturating_add(len.max(1))
        .checked_next_multiple_of(K64)
        .unwrap_or(u64::MAX);
    (lo, hi)
}

pub(crate) fn placed_epoch() -> u64 {
    PLACED_EPOCH.load(Ordering::SeqCst)
}

fn begin_place_guard(
    start: u64,
    len: u64,
    window: bool,
    allow_placed: bool,
) -> (Option<crate::inplace::InProgressPlace>, u64, bool) {
    if allow_placed && crate::inplace::may_place(start, len, window) {
        let (lo, hi) = placed_pinned_span(start, len);
        if let Some((guard, epoch)) = crate::inplace::InProgressPlace::try_begin(lo, hi) {
            return (Some(guard), epoch, true);
        }
    }
    (None, 0, false)
}

/// Notes a placed copy for [`evict_placed_overlapping`], atomically rejecting
/// registration if any free/remap since `since` overlapped the 64 KiB pages
/// pinned for `[shadow.start, shadow.start + shadow.len)` (or overflowed the ring).
fn try_remember_placed(shadow: &Arc<Shadow>, since: u64) -> bool {
    let mut placed = PLACED.lock().unwrap_or_else(|e| e.into_inner());
    let (s_start, s_end) = placed_pinned_span(shadow.start, shadow.len);
    if !placed.accepts(s_start, s_end, since) {
        return false;
    }
    if placed.entries.len() >= 64 {
        placed.entries.retain(|weak| weak.strong_count() > 0);
    }
    placed.entries.push(Arc::downgrade(shadow));
    true
}

/// Records a free/remap of `[at, at + len)` in [`PLACED`] before draining
/// overlapping in-flight placement builds.
pub(crate) fn record_placed_free(at: u64, len: u64) {
    let end = at.saturating_add(len);
    let mut placed = PLACED.lock().unwrap_or_else(|e| e.into_inner());
    let epoch = placed.record_free(at, end);
    PLACED_EPOCH.store(epoch, Ordering::SeqCst);
}

/// Title memory `[at, at + len)` is about to show something else or be given up: what is in
/// place there (`crate::inplace`) is taken out of the tables, so that the next ask makes a copy
/// or opens the memory anew, and goes when no list and no slot holds it any more. Returns how
/// many.
pub(crate) fn evict_placed_overlapping(at: u64, len: u64) -> u64 {
    let end = at.saturating_add(len);
    let mut gone: Vec<Arc<Shadow>> = Vec::new();
    {
        let mut placed = PLACED.lock().unwrap_or_else(|e| e.into_inner());
        let mut i = 0;
        while i < placed.entries.len() {
            match placed.entries[i].upgrade() {
                Some(shadow) => {
                    let (p_start, p_end) = placed_pinned_span(shadow.start, shadow.len);
                    if p_start < end && p_end > at {
                        placed.entries.swap_remove(i);
                        gone.push(shadow);
                    } else {
                        i += 1;
                    }
                }
                None => {
                    placed.entries.swap_remove(i);
                }
            }
        }
    }
    if gone.is_empty() {
        return 0;
    }
    // Out of the tables, by the key the ask that made each copy used; a copy the tables hold
    // under another key is removed by identity.
    {
        let mut map = LOOSE.write().unwrap_or_else(|e| e.into_inner());
        for shadow in &gone {
            let key = (shadow.start, shadow.len);
            if map.get(&key).is_some_and(|s| Arc::ptr_eq(s, shadow)) {
                map.remove(&key);
            } else {
                map.retain(|_, s| !Arc::ptr_eq(s, shadow));
            }
        }
    }
    {
        let mut state = buffers();
        let mut cleared: Vec<(u64, usize)> = Vec::new();
        for shadow in &gone {
            for (&k, entry) in state.map.iter_mut() {
                if entry.shadow.as_ref().is_some_and(|s| Arc::ptr_eq(s, shadow)) {
                    entry.shadow = None;
                    cleared.push(k);
                }
            }
        }
        for k in cleared {
            state.record_op(k);
        }
    }
    let n = gone.len() as u64;
    for shadow in gone {
        crate::host::retire(shadow);
    }
    n
}

/// For the in-place census (`crate::inplace`): the title buffers (start,
/// bytes, false) and the windows outside buffers that have a copy (start,
/// bytes, true).
pub(crate) fn spans() -> Vec<(u64, u64, bool)> {
    let mut spans: Vec<(u64, u64, bool)> = buffers_read().map.iter().map(|(key, entry)| (key.0, entry.end - key.0, false)).collect();
    let loose = LOOSE.read().unwrap_or_else(|e| e.into_inner());
    spans.extend(loose.keys().map(|&(start, len)| (start, len, true)));
    spans
}

/// The copy of the innermost title buffer holding `[address, address +
/// len)`, made on first use. A `len` of 0 or 1 is an ask without a length
/// (a root view: the caller reads on to the copy's end).
pub(crate) fn find(address: u64, len: u64) -> Option<Arc<Shadow>> {
    lookup(address, len, false)
}

/// As [`find`], for an ask that is done with the copy when its list has
/// run (a draw's vertex and index buffers, indirect arguments): outside
/// buffer objects it takes a window that is there already and holds the
/// range ([`holder`]), and makes one of its own only if none does.
///
/// [`find`] names a window by the ask alone, which a descriptor slot needs
/// (the slot shows the window its view found when it was made, and the
/// pass that brings it up to date must find the same one). A draw needs no
/// such thing: it binds the copy it found and brings that copy up to date.
/// Named by the ask alone, every draw's range was a window of its own
/// wherever the windows are cut finer than 4 MiB: draws that bind
/// different ranges of the same memory then each copied their range, and
/// windows nothing asked for again for ten seconds were let go and made
/// (and copied) anew. Run 71, on a 256 KiB grid: 350 MB copied per frame
/// against 120 MB, 7,087 write-watch askings against 2,600, and 5,263
/// windows (4.5 GB) let go in two minutes against 393 in a whole run.
///
/// With whole windows (the default) there is one window to a cell and
/// this is exactly `find`. With `VICTORY_WINDOW_TAKE=1` the cell's own
/// window is taken when it is there; when it is not, a window that begins
/// in the cell and holds the range (made for an ask over more than one
/// cell) is taken over making the cell's own ([`TAKEN`]).
pub(crate) fn find_any(address: u64, len: u64) -> Option<Arc<Shadow>> {
    if !fine() && !take_longer() {
        return find(address, len);
    }
    lookup(address, len, true)
}

/// `VICTORY_WINDOW_TAKE=1`: on whole windows, a draw takes a longer window
/// of its cell that is there already over making the cell's own (off).
fn take_longer() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_WINDOW_TAKE").is_some_and(|v| v == "1"))
}

/// The copy [`find`] gives for a range inside a title buffer, if it was made.
pub(crate) fn peek(address: u64, len: u64) -> Option<Arc<Shadow>> {
    let end = address.checked_add(len.max(1))?;
    let state = buffers_read();
    find_buffer_entry(&state.map, state.max_size(), address, end)?.1.shadow.clone()
}

/// All live host copies (title buffer shadows and loose windows) whose title
/// address range overlaps `[address, address + len)`.
pub(crate) fn peek_overlapping(address: u64, len: u64) -> Vec<Arc<Shadow>> {
    let mut out = Vec::new();
    for_each_overlapping(address, len, |shadow| out.push(shadow.clone()));
    out
}

/// [`peek_overlapping`]'s copies, one at a time: `f` runs under the tables'
/// read locks, so it takes no lock of its own and only clones or keeps what it
/// needs (a clone is the `AddRef` of the resource).
pub(crate) fn for_each_overlapping(address: u64, len: u64, mut f: impl FnMut(&Arc<Shadow>)) {
    let Some(end) = address.checked_add(len.max(1)) else {
        return;
    };
    {
        let state = buffers_read();
        for (_, entry) in state.map.range((address, 0)..(end, 0)) {
            if let Some(shadow) = &entry.shadow {
                f(shadow);
            }
        }
        let lowest = address.saturating_sub(state.max_size());
        for (_, entry) in state.map.range((lowest, 0)..(address, 0)).rev() {
            if entry.end > address
                && let Some(shadow) = &entry.shadow
            {
                f(shadow);
            }
        }
    }
    {
        let map = LOOSE.read().unwrap_or_else(|e| e.into_inner());
        for (_, shadow) in map.range((address, 0)..(end, 0)) {
            f(shadow);
        }
        for (&(start, bytes), shadow) in map.range(..(address, 0)).rev().take(32) {
            if start.saturating_add(bytes) > address {
                f(shadow);
            }
        }
    }
}

/// Maximum bytes bound by a root constant buffer view (D3D12 CBV limit).
pub(crate) const ROOT_CBV_LEN: u64 = 1 << 16;

/// Host backing for a root constant buffer view at a title address.
pub(crate) enum RootCbv {
    /// A host copy (registered title buffer, or an existing loose window for a
    /// 256-byte-aligned loose address) covering the view.
    Shadow(Arc<Shadow>),
    /// An unaligned loose address (outside registered title buffers and not
    /// 256-byte aligned): every loose window starts on a `>= 64 KiB` boundary
    /// with a 64 KiB-aligned GPU VA, so no loose window can yield a
    /// 256-byte-aligned GPU VA. The caller copies the given byte count
    /// (`<= ROOT_CBV_LEN`, matching the remaining length to the end of the
    /// unsized loose window that would otherwise have been allocated, including
    /// when `VICTORY_WINDOW_REACH_KB=0`) directly to scratch without allocating
    /// a loose window.
    Scratch(u64),
}

/// Bytes remaining from `address` to the end of the unsized loose window that
/// `loose(address, address + 1, true, false)` would return when `!grow()`
/// (without allocating a window).
fn unsized_window_left(address: u64, reach: u64) -> u64 {
    let (start, len) = unsized_window(address, reach);
    start.saturating_add(len).saturating_sub(address)
}

/// Looks up host backing for a root constant buffer view at `address`.
///
/// Checks registered title buffers ([`BUFFERS`]) with length 1 first so small
/// registered buffers (`< 64 KiB`) and unaligned offsets inside them still hit
/// their exact title buffer (clamping the view to the remaining buffer length
/// and allowing direct binding when the buffer's GPU VA plus offset is
/// 256-byte aligned).
///
/// Outside registered title buffers:
/// - If `!address.is_multiple_of(256)` and `!grow()`, returns
///   [`RootCbv::Scratch`] with the exact byte count
///   `unsized_window_left(address, reach()).min(ROOT_CBV_LEN)` without touching
///   [`LOOSE`].
/// - Otherwise (256-byte-aligned loose addresses, or `VICTORY_WINDOW_GROW=1`,
///   where a previously grown window in the cell can extend further than a
///   fresh unsized cell), uses the existing unsized loose lookup
///   (`loose(address, address + 1, true, false)`) so aligned loose root CBVs
///   keep the exact same window identity and GPU-write coherence as root UAVs
///   and root SRVs and grown windows keep their exact `shadow.left(address)`.
pub(crate) fn find_root_cbv(address: u64) -> Option<RootCbv> {
    match lookup_buffer(address, 1) {
        BufferHit::Found(shadow) => shadow.map(RootCbv::Shadow),
        BufferHit::Miss => {
            if !address.is_multiple_of(256) && !grow() {
                let len = unsized_window_left(address, reach()).min(ROOT_CBV_LEN);
                return Some(RootCbv::Scratch(len));
            }
            let end = address.checked_add(1)?;
            loose(address, end, true, false).map(RootCbv::Shadow)
        }
    }
}

/// Returns `(start, len)` of any [`LOOSE`] window currently covering `address`.
#[cfg(test)]
pub(crate) fn loose_covering(address: u64) -> Option<(u64, u64)> {
    let map = LOOSE.read().unwrap_or_else(|e| e.into_inner());
    map.iter()
        .find(|&(&(start, len), _)| start <= address && address < start.saturating_add(len))
        .map(|(&key, _)| key)
}

/// Expected scratch length for an unaligned loose root CBV at `address` under
/// the process's active `reach()` setting when `!grow()`.
#[cfg(test)]
pub(crate) fn expected_root_cbv_scratch_len(address: u64) -> u64 {
    unsized_window_left(address, reach()).min(ROOT_CBV_LEN)
}

/// Removes a test-created loose window from [`LOOSE`].
#[cfg(test)]
pub(crate) fn remove_loose_for_test(start: u64, len: u64) {
    LOOSE.write().unwrap_or_else(|e| e.into_inner()).remove(&(start, len));
}

/// Exposed window cell size (`4 MiB`) for isolated test address layout.
#[cfg(test)]
pub(crate) const TEST_WINDOW: u64 = WINDOW;

/// Whether `VICTORY_WINDOW_GROW=1` is active (for test assertions).
#[cfg(test)]
pub(crate) fn is_grow_for_test() -> bool {
    grow()
}

/// Result of looking up `[address, address + len.max(1))` in [`BUFFERS`] only.
enum BufferHit {
    Found(Option<Arc<Shadow>>),
    Miss,
}

fn lookup(address: u64, len: u64, any: bool) -> Option<Arc<Shadow>> {
    match lookup_buffer(address, len) {
        BufferHit::Found(shadow) => shadow,
        BufferHit::Miss => {
            let end = address.checked_add(len.max(1))?;
            loose(address, end, len <= 1, any)
        }
    }
}

const BUILD_STRIPES: usize = 64;
static BUFFER_BUILD: [Mutex<()>; BUILD_STRIPES] = [const { Mutex::new(()) }; BUILD_STRIPES];
static LOOSE_BUILD: [Mutex<()>; BUILD_STRIPES] = [const { Mutex::new(()) }; BUILD_STRIPES];

fn build_stripe(start: u64, second: u64) -> usize {
    let mut h = start.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ second.rotate_left(17);
    h ^= h >> 33;
    (h as usize) & (BUILD_STRIPES - 1)
}

#[cfg(test)]
static TEST_WATCHED_SPAN: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
#[cfg(test)]
static FIRST_TOUCH_BUILDS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
#[cfg(test)]
static FIRST_TOUCH_INSTALL_BUMPS: AtomicU64 = AtomicU64::new(0);

/// Allocates a title buffer's host copy `[start, start + len)` without holding
/// `BUFFERS.write()`. Side-effect registration (`try_remember_placed`, `carded`,
/// info logs) runs only on the thread that installs the copy into `BUFFERS`.
fn make_buffer_shadow_deferred(start: u64, len: u64, allow_placed: bool) -> Option<Arc<Shadow>> {
    #[cfg(test)]
    {
        let lo = TEST_WATCHED_SPAN[0].load(Ordering::Acquire);
        let hi = TEST_WATCHED_SPAN[1].load(Ordering::Acquire);
        if lo != 0 && start >= lo && start < hi {
            FIRST_TOUCH_BUILDS[0].fetch_add(1, Ordering::Relaxed);
        }
    }
    // Rounded up so that views ending in the buffer's last 256 bytes fit.
    // Shaders write some buffers (unordered access), so not upload memory.
    let size = len.next_multiple_of(1 << 16);
    let big = cards() && (size >= card_limits().0 || card_all());
    if allow_placed {
        if let Some(placed) = crate::port::place_for(start, len, false) {
            return Some(Arc::new(Shadow::placed(placed, start, len, false)));
        }
        if !big && let Some(placed) = crate::inplace::place_for(start, len, false) {
            return Some(Arc::new(Shadow::placed(placed, start, len, false)));
        }
    }
    if wc_bar(len)
        && is_write_combined(start, len)
        && let Some((buffer, data)) = wc_mapped_for(size)
    {
        crate::host::name(&buffer, || format!("title buffer {start:#x}+{len:#x} mapped on the card"));
        // SAFETY: a live buffer.
        let gpu = unsafe { buffer.GetGPUVirtualAddress() };
        let mut shadow = Shadow::new(buffer, data, gpu, start, len);
        shadow.mapped = true;
        *shadow.wc.get_mut() = 2;
        return Some(Arc::new(shadow));
    }
    let admission = card_admission(size);
    if allow_placed
        && admission.is_err()
        && let Some(placed) = crate::inplace::place_fallback(start, len, false)
    {
        return Some(Arc::new(Shadow::placed(placed, start, len, false)));
    }
    let (buffer, data, cpu) = buffer_sides(size, card_for, &CARD_BYTES[0])?;
    let card = cpu.map(|staging| {
        crate::host::name(&buffer, || format!("title buffer {start:#x}+{len:#x} on the card"));
        if let Some(cpu) = staging.shared() {
            crate::host::name(cpu, || format!("title buffer {start:#x}+{len:#x}"));
        }
        Card {
            staging,
            before: std::sync::OnceLock::new(),
            before_lock: Mutex::new(()),
            dirty: Mutex::default(),
            sent: Mutex::default(),
            touched: Default::default(),
            me: std::sync::OnceLock::new(),
            size,
            arena: Arena::No,
        }
    });
    if card.is_none() {
        crate::host::name(&buffer, || format!("title buffer {start:#x}+{len:#x}"));
    }
    // SAFETY: a live buffer.
    let gpu = unsafe { buffer.GetGPUVirtualAddress() };
    let mut shadow = Shadow::new(buffer, data, gpu, start, len);
    shadow.card = card;
    if crate::residency::class_of(&shadow.buffer) != crate::residency::HeapClass::DeviceLocal {
        shadow.fallback = (size, admission.err().unwrap_or(crate::residency::Fallback::AllocationFailed));
        crate::residency::fallback_add(shadow.fallback.0, shadow.fallback.1);
    }
    Some(Arc::new(shadow))
}

fn try_finish_buffer_shadow(shadow: &Arc<Shadow>, placed_epoch: u64) -> bool {
    if shadow.in_place() {
        return try_remember_placed(shadow, placed_epoch);
    }
    if shadow.mapped {
        tracing::info!(
            start = format_args!("{:#x}", shadow.start),
            len = shadow.len,
            "a write-combined buffer's host copy is in card memory the CPU maps"
        );
        return true;
    }
    if shadow.card.is_some() {
        tracing::info!(
            start = format_args!("{:#x}", shadow.start),
            len = shadow.len,
            "a buffer's host copy is in the card's memory"
        );
        carded(shadow);
    }
    if shadow.len >= 16 << 20 {
        tracing::info!(
            start = format_args!("{:#x}", shadow.start),
            len = shadow.len,
            "large buffer copied to the host"
        );
    } else {
        tracing::debug!(
            start = format_args!("{:#x}", shadow.start),
            len = shadow.len,
            "buffer copied to the host"
        );
    }
    true
}

fn lookup_buffer(address: u64, len: u64) -> BufferHit {
    let quick = quick_find();
    if quick && let Some(shadow) = found(address, len) {
        return BufferHit::Found(Some(shadow));
    }
    let Some(end) = address.checked_add(len.max(1)) else {
        return BufferHit::Found(None);
    };
    if quick && found_miss(address) {
        return BufferHit::Miss;
    }
    let (key, entry_end, op_seq) = {
        let state = buffers_read();
        match scan_buffer(&state.map, state.max_size(), address, end, quick) {
            // The copy is made already (nearly always).
            BufferScan::Hit(_, Entry { shadow: Some(shadow), .. }) => {
                if quick {
                    // (Nobody changes the map while this lock is held.)
                    remember(address, len, BUFFERS_CHANGED.load(Ordering::SeqCst), shadow);
                }
                return BufferHit::Found(Some(shadow.clone()));
            }
            BufferScan::Hit(k, entry) => (k, entry.end, state.op_seq),
            BufferScan::Miss(gap) => {
                if let Some((lo, hi)) = gap {
                    remember_miss_gap(lo, hi, BUFFERS_CHANGED.load(Ordering::SeqCst));
                }
                return BufferHit::Miss;
            }
        }
    };
    // Serialize first-touch allocation per key stripe so concurrent `VICTORY_THIN=1`
    // threads touching the same buffer do not duplicate D3D12 / mirror allocations
    // or skew VRAM admission, while keeping `BUFFERS` unlocked across creation.
    let mut table_changed = false;
    let mut allow_placed_fallback = true;
    {
        let _build = BUFFER_BUILD[build_stripe(key.0, key.1 as u64)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        {
            let state = buffers_read();
            if let Some((found_k, entry)) = find_buffer_entry(&state.map, state.max_size(), address, end)
                && found_k == key
                && entry.end == entry_end
                && state.key_untouched_since(key, op_seq)
            {
                if let Some(shadow) = &entry.shadow {
                    if quick {
                        remember(address, len, BUFFERS_CHANGED.load(Ordering::SeqCst), shadow);
                    }
                    return BufferHit::Found(Some(shadow.clone()));
                }
            } else {
                table_changed = true;
            }
        }
        if !table_changed {
            let span_len = entry_end - key.0;
            for allow_placed in [true, false] {
                let (in_progress, placed_epoch, can_place) = begin_place_guard(key.0, span_len, false, allow_placed);
                let candidate = make_buffer_shadow_deferred(key.0, span_len, can_place);
                let mut unused: Option<Arc<Shadow>> = None;
                let mut retry_copy = false;
                let installed = {
                    let mut state = BUFFERS.write().unwrap_or_else(|e| e.into_inner());
                    let untouched = state.key_untouched_since(key, op_seq);
                    if untouched
                        && find_buffer_entry(&state.map, state.max_size(), address, end).map(|(k, _)| k) == Some(key)
                        && let Some(entry) = state.map.get_mut(&key)
                        && entry.end == entry_end
                    {
                        if let Some(existing) = &entry.shadow {
                            unused = candidate;
                            if quick {
                                remember(address, len, BUFFERS_CHANGED.load(Ordering::SeqCst), existing);
                            }
                            Some(BufferHit::Found(Some(existing.clone())))
                        } else if let Some(shadow) = candidate {
                            if try_finish_buffer_shadow(&shadow, placed_epoch) {
                                if quick {
                                    remember(address, len, BUFFERS_CHANGED.load(Ordering::SeqCst), &shadow);
                                }
                                entry.shadow = Some(shadow.clone());
                                Some(BufferHit::Found(Some(shadow)))
                            } else {
                                allow_placed_fallback = false;
                                retry_copy = can_place;
                                unused = Some(shadow);
                                None
                            }
                        } else {
                            Some(BufferHit::Found(None))
                        }
                    } else {
                        unused = candidate;
                        None
                    }
                };
                drop(unused);
                drop(in_progress);
                if let Some(hit) = installed {
                    return hit;
                }
                if !retry_copy {
                    break;
                }
            }
        }
    }
    // Fallback if the buffer table changed concurrently.
    #[cfg(test)]
    {
        let lo = TEST_WATCHED_SPAN[0].load(Ordering::Acquire);
        let hi = TEST_WATCHED_SPAN[1].load(Ordering::Acquire);
        if lo != 0 && address >= lo && address < hi {
            FIRST_TOUCH_INSTALL_BUMPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    let mut state = buffers();
    let Some((key, _)) = find_buffer_entry(&state.map, state.max_size(), address, end) else {
        return BufferHit::Miss;
    };
    let Some(entry) = state.map.get_mut(&key) else {
        return BufferHit::Found(None);
    };
    if entry.shadow.is_none() {
        let span_len = entry.end - key.0;
        let (in_progress, placed_epoch, can_place) = begin_place_guard(key.0, span_len, false, allow_placed_fallback);
        if let Some(shadow) = make_buffer_shadow_deferred(key.0, span_len, can_place) {
            if try_finish_buffer_shadow(&shadow, placed_epoch) {
                entry.shadow = Some(shadow);
                drop(in_progress);
            } else {
                drop(shadow);
                drop(in_progress);
                if let Some(copy) = make_buffer_shadow_deferred(key.0, span_len, false) {
                    let _ = try_finish_buffer_shadow(&copy, 0);
                    entry.shadow = Some(copy);
                }
            }
        }
    }
    BufferHit::Found(entry.shadow.clone())
}

/// Titles also use memory outside any buffer object as GPU memory (
/// the title's interface vertices, from its own allocator). Such memory
/// gets copies of the aligned windows it touches.
/// A window nothing names any more is let go ([`let_go_idle`]).
/// shortcut: a window is 4 MiB however little of it is read (the memory
/// line says how much was ever asked for, and how much was ever copied);
/// [`window`] cuts the windows of asks that give a length on a finer grid.
const WINDOW: u64 = 4 << 20;

/// The grid the windows of asks with a length are cut on, in bytes: 4 MiB
/// unless `VICTORY_WINDOW_KB` names a smaller power of two (64 at least).
/// A window is the PC's memory, all of it, however little of it is read:
/// 803 windows held 3.3 GB in run 60's gameplay, and all that was ever
/// asked for in them lay within 1.6 GB. On a grid of 1 MiB or 256 KiB a
/// window ends nearer to what is read. An ask without a length keeps the
/// 4 MiB grid whatever is set: a root view reads from its address to its
/// window's end ([`reach`] past the cell), and mesh streams bound that way reach megabytes.
/// shortcut: the default stays 4 MiB until a run with the memory line's
/// window counts has shown what the finer grids give; the same memory
/// asked for with different ranges then lies in more than one window.
fn window() -> u64 {
    static GRID: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *GRID.get_or_init(|| {
        let kb = std::env::var("VICTORY_WINDOW_KB").ok().and_then(|v| v.trim().parse::<u64>().ok());
        grid(kb)
    })
}

/// The window grid in bytes for a setting in KiB: a power of two from
/// 64 KiB to 4 MiB, 4 MiB for anything else.
fn grid(kb: Option<u64>) -> u64 {
    match kb {
        Some(kb) if kb.is_power_of_two() && (64..=4096).contains(&kb) => kb << 10,
        _ => WINDOW,
    }
}

/// What an ask without a length can read past the end of its 4 MiB cell,
/// in bytes: 2 MiB unless `VICTORY_WINDOW_REACH_KB` says otherwise (a
/// multiple of 64, 4096 at the most; 0: nothing, as before).
/// A root view has no length: the console reads from its address as far as
/// the program goes. The title binds each mesh's vertex block that way, and
/// the block's streams lie megabytes apart (positions, then normals, texture
/// coordinates, part numbers). A window that ended with the cell cut off
/// every block that began near the cell's end: what lay past it read zeros,
/// so a vehicle's body came out with triangles drawn to its origin and no
/// normals or texture coordinates. (One captured frame: 3,613 such views, 4
/// with a stream that began past its window; a van's block of 1.1 MB began
/// 128 KiB below the line.)
/// shortcut: a block longer than this that begins nearer than its length to
/// the line is still cut off; the longest stream offset seen is 2.4 MB. The
/// whole next cell would hold them all and makes every such window 8 MiB.
fn reach() -> u64 {
    static REACH: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *REACH.get_or_init(|| {
        let kb = std::env::var("VICTORY_WINDOW_REACH_KB").ok().and_then(|v| v.trim().parse::<u64>().ok());
        reach_of(kb)
    })
}

/// The reach in bytes for a setting in KiB: a multiple of 64 KiB up to
/// 4 MiB, 2 MiB for anything else.
fn reach_of(kb: Option<u64>) -> u64 {
    match kb {
        Some(kb) if kb % 64 == 0 && kb <= 4096 => kb << 10,
        _ => 2 << 20,
    }
}

/// The window (start, bytes) of an ask without a length at `address`: its
/// 4 MiB cell and `reach` bytes of the next ([`reach`]).
fn unsized_window(address: u64, reach: u64) -> (u64, u64) {
    (address & !(WINDOW - 1), WINDOW + reach)
}

/// The window an ask names. An ask without a length names its cell's long
/// window ([`unsized_window`]); so does an ask with a length whose window on
/// `grid` is that very cell, so that a cell's memory is held once whoever
/// asks (two windows of one cell are two copies of its memory). Other asks
/// with a length (cut finer than a cell, or over more than one) name the
/// window they did.
fn named_window(address: u64, end: u64, unsized_ask: bool, grid: u64, reach: u64) -> (u64, u64) {
    let long = unsized_window(address, reach);
    if unsized_ask {
        return long;
    }
    let sized = window_of(address, end, grid);
    if sized == (long.0, WINDOW) { long } else { sized }
}

/// The part (start, bytes) of `[address, address + len)` that lies in
/// `[start, start + bytes)`, if any does.
fn overlap(address: u64, len: u64, start: u64, bytes: u64) -> Option<(u64, u64)> {
    let from = address.max(start);
    let to = (address + len).min(start + bytes);
    (from < to).then(|| (from, to - from))
}

/// The window (start, bytes) of title memory for an ask of `[address,
/// end)` on a grid of `grid` bytes.
fn window_of(address: u64, end: u64, grid: u64) -> (u64, u64) {
    let start = address & !(grid - 1);
    (start, end.next_multiple_of(grid) - start)
}

/// Whether the window of an ask without a length begins at the ask instead
/// of at the 4 MiB line below it. Such an ask (a root view) reads from its
/// address to the end of its 4 MiB cell and [`reach`] on; what lies below the lowest
/// address ever asked for in the cell is memory the host zeroed and nothing
/// reads (513 of run 65's 782 windows were asked for that way, 2,052 MB;
/// of all windows' 3,236 MB, 1,988 MB were ever copied). With this on, the
/// window is the cell's tail from the ask's step on ([`TAIL_STEP`]); an ask
/// lower in the cell later makes a longer tail, which every ask from then
/// on takes, and the shorter one goes when nothing holds it any more.
/// shortcut: off unless `VICTORY_WINDOW_TAILS=1`. A longer tail is another
/// host buffer than the shorter one: what was bound to the shorter stays
/// right only because every list brings up to date the copy it bound
/// (`draw.rs` keeps a root view's copy with its slot). It pays only
/// together with `VICTORY_WINDOW_KB` below 4096: on the 4 MiB grid an ask
/// with a length in the same cell makes the whole cell's window, and the
/// tail is that.
fn tails() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_WINDOW_TAILS").is_some_and(|v| v == "1"))
}

/// Tails begin on multiples of this. A longer tail is a new host buffer,
/// filled from title memory from its first byte to its last: begun on the
/// 64 KiB page of each ask, a cell whose asks came from the top down made
/// up to 63 of them, one after the other (part of run 71's copies). On
/// this step it is 15 at most, and a tail holds up to 192 KiB it did not
/// need.
const TAIL_STEP: u64 = 256 << 10;

/// The window (start, bytes) a tail ask at `address` makes: from the ask's
/// step ([`TAIL_STEP`]) to the end of its 4 MiB cell and `reach` bytes on
/// ([`reach`]).
fn tail_of(address: u64, end: u64, reach: u64) -> (u64, u64) {
    let (cell, len) = window_of(address, end, WINDOW);
    let start = address & !(TAIL_STEP - 1);
    (start, cell + len + reach - start)
}

/// Of `windows` (start, bytes), the one an ask of `[address, end)` that
/// may take any window takes ([`find_any`]): the longest that holds the
/// whole range.
fn holder(windows: impl Iterator<Item = (u64, u64)>, address: u64, end: u64) -> Option<(u64, u64)> {
    windows
        .filter(|&(start, bytes)| start <= address && start + bytes >= end)
        .max_by_key(|&(start, bytes)| (bytes, std::cmp::Reverse(start)))
}

/// Whether windows may be smaller than their 4 MiB cell (a finer grid, or
/// tails): only then is there more than one window to choose from.
fn fine() -> bool {
    !grow() && (tails() || window() < WINDOW)
}

/// Whether a window covers only what was asked for in its 4 MiB cell, and
/// grows when more is (`VICTORY_WINDOW_GROW=1`; off by default).
///
/// A window is the PC's memory, all of it, whatever is read (run
/// nv-1127-k, RTX 5080: 727 windows, 3,100 MB, all resident; between the
/// lowest and highest address asked for in each, 1,700 MB). Cut on a finer
/// grid (`VICTORY_WINDOW_KB`, `VICTORY_WINDOW_TAILS`) the same memory lay
/// in several windows held at once, each by the descriptor slots made on
/// it (nv-1127-l: 3,060 MB of windows over 1,746 MB of title memory).
///
/// Here a cell has one window, from the lowest [`GROW_STEP`] asked for to
/// the highest (for an ask without a length, to the cell's end and
/// [`reach`] past it, which it reads). An ask past it makes a longer window that takes the place of
/// the shorter one: [`find`] gives the longer one from then on, the pass
/// over the heap remakes the slots that show the shorter one
/// ([`taken_over`]), and until nothing holds the shorter one any more what
/// is brought up to date or written through the longer one is through it
/// too ([`Shadow::forward`]).
///
/// A slot of a draw's table made on the shorter window is made again by
/// the next draw that reads it (`State::table_entry`), a slot the pass
/// keeps by the next pass. Until then the two windows are two copies of the
/// same bytes: what shaders write through one reaches the other a frame
/// late (copy back, then refresh).
pub(crate) fn grow() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_WINDOW_GROW").is_some_and(|v| v == "1"))
}

/// The steps a growing window's ends lie on: each step it grows by is a new
/// host buffer filled again, so not the 64 KiB page.
const GROW_STEP: u64 = TAIL_STEP;

/// The windows a longer window took the place of, by their host buffer
/// ([`grow`]), kept here until nothing else holds them ([`let_go_taken_over`]).
/// A descriptor slot holds a window's buffer and not the copy: let go while
/// a slot still showed it, the copy would be brought up to date no more,
/// and the pass over the heap would not know the slot is to be made again.
/// (Read by every slot of a draw's table while any is held: a reader's lock.)
static TAKEN_OVER: RwLock<BTreeMap<usize, Arc<Shadow>>> = RwLock::new(BTreeMap::new());
/// How many there are (asked by every slot the pass over the heap looks at).
static TAKEN_OVER_N: AtomicU64 = AtomicU64::new(0);

/// Windows grown since the start, the slots the pass over the heap moved to
/// the longer window, and the slots of draws' tables the draws moved.
pub(crate) static GROWN: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Whether `buffer` is a window's that a longer window took the place of.
pub(crate) fn taken_over(buffer: &ID3D12Resource) -> bool {
    use windows::core::Interface;
    grow()
        && TAKEN_OVER_N.load(Ordering::Relaxed) > 0
        && TAKEN_OVER.read().unwrap_or_else(|e| e.into_inner()).contains_key(&(buffer.as_raw() as usize))
}

/// Of what kind host copy `buffer` is (diagnostics, for the heap pass's slots
/// that show another copy than the one brought up to date): 0 a window taken
/// over, 1 a window of [`LOOSE`], 2 a copy of a view's own bytes ([`EXACT`]),
/// 3 a title buffer's copy, 4 none of these (let go).
#[cfg(feature = "diagnostics")]
pub(crate) fn copy_kind(buffer: &ID3D12Resource) -> usize {
    use windows::core::Interface;
    let raw = buffer.as_raw();
    let is = |s: &Shadow| s.buffer.as_raw() == raw;
    // (A lock at a time: each is let go before the next is taken.)
    if TAKEN_OVER.read().unwrap_or_else(|e| e.into_inner()).values().any(|s| is(s)) {
        return 0;
    }
    if LOOSE.read().unwrap_or_else(|e| e.into_inner()).values().any(|s| is(s)) {
        return 1;
    }
    if EXACT.map.read().unwrap_or_else(|e| e.into_inner()).values().any(|(s, _)| is(s)) {
        return 2;
    }
    if buffers_read().map.values().any(|e| e.shadow.as_deref().is_some_and(is)) {
        return 3;
    }
    4
}

/// Whether any window was taken over and is still held.
pub(crate) fn any_taken_over() -> bool {
    TAKEN_OVER_N.load(Ordering::Relaxed) > 0
}

/// Lets go of the windows taken over that only [`TAKEN_OVER`] holds: no list,
/// no pass's kept range, no newer window's [`Shadow::forward`] holds the
/// copy, and no descriptor slot its buffer. Called with [`let_go_idle`].
fn let_go_taken_over() {
    if !any_taken_over() {
        return;
    }
    let gone: Vec<Arc<Shadow>> = {
        let mut map = TAKEN_OVER.write().unwrap_or_else(|e| e.into_inner());
        let free: Vec<usize> = map
            .iter()
            .filter(|(_, s)| Arc::strong_count(s) == 1 && crate::host::references(&s.buffer) == 1)
            .map(|(&key, _)| key)
            .collect();
        let gone: Vec<Arc<Shadow>> = free.into_iter().filter_map(|key| map.remove(&key)).collect();
        TAKEN_OVER_N.store(map.len() as u64, Ordering::Relaxed);
        gone
    };
    for shadow in gone {
        LET_GO[0].fetch_add(1, Ordering::Relaxed);
        LET_GO[1].fetch_add(shadow.len, Ordering::Relaxed);
        crate::host::retire(shadow);
    }
}

/// For the memory line: windows taken over and still held, and their bytes.
#[cfg(feature = "diagnostics")]
pub(crate) fn taken_over_held() -> (u64, u64) {
    let map = TAKEN_OVER.read().unwrap_or_else(|e| e.into_inner());
    (map.len() as u64, map.values().map(|s| s.len).sum())
}

/// For the memory line: the bytes of title memory the windows alive lie
/// over (each byte once), beside the windows' own bytes in
/// [`memory`]: the difference is memory that is in more than one window,
/// which is copied once for each.
#[cfg(feature = "diagnostics")]
pub(crate) fn window_cover() -> u64 {
    let loose = LOOSE.read().unwrap_or_else(|e| e.into_inner());
    cover(loose.keys().copied())
}

/// The bytes `windows` (start, bytes; in order of start) lie over, each
/// byte once.
#[cfg_attr(not(any(test, feature = "diagnostics")), allow(dead_code))]
fn cover(windows: impl Iterator<Item = (u64, u64)>) -> u64 {
    let (mut covered, mut reached) = (0, 0);
    for (start, bytes) in windows {
        let end = start + bytes;
        if end > reached {
            covered += end - start.max(reached);
            reached = end;
        }
    }
    covered
}

/// Of `windows` (start, bytes; in order), the longest tail a tail ask at
/// `address` can take: the first that begins in the ask's cell at or below
/// the ask's page and ends where the cell ends.
fn longest_tail(windows: impl Iterator<Item = (u64, u64)>, address: u64, end: u64, reach: u64) -> Option<(u64, u64)> {
    let (cell, len) = window_of(address, end, WINDOW);
    let step = address & !(TAIL_STEP - 1);
    windows
        .filter(|&(start, bytes)| start >= cell && start <= step && start + bytes == cell + len + reach)
        .min()
}

/// Whether `[address, address + len)` lies in one title buffer.
pub(crate) fn in_buffer(address: u64, len: u64) -> Option<(u64, u64)> {
    let end = address.checked_add(len)?;
    let state = buffers_read();
    let (key, entry) = find_buffer_entry(&state.map, state.max_size(), address, end)?;
    Some((key.0, entry.end - key.0))
}

/// Whether a title buffer of at most `most` bytes lies in `[address, address
/// + len)`, all of it or in part.
pub(crate) fn small_buffer_in(address: u64, len: u64, most: u64) -> bool {
    let state = buffers_read();
    state
        .map
        .range((address.saturating_sub(most), 0)..(address + len, 0))
        .any(|(key, entry)| entry.end > address && entry.end - key.0 <= most)
}

/// A copy of the memory `[start, start + len)` (an arena of
/// [`crate::memory`]'s, its directory, title memory around a small buffer)
/// for the programs that find memory by address, on the card: the structures
/// rays are traced through, read with every step of every ray.
///
/// What shaders write there by address is not brought back, so the copy is
/// the only place that has it. The CPU's side holds the bytes as they were
/// last taken, and only dwords that changed since go up.
pub(crate) fn by_address(start: u64, len: u64) -> Option<Arc<Shadow>> {
    let host = host()?;
    if !cards() || !host.card_ready() {
        return None;
    }
    // At most `arena_card_most` on the card's own memory, and while the card has room for it
    // ([`crate::resource::card_copy_fits`]); past that the side shaders see is in the PC's memory.
    let room = host.video_memory().is_none_or(|[budget, used, ..]| crate::resource::card_copy_fits(budget, used, len));
    let (staging, data) = CardCpu::allocate(len)?;
    let on_card = if room && take_under(&ARENA_CARD_BYTES, len, arena_card_most()) {
        let made = host.uav_buffer(len);
        if made.is_none() {
            ARENA_CARD_BYTES.fetch_sub(len, Ordering::Relaxed);
        }
        made
    } else {
        None
    };
    let (buffer, arena) = match on_card {
        Some(buffer) => (buffer, Arena::OnCard),
        None => {
            let buffer = host.shared_buffer(len)?.0;
            ARENA_SPILLED_BYTES.fetch_add(len, Ordering::Relaxed);
            (buffer, Arena::Spilled)
        }
    };
    if let Some(cpu) = staging.shared() { crate::host::name(cpu, || format!("title memory {start:#x}+{len:#x} by address, the CPU's side")); }
    crate::host::name(&buffer, || format!("title memory {start:#x}+{len:#x} by address"));
    // (Counted down in [`ARENA_CARD_BYTES`] when it goes.)
    // SAFETY: a live buffer.
    let gpu = unsafe { buffer.GetGPUVirtualAddress() };
    let mut shadow = Shadow::new(buffer, data, gpu, start, len);
    shadow.window = true;
    shadow.changes_only.store(true, Ordering::Relaxed);
    shadow.card = Some(Card {
        staging,
        before: std::sync::OnceLock::new(),
        before_lock: Mutex::new(()),
        dirty: Mutex::default(),
        sent: Mutex::default(),
        touched: Default::default(),
        me: std::sync::OnceLock::new(),
        size: len,
        arena,
    });
    let shadow = Arc::new(shadow);
    carded(&shadow);
    Some(shadow)
}

/// Copies of title memory outside buffers, by (start, length).
static LOOSE: std::sync::RwLock<BTreeMap<(u64, u64), Arc<Shadow>>> = std::sync::RwLock::new(BTreeMap::new());

/// A window the pass over the heap brought up to date for slots that shaders
/// pick by index (`draw.rs`, `heap_buffer_pass`) counts as asked for in this
/// frame, as one a draw names does ([`loose`]'s note). The pass keeps the
/// copies it found from pass to pass and looks a slot up again only when it
/// is written (or every 16 passes), so without this the windows read only
/// through the heap looked cold to [`card_late`] and [`let_go_idle`] however
/// often the mesh shaders read them (issue 4036: 266 windows, 1,140 MB, all
/// left in the PC's memory). `VICTORY_HEAP_WINDOWS_USED=0` leaves it out.
pub(crate) fn heap_used(shadow: &Shadow) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*ON.get_or_init(|| std::env::var_os("VICTORY_HEAP_WINDOWS_USED").is_none_or(|v| v != "0")) || !shadow.window {
        return;
    }
    let now = crate::host::moment();
    if shadow.used.load(Ordering::Relaxed) < now {
        let prev = shadow.used.fetch_max(now, Ordering::Relaxed);
        if prev >> 32 < now >> 32 {
            shadow.frames.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn loose(address: u64, end: u64, unsized_ask: bool, any: bool) -> Option<Arc<Shadow>> {
    let (cell, _) = window_of(address, end, WINDOW);
    let named = named_window(address, end, unsized_ask, window(), reach());
    // Under the lock, with the handing out: see `let_go_idle`.
    let note = |shadow: &Shadow| {
        // (Read first: the lines are shared by all recording threads.)
        let now = crate::host::moment();
        if shadow.used.load(Ordering::Relaxed) < now {
            let prev = shadow.used.fetch_max(now, Ordering::Relaxed);
            if prev >> 32 < now >> 32 {
                shadow.frames.fetch_add(1, Ordering::Relaxed);
            }
        }
        if shadow.asked[0].load(Ordering::Relaxed) > address {
            shadow.asked[0].fetch_min(address, Ordering::Relaxed);
        }
        if shadow.asked[1].load(Ordering::Relaxed) < end {
            shadow.asked[1].fetch_max(end, Ordering::Relaxed);
        }
        if unsized_ask {
            shadow.unsized_asks.fetch_add(1, Ordering::Relaxed);
        }
    };
    if grow() {
        return grown(address, end, unsized_ask, &note);
    }
    let fast_named = !(unsized_ask && tails()) && !(any && fine() && !unsized_ask);
    let lookup_or_pick = |map: &BTreeMap<(u64, u64), Arc<Shadow>>| -> Result<Arc<Shadow>, (u64, u64)> {
        if fast_named {
            if let Some(shadow) = map.get(&named) {
                note(shadow);
                return Ok(shadow.clone());
            }
            if any && take_longer() && !unsized_ask {
                let there = map.range((cell, 0)..=(address, u64::MAX)).map(|(key, _)| *key);
                if let Some(held) = holder(there, address, end)
                    && let Some(shadow) = map.get(&held)
                {
                    if held != named {
                        TAKEN[0].fetch_add(1, Ordering::Relaxed);
                        TAKEN[1].fetch_add(named.1, Ordering::Relaxed);
                    }
                    note(shadow);
                    return Ok(shadow.clone());
                }
            }
            return Err(named);
        }
        let key = if unsized_ask && tails() {
            let there = map.range((cell, 0)..=(address, u64::MAX)).map(|(key, _)| *key);
            longest_tail(there, address, end, reach()).unwrap_or_else(|| tail_of(address, end, reach()))
        } else {
            let there = map.range((cell, 0)..=(address, u64::MAX)).map(|(key, _)| *key);
            holder(there, address, end).unwrap_or(named)
        };
        if let Some(shadow) = map.get(&key) {
            note(shadow);
            return Ok(shadow.clone());
        }
        Err(key)
    };
    // The window is there already (nearly always): readers share the lock.
    let initial = {
        let map = LOOSE.read().unwrap_or_else(|e| e.into_inner());
        match lookup_or_pick(&map) {
            Ok(shadow) => return Some(shadow),
            Err(key) => key,
        }
    };
    // Serialize first-touch window creation per key stripe so racing threads
    // neither duplicate D3D12/mirror allocations nor hold `LOOSE.write()` across creation.
    let mut allow_placed_fallback = true;
    {
        let _build = LOOSE_BUILD[build_stripe(initial.0, initial.1)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (start, len) = {
            let map = LOOSE.read().unwrap_or_else(|e| e.into_inner());
            match lookup_or_pick(&map) {
                Ok(shadow) => return Some(shadow),
                Err(key) => key,
            }
        };
        for allow_placed in [true, false] {
            let (in_progress, placed_epoch, can_place) = begin_place_guard(start, len, true, allow_placed);
            let candidate = made_window_deferred(start, len, can_place);
            let mut unused: Option<Arc<Shadow>> = None;
            let mut retry_copy = false;
            let installed = {
                let mut map = LOOSE.write().unwrap_or_else(|e| e.into_inner());
                match lookup_or_pick(&map) {
                    Ok(existing) => {
                        unused = candidate;
                        Some(Some(existing))
                    }
                    Err(actual) if actual == (start, len) => {
                        if let Some(shadow) = candidate {
                            if try_finish_window(&shadow, placed_epoch) {
                                note(&shadow);
                                map.insert((start, len), shadow.clone());
                                Some(Some(shadow))
                            } else {
                                allow_placed_fallback = false;
                                retry_copy = can_place;
                                unused = Some(shadow);
                                None
                            }
                        } else {
                            Some(None)
                        }
                    }
                    Err(_) => {
                        unused = candidate;
                        None
                    }
                }
            };
            drop(unused);
            drop(in_progress);
            if let Some(result) = installed {
                return result;
            }
            if !retry_copy {
                break;
            }
        }
    }
    let mut map = LOOSE.write().unwrap_or_else(|e| e.into_inner());
    let (start, len) = match lookup_or_pick(&map) {
        Ok(shadow) => return Some(shadow),
        Err(key) => key,
    };
    let shadow = made_window_with(start, len, allow_placed_fallback)?;
    note(&shadow);
    map.insert((start, len), shadow.clone());
    Some(shadow)
}

/// A new copy of the window `[start, start + len)` of title memory outside
/// buffers (not yet in [`LOOSE`]), with registry insertion deferred.
fn made_window_deferred(start: u64, len: u64, allow_placed: bool) -> Option<Arc<Shadow>> {
    #[cfg(test)]
    {
        let lo = TEST_WATCHED_SPAN[0].load(Ordering::Acquire);
        let hi = TEST_WATCHED_SPAN[1].load(Ordering::Acquire);
        if lo != 0 && start >= lo && start < hi {
            FIRST_TOUCH_BUILDS[1].fetch_add(1, Ordering::Relaxed);
        }
    }
    // In place, if asked for and the window's memory can be opened: the
    // window is the title's own memory, with nothing to copy.
    if allow_placed
        && let Some(placed) = crate::port::place_for(start, len, true).or_else(|| crate::inplace::place_for(start, len, true))
    {
        return Some(Arc::new(Shadow::placed(placed, start, len, true)));
    }
    // One buffer in the card's memory, filled by the CPU through the bus.
    if let Some((buffer, data)) = window_mapped_for(len) {
        crate::host::name(&buffer, || format!("title memory {start:#x}+{len:#x} mapped on the card"));
        // SAFETY: a live buffer.
        let gpu = unsafe { buffer.GetGPUVirtualAddress() };
        let mut shadow = Shadow::new(buffer, data, gpu, start, len);
        shadow.window = true;
        shadow.mapped = true;
        return Some(Arc::new(shadow));
    }
    // With room for windows on the card (`window_card_most`): shaders get a
    // buffer there, and the CPU's side beside it. With `card_late`, later.
    let card_late_blocked = card_late() > 0 && !windows_own();
    let admission = if card_late_blocked { None } else { Some(window_admission(len)) };
    // The windows the policy refuses a device-local side would stay in system memory: place them
    // over the title's own backing when it can be opened (`crate::inplace::place_fallback`).
    if allow_placed
        && admission.as_ref().is_some_and(|a| a.is_err())
        && let Some(placed) = crate::inplace::place_fallback(start, len, true)
    {
        return Some(Arc::new(Shadow::placed(placed, start, len, true)));
    }
    let card_side: fn(u64) -> Option<ID3D12Resource> =
        |len| if card_late() > 0 && !windows_own() { None } else { window_card_for(len) };
    let (buffer, data, cpu) = buffer_sides(len, card_side, &WINDOW_CARD_BYTES)?;
    let card = cpu.map(|staging| {
        crate::host::name(&buffer, || format!("title memory {start:#x}+{len:#x} on the card"));
        if let Some(cpu) = staging.shared() {
            crate::host::name(cpu, || format!("title memory {start:#x}+{len:#x}"));
        }
        Card {
            staging,
            before: std::sync::OnceLock::new(),
            before_lock: Mutex::new(()),
            dirty: Mutex::default(),
            sent: Mutex::default(),
            touched: Default::default(),
            me: std::sync::OnceLock::new(),
            size: len,
            arena: Arena::No,
        }
    });
    if card.is_none() { crate::host::name(&buffer, || format!("title memory {start:#x}+{len:#x}")); }
    // SAFETY: a live buffer.
    let gpu = unsafe { buffer.GetGPUVirtualAddress() };
    let mut shadow = Shadow::new(buffer, data, gpu, start, len);
    shadow.window = true;
    shadow.card = card;
    if let Some(admission) = admission
        && crate::residency::class_of(&shadow.buffer) != crate::residency::HeapClass::DeviceLocal
    {
        shadow.fallback = (len, admission.err().unwrap_or(crate::residency::Fallback::AllocationFailed));
        crate::residency::fallback_add(shadow.fallback.0, shadow.fallback.1);
    }
    Some(Arc::new(shadow))
}

fn try_finish_window(shadow: &Arc<Shadow>, placed_epoch: u64) -> bool {
    if shadow.in_place() {
        return try_remember_placed(shadow, placed_epoch);
    }
    if shadow.mapped {
        return true;
    }
    tracing::debug!(
        start = format_args!("{:#x}", shadow.start),
        len = shadow.len,
        "loose memory copied to the host"
    );
    if shadow.card.is_some() {
        carded(shadow);
    }
    true
}

/// A new copy of the window `[start, start + len)` of title memory outside
/// buffers (not yet in [`LOOSE`]).
fn made_window(start: u64, len: u64) -> Option<Arc<Shadow>> {
    made_window_with(start, len, true)
}

fn made_window_with(start: u64, len: u64, allow_placed: bool) -> Option<Arc<Shadow>> {
    let (in_progress, placed_epoch, can_place) = begin_place_guard(start, len, true, allow_placed);
    let shadow = made_window_deferred(start, len, can_place)?;
    if try_finish_window(&shadow, placed_epoch) {
        return Some(shadow);
    }
    drop(shadow);
    drop(in_progress);
    let copy = made_window_deferred(start, len, false)?;
    let _ = try_finish_window(&copy, 0);
    Some(copy)
}

/// The window (start, end) that holds `[address, reach)` and the cell's
/// window `now` (start, bytes), on [`GROW_STEP`]s.
fn grown_extent(address: u64, reach: u64, now: Option<(u64, u64)>) -> (u64, u64) {
    let (from, to) = (address & !(GROW_STEP - 1), reach.next_multiple_of(GROW_STEP));
    match now {
        Some((start, len)) => (from.min(start), to.max(start + len)),
        None => (from, to),
    }
}

/// Of the windows in `map`, by (start, bytes), the one that begins in
/// `cell` at or below `address` and holds `[address, reach)`.
fn holding_in<T: Clone>(map: &BTreeMap<(u64, u64), T>, cell: u64, address: u64, reach: u64) -> Option<T> {
    map.range((cell, 0)..=(address, u64::MAX))
        .rev()
        .find(|&(&(start, len), _)| start <= address && start + len >= reach)
        .map(|(_, window)| window.clone())
}

/// The chain of the window that takes the place of `old`: those of `old`'s
/// chain `before` that are still held, then `old`.
fn chained<T>(before: &[std::sync::Weak<T>], old: &Arc<T>) -> Vec<std::sync::Weak<T>> {
    let mut chain = before.to_vec();
    chain.retain(|w| w.strong_count() > 0);
    chain.push(Arc::downgrade(old));
    chain
}

/// Where an ask ending at `end` in `cell` reads to. An ask without a length
/// reads from its address to its cell's end and `reach` bytes past it, as
/// its window does without [`grow`] ([`unsized_window`]).
fn grow_reach(cell: u64, end: u64, unsized_ask: bool, reach: u64) -> u64 {
    if unsized_ask { end.max(cell + WINDOW + reach) } else { end }
}

/// [`loose`] with [`grow`]: the window of the ask's cell, grown first if it
/// does not hold the ask.
fn grown(address: u64, end: u64, unsized_ask: bool, note: &dyn Fn(&Shadow)) -> Option<Arc<Shadow>> {
    let (cell, _) = window_of(address, end, WINDOW);
    let reach = grow_reach(cell, end, unsized_ask, reach());
    // The window that begins in the cell, if it holds the ask. Not one of
    // the cell below that reaches this far: `find` would give that one until
    // the cell has a window of its own and this one from then on, and a slot
    // made on the first would show a window nothing brings up to date (it
    // was not taken over). One window per cell, changed only by a takeover;
    // memory at a cell's line may be in two windows.
    if let Some(shadow) = holding_in(&LOOSE.read().unwrap_or_else(|e| e.into_inner()), cell, address, reach) {
        note(&shadow);
        return Some(shadow);
    }
    let mut map = LOOSE.write().unwrap_or_else(|e| e.into_inner());
    if let Some(shadow) = holding_in(&map, cell, address, reach) {
        note(&shadow);
        return Some(shadow);
    }
    // The cell's window now (one at most begins in a cell), which the new
    // one takes in.
    let now = map.range((cell, 0)..(cell + WINDOW, 0)).next().map(|(&key, shadow)| (key, shadow.clone()));
    let (from, to) = grown_extent(address, reach, now.as_ref().map(|(key, _)| *key));
    let shadow = made_window(from, to - from)?;
    if let Some((key, old)) = now {
        use windows::core::Interface;
        map.remove(&key);
        // A copy, not taken: a thread that got `old` from `find` before
        // this may still bring it up to date, and must forward to them.
        let before = chained(&old.before_me.lock().unwrap_or_else(|e| e.into_inner()), &old);
        *shadow.before_me.lock().unwrap_or_else(|e| e.into_inner()) = before;
        if !old.taken_over.swap(true, Ordering::Relaxed) {
            let mut taken = TAKEN_OVER.write().unwrap_or_else(|e| e.into_inner());
            taken.insert(old.buffer.as_raw() as usize, old.clone());
            TAKEN_OVER_N.store(taken.len() as u64, Ordering::Relaxed);
        }
        shadow.asked[0].fetch_min(old.asked[0].load(Ordering::Relaxed), Ordering::Relaxed);
        shadow.asked[1].fetch_max(old.asked[1].load(Ordering::Relaxed), Ordering::Relaxed);
        shadow.unsized_asks.fetch_add(old.unsized_asks.load(Ordering::Relaxed), Ordering::Relaxed);
        GROWN[0].fetch_add(1, Ordering::Relaxed);
    }
    note(&shadow);
    map.insert((from, to - from), shadow.clone());
    Some(shadow)
}

/// Minimum bucket size for recycled [`exact`] buffers: D3D12 committed
/// resources already align to 64 KiB in virtual and physical memory, so
/// rounding small views up lets all views up to 64 KiB share one bucket at no
/// extra RAM cost.
const EXACT_MIN_ALLOC: u64 = 64 << 10;
/// Largest view length [`exact`] accepts.
const EXACT_MOST: u64 = 64 << 20;
/// Cached exact views before throttled pruning begins.
const EXACT_MANY: usize = 256;
/// Frames an unreferenced exact view stays cached before moving to quarantine.
const EXACT_IDLE_FRAMES: u64 = 2;
/// Additional frames an evicted exact buffer stays in quarantine before reuse
/// (on top of waiting for all GPU submissions started or queued at eviction).
const EXACT_QUARANTINE_FRAMES: u64 = 2;

/// Power-of-two host allocation size for a pooled [`exact`] view of `len` bytes.
fn exact_bucket(len: u64) -> u64 {
    len.max(EXACT_MIN_ALLOC).next_power_of_two().min(EXACT_MOST)
}

/// Host allocation size [`exact`] uses for `len` bytes under the current
/// pooling policy (`exact_bucket(len)` when pooled, `len.next_multiple_of(256)`
/// when `VICTORY_EXACT_POOL_MB=0`).
#[cfg(test)]
pub(crate) fn exact_alloc_size(len: u64) -> u64 {
    if exact_pool_limit() > 0 {
        exact_bucket(len)
    } else {
        len.next_multiple_of(256)
    }
}

/// Byte budget for quarantined + ready recycled buffers in [`exact`]
/// (`VICTORY_EXACT_POOL_MB`; `0` disables pooling and bucket rounding; unset
/// defaults to 64 MiB on a small host, 256 MiB under limited host RAM, else
/// 320 MiB — a small host's L0 must not fill what Windows lets the card
/// share, issue #1520).
fn exact_pool_limit_from(small_ram: bool, limited_ram: bool, override_mb: Option<u64>) -> u64 {
    match override_mb {
        Some(mb) => mb.saturating_mul(1 << 20),
        None if small_ram => 64 << 20,
        None if limited_ram => 256 << 20,
        None => 320 << 20,
    }
}

fn exact_pool_limit() -> u64 {
    static LIMIT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        let asked = std::env::var("VICTORY_EXACT_POOL_MB")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok());
        exact_pool_limit_from(crate::residency::small_host_ram(), crate::residency::limited_host_ram(), asked)
    })
}

/// An evicted buffer waiting for both frame lag and GPU submission retirement
/// before re-entering the ready pool.
struct Quarantined<B> {
    evicted_frame: u64,
    retired_sub: u64,
    bucket: u64,
    item: B,
}

/// Quarantined and ready-to-reuse buffers for [`exact`], bounded by a byte
/// budget across both stages.
struct ExactPool<B> {
    quarantine: std::collections::VecDeque<Quarantined<B>>,
    ready: BTreeMap<u64, Vec<B>>,
    bytes: u64,
}

impl<B> ExactPool<B> {
    const fn new() -> Self {
        Self {
            quarantine: std::collections::VecDeque::new(),
            ready: BTreeMap::new(),
            bytes: 0,
        }
    }

    /// Moves quarantined buffers whose frame quarantine AND GPU submissions
    /// have both completed into the ready pool.
    fn graduate(&mut self, now_frame: u64, finished_sub: u64) {
        while let Some(front) = self.quarantine.front() {
            if now_frame < front.evicted_frame.saturating_add(EXACT_QUARANTINE_FRAMES)
                || finished_sub < front.retired_sub
            {
                break;
            }
            if let Some(done) = self.quarantine.pop_front() {
                self.ready.entry(done.bucket).or_default().push(done.item);
            }
        }
    }

    /// Places a newly evicted buffer into quarantine if `limit` allows; returns
    /// `Err(item)` if the pool is at capacity (caller must retire it).
    fn push_quarantine(
        &mut self,
        evicted_frame: u64,
        retired_sub: u64,
        bucket: u64,
        item: B,
        limit: u64,
    ) -> Result<(), B> {
        if self.bytes.saturating_add(bucket) > limit {
            return Err(item);
        }
        self.bytes += bucket;
        self.quarantine.push_back(Quarantined {
            evicted_frame,
            retired_sub,
            bucket,
            item,
        });
        Ok(())
    }

    /// Returns a buffer that was never exposed to any GPU command (e.g. lost an
    /// insert race) directly to the ready pool if `limit` allows.
    fn push_ready(&mut self, bucket: u64, item: B, limit: u64) -> Result<(), B> {
        if self.bytes.saturating_add(bucket) > limit {
            return Err(item);
        }
        self.bytes += bucket;
        self.ready.entry(bucket).or_default().push(item);
        Ok(())
    }

    /// Pops a ready buffer of exact `bucket` bytes after graduating eligible
    /// quarantined entries.
    fn pop_ready(&mut self, bucket: u64, now_frame: u64, finished_sub: u64) -> Option<B> {
        self.graduate(now_frame, finished_sub);
        let item = self.ready.get_mut(&bucket).and_then(Vec::pop)?;
        self.bytes = self.bytes.saturating_sub(bucket);
        Some(item)
    }

    /// Drains all already-retired ready buffers (used under host memory
    /// pressure), leaving still-quarantined entries safely untouched.
    fn drain_ready(&mut self) -> Vec<B> {
        let mut drained = Vec::new();
        for (bucket, items) in std::mem::take(&mut self.ready) {
            self.bytes = self.bytes.saturating_sub(bucket.saturating_mul(items.len() as u64));
            drained.extend(items);
        }
        drained
    }

    fn quarantined_count(&self) -> usize {
        self.quarantine.len()
    }
}

/// Persistently mapped host buffer held inside [`ExactPool`].
struct RecycledBuffer {
    buffer: ID3D12Resource,
    /// Persistent CPU write-back mapping of `buffer`, valid while `buffer` lives.
    data: usize,
    /// Upper bound of bytes previously touched in this buffer (`<= bucket`),
    /// zeroed before the buffer is handed out for a new view.
    dirty_len: u64,
}

/// Resets `pruning` to `false` even if a sweep unwinds.
struct PruneGuard<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for PruneGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Tuning knobs for an [`ExactStore`] lookup.
#[derive(Clone, Copy)]
struct ExactPolicy {
    many: usize,
    pool_limit: u64,
    count_global: bool,
}

/// Lock-stratified cache and quarantined buffer pool for [`exact`]:
/// - Read hits take only `map.read()` (no serialization across list threads).
/// - `map` and `pool` are never held simultaneously (deadlock-free).
/// - D3D12 buffer creation (`shared_buffer`) and overflow retirement run
///   outside every lock.
/// - GPU retirement watermarks are sampled after evicting entries from `map`,
///   so submissions started before eviction cannot race past quarantine.
struct ExactStore {
    map: RwLock<BTreeMap<(u64, u64), (Arc<Shadow>, AtomicU64)>>,
    pool: Mutex<ExactPool<RecycledBuffer>>,
    count: std::sync::atomic::AtomicUsize,
    tick: AtomicU64,
    next_prune: AtomicU64,
    pruning: std::sync::atomic::AtomicBool,
    /// `[asked, newly_allocated, recycled_from_pool]` since the last frame line.
    stats: [AtomicU64; 3],
}

impl ExactStore {
    const fn new() -> Self {
        Self {
            map: RwLock::new(BTreeMap::new()),
            pool: Mutex::new(ExactPool::new()),
            count: std::sync::atomic::AtomicUsize::new(0),
            tick: AtomicU64::new(0),
            next_prune: AtomicU64::new(0),
            pruning: std::sync::atomic::AtomicBool::new(false),
            stats: [const { AtomicU64::new(0) }; 3],
        }
    }

    /// Evicts idle, unreferenced entries from `map` (at most one thread at a
    /// time, throttled by `next_prune`), sampling the GPU retirement watermark
    /// after removal so submissions begun before eviction are covered, then
    /// moving entries into quarantine up to `policy.pool_limit` and retiring
    /// any overflow outside all locks.
    fn maybe_prune(
        &self,
        now_tick: u64,
        now_frame: u64,
        policy: ExactPolicy,
        sample_retired: impl FnOnce() -> u64,
    ) {
        if self.count.load(Ordering::Relaxed) < policy.many
            || now_tick < self.next_prune.load(Ordering::Relaxed)
            || self
                .pruning
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        let _guard = PruneGuard(&self.pruning);
        let dead: Vec<Arc<Shadow>> = {
            let mut map = self.map.write().unwrap_or_else(|e| e.into_inner());
            if map.len() < policy.many {
                self.count.store(map.len(), Ordering::Relaxed);
                return;
            }
            let keys: Vec<(u64, u64)> = map
                .iter()
                .filter_map(|(&key, (shadow, last_frame))| {
                    let idle = now_frame
                        >= last_frame.load(Ordering::Relaxed).saturating_add(EXACT_IDLE_FRAMES);
                    (idle
                        && Arc::strong_count(shadow) == 1
                        && crate::host::references(&shadow.buffer) == 1)
                        .then_some(key)
                })
                .collect();
            let mut removed = Vec::with_capacity(keys.len());
            for key in keys {
                if let Some((shadow, _)) = map.remove(&key) {
                    removed.push(shadow);
                }
            }
            let remaining = map.len();
            self.count.store(remaining, Ordering::Relaxed);
            let step = (remaining as u64 / 2).max(policy.many as u64);
            self.next_prune.store(now_tick.saturating_add(step), Ordering::Relaxed);
            removed
        };
        if dead.is_empty() {
            return;
        }
        // Sample after `map.remove` + write-lock release so no lookup can hand
        // out any entry in `dead` again and any submission begun in between is
        // included in `retired_sub`.
        let retired_sub = sample_retired();
        let mut to_retire: Vec<Arc<Shadow>> = Vec::new();
        if policy.pool_limit > 0 {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            for shadow in dead {
                let bucket = exact_bucket(shadow.len);
                let dirty_len = shadow.len.next_multiple_of(256).min(bucket);
                if pool.bytes.saturating_add(bucket) <= policy.pool_limit {
                    let recycled = RecycledBuffer {
                        buffer: shadow.buffer.clone(),
                        data: shadow.data as usize,
                        dirty_len,
                    };
                    drop(shadow);
                    let _ = pool.push_quarantine(
                        now_frame,
                        retired_sub,
                        bucket,
                        recycled,
                        policy.pool_limit,
                    );
                } else {
                    to_retire.push(shadow);
                }
            }
        } else {
            to_retire = dead;
        }
        for shadow in to_retire {
            crate::host::retire(shadow);
        }
    }

    fn get_or_create(
        &self,
        address: u64,
        len: u64,
        now_frame: u64,
        policy: ExactPolicy,
        sample_retired: impl FnOnce() -> u64,
        finished_sub: impl FnOnce() -> u64,
    ) -> Option<Arc<Shadow>> {
        if len == 0 || len > EXACT_MOST || !address.is_multiple_of(4) {
            return None;
        }
        self.stats[0].fetch_add(1, Ordering::Relaxed);

        // Fast path: concurrent read hits take only the shared lock.
        {
            let map = self.map.read().unwrap_or_else(|e| e.into_inner());
            if let Some((shadow, last_frame)) = map.get(&(address, len)) {
                last_frame.store(now_frame, Ordering::Relaxed);
                shadow.used.store(crate::host::moment(), Ordering::Relaxed);
                return Some(shadow.clone());
            }
        }

        let alloc_size = if policy.pool_limit > 0 {
            exact_bucket(len)
        } else {
            len.next_multiple_of(256)
        };
        let now_tick = self.tick.fetch_add(1, Ordering::Relaxed) + 1;
        self.maybe_prune(now_tick, now_frame, policy, sample_retired);

        let pooled = if policy.pool_limit > 0 {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.pop_ready(alloc_size, now_frame, finished_sub())
        } else {
            None
        };

        let (shadow, from_pool) = if let Some(recycled) = pooled {
            let data = recycled.data as *mut u8;
            if recycled.dirty_len > 0 {
                let clear = (recycled.dirty_len as usize).min(alloc_size as usize);
                // SAFETY: `data` is persistently mapped for `alloc_size` bytes
                // and this buffer graduated past frame quarantine and GPU
                // submission completion with no remaining references.
                unsafe { std::ptr::write_bytes(data, 0, clear) };
            }
            crate::host::name(&recycled.buffer, || format!("title view {address:#x}+{len:#x}"));
            // SAFETY: a live buffer recycled after GPU retirement.
            let gpu = unsafe { recycled.buffer.GetGPUVirtualAddress() };
            (Arc::new(Shadow::new(recycled.buffer, data, gpu, address, len)), true)
        } else {
            // Allocate completely outside all locks so list threads never
            // serialize on D3D12 resource creation.
            let (buffer, data) = host()?.shared_buffer(alloc_size)?;
            crate::host::name(&buffer, || format!("title view {address:#x}+{len:#x}"));
            // SAFETY: a live buffer.
            let gpu = unsafe { buffer.GetGPUVirtualAddress() };
            (Arc::new(Shadow::new(buffer, data, gpu, address, len)), false)
        };

        let mut lost_race: Option<Arc<Shadow>> = None;
        let out = {
            let mut map = self.map.write().unwrap_or_else(|e| e.into_inner());
            if let Some((existing, last_frame)) = map.get(&(address, len)) {
                last_frame.store(now_frame, Ordering::Relaxed);
                existing.used.store(crate::host::moment(), Ordering::Relaxed);
                lost_race = Some(shadow);
                existing.clone()
            } else {
                map.insert((address, len), (shadow.clone(), AtomicU64::new(now_frame)));
                self.count.store(map.len(), Ordering::Relaxed);
                if from_pool {
                    self.stats[2].fetch_add(1, Ordering::Relaxed);
                } else {
                    self.stats[1].fetch_add(1, Ordering::Relaxed);
                    if policy.count_global {
                        OWN_MADE.fetch_add(1, Ordering::Relaxed);
                    }
                }
                shadow
            }
        };

        if let Some(unused) = lost_race {
            // Never seen by any GPU command: return directly to the ready pool
            // (already zeroed), or drop outside locks if the pool is full.
            if policy.pool_limit > 0 {
                let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
                if pool.bytes.saturating_add(alloc_size) <= policy.pool_limit {
                    let recycled = RecycledBuffer {
                        buffer: unused.buffer.clone(),
                        data: unused.data as usize,
                        dirty_len: 0,
                    };
                    drop(unused);
                    let _ = pool.push_ready(alloc_size, recycled, policy.pool_limit);
                } else {
                    drop(pool);
                    drop(unused);
                }
            } else {
                drop(unused);
            }
        }

        Some(out)
    }

    /// Graduates retired entries and, under host memory pressure, drops ready
    /// pooled buffers outside the lock to return RAM to the OS.
    fn trim(&self, now_frame: u64, finished_sub: u64, pressured: bool) {
        let drained = {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.graduate(now_frame, finished_sub);
            if pressured {
                pool.drain_ready()
            } else {
                Vec::new()
            }
        };
        drop(drained);
    }

    fn snapshot(&self) -> (usize, usize, u64) {
        let kept = self.count.load(Ordering::Relaxed);
        let pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        (kept, pool.quarantined_count(), pool.bytes)
    }
}

/// Copies of single buffer views' own bytes ([`exact`]), with concurrent read
/// lookup and a GPU-quarantined recycling pool.
static EXACT: ExactStore = ExactStore::new();

/// Called by [`let_go_idle`] during the once-per-second submission sweep.
fn trim_exact_pool(pressured: bool) {
    let (_, finished_sub) = crate::host::submissions();
    EXACT.trim(crate::frame::current(), finished_sub, pressured);
}

/// A copy of the title memory `[address, address + len)` that starts at
/// `address` itself: for a buffer view whose bytes do not start on an
/// element of the copy its buffer has (`descriptor/host.rs` `view_home`).
/// A host view counts its first element from its buffer's start; a console
/// view starts at any address, and the title places views at ring
/// positions inside its big GPU heap. Such a view was refused and its slot
/// read zeros ("buffer view not on an element of its host copy", in every
/// run; upstream VIctory 86a5ed6 found its meshlet culling constants and
/// colour-bake parameter blocks among them and gives each a copy of its
/// own bytes, as here).
///
/// The copy is brought up to date and written back like any other (a list
/// refreshes the copy its view's slot shows, `buffer_copy`). Kept by
/// (start, bytes) for as long as a list or a slot holds it; idle entries are
/// pruned periodically into a GPU-quarantined power-of-two pool so ring-buffer
/// turnover reuses host buffers without per-frame D3D12 allocations.
pub(crate) fn exact(address: u64, len: u64) -> Option<Arc<Shadow>> {
    EXACT.get_or_create(
        address,
        len,
        crate::frame::current(),
        ExactPolicy {
            many: EXACT_MANY,
            pool_limit: exact_pool_limit(),
            count_global: true,
        },
        || {
            let (started, _) = crate::host::submissions();
            started.saturating_add(crate::queue::queued())
        },
        || crate::host::submissions().1,
    )
}

/// Copies of single views' bytes made since the start.
pub(crate) static OWN_MADE: AtomicU64 = AtomicU64::new(0);

/// With the frame line: the buffer views that got a copy of their own
/// bytes ([`exact`]), per frame over `frames`, and the copies kept/pooled now.
/// Nothing while there are none.
pub(crate) fn exact_line(frames: f64) {
    let [asked, made, reused] = [0, 1, 2].map(|i| EXACT.stats[i].swap(0, Ordering::Relaxed));
    if asked == 0 {
        return;
    }
    let (kept, quarantined, pooled_bytes) = EXACT.snapshot();
    tracing::info!(
        "buffer views off their copy's elements (they were refused and read zeros; VICTORY_VIEW_BYTES=0 refuses them again): \
         {:.1} asked for per frame, {:.1} new + {:.1} recycled copies per frame, {kept} kept ({quarantined} quarantined, {} MiB pooled)",
        asked as f64 / frames,
        made as f64 / frames,
        reused as f64 / frames,
        pooled_bytes >> 20,
    );
}

#[cfg(test)]
mod write_combined_tests {
    use super::{is_write_combined, title_memory_write_combined, wc_bar_allowed, write_combined_freed};

    #[test]
    fn bar_obeys_write_back_policy_unless_legacy_mode_is_selected() {
        let min = 1 << 20;
        assert!(!wc_bar_allowed(None, Some(min), min));
        assert!(!wc_bar_allowed(Some("0"), Some(min), min));
        assert!(!wc_bar_allowed(Some("1"), None, min));
        assert!(!wc_bar_allowed(Some("1"), Some(min), min - 1));
        assert!(wc_bar_allowed(Some("1"), Some(min), min));
        assert!(wc_bar_allowed(Some("1"), Some(0), 4));
        assert!(wc_bar_allowed(Some("2"), None, 4));
        assert!(wc_bar_allowed(Some("2"), Some(min), 4));
    }

    /// A copy counts as write-combined only inside one such region, and not
    /// after the region is let go (part of it or the whole allocation).
    #[test]
    fn write_combined_regions() {
        // Addresses of their own: other tests share the registry.
        let base = 0x7f00_0000_0000usize;
        title_memory_write_combined(base, 0x100_0000);
        assert!(is_write_combined(base as u64, 0x1000));
        assert!(is_write_combined(base as u64 + 0xff_f000, 0x1000));
        assert!(
            !is_write_combined(base as u64 + 0xff_f000, 0x2000),
            "past its end"
        );
        assert!(
            !is_write_combined(base as u64 - 0x1000, 0x2000),
            "before its start"
        );
        write_combined_freed(base + 0x10_0000, 0x1000);
        assert!(
            !is_write_combined(base as u64, 0x1000),
            "part of it decommitted"
        );
        let other = base + 0x1000_0000;
        title_memory_write_combined(other, 0x10_0000);
        write_combined_freed(other, 0);
        assert!(
            !is_write_combined(other as u64, 0x1000),
            "the allocation released"
        );
    }
}

#[cfg(test)]
mod gpu_readonly_tests {
    use super::{
        gpu_readonly_freed, overlaps_gpu_readonly, title_memory_gpu_readonly, title_memory_gpu_writable,
        writable_subranges,
    };

    /// Simulates a single placed buffer spanning a GPU-read-only CPU constant
    /// ring followed by GPU-read-write pools: subtracting GPU-read-only pages
    /// keeps only the writable suffix.
    #[test]
    fn clips_gpu_readonly_prefix_and_keeps_writable_suffix() {
        let base = 0x7e10_0000_0000usize;
        let ro_len = 0x0100_0000usize; // 16 MiB GPU-read-only constant ring
        let rw_len = 0x09e0_0000usize; // ~158 MiB GPU-writable pools
        let total = (ro_len + rw_len) as u64;

        title_memory_gpu_readonly(base, ro_len);
        title_memory_gpu_writable(base + ro_len, rw_len);

        assert_eq!(
            writable_subranges(base as u64, total),
            Some(vec![((base + ro_len) as u64, base as u64 + total)])
        );
        assert!(overlaps_gpu_readonly(base as u64, 0x1000));
        assert!(overlaps_gpu_readonly((base + ro_len - 0x1000) as u64, 0x2000));
        assert!(!overlaps_gpu_readonly((base + ro_len) as u64, 0x1000));
        assert_eq!(writable_subranges((base + ro_len) as u64, rw_len as u64), None);

        gpu_readonly_freed(base, ro_len + rw_len);
        assert_eq!(writable_subranges(base as u64, total), None);
    }

    /// Middle holes split into two writable ranges, wholly read-only ranges
    /// return an empty list, and disjoint ranges take the fast `None` path.
    #[test]
    fn splits_middle_hole_suffix_and_whole_ro() {
        let base = 0x7e20_0000_0000usize;
        title_memory_gpu_readonly(base + 0x2_0000, 0x3_0000);

        // Wholly inside RO.
        assert_eq!(writable_subranges((base + 0x2_0000) as u64, 0x3_0000), Some(vec![]));
        assert_eq!(writable_subranges((base + 0x3_0000) as u64, 0x1_0000), Some(vec![]));

        // Middle RO hole splits into two writable halves.
        assert_eq!(
            writable_subranges(base as u64, 0x8_0000),
            Some(vec![
                (base as u64, (base + 0x2_0000) as u64),
                ((base + 0x5_0000) as u64, (base + 0x8_0000) as u64),
            ])
        );

        // Suffix RO leaves prefix only.
        assert_eq!(
            writable_subranges(base as u64, 0x4_0000),
            Some(vec![(base as u64, (base + 0x2_0000) as u64)])
        );

        // Disjoint ranges before and after take the fast None path.
        assert_eq!(writable_subranges(base as u64, 0x2_0000), None);
        assert_eq!(writable_subranges((base + 0x5_0000) as u64, 0x3_0000), None);

        gpu_readonly_freed(base + 0x2_0000, 0);
        assert!(!overlaps_gpu_readonly((base + 0x2_0000) as u64, 0x3_0000));
    }

    /// Adjacent/overlapping read-only intervals merge, and marking a sub-range
    /// writable splits or clears them cleanly.
    #[test]
    fn merges_and_splits_gpu_readonly_intervals() {
        let base = 0x7e30_0000_0000usize;
        title_memory_gpu_readonly(base, 0x2_0000);
        title_memory_gpu_readonly(base + 0x2_0000, 0x2_0000); // adjacent
        title_memory_gpu_readonly(base + 0x3_0000, 0x3_0000); // overlapping -> [0..0x6_0000)

        assert_eq!(writable_subranges(base as u64, 0x6_0000), Some(vec![]));

        // Carve out [0x2_0000..0x4_0000) as writable.
        title_memory_gpu_writable(base + 0x2_0000, 0x2_0000);
        assert_eq!(
            writable_subranges(base as u64, 0x6_0000),
            Some(vec![((base + 0x2_0000) as u64, (base + 0x4_0000) as u64)])
        );
        assert!(overlaps_gpu_readonly(base as u64, 0x1_0000));
        assert!(!overlaps_gpu_readonly((base + 0x2_0000) as u64, 0x2_0000));
        assert!(overlaps_gpu_readonly((base + 0x5_0000) as u64, 0x1_0000));

        // Clean up both halves.
        gpu_readonly_freed(base, 0x6_0000);
        assert!(!overlaps_gpu_readonly(base as u64, 0x6_0000));
    }

    /// A zero-length `MEM_RELEASE` at a reservation's base (`title_memory_freed(base, 0)`)
    /// resolves the live allocation extent via `VirtualQuery` and clears GPU-read-only
    /// sub-ranges inside the reservation (both interior sub-ranges and split tails),
    /// without disturbing a separate reservation.
    #[test]
    fn zero_length_release_clears_readonly_range_inside_reservation() {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc, VirtualFree,
        };
        let total = 0x4_0000usize;
        // SAFETY: reserving and committing private test pages, freed before return.
        let base_ptr = unsafe { VirtualAlloc(std::ptr::null(), total, MEM_RESERVE, PAGE_NOACCESS) };
        assert!(!base_ptr.is_null());
        let base = base_ptr as usize;
        // Commit an interior region so the reservation spans multiple VAD sub-regions.
        let inner = base + 0x1_0000;
        let committed = unsafe { VirtualAlloc(inner as *const _, 0x1_0000, MEM_COMMIT, PAGE_READWRITE) };
        assert!(!committed.is_null());

        let other_ptr = unsafe { VirtualAlloc(std::ptr::null(), 0x2_0000, MEM_RESERVE, PAGE_NOACCESS) };
        assert!(!other_ptr.is_null());
        let other = other_ptr as usize;

        // Interior RO sub-range + split tail inside `base`, plus an unrelated reservation `other`.
        title_memory_gpu_readonly(inner, 0x3_0000);
        title_memory_gpu_writable(base + 0x2_0000, 0x1_0000); // leaves [inner..+64K) and [base+0x3_0000..+64K)
        title_memory_gpu_readonly(other, 0x1_0000);

        assert_eq!(writable_subranges(inner as u64, 0x1_0000), Some(vec![]));
        assert_eq!(writable_subranges((base + 0x3_0000) as u64, 0x1_0000), Some(vec![]));
        assert_eq!(writable_subranges(other as u64, 0x1_0000), Some(vec![]));

        // Release `base` with len == 0 (before VirtualFree, as `title_virtual_free` does).
        crate::watch::title_memory_freed(base, 0);
        // SAFETY: releasing our test reservation.
        assert_ne!(unsafe { VirtualFree(base_ptr, 0, MEM_RELEASE) }, 0);

        assert_eq!(
            writable_subranges(inner as u64, 0x1_0000),
            None,
            "interior RO range must be cleared on zero-length release"
        );
        assert_eq!(
            writable_subranges((base + 0x3_0000) as u64, 0x1_0000),
            None,
            "split RO tail inside reservation must be cleared on zero-length release"
        );
        assert_eq!(
            writable_subranges(other as u64, 0x1_0000),
            Some(vec![]),
            "unrelated reservation must remain tracked"
        );

        crate::watch::title_memory_freed(other, 0);
        // SAFETY: releasing our second test reservation.
        assert_ne!(unsafe { VirtualFree(other_ptr, 0, MEM_RELEASE) }, 0);
        assert_eq!(writable_subranges(other as u64, 0x1_0000), None);
    }
}

#[cfg(test)]
mod window_tests {
    use super::{
        GROW_STEP, WINDOW, chained, cover, default_card_limits_mb, grid, grow_reach, grown_extent, holder, holding_in,
        longest_tail, named_window, overlap, reach_of, resolve_card_limits, tail_of, trim, unsized_window,
        window_of,
    };
    use std::collections::BTreeMap;
    use std::sync::{Arc, Weak};

    /// A growing window holds what was asked on 256 KiB steps, takes in the
    /// cell's window it replaces, and reaches the cell's end for an ask
    /// without a length (whose reach the caller makes the cell's end).
    #[test]
    fn grown_windows_hold_the_asks_and_what_was_there() {
        let cell = 0xd_1200_0000u64;
        assert_eq!(GROW_STEP, 256 << 10);
        // First ask, with a length: its steps only.
        assert_eq!(grown_extent(cell + 0x5_1000, cell + 0x5_2000, None), (cell + 0x4_0000, cell + 0x8_0000));
        // A later ask below it: the new window runs from it to the old one's end.
        let now = Some((cell + 0x4_0000, 0x4_0000));
        assert_eq!(grown_extent(cell + 0x1_0000, cell + 0x1_0100, now), (cell, cell + 0x8_0000));
        // An ask without a length: to the cell's end.
        assert_eq!(grown_extent(cell + 0x30_0000, cell + WINDOW, now), (cell + 0x4_0000, cell + WINDOW));
        // An ask that runs into the next cell keeps going past it.
        assert_eq!(grown_extent(cell + 0x3f_0000, cell + WINDOW + 0x100, None), (cell + 0x3c_0000, cell + WINDOW + GROW_STEP));
    }

    /// Only the window that begins in the ask's cell is given, even when one
    /// of the cell below reaches far enough to hold the ask.
    #[test]
    fn a_window_of_the_cell_below_does_not_hold_the_ask() {
        let cell = 0xd_1200_0000u64;
        // From the cell below, to 512 KiB into this one.
        let map = BTreeMap::from([((cell - 0x4_0000, 0xc_0000), 1u32)]);
        assert_eq!(holding_in(&map, cell, cell + 0x1_0000, cell + 0x2_0000), None);
    }

    #[test]
    fn the_cells_window_holds_an_ask_only_up_to_its_end() {
        let cell = 0xd_1200_0000u64;
        let map = BTreeMap::from([((cell + 0x4_0000, 0x4_0000), 2u32)]);
        assert_eq!(holding_in(&map, cell, cell + 0x5_0000, cell + 0x6_0000), Some(2));
        // To its last byte, and from its first.
        assert_eq!(holding_in(&map, cell, cell + 0x4_0000, cell + 0x8_0000), Some(2));
        // Past its end.
        assert_eq!(holding_in(&map, cell, cell + 0x7_0000, cell + 0x8_0001), None);
        // Below its start.
        assert_eq!(holding_in(&map, cell, cell + 0x3_0000, cell + 0x5_0000), None);
    }

    /// An ask without a length reaches the cell's end: the cell's window that
    /// already goes past it holds the ask.
    #[test]
    fn a_window_past_the_cells_end_holds_an_ask_without_a_length() {
        let cell = 0xd_1200_0000u64;
        let map = BTreeMap::from([((cell + 0x3c_0000, 0x8_0000), 3u32)]);
        assert_eq!(holding_in(&map, cell, cell + 0x3d_0000, cell + WINDOW), Some(3));
    }

    /// W1, then W2 for an ask above it, then W3 for one below: each new
    /// window holds the one it takes the place of.
    #[test]
    fn each_grown_window_holds_the_one_before() {
        let cell = 0xd_1200_0000u64;
        let bytes = |(from, to): (u64, u64)| (from, to - from);
        let holds = |(from, to): (u64, u64), (start, len): (u64, u64)| from <= start && to >= start + len;
        let first = grown_extent(cell + 0x11_0000, cell + 0x12_0000, None);
        assert_eq!(first, (cell + 0x10_0000, cell + 0x14_0000));
        let second = grown_extent(cell + 0x21_0000, cell + 0x22_0000, Some(bytes(first)));
        assert_eq!(second, (cell + 0x10_0000, cell + 0x24_0000));
        assert!(holds(second, bytes(first)));
        let third = grown_extent(cell + 0x5_0000, cell + 0x6_0000, Some(bytes(second)));
        assert_eq!(third, (cell + 0x4_0000, cell + 0x24_0000));
        assert!(holds(third, bytes(second)));
        assert!(holds(third, bytes(first)));
    }

    /// An ask without a length reads past its cell by the reach: the grown
    /// window holds what its window holds without `grow`, so a vertex block
    /// that begins near the cell's end is not cut off.
    #[test]
    fn a_grown_window_for_an_ask_without_a_length_holds_the_reach() {
        let cell = 0xd_1200_0000u64;
        let reach = 2 << 20;
        let ask = cell + 0x3e_0000;
        let to = grow_reach(cell, ask + 1, true, reach);
        assert_eq!(to, cell + WINDOW + reach);
        let (from, end) = grown_extent(ask, to, None);
        let (start, bytes) = unsized_window(ask, reach);
        assert!(from >= start && end == start + bytes, "{from:#x}..{end:#x}");
        // Reach 0: to the cell's end, as before the reach.
        assert_eq!(grow_reach(cell, ask + 1, true, 0), cell + WINDOW);
        // An ask with a length reads what it asked for.
        assert_eq!(grow_reach(cell, ask + 0x100, false, reach), ask + 0x100);
    }

    #[test]
    fn overlap_is_the_part_both_ranges_have() {
        // Against [0x1000, 0x3000).
        let part = |address, len| overlap(address, len, 0x1000, 0x2000);
        assert_eq!(part(0x1800, 0x800), Some((0x1800, 0x800)), "inside");
        assert_eq!(part(0x800, 0x1000), Some((0x1000, 0x800)), "across its start");
        assert_eq!(part(0x2800, 0x1000), Some((0x2800, 0x800)), "across its end");
        assert_eq!(part(0x5000, 0x1000), None, "apart");
        assert_eq!(part(0, 0x800), None, "apart, below");
        assert_eq!(part(0, 0x1000), None, "touching its start");
        assert_eq!(part(0x3000, 0x1000), None, "touching its end");
    }

    #[test]
    fn a_chain_drops_the_windows_gone_and_ends_with_the_old_one() {
        let (held, gone, old) = (Arc::new(1u32), Arc::new(2u32), Arc::new(3u32));
        let before = vec![Arc::downgrade(&gone), Arc::downgrade(&held)];
        drop(gone);
        let chain = chained(&before, &old);
        let values: Vec<u32> = chain.iter().filter_map(Weak::upgrade).map(|v| *v).collect();
        assert_eq!(values, [1, 3]);
        assert_eq!(chain.len(), 2);
        // The list it started from is as it was.
        assert_eq!(before.len(), 2);
        assert!(before[0].upgrade().is_none());
        assert!(Weak::ptr_eq(&before[1], &Arc::downgrade(&held)));
        // The chain holds nothing.
        assert_eq!(Arc::strong_count(&old), 1);
    }

    #[test]
    fn a_chain_of_three_keeps_their_order() {
        let (first, second, third) = (Arc::new(1u32), Arc::new(2u32), Arc::new(3u32));
        let of_second = chained(&[], &first);
        let of_third = chained(&of_second, &second);
        let of_fourth = chained(&of_third, &third);
        let values: Vec<u32> = of_fourth.iter().filter_map(Weak::upgrade).map(|v| *v).collect();
        assert_eq!(values, [1, 2, 3]);
        assert_eq!((of_second.len(), of_third.len()), (1, 2));
    }

    #[test]
    fn small_card_copy_burst_can_displace_a_large_buffer() {
        use super::{AtomicU64, card_copy_size_allowed, reserve_card_copy_bytes};
        const MIB: u64 = 1 << 20;
        const LARGE: u64 = 64 * MIB;
        // Use the RTX 4060's reported DXGI budget from #946, with synthetic requests.
        let (default_min, limit) = resolve_card_limits(Some(7189 * MIB), None, None);
        let run = |minimum| {
            let bytes = AtomicU64::new(0);
            let admit = |size| {
                card_copy_size_allowed(size, minimum) && reserve_card_copy_bytes(&bytes, size, limit)
            };
            let small_copies = (0..1536).filter(|_| admit(MIB)).count();
            let large_admitted = admit(LARGE);
            (small_copies, large_admitted, bytes.into_inner())
        };

        // The launcher's 64 KiB minimum spends the allowance before the large copy arrives.
        assert_eq!(run(64 << 10), (1294, false, 1294 * MIB));
        // A 16 MiB minimum (the default before 65dc0af3) keeps the allowance for the large copy.
        assert_eq!(run(16 * MIB), (0, true, LARGE));
        // Since 65dc0af3 a card of 12 GiB or less keeps copies from half a MiB, so small copies
        // take the allowance first: measured faster there (CPU search 377 MB to 14.7 MB a frame).
        assert_eq!(default_min, 512 << 10);
        assert_eq!(run(default_min), (1294, false, 1294 * MIB));
    }

    #[test]
    fn card_limits_scale_with_local_vram_budget() {
        const GIB: u64 = 1 << 30;
        const MIB: u64 = 1 << 20;

        // Unknown (WARP / query failure): the old baseline. <= 12 GiB: 18% of
        // the budget, 512 to 2048 MiB, from half a MiB up (0: the floor, #641).
        assert_eq!(default_card_limits_mb(None), (16, 512));
        assert_eq!(default_card_limits_mb(Some(2 * GIB)), (0, 512));
        assert_eq!(default_card_limits_mb(Some(8 * GIB)), (0, 1474));
        assert_eq!(default_card_limits_mb(Some(11229 * MIB)), (0, 2021));
        assert_eq!(default_card_limits_mb(Some(12 * GIB)), (0, 2048));

        // 16 GB tier (> 12 GiB, < 20 GiB), including WDDM budgets around 13.5–15 GiB.
        assert_eq!(default_card_limits_mb(Some(13 * GIB)), (1, 2048));
        assert_eq!(default_card_limits_mb(Some(14 * GIB)), (1, 2048));
        assert_eq!(default_card_limits_mb(Some(15 * GIB)), (1, 2048));
        assert_eq!(default_card_limits_mb(Some(16 * GIB)), (1, 2048));

        // 24–32+ GB tier (>= 20 GiB): 1 MiB min, 25% of budget capped at 8192 MiB.
        assert_eq!(default_card_limits_mb(Some(20 * GIB)), (1, 5120));
        assert_eq!(default_card_limits_mb(Some(24 * GIB)), (1, 6144));
        assert_eq!(default_card_limits_mb(Some(32 * GIB)), (1, 8192));
        assert_eq!(default_card_limits_mb(Some(48 * GIB)), (1, 8192));

        // Explicit env overrides always win, clamp min to >= half a MiB (#641), and saturate on overflow.
        assert_eq!(resolve_card_limits(Some(32 * GIB), Some(8), Some(4096)), (8 * MIB, 4096 * MIB));
        assert_eq!(resolve_card_limits(Some(12 * GIB), Some(0), Some(1024)), (512 << 10, 1024 * MIB));
        assert_eq!(resolve_card_limits(None, Some(u64::MAX), Some(u64::MAX)), (u64::MAX, u64::MAX));
        assert_eq!(resolve_card_limits(None, None, None), (16 * MIB, 512 * MIB));
    }

    #[test]
    fn window_room_follows_the_budget() {
        const GIB: u64 = 1 << 30;
        assert_eq!(super::default_window_card_mb(None), 0);
        assert_eq!(super::default_window_card_mb(Some(6 * GIB)), 0);
        assert_eq!(super::default_window_card_mb(Some(8 * GIB)), 737);
        assert_eq!(super::default_window_card_mb(Some(11229 << 20)), 1010);
        assert_eq!(super::default_window_card_mb(Some(12 * GIB)), 1024);
        // 16 GB cards (an RX 9060 XT's budget: 15,450 MB), and 24 GB and more.
        assert_eq!(super::default_window_card_mb(Some(13 * GIB)), 2560);
        assert_eq!(super::default_window_card_mb(Some(15450 << 20)), 2560);
        assert_eq!(super::default_window_card_mb(Some(20 * GIB)), 5120);
        assert_eq!(super::default_window_card_mb(Some(24 * GIB)), 5120);
    }

    #[test]
    fn window_line_keeps_the_room_held_for_targets() {
        use super::{default_window_card_percent, window_line};
        const GIB: u64 = 1 << 30;
        const MIB: u64 = 1 << 20;
        assert_eq!(default_window_card_percent(7400 * MIB), 80);
        assert_eq!(default_window_card_percent(11229 * MIB), 80);
        assert_eq!(default_window_card_percent(12 * GIB), 80);
        assert_eq!(default_window_card_percent(15450 * MIB), 89);
        assert_eq!(default_window_card_percent(24 * GIB), 91);
        const ANY: u64 = u64::MAX;
        // Up to 12 GiB: four fifths, whatever is kept, as before.
        let b = 11229 * MIB;
        assert_eq!(window_line(b, 80, 0, ANY), b / 100 * 80);
        assert_eq!(window_line(b, 80, 3 * GIB, ANY), b / 100 * 80);
        // A 16 GB card: 89 % once nothing is kept, four fifths while the
        // targets' 3,072 MiB are.
        let b = 15450 * MIB;
        assert_eq!(window_line(b, 89, 0, ANY), b / 100 * 89);
        assert_eq!(window_line(b, 89, 3072 * MIB, ANY), b / 100 * 80);
        assert_eq!(window_line(b, 89, 512 * MIB, ANY), b / 100 * 89 - 512 * MIB);
        // Not over the texture queue's line (play with frame generation
        // ready: 86; on: 80), nor under four fifths for a lower one.
        assert_eq!(window_line(b, 89, 0, b / 100 * 86), b / 100 * 86);
        assert_eq!(window_line(b, 89, 0, b / 100 * 80), b / 100 * 80);
        assert_eq!(window_line(b, 89, 0, b / 100 * 60), b / 100 * 80);
        // A lower share asked for is kept to.
        assert_eq!(window_line(b, 60, 0, ANY), b / 100 * 60);
        assert_eq!(window_line(b, 60, GIB, ANY), b / 100 * 60);
    }

    #[test]
    fn window_fits_in_vram_credits_texture_pool_until_real_budget_margin() {
        use super::window_fits_in_vram;
        const MIB: u64 = 1 << 20;
        let budget = 15235 * MIB;
        let line = 12916 * MIB;
        let room_line = 14016 * MIB;
        // Raw usage (13,300 MiB) is past `line` (12,916 MiB), but 417 MiB lies free
        // inside texture pool blocks (`effective = 12,883 MiB`) and we are well
        // below `budget - 256 MiB` (14,979 MiB): a 16 MiB window fits.
        assert!(window_fits_in_vram(budget, 13300 * MIB, 417 * MIB, 16 * MIB, line, room_line));
        // Without free texture-pool space, 13,300 MiB exceeds `line`.
        assert!(!window_fits_in_vram(budget, 13300 * MIB, 0, 16 * MIB, line, room_line));
        // Within 256 MiB of `budget`, free space in texture blocks is not credited.
        assert!(!window_fits_in_vram(budget, 15000 * MIB, 3000 * MIB, 16 * MIB, room_line, room_line));
    }

    /// An ask that may take any window takes the longest that holds all of
    /// it, and none that holds only a part.
    #[test]
    fn an_ask_takes_the_longest_window_that_holds_it() {
        let cell = 0xd_1200_0000u64;
        let (ask, end) = (cell + 0x9_0000, cell + 0xb_0000);
        assert_eq!(holder([].into_iter(), ask, end), None);
        let there = [
            (cell, 0x4_0000),            // ends below the ask
            (cell + 0x8_0000, 0x2_0000), // holds its first half only
            (cell + 0x8_0000, 0x4_0000), // holds it
            (cell + 0x4_0000, 0x10_0000), // holds it, longer
            (cell + 0xa_0000, 0x40_0000), // begins above it
        ];
        assert_eq!(holder(there.into_iter(), ask, end), Some((cell + 0x4_0000, 0x10_0000)));
        // Of two as long, the one that begins lower.
        let two = [(cell + 0x8_0000, 0x8_0000), (cell + 0x4_0000, 0x8_0000)];
        assert_eq!(holder(two.into_iter(), ask, end), Some((cell + 0x4_0000, 0x8_0000)));
    }

    /// What windows lie over counts each byte once.
    #[test]
    fn overlapping_windows_cover_their_memory_once() {
        assert_eq!(cover([].into_iter()), 0);
        let apart = [(0x10_0000u64, 0x4_0000u64), (0x20_0000, 0x4_0000)];
        assert_eq!(cover(apart.into_iter()), 0x8_0000);
        // One inside another, one overlapping its end, one touching.
        let over = [
            (0x10_0000u64, 0x10_0000u64),
            (0x14_0000, 0x4_0000),
            (0x1c_0000, 0x8_0000),
            (0x24_0000, 0x4_0000),
        ];
        assert_eq!(cover(over.into_iter()), 0x18_0000);
    }

    /// What cut windows would not hold: below the lowest ask's step in every
    /// window, above the highest ask's 1 MiB line only where every ask gave
    /// a length; a window nothing asked for counts nothing.
    #[test]
    fn trim_counts_what_nothing_asked_for() {
        let cell = 0xd_1200_0000u64;
        // A root view 2.25 MiB into its cell: that much below, nothing above.
        let root = (cell, WINDOW, [cell + 0x24_0000, cell + 0x24_0001], true);
        assert_eq!(trim([root].into_iter()), [0x24_0000, 0x24_0000, 0]);
        // Asks with a length from 1.1 MiB to 1.5 MiB: 1 MiB below, 2 MiB
        // above the 2 MiB line.
        let sized = (cell, WINDOW, [cell + 0x11_0000, cell + 0x18_0000], false);
        assert_eq!(trim([sized].into_iter()), [0x10_0000, 0, 0x20_0000]);
        // All of it asked for, and never asked for.
        let whole = (cell, WINDOW, [cell, cell + WINDOW], false);
        let none = (cell, WINDOW, [u64::MAX, 0], false);
        assert_eq!(trim([whole, none].into_iter()), [0; 3]);
        assert_eq!(trim([root, sized].into_iter()), [0x34_0000, 0x24_0000, 0x20_0000]);
    }

    /// A tail runs from the ask's page to the end of its 4 MiB cell, and an
    /// ask takes the longest tail there is that holds it.
    #[test]
    fn tails_run_to_the_cells_end_and_the_longest_is_taken() {
        let cell = 0xd_1200_0000u64;
        let ask = cell + 0x12_3456;
        assert_eq!(tail_of(ask, ask + 1, 0), (cell + 0x10_0000, WINDOW - 0x10_0000));
        // The cell's first page: the whole cell, the window there always was.
        assert_eq!(tail_of(cell + 0xffff, cell + 0x1_0000, 0), (cell, WINDOW));
        let end = cell + WINDOW;
        let tail = |from: u64| (cell + from, WINDOW - from);
        // Nothing there, or only tails that begin above the ask.
        assert_eq!(longest_tail([].into_iter(), ask, ask + 1, 0), None);
        assert_eq!(longest_tail([tail(0x20_0000)].into_iter(), ask, ask + 1, 0), None);
        // The longest of those that hold the ask; windows that do not reach
        // the cell's end (cut on a finer grid for asks with a length) and
        // windows of other cells are not tails.
        let there = [
            (cell - WINDOW, WINDOW),
            (cell, 0x4_0000),
            tail(0x8_0000),
            tail(0x10_0000),
            (cell + 0x10_0000, 0x4_0000),
            tail(0x20_0000),
        ];
        assert_eq!(longest_tail(there.into_iter(), ask, ask + 1, 0), Some(tail(0x8_0000)));
        let (start, bytes) = tail(0x8_0000);
        assert!(start <= ask && start + bytes == end);
        // The whole cell's window is the longest tail of all.
        let with_whole = [(cell, WINDOW), tail(0x8_0000)];
        assert_eq!(longest_tail(with_whole.into_iter(), ask, ask + 1, 0), Some((cell, WINDOW)));
    }

    /// An ask without a length reads past the end of its 4 MiB cell: a mesh's
    /// vertex block that begins 128 KiB below the line and is 1.1 MB long
    /// (a van's, in a captured frame) lies whole in its window.
    #[test]
    fn an_unsized_ask_reads_past_its_cells_end() {
        let cell = 0xc_9a80_0000u64;
        let (ask, block) = (cell + 0x3e_0040, 1_155_028u64);
        // As it was: the window ends with the cell, 131,008 bytes on.
        let (start, bytes) = unsized_window(ask, 0);
        assert_eq!((start, bytes), (cell, WINDOW));
        assert_eq!(start + bytes - ask, 131_008);
        assert!(start + bytes < ask + block);
        // With the default reach the block is whole, and so is one of the
        // reach's length that begins on the cell's last byte.
        let reach = reach_of(None);
        assert_eq!(reach, 2 << 20);
        let (start, bytes) = unsized_window(ask, reach);
        assert_eq!((start, bytes), (cell, WINDOW + reach));
        assert!(start + bytes >= ask + block);
        let last = cell + WINDOW - 1;
        let (start, bytes) = unsized_window(last, reach);
        assert!(start == cell && start + bytes >= last + reach);
        // Every ask of a cell names the same window.
        assert_eq!(unsized_window(cell, reach), unsized_window(last, reach));
        // An ask with a length inside the cell names the same window, on
        // the 4 MiB grid: the cell's memory is held once. One cut finer, or
        // over two cells, names the window it did.
        let long = unsized_window(ask, reach);
        assert_eq!(named_window(ask, ask + 1, true, WINDOW, reach), long);
        assert_eq!(named_window(cell + 0x1000, cell + 0x9000, false, WINDOW, reach), long);
        assert_eq!(named_window(cell + 0x1000, cell + 0x9000, false, 64 << 10, reach), (cell, 0x1_0000));
        assert_eq!(named_window(last, last + 0x1000, false, WINDOW, reach), (cell, 2 * WINDOW));
        assert_eq!(named_window(cell + 0x1000, cell + 0x9000, false, WINDOW, 0), (cell, WINDOW));
        // A tail reaches as far.
        assert_eq!(tail_of(ask, ask + 1, reach), (cell + 0x3c_0000, 0x4_0000 + reach));
        let tail = tail_of(ask, ask + 1, reach);
        assert_eq!(longest_tail([(cell, WINDOW), tail].into_iter(), ask, ask + 1, reach), Some(tail));
        // The setting: multiples of 64 KiB up to 4 MiB, 0 for none.
        assert_eq!(reach_of(Some(0)), 0);
        assert_eq!(reach_of(Some(1024)), 1 << 20);
        assert_eq!(reach_of(Some(4096)), 4 << 20);
        for bad in [1, 100, 8192] {
            assert_eq!(reach_of(Some(bad)), 2 << 20, "{bad}");
        }
    }

    /// The setting takes powers of two from 64 KiB to 4 MiB; anything else
    /// leaves the grid as it was.
    #[test]
    fn the_grid_is_a_power_of_two_or_the_default() {
        assert_eq!(grid(None), WINDOW);
        assert_eq!(grid(Some(4096)), WINDOW);
        assert_eq!(grid(Some(1024)), 1 << 20);
        assert_eq!(grid(Some(256)), 256 << 10);
        assert_eq!(grid(Some(64)), 64 << 10);
        for bad in [0, 32, 100, 1000, 8192] {
            assert_eq!(grid(Some(bad)), WINDOW, "{bad}");
        }
    }

    /// A window holds its ask and is cut on the grid; on the default grid
    /// it is the window there always was.
    #[test]
    fn windows_hold_their_ask_on_the_grid() {
        let (address, end) = (0xd_1234_5678u64, 0xd_1234_5678u64 + 0x9000);
        assert_eq!(window_of(address, end, WINDOW), (0xd_1200_0000, 4 << 20));
        assert_eq!(window_of(address, end, 1 << 20), (0xd_1230_0000, 1 << 20));
        assert_eq!(window_of(address, end, 256 << 10), (0xd_1234_0000, 256 << 10));
        // An ask across a grid line takes both cells.
        let end = address + 0x4_0000;
        assert_eq!(window_of(address, end, 256 << 10), (0xd_1234_0000, 512 << 10));
        for g in [64u64 << 10, 256 << 10, 1 << 20, WINDOW] {
            let (start, len) = window_of(address, end, g);
            assert!(start <= address && start + len >= end);
            assert!(start % g == 0 && len % g == 0);
        }
    }
}

#[cfg(test)]
mod exact_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use windows::core::Interface;

    use super::{
        EXACT_IDLE_FRAMES, EXACT_MIN_ALLOC, EXACT_MOST, EXACT_QUARANTINE_FRAMES, ExactPolicy,
        ExactPool, ExactStore, exact_bucket, exact_pool_limit_from,
    };

    #[test]
    fn exact_buckets_round_to_power_of_two_at_least_64k() {
        assert_eq!(exact_bucket(1), EXACT_MIN_ALLOC);
        assert_eq!(exact_bucket(456), EXACT_MIN_ALLOC);
        assert_eq!(exact_bucket(EXACT_MIN_ALLOC), EXACT_MIN_ALLOC);
        assert_eq!(exact_bucket(EXACT_MIN_ALLOC + 1), 128 << 10);
        assert_eq!(exact_bucket(300 << 10), 512 << 10);
        assert_eq!(exact_bucket(EXACT_MOST), EXACT_MOST);
    }

    #[test]
    fn exact_pool_limit_adapts_to_ram_and_override() {
        const MIB: u64 = 1 << 20;
        assert_eq!(exact_pool_limit_from(false, false, None), 320 * MIB);
        assert_eq!(exact_pool_limit_from(false, true, None), 256 * MIB);
        assert_eq!(exact_pool_limit_from(true, true, None), 64 * MIB);
        assert_eq!(exact_pool_limit_from(true, false, None), 64 * MIB);
        assert_eq!(exact_pool_limit_from(false, false, Some(0)), 0);
        assert_eq!(exact_pool_limit_from(true, true, Some(128)), 128 * MIB);
        assert_eq!(exact_pool_limit_from(false, false, Some(u64::MAX)), u64::MAX);
    }

    #[test]
    fn quarantine_waits_for_both_frames_and_gpu_submissions() {
        let mut pool: ExactPool<u32> = ExactPool::new();
        let b = EXACT_MIN_ALLOC;
        assert!(pool.push_quarantine(10, 50, b, 1, 2 * b).is_ok());
        assert!(pool.push_quarantine(10, 55, b, 2, 2 * b).is_ok());
        // Over capacity: rejected and returned to caller for retirement.
        assert_eq!(pool.push_quarantine(10, 60, b, 3, 2 * b), Err(3));
        assert_eq!(pool.bytes, 2 * b);
        assert_eq!(pool.quarantined_count(), 2);

        // Submission finished, but fewer than QUARANTINE_FRAMES elapsed: still held.
        assert_eq!(pool.pop_ready(b, 10 + EXACT_QUARANTINE_FRAMES - 1, 100), None);
        // Enough frames elapsed, but GPU submission 50 still in flight: still held.
        assert_eq!(pool.pop_ready(b, 10 + EXACT_QUARANTINE_FRAMES, 49), None);
        // Submission 50 finished, submission 55 still in flight: only #1 graduates.
        assert_eq!(pool.pop_ready(b, 10 + EXACT_QUARANTINE_FRAMES, 50), Some(1));
        assert_eq!(pool.quarantined_count(), 1);
        assert_eq!(pool.bytes, b);
        // Submission 55 finished: #2 graduates.
        assert_eq!(pool.pop_ready(b, 10 + EXACT_QUARANTINE_FRAMES, 55), Some(2));
        assert_eq!(pool.quarantined_count(), 0);
        assert_eq!(pool.bytes, 0);
    }

    #[test]
    fn drain_ready_frees_retired_buffers_without_touching_quarantine() {
        let mut pool: ExactPool<u32> = ExactPool::new();
        let b = EXACT_MIN_ALLOC;
        assert!(pool.push_ready(b, 10, 3 * b).is_ok());
        assert!(pool.push_quarantine(5, 20, b, 20, 3 * b).is_ok());
        assert_eq!(pool.bytes, 2 * b);

        let drained = pool.drain_ready();
        assert_eq!(drained, vec![10]);
        assert_eq!(pool.quarantined_count(), 1);
        assert_eq!(pool.bytes, b);
    }

    #[test]
    fn exact_recycles_quarantined_gpu_buffer_and_zeroes_stale_bytes() {
        if crate::host::host().is_none() {
            return; // no host GPU
        }
        let store = ExactStore::new();
        let policy = ExactPolicy {
            many: 2,
            pool_limit: 4 * EXACT_MIN_ALLOC,
            count_global: false,
        };

        // Invalid asks are rejected without touching the host.
        assert!(store.get_or_create(0x1000, 0, 1, policy, || 0, || 0).is_none());
        assert!(store.get_or_create(0x1002, 16, 1, policy, || 0, || 0).is_none());
        assert!(store.get_or_create(0x1000, EXACT_MOST + 4, 1, policy, || 0, || 0).is_none());

        // Populate two entries on frame 1 so the map reaches `many = 2`.
        let first = store.get_or_create(0x1_0000, 1024, 1, policy, || 10, || 10).unwrap();
        let hit = store.get_or_create(0x1_0000, 1024, 1, policy, || 10, || 10).unwrap();
        assert!(Arc::ptr_eq(&first, &hit));
        assert_eq!(first.width(), EXACT_MIN_ALLOC);
        drop(hit);

        // Dirty every byte of the first buffer's view so reuse must zero it.
        // SAFETY: `first.data` is mapped for `EXACT_MIN_ALLOC >= 1024` bytes.
        unsafe { std::ptr::write_bytes(first.data, 0xAB, 1024) };
        let first_raw = first.buffer.as_raw() as usize;
        drop(first);

        let second = store.get_or_create(0x2_0000, 512, 1, policy, || 10, || 10).unwrap();
        // Keep `second` held by the caller so pruning skips it and evicts only `first`.
        // Verify `sample_retired` runs only AFTER eviction removes `first` from the map.
        let evict_frame = 1 + EXACT_IDLE_FRAMES;
        let sampled_after_evict = AtomicBool::new(false);
        let third = store
            .get_or_create(
                0x3_0000,
                512,
                evict_frame,
                policy,
                || {
                    sampled_after_evict.store(store.snapshot().0 == 1, Ordering::Relaxed);
                    20
                },
                || 10,
            )
            .unwrap();
        assert!(sampled_after_evict.load(Ordering::Relaxed), "watermark must be sampled after map eviction");
        assert_eq!(store.snapshot().1, 1, "idle unreferenced entry enters quarantine");
        assert_eq!(store.stats[1].load(Ordering::Relaxed), 3);
        assert_eq!(store.stats[2].load(Ordering::Relaxed), 0);

        // Before GPU submission 20 finishes, quarantine does not hand out `first`.
        let ready_frame = evict_frame + EXACT_QUARANTINE_FRAMES;
        let fourth = store.get_or_create(0x4_0000, 256, ready_frame, policy, || 20, || 19).unwrap();
        assert_ne!(fourth.buffer.as_raw() as usize, first_raw);
        assert_eq!(store.stats[2].load(Ordering::Relaxed), 0);

        // Once both frame lag and GPU submission 20 finish, `first` is recycled
        // into the next 64 KiB ask and all previously dirty bytes are zeroed.
        let recycled = store.get_or_create(0x5_0000, 256, ready_frame, policy, || 20, || 20).unwrap();
        assert_eq!(recycled.buffer.as_raw() as usize, first_raw, "expected recycled D3D12 resource");
        assert_eq!(store.stats[2].load(Ordering::Relaxed), 1);
        // SAFETY: `recycled.data` is mapped for `EXACT_MIN_ALLOC >= 1024` bytes.
        let bytes = unsafe { std::slice::from_raw_parts(recycled.data, 1024) };
        assert!(bytes.iter().all(|&b| b == 0), "recycled buffer must not leak stale bytes");

        // Under memory pressure, ready buffers are drained cleanly.
        drop(second);
        drop(third);
        drop(fourth);
        drop(recycled);
        store.trim(ready_frame + 10, 100, true);
        assert_eq!(store.snapshot().2, 0);
    }

    #[test]
    fn exact_pool_disabled_keeps_256_byte_allocation_size() {
        if crate::host::host().is_none() {
            return; // no host GPU
        }
        let store = ExactStore::new();
        let disabled = ExactPolicy {
            many: 64,
            pool_limit: 0,
            count_global: false,
        };
        let s = store.get_or_create(0x20_0000, 128, 1, disabled, || 0, || 0).unwrap();
        assert_eq!(s.width(), 256, "pool_limit=0 must not round small views up to 64 KiB");
    }

    #[test]
    fn exact_concurrent_misses_return_the_same_shadow_and_pool_losers() {
        if crate::host::host().is_none() {
            return; // no host GPU
        }
        let store = Arc::new(ExactStore::new());
        let policy = ExactPolicy {
            many: 64,
            pool_limit: 16 * EXACT_MIN_ALLOC,
            count_global: false,
        };

        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let store = store.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let mut out = Vec::new();
                for k in 0..8u64 {
                    let s = store
                        .get_or_create(0x10_0000 + k * 0x1000, 456, 1, policy, || 0, || 0)
                        .unwrap();
                    out.push(s);
                }
                out
            }));
        }
        let results: Vec<Vec<Arc<super::Shadow>>> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        for k in 0..8 {
            let winner = &results[0][k];
            for thread in &results[1..] {
                assert!(Arc::ptr_eq(winner, &thread[k]), "every thread sees one canonical Shadow");
            }
        }
        assert_eq!(store.snapshot().0, 8);
        assert_eq!(store.stats[1].load(Ordering::Relaxed) + store.stats[2].load(Ordering::Relaxed), 8);
    }
}

/// For device-removed reports: the copy of title memory whose host range
/// starts closest below host GPU address `va`, and where `va` is in it.
pub(crate) fn near(va: u64) -> String {
    let mut all: Vec<(u64, u64, u64)> = buffers_read()
        .map
        .values()
        .filter_map(|e| e.shadow.as_deref().map(|s| (s.gpu, s.start, s.len)))
        .collect();
    all.extend(
        LOOSE
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|s| (s.gpu, s.start, s.len)),
    );
    let below = all.iter().filter(|c| c.0 <= va).max();
    let above = all.iter().filter(|c| c.0 > va).min();
    let mut text = match below {
        Some(&(gpu, start, len)) => format!(
            "; the nearest title memory copy below it: {start:#x}+{len:#x} at host {gpu:#x}, offset {:#x}",
            va - gpu
        ),
        None => "; no title memory copy below it".into(),
    };
    if let Some(&(gpu, start, len)) = above {
        text.push_str(&format!(
            "; the nearest above: {start:#x}+{len:#x} at host {gpu:#x} ({} copies in all)",
            all.len()
        ));
    }
    text
}

#[cfg(test)]
mod wide_chunk_tests {
    use super::{claim, shares, wide_each_from};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    /// The long pieces go one at a time, the others by the chunk, each
    /// number once.
    #[test]
    fn numbers_are_claimed_once_each_the_single_ones_first() {
        let next = AtomicUsize::new(0);
        let mut got = Vec::new();
        while let Some(range) = claim(&next, 23, 3, 8) {
            got.push(range);
        }
        assert_eq!(got, [(0, 1), (1, 2), (2, 3), (3, 11), (11, 19), (19, 23)]);
        assert_eq!(shares(23, 3, 8), 6);
        // More single ones named than there are numbers.
        assert_eq!(shares(2, 5, 8), 2);
        assert_eq!(shares(0, 0, 8), 0);
        assert_eq!(shares(7, 0, 8), 1);
        assert!(claim(&AtomicUsize::new(0), 0, 0, 8).is_none());
        assert_eq!(claim(&AtomicUsize::new(0), 2, 5, 8), Some((0, 1)));
    }

    /// Every number is worked once, whatever the chunk and however few.
    #[test]
    fn every_number_is_worked_once_whatever_the_chunk() {
        for (n, single, chunk) in [(0, 0, 8), (1, 0, 8), (7, 0, 8), (100, 0, 8), (1000, 3, 16), (300, 300, 4), (257, 1, 1), (9, 2, 256)] {
            let worked: Arc<Vec<AtomicU32>> = Arc::new((0..n).map(|_| AtomicU32::new(0)).collect());
            let counted = worked.clone();
            wide_each_from(n, single, chunk, move |i| {
                counted[i].fetch_add(1, Ordering::Relaxed);
            });
            assert!(worked.iter().all(|w| w.load(Ordering::Relaxed) == 1), "n {n}, single {single}, chunk {chunk}");
        }
    }
}

#[cfg(test)]
mod arena_card_tests {
    use super::take_under;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Arenas are counted in a counter of their own: they take none of the windows' room, and
    /// what is over their most leaves their count as it was.
    #[test]
    fn arenas_do_not_use_the_windows_room() {
        let windows = AtomicU64::new(0);
        let arenas = AtomicU64::new(0);
        assert!(take_under(&arenas, 3 << 30, 4 << 30));
        assert_eq!(windows.load(Ordering::Relaxed), 0);
        assert!(take_under(&windows, 1 << 30, 1 << 30), "the windows' 1024 MB is whole");
        assert!(!take_under(&arenas, 2 << 30, 4 << 30));
        assert_eq!(arenas.load(Ordering::Relaxed), 3 << 30);
        assert!(take_under(&arenas, 1 << 30, 4 << 30), "exactly the most fits");
        assert!(!take_under(&windows, 1, 1 << 30));
    }
}

#[cfg(test)]
mod root_cbv_tests {
    use std::sync::Arc;
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc,
        VirtualFree,
    };

    use super::{
        ROOT_CBV_LEN, RootCbv, WINDOW, expected_root_cbv_scratch_len, find, find_root_cbv, grow,
        loose_covering, register, remove_loose_for_test, unregister, unsized_window_left,
    };

    /// Pure length check: `unsized_window_left` preserves the exact remaining
    /// byte count `shadow.left(address).min(ROOT_CBV_LEN)` that an unsized
    /// loose window would have provided when `!grow()`, including near a 4 MiB
    /// cell boundary when `VICTORY_WINDOW_REACH_KB=0` (`reach == 0`).
    #[test]
    fn unsized_window_left_matches_unsized_window_across_reach_modes() {
        let cell = 0xd_1200_0000u64;
        let reach_default = 2 << 20;

        // Default 2 MiB reach: every address inside the cell has >= 2 MiB left.
        assert_eq!(unsized_window_left(cell + 0x10, reach_default).min(ROOT_CBV_LEN), ROOT_CBV_LEN);
        assert_eq!(
            unsized_window_left(cell + WINDOW - 0x100 + 0x10, reach_default).min(ROOT_CBV_LEN),
            ROOT_CBV_LEN
        );
        assert_eq!(
            unsized_window_left(cell + WINDOW - 16, reach_default).min(ROOT_CBV_LEN),
            ROOT_CBV_LEN
        );

        // VICTORY_WINDOW_REACH_KB=0 (`reach == 0`): clamps at the 4 MiB cell boundary.
        assert_eq!(unsized_window_left(cell + 0x1010, 0).min(ROOT_CBV_LEN), ROOT_CBV_LEN);
        assert_eq!(
            unsized_window_left(cell + WINDOW - 4096 + 0x10, 0).min(ROOT_CBV_LEN),
            4096 - 0x10
        );
        assert_eq!(unsized_window_left(cell + WINDOW - 17, 0).min(ROOT_CBV_LEN), 17);
        assert_eq!(unsized_window_left(cell + WINDOW - 16, 0).min(ROOT_CBV_LEN), 16);

        // Non-zero small reach: reaches past the cell by `reach`.
        assert_eq!(unsized_window_left(cell + WINDOW - 16, 64 << 10), (64 << 10) + 16);

        // Near u64::MAX: saturates without overflowing.
        assert_eq!(unsized_window_left(u64::MAX - 15, reach_default).min(ROOT_CBV_LEN), 15);
        assert_eq!(unsized_window_left(u64::MAX - 15, 0).min(ROOT_CBV_LEN), 15);
    }

    /// Unaligned loose root CBVs allocate no `LOOSE` window when `!grow()`
    /// (preserving exact pre-patch scratch length near window ends), preserve
    /// pre-existing grown backing lengths under `VICTORY_WINDOW_GROW=1` (e.g.
    /// `cell_end - 17` seeded by a sized lookup under `REACH_KB=0`), hit
    /// small registered `BUFFERS` (`< 64 KiB`), and keep aligned loose root
    /// CBVs on the exact same `Arc<Shadow>` as `shadow::find(addr, 0)`.
    #[test]
    fn find_root_cbv_unaligned_skips_loose_registered_hits_buffers_and_aligned_shares_backing() {
        // Overflow guard works without touching the host device.
        assert!(find_root_cbv(u64::MAX).is_none());

        if crate::host::host().is_none() {
            return; // no host GPU
        }

        // Reserve 12 MiB of exclusive virtual address space so `[cell0, cell0 + 8 MiB)`
        // contains two complete 4 MiB cells owned exclusively by this test (isolated
        // from any unrelated concurrent test's `LOOSE` allocations).
        const RESERVE_LEN: usize = (3 * WINDOW) as usize;
        // SAFETY: reserving exclusive virtual address space for synthetic testing.
        let base = unsafe { VirtualAlloc(std::ptr::null(), RESERVE_LEN, MEM_RESERVE, PAGE_NOACCESS) } as u64;
        assert_ne!(base, 0);
        let cell0 = (base + WINDOW - 1) & !(WINDOW - 1);
        let cell1 = cell0 + WINDOW;
        assert!(cell1 + WINDOW <= base + RESERVE_LEN as u64);

        // Commit only small 4 KiB pages inside our reserved cells.
        for page in [cell0, cell0 + 0x1_0000, cell0 + 0x1_2000, cell1 - 4096, cell1] {
            // SAFETY: `page` lies inside our reserved 12 MiB region.
            let p = unsafe { VirtualAlloc(page as *mut _, 4096, MEM_COMMIT, PAGE_READWRITE) } as u64;
            assert_eq!(p, page);
        }

        // 1. Unaligned loose addresses:
        //    - When `!grow()`: must return `Scratch(expected_len)` and create NO
        //      `LOOSE` window covering any of those addresses.
        //    - When `grow()`: leaves grown windows on the original lookup path so
        //      a preceding sized `find(cell1 - 17, 512)` that grew 256 KiB past
        //      `cell1` still yields `left().min(ROOT_CBV_LEN) == 65536` even when
        //      `VICTORY_WINDOW_REACH_KB=0`.
        if !grow() {
            for addr in [
                cell0 + 0x10,
                cell0 + 0x20,
                cell0 + 0x80,
                cell0 + 0xf0,
                cell1 - 4096 + 0x10,
                cell1 - 17,
                cell1 - 16,
            ] {
                assert_eq!(loose_covering(addr), None, "fresh reserved cell must have no LOOSE window before test");
                let expected = expected_root_cbv_scratch_len(addr);
                match find_root_cbv(addr) {
                    Some(RootCbv::Scratch(len)) => assert_eq!(len, expected, "scratch len mismatch at {addr:#x}"),
                    _ => panic!("unaligned loose address {addr:#x} must route to Scratch when !grow()"),
                }
                assert_eq!(
                    loose_covering(addr),
                    None,
                    "unaligned loose root CBV at {addr:#x} must not allocate any LOOSE window"
                );
            }
        } else {
            let near_end = cell1 - 17;
            assert_eq!(loose_covering(near_end), None);
            // Seed a sized lookup crossing the 4 MiB cell boundary (grows 256 KiB past `cell1`).
            let seeded = find(near_end, 512).expect("seeded grown window");
            let expected_left = seeded.left(near_end).min(ROOT_CBV_LEN);
            assert_eq!(
                expected_left, ROOT_CBV_LEN,
                "seeded grown window past cell boundary must leave >= 64 KiB"
            );
            let got = match find_root_cbv(near_end) {
                Some(RootCbv::Shadow(s)) => s,
                _ => panic!("under VICTORY_WINDOW_GROW=1, find_root_cbv must stay on grown lookup path"),
            };
            let orig = find(near_end, 1).expect("original unsized grown lookup");
            assert!(
                Arc::ptr_eq(&got, &orig),
                "find_root_cbv under grow() must select the exact same backing as find(_, 1)"
            );
            if super::reach() == 0 {
                assert!(
                    Arc::ptr_eq(&seeded, &got),
                    "under VICTORY_WINDOW_GROW=1 + VICTORY_WINDOW_REACH_KB=0, find_root_cbv must reuse the seeded grown backing"
                );
            }
            assert_eq!(
                got.left(near_end).min(ROOT_CBV_LEN),
                orig.left(near_end).min(ROOT_CBV_LEN),
                "scratch length must match the selected grown backing's left()"
            );
            assert_eq!(got.left(near_end).min(ROOT_CBV_LEN), ROOT_CBV_LEN);
            let (win_start, win_len) = got.span();
            drop(orig);
            drop(got);
            drop(seeded);
            remove_loose_for_test(win_start, win_len);
        }

        // 2. Small registered BUFFERS entry (< 64 KiB, aligned start): both
        //    aligned and unaligned offsets inside it must hit BUFFERS and clamp
        //    to the exact remaining buffer size without creating a LOOSE window.
        let reg_aligned = cell0 + 0x1_0000;
        let reg_len = 4096u64;
        register(0x2024_cb01, reg_aligned, reg_len);
        match find_root_cbv(reg_aligned) {
            Some(RootCbv::Shadow(s)) => {
                assert_eq!(s.span(), (reg_aligned, reg_len));
                assert_eq!(s.left(reg_aligned), reg_len);
                assert_eq!(s.gpu(reg_aligned) % 256, 0);
            }
            _ => panic!("aligned offset inside small registered buffer must hit BUFFERS"),
        }
        match find_root_cbv(reg_aligned + 0x10) {
            Some(RootCbv::Shadow(s)) => {
                assert_eq!(s.span(), (reg_aligned, reg_len));
                assert_eq!(s.left(reg_aligned + 0x10), reg_len - 0x10);
                assert_eq!(s.gpu(reg_aligned + 0x10) % 256, 0x10);
            }
            _ => panic!("unaligned offset inside small registered buffer must still hit BUFFERS"),
        }
        assert_eq!(loose_covering(reg_aligned), None);
        unregister(0x2024_cb01, reg_aligned);

        // 3. Small registered BUFFERS entry with an unaligned title start:
        //    binding at its start has offset 0 so `shadow.gpu(addr) % 256 == 0`
        //    and can still bind directly without scratch or LOOSE.
        let reg_unaligned = cell0 + 0x1_2010;
        register(0x2024_cb02, reg_unaligned, reg_len);
        match find_root_cbv(reg_unaligned) {
            Some(RootCbv::Shadow(s)) => {
                assert_eq!(s.span(), (reg_unaligned, reg_len));
                assert_eq!(s.left(reg_unaligned), reg_len);
                assert_eq!(s.gpu(reg_unaligned) % 256, 0);
            }
            _ => panic!("unaligned-start registered buffer must hit BUFFERS directly"),
        }
        assert_eq!(loose_covering(reg_unaligned), None);
        unregister(0x2024_cb02, reg_unaligned);

        // 4. Aligned loose root CBV starting 256 bytes before the 4 MiB cell
        //    boundary (`cell1 - 256`): must share the exact same `Arc<Shadow>`
        //    as `shadow::find(addr, 0)` (no duplicate 8 MiB window, preserving
        //    backing identity with root UAVs and root SRVs).
        let boundary_aligned = cell1 - 256;
        assert_eq!(loose_covering(boundary_aligned), None);
        let uav_shadow = find(boundary_aligned, 0).expect("unsized window for boundary address");
        let cbv_shadow = match find_root_cbv(boundary_aligned) {
            Some(RootCbv::Shadow(s)) => s,
            _ => panic!("aligned loose root CBV near cell boundary must return Shadow"),
        };
        assert!(
            Arc::ptr_eq(&uav_shadow, &cbv_shadow),
            "aligned loose root CBV near 4 MiB boundary must share exact backing with shadow::find(_, 0)"
        );
        assert_eq!(cbv_shadow.gpu(boundary_aligned) % 256, 0);
        let (win0_start, win0_len) = uav_shadow.span();
        drop(cbv_shadow);
        drop(uav_shadow);
        remove_loose_for_test(win0_start, win0_len);

        // Also check reverse order in cell1: `find_root_cbv` first, then `find(_, 0)`.
        let aligned_in_cell1 = cell1 + 0x100;
        assert_eq!(loose_covering(aligned_in_cell1), None);
        let cbv_first = match find_root_cbv(aligned_in_cell1) {
            Some(RootCbv::Shadow(s)) => s,
            _ => panic!("aligned loose root CBV in cell1 must return Shadow"),
        };
        let uav_second = find(aligned_in_cell1, 0).expect("unsized window in cell1");
        assert!(
            Arc::ptr_eq(&cbv_first, &uav_second),
            "find(_, 0) after find_root_cbv must hit the exact same backing"
        );
        let (win1_start, win1_len) = cbv_first.span();
        drop(uav_second);
        drop(cbv_first);
        remove_loose_for_test(win1_start, win1_len);

        // SAFETY: `base` came from `VirtualAlloc` above and all windows are removed.
        unsafe {
            VirtualFree(base as *mut _, 0, MEM_RELEASE);
        }
    }
}

#[cfg(test)]
mod buffer_lookup_tests {
    use super::*;

    #[test]
    fn find_reaches_covering_buffer_past_many_inner_buffers() {
        use crate::object::{This, slot};
        let outer_len = 64 * 1024u64;
        let outer_res = crate::resource::test_buffer(outer_len);
        let (ptr, _) = crate::resource::buffer_bytes(outer_res).expect("test buffer bytes");
        let base = ptr as u64;
        let outer_id = outer_res as usize;

        for i in 0..128usize {
            register(outer_id + 1 + i, base + (i as u64) * 256, 128);
        }

        // All 128 inner buffers start strictly below `target`, so a fixed
        // `.take(64)` reverse scan misses the covering outer buffer.
        let target = base + 48 * 1024;
        {
            let state = buffers_read();
            assert_eq!(
                find_buffer(&state.map, state.max_size(), target, target + 64),
                Some((base, outer_id))
            );
        }
        assert_eq!(extent(target), Some((base, outer_len)));
        assert_eq!(in_buffer(target, 64), Some((base, outer_len)));
        if let Some(outer) = find(target, 64) {
            assert_eq!((outer.start, outer.len), (base, outer_len));
            assert!(peek(target, 64).is_some_and(|s| Arc::ptr_eq(&s, &outer)));
            assert!(
                peek_overlapping(target, 64)
                    .iter()
                    .any(|s| Arc::ptr_eq(s, &outer))
            );
        }

        for i in 0..128usize {
            unregister(outer_id + 1 + i, base + (i as u64) * 256);
        }
        assert_eq!(slot::<extern "system" fn(This) -> u32>(outer_res, 0x10)(outer_res), 0);
    }

    #[test]
    fn find_stops_at_max_size_bound_and_tightens_on_unregister() {
        let mut state = Buffers::new();
        let base = 0x7e00_0000_0000_u64;
        let huge = 64 << 20;
        let small = 256;

        state.insert(1, base, huge);
        state.insert(2, base + 0x1000, small);
        assert_eq!(state.max_size(), huge);
        assert_eq!(
            find_buffer(&state.map, state.max_size(), base + 0x2000, base + 0x2040),
            Some((base, 1))
        );

        // Removing the largest buffer tightens `max_size` to the remaining buffers.
        assert!(state.remove(1, base).is_some());
        assert_eq!(state.max_size(), small);
        assert_eq!(
            find_buffer(&state.map, state.max_size(), base + 0x2000, base + 0x2040),
            None
        );

        // Entries starting further back than `max_size` are not visited on a miss.
        let mut stale = BTreeMap::new();
        stale.insert(
            (base, 3),
            Entry {
                end: base + 1024,
                shadow: None,
            },
        );
        assert_eq!(find_buffer(&stale, small, base + 512, base + 576), None);

        // Also exercise global `register` / `unregister` tightening `max_size`.
        register(0x7e00_0001, base, huge);
        assert!(buffers_read().max_size() >= huge);
        unregister(0x7e00_0001, base);
        assert!(buffers_read().max_size() < huge);
    }

    #[test]
    fn max_size_tracks_equal_sizes_replacements_and_descending_removals() {
        let mut state = Buffers::new();
        let base = 0x7d00_0000_0000_u64;
        assert_eq!(state.max_size(), 0);

        // Multiple equal maximum-size buffers keep `max_size()` pinned until the
        // last one is removed, then fall back cleanly to the next largest size.
        state.insert(1, base, 512);
        state.insert(2, base + 0x1000, 4096);
        state.insert(3, base + 0x2000, 4096);
        state.insert(4, base + 0x3000, 4096);
        assert_eq!(state.max_size(), 4096);

        assert!(state.remove(2, base + 0x1000).is_some());
        assert_eq!(state.max_size(), 4096);
        assert!(state.remove(3, base + 0x2000).is_some());
        assert_eq!(state.max_size(), 4096);
        assert!(state.remove(4, base + 0x3000).is_some());
        assert_eq!(state.max_size(), 512);

        // In-place replacement: equal size is a no-op, growing raises the max,
        // shrinking lowers it immediately to the exact remaining maximum.
        state.insert(5, base + 0x4000, 2048);
        assert_eq!(state.max_size(), 2048);
        state.insert(5, base + 0x4000, 2048);
        assert_eq!(state.max_size(), 2048);
        state.insert(5, base + 0x4000, 8192);
        assert_eq!(state.max_size(), 8192);
        state.insert(5, base + 0x4000, 1024);
        assert_eq!(state.max_size(), 1024);

        // Removing distinct sizes in strictly descending order steps down to 0.
        state.insert(6, base + 0x5000, 256);
        for (resource, addr, next_max) in [
            (5, base + 0x4000, 512),
            (1, base, 256),
            (6, base + 0x5000, 0),
        ] {
            assert!(state.remove(resource, addr).is_some());
            assert_eq!(state.max_size(), next_max);
        }
        assert!(state.map.is_empty());
        assert!(state.sizes.is_empty());
        assert_eq!(state.max_size(), 0);
    }
}

#[cfg(test)]
mod file_backing_tests;

#[cfg(test)]
mod overlapping_tests {
    use super::{for_each_overlapping, peek_overlapping};

    /// No copy is named for an address no title buffer was taken at: the
    /// walk gives the same answer both ways, and calls nothing.
    #[test]
    fn an_address_with_no_copy_names_none() {
        let far = (1u64 << 46) - (1 << 20);
        let mut seen = 0;
        for_each_overlapping(far, 4096, |_| seen += 1);
        assert_eq!(seen, 0);
        assert!(peek_overlapping(far, 4096).is_empty());
        for_each_overlapping(far, 0, |_| seen += 1);
        assert_eq!(seen, 0, "a zero length names nothing");
    }

    /// A range that overflows its end is refused, as `peek_overlapping` refuses
    /// it: neither panics nor walks.
    #[test]
    fn a_range_past_the_address_space_is_refused() {
        let mut seen = 0;
        for_each_overlapping(u64::MAX - 1, 4096, |_| seen += 1);
        assert_eq!(seen, 0);
        assert!(peek_overlapping(u64::MAX - 1, 4096).is_empty());
    }
}

#[cfg(test)]
mod unlocked_first_touch_tests {
    use std::sync::{Arc, Barrier, Mutex, atomic::Ordering};
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };

    static SERIAL: Mutex<()> = Mutex::new(());

    struct TestCleanup {
        base: usize,
        buf_addr: u64,
        loose_addr: u64,
        resource_id: usize,
    }

    impl Drop for TestCleanup {
        fn drop(&mut self) {
            super::TEST_WATCHED_SPAN[0].store(0, Ordering::Release);
            super::TEST_WATCHED_SPAN[1].store(0, Ordering::Release);
            super::unregister(self.resource_id, self.buf_addr);
            while let Some((ls, ll)) = super::loose_covering(self.loose_addr) {
                super::remove_loose_for_test(ls, ll);
            }
            // SAFETY: paired with `VirtualAlloc(MEM_RESERVE)` after table removal.
            unsafe { VirtualFree(self.base as *mut _, 0, MEM_RELEASE) };
        }
    }

    #[test]
    fn concurrent_first_touch_builds_once_per_key_without_bumping_changes() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let Some(_host) = crate::host::host() else {
            return;
        };
        // Reserve 12 MiB so `[cell0, cell0 + 8 MiB)` holds two dedicated 4 MiB
        // cells isolated from any concurrent test's `LOOSE` windows.
        let window = super::TEST_WINDOW as usize;
        let reserve_len = 3 * window;
        // SAFETY: isolated virtual address reservation freed by `TestCleanup`.
        let base = unsafe { VirtualAlloc(std::ptr::null(), reserve_len, MEM_RESERVE, PAGE_NOACCESS) } as usize;
        assert_ne!(base, 0);
        let cell0 = (base + window - 1) & !(window - 1);
        let cell1 = cell0 + window;
        let buf_len = 2 << 20; // 2 MiB: reaches device-local `card_limits` when enabled.
        // SAFETY: committing sub-ranges within our own reserved 12 MiB span.
        unsafe {
            assert!(!VirtualAlloc(cell0 as *const _, buf_len, MEM_COMMIT, PAGE_READWRITE).is_null());
            assert!(!VirtualAlloc(cell1 as *const _, 65_536, MEM_COMMIT, PAGE_READWRITE).is_null());
        }
        let buf_addr = cell0 as u64;
        let loose_addr = cell1 as u64;
        let resource_id = cell0 ^ 0x55AA_55AA;
        super::register(resource_id, buf_addr, buf_len as u64);
        let _cleanup = TestCleanup {
            base,
            buf_addr,
            loose_addr,
            resource_id,
        };

        super::FIRST_TOUCH_BUILDS[0].store(0, Ordering::Relaxed);
        super::FIRST_TOUCH_BUILDS[1].store(0, Ordering::Relaxed);
        super::FIRST_TOUCH_INSTALL_BUMPS.store(0, Ordering::Relaxed);
        super::TEST_WATCHED_SPAN[1].store((cell1 + window) as u64, Ordering::Release);
        super::TEST_WATCHED_SPAN[0].store(cell0 as u64, Ordering::Release);

        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let b = super::find(buf_addr, 256).expect("buffer shadow");
                let l = super::find(loose_addr, 256).expect("loose shadow");
                (b.id, l.id, b, l)
            }));
        }
        let results: Vec<(u64, u64, Arc<super::Shadow>, Arc<super::Shadow>)> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        let (first_b_id, first_l_id, ref first_b_arc, ref first_l_arc) = results[0];
        let first_b = Arc::as_ptr(first_b_arc) as usize;
        let first_l = Arc::as_ptr(first_l_arc) as usize;
        for (b_id, l_id, b_arc, l_arc) in &results[1..] {
            assert_eq!(*b_id, first_b_id, "all racing threads must observe the same buffer shadow id");
            assert_eq!(*l_id, first_l_id, "all racing threads must observe the same loose shadow id");
            assert!(Arc::ptr_eq(b_arc, first_b_arc));
            assert!(Arc::ptr_eq(l_arc, first_l_arc));
        }
        assert_eq!(
            super::FIRST_TOUCH_BUILDS[0].load(Ordering::Relaxed),
            1,
            "striped build lock must construct the buffer shadow once across 8 racing threads"
        );
        assert_eq!(
            super::FIRST_TOUCH_BUILDS[1].load(Ordering::Relaxed),
            1,
            "striped build lock must construct the loose window shadow once across 8 racing threads"
        );
        assert_eq!(
            super::FIRST_TOUCH_INSTALL_BUMPS.load(Ordering::Relaxed),
            0,
            "populating None -> Some must not fall back to buffers() or bump BUFFERS_CHANGED"
        );

        let (carded_b, carded_l) = {
            let guard = super::CARDED.lock().unwrap_or_else(|e| e.into_inner());
            let mut cb = 0usize;
            let mut cl = 0usize;
            for s in guard.iter().filter_map(|w| w.upgrade()) {
                let p = Arc::as_ptr(&s) as usize;
                if p == first_b {
                    cb += 1;
                }
                if p == first_l {
                    cl += 1;
                }
            }
            (cb, cl)
        };
        assert_eq!(carded_b, usize::from(first_b_arc.card.is_some()), "buffer shadow must appear once in CARDED iff card-backed");
        assert_eq!(carded_l, usize::from(first_l_arc.card.is_some()), "loose shadow must appear once in CARDED iff card-backed");

        // Keep `first_b_arc` alive so the allocator cannot recycle its address,
        // and verify re-registration builds a distinct shadow with a higher id.
        super::unregister(resource_id, buf_addr);
        super::register(resource_id, buf_addr, buf_len as u64);
        let replaced = super::find(buf_addr, 256).expect("replacement buffer shadow");
        assert_ne!(replaced.id, first_b_id, "re-registered buffer must allocate a fresh shadow");
        assert!(!Arc::ptr_eq(&replaced, first_b_arc));
    }

    #[test]
    fn buffers_op_ring_tracks_per_key_overwrite_reinsert_wrap_and_overflow() {
        let mut state = super::Buffers::new();
        let addr = 0x7c00_0000_0000_u64;
        state.insert(42, addr, 4096);
        let s1 = state.op_seq;
        assert!(state.key_untouched_since((addr, 42), s1));

        // Unrelated buffer registrations and removals do NOT invalidate `(addr, 42)`.
        state.insert(99, addr + 0x10_0000, 4096);
        assert!(state.remove(99, addr + 0x10_0000).is_some());
        assert!(state.key_untouched_since((addr, 42), s1));

        // Same-size in-place overwrite invalidates `(addr, 42)`.
        state.insert(42, addr, 4096);
        assert!(!state.key_untouched_since((addr, 42), s1));
        let s2 = state.op_seq;
        assert!(state.key_untouched_since((addr, 42), s2));

        // Remove + reinsert at identical `(addr, resource, len)` invalidates `(addr, 42)`.
        assert!(state.remove(42, addr).is_some());
        state.insert(42, addr, 4096);
        assert!(!state.key_untouched_since((addr, 42), s2));

        // `u64::MAX -> 0` wrap still tracks per-key removals/overwrites accurately.
        state.insert(77, addr + 0x20_0000, 1024);
        state.insert(88, addr + 0x30_0000, 1024);
        state.op_seq = u64::MAX - 1;
        let wrap_base = state.op_seq;
        assert!(state.remove(77, addr + 0x20_0000).is_some()); // u64::MAX
        state.insert(88, addr + 0x30_0000, 1024); // 0 (in-place overwrite)
        assert_eq!(state.op_seq, 0);
        assert!(state.key_untouched_since((addr, 42), wrap_base));
        assert!(!state.key_untouched_since((addr + 0x20_0000, 77), wrap_base));
        assert!(!state.key_untouched_since((addr + 0x30_0000, 88), wrap_base));

        // Unbounded fresh registrations do not advance `op_seq` or overflow the ring.
        let before_fresh = state.op_seq;
        for i in 0..=(super::BUFFER_OPS_RING as u64 + 16) {
            state.insert(1000 + i as usize, addr + 0x40_0000 + i * 0x1000, 512);
        }
        assert_eq!(state.op_seq, before_fresh);
        assert!(state.key_untouched_since((addr, 42), before_fresh));

        // Exceeding `BUFFER_OPS_RING` removals conservatively reports touched.
        let before_burst = state.op_seq;
        for i in 0..=(super::BUFFER_OPS_RING as u64) {
            assert!(state.remove(1000 + i as usize, addr + 0x40_0000 + i * 0x1000).is_some());
        }
        assert!(!state.key_untouched_since((addr, 42), before_burst));
    }

    #[test]
    fn miss_gaps_exclude_straddling_and_nearby_buffers_and_invalidate_on_register() {
        let mut state = super::Buffers::new();
        let base = 0x7b00_0000_0000_u64;

        // Empty map yields full `[0, u64::MAX)` gap when `want_gap` is true.
        match super::scan_buffer(&state.map, state.max_size(), base + 0x1234, base + 0x1235, true) {
            super::BufferScan::Miss(Some((0, u64::MAX))) => {}
            _ => panic!("expected full miss gap on empty buffer map"),
        }

        // Insert buffer A `[base + 0x1000, base + 0x1100)` and buffer B `[base + 0x8_0000, base + 0x8_2000)`.
        state.insert(1, base + 0x1000, 0x100);
        state.insert(2, base + 0x8_0000, 0x2000);

        // A wider query straddling A (`[base + 0x1080, base + 0x1280)`) misses A
        // because `0x1100 < 0x1280`, and MUST NOT record a miss gap at `base + 0x1080`
        // because a 1-byte query at `base + 0x1080` hits A!
        match super::scan_buffer(&state.map, state.max_size(), base + 0x1080, base + 0x1280, true) {
            super::BufferScan::Miss(None) => {}
            _ => panic!("straddling query must not emit a miss gap covering a smaller buffer"),
        }
        match super::scan_buffer(&state.map, state.max_size(), base + 0x1080, base + 0x1081, true) {
            super::BufferScan::Hit((s, 1), _) => assert_eq!(s, base + 0x1000),
            _ => panic!("1-byte query at straddled address must still hit buffer A"),
        }

        // A miss in the same 64 KiB page AFTER A (`base + 0x1200`) clamps `gap_lo`
        // to `A.end == base + 0x1100` and `gap_hi` to `B.start == base + 0x8_0000`.
        match super::scan_buffer(&state.map, state.max_size(), base + 0x1200, base + 0x1201, true) {
            super::BufferScan::Miss(Some((lo, hi))) => {
                assert_eq!(lo, base + 0x1100);
                assert_eq!(hi, base + 0x8_0000);
            }
            _ => panic!("expected exact [A.end, B.start) miss gap"),
        }

        // A buffer crossing a 64 KiB boundary `[base + 0x2_F000, base + 0x3_1000)`
        // (`len = 8 KiB`) is also excluded when queried from the upper 64 KiB page.
        state.insert(3, base + 0x2_F000, 0x2000);
        match super::scan_buffer(&state.map, state.max_size(), base + 0x3_0800, base + 0x3_2800, true) {
            super::BufferScan::Miss(None) => {}
            _ => panic!("straddling buffer across 64 KiB boundary must emit Miss(None)"),
        }
        match super::scan_buffer(&state.map, state.max_size(), base + 0x3_1200, base + 0x3_1201, true) {
            super::BufferScan::Miss(Some((lo, hi))) => {
                assert_eq!(lo, base + 0x3_1000);
                assert_eq!(hi, base + 0x8_0000);
            }
            _ => panic!("expected [0x3_1000, 0x8_0000) miss gap after boundary-crossing buffer"),
        }

        // Global `lookup_buffer` caches miss gaps and invalidates them immediately on `register`.
        // Guard against concurrent tests bumping `BUFFERS_CHANGED` between `lookup_buffer` and `found_miss`.
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let probe = 0x7a00_0004_0100_u64;
        if super::quick_find() {
            let mut observed_stable_epoch = false;
            for _ in 0..256 {
                let c0 = super::changes();
                assert!(matches!(super::lookup_buffer(probe, 1), super::BufferHit::Miss));
                let hit = super::found_miss(probe);
                let c1 = super::changes();
                if c0 == c1 {
                    assert!(hit, "found_miss must hit when BUFFERS_CHANGED stayed equal");
                    observed_stable_epoch = true;
                    break;
                }
                std::thread::yield_now();
            }
            assert!(observed_stable_epoch, "expected at least one uncontended lookup_buffer -> found_miss check");
        }
        super::remember_miss_gap(probe - 0x100, probe + 0x100, super::changes());
        super::register(0x7a00_1111, probe - 0x100, 0x1000);
        assert!(!super::found_miss(probe), "register must invalidate cached miss gap via BUFFERS_CHANGED");
        assert_eq!(super::extent(probe), Some((probe - 0x100, 0x1000)));
        super::unregister(0x7a00_1111, probe - 0x100);

        // Overflow at `u64::MAX` still returns `BufferHit::Found(None)`, never `Miss`.
        assert!(matches!(super::lookup_buffer(u64::MAX, 1), super::BufferHit::Found(None)));
    }

    #[test]
    fn cap_guard_bounds_64k_aligned_spans_and_freeing_drains_overlapping_inflight() {
        static TEST_CAP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let k64 = 64 << 10;
        let limit = 1 << 20;
        let mut caps = Vec::new();
        for i in 0..16u64 {
            let (lo, hi) = super::placed_pinned_span(0x4000_0000 + i * k64 + 0x80, 256);
            assert_eq!(hi - lo, k64);
            caps.push(
                crate::inplace::CapGuard::try_reserve_in(&TEST_CAP, hi - lo, limit)
                    .expect("16 distinct 64 KiB pages must fit inside 1 MiB cap"),
            );
        }
        let (lo17, hi17) = super::placed_pinned_span(0x4000_0000 + 16 * k64 + 0x80, 256);
        assert!(
            crate::inplace::CapGuard::try_reserve_in(&TEST_CAP, hi17 - lo17, limit).is_none(),
            "17th 256-byte buffer on a distinct 64 KiB page must exceed 1 MiB cap"
        );
        drop(caps);
        assert_eq!(TEST_CAP.load(Ordering::Acquire), 0);

        // Handoff invariant: `PlacedActive` created while `InProgressPlace` is held keeps
        // `inplace::holds_any()` continuously true across `InProgressPlace` drop.
        let (in_prog, _) = crate::inplace::InProgressPlace::try_begin(0x5000_0000, 0x5001_0000)
            .expect("uncontended span must enter InProgressPlace");
        assert!(crate::inplace::holds_any());
        let active = crate::inplace::PlacedActive::begin();
        drop(in_prog);
        assert!(crate::inplace::holds_any(), "holds_any must stay true after InProgressPlace drops while PlacedActive lives");
        drop(active);

        // `title_memory_freeing` returns immediately for adjacent non-overlapping spans,
        // blocks until an overlapping in-flight builder drops its candidate + guard,
        // and causes any NEW overlapping builder arriving during the drain to decline placement!
        let ready = Arc::new(Barrier::new(2));
        let proceed = Arc::new(Barrier::new(2));
        let unpinned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let r2 = ready.clone();
        let p2 = proceed.clone();
        let u2 = unpinned.clone();
        let builder = std::thread::spawn(move || {
            let (guard, epoch_before) = crate::inplace::InProgressPlace::try_begin(0x6000_0000, 0x6001_0000)
                .expect("initial builder must enter InProgressPlace");
            r2.wait();
            p2.wait();
            std::thread::sleep(std::time::Duration::from_millis(20));
            // Any new thread trying to start an overlapping placement while `title_memory_freeing`
            // is draining `[0x6000_8000, 0x6000_9000)` must be declined (`None`).
            let late_overlap = std::thread::spawn(|| {
                crate::inplace::InProgressPlace::try_begin(0x6000_4000, 0x6000_c000).is_none()
            })
            .join()
            .unwrap();
            assert!(late_overlap, "overlapping builder arriving during active free must decline placement");
            // And the initial builder's snapshotted `epoch_before` is now strictly rejected by `PLACED`.
            assert!(
                !super::PLACED
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .accepts(0x6000_0000, 0x6001_0000, epoch_before),
                "initial builder must see the overlapping free recorded before drain completes"
            );
            u2.store(true, Ordering::Release);
            drop(guard);
        });
        ready.wait();
        // Adjacent range `[0x6001_0000, 0x6002_0000)` does NOT block while builder holds `[0x6000_0000, 0x6001_0000)`.
        crate::inplace::title_memory_freeing(0x6001_0000, 0x1_0000);
        assert!(!unpinned.load(Ordering::Acquire));
        proceed.wait();
        // Overlapping range `[0x6000_8000, 0x6000_9000)` waits until `guard` drops.
        crate::inplace::title_memory_freeing(0x6000_8000, 0x1000);
        assert!(unpinned.load(Ordering::Acquire), "title_memory_freeing must wait for overlapping in-flight placement to drop");
        builder.join().unwrap();
    }

    #[test]
    fn placed_registry_handles_overlap_adjacency_wrap_and_overflow() {
        let mut reg = super::PlacedRegistry::new();
        let e0 = reg.epoch;
        assert!(reg.accepts(0x1000, 0x2000, e0));

        // Adjacent ranges before and after `[0x1000, 0x2000)` are accepted.
        reg.record_free(0x0000, 0x1000);
        reg.record_free(0x2000, 0x3000);
        assert!(reg.accepts(0x1000, 0x2000, e0));

        // Any overlap rejects.
        reg.record_free(0x1800, 0x2800);
        assert!(!reg.accepts(0x1000, 0x2000, e0));
        assert!(reg.accepts(0x3000, 0x4000, e0));

        // `u64::MAX -> 0` epoch wrap still detects overlapping frees accurately.
        reg.epoch = u64::MAX - 1;
        let wrap_base = reg.epoch;
        reg.record_free(0x5000, 0x6000); // epoch == u64::MAX
        reg.record_free(0x7000, 0x8000); // epoch == 0
        assert_eq!(reg.epoch, 0);
        assert!(!reg.accepts(0x5800, 0x5900, wrap_base));
        assert!(!reg.accepts(0x7000, 0x7100, wrap_base));
        assert!(reg.accepts(0x6000, 0x7000, wrap_base));

        // Exceeding `PLACED_EVENTS` conservatively rejects.
        let before_burst = reg.epoch;
        for i in 0..=(super::PLACED_EVENTS as u64) {
            reg.record_free(0x10_0000 + i * 0x1000, 0x10_0800 + i * 0x1000);
        }
        assert!(!reg.accepts(0x1000, 0x2000, before_burst));
    }
}
