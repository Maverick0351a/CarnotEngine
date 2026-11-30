//! Command queues. Submitted lists run on the host GPU and are waited for,
//! so fence signals complete at once.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(windows)]
use std::sync::{Arc, Mutex};

use crate::object::{self, E_INVALIDARG, HRESULT, Iid, Object, QUEUE, S_OK, Table, This, guid};
use crate::resource::PAGEABLE_IIDS;

#[cfg(windows)]
mod behind;

const QUEUE_IIDS: [Iid; 4] = [
    guid(
        0x0ec870a6,
        0x5d7e,
        0x4c22,
        [0x8c, 0xfc, 0x5b, 0xaa, 0xe0, 0x76, 0x16, 0xed],
    ),
    PAGEABLE_IIDS[0],
    PAGEABLE_IIDS[1],
    PAGEABLE_IIDS[2],
];

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct QueueDesc {
    kind: u32,
    priority: i32,
    flags: u32,
    nodes: u32,
}

/// The title reads the list type right after the header.
#[repr(C)]
struct Queue {
    object: Object,
    kind: u32,
    desc: QueueDesc,
    /// What the queue was given after a wait for a fence that had not been
    /// reached, in order; it runs when the fence gets there.
    #[cfg(windows)]
    held: Arc<QueueLine>,
}
const _: () = assert!(std::mem::offset_of!(Queue, kind) == 0x10);

/// One thing a waiting queue holds back.
#[cfg(windows)]
enum Held {
    /// The queue waits for the fence to reach the value. It holds a
    /// reference to the fence: the title may release it before the wait is
    /// passed.
    Wait(crate::fence::FenceRef, u64),
    /// A list of the next submission waits for a memory value.
    Value(crate::list::ValueWait),
    /// A submission: the lists' host sides, taken from the title's lists
    /// (which it may reset meanwhile), and the order they run in.
    Run(Vec<crate::list::Detached>, Vec<usize>),
    /// A signal of the queue's, due after what it holds before it (the fence
    /// is held as for a wait).
    Signal(crate::fence::FenceRef, u64),
}

// SAFETY: what a line holds is host lists and the title's blocks and state
// that go with them. A line is reached only under its mutex, and the host
// objects are free-threaded: the thread that releases the line (ours or the
// title's) is not the one that filled it.
#[cfg(windows)]
unsafe impl Send for Held {}

/// A queue's line: what it holds, and whether the queue is gone. The line
/// is shared: whoever
/// runs what the line holds takes its own reference to it first, so a title
/// that releases the queue meanwhile cannot leave that thread reading freed
/// memory. A retired line is not run.
#[cfg(windows)]
#[derive(Default)]
struct QueueLine {
    commands: Mutex<Vec<Held>>,
    retired: AtomicBool,
}

/// The queues that hold something: the address (for diagnostics only; the
/// queue may be freed and another made at it) and the queue's line.
#[cfg(windows)]
static WAITING: Mutex<Vec<(usize, Arc<QueueLine>)>> = Mutex::new(Vec::new());

/// Puts the queue `this` among those that hold something.
#[cfg(windows)]
fn register(this: This) {
    let line = &queue(this).held;
    let mut waiting = lock(&WAITING);
    if !waiting.iter().any(|(_, other)| Arc::ptr_eq(other, line)) {
        waiting.push((this as usize, line.clone()));
    }
}

#[cfg(windows)]
fn unregister(line: &Arc<QueueLine>) {
    lock(&WAITING).retain(|(_, other)| !Arc::ptr_eq(other, line));
}

/// The last release of the queue retires its line and takes it off the list
/// before the queue's memory is freed.
#[cfg(windows)]
impl Drop for Queue {
    fn drop(&mut self) {
        self.held.retired.store(true, Ordering::Release);
        unregister(&self.held);
    }
}

#[cfg(windows)]
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether queues wait for fences. `VICTORY_QUEUE_WAIT=0`: they do not,
/// and every submission runs when it is made (as before).
#[cfg(windows)]
fn waits() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_QUEUE_WAIT").is_none_or(|v| v != "0"))
}

/// Whether a submission is held list by list: the lists before the first
/// one whose wait for a memory value is not met run at once, and each list
/// that waits is held with the lists after it, behind its own waits.
/// Holding a submission whole made the title's queues wait for each other:
/// a graphics submission was held for a value a compute list writes, and
/// that compute list for a value an earlier list of the same graphics
/// submission writes. Nothing moved until the present forced it, and the
/// title reached its present only after waiting about 2.5 s, every frame
/// (runs 27-30: 2.4-2.9 s from the last submission to the present call,
/// 13-32 ms before waits were honoured; the frame's main graphics
/// submissions, 88 lists, ran forced, the compute lists before them).
/// On by default; `VICTORY_SPLIT_WAITS=0` holds whole submissions, as
/// before.
#[cfg(windows)]
fn split() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_SPLIT_WAITS").is_none_or(|v| v != "0"))
}

/// Whether a list is cut into host lists at its waits for memory values
/// (`crate::list::cut`), and a queue runs a submission part by part: it
/// stands at each wait until the value is in memory, with everything
/// recorded before the wait run and its bottom-of-pipe writes done, as on
/// the console. Held list by list ([`split`]) a wait still held its whole
/// list: the title's lists are chains of jobs, each behind a wait for a
/// value another queue's list writes in the middle of its own chain
/// (frame 858 of run 33: a compute list of 433 commands with 13 waits;
/// graphics lists of the form "341 dispatches, wait, draws"), so two lists
/// each waited for a write behind the other's wait and only the present
/// moved them, in the wrong order.
/// On by default where waits are honoured list by list;
/// `VICTORY_CUT_WAITS=0` holds whole lists, as before.
#[cfg(windows)]
pub(crate) fn cuts() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    waits() && split() && *ON.get_or_init(|| std::env::var_os("VICTORY_CUT_WAITS").is_none_or(|v| v != "0"))
}

/// Whether a present runs what queues still hold (on by default: a wait
/// is not kept across frames). `VICTORY_WAIT_FORCE=0` keeps it held: for
/// finding out whether the title's waits reach across its presents; a
/// wait nothing ever meets then stops the title for good.
#[cfg(windows)]
fn forces() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_WAIT_FORCE").is_none_or(|v| v != "0"))
}

/// A submission to a queue whose lists are cut at their waits ([`cuts`]).
/// The lists before the first one that waits run at once if the queue
/// holds nothing; the rest goes behind what the queue holds, part by part
/// (`crate::list::detach_parts`): the waits of a part, then its host
/// lists. [`release_held`] runs the queue's line as far as the values are
/// there, now and whenever a submission has run.
#[cfg(windows)]
fn submit_cut(this: This, lists: &[This]) {
    let Some(host) = crate::host::host() else {
        return;
    };
    let first = if lock(&queue(this).held.commands).is_empty() {
        lists
            .iter()
            .position(|&l| crate::list::cut_list(l))
            .unwrap_or(lists.len())
    } else {
        0
    };
    #[cfg(feature = "diagnostics")]
    crate::capture::op(this as usize, || {
        let named: Vec<String> = lists
            .iter()
            .map(|&l| match crate::list::host_list(l) {
                Some(h) => format!("{:#x}", std::ptr::from_ref(h) as usize),
                None => format!("title {l:?}"),
            })
            .collect();
        format!(
            "SUBMIT queue kind {:?} held {} lists {named:?} (the first {first} run at once, the rest part by part)",
            Some(queue(this).kind),
            first < lists.len()
        )
    });
    if first > 0 && crate::host::late() {
        // Sent to the card and not waited for: their host sides are taken
        // from the title's lists (which it may reset before they have run)
        // and come back, with their tables' slots, when they are settled.
        let (taken, order) = crate::list::detach(&lists[..first]);
        crate::host::two_queues::for_title(Some(queue(this).kind), 0, || host.execute_late(taken, order));
    } else if first > 0 {
        let now: Vec<_> = lists[..first]
            .iter()
            .filter_map(|&l| crate::list::host_list(l))
            .collect();
        host.execute(&now);
        // They have run: their descriptor tables' slots are free again, as
        // on the path without cuts ([`execute`]). This path replaced that
        // one without the call, so the lists that run at once kept their
        // slots until the title's reset and the ring ran out as before
        // (run 45: 3,143 of 15,942 tables refused in one frame).
        crate::list::tables_done(&lists[..first]);
    }
    if first < lists.len() {
        let parts = crate::list::detach_parts(&lists[first..]);
        static SEEN: AtomicU64 = AtomicU64::new(0);
        if SEEN.fetch_add(1, Ordering::Relaxed) < 8 {
            tracing::info!(
                kind = queue(this).kind,
                lists = lists.len(),
                run_at_once = first,
                parts = parts.len(),
                waits = parts.iter().map(|p| p.0.len()).sum::<usize>(),
                "a submission is given to its queue part by part (its lists wait for memory values)"
            );
        }
        {
            let mut held = lock(&queue(this).held.commands);
            for (waits, taken, order) in parts {
                held.extend(waits.into_iter().map(Held::Value));
                held.push(Held::Run(taken, order));
            }
        }
        register(this);
    }
    // What ran may be what another queue waits for, and what was just
    // given to the queue may be free to run already.
    release_held(false);
}

/// A submission to a queue that honours waits, list by list ([`split`]).
/// shortcut: a wait still holds its whole list, not only the commands
/// after it; and lists named twice among those held stay in one piece.
#[cfg(windows)]
fn submit_split(this: This, lists: &[This]) {
    let Some(host) = crate::host::host() else {
        return;
    };
    let by = crate::list::waits_by_list(lists);
    // Behind what the queue already holds, nothing runs now.
    let cut = if lock(&queue(this).held.commands).is_empty() {
        (0..lists.len())
            .find(|&i| by[i].iter().any(|w| !w.met()))
            .unwrap_or(lists.len())
    } else {
        0
    };
    #[cfg(feature = "diagnostics")]
    crate::capture::op(this as usize, || {
        let named: Vec<String> = lists
            .iter()
            .map(|&l| match crate::list::host_list(l) {
                Some(h) => format!("{:#x}", std::ptr::from_ref(h) as usize),
                None => format!("title {l:?}"),
            })
            .collect();
        format!(
            "SUBMIT queue kind {:?} held {} lists {named:?} (the first {cut} run at once)",
            Some(queue(this).kind),
            cut < lists.len()
        )
    });
    if cut > 0 {
        let now: Vec<_> = lists[..cut]
            .iter()
            .filter_map(|&l| crate::list::host_list(l))
            .collect();
        host.execute(&now);
        // They have run: their descriptor tables' slots are free again, as
        // in `submit_cut` (which does this after the same call, for the
        // same reason: the lists are not detached here, so nothing else
        // gives their fresh tables' dynamic slots back before the title
        // resets them).
        crate::list::tables_done(&lists[..cut]);
    }
    if cut < lists.len() {
        static SEEN: AtomicU64 = AtomicU64::new(0);
        if SEEN.fetch_add(1, Ordering::Relaxed) < 8 {
            tracing::info!(
                kind = queue(this).kind,
                lists = lists.len(),
                run_at_once = cut,
                waits = ?by[cut],
                "lists of a submission are held for a memory value"
            );
        }
        let rest = &lists[cut..];
        // A list's host side can be taken once.
        let twice = rest.iter().enumerate().any(|(i, l)| rest[..i].contains(l));
        let mut pieces: Vec<Held> = Vec::new();
        let mut from = cut;
        while from < lists.len() {
            // Up to the next list that waits for anything (met or not: it
            // is looked at again when its turn comes).
            let to = if twice {
                lists.len()
            } else {
                (from + 1..lists.len())
                    .find(|&i| !by[i].is_empty())
                    .unwrap_or(lists.len())
            };
            let waits: Vec<crate::list::ValueWait> = by[from..to].concat();
            pieces.extend(waits.into_iter().map(Held::Value));
            let (taken, order) = crate::list::detach(&lists[from..to]);
            pieces.push(Held::Run(taken, order));
            from = to;
        }
        lock(&queue(this).held.commands).extend(pieces);
        register(this);
    }
    // What ran may be what another queue waits for, and what was just held
    // may be free to run already.
    release_held(false);
}

/// Adds `what()` to what the queue holds, if it holds anything (it waits
/// for a fence): whether it was added.
#[cfg(windows)]
fn hold(this: This, what: impl FnOnce() -> Held) -> bool {
    if this.is_null() {
        return false;
    }
    let mut held = lock(&queue(this).held.commands);
    if held.is_empty() {
        return false;
    }
    held.push(what());
    true
}

/// Runs what waiting queues hold as far as their fences have been reached
/// (`all`: all of it), each queue's in the order it was given. Called
/// where a fence may have moved: after a signal and after a submission (a
/// list's bottom-of-pipe write may be into a fence), never from inside
/// one.
#[cfg(windows)]
pub(crate) fn release_held(all: bool) {
    release_where(&|_| all);
}

/// How many entries each queue's line has given up so far: a queue whose
/// count is the same at two presents stood at one entry all along.
#[cfg(windows)]
static PROGRESS: std::sync::Mutex<Option<std::collections::HashMap<usize, u64>>> = std::sync::Mutex::new(None);
/// [`PROGRESS`] of the queues that held something at the last present.
#[cfg(windows)]
static AT_PRESENT: std::sync::Mutex<Option<std::collections::HashMap<usize, u64>>> = std::sync::Mutex::new(None);

#[cfg(windows)]
fn progress(q: usize) -> u64 {
    lock(&PROGRESS).as_ref().and_then(|p| p.get(&q).copied()).unwrap_or(0)
}

/// What a present runs of what queues hold ([`forces`]), on the path
/// without [`behind`]'s line. A present shows its own queue's work, so if
/// that queue (`this`) still holds some, everything held runs, as before.
/// Otherwise only the queues that have not moved since the last present:
/// a wait may reach past one present (another queue's work of the next
/// frame meets it), not past two, so a wait nothing meets still goes and
/// a title waiting for that queue's fence is not held up for good.
#[cfg(windows)]
fn release_at_present(this: This) {
    if !forces() {
        return;
    }
    let presenting = !this.is_null() && !lock(&queue(this).held.commands).is_empty();
    if presenting {
        release_held(true);
    } else {
        let before = lock(&AT_PRESENT).take().unwrap_or_default();
        let waiting: Vec<usize> = lock(&WAITING).iter().map(|(q, _)| *q).collect();
        let stuck = stuck_since(&before, &waiting, progress);
        if !stuck.is_empty() {
            static SEEN: AtomicU64 = AtomicU64::new(0);
            if SEEN.fetch_add(1, Ordering::Relaxed) < 8 {
                tracing::info!(
                    queues = stuck.len(),
                    "a present runs what queues held since the present before (their waits were not met)"
                );
            }
            release_where(&|q| stuck.contains(&q));
        }
    }
    let now = lock(&WAITING).iter().map(|&(q, _)| (q, progress(q))).collect();
    *lock(&AT_PRESENT) = Some(now);
}

/// The queues of `waiting` that also held something at the last present
/// (`before`) and have given up nothing since.
fn stuck_since(
    before: &std::collections::HashMap<usize, u64>,
    waiting: &[usize],
    progress: impl Fn(usize) -> u64,
) -> Vec<usize> {
    waiting.iter().copied().filter(|&q| before.get(&q) == Some(&progress(q))).collect()
}

/// [`release_held`], running all that queue `q` holds where `force(q)`.
#[cfg(windows)]
fn release_where(force: &dyn Fn(usize) -> bool) {
    if behind::on() {
        // What queues stand at is looked at by the thread that runs them.
        behind::wake();
        return;
    }
    // One caller at a time, so a queue's submissions keep their order.
    static RELEASING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    if lock(&WAITING).is_empty() {
        return;
    }
    let _looking = crate::timeline::span("looking at what queues hold");
    let _one = lock(&RELEASING);
    loop {
        let queues = lock(&WAITING).clone();
        let mut moved = false;
        for (q, line) in queues {
            let all = force(q);
            // The line is ours to read whatever the title does meanwhile; a
            // queue it has released is retired and is not run.
            let mut held = lock(&line.commands);
            while !line.retired.load(Ordering::Acquire) {
                match held.first() {
                    None => break,
                    Some(Held::Wait(fence, value))
                        if !all && crate::fence::completed(fence.as_this()) < *value =>
                    {
                        break;
                    }
                    Some(Held::Value(wait)) if !all && !value_met(wait) => break,
                    Some(_) => {}
                }
                *lock(&PROGRESS).get_or_insert_with(Default::default).entry(q).or_default() += 1;
                match held.remove(0) {
                    Held::Wait(..) => {}
                    Held::Value(wait) => {
                        // Passed at a present without being met: what the
                        // queue stood at.
                        if all && !value_met(&wait) {
                            static SEEN: AtomicU64 = AtomicU64::new(0);
                            if SEEN.fetch_add(1, Ordering::Relaxed) < 16 {
                                tracing::warn!(
                                    queue = format_args!("{q:#x}"),
                                    ?wait,
                                    "a wait for a memory value was not met at a present: the queue runs on"
                                );
                            }
                        }
                    }
                    Held::Run(lists, order) => {
                        #[cfg(feature = "diagnostics")]
                        crate::capture::op(q, || {
                            format!(
                                "RUN held submission of {} lists (forced {all})",
                                order.len()
                            )
                        });
                        // Diagnostics: the part behind this one stands at
                        // waits that are met already, so the two could have
                        // been one host submission (one wait for the card,
                        // each range shaders write compared once).
                        #[cfg(feature = "diagnostics")]
                        {
                            let waits = held.iter().take_while(|h| matches!(h, Held::Value(_))).count();
                            if waits > 0
                                && matches!(held.get(waits), Some(Held::Run(..)))
                                && held[..waits].iter().all(|h| matches!(h, Held::Value(w) if w.met()))
                            {
                                crate::copystat::add(crate::copystat::C::PartsTogether, 1);
                            }
                        }
                        if crate::host::late()
                            && let Some(host) = crate::host::host()
                        {
                            // Not waited for: the host keeps the lists
                            // until they are settled.
                            crate::host::two_queues::for_title(kind_of(q), 0, || host.execute_late(lists, order));
                        } else {
                            let ran = {
                                let runs: Vec<&crate::host::HostList> =
                                    order.iter().map(|&i| lists[i].host()).collect();
                                match crate::host::host() {
                                    Some(host) => {
                                        host.execute(&runs);
                                        true
                                    }
                                    None => false,
                                }
                            };
                            // They have run: their host lists are used again.
                            if ran {
                                crate::list::recycle(lists, &order);
                            }
                        }
                        if all {
                            #[cfg(feature = "diagnostics")]
                            crate::copystat::add(crate::copystat::C::Forced, 1);
                            static ONCE: AtomicBool = AtomicBool::new(false);
                            if !ONCE.swap(true, Ordering::Relaxed) {
                                tracing::warn!(
                                    "a queue still held a submission at a present: its fence was not reached"
                                );
                            }
                        }
                    }
                    // Behind what was sent to the card and not waited
                    // for, if anything was.
                    Held::Signal(fence, value) => {
                        if !crate::host::late_signal(fence.as_this(), value) {
                            crate::fence::set(fence.as_this(), value);
                        }
                    }
                }
                moved = true;
            }
            if held.is_empty() {
                drop(held);
                unregister(&line);
            }
        }
        if !moved {
            break;
        }
    }
}

/// What a present does with what queues still hold ([`forces`]), for a
/// blocking fence wait that nothing else moves (`crate::fence`). With the
/// line of [`behind`], its thread runs what queues hold; it is woken.
#[cfg(windows)]
pub(crate) fn force_held() {
    if behind::on() {
        behind::wake();
    } else if forces() {
        release_held(true);
    }
}

/// Before a submission of ours that is waited for, or a wait for flights by
/// a thread of the title's: what the title gave its queues before goes to the
/// card first ([`behind`]).
#[cfg(windows)]
pub(crate) fn before_sync() {
    if behind::on() {
        behind::drain();
    }
}

/// Whether submissions go into the line of a thread of ours ([`behind`]).
#[cfg(windows)]
pub(crate) fn line_on() -> bool {
    behind::on()
}

/// Lists in the line may have been translated ([`crate::list::thin`]).
#[cfg(windows)]
pub(crate) fn line_moved() {
    behind::wake();
}

/// This thread does work the line waits for: it does not wait for the line.
#[cfg(windows)]
pub(crate) fn no_drain_here() {
    behind::no_drain_here();
}

/// Submissions the title made that the host has not begun ([`behind`]).
#[cfg(windows)]
pub(crate) fn queued() -> u64 {
    behind::queued()
}

/// For the frame-rate line.
#[cfg(windows)]
pub(crate) fn behind_line(frames: f64) {
    census_line(frames);
    if behind::on() {
        crate::list::thin::line(frames);
        behind::line(frames);
    }
}

/// Whether each queue's submissions are counted for the frame-rate line
/// (`VICTORY_QUEUE_CENSUS=1`): how much of its work the title gives its
/// compute and copy queues, which all run on our one direct queue.
fn census() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_QUEUE_CENSUS").is_some_and(|v| v == "1"))
}

/// The queues the title submitted to, in the order it first did: address,
/// kind, then submissions and lists since the last line.
/// shortcut: a queue let go of keeps its row, and one made later at the
/// same address is counted in it.
#[cfg(windows)]
static CENSUS: std::sync::Mutex<Vec<(usize, u32, u64, u64)>> = std::sync::Mutex::new(Vec::new());

#[cfg(windows)]
fn count_submission(this: This, lists: u32) {
    let mut rows = lock(&CENSUS);
    let at = this as usize;
    match rows.iter_mut().find(|r| r.0 == at) {
        Some(row) => {
            row.2 += 1;
            row.3 += u64::from(lists);
        }
        None => rows.push((at, queue(this).kind, 1, u64::from(lists))),
    }
}

fn kind_name(kind: u32) -> String {
    match kind {
        0 => "direct".into(),
        2 => "compute".into(),
        3 => "copy".into(),
        k => format!("kind {k}"),
    }
}

#[cfg(windows)]
fn census_line(frames: f64) {
    if !census() {
        return;
    }
    let mut rows = lock(&CENSUS);
    let each: Vec<String> = rows
        .iter_mut()
        .enumerate()
        .map(|(i, r)| {
            let (submissions, lists) = (std::mem::take(&mut r.2), std::mem::take(&mut r.3));
            format!(
                "{} {i} {:.1} submissions {:.1} lists",
                kind_name(r.1),
                submissions as f64 / frames,
                lists as f64 / frames
            )
        })
        .collect();
    tracing::info!("the title's queues per frame (VICTORY_QUEUE_CENSUS=1): {}", each.join(", "));
}

/// Whether a queue may pass `wait`: memory holds the value, or, with
/// submissions sent to the card without a wait (`crate::host::late`), it
/// will once those in the air have run.
#[cfg(windows)]
fn value_met(wait: &crate::list::ValueWait) -> bool {
    wait.met() || (crate::host::late() && crate::host::late_met(wait))
}

fn queue<'a>(this: This) -> &'a Queue {
    // SAFETY: called from queue methods only.
    unsafe { &*this.cast::<Queue>() }
}

pub(crate) extern "system" fn create(
    _: This,
    desc: *const QueueDesc,
    iid: *const Iid,
    out: *mut This,
) -> HRESULT {
    // SAFETY: the title passes a description (null is tolerated).
    let Some(&desc) = (unsafe { desc.as_ref() }) else {
        return E_INVALIDARG;
    };
    tracing::debug!(?desc, "command queue");
    #[cfg(windows)]
    let kind = desc.kind;
    let queue = Box::new(Queue {
        object: if crate::device::newer() {
            Object::new(&NEWER_FUNCTIONS)
        } else {
            Object::new(&FUNCTIONS)
        },
        kind: desc.kind,
        desc,
        #[cfg(windows)]
        held: Default::default(),
    });
    let made = object::hand_out(QUEUE, queue, iid, &QUEUE_IIDS, out);
    #[cfg(windows)]
    if made == S_OK
        // SAFETY: the out pointer was written.
        && let Some(&queue_at) = unsafe { out.as_ref() }
    {
        let mut kinds = lock(&KINDS);
        kinds.retain(|k| k.0 != queue_at as usize);
        kinds.push((queue_at as usize, kind));
    }
    made
}

/// The title's queues (their addresses) and their list types, for what is
/// done with a queue's submission later, on another thread, when the
/// queue may have been let go ([`kind_of`]).
#[cfg(windows)]
static KINDS: std::sync::Mutex<Vec<(usize, u32)>> = std::sync::Mutex::new(Vec::new());

/// The list type of the title's queue at `queue`, if it is one.
#[cfg(windows)]
pub(crate) fn kind_of(queue: usize) -> Option<u32> {
    lock(&KINDS).iter().find(|k| k.0 == queue).map(|k| k.1)
}

/// The console's queue description: an engine or pipe and a queue on it
/// in place of PC's priority and node mask.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct QueueDescX {
    kind: u32,
    flags: u32,
    engine_or_pipe: u32,
    queue: u32,
}

/// Device method `CreateCommandQueueX`. The host picks engines itself, so
/// the queue is created as on PC.
pub(crate) extern "system" fn create_x(
    this: This,
    desc: *const QueueDescX,
    iid: *const Iid,
    out: *mut This,
) -> HRESULT {
    // SAFETY: the title passes a description (null is tolerated).
    let Some(&x) = (unsafe { desc.as_ref() }) else {
        return E_INVALIDARG;
    };
    if census() {
        tracing::info!(kind = %kind_name(x.kind), engine_or_pipe = x.engine_or_pipe, queue = x.queue, flags = x.flags, "the title makes a queue (all run on our one direct queue)");
    } else {
        tracing::debug!(desc = ?x, "console command queue");
    }
    let desc = QueueDesc {
        kind: x.kind,
        priority: 0,
        flags: x.flags,
        nodes: 1,
    };
    create(this, &desc, iid, out)
}

extern "system" fn query(this: This, iid: *const Iid, out: *mut This) -> HRESULT {
    object::answer(
        QUEUE,
        iid,
        object::is(iid, &QUEUE_IIDS).then_some(this),
        out,
    )
}
extern "system" fn release(this: This) -> u32 {
    // The last release drops the queue, and [`Queue`]'s drop retires its
    // line and takes it off the list.
    let left = object::release_boxed::<Queue>(this);
    #[cfg(windows)]
    if left == 0 {
        lock(&KINDS).retain(|k| k.0 != this as usize);
    }
    left
}

/// Runs the lists' host lists and waits for them (decision 0007). A queue
/// that waits for a fence keeps them until the fence is reached.
extern "system" fn execute(this: This, count: u32, lists: *const This) {
    if lists.is_null() {
        return;
    }
    let _called = crate::timeline::span("the title's ExecuteCommandLists");
    #[cfg(windows)]
    if census() && !this.is_null() {
        count_submission(this, count);
    }
    #[cfg(all(windows, feature = "diagnostics"))]
    crate::timeline::title_thread();
    #[cfg(windows)]
    if let Some(host) = crate::host::host() {
        // SAFETY: the title passes `count` lists.
        let lists = unsafe { std::slice::from_raw_parts(lists, count as usize) };
        crate::list::check_put(lists, "ExecuteCommandLists");
        if behind::on() && !this.is_null() {
            behind::submit(this, lists);
            return;
        }
        if cuts() && !this.is_null() {
            submit_cut(this, lists);
            return;
        }
        if waits() && split() && !this.is_null() {
            submit_split(this, lists);
            return;
        }
        // A list that waits for a memory value not there yet: the queue
        // holds the submission, as it does behind a fence.
        if waits() && !this.is_null() {
            let unmet = crate::list::unmet_waits(lists);
            if !unmet.is_empty() {
                static SEEN: AtomicU64 = AtomicU64::new(0);
                if SEEN.fetch_add(1, Ordering::Relaxed) < 8 {
                    tracing::info!(kind = queue(this).kind, ?unmet, "a submission is held for a memory value");
                }
                lock(&queue(this).held.commands).extend(unmet.into_iter().map(Held::Value));
                register(this);
            }
        }
        let kept = hold(this, || {
            let (taken, order) = crate::list::detach(lists);
            Held::Run(taken, order)
        });
        // Diagnostics: the order submissions are made in, next to the
        // commands of the frame's `ops` file (which are in recording order).
        #[cfg(feature = "diagnostics")]
        crate::capture::op(this as usize, || {
            let kind = (!this.is_null()).then(|| queue(this).kind);
            // The lists as the frame's other lines name them (their host sides).
            let named: Vec<String> = lists
                .iter()
                .map(|&l| match crate::list::host_list(l) {
                    Some(h) => format!("{:#x}", std::ptr::from_ref(h) as usize),
                    None => format!("title {l:?}"),
                })
                .collect();
            format!("SUBMIT queue kind {kind:?} held {kept} lists {named:?}")
        });
        if kept {
            return;
        }
        let host_lists: Vec<_> = lists
            .iter()
            .filter_map(|&l| crate::list::host_list(l))
            .collect();
        host.execute(&host_lists);
        crate::list::tables_done(lists);
        // What the lists wrote at the bottom of the pipe may be a fence
        // another queue waits for.
        release_held(false);
        return;
    }
    let _ = this;
    static ONCE: AtomicBool = AtomicBool::new(false);
    if !ONCE.swap(true, Ordering::Relaxed) {
        tracing::warn!(count, "command lists submitted; no host GPU runs them");
    }
}

/// The start of a present plane: frame token, then the plane's resources.
#[repr(C)]
pub(crate) struct Plane {
    token: u64,
    count: u32,
    resources: *const This,
}
/// Retail PresentX adds source-rectangle and destination pointers, a color
/// space and seven option words after the common prefix. Older callers pass
/// only the prefix for single-plane presents.
#[cfg(windows)]
#[repr(C)]
struct RetailPlane {
    prefix: Plane,
    source_rects: *const (),
    destination: *const (),
    color_space: u32,
    options: [u32; 7],
}
#[cfg(windows)]
const _: () = assert!(size_of::<RetailPlane>() == 72);

/// Where plane `index` of a retail PresentX is shown: its first source
/// rectangle (`pSrcViewRects`, a `D3D12_RECT` per resource) and its place
/// (`pDestPlacementBase`, fractions of the screen). Only values that make
/// sense are kept: a source inside the plane's texture, a place inside the
/// screen, each with an area; else that part is the whole (as before, and
/// what a caller passing only the prefix gets for what follows it).
#[cfg(windows)]
fn placement(parameters: *const Plane, index: usize, texture: This) -> crate::compose::Placement {
    let mut whole = crate::compose::Placement::WHOLE;
    let at = parameters.cast::<RetailPlane>().wrapping_add(index).cast::<u8>();
    let mut bytes = [0; size_of::<RetailPlane>()];
    if parameters.is_null() || !crate::host::read_into(at, &mut bytes) {
        return whole;
    }
    // SAFETY: the bytes of a `RetailPlane`, copied.
    let plane = unsafe { bytes.as_ptr().cast::<RetailPlane>().read_unaligned() };
    let size = crate::resource::host_resource(texture).map(|t| {
        // SAFETY: a live host resource.
        let d = unsafe { t.GetDesc() };
        (d.Width, d.Height)
    });
    if !plane.source_rects.is_null()
        && let Some((width, height)) = size
    {
        let mut rect = [0; 16];
        if crate::host::read_into(plane.source_rects.cast(), &mut rect) {
            let r: [i32; 4] = std::array::from_fn(|i| i32::from_ne_bytes(rect[i * 4..i * 4 + 4].try_into().unwrap()));
            whole.source = source_rect(r, width, height);
        }
    }
    if !plane.destination.is_null() {
        let mut rect = [0; 16];
        if crate::host::read_into(plane.destination.cast(), &mut rect) {
            let r: [f32; 4] = std::array::from_fn(|i| f32::from_ne_bytes(rect[i * 4..i * 4 + 4].try_into().unwrap()));
            whole.dest = dest_rect(r);
        }
    }
    whole
}

/// A source rectangle (left, top, right, bottom) inside a `width` by
/// `height` texture, with an area.
fn source_rect([l, t, r, b]: [i32; 4], width: u64, height: u32) -> Option<[i32; 4]> {
    let inside = 0 <= l && l < r && i64::from(r) <= width as i64 && 0 <= t && t < b && b as u32 <= height;
    inside.then_some([l, t, r, b])
}

/// A place on the screen (fractions: left, top, right, bottom) inside it,
/// with an area.
fn dest_rect([l, t, r, b]: [f32; 4]) -> Option<[f32; 4]> {
    let unit = |v: f32| (0.0..=1.0).contains(&v);
    let inside = [l, t, r, b].into_iter().all(unit) && l < r && t < b;
    inside.then_some([l, t, r, b])
}

#[cfg(windows)]
fn overlay_resource(parameters: *const Plane) -> Option<This> {
    // Read only the second prefix at the 72-byte retail PresentX stride. A
    // caller using a different layout can still present its base plane safely.
    let second = parameters.cast::<RetailPlane>().wrapping_add(1).cast::<u8>();
    let mut prefix = [0; size_of::<Plane>()];
    if !crate::host::read_into(second, &mut prefix) {
        return None;
    }
    // SAFETY: the prefix has the C layout above and its bytes were copied.
    let plane = unsafe { prefix.as_ptr().cast::<Plane>().read_unaligned() };
    let mut pointer = [0; size_of::<This>()];
    if plane.count == 0
        || plane.resources.is_null()
        || !crate::host::read_into(plane.resources.cast(), &mut pointer)
    {
        return None;
    }
    let resource = usize::from_ne_bytes(pointer) as This;
    crate::resource::is_resource(resource).then_some(resource)
}
/// Submission tagged with the frame it belongs to `(count, lists, frame
/// token, flags)`; frames are paced elsewhere, so it runs as a plain one.
extern "system" fn execute_x(this: This, count: u32, lists: *const This, _token: u64, _flags: u32) {
    execute(this, count, lists);
}
/// Signal with sync settings for the top and bottom of the pipe; our
/// submissions are complete when they return, so it signals at once.
extern "system" fn signal2_x(
    this: This,
    fence: This,
    value: u64,
    _bottom: *const u8,
    _top: *const u8,
) -> HRESULT {
    signal(this, fence, value)
}
/// Markers and events only matter to profilers.
extern "system" fn marker(_: This) {}
extern "system" fn signal(this: This, fence: This, value: u64) -> HRESULT {
    if fence.is_null() {
        return E_INVALIDARG;
    }
    let _called = crate::timeline::span("the title's queue Signal");
    #[cfg(windows)]
    if behind::on() && !this.is_null() {
        behind::signal(this, fence, value);
        return S_OK;
    }
    // A queue that waits signals after what it holds.
    #[cfg(windows)]
    if hold(this, || Held::Signal(crate::fence::FenceRef::retain(fence), value)) {
        return S_OK;
    }
    // Behind the submissions sent to the card and not waited for: the
    // fence is set when they are settled.
    #[cfg(windows)]
    if crate::host::late_signal(fence, value) {
        return S_OK;
    }
    let _ = this;
    crate::fence::signal(fence, value)
}

/// `WaitX(fence, value, top_of_pipe)` (0x128 in newer queues): [`wait`]
/// with sync parameters that only narrow what has to wait; waiting
/// for all of it is the stricter and still correct reading.
extern "system" fn wait_x(this: This, fence: This, value: u64, _top_of_pipe: *const ()) -> HRESULT {
    wait(this, fence, value)
}

/// From here on the queue runs nothing it is given until `fence` reaches
/// `value`: how the console orders work between queues (the title's
/// compute queue waits for the depth the graphics queue draws). Our
/// submissions run when they are made, so a wait for a value already
/// reached is nothing; otherwise what the queue is given next is held
/// ([`Held`]) until a signal or a list's bottom-of-pipe write gets the
/// fence there.
extern "system" fn wait(this: This, fence: This, value: u64) -> HRESULT {
    if fence.is_null() {
        return E_INVALIDARG;
    }
    let _called = crate::timeline::span("the title's queue Wait");
    #[cfg(windows)]
    if !this.is_null() {
        let now = crate::fence::completed(fence);
        // Whether the title uses this at all (the first calls).
        {
            static CALLS: AtomicU64 = AtomicU64::new(0);
            if CALLS.fetch_add(1, Ordering::Relaxed) < 8 {
                tracing::info!(kind = queue(this).kind, now, value, "a queue is told to wait for a fence");
            }
        }
        #[cfg(feature = "diagnostics")]
        crate::capture::op(this as usize, || format!("WAIT queue kind {} for fence {fence:?} value {value} (now {now})", queue(this).kind));
        if behind::on() && waits() {
            behind::wait(this, fence, value);
            return S_OK;
        }
        let behind = {
            let mut held = lock(&queue(this).held.commands);
            let behind = !held.is_empty() || now < value;
            if behind && waits() {
                held.push(Held::Wait(crate::fence::FenceRef::retain(fence), value));
            }
            behind
        };
        if behind {
            static SEEN: AtomicU64 = AtomicU64::new(0);
            if SEEN.fetch_add(1, Ordering::Relaxed) < 8 {
                tracing::info!(
                    kind = queue(this).kind,
                    now,
                    value,
                    held = waits(),
                    "a queue waits for a fence not reached yet"
                );
            }
        }
        if behind && waits() {
            register(this);
            // The fence may have got there meanwhile.
            release_held(false);
        }
    }
    let _ = (this, value);
    S_OK
}
/// Ticks per second of GPU timestamps (see [`Written::GpuTimestamp`]).
extern "system" fn timestamp_frequency(_: This, out: *mut u64) -> HRESULT {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null.
    unsafe { out.write(TIMESTAMP_FREQUENCY) };
    S_OK
}
const TIMESTAMP_FREQUENCY: u64 = 100_000_000;

/// The GPU clock: [`TIMESTAMP_FREQUENCY`] ticks per second since its first
/// reading.
fn gpu_clock() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let elapsed = START.get_or_init(std::time::Instant::now).elapsed();
    (elapsed.as_nanos() / (1_000_000_000 / u128::from(TIMESTAMP_FREQUENCY))) as u64
}

/// `GetClockCalibration(gpu, cpu)`: the GPU clock and the CPU's performance
/// counter, read together (the GPU's work runs on the CPU's timeline).
extern "system" fn clock_calibration(_: This, gpu: *mut u64, cpu: *mut u64) -> HRESULT {
    if gpu.is_null() || cpu.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: both checked non-null.
    unsafe {
        gpu.write(gpu_clock());
        cpu.write(system_timestamp());
    }
    S_OK
}

/// `SuspendX(flags)`, which a title calls when the system suspends it:
/// what it gave the queues goes to the card and what was sent there is
/// settled, as before a fence wait, so nothing of it is left in flight.
extern "system" fn suspend_x(_: This, flags: u32) -> HRESULT {
    tracing::info!(flags, "the title suspends a queue");
    #[cfg(windows)]
    {
        before_sync();
        if crate::host::late() {
            crate::host::settle_for_fence();
        }
        release_held(false);
    }
    S_OK
}

/// `ResumeX()`: the queue takes work again; it never stopped taking it.
extern "system" fn resume_x(_: This) -> HRESULT {
    tracing::info!("the title resumes a queue");
    S_OK
}

/// What a list's bottom-of-pipe write stores when the list has run.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Written {
    Value(u64),
    #[cfg(windows)]
    OcclusionFallback(u64),
    #[cfg(windows)]
    InvalidateOcclusion,
    /// Address in the originating host list's retained readback buffer.
    #[cfg(windows)]
    PublishOcclusion { address: usize, kind: u32 },
    #[cfg(windows)]
    ResolveOcclusion { slot: usize, kind: u32, visible: u64 },
    /// The GPU clock: [`TIMESTAMP_FREQUENCY`] ticks per second since the
    /// process started (our GPU work is done on the CPU's timeline).
    GpuTimestamp,
    /// The CPU's performance counter.
    SystemTimestamp,
    /// The bytes title memory holds at this address then (a buffer copy put
    /// behind the list, `crate::host::place::late_size_copy`).
    From(u64),
}

impl Written {
    /// Stores the low `bytes` (4 or 8) of the value at `at` (for
    /// [`Written::From`], `bytes` bytes from there).
    pub(crate) fn write(self, at: *mut u8, bytes: usize) {
        let value = match self {
            Written::From(src) => {
                // As a copy at submission is done (`Step::Copy`): pages that
                // are not there are skipped, written pages are told.
                #[cfg(windows)]
                crate::host::copy_mapped(at, src as *const u8, bytes, true);
                // SAFETY: without a host GPU nothing else maps title memory;
                // both ranges were checked against their buffers when recorded.
                #[cfg(not(windows))]
                unsafe {
                    std::ptr::copy(src as *const u8, at, bytes)
                };
                return;
            }
            Written::Value(v) => v,
            #[cfg(windows)]
            Written::OcclusionFallback(v) => {
                crate::query::note_result(false);
                v
            }
            #[cfg(windows)]
            Written::InvalidateOcclusion => {
                // SAFETY: this list retains the slot until its completion writes run.
                unsafe { &*at.cast::<crate::query::Slot>() }.invalidate();
                return;
            }
            #[cfg(windows)]
            Written::PublishOcclusion { address, kind } => {
                let healthy = crate::host::host_made().is_some_and(|host| {
                    // SAFETY: read-only status query on our live device.
                    unsafe { host.device.GetDeviceRemovedReason() }.is_ok()
                });
                if healthy {
                    // SAFETY: the submission has completed and its list owns the mapped slot.
                    let value = unsafe { (address as *const u64).read() };
                    // SAFETY: the list retains the result slot through completion as well.
                    unsafe { &*at.cast::<crate::query::Slot>() }.publish(kind, value);
                }
                return;
            }
            #[cfg(windows)]
            Written::ResolveOcclusion { slot, kind, visible } => {
                // SAFETY: the resolving list retains the slot through completion.
                let measured = unsafe { &*(slot as *const crate::query::Slot) }.result(kind);
                crate::query::note_result(measured.is_some());
                measured.unwrap_or(visible)
            }
            Written::GpuTimestamp => {
                let now = gpu_clock();
                #[cfg(all(windows, feature = "diagnostics"))]
                crate::host::spans::stamped(at as usize, now);
                as_loaded(now, at as usize, gpu_load())
            }
            Written::SystemTimestamp => system_timestamp(),
        };
        #[cfg(all(windows, feature = "diagnostics"))]
        crate::timeline::told("written when its list had run", at as usize, value);
        // SAFETY: the title names writable GPU memory (unified with ours).
        unsafe {
            if bytes == 4 {
                at.cast::<u32>().write_unaligned(value as u32);
            } else {
                at.cast::<u64>().write_unaligned(value);
            }
            #[cfg(windows)]
            windows_sys::Win32::System::Threading::WakeByAddressAll(at.cast());
        }
        // A fence's value: the events waiting for it are set.
        crate::fence::written(at as usize, bytes);
    }
}

/// What the title's GPU time is made to look like, in ticks
/// (`VICTORY_GPU_LOAD_MS`; unset: as it is).
///
/// The title asks for four GPU timestamps a frame, in pairs of 16 bytes, the
/// start in the second eight and the end in the first. All of them are written
/// when the frame's last submissions land, within microseconds, so every pair
/// says the card did nothing.
fn gpu_load() -> u64 {
    static LOAD: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *LOAD.get_or_init(|| {
        let ms = std::env::var("VICTORY_GPU_LOAD_MS").ok().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(0);
        ms * (TIMESTAMP_FREQUENCY / 1000)
    })
}

/// The timestamp written at `at` when the clock says `now`, if a pair's start
/// is to lie `load` ticks before its end.
fn as_loaded(now: u64, at: usize, load: u64) -> u64 {
    if at & 8 != 0 {
        now.saturating_sub(load).max(1)
    } else {
        now
    }
}

fn system_timestamp() -> u64 {
    #[cfg(windows)]
    {
        let mut count = 0;
        // SAFETY: a valid out pointer.
        unsafe { windows_sys::Win32::System::Performance::QueryPerformanceCounter(&mut count) };
        count as u64
    }
    #[cfg(not(windows))]
    0
}

/// Frames presented so far.
static FRAMES: AtomicU64 = AtomicU64::new(0);

/// Frames presented so far (also for `crate::host::awake`, in every build).
pub(crate) fn presented() -> u64 {
    FRAMES.load(Ordering::Relaxed)
}

/// The frame a list recorded now will be presented with. Used to lease movie
/// frame generation off in presents, not wall-clock milliseconds.
pub(crate) fn frame_count() -> u64 {
    FRAMES.load(Ordering::Relaxed)
}

/// Shows the first plane's first resource in our window, the second plane's
/// over it, each from its source rectangle into its place on the screen.
///
/// shortcut: two planes at most, one resource (view) of each, linear
/// filtering whatever the plane's scale filter, and no colour-space
/// conversion between planes.
extern "system" fn present(
    this: This,
    planes: u32,
    plane_parameters: *const Plane,
    _parameters: *const u8,
) -> HRESULT {
    #[cfg(not(windows))]
    let _ = this;
    #[cfg(all(windows, feature = "diagnostics"))]
    crate::copystat::present_begins();
    let called = crate::timeline::span("the title's Present");
    #[cfg(all(windows, feature = "diagnostics"))]
    crate::timeline::title_thread();
    // Submissions sent to the card and not waited for are settled first,
    // and what that frees runs in its own order, before anything is forced.
    #[cfg(windows)]
    if behind::on() {
        // The present goes into the line of what the queues were given.
    } else if crate::host::late() && !crate::host::late_free_present() {
        crate::host::settle_for_present();
        release_held(false);
        crate::host::settle_for_present();
    } else if crate::host::late() {
        // The present is sent ahead too: what waits for a value a flight
        // will write runs behind that flight, and nothing is settled here.
        release_held(false);
    }
    // What the present needs runs now, whatever its fence; another queue's
    // wait is kept across one present ([`release_at_present`]).
    // shortcut: with [`behind`]'s line a present still comes behind all
    // that was given before it, on every queue.
    #[cfg(windows)]
    if !behind::on() {
        release_at_present(this);
    }
    let frame = FRAMES.fetch_add(1, Ordering::Relaxed) + 1;
    #[cfg(windows)]
    crate::texture::ahead::presented();
    #[cfg(all(windows, feature = "diagnostics"))]
    crate::capture::poll_request(frame);
    #[cfg(windows)]
    crate::world_frame(crate::draw::drawn());
    #[cfg(all(windows, feature = "diagnostics"))]
    planes_seen(frame, planes, plane_parameters);
    if frame.is_power_of_two() {
        let (draws, dispatches) = crate::list::take_counts();
        #[cfg(windows)]
        let (drawn, dispatched) = {
            static DRAWN: AtomicU64 = AtomicU64::new(0);
            static DISPATCHED: AtomicU64 = AtomicU64::new(0);
            let since = |last: &AtomicU64, now: u64| now - last.swap(now, Ordering::Relaxed);
            (
                since(&DRAWN, crate::draw::drawn()),
                since(&DISPATCHED, crate::draw::dispatched()),
            )
        };
        #[cfg(not(windows))]
        let (drawn, dispatched) = (0, 0);
        tracing::info!(
            frame,
            draws,
            drawn,
            dispatches,
            dispatched,
            "frame presented (since the last line: draws and dispatches, and those run on the host)"
        );
        #[cfg(windows)]
        if frame >= 256 {
            let (hits, misses) = crate::shader_cache::counts();
            tracing::info!(hits, misses, "shaders from the cache and translated so far");
            // `VICTORY_EARLY_DEPTH`: what became of the console's early depth
            // test in the pixel programs translated so far.
            let [given, off, exports] = victory_shader::emit::early_depth_counts();
            if given + off + exports > 0 {
                tracing::info!(
                    given,
                    off,
                    exports,
                    "pixel programs translated so far whose console code tests depth before them: given the host's early test (VICTORY_EARLY_DEPTH=1), left with the late test (switch off), left with it as they write depth, stencil or coverage"
                );
            }
        }
    }
    #[cfg(all(windows, feature = "diagnostics"))]
    {
        crate::capture::frame_drew(frame, crate::draw::drawn());
        if crate::capture::listed(frame) {
            before_sync();
            crate::capture::dump_targets(frame);
        }
    }
    #[cfg(windows)]
    if behind::on() && !this.is_null() {
        const COPY_SOURCE: u32 = 0x800;
        let base_res = if planes > 0
            // SAFETY: the title passes `planes` plane descriptions.
            && let Some(plane) = unsafe { plane_parameters.as_ref() }
            && plane.count > 0
            && !plane.resources.is_null()
        {
            // SAFETY: the plane lists `count` resources.
            Some(unsafe { *plane.resources })
        } else {
            None
        };
        let take_copy = |resource: This| {
            crate::resource::host_copy(resource).map(|copy| {
                let state = crate::resource::host_transition(resource, COPY_SOURCE).map_or(COPY_SOURCE, |(_, before)| before);
                crate::resource::host_transition(resource, state);
                // (Lists not translated yet leave it in no state yet: the
                // one it is in when its turn in the line comes.)
                let state = if crate::list::thin::wanted() { u32::MAX } else { state };
                (resource as usize, copy, state)
            })
        };
        let texture = base_res.and_then(take_copy);
        let over_res = (planes > 1 && !plane_parameters.is_null())
            .then(|| overlay_resource(plane_parameters))
            .flatten()
            .filter(|&over_res| base_res != Some(over_res));
        let overlay = over_res.and_then(take_copy);
        let resource = texture.as_ref().map_or(0, |t| t.0);
        // The movie class belongs to this title frame. Decide it here, before
        // the async line can separate the present from the plane upload that
        // caused it, and carry the answer with the present.
        let video = crate::streamline::take_movie_plane(frame);
        let placement = base_res.map_or([crate::compose::Placement::WHOLE; 2], |base| {
            placements(plane_parameters, base, over_res.filter(|_| overlay.is_some()))
        });
        behind::present(
            this,
            texture.map(|(_, copy, state)| (copy, state)),
            overlay.map(|(_, copy, state)| (copy, state)),
            Shown { frame, resource, video, placement },
        );
        called.end();
        #[cfg(feature = "diagnostics")]
        frame_ends();
        #[cfg(all(feature = "ab", not(feature = "diagnostics")))]
        ab_frame_ends();
        return S_OK;
    }
    #[cfg(windows)]
    if planes > 0
        // SAFETY: the title passes `planes` plane descriptions.
        && let Some(plane) = unsafe { plane_parameters.as_ref() }
        && plane.count > 0
        && !plane.resources.is_null()
        // SAFETY: the plane lists `count` resources.
        && let resource = unsafe { *plane.resources }
        && let Some(texture) = crate::resource::host_resource(resource)
        && let Some(host) = crate::host::host()
    {
        const COPY_SOURCE: u32 = 0x800;
        let state = crate::resource::host_transition(resource, COPY_SOURCE)
            .map_or(COPY_SOURCE, |(_, before)| before);
        let overlay = (planes > 1)
            .then(|| overlay_resource(plane_parameters))
            .flatten()
            .filter(|&over_res| over_res != resource)
            .and_then(|over_res| {
                crate::resource::host_resource(over_res).map(|over_tex| {
                    let over_state = crate::resource::host_transition(over_res, COPY_SOURCE)
                        .map_or(COPY_SOURCE, |(_, before)| before);
                    (over_res, over_tex, over_state)
                })
            });
        let video = crate::streamline::take_movie_plane(frame);
        let placement = placements(plane_parameters, resource, overlay.as_ref().map(|(over_res, ..)| *over_res));
        show_planes(
            texture,
            state,
            overlay.as_ref().map(|(_, tex, st)| (*tex, *st)),
            Shown { frame, resource: resource as usize, video, placement },
        );
        crate::resource::host_transition(resource, state);
        if let Some((over_res, _, over_state)) = overlay {
            crate::resource::host_transition(over_res, over_state);
        }
        let _ = host;
    }
    #[cfg(not(windows))]
    let _ = (planes, plane_parameters);
    called.end();
    #[cfg(all(windows, feature = "diagnostics"))]
    frame_ends();
    #[cfg(all(windows, feature = "ab", not(feature = "diagnostics")))]
    ab_frame_ends();
    S_OK
}

/// In a build with `ab` and without diagnostics, the A/B
/// phases move on at the title's presents as [`frame_ends`] does.
#[cfg(all(windows, feature = "ab", not(feature = "diagnostics")))]
fn ab_frame_ends() {
    crate::ab::presented(|switch, was, will| {
        if switch == "VICTORY_ASYNC_SUBMIT" && was && !will {
            behind::leave();
        }
    });
}

/// Diagnostics: logs the planes a present passes each time their number
/// changes (only the first plane's first resource is shown): each
/// description's 72 bytes (the retail plane: token, count, resources, then
/// rectangles, color space and options), and the size and format of each
/// plane's first resource where its count is 1 to 8.
#[cfg(all(windows, feature = "diagnostics"))]
fn planes_seen(frame: u64, planes: u32, at: *const Plane) {
    static LAST: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(u32::MAX);
    if LAST.swap(planes, Ordering::Relaxed) == planes || at.is_null() || planes == 0 {
        return;
    }
    let n = planes.min(4) as usize;
    // SAFETY: the title passes `planes` descriptions of 72 bytes each.
    let raw = unsafe { std::slice::from_raw_parts(at.cast::<u64>(), n * 9) };
    let words: Vec<String> = raw.iter().map(|w| format!("{w:x}")).collect();
    let mut seen = Vec::new();
    for i in 0..n {
        let (count, resources) = (raw[i * 9 + 1] as u32, raw[i * 9 + 2] as *const This);
        if !(1..=8).contains(&count) || resources.is_null() || !resources.is_aligned() {
            seen.push(format!("plane {i}: not read"));
            continue;
        }
        // SAFETY: the plane lists `count` resources.
        let first = unsafe { *resources };
        seen.push(match crate::resource::host_resource(first) {
            // SAFETY: a live host resource.
            Some(r) => {
                let d = unsafe { r.GetDesc() };
                format!("plane {i}: {count} resources, the first {}x{} format {}", d.Width, d.Height, d.Format.0)
            }
            None => format!("plane {i}: {count} resources, the first not on the host"),
        });
    }
    tracing::info!(frame, planes, raw = words.join(" "), seen = seen.join("; "), "the title's present passes another number of planes (only the first plane's first resource is shown)");
}

/// Diagnostics: the title's present is over.
#[cfg(all(windows, feature = "diagnostics"))]
fn frame_ends() {
    crate::timeline::presented();
    crate::faultbook::frame();
    crate::ab::presented(|switch, was, will| {
        if switch == "VICTORY_ASYNC_SUBMIT" && was && !will {
            behind::leave();
        }
    });
}

/// The frame a present shows, the title's resource it shows, and whether
/// that frame was classed as a movie at the title's Present.
#[cfg(windows)]
#[derive(Clone, Copy)]
struct Shown {
    frame: u64,
    resource: usize,
    video: bool,
    /// Where the base plane and the overlay are shown.
    placement: [crate::compose::Placement; 2],
}

/// Where the base plane (`base`) and the overlay (`overlay`) of a present
/// are shown.
#[cfg(windows)]
fn placements(parameters: *const Plane, base: This, overlay: Option<This>) -> [crate::compose::Placement; 2] {
    [
        placement(parameters, 0, base),
        overlay.map_or(crate::compose::Placement::WHOLE, |o| placement(parameters, 1, o)),
    ]
}

/// Shows `texture` (with optional `overlay` plane blended over it) in our window.
#[cfg(windows)]
fn show_planes(
    texture: &windows::Win32::Graphics::Direct3D12::ID3D12Resource,
    state: u32,
    overlay: Option<(&windows::Win32::Graphics::Direct3D12::ID3D12Resource, u32)>,
    what: Shown,
) {
    let Some(host) = crate::host::host() else {
        return;
    };
    if held(what.frame) {
        return;
    }
    let shown = host.present_placed(texture, state, overlay, what.placement, what.frame, what.video);
    #[cfg(feature = "diagnostics")]
    blinks(what.frame, what.resource as This, state, shown);
    #[cfg(not(feature = "diagnostics"))]
    let _ = (shown, what.resource);
}

/// Whether frame `frame` is not shown, so the last frame shown stays on
/// screen: draws were dropped since then (their pipelines not made yet) and
/// that frame had none. On a library that lacks the title's pipelines such
/// frames came out black. At most
/// `VICTORY_HOLD_DROPPED_MS` (2 s) of frames in a row are held; after that
/// they are shown with what they have, as before, until a whole one comes.
/// A run that drops no draw shows every frame as before.
/// Counted since the last frame shown, not per frame: with `VICTORY_THIN`
/// the next frame's lists can be translated before this one is shown, so
/// their drops may hold a whole frame, but a frame with drops is never
/// taken for a whole one. A dispatch the title runs once stays dropped
/// (`VICTORY_PIPELINE_COMPUTE_WAIT`). `VICTORY_HOLD_DROPPED=1`: on.
#[cfg(windows)]
fn held(frame: u64) -> bool {
    use std::time::{Duration, Instant};
    static MOST: std::sync::OnceLock<Option<Duration>> = std::sync::OnceLock::new();
    let most = *MOST.get_or_init(|| {
        std::env::var_os("VICTORY_HOLD_DROPPED").is_some_and(|v| v == "1").then(|| {
            let millis = std::env::var("VICTORY_HOLD_DROPPED_MS").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(2_000);
            tracing::info!(millis, "frames with dropped draws are held after a whole one");
            Duration::from_millis(millis)
        })
    });
    let Some(most) = most else {
        return false;
    };
    // Drops counted so far, whether the last frame shown had none, and
    // when the frames held in a row began and how many.
    static LAST: std::sync::Mutex<(u64, bool, Option<(Instant, u64)>)> = std::sync::Mutex::new((0, false, None));
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let all = crate::draw::dropped_all();
    let dropped = all - last.0;
    last.0 = all;
    if dropped == 0 || !last.1 {
        if let Some((began, frames)) = last.2.take() {
            tracing::info!(frame, frames, ms = began.elapsed().as_millis() as u64, whole = dropped == 0, "frames with dropped draws held");
        }
        last.1 = dropped == 0;
        return false;
    }
    let (began, frames) = last.2.get_or_insert((Instant::now(), 0));
    if began.elapsed() < most {
        *frames += 1;
        return true;
    }
    tracing::info!(frame, frames = *frames, ms = began.elapsed().as_millis() as u64, "frames with dropped draws held to the limit; shown again as they are");
    last.2 = None;
    last.1 = false;
    false
}

/// Diagnostics: logs a presented frame that is black after one that was
/// not, with what was presented and how many draws ran since.
#[cfg(all(windows, feature = "diagnostics"))]
fn blinks(frame: u64, resource: This, state: u32, shown: Option<bool>) {
    static LAST: std::sync::Mutex<(bool, u64, u64)> = std::sync::Mutex::new((false, 0, 0));
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let drawn = crate::draw::drawn();
    let black = shown.unwrap_or(false);
    let draws = crate::draw::take_frame();
    if black && !last.0 {
        last.2 += 1;
        tracing::warn!(
            frame,
            resource = ?resource,
            state = format_args!("{state:#x}"),
            draws = drawn - last.1,
            copied = shown.is_some(),
            black_frames = last.2,
            levels = ?crate::capture::recent_levels(),
            "a black frame after a frame that was not"
        );
        for d in draws {
            tracing::warn!("black frame {frame}: {d}");
        }
        AFTER.store(frame + 6, Ordering::Relaxed);
    }
    // Six frames on: the levels around it (a fade or a single drop).
    static AFTER: AtomicU64 = AtomicU64::new(0);
    if AFTER.load(Ordering::Relaxed) == frame {
        tracing::warn!(frame, levels = ?crate::capture::recent_levels(), "levels after the black frame");
    }
    *last = (black, drawn, last.2);
}

/// A run of destination pages: how they are mapped (0 pool pages from
/// `start` on, 1 pool page `start` each, 2 unmapped, 3 left as they are)
/// and how many.
#[repr(C)]
pub(crate) struct PageRange {
    kind: u32,
    start: u32,
    count: u32,
}

/// The ranges mapped from a destination address on.
#[repr(C)]
pub(crate) struct PageBatch {
    destination: u64,
    count: u32,
    ranges: *const PageRange,
}

/// Bytes per mapped page.
const PAGE: u64 = 64 << 10;

/// Contiguous `(address, bytes)` spans of `ranges` from `destination` on that
/// change page mappings (`kind <= 2`), leaving out ranges left as they are
/// (`kind == 3`).
#[cfg_attr(not(windows), allow(dead_code))]
fn remapped_spans(destination: u64, ranges: &[PageRange]) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    let mut at = destination;
    for r in ranges {
        let len = u64::from(r.count) * PAGE;
        if r.kind <= 2 && len > 0 {
            match out.last_mut() {
                Some((start, slen)) if start.saturating_add(*slen) == at => {
                    *slen = slen.saturating_add(len);
                }
                _ => out.push((at, len)),
            }
        }
        at = at.saturating_add(len);
    }
    out
}

/// Whether what the queues' line holds and is free to run is run from the
/// caller's thread before each of the title's page-mapping copies
/// (`VICTORY_REMAP_SYNC=1`; off). Without it, a submission the title made
/// just before such a copy may still stand in the line ([`behind`], with
/// `VICTORY_ASYNC_SUBMIT=1` or `VICTORY_THIN=1`) when the pages are mapped.
///
/// Ported from Steenax6/VIctory-NVID 9e7edae, df2c40c and b63c115, where it
/// was a stop-gap for a day for the host device lost at the open world's
/// entry, where the title maps pages by the thousand (removal reason: hung):
/// 34 of 115 entries lost without it, 1 of about 65 with it. Why it helped is
/// not known. It is not the order of the reads and the remap: with the line
/// run behind the remap none of 13 entries was lost, and with the
/// submissions that stood reading the pages mapped before by their physical
/// place 4 of 18 were. What the forms that held had in common is that the
/// caller does not go on until the line is empty. That fork turned it off
/// again for what it costs where the player moves and the title maps pages
/// nearly every frame: 41 ms a frame of the title's two streaming threads
/// stood in it, single calls up to 345 ms, more with list calls only written
/// down (`crate::list::thin`: the line waits for the translation too). Since
/// its texture slots show a new texture only once the texture's upload has
/// run on the card (here `crate::descriptor::host::show_after` and
/// `show_new_later`), 16 entries without it lost none (no proof: the rate
/// was low). If the device is lost at the world's entry, this switch is the
/// first thing to turn on.
///
/// That fork, after the line, also lands the flights in the air whose
/// shaders may write the pages before it maps them, and every count above
/// was taken with that. Here too ([`crate::host::land_before_remap`], from
/// Steenax6/VIctory-NVID 20315a5), with or without this switch, unless
/// `VICTORY_LAND_BEFORE_REMAP=0`: so what the line sends here lands before
/// the remap if its shaders may write the pages. Neither is run in the game
/// here; what the switch does here is not measured.
#[cfg(windows)]
fn remap_sync() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_REMAP_SYNC").is_some_and(|v| v == "1"))
}

/// `CopyPageMappingsBatchX(count, batches, pool, pool pages, flags)`: maps
/// pages of a pool (memory the title mapped physical pages into) at the
/// batches' addresses. The title streams textures into pool pages
/// and maps them into its tiled heap this way (title+0xf2c470, ranges of
/// one constant page or of unmapped pages). Done at once, once the flights
/// sent ahead whose shaders may write the pages have landed
/// ([`crate::host::land_before_remap`]): every earlier submission has run,
/// but for those that stand in the queues' line ([`remap_sync`] runs them
/// first).
/// shortcut: a submission a queue still holds behind a wait that is not
/// met runs after the remap, where the console runs it before when it was
/// sent first (fxceless/victory-fork #1131).
extern "system" fn copy_page_mappings(
    _: This,
    count: u32,
    batches: *const PageBatch,
    pool: u64,
    pool_pages: u32,
    _flags: u32,
) -> HRESULT {
    let Some(map) = crate::resource::page_mapper() else {
        return E_INVALIDARG;
    };
    if batches.is_null() && count > 0 {
        return E_INVALIDARG;
    }
    let _called = crate::timeline::span("the title's CopyPageMappings");
    // Keep the trace useful in a release build without logging fast calls.
    static TRACE_REMAP: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        std::env::var_os("VICTORY_REMAP_TIMING").is_some_and(|v| v == "1")
    });
    let started = TRACE_REMAP.then(std::time::Instant::now);
    // With the switch: what the title sent before runs first (see above).
    #[cfg(windows)]
    if remap_sync() {
        before_sync();
    }
    let synced = started.map(|_| std::time::Instant::now());
    let batches = (count > 0).then(|| {
        // SAFETY: the title passes `count` batches.
        unsafe { std::slice::from_raw_parts(batches, count as usize) }
    });
    // And what that work's shaders write must land in the pages mapped
    // now, not in those mapped next (flights sent ahead land after their
    // submission returned). No lock of ours is held here.
    #[cfg(windows)]
    for b in batches.into_iter().flatten() {
        if b.ranges.is_null() {
            continue;
        }
        // SAFETY: each batch holds `count` ranges.
        let ranges = unsafe { std::slice::from_raw_parts(b.ranges, b.count as usize) };
        for (start, len) in remapped_spans(b.destination, ranges) {
            crate::host::land_before_remap(start, len);
        }
    }
    let landed = started.map(|_| std::time::Instant::now());
    let mut ok = true;
    let many = crate::resource::many_page_mapper();
    let mut gathered: Vec<(u64, u64, u64)> = Vec::new();
    let mut map = |to: u64, from: u64, len: u64| match many {
        Some(_) => {
            gathered.push((to, from, len));
            true
        }
        None => map(to, from, len),
    };
    for b in batches.into_iter().flatten() {
        if b.ranges.is_null() {
            continue;
        }
        // SAFETY: each batch holds `count` ranges.
        let ranges = unsafe { std::slice::from_raw_parts(b.ranges, b.count as usize) };
        let mut at = b.destination;
        for r in ranges {
            let len = u64::from(r.count) * PAGE;
            let inside = |pages: u32| r.start.checked_add(pages).is_some_and(|e| e <= pool_pages);
            let source = pool + u64::from(r.start) * PAGE;
            ok &= match r.kind {
                0 if inside(r.count) => map(at, source, len),
                1 if inside(1) => (0..u64::from(r.count)).all(|k| map(at + k * PAGE, source, PAGE)),
                2 => map(at, 0, len),
                3 => true,
                _ => false,
            };
            at += len;
        }
    }
    if let Some(many) = many {
        ok &= many(&gathered);
    }
    if let (Some(started), Some(synced), Some(landed)) = (started, synced, landed) {
        let finished = std::time::Instant::now();
        let total = finished.duration_since(started);
        if total >= std::time::Duration::from_millis(5) {
            tracing::info!(
                batches = count,
                ok,
                total_us = total.as_micros() as u64,
                queue_sync_us = synced.duration_since(started).as_micros() as u64,
                land_us = landed.duration_since(synced).as_micros() as u64,
                map_us = finished.duration_since(landed).as_micros() as u64,
                "slow page-mapping copy"
            );
        }
    }
    if !ok {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| tracing::warn!(pool = format_args!("{pool:#x}"), "a page mapping failed"));
    }
    S_OK
}

extern "system" fn desc(this: This, out: *mut QueueDesc) {
    if !out.is_null() {
        // SAFETY: checked non-null; the title passes room for a description.
        unsafe { out.write(queue(this).desc) };
    }
}

/// The queue methods by their slot in older titles' queues (the 2020-era
/// layout): IUnknown 3, object 4, device child 1, queue 26 (12 as on PC,
/// then console ones).
const METHODS: [(usize, *const ()); 18] = [
    (17, clock_calibration as *const ()), // 0x88 (newer 0x98)
    (21, suspend_x as *const ()),         // 0xa8 (newer 0xb8)
    (22, resume_x as *const ()),          // 0xb0 (newer 0xc0)
    (0, query as *const ()),
    (2, release as *const ()),
    (7, object::parent_device as *const ()), // 0x38
    (10, execute as *const ()),              // 0x50
    (11, marker as *const ()),               // 0x58 set marker
    (12, marker as *const ()),               // 0x60 begin event
    (13, marker as *const ()),               // 0x68 end event
    (14, signal as *const ()),               // 0x70
    (15, wait as *const ()),                 // 0x78
    (16, timestamp_frequency as *const ()),  // 0x80
    (26, desc as *const ()),                 // 0xd0
    (29, copy_page_mappings as *const ()),   // 0xe8 page mapping batch
    (30, present as *const ()),              // 0xf0
    (33, execute_x as *const ()),            // 0x108
    (32, signal2_x as *const ()),            // 0x100
];

/// Newer titles' queues have two more methods before Signal, which moved
/// from 0x70 to 0x80: every slot from 0x70 on is two later, the methods
/// before it kept in place. First inferred from the title's calls, now as
/// the console's `ID3D12CommandQueue` has it: the two
/// are `InsertGpuMarker` 0x70 and `InsertTimingMarker` 0x78, then Signal
/// 0x80 `(fence, value)`, `GetTimestampFrequency` 0x90 (title+0x24841a6),
/// `SuspendX`/`ResumeX` 0xb8/0xc0, `PresentX` 0x100 and
/// `ExecuteCommandLists2X` 0x118 `(count, lists, token, flags)`
/// (title+0x24821dd).
const fn newer_slot(slot: usize) -> usize {
    if slot >= 14 { slot + 2 } else { slot }
}

/// Newer queues end with `EnableLiveDebuggingX` (0x120, left missing) and
/// `WaitX` (0x128), as d3d12_xs.h has them.
const fn queue_table(newer: bool) -> [*const (); 46] {
    let mut f = object::d3d12_object(object::missing_table::<QUEUE, 46>());
    let mut i = 0;
    while i < METHODS.len() {
        let (slot, method) = METHODS[i];
        f[if newer { newer_slot(slot) } else { slot }] = method;
        i += 1;
    }
    if newer {
        f[23] = suspend_x as *const ();
        f[24] = resume_x as *const ();
        f[37] = wait_x as *const ();
    }
    f
}

static FUNCTIONS: Table<46> = Table(queue_table(false));
static NEWER_FUNCTIONS: Table<46> = Table(queue_table(true));
const _: () = assert!(object::slots(&FUNCTIONS) >= object::console_slots::QUEUE);
const _: () = assert!(object::slots(&NEWER_FUNCTIONS) >= object::console_slots::QUEUE);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::slot;

    #[test]
    fn the_queue_table_has_room_after_its_last_method() {
        crate::object::assert_room::<QUEUE, 46>(&super::FUNCTIONS, 38);
    }

    #[test]
    fn the_newer_queue_table_has_room_after_its_last_method() {
        crate::object::assert_room::<QUEUE, 46>(&super::NEWER_FUNCTIONS, 38);
    }

    /// Only rectangles inside the texture or the screen, with an area, are
    /// kept: anything else (including what follows a caller's short prefix)
    /// leaves the plane whole.
    #[test]
    fn present_rectangles_are_kept_only_when_they_make_sense() {
        assert_eq!(source_rect([0, 0, 1280, 720], 1920, 1080), Some([0, 0, 1280, 720]));
        assert_eq!(source_rect([0, 0, 1920, 1080], 1920, 1080), Some([0, 0, 1920, 1080]));
        for bad in [[0, 0, 1921, 1080], [0, 0, 1920, 1081], [-1, 0, 10, 10], [10, 0, 10, 10], [0, 10, 10, 5]] {
            assert_eq!(source_rect(bad, 1920, 1080), None, "{bad:?}");
        }
        assert_eq!(dest_rect([0.0, 0.0, 1.0, 1.0]), Some([0.0, 0.0, 1.0, 1.0]));
        assert_eq!(dest_rect([0.125, 0.0, 0.875, 1.0]), Some([0.125, 0.0, 0.875, 1.0]));
        for bad in [[0.0, 0.0, 1.5, 1.0], [-0.1, 0.0, 1.0, 1.0], [0.5, 0.0, 0.5, 1.0], [f32::NAN, 0.0, 1.0, 1.0]] {
            assert_eq!(dest_rect(bad), None, "{bad:?}");
        }
        assert_eq!(size_of::<RetailPlane>(), 72);
        assert_eq!(std::mem::offset_of!(RetailPlane, source_rects), 0x18);
        assert_eq!(std::mem::offset_of!(RetailPlane, destination), 0x20);
        assert_eq!(std::mem::offset_of!(RetailPlane, color_space), 0x28);
    }

    /// Both queue tables reach the console's last slot: `EnableLiveDebuggingX`
    /// 0x120 and `WaitX` 0x128 fail as unwritten slots do instead of
    /// jumping through what follows the table. The methods we answer sit
    /// where the console's `ID3D12CommandQueue` puts them in the
    /// newer layout.
    #[test]
    fn queue_tables_cover_every_console_slot() {
        // The newer table answers `WaitX` at 0x128 (`wait_x`).
        for (table, offsets) in [(&FUNCTIONS, &[0x120, 0x128][..]), (&NEWER_FUNCTIONS, &[0x120][..])] {
            for &offset in offsets {
                // SAFETY: an unwritten slot holds `object::missing`, which
                // takes no arguments.
                let f: extern "system" fn() -> HRESULT =
                    unsafe { std::mem::transmute(table.0[offset / 8]) };
                assert_eq!(f(), object::E_NOTIMPL, "{offset:#x}");
            }
        }
        let at = |offset: usize| NEWER_FUNCTIONS.0[offset / 8];
        #[rustfmt::skip]
        let slots = [
            (0x08, object::add_ref as *const (), "AddRef"),
            (0x10, release as *const (), "Release"),
            (0x50, execute as *const (), "ExecuteCommandLists"),
            (0x80, signal as *const (), "Signal"),
            (0x88, wait as *const (), "Wait"),
            (0x90, timestamp_frequency as *const (), "GetTimestampFrequency"),
            (0xe0, desc as *const (), "GetDesc"),
            (0xf8, copy_page_mappings as *const (), "CopyPageMappingsBatchX"),
            (0x100, present as *const (), "PresentX"),
            (0x110, signal2_x as *const (), "Signal2X"),
            (0x118, execute_x as *const (), "ExecuteCommandLists2X"),
            (0x128, wait_x as *const (), "WaitX"),
        ];
        for (offset, method, name) in slots {
            assert_eq!(at(offset), method, "{name} at {offset:#x}");
        }
    }

    /// Where a queue's signal is: newer layouts have it two slots later.
    /// Another test may switch layouts while this one runs, so the queue's
    /// own table decides.
    fn signal_slot(q: This) -> usize {
        // SAFETY: one of our queues; its first field is the table.
        let table = unsafe { *q.cast::<*const *const ()>() };
        if table == NEWER_FUNCTIONS.0.as_ptr() {
            0x80
        } else {
            0x70
        }
    }

    #[test]
    fn a_queue_is_stuck_when_it_gave_up_nothing_between_presents() {
        let before: std::collections::HashMap<usize, u64> = [(1, 4), (2, 9)].into();
        let now = |q: usize| match q {
            1 => 4,  // stood still
            2 => 10, // moved
            _ => 0,  // held nothing at the last present
        };
        assert_eq!(stuck_since(&before, &[1, 2, 3], now), [1]);
    }

    /// Another queue's wait is kept across one present and run at the next;
    /// a present on the queue that holds runs it at once.
    #[cfg(windows)]
    #[test]
    fn a_present_keeps_another_queues_wait_for_one_frame() {
        let null = std::ptr::null();
        let desc = QueueDesc { kind: 0, priority: 0, flags: 0, nodes: 0 };
        let compute = QueueDesc { kind: 2, ..desc };
        let (mut presenting, mut other) = (null, null);
        assert_eq!(create(null, &desc, &QUEUE_IIDS[0], &mut presenting), S_OK);
        assert_eq!(create(null, &compute, &QUEUE_IIDS[0], &mut other), S_OK);
        let fence = || {
            let mut f = null;
            assert_eq!(crate::fence::create(null, 0, 0, &crate::fence::FENCE_IIDS[0], &mut f), S_OK);
            f
        };
        let (never, done) = (fence(), fence());
        let value = |f: This| slot::<extern "system" fn(This) -> u64>(f, 0x40)(f);
        let wait = slot::<extern "system" fn(This, This, u64) -> HRESULT>(other, signal_slot(other) + 8);
        let signal = slot::<extern "system" fn(This, This, u64) -> HRESULT>(other, signal_slot(other));

        // The other queue waits for a value nothing writes, then signals.
        assert_eq!(wait(other, never, 1), S_OK);
        assert_eq!(signal(other, done, 5), S_OK);
        assert_eq!(value(done), 0, "held behind the wait");
        release_at_present(presenting);
        assert_eq!(value(done), 0, "kept across one present");
        release_at_present(presenting);
        assert_eq!(value(done), 5, "run at the next");

        // Held on the presenting queue itself: run at that present.
        assert_eq!(wait(other, never, 1), S_OK);
        assert_eq!(signal(other, done, 6), S_OK);
        release_at_present(other);
        assert_eq!(value(done), 6);
    }

    #[test]
    fn queue_signals_complete_at_once() {
        let null = std::ptr::null();
        let desc = QueueDesc {
            kind: 0,
            priority: 0,
            flags: 0,
            nodes: 0,
        };
        let mut q = null;
        assert_eq!(create(null, &desc, &QUEUE_IIDS[0], &mut q), S_OK);
        // SAFETY: the title reads the type at +0x10.
        assert_eq!(unsafe { q.cast::<u8>().add(0x10).cast::<u32>().read() }, 0);
        let mut fence = null;
        let fence_iid = &crate::fence::FENCE_IIDS[0];
        assert_eq!(
            crate::fence::create(null, 0, 0, fence_iid, &mut fence),
            S_OK
        );
        let signal = slot::<extern "system" fn(This, This, u64) -> HRESULT>(q, signal_slot(q));
        assert_eq!(signal(q, fence, 7), S_OK);
        assert_eq!(
            slot::<extern "system" fn(This) -> u64>(fence, 0x40)(fence),
            7
        );
        assert_eq!(slot::<extern "system" fn(This) -> u32>(q, 0x10)(q), 0);
    }

    /// The title's compute queue: `{COMPUTE, 0, pipe 1, queue 0}`.
    #[test]
    fn console_queues_are_created_as_on_pc() {
        let null = std::ptr::null();
        let desc = QueueDescX {
            kind: 2,
            flags: 0,
            engine_or_pipe: 1,
            queue: 0,
        };
        let mut q = null;
        assert_eq!(create_x(null, &desc, &QUEUE_IIDS[0], &mut q), S_OK);
        assert_eq!(queue(q).desc.kind, 2);
        let none = std::ptr::null();
        assert_eq!(create_x(null, none, &QUEUE_IIDS[0], &mut q), E_INVALIDARG);
    }

    #[test]
    fn newer_queues_have_their_methods_two_slots_later() {
        let (old, new) = (queue_table(false), queue_table(true));
        assert_eq!(old[10], new[10]); // submission stays at 0x50
        assert_eq!(old[14], new[16]); // signal 0x70 → 0x80
        assert_eq!(old[30], new[32]); // present 0xf0 → 0x100
        assert_eq!(new[35], execute_x as *const ()); // 0x118
        // As the console's queue has them.
        assert_eq!(new[0x98 / 8], clock_calibration as *const ()); // GetClockCalibration
        assert_eq!(new[0xb8 / 8], suspend_x as *const ()); // SuspendX
        assert_eq!(new[0xc0 / 8], resume_x as *const ()); // ResumeX
        assert_eq!(new[37], wait_x as *const ()); // 0x128
    }

    /// A calibration reads both clocks; suspending and resuming a queue
    /// succeed (the title calls SuspendX when it is suspended).
    #[test]
    fn calibration_and_suspension_are_answered() {
        let (mut gpu, mut cpu) = (0, 0);
        assert_eq!(
            clock_calibration(std::ptr::null(), &mut gpu, &mut cpu),
            S_OK
        );
        let mut later = 0;
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert_eq!(
            clock_calibration(std::ptr::null(), &mut later, &mut cpu),
            S_OK
        );
        assert!(later > gpu);
        #[cfg(windows)]
        assert!(cpu > 0);
        assert_eq!(
            clock_calibration(std::ptr::null(), std::ptr::null_mut(), &mut cpu),
            E_INVALIDARG
        );
        assert_eq!(suspend_x(std::ptr::null(), 0), S_OK);
        assert_eq!(resume_x(std::ptr::null()), S_OK);
    }

    #[test]
    fn a_pair_of_timestamps_shows_the_load_it_is_given() {
        let (start, end) = (0x000d_0419_6698, 0x000d_0419_6690);
        assert_eq!(as_loaded(5_000_000, end, 4_000_000) - as_loaded(5_000_000, start, 4_000_000), 4_000_000);
        assert_eq!(as_loaded(5_000_000, start, 0), 5_000_000);
        assert_eq!(as_loaded(5, start, 100), 1);
    }

    #[test]
    fn a_copy_behind_the_list_takes_its_source() {
        let src = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut dst = [0u8; 8];
        Written::From(src.as_ptr() as u64).write(dst.as_mut_ptr(), 8);
        assert_eq!(dst, src);
    }

    #[test]
    fn timestamps_and_values_are_written() {
        let mut at = [0u64; 2];
        Written::Value(0x1_0000_0002).write(at.as_mut_ptr().cast(), 4);
        assert_eq!(at[0], 2);
        Written::GpuTimestamp.write(at[1..].as_mut_ptr().cast(), 8);
        let first = at[1];
        std::thread::sleep(std::time::Duration::from_millis(2));
        Written::GpuTimestamp.write(at[1..].as_mut_ptr().cast(), 8);
        assert!(at[1] > first);
    }

    fn new_queue() -> This {
        let null = std::ptr::null();
        let desc = QueueDesc { kind: 0, priority: 0, flags: 0, nodes: 1 };
        let mut q = null;
        assert_eq!(create(null, &desc, &QUEUE_IIDS[0], &mut q), S_OK);
        q
    }

    fn new_fence() -> This {
        let null = std::ptr::null();
        let mut f = null;
        assert_eq!(crate::fence::create(null, 0, 0, &crate::fence::FENCE_IIDS[0], &mut f), S_OK);
        f
    }

    /// The title's own release of an object (slot 2).
    fn title_release(object: This) -> u32 {
        slot::<extern "system" fn(This) -> u32>(object, 0x10)(object)
    }

    /// How many references an object has now.
    fn refs(object: This) -> u32 {
        let counted = crate::object::add_ref(object);
        title_release(object);
        counted - 1
    }

    /// The line whoever runs a
    /// queue's commands holds outlives the queue, and is retired and off the
    /// list when the queue is gone.
    #[cfg(windows)]
    #[test]
    fn a_line_in_hand_outlives_its_queue_and_is_retired() {
        let q = new_queue();
        lock(&queue(q).held.commands).push(Held::Run(vec![], vec![]));
        register(q);
        register(q);
        let worker = {
            let waiting = lock(&WAITING);
            let mut matches = waiting.iter().filter(|(_, line)| Arc::ptr_eq(line, &queue(q).held));
            let line = matches.next().expect("registered").1.clone();
            assert!(matches.next().is_none(), "registered once");
            line
        };
        assert!(!worker.retired.load(Ordering::Acquire));
        assert_eq!(title_release(q), 0);
        assert!(worker.retired.load(Ordering::Acquire));
        assert!(!lock(&WAITING).iter().any(|(_, line)| Arc::ptr_eq(line, &worker)));
        assert!(matches!(&lock(&worker.commands)[..], [Held::Run(..)]), "what it held is still there to read");
    }

    /// A retired line is not run: what a thread that took the line before the
    /// title released the queue finds is left where it is.
    #[cfg(windows)]
    #[test]
    fn a_retired_line_is_not_run() {
        let q = new_queue();
        let gate = new_fence();
        wait(q, gate, 1);
        let line = queue(q).held.clone();
        assert_eq!(lock(&line.commands).len(), 1);
        crate::fence::set(gate, 1);
        line.retired.store(true, Ordering::Release);
        // The line is on the list still (the queue is not released): the wait
        // is met, but a retired line is not looked at.
        release_held(false);
        assert_eq!(lock(&line.commands).len(), 1, "left as it was");
        line.retired.store(false, Ordering::Release);
        release_held(false);
        assert!(lock(&line.commands).is_empty(), "run once it is not retired");
        assert_eq!(title_release(q), 0);
        title_release(gate);
    }

    /// A queued wait or
    /// signal keeps its fence, whatever the title does with its own
    /// reference, and lets it go when the command has run or the queue is
    /// gone.
    #[cfg(windows)]
    #[test]
    fn a_queued_wait_or_signal_keeps_its_fence() {
        let (q, gate, signalled) = (new_queue(), new_fence(), new_fence());
        assert_eq!(refs(gate), 1);
        assert_eq!(wait(q, gate, 1), S_OK);
        assert_eq!(refs(gate), 2, "the queue holds the fence it waits for");
        // The queue waits, so its signal is held behind the wait.
        assert_eq!(signal(q, signalled, 3), S_OK);
        assert_eq!(refs(signalled), 2, "and the fence it will signal");
        // The title lets go of the gate: the fence is still there to be read.
        assert_eq!(title_release(gate), 1);
        assert_eq!(crate::fence::completed(gate), 0);
        // The fence is reached (by the card, here by hand): the wait is
        // passed, the signal made, and both references let go.
        crate::fence::set(gate, 1);
        release_held(false);
        assert_eq!(crate::fence::completed(signalled), 3);
        assert_eq!(refs(signalled), 1, "the signal has run: only the title's");
        assert!(lock(&queue(q).held.commands).is_empty());
        title_release(signalled);
        title_release(q);

        // A queue released with a wait pending lets its fence go.
        let (q, gate) = (new_queue(), new_fence());
        assert_eq!(wait(q, gate, 1), S_OK);
        assert_eq!(refs(gate), 2);
        assert_eq!(title_release(q), 0);
        assert_eq!(refs(gate), 1, "the queue is gone and took its reference with it");
        title_release(gate);
    }

    /// The reference a queued command holds is another reference to the same
    /// fence, which a clone and a place taker follow.
    #[cfg(windows)]
    #[test]
    fn a_fence_reference_is_counted_and_cloned() {
        let f = new_fence();
        let held = crate::fence::FenceRef::retain(f);
        assert_eq!(held.as_this(), f);
        assert_eq!(refs(f), 2);
        let again = held.clone();
        assert_eq!(refs(f), 3);
        drop(again);
        drop(held);
        assert_eq!(refs(f), 1);
        let none = crate::fence::FenceRef::none();
        let _also = none.clone();
        drop(none);
        title_release(f);
    }

    #[test]
    fn remapped_spans_skips_untouched_ranges_and_joins_adjacent_ones() {
        let base = 0x5_0000_0000;
        let ranges = [
            PageRange { kind: 3, start: 0, count: 1024 },
            PageRange { kind: 0, start: 10, count: 2 },
            PageRange { kind: 1, start: 12, count: 3 },
            PageRange { kind: 3, start: 0, count: 500 },
            PageRange { kind: 2, start: 0, count: 4 },
        ];
        assert_eq!(
            remapped_spans(base, &ranges),
            vec![
                (base + 1024 * PAGE, 5 * PAGE),
                (base + (1024 + 5 + 500) * PAGE, 4 * PAGE),
            ]
        );
    }
}
