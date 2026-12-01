//! Steps of a submission that read title memory flights in the air may
//! still write, done on the card in the flights' order instead of on the
//! CPU after a wait for them (`VICTORY_CARD_STEPS`, see [`stage`]).

use std::sync::Arc;

use super::*;
use crate::shadow::Shadow;

/// The stage (`VICTORY_CARD_STEPS`; off by default): `1` constant buffers
/// (`Step::Fill` with a descriptor slot of its own or shared scratch memory),
/// `2` the title's buffer copies (`Step::Copy`) too, with the steps of the
/// same submission that depend on them. Only with the relay's second stage
/// (`relay_exact`).
///
/// Why: eleven dispatches a frame (the skinning passes, in two early
/// submissions) write through a view of the title's whole 174 MB heap, at
/// places they read out of job records in buffers: no bound of what they
/// write is known before they ran (frame capture replay2: 17af15c4015cb4b6,
/// 55679a0547649d0b, 89d08e561897d4e5, fdd56d97a806bcca and three more,
/// all through one view at offset 5920 of the title's bindless table). The
/// title's ring of constants lies in the same heap. One constant buffer of
/// 480 bytes and one copy of 20 KiB a frame, at a new place of the ring
/// each time, waited for these passes to land: 25-30 ms of a 105 ms frame,
/// the submitting thread standing (run record-1; with `VICTORY_FILL_TITLE=1`
/// in run relaycopy-1 the copy alone took over the wait).
///
/// What is done: a list of ours goes to the card in front of the
/// submission's lists, in the same call. It copies the bytes read from the
/// host copy that the flights write into a buffer of ours, and from there
/// to the destination's host copy (a copy), or the fill's descriptor slot
/// is pointed at that buffer (a fill; the slot is the fill's alone, the
/// root signatures say such descriptors are volatile, and the list that
/// names it has not gone to the card).
///
/// Why that is the value the CPU would have read after the wait. After the
/// wait title memory holds, for every byte read, what the title wrote, or
/// what the last of the flights that wrote it wrote (the landings put it
/// there, in order). The host copy on the card holds the same when our list
/// runs: every flight that may write one of these bytes writes this same
/// host copy ([`holder`]: a write through another host copy, a read-back
/// or a value written behind a flight there, and the old wait is taken),
/// they are all ahead of our list on the queue, and the title's own bytes
/// are brought up to date by a refresh step of our list, which is prepared
/// like any other list's (also under flights' declared writes:
/// `stale_under_flights`, which settles if it cannot). Nothing of this
/// submission writes these bytes earlier than our list: the steps are done
/// in front of all its lists in either case, and among themselves in the
/// order they stand in wherever one depends on another: [`plan`] takes
/// every copy and fill of the submission that writes what a taken one
/// reads or writes, or reads what a taken one writes. Every draw that
/// reads a buffer view of the heap relies on the same refresh and the same
/// order; what is new is only that a constant buffer and a copy do too.
/// Where a page is not mapped the host copy may hold other bytes than the
/// CPU's copy would have left: refused.
///
/// For a copy's destination our list declares a shader write, exactly the
/// bytes copied, after a refresh of them: from there on it is what any
/// shader's write is. The relay compares, and puts what changed into title
/// memory before the title is told anything of this flight (its
/// bottom-of-pipe writes and fences come after, in order); CPU steps of
/// later submissions that read it find it declared and wait, or are done
/// here. Refused: a step of the submission that cannot be taken (a texture,
/// vertices expanded, a fill of memory of another kind) reads the
/// destination behind the copy, or a refresh brings another host copy of it
/// up to date ([`plan`], [`elsewhere`]). While such a copy is in the air a
/// submission that refreshes another host copy of its destination, or
/// reads it in a step that is not checked otherwise, waits for it
/// ([`copied_read`]); with the copy done on the CPU it was there at once.
///
/// What stage 2 does not see: code of ours that reads title memory away
/// from a submission's steps (the pass over textures picked by index, while
/// a list is recorded). With the CPU's copy such a read of the destination
/// found the bytes at once; now it finds them when the flight has landed.
/// The landing tells the guards (`crate::watch::landing`), so a texture
/// made from older bytes is made again. This is why stage 2 is its own.
pub(super) fn stage() -> u32 {
    static STAGE: OnceLock<u32> = OnceLock::new();
    *STAGE.get_or_init(|| match std::env::var("VICTORY_CARD_STEPS").ok().as_deref() {
        Some("1") => 1,
        Some("2") => 2,
        _ => 0,
    })
}

/// Whether a copy at its place in a list ([`place`]) is only in the way of
/// what is done on the card in front of the lists if that stands behind it in
/// them (`VICTORY_PLACED_ORDER=0` restores checking anywhere in the submission),
/// and a submission where it does is cut behind the copy's list ([`cut_for`]).
///
/// The fills of constant buffers read the title's ring (7,500 a frame in the
/// opening), and one copy of a few hundred bytes a frame writes into it at its
/// place in a list. The whole submission was refused for it, and stood 40 to
/// 60 ms until the flights had landed (run n19).
fn placed_order() -> bool {
    #[cfg(any(feature = "diagnostics", feature = "ab"))]
    if let Some(on) = crate::ab::pick("VICTORY_PLACED_ORDER") {
        return on;
    }
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_PLACED_ORDER").is_none_or(|v| v != "0"))
}

/// Whether a fill behind a copy at its place in a list that reads only bytes the copy writes is
/// done on the card out of the bytes the copy reads (`VICTORY_PLACED_READS=1`; off: the
/// submission is refused for it, [`BEHIND_PLACED`], and waits until the flights have landed).
///
/// In the boat cutscene of the opening this was the one reason submissions were refused for:
/// 0.2 to 0.5 of them a frame, each a wait of about 30 ms for the card, 9 to 14 ms of every
/// frame of the submitting thread (runs v2q and cloud4, 2026-11-27, RTX 4070 SUPER: 37.9 ms a
/// frame where the title asks for 33.3).
fn placed_reads() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| crate::switch::on("VICTORY_PLACED_READS"))
}

/// Whether a fill behind a copy at its place in a list that reads only bytes
/// the copy writes is given them directly from the copy's destination host
/// copy on the card (`VICTORY_PLACED_FILLS=1`, which takes [`placed_order`]
/// with it; off by default: falls back to [`placed_reads`] or waits for the
/// flights, as before).
///
/// Unlike [`placed_reads`], this does not copy from the placed copy's source
/// ahead of the lists: it points the fill's own constant-buffer descriptor
/// slot at the destination shadow on the card, behind the copy's
/// `wait_for_all` barrier (`place.rs`). That avoids an extra GPU copy and
/// also handles placed copies whose source has no host copy on the card.
/// On an RTX 3060 12 GB (Series X, 1440p) this reduced card-steps refusals
/// from 0.8-1.0 to 0.00 per frame, `waiting_flights` from 72 ms to 0.1 ms,
/// and median frametime from 192.6 ms to 100.8 ms.
fn placed_fills() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| crate::switch::on("VICTORY_PLACED_FILLS"))
}

/// Fills of `does` that stand behind a copy at its place, read nothing but bytes it writes and
/// would have to be done on the card (flights write what the copy reads or writes, or what
/// the fill reads): they are made to read the same bytes where the copy takes them from.
/// Returns how many.
///
/// A fill done on the card is done in front of all the lists, the copy at its place in one:
/// the fill would read the destination as it was before the copy. What the copy puts there
/// is its source as the submission finds it (so the CPU does it too, when the submission
/// waits: [`place::Placed`] puts the source's bytes into title memory, the fill reads them
/// there), and that the card holds in front of the lists.
///
/// Left as it is, and refused as before: a fill that reads more than the copy wrote, one
/// whose memory cannot be given bytes on the card, and one with a buffer copy between the
/// copy at its place and itself that writes what either of them reads.
fn read_behind_placed(does: &mut [Does], written: &[(usize, usize)]) -> usize {
    let placed: Vec<(usize, (usize, usize), usize)> = does
        .iter()
        .enumerate()
        .filter_map(|(i, d)| match *d {
            Does::Placed { dst, src, len } => Some((i, (dst, dst + len), src)),
            _ => None,
        })
        .collect();
    if placed.is_empty() {
        return 0;
    }
    let mut moved = 0;
    for i in 0..does.len() {
        let Does::Fill { src, len, asked, to: true, slot } = does[i] else {
            continue;
        };
        // From the fill back: each copy at its place whose bytes it reads (a copy may read
        // what one ahead of it wrote).
        let (mut at, mut before, mut waits) = (src, i, asked);
        let found = loop {
            let Some(&(p, to, from)) = placed.iter().rev().find(|&&(p, to, _)| p < before && meet(to, (at, at + len))) else {
                break before < i;
            };
            let copies = &does[p + 1..before];
            let between =
                |range: (usize, usize)| copies.iter().any(|d| matches!(*d, Does::Copy { dst, len: n, .. } if meet((dst, dst + n), range)));
            if at < to.0 || at + len > to.1 || between((at, at + len)) {
                break false;
            }
            waits |= touches(written, to.0, to.1) || touches(written, from, from + (to.1 - to.0));
            (at, before) = (from + (at - to.0), p);
            if between((at, at + len)) {
                break false;
            }
        };
        // (Nothing in the air writes any of it: title memory has the copy's bytes, the CPU's
        // fill reads them there.)
        if found && waits {
            does[i] = Does::Fill { src: at, len, asked: true, to: true, slot };
            moved += 1;
        }
    }
    if moved > 0 {
        DONE[4].fetch_add(moved as u64, Ordering::Relaxed);
    }
    moved
}

/// Why a submission whose fills read where a copy at its place does ([`read_behind_placed`]) is
/// refused all the same.
const PLACED_READER: &str = "a step other than a fill done on the card reads what a copy at its place writes";

/// Whether a step reads the destination of a copy at its place whose source or destination
/// flights may write: title memory does not hold that copy's bytes until they have landed
/// (`place::Placed`), so a texture, expanded vertices, a buffer copy or a fill that reads them
/// there reads what was there before. Without [`read_behind_placed`] the fills behind the copy
/// had the submission refused, and it waited; with them out of the way nothing did.
/// Seen as one character's skin drawn as coloured noise for some seconds in the opening (runs
/// d1 and rel2b of 2026-11-27, not in v5q and v6q with the same switches).
fn placed_read_on_cpu(does: &[Does], written: &[(usize, usize)]) -> bool {
    does.iter().enumerate().any(|(p, d)| {
        let Does::Placed { dst, src, len } = *d else {
            return false;
        };
        if !touches(written, src, src + len) && !touches(written, dst, dst + len) {
            return false;
        }
        let to = (dst, dst + len);
        does.iter().enumerate().any(|(i, r)| match *r {
            Does::Read { from, to: end, .. } => meet((from, end), to),
            Does::Copy { src, len: n, .. } | Does::Fill { src, len: n, .. } => meet((src, src + n), to),
            Does::Placed { src, len: n, .. } => i != p && meet((src, src + n), to),
            _ => false,
        })
    })
}

/// Why [`plan`] refuses for [`place`].
const BEHIND_PLACED: &str = "a copy at its place in a list writes what it reads, or reads or writes what it writes";

/// The bytes of our buffer between reading and writing: what one submission
/// may do this way (each place read once, however many fills take it).
const BETWEEN: u64 = 4 << 20;

/// The most steps of a submission done this way.
const MOST: usize = 12288;

/// The most bytes between two places of one host copy read by one copy into
/// the buffer between (`VICTORY_CARD_STEPS_JOIN`, off when unset or zero).
///
/// A frame's 2,000-5,000 fills of constant buffers read some hundreds of
/// bytes each out of the title's ring, one after the other. The gaps are
/// copied into our buffer too, where no step reads them. The existing
/// refresh of the host copy already covers those gaps.
fn join_gap() -> usize {
    static GAP: OnceLock<usize> = OnceLock::new();
    *GAP.get_or_init(|| std::env::var("VICTORY_CARD_STEPS_JOIN").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0))
}

/// A range of a host copy that steps read, and where it goes in the buffer
/// between ([`lay_out`]).
#[derive(Clone, Copy, Debug, Default)]
struct Place {
    /// The host copy, by its address.
    from: usize,
    src: usize,
    len: usize,
    level: u32,
    /// Read through a descriptor slot: a constant buffer view, whose address
    /// must lie on 256 bytes.
    slot: bool,
    at: u64,
}

/// One copy into the buffer between: of the host copy that place `first`
/// reads, `[src, src + len)` to `at`.
#[derive(Debug)]
struct Span {
    first: usize,
    src: usize,
    len: usize,
    level: u32,
    at: u64,
}

/// Lays out the places in the buffer between (sets their `at`) and returns
/// the copies that bring them there: the places of one host copy and level
/// in address order, one copy for each run whose gaps are at most `gap`
/// bytes. A place in a run lies as far from the run's start as its address
/// does, and a run starts at an offset that is its address's modulo 256, so
/// a place on 256 bytes in title memory is on 256 bytes here too. A place
/// read by a slot whose address is not on 256 bytes gets a copy of its own
/// at an offset on 256 bytes, as every place did with no joining (`gap` 0
/// keeps that for all).
fn lay_out(places: &mut [Place], gap: usize) -> Vec<Span> {
    let mut order: Vec<usize> = (0..places.len()).collect();
    if gap > 0 {
        order.sort_by_key(|&i| (places[i].from, places[i].level, places[i].src));
    }
    let mut spans: Vec<Span> = Vec::new();
    // Whether the last span takes more places.
    let mut open = false;
    let mut end = 0u64;
    for i in order {
        let p = places[i];
        let mirrored = gap > 0 && (!p.slot || p.src.is_multiple_of(256));
        let joins = open
            && mirrored
            && spans.last().is_some_and(|s| {
                places[s.first].from == p.from && s.level == p.level && p.src.saturating_sub(s.src + s.len) <= gap
            });
        if joins {
            let s = spans.last_mut().unwrap_or_else(|| unreachable!());
            s.len = s.len.max(p.src + p.len - s.src);
            places[i].at = s.at + (p.src - s.src) as u64;
            end = end.max(s.at + s.len as u64);
        } else {
            let base = end.next_multiple_of(256);
            let at = if mirrored { base + (p.src % 256) as u64 } else { base };
            places[i].at = at;
            spans.push(Span { first: i, src: p.src, len: p.len, level: p.level, at });
            end = at + p.len as u64;
            open = mirrored;
        }
    }
    spans
}

/// How a fill's bytes get where its list reads them, if the card brings
/// them.
#[derive(Clone)]
pub(super) enum FillTo {
    /// A descriptor slot that shows the fill's memory, and nothing else does
    /// (title heap, slot): it is made to show our buffer instead.
    Slot(usize, u32),
    /// A buffer the card can write, and the byte offset in it.
    Buffer(ID3D12Resource, u64),
}

/// Title memory something in the air writes: the host copy it goes through
/// (`None`: none, the bytes reach title memory when the flight lands), from,
/// to, and whether it is the destination of a copy done here.
pub(super) struct Writer {
    shadow: Option<Arc<Shadow>>,
    from: usize,
    to: usize,
    copy: bool,
}

/// What `items` of the line write.
pub(super) fn writers(items: &[Late]) -> Vec<Writer> {
    let mut out = Vec::new();
    for item in items {
        match item {
            Late::Run(flight) => {
                for (shadow, ranges) in &flight.back {
                    out.extend(ranges.iter().map(|&(from, to)| Writer {
                        shadow: Some(shadow.clone()),
                        from,
                        to,
                        copy: false,
                    }));
                }
                for &i in &flight.order {
                    for &(_, at, shape) in &flight.lists[i].host().deferred().backs {
                        out.push(Writer {
                            shadow: None,
                            from: at,
                            to: at + shape.guest_bytes(),
                            copy: false,
                        });
                    }
                }
                out.extend(flight.texture_back_ranges.iter().map(|&(from, to)| Writer {
                    shadow: None,
                    from,
                    to,
                    copy: false,
                }));
                out.extend(flight.own.iter().flat_map(Taken::copied));
            }
            Late::Write(at, _, bytes) => out.push(Writer {
                shadow: None,
                from: *at,
                to: *at + *bytes,
                copy: false,
            }),
            Late::Signal(..) => {}
        }
    }
    out
}

/// The destinations of copies done here that have not landed.
pub(super) fn copies(line: &Line) -> Vec<Writer> {
    if stage() < 2 {
        return Vec::new();
    }
    let flying = line.line.iter().filter_map(|l| match l {
        Late::Run(flight) => flight.own.as_ref(),
        _ => None,
    });
    let landing = line.landing.iter().filter(|w| w.copy).map(|w| Writer {
        shadow: w.shadow.clone(),
        ..*w
    });
    flying.flat_map(Taken::copied).chain(landing).collect()
}

/// Whether `runs` refresh another host copy of a destination in `copies`,
/// or read it in a step that flights are not waited for otherwise
/// (`Step::Host`): that reads title memory, where the copy is not yet.
pub(super) fn copied_read(copies: &[Writer], runs: &[&HostList]) -> bool {
    copied_reads(copies, runs, None).is_some()
}

/// Whether a copy done on the card that has not landed is refreshed through
/// another host copy (`VICTORY_CARD_FORWARD=1`; off by default): the bytes
/// are copied on the card from the host copy the copy wrote into the other
/// one, in the list in front of the submission ([`Forward`]), and the
/// submission does not wait for the copy's flight.
///
/// Why: such a refresh was the first reason submissions waited for
/// flights in play (the fill at +0x50 that came first in the submission
/// was named for it).
///
/// Why that is what the CPU would have read after the wait. The other
/// host copy is brought up to date on the CPU while the submission is
/// prepared, from title memory, where the copy is not yet. Our list runs
/// after the copy's flight on the queue and before the submission's lists,
/// and puts the copy's bytes over it; after the landing title memory holds
/// the same bytes. Nothing is declared written there: what the CPU knows of
/// the other host copy is older than what it holds, and its next refresh
/// after the landing finds title memory changed and copies the same bytes,
/// or finds nothing and leaves them. A later submission that refreshes it
/// before the copy has landed gets the same done again. Not: a host copy in
/// the card's memory (its CPU side goes up apart from our list), title
/// memory in place, or a range shaders of a flight may be writing in the
/// other host copy (the old wait).
fn forward_on() -> bool {
    #[cfg(feature = "diagnostics")]
    if let Some(on) = crate::ab::pick("VICTORY_CARD_FORWARD") {
        return on;
    }
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| crate::switch::on("VICTORY_CARD_FORWARD"))
}

/// A copy of an earlier flight brought on the card from the host copy it
/// wrote into another that the submission refreshes ([`forward_on`]):
/// title memory `[at, end)`.
pub(super) struct Forward {
    from: Arc<Shadow>,
    to: Arc<Shadow>,
    at: usize,
    end: usize,
}

/// What [`copied_reads`] found in the way: whether by a step that reads on
/// the CPU, the span of the host copy the copy wrote, and the span of the
/// one refreshed (none for a read on the CPU).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Seen {
    host: bool,
    copy: (u64, u64),
    other: (u64, u64),
}

/// Why a submission is refused for [`Seen`].
const REFRESHED: &str = "a copy done on the card is refreshed through another host copy";
const READ_ON_CPU: &str = "a copy done on the card is read on the CPU by a step of ours (rectangle vertices, movie planes)";

impl Seen {
    fn why(&self) -> &'static str {
        if self.host { READ_ON_CPU } else { REFRESHED }
    }

    /// The same with both spans, once for each.
    #[cfg(feature = "diagnostics")]
    fn named(&self) -> &'static str {
        static NAMED: Mutex<Option<std::collections::HashMap<Seen, &'static str>>> = Mutex::new(None);
        let mut named = NAMED.lock().unwrap_or_else(|e| e.into_inner());
        let named = named.get_or_insert_with(Default::default);
        if let Some(why) = named.get(self) {
            return why;
        }
        if named.len() >= 256 {
            return self.why();
        }
        let (start, len) = self.copy;
        let why = if self.host {
            format!("{READ_ON_CPU}; the copy into {start:#x}+{len:#x}")
        } else {
            let (other, other_len) = self.other;
            format!("{REFRESHED}; the copy into {start:#x}+{len:#x}, the one refreshed {other:#x}+{other_len:#x}")
        };
        let why: &'static str = Box::leak(why.into_boxed_str());
        named.insert(*self, why);
        why
    }
}

/// [`copied_read`]: the first such read. With `forwards` a refresh that can
/// be given the copy's bytes on the card ([`forward_on`]) is not one, and is
/// added to them.
fn copied_reads(copies: &[Writer], runs: &[&HostList], mut forwards: Option<&mut Vec<Forward>>) -> Option<Seen> {
    if copies.is_empty() {
        return None;
    }
    let span = |w: &Writer| w.shadow.as_ref().map_or((0, 0), |s| s.span());
    for list in runs {
        for step in list.deferred().copies.iter() {
            match step {
                Step::Refresh(shadow, at, len) => {
                    for w in copies.iter().filter(|w| meet((w.from, w.to), (*at, *at + *len))) {
                        if w.shadow.as_ref().is_some_and(|s| Arc::ptr_eq(s, shadow)) {
                            continue;
                        }
                        let (start, size) = shadow.span();
                        let (from, to) = (w.from.max(*at).max(start as usize), w.to.min(*at + *len).min((start + size) as usize));
                        if let (Some(forwards), Some(copy)) = (forwards.as_deref_mut(), &w.shadow)
                            && (from >= to || (!shadow.carded() && !shadow.in_place() && !shadow.writes_pending_in(from, to)))
                        {
                            if from < to {
                                forwards.push(Forward {
                                    from: copy.clone(),
                                    to: shadow.clone(),
                                    at: from,
                                    end: to,
                                });
                            }
                            continue;
                        }
                        return Some(Seen {
                            host: false,
                            copy: span(w),
                            other: (start, size),
                        });
                    }
                }
                Step::Host(_, (from, to)) => {
                    if let Some(w) = copies.iter().find(|w| meet((w.from, w.to), (*from, *to))) {
                        return Some(Seen {
                            host: true,
                            copy: span(w),
                            other: (0, 0),
                        });
                    }
                }
                Step::Plane((at, len), _) => {
                    if let Some(w) = copies.iter().find(|w| meet((w.from, w.to), (*at, at.saturating_add(*len)))) {
                        return Some(Seen {
                            host: true,
                            copy: span(w),
                            other: (0, 0),
                        });
                    }
                }
                _ => {}
            }
        }
    }
    None
}

/// Since the last frame-rate line: submissions refused for a copy done on
/// the card refreshed through another host copy, for one read on the CPU;
/// copies brought into another host copy ([`forward_on`]), their bytes.
static COPIED: [std::sync::atomic::AtomicU64; 4] = [const { std::sync::atomic::AtomicU64::new(0) }; 4];

/// What a step of a submission does to title memory, as the plan sees it.
/// `asked`: flights in the air stop it from being done on the CPU now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Does {
    Copy { dst: usize, src: usize, len: usize, asked: bool },
    /// `to`: its memory can be given the bytes on the card; `slot`: through a
    /// descriptor slot (`FillTo::Slot`, needed by [`served_fills`]).
    Fill { src: usize, len: usize, asked: bool, to: bool, slot: bool },
    /// Another read on the CPU (a texture, vertices expanded).
    Read { from: usize, to: usize, asked: bool },
    /// A refresh of a host copy (named by its address).
    Refresh { shadow: usize, from: usize, to: usize },
    /// A copy that its list does on the card ([`place`]).
    Placed { dst: usize, src: usize, len: usize },
    /// Anything, anywhere.
    Run,
}

fn meet(a: (usize, usize), b: (usize, usize)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// The bytes `d` reads and writes as a copy or a fill (empty ranges for
/// what it does not).
fn reads_writes(d: &Does) -> Option<((usize, usize), (usize, usize))> {
    match *d {
        Does::Copy { dst, src, len, .. } => Some(((src, src + len), (dst, dst + len))),
        Does::Fill { src, len, .. } => Some(((src, src + len), (0, 0))),
        _ => None,
    }
}

fn touched(ranges: &[(usize, usize)], r: (usize, usize)) -> bool {
    touches(ranges, r.0, r.1)
}

/// The steps of `does` (by place) to be done on the card, in order, each
/// with its level; or why not. All that are asked for, and every copy and
/// fill that is in the way of one that is done there: it writes what that
/// one reads or writes, or reads what it writes, whichever comes first. So
/// what is left on the CPU writes none of their bytes, and reads of them
/// only what a taken copy has not been told to write yet: bytes a step
/// ahead of it reads, in title memory as it is.
///
/// `behind`: for [`BEHIND_PLACED`], the copy at its place and the first step
/// behind it that is in its way.
///
/// Steps of a level are done together, every read before every write; a
/// step that writes what an earlier one reads or writes, or reads what it
/// writes, is of a higher level. Our list does them level by level.
///
/// With `serve` ([`placed_fills`]) also the taken fills behind a copy at its
/// place that read only bytes it writes, as `(fill, copy)` in `served`: such
/// a fill is left out of what is done in front of the lists and is in no
/// copy's way. The copy is the last one ahead of the fill that writes any of
/// its bytes, and nothing else behind the copy reads its bytes on the CPU.
/// The caller leaves served fills to the CPU no more than taken ones.
fn plan_with(
    does: &[Does],
    stage: u32,
    by_order: bool,
    serve: bool,
    behind: &mut Option<(usize, usize)>,
    served: &mut Vec<(usize, usize)>,
) -> Result<Vec<(usize, u32)>, &'static str> {
    let takes = |d: &Does| match *d {
        Does::Copy { .. } if stage < 2 => Err("a buffer copy (VICTORY_CARD_STEPS=2 does it on the card)"),
        Does::Fill { to: false, .. } => Err("a fill of memory the card cannot be given the bytes of"),
        _ => Ok(()),
    };
    let mut taken = vec![false; does.len()];
    let (mut read, mut written) = (Vec::new(), Vec::new());
    let mut more = Vec::new();
    for (i, d) in does.iter().enumerate() {
        match *d {
            Does::Run => return Err("a step of ours runs"),
            Does::Read { asked: true, .. } => return Err("a texture reads it"),
            Does::Copy { asked: true, .. } | Does::Fill { asked: true, .. } => more.push(i),
            _ => {}
        }
    }
    while !more.is_empty() {
        // (Joined once for the round: one by one the 2,800 fills of a frame
        // sorted the ranges each time, 16 ms of the submitting thread.)
        let (mut reads, mut writes) = (Vec::new(), Vec::new());
        for i in std::mem::take(&mut more) {
            takes(&does[i])?;
            taken[i] = true;
            if let Some((r, w)) = reads_writes(&does[i]) {
                if w.0 < w.1 && meet(r, w) {
                    return Err("a copy onto itself");
                }
                reads.push(r);
                writes.push(w);
            }
        }
        join_ranges(&mut read, reads);
        if writes.iter().any(|w| w.0 < w.1) {
            join_ranges(&mut written, writes);
        }
        if taken.iter().filter(|t| **t).count() > MOST {
            return Err("too many steps depend on it");
        }
        for (i, d) in does.iter().enumerate() {
            // A fill that cannot be taken is looked at below.
            if taken[i] || matches!(d, Does::Fill { to: false, .. }) {
                continue;
            }
            if let Some((r, w)) = reads_writes(d)
                && (touched(&written, r) || touched(&written, w) || touched(&read, w))
            {
                more.push(i);
            }
        }
    }
    let mut given = vec![false; does.len()];
    if serve {
        served_fills(does, &taken, served);
        for &(i, _) in served.iter() {
            given[i] = true;
        }
    }
    // A copy at its place in a list comes after what is done in front of all
    // of them: as it should after the steps ahead of it, but not after those
    // behind it that read or write its bytes.
    for (p, d) in does.iter().enumerate() {
        if let Does::Placed { dst, src, len } = *d
            && (touched(&read, (dst, dst + len)) || touched(&written, (dst, dst + len)) || touched(&written, (src, src + len)))
        {
            let (to, from) = ((dst, dst + len), (src, src + len));
            let in_the_way = |i: usize| {
                !given[i]
                    && reads_writes(&does[i]).is_some_and(|(r, w)| meet(r, to) || w.0 < w.1 && (meet(w, to) || meet(w, from)))
            };
            let found = (p + 1..does.len()).find(|&i| taken[i] && in_the_way(i));
            *behind = found.map(|i| (p, i));
            if !by_order || found.is_some() {
                return Err(BEHIND_PLACED);
            }
        }
    }
    let order: Vec<usize> = (0..does.len()).filter(|&i| taken[i] && !given[i]).collect();
    // What stays on the CPU and reads what an earlier taken copy writes
    // would read it too early.
    let mut behind: Vec<(usize, usize)> = Vec::new();
    for (i, d) in does.iter().enumerate() {
        if taken[i] {
            if let Some((_, w)) = reads_writes(d)
                && w.0 < w.1
            {
                join_ranges(&mut behind, [w]);
            }
            continue;
        }
        match *d {
            Does::Read { from, to, .. } if touched(&behind, (from, to)) => {
                return Err("a texture or expanded vertices read what it writes");
            }
            Does::Fill { src, len, .. } if touched(&behind, (src, src + len)) => {
                return Err("a fill of memory the card cannot be given the bytes of reads what it writes");
            }
            _ => {}
        }
    }
    let mut out: Vec<(usize, u32)> = Vec::with_capacity(order.len());
    // The copies among them, which alone put others behind them or have to
    // stand behind others.
    let mut copies: Vec<usize> = Vec::new();
    for &i in &order {
        let Some((r, w)) = reads_writes(&does[i]) else {
            continue;
        };
        let writes = w.0 < w.1;
        let mut level = 0;
        // Behind what writes what this reads or writes, and, if this
        // writes, behind what reads it.
        let ahead: Box<dyn Iterator<Item = usize>> =
            if writes { Box::new(0..out.len()) } else { Box::new(copies.iter().copied()) };
        for k in ahead {
            let (j, at): (usize, u32) = out[k];
            let Some((jr, jw)) = reads_writes(&does[j]) else {
                continue;
            };
            if at >= level && (meet(jw, r) || meet(jw, w) || meet(jr, w)) {
                level = at + 1;
            }
        }
        if writes {
            copies.push(out.len());
        }
        out.push((i, level));
    }
    Ok(out)
}

/// For [`plan_with`]: the fills of `does` that are `taken` and read only bytes
/// that the last copy at its place ahead of them writes, as `(fill, copy)`, in
/// `served`. Not by a copy whose bytes something behind it that stays on the
/// CPU reads (including another placed copy that may read from CPU memory):
/// that reads title memory, where the copy's bytes are only after the flights
/// have landed.
fn served_fills(does: &[Does], taken: &[bool], served: &mut Vec<(usize, usize)>) {
    // Each copy at its place: where it stands, what it writes, and whether it
    // can serve. (One or two a submission, against thousands of fills.)
    let placed: Vec<(usize, (usize, usize), bool)> = does
        .iter()
        .enumerate()
        .filter_map(|(p, d)| match *d {
            Does::Placed { dst, len, .. } => Some((p, (dst, dst + len))),
            _ => None,
        })
        .map(|(p, to)| {
            let read_on_cpu = does.iter().enumerate().skip(p + 1).any(|(i, d)| {
                !taken[i]
                    && match *d {
                        Does::Read { from, to: end, .. } => meet((from, end), to),
                        Does::Placed { src, len: n, .. } => meet((src, src + n), to),
                        _ => reads_writes(d).is_some_and(|(r, _)| meet(r, to)),
                    }
            });
            (p, to, !read_on_cpu)
        })
        .collect();
    if !placed.iter().any(|&(.., can)| can) {
        return;
    }
    for (i, d) in does.iter().enumerate() {
        let Does::Fill { src, len, slot: true, .. } = *d else {
            continue;
        };
        let reads = (src, src + len);
        if !taken[i] || len == 0 {
            continue;
        }
        // The last copy at its place ahead of it that writes any of its
        // bytes; one that cannot serve leaves it where it was.
        let last = placed.iter().rev().find(|&&(p, to, _)| p < i && meet(to, reads));
        if let Some(&(p, to, true)) = last
            && to.0 <= reads.0
            && reads.1 <= to.1
        {
            served.push((i, p));
        }
    }
}

/// Whether a refresh of `does` brings a host copy other than `shadow` up to
/// date in `[from, to)`.
fn elsewhere(does: &[Does], shadow: usize, from: usize, to: usize) -> bool {
    does.iter().any(|d| match *d {
        Does::Refresh { shadow: s, from: a, to: b } => s != shadow && meet((a, b), (from, to)),
        _ => false,
    })
}

/// The host copy that holds `[from, to)` on the card once what `writers`
/// write is there: the one they all write it through, or without any the
/// one shaders would be given.
fn holder(writers: &[Writer], from: usize, to: usize) -> Result<Arc<Shadow>, &'static str> {
    let mut found: Option<&Arc<Shadow>> = None;
    for w in writers.iter().filter(|w| meet((w.from, w.to), (from, to))) {
        match (&w.shadow, found) {
            (None, _) => return Err("a read-back or a value behind a flight is written there"),
            (Some(s), Some(f)) if !Arc::ptr_eq(s, f) => return Err("flights write it through two host copies"),
            (Some(s), _) => found = Some(s),
        }
    }
    let shadow = match found {
        Some(s) => s.clone(),
        None => crate::shadow::find(from as u64, (to - from) as u64).ok_or("no host copy of it")?,
    };
    let (start, len) = shadow.span();
    if shadow.in_place() || (from as u64) < start || to as u64 > start + len {
        return Err("no host copy holds all of it");
    }
    Ok(shadow)
}

/// What the steps of `runs` do, and which step each is (its list by address,
/// its place in it). `written`: what flights may write.
fn does_of(written: &[(usize, usize)], runs: &[&HostList]) -> (Vec<Does>, Vec<(usize, usize)>) {
    let mut does = Vec::new();
    // Which step each is. One list's lock at a time: a submission may
    // name a list twice.
    let mut steps = Vec::new();
    // Fills that take a copy's bytes are not stopped by flights.
    let forwards = place::forwards(written, runs);
    for (n, list) in runs.iter().enumerate() {
        for (i, step) in list.deferred().copies.iter().enumerate() {
            does.push(match step {
                &Step::Copy(dst, src, len) => Does::Copy {
                    dst,
                    src,
                    len,
                    asked: copy_blocked(written, dst, src, len).is_some(),
                },
                Step::Fill(_, src, len, to) => Does::Fill {
                    src: *src,
                    len: *len,
                    asked: read_blocked(written, *src, *len) && !place::forwarded(&forwards, n, i),
                    to: to.is_some(),
                    slot: matches!(to, Some(FillTo::Slot(..))),
                },
                Step::Texture(staging) => {
                    let (at, len) = staging.memory();
                    Does::Read {
                        from: at,
                        to: at + len,
                        asked: touches(written, at, at + len),
                    }
                }
                &Step::Plane((at, len), _) => Does::Read {
                    from: at,
                    to: at.saturating_add(len),
                    asked: touches(written, at, at.saturating_add(len)),
                },
                &Step::Host(_, (from, to)) if from < to => Does::Read { from, to, asked: false },
                Step::Refresh(shadow, at, len) => Does::Refresh {
                    shadow: Arc::as_ptr(shadow) as usize,
                    from: *at,
                    to: *at + *len,
                },
                Step::Run(_) => Does::Run,
                Step::Placed(p) => Does::Placed { dst: p.dst, src: p.src, len: p.len },
                Step::GpuWrite(..) | Step::Host(..) => continue,
            });
            steps.push((std::ptr::from_ref::<HostList>(list) as usize, i));
        }
    }
    (does, steps)
}

/// With flights in the air: before which of `runs` the submission is cut so
/// that what reads or writes the bytes of a copy at its place in an earlier
/// list ([`BEHIND_PLACED`]) is done on the card in front of a submission of
/// its own, behind that copy.
pub(super) fn cut_for(runs: &[&HostList]) -> Option<usize> {
    if stage() == 0 || !relay_exact() || !(placed_order() || placed_fills()) || runs.len() < 2 {
        return None;
    }
    // (Most submissions have none.)
    let first = runs.iter().position(|l| l.deferred().copies.iter().any(|s| matches!(s, Step::Placed(_))))?;
    if first + 1 == runs.len() {
        return None;
    }
    let written = line().blocking().clone();
    blocked_by(&written, runs, false)?;
    let (does, steps) = does_of(&written, runs);
    let mut behind = None;
    if plan_with(&does, stage(), true, placed_fills(), &mut behind, &mut Vec::new()) != Err(BEHIND_PLACED) {
        return None;
    }
    let (placed, reader) = behind?;
    let place = |i: usize| runs.iter().position(|l| std::ptr::from_ref::<HostList>(l) as usize == steps[i].0);
    let cut = place(placed)? + 1;
    (place(reader)? >= cut).then_some(cut)
}

/// Whether every page of `[from, to)` can be read (through the kernel:
/// asking Windows walks the page tables, milliseconds in the title's heap).
/// `known`: pages that could be, of the same submission: its fills' places
/// lie eight to a page, and each was read whole to find out.
fn mapped(from: usize, to: usize, known: &mut HashMap<usize, ()>) -> bool {
    const PAGE: usize = 4096;
    (from / PAGE..to.div_ceil(PAGE)).all(|page| {
        known.contains_key(&page) || {
            let there = read_into((page * PAGE).max(from) as *const u8, &mut [0]);
            if there {
                known.insert(page, ());
            }
            there
        }
    })
}

/// A table by addresses and numbers of ours.
type HashMap<K, V> = std::collections::HashMap<K, V, std::hash::BuildHasherDefault<AddressHash>>;

/// Where the bytes of the fill that is `step` (its list by address, its place
/// in it) go.
fn fill_to(runs: &[&HostList], step: (usize, usize)) -> Option<FillTo> {
    let list = runs.iter().find(|l| std::ptr::from_ref::<HostList>(l) as usize == step.0)?;
    match list.deferred().copies.get(step.1)? {
        Step::Fill(_, _, _, to) => to.clone(),
        _ => None,
    }
}

/// A fill's slot made to show a copy at its place's bytes ([`placed_fills`]):
/// the slot (title heap, slot), the host copy the copy writes, and the card
/// address and bytes of the fill's part of it.
struct Shown {
    heap: usize,
    index: u32,
    shadow: Arc<Shadow>,
    gpu: u64,
    len: u32,
}

/// Since the last frame-rate line: fills shown a copy at its place's bytes.
static SERVED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// For [`Host::take_steps`]: where each fill of `served` (fill, copy at its
/// place, by place in `does` and `steps`) is shown its bytes. Refused unless
/// every one can be: the fill has a slot of its own (not a buffer, which
/// our list would have to fill at the copy's place); flights in the air do
/// not hold the copy up (it would take a source on the CPU they may write:
/// [`place::Placed::waits`]); the card address is one a constant buffer view
/// may start at, and the view's bytes lie in the host copy's buffer.
fn show_placed(
    written: &[(usize, usize)],
    runs: &[&HostList],
    does: &[Does],
    steps: &[(usize, usize)],
    served: &[(usize, usize)],
) -> Result<Vec<Shown>, &'static str> {
    // A constant buffer view starts at a multiple of 256 bytes and covers a
    // multiple of 256 bytes (`descriptor/host.rs` `constant_bytes`).
    const ALIGN: u64 = 256;
    let mut shown = Vec::with_capacity(served.len());
    for &(i, p) in served {
        let Does::Fill { src, len, .. } = does[i] else {
            continue;
        };
        let slot = match fill_to(runs, steps[i]) {
            Some(FillTo::Slot(heap, index)) => Some((heap, index)),
            _ => None,
        };
        let placed = runs.iter().find(|l| std::ptr::from_ref::<HostList>(l) as usize == steps[p].0).and_then(|list| {
            match list.deferred().copies.get(steps[p].1) {
                Some(Step::Placed(placed)) => Some((placed.shadow.clone(), matches!(placed.waits(written), place::Waits::Yes))),
                _ => None,
            }
        });
        let view = (len as u64).min(64 << 10).next_multiple_of(ALIGN);
        match (slot, placed) {
            (Some((heap, index)), Some((shadow, false)))
                if !shadow.in_place()
                    && shadow.gpu(src as u64).is_multiple_of(ALIGN)
                    && shadow.offset(src as u64) + view <= shadow.width() =>
            {
                let gpu = shadow.gpu(src as u64);
                shown.push(Shown { heap, index, shadow, gpu, len: len as u32 });
            }
            _ => return Err("a fill behind a copy at its place cannot be shown that copy's bytes"),
        }
    }
    Ok(shown)
}

/// A step done on the card.
struct Op {
    from: (Arc<Shadow>, usize),
    len: usize,
    /// Its place in the buffer between.
    at: u64,
    level: u32,
    to: To,
}

enum To {
    /// A host copy, and the title address.
    Copy(Arc<Shadow>, usize),
    /// A descriptor slot (title heap, slot).
    Slot(usize, u32),
    /// A buffer, and the byte offset in it.
    Buffer(ID3D12Resource, u64),
}

/// Records a level of what [`stage`] describes into `list` (open): `reads`
/// are copied into `between` (source, offset in it, offset in `between`,
/// bytes), then `writes` out of it (destination, offset in it, offset in
/// `between`, bytes). `between` is left readable as constants (and must be
/// so, unless this is the first level), the others in the common state,
/// as the submission's lists expect them.
///
/// Pass `first_uav = Some(extra)` for the first level to emit resource-scoped
/// UAV barriers covering `reads`, `writes`, and any buffers touched only by
/// later levels (`extra`). Pass `None` for subsequent levels.
fn record(
    first_uav: Option<&[&ID3D12Resource]>,
    list: &ID3D12GraphicsCommandList,
    between: &ID3D12Resource,
    reads: &[(&ID3D12Resource, u64, u64, u64)],
    writes: &[(&ID3D12Resource, u64, u64, u64)],
) {
    let common = D3D12_RESOURCE_STATE_COMMON;
    let (source, dest) = (D3D12_RESOURCE_STATE_COPY_SOURCE, D3D12_RESOURCE_STATE_COPY_DEST);
    let mut sources: Vec<&ID3D12Resource> = Vec::new();
    let mut dests: Vec<&ID3D12Resource> = Vec::new();
    for (all, list) in [(reads, &mut sources), (writes, &mut dests)] {
        for &(buffer, ..) in all {
            if !list.iter().any(|b| b.as_raw() == buffer.as_raw()) {
                list.push(buffer);
            }
        }
    }
    let both = |b: &ID3D12Resource| dests.iter().any(|d| d.as_raw() == b.as_raw());
    let constants = source | D3D12_RESOURCE_STATE_VERTEX_AND_CONSTANT_BUFFER;
    let mut barriers = vec![transition(between, dest, constants)];
    barriers.extend(sources.iter().map(|b| transition(b, source, if both(b) { dest } else { common })));
    let done: Vec<D3D12_RESOURCE_BARRIER> = dests.iter().map(|b| transition(b, dest, common)).collect();
    // SAFETY: an open list; live buffers, and the callers' ranges lie in
    // them. The buffers start in the common state (the list is the first of
    // its call) and are promoted by their first use.
    unsafe {
        if let Some(extra_uav) = first_uav {
            // What earlier lists' shaders wrote to the buffers these levels
            // read or overwrite, first.
            let uav = crate::host::scoped_uav_barriers(
                sources.iter().copied().chain(dests.iter().copied()).chain(extra_uav.iter().copied()),
            );
            if !uav.is_empty() {
                crate::barstat::rb(list, &uav);
            }
        } else {
            crate::barstat::rb(list, &[transition(between, constants, dest)]);
        }
        for &(buffer, offset, at, len) in reads {
            list.CopyBufferRegion(between, at, buffer, offset, len);
        }
        crate::barstat::rb(list, &barriers);
        for &(buffer, offset, at, len) in writes {
            list.CopyBufferRegion(buffer, offset, between, at, len);
        }
        if !done.is_empty() {
            crate::barstat::rb(list, &done);
        }
    }
}

/// The list in front of a submission's, and its buffer ([`BETWEEN`] bytes).
struct Own {
    list: HostList,
    between: ID3D12Resource,
    /// What the buffer between held, read back ([`late`]).
    back: Option<ID3D12Resource>,
}

// SAFETY: D3D12 objects are free-threaded, and the list is touched by one
// thread at a time (the submitting one until it is sent, then the one that
// lands it, then nobody until it is taken out of `POOL`).
unsafe impl Send for Own {}

/// Those that have landed: closed, their steps dropped.
static POOL: Mutex<Vec<Own>> = Mutex::new(Vec::new());

/// Since the last frame-rate line: fills and copies done on the card, their
/// bytes, submissions that waited instead, refused by a check, and fills that read where a
/// copy at its place ahead of them takes its bytes from ([`read_behind_placed`]).
static DONE: [std::sync::atomic::AtomicU64; 5] = [const { std::sync::atomic::AtomicU64::new(0) }; 5];

/// Since the last frame-rate line: copies into the buffer between (the spans
/// of [`lay_out`]).
static READS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// What [`Host::card_steps`] took off a submission: the list that does it,
/// for the submission to run first, and the steps the CPU leaves out (their
/// list by address, their place in it).
pub(super) struct Taken {
    own: Own,
    steps: std::collections::HashSet<(usize, usize), std::hash::BuildHasherDefault<AddressHash>>,
    copied: Vec<(Arc<Shadow>, usize, usize)>,
    /// Copies of earlier flights it brought into other host copies, held
    /// so their host copies live as long as the list that copies them.
    _forwards: Vec<Forward>,
    /// The fills' places, lengths and places in the buffer between
    /// ([`late`]).
    sent: Vec<(usize, usize, u64)>,
    /// The fills of the submission done on the CPU (`late::landed_cpu`),
    /// behind an uncontended mutex so [`Taken::snapshot_cpu_hashes`] can hash
    /// cached title bytes right after `batch.fill()` while `runs` borrows
    /// `&self.own.list`.
    cpu: Mutex<Vec<late::CpuCheck>>,
    /// Those of them on learned pages, done when the card gets to the
    /// submission ([`put_off`]).
    put_off: Vec<(usize, usize, usize)>,
    /// The slots it fills, if they are written later ([`Host::card_steps`]).
    slots: Option<Slots>,
}

/// Places the title writes after the submission that reads them was sent.
///
/// Without card steps a submission behind flights waits for them, and all its
/// fills read title memory after that; on the console the card reads a
/// constant buffer when the draw runs. Taken, the submission is sent at once:
/// the fills done on the card take their bytes then, and so do the ones left
/// to the CPU, which no flight writes and are done while it is prepared. The
/// title counts on the later moment: some constant buffers (at the boat five
/// places of 240 bytes to 32 KiB read on the card, and two of 32 and 544
/// bytes read on the CPU, the same ones frame after frame) are written again
/// by its CPU between sending and landing, and the draws get the bytes of
/// before: the skinned characters and the boat throw vertices off, a few times
/// a second, more the longer a cutscene runs and the more the camera moves
/// (`VICTORY_CARD_STEPS=1` and `2`). A check that read back what the card took
/// found every such fill's bytes changed by no write of the relay, and none
/// changed while the card's host copy was behind; with fills on the card
/// learned and those on the CPU not, the stretching stayed.
///
/// So what each fill of a taken submission read (on the card: read back from
/// the buffer between; on the CPU: the upload memory it filled) is compared
/// with title memory when the submission has landed (the title has not been
/// told: what it wrote meanwhile it wrote before the card was to read it).
/// Pages where they differ are learned, and a submission with any fill there
/// waits as without card steps. The first time is drawn with the old bytes;
/// from then on it is exact. At the boat that is about every submission card
/// steps took: 88 ms a frame against 94 without the check, and 95 without card
/// steps (the frame waits on the card; runs at one place, within their
/// spread). Only with `VICTORY_CARD_STEPS_LEARN=1`; off by default.
///
/// A page learned in loading stays learned, and every submission with a fill
/// there waits from then on, even when the title never writes it late again.
/// With `VICTORY_LEARN_FORGET=N` (8 when unset, 0 never) a submission refused
/// for a learned page keeps what its fills there read when it was refused;
/// once the wait is over that is compared with title memory, and a page found
/// the same N times running is forgotten. A difference starts its count
/// again. A forgotten page is back on the card, compared at landing, and
/// learned again if it differs. Each time a page is learned again the waits
/// it needs double, so a page the title really writes late now and then is
/// drawn with old bytes a few times and then stays learned.
mod late {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};

    const PAGE: usize = 4096;

    /// Learned pages, and how many waits running each was found the same
    /// after ([`waited`]).
    static PAGES: Mutex<Option<std::collections::HashMap<usize, u32>>> = Mutex::new(None);
    /// Pages forgotten ([`waited`]), for counting the ones learned again.
    static FORGOTTEN: Mutex<Option<std::collections::HashMap<usize, u32>>> = Mutex::new(None);
    /// What the refused submission's fills of learned pages read (place,
    /// bytes) when it was refused.
    static HELD: Mutex<Vec<(usize, Vec<u8>)>> = Mutex::new(Vec::new());
    /// Fills done on the card compared, found written again, submissions
    /// refused for a learned page; pages learned in all; fills done on the CPU
    /// compared, found written again; fills put off to the card's turn, and
    /// the submissions with them ([`super::put_off`]); fills of learned pages
    /// compared after a wait, found written; pages forgotten in all, learned
    /// again in all.
    pub(super) static COUNTS: [AtomicU64; 12] = [const { AtomicU64::new(0) }; 12];

    pub(super) fn on() -> bool {
        static ON: OnceLock<bool> = OnceLock::new();
        *ON.get_or_init(|| std::env::var_os("VICTORY_CARD_STEPS_LEARN").is_some_and(|v| v == "1"))
    }

    /// `VICTORY_LEARN_FORGET`: the waits a learned page is found the same
    /// after before it is forgotten the first time; 0 never.
    pub(super) fn forget() -> u32 {
        static N: OnceLock<u32> = OnceLock::new();
        *N.get_or_init(|| std::env::var("VICTORY_LEARN_FORGET").ok().and_then(|v| v.parse().ok()).unwrap_or(8))
    }

    /// Whether the title was found writing a page of `[from, to)` late.
    pub(super) fn written(from: usize, to: usize) -> bool {
        let pages = PAGES.lock().unwrap_or_else(|e| e.into_inner());
        pages.as_ref().is_some_and(|p| (from / PAGE..to.div_ceil(PAGE)).any(|page| p.contains_key(&page)))
    }

    /// A submission is refused for a learned page: what its fill of
    /// `[src, src + len)` reads now is kept for [`waited`].
    pub(super) fn hold(src: usize, len: usize) {
        let mut now = vec![0; len];
        if crate::host::read_into(src as *const u8, &mut now) {
            HELD.lock().unwrap_or_else(|e| e.into_inner()).push((src, now));
        }
    }

    /// The refused submission's wait is over (`waited`), or it did not wait:
    /// what [`hold`] kept compared with title memory now.
    pub(super) fn waited(waited: bool) {
        let held = std::mem::take(&mut *HELD.lock().unwrap_or_else(|e| e.into_inner()));
        if !waited || held.is_empty() {
            return;
        }
        let n = forget();
        let mut now = Vec::new();
        let mut pages = PAGES.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pages) = pages.as_mut() else { return };
        for (src, then) in held {
            now.clear();
            now.resize(then.len(), 0);
            if !crate::host::read_into(src as *const u8, &mut now) {
                continue;
            }
            COUNTS[8].fetch_add(1, Ordering::Relaxed);
            let same = now == then;
            if !same {
                COUNTS[9].fetch_add(1, Ordering::Relaxed);
            }
            for page in src / PAGE..(src + then.len()).div_ceil(PAGE) {
                let Some(clean) = pages.get_mut(&page) else { continue };
                *clean = if same { *clean + 1 } else { 0 };
                let mut forgotten = FORGOTTEN.lock().unwrap_or_else(|e| e.into_inner());
                let times = forgotten.get_or_insert_with(Default::default).entry(page).or_insert(0);
                if *clean < n.saturating_mul(1 << (*times).min(10)) {
                    continue;
                }
                *times += 1;
                drop(forgotten);
                let waits = *clean;
                pages.remove(&page);
                COUNTS[10].fetch_add(1, Ordering::Relaxed);
                tracing::info!(
                    page = format_args!("{:#x}", page * PAGE),
                    fill = format_args!("{src:#x}+{:#x}", then.len()),
                    "card steps: a learned page was found the same after {waits} waits running (VICTORY_LEARN_FORGET); \
                     fills there go on the card again"
                );
            }
        }
    }

    #[cfg(test)]
    pub(super) fn forget_pages(from: usize, to: usize) {
        let mut pages = PAGES.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = pages.as_mut() {
            for page in from / PAGE..to.div_ceil(PAGE) {
                p.remove(&page);
            }
        }
    }

    /// The submission has landed: what the fills of `sent` (place, length,
    /// place in the buffer between) read, in `back`, compared with title
    /// memory now.
    pub(super) fn landed(sent: &[(usize, usize, u64)], back: &windows::Win32::Graphics::Direct3D12::ID3D12Resource) {
        use windows::Win32::Graphics::Direct3D12::D3D12_RANGE;
        let Some(end) = sent.iter().map(|&(_, len, at)| at as usize + len).max() else {
            return;
        };
        let mut mapped: *mut std::ffi::c_void = std::ptr::null_mut();
        // SAFETY: a read-back buffer the landed list wrote, `end` bytes of it.
        if unsafe { back.Map(0, Some(&D3D12_RANGE { Begin: 0, End: end }), Some(&mut mapped)) }.is_err() || mapped.is_null() {
            return;
        }
        // SAFETY: mapped, `end` bytes.
        compare(sent, unsafe { std::slice::from_raw_parts(mapped as *const u8, end) });
        // SAFETY: mapped above; nothing written.
        unsafe { back.Unmap(0, Some(&D3D12_RANGE { Begin: 0, End: 0 })) };
    }

    /// [`landed`] with what the card read in `card`.
    pub(super) fn compare(sent: &[(usize, usize, u64)], card: &[u8]) {
        let mut now = Vec::new();
        for &(src, len, at) in sent {
            let Some(read) = card.get(at as usize..at as usize + len) else { continue };
            now.clear();
            now.resize(len, 0);
            if !crate::host::read_into(src as *const u8, &mut now) {
                continue;
            }
            COUNTS[0].fetch_add(1, Ordering::Relaxed);
            if now == read {
                continue;
            }
            COUNTS[1].fetch_add(1, Ordering::Relaxed);
            learn(src, src + len, "on the card");
        }
    }

    /// How a CPU-filled constant buffer is verified at landing.
    #[derive(Clone, Copy)]
    pub(super) enum CpuCheck {
        /// Upload memory lives in cached system RAM (`VICTORY_SCRATCH_CARD=0`):
        /// compare title memory at landing directly against `dst`.
        Direct { dst: usize, src: usize, len: usize },
        /// Upload memory lives in CPU-mapped ReBAR card memory
        /// (`VICTORY_SCRATCH_CARD=1`), where CPU reads run at ~0.09 GB/s:
        /// compare title memory at landing against the 64-bit hash of the
        /// cached title bytes snapshotted right after `batch.fill()`.
        Hashed { hash: u64, src: usize, len: usize },
    }

    #[inline]
    pub(super) fn hash_bytes(bytes: &[u8]) -> u64 {
        const K1: u64 = 0x9E37_79B9_7F4A_7C15;
        const K2: u64 = 0xBF58_476D_1CE4_E5B9;
        const K3: u64 = 0x94D0_49BB_1331_11EB;
        let mut acc = (bytes.len() as u64).wrapping_mul(K1) ^ K2;
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            let word = u64::from_le_bytes(chunk.try_into().unwrap());
            let mixed = u128::from(acc ^ word).wrapping_mul(u128::from(K1));
            acc = (mixed as u64) ^ ((mixed >> 64) as u64);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut tail = 0u64;
            for (i, &b) in rem.iter().enumerate() {
                tail |= u64::from(b) << (i * 8);
            }
            let mixed = u128::from(acc ^ tail).wrapping_mul(u128::from(K2));
            acc = (mixed as u64) ^ ((mixed >> 64) as u64);
        }
        acc ^= acc >> 30;
        acc = acc.wrapping_mul(K2);
        acc ^= acc >> 27;
        acc = acc.wrapping_mul(K3);
        acc ^ (acc >> 31)
    }

    /// Snapshots cached title memory for `cpu` into [`CpuCheck::Hashed`]
    /// entries so [`landed_cpu`] never reads uncached ReBAR card memory
    /// (`VICTORY_SCRATCH_CARD=1`).
    pub(super) fn snapshot_hashes(cpu: &mut Vec<CpuCheck>) {
        if cpu.is_empty() {
            return;
        }
        const FEW: usize = 96;
        const PART: usize = 64;
        if cpu.len() < FEW {
            let mut buf = Vec::new();
            let mut out = Vec::with_capacity(cpu.len());
            for &entry in cpu.iter() {
                match entry {
                    CpuCheck::Direct { src, len, .. } => {
                        buf.clear();
                        buf.resize(len, 0);
                        if crate::host::read_into(src as *const u8, &mut buf) {
                            out.push(CpuCheck::Hashed { hash: hash_bytes(&buf), src, len });
                        }
                    }
                    hashed @ CpuCheck::Hashed { .. } => out.push(hashed),
                }
            }
            *cpu = out;
            return;
        }
        use std::sync::atomic::AtomicBool;
        let n = cpu.len();
        let hashes: Vec<AtomicU64> = (0..n).map(|_| AtomicU64::new(0)).collect();
        let valid: Vec<AtomicBool> = (0..n).map(|_| AtomicBool::new(false)).collect();
        let entries = cpu.as_slice();
        crate::shadow::wide_each_scoped(n, PART, &|lo, hi| {
            let mut buf = Vec::new();
            for i in lo..hi {
                match entries[i] {
                    CpuCheck::Direct { src, len, .. } => {
                        buf.clear();
                        buf.resize(len, 0);
                        if crate::host::read_into(src as *const u8, &mut buf) {
                            hashes[i].store(hash_bytes(&buf), Ordering::Relaxed);
                            valid[i].store(true, Ordering::Relaxed);
                        }
                    }
                    CpuCheck::Hashed { hash, .. } => {
                        hashes[i].store(hash, Ordering::Relaxed);
                        valid[i].store(true, Ordering::Relaxed);
                    }
                }
            }
        });
        let mut out = Vec::with_capacity(n);
        for (i, entry) in cpu.iter().enumerate() {
            if !valid[i].load(Ordering::Relaxed) {
                continue;
            }
            let (src, len) = match *entry {
                CpuCheck::Direct { src, len, .. } | CpuCheck::Hashed { src, len, .. } => (src, len),
            };
            out.push(CpuCheck::Hashed {
                hash: hashes[i].load(Ordering::Relaxed),
                src,
                len,
            });
        }
        *cpu = out;
    }

    /// Calls `f` with a predicate reporting whether every page of `[from, to)`
    /// is already in `PAGES` (locking `PAGES` once for a whole submission).
    pub(super) fn with_learned_filter<R>(f: impl FnOnce(&dyn Fn(usize, usize) -> bool) -> R) -> R {
        let pages = PAGES.lock().unwrap_or_else(|e| e.into_inner());
        let check = |from: usize, to: usize| {
            from < to && pages.as_ref().is_some_and(|p| (from / PAGE..to.div_ceil(PAGE)).all(|page| p.contains_key(&page)))
        };
        f(&check)
    }

    /// The submission has landed: the fills of it the CPU did when it was
    /// sent compared with title memory now.
    pub(super) fn landed_cpu(cpu: &[CpuCheck]) {
        let mut now = Vec::new();
        for &entry in cpu {
            let (src, len) = match entry {
                CpuCheck::Direct { src, len, .. } | CpuCheck::Hashed { src, len, .. } => (src, len),
            };
            now.clear();
            now.resize(len, 0);
            if !crate::host::read_into(src as *const u8, &mut now) {
                continue;
            }
            COUNTS[4].fetch_add(1, Ordering::Relaxed);
            let same = match entry {
                CpuCheck::Direct { dst, .. } => {
                    // SAFETY: the submission's upload memory, alive until its
                    // lists are reset, after this.
                    let read = unsafe { std::slice::from_raw_parts(dst as *const u8, len) };
                    now == read
                }
                CpuCheck::Hashed { hash, .. } => hash_bytes(&now) == hash,
            };
            if same {
                continue;
            }
            COUNTS[5].fetch_add(1, Ordering::Relaxed);
            learn(src, src + len, "on the CPU");
        }
    }

    fn learn(from: usize, to: usize, by: &str) {
        let mut pages = PAGES.lock().unwrap_or_else(|e| e.into_inner());
        let pages = pages.get_or_insert_with(Default::default);
        for page in from / PAGE..to.div_ceil(PAGE) {
            if pages.insert(page, 0).is_none() {
                COUNTS[3].fetch_add(1, Ordering::Relaxed);
                let forgotten = FORGOTTEN.lock().unwrap_or_else(|e| e.into_inner());
                let again = forgotten.as_ref().is_some_and(|f| f.get(&page).is_some_and(|&t| t > 0));
                if again {
                    COUNTS[11].fetch_add(1, Ordering::Relaxed);
                }
                tracing::info!(
                    page = format_args!("{:#x}", page * PAGE),
                    fill = format_args!("{from:#x}+{:#x}", to - from),
                    by,
                    again,
                    "card steps: the title wrote a constant buffer after the submission that reads it was sent; fills \
                     there wait from now on"
                );
            }
        }
    }

    #[cfg(test)]
    pub(super) fn reset() {
        *PAGES.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Why a submission is refused for [`late`].
const WRITTEN_LATE: &str = "a fill reads a place the title was found writing after sending";

/// `VICTORY_LATE_FILLS=1`: a submission with fills on learned pages
/// ([`late`]) is not refused when those fills read nothing a flight writes
/// and none is done on the card. The CPU leaves them out when it prepares the
/// submission; the card waits on a fence of ours before running it, and a
/// thread of ours does them and signals that fence once the card has run
/// everything sent before. So they read title memory when the card gets to
/// the submission, as on the console, and the rest of it no longer waits.
///
/// In play every submission that still waited waited for this, with the
/// card idle behind us.
/// The submission [`Host::card_steps`] gave nothing for is past its wait for
/// flights (`waited`), or did not wait ([`late`]).
pub(super) fn waited(waited: bool) {
    if late::on() && late::forget() > 0 {
        late::waited(waited);
    }
}

pub(super) mod put_off {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Condvar, Mutex, OnceLock};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Graphics::Direct3D12::{D3D12_FENCE_FLAG_NONE, ID3D12Device, ID3D12Fence};
    use windows::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};

    pub(in super::super) fn on() -> bool {
        static ON: OnceLock<bool> = OnceLock::new();
        *ON.get_or_init(|| std::env::var_os("VICTORY_LATE_FILLS").is_some_and(|v| v == "1"))
    }

    struct Fence(ID3D12Fence);
    // SAFETY: D3D12 fences are free-threaded.
    unsafe impl Send for Fence {}
    unsafe impl Sync for Fence {}

    struct Job {
        card: Fence,
        after: u64,
        fills: Vec<(usize, usize, usize)>,
        value: u64,
    }

    static JOBS: Mutex<VecDeque<Job>> = Mutex::new(VecDeque::new());
    static MOVED: Condvar = Condvar::new();
    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn ours(device: &ID3D12Device) -> Option<&'static Fence> {
        static OURS: OnceLock<Option<Fence>> = OnceLock::new();
        OURS.get_or_init(|| {
            // SAFETY: a plain fence of our own.
            let fence = Fence(unsafe { device.CreateFence::<ID3D12Fence>(0, D3D12_FENCE_FLAG_NONE) }.ok()?);
            let signals = Fence(fence.0.clone());
            if let Err(e) = std::thread::Builder::new().name("victory-late-fills".into()).spawn(move || worker(signals)) {
                tracing::warn!(error = %e, "no thread for fills put off to the card's turn: they are done when prepared");
                return None;
            }
            tracing::info!("fills on learned pages are done when the card gets to their submission (VICTORY_LATE_FILLS=1)");
            Some(fence)
        })
        .as_ref()
    }

    /// The fills `fills` (upload memory, place, length) of the submission
    /// sent after `card` reaches `after`: the fence and value the queue is to
    /// wait for before it. `None`: done now.
    pub(in super::super) fn send(
        device: &ID3D12Device,
        card: &ID3D12Fence,
        after: u64,
        fills: Vec<(usize, usize, usize)>,
    ) -> Option<(ID3D12Fence, u64)> {
        let Some(fence) = ours(device) else {
            for &(dst, src, len) in &fills {
                crate::host::copy_mapped(dst as *mut u8, src as *const u8, len, false);
            }
            return None;
        };
        super::late::COUNTS[6].fetch_add(fills.len() as u64, Ordering::Relaxed);
        super::late::COUNTS[7].fetch_add(1, Ordering::Relaxed);
        let value = NEXT.fetch_add(1, Ordering::Relaxed) + 1;
        JOBS.lock().unwrap_or_else(|e| e.into_inner()).push_back(Job {
            card: Fence(card.clone()),
            after,
            fills,
            value,
        });
        MOVED.notify_one();
        Some((fence.0.clone(), value))
    }

    fn worker(signals: Fence) {
        crate::cores::keep_on_fast_cores("victory-late-fills");
        // SAFETY: a plain event of our own.
        let event: Option<HANDLE> = unsafe { CreateEventW(None, false, false, None) }.ok();
        loop {
            let job = {
                let mut jobs = JOBS.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if let Some(job) = jobs.pop_front() {
                        break job;
                    }
                    jobs = MOVED.wait(jobs).unwrap_or_else(|e| e.into_inner());
                }
            };
            // SAFETY: live fences and our event. (A removed device reads
            // every value as reached.)
            unsafe {
                if job.card.0.GetCompletedValue() < job.after {
                    match event {
                        Some(event) if job.card.0.SetEventOnCompletion(job.after, event).is_ok() => {
                            WaitForSingleObject(event, INFINITE);
                        }
                        _ => {
                            while job.card.0.GetCompletedValue() < job.after {
                                std::thread::yield_now();
                            }
                        }
                    }
                }
            }
            let fills = std::panic::AssertUnwindSafe(&job.fills);
            let done = std::panic::catch_unwind(|| {
                for &(dst, src, len) in fills.iter() {
                    crate::host::copy_mapped(dst as *mut u8, src as *const u8, len, false);
                }
            });
            if done.is_err() {
                tracing::warn!("a fill put off to the card's turn failed: the card runs its submission anyway");
            }
            // (Write-combined upload memory: out to memory before the card is
            // let go.)
            std::sync::atomic::fence(Ordering::SeqCst);
            // SAFETY: our fence. Always signalled: the queue waits for it.
            let _ = unsafe { signals.0.Signal(job.value) };
        }
    }
}

/// The descriptor slots a submission's steps on the card fill: each is
/// made a view of the bytes the list copies into the buffer between
/// ([`Own`]) for them (heap, index, address, bytes).
pub(super) struct Slots {
    ops: Vec<(usize, u32, u64, u32)>,
    between: ID3D12Resource,
    parts: usize,
}

// SAFETY: D3D12 objects are free-threaded; the slots are written by one
// thread, once.
unsafe impl Send for Slots {}

impl Slots {
    /// By the sender ([`crate::host::off_line`], from Biskwit/VIctory-reloaded
    /// 821867c), on the threads of the heaps' records, which it has just
    /// waited for, not on those the line's thread puts title bytes under
    /// flights' writes with: those were 1.4 ms a frame longer beside the
    /// sender's slots (split-now-off-1..3). (11,000 slots a frame in a
    /// street, two descriptors each: on several threads, a slot always on
    /// the same one, in the steps' order.)
    pub(super) fn write(self) {
        let Slots { ops, between, parts } = self;
        // SAFETY: a live buffer.
        let buffer_gpu = unsafe { between.GetGPUVirtualAddress() };
        crate::land::each_view(true, parts, &|part| {
            crate::descriptor::constant_slots_batch(
                &between,
                buffer_gpu,
                ops.iter()
                    .copied()
                    .filter(|&(_, index, _, _)| index as usize / 4 % parts == part),
            );
        });
    }
}

impl Taken {
    pub(super) fn list(&self) -> &HostList {
        &self.own.list
    }

    /// The slots left for later, to write before the submission's lists go
    /// to the queue.
    pub(super) fn slots(&mut self) -> Option<Slots> {
        self.slots.take()
    }

    /// Whether step `i` of `list` is done by this.
    pub(super) fn takes(&self, list: &HostList, i: usize) -> bool {
        self.steps.contains(&(std::ptr::from_ref(list) as usize, i))
    }

    /// The fills done when the card gets to the submission ([`put_off`]).
    pub(super) fn put_off(&self) -> Vec<(usize, usize, usize)> {
        self.put_off.clone()
    }

    /// Snapshots CPU-fill hashes from cached title memory after `batch.fill()`
    /// so [`Taken::landed`] never reads back uncached ReBAR card scratch
    /// (`VICTORY_SCRATCH_CARD=1`).
    pub(super) fn snapshot_cpu_hashes(&self) {
        if late::on() {
            late::snapshot_hashes(&mut self.cpu.lock().unwrap_or_else(|e| e.into_inner()));
        }
    }

    fn copied(&self) -> impl Iterator<Item = Writer> {
        self.copied.iter().map(|(shadow, from, to)| Writer {
            shadow: Some(shadow.clone()),
            from: *from,
            to: *to,
            copy: true,
        })
    }

    /// The submission has run and landed: the list and its buffer are free.
    pub(super) fn landed(self) {
        if late::on() {
            if let Some(back) = &self.own.back {
                late::landed(&self.sent, back);
            }
            let cpu = self.cpu.into_inner().unwrap_or_else(|e| e.into_inner());
            late::landed_cpu(&cpu);
        }
        // The host copies its steps held go; its commands stay until the
        // next use resets it.
        self.own.list.deferred().clear();
        POOL.lock().unwrap_or_else(|e| e.into_inner()).push(self.own);
    }
}

impl Host {
    /// With flights in the air: if what keeps `runs` from being prepared
    /// now is reads of title memory that can all be done on the card
    /// ([`stage`]), the list that does them. `None` if nothing is in the
    /// way or the old wait is due. Under the submission lock. With `later`
    /// the slots it fills are not written here but kept in it
    /// ([`Taken::slots`]).
    pub(super) fn card_steps(&self, runs: &[&HostList], later: bool) -> Option<Taken> {
        if stage() == 0 || !relay_exact() {
            return None;
        }
        let (written, copies) = {
            let line = line();
            if line.blocking().is_empty() {
                return None;
            }
            (line.blocking().clone(), copies(&line))
        };
        let blocked = blocked_by(&written, runs, false).is_some();
        let mut forwards = Vec::new();
        let seen = copied_reads(&copies, runs, forward_on().then_some(&mut forwards));
        if let Some(seen) = seen {
            COPIED[usize::from(seen.host)].fetch_add(1, Ordering::Relaxed);
        }
        if !blocked && seen.is_none() && forwards.is_empty() {
            return None;
        }
        let taken = match seen {
            Some(seen) => Err(seen.why()),
            None => self.take_steps(&written, runs, forwards, later),
        };
        match taken {
            Ok(taken) => taken,
            Err(why) => {
                DONE[3].fetch_add(1, Ordering::Relaxed);
                count_refusal(why);
                #[cfg(feature = "diagnostics")]
                refused(seen.map_or(why, |seen| seen.named()));
                let _ = why;
                None
            }
        }
    }

    fn take_steps(&self, written: &[(usize, usize)], runs: &[&HostList], forwards: Vec<Forward>, later: bool) -> Result<Option<Taken>, &'static str> {
        let mut spent = crate::timeline::span("steps on the card: chosen");
        let (mut does, steps) = does_of(written, runs);
        let serve = placed_fills();
        let by_source = !serve && placed_reads() && read_behind_placed(&mut does, written) > 0;
        if by_source && placed_read_on_cpu(&does, written) {
            return Err(PLACED_READER);
        }
        let mut served = Vec::new();
        let chosen = plan_with(&does, stage(), placed_order() || by_source || serve, serve, &mut None, &mut served)?;
        // Every fill of the submission, taken or not: one done on the CPU is
        // done now too, not after the wait ([`late`]).
        let mut learned = Vec::new();
        if late::on() {
            learned = (0..does.len())
                .filter(|&i| matches!(does[i], Does::Fill { src, len, .. } if late::written(src, src + len)))
                .collect();
        }
        // ([`put_off`]: unless one is read on the card, or reads what a flight
        // writes.)
        if !learned.is_empty()
            && (!put_off::on()
                || learned.iter().any(|&i| {
                    matches!(does[i], Does::Fill { asked: true, .. }) || chosen.iter().any(|&(c, _)| c == i)
                }))
        {
            late::COUNTS[2].fetch_add(1, Ordering::Relaxed);
            if late::forget() > 0 {
                for d in &does {
                    if let Does::Fill { src, len, .. } = *d
                        && late::written(src, src + len)
                    {
                        late::hold(src, len);
                    }
                }
            }
            return Err(WRITTEN_LATE);
        }
        if chosen.is_empty() && served.is_empty() && forwards.is_empty() {
            return Ok(None);
        }
        // The fills given a copy at its place's bytes: the slot, and where in
        // that copy's host copy on the card they are. Checked before anything
        // is recorded or written.
        let shown = show_placed(written, runs, &does, &steps, &served)?;
        spent.next("steps on the card: what holds their bytes");
        let mut writers = {
            let line = line();
            let mut all = writers(&line.line);
            all.extend(line.landing.iter().map(|w| Writer {
                shadow: w.shadow.clone(),
                ..*w
            }));
            all
        };
        let mut ops: Vec<Op> = Vec::with_capacity(chosen.len());
        // The places read (host copy, address, bytes, level), by their number
        // in `read_at`: where in the buffer between their bytes are is laid
        // out once all are known ([`lay_out`]), and `Op::at` holds the number
        // until then.
        let mut places: HashMap<(usize, usize, usize, u32), usize> = HashMap::default();
        let mut read_at: Vec<Place> = Vec::new();
        // The host copy each of `read_at` reads.
        let mut read_from: Vec<Arc<Shadow>> = Vec::new();
        // Some 2,800 fills a frame, of a few hundred places: what holds each
        // is looked for once, as long as no copy is added to the writers.
        let mut held: HashMap<(usize, usize), Arc<Shadow>> = HashMap::default();
        let mut room = HashMap::default();
        for &(i, level) in &chosen {
            let Some(((src, _), (dst, _))) = reads_writes(&does[i]) else {
                continue;
            };
            let (Does::Copy { len, .. } | Does::Fill { len, .. }) = does[i] else {
                continue;
            };
            if len == 0 {
                return Err("nothing to read");
            }
            let from = match held.get(&(src, len)) {
                Some(from) => from.clone(),
                None => {
                    let from = holder(&writers, src, src + len)?;
                    held.insert((src, len), from.clone());
                    from
                }
            };
            let to = match does[i] {
                Does::Copy { .. } => {
                    let to = holder(&writers, dst, dst + len)?;
                    if elsewhere(&does, Arc::as_ptr(&to) as usize, dst, dst + len) {
                        return Err("another host copy of what it writes is read");
                    }
                    if !mapped(dst, dst + len, &mut room) {
                        return Err("not all of what it writes is mapped");
                    }
                    // What the steps behind it read of it is in that host
                    // copy, or nowhere.
                    writers.push(Writer {
                        shadow: Some(to.clone()),
                        from: dst,
                        to: dst + len,
                        copy: true,
                    });
                    held.clear();
                    To::Copy(to, dst)
                }
                _ => match fill_to(runs, steps[i]) {
                    Some(FillTo::Slot(heap, index)) => To::Slot(heap, index),
                    Some(FillTo::Buffer(buffer, offset)) => To::Buffer(buffer, offset),
                    None => continue,
                },
            };
            let place = (Arc::as_ptr(&from) as usize, src, len, level);
            let number = match places.get(&place) {
                Some(&number) => number,
                None => {
                    if !mapped(src, src + len, &mut room) {
                        return Err("not all of what it reads is mapped");
                    }
                    let number = read_at.len();
                    read_at.push(Place { from: place.0, src, len, level, slot: false, at: 0 });
                    read_from.push(from.clone());
                    places.insert(place, number);
                    number
                }
            };
            // A constant buffer view must be on 256 bytes in the buffer.
            read_at[number].slot |= matches!(to, To::Slot(..));
            ops.push(Op {
                from: (from, src),
                len,
                at: number as u64,
                level,
                to,
            });
        }
        let read_spans = lay_out(&mut read_at, join_gap());
        let end = read_spans.iter().map(|s| s.at + s.len as u64).max().unwrap_or(0);
        if end > BETWEEN {
            return Err("too much at once");
        }
        for op in &mut ops {
            op.at = read_at[op.at as usize].at;
        }
        // Copies of earlier flights brought into another host copy
        // ([`forward_on`]): their places in the buffer between, after the
        // reads (on 256 bytes, as the reads' own places are laid out).
        let mut end = end.next_multiple_of(256);
        let mut forwarded = Vec::with_capacity(forwards.len());
        for f in &forwards {
            let len = (f.end - f.at) as u64;
            if end + len > BETWEEN {
                return Err("too much at once");
            }
            forwarded.push(end);
            end = (end + len).next_multiple_of(256);
        }
        spent.next("steps on the card: the list");
        let Some(own) = self.own_list() else {
            return Err("no host list or buffer for it");
        };
        // First every refresh, then the writes: the bytes compared with are
        // the title's. (One step for each host copy, over all that is read of
        // it: a flush brings a copy up to date from the first range asked for
        // to the last, whatever the steps.)
        let mut spans: ByCopy<(Arc<Shadow>, usize, usize)> = ByCopy::default();
        for op in &ops {
            let to = match &op.to {
                To::Copy(to, dst) => Some((to, *dst)),
                _ => None,
            };
            for (shadow, at) in std::iter::once((&op.from.0, op.from.1)).chain(to) {
                let span = spans.entry(Arc::as_ptr(shadow) as usize).or_insert_with(|| (shadow.clone(), at, at + op.len));
                (span.1, span.2) = (span.1.min(at), span.2.max(at + op.len));
            }
        }
        for (shadow, from, to) in spans.into_values() {
            shadow.refresh(&own.list, from as u64, (to - from) as u64);
        }
        let mut copied = Vec::new();
        for op in &ops {
            if let To::Copy(to, dst) = &op.to {
                to.gpu_writes(&own.list, *dst as u64, op.len as u64);
                copied.push((to.clone(), *dst, *dst + op.len));
            }
        }
        #[cfg(feature = "diagnostics")]
        own.list.note_op(|| {
            format!(
                "{} copies of title memory done on the card and {} brought into other host copies, {end} bytes (VICTORY_CARD_STEPS)",
                ops.len(),
                forwards.len()
            )
        });
        // (No level when every taken fill is shown a copy at its place and
        // nothing is brought into another host copy: our list then goes to
        // the card empty.)
        let levels = match ops.iter().map(|op| op.level).max() {
            Some(level) => level + 1,
            None => u32::from(!forwards.is_empty()),
        };
        // Collect buffers touched only by later levels so level 0 emits one
        // deduplicated resource-scoped UAV barrier batch covering all levels.
        let mut later_uav: Vec<&ID3D12Resource> = Vec::new();
        if levels > 1 {
            for s in read_spans.iter().filter(|s| s.level > 0) {
                later_uav.push(&read_from[s.first].buffer);
            }
            for op in ops.iter().filter(|op| op.level > 0) {
                match &op.to {
                    To::Copy(to, _) => later_uav.push(&to.buffer),
                    To::Buffer(buffer, _) => later_uav.push(buffer),
                    To::Slot(..) => {}
                }
            }
        }
        for level in 0..levels {
            // One copy for each span of places of this level.
            let mut reads: Vec<(&ID3D12Resource, u64, u64, u64)> = read_spans
                .iter()
                .filter(|s| s.level == level)
                .map(|s| {
                    let from = &read_from[s.first];
                    (&from.buffer, from.offset(s.src as u64), s.at, s.len as u64)
                })
                .collect();
            let mut writes = Vec::new();
            // Those first: what the submission's copies write over them
            // comes after.
            for (f, &at) in forwards.iter().zip(&forwarded).filter(|_| level == 0) {
                let len = (f.end - f.at) as u64;
                reads.push((&f.from.buffer, f.from.offset(f.at as u64), at, len));
                writes.push((&f.to.buffer, f.to.offset(f.at as u64), at, len));
            }
            for op in ops.iter().filter(|op| op.level == level) {
                let len = op.len as u64;
                match &op.to {
                    To::Copy(to, dst) => writes.push((&to.buffer, to.offset(*dst as u64), op.at, len)),
                    To::Buffer(buffer, offset) => writes.push((buffer, *offset, op.at, len)),
                    To::Slot(..) => {}
                }
            }
            let first_uav = (level == 0).then_some(later_uav.as_slice());
            record(first_uav, &own.list.list, &own.between, &reads, &writes);
        }
        // What the fills read, read back ([`late`]): each place once, and
        // where its bytes are in the buffer between.
        let mut sent: Vec<(usize, usize, u64)> = Vec::new();
        if let Some(back) = own.back.as_ref().filter(|_| late::on() && end > 0) {
            // (The buffer between is readable as constants and as a copy
            // source after the last level.)
            // SAFETY: an open list; both buffers live and `BETWEEN` long.
            unsafe { own.list.list.CopyBufferRegion(back, 0, &own.between, 0, end) };
            let mut seen: HashMap<(usize, usize), ()> = HashMap::default();
            for op in ops.iter().filter(|op| !matches!(op.to, To::Copy(..))) {
                if seen.insert((op.from.1, op.len), ()).is_none() {
                    sent.push((op.from.1, op.len, op.at));
                }
            }
        }
        own.list.close();
        // SAFETY: a live buffer.
        let gpu = unsafe { own.between.GetGPUVirtualAddress() };
        spent.next("steps on the card: the slots");
        let parts = if ops.len() < 256 { 1 } else { 8 };
        // With `later` (`VICTORY_OFF_LINE`): kept for the thread that sends
        // the submission ([`Slots::write`]); else written here, as always.
        let slots = if later {
            Some(Slots {
                ops: ops
                    .iter()
                    .filter_map(|op| match op.to {
                        To::Slot(heap, index) => Some((heap, index, gpu + op.at, op.len as u32)),
                        _ => None,
                    })
                    .collect(),
                between: own.between.clone(),
                parts,
            })
        } else {
            // (11,000 slots a frame in a street, two descriptors each: on
            // several threads, a slot always on the same one, in the steps'
            // order.)
            crate::land::each_under(parts, &|part| {
                crate::descriptor::constant_slots_batch(
                    &own.between,
                    gpu,
                    ops.iter().filter_map(|op| match op.to {
                        To::Slot(heap, index) if index as usize / 4 % parts == part => {
                            Some((heap, index, gpu + op.at, op.len as u32))
                        }
                        _ => None,
                    }),
                );
            });
            None
        };
        // The fills shown a copy at its place are written here in both
        // cases: they are not among `ops`, so no slot is written twice.
        for s in &shown {
            crate::descriptor::constant_slot(s.heap, s.index, &s.shadow.buffer, s.gpu, s.len);
        }
        let copies = ops.iter().filter(|op| matches!(op.to, To::Copy(..))).count();
        DONE[0].fetch_add((ops.len() - copies) as u64, Ordering::Relaxed);
        DONE[1].fetch_add(copies as u64, Ordering::Relaxed);
        DONE[2].fetch_add(ops.iter().map(|op| op.len as u64).sum(), Ordering::Relaxed);
        SERVED.fetch_add(shown.len() as u64, Ordering::Relaxed);
        READS.fetch_add(read_spans.len() as u64, Ordering::Relaxed);
        COPIED[2].fetch_add(forwards.len() as u64, Ordering::Relaxed);
        COPIED[3].fetch_add(forwards.iter().map(|f| (f.end - f.at) as u64).sum(), Ordering::Relaxed);
        #[cfg(feature = "diagnostics")]
        noted(&ops);
        spent.end();
        let put_off: std::collections::HashSet<(usize, usize), std::hash::BuildHasherDefault<AddressHash>> =
            learned.iter().map(|&i| steps[i]).collect();
        let steps: std::collections::HashSet<(usize, usize), std::hash::BuildHasherDefault<AddressHash>> =
            chosen.iter().map(|&(i, _)| steps[i]).chain(served.iter().map(|&(i, _)| steps[i])).collect();
        // The fills left to the CPU: done when the submission is prepared,
        // now, into upload memory that holds them until its lists are reset.
        let mut cpu = Vec::new();
        let mut later = Vec::new();
        if late::on() {
            late::with_learned_filter(|all_learned| {
                for list in runs {
                    let at = std::ptr::from_ref::<HostList>(list) as usize;
                    for (i, step) in list.deferred().copies.iter().enumerate() {
                        if let &Step::Fill(dst, src, len, _) = step
                            && !steps.contains(&(at, i))
                        {
                            if put_off.contains(&(at, i)) {
                                later.push((dst, src, len));
                            } else if !all_learned(src, src + len) {
                                cpu.push(late::CpuCheck::Direct { dst, src, len });
                            }
                        }
                    }
                }
            });
        }
        let mut steps = steps;
        steps.extend(put_off);
        Ok(Some(Taken {
            own,
            steps,
            copied,
            _forwards: forwards,
            sent,
            cpu: Mutex::new(cpu),
            put_off: later,
            slots,
        }))
    }

    /// A list of ours open for recording, and its buffer.
    fn own_list(&self) -> Option<Own> {
        let pooled = POOL.lock().unwrap_or_else(|e| e.into_inner()).pop();
        if let Some(own) = pooled {
            own.list.reset();
            return Some(own);
        }
        let between = self.uav_buffer(BETWEEN)?;
        name(&between, || "copies of title memory on the card".into());
        let list = self.new_list().ok()?;
        let back = if late::on() { self.read_back_buffer(BETWEEN) } else { None };
        Some(Own { list, between, back })
    }
}

/// Diagnostics: the copies and fills done on the card since the last
/// frame-rate line, by bytes, host copy read and host copy written (start
/// and length; zeros for a fill): how many, and the last title addresses.
#[cfg(feature = "diagnostics")]
type Noted = std::collections::HashMap<(usize, (u64, u64), (u64, u64)), (u64, usize, usize)>;
#[cfg(feature = "diagnostics")]
static NOTED: Mutex<Option<Noted>> = Mutex::new(None);

#[cfg(feature = "diagnostics")]
fn noted(ops: &[Op]) {
    let mut noted = NOTED.lock().unwrap_or_else(|e| e.into_inner());
    let noted = noted.get_or_insert_with(Default::default);
    for op in ops {
        let (to, dst) = match &op.to {
            To::Copy(to, dst) => (to.span(), *dst),
            To::Slot(..) | To::Buffer(..) => ((0, 0), 0),
        };
        let e = noted.entry((op.len, op.from.0.span(), to)).or_default();
        *e = (e.0 + 1, op.from.1, dst);
    }
}

/// Why submissions were refused since the last line, and how often (few a frame: a list is enough).
static REFUSALS: std::sync::Mutex<Vec<(&'static str, u32)>> = std::sync::Mutex::new(Vec::new());

fn count_refusal(why: &'static str) {
    let mut all = REFUSALS.lock().unwrap_or_else(|e| e.into_inner());
    match all.iter_mut().find(|(w, _)| std::ptr::eq(*w, why)) {
        Some((_, n)) => *n += 1,
        None => all.push((why, 1)),
    }
}

/// For the frame-rate line.
pub(super) fn log(frames: f64) {
    if stage() == 0 {
        return;
    }
    let refusals = std::mem::take(&mut *REFUSALS.lock().unwrap_or_else(|e| e.into_inner()));
    if !refusals.is_empty() {
        let all: Vec<String> = refusals.iter().map(|(why, n)| format!("{:.2} {why}", f64::from(*n) / frames)).collect();
        tracing::info!("submissions refused for the card's steps, per frame: {}", all.join("; "));
    }
    let d: Vec<f64> = DONE.iter().map(|d| d.swap(0, Ordering::Relaxed) as f64 / frames).collect();
    tracing::info!(
        "steps done on the card instead of waiting for flights, per frame (VICTORY_CARD_STEPS={}): {:.2} fills, {:.2} buffer \
         copies, {:.1} KB in {:.1} copies into the buffer between (VICTORY_CARD_STEPS_JOIN={}); {:.2} submissions refused \
         and waited; {:.2} fills read where a copy at its place takes its bytes from (VICTORY_PLACED_READS)",
        stage(),
        d[0],
        d[1],
        d[2] / 1024.0,
        READS.swap(0, Ordering::Relaxed) as f64 / frames,
        join_gap(),
        d[3],
        d[4],
    );
    let c: Vec<f64> = COPIED.iter().map(|c| c.swap(0, Ordering::Relaxed) as f64 / frames).collect();
    if stage() >= 2 {
        tracing::info!(
            "card steps, copies done on the card read before they landed, per frame (VICTORY_CARD_FORWARD={}): {:.2}              submissions refused for a refresh of another host copy, {:.2} for a read on the CPU; {:.2} brought into the              other host copy on the card, {:.1} KB",
            u8::from(forward_on()),
            c[0],
            c[1],
            c[2],
            c[3] / 1024.0,
        );
    }
    let served = SERVED.swap(0, Ordering::Relaxed) as f64 / frames;
    if placed_fills() {
        tracing::info!(
            "fills behind a copy at its place shown that copy's bytes on the card, per frame (VICTORY_PLACED_FILLS=1): {served:.2}"
        );
    }
    if late::on() {
        // (Index 3 counts in all, the others since the last line.)
        let c: Vec<f64> = late::COUNTS
            .iter()
            .enumerate()
            .map(|(i, c)| if matches!(i, 3 | 10 | 11) { 0.0 } else { c.swap(0, Ordering::Relaxed) as f64 / frames })
            .collect();
        tracing::info!(
            "card steps, places the title writes after sending (VICTORY_CARD_STEPS_LEARN), per frame: {:.1} fills on the card \
             and {:.1} on the CPU compared at landing, {:.2} and {:.2} found written again, {:.2} submissions waited for a \
             learned page; {} pages learned; {:.1} fills in {:.2} submissions done when the card got to them \
             (VICTORY_LATE_FILLS)",
            c[0],
            c[4],
            c[1],
            c[5],
            c[2],
            late::COUNTS[3].load(Ordering::Relaxed),
            c[6],
            c[7]
        );
        if late::forget() > 0 {
            tracing::info!(
                "card steps, learned pages let go (VICTORY_LEARN_FORGET={}), per frame: {:.2} fills of learned pages \
                 compared after their wait, {:.2} found written; in all {} pages forgotten, {} learned again",
                late::forget(),
                c[8],
                c[9],
                late::COUNTS[10].load(Ordering::Relaxed),
                late::COUNTS[11].load(Ordering::Relaxed)
            );
        }
    }
    #[cfg(feature = "diagnostics")]
    {
        let noted = NOTED.lock().unwrap_or_else(|e| e.into_inner()).take().unwrap_or_default();
        let mut noted: Vec<_> = noted.into_iter().collect();
        noted.sort_unstable_by_key(|(_, e)| std::cmp::Reverse(e.0));
        for ((len, from, to), (n, src, dst)) in noted.into_iter().take(5) {
            let n = n as f64 / frames;
            if to.1 == 0 {
                tracing::info!("done on the card, per frame: {n:.2} fills of {len:#x} bytes from the host copy of {:#x}+{:#x} (last {src:#x})", from.0, from.1);
            } else {
                tracing::info!(
                    "done on the card, per frame: {n:.2} copies of {len:#x} bytes from the host copy of {:#x}+{:#x} (last {src:#x}) \
                     to that of {:#x}+{:#x} (last {dst:#x})",
                    from.0,
                    from.1,
                    to.0,
                    to.1
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(from: usize, src: usize, len: usize, level: u32, slot: bool) -> Place {
        Place { from, src, len, level, slot, at: 0 }
    }

    /// Every place's bytes lie in a span of its host copy and level, as far
    /// from the span's start in the buffer as in title memory; spans do not
    /// meet; slots are on 256 bytes.
    fn laid_out_right(places: &[Place], spans: &[Span]) {
        for p in places {
            assert!(!p.slot || p.at.is_multiple_of(256), "{p:?}");
            spans
                .iter()
                .find(|s| {
                    places[s.first].from == p.from
                        && s.level == p.level
                        && s.src <= p.src
                        && p.src + p.len <= s.src + s.len
                        && s.at + (p.src - s.src) as u64 == p.at
                })
                .unwrap_or_else(|| panic!("no span holds {p:?}: {spans:?}"));
        }
        let mut by_at: Vec<(u64, u64)> = spans.iter().map(|s| (s.at, s.at + s.len as u64)).collect();
        by_at.sort_unstable();
        assert!(by_at.windows(2).all(|w| w[0].1 <= w[1].0), "{by_at:?}");
    }

    /// The fills of one frame's constant buffers, one after the other in the
    /// title's ring: one copy instead of one each.
    #[test]
    fn places_next_to_each_other_are_one_copy() {
        let mut places: Vec<Place> =
            (0..40).map(|n| place(7, 0x1000 + n * 0x300, if n % 2 == 0 { 0x290 } else { 0x1e0 }, 0, true)).collect();
        let spans = lay_out(&mut places, 4096);
        assert_eq!(spans.len(), 1);
        laid_out_right(&places, &spans);
    }

    /// Gaps over the limit, other host copies and other levels are copies of
    /// their own.
    #[test]
    fn far_places_other_copies_and_levels_are_apart() {
        let mut places = vec![
            place(7, 0x1000, 0x100, 0, true),
            place(7, 0x1100, 0x100, 0, true),
            place(7, 0x1200 + 8192, 0x100, 0, true),
            place(9, 0x1300, 0x100, 0, true),
            place(7, 0x1400, 0x100, 1, false),
        ];
        let spans = lay_out(&mut places, 4096);
        assert_eq!(spans.len(), 4);
        laid_out_right(&places, &spans);
    }

    /// A slot place not on 256 bytes in title memory gets a copy of its own
    /// on 256 bytes here; other places off 256 bytes keep their offset.
    #[test]
    fn slots_stay_on_256_bytes() {
        let mut places = vec![
            place(7, 0x1000, 0x100, 0, true),
            place(7, 0x1110, 0x40, 0, true),
            place(7, 0x1150, 0x40, 0, false),
            place(7, 0x1200, 0x100, 0, true),
        ];
        let spans = lay_out(&mut places, 4096);
        laid_out_right(&places, &spans);
        assert_eq!(places[1].at % 256, 0);
        assert_eq!(places[2].at % 256, 0x50);
        assert!(spans.len() <= 3, "{spans:?}");
    }

    /// No joining: every place its own copy on 256 bytes, as before.
    #[test]
    fn no_gap_is_a_copy_for_each_place() {
        let mut places: Vec<Place> = (0..5).rev().map(|n| place(7, 0x1010 + n * 0x100, 0x80, 0, n % 2 == 0)).collect();
        let spans = lay_out(&mut places, 0);
        assert_eq!(spans.len(), 5);
        assert!(places.iter().enumerate().all(|(i, p)| p.at == i as u64 * 256));
        laid_out_right(&places, &spans);
    }

    /// Places that overlap or repeat share the bytes.
    #[test]
    fn overlapping_places_share_bytes() {
        let mut places = vec![place(7, 0x2000, 0x200, 0, true), place(7, 0x2100, 0x200, 0, false), place(7, 0x2000, 0x40, 0, true)];
        let spans = lay_out(&mut places, 4096);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].len, 0x300);
        laid_out_right(&places, &spans);
    }

    #[test]
    fn largest_join_gap_does_not_wrap() {
        let mut places = vec![place(7, 0x1000, 0x100, 0, true), place(7, 0x4000, 0x100, 0, true)];
        let spans = lay_out(&mut places, usize::MAX);
        assert_eq!(spans.len(), 1);
        laid_out_right(&places, &spans);
    }

    fn copy(dst: usize, src: usize, len: usize, asked: bool) -> Does {
        Does::Copy { dst, src, len, asked }
    }

    fn fill(src: usize, len: usize, asked: bool) -> Does {
        Does::Fill { src, len, asked, to: true, slot: true }
    }

    fn stuck(src: usize, len: usize) -> Does {
        Does::Fill { src, len, asked: false, to: false, slot: false }
    }

    /// [`plan_with`] without fills served by copies at their place.
    fn plan(does: &[Does], stage: u32, by_order: bool, behind: &mut Option<(usize, usize)>) -> Result<Vec<(usize, u32)>, &'static str> {
        plan_with(does, stage, by_order, false, behind, &mut Vec::new())
    }

    /// What is done on the card, as (place, level), in stage 2.
    fn planned(does: &[Does]) -> Vec<(usize, u32)> {
        plan(does, 2, true, &mut None).unwrap()
    }

    /// The tests of the learned pages run one at a time, the registry
    /// forgotten between them: the pages are global, and heap reuse gives
    /// one test's leftovers to the next.
    fn learned_test_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        late::reset();
        guard
    }

    /// A place written between sending and landing is learned, page by page;
    /// one left alone is not.
    #[test]
    fn places_written_after_sending_are_learned() {
        let _guard = learned_test_lock();
        // Two pages of memory of our own, page-aligned, as title memory.
        let memory = vec![0u8; 4 * 4096];
        let page = (memory.as_ptr() as usize).next_multiple_of(4096);
        late::forget_pages(page, page + 2 * 4096);
        let (kept, changed) = (page, page + 4096 + 64);
        // What the card read: the bytes as they were, at 0 and 256 of the
        // buffer between.
        let sent = [(kept, 32, 0), (changed, 240, 256)];
        let card = vec![0u8; 512];
        // SAFETY: inside `memory`.
        unsafe { *(changed as *mut u8).add(88) = 1 };
        assert!(!late::written(kept, kept + 32) && !late::written(changed, changed + 240));
        late::compare(&sent, &card);
        assert!(!late::written(kept, kept + 32));
        assert!(late::written(changed, changed + 240));
        // The whole page: another constant buffer in it waits too.
        assert!(late::written(page + 4096, page + 4096 + 16));
        drop(memory);
    }

    /// A fill the CPU did into upload memory, whose place the title wrote
    /// again before landing, is learned; one that still matches is not.
    #[test]
    fn fills_done_on_the_cpu_are_learned_too() {
        let _guard = learned_test_lock();
        let memory = vec![0u8; 4 * 4096];
        let page = (memory.as_ptr() as usize).next_multiple_of(4096);
        late::forget_pages(page, page + 2 * 4096);
        let (kept, changed) = (page + 16, page + 4096 + 0xbd0);
        // The upload memory each was filled into: the bytes as they were.
        let upload = vec![0u8; 1024];
        let up = upload.as_ptr() as usize;
        let cpu = [
            late::CpuCheck::Direct { dst: up, src: kept, len: 32 },
            late::CpuCheck::Direct { dst: up + 512, src: changed, len: 0x220 },
        ];
        // SAFETY: inside `memory`.
        unsafe { *(changed as *mut u8).add(0x100) = 7 };
        late::landed_cpu(&cpu);
        assert!(!late::written(kept, kept + 32));
        assert!(late::written(changed, changed + 0x220));
        drop((memory, upload));
    }

    /// With `VICTORY_SCRATCH_CARD=1`, `snapshot_hashes` hashes cached title
    /// memory after `batch.fill()` and `landed_cpu` detects late title writes
    /// without ever dereferencing upload/ReBAR memory (`dst == 0`), on both
    /// the small inline path and the parallel `wide_each_scoped` path.
    #[test]
    fn hashed_cpu_fills_are_learned_without_reading_upload_memory() {
        let _guard = learned_test_lock();
        let memory = vec![0x3cu8; 4 * 4096];
        let page = (memory.as_ptr() as usize).next_multiple_of(4096);
        late::forget_pages(page, page + 2 * 4096);
        let (kept, changed) = (page + 16, page + 4096 + 0xbd0);
        // `dst = 0` would fault if `snapshot_hashes` or `landed_cpu` ever read it.
        // Push 128 entries to also exercise the parallel `wide_each_scoped` path (`>= 96`).
        let mut cpu: Vec<late::CpuCheck> = (0..127)
            .map(|_| late::CpuCheck::Direct { dst: 0, src: kept, len: 32 })
            .collect();
        cpu.push(late::CpuCheck::Direct { dst: 0, src: changed, len: 0x220 });
        late::snapshot_hashes(&mut cpu);
        assert_eq!(cpu.len(), 128);
        // SAFETY: inside `memory`.
        unsafe { *(changed as *mut u8).add(0x100) ^= 0x55 };
        late::landed_cpu(&cpu);
        assert!(!late::written(kept, kept + 32));
        assert!(late::written(changed, changed + 0x220));
        drop(memory);
    }

    /// Only what is asked for is taken, all of it, and a step that stands
    /// in none of their ways stays where it is.
    #[test]
    fn steps_apart_from_one_another_are_taken() {
        let does = [
            copy(1000, 5000, 100, false),
            fill(2000, 64, true),
            Does::Refresh { shadow: 1, from: 0, to: 9000 },
            copy(3000, 6000, 100, true),
            fill(1000, 64, false),
            Does::Read { from: 3100, to: 4000, asked: false },
            stuck(3100, 5),
        ];
        assert_eq!(planned(&does), [(1, 0), (3, 0)]);
        // Two fills of the same bytes.
        assert_eq!(plan(&[fill(0, 64, true), fill(32, 64, true)], 1, true, &mut None), Ok(vec![(0, 0), (1, 0)]));
        assert_eq!(plan(&[fill(0, 64, false)], 1, true, &mut None), Ok(vec![]));
        // Ends that touch are apart.
        let does = [
            copy(1000, 5000, 100, true),
            copy(900, 9000, 100, false),
            copy(1100, 9000, 5, false),
            copy(4900, 9000, 100, false),
        ];
        assert_eq!(planned(&does), [(0, 0)]);
    }

    /// What depends on a taken step, or it on it, is taken too, on the level
    /// the order of the steps asks for.
    #[test]
    fn steps_that_depend_on_one_another_are_taken_in_order() {
        let taken = copy(1000, 5000, 100, true);
        // Reads what it writes, behind and ahead of it.
        assert_eq!(planned(&[taken, fill(1099, 64, false)]), [(0, 0), (1, 1)]);
        assert_eq!(planned(&[fill(1099, 64, false), taken]), [(0, 0), (1, 1)]);
        assert_eq!(planned(&[taken, copy(7000, 1050, 10, false)]), [(0, 0), (1, 1)]);
        // Writes what it reads, and what it writes.
        assert_eq!(planned(&[copy(5099, 9000, 1, false), taken]), [(0, 0), (1, 1)]);
        assert_eq!(planned(&[taken, copy(5099, 9000, 1, false)]), [(0, 0), (1, 1)]);
        assert_eq!(planned(&[taken, copy(999, 9000, 2, false)]), [(0, 0), (1, 1)]);
        // The same list twice.
        assert_eq!(planned(&[taken, taken]), [(0, 0), (1, 1)]);
        // A chain, with steps apart from it in between, and two fills of one
        // copy on one level.
        let does = [
            copy(8000, 7000, 50, false),
            taken,
            copy(2000, 1010, 20, false),
            fill(90_000, 10, false),
            fill(2000, 20, false),
            fill(2010, 20, true),
            copy(1000, 2005, 5, false),
            fill(1000, 100, false),
        ];
        assert_eq!(planned(&does), [(1, 0), (2, 1), (4, 2), (5, 2), (6, 2), (7, 3)]);
        // A fill is in nobody's way.
        assert_eq!(planned(&[taken, fill(5000, 100, false)]), [(0, 0)]);
        // A copy ahead that a taken one only shares its source with.
        assert_eq!(planned(&[copy(7000, 5000, 10, false), taken]), [(1, 0)]);
    }

    /// A copy at its place in a list is in the way of what reads or writes its
    /// bytes behind it, not of what did ahead of it.
    #[test]
    fn copies_at_their_place_stand_in_the_way_of_what_is_behind_them() {
        let placed = Does::Placed { dst: 2000, src: 3000, len: 64 };
        let behind = |does: &[Does]| {
            let mut found = None;
            let refused = plan(does, 2, true, &mut found);
            assert!(refused.is_ok() || found.is_some() && refused == Err(BEHIND_PLACED));
            assert_eq!(plan(does, 2, false, &mut None).is_err(), does.len() > 1 && !matches!(does, [_, Does::Fill { src: 5000, .. }]));
            found
        };
        assert_eq!(behind(&[fill(2032, 64, true), placed]), None);
        assert_eq!(behind(&[placed, fill(2032, 64, true)]), Some((0, 1)));
        assert_eq!(behind(&[placed, fill(5000, 64, true)]), None);
        assert_eq!(behind(&[fill(2000, 8, true), placed, fill(2000, 8, true)]), Some((1, 2)));
        // One that writes what it copies from, and one that writes over it.
        assert_eq!(behind(&[copy(3000, 5000, 8, true), placed]), None);
        assert_eq!(behind(&[placed, copy(3000, 5000, 8, true)]), Some((0, 1)));
        assert_eq!(behind(&[copy(2060, 5000, 8, true), placed]), None);
        assert_eq!(behind(&[placed, copy(2060, 5000, 8, true)]), Some((0, 1)));
    }

    /// With `VICTORY_PLACED_FILLS`: (what is done in front, fills served by a
    /// copy at its place), or why not.
    fn serving(does: &[Does]) -> Result<(Vec<(usize, u32)>, Vec<(usize, usize)>), &'static str> {
        let mut served = Vec::new();
        plan_with(does, 2, true, true, &mut None, &mut served).map(|chosen| (chosen, served))
    }

    /// A fill behind a copy at its place that reads only what the copy writes
    /// is given the copy's bytes and stands in nobody's way; anything else
    /// behind the copy that touches its bytes refuses as before.
    #[test]
    fn fills_behind_a_copy_at_its_place_are_shown_its_bytes() {
        let placed = Does::Placed { dst: 2000, src: 3000, len: 64 };
        // Inside it, at its ends, and twice.
        assert_eq!(serving(&[placed, fill(2032, 32, true)]), Ok((vec![], vec![(1, 0)])));
        assert_eq!(serving(&[placed, fill(2000, 64, true), fill(2000, 8, true)]), Ok((vec![], vec![(1, 0), (2, 0)])));
        // Beside it, the others are still done in front; ahead of it, it
        // reads what was there before.
        assert_eq!(serving(&[placed, fill(2000, 8, true), fill(5000, 8, true)]), Ok((vec![(2, 0)], vec![(1, 0)])));
        assert_eq!(serving(&[fill(2000, 8, true), placed]), Ok((vec![(0, 0)], vec![])));
        // Without the switch, refused as before.
        assert_eq!(plan(&[placed, fill(2032, 32, true)], 2, true, &mut None), Err(BEHIND_PLACED));
        // Past its end: part of it is not the copy's.
        assert_eq!(serving(&[placed, fill(2032, 64, true)]), Err(BEHIND_PLACED));
        // A later copy at its place over part of it decides, and does not
        // hold all of it.
        let over = Does::Placed { dst: 2040, src: 4000, len: 8 };
        assert_eq!(serving(&[placed, over, fill(2000, 64, true)]), Err(BEHIND_PLACED));
        assert_eq!(serving(&[placed, over, fill(2040, 8, true)]), Ok((vec![], vec![(2, 1)])));
        // Something behind it reads its bytes on the CPU: title memory, where
        // they are only once the flights have landed.
        assert_eq!(serving(&[placed, fill(2000, 8, true), Does::Read { from: 2010, to: 2012, asked: false }]), Err(BEHIND_PLACED));
        assert_eq!(serving(&[placed, fill(2000, 8, true), fill(2050, 4, false)]), Err(BEHIND_PLACED));
        assert_eq!(serving(&[placed, fill(2000, 8, true), Does::Placed { dst: 6000, src: 2010, len: 8 }]), Err(BEHIND_PLACED));
        // A copy behind it in its way still refuses.
        assert_eq!(serving(&[placed, fill(2000, 8, true), copy(2000, 5000, 8, true)]), Err(BEHIND_PLACED));
    }

    /// Whatever the steps, done level by level (in a level every read
    /// before every write) they read and leave what they read and leave one
    /// after the other, the CPU's steps ahead of all of them.
    #[test]
    fn levels_do_what_the_order_does() {
        let mut seed = 12345u32;
        let mut random = move |n: u32| {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (seed >> 16) % n
        };
        let (mut done, mut refused) = (0, 0);
        for _ in 0..4000 {
            let does: Vec<Does> = (0..2 + random(9))
                .map(|_| {
                    let (at, other, len) = (random(60) as usize, random(60) as usize, 1 + random(8) as usize);
                    let asked = random(4) == 0;
                    match random(8) {
                        0..4 => copy(at, other, len, asked),
                        4..6 => fill(at, len, asked),
                        6 => stuck(at, len),
                        _ => Does::Read { from: at, to: at + len, asked: false },
                    }
                })
                .collect();
            let Ok(chosen) = plan(&does, 2, true, &mut None) else {
                refused += 1;
                continue;
            };
            done += 1;
            let start: Vec<u32> = (0..80).collect();
            // One after the other: what each reads, and what is left.
            let mut memory = start.clone();
            let mut wanted = Vec::new();
            for d in &does {
                let (from, to) = match *d {
                    Does::Read { from, to, .. } => (from, to),
                    _ => reads_writes(d).unwrap().0,
                };
                wanted.push(memory[from..to].to_vec());
                if let Does::Copy { dst, src, len, .. } = *d {
                    memory.copy_within(src..src + len, dst);
                }
            }
            // The CPU's, then the card's.
            let mut cpu = start.clone();
            let taken = |i: usize| chosen.iter().any(|c| c.0 == i);
            for (i, d) in does.iter().enumerate().filter(|&(i, _)| !taken(i)) {
                let (from, to) = match *d {
                    Does::Read { from, to, .. } => (from, to),
                    _ => reads_writes(d).unwrap().0,
                };
                assert_eq!(cpu[from..to], wanted[i][..], "step {i} of {does:?}");
                if let Does::Copy { dst, src, len, .. } = *d {
                    cpu.copy_within(src..src + len, dst);
                }
            }
            let mut card = cpu.clone();
            for level in 0..=chosen.iter().map(|c| c.1).max().unwrap_or(0) {
                let of: Vec<usize> = chosen.iter().filter(|c| c.1 == level).map(|c| c.0).collect();
                let before = card.clone();
                for i in of {
                    let ((from, to), (dst, _)) = reads_writes(&does[i]).unwrap();
                    assert_eq!(before[from..to], wanted[i][..], "step {i} of {does:?}: {chosen:?}");
                    if matches!(does[i], Does::Copy { .. }) {
                        card[dst..dst + to - from].copy_from_slice(&before[from..to]);
                    }
                }
            }
            assert_eq!(card, memory, "{does:?}: {chosen:?}");
        }
        assert!(done > 500 && refused > 100, "{done} {refused}");
    }

    /// What cannot be done on the card refuses the lot, where it stands in
    /// the way.
    #[test]
    fn a_fill_behind_a_copy_at_its_place_reads_where_the_copy_does() {
        let fill = |src| Does::Fill { src, len: 0x100, asked: true, to: true, slot: true };
        let mut does = vec![
            fill(0x1000),
            Does::Placed { dst: 0x1000, src: 0x9000, len: 0x200 },
            fill(0x1080),
            fill(0x1180),
        ];
        // Ahead of the copy: as it was. Behind it and inside: from the source. Partly outside: as it was.
        assert_eq!(read_behind_placed(&mut does, &[(0x1000, 0x1200)]), 1);
        assert!(matches!(does[0], Does::Fill { src: 0x1000, .. }));
        assert!(matches!(does[2], Does::Fill { src: 0x9080, .. }));
        assert!(matches!(does[3], Does::Fill { src: 0x1180, .. }));
        // The one partly outside is still in the copy's way; without it nothing is.
        assert_eq!(plan(&does, 2, true, &mut None), Err(BEHIND_PLACED));
        does.pop();
        assert!(plan(&does, 2, true, &mut None).is_ok());
        // A buffer copy between them that writes what the fill reads: left alone.
        let mut does = vec![
            Does::Placed { dst: 0x1000, src: 0x9000, len: 0x200 },
            Does::Copy { dst: 0x1040, src: 0x5000, len: 0x80, asked: false },
            fill(0x1080),
        ];
        assert_eq!(read_behind_placed(&mut does, &[(0x1000, 0x1200)]), 0);
        // Nothing in the air writes any of it: the CPU's fill is right.
        let mut does = vec![Does::Placed { dst: 0x1000, src: 0x9000, len: 0x200 }, Does::Fill { src: 0x1080, len: 0x100, asked: false, to: true, slot: true }];
        assert_eq!(read_behind_placed(&mut does, &[(0x4000, 0x5000)]), 0);
        // Two copies in a row: the bytes are followed back through both.
        let mut does = vec![
            Does::Placed { dst: 0x9000, src: 0x7000, len: 0x200 },
            Does::Placed { dst: 0x1000, src: 0x9000, len: 0x200 },
            fill(0x1080),
        ];
        assert_eq!(read_behind_placed(&mut does, &[(0x1000, 0x1200)]), 1);
        assert!(matches!(does[2], Does::Fill { src: 0x7080, .. }));
    }

    #[test]
    fn steps_in_the_way_are_refused() {
        let taken = copy(1000, 5000, 100, true);
        assert!(plan(&[taken, Does::Run], 2, true, &mut None).is_err());
        // A texture that itself waits for flights; a fill that cannot be
        // taken but waits.
        assert!(plan(&[taken, Does::Read { from: 1, to: 2, asked: true }], 2, true, &mut None).is_err());
        assert!(plan(&[Does::Fill { src: 1, len: 1, asked: true, to: false, slot: false }], 2, true, &mut None).is_err());
        // Reads on the CPU of what it writes: behind it, not ahead of it.
        for read in [Does::Read { from: 900, to: 1001, asked: false }, stuck(1050, 3)] {
            assert!(plan(&[taken, read], 2, true, &mut None).is_err(), "{read:?} behind");
            assert_eq!(planned(&[read, taken]), [(1, 0)], "{read:?} ahead");
        }
        // Also of what is taken along.
        assert!(plan(&[taken, copy(3000, 1000, 10, false), stuck(3005, 1)], 2, true, &mut None).is_err());
        // Into itself, and copies without stage 2.
        assert!(plan(&[copy(1000, 1050, 100, true)], 2, true, &mut None).is_err());
        assert!(plan(&[taken], 1, true, &mut None).is_err());
        assert!(plan(&[fill(1000, 4, true), copy(1000, 5000, 100, false)], 1, true, &mut None).is_err());
    }

    #[test]
    fn a_refresh_of_another_host_copy_is_seen() {
        let does = [Does::Refresh { shadow: 7, from: 100, to: 200 }];
        assert!(!elsewhere(&does, 7, 100, 200));
        assert!(elsewhere(&does, 8, 199, 300));
        assert!(!elsewhere(&does, 8, 200, 300));
    }

    /// A value written behind a flight, or a read-back, is in no host copy
    /// before it lands.
    #[test]
    fn what_no_host_copy_holds_is_refused() {
        let writers = [Writer { shadow: None, from: 100, to: 108, copy: false }];
        assert!(holder(&writers, 104, 120).is_err());
    }

    /// A flight's `texture_back_ranges` reach title memory only when `texback::land`
    /// runs at landing: `writers` records `Writer { shadow: None }` for them so
    /// `holder` refuses to serve stale `Shadow` bytes over `[from, to)`.
    #[test]
    fn flight_texture_back_ranges_refuse_stale_shadow_holder() {
        use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc};
        const LEN: usize = 64 << 10;
        // SAFETY: private committed test pages kept alive for the registered Shadow.
        let start = unsafe { VirtualAlloc(std::ptr::null(), LEN, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) } as usize;
        assert_ne!(start, 0);
        crate::shadow::register(start, start as u64, LEN as u64);
        let shadow = crate::shadow::find(start as u64, 64).expect("registered shadow");
        // Without an in-flight texture readback, the registered Shadow holds `[start + 256, start + 320)`.
        assert!(holder(&[], start + 256, start + 320).is_ok());

        let items = [Late::Run(Flight {
            number: 1,
            fence: 1,
            lists: Vec::new(),
            order: Vec::new(),
            card: None,
            back: vec![(shadow.clone(), vec![(start, start + 4096)])],
            own: None,
            texture_back_ranges: vec![(start + 256, start + 512)],
        })];
        let active = writers(&items);
        assert!(
            active.iter().any(|w| w.shadow.is_none() && (w.from, w.to) == (start + 256, start + 512) && !w.copy),
            "writers must record Writer {{ shadow: None }} for flight.texture_back_ranges"
        );
        // Overlapping the pending texture readback refuses the stale Shadow copy.
        assert_eq!(holder(&active, start + 300, start + 364).err(), Some("a read-back or a value behind a flight is written there"));
        // Non-overlapping bytes in the same Shadow remain accessible.
        assert!(holder(&active, start + 1024, start + 1088).is_ok());
    }

    /// Reads are all before writes, between two buffers and within one, and
    /// the buffers are usable in the lists that follow in the same call.
    #[test]
    fn the_card_copies_what_is_recorded() {
        let Some(host) = host() else {
            return; // no host GPU
        };
        let (a, a_data) = host.shared_buffer(1 << 16).unwrap();
        let (b, b_data) = host.shared_buffer(1 << 16).unwrap();
        // SAFETY: mappings of 64 KiB.
        let (a_bytes, b_bytes) =
            unsafe { (std::slice::from_raw_parts_mut(a_data, 1 << 16), std::slice::from_raw_parts_mut(b_data, 1 << 16)) };
        for (i, (x, y)) in a_bytes.iter_mut().zip(b_bytes.iter_mut()).enumerate() {
            (*x, *y) = (i as u8 ^ (i >> 8) as u8, 0xee);
        }
        let was = a_bytes.to_vec();
        let own = host.own_list().unwrap();
        // Within `a` (there and back), from `a` to `b`, and a read alone.
        record(
            Some(&[]),
            &own.list.list,
            &own.between,
            &[(&a, 33, 0, 100), (&a, 2000, 256, 100), (&a, 5001, 512, 7), (&a, 9, 1024, 4)],
            &[(&a, 2000, 0, 100), (&a, 33, 256, 100), (&b, 77, 512, 7)],
        );
        // A level behind it, of what it wrote.
        record(None, &own.list.list, &own.between, &[(&b, 77, 2048, 7)], &[(&b, 1077, 2048, 7)]);
        own.list.close();
        // A list behind it that uses the buffers in other ways.
        let next = host.new_list().unwrap();
        let (out, out_data) = host.shared_buffer(1 << 16).unwrap();
        // SAFETY: an open list; live buffers.
        unsafe {
            next.list.CopyBufferRegion(&out, 0, &own.between, 1024, 4);
            next.list.CopyBufferRegion(&b, 4096, &a, 33, 100);
        }
        next.close();
        host.execute(&[&own.list, &next]);
        // With the debug layer (`VICTORY_D3D12_DEBUG=1`, diagnostics).
        assert_eq!(host.log_messages(), None);
        assert_eq!(a_bytes[2000..2100], was[33..133]);
        assert_eq!(a_bytes[33..133], was[2000..2100]);
        assert_eq!(b_bytes[77..84], was[5001..5008]);
        assert_eq!(b_bytes[1077..1084], was[5001..5008]);
        assert_eq!(b_bytes[4096..4196], was[2000..2100]);
        // SAFETY: a mapping of 64 KiB.
        assert_eq!(unsafe { std::slice::from_raw_parts(out_data, 4) }, &was[9..13]);
        assert!(b_bytes[..77].iter().all(|&x| x == 0xee));
        a_bytes[2000..2100].copy_from_slice(&was[2000..2100]);
        a_bytes[33..133].copy_from_slice(&was[33..133]);
        assert_eq!(a_bytes, &was[..]);
        // As the landing does: its next use records anew.
        POOL.lock().unwrap().push(own);
        let own = host.own_list().unwrap();
        own.list.close();
    }

    /// The whole way, in a process of its own with the relay on:
    /// `VICTORY_RELAY=2 VICTORY_CARD_STEPS=2 cargo test -p victory-gpu --lib
    /// card_steps -- --ignored --test-threads=1`. A flight's list writes
    /// part of what the next submission's copy reads, the title wrote the
    /// rest; the copy is done on the card behind the flight, and a second
    /// one reads what the first wrote. Title memory ends as on the CPU.
    #[test]
    #[ignore = "wants VICTORY_RELAY=2 VICTORY_CARD_STEPS=2 and a process of its own"]
    fn a_copy_behind_a_flight_reads_what_the_flight_wrote() {
        use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc};
        const LEN: usize = 4 << 20;
        // Without it (`TEST_UNWATCHED=1`) the title's bytes cannot be put in
        // under a flight's writes: the flights that declared them are waited
        // for.
        let write_watch = if std::env::var_os("TEST_UNWATCHED").is_some() { 0 } else { 0x20_0000 };
        let Some(host) = host() else {
            return;
        };
        assert!(relay_exact() && stage() == 2, "set VICTORY_RELAY=2 VICTORY_CARD_STEPS=2");
        // Two title buffers: in the first a copy within it, from it into the
        // second, and back.
        let (title, start) = {
            // SAFETY: memory of our own, never freed.
            let base = unsafe { VirtualAlloc(std::ptr::null(), LEN, MEM_RESERVE | MEM_COMMIT | write_watch, PAGE_READWRITE) }.cast::<u8>();
            assert!(!base.is_null());
            // SAFETY: `LEN` bytes just committed.
            (unsafe { std::slice::from_raw_parts_mut(base, LEN) }, base as usize)
        };
        const HALF: usize = LEN / 2;
        crate::shadow::register(0x1111, start as u64, HALF as u64);
        crate::shadow::register(0x2222, (start + HALF) as u64, HALF as u64);
        let first = crate::shadow::find(start as u64, 64).unwrap();
        let (slow_from, slow_to) = (host.uav_buffer(64 << 20).unwrap(), host.uav_buffer(64 << 20).unwrap());
        let before = DONE[1].load(Ordering::Relaxed);
        let mut lists = Vec::new();
        for round in 0..8usize {
            // The title writes; then a "shader" of a flight writes 300 bytes
            // of what the copy reads, behind some work.
            let seed = |i: usize| (i * 7 + round * 13 + i / 251) as u8;
            for (i, b) in title[4000..6000].iter_mut().enumerate() {
                *b = seed(i);
            }
            let (upload, data) = host.upload_buffer(4096).unwrap();
            for i in 0..300 {
                // SAFETY: inside the mapping.
                unsafe { data.add(i).write(0x80 | (round * 31 + i) as u8) };
            }
            let a = host.new_list().unwrap();
            first.refresh(&a, start as u64, HALF as u64);
            first.gpu_writes(&a, start as u64, HALF as u64);
            // SAFETY: an open list; live buffers.
            unsafe {
                for _ in 0..24 {
                    a.list.CopyBufferRegion(&slow_to, 0, &slow_from, 0, 64 << 20);
                }
                a.list.CopyBufferRegion(&first.buffer, 4500, &upload, 0, 300);
                crate::barstat::rb(&a.list, &[transition(&first.buffer, D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_COMMON)]);
            }
            a.close();
            host.execute_own(&a);
            // With the flight in the air, beside what it writes.
            for (i, b) in title[5300..5400].iter_mut().enumerate() {
                *b = seed(1300 + i) ^ 0x5c;
            }
            // Thousands of runs of bytes of its own.
            for b in title[1_700_000..1_708_000].iter_mut().step_by(2) {
                *b = 1 + round as u8;
            }
            // Into the second buffer, and within the first.
            let b = host.new_list().unwrap();
            b.defer_copy((start + HALF + 100) as *mut u8, (start + 4001) as *const u8, 1500);
            b.defer_copy((start + 900_001) as *mut u8, (start + 4400) as *const u8, 777);
            b.defer_copy((start + HALF + 10_000) as *mut u8, (start + 1_700_000) as *const u8, 8000);
            // What depends on them: a copy of the first copy, upload memory
            // filled from that, and the first one's bytes copied over.
            b.defer_copy((start + 1_500_000) as *mut u8, (start + HALF + 600) as *const u8, 700);
            let (staging, staged) = b.upload(host, 4096).unwrap();
            b.defer_fill_buffer(&staging, staged, (start + 1_500_100) as *const u8, 500);
            b.defer_copy((start + HALF + 300) as *mut u8, (start + 8000) as *const u8, 64);
            b.close();
            host.execute_own(&b);
            // What the first wrote, read by the next submission.
            let c = host.new_list().unwrap();
            c.defer_copy((start + 1_200_000) as *mut u8, (start + HALF + 100) as *const u8, 1500);
            c.close();
            let number = host.execute_own(&c);
            settle_now(WHY_SYNC);
            assert!(FINISHED.load(Ordering::Acquire) >= number);
            let wanted: Vec<u8> = (0..2000)
                .map(|i| match i {
                    500..800 => 0x80 | (round * 31 + i - 500) as u8,
                    1300..1400 => seed(i) ^ 0x5c,
                    _ => seed(i),
                })
                .collect();
            assert!(title[4000..6000] == wanted[..], "what the flight wrote, round {round}");
            // (The copy over the first one's bytes came last.)
            let mut over = wanted[1..1501].to_vec();
            over[200..264].fill(0);
            assert!(title[HALF + 100..HALF + 1600] == over[..], "the copy to the other buffer, round {round}");
            assert!(title[1_500_000..1_500_700] == wanted[501..1201], "the copy behind a copy, round {round}");
            // SAFETY: the mapping, which the flight wrote and has landed.
            let staged = unsafe { std::slice::from_raw_parts(staged, 500) };
            assert!(staged == &wanted[601..1101], "the fill behind it, round {round}");
            assert!(title[900_001..900_778] == wanted[400..1177], "the copy within the buffer, round {round}");
            assert!(title[1_200_000..1_201_500] == over[..], "the copy of the copy, round {round}");
            assert!(title[HALF..HALF + 100].iter().all(|&x| x == 0));
            assert!(title[HALF + 1600..HALF + 10_000].iter().all(|&x| x == 0));
            assert!(title[HALF + 18_000..].iter().all(|&x| x == 0));
            let runs = &title[HALF + 10_000..HALF + 18_000];
            assert!(runs.chunks(2).all(|b| b == [1 + round as u8, 0]), "the runs, round {round}");
            a.keep(&upload);
            lists.extend([a, b, c]);
        }
        assert_eq!(host.log_messages(), None);
        let done = DONE[1].load(Ordering::Relaxed) - before;
        eprintln!("{done} of 48 copies were done on the card, {} submissions waited", DONE[3].load(Ordering::Relaxed));
        eprintln!("settles for title memory under shader writes: {}", LATE_STATS[WHY_STALE].load(Ordering::Relaxed));
        assert!(done >= 20, "only {done} copies were done on the card");
    }

    const ROOT_CBV_SHADER: &str = r#"
#define RS "CBV(b0), CBV(b1), CBV(b2), UAV(u0)"
cbuffer A : register(b0) { uint4 a0; uint4 a1; };
cbuffer B : register(b1) { uint4 b0; uint4 b1; };
cbuffer C : register(b2) { uint4 c0; uint4 c1; };
RWByteAddressBuffer out_buf : register(u0);
[RootSignature(RS)]
[numthreads(1, 1, 1)]
void main() {
    out_buf.Store4(0, a0);
    out_buf.Store4(16, a1);
    out_buf.Store4(32, b0);
    out_buf.Store4(48, b1);
    out_buf.Store4(64, c0);
    out_buf.Store4(80, c1);
}
"#;

    fn root_cbv_pipeline(host: &Host) -> (ID3D12RootSignature, ID3D12PipelineState) {
        let code = compile(ROOT_CBV_SHADER, windows::core::s!("main"), windows::core::s!("cs_5_1")).unwrap();
        // SAFETY: valid compiled bytecode with embedded root signature.
        unsafe {
            let root: ID3D12RootSignature = host.device.CreateRootSignature(0, &code).unwrap();
            let pso: ID3D12PipelineState = host
                .device
                .CreateComputePipelineState(&D3D12_COMPUTE_PIPELINE_STATE_DESC {
                    pRootSignature: std::mem::transmute_copy(&root),
                    CS: D3D12_SHADER_BYTECODE {
                        pShaderBytecode: code.as_ptr().cast(),
                        BytecodeLength: code.len(),
                    },
                    ..Default::default()
                })
                .unwrap();
            (root, pso)
        }
    }

    /// Unaligned root constant buffers in `shared_scratch` (two overlapping an
    /// in-flight UAV buffer at `+0x10` and `+0x50` across one or two levels,
    /// plus a CPU-filled slot in the middle of the same chunk) are accepted by
    /// `plan` with zero refusals, copied into their exact 256-byte-aligned
    /// offsets without clobbering adjacent bytes, and read back through
    /// `SetComputeRootConstantBufferView` on the host GPU.
    #[test]
    fn shared_scratch_root_constants_plan_and_record_on_gpu() {
        let Some(host) = host() else {
            return;
        };
        let (root, pso) = root_cbv_pipeline(host);
        let uav_title = vec![0x11u8; 4096];
        let mut cpu_title = vec![0x22u8; 4096];
        for i in 0..0x20usize {
            cpu_title[0x30 + i] = 0x40 + i as u8;
        }
        let (uav_base, cpu_base) = (uav_title.as_ptr() as usize, cpu_title.as_ptr() as usize);

        let list = host.new_list().unwrap();
        let src0 = (uav_base + 0x10) as *const u8;
        let src_cpu = (cpu_base + 0x30) as *const u8;
        let src1 = (uav_base + 0x50) as *const u8;

        let gpu0 = list.fill_scratch_shared((src0 as usize, 0x20), src0, 0x20).unwrap();
        let gpu0_dup = list.fill_scratch(src0, 0x20).unwrap();
        assert_eq!(gpu0_dup, gpu0, "duplicate fill_scratch must reuse the first slot");
        let gpu_cpu = list.fill_scratch_shared((src_cpu as usize, 0x20), src_cpu, 0x20).unwrap();
        let gpu1 = list.fill_scratch_shared((src1 as usize, 0x20), src1, 0x20).unwrap();

        assert_eq!(gpu0 % 256, 0);
        assert_eq!(gpu_cpu, gpu0 + 256);
        assert_eq!(gpu1, gpu0 + 512);
        assert_eq!(list.scratch_kept(), SCRATCH_FIRST);

        // Plan check: stage 1 takes the two UAV-overlapping fills (0 and 2)
        // with 0 refusals and leaves the middle CPU-filled slot (1) on CPU.
        let written = [(uav_base, uav_base + uav_title.len())];
        let (does, steps) = does_of(&written, &[&list]);
        assert_eq!(does.len(), 3);
        assert_eq!(plan(&does, 1, true, &mut None), Ok(vec![(0, 0), (2, 0)]));
        // A buffer fill (`slot: false`) behind a `Placed` copy must report `BEHIND_PLACED`
        // under `VICTORY_PLACED_FILLS` so `cut_for` can split multi-list submissions.
        assert_eq!(
            serving(&[Does::Placed { dst: uav_base, src: uav_base + 0x400, len: 0x100 }, does[0]]),
            Err(BEHIND_PLACED)
        );

        let Some(FillTo::Buffer(chunk0, 0)) = fill_to(&[&list], steps[0]) else {
            panic!("expected FillTo::Buffer(_, 0)");
        };
        let Some(FillTo::Buffer(chunk_cpu, 256)) = fill_to(&[&list], steps[1]) else {
            panic!("expected FillTo::Buffer(_, 256)");
        };
        let Some(FillTo::Buffer(chunk1, 512)) = fill_to(&[&list], steps[2]) else {
            panic!("expected FillTo::Buffer(_, 512)");
        };
        assert_eq!(chunk0.as_raw(), chunk_cpu.as_raw());
        assert_eq!(chunk0.as_raw(), chunk1.as_raw());

        // Verify the middle step's CPU destination is `chunk_ptr + 256`,
        // populate it directly (avoiding `ReadProcessMemory` / `watch` global
        // state in the shared unit-test process; the isolated child-process
        // test below exercises full `run_deferred` + `card_steps` end-to-end),
        // and poison all surrounding bytes of the `shared_scratch` chunk.
        let chunk_ptr = list.shared_scratch.lock().unwrap().chunks[0].0.data as *mut u8;
        assert!(matches!(
            list.deferred().copies[1],
            Step::Fill(dst, src, 0x20, Some(FillTo::Buffer(_, 256)))
                if dst == chunk_ptr as usize + 256 && src == cpu_base + 0x30
        ));
        list.deferred().copies.clear();
        // SAFETY: `chunk_ptr` maps `SCRATCH_FIRST` bytes of the shared chunk.
        let chunk_slice = unsafe { std::slice::from_raw_parts_mut(chunk_ptr, 1024) };
        chunk_slice.fill(0xa5);
        chunk_slice[256..256 + 0x20].copy_from_slice(&cpu_title[0x30..0x50]);

        // Simulated Shadow buffer written by an earlier GPU pass, then read at
        // +0x10 (level 0) and +0x50 (level 1, after an intra-buffer GPU copy)
        // into the same shared_scratch chunk.
        let (uav_buf, uav_data) = host.shared_buffer(4096).unwrap();
        // SAFETY: 4096-byte mapping.
        let uav_bytes = unsafe { std::slice::from_raw_parts_mut(uav_data, 4096) };
        for (i, b) in uav_bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(3) ^ 0x11;
        }
        let writer = host.new_list().unwrap();
        let (patch, patch_data) = host.upload_buffer(256).unwrap();
        for i in 0..0x20usize {
            // SAFETY: inside 256-byte mapping.
            unsafe {
                patch_data.add(i).write(0x80 + i as u8);
                patch_data.add(0x40 + i).write(0xc0 + i as u8);
            }
        }
        // SAFETY: open list, live buffers.
        unsafe {
            writer.list.CopyBufferRegion(&uav_buf, 0x10, &patch, 0, 0x20);
            writer.list.CopyBufferRegion(&uav_buf, 0x200, &patch, 0x40, 0x20);
            writer
                .list
                .ResourceBarrier(&[transition(&uav_buf, D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_COMMON)]);
        }
        writer.close();

        let own = host.own_list().unwrap();
        // Level 0: fill slot 0 (`+0`) from `+0x10`, and copy `+0x200 -> +0x50` in `uav_buf`.
        record(
            Some(&[]),
            &own.list.list,
            &own.between,
            &[(&uav_buf, 0x10, 0, 0x20), (&uav_buf, 0x200, 256, 0x20)],
            &[(&chunk0, 0, 0, 0x20), (&uav_buf, 0x50, 256, 0x20)],
        );
        // Level 1: fill slot 2 (`+512`) in the SAME shared_scratch chunk from `+0x50`.
        record(None, &own.list.list, &own.between, &[(&uav_buf, 0x50, 512, 0x20)], &[(&chunk1, 512, 512, 0x20)]);
        own.list.close();

        let (out_buf, out_data) = host.shared_buffer(256).unwrap();
        // SAFETY: open list, live root signature, PSO, and 256B-aligned buffers.
        unsafe {
            std::ptr::write_bytes(out_data, 0, 256);
            list.list.SetComputeRootSignature(&root);
            list.list.SetPipelineState(&pso);
            list.list.SetComputeRootConstantBufferView(0, gpu0);
            list.list.SetComputeRootConstantBufferView(1, gpu_cpu);
            list.list.SetComputeRootConstantBufferView(2, gpu1);
            list.list.SetComputeRootUnorderedAccessView(3, out_buf.GetGPUVirtualAddress());
            list.list.Dispatch(1, 1, 1);
        }
        list.close();
        host.execute(&[&writer, &own.list, &list]);
        assert_eq!(host.log_messages(), None);

        // SAFETY: GPU execution finished (`host.execute` waits).
        let got = unsafe { std::slice::from_raw_parts(out_data.cast_const(), 96) };
        let want0: Vec<u8> = (0..0x20u8).map(|i| 0x80 + i).collect();
        let want_cpu: Vec<u8> = (0..0x20u8).map(|i| 0x40 + i).collect();
        let want1: Vec<u8> = (0..0x20u8).map(|i| 0xc0 + i).collect();
        assert_eq!(&got[0..32], &want0[..], "b0 from +0x10");
        assert_eq!(&got[32..64], &want_cpu[..], "b1 CPU-filled slot in same chunk");
        assert_eq!(&got[64..96], &want1[..], "b2 from +0x50 at level 1");
        assert!(chunk_slice[0x20..256].iter().all(|&x| x == 0xa5), "padding after slot 0 clobbered");
        assert!(chunk_slice[256 + 0x20..512].iter().all(|&x| x == 0xa5), "padding after CPU slot clobbered");
        assert!(chunk_slice[512 + 0x20..768].iter().all(|&x| x == 0xa5), "padding after slot 2 clobbered");

        // Pooling & oversized allocation checks on `shared_scratch`.
        let raw_chunk = chunk0.as_raw();
        drop((chunk0, chunk_cpu, chunk1));
        POOL.lock().unwrap().push(own);
        list.reset();
        let list2 = host.new_list().unwrap();
        let _ = list2.fill_scratch_shared((src0 as usize, 0x20), src0, 0x20).unwrap();
        let reused_raw = list2.shared_scratch.lock().unwrap().chunks[0].0.buffer.as_raw();
        assert_eq!(reused_raw, raw_chunk, "SPARE_SHARED must recycle reset shared_scratch chunks");
        let (big_buf, big_gpu, big_at, _) = list2.scratch_alloc_from(&list2.shared_scratch, SCRATCH_CHUNK + 256, true).unwrap();
        let big_buf = big_buf.unwrap();
        assert_eq!(big_at, 0);
        assert_eq!(big_gpu % 256, 0);
        // SAFETY: live oversized buffer.
        assert_eq!(unsafe { big_buf.GetGPUVirtualAddress() }, big_gpu);
        list2.close();
        list2.reset();
        trim_spare_chunks();
    }

    /// End-to-end submission benchmark & verification on the host GPU: compares
    /// `VICTORY_SCRATCH_SHARED=1` (`card_steps` zero-wait GPU handoff) against
    /// `VICTORY_SCRATCH_SHARED=0` (upload `scratch`, forcing a flight settle)
    /// under `VICTORY_RELAY=2 VICTORY_CARD_STEPS=2`.
    #[test]
    fn shared_scratch_eliminates_flight_settle_end_to_end() {
        use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc};
        const ENV_MODE: &str = "VICTORY_SCRATCH_E2E_CHILD";
        let Ok(mode) = std::env::var(ENV_MODE) else {
            let Some(_) = host() else {
                return;
            };
            let exe = std::env::current_exe().unwrap();
            for (mode, shared) in [("upload", "0"), ("shared", "1")] {
                let out = std::process::Command::new(&exe)
                    .args([
                        "--exact",
                        "host::card_steps::tests::shared_scratch_eliminates_flight_settle_end_to_end",
                        "--nocapture",
                    ])
                    .env(ENV_MODE, mode)
                    .env("VICTORY_RELAY", "2")
                    .env("VICTORY_CARD_STEPS", "2")
                    .env("VICTORY_SCRATCH_SHARED", shared)
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                eprint!("{stderr}");
                assert!(out.status.success(), "child ({mode}) failed:\nstdout:\n{stdout}\nstderr:\n{stderr}");
            }
            return;
        };

        let Some(host) = host() else {
            return;
        };
        assert!(relay_exact() && stage() == 2);
        let shared_on = mode == "shared";
        assert_eq!(scratch_shared(), shared_on);

        const LEN: usize = 4 << 20;
        const HALF: usize = LEN / 2;
        const ROUNDS: usize = 8;
        let (title, start) = {
            // SAFETY: private test allocation, kept for child process lifetime.
            let base = unsafe { VirtualAlloc(std::ptr::null(), LEN, MEM_RESERVE | MEM_COMMIT | 0x20_0000, PAGE_READWRITE) }.cast::<u8>();
            assert!(!base.is_null());
            // SAFETY: `LEN` committed bytes.
            (unsafe { std::slice::from_raw_parts_mut(base, LEN) }, base as usize)
        };
        crate::shadow::register(0x3333, start as u64, HALF as u64);
        crate::shadow::register(0x4444, (start + HALF) as u64, HALF as u64);
        let uav_shadow = crate::shadow::find(start as u64, 64).unwrap();
        let (root, pso) = root_cbv_pipeline(host);
        let (slow_from, slow_to) = (host.uav_buffer(64 << 20).unwrap(), host.uav_buffer(64 << 20).unwrap());

        let fills_before = DONE[0].load(Ordering::Relaxed);
        let refused_before = DONE[3].load(Ordering::Relaxed);
        let read_wait_before = LATE_WAITED[WHY_READ].load(Ordering::Relaxed);
        let mut submit_us = Vec::with_capacity(ROUNDS);
        let mut kept = Vec::new();

        for round in 0..ROUNDS {
            for i in 0..0x100usize {
                title[i] = (round * 17 + i * 5 + 3) as u8;
            }
            let (patch, patch_data) = host.upload_buffer(256).unwrap();
            for i in 0..0x10usize {
                // SAFETY: within 256-byte upload buffer.
                unsafe {
                    patch_data.add(i).write(0xa0 ^ (round * 29 + i) as u8);
                    patch_data.add(0x40 + i).write(0xd0 ^ (round * 37 + i) as u8);
                }
            }
            let flight = host.new_list().unwrap();
            uav_shadow.refresh(&flight, start as u64, HALF as u64);
            uav_shadow.gpu_writes(&flight, start as u64, HALF as u64);
            // SAFETY: open list, live buffers.
            unsafe {
                for _ in 0..24 {
                    flight.list.CopyBufferRegion(&slow_to, 0, &slow_from, 0, 64 << 20);
                }
                flight.list.CopyBufferRegion(&uav_shadow.buffer, 0x18, &patch, 0, 0x10);
                flight.list.CopyBufferRegion(&uav_shadow.buffer, 0x50, &patch, 0x40, 0x10);
                flight.list.ResourceBarrier(&[transition(
                    &uav_shadow.buffer,
                    D3D12_RESOURCE_STATE_COPY_DEST,
                    D3D12_RESOURCE_STATE_COMMON,
                )]);
            }
            flight.keep(&patch);
            flight.close();
            host.execute_own(&flight);

            // While `flight` is executing on the GPU, update the separate CPU
            // buffer and submit a compute pass binding two UAV-overlapping
            // unaligned Root CBVs (`+0x10`, `+0x50`) plus one CPU-filled slot.
            for i in 0..0x20usize {
                title[HALF + 0x30 + i] = 0x60 ^ (round * 11 + i) as u8;
            }
            let (out_buf, out_data) = host.shared_buffer(256).unwrap();
            let pass = host.new_list().unwrap();
            let gpu0 = pass.fill_scratch((start + 0x10) as *const u8, 0x20).unwrap();
            let gpu_cpu = pass.fill_scratch((start + HALF + 0x30) as *const u8, 0x20).unwrap();
            let gpu1 = pass.fill_scratch((start + 0x50) as *const u8, 0x20).unwrap();
            // SAFETY: open list, live buffers and pipeline.
            unsafe {
                std::ptr::write_bytes(out_data, 0, 256);
                pass.list.SetComputeRootSignature(&root);
                pass.list.SetPipelineState(&pso);
                pass.list.SetComputeRootConstantBufferView(0, gpu0);
                pass.list.SetComputeRootConstantBufferView(1, gpu_cpu);
                pass.list.SetComputeRootConstantBufferView(2, gpu1);
                pass.list.SetComputeRootUnorderedAccessView(3, out_buf.GetGPUVirtualAddress());
                pass.list.Dispatch(1, 1, 1);
            }
            pass.keep(&out_buf);
            pass.close();

            let t0 = std::time::Instant::now();
            let num = host.execute_own(&pass);
            submit_us.push(t0.elapsed().as_micros() as u64);

            settle_now(WHY_SYNC);
            assert!(FINISHED.load(Ordering::Acquire) >= num);
            // SAFETY: flight and pass have landed.
            let got = unsafe { std::slice::from_raw_parts(out_data.cast_const(), 96) };
            let want0: Vec<u8> = (0..0x20usize)
                .map(|i| {
                    if (0x08..0x18).contains(&i) {
                        0xa0 ^ (round * 29 + (i - 0x08)) as u8
                    } else {
                        (round * 17 + (0x10 + i) * 5 + 3) as u8
                    }
                })
                .collect();
            let want_cpu: Vec<u8> = (0..0x20usize).map(|i| 0x60 ^ (round * 11 + i) as u8).collect();
            let want1: Vec<u8> = (0..0x20usize)
                .map(|i| {
                    if i < 0x10 {
                        0xd0 ^ (round * 37 + i) as u8
                    } else {
                        (round * 17 + (0x50 + i) * 5 + 3) as u8
                    }
                })
                .collect();
            assert_eq!(&got[0..32], &want0[..], "round {round} b0 (+0x10)");
            assert_eq!(&got[32..64], &want_cpu[..], "round {round} b1 (CPU slot)");
            assert_eq!(&got[64..96], &want1[..], "round {round} b2 (+0x50)");
            kept.extend([flight, pass]);
        }

        assert_eq!(host.log_messages(), None);
        let fills_done = DONE[0].load(Ordering::Relaxed) - fills_before;
        let refused = DONE[3].load(Ordering::Relaxed) - refused_before;
        let read_wait_us = LATE_WAITED[WHY_READ].load(Ordering::Relaxed) - read_wait_before;
        submit_us.sort_unstable();
        let median_us = submit_us[ROUNDS / 2];
        let total_us: u64 = submit_us.iter().sum();
        eprintln!(
            "[RTX bench mode={mode}] rounds={ROUNDS} median_submit={median_us} us total_submit={total_us} us \
             card_fills={fills_done} refused={refused} read_wait={read_wait_us} us samples_us={submit_us:?}"
        );
        if shared_on {
            assert_eq!(refused, 0, "expected 0 refusals with VICTORY_SCRATCH_SHARED=1");
            assert_eq!(fills_done, (ROUNDS * 2) as u64, "expected 2 GPU fills per round");
            assert_eq!(read_wait_us, 0, "expected 0 us WHY_READ wait with VICTORY_SCRATCH_SHARED=1");
        } else {
            assert_eq!(refused, ROUNDS as u64, "expected 1 refusal per round with VICTORY_SCRATCH_SHARED=0");
            assert_eq!(fills_done, 0);
        }
    }

    #[test]
    fn scoped_uav_barriers_sync_multilevel_uav_writes_on_gpu() {
        let Some(host) = host() else {
            return;
        };
        // A compute shader writes two distinct UAV buffers: `src_l0` (read at
        // level 0) and `src_l1` (read ONLY at level 1). Level 0 passes `src_l1`
        // via `extra_uav` so its single resource-scoped UAV barrier batch
        // synchronizes both buffers before any copy runs.
        const UAV_WRITER: &str = r#"
#define RS "UAV(u0), UAV(u1)"
RWByteAddressBuffer a : register(u0);
RWByteAddressBuffer b : register(u1);
[RootSignature(RS)]
[numthreads(64, 1, 1)]
void main(uint3 tid : SV_DispatchThreadID) {
    uint acc = tid.x + 1u;
    [loop]
    for (uint i = 0u; i < 4000u; ++i) {
        acc = acc * 1664525u + 1013904223u;
    }
    if (tid.x == 0u && (acc | 1u) != 0u) {
        a.Store4(0, uint4(0x11223344u, 0x55667788u, 0x99aabbccu, 0xddeeff00u));
        b.Store4(0, uint4(0x01020304u, 0x05060708u, 0x090a0b0cu, 0x0d0e0f10u));
    }
}
"#;
        let code = compile(UAV_WRITER, windows::core::s!("main"), windows::core::s!("cs_5_1")).unwrap();
        // SAFETY: valid compiled bytecode with embedded root signature.
        let (root, pso) = unsafe {
            let root: ID3D12RootSignature = host.device.CreateRootSignature(0, &code).unwrap();
            let pso: ID3D12PipelineState = host
                .device
                .CreateComputePipelineState(&D3D12_COMPUTE_PIPELINE_STATE_DESC {
                    pRootSignature: std::mem::transmute_copy(&root),
                    CS: D3D12_SHADER_BYTECODE { pShaderBytecode: code.as_ptr().cast(), BytecodeLength: code.len() },
                    ..Default::default()
                })
                .unwrap();
            (root, pso)
        };

        let (src_l0, src_l0_ptr) = host.shared_buffer(4096).unwrap();
        let (src_l1, src_l1_ptr) = host.shared_buffer(4096).unwrap();
        let (dst_l0, dst_l0_ptr) = host.shared_buffer(4096).unwrap();
        let (dst_l1, dst_l1_ptr) = host.shared_buffer(4096).unwrap();
        // SAFETY: 4096-byte mappings.
        unsafe {
            for ptr in [src_l0_ptr, src_l1_ptr, dst_l0_ptr, dst_l1_ptr] {
                std::ptr::write_bytes(ptr, 0, 4096);
            }
        }

        let writer = host.new_list().unwrap();
        // SAFETY: open list, live root signature, PSO, and UAV buffers.
        unsafe {
            writer.list.SetComputeRootSignature(&root);
            writer.list.SetPipelineState(&pso);
            writer.list.SetComputeRootUnorderedAccessView(0, src_l0.GetGPUVirtualAddress());
            writer.list.SetComputeRootUnorderedAccessView(1, src_l1.GetGPUVirtualAddress());
            writer.list.Dispatch(256, 1, 1);
        }
        writer.close();

        let own = host.own_list().unwrap();
        // Level 0 touches only `src_l0`/`dst_l0`, passing `src_l1`/`dst_l1` as later-level targets.
        record(
            Some(&[&src_l1, &dst_l1]),
            &own.list.list,
            &own.between,
            &[(&src_l0, 0, 0, 16)],
            &[(&dst_l0, 0, 0, 16)],
        );
        // Level 1 reads `src_l1` (not in level 0's reads/writes) into `dst_l1`.
        record(None, &own.list.list, &own.between, &[(&src_l1, 0, 256, 16)], &[(&dst_l1, 0, 256, 16)]);
        own.list.close();

        // Submit `writer` and `own.list` in back-to-back `ExecuteCommandLists`
        // without a CPU wait, matching how `card_steps` runs as the first list
        // of submission N+1 behind submission N's shader UAV writes.
        // SAFETY: live command lists on `host.queue`.
        unsafe {
            let w_cl: ID3D12CommandList = writer.list.cast().unwrap();
            let o_cl: ID3D12CommandList = own.list.list.cast().unwrap();
            host.queue.ExecuteCommandLists(&[Some(w_cl)]);
            host.queue.ExecuteCommandLists(&[Some(o_cl)]);
        }
        let drain = host.new_list().unwrap();
        drain.close();
        host.execute(&[&drain]);
        assert_eq!(host.log_messages(), None);

        // SAFETY: GPU execution finished (`host.execute` waited).
        let got_l0 = unsafe { std::slice::from_raw_parts(dst_l0_ptr.cast::<u32>(), 4) };
        let got_l1 = unsafe { std::slice::from_raw_parts(dst_l1_ptr.cast::<u32>(), 4) };
        assert_eq!(got_l0, &[0x1122_3344, 0x5566_7788, 0x99aa_bbcc, 0xddee_ff00]);
        assert_eq!(got_l1, &[0x0102_0304, 0x0506_0708, 0x090a_0b0c, 0x0d0e_0f10]);
        POOL.lock().unwrap().push(own);
    }
}
