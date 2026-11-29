//! Diagnostics: the buffers the face programs write (the face network's
//! expression weights, the normals rebuilt from its blend shapes), and
//! whether the other host copies that read those bytes hold what was
//! written (`VICTORY_FACE_WATCH=1`, off by default). For the cutscene mouths
//! and brows that never move: a window named by its ask alone may be
//! refreshed from title memory that never got the writes, or that the write
//! watch never saw change (shaders writing title memory in place are not
//! seen by it).
//!
//! A line a frame while face programs write: how many ranges, how many other
//! copies read them, and of those the ones that differ from title memory
//! after their refresh, with the frame each was last found the same. A copy
//! that differs three refreshes in a row is behind; one that never matches
//! after the first frame is the fault.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

/// The face programs, as `VICTORY_LDS_BOUNDS_EXEMPT` names them by default
/// (`victory_shader::emit`): the first 8 bytes of the container's BLAKE3, as logged.
const FACE_PROGRAMS: [&str; 25] = [
    "38a65783327c30b6", "60c4f9d76c3aed89", "3eed5349508763fb", "25c0eac2493ca478",
    "f8425d3c03df62a0", "44679bc29abcf17a", "d603b4c3b6505026", "3931481a3e2ff49f",
    "7031554d409c394f", "e72489e94f2e167a", "e52a6557e730c889", "c41ee78453b1eed8",
    "fcbb2e25040a325b", "24a83bd1f400880f", "6b1ec09dad51d662", "95efe597345a9e17",
    "e45172602f6280b6", "0709e8356abd9082", "e4576c6eca0f8ce3", "6831220e1ed5878f",
    "433e7b2c5496ceea", "7de0f9db96ddd295", "3d65925d7cd4a39a", "7ae4af7c4309b836",
    "e4a7e088c7780ce8",
];

/// Ranges kept; past this new ones are not watched.
const MOST: usize = 512;
/// Bytes of a range compared at a refresh.
const LOOK: usize = 64 << 10;

thread_local! {
    /// The face program whose draw or dispatch is binding its views on this
    /// thread ("": none).
    static FACE: Cell<&'static str> = const { Cell::new("") };
}

/// Whether any range is watched, and the lowest and highest byte of them all.
static ANY: AtomicBool = AtomicBool::new(false);
static LOW: AtomicU64 = AtomicU64::new(u64::MAX);
static HIGH: AtomicU64 = AtomicU64::new(0);

static BOOK: Mutex<Option<Book>> = Mutex::new(None);

fn on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = std::env::var_os("VICTORY_FACE_WATCH").is_some_and(|v| v == "1");
        if on {
            tracing::info!("the face programs' buffers are watched, a line a frame (VICTORY_FACE_WATCH=1)");
        }
        on
    })
}

/// A host copy as seen here.
#[derive(Clone, Copy)]
pub(crate) struct Side {
    pub(crate) id: u64,
    pub(crate) in_place: bool,
    pub(crate) window: bool,
    pub(crate) card: bool,
    pub(crate) start: u64,
    pub(crate) len: u64,
}

/// Held while a draw or dispatch binds its views ([`binding`]).
pub(crate) struct Binding(bool);

impl Drop for Binding {
    fn drop(&mut self) {
        if self.0 {
            FACE.with(|f| f.set(""));
        }
    }
}

/// A draw or dispatch of `p` binds its views: the writes it declares until
/// the guard is dropped are a face program's if one of its stages is.
pub(crate) fn binding(p: &crate::pipeline::host::HostPipeline) -> Binding {
    if !on() {
        return Binding(false);
    }
    let face = p.stages.iter().find_map(|s| FACE_PROGRAMS.iter().find(|h| s.shader.hash.starts_with(**h)));
    if let Some(h) = face {
        FACE.with(|f| f.set(h));
    }
    Binding(face.is_some())
}

struct Written {
    from: u64,
    to: u64,
    writer: Side,
    /// Frames: the first and last it was written in, the last its writes
    /// were copied back into title memory in (0: never), and the frame of
    /// the write that copy carried.
    first: u64,
    wrote: u64,
    landed: u64,
    landed_of: u64,
    shader: &'static str,
}

#[derive(Default)]
struct Reading {
    asked: u64,
    /// The last refresh found the copy's bytes as title memory's, and the
    /// frame of the write title memory held then (0: never same).
    same: u64,
    held_of: u64,
    /// Refreshes in a row that found them different, and in all.
    differ_run: u32,
    differ: u64,
    looks: u64,
    reader: Option<Side>,
}

#[derive(Default)]
struct Book {
    written: Vec<Written>,
    reads: HashMap<(usize, u64), Reading>,
    frame: u64,
    said: u64,
    /// This frame: ranges written, copies refreshed over them, of those found
    /// different, and the worst lag (frames from the write a reading copy
    /// holds to the frame it is read in).
    wrote: u64,
    looked: u64,
    differ: u64,
    lag: u64,
    behind: Vec<String>,
}

fn frame() -> u64 {
    crate::frame::current()
}

fn overlaps(from: u64, to: u64) -> bool {
    ANY.load(Ordering::Relaxed) && from < HIGH.load(Ordering::Relaxed) && to > LOW.load(Ordering::Relaxed)
}

/// Says the frame before if it is over.
fn book() -> std::sync::MutexGuard<'static, Option<Book>> {
    let mut book = BOOK.lock().unwrap_or_else(|e| e.into_inner());
    let b = book.get_or_insert_with(Default::default);
    let now = frame();
    if b.frame != now {
        if b.wrote + b.looked > 0 {
            say(b);
        }
        b.frame = now;
        b.wrote = 0;
        b.looked = 0;
        b.differ = 0;
        b.lag = 0;
        b.behind.clear();
    }
    book
}

fn say(b: &mut Book) {
    b.said += 1;
    if b.said > 3000 && !b.said.is_multiple_of(60) {
        return;
    }
    let in_place = b.written.iter().filter(|w| w.writer.in_place).count();
    let never = b.written.iter().filter(|w| !w.writer.in_place && w.landed == 0).count();
    tracing::info!(
        frame = b.frame,
        ranges = b.written.len(),
        written = b.wrote,
        in_place,
        never_copied_back = never,
        refreshed = b.looked,
        differing = b.differ,
        worst_lag = b.lag,
        behind = b.behind.join("; "),
        "face buffers: ranges the face programs write, refreshes of other copies over them, and those that differ from title memory after it (VICTORY_FACE_WATCH)"
    );
    if b.said <= 3 || b.said.is_multiple_of(300) {
        for (i, w) in b.written.iter().enumerate().take(32) {
            let readers: Vec<String> = b
                .reads
                .iter()
                .filter(|((at, _), _)| *at == i)
                .map(|((_, id), r)| {
                    let s = r.reader.unwrap_or(w.writer);
                    format!(
                        "copy {id}{}{} asked {} same {} holds {} differs {}/{}",
                        if s.in_place { " in place" } else { "" },
                        if s.window { " window" } else { "" },
                        r.asked,
                        r.same,
                        r.held_of,
                        r.differ,
                        r.looks
                    )
                })
                .collect();
            tracing::info!(
                range = format_args!("{:#x}..{:#x}", w.from, w.to),
                shader = w.shader,
                writer = w.writer.id,
                writer_span = format_args!("{:#x}+{:#x}", w.writer.start, w.writer.len),
                in_place = w.writer.in_place,
                window = w.writer.window,
                on_the_card = w.writer.card,
                first = w.first,
                wrote = w.wrote,
                landed = w.landed,
                landed_of = w.landed_of,
                readers = readers.join("; "),
                "face buffer: the writes, their copy back, and the copies that read them (VICTORY_FACE_WATCH)"
            );
        }
    }
}

/// Shaders of the list being recorded may write `[address, address + len)`
/// of `side` (`Shadow::gpu_writes`).
pub(crate) fn wrote(side: Side, address: u64, len: u64) {
    let shader = FACE.with(Cell::get);
    if shader.is_empty() || len == 0 {
        return;
    }
    let (from, to) = (address, address + len);
    let mut book = book();
    let b = book.as_mut().unwrap();
    let now = b.frame;
    b.wrote += 1;
    let w = match b.written.iter_mut().position(|w| w.from == from && w.to == to && w.writer.id == side.id) {
        Some(i) => &mut b.written[i],
        None if b.written.len() < MOST => {
            b.written.push(Written {
                from,
                to,
                writer: side,
                first: now,
                wrote: now,
                landed: 0,
                landed_of: 0,
                shader,
            });
            LOW.fetch_min(from, Ordering::Relaxed);
            HIGH.fetch_max(to, Ordering::Relaxed);
            ANY.store(true, Ordering::Relaxed);
            b.written.last_mut().unwrap()
        }
        None => return,
    };
    w.wrote = now;
    // In place the shaders write title memory itself.
    if side.in_place {
        w.landed = now;
        w.landed_of = now;
    }
}

/// `side` is refreshed over `[address, address + len)` for a list
/// (`Shadow::refresh`).
pub(crate) fn asked(side: Side, address: u64, len: u64) {
    if !overlaps(address, address + len) {
        return;
    }
    let mut book = book();
    let b = book.as_mut().unwrap();
    let now = b.frame;
    for i in 0..b.written.len() {
        let w = &b.written[i];
        if w.writer.id == side.id || w.from >= address + len || w.to <= address {
            continue;
        }
        let r = b.reads.entry((i, side.id)).or_default();
        r.asked = now;
        r.reader = Some(side);
    }
}

/// `side`'s bytes of `[address, address + len)` were brought up to date at
/// a submission (`Shadow::update`); `data` is its mapping, at `side.start`.
pub(crate) fn looked(side: Side, address: u64, len: u64, data: *const u8) {
    if side.in_place || side.card || !overlaps(address, address + len) {
        return;
    }
    let mut book = book();
    let b = book.as_mut().unwrap();
    for i in 0..b.written.len() {
        let w = &b.written[i];
        let (from, to) = (w.from.max(address).max(side.start), w.to.min(address + len).min(side.start + side.len));
        if w.writer.id == side.id || from >= to {
            continue;
        }
        let Some(r) = b.reads.get_mut(&(i, side.id)) else {
            continue;
        };
        let n = ((to - from) as usize).min(LOOK);
        let mut title = vec![0u8; n];
        if !crate::host::read_into(from as *const u8, &mut title) {
            continue;
        }
        // SAFETY: `[from, from + n)` lies inside the copy, whose mapping
        // starts at `side.start`.
        let copy = unsafe { std::slice::from_raw_parts(data.add((from - side.start) as usize), n) };
        r.looks += 1;
        b.looked += 1;
        if copy == &title[..] {
            r.same = b.frame;
            r.held_of = w.landed_of;
            r.differ_run = 0;
        } else {
            r.differ += 1;
            r.differ_run += 1;
            b.differ += 1;
            if r.differ_run >= 3 && b.behind.len() < 4 {
                let at = from + copy.iter().zip(&title).position(|(a, b)| a != b).unwrap_or(0) as u64;
                b.behind.push(format!(
                    "copy {}{} at {at:#x} differs {} refreshes running, same last on frame {}, writer {} wrote {} landed {}",
                    side.id,
                    if side.window { " (window)" } else { "" },
                    r.differ_run,
                    r.same,
                    w.writer.id,
                    w.wrote,
                    w.landed
                ));
            }
        }
        if r.same > 0 && r.held_of > 0 {
            b.lag = b.lag.max(b.frame.saturating_sub(r.held_of));
        } else if w.first > 0 {
            b.lag = b.lag.max(b.frame.saturating_sub(w.first));
        }
    }
}

/// What shaders wrote in `ranges` of `side` went back into title memory
/// (`Shadow::copy_back_done`).
pub(crate) fn landed(side: Side, ranges: &[(usize, usize)]) {
    if !ANY.load(Ordering::Relaxed) {
        return;
    }
    let mut book = book();
    let b = book.as_mut().unwrap();
    let now = b.frame;
    for w in b.written.iter_mut().filter(|w| w.writer.id == side.id) {
        if ranges.iter().any(|&(a, e)| (a as u64) < w.to && (e as u64) > w.from) {
            w.landed = now;
            w.landed_of = w.wrote;
        }
    }
}
