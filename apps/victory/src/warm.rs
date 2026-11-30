//! `victory warm`: host pipelines made ahead of a run (`known_pipelines`), in
//! processes of their own: a compiler that crashes or hangs costs one pipeline.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use victory_hle::known_pipelines as known;

/// Pipelines a process makes before another takes its place: the compiler's
/// and the translations' memory goes with it.
const AT_ONCE: usize = 40;
/// A pipeline that takes longer is taken for one the compiler hangs on.
const LONGEST: Duration = Duration::from_secs(180);

/// As the runs count one that takes long.
const SLOW_MS: f64 = 1000.0;

fn folder() -> Result<PathBuf> {
    let cfg = victory_core::Config::load()?;
    Ok(cfg.cache_subdir("shaders")?.with_file_name("pipelines"))
}

/// What the pipelines made here are made for (`known::fingerprint`'s translator
/// and driver, this program's path and the card), as 16 hex digits, and the
/// card's name. The driver keeps what is made here by program path and card:
/// made by another copy of this program, or on the other card of a PC with
/// two, a pipeline is not made for this one (v2026.11.27.8 made them all on an
/// RTX 5060 Ti while the runs played on the RTX 5070 beside it: black parts in
/// the picture where the 5070 had not made a pipeline yet).
fn fingerprint() -> (String, String) {
    let card = victory_shader::emit::host::hardware_adapter().map(|(_, name, _)| name).unwrap_or_default();
    let mut h = blake3::Hasher::new();
    h.update(known::fingerprint().as_bytes());
    h.update(program().as_bytes());
    h.update(card.as_bytes());
    (h.finalize().to_hex()[..16].to_owned(), card)
}

/// This program's path, lowercased: the driver keeps what it makes by it.
fn program() -> String {
    std::env::current_exe().map(|p| p.to_string_lossy().to_lowercase()).unwrap_or_default()
}

/// The names `warm-done.txt` (`text`) marks done under `marks`: lines
/// `<marks> <name>`. Lines of builds that marked by the title's key under a
/// fingerprint holding the translator are under other fingerprints.
fn done_names<'a>(text: &'a str, marks: &str) -> HashSet<&'a str> {
    text.lines().filter_map(|line| line.split_once(' ').filter(|(of, _)| *of == marks).map(|(_, name)| name)).collect()
}

/// The pipelines of `candidates` (numbers in the file) to make: those whose
/// name (`names`, parallel to `candidates`) is not in `done` (unless
/// `again`), each name once, and those with no name (made as before: one
/// that has no host pipeline is not marked, so a warm with other switches
/// still makes it). Also how many were done already and how many shared a
/// name with an earlier one.
fn to_make(candidates: &[usize], names: &[Option<String>], done: &HashSet<&str>, again: bool) -> (Vec<usize>, usize, usize) {
    let (mut seen, mut all, mut reused, mut twins) = (HashSet::new(), Vec::new(), 0, 0);
    for (&n, name) in candidates.iter().zip(names) {
        match name {
            Some(name) if !again && done.contains(name.as_str()) => reused += 1,
            Some(name) if !seen.insert(name.as_str()) => twins += 1,
            _ => all.push(n),
        }
    }
    (all, reused, twins)
}

/// The keys `warm-bad.txt` (`text`) holds against `fingerprint`: a pipeline
/// that ended a process stays out until the translator, the driver, this
/// program's path or the card changes, then it is tried again. Lines are
/// `<key> fp=<fingerprint> <why>` (the key first, as the older readers of the
/// journal take it), `<fingerprint> <key>` from builds that put it first, or
/// `<key> <why>` without one from builds before: those stay out whatever
/// the fingerprint. From TaynanGT's Vice-Tay#316, adapting BlueCatsz's
/// Belobug#294.
fn bad_keys<'a>(text: &'a str, fingerprint: &str) -> HashSet<&'a str> {
    let hex = |word: &str, len| word.len() == len && word.bytes().all(|b| b.is_ascii_hexdigit());
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let first = words.next()?;
            let second = words.next();
            let (key, recorded) = match second {
                Some(key) if hex(first, 16) && hex(key, 32) => (key, Some(first)),
                _ => (first, second.and_then(|word| word.strip_prefix("fp=")).filter(|fp| hex(fp, 16))),
            };
            (hex(key, 32) && recorded.is_none_or(|fp| fp.eq_ignore_ascii_case(fingerprint))).then_some(key)
        })
        .collect()
}

/// The fewest pipelines an earlier run's list must hold for `preload` to warm
/// only those (`VICTORY_PRELOAD_USED_MIN`). A run that reached the world
/// leaves 2,000 to 4,000; one that ended at the menu or crashed at the start
/// leaves a few, and warming only those left every other pipeline to be made
/// while playing (v2026.11.29.01 to .04: "1 to make" of 60,672, discussion
/// #3156).
const USED_LIST_MIN: usize = 1000;

/// Most passes of one warm over the pipelines a pass left unanswered.
const ROUNDS: usize = 5;

fn used_list_min() -> usize {
    std::env::var("VICTORY_PRELOAD_USED_MIN").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(USED_LIST_MIN)
}

fn used_list_has_pipelines(list: &str, at_least: usize) -> bool {
    list.lines().filter(|line| !line.trim().is_empty()).take(at_least.max(1)).count() >= at_least.max(1)
}

/// Whether an earlier run left enough pipelines for `preload` to select by
/// default ([`USED_LIST_MIN`]). A missing list is normal before the first
/// run; other read errors are not silently turned into an expensive
/// all-pipeline warm-up.
pub fn used_pipelines_recorded() -> Result<bool> {
    let file = folder()?.join("early-pipelines.txt");
    match std::fs::read_to_string(&file) {
        Ok(list) => Ok(used_list_has_pipelines(&list, used_list_min())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("reading {}", file.display())),
    }
}

pub fn run(jobs: Option<usize>, limit: Option<usize>, again: bool, used: bool, these: Option<String>, waited: bool) -> Result<()> {
    let dir = folder()?;
    if let Some(these) = these {
        return make(&dir, &these);
    }
    let began = Instant::now();
    // (A first preload on a PC no run has written pipelines down on yet: none known.)
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    victory_hle::known_pipelines::use_translations(dir.with_file_name("shaders"));
    // The driver keeps what is made here by program path and card: made by
    // another copy of this program, or on the other card of a PC with two, a
    // pipeline is not made for this one (v2026.11.27.8 made them all on an RTX
    // 5060 Ti while the runs played on the RTX 5070 beside it: black parts in
    // the picture where the 5070 had not made a pipeline yet).
    //
    // `VICTORY_WARM_SHARED=1` (with `--used`): the pipelines are also stored in the host
    // pipeline library (`fill_library`), which is named by what is in a pipeline and not
    // by program, so the mark is made without the program's path and any copy of this
    // program with the same translator, driver, card and samplers takes it as done.
    let shared = shared_on() && used;
    // The quarantine (`warm-bad.txt`) follows the translator and its settings, as before.
    let (fingerprint, card) = fingerprint();
    // The done marks are by name (`known::names`): what is in a pipeline, so
    // a change of the translator or of its settings makes again only the
    // pipelines whose translated code or root signature it changed. Old
    // marks (by title key) are under other fingerprints and count for nothing.
    let marks = mark_fingerprint(&known::made_for(), &program(), &card, shared);
    if shared_on() && !used {
        println!("VICTORY_WARM_SHARED applies to `warm --used` only: this warm keeps the driver's cache, as before");
    }
    let done_file = dir.join("warm-done.txt");
    let bad_file = dir.join("warm-bad.txt");
    let keys = known::keys(&dir);
    let listed = std::fs::read_to_string(&done_file).unwrap_or_default();
    // A shared mark means "stored in the library": without the library's file it is not trusted.
    let library_dir = library_folder(&dir, std::env::var_os("VICTORY_LIBRARY_DIR"));
    let library_there = !shared || library_dir.join(LIBRARY_FILE).is_file();
    if !library_there {
        println!("VICTORY_WARM_SHARED: no {LIBRARY_FILE} in {}, earlier marks do not count", library_dir.display());
    }
    let done = if library_there { done_names(&listed, &marks) } else { HashSet::new() };
    // `--again` and `VICTORY_WARM_BAD=0`: those that ended a process are tried again too.
    let listed_bad = if again || std::env::var_os("VICTORY_WARM_BAD").is_some_and(|v| v == "0") {
        String::new()
    } else {
        std::fs::read_to_string(&bad_file).unwrap_or_default()
    };
    let bad = bad_keys(&listed_bad, &fingerprint);
    let early = std::fs::read_to_string(dir.join("early-pipelines.txt")).unwrap_or_default();
    let early: HashSet<&str> = early.lines().collect();
    // `--waited`: compute pipelines and passes over the screen, which a run
    // waits for, and no earlier run drew with (those load from the library).
    let waiting = if waited { known::waited(&dir) } else { HashSet::new() };
    // Those earlier runs drew with first, the others in no order (by key).
    let mut candidates: Vec<usize> = (0..keys.len())
        .filter(|&n| {
            let key = keys[n].as_str();
            !bad.contains(key) && (!used || early.contains(key)) && (!waited || (waiting.contains(key) && !early.contains(key)))
        })
        .collect();
    candidates.sort_by_key(|&n| (!early.contains(keys[n].as_str()), &keys[n]));
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    let jobs = jobs.unwrap_or(cores * 2 / 3).max(1);
    let naming = Instant::now();
    let names = known::names(&dir, &candidates, jobs);
    let unnamed = names.iter().filter(|n| n.is_none()).count();
    let (mut all, reused, twins) = to_make(&candidates, &names, &done, again);
    if waited {
        println!("--waited: {} compute pipelines and passes over the screen known, {} of them left to make", waiting.len(), all.len());
    }
    all.truncate(limit.unwrap_or(usize::MAX));
    let names: std::collections::HashMap<usize, String> =
        candidates.iter().copied().zip(names).filter_map(|(n, name)| Some((n, name?))).collect();
    println!(
        "{} pipelines known, {} to warm, named in {:.1} s ({unnamed} have no host pipeline here); \
         {reused} made before by what is in them ({marks}, on {card}), {twins} the same as another, {} bad; {} to make, {jobs} processes",
        keys.len(),
        candidates.len(),
        naming.elapsed().as_secs_f64(),
        bad.len(),
        all.len()
    );
    let total = all.len();
    let state = Mutex::new((Vec::<f64>::new(), 0usize, 0usize));
    let done_out = Mutex::new(std::fs::OpenOptions::new().create(true).append(true).open(&done_file)?);
    // (Read back by the runs: these are made beside the others, not before.)
    let made = Mutex::new(Vec::<usize>::new());
    let slow_out = Mutex::new(std::fs::OpenOptions::new().create(true).append(true).open(dir.join("slow-pipelines.txt"))?);
    let bad_out = Mutex::new(std::fs::OpenOptions::new().create(true).append(true).open(&bad_file)?);
    // Rounds: a pass leaves out the pipelines of a process that ended before it
    // answered for all of them (or never started), and the preload that comes
    // after made them (discussion #3217: "I had to run the precompilation 2-3
    // times"). Those go round again here, until every one is answered (made,
    // refused by the driver, or named in warm-bad.txt) or a round answers none.
    let mut todo = all;
    for round in 1..=ROUNDS {
        let chunks: Vec<&[usize]> = todo.chunks(AT_ONCE).collect();
        let next = AtomicUsize::new(0);
        let answered = Mutex::new(HashSet::<usize>::new());
        std::thread::scope(|s| {
            for _ in 0..jobs.min(chunks.len()) {
                s.spawn(|| {
                    while let Some(&chunk) = chunks.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let mut rest = chunk;
                        while !rest.is_empty() {
                            let (made, ended) = child(rest, |n, ms, there| {
                                if ms >= SLOW_MS {
                                    let _ = writeln!(lock(&slow_out), "\n{} {ms:.0}", keys[n]);
                                }
                                lock(&answered).insert(n);
                                let mut state = lock(&state);
                                state.0.push(ms);
                                state.1 += usize::from(!there);
                                let count = state.0.len();
                                if count.is_multiple_of(1000) {
                                    println!("{count} of {}, {:.0} s", total, began.elapsed().as_secs_f64());
                                }
                                drop(state);
                                // One with no host pipeline was left out (a
                                // pipeline the run's switches leave out, such as
                                // `CS_RaytracingResolve` without the structure
                                // builder) or refused: not done, so that a warm
                                // with other switches still makes it.
                                // Shared: marked once the library has it (`fill_library`).
                                if there && shared {
                                    lock(&made).push(n);
                                } else if there && let Some(name) = names.get(&n) {
                                    let _ = writeln!(lock(&done_out), "{marks} {name}");
                                }
                            });
                            rest = &rest[made.min(rest.len())..];
                            match (ended, rest.split_first()) {
                                (Some(why), Some((&n, after))) => {
                                    // The one it was at.
                                    println!("pipeline {n} {}: {why}", keys[n]);
                                    let _ = writeln!(lock(&bad_out), "{} fp={fingerprint} {why}", keys[n]);
                                    lock(&answered).insert(n);
                                    lock(&state).2 += 1;
                                    rest = after;
                                }
                                _ => break,
                            }
                        }
                    }
                });
            }
        });
        let answered = answered.into_inner().unwrap_or_else(|e| e.into_inner());
        let before = todo.len();
        todo.retain(|n| !answered.contains(n));
        if todo.is_empty() {
            if round > 1 {
                println!("every pipeline to make answered after {round} rounds");
            }
            break;
        }
        if todo.len() == before || round == ROUNDS {
            println!("{} pipelines were not made (their processes ended early); the next preload tries them again", todo.len());
            break;
        }
        println!("{} pipelines were not made (their processes ended early); making them again, round {} of {ROUNDS}", todo.len(), round + 1);
    }
    let (mut times, refused, crashed) = state.into_inner().unwrap_or_else(|e| e.into_inner());
    times.sort_by(f64::total_cmp);
    let at = |q: f64| times.get((times.len() as f64 * q) as usize).copied().unwrap_or(0.0);
    println!(
        "{} made in {:.0} s ({refused} have no host pipeline, {crashed} ended their process); ms each: median {:.1}, p90 {:.1}, p99 {:.1}, most {:.0}, sum {:.0} s",
        times.len(),
        began.elapsed().as_secs_f64(),
        at(0.5),
        at(0.9),
        at(0.99),
        times.last().copied().unwrap_or(0.0),
        times.iter().sum::<f64>() / 1e3
    );
    // Only after the workers are gone: this process is the library's one writer.
    if shared {
        let mut made = made.into_inner().unwrap_or_else(|e| e.into_inner());
        made.sort_unstable();
        if !made.is_empty() {
            fill_library(&dir, &names, &marks, &made, &done_out)?;
        }
    }
    Ok(())
}

/// The library's file in the pipelines folder (`pipeline/library.rs`).
const LIBRARY_FILE: &str = "host-pipelines.bin";

/// The folder that holds the library's file: `VICTORY_LIBRARY_DIR` when it names one (a
/// library shared by several cache folders, as proposed upstream in #1583), else the
/// pipelines folder. The done marks stay in the pipelines folder either way.
fn library_folder(pipelines: &Path, shared_dir: Option<std::ffi::OsString>) -> PathBuf {
    match shared_dir {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => pipelines.to_path_buf(),
    }
}

/// `VICTORY_WARM_SHARED=1`: `warm --used` stores what it makes in the host pipeline library
/// (`host-pipelines.bin`) and marks it done without the program's path (default: off).
fn shared_on() -> bool {
    std::env::var_os("VICTORY_WARM_SHARED").is_some_and(|v| v == "1")
}

/// What a warm's done marks are made under. `shared`: the translator, driver and samplers
/// (`base`) and the card, not the program; the word keeps these marks apart from the ones
/// that mean only "the driver's cache has it". Otherwise as it always was, with the
/// program (lowercased path), since the driver keeps what it makes by program and card.
fn mark_fingerprint(base: &str, program: &str, card: &str, shared: bool) -> String {
    let mut h = blake3::Hasher::new();
    h.update(base.as_bytes());
    if shared {
        h.update(b"shared-library");
    } else {
        h.update(program.as_bytes());
    }
    h.update(card.as_bytes());
    h.finalize().to_hex()[..16].to_owned()
}

/// Makes the host pipelines of `made` (the workers' driver cache has them) in this process,
/// so that each is stored in the game's host pipeline library, and saves it. Each is marked
/// done after a save that has it, so an interrupted pass keeps its marks true.
fn fill_library(
    dir: &Path,
    names: &std::collections::HashMap<usize, String>,
    marks: &str,
    made: &[usize],
    done_out: &Mutex<std::fs::File>,
) -> Result<()> {
    /// Threads making at once (`VICTORY_WARM_LIBRARY_THREADS`, 1 to 16).
    const THREADS: usize = 8;
    /// Saved (and marked) again after this many pipelines (each save is the whole file).
    const SAVE_EVERY: usize = 1000;
    let began = Instant::now();
    let cfg = victory_core::Config::load()?;
    known::use_library(cfg.cache_subdir("shaders")?);
    let threads = std::env::var("VICTORY_WARM_LIBRARY_THREADS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(THREADS)
        .clamp(1, 16);
    let (count, stored) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let pending = Mutex::new(Vec::<usize>::new());
    let flush = || {
        // Taken before the save: everything in the list was stored before it was put there.
        let taken = std::mem::take(&mut *lock(&pending));
        known::keep_library();
        let mut out = lock(done_out);
        for name in taken.iter().filter_map(|n| names.get(n)) {
            let _ = writeln!(out, "{marks} {name}");
        }
    };
    println!("host pipeline library: making {} pipelines on {threads} threads", made.len());
    std::thread::scope(|s| {
        for t in 0..threads {
            let these: Vec<usize> = made.iter().copied().skip(t).step_by(threads).collect();
            let (count, stored, pending, flush) = (&count, &stored, &pending, &flush);
            s.spawn(move || {
                let mut last = None;
                known::make(dir, &these, |n, came| match came {
                    None => last = Some(n),
                    Some((_, there)) => {
                        if there && last == Some(n) {
                            stored.fetch_add(1, Ordering::Relaxed);
                            lock(pending).push(n);
                        }
                        let c = count.fetch_add(1, Ordering::Relaxed) + 1;
                        if c.is_multiple_of(250) {
                            println!("{c} of {} in the library, {:.0} s", made.len(), began.elapsed().as_secs_f64());
                        }
                        if c.is_multiple_of(SAVE_EVERY) {
                            flush();
                        }
                    }
                });
            });
        }
    });
    flush();
    println!(
        "host pipeline library: {} of {} stored and marked, {:.0} s",
        stored.load(Ordering::Relaxed),
        made.len(),
        began.elapsed().as_secs_f64()
    );
    Ok(())
}

fn library_workers(jobs: Option<usize>, pipelines: usize) -> usize {
    let requested = jobs.unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get()) * 2 / 3);
    requested.max(1).min(pipelines)
}

/// `victory preload`'s last step: the pipelines a run makes while it loads
/// (the early list) and those that take a second or more, made again in this
/// process and stored in the host pipeline library the runs load at their
/// start. `run` made them in processes of their own first, so the driver has
/// them and they come quickly; those that ended a process are left out. Not
/// all the known ones: one process holding the compiler's memory for 88,000
/// pipelines is what `AT_ONCE` keeps `run` from.
pub fn into_library(jobs: Option<usize>) -> Result<()> {
    let dir = folder()?;
    let cfg = victory_core::Config::load()?;
    known::use_library(cfg.cache_subdir("shaders")?);
    let keys = known::keys(&dir);
    let read = |file: &str| std::fs::read_to_string(dir.join(file)).unwrap_or_default();
    let (bad, early, slow) = (read("warm-bad.txt"), read("early-pipelines.txt"), read("slow-pipelines.txt"));
    // As `run` took them: one that ended a process for another translator,
    // driver or card was tried again there.
    let bad = bad_keys(&bad, &fingerprint().0);
    let early: HashSet<&str> = early.lines().collect();
    let slow: HashSet<&str> = slow.lines().filter_map(|l| l.split(' ').next()).filter(|k| !k.is_empty()).collect();
    let mut all: Vec<usize> = (0..keys.len())
        .filter(|&n| {
            let key = keys[n].as_str();
            !bad.contains(key) && (early.contains(key) || slow.contains(key))
        })
        .collect();
    all.sort_by_key(|&n| (!early.contains(keys[n].as_str()), &keys[n]));
    let threads = library_workers(jobs, all.len());
    println!("into the pipeline library: {} pipelines (loading and slow ones), {threads} threads", all.len());
    let began = Instant::now();
    let (count, made) = (AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|s| {
        for t in 0..threads {
            let these: Vec<usize> = all.iter().copied().skip(t).step_by(threads).collect();
            let (count, made, total, dir) = (&count, &made, all.len(), &dir);
            s.spawn(move || {
                known::make(dir, &these, |_, came| {
                    let Some((_, there)) = came else { return };
                    made.fetch_add(usize::from(there), Ordering::Relaxed);
                    let n = count.fetch_add(1, Ordering::Relaxed) + 1;
                    if n.is_multiple_of(500) {
                        println!("{n} of {total} in the library, {:.0} s", began.elapsed().as_secs_f64());
                    }
                });
            });
        }
    });
    known::keep_library();
    println!(
        "{} of {} in the pipeline library in {:.0} s",
        made.load(Ordering::Relaxed),
        all.len(),
        began.elapsed().as_secs_f64()
    );
    Ok(())
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Has a process make `these`; how many it made, and how it ended if not well.
fn child(these: &[usize], mut each: impl FnMut(usize, f64, bool)) -> (usize, Option<String>) {
    let list: Vec<String> = these.iter().map(usize::to_string).collect();
    let spawned = std::env::current_exe().and_then(|exe| {
        use std::os::windows::process::CommandExt;
        const IDLE_PRIORITY_CLASS: u32 = 0x40;
        Command::new(exe)
            .args(["warm", "--these", &list.join(",")])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(IDLE_PRIORITY_CLASS)
            .spawn()
    });
    let Ok(mut process) = spawned else { return (these.len(), None) };
    let Some(out) = process.stdout.take() else { return (these.len(), None) };
    let process = Mutex::new(process);
    let (heard, over) = (Mutex::new(Instant::now()), AtomicBool::new(false));
    let hung = AtomicBool::new(false);
    let mut made = 0;
    std::thread::scope(|s| {
        s.spawn(|| {
            while !over.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(500));
                if lock(&heard).elapsed() > LONGEST {
                    hung.store(true, Ordering::Relaxed);
                    let _ = lock(&process).kill();
                    return;
                }
            }
        });
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            *lock(&heard) = Instant::now();
            let mut words = line.split(' ');
            if words.next() == Some("made")
                && let (Some(n), Some(ms), Some(there)) = (words.next(), words.next(), words.next())
                && let (Ok(n), Ok(ms)) = (n.parse(), ms.parse())
            {
                made += 1;
                each(n, ms, there == "1");
            }
        }
        over.store(true, Ordering::Relaxed);
    });
    let status = lock(&process).wait();
    let well = status.as_ref().is_ok_and(|s| s.success());
    if well {
        return (these.len(), None);
    }
    let why = if hung.load(Ordering::Relaxed) {
        format!("hung for {} s", LONGEST.as_secs())
    } else {
        status.map_or_else(|e| e.to_string(), |s| format!("{s}"))
    };
    (made, Some(why))
}

/// What such a process does.
fn make(dir: &Path, these: &str) -> Result<()> {
    let these: Vec<usize> = these.split(',').map(|n| n.parse().context("--these")).collect::<Result<_>>()?;
    let cfg = victory_core::Config::load()?;
    victory_hle::known_pipelines::use_translations(cfg.cache_subdir("shaders")?);
    let mut out = std::io::stdout();
    known::make(dir, &these, |n, came| {
        let told = match came {
            None => writeln!(out, "at {n}"),
            Some((ms, there)) => writeln!(out, "made {n} {ms:.2} {}", u8::from(there)),
        };
        if told.and_then(|()| out.flush()).is_err() {
            // Whoever asked is gone.
            std::process::exit(1);
        }
    });
    // Without what a run's end does (nothing to save, the host's threads).
    let _ = out.flush();
    std::process::exit(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pipeline that ended a process stays out under the fingerprint it did
    /// so under, and is tried again under another; lines without one stay out
    /// whatever the fingerprint, and those with the fingerprint first are read.
    #[test]
    fn the_quarantine_follows_the_fingerprint_and_keeps_older_lines() {
        let [current, stale, legacy, first] = ['1', '2', '3', '4'].map(|c| c.to_string().repeat(32));
        let fp = "1234567890abcdef";
        let other = "ffffffffffffffff";
        let listed = format!(
            "# not a key\n\n{current} fp={fp} timed out\n{stale} fp={other} ended the process\n{legacy} timed out\n{fp} {first}\n"
        );
        assert_eq!(bad_keys(&listed, fp), HashSet::from([current.as_str(), legacy.as_str(), first.as_str()]));
        assert_eq!(bad_keys(&listed, other), HashSet::from([stale.as_str(), legacy.as_str()]));
        // A fingerprint is compared without case; a word that is not one is a reason.
        assert!(bad_keys(&format!("{current} fp=1234567890ABCDEF x"), fp).contains(current.as_str()));
        assert!(bad_keys(&format!("{current} fp=nothex x"), other).contains(current.as_str()));
    }

    #[test]
    fn library_workers_each_have_a_pipeline() {
        assert_eq!(library_workers(Some(64), 0), 0);
        assert_eq!(library_workers(Some(64), 3), 3);
        assert_eq!(library_workers(Some(2), 9), 2);
        assert_eq!(library_workers(Some(0), 1), 1);
    }

    #[test]
    fn used_list_ignores_empty_lines() {
        assert!(!super::used_list_has_pipelines("", 1));
        assert!(!super::used_list_has_pipelines("  \n\t\n", 1));
        assert!(super::used_list_has_pipelines("0123456789abcdef\n", 1));
        assert!(super::used_list_has_pipelines("\n  \n0123456789abcdef", 1));
    }

    #[test]
    fn a_short_used_list_does_not_replace_the_full_warm_up() {
        let line = "0123456789abcdef\n";
        assert!(!super::used_list_has_pipelines(line, super::USED_LIST_MIN));
        assert!(!super::used_list_has_pipelines(&line.repeat(super::USED_LIST_MIN - 1), super::USED_LIST_MIN));
        assert!(super::used_list_has_pipelines(&line.repeat(super::USED_LIST_MIN), super::USED_LIST_MIN));
    }

    use std::path::Path;

    #[test]
    fn library_folder_follows_a_shared_folder_when_named() {
        let here = Path::new("pipelines");
        assert_eq!(library_folder(here, None), here);
        assert_eq!(library_folder(here, Some("".into())), here);
        assert_eq!(library_folder(here, Some("shared".into())), Path::new("shared"));
    }

    #[test]
    fn shared_mark_ignores_the_program() {
        let a = mark_fingerprint("base", r"e:\a\target\diag\victory.exe", "card", true);
        let b = mark_fingerprint("base", r"e:\b\target\diag\victory.exe", "card", true);
        assert_eq!(a, b);
    }

    #[test]
    fn shared_mark_follows_translator_driver_and_card() {
        let a = mark_fingerprint("base", "p", "card", true);
        assert_ne!(a, mark_fingerprint("base2", "p", "card", true), "translator, driver, samplers");
        assert_ne!(a, mark_fingerprint("base", "p", "card2", true), "card");
    }

    #[test]
    fn default_mark_keeps_the_program_and_its_old_value() {
        let a = mark_fingerprint("base", r"e:\a\victory.exe", "card", false);
        assert_ne!(a, mark_fingerprint("base", r"e:\b\victory.exe", "card", false));
        // The value as it was made before VICTORY_WARM_SHARED existed.
        let mut h = blake3::Hasher::new();
        h.update(b"base");
        h.update(r"e:\a\victory.exe".as_bytes());
        h.update(b"card");
        assert_eq!(a, h.finalize().to_hex()[..16].to_owned());
    }

    #[test]
    fn shared_and_default_marks_differ() {
        assert_ne!(mark_fingerprint("base", "p", "card", true), mark_fingerprint("base", "p", "card", false));
    }

    /// Done marks are read by name under this warm's fingerprint only: those of
    /// builds that marked title keys under a fingerprint holding the
    /// translator, and those of another driver, program or card, do not count.
    #[test]
    fn done_marks_are_read_by_name_under_their_fingerprint() {
        let name_a = "a".repeat(32);
        let name_b = "b".repeat(32);
        let text = format!("1111111111111111 {name_a}\n2222222222222222 {name_b}\n\nfffffffffffffff {name_b}\n");
        assert_eq!(done_names(&text, "1111111111111111"), HashSet::from([name_a.as_str()]));
        assert!(done_names(&text, "3333333333333333").is_empty());
    }

    fn name(c: char) -> Option<String> {
        Some(c.to_string().repeat(32))
    }

    /// A pipeline whose name (what is in it) was made before is not made again;
    /// one whose translated code changed has another name and is made; the
    /// same name twice is made once; one with no name is made, as before.
    #[test]
    fn only_pipelines_whose_contents_changed_are_made_again() {
        let made_before = name('a').unwrap();
        let done = HashSet::from([made_before.as_str()]);
        // 10: unchanged; 11: its code changed (a new name); 12: the same as 11;
        // 13: no host pipeline here; 14: unchanged as 10.
        let candidates = [10, 11, 12, 13, 14];
        let names = [name('a'), name('c'), name('c'), None, name('a')];
        let (all, reused, twins) = to_make(&candidates, &names, &done, false);
        assert_eq!((all, reused, twins), (vec![11, 13], 2, 1));
        // `--again`: every name once, done or not.
        let (all, reused, twins) = to_make(&candidates, &names, &done, true);
        assert_eq!((all, reused, twins), (vec![10, 11, 13], 0, 2));
        // Nothing marked (another driver, program or card): all made, each name once.
        let (all, ..) = to_make(&candidates, &names, &HashSet::new(), false);
        assert_eq!(all, vec![10, 11, 13]);
    }

    /// The marks' fingerprint holds no translator: `known::made_for` hashes the
    /// driver and the samplers' order only, and the mark adds the program and
    /// the card. Two settings of the translator give one fingerprint, so their
    /// pipelines with the same contents share their marks.
    #[test]
    fn marks_by_name_follow_program_card_and_driver_only() {
        let a = mark_fingerprint("driver+samplers", "p", "card", false);
        assert_eq!(a, mark_fingerprint("driver+samplers", "p", "card", false));
        assert_ne!(a, mark_fingerprint("driver2+samplers", "p", "card", false));
        assert_ne!(a, mark_fingerprint("driver+samplers", "p2", "card", false));
        assert_ne!(a, mark_fingerprint("driver+samplers", "p", "card2", false));
    }
}
