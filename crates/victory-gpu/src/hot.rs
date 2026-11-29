//! Diagnostics: switches that change while the title runs, driven by a file
//! (`VICTORY_HOT_AB=<path>`; unset: nothing here costs more than one atomic
//! load). The file holds lines `VICTORY_NAME=value` (blank lines and `#`
//! lines are skipped). Once a second, at a present, the file's modified time
//! is looked at; when it has changed, its lines replace the override table
//! as a whole (a name no longer in the file goes back to the environment)
//! and the next segment begins. A run is then driven from outside: write
//! file A, wait 30 s, write file B, wait 30 s, and so on, and the log tells
//! each segment's frame times (`hot-ab: segment ...`, when it starts, every
//! five seconds and when the next one begins; the first second of a segment
//! is left out of its numbers).
//!
//! Only switches read through [`var`] or [`over`] at their use site follow
//! the file; those read once into a cache, and anything that changes
//! compiled shaders, do not.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

/// Whether `VICTORY_HOT_AB` names a file.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// The override table: name and value, in the order of the file's lines.
static TABLE: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What `name` is set to by the file now, if it is. Costs one atomic load
/// when `VICTORY_HOT_AB` is unset.
pub(crate) fn over(name: &str) -> Option<String> {
    if !ACTIVE.load(Relaxed) {
        return None;
    }
    lock(&TABLE).iter().find(|(n, _)| n == name).map(|(_, v)| v.clone())
}

/// What `name` is now: the file's value, else the environment's.
#[allow(dead_code)]
pub(crate) fn var(name: &str) -> Option<String> {
    over(name).or_else(|| std::env::var(name).ok())
}

/// The lines of the file as `(name, value)`: `NAME=value`, split at the first
/// `=`, both trimmed; only names that begin with `VICTORY_`; the last line
/// for a name wins.
fn parse(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else { continue };
        let (name, value) = (name.trim(), value.trim());
        if !name.starts_with("VICTORY_") || name.len() == "VICTORY_".len() {
            continue;
        }
        match out.iter_mut().find(|(n, _)| n == name) {
            Some(entry) => entry.1 = value.to_string(),
            None => out.push((name.to_string(), value.to_string())),
        }
    }
    out
}

/// `NAME=value NAME=value`, for the log.
fn describe(table: &[(String, String)]) -> String {
    if table.is_empty() {
        return "defaults".to_string();
    }
    table.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join(" ")
}

/// The frames' median and nine tenths (ms).
fn summary(frames: &[f32]) -> (f32, f32) {
    if frames.is_empty() {
        return (0.0, 0.0);
    }
    let mut v = frames.to_vec();
    v.sort_unstable_by(f32::total_cmp);
    (v[v.len() / 2], v[(v.len() - 1) * 9 / 10])
}

/// How long the first frames of a segment are left out of its numbers.
const SETTLE: Duration = Duration::from_secs(1);
const CHECK_EVERY: Duration = Duration::from_secs(1);
const LOG_EVERY: Duration = Duration::from_secs(5);

struct Run {
    path: PathBuf,
    seen: Option<SystemTime>,
    checked: Instant,
    frame: u64,
    /// 0 until the first file is applied.
    segment: u64,
    settings: String,
    began: Instant,
    logged: Instant,
    frames: Vec<f32>,
}

impl Run {
    fn line(&self) {
        let (median, p90) = summary(&self.frames);
        tracing::info!(
            "hot-ab: segment {} ({}) frames {} median {median:.1} ms p90 {p90:.1} ms",
            self.segment,
            self.settings,
            self.frames.len()
        );
    }

    /// Reads the file if it has changed; whether a new segment began.
    fn reload(&mut self, now: Instant) -> bool {
        let Ok(modified) = std::fs::metadata(&self.path).and_then(|m| m.modified()) else { return false };
        if self.seen == Some(modified) {
            return false;
        }
        let Ok(text) = std::fs::read_to_string(&self.path) else { return false };
        self.seen = Some(modified);
        let table = parse(&text);
        if self.segment > 0 {
            self.line();
        }
        self.segment += 1;
        self.settings = describe(&table);
        *lock(&TABLE) = table;
        tracing::info!("hot-ab: segment {} starts: {} (frame {})", self.segment, self.settings, self.frame);
        (self.began, self.logged) = (now, now);
        self.frames.clear();
        true
    }
}

fn run() -> &'static Mutex<Option<Run>> {
    static RUN: OnceLock<Mutex<Option<Run>>> = OnceLock::new();
    RUN.get_or_init(|| {
        let run = std::env::var_os("VICTORY_HOT_AB").filter(|p| !p.is_empty()).map(|path| {
            let now = Instant::now();
            ACTIVE.store(true, Relaxed);
            tracing::info!("hot-ab: following {}", PathBuf::from(&path).display());
            Run {
                path: path.into(),
                seen: None,
                checked: now - CHECK_EVERY,
                frame: 0,
                segment: 0,
                settings: String::new(),
                began: now,
                logged: now,
                frames: Vec::new(),
            }
        });
        Mutex::new(run)
    })
}

/// A frame was presented, `interval_ms` after the one before.
pub(crate) fn presented(interval_ms: f32) {
    // Once the first call has found nothing asked for, this is the whole cost.
    static OFF: AtomicBool = AtomicBool::new(false);
    if OFF.load(Relaxed) {
        return;
    }
    let mut guard = lock(run());
    let Some(r) = guard.as_mut() else {
        OFF.store(true, Relaxed);
        return;
    };
    let now = Instant::now();
    r.frame += 1;
    if now.duration_since(r.checked) >= CHECK_EVERY {
        r.checked = now;
        r.reload(now);
    }
    if r.segment == 0 {
        return;
    }
    if now.duration_since(r.began) >= SETTLE {
        r.frames.push(interval_ms);
    }
    if now.duration_since(r.logged) >= LOG_EVERY {
        r.logged = now;
        r.line();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lines() {
        let t = parse("# a comment\nVICTORY_A=1\n  VICTORY_B = two words \n\nOTHER=3\nVICTORY_=4\nnoequals\nVICTORY_A=5\nVICTORY_C=\n");
        assert_eq!(
            t,
            vec![("VICTORY_A".into(), "5".into()), ("VICTORY_B".into(), "two words".into()), ("VICTORY_C".into(), "".into())]
        );
        assert_eq!(describe(&t), "VICTORY_A=5 VICTORY_B=two words VICTORY_C=");
        assert_eq!(describe(&[]), "defaults");
    }

    #[test]
    fn table_overrides_then_environment() {
        // Names no other test uses.
        ACTIVE.store(true, Relaxed);
        *lock(&TABLE) = vec![("VICTORY_HOT_TEST_X".into(), "7".into())];
        assert_eq!(over("VICTORY_HOT_TEST_X").as_deref(), Some("7"));
        assert_eq!(var("VICTORY_HOT_TEST_X").as_deref(), Some("7"));
        assert_eq!(var("VICTORY_HOT_TEST_NONE"), None);
        *lock(&TABLE) = Vec::new();
        assert_eq!(over("VICTORY_HOT_TEST_X"), None);
        ACTIVE.store(false, Relaxed);
        assert_eq!(over("VICTORY_HOT_TEST_X"), None);
    }

    #[test]
    fn reload_follows_file_changes() {
        let path = std::env::temp_dir().join(format!("victory-hot-ab-test-{}.txt", std::process::id()));
        std::fs::write(&path, "VICTORY_HOT_TEST_Y=1\n").unwrap();
        let now = Instant::now();
        let mut r = Run {
            path: path.clone(),
            seen: None,
            checked: now,
            frame: 3,
            segment: 0,
            settings: String::new(),
            began: now,
            logged: now,
            frames: vec![1.0],
        };
        assert!(r.reload(now));
        assert_eq!((r.segment, r.settings.as_str()), (1, "VICTORY_HOT_TEST_Y=1"));
        assert!(r.frames.is_empty());
        assert!(!r.reload(now));
        std::fs::write(&path, "VICTORY_HOT_TEST_Y=2\n").unwrap();
        let t = std::fs::metadata(&path).unwrap().modified().unwrap() + Duration::from_secs(2);
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(t).unwrap();
        assert!(r.reload(now));
        assert_eq!((r.segment, r.settings.as_str()), (2, "VICTORY_HOT_TEST_Y=2"));
        *lock(&TABLE) = Vec::new();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn summary_median_and_p90() {
        assert_eq!(summary(&[]), (0.0, 0.0));
        let v: Vec<f32> = (1..=10).map(|n| n as f32).collect();
        assert_eq!(summary(&v), (6.0, 9.0));
    }
}
