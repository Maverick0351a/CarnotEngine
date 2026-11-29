use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::time::Instant;

pub(super) struct FrameLog {
    file: BufWriter<File>,
    start: Instant,
    last: Instant,
    drawn: u64,
    frame: u64,
}

impl FrameLog {
    pub(super) fn open(now: Instant, drawn: u64) -> Option<Self> {
        let path = std::env::var_os("VICTORY_BENCH_CSV")?;
        let path = Path::new(&path);
        Self::create(path, now, drawn)
            .inspect_err(|error| {
                tracing::warn!(path = %path.display(), %error, "cannot create frame CSV");
            })
            .ok()
    }

    fn create(path: &Path, now: Instant, drawn: u64) -> io::Result<Self> {
        let mut file = BufWriter::new(File::create_new(path)?);
        writeln!(file, "frame,elapsed_ms,frame_ms,draws")?;
        Ok(Self {
            file,
            start: now,
            last: now,
            drawn,
            frame: 0,
        })
    }

    pub(super) fn present(&mut self, now: Instant, drawn: u64) -> io::Result<()> {
        self.frame += 1;
        let elapsed = now.duration_since(self.start).as_secs_f64() * 1000.0;
        let ms = now.duration_since(self.last).as_secs_f64() * 1000.0;
        writeln!(
            self.file,
            "{},{elapsed:.3},{ms:.3},{}",
            self.frame,
            drawn.saturating_sub(self.drawn)
        )?;
        if self.frame.is_multiple_of(16) {
            self.file.flush()?;
        }
        self.last = now;
        self.drawn = drawn;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn csv_records_intervals_and_draw_deltas_without_replacing_a_capture() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("frames.csv");
        let start = Instant::now();
        let mut log = FrameLog::create(&path, start, 10).unwrap();
        log.present(start + Duration::from_millis(12), 14).unwrap();
        log.present(start + Duration::from_millis(27), 19).unwrap();
        drop(log);
        assert!(FrameLog::create(&path, start, 10).is_err());
        let csv = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            csv,
            "frame,elapsed_ms,frame_ms,draws\n1,12.000,12.000,4\n2,27.000,15.000,5\n"
        );
    }
}
