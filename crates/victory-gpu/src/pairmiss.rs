//! Console wave64 programs on a card of 32-lane waves: the meetings of a
//! console wave's two halves that ran out (`victory_shader`'s
//! `emit/lower/pair.rs`).
//!
//! Each console wave runs as two host waves, which wait for each other where
//! the program needs the other half. The wait is bounded: a half that waits
//! its bound gives up, and the pair leaves the program without storing more:
//! that group's output is missing for the frame, never stale. Such a half notes its program in a small
//! buffer (the root UAV `SLOT_PAIR_MISSES`), which is read here once a frame
//! and named in the log by the programs' hashes, so that a wrong picture can
//! be tied to it at once and the bound tuned from a run. Nothing is written
//! there while every meeting is met.

use std::collections::HashMap;
use std::sync::Mutex;

use victory_shader::emit::{PAIR_MISS_ENTRIES, program_key};
use windows::Win32::Graphics::Direct3D12::*;

use crate::host::host;

struct Misses {
    _buffer: ID3D12Resource,
    data: *mut u32,
    gpu: u64,
    /// The frame the notes were last read in.
    frame: u64,
    /// Program key -> the hash the log names the program by.
    names: HashMap<u32, String>,
}

// SAFETY: the mapping is of a buffer the struct owns; all access is under
// the mutex.
unsafe impl Send for Misses {}

static MISSES: Mutex<Option<Misses>> = Mutex::new(None);

fn made(slot: &mut Option<Misses>) -> Option<&mut Misses> {
    if slot.is_none() {
        let bytes = u64::from(PAIR_MISS_ENTRIES) * 8;
        let (buffer, data) = host()?.shared_buffer(bytes)?;
        crate::host::name(&buffer, || "pair exchanges that ran out".to_owned());
        // SAFETY: a fresh mapping of that many bytes.
        unsafe { std::ptr::write_bytes(data, 0, bytes as usize) };
        // SAFETY: a live buffer.
        let gpu = unsafe { buffer.GetGPUVirtualAddress() };
        *slot = Some(Misses {
            _buffer: buffer,
            data: data.cast::<u32>(),
            gpu,
            frame: u64::MAX,
            names: HashMap::new(),
        });
    }
    slot.as_mut()
}

/// A translated program whose meetings can run out: the key it notes itself
/// by, and the hash the log names it by.
pub(crate) fn name(container: &[u8], hash: &str) {
    let mut guard = MISSES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(m) = made(&mut guard) {
        m.names.insert(program_key(container), hash.to_owned());
    }
}

/// The buffer's GPU address, for a draw or dispatch whose shader binds it.
/// The first call of a frame reads the notes made since the one before.
pub(crate) fn address() -> Option<u64> {
    let mut guard = MISSES.lock().unwrap_or_else(|e| e.into_inner());
    let m = made(&mut guard)?;
    let frame = crate::frame::current();
    if m.frame != frame {
        m.frame = frame;
        m.take();
    }
    Some(m.gpu)
}

impl Misses {
    /// The notes since the last read, logged by program, and cleared. (A note
    /// the card adds while this runs may be lost: the line is a count to
    /// tune by, not an exact one.)
    fn take(&mut self) {
        let mut total = 0u64;
        let mut by: Vec<(String, u32)> = Vec::new();
        for e in 0..PAIR_MISS_ENTRIES as usize {
            // SAFETY: inside the mapping; the card may be writing.
            let (key, count) = unsafe { (self.data.add(2 * e).read_volatile(), self.data.add(2 * e + 1)) };
            // SAFETY: as above.
            let n = unsafe { count.read_volatile() };
            if n == 0 {
                continue;
            }
            // SAFETY: as above.
            unsafe { count.write_volatile(0) };
            total += u64::from(n);
            let name = self.names.get(&key).cloned().unwrap_or_else(|| format!("key {key:08x}"));
            by.push((name, n));
        }
        if total == 0 {
            return;
        }
        by.sort_unstable_by_key(|x| std::cmp::Reverse(x.1));
        let list: Vec<String> = by.iter().map(|(h, n)| format!("{h} x{n}")).collect();
        tracing::warn!(
            total,
            programs = by.len(),
            "pair exchanges that ran out: {total} this frame, by program hash: {} (waves of console programs on a 32-lane card that waited their bound for the other half while it was still running; their groups left the program without storing more, so that output is missing for the frame, never stale; a program that stays in this line has halves that meet a different number of times: VICTORY_WAVE_PAIR_NOT=<hash> keeps it out of the form)",
            list.join(", ")
        );
    }
}
