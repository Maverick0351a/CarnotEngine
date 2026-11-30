//! `gameinput.dll`: input devices from the host. Gamepads come from XInput
//! (host slots 0-3) and, while XInput lists none (or, with
//! `VICTORY_DUALSENSE=1`, in the slots it leaves empty), from HID
//! ([`playstation`]: DualShock 4, DualSense, DualSense Edge; [`generic`]:
//! any other HID joystick or gamepad; `stadia`: Google's Stadia controller);
//! while none is
//! connected, the keyboard drives one
//! stand-in gamepad (`FALLBACK_BUTTONS`). The keyboard is a device of its own
//! too. A poll thread turns host state into readings (a new one per change)
//! and runs device callbacks on connect and disconnect.
#![allow(non_snake_case)]
// Title code calls these through the objects, passing pointers the real API
// would trust.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::collections::VecDeque;
use std::ffi::c_void;
use std::ops::Deref;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, LazyLock, Mutex, MutexGuard, PoisonError};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use victory_core::pad::{PadControl, fallback_key};

use super::xasync::{E_INVALIDARG, E_NOTIMPL};
use super::xgameruntime::{HRESULT, S_OK};
use crate::{HleExport, HleModule};

// PS5 pads (DualSense, DualSense Edge) read straight from HID, USB or Bluetooth (from AnyXboxX's VIctory copy);
// PS4 pads (DualShock 4) and rumble from FrancescoGelosoEterea/VIscosity (d8db7a0).
#[cfg(any(windows, test))]
mod playstation;
// Any other HID pad (no-name USB pads and the like), after VIscosity (d8db7a0).
#[cfg(any(windows, test))]
mod generic;

/// `victory pads`: the pads XInput lists, then what each generic HID pad
/// sends for `seconds` (its button numbers, for `VICTORY_PAD_BUTTONS`).
#[cfg(windows)]
pub fn monitor_pads(seconds: u64) {
    use windows_sys::Win32::UI::Input::XboxController::{XINPUT_STATE, XInputGetState};
    let xinput: Vec<String> = (0..PADS as u32)
        .filter(|&slot| {
            let mut state = XINPUT_STATE::default();
            // SAFETY: room for the state.
            unsafe { XInputGetState(slot, &mut state) == 0 }
        })
        .map(|slot| slot.to_string())
        .collect();
    if xinput.is_empty() {
        println!("XInput pads: none.");
    } else {
        println!("XInput pads (read first) in slots {}.", xinput.join(", "));
    }
    if !generic::enabled() {
        println!("Generic HID pads: off (VICTORY_GENERIC_PADS=0).");
        return;
    }
    generic::monitor(seconds);
}
// Stadia controllers read straight from HID (Bluetooth or USB).
#[cfg(windows)]
mod stadia;

#[cfg(any(windows, test))]
mod menu_pad;

/// Stops the motors of the PlayStation pads read over HID, before the
/// process ends (XInput pads stop by themselves when it does).
pub(crate) fn stop_rumble() {
    #[cfg(windows)]
    if playstation::stop_rumble() {
        // Their readers send it with their next report.
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// The documented errors.
pub const DEVICE_DISCONNECTED: HRESULT = 0x838A_0001_u32 as i32;
pub const DEVICE_NOT_FOUND: HRESULT = 0x838A_0002_u32 as i32;
pub const READING_NOT_FOUND: HRESULT = 0x838A_0003_u32 as i32;
pub const REFERENCE_TOO_OLD: HRESULT = 0x838A_0004_u32 as i32;
const E_NOINTERFACE: HRESULT = 0x8000_4002_u32 as i32;

/// Input kinds (bits) our devices have.
const KEYBOARD_KIND: u32 = 0x10;
const MOUSE_KIND: u32 = 0x20;
const GAMEPAD_KIND: u32 = 0x4_0000;
/// Device status of a connected device: connected, input enabled.
const STATUS_CONNECTED: u32 = 0x3;
const ASYNC_ENUMERATION: u32 = 1;

/// Gamepad buttons; the title maps each bit to one of its pad buttons.
const MENU: u32 = 0x1;
const VIEW: u32 = 0x2;
const A: u32 = 0x4;
const B: u32 = 0x8;
const X: u32 = 0x10;
const Y: u32 = 0x20;
const UP: u32 = 0x40;
const DOWN: u32 = 0x80;
const LEFT: u32 = 0x100;
const RIGHT: u32 = 0x200;
const LEFT_SHOULDER: u32 = 0x400;
const RIGHT_SHOULDER: u32 = 0x800;
const LEFT_STICK: u32 = 0x1000;
const RIGHT_STICK: u32 = 0x2000;

#[cfg(windows)]
#[path = "mnk.rs"]
pub(super) mod mnk;

/// Devices: host pad slots, the keyboard's stand-in pad, the keyboard, and the mouse.
const PADS: usize = 4;
const FALLBACK: usize = PADS;
const KEYBOARD: usize = PADS + 1;
const MOUSE: usize = PADS + 2;
const DEVICES: usize = PADS + 3;

/// Readings kept per device for next/previous lookups.
const HISTORY: usize = 256;
const POLL: Duration = Duration::from_millis(8);

/// The keyboard's stand-in gamepad (key, button); README lists it.
/// Sticks: W/A/S/D left, I/J/K/L right; triggers Z and C. The letters are
/// where a US keyboard has them ([`pad_key`]): the same keys under the
/// fingers on every layout (Z/Q/S/D on AZERTY).
/// Extra shooter bindings append Space (A), R (B), LShift/RShift (L3), LCtrl/RCtrl (R3).
const FALLBACK_BUTTONS: [(u8, u32); 20] = [
    (fallback_key(PadControl::Menu), MENU),
    (fallback_key(PadControl::View), VIEW),
    (fallback_key(PadControl::A), A),
    (fallback_key(PadControl::B), B),
    (fallback_key(PadControl::X), X),
    (fallback_key(PadControl::Y), Y),
    (fallback_key(PadControl::Up), UP),
    (fallback_key(PadControl::Down), DOWN),
    (fallback_key(PadControl::Left), LEFT),
    (fallback_key(PadControl::Right), RIGHT),
    (fallback_key(PadControl::LeftShoulder), LEFT_SHOULDER),
    (fallback_key(PadControl::RightShoulder), RIGHT_SHOULDER),
    (fallback_key(PadControl::LeftStick), LEFT_STICK),
    (fallback_key(PadControl::RightStick), RIGHT_STICK),
    (0x20, A),           // Space
    (b'R', B),           // Reload / Back
    (0xA0, LEFT_STICK),  // LShift
    (0xA1, LEFT_STICK),  // RShift
    (0xA2, RIGHT_STICK), // LCtrl
    (0xA3, RIGHT_STICK), // RCtrl
];

/// Where the stand-in pad's letters are on the keyboard: scan code (set 1)
/// and the letter a US layout prints there.
const LETTER_POSITIONS: [(u32, u8); 17] = [
    (0x10, b'Q'),
    (0x11, b'W'),
    (0x12, b'E'),
    (0x13, b'R'),
    (0x15, b'Y'),
    (0x17, b'I'),
    (0x1E, b'A'),
    (0x1F, b'S'),
    (0x20, b'D'),
    (0x21, b'F'),
    (0x23, b'H'),
    (0x24, b'J'),
    (0x25, b'K'),
    (0x26, b'L'),
    (0x2C, b'Z'),
    (0x2D, b'X'),
    (0x2E, b'C'),
];

/// The scan code of the stand-in pad's letter `vk` on a US layout.
fn letter_position(vk: u8) -> Option<u32> {
    LETTER_POSITIONS.iter().find(|(_, letter)| *letter == vk).map(|&(scan, _)| scan)
}

/// Which of the stand-in pad's keys `key` is. A letter key counts by where
/// it is, not by what the layout prints on it: with the virtual key, an
/// AZERTY keyboard had forward on the key marked W, in the bottom row. Other
/// keys (Esc, Enter, the arrows) are the same key on every layout. 0: a
/// letter key in none of the pad's places.
fn pad_key(key: &KeyState) -> u8 {
    match LETTER_POSITIONS.iter().find(|(scan, _)| *scan == key.scan_code) {
        Some(&(_, letter)) => letter,
        None if key.virtual_key.is_ascii_uppercase() => 0,
        None => key.virtual_key,
    }
}

/// A gamepad reading: triggers 0 to 1, sticks -1 to 1 (up positive).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct PadState {
    buttons: u32,
    left_trigger: f32,
    right_trigger: f32,
    left_x: f32,
    left_y: f32,
    right_x: f32,
    right_y: f32,
}

/// The pads' readings written to a file, and played back from one, for test
/// runs nobody sits at: `VICTORY_INPUT_RECORD=<file>` writes every change of
/// a pad's reading with the milliseconds since the first poll;
/// `VICTORY_INPUT_REPLAY=<file>` gives the title those readings at those
/// times instead of the pads'. A line is `ms slot -` (no pad) or
/// `ms slot buttons lt rt lx ly rx ry`, all in hex (the floats' bits). In a
/// replayed file a line `wait` holds the readings until the file
/// `<file>.go` exists; the times after it count from that moment.
mod padtape {
    use super::{PADS, PadState};
    use std::io::Write;
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;

    type Pads = [Option<PadState>; PADS];

    struct Record {
        file: std::fs::File,
        last: Option<Pads>,
    }

    struct Replay {
        /// `None`: a `wait` line.
        steps: Vec<Option<(u64, usize, Option<PadState>)>>,
        at: usize,
        now: Pads,
        /// The milliseconds the times of the steps count from.
        from: u64,
        go: std::path::PathBuf,
        asked: u64,
    }

    fn start() -> Instant {
        static START: OnceLock<Instant> = OnceLock::new();
        *START.get_or_init(Instant::now)
    }

    fn line(text: &str) -> Option<(u64, usize, Option<PadState>)> {
        let mut words = text.split_whitespace();
        let ms = u64::from_str_radix(words.next()?, 16).ok()?;
        let slot = usize::from_str_radix(words.next()?, 16).ok().filter(|&s| s < PADS)?;
        let rest: Vec<u32> = words.map_while(|w| u32::from_str_radix(w, 16).ok()).collect();
        let pad = (rest.len() == 7).then(|| PadState {
            buttons: rest[0],
            left_trigger: f32::from_bits(rest[1]),
            right_trigger: f32::from_bits(rest[2]),
            left_x: f32::from_bits(rest[3]),
            left_y: f32::from_bits(rest[4]),
            right_x: f32::from_bits(rest[5]),
            right_y: f32::from_bits(rest[6]),
        });
        Some((ms, slot, pad))
    }

    pub(super) fn apply(pads: &mut Pads) {
        static REPLAY: OnceLock<Option<Mutex<Replay>>> = OnceLock::new();
        static RECORD: OnceLock<Option<Mutex<Record>>> = OnceLock::new();
        let ms = start().elapsed().as_millis() as u64;
        let replay = REPLAY.get_or_init(|| {
            let path = std::env::var_os("VICTORY_INPUT_REPLAY").filter(|v| !v.is_empty())?;
            let text = std::fs::read_to_string(&path).ok()?;
            let steps: Vec<_> = text
                .lines()
                .filter_map(|l| if l.trim() == "wait" { Some(None) } else { line(l).map(Some) })
                .collect();
            println!("input          replayed from a file: {} steps", steps.len());
            let mut go = path.clone();
            go.push(".go");
            Some(Mutex::new(Replay { steps, at: 0, now: [None; PADS], from: 0, go: go.into(), asked: 0 }))
        });
        if let Some(replay) = replay {
            let mut r = replay.lock().unwrap_or_else(|e| e.into_inner());
            while let Some(&step) = r.steps.get(r.at) {
                match step {
                    None => {
                        // Asked four times a second at most.
                        if ms < r.asked + 250 {
                            break;
                        }
                        r.asked = ms;
                        if !r.go.exists() {
                            break;
                        }
                        r.from = ms;
                    }
                    Some((at, slot, pad)) => {
                        if at > ms - r.from {
                            break;
                        }
                        r.now[slot] = pad;
                    }
                }
                r.at += 1;
            }
            *pads = r.now;
            return;
        }
        let record = RECORD.get_or_init(|| {
            let path = std::env::var_os("VICTORY_INPUT_RECORD").filter(|v| !v.is_empty())?;
            let file = std::fs::File::create(path).ok()?;
            println!("input          recorded to a file");
            Some(Mutex::new(Record { file, last: None }))
        });
        if let Some(record) = record {
            let mut r = record.lock().unwrap_or_else(|e| e.into_inner());
            for slot in 0..PADS {
                if r.last.is_some_and(|last| last[slot] == pads[slot]) {
                    continue;
                }
                let _ = match pads[slot] {
                    None => writeln!(r.file, "{ms:x} {slot:x} -"),
                    Some(p) => writeln!(
                        r.file,
                        "{ms:x} {slot:x} {:x} {:x} {:x} {:x} {:x} {:x} {:x}",
                        p.buttons,
                        p.left_trigger.to_bits(),
                        p.right_trigger.to_bits(),
                        p.left_x.to_bits(),
                        p.left_y.to_bits(),
                        p.right_x.to_bits(),
                        p.right_y.to_bits(),
                    ),
                };
            }
            r.last = Some(*pads);
        }
    }
}

/// One key held down: scan code (0xE0xx when extended), character, key.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct KeyState {
    scan_code: u32,
    code_point: u32,
    virtual_key: u8,
    dead_key: bool,
}

const _: () = assert!(size_of::<KeyState>() == 12 && size_of::<PadState>() == 28);

/// GameInput v0: cumulative motion; scroll axes are not sampled.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct MouseState {
    buttons: u32,
    position_x: i64,
    position_y: i64,
    wheel_x: i64,
    wheel_y: i64,
}
const _: () = assert!(size_of::<MouseState>() == 40);

/// Applies one captured mouse sample. While the F1 settings menu is open,
/// motion deltas are discarded and button bits are cleared while keeping the
/// virtual mouse connected at its last position (so closing the menu causes
/// no camera jump and no disconnect/reconnect churn).
fn apply_mouse_sample(
    mouse: &mut MouseState,
    (dx, dy): (i64, i64),
    buttons: u32,
    menu_open: bool,
) -> MouseState {
    if menu_open {
        mouse.buttons = 0;
    } else {
        mouse.position_x += dx;
        mouse.position_y += dy;
        mouse.buttons = buttons;
    }
    *mouse
}

#[cfg(windows)]
use crate::mousehook::VehicleSeat;
#[cfg(not(windows))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum VehicleSeat {
    #[default]
    None,
    Driver,
    AircraftPilot,
    Passenger,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct PadOverlay {
    pad: PadState,
    lt_override: Option<f32>,
    rt_override: Option<f32>,
    seat: VehicleSeat,
}

/// Host input, or a fake in tests.
trait Source: Send {
    fn mouse(&mut self) -> Option<MouseState> { None }
    /// The pad in host slot `slot`, `None` when the slot is empty.
    fn pad(&mut self, slot: usize) -> Option<PadState>;
    /// Extra pad overlay (mouse triggers & radial wheel while captured).
    fn pad_overlay(&mut self) -> PadState {
        PadState::default()
    }
    /// Extended overlay carrying radial-wheel trigger overrides and current vehicle seat.
    fn overlay(&mut self, _pads: &[Option<PadState>; PADS], _keys: &[KeyState]) -> PadOverlay {
        PadOverlay {
            pad: self.pad_overlay(),
            ..Default::default()
        }
    }
    /// Keys held down; none while the title's window lacks focus.
    fn keys(&mut self) -> Vec<KeyState>;
    /// Motor speeds: low frequency (left), high frequency (right).
    fn rumble(&mut self, slot: usize, low: u16, high: u16);
}

fn fallback_for_seat(keys: &[KeyState], seat: VehicleSeat) -> PadState {
    // The legacy sampler recenters the cursor; raw-input aiming owns it in native mode.
    #[cfg(windows)]
    if !native_mouse_enabled() && let Some(state) = mnk::sample() {
        return state;
    }
    let on_key = |vk: u8| -> f32 {
        if keys.iter().any(|k| pad_key(k) == vk) {
            1.0
        } else {
            0.0
        }
    };
    let on = |control| on_key(fallback_key(control));
    let driving = seat == VehicleSeat::Driver;
    // With mouse and keyboard on, `bindings.ini`'s buttons count, and a key it binds
    // drives only what it binds there, not also the table's button (F was the left
    // stick's click in the table and the Y button, get in a vehicle, in the file).
    #[cfg(windows)]
    let bound = mnk::bound_buttons();
    #[cfg(not(windows))]
    let bound: Option<Vec<(u8, u32)>> = None;
    let rebound = |vk: u8| bound.as_ref().is_some_and(|b| b.iter().any(|&(key, _)| key == vk));
    let buttons = FALLBACK_BUTTONS
        .iter()
        .filter(|&&(vk, _)| {
            !(driving && matches!(vk, 0xA0..=0xA3)) && !rebound(vk) && on_key(vk) != 0.0
        })
        .fold(0, |all, (_, bit)| all | bit);
    let buttons = bound.iter().flatten().fold(buttons, |all, &(vk, bit)| {
        // A bound letter counts by its place, as the table's do ([`pad_key`]); other keys
        // by their virtual key.
        if keys.iter().any(|k| pad_key(k) == vk || k.virtual_key == vk) { all | bit } else { all }
    });
    let (left_trigger, right_trigger, left_y) = if driving {
        (
            on(PadControl::LeftTrigger).max(on(PadControl::LeftStickDown)),
            on(PadControl::RightTrigger).max(on(PadControl::LeftStickUp)),
            on_key(0xA0) - on_key(0xA2),
        )
    } else {
        (
            on(PadControl::LeftTrigger),
            on(PadControl::RightTrigger),
            on(PadControl::LeftStickUp) - on(PadControl::LeftStickDown),
        )
    };
    PadState {
        buttons,
        left_trigger,
        right_trigger,
        left_x: on(PadControl::LeftStickRight) - on(PadControl::LeftStickLeft),
        left_y,
        right_x: on(PadControl::RightStickRight) - on(PadControl::RightStickLeft),
        right_y: on(PadControl::RightStickUp) - on(PadControl::RightStickDown),
    }
}

/// Mouse look for a title that reads only the gamepad: the captured mouse's
/// motion becomes the stand-in pad's right stick, its left and right buttons
/// the right and left triggers. Needs `VICTORY_MOUSE_CAPTURE=1`.
/// `VICTORY_MOUSE_STICK=0` turns it off; `VICTORY_MOUSE_SENS` is the stick
/// per pixel moved in one poll (default 0.06), `VICTORY_MOUSE_FLOOR` the
/// least push once the mouse moves, above the title's dead zone (default
/// 0.25); `VICTORY_MOUSE_INVERT_Y=1` inverts up and down.
struct LookConfig {
    on: bool,
    sens: f32,
    floor: f32,
    invert_y: bool,
}

static LOOK: LazyLock<LookConfig> = LazyLock::new(|| {
    let num = |name: &str, default: f32| {
        std::env::var(name).ok().and_then(|v| v.trim().parse::<f32>().ok()).filter(|v| v.is_finite()).unwrap_or(default)
    };
    LookConfig {
        on: std::env::var_os("VICTORY_MOUSE_STICK").is_none_or(|v| v != "0"),
        sens: num("VICTORY_MOUSE_SENS", 0.06).max(0.0),
        floor: num("VICTORY_MOUSE_FLOOR", 0.25).clamp(0.0, 0.95),
        invert_y: std::env::var_os("VICTORY_MOUSE_INVERT_Y").is_some_and(|v| v == "1"),
    }
});

#[derive(Default)]
struct MouseLook {
    last: Option<(i64, i64)>,
    x: f32,
    y: f32,
}

impl MouseLook {
    fn pad(&mut self, mouse: Option<MouseState>, config: &LookConfig) -> PadState {
        let Some(m) = mouse.filter(|_| config.on) else {
            *self = Self::default();
            return PadState::default();
        };
        let (dx, dy) = self.last.map_or((0, 0), |(x, y)| (m.position_x - x, m.position_y - y));
        self.last = Some((m.position_x, m.position_y));
        // Polls come every 8 ms and the host's samples do not line up with
        // them: eased, a poll without motion between two with it does not
        // drop the stick to the middle.
        let ease = |held: f32, wanted: f32| held * 0.6 + wanted * 0.4;
        let up = if config.invert_y { 1.0 } else { -1.0 };
        self.x = ease(self.x, dx as f32 * config.sens);
        self.y = ease(self.y, dy as f32 * config.sens * up);
        let shape = |v: f32| {
            if v.abs() < 0.01 { 0.0 } else { v.signum() * (config.floor + (1.0 - config.floor) * v.abs().min(1.0)) }
        };
        let held = |bit: u32| if m.buttons & bit != 0 { 1.0 } else { 0.0 };
        PadState {
            right_x: shape(self.x),
            right_y: shape(self.y),
            right_trigger: held(0b01),
            left_trigger: held(0b10),
            ..Default::default()
        }
    }
}

#[cfg(test)]
fn fallback(keys: &[KeyState]) -> PadState {
    fallback_for_seat(keys, VehicleSeat::None)
}

fn apply_trigger_overrides(mut pad: PadState, lt: Option<f32>, rt: Option<f32>) -> PadState {
    if let Some(v) = lt {
        pad.left_trigger = v;
    }
    if let Some(v) = rt {
        pad.right_trigger = v;
    }
    pad
}

fn effective_base_triggers(
    one_pad: bool,
    pads: &[Option<PadState>; PADS],
    keys: &[KeyState],
    seat: VehicleSeat,
    overlay_lt: f32,
    overlay_rt: f32,
) -> (f32, f32) {
    let base = if one_pad {
        pads.iter()
            .flatten()
            .fold(fallback_for_seat(keys, seat), |a, b| merged(a, *b))
    } else if let Some(first_pad) = pads.iter().flatten().next().copied() {
        first_pad
    } else {
        fallback_for_seat(keys, seat)
    };
    (
        base.left_trigger.max(overlay_lt),
        base.right_trigger.max(overlay_rt),
    )
}

/// Two pads as one: buttons of both, and of each axis and trigger the one
/// pushed further.
fn merged(a: PadState, b: PadState) -> PadState {
    let further = |x: f32, y: f32| if y.abs() > x.abs() { y } else { x };
    PadState {
        buttons: a.buttons | b.buttons,
        left_trigger: further(a.left_trigger, b.left_trigger),
        right_trigger: further(a.right_trigger, b.right_trigger),
        left_x: further(a.left_x, b.left_x),
        left_y: further(a.left_y, b.left_y),
        right_x: further(a.right_x, b.right_x),
        right_y: further(a.right_y, b.right_y),
    }
}

/// Whether the title sees one pad that is always there, fed by the keyboard
/// and by every host pad (on by default; `VICTORY_ONE_PAD=0` shows each host
/// pad as a device of its own, and the stand-in only while there is none).
/// The title keeps to the pad it started with: with the stand-in taken away
/// when a pad was switched on, it showed its controller-disconnected screen
/// until the pad was off again. It also keeps a pad the host lists twice (its
/// own slot and a remapper's) from being two players.
fn one_pad() -> bool {
    std::env::var_os("VICTORY_ONE_PAD").is_none_or(|v| v != "0")
}

#[repr(C)]
struct Table<const N: usize>([*const (); N]);
// SAFETY: function addresses only.
unsafe impl<const N: usize> Sync for Table<N> {}

/// The input object; one per hub.
#[repr(C)]
pub struct Object {
    vtable: &'static Table<30>,
    hub: *const Hub,
}

#[repr(C)]
pub struct Device {
    vtable: &'static Table<29>,
    hub: *const Hub,
    index: usize,
    info: DeviceInfo,
}

/// What a device says about itself. The title reads `id` (+0x20); the rest
/// follows the public layout and is zero where we have nothing to say.
#[repr(C)]
#[derive(Default)]
#[allow(dead_code)] // read by title code
struct DeviceInfo {
    size: u32,
    vendor: u16,
    product: u16,
    revision: u16,
    interface: u8,
    collection: u8,
    usage: [u16; 2],
    versions: [u16; 8],
    id: [u8; 32],
    root_id: [u8; 32],
    family: i32,
    capabilities: u32,
    supported_input: u32,
    rumble_motors: u32,
    /// Counts and optional detail pointers.
    rest: [u64; 26],
}

const _: () = assert!(std::mem::offset_of!(DeviceInfo, id) == 0x20);

fn kind(index: usize) -> u32 {
    if index == MOUSE { return MOUSE_KIND; }
    if index == KEYBOARD {
        KEYBOARD_KIND
    } else {
        GAMEPAD_KIND
    }
}

/// Whether `id` is one of our devices' (`APP_LOCAL_DEVICE_ID`), for
/// `XUserFindForDevice`.
pub(crate) fn is_device_id(id: &[u8; 32]) -> bool {
    (0..DEVICES).any(|i| Device::new(i).info.id == *id)
}

/// A device id of ours, for other modules' tests.
#[cfg(test)]
pub(crate) fn a_device_id() -> [u8; 32] {
    Device::new(0).info.id
}

impl Device {
    fn new(index: usize) -> Device {
        let mut id = [0; 32];
        id[..7].copy_from_slice(b"victory");
        id[31] = index as u8 + 1;
        let info = DeviceInfo {
            size: size_of::<DeviceInfo>() as u32,
            id,
            root_id: id,
            supported_input: kind(index),
            // Low and high frequency.
            rumble_motors: if index <= FALLBACK { 0x3 } else { 0 },
            ..Default::default()
        };
        Device {
            vtable: &DEVICE,
            hub: std::ptr::null(),
            index,
            info,
        }
    }

    fn hub(&self) -> &'static Hub {
        // SAFETY: set by `Hub::new`; hubs are never freed.
        unsafe { &*self.hub }
    }
}

#[derive(PartialEq)]
enum Value {
    Mouse(MouseState),
    Pad(PadState),
    Keys(Vec<KeyState>),
}

#[repr(C)]
pub struct Reading {
    vtable: &'static Table<33>,
    refs: AtomicU32,
    device: *const Device,
    sequence: u64,
    timestamp: u64,
    value: Value,
}

impl Reading {
    fn kind(&self) -> u32 {
        match self.value {
            Value::Mouse(_) => MOUSE_KIND,
            Value::Pad(_) => GAMEPAD_KIND,
            Value::Keys(_) => KEYBOARD_KIND,
        }
    }
}

/// A counted reference to a reading.
struct Ref(NonNull<Reading>);

impl Ref {
    fn new(reading: Reading) -> Ref {
        Ref(NonNull::from(Box::leak(Box::new(reading))))
    }

    /// Another reference, for the title.
    fn share(&self) -> *const Reading {
        reading_add_ref(self.0.as_ptr());
        self.0.as_ptr()
    }
}

impl Deref for Ref {
    type Target = Reading;
    fn deref(&self) -> &Reading {
        // SAFETY: we hold a reference, so it is alive.
        unsafe { self.0.as_ref() }
    }
}

impl Drop for Ref {
    fn drop(&mut self) {
        reading_release(self.0.as_ptr());
    }
}

type DeviceCallback = extern "system" fn(u64, *mut c_void, *const Device, u64, u32, u32);

#[derive(Clone, Copy)]
struct Registration {
    token: u64,
    /// One device's address, or 0 for any.
    device: usize,
    kind: u32,
    status: u32,
    context: usize,
    callback: DeviceCallback,
}

impl Registration {
    fn matches(&self, devices: &[Device; DEVICES], index: usize) -> bool {
        kind(index) & self.kind != 0
            && (self.device == 0 || self.device == &devices[index] as *const Device as usize)
    }

    fn event(&self, device: usize, timestamp: u64, current: u32, previous: u32) -> Event {
        Event {
            registration: *self,
            device,
            timestamp,
            current,
            previous,
        }
    }
}

struct Event {
    registration: Registration,
    device: usize,
    timestamp: u64,
    current: u32,
    previous: u32,
}

#[derive(Default)]
struct Slot {
    connected: bool,
    sequence: u64,
    history: VecDeque<Ref>,
}

struct State {
    slots: [Slot; DEVICES],
    callbacks: Vec<Registration>,
    /// Asynchronous enumerations, delivered by the next poll.
    pending: Vec<Event>,
    /// Device callbacks running now: token and thread.
    running: Vec<(u64, ThreadId)>,
    look: MouseLook,
    /// Host pads that have shown input. Some wireless receivers answer for a
    /// pad that is switched off with a success and an all-zero state: that is
    /// not a device the title can use, and counting it as one would take the
    /// keyboard's stand-in pad away.
    shown_input: [bool; PADS],
}

pub struct Hub {
    object: Object,
    devices: [Device; DEVICES],
    /// Apart from the state: XInput can be slow, and the title reads
    /// readings every frame.
    source: Mutex<Box<dyn Source>>,
    /// The title sees one pad ([`one_pad`]).
    one_pad: bool,
    state: Mutex<State>,
    /// A device callback returned.
    returned: Condvar,
}

fn lock<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// SAFETY: the back pointers are set before the hub is shared and never
// change; what changes sits behind the mutex or is atomic.
unsafe impl Send for Hub {}
// SAFETY: as above.
unsafe impl Sync for Hub {}

static START: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Microseconds, the clock of every timestamp we hand out.
fn now() -> u64 {
    START.elapsed().as_micros() as u64
}

/// Monotonic microsecond clock shared with native input hooks.
pub fn monotonic_us() -> u64 {
    now()
}

impl Hub {
    fn new(source: Box<dyn Source>, one_pad: bool) -> &'static Hub {
        let hub = Box::into_raw(Box::new(Hub {
            object: Object {
                vtable: &INPUT,
                hub: std::ptr::null(),
            },
            devices: std::array::from_fn(Device::new),
            source: Mutex::new(source),
            one_pad,
            state: Mutex::new(State {
                slots: Default::default(),
                callbacks: Vec::new(),
                pending: Vec::new(),
                running: Vec::new(),
                look: MouseLook::default(),
                shown_input: [false; PADS],
            }),
            returned: Condvar::new(),
        }));
        // SAFETY: just allocated and never freed; nothing else sees it yet.
        unsafe {
            (*hub).object.hub = hub;
            for device in &mut (*hub).devices {
                device.hub = hub;
            }
            &*hub
        }
    }

    /// A hub over the host's input, polled from now on.
    fn start(source: Box<dyn Source>) -> &'static Hub {
        let hub = Hub::new(source, one_pad());
        hub.poll();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(POLL);
                hub.poll();
            }
        });
        hub
    }

    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// Reads the host once; device callbacks run on the calling thread.
    fn poll(&self) {
        let (pads, keys, mouse, overlay) = {
            let mut source = lock(&self.source);
            let mut pads: [_; PADS] = std::array::from_fn(|slot| source.pad(slot));
            padtape::apply(&mut pads);
            let keys = source.keys();
            let mouse = source.mouse();
            let overlay = source.overlay(&pads, &keys);
            (pads, keys, mouse, overlay)
        };
        let routing = InputRouting {
            one_pad: self.one_pad,
            pads_only: pads_only(),
            menu_open: victory_gpu::SETTINGS_MENU_OPEN.load(Ordering::Relaxed),
        };
        let events = self
            .state()
            .poll(&self.devices, routing, pads, keys, mouse, overlay);
        self.deliver(events);
    }

    /// Runs callbacks, never under our lock: they call back into us. One
    /// unregistered since the event was taken does not run, and
    /// `UnregisterCallback` waits for one that runs.
    fn deliver(&self, events: Vec<Event>) {
        let me = std::thread::current().id();
        for e in events {
            let r = e.registration;
            {
                let mut state = self.state();
                if !state.callbacks.iter().any(|c| c.token == r.token) {
                    continue;
                }
                state.running.push((r.token, me));
            }
            (r.callback)(
                r.token,
                r.context as *mut c_void,
                &self.devices[e.device],
                e.timestamp,
                e.current,
                e.previous,
            );
            let mut state = self.state();
            if let Some(i) = state.running.iter().position(|&x| x == (r.token, me)) {
                state.running.swap_remove(i);
            }
            self.returned.notify_all();
        }
    }

    fn index(&self, device: *const Device) -> Option<usize> {
        self.devices.iter().position(|d| std::ptr::eq(d, device))
    }
}

struct InputRouting {
    one_pad: bool,
    pads_only: bool,
    menu_open: bool,
}

impl State {
    fn poll(
        &mut self,
        devices: &[Device; DEVICES],
        routing: InputRouting,
        pads: [Option<PadState>; PADS],
        keys: Vec<KeyState>,
        mouse: Option<MouseState>,
        overlay: PadOverlay,
    ) -> Vec<Event> {
        let now = now();
        let mut events = std::mem::take(&mut self.pending);
        // Captured mouse motion can drive the stand-in gamepad while GameInput exposes only
        // controller devices. A missing capture or an open menu resets the look.
        let look = self.look.pad(mouse.filter(|_| !routing.menu_open), &LOOK);
        let visible_mouse = mouse.filter(|_| !routing.pads_only);
        self.update(devices, MOUSE, visible_mouse.map(Value::Mouse), now, &mut events);
        // One source only: the keys' stand-in pad and that source merged.
        let base_fallback = fallback_for_seat(&keys, overlay.seat);
        if routing.one_pad {
            let pad = pads
                .into_iter()
                .flatten()
                .fold(merged(merged(base_fallback, look), overlay.pad), merged);
            let pad = apply_trigger_overrides(pad, overlay.lt_override, overlay.rt_override);
            self.update(devices, FALLBACK, Some(Value::Pad(pad)), now, &mut events);
            self.update(devices, KEYBOARD, (!routing.pads_only).then_some(Value::Keys(keys)), now, &mut events);
            return events;
        }
        // Counted over the pads actually shown below: an all-zero pad is no
        // device, and must not keep the keyboard's stand-in pad away.
        let mut any_pad = false;
        let mut first_merged = false;
        for (slot, pad) in pads.into_iter().enumerate() {
            // A pad that has never shown input is not a device: it neither
            // takes the keyboard's stand-in pad away nor shows up as a
            // connected device the title could wait on.
            let pad = match pad {
                Some(pad) => {
                    if pad != PadState::default() {
                        self.shown_input[slot] = true;
                    }
                    self.shown_input[slot].then_some(pad)
                }
                None => {
                    self.shown_input[slot] = false;
                    None
                }
            };
            any_pad |= pad.is_some();
            let pad = pad.map(|p| {
                if !first_merged {
                    first_merged = true;
                    apply_trigger_overrides(
                        merged(p, overlay.pad),
                        overlay.lt_override,
                        overlay.rt_override,
                    )
                } else {
                    p
                }
            });
            self.update(devices, slot, pad.map(Value::Pad), now, &mut events);
        }
        let fallback = (!any_pad).then(|| {
            Value::Pad(apply_trigger_overrides(
                merged(merged(base_fallback, look), overlay.pad),
                overlay.lt_override,
                overlay.rt_override,
            ))
        });
        self.update(devices, FALLBACK, fallback, now, &mut events);
        self.update(devices, KEYBOARD, (!routing.pads_only).then_some(Value::Keys(keys)), now, &mut events);
        events
    }

    /// Records a device's state: a reading when it changed, callbacks when
    /// the device came or went.
    fn update(
        &mut self,
        devices: &[Device; DEVICES],
        index: usize,
        value: Option<Value>,
        now: u64,
        events: &mut Vec<Event>,
    ) {
        let slot = &mut self.slots[index];
        let was = slot.connected;
        slot.connected = value.is_some();
        if let Some(value) = value
            && (!was || slot.history.back().is_none_or(|r| r.value != value))
        {
            slot.sequence += 1;
            if slot.history.len() == HISTORY {
                slot.history.pop_front();
            }
            slot.history.push_back(Ref::new(Reading {
                vtable: &READING,
                refs: AtomicU32::new(1),
                device: &devices[index],
                sequence: slot.sequence,
                timestamp: now,
                value,
            }));
        }
        if was != slot.connected {
            tracing::info!(device = index, connected = !was, "input device");
            let (current, previous) = if was {
                (0, STATUS_CONNECTED)
            } else {
                (STATUS_CONNECTED, 0)
            };
            events.extend(
                self.callbacks
                    .iter()
                    .filter(|r| r.matches(devices, index) && r.status & STATUS_CONNECTED != 0)
                    .map(|r| r.event(index, now, current, previous)),
            );
        }
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Controls {
    Auto,
    Keyboard,
    Gamepad,
    DualSense,
}

#[cfg(windows)]
pub(super) fn controls() -> Controls {
    static MODE: LazyLock<Controls> = LazyLock::new(|| match std::env::var("VICTORY_CONTROLS").as_deref() {
        Ok("keyboard") => Controls::Keyboard,
        Ok("gamepad") => Controls::Gamepad,
        Ok("dualsense") => Controls::DualSense,
        _ => Controls::Auto,
    });
    *MODE
}

/// Whether the title sees pads only, with no keyboard nor mouse device, so it shows its
/// controller prompts from the start. True unless MOUSE AND KEYBOARD is on in F1
/// (`VICTORY_MNK=1`) or CONTROLS is KEYBOARD; GAMEPAD and DUALSENSE are pads only always.
#[cfg(windows)]
pub(crate) fn pads_only() -> bool {
    // The device tests feed keys and a mouse whatever the switches say.
    !cfg!(test) && pads_only_for(controls(), mnk_on())
}

/// [`pads_only`] for a CONTROLS mode and MOUSE AND KEYBOARD.
#[cfg(windows)]
fn pads_only_for(controls: Controls, mnk: bool) -> bool {
    match controls {
        Controls::Gamepad | Controls::DualSense => true,
        Controls::Keyboard => false,
        Controls::Auto => !mnk,
    }
}

/// Whether the active input path uses the keys pictured by the stock prompt renderer.
#[cfg(windows)]
pub fn uses_stock_key_prompts() -> bool {
    stock_key_prompts_for(
        controls(), mnk_on(), native_mouse_enabled(),
        std::env::var_os("VICTORY_MNK_BINDINGS").is_some(),
    )
}

#[cfg(windows)]
fn stock_key_prompts_for(mode: Controls, mnk: bool, native_mouse: bool, bindings_set: bool) -> bool {
    // The launcher also supplies bindings.ini in native mouse mode. Only the legacy
    // sampler consumes that profile in fallback_for_seat; the native path uses fallback_key.
    !pads_only_for(mode, mnk) && (native_mouse || !bindings_set)
}

/// MOUSE AND KEYBOARD in F1 (`VICTORY_MNK=1`).
#[cfg(windows)]
fn mnk_on() -> bool {
    static ON: LazyLock<bool> = LazyLock::new(|| std::env::var_os("VICTORY_MNK").is_some_and(|v| v == "1"));
    *ON
}
#[cfg(not(windows))]
pub(crate) fn pads_only() -> bool {
    false
}

/// Whether the title's prompts are to show keys: MOUSE AND KEYBOARD on in F1 or CONTROLS
/// KEYBOARD, the opposite of [`pads_only`]. GAMEPAD and DUALSENSE never.
#[cfg(windows)]
pub fn key_prompts() -> bool {
    !pads_only_for(controls(), mnk_on())
}
#[cfg(not(windows))]
pub fn key_prompts() -> bool {
    false
}

/// The keys MOUSE AND KEYBOARD binds to each gamepad control (`bindings.ini`), for the
/// keyboard prompts; `None` while it is off or its file does not read.
#[cfg(windows)]
pub fn prompt_keys() -> Option<Vec<(victory_core::pad::PadControl, Vec<u8>)>> {
    mnk::prompt_keys()
}
#[cfg(not(windows))]
pub fn prompt_keys() -> Option<Vec<(victory_core::pad::PadControl, Vec<u8>)>> {
    None
}

#[cfg(windows)]
fn host() -> Box<dyn Source> {
    Box::new(host::Host::default())
}

#[cfg(not(windows))]
fn host() -> Box<dyn Source> {
    struct Nothing;
    impl Source for Nothing {
        fn pad(&mut self, _: usize) -> Option<PadState> {
            None
        }
        fn keys(&mut self) -> Vec<KeyState> {
            Vec::new()
        }
        fn rumble(&mut self, _: usize, _: u16, _: u16) {}
    }
    Box::new(Nothing)
}

static HUB: LazyLock<&'static Hub> = LazyLock::new(|| Hub::start(host()));

type This = *const Object;
type Out = *mut *const c_void;

/// The DLL's only export (ordinal 1): the input object, static and shared.
pub extern "system" fn GameInputCreate(out: *mut This) -> HRESULT {
    tracing::info!("GameInputCreate");
    if out.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: checked non-null; the title passes room for a pointer.
    unsafe { out.write(&HUB.object) };
    S_OK
}

fn hub(this: This) -> &'static Hub {
    // SAFETY: `this` is a hub's object; hubs are never freed.
    unsafe { &*(*this).hub }
}

/// Clears a COM out pointer and returns `hr`.
fn fail(out: Out, hr: HRESULT) -> HRESULT {
    if !out.is_null() {
        // SAFETY: checked non-null; the title passes room for a pointer.
        unsafe { out.write(std::ptr::null()) };
    }
    hr
}

/// Gives the title a reference to `reading`, or fails as with none.
fn hand(out: Out, reading: Option<&Ref>) -> HRESULT {
    match reading {
        _ if out.is_null() => E_INVALIDARG,
        Some(reading) => {
            // SAFETY: checked non-null; the title passes room for a pointer.
            unsafe { out.write(reading.share().cast()) };
            S_OK
        }
        None => fail(out, READING_NOT_FOUND),
    }
}

extern "system" fn no_interface(_: *const c_void, _iid: *const c_void, out: Out) -> HRESULT {
    tracing::warn!("input QueryInterface not implemented");
    fail(out, E_NOINTERFACE)
}
/// The input object and devices live as long as the process.
extern "system" fn add_ref(_: *const c_void) -> u32 {
    1
}

extern "system" fn timestamp(_: This) -> u64 {
    now()
}

extern "system" fn current_reading(
    this: This,
    kind: u32,
    device: *const Device,
    out: Out,
) -> HRESULT {
    let hub = hub(this);
    let state = hub.state();
    let newest = |i: usize| {
        state.slots[i]
            .history
            .back()
            .filter(|r| r.kind() & kind != 0)
    };
    let found = if device.is_null() {
        (0..DEVICES)
            .filter(|&i| state.slots[i].connected)
            .filter_map(newest)
            .max_by_key(|r| r.timestamp)
    } else {
        match hub.index(device) {
            None => return fail(out, E_INVALIDARG),
            Some(i) if !state.slots[i].connected => return fail(out, DEVICE_DISCONNECTED),
            Some(i) => newest(i),
        }
    };
    tracing::trace!(
        kind = format_args!("{kind:#x}"),
        device = ?hub.index(device),
        sequence = found.map(|r| r.sequence),
        "current reading"
    );
    hand(out, found)
}

/// The reading after (`forward`) or before `reference` on its device.
fn relative(
    this: This,
    reference: *const Reading,
    kind: u32,
    device: *const Device,
    out: Out,
    forward: bool,
) -> HRESULT {
    if reference.is_null() {
        return fail(out, E_INVALIDARG);
    }
    let hub = hub(this);
    // SAFETY: a reading we handed out and the title still holds.
    let reference = unsafe { &*reference };
    // shortcut: with no device given only the reference's device is walked,
    // not every device's readings in time order; the title walks
    // only keyboard readings (one device) and the current pad's previous one.
    let Some(index) = hub.index(reference.device) else {
        return fail(out, E_INVALIDARG);
    };
    if !device.is_null() && !std::ptr::eq(device, reference.device) {
        return fail(out, E_INVALIDARG);
    }
    let state = hub.state();
    let history = &state.slots[index].history;
    if history
        .front()
        .is_none_or(|oldest| reference.sequence < oldest.sequence)
    {
        return fail(out, REFERENCE_TOO_OLD);
    }
    let wanted = |r: &&Ref| r.kind() & kind != 0;
    let found = if forward {
        history
            .iter()
            .filter(|r| r.sequence > reference.sequence)
            .find(wanted)
    } else {
        history
            .iter()
            .rev()
            .filter(|r| r.sequence < reference.sequence)
            .find(wanted)
    };
    hand(out, found)
}
extern "system" fn next_reading(
    this: This,
    reference: *const Reading,
    kind: u32,
    device: *const Device,
    out: Out,
) -> HRESULT {
    relative(this, reference, kind, device, out, true)
}
extern "system" fn previous_reading(
    this: This,
    reference: *const Reading,
    kind: u32,
    device: *const Device,
    out: Out,
) -> HRESULT {
    relative(this, reference, kind, device, out, false)
}
/// The device's reading at `time`, among those still kept.
extern "system" fn temporal_reading(
    this: This,
    time: u64,
    device: *const Device,
    out: Out,
) -> HRESULT {
    let hub = hub(this);
    let Some(index) = hub.index(device) else {
        return fail(out, E_INVALIDARG);
    };
    let state = hub.state();
    let history = &state.slots[index].history;
    hand(out, history.iter().rev().find(|r| r.timestamp <= time))
}

static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

fn token(out: *mut u64) -> HRESULT {
    if !out.is_null() {
        // SAFETY: checked non-null.
        unsafe { out.write(NEXT_TOKEN.fetch_add(1, Ordering::Relaxed)) };
    }
    S_OK
}

/// Reading callbacks are not implemented here, and the title polls instead of
/// registering one. The platform refuses the registration too (measured on
/// the host's GameInput.dll: E_NOTIMPL with the token cleared), so a title
/// that checks the HRESULT falls back to polling instead of waiting for
/// callbacks this runtime would never call.
extern "system" fn register_reading(
    _: This,
    _device: *const c_void,
    _kind: u32,
    _threshold: f32,
    _context: *mut c_void,
    _callback: *const c_void,
    out: *mut u64,
) -> HRESULT {
    if !out.is_null() {
        // SAFETY: checked non-null.
        unsafe { out.write(0) };
    }
    E_NOTIMPL
}

/// Device callbacks run on our poll thread when a device comes or goes.
/// Enumeration reports the devices already there: blocking on the caller's
/// thread before we return (the title registers holding a lock its callback
/// takes again), asynchronous on the next poll.
extern "system" fn register_device(
    this: This,
    device: *const Device,
    kind: u32,
    status: u32,
    enumeration: u32,
    context: *mut c_void,
    callback: Option<DeviceCallback>,
    out: *mut u64,
) -> HRESULT {
    let Some(callback) = callback else {
        return E_INVALIDARG;
    };
    let hub = hub(this);
    let registration = Registration {
        token: NEXT_TOKEN.fetch_add(1, Ordering::Relaxed),
        device: device as usize,
        kind,
        status,
        context: context as usize,
        callback,
    };
    let mut found = Vec::new();
    {
        let mut state = hub.state();
        if enumeration != 0 && status & STATUS_CONNECTED != 0 {
            let now = now();
            found = (0..DEVICES)
                .filter(|&i| state.slots[i].connected && registration.matches(&hub.devices, i))
                .map(|i| registration.event(i, now, STATUS_CONNECTED, 0))
                .collect();
        }
        tracing::info!(
            kind = format_args!("{kind:#x}"),
            enumeration,
            devices = found.len(),
            "input device callback"
        );
        state.callbacks.push(registration);
        if enumeration == ASYNC_ENUMERATION {
            state.pending.append(&mut found);
        }
    }
    if !out.is_null() {
        // SAFETY: checked non-null.
        unsafe { out.write(registration.token) };
    }
    hub.deliver(found);
    S_OK
}
/// The system button callback (guide, share and the like): a registration and
/// its token; no callback ever runs. Its button filter comes between the
/// device and the context (six arguments), so it cannot share the
/// keyboard-layout handler below.
extern "system" fn register_button(
    _: This,
    _device: *const c_void,
    _button: u32,
    _context: *mut c_void,
    _callback: *const c_void,
    out: *mut u64,
) -> HRESULT {
    token(out)
}

/// Keyboard layout callbacks: a registration and its token; the layout never
/// changes here.
extern "system" fn register_layout(
    _: This,
    _device: *const c_void,
    _context: *mut c_void,
    _callback: *const c_void,
    out: *mut u64,
) -> HRESULT {
    token(out)
}

fn forget(this: This, token: u64) {
    let mut state = hub(this).state();
    state.callbacks.retain(|r| r.token != token);
    state.pending.retain(|e| e.registration.token != token);
}
extern "system" fn stop_callback(this: This, token: u64) {
    forget(this, token);
}
/// Stops the callback, then waits up to `timeout` µs for a call of it that
/// is running; false on time-out, or from inside that callback (it cannot
/// wait for itself), as documented. Either way it is never called again.
extern "system" fn unregister_callback(this: This, token: u64, timeout: u64) -> bool {
    forget(this, token);
    let hub = hub(this);
    let me = std::thread::current().id();
    let deadline = Instant::now().checked_add(Duration::from_micros(timeout));
    let mut state = hub.state();
    loop {
        let running = state.running.iter().filter(|r| r.0 == token);
        if running.clone().any(|r| r.1 == me) {
            return false;
        }
        if running.count() == 0 {
            return true;
        }
        state = match deadline {
            None => hub.returned.wait(state).unwrap_or_else(PoisonError::into_inner),
            Some(deadline) => {
                let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                    return false;
                };
                let waited = hub.returned.wait_timeout(state, left);
                waited.unwrap_or_else(PoisonError::into_inner).0
            }
        };
    }
}

/// Dispatcher and aggregate device: no title of ours asks for them.
extern "system" fn create_dispatcher(_: This, out: Out) -> HRESULT {
    tracing::warn!("input dispatcher not implemented");
    fail(out, E_NOTIMPL)
}
extern "system" fn create_aggregate(_: This, _kind: u32, out: Out) -> HRESULT {
    tracing::warn!("aggregate input device not implemented");
    fail(out, E_NOTIMPL)
}
extern "system" fn find_by_id(this: This, id: *const [u8; 32], out: Out) -> HRESULT {
    if id.is_null() || out.is_null() {
        return fail(out, E_INVALIDARG);
    }
    // SAFETY: checked non-null; the title passes a device id.
    let id = unsafe { &*id };
    match hub(this).devices.iter().find(|d| d.info.id == *id
        && (d.index != MOUSE || hub(this).state().slots[MOUSE].connected)) {
        Some(device) => {
            // SAFETY: checked non-null.
            unsafe { out.write((device as *const Device).cast()) };
            S_OK
        }
        None => fail(out, DEVICE_NOT_FOUND),
    }
}
/// Lookup by object, platform handle or platform string: our devices have
/// none of these.
extern "system" fn find_device(_: This, _value: *const c_void, out: Out) -> HRESULT {
    fail(out, DEVICE_NOT_FOUND)
}
extern "system" fn enable_oem_device(
    _: This,
    _vendor: u16,
    _product: u16,
    _interface: u8,
    _collection: u8,
) -> HRESULT {
    S_OK
}
extern "system" fn set_focus_policy(_: This, _policy: u32) {}

static INPUT: Table<30> = Table([
    no_interface as *const (),        // 0x00
    add_ref as *const (),             // 0x08 AddRef
    add_ref as *const (),             // 0x10 Release
    timestamp as *const (),           // 0x18
    current_reading as *const (),     // 0x20
    next_reading as *const (),        // 0x28
    previous_reading as *const (),    // 0x30
    temporal_reading as *const (),    // 0x38
    register_reading as *const (),    // 0x40
    register_device as *const (),     // 0x48
    register_button as *const (),     // 0x50 guide button
    register_layout as *const (),     // 0x58 keyboard layout
    stop_callback as *const (),       // 0x60
    unregister_callback as *const (), // 0x68
    create_dispatcher as *const (),   // 0x70
    create_aggregate as *const (),    // 0x78
    find_by_id as *const (),          // 0x80
    find_device as *const (),         // 0x88 by object
    find_device as *const (),         // 0x90 by platform handle
    find_device as *const (),         // 0x98 by platform string
    enable_oem_device as *const (),   // 0xa0
    set_focus_policy as *const (),    // 0xa8
    beyond_input::<0xb0> as *const (),
    beyond_input::<0xb8> as *const (),
    beyond_input::<0xc0> as *const (),
    beyond_input::<0xc8> as *const (),
    beyond_input::<0xd0> as *const (),
    beyond_input::<0xd8> as *const (),
    beyond_input::<0xe0> as *const (),
    beyond_input::<0xe8> as *const (),
]);

extern "system" fn device_info(this: *const Device) -> *const DeviceInfo {
    // SAFETY: one of our devices.
    unsafe { &(*this).info }
}
extern "system" fn device_status(this: *const Device) -> u32 {
    // SAFETY: one of our devices.
    let device = unsafe { &*this };
    if device.hub().state().slots[device.index].connected {
        STATUS_CONNECTED
    } else {
        0
    }
}
// shortcut: trigger motors are dropped (XInput has none). The host API that
// drives them without a redistributable is Windows.Gaming.Input (WinRT
// `Gamepad.Vibration`), which needs WinRT bindings this crate lacks outside
// diagnostics builds; the title sends trigger levels in slot 0x50.
/// `GameInputBatteryState`: four rates and capacities, then the status.
#[repr(C)]
struct BatteryState {
    charge_rate: f32,
    max_charge_rate: f32,
    remaining_capacity: f32,
    full_charge_capacity: f32,
    status: i32,
}

/// `GetBatteryState`: XInput does not say, so the status is
/// `GameInputBatteryUnknown` with no figures.
extern "system" fn battery_state(_: *const Device, out: *mut BatteryState) {
    const UNKNOWN: i32 = -1;
    if !out.is_null() {
        // SAFETY: the title passes room for the structure.
        unsafe {
            out.write(BatteryState {
                charge_rate: 0.0,
                max_charge_rate: 0.0,
                remaining_capacity: 0.0,
                full_charge_capacity: 0.0,
                status: UNKNOWN,
            });
        }
    }
}

/// `IsForceFeedbackMotorPoweredOn`: no force-feedback motors are reported.
extern "system" fn motor_powered_on(_: *const Device, _motor: u32) -> bool {
    false
}

/// `AcquireExclusiveRawDeviceAccess`: raw device access is not offered.
extern "system" fn exclusive_raw_access(_: *const Device, _timeout_us: u64) -> bool {
    false
}

extern "system" fn set_rumble(this: *const Device, params: *const [f32; 4]) {
    // SAFETY: one of our devices.
    let device = unsafe { &*this };
    let one_pad = device.hub().one_pad;
    if device.index >= PADS && !(one_pad && device.index == FALLBACK) {
        return;
    }
    let [low, high, ..] = if params.is_null() {
        [0.0; 4]
    } else {
        // SAFETY: checked non-null; four motor levels.
        unsafe { *params }
    };
    let speed = |level: f32| (level.clamp(0.0, 1.0) * f32::from(u16::MAX)) as u16;
    let mut source = lock(&device.hub().source);
    if one_pad {
        // The one pad is every host pad.
        for slot in 0..PADS {
            if source.pad(slot).is_some() {
                source.rumble(slot, speed(low), speed(high));
            }
        }
    } else {
        source.rumble(device.index, speed(low), speed(high));
    }
}
extern "system" fn unsupported<const SLOT: usize>(_: *const c_void) -> HRESULT {
    tracing::warn!(
        slot = format_args!("{SLOT:#x}"),
        "input device method not implemented"
    );
    E_NOTIMPL
}

/// Past the methods we know, so that a method a newer title adds logs
/// instead of jumping into whatever follows the table. The input object's.
extern "system" fn beyond_input<const SLOT: usize>(_: *const c_void) -> HRESULT {
    tracing::warn!(
        slot = format_args!("{SLOT:#x}"),
        "input object method not implemented"
    );
    E_NOTIMPL
}

/// The same for a device's.
extern "system" fn beyond_device<const SLOT: usize>(_: *const c_void) -> HRESULT {
    tracing::warn!(
        slot = format_args!("{SLOT:#x}"),
        "input device method not implemented"
    );
    E_NOTIMPL
}

/// The same for a reading's. Its methods return a bool, a count, a value or
/// nothing, never a result code, so this answers 0 like the unwritten ones.
extern "system" fn beyond_reading<const SLOT: usize>(_: *const c_void) -> usize {
    tracing::warn!(
        slot = format_args!("{SLOT:#x}"),
        "input reading method not implemented"
    );
    0
}

static DEVICE: Table<29> = Table([
    no_interface as *const (),        // 0x00
    add_ref as *const (),             // 0x08 AddRef
    add_ref as *const (),             // 0x10 Release
    device_info as *const (),         // 0x18
    device_status as *const (),       // 0x20
    battery_state as *const (),       // 0x28 battery
    unsupported::<0x30> as *const (), // force feedback
    motor_powered_on as *const (),    // 0x38 force feedback motor powered on
    unsupported::<0x40> as *const (), //
    unsupported::<0x48> as *const (), // haptics
    set_rumble as *const (),          // 0x50
    unsupported::<0x58> as *const (), // input synchronization
    unsupported::<0x60> as *const (), //
    unsupported::<0x68> as *const (), // power off
    unsupported::<0x70> as *const (), // raw device access
    unsupported::<0x78> as *const (), //
    unsupported::<0x80> as *const (), //
    unsupported::<0x88> as *const (), //
    unsupported::<0x90> as *const (), //
    unsupported::<0x98> as *const (), //
    exclusive_raw_access as *const (), // 0xa0 exclusive raw device access
    beyond_device::<0xa8> as *const (),
    beyond_device::<0xb0> as *const (),
    beyond_device::<0xb8> as *const (),
    beyond_device::<0xc0> as *const (),
    beyond_device::<0xc8> as *const (),
    beyond_device::<0xd0> as *const (),
    beyond_device::<0xd8> as *const (),
    beyond_device::<0xe0> as *const (),
]);

fn reading<'a>(this: *const Reading) -> &'a Reading {
    // SAFETY: a reading we handed out and the title still holds.
    unsafe { &*this }
}
extern "system" fn reading_add_ref(this: *const Reading) -> u32 {
    reading(this).refs.fetch_add(1, Ordering::Relaxed) + 1
}
extern "system" fn reading_release(this: *const Reading) -> u32 {
    let left = reading(this).refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        // SAFETY: the last reference is gone; `Ref::new` boxed it.
        drop(unsafe { Box::from_raw(this.cast_mut()) });
    }
    left
}
extern "system" fn input_kind(this: *const Reading) -> u32 {
    reading(this).kind()
}
extern "system" fn sequence_number(this: *const Reading, kind: u32) -> u64 {
    let reading = reading(this);
    if reading.kind() & kind != 0 {
        reading.sequence
    } else {
        0
    }
}
extern "system" fn reading_timestamp(this: *const Reading) -> u64 {
    reading(this).timestamp
}
extern "system" fn reading_device(this: *const Reading, out: *mut *const Device) {
    if !out.is_null() {
        // SAFETY: checked non-null; devices need no reference.
        unsafe { out.write(reading(this).device) };
    }
}
extern "system" fn key_count(this: *const Reading) -> u32 {
    match &reading(this).value {
        Value::Keys(keys) => keys.len() as u32,
        _ => 0,
    }
}
extern "system" fn key_state(this: *const Reading, count: u32, out: *mut KeyState) -> u32 {
    let Value::Keys(keys) = &reading(this).value else {
        return 0;
    };
    if out.is_null() {
        return 0;
    }
    let n = keys.len().min(count as usize);
    // SAFETY: the title passes room for `count` keys.
    unsafe { std::ptr::copy_nonoverlapping(keys.as_ptr(), out, n) };
    n as u32
}
extern "system" fn gamepad_state(this: *const Reading, out: *mut PadState) -> bool {
    let r = reading(this);
    match &r.value {
        Value::Pad(state) if !out.is_null() => {
            // SAFETY: checked non-null.
            unsafe { out.write(*state) };
            PAD_DELIVERED_TS.fetch_max(r.timestamp, Ordering::Relaxed);
            true
        }
        _ => false,
    }
}
extern "system" fn mouse_state(this: *const Reading, out: *mut MouseState) -> bool {
    if let Value::Mouse(state) = &reading(this).value && !out.is_null() {
        // SAFETY: the caller supplies room for one v0 mouse state.
        unsafe { out.write(*state) };
        return true;
    }
    false
}
/// `GetRawReport`: no raw reports; the out pointer is cleared so a title
/// never reads a stale one.
extern "system" fn raw_report(_: *const c_void, out: *mut *mut c_void) -> bool {
    if !out.is_null() {
        // SAFETY: the title passes room for a pointer or null.
        unsafe { out.write(std::ptr::null_mut()) };
    }
    false
}

/// Kinds our devices do not have: no count, no state.
extern "system" fn nothing(_: *const c_void) -> usize {
    0
}

static READING: Table<33> = Table([
    no_interface as *const (),      // 0x00
    reading_add_ref as *const (),   // 0x08
    reading_release as *const (),   // 0x10
    input_kind as *const (),        // 0x18
    sequence_number as *const (),   // 0x20
    reading_timestamp as *const (), // 0x28
    reading_device as *const (),    // 0x30
    raw_report as *const (),        // 0x38 raw report
    nothing as *const (),           // 0x40 controller axes, buttons, switches
    nothing as *const (),           // 0x48
    nothing as *const (),           // 0x50
    nothing as *const (),           // 0x58
    nothing as *const (),           // 0x60
    nothing as *const (),           // 0x68
    key_count as *const (),         // 0x70
    key_state as *const (),         // 0x78
    mouse_state as *const (),       // 0x80 mouse
    nothing as *const (),           // 0x88 touch
    nothing as *const (),           // 0x90
    nothing as *const (),           // 0x98 motion
    nothing as *const (),           // 0xa0 arcade stick
    nothing as *const (),           // 0xa8 flight stick
    gamepad_state as *const (),     // 0xb0
    nothing as *const (),           // 0xb8 racing wheel
    nothing as *const (),           // 0xc0 UI navigation
    beyond_reading::<0xc8> as *const (),
    beyond_reading::<0xd0> as *const (),
    beyond_reading::<0xd8> as *const (),
    beyond_reading::<0xe0> as *const (),
    beyond_reading::<0xe8> as *const (),
    beyond_reading::<0xf0> as *const (),
    beyond_reading::<0xf8> as *const (),
    beyond_reading::<0x100> as *const (),
]);

pub(crate) fn module() -> HleModule {
    HleModule {
        name: "gameinput",
        dlls: &["gameinput.dll"],
        // Titles import it by ordinal only.
        exports: vec![HleExport {
            name: "#1",
            address: GameInputCreate as *const () as usize,
        }],
    }
}

/// Native mouse capture & radian-hook shared state (`#[cfg(windows)]` + tests).
const DEFAULT_MOUSE_SENS: f32 = 0.0015;
const MIN_MOUSE_SENS: f32 = 0.00005;
const MAX_MOUSE_SENS: f32 = 0.05;
const DEFAULT_WHEEL_SENS: f32 = 0.008;
const MIN_WHEEL_SENS: f32 = 0.0005;
const MAX_WHEEL_SENS: f32 = 0.1;
const DEFAULT_MAP_DRAG_SENS: f32 = 2.5;
const MIN_MAP_DRAG_SENS: f32 = 0.05;
const MAX_MAP_DRAG_SENS: f32 = 50.0;
const MAP_DRAG_THRESHOLD_SQ: i32 = 16; // 4 px drag deadzone
const WHEEL_DEADZONE: f32 = 0.28;
const WHEEL_MIN_DEFLECTION: f32 = 0.90;
const WHEEL_MIN_PHASE_US: u64 = 45_000;
const WHEEL_STALL_CAP_US: u64 = 500_000;
const UI_PHASE_MIN_US: u64 = 12_000;
const UI_PHASE_FALLBACK_US: u64 = 80_000;
const HALF_F32_BITS: u32 = 0x3f00_0000;

/// The native mouse path: only with MOUSE AND KEYBOARD on in F1 (`VICTORY_MNK=1`), as the
/// rest of the keyboard and mouse input; `VICTORY_NATIVE_MOUSE=0` turns it off even then.
static NATIVE_MOUSE_ON: LazyLock<bool> = LazyLock::new(|| {
    std::env::var_os("VICTORY_MNK").is_some_and(|v| v == "1")
        && std::env::var_os("VICTORY_NATIVE_MOUSE").is_none_or(|v| v != "0")
});
static MENU_MOUSE_ON: LazyLock<bool> =
    LazyLock::new(|| std::env::var_os("VICTORY_MENU_MOUSE").is_none_or(|v| v != "0"));
static MOUSE_INVERT_Y: LazyLock<bool> =
    LazyLock::new(|| std::env::var_os("VICTORY_MOUSE_INVERT_Y").is_some_and(|v| v == "1"));
static WHEEL_SCROLL_INVERT: LazyLock<bool> =
    LazyLock::new(|| std::env::var_os("VICTORY_WHEEL_SCROLL_INVERT").is_some_and(|v| v == "1"));
static MAP_DRAG_INVERT: LazyLock<bool> =
    LazyLock::new(|| std::env::var_os("VICTORY_MAP_DRAG_INVERT").is_some_and(|v| v == "1"));
static MOUSE_SENS_BITS: LazyLock<AtomicU32> = LazyLock::new(|| {
    let sens = std::env::var("VICTORY_MOUSE_SENS")
        .ok()
        .and_then(|v| v.trim().parse::<f32>().ok())
        .filter(|v| v.is_finite())
        .unwrap_or(DEFAULT_MOUSE_SENS)
        .clamp(MIN_MOUSE_SENS, MAX_MOUSE_SENS);
    AtomicU32::new(sens.to_bits())
});
static WHEEL_SENS_BITS: LazyLock<AtomicU32> = LazyLock::new(|| {
    let sens = std::env::var("VICTORY_WHEEL_SENS")
        .ok()
        .and_then(|v| v.trim().parse::<f32>().ok())
        .filter(|v| v.is_finite())
        .unwrap_or(DEFAULT_WHEEL_SENS)
        .clamp(MIN_WHEEL_SENS, MAX_WHEEL_SENS);
    AtomicU32::new(sens.to_bits())
});
static MAP_DRAG_SENS_BITS: LazyLock<AtomicU32> = LazyLock::new(|| {
    let sens = std::env::var("VICTORY_MAP_DRAG_SENS")
        .ok()
        .and_then(|v| v.trim().parse::<f32>().ok())
        .filter(|v| v.is_finite())
        .unwrap_or(DEFAULT_MAP_DRAG_SENS)
        .clamp(MIN_MAP_DRAG_SENS, MAX_MAP_DRAG_SENS);
    AtomicU32::new(sens.to_bits())
});

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum WheelPhase {
    #[default]
    Idle,
    PreRelease {
        rt: bool,
        start_us: u64,
        start_engine_ms: Option<u32>,
    },
    Pulse {
        rt: bool,
        start_us: u64,
        start_engine_ms: Option<u32>,
    },
    Gap {
        rt: bool,
        start_us: u64,
        start_engine_ms: Option<u32>,
    },
}

#[derive(Clone, Copy, Debug, Default)]
struct WheelState {
    active: bool,
    cursor_initialized: bool,
    cx: f32,
    cy: f32,
    wheel_rem: i32,
    scroll_steps: i32,
    phase: WheelPhase,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct RadialWheelOut {
    right_x: f32,
    right_y: f32,
    lt_override: Option<f32>,
    rt_override: Option<f32>,
}

#[derive(Clone, Copy, Debug, Default)]
struct WheelStepCtx {
    now_us: u64,
    engine_time_ms: Option<u32>,
    pad_delivered_ts: u64,
    base_lt: f32,
    base_rt: f32,
}

static WHEEL_STATE: Mutex<WheelState> = Mutex::new(WheelState {
    active: false,
    cursor_initialized: false,
    cx: 0.0,
    cy: 0.0,
    wheel_rem: 0,
    scroll_steps: 0,
    phase: WheelPhase::Idle,
});

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct MapDragStep {
    pub prev_norm: [f32; 2],
    pub cur_norm: [f32; 2],
    pub dx_px: i32,
    pub dy_px: i32,
}

static PAD_DELIVERED_TS: AtomicU64 = AtomicU64::new(0);
#[cfg(windows)]
static WAS_MENU_OPEN: AtomicBool = AtomicBool::new(false);
static USER_WANT_CAPTURE: AtomicBool = AtomicBool::new(true);
static CAPTURED: AtomicBool = AtomicBool::new(false);
static SWALLOW_LMB: AtomicBool = AtomicBool::new(false);
static SWALLOW_RMB: AtomicBool = AtomicBool::new(false);
static SWALLOW_MMB: AtomicBool = AtomicBool::new(false);
#[cfg(windows)]
static GAME_HWND: AtomicUsize = AtomicUsize::new(0);
static RAW_DX: AtomicI32 = AtomicI32::new(0);
static RAW_DY: AtomicI32 = AtomicI32::new(0);
static MAP_DRAG_DX: AtomicI32 = AtomicI32::new(0);
static MAP_DRAG_DY: AtomicI32 = AtomicI32::new(0);
static MAP_DRAG_STEP: Mutex<Option<MapDragStep>> = Mutex::new(None);
static MAP_ZOOM_WHEEL_DELTA: AtomicI32 = AtomicI32::new(0);
static MAP_MOUSE_CURSOR_ACTIVE: AtomicBool = AtomicBool::new(false);
static UI_CURSOR_NX_BITS: AtomicU32 = AtomicU32::new(HALF_F32_BITS);
static UI_CURSOR_NY_BITS: AtomicU32 = AtomicU32::new(HALF_F32_BITS);
static LAST_CLIENT_XY: Mutex<Option<(i32, i32)>> = Mutex::new(None);
static MENU_HOVER_SEQ: AtomicU64 = AtomicU64::new(0);
static MENU_HOVER_CONSUMED_SEQ: AtomicU64 = AtomicU64::new(0);
static MAP_CURSOR_SEQ: AtomicU64 = AtomicU64::new(0);
static MAP_CURSOR_CONSUMED_SEQ: AtomicU64 = AtomicU64::new(0);
static BLEND_LATCH: Mutex<(usize, u64, i32, i32)> = Mutex::new((0, 0, 0, 0));

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum UiMode {
    #[default]
    None,
    Menu,
    Map,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputMode {
    F1Menu,
    Map,
    Menu,
    RadialWheel,
    Gameplay,
    Idle,
}

fn resolve_input_mode(
    f1_open: bool,
    map_active: bool,
    menu_or_paused: bool,
    radial_wheel_active: bool,
    captured: bool,
) -> InputMode {
    if f1_open {
        InputMode::F1Menu
    } else if map_active {
        InputMode::Map
    } else if menu_or_paused {
        InputMode::Menu
    } else if radial_wheel_active && captured {
        InputMode::RadialWheel
    } else if captured {
        InputMode::Gameplay
    } else {
        InputMode::Idle
    }
}

fn resolve_ui_mode(
    f1_open: bool,
    menu_mouse: bool,
    map_active: bool,
    menu_or_paused: bool,
) -> UiMode {
    if f1_open || !menu_mouse {
        UiMode::None
    } else if map_active {
        UiMode::Map
    } else if menu_or_paused {
        UiMode::Menu
    } else {
        UiMode::None
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum UiWheelPhase {
    #[default]
    Idle,
    Pulse {
        positive: bool,
        start_us: u64,
        start_engine_ms: Option<u32>,
    },
    Gap {
        positive: bool,
        start_us: u64,
        start_engine_ms: Option<u32>,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct BtnPulse {
    button: u32,
    start_us: u64,
    start_engine_ms: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default)]
struct PhysMouseButtons {
    lmb: bool,
    rmb: bool,
    mmb: bool,
    xb1: bool,
    xb2: bool,
}

#[derive(Clone, Debug, Default)]
struct UiState {
    mode: UiMode,
    swallow_entry_lmb: bool,
    swallow_entry_rmb: bool,
    swallow_entry_mmb: bool,
    lmb_down: bool,
    lmb_origin: (i32, i32),
    lmb_last: (i32, i32),
    lmb_origin_norm: [f32; 2],
    lmb_last_norm: [f32; 2],
    lmb_dragged: bool,
    mmb_down: bool,
    mmb_origin: (i32, i32),
    mmb_last: (i32, i32),
    mmb_origin_norm: [f32; 2],
    mmb_last_norm: [f32; 2],
    mmb_dragged: bool,
    rmb_down: bool,
    xb1_down: bool,
    xb2_down: bool,
    pulses: Vec<BtnPulse>,
    wheel_rem: i32,
    wheel_steps: i32,
    wheel_phase: UiWheelPhase,
}

impl UiState {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn is_map_dragging(&self) -> bool {
        self.mode == UiMode::Map && (self.lmb_dragged || self.mmb_dragged)
    }

    fn is_map_button_held(&self) -> bool {
        self.mode == UiMode::Map && (self.lmb_down || self.mmb_down)
    }

    fn sync_mode(
        &mut self,
        next: UiMode,
        physical_lmb: bool,
        physical_rmb: bool,
        physical_mmb: bool,
    ) -> bool {
        if self.mode == next {
            return false;
        }
        let was_dragging = self.is_map_dragging();
        self.reset();
        self.mode = next;
        if next != UiMode::None {
            self.swallow_entry_lmb = physical_lmb;
            self.swallow_entry_rmb = physical_rmb;
            self.swallow_entry_mmb = physical_mmb;
        }
        was_dragging
    }

    fn push_pulse(&mut self, button: u32, ctx: WheelStepCtx) {
        self.pulses.retain(|p| p.button != button);
        self.pulses.push(BtnPulse {
            button,
            start_us: ctx.now_us,
            start_engine_ms: ctx.engine_time_ms,
        });
    }

    fn on_lmb_down_norm(
        &mut self,
        mode: UiMode,
        x: i32,
        y: i32,
        norm: [f32; 2],
        ctx: WheelStepCtx,
    ) {
        if mode == UiMode::None {
            self.reset();
            return;
        }
        self.mode = mode;
        if self.swallow_entry_lmb {
            return;
        }
        self.lmb_down = true;
        self.lmb_origin = (x, y);
        self.lmb_last = (x, y);
        self.lmb_origin_norm = norm;
        self.lmb_last_norm = norm;
        self.lmb_dragged = false;
        if mode == UiMode::Menu {
            self.push_pulse(A, ctx);
        }
    }

    #[cfg(test)]
    fn on_lmb_down(&mut self, mode: UiMode, x: i32, y: i32, ctx: WheelStepCtx) {
        self.on_lmb_down_norm(mode, x, y, [0.5, 0.5], ctx);
    }

    fn on_mouse_move_with_norm(
        &mut self,
        mode: UiMode,
        x: i32,
        y: i32,
        cur_norm: [f32; 2],
    ) -> (i32, i32, bool, [f32; 2]) {
        if mode != UiMode::Map {
            return (0, 0, false, cur_norm);
        }
        self.mode = mode;
        let was_dragging = self.lmb_dragged || self.mmb_dragged;
        let mut dx = 0;
        let mut dy = 0;
        let mut moved_from_lmb = false;
        let mut step_prev_norm = cur_norm;

        if self.lmb_down {
            if !self.lmb_dragged {
                let ddx = x - self.lmb_origin.0;
                let ddy = y - self.lmb_origin.1;
                if ddx * ddx + ddy * ddy >= MAP_DRAG_THRESHOLD_SQ {
                    self.lmb_dragged = true;
                    self.lmb_last = (x, y);
                    dx += ddx;
                    dy += ddy;
                    moved_from_lmb = true;
                    step_prev_norm = self.lmb_origin_norm;
                    self.lmb_last_norm = cur_norm;
                }
            } else {
                dx += x - self.lmb_last.0;
                dy += y - self.lmb_last.1;
                self.lmb_last = (x, y);
                moved_from_lmb = true;
                step_prev_norm = self.lmb_last_norm;
                self.lmb_last_norm = cur_norm;
            }
        }

        if self.mmb_down {
            if !self.mmb_dragged {
                let ddx = x - self.mmb_origin.0;
                let ddy = y - self.mmb_origin.1;
                if ddx * ddx + ddy * ddy >= MAP_DRAG_THRESHOLD_SQ {
                    self.mmb_dragged = true;
                    self.mmb_last = (x, y);
                    if !moved_from_lmb {
                        dx += ddx;
                        dy += ddy;
                        step_prev_norm = self.mmb_origin_norm;
                    }
                    self.mmb_last_norm = cur_norm;
                }
            } else {
                if !moved_from_lmb {
                    dx += x - self.mmb_last.0;
                    dy += y - self.mmb_last.1;
                    step_prev_norm = self.mmb_last_norm;
                }
                self.mmb_last = (x, y);
                self.mmb_last_norm = cur_norm;
            }
        }

        let now_dragging = self.lmb_dragged || self.mmb_dragged;
        (dx, dy, !was_dragging && now_dragging, step_prev_norm)
    }

    #[cfg(test)]
    fn on_mouse_move(&mut self, mode: UiMode, x: i32, y: i32) -> (i32, i32, bool) {
        let (dx, dy, started, _) =
            self.on_mouse_move_with_norm(mode, x, y, [0.5, 0.5]);
        (dx, dy, started)
    }

    fn on_lmb_up(&mut self, mode: UiMode, ctx: WheelStepCtx) -> bool {
        self.swallow_entry_lmb = false;
        let was_down = std::mem::replace(&mut self.lmb_down, false);
        let was_dragged = std::mem::replace(&mut self.lmb_dragged, false);
        if mode == UiMode::Map && was_down && !was_dragged {
            self.push_pulse(A, ctx);
        }
        was_dragged && !self.mmb_dragged
    }

    fn on_mmb_down_norm(&mut self, mode: UiMode, x: i32, y: i32, norm: [f32; 2]) {
        if mode != UiMode::Map {
            return;
        }
        self.mode = mode;
        if self.swallow_entry_mmb {
            return;
        }
        self.mmb_down = true;
        self.mmb_origin = (x, y);
        self.mmb_last = (x, y);
        self.mmb_origin_norm = norm;
        self.mmb_last_norm = norm;
        self.mmb_dragged = false;
    }

    #[cfg(test)]
    fn on_mmb_down(&mut self, mode: UiMode, x: i32, y: i32) {
        self.on_mmb_down_norm(mode, x, y, [0.5, 0.5]);
    }

    fn on_mmb_up(&mut self, mode: UiMode, ctx: WheelStepCtx) -> bool {
        self.swallow_entry_mmb = false;
        let was_down = std::mem::replace(&mut self.mmb_down, false);
        let was_dragged = std::mem::replace(&mut self.mmb_dragged, false);
        if mode == UiMode::Map && was_down && !was_dragged {
            self.push_pulse(X, ctx);
        }
        was_dragged && !self.lmb_dragged
    }

    fn on_rmb_down(&mut self, mode: UiMode, ctx: WheelStepCtx) {
        if mode == UiMode::None {
            return;
        }
        self.mode = mode;
        if self.swallow_entry_rmb {
            return;
        }
        self.rmb_down = true;
        self.push_pulse(B, ctx);
    }

    fn on_rmb_up(&mut self) {
        self.swallow_entry_rmb = false;
        self.rmb_down = false;
    }

    fn on_xbutton_down(&mut self, mode: UiMode, button: u16, ctx: WheelStepCtx) {
        if mode == UiMode::None {
            return;
        }
        self.mode = mode;
        match button {
            1 => {
                self.xb1_down = true;
                self.push_pulse(LEFT_SHOULDER, ctx);
            }
            2 => {
                self.xb2_down = true;
                self.push_pulse(RIGHT_SHOULDER, ctx);
            }
            _ => {}
        }
    }

    fn on_xbutton_up(&mut self, button: u16) {
        match button {
            1 => self.xb1_down = false,
            2 => self.xb2_down = false,
            _ => {}
        }
    }

    fn queue_wheel(&mut self, mode: UiMode, delta: i16, invert: bool) {
        if mode == UiMode::None || delta == 0 {
            return;
        }
        self.mode = mode;
        let signed = if invert {
            -i32::from(delta)
        } else {
            i32::from(delta)
        };
        self.wheel_rem += signed;
        let notches = self.wheel_rem / 120;
        if notches != 0 {
            self.wheel_rem %= 120;
            self.wheel_steps = (self.wheel_steps + notches).clamp(-16, 16);
        }
    }

    fn step(
        &mut self,
        mode: UiMode,
        ctx: WheelStepCtx,
        phys: PhysMouseButtons,
    ) -> (PadState, bool) {
        if mode == UiMode::None {
            let was_dragging = self.is_map_dragging();
            self.reset();
            return (PadState::default(), was_dragging);
        }
        let prev_dragging = self.is_map_dragging();
        if !phys.lmb {
            self.swallow_entry_lmb = false;
            self.lmb_down = false;
            self.lmb_dragged = false;
        }
        if !phys.rmb {
            self.swallow_entry_rmb = false;
            self.rmb_down = false;
        }
        if !phys.mmb {
            self.swallow_entry_mmb = false;
            self.mmb_down = false;
            self.mmb_dragged = false;
        }
        if !phys.xb1 {
            self.xb1_down = false;
        }
        if !phys.xb2 {
            self.xb2_down = false;
        }

        self.pulses.retain(|p| !ui_phase_ready(p.start_us, ctx));

        let mut buttons = self.pulses.iter().fold(0u32, |acc, p| acc | p.button);
        if mode == UiMode::Menu && self.lmb_down {
            buttons |= A;
        }
        if self.rmb_down {
            buttons |= B;
        }
        if self.xb1_down {
            buttons |= LEFT_SHOULDER;
        }
        if self.xb2_down {
            buttons |= RIGHT_SHOULDER;
        }

        let wheel_dir = match self.wheel_phase {
            UiWheelPhase::Idle => {
                if self.wheel_steps != 0 {
                    let positive = self.wheel_steps > 0;
                    self.wheel_steps += if positive { -1 } else { 1 };
                    self.wheel_phase = UiWheelPhase::Pulse {
                        positive,
                        start_us: ctx.now_us,
                        start_engine_ms: ctx.engine_time_ms,
                    };
                    Some(positive)
                } else {
                    None
                }
            }
            UiWheelPhase::Pulse {
                positive,
                start_us,
                ..
            } => {
                if ui_phase_ready(start_us, ctx) {
                    self.wheel_phase = UiWheelPhase::Gap {
                        positive,
                        start_us: ctx.now_us,
                        start_engine_ms: ctx.engine_time_ms,
                    };
                    None
                } else {
                    Some(positive)
                }
            }
            UiWheelPhase::Gap {
                start_us,
                ..
            } => {
                if ui_phase_ready(start_us, ctx) {
                    if self.wheel_steps != 0 {
                        let positive = self.wheel_steps > 0;
                        self.wheel_steps += if positive { -1 } else { 1 };
                        self.wheel_phase = UiWheelPhase::Pulse {
                            positive,
                            start_us: ctx.now_us,
                            start_engine_ms: ctx.engine_time_ms,
                        };
                        Some(positive)
                    } else {
                        self.wheel_phase = UiWheelPhase::Idle;
                        None
                    }
                } else {
                    None
                }
            }
        };

        let (mut left_trigger, mut right_trigger) = (0.0, 0.0);
        if let Some(positive) = wheel_dir {
            match mode {
                UiMode::Menu => {
                    buttons |= if positive { UP } else { DOWN };
                }
                UiMode::Map => {
                    if positive {
                        right_trigger = 1.0;
                    } else {
                        left_trigger = 1.0;
                    }
                }
                UiMode::None => {}
            }
        }

        let drag_ended = prev_dragging && !self.is_map_dragging();
        (
            PadState {
                buttons,
                left_trigger,
                right_trigger,
                ..Default::default()
            },
            drag_ended,
        )
    }
}

static UI_STATE: Mutex<UiState> = Mutex::new(UiState {
    mode: UiMode::None,
    swallow_entry_lmb: false,
    swallow_entry_rmb: false,
    swallow_entry_mmb: false,
    lmb_down: false,
    lmb_origin: (0, 0),
    lmb_last: (0, 0),
    lmb_origin_norm: [0.5, 0.5],
    lmb_last_norm: [0.5, 0.5],
    lmb_dragged: false,
    mmb_down: false,
    mmb_origin: (0, 0),
    mmb_last: (0, 0),
    mmb_origin_norm: [0.5, 0.5],
    mmb_last_norm: [0.5, 0.5],
    mmb_dragged: false,
    rmb_down: false,
    xb1_down: false,
    xb2_down: false,
    pulses: Vec::new(),
    wheel_rem: 0,
    wheel_steps: 0,
    wheel_phase: UiWheelPhase::Idle,
});

fn should_capture_mouse(enabled: bool, user_wants: bool, focused: bool, in_menu: bool) -> bool {
    enabled && user_wants && focused && !in_menu
}

fn swallow_on_capture(
    swallow_lmb_arg: bool,
    lmb_down: bool,
    rmb_down: bool,
    mmb_down: bool,
) -> (bool, bool, bool) {
    (swallow_lmb_arg || lmb_down, rmb_down, mmb_down)
}

fn map_drag_stick_fallback(dx: i32, dy: i32, sens: f32, invert: bool) -> (f32, f32) {
    if dx == 0 && dy == 0 {
        return (0.0, 0.0);
    }
    let sign = if invert { -1.0 } else { 1.0 };
    let scale = (sens * 0.025).clamp(0.01, 0.25);
    (
        (-(dx as f32) * sign * scale).clamp(-1.0, 1.0),
        ((dy as f32) * sign * scale).clamp(-1.0, 1.0),
    )
}

pub fn native_mouse_enabled() -> bool {
    *NATIVE_MOUSE_ON
}

pub fn menu_mouse_enabled() -> bool {
    native_mouse_enabled() && *MENU_MOUSE_ON
}

pub fn mouse_captured() -> bool {
    CAPTURED.load(Ordering::Relaxed)
}

pub fn mouse_sensitivity() -> f32 {
    f32::from_bits(MOUSE_SENS_BITS.load(Ordering::Relaxed))
}

pub fn wheel_sensitivity() -> f32 {
    f32::from_bits(WHEEL_SENS_BITS.load(Ordering::Relaxed))
}

pub fn map_drag_sensitivity() -> f32 {
    f32::from_bits(MAP_DRAG_SENS_BITS.load(Ordering::Relaxed))
}

pub fn mouse_invert_y() -> bool {
    *MOUSE_INVERT_Y
}

pub fn wheel_scroll_invert() -> bool {
    *WHEEL_SCROLL_INVERT
}

pub fn map_drag_invert() -> bool {
    *MAP_DRAG_INVERT
}

pub fn is_map_dragging() -> bool {
    lock(&UI_STATE).is_map_dragging()
}

pub fn is_ui_map_button_held() -> bool {
    lock(&UI_STATE).is_map_button_held()
}

pub fn ui_cursor_norm() -> [f32; 2] {
    [
        f32::from_bits(UI_CURSOR_NX_BITS.load(Ordering::Relaxed)),
        f32::from_bits(UI_CURSOR_NY_BITS.load(Ordering::Relaxed)),
    ]
}

pub fn map_mouse_cursor_active() -> bool {
    MAP_MOUSE_CURSOR_ACTIVE.load(Ordering::Relaxed)
}

pub fn set_map_mouse_cursor_active(active: bool) {
    MAP_MOUSE_CURSOR_ACTIVE.store(active, Ordering::Relaxed);
}

fn raw_ui_norm(x: i32, y: i32, client_size: Option<(i32, i32)>) -> [f32; 2] {
    if let Some((w, h)) = client_size
        && w > 0
        && h > 0
    {
        [x as f32 / w as f32, y as f32 / h as f32]
    } else {
        ui_cursor_norm()
    }
}

fn update_ui_cursor(
    x: i32,
    y: i32,
    client_size: Option<(i32, i32)>,
    mark_moved: bool,
) -> [f32; 2] {
    let cur = if let Some((w, h)) = client_size
        && w > 0
        && h > 0
    {
        let nx = (x as f32 / w as f32).clamp(0.0, 1.0);
        let ny = (y as f32 / h as f32).clamp(0.0, 1.0);
        UI_CURSOR_NX_BITS.store(nx.to_bits(), Ordering::Relaxed);
        UI_CURSOR_NY_BITS.store(ny.to_bits(), Ordering::Relaxed);
        [nx, ny]
    } else {
        ui_cursor_norm()
    };
    if mark_moved {
        let mut last = lock(&LAST_CLIENT_XY);
        if *last != Some((x, y)) {
            *last = Some((x, y));
            MENU_HOVER_SEQ.fetch_add(1, Ordering::Release);
            MAP_CURSOR_SEQ.fetch_add(1, Ordering::Release);
        }
    }
    cur
}

pub fn refresh_ui_cursor(x: i32, y: i32, client_size: Option<(i32, i32)>) {
    let _ = update_ui_cursor(x, y, client_size, true);
}

fn take_menu_hover_cursor_seq_if_moved() -> Option<[f32; 2]> {
    let seq = MENU_HOVER_SEQ.load(Ordering::Acquire);
    let consumed = MENU_HOVER_CONSUMED_SEQ.load(Ordering::Relaxed);
    if seq == consumed {
        return None;
    }
    MENU_HOVER_CONSUMED_SEQ.store(seq, Ordering::Release);
    Some(ui_cursor_norm())
}

pub fn take_menu_hover_cursor_if_moved() -> Option<[f32; 2]> {
    if !menu_mouse_enabled() {
        return None;
    }
    take_menu_hover_cursor_seq_if_moved()
}

pub fn take_map_cursor_if_moved() -> Option<[f32; 2]> {
    if !menu_mouse_enabled() {
        return None;
    }
    let seq = MAP_CURSOR_SEQ.load(Ordering::Acquire);
    let consumed = MAP_CURSOR_CONSUMED_SEQ.load(Ordering::Relaxed);
    if seq == consumed {
        return None;
    }
    MAP_CURSOR_CONSUMED_SEQ.store(seq, Ordering::Release);
    Some(ui_cursor_norm())
}

pub fn take_map_zoom_wheel_delta() -> i32 {
    MAP_ZOOM_WHEEL_DELTA.swap(0, Ordering::AcqRel)
}

pub fn take_map_drag_step() -> Option<MapDragStep> {
    MAP_DRAG_DX.store(0, Ordering::Relaxed);
    MAP_DRAG_DY.store(0, Ordering::Relaxed);
    lock(&MAP_DRAG_STEP).take()
}

pub fn take_map_drag_delta() -> (i32, i32) {
    *lock(&MAP_DRAG_STEP) = None;
    (
        MAP_DRAG_DX.swap(0, Ordering::AcqRel),
        MAP_DRAG_DY.swap(0, Ordering::AcqRel),
    )
}

fn clear_map_inputs() {
    MAP_DRAG_DX.store(0, Ordering::Relaxed);
    MAP_DRAG_DY.store(0, Ordering::Relaxed);
    MAP_ZOOM_WHEEL_DELTA.store(0, Ordering::Relaxed);
    *lock(&MAP_DRAG_STEP) = None;
}

pub fn adjust_mouse_sensitivity(factor: f32) -> f32 {
    let current = mouse_sensitivity();
    let next = (current * factor).clamp(MIN_MOUSE_SENS, MAX_MOUSE_SENS);
    MOUSE_SENS_BITS.store(next.to_bits(), Ordering::Relaxed);
    tracing::info!(sensitivity = format_args!("{next:.5}"), "native mouse sensitivity updated");
    next
}

fn overlay_mouse_mapping(
    seat: VehicleSeat,
    wheel_active: bool,
    lmb: bool,
    rmb: bool,
    mmb: bool,
) -> (u32, f32, f32) {
    let mmb_btn = if mmb { RIGHT_STICK } else { 0 };
    if seat == VehicleSeat::Driver {
        if wheel_active {
            (mmb_btn, 0.0, 0.0)
        } else {
            let mut buttons = mmb_btn;
            if rmb {
                buttons |= LEFT_SHOULDER;
            }
            if lmb {
                buttons |= RIGHT_SHOULDER;
            }
            (buttons, 0.0, 0.0)
        }
    } else {
        (
            mmb_btn,
            if rmb { 1.0 } else { 0.0 },
            if lmb { 1.0 } else { 0.0 },
        )
    }
}

fn ui_phase_ready(start_us: u64, ctx: WheelStepCtx) -> bool {
    let elapsed_us = ctx.now_us.saturating_sub(start_us);
    if elapsed_us >= UI_PHASE_FALLBACK_US {
        return true;
    }
    elapsed_us >= UI_PHASE_MIN_US && ctx.pad_delivered_ts >= start_us
}

fn phase_ready(
    start_us: u64,
    start_engine_ms: Option<u32>,
    ctx: WheelStepCtx,
    min_with_engine_us: u64,
    fallback_us: u64,
) -> bool {
    let elapsed_us = ctx.now_us.saturating_sub(start_us);
    if elapsed_us >= WHEEL_STALL_CAP_US {
        return true;
    }
    match (start_engine_ms, ctx.engine_time_ms) {
        (Some(start_ms), Some(cur_ms)) => {
            elapsed_us >= min_with_engine_us
                && cur_ms != start_ms
                && ctx.pad_delivered_ts >= start_us
        }
        _ => elapsed_us >= fallback_us,
    }
}

fn trigger_override(rt: bool, value: f32) -> (Option<f32>, Option<f32>) {
    if rt {
        (None, Some(value))
    } else {
        (Some(value), None)
    }
}

fn step_radial_wheel(
    ws: &mut WheelState,
    wheel_active: bool,
    dx: i32,
    dy: i32,
    sens: f32,
    ctx: WheelStepCtx,
) -> RadialWheelOut {
    if !wheel_active {
        *ws = WheelState::default();
        return RadialWheelOut::default();
    }
    let (rx, ry) = if !ws.cursor_initialized {
        ws.active = true;
        ws.cursor_initialized = true;
        ws.cx = 0.0;
        ws.cy = 0.0;
        (0.0, 0.0)
    } else {
        ws.cx += (dx as f32) * sens;
        ws.cy += -(dy as f32) * sens;
        let r = ws.cx.hypot(ws.cy);
        if r > 1.0 {
            ws.cx /= r;
            ws.cy /= r;
        }
        let r = ws.cx.hypot(ws.cy);
        if r < WHEEL_DEADZONE {
            (0.0, 0.0)
        } else {
            let out = r.clamp(WHEEL_MIN_DEFLECTION, 1.0);
            (ws.cx / r * out, ws.cy / r * out)
        }
    };

    let begin_notch = |rt: bool, already_zero: bool| -> (WheelPhase, (Option<f32>, Option<f32>)) {
        let trigger_down = if already_zero {
            false
        } else if rt {
            ctx.base_rt >= 0.5
        } else {
            ctx.base_lt >= 0.5
        };
        if trigger_down {
            (
                WheelPhase::PreRelease {
                    rt,
                    start_us: ctx.now_us,
                    start_engine_ms: ctx.engine_time_ms,
                },
                trigger_override(rt, 0.0),
            )
        } else {
            (
                WheelPhase::Pulse {
                    rt,
                    start_us: ctx.now_us,
                    start_engine_ms: ctx.engine_time_ms,
                },
                trigger_override(rt, 1.0),
            )
        }
    };

    let (lt_override, rt_override) = match ws.phase {
        WheelPhase::Idle => {
            if ws.scroll_steps != 0 {
                let rt = ws.scroll_steps < 0;
                if rt {
                    ws.scroll_steps += 1;
                } else {
                    ws.scroll_steps -= 1;
                }
                let (next_phase, ov) = begin_notch(rt, false);
                ws.phase = next_phase;
                ov
            } else {
                (None, None)
            }
        }
        WheelPhase::PreRelease {
            rt,
            start_us,
            start_engine_ms,
        } => {
            if phase_ready(start_us, start_engine_ms, ctx, 0, WHEEL_MIN_PHASE_US) {
                ws.phase = WheelPhase::Pulse {
                    rt,
                    start_us: ctx.now_us,
                    start_engine_ms: ctx.engine_time_ms,
                };
                trigger_override(rt, 1.0)
            } else {
                trigger_override(rt, 0.0)
            }
        }
        WheelPhase::Pulse {
            rt,
            start_us,
            start_engine_ms,
        } => {
            if phase_ready(
                start_us,
                start_engine_ms,
                ctx,
                WHEEL_MIN_PHASE_US,
                WHEEL_MIN_PHASE_US,
            ) {
                ws.phase = WheelPhase::Gap {
                    rt,
                    start_us: ctx.now_us,
                    start_engine_ms: ctx.engine_time_ms,
                };
                trigger_override(rt, 0.0)
            } else {
                trigger_override(rt, 1.0)
            }
        }
        WheelPhase::Gap {
            rt,
            start_us,
            start_engine_ms,
        } => {
            if phase_ready(
                start_us,
                start_engine_ms,
                ctx,
                WHEEL_MIN_PHASE_US,
                WHEEL_MIN_PHASE_US,
            ) {
                if ws.scroll_steps != 0 {
                    let next_rt = ws.scroll_steps < 0;
                    if next_rt {
                        ws.scroll_steps += 1;
                    } else {
                        ws.scroll_steps -= 1;
                    }
                    let (next_phase, ov) = begin_notch(next_rt, next_rt == rt);
                    ws.phase = next_phase;
                    ov
                } else {
                    ws.phase = WheelPhase::Idle;
                    (None, None)
                }
            } else {
                trigger_override(rt, 0.0)
            }
        }
    };

    RadialWheelOut {
        right_x: rx,
        right_y: ry,
        lt_override,
        rt_override,
    }
}

fn queue_wheel_scroll(ws: &mut WheelState, delta: i16, invert: bool) {
    if !ws.active || delta == 0 {
        return;
    }
    let signed = if invert {
        -i32::from(delta)
    } else {
        i32::from(delta)
    };
    ws.wheel_rem += signed;
    let notches = ws.wheel_rem / 120;
    if notches != 0 {
        ws.wheel_rem %= 120;
        ws.scroll_steps = (ws.scroll_steps + notches).clamp(-6, 6);
    }
}

pub fn on_mouse_wheel(delta: i16) {
    #[cfg(windows)]
    let radial = crate::mousehook::is_radial_wheel_active();
    #[cfg(not(windows))]
    let radial = false;
    if !mouse_captured() || !radial {
        return;
    }
    let mut ws = lock(&WHEEL_STATE);
    if !ws.active {
        ws.active = true;
    }
    queue_wheel_scroll(&mut ws, delta, wheel_scroll_invert());
}

/// Drains `(dx, dy)` mouse counts once per frame tick while still sharing the
/// exact same frame delta if a second blending camera reads a different
/// `LookInputBlock` within 1.5 ms.
pub fn take_mouse_delta_for_block(block_addr: usize) -> (i32, i32) {
    take_mouse_delta_at(block_addr, now())
}

fn take_mouse_delta_at(block_addr: usize, now_us: u64) -> (i32, i32) {
    if !mouse_captured() {
        RAW_DX.store(0, Ordering::Relaxed);
        RAW_DY.store(0, Ordering::Relaxed);
        return (0, 0);
    }
    #[cfg(windows)]
    if crate::mousehook::is_radial_wheel_active() {
        return (0, 0);
    }
    {
        let mut ws = lock(&WHEEL_STATE);
        if ws.active {
            *ws = WheelState::default();
            RAW_DX.store(0, Ordering::Relaxed);
            RAW_DY.store(0, Ordering::Relaxed);
            *lock(&BLEND_LATCH) = (0, 0, 0, 0);
            return (0, 0);
        }
    }
    let mut latch = lock(&BLEND_LATCH);
    let (last_block, last_us, last_dx, last_dy) = *latch;
    if block_addr != 0
        && last_block != 0
        && block_addr != last_block
        && now_us.saturating_sub(last_us) < 1_500
    {
        return (last_dx, last_dy);
    }
    let dx = RAW_DX.swap(0, Ordering::AcqRel);
    let dy = RAW_DY.swap(0, Ordering::AcqRel);
    *latch = (block_addr, now_us, dx, dy);
    (dx, dy)
}

#[cfg(windows)]
pub fn register_raw_mouse(hwnd: windows_sys::Win32::Foundation::HWND) {
    use windows_sys::Win32::UI::Input::{RAWINPUTDEVICE, RegisterRawInputDevices};
    if !native_mouse_enabled() || hwnd.is_null() {
        return;
    }
    GAME_HWND.store(hwnd as usize, Ordering::Relaxed);
    let rid = RAWINPUTDEVICE {
        usUsagePage: 0x01,
        usUsage: 0x02,
        dwFlags: 0,
        hwndTarget: hwnd,
    };
    // SAFETY: valid single RAWINPUTDEVICE entry pointing to `hwnd`.
    let ok = unsafe { RegisterRawInputDevices(&rid, 1, size_of::<RAWINPUTDEVICE>() as u32) };
    if ok == 0 {
        tracing::warn!(
            error = %std::io::Error::last_os_error(),
            "RegisterRawInputDevices(mouse) failed"
        );
    } else {
        tracing::info!("registered raw mouse input on title window");
    }
}

#[cfg(windows)]
fn notify_window_cursor(hwnd: windows_sys::Win32::Foundation::HWND) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HTCLIENT, PostMessageW, WM_MOUSEMOVE, WM_SETCURSOR,
    };
    if hwnd.is_null() {
        return;
    }
    // SAFETY: triggers the title window thread to re-run `WM_SETCURSOR` immediately.
    unsafe {
        let _ = PostMessageW(
            hwnd,
            WM_SETCURSOR,
            hwnd as usize,
            (HTCLIENT as isize) | ((WM_MOUSEMOVE as isize) << 16),
        );
    }
}

#[cfg(windows)]
pub fn refresh_cursor_clip(hwnd: windows_sys::Win32::Foundation::HWND) {
    use windows_sys::Win32::Foundation::{POINT, RECT};
    use windows_sys::Win32::Graphics::Gdi::ClientToScreen;
    use windows_sys::Win32::UI::WindowsAndMessaging::{ClipCursor, GetClientRect};
    if !mouse_captured() || hwnd.is_null() {
        return;
    }
    let mut rect = RECT::default();
    // SAFETY: `hwnd` is a live title window handle.
    if unsafe { GetClientRect(hwnd, &mut rect) } == 0 {
        return;
    }
    let mut tl = POINT {
        x: rect.left,
        y: rect.top,
    };
    let mut br = POINT {
        x: rect.right,
        y: rect.bottom,
    };
    // SAFETY: valid window and POINT outputs.
    unsafe {
        if ClientToScreen(hwnd, &mut tl) == 0 || ClientToScreen(hwnd, &mut br) == 0 {
            return;
        }
    }
    if br.x - tl.x > 4 && br.y - tl.y > 4 {
        tl.x += 1;
        tl.y += 1;
        br.x -= 1;
        br.y -= 1;
    }
    let clip = RECT {
        left: tl.x,
        top: tl.y,
        right: br.x,
        bottom: br.y,
    };
    // SAFETY: valid screen rectangle.
    unsafe { ClipCursor(&clip) };
}

#[cfg(windows)]
fn current_ui_mode() -> UiMode {
    let f1_open = victory_gpu::SETTINGS_MENU_OPEN.load(Ordering::Relaxed);
    resolve_ui_mode(
        f1_open,
        menu_mouse_enabled(),
        crate::mousehook::is_map_active(),
        crate::mousehook::is_menu_or_paused(),
    )
}

#[cfg(windows)]
fn ui_step_ctx() -> WheelStepCtx {
    WheelStepCtx {
        now_us: now(),
        engine_time_ms: crate::mousehook::engine_time_ms(),
        pad_delivered_ts: PAD_DELIVERED_TS.load(Ordering::Relaxed),
        base_lt: 0.0,
        base_rt: 0.0,
    }
}

#[cfg(windows)]
pub fn on_ui_mouse_wheel(delta: i16) {
    let mode = current_ui_mode();
    if mode == UiMode::None || delta == 0 {
        return;
    }
    if mode == UiMode::Map && crate::mousehook::map_zoom_hook_active() {
        MAP_MOUSE_CURSOR_ACTIVE.store(true, Ordering::Relaxed);
        let signed = if wheel_scroll_invert() {
            -i32::from(delta)
        } else {
            i32::from(delta)
        };
        MAP_ZOOM_WHEEL_DELTA.fetch_add(signed, Ordering::Relaxed);
        return;
    }
    lock(&UI_STATE).queue_wheel(mode, delta, wheel_scroll_invert());
}

#[cfg(windows)]
pub fn on_ui_mouse_move(
    hwnd: windows_sys::Win32::Foundation::HWND,
    x: i32,
    y: i32,
    client_size: Option<(i32, i32)>,
) {
    let mode = current_ui_mode();
    if mode == UiMode::None {
        return;
    }
    let raw_norm = raw_ui_norm(x, y, client_size);
    let _ = update_ui_cursor(x, y, client_size, true);
    if mode != UiMode::Map {
        return;
    }
    MAP_MOUSE_CURSOR_ACTIVE.store(true, Ordering::Relaxed);
    let (dx, dy, drag_started, step_prev_norm) =
        lock(&UI_STATE).on_mouse_move_with_norm(mode, x, y, raw_norm);
    if dx != 0 {
        MAP_DRAG_DX.fetch_add(dx, Ordering::Relaxed);
    }
    if dy != 0 {
        MAP_DRAG_DY.fetch_add(dy, Ordering::Relaxed);
    }
    if dx != 0 || dy != 0 {
        let mut step = lock(&MAP_DRAG_STEP);
        match *step {
            Some(ref mut s) => {
                s.cur_norm = raw_norm;
                s.dx_px = s.dx_px.saturating_add(dx);
                s.dy_px = s.dy_px.saturating_add(dy);
            }
            None => {
                *step = Some(MapDragStep {
                    prev_norm: step_prev_norm,
                    cur_norm: raw_norm,
                    dx_px: dx,
                    dy_px: dy,
                });
            }
        }
    }
    if drag_started {
        notify_window_cursor(hwnd);
    }
}

#[cfg(windows)]
pub fn on_ui_rbutton_down(
    _hwnd: windows_sys::Win32::Foundation::HWND,
    x: i32,
    y: i32,
    client_size: Option<(i32, i32)>,
) {
    let mode = current_ui_mode();
    if mode == UiMode::None {
        return;
    }
    if mode == UiMode::Map {
        MAP_MOUSE_CURSOR_ACTIVE.store(true, Ordering::Relaxed);
    }
    let _ = update_ui_cursor(x, y, client_size, true);
    let ctx = ui_step_ctx();
    lock(&UI_STATE).on_rmb_down(mode, ctx);
}

#[cfg(windows)]
pub fn on_ui_mbutton_down(
    _hwnd: windows_sys::Win32::Foundation::HWND,
    x: i32,
    y: i32,
    client_size: Option<(i32, i32)>,
) {
    let mode = current_ui_mode();
    if mode != UiMode::Map {
        return;
    }
    MAP_MOUSE_CURSOR_ACTIVE.store(true, Ordering::Relaxed);
    let raw_norm = raw_ui_norm(x, y, client_size);
    let _ = update_ui_cursor(x, y, client_size, true);
    lock(&UI_STATE).on_mmb_down_norm(mode, x, y, raw_norm);
}

#[cfg(windows)]
pub fn on_ui_xbutton_down(button: u16) {
    let mode = current_ui_mode();
    if mode == UiMode::None {
        return;
    }
    let ctx = ui_step_ctx();
    lock(&UI_STATE).on_xbutton_down(mode, button, ctx);
}

#[cfg(windows)]
pub fn on_ui_xbutton_up(button: u16) {
    lock(&UI_STATE).on_xbutton_up(button);
}

#[cfg(windows)]
pub fn apply_effective_capture(
    hwnd: windows_sys::Win32::Foundation::HWND,
    capture: bool,
    swallow_lmb: bool,
) {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, VK_LBUTTON, VK_MBUTTON, VK_RBUTTON,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::ClipCursor;
    let capture = capture && native_mouse_enabled();
    let prev = CAPTURED.swap(capture, Ordering::SeqCst);
    if prev == capture {
        return;
    }
    RAW_DX.store(0, Ordering::Relaxed);
    RAW_DY.store(0, Ordering::Relaxed);
    clear_map_inputs();
    let target_hwnd = if !hwnd.is_null() {
        GAME_HWND.store(hwnd as usize, Ordering::Relaxed);
        hwnd
    } else {
        GAME_HWND.load(Ordering::Relaxed) as windows_sys::Win32::Foundation::HWND
    };
    if capture {
        // SAFETY: plain virtual key queries so exiting Map/Menu or clicking in cannot misfire.
        let (lmb_down, rmb_down, mmb_down) = unsafe {
            (
                GetAsyncKeyState(i32::from(VK_LBUTTON)) < 0,
                GetAsyncKeyState(i32::from(VK_RBUTTON)) < 0,
                GetAsyncKeyState(i32::from(VK_MBUTTON)) < 0,
            )
        };
        let (sw_lmb, sw_rmb, sw_mmb) =
            swallow_on_capture(swallow_lmb, lmb_down, rmb_down, mmb_down);
        SWALLOW_LMB.store(sw_lmb, Ordering::Relaxed);
        SWALLOW_RMB.store(sw_rmb, Ordering::Relaxed);
        SWALLOW_MMB.store(sw_mmb, Ordering::Relaxed);
        lock(&UI_STATE).reset();
        refresh_cursor_clip(target_hwnd);
        notify_window_cursor(target_hwnd);
        tracing::info!("native mouse capture ACTIVE");
    } else {
        SWALLOW_LMB.store(false, Ordering::Relaxed);
        SWALLOW_RMB.store(false, Ordering::Relaxed);
        SWALLOW_MMB.store(false, Ordering::Relaxed);
        *lock(&WHEEL_STATE) = WheelState::default();
        lock(&UI_STATE).reset();
        // SAFETY: releases desktop cursor clip immediately.
        unsafe { ClipCursor(std::ptr::null()) };
        notify_window_cursor(target_hwnd);
        tracing::info!("native mouse capture RELEASED");
    }
}

#[cfg(windows)]
pub fn on_client_lbutton_down(
    hwnd: windows_sys::Win32::Foundation::HWND,
    x: i32,
    y: i32,
    client_size: Option<(i32, i32)>,
) -> bool {
    if !native_mouse_enabled() {
        return false;
    }
    if !hwnd.is_null() {
        GAME_HWND.store(hwnd as usize, Ordering::Relaxed);
    }
    USER_WANT_CAPTURE.store(true, Ordering::SeqCst);
    if crate::mousehook::is_menu_or_paused() {
        apply_effective_capture(hwnd, false, false);
        let raw_norm = raw_ui_norm(x, y, client_size);
        let _ = update_ui_cursor(x, y, client_size, true);
        let mode = current_ui_mode();
        if mode == UiMode::Map {
            MAP_MOUSE_CURSOR_ACTIVE.store(true, Ordering::Relaxed);
        }
        if mode != UiMode::None {
            let ctx = ui_step_ctx();
            lock(&UI_STATE).on_lmb_down_norm(mode, x, y, raw_norm, ctx);
        }
        return false;
    }
    if !mouse_captured() {
        apply_effective_capture(hwnd, true, true);
        return true;
    }
    false
}

#[cfg(windows)]
pub fn toggle_user_mouse_capture(hwnd: windows_sys::Win32::Foundation::HWND) {
    if !native_mouse_enabled() {
        return;
    }
    let next = !USER_WANT_CAPTURE.load(Ordering::SeqCst);
    USER_WANT_CAPTURE.store(next, Ordering::SeqCst);
    let in_menu = crate::mousehook::is_menu_or_paused();
    apply_effective_capture(hwnd, should_capture_mouse(true, next, true, in_menu), false);
    tracing::info!(user_enabled = next, in_menu, "native mouse F9 toggle");
}

#[cfg(windows)]
pub fn on_window_unfocused(destroyed_hwnd: windows_sys::Win32::Foundation::HWND) {
    if !destroyed_hwnd.is_null() {
        let _ = GAME_HWND.compare_exchange(
            destroyed_hwnd as usize,
            0,
            Ordering::SeqCst,
            Ordering::Relaxed,
        );
    }
    MAP_MOUSE_CURSOR_ACTIVE.store(false, Ordering::Relaxed);
    clear_map_inputs();
    lock(&UI_STATE).reset();
    apply_effective_capture(std::ptr::null_mut(), false, false);
}

#[cfg(windows)]
pub fn on_lbutton_up(hwnd: windows_sys::Win32::Foundation::HWND) {
    SWALLOW_LMB.store(false, Ordering::Relaxed);
    let mode = current_ui_mode();
    let ctx = ui_step_ctx();
    let drag_ended = lock(&UI_STATE).on_lmb_up(mode, ctx);
    if drag_ended && !hwnd.is_null() {
        notify_window_cursor(hwnd);
    }
}

#[cfg(windows)]
pub fn on_rbutton_up() {
    SWALLOW_RMB.store(false, Ordering::Relaxed);
    lock(&UI_STATE).on_rmb_up();
}

#[cfg(windows)]
pub fn on_mbutton_up(hwnd: windows_sys::Win32::Foundation::HWND) {
    SWALLOW_MMB.store(false, Ordering::Relaxed);
    let mode = current_ui_mode();
    let ctx = ui_step_ctx();
    let drag_ended = lock(&UI_STATE).on_mmb_up(mode, ctx);
    if drag_ended && !hwnd.is_null() {
        notify_window_cursor(hwnd);
    }
}

#[cfg(windows)]
pub fn on_raw_input(hwnd: windows_sys::Win32::Foundation::HWND, lparam: isize) {
    use windows_sys::Win32::Foundation::{POINT, RECT};
    use windows_sys::Win32::Graphics::Gdi::ClientToScreen;
    use windows_sys::Win32::UI::Input::{
        GetRawInputData, HRAWINPUT, MOUSE_MOVE_ABSOLUTE, RAWINPUT, RAWINPUTHEADER, RID_INPUT,
        RIM_TYPEMOUSE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetClientRect, GetCursorPos, SetCursorPos};
    if !mouse_captured() {
        return;
    }
    let mut buf = [0u64; 8];
    let mut size = size_of_val(&buf) as u32;
    let handle = lparam as HRAWINPUT;
    // SAFETY: stack buffer large enough for standard `RAWINPUT` (48 bytes on x64).
    let read = unsafe {
        GetRawInputData(
            handle,
            RID_INPUT,
            buf.as_mut_ptr().cast(),
            &mut size,
            size_of::<RAWINPUTHEADER>() as u32,
        )
    };
    if read == u32::MAX || (read as usize) < size_of::<RAWINPUTHEADER>() {
        return;
    }
    // SAFETY: `buf` is 8-byte aligned and contains at least `RAWINPUTHEADER`.
    let raw = unsafe { &*(buf.as_ptr() as *const RAWINPUT) };
    if raw.header.dwType != RIM_TYPEMOUSE {
        return;
    }
    // SAFETY: `dwType == RIM_TYPEMOUSE`.
    let mouse = unsafe { &raw.data.mouse };
    if (mouse.usFlags & MOUSE_MOVE_ABSOLUTE) == 0 {
        RAW_DX.fetch_add(mouse.lLastX, Ordering::Relaxed);
        RAW_DY.fetch_add(mouse.lLastY, Ordering::Relaxed);
    } else if !hwnd.is_null() {
        let mut rect = RECT::default();
        let mut cur = POINT::default();
        // SAFETY: queries window center and cursor screen position for absolute-pointer fallback.
        unsafe {
            if GetClientRect(hwnd, &mut rect) != 0 && GetCursorPos(&mut cur) != 0 {
                let mut center = POINT {
                    x: (rect.right - rect.left) / 2,
                    y: (rect.bottom - rect.top) / 2,
                };
                if ClientToScreen(hwnd, &mut center) != 0 {
                    RAW_DX.fetch_add(cur.x - center.x, Ordering::Relaxed);
                    RAW_DY.fetch_add(cur.y - center.y, Ordering::Relaxed);
                    SetCursorPos(center.x, center.y);
                }
            }
        }
    }
}

#[cfg(any(windows, test))]
mod xinput_route;

/// Host input: XInput pads, the keyboard while our process has focus.
#[cfg(windows)]
mod host {
    use std::time::{Duration, Instant};

    use windows_sys::Win32::System::Power::{
        ES_DISPLAY_REQUIRED, ES_SYSTEM_REQUIRED, SetThreadExecutionState,
    };
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, MAPVK_VK_TO_VSC_EX, MapVirtualKeyW, VK_LBUTTON, VK_MBUTTON, VK_RBUTTON,
    };
    use windows_sys::Win32::UI::Input::XboxController::{
        XINPUT_GAMEPAD, XINPUT_GAMEPAD_A, XINPUT_GAMEPAD_B, XINPUT_GAMEPAD_BACK,
        XINPUT_GAMEPAD_DPAD_DOWN, XINPUT_GAMEPAD_DPAD_LEFT, XINPUT_GAMEPAD_DPAD_RIGHT,
        XINPUT_GAMEPAD_DPAD_UP, XINPUT_GAMEPAD_LEFT_SHOULDER, XINPUT_GAMEPAD_LEFT_THUMB,
        XINPUT_GAMEPAD_LEFT_THUMB_DEADZONE, XINPUT_GAMEPAD_RIGHT_SHOULDER,
        XINPUT_GAMEPAD_RIGHT_THUMB, XINPUT_GAMEPAD_RIGHT_THUMB_DEADZONE, XINPUT_GAMEPAD_START,
        XINPUT_GAMEPAD_TRIGGER_THRESHOLD, XINPUT_GAMEPAD_X, XINPUT_GAMEPAD_Y, XINPUT_STATE,
        XINPUT_VIBRATION, XInputGetState, XInputSetState,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowThreadProcessId,
    };

    use super::xinput_route::XInputRoute;
    use super::*;

    /// Asking XInput about an empty slot is slow; look again this often.
    const EMPTY_SLOT_RECHECK: Duration = Duration::from_secs(1);

    type GetState = unsafe extern "system" fn(u32, *mut XINPUT_STATE) -> u32;
    type SetState = unsafe extern "system" fn(u32, *const XINPUT_VIBRATION) -> u32;

    fn gameinput_shim() -> Option<(GetState, SetState)> {
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
        static API: std::sync::OnceLock<Option<(GetState, SetState)>> = std::sync::OnceLock::new();
        *API.get_or_init(|| {
            if !std::env::var_os("VICTORY_GAMEPAD_SHIM").is_some_and(|v| v == "1") {
                return None;
            }
            // Load only the installed GameInput DLL. Keep it loaded for the
            // lifetime of the cached, ABI-compatible XInput function pointers.
            unsafe {
                let module = LoadLibraryW(windows_sys::w!(r"C:\Program Files\Microsoft GameInput\x64\XInput1_3.dll"));
                if module.is_null() {
                    return None;
                }
                match (GetProcAddress(module, c"XInputGetState".as_ptr().cast()),
                       GetProcAddress(module, c"XInputSetState".as_ptr().cast())) {
                    (Some(get), Some(set)) => Some((
                        std::mem::transmute::<unsafe extern "system" fn() -> isize, GetState>(get),
                        std::mem::transmute::<unsafe extern "system" fn() -> isize, SetState>(set),
                    )),
                    _ => {
                        FreeLibrary(module);
                        None
                    }
                }
            }
        })
    }

    const BUTTONS: [(u16, u32); 14] = [
        (XINPUT_GAMEPAD_START, MENU),
        (XINPUT_GAMEPAD_BACK, VIEW),
        (XINPUT_GAMEPAD_A, A),
        (XINPUT_GAMEPAD_B, B),
        (XINPUT_GAMEPAD_X, X),
        (XINPUT_GAMEPAD_Y, Y),
        (XINPUT_GAMEPAD_DPAD_UP, UP),
        (XINPUT_GAMEPAD_DPAD_DOWN, DOWN),
        (XINPUT_GAMEPAD_DPAD_LEFT, LEFT),
        (XINPUT_GAMEPAD_DPAD_RIGHT, RIGHT),
        (XINPUT_GAMEPAD_LEFT_SHOULDER, LEFT_SHOULDER),
        (XINPUT_GAMEPAD_RIGHT_SHOULDER, RIGHT_SHOULDER),
        (XINPUT_GAMEPAD_LEFT_THUMB, LEFT_STICK),
        (XINPUT_GAMEPAD_RIGHT_THUMB, RIGHT_STICK),
    ];

    /// Raw values, no dead zone: titles apply their own.
    pub(super) fn convert(pad: &XINPUT_GAMEPAD) -> PadState {
        let stick = |v: i16| (f32::from(v) / 32767.0).max(-1.0);
        PadState {
            buttons: BUTTONS
                .iter()
                .filter(|(host, _)| pad.wButtons & host != 0)
                .fold(0, |all, (_, bit)| all | bit),
            left_trigger: f32::from(pad.bLeftTrigger) / 255.0,
            right_trigger: f32::from(pad.bRightTrigger) / 255.0,
            left_x: stick(pad.sThumbLX),
            left_y: stick(pad.sThumbLY),
            right_x: stick(pad.sThumbRX),
            right_y: stick(pad.sThumbRY),
        }
    }

    /// Button presses and analog input outside the XInput dead zones, in
    /// `PadState` units. This never changes the input the title receives.
    fn pad_active(pad: PadState) -> bool {
        let outside = |x: f32, y: f32, dead_zone: u16| {
            let radius = f32::from(dead_zone) / f32::from(i16::MAX);
            x * x + y * y > radius * radius
        };
        let trigger = f32::from(XINPUT_GAMEPAD_TRIGGER_THRESHOLD) / f32::from(u8::MAX);
        pad.buttons != 0
            || pad.left_trigger > trigger
            || pad.right_trigger > trigger
            || outside(pad.left_x, pad.left_y, XINPUT_GAMEPAD_LEFT_THUMB_DEADZONE)
            || outside(
                pad.right_x,
                pad.right_y,
                XINPUT_GAMEPAD_RIGHT_THUMB_DEADZONE,
            )
    }

    #[derive(Default)]
    struct PadActivity {
        last_reset: Option<Instant>,
    }

    impl PadActivity {
        /// Checks all physical pads once per poll, then returns slot zero
        /// with the scripted keys it would get anyway.
        fn first_pad(
            &mut self,
            pads: &[Option<PadState>; PADS],
            clock: impl FnOnce() -> Instant,
            is_foreground: impl FnOnce() -> bool,
            reset_idle: impl FnOnce(),
            scripted_keys: impl FnOnce() -> Vec<u8>,
        ) -> Option<PadState> {
            if pads.iter().flatten().copied().any(pad_active) {
                let now = clock();
                if self
                    .last_reset
                    .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(1))
                    && is_foreground()
                {
                    reset_idle();
                    self.last_reset = Some(now);
                }
            }
            let mut pad = pads[0]?;
            // Scripted keys also press the first pad's buttons: with a real
            // pad connected, the title's start screen sees no stand-in pad.
            for vk in scripted_keys() {
                if let Some(&(_, button)) = FALLBACK_BUTTONS.iter().find(|(key, _)| *key == vk) {
                    pad.buttons |= button;
                }
            }
            Some(pad)
        }
    }

    fn reset_idle_timers() {
        // SAFETY: supported flags combined without ES_CONTINUOUS, so this
        // only restarts the current display and system idle timers.
        unsafe { SetThreadExecutionState(ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED) };
    }

    #[derive(Default)]
    pub(super) struct Host {
        empty_until: [Option<Instant>; PADS],
        shim_slots: [bool; PADS],
        mouse: MouseState,
        menu_pad: menu_pad::MenuPad,
        /// The input snapshot for this poll and the HID connection owning each slot.
        pads: [Option<PadState>; PADS],
        hid_slots: [Option<u64>; PADS],
        pad_activity: PadActivity,
    }

    impl Host {
        fn xinput(&mut self, slot: usize) -> Option<PadState> {
            if self.empty_until[slot].is_some_and(|until| Instant::now() < until) {
                return None;
            }
            let mut state = XINPUT_STATE::default();
            // SAFETY: room for the state.
            let through_shim = gameinput_shim()
                .is_some_and(|(get, _)| unsafe { get(slot as u32, &mut state) } == 0);
            self.shim_slots[slot] = through_shim;
            // `VICTORY_GAMEPAD_LOG=1`: say which path answered each slot, once per slot, so a pad
            // that does not work can be told apart from a pad that is not there. GameInput's own
            // XInput says 1167 for every slot when the system one does not see the pad at all.
            if std::env::var_os("VICTORY_GAMEPAD_LOG").is_some_and(|v| v == "1") {
                use std::sync::atomic::{AtomicU8, Ordering};
                static SAID: AtomicU8 = AtomicU8::new(0);
                if SAID.load(Ordering::Relaxed) & (1 << slot) == 0 {
                    let system = unsafe { XInputGetState(slot as u32, &mut state) };
                    SAID.fetch_or(1 << slot, Ordering::Relaxed);
                    if through_shim || system == 0 {
                        tracing::info!(
                            slot,
                            through = if through_shim { "Microsoft GameInput's XInput" } else { "the system XInput" },
                            buttons = format_args!("{:#x}", state.Gamepad.wButtons),
                            left_x = state.Gamepad.sThumbLX,
                            right_x = state.Gamepad.sThumbRX,
                            "VICTORY_GAMEPAD_LOG: a pad answered this slot"
                        );
                    } else {
                        tracing::info!(
                            slot,
                            system = system,
                            gameinput = "no pad in this slot either",
                            "VICTORY_GAMEPAD_LOG: no pad answered this slot"
                        );
                    }
                }
            }
            if !self.shim_slots[slot] && unsafe { XInputGetState(slot as u32, &mut state) } != 0 {
                self.empty_until[slot] = Some(Instant::now() + EMPTY_SLOT_RECHECK);
                return None;
            }
            self.empty_until[slot] = None;
            Some(convert(&state.Gamepad))
        }
    }

    impl Source for Host {
        fn mouse(&mut self) -> Option<MouseState> {
            let menu_open = victory_gpu::SETTINGS_MENU_OPEN.load(std::sync::atomic::Ordering::Relaxed);
            let delta = crate::modules::lifecycle::captured_mouse_delta(menu_open)?;
            let buttons = if menu_open {
                0
            } else {
                [0x01, 0x02, 0x04, 0x05, 0x06].into_iter().enumerate()
                    // SAFETY: virtual-key state query.
                    .fold(0, |bits, (i, vk)| bits | ((unsafe { GetAsyncKeyState(vk) } < 0) as u32) << i)
            };
            Some(super::apply_mouse_sample(&mut self.mouse, delta, buttons, menu_open))
        }
        fn overlay(&mut self, pads: &[Option<PadState>; PADS], keys: &[KeyState]) -> PadOverlay {
            use windows_sys::Win32::UI::Input::KeyboardAndMouse::{VK_XBUTTON1, VK_XBUTTON2};

            let f1_open = victory_gpu::SETTINGS_MENU_OPEN.load(std::sync::atomic::Ordering::Relaxed);
            let prev_f1_open = super::WAS_MENU_OPEN.swap(f1_open, Ordering::Relaxed);
            if f1_open || prev_f1_open {
                crate::mousehook::sync_vehicle_auto_center_from_env();
            }
            let focused = focused_window();
            if let Some(hwnd) = focused {
                super::GAME_HWND.store(hwnd as usize, Ordering::Relaxed);
            }
            let map_active = crate::mousehook::is_map_active();
            let in_menu = crate::mousehook::is_menu_or_paused();
            let want = super::should_capture_mouse(
                super::native_mouse_enabled(),
                super::USER_WANT_CAPTURE.load(Ordering::Relaxed),
                focused.is_some(),
                in_menu,
            );
            super::apply_effective_capture(focused.unwrap_or(std::ptr::null_mut()), want, false);
            let seat = crate::mousehook::vehicle_seat();
            let wheel_active = crate::mousehook::is_radial_wheel_active();
            let mode = super::resolve_input_mode(
                f1_open,
                map_active,
                in_menu,
                wheel_active,
                super::mouse_captured(),
            );

            // SAFETY: plain async key state queries for button release / entry-exit swallow.
            let (phys_lmb, phys_rmb, phys_mmb, phys_xb1, phys_xb2) = unsafe {
                (
                    GetAsyncKeyState(i32::from(VK_LBUTTON)) < 0,
                    GetAsyncKeyState(i32::from(VK_RBUTTON)) < 0,
                    GetAsyncKeyState(i32::from(VK_MBUTTON)) < 0,
                    GetAsyncKeyState(i32::from(VK_XBUTTON1)) < 0,
                    GetAsyncKeyState(i32::from(VK_XBUTTON2)) < 0,
                )
            };

            let ui_mode = if focused.is_some() {
                super::resolve_ui_mode(f1_open, super::menu_mouse_enabled(), map_active, in_menu)
            } else {
                super::UiMode::None
            };
            let ui_ctx = super::ui_step_ctx();
            let (ui_pad, drag_ended) = {
                let mut ui = super::lock(&super::UI_STATE);
                let transition_drag_ended =
                    ui.sync_mode(ui_mode, phys_lmb, phys_rmb, phys_mmb);
                if ui_mode != super::UiMode::Map {
                    super::set_map_mouse_cursor_active(false);
                }
                if transition_drag_ended || ui_mode != super::UiMode::Map {
                    super::clear_map_inputs();
                }
                let (pad, step_drag_ended) = ui.step(
                    ui_mode,
                    ui_ctx,
                    super::PhysMouseButtons {
                        lmb: phys_lmb,
                        rmb: phys_rmb,
                        mmb: phys_mmb,
                        xb1: phys_xb1,
                        xb2: phys_xb2,
                    },
                );
                (pad, transition_drag_ended || step_drag_ended)
            };
            if drag_ended && let Some(hwnd) = focused {
                super::notify_window_cursor(hwnd);
            }

            match mode {
                super::InputMode::F1Menu | super::InputMode::Idle => {
                    super::clear_map_inputs();
                    PadOverlay {
                        seat,
                        ..Default::default()
                    }
                }
                super::InputMode::Map => {
                    let mut pad = ui_pad;
                    if !crate::mousehook::map_drag_hook_active() {
                        let (dx, dy) = super::take_map_drag_delta();
                        let (lx, ly) = super::map_drag_stick_fallback(
                            dx,
                            dy,
                            super::map_drag_sensitivity(),
                            super::map_drag_invert(),
                        );
                        pad.left_x = lx;
                        pad.left_y = ly;
                    }
                    PadOverlay {
                        pad,
                        seat,
                        ..Default::default()
                    }
                }
                super::InputMode::Menu => {
                    super::clear_map_inputs();
                    PadOverlay {
                        pad: ui_pad,
                        seat,
                        ..Default::default()
                    }
                }
                super::InputMode::RadialWheel | super::InputMode::Gameplay => {
                    super::clear_map_inputs();
                    if !phys_lmb {
                        super::SWALLOW_LMB.store(false, Ordering::Relaxed);
                    }
                    if !phys_rmb {
                        super::SWALLOW_RMB.store(false, Ordering::Relaxed);
                    }
                    if !phys_mmb {
                        super::SWALLOW_MMB.store(false, Ordering::Relaxed);
                    }
                    let lmb = phys_lmb && !super::SWALLOW_LMB.load(Ordering::Relaxed);
                    let rmb = phys_rmb && !super::SWALLOW_RMB.load(Ordering::Relaxed);
                    let mmb = phys_mmb && !super::SWALLOW_MMB.load(Ordering::Relaxed);
                    let (buttons, left_trigger, right_trigger) =
                        super::overlay_mouse_mapping(seat, wheel_active, lmb, rmb, mmb);

                    let wheel = {
                        let mut ws = super::lock(&super::WHEEL_STATE);
                        if wheel_active || ws.active {
                            let dx = super::RAW_DX.swap(0, Ordering::AcqRel);
                            let dy = super::RAW_DY.swap(0, Ordering::AcqRel);
                            *super::lock(&super::BLEND_LATCH) = (0, 0, 0, 0);
                            let (base_lt, base_rt) = super::effective_base_triggers(
                                super::one_pad(),
                                pads,
                                keys,
                                seat,
                                left_trigger,
                                right_trigger,
                            );
                            let ctx = super::WheelStepCtx {
                                now_us: super::now(),
                                engine_time_ms: crate::mousehook::engine_time_ms(),
                                pad_delivered_ts: super::PAD_DELIVERED_TS.load(Ordering::Relaxed),
                                base_lt,
                                base_rt,
                            };
                            super::step_radial_wheel(
                                &mut ws,
                                wheel_active,
                                dx,
                                dy,
                                super::wheel_sensitivity(),
                                ctx,
                            )
                        } else {
                            super::RadialWheelOut::default()
                        }
                    };
                    PadOverlay {
                        pad: PadState {
                            buttons,
                            left_trigger,
                            right_trigger,
                            right_x: wheel.right_x,
                            right_y: wheel.right_y,
                            ..Default::default()
                        },
                        lt_override: wheel.lt_override,
                        rt_override: wheel.rt_override,
                        seat,
                    }
                }
            }
        }

        fn pad(&mut self, slot: usize) -> Option<PadState> {
            if controls() == Controls::Keyboard {
                return None;
            }
            // XInput first; HID pads take the slots XInput leaves free: PlayStation pads (PS4
            // and PS5; `VICTORY_DUALSENSE`: 0 off, 1 both) and generic ones (no-name USB pads
            // and the like; `VICTORY_GENERIC_PADS=0` off), which follow `VICTORY_DUALSENSE`'s
            // 1 too. The F1 menu's DualSense source: both, no XInput.
            if slot == 0 {
                use super::playstation::Mode;
                let dualsense_only = controls() == Controls::DualSense;
                let route = XInputRoute::for_poll(
                    dualsense_only,
                    super::native_mouse_enabled(),
                    super::mnk::enabled(),
                );
                let xinput = if route == XInputRoute::Gameplay {
                    std::array::from_fn(|slot| self.xinput(slot))
                } else {
                    [None; PADS]
                };
                let sony = if dualsense_only { Mode::Both } else { super::playstation::mode() };
                let generic = super::generic::enabled();
                let hid_mode = if sony == Mode::Off && generic { Mode::Auto } else { sony };
                let previous_hid = self.hid_slots[0];
                self.pads = super::playstation::slots(hid_mode, xinput, &mut self.hid_slots, || {
                    let mut pads =
                        if sony == Mode::Off { Vec::new() } else { super::playstation::pads() };
                    if generic {
                        pads.extend(super::generic::pads());
                    }
                    pads
                });
                // A Stadia controller takes the first slot XInput and the
                // PlayStation pads leave empty (`VICTORY_HID_PADS=0`: not).
                if let Some(stadia) = super::stadia::latest()
                    && let Some(free) = self.pads.iter_mut().find(|p| p.is_none())
                {
                    *free = Some(stadia);
                }
                let mode = victory_gpu::settings_pad_mode();
                // XInput and Sony HID can trade slot zero without an empty sample in between.
                if mode != victory_gpu::SettingsPadMode::Off && previous_hid != self.hid_slots[0] {
                    self.menu_pad.disconnected(victory_gpu::settings_pad_key);
                }
                let mut menu_only;
                // A legacy-MNK menu sample must not enter the gameplay snapshot.
                let input = if route == XInputRoute::MenuOnly
                    && mode != victory_gpu::SettingsPadMode::Off
                    && self.pads[0].is_none()
                {
                    menu_only = self.xinput(0);
                    &mut menu_only
                } else {
                    &mut self.pads[0]
                };
                self.menu_pad.filter(
                    input,
                    mode,
                    || {
                        let (open, pending) = victory_gpu::settings_pad_capture();
                        (focused(), open, pending)
                    },
                    Instant::now,
                    victory_gpu::settings_pad_key,
                );
                return self.pad_activity.first_pad(
                    &self.pads,
                    Instant::now,
                    focused,
                    reset_idle_timers,
                    scripted,
                );
            }
            self.pads[slot]
        }

        fn keys(&mut self) -> Vec<KeyState> {
            // The F1 settings menu takes the keyboard while it is shown.
            if matches!(controls(), Controls::Gamepad | Controls::DualSense)
                || victory_gpu::SETTINGS_MENU_OPEN.load(std::sync::atomic::Ordering::Relaxed)
            {
                return Vec::new();
            }
            let mut down = scripted();
            let scripted_keys = down.len();
            if focused() {
                // Left/right modifier keys only, as devices report them; no
                // mouse buttons (below 0x08).
                let held: Vec<u8> = (0x08..=0xFE_u8)
                    .filter(|vk| !(0x10..=0x12).contains(vk) && !down.contains(vk))
                    // SAFETY: plain queries.
                    .filter(|&vk| unsafe { GetAsyncKeyState(i32::from(vk)) } < 0)
                    .collect();
                down.extend(held);
            }
            down.into_iter()
                .enumerate()
                .map(|(i, vk)| KeyState {
                    // A scripted letter is the stand-in pad's key of that
                    // name, where a US layout has it (`pad_key`).
                    scan_code: (i < scripted_keys).then_some(vk).and_then(super::letter_position).unwrap_or_else(|| {
                        // SAFETY: plain query.
                        unsafe { MapVirtualKeyW(u32::from(vk), MAPVK_VK_TO_VSC_EX) }
                    }),
                    virtual_key: vk,
                    // shortcut: no characters (code point 0);
                    // the title reads scan codes and virtual keys only.
                    ..Default::default()
                })
                .collect()
        }

        fn rumble(&mut self, slot: usize, low: u16, high: u16) {
            // A slot a HID pad has is one XInput left empty. Generic pads do not rumble.
            if let Some(id) = self.hid_slots[slot] {
                if id & super::generic::ID == 0 {
                    super::playstation::rumble(id, low, high);
                }
                return;
            }
            if matches!(controls(), Controls::Keyboard | Controls::DualSense) {
                return;
            }
            let speeds = XINPUT_VIBRATION {
                wLeftMotorSpeed: low,
                wRightMotorSpeed: high,
            };
            // SAFETY: a valid vibration; an empty slot just fails.
            unsafe {
                if self.shim_slots[slot] && let Some((_, set)) = gameinput_shim() {
                    set(slot as u32, &speeds);
                } else {
                    XInputSetState(slot as u32, &speeds);
                }
            }
        }
    }

    /// A scripted key's virtual key: a letter, a digit, or `Enter`, `Esc`,
    /// `Tab`, `Back`, `Up`, `Down`, `Left`, `Right`.
    fn key_code(name: &str) -> Option<u8> {
        Some(match name.trim() {
            "Enter" => 0x0D,
            "Esc" => 0x1B,
            "Tab" => 0x09,
            "Back" => 0x08,
            "Up" => 0x26,
            "Down" => 0x28,
            "Left" => 0x25,
            "Right" => 0x27,
            k if k.len() == 1 && k.as_bytes()[0].is_ascii_alphanumeric() => k.as_bytes()[0].to_ascii_uppercase(),
            _ => return None,
        })
    }

    /// `VICTORY_KEYS_FROM=world`: scripted keys count from the world's first
    /// frame (the first of 500 draws or more, `victory_gpu::world_since`)
    /// instead of from when input starts, and none is pressed before it. A
    /// route then begins at the same place whatever the loading took.
    fn from_world() -> bool {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| {
            let on = std::env::var("VICTORY_KEYS_FROM").is_ok_and(|v| v.trim().eq_ignore_ascii_case("world"));
            if on {
                tracing::info!("scripted keys count from the world's first frame (VICTORY_KEYS_FROM=world)");
            }
            on
        })
    }

    /// What `VICTORY_KEYS` times count from: when input started, or with
    /// [`from_world`] the world's first frame (none before it).
    fn script_base(start: Instant, world: Option<Instant>, from_world: bool) -> Option<Instant> {
        if from_world { world } else { Some(start) }
    }

    /// Debugging aid: `VICTORY_KEYS=<seconds>:<key>,...` holds each key for
    /// 0.2 s that long after input starts (`<from>-<to>:<key>`: all that
    /// time; with `VICTORY_KEYS_FROM=world`, after the world's first frame),
    /// with or without focus. Keys as [`key_code`] names them (the stand-in
    /// pad's table maps them to buttons). Also the keys of [`live`]
    /// (`VICTORY_KEYS_FILE`).
    fn scripted() -> Vec<u8> {
        static SCRIPT: LazyLock<(Instant, Vec<(Duration, Duration, u8)>)> = LazyLock::new(|| {
            let list = std::env::var("VICTORY_KEYS").unwrap_or_default();
            let keys = list.split(',').filter_map(|entry| {
                let (at, key) = entry.split_once(':')?;
                let vk = key_code(key)?;
                let time = |t: &str| Duration::try_from_secs_f64(t.trim().parse().ok()?).ok();
                let (from, to) = match at.split_once('-') {
                    Some((from, to)) => (time(from)?, time(to)?),
                    None => (time(at)?, time(at)? + Duration::from_millis(200)),
                };
                Some((from, to, vk))
            });
            (Instant::now(), keys.collect())
        });
        let (start, keys) = &*SCRIPT;
        let mut down: Vec<u8> = match script_base(*start, victory_gpu::world_since(), from_world()) {
            Some(base) => {
                let now = base.elapsed();
                keys.iter().filter(|&&(from, to, _)| (from..to).contains(&now)).map(|&(_, _, vk)| vk).collect()
            }
            None => Vec::new(),
        };
        for vk in live() {
            if !down.contains(&vk) {
                down.push(vk);
            }
        }
        down
    }

    /// A key [`live`] holds: from `from` for `hold`.
    struct LiveKey {
        from: Instant,
        hold: Duration,
        vk: u8,
    }

    /// One line of `VICTORY_KEYS_FILE`: `<key> [<hold s> [<after s>]]`, held
    /// 0.2 s by default, starting `after` seconds after it is read (0 by
    /// default). `None` for a line that says nothing of the kind.
    fn live_line(line: &str, read: Instant) -> Option<LiveKey> {
        let mut words = line.split_whitespace();
        let vk = key_code(words.next()?)?;
        let mut seconds = || words.next().and_then(|w| w.parse::<f64>().ok()).and_then(|s| Duration::try_from_secs_f64(s).ok());
        let hold = seconds().unwrap_or(Duration::from_millis(200)).min(Duration::from_secs(60));
        let after = seconds().unwrap_or_default().min(Duration::from_secs(600));
        Some(LiveKey { from: read + after, hold, vk })
    }

    /// Debugging aid for a driver outside the process:
    /// `VICTORY_KEYS_FILE=<file>`, a text file the driver appends lines to
    /// while the title runs, each `<key> [<hold seconds> [<after seconds>]]`
    /// (keys as [`key_code`] names them), e.g. `Enter`, `W 3` (walk ahead for
    /// three seconds) or `Enter 0.2 5`. A thread of ours reads what was
    /// appended every 50 ms; lines in the file before the run are skipped.
    /// With or without focus, as [`scripted`]; not held back by
    /// `VICTORY_KEYS_FROM` (a driver passes the menus this way). The keys
    /// held now.
    fn live() -> Vec<u8> {
        use std::io::{Read, Seek, SeekFrom};
        use std::sync::Mutex;
        static KEYS: Mutex<Vec<LiveKey>> = Mutex::new(Vec::new());
        static STARTED: std::sync::Once = std::sync::Once::new();
        STARTED.call_once(|| {
            let Some(path) = std::env::var_os("VICTORY_KEYS_FILE") else { return };
            tracing::info!(file = %std::path::Path::new(&path).display(), "keys are read from a file as it grows (VICTORY_KEYS_FILE)");
            let _ = std::thread::Builder::new().name("victory-keys-file".into()).spawn(move || {
                // Skip what is there already.
                let mut at = std::fs::metadata(&path).map_or(0, |m| m.len());
                let mut rest = String::new();
                loop {
                    std::thread::sleep(Duration::from_millis(50));
                    let Ok(mut file) = std::fs::File::open(&path) else { continue };
                    let len = file.metadata().map_or(0, |m| m.len());
                    if len < at {
                        // Emptied or replaced: read it from the start.
                        at = 0;
                        rest.clear();
                    }
                    if len == at || file.seek(SeekFrom::Start(at)).is_err() {
                        continue;
                    }
                    let mut bytes = Vec::new();
                    let Ok(n) = file.read_to_end(&mut bytes) else { continue };
                    at += n as u64;
                    rest.push_str(&String::from_utf8_lossy(&bytes));
                    let read = Instant::now();
                    // Whole lines only; a line still being written waits.
                    let Some(end) = rest.rfind('\n') else { continue };
                    let lines: String = rest.drain(..=end).collect();
                    let mut keys = KEYS.lock().unwrap_or_else(|e| e.into_inner());
                    for line in lines.lines().filter(|l| !l.trim().is_empty()) {
                        match live_line(line, read) {
                            Some(key) => keys.push(key),
                            None => tracing::warn!(line, "VICTORY_KEYS_FILE: not a key line"),
                        }
                    }
                }
            });
        });
        let now = Instant::now();
        let mut keys = KEYS.lock().unwrap_or_else(|e| e.into_inner());
        keys.retain(|k| now < k.from + k.hold);
        keys.iter().filter(|k| k.from <= now).map(|k| k.vk).collect()
    }

    #[test]
    fn live_key_lines() {
        let t = Instant::now();
        let k = live_line("Enter", t).unwrap();
        assert_eq!((k.vk, k.from, k.hold), (0x0D, t, Duration::from_millis(200)));
        let k = live_line("  w 3  ", t).unwrap();
        assert_eq!((k.vk, k.hold), (b'W', Duration::from_secs(3)));
        let k = live_line("Up 0.5 2", t).unwrap();
        assert_eq!((k.vk, k.from, k.hold), (0x26, t + Duration::from_secs(2), Duration::from_millis(500)));
        // Holds are kept to a minute; unknown keys and bad numbers say nothing or fall back.
        assert_eq!(live_line("S 999", t).unwrap().hold, Duration::from_secs(60));
        assert_eq!(live_line("D x", t).unwrap().hold, Duration::from_millis(200));
        assert!(live_line("Shift", t).is_none());
        assert!(live_line("", t).is_none());
    }

    #[test]
    fn keys_from_the_world() {
        let t = Instant::now();
        let world = t + Duration::from_secs(90);
        // VICTORY_KEYS: from input's start, or from the world (nothing before it).
        assert_eq!(script_base(t, None, false), Some(t));
        assert_eq!(script_base(t, Some(world), false), Some(t));
        assert_eq!(script_base(t, None, true), None);
        assert_eq!(script_base(t, Some(world), true), Some(world));
    }

    /// The foreground window is one of ours (the title's or our fallback).
    fn focused() -> bool {
        focused_window().is_some()
    }

    fn focused_window() -> Option<HWND> {
        let mut process = 0;
        // SAFETY: plain queries; a null window gives process 0.
        unsafe {
            let window = GetForegroundWindow();
            GetWindowThreadProcessId(window, &mut process);
            (process == GetCurrentProcessId()).then_some(window)
        }
    }

    #[test]
    fn all_physical_pad_slots_share_one_idle_reset_per_second() {
        let mut activity = PadActivity::default();
        let start = Instant::now();
        let pressed = Some(PadState {
            buttons: A,
            ..Default::default()
        });
        let pads = [None, pressed, pressed, None];
        let mut resets = 0;
        for (ms, expected) in [(0, 1), (999, 1), (1000, 2)] {
            let first = activity.first_pad(
                &pads,
                || start + Duration::from_millis(ms),
                || true,
                || resets += 1,
                Vec::new,
            );
            assert_eq!(first, None);
            assert_eq!(resets, expected);
        }
    }

    #[test]
    fn pad_idle_reset_uses_normalized_xinput_thresholds() {
        let quiet = PadState {
            left_x: 7848.0 / 32767.0,
            right_y: -8689.0 / 32767.0,
            left_trigger: 30.0 / 255.0,
            right_trigger: 29.0 / 255.0,
            ..Default::default()
        };
        let mut activity = PadActivity::default();
        for pads in [[None; PADS], [Some(quiet); PADS]] {
            assert_eq!(
                activity.first_pad(
                    &pads,
                    Instant::now,
                    || true,
                    || panic!("idle input reset the timers"),
                    Vec::new,
                ),
                pads[0]
            );
        }
        for pad in [
            PadState {
                left_x: 7850.0 / 32767.0,
                ..quiet
            },
            PadState {
                right_y: -8690.0 / 32767.0,
                ..quiet
            },
            PadState {
                left_trigger: 31.0 / 255.0,
                ..quiet
            },
            PadState {
                right_trigger: 31.0 / 255.0,
                ..quiet
            },
            PadState {
                left_x: 0.2,
                left_y: 0.2,
                ..quiet
            },
        ] {
            assert!(pad_active(pad));
        }
    }

    #[test]
    fn a_background_pad_does_not_reset_idle_or_delay_the_first_foreground_reset() {
        let mut activity = PadActivity::default();
        let now = Instant::now();
        let pad = Some(PadState {
            buttons: B,
            ..Default::default()
        });
        let pads = [pad, None, None, None];
        let mut resets = 0;
        for (foreground, expected) in [(false, 0), (true, 1)] {
            let first = activity.first_pad(&pads, || now, || foreground, || resets += 1, Vec::new);
            assert_eq!(first, pad);
            assert_eq!(resets, expected);
        }
    }

    #[test]
    fn scripted_buttons_are_delivered_without_resetting_idle() {
        let mut activity = PadActivity::default();
        let pads = [Some(PadState::default()), None, None, None];
        let first = activity.first_pad(
            &pads,
            Instant::now,
            || true,
            || panic!("a scripted button reset the timers"),
            || vec![0x0D], // Enter -> A
        );
        assert_eq!(
            first,
            Some(PadState {
                buttons: A,
                ..Default::default()
            })
        );
        assert_eq!(pads[0], Some(PadState::default()));
    }

    #[test]
    fn host_pads_convert_to_console_pads() {
        let pad = XINPUT_GAMEPAD {
            wButtons: XINPUT_GAMEPAD_A | XINPUT_GAMEPAD_START | XINPUT_GAMEPAD_DPAD_LEFT,
            bLeftTrigger: 255,
            sThumbLX: -32768,
            sThumbLY: 32767,
            ..Default::default()
        };
        let state = convert(&pad);
        assert_eq!(state.buttons, A | MENU | LEFT);
        assert_eq!(
            (
                state.left_trigger,
                state.left_x,
                state.left_y,
                state.right_x
            ),
            (1.0, -1.0, 1.0, 0.0)
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::HleResolver;
    use crate::HostPolicy;
    use victory_loader::Provenance;
    use victory_pe::ImportSymbol;

    /// The eight entries after the table's first `old_len` (what it had
    /// before they were added) are there, are all different and answer like
    /// the table's unwritten ones: `E_NOTIMPL`, or 0 for a reading's.
    fn assert_room<const N: usize>(table: &super::Table<N>, old_len: usize, reading: bool) {
        assert!(N >= old_len + 8, "{N} entries, {old_len} before");
        let spare = &table.0[old_len..old_len + 8];
        for (i, &entry) in spare.iter().enumerate() {
            assert!(!entry.is_null(), "entry {}", old_len + i);
            assert!(!spare[..i].contains(&entry), "entry {i} repeats");
            if reading {
                type Spare = extern "system" fn(*const std::ffi::c_void) -> usize;
                // SAFETY: a spare entry, which takes the object and returns a value.
                let spare: Spare = unsafe { std::mem::transmute(entry) };
                assert_eq!(spare(std::ptr::null()), 0);
            } else {
                type Spare = extern "system" fn(*const std::ffi::c_void) -> i32;
                // SAFETY: a spare entry, which takes the object and returns a result.
                let spare: Spare = unsafe { std::mem::transmute(entry) };
                assert_eq!(spare(std::ptr::null()), super::E_NOTIMPL);
            }
        }
    }

    #[test]
    fn the_input_table_has_room_after_its_last_method() {
        assert_room(&super::INPUT, 22, false);
    }

    #[test]
    fn the_device_table_has_room_after_its_last_method() {
        // 0xa0 is the last of the table, 21 entries.
        assert_room(&super::DEVICE, 21, false);
    }

    #[test]
    fn the_reading_table_has_room_after_its_last_method() {
        assert_room(&super::READING, 25, true);
    }

    #[derive(Default)]
    struct FakeHost {
        mouse: Option<MouseState>,
        pads: [Option<PadState>; PADS],
        overlay: PadState,
        lt_override: Option<f32>,
        rt_override: Option<f32>,
        seat: VehicleSeat,
        keys: Vec<KeyState>,
        rumble: Vec<(usize, u16, u16)>,
    }

    struct Fake(Arc<Mutex<FakeHost>>);

    impl Source for Fake {
        fn mouse(&mut self) -> Option<MouseState> { self.0.lock().unwrap().mouse }
        fn pad_overlay(&mut self) -> PadState {
            self.0.lock().unwrap().overlay
        }
        fn overlay(&mut self, _pads: &[Option<PadState>; PADS], _keys: &[KeyState]) -> PadOverlay {
            let h = self.0.lock().unwrap();
            PadOverlay {
                pad: h.overlay,
                lt_override: h.lt_override,
                rt_override: h.rt_override,
                seat: h.seat,
            }
        }

        fn pad(&mut self, slot: usize) -> Option<PadState> {
            self.0.lock().unwrap().pads[slot]
        }
        fn keys(&mut self) -> Vec<KeyState> {
            self.0.lock().unwrap().keys.clone()
        }
        fn rumble(&mut self, slot: usize, low: u16, high: u16) {
            self.0.lock().unwrap().rumble.push((slot, low, high));
        }
    }

    fn fake() -> (&'static Hub, Arc<Mutex<FakeHost>>) {
        fake_with(false)
    }

    fn fake_with(one_pad: bool) -> (&'static Hub, Arc<Mutex<FakeHost>>) {
        let host = Arc::new(Mutex::new(FakeHost::default()));
        let hub = Hub::new(Box::new(Fake(Arc::clone(&host))), one_pad);
        hub.poll();
        (hub, host)
    }

    fn key(virtual_key: u8) -> KeyState {
        KeyState {
            scan_code: letter_position(virtual_key).unwrap_or(u32::from(virtual_key) + 0x100),
            virtual_key,
            ..Default::default()
        }
    }

    fn slot<F: Copy, T>(object: *const T, offset: usize) -> F {
        // SAFETY: our objects start with their table, which has the slot.
        let f = unsafe { *(*(object as *const *const *const ())).add(offset / 8) };
        // SAFETY: the caller names the slot's signature.
        unsafe { std::mem::transmute_copy(&f) }
    }

    /// Device callbacks seen: device index, current and previous status.
    type Log = Mutex<Vec<(usize, u32, u32)>>;

    extern "system" fn record(
        _token: u64,
        context: *mut c_void,
        device: *const Device,
        _timestamp: u64,
        current: u32,
        previous: u32,
    ) {
        // SAFETY: the test passes its log and one of the hub's devices.
        let (log, index) = unsafe { (&*(context as *const Log), (*device).index) };
        log.lock().unwrap().push((index, current, previous));
    }

    fn register(hub: &Hub, kind: u32, enumeration: u32, log: &Log) -> u64 {
        type Register = extern "system" fn(
            This,
            *const Device,
            u32,
            u32,
            u32,
            *mut c_void,
            Option<DeviceCallback>,
            *mut u64,
        ) -> HRESULT;
        let mut token = 0;
        let context = log as *const Log as *mut c_void;
        let register = slot::<Register, _>(&hub.object, 0x48);
        let hr = register(
            &hub.object,
            std::ptr::null(),
            kind,
            1,
            enumeration,
            context,
            Some(record),
            &mut token,
        );
        assert_eq!(hr, S_OK);
        assert_ne!(token, 0);
        token
    }

    fn result(hr: HRESULT, out: *const c_void) -> Result<*const Reading, HRESULT> {
        if hr == S_OK {
            Ok(out.cast())
        } else {
            assert!(out.is_null());
            Err(hr)
        }
    }

    fn current(hub: &Hub, kind: u32, device: usize) -> Result<*const Reading, HRESULT> {
        type Current = extern "system" fn(This, u32, *const Device, Out) -> HRESULT;
        let mut out = std::ptr::null();
        let hr = slot::<Current, _>(&hub.object, 0x20)(
            &hub.object,
            kind,
            &hub.devices[device],
            &mut out,
        );
        result(hr, out)
    }

    fn walk(hub: &Hub, offset: usize, from: *const Reading) -> Result<*const Reading, HRESULT> {
        type Walk = extern "system" fn(This, *const Reading, u32, *const Device, Out) -> HRESULT;
        let mut out = std::ptr::null();
        let device = reading(from).device;
        let hr =
            slot::<Walk, _>(&hub.object, offset)(&hub.object, from, GAMEPAD_KIND, device, &mut out);
        result(hr, out)
    }

    fn pad(reading: *const Reading) -> PadState {
        let mut state = PadState::default();
        let get =
            slot::<extern "system" fn(*const Reading, *mut PadState) -> bool, _>(reading, 0xb0);
        assert!(get(reading, &mut state));
        state
    }

    fn stamp(reading: *const Reading) -> (u64, u64) {
        let time = slot::<extern "system" fn(*const Reading) -> u64, _>(reading, 0x28);
        let sequence = slot::<extern "system" fn(*const Reading, u32) -> u64, _>(reading, 0x20);
        (time(reading), sequence(reading, GAMEPAD_KIND))
    }

    fn release(reading: *const Reading) {
        slot::<extern "system" fn(*const Reading) -> u32, _>(reading, 0x10)(reading);
    }

    #[test]
    fn ordinal_one_resolves_to_create() {
        let r = HleResolver::new(HostPolicy::none());
        assert_eq!(
            r.classify("GameInput.dll", &ImportSymbol::Ordinal(1)),
            Some(Provenance::Hle)
        );
        assert_eq!(r.classify("GameInput.dll", &ImportSymbol::Ordinal(2)), None);
    }

    #[test]
    fn mouse_readings_connect_and_disconnect_in_both_pad_modes() {
        for one_pad in [false, true] {
            let (hub, host) = fake_with(one_pad);
            let log = Log::default();
            register(hub, MOUSE_KIND, 2, &log);
            assert!(log.lock().unwrap().is_empty());
            let sample = MouseState { position_x: 30, position_y: -12, buttons: 1, ..Default::default() };
            host.lock().unwrap().mouse = Some(sample);
            hub.poll();
            let r = current(hub, MOUSE_KIND, MOUSE).unwrap();
            let mut got = MouseState::default();
            let get = slot::<extern "system" fn(*const Reading, *mut MouseState) -> bool, _>(r, 0x80);
            assert!(get(r, &mut got));
            assert_eq!(got, sample);
            assert!(!get(r, std::ptr::null_mut()));
            release(r);
            host.lock().unwrap().mouse = None;
            hub.poll();
            assert_eq!(current(hub, MOUSE_KIND, MOUSE), Err(DEVICE_DISCONNECTED));
            assert_eq!(*log.lock().unwrap(), [(MOUSE, STATUS_CONNECTED, 0), (MOUSE, 0, STATUS_CONNECTED)]);
        }
    }

    #[test]
    fn mouse_motion_turns_the_right_stick() {
        let config = LookConfig { on: true, sens: 0.1, floor: 0.25, invert_y: false };
        let mut look = MouseLook::default();
        let at = |x, y, buttons| Some(MouseState { position_x: x, position_y: y, buttons, ..Default::default() });
        // The first sample only sets the reference.
        assert_eq!(look.pad(at(100, 100, 0), &config), PadState::default());
        // Right and up: stick right and up, past the floor; left button: right trigger.
        let p = look.pad(at(120, 90, 0b01), &config);
        assert!(p.right_x > 0.25 && p.right_y > 0.25, "{p:?}");
        assert_eq!((p.right_trigger, p.left_trigger), (1.0, 0.0));
        // The mouse at rest: the stick eases back to the middle.
        for _ in 0..20 { look.pad(at(120, 90, 0), &config); }
        let p = look.pad(at(120, 90, 0b10), &config);
        assert_eq!((p.right_x, p.right_y, p.left_trigger), (0.0, 0.0, 1.0));
        // No mouse (window not focused): nothing, and no jump when it comes back.
        assert_eq!(look.pad(None, &config), PadState::default());
        assert_eq!(look.pad(at(500, 500, 0), &config), PadState::default());
        // Switched off.
        let off = LookConfig { on: false, ..config };
        assert_eq!(MouseLook::default().pad(at(0, 0, 1), &off), PadState::default());
    }

    #[test]
    fn mouse_motion_and_buttons_are_suppressed_while_settings_menu_is_open() {
        let mut mouse = MouseState::default();
        let active = apply_mouse_sample(&mut mouse, (12, -5), 0b11, false);
        assert_eq!(active, MouseState { position_x: 12, position_y: -5, buttons: 0b11, ..Default::default() });

        // Opening the F1 menu drops motion deltas and clears buttons while keeping position.
        let paused = apply_mouse_sample(&mut mouse, (40, 25), 0b01, true);
        assert_eq!(paused, MouseState { position_x: 12, position_y: -5, buttons: 0, ..Default::default() });

        // Closing the F1 menu resumes cleanly from the preserved position with no jump.
        let resumed = apply_mouse_sample(&mut mouse, (3, 4), 0b10, false);
        assert_eq!(resumed, MouseState { position_x: 15, position_y: -1, buttons: 0b10, ..Default::default() });
    }

    #[test]
    fn pads_connect_report_and_disconnect() {
        let (hub, host) = fake();
        let log = Log::default();
        register(hub, GAMEPAD_KIND, 2, &log);
        // Blocking enumeration ran before registration returned: with no
        // host pad the keyboard's stand-in is the only one.
        assert_eq!(*log.lock().unwrap(), [(FALLBACK, STATUS_CONNECTED, 0)]);

        host.lock().unwrap().pads[1] = Some(PadState {
            buttons: A,
            left_x: 0.5,
            ..Default::default()
        });
        hub.poll();
        assert_eq!(
            log.lock().unwrap()[1..],
            [(1, STATUS_CONNECTED, 0), (FALLBACK, 0, STATUS_CONNECTED)]
        );

        let first = current(hub, GAMEPAD_KIND, 1).unwrap();
        assert_eq!(pad(first).buttons, A);
        assert_eq!(pad(first).left_x, 0.5);
        // No change, no new reading.
        hub.poll();
        let again = current(hub, GAMEPAD_KIND, 1).unwrap();
        assert_eq!(again, first);
        release(again);

        std::thread::sleep(Duration::from_millis(2));
        host.lock().unwrap().pads[1].as_mut().unwrap().buttons = B;
        hub.poll();
        let second = current(hub, GAMEPAD_KIND, 1).unwrap();
        assert_eq!(pad(second).buttons, B);
        let (t1, s1) = stamp(first);
        let (t2, s2) = stamp(second);
        assert!(t2 > t1 && s2 == s1 + 1);
        assert!(t2 <= now());

        // The title's edge check: previous of current, and back again.
        assert_eq!(walk(hub, 0x30, second), Ok(first));
        assert_eq!(walk(hub, 0x28, first), Ok(second));
        assert_eq!(walk(hub, 0x28, second), Err(READING_NOT_FOUND));
        assert_eq!(walk(hub, 0x30, first), Err(READING_NOT_FOUND));
        for r in [first, first, second, second] {
            release(r);
        }

        host.lock().unwrap().pads[1] = None;
        hub.poll();
        assert_eq!(
            log.lock().unwrap()[3..],
            [(1, 0, STATUS_CONNECTED), (FALLBACK, STATUS_CONNECTED, 0)]
        );
        assert_eq!(current(hub, GAMEPAD_KIND, 1), Err(DEVICE_DISCONNECTED));
        // The stand-in is back, at rest.
        let rest = current(hub, GAMEPAD_KIND, FALLBACK).unwrap();
        assert_eq!(pad(rest), PadState::default());
        release(rest);
    }

    /// A pad a receiver answers for while it is switched off comes back as a
    /// success and an all-zero state. It is not a device the title can use:
    /// counting it as one takes the keyboard's stand-in pad away, and the
    /// title then waits for input from a pad nobody can press.
    #[test]
    fn an_all_zero_pad_is_not_a_device_the_title_can_use() {
        let (hub, host) = fake();
        let log = Log::default();
        register(hub, GAMEPAD_KIND, 2, &log);
        assert_eq!(*log.lock().unwrap(), [(FALLBACK, STATUS_CONNECTED, 0)]);

        // The receiver answers, the pad is off: still only the stand-in.
        host.lock().unwrap().pads[0] = Some(PadState::default());
        hub.poll();
        assert_eq!(*log.lock().unwrap(), [(FALLBACK, STATUS_CONNECTED, 0)]);

        // Its first input makes it a device.
        host.lock().unwrap().pads[0] = Some(PadState {
            buttons: A,
            ..Default::default()
        });
        hub.poll();
        assert_eq!(
            log.lock().unwrap()[1..],
            [(0, STATUS_CONNECTED, 0), (FALLBACK, 0, STATUS_CONNECTED)]
        );

        // At rest it stays connected: it has shown it is there.
        host.lock().unwrap().pads[0] = Some(PadState::default());
        hub.poll();
        assert_eq!(log.lock().unwrap().len(), 3);

        // The receiver stops answering: it goes, the stand-in returns.
        host.lock().unwrap().pads[0] = None;
        hub.poll();
        assert_eq!(
            log.lock().unwrap()[3..],
            [(0, 0, STATUS_CONNECTED), (FALLBACK, STATUS_CONNECTED, 0)]
        );
    }

    #[cfg(windows)]
    #[test]
    fn controller_prompts_unless_mouse_and_keyboard_is_on() {
        use super::{Controls, pads_only_for};
        assert!(pads_only_for(Controls::Auto, false), "AUTO with MOUSE AND KEYBOARD off");
        assert!(!pads_only_for(Controls::Auto, true), "AUTO with MOUSE AND KEYBOARD on");
        for mnk in [false, true] {
            assert!(pads_only_for(Controls::Gamepad, mnk));
            assert!(pads_only_for(Controls::DualSense, mnk));
            assert!(!pads_only_for(Controls::Keyboard, mnk));
        }
    }

    #[cfg(windows)]
    #[test]
    fn prompt_art_matches_the_active_input_path() {
        use super::{Controls, stock_key_prompts_for};
        // F1 AUTO: the launcher adds the profile when the user turns MNK on.
        assert!(!stock_key_prompts_for(Controls::Auto, false, false, false));
        assert!(stock_key_prompts_for(Controls::Auto, true, true, true));
        // An explicit controller mode wins even with native mouse and a profile.
        for mode in [Controls::Gamepad, Controls::DualSense] {
            assert!(!stock_key_prompts_for(mode, true, true, true));
        }
        assert!(stock_key_prompts_for(Controls::Keyboard, false, false, false));
        assert!(!stock_key_prompts_for(Controls::Keyboard, true, false, true));
        assert!(stock_key_prompts_for(Controls::Auto, true, false, false));
    }

    #[test]
    fn captured_mouse_drives_the_pad_without_exposing_a_mouse_device() {
        let (hub, _) = fake_with(true);
        let mut raw_mouse = MouseState::default();
        let poll = |sample, menu_open, pads, one_pad| {
            let routing = InputRouting { one_pad, pads_only: true, menu_open };
            hub.state().poll(&hub.devices, routing, pads, vec![key(b'W')], sample, PadOverlay::default());
            assert_eq!(current(hub, MOUSE_KIND, MOUSE), Err(DEVICE_DISCONNECTED));
            assert_eq!(current(hub, KEYBOARD_KIND, KEYBOARD), Err(DEVICE_DISCONNECTED));
            let slot = if one_pad { FALLBACK } else { 0 };
            let reading = current(hub, GAMEPAD_KIND, slot).unwrap();
            let state = pad(reading);
            release(reading);
            state
        };

        // No window capture, then the first focussed sample establishes a reference.
        let no_pads = [None; PADS];
        let neutral_look = |pad: PadState| {
            assert_eq!((pad.right_x, pad.right_y, pad.left_trigger, pad.right_trigger), (0.0, 0.0, 0.0, 0.0));
        };
        neutral_look(poll(None, false, no_pads, true));
        neutral_look(poll(Some(raw_mouse), false, no_pads, true));

        let physical_pad = PadState { buttons: A, left_x: -0.5, ..Default::default() };
        let physical = Some(physical_pad);
        let pads = std::array::from_fn(|slot| if slot == 0 { physical } else { None });
        let moved = apply_mouse_sample(&mut raw_mouse, (12, -8), 0b01, false);
        let pad = poll(Some(moved), false, pads, true);
        assert!(pad.right_x > 0.25 && pad.right_y > 0.25, "{pad:?}");
        assert_eq!((pad.buttons, pad.left_x, pad.left_y, pad.right_trigger), (A, -0.5, 1.0, 1.0));

        // F1 drops motion and clicks without moving the device reference.
        let menu = apply_mouse_sample(&mut raw_mouse, (1000, 1000), 0b11, true);
        assert_eq!((menu.position_x, menu.position_y), (moved.position_x, moved.position_y));
        neutral_look(poll(Some(menu), true, no_pads, true));
        neutral_look(poll(Some(menu), false, no_pads, true));
        let resumed = apply_mouse_sample(&mut raw_mouse, (-12, 8), 0b10, false);
        let pad = poll(Some(resumed), false, no_pads, true);
        assert!(pad.right_x < -0.25 && pad.right_y < -0.25, "{pad:?}");
        assert_eq!(pad.left_trigger, 1.0);

        // Focus loss drops the look, and reacquiring at a different position causes no jump.
        neutral_look(poll(None, false, no_pads, true));
        let reacquired = apply_mouse_sample(&mut raw_mouse, (1000, 1000), 0, false);
        neutral_look(poll(Some(reacquired), false, no_pads, true));

        // When the client wants individual devices, a physical pad owns its slot.
        let moved = apply_mouse_sample(&mut raw_mouse, (12, -8), 0b11, false);
        assert_eq!(poll(Some(moved), false, pads, false), physical_pad);
        assert_eq!(current(hub, GAMEPAD_KIND, FALLBACK), Err(DEVICE_DISCONNECTED));
    }

    #[test]
    fn keys_feed_the_keyboard_and_the_stand_in_pad() {
        let (hub, host) = fake();
        let log = Log::default();
        register(hub, KEYBOARD_KIND, 2, &log);
        assert_eq!(*log.lock().unwrap(), [(KEYBOARD, STATUS_CONNECTED, 0)]);

        let keys = vec![key(b'W'), key(0x0D), key(b'L'), key(b'C')];
        host.lock().unwrap().keys = keys.clone();
        hub.poll();
        let r = current(hub, KEYBOARD_KIND, KEYBOARD).unwrap();
        let count = slot::<extern "system" fn(*const Reading) -> u32, _>(r, 0x70);
        let state =
            slot::<extern "system" fn(*const Reading, u32, *mut KeyState) -> u32, _>(r, 0x78);
        assert_eq!(count(r), 4);
        let mut got = [KeyState::default(); 8];
        assert_eq!(state(r, 8, got.as_mut_ptr()), 4);
        assert_eq!(got[..4], keys[..]);
        release(r);

        let r = current(hub, GAMEPAD_KIND, FALLBACK).unwrap();
        assert_eq!(
            pad(r),
            PadState {
                buttons: A,
                left_y: 1.0,
                right_x: 1.0,
                right_trigger: 1.0,
                ..Default::default()
            }
        );
        release(r);
        // A keyboard reading is no gamepad reading.
        assert_eq!(current(hub, GAMEPAD_KIND, KEYBOARD), Err(READING_NOT_FOUND));
    }

    /// The platform refuses a reading-callback registration (measured on the
    /// host's GameInput.dll: E_NOTIMPL, the token cleared), so a title that
    /// checks the HRESULT falls back to polling instead of waiting for
    /// callbacks this runtime never calls.
    #[test]
    fn a_reading_callback_registration_is_refused_like_the_platform_does() {
        let (hub, _host) = fake();
        type Register = extern "system" fn(
            This,
            *const c_void,
            u32,
            f32,
            *mut c_void,
            *const c_void,
            *mut u64,
        ) -> HRESULT;
        let register = slot::<Register, _>(&hub.object, 0x40);
        let mut token = 0xdead_beef_u64;
        assert_eq!(
            register(
                &hub.object,
                std::ptr::null(),
                0,
                0.0,
                std::ptr::null_mut(),
                std::ptr::null(),
                &mut token
            ),
            E_NOTIMPL
        );
        assert_eq!(token, 0, "the token is cleared");
    }

    #[test]
    fn the_stand_in_pad_reads_letters_by_their_place() {
        // An AZERTY keyboard: the key above S is marked Z, the one left of S is Q.
        let at = |scan_code, virtual_key| KeyState { scan_code, virtual_key, ..Default::default() };
        let pad = fallback(&[at(0x11, b'Z'), at(0x1E, b'Q')]);
        assert_eq!((pad.left_x, pad.left_y, pad.left_trigger), (-1.0, 1.0, 0.0));
        // Its key marked W is in the bottom row, where the left trigger is; the one marked A is
        // the left shoulder's.
        let pad = fallback(&[at(0x2C, b'W'), at(0x10, b'A')]);
        assert_eq!((pad.left_x, pad.left_y, pad.left_trigger), (0.0, 0.0, 1.0));
        assert_eq!(pad.buttons, LEFT_SHOULDER);
        // A letter in none of the pad's places presses nothing (Dvorak's S, right of L).
        assert_eq!(fallback(&[at(0x27, b'S')]), PadState::default());
        // Keys that are no letters are the same on every layout.
        assert_eq!(fallback(&[at(0x1C, 0x0D)]).buttons, A);
    }

    #[test]
    fn a_host_pad_feeds_the_one_pad_which_never_goes() {
        let (hub, host) = fake_with(true);
        let log = Log::default();
        register(hub, GAMEPAD_KIND, 2, &log);
        assert_eq!(*log.lock().unwrap(), [(FALLBACK, STATUS_CONNECTED, 0)]);
        let pad = |hub: &Hub| match &hub.state().slots[FALLBACK].history.back().unwrap().value {
            Value::Pad(p) => *p,
            _ => unreachable!(),
        };
        host.lock().unwrap().keys = vec![key(b'D')];
        hub.poll();
        assert_eq!(pad(hub).left_x, 1.0);
        // A pad is switched on, in any slot: its input arrives, beside the
        // keyboard's, and no device comes or goes.
        host.lock().unwrap().pads[2] = Some(PadState { buttons: A, left_y: -0.5, ..Default::default() });
        hub.poll();
        let p = pad(hub);
        assert_eq!((p.buttons, p.left_x, p.left_y), (A, 1.0, -0.5));
        let device: *const Device = &hub.devices[FALLBACK];
        set_rumble(device, &[1.0, 0.0, 0.0, 0.0]);
        assert_eq!(host.lock().unwrap().rumble, [(2, u16::MAX, 0)]);
        // And off again.
        host.lock().unwrap().pads[2] = None;
        host.lock().unwrap().keys.clear();
        hub.poll();
        assert_eq!(pad(hub), PadState::default());
        assert_eq!(log.lock().unwrap().len(), 1);
        assert!(!hub.state().slots[2].connected);
    }

    #[test]
    fn async_enumeration_waits_for_the_poll_and_unregistering_stops_callbacks() {
        let (hub, host) = fake();
        let log = Log::default();
        let token = register(hub, GAMEPAD_KIND, ASYNC_ENUMERATION, &log);
        assert!(log.lock().unwrap().is_empty());
        hub.poll();
        assert_eq!(*log.lock().unwrap(), [(FALLBACK, STATUS_CONNECTED, 0)]);

        let unregister = slot::<extern "system" fn(This, u64, u64) -> bool, _>(&hub.object, 0x68);
        assert!(unregister(&hub.object, token, 5000));
        host.lock().unwrap().pads[0] = Some(PadState::default());
        hub.poll();
        assert_eq!(log.lock().unwrap().len(), 1);
    }

    #[test]
    fn unregistering_waits_for_a_running_callback() {
        use std::sync::atomic::AtomicBool;
        static INSIDE: AtomicBool = AtomicBool::new(false);
        static LEAVE: AtomicBool = AtomicBool::new(false);
        static FROM_INSIDE: AtomicU32 = AtomicU32::new(0);
        extern "system" fn slow(
            token: u64,
            context: *mut c_void,
            _: *const Device,
            _: u64,
            _: u32,
            _: u32,
        ) {
            // From inside its own callback, unregistering fails at once.
            let unregister = slot::<extern "system" fn(This, u64, u64) -> bool, _>(context, 0x68);
            if !unregister(context.cast(), token, 0) {
                FROM_INSIDE.fetch_add(1, Ordering::SeqCst);
            }
            INSIDE.store(true, Ordering::SeqCst);
            while !LEAVE.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        let (hub, host) = fake();
        type Register = extern "system" fn(
            This,
            *const Device,
            u32,
            u32,
            u32,
            *mut c_void,
            Option<DeviceCallback>,
            *mut u64,
        ) -> HRESULT;
        let register = slot::<Register, _>(&hub.object, 0x48);
        let mut token = 0;
        let context = (&raw const hub.object).cast_mut().cast();
        assert_eq!(
            register(&hub.object, std::ptr::null(), GAMEPAD_KIND, 1, 0, context, Some(slow), &mut token),
            S_OK
        );
        // A pad with input is a device: the registration's callback runs
        // when it connects.
        host.lock().unwrap().pads[1] = Some(PadState {
            buttons: A,
            ..Default::default()
        });
        let poller = std::thread::spawn(|| hub.poll());
        while !INSIDE.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        let unregister = slot::<extern "system" fn(This, u64, u64) -> bool, _>(&hub.object, 0x68);
        assert!(!unregister(&hub.object, token, 5000), "times out while it runs");
        let leave = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            LEAVE.store(true, Ordering::SeqCst);
        });
        let start = Instant::now();
        assert!(unregister(&hub.object, token, u64::MAX), "waits for it");
        assert!(start.elapsed() >= Duration::from_millis(40));
        assert_eq!(FROM_INSIDE.load(Ordering::SeqCst), 1);
        poller.join().unwrap();
        leave.join().unwrap();
    }

    #[test]
    fn devices_are_found_by_id_and_rumble_reaches_the_host() {
        let (hub, host) = fake();
        host.lock().unwrap().pads[2] = Some(PadState::default());
        hub.poll();
        let device = &hub.devices[2] as *const Device;
        let info = slot::<extern "system" fn(*const Device) -> *const u8, _>(device, 0x18);
        // SAFETY: the info has the id at +0x20.
        let id = unsafe { *(info(device).add(0x20) as *const [u8; 32]) };
        assert_ne!(id, [0; 32]);

        type Find = extern "system" fn(This, *const [u8; 32], Out) -> HRESULT;
        let find = slot::<Find, _>(&hub.object, 0x80);
        let mut out = std::ptr::null();
        assert_eq!(find(&hub.object, &id, &mut out), S_OK);
        assert_eq!(out, device.cast());
        assert_eq!(find(&hub.object, &[1; 32], &mut out), DEVICE_NOT_FOUND);
        assert!(out.is_null());

        type Rumble = extern "system" fn(*const Device, *const [f32; 4]);
        let rumble = slot::<Rumble, _>(device, 0x50);
        rumble(device, &[0.5, 1.0, 1.0, 1.0]);
        rumble(&hub.devices[FALLBACK], &[1.0; 4]);
        rumble(device, std::ptr::null());
        assert_eq!(host.lock().unwrap().rumble, [(2, 32767, 65535), (2, 0, 0)]);
    }

    /// RegisterSystemButtonCallback (slot 0x50) takes six arguments: the button
    /// filter comes before the context and the callback. It used to share the
    /// five-argument keyboard-layout handler, so its fifth argument (the
    /// title's callback) was taken for the token out: the token was written
    /// over the title's callback instead of into the title's token.
    #[test]
    fn a_system_button_registration_writes_its_token_and_not_the_callback() {
        let (hub, _host) = fake();
        type Register = extern "system" fn(
            This,
            *const Device,
            u32,
            *mut c_void,
            *const c_void,
            *mut u64,
        ) -> HRESULT;
        let register = slot::<Register, _>(&hub.object, 0x50);
        // What a title's callback code would be: writable, so the old
        // handler's stray write is observable here instead of fatal.
        let callback = [0xa5u8; 8];
        let mut token = 0;
        let hr = register(
            &hub.object,
            std::ptr::null(),
            1,
            std::ptr::null_mut(),
            callback.as_ptr().cast(),
            &mut token,
        );
        assert_eq!(hr, S_OK);
        assert_ne!(token, 0, "the token out is written");
        assert_eq!(callback, [0xa5u8; 8], "the callback is not written over");
    }

    #[test]
    fn shooter_keys_and_overlay_merge_into_pads() {
        let (hub, host) = fake_with(true);
        host.lock().unwrap().keys = vec![key(0x20), key(b'R'), key(0xA0), key(0xA2)];
        host.lock().unwrap().overlay = PadState {
            buttons: RIGHT_STICK,
            left_trigger: 1.0,
            right_trigger: 1.0,
            ..Default::default()
        };
        hub.poll();
        let r = current(hub, GAMEPAD_KIND, FALLBACK).unwrap();
        assert_eq!(
            pad(r),
            PadState {
                buttons: A | B | LEFT_STICK | RIGHT_STICK,
                left_trigger: 1.0,
                right_trigger: 1.0,
                ..Default::default()
            }
        );
        release(r);

        // Multi-pad mode also merges overlay onto the active first pad.
        let (hub2, host2) = fake_with(false);
        host2.lock().unwrap().pads[1] = Some(PadState {
            buttons: X,
            ..Default::default()
        });
        host2.lock().unwrap().overlay = PadState {
            right_trigger: 1.0,
            ..Default::default()
        };
        hub2.poll();
        let r2 = current(hub2, GAMEPAD_KIND, 1).unwrap();
        assert_eq!(pad(r2).buttons, X);
        assert_eq!(pad(r2).right_trigger, 1.0);
        release(r2);
    }

    #[test]
    fn mouse_delta_shares_across_blending_cameras_in_same_tick() {
        CAPTURED.store(false, Ordering::SeqCst);
        RAW_DX.store(12, Ordering::SeqCst);
        RAW_DY.store(-7, Ordering::SeqCst);
        assert_eq!(take_mouse_delta_at(0x1000, 10_000), (0, 0));

        CAPTURED.store(true, Ordering::SeqCst);
        RAW_DX.store(24, Ordering::SeqCst);
        RAW_DY.store(-9, Ordering::SeqCst);
        assert_eq!(take_mouse_delta_at(0x1000, 20_000), (24, -9));
        // Second camera blending in the same tick gets the same delta.
        assert_eq!(take_mouse_delta_at(0x2000, 20_500), (24, -9));
        // Next frame for camera 1 consumes fresh delta (now 0).
        assert_eq!(take_mouse_delta_at(0x1000, 36_000), (0, 0));
        CAPTURED.store(false, Ordering::SeqCst);
    }

    #[test]
    fn menu_and_pause_states_release_and_recapture_mouse() {
        assert!(should_capture_mouse(true, true, true, false));
        assert!(!should_capture_mouse(true, true, true, true));
        assert!(!should_capture_mouse(true, true, false, false));
        assert!(!should_capture_mouse(true, false, true, false));
        assert!(!should_capture_mouse(false, true, true, false));
    }

    #[test]
    fn radial_wheel_cursor_selects_sectors_clamps_and_holds_steady() {
        let mut ws = WheelState::default();
        let ctx = |now_us| WheelStepCtx {
            now_us,
            ..Default::default()
        };
        // Opening frame initializes wheel state and ignores pre-open mouse deltas.
        assert_eq!(
            step_radial_wheel(&mut ws, true, 120, -80, 0.008, ctx(1_000)),
            RadialWheelOut::default()
        );
        assert!(ws.active && ws.cursor_initialized);

        // Small tremor inside deadzone stays neutral.
        assert_eq!(
            step_radial_wheel(&mut ws, true, 10, 0, 0.008, ctx(17_000)),
            RadialWheelOut::default()
        );

        // Moving right deflects to >= 0.90 on right_x.
        let out = step_radial_wheel(&mut ws, true, 80, 0, 0.008, ctx(33_000));
        assert!(
            out.right_x >= 0.90
                && out.right_y.abs() < 1e-5
                && out.lt_override.is_none()
                && out.rt_override.is_none(),
            "got {out:?}"
        );

        // Holding mouse still preserves the selected sector.
        let held = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx(49_000));
        assert_eq!(held, out);

        // Overshooting far right clamps to unit disk so moving up-left switches without wind-up lag.
        let _ = step_radial_wheel(&mut ws, true, 500, 0, 0.008, ctx(65_000));
        assert!((ws.cx - 1.0).abs() < 1e-5);
        let up_left = step_radial_wheel(&mut ws, true, -160, -160, 0.008, ctx(81_000));
        assert!(
            up_left.right_x < 0.0 && up_left.right_y > 0.7,
            "expected upper-left switch, got {up_left:?}"
        );

        // Closing resets state completely.
        assert_eq!(
            step_radial_wheel(&mut ws, false, 50, 50, 0.008, ctx(97_000)),
            RadialWheelOut::default()
        );
        assert!(!ws.active && !ws.cursor_initialized && ws.cx == 0.0 && ws.cy == 0.0);
    }

    #[test]
    fn radial_wheel_scroll_down_pulses_rt_and_up_pulses_lt_with_invert() {
        let mut ws = WheelState::default();
        let ctx = |now_us| WheelStepCtx {
            now_us,
            ..Default::default()
        };
        let _ = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx(10_000));

        // Scroll down (delta < 0) -> RT (1.0), then Gap (0.0), then Idle (None).
        queue_wheel_scroll(&mut ws, -120, false);
        let p1 = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx(20_000));
        assert_eq!((p1.lt_override, p1.rt_override), (None, Some(1.0)));
        assert_eq!(
            step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx(50_000)).rt_override,
            Some(1.0)
        );
        // After >= 45ms -> Gap(0.0)
        assert_eq!(
            step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx(70_000)).rt_override,
            Some(0.0)
        );
        // After >= 45ms gap -> Idle(None)
        let idle = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx(120_000));
        assert_eq!((idle.lt_override, idle.rt_override), (None, None));

        // Scroll up (delta > 0) -> LT (1.0), invertible with invert=true -> RT (1.0).
        queue_wheel_scroll(&mut ws, 120, false);
        let up = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx(130_000));
        assert_eq!((up.lt_override, up.rt_override), (Some(1.0), None));
        assert_eq!(
            step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx(180_000)).lt_override,
            Some(0.0)
        );
        assert_eq!(
            step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx(230_000)).lt_override,
            None
        );

        queue_wheel_scroll(&mut ws, -120, true);
        let inv = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx(240_000));
        assert_eq!((inv.lt_override, inv.rt_override), (Some(1.0), None));
    }

    #[test]
    fn radial_wheel_scroll_inserts_pre_release_when_trigger_held_by_throttle() {
        let mut ws = WheelState::default();
        let ctx_held = |now_us, engine_time_ms, pad_delivered_ts| WheelStepCtx {
            now_us,
            engine_time_ms: Some(engine_time_ms),
            pad_delivered_ts,
            base_lt: 0.0,
            base_rt: 1.0, // e.g. W held while driving
        };
        // Idle while W is held: no trigger override, throttle stays untouched.
        let idle = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx_held(10_000, 100, 10_000));
        assert_eq!((idle.lt_override, idle.rt_override), (None, None));

        // Scroll down 2 notches while W is still held: PreRelease(0.0) -> Pulse(1.0) -> Gap(0.0) -> Pulse(1.0) -> Gap(0.0) -> Idle(None).
        queue_wheel_scroll(&mut ws, -240, false);
        let pre = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx_held(20_000, 100, 10_000));
        assert_eq!(pre.rt_override, Some(0.0));
        // Still holding PreRelease until game both reads it and steps sim frame.
        let pre_wait = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx_held(28_000, 100, 20_000));
        assert_eq!(pre_wait.rt_override, Some(0.0));

        // Game read PreRelease (ts=20_000) and sim frame advanced (100 -> 116): Pulse(1.0) begins.
        let pulse1 = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx_held(36_000, 116, 20_000));
        assert_eq!(pulse1.rt_override, Some(1.0));
        // Before 45ms, even with sim advance + delivery, Pulse holds 1.0.
        let pulse1_early = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx_held(60_000, 133, 36_000));
        assert_eq!(pulse1_early.rt_override, Some(1.0));
        // At 15 FPS (>= 45ms elapsed, e.g. 85ms, but sim frame still 116 or not delivered yet): Pulse STILL holds!
        let pulse1_slow = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx_held(85_000, 116, 36_000));
        assert_eq!(pulse1_slow.rt_override, Some(1.0));
        // Once >= 45ms AND sim frame advanced AND delivered: Gap(0.0).
        let gap1 = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx_held(90_000, 166, 36_000));
        assert_eq!(gap1.rt_override, Some(0.0));

        // Second notch skips PreRelease because Gap already held RT at 0.0.
        let pulse2 = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx_held(140_000, 216, 90_000));
        assert_eq!(pulse2.rt_override, Some(1.0));
        let gap2 = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx_held(190_000, 266, 140_000));
        assert_eq!(gap2.rt_override, Some(0.0));
        let done = step_radial_wheel(&mut ws, true, 0, 0, 0.008, ctx_held(240_000, 316, 190_000));
        assert_eq!(done.rt_override, None);
    }

    #[test]
    fn radial_wheel_scroll_before_first_poll_does_not_pollute_cursor() {
        // Simulates `on_mouse_wheel` firing before first `step_radial_wheel` poll.
        let mut ws = WheelState {
            active: true,
            ..Default::default()
        };
        queue_wheel_scroll(&mut ws, -120, false);

        // Pre-open camera deltas (500, -300) must be discarded while queued scroll still pulses RT.
        let first = step_radial_wheel(
            &mut ws,
            true,
            500,
            -300,
            0.008,
            WheelStepCtx {
                now_us: 10_000,
                ..Default::default()
            },
        );
        assert_eq!(first.right_x, 0.0);
        assert_eq!(first.right_y, 0.0);
        assert_eq!(first.rt_override, Some(1.0));
        assert_eq!((ws.cx, ws.cy), (0.0, 0.0));
        assert!(ws.cursor_initialized);
    }

    #[test]
    fn driver_vs_passenger_seat_remaps_throttle_pitch_and_mouse_buttons() {
        let keys = vec![key(b'W'), key(b'F'), key(0x20), key(0xA0), key(0xA2)];
        // On foot / passenger: W drives left_y, LShift/LCtrl press L3/R3.
        let on_foot = fallback_for_seat(&keys, VehicleSeat::None);
        assert_eq!(on_foot.left_y, 1.0);
        assert_eq!(on_foot.right_trigger, 0.0);
        assert_eq!(on_foot.buttons, A | LEFT_STICK | RIGHT_STICK);

        let passenger = fallback_for_seat(&keys, VehicleSeat::Passenger);
        assert_eq!(passenger, on_foot);

        // Driver: W/S -> RT/LT, disconnected from left_y; LShift/LCtrl -> left_y (+1/-1) with L3/R3 suppressed; F -> L3 horn kept.
        let driver = fallback_for_seat(&[key(b'W'), key(b'F'), key(0x20)], VehicleSeat::Driver);
        assert_eq!(driver.right_trigger, 1.0);
        assert_eq!(driver.left_trigger, 0.0);
        assert_eq!(driver.left_y, 0.0);
        assert_eq!(driver.buttons, A | LEFT_STICK);

        let driver_brake = fallback_for_seat(&[key(b'S'), key(0xA2)], VehicleSeat::Driver);
        assert_eq!(driver_brake.left_trigger, 1.0);
        assert_eq!(driver_brake.left_y, -1.0);
        assert_eq!(driver_brake.buttons, 0); // LCtrl -> R3 suppressed

        let driver_pitch = fallback_for_seat(&[key(0xA0), key(0xA1), key(0xA3)], VehicleSeat::Driver);
        assert_eq!(driver_pitch.left_y, 1.0);
        assert_eq!(driver_pitch.buttons, 0); // LShift/RShift -> L3 & RCtrl -> R3 suppressed

        // Driver mouse buttons when wheel closed: RMB -> LB, LMB -> RB, MMB -> R3.
        assert_eq!(
            overlay_mouse_mapping(VehicleSeat::Driver, false, true, true, true),
            (LEFT_SHOULDER | RIGHT_SHOULDER | RIGHT_STICK, 0.0, 0.0)
        );
        // Driver mouse buttons when wheel open: LB/RB and LT/RT stay unmapped.
        assert_eq!(
            overlay_mouse_mapping(VehicleSeat::Driver, true, true, true, false),
            (0, 0.0, 0.0)
        );
        // Passenger / None / AircraftPilot keep RMB -> LT, LMB -> RT.
        assert_eq!(
            overlay_mouse_mapping(VehicleSeat::Passenger, false, true, true, false),
            (0, 1.0, 1.0)
        );
        assert_eq!(
            overlay_mouse_mapping(VehicleSeat::None, false, true, false, true),
            (RIGHT_STICK, 0.0, 1.0)
        );
        assert_eq!(
            overlay_mouse_mapping(VehicleSeat::AircraftPilot, false, true, true, true),
            (RIGHT_STICK, 1.0, 1.0)
        );

        // AircraftPilot keeps stock VIctory flight mapping: W/S -> left_y pitch, Z/C -> LT/RT, Shift/Ctrl -> L3/R3.
        let pilot = fallback_for_seat(&keys, VehicleSeat::AircraftPilot);
        assert_eq!(pilot, on_foot);
        let pilot_pitch_down = fallback_for_seat(
            &[key(b'S'), key(b'Z'), key(b'C')],
            VehicleSeat::AircraftPilot,
        );
        assert_eq!(pilot_pitch_down.left_y, -1.0);
        assert_eq!(pilot_pitch_down.left_trigger, 1.0);
        assert_eq!(pilot_pitch_down.right_trigger, 1.0);
    }

    #[test]
    fn state_poll_applies_trigger_overrides_over_held_throttle() {
        let (hub, host) = fake_with(true);
        {
            let mut h = host.lock().unwrap();
            h.seat = VehicleSeat::Driver;
            h.keys = vec![key(b'W')];
            h.rt_override = Some(0.0);
            h.lt_override = Some(1.0);
        }
        hub.poll();
        let r = current(hub, GAMEPAD_KIND, FALLBACK).unwrap();
        let p = pad(r);
        assert_eq!(p.right_trigger, 0.0);
        assert_eq!(p.left_trigger, 1.0);
        assert_eq!(p.left_y, 0.0);
        release(r);
    }

    #[test]
    fn effective_base_triggers_matches_one_pad_and_multi_pad_poll_rules() {
        let keys = vec![key(b'W')];
        let pad0 = PadState::default();
        let pads_with_real = [Some(pad0), None, None, None];
        let no_pads = [None, None, None, None];

        // one_pad=true merges keyboard driver W -> rt=1.0 even with a real pad idle.
        assert_eq!(
            effective_base_triggers(true, &pads_with_real, &keys, VehicleSeat::Driver, 0.0, 0.0),
            (0.0, 1.0)
        );
        // one_pad=false with a real pad uses the real pad (0.0), avoiding false PreRelease stalls.
        assert_eq!(
            effective_base_triggers(false, &pads_with_real, &keys, VehicleSeat::Driver, 0.0, 0.0),
            (0.0, 0.0)
        );
        // one_pad=false with no real pad uses fallback_for_seat (W -> rt=1.0).
        assert_eq!(
            effective_base_triggers(false, &no_pads, &keys, VehicleSeat::Driver, 0.0, 0.0),
            (0.0, 1.0)
        );
    }

    #[test]
    fn input_mode_priority_respects_f1_map_menu_wheel_gameplay() {
        assert_eq!(resolve_input_mode(true, true, true, true, true), InputMode::F1Menu);
        assert_eq!(resolve_input_mode(false, true, true, true, true), InputMode::Map);
        assert_eq!(resolve_input_mode(false, false, true, true, true), InputMode::Menu);
        assert_eq!(resolve_input_mode(false, false, false, true, true), InputMode::RadialWheel);
        assert_eq!(resolve_input_mode(false, false, false, false, true), InputMode::Gameplay);
        assert_eq!(resolve_input_mode(false, false, false, true, false), InputMode::Idle);

        assert_eq!(resolve_ui_mode(true, true, true, true), UiMode::None);
        assert_eq!(resolve_ui_mode(false, false, true, true), UiMode::None);
        assert_eq!(resolve_ui_mode(false, true, true, true), UiMode::Map);
        assert_eq!(resolve_ui_mode(false, true, false, true), UiMode::Menu);
        assert_eq!(resolve_ui_mode(false, true, false, false), UiMode::None);
    }

    #[test]
    fn map_drag_threshold_distinguishes_click_vs_drag_and_mmb() {
        let mut ui = UiState::default();
        let ctx = |now_us| WheelStepCtx {
            now_us,
            ..Default::default()
        };
        let phys = |lmb, rmb, mmb, xb1, xb2| PhysMouseButtons {
            lmb,
            rmb,
            mmb,
            xb1,
            xb2,
        };
        let idle_phys = PhysMouseButtons::default();
        ui.sync_mode(UiMode::Map, false, false, false);

        // Short LMB click (<= 3 px motion < 4 px threshold) -> no drag, A pulse on release.
        ui.on_lmb_down(UiMode::Map, 100, 100, ctx(1_000));
        let (dx, dy, started) = ui.on_mouse_move(UiMode::Map, 102, 102);
        assert_eq!((dx, dy, started), (0, 0, false));
        assert!(!ui.is_map_dragging());
        let (during_press, _) = ui.step(UiMode::Map, ctx(5_000), phys(true, false, false, false, false));
        assert_eq!(during_press.buttons, 0);

        let ended = ui.on_lmb_up(UiMode::Map, ctx(10_000));
        assert!(!ended);
        let (after_click, _) = ui.step(UiMode::Map, ctx(20_000), idle_phys);
        assert_eq!(after_click.buttons, A);
        let (expired, _) = ui.step(
            UiMode::Map,
            WheelStepCtx {
                now_us: 25_000,
                pad_delivered_ts: 20_000,
                ..Default::default()
            },
            idle_phys,
        );
        assert_eq!(expired.buttons, 0);

        // LMB drag (>= 4 px threshold) -> starts drag, emits deltas, NO A pulse on release.
        ui.on_lmb_down(UiMode::Map, 200, 200, ctx(80_000));
        let (dx1, dy1, started1) = ui.on_mouse_move(UiMode::Map, 204, 200);
        assert_eq!((dx1, dy1, started1), (4, 0, true));
        assert!(ui.is_map_dragging());
        let (dx2, dy2, started2) = ui.on_mouse_move(UiMode::Map, 210, 205);
        assert_eq!((dx2, dy2, started2), (6, 5, false));
        let ended = ui.on_lmb_up(UiMode::Map, ctx(90_000));
        assert!(ended);
        assert!(!ui.is_map_dragging());
        let (after_drag, _) = ui.step(UiMode::Map, ctx(95_000), idle_phys);
        assert_eq!(after_drag.buttons, 0);

        // MMB short click -> X pulse; MMB drag -> drag deltas without X pulse.
        ui.on_mmb_down(UiMode::Map, 300, 300);
        let _ = ui.on_mouse_move(UiMode::Map, 301, 301);
        assert!(!ui.on_mmb_up(UiMode::Map, ctx(100_000)));
        let (mmb_click, _) = ui.step(UiMode::Map, ctx(110_000), idle_phys);
        assert_eq!(mmb_click.buttons, X);
        let _ = ui.step(
            UiMode::Map,
            WheelStepCtx {
                now_us: 120_000,
                pad_delivered_ts: 110_000,
                ..Default::default()
            },
            idle_phys,
        );

        ui.on_mmb_down(UiMode::Map, 300, 300);
        let (mdx, mdy, mstart) = ui.on_mouse_move(UiMode::Map, 300, 305);
        assert_eq!((mdx, mdy, mstart), (0, 5, true));
        assert!(ui.on_mmb_up(UiMode::Map, ctx(170_000)));
        let (mmb_drag_done, _) = ui.step(UiMode::Map, ctx(175_000), idle_phys);
        assert_eq!(mmb_drag_done.buttons, 0);
    }

    #[test]
    fn menu_mouse_entry_swallow_clicks_tabs_and_wheel_handshake() {
        let mut ui = UiState::default();
        let ctx = |now_us, engine_ms, delivered| WheelStepCtx {
            now_us,
            engine_time_ms: Some(engine_ms),
            pad_delivered_ts: delivered,
            ..Default::default()
        };
        let phys = |lmb, rmb, mmb, xb1, xb2| PhysMouseButtons {
            lmb,
            rmb,
            mmb,
            xb1,
            xb2,
        };
        let idle_phys = PhysMouseButtons::default();

        // Entering Menu while LMB/RMB are already physically held swallows both until released.
        ui.sync_mode(UiMode::Menu, true, true, false);
        ui.on_lmb_down(UiMode::Menu, 10, 10, ctx(1_000, 10, 0));
        ui.on_rmb_down(UiMode::Menu, ctx(1_000, 10, 0));
        let (held_entry, _) = ui.step(UiMode::Menu, ctx(2_000, 10, 0), phys(true, true, false, false, false));
        assert_eq!(held_entry.buttons, 0);

        // Releasing clears entry swallow; fresh clicks trigger A / B / LB / RB.
        let _ = ui.on_lmb_up(UiMode::Menu, ctx(5_000, 10, 0));
        ui.on_rmb_up();
        ui.on_lmb_down(UiMode::Menu, 10, 10, ctx(10_000, 10, 0));
        let (a_pad, _) = ui.step(UiMode::Menu, ctx(20_000, 10, 0), phys(true, false, false, false, false));
        assert_eq!(a_pad.buttons, A);
        let _ = ui.on_lmb_up(UiMode::Menu, ctx(25_000, 10, 0));
        let (a_settled, _) = ui.step(UiMode::Menu, ctx(80_000, 30, 20_000), idle_phys);
        assert_eq!(a_settled.buttons, 0);

        ui.on_rmb_down(UiMode::Menu, ctx(90_000, 40, 80_000));
        ui.on_xbutton_down(UiMode::Menu, 1, ctx(90_000, 40, 80_000));
        ui.on_xbutton_down(UiMode::Menu, 2, ctx(90_000, 40, 80_000));
        let (btns, _) = ui.step(UiMode::Menu, ctx(100_000, 40, 80_000), phys(false, true, false, true, true));
        assert_eq!(btns.buttons, B | LEFT_SHOULDER | RIGHT_SHOULDER);
        ui.on_rmb_up();
        ui.on_xbutton_up(1);
        ui.on_xbutton_up(2);
        let _ = ui.step(UiMode::Menu, ctx(160_000, 60, 100_000), idle_phys);

        // Wheel scroll in Menu: 2 notches down with frozen pause engine_ms -> fast frame-consumed
        // stepping (Pulse -> >=12ms + delivered -> Gap -> Pulse -> Gap -> Idle).
        ui.queue_wheel(UiMode::Menu, -240, false);
        let (p1, _) = ui.step(UiMode::Menu, ctx(200_000, 100, 160_000), idle_phys);
        assert_eq!(p1.buttons, DOWN);
        // Too early (< 12 ms) -> stays held even if delivered.
        let (p1_early, _) = ui.step(UiMode::Menu, ctx(208_000, 100, 200_000), idle_phys);
        assert_eq!(p1_early.buttons, DOWN);
        // >= 12 ms elapsed, NOT yet delivered, < 80 ms fallback -> stays held.
        let (p1_undelivered, _) = ui.step(UiMode::Menu, ctx(220_000, 100, 160_000), idle_phys);
        assert_eq!(p1_undelivered.buttons, DOWN);
        // >= 12 ms AND delivered, even with frozen engine_ms -> advances to Gap(0).
        let (gap1, _) = ui.step(UiMode::Menu, ctx(222_000, 100, 200_000), idle_phys);
        assert_eq!(gap1.buttons, 0);
        // Gap also advances on >= 12 ms + delivered -> second DOWN pulse.
        let (p2, _) = ui.step(UiMode::Menu, ctx(238_000, 100, 222_000), idle_phys);
        assert_eq!(p2.buttons, DOWN);
        // Fallback timeout (>= 80 ms) still advances even without a fresh pad delivery timestamp.
        let (gap2, _) = ui.step(UiMode::Menu, ctx(320_000, 100, 222_000), idle_phys);
        assert_eq!(gap2.buttons, 0);
        let (idle, _) = ui.step(UiMode::Menu, ctx(340_000, 100, 320_000), idle_phys);
        assert_eq!(idle.buttons, 0);

        // Inverted scroll up in Map -> fallback LT (zoom out) when wheel hits trigger path.
        ui.sync_mode(UiMode::Map, false, false, false);
        ui.queue_wheel(UiMode::Map, 120, true);
        let (zoom_out, _) = ui.step(UiMode::Map, ctx(350_000, 100, 340_000), idle_phys);
        assert_eq!((zoom_out.left_trigger, zoom_out.right_trigger), (1.0, 0.0));
    }

    #[test]
    fn ui_cursor_hover_seq_and_map_drag_step_tracking() {
        let mut ui = UiState::default();
        let ctx = WheelStepCtx {
            now_us: 10_000,
            engine_time_ms: Some(100),
            pad_delivered_ts: 0,
            ..Default::default()
        };
        ui.sync_mode(UiMode::Map, false, false, false);
        ui.on_lmb_down(UiMode::Map, 500, 400, ctx);

        // Below 4px threshold: no drag delta emitted, drag not started.
        let (dx0, dy0, started0, _) =
            ui.on_mouse_move_with_norm(UiMode::Map, 502, 401, [0.502, 0.501]);
        assert_eq!((dx0, dy0, started0), (0, 0, false));

        // Crossing 4px threshold emits full accumulated delta and anchor prev_norm from LMB down.
        let (dx1, dy1, started1, prev1) =
            ui.on_mouse_move_with_norm(UiMode::Map, 510, 408, [0.51, 0.51]);
        assert_eq!((dx1, dy1, started1), (10, 8, true));
        assert!((prev1[0] - 0.5).abs() < 1e-6 && (prev1[1] - 0.5).abs() < 1e-6);

        // Next drag segment anchors `prev_norm` at previous step's `lmb_last_norm`.
        let (dx2, dy2, started2, prev2) =
            ui.on_mouse_move_with_norm(UiMode::Map, 520, 412, [0.52, 0.515]);
        assert_eq!((dx2, dy2, started2), (10, 4, false));
        assert!((prev2[0] - 0.51).abs() < 1e-6 && (prev2[1] - 0.51).abs() < 1e-6);

        // Unclamped raw_ui_norm preserves drag deltas near/past window edge; flag toggles cleanly.
        let raw_oob = raw_ui_norm(-100, 900, Some((1000, 800)));
        assert!((raw_oob[0] - (-0.1)).abs() < 1e-6 && (raw_oob[1] - 1.125).abs() < 1e-6);
        set_map_mouse_cursor_active(true);
        assert!(map_mouse_cursor_active());
        set_map_mouse_cursor_active(false);
        assert!(!map_mouse_cursor_active());

        // Hover cursor sequence only triggers once per actual client XY move.
        let first = update_ui_cursor(200, 150, Some((1000, 600)), true);
        assert!((first[0] - 0.2).abs() < 1e-6 && (first[1] - 0.25).abs() < 1e-6);
        let hovered = take_menu_hover_cursor_seq_if_moved().expect("moved cursor");
        assert!((hovered[0] - 0.2).abs() < 1e-6 && (hovered[1] - 0.25).abs() < 1e-6);
        // Same coordinates again -> no duplicate hover emit.
        let _ = update_ui_cursor(200, 150, Some((1000, 600)), true);
        assert_eq!(take_menu_hover_cursor_seq_if_moved(), None);
        // Moving again -> emits new coordinates.
        let _ = update_ui_cursor(250, 300, Some((1000, 600)), true);
        let hovered2 = take_menu_hover_cursor_seq_if_moved().expect("moved cursor again");
        assert!((hovered2[0] - 0.25).abs() < 1e-6 && (hovered2[1] - 0.5).abs() < 1e-6);

        // Map zoom wheel accumulator swaps cleanly to zero.
        MAP_ZOOM_WHEEL_DELTA.store(240, Ordering::Relaxed);
        assert_eq!(take_map_zoom_wheel_delta(), 240);
        assert_eq!(take_map_zoom_wheel_delta(), 0);

        // MapDragStep take clears both step and integer pixel accumulators.
        *lock(&MAP_DRAG_STEP) = Some(MapDragStep {
            prev_norm: [0.5, 0.5],
            cur_norm: [0.55, 0.52],
            dx_px: 50,
            dy_px: 20,
        });
        let step = take_map_drag_step().expect("drag step");
        assert_eq!((step.dx_px, step.dy_px), (50, 20));
        assert!(take_map_drag_step().is_none());
    }

    #[test]
    fn recapture_swallows_held_lmb_rmb_and_mmb_and_fallback_scales() {
        assert_eq!(swallow_on_capture(false, false, false, false), (false, false, false));
        assert_eq!(swallow_on_capture(true, false, false, false), (true, false, false));
        assert_eq!(swallow_on_capture(false, true, true, true), (true, true, true));

        let (lx, ly) = map_drag_stick_fallback(10, -20, 2.5, false);
        assert!(lx < 0.0 && ly < 0.0);
        let (lx_inv, ly_inv) = map_drag_stick_fallback(10, -20, 2.5, true);
        assert!((lx_inv + lx).abs() < 1e-6 && (ly_inv + ly).abs() < 1e-6);
    }
}

/// Sizes and offsets as the GDK 2610 headers lay them out (a C++ probe
/// compiled against them).
#[cfg(test)]
mod abi {
    use super::*;

    #[test]
    fn layouts_match_the_gdk() {
        assert_layout!(PadState, 28, {
            buttons: 0, left_trigger: 4, right_trigger: 8, left_x: 12, left_y: 16, right_x: 20,
            right_y: 24,
        });
        assert_layout!(KeyState, 12, { scan_code: 0, code_point: 4, virtual_key: 8, dead_key: 9 });
        assert_layout!(MouseState, 40, {
            buttons: 0, position_x: 8, position_y: 16, wheel_x: 24, wheel_y: 32,
        });
        assert_layout!(BatteryState, 20, {
            charge_rate: 0, max_charge_rate: 4, remaining_capacity: 8, full_charge_capacity: 12,
            status: 16,
        });
        assert_layout!(DeviceInfo, 320, {
            size: 0, vendor: 4, product: 6, revision: 8, interface: 10, collection: 11, usage: 12,
            versions: 16, id: 32, root_id: 64, family: 96, capabilities: 100, supported_input: 104,
            rumble_motors: 108, rest: 112,
        });
    }
}

#[cfg(test)]
mod raw {
    use super::*;

    /// No raw reports: false, and the title's pointer is cleared.
    #[test]
    fn raw_reports_are_absent_and_cleared() {
        let mut report = 0x1234 as *mut c_void;
        assert!(!raw_report(std::ptr::null(), &mut report));
        assert!(report.is_null());
        assert!(!raw_report(std::ptr::null(), std::ptr::null_mut()));
    }
}
