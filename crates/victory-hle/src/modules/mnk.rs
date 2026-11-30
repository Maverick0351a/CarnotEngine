use super::{
    A, B, DOWN, LEFT, LEFT_SHOULDER, LEFT_STICK, MENU, PadState, RIGHT, RIGHT_SHOULDER,
    RIGHT_STICK, UP, VIEW, X, Y,
};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use victory_core::pad::PadControl;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::{
    Foundation::{HWND, POINT, RECT},
    UI::{Input::KeyboardAndMouse::GetAsyncKeyState, WindowsAndMessaging as wm},
};

/// Whether `vk` names a mouse button (`Mouse1`…`Mouse5` are the Windows
/// virtual-key codes 1, 2, 4, 5 and 6).
fn is_mouse_button(vk: u8) -> bool {
    matches!(vk, 1..=6)
}

/// The mouse buttons the window's message loop has seen down, one bit per
/// key code: `WM_*BUTTONDOWN` sets a bit, `WM_*BUTTONUP` clears it. Written
/// on the title's thread (the one that pumps), read by the 8 ms poll on the
/// worker: a press the poll could race with is still seen, and the release
/// is the real `WM_*BUTTONUP` rather than a queue's read progress.
static LATCHED: AtomicU32 = AtomicU32::new(0);

fn latched(vk: u8) -> bool {
    LATCHED.load(Relaxed) & (1 << vk) != 0
}

/// Forgets every button: the focus is gone, so no `WM_*BUTTONUP` is coming.
pub(crate) fn forget_buttons() {
    LATCHED.store(0, Relaxed);
}

/// Records a mouse message from the window's loop (`message`, `wparam` as
/// the hook takes them), for [`latched`]. Returns whether it was a button
/// message at all.
pub(crate) fn note_button(message: u32, wparam: usize) -> bool {
    let (vk, held) = match message {
        wm::WM_LBUTTONDOWN => (1u8, true),
        wm::WM_LBUTTONUP => (1u8, false),
        wm::WM_RBUTTONDOWN => (2, true),
        wm::WM_RBUTTONUP => (2, false),
        wm::WM_MBUTTONDOWN => (4, true),
        wm::WM_MBUTTONUP => (4, false),
        // `wparam`'s high word: XBUTTON1 is Mouse4, XBUTTON2 is Mouse5.
        wm::WM_XBUTTONDOWN | wm::WM_XBUTTONUP => {
            let which = ((wparam >> 16) & 0xffff) as u16;
            (if which == 2 { 6 } else { 5 }, message == wm::WM_XBUTTONDOWN)
        }
        _ => return false,
    };
    if held {
        LATCHED.fetch_or(1 << vk, Relaxed);
    } else {
        LATCHED.fetch_and(!(1 << vk), Relaxed);
    }
    true
}
const BUTTONS: &[(&str, u32)] = &[
    ("A", A),
    ("B", B),
    ("X", X),
    ("Y", Y),
    ("LB", LEFT_SHOULDER),
    ("RB", RIGHT_SHOULDER),
    ("LS", LEFT_STICK),
    ("RS", RIGHT_STICK),
    ("Menu", MENU),
    ("View", VIEW),
    ("DpadUp", UP),
    ("DpadDown", DOWN),
    ("DpadLeft", LEFT),
    ("DpadRight", RIGHT),
];
const AXES: [&str; 6] = ["LT", "RT", "MoveLeft", "MoveRight", "MoveDown", "MoveUp"];

/// The mouse wheel as two pseudo virtual keys. Real keyboards have no VK 0x0E or 0x0F (both
/// unassigned, above the mouse buttons 0x01-0x06), so they cannot collide with a key.
const WHEEL_UP: u8 = 0x0E;
const WHEEL_DOWN: u8 = 0x0F;
/// One wheel notch, as `WM_MOUSEWHEEL` counts (`WHEEL_DELTA`).
const WHEEL_DELTA: i32 = 120;
/// A notch presses its pseudo key this long, then lets go for `WHEEL_GAP_MS`: a few polls of
/// a title that reads the pad once a frame, so a press is not missed, and notches queued
/// behind each other are separate presses.
const WHEEL_PULSE_MS: u64 = 70;
const WHEEL_GAP_MS: u64 = 40;
/// Notches waiting to be pressed, at most: a wild spin is not played back for seconds.
const WHEEL_QUEUE_MAX: usize = 16;

/// Turns wheel deltas into key presses. A wheel has no held state, so each whole notch is one
/// short press of its pseudo key, played one after another.
#[derive(Default)]
struct Wheel {
    /// Delta short of a whole notch (smooth-scroll wheels and touchpads send fractions).
    rest: i32,
    queue: std::collections::VecDeque<u8>,
    /// The key being pressed, and until when (ms).
    now: Option<(u8, u64)>,
    /// No new press before this time (ms).
    free_at: u64,
}

impl Wheel {
    /// Takes a wheel delta (positive: away from the user, up) and queues the notches it completes.
    /// A turn the other way drops what was left of the first.
    fn scroll(&mut self, delta: i32) {
        if delta != 0 && self.rest != 0 && (delta < 0) != (self.rest < 0) {
            self.rest = 0;
        }
        self.rest = self.rest.saturating_add(delta);
        let key = if self.rest > 0 { WHEEL_UP } else { WHEEL_DOWN };
        let n = (self.rest / WHEEL_DELTA).unsigned_abs() as usize;
        self.rest %= WHEEL_DELTA;
        for _ in 0..n {
            if self.queue.len() < WHEEL_QUEUE_MAX {
                self.queue.push_back(key);
            }
        }
    }

    /// The pseudo key pressed at time `ms` (rising), if any.
    fn poll(&mut self, ms: u64) -> Option<u8> {
        if let Some((key, until)) = self.now {
            if ms < until {
                return Some(key);
            }
            self.now = None;
            self.free_at = until + WHEEL_GAP_MS;
        }
        if ms >= self.free_at
            && let Some(key) = self.queue.pop_front()
        {
            self.now = Some((key, ms + WHEEL_PULSE_MS));
            return Some(key);
        }
        None
    }
}

fn wheel() -> std::sync::MutexGuard<'static, Wheel> {
    static WHEEL: OnceLock<Mutex<Wheel>> = OnceLock::new();
    WHEEL
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// A `WM_MOUSEWHEEL` delta from the window procedure. Only counted while mouse and keyboard
/// are on, the game window has the focus and F1 is closed.
pub(crate) fn wheel_scroll(hwnd: HWND, delta: i32) {
    if enabled()
        && !victory_gpu::SETTINGS_MENU_OPEN.load(Relaxed)
        && unsafe { wm::GetForegroundWindow() } == hwnd
    {
        wheel().scroll(delta);
    }
}

struct Bindings {
    buttons: Vec<(u8, u32)>,
    axes: [Vec<u8>; 6],
    sensitivity: f32,
}

fn key(name: &str) -> Option<u8> {
    let name = name.trim().to_ascii_uppercase();
    if name.len() == 1 && name.as_bytes()[0].is_ascii_alphanumeric() {
        return Some(name.as_bytes()[0]);
    }
    if let Some(hex) = name.strip_prefix("0X") {
        return u8::from_str_radix(hex, 16)
            .ok()
            .filter(|v| *v > 0 && *v < 255);
    }
    Some(match name.as_str() {
        "MOUSE1" => 1,
        "MOUSE2" => 2,
        "MOUSE3" => 4,
        "MOUSE4" => 5,
        "MOUSE5" => 6,
        "WHEELUP" => WHEEL_UP,
        "WHEELDOWN" => WHEEL_DOWN,
        "BACKSPACE" => 8,
        "TAB" => 9,
        "ENTER" => 13,
        "SHIFT" => 16,
        "CTRL" => 17,
        "ALT" => 18,
        "ESC" => 27,
        "SPACE" => 32,
        "LEFT" => 37,
        "UP" => 38,
        "RIGHT" => 39,
        "DOWN" => 40,
        _ => return None,
    })
}

fn parse(file: &str) -> Result<Bindings, String> {
    let mut b = Bindings {
        buttons: Vec::new(),
        axes: Default::default(),
        sensitivity: 0.045,
    };
    for (i, line) in file.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let err = || format!("Invalid binding on line {}: {}", i + 1, line);
        let (out, input) = line.split_once('=').ok_or_else(err)?;
        let out = out.trim();
        if out.eq_ignore_ascii_case("Sensitivity") {
            b.sensitivity = input
                .trim()
                .parse::<f32>()
                .ok()
                .filter(|s| s.is_finite() && *s > 0.0)
                .ok_or_else(err)?;
            continue;
        }
        let keys = input
            .split(',')
            .map(|k| key(k).ok_or_else(err))
            .collect::<Result<Vec<_>, _>>()?;
        if let Some((_, bit)) = BUTTONS
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(out))
        {
            b.buttons.extend(keys.into_iter().map(|k| (k, *bit)));
        } else {
            let index = AXES
                .iter()
                .position(|s| s.eq_ignore_ascii_case(out))
                .ok_or_else(err)?;
            b.axes[index].extend(keys);
        }
    }
    Ok(b)
}

fn load() -> Option<Bindings> {
    let file = std::env::var_os("VICTORY_MNK_BINDINGS")?;
    match std::fs::read_to_string(file)
        .map_err(|e| e.to_string())
        .and_then(|s| parse(&s))
    {
        Ok(b) => Some(b),
        Err(e) => {
            eprintln!("Mouse and keyboard disabled: {e}");
            None
        }
    }
}

/// The keys bound to each gamepad control, first choice first, for the keyboard prompts
/// (`victory_game::prompts::use_bound_keys`); `None` while mouse and keyboard is off. The right
/// stick is the mouse, so it has none.
pub(crate) fn prompt_keys() -> Option<Vec<(PadControl, Vec<u8>)>> {
    config().map(|b| bound_controls(&b))
}

/// [`prompt_keys`] for one set of bindings.
fn bound_controls(b: &Bindings) -> Vec<(PadControl, Vec<u8>)> {
    const BUTTON_CONTROLS: [(u32, PadControl); 14] = [
        (A, PadControl::A),
        (B, PadControl::B),
        (X, PadControl::X),
        (Y, PadControl::Y),
        (LEFT_SHOULDER, PadControl::LeftShoulder),
        (RIGHT_SHOULDER, PadControl::RightShoulder),
        (LEFT_STICK, PadControl::LeftStick),
        (RIGHT_STICK, PadControl::RightStick),
        (MENU, PadControl::Menu),
        (VIEW, PadControl::View),
        (UP, PadControl::Up),
        (DOWN, PadControl::Down),
        (LEFT, PadControl::Left),
        (RIGHT, PadControl::Right),
    ];
    // In `AXES`' order.
    const AXIS_CONTROLS: [PadControl; 6] = [
        PadControl::LeftTrigger,
        PadControl::RightTrigger,
        PadControl::LeftStickLeft,
        PadControl::LeftStickRight,
        PadControl::LeftStickDown,
        PadControl::LeftStickUp,
    ];
    let buttons = BUTTON_CONTROLS.iter().map(|&(bit, control)| {
        let keys = b.buttons.iter().filter(|&&(_, on)| on == bit).map(|&(key, _)| key);
        (control, keys.collect())
    });
    let axes = AXIS_CONTROLS.iter().zip(&b.axes).map(|(&control, keys)| (control, keys.clone()));
    buttons.chain(axes).collect()
}

/// The bindings, read again each time F1's KEY BINDINGS wrote the file
/// (`victory_gpu::MNK_BINDINGS_CHANGED`); a file that no longer reads keeps the last ones.
fn config() -> Option<Arc<Bindings>> {
    static CONFIG: Mutex<(u32, Option<Option<Arc<Bindings>>>)> = Mutex::new((0, None));
    let changed = victory_gpu::MNK_BINDINGS_CHANGED.load(Relaxed);
    let mut c = CONFIG.lock().unwrap_or_else(|e| e.into_inner());
    refresh(&mut c, changed, load)
}

/// [`config`]'s rule: `state` is the write count last read at and what was read (`None`: not
/// yet). The file is read the first time, then again whenever the count moved since, also
/// after a file that did not read: a typo in `bindings.ini` turned mouse and keyboard off at
/// the start, and KEY BINDINGS, which writes the line picked over it ("USED AT ONCE"), was
/// never read again until a restart. A file that no longer reads keeps the last bindings.
fn refresh<B>(state: &mut (u32, Option<Option<Arc<B>>>), changed: u32, load: impl FnOnce() -> Option<B>) -> Option<Arc<B>> {
    match &state.1 {
        None => *state = (changed, Some(load().map(Arc::new))),
        Some(_) if state.0 != changed => {
            state.0 = changed;
            if let Some(b) = load() {
                state.1 = Some(Some(Arc::new(b)));
            }
        }
        _ => {}
    }
    state.1.clone().flatten()
}

/// The keys `bindings.ini` binds to gamepad buttons, as (virtual key, button), for the
/// native mouse path's stand-in pad (`gameinput::fallback_for_seat`); `None` while mouse
/// and keyboard is off or the file does not read. That path used only its own table, so
/// the shipped `Y = F` (get in a vehicle) did nothing: F was the left stick's click there
/// and the Y key the Y button (user report, v2026.11.30.01).
pub(crate) fn bound_buttons() -> Option<Vec<(u8, u32)>> {
    config().map(|b| b.buttons.clone())
}

pub(crate) fn enabled() -> bool {
    config().is_some()
}

#[derive(Default)]
struct Mouse {
    window: usize,
    velocity: [f32; 2],
    stick: [f32; 2],
    last: Option<Instant>,
    last_motion: Option<Instant>,
    centered: bool,
}
fn mouse() -> std::sync::MutexGuard<'static, Mouse> {
    static STATE: OnceLock<Mutex<Mouse>> = OnceLock::new();
    STATE.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner())
}

// Sample cursor displacement on the input polling thread, independently of frame delivery.
fn recenter(hwnd: HWND, centered: bool) -> Option<[i32; 2]> {
    if crate::modules::lifecycle::mouse_dragging() {
        return None;
    }
    let mut rect = RECT::default();
    let mut cursor = POINT::default();
    unsafe {
        if wm::GetClientRect(hwnd, &mut rect) == 0 || rect.right <= 0 || rect.bottom <= 0 {
            return None;
        }
        let mut top_left = POINT { x: 0, y: 0 };
        let mut bottom_right = POINT {
            x: rect.right,
            y: rect.bottom,
        };
        if windows_sys::Win32::Graphics::Gdi::ClientToScreen(hwnd, &mut top_left) == 0
            || windows_sys::Win32::Graphics::Gdi::ClientToScreen(hwnd, &mut bottom_right) == 0
            || wm::GetCursorPos(&mut cursor) == 0
            || wm::GetForegroundWindow() != hwnd
        {
            return None;
        }
        // Do not pull the cursor from the title bar or outside the client area
        // before mouse look is already centered.
        if !centered
            && (cursor.x < top_left.x
                || cursor.x >= bottom_right.x
                || cursor.y < top_left.y
                || cursor.y >= bottom_right.y)
        {
            return None;
        }
        let center = POINT {
            x: top_left.x + (bottom_right.x - top_left.x) / 2,
            y: top_left.y + (bottom_right.y - top_left.y) / 2,
        };
        let delta = [cursor.x - center.x, cursor.y - center.y];
        if delta != [0, 0] && wm::SetCursorPos(center.x, center.y) == 0 {
            return None;
        }
        Some(delta)
    }
}

impl Mouse {
    fn update_look(&mut self, delta: [i32; 2], now: Instant, elapsed: Duration, sensitivity: f32) {
        if delta != [0, 0] {
            self.last_motion = Some(now);
        }
        if self
            .last_motion
            .is_none_or(|t| now.duration_since(t) >= Duration::from_millis(40))
        {
            self.velocity = [0.0; 2];
            self.stick = [0.0; 2];
            return;
        }
        let seconds = elapsed.as_secs_f32();
        let weight = 1.0 - (-seconds / 0.020).exp();
        // Filter velocity before limiting it. Clamping bursts first loses motion at low FPS.
        for (v, d) in self
            .velocity
            .iter_mut()
            .zip([delta[0] as f32, -(delta[1] as f32)])
        {
            let target = d * sensitivity * 0.008 / seconds;
            *v += weight * (target - *v);
        }
        let length = self.velocity[0].hypot(self.velocity[1]);
        if length <= 0.001 {
            self.stick = [0.0; 2];
        } else {
            // Map small movements beyond the controller dead zone, retaining direction.
            let gain = (0.24 + 0.76 * length.min(1.0)) / length;
            self.stick = self.velocity.map(|v| v * gain);
        }
    }
}
pub(super) fn sample() -> Option<PadState> {
    let b = config()?;
    let mut m = mouse();
    // F1 open or window being dragged/resized: leave the cursor free.
    if victory_gpu::SETTINGS_MENU_OPEN.load(Relaxed) || crate::modules::lifecycle::mouse_dragging() {
        *m = Mouse::default();
        *wheel() = Wheel::default();
        return Some(PadState::default());
    }
    let hwnd = unsafe { wm::GetForegroundWindow() };
    let mut pid = 0;
    unsafe { wm::GetWindowThreadProcessId(hwnd, &mut pid) };
    if hwnd.is_null() || pid != std::process::id() {
        *m = Mouse::default();
        *wheel() = Wheel::default();
        return Some(PadState::default());
    }
    if m.window != hwnd as usize {
        *m = Mouse {
            window: hwnd as usize,
            ..Default::default()
        };
    }
    let now = Instant::now();
    let elapsed = m
        .last
        .map_or(Duration::from_millis(8), |last| now.duration_since(last));
    if elapsed >= Duration::from_millis(8) {
        let displacement = recenter(hwnd, m.centered);
        let delta = if m.centered {
            displacement.unwrap_or_default()
        } else {
            [0, 0]
        };
        m.centered = displacement.is_some();
        m.update_look(delta, now, elapsed, b.sensitivity);
        m.last = Some(now);
    }
    static START: OnceLock<Instant> = OnceLock::new();
    let ms = now.duration_since(*START.get_or_init(|| now)).as_millis() as u64;
    let wheel_key = wheel().poll(ms);
    // Mouse buttons: the message pump's own record of them, beside the
    // asynchronous read. The poll runs on a worker that reads no messages,
    // so a queue-based read there proves nothing; the pump runs on the
    // title's thread and sees every down and up, so a press the 8 ms poll
    // races with is not lost and two triggers can be held at once.
    // Keyboard bindings keep the single read they had.
    let held = |vk: u8| match vk {
        WHEEL_UP | WHEEL_DOWN => wheel_key == Some(vk),
        _ => {
            let down = (unsafe { GetAsyncKeyState(vk.into()) }) < 0;
            if is_mouse_button(vk) { down || latched(vk) } else { down }
        }
    };
    let axes = b
        .axes
        .each_ref()
        .map(|keys| u8::from(keys.iter().copied().any(held)) as f32);
    Some(PadState {
        buttons: b
            .buttons
            .iter()
            .filter(|(vk, _)| held(*vk))
            .fold(0, |v, (_, bit)| v | bit),
        left_trigger: axes[0],
        right_trigger: axes[1],
        left_x: axes[3] - axes[2],
        left_y: axes[5] - axes[4],
        right_x: m.stick[0],
        right_y: m.stick[1],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prompts_name_the_bound_keys() {
        let b = parse("A = Shift, Enter\nRT = Mouse1\nMoveUp = W").unwrap();
        let keys = bound_controls(&b);
        let of = |control| keys.iter().find(|(c, _)| *c == control).map(|(_, k)| k.clone());
        assert_eq!(of(PadControl::A), Some(vec![16, 13]));
        assert_eq!(of(PadControl::RightTrigger), Some(vec![1]));
        assert_eq!(of(PadControl::LeftStickUp), Some(vec![b'W']));
        assert_eq!(of(PadControl::B), Some(vec![]));
        assert_eq!(of(PadControl::RightStickUp), None, "the mouse");
    }
    #[test]
    fn continuous_motion_and_release() {
        let mut m = Mouse::default();
        let start = Instant::now();
        let dt = Duration::from_millis(8);
        m.update_look([1, 0], start, dt, 0.135);
        assert!(m.stick[0] > 0.24);
        for i in 1..12 {
            m.update_look([20, -20], start + dt * i, dt, 0.135);
        }
        assert!((m.stick[0] - m.stick[1]).abs() < 0.001);
        assert!((m.stick[0].hypot(m.stick[1]) - 1.0).abs() < 0.001);
        m.update_look([0, 0], start + dt * 12, dt, 0.135);
        assert!(m.stick[0] > 0.0);
        m.update_look([0, 0], start + dt * 17, dt, 0.135);
        assert_eq!(m.stick, [0.0; 2]);
    }

    #[test]
    fn shipped_profile_maps_triggers_and_vehicle() {
        let b = parse(include_str!("../../../../bindings.ini")).unwrap();
        assert_eq!(b.axes[1], [1]);
        assert_eq!(b.axes[0], [2]);
        assert!(b.buttons.contains(&(b'F', Y)));
        assert!(parse("RT=NotAKey").is_err());
    }

    /// A file that did not read at the start is read again once KEY BINDINGS wrote it, not
    /// only one that did; without a write it is not read again, and a write that no longer
    /// reads keeps the last bindings.
    #[test]
    fn bindings_are_read_again_after_a_write_even_after_a_file_that_did_not_read() {
        let mut state = (0, None);
        assert!(refresh(&mut state, 0, || parse("RT = LeftClick").ok()).is_none(), "a typo: off");
        assert!(refresh(&mut state, 0, || -> Option<Bindings> { panic!("read again with no write") }).is_none());
        // KEY BINDINGS set the line: read again, and in use at once
        let fixed = refresh(&mut state, 1, || parse("RT = Mouse1").ok()).expect("read again after the write");
        assert_eq!(fixed.axes[1], [1]);
        // a later write that does not read keeps them
        let kept = refresh(&mut state, 2, || parse("RT = LeftClick").ok()).expect("the last bindings kept");
        assert_eq!(kept.axes[1], [1]);
        assert!(refresh(&mut state, 2, || -> Option<Bindings> { panic!("read again with no write") }).is_some());
    }

    #[test]
    fn wheel_names_parse_and_bind() {
        let b = parse(
            "DpadUp = Up, WheelUp
DpadDown = wheeldown",
        )
        .unwrap();
        assert!(b.buttons.contains(&(WHEEL_UP, UP)));
        assert!(b.buttons.contains(&(WHEEL_DOWN, DOWN)));
        assert!(b.buttons.contains(&(38, UP)));
        // No real key is 0x0E or 0x0F.
        assert!(key("0x0E").is_some_and(|v| v == WHEEL_UP));
    }

    #[test]
    fn wheel_notch_is_one_pulse_then_gap() {
        let mut w = Wheel::default();
        w.scroll(120);
        assert_eq!(w.poll(1000), Some(WHEEL_UP));
        assert_eq!(w.poll(1069), Some(WHEEL_UP));
        assert_eq!(w.poll(1070), None);
        w.scroll(-240);
        // Two queued notches are two presses, with a gap between.
        assert_eq!(w.poll(1080), None);
        assert_eq!(w.poll(1110), Some(WHEEL_DOWN));
        assert_eq!(w.poll(1179), Some(WHEEL_DOWN));
        assert_eq!(w.poll(1180), None);
        assert_eq!(w.poll(1219), None);
        assert_eq!(w.poll(1220), Some(WHEEL_DOWN));
        assert_eq!(w.poll(1290), None);
        assert_eq!(w.poll(2000), None);
    }

    #[test]
    fn wheel_fractions_add_up_and_reversal_drops_them() {
        let mut w = Wheel::default();
        w.scroll(60);
        assert_eq!(w.poll(0), None);
        w.scroll(60);
        assert_eq!(w.poll(0), Some(WHEEL_UP));
        let mut w = Wheel::default();
        w.scroll(100);
        w.scroll(-100);
        assert_eq!(w.poll(0), None);
        let mut w = Wheel::default();
        w.scroll(120 * 100);
        assert_eq!(w.queue.len(), WHEEL_QUEUE_MAX);
    }
}
