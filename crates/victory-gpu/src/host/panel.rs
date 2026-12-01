//! Slim vertical Top-Left F3 stats panel (with 2-minute sparkline graphs),
//! startup notice banner, and F2 performance advisor, rendered with smooth
//! anti-aliased Consolas text, 1px drop shadow, and a Vice City color theme.

use std::sync::{Once, OnceLock};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows::Win32::Graphics::Direct3D12::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_F2, VK_F3, VK_F7, VK_F8};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

use super::font::{Canvas, Rgb, bpp, theme};
use super::{Host, HostList, transition};

const EVERY: Duration = Duration::from_millis(500);
const UPLOADS: usize = 4;
const GRAPHS: usize = 4;
const HISTORY: usize = 190;

fn asked() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| crate::switch::on("VICTORY_PANEL"))
}

pub(super) fn shown() -> &'static AtomicBool {
    static SHOWN: OnceLock<AtomicBool> = OnceLock::new();
    SHOWN.get_or_init(|| AtomicBool::new(asked()))
}

fn pressed() -> bool {
    static DOWN: AtomicBool = AtomicBool::new(false);
    let down = unsafe { GetAsyncKeyState(i32::from(VK_F3)) } < 0;
    if DOWN.swap(down, Ordering::Relaxed) || !down {
        return false;
    }
    let mut process = 0;
    unsafe { GetWindowThreadProcessId(GetForegroundWindow(), &mut process) };
    process == std::process::id()
}

fn watch_f3() {
    static WATCH: Once = Once::new();
    WATCH.call_once(|| {
        let _ = std::thread::Builder::new().name("panel keys".into()).spawn(|| loop {
            std::thread::sleep(Duration::from_millis(10));
            if pressed() {
                shown().fetch_xor(true, Ordering::Relaxed);
            }
        });
    });
}

fn flush_pressed() -> Option<u8> {
    static DOWN: [AtomicBool; 2] = [const { AtomicBool::new(false) }; 2];
    let mut asked = None;
    let keys = [
        (VK_F8, crate::resource::FLUSH_SOFT),
        (VK_F7, crate::resource::FLUSH_HARD),
    ];
    for (was, (key, kind)) in DOWN.iter().zip(keys) {
        let down = unsafe { GetAsyncKeyState(i32::from(key)) } < 0;
        if !was.swap(down, Ordering::Relaxed) && down {
            asked = Some(kind);
        }
    }
    let kind = asked?;
    let mut process = 0;
    unsafe { GetWindowThreadProcessId(GetForegroundWindow(), &mut process) };
    (process == std::process::id()).then_some(kind)
}

fn scale_pct(height: u32) -> u32 {
    std::env::var("VICTORY_UI_PCT").ok().and_then(|v| v.parse::<u32>().ok()).filter(|&s| s >= 50).unwrap_or_else(|| ((height * 117) / 1080).clamp(95, 275))
}

#[inline]
fn s(base: u32, pct: u32) -> u32 {
    ((base * pct) + 50) / 100
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Stats,
    Notice(u32, u32),
    Advisor,
}

fn box_size(kind: Kind, pct: u32) -> (u32, u32) {
    match kind {
        Kind::Stats => (s(226, pct).max(170), s(394, pct).max(290)),
        Kind::Notice(cols, lines) => {
            let w = s((cols.max(20) * 9 + 28).min(560), pct).max(220);
            let h = s(lines.max(1) * 20 + 20, pct).max(40);
            (w, h)
        }
        Kind::Advisor => (s(610, pct).max(420), s(172, pct).max(124)),
    }
}

#[derive(Clone)]
enum StatRow {
    Metric { label: &'static str, value: String, color: Rgb, bold: bool, small: bool },
    Divider,
}

#[derive(Clone, Copy, Default)]
struct Counters([u64; COUNTERS]);

const COUNTERS: usize = 11;

impl Counters {
    fn now() -> Counters {
        use super::{CARD_CLOCK_US, COPY_BACK, PREPARING};
        #[cfg(feature = "diagnostics")]
        let recording = crate::copystat::peek(crate::copystat::C::RecordNs);
        #[cfg(not(feature = "diagnostics"))]
        let recording = 0;
        let get = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
        Counters([
            super::worked(),
            get(&CARD_CLOCK_US[0]),
            get(&CARD_CLOCK_US[1]),
            get(&CARD_CLOCK_US[2]),
            get(&PREPARING[3]),
            get(&COPY_BACK[0]),
            get(&COPY_BACK[1]),
            get(&crate::shadow::CARD_STATS[0]),
            crate::draw::dropped_now(),
            recording,
            crate::draw::drawn(),
        ])
    }

    fn since(self, before: Counters, frames: f64) -> [f64; COUNTERS] {
        let mut out = [0.0; COUNTERS];
        for (i, out) in out.iter_mut().enumerate() {
            let (was, is) = (before.0[i], self.0[i]);
            *out = if is >= was { is - was } else { is } as f64 / frames;
        }
        out
    }
}

pub(super) fn process_memory() -> (u64, u64) {
    use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let mut c = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) };
    (c.WorkingSetSize as u64, c.PagefileUsage as u64)
}

fn pc_memory() -> (u64, u64, u64) {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut m: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
    unsafe { GlobalMemoryStatusEx(&mut m) };
    (m.ullAvailPhys, m.ullTotalPhys, m.ullAvailPageFile)
}

fn cpu_times() -> (u64, u64, u64) {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes, GetSystemTimes};
    let t = |f: FILETIME| (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime);
    let z = || FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut created, mut exited, mut kernel, mut user) = (z(), z(), z(), z());
    unsafe { GetProcessTimes(GetCurrentProcess(), &mut created, &mut exited, &mut kernel, &mut user) };
    let (mut idle, mut sys_kernel, mut sys_user) = (z(), z(), z());
    unsafe { GetSystemTimes(&mut idle, &mut sys_kernel, &mut sys_user) };
    (t(kernel) + t(user), t(idle), t(sys_kernel) + t(sys_user))
}

fn cpu_percent(before: (u64, u64, u64), now: (u64, u64, u64), seconds: f64, cores: f64) -> (f64, f64) {
    let ours = now.0.saturating_sub(before.0) as f64 / 1e7;
    let game = 100.0 * ours / (seconds * cores).max(1e-9);
    let (idle, all) = (now.1.saturating_sub(before.1) as f64, now.2.saturating_sub(before.2) as f64);
    let pc = if all > 0.0 { 100.0 * (all - idle) / all } else { 0.0 };
    (game.clamp(0.0, 100.0), pc.clamp(0.0, 100.0))
}

#[derive(Clone, Copy, Default)]
struct Pc {
    cpu_game: f64,
    cpu_pc: f64,
    free: u64,
    total: u64,
    commit_left: u64,
}

fn build_rows(c: &[f64; COUNTERS], ms: f64, worst: f64, cost: f64, pc: Pc, output: (u32, u32), host: &Host) -> Vec<StatRow> {
    let gb = |bytes: u64| bytes as f64 / (1u64 << 30) as f64;
    let (_, private) = process_memory();
    let [budget, used, _, shared] = host.video_memory().unwrap_or_default();
    let idle = (c[1] / 1e3).min(ms);
    let fps = 1e3 / ms.max(0.001);
    let (fg_lbl, fg_val, fg_col) = match crate::streamline::framegen_reading() {
        crate::streamline::FramegenReading::Off => ("FG", "OFF".to_owned(), theme::MUTED),
        crate::streamline::FramegenReading::Dlss(None) => ("FG", "WAIT".to_owned(), theme::AMBER),
        crate::streamline::FramegenReading::Dlss(Some(per)) => {
            let lbl = match per {
                2 => "FG 2X",
                3 => "FG 3X",
                4 => "FG 4X",
                5 => "FG 5X",
                6 => "FG 6X",
                _ => "FG",
            };
            (lbl, format!("{:.1} FPS", fps * f64::from(per)), theme::MINT)
        }
        crate::streamline::FramegenReading::Fsr => ("FSR3", "2X ON".to_owned(), theme::MINT),
    };
    let dlss_val = match crate::streamline::upscaled_lately() {
        Some((mode, _, _, Some(preset))) => format!("{} ({preset})", mode.to_ascii_uppercase()),
        Some((mode, _, _, None)) => mode.to_ascii_uppercase(),
        None => format!("OFF {}P", output.1),
    };
    let (rt_val, rt_col, rt_bold) = if crate::hwrt::active() {
        ("DXR".to_owned(), theme::PINK, true)
    } else if std::env::var_os("VICTORY_BVH_BUILDER").is_some_and(|v| v == "1") {
        ("ON".to_owned(), theme::PINK, true)
    } else {
        ("OFF".to_owned(), theme::MUTED, false)
    };
    let vram_col = if budget > 0 && (used as f64 / budget as f64) > 0.85 { theme::CORAL } else { theme::TEXT };
    let drop_col = if c[8] >= 1.0 { theme::CORAL } else { theme::MINT };
    let free_col = if pc.free < (3u64 << 30) { theme::AMBER } else { theme::TEXT };

    vec![
        StatRow::Metric { label: "FPS", value: format!("{fps:.1}"), color: theme::CYAN, bold: true, small: false },
        StatRow::Metric { label: "FRAME", value: format!("{ms:.1} ms"), color: theme::TEXT, bold: false, small: false },
        StatRow::Metric { label: "LONGEST", value: format!("{worst:.0} ms"), color: theme::MUTED, bold: false, small: false },
        StatRow::Metric { label: fg_lbl, value: fg_val, color: fg_col, bold: true, small: false },
        StatRow::Metric { label: "DLSS", value: dlss_val, color: theme::CYAN, bold: false, small: false },
        StatRow::Metric { label: "RT", value: rt_val, color: rt_col, bold: rt_bold, small: false },
        StatRow::Divider,
        StatRow::Metric { label: "DRAWS", value: format!("{:.0}", c[10]), color: theme::TEXT, bold: false, small: false },
        StatRow::Metric { label: "DROPPED", value: format!("{:.0}", c[8]), color: drop_col, bold: false, small: false },
        StatRow::Metric { label: "SUBMIT BUSY", value: format!("{:.1} ms", c[0] / 1e3), color: theme::TEXT, bold: false, small: false },
        StatRow::Metric { label: "WAITS FOR GPU", value: format!("{:.1} ms", c[3] / 1e3), color: theme::TEXT, bold: false, small: false },
        StatRow::Metric { label: "GPU BUSY", value: format!("{:.1} ms", ms - idle), color: theme::TEXT, bold: false, small: false },
        StatRow::Metric { label: "COPY BACK", value: format!("{:.1} ms", c[6] / 1e3), color: theme::MUTED, bold: false, small: false },
        StatRow::Divider,
        StatRow::Metric { label: "RAM", value: format!("{:.1} GB", gb(private)), color: theme::TEXT, bold: false, small: false },
        StatRow::Metric { label: "FREE RAM", value: format!("{:.1}/{:.0}G", gb(pc.free), gb(pc.total)), color: free_col, bold: false, small: false },
        StatRow::Metric { label: "VRAM", value: format!("{:.1}/{:.1}G", gb(used), gb(budget)), color: vram_col, bold: false, small: false },
        StatRow::Metric { label: "SHARED", value: format!("{:.1} GB", gb(shared)), color: theme::MUTED, bold: false, small: false },
        StatRow::Metric { label: "CPU", value: format!("{:.0}% / {:.0}%", pc.cpu_game, pc.cpu_pc), color: theme::TEXT, bold: false, small: false },
        StatRow::Metric { label: "COMMIT LEFT", value: format!("{:.1} GB", gb(pc.commit_left)), color: theme::MUTED, bold: false, small: true },
        StatRow::Metric { label: "THIS PANEL", value: format!("{cost:.0} us"), color: theme::MUTED, bold: false, small: true },
    ]
}

fn render_stats(rows: &[StatRow], history: &[Vec<f32>], pct: u32, format: DXGI_FORMAT, pitch: usize) -> Option<Vec<u8>> {
    let (w, h) = box_size(Kind::Stats, pct);
    let mut c = Canvas::new(w, h)?;
    let border = (pct / 100).max(1);
    let bar_h = s(3, pct).max(2);
    let pad_x = s(10, pct) as i32;
    let right_x = w as i32 - pad_x;
    let shadow = (pct / 110).max(1) as i32;
    let f_main = s(12, pct) as i32;
    let f_small = s(10, pct) as i32;
    let row_step = s(15, pct) as i32;
    let small_step = s(13, pct) as i32;

    c.clear(theme::BG);
    c.stroke_border(border, theme::BORDER);
    c.top_gradient_bar(bar_h, theme::PINK, theme::CYAN);

    let mut y = (bar_h + s(7, pct)) as i32;
    for r in rows {
        match r {
            StatRow::Metric { label, value, color, bold, small } => {
                let fh = if *small { f_small } else { f_main };
                let lcol = if *small { theme::MUTED } else { theme::LABEL };
                c.text(pad_x, y, label, "Consolas", fh, false, lcol, shadow);
                c.text_right(right_x, y, value, "Consolas", fh, *bold, *color, shadow);
                y += if *small { small_step } else { row_step };
            }
            StatRow::Divider => {
                let dy = (y + s(2, pct) as i32).max(0) as u32;
                c.fill_rect(pad_x as u32, dy, w.saturating_sub(pad_x as u32), dy + border, theme::DIVIDER);
                y += s(7, pct) as i32;
            }
        }
    }

    // 4 compact 2-minute sparkline graphs (FPS/60, CPU, RAM, VRAM)
    let dy = (y + s(2, pct) as i32).max(0) as u32;
    c.fill_rect(pad_x as u32, dy, w.saturating_sub(pad_x as u32), dy + border, theme::DIVIDER);
    let gx0 = pad_x as u32;
    let gx1 = w.saturating_sub(pad_x as u32);
    let gw = gx1.saturating_sub(gx0);
    let mut gy = dy + s(6, pct);
    let gh = s(14, pct).max(10);
    let ggap = s(4, pct).max(2);
    let g_cols = [theme::CYAN, theme::PINK, theme::AMBER, theme::MINT];
    let g_lbls = ["FPS", "CPU", "RAM", "VRAM"];
    let f_glbl = s(9, pct) as i32;

    for i in 0..GRAPHS {
        if gy + gh >= h.saturating_sub(border) {
            break;
        }
        c.fill_rect(gx0, gy, gx1, gy + gh, theme::GRAPH_BG);
        if let Some(samples) = history.get(i) {
            let n = samples.len();
            if n > 0 && gw > 0 {
                let cols = gw.min(HISTORY as u32);
                for dx in 0..cols {
                    let back = (cols - 1 - dx) as usize;
                    if let Some(&val) = n.checked_sub(1 + back).and_then(|k| samples.get(k)) {
                        let bh = (val.clamp(0.0, 1.0) * (gh - 1) as f32).round() as u32;
                        if bh > 0 {
                            let x = gx1 - cols + dx;
                            c.fill_rect(x, gy + gh - bh, x + 1, gy + gh, g_cols[i]);
                        }
                    }
                }
            }
        }
        c.text(gx0 as i32 + 2, gy as i32 + 1, g_lbls[i], "Consolas", f_glbl, true, theme::TEXT, 1);
        gy += gh + ggap;
    }

    c.pack(format, pitch)
}

fn render_notice(lines: &[String], kind: Kind, pct: u32, format: DXGI_FORMAT, pitch: usize) -> Option<Vec<u8>> {
    let (w, h) = box_size(kind, pct);
    let mut c = Canvas::new(w, h)?;
    let border = (pct / 100).max(1);
    let bar_h = s(3, pct).max(2);
    let pad_x = s(14, pct) as i32;
    let shadow = (pct / 110).max(1) as i32;
    let fh = s(13, pct) as i32;
    let step = s(18, pct) as i32;

    c.clear(theme::BG);
    c.stroke_border(border, theme::BORDER);
    c.top_gradient_bar(bar_h, theme::PINK, theme::CYAN);

    let mut y = (bar_h + s(9, pct)) as i32;
    for (idx, line) in lines.iter().enumerate() {
        let col = if idx == 0 { theme::CYAN } else { theme::TEXT };
        c.text(pad_x, y, line, "Consolas", fh, idx == 0, col, shadow);
        y += step;
    }
    c.pack(format, pitch)
}

fn render_advisor(lines: &[String], pct: u32, format: DXGI_FORMAT, pitch: usize) -> Option<(Vec<u8>, u32)> {
    let (w, max_h) = box_size(Kind::Advisor, pct);
    let mut c = Canvas::new(w, max_h)?;
    let border = (pct / 100).max(1);
    let bar_h = s(3, pct).max(2);
    let pad_x = s(14, pct) as i32;
    let shadow = (pct / 110).max(1) as i32;
    let fh = s(12, pct) as i32;
    let step = s(17, pct) as i32;
    let visible = lines.len().max(1) as u32;
    let draw_h = (bar_h + s(8, pct) + visible * s(17, pct) + s(6, pct)).min(max_h);

    c.clear(theme::BG);
    c.fill_rect(0, 0, w, border, theme::BORDER);
    c.fill_rect(0, draw_h.saturating_sub(border), w, draw_h, theme::BORDER);
    c.fill_rect(0, 0, border, draw_h, theme::BORDER);
    c.fill_rect(w.saturating_sub(border), 0, w, draw_h, theme::BORDER);
    c.top_gradient_bar(bar_h, theme::PINK, theme::CYAN);

    let mut y = (bar_h + s(8, pct)) as i32;
    for (idx, line) in lines.iter().enumerate() {
        let (col, bold) = if idx == 0 {
            (theme::CYAN, true)
        } else if line.starts_with("LIMIT:") || line.starts_with("ALSO:") {
            (theme::CORAL, true)
        } else if line.starts_with("  TRY:") {
            (theme::MINT, false)
        } else if line.starts_with("NOTE:") {
            (theme::AMBER, false)
        } else {
            (theme::MUTED, false)
        };
        c.text(pad_x, y, line, "Consolas", fh, bold, col, shadow);
        y += step;
    }
    c.pack(format, pitch).map(|pic| (pic, draw_h))
}

struct Buffers {
    format: DXGI_FORMAT,
    pct: u32,
    width: u32,
    height: u32,
    draw_h: u32,
    pitch: u32,
    uploads: Vec<(ID3D12Resource, *mut u8)>,
    card: ID3D12Resource,
    turn: usize,
    fresh: bool,
    used: bool,
}

unsafe impl Send for Buffers {}

impl Buffers {
    fn new(host: &Host, kind: Kind, format: DXGI_FORMAT, pct: u32) -> Option<Buffers> {
        let (width, height) = box_size(kind, pct);
        let pitch = (width * bpp(format)?).next_multiple_of(256);
        let bytes = u64::from(pitch) * u64::from(height);
        let uploads = (0..UPLOADS).map(|_| host.upload_buffer(bytes)).collect::<Option<Vec<_>>>()?;
        let heap = D3D12_HEAP_PROPERTIES { Type: D3D12_HEAP_TYPE_DEFAULT, ..Default::default() };
        let desc = D3D12_RESOURCE_DESC {
            Dimension: D3D12_RESOURCE_DIMENSION_BUFFER,
            Width: bytes,
            Height: 1,
            DepthOrArraySize: 1,
            MipLevels: 1,
            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
            Layout: D3D12_TEXTURE_LAYOUT_ROW_MAJOR,
            ..Default::default()
        };
        let mut card: Option<ID3D12Resource> = None;
        unsafe {
            host.device
                .CreateCommittedResource(&heap, D3D12_HEAP_FLAG_NONE, &desc, D3D12_RESOURCE_STATE_COMMON, None, &mut card)
                .ok()?;
        }
        Some(Buffers { format, pct, width, height, draw_h: height, pitch, uploads, card: card?, turn: 0, fresh: false, used: false })
    }

    fn upload(&mut self, picture: Vec<u8>) {
        self.turn = (self.turn + 1) % UPLOADS;
        unsafe { std::ptr::copy_nonoverlapping(picture.as_ptr(), self.uploads[self.turn].1, picture.len()) };
        self.fresh = true;
    }

    fn copy(&mut self, list: &ID3D12GraphicsCommandList, back: &ID3D12Resource, at: (u32, u32), (width, height): (u32, u32)) {
        if at.0 >= width || at.1 >= height {
            return;
        }
        unsafe {
            if std::mem::take(&mut self.fresh) {
                if std::mem::replace(&mut self.used, true) {
                    crate::barstat::rb(list, &[transition(&self.card, D3D12_RESOURCE_STATE_COPY_SOURCE, D3D12_RESOURCE_STATE_COPY_DEST)]);
                }
                list.CopyResource(&self.card, &self.uploads[self.turn].0);
                crate::barstat::rb(list, &[transition(&self.card, D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_COPY_SOURCE)]);
            }
            let from = D3D12_TEXTURE_COPY_LOCATION {
                pResource: std::mem::transmute_copy(&self.card),
                Type: D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT,
                Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 {
                    PlacedFootprint: D3D12_PLACED_SUBRESOURCE_FOOTPRINT {
                        Offset: 0,
                        Footprint: D3D12_SUBRESOURCE_FOOTPRINT {
                            Format: self.format,
                            Width: self.width,
                            Height: self.height,
                            Depth: 1,
                            RowPitch: self.pitch,
                        },
                    },
                },
            };
            let to = D3D12_TEXTURE_COPY_LOCATION {
                pResource: std::mem::transmute_copy(back),
                Type: D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX,
                Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 { SubresourceIndex: 0 },
            };
            let part = D3D12_BOX {
                left: 0,
                top: 0,
                front: 0,
                right: self.width.min(width - at.0),
                bottom: self.draw_h.min(self.height).min(height - at.1),
                back: 1,
            };
            list.CopyTextureRegion(&to, at.0, at.1, 0, &from, Some(&part));
        }
    }
}

pub(super) struct Panel {
    since: Instant,
    frames: u32,
    last: Instant,
    worst: f64,
    cost: Duration,
    before: Counters,
    rows: Vec<StatRow>,
    changed: bool,
    buffers: Option<Buffers>,
    failed: bool,
    output: (u32, u32),
    history: Vec<Vec<f32>>,
    cpu: Option<((u64, u64, u64), Instant)>,
}

impl Panel {
    pub(super) fn new() -> Panel {
        watch_f3();
        let now = Instant::now();
        Panel {
            since: now,
            frames: 0,
            last: now,
            worst: 0.0,
            cost: Duration::ZERO,
            before: Counters::default(),
            rows: Vec::new(),
            changed: false,
            buffers: None,
            failed: false,
            output: (0, 0),
            history: vec![Vec::new(); GRAPHS],
            cpu: None,
        }
    }

    fn sample(&mut self, fps: f64, host: &Host) -> Pc {
        let now = (cpu_times(), Instant::now());
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
        let (cpu_game, cpu_pc) = match self.cpu.replace(now) {
            Some((before, at)) => cpu_percent(before, now.0, (now.1 - at).as_secs_f64(), cores),
            None => (0.0, 0.0),
        };
        let (free, total, commit_left) = pc_memory();
        let (_, private) = process_memory();
        let [budget, used, ..] = host.video_memory().unwrap_or_default();
        let ratio = |a: u64, b: u64| if b == 0 { 0.0 } else { a as f32 / b as f32 };
        let samples = [(fps / 60.0) as f32, (cpu_game / 100.0) as f32, ratio(private, total), ratio(used, budget)];
        for (graph, sample) in self.history.iter_mut().zip(samples) {
            if graph.len() == HISTORY {
                graph.remove(0);
            }
            graph.push(sample);
        }
        Pc { cpu_game, cpu_pc, free, total, commit_left }
    }

    pub(super) fn frame(&mut self, line: bool) {
        if let Some(kind) = flush_pressed() {
            crate::resource::ask_flush(kind);
        }
        if !shown().load(Ordering::Relaxed) {
            self.frames = 0;
            return;
        }
        let now = Instant::now();
        if self.frames == 0 {
            (self.since, self.last, self.worst, self.before) = (now, now, 0.0, Counters::now());
        }
        self.frames += 1;
        self.worst = self.worst.max((now - self.last).as_secs_f64() * 1e3);
        self.last = now;
        let elapsed = now - self.since;
        if elapsed < EVERY && !(line && elapsed * 2 >= EVERY) {
            return;
        }
        let Some(host) = super::host() else { return };
        let frames = f64::from(self.frames);
        let counters = Counters::now();
        let c = counters.since(self.before, frames);
        self.before = counters;
        let cost = self.cost.as_secs_f64() * 1e6 / frames;
        let ms = elapsed.as_secs_f64() * 1e3 / frames;
        let pc = self.sample(1e3 / ms.max(0.001), host);
        self.rows = build_rows(&c, ms, self.worst, cost, pc, self.output, host);
        self.changed = true;
        (self.since, self.frames, self.worst) = (now, 0, 0.0);
        self.cost = now.elapsed();
    }

    pub(super) fn draw(
        &mut self,
        host: &Host,
        list: &HostList,
        back: &ID3D12Resource,
        (width, height): (u32, u32),
        format: DXGI_FORMAT,
    ) {
        if !shown().load(Ordering::Relaxed) || self.rows.is_empty() || self.failed {
            return;
        }
        let began = Instant::now();
        self.output = (width, height);
        #[cfg(feature = "diagnostics")]
        let _ours = crate::replay::record::unrecorded();
        let pct = scale_pct(height);
        if self.buffers.as_ref().is_none_or(|b| (b.format, b.pct) != (format, pct)) {
            std::mem::forget(self.buffers.take());
            self.buffers = Buffers::new(host, Kind::Stats, format, pct);
            self.failed = self.buffers.is_none();
            self.changed = true;
        }
        let Some(buffers) = &mut self.buffers else { return };
        if std::mem::take(&mut self.changed) {
            if let Some(pic) = render_stats(&self.rows, &self.history, pct, format, buffers.pitch as usize) {
                buffers.upload(pic);
            }
        }
        let margin = s(10, pct);
        let x = margin.min(width.saturating_sub(buffers.width));
        let y = margin.min(height.saturating_sub(buffers.height));
        buffers.copy(&list.list, back, (x, y), (width, height));
        self.cost += began.elapsed();
    }
}

const NOTICE_FOR: Duration = Duration::from_secs(30);
const NOTICE_COLUMNS: u32 = 52;

pub(super) struct Notice {
    lines: Vec<String>,
    kind: Kind,
    since: Option<Instant>,
    buffers: Option<Buffers>,
    written: bool,
    done: bool,
}

impl Notice {
    pub(super) fn new() -> Notice {
        let warmup = super::menu::warmup_seconds().map(super::menu::warmup_notice).unwrap_or_default();
        let mut start = crate::start_notice::lines();
        if !start.is_empty() {
            start.push(String::new());
        }
        let lines: Vec<String> =
            start.into_iter().chain(warmup).chain(crate::streamline::notice()).map(|l| l.to_ascii_uppercase()).collect();
        let columns = lines.iter().map(|l| l.len() as u32).max().unwrap_or(0).min(NOTICE_COLUMNS);
        let kind = Kind::Notice(columns, lines.len() as u32);
        Notice { done: lines.is_empty(), lines, kind, since: None, buffers: None, written: false }
    }

    pub(super) fn showing(&self) -> bool {
        !self.done
    }

    pub(super) fn draw(&mut self, host: &Host, list: &HostList, back: &ID3D12Resource, (width, height): (u32, u32), format: DXGI_FORMAT) {
        if self.done {
            return;
        }
        let since = *self.since.get_or_insert_with(Instant::now);
        if since.elapsed() > NOTICE_FOR {
            std::mem::forget(self.buffers.take());
            self.done = true;
            return;
        }
        #[cfg(feature = "diagnostics")]
        let _ours = crate::replay::record::unrecorded();
        let pct = scale_pct(height);
        if self.buffers.as_ref().is_none_or(|b| (b.format, b.pct) != (format, pct)) {
            std::mem::forget(self.buffers.take());
            self.buffers = Buffers::new(host, self.kind, format, pct);
            self.written = false;
            if self.buffers.is_none() {
                self.done = true;
                return;
            }
        }
        let Some(buffers) = &mut self.buffers else { return };
        if !std::mem::replace(&mut self.written, true) {
            if let Some(pic) = render_notice(&self.lines, self.kind, pct, format, buffers.pitch as usize) {
                buffers.upload(pic);
            }
        }
        let at = (width.saturating_sub(buffers.width) / 2, s(18, pct));
        buffers.copy(&list.list, back, at, (width, height));
    }
}

pub(super) fn advisor_shown() -> &'static AtomicBool {
    static SHOWN: OnceLock<AtomicBool> = OnceLock::new();
    SHOWN.get_or_init(|| AtomicBool::new(crate::switch::on("VICTORY_ADVISOR")))
}

const ADVICE_LINES: usize = 7;

fn f2_pressed() -> bool {
    static DOWN: AtomicBool = AtomicBool::new(false);
    let down = unsafe { GetAsyncKeyState(i32::from(VK_F2)) } < 0;
    if DOWN.swap(down, Ordering::Relaxed) || !down {
        return false;
    }
    let mut process = 0;
    unsafe { GetWindowThreadProcessId(GetForegroundWindow(), &mut process) };
    process == std::process::id()
}

const FIRST_START_FOR: Duration = Duration::from_secs(60);
const FIRST_START: [&str; 2] = [
    "SHOWN FOR 1 MINUTE ON THE FIRST START OF A NEW BUILD, TO SAY WHAT",
    "THE GAME IS DOING. KEEP IT ON: F2, OR F1 > WHAT LIMITS FPS (F2)",
];

fn first_start_of_build() -> bool {
    if std::env::var_os("VICTORY_ADVISOR_FIRST").is_some_and(|v| v == "0") {
        return false;
    }
    let Some(home) = std::env::var_os("LOCALAPPDATA") else { return false };
    let build: String = env!("VICTORY_BUILD").chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect();
    let mark = std::path::Path::new(&home).join("victory").join("advisor-shown").join(build);
    if mark.exists() {
        return false;
    }
    let _ = std::fs::create_dir_all(mark.parent().unwrap_or(&mark));
    let _ = std::fs::write(&mark, "the performance explainer was shown on this build's first start\r\n");
    true
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Sample {
    fps: f64,
    ms: f64,
    gpu_ms: f64,
    wait_ms: f64,
    making: u64,
    dropped: f64,
    vram: f64,
    budget: f64,
    cap: f64,
    rays: bool,
    dlss: Option<&'static str>,
    framegen: u32,
}

fn advice(s: &Sample) -> Vec<String> {
    let mut out = vec![format!("{:.0} FPS  ({:.1} MS PER FRAME)", s.fps, s.ms)];
    let mut add = |what: String, help: &str| {
        if out.len() + 2 <= ADVICE_LINES {
            out.push(what);
            out.push(format!("  TRY: {help}"));
        }
    };
    let capped = s.cap > 0.0 && s.fps >= s.cap * 0.95;
    let gpu = s.gpu_ms >= s.ms * 0.85 || s.wait_ms >= s.ms * 0.25;
    let gpu_help = if s.rays {
        "TURN OFF RAY TRACING IN F1, OR PICK A LOWER DLSS MODE"
    } else if matches!(s.dlss, Some("quality" | "dlaa") | None) {
        "SET DLSS TO BALANCED OR PERFORMANCE IN F1"
    } else if s.framegen < 2 {
        "TURN ON FRAME GENERATION IN F1"
    } else {
        "PICK A LOWER DLSS MODE OR A SMALLER RESOLUTION"
    };
    let gpu_line = |lead: &str| format!("{lead}: YOUR GPU IS FULLY BUSY ({:.0} OF EVERY {:.0} MS)", s.gpu_ms, s.ms);
    if s.making > 0 {
        add(
            format!("LIMIT: {} SHADERS STILL COMPILING (STUTTER, MISSING OBJECTS)", s.making),
            "WAIT, IT CLEARS BY ITSELF. RUN THE PRELOAD BEFORE PLAYING",
        );
        if gpu {
            add(gpu_line("ALSO"), gpu_help);
        }
    } else if capped {
        add(format!("LIMIT: THE FRAME RATE CAP ({:.0} FPS)", s.cap), "RAISE FRAME RATE CAP IN F1");
    } else if gpu {
        add(gpu_line("LIMIT"), gpu_help);
    } else {
        let help = if s.framegen < 2 {
            "TURN ON FRAME GENERATION IN F1. LOWER GRAPHICS WILL NOT HELP"
        } else {
            "CLOSE BACKGROUND APPS. LOWER GRAPHICS WILL NOT HELP"
        };
        let idle = (s.ms - s.gpu_ms).max(0.0);
        add(format!("LIMIT: YOUR CPU (THE GPU WAITS {idle:.0} OF EVERY {:.0} MS)", s.ms), help);
    }
    if s.budget > 0.0 && s.vram >= s.budget * 0.97 {
        add(
            format!("ALSO: VIDEO MEMORY IS FULL ({:.1} OF {:.1} GB)", s.vram, s.budget),
            "A LOWER DLSS MODE, OR CLOSE APPS THAT USE THE GPU",
        );
    }
    if s.making == 0 && s.dropped >= 1.0 {
        add(
            format!("NOTE: {:.0} DRAWS SKIPPED, THEIR SHADERS CANNOT BE CONVERTED YET", s.dropped),
            "NOTHING ON YOUR SIDE. A LATER BUILD FIXES THESE",
        );
    }
    out
}

pub(super) struct Advisor {
    since: Instant,
    frames: u32,
    before: Counters,
    lines: Vec<String>,
    changed: bool,
    buffers: Option<Buffers>,
    failed: bool,
    first: bool,
    first_since: Option<Instant>,
}

impl Advisor {
    fn on(&self) -> bool {
        advisor_shown().load(Ordering::Relaxed) || self.first
    }

    pub(super) fn new() -> Advisor {
        Advisor {
            since: Instant::now(),
            frames: 0,
            before: Counters::default(),
            lines: Vec::new(),
            changed: false,
            buffers: None,
            failed: false,
            first: first_start_of_build(),
            first_since: None,
        }
    }

    pub(super) fn frame(&mut self) {
        if f2_pressed() {
            let on = !self.on();
            advisor_shown().store(on, Ordering::Relaxed);
            self.first = false;
            self.changed = true;
        }
        if self.first_since.is_some_and(|at| at.elapsed() >= FIRST_START_FOR) {
            self.first = false;
            self.changed = true;
        }
        if !self.on() {
            self.frames = 0;
            return;
        }
        let now = Instant::now();
        if self.frames == 0 {
            (self.since, self.before) = (now, Counters::now());
        }
        self.frames += 1;
        let elapsed = now - self.since;
        if elapsed < EVERY || self.frames < 2 {
            return;
        }
        let Some(host) = super::host() else { return };
        let frames = f64::from(self.frames - 1);
        let counters = Counters::now();
        let c = counters.since(self.before, frames);
        self.before = counters;
        let ms = elapsed.as_secs_f64() * 1e3 / frames;
        let [budget, used, _, _] = host.video_memory().unwrap_or_default();
        let gb = |bytes: u64| bytes as f64 / (1u64 << 30) as f64;
        let dlss = crate::streamline::upscaled_lately().map(|(mode, ..)| mode);
        let dlss = dlss.and_then(|m| {
            ["quality", "balanced", "performance", "ultraperformance", "dlaa"].into_iter().find(|k| m.eq_ignore_ascii_case(k))
        });
        let cap = std::env::var("VICTORY_MENU_FPS").ok().and_then(|v| v.parse::<f64>().ok()).filter(|&c| c < 1000.0);
        let sample = Sample {
            fps: 1e3 / ms.max(0.001),
            ms,
            gpu_ms: ms - (c[1] / 1e3).min(ms),
            wait_ms: c[3] / 1e3,
            making: crate::pipeline::making(),
            dropped: c[8],
            vram: gb(used),
            budget: gb(budget),
            cap: cap.unwrap_or(0.0),
            rays: std::env::var_os("VICTORY_BVH_BUILDER").is_some_and(|v| v == "1"),
            dlss,
            framegen: crate::streamline::shown_per_frame(),
        };
        self.lines = advice(&sample);
        self.changed = true;
        (self.since, self.frames) = (now, 1);
    }

    pub(super) fn draw(
        &mut self,
        host: &Host,
        list: &HostList,
        back: &ID3D12Resource,
        (width, height): (u32, u32),
        format: DXGI_FORMAT,
        notice: bool,
    ) {
        if notice || !self.on() || self.lines.is_empty() || self.failed {
            return;
        }
        if self.first && self.first_since.is_none() {
            self.first_since = Some(Instant::now());
        }
        #[cfg(feature = "diagnostics")]
        let _ours = crate::replay::record::unrecorded();
        let pct = scale_pct(height);
        if self.buffers.as_ref().is_none_or(|b| (b.format, b.pct) != (format, pct)) {
            std::mem::forget(self.buffers.take());
            self.buffers = Buffers::new(host, Kind::Advisor, format, pct);
            self.failed = self.buffers.is_none();
            self.changed = true;
        }
        let Some(buffers) = &mut self.buffers else { return };
        if std::mem::take(&mut self.changed) {
            let mut lines = self.lines.clone();
            if self.first && !advisor_shown().load(Ordering::Relaxed) {
                lines.extend(FIRST_START.map(str::to_owned));
            }
            if let Some((pic, draw_h)) = render_advisor(&lines, pct, format, buffers.pitch as usize) {
                buffers.draw_h = draw_h;
                buffers.upload(pic);
            }
        }
        let at = (width.saturating_sub(buffers.width) / 2, s(10, pct));
        buffers.copy(&list.list, back, at, (width, height));
    }
}