//! The F1 settings menu, rendered with smooth anti-aliased Segoe UI / Consolas
//! text, 1px drop shadow, active-row highlight bar, and a refined Vice City palette.
//! Includes 100% of v2026.11.29.01 features: F2 advisor toggle, per-item descriptions,
//! CLEAR SHADER CACHE, GPU adapter picker, M&K key bindings, gamepad menu navigation,
//! GRAY SHADOW LIFT, FORCE 3X ON RTX 40, and Series S picture modes.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use windows::Win32::Graphics::Direct3D12::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, VK_DOWN, VK_ESCAPE, VK_F1, VK_LEFT, VK_RETURN, VK_RIGHT, VK_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

use super::font::{Canvas, bpp, glyph, theme};
use super::{Host, HostList, transition};

const ROWS: usize = 20;
const COLUMNS: u32 = 60;
const PRELOAD: usize = 0;
const CLEAR: usize = 1;
const RESET: usize = 2;
const EXPORT: usize = 3;
const IMPORT: usize = 4;
const CLOSE: usize = 5;
const SAVE_QUIT: usize = 6;
const SAVE_RESTART: usize = 7;
const SAVE_NEXT: usize = 8;
const IMPORT_NAME: usize = 56;
const SCENE_DRAWS: u64 = 100;
const UPLOADS: usize = 4;

const ABOUT_PRELOAD: [&str; 3] = [
    "MAKES EVERY SHADER AHEAD, THEN STARTS THE GAME AGAIN.",
    "TAKES A WHILE: MAYBE A LONG TIME, DEPENDING ON HARDWARE.",
    "A LATER UPDATE OF THIS BUILD MAY NEED A NEW PRELOAD.",
];
const ABOUT_CLEAR: [&str; 3] = [
    "DELETES THE SHADERS AND PIPELINES MADE SO FAR AND RESTARTS.",
    "THE FIRST START AFTER IT MAY MISS PARTS OF THE PICTURE:",
    "START ONCE MORE, OR PRELOAD SHADERS. SAVES ARE KEPT.",
];
const CONFIRM_CLEAR: &str = "ENTER AGAIN: SAVE, CLOSE THE GAME AND CLEAR SHADERS";
const ABOUT_EXPORT: [&str; 3] = [
    "MAKES A ZIP OF YOUR SAVE IN SAVES, IN THE FOLDER OF",
    "GAME_SCARLETT_MASTER.EXE. SEND THAT ZIP TO SHARE IT.",
    "YOUR SAVE STAYS AS IT IS. GAME SETTINGS ARE LEFT OUT.",
];
const ABOUT_IMPORT: [&str; 3] = [
    "PUT A SAVE ZIP INTO SAVES, IN THE FOLDER OF",
    "GAME_SCARLETT_MASTER.EXE, THEN PRESS ENTER HERE AND",
    "PICK IT FROM THE LIST. YOUR GAME SETTINGS ARE KEPT.",
];
const PICK_TITLE: &str = "IMPORT SAVE";
const PICK_HELP: &str = "UP/DOWN PICK   ENTER TWICE IMPORTS IT";
const PICK_NONE: &str = "NONE YET: PUT A SAVE ZIP INTO SAVES IN THE GAME FOLDER";
const PICK_BACK: &str = "BACK TO THE SETTINGS";
const ABOUT_PICK: [&str; 3] = [
    "THE SAVE ZIPS IN SAVES, IN THE GAME FOLDER, NEWEST FIRST.",
    "ENTER TWICE: THE GAME RESTARTS WITH THE SAVE PICKED.",
    "YOUR OLD SAVE IS ZIPPED INTO SAVES FIRST, SO IT IS KEPT.",
];
const CONFIRM_IMPORT: &str = "ENTER AGAIN: IMPORT IT AND RESTART THE GAME";
const CONFIRM_PRELOAD: &str = "ENTER AGAIN: SAVE, CLOSE THE GAME AND PRELOAD";

const MFG: &str = "VICTORY_MFG_UNLOCKER";
const FORCE_MFG: &str = "VICTORY_FORCE_MFG_RTX40";
const ABOUT_FORCE_MFG: [&str; 3] = [
    "RTX 40: 3X DLSS FRAME GEN THROUGH MFG UNLOCKER (A MOD).",
    "NO FLIP METERING ON RTX 40: PACING IS LESS EVEN THAN 2X.",
    "IF THE CARD GIVES FEWER, 2X STAYS. APPLIES AT NEXT START.",
];
const ABOUT_MFG: [&str; 3] = [
    "A MOD, NOT OURS: DLSS FRAME GEN ON RTX 20 AND 30 CARDS.",
    "ON: DOWNLOADED FROM ITS GITHUB, RUN WITH DLSS FRAME GEN.",
    "NVIDIA DOES NOT SUPPORT IT. IF THE GAME FAILS, TURN IT OFF.",
];
const DLSS: &str = "VICTORY_MENU_DLSS";
const ABOUT_NO_DLSS: [&str; 3] = [
    "NVIDIA DLSS FILES MISSING (ABOUT 70 MB FROM NVIDIA).",
    "IN VICTORY PLAY, SAVE AND RESTART NOW TO DOWNLOAD.",
    "FOR THE SCRIPT LAUNCHER, RUN GET-NVIDIA-DLSS.CMD.",
];
const FRAMEGEN: &str = "VICTORY_MENU_FRAMEGEN";
const ABOUT_FRAMEGEN_RESTART: [&str; 3] = [
    "RESTART REQUIRED TO ENABLE FRAME GENERATION: THIS RUN",
    "STARTED WITHOUT IT. SAVE AND RESTART NOW TURNS IT ON.",
    "AFTER THAT IT CHANGES, OR TURNS OFF, LIVE.",
];
const CONSOLE: &str = "VICTORY_MENU_CONSOLE";
const X_RES: &str = "VICTORY_MENU_RES";
const S_RES: &str = "VICTORY_MENU_S_RES";
const S_MODES: [(&str, &str); 4] = [("720", "quality"), ("626", "balanced"), ("540", "performance"), ("360", "ultraperformance")];
const ABOUT_S_RES: [&str; 3] = [
    "THE SIZE THE GAME RENDERS AT. THE PICTURE IS 1920X1080.",
    "OTHER THAN 720 NEEDS DLSS: 720 QUALITY, 626 BALANCED, 540",
    "PERFORMANCE, 360 ULTRA PERF. NO DLAA: IT STOPS THE GAME.",
];
const REPO: &str = "GITHUB.COM/TRUSTNO1-CODER/VICTORY-NVIDIA";
const ADAPTER: &str = "VICTORY_ADAPTER";
const BINDS: &str = "VICTORY_MENU_KEY_BINDINGS";
const BINDS_TITLE: &str = "KEY BINDINGS";
const BINDS_HELP: &str = "UP/DOWN PICK   ENTER, THEN A KEY OR MOUSE BUTTON";
const BINDS_BACK: &str = "BACK TO THE SETTINGS";
const BINDS_OFF: &str = "TURN ON MOUSE AND KEYBOARD AND RESTART FIRST";
const ABOUT_BINDS: [&str; 3] = [
    "THE KEY OR MOUSE BUTTON PRESSED REPLACES THE LINE KEYS.",
    "ESC CANCELS. LEFT/RIGHT CHANGES THE SENSITIVITY.",
    "SAVED TO BINDINGS.INI AND USED AT ONCE.",
];

fn shown_name(name: &str) -> String {
    name.chars()
        .map(|c| c.to_ascii_uppercase())
        .map(|c| if c.is_ascii() && glyph(c as u8) != glyph(b'#') { c } else { '-' })
        .take(IMPORT_NAME)
        .collect()
}

struct Item {
    var: &'static str,
    label: &'static str,
    values: &'static [(&'static str, &'static str)],
    live: bool,
}

impl Item {
    fn values(&self) -> &'static [(&'static str, &'static str)] {
        if self.var == ADAPTER { adapters() } else { self.values }
    }
}

fn adapters() -> &'static [(&'static str, &'static str)] {
    static ALL: OnceLock<&'static [(&'static str, &'static str)]> = OnceLock::new();
    ALL.get_or_init(|| {
        let mut all: Vec<(&'static str, &'static str)> = vec![("", "AUTO")];
        #[cfg(windows)]
        unsafe {
            use windows::Win32::Graphics::Dxgi::{CreateDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE, IDXGIFactory1};
            if let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory1>() {
                for i in 0.. {
                    let Ok(adapter) = factory.EnumAdapters1(i) else { break };
                    let Ok(desc) = adapter.GetDesc1() else { continue };
                    if desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32 != 0 || (desc.DedicatedVideoMemory as u64) < (2 << 30) {
                        continue;
                    }
                    let len = desc.Description.iter().position(|&c| c == 0).unwrap_or(desc.Description.len());
                    let name = String::from_utf16_lossy(&desc.Description[..len]).trim().to_owned();
                    if all.iter().any(|(v, _)| *v == name) {
                        continue;
                    }
                    let gb = (desc.DedicatedVideoMemory as u64 + (512 << 20)) >> 30;
                    let shown = format!("{} {gb} GB", name.trim_start_matches("NVIDIA ").trim_start_matches("GeForce ").to_ascii_uppercase());
                    all.push((Box::leak(name.into_boxed_str()), Box::leak(shown.into_boxed_str())));
                }
            }
        }
        Box::leak(all.into_boxed_slice())
    })
}

const ON_UNSET: &[(&str, &str)] = &[("1", "ON"), ("", "OFF")];
const UNSET_ON: &[(&str, &str)] = &[("", "OFF"), ("1", "ON")];
const STAGES: &[(&str, &str)] = &[("2", "2"), ("1", "1"), ("0", "0 OFF")];
const ABOUT_SHADOW_LIFT: [&str; 3] = [
    "BRIGHTENS DARK SCENE PIXELS BEFORE THE INTERFACE.",
    "0% IS OFF, 100% IS THE MAXIMUM GRAY LIFT.",
    "APPLIES LIVE AND SAVES WITHOUT RESTARTING.",
];

#[rustfmt::skip]
const ITEMS: &[Item] = &[
    Item { var: "VICTORY_ADVISOR", label: "WHAT LIMITS FPS (F2)", values: &[("0", "OFF"), ("1", "ON")], live: true },
    Item { var: "VICTORY_MENU_DLSS", label: "DLSS", values: &[("quality", "QUALITY"), ("balanced", "BALANCED"), ("performance", "PERFORMANCE"), ("ultraperformance", "ULTRA PERFORMANCE"), ("dlaa", "DLAA (NATIVE)"), ("off", "OFF")], live: false },
    Item { var: "VICTORY_MENU_FRAMEGEN", label: "FRAME GENERATION", values: &[("0", "OFF"), ("2", "2X"), ("3", "3X"), ("4", "4X"), ("5", "5X"), ("6", "6X (MOST)")], live: false },
    Item { var: "VICTORY_MENU_FG_TYPE", label: "FRAME GEN TYPE", values: &[("auto", "AUTO"), ("dlss", "DLSS"), ("fsr", "FSR 3 (OLDER CARDS)"), ("fsr4", "FSR 4 (EXPERIMENTAL)")], live: false },
    Item { var: "VICTORY_MOVIE_GATE", label: "FRAME GEN PAUSED IN MOVIES", values: UNSET_ON, live: false },
    Item { var: MFG, label: "MFG UNLOCKER (MOD, RTX 20/30)", values: UNSET_ON, live: false },
    Item { var: FORCE_MFG, label: "FORCE 3X ON RTX 40 (MOD)", values: UNSET_ON, live: false },
    Item { var: "VICTORY_MENU_FPS", label: "FRAME RATE CAP", values: &[("1000", "NONE"), ("120", "120"), ("60", "60"), ("30", "30 (THE GAME)")], live: false },
    Item { var: "VICTORY_FPS_LINE", label: "FPS AT THE TOP", values: &[("1", "ON"), ("0", "OFF")], live: true },
    Item { var: "VICTORY_PANEL", label: "STATS PANEL (F3)", values: &[("0", "OFF"), ("1", "ON")], live: true },
    Item { var: "VICTORY_FULLSCREEN", label: "FULLSCREEN (NO BORDER)", values: UNSET_ON, live: false },
    Item { var: "VICTORY_CONTROLS", label: "CONTROLS", values: &[("", "AUTO"), ("keyboard", "KEYBOARD"), ("gamepad", "GAMEPAD"), ("dualsense", "DUALSENSE (NATIVE)")], live: false },
    Item { var: "VICTORY_MOUSE_CAPTURE", label: "MOUSE CAPTURE", values: UNSET_ON, live: false },
    Item { var: "VICTORY_MNK", label: "MOUSE AND KEYBOARD", values: UNSET_ON, live: false },
    Item { var: BINDS, label: "KEY BINDINGS", values: &[("", "ENTER OPENS")], live: false },
    Item { var: "VICTORY_VEHICLE_AUTO_CENTER", label: "VEHICLE AUTO-CENTER", values: UNSET_ON, live: true },
    Item { var: "VICTORY_IME_ENGLISH", label: "ENGLISH KEYBOARD", values: UNSET_ON, live: false },
    Item { var: ADAPTER, label: "GPU", values: &[("", "AUTO")], live: false },
    Item { var: "VICTORY_MENU_CONSOLE", label: "CONSOLE", values: &[("series-x", "SERIES X"), ("series-s", "SERIES S (FASTER)")], live: false },
    Item { var: X_RES, label: "SERIES X PICTURE", values: &[("1440", "2560X1440"), ("1080to1440", "1080P TO 1440P"), ("4k", "3840X2160")], live: false },
    Item { var: S_RES, label: "SERIES S PICTURE", values: &[("720", "1280X720 (THE GAME)"), ("626", "1113X626"), ("540", "960X540"), ("360", "640X360 (FASTEST)")], live: false },
    Item { var: "VICTORY_DLSS_PRESET", label: "DLSS MODEL", values: &[("", "DEFAULT"), ("auto", "AUTO (BY MODE)"), ("k", "K"), ("j", "J"), ("m", "M"), ("l", "L")], live: false },
    Item { var: "VICTORY_AMBIENT", label: "LIGHT ESTIMATE", values: &[("0.8", "0.8"), ("1", "1"), ("0.5", "0.5"), ("", "OFF")], live: false },
    Item { var: "VICTORY_SHADOW_LIFT", label: "GRAY SHADOW LIFT", values: &[("0", "0% (OFF)"), ("0.03", "10%"), ("0.06", "20%"), ("0.09", "30%"), ("0.12", "40%"), ("0.15", "50%"), ("0.18", "60%"), ("0.21", "70%"), ("0.24", "80%"), ("0.27", "90%"), ("0.3", "100% (MAX)")], live: true },
    Item { var: "VICTORY_PROBE_NEUTRAL", label: "NEUTRAL PROBE LIGHT", values: &[("0.3", "ON"), ("0", "OFF")], live: false },
    Item { var: "VICTORY_AMBIENT_SPECULAR", label: "REFLECTION ESTIMATE", values: ON_UNSET, live: false },
    Item { var: "VICTORY_AMBIENT_AIR", label: "FOG CAP", values: &[("1", "1"), ("1.5", "1.5"), ("2", "2"), ("", "NONE")], live: false },
    Item { var: "VICTORY_BVH_BUILDER", label: "RAY TRACING", values: UNSET_ON, live: false },
    Item { var: "VICTORY_HW_RT", label: "HARDWARE RAY TRACING", values: UNSET_ON, live: false },
    Item { var: "VICTORY_WATER_LIGHT", label: "WATER LIGHT", values: UNSET_ON, live: false },
    Item { var: "VICTORY_LEAVE_OUT", label: "FACE RELOCATION AND HEAT HAZE", values: &[("02384a60fda6f2d0,731a39171b568298", "LEFT OUT"), ("", "RUN (SLOWER, SMEARS)")], live: false },
    Item { var: "VICTORY_EARLY_DEPTH", label: "EARLY DEPTH TEST", values: ON_UNSET, live: false },
    Item { var: "VICTORY_WC_NO_BACK", label: "SKIP BIG COPY-BACKS", values: ON_UNSET, live: false },
    Item { var: "VICTORY_SOFT_VIEWS", label: "SOFT VIEWS (NO CUT FREEZES)", values: &[("copies", "ON"), ("", "OFF")], live: false },
    Item { var: "VICTORY_TEXTURE_NO_WAIT", label: "TEXTURE NO WAIT", values: ON_UNSET, live: false },
    Item { var: "VICTORY_PAINTED_EVERY", label: "REPAINTED TEXTURES", values: &[("", "OFF"), ("1", "EVERY FRAME"), ("4", "EVERY 4 FRAMES")], live: false },
    Item { var: "VICTORY_RELAY", label: "RELAY (SPEED, TRIANGLES)", values: STAGES, live: false },
    Item { var: "VICTORY_CARD_STEPS", label: "CARD STEPS", values: STAGES, live: false },
    Item { var: "VICTORY_PLACED_FILLS", label: "CONSTANTS AFTER PLACED COPIES", values: UNSET_ON, live: false },
    Item { var: "VICTORY_NARROW_BARRIERS", label: "NARROW GPU BARRIERS", values: UNSET_ON, live: false },
    Item { var: "VICTORY_INDIRECT_BATCH", label: "INDIRECT BATCH", values: STAGES, live: false },
    Item { var: "VICTORY_CARD_BUFFERS_MIN_KB", label: "CARD COMPARES FROM (KB)", values: &[("64", "64"), ("1024", "1024")], live: false },
    Item { var: "VICTORY_PORT_CONSTANTS", label: "CONSTANTS HEAP IN PLACE", values: UNSET_ON, live: false },
    Item { var: "VICTORY_THIN", label: "THIN LISTS", values: ON_UNSET, live: false },
    Item { var: "VICTORY_JOIN_PARTS", label: "JOIN PARTS", values: &[("8", "8"), ("", "1 (OFF)")], live: false },
    Item { var: "VICTORY_ASYNC_SUBMIT", label: "ASYNC SUBMIT (FRAME GEN WITHOUT THIN)", values: UNSET_ON, live: false },
];

fn about_item(var: &str) -> [&'static str; 3] {
    match var {
        "VICTORY_ADVISOR" => [
            "A LINE AT THE TOP SAYS WHAT HOLDS THE FRAME RATE BACK",
            "(THE CARD, THE CPU, SHADERS STILL BEING MADE) AND WHAT",
            "MAY HELP. F2 TURNS IT ON OR OFF WHILE YOU PLAY.",
        ],
        DLSS => [
            "NVIDIA DLSS: THE GAME DRAWS A SMALLER PICTURE AND DLSS",
            "UPSCALES IT. QUALITY LOOKS BEST, PERFORMANCE IS FASTER.",
            "NEEDS AN RTX CARD. OFF: THE PICTURE AS THE GAME DRAWS IT.",
        ],
        FRAMEGEN => [
            "ADDS FRAMES MADE BETWEEN THE GAME FRAMES: SMOOTHER",
            "MOTION, A LITTLE MORE DELAY ON YOUR INPUT. 2X SHOWS TWICE",
            "THE FRAMES. 3X AND MORE NEED AN RTX 50 CARD (OR A MOD).",
        ],
        "VICTORY_MENU_FG_TYPE" => [
            "WHICH FRAME GENERATION: DLSS ON RTX 40 AND LATER, OR",
            "AMD FSR 3 ON OLDER CARDS (2X ONLY). AUTO PICKS THE ONE",
            "YOUR CARD RUNS.",
        ],
        "VICTORY_MOVIE_GATE" => [
            "ON: FRAME GENERATION PAUSES WHILE THE GAME PLAYS A MOVIE.",
            "IN THE WORLD THE GAME WORKS ON A MOVIE NEARLY EVERY FRAME,",
            "SO ON MAY LEAVE FRAME GENERATION OFF THE WHOLE TIME.",
        ],
        "VICTORY_MENU_FPS" => [
            "THE MOST FRAMES A SECOND SHOWN. 30 IS WHAT THE GAME RUNS",
            "AT ON THE CONSOLE. A CAP KEEPS FRAMES EVEN AND THE CARD",
            "COOLER. NONE: AS MANY AS THE PC MAKES.",
        ],
        "VICTORY_FPS_LINE" => [
            "THE LINE AT THE TOP OF THE SCREEN WITH THE FRAME RATE",
            "AND THE TIME EACH FRAME TAKES.",
            "",
        ],
        "VICTORY_PANEL" => [
            "A PANEL OF NUMBERS: FRAME TIMES, CARD AND MEMORY USE,",
            "WHAT WAS SKIPPED OR IS WAITED FOR. F3 TURNS IT ON OR",
            "OFF WHILE YOU PLAY.",
        ],
        "VICTORY_FULLSCREEN" => [
            "ON: THE GAME FILLS THE SCREEN IN A WINDOW WITH NO BORDER.",
            "OFF: A NORMAL WINDOW YOU CAN MOVE AND RESIZE.",
            "",
        ],
        "VICTORY_CONTROLS" => [
            "AUTO: CONTROLLER PROMPTS, KEYBOARD ONES WHEN MOUSE AND",
            "KEYBOARD IS ON. GAMEPAD, DUALSENSE: CONTROLLERS ONLY.",
            "KEYBOARD: THE GAME ALWAYS SEES THE KEYBOARD AND MOUSE.",
        ],
        "VICTORY_MOUSE_CAPTURE" => [
            "ON: THE MOUSE STAYS IN THE GAME WINDOW AND ITS POINTER",
            "IS HIDDEN WHILE YOU PLAY. OFF: THE POINTER STAYS FREE.",
            "",
        ],
        "VICTORY_MNK" => [
            "ON: PLAY WITH A KEYBOARD AND MOUSE (THE KEYS ARE IN KEY",
            "BINDINGS), AND THE GAME SHOWS KEYBOARD PROMPTS.",
            "OFF: CONTROLLERS ONLY, WITH CONTROLLER PROMPTS.",
        ],
        BINDS => [
            "ENTER OPENS THE LIST OF ACTIONS AND THEIR KEYS, TO PUT",
            "ANOTHER KEY OR MOUSE BUTTON ON ONE. NEEDS MOUSE AND",
            "KEYBOARD ON.",
        ],
        "VICTORY_VEHICLE_AUTO_CENTER" => [
            "ON: THE GAME SWINGS THE CAMERA BACK BEHIND A VEHICLE",
            "YOU DRIVE. OFF: THE CAMERA STAYS WHERE YOU TURNED IT.",
            "",
        ],
        "VICTORY_IME_ENGLISH" => [
            "ON: AN ENGLISH KEYBOARD LAYOUT IS USED IN THE GAME",
            "WINDOW, SO ANOTHER LANGUAGE INPUT DOES NOT TAKE THE KEYS.",
            "",
        ],
        ADAPTER => [
            "WHICH GRAPHICS CARD RUNS THE GAME, ON A PC WITH MORE",
            "THAN ONE. AUTO LETS WINDOWS AND THE GAME PICK.",
            "",
        ],
        "VICTORY_MENU_CONSOLE" => [
            "WHICH CONSOLE THE GAME RUNS AS. SERIES X: MORE DETAIL AT",
            "A BIGGER SIZE. SERIES S: LESS DETAIL, SMALLER, FASTER ON",
            "SMALLER CARDS.",
        ],
        X_RES => [
            "THE SIZE THE GAME DRAWS AT AS A SERIES X. SMALLER IS",
            "FASTER. 1080P TO 1440P: DRAWN AT 1080P, SHOWN AT 1440P.",
            "",
        ],
        S_RES => ABOUT_S_RES,
        "VICTORY_DLSS_PRESET" => [
            "THE DLSS MODEL THAT UPSCALES. DEFAULT: THE ONE THE GAME",
            "SHIPS WITH. AUTO: WHAT NVIDIA ADVISES FOR THE DLSS MODE.",
            "OR PICK ONE YOURSELF.",
        ],
        "VICTORY_AMBIENT" => [
            "LIGHT FOR PLACES THE GAME LIGHTS WITH ITS RAY TRACING,",
            "MADE WITHOUT IT. HIGHER IS BRIGHTER IN SHADE.",
            "OFF: NONE, SO ROOMS AND SHADOWS ARE DARKER.",
        ],
        "VICTORY_PROBE_NEUTRAL" => [
            "ON: PLAIN GRAY LIGHT WHERE THE LIGHT ESTIMATE HAS NONE,",
            "IN PLACE OF A COLOURED CAST. NO EFFECT WITH RAY TRACING",
            "ON OR LIGHT ESTIMATE OFF.",
        ],
        "VICTORY_AMBIENT_SPECULAR" => [
            "ON: REFLECTIONS GET A STAND-IN FOR WHAT THEY WOULD SHOW,",
            "IN PLACE OF THE SKY. IT CAN TAKE ODD COLOURS: OFF IF",
            "REFLECTIONS LOOK WRONG.",
        ],
        "VICTORY_AMBIENT_AIR" => [
            "THE MOST LIGHT THE FOG AND HAZE MAY HAVE. LOWER KEEPS",
            "FOG FROM GLOWING TOO BRIGHT. NONE: AS THE GAME MAKES IT.",
            "",
        ],
        "VICTORY_BVH_BUILDER" => [
            "THE RAY TRACING OF THE GAME: LIGHT, SHADOWS, REFLECTIONS.",
            "LOOKS BEST, BUT SLOWER, AND IT NEEDS MORE CARD MEMORY.",
            "OFF: LIGHT ESTIMATE STANDS IN.",
        ],
        "VICTORY_HW_RT" => [
            "THE RAYS OF THE GAME ON THE RAY TRACING CORES OF THE CARD.",
            "A TRIAL: IN PLACE OF RAY TRACING ABOVE, NOT WITH IT.",
            "THE RAY TRACING SHADERS ARE TRANSLATED AGAIN.",
        ],
        "VICTORY_WATER_LIGHT" => [
            "ON: THE WATER GETS THE LIGHT OF ITS OWN DEPTH. OFF: THE",
            "WATER IS DARKER AND BLUER, A LITTLE FASTER.",
            "",
        ],
        "VICTORY_LEAVE_OUT" => [
            "LEFT OUT: TWO STEPS OF THE GAME ARE SKIPPED, THE FACE",
            "RELOCATION AND THE HEAT HAZE. FASTER, AND THEY BROKE THE",
            "PICTURE ON SOME CARDS. RUN: THE GAME DOES BOTH.",
        ],
        "VICTORY_EARLY_DEPTH" => [
            "ON: PIXELS HIDDEN BEHIND OTHERS ARE DROPPED BEFORE THEY",
            "ARE COLOURED, AS ON THE CONSOLE. FASTER. OFF IS FOR",
            "TESTS.",
        ],
        "VICTORY_WC_NO_BACK" => [
            "ON: WHAT SHADERS WRITE INTO BIG BUFFERS STAYS ON THE",
            "CARD, NOT COPIED BACK TO THE PC EACH FRAME. FASTER.",
            "OFF ONLY TO TEST A MISSING PART OF THE PICTURE.",
        ],
        "VICTORY_SOFT_VIEWS" => [
            "ON: MEMORY THE GAME MAPS TWICE IS KEPT AS COPIES, NOT",
            "AS WINDOWS VIEWS, WHICH FROZE THE GAME AT CUTS.",
            "",
        ],
        "VICTORY_TEXTURE_NO_WAIT" => [
            "ON: A TEXTURE STILL LOADING IS SHOWN WITH WHAT IS THERE,",
            "NOT WAITED FOR. FEWER STALLS, A BLURRY TEXTURE FOR A",
            "MOMENT.",
        ],
        "VICTORY_PAINTED_EVERY" => [
            "TEXTURES THE GAME PAINTS AGAIN WITHOUT SAYING SO ARE",
            "LOOKED AT THIS OFTEN. OFTENER SHOWS CHANGES SOONER,",
            "BUT COSTS TIME. OFF: THE USUAL CHECKS.",
        ],
        "VICTORY_RELAY" => [
            "SENDS THE DRAWING OF THE GAME TO THE CARD FROM A THREAD",
            "OF OURS. HIGHER STAGES ARE FASTER, AND MAY SHOW BROKEN",
            "TRIANGLES ON SOME PCS: LOWER IT IF THEY DO.",
        ],
        "VICTORY_CARD_STEPS" => [
            "STEPS THAT WAITED FOR THE CARD ON THE CPU ARE DONE ON THE",
            "CARD IN ORDER. HIGHER STAGES ARE FASTER: LOWER IT IF",
            "THE PICTURE BREAKS.",
        ],
        "VICTORY_PLACED_FILLS" => [
            "ON: A FILL THAT READS WHAT A COPY JUST WROTE TAKES IT",
            "FROM THE CARD, NOT AFTER A WAIT. FASTER ON SOME PCS.",
            "",
        ],
        "VICTORY_NARROW_BARRIERS" => [
            "ON: THE WAITS BETWEEN GPU WORK COVER ONLY WHAT IS USED,",
            "NOT EVERYTHING. CAN BE FASTER. A TEST: OFF IF THE",
            "PICTURE BREAKS.",
        ],
        "VICTORY_INDIRECT_BATCH" => [
            "DRAWS THE GAME HAS THE CARD WORK OUT ARE SENT IN BATCHES.",
            "HIGHER STAGES BATCH MORE: FASTER. LOWER IT IF PARTS OF",
            "THE PICTURE GO MISSING.",
        ],
        "VICTORY_CARD_BUFFERS_MIN_KB" => [
            "THE SMALLEST GAME BUFFER CHECKED FOR CHANGES ON THE CARD",
            "IN PLACE OF THE CPU. 64 CHECKS MORE OF THEM THERE: LESS",
            "CPU TIME, MORE CARD MEMORY.",
        ],
        "VICTORY_PORT_CONSTANTS" => [
            "ON: THE SMALL GRAPHICS HEAP OF THE GAME LIVES IN CARD",
            "MEMORY IN PLACE, NOT AS COPIES. A TEST: OFF IF THE",
            "PICTURE BREAKS.",
        ],
        "VICTORY_THIN" => [
            "ON: THE DRAWING CALLS OF THE GAME ARE RECORDED ON OUR",
            "THREADS. USUALLY FASTER. FRAME GENERATION NEEDS IT, OR",
            "ASYNC SUBMIT.",
        ],
        "VICTORY_JOIN_PARTS" => [
            "HOW MANY PARTS OF THE GAME WORK ARE SENT TO THE CARD AS",
            "ONE. 8 SENDS FEWER, BIGGER PIECES: LESS CPU TIME.",
            "",
        ],
        "VICTORY_ASYNC_SUBMIT" => [
            "ON: WORK FOR THE CARD IS SENT FROM A THREAD OF OURS, IN",
            "ORDER. LETS FRAME GENERATION RUN WITH THIN LISTS OFF.",
            "",
        ],
        MFG => ABOUT_MFG,
        FORCE_MFG => ABOUT_FORCE_MFG,
        "VICTORY_SHADOW_LIFT" => ABOUT_SHADOW_LIFT,
        _ => [""; 3],
    }
}

const ABOUT_SAVE_RESTART: [&str; 3] = [
    "SAVES THESE SETTINGS AND STARTS THE GAME AGAIN WITH THEM.",
    "PROGRESS SINCE YOUR LAST GAME SAVE IS LOST.",
    "",
];
const ABOUT_SAVE_NEXT: [&str; 3] = [
    "SAVES THESE SETTINGS FOR THE NEXT START. EACH CHANGE IS",
    "SAVED AS YOU MAKE IT TOO: THIS ONLY MAKES SURE.",
    "",
];
const ABOUT_RESET: [&str; 3] = [
    "DELETES YOUR SAVED SETTINGS: THE LAUNCHER DEFAULTS COME",
    "BACK AT THE NEXT START. YOUR GAME SAVES ARE KEPT.",
    "",
];
const ABOUT_CLOSE: [&str; 3] = [
    "CLOSES THIS MENU. CHANGES ARE SAVED AS YOU MAKE THEM.",
    "",
    "",
];

const ABOUT_SAVE_QUIT: [&str; 3] = [
    "SAVES THESE SETTINGS AND CLOSES THE GAME.",
    "PROGRESS SINCE YOUR LAST GAME SAVE IS LOST.",
    "",
];

const ACTIONS: [&str; 9] = [
    "PRELOAD SHADERS (RESTARTS THE GAME)",
    "CLEAR SHADER CACHE (RESTARTS THE GAME)",
    "RESET ALL TO PLAY DEFAULTS",
    "EXPORT SAVE (TO SAVES IN THE GAME FOLDER)",
    "IMPORT SAVE (PICK FROM SAVES)",
    "CLOSE",
    "SAVE AND CLOSE GAME",
    "SAVE AND RESTART NOW",
    "SAVE FOR NEXT START",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Then {
    Play,
    Preload,
    ClearShaders,
}

impl Then {
    fn switch(self) -> &'static str {
        match self {
            Then::Play => "",
            Then::Preload => "$env:VICTORY_PRELOAD='1'; ",
            Then::ClearShaders => "$env:VICTORY_CLEAR_SHADERS='1'; ",
        }
    }
}

fn get(var: &str) -> String {
    std::env::var(var).unwrap_or_default()
}

fn settings_file() -> Option<std::path::PathBuf> {
    let set = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(std::path::PathBuf::from);
    set("VICTORY_MENU_FILE")
        .or_else(|| set("VICTORY_HOME").map(|home| home.join("victory-settings.txt")))
        .or_else(|| set("LOCALAPPDATA").map(|base| base.join("victory").join("victory-settings.txt")))
}

pub(crate) fn warmup_seconds() -> Option<u64> {
    get("VICTORY_WARMUP_RESTART").parse().ok().filter(|s| *s > 0)
}

fn mark_written(mark: &std::path::Path) -> bool {
    if let Some(dir) = mark.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    std::fs::write(mark, "this victory.exe was warmed up (its first start, then a restart)\r\n").is_ok()
}

pub(crate) fn warmup_notice(seconds: u64) -> Vec<String> {
    vec![
        "FIRST START OF THIS VERSION: A ONE-TIME WARM-UP".to_owned(),
        format!("THE GAME RESTARTS BY ITSELF {seconds} SECONDS AFTER IT"),
        "LOADS INTO THE GAME (PRESS A AT THE TITLE SCREEN)".to_owned(),
        "THIS HAPPENS ONCE PER NEW VERSION, AND IS NEEDED:".to_owned(),
        "WITHOUT IT THE FIRST RUN STAYS AT ABOUT 14 FPS".to_owned(),
        String::new(),
    ]
}

fn new_console(command_line: &str, cwd: Option<&std::ffi::OsStr>) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{CREATE_NEW_CONSOLE, CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW};
    let mut line: Vec<u16> = command_line.encode_utf16().chain(Some(0)).collect();
    let cwd = cwd.map(|p| p.encode_wide().chain(Some(0)).collect::<Vec<_>>());
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let made = unsafe {
        CreateProcessW(
            std::ptr::null(),
            line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NEW_CONSOLE,
            std::ptr::null(),
            cwd.as_ref().map_or(std::ptr::null(), |p| p.as_ptr()),
            &startup,
            &mut process,
        )
    };
    if made == 0 {
        return Err(std::io::Error::last_os_error());
    }
    unsafe {
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    Ok(())
}

fn live(item: &Item) -> bool {
    item.live || (item.var == "VICTORY_MENU_FRAMEGEN" && crate::streamline::framegen_live())
}

fn fps_line_on() -> &'static AtomicBool {
    static ON: OnceLock<AtomicBool> = OnceLock::new();
    ON.get_or_init(|| AtomicBool::new(std::env::var_os("VICTORY_FPS_LINE").is_none_or(|v| v != "0")))
}

fn fps_line() -> Option<String> {
    if !fps_line_on().load(Ordering::Relaxed) {
        return None;
    }
    if super::panel::shown().load(Ordering::Relaxed) {
        return None;
    }
    let fps = f64::from(super::METER_FPS_TENTHS.load(Ordering::Relaxed)) / 10.0;
    if fps <= 0.0 {
        return None;
    }
    Some(match crate::streamline::shown_per_frame() {
        1 => format!("FPS: {fps:.1}"),
        per => format!("FPS: {fps:.1}   FG: {:.1}", fps * f64::from(per)),
    })
}

fn index_of(item: &Item, value: &str) -> Option<usize> {
    if item.var == "VICTORY_SHADOW_LIFT" && value.is_empty() {
        return Some(0);
    }
    item.values().iter().position(|(v, _)| *v == value)
}

fn shown_value(item: &Item, value: &str) -> String {
    match index_of(item, value) {
        Some(i) => item.values()[i].1.to_owned(),
        None if value.is_empty() => "NOT SET".to_owned(),
        None => value.to_ascii_uppercase(),
    }
}

#[derive(Clone, Copy)]
enum MenuKey {
    Keyboard(u16),
    Pad(u16),
}

static MENU_KEYS: Mutex<Vec<MenuKey>> = Mutex::new(Vec::new());
static PAD_TOGGLES: AtomicUsize = AtomicUsize::new(0);
static PAD_GENERATION: AtomicUsize = AtomicUsize::new(0);

pub fn settings_pad_capture() -> (bool, bool) {
    let pending = PAD_TOGGLES.load(Ordering::Acquire) != 0;
    (crate::SETTINGS_MENU_OPEN.load(Ordering::Relaxed), pending)
}

pub fn settings_pad_key(key: Option<u16>) {
    let mut keys = MENU_KEYS.lock().unwrap_or_else(|e| e.into_inner());
    match key {
        Some(vk) => {
            if vk == VK_F1 {
                PAD_TOGGLES.fetch_add(1, Ordering::Relaxed);
            }
            keys.push(MenuKey::Pad(vk));
        }
        None => {
            PAD_GENERATION.fetch_add(1, Ordering::Release);
            keys.retain(|key| {
                if matches!(key, MenuKey::Pad(VK_F1)) {
                    PAD_TOGGLES.fetch_sub(1, Ordering::Release);
                }
                matches!(key, MenuKey::Keyboard(_))
            });
        }
    }
}

fn focused() -> bool {
    let mut process = 0;
    unsafe { GetWindowThreadProcessId(GetForegroundWindow(), &mut process) };
    process == std::process::id()
}

fn watch_keys() {
    static WATCH: std::sync::Once = std::sync::Once::new();
    WATCH.call_once(|| {
        let _ = std::thread::Builder::new().name("settings menu keys".into()).spawn(|| {
            const WATCHED: [u16; 7] = [VK_F1, VK_UP, VK_DOWN, VK_LEFT, VK_RIGHT, VK_RETURN, VK_ESCAPE];
            const REPEAT_DELAY: u32 = 30;
            const REPEAT_EVERY: u32 = 6;
            let mut held = [0u32; WATCHED.len()];
            loop {
                std::thread::sleep(Duration::from_millis(10));
                let ours = focused();
                for (i, &vk) in WATCHED.iter().enumerate() {
                    let down = ours && unsafe { GetAsyncKeyState(i32::from(vk)) } < 0;
                    if down {
                        let repeatable = matches!(vk, VK_UP | VK_DOWN | VK_LEFT | VK_RIGHT);
                        let fire = held[i] == 0
                            || (repeatable
                                && held[i] >= REPEAT_DELAY
                                && (held[i] - REPEAT_DELAY) % REPEAT_EVERY == 0);
                        if fire {
                            MENU_KEYS.lock().unwrap_or_else(|e| e.into_inner()).push(MenuKey::Keyboard(vk));
                        }
                        held[i] = held[i].saturating_add(1);
                    } else {
                        held[i] = 0;
                    }
                }
            }
        });
    });
}

fn scale_pct(height: u32) -> u32 {
    std::env::var("VICTORY_UI_PCT").ok().and_then(|v| v.parse::<u32>().ok()).filter(|&s| s >= 50).unwrap_or_else(|| ((height * 117) / 1080).clamp(95, 275))
}

#[inline]
fn s(base: u32, pct: u32) -> u32 {
    ((base * pct) + 50) / 100
}

fn menu_size(pct: u32) -> (u32, u32) {
    (s(676, pct).max(490), s(592, pct).max(416))
}

fn pill_size(pct: u32) -> (u32, u32) {
    (s(220, pct).max(160), s(30, pct).max(24))
}

struct Buffers {
    format: DXGI_FORMAT,
    pct: u32,
    width: u32,
    height: u32,
    pitch: u32,
    uploads: Vec<(ID3D12Resource, *mut u8)>,
    card: ID3D12Resource,
    turn: usize,
    fresh: bool,
    used: bool,
}

unsafe impl Send for Buffers {}

impl Buffers {
    fn new(host: &Host, format: DXGI_FORMAT, pct: u32) -> Option<Buffers> {
        let (width, height) = menu_size(pct);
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
        Some(Buffers { format, pct, width, height, pitch, uploads, card: card?, turn: 0, fresh: false, used: false })
    }

    fn upload(&mut self, picture: Vec<u8>) {
        self.turn = (self.turn + 1) % UPLOADS;
        unsafe { std::ptr::copy_nonoverlapping(picture.as_ptr(), self.uploads[self.turn].1, picture.len()) };
        self.fresh = true;
    }
}

pub(super) struct Menu {
    values: Vec<String>,
    started: Vec<String>,
    at: usize,
    note: String,
    changed: bool,
    painted: Option<String>,
    buffers: Option<Buffers>,
    failed: bool,
    imports: Vec<String>,
    import_at: usize,
    picking: bool,
    binds: Option<binds::Binds>,
}

impl Menu {
    pub(super) fn new() -> Menu {
        watch_keys();
        if std::env::var_os("VICTORY_MENU_OPEN").is_some_and(|v| v == "1") {
            crate::SETTINGS_MENU_OPEN.store(true, Ordering::Relaxed);
        }
        let values: Vec<String> = ITEMS
            .iter()
            .map(|i| {
                let v = get(i.var);
                if i.var == "VICTORY_VEHICLE_AUTO_CENTER" && v != "1" {
                    String::new()
                } else {
                    v
                }
            })
            .collect();
        Menu {
            started: values.clone(),
            values,
            at: 0,
            note: String::new(),
            changed: true,
            painted: None,
            buffers: None,
            failed: false,
            imports: Vec::new(),
            import_at: 0,
            picking: false,
            binds: None,
        }
    }

    fn open() -> bool {
        crate::SETTINGS_MENU_OPEN.load(Ordering::Relaxed)
    }

    fn value(&self, var: &str) -> &str {
        ITEMS.iter().position(|i| i.var == var).map_or("", |i| self.values[i].as_str())
    }

    fn hidden(&self, row: usize) -> bool {
        let series_s = self.value(CONSOLE) == "series-s";
        ITEMS.get(row).is_some_and(|i| if series_s { i.var == X_RES } else { i.var == S_RES })
    }

    fn rows(&self) -> Vec<usize> {
        (0..ITEMS.len() + ACTIONS.len()).filter(|r| !self.hidden(*r)).collect()
    }

    fn step(&self, step: isize) -> usize {
        let rows = self.rows();
        let n = rows.len() as isize;
        match rows.iter().position(|r| *r == self.at) {
            Some(p) => rows[(p as isize + step).rem_euclid(n) as usize],
            None => rows.iter().copied().find(|r| *r > self.at).unwrap_or(rows[0]),
        }
    }

    fn render_menu(&self, width: u32, height: u32, pct: u32, format: DXGI_FORMAT, pitch: usize) -> Option<Vec<u8>> {
        let mut c = Canvas::new(width, height)?;
        let border = (pct / 100).max(1);
        let bar_h = s(3, pct).max(2);
        let pad_x = s(16, pct) as i32;
        let shadow = (pct / 110).max(1) as i32;

        c.clear(theme::BG);
        c.stroke_border(border, theme::BORDER);
        c.top_gradient_bar(bar_h, theme::PINK, theme::CYAN);

        let hdr_y = (bar_h + s(10, pct)) as i32;
        let div1_y = bar_h + s(51, pct);
        let row_h = s(21, pct) as i32;
        let f_row = s(13, pct) as i32;
        let f_tag = s(11, pct) as i32;
        let footer_y = height.saturating_sub(s(94, pct));
        let f_foot = s(11, pct) as i32;

        // 1. IMPORT SAVE picker view
        if self.picking {
            let (right_hint, help) = if crate::settings_pad_mode() != crate::SettingsPadMode::Off {
                ("ESC / B: BACK", "UP/DOWN PICK   ENTER OR A TWICE TO IMPORT")
            } else {
                ("ESC: BACK", PICK_HELP)
            };
            c.text(pad_x, hdr_y, PICK_TITLE, "Segoe UI", s(17, pct) as i32, true, theme::TEXT, shadow);
            c.text_right(width as i32 - pad_x, hdr_y + s(3, pct) as i32, right_hint, "Consolas", s(12, pct) as i32, false, theme::MUTED, shadow);
            c.text(pad_x, hdr_y + s(23, pct) as i32, help, "Consolas", s(11, pct) as i32, false, theme::MUTED, shadow);
            c.fill_rect(pad_x as u32, div1_y, width.saturating_sub(pad_x as u32), div1_y + border, theme::DIVIDER);

            let mut y = (div1_y + s(8, pct)) as i32;
            let mut avail = ROWS;
            if self.imports.is_empty() {
                c.text(s(22, pct) as i32, y, PICK_NONE, "Consolas", f_row, false, theme::AMBER, shadow);
                y += row_h;
                avail = ROWS.saturating_sub(1);
            }
            let total = self.imports.len() + 1;
            let first = self.import_at.saturating_sub(avail / 2).min(total.saturating_sub(avail));
            for row in first..(first + avail).min(total) {
                let selected = row == self.import_at;
                if selected {
                    let ry0 = (y - s(2, pct) as i32).max(0) as u32;
                    let ry1 = (y + row_h - s(3, pct) as i32).max(0) as u32;
                    c.fill_rect(s(10, pct), ry0, width.saturating_sub(s(10, pct)), ry1, theme::ROW_HI);
                    c.fill_rect(s(10, pct), ry0, s(13, pct), ry1, theme::PINK);
                }
                let (name, col) = match self.imports.get(row) {
                    Some(n) => (shown_name(n), if selected { theme::CYAN } else { theme::TEXT }),
                    None => (PICK_BACK.to_owned(), theme::PINK),
                };
                c.text(s(22, pct) as i32, y, &name, "Consolas", f_row, selected, col, shadow);
                y += row_h;
            }

            c.fill_rect(pad_x as u32, footer_y, width.saturating_sub(pad_x as u32), footer_y + border, theme::DIVIDER);
            let mut fy = (footer_y + s(7, pct)) as i32;
            for line in ABOUT_PICK {
                c.text(pad_x, fy, line, "Consolas", f_foot, false, theme::CYAN, shadow);
                fy += s(14, pct) as i32;
            }
            let note_txt = if self.note.is_empty() {
                format!("{} IN SAVES", self.imports.len())
            } else {
                self.note.clone()
            };
            c.text(pad_x, fy, &note_txt, "Consolas", f_foot, false, theme::AMBER, shadow);
            c.text(pad_x, fy + s(16, pct) as i32, REPO, "Consolas", f_foot, false, theme::MUTED, shadow);
            return c.pack(format, pitch);
        }

        // 2. KEY BINDINGS sub-menu view
        if let Some(b) = &self.binds {
            c.text(pad_x, hdr_y, BINDS_TITLE, "Segoe UI", s(17, pct) as i32, true, theme::TEXT, shadow);
            c.text_right(width as i32 - pad_x, hdr_y + s(3, pct) as i32, "ESC: BACK", "Consolas", s(12, pct) as i32, false, theme::MUTED, shadow);
            c.text(pad_x, hdr_y + s(23, pct) as i32, BINDS_HELP, "Consolas", s(11, pct) as i32, false, theme::MUTED, shadow);
            c.fill_rect(pad_x as u32, div1_y, width.saturating_sub(pad_x as u32), div1_y + border, theme::DIVIDER);

            let val_x = s(366, pct) as i32;
            let mut y = (div1_y + s(8, pct)) as i32;
            let total = binds::ROWS.len() + 1;
            let first = b.at.saturating_sub(ROWS / 2).min(total.saturating_sub(ROWS));
            for row in first..(first + ROWS).min(total) {
                let selected = row == b.at;
                if selected {
                    let ry0 = (y - s(2, pct) as i32).max(0) as u32;
                    let ry1 = (y + row_h - s(3, pct) as i32).max(0) as u32;
                    c.fill_rect(s(10, pct), ry0, width.saturating_sub(s(10, pct)), ry1, theme::ROW_HI);
                    c.fill_rect(s(10, pct), ry0, s(13, pct), ry1, theme::PINK);
                }
                match binds::ROWS.get(row) {
                    Some((name, label)) => {
                        let value = b.value(name);
                        let shown = if value.is_empty() { "NONE" } else { &value };
                        let lbl_col = if selected { theme::TEXT } else { theme::LABEL };
                        let val_col = if shown == "NONE" { theme::MUTED } else { theme::CYAN };
                        c.text(s(22, pct) as i32, y, label, "Consolas", f_row, selected, lbl_col, shadow);
                        c.text(val_x, y, shown, "Consolas", f_row, selected, val_col, shadow);
                    }
                    None => {
                        c.text(s(22, pct) as i32, y, BINDS_BACK, "Consolas", f_row, true, theme::PINK, shadow);
                    }
                }
                y += row_h;
            }

            c.fill_rect(pad_x as u32, footer_y, width.saturating_sub(pad_x as u32), footer_y + border, theme::DIVIDER);
            let mut fy = (footer_y + s(7, pct)) as i32;
            for line in ABOUT_BINDS {
                c.text(pad_x, fy, line, "Consolas", f_foot, false, theme::CYAN, shadow);
                fy += s(14, pct) as i32;
            }
            let note_txt = if self.note.is_empty() {
                "SAVED TO BINDINGS.INI IMMEDIATELY"
            } else {
                &self.note
            };
            c.text(pad_x, fy, note_txt, "Consolas", f_foot, false, theme::AMBER, shadow);
            c.text(pad_x, fy + s(16, pct) as i32, REPO, "Consolas", f_foot, false, theme::MUTED, shadow);
            return c.pack(format, pitch);
        }

        // 3. Normal settings menu
        let (close_hint, help) = match crate::settings_pad_mode() {
            crate::SettingsPadMode::StickShortcut => ("F1 / ESC / L3+R3 / B", "D-PAD/ARROWS PICK OR CHANGE   A/ENTER APPLY"),
            crate::SettingsPadMode::MenuOnly => ("F1 / ESC / B: CLOSE", "D-PAD/ARROWS PICK OR CHANGE   A/ENTER APPLY"),
            crate::SettingsPadMode::Off => ("F1 / ESC: CLOSE", "UP/DOWN PICK   LEFT/RIGHT CHANGE (AUTO-SAVES)   ENTER APPLY"),
        };
        c.text(pad_x, hdr_y, "VICTORY-NVIDIA SETTINGS", "Segoe UI", s(17, pct) as i32, true, theme::TEXT, shadow);
        c.text_right(width as i32 - pad_x, hdr_y + s(3, pct) as i32, close_hint, "Consolas", s(12, pct) as i32, false, theme::MUTED, shadow);
        c.text(pad_x, hdr_y + s(23, pct) as i32, help, "Consolas", s(11, pct) as i32, false, theme::MUTED, shadow);
        c.fill_rect(pad_x as u32, div1_y, width.saturating_sub(pad_x as u32), div1_y + border, theme::DIVIDER);

        let rows = self.rows();
        let total = rows.len();
        let at = rows.iter().position(|r| *r == self.at).unwrap_or(0);
        let first = at.saturating_sub(ROWS / 2).min(total.saturating_sub(ROWS));
        let val_x = s(366, pct) as i32;
        let mut y = (div1_y + s(8, pct)) as i32;

        for &row in &rows[first..(first + ROWS).min(total)] {
            let selected = row == self.at;
            if selected {
                let ry0 = (y - s(2, pct) as i32).max(0) as u32;
                let ry1 = (y + row_h - s(3, pct) as i32).max(0) as u32;
                c.fill_rect(s(10, pct), ry0, width.saturating_sub(s(10, pct)), ry1, theme::ROW_HI);
                c.fill_rect(s(10, pct), ry0, s(13, pct), ry1, theme::PINK);
            }
            if let Some(item) = ITEMS.get(row) {
                let value = &self.values[row];
                let shown = shown_value(item, value);
                let is_changed = *value != self.started[row];
                let is_live = live(item);
                let lbl_col = if selected { theme::TEXT } else { theme::LABEL };
                c.text(s(22, pct) as i32, y, item.label, "Consolas", f_row, selected, lbl_col, shadow);

                let val_col = match shown.as_str() {
                    "ON" | "2X" | "3X" | "4X" | "5X" | "6X (MOST)" => theme::MINT,
                    "OFF" | "0% (OFF)" | "NOT SET" => theme::MUTED,
                    "DLSS" | "QUALITY" | "BALANCED" | "PERFORMANCE" | "ULTRA PERFORMANCE"
                    | "DLAA (NATIVE)" | "3840X2160" | "2560X1440" | "1280X720 (THE GAME)"
                    | "1113X626" | "960X540" | "640X360 (FASTEST)" | "ENTER OPENS" => theme::CYAN,
                    _ => theme::TEXT,
                };
                let val_txt = format!("< {shown} >");
                c.text(val_x, y, &val_txt, "Consolas", f_row, selected, val_col, shadow);

                let tag = if is_changed {
                    if is_live { "*LIVE" } else { "*" }
                } else if is_live {
                    "LIVE"
                } else {
                    ""
                };
                if !tag.is_empty() {
                    let tag_col = if is_changed { theme::AMBER } else { theme::MINT };
                    c.text_right(width as i32 - pad_x, y + s(2, pct) as i32, tag, "Consolas", f_tag, true, tag_col, shadow);
                }
            } else {
                let act_idx = row - ITEMS.len();
                let act_col = if act_idx == SAVE_RESTART || act_idx == SAVE_QUIT {
                    theme::PINK
                } else if act_idx == SAVE_NEXT || act_idx == EXPORT || act_idx == IMPORT {
                    theme::CYAN
                } else if act_idx == CLEAR || act_idx == RESET {
                    theme::AMBER
                } else if selected {
                    theme::TEXT
                } else {
                    theme::LABEL
                };
                c.text(s(22, pct) as i32, y, ACTIONS[act_idx], "Consolas", f_row, true, act_col, shadow);
            }
            y += row_h;
        }

        // Per-item description + Footer
        c.fill_rect(pad_x as u32, footer_y, width.saturating_sub(pad_x as u32), footer_y + border, theme::DIVIDER);
        let mut fy = (footer_y + s(7, pct)) as i32;
        let streamline_configured = std::env::var_os("VICTORY_STREAMLINE_DIR").is_some();
        let (about, about_col): ([&str; 3], _) = if self.at == ITEMS.len() + PRELOAD {
            (ABOUT_PRELOAD, theme::CYAN)
        } else if self.at == ITEMS.len() + CLEAR {
            (ABOUT_CLEAR, theme::AMBER)
        } else if self.at == ITEMS.len() + EXPORT {
            (ABOUT_EXPORT, theme::CYAN)
        } else if self.at == ITEMS.len() + IMPORT {
            (ABOUT_IMPORT, theme::CYAN)
        } else if ITEMS.get(self.at).is_some_and(|i| i.var == MFG) {
            (ABOUT_MFG, theme::AMBER)
        } else if ITEMS.get(self.at).is_some_and(|i| i.var == S_RES) {
            (ABOUT_S_RES, theme::CYAN)
        } else if ITEMS.get(self.at).is_some_and(|i| i.var == FORCE_MFG) {
            (ABOUT_FORCE_MFG, theme::AMBER)
        } else if ITEMS.get(self.at).is_some_and(|i| i.var == "VICTORY_SHADOW_LIFT") {
            (ABOUT_SHADOW_LIFT, theme::CYAN)
        } else if ITEMS.get(self.at).is_some_and(|i| i.var == DLSS)
            && !matches!(self.values[self.at].as_str(), "" | "off")
            && !streamline_configured
        {
            (ABOUT_NO_DLSS, theme::AMBER)
        } else if ITEMS.get(self.at).is_some_and(|i| i.var == FRAMEGEN && !live(i))
            && !matches!(self.values[self.at].as_str(), "" | "0")
        {
            (ABOUT_FRAMEGEN_RESTART, theme::AMBER)
        } else if self.at == ITEMS.len() + SAVE_RESTART {
            (ABOUT_SAVE_RESTART, theme::PINK)
        } else if self.at == ITEMS.len() + SAVE_NEXT {
            (ABOUT_SAVE_NEXT, theme::CYAN)
        } else if self.at == ITEMS.len() + SAVE_QUIT {
            (ABOUT_SAVE_QUIT, theme::PINK)
        } else if self.at == ITEMS.len() + RESET {
            (ABOUT_RESET, theme::AMBER)
        } else if self.at == ITEMS.len() + CLOSE {
            (ABOUT_CLOSE, theme::MUTED)
        } else {
            (ITEMS.get(self.at).map_or([""; 3], |i| about_item(i.var)), theme::CYAN)
        };
        for line in about {
            if !line.is_empty() {
                c.text(pad_x, fy, line, "Consolas", f_foot, false, about_col, shadow);
            }
            fy += s(14, pct) as i32;
        }
        let note_txt = if self.note.is_empty() {
            "* = CHANGED (AUTO-SAVED, APPLIES NEXT START UNLESS LIVE)"
        } else {
            &self.note
        };
        c.text(pad_x, fy, note_txt, "Consolas", f_foot, false, theme::AMBER, shadow);
        c.text(pad_x, fy + s(16, pct) as i32, REPO, "Consolas", f_foot, false, theme::MUTED, shadow);

        c.pack(format, pitch)
    }

    fn render_pill(line: &str, buf_w: u32, buf_h: u32, pct: u32, format: DXGI_FORMAT, pitch: usize) -> Option<Vec<u8>> {
        let (pw, ph) = pill_size(pct);
        let mut c = Canvas::new(buf_w, buf_h)?;
        let border = (pct / 100).max(1);
        let bar_h = s(2, pct).max(2);
        let shadow = (pct / 110).max(1) as i32;

        c.clear(theme::BG);
        c.fill_rect(0, 0, pw, ph, theme::BG);
        c.fill_rect(0, 0, pw, border, theme::BORDER);
        c.fill_rect(0, ph.saturating_sub(border), pw, ph, theme::BORDER);
        c.fill_rect(0, 0, border, ph, theme::BORDER);
        c.fill_rect(pw.saturating_sub(border), 0, pw, ph, theme::BORDER);
        let span = pw.saturating_sub(1).max(1) as f32;
        for x in 0..pw {
            let t = x as f32 / span;
            let r = (f32::from(theme::PINK.0) + (f32::from(theme::CYAN.0) - f32::from(theme::PINK.0)) * t).round() as u8;
            let g = (f32::from(theme::PINK.1) + (f32::from(theme::CYAN.1) - f32::from(theme::PINK.1)) * t).round() as u8;
            let b = (f32::from(theme::PINK.2) + (f32::from(theme::CYAN.2) - f32::from(theme::PINK.2)) * t).round() as u8;
            c.fill_rect(x, 0, x + 1, bar_h, (r, g, b));
        }
        c.text(s(10, pct) as i32, (bar_h + s(5, pct)) as i32, line, "Consolas", s(14, pct) as i32, true, theme::CYAN, shadow);
        c.pack(format, pitch)
    }

    fn hear_binding(&mut self) {
        let Some(b) = self.binds.as_mut() else { return };
        let Some(vk) = b.heard() else { return };
        let (name, label) = binds::ROWS[b.at];
        let key = binds::name(vk);
        self.note = if b.set(name, &key) {
            format!("{label}: {}", key.to_ascii_uppercase())
        } else {
            "COULD NOT SAVE BINDINGS.INI".to_owned()
        };
        self.note = self.note.chars().take(COLUMNS as usize).collect();
        self.changed = true;
    }

    fn change(&mut self, i: usize, step: isize) {
        let item = &ITEMS[i];
        let n = item.values().len() as isize;
        let now = index_of(item, &self.values[i]).map_or(-1, |x| x as isize);
        let mut next = if now < 0 { if step > 0 { 0 } else { n - 1 } } else { (now + step).rem_euclid(n) };
        if item.var == DLSS && item.values()[next as usize].0 == "dlaa" && self.value(CONSOLE) == "series-s" {
            next = (next + step.signum()).rem_euclid(n);
        }
        self.values[i] = item.values()[next as usize].0.to_owned();
        if live(item) {
            self.apply_live(i);
        }
        self.note.clear();
        if item.var == FRAMEGEN && !live(item) && !matches!(self.values[i].as_str(), "" | "0") {
            "RESTART REQUIRED TO ENABLE FRAME GENERATION".clone_into(&mut self.note);
        }
        self.match_series_s(item.var);
    }

    fn match_series_s(&mut self, changed: &str) {
        let (Some(dlss), Some(res)) = (ITEMS.iter().position(|i| i.var == DLSS), ITEMS.iter().position(|i| i.var == S_RES)) else {
            return;
        };
        if self.value(CONSOLE) != "series-s" {
            return;
        }
        if self.values[dlss] == "dlaa" {
            "quality".clone_into(&mut self.values[dlss]);
            "720".clone_into(&mut self.values[res]);
            return;
        }
        let off = matches!(self.values[dlss].as_str(), "" | "off");
        if changed == DLSS {
            let size = S_MODES.iter().find(|(_, m)| *m == self.values[dlss]).map_or("720", |(s, _)| *s);
            size.clone_into(&mut self.values[res]);
        } else if changed == S_RES
            && !(off && self.values[res] == "720")
            && let Some((_, mode)) = S_MODES.iter().find(|(s, _)| *s == self.values[res])
        {
            (*mode).clone_into(&mut self.values[dlss]);
        }
    }

    fn apply_live(&self, i: usize) {
        let (var, value) = (ITEMS[i].var, &self.values[i]);
        unsafe {
            if value.is_empty() {
                std::env::remove_var(var);
            } else {
                std::env::set_var(var, value);
            }
        }
        match var {
            "VICTORY_MENU_FRAMEGEN" => crate::streamline::set_framegen(value.parse().unwrap_or(0)),
            "VICTORY_FPS_LINE" => fps_line_on().store(value != "0", Ordering::Relaxed),
            "VICTORY_PANEL" => super::panel::shown().store(value == "1", Ordering::Relaxed),
            "VICTORY_ADVISOR" => super::panel::advisor_shown().store(value == "1", Ordering::Relaxed),
            _ => {}
        }
    }

    fn save(&mut self) -> bool {
        let Some(path) = settings_file() else {
            self.note = "NO FOLDER FOR THE SETTINGS FILE".to_owned();
            return false;
        };
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let mut kept: Vec<(String, String)> = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split_once('=').map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned())))
            .filter(|(k, _)| k.starts_with("VICTORY_"))
            .collect();
        for (i, item) in ITEMS.iter().enumerate() {
            if self.values[i] == self.started[i] {
                continue;
            }
            kept.retain(|(k, _)| k != item.var);
            kept.push((item.var.to_owned(), self.values[i].clone()));
        }
        let mut text = String::from("# Saved by the F1 menu; applied over the play settings at every start (an empty value: unset).\r\n");
        for (k, v) in &kept {
            text.push_str(&format!("{k}={v}\r\n"));
        }
        match std::fs::write(&path, text) {
            Ok(()) => {
                tracing::info!(path = %path.display(), "settings menu: saved");
                self.started = self.values.clone();
                self.note = if std::env::var_os("VICTORY_MENU_FILE").is_some() {
                    "SAVED. APPLIES AT THE NEXT START"
                } else {
                    "SAVED. APPLIES WHEN VICTORY.EXE STARTS THE GAME"
                }
                .to_owned();
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "settings menu: not saved");
                self.note = "COULD NOT SAVE THE SETTINGS FILE".to_owned();
                false
            }
        }
    }

    fn restart(&mut self, then: Then) {
        self.restart_as(then, false);
    }

    fn restart_as(&mut self, then: Then, own_command: bool) {
        let quoted = |s: &std::ffi::OsStr| format!("'{}'", s.to_string_lossy().replace('\'', "''"));
        let (play, args) = match std::env::var_os("VICTORY_MENU_PLAY") {
            Some(_) => ("$env:VICTORY_MENU_PLAY".to_owned(), get("VICTORY_MENU_ARGS")),
            None => {
                let Some(exe) = std::env::current_exe().ok().filter(|_| own_command) else {
                    self.note = "SAVED. START THE LAUNCHER AGAIN YOURSELF".to_owned();
                    return;
                };
                let args: Vec<String> = std::env::args_os().skip(1).map(|a| quoted(&a)).collect();
                (quoted(exe.as_os_str()), args.join(" "))
            }
        };
        let cwd = std::env::var_os("VICTORY_MENU_CWD").filter(|p| !p.is_empty());
        let command = format!(
            "Start-Sleep 3; {}& {play} {args}; if ($LASTEXITCODE) {{ Read-Host 'The start failed (see above). Press Enter to close this window' }}",
            then.switch()
        );
        let shell = format!(
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"{}\"",
            command.replace('"', "\\\"")
        );
        match new_console(&shell, cwd.as_deref()) {
            Ok(()) => {
                tracing::info!(command, ?then, "settings menu: restarting");
                unsafe {
                    use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};
                    TerminateProcess(GetCurrentProcess(), 0);
                }
                std::process::exit(0);
            }
            Err(e) => {
                tracing::warn!(error = %e, "settings menu: restart failed");
                self.note = "SAVED, BUT THE RESTART FAILED".to_owned();
            }
        }
    }

    fn warmup(&mut self) {
        static BEGAN: OnceLock<std::time::Instant> = OnceLock::new();
        static DONE: AtomicBool = AtomicBool::new(false);
        static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let Some(seconds) = warmup_seconds() else { return };
        if DONE.load(Ordering::Relaxed) {
            return;
        }
        let ever = crate::list::draws_ever();
        let this_frame = ever.saturating_sub(LAST.swap(ever, Ordering::Relaxed));
        if BEGAN.get().is_none() && this_frame < SCENE_DRAWS {
            return;
        }
        if BEGAN.get_or_init(std::time::Instant::now).elapsed() < Duration::from_secs(seconds) {
            return;
        }
        DONE.store(true, Ordering::Relaxed);
        let mark = std::path::PathBuf::from(get("VICTORY_WARMUP_MARK"));
        let marked = mark.as_os_str().is_empty() || mark_written(&mark);
        if marked {
            tracing::info!(seconds, mark = %mark.display(), "first start of this victory.exe: warmed up; the game starts again");
            self.restart(Then::Play);
        } else {
            tracing::warn!(mark = %mark.display(), "first start: the warmed mark could not be written; the game goes on, no restart");
            self.note = "WARMED UP, BUT THE MARK WOULD NOT WRITE: THIS RUN GOES ON".to_owned();
        }
    }

    fn read_imports(&mut self) {
        let picked = self.imports.get(self.import_at).cloned();
        self.imports = crate::save_share::share().map(|s| crate::save_share::exports(&s)).unwrap_or_default();
        self.import_at = picked.and_then(|p| self.imports.iter().position(|n| *n == p)).unwrap_or(0);
    }

    fn export_save(&mut self) {
        let (Some(data), Some(share)) = (crate::save_share::data(), crate::save_share::share()) else {
            self.note = "SAVE FOLDERS NOT KNOWN IN THIS START".to_owned();
            return;
        };
        let name = format!("save {}", crate::save_share::stamp());
        match crate::save_share::export(&data, &share, &name) {
            Ok(to) => {
                tracing::info!(to = %to.display(), "settings menu: save exported");
                self.note = format!("EXPORTED TO SAVES: {}.ZIP", shown_name(&name));
                self.read_imports();
            }
            Err(e) => {
                tracing::warn!(error = %e, share = %share.display(), "settings menu: save not exported");
                self.note = if e.kind() == std::io::ErrorKind::NotFound {
                    "NOTHING TO EXPORT: THE GAME HAS NOT SAVED YET"
                } else {
                    "EXPORT FAILED: THE GAME FOLDER CANNOT BE WRITTEN"
                }
                .to_owned();
            }
        }
    }

    fn import_save(&mut self) {
        let (Some(data), Some(share)) = (crate::save_share::data(), crate::save_share::share()) else {
            self.note = "SAVE FOLDERS NOT KNOWN IN THIS START".to_owned();
            return;
        };
        let Some(name) = self.imports.get(self.import_at).cloned() else {
            self.note = "NO SAVE TO IMPORT: PUT ONE IN SAVES FIRST".to_owned();
            return;
        };
        if let Err(e) = crate::save_share::stage(&data, &share, &name) {
            tracing::warn!(error = %e, name, "settings menu: save import not staged");
            self.note = if e.kind() == std::io::ErrorKind::NotFound {
                "IMPORT FAILED: NO SAVE IN THAT ZIP"
            } else {
                "IMPORT FAILED: THAT ZIP IS DAMAGED OR NOT A SAVE"
            }
            .to_owned();
            return;
        }
        tracing::info!(name, "settings menu: save import staged; put in place at the next start");
        self.note.clear();
        self.restart_as(Then::Play, true);
        if !self.note.is_empty() {
            self.note = "IMPORTED, BUT THE RESTART FAILED: CLOSE THE GAME NOW".to_owned();
        }
    }

    fn reset(&mut self) {
        if let Some(path) = settings_file() {
            let _ = std::fs::remove_file(path);
        }
        self.note = "RESET. PLAY DEFAULTS AT THE NEXT START".to_owned();
    }

    fn change_and_save(&mut self, i: usize, step: isize) {
        self.change(i, step);
        if self.save() && live(&ITEMS[i]) {
            self.note = "SAVED. ON NOW".to_owned();
        }
    }

    pub(super) fn frame(&mut self) {
        self.warmup();
        let (pressed, generation) = {
            let mut keys = MENU_KEYS.lock().unwrap_or_else(|e| e.into_inner());
            (std::mem::take(&mut *keys), PAD_GENERATION.load(Ordering::Relaxed))
        };
        if pressed.is_empty() {
            if Self::open() {
                let notches = crate::take_settings_menu_wheel_notches();
                if notches != 0 && !self.binds.as_ref().is_some_and(|b| b.waiting.is_some()) {
                    let dir = if notches > 0 { -1 } else { 1 };
                    for _ in 0..notches.unsigned_abs().min(64) {
                        if self.picking {
                            let n = self.imports.len() + 1;
                            self.import_at = (self.import_at as isize + dir).rem_euclid(n as isize) as usize;
                        } else if let Some(b) = self.binds.as_mut() {
                            let n = binds::ROWS.len() + 1;
                            b.at = (b.at as isize + dir).rem_euclid(n as isize) as usize;
                        } else {
                            self.at = self.step(dir);
                        }
                    }
                    self.changed = true;
                }
            }
            self.hear_binding();
            return;
        }
        let toggles = pressed.iter().filter(|key| matches!(key, MenuKey::Pad(VK_F1))).count();
        for event in pressed {
            let vk = match event {
                MenuKey::Keyboard(vk) => vk,
                MenuKey::Pad(vk) if focused() && generation == PAD_GENERATION.load(Ordering::Acquire) => vk,
                MenuKey::Pad(_) => continue,
            };
            let open = Self::open();
            if open && vk == VK_ESCAPE && let Some(b) = self.binds.as_mut() {
                if b.waiting.take().is_none() {
                    self.binds = None;
                }
                self.note.clear();
                self.changed = true;
                continue;
            }
            if open && self.picking && vk == VK_ESCAPE {
                self.picking = false;
                self.note.clear();
                self.changed = true;
                continue;
            }
            if vk == VK_F1 || (open && vk == VK_ESCAPE) {
                crate::SETTINGS_MENU_OPEN.store(!open && vk == VK_F1, Ordering::Relaxed);
                self.note.clear();
                self.picking = false;
                self.binds = None;
                if !open {
                    self.read_imports();
                    if let Some(i) = ITEMS.iter().position(|item| item.var == "VICTORY_VEHICLE_AUTO_CENTER") {
                        self.values[i] = if get(ITEMS[i].var) == "1" { "1" } else { "" }.to_owned();
                    }
                }
                self.changed = true;
                continue;
            }
            if !open {
                continue;
            }
            let confirmed = [CONFIRM_PRELOAD, CONFIRM_CLEAR, CONFIRM_IMPORT].contains(&self.note.as_str());
            if confirmed {
                self.note.clear();
            }
            if self.picking {
                let (n, back) = (self.imports.len() + 1, self.import_at >= self.imports.len());
                match vk {
                    VK_UP => self.import_at = (self.import_at + n - 1) % n,
                    VK_DOWN => self.import_at = (self.import_at + 1) % n,
                    VK_RETURN if back => self.picking = false,
                    VK_RETURN if !confirmed => self.note = CONFIRM_IMPORT.to_owned(),
                    VK_RETURN => self.import_save(),
                    _ => {}
                }
                self.changed = true;
                continue;
            }
            if let Some(b) = self.binds.as_mut() {
                let n = binds::ROWS.len() + 1;
                let sensitivity = binds::ROWS.get(b.at).is_some_and(|(name, _)| *name == binds::SENSITIVITY);
                if b.waiting.is_none() {
                    match vk {
                        VK_UP => b.at = (b.at + n - 1) % n,
                        VK_DOWN => b.at = (b.at + 1) % n,
                        VK_RETURN if b.at == binds::ROWS.len() => self.binds = None,
                        VK_LEFT | VK_RIGHT if sensitivity => {
                            self.note = match b.sensitivity(if vk == VK_LEFT { -1 } else { 1 }) {
                                Some(v) => format!("MOUSE SENSITIVITY: {v}"),
                                None => "COULD NOT SAVE BINDINGS.INI".to_owned(),
                            };
                        }
                        VK_RETURN if !sensitivity => {
                            let label = binds::ROWS[b.at].1;
                            b.listen();
                            self.note = format!("PRESS A KEY OR MOUSE BUTTON: {label}").chars().take(COLUMNS as usize).collect();
                        }
                        _ => {}
                    }
                }
                self.changed = true;
                continue;
            }
            match vk {
                VK_UP => self.at = self.step(-1),
                VK_DOWN => self.at = self.step(1),
                VK_LEFT if self.at < ITEMS.len() => self.change_and_save(self.at, -1),
                VK_RIGHT if self.at < ITEMS.len() => self.change_and_save(self.at, 1),
                VK_RETURN if ITEMS.get(self.at).is_some_and(|i| i.var == BINDS) => match binds::Binds::open() {
                    Some(b) => {
                        self.binds = Some(b);
                        self.note.clear();
                    }
                    None => BINDS_OFF.clone_into(&mut self.note),
                },
                VK_RETURN if self.at < ITEMS.len() => self.change_and_save(self.at, 1),
                VK_RETURN => match self.at - ITEMS.len() {
                    SAVE_RESTART => {
                        if self.save() {
                            self.restart(Then::Play);
                        }
                    }
                    SAVE_NEXT => {
                        self.save();
                    }
                    SAVE_QUIT => {
                        if self.save() {
                            tracing::info!("settings menu: saved, closing the game");
                            #[cfg(windows)]
                            unsafe {
                                use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};
                                TerminateProcess(GetCurrentProcess(), 0);
                            }
                            std::process::exit(0);
                        }
                    }
                    PRELOAD if !confirmed => self.note = CONFIRM_PRELOAD.to_owned(),
                    PRELOAD => {
                        if self.save() {
                            self.restart(Then::Preload);
                        }
                    }
                    CLEAR if !confirmed => self.note = CONFIRM_CLEAR.to_owned(),
                    CLEAR => {
                        if self.save() {
                            self.restart(Then::ClearShaders);
                        }
                    }
                    RESET => self.reset(),
                    EXPORT => self.export_save(),
                    IMPORT => {
                        self.read_imports();
                        self.import_at = 0;
                        self.picking = true;
                    }
                    _ => crate::SETTINGS_MENU_OPEN.store(false, Ordering::Relaxed),
                },
                _ => {}
            }
            self.changed = true;
        }
        if toggles != 0 {
            PAD_TOGGLES.fetch_sub(toggles, Ordering::Release);
        }
        self.hear_binding();
    }

    pub(super) fn draw(&mut self, host: &Host, list: &HostList, back: &ID3D12Resource, (width, height): (u32, u32), format: DXGI_FORMAT) {
        if self.failed {
            return;
        }
        let open = Self::open();
        let line = if open { None } else { fps_line() };
        if !open && line.is_none() {
            return;
        }
        #[cfg(feature = "diagnostics")]
        let _ours = crate::replay::record::unrecorded();
        let pct = scale_pct(height);
        if self.buffers.as_ref().is_none_or(|b| (b.format, b.pct) != (format, pct)) {
            std::mem::forget(self.buffers.take());
            self.buffers = Buffers::new(host, format, pct);
            self.failed = self.buffers.is_none();
            self.changed = true;
        }
        if self.painted != line {
            self.painted = line.clone();
            self.changed = true;
        }
        let Some((bw, bh, bpitch)) = self.buffers.as_ref().map(|b| (b.width, b.height, b.pitch as usize)) else { return };
        let pic = if self.changed {
            self.changed = false;
            match &line {
                Some(l) => Self::render_pill(l, bw, bh, pct, format, bpitch),
                None => self.render_menu(bw, bh, pct, format, bpitch),
            }
        } else {
            None
        };
        let Some(buffers) = &mut self.buffers else { return };
        if let Some(p) = pic {
            buffers.upload(p);
        }
        let (w, h) = match &line {
            Some(_) => pill_size(pct),
            None => (buffers.width, buffers.height),
        };
        let (w, h) = (w.min(width), h.min(height));
        let margin = s(10, pct);
        let (x, y) = if line.is_some() {
            (margin.min(width.saturating_sub(w)), margin.min(height.saturating_sub(h)))
        } else {
            ((width - w) / 2, (height - h) / 2)
        };
        let list = &list.list;
        unsafe {
            if std::mem::take(&mut buffers.fresh) {
                if std::mem::replace(&mut buffers.used, true) {
                    crate::barstat::rb(list, &[transition(&buffers.card, D3D12_RESOURCE_STATE_COPY_SOURCE, D3D12_RESOURCE_STATE_COPY_DEST)]);
                }
                list.CopyResource(&buffers.card, &buffers.uploads[buffers.turn].0);
                crate::barstat::rb(list, &[transition(&buffers.card, D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_COPY_SOURCE)]);
            }
            let from = D3D12_TEXTURE_COPY_LOCATION {
                pResource: std::mem::transmute_copy(&buffers.card),
                Type: D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT,
                Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 {
                    PlacedFootprint: D3D12_PLACED_SUBRESOURCE_FOOTPRINT {
                        Offset: 0,
                        Footprint: D3D12_SUBRESOURCE_FOOTPRINT {
                            Format: format,
                            Width: buffers.width,
                            Height: buffers.height,
                            Depth: 1,
                            RowPitch: buffers.pitch,
                        },
                    },
                },
            };
            let to = D3D12_TEXTURE_COPY_LOCATION {
                pResource: std::mem::transmute_copy(back),
                Type: D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX,
                Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 { SubresourceIndex: 0 },
            };
            let part = D3D12_BOX { left: 0, top: 0, front: 0, right: w, bottom: h, back: 1 };
            list.CopyTextureRegion(&to, x, y, 0, &from, Some(&part));
        }
    }
}

mod binds {
    use std::path::PathBuf;
    use std::sync::atomic::Ordering::Relaxed;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;

    pub(super) const SENSITIVITY: &str = "Sensitivity";
    pub(super) const ROWS: [(&str, &str); 21] = [
        ("MoveUp", "MOVE FORWARD"),
        ("MoveDown", "MOVE BACK"),
        ("MoveLeft", "MOVE LEFT"),
        ("MoveRight", "MOVE RIGHT"),
        ("RT", "RT (SHOOT, ACCELERATE)"),
        ("LT", "LT (AIM, BRAKE)"),
        ("A", "A (CONFIRM)"),
        ("B", "B (BACK)"),
        ("X", "X"),
        ("Y", "Y (CAR IN OR OUT)"),
        ("LB", "LB"),
        ("RB", "RB"),
        ("LS", "LEFT STICK CLICK"),
        ("RS", "RIGHT STICK CLICK"),
        ("Menu", "MENU"),
        ("View", "VIEW"),
        ("DpadUp", "D-PAD UP"),
        ("DpadDown", "D-PAD DOWN"),
        ("DpadLeft", "D-PAD LEFT"),
        ("DpadRight", "D-PAD RIGHT"),
        (SENSITIVITY, "MOUSE SENSITIVITY"),
    ];

    pub(super) struct Binds {
        file: PathBuf,
        text: String,
        pub(super) at: usize,
        pub(super) waiting: Option<[bool; 256]>,
    }

    impl Binds {
        pub(super) fn open() -> Option<Binds> {
            let file = PathBuf::from(std::env::var_os("VICTORY_MNK_BINDINGS")?);
            let text = std::fs::read_to_string(&file).ok()?;
            Some(Binds { file, text, at: 0, waiting: None })
        }

        pub(super) fn value(&self, name: &str) -> String {
            self.text.lines().find_map(|l| setting(l, name)).map(|v| v.trim().to_ascii_uppercase()).unwrap_or_default()
        }

        pub(super) fn set(&mut self, name: &str, value: &str) -> bool {
            let text = with(&self.text, name, value);
            let written = std::fs::write(&self.file, &text).is_ok();
            if written {
                self.text = text;
                crate::MNK_BINDINGS_CHANGED.fetch_add(1, Relaxed);
            }
            written
        }

        pub(super) fn sensitivity(&mut self, step: isize) -> Option<String> {
            let now = self.value(SENSITIVITY).parse::<f32>().ok().filter(|v| v.is_finite() && *v > 0.0).unwrap_or(0.135);
            let next = format!("{:.3}", (now + 0.015 * step as f32).clamp(0.015, 1.5));
            self.set(SENSITIVITY, &next).then_some(next)
        }

        pub(super) fn listen(&mut self) {
            self.waiting = Some(held());
        }

        pub(super) fn heard(&mut self) -> Option<u8> {
            let was = self.waiting.as_mut()?;
            let now = held();
            let key = (1..255).find(|&vk| now[vk] && !was[vk] && !matches!(vk, 0x1B | 0x70)).map(|vk| vk as u8);
            *was = now;
            if key.is_some() {
                self.waiting = None;
            }
            key
        }
    }

    fn held() -> [bool; 256] {
        let mut down = [false; 256];
        for (vk, d) in down.iter_mut().enumerate().skip(1).take(254) {
            *d = unsafe { GetAsyncKeyState(vk as i32) } < 0;
        }
        down
    }

    fn setting<'a>(line: &'a str, name: &str) -> Option<&'a str> {
        let (k, v) = line.split('#').next()?.split_once('=')?;
        k.trim().eq_ignore_ascii_case(name).then_some(v)
    }

    fn with(text: &str, name: &str, value: &str) -> String {
        let end = if text.contains("\r\n") { "\r\n" } else { "\n" };
        let mut out: Vec<String> = Vec::new();
        let mut done = false;
        for line in text.lines() {
            if setting(line, name).is_some() {
                if !done {
                    out.push(format!("{name} = {value}"));
                    done = true;
                }
                continue;
            }
            out.push(line.to_owned());
        }
        if !done {
            out.push(format!("{name} = {value}"));
        }
        out.join(end) + end
    }

    pub(super) fn name(vk: u8) -> String {
        match vk {
            b'A'..=b'Z' | b'0'..=b'9' => (vk as char).to_string(),
            1 => "Mouse1".into(),
            2 => "Mouse2".into(),
            4 => "Mouse3".into(),
            5 => "Mouse4".into(),
            6 => "Mouse5".into(),
            8 => "Backspace".into(),
            9 => "Tab".into(),
            13 => "Enter".into(),
            16 => "Shift".into(),
            17 => "Ctrl".into(),
            18 => "Alt".into(),
            32 => "Space".into(),
            37 => "Left".into(),
            38 => "Up".into(),
            39 => "Right".into(),
            40 => "Down".into(),
            _ => format!("0x{vk:02X}"),
        }
    }
}