//! Native 1:1 mouse camera aiming hook for Grand Theft Auto VI
//! (build 1.0.2.1; RVAs from the preferred base `0x140000000`), enabled by
//! default (`VICTORY_NATIVE_MOUSE=0` disables it).
//!
//! Hooks `look_pull_140e4e3d0` (`0x140e4e3d0`), the single unified consumer
//! that populates the `LookInputBlock` `(dHeading, dPitch)` radian deltas for
//! both consumer cameras (`camOrbitAimRigNode::Update` at `0x14420a0e0` and
//! `camFirstPersonOrFreeCam::Update` at `0x143220c70`). On return from
//! `0x140e4e3d0`, accumulated raw mouse deltas `(dx, dy)` are scaled by
//! sensitivity and the engine's own zoom/FOV scale (`[this + 0x30]`,
//! `[this + 0x34]`) and added directly into the output radian deltas
//! `[this + 0x00]` (`Heading`) and `[this + 0x04]` (`Pitch`).

use std::cell::RefCell;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use victory_loader::callhook::{self, Regs};

use crate::modules::gameinput;

const PREFERRED: usize = 0x1_4000_0000;
const LOOK_PULL: usize = 0x00e4_e3d0;
const LOOK_PULL_PROLOGUE: [u8; 8] = [0x41, 0x57, 0x41, 0x56, 0x56, 0x57, 0x55, 0x53];
/// Engine millisecond timestamp (`u32`) read by `look_pull_140e4e3d0` at `+0xe4e5fb`.
const ENGINE_TIME_MS: usize = 0x0abb_ef40;
/// UI / Frontend / Pause / Radial wheel globals (RVAs from preferred base `0x140000000`).
const UI_FRONTEND_ACTIVE: usize = 0x0984_8c01;
const USER_PAUSE: usize = 0x0abb_e2e0;
const MENU_PAUSE: usize = 0x0abb_e2e1;
const SYS_PAUSE: usize = 0x0744_6278;
const EXTRA_PAUSE: usize = 0x0745_3ed0;
const UI_MODAL_MGR: usize = 0x09e2_4df8;
const LOCAL_PLAYER: usize = 0x0ab5_6e38;
const UI_HUD_MGR: usize = 0x0999_abd8;
const HUD_STD_STATE_VFN: usize = 0x04df_8430;

/// Entity & ECS globals for pure-memory vehicle/seat detection (v1.0.2.1, base `0x140000000`).
const ENTITY_TYPE_VEHICLE: u8 = 2; // pool[2] (`0x0abb_e7d0`), handle bits `0x0004_0000`
const ENTITY_TYPE_PED: u8 = 3; // pool[3] (`0x0abb_6918`), handle bits `0x0006_0000`
const INVALID_HANDLE_IDX: u32 = 0x0001_ffff;

/// `CVehicleModelInfo` (`[veh + 0x20]`) aircraft check (`0x140193530`, `0x14213bce0`, `0x14031a9bb`).
const MODEL_TYPE_MASK: u8 = 0x07;
const MODEL_TYPE_VEHICLE: u8 = 5; // `(u8 [model_info + 0x99] & 7) == 5` (`MI_TYPE_VEHICLE`)
const VEH_MODEL_TYPE_OFF: u64 = 0x1dc; // `u32` `eVehicleType`: 0=car, 1=plane, 2=quad, 5=heli, 6=blimp, 7=bike, 8=bicycle, 9..=11=boat, 12..=13=train
const VEH_TYPE_AIRCRAFT_MASK: u32 = 0x62; // `(1 << 1) | (1 << 5) | (1 << 6)`: plane, heli, blimp

/// `CPed` (`0x60000`) ECS component table (`0x144dd7540`, `0x144da10f0`).
const PED_COMP_STRIDE: usize = 0x0abb_eecc; // u32 stride per ped index
const PED_COMP_MAP: usize = 0x0abb_eed8; // *const u16 (0xffff = absent)
const PED_COMP_POOLS: usize = 0x0abb_eee8; // *const u8: +comp*16 = base ptr (u64), +comp*16+8 = elem size (u64)
const PED_COMP_VEH_ALT: usize = 0x46; // fallback seated vehicle ptr (`+0xdb2 & 1`, `+0xda0`)
const PED_COMP_VEHICLE: usize = 0x47; // primary ped-vehicle state (`+0x10 & 0x20`, `+0x898`)
const PED_IN_VEHICLE_BIT: u32 = 0x20;

/// `CPed::ms_pPool` (`0x144eb3809`) & `ENTITY_POOLS[3]` (`0x0abb_e7c0 + 3 * 8`) fallback.
const PED_POOL: usize = 0x0abb_6918;
const ENTITY_POOL_PED: usize = 0x0abb_e7d8;

/// Global per-entity-type ECS registry (`0x144eb3780`, inline table at `base + 0x0abb_f3b0`, stride `0x238`).
/// Offset `+0x77` holds the `CSeatComponent` slot index (`0xff` = absent); `seat_comp + 0x40` is `CSeatManager`.
const GLOBAL_COMP_REGISTRY: usize = 0x0abb_f3b0;
const GLOBAL_COMP_REG_STRIDE: usize = 0x238;
const VEH_SEAT_COMP_SLOT_OFF: usize = 0x77;

/// `camFollowAutoCenter::Update` call site (`0x1407c5ee1 -> 0x140b69900`).
const AUTO_CENTER_CALL_SITE: usize = 0x007c_5ee1;
const AUTO_CENTER_TARGET: usize = 0x00b6_9900;

/// Verified RAGE `joaat` HUD component hashes (`0x14012ac20`, `0x1427899c7`, `0x1427899e9`).
const HUD_QUICK_SELECT: u32 = 0x2c79_0e9c; // joaat("hud_quick_select"): Weapon / Equipment / Radio wheel
const HUD_PAUSE_MENU: u32 = 0x01c4_6ad2; // joaat("pause_menu")
const HUD_SHOP_MENU: u32 = 0x4ce0_2008; // joaat("shop_menu")

/// Interactive Map UI / InputHandler / MapCam globals & hooks (v1.0.2.1, base `0x140000000`).
const MAP_MGR: usize = 0x074f_c260;
const MAP_INPUT_HANDLER_VTABLE: usize = 0x061b_ae50;
const MAP_UPDATE_ENTRY: usize = 0x0232_2ea0;
const MAP_UPDATE_PROLOGUE: [u8; 8] = [0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54];
const MAP_BIND_INPUT: usize = 0x0232_3df0;
const MAP_BIND_PROLOGUE: [u8; 7] = [0x56, 0x57, 0x53, 0x48, 0x83, 0xec, 0x40];
const MAP_UNBIND_INPUT: usize = 0x0232_2a20;
const MAP_UNBIND_PROLOGUE: [u8; 5] = [0x56, 0x48, 0x83, 0xec, 0x20];
const MAP_UNBIND_CHECK: [u8; 10] = [0x56, 0x48, 0x83, 0xec, 0x20, 0x48, 0x83, 0x79, 0x48, 0x00];
const MAP_DTOR_ENTRY: usize = 0x0232_2dc0;
const MAP_DTOR_PROLOGUE: [u8; 6] = [0x56, 0x57, 0x48, 0x83, 0xec, 0x28];
const MAP_GET_CAM_SITE: usize = 0x0232_2ec3;
const MAP_GET_CAM_TARGET: usize = 0x0232_4020;
const MAP_CENTER_CURSOR_SITE: usize = 0x0232_3392;
const MAP_ADD_TARGET_DELTA: usize = 0x022d_aac0;
const MAP_ADD_TARGET_DELTA_PROLOGUE: [u8; 5] = [0x56, 0x48, 0x83, 0xec, 0x60];
const MAP_ZOOM_STEP_PIVOT: usize = 0x022d_af20;
const MAP_ZOOM_STEP_PIVOT_PROLOGUE: [u8; 12] = [0x48, 0x83, 0xec, 0x28, 0x48, 0x83, 0xb9, 0xc0, 0x01, 0x00, 0x00, 0x00];
const MAP_SCREEN_NORM_TO_WORLD: usize = 0x022d_a8c0;
const MAP_SCREEN_NORM_TO_WORLD_PROLOGUE: [u8; 8] = [0x56, 0x48, 0x83, 0xec, 0x30, 0x48, 0x89, 0xce];
const MAP_SET_INTERIOR_MODE: usize = 0x022d_a980;
const MAP_SET_INTERIOR_MODE_PROLOGUE: [u8; 8] = [0x56, 0x57, 0x53, 0x48, 0x83, 0xec, 0x20, 0x48];
const MAP_ON_DRAG_POST: usize = 0x022c_9be0;
const MAP_ON_DRAG_POST_PROLOGUE: [u8; 8] = [0x56, 0x48, 0x83, 0xec, 0x40, 0xc4, 0xe2, 0x79];
const MAP_SET_CURSOR_NORM: usize = 0x0232_46d0;
const MAP_SET_CURSOR_NORM_PROLOGUE: [u8; 8] = [0x56, 0x57, 0x53, 0x48, 0x83, 0xec, 0x50, 0xc5];
const MAP_INIT_CURSOR: usize = 0x0232_4060;
const MAP_INIT_CURSOR_PROLOGUE: [u8; 8] = [0x56, 0x57, 0x48, 0x83, 0xec, 0x48, 0x48, 0x89];
const MAP_SET_CURSOR_ACTIVE: usize = 0x0232_40c0;
const MAP_SET_CURSOR_ACTIVE_PROLOGUE: [u8; 8] = [0x48, 0x81, 0xc1, 0x59, 0x01, 0x00, 0x00, 0x45];
const MAP_MARK_PANNED: usize = 0x0232_4120;
const MAP_MARK_PANNED_PROLOGUE: [u8; 8] = [0x38, 0x91, 0x5b, 0x01, 0x00, 0x00, 0x75, 0x01];
const MAP_MGR_RESET_IDLE: usize = 0x022d_dfc0;
const MAP_MGR_RESET_IDLE_PROLOGUE: [u8; 8] = [0xc7, 0x81, 0xb8, 0x04, 0x00, 0x00, 0x00, 0x00];
const MAP_UPDATE_STALE_US: u64 = 250_000;

/// UI focus & hover hit-test RVAs & prologues (v1.0.2.1, base `0x140000000`).
const UI_SCREENS_LOOP: usize = 0x022b_f310;
const UI_SCREENS_LOOP_PROLOGUE: [u8; 7] = [0x56, 0x57, 0x53, 0x48, 0x83, 0xec, 0x20];
const FWUI_GET_BOUNDS: usize = 0x0108_abf0;
const FWUI_GET_BOUNDS_PROLOGUE: [u8; 8] = [0x56, 0x57, 0x53, 0x48, 0x83, 0xec, 0x40, 0x48];
const FWUI_IS_FOCUSABLE_1: usize = 0x0232_f250;
const FWUI_IS_FOCUSABLE_1_PROLOGUE: [u8; 8] = [0x56, 0x57, 0x48, 0x83, 0xec, 0x28, 0x48, 0x8d];
const FWUI_IS_FOCUSABLE_2: usize = 0x02a2_95f0;
const FWUI_IS_FOCUSABLE_2_PROLOGUE: [u8; 8] = [0x56, 0x57, 0x48, 0x83, 0xec, 0x28, 0x48, 0x8d];
const FWUI_DYN_LIST_WIDGET: usize = 0x008e_84e0;
const FWUI_DYN_LIST_WIDGET_PROLOGUE: [u8; 8] = [0x56, 0x57, 0x48, 0x83, 0xec, 0x28, 0x48, 0x8d];
const FWUI_LIST_ITEM_ID0: usize = 0x02a2_bc50;
const FWUI_LIST_ITEM_ID0_PROLOGUE: [u8; 8] = [0x56, 0x57, 0x48, 0x83, 0xec, 0x28, 0x89, 0xd6];
const FWUI_CTRL_PROCESS_FOCUS: usize = 0x0232_e580;
const FWUI_CTRL_PROCESS_FOCUS_PROLOGUE: [u8; 8] = [0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x56, 0x57];
const FWUI_CTRL_SET_TARGET: usize = 0x0232_f300;
const FWUI_CTRL_SET_TARGET_PROLOGUE: [u8; 8] = [0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54];
const FWUI_MGR_PROCESS_FOCUS: usize = 0x02a2_8670;
const FWUI_MGR_PROCESS_FOCUS_PROLOGUE: [u8; 8] = [0x41, 0x57, 0x41, 0x56, 0x56, 0x57, 0x55, 0x53];
const FWUI_MGR_SET_TARGET: usize = 0x02a2_8820;
const FWUI_MGR_SET_TARGET_PROLOGUE: [u8; 8] = [0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x56, 0x57];

static BASE: AtomicUsize = AtomicUsize::new(0);
static AFTER: AtomicUsize = AtomicUsize::new(0);
static AUTO_CENTER_AFTER: AtomicUsize = AtomicUsize::new(0);
static MAP_CAM_AFTER: AtomicUsize = AtomicUsize::new(0);
static LIVE_MAP_HANDLER: AtomicUsize = AtomicUsize::new(0);
static LIVE_MAP_CAM: AtomicUsize = AtomicUsize::new(0);
static LAST_MAP_UPDATE_US: AtomicU64 = AtomicU64::new(0);
static MAP_DRAG_HOOK_ACTIVE: AtomicBool = AtomicBool::new(false);
static MAP_ZOOM_HOOK_ACTIVE: AtomicBool = AtomicBool::new(false);
static MAP_HELPERS_OK: AtomicBool = AtomicBool::new(false);
static MAP_RAYCAST_OK: AtomicBool = AtomicBool::new(false);
static LOGGED_MAP_ACTIVE: AtomicBool = AtomicBool::new(false);
static LOGGED_MAP_DRAG: AtomicBool = AtomicBool::new(false);
static LOGGED_MAP_ZOOM: AtomicBool = AtomicBool::new(false);
static LAST_LOGGED_SEAT: AtomicU8 = AtomicU8::new(0);

static AUTO_CENTER_DISABLED: LazyLock<AtomicBool> =
    LazyLock::new(|| AtomicBool::new(env_auto_center_disabled()));

thread_local! {
    /// Active `look_pull` calls on this thread: `(real_ret, look_block_ptr)`.
    static LOOK_CALLS: RefCell<Vec<(u64, u64)>> = const { RefCell::new(Vec::new()) };
    /// Active `camFollowAutoCenter::Update` calls bypassed on this thread:
    /// `(real_ret, auto_center_ptr, cur_heading, cur_pitch)`.
    static AUTO_CENTER_CALLS: RefCell<Vec<(u64, u64, f32, f32)>> = const { RefCell::new(Vec::new()) };
    /// Active `MapInputHandler::Update -> get_map_cam` calls on this thread: `real_ret`.
    static MAP_CAM_CALLS: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

/// Player's current vehicle seat resolved from RAGE entity/ECS state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VehicleSeat {
    #[default]
    None,
    Driver,
    AircraftPilot,
    Passenger,
}

fn env_auto_center_disabled() -> bool {
    std::env::var_os("VICTORY_VEHICLE_AUTO_CENTER").is_none_or(|v| v != "1")
}

/// Returns `true` when vehicle camera auto-centering is bypassed (the default).
pub fn vehicle_auto_center_disabled() -> bool {
    AUTO_CENTER_DISABLED.load(Ordering::Relaxed)
}

/// Re-reads `VICTORY_VEHICLE_AUTO_CENTER` into the fast atomic flag (called when
/// the F1 settings menu changes live settings).
pub fn sync_vehicle_auto_center_from_env() {
    AUTO_CENTER_DISABLED.store(env_auto_center_disabled(), Ordering::Relaxed);
}

/// Toggles vehicle camera auto-center bypass (`F8` hotkey) and syncs the
/// environment variable so the F1 menu stays consistent. Returns the new
/// `disabled` state (`true` = auto-center bypassed).
pub fn toggle_vehicle_auto_center() -> bool {
    let prev = AUTO_CENTER_DISABLED
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| Some(!v))
        .unwrap_or_else(|v| v);
    let disabled = !prev;
    // SAFETY: Windows environment block is synchronized by std's lock;
    // `menu.rs` and `sync_vehicle_auto_center_from_env` follow the same contract.
    unsafe {
        if disabled {
            std::env::remove_var("VICTORY_VEHICLE_AUTO_CENTER");
        } else {
            std::env::set_var("VICTORY_VEHICLE_AUTO_CENTER", "1");
        }
    }
    tracing::info!(
        auto_center_disabled = disabled,
        "vehicle camera auto-center toggled (F8)"
    );
    disabled
}

/// Returns the title's current simulation millisecond clock (`ENGINE_TIME_MS`),
/// or `None` when the hook is not installed.
pub fn engine_time_ms() -> Option<u32> {
    let base = BASE.load(Ordering::Acquire);
    if base == 0 {
        return None;
    }
    // SAFETY: `BASE` is non-zero only after matching `game_scarlett_master.exe`
    // 1.0.2.1's prologue; `ENGINE_TIME_MS` lies within its mapped `.data` section.
    Some(unsafe { ((base + ENGINE_TIME_MS) as *const u32).read_unaligned() })
}

fn ptr_ok(at: u64) -> bool {
    at >= 0x1_0000 && (at >> 47) == 0 && (at & 3) == 0
}

fn ptr_ok_u16(at: u64) -> bool {
    at >= 0x1_0000 && (at >> 47) == 0 && (at & 1) == 0
}

unsafe extern "C" fn look_entered(regs: *mut Regs) {
    // SAFETY: `callhook`'s saved volatile registers and stack return slot.
    let regs = unsafe { &mut *regs };
    let block = regs.rcx;
    if !ptr_ok(block) {
        return;
    }
    LOOK_CALLS.with(|c| c.borrow_mut().push((regs.ret, block)));
    regs.ret = AFTER.load(Ordering::Relaxed) as u64;
}

unsafe extern "C" fn look_returned(_rax: u64, slot: *mut u64) {
    let Some((ret, block)) = LOOK_CALLS.with(|c| c.borrow_mut().pop()) else {
        std::process::abort();
    };
    // SAFETY: `after_code`'s return-address slot on the stack.
    unsafe { *slot = ret };

    if is_radial_wheel_active() {
        return;
    }

    let (dx, dy) = gameinput::take_mouse_delta_for_block(block as usize);
    if dx == 0 && dy == 0 {
        return;
    }

    let _ = std::panic::catch_unwind(|| {
        let base = BASE.load(Ordering::Relaxed);
        let sens = gameinput::mouse_sensitivity();
        let invert_y = gameinput::mouse_invert_y();

        // SAFETY: `block` is the live `LookInputBlock` whose callee just
        // populated `+0x00..+0x38`; `base + ENGINE_TIME_MS` lies inside mapped `.data`.
        unsafe {
            let zoom_x = (block as *const u8).add(0x30).cast::<f32>().read_unaligned();
            let zoom_y = (block as *const u8).add(0x34).cast::<f32>().read_unaligned();
            let sx = if zoom_x.is_finite() && (0.02..=2.0).contains(&zoom_x) {
                zoom_x
            } else {
                1.0
            };
            let sy = if zoom_y.is_finite() && (0.02..=2.0).contains(&zoom_y) {
                zoom_y
            } else {
                1.0
            };

            // RAGE Z-up right-handed axes (+X right, +Y forward, +Z up):
            // moving mouse right (+dx) rotates camera clockwise (-Heading),
            // moving mouse up (-dy) increases elevation (+Pitch).
            let dh = -(dx as f32) * sens * sx;
            let dp = if invert_y { dy as f32 } else { -(dy as f32) } * sens * sy;

            let heading_ptr = (block as *mut u8).cast::<f32>();
            let pitch_ptr = (block as *mut u8).add(0x04).cast::<f32>();
            let cur_h = heading_ptr.read_unaligned();
            let cur_p = pitch_ptr.read_unaligned();
            let new_h = if cur_h.is_finite() { cur_h + dh } else { dh };
            let new_p = if cur_p.is_finite() { cur_p + dp } else { dp };
            heading_ptr.write_unaligned(new_h);
            pitch_ptr.write_unaligned(new_p);

            let now_ms = ((base + ENGINE_TIME_MS) as *const u32).read_unaligned();
            (block as *mut u8).add(0x8c).cast::<f32>().write_unaligned(1.0);
            (block as *mut u8).add(0x90).cast::<u32>().write_unaligned(now_ms);
            (block as *mut u8).add(0x94).write(1);
        }
    });
}

unsafe fn reset_spring(spring: *mut u8, val: f32) {
    // Matches `camDampedSpring::Reset` (`0x1453e9e70` / `0x14076ff70`):
    // `+0x00 = val`, `+0x04 = 0.0` (velocity), `+0x10 = val`, `+0x18 = 1.0`.
    // SAFETY: caller guarantees `spring` points to a 0x1c-byte damped spring.
    unsafe {
        spring.cast::<f32>().write_unaligned(val);
        spring.add(0x04).cast::<f32>().write_unaligned(0.0);
        spring.add(0x10).cast::<f32>().write_unaligned(val);
        spring.add(0x18).cast::<f32>().write_unaligned(1.0);
    }
}

unsafe fn apply_auto_center_hold(ac: u64, cur_h: f32, cur_p: f32) {
    if !ptr_ok(ac) {
        return;
    }
    let out = [cur_h, cur_p, 0.0f32, 0.0f32];
    // SAFETY: `ac` is a live `camFollowAutoCenter` instance whose layout matches
    // `0x140b69900` (`Update`) and `0x140b6a610` (`Reset`).
    unsafe {
        let out_ptr = ((ac + 0xe8) as *const u64).read_unaligned();
        if ptr_ok(out_ptr) {
            (out_ptr as *mut [f32; 4]).write_unaligned(out);
        }
        let ac_ptr = ac as *mut u8;
        ac_ptr.add(0xf0).cast::<[f32; 4]>().write_unaligned(out);
        reset_spring(ac_ptr.add(0x48), 0.0);
        reset_spring(ac_ptr.add(0x64), 0.0);
        reset_spring(ac_ptr.add(0x80), cur_h);
        reset_spring(ac_ptr.add(0x9c), cur_p);
        // `camFollowAutoCenter::Reset` (`0x140b6a610`) zeroes `+0x178` and leaves `+0x17c` untouched.
        ac_ptr.add(0x178).cast::<f32>().write_unaligned(0.0);
    }
}

unsafe extern "C" fn auto_center_before(regs: *mut Regs) {
    // SAFETY: `callhook`'s saved volatile registers and stack return slot.
    let regs = unsafe { &mut *regs };
    if !vehicle_auto_center_disabled()
        || (regs.rdx & 0xff) != 0
        || vehicle_seat() == VehicleSeat::None
    {
        return;
    }
    let ac = regs.rcx;
    if !ptr_ok(ac) {
        return;
    }
    let after = AUTO_CENTER_AFTER.load(Ordering::Relaxed);
    if after == 0 {
        return;
    }
    // SAFETY: `ac + 0xd8` and `ac + 0xe0` hold pointers to current heading and pitch floats.
    let (cur_h, cur_p) = unsafe {
        let h_ptr = ((ac + 0xd8) as *const u64).read_unaligned();
        let p_ptr = ((ac + 0xe0) as *const u64).read_unaligned();
        if !ptr_ok(h_ptr) || !ptr_ok(p_ptr) {
            return;
        }
        (
            (h_ptr as *const f32).read_unaligned(),
            (p_ptr as *const f32).read_unaligned(),
        )
    };
    if !cur_h.is_finite() || !cur_p.is_finite() {
        return;
    }
    AUTO_CENTER_CALLS.with(|c| c.borrow_mut().push((regs.ret, ac, cur_h, cur_p)));
    regs.ret = after as u64;
}

unsafe extern "C" fn auto_center_after(_rax: u64, slot: *mut u64) {
    let Some((ret, ac, cur_h, cur_p)) = AUTO_CENTER_CALLS.with(|c| c.borrow_mut().pop()) else {
        std::process::abort();
    };
    // SAFETY: `after_code`'s return-address slot on the stack.
    unsafe { *slot = ret };

    let _ = std::panic::catch_unwind(|| {
        // SAFETY: `ac` was validated in `auto_center_before` on this call frame.
        unsafe { apply_auto_center_hold(ac, cur_h, cur_p) };
    });
}

/// Returns `true` when the native 1:1 `MapCam::AddTargetDelta` drag hook is installed.
pub fn map_drag_hook_active() -> bool {
    MAP_DRAG_HOOK_ACTIVE.load(Ordering::Relaxed)
}

/// Returns `true` when the native cursor-pivot `MapCam::ZoomStepWithPivot` hook is active.
pub fn map_zoom_hook_active() -> bool {
    MAP_ZOOM_HOOK_ACTIVE.load(Ordering::Relaxed)
}

#[repr(C, align(16))]
#[derive(Clone, Copy, Default)]
struct AlignedVec4([f32; 4]);

#[repr(C)]
#[derive(Clone, Copy)]
struct FwuiHitTarget {
    widget: u64,
    slot_idx: i32,
    sub_idx: i32,
    item_id0: i32,
    item_id1: i32,
}

impl FwuiHitTarget {
    fn widget(widget: u64) -> Self {
        Self {
            widget,
            slot_idx: -1,
            sub_idx: -1,
            item_id0: -1,
            item_id1: -1,
        }
    }
}

/// Converts client-pixel drag `(dx_px, dy_px)` into world XY target delta
/// `[dx_world, dy_world]` for `MapCam::AddTargetDelta`, rotated by `heading_deg`
/// and scaled inversely by `zoom` (`[MapCam + 0x314]`).
fn map_drag_world_delta(
    dx_px: i32,
    dy_px: i32,
    heading_deg: f32,
    zoom: f32,
    sens: f32,
    invert: bool,
) -> [f32; 2] {
    if dx_px == 0 && dy_px == 0 {
        return [0.0, 0.0];
    }
    let sign = if invert { -1.0 } else { 1.0 };
    let u = -(dx_px as f32) * sign;
    let v = (dy_px as f32) * sign;
    let safe_zoom = if zoom.is_finite() && zoom > 0.05 {
        zoom
    } else {
        1.0
    };
    let scale = sens / safe_zoom;
    let rad = if heading_deg.is_finite() {
        heading_deg.to_radians()
    } else {
        0.0
    };
    let (sin_h, cos_h) = rad.sin_cos();
    [(u * cos_h + v * sin_h) * scale, (v * cos_h - u * sin_h) * scale]
}

fn clamp_drag_ray_pair(prev_norm: [f32; 2], cur_norm: [f32; 2]) -> ([f32; 2], [f32; 2]) {
    let in_safe_viewport = |p: [f32; 2]| {
        (0.02..=0.98).contains(&p[0]) && (0.12..=0.98).contains(&p[1])
    };
    if in_safe_viewport(prev_norm) && in_safe_viewport(cur_norm) {
        return (prev_norm, cur_norm);
    }
    let dnx = (cur_norm[0] - prev_norm[0]).clamp(-0.8, 0.8);
    let dny = (cur_norm[1] - prev_norm[1]).clamp(-0.7, 0.7);
    (
        [0.5 - 0.5 * dnx, 0.5 - 0.5 * dny],
        [0.5 + 0.5 * dnx, 0.5 + 0.5 * dny],
    )
}

unsafe fn raycast_map_drag_world_delta(
    base: usize,
    map_cam: u64,
    prev_norm: [f32; 2],
    cur_norm: [f32; 2],
    sens: f32,
    invert: bool,
) -> Option<[f32; 2]> {
    if !MAP_RAYCAST_OK.load(Ordering::Relaxed)
        || prev_norm == cur_norm
        || !prev_norm[0].is_finite()
        || !prev_norm[1].is_finite()
        || !cur_norm[0].is_finite()
        || !cur_norm[1].is_finite()
    {
        return None;
    }
    // SAFETY: `map_cam` is a live aligned `MapCam*` validated by `ptr_ok`, and
    // `MAP_SCREEN_NORM_TO_WORLD` prologue matched at hook install.
    unsafe {
        let vp_ctx = ((map_cam + 0x1c0) as *const u64).read_unaligned();
        if !ptr_ok(vp_ctx) {
            return None;
        }
        let z_plane = ((map_cam + 0x308) as *const f32).read_unaligned();
        if !z_plane.is_finite() {
            return None;
        }
        type NormToWorldFn =
            unsafe extern "C" fn(u64, *const [f32; 4], f32, *mut [f32; 4]) -> u8;
        let to_world: NormToWorldFn =
            std::mem::transmute(base + MAP_SCREEN_NORM_TO_WORLD);
        let (safe_prev, safe_cur) = clamp_drag_ray_pair(prev_norm, cur_norm);
        let a = AlignedVec4([safe_prev[0], safe_prev[1], 0.0, 0.0]);
        let b = AlignedVec4([safe_cur[0], safe_cur[1], 0.0, 0.0]);
        let mut wa = AlignedVec4([f32::NAN; 4]);
        let mut wb = AlignedVec4([f32::NAN; 4]);
        if to_world(vp_ctx, &a.0, z_plane, &mut wa.0) == 0
            || to_world(vp_ctx, &b.0, z_plane, &mut wb.0) == 0
        {
            return None;
        }
        let sign = if invert { -1.0 } else { 1.0 };
        let user_mul = (sens / 2.5) * sign;
        let dx = (wa.0[0] - wb.0[0]) * user_mul;
        let dy = (wa.0[1] - wb.0[1]) * user_mul;
        if !dx.is_finite()
            || !dy.is_finite()
            || (dx == 0.0 && dy == 0.0)
            || dx.hypot(dy) > 8_000.0
        {
            return None;
        }
        Some([dx, dy])
    }
}

unsafe fn ensure_map_cursor_ready(base: usize, handler: u64) {
    if !MAP_HELPERS_OK.load(Ordering::Relaxed) {
        return;
    }
    // SAFETY: `handler` is a validated live `MapInputHandler*` on the map update thread,
    // and helper prologues were validated at install time. Initializes the cursor only when
    // inactive (`+0x159 == 0`), matching `MapInputHandler::OnInputEvent` (`0x1423237a6`),
    // without touching `MapCam + 0x3cc` (`m_bInteriorMode`).
    unsafe {
        if ((handler + 0x159) as *const u8).read() == 0 {
            type InitCursorFn = unsafe extern "C" fn(u64);
            type SetCursorActiveFn = unsafe extern "C" fn(u64, u8);
            let init_cursor: InitCursorFn = std::mem::transmute(base + MAP_INIT_CURSOR);
            let set_active: SetCursorActiveFn =
                std::mem::transmute(base + MAP_SET_CURSOR_ACTIVE);
            init_cursor(handler);
            set_active(handler, 1);
        }
    }
}

unsafe fn cancel_map_pan_lerp(map_cam: u64) {
    // SAFETY: `map_cam` is a validated live `MapCam*` on the map update thread.
    unsafe {
        if ((map_cam + 0x350) as *const u32).read_unaligned() != 0 {
            ((map_cam + 0x350) as *mut u32).write_unaligned(0);
            ((map_cam + 0x478) as *mut u32).write_unaligned(0);
        }
    }
}

unsafe fn notify_map_pan_or_zoom(base: usize, handler: u64) {
    if !MAP_HELPERS_OK.load(Ordering::Relaxed) {
        return;
    }
    // SAFETY: `handler` and optional `MAP_MGR` are pointer-validated before calling.
    unsafe {
        let map_mgr = ((base + MAP_MGR) as *const u64).read_unaligned();
        if ptr_ok(map_mgr) {
            type ResetIdleFn = unsafe extern "C" fn(u64);
            let reset_idle: ResetIdleFn = std::mem::transmute(base + MAP_MGR_RESET_IDLE);
            reset_idle(map_mgr);
        }
        type MarkPannedFn = unsafe extern "C" fn(u64, u8);
        let mark_panned: MarkPannedFn = std::mem::transmute(base + MAP_MARK_PANNED);
        mark_panned(handler, 1);
    }
}

unsafe fn is_map_handler_bound(base: usize, handler: u64) -> bool {
    if base == 0 || !ptr_ok(handler) {
        return false;
    }
    // SAFETY: `handler` is pointer-validated; matches vtable `0x1461bae50`,
    // root uiBehavior active byte (`+0x3c != 0`), and live input binding (`+0x48 != 0`).
    unsafe {
        if (handler as *const u64).read_unaligned() != (base + MAP_INPUT_HANDLER_VTABLE) as u64 {
            return false;
        }
        if ((handler + 0x3c) as *const u8).read() == 0 {
            return false;
        }
        ptr_ok(((handler + 0x48) as *const u64).read_unaligned())
    }
}

unsafe extern "C" fn map_update_entered(regs: *mut Regs) {
    // SAFETY: `callhook`'s saved volatile registers.
    let regs = unsafe { &*regs };
    let base = BASE.load(Ordering::Acquire);
    let handler = regs.rcx;
    if base == 0 || !ptr_ok(handler) {
        return;
    }
    // SAFETY: `handler` is pointer-validated; verifies vtable + active uiBehavior binding.
    unsafe {
        if (handler as *const u64).read_unaligned() != (base + MAP_INPUT_HANDLER_VTABLE) as u64 {
            return;
        }
        if is_map_handler_bound(base, handler) {
            LIVE_MAP_HANDLER.store(handler as usize, Ordering::Release);
            LAST_MAP_UPDATE_US.store(gameinput::monotonic_us(), Ordering::Release);
        } else if LIVE_MAP_HANDLER.load(Ordering::Relaxed) == handler as usize {
            LIVE_MAP_HANDLER.store(0, Ordering::Release);
            LIVE_MAP_CAM.store(0, Ordering::Release);
            LAST_MAP_UPDATE_US.store(0, Ordering::Release);
            gameinput::set_map_mouse_cursor_active(false);
        }
    }
}

unsafe extern "C" fn map_bind_entered(regs: *mut Regs) {
    // SAFETY: `callhook`'s saved volatile registers.
    let regs = unsafe { &*regs };
    let base = BASE.load(Ordering::Acquire);
    let handler = regs.rcx;
    if base == 0 || !ptr_ok(handler) {
        return;
    }
    // SAFETY: `handler` is pointer-validated; verifies vtable + live input binding.
    unsafe {
        if (handler as *const u64).read_unaligned() != (base + MAP_INPUT_HANDLER_VTABLE) as u64
            || !is_map_handler_bound(base, handler)
        {
            return;
        }
        LIVE_MAP_HANDLER.store(handler as usize, Ordering::Release);
        LAST_MAP_UPDATE_US.store(gameinput::monotonic_us(), Ordering::Release);
        if let Some(cam) = widget_from_holder(((handler + 0x30) as *const u64).read_unaligned())
            && (cam & 0x0f) == 0
        {
            LIVE_MAP_CAM.store(cam as usize, Ordering::Release);
        }
    }
}

unsafe extern "C" fn map_unbind_or_dtor_entered(regs: *mut Regs) {
    // SAFETY: `callhook`'s saved volatile registers.
    let handler = unsafe { (*regs).rcx as usize };
    if handler != 0 && LIVE_MAP_HANDLER.load(Ordering::Acquire) == handler {
        LIVE_MAP_HANDLER.store(0, Ordering::Release);
        LIVE_MAP_CAM.store(0, Ordering::Release);
        LAST_MAP_UPDATE_US.store(0, Ordering::Release);
        gameinput::set_map_mouse_cursor_active(false);
    }
}

unsafe extern "C" fn map_center_cursor_before(regs: *mut Regs) {
    if victory_gpu::SETTINGS_MENU_OPEN.load(Ordering::Relaxed)
        || !gameinput::menu_mouse_enabled()
        || !gameinput::map_mouse_cursor_active()
    {
        return;
    }
    // SAFETY: `callhook`'s saved volatile registers at `call MAP_SET_CURSOR_NORM` (`0x142323392`).
    let regs = unsafe { &*regs };
    let base = BASE.load(Ordering::Acquire);
    if base == 0 || !ptr_ok(regs.rcx) || !ptr_ok(regs.rdx) {
        return;
    }
    let norm = gameinput::ui_cursor_norm();
    // SAFETY: `regs.rdx` points to `[rsp + 0xf0]` `[f32; 4]` cursor buffer; preserves `rcx + 0x159`.
    unsafe {
        (regs.rdx as *mut [f32; 2]).write_unaligned(norm);
        if MAP_HELPERS_OK.load(Ordering::Relaxed) && ((regs.rcx + 0x159) as *const u8).read() == 0 {
            type SetCursorActiveFn = unsafe extern "C" fn(u64, u8);
            let set_active: SetCursorActiveFn = std::mem::transmute(base + MAP_SET_CURSOR_ACTIVE);
            set_active(regs.rcx, 1);
        }
    }
}

unsafe extern "C" fn map_get_cam_before(regs: *mut Regs) {
    // SAFETY: `callhook`'s saved volatile registers and stack return slot.
    let regs = unsafe { &mut *regs };
    let after = MAP_CAM_AFTER.load(Ordering::Relaxed);
    if after == 0 {
        return;
    }
    MAP_CAM_CALLS.with(|c| c.borrow_mut().push(regs.ret));
    regs.ret = after as u64;
}

unsafe extern "C" fn map_cam_returned(rax: u64, slot: *mut u64) {
    let Some(ret) = MAP_CAM_CALLS.with(|c| c.borrow_mut().pop()) else {
        std::process::abort();
    };
    // SAFETY: `after_code`'s return-address slot on the stack.
    unsafe { *slot = ret };

    let base = BASE.load(Ordering::Acquire);
    if base == 0 || !ptr_ok(rax) || (rax & 0x0f) != 0 {
        let _ = gameinput::take_map_drag_step();
        let _ = gameinput::take_map_zoom_wheel_delta();
        return;
    }
    LIVE_MAP_CAM.store(rax as usize, Ordering::Release);
    let handler = LIVE_MAP_HANDLER.load(Ordering::Acquire) as u64;
    // SAFETY: `handler` and `rax` are pointer-validated before inspecting map state.
    if !unsafe { is_map_active_at(base, handler, rax, true) } {
        let _ = gameinput::take_map_drag_step();
        let _ = gameinput::take_map_zoom_wheel_delta();
        return;
    }
    LAST_MAP_UPDATE_US.store(gameinput::monotonic_us(), Ordering::Release);
    if !LOGGED_MAP_ACTIVE.swap(true, Ordering::Relaxed) {
        tracing::info!(
            handler = format_args!("{handler:#x}"),
            map_cam = format_args!("{rax:#x}"),
            "live interactive map captured"
        );
    }

    // Hold queued drag/wheel inputs during active opening transition without discarding them.
    // SAFETY: `rax` is a validated live `MapCam*`.
    if unsafe { ((rax + 0x450) as *const u32).read_unaligned() } != 0 {
        return;
    }

    let drag_step = gameinput::take_map_drag_step();
    let wheel_delta = gameinput::take_map_zoom_wheel_delta();
    let _ = gameinput::take_map_cursor_if_moved();
    let mouse_cursor = gameinput::map_mouse_cursor_active();

    if !mouse_cursor && drag_step.is_none() && wheel_delta == 0 {
        return;
    }

    let _ = std::panic::catch_unwind(|| {
        // SAFETY: `handler` and `rax` (`MapCam*`) are validated on this frame, and all
        // helper/hook prologues passed verification in `install`.
        unsafe {
            if MAP_HELPERS_OK.load(Ordering::Relaxed) && mouse_cursor {
                ensure_map_cursor_ready(base, handler);
                // Keep `MapCam + 0x48b` non-zero while mouse cursor mode is active so
                // `0x1422da940` never sticky-locks `[MapCam + 0x474]` past `snap_radius`
                // (`0x142324ec6`) or pulls the camera toward a hovered blip (`0x1422c7a29`).
                ((rax + 0x48b) as *mut u8).write(2);
                let norm_xy = gameinput::ui_cursor_norm();
                type SetCursorNormFn = unsafe extern "C" fn(u64, *const [f32; 2]);
                type SetCursorActiveFn = unsafe extern "C" fn(u64, u8);
                let set_norm: SetCursorNormFn = std::mem::transmute(base + MAP_SET_CURSOR_NORM);
                let set_active: SetCursorActiveFn =
                    std::mem::transmute(base + MAP_SET_CURSOR_ACTIVE);
                set_norm(handler, &norm_xy);
                set_active(handler, 1);
            }

            if let Some(drag) = drag_step {
                ensure_map_cursor_ready(base, handler);
                cancel_map_pan_lerp(rax);
                let sens = gameinput::map_drag_sensitivity();
                let invert = gameinput::map_drag_invert();
                let world_delta = raycast_map_drag_world_delta(
                    base,
                    rax,
                    drag.prev_norm,
                    drag.cur_norm,
                    sens,
                    invert,
                )
                .unwrap_or_else(|| {
                    let heading = ((rax + 0x238) as *const f32).read_unaligned();
                    let zoom = ((rax + 0x314) as *const f32).read_unaligned();
                    map_drag_world_delta(drag.dx_px, drag.dy_px, heading, zoom, sens, invert)
                });
                if world_delta[0].is_finite()
                    && world_delta[1].is_finite()
                    && (world_delta[0] != 0.0 || world_delta[1] != 0.0)
                {
                    let delta = AlignedVec4([world_delta[0], world_delta[1], 0.0, 0.0]);
                    type AddTargetDeltaFn = unsafe extern "C" fn(u64, *const [f32; 4]) -> u8;
                    let add_delta: AddTargetDeltaFn =
                        std::mem::transmute(base + MAP_ADD_TARGET_DELTA);
                    let _ = add_delta(rax, &delta.0);
                    if MAP_HELPERS_OK.load(Ordering::Relaxed) {
                        ((rax + 0x48b) as *mut u8).write(2);
                        type OnDragPostFn = unsafe extern "C" fn(u64);
                        let on_drag_post: OnDragPostFn =
                            std::mem::transmute(base + MAP_ON_DRAG_POST);
                        on_drag_post(rax);
                        notify_map_pan_or_zoom(base, handler);
                    }
                    if !LOGGED_MAP_DRAG.swap(true, Ordering::Relaxed) {
                        tracing::info!(
                            dx_px = drag.dx_px,
                            dy_px = drag.dy_px,
                            world_dx = world_delta[0],
                            world_dy = world_delta[1],
                            "applied native map mouse drag"
                        );
                    }
                }
            }

            if wheel_delta != 0 && MAP_ZOOM_HOOK_ACTIVE.load(Ordering::Relaxed) {
                ensure_map_cursor_ready(base, handler);
                cancel_map_pan_lerp(rax);
                let in_interior = ((rax + 0x3cc) as *const u8).read() != 0;
                if in_interior {
                    if wheel_delta < 0 && MAP_HELPERS_OK.load(Ordering::Relaxed) {
                        let map_mgr = ((base + MAP_MGR) as *const u64).read_unaligned();
                        let locked_interior =
                            ptr_ok(map_mgr) && ((map_mgr + 0x486) as *const u8).read() != 0;
                        if !locked_interior {
                            type SetInteriorFn = unsafe extern "C" fn(u64, u8, u8);
                            type SetCursorActiveFn = unsafe extern "C" fn(u64, u8);
                            let set_interior: SetInteriorFn =
                                std::mem::transmute(base + MAP_SET_INTERIOR_MODE);
                            let set_active: SetCursorActiveFn =
                                std::mem::transmute(base + MAP_SET_CURSOR_ACTIVE);
                            set_interior(rax, 0, 1);
                            set_active(handler, 1);
                            notify_map_pan_or_zoom(base, handler);
                        }
                    }
                } else {
                    let steps = (wheel_delta as f32 / 120.0).clamp(-12.0, 12.0);
                    let factor = 1.24_f32.powf(steps);
                    if factor.is_finite() && factor > 0.0 {
                        let [nx, ny] = gameinput::ui_cursor_norm();
                        let pivot = AlignedVec4([nx, ny, 0.0, 0.0]);
                        type ZoomStepPivotFn = unsafe extern "C" fn(u64, f32, *const [f32; 4]) -> u8;
                        let zoom_step: ZoomStepPivotFn =
                            std::mem::transmute(base + MAP_ZOOM_STEP_PIVOT);
                        let _ = zoom_step(rax, factor, &pivot.0);
                        if MAP_HELPERS_OK.load(Ordering::Relaxed) {
                            ((rax + 0x48b) as *mut u8).write(2);
                            type OnDragPostFn = unsafe extern "C" fn(u64);
                            let on_drag_post: OnDragPostFn =
                                std::mem::transmute(base + MAP_ON_DRAG_POST);
                            on_drag_post(rax);
                            notify_map_pan_or_zoom(base, handler);
                        }
                        if !LOGGED_MAP_ZOOM.swap(true, Ordering::Relaxed) {
                            tracing::info!(
                                wheel_delta,
                                factor,
                                nx,
                                ny,
                                "applied native map cursor-pivot wheel zoom"
                            );
                        }
                    }
                }
            }
        }
    });
}

fn bytes(base: usize, rva: usize, n: usize) -> Vec<u8> {
    // SAFETY: within mapped `.text`.
    unsafe { std::slice::from_raw_parts((base + rva) as *const u8, n) }.to_vec()
}

unsafe fn hud_comp_visible(base: usize, entries: u64, count: usize, hash: u32) -> bool {
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        // SAFETY: caller verified `entries` points into a `count`-entry sorted table.
        let entry = entries + (mid * 16) as u64;
        let entry_hash = unsafe { (entry as *const u32).read_unaligned() };
        match entry_hash.cmp(&hash) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                let comp = unsafe { ((entry + 8) as *const u64).read_unaligned() };
                if !ptr_ok(comp) {
                    return false;
                }
                let vtbl = unsafe { (comp as *const u64).read_unaligned() };
                if !ptr_ok(vtbl) {
                    return false;
                }
                let vfn = unsafe { ((vtbl + 0x28) as *const u64).read_unaligned() };
                if vfn != (base + HUD_STD_STATE_VFN) as u64 {
                    return false;
                }
                // Matches `0x1452295a0`: state == 2, suppress == 0, and visibility bits `((vis & 2) != 0) || ((vis & 1) == 0)`.
                let state = unsafe { ((comp + 0x3a) as *const u8).read() };
                if state != 2 {
                    return false;
                }
                let suppress = unsafe { ((comp + 0x38) as *const u16).read_unaligned() };
                if suppress != 0 {
                    return false;
                }
                let vis = unsafe { ((comp + 0x34) as *const u32).read_unaligned() };
                return (vis & 2) != 0 || (vis & 1) == 0;
            }
        }
    }
    false
}

unsafe fn is_map_active_at(
    base: usize,
    handler: u64,
    map_cam_override: u64,
    recent_update: bool,
) -> bool {
    if !recent_update || !unsafe { is_map_handler_bound(base, handler) } {
        return false;
    }
    // SAFETY: `handler` was validated by `is_map_handler_bound`, and `MapCam` is verified
    // as a visible `fwuiWidget*` with an active viewport context `+0x1c0`.
    unsafe {
        let map_cam = if ptr_ok(map_cam_override) && (map_cam_override & 0x0f) == 0 {
            map_cam_override
        } else {
            let Some(cam) =
                widget_from_holder(((handler + 0x30) as *const u64).read_unaligned())
            else {
                return false;
            };
            cam
        };
        is_widget_visible(map_cam) && ptr_ok(((map_cam + 0x1c0) as *const u64).read_unaligned())
    }
}

/// Returns `true` when GTA 6's interactive World Map (`MapInputHandler` + active
/// `MapCam`) is open and actively updating (and F1 is closed).
pub fn is_map_active() -> bool {
    if victory_gpu::SETTINGS_MENU_OPEN.load(Ordering::Relaxed) {
        return false;
    }
    let base = BASE.load(Ordering::Acquire);
    if base == 0 {
        return false;
    }
    let handler = LIVE_MAP_HANDLER.load(Ordering::Acquire) as u64;
    let map_cam = LIVE_MAP_CAM.load(Ordering::Acquire) as u64;
    let last_us = LAST_MAP_UPDATE_US.load(Ordering::Acquire);
    let recent = last_us != 0 && gameinput::monotonic_us().saturating_sub(last_us) <= MAP_UPDATE_STALE_US;
    // SAFETY: `BASE` is non-zero only after matching `game_scarlett_master.exe` 1.0.2.1.
    unsafe { is_map_active_at(base, handler, map_cam, recent) }
}

unsafe fn widget_from_holder(holder: u64) -> Option<u64> {
    if !ptr_ok(holder) {
        return None;
    }
    // SAFETY: `holder` is a validated widget holder (`0x14530dc70` reads `+0x10`).
    let w = unsafe { ((holder + 0x10) as *const u64).read_unaligned() };
    ptr_ok(w).then_some(w)
}

unsafe fn is_widget_visible(w: u64) -> bool {
    if !ptr_ok(w) {
        return false;
    }
    // SAFETY: `w` is a validated `fwuiWidget*`; checks vtable pointer and visibility bytes
    // matching `0x14530e200` and `0x142a2b0b9..0x142a2b0c9`.
    unsafe {
        let vtbl = (w as *const u64).read_unaligned();
        if !ptr_ok(vtbl) {
            return false;
        }
        let flags = ((w + 0x148) as *const u32).read_unaligned();
        (flags & 0x400) == 0
            && ((w + 0x153) as *const u8).read() == 1
            && ((w + 0x155) as *const u8).read() == 1
    }
}

unsafe fn is_focus_input_active(ctrl_or_mgr: u64) -> bool {
    if !ptr_ok(ctrl_or_mgr) {
        return false;
    }
    // SAFETY: matches `0x14232f2f0`: `*(ptr + 0x48)` != 0 && `u8[p48 + 0x20]` != 0.
    unsafe {
        let p48 = ((ctrl_or_mgr + 0x48) as *const u64).read_unaligned();
        ptr_ok(p48) && ((p48 + 0x20) as *const u8).read() != 0
    }
}

unsafe fn top_root_widget(mut w: u64) -> u64 {
    for _ in 0..16 {
        if !ptr_ok(w) {
            break;
        }
        // SAFETY: `w` is a validated `fwuiWidget*` with parent link at `+0x70`.
        let parent = unsafe { ((w + 0x70) as *const u64).read_unaligned() };
        if !ptr_ok(parent) || parent == w {
            break;
        }
        w = parent;
    }
    w
}

unsafe fn widget_bounds(base: usize, w: u64) -> Option<[f32; 4]> {
    if base == 0 || !ptr_ok(w) {
        return None;
    }
    let mut rect = AlignedVec4::default();
    // SAFETY: `w` is a validated `fwuiWidget*` and `FWUI_GET_BOUNDS` prologue was verified.
    unsafe {
        type GetBoundsFn = unsafe extern "C" fn(u64, *mut [f32; 4]);
        let get_bounds: GetBoundsFn = std::mem::transmute(base + FWUI_GET_BOUNDS);
        get_bounds(w, &mut rect.0);
    }
    if rect.0.iter().all(|v| v.is_finite()) && rect.0[2] > 1e-4 && rect.0[3] > 1e-4 {
        Some(rect.0)
    } else {
        None
    }
}

fn rect_contains(rect: [f32; 4], px: f32, py: f32) -> Option<f32> {
    let [x, y, w, h] = rect;
    if !px.is_finite()
        || !py.is_finite()
        || !x.is_finite()
        || !y.is_finite()
        || !w.is_finite()
        || !h.is_finite()
        || w <= 0.0
        || h <= 0.0
    {
        return None;
    }
    const EPS: f32 = 0.001;
    if px >= x - EPS && px <= x + w + EPS && py >= y - EPS && py <= y + h + EPS {
        Some(w * h)
    } else {
        None
    }
}

#[derive(Clone, Copy)]
enum HoverAction {
    CtrlWidget {
        root_ctrl: u64,
        widget: u64,
    },
    CtrlListItem {
        root_ctrl: u64,
        list_ctrl: u64,
        list_ctrl_widget: u64,
        id0: i32,
    },
    MgrWidget {
        root_mgr: u64,
        widget: u64,
    },
    MgrListItem {
        root_mgr: u64,
        list_mgr: u64,
        list_mgr_widget: u64,
        id0: i32,
    },
}

struct HoverBest {
    area: f32,
    action: HoverAction,
}

impl HoverBest {
    fn consider(&mut self, area: f32, action: HoverAction) {
        if area > 0.0 && area < self.area {
            self.area = area;
            self.action = action;
        }
    }
}

unsafe fn find_hovered_list_item(
    base: usize,
    root_w: u64,
    px: f32,
    py: f32,
    depth: usize,
) -> Option<(i32, f32)> {
    // SAFETY: `root_w` is validated and prologues for `FWUI_DYN_LIST_WIDGET` / `FWUI_LIST_ITEM_ID0` matched.
    unsafe {
        if depth > 5 || !is_widget_visible(root_w) {
            return None;
        }
        let count = ((root_w + 0x16c) as *const i32).read_unaligned();
        let arr = ((root_w + 0x170) as *const u64).read_unaligned();
        if !(1..=512).contains(&count) || !ptr_ok(arr) {
            return None;
        }
        type DynListFn = unsafe extern "C" fn(u64) -> u64;
        type ItemId0Fn = unsafe extern "C" fn(u64, i32) -> i32;
        let dyn_list: DynListFn = std::mem::transmute(base + FWUI_DYN_LIST_WIDGET);
        let item_id0: ItemId0Fn = std::mem::transmute(base + FWUI_LIST_ITEM_ID0);
        let is_list = dyn_list(root_w) != 0;

        let mut best: Option<(i32, f32)> = None;
        for i in 0..(count as usize) {
            let child = ((arr + (i * 8) as u64) as *const u64).read_unaligned();
            if !is_widget_visible(child) {
                continue;
            }
            if let Some((nested_id, nested_area)) =
                find_hovered_list_item(base, child, px, py, depth + 1)
                && best.is_none_or(|(_, b_area)| nested_area < b_area)
            {
                best = Some((nested_id, nested_area));
            }
            if is_list
                && let Some(bounds) = widget_bounds(base, child)
                && let Some(area) = rect_contains(bounds, px, py)
                && best.is_none_or(|(_, b_area)| area < b_area)
            {
                let id0 = item_id0(root_w, i as i32);
                if id0 != -1 {
                    best = Some((id0, area));
                }
            }
        }
        best
    }
}

unsafe fn walk_focus_ctrl(
    base: usize,
    root_ctrl: u64,
    node: u64,
    px: f32,
    py: f32,
    depth: usize,
    best: &mut Option<HoverBest>,
) {
    // SAFETY: caller validated `root_ctrl` and `node` as active `fwuiFocusController` instances.
    unsafe {
        if depth > 6 || !ptr_ok(node) || !is_focus_input_active(node) {
            return;
        }
        let child_count = ((node + 0x68) as *const u16).read_unaligned() as usize;
        let children = ((node + 0x60) as *const u64).read_unaligned();
        type IsFocus1Fn = unsafe extern "C" fn(u64) -> u8;
        let is_focus1: IsFocus1Fn = std::mem::transmute(base + FWUI_IS_FOCUSABLE_1);

        if child_count > 0 && child_count <= 256 && ptr_ok(children) {
            for i in 0..child_count {
                let child_ctrl = ((children + (i * 8) as u64) as *const u64).read_unaligned();
                if !ptr_ok(child_ctrl) || !is_focus_input_active(child_ctrl) {
                    continue;
                }
                let Some(cw) = widget_from_holder(((child_ctrl + 0x30) as *const u64).read_unaligned())
                else {
                    continue;
                };
                if !is_widget_visible(cw) {
                    continue;
                }
                let sub_count = ((child_ctrl + 0x68) as *const u16).read_unaligned();
                if sub_count > 0 {
                    walk_focus_ctrl(base, root_ctrl, child_ctrl, px, py, depth + 1, best);
                }
                if is_focus1(child_ctrl) == 0 {
                    continue;
                }
                if ((child_ctrl + 0x1a8) as *const u32).read_unaligned() != 0 {
                    if let Some((id0, area)) = find_hovered_list_item(base, cw, px, py, 0) {
                        let action = HoverAction::CtrlListItem {
                            root_ctrl,
                            list_ctrl: child_ctrl,
                            list_ctrl_widget: cw,
                            id0,
                        };
                        match best {
                            Some(b) => b.consider(area, action),
                            None => *best = Some(HoverBest { area, action }),
                        }
                    }
                } else if sub_count == 0
                    && let Some(bounds) = widget_bounds(base, cw)
                    && let Some(area) = rect_contains(bounds, px, py)
                {
                    let action = HoverAction::CtrlWidget {
                        root_ctrl,
                        widget: cw,
                    };
                    match best {
                        Some(b) => b.consider(area, action),
                        None => *best = Some(HoverBest { area, action }),
                    }
                }
            }
        } else if ((node + 0x1a8) as *const u32).read_unaligned() != 0
            && is_focus1(node) != 0
            && let Some(nw) = widget_from_holder(((node + 0x30) as *const u64).read_unaligned())
            && let Some((id0, area)) = find_hovered_list_item(base, nw, px, py, 0)
        {
            let action = HoverAction::CtrlListItem {
                root_ctrl,
                list_ctrl: node,
                list_ctrl_widget: nw,
                id0,
            };
            match best {
                Some(b) => b.consider(area, action),
                None => *best = Some(HoverBest { area, action }),
            }
        }
    }
}

unsafe fn walk_focus_mgr(
    base: usize,
    root_mgr: u64,
    node: u64,
    px: f32,
    py: f32,
    depth: usize,
    best: &mut Option<HoverBest>,
) {
    // SAFETY: caller validated `root_mgr` and `node` as active sibling focus manager instances.
    unsafe {
        if depth > 6 || !ptr_ok(node) || !is_focus_input_active(node) {
            return;
        }
        let child_count = ((node + 0x60) as *const u16).read_unaligned() as usize;
        let children = ((node + 0x58) as *const u64).read_unaligned();
        type IsFocus2Fn = unsafe extern "C" fn(u64) -> u8;
        let is_focus2: IsFocus2Fn = std::mem::transmute(base + FWUI_IS_FOCUSABLE_2);

        if child_count > 0 && child_count <= 256 && ptr_ok(children) {
            for i in 0..child_count {
                let child_mgr = ((children + (i * 8) as u64) as *const u64).read_unaligned();
                if !ptr_ok(child_mgr) || !is_focus_input_active(child_mgr) {
                    continue;
                }
                let Some(cw) = widget_from_holder(((child_mgr + 0x30) as *const u64).read_unaligned())
                else {
                    continue;
                };
                if !is_widget_visible(cw) {
                    continue;
                }
                let sub_count = ((child_mgr + 0x60) as *const u16).read_unaligned();
                if sub_count > 0 {
                    walk_focus_mgr(base, root_mgr, child_mgr, px, py, depth + 1, best);
                }
                if is_focus2(child_mgr) == 0 {
                    continue;
                }
                if ((child_mgr + 0x198) as *const u32).read_unaligned() != 0 {
                    if let Some((id0, area)) = find_hovered_list_item(base, cw, px, py, 0) {
                        let action = HoverAction::MgrListItem {
                            root_mgr,
                            list_mgr: child_mgr,
                            list_mgr_widget: cw,
                            id0,
                        };
                        match best {
                            Some(b) => b.consider(area, action),
                            None => *best = Some(HoverBest { area, action }),
                        }
                    }
                } else if sub_count == 0
                    && let Some(bounds) = widget_bounds(base, cw)
                    && let Some(area) = rect_contains(bounds, px, py)
                {
                    let action = HoverAction::MgrWidget {
                        root_mgr,
                        widget: cw,
                    };
                    match best {
                        Some(b) => b.consider(area, action),
                        None => *best = Some(HoverBest { area, action }),
                    }
                }
            }
        } else if ((node + 0x198) as *const u32).read_unaligned() != 0
            && is_focus2(node) != 0
            && let Some(nw) = widget_from_holder(((node + 0x30) as *const u64).read_unaligned())
            && let Some((id0, area)) = find_hovered_list_item(base, nw, px, py, 0)
        {
            let action = HoverAction::MgrListItem {
                root_mgr,
                list_mgr: node,
                list_mgr_widget: nw,
                id0,
            };
            match best {
                Some(b) => b.consider(area, action),
                None => *best = Some(HoverBest { area, action }),
            }
        }
    }
}

unsafe extern "C" fn ui_screens_before(regs: *mut Regs) {
    if victory_gpu::SETTINGS_MENU_OPEN.load(Ordering::Relaxed)
        || !gameinput::menu_mouse_enabled()
        || is_map_active()
        || gameinput::is_map_dragging()
        || is_radial_wheel_active()
        || !is_menu_or_paused()
    {
        return;
    }
    let Some([nx, ny]) = gameinput::take_menu_hover_cursor_if_moved() else {
        return;
    };
    let base = BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    // SAFETY: `callhook`'s saved volatile registers.
    let regs = unsafe { &*regs };
    let count = (regs.rcx as u32) as usize;
    let screens = regs.rdx;
    if !(1..=64).contains(&count) || !ptr_ok(screens) {
        return;
    }

    let _ = std::panic::catch_unwind(|| {
        // SAFETY: `screens` is a validated array of `count` active screen focus wrappers,
        // and all `fwui*` prologues were verified before installing this hook.
        unsafe {
            let mut best: Option<HoverBest> = None;
            for idx in 0..count {
                let wrapper = ((screens + (idx * 8) as u64) as *const u64).read_unaligned();
                if !ptr_ok(wrapper) {
                    continue;
                }
                let kind = ((wrapper + 8) as *const u8).read();
                let obj = (wrapper as *const u64).read_unaligned();
                if !ptr_ok(obj) || !is_focus_input_active(obj) {
                    continue;
                }
                let Some(root_w) = widget_from_holder(((obj + 0x30) as *const u64).read_unaligned())
                else {
                    continue;
                };
                if !is_widget_visible(root_w) {
                    continue;
                }
                let top_w = top_root_widget(root_w);
                let (px, py) = if let Some([rx, ry, rw, rh]) = widget_bounds(base, top_w) {
                    (rx + nx * rw, ry + ny * rh)
                } else {
                    (nx, ny)
                };
                match kind {
                    0 => walk_focus_ctrl(base, obj, obj, px, py, 0, &mut best),
                    1 => walk_focus_mgr(base, obj, obj, px, py, 0, &mut best),
                    _ => {}
                }
            }

            let Some(HoverBest { action, .. }) = best else {
                return;
            };
            match action {
                HoverAction::CtrlWidget { root_ctrl, widget } => {
                    type SetTargetFn = unsafe extern "C" fn(u64, *const FwuiHitTarget, u32);
                    let set_target: SetTargetFn = std::mem::transmute(base + FWUI_CTRL_SET_TARGET);
                    let target = FwuiHitTarget::widget(widget);
                    set_target(root_ctrl, &target, 3);
                }
                HoverAction::CtrlListItem {
                    root_ctrl,
                    list_ctrl,
                    list_ctrl_widget,
                    id0,
                } => {
                    if list_ctrl != root_ctrl {
                        type SetTargetFn = unsafe extern "C" fn(u64, *const FwuiHitTarget, u32);
                        let set_target: SetTargetFn =
                            std::mem::transmute(base + FWUI_CTRL_SET_TARGET);
                        let target = FwuiHitTarget::widget(list_ctrl_widget);
                        set_target(root_ctrl, &target, 3);
                    }
                    if ((list_ctrl + 0x19c) as *const i32).read_unaligned() != id0 {
                        ((list_ctrl + 0x180) as *mut u32).write_unaligned(id0 as u32);
                        ((list_ctrl + 0x184) as *mut u32).write_unaligned(u32::MAX);
                        type ProcessFocusFn = unsafe extern "C" fn(u64, u32, u8);
                        let process_focus: ProcessFocusFn =
                            std::mem::transmute(base + FWUI_CTRL_PROCESS_FOCUS);
                        process_focus(list_ctrl, 3, 1);
                    }
                }
                HoverAction::MgrWidget { root_mgr, widget } => {
                    type SetTargetFn = unsafe extern "C" fn(u64, *const FwuiHitTarget, u32);
                    let set_target: SetTargetFn = std::mem::transmute(base + FWUI_MGR_SET_TARGET);
                    let target = FwuiHitTarget::widget(widget);
                    set_target(root_mgr, &target, 2);
                }
                HoverAction::MgrListItem {
                    root_mgr,
                    list_mgr,
                    list_mgr_widget,
                    id0,
                } => {
                    if list_mgr != root_mgr {
                        type SetTargetFn = unsafe extern "C" fn(u64, *const FwuiHitTarget, u32);
                        let set_target: SetTargetFn =
                            std::mem::transmute(base + FWUI_MGR_SET_TARGET);
                        let target = FwuiHitTarget::widget(list_mgr_widget);
                        set_target(root_mgr, &target, 2);
                    }
                    if ((list_mgr + 0x190) as *const i32).read_unaligned() != id0 {
                        ((list_mgr + 0x178) as *mut u32).write_unaligned(id0 as u32);
                        ((list_mgr + 0x17c) as *mut u32).write_unaligned(u32::MAX);
                        type ProcessFocusFn = unsafe extern "C" fn(u64, u32, u8);
                        let process_focus: ProcessFocusFn =
                            std::mem::transmute(base + FWUI_MGR_PROCESS_FOCUS);
                        process_focus(list_mgr, 2, 1);
                    }
                }
            }
        }
    });
}

/// Returns `true` when GTA 6 has `hud_quick_select` (Weapon / Equipment / Radio
/// radial wheel) visible (and the F1 settings menu, map, pause menu, or shop menu is closed).
pub fn is_radial_wheel_active() -> bool {
    if victory_gpu::SETTINGS_MENU_OPEN.load(Ordering::Relaxed) || is_map_active() {
        return false;
    }
    let base = BASE.load(Ordering::Acquire);
    if base == 0 {
        return false;
    }
    // SAFETY: `BASE` is non-zero only after matching `game_scarlett_master.exe`
    // 1.0.2.1's prologue; all RVAs lie within its mapped `.data` section.
    unsafe {
        if *((base + UI_FRONTEND_ACTIVE) as *const u8) != 0
            || *((base + USER_PAUSE) as *const u8) != 0
            || *((base + MENU_PAUSE) as *const u8) != 0
            || *((base + SYS_PAUSE) as *const u8) != 0
            || ((base + LOCAL_PLAYER) as *const u64).read_unaligned() == 0
        {
            return false;
        }
        let mgr = ((base + UI_HUD_MGR) as *const u64).read_unaligned();
        if ptr_ok(mgr) {
            let entries = ((mgr + 0x20) as *const u64).read_unaligned();
            let count = ((mgr + 0x28) as *const u16).read_unaligned() as usize;
            if (1..=4096).contains(&count) && ptr_ok(entries) {
                if hud_comp_visible(base, entries, count, HUD_PAUSE_MENU)
                    || hud_comp_visible(base, entries, count, HUD_SHOP_MENU)
                {
                    return false;
                }
                return hud_comp_visible(base, entries, count, HUD_QUICK_SELECT);
            }
        }
    }
    false
}

/// Returns `true` when the F1 settings overlay is open, or when GTA 6 is on
/// a pause menu, map, frontend UI, modal UI, or startup screen before a
/// local player exists.
pub fn is_menu_or_paused() -> bool {
    if victory_gpu::SETTINGS_MENU_OPEN.load(Ordering::Relaxed) || is_map_active() {
        return true;
    }
    let base = BASE.load(Ordering::Acquire);
    if base == 0 {
        return false;
    }
    // SAFETY: `BASE` is non-zero only after matching `game_scarlett_master.exe`
    // 1.0.2.1's prologue; all RVAs lie within its mapped `.data` section.
    unsafe {
        if *((base + UI_FRONTEND_ACTIVE) as *const u8) != 0
            || *((base + USER_PAUSE) as *const u8) != 0
            || *((base + MENU_PAUSE) as *const u8) != 0
            || *((base + SYS_PAUSE) as *const u8) != 0
            || ((base + LOCAL_PLAYER) as *const u64).read_unaligned() == 0
        {
            return true;
        }
        let mgr = ((base + UI_HUD_MGR) as *const u64).read_unaligned();
        if ptr_ok(mgr) {
            let entries = ((mgr + 0x20) as *const u64).read_unaligned();
            let count = ((mgr + 0x28) as *const u16).read_unaligned() as usize;
            if (1..=4096).contains(&count) && ptr_ok(entries) {
                if hud_comp_visible(base, entries, count, HUD_PAUSE_MENU)
                    || hud_comp_visible(base, entries, count, HUD_SHOP_MENU)
                {
                    return true;
                }
                if hud_comp_visible(base, entries, count, HUD_QUICK_SELECT) {
                    return false;
                }
            }
        }
        if ((base + EXTRA_PAUSE) as *const u32).read_unaligned() != 0 {
            return true;
        }
        let modal_mgr = ((base + UI_MODAL_MGR) as *const u64).read_unaligned();
        if ptr_ok(modal_mgr) && ((modal_mgr + 0x14) as *const u32).read_unaligned() != 0 {
            return true;
        }
    }
    false
}

/// Resolves an entity's ECS component pointer from a `(stride, map, pools)` table.
///
/// Matches GTA 6 v1.0.2.1 (`0x144e63d10` / `0x14529f640` / `0x140adfb80` / `0x144fc0920`).
unsafe fn ecs_slot_ptr(
    ent_idx: usize,
    stride: usize,
    map: u64,
    pools: u64,
    comp_id: usize,
) -> Option<u64> {
    if ent_idx == INVALID_HANDLE_IDX as usize
        || !(1..=512).contains(&stride)
        || comp_id >= stride
        || !ptr_ok_u16(map)
        || !ptr_ok(pools)
    {
        return None;
    }
    // SAFETY: `map` and `pools` were validated with `ptr_ok_u16`/`ptr_ok`, and `comp_id < stride`.
    unsafe {
        let slot = (map as *const u16).add(ent_idx * stride + comp_id).read_unaligned();
        if slot == 0xffff {
            return None;
        }
        let pool_base = ((pools + (comp_id * 16) as u64) as *const u64).read_unaligned();
        let elem_size = ((pools + (comp_id * 16 + 8) as u64) as *const u64).read_unaligned();
        if !ptr_ok(pool_base) || !(1..=0x4_0000).contains(&elem_size) {
            return None;
        }
        let comp = pool_base.checked_add(u64::from(slot).checked_mul(elem_size)?)?;
        ptr_ok(comp).then_some(comp)
    }
}

unsafe fn typed_ecs_comp(
    base: usize,
    stride_rva: usize,
    map_rva: usize,
    pools_rva: usize,
    ent_handle: u32,
    expected_type_bits: u32,
    comp_id: usize,
) -> Option<u64> {
    if (ent_handle & 0x003e_0000) != expected_type_bits {
        return None;
    }
    let ent_idx = (ent_handle & INVALID_HANDLE_IDX) as usize;
    // SAFETY: `base` points to the mapped game image and the RVA triple points inside `.data`.
    unsafe {
        let stride = ((base + stride_rva) as *const u32).read_unaligned() as usize;
        let map = ((base + map_rva) as *const u64).read_unaligned();
        let pools = ((base + pools_rva) as *const u64).read_unaligned();
        ecs_slot_ptr(ent_idx, stride, map, pools, comp_id)
    }
}

unsafe fn ped_ecs_comp(base: usize, ped_handle: u32, comp_id: usize) -> Option<u64> {
    // SAFETY: caller ensures `base` points to the game image (or synthetic test arena).
    unsafe {
        typed_ecs_comp(
            base,
            PED_COMP_STRIDE,
            PED_COMP_MAP,
            PED_COMP_POOLS,
            ped_handle,
            0x0006_0000,
            comp_id,
        )
    }
}

unsafe fn ped_from_pool_ref(base: usize, ped_ref: u32) -> Option<u64> {
    let idx = ped_ref & INVALID_HANDLE_IDX;
    if idx == INVALID_HANDLE_IDX {
        return None;
    }
    // SAFETY: reads `CPed::ms_pPool` (`0x144eb3809`) or `ENTITY_POOLS[3]` guarded by `ptr_ok` & masks.
    unsafe {
        let mut pool = ((base + PED_POOL) as *const u64).read_unaligned();
        if !ptr_ok(pool) {
            pool = ((base + ENTITY_POOL_PED) as *const u64).read_unaligned();
        }
        if !ptr_ok(pool) {
            return None;
        }
        let storage = (pool as *const u64).read_unaligned();
        let elem_size = u64::from(((pool + 0x08) as *const u32).read_unaligned());
        let flags_ptr = ((pool + 0x28) as *const u64).read_unaligned();
        let occ_mask = ((pool + 0x30) as *const u32).read_unaligned();
        if !ptr_ok(storage)
            || !ptr_ok(flags_ptr)
            || occ_mask == 0
            || !(1..=0x4_0000).contains(&elem_size)
        {
            return None;
        }
        let flag = ((flags_ptr + u64::from(idx) * 4) as *const u32).read_unaligned();
        if (flag & occ_mask) != occ_mask || (flag & 0x07fe_0000) != (ped_ref & 0xfffe_0000) {
            return None;
        }
        let ped = storage.checked_add(u64::from(idx).checked_mul(elem_size)?)?;
        if ptr_ok(ped) && ((ped + 0x30) as *const u8).read() == ENTITY_TYPE_PED {
            Some(ped)
        } else {
            None
        }
    }
}

unsafe fn vehicle_ped_is_in(base: usize, local_player: u64, ped_handle: u32) -> Option<u64> {
    if !ptr_ok(local_player) {
        return None;
    }
    // SAFETY: verifies `local_player` entity type is `CPed` (3), then queries `0x47` (`0x144dd7540`,
    // `+0x10 & 0x20` + `+0x898`) with `0x46` (`0x144da10f0`, `+0xdb2 & 1` + `+0xda0`) fallback.
    unsafe {
        if ((local_player + 0x30) as *const u8).read() != ENTITY_TYPE_PED {
            return None;
        }
        if let Some(comp47) = ped_ecs_comp(base, ped_handle, PED_COMP_VEHICLE) {
            let flags = ((comp47 + 0x10) as *const u32).read_unaligned();
            let veh = ((comp47 + 0x898) as *const u64).read_unaligned();
            if (flags & PED_IN_VEHICLE_BIT) != 0
                && ptr_ok(veh)
                && ((veh + 0x30) as *const u8).read() == ENTITY_TYPE_VEHICLE
            {
                return Some(veh);
            }
        }
        if let Some(comp46) = ped_ecs_comp(base, ped_handle, PED_COMP_VEH_ALT)
            && (((comp46 + 0xdb2) as *const u8).read() & 1) != 0
        {
            let veh = ((comp46 + 0xda0) as *const u64).read_unaligned();
            if ptr_ok(veh) && ((veh + 0x30) as *const u8).read() == ENTITY_TYPE_VEHICLE {
                return Some(veh);
            }
        }
        None
    }
}

unsafe fn veh_seat_comp(base: usize, veh_handle: u32) -> Option<u64> {
    if (veh_handle & 0x003e_0000) != 0x0004_0000 {
        return None;
    }
    let ent_idx = (veh_handle & INVALID_HANDLE_IDX) as usize;
    if ent_idx == INVALID_HANDLE_IDX as usize {
        return None;
    }
    let type_idx = ((veh_handle >> 17) & 0x1f) as usize;
    // SAFETY: reads `GLOBAL_COMP_REGISTRY` (`0x144eb3780`) at `base + 0x0abb_f3b0`.
    unsafe {
        let reg = base + GLOBAL_COMP_REGISTRY + type_idx * GLOBAL_COMP_REG_STRIDE;
        let stride = ((reg + 0x14) as *const u32).read_unaligned() as usize;
        let comp_slot = *((reg + VEH_SEAT_COMP_SLOT_OFF) as *const u8) as usize;
        if comp_slot == 0xff {
            return None;
        }
        let map = ((reg + 0x20) as *const u64).read_unaligned();
        let pools = ((reg + 0x30) as *const u64).read_unaligned();
        ecs_slot_ptr(ent_idx, stride, map, pools, comp_slot)
    }
}

unsafe fn is_ped_driver_of_vehicle(base: usize, veh: u64, local_player: u64) -> bool {
    // SAFETY: queries `0x144eb3750` + `0x144eb37f0` `CSeatManager` (`seat_comp + 0x40`)
    // and resolves the driver seat pool reference via `CPed::ms_pPool`.
    unsafe {
        let veh_handle = ((veh + 0x9c) as *const u32).read_unaligned();
        let Some(seat_comp) = veh_seat_comp(base, veh_handle) else {
            return false;
        };
        let seat_mgr = seat_comp + 0x40;
        let driver_seat = *(seat_mgr as *const u8) as usize;
        if driver_seat > 0x0f {
            return false;
        }
        let ped_ref = ((seat_mgr + 0x44 + (driver_seat * 4) as u64) as *const u32).read_unaligned();
        ped_from_pool_ref(base, ped_ref) == Some(local_player)
    }
}

unsafe fn is_aircraft_vehicle(veh: u64) -> bool {
    let veh_untagged = veh & !0x0f;
    if !ptr_ok(veh_untagged) {
        return false;
    }
    // SAFETY: `veh_untagged` is a validated `CVehicle` (`+0x20` = `CVehicleModelInfo*`,
    // `0x140193530` / `0x14213bce0`); `+0x99 & 7 == 5` verifies `MI_TYPE_VEHICLE` and
    // `+0x1dc` holds `eVehicleType` (`0x62` bitmask = 1 Plane, 5 Heli, 6 Blimp per `0x14031a9bb`).
    unsafe {
        let model_info = ((veh_untagged + 0x20) as *const u64).read_unaligned();
        if !ptr_ok(model_info) {
            return false;
        }
        if (((model_info + 0x99) as *const u8).read() & MODEL_TYPE_MASK) != MODEL_TYPE_VEHICLE {
            return false;
        }
        let veh_type = ((model_info + VEH_MODEL_TYPE_OFF) as *const u32).read_unaligned();
        veh_type <= 6 && ((VEH_TYPE_AIRCRAFT_MASK >> veh_type) & 1) != 0
    }
}

unsafe fn vehicle_seat_for_player(base: usize, local_player: u64) -> VehicleSeat {
    if !ptr_ok(local_player) {
        return VehicleSeat::None;
    }
    // SAFETY: `local_player` is pointer-validated before reading `+0x9c` handle and ECS state.
    unsafe {
        let ped_handle = ((local_player + 0x9c) as *const u32).read_unaligned();
        let Some(veh) = vehicle_ped_is_in(base, local_player, ped_handle) else {
            return VehicleSeat::None;
        };
        if is_ped_driver_of_vehicle(base, veh, local_player) {
            if is_aircraft_vehicle(veh) {
                VehicleSeat::AircraftPilot
            } else {
                VehicleSeat::Driver
            }
        } else {
            VehicleSeat::Passenger
        }
    }
}

/// Pure-memory read of the local player's current vehicle seat (`None`, `Driver`,
/// `AircraftPilot`, or `Passenger`), safe to call from the 8 ms input poll thread
/// and camera hooks.
pub fn vehicle_seat() -> VehicleSeat {
    let seat = if is_menu_or_paused() {
        VehicleSeat::None
    } else {
        let base = BASE.load(Ordering::Acquire);
        if base == 0 {
            VehicleSeat::None
        } else {
            // SAFETY: `BASE` is non-zero only after matching `game_scarlett_master.exe`
            // 1.0.2.1's prologue; `LOCAL_PLAYER` lies inside `.data`.
            unsafe {
                let local_player = ((base + LOCAL_PLAYER) as *const u64).read_unaligned();
                vehicle_seat_for_player(base, local_player)
            }
        }
    };
    let code = match seat {
        VehicleSeat::None => 0,
        VehicleSeat::Driver => 1,
        VehicleSeat::Passenger => 2,
        VehicleSeat::AircraftPilot => 3,
    };
    if LAST_LOGGED_SEAT.swap(code, Ordering::Relaxed) != code {
        tracing::info!(?seat, "vehicle seat state changed");
    }
    seat
}

/// Installs the native mouse camera hook if `VICTORY_NATIVE_MOUSE != "0"`.
///
/// # Safety
/// `base` is the mapped title image and no title thread runs yet.
pub unsafe fn install(base: usize) {
    if !gameinput::native_mouse_enabled() {
        tracing::info!("native mouse aiming disabled (VICTORY_NATIVE_MOUSE=0)");
        return;
    }
    let stub = match callhook::after_stub(look_returned) {
        Ok(stub) => stub,
        Err(e) => {
            tracing::warn!(error = %e, "native mouse hook not installed: after_stub failed");
            return;
        }
    };
    AFTER.store(stub, Ordering::Relaxed);
    BASE.store(base, Ordering::Release);
    // SAFETY: caller's promise; `hook_entry` validates the exact 8-byte prologue.
    match unsafe { callhook::hook_entry(base + LOOK_PULL, &LOOK_PULL_PROLOGUE, look_entered) } {
        Ok(()) => tracing::info!(
            at = format_args!("{:#x}", PREFERRED + LOOK_PULL),
            sens = gameinput::mouse_sensitivity(),
            invert_y = gameinput::mouse_invert_y(),
            "native mouse camera hook installed (auto-releases on Map/Menu/F1; Weapon Wheel uses mouse stick; F9 toggle; [/] sens)"
        ),
        Err(e) => {
            BASE.store(0, Ordering::Release);
            tracing::warn!(
                error = %e,
                found = ?bytes(base, LOOK_PULL, LOOK_PULL_PROLOGUE.len()),
                "native mouse camera hook skipped: prologue at 0x140e4e3d0 differs (another title/build?)"
            );
            return;
        }
    }

    match callhook::after_stub(auto_center_after) {
        Ok(ac_stub) => {
            AUTO_CENTER_AFTER.store(ac_stub, Ordering::Relaxed);
            // SAFETY: caller's promise; `redirect_call` verifies the 5-byte `call rel32` target.
            match unsafe {
                callhook::redirect_call(
                    base + AUTO_CENTER_CALL_SITE,
                    base + AUTO_CENTER_TARGET,
                    auto_center_before,
                )
            } {
                Ok(()) => tracing::info!(
                    site = format_args!("{:#x}", PREFERRED + AUTO_CENTER_CALL_SITE),
                    target = format_args!("{:#x}", PREFERRED + AUTO_CENTER_TARGET),
                    disabled = vehicle_auto_center_disabled(),
                    "vehicle camera auto-center hook installed (F8 / F1 toggle)"
                ),
                Err(e) => tracing::warn!(
                    error = %e,
                    "vehicle camera auto-center hook skipped: call site at 0x1407c5ee1 differs"
                ),
            }
        }
        Err(e) => tracing::warn!(
            error = %e,
            "vehicle camera auto-center hook skipped: after_stub failed"
        ),
    }

    // SAFETY: caller's promise; `hook_entry` validates the exact 8-byte prologue.
    let map_update_ok = match unsafe {
        callhook::hook_entry(base + MAP_UPDATE_ENTRY, &MAP_UPDATE_PROLOGUE, map_update_entered)
    } {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(
                error = %e,
                found = ?bytes(base, MAP_UPDATE_ENTRY, MAP_UPDATE_PROLOGUE.len()),
                "live map handler hook skipped: prologue at 0x142322ea0 differs"
            );
            false
        }
    };

    if map_update_ok {
        // SAFETY: `hook_entry` validates the 7-byte prologue of `MapInputHandler::BindInput`.
        if let Err(e) = unsafe {
            callhook::hook_entry(base + MAP_BIND_INPUT, &MAP_BIND_PROLOGUE, map_bind_entered)
        } {
            tracing::warn!(error = %e, "map bind hook skipped at 0x142323df0");
        }
        if bytes(base, MAP_UNBIND_INPUT, MAP_UNBIND_CHECK.len()) == MAP_UNBIND_CHECK {
            // SAFETY: validated 10-byte prefix; `hook_entry` validates the 5-byte prologue.
            if let Err(e) = unsafe {
                callhook::hook_entry(
                    base + MAP_UNBIND_INPUT,
                    &MAP_UNBIND_PROLOGUE,
                    map_unbind_or_dtor_entered,
                )
            } {
                tracing::warn!(error = %e, "map unbind hook skipped at 0x142322a20");
            }
        }
        // SAFETY: `hook_entry` validates the 6-byte prologue of MapInputHandler::dtor.
        if let Err(e) = unsafe {
            callhook::hook_entry(base + MAP_DTOR_ENTRY, &MAP_DTOR_PROLOGUE, map_unbind_or_dtor_entered)
        } {
            tracing::warn!(error = %e, "map dtor hook skipped at 0x142322dc0");
        }
    }

    if map_update_ok
        && bytes(base, MAP_ADD_TARGET_DELTA, MAP_ADD_TARGET_DELTA_PROLOGUE.len())
            == MAP_ADD_TARGET_DELTA_PROLOGUE
    {
        match callhook::after_stub(map_cam_returned) {
            Ok(map_stub) => {
                MAP_CAM_AFTER.store(map_stub, Ordering::Relaxed);
                // SAFETY: caller's promise; `redirect_call` verifies the 5-byte `call rel32` target.
                match unsafe {
                    callhook::redirect_call(
                        base + MAP_GET_CAM_SITE,
                        base + MAP_GET_CAM_TARGET,
                        map_get_cam_before,
                    )
                } {
                    Ok(()) => {
                        MAP_DRAG_HOOK_ACTIVE.store(true, Ordering::Release);
                        let zoom_ok = bytes(
                            base,
                            MAP_ZOOM_STEP_PIVOT,
                            MAP_ZOOM_STEP_PIVOT_PROLOGUE.len(),
                        ) == MAP_ZOOM_STEP_PIVOT_PROLOGUE;
                        MAP_ZOOM_HOOK_ACTIVE.store(zoom_ok, Ordering::Release);
                        let raycast_ok = bytes(
                            base,
                            MAP_SCREEN_NORM_TO_WORLD,
                            MAP_SCREEN_NORM_TO_WORLD_PROLOGUE.len(),
                        ) == MAP_SCREEN_NORM_TO_WORLD_PROLOGUE;
                        MAP_RAYCAST_OK.store(raycast_ok, Ordering::Release);
                        let helpers_ok = bytes(
                            base,
                            MAP_SET_INTERIOR_MODE,
                            MAP_SET_INTERIOR_MODE_PROLOGUE.len(),
                        ) == MAP_SET_INTERIOR_MODE_PROLOGUE
                            && bytes(base, MAP_ON_DRAG_POST, MAP_ON_DRAG_POST_PROLOGUE.len())
                                == MAP_ON_DRAG_POST_PROLOGUE
                            && bytes(base, MAP_SET_CURSOR_NORM, MAP_SET_CURSOR_NORM_PROLOGUE.len())
                                == MAP_SET_CURSOR_NORM_PROLOGUE
                            && bytes(base, MAP_INIT_CURSOR, MAP_INIT_CURSOR_PROLOGUE.len())
                                == MAP_INIT_CURSOR_PROLOGUE
                            && bytes(
                                base,
                                MAP_SET_CURSOR_ACTIVE,
                                MAP_SET_CURSOR_ACTIVE_PROLOGUE.len(),
                            ) == MAP_SET_CURSOR_ACTIVE_PROLOGUE
                            && bytes(base, MAP_MARK_PANNED, MAP_MARK_PANNED_PROLOGUE.len())
                                == MAP_MARK_PANNED_PROLOGUE
                            && bytes(base, MAP_MGR_RESET_IDLE, MAP_MGR_RESET_IDLE_PROLOGUE.len())
                                == MAP_MGR_RESET_IDLE_PROLOGUE;
                        MAP_HELPERS_OK.store(helpers_ok, Ordering::Release);
                        let cursor_retain_ok = if helpers_ok {
                            // SAFETY: `MAP_CENTER_CURSOR_SITE` is a verified `call MAP_SET_CURSOR_NORM` site.
                            match unsafe {
                                callhook::redirect_call(
                                    base + MAP_CENTER_CURSOR_SITE,
                                    base + MAP_SET_CURSOR_NORM,
                                    map_center_cursor_before,
                                )
                            } {
                                Ok(()) => true,
                                Err(e) => {
                                    tracing::warn!(
                                        error = %e,
                                        "map cursor retention hook skipped at 0x142323392"
                                    );
                                    false
                                }
                            }
                        } else {
                            false
                        };
                        tracing::info!(
                            site = format_args!("{:#x}", PREFERRED + MAP_GET_CAM_SITE),
                            target = format_args!("{:#x}", PREFERRED + MAP_GET_CAM_TARGET),
                            add_delta = format_args!("{:#x}", PREFERRED + MAP_ADD_TARGET_DELTA),
                            zoom_ok,
                            raycast_ok,
                            helpers_ok,
                            cursor_retain_ok,
                            sens = gameinput::map_drag_sensitivity(),
                            invert = gameinput::map_drag_invert(),
                            "native 1:1 map drag & cursor-pivot zoom hooks installed"
                        );
                    }
                    Err(e) => tracing::warn!(
                        error = %e,
                        "native map drag hook skipped: call site at 0x142322ec3 differs (using stick fallback)"
                    ),
                }
            }
            Err(e) => tracing::warn!(
                error = %e,
                "native map drag hook skipped: after_stub failed (using stick fallback)"
            ),
        }
    } else if map_update_ok {
        tracing::warn!(
            found = ?bytes(base, MAP_ADD_TARGET_DELTA, MAP_ADD_TARGET_DELTA_PROLOGUE.len()),
            "native map drag hook skipped: prologue at 0x1422daac0 differs (using stick fallback)"
        );
    }

    let fwui_ok = bytes(base, FWUI_GET_BOUNDS, FWUI_GET_BOUNDS_PROLOGUE.len())
        == FWUI_GET_BOUNDS_PROLOGUE
        && bytes(base, FWUI_IS_FOCUSABLE_1, FWUI_IS_FOCUSABLE_1_PROLOGUE.len())
            == FWUI_IS_FOCUSABLE_1_PROLOGUE
        && bytes(base, FWUI_IS_FOCUSABLE_2, FWUI_IS_FOCUSABLE_2_PROLOGUE.len())
            == FWUI_IS_FOCUSABLE_2_PROLOGUE
        && bytes(base, FWUI_DYN_LIST_WIDGET, FWUI_DYN_LIST_WIDGET_PROLOGUE.len())
            == FWUI_DYN_LIST_WIDGET_PROLOGUE
        && bytes(base, FWUI_LIST_ITEM_ID0, FWUI_LIST_ITEM_ID0_PROLOGUE.len())
            == FWUI_LIST_ITEM_ID0_PROLOGUE
        && bytes(base, FWUI_CTRL_PROCESS_FOCUS, FWUI_CTRL_PROCESS_FOCUS_PROLOGUE.len())
            == FWUI_CTRL_PROCESS_FOCUS_PROLOGUE
        && bytes(base, FWUI_CTRL_SET_TARGET, FWUI_CTRL_SET_TARGET_PROLOGUE.len())
            == FWUI_CTRL_SET_TARGET_PROLOGUE
        && bytes(base, FWUI_MGR_PROCESS_FOCUS, FWUI_MGR_PROCESS_FOCUS_PROLOGUE.len())
            == FWUI_MGR_PROCESS_FOCUS_PROLOGUE
        && bytes(base, FWUI_MGR_SET_TARGET, FWUI_MGR_SET_TARGET_PROLOGUE.len())
            == FWUI_MGR_SET_TARGET_PROLOGUE;
    if fwui_ok {
        // SAFETY: caller's promise; `hook_entry` validates the exact 7-byte prologue.
        match unsafe {
            callhook::hook_entry(base + UI_SCREENS_LOOP, &UI_SCREENS_LOOP_PROLOGUE, ui_screens_before)
        } {
            Ok(()) => tracing::info!(
                at = format_args!("{:#x}", PREFERRED + UI_SCREENS_LOOP),
                "native menu hover-to-select hook installed"
            ),
            Err(e) => tracing::warn!(
                error = %e,
                "native menu hover-to-select hook skipped: prologue at 0x1422bf310 differs"
            ),
        }
    } else {
        tracing::warn!("native menu hover-to-select hook skipped: fwui helper prologues differ");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C)]
    struct HudEntry {
        hash: u32,
        _pad: u32,
        comp: u64,
    }

    #[repr(C, align(8))]
    struct HudVtable {
        slots: [u64; 6],
    }

    #[repr(C, align(8))]
    struct HudComp {
        vtable: u64,
        _pad1: [u8; 0x2c],
        vis: u32,      // +0x34
        suppress: u16, // +0x38
        state: u8,     // +0x3a
        _pad2: [u8; 5],
    }

    fn make_comp(vtbl: &HudVtable, state: u8, suppress: u16, vis: u32) -> HudComp {
        HudComp {
            vtable: std::ptr::from_ref(vtbl) as u64,
            _pad1: [0; 0x2c],
            vis,
            suppress,
            state,
            _pad2: [0; 5],
        }
    }

    #[test]
    fn hud_comp_visibility_matches_engine_check() {
        let base = 0x1000_0000usize;
        let vtbl = HudVtable {
            slots: [0, 0, 0, 0, 0, (base + HUD_STD_STATE_VFN) as u64],
        };

        let hidden_preloaded = make_comp(&vtbl, 2, 0, 1);
        let visible_normal = make_comp(&vtbl, 2, 0, 0);
        let visible_forced = make_comp(&vtbl, 2, 0, 3);
        let suppressed = make_comp(&vtbl, 2, 1, 0);
        let unloaded = make_comp(&vtbl, 1, 0, 0);

        let entries = [
            HudEntry { hash: 0x01c4_6ad2, _pad: 0, comp: std::ptr::from_ref(&suppressed) as u64 },
            HudEntry { hash: 0x1111_1111, _pad: 0, comp: std::ptr::from_ref(&visible_normal) as u64 },
            HudEntry { hash: HUD_QUICK_SELECT, _pad: 0, comp: std::ptr::from_ref(&hidden_preloaded) as u64 },
            HudEntry { hash: 0x3333_3333, _pad: 0, comp: std::ptr::from_ref(&visible_forced) as u64 },
            HudEntry { hash: 0x4444_4444, _pad: 0, comp: std::ptr::from_ref(&unloaded) as u64 },
        ];
        let ptr = entries.as_ptr() as u64;

        unsafe {
            assert!(!hud_comp_visible(base, ptr, entries.len(), HUD_QUICK_SELECT));
            assert!(hud_comp_visible(base, ptr, entries.len(), 0x1111_1111));
            assert!(hud_comp_visible(base, ptr, entries.len(), 0x3333_3333));
            assert!(!hud_comp_visible(base, ptr, entries.len(), 0x01c4_6ad2));
            assert!(!hud_comp_visible(base, ptr, entries.len(), 0x4444_4444));
        }
    }

    unsafe fn write_u64(buf: &mut [u8], off: usize, val: u64) {
        unsafe { buf.as_mut_ptr().add(off).cast::<u64>().write_unaligned(val) };
    }

    unsafe fn write_u32(buf: &mut [u8], off: usize, val: u32) {
        unsafe { buf.as_mut_ptr().add(off).cast::<u32>().write_unaligned(val) };
    }

    #[test]
    fn vehicle_seat_distinguishes_none_driver_passenger_and_exited_driver() {
        let mut arena = vec![0u8; 0x0ac0_0000];
        let base = arena.as_ptr() as usize;

        let ped_idx = 2usize;
        let ped_handle: u32 = 0x0046_0000 | (ped_idx as u32);
        let other_ped_idx = 5usize;
        let other_ped_handle: u32 = 0x0046_0000 | (other_ped_idx as u32);
        let veh_idx = 3usize;
        let veh_handle: u32 = 0x0444_0000 | (veh_idx as u32); // type_idx = (>>17) & 0x1f = 2 (`CVehicle`)

        let mut ped_storage = [0u8; 8 * 0x100];
        let mut ped_flags = [0u32; 8];
        let mut ped_pool = [0u8; 0x40];
        let ped_storage_ptr = ped_storage.as_ptr() as u64;
        let player_ptr = ped_storage_ptr + (ped_idx * 0x100) as u64;

        let mut non_ped = [0u8; 0x100];
        #[repr(C, align(16))]
        struct AlignedVeh([u8; 0x100]);
        #[repr(C, align(8))]
        struct AlignedModelInfo([u8; 0x200]);
        let mut veh = AlignedVeh([0u8; 0x100]);
        let veh_ptr = veh.0.as_ptr() as u64;
        let mut model_info = AlignedModelInfo([0u8; 0x200]);
        let model_info_ptr = model_info.0.as_ptr() as u64;

        let ped_stride = 0x50usize;
        let mut ped_map = vec![0xffffu16; 8 * ped_stride];
        let mut ped_pools = vec![0u64; ped_stride * 2];
        let mut comp46_pool = vec![0u8; 2 * 0xe00];
        let mut comp47_pool = vec![0u8; 3 * 0x900];

        let reg_stride = 0x10usize;
        let seat_comp_slot = 0x07usize;
        let mut reg_map = vec![0xffffu16; 8 * reg_stride];
        let mut reg_pools = vec![0u64; reg_stride * 2];
        let mut seat_comp_pool = vec![0u8; 2 * 0x100];

        unsafe {
            ped_storage[ped_idx * 0x100 + 0x30] = ENTITY_TYPE_PED;
            write_u32(&mut ped_storage, ped_idx * 0x100 + 0x9c, ped_handle);
            ped_flags[ped_idx] = 0x8000_0000 | (ped_handle & 0x07fe_0000);

            ped_storage[other_ped_idx * 0x100 + 0x30] = ENTITY_TYPE_PED;
            write_u32(&mut ped_storage, other_ped_idx * 0x100 + 0x9c, other_ped_handle);
            ped_flags[other_ped_idx] = 0x8000_0000 | (other_ped_handle & 0x07fe_0000);

            non_ped[0x30] = ENTITY_TYPE_VEHICLE;
            write_u32(&mut non_ped, 0x9c, ped_handle);

            veh.0[0x30] = ENTITY_TYPE_VEHICLE;
            write_u32(&mut veh.0, 0x9c, veh_handle);

            // Wire `CPed::ms_pPool` (`0x0abb_6918`).
            write_u64(&mut ped_pool, 0x00, ped_storage_ptr);
            write_u32(&mut ped_pool, 0x08, 0x100);
            write_u64(&mut ped_pool, 0x28, ped_flags.as_ptr() as u64);
            write_u32(&mut ped_pool, 0x30, 0x8000_0000);
            write_u64(&mut arena, PED_POOL, ped_pool.as_ptr() as u64);

            // Wire `CPed` ECS components `0x46` and `0x47` for `ped_idx`.
            write_u32(&mut arena, PED_COMP_STRIDE, ped_stride as u32);
            write_u64(&mut arena, PED_COMP_MAP, ped_map.as_ptr() as u64);
            write_u64(&mut arena, PED_COMP_POOLS, ped_pools.as_ptr() as u64);
            ped_map[ped_idx * ped_stride + PED_COMP_VEH_ALT] = 1;
            ped_pools[PED_COMP_VEH_ALT * 2] = comp46_pool.as_ptr() as u64;
            ped_pools[PED_COMP_VEH_ALT * 2 + 1] = 0xe00;
            ped_map[ped_idx * ped_stride + PED_COMP_VEHICLE] = 2;
            ped_pools[PED_COMP_VEHICLE * 2] = comp47_pool.as_ptr() as u64;
            ped_pools[PED_COMP_VEHICLE * 2 + 1] = 0x900;

            // Wire `GLOBAL_COMP_REGISTRY` type 2 (`CVehicle`) `CSeatComponent` (`+0x77`).
            let reg_off = GLOBAL_COMP_REGISTRY + 2 * GLOBAL_COMP_REG_STRIDE;
            write_u32(&mut arena, reg_off + 0x14, reg_stride as u32);
            arena[reg_off + VEH_SEAT_COMP_SLOT_OFF] = seat_comp_slot as u8;
            write_u64(&mut arena, reg_off + 0x20, reg_map.as_ptr() as u64);
            write_u64(&mut arena, reg_off + 0x30, reg_pools.as_ptr() as u64);
            reg_map[veh_idx * reg_stride + seat_comp_slot] = 1;
            reg_pools[seat_comp_slot * 2] = seat_comp_pool.as_ptr() as u64;
            reg_pools[seat_comp_slot * 2 + 1] = 0x100;

            let non_ped_ptr = non_ped.as_ptr() as u64;
            let c46_off = 0xe00;
            let c47_off = 2 * 0x900;
            let seat_mgr_off = 0x100 + 0x40;

            // 1. Null / non-ped / on-foot -> None.
            assert_eq!(vehicle_seat_for_player(base, 0), VehicleSeat::None);
            assert_eq!(vehicle_seat_for_player(base, non_ped_ptr), VehicleSeat::None);
            assert_eq!(vehicle_seat_for_player(base, player_ptr), VehicleSeat::None);

            // 2. Seated in `CVehicle` (no model info yet) via `comp47` + `CSeatManager` -> Driver.
            write_u32(&mut comp47_pool, c47_off + 0x10, PED_IN_VEHICLE_BIT);
            write_u64(&mut comp47_pool, c47_off + 0x898, veh_ptr);
            seat_comp_pool[seat_mgr_off] = 1;
            write_u32(&mut seat_comp_pool, seat_mgr_off + 0x44 + 4, ped_handle);
            assert_eq!(vehicle_seat_for_player(base, player_ptr), VehicleSeat::Driver);

            // 2b. Wire `CVehicleModelInfo`: ground/water/rail types keep `Driver`; Plane(1)/Heli(5)/Blimp(6) -> `AircraftPilot`.
            write_u64(&mut veh.0, 0x20, model_info_ptr);
            model_info.0[0x99] = MODEL_TYPE_VEHICLE;
            for non_air in [0u32, 2, 7, 8, 9, 12] {
                write_u32(&mut model_info.0, VEH_MODEL_TYPE_OFF as usize, non_air);
                assert_eq!(
                    vehicle_seat_for_player(base, player_ptr),
                    VehicleSeat::Driver,
                    "non-aircraft eVehicleType {non_air} should stay Driver"
                );
            }
            for air in [1u32, 5, 6] {
                write_u32(&mut model_info.0, VEH_MODEL_TYPE_OFF as usize, air);
                assert_eq!(
                    vehicle_seat_for_player(base, player_ptr),
                    VehicleSeat::AircraftPilot,
                    "aircraft eVehicleType {air} should return AircraftPilot"
                );
            }
            // Wrong `MI_TYPE` at `+0x99` must not misclassify as aircraft.
            model_info.0[0x99] = 1;
            write_u32(&mut model_info.0, VEH_MODEL_TYPE_OFF as usize, 1);
            assert_eq!(vehicle_seat_for_player(base, player_ptr), VehicleSeat::Driver);
            model_info.0[0x99] = MODEL_TYPE_VEHICLE;

            // 3. Different ped in driver seat (even in an aircraft) -> Passenger.
            write_u32(&mut seat_comp_pool, seat_mgr_off + 0x44 + 4, other_ped_handle);
            assert_eq!(vehicle_seat_for_player(base, player_ptr), VehicleSeat::Passenger);
            write_u32(&mut model_info.0, VEH_MODEL_TYPE_OFF as usize, 0);

            // 4. Empty / invalid driver seat while seated in vehicle -> Passenger.
            write_u32(&mut seat_comp_pool, seat_mgr_off + 0x44 + 4, INVALID_HANDLE_IDX);
            assert_eq!(vehicle_seat_for_player(base, player_ptr), VehicleSeat::Passenger);
            seat_comp_pool[seat_mgr_off] = 0xff;
            assert_eq!(vehicle_seat_for_player(base, player_ptr), VehicleSeat::Passenger);

            // 5. Exited vehicle (`m_pLastVehicle` retained at `+0x898`, bit `0x20` cleared) -> None even if `seat_mgr` matches.
            seat_comp_pool[seat_mgr_off] = 1;
            write_u32(&mut seat_comp_pool, seat_mgr_off + 0x44 + 4, ped_handle);
            write_u32(&mut comp47_pool, c47_off + 0x10, 0x2000);
            assert_eq!(vehicle_seat_for_player(base, player_ptr), VehicleSeat::None);

            // 6. Fallback: `comp46` (`+0xdb2 & 1`, `+0xda0`) + `ENTITY_POOL_PED` when `PED_POOL` is null -> Driver.
            write_u32(&mut comp47_pool, c47_off + 0x10, 0);
            comp46_pool[c46_off + 0xdb2] = 1;
            write_u64(&mut comp46_pool, c46_off + 0xda0, veh_ptr);
            write_u64(&mut arena, PED_POOL, 0);
            write_u64(&mut arena, ENTITY_POOL_PED, ped_pool.as_ptr() as u64);
            assert_eq!(vehicle_seat_for_player(base, player_ptr), VehicleSeat::Driver);
        }
    }

    #[repr(C, align(16))]
    struct FakeAutoCenter {
        bytes: [u8; 0x180],
    }

    #[test]
    fn auto_center_hold_locks_outputs_and_zeros_spring_velocities() {
        let mut ac = FakeAutoCenter { bytes: [0xff; 0x180] };
        ac.bytes[0x17c..0x180].copy_from_slice(&0.42f32.to_ne_bytes());
        let mut out_buf = [9.0f32, 8.0, 7.0, 6.0];
        let ac_ptr = std::ptr::from_mut(&mut ac) as u64;
        unsafe {
            write_u64(&mut ac.bytes, 0xe8, out_buf.as_mut_ptr() as u64);
            apply_auto_center_hold(ac_ptr, 1.25, -0.35);

            assert_eq!(out_buf, [1.25, -0.35, 0.0, 0.0]);
            let f90 = ac.bytes.as_ptr().add(0xf0).cast::<[f32; 4]>().read_unaligned();
            assert_eq!(f90, [1.25, -0.35, 0.0, 0.0]);

            let read_f32 = |off: usize| ac.bytes.as_ptr().add(off).cast::<f32>().read_unaligned();
            // Zeroed springs (+0x48, +0x64)
            for base_off in [0x48usize, 0x64usize] {
                assert_eq!(read_f32(base_off), 0.0);
                assert_eq!(read_f32(base_off + 0x04), 0.0);
                assert_eq!(read_f32(base_off + 0x10), 0.0);
                assert_eq!(read_f32(base_off + 0x18), 1.0);
            }
            // Anchored heading (+0x80) and pitch (+0x9c) springs
            assert_eq!(read_f32(0x80), 1.25);
            assert_eq!(read_f32(0x84), 0.0);
            assert_eq!(read_f32(0x90), 1.25);
            assert_eq!(read_f32(0x98), 1.0);
            assert_eq!(read_f32(0x9c), -0.35);
            assert_eq!(read_f32(0xa0), 0.0);
            assert_eq!(read_f32(0xac), -0.35);
            assert_eq!(read_f32(0xb4), 1.0);

            assert_eq!(read_f32(0x178), 0.0);
            assert!((read_f32(0x17c) - 0.42).abs() < 1e-6);
        }
    }

    #[test]
    fn vehicle_auto_center_toggle_flips_state_and_syncs_env() {
        let initial = vehicle_auto_center_disabled();
        let toggled = toggle_vehicle_auto_center();
        assert_eq!(toggled, !initial);
        assert_eq!(vehicle_auto_center_disabled(), toggled);
        assert_eq!(env_auto_center_disabled(), toggled);

        // Restore original state cleanly.
        let restored = toggle_vehicle_auto_center();
        assert_eq!(restored, initial);
        assert_eq!(vehicle_auto_center_disabled(), initial);
    }

    #[test]
    fn map_active_predicate_validates_ui_handler_and_map_cam() {
        let arena = vec![0u8; 0x0760_0000];
        let base = arena.as_ptr() as usize;

        #[repr(C, align(16))]
        struct Buf([u8; 0x500]);
        let mut handler = Buf([0; 0x500]);
        let input_state = Buf([0; 0x500]);
        let mut cam_holder = Buf([0; 0x500]);
        let mut map_cam = Buf([0; 0x500]);
        let vtbl = Buf([0; 0x500]);
        let handler_ptr = handler.0.as_ptr() as u64;

        unsafe {
            assert!(!is_map_active_at(0, handler_ptr, 0, true));
            assert!(!is_map_active_at(base, 0, 0, true));

            write_u64(&mut handler.0, 0x00, (base + MAP_INPUT_HANDLER_VTABLE) as u64);
            handler.0[0x3c] = 1;
            write_u64(&mut handler.0, 0x48, input_state.0.as_ptr() as u64);
            // Notice `handler + 0x45` stays 0 just like real `MapInputHandler` instances.
            write_u64(&mut handler.0, 0x30, cam_holder.0.as_ptr() as u64);
            write_u64(&mut cam_holder.0, 0x10, map_cam.0.as_ptr() as u64);

            write_u64(&mut map_cam.0, 0x00, vtbl.0.as_ptr() as u64);
            map_cam.0[0x153] = 1;
            map_cam.0[0x155] = 1;
            write_u64(&mut map_cam.0, 0x1c0, 0x1_0000);
            write_u32(&mut map_cam.0, 0x450, 0);

            // Stale update -> false even when handler and MapCam are valid.
            assert!(!is_map_active_at(base, handler_ptr, 0, false));
            assert!(is_map_active_at(base, handler_ptr, 0, true));

            // +0x3cc == 0 (cursor inactive in Pause->Map preview) and +0x450 != 0 (transitioning)
            // still keep `is_map_active_at` true so UiMode::Map stays active.
            std::ptr::write_volatile(&mut map_cam.0[0x3cc], 0);
            write_u32(&mut map_cam.0, 0x450, 123);
            assert!(is_map_active_at(base, handler_ptr, 0, true));

            // Wrong handler vtable, inactive +0x3c == 0, or unbound +0x48 == 0 -> false.
            write_u64(&mut handler.0, 0x00, (base + MAP_INPUT_HANDLER_VTABLE + 8) as u64);
            assert!(!is_map_active_at(base, handler_ptr, 0, true));
            write_u64(&mut handler.0, 0x00, (base + MAP_INPUT_HANDLER_VTABLE) as u64);

            std::ptr::write_volatile(&mut handler.0[0x3c], 0);
            assert!(!is_map_active_at(base, handler_ptr, 0, true));
            std::ptr::write_volatile(&mut handler.0[0x3c], 1);

            write_u64(&mut handler.0, 0x48, 0);
            assert!(!is_map_active_at(base, handler_ptr, 0, true));
            write_u64(&mut handler.0, 0x48, input_state.0.as_ptr() as u64);
            assert!(is_map_active_at(base, handler_ptr, 0, true));

            // Hidden MapCam widget (+0x153/+0x155 or 0x400 bit) or null +0x1c0 -> false.
            std::ptr::write_volatile(&mut map_cam.0[0x153], 0);
            assert!(!is_map_active_at(base, handler_ptr, 0, true));
            std::ptr::write_volatile(&mut map_cam.0[0x153], 1);

            write_u32(&mut map_cam.0, 0x148, 0x400);
            assert!(!is_map_active_at(base, handler_ptr, 0, true));
            write_u32(&mut map_cam.0, 0x148, 0);

            write_u64(&mut map_cam.0, 0x1c0, 0);
            assert!(!is_map_active_at(base, handler_ptr, 0, true));
            write_u64(&mut map_cam.0, 0x1c0, 0x1_0000);
            assert!(is_map_active_at(base, handler_ptr, 0, true));

            // Override MapCam works even when cam_holder has garbage, and misaligned -> false.
            write_u64(&mut cam_holder.0, 0x10, 0x123);
            assert!(!is_map_active_at(base, handler_ptr, 0, true));
            assert!(is_map_active_at(base, handler_ptr, map_cam.0.as_ptr() as u64, true));
        }
    }

    #[test]
    fn fwui_rect_contains_and_widget_state_guards() {
        // Bounds hit-test returns area inside rect + EPS tolerance, None outside or degenerate.
        let rect = [0.25, 0.40, 0.30, 0.08];
        let area = rect_contains(rect, 0.35, 0.44).expect("inside rect");
        assert!((area - 0.024).abs() < 1e-6);
        assert!(rect_contains(rect, 0.2495, 0.40).is_some());
        assert!(rect_contains(rect, 0.10, 0.44).is_none());
        assert!(rect_contains(rect, 0.35, 0.55).is_none());
        assert!(rect_contains([0.2, 0.2, 0.0, 0.1], 0.2, 0.25).is_none());
        assert!(rect_contains(rect, f32::NAN, 0.44).is_none());

        #[repr(C, align(8))]
        struct Buf([u8; 0x200]);
        let mut holder = Buf([0; 0x200]);
        let mut widget = Buf([0; 0x200]);
        let mut ctrl = Buf([0; 0x200]);
        let mut input_state = Buf([0; 0x200]);
        let vtbl = Buf([0; 0x200]);

        unsafe {
            assert_eq!(widget_from_holder(0), None);
            write_u64(&mut holder.0, 0x10, widget.0.as_ptr() as u64);
            let wptr = widget.0.as_ptr() as u64;
            assert_eq!(widget_from_holder(holder.0.as_ptr() as u64), Some(wptr));

            // Visible widget requires valid vtbl, bit 0x400 clear at +0x148, and +0x153 == 1 && +0x155 == 1.
            assert!(!is_widget_visible(0));
            assert!(!is_widget_visible(wptr));
            write_u64(&mut widget.0, 0x00, vtbl.0.as_ptr() as u64);
            widget.0[0x153] = 1;
            widget.0[0x155] = 1;
            assert!(is_widget_visible(wptr));
            write_u32(&mut widget.0, 0x148, 0x400);
            assert!(!is_widget_visible(wptr));
            write_u32(&mut widget.0, 0x148, 0);
            std::ptr::write_volatile(&mut widget.0[0x155], 0);
            assert!(!is_widget_visible(wptr));

            // Focus input state active requires +0x48 pointer != 0 and u8[p48 + 0x20] != 0.
            let cptr = ctrl.0.as_ptr() as u64;
            assert!(!is_focus_input_active(0));
            assert!(!is_focus_input_active(cptr));
            write_u64(&mut ctrl.0, 0x48, input_state.0.as_ptr() as u64);
            assert!(!is_focus_input_active(cptr));
            std::ptr::write_volatile(&mut input_state.0[0x20], 1);
            assert!(is_focus_input_active(cptr));
        }
    }

    #[test]
    fn map_drag_world_delta_rotates_scales_and_inverts() {
        // Heading 0 deg, zoom 2.0, sens 2.0 -> scale = 1.0 world unit/px.
        // Dragging right (+10 px) pulls map right -> camera target moves -10 X.
        // Dragging down (+20 px) pulls map down -> camera target moves +20 Y.
        let d0 = map_drag_world_delta(10, 20, 0.0, 2.0, 2.0, false);
        assert!((d0[0] - (-10.0)).abs() < 1e-4 && (d0[1] - 20.0).abs() < 1e-4, "{d0:?}");

        // Zooming in 2x more (zoom 4.0) halves world delta per pixel.
        let d_zoom = map_drag_world_delta(10, 20, 0.0, 4.0, 2.0, false);
        assert!((d_zoom[0] - (-5.0)).abs() < 1e-4 && (d_zoom[1] - 10.0).abs() < 1e-4, "{d_zoom:?}");

        // 90 deg rotation: screen-up (+v) -> +X_world, screen-right (+u) -> -Y_world.
        let d90 = map_drag_world_delta(10, 20, 90.0, 2.0, 2.0, false);
        assert!((d90[0] - 20.0).abs() < 1e-4 && (d90[1] - 10.0).abs() < 1e-4, "{d90:?}");

        // Invert flips both axes.
        let dinv = map_drag_world_delta(10, 20, 0.0, 2.0, 2.0, true);
        assert!((dinv[0] - 10.0).abs() < 1e-4 && (dinv[1] - (-20.0)).abs() < 1e-4, "{dinv:?}");

        // Degenerate/NaN zoom & heading degrade safely without NaN.
        let dnan = map_drag_world_delta(10, 0, f32::NAN, 0.0, 2.0, false);
        assert!(dnan[0].is_finite() && dnan[1].is_finite());
        assert!((dnan[0] - (-20.0)).abs() < 1e-4);
    }

    #[test]
    fn clamp_drag_ray_pair_preserves_interior_and_recenters_horizon_or_oob() {
        let interior = clamp_drag_ray_pair([0.4, 0.5], [0.45, 0.55]);
        assert_eq!(interior, ([0.4, 0.5], [0.45, 0.55]));

        // Horizon region (`y < 0.12`) recenters the pair around (0.5, 0.5) while keeping delta.
        let horizon = clamp_drag_ray_pair([0.5, 0.05], [0.6, 0.10]);
        assert!((horizon.0[0] - 0.45).abs() < 1e-6);
        assert!((horizon.0[1] - 0.475).abs() < 1e-6);
        assert!((horizon.1[0] - 0.55).abs() < 1e-6);
        assert!((horizon.1[1] - 0.525).abs() < 1e-6);

        // Out-of-bounds drag (from SetCapture outside client rect) clamps delta and recenters.
        let oob = clamp_drag_ray_pair([-0.2, 0.5], [1.1, 0.5]);
        assert!((oob.0[0] - 0.1).abs() < 1e-6);
        assert!((oob.1[0] - 0.9).abs() < 1e-6);
        assert!((oob.0[1] - 0.5).abs() < 1e-6 && (oob.1[1] - 0.5).abs() < 1e-6);
    }
}
