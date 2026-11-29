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
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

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

static BASE: AtomicUsize = AtomicUsize::new(0);
static AFTER: AtomicUsize = AtomicUsize::new(0);
static AUTO_CENTER_AFTER: AtomicUsize = AtomicUsize::new(0);
static LAST_LOGGED_SEAT: AtomicU8 = AtomicU8::new(0);

static AUTO_CENTER_DISABLED: LazyLock<AtomicBool> =
    LazyLock::new(|| AtomicBool::new(env_auto_center_disabled()));

thread_local! {
    /// Active `look_pull` calls on this thread: `(real_ret, look_block_ptr)`.
    static LOOK_CALLS: RefCell<Vec<(u64, u64)>> = const { RefCell::new(Vec::new()) };
    /// Active `camFollowAutoCenter::Update` calls bypassed on this thread:
    /// `(real_ret, auto_center_ptr, cur_heading, cur_pitch)`.
    static AUTO_CENTER_CALLS: RefCell<Vec<(u64, u64, f32, f32)>> = const { RefCell::new(Vec::new()) };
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

/// Returns `true` when GTA 6 has `hud_quick_select` (Weapon / Equipment / Radio
/// radial wheel) visible (and the F1 settings menu, pause menu, or shop menu is closed).
pub fn is_radial_wheel_active() -> bool {
    if victory_gpu::SETTINGS_MENU_OPEN.load(Ordering::Relaxed) {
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
    if victory_gpu::SETTINGS_MENU_OPEN.load(Ordering::Relaxed) {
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
}
