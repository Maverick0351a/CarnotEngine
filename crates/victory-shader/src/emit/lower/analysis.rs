//! Wave and LDS analysis helpers moved out of `emit/lower.rs` to stay under the file-size limit.

use std::collections::{HashMap, HashSet};

use super::{
    MASK_ELSEWHERE, NEEDS, Why, has_memory_or_export_side_effect,
    reads_mask_as_data,
};
use crate::gfx10::{Fields, NULL, Operand};
use crate::ir::{EXEC, Exit, Inst, Program, Reg, Value};
use crate::structure::{Atom, Bool, LaneExit, Structured};

/// Per IR block: every lane of the wave that started the program runs it – no per-lane branch
/// separates it from the entry (it lies in no lane branch's region: the blocks reachable from
/// the branch that do not post-dominate it). None with an indirect exit (not followed).
pub(in crate::emit) fn all_lane_blocks(st: &Structured) -> Option<Vec<bool>> {
    all_lane_blocks_of(st, false)
}

/// [`all_lane_blocks`]; with `group`, of every console wave of the thread group: the branches
/// a console wave takes together ([`Structured::wide`]) count as per-lane branches too, as
/// two console waves of one group may take them different ways.
pub(super) fn all_lane_blocks_of(st: &Structured, group: bool) -> Option<Vec<bool>> {
    let n = st.exits.len();
    let mut all = vec![true; n];
    for (_, region) in lane_regions_of(st, group)? {
        for b in (0..n).filter(|&b| region[b]) {
            all[b] = false;
        }
    }
    Some(all)
}

/// Per IR block: whatever the branches decide, a thread that runs to an end passes it exactly
/// once – every way from the entry to an end goes through it (it post-dominates the entry) and
/// no way leads from it back to it (it is on no cycle). None with an indirect exit.
pub(in crate::emit) fn once_per_thread(st: &Structured) -> Option<Vec<bool>> {
    let n = st.exits.len();
    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (b, e) in st.exits.iter().enumerate() {
        match *e {
            LaneExit::Jump(t) => succ[b].push(t),
            LaneExit::Branch { taken, not_taken, .. } => {
                succ[b].push(taken);
                succ[b].push(not_taken);
            }
            LaneExit::End => {}
            LaneExit::Indirect => return None,
        }
    }
    // the blocks reachable from `from` (not counting `from` unless a way leads back), not
    // going through `cut`
    let reach = |from: usize, cut: Option<usize>| {
        let mut seen = vec![false; n];
        let mut stack: Vec<usize> = succ[from].clone();
        while let Some(b) = stack.pop() {
            if b >= n || seen[b] || Some(b) == cut {
                continue;
            }
            seen[b] = true;
            stack.extend(succ[b].iter().copied());
        }
        seen
    };
    let ends: Vec<usize> = (0..n).filter(|&b| matches!(st.exits[b], LaneExit::End)).collect();
    Some(
        (0..n)
            .map(|b| {
                let on_cycle = reach(b, None)[b];
                // (the entry itself is passed by every thread)
                let post_dominates = b == 0 || {
                    let without = reach(0, Some(b));
                    !ends.iter().any(|&e| e != b && (e == 0 || without[e]))
                };
                !on_cycle && post_dominates
            })
            .collect(),
    )
}

/// Every per-lane branch (by its block) with its region: the blocks reachable from it that do
/// not post-dominate it, which only some lanes run. Not the branches the wave takes together
/// ([`Structured::wide`]), nor those on scalar conditions. None with an indirect exit.
pub(in crate::emit) fn lane_regions(st: &Structured) -> Option<Vec<(usize, Vec<bool>)>> {
    control_regions(st, true)
}

/// [`lane_regions`]; with `group`, the wave-wide branches too ([`all_lane_blocks_of`]).
/// A branch that closes a loop (the code leads back to it) is in its own region: a lane
/// that left the loop does not run it again.
fn lane_regions_of(st: &Structured, group: bool) -> Option<Vec<(usize, Vec<bool>)>> {
    control_regions(st, !group)
}

/// Blocks every thread of the group reaches: not inside any branch, wave-wide ones included.
/// A wave-wide branch is uniform for one console wave and not for the other wave of a group.
pub(super) fn every_thread_blocks(st: &Structured) -> Option<Vec<bool>> {
    let n = st.exits.len();
    let mut all = vec![true; n];
    for (_, region) in control_regions(st, false)? {
        for b in (0..n).filter(|&b| region[b]) {
            all[b] = false;
        }
    }
    Some(all)
}

/// Per-lane branch regions. `skip_wide` leaves out branches the wave takes together.
/// A branch that closes a loop (the code leads back to it) is in its own region: a lane
/// that left the loop does not run it again.
fn control_regions(st: &Structured, skip_wide: bool) -> Option<Vec<(usize, Vec<bool>)>> {
    let n = st.exits.len();
    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (b, e) in st.exits.iter().enumerate() {
        match *e {
            LaneExit::Jump(t) => succ[b].push(t),
            LaneExit::Branch { taken, not_taken, .. } => {
                succ[b].push(taken);
                succ[b].push(not_taken);
            }
            LaneExit::End => {}
            LaneExit::Indirect => return None,
        }
    }
    // post-dominators (bitsets; a virtual exit after every End)
    let words = n.div_ceil(64);
    let full = vec![u64::MAX; words];
    let mut pdom: Vec<Vec<u64>> = (0..n).map(|b| if succ[b].is_empty() { let mut v = vec![0; words]; v[b / 64] |= 1 << (b % 64); v } else { full.clone() }).collect();
    let mut changed = true;
    while changed {
        changed = false;
        for b in (0..n).rev() {
            if succ[b].is_empty() {
                continue;
            }
            let mut v = full.clone();
            for &t in &succ[b] {
                for w in 0..words {
                    v[w] &= pdom[t][w];
                }
            }
            v[b / 64] |= 1 << (b % 64);
            if v != pdom[b] {
                pdom[b] = v;
                changed = true;
            }
        }
    }
    let mut regions = Vec::new();
    for (d, e) in st.exits.iter().enumerate() {
        let LaneExit::Branch { when, .. } = *e else { continue };
        // (a branch each host wave takes for itself separates the halves of a console wave)
        if st.wide.contains(&d) && !st.host_wide.contains(&d) && skip_wide
            || st.bools.support(when).iter().all(|a| matches!(a, Atom::Uniform(_)))
        {
            continue; // a wave-wide or uniform branch: all lanes go the same way
        }
        // blocks reachable from the lane branch that do not post-dominate it
        let mut seen = vec![false; n];
        let mut stack: Vec<usize> = succ[d].clone();
        while let Some(b) = stack.pop() {
            if seen[b] || pdom[d][b / 64] >> (b % 64) & 1 == 1 && b != d {
                continue;
            }
            seen[b] = true;
            stack.extend(succ[b].iter().copied());
        }
        regions.push((d, seen));
    }
    Some(regions)
}

/// The per-lane branches (by block) whose regions hold a block of `needs` (blocks where two
/// host waves must meet, [`take_needs`]): the ones to take wave-wide
/// ([`crate::structure::structure_wide`]) so that every lane runs those blocks. None if one
/// of them is a branch whose wave-wide meaning is not known ([`Structured::wave_any`]).
pub(in crate::emit) fn branches_around(st: &Structured, needs: &[usize]) -> Option<Vec<usize>> {
    let mut out = Vec::new();
    for (d, region) in lane_regions(st)? {
        if needs.iter().any(|&b| region.get(b).copied().unwrap_or(false)) {
            st.wave_any.get(d).copied().flatten()?;
            out.push(d);
        }
    }
    Some(out)
}

/// The per-lane branches (by block) that close a loop or leave one, whose wave-wide meaning
/// is known ([`Structured::wave_any`]): the ones a host wave takes together
/// ([`crate::structure::structure_wide_host`]) so that its lanes stay one wave behind the
/// loop. Not the branches the wave takes together already, nor those on scalar conditions.
pub(in crate::emit) fn loop_branches(p: &Program, st: &Structured) -> HashSet<usize> {
    let n = p.blocks.len();
    let mut rpo = vec![usize::MAX; n];
    for (i, b) in crate::ir::reverse_postorder(&p.blocks).into_iter().enumerate() {
        rpo[b] = i;
    }
    let succ = |b: usize| -> Vec<usize> {
        match p.blocks[b].exit {
            Exit::Jump(t) => vec![t],
            Exit::Branch { taken, not_taken } => vec![taken, not_taken],
            _ => Vec::new(),
        }
    };
    let mut out = HashSet::new();
    for latch in (0..n).filter(|&b| rpo[b] != usize::MAX) {
        for head in succ(latch).into_iter().filter(|&h| rpo[h] <= rpo[latch]) {
            // the loop's blocks: the head, and what reaches the latch without passing it
            let mut body = vec![false; n];
            body[head] = true;
            let mut stack = vec![latch];
            while let Some(b) = stack.pop() {
                if body[b] {
                    continue;
                }
                body[b] = true;
                stack.extend(p.blocks[b].preds.iter().copied().filter(|&q| rpo[q] != usize::MAX));
            }
            for b in (0..n).filter(|&b| body[b]) {
                let LaneExit::Branch { when, taken, not_taken } = st.exits[b] else { continue };
                let leaves = !body[taken] || !body[not_taken] || b == latch;
                let per_lane = !st.wide.contains(&b)
                    && !st.bools.support(when).iter().all(|a| matches!(a, Atom::Uniform(_)));
                if leaves && per_lane && st.wave_any.get(b).copied().flatten().is_some() {
                    out.insert(b);
                }
            }
        }
    }
    out
}

/// Whether accesses outside a program's own shared memory are done as the console does them
/// (reads give 0, writes are dropped; `VICTORY_LDS_BOUNDS=0`: taken as inside, as before).
pub(super) fn lds_bounds() -> bool {
    !std::env::var("VICTORY_LDS_BOUNDS").is_ok_and(|v| v.trim() == "0")
        && !lds_bounds_exempt()
}

/// Mesh programs take every LDS dword as inside with `VICTORY_LDS_MESH_FREE=1`. The console gives
/// the group more than its header's size (the vertex and primitive rings come after it), so the
/// outputs they pass through there read 0 under the bounds and peds stand in their bind pose.
pub(super) fn lds_mesh_free() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_LDS_MESH_FREE").is_some_and(|v| v == "1"))
}

/// Programs the bounds above are not applied to (`VICTORY_LDS_BOUNDS_EXEMPT=<16 hex digits>[,..]`,
/// the BLAKE3 of the title's container as run logs name shaders, matched whole and not as a prefix:
/// any other entry is ignored, with a warning; `all`: every program, for finding
/// the ones missing below, at about half the frame rate; `0` or empty: none; unset: the face
/// programs below). The face network's operations (`compute_graph_ops`: the matrix
/// products, dot products and reductions) and the two programs that rebuild the face's normals
/// from its blend shapes use shared memory past the size their headers give; held to that size,
/// their results were zeros and cutscene faces were not drawn but for the eyes and teeth (Series X,
/// 1.0.2.1, the interview and the store flashback). Every other program keeps the bounds:
/// without them anywhere, the submitting thread waited 71 ms a frame for the card (median, RTX
/// 5080; about 1 ms with them) and the frame rate halved.
const FACE_PROGRAMS: [&str; 25] = [
    "38a65783327c30b6", "60c4f9d76c3aed89", "3eed5349508763fb", "25c0eac2493ca478",
    "f8425d3c03df62a0", "44679bc29abcf17a", "d603b4c3b6505026", "3931481a3e2ff49f",
    "7031554d409c394f", "e72489e94f2e167a", "e52a6557e730c889", "c41ee78453b1eed8",
    "fcbb2e25040a325b", "24a83bd1f400880f", "6b1ec09dad51d662", "95efe597345a9e17",
    "e45172602f6280b6", "0709e8356abd9082", "e4576c6eca0f8ce3", "6831220e1ed5878f",
    "433e7b2c5496ceea", "7de0f9db96ddd295", "3d65925d7cd4a39a", "7ae4af7c4309b836",
    "e4a7e088c7780ce8",
];

thread_local! {
    /// The 16 hex digits of the container being translated on this thread ([`with_program`]).
    static PROGRAM: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    /// LDS accesses of that container held to its header's size ([`lds_clamped`]).
    pub(super) static CLAMPED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// Whether those accesses were in a mesh program ([`lds_clamped_mesh`]).
    pub(super) static CLAMPED_MESH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// How many LDS accesses of the program being translated on this thread ([`with_program`]) were
/// held to the size its header gives, so far.
pub fn lds_clamped() -> u32 {
    CLAMPED.get()
}

/// Whether the program counted by [`lds_clamped`] is a mesh program.
pub fn lds_clamped_mesh() -> bool {
    CLAMPED_MESH.get()
}

/// Runs `f` (a translation) with `hash` (16 hex digits of the container's BLAKE3) as the program
/// being translated, for the settings that name programs ([`lds_bounds_exempt`]). What was on the
/// thread before (the outer program of a nested call, or none) is put back when `f` returns or
/// unwinds, so a panicking translation leaves no stale hash on a reused worker thread.
pub fn with_program<T>(hash: &str, f: impl FnOnce() -> T) -> T {
    /// The thread's program and its counts from before [`with_program`], put back on drop.
    struct Restore {
        program: String,
        clamped: u32,
        mesh: bool,
    }
    impl Drop for Restore {
        fn drop(&mut self) {
            PROGRAM.with_borrow_mut(|p| p.clone_from(&self.program));
            CLAMPED.set(self.clamped);
            CLAMPED_MESH.set(self.mesh);
        }
    }
    // (Cloning the outer program allocates only when there is one: a nested call.)
    let _restore = Restore {
        program: PROGRAM.with_borrow_mut(|p| {
            let outer = p.clone();
            hash.clone_into(p);
            outer
        }),
        clamped: CLAMPED.replace(0),
        mesh: CLAMPED_MESH.replace(false),
    };
    f()
}

/// The program [`with_program`] set on this thread (empty outside it).
#[cfg(test)]
fn current_program() -> String {
    PROGRAM.with_borrow(String::clone)
}

/// The reflections' programs (`sr_tracing:CS_RayPrePass_Opaque_SSR`, `sr_denoising:CS_TemporalResolve*`):
/// in the wave-wide form they wrote garbage colour into every glossy surface (green floors, glitter in
/// windows, 2026-11-28); left without it, as before that form, reflections are right.
const WIDE_SKIP_DEFAULT: [&str; 20] = [
    "068786c4b7e04851", "0ffd3b911e35e7d0", "1069ceb574bc92ca", "34992f2b65a789a5", "3c9d23fa83d63d43",
    "4031c6c05fa7ec48", "441c0b3940ddfa2d", "6547aeeef562cc81", "7168dd781ca7efb9", "71883e40620a567a",
    "780546beec578f2c", "81c535cf85fd9fd5", "cdaa46da629ca631",
    // The indirect light's screen probes.
    "0f9382de73901605", "5964b734c70b91eb", "be1e7049f0bd75d0", "c44697c4f620d86e", "ca91c1392fd098a4",
    "d5f6125b52723fc9", "f76abe011ea678b3",
];

/// Whether the program being translated ([`with_program`]) is one of
/// `VICTORY_WAVE_WIDE_FALLBACK_SKIP=<hash prefix>,...` (or `+`): no wave-wide last resort for it.
/// Unset: [`WIDE_SKIP_DEFAULT`]; empty: none.
pub(in crate::emit) fn wide_fallback_skipped() -> bool {
    static LIST: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    let list = LIST.get_or_init(|| match std::env::var("VICTORY_WAVE_WIDE_FALLBACK_SKIP") {
        Err(_) => WIDE_SKIP_DEFAULT.iter().map(|h| (*h).to_owned()).collect(),
        Ok(v) => v
            .split([',', '+'])
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect(),
    });
    !list.is_empty() && PROGRAM.with(|p| {
        let p = p.borrow();
        !p.is_empty() && list.iter().any(|h| p.starts_with(h.as_str()))
    })
}

/// The programs given the LDS last resort (`lds::with_last_resort`) when the analysis refuses
/// them on a 32-lane host. By default only the ray-tracing structure builder's one refused
/// program: its 53 stages run all or none, so without it ray tracing stays off. Brought back
/// for every refused program (`VICTORY_LDS_LAST_RESORT=1`) they cost 3.6 fps and left garbage
/// in window reflections (play session 2026-11-28). A list of hashes picks others; `0`: none.
const LAST_RESORT_DEFAULT: [&str; 1] = ["e63d22c4def9ba6a"];

pub(in crate::emit) fn last_resort_wanted() -> bool {
    // `None`: every refused program.
    static LIST: std::sync::OnceLock<Option<Vec<String>>> = std::sync::OnceLock::new();
    let list = LIST.get_or_init(|| match std::env::var("VICTORY_LDS_LAST_RESORT") {
        Err(_) => Some(LAST_RESORT_DEFAULT.iter().map(|h| (*h).to_owned()).collect()),
        Ok(v) if v.trim() == "1" => None,
        Ok(v) => Some(
            v.split([',', '+'])
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty() && h != "0")
                .collect(),
        ),
    });
    match list {
        None => true,
        Some(list) => {
            !list.is_empty()
                && PROGRAM.with(|p| {
                    let p = p.borrow();
                    !p.is_empty() && list.iter().any(|h| p.starts_with(h.as_str()))
                })
        }
    }
}


fn lds_bounds_exempt() -> bool {
    static LIST: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    let list = LIST.get_or_init(|| {
        let value = std::env::var("VICTORY_LDS_BOUNDS_EXEMPT").ok();
        let (list, ignored) = exempt_list(value.as_deref());
        if !ignored.is_empty() {
            eprintln!(
                "VICTORY_LDS_BOUNDS_EXEMPT: ignored {ignored:?} (each entry is a program's 16 hex \
                 digits, `all` or `0`)"
            );
        }
        list
    });
    PROGRAM.with_borrow(|p| exempt(list, p))
}

/// The programs `VICTORY_LDS_BOUNDS_EXEMPT` names (`None`: unset, the face programs), in lower
/// case, and the entries left out. An entry is a whole program hash (16 hex digits), `all`, or
/// `0` (none); anything else is left out, so a short value cannot exempt every program whose
/// hash starts with it.
fn exempt_list(value: Option<&str>) -> (Vec<String>, Vec<String>) {
    let Some(value) = value else {
        return (FACE_PROGRAMS.map(String::from).into(), Vec::new());
    };
    value
        .split(',')
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty() && h != "0")
        .partition(|h| h == "all" || (h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit())))
}

/// Whether `program` (16 hex digits; empty: none) is in an [`exempt_list`], hash for hash.
fn exempt(list: &[String], program: &str) -> bool {
    list.iter()
        .any(|h| h == "all" || program.eq_ignore_ascii_case(h))
}

/// Whether a refusal is of code that needs every lane of the wave where it stands (two host
/// waves meeting there), which the other forms of the program may give it.
pub(in crate::emit) fn needs_every_lane(what: &str) -> bool {
    what.ends_with("where not every lane runs") || what == MASK_ELSEWHERE
}

/// The blocks where the last lowering on this thread wanted every lane and did not have it
/// (its "... where not every lane runs" refusals), which it forgets.
pub(in crate::emit) fn take_needs() -> Vec<usize> {
    NEEDS.take()
}

/// Puts back what [`take_needs`] gave (a lowering tried in between is forgotten).
pub(in crate::emit) fn set_needs(needs: Vec<usize>) {
    NEEDS.set(needs);
}

pub(super) fn need(block: usize) {
    NEEDS.with_borrow_mut(|n| {
        if !n.contains(&block) {
            n.push(block);
        }
    });
}

/// VGPR values that are the same in every lane holding them (`all` is [`all_lane_blocks`]):
/// written by an instruction every arriving lane runs (no guard), lane by lane, from scalars,
/// constants and such values; or loaded from an address made of them. The compiler keeps
/// wave-uniform data in VGPRs and fetches it with `v_readfirstlane`.
/// shortcut: a value joined by a phi counts only where every predecessor is a block all lanes
/// run (no lane branch can have split the arriving lanes); loop-carried values never do.
/// With [`uniform_loads_on`] a buffer load's result counts too.
pub(super) fn lane_uniform(
    p: &Program,
    st: &Structured,
    all: &[bool],
    ordered_lds: bool,
    unstable: &HashSet<(usize, usize)>,
) -> HashSet<Value> {
    let is_mask = |v: Value| st.masks.contains_key(&v) || st.highs.contains_key(&v);
    let mut same: HashSet<Value> = HashSet::new();
    let loads = uniform_loads_on();
    let writes = |inst: &Inst| {
        matches!(inst.fields, Fields::Buffer { .. } | Fields::Image { .. } | Fields::Flat { .. })
            && (inst.name().contains("store") || inst.name().contains("atomic"))
    };
    // other waves of the dispatch write too, between the two halves' loads: a load counts only
    // from a table slot no write of the program takes its descriptor from
    let mut defs: HashMap<Value, (&Inst, i32)> = HashMap::new();
    for block in &p.blocks {
        for inst in &block.insts {
            for (k, w) in inst.writes.iter().enumerate() {
                defs.insert(w.1, (inst, 4 * k as i32));
            }
        }
    }
    let slot = |inst: &Inst, rsrc: &Operand| {
        let Operand::Scalar { code, .. } = *rsrc else { return None };
        let &(def, at) = defs.get(&inst.read(Reg::S(code))?)?;
        let Fields::Smem { base: Operand::Scalar { code: base, .. }, offset, soffset, .. } = def.fields else {
            return None;
        };
        if !def.name().starts_with("s_load") && !def.name().starts_with("s_buffer_load") {
            return None;
        }
        let soffset = match soffset {
            Operand::Scalar { code, .. } if code != NULL => def.read(Reg::S(code)),
            _ => None,
        };
        Some((def.read(Reg::S(base)), def.read(Reg::S(base + 1)), offset + at, soffset))
    };
    let mut slots = Vec::new();
    let mut blind = false;
    for inst in p.blocks.iter().flat_map(|b| &b.insts).filter(|inst| loads && writes(inst)) {
        match &inst.fields {
            Fields::Buffer { rsrc, .. } | Fields::Image { rsrc, .. } => match slot(inst, rsrc) {
                Some(s) => slots.push(s),
                None => blind = true,
            },
            _ => blind = true,
        }
    }
    // per block: a memory write of the program may have run by its end (loops come round)
    let mut wrote = vec![false; p.blocks.len()];
    let order = crate::ir::reverse_postorder(&p.blocks);
    if loads {
        loop {
            let mut more = false;
            for &b in &order {
                let w = p.blocks[b].preds.iter().any(|&q| wrote[q]) || p.blocks[b].insts.iter().any(writes);
                if w && !wrote[b] {
                    wrote[b] = true;
                    more = true;
                }
            }
            if !more {
                break;
            }
        }
    }
    for b in order {
        let block = &p.blocks[b];
        let whole = block.preds.iter().all(|&q| all.get(q).copied().unwrap_or(false));
        let mut dirty = block.preds.iter().any(|&q| wrote[q]);
        for phi in &block.phis {
            if matches!(phi.reg, Reg::V(_)) && whole && phi.args.iter().all(|a| same.contains(a)) {
                same.insert(phi.value);
            }
        }
        for (i, inst) in block.insts.iter().enumerate() {
            let name = inst.name();
            let wrote_before = dirty;
            dirty |= writes(inst);
            if st.guards[b][i].is_some() {
                continue; // lanes outside EXEC keep another value
            }
            let alike = match &inst.fields {
                Fields::Valu(v)
                    if v.dpp.is_none()
                        && v.sdwa.is_none()
                        && !name.starts_with("v_mbcnt")
                        && !name.starts_with("v_cmpx")
                        && !name.starts_with("v_div_fmas")
                        && !name.contains("lane") =>
                {
                    v.src.iter().all(|op| match *op {
                        Operand::Vector { reg, dwords } => {
                            // every dword of the operand the instruction reads (not the old value
                            // of a higher-numbered destination register that IR keeps for guards).
                            // A relative move reads the register `M0` past this one, and a
                            // swap or a relative store keeps or moves old values: for those
                            // every register read from this one on counts, as before.
                            let whole = name.starts_with("v_movrel") || name.starts_with("v_swap");
                            let end = reg.saturating_add(u16::from(dwords));
                            let read: Vec<Value> = inst
                                .reads
                                .iter()
                                .filter(|r| matches!(r.0, Reg::V(x) if x >= reg && (whole || x < end)))
                                .map(|r| r.1)
                                .collect();
                            !read.is_empty() && read.iter().all(|x| same.contains(x))
                        }
                        // a scalar is one value; a lane mask is not, unless a compare of such values made it
                        Operand::Scalar { code, dwords } if code != NULL => {
                            (code..code.saturating_add(dwords)).all(|c| {
                                inst.read(Reg::S(c)).is_none_or(|x| !is_mask(x) || same.contains(&x))
                            })
                        }
                        // these depend on execution (EXECZ, VCCZ, SCC, the LDS
                        // direct) or an attribute: not one value per wave
                        Operand::Const(251..=254) | Operand::Attr { .. } => false,
                        _ => true,
                    })
                }
                Fields::Ds {
                    addr: Some(Operand::Vector { reg, .. }),
                    gds: false,
                    ..
                } if ordered_lds
                    && name.starts_with("ds_read")
                    && !name.contains("_d16")
                    && !name.contains("addtid")
                    && !unstable.contains(&(b, i)) =>
                {
                    // An unguarded ordered LDS read from a wave-uniform address gives the same
                    // value in every arriving lane. `_d16` forms preserve the other half of the
                    // destination register and `addtid` adds the lane index, so both are left out.
                    inst.read(Reg::V(*reg)).is_some_and(|x| same.contains(&x))
                }
                // the two host waves of a console wave load at different times: the same bytes
                // only from a slot nothing here writes, before this wave's own writes, not glc
                Fields::Buffer { addr, rsrc, soffset, offen, idxen, lds: false, tfe: false, cache, .. }
                    if loads
                        && !wrote_before
                        && !cache.glc
                        && !blind
                        && name.starts_with("buffer_load")
                        && slot(inst, rsrc).is_some_and(|s| !slots.contains(&s)) =>
                {
                    let mut ops = vec![*rsrc, *soffset];
                    if *offen || *idxen {
                        ops.push(*addr);
                    }
                    ops.iter().all(|op| match *op {
                        Operand::Vector { reg, dwords } => {
                            let end = reg.saturating_add(dwords.into());
                            let read: Vec<Value> = inst
                                .reads
                                .iter()
                                .filter(|r| matches!(r.0, Reg::V(x) if x >= reg && x < end))
                                .map(|r| r.1)
                                .collect();
                            !read.is_empty() && read.iter().all(|x| same.contains(x))
                        }
                        Operand::Scalar { code, dwords } if code != NULL => {
                            (code..code.saturating_add(dwords)).all(|c| {
                                inst.read(Reg::S(c)).is_none_or(|x| !is_mask(x) || same.contains(&x))
                            })
                        }
                        _ => true,
                    })
                }
                _ => false,
            };
            // Implicit vector reads: a MAC's accumulator, a swap's other
            // side (`v_div_fmas`'s VCC is left out above). After coasting
            // (GPL-3.0).
            let implicit = !(name == "v_swap_b32" || name.contains("mac_"))
                || inst.reads.iter().all(|(r, x)| !matches!(r, Reg::V(_)) || same.contains(x));
            if alike && implicit {
                same.extend(inst.writes.iter().filter(|w| w.0 != Reg::Scc).map(|w| w.1));
            }
        }
    }
    same
}

/// `VICTORY_UNIFORM_LOADS=1`: [`lane_uniform`] also takes what a buffer load reads from an
/// address made of values every lane holds alike, so a `v_readfirstlane` of it needs no exchange
/// of the two host waves (an LDS store and load between two group barriers). Only where every
/// write of the program takes its descriptor from a known table slot, none the load's: two slots
/// holding one buffer would let another wave's write land between the halves. Off by default
/// until a game run has tried it.
fn uniform_loads_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_UNIFORM_LOADS").is_some_and(|v| v == "1"))
}

/// What a register value holds, for [`wave_local`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wave {
    /// Nothing that depends on how the threads are divided into waves.
    Plain,
    /// The number of the wave's first lane in a mask (`s_ff1`).
    First,
    /// A reduction over the wave's lanes: a count, a sum, a minimum...
    Total(crate::emit::wave::Op),
    /// A count or sum over the lanes below this one.
    Prefix,
    /// Derived from what a first-lane atomic returned: the slots the wave reserved.
    Base,
    /// A mix the idiom does not make.
    Mixed,
}

/// Whether a console wave64 program may run with each host wave as a wave of its own
/// ([`with_local_waves`]): its wave-wide values are used only as the allocation idiom uses
/// them, which does not care how the threads are divided into waves. A first-lane number only
/// picks the first lane; a count or sum only goes into that lane's atomic on a shared counter;
/// a prefix only goes onto the base that atomic returned; the first lane does nothing else.
/// Anything else done with them takes one wave to be the whole thread group (a tile's result,
/// say) and is refused, with the offset and what was found.
/// Lane masks read as numbers by other instructions and lane reads outside whole-wave sections
/// are stopped by the lowering itself.
// shortcut: `v_readfirstlane` of a value that differs between lanes is taken as it is (this
// host wave's first lane), and a guarded write of a plain value over a wave-dependent one is
// the only mix of old and new lanes that is looked at.
pub(in crate::emit) fn wave_local(p: &Program, st: &Structured) -> Result<(), (usize, &'static str)> {
    use crate::emit::wave::{Op, Shape};
    const FIRST: Why = "a wave's first-lane number used as data";
    const TOTAL: Why = "a count or sum over the wave used as data";
    const PREFIX: Why = "a count or sum over the lanes below used without a reserved base";
    const MIXED: Why = "a value that depends on the wave on some paths only";
    const EFFECT: Why = "a write by the wave's first lane other than its reservation";
    fn of(kind: &HashMap<Value, Wave>, v: Option<Value>) -> Wave {
        v.and_then(|v| kind.get(&v).copied()).unwrap_or(Wave::Plain)
    }
    fn put(kind: &mut HashMap<Value, Wave>, v: Value, k: Wave) {
        if k == Wave::Plain {
            kind.remove(&v);
        } else {
            kind.insert(v, k);
        }
    }
    let wild = |k: Wave| !matches!(k, Wave::Plain | Wave::Base);
    let why = |k: Wave| match k {
        Wave::First => FIRST,
        Wave::Total(_) => TOTAL,
        Wave::Prefix => PREFIX,
        _ => MIXED,
    };
    // a mask (by its low dword) under which only a wave's first lane runs
    let first_mask = |firsts: &HashSet<Value>, m: Option<Value>| {
        m.and_then(|m| st.masks.get(&m)).is_some_and(|&b| {
            st.bools
                .support(b)
                .iter()
                .any(|a| matches!(a, Atom::Lane(v) if firsts.contains(v)))
        })
    };
    // One instruction outside a section: the kind of what it writes, and whether it is a
    // first lane's reservation.
    let step = |inst: &Inst, kind: &HashMap<Value, Wave>, firsts: &mut HashSet<Value>| -> Result<(Wave, bool), Why> {
        let name = inst.name();
        let val = |op: &Operand| match *op {
            Operand::Vector { reg, .. } => inst.read(Reg::V(reg)),
            Operand::Scalar { code, .. } if code != NULL => inst.read(Reg::S(code)),
            _ => None,
        };
        let ops: Vec<Operand> = match &inst.fields {
            Fields::Valu(v) => v.src.clone(),
            Fields::Sop { dst, src, .. } => {
                let mut o = src.clone();
                if matches!(name, "s_addk_i32" | "s_mulk_i32") {
                    o.extend(dst.iter().copied());
                }
                o
            }
            Fields::Buffer { data, .. } if name.contains("_atomic_") || name.contains("_store_") => {
                data.iter().copied().collect()
            }
            _ => Vec::new(),
        };
        let kinds: Vec<Wave> = ops.iter().map(|o| of(kind, val(o))).collect();
        // Everything else it reads (addresses, descriptors, SCC, the high dwords of wide
        // operands) must not depend on the wave. Not EXEC, and not the old value of a VGPR it
        // writes, which only the lanes outside EXEC keep.
        let named: Vec<Value> = ops.iter().filter_map(&val).collect();
        for &(r, v) in &inst.reads {
            let kept = matches!(r, Reg::V(_)) && inst.writes.iter().any(|w| w.0 == r);
            if matches!(r, Reg::S(c) if c == EXEC || c == EXEC + 1) || kept || named.contains(&v) {
                continue;
            }
            let k = of(kind, Some(v));
            if wild(k) {
                return Err(why(k));
            }
        }
        let w = kinds.iter().copied().find(|&k| wild(k)).unwrap_or(Wave::Mixed);
        let sum = |k: Wave| k == Wave::Total(Op::AddU);
        let is_mask = |o: &Operand| {
            val(o).is_some_and(|v| st.masks.contains_key(&v) || st.highs.contains_key(&v))
        };
        let mut reserved = false;
        let out = match (name, &kinds[..]) {
            ("s_ff1_i32_b64" | "s_ff1_i32_b32", _) if ops.first().is_some_and(is_mask) => Wave::First,
            ("s_bcnt1_i32_b64" | "s_bcnt1_i32_b32", _) if ops.first().is_some_and(is_mask) => {
                Wave::Total(Op::AddU)
            }
            // bits of a mask below the lane; with -1 for the mask, the lane's number
            ("v_mbcnt_lo_u32_b32" | "v_mbcnt_hi_u32_b32", [_, b]) => {
                match (matches!(ops[0], Operand::Scalar { .. }), *b) {
                    (_, Wave::Prefix) | (true, Wave::Plain | Wave::Base) => Wave::Prefix,
                    (false, Wave::Plain | Wave::Base) => Wave::Plain,
                    (_, k) => return Err(why(k)),
                }
            }
            // nothing wave-dependent goes in; what derives from a reserved base stays marked
            _ if !kinds.iter().any(|&k| wild(k)) => {
                let derives = matches!(inst.fields, Fields::Valu(_) | Fields::Sop { .. });
                if derives && kinds.contains(&Wave::Base) { Wave::Base } else { Wave::Plain }
            }
            ("v_mov_b32" | "s_mov_b32", [k]) => *k,
            ("v_cmp_eq_i32" | "v_cmp_eq_u32" | "v_cmpx_eq_i32" | "v_cmpx_eq_u32", [a, b]) => {
                // the lane whose own number is the first lane's
                let lane = match (*a, *b) {
                    (Wave::First, k) if !wild(k) => &ops[1],
                    (k, Wave::First) if !wild(k) => &ops[0],
                    _ => return Err(why(w)),
                };
                if !matches!(lane, Operand::Vector { .. }) {
                    return Err(FIRST);
                }
                let mask = match &inst.fields {
                    _ if name.starts_with("v_cmpx") => inst.write(Reg::S(EXEC)),
                    Fields::Valu(v) => match v.dst {
                        Some(Operand::Scalar { code, .. }) => inst.write(Reg::S(code)),
                        _ => None,
                    },
                    _ => None,
                };
                firsts.extend(mask);
                Wave::Plain
            }
            ("v_add_nc_u32" | "s_add_i32", [a, b]) => match (*a, *b) {
                (Wave::Prefix, Wave::Base) | (Wave::Base, Wave::Prefix) => Wave::Base,
                (Wave::Prefix, Wave::Plain | Wave::Prefix) | (Wave::Plain, Wave::Prefix) => Wave::Prefix,
                (x, y) if sum(x) && sum(y) => x,
                _ => return Err(why(w)),
            },
            ("v_sub_nc_u32" | "s_sub_i32", [a, b]) => match (*a, *b) {
                (Wave::Base, Wave::Prefix) => Wave::Base,
                (Wave::Prefix, Wave::Plain) => Wave::Prefix,
                (Wave::Plain, y) if sum(y) && matches!(ops[0], Operand::Const(128)) => y,
                _ => return Err(why(w)),
            },
            ("s_mul_i32" | "v_mul_lo_u32" | "v_mul_u32_u24", [a, b]) => match (*a, *b) {
                (x, Wave::Plain) | (Wave::Plain, x) if sum(x) || x == Wave::Prefix => x,
                _ => return Err(why(w)),
            },
            ("s_lshl_b32", [x, Wave::Plain]) | ("v_lshlrev_b32", [Wave::Plain, x])
                if sum(*x) || *x == Wave::Prefix =>
            {
                *x
            }
            ("v_lshl_add_u32", [Wave::Prefix, Wave::Plain, c]) if !wild(*c) => {
                if *c == Wave::Base { Wave::Base } else { Wave::Prefix }
            }
            // the reservation: the first lane adds its wave's total to a shared counter
            (_, [Wave::Total(op)]) if name.contains("_atomic_") => {
                let want = match op {
                    Op::AddU => "buffer_atomic_add",
                    Op::MinU => "buffer_atomic_umin",
                    Op::MaxU => "buffer_atomic_umax",
                    Op::MinI => "buffer_atomic_smin",
                    Op::MaxI => "buffer_atomic_smax",
                    Op::Or => "buffer_atomic_or",
                    Op::And => "buffer_atomic_and",
                    Op::Xor => "buffer_atomic_xor",
                    _ => "",
                };
                if name != want || !first_mask(firsts, inst.read(Reg::S(EXEC))) {
                    return Err(TOTAL);
                }
                reserved = true;
                Wave::Base
            }
            _ => return Err(why(w)),
        };
        Ok((out, reserved))
    };
    let sections: Vec<_> = (0..p.blocks.len()).map(|b| crate::emit::wave::sections(p, b)).collect();
    let order = crate::ir::reverse_postorder(&p.blocks);
    let pass = |kind: &mut HashMap<Value, Wave>, firsts: &mut HashSet<Value>, check: bool| -> Result<(), (usize, Why)> {
        for &b in &order {
            let block = &p.blocks[b];
            for phi in &block.phis {
                let mut k = Wave::Plain;
                for (n, &a) in phi.args.iter().enumerate() {
                    let x = of(kind, Some(a));
                    k = match (k, x) {
                        _ if n == 0 => x,
                        (k, x) if k == x => k,
                        (Wave::Plain, m @ (Wave::Base | Wave::Prefix))
                        | (m @ (Wave::Base | Wave::Prefix), Wave::Plain) => m,
                        _ => Wave::Mixed,
                    };
                }
                put(kind, phi.value, k);
            }
            for (i, inst) in block.insts.iter().enumerate() {
                // inside a whole-wave section: what the simulation found each value to be
                if let Some((_, sec)) = sections[b].iter().find(|(s, sec)| i > **s && i < sec.end) {
                    for &(_, w) in &inst.writes {
                        let k = match sec.shapes.get(&w) {
                            None => Wave::Mixed,
                            Some(&Shape::K(_)) => Wave::Plain,
                            Some(&Shape::Value(v)) => of(kind, Some(v)),
                            Some(&Shape::Masked(src, _, _)) => of(kind, Some(src)),
                            Some(&Shape::Active(op, src, mask, _)) => match of(kind, Some(src)) {
                                Wave::Plain | Wave::Base => Wave::Total(op),
                                // the first lane's own sum of a total is that total
                                Wave::Total(o) if o == op && first_mask(firsts, Some(mask)) => Wave::Total(op),
                                _ => Wave::Mixed,
                            },
                            Some(&Shape::Prefix(Op::AddU, src, mask, _, _)) => match of(kind, Some(src)) {
                                Wave::Plain | Wave::Base => Wave::Prefix,
                                Wave::Total(Op::AddU) if first_mask(firsts, Some(mask)) => Wave::Prefix,
                                _ => Wave::Mixed,
                            },
                            Some(_) => Wave::Mixed,
                        };
                        put(kind, w, k);
                    }
                    continue;
                }
                let name = inst.name();
                if name.starts_with("s_cbranch") {
                    continue; // with the block's exit, below
                }
                let (k, reserved) = match step(inst, kind, firsts) {
                    Ok(r) => r,
                    Err(why) if check => return Err((inst.machine.offset, why)),
                    Err(_) => (Wave::Mixed, false),
                };
                if check && has_memory_or_export_side_effect(inst) && !reserved && first_mask(firsts, inst.read(Reg::S(EXEC))) {
                    return Err((inst.machine.offset, EFFECT));
                }
                let guarded = st.guards[b][i].is_some();
                for &(r, w) in &inst.writes {
                    let mut kw = match r {
                        // "some lane is counted" keeps the count's kind; any other SCC is one bit of data
                        Reg::Scc if !name.starts_with("s_bcnt1") => {
                            if wild(k) { Wave::Mixed } else { Wave::Plain }
                        }
                        _ => k,
                    };
                    // a guarded write leaves the old value in the lanes outside EXEC
                    if guarded
                        && matches!(r, Reg::V(_))
                        && kw == Wave::Plain
                        && matches!(of(kind, inst.read(r)), Wave::First | Wave::Total(_) | Wave::Prefix)
                    {
                        kw = Wave::Mixed;
                    }
                    put(kind, w, kw);
                }
            }
            // a branch on "some lane is counted": fine where the structure made it the lane's
            // own bit (the mask is EXEC under a scalar condition)
            if check
                && let Some(last) = block.insts.last()
                && last.name().starts_with("s_cbranch_scc")
                && let Some(scc) = last.read(Reg::Scc)
                && wild(of(kind, Some(scc)))
            {
                let own = matches!(st.exits[b], LaneExit::Branch { when, .. }
                    if !st.bools.support(when).iter().any(|a| matches!(a, Atom::Uniform(v) if *v == scc)));
                if !own {
                    return Err((last.machine.offset, TOTAL));
                }
            }
        }
        Ok(())
    };
    let mut kind: HashMap<Value, Wave> = HashMap::new();
    let mut firsts: HashSet<Value> = HashSet::new();
    // to a fixpoint (values carried around loops), then once more to say what is wrong
    let mut settled = false;
    for _ in 0..16 {
        let before = (kind.clone(), firsts.len());
        pass(&mut kind, &mut firsts, false)?;
        if (&before.0, before.1) == (&kind, firsts.len()) {
            settled = true;
            break;
        }
    }
    if !settled {
        return Err((0, MIXED));
    }
    pass(&mut kind, &mut firsts, true)
}

/// The mode of a group barrier the translation adds (host waves meeting):
/// a wait for the group with a shared-memory fence; the fence alone with
/// `VICTORY_GROUP_SYNC=0` ([`crate::emit::group_sync`]).
pub(super) fn meeting_mode() -> u32 {
    if crate::emit::group_sync() == 0 { 8 } else { 1 | 8 }
}

/// LDS accesses of a console wave run as two host waves, where some sit in blocks that only
/// some lanes run (`all` is [`all_lane_blocks`]): per IR block, whether the host waves meet (a
/// group barrier) at its start and before its exit. `None` if barriers cannot keep the
/// console's order.
///
/// The console runs the wave's lanes in step, so an LDS write is seen by every later read. Two
/// host waves keep that order if they meet between any two accesses of which one writes. A
/// barrier must be run by every thread, so it cannot stand in a lane branch's region; but
/// every way into and out of such a region passes a block all lanes run, and the waves meet
/// LDS accesses (block, instruction) whose order against the other lanes of their console wave
/// does not count, and of those the reads that may see an LDS atomic of another lane
/// ([`with_pair_meetings`] only).
#[derive(Default)]
pub(in crate::emit) struct LdsOrder {
    /// No plain write (`ds_write*`) can stand between them and another access without a group
    /// barrier (`s_barrier`) between: what they read was written before the last barrier, or
    /// is changed by atomics only, whose order among the lanes is any the console may take
    /// between its waves too (the triangle clip's relocation pass: a compare-exchange loop
    /// over the list a first pass wrote). They need no meeting of the host waves.
    pub(in crate::emit) unordered: HashSet<(usize, usize)>,
    /// Of `unordered`, the reads near an LDS atomic: the two halves of a console wave may see
    /// different values there ([`lane_uniform`] does not take them as alike).
    pub(in crate::emit) unstable: HashSet<(usize, usize)>,
    /// LDS atomics in a loop that no plain LDS write or read leads into or stands in: they get
    /// no meeting of the host waves ([`loop_atomics_on`]), with or without
    /// [`with_pair_meetings`].
    ///
    /// A meeting is a group barrier, and the host waves take a loop each on its own
    /// (`crate::structure::structure_wide_host`, or lane by lane): one that makes fewer rounds
    /// stands at the barrier behind the loop while the others stand at the one inside it, the
    /// host lets them all go on, and the first reads what the others have not written yet.
    /// Seen in `CS_SortRayTiles` (the cloud pass, 256 threads, the game, build 1.0.2.1; captures
    /// cloud3 and cloud4, RTX 4070 SUPER): its counting and its scattering loop take 15
    /// entries a thread, the last threads none; the host waves of those read the bins' counts
    /// while the others still counted, the places they worked out overlapped, and of the 1,068
    /// tiles of the sorted class 971 were left (644: 605), the others written over or never
    /// moved. A tile that is not in the list gets no ray: a square of clear sky in a cloud,
    /// 8 by 4 of the clouds' pixels, until a later frame traces it (seen for a second or two
    /// after a cut, when no earlier frame's cloud stands in).
    ///
    /// Without the meeting the atomic's order against the accesses around the loop is kept by
    /// their own meetings and the title's barriers: what comes before the loop is asked for
    /// here (nothing but atomics, back to a barrier), and what comes behind it meets first,
    /// which every thread does only once its loop is done.
    pub(in crate::emit) looped: HashSet<(usize, usize)>,
}

/// [`LdsOrder`] of `p`: the program cut at its `s_barrier`s into pieces joined by the edges
/// between blocks; an access is ordered when a plain write stands in a piece it can reach or
/// be reached from (or it is a plain write that can reach itself or another access).
pub(in crate::emit) fn lds_order(p: &crate::ir::Program, st: &Structured) -> LdsOrder {
    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Read,
        Write,
        Atomic,
    }
    let n = st.exits.len().min(p.blocks.len());
    // pieces: per block, the barriers' places; piece k of block b lies after its k-th barrier
    let mut first = vec![0usize; n + 1];
    for b in 0..n {
        let barriers = p.blocks[b].insts.iter().filter(|i| i.name() == "s_barrier").count();
        first[b + 1] = first[b] + barriers + 1;
    }
    let pieces = first[n];
    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); pieces];
    let mut accesses: Vec<Vec<(usize, usize, Kind)>> = vec![Vec::new(); pieces];
    for b in 0..n {
        let mut k = first[b];
        for (i, inst) in p.blocks[b].insts.iter().enumerate() {
            let name = inst.name();
            if name == "s_barrier" {
                k += 1;
                continue;
            }
            if !matches!(inst.fields, Fields::Ds { gds: false, .. }) || name.starts_with("ds_swizzle") || name.contains("permute") {
                continue;
            }
            let kind = if name.starts_with("ds_read") {
                Kind::Read
            } else if name.starts_with("ds_write") {
                Kind::Write
            } else {
                Kind::Atomic
            };
            accesses[k].push((b, i, kind));
        }
        let last = first[b + 1] - 1;
        let to: Vec<usize> = match st.exits[b] {
            LaneExit::Jump(t) => vec![t],
            LaneExit::Branch { taken, not_taken, .. } => vec![taken, not_taken],
            LaneExit::End => Vec::new(),
            // (anywhere: every access stays ordered)
            LaneExit::Indirect => return LdsOrder::default(),
        };
        succ[last].extend(to.into_iter().filter(|&t| t < n).map(|t| first[t]));
    }
    let mut pred: Vec<Vec<usize>> = vec![Vec::new(); pieces];
    for (a, s) in succ.iter().enumerate() {
        for &t in s {
            pred[t].push(a);
        }
    }
    // the pieces reachable from each (`next`) and reaching it, itself only on a cycle
    let reach = |edges: &Vec<Vec<usize>>, from: usize| -> Vec<bool> {
        let mut seen = vec![false; pieces];
        let mut stack = edges[from].clone();
        while let Some(x) = stack.pop() {
            if !seen[x] {
                seen[x] = true;
                stack.extend(edges[x].iter().copied());
            }
        }
        seen
    };
    let mut out = LdsOrder::default();
    for k in 0..pieces {
        if accesses[k].is_empty() {
            continue;
        }
        let (fwd, bwd) = (reach(&succ, k), reach(&pred, k));
        let near: Vec<&(usize, usize, Kind)> = (0..pieces)
            .filter(|&x| x == k || fwd[x] || bwd[x])
            .flat_map(|x| accesses[x].iter())
            .collect();
        let writes = near.iter().any(|a| a.2 == Kind::Write);
        let atomics = near.iter().any(|a| a.2 == Kind::Atomic);
        // (on a cycle, and nothing but atomics in it and in what leads to it)
        if fwd[k] && (0..pieces).filter(|&x| x == k || bwd[x]).flat_map(|x| accesses[x].iter()).all(|a| a.2 == Kind::Atomic) {
            out.looped.extend(accesses[k].iter().map(|a| (a.0, a.1)));
        }
        for &(b, i, kind) in &accesses[k] {
            let ordered = match kind {
                Kind::Read | Kind::Atomic => writes,
                Kind::Write => fwd[k] || near.iter().any(|a| (a.0, a.1) != (b, i)),
            };
            if !ordered {
                out.unordered.insert((b, i));
                if kind == Kind::Read && atomics {
                    out.unstable.insert((b, i));
                }
            }
        }
    }
    out
}

/// LDS accesses of a console wave run as two host waves, where some sit in blocks that only
/// some lanes run (`all` is [`all_lane_blocks`]): per IR block, whether the host waves meet (a
/// group barrier) at its start and before its exit (`Err` with the specific [`crate::emit::lds::Refusal`]
/// if barriers cannot keep order).
/// Delegates to [`crate::emit::lds::analyze`] for hazard/disjointness/lane-privacy proof.
pub(super) fn lds_analyze(
    p: &crate::ir::Program,
    st: &Structured,
    io: &crate::io::Io,
    res: &crate::resource::Resources,
    cs: crate::native::ComputeIo,
    all: &[bool],
    unordered: &HashSet<(usize, usize)>,
) -> Result<Vec<(bool, bool)>, crate::emit::lds::Refusal> {
    crate::emit::lds::analyze(p, st, io, res, cs, all, unordered)
}

pub(in crate::emit) fn wave64_why_reasons(
    p: &crate::ir::Program,
    st: &Structured,
    group: u32,
    has_lds: bool,
    indirect_exit: bool,
    lds_refusal: Option<crate::emit::lds::Refusal>,
) -> Vec<&'static str> {
    let mut why: Vec<&'static str> = Vec::new();
    for i in p.blocks.iter().flat_map(|b| &b.insts) {
        let n = i.name();
        let r = if n.starts_with("v_mbcnt") {
            "v_mbcnt"
        } else if n == "v_readlane_b32" {
            "v_readlane"
        } else if n == "v_writelane_b32" {
            "v_writelane"
        } else if n.starts_with("ds_permute") {
            "ds_permute"
        } else if reads_mask_as_data(st, i) {
            "mask as data"
        } else {
            continue;
        };
        if !why.contains(&r) {
            why.push(r);
        }
    }
    if lane_constant_masks(st) {
        why.push("lane-constant mask");
    }
    if has_lds && group > 32 {
        why.push("LDS in a group over 32");
        if indirect_exit {
            why.push("an indirect exit");
        } else if let Some(reason) = lds_refusal {
            why.push(reason.reason());
        }
    }
    why.sort_unstable();
    why
}

pub(super) fn log_wave64_why(
    p: &crate::ir::Program,
    st: &Structured,
    group: u32,
    has_lds: bool,
    indirect_exit: bool,
    lds_refusal: Option<crate::emit::lds::Refusal>,
) {
    let why = wave64_why_reasons(p, st, group, has_lds, indirect_exit, lds_refusal);
    eprintln!("WAVE64-WHY group={group} lds={has_lds} [{}]", why.join(", "));
}

/// Masks held as numbers or constant lane sets in guards or lane branches: the lane tests its
/// own bit by its console lane.
pub(super) fn lane_constant_masks(st: &Structured) -> bool {
    let whens = st.exits.iter().filter_map(|e| match *e {
        LaneExit::Branch { when, .. } => Some(when),
        _ => None,
    });
    let mut work: Vec<Bool> = st.guards.iter().flatten().flatten().copied().chain(whens).collect();
    // Through lane-mask joins too: an edge that brings a number or a constant lane set needs
    // the lane's own bit of it.
    // shortcut: masks only selects read (`v_cndmask_b32`, carries in) are not followed; such
    // a program still stops with "a constant lane mask" or "an opaque lane mask".
    let (mut seen, mut joins) = (HashSet::new(), HashSet::new());
    while let Some(g) = work.pop() {
        if !seen.insert(g) {
            continue;
        }
        for a in st.bools.support(g) {
            match a {
                Atom::Opaque(_) | Atom::Constant(_) => return true,
                Atom::Phi(id) if joins.insert(id) => {
                    if let Some(edges) = st.phi_masks.get(&id) {
                        work.extend(edges.iter().copied());
                    }
                }
                _ => {}
            }
        }
    }
    false
}

/// Whether accumulator initialisations are also stored at the start of the program
/// ([`lds_init_hoists`]); `VICTORY_LDS_INIT_HOIST=0` turns it off.
pub(super) fn lds_init_hoist_on() -> bool {
    std::env::var_os("VICTORY_LDS_INIT_HOIST").is_none_or(|v| v != "0")
}

/// The value an LDS dword must start with for the atomic `name` to accumulate into it (`min`
/// of everything with `u32::MAX`, `max` with `0`, ...): `None` for an operation that is not
/// such an accumulation.
fn accumulator_identity(name: &str) -> Option<u32> {
    Some(match name.replace("_rtn", "").as_str() {
        "ds_min_u32" | "ds_and_b32" => u32::MAX,
        "ds_max_u32" | "ds_add_u32" | "ds_or_b32" | "ds_xor_b32" => 0,
        "ds_min_i32" => 0x7FFF_FFFF,
        "ds_max_i32" => 0x8000_0000,
        _ => return None,
    })
}

/// The LDS dwords (below `dwords`, the program's own) that the program initialises for
/// accumulation, with their starting value: a dword every write to which is a `ds_write_b32`
/// or `ds_write2_b32` of one constant at a constant address, and every atomic on which
/// accumulates with that constant as identity (at least one).
///
/// Ported from `fxceless/victory-fork` commit `a918163` (GPL-3.0): tile compute programs have
/// thread 0 store starting min/max after per-pixel early returns before every thread runs
/// `ds_min_u32`/`ds_max_u32`. When thread 0 returns early, atomics combine with uninitialised
/// LDS (causing flickering dark patches in water tiles). Hoisting those constant stores to
/// program entry behind a group barrier ensures every lane sees the identity value.
pub(in crate::emit) fn lds_init_hoists(p: &Program, dwords: u32) -> Vec<(u32, u32)> {
    let constant = |insts: &[Inst], i: usize, x: Value| -> Option<u32> {
        let d = insts[..i]
            .iter()
            .rposition(|j| j.writes.iter().any(|w| w.1 == x))?;
        let Fields::Valu(f) = &insts[d].fields else {
            return None;
        };
        let plain = insts[d].name() == "v_mov_b32"
            && f.abs == 0
            && f.neg == 0
            && !f.clamp
            && f.omod == 0
            && f.opsel == 0
            && f.sdwa.is_none()
            && f.dpp.is_none()
            && insts[d + 1..i]
                .iter()
                .all(|j| j.write(Reg::S(EXEC)).is_none() && j.write(Reg::S(EXEC + 1)).is_none());
        if !plain {
            return None;
        }
        match f.src.first()? {
            Operand::Const(c) => crate::resource::inline(*c),
            Operand::Literal(k) => Some(*k),
            _ => None,
        }
    };
    let operand = |insts: &[Inst], i: usize, o: Option<&Operand>| -> Option<u32> {
        let &Operand::Vector { reg, .. } = o? else {
            return None;
        };
        constant(insts, i, insts[i].read(Reg::V(reg))?)
    };
    let mut stores: std::collections::BTreeMap<u32, Vec<u32>> = std::collections::BTreeMap::new();
    let mut atomics: std::collections::BTreeMap<u32, Vec<u32>> = std::collections::BTreeMap::new();
    for block in &p.blocks {
        let insts = &block.insts;
        for (i, inst) in insts.iter().enumerate() {
            let Fields::Ds {
                addr,
                data,
                offset0,
                offset1,
                gds,
                ..
            } = &inst.fields
            else {
                continue;
            };
            let name = inst.name();
            if *gds
                || name.starts_with("ds_swizzle")
                || name.contains("permute")
                || name.starts_with("ds_read")
            {
                continue;
            }
            let Some(base) = operand(insts, i, addr.as_ref()) else {
                return Vec::new();
            };
            let single = u32::from(*offset0) | u32::from(*offset1) << 8;
            let dword = |bytes: u32| base.wrapping_add(bytes) / 4;
            match name {
                "ds_write_b32" | "ds_write2_b32" => {
                    let at: &[u32] = if name == "ds_write_b32" {
                        &[single]
                    } else {
                        &[u32::from(*offset0) * 4, u32::from(*offset1) * 4]
                    };
                    for (n, &bytes) in at.iter().enumerate() {
                        let Some(k) = operand(insts, i, data.get(n)) else {
                            return Vec::new();
                        };
                        stores.entry(dword(bytes)).or_default().push(k);
                    }
                }
                _ => {
                    let Some(identity) = accumulator_identity(name) else {
                        return Vec::new();
                    };
                    atomics.entry(dword(single)).or_default().push(identity);
                }
            }
        }
    }
    stores
        .into_iter()
        .filter_map(|(dword, values)| {
            let k = values[0];
            let ids = atomics.get(&dword)?;
            (dword < dwords && values.iter().all(|&v| v == k) && ids.iter().all(|&v| v == k))
                .then_some((dword, k))
        })
        .collect()
}

/// Cross-half UAV write-then-read ordering plan for a console wave64 compute program
/// (`group > 32`) that may run as two 32-lane host waves.
#[derive(Default)]
pub(super) struct UavOrder {
    /// Whether any UAV load is reachable after a UAV store/atomic (or a UAV atomic after a plain
    /// UAV store) without an intervening convergent `s_barrier`.
    pub(super) needed: bool,
    /// Convergent `(block, inst)` sites that need a group+UAV barrier (`dx.op.barrier` mode
    /// `1 | 2`) before the instruction.
    pub(super) before_inst: HashSet<(usize, usize)>,
    /// Convergent IR blocks that need a group+UAV barrier (`dx.op.barrier` mode `1 | 2`) before
    /// exiting into a non-convergent successor that can reach a UAV load or atomic.
    pub(super) before_exit: Vec<bool>,
    /// Non-convergent `(block, inst)` sites reachable from a UAV write without passing through a
    /// convergent block: emit a UAV fence only (`dx.op.barrier` mode `2`), never a group sync.
    pub(super) fence_before_inst: HashSet<(usize, usize)>,
}

fn used_kind_of<'a>(
    native: &'a crate::native::NativeProgram,
    scalar: &HashMap<crate::resource::Site, crate::resource::Address>,
    src: &crate::resource::Source,
) -> Option<&'a crate::native::UsedResource> {
    use crate::native::RootType;
    use crate::resource::Source;
    if let Source::Phi { args, .. } | Source::Select { args, .. } | Source::Lanes { args, .. } =
        src
    {
        return used_kind_of(native, scalar, args.first()?);
    }
    if let Source::LanePhi { args, .. } = src {
        return args.iter().flatten().find_map(|a| used_kind_of(native, scalar, a));
    }
    if let Source::Built { address, .. } = src {
        let rp = native.layout.get(address.param)?;
        return native
            .used
            .iter()
            .find(|u| u.root == RootType::Descriptor && u.user_data == rp.user_data);
    }
    let (Source::Loaded { load, first } | Source::Fetched { load, first }) = src else {
        return None;
    };
    let a = scalar.get(load)?;
    let rp = native.layout.get(a.param)?;
    if rp.root != RootType::Table {
        return None;
    }
    let dword = (a.offset / 4) + u32::from(*first);
    native
        .used
        .iter()
        .filter(|u| {
            u.root == RootType::Table
                && u.user_data == rp.user_data
                && u.table_offset_dwords <= dword
        })
        .max_by_key(|u| u.table_offset_dwords)
}

/// Computes minimal cross-half UAV write-then-read barrier sites for `p`.
///
/// `conv[b]` is true when every thread of the thread group is guaranteed to reach IR block `b`,
/// so a group+UAV barrier (`dx.op.barrier(1 | 2)`) there cannot deadlock.
pub(super) fn uav_order(
    p: &Program,
    st: &Structured,
    native: &crate::native::NativeProgram,
    res: &crate::resource::Resources,
    conv: &[bool],
    fence_only: &HashSet<usize>,
) -> UavOrder {
    use crate::native::{ResourceType, RootType};
    use crate::resource::{CODE, MEMORY, Role, Site};

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Op {
        Read,
        Write,
        Atomic,
        Sync,
    }

    let n = st.exits.len().min(p.blocks.len());
    if n == 0 {
        return UavOrder::default();
    }
    let scalar: HashMap<Site, crate::resource::Address> = res.scalar.iter().copied().collect();
    let descriptors: HashMap<(Site, bool), &crate::resource::Source> = res
        .descriptors
        .iter()
        .map(|d| ((d.site, d.role == Role::Sampler), &d.source))
        .collect();

    let is_uav_descriptor = |site: Site| -> bool {
        descriptors
            .get(&(site, false))
            .copied()
            .and_then(|src| used_kind_of(native, &scalar, src))
            .is_some_and(|u| u.kind == ResourceType::Uav)
    };

    let mut ops: Vec<Vec<(usize, Op)>> = vec![Vec::new(); n];
    let mut has_write = false;
    let mut has_atomic = false;
    let mut has_read = false;

    for (b, blk) in p.blocks.iter().enumerate().take(n) {
        for (i, inst) in blk.insts.iter().enumerate() {
            let name = inst.name();
            let op = match &inst.fields {
                Fields::Sopp { .. } if name == "s_barrier" && !fence_only.contains(&b) => {
                    Some(Op::Sync)
                }
                Fields::Buffer { lds: false, .. } => {
                    if name.contains("store") {
                        Some(Op::Write)
                    } else if name.contains("atomic") {
                        Some(Op::Atomic)
                    } else if (name.starts_with("buffer_load_")
                        || name.starts_with("tbuffer_load_"))
                        && is_uav_descriptor((b, i))
                    {
                        Some(Op::Read)
                    } else {
                        None
                    }
                }
                Fields::Image { .. } => {
                    if name.starts_with("image_store") {
                        Some(Op::Write)
                    } else if name.starts_with("image_atomic_") {
                        Some(Op::Atomic)
                    } else if name.starts_with("image_load") && is_uav_descriptor((b, i)) {
                        Some(Op::Read)
                    } else {
                        None
                    }
                }
                Fields::Flat { lds: false, .. } if name.starts_with("global_") => {
                    if name.starts_with("global_load_") {
                        let is_mutable = scalar.get(&(b, i)).is_some_and(|a| {
                            if a.param == CODE {
                                false
                            } else if a.param == MEMORY {
                                true
                            } else {
                                native.layout.get(a.param).is_some_and(|rp| {
                                    native.used.iter().any(|u| {
                                        u.root == RootType::Descriptor
                                            && u.user_data == rp.user_data
                                            && u.kind == ResourceType::Uav
                                    })
                                })
                            }
                        });
                        is_mutable.then_some(Op::Read)
                    } else if name.starts_with("global_atomic_") {
                        Some(Op::Atomic)
                    } else {
                        Some(Op::Write)
                    }
                }
                Fields::Smem { .. }
                    if name.starts_with("s_load_dword")
                        && scalar.get(&(b, i)).is_some_and(|a| a.param == MEMORY) =>
                {
                    Some(Op::Read)
                }
                _ => None,
            };
            if let Some(op) = op {
                match op {
                    Op::Write => has_write = true,
                    Op::Atomic => has_atomic = true,
                    Op::Read => has_read = true,
                    Op::Sync => {}
                }
                ops[b].push((i, op));
            }
        }
    }

    if (!has_write && !has_atomic) || (!has_read && !(has_write && has_atomic)) {
        return UavOrder::default();
    }

    let is_conv = |b: usize| conv.get(b).copied().unwrap_or(false);
    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut indirect = false;
    for (b, e) in st.exits.iter().enumerate().take(n) {
        match *e {
            LaneExit::Jump(t) if t < n => succ[b].push(t),
            LaneExit::Branch { taken, not_taken, .. } => {
                if taken < n {
                    succ[b].push(taken);
                }
                if not_taken < n {
                    succ[b].push(not_taken);
                }
            }
            LaneExit::Indirect => {
                indirect = true;
                break;
            }
            _ => {}
        }
    }

    if indirect {
        let mut fence_before_inst = HashSet::new();
        for (b, block_ops) in ops.iter().enumerate() {
            for &(i, op) in block_ops {
                if op == Op::Read || (op == Op::Atomic && has_write) {
                    fence_before_inst.insert((b, i));
                }
            }
        }
        return UavOrder {
            needed: !fence_before_inst.is_empty(),
            before_inst: HashSet::new(),
            before_exit: Vec::new(),
            fence_before_inst,
        };
    }

    // For non-convergent blocks: whether a UAV read or atomic is reachable via non-convergent
    // blocks without first passing through a convergent block or convergent `s_barrier`.
    let mut local_read = vec![false; n];
    let mut local_atomic = vec![false; n];
    let mut passes_through = vec![false; n];
    for b in 0..n {
        if is_conv(b) {
            continue;
        }
        let mut hit_sync = false;
        for &(_, op) in &ops[b] {
            match op {
                Op::Sync => {
                    hit_sync = true;
                    break;
                }
                Op::Read => local_read[b] = true,
                Op::Atomic => local_atomic[b] = true,
                Op::Write => {}
            }
        }
        passes_through[b] = !hit_sync;
    }
    let mut div_reads_any = local_read;
    let mut div_reads_atomic = local_atomic;
    let mut changed = true;
    while changed {
        changed = false;
        for b in (0..n).rev() {
            if is_conv(b) || !passes_through[b] {
                continue;
            }
            let r = succ[b].iter().any(|&t| !is_conv(t) && div_reads_any[t]);
            let a = succ[b].iter().any(|&t| !is_conv(t) && div_reads_atomic[t]);
            if r && !div_reads_any[b] {
                div_reads_any[b] = true;
                changed = true;
            }
            if a && !div_reads_atomic[b] {
                div_reads_atomic[b] = true;
                changed = true;
            }
        }
    }

    let rpo: Vec<usize> = crate::ir::reverse_postorder(&p.blocks)
        .into_iter()
        .filter(|&b| b < n)
        .collect();
    let mut before_inst: HashSet<(usize, usize)> = HashSet::new();
    let mut before_exit = vec![false; n];
    let mut in_state: Vec<(bool, bool)>;

    loop {
        in_state = vec![(false, false); n];
        let mut df_changed = true;
        while df_changed {
            df_changed = false;
            for &b in &rpo {
                let (mut ds, mut da) = in_state[b];
                for &(i, op) in &ops[b] {
                    match op {
                        Op::Sync => {
                            ds = false;
                            da = false;
                        }
                        Op::Read => {
                            if before_inst.contains(&(b, i)) {
                                ds = false;
                                da = false;
                            }
                        }
                        Op::Atomic => {
                            if before_inst.contains(&(b, i)) {
                                ds = false;
                            }
                            da = true;
                        }
                        Op::Write => {
                            ds = true;
                        }
                    }
                }
                if before_exit[b] {
                    ds = false;
                    da = false;
                }
                if ds || da {
                    for &t in &succ[b] {
                        let prev = in_state[t];
                        let next = (prev.0 || ds, prev.1 || da);
                        if next != prev {
                            in_state[t] = next;
                            df_changed = true;
                        }
                    }
                }
            }
        }

        let mut added = false;
        for &b in &rpo {
            if !is_conv(b) {
                continue;
            }
            let (mut ds, mut da) = in_state[b];
            for &(i, op) in &ops[b] {
                match op {
                    Op::Sync => {
                        ds = false;
                        da = false;
                    }
                    Op::Read => {
                        if before_inst.contains(&(b, i)) {
                            ds = false;
                            da = false;
                        } else if ds || da {
                            before_inst.insert((b, i));
                            ds = false;
                            da = false;
                            added = true;
                        }
                    }
                    Op::Atomic => {
                        if before_inst.contains(&(b, i)) {
                            ds = false;
                        } else if ds {
                            before_inst.insert((b, i));
                            ds = false;
                            added = true;
                        }
                        da = true;
                    }
                    Op::Write => {
                        ds = true;
                    }
                }
            }
            if !before_exit[b]
                && (ds || da)
                && succ[b]
                    .iter()
                    .any(|&t| !is_conv(t) && (div_reads_any[t] || ds && div_reads_atomic[t]))
            {
                before_exit[b] = true;
                added = true;
            }
            if added {
                break;
            }
        }
        if !added {
            break;
        }
    }

    let mut fence_before_inst = HashSet::new();
    for &b in &rpo {
        if is_conv(b) {
            continue;
        }
        let (mut ds, mut da) = in_state[b];
        for &(i, op) in &ops[b] {
            match op {
                Op::Sync => {
                    ds = false;
                    da = false;
                }
                Op::Read => {
                    if ds || da {
                        fence_before_inst.insert((b, i));
                        ds = false;
                        da = false;
                    }
                }
                Op::Atomic => {
                    if ds {
                        fence_before_inst.insert((b, i));
                        ds = false;
                    }
                    da = true;
                }
                Op::Write => {
                    ds = true;
                }
            }
        }
    }

    let needed = !before_inst.is_empty()
        || before_exit.iter().any(|&x| x)
        || !fence_before_inst.is_empty();
    UavOrder {
        needed,
        before_inst,
        before_exit,
        fence_before_inst,
    }
}

#[cfg(test)]
mod tests {
    use super::{CLAMPED, current_program, exempt, exempt_list, lds_clamped, with_program};

    const FACE: &str = "38a65783327c30b6";

    #[test]
    fn an_lds_bounds_exempt_entry_names_a_whole_program_hash() {
        let (list, ignored) = exempt_list(Some(" 38A65783327C30B6 ,38a6,38a65783327c30bz"));
        assert_eq!(list, [FACE]);
        assert_eq!(ignored, ["38a6", "38a65783327c30bz"]);
        assert!(exempt(&list, FACE));
        assert!(exempt(&list, &FACE.to_uppercase()));
        assert!(!exempt(&list, "38a65783327c30b7"));
        assert!(!exempt(&list, ""));
        // A prefix exempts no program, not even the ones whose hash starts with it.
        for prefix in ["38a6", "3", "38a65783327c30b"] {
            let (list, ignored) = exempt_list(Some(prefix));
            assert!(list.is_empty() && ignored == [prefix], "{prefix}");
            assert!(!exempt(&list, FACE), "{prefix}");
        }
        // Sixteen characters that are not all hex digits are no hash either.
        let (list, ignored) = exempt_list(Some("38a65783327c30g6"));
        assert!(list.is_empty() && ignored.len() == 1);
    }

    #[test]
    fn lds_bounds_exempt_zero_is_none_and_unset_is_the_face_programs() {
        for value in ["0", "", " , 0 "] {
            let (list, ignored) = exempt_list(Some(value));
            assert!(list.is_empty() && ignored.is_empty(), "{value:?}");
            assert!(!exempt(&list, FACE), "{value:?}");
        }
        let (faces, ignored) = exempt_list(None);
        assert_eq!(faces.len(), 25);
        assert!(ignored.is_empty());
        assert!(faces.iter().all(|h| exempt(&faces, h)));
        assert!(!exempt(&faces, "0123456789abcdef"));
        let (all, ignored) = exempt_list(Some("ALL"));
        assert!(ignored.is_empty());
        assert!(exempt(&all, "0123456789abcdef") && exempt(&all, ""));
    }

    #[test]
    fn a_nested_with_program_gives_the_outer_program_back() {
        with_program("1111111111111111", || {
            CLAMPED.set(3);
            with_program("2222222222222222", || {
                assert_eq!(current_program(), "2222222222222222");
                assert_eq!(lds_clamped(), 0);
                CLAMPED.set(5);
            });
            assert_eq!(current_program(), "1111111111111111");
            assert_eq!(lds_clamped(), 3);
        });
        assert_eq!(current_program(), "");
    }

    #[test]
    fn a_panicking_translation_leaves_the_program_it_found() {
        fn translation_fails() {
            panic!("a translation that panics");
        }
        let caught =
            std::panic::catch_unwind(|| with_program("3333333333333333", translation_fails));
        assert!(caught.is_err());
        assert_eq!(current_program(), "");
        with_program("1111111111111111", || {
            let caught =
                std::panic::catch_unwind(|| with_program("2222222222222222", translation_fails));
            assert!(caught.is_err());
            assert_eq!(current_program(), "1111111111111111");
        });
        assert_eq!(current_program(), "");
    }
}
