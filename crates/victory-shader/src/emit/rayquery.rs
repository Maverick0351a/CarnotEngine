//! Hardware DXR 1.1 `RayQuery` lifting for GFX10 BVH traversal loops
//! (`VICTORY_HW_RT=1`).
//!
//! Console ray-tracing compute shaders expand HLSL `RayQuery::TraceRayInline` /
//! `Proceed` into explicit BVH traversal loops built around
//! `image_bvh64_intersect_ray` (Template A: per-lane stack traversal) or
//! `image_bvh_intersect_ray` (Template B: wave-shared TLAS + per-lane BLAS).
//!
//! When `VICTORY_HW_RT=1` is active, this module recognizes those traversal
//! loops before lowering, extracts each query's TLAS table binding, ray
//! parameters (`Origin`, `Direction`, `TMin`, `TMax`), `InstanceMask`,
//! `RAY_FLAG_*`, optional inlined non-opaque candidate callback subgraph, and
//! all candidate/committed attribute loads, and replaces the software traversal
//! loop with native SM 6.6 DXIL `RayQuery` instructions executed on the host
//! GPU's RT cores.
//!
//! Any query whose pattern cannot be verified completely (every live-out value
//! and every post-loop BVH memory load accounted for) is left untouched so it
//! safely falls back to the software `intersect.rs` lowering.
//!
//! Ported from Leslie-d-a/VIctory-NVIDIA-HWRT 570a7f7c (hwrt branch 7fdb87fa);
//! original by dakisback2/VIctory-Nvidia-Linux 85b0b11b (GPL-3.0). Adapted to
//! this tree's lowering; their tests (which read the title's shader cache) are
//! left out, ours are synthetic (`rayquery_tests.rs`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::super::shader::{SLOT_TLAS_BASE, SLOT_TLAS_MAX, rq_op};
use super::{Bin, Fields, Inst, Lower, Operand, Parts, Reg, Site, Stop, Term, V, Val, Why, pred};
use crate::ir::{EXEC, Program, Value};
use crate::native::{HwStage, RootType};
use crate::structure::{Atom, Bool, LaneExit};

/// DXR `RAY_FLAG_*` bit definitions (matches HLSL / D3D12).
pub(super) mod ray_flag {
    pub const NONE: u32 = 0x00;
    pub const FORCE_OPAQUE: u32 = 0x01;
    pub const FORCE_NON_OPAQUE: u32 = 0x02;
    pub const ACCEPT_FIRST_HIT_AND_END_SEARCH: u32 = 0x04;
    pub const CULL_BACK_FACING_TRIANGLES: u32 = 0x10;
    pub const CULL_FRONT_FACING_TRIANGLES: u32 = 0x20;
    pub const CULL_OPAQUE: u32 = 0x40;
    pub const CULL_NON_OPAQUE: u32 = 0x80;
}

/// Whether diagnostic lifting logs are enabled (`VICTORY_HW_RT_WHY=1`).
fn why_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_HW_RT_WHY").is_some_and(|v| v != "0"))
}

/// Ray TMin operand.
#[derive(Debug, Clone, Copy)]
pub(super) enum TMin {
    Zero,
    Value(Value),
}

/// Instance inclusion mask operand (low 8 bits).
#[derive(Debug, Clone, Copy)]
pub(super) enum InstanceMask {
    Const(u8),
    /// Dynamic mask already in bits 7:0.
    Value(Value),
    /// Dynamic mask shifted into bits 31:24 (`val >> 24`).
    ValueShr24(Value),
}

/// Where the query's TLAS handle comes from.
#[derive(Debug, Clone, Copy)]
pub(super) enum TlasSource {
    /// Fixed entry in a descriptor table `(table_root_slot, table_dword)`,
    /// bound via a direct root `RaytracingAccelerationStructure` SRV at `tlas_slot`.
    RootTable {
        tlas_slot: u8,
    },
    /// Dynamic descriptor in `ResourceDescriptorHeap[]` at byte offset `byte_off`
    /// (`index = (byte_off + const_off) >> 5`).
    Heap {
        const_off: u32,
        dynamic: Option<Value>,
    },
}

/// How an `Atom::Lane(v)` defined inside the skipped BVH traversal before a
/// non-opaque candidate callback is materialized inside the callback.
#[derive(Debug, Clone, Copy)]
pub(super) enum PreboundLane {
    Const(bool),
    CandFrontFace,
}

/// How a lifted query's live-out SSA value is materialized after `Proceed()`.
#[derive(Debug, Clone, Copy)]
pub(super) enum LiveOutKind {
    CommittedRayT,
    CommittedHitSentinel,
    CommittedBaryU,
    CommittedBaryV,
    CommittedFrontFace,
    IterOverflowZero,
    /// Provably dead outside the loop (only referenced by non-pruned dead SSA PHIs).
    DeadZero,
    /// Index into `Query::accumulators`.
    Accumulator(usize),
}

/// A user-level loop-carried accumulator updated inside a non-opaque candidate
/// callback (e.g. closest translucent/water/front-face distance).
#[derive(Debug, Clone)]
pub(super) struct Accumulator {
    /// Header PHI value in `H`.
    pub header_phi: Value,
    /// All in-loop copies/PHIs of `header_phi` (outside callback) that should
    /// resolve to the `proceed_hdr` PHI inside the callback.
    pub in_loop_vals: Vec<Value>,
    /// Value flowing out of the callback into `tri_commit_merge` / back-edge.
    pub next_val: Value,
    /// Additional SSA values inside `L` (e.g. post-`tri_commit_merge` copies)
    /// that resolve to this accumulator outside `L`.
    pub out_vals: Vec<Value>,
}

/// An inlined non-opaque candidate callback subgraph inside a lifted BVH loop.
#[derive(Debug, Clone)]
pub(super) struct Callback {
    /// Whether the callback is a separate multi-block CFG starting at
    /// `blocks[0]` and merging at `merge_block`, or an inline guarded slice
    /// `(inline_block, start_inst..end_inst)` inside a single block.
    pub kind: CallbackKind,
    /// SSA value of `v_t` (candidate ray T) read inside the callback.
    pub cand_t: Value,
    /// SSA value of `v_inv_d = rcp(denom)` (if read inside the callback).
    pub cand_inv_d: Option<Value>,
    /// SSA values of candidate barycentrics `u` and `v` (if computed before callback).
    pub cand_u: Option<Value>,
    pub cand_v: Option<Value>,
    /// SSA value of candidate front face `0xfe`/`0xff` (if computed before callback).
    pub cand_ff: Option<Value>,
    /// SSA values of `cur_tri`, `cur_inst`, `v_flags` read inside the callback.
    pub cand_tris: Vec<Value>,
    pub cand_insts: Vec<Value>,
    pub cand_flags: Vec<Value>,
    /// SSA value of `v_tmax_old` (current committed T) read inside the callback.
    pub committed_t_old: Value,
    /// SSA values of previous committed hit state read inside the callback.
    pub committed_tri_old: Option<Value>,
    pub committed_inst_old: Option<Value>,
    pub committed_u_old: Option<Value>,
    pub committed_v_old: Option<Value>,
    pub committed_ff_old: Option<Value>,
    /// Instruction inside the callback that conditionally selects `v_t` vs
    /// `v_tmax_old` (or `cur_tri` vs `hit_tri_old`) to decide commit!
    pub commit_decision: CommitDecision,
    /// Whether committing a non-opaque hit also aborts traversal (`v_state = 0`).
    pub abort_on_commit: bool,
    /// `Atom::Lane(v)` values defined in `L \ callback` that must be pre-bound
    /// so guards/branches/masks inside the callback don't refer to skipped
    /// traversal blocks.
    pub prebound_lanes: Vec<(Value, PreboundLane)>,
    /// `Atom::Phi(id)` mask-PHI values defined in `L \ callback` that must be
    /// pre-bound to `true` inside the callback.
    pub prebound_mask_phis: Vec<Value>,
    /// Implicit old-dst VGPR reads on guarded instructions inside the callback
    /// whose defining sites are in `L \ callback` (bound to 0 so `Lower::write`
    /// never sees a missing value).
    pub dead_old_dsts: Vec<Value>,
    /// Read-only in-loop PHIs/copies (e.g. Template B `inner_header` PHIs)
    /// explicitly read inside the callback, mapped to the `outer_header` PHI or
    /// pre-loop value they carry into the callback.
    pub forwarded_in_loop_vals: Vec<(Value, Value)>,
}

#[derive(Debug, Clone)]
pub(super) enum CallbackKind {
    /// Separate blocks in RPO order, ending by branching to `merge_block`.
    Blocks {
        blocks: Vec<usize>,
        merge_block: usize,
    },
    /// Straight-line predicated instructions in a single IR block.
    Inline {
        block: usize,
        start: usize,
        end: usize,
    },
}

/// How the candidate callback decides whether to commit the candidate triangle.
#[derive(Debug, Clone, Copy)]
pub(super) enum CommitDecision {
    /// Always commit (`Proceed` body unconditionally commits).
    Always,
    /// Never commit (side-effect-only callback).
    Never,
    /// Commit when lane mask `mask_val` is `true` (if `!invert`) or `false` (if `invert`).
    Mask { mask_val: Value, invert: bool },
}

/// Which `RayQuery` handle(s) back an attribute load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AttrSource {
    /// Single lifted query index in `Plan::query_list`.
    Single(usize),
    /// Cross-query merge index in `Plan::merged_queries` (e.g. Near + Far TLAS
    /// queries converging at a shared post-loop attribute block).
    Merged(usize),
}

/// A `global_load_dword*` replaced by a DXIL `RayQuery` attribute intrinsic.
#[derive(Debug, Clone, Copy)]
pub(super) struct AttrLoad {
    /// Query or cross-query merge backing this attribute load.
    pub source: AttrSource,
    /// Whether this load reads a candidate attribute (inside callback) or committed attribute.
    pub candidate: bool,
    pub kind: AttrKind,
}

/// A CFG merge block joining the committed hit outputs of 2+ lifted queries
/// (e.g. Near TLAS hit vs Far TLAS fallback hit).
#[derive(Debug, Clone)]
pub(super) struct MergedQuery {
    /// IR block where the queries' committed hit state merges.
    pub merge_block: usize,
    /// Sorted, deduplicated indices into `Plan::query_list`.
    pub queries: Vec<usize>,
    /// For each predecessor slot `n` of `p.blocks[merge_block].preds`:
    /// `Some(qidx)` if that edge carries hits from `qidx`, or `None` for a miss/unreachable edge.
    pub pred_query: Vec<Option<usize>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AttrKind {
    InstanceId,
    InstanceContribution,
    InstanceIndex,
    GeometryIndexShl8,
    PrimitiveIndex,
    ObjToWorldRow(u8),
    /// Constant 32-bit replacement (e.g. RDNA2 `triangle_id` = `0x04040404`,
    /// unquantized BLAS header word = `0x00ffffff`).
    ConstU32(u32),
    /// Synthetic triangle vertex (`0` = origin, `1`/`2` = Duff orthonormal
    /// basis vectors `(t1, t2)` whose cross product faces `-ObjectRayDir * ff`)
    /// for shaders that fetch BLAS triangle vertices solely to compute a
    /// geometric normal (e.g. `CS_RaytraceVBuffer_*` screen-space normal test).
    SynthTriVertex(u8),
}

/// One lifted BVH traversal loop.
#[derive(Debug, Clone)]
pub(super) struct Query {
    /// Loop header IR block `H`.
    pub header: usize,
    /// Loop latch IR block `T` (unique predecessor of `exit` inside the loop
    /// whose `tail` is wired to `done_blk`/`merge_blk`).
    pub latch: usize,
    /// Single exit IR block `E` outside the loop.
    pub exit: usize,
    /// All IR blocks belonging to the natural loop (including `header` and `latch`).
    pub loop_blocks: HashSet<usize>,
    /// Predecessors of `header` outside `loop_blocks`.
    pub entry_preds: Vec<usize>,
    /// Where the TLAS acceleration structure handle comes from.
    pub tlas: TlasSource,
    /// Ray input values (either `header` PHIs or loop-invariant values defined before `H`).
    pub origin_vals: [Value; 3],
    pub dir_vals: [Value; 3],
    pub tmax_val: Value,
    /// Optional per-lane active mask (Template B wave-shared loops: lanes with 0 bit
    /// skip `TraceRayInline` and preserve their pre-loop initial values).
    pub active_mask: Option<Value>,
    /// Initial `TMin`.
    pub tmin: TMin,
    /// `InstanceMask`.
    pub instance_mask: InstanceMask,
    /// Constant `RAY_FLAG_*` bits passed to `allocateRayQuery`.
    pub const_ray_flags: u32,
    /// Optional dynamic `RAY_FLAG_*` value passed to `TraceRayInline`.
    pub dyn_ray_flags: Option<Value>,
    /// Optional non-opaque candidate callback subgraph.
    pub callback: Option<Callback>,
    /// User loop-carried accumulators updated inside `callback`.
    pub accumulators: Vec<Accumulator>,
    /// Every SSA value defined inside `loop_blocks` that is used outside
    /// `loop_blocks` (in `exit` PHIs or later instructions), mapped to how it
    /// is materialized from the `RayQuery`, plus its optional pre-loop initial
    /// value (`header_phi`) preserved for inactive lanes when `active_mask` is set.
    pub live_outs: Vec<(Value, LiveOutKind, Option<Value>)>,
}

/// Complete lifting plan computed before `Lower::new` / `Lower::run`.
#[derive(Default)]
pub(super) struct Plan {
    /// All lifted queries in program order.
    pub query_list: Vec<Query>,
    /// Lookup by loop header block `H` -> index into `query_list`.
    pub by_header: HashMap<usize, usize>,
    /// All blocks in `L \ {H}` for every lifted query (skipped by `Lower::run`
    /// and excluded from wave64/LDS analysis; callback blocks are lowered
    /// explicitly inside `emit_ray_query`).
    pub skipped_blocks: HashSet<usize>,
    /// Blocks inside lifted queries that are actually lowered (callback blocks)
    /// — NOT skipped from wave64/LDS analysis!
    pub callback_blocks: HashSet<usize>,
    /// Instructions outside `skipped_blocks` that become dead once the BVH
    /// loops are lifted (TLAS+48 root load -> 0 or 1, pre-loop stack init
    /// `ds_write_b32`/`v_writelane_b32`/`v_mbcnt` -> 0, dead `[instance + 60]`
    /// BLAS base loads -> 0).
    pub dead_sites: HashMap<Site, u32>,
    /// `global_load_dword*` sites (in callbacks or post-loop) replaced with
    /// DXIL `RayQuery` attribute getters.
    pub attr_loads: HashMap<Site, AttrLoad>,
    /// Cross-query post-loop merge blocks whose committed attributes are
    /// dispatched dynamically by a merge-block selector PHI.
    pub merged_queries: Vec<MergedQuery>,
    /// Lookup by IR merge block -> indices into `merged_queries`.
    pub merged_by_block: HashMap<usize, Vec<usize>>,
    /// Unique `(tlas_slot, table_root_slot, table_dword)` bindings to declare.
    pub tlas_bindings: Vec<(u8, u8, u32)>,
    /// Traversal loops found (`bvh64` sites, `bvh32` outer loops and lone
    /// sites) and lifted, for the counters ([`super::super::RayQueries`]).
    pub found: [u16; 2],
    pub lifted: [u16; 2],
    /// Why the first loop left in software was.
    pub first_skip: Option<String>,
}

/// Why a program whose lifted form the lowering refused keeps its software
/// walk: the lowering's reason, short.
pub(super) fn lowering_refused(e: &crate::ShaderError) -> String {
    let mut s = format!("lowering: {e}");
    s.truncate(96);
    s
}

impl Plan {
    pub(super) fn is_active(&self) -> bool {
        !self.query_list.is_empty()
    }

    /// The counters of this plan.
    pub(super) fn counts(&self) -> super::super::RayQueries {
        super::super::RayQueries {
            tlas_srvs: Vec::new(),
            found: self.found,
            lifted: self.lifted,
            why: self.first_skip.clone(),
        }
    }

    fn skipped(&mut self, tag: &str, reason: &str) {
        if self.first_skip.is_none() {
            let mut s = format!("{tag}: {reason}");
            s.truncate(96);
            self.first_skip = Some(s);
        }
    }

    /// Whether an instruction at `(b, i)` is completely eliminated (either in
    /// a non-callback skipped loop block, or in `dead_sites`, or a replaced
    /// `attr_load`). Used by `Lower::new` so lifted software BVH loops don't
    /// poison wave64/LDS/barrier detection.
    pub(super) fn is_eliminated(&self, b: usize, i: usize) -> bool {
        if self.dead_sites.contains_key(&(b, i)) || self.attr_loads.contains_key(&(b, i)) {
            return true;
        }
        if self.by_header.contains_key(&b) {
            return true;
        }
        self.skipped_blocks.contains(&b) && !self.callback_blocks.contains(&b)
    }
}

// ---------------------------------------------------------------------------
// SSA & IR Analysis Helpers
// ---------------------------------------------------------------------------

struct IrIndex<'a> {
    p: &'a Program,
    /// Defining instruction `(block, inst_idx)` for non-PHI SSA values.
    def_inst: HashMap<Value, Site>,
    /// Defining PHI `(block, phi_idx)` for PHI SSA values.
    def_phi: HashMap<Value, (usize, usize)>,
    /// Block defining each value (inst or PHI).
    def_block: HashMap<Value, usize>,
    /// All instruction uses `(block, inst_idx)` of each SSA value.
    inst_uses: HashMap<Value, Vec<Site>>,
    /// All PHI uses `(block, phi_idx)` of each SSA value.
    phi_uses: HashMap<Value, Vec<(usize, usize)>>,
    rpo: Vec<usize>,
    idom: Vec<usize>,
}

impl<'a> IrIndex<'a> {
    fn build(p: &'a Program) -> Self {
        let mut def_inst = HashMap::new();
        let mut def_phi = HashMap::new();
        let mut def_block = HashMap::new();
        let mut inst_uses: HashMap<Value, Vec<Site>> = HashMap::new();
        let mut phi_uses: HashMap<Value, Vec<(usize, usize)>> = HashMap::new();
        for (b, block) in p.blocks.iter().enumerate() {
            for (pi, phi) in block.phis.iter().enumerate() {
                def_phi.insert(phi.value, (b, pi));
                def_block.insert(phi.value, b);
                for &arg in &phi.args {
                    phi_uses.entry(arg).or_default().push((b, pi));
                }
            }
            for (ii, inst) in block.insts.iter().enumerate() {
                for &(_, w) in &inst.writes {
                    def_inst.insert(w, (b, ii));
                    def_block.insert(w, b);
                }
                for &(_, r) in &inst.reads {
                    inst_uses.entry(r).or_default().push((b, ii));
                }
            }
        }
        let order = crate::ir::reverse_postorder(&p.blocks);
        let mut rpo = vec![usize::MAX; p.blocks.len()];
        for (idx, &b) in order.iter().enumerate() {
            rpo[b] = idx;
        }
        let idom = crate::ir::idoms(&p.blocks, &order, &rpo);
        Self {
            p,
            def_inst,
            def_phi,
            def_block,
            inst_uses,
            phi_uses,
            rpo,
            idom,
        }
    }

    fn dominates(&self, a: usize, mut b: usize) -> bool {
        if self.rpo.get(a).copied().unwrap_or(usize::MAX) == usize::MAX
            || self.rpo.get(b).copied().unwrap_or(usize::MAX) == usize::MAX
        {
            return false;
        }
        while b != a {
            let next = self.idom[b];
            if next == b || next == usize::MAX {
                return false;
            }
            b = next;
        }
        true
    }

    fn inst(&self, site: Site) -> &'a Inst {
        &self.p.blocks[site.0].insts[site.1]
    }

    /// Computes the natural loop for header `h` (union of all back-edges `u -> h`
    /// where `h` dominates `u`).
    fn natural_loop(&self, h: usize) -> Option<HashSet<usize>> {
        let mut back_edges = Vec::new();
        for &pred in &self.p.blocks[h].preds {
            if self.dominates(h, pred) {
                back_edges.push(pred);
            }
        }
        if back_edges.is_empty() {
            return None;
        }
        let mut body = HashSet::new();
        body.insert(h);
        let mut work = Vec::new();
        for u in back_edges {
            if body.insert(u) {
                work.push(u);
            }
        }
        while let Some(b) = work.pop() {
            for &pred in &self.p.blocks[b].preds {
                if body.insert(pred) {
                    work.push(pred);
                }
            }
        }
        Some(body)
    }

    /// Finds the innermost natural loop containing `target_block`.
    fn innermost_loop_containing(&self, target_block: usize) -> Option<(usize, HashSet<usize>)> {
        let mut best: Option<(usize, HashSet<usize>)> = None;
        for h in 0..self.p.blocks.len() {
            if !self.dominates(h, target_block) {
                continue;
            }
            if let Some(body) = self.natural_loop(h)
                && body.contains(&target_block)
            {
                let better = best
                    .as_ref()
                    .is_none_or(|(_, prev)| body.len() < prev.len());
                if better {
                    best = Some((h, body));
                }
            }
        }
        best
    }

    /// Follows plain `v_mov_b32` / `s_mov_b32` copies backward (up to 16 hops).
    fn strip_mov(&self, mut v: Value) -> Value {
        for _ in 0..16 {
            let Some(&site) = self.def_inst.get(&v) else {
                break;
            };
            let inst = self.inst(site);
            let next = match (inst.name(), &inst.fields) {
                ("v_mov_b32", Fields::Valu(val)) if val.src.len() == 1 => {
                    read_op(inst, &val.src[0])
                }
                ("s_mov_b32", Fields::Sop { src, .. }) if src.len() == 1 => {
                    read_op(inst, &src[0])
                }
                _ => None,
            };
            match next {
                Some(n) if n != v => v = n,
                _ => break,
            }
        }
        v
    }

    /// Resolves a value to a constant `u32` if defined by a move or bit-reverse
    /// of an inline constant or literal.
    fn const_val(&self, v: Value) -> Option<u32> {
        let v = self.strip_mov(v);
        let site = *self.def_inst.get(&v)?;
        let inst = self.inst(site);
        match (inst.name(), &inst.fields) {
            ("v_mov_b32", Fields::Valu(val)) if val.src.len() == 1 => const_u32(&val.src[0]),
            ("s_mov_b32", Fields::Sop { src, .. }) if src.len() == 1 => const_u32(&src[0]),
            ("s_movk_i32", Fields::Sop { imm: Some(imm), .. }) => Some((*imm as i16 as i32) as u32),
            ("s_brev_b32", Fields::Sop { src, .. }) if src.len() == 1 => {
                const_u32(&src[0]).map(u32::reverse_bits)
            }
            _ => None,
        }
    }

    /// Traces a value inside `loop_blocks` back to a `Phi` in `header` (following
    /// `v_mov_b32`, `s_mov_b32`, `v_cndmask_b32` where one arm is the PHI, and
    /// forward incoming edges of inner-loop / merge PHIs inside `loop_blocks`).
    fn trace_to_header_phi(&self, start: Value, header: usize, loop_blocks: &HashSet<usize>) -> Option<Value> {
        let mut visited = HashSet::new();
        let mut work = vec![start];
        while let Some(v) = work.pop() {
            if !visited.insert(v) || visited.len() > 64 {
                continue;
            }
            if let Some(&(b, pi)) = self.def_phi.get(&v) {
                if b == header {
                    return Some(v);
                }
                if loop_blocks.contains(&b) {
                    let blk = &self.p.blocks[b];
                    let phi = &blk.phis[pi];
                    // Follow forward edges (`rpo[pred] < rpo[b]`) so inner-loop PHIs
                    // trace cleanly back to outer-loop `header` PHIs!
                    for (&pred, &arg) in blk.preds.iter().zip(&phi.args) {
                        if self.rpo[pred] < self.rpo[b] {
                            work.push(arg);
                        }
                    }
                }
                continue;
            }
            let Some(&site) = self.def_inst.get(&v) else {
                continue;
            };
            if !loop_blocks.contains(&site.0) {
                continue;
            }
            let inst = self.inst(site);
            match (inst.name(), &inst.fields) {
                ("v_mov_b32", Fields::Valu(val)) if val.src.len() == 1 => {
                    if let Some(a) = read_op(inst, &val.src[0]) {
                        work.push(a);
                    }
                }
                ("s_mov_b32", Fields::Sop { src, .. }) if src.len() == 1 => {
                    if let Some(a) = read_op(inst, &src[0]) {
                        work.push(a);
                    }
                }
                ("v_cndmask_b32", Fields::Valu(val)) if val.src.len() >= 2 => {
                    // Push src1 first so src0 (usually the carried PHI before TLAS reset) pops first.
                    if let Some(b) = read_op(inst, &val.src[1]) {
                        work.push(b);
                    }
                    if let Some(a) = read_op(inst, &val.src[0]) {
                        work.push(a);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Traces a ray input operand (`origin[c]`, `dir[c]`, `tmax`) to either a
    /// `header` PHI (`is_phi = true`) or a loop-invariant value defined outside
    /// `loop_blocks` (`is_phi = false`).
    fn trace_ray_input(&self, v: Value, header: usize, loop_blocks: &HashSet<usize>) -> Option<(Value, bool)> {
        if let Some(hp) = self.trace_to_header_phi(v, header, loop_blocks) {
            return Some((hp, true));
        }
        let s = self.strip_mov(v);
        if !self.def_block.get(&s).is_some_and(|b| loop_blocks.contains(b)) {
            return Some((s, false));
        }
        None
    }

    /// Returns the incoming value(s) of a PHI at `header` from predecessors
    /// outside `loop_blocks`.
    fn header_phi_entry_val(&self, phi_val: Value, loop_blocks: &HashSet<usize>) -> Option<Value> {
        let &(b, pi) = self.def_phi.get(&phi_val)?;
        let block = &self.p.blocks[b];
        let phi = &block.phis[pi];
        let mut entry = None;
        for (&pred, &arg) in block.preds.iter().zip(&phi.args) {
            if !loop_blocks.contains(&pred) {
                match entry {
                    None => entry = Some(arg),
                    Some(prev) if prev == arg => {}
                    Some(_) => return Some(phi_val), // multi-pred: read PHI itself
                }
            }
        }
        entry
    }
}

/// Decodes an integer constant from an instruction operand.
fn const_u32(op: &Operand) -> Option<u32> {
    match *op {
        Operand::Literal(k) => Some(k),
        Operand::Const(c @ 128..=192) => Some(u32::from(c - 128)),
        Operand::Const(c @ 193..=208) => Some((-(i32::from(c - 192))) as u32),
        Operand::Const(240) => Some(0.5f32.to_bits()),
        Operand::Const(241) => Some((-0.5f32).to_bits()),
        Operand::Const(242) => Some(1.0f32.to_bits()),
        Operand::Const(243) => Some((-1.0f32).to_bits()),
        Operand::Const(244) => Some(2.0f32.to_bits()),
        Operand::Const(245) => Some((-2.0f32).to_bits()),
        Operand::Const(246) => Some(4.0f32.to_bits()),
        Operand::Const(247) => Some((-4.0f32).to_bits()),
        Operand::Scalar { code, .. } if code == crate::gfx10::NULL => Some(0),
        _ => None,
    }
}

/// Reads the SSA `Value` corresponding to source operand `op` of `inst` (word `word`).
fn read_op_word(inst: &Inst, op: &Operand, word: u8) -> Option<Value> {
    match *op {
        Operand::Scalar { code, .. } if code != crate::gfx10::NULL => {
            inst.read(Reg::S(code + word))
        }
        Operand::Vector { reg, .. } => inst.read(Reg::V(reg + u16::from(word))),
        _ => None,
    }
}

fn read_op(inst: &Inst, op: &Operand) -> Option<Value> {
    read_op_word(inst, op, 0)
}

/// Returns the first written SSA value of `inst` (ignoring SCC/EXEC side-writes if a data reg is written).
fn primary_write(inst: &Inst) -> Option<Value> {
    match &inst.fields {
        Fields::Valu(v) => match v.dst {
            Some(Operand::Vector { reg, .. }) => inst.write(Reg::V(reg)),
            Some(Operand::Scalar { code, .. }) if code != crate::gfx10::NULL => {
                inst.write(Reg::S(code))
            }
            _ => None,
        },
        Fields::Sop { dst, .. } => match dst {
            Some(Operand::Scalar { code, .. }) if *code != crate::gfx10::NULL => {
                inst.write(Reg::S(*code))
            }
            _ => None,
        },
        Fields::Flat { dst: Some(Operand::Vector { reg, .. }), .. } => inst.write(Reg::V(*reg)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Main Analysis Entry Point
// ---------------------------------------------------------------------------

/// Analyzes `parts` and builds a [`Plan`] lifting every fully-verified BVH
/// traversal loop into DXIL `RayQuery`.
pub(super) fn analyze(parts: &Parts<'_>) -> Plan {
    let mut plan = Plan::default();
    if !super::super::hw_rt()
        || parts.native.stage != HwStage::Cs
        || parts.res.bvh.is_empty()
    {
        return plan;
    }

    let ir = IrIndex::build(parts.p);
    let why = why_enabled();

    // Collect all `image_bvh64_intersect_ray` and `image_bvh_intersect_ray` sites.
    let mut bvh64_sites: Vec<Site> = Vec::new();
    let mut bvh32_sites: Vec<Site> = Vec::new();
    for (b, block) in parts.p.blocks.iter().enumerate() {
        for (i, inst) in block.insts.iter().enumerate() {
            match inst.name() {
                "image_bvh64_intersect_ray" => bvh64_sites.push((b, i)),
                "image_bvh_intersect_ray" => bvh32_sites.push((b, i)),
                _ => {}
            }
        }
    }

    plan.found[0] = u16::try_from(bvh64_sites.len()).unwrap_or(u16::MAX);

    // Phase 1: Run structural analysis (Steps 1..7) on every `bvh64` site AND
    // every outer `bvh32` loop pair to collect all non-overlapping candidate loops!
    let mut candidates: Vec<LoopCandidate> = Vec::new();
    let mut claimed_blocks: HashSet<usize> = HashSet::new();
    for bvh_site in bvh64_sites {
        match analyze_bvh64_structure(parts, &ir, bvh_site, &claimed_blocks) {
            Ok(cand) => {
                claimed_blocks.extend(cand.loop_blocks.iter().copied());
                candidates.push(cand);
            }
            Err(reason) => {
                plan.skipped("bvh64", &reason);
                if why {
                    let off = parts.p.blocks[bvh_site.0].insts[bvh_site.1].machine.offset;
                    eprintln!(
                        "HWRT-SKIP bvh64 at B{}:{} ({off:#x}): {reason}",
                        bvh_site.0, bvh_site.1
                    );
                }
            }
        }
    }

    // For Template B (`image_bvh_intersect_ray`), first process every outer loop
    // (whose innermost natural loop contains exactly 2 `image_bvh_intersect_ray` sites).
    let mut bvh32_outer_candidates: Vec<(Site, usize, HashSet<usize>)> = Vec::new();
    let mut bvh32_other: Vec<Site> = Vec::new();
    for bvh_site in bvh32_sites {
        if let Some((h, body)) = ir.innermost_loop_containing(bvh_site.0) {
            let cnt = body
                .iter()
                .flat_map(|&b| parts.p.blocks[b].insts.iter())
                .filter(|i| i.name().starts_with("image_bvh"))
                .count();
            if cnt == 2 {
                bvh32_outer_candidates.push((bvh_site, h, body));
                continue;
            }
        }
        bvh32_other.push(bvh_site);
    }
    plan.found[1] = u16::try_from(bvh32_outer_candidates.len()).unwrap_or(u16::MAX);
    for (outer_bvh, outer_header, outer_blocks) in bvh32_outer_candidates {
        match analyze_bvh32_structure(
            parts,
            &ir,
            outer_bvh,
            outer_header,
            outer_blocks,
            &claimed_blocks,
        ) {
            Ok(cand) => {
                claimed_blocks.extend(cand.loop_blocks.iter().copied());
                candidates.push(cand);
            }
            Err(reason) => {
                plan.skipped("bvh32", &reason);
                if why {
                    let off = parts.p.blocks[outer_bvh.0].insts[outer_bvh.1].machine.offset;
                    eprintln!(
                        "HWRT-SKIP bvh32 at B{}:{} ({off:#x}): {reason}",
                        outer_bvh.0, outer_bvh.1
                    );
                }
            }
        }
    }
    for bvh_site in bvh32_other {
        if !claimed_blocks.contains(&bvh_site.0) {
            plan.found[1] = plan.found[1].saturating_add(1);
            plan.skipped("bvh32", "orphan inner/unpaired bvh32");
            if why {
                let off = parts.p.blocks[bvh_site.0].insts[bvh_site.1].machine.offset;
                eprintln!(
                    "HWRT-SKIP bvh32 at B{}:{} ({off:#x}): orphan inner/unpaired bvh32",
                    bvh_site.0, bvh_site.1
                );
            }
        }
    }

    // `VICTORY_HW_RT_LIFT=0` (`hw_rt_lift`): the loops found stay counted, none
    // is lifted, so every one keeps the software walk, whose node test misses
    // with hardware ray tracing (`intersect::bvh_miss`).
    if !super::super::hw_rt_lift() {
        plan.first_skip = Some("VICTORY_HW_RT_LIFT=0: no loop lifted".to_owned());
        return plan;
    }

    // Phase 2: Fixed-point live-out & attribute verification (Steps 8..9) across
    // all active candidates simultaneously!
    // Analyzing sequentially when Q0 feeds into Q1's software loop caused Q1's
    // own dead `kind != 4` merge PHIs to falsely flag scratch VGPRs as live out
    // of Q0. By ignoring OTHER active candidates' non-callback loop blocks
    // (while still seeding their actual lifted inputs!) and dropping any
    // candidate that fails verification until fixed-point, we stay 100% sound
    // AND lift multi-query shaders completely!
    let mut active: Vec<bool> = vec![true; candidates.len()];
    let mut final_results: Vec<Option<FinalizedCandidate>> = (0..candidates.len()).map(|_| None).collect();
    let mut skip_reasons: Vec<Option<String>> = vec![None; candidates.len()];

    loop {
        let mut dropped_any = false;
        for idx in 0..candidates.len() {
            if !active[idx] {
                continue;
            }
            // Build `other_skipped`, `other_dead_sites`, and `other_seeds` from all OTHER active candidates.
            let mut other_skipped: HashSet<usize> = HashSet::new();
            let mut other_dead_sites: HashSet<Site> = HashSet::new();
            let mut other_seeds: Vec<(Value, usize)> = Vec::new();
            let mut all_active_blocks: HashSet<usize> = HashSet::new();
            for (j, other) in candidates.iter().enumerate() {
                if active[j] {
                    all_active_blocks.extend(other.loop_blocks.iter().copied());
                }
            }
            for (j, other) in candidates.iter().enumerate() {
                if j == idx || !active[j] {
                    continue;
                }
                let cb_blocks: HashSet<usize> = match &other.tri_info.callback {
                    Some(cb) => match &cb.kind {
                        CallbackKind::Blocks { blocks, .. } => blocks.iter().copied().collect(),
                        CallbackKind::Inline { .. } => HashSet::new(),
                    },
                    None => HashSet::new(),
                };
                for &b in &other.loop_blocks {
                    if !cb_blocks.contains(&b) {
                        other_skipped.insert(b);
                    }
                }
                // Include other active candidates' dead pre-loop `v_writelane_b32` stack-init sites
                // (so Q1's `v_writelane_b32 v_stack, 0, 12/13/14` doesn't falsely mark Q0's stack VGPR live!).
                for &ds in &other.bvh32_preloop_dead {
                    other_dead_sites.insert(ds);
                }
                // Seed every entry input `other` actually reads when lifted!
                let seed_input = |other_seeds: &mut Vec<(Value, usize)>, v: Value| {
                    if ir.def_phi.get(&v).is_some_and(|&(b, _)| b == other.header) {
                        if let Some(ev) = ir.header_phi_entry_val(v, &other.loop_blocks) {
                            other_seeds.push((ev, other.header));
                        } else {
                            for &ep in &other.entry_preds {
                                if let Some(pos) = parts.p.blocks[other.header].preds.iter().position(|&x| x == ep)
                                    && let Some(&(_, pi)) = ir.def_phi.get(&v)
                                {
                                    other_seeds.push((parts.p.blocks[other.header].phis[pi].args[pos], ep));
                                }
                            }
                        }
                    } else {
                        other_seeds.push((v, other.header));
                    }
                };
                for c in 0..3 {
                    seed_input(&mut other_seeds, other.origin_vals[c]);
                    seed_input(&mut other_seeds, other.dir_vals[c]);
                }
                seed_input(&mut other_seeds, other.tmax_val);
                if let TMin::Value(v) = other.tri_info.tmin {
                    other_seeds.push((v, other.header));
                }
                match other.inst_block_info.mask {
                    InstanceMask::Const(_) => {}
                    InstanceMask::Value(v) | InstanceMask::ValueShr24(v) => {
                        other_seeds.push((v, other.header));
                    }
                }
                if let Some(df) = other.inst_block_info.dyn_ray_flags {
                    other_seeds.push((df, other.header));
                }
                if let TlasKind::Heap { dynamic: Some(v), .. } = other.tlas_info.kind {
                    other_seeds.push((v, other.header));
                }
                // Also seed all header PHIs explicitly read inside `other`'s callback (user accumulators or invariants)!
                if let Some(cb) = &other.tri_info.callback {
                    let cb_sites_set: HashSet<Site> = callback_sites(parts.p, cb).into_iter().collect();
                    for phi in &parts.p.blocks[other.header].phis {
                        if matches!(phi.reg, Reg::V(_))
                            && other.tri_info.flags_phi != Some(phi.value)
                        {
                            let expanded = expand_forward_in_loop(&ir, phi.value, other.header, &other.loop_blocks);
                            let explicitly_read_in_cb = expanded.iter().any(|&v| {
                                ir.inst_uses.get(&v).is_some_and(|us| {
                                    us.iter().any(|&u| {
                                        cb_sites_set.contains(&u)
                                            && ir.inst(u).reads.iter().any(|&(reg, rv)| {
                                                rv == v && is_explicit_read(ir.inst(u), reg)
                                            })
                                    })
                                })
                            });
                            if explicitly_read_in_cb {
                                seed_input(&mut other_seeds, phi.value);
                            }
                        }
                    }
                    for &(_, src_v) in &cb.forwarded_in_loop_vals {
                        seed_input(&mut other_seeds, src_v);
                    }
                }
                // Also seed pre-loop initial values for active_mask inactive-lane preservation!
                if other.active_mask.is_some() {
                    for hp in [
                        other.tri_info.hit_tri_phi,
                        other.tri_info.hit_inst_phi,
                        other.tri_info.hit_u_phi,
                        other.tri_info.hit_v_phi,
                        other.tri_info.hit_ff_phi,
                    ]
                    .into_iter()
                    .flatten()
                    {
                        seed_input(&mut other_seeds, hp);
                    }
                }
            }
            let _ = &all_active_blocks;

            match finalize_candidate(
                parts,
                &ir,
                &candidates[idx],
                &other_skipped,
                &other_dead_sites,
                &other_seeds,
            ) {
                Ok(fin) => {
                    final_results[idx] = Some(fin);
                }
                Err(reason) => {
                    active[idx] = false;
                    final_results[idx] = None;
                    skip_reasons[idx] = Some(reason);
                    dropped_any = true;
                }
            }
        }
        if !dropped_any {
            break;
        }
    }

    // Phase 3: Assign TLAS root SRV slots & populate `Plan` for all surviving candidates.
    let mut tlas_slot_map: BTreeMap<(u8, u32), u8> = BTreeMap::new();
    let mut next_tlas_slot = SLOT_TLAS_BASE;
    let mut all_lifted_blocks: HashSet<usize> = HashSet::new();
    let mut surviving_bvh32: Vec<(usize, Option<Site>, Vec<Value>)> = Vec::new();
    let mut surviving_meta: Vec<SurvivingMeta> = Vec::new();

    for (idx, cand) in candidates.into_iter().enumerate() {
        let tag = if cand.is_bvh32 { "bvh32" } else { "bvh64" };
        let Some(mut fin) = final_results[idx].take() else {
            plan.skipped(tag, skip_reasons[idx].as_deref().unwrap_or("skipped"));
            if why {
                let off = parts.p.blocks[cand.bvh_site.0].insts[cand.bvh_site.1].machine.offset;
                let reason = skip_reasons[idx].as_deref().unwrap_or("skipped");
                eprintln!(
                    "HWRT-SKIP {tag} at B{}:{} ({off:#x}): {reason}",
                    cand.bvh_site.0, cand.bvh_site.1
                );
            }
            continue;
        };

        let tlas = match cand.tlas_info.kind {
            TlasKind::Table(table) => {
                let tlas_slot = if let Some(&slot) = tlas_slot_map.get(&table) {
                    slot
                } else {
                    if next_tlas_slot > SLOT_TLAS_MAX {
                        plan.skipped(tag, "more than 12 TLAS root SRV slots");
                        if why {
                            let off = parts.p.blocks[cand.bvh_site.0].insts[cand.bvh_site.1].machine.offset;
                            eprintln!(
                                "HWRT-SKIP {tag} at B{}:{} ({off:#x}): exceeded maximum TLAS root SRV slots (12)",
                                cand.bvh_site.0, cand.bvh_site.1
                            );
                        }
                        continue;
                    }
                    let slot = next_tlas_slot;
                    next_tlas_slot += 1;
                    tlas_slot_map.insert(table, slot);
                    slot
                };
                TlasSource::RootTable { tlas_slot }
            }
            TlasKind::Heap { const_off, dynamic } => {
                fin.dead_sites.push((cand.tlas_info.load_site, 0));
                TlasSource::Heap { const_off, dynamic }
            }
        };

        let qidx = plan.query_list.len();
        let kind = usize::from(cand.is_bvh32);
        plan.lifted[kind] = plan.lifted[kind].saturating_add(1);
        all_lifted_blocks.extend(cand.loop_blocks.iter().copied());
        if cand.is_bvh32 {
            surviving_bvh32.push((cand.header, cand.tlas_root_load, cand.bvh32_preloop_regs));
        }

        let query = Query {
            header: cand.header,
            latch: cand.latch,
            exit: cand.exit,
            loop_blocks: cand.loop_blocks,
            entry_preds: cand.entry_preds,
            tlas,
            origin_vals: cand.origin_vals,
            dir_vals: cand.dir_vals,
            tmax_val: cand.tmax_val,
            active_mask: cand.active_mask,
            tmin: cand.tri_info.tmin,
            instance_mask: cand.inst_block_info.mask,
            const_ray_flags: cand.const_ray_flags,
            dyn_ray_flags: cand.inst_block_info.dyn_ray_flags,
            callback: cand.tri_info.callback,
            accumulators: fin.accumulators,
            live_outs: fin.live_outs,
        };

        if why {
            eprintln!(
                "HWRT-LIFT {tag} Q{qidx}: header=B{} latch=B{} exit=B{} tlas={:?} flags={:#x} mask={:?} active={} cb={} live_outs={} attrs={} dead={}",
                query.header,
                query.latch,
                query.exit,
                query.tlas,
                query.const_ray_flags,
                query.instance_mask,
                query.active_mask.is_some(),
                query.callback.is_some(),
                query.live_outs.len(),
                fin.attr_loads.len(),
                fin.dead_sites.len(),
            );
        }

        plan.by_header.insert(query.header, qidx);
        for &b in &query.loop_blocks {
            if b != query.header {
                plan.skipped_blocks.insert(b);
            }
        }
        if let Some(cb) = &query.callback {
            match &cb.kind {
                CallbackKind::Blocks { blocks, .. } => {
                    plan.callback_blocks.extend(blocks.iter().copied());
                }
                CallbackKind::Inline { .. } => {}
            }
        }
        for (site, val) in fin.dead_sites {
            plan.dead_sites.insert(site, val);
        }
        for (site, mut al) in fin.attr_loads {
            al.source = AttrSource::Single(qidx);
            plan.attr_loads.insert(site, al);
        }
        surviving_meta.push(SurvivingMeta {
            tlas_shr8_lo_vals: cand.tlas_info.tlas_shr8_lo_vals,
            tlas_lo_vals: cand.tlas_info.tlas_lo_vals,
            committed_inst_vals: fin.committed_inst_vals,
            committed_tri_vals: fin.committed_tri_vals,
        });
        plan.query_list.push(query);
    }

    // Phase 4: Cross-query merged post-loop committed attribute loads
    // (e.g. Near + Far TLAS queries converging at a shared merge block `B_merge`).
    if plan.query_list.len() >= 2 {
        find_merged_attr_loads(parts, &ir, &surviving_meta, &mut plan, why);
    }

    // Final cross-query pre-loop cleanup for Template B (`s_load_dword [TLAS+48]` -> 1,
    // plus pre-loop `v_writelane_b32` and `v_mbcnt` shared across multiple lifted queries!).
    for (_hdr, root_load, preloop_regs) in surviving_bvh32 {
        if let Some(rl) = root_load {
            plan.dead_sites.insert(rl, 1);
        }
        collect_dead_preloop_bvh32_sites(&ir, &preloop_regs, &all_lifted_blocks, &mut plan.dead_sites);
    }

    plan.tlas_bindings = tlas_slot_map
        .into_iter()
        .map(|((table_slot, table_dword), tlas_slot)| (tlas_slot, table_slot, table_dword))
        .collect();
    plan.tlas_bindings.sort_unstable();
    plan
}

struct SurvivingMeta {
    tlas_shr8_lo_vals: HashSet<Value>,
    tlas_lo_vals: HashSet<Value>,
    committed_inst_vals: HashSet<Value>,
    committed_tri_vals: HashSet<Value>,
}

struct LoopCandidate {
    is_bvh32: bool,
    bvh_site: Site,
    header: usize,
    latch: usize,
    exit: usize,
    loop_blocks: HashSet<usize>,
    entry_preds: Vec<usize>,
    origin_vals: [Value; 3],
    dir_vals: [Value; 3],
    tmax_val: Value,
    tmax_phi: Option<Value>,
    active_mask: Option<Value>,
    tlas_info: TlasInfo,
    inst_block_info: InstanceBlockInfo,
    tri_info: TriHitInfo,
    const_ray_flags: u32,
    tlas_root_load: Option<Site>,
    bvh32_preloop_regs: Vec<Value>,
    bvh32_preloop_dead: Vec<Site>,
}

struct FinalizedCandidate {
    live_outs: Vec<(Value, LiveOutKind, Option<Value>)>,
    accumulators: Vec<Accumulator>,
    attr_loads: Vec<(Site, AttrLoad)>,
    dead_sites: Vec<(Site, u32)>,
    committed_inst_vals: HashSet<Value>,
    committed_tri_vals: HashSet<Value>,
}

/// Steps 1..7: Structurally analyzes a single Template A (`image_bvh64_intersect_ray`)
/// traversal loop without touching live-outs yet.
fn analyze_bvh64_structure(
    parts: &Parts<'_>,
    ir: &IrIndex<'_>,
    bvh_site: Site,
    claimed_blocks: &HashSet<usize>,
) -> Result<LoopCandidate, String> {
    let p = parts.p;
    let st = parts.st;

    // 1. Find innermost natural loop containing `bvh_site.0`.
    let (header, loop_blocks) = ir
        .innermost_loop_containing(bvh_site.0)
        .ok_or_else(|| "not inside a natural loop".to_owned())?;
    if loop_blocks.iter().any(|b| claimed_blocks.contains(b)) {
        return Err("overlaps an already-lifted loop".to_owned());
    }
    // Verify no second `image_bvh*_intersect_ray` inside this same loop.
    let bvh_count = loop_blocks
        .iter()
        .flat_map(|&b| p.blocks[b].insts.iter())
        .filter(|i| i.name().starts_with("image_bvh"))
        .count();
    if bvh_count != 1 {
        return Err(format!("loop contains {bvh_count} image_bvh instructions"));
    }

    // 2. Find loop entry preds and single exit edge `(latch -> exit)` in `st.exits`.
    let entry_preds: Vec<usize> = p.blocks[header]
        .preds
        .iter()
        .copied()
        .filter(|q| !loop_blocks.contains(q) && ir.rpo[*q] != usize::MAX)
        .collect();
    if entry_preds.is_empty() {
        return Err("no reachable entry predecessor outside loop".to_owned());
    }

    let mut exit_edges: Vec<(usize, usize)> = Vec::new();
    for &b in &loop_blocks {
        match st.exits[b] {
            LaneExit::Jump(t) if !loop_blocks.contains(&t) => exit_edges.push((b, t)),
            LaneExit::Branch { taken, not_taken, .. } => {
                if !loop_blocks.contains(&taken) {
                    exit_edges.push((b, taken));
                }
                if !loop_blocks.contains(&not_taken) {
                    exit_edges.push((b, not_taken));
                }
            }
            LaneExit::End | LaneExit::Indirect => {
                return Err(format!("block B{b} exits function directly inside BVH loop"));
            }
            _ => {}
        }
    }
    if exit_edges.len() != 1 {
        return Err(format!("expected 1 loop exit edge, found {exit_edges:?}"));
    }
    let (latch, exit) = exit_edges[0];
    // Verify `latch` branches both to `exit` and back inside `loop_blocks`
    // (GFX10 BVH loops branch to a 1-inst `s_and_b32/64 exec` back-edge block
    // that falls through to `header`!).
    let latch_succs = match st.exits[latch] {
        LaneExit::Branch { taken, not_taken, .. } => [taken, not_taken],
        _ => return Err("latch is not a conditional branch".to_owned()),
    };
    if !latch_succs.iter().any(|s| loop_blocks.contains(s)) {
        return Err("exit latch does not stay in loop".to_owned());
    }

    // 3. Extract `image_bvh64_intersect_ray` operands & results.
    let bvh_inst = ir.inst(bvh_site);
    let Fields::Image { data, addr, .. } = &bvh_inst.fields else {
        return Err("not an image instruction".to_owned());
    };
    let mut addr_regs = Vec::new();
    for a in addr {
        if let Operand::Vector { reg, dwords } = *a {
            addr_regs.extend((0..dwords).map(|k| reg + u16::from(k)));
        }
    }
    if addr_regs.len() != 12 {
        return Err(format!("expected 12 addr VGPRs, got {}", addr_regs.len()));
    }
    let Operand::Vector { reg: bvh_dst_reg, .. } = *data else {
        return Err("bvh result is not vector".to_owned());
    };
    let bvh_addr: Vec<Value> = addr_regs
        .iter()
        .map(|&r| bvh_inst.read(Reg::V(r)).ok_or_else(|| format!("missing v{r} read")))
        .collect::<Result<_, _>>()?;
    let bvh_res: [Value; 4] = [0, 1, 2, 3]
        .map(|k| bvh_inst.write(Reg::V(bvh_dst_reg + k)).ok_or("missing bvh dst"))
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|s| s.to_owned())?
        .try_into()
        .unwrap();

    // Trace `tmax`, `origin`, `dir` back to `header` PHIs (or pre-loop invariants).
    let (tmax_val, tmax_is_phi) = ir
        .trace_ray_input(bvh_addr[2], header, &loop_blocks)
        .ok_or_else(|| "cannot trace tmax to header PHI".to_owned())?;
    let tmax_phi = tmax_is_phi.then_some(tmax_val);
    let mut origin_vals = [Value(0); 3];
    let mut dir_vals = [Value(0); 3];
    for c in 0..3 {
        origin_vals[c] = ir
            .trace_ray_input(bvh_addr[3 + c], header, &loop_blocks)
            .ok_or_else(|| format!("cannot trace origin[{c}] to header PHI"))?
            .0;
        dir_vals[c] = ir
            .trace_ray_input(bvh_addr[6 + c], header, &loop_blocks)
            .ok_or_else(|| format!("cannot trace dir[{c}] to header PHI"))?
            .0;
    }

    // 4. Trace TLAS table descriptor `(table_root_slot, table_dword)` & `(s_tlas_lo, s_tlas_hi)`.
    let tlas_info = trace_tlas_source(parts, ir, bvh_addr[0], header, &loop_blocks)?;

    // 5. Find leaf/instance-fetch block (`global_load_dwordx4` right after `bvh_inst`)
    //    to identify `v_inst48`, `cur_inst`, `cur_tri`.
    let leaf_info = find_leaf_fetch_info(ir, bvh_site, header, &loop_blocks)?;

    // 6. Find instance block (`kind == 6`): extract `instance_mask` & `cull/opacity flags`.
    let inst_block_info = find_instance_block_info(ir, &leaf_info, &loop_blocks)?;

    // 7. Find triangle-hit block (`v_rcp_f32` of `bvh_res[1]`): extract `tmin`,
    //    `accept_first_hit`, committed hit PHIs, and optional non-opaque `Callback`.
    let tri_info = find_triangle_hit_info(
        parts,
        ir,
        header,
        latch,
        &loop_blocks,
        bvh_res,
        tmax_phi,
        &leaf_info,
        &inst_block_info,
    )?;

    // Combine constant ray flags.
    let mut const_ray_flags = inst_block_info.cull_flags;
    if tri_info.callback.is_none() {
        const_ray_flags |= if tri_info.cull_non_opaque {
            ray_flag::CULL_NON_OPAQUE
        } else if tri_info.cull_opaque {
            ray_flag::CULL_OPAQUE
        } else {
            ray_flag::FORCE_OPAQUE
        };
    } else {
        const_ray_flags |= inst_block_info.opacity_flags;
    }
    if tri_info.accept_first_hit {
        const_ray_flags |= ray_flag::ACCEPT_FIRST_HIT_AND_END_SEARCH;
    }

    Ok(LoopCandidate {
        is_bvh32: false,
        bvh_site,
        header,
        latch,
        exit,
        loop_blocks,
        entry_preds,
        origin_vals,
        dir_vals,
        tmax_val,
        tmax_phi,
        active_mask: None,
        tlas_info,
        inst_block_info,
        tri_info,
        const_ray_flags,
        tlas_root_load: None,
        bvh32_preloop_regs: Vec::new(),
        bvh32_preloop_dead: Vec::new(),
    })
}

/// Steps 1..7 for Template B (`image_bvh_intersect_ray`): wave-shared outer TLAS
/// loop (`outer_header`, `outer_blocks`) wrapping a per-lane inner BLAS loop
/// (`inner_header`, `inner_blocks`).
fn analyze_bvh32_structure(
    parts: &Parts<'_>,
    ir: &IrIndex<'_>,
    outer_bvh: Site,
    outer_header: usize,
    outer_blocks: HashSet<usize>,
    claimed_blocks: &HashSet<usize>,
) -> Result<LoopCandidate, String> {
    let p = parts.p;
    let st = parts.st;

    // 1. Verify no overlap with previously claimed loops and find the unique
    //    inner `image_bvh_intersect_ray` loop nested strictly inside `outer_blocks`.
    if outer_blocks.iter().any(|b| claimed_blocks.contains(b)) {
        return Err("overlaps an already-lifted loop".to_owned());
    }
    let mut inner_bvh_opt = None;
    for &b in &outer_blocks {
        for (i, inst) in p.blocks[b].insts.iter().enumerate() {
            if inst.name() == "image_bvh_intersect_ray" && (b, i) != outer_bvh {
                inner_bvh_opt = Some((b, i));
            }
        }
    }
    let inner_bvh = inner_bvh_opt.ok_or("cannot find inner image_bvh_intersect_ray")?;
    let (_inner_header, inner_blocks) = ir
        .innermost_loop_containing(inner_bvh.0)
        .ok_or("inner image_bvh_intersect_ray not inside a natural loop")?;
    if !inner_blocks.is_subset(&outer_blocks) || inner_blocks.len() >= outer_blocks.len() {
        return Err("inner bvh32 loop is not strictly nested inside outer loop".to_owned());
    }

    // 2. Entry preds and single exit target block (Template B loops may have 1..3
    //    exit latches — box-node exit & post-BLAS pop-stack exits — often via
    //    1-instruction `s_branch label_exit` trampoline blocks, all jumping to
    //    the SAME single `exit` block!).
    let mut outer_blocks = outer_blocks;
    loop {
        let mut to_add = Vec::new();
        for &b in &outer_blocks {
            let succs: Vec<usize> = match st.exits[b] {
                LaneExit::Jump(t) => vec![t],
                LaneExit::Branch { taken, not_taken, .. } => vec![taken, not_taken],
                _ => vec![],
            };
            for t in succs {
                if outer_blocks.contains(&t) || claimed_blocks.contains(&t) {
                    continue;
                }
                if let LaneExit::Jump(next) = st.exits[t]
                    && next != t
                    && !outer_blocks.contains(&next)
                    && p.blocks[t].preds.iter().all(|pr| outer_blocks.contains(pr))
                    && p.blocks[t]
                        .insts
                        .iter()
                        .all(|inst| matches!(inst.name(), "s_branch" | "s_nop"))
                {
                    to_add.push(t);
                }
            }
        }
        if to_add.is_empty() {
            break;
        }
        for t in to_add {
            outer_blocks.insert(t);
        }
    }

    let entry_preds: Vec<usize> = p.blocks[outer_header]
        .preds
        .iter()
        .copied()
        .filter(|q| !outer_blocks.contains(q) && ir.rpo[*q] != usize::MAX)
        .collect();
    if entry_preds.is_empty() {
        return Err("no reachable entry predecessor outside outer loop".to_owned());
    }

    let mut exit_edges: Vec<(usize, usize)> = Vec::new();
    for &b in &outer_blocks {
        match st.exits[b] {
            LaneExit::Jump(t) if !outer_blocks.contains(&t) => exit_edges.push((b, t)),
            LaneExit::Branch { taken, not_taken, .. } => {
                if !outer_blocks.contains(&taken) {
                    exit_edges.push((b, taken));
                }
                if !outer_blocks.contains(&not_taken) {
                    exit_edges.push((b, not_taken));
                }
            }
            LaneExit::End | LaneExit::Indirect => {
                return Err(format!("block B{b} exits function directly inside bvh32 loop"));
            }
            _ => {}
        }
    }
    if exit_edges.is_empty() {
        return Err("outer bvh32 loop has no exit edge".to_owned());
    }
    let exit = exit_edges[0].1;
    if !exit_edges.iter().all(|&(_, t)| t == exit) {
        return Err(format!("outer bvh32 loop exits to multiple targets: {exit_edges:?}"));
    }
    // Prefer the exit latch with highest RPO (the post-BLAS pop-stack exit latch).
    let latch = exit_edges
        .iter()
        .map(|&(b, _)| b)
        .max_by_key(|&b| ir.rpo[b])
        .unwrap();

    // 3. Extract outer (11 addr VGPRs + 4 rsrc SGPRs) and inner `image_bvh_intersect_ray` operands.
    let outer_inst = ir.inst(outer_bvh);
    let Fields::Image { addr: outer_addr_ops, rsrc: outer_rsrc, .. } = &outer_inst.fields else {
        return Err("outer bvh32 not an image instruction".to_owned());
    };
    let mut outer_addr_regs = Vec::new();
    for a in outer_addr_ops {
        if let Operand::Vector { reg, dwords } = *a {
            outer_addr_regs.extend((0..dwords).map(|k| reg + u16::from(k)));
        }
    }
    if outer_addr_regs.len() != 11 {
        return Err(format!("expected 11 outer bvh32 addr VGPRs, got {}", outer_addr_regs.len()));
    }
    let outer_addr: Vec<Value> = outer_addr_regs
        .iter()
        .map(|&r| outer_inst.read(Reg::V(r)).ok_or_else(|| format!("missing outer v{r} read")))
        .collect::<Result<_, _>>()?;
    let outer_rsrc_lo = read_op_word(outer_inst, outer_rsrc, 0)
        .ok_or("missing outer bvh32 rsrc word 0")?;

    let inner_inst = ir.inst(inner_bvh);
    let Fields::Image { data: inner_data, addr: inner_addr_ops, .. } = &inner_inst.fields else {
        return Err("inner bvh32 not an image instruction".to_owned());
    };
    let Operand::Vector { reg: inner_dst_reg, .. } = *inner_data else {
        return Err("inner bvh32 result is not vector".to_owned());
    };
    let inner_bvh_res: [Value; 4] = [0, 1, 2, 3]
        .map(|k| inner_inst.write(Reg::V(inner_dst_reg + k)).ok_or("missing inner bvh32 dst"))
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|s| s.to_owned())?
        .try_into()
        .unwrap();
    let mut inner_addr_regs = Vec::new();
    for a in inner_addr_ops {
        if let Operand::Vector { reg, dwords } = *a {
            inner_addr_regs.extend((0..dwords).map(|k| reg + u16::from(k)));
        }
    }
    if inner_addr_regs.len() != 11 {
        return Err(format!("expected 11 inner bvh32 addr VGPRs, got {}", inner_addr_regs.len()));
    }
    let inner_v_node = inner_inst
        .read(Reg::V(inner_addr_regs[0]))
        .ok_or("missing inner v_node read")?;

    // Trace `tmax`, `origin`, `dir` from outer `image_bvh_intersect_ray`!
    // Layout: `[v_node, v_tmax, orig_x, orig_y, orig_z, dir_x, dir_y, dir_z, inv_dx, inv_dy, inv_dz]`.
    let (tmax_val, tmax_is_phi) = ir
        .trace_ray_input(outer_addr[1], outer_header, &outer_blocks)
        .ok_or("cannot trace outer bvh32 tmax")?;
    let tmax_phi = tmax_is_phi.then_some(tmax_val);
    let mut origin_vals = [Value(0); 3];
    let mut dir_vals = [Value(0); 3];
    for c in 0..3 {
        origin_vals[c] = ir
            .trace_ray_input(outer_addr[2 + c], outer_header, &outer_blocks)
            .ok_or_else(|| format!("cannot trace outer bvh32 origin[{c}]"))?
            .0;
        dir_vals[c] = ir
            .trace_ray_input(outer_addr[5 + c], outer_header, &outer_blocks)
            .ok_or_else(|| format!("cannot trace outer bvh32 dir[{c}]"))?
            .0;
    }

    // Extract scalar `cur_inst` (`s_node` feeding `v_mov_b32 v_node, s_node` -> `outer_addr[0]`)!
    let s_node_raw = ir.strip_mov(outer_addr[0]);
    let s_node_phi = ir
        .trace_to_header_phi(s_node_raw, outer_header, &outer_blocks)
        .ok_or("cannot trace outer bvh32 s_node to outer_header PHI")?;

    // Find per-lane active mask (`v_and_b32 v_tmp, s_active, v_lshlrev_b32(v_mbcnt, 1)`) in `outer_header`!
    let (active_mask, mut bvh32_preloop_regs) =
        find_bvh32_active_mask_and_preloop(ir, st, outer_header, &outer_blocks);

    // 4. Trace TLAS source & pre-loop `s_load_dword s_root, [TLAS + 48]`!
    let (tlas_info, tlas_root_load) =
        trace_tlas_source_bvh32(parts, ir, outer_rsrc_lo, s_node_phi, outer_header, &outer_blocks)?;

    // Also record pre-loop `v_writelane_b32 v_stack, 0, 12/13/14` stack VGPR (and its chain
    // of `v_writelane_b32` sites feeding only `outer_blocks`) for dead pre-loop cleanup AND
    // cross-query liveness pruning!
    let mut bvh32_preloop_dead: Vec<Site> = Vec::new();
    let mut wl_seen: HashSet<Site> = HashSet::new();
    for phi in &p.blocks[outer_header].phis {
        if matches!(phi.reg, Reg::V(_))
            && let Some(ev) = ir.header_phi_entry_val(phi.value, &outer_blocks)
        {
            bvh32_preloop_regs.push(ev);
            let mut wl_work = vec![ev];
            while let Some(v) = wl_work.pop() {
                if let Some(&s) = ir.def_inst.get(&v)
                    && !outer_blocks.contains(&s.0)
                    && ir.inst(s).name() == "v_writelane_b32"
                    && wl_seen.insert(s)
                {
                    let only_chain = ir.inst_uses.get(&v).is_none_or(|us| {
                        us.iter().all(|&u| {
                            outer_blocks.contains(&u.0)
                                || wl_seen.contains(&u)
                                || ir.inst(u).name() == "v_writelane_b32"
                        })
                    }) && ir.phi_uses.get(&v).is_none_or(|ps| {
                        ps.iter().all(|&(pb, _)| outer_blocks.contains(&pb))
                    });
                    if only_chain {
                        bvh32_preloop_dead.push(s);
                        for &(_, rv) in &ir.inst(s).reads {
                            wl_work.push(rv);
                        }
                    }
                }
            }
        }
    }

    // 5. Collect outer instance `dw0_vals`, scalar `cur_inst_vals`, and inner `cur_tri_vals`!
    let leaf_info = find_leaf_fetch_info_bvh32(
        ir,
        inner_bvh,
        inner_v_node,
        s_node_phi,
        outer_header,
        &outer_blocks,
        &inner_blocks,
    )?;

    // 6. Extract scalar instance mask (in `outer_blocks \ inner_blocks`) & `v_bfi_b32 ..., 60, ...` flags!
    let inst_block_info = find_instance_block_info_bvh32(ir, &leaf_info, &outer_blocks, &inner_blocks)?;

    // 7. Find triangle-hit block & optional non-opaque callback inside `inner_blocks`
    //    (tracing PHIs all the way back to `outer_header`!).
    let tri_info = find_triangle_hit_info(
        parts,
        ir,
        outer_header,
        latch,
        &outer_blocks,
        inner_bvh_res,
        tmax_phi,
        &leaf_info,
        &inst_block_info,
    )?;

    // Combine constant ray flags.
    let mut const_ray_flags = inst_block_info.cull_flags;
    if tri_info.callback.is_none() {
        const_ray_flags |= if tri_info.cull_non_opaque {
            ray_flag::CULL_NON_OPAQUE
        } else if tri_info.cull_opaque {
            ray_flag::CULL_OPAQUE
        } else {
            ray_flag::FORCE_OPAQUE
        };
    } else {
        const_ray_flags |= inst_block_info.opacity_flags;
    }
    if tri_info.accept_first_hit {
        const_ray_flags |= ray_flag::ACCEPT_FIRST_HIT_AND_END_SEARCH;
    }

    Ok(LoopCandidate {
        is_bvh32: true,
        bvh_site: outer_bvh,
        header: outer_header,
        latch,
        exit,
        loop_blocks: outer_blocks,
        entry_preds,
        origin_vals,
        dir_vals,
        tmax_val,
        tmax_phi,
        active_mask,
        tlas_info,
        inst_block_info,
        tri_info,
        const_ray_flags,
        tlas_root_load,
        bvh32_preloop_regs,
        bvh32_preloop_dead,
    })
}

/// Steps 8..10: Verifies live-outs, attribute loads, and dead pre-loop setup
/// for `cand`, ignoring `other_skipped` (non-callback blocks of other active
/// candidates) and `other_dead_sites` (their dead pre-loop stack-init chains)
/// while still seeding `other_seeds` (their lifted entry inputs).
fn finalize_candidate(
    parts: &Parts<'_>,
    ir: &IrIndex<'_>,
    cand: &LoopCandidate,
    other_skipped: &HashSet<usize>,
    other_dead_sites: &HashSet<Site>,
    other_seeds: &[(Value, usize)],
) -> Result<FinalizedCandidate, String> {
    let p = parts.p;
    let st = parts.st;

    // 8. Identify EVERY genuinely live-out SSA value defined in `loop_blocks` and
    //    used outside `loop_blocks`, and verify every single one is accounted for!
    let (live_outs, accumulators, committed_inst_vals, committed_tri_vals) = classify_live_outs(
        ir,
        st,
        cand.header,
        cand.latch,
        cand.exit,
        &cand.loop_blocks,
        other_skipped,
        other_dead_sites,
        other_seeds,
        cand.tmax_phi,
        &cand.tri_info,
    )?;

    // 9. Identify ALL `global_load_dword*` attribute loads (both candidate loads
    //    inside `callback` and committed loads outside `loop_blocks`), and verify
    //    there are ZERO unrecognized BVH memory loads (e.g. vertex position fetch
    //    `0x43312210`)!
    let mut attr_loads = Vec::new();
    let mut dead_sites_raw = Vec::new();

    // 9a. Candidate attribute loads inside callback (if any).
    if let Some(cb) = &cand.tri_info.callback {
        let cb_sites = callback_sites(p, cb);
        let cand_inst_set: HashSet<Value> = cb.cand_insts.iter().copied().collect();
        let cand_tri_set: HashSet<Value> = cb.cand_tris.iter().copied().collect();
        find_attr_loads(
            ir,
            st,
            &cb_sites,
            &cand.tlas_info,
            &cand_inst_set,
            &cand_tri_set,
            true,
            &mut attr_loads,
            &mut dead_sites_raw,
        )?;
    }

    // 9b. Committed attribute loads outside `loop_blocks` (ignoring other skipped loops).
    let post_sites: Vec<Site> = (0..p.blocks.len())
        .filter(|b| !cand.loop_blocks.contains(b) && !other_skipped.contains(b))
        .flat_map(|b| (0..p.blocks[b].insts.len()).map(move |i| (b, i)))
        .collect();
    find_attr_loads(
        ir,
        st,
        &post_sites,
        &cand.tlas_info,
        &committed_inst_vals,
        &committed_tri_vals,
        false,
        &mut attr_loads,
        &mut dead_sites_raw,
    )?;

    // 10. Find dead pre-loop setup instructions (TLAS+48 root load, LDS stack init `ds_write_b32` + `v_mbcnt`).
    if !cand.is_bvh32 {
        collect_dead_preloop_sites(ir, &cand.tlas_info, cand.header, &cand.loop_blocks, &mut dead_sites_raw);
    }

    let dead_sites = dead_sites_raw.into_iter().map(|s| (s, 0u32)).collect();
    Ok(FinalizedCandidate {
        live_outs,
        accumulators,
        attr_loads,
        dead_sites,
        committed_inst_vals,
        committed_tri_vals,
    })
}

// ---------------------------------------------------------------------------
// Step 4: TLAS Source Tracing
// ---------------------------------------------------------------------------

enum TlasKind {
    Table((u8, u32)),
    Heap { const_off: u32, dynamic: Option<Value> },
}

struct TlasInfo {
    kind: TlasKind,
    load_site: Site,
    /// Masked TLAS VA low (`s_and_b32 ..., d0, 0xffffff00`).
    tlas_lo_vals: HashSet<Value>,
    /// Shifted TLAS base low (`s_lshr_b64 ..., [d0:d1], 8`) and its direct
    /// non-PHI register copies (used to identify cross-query merge PHIs).
    tlas_shr8_lo_vals: HashSet<Value>,
}

fn trace_tlas_source(
    parts: &Parts<'_>,
    ir: &IrIndex<'_>,
    bvh_ptr_lo: Value,
    header: usize,
    loop_blocks: &HashSet<usize>,
) -> Result<TlasInfo, String> {
    // `bvh_ptr_lo` is `v_add_co_u32(v_lshlrev_b64(cur_base, 5), cur_node)`.
    let add_site = *ir
        .def_inst
        .get(&bvh_ptr_lo)
        .ok_or("bvh ptr_lo has no def inst")?;
    let add_inst = ir.inst(add_site);
    let Fields::Valu(add_v) = &add_inst.fields else {
        return Err("bvh ptr_lo def is not VALU".to_owned());
    };
    let mut cur_base_val = None;
    for op in &add_v.src {
        if let Some(sv) = read_op(add_inst, op)
            && let Some(&shl_site) = ir.def_inst.get(&sv)
        {
            let shl_inst = ir.inst(shl_site);
            if shl_inst.name() == "v_lshlrev_b64"
                && let Fields::Valu(shl_v) = &shl_inst.fields
                && shl_v.src.len() >= 2
                && const_u32(&shl_v.src[0]) == Some(5)
            {
                cur_base_val = read_op_word(shl_inst, &shl_v.src[1], 0);
            }
        }
    }
    let cur_base_val = cur_base_val.ok_or("cannot find v_lshlrev_b64(..., 5) feeding bvh ptr")?;
    let base_phi = ir
        .trace_to_header_phi(cur_base_val, header, loop_blocks)
        .ok_or("cannot trace cur_base to header PHI")?;
    let entry_base = ir
        .header_phi_entry_val(base_phi, loop_blocks)
        .ok_or("cur_base PHI has no entry value")?;
    let tlas_base_lo = ir.strip_mov(entry_base);

    // `tlas_base_lo` comes from `s_lshr_b64 s[base_lo:base_hi], s[d0:d1], 8`.
    let shr_site = *ir
        .def_inst
        .get(&tlas_base_lo)
        .ok_or("tlas_base_lo has no def")?;
    trace_tlas_from_shr(parts, ir, shr_site)
}

/// Traces a Template B outer `image_bvh_intersect_ray`'s `rsrc[0]` (`tlas_base_lo`)
/// back through copies, `v_readlane_b32`/`v_readfirstlane_b32`, and `outer_header`
/// PHIs to `s_lshr_b64`, and also locates the pre-loop `s_load_dword [TLAS+48]`
/// feeding `s_node_phi`.
fn trace_tlas_source_bvh32(
    parts: &Parts<'_>,
    ir: &IrIndex<'_>,
    rsrc_lo: Value,
    s_node_phi: Value,
    outer_header: usize,
    outer_blocks: &HashSet<usize>,
) -> Result<(TlasInfo, Option<Site>), String> {
    let mut cur = rsrc_lo;
    let mut visited = HashSet::new();
    let mut shr_site = None;
    for _ in 0..32 {
        if !visited.insert(cur) {
            break;
        }
        if let Some(&(pb, pi)) = ir.def_phi.get(&cur) {
            if pb == outer_header {
                if let Some(ev) = ir.header_phi_entry_val(cur, outer_blocks) {
                    cur = ev;
                    continue;
                }
                break;
            }
            let blk = &ir.p.blocks[pb];
            if let Some(&arg) = blk
                .preds
                .iter()
                .zip(&blk.phis[pi].args)
                .find(|&(&pr, _)| ir.rpo[pr] < ir.rpo[pb])
                .map(|(_, a)| a)
            {
                cur = arg;
                continue;
            }
            break;
        }
        let Some(&site) = ir.def_inst.get(&cur) else {
            break;
        };
        let inst = ir.inst(site);
        match (inst.name(), &inst.fields) {
            ("s_lshr_b64", _) => {
                shr_site = Some(site);
                break;
            }
            ("s_mov_b32", Fields::Sop { src, .. }) if src.len() == 1 => {
                if let Some(n) = read_op(inst, &src[0]) {
                    cur = n;
                    continue;
                }
            }
            ("v_mov_b32" | "v_readfirstlane_b32" | "v_readlane_b32", Fields::Valu(val))
                if !val.src.is_empty() =>
            {
                if let Some(n) = read_op(inst, &val.src[0]) {
                    cur = n;
                    continue;
                }
            }
            _ => {}
        }
        break;
    }
    let shr_site = shr_site.ok_or("cannot trace bvh32 rsrc[0] back to s_lshr_b64")?;
    let tlas_info = trace_tlas_from_shr(parts, ir, shr_site)?;

    // Locate the pre-loop `s_load_dword s_root, [TLAS + 48]` feeding `s_node_phi`!
    let mut tlas_root_load = None;
    if let Some(entry_node) = ir.header_phi_entry_val(s_node_phi, outer_blocks) {
        let entry_node = ir.strip_mov(entry_node);
        if let Some(&ls) = ir.def_inst.get(&entry_node)
            && !outer_blocks.contains(&ls.0)
            && ir.inst(ls).name() == "s_load_dword"
        {
            // Verify every use of `entry_node` outside `outer_blocks` is ONLY `s_cmp_*` against 0!
            let safe = ir.inst_uses.get(&entry_node).is_none_or(|us| {
                us.iter().all(|&u| {
                    if outer_blocks.contains(&u.0) {
                        return true;
                    }
                    let ui = ir.inst(u);
                    matches!(ui.name(), "s_cmp_gt_i32" | "s_cmp_lt_i32" | "s_cmp_le_i32" | "s_cmp_ge_i32")
                        && matches!(&ui.fields, Fields::Sop { src, .. } if src.iter().any(|o| const_u32(o) == Some(0)))
                })
            });
            if safe {
                tlas_root_load = Some(ls);
            }
        }
    }

    Ok((tlas_info, tlas_root_load))
}

fn trace_tlas_from_shr(
    parts: &Parts<'_>,
    ir: &IrIndex<'_>,
    shr_site: Site,
) -> Result<TlasInfo, String> {
    let shr_inst = ir.inst(shr_site);
    if shr_inst.name() != "s_lshr_b64" {
        return Err(format!("expected s_lshr_b64 for tlas_base, got {}", shr_inst.name()));
    }
    let Fields::Sop { src, dst, .. } = &shr_inst.fields else {
        return Err("s_lshr_b64 not Sop".to_owned());
    };
    let d0_raw = read_op_word(shr_inst, &src[0], 0).ok_or("missing s_lshr_b64 src lo")?;
    let d0 = ir.strip_mov(d0_raw);

    // `d0` is dword 0 of `s_load_dwordx4` (or `s_load_dwordx2`).
    let load_site = *ir.def_inst.get(&d0).ok_or("tlas d0 has no def")?;
    let load_inst = ir.inst(load_site);
    if !load_inst.name().starts_with("s_load_dword") {
        return Err(format!("expected s_load_dword* for TLAS descriptor, got {}", load_inst.name()));
    }
    let addr = parts
        .res
        .scalar
        .iter()
        .find(|&&(s, _)| s == load_site)
        .map(|&(_, a)| a)
        .ok_or("TLAS s_load not in res.scalar")?;
    let rp = parts
        .native
        .layout
        .get(addr.param)
        .copied()
        .ok_or("TLAS address param out of range")?;
    let kind = if rp.root == RootType::Table && addr.dynamic.is_none() && addr.offset.is_multiple_of(4) {
        TlasKind::Table((rp.slot, addr.offset / 4))
    } else if rp.root == RootType::ResourceHeap {
        TlasKind::Heap {
            const_off: addr.offset,
            dynamic: addr.dynamic,
        }
    } else {
        return Err(format!(
            "TLAS load not a supported table/heap source: root={:?} off={} dyn={:?}",
            rp.root, addr.offset, addr.dynamic
        ));
    };

    // Collect `d0` of `load_inst` and its masked VA forms:
    //  (1) `s_and_b32 ..., d0_copy, 0xffffff00`
    //  (2) `s_lshl_b64 ..., [base_lo_copy, _], 8` (Template B!)
    let Fields::Smem { data: Some(Operand::Scalar { code: ld_reg, dwords: ld_dw }), .. } =
        load_inst.fields
    else {
        return Err("TLAS s_load has non-scalar data".to_owned());
    };
    if ld_dw < 2 {
        return Err("TLAS s_load < 2 dwords".to_owned());
    }
    let ld_d0 = load_inst.write(Reg::S(ld_reg)).ok_or("missing ld_d0")?;

    let mut tlas_lo_vals = HashSet::new();
    let mut d0_copies = vec![ld_d0];
    let mut idx = 0;
    while idx < d0_copies.len() {
        let v = d0_copies[idx];
        idx += 1;
        if let Some(uses) = ir.inst_uses.get(&v) {
            for &u in uses {
                let ui = ir.inst(u);
                if ui.name() == "s_mov_b32"
                    && let Some(w) = primary_write(ui)
                    && !d0_copies.contains(&w)
                {
                    d0_copies.push(w);
                }
            }
        }
    }
    for &v in &d0_copies {
        if let Some(uses) = ir.inst_uses.get(&v) {
            for &u in uses {
                let ui = ir.inst(u);
                if ui.name() == "s_and_b32"
                    && let Fields::Sop { src, .. } = &ui.fields
                    && src.iter().any(|o| const_u32(o) == Some(0xffff_ff00))
                    && let Some(w) = primary_write(ui)
                {
                    tlas_lo_vals.insert(w);
                }
            }
        }
    }

    // Also collect `s_lshl_b64 ..., [base_lo_copy, _], 8` from `shr_site` dst0,
    // and track direct non-PHI copies of `base_lo0` (`tlas_shr8_lo_vals`) for
    // cross-query Near+Far merge detection!
    let mut tlas_shr8_lo_vals = HashSet::new();
    if let Some(Operand::Scalar { code: shr_dst_reg, .. }) = *dst
        && let Some(base_lo0) = shr_inst.write(Reg::S(shr_dst_reg))
    {
        // Direct non-PHI copy closure for `tlas_shr8_lo_vals`.
        let mut shr_work = vec![base_lo0];
        tlas_shr8_lo_vals.insert(base_lo0);
        while let Some(bv) = shr_work.pop() {
            if let Some(uses) = ir.inst_uses.get(&bv) {
                for &u in uses {
                    let ui = ir.inst(u);
                    if matches!(ui.name(), "s_mov_b32" | "v_mov_b32" | "v_readfirstlane_b32" | "v_readlane_b32")
                        && ui.reads.iter().any(|&(r, rv)| rv == bv && is_explicit_read(ui, r))
                        && let Some(w) = primary_write(ui)
                        && tlas_shr8_lo_vals.insert(w)
                    {
                        shr_work.push(w);
                    }
                }
            }
        }

        let mut base_copies = vec![base_lo0];
        let mut seen_base = HashSet::from([base_lo0]);
        let mut bi = 0;
        while bi < base_copies.len() {
            let bv = base_copies[bi];
            bi += 1;
            if let Some(uses) = ir.inst_uses.get(&bv) {
                for &u in uses {
                    let ui = ir.inst(u);
                    if matches!(ui.name(), "s_mov_b32" | "v_mov_b32" | "v_readfirstlane_b32" | "v_readlane_b32")
                        && let Some(w) = primary_write(ui)
                        && seen_base.insert(w)
                    {
                        base_copies.push(w);
                    } else if ui.name() == "s_lshl_b64"
                        && let Fields::Sop { src: shl_src, dst: Some(Operand::Scalar { code: shl_dst, .. }), .. } = &ui.fields
                        && shl_src.len() >= 2
                        && const_u32(&shl_src[1]) == Some(8)
                        && read_op_word(ui, &shl_src[0], 0) == Some(bv)
                        && let Some(w) = ui.write(Reg::S(*shl_dst))
                    {
                        tlas_lo_vals.insert(w);
                    }
                }
            }
            if let Some(puses) = ir.phi_uses.get(&bv) {
                for &(pb, pi) in puses {
                    let pv = ir.p.blocks[pb].phis[pi].value;
                    if seen_base.insert(pv) {
                        base_copies.push(pv);
                    }
                }
            }
        }
    }

    let mut work: Vec<Value> = tlas_lo_vals.iter().copied().collect();
    while let Some(v) = work.pop() {
        if let Some(uses) = ir.inst_uses.get(&v) {
            for &u in uses {
                let ui = ir.inst(u);
                if matches!(ui.name(), "s_mov_b32" | "v_mov_b32" | "v_readfirstlane_b32" | "v_readlane_b32")
                    && let Some(w) = primary_write(ui)
                    && tlas_lo_vals.insert(w)
                {
                    work.push(w);
                }
            }
        }
    }

    Ok(TlasInfo {
        kind,
        load_site,
        tlas_lo_vals,
        tlas_shr8_lo_vals,
    })
}

/// Finds the Template B per-lane active mask (`v_and_b32 v_tmp, s_active, v_lshlrev_b32(v_mbcnt, 1)`)
/// in `outer_header` and returns `(Some(s_active_entry_mask_val), preloop_regs_to_clean)`.
fn find_bvh32_active_mask_and_preloop(
    ir: &IrIndex<'_>,
    st: &crate::structure::Structured,
    outer_header: usize,
    outer_blocks: &HashSet<usize>,
) -> (Option<Value>, Vec<Value>) {
    let mut preloop_regs = Vec::new();
    let blk = &ir.p.blocks[outer_header];
    let mut lane_bit_vals: HashSet<Value> = HashSet::new();
    for inst in &blk.insts {
        if inst.name() == "v_lshlrev_b32"
            && let Fields::Valu(v) = &inst.fields
            && v.src.len() >= 2
            && const_u32(&v.src[1]) == Some(1)
            && let Some(w) = primary_write(inst)
        {
            lane_bit_vals.insert(w);
            if let Some(mb) = read_op(inst, &v.src[0]) {
                preloop_regs.push(mb);
            }
        }
    }
    for inst in &blk.insts {
        if inst.name() == "v_and_b32"
            && let Fields::Valu(v) = &inst.fields
            && v.src.len() >= 2
        {
            let a = read_op(inst, &v.src[0]);
            let b = read_op(inst, &v.src[1]);
            let s_act = if b.is_some_and(|x| lane_bit_vals.contains(&x)) {
                a
            } else if a.is_some_and(|x| lane_bit_vals.contains(&x)) {
                b
            } else {
                continue;
            };
            if let Some(sa) = s_act
                && let Some(sa_phi) = ir.trace_to_header_phi(sa, outer_header, outer_blocks)
                && let Some(entry_act) = ir.header_phi_entry_val(sa_phi, outer_blocks)
            {
                let m = if st.masks.contains_key(&entry_act) {
                    Some(entry_act)
                } else {
                    let s = ir.strip_mov(entry_act);
                    st.masks.contains_key(&s).then_some(s)
                };
                if m.is_some() {
                    return (m, preloop_regs);
                }
            }
        }
    }
    (None, preloop_regs)
}

// ---------------------------------------------------------------------------
// Step 5: Leaf / Instance Fetch Block
// ---------------------------------------------------------------------------

struct LeafFetchInfo {
    /// `inst_dwords[0]` plus any forward PHIs/copies inside `loop_blocks` (not crossing `header`).
    dw0_vals: HashSet<Value>,
    /// `cur_inst` VGPR/SGPR plus forward PHIs/copies inside `loop_blocks`.
    cur_inst_vals: HashSet<Value>,
    /// `cur_tri` VGPR written when `kind != 6` plus forward PHIs/copies inside `loop_blocks`.
    cur_tri_vals: HashSet<Value>,
    /// Triangle dword 12 (`tri_dw12`, loaded via `global_load_dword [tri+48]`), if separate from `dw0_vals`.
    tri_dw12_vals: HashSet<Value>,
}

/// Expands `root` forward through `v_mov_b32`, `s_mov_b32`, and PHIs inside `loop_blocks`
/// (stopping before `header` PHIs so we don't wrap around the back-edge).
fn expand_forward_in_loop(
    ir: &IrIndex<'_>,
    root: Value,
    header: usize,
    loop_blocks: &HashSet<usize>,
) -> HashSet<Value> {
    let mut set = HashSet::from([root]);
    let mut work = vec![root];
    while let Some(v) = work.pop() {
        if let Some(uses) = ir.inst_uses.get(&v) {
            for &u in uses {
                if !loop_blocks.contains(&u.0) {
                    continue;
                }
                let ui = ir.inst(u);
                let is_mov = match (ui.name(), &ui.fields) {
                    ("v_mov_b32", Fields::Valu(val)) if val.src.len() == 1 => {
                        read_op(ui, &val.src[0]) == Some(v)
                    }
                    ("s_mov_b32", Fields::Sop { src, .. }) if src.len() == 1 => {
                        read_op(ui, &src[0]) == Some(v)
                    }
                    _ => false,
                };
                if is_mov
                    && let Some(w) = primary_write(ui)
                    && set.insert(w)
                {
                    work.push(w);
                }
            }
        }
        if let Some(puses) = ir.phi_uses.get(&v) {
            for &(pb, pi) in puses {
                if pb != header && loop_blocks.contains(&pb) {
                    let pv = ir.p.blocks[pb].phis[pi].value;
                    if set.insert(pv) {
                        work.push(pv);
                    }
                }
            }
        }
    }
    set
}

fn find_leaf_fetch_info_bvh32(
    ir: &IrIndex<'_>,
    inner_bvh: Site,
    inner_v_node: Value,
    s_node_phi: Value,
    outer_header: usize,
    outer_blocks: &HashSet<usize>,
    inner_blocks: &HashSet<usize>,
) -> Result<LeafFetchInfo, String> {
    // 1. Collect outer instance `s_load_dwordx4` dword 0 values in `outer_blocks \ inner_blocks`
    //    (skipping the transform-matrix loads at offsets 0x40/0x50/0x60!).
    let mut dw0_vals = HashSet::new();
    for &b in outer_blocks {
        if inner_blocks.contains(&b) {
            continue;
        }
        for inst in &ir.p.blocks[b].insts {
            if inst.name() == "s_load_dwordx4"
                && let Fields::Smem { data: Some(Operand::Scalar { code, .. }), soffset, offset, .. } = &inst.fields
                && *offset == 0
                && const_u32(soffset) == Some(0)
                && let Some(d0) = inst.write(Reg::S(*code))
            {
                dw0_vals.extend(expand_forward_in_loop(ir, d0, outer_header, outer_blocks));
            }
        }
    }
    if dw0_vals.is_empty() {
        return Err("no outer s_load_dwordx4 instance fetch in bvh32 loop".to_owned());
    }

    // 2. Collect `cur_inst_vals` from scalar `s_node_phi`!
    let cur_inst_vals = expand_forward_in_loop(ir, s_node_phi, outer_header, outer_blocks);

    // 3. Inside `inner_blocks` (dominated by `inner_bvh.0`), find the `global_load_dword`
    //    fetching `[tri_node + 48]` and its companion `v_mov_b32 v_cur_tri, inner_v_node`!
    let mut cur_tri_val = None;
    let mut tri_dw12_val = None;
    for &b in inner_blocks {
        if !ir.dominates(inner_bvh.0, b) {
            continue;
        }
        let blk = &ir.p.blocks[b];
        let mut blk_has_tri_load = false;
        for inst in &blk.insts {
            if inst.name() == "global_load_dword"
                && let Fields::Flat { addr: Some(addr_op), .. } = &inst.fields
                && let Some(alo) = read_op_word(inst, addr_op, 0)
            {
                let (_, off) = strip_const_byte_offset(ir, alo, 0);
                if off == 48 {
                    blk_has_tri_load = true;
                    tri_dw12_val = primary_write(inst);
                }
            }
        }
        if blk_has_tri_load {
            for inst in &blk.insts {
                if inst.name() == "v_mov_b32"
                    && let Fields::Valu(v) = &inst.fields
                    && v.src.len() == 1
                    && read_op(inst, &v.src[0]) == Some(inner_v_node)
                {
                    cur_tri_val = primary_write(inst);
                    break;
                }
            }
            if cur_tri_val.is_some() {
                break;
            }
        }
    }
    let cur_tri_val = cur_tri_val.ok_or("cannot find inner bvh32 cur_tri copy beside [tri+48] load")?;
    let cur_tri_vals = expand_forward_in_loop(ir, cur_tri_val, outer_header, outer_blocks);
    let tri_dw12_vals = tri_dw12_val
        .map(|v| expand_forward_in_loop(ir, v, outer_header, outer_blocks))
        .unwrap_or_default();

    Ok(LeafFetchInfo {
        dw0_vals,
        cur_inst_vals,
        cur_tri_vals,
        tri_dw12_vals,
    })
}

fn find_leaf_fetch_info(
    ir: &IrIndex<'_>,
    bvh_site: Site,
    header: usize,
    loop_blocks: &HashSet<usize>,
) -> Result<LeafFetchInfo, String> {
    // Inside `loop_blocks`, dominated by `bvh_site.0`, find the single
    // `global_load_dwordx4` that loads 4 dwords at `node_addr | 48`.
    let mut found = None;
    for &b in loop_blocks {
        if !ir.dominates(bvh_site.0, b) {
            continue;
        }
        let block = &ir.p.blocks[b];
        for (i, inst) in block.insts.iter().enumerate() {
            if inst.name() == "global_load_dwordx4" {
                if found.is_some() {
                    return Err("multiple global_load_dwordx4 inside BVH loop".to_owned());
                }
                found = Some((b, i));
            }
        }
    }
    let load_site = found.ok_or("no global_load_dwordx4 leaf/instance fetch in BVH loop")?;
    let load_inst = ir.inst(load_site);
    let Fields::Flat { dst: Some(Operand::Vector { reg, .. }), .. } = load_inst.fields else {
        return Err("leaf global_load_dwordx4 has non-vector dst".to_owned());
    };
    let inst_dwords: [Value; 4] = [0, 1, 2, 3]
        .map(|k| load_inst.write(Reg::V(reg + k)).ok_or("missing dwordx4 dst"))
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|s| s.to_owned())?
        .try_into()
        .unwrap();

    // In the same block as `load_site`, find `v_cmp_eq_u32 is_inst, 6, v_kind`
    // and the two `v_cndmask_b32` writing `cur_inst` (when true) and `cur_tri` (when false)!
    let blk = &ir.p.blocks[load_site.0];
    let mut is_inst_mask = None;
    let mut cur_node_val = None;
    for inst in &blk.insts {
        if inst.name() == "v_lshrrev_b32"
            && let Fields::Valu(v) = &inst.fields
            && v.src.len() >= 2
            && const_u32(&v.src[0]) == Some(3)
        {
            cur_node_val = read_op(inst, &v.src[1]);
        }
        if inst.name() == "v_cmp_eq_u32"
            && let Fields::Valu(v) = &inst.fields
            && v.src.len() >= 2
            && (const_u32(&v.src[0]) == Some(6) || const_u32(&v.src[1]) == Some(6))
        {
            is_inst_mask = primary_write(inst);
        }
    }
    let is_inst_mask = is_inst_mask.ok_or("cannot find v_cmp_eq_u32(..., 6, kind) in leaf fetch block")?;
    let cur_node_val = cur_node_val.ok_or("cannot find cur_node in leaf fetch block")?;

    let mut cur_inst_val = None;
    let mut cur_tri_val = None;
    for inst in &blk.insts {
        if inst.name() == "v_cndmask_b32"
            && let Fields::Valu(v) = &inst.fields
            && v.src.len() >= 3
            && read_op(inst, &v.src[2]) == Some(is_inst_mask)
        {
            let s0 = read_op(inst, &v.src[0]);
            let s1 = read_op(inst, &v.src[1]);
            if s1 == Some(cur_node_val) {
                cur_inst_val = primary_write(inst);
            } else if s0 == Some(cur_node_val) {
                cur_tri_val = primary_write(inst);
            }
        }
    }
    let cur_inst_val = cur_inst_val.ok_or("cannot find cur_inst cndmask in leaf fetch block")?;
    let cur_tri_val = cur_tri_val.ok_or("cannot find cur_tri cndmask in leaf fetch block")?;
    let dw0_vals = expand_forward_in_loop(ir, inst_dwords[0], header, loop_blocks);
    let cur_inst_vals = expand_forward_in_loop(ir, cur_inst_val, header, loop_blocks);
    let cur_tri_vals = expand_forward_in_loop(ir, cur_tri_val, header, loop_blocks);

    Ok(LeafFetchInfo {
        tri_dw12_vals: dw0_vals.clone(),
        dw0_vals,
        cur_inst_vals,
        cur_tri_vals,
    })
}

// ---------------------------------------------------------------------------
// Step 6: Instance Block (`kind == 6`): Mask & Cull/Opacity Flags
// ---------------------------------------------------------------------------

struct InstanceBlockInfo {
    mask: InstanceMask,
    /// `RAY_FLAG_CULL_BACK_FACING_TRIANGLES` / `CULL_FRONT` / `NONE`.
    cull_flags: u32,
    /// `RAY_FLAG_FORCE_OPAQUE` / `FORCE_NON_OPAQUE` / `NONE`.
    opacity_flags: u32,
    /// Optional dynamic `RAY_FLAG_*` register passed directly to `TraceRayInline`.
    dyn_ray_flags: Option<Value>,
    /// The `v_flags` value updated by `v_bfi_b32 ..., 60, ...` (or its final `v_bfi_b32 ..., 0xffffff80, ...`).
    flags_bfi_val: Value,
}

fn find_instance_block_info(
    ir: &IrIndex<'_>,
    leaf: &LeafFetchInfo,
    loop_blocks: &HashSet<usize>,
) -> Result<InstanceBlockInfo, String> {
    // 6a. Extract instance mask from uses of `leaf.inst_dwords[0]` (offset 48:
    //     bits[23:0]=InstanceID, bits[31:24]=InstanceMask) inside `loop_blocks`.
    //     NOTE: in the triangle block `inst_dwords[0]` is ALSO used as tri_dw12
    //     (`v_lshrrev_b32 ..., 7, inst_dw0` and `v_and_or_b32 ..., inst_dw0, 1, ...`),
    //     so filter specifically for mask tests on bits 24..31!
    let mut mask = None;
    'mask_search: for &dw0 in &leaf.dw0_vals {
        let Some(uses) = ir.inst_uses.get(&dw0) else { continue };
        for &u in uses {
            if !loop_blocks.contains(&u.0) {
                continue;
            }
            let inst = ir.inst(u);
            let Fields::Valu(v) = &inst.fields else {
                continue;
            };
            match inst.name() {
                "v_lshrrev_b32" if v.src.len() >= 2 => {
                    if let Some(shift) = const_u32(&v.src[0])
                        && (24..=31).contains(&shift)
                        && read_op(inst, &v.src[1]) == Some(dw0)
                    {
                        mask = Some(InstanceMask::Const(1u8 << (shift - 24)));
                        break 'mask_search;
                    }
                }
                "v_and_b32" if v.src.len() >= 2 => {
                    let other = if read_op(inst, &v.src[0]) == Some(dw0) {
                        &v.src[1]
                    } else if read_op(inst, &v.src[1]) == Some(dw0) {
                        &v.src[0]
                    } else {
                        continue;
                    };
                    let imm_opt = const_u32(other)
                        .or_else(|| read_op(inst, other).and_then(|x| ir.const_val(x)));
                    if let Some(imm) = imm_opt {
                        if imm != 0 && (imm & 0x00ff_ffff) == 0 {
                            mask = Some(InstanceMask::Const((imm >> 24) as u8));
                            break 'mask_search;
                        }
                    } else if let Some(sv) = read_op(inst, other) {
                        // Dynamic mask: check if `sv = raw_mask << 24`!
                        if let Some(&shl_site) = ir.def_inst.get(&sv) {
                            let shl_inst = ir.inst(shl_site);
                            let shifted = match (shl_inst.name(), &shl_inst.fields) {
                                ("s_lshl_b32", Fields::Sop { src, .. })
                                    if src.len() >= 2 && const_u32(&src[1]) == Some(24) =>
                                {
                                    read_op(shl_inst, &src[0])
                                }
                                ("v_lshlrev_b32", Fields::Valu(sv2))
                                    if sv2.src.len() >= 2 && const_u32(&sv2.src[0]) == Some(24) =>
                                {
                                    read_op(shl_inst, &sv2.src[1])
                                }
                                _ => None,
                            };
                            if let Some(raw) = shifted
                                && !ir.def_block.get(&raw).is_some_and(|b| loop_blocks.contains(b))
                            {
                                mask = Some(InstanceMask::Value(raw));
                                break 'mask_search;
                            }
                        }
                        if !ir.def_block.get(&sv).is_some_and(|b| loop_blocks.contains(b)) {
                            mask = Some(InstanceMask::ValueShr24(sv));
                            break 'mask_search;
                        }
                    }
                }
                "v_cmp_lt_u32" if v.src.len() >= 2 => {
                    // `K < dw0` where `K + 1 == 1 << N` (24 <= N <= 31), e.g. `0x00ffffff` -> 0xFF, `0x3fffffff` -> 0xC0!
                    if let Some(k) = const_u32(&v.src[0])
                        && read_op(inst, &v.src[1]) == Some(dw0)
                        && k >= 0x00ff_ffff
                        && k.wrapping_add(1).is_power_of_two()
                    {
                        let m = ((!k) >> 24) as u8;
                        if m != 0 {
                            mask = Some(InstanceMask::Const(m));
                            break 'mask_search;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mask = mask.ok_or("cannot determine instance mask in kind==6 block")?;
    let (cull_flags, opacity_flags, dyn_ray_flags, flags_bfi_val) =
        extract_cull_opacity_from_bfi60(ir, loop_blocks)?;

    Ok(InstanceBlockInfo {
        mask,
        cull_flags,
        opacity_flags,
        dyn_ray_flags,
        flags_bfi_val,
    })
}

/// Template B (`bvh32`) scalar instance mask extraction (in `outer_blocks \ inner_blocks`)
/// plus shared `v_bfi_b32(..., 60, ...)` cull & opacity extraction.
fn find_instance_block_info_bvh32(
    ir: &IrIndex<'_>,
    leaf: &LeafFetchInfo,
    outer_blocks: &HashSet<usize>,
    inner_blocks: &HashSet<usize>,
) -> Result<InstanceBlockInfo, String> {
    let mut mask = None;
    'mask_search: for &dw0 in &leaf.dw0_vals {
        let Some(uses) = ir.inst_uses.get(&dw0) else { continue };
        for &u in uses {
            if !outer_blocks.contains(&u.0) || inner_blocks.contains(&u.0) {
                continue;
            }
            let inst = ir.inst(u);
            let Fields::Sop { src, .. } = &inst.fields else {
                continue;
            };
            match inst.name() {
                "s_and_b32" if src.len() >= 2 => {
                    let other = if read_op(inst, &src[0]) == Some(dw0) {
                        &src[1]
                    } else if read_op(inst, &src[1]) == Some(dw0) {
                        &src[0]
                    } else {
                        continue;
                    };
                    let imm_opt = const_u32(other)
                        .or_else(|| read_op(inst, other).and_then(|x| ir.const_val(x)));
                    if let Some(imm) = imm_opt {
                        if imm != 0 && (imm & 0x00ff_ffff) == 0 {
                            mask = Some(InstanceMask::Const((imm >> 24) as u8));
                            break 'mask_search;
                        }
                    } else if let Some(sv) = read_op(inst, other) {
                        if let Some(&shl_site) = ir.def_inst.get(&sv) {
                            let shl_inst = ir.inst(shl_site);
                            if shl_inst.name() == "s_lshl_b32"
                                && let Fields::Sop { src: ss, .. } = &shl_inst.fields
                                && ss.len() >= 2
                                && const_u32(&ss[1]) == Some(24)
                                && let Some(raw) = read_op(shl_inst, &ss[0])
                                && !ir.def_block.get(&raw).is_some_and(|b| outer_blocks.contains(b))
                            {
                                mask = Some(InstanceMask::Value(raw));
                                break 'mask_search;
                            }
                        }
                        if !ir.def_block.get(&sv).is_some_and(|b| outer_blocks.contains(b)) {
                            mask = Some(InstanceMask::ValueShr24(sv));
                            break 'mask_search;
                        }
                    }
                }
                // `s_cmp_lt_i32 dw0, 0` / `s_cmp_ge_i32 dw0, 0` / `s_cmp_gt_i32 0, dw0` -> bit 31 (`0x80`)!
                "s_cmp_lt_i32" | "s_cmp_ge_i32"
                    if src.len() >= 2
                        && read_op(inst, &src[0]) == Some(dw0)
                        && const_u32(&src[1]) == Some(0) =>
                {
                    mask = Some(InstanceMask::Const(0x80));
                    break 'mask_search;
                }
                "s_cmp_gt_i32" | "s_cmp_le_i32"
                    if src.len() >= 2
                        && const_u32(&src[0]) == Some(0)
                        && read_op(inst, &src[1]) == Some(dw0) =>
                {
                    mask = Some(InstanceMask::Const(0x80));
                    break 'mask_search;
                }
                // `s_lshr_b32 dst, dw0, shift` where `shift in 24..=31` (e.g. `s_lshr_b32 s0, s0, 30; s_and_b32 s0, 1, s0`)!
                "s_lshr_b32"
                    if src.len() >= 2
                        && read_op(inst, &src[0]) == Some(dw0)
                        && const_u32(&src[1]).is_some_and(|s| (24..=31).contains(&s)) =>
                {
                    let shift = const_u32(&src[1]).unwrap();
                    let mut m = 1u32 << (shift - 24);
                    // Check if shifted value is masked by a multi-bit constant (e.g. `s_and_b32 ..., k`)!
                    if let Some(w) = primary_write(inst)
                        && let Some(wuses) = ir.inst_uses.get(&w)
                    {
                        for &wu in wuses {
                            let wui = ir.inst(wu);
                            if wui.name() == "s_and_b32"
                                && let Fields::Sop { src: ws, .. } = &wui.fields
                                && ws.len() >= 2
                                && let Some(k) = const_u32(&ws[0]).or_else(|| const_u32(&ws[1]))
                            {
                                m = (k << (shift - 24)) & 0xff;
                                break;
                            }
                        }
                    }
                    if m != 0 {
                        mask = Some(InstanceMask::Const(m as u8));
                        break 'mask_search;
                    }
                }
                "s_bfe_u32" if src.len() >= 2 && read_op(inst, &src[0]) == Some(dw0) => {
                    if let Some(imm) = const_u32(&src[1]) {
                        let off = imm & 0x1f;
                        let width = (imm >> 16) & 0x7f;
                        if off >= 24 && (1..=8).contains(&width) {
                            let m = (((1u32 << width) - 1) << (off - 24)) & 0xff;
                            if m != 0 {
                                mask = Some(InstanceMask::Const(m as u8));
                                break 'mask_search;
                            }
                        }
                    }
                }
                "s_bitcmp1_b32" if src.len() >= 2 && read_op(inst, &src[0]) == Some(dw0) => {
                    if let Some(bit) = const_u32(&src[1])
                        && (24..=31).contains(&bit)
                    {
                        mask = Some(InstanceMask::Const(1u8 << (bit - 24)));
                        break 'mask_search;
                    }
                }
                "s_cmp_lt_u32" if src.len() >= 2 && read_op(inst, &src[1]) == Some(dw0) => {
                    let k_opt = const_u32(&src[0])
                        .or_else(|| read_op(inst, &src[0]).and_then(|x| ir.const_val(x)));
                    if let Some(k) = k_opt
                        && k >= 0x00ff_ffff
                        && k.wrapping_add(1).is_power_of_two()
                    {
                        let m = ((!k) >> 24) as u8;
                        if m != 0 {
                            mask = Some(InstanceMask::Const(m));
                            break 'mask_search;
                        }
                    }
                }
                "s_cmp_gt_u32" if src.len() >= 2 && read_op(inst, &src[0]) == Some(dw0) => {
                    let k_opt = const_u32(&src[1])
                        .or_else(|| read_op(inst, &src[1]).and_then(|x| ir.const_val(x)));
                    if let Some(k) = k_opt
                        && k >= 0x00ff_ffff
                        && k.wrapping_add(1).is_power_of_two()
                    {
                        let m = ((!k) >> 24) as u8;
                        if m != 0 {
                            mask = Some(InstanceMask::Const(m));
                            break 'mask_search;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mask = mask.ok_or("cannot determine scalar instance mask in bvh32 outer loop")?;
    let (cull_flags, opacity_flags, dyn_ray_flags, flags_bfi_val) =
        extract_cull_opacity_from_bfi60(ir, outer_blocks)?;

    Ok(InstanceBlockInfo {
        mask,
        cull_flags,
        opacity_flags,
        dyn_ray_flags,
        flags_bfi_val,
    })
}

/// Shared Step 6b: extracts cull & opacity flags (plus optional dynamic `RayFlags`)
/// from `v_bfi_b32 ..., 60, ...`.
fn extract_cull_opacity_from_bfi60(
    ir: &IrIndex<'_>,
    loop_blocks: &HashSet<usize>,
) -> Result<(u32, u32, Option<Value>, Value), String> {
    let mut bfi_site = None;
    for &b in loop_blocks {
        for (i, inst) in ir.p.blocks[b].insts.iter().enumerate() {
            if inst.name() == "v_bfi_b32"
                && let Fields::Valu(v) = &inst.fields
                && v.src.len() >= 3
                && const_u32(&v.src[0]) == Some(60)
            {
                bfi_site = Some((b, i));
                break;
            }
        }
    }
    let bfi_site = bfi_site.ok_or("cannot find v_bfi_b32(..., 60, ...) in instance block")?;
    let bfi_inst = ir.inst(bfi_site);
    let Fields::Valu(bfi_v) = &bfi_inst.fields else {
        unreachable!()
    };
    let flags_bfi_val = primary_write(bfi_inst).ok_or("missing bfi dst")?;
    let shl2_val = read_op(bfi_inst, &bfi_v.src[1]).ok_or("missing bfi src1")?;
    let shl2_site = *ir.def_inst.get(&shl2_val).ok_or("no def for bfi src1")?;
    let shl2_inst = ir.inst(shl2_site);
    if shl2_inst.name() != "v_lshlrev_b32" {
        return Err(format!("expected v_lshlrev_b32 feeding bfi 60, got {}", shl2_inst.name()));
    }
    let Fields::Valu(shl2_v) = &shl2_inst.fields else {
        unreachable!()
    };
    let packed_val = read_op(shl2_inst, &shl2_v.src[1]).ok_or("missing shl2 src1")?;
    let packed_site = *ir.def_inst.get(&packed_val).ok_or("no def for packed flags")?;
    let packed_inst = ir.inst(packed_site);

    // `packed_inst` is `v_and_or_b32 dst, cull_val, 3, opacity_op`
    // OR `v_or_b32 dst, opacity_op, v_and_b32(3, cull_val)`.
    let (cull_val, opacity_op) = match (packed_inst.name(), &packed_inst.fields) {
        ("v_and_or_b32", Fields::Valu(v)) if v.src.len() >= 3 && const_u32(&v.src[1]) == Some(3) => {
            (read_op(packed_inst, &v.src[0]).ok_or("missing and_or src0")?, v.src[2])
        }
        ("v_or_b32", Fields::Valu(v)) if v.src.len() >= 2 => {
            // Find which arm is `v_and_b32(..., 3, cull_val)`.
            let mut found = None;
            for (a, b) in [(0, 1), (1, 0)] {
                if let Some(av) = read_op(packed_inst, &v.src[a])
                    && let Some(&and_site) = ir.def_inst.get(&av)
                    && ir.inst(and_site).name() == "v_and_b32"
                    && let Fields::Valu(av2) = &ir.inst(and_site).fields
                    && av2.src.len() >= 2
                {
                    if const_u32(&av2.src[0]) == Some(3)
                        && let Some(cv) = read_op(ir.inst(and_site), &av2.src[1])
                    {
                        found = Some((cv, v.src[b]));
                    } else if const_u32(&av2.src[1]) == Some(3)
                        && let Some(cv) = read_op(ir.inst(and_site), &av2.src[0])
                    {
                        found = Some((cv, v.src[b]));
                    }
                }
            }
            found.ok_or("cannot parse v_or_b32 opacity/cull pattern")?
        }
        _ => return Err(format!("unexpected packed flags op: {}", packed_inst.name())),
    };

    let mut dyn_ray_flags = None;
    let opacity_flags = if let Some(c) = const_u32(&opacity_op) {
        match c {
            0 => ray_flag::NONE,
            4 => ray_flag::FORCE_OPAQUE,
            8 => ray_flag::FORCE_NON_OPAQUE,
            other => return Err(format!("unknown constant opacity bits {other}")),
        }
    } else {
        // Check if `opacity_op` comes from `v_cndmask_b32(inst_op, v_and_b32(12, v_lshlrev_b32(2, dyn_flags)), _)`
        // (dynamic `RayFlags` passed to `TraceRayInline`, e.g. `CS_RTShadowTrace32HQ`!).
        if let Some(ov) = read_op(packed_inst, &opacity_op)
            && let Some(&cm_site) = ir.def_inst.get(&ov)
            && ir.inst(cm_site).name() == "v_cndmask_b32"
            && let Fields::Valu(cm_v) = &ir.inst(cm_site).fields
            && cm_v.src.len() >= 2
        {
            for op in [&cm_v.src[0], &cm_v.src[1]] {
                if let Some(av) = read_op(ir.inst(cm_site), op)
                    && let Some(&asite) = ir.def_inst.get(&av)
                    && ir.inst(asite).name() == "v_and_b32"
                    && let Fields::Valu(av2) = &ir.inst(asite).fields
                    && av2.src.len() >= 2
                {
                    let inner = if const_u32(&av2.src[0]) == Some(12) {
                        read_op(ir.inst(asite), &av2.src[1])
                    } else if const_u32(&av2.src[1]) == Some(12) {
                        read_op(ir.inst(asite), &av2.src[0])
                    } else {
                        None
                    };
                    if let Some(shv) = inner
                        && let Some(&ssite) = ir.def_inst.get(&shv)
                        && ir.inst(ssite).name() == "v_lshlrev_b32"
                        && let Fields::Valu(sv2) = &ir.inst(ssite).fields
                        && sv2.src.len() >= 2
                        && const_u32(&sv2.src[0]) == Some(2)
                        && let Some(df) = read_op(ir.inst(ssite), &sv2.src[1])
                        && !ir.def_block.get(&df).is_some_and(|b| loop_blocks.contains(b))
                    {
                        dyn_ray_flags = Some(df);
                    }
                }
            }
        }
        // Register from `v_and_b32`/`s_and_b32 ..., 12, byte3(inst_dw1)` -> respect instance/geom flags!
        ray_flag::NONE
    };

    // `cull_val` comes from `v_mul_i32_i24 dst, K, inst_cull` (or dynamic cull when `dyn_ray_flags` is set).
    let cull_site = *ir.def_inst.get(&cull_val).ok_or("no def for cull_val")?;
    let cull_inst = ir.inst(cull_site);
    if cull_inst.name() != "v_mul_i32_i24" {
        return Err(format!("expected v_mul_i32_i24 for cull, got {}", cull_inst.name()));
    }
    let Fields::Valu(cv) = &cull_inst.fields else {
        unreachable!()
    };
    let cull_flags = if let Some(k) = const_u32(&cv.src[0]).or_else(|| const_u32(&cv.src[1])) {
        match k as i32 {
            0 => ray_flag::NONE,
            1 => ray_flag::CULL_BACK_FACING_TRIANGLES,
            -1 => ray_flag::CULL_FRONT_FACING_TRIANGLES,
            other => return Err(format!("unexpected cull multiplier {other}")),
        }
    } else if dyn_ray_flags.is_some() {
        // Dynamic cull bits are already carried in `dyn_ray_flags` passed to `TraceRayInline`!
        ray_flag::NONE
    } else {
        // Check for dynamic cull dir `v_max_i32(-1, v_bfe_i32(dyn_flags, 4, 2))`
        // (e.g. `CS_RTDistantLODLightShadow`)!
        let mut dyn_cull_flags = None;
        for op in [&cv.src[0], &cv.src[1]] {
            if let Some(mv) = read_op(cull_inst, op)
                && let Some(&msite) = ir.def_inst.get(&mv)
                && ir.inst(msite).name() == "v_max_i32"
                && let Fields::Valu(mv2) = &ir.inst(msite).fields
                && mv2.src.len() >= 2
            {
                let inner = if const_u32(&mv2.src[0]) == Some(u32::MAX) {
                    read_op(ir.inst(msite), &mv2.src[1])
                } else if const_u32(&mv2.src[1]) == Some(u32::MAX) {
                    read_op(ir.inst(msite), &mv2.src[0])
                } else {
                    None
                };
                if let Some(bv) = inner
                    && let Some(&bsite) = ir.def_inst.get(&bv)
                    && ir.inst(bsite).name() == "v_bfe_i32"
                    && let Fields::Valu(bv2) = &ir.inst(bsite).fields
                    && bv2.src.len() >= 3
                    && const_u32(&bv2.src[1]) == Some(4)
                    && const_u32(&bv2.src[2]) == Some(2)
                    && let Some(df) = read_op(ir.inst(bsite), &bv2.src[0])
                    && !ir.def_block.get(&df).is_some_and(|b| loop_blocks.contains(b))
                {
                    dyn_cull_flags = Some(df);
                }
            }
        }
        if let Some(df) = dyn_cull_flags {
            dyn_ray_flags = Some(df);
            ray_flag::NONE
        } else {
            return Err("dynamic cull multiplier not yet supported".to_owned());
        }
    };

    Ok((cull_flags, opacity_flags, dyn_ray_flags, flags_bfi_val))
}

// ---------------------------------------------------------------------------
// Step 7: Triangle Hit Block & Optional Non-Opaque Candidate Callback
// ---------------------------------------------------------------------------

struct TriHitInfo {
    tmin: TMin,
    accept_first_hit: bool,
    cull_non_opaque: bool,
    cull_opaque: bool,
    hit_tri_phi: Option<Value>,
    hit_inst_phi: Option<Value>,
    hit_u_phi: Option<Value>,
    hit_v_phi: Option<Value>,
    hit_ff_phi: Option<Value>,
    callback: Option<Callback>,
    /// `v_flags` header PHI (if any).
    flags_phi: Option<Value>,
    /// Blocks in `loop_blocks` where committed hit values or user callback state
    /// can be written (`tri_block`, `search_blk`, `tri_merge_block`, `cb_blocks`).
    /// Any live-out defined strictly outside these blocks is provably BVH-internal
    /// traversal scratch (e.g. wave stack / box sort temporaries reused as
    /// uninitialized register slots by a post-loop array).
    hit_and_cb_blocks: HashSet<usize>,
}

#[allow(clippy::too_many_arguments)]
fn find_triangle_hit_info(
    parts: &Parts<'_>,
    ir: &IrIndex<'_>,
    header: usize,
    _latch: usize,
    loop_blocks: &HashSet<usize>,
    bvh_res: [Value; 4],
    tmax_phi: Option<Value>,
    leaf: &LeafFetchInfo,
    inst_info: &InstanceBlockInfo,
) -> Result<TriHitInfo, String> {
    let p = parts.p;
    let st = parts.st;

    // 7a. Find `v_rcp_f32 v_inv_d, denom` inside `loop_blocks` (expanding `bvh_res[0..4]`
    //     forward through non-header merge PHIs, since the box branch may clobber the same VGPRs!).
    let num_vals = expand_forward_in_loop(ir, bvh_res[0], header, loop_blocks);
    let denom_vals = expand_forward_in_loop(ir, bvh_res[1], header, loop_blocks);
    let u_num_vals = expand_forward_in_loop(ir, bvh_res[2], header, loop_blocks);
    let v_num_vals = expand_forward_in_loop(ir, bvh_res[3], header, loop_blocks);
    let rcp_site = denom_vals
        .iter()
        .find_map(|dv| {
            ir.inst_uses.get(dv).and_then(|uses| {
                uses.iter()
                    .copied()
                    .find(|&s| loop_blocks.contains(&s.0) && ir.inst(s).name() == "v_rcp_f32")
            })
        })
        .ok_or("cannot find v_rcp_f32 of bvh denom in triangle block")?;
    let tri_block = rcp_site.0;
    let rcp_inst = ir.inst(rcp_site);
    let inv_d = primary_write(rcp_inst).ok_or("missing rcp dst")?;

    // Find `v_t = v_mul[_legacy]_f32(inv_d, bvh_res[0])` in `tri_block`.
    let mut v_t = None;
    let mut flags_vals_roots: Vec<Value> = Vec::new();
    let mut flags_phi = None;
    for (ii, inst) in p.blocks[tri_block].insts.iter().enumerate() {
        let name = inst.name();
        if matches!(name, "v_mul_legacy_f32" | "v_mul_f32")
            && let Fields::Valu(v) = &inst.fields
            && v.src.len() >= 2
        {
            let a = read_op(inst, &v.src[0]);
            let b = read_op(inst, &v.src[1]);
            if (a == Some(inv_d) && b.is_some_and(|x| num_vals.contains(&x)))
                || (b == Some(inv_d) && a.is_some_and(|x| num_vals.contains(&x)))
            {
                v_t = primary_write(inst);
            }
        }
        // Also find `v_bfe_i32 ..., v_flags, 2, 2` to identify `v_flags` and `flags_phi`!
        if name == "v_bfe_i32"
            && let Fields::Valu(v) = &inst.fields
            && v.src.len() >= 3
            && const_u32(&v.src[1]) == Some(2)
            && const_u32(&v.src[2]) == Some(2)
            && let Some(fv) = read_op(inst, &v.src[0])
        {
            flags_vals_roots.push(fv);
            flags_phi = ir.trace_to_header_phi(fv, header, loop_blocks);
            if let Some(fp) = flags_phi {
                flags_vals_roots.push(fp);
            }
            let _ = ii;
        }
    }
    let v_t = v_t.ok_or("cannot find t = inv_d * num in triangle block")?;
    flags_vals_roots.push(inst_info.flags_bfi_val);

    // 7b. Extract `tmin` and `tmax_in_tri` from comparisons against `v_t` in `tri_block`.
    let is_tmax_val = |tv: Value| {
        tmax_phi.is_some() && ir.trace_to_header_phi(tv, header, loop_blocks) == tmax_phi
    };
    let mut tmin = None;
    let mut tmax_in_tri = None;
    for inst in &p.blocks[tri_block].insts {
        let name = inst.name();
        if !name.starts_with("v_cmp_") || !name.ends_with("_f32") {
            continue;
        }
        let Fields::Valu(v) = &inst.fields else {
            continue;
        };
        if v.src.len() < 2 {
            continue;
        }
        let s0 = read_op(inst, &v.src[0]);
        let s1 = read_op(inst, &v.src[1]);
        match name {
            // `0 > t` (miss if negative) -> tmin = 0.0; OR `tmax > t` -> record tmax_in_tri!
            "v_cmp_gt_f32" if s1 == Some(v_t) => {
                if const_u32(&v.src[0]) == Some(0) {
                    tmin = Some(TMin::Zero);
                } else if let Some(tv) = s0
                    && is_tmax_val(tv)
                {
                    tmax_in_tri = Some(tv);
                }
            }
            // `0 <= t` (hit if non-negative) -> tmin = 0.0
            "v_cmp_le_f32" if const_u32(&v.src[0]) == Some(0) && s1 == Some(v_t) => {
                tmin = Some(TMin::Zero);
            }
            // `t < tmax` (hit if closer) OR `t < tmin` (miss if below tmin)
            "v_cmp_lt_f32" if s0 == Some(v_t) => {
                if let Some(tv) = s1 {
                    if is_tmax_val(tv) {
                        tmax_in_tri = Some(tv);
                    } else if !ir.def_block.get(&tv).is_some_and(|b| loop_blocks.contains(b)) {
                        tmin = Some(TMin::Value(tv));
                    }
                } else if const_u32(&v.src[1]) == Some(0) {
                    tmin = Some(TMin::Zero);
                }
            }
            // `t >= tmin` (hit if >= tmin) or `t >= tmax` (miss if >= tmax)
            "v_cmp_ge_f32" if s0 == Some(v_t) => {
                if let Some(tv) = s1 {
                    if is_tmax_val(tv) {
                        tmax_in_tri = Some(tv);
                    } else if !ir.def_block.get(&tv).is_some_and(|b| loop_blocks.contains(b)) {
                        tmin = Some(TMin::Value(tv));
                    }
                }
            }
            _ => {}
        }
    }
    let tmin = tmin.ok_or("cannot determine TMin in triangle block")?;

    // 7c. Check if there is a non-opaque check `v_cmpx_ne_u32 exec, 1, v_opaque`
    //     in `tri_block` or its immediate accepted-hit successor `tri_accept_block`!
    //     First find `tri_accept_block` (if `tri_block` branches on `s_cbranch_execz`
    //     for `t in [tmin, tmax] && !culled`).
    let tri_accept_block = match st.exits[tri_block] {
        LaneExit::Branch { taken, not_taken, .. } => {
            // Look for which successor computes `v_and_or_b32 ..., 1, ...` or `v_cmp_lt_f32 0, inv_d`
            // (and is NOT the box-node block `v_and_b32 ..., 14, ...`).
            let is_accept = |b: usize| {
                loop_blocks.contains(&b)
                    && p.blocks[b].insts.iter().any(|inst| {
                        inst.name() == "v_cmpx_ne_u32"
                            || (inst.name() == "v_cmp_lt_f32"
                                && matches!(&inst.fields, Fields::Valu(v) if v.src.len() >= 2 && read_op(inst, &v.src[1]) == Some(inv_d)))
                            || (matches!(inst.name(), "v_mul_f32" | "v_mul_legacy_f32")
                                && matches!(&inst.fields, Fields::Valu(v) if v.src.len() >= 2
                                    && (read_op(inst, &v.src[0]) == Some(inv_d)
                                        || read_op(inst, &v.src[1]) == Some(inv_d))))
                            || (inst.name() == "v_mov_b32"
                                && matches!(&inst.fields, Fields::Valu(v) if v.src.len() == 1 && read_op(inst, &v.src[0]) == Some(v_t)))
                    })
            };
            if is_accept(not_taken) {
                Some(not_taken)
            } else if is_accept(taken) {
                Some(taken)
            } else {
                None
            }
        }
        _ => None,
    };

    // Look for `v_cmpx_ne_u32 exec..., 1, v_opaque` in `tri_accept_block` (or `tri_block`).
    let search_blk = tri_accept_block.unwrap_or(tri_block);
    let nonop_idx = p.blocks[search_blk].insts.iter().position(|inst| {
        inst.name() == "v_cmpx_ne_u32"
            && matches!(&inst.fields, Fields::Valu(v) if v.src.len() >= 2 && const_u32(&v.src[0]) == Some(1))
    });

    // Helper: identify `cand_u`, `cand_v`, `cand_ff` computed in `search_blk` (before `nonop_idx` or whole block).
    let scan_end = nonop_idx.unwrap_or(p.blocks[search_blk].insts.len());
    let mut cand_u = None;
    let mut cand_v = None;
    let mut cand_ff = None;
    let mut opaque_sets_state_zero = false;
    for inst in &p.blocks[search_blk].insts[..scan_end] {
        let name = inst.name();
        if matches!(name, "v_mul_legacy_f32" | "v_mul_f32")
            && let Fields::Valu(v) = &inst.fields
            && v.src.len() >= 2
        {
            let a = read_op(inst, &v.src[0]);
            let b = read_op(inst, &v.src[1]);
            if (a == Some(inv_d) && b.is_some_and(|x| u_num_vals.contains(&x)))
                || (b == Some(inv_d) && a.is_some_and(|x| u_num_vals.contains(&x)))
            {
                cand_u = primary_write(inst);
            } else if (a == Some(inv_d) && b.is_some_and(|x| v_num_vals.contains(&x)))
                || (b == Some(inv_d) && a.is_some_and(|x| v_num_vals.contains(&x)))
            {
                cand_v = primary_write(inst);
            }
        }
        if name == "v_xor_b32"
            && let Fields::Valu(v) = &inst.fields
            && v.src.len() >= 2
        {
            // Check if one input is `v_cndmask_b32(..., 0xff, 0xfe, ...)`!
            let is_fe_ff = |op: &Operand| {
                read_op(inst, op)
                    .and_then(|val| ir.def_inst.get(&val).copied())
                    .is_some_and(|s| {
                        let di = ir.inst(s);
                        di.name() == "v_cndmask_b32"
                            && matches!(&di.fields, Fields::Valu(dv) if dv.src.len() >= 2
                                && (const_u32(&dv.src[0]) == Some(0xff)
                                    || const_u32(&dv.src[1]) == Some(0xff)))
                    })
            };
            if is_fe_ff(&v.src[0]) || is_fe_ff(&v.src[1]) {
                cand_ff = primary_write(inst);
            }
        }
        // Check for `v_cndmask_b32 v_state, 0, 3, miss` OR `v_cndmask_b32 v_state, 3, 0, hit`
        // (in opaque-only `tri_block`) feeding the latch state check!
        if name == "v_cndmask_b32"
            && let Fields::Valu(v) = &inst.fields
            && v.src.len() >= 2
            && ((const_u32(&v.src[0]) == Some(0) && const_u32(&v.src[1]) == Some(3))
                || (const_u32(&v.src[0]) == Some(3) && const_u32(&v.src[1]) == Some(0)))
            && let Some(w) = primary_write(inst)
            && feeds_latch_state_check(ir, w, loop_blocks)
        {
            opaque_sets_state_zero = true;
        }
    }
    if let Some(ni) = nonop_idx
        && ni > 0
    {
        // Check last few instructions before `v_cmpx_ne_u32` for `v_mov_b32 v_state, 0`
        // where `v_state` is later compared against 3 (`v_cmp[x]_ne_u32 ..., 3, v_state`)!
        for inst in &p.blocks[search_blk].insts[ni.saturating_sub(4)..ni] {
            if inst.name() == "v_mov_b32"
                && let Fields::Valu(v) = &inst.fields
                && v.src.len() == 1
                && const_u32(&v.src[0]) == Some(0)
                && let Some(w) = primary_write(inst)
                && feeds_latch_state_check(ir, w, loop_blocks)
            {
                opaque_sets_state_zero = true;
            }
        }
    }

    // 7d. If NO non-opaque callback (`nonop_idx.is_none()`):
    //     Detect `RAY_FLAG_CULL_NON_OPAQUE` / `CULL_OPAQUE` (when `tri_block` is
    //     pre-filtered by `v_and_or_b32(..., tri_dw12, 1, ...) == 1` as in
    //     `CS_ComputeClosestDepth`), and trace which header PHIs are updated!
    if nonop_idx.is_none() {
        let mut cull_non_opaque = false;
        let mut cull_opaque = false;
        let check_blks: Vec<usize> = std::iter::once(tri_block)
            .chain(p.blocks[tri_block].preds.iter().copied().filter(|pr| loop_blocks.contains(pr)))
            .collect();
        for cb in check_blks {
            for inst in &p.blocks[cb].insts {
                if inst.name() == "v_and_or_b32"
                    && let Fields::Valu(v) = &inst.fields
                    && v.src.len() >= 3
                    && const_u32(&v.src[1]) == Some(1)
                    && read_op(inst, &v.src[0]).is_some_and(|x| leaf.tri_dw12_vals.contains(&x))
                    && let Some(op_v) = primary_write(inst)
                    && let Some(uses) = ir.inst_uses.get(&op_v)
                {
                    for &u in uses {
                        if u.0 != cb {
                            continue;
                        }
                        let ui = ir.inst(u);
                        if let Fields::Valu(uv) = &ui.fields
                            && uv.src.len() >= 2
                            && (const_u32(&uv.src[0]) == Some(1) || const_u32(&uv.src[1]) == Some(1))
                        {
                            if matches!(ui.name(), "v_cmp_eq_u32" | "v_cmpx_eq_u32") {
                                cull_non_opaque = true;
                            } else if matches!(ui.name(), "v_cmp_ne_u32" | "v_cmpx_ne_u32") {
                                cull_opaque = true;
                            }
                        }
                    }
                }
            }
        }

        let mut hit_tri_phi = None;
        let mut hit_inst_phi = None;
        let mut hit_u_phi = None;
        let mut hit_v_phi = None;
        let mut hit_ff_phi = None;

        for inst in &p.blocks[search_blk].insts {
            let Some(w) = primary_write(inst) else { continue };
            let target_phi = find_updated_header_phi(ir, w, header, loop_blocks);
            let Some(phi_v) = target_phi else { continue };
            if tmax_phi == Some(phi_v) {
                continue;
            }
            // Check what value `inst` assigns to `phi_v` on hit!
            let assigned = match (inst.name(), &inst.fields) {
                ("v_mov_b32", Fields::Valu(v)) if v.src.len() == 1 => read_op(inst, &v.src[0]),
                ("v_cndmask_b32", Fields::Valu(v)) if v.src.len() >= 2 => {
                    let s0 = read_op(inst, &v.src[0]);
                    let s1 = read_op(inst, &v.src[1]);
                    if s0.and_then(|x| ir.trace_to_header_phi(x, header, loop_blocks)) == Some(phi_v) {
                        s1
                    } else {
                        s0
                    }
                }
                _ => Some(w),
            };
            let Some(a) = assigned else { continue };
            if leaf.cur_tri_vals.contains(&a) || leaf.cur_tri_vals.contains(&ir.strip_mov(a)) {
                hit_tri_phi = Some(phi_v);
            } else if leaf.cur_inst_vals.contains(&a) || leaf.cur_inst_vals.contains(&ir.strip_mov(a)) {
                hit_inst_phi = Some(phi_v);
            } else if cand_u.is_some_and(|u| a == u || w == u) {
                hit_u_phi = Some(phi_v);
            } else if cand_v.is_some_and(|vv| a == vv || w == vv) {
                hit_v_phi = Some(phi_v);
            } else if cand_ff.is_some_and(|ff| a == ff || w == ff) {
                hit_ff_phi = Some(phi_v);
            }
        }

        let mut hit_and_cb_blocks = HashSet::from([tri_block, search_blk]);
        if let Some(ab) = tri_accept_block {
            hit_and_cb_blocks.insert(ab);
        }
        return Ok(TriHitInfo {
            tmin,
            accept_first_hit: opaque_sets_state_zero,
            cull_non_opaque,
            cull_opaque,
            hit_tri_phi,
            hit_inst_phi,
            hit_u_phi,
            hit_v_phi,
            hit_ff_phi,
            callback: None,
            flags_phi,
            hit_and_cb_blocks,
        });
    }

    // 7e. Non-opaque callback exists at `(search_blk, ni)`!
    let ni = nonop_idx.unwrap();
    let (cb_kind, tri_merge_block, cb_inst_sites) =
        extract_callback_region(p, st, ir, search_blk, ni, loop_blocks)?;

    // Determine committed hit PHIs updated at `tri_merge_block` (right after `s_mov_b32/64 exec, saved`!).
    let mut hit_tri_phi = None;
    let mut hit_inst_phi = None;
    let mut hit_u_phi = None;
    let mut hit_v_phi = None;
    let mut hit_ff_phi = None;

    // Look at `v_mov_b32` writes in `tri_merge_block` (after the inline callback end, or whole block).
    let merge_start = match &cb_kind {
        CallbackKind::Blocks { .. } => 0,
        CallbackKind::Inline { end, .. } => *end,
    };

    // Also inspect the `v_cndmask_b32` instructions at the tail of the callback
    // (selecting between `old_committed` and `cand_*` based on commit mask!)!
    let mut commit_decision = None;
    let mut abort_on_commit = false;

    // Gather all values defined in `cb_inst_sites` that select `v_t` vs `tmax_old`!
    let tmax_old = tmax_in_tri.or(tmax_phi).unwrap_or(v_t);
    let mut committed_tri_old = None;
    let mut committed_inst_old = None;
    let mut committed_u_old = None;
    let mut committed_v_old = None;
    let mut committed_ff_old = None;

    // Identify `v_cndmask_b32` at the end of callback that feeds `tmax_phi`!
    for &site in cb_inst_sites.iter().rev() {
        let inst = ir.inst(site);
        if inst.name() != "v_cndmask_b32" {
            continue;
        }
        let Fields::Valu(v) = &inst.fields else {
            continue;
        };
        if v.src.len() < 3 {
            continue;
        }
        let Some(w) = primary_write(inst) else { continue };
        let s0 = read_op(inst, &v.src[0]);
        let s1 = read_op(inst, &v.src[1]);
        let Some(mask_val) = read_op(inst, &v.src[2]) else { continue };

        // Check if this `cndmask` selects `v_t` vs `tmax_old`!
        let s0_is_t = s0 == Some(v_t);
        let s1_is_t = s1 == Some(v_t);
        let s0_is_old = s0.is_some_and(|x| x == tmax_old || is_tmax_val(x));
        let s1_is_old = s1.is_some_and(|x| x == tmax_old || is_tmax_val(x));
        if (s1_is_t && s0_is_old) || (s0_is_t && s1_is_old) {
            let invert = s0_is_t;
            commit_decision = Some(CommitDecision::Mask { mask_val, invert });
            break;
        }
        let _ = w;
    }

    // If no `cndmask` selected `v_t`, check if `v_t` flows unconditionally to `tmax_phi` (Always) or never (Never).
    let commit_decision = match commit_decision {
        Some(d) => d,
        None => {
            // Check if any instruction in `tri_merge_block[merge_start..]` copies `v_t` to `tmax_phi`.
            let direct_t = p.blocks[tri_merge_block].insts[merge_start..]
                .iter()
                .any(|inst| {
                    inst.name() == "v_mov_b32"
                        && matches!(&inst.fields, Fields::Valu(v) if v.src.len() == 1 && read_op(inst, &v.src[0]) == Some(v_t))
                });
            if direct_t {
                CommitDecision::Always
            } else {
                CommitDecision::Never
            }
        }
    };

    // Check `cndmask` instructions using the same `commit_decision` mask to identify
    // `hit_tri_phi`, `hit_inst_phi`, `hit_u_phi`, `hit_v_phi`, `hit_ff_phi`, AND `abort_on_commit`!
    if let CommitDecision::Mask { mask_val, invert } = commit_decision {
        for &site in &cb_inst_sites {
            let inst = ir.inst(site);
            if inst.name() != "v_cndmask_b32" {
                continue;
            }
            let Fields::Valu(v) = &inst.fields else { continue };
            if v.src.len() < 3 || read_op(inst, &v.src[2]) != Some(mask_val) {
                continue;
            }
            let Some(w) = primary_write(inst) else { continue };
            let (old_op, new_op) = if !invert {
                (&v.src[0], &v.src[1])
            } else {
                (&v.src[1], &v.src[0])
            };
            // Check `v_cndmask_b32 v_state, 3, 0, mask` (abort on commit!).
            if const_u32(old_op) == Some(3) && const_u32(new_op) == Some(0) {
                abort_on_commit = true;
                continue;
            }
            let Some(old_v) = read_op(inst, old_op) else { continue };
            let Some(new_v) = read_op(inst, new_op) else { continue };
            let Some(phi_v) = ir.trace_to_header_phi(old_v, header, loop_blocks) else {
                continue;
            };
            if tmax_phi == Some(phi_v) {
                continue;
            }
            let new_stripped = ir.strip_mov(new_v);
            if leaf.cur_tri_vals.contains(&new_v) || leaf.cur_tri_vals.contains(&new_stripped) {
                hit_tri_phi = Some(phi_v);
                committed_tri_old = Some(old_v);
            } else if leaf.cur_inst_vals.contains(&new_v) || leaf.cur_inst_vals.contains(&new_stripped) {
                hit_inst_phi = Some(phi_v);
                committed_inst_old = Some(old_v);
            } else if cand_u.is_some_and(|u| new_v == u || new_stripped == u) {
                hit_u_phi = Some(phi_v);
                committed_u_old = Some(old_v);
            } else if cand_v.is_some_and(|vv| new_v == vv || new_stripped == vv) {
                hit_v_phi = Some(phi_v);
                committed_v_old = Some(old_v);
            } else if cand_ff.is_some_and(|ff| new_v == ff || new_stripped == ff) {
                hit_ff_phi = Some(phi_v);
                committed_ff_old = Some(old_v);
            }
            let _ = w;
        }
    }

    // Also scan `tri_merge_block[merge_start..]` for any `v_mov_b32` updating `hit_*_phi`
    // directly (for `CommitDecision::Always` or opaque-bypass merges!).
    for inst in &p.blocks[tri_merge_block].insts[merge_start..] {
        if inst.name() != "v_mov_b32" {
            continue;
        }
        let Fields::Valu(v) = &inst.fields else { continue };
        if v.src.len() != 1 {
            continue;
        }
        let Some(w) = primary_write(inst) else { continue };
        let Some(phi_v) = find_updated_header_phi(ir, w, header, loop_blocks) else {
            continue;
        };
        if tmax_phi == Some(phi_v) {
            continue;
        }
        let Some(src_v) = read_op(inst, &v.src[0]) else { continue };
        // If `src_v` is a PHI at `tri_merge_block` (merging opaque vs callback), check opaque arm!
        let check_val = |x: Value| {
            let xs = ir.strip_mov(x);
            if leaf.cur_tri_vals.contains(&x) || leaf.cur_tri_vals.contains(&xs) {
                return Some(0u8);
            }
            if leaf.cur_inst_vals.contains(&x) || leaf.cur_inst_vals.contains(&xs) {
                return Some(1u8);
            }
            if cand_u.is_some_and(|u| xs == u) {
                return Some(2u8);
            }
            if cand_v.is_some_and(|vv| xs == vv) {
                return Some(3u8);
            }
            if cand_ff.is_some_and(|ff| xs == ff) {
                return Some(4u8);
            }
            None
        };
        let mut kind = check_val(src_v);
        if kind.is_none()
            && let Some(&(pb, pi)) = ir.def_phi.get(&src_v)
            && pb == tri_merge_block
        {
            for &arg in &p.blocks[pb].phis[pi].args {
                if let Some(k) = check_val(arg) {
                    kind = Some(k);
                    break;
                }
            }
        }
        match kind {
            Some(0) => {
                hit_tri_phi.get_or_insert(phi_v);
            }
            Some(1) => {
                hit_inst_phi.get_or_insert(phi_v);
            }
            Some(2) => {
                hit_u_phi.get_or_insert(phi_v);
            }
            Some(3) => {
                hit_v_phi.get_or_insert(phi_v);
            }
            Some(4) => {
                hit_ff_phi.get_or_insert(phi_v);
            }
            _ => {}
        }
    }

    // Collect `prebound_lanes` and `prebound_mask_phis`: every `Atom::Lane(v)` and
    // `Atom::Phi(id)` referenced by `st.guards`, `st.exits`, `st.phi_masks`,
    // `st.masks` of reads inside the callback, or `commit_decision` whose defining
    // site is in `loop_blocks \ callback`!
    let cb_block_set: HashSet<usize> = match &cb_kind {
        CallbackKind::Blocks { blocks, .. } => blocks.iter().copied().collect(),
        CallbackKind::Inline { block, .. } => HashSet::from([*block]),
    };
    let cb_site_set: HashSet<Site> = cb_inst_sites.iter().copied().collect();
    let mut prebound_lanes = Vec::new();
    let mut prebound_mask_phis = Vec::new();
    let mut seen_lanes = HashSet::new();
    let mut seen_phis = HashSet::new();
    let mut collect_bool_atoms = |b: Bool| {
        for atom in st.bools.support(b) {
            match atom {
                Atom::Lane(lv) => {
                    if seen_lanes.insert(lv)
                        && let Some(&site) = ir.def_inst.get(&lv)
                        && loop_blocks.contains(&site.0)
                        && !cb_site_set.contains(&site)
                    {
                        let val = eval_pre_callback_lane_bit(
                            ir,
                            site,
                            inv_d,
                            v_t,
                            tmax_phi,
                            header,
                            loop_blocks,
                        );
                        prebound_lanes.push((lv, val));
                    }
                }
                Atom::Phi(id) => {
                    if seen_phis.insert(id)
                        && let Some(&(pb, _)) = ir.def_phi.get(&id)
                        && loop_blocks.contains(&pb)
                        && (!cb_block_set.contains(&pb)
                            || matches!(cb_kind, CallbackKind::Inline { .. }))
                    {
                        prebound_mask_phis.push(id);
                    }
                }
                _ => {}
            }
        }
    };
    // 1. Guards, exits, and phi_masks of callback blocks/instructions.
    match &cb_kind {
        CallbackKind::Blocks { blocks, .. } => {
            for &b in blocks {
                for i in 0..p.blocks[b].insts.len() {
                    if let Some(g) = st.guards[b][i] {
                        collect_bool_atoms(g);
                    }
                }
                if let LaneExit::Branch { when, .. } = st.exits[b] {
                    collect_bool_atoms(when);
                }
                for phi in &p.blocks[b].phis {
                    if let Some(masks) = st.phi_masks.get(&phi.value) {
                        for &m in masks {
                            collect_bool_atoms(m);
                        }
                    }
                }
            }
        }
        CallbackKind::Inline { block, start, end } => {
            for i in *start..*end {
                if let Some(g) = st.guards[*block][i] {
                    collect_bool_atoms(g);
                }
            }
        }
    }
    // 2. Lane masks read by ANY instruction inside the callback (`v_cndmask`, `s_and`, etc.)
    //    (in `structure.rs`, `v_cmp` inside callback intersects with `exec`, which carries
    //    pre-callback `Atom::Lane` and `Atom::Phi` atoms!).
    for &site in &cb_inst_sites {
        let inst = ir.inst(site);
        for &(_, rv) in &inst.reads {
            if let Some(&b) = st.masks.get(&rv) {
                collect_bool_atoms(b);
            }
            if let Some(&lo) = st.highs.get(&rv)
                && let Some(&b) = st.masks.get(&lo)
            {
                collect_bool_atoms(b);
            }
        }
    }
    // 3. `commit_decision` mask itself!
    if let CommitDecision::Mask { mask_val, .. } = commit_decision
        && let Some(&b) = st.masks.get(&mask_val)
    {
        collect_bool_atoms(b);
    }

    // Collect implicit old-dst VGPR reads on guarded instructions inside the callback
    // whose definitions lie in `loop_blocks \ cb_inst_sites` (e.g. `v_mov_b32 v50, v28`
    // right before `v_cmpx_ne_u32 exec, 1, v51` in `CS_ScreenProbes`!).
    let mut dead_old_dsts = Vec::new();
    let mut seen_old = HashSet::new();
    for &site in &cb_inst_sites {
        let inst = ir.inst(site);
        for &(reg, rv) in &inst.reads {
            if matches!(reg, Reg::S(_)) || reg == Reg::Scc || is_explicit_read(inst, reg) {
                continue;
            }
            if !seen_old.insert(rv) {
                continue;
            }
            let in_skipped_loop = ir
                .def_inst
                .get(&rv)
                .is_some_and(|s| loop_blocks.contains(&s.0) && !cb_site_set.contains(s))
                || ir.def_phi.get(&rv).is_some_and(|&(pb, _)| {
                    loop_blocks.contains(&pb)
                        && (!cb_block_set.contains(&pb)
                            || matches!(cb_kind, CallbackKind::Inline { .. }))
                });
            if in_skipped_loop {
                dead_old_dsts.push(rv);
            }
        }
    }

    let mut cand_flags_set: HashSet<Value> = HashSet::new();
    for root in flags_vals_roots {
        cand_flags_set.extend(expand_forward_in_loop(ir, root, header, loop_blocks));
    }

    // Collect read-only in-loop PHIs/copies (e.g. Template B `inner_header` PHIs)
    // explicitly read inside the callback so they resolve to their outer `header`
    // PHI or pre-loop value when `cb_body` is lowered!
    // Exclude values already explicitly bound as candidate/committed/flags inputs
    // so we never falsely seed dead pre-loop scratch values into other queries!
    let mut already_bound: HashSet<Value> = HashSet::new();
    already_bound.insert(v_t);
    already_bound.insert(inv_d);
    already_bound.insert(tmax_old);
    for v in [
        cand_u,
        cand_v,
        cand_ff,
        committed_tri_old,
        committed_inst_old,
        committed_u_old,
        committed_v_old,
        committed_ff_old,
        tmax_phi,
        hit_tri_phi,
        hit_inst_phi,
        hit_u_phi,
        hit_v_phi,
        hit_ff_phi,
        flags_phi,
    ]
    .into_iter()
    .flatten()
    {
        already_bound.insert(v);
    }
    already_bound.extend(leaf.cur_tri_vals.iter().copied());
    already_bound.extend(leaf.cur_inst_vals.iter().copied());
    already_bound.extend(cand_flags_set.iter().copied());

    let mut forwarded_in_loop_vals = Vec::new();
    let mut seen_fwd = HashSet::new();
    for &site in &cb_inst_sites {
        let inst = ir.inst(site);
        for &(reg, rv) in &inst.reads {
            if matches!(reg, Reg::S(c) if c == EXEC || c == EXEC + 1)
                || reg == Reg::Scc
                || !is_explicit_read(inst, reg)
                || st.masks.contains_key(&rv)
                || st.highs.contains_key(&rv)
                || already_bound.contains(&rv)
            {
                continue;
            }
            if !seen_fwd.insert(rv) {
                continue;
            }
            // Only forward non-header PHIs in `loop_blocks \ cb_blocks` (Template B `inner_header` PHIs).
            let is_inner_phi = ir.def_phi.get(&rv).is_some_and(|&(pb, _)| {
                loop_blocks.contains(&pb)
                    && pb != header
                    && (!cb_block_set.contains(&pb)
                        || matches!(cb_kind, CallbackKind::Inline { .. }))
            });
            if !is_inner_phi {
                continue;
            }
            if let Some((src_v, _)) = ir.trace_ray_input(rv, header, loop_blocks)
                && src_v != rv
                && !already_bound.contains(&src_v)
            {
                forwarded_in_loop_vals.push((rv, src_v));
            }
        }
    }

    let cand_flags: Vec<Value> = cand_flags_set.into_iter().collect();
    let callback = Callback {
        kind: cb_kind,
        cand_t: v_t,
        cand_inv_d: Some(inv_d),
        cand_u,
        cand_v,
        cand_ff,
        cand_tris: leaf.cur_tri_vals.iter().copied().collect(),
        cand_insts: leaf.cur_inst_vals.iter().copied().collect(),
        cand_flags,
        committed_t_old: tmax_old,
        committed_tri_old,
        committed_inst_old,
        committed_u_old,
        committed_v_old,
        committed_ff_old,
        commit_decision,
        abort_on_commit,
        prebound_lanes,
        prebound_mask_phis,
        dead_old_dsts,
        forwarded_in_loop_vals,
    };

    let mut hit_and_cb_blocks = HashSet::from([tri_block, search_blk, tri_merge_block]);
    if let Some(ab) = tri_accept_block {
        hit_and_cb_blocks.insert(ab);
    }
    hit_and_cb_blocks.extend(cb_block_set.iter().copied());

    Ok(TriHitInfo {
        tmin,
        accept_first_hit: opaque_sets_state_zero,
        cull_non_opaque: false,
        cull_opaque: false,
        hit_tri_phi,
        hit_inst_phi,
        hit_u_phi,
        hit_v_phi,
        hit_ff_phi,
        callback: Some(callback),
        flags_phi,
        hit_and_cb_blocks,
    })
}

/// Evaluates the known truth value of a pre-callback comparison in the
/// triangle-hit setup block when execution enters a non-opaque candidate callback.
fn eval_pre_callback_lane_bit(
    ir: &IrIndex<'_>,
    site: Site,
    inv_d: Value,
    v_t: Value,
    tmax_phi: Option<Value>,
    header: usize,
    loop_blocks: &HashSet<usize>,
) -> PreboundLane {
    let inst = ir.inst(site);
    let name = inst.name();
    let Fields::Valu(v) = &inst.fields else {
        return PreboundLane::Const(true);
    };
    let s0 = v.src.first().and_then(|o| read_op(inst, o));
    let s1 = v.src.get(1).and_then(|o| read_op(inst, o));
    let c0 = v.src.first().and_then(const_u32);
    let c1 = v.src.get(1).and_then(const_u32);
    let is_tmax_val = |x: Value| {
        tmax_phi.is_some() && ir.trace_to_header_phi(x, header, loop_blocks) == tmax_phi
    };
    match name {
        // Front-face comparison `0 < inv_d` computed before non-opaque branch!
        "v_cmp_lt_f32" if c0 == Some(0) && s1 == Some(inv_d) => PreboundLane::CandFrontFace,
        // `v_cmpx_eq_u32 exec, 3, v_state`, `v_cmpx_gt_u32 exec, 4, v_kind`,
        // `v_cmpx_ne_u32 exec, 1, v_opaque`, `v_cmp_ne_u32 0, cur_tri/cur_inst` -> TRUE!
        "v_cmpx_eq_u32" | "v_cmpx_gt_u32" | "v_cmpx_ne_u32" | "v_cmp_ne_u32" => {
            PreboundLane::Const(true)
        }
        // `-1 < cull_prod` (not culled) -> TRUE!
        "v_cmp_lt_i32" if c0 == Some(u32::MAX) => PreboundLane::Const(true),
        // `cull_prod >= 0` (not culled) -> TRUE!
        "v_cmp_ge_i32" if c1 == Some(0) => PreboundLane::Const(true),
        // `0 > cull_prod` (culled) -> FALSE!
        "v_cmp_gt_i32" => PreboundLane::Const(false),
        // `0 > t` -> FALSE; `tmax > t` -> TRUE!
        "v_cmp_gt_f32" => {
            if c0 == Some(0) && s1 == Some(v_t) {
                PreboundLane::Const(false)
            } else {
                PreboundLane::Const(true)
            }
        }
        // `0 <= t` -> TRUE; `tmax <= t` -> FALSE!
        "v_cmp_le_f32" => {
            if c0 == Some(0) && s1 == Some(v_t) {
                PreboundLane::Const(true)
            } else {
                PreboundLane::Const(false)
            }
        }
        // `t < tmin` -> FALSE; `t < tmax` -> TRUE!
        "v_cmp_lt_f32" => {
            if s0 == Some(v_t) && s1.is_some_and(is_tmax_val) {
                PreboundLane::Const(true)
            } else {
                PreboundLane::Const(false)
            }
        }
        // `t >= tmax` -> FALSE; `t >= tmin` -> TRUE!
        "v_cmp_ge_f32" => {
            if s0 == Some(v_t) && s1.is_some_and(is_tmax_val) {
                PreboundLane::Const(false)
            } else if c1 == Some(0) || s0 == Some(v_t) {
                PreboundLane::Const(true)
            } else {
                PreboundLane::Const(false)
            }
        }
        // Default: active lane guard -> true.
        _ => PreboundLane::Const(true),
    }
}

/// Checks whether `v_state_val` flows into the loop latch's `v_cmp[x]_ne_u32 ..., 3, v_state`.
fn feeds_latch_state_check(ir: &IrIndex<'_>, start: Value, loop_blocks: &HashSet<usize>) -> bool {
    let mut seen = HashSet::new();
    let mut work = vec![start];
    while let Some(v) = work.pop() {
        if !seen.insert(v) {
            continue;
        }
        if let Some(uses) = ir.inst_uses.get(&v) {
            for &u in uses {
                if !loop_blocks.contains(&u.0) {
                    continue;
                }
                let ui = ir.inst(u);
                if matches!(ui.name(), "v_cmpx_ne_u32" | "v_cmp_ne_u32")
                    && matches!(&ui.fields, Fields::Valu(val) if val.src.len() >= 2 && const_u32(&val.src[0]) == Some(3))
                {
                    return true;
                }
                if matches!(ui.name(), "v_mov_b32" | "v_cndmask_b32")
                    && let Some(w) = primary_write(ui)
                {
                    work.push(w);
                }
            }
        }
        if let Some(puses) = ir.phi_uses.get(&v) {
            for &(pb, pi) in puses {
                if loop_blocks.contains(&pb) {
                    work.push(ir.p.blocks[pb].phis[pi].value);
                }
            }
        }
    }
    false
}

/// Follows a written value forward inside `loop_blocks` through PHIs and moves
/// to see which `header` PHI it updates on the back-edge.
fn find_updated_header_phi(
    ir: &IrIndex<'_>,
    start: Value,
    header: usize,
    loop_blocks: &HashSet<usize>,
) -> Option<Value> {
    let mut seen = HashSet::new();
    let mut work = vec![start];
    while let Some(v) = work.pop() {
        if !seen.insert(v) {
            continue;
        }
        if let Some(puses) = ir.phi_uses.get(&v) {
            for &(pb, pi) in puses {
                if pb == header {
                    return Some(ir.p.blocks[pb].phis[pi].value);
                }
                if loop_blocks.contains(&pb) {
                    work.push(ir.p.blocks[pb].phis[pi].value);
                }
            }
        }
        if let Some(uses) = ir.inst_uses.get(&v) {
            for &u in uses {
                if !loop_blocks.contains(&u.0) {
                    continue;
                }
                let ui = ir.inst(u);
                if matches!(ui.name(), "v_mov_b32" | "v_cndmask_b32")
                    && let Some(w) = primary_write(ui)
                {
                    work.push(w);
                }
            }
        }
    }
    None
}

/// Extracts the non-opaque candidate callback region starting after
/// `v_cmpx_ne_u32 exec..., 1, v_opaque` at `(search_blk, ni)`.
fn extract_callback_region(
    p: &Program,
    st: &crate::structure::Structured,
    ir: &IrIndex<'_>,
    search_blk: usize,
    ni: usize,
    loop_blocks: &HashSet<usize>,
) -> Result<(CallbackKind, usize, Vec<Site>), String> {
    let blk = &p.blocks[search_blk];
    // Case 1: Branched callback (`ni + 1` is the block's `s_cbranch_execz` terminator).
    if ni + 2 == blk.insts.len() && blk.insts[ni + 1].name() == "s_cbranch_execz" {
        let LaneExit::Branch { taken, not_taken, .. } = st.exits[search_blk] else {
            return Err("non-opaque branch exit is not LaneExit::Branch".to_owned());
        };
        // In `s_cbranch_execz label_merge`, `taken` is `tri_commit_merge` (when
        // opaque/execz -> skip callback), and `not_taken` is `callback_entry`!
        // Note: `structure.rs` reverses `taken`/`not_taken` if needed, so check
        // `p.blocks[search_blk].exit` directly!
        let crate::ir::Exit::Branch { taken: raw_taken, not_taken: raw_not_taken } = blk.exit else {
            return Err("raw exit of non-opaque block is not Branch".to_owned());
        };
        let _ = (taken, not_taken);
        let merge_block = raw_taken;
        let cb_entry = raw_not_taken;
        if !loop_blocks.contains(&cb_entry) || !loop_blocks.contains(&merge_block) {
            return Err("callback entry or merge outside loop".to_owned());
        }
        // BFS from `cb_entry` stopping at `merge_block`.
        let mut cb_set = HashSet::new();
        let mut work = vec![cb_entry];
        while let Some(b) = work.pop() {
            if b == merge_block || !cb_set.insert(b) {
                continue;
            }
            if !loop_blocks.contains(&b) {
                return Err(format!("callback block B{b} escapes loop"));
            }
            match st.exits[b] {
                LaneExit::Jump(t) => work.push(t),
                LaneExit::Branch { taken: t, not_taken: f, .. } => {
                    work.push(t);
                    work.push(f);
                }
                _ => return Err(format!("callback block B{b} has unsupported exit")),
            }
        }
        let mut blocks: Vec<usize> = cb_set.into_iter().collect();
        blocks.sort_by_key(|&b| ir.rpo[b]);
        let mut sites = Vec::new();
        for &b in &blocks {
            for i in 0..p.blocks[b].insts.len() {
                sites.push((b, i));
            }
        }
        return Ok((
            CallbackKind::Blocks {
                blocks,
                merge_block,
            },
            merge_block,
            sites,
        ));
    }

    // Case 1b: `without_execz_skips` (wave64->wave32 lowering) removed
    // `s_cbranch_execz` after `v_cmpx_ne_u32`, turning `Branch` into `Jump(cb_entry)`.
    // Trace forward from `cb_entry` until the block that restores `EXEC` from the
    // SGPR saved before `v_cmpx_ne_u32` (e.g. `s_mov_b64 s[56:57], exec`).
    if ni + 1 == blk.insts.len()
        && let crate::ir::Exit::Jump(cb_entry) = blk.exit
        && loop_blocks.contains(&cb_entry)
    {
        let saved_reg = blk.insts[..ni].iter().rev().find_map(|ins| {
            if matches!(
                ins.name(),
                "s_mov_b32" | "s_mov_b64" | "s_and_saveexec_b32" | "s_and_saveexec_b64"
            ) && ins.reads.iter().any(|&(r, _)| r == Reg::S(EXEC))
            {
                ins.writes.iter().find_map(|&(r, _)| match r {
                    Reg::S(sr) if sr != EXEC && sr != EXEC + 1 => Some(sr),
                    _ => None,
                })
            } else {
                None
            }
        });
        if let Some(saved_sr) = saved_reg {
            let is_restore_block = |b: usize| -> bool {
                p.blocks[b].insts.iter().any(|ins| {
                    matches!(ins.name(), "s_mov_b32" | "s_mov_b64")
                        && ins.writes.iter().any(|&(r, _)| r == Reg::S(EXEC))
                        && ins.reads.iter().any(|&(r, _)| r == Reg::S(saved_sr))
                })
            };
            let mut merge_found: Option<usize> = None;
            let mut cb_set = HashSet::new();
            let mut work = vec![cb_entry];
            let mut ok = true;
            while let Some(b) = work.pop() {
                if !loop_blocks.contains(&b) {
                    ok = false;
                    break;
                }
                if is_restore_block(b) {
                    match merge_found {
                        None => merge_found = Some(b),
                        Some(prev) if prev == b => {}
                        Some(_) => {
                            ok = false;
                            break;
                        }
                    }
                    continue;
                }
                if !cb_set.insert(b) {
                    continue;
                }
                match st.exits[b] {
                    LaneExit::Jump(t) => work.push(t),
                    LaneExit::Branch { taken: t, not_taken: f, .. } => {
                        work.push(t);
                        work.push(f);
                    }
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok
                && let Some(merge_block) = merge_found
                && !cb_set.is_empty()
            {
                let mut blocks: Vec<usize> = cb_set.into_iter().collect();
                blocks.sort_by_key(|&b| ir.rpo[b]);
                let mut sites = Vec::new();
                for &b in &blocks {
                    for i in 0..p.blocks[b].insts.len() {
                        sites.push((b, i));
                    }
                }
                return Ok((
                    CallbackKind::Blocks {
                        blocks,
                        merge_block,
                    },
                    merge_block,
                    sites,
                ));
            }
        }
    }

    // Case 2: Inline predicated callback inside `search_blk` up to the matching
    // `s_mov_b32/b64 exec, saved`!
    let end = (ni + 1..blk.insts.len())
        .find(|&i| {
            let inst = &blk.insts[i];
            matches!(inst.name(), "s_mov_b32" | "s_mov_b64")
                && inst.writes.iter().any(|&(r, _)| r == Reg::S(EXEC))
        })
        .ok_or("cannot find exec restore ending inline non-opaque callback")?;
    let sites: Vec<Site> = (ni + 1..end).map(|i| (search_blk, i)).collect();
    Ok((
        CallbackKind::Inline {
            block: search_blk,
            start: ni + 1,
            end,
        },
        search_blk,
        sites,
    ))
}

fn callback_sites(p: &Program, cb: &Callback) -> Vec<Site> {
    match &cb.kind {
        CallbackKind::Blocks { blocks, .. } => blocks
            .iter()
            .flat_map(|&b| (0..p.blocks[b].insts.len()).map(move |i| (b, i)))
            .collect(),
        CallbackKind::Inline { block, start, end } => {
            (*start..*end).map(|i| (*block, i)).collect()
        }
    }
}

// ---------------------------------------------------------------------------
// Step 8: Live-Out & User Accumulator Classification
// ---------------------------------------------------------------------------

/// Returns true if `inst` explicitly reads `reg` as a source operand (not merely
/// as the implicit old-destination VGPR preserved for inactive lanes).
fn is_explicit_read(inst: &Inst, reg: Reg) -> bool {
    let op_reads = |op: &Operand| match (*op, reg) {
        (Operand::Vector { reg: r, dwords }, Reg::V(q)) => q >= r && q < r + u16::from(dwords),
        (Operand::Scalar { code: c, dwords }, Reg::S(q)) if c != crate::gfx10::NULL => {
            q >= c && q < c + dwords
        }
        _ => false,
    };
    let name = inst.name();
    // Read-modify-write instructions read their dst as an operand too.
    let rmw = matches!(
        name,
        "v_fmac_f32" | "v_mac_f32" | "v_fmac_f16" | "v_dot2c_f32_f16" | "v_dot4c_i32_i8"
    ) || name.contains("atomic")
        || name.contains("wrxchg")
        || name.contains("inc_rtn")
        || name.contains("dec_rtn")
        || name.contains("movrel")
        || name.contains("swaprel");
    match &inst.fields {
        Fields::Valu(v) => {
            v.src.iter().any(op_reads) || (rmw && v.dst.as_ref().is_some_and(op_reads))
        }
        Fields::Sop { src, .. } => src.iter().any(op_reads),
        Fields::Smem { base, soffset, data, .. } => {
            op_reads(base)
                || op_reads(soffset)
                || (name.contains("store") && data.as_ref().is_some_and(op_reads))
        }
        Fields::Flat { addr, data, saddr, .. } => {
            addr.as_ref().is_some_and(op_reads)
                || saddr.as_ref().is_some_and(op_reads)
                || data.as_ref().is_some_and(op_reads)
        }
        Fields::Buffer { data, addr, rsrc, soffset, .. } => {
            op_reads(addr)
                || op_reads(rsrc)
                || op_reads(soffset)
                || ((name.contains("store") || name.contains("atomic"))
                    && data.as_ref().is_some_and(op_reads))
        }
        Fields::Image { data, addr, rsrc, sampler, .. } => {
            addr.iter().any(op_reads)
                || op_reads(rsrc)
                || sampler.as_ref().is_some_and(op_reads)
                || ((name.contains("store") || name.contains("atomic")) && op_reads(data))
        }
        Fields::Ds { addr, data, .. } => {
            addr.as_ref().is_some_and(op_reads) || data.iter().any(op_reads)
        }
        Fields::Vintrp { src, .. } => op_reads(src),
        Fields::Exp { src, .. } => src.iter().flatten().any(op_reads),
        Fields::Sopp { .. } => false,
    }
}

/// Returns true if `inst` uses `val` purely as a lane-mask operand (handled by
/// `Structured::masks`, never lowered via `Lower::i32_of`), OR if `inst` is a
/// pure lane-mask instruction (`s_mov_b32/64 exec`, `s_and/or/xor/andn2` whose
/// result is itself a tracked lane mask).
fn is_lane_mask_only_read(
    st: &crate::structure::Structured,
    inst: &Inst,
    reg: Reg,
    val: Value,
) -> bool {
    let is_mask_val = st.masks.contains_key(&val) || st.highs.contains_key(&val);
    if !is_mask_val {
        return false;
    }
    let name = inst.name();
    // `v_cndmask_b32` src[2] and `v_add/sub_co_ci` src[2] are lane masks!
    if matches!(name, "v_cndmask_b32" | "v_add_co_ci_u32" | "v_sub_co_ci_u32" | "v_subrev_co_ci_u32")
        && let Fields::Valu(v) = &inst.fields
        && let Some(op) = v.src.get(2)
        && matches!((*op, reg), (Operand::Scalar { code, dwords }, Reg::S(q)) if q >= code && q < code + dwords)
    {
        return true;
    }
    // Pure scalar lane-mask operations whose outputs are ALL EXEC/SCC/tracked masks.
    if matches!(
        name,
        "s_mov_b32"
            | "s_mov_b64"
            | "s_and_b32"
            | "s_and_b64"
            | "s_or_b32"
            | "s_or_b64"
            | "s_xor_b32"
            | "s_xor_b64"
            | "s_andn2_b32"
            | "s_andn2_b64"
            | "s_orn2_b32"
            | "s_orn2_b64"
            | "s_nand_b32"
            | "s_nand_b64"
            | "s_nor_b32"
            | "s_nor_b64"
            | "s_xnor_b32"
            | "s_xnor_b64"
            | "s_not_b32"
            | "s_not_b64"
            | "s_and_saveexec_b32"
            | "s_and_saveexec_b64"
            | "s_or_saveexec_b32"
            | "s_or_saveexec_b64"
            | "s_xor_saveexec_b32"
            | "s_xor_saveexec_b64"
            | "s_andn2_saveexec_b32"
            | "s_andn2_saveexec_b64"
            | "s_andn2_wrexec_b32"
            | "s_andn2_wrexec_b64"
            | "s_cselect_b32"
            | "s_cselect_b64"
            | "s_wqm_b32"
            | "s_wqm_b64"
    ) {
        let all_mask_writes = inst.writes.iter().all(|&(r, w)| {
            matches!(r, Reg::S(c) if c == EXEC || c == EXEC + 1)
                || r == Reg::Scc
                || st.masks.contains_key(&w)
                || st.highs.contains_key(&w)
        });
        if all_mask_writes {
            return true;
        }
    }
    false
}

/// A conjunction of `(Bool, polarity)` clauses holding at an observation site
/// (capped at 6 literals; fewer literals = strictly weaker = 100% sound).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ClauseSet(Vec<(Bool, bool)>);

impl ClauseSet {
    fn from_pair(a: Bool, b: Bool) -> Self {
        let mut v = Vec::with_capacity(2);
        if a != Bool::TRUE {
            v.push((a, true));
        }
        if b != Bool::TRUE && b != a {
            v.push((b, true));
        }
        Self(v)
    }

    fn with_lit(&self, b: Bool, pol: bool) -> Self {
        if b == Bool::TRUE && pol {
            return self.clone();
        }
        if self.0.contains(&(b, pol)) || self.0.len() >= 12 {
            return self.clone();
        }
        let mut v = self.0.clone();
        v.push((b, pol));
        Self(v)
    }

    fn meets_with(
        &self,
        st: &crate::structure::Structured,
        extra: &[(Bool, bool)],
        meets: &mut crate::structure::Meets,
    ) -> bool {
        let mut all = Vec::with_capacity(self.0.len() + extra.len());
        all.extend_from_slice(&self.0);
        for &(b, p) in extra {
            if !(b == Bool::TRUE && p) {
                all.push((b, p));
            }
        }
        if all.is_empty() {
            return true;
        }
        st.bools.meet_seen(&all, meets)
    }
}

/// Disjunctive observation-condition lattice per SSA value:
/// - `Disj(sets)`: every live observation of `v` so far satisfies at least one
///   conjunction in `sets` (capped at 6 distinct sets before widening to `Any`).
/// - `Any`: `v` may be observed unconditionally.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ObsState {
    Disj(Vec<ClauseSet>),
    Any,
}

impl ObsState {
    fn single(cs: ClauseSet) -> Self {
        if cs.0.is_empty() {
            Self::Any
        } else {
            Self::Disj(vec![cs])
        }
    }

    /// Merges `cs` into `self`; returns `true` if `self` grew.
    fn merge_clause(&mut self, cs: ClauseSet) -> bool {
        if cs.0.is_empty() {
            if matches!(self, Self::Any) {
                return false;
            }
            *self = Self::Any;
            return true;
        }
        match self {
            Self::Any => false,
            Self::Disj(sets) => {
                if sets.contains(&cs) {
                    return false;
                }
                if sets.len() >= 16 {
                    *self = Self::Any;
                    return true;
                }
                sets.push(cs);
                true
            }
        }
    }
}

/// Computes the exact set of SSA values that are genuinely read by live
/// instructions outside `loop_blocks`, using `Structured`'s BDD (`st.bools`) to:
/// 1. Prune dead implicit old-dst VGPR reads on guarded overwrites whose results
///    are never observed by inactive lanes (recording `!def_g` on `old_v`!); and
/// 2. Prune impossible incoming PHI edges (e.g. `s_andn2` else-branch reads
///    after a merge PHI whose `then` arm ran the BVH loop!).
fn compute_live_outside(
    ir: &IrIndex<'_>,
    st: &crate::structure::Structured,
    loop_blocks: &HashSet<usize>,
    other_skipped: &HashSet<usize>,
    other_dead_sites: &HashSet<Site>,
    other_seeds: &[(Value, usize)],
) -> HashSet<Value> {
    let mut obs: HashMap<Value, ObsState> = HashMap::new();
    let mut work: Vec<Value> = Vec::new();
    let mut meets = crate::structure::Meets::default();

    let mark = |obs: &mut HashMap<Value, ObsState>, work: &mut Vec<Value>, val: Value, cs: ClauseSet| {
        match obs.get_mut(&val) {
            None => {
                obs.insert(val, ObsState::single(cs));
                work.push(val);
            }
            Some(prev) => {
                if prev.merge_clause(cs) {
                    work.push(val);
                }
            }
        }
    };

    // 1. Seed with genuine explicit data reads of reachable instructions outside
    //    `loop_blocks` and `other_skipped`, PLUS entry inputs of other lifted queries!
    for &(sv, sb) in other_seeds {
        if !loop_blocks.contains(&sb) && ir.rpo[sb] != usize::MAX {
            mark(&mut obs, &mut work, sv, ClauseSet::from_pair(st.reach[sb], Bool::TRUE));
        }
    }
    for (b, block) in ir.p.blocks.iter().enumerate() {
        if loop_blocks.contains(&b) || other_skipped.contains(&b) || ir.rpo[b] == usize::MAX {
            continue;
        }
        let reach = st.reach[b];
        for (i, inst) in block.insts.iter().enumerate() {
            if other_dead_sites.contains(&(b, i)) {
                continue;
            }
            if matches!(inst.name(), "s_mov_b32" | "s_mov_b64")
                && inst.writes.iter().all(|&(r, _)| matches!(r, Reg::S(c) if c == EXEC || c == EXEC + 1))
            {
                continue;
            }
            let guard = st.guards[b][i].unwrap_or(Bool::TRUE);
            let cs = ClauseSet::from_pair(reach, guard);
            for &(reg, val) in &inst.reads {
                if matches!(reg, Reg::S(c) if c == EXEC || c == EXEC + 1) || reg == Reg::Scc {
                    continue;
                }
                if is_lane_mask_only_read(st, inst, reg, val) {
                    continue;
                }
                if is_explicit_read(inst, reg) {
                    mark(&mut obs, &mut work, val, cs.clone());
                }
            }
        }
    }

    // 2. Fixed-point backward propagation through:
    //    (a) PHIs outside `loop_blocks` (checking BDD satisfiability of each
    //        disjunct of `v_obs` against the incoming edge condition!), and
    //    (b) Guarded overwrites outside `loop_blocks` whose written value CAN be
    //        observed when the instruction's guard is FALSE (attaching `!def_g`!).
    while let Some(v) = work.pop() {
        let Some(v_obs) = obs.get(&v).cloned() else { continue };
        if ir.def_block.get(&v).is_some_and(|b| loop_blocks.contains(b)) {
            continue;
        }
        if let Some(&(pb, pi)) = ir.def_phi.get(&v) {
            let block = &ir.p.blocks[pb];
            let phi = &block.phis[pi];
            // Skip pure lane-mask PHIs (tracked by `Structured::phi_masks`).
            if st.masks.contains_key(&v) || st.highs.contains_key(&v) {
                continue;
            }
            for (&pred, &arg) in block.preds.iter().zip(&phi.args) {
                if ir.rpo[pred] == usize::MAX {
                    continue;
                }
                let mut edge_extra = Vec::with_capacity(2);
                if st.reach[pred] != Bool::TRUE {
                    edge_extra.push((st.reach[pred], true));
                }
                match st.exits[pred] {
                    LaneExit::Branch { when, taken, not_taken } if taken == pb && not_taken != pb => {
                        if when != Bool::TRUE {
                            edge_extra.push((when, true));
                        }
                    }
                    LaneExit::Branch { when, taken, not_taken } if not_taken == pb && taken != pb => {
                        edge_extra.push((when, false));
                    }
                    _ => {}
                }
                let forward = ir.rpo[pred] < ir.rpo[pb];
                match &v_obs {
                    ObsState::Any => {
                        if edge_extra.is_empty() || st.bools.meet_seen(&edge_extra, &mut meets) {
                            mark(&mut obs, &mut work, arg, ClauseSet(edge_extra));
                        }
                    }
                    ObsState::Disj(sets) => {
                        for cs in sets {
                            if !cs.meets_with(st, &edge_extra, &mut meets) {
                                continue;
                            }
                            let prop = if forward {
                                cs.clone()
                            } else {
                                ClauseSet(edge_extra.clone())
                            };
                            mark(&mut obs, &mut work, arg, prop);
                        }
                    }
                }
            }
        } else if let Some(&site) = ir.def_inst.get(&v) {
            // Only guarded instructions preserve an implicit old-dst VGPR!
            let Some(def_g) = st.guards[site.0][site.1] else {
                continue;
            };
            let inst = ir.inst(site);
            let mut old_vals = Vec::new();
            for &(wreg, wval) in &inst.writes {
                if wval == v
                    && let Some(old_v) = inst.read(wreg)
                    && !is_explicit_read(inst, wreg)
                {
                    old_vals.push(old_v);
                }
            }
            if old_vals.is_empty() {
                continue;
            }
            match &v_obs {
                ObsState::Any => {
                    let cs = ClauseSet(vec![(def_g, false)]);
                    for old_v in old_vals {
                        mark(&mut obs, &mut work, old_v, cs.clone());
                    }
                }
                ObsState::Disj(sets) => {
                    for cs in sets {
                        if !cs.meets_with(st, &[(def_g, false)], &mut meets) {
                            continue;
                        }
                        let next_cs = cs.with_lit(def_g, false);
                        for &old_v in &old_vals {
                            mark(&mut obs, &mut work, old_v, next_cs.clone());
                        }
                    }
                }
            }
        }
    }

    obs.into_keys().collect()
}

#[allow(clippy::too_many_arguments)]
fn classify_live_outs(
    ir: &IrIndex<'_>,
    st: &crate::structure::Structured,
    header: usize,
    _latch: usize,
    _exit: usize,
    loop_blocks: &HashSet<usize>,
    other_skipped: &HashSet<usize>,
    other_dead_sites: &HashSet<Site>,
    other_seeds: &[(Value, usize)],
    tmax_phi: Option<Value>,
    tri: &TriHitInfo,
) -> Result<
    (
        Vec<(Value, LiveOutKind, Option<Value>)>,
        Vec<Accumulator>,
        HashSet<Value>,
        HashSet<Value>,
    ),
    String,
> {
    let p = ir.p;
    let live_outside = compute_live_outside(
        ir,
        st,
        loop_blocks,
        other_skipped,
        other_dead_sites,
        other_seeds,
    );

    // Collect EVERY SSA value defined inside `loop_blocks` that is referenced
    // anywhere outside `loop_blocks` (genuine reads go through full classification;
    // dead PHI-only args get `LiveOutKind::DeadZero` so `fill_phis` stays happy!).
    let mut live_out_vals: BTreeSet<Value> = BTreeSet::new();
    let mut dead_phi_args: BTreeSet<Value> = BTreeSet::new();
    for &b in loop_blocks {
        for phi in &p.blocks[b].phis {
            if matches!(phi.reg, Reg::S(c) if c == EXEC || c == EXEC + 1) {
                continue;
            }
            if live_outside.contains(&phi.value) {
                live_out_vals.insert(phi.value);
            } else if is_used_outside(ir, phi.value, loop_blocks) {
                dead_phi_args.insert(phi.value);
            }
        }
        for inst in &p.blocks[b].insts {
            for &(r, w) in &inst.writes {
                if matches!(r, Reg::S(c) if c == EXEC || c == EXEC + 1) || r == Reg::Scc {
                    continue;
                }
                if live_outside.contains(&w) {
                    live_out_vals.insert(w);
                } else if is_used_outside(ir, w, loop_blocks) {
                    dead_phi_args.insert(w);
                }
            }
        }
    }

    // Build sets of values inside `loop_blocks` corresponding to each known
    // committed state slot (starting from its header PHI and following copies/PHIs
    // inside `loop_blocks` that preserve that register down to `latch`).
    let mut live_outs: Vec<(Value, LiveOutKind, Option<Value>)> = Vec::new();
    let mut accumulators: Vec<Accumulator> = Vec::new();
    let mut acc_by_phi: HashMap<Value, usize> = HashMap::new();
    let mut committed_inst_vals: HashSet<Value> = HashSet::new();
    let mut committed_tri_vals: HashSet<Value> = HashSet::new();

    // Map EVERY back-edge value (from any predecessor of `header` inside `loop_blocks`) -> `header_phi`.
    let back_edge_indices: Vec<usize> = p.blocks[header]
        .preds
        .iter()
        .enumerate()
        .filter(|&(_, q)| loop_blocks.contains(q))
        .map(|(i, _)| i)
        .collect();
    if back_edge_indices.is_empty() {
        return Err("no back-edge pred in header preds".to_owned());
    }
    let mut back_to_header_phi: HashMap<Value, Value> = HashMap::new();
    for phi in &p.blocks[header].phis {
        for &bi in &back_edge_indices {
            back_to_header_phi.insert(phi.args[bi], phi.value);
        }
        back_to_header_phi.insert(phi.value, phi.value);
    }

    // Identify iteration-overflow flag & counter values:
    //  - `v_cndmask_b32(..., 0, -1, ...)`
    //  - `s_add_i32 s_iter, s_iter, 1`
    //  - `v_add_nc_u32 v_iter, 1, v_iter` (Template B per-lane iteration counter!)
    let is_iter_inst = |v: Value| -> bool {
        let vs = ir.strip_mov(v);
        let Some(&site) = ir.def_inst.get(&vs) else {
            return false;
        };
        let inst = ir.inst(site);
        if inst.name() == "v_cndmask_b32"
            && let Fields::Valu(val) = &inst.fields
            && val.src.len() >= 2
            && const_u32(&val.src[0]) == Some(0)
            && const_u32(&val.src[1]) == Some(u32::MAX)
        {
            return true;
        }
        if inst.name() == "s_add_i32"
            && let Fields::Sop { src, .. } = &inst.fields
            && src.len() >= 2
            && const_u32(&src[1]) == Some(1)
        {
            return true;
        }
        if inst.name() == "v_add_nc_u32"
            && let Fields::Valu(val) = &inst.fields
            && val.src.len() >= 2
            && (const_u32(&val.src[0]) == Some(1) || const_u32(&val.src[1]) == Some(1))
        {
            return true;
        }
        false
    };
    let cb_site_set: HashSet<Site> = tri
        .callback
        .as_ref()
        .map(|cb| callback_sites(p, cb).into_iter().collect())
        .unwrap_or_default();
    let mut iter_counter_phis: HashSet<Value> = HashSet::new();
    for phi in &p.blocks[header].phis {
        if back_edge_indices
            .iter()
            .any(|&bi| is_iter_inst(phi.args[bi]))
        {
            iter_counter_phis.insert(phi.value);
        }
    }
    // Also detect loop-carried iteration counters whose back-edge passes through
    // inner-loop / box-join merge PHIs (`v_add_nc_u32 v_iter, 1, v_iter` or
    // `s_add_i32 s_iter, s_iter, 1` outside callback, reading & feeding the same header PHI)!
    for &b in loop_blocks {
        for (i, inst) in p.blocks[b].insts.iter().enumerate() {
            if cb_site_set.contains(&(b, i)) {
                continue;
            }
            let src_val = match (inst.name(), &inst.fields) {
                ("v_add_nc_u32", Fields::Valu(val)) if val.src.len() >= 2 => {
                    if const_u32(&val.src[0]) == Some(1) {
                        read_op(inst, &val.src[1])
                    } else if const_u32(&val.src[1]) == Some(1) {
                        read_op(inst, &val.src[0])
                    } else {
                        None
                    }
                }
                ("s_add_i32", Fields::Sop { src, .. }) if src.len() >= 2 => {
                    if const_u32(&src[1]) == Some(1) {
                        read_op(inst, &src[0])
                    } else if const_u32(&src[0]) == Some(1) {
                        read_op(inst, &src[1])
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(sv) = src_val
                && let Some(w) = primary_write(inst)
                && let Some(hp) = ir.trace_to_header_phi(sv, header, loop_blocks)
                && find_updated_header_phi(ir, w, header, loop_blocks) == Some(hp)
            {
                iter_counter_phis.insert(hp);
            }
        }
    }

    for v in live_out_vals {
        // Resolve `v` to a header PHI if it's carried around the loop.
        let header_phi = back_to_header_phi
            .get(&v)
            .copied()
            .or_else(|| {
                // Check if `v` is a PHI at a merge inside `loop_blocks` that feeds a header PHI.
                find_updated_header_phi(ir, v, header, loop_blocks)
            });

        if is_iter_inst(v) || header_phi.is_some_and(|hp| iter_counter_phis.contains(&hp)) {
            live_outs.push((v, LiveOutKind::IterOverflowZero, None));
            continue;
        }

        if let Some(hp) = header_phi {
            if tmax_phi == Some(hp) {
                live_outs.push((v, LiveOutKind::CommittedRayT, Some(hp)));
                continue;
            }
            if tri.hit_tri_phi == Some(hp) {
                live_outs.push((v, LiveOutKind::CommittedHitSentinel, Some(hp)));
                committed_tri_vals.insert(v);
                continue;
            }
            if tri.hit_inst_phi == Some(hp) {
                live_outs.push((v, LiveOutKind::CommittedHitSentinel, Some(hp)));
                committed_inst_vals.insert(v);
                continue;
            }
            if tri.hit_u_phi == Some(hp) {
                live_outs.push((v, LiveOutKind::CommittedBaryU, Some(hp)));
                continue;
            }
            if tri.hit_v_phi == Some(hp) {
                live_outs.push((v, LiveOutKind::CommittedBaryV, Some(hp)));
                continue;
            }
            if tri.hit_ff_phi == Some(hp) {
                live_outs.push((v, LiveOutKind::CommittedFrontFace, Some(hp)));
                continue;
            }
            if tri.flags_phi == Some(hp)
                && is_only_implicit_old_dst_outside(ir, v, loop_blocks, other_skipped)
            {
                live_outs.push((v, LiveOutKind::DeadZero, None));
                continue;
            }
            // Otherwise, if there is a non-opaque callback, check if `hp` is a
            // user callback accumulator (modified inside `callback`!).
            if let Some(cb) = &tri.callback
                && let Some(next_val) = find_callback_accumulator_next(ir, hp, v, cb, loop_blocks)
            {
                let acc_idx = if let Some(&idx) = acc_by_phi.get(&hp) {
                    accumulators[idx].out_vals.push(v);
                    idx
                } else {
                    let idx = accumulators.len();
                    acc_by_phi.insert(hp, idx);
                    let in_loop_vals: Vec<Value> = expand_forward_in_loop(ir, hp, header, loop_blocks)
                        .into_iter()
                        .collect();
                    accumulators.push(Accumulator {
                        header_phi: hp,
                        in_loop_vals,
                        next_val,
                        out_vals: vec![v],
                    });
                    idx
                };
                live_outs.push((v, LiveOutKind::Accumulator(acc_idx), Some(hp)));
                continue;
            }
        }

        // Check if `v` is a scalar lane mask / EXEC-saved register only read by
        // `Structured` (e.g. `s_andn2_b32 s_active, s_active, exec`) — skip if
        // every outside use is in a `Structured` mask or `s_mov_b32 exec, ...`.
        if is_only_exec_or_dead_outside(ir, v, loop_blocks) {
            continue;
        }

        // Check if `v` is provably BVH-internal traversal scratch (its definitions
        // inside `loop_blocks` lie strictly outside `tri.hit_and_cb_blocks` — e.g.
        // wave-stack `v_writelane_b32` or box-sort scratch VGPRs that only appear
        // live outside because a post-loop register-allocated array slot like
        // `for (i=0..4) v_cndmask(arr[1], arr[1], x, i==1)` leaves its initial
        // register value uninitialized on iteration 0!).
        if is_pure_bvh_internal_scratch(ir, v, loop_blocks, &tri.hit_and_cb_blocks)
            || is_only_implicit_old_dst_outside(ir, v, loop_blocks, other_skipped)
        {
            live_outs.push((v, LiveOutKind::DeadZero, None));
            continue;
        }

        let def_desc = match ir.def_inst.get(&v) {
            Some(&s) => format!("B{}:{} ({})", s.0, s.1, ir.inst(s).name()),
            None => match ir.def_phi.get(&v) {
                Some(&(b, pi)) => format!("PHI B{b}:{pi} ({:?})", p.blocks[b].phis[pi].reg),
                None => "unknown".to_owned(),
            },
        };
        if std::env::var("VICTORY_HW_RT_WHY").ok().as_deref() == Some("2") {
            let mut udesc = Vec::new();
            if let Some(us) = ir.inst_uses.get(&v) {
                for &(ub, ui) in us {
                    if !loop_blocks.contains(&ub) && !other_skipped.contains(&ub) {
                        udesc.push(format!("inst B{ub}:{ui}({})", ir.inst((ub, ui)).name()));
                    }
                }
            }
            if let Some(ps) = ir.phi_uses.get(&v) {
                for &(pb, pi) in ps {
                    if !loop_blocks.contains(&pb) && !other_skipped.contains(&pb) {
                        udesc.push(format!("phi B{pb}:{pi}({:?})", p.blocks[pb].phis[pi].reg));
                    }
                }
            }
            eprintln!("  HWRT-WHY2 live-out {v:?} ({def_desc}) outside uses: {udesc:?}");
        }
        return Err(format!("unrecognized live-out value {v:?} ({def_desc})"));
    }

    // Also include any user callback accumulator that is read/written inside the
    // callback even if it wasn't live-out (just in case it's carried across
    // multiple `Proceed()` calls internally).
    if let Some(cb) = &tri.callback {
        let cb_sites_set: HashSet<Site> = callback_sites(p, cb).into_iter().collect();
        for phi in &p.blocks[header].phis {
            let hp = phi.value;
            if tmax_phi == Some(hp)
                || tri.hit_tri_phi == Some(hp)
                || tri.hit_inst_phi == Some(hp)
                || tri.hit_u_phi == Some(hp)
                || tri.hit_v_phi == Some(hp)
                || tri.hit_ff_phi == Some(hp)
                || tri.flags_phi == Some(hp)
                || acc_by_phi.contains_key(&hp)
                || matches!(phi.reg, Reg::S(_))
            {
                continue;
            }
            // Check if `hp` (or any in-loop copy / inner_header PHI of `hp`) is read inside `cb_sites_set`!
            let expanded = expand_forward_in_loop(ir, hp, header, loop_blocks);
            let read_in_cb = expanded.iter().any(|ev| {
                ir.inst_uses
                    .get(ev)
                    .is_some_and(|uses| uses.iter().any(|u| cb_sites_set.contains(u)))
            });
            if read_in_cb {
                for &bi in &back_edge_indices {
                    let back_val = phi.args[bi];
                    if let Some(next_val) = find_callback_accumulator_next(ir, hp, back_val, cb, loop_blocks) {
                        let idx = accumulators.len();
                        acc_by_phi.insert(hp, idx);
                        let in_loop_vals: Vec<Value> = expanded.into_iter().collect();
                        accumulators.push(Accumulator {
                            header_phi: hp,
                            in_loop_vals,
                            next_val,
                            out_vals: Vec::new(),
                        });
                        break;
                    }
                }
            }
        }
    }

    // Bind dead non-pruned SSA PHI args to 0 so `fill_phis` never sees missing values.
    for dv in dead_phi_args {
        live_outs.push((dv, LiveOutKind::DeadZero, None));
    }

    Ok((live_outs, accumulators, committed_inst_vals, committed_tri_vals))
}

/// Returns true if `start` (defined inside `loop_blocks`) is produced solely by
/// BVH-internal traversal instructions outside `hit_and_cb_blocks` (never written
/// inside triangle-hit commit or callback blocks), proving its value cannot carry
/// any HLSL `RayQuery` hit result or user callback state.
fn is_pure_bvh_internal_scratch(
    ir: &IrIndex<'_>,
    start: Value,
    loop_blocks: &HashSet<usize>,
    hit_and_cb_blocks: &HashSet<usize>,
) -> bool {
    let mut visited = HashSet::new();
    let mut work = vec![start];
    let mut saw_bvh_internal_def = false;
    while let Some(v) = work.pop() {
        if !visited.insert(v) {
            continue;
        }
        if let Some(&site) = ir.def_inst.get(&v) {
            if !loop_blocks.contains(&site.0) {
                // Incoming pre-loop value flowing into an in-loop PHI: harmless,
                // because any register clobbered inside the BVH traversal loop
                // cannot hold a live-across pre-loop variable!
                continue;
            }
            if hit_and_cb_blocks.contains(&site.0) {
                return false;
            }
            saw_bvh_internal_def = true;
        } else if let Some(&(pb, pi)) = ir.def_phi.get(&v) {
            if !loop_blocks.contains(&pb) {
                continue;
            }
            if hit_and_cb_blocks.contains(&pb) {
                return false;
            }
            for &arg in &ir.p.blocks[pb].phis[pi].args {
                work.push(arg);
            }
        }
    }
    saw_bvh_internal_def
}

/// Checks if `v` has any data use outside `loop_blocks`.
fn is_used_outside(ir: &IrIndex<'_>, v: Value, loop_blocks: &HashSet<usize>) -> bool {
    if let Some(uses) = ir.inst_uses.get(&v)
        && uses.iter().any(|&(b, _)| !loop_blocks.contains(&b))
    {
        return true;
    }
    if let Some(puses) = ir.phi_uses.get(&v)
        && puses.iter().any(|&(b, _)| !loop_blocks.contains(&b))
    {
        return true;
    }
    false
}

/// Returns true if all uses of `v` outside `loop_blocks` are dead EXEC restores
/// or dead PHIs (i.e. lane-mask bookkeeping only).
fn is_only_exec_or_dead_outside(
    ir: &IrIndex<'_>,
    v: Value,
    loop_blocks: &HashSet<usize>,
) -> bool {
    if let Some(uses) = ir.inst_uses.get(&v) {
        for &(b, i) in uses {
            if loop_blocks.contains(&b) {
                continue;
            }
            let inst = ir.inst((b, i));
            let is_exec_restore = matches!(inst.name(), "s_mov_b32" | "s_mov_b64")
                && inst.writes.iter().all(|&(r, _)| matches!(r, Reg::S(c) if c == EXEC || c == EXEC + 1));
            if !is_exec_restore {
                return false;
            }
        }
    }
    if let Some(puses) = ir.phi_uses.get(&v) {
        for &(b, pi) in puses {
            if loop_blocks.contains(&b) {
                continue;
            }
            let phi = &ir.p.blocks[b].phis[pi];
            // Check if that PHI itself has any real uses!
            if ir.inst_uses.contains_key(&phi.value) || ir.phi_uses.contains_key(&phi.value) {
                return false;
            }
        }
    }
    true
}

/// Given a header PHI `hp` and its loop-exit/back-edge value `out_v`, traces
/// `out_v` back into `callback` to find the SSA value computed inside the
/// callback that produces the updated accumulator.
fn find_callback_accumulator_next(
    ir: &IrIndex<'_>,
    hp: Value,
    out_v: Value,
    cb: &Callback,
    loop_blocks: &HashSet<usize>,
) -> Option<Value> {
    let cb_sites: HashSet<Site> = callback_sites(ir.p, cb).into_iter().collect();
    let cb_blocks: HashSet<usize> = match &cb.kind {
        CallbackKind::Blocks { blocks, .. } => blocks.iter().copied().collect(),
        CallbackKind::Inline { block, .. } => HashSet::from([*block]),
    };

    let mut visited = HashSet::new();
    let mut work = vec![out_v];
    let mut found = None;
    while let Some(v) = work.pop() {
        if !visited.insert(v) || v == hp {
            continue;
        }
        if let Some(&site) = ir.def_inst.get(&v) {
            if cb_sites.contains(&site) {
                found = Some(v);
                break;
            }
            // Follow `v_mov_b32` outside callback inside `loop_blocks`.
            if loop_blocks.contains(&site.0)
                && ir.inst(site).name() == "v_mov_b32"
                && let Fields::Valu(val) = &ir.inst(site).fields
                && val.src.len() == 1
                && let Some(src) = read_op(ir.inst(site), &val.src[0])
            {
                work.push(src);
            }
        } else if let Some(&(pb, pi)) = ir.def_phi.get(&v) {
            if cb_blocks.contains(&pb)
                && !matches!(cb.kind, CallbackKind::Inline { .. })
            {
                found = Some(v);
                break;
            }
            if loop_blocks.contains(&pb) {
                for &arg in &ir.p.blocks[pb].phis[pi].args {
                    if arg != hp {
                        work.push(arg);
                    }
                }
            }
        }
    }
    found
}

/// Returns true if every reachable use of `start` outside `loop_blocks ∪ other_skipped`
/// (following PHIs outside those blocks) is an implicit old-destination VGPR read
/// (`!is_explicit_read`), meaning the register is overwritten unconditionally before any
/// real read outside the loop.
fn is_only_implicit_old_dst_outside(
    ir: &IrIndex<'_>,
    start: Value,
    loop_blocks: &HashSet<usize>,
    other_skipped: &HashSet<usize>,
) -> bool {
    let mut seen = HashSet::new();
    let mut work = vec![start];
    while let Some(v) = work.pop() {
        if !seen.insert(v) {
            continue;
        }
        if let Some(us) = ir.inst_uses.get(&v) {
            for &u in us {
                if loop_blocks.contains(&u.0) || other_skipped.contains(&u.0) {
                    continue;
                }
                let ui = ir.inst(u);
                if ui
                    .reads
                    .iter()
                    .any(|&(reg, rv)| rv == v && is_explicit_read(ui, reg))
                {
                    return false;
                }
            }
        }
        if let Some(ps) = ir.phi_uses.get(&v) {
            for &(pb, pi) in ps {
                if loop_blocks.contains(&pb) || other_skipped.contains(&pb) {
                    continue;
                }
                work.push(ir.p.blocks[pb].phis[pi].value);
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Step 9: Attribute Load Recognition (Candidate & Committed)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn find_attr_loads(
    ir: &IrIndex<'_>,
    st: &crate::structure::Structured,
    sites: &[Site],
    tlas: &TlasInfo,
    inst_ptr_roots: &HashSet<Value>,
    tri_ptr_roots: &HashSet<Value>,
    candidate: bool,
    attr_loads: &mut Vec<(Site, AttrLoad)>,
    dead_sites: &mut Vec<Site>,
) -> Result<(), String> {
    // Expand `inst_ptr_roots` and `tri_ptr_roots` through `v_mov_b32` and PHIs in `sites`.
    let site_blocks: HashSet<usize> = sites.iter().map(|&(b, _)| b).collect();
    let inst_ptrs = expand_ptr_vals(ir, inst_ptr_roots, &site_blocks);
    let tri_ptrs = expand_ptr_vals(ir, tri_ptr_roots, &site_blocks);
    let mut meets = crate::structure::Meets::default();

    // Pass 1: Find all instance-node loads (`tlas_base + ((inst_ptr >> 3) << 6) + offset`).
    //         Track `[instance + 60]` results as `blas_base_vals`!
    let mut blas_base_loads: Vec<(Site, Value)> = Vec::new();
    let mut blas_base_vals: HashSet<Value> = HashSet::new();
    let mut handled_loads: HashSet<Site> = HashSet::new();

    for &site in sites {
        let inst = ir.inst(site);
        if !inst.name().starts_with("global_load_") {
            continue;
        }
        let Fields::Flat { addr: Some(addr_op), offset: inst_off, .. } = &inst.fields else {
            continue;
        };
        let Some(addr_lo) = read_op_word(inst, addr_op, 0) else { continue };
        let Some(addr_hi) = read_op_word(inst, addr_op, 1) else { continue };
        let load_cond = make_load_cond(st, site);

        if let Some(byte_off) = match_instance_addr(
            ir,
            st,
            addr_lo,
            addr_hi,
            *inst_off,
            tlas,
            &inst_ptrs,
            &site_blocks,
            &load_cond,
            &mut meets,
        ) {
            match (inst.name(), byte_off) {
                ("global_load_dword", 48) => {
                    attr_loads.push((site, AttrLoad { source: AttrSource::Single(0), candidate, kind: AttrKind::InstanceId }));
                    handled_loads.insert(site);
                }
                ("global_load_dword", 52) => {
                    attr_loads.push((site, AttrLoad { source: AttrSource::Single(0), candidate, kind: AttrKind::InstanceContribution }));
                    handled_loads.insert(site);
                }
                ("global_load_dword", 112) => {
                    attr_loads.push((site, AttrLoad { source: AttrSource::Single(0), candidate, kind: AttrKind::InstanceIndex }));
                    handled_loads.insert(site);
                }
                ("global_load_dword", 60) => {
                    if let Some(w) = primary_write(inst) {
                        blas_base_loads.push((site, w));
                        blas_base_vals.insert(w);
                    }
                    handled_loads.insert(site);
                }
                ("global_load_dwordx4", 0) => {
                    attr_loads.push((site, AttrLoad { source: AttrSource::Single(0), candidate, kind: AttrKind::ObjToWorldRow(0) }));
                    handled_loads.insert(site);
                }
                ("global_load_dwordx4", 16) => {
                    attr_loads.push((site, AttrLoad { source: AttrSource::Single(0), candidate, kind: AttrKind::ObjToWorldRow(1) }));
                    handled_loads.insert(site);
                }
                ("global_load_dwordx4", 32) => {
                    attr_loads.push((site, AttrLoad { source: AttrSource::Single(0), candidate, kind: AttrKind::ObjToWorldRow(2) }));
                    handled_loads.insert(site);
                }
                (op, off) => {
                    return Err(format!("unsupported instance node load {op} at offset {off}"));
                }
            }
        }
    }

    // Pass 2: Find all BLAS triangle-node loads (`(blas_base << 8) + ((tri_ptr >> 3) << 6) + offset`).
    //         Verify that EVERY use of every `blas_base` value is accounted for!
    let mut vertex_loads_by_block: BTreeMap<usize, Vec<Site>> = BTreeMap::new();
    for &site in sites {
        if handled_loads.contains(&site) {
            continue;
        }
        let inst = ir.inst(site);
        if !inst.name().starts_with("global_load_") {
            continue;
        }
        let Fields::Flat { addr: Some(addr_op), offset: inst_off, .. } = &inst.fields else {
            continue;
        };
        let Some(addr_lo) = read_op_word(inst, addr_op, 0) else { continue };
        let Some(addr_hi) = read_op_word(inst, addr_op, 1) else { continue };
        let load_cond = make_load_cond(st, site);

        if let Some(tri_off) = match_blas_tri_addr(
            ir,
            st,
            addr_lo,
            addr_hi,
            *inst_off,
            &blas_base_vals,
            &tri_ptrs,
            &load_cond,
            &mut meets,
        ) {
            match (inst.name(), tri_off) {
                ("global_load_dword", TriNodeOff::Fixed(48)) => {
                    attr_loads.push((site, AttrLoad { source: AttrSource::Single(0), candidate, kind: AttrKind::GeometryIndexShl8 }));
                    handled_loads.insert(site);
                }
                ("global_load_dword", TriNodeOff::Fixed(52) | TriNodeOff::PrimIdDynamic) => {
                    attr_loads.push((site, AttrLoad { source: AttrSource::Single(0), candidate, kind: AttrKind::PrimitiveIndex }));
                    handled_loads.insert(site);
                }
                ("global_load_dword", TriNodeOff::Fixed(60)) => {
                    // RDNA2 triangle_id word: identity rotation (I0=0, I1=1, I2=2) for all 4 sub-tris.
                    attr_loads.push((site, AttrLoad { source: AttrSource::Single(0), candidate, kind: AttrKind::ConstU32(0x0404_0404) }));
                    handled_loads.insert(site);
                }
                ("global_load_dword", TriNodeOff::BlasHeader(60)) => {
                    // RDNA2 BLAS vertex-quantization / OBB-rotation header word:
                    // `0x00ff_ffff` = unquantized (skip quant scale) & rotation 0 (identity).
                    attr_loads.push((site, AttrLoad { source: AttrSource::Single(0), candidate, kind: AttrKind::ConstU32(0x00ff_ffff) }));
                    handled_loads.insert(site);
                }
                ("global_load_dwordx3", TriNodeOff::VertexDynamic) => {
                    vertex_loads_by_block.entry(site.0).or_default().push(site);
                    handled_loads.insert(site);
                }
                (op, off) => {
                    return Err(format!("unsupported BLAS triangle node load {op} at {off:?}"));
                }
            }
        }
    }

    // Assign synthetic triangle vertices `(v0, v1, v2)` to any matched 3-vertex fetch block.
    for (_, v_sites) in vertex_loads_by_block {
        if v_sites.len() != 3 {
            return Err(format!(
                "expected 3 BLAS vertex loads in block B{}, found {}",
                v_sites[0].0,
                v_sites.len()
            ));
        }
        let roles = classify_tri_vertex_loads(ir, [v_sites[0], v_sites[1], v_sites[2]], &site_blocks);
        for (site, role) in v_sites.into_iter().zip(roles) {
            attr_loads.push((
                site,
                AttrLoad {
                    source: AttrSource::Single(0),
                    candidate,
                    kind: AttrKind::SynthTriVertex(role),
                },
            ));
        }
    }

    // Verify no `blas_base` value escapes into an unrecognized `global_load_*`.
    for (site, bv) in blas_base_loads {
        if blas_base_has_unhandled_load(ir, bv, &handled_loads, &site_blocks) {
            return Err(format!("BLAS base from B{}:{} feeds an unrecognized global_load (e.g. vertex fetch)", site.0, site.1));
        }
        dead_sites.push(site);
    }

    Ok(())
}

/// Phase 4: Recognizes post-loop committed attribute loads shared across 2+
/// lifted queries (e.g. Near TLAS hit vs Far TLAS fallback merging at `B_merge`),
/// creating a `MergedQuery` selector PHI in `B_merge` and lifting all downstream
/// instance/BLAS triangle attribute loads via dynamic query-handle dispatch.
fn find_merged_attr_loads(
    parts: &Parts<'_>,
    ir: &IrIndex<'_>,
    surviving: &[SurvivingMeta],
    plan: &mut Plan,
    why: bool,
) {
    let p = parts.p;
    let st = parts.st;

    // Build reverse maps from per-query committed sentinel values & TLAS shifted-base values.
    let mut inst_owner: HashMap<Value, usize> = HashMap::new();
    let mut inst_ambig: HashSet<Value> = HashSet::new();
    let mut tri_owner: HashMap<Value, usize> = HashMap::new();
    let mut tri_ambig: HashSet<Value> = HashSet::new();
    let mut tlas_shr8_owner: HashMap<Value, Vec<usize>> = HashMap::new();
    let mut tlas_lo_owner: HashMap<Value, Vec<usize>> = HashMap::new();

    for (qidx, meta) in surviving.iter().enumerate() {
        for &v in &meta.committed_inst_vals {
            if let Some(&prev) = inst_owner.get(&v)
                && prev != qidx
            {
                inst_ambig.insert(v);
            } else {
                inst_owner.insert(v, qidx);
            }
        }
        for &v in &meta.committed_tri_vals {
            if let Some(&prev) = tri_owner.get(&v)
                && prev != qidx
            {
                tri_ambig.insert(v);
            } else {
                tri_owner.insert(v, qidx);
            }
        }
        for &v in &meta.tlas_shr8_lo_vals {
            let e = tlas_shr8_owner.entry(v).or_default();
            if !e.contains(&qidx) {
                e.push(qidx);
            }
        }
        for &v in &meta.tlas_lo_vals {
            let e = tlas_lo_owner.entry(v).or_default();
            if !e.contains(&qidx) {
                e.push(qidx);
            }
        }
    }
    for v in inst_ambig {
        inst_owner.remove(&v);
    }
    for v in tri_ambig {
        tri_owner.remove(&v);
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Resolved {
        Query(usize),
        Zero,
        Unknown,
    }

    let resolve_unique_query = |start: Value,
                                owner: &HashMap<Value, usize>,
                                merge_block: usize,
                                max_rpo: usize|
     -> Resolved {
        let mut seen = HashSet::new();
        let mut work = vec![start];
        let mut found: Option<usize> = None;
        let mut saw_zero = false;
        while let Some(v) = work.pop() {
            if !seen.insert(v) {
                continue;
            }
            if seen.len() > 24 {
                return Resolved::Unknown;
            }
            if let Some(&qidx) = owner.get(&v) {
                if ir.rpo[plan.query_list[qidx].header] >= max_rpo {
                    return Resolved::Unknown;
                }
                match found {
                    None => found = Some(qidx),
                    Some(prev) if prev == qidx => {}
                    Some(_) => return Resolved::Unknown,
                }
                continue;
            }
            if let Some(&site) = ir.def_inst.get(&v) {
                let inst = ir.inst(site);
                let is_guarded = st.guards[site.0][site.1].is_some();
                if is_guarded
                    && let Some(old_v) = inst.writes.iter().find_map(|&(wr, wv)| {
                        if wv == v && matches!(wr, Reg::V(_)) {
                            inst.read(wr)
                        } else {
                            None
                        }
                    })
                {
                    work.push(old_v);
                }
                match (inst.name(), &inst.fields) {
                    ("v_mov_b32", Fields::Valu(val)) if val.src.len() == 1 => {
                        if const_u32(&val.src[0]) == Some(0) {
                            saw_zero = true;
                        } else if let Some(s) = read_op(inst, &val.src[0]) {
                            work.push(s);
                        } else {
                            return Resolved::Unknown;
                        }
                    }
                    ("s_mov_b32", Fields::Sop { src, .. }) if src.len() == 1 => {
                        if const_u32(&src[0]) == Some(0) {
                            saw_zero = true;
                        } else if let Some(s) = read_op(inst, &src[0]) {
                            work.push(s);
                        } else {
                            return Resolved::Unknown;
                        }
                    }
                    ("v_cndmask_b32", Fields::Valu(val)) if val.src.len() >= 2 => {
                        let mut handled = false;
                        if const_u32(&val.src[0]) == Some(0)
                            && let Some(s) = read_op(inst, &val.src[1])
                        {
                            saw_zero = true;
                            work.push(s);
                            handled = true;
                        } else if const_u32(&val.src[1]) == Some(0)
                            && let Some(s) = read_op(inst, &val.src[0])
                        {
                            saw_zero = true;
                            work.push(s);
                            handled = true;
                        }
                        if !handled {
                            return Resolved::Unknown;
                        }
                    }
                    _ => return Resolved::Unknown,
                }
            } else if let Some(&(pb, pi)) = ir.def_phi.get(&v) {
                if pb == merge_block || ir.rpo[pb] >= max_rpo {
                    return Resolved::Unknown;
                }
                for (&pr, &arg) in p.blocks[pb].preds.iter().zip(&p.blocks[pb].phis[pi].args) {
                    if ir.rpo[pr] != usize::MAX {
                        work.push(arg);
                    }
                }
            } else {
                return Resolved::Unknown;
            }
        }
        match (found, saw_zero) {
            (Some(q), _) => Resolved::Query(q),
            (None, true) => Resolved::Zero,
            (None, false) => Resolved::Unknown,
        }
    };

    let val_tlas_queries = |start: Value,
                            owner: &HashMap<Value, Vec<usize>>,
                            merge_block: usize,
                            max_rpo: usize|
     -> HashSet<usize> {
        let mut out = HashSet::new();
        let mut seen = HashSet::new();
        let mut work = vec![start];
        while let Some(v) = work.pop() {
            if !seen.insert(v) || seen.len() > 24 {
                continue;
            }
            if let Some(qs) = owner.get(&v) {
                for &q in qs {
                    if ir.rpo[plan.query_list[q].header] < max_rpo {
                        out.insert(q);
                    }
                }
                continue;
            }
            if let Some(&site) = ir.def_inst.get(&v) {
                let inst = ir.inst(site);
                if st.guards[site.0][site.1].is_some()
                    && let Some(old_v) = inst.writes.iter().find_map(|&(wr, wv)| {
                        if wv == v && matches!(wr, Reg::V(_)) {
                            inst.read(wr)
                        } else {
                            None
                        }
                    })
                {
                    work.push(old_v);
                }
                match (inst.name(), &inst.fields) {
                    ("v_mov_b32" | "v_readfirstlane_b32" | "v_readlane_b32", Fields::Valu(val))
                        if !val.src.is_empty() =>
                    {
                        if let Some(s) = read_op(inst, &val.src[0]) {
                            work.push(s);
                        }
                    }
                    ("s_mov_b32", Fields::Sop { src, .. }) if src.len() == 1 => {
                        if let Some(s) = read_op(inst, &src[0]) {
                            work.push(s);
                        }
                    }
                    _ => {}
                }
            } else if let Some(&(pb, pi)) = ir.def_phi.get(&v)
                && pb != merge_block
                && ir.rpo[pb] < max_rpo
            {
                for (&pr, &arg) in p.blocks[pb].preds.iter().zip(&p.blocks[pb].phis[pi].args) {
                    if ir.rpo[pr] != usize::MAX {
                        work.push(arg);
                    }
                }
            }
        }
        out
    };

    for b in 0..p.blocks.len() {
        let max_rpo = ir.rpo[b];
        if max_rpo == usize::MAX
            || plan.skipped_blocks.contains(&b)
            || plan.by_header.contains_key(&b)
            || p.blocks[b].preds.len() < 2
        {
            continue;
        }
        let blk = &p.blocks[b];

        // 1. Find all `hit_inst` PHIs in `b` merging >= 2 lifted queries, grouped by `pred_query`.
        let mut inst_groups: BTreeMap<Vec<Option<usize>>, Vec<Value>> = BTreeMap::new();
        for phi in &blk.phis {
            if !matches!(phi.reg, Reg::V(_)) {
                continue;
            }
            let mut pred_q = Vec::with_capacity(blk.preds.len());
            let mut distinct = BTreeSet::new();
            let mut ok = true;
            for (&pr, &arg) in blk.preds.iter().zip(&phi.args) {
                if ir.rpo[pr] == usize::MAX {
                    pred_q.push(None);
                    continue;
                }
                match resolve_unique_query(arg, &inst_owner, b, max_rpo) {
                    Resolved::Query(q) => {
                        distinct.insert(q);
                        pred_q.push(Some(q));
                    }
                    Resolved::Zero => pred_q.push(None),
                    Resolved::Unknown => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && distinct.len() >= 2 {
                inst_groups.entry(pred_q).or_default().push(phi.value);
            }
        }
        if inst_groups.is_empty() {
            continue;
        }

        for (pred_query, inst_vals) in inst_groups {
            let queries: Vec<usize> = pred_query
                .iter()
                .flatten()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let query_set: HashSet<usize> = queries.iter().copied().collect();

            // 2. Find matching `hit_tri` PHIs in `b` agreeing with `pred_query`.
            let mut tri_roots: HashSet<Value> = HashSet::new();
            for phi in &blk.phis {
                if !matches!(phi.reg, Reg::V(_)) {
                    continue;
                }
                let mut distinct = BTreeSet::new();
                let mut ok = true;
                for ((&pr, &arg), &expected) in
                    blk.preds.iter().zip(&phi.args).zip(&pred_query)
                {
                    if ir.rpo[pr] == usize::MAX {
                        continue;
                    }
                    match (resolve_unique_query(arg, &tri_owner, b, max_rpo), expected) {
                        (Resolved::Query(q), Some(eq)) if q == eq => {
                            distinct.insert(q);
                        }
                        (Resolved::Zero, _) => {}
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && distinct.len() >= 2 {
                    tri_roots.insert(phi.value);
                }
            }

            // 3. Find merged `tlas_shr8_lo` (or direct `tlas_lo`) PHIs in `b` covering >= 2 queries in `query_set`.
            let mut tlas_shr8_phis: Vec<Value> = Vec::new();
            let mut tlas_lo_phis: Vec<Value> = Vec::new();
            for phi in &blk.phis {
                if !matches!(phi.reg, Reg::V(_)) {
                    continue;
                }
                let mut shr_matched = HashSet::new();
                let mut lo_matched = HashSet::new();
                for ((&pr, &arg), &expected) in
                    blk.preds.iter().zip(&phi.args).zip(&pred_query)
                {
                    if ir.rpo[pr] == usize::MAX {
                        continue;
                    }
                    let Some(eq) = expected else { continue };
                    if val_tlas_queries(arg, &tlas_shr8_owner, b, max_rpo).contains(&eq) {
                        shr_matched.insert(eq);
                    }
                    if val_tlas_queries(arg, &tlas_lo_owner, b, max_rpo).contains(&eq) {
                        lo_matched.insert(eq);
                    }
                }
                if shr_matched.len() >= 2 && shr_matched.is_subset(&query_set) {
                    tlas_shr8_phis.push(phi.value);
                }
                if lo_matched.len() >= 2 && lo_matched.is_subset(&query_set) {
                    tlas_lo_phis.push(phi.value);
                }
            }

            // Expand `tlas_shr8_phis` forward to `v_lshlrev_b64(..., 8, ...)` / `s_lshl_b64(..., 8)`.
            let mut merged_tlas_lo_vals: HashSet<Value> = tlas_lo_phis.into_iter().collect();
            let mut shr_seen: HashSet<Value> = tlas_shr8_phis.iter().copied().collect();
            let mut shr_work: Vec<Value> = tlas_shr8_phis;
            while let Some(v) = shr_work.pop() {
                if let Some(uses) = ir.inst_uses.get(&v) {
                    for &u in uses {
                        if !ir.dominates(b, u.0)
                            || plan.skipped_blocks.contains(&u.0)
                            || plan.by_header.contains_key(&u.0)
                        {
                            continue;
                        }
                        let ui = ir.inst(u);
                        match (ui.name(), &ui.fields) {
                            ("v_mov_b32" | "s_mov_b32", _)
                                if ui.reads.iter().any(|&(r, rv)| rv == v && is_explicit_read(ui, r)) =>
                            {
                                if let Some(w) = primary_write(ui)
                                    && shr_seen.insert(w)
                                {
                                    shr_work.push(w);
                                }
                            }
                            (
                                "v_lshlrev_b64",
                                Fields::Valu(val),
                            ) if val.src.len() >= 2
                                && const_u32(&val.src[0]) == Some(8)
                                && read_op_word(ui, &val.src[1], 0) == Some(v) =>
                            {
                                if let Some(Operand::Vector { reg, .. }) = val.dst
                                    && let Some(w) = ui.write(Reg::V(reg))
                                {
                                    merged_tlas_lo_vals.insert(w);
                                }
                            }
                            (
                                "s_lshl_b64",
                                Fields::Sop {
                                    src,
                                    dst: Some(Operand::Scalar { code, .. }),
                                    ..
                                },
                            ) if src.len() >= 2
                                && const_u32(&src[1]) == Some(8)
                                && read_op_word(ui, &src[0], 0) == Some(v) =>
                            {
                                if let Some(w) = ui.write(Reg::S(*code)) {
                                    merged_tlas_lo_vals.insert(w);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                if let Some(puses) = ir.phi_uses.get(&v) {
                    for &(pb, pi) in puses {
                        if ir.dominates(b, pb)
                            && !plan.skipped_blocks.contains(&pb)
                            && !plan.by_header.contains_key(&pb)
                        {
                            let pv = p.blocks[pb].phis[pi].value;
                            if shr_seen.insert(pv) {
                                shr_work.push(pv);
                            }
                        }
                    }
                }
            }
            // Expand `merged_tlas_lo_vals` through direct copies in dominated blocks.
            let mut lo_work: Vec<Value> = merged_tlas_lo_vals.iter().copied().collect();
            while let Some(v) = lo_work.pop() {
                if let Some(uses) = ir.inst_uses.get(&v) {
                    for &u in uses {
                        if !ir.dominates(b, u.0) {
                            continue;
                        }
                        let ui = ir.inst(u);
                        if matches!(ui.name(), "v_mov_b32" | "s_mov_b32")
                            && ui.reads.iter().any(|&(r, rv)| rv == v && is_explicit_read(ui, r))
                            && let Some(w) = primary_write(ui)
                            && merged_tlas_lo_vals.insert(w)
                        {
                            lo_work.push(w);
                        }
                    }
                }
            }
            if merged_tlas_lo_vals.is_empty() {
                continue;
            }

            // 4. Match all post-merge attribute loads in blocks dominated by `b`!
            let post_sites: Vec<Site> = (0..p.blocks.len())
                .filter(|&sb| {
                    ir.dominates(b, sb)
                        && !plan.skipped_blocks.contains(&sb)
                        && !plan.by_header.contains_key(&sb)
                })
                .flat_map(|sb| (0..p.blocks[sb].insts.len()).map(move |si| (sb, si)))
                .filter(|s| !plan.dead_sites.contains_key(s) && !plan.attr_loads.contains_key(s))
                .collect();

            let inst_roots: HashSet<Value> = inst_vals.into_iter().collect();
            let merged_tlas = TlasInfo {
                kind: TlasKind::Table((0, 0)),
                load_site: (b, 0),
                tlas_lo_vals: merged_tlas_lo_vals,
                tlas_shr8_lo_vals: HashSet::new(),
            };
            let mut merged_attrs = Vec::new();
            let mut merged_dead = Vec::new();
            match find_attr_loads(
                ir,
                st,
                &post_sites,
                &merged_tlas,
                &inst_roots,
                &tri_roots,
                false,
                &mut merged_attrs,
                &mut merged_dead,
            ) {
                Ok(()) if !merged_attrs.is_empty() || !merged_dead.is_empty() => {
                    let midx = plan.merged_queries.len();
                    if why {
                        eprintln!(
                            "HWRT-MERGE M{midx}: block=B{b} queries={queries:?} attrs={} dead={}",
                            merged_attrs.len(),
                            merged_dead.len(),
                        );
                    }
                    plan.merged_queries.push(MergedQuery {
                        merge_block: b,
                        queries,
                        pred_query,
                    });
                    plan.merged_by_block.entry(b).or_default().push(midx);
                    for ds in merged_dead {
                        plan.dead_sites.insert(ds, 0);
                    }
                    for (site, mut al) in merged_attrs {
                        al.source = AttrSource::Merged(midx);
                        plan.attr_loads.insert(site, al);
                    }
                }
                Ok(()) => {}
                Err(reason) => {
                    if why {
                        eprintln!("HWRT-MERGE-SKIP at B{b} queries={queries:?}: {reason}");
                    }
                }
            }
        }
    }
}

/// Builds the execution condition `(reach ∧ guard)` holding at `site`.
fn make_load_cond(st: &crate::structure::Structured, site: Site) -> Vec<(Bool, bool)> {
    let mut cond = Vec::with_capacity(2);
    let reach = st.reach[site.0];
    if reach != Bool::TRUE {
        cond.push((reach, true));
    }
    if let Some(g) = st.guards[site.0][site.1]
        && g != Bool::TRUE
        && g != reach
    {
        cond.push((g, true));
    }
    cond
}

/// If `v` is defined by a guarded VGPR instruction whose guard `def_g` can be
/// `false` when `load_cond` holds, returns `(Some(old_dst), new_can_reach)` where
/// `old_dst` is the pre-instruction VGPR value preserved for `!def_g` lanes and
/// `new_can_reach` is true iff `load_cond ∧ def_g` is satisfiable.
fn guarded_vgpr_split(
    ir: &IrIndex<'_>,
    st: &crate::structure::Structured,
    v: Value,
    load_cond: &[(Bool, bool)],
    meets: &mut crate::structure::Meets,
) -> (Option<Value>, bool) {
    let Some(&def_site) = ir.def_inst.get(&v) else {
        return (None, true);
    };
    let Some(def_g) = st.guards[def_site.0][def_site.1] else {
        return (None, true);
    };
    let inst = ir.inst(def_site);
    let old = inst.writes.iter().find_map(|&(wreg, wval)| {
        if wval == v && matches!(wreg, Reg::V(_)) {
            inst.read(wreg)
        } else {
            None
        }
    });
    let Some(old_v) = old else {
        return (None, true);
    };
    let mut c_false = load_cond.to_vec();
    c_false.push((def_g, false));
    if !st.bools.meet_seen(&c_false, meets) {
        return (None, true);
    }
    let mut c_true = load_cond.to_vec();
    c_true.push((def_g, true));
    let new_can_reach = st.bools.meet_seen(&c_true, meets);
    (Some(old_v), new_can_reach)
}

/// Returns true if `start` matches a member of `set` directly or via `mov` /
/// BDD-reachable guarded old-dst VGPR forwarding.
fn in_set_guarded(
    ir: &IrIndex<'_>,
    st: &crate::structure::Structured,
    start: Value,
    set: &HashSet<Value>,
    load_cond: &[(Bool, bool)],
    meets: &mut crate::structure::Meets,
) -> bool {
    let mut seen = HashSet::new();
    let mut work = vec![start];
    while let Some(cur) = work.pop() {
        if !seen.insert(cur) || seen.len() > 24 {
            continue;
        }
        if set.contains(&cur) {
            return true;
        }
        let (old_v, new_ok) = guarded_vgpr_split(ir, st, cur, load_cond, meets);
        if let Some(ov) = old_v {
            work.push(ov);
        }
        if !new_ok {
            continue;
        }
        if let Some(&site) = ir.def_inst.get(&cur) {
            let inst = ir.inst(site);
            match (inst.name(), &inst.fields) {
                ("v_mov_b32", Fields::Valu(val)) if val.src.len() == 1 => {
                    if let Some(s) = read_op(inst, &val.src[0]) {
                        work.push(s);
                    }
                }
                ("s_mov_b32", Fields::Sop { src, .. }) if src.len() == 1 => {
                    if let Some(s) = read_op(inst, &src[0]) {
                        work.push(s);
                    }
                }
                _ => {}
            }
        }
    }
    false
}

/// Classifies 3 `global_load_dwordx3` BLAS triangle-vertex loads into `(v0, v1, v2)`
/// roles (`0` = shared origin subtracted by `v_sub_f32`, `1` = first cross-product edge
/// `v1 - v0`, `2` = second cross-product edge `v2 - v0`).
fn classify_tri_vertex_loads(
    ir: &IrIndex<'_>,
    loads: [Site; 3],
    allowed_blocks: &HashSet<usize>,
) -> [u8; 3] {
    // Follow each load's `.x` (dword 0) through PHIs and scaling `v_mul_f32` to `v_sub_f32`.
    let mut sub_src1_count = [0usize; 3];
    let mut sub_dsts: [Vec<Value>; 3] = [Vec::new(), Vec::new(), Vec::new()];

    for (idx, &site) in loads.iter().enumerate() {
        let Some(w0) = primary_write(ir.inst(site)) else { continue };
        let mut seen = HashSet::new();
        let mut work = vec![w0];
        while let Some(v) = work.pop() {
            if !seen.insert(v) || seen.len() > 32 {
                continue;
            }
            if let Some(us) = ir.inst_uses.get(&v) {
                for &u in us {
                    if !allowed_blocks.contains(&u.0) {
                        continue;
                    }
                    let ui = ir.inst(u);
                    match (ui.name(), &ui.fields) {
                        ("v_sub_f32", Fields::Valu(val)) if val.src.len() >= 2 => {
                            if read_op(ui, &val.src[1]) == Some(v) {
                                sub_src1_count[idx] += 1;
                            } else if read_op(ui, &val.src[0]) == Some(v)
                                && let Some(dw) = primary_write(ui)
                            {
                                sub_dsts[idx].push(dw);
                            }
                        }
                        ("v_mul_f32" | "v_mov_b32", _) => {
                            if ui.reads.iter().any(|&(r, rv)| rv == v && is_explicit_read(ui, r))
                                && let Some(dw) = primary_write(ui)
                            {
                                work.push(dw);
                            }
                        }
                        _ => {}
                    }
                }
            }
            if let Some(ps) = ir.phi_uses.get(&v) {
                for &(pb, pi) in ps {
                    if allowed_blocks.contains(&pb) {
                        work.push(ir.p.blocks[pb].phis[pi].value);
                    }
                }
            }
        }
    }

    // `v0` is the vertex subtracted from both `v1` and `v2` (`sub_src1_count >= 2`).
    let Some(v0_idx) = (0..3).max_by_key(|&i| sub_src1_count[i]).filter(|&i| sub_src1_count[i] >= 2) else {
        // Fallback matching `CS_RaytraceVBuffer` standard emit order `(v1, v0, v2)`.
        return [1, 0, 2];
    };
    let others: Vec<usize> = (0..3).filter(|&i| i != v0_idx).collect();
    // Distinguish `v1` from `v2`: normalized `e1.x = (v1 - v0).x` feeds `src[0]` of
    // `v_mad_f32(..., neg: 4)` (`e1.x * e2.y - e1.y * e2.x`), whereas `e2.x` feeds `src[1]`.
    let feeds_mad_src0 = |idx: usize| -> bool {
        let mut seen = HashSet::new();
        let mut work = sub_dsts[idx].clone();
        while let Some(v) = work.pop() {
            if !seen.insert(v) || seen.len() > 24 {
                continue;
            }
            if let Some(us) = ir.inst_uses.get(&v) {
                for &u in us {
                    if !allowed_blocks.contains(&u.0) {
                        continue;
                    }
                    let ui = ir.inst(u);
                    match (ui.name(), &ui.fields) {
                        ("v_mad_f32", Fields::Valu(val))
                            if val.neg == 4
                                && val.src.len() >= 2
                                && read_op(ui, &val.src[0]) == Some(v) =>
                        {
                            return true;
                        }
                        ("v_mul_f32" | "v_mov_b32", _) => {
                            if ui.reads.iter().any(|&(r, rv)| rv == v && is_explicit_read(ui, r))
                                && let Some(dw) = primary_write(ui)
                            {
                                work.push(dw);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        false
    };
    let (v1_idx, v2_idx) = if feeds_mad_src0(others[0]) {
        (others[0], others[1])
    } else if feeds_mad_src0(others[1]) {
        (others[1], others[0])
    } else {
        (others[0], others[1])
    };
    let mut roles = [0u8; 3];
    roles[v0_idx] = 0;
    roles[v1_idx] = 1;
    roles[v2_idx] = 2;
    roles
}

fn expand_ptr_vals(ir: &IrIndex<'_>, roots: &HashSet<Value>, allowed_blocks: &HashSet<usize>) -> HashSet<Value> {
    let mut set = roots.clone();
    let mut work: Vec<Value> = roots.iter().copied().collect();
    while let Some(v) = work.pop() {
        if let Some(uses) = ir.inst_uses.get(&v) {
            for &u in uses {
                if !allowed_blocks.contains(&u.0) {
                    continue;
                }
                let ui = ir.inst(u);
                if matches!(ui.name(), "v_mov_b32" | "s_mov_b32")
                    && let Some(w) = primary_write(ui)
                    && set.insert(w)
                {
                    work.push(w);
                }
            }
        }
        if let Some(puses) = ir.phi_uses.get(&v) {
            for &(pb, pi) in puses {
                if allowed_blocks.contains(&pb) {
                    let pv = ir.p.blocks[pb].phis[pi].value;
                    if set.insert(pv) {
                        work.push(pv);
                    }
                }
            }
        }
    }
    set
}

/// Matches `((ptr >> 3) << 6)` in either vector (`v_lshlrev_b64` + `v_lshrrev_b32`)
/// or scalar (`s_lshl_b64` + `s_lshr_b32`) form, stepping through BDD-reachable
/// guarded old-dst VGPR overwrites (e.g. disjoint `s_andn2` branches).
fn match_node_byte_offset(
    ir: &IrIndex<'_>,
    st: &crate::structure::Structured,
    start: Value,
    ptr_set: &HashSet<Value>,
    load_cond: &[(Bool, bool)],
    meets: &mut crate::structure::Meets,
) -> bool {
    let mut seen = HashSet::new();
    let mut work = vec![start];
    while let Some(v) = work.pop() {
        if !seen.insert(v) || seen.len() > 24 {
            continue;
        }
        let (old_v, new_ok) = guarded_vgpr_split(ir, st, v, load_cond, meets);
        if let Some(ov) = old_v {
            work.push(ov);
        }
        if !new_ok {
            continue;
        }
        let Some(&site) = ir.def_inst.get(&v) else {
            continue;
        };
        let inst = ir.inst(site);
        match (inst.name(), &inst.fields) {
            ("v_mov_b32", Fields::Valu(val)) if val.src.len() == 1 => {
                if let Some(s) = read_op(inst, &val.src[0]) {
                    work.push(s);
                }
            }
            ("s_mov_b32", Fields::Sop { src, .. }) if src.len() == 1 => {
                if let Some(s) = read_op(inst, &src[0]) {
                    work.push(s);
                }
            }
            ("v_lshlrev_b64", Fields::Valu(val))
                if val.src.len() >= 2 && const_u32(&val.src[0]) == Some(6) =>
            {
                if let Some(src_lo0) = read_op_word(inst, &val.src[1], 0) {
                    let mut shr_seen = HashSet::new();
                    let mut shr_work = vec![src_lo0];
                    while let Some(src_lo) = shr_work.pop() {
                        if !shr_seen.insert(src_lo) || shr_seen.len() > 16 {
                            continue;
                        }
                        let (so, sn) = guarded_vgpr_split(ir, st, src_lo, load_cond, meets);
                        if let Some(ov) = so {
                            shr_work.push(ov);
                        }
                        if !sn {
                            continue;
                        }
                        if let Some(&shr_site) = ir.def_inst.get(&src_lo) {
                            let shr_inst = ir.inst(shr_site);
                            if shr_inst.name() == "v_mov_b32"
                                && let Fields::Valu(mv) = &shr_inst.fields
                                && mv.src.len() == 1
                                && let Some(ms) = read_op(shr_inst, &mv.src[0])
                            {
                                shr_work.push(ms);
                            } else if shr_inst.name() == "v_lshrrev_b32"
                                && let Fields::Valu(sv) = &shr_inst.fields
                                && sv.src.len() >= 2
                                && const_u32(&sv.src[0]) == Some(3)
                                && let Some(ptr) = read_op(shr_inst, &sv.src[1])
                                && in_set_guarded(ir, st, ptr, ptr_set, load_cond, meets)
                            {
                                return true;
                            }
                        }
                    }
                }
            }
            ("s_lshl_b64", Fields::Sop { src, .. })
                if src.len() >= 2 && const_u32(&src[1]) == Some(6) =>
            {
                if let Some(src_lo) = read_op_word(inst, &src[0], 0) {
                    let src_lo = ir.strip_mov(src_lo);
                    if let Some(&shr_site) = ir.def_inst.get(&src_lo) {
                        let shr_inst = ir.inst(shr_site);
                        if shr_inst.name() == "s_lshr_b32"
                            && let Fields::Sop { src: sv, .. } = &shr_inst.fields
                            && sv.len() >= 2
                            && const_u32(&sv[1]) == Some(3)
                            && let Some(ptr) = read_op(shr_inst, &sv[0])
                            && in_set_guarded(ir, st, ptr, ptr_set, load_cond, meets)
                        {
                            return true;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// One step of stripping a small constant byte offset (`< 256`) added via
/// `v_or_b32`, `s_or_b32`, `v_add_co_u32`, `v_add_nc_u32`, or `s_add_u32`.
fn peel_const_byte_offset_step(inst: &Inst) -> Option<(Value, u32)> {
    match (inst.name(), &inst.fields) {
        ("v_or_b32" | "v_add_co_u32" | "v_add_nc_u32", Fields::Valu(val)) if val.src.len() >= 2 => {
            if let Some(k) = const_u32(&val.src[0])
                && k < 256
                && let Some(r) = read_op(inst, &val.src[1])
            {
                return Some((r, k));
            }
            if let Some(k) = const_u32(&val.src[1])
                && k < 256
                && let Some(r) = read_op(inst, &val.src[0])
            {
                return Some((r, k));
            }
        }
        ("s_or_b32" | "s_add_u32", Fields::Sop { src, .. }) if src.len() >= 2 => {
            if let Some(k) = const_u32(&src[0])
                && k < 256
                && let Some(r) = read_op(inst, &src[1])
            {
                return Some((r, k));
            }
            if let Some(k) = const_u32(&src[1])
                && k < 256
                && let Some(r) = read_op(inst, &src[0])
            {
                return Some((r, k));
            }
        }
        _ => {}
    }
    None
}

/// Strips small constant byte offsets (`< 256`) added via `v_or_b32`, `s_or_b32`,
/// or `v_add_co_u32`/`v_add_nc_u32`/`s_add_u32`.
fn strip_const_byte_offset(ir: &IrIndex<'_>, mut v: Value, initial_off: i16) -> (Value, u32) {
    let mut off = initial_off.max(0) as u32;
    for _ in 0..4 {
        v = ir.strip_mov(v);
        let Some(&site) = ir.def_inst.get(&v) else {
            break;
        };
        if let Some((next, k)) = peel_const_byte_offset_step(ir.inst(site)) {
            off += k;
            v = next;
            continue;
        }
        break;
    }
    (v, off)
}

/// Matches a TLAS base value (possibly plus a small constant byte offset `< 256`),
/// stepping through `mov` and BDD-reachable guarded old-dst VGPR overwrites.
fn match_tlas_base_with_off(
    ir: &IrIndex<'_>,
    st: &crate::structure::Structured,
    start: Value,
    tlas_lo_vals: &HashSet<Value>,
    load_cond: &[(Bool, bool)],
    meets: &mut crate::structure::Meets,
) -> Option<u32> {
    let mut seen = HashSet::new();
    let mut work = vec![(start, 0u32)];
    while let Some((cur, off)) = work.pop() {
        if !seen.insert((cur, off)) || seen.len() > 24 {
            continue;
        }
        if tlas_lo_vals.contains(&cur) {
            return Some(off);
        }
        let (old_v, new_ok) = guarded_vgpr_split(ir, st, cur, load_cond, meets);
        if let Some(ov) = old_v {
            work.push((ov, off));
        }
        if !new_ok {
            continue;
        }
        if let Some(&site) = ir.def_inst.get(&cur) {
            let inst = ir.inst(site);
            if let Some((next, k)) = peel_const_byte_offset_step(inst) {
                work.push((next, off + k));
            } else if inst.name() == "v_mov_b32"
                && let Fields::Valu(val) = &inst.fields
                && val.src.len() == 1
                && let Some(s) = read_op(inst, &val.src[0])
            {
                work.push((s, off));
            } else if inst.name() == "s_mov_b32"
                && let Fields::Sop { src, .. } = &inst.fields
                && src.len() == 1
                && let Some(s) = read_op(inst, &src[0])
            {
                work.push((s, off));
            }
        }
    }
    None
}

/// Matches `addr = tlas_base + ((inst_ptr >> 3) << 6) + byte_off` (vector OR scalar),
/// tracing through PHI nodes inside `site_blocks` AND BDD-reachable guarded old-dst
/// VGPR overwrites (e.g. disjoint `s_andn2` branches).
#[allow(clippy::too_many_arguments)]
fn match_instance_addr(
    ir: &IrIndex<'_>,
    st: &crate::structure::Structured,
    addr_lo: Value,
    _addr_hi: Value,
    inst_off: i16,
    tlas: &TlasInfo,
    inst_ptrs: &HashSet<Value>,
    site_blocks: &HashSet<usize>,
    load_cond: &[(Bool, bool)],
    meets: &mut crate::structure::Meets,
) -> Option<u32> {
    let off0 = inst_off.max(0) as u32;
    let mut seen = HashSet::new();
    let mut work = vec![(addr_lo, off0)];
    while let Some((cur, off)) = work.pop() {
        if !seen.insert((cur, off)) || seen.len() > 32 {
            continue;
        }
        let (old_v, new_ok) = guarded_vgpr_split(ir, st, cur, load_cond, meets);
        if let Some(ov) = old_v {
            work.push((ov, off));
        }
        if !new_ok {
            continue;
        }
        if let Some(&site) = ir.def_inst.get(&cur) {
            let inst = ir.inst(site);
            if let Some((next, k)) = peel_const_byte_offset_step(inst) {
                work.push((next, off + k));
            }
            match (inst.name(), &inst.fields) {
                ("v_mov_b32", Fields::Valu(val)) if val.src.len() == 1 => {
                    if let Some(s) = read_op(inst, &val.src[0]) {
                        work.push((s, off));
                    }
                    continue;
                }
                ("s_mov_b32", Fields::Sop { src, .. }) if src.len() == 1 => {
                    if let Some(s) = read_op(inst, &src[0]) {
                        work.push((s, off));
                    }
                    continue;
                }
                _ => {}
            }
            let pair = match (inst.name(), &inst.fields) {
                ("v_add_co_u32" | "v_add_nc_u32", Fields::Valu(v)) if v.src.len() >= 2 => {
                    read_op(inst, &v.src[0]).zip(read_op(inst, &v.src[1]))
                }
                ("s_add_u32", Fields::Sop { src, .. }) if src.len() >= 2 => {
                    read_op(inst, &src[0]).zip(read_op(inst, &src[1]))
                }
                _ => None,
            };
            if let Some((a, b)) = pair {
                for (x, y) in [(a, b), (b, a)] {
                    if match_node_byte_offset(ir, st, x, inst_ptrs, load_cond, meets)
                        && let Some(extra) = match_tlas_base_with_off(
                            ir,
                            st,
                            y,
                            &tlas.tlas_lo_vals,
                            load_cond,
                            meets,
                        )
                    {
                        return Some(off + extra);
                    }
                }
            }
        } else if let Some(&(pb, pi)) = ir.def_phi.get(&cur)
            && site_blocks.contains(&pb)
        {
            for &arg in &ir.p.blocks[pb].phis[pi].args {
                work.push((arg, off));
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy)]
enum TriNodeOff {
    Fixed(u32),
    /// Dynamic `52 + 4 * subtri` (or `cndmask(52, 52 + 4*subtri, subtri < 2)`) for `PrimitiveIndex`.
    PrimIdDynamic,
    /// `(blas_base << 8) + off` (BLAS header word, e.g. `+60` quantization/rotation header).
    BlasHeader(u32),
    /// `(blas_base << 8) + ((tri_ptr >> 3) << 6) + (12 * vtx_idx)` (triangle vertex position).
    VertexDynamic,
}

/// Matches `addr = (blas_base << 8) + ((tri_ptr >> 3) << 6) + off` (or `(blas_base << 8) + off`).
#[allow(clippy::too_many_arguments)]
fn match_blas_tri_addr(
    ir: &IrIndex<'_>,
    st: &crate::structure::Structured,
    addr_lo: Value,
    _addr_hi: Value,
    inst_off: i16,
    blas_bases: &HashSet<Value>,
    tri_ptrs: &HashSet<Value>,
    load_cond: &[(Bool, bool)],
    meets: &mut crate::structure::Meets,
) -> Option<TriNodeOff> {
    if blas_bases.is_empty() {
        return None;
    }
    let is_blas_shl8 = |start: Value, meets: &mut crate::structure::Meets| -> bool {
        let mut seen = HashSet::new();
        let mut work = vec![start];
        while let Some(x) = work.pop() {
            if !seen.insert(x) || seen.len() > 16 {
                continue;
            }
            let (ov, new_ok) = guarded_vgpr_split(ir, st, x, load_cond, meets);
            if let Some(o) = ov {
                work.push(o);
            }
            if !new_ok {
                continue;
            }
            let Some(&s) = ir.def_inst.get(&x) else { continue };
            let si = ir.inst(s);
            if si.name() == "v_mov_b32"
                && let Fields::Valu(mv) = &si.fields
                && mv.src.len() == 1
                && let Some(ms) = read_op(si, &mv.src[0])
            {
                work.push(ms);
                continue;
            }
            if si.name() == "v_lshlrev_b64"
                && let Fields::Valu(sv) = &si.fields
                && sv.src.len() >= 2
                && const_u32(&sv.src[0]) == Some(8)
                && read_op_word(si, &sv.src[1], 0)
                    .is_some_and(|bv| in_set_guarded(ir, st, bv, blas_bases, load_cond, meets))
            {
                return true;
            }
        }
        false
    };

    let is_tri_node_base = |v: Value, meets: &mut crate::structure::Meets| -> bool {
        let v = ir.strip_mov(v);
        let Some(&s) = ir.def_inst.get(&v) else { return false };
        let si = ir.inst(s);
        if !matches!(si.name(), "v_add_co_u32" | "v_add_nc_u32") {
            return false;
        }
        let Fields::Valu(sv) = &si.fields else { return false };
        if sv.src.len() < 2 {
            return false;
        }
        let (Some(sa), Some(sb)) = (read_op(si, &sv.src[0]), read_op(si, &sv.src[1])) else {
            return false;
        };
        (is_blas_shl8(sa, meets) && match_node_byte_offset(ir, st, sb, tri_ptrs, load_cond, meets))
            || (is_blas_shl8(sb, meets) && match_node_byte_offset(ir, st, sa, tri_ptrs, load_cond, meets))
    };

    let is_mul12 = |v: Value| -> bool {
        let v = ir.strip_mov(v);
        let Some(&s) = ir.def_inst.get(&v) else { return false };
        let si = ir.inst(s);
        matches!(si.name(), "v_mul_u32_u24" | "v_mul_lo_u32")
            && matches!(&si.fields, Fields::Valu(sv) if sv.src.len() >= 2 && (const_u32(&sv.src[0]) == Some(12) || const_u32(&sv.src[1]) == Some(12)))
    };

    let mut seen = HashSet::new();
    let mut work = vec![(addr_lo, inst_off.max(0) as u32)];
    while let Some((base_lo, off)) = work.pop() {
        if !seen.insert((base_lo, off)) || seen.len() > 24 {
            continue;
        }
        let (ov, new_ok) = guarded_vgpr_split(ir, st, base_lo, load_cond, meets);
        if let Some(o) = ov {
            work.push((o, off));
        }
        if !new_ok {
            continue;
        }
        // Case 0: Direct BLAS header load `(blas_base << 8) + off` (e.g. offset 60).
        if is_blas_shl8(base_lo, meets) {
            return Some(TriNodeOff::BlasHeader(off));
        }

        let Some(&site) = ir.def_inst.get(&base_lo) else { continue };
        let inst = ir.inst(site);
        if let Some((next, k)) = peel_const_byte_offset_step(inst) {
            work.push((next, off + k));
        }
        if inst.name() == "v_mov_b32"
            && let Fields::Valu(val) = &inst.fields
            && val.src.len() == 1
            && let Some(s) = read_op(inst, &val.src[0])
        {
            work.push((s, off));
            continue;
        }
        if !matches!(inst.name(), "v_add_co_u32" | "v_add_nc_u32") {
            continue;
        }
        let Fields::Valu(v) = &inst.fields else { continue };
        if v.src.len() < 2 {
            continue;
        }
        let (Some(a), Some(b)) = (read_op(inst, &v.src[0]), read_op(inst, &v.src[1])) else {
            continue;
        };

        // Case C: `v_add_co_u32(v_mul_u32_u24(12, vtx_idx), tri_node_base)` (triangle vertex fetch).
        if off == 0
            && ((is_mul12(a) && is_tri_node_base(b, meets))
                || (is_mul12(b) && is_tri_node_base(a, meets)))
        {
            return Some(TriNodeOff::VertexDynamic);
        }

        for (x, y) in [(a, b), (b, a)] {
            if !is_blas_shl8(x, meets) {
                continue;
            }
            // Case A: `y` is directly `((tri_ptr >> 3) << 6)` -> fixed byte offset `off`!
            if match_node_byte_offset(ir, st, y, tri_ptrs, load_cond, meets) {
                return Some(TriNodeOff::Fixed(off));
            }
            // Case B: `y` is `v_add_co_u32(subtri_off, (tri_ptr >> 3) << 6)` where
            //         `subtri_off` is `v_cndmask(52, v_lshl_add_u32(subtri, 2, 52), ...)` or `v_lshl_add_u32(subtri, 2, 52)`!
            let y = ir.strip_mov(y);
            if let Some(&ys) = ir.def_inst.get(&y) {
                let yi = ir.inst(ys);
                if matches!(yi.name(), "v_add_co_u32" | "v_add_nc_u32")
                    && let Fields::Valu(yv) = &yi.fields
                    && yv.src.len() >= 2
                    && let (Some(ya), Some(yb)) = (read_op(yi, &yv.src[0]), read_op(yi, &yv.src[1]))
                {
                    for (p1, p2) in [(ya, yb), (yb, ya)] {
                        if match_node_byte_offset(ir, st, p1, tri_ptrs, load_cond, meets)
                            && is_prim_id_subtri_offset(ir, p2)
                        {
                            return Some(TriNodeOff::PrimIdDynamic);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Checks if `v` is the primitive-index sub-triangle byte offset (`52 + 4 * (tri & 7)`
/// or `cndmask(52, 52 + 4 * subtri, 2 > subtri)`).
fn is_prim_id_subtri_offset(ir: &IrIndex<'_>, v: Value) -> bool {
    let v = ir.strip_mov(v);
    let Some(&s) = ir.def_inst.get(&v) else { return false };
    let inst = ir.inst(s);
    match (inst.name(), &inst.fields) {
        ("v_lshl_add_u32", Fields::Valu(val))
            if val.src.len() >= 3
                && const_u32(&val.src[1]) == Some(2)
                && const_u32(&val.src[2]) == Some(52) =>
        {
            true
        }
        ("v_cndmask_b32", Fields::Valu(val)) if val.src.len() >= 2 => {
            if const_u32(&val.src[0]) == Some(52)
                && let Some(r) = read_op(inst, &val.src[1])
            {
                return is_prim_id_subtri_offset(ir, r);
            }
            if const_u32(&val.src[1]) == Some(52)
                && let Some(r) = read_op(inst, &val.src[0])
            {
                return is_prim_id_subtri_offset(ir, r);
            }
            false
        }
        _ => false,
    }
}

/// Checks if `blas_base_val` explicitly flows into the address of any
/// `global_load_*` inside `allowed_blocks` that is NOT already in
/// `handled_loads` (e.g. vertex position or quantization scale fetch in
/// `CS_RaytraceVBuffer`).
fn blas_base_has_unhandled_load(
    ir: &IrIndex<'_>,
    start: Value,
    handled_loads: &HashSet<Site>,
    allowed_blocks: &HashSet<usize>,
) -> bool {
    let mut seen = HashSet::new();
    let mut work = vec![start];
    while let Some(v) = work.pop() {
        if !seen.insert(v) {
            continue;
        }
        if let Some(uses) = ir.inst_uses.get(&v) {
            for &u in uses {
                if !allowed_blocks.contains(&u.0) {
                    continue;
                }
                let ui = ir.inst(u);
                // Ignore implicit old-dst VGPR reads (register reuse under guard)!
                let explicitly_read = ui
                    .reads
                    .iter()
                    .any(|&(reg, rv)| rv == v && is_explicit_read(ui, reg));
                if !explicitly_read {
                    continue;
                }
                if ui.name().starts_with("global_load_") {
                    if !handled_loads.contains(&u) {
                        if std::env::var("VICTORY_HW_RT_WHY").ok().as_deref() == Some("2") {
                            eprintln!(
                                "  HWRT-WHY2 unhandled BLAS load at B{}:{} ({:#x}) {}",
                                u.0, u.1, ui.machine.offset, ui.name()
                            );
                        }
                        return true;
                    }
                    continue;
                }
                // Only propagate pointer taint through integer/address-calculation/copy ops
                // (never through floating-point math when a dead address register merges with
                // a float on a disjoint control-flow path!).
                let is_addr_op = matches!(
                    ui.name(),
                    "v_mov_b32"
                        | "v_cndmask_b32"
                        | "v_lshlrev_b64"
                        | "v_lshrrev_b64"
                        | "v_lshlrev_b32"
                        | "v_lshrrev_b32"
                        | "v_add_co_u32"
                        | "v_add_co_ci_u32"
                        | "v_add_nc_u32"
                        | "v_sub_co_u32"
                        | "v_sub_co_ci_u32"
                        | "v_sub_nc_u32"
                        | "v_add3_u32"
                        | "v_lshl_add_u32"
                        | "v_or_b32"
                        | "v_and_b32"
                        | "v_xor_b32"
                        | "v_and_or_b32"
                        | "v_or3_b32"
                        | "v_bfi_b32"
                        | "v_bfe_u32"
                );
                if !is_addr_op {
                    continue;
                }
                // Only propagate through vector data outputs (never scalar VCC/SCC carries!).
                for &(wreg, w) in &ui.writes {
                    if matches!(wreg, Reg::V(_)) {
                        work.push(w);
                    }
                }
            }
        }
        if let Some(puses) = ir.phi_uses.get(&v) {
            for &(pb, pi) in puses {
                if allowed_blocks.contains(&pb) && matches!(ir.p.blocks[pb].phis[pi].reg, Reg::V(_)) {
                    work.push(ir.p.blocks[pb].phis[pi].value);
                }
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Step 10: Dead Pre-Loop Setup Elimination
// ---------------------------------------------------------------------------

/// Marks pre-loop TLAS+48 root load and LDS stack-init `ds_write_b32` /
/// `v_mbcnt_lo_u32_b32` as dead when all their uses lie inside `loop_blocks`
/// (eliminating `SLOT_MEMORY`, LDS, and wave64 `v_mbcnt` from lifted shaders!).
fn collect_dead_preloop_sites(
    ir: &IrIndex<'_>,
    tlas: &TlasInfo,
    header: usize,
    loop_blocks: &HashSet<usize>,
    dead_sites: &mut Vec<Site>,
) {
    // 1. Pre-loop `global_load_dword [TLAS + 48]` feeding `cur_node` PHI in `header`.
    for &lo_v in &tlas.tlas_lo_vals {
        let Some(uses) = ir.inst_uses.get(&lo_v) else { continue };
        for &u in uses {
            if loop_blocks.contains(&u.0) {
                continue;
            }
            let ui = ir.inst(u);
            if ui.name() == "s_or_b32"
                && let Fields::Sop { src, .. } = &ui.fields
                && src.iter().any(|o| const_u32(o) == Some(48))
                && let Some(or_w) = primary_write(ui)
            {
                // Follow `or_w` -> `v_mov_b32` -> `global_load_dword`!
                let mut cand = vec![or_w];
                let mut ci = 0;
                while ci < cand.len() {
                    let cv = cand[ci];
                    ci += 1;
                    if let Some(u2s) = ir.inst_uses.get(&cv) {
                        for &u2 in u2s {
                            if loop_blocks.contains(&u2.0) {
                                continue;
                            }
                            let u2i = ir.inst(u2);
                            if u2i.name() == "v_mov_b32"
                                && let Some(w2) = primary_write(u2i)
                                && !cand.contains(&w2)
                            {
                                cand.push(w2);
                            } else if u2i.name() == "global_load_dword"
                                && let Some(root_val) = primary_write(u2i)
                                && only_feeds_loop(ir, root_val, loop_blocks)
                            {
                                dead_sites.push(u2);
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Pre-loop `ds_write_b32 v_sp, -1` and `v_mbcnt_lo_u32_b32` feeding `header` stack-ptr PHI!
    //    Look at all `header` PHIs whose entry value comes from `v_lshlrev_b32(..., 2, v_mbcnt)`!
    for phi in &ir.p.blocks[header].phis {
        let Some(entry_v) = ir.header_phi_entry_val(phi.value, loop_blocks) else {
            continue;
        };
        let sp = ir.strip_mov(entry_v);
        let Some(&shl_site) = ir.def_inst.get(&sp) else { continue };
        let shl_inst = ir.inst(shl_site);
        if shl_inst.name() != "v_lshlrev_b32" {
            continue;
        }
        let Fields::Valu(sv) = &shl_inst.fields else { continue };
        if sv.src.len() < 2 || const_u32(&sv.src[0]) != Some(2) {
            continue;
        }
        let Some(mb_v) = read_op(shl_inst, &sv.src[1]) else { continue };
        let Some(&mb_site) = ir.def_inst.get(&mb_v) else { continue };
        let mb_name = ir.inst(mb_site).name();
        // Wave32: `v_mbcnt_lo_u32_b32`; Wave64: `v_mbcnt_lo_u32_b32` -> `v_mbcnt_hi_u32_b32`.
        let mb_lo_pair = if mb_name == "v_mbcnt_lo_u32_b32" {
            None
        } else if mb_name == "v_mbcnt_hi_u32_b32" {
            if let Fields::Valu(mv) = &ir.inst(mb_site).fields
                && let Some(lo_op) = mv.src.get(1)
                && let Some(lo_v) = read_op(ir.inst(mb_site), lo_op)
                && let Some(&lo_site) = ir.def_inst.get(&lo_v)
                && ir.inst(lo_site).name() == "v_mbcnt_lo_u32_b32"
            {
                Some((lo_v, lo_site))
            } else {
                continue;
            }
        } else {
            continue;
        };
        // Helper: returns true if `v` has NO explicit instruction use outside `allowed_site` / `loop_blocks`
        // (ignoring implicit old-dst VGPR reads from guarded register reuse!).
        let only_explicitly_used_by = |v: Value, allowed_site: Site| -> bool {
            let inst_ok = ir.inst_uses.get(&v).is_none_or(|us| {
                us.iter().all(|&s| {
                    if s == allowed_site || loop_blocks.contains(&s.0) {
                        return true;
                    }
                    let ui = ir.inst(s);
                    !ui.reads
                        .iter()
                        .any(|&(reg, rv)| rv == v && is_explicit_read(ui, reg))
                })
            });
            if !inst_ok {
                return false;
            }
            // Only allow PHI uses inside `loop_blocks` (or no PHI uses at all).
            ir.phi_uses
                .get(&v)
                .is_none_or(|ps| ps.iter().all(|&(pb, _)| loop_blocks.contains(&pb)))
        };

        // Check all uses of `sp` outside `loop_blocks`: if they are ONLY `ds_write_b32 sp, -1`
        // (and copies into `header`), mark the `ds_write_b32` dead!
        let mut ds_writes = Vec::new();
        let mut all_dead = true;
        if let Some(uses) = ir.inst_uses.get(&sp) {
            for &u in uses {
                if loop_blocks.contains(&u.0) {
                    continue;
                }
                let ui = ir.inst(u);
                if !ui
                    .reads
                    .iter()
                    .any(|&(reg, rv)| rv == sp && is_explicit_read(ui, reg))
                {
                    continue;
                }
                if ui.name() == "ds_write_b32"
                    && let Fields::Ds { data, .. } = &ui.fields
                    && data.first().and_then(|d| read_op(ui, d)).and_then(|dv| ir.const_val(dv)) == Some(u32::MAX)
                {
                    ds_writes.push(u);
                } else if ui.name() == "v_mov_b32"
                    && let Some(w) = primary_write(ui)
                    && only_feeds_loop(ir, w, loop_blocks)
                {
                    // Plain copy into the loop header.
                } else {
                    all_dead = false;
                }
            }
        }
        if all_dead && !ds_writes.is_empty() {
            dead_sites.extend(ds_writes);
            // Also check if `mb_v` has no other explicit uses outside `shl_site`!
            if only_explicitly_used_by(mb_v, shl_site) {
                dead_sites.push(mb_site);
                dead_sites.push(shl_site);
                if let Some((lo_v, lo_site)) = mb_lo_pair
                    && only_explicitly_used_by(lo_v, mb_site)
                {
                    dead_sites.push(lo_site);
                }
            }
        }
    }
}

/// Eliminates dead Template B pre-loop `v_writelane_b32` (wave-stack init) and
/// `v_mbcnt_lo/hi_u32_b32` instructions whose results are only used inside lifted loops.
fn collect_dead_preloop_bvh32_sites(
    ir: &IrIndex<'_>,
    preloop_regs: &[Value],
    all_lifted_blocks: &HashSet<usize>,
    dead_sites: &mut HashMap<Site, u32>,
) {
    let mut visited = HashSet::new();
    let mut work: Vec<Value> = preloop_regs.to_vec();
    while let Some(v) = work.pop() {
        if !visited.insert(v) {
            continue;
        }
        let Some(&site) = ir.def_inst.get(&v) else {
            continue;
        };
        if all_lifted_blocks.contains(&site.0) {
            continue;
        }
        let inst = ir.inst(site);
        let name = inst.name();
        if !matches!(name, "v_writelane_b32" | "v_mbcnt_lo_u32_b32" | "v_mbcnt_hi_u32_b32") {
            continue;
        }
        // Only eliminate if every explicit use of `v` is inside `all_lifted_blocks` or an already-dead site!
        let only_dead = ir.inst_uses.get(&v).is_none_or(|us| {
            us.iter().all(|&u| {
                if all_lifted_blocks.contains(&u.0) || dead_sites.contains_key(&u) {
                    return true;
                }
                let ui = ir.inst(u);
                !ui.reads
                    .iter()
                    .any(|&(reg, rv)| rv == v && is_explicit_read(ui, reg))
            })
        }) && ir.phi_uses.get(&v).is_none_or(|ps| {
            ps.iter().all(|&(pb, _)| all_lifted_blocks.contains(&pb))
        });
        if only_dead {
            dead_sites.insert(site, 0);
            // For `v_writelane_b32` chain (`14 -> 13 -> 12`) or `v_mbcnt_hi -> v_mbcnt_lo`, follow inputs!
            for &(_, rv) in &inst.reads {
                work.push(rv);
            }
        }
    }
}

/// Returns true if every explicit transitive use of `start` is inside `loop_blocks`.
fn only_feeds_loop(ir: &IrIndex<'_>, start: Value, loop_blocks: &HashSet<usize>) -> bool {
    let mut seen = HashSet::new();
    let mut work = vec![start];
    while let Some(v) = work.pop() {
        if !seen.insert(v) {
            continue;
        }
        if let Some(uses) = ir.inst_uses.get(&v) {
            for &u in uses {
                if loop_blocks.contains(&u.0) {
                    continue;
                }
                let ui = ir.inst(u);
                if !ui
                    .reads
                    .iter()
                    .any(|&(reg, rv)| rv == v && is_explicit_read(ui, reg))
                {
                    continue;
                }
                if ui.name() == "v_mov_b32"
                    && let Some(w) = primary_write(ui)
                {
                    work.push(w);
                } else {
                    return false;
                }
            }
        }
        if let Some(puses) = ir.phi_uses.get(&v) {
            for &(pb, _) in puses {
                if !loop_blocks.contains(&pb) {
                    return false;
                }
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------
// DXIL `RayQuery` Emission inside `Lower`
// ---------------------------------------------------------------------------

impl<'a> Lower<'a> {
    /// Emits DXIL `RayQuery` code for the lifted query whose header is `header_block`.
    pub(super) fn emit_ray_query(&mut self, header_block: usize) -> Result<(), Stop> {
        let qidx = self.rq.by_header[&header_block];
        let q = self.rq.query_list[qidx].clone();
        let offset = self.x.p.blocks[header_block].offset;
        let fail = |w: Why| Stop::Fail(crate::ShaderError::Unsupported { offset, what: w });

        // 1. Bind `header_block`'s entry-only PHIs (only from predecessors outside `q.loop_blocks`).
        //    When there is only 1 entry pred, resolve directly from `self.vals` (no single-pred PHI);
        //    when there are >= 2 entry preds, create a DXIL PHI whose back-edge is skipped in `fill_phis`.
        let p = self.x.p;
        if q.entry_preds.len() == 1 {
            let ep = q.entry_preds[0];
            let ep_idx = p.blocks[header_block]
                .preds
                .iter()
                .position(|&x| x == ep)
                .unwrap();
            for phi in &p.blocks[header_block].phis {
                if matches!(phi.reg, Reg::S(c) if c == EXEC || c == EXEC + 1) {
                    continue;
                }
                let arg = phi.args[ep_idx];
                let val = match self.get(arg) {
                    Ok(v) => v,
                    Err(w) => Val::Missing(w),
                };
                self.vals.insert(phi.value, val);
            }
        } else {
            for (pi, phi) in p.blocks[header_block].phis.iter().enumerate() {
                let val = match phi.reg {
                    Reg::S(c) if c == EXEC || c == EXEC + 1 => Val::Missing("a lane mask"),
                    _ if self.bad.contains_key(&phi.value) => Val::Missing(self.bad[&phi.value]),
                    Reg::Scc => {
                        let v = self.s.m.phi(self.cur, self.s.t.i1);
                        self.data_phis.push((v, header_block, pi));
                        Val::Bit(v)
                    }
                    _ => {
                        let v = self.s.m.phi(self.cur, self.s.t.i32);
                        self.data_phis.push((v, header_block, pi));
                        Val::I32(v)
                    }
                };
                self.vals.insert(phi.value, val);
            }
        }

        // 2. Allocate `RayQuery` handle in entry block (dominates all post-loop uses!)
        //    and obtain the TLAS SRV handle (either root TLAS SRV or `ResourceDescriptorHeap`).
        let rq = self.s.allocate_ray_query(self.s.entry, q.const_ray_flags);
        self.rq_handles.insert(qidx, rq);
        let tlas_handle = match q.tlas {
            TlasSource::RootTable { tlas_slot, .. } => self.s.root_tlas_handle(tlas_slot),
            TlasSource::Heap { const_off, dynamic } => {
                let c = self.cur;
                let mut byte = self.s.m.i32(const_off);
                if let Some(dv) = dynamic {
                    let d = self.i32_of(dv).map_err(fail)?;
                    byte = self.s.m.bin(c, Bin::Add, byte, d);
                }
                let k5 = self.s.m.i32(5);
                let idx = self.s.m.bin(c, Bin::LShr, byte, k5);
                // DXIL ResourceKind::RTAccelerationStructure = 16, props1 = 0.
                self.s.heap_handle(c, idx, false, false, (16, 0))
            }
        };

        // 3. Read ray parameters at `self.cur` (inside `header_block`).
        let mut origin = [rq; 3];
        let mut dir = [rq; 3];
        for c in 0..3 {
            let ov = self.i32_of(q.origin_vals[c]).map_err(fail)?;
            let dv = self.i32_of(q.dir_vals[c]).map_err(fail)?;
            origin[c] = self.as_float(ov);
            dir[c] = self.as_float(dv);
        }
        let tmax_i32 = self.i32_of(q.tmax_val).map_err(fail)?;
        let tmax = self.as_float(tmax_i32);
        let tmin = match q.tmin {
            TMin::Zero => self.s.m.f32(0.0f32.to_bits()),
            TMin::Value(v) => {
                let tv = self.i32_of(v).map_err(fail)?;
                self.as_float(tv)
            }
        };
        let entry_blk = self.cur;
        let instance_mask = match q.instance_mask {
            InstanceMask::Const(m) => self.s.m.i32(u32::from(m)),
            InstanceMask::Value(v) => {
                let mv = self.i32_of(v).map_err(fail)?;
                let kff = self.s.m.i32(0xFF);
                self.s.m.bin(entry_blk, Bin::And, mv, kff)
            }
            InstanceMask::ValueShr24(v) => {
                let mv = self.i32_of(v).map_err(fail)?;
                let k24 = self.s.m.i32(24);
                self.s.m.bin(entry_blk, Bin::LShr, mv, k24)
            }
        };
        // Read initial values of user callback accumulators (if any).
        let mut acc_inits = Vec::with_capacity(q.accumulators.len());
        for (ai, acc) in q.accumulators.iter().enumerate() {
            let iv = self.i32_of(acc.header_phi).map_err(|w| {
                if why_enabled() {
                    eprintln!("  HWRT-EMIT-ERR Q{qidx} at {offset:#x}: acc[{ai}].header_phi {:?}: {w}", acc.header_phi);
                }
                fail(w)
            })?;
            acc_inits.push(iv);
        }

        // 3b. Optional per-lane active-mask guard (Template B wave-shared loops:
        //     skip `TraceRayInline` + `Proceed` for lanes whose bit in `s_active` is 0,
        //     preserving their pre-loop initial values in `merge_blk`!).
        let zero = self.s.m.i32(0);
        let active_guard = if let Some(mask_v) = q.active_mask
            && let Some(&b_node) = self.x.st.masks.get(&mask_v)
            && self.x.st.bools.meet_seen(
                &[(self.x.st.reach[header_block], true), (b_node, false)],
                &mut crate::structure::Meets::default(),
            )
        {
            let active_cond = self.boolean(b_node, entry_blk).map_err(fail)?;
            // Capture pre-loop initial values for all live-outs before branching!
            let mut live_inits = Vec::with_capacity(q.live_outs.len());
            for &(_, kind, init_phi) in &q.live_outs {
                let iv = match kind {
                    LiveOutKind::IterOverflowZero | LiveOutKind::DeadZero => zero,
                    LiveOutKind::Accumulator(ai) => acc_inits[ai],
                    LiveOutKind::CommittedRayT => tmax_i32,
                    _ => init_phi
                        .and_then(|hp| self.i32_of(hp).ok())
                        .unwrap_or(zero),
                };
                live_inits.push(iv);
            }
            let trace_blk = self.s.m.new_block();
            let merge_blk = self.s.m.new_block();
            self.s
                .m
                .terminate(entry_blk, Term::CondBr(active_cond, trace_blk, merge_blk));
            self.cur = trace_blk;
            Some((trace_blk, merge_blk, live_inits))
        } else {
            None
        };

        let trace_c = self.cur;

        // 4. Emit `dx.op.rayQuery_TraceRayInline`!
        let dyn_flags = match q.dyn_ray_flags {
            Some(df) => self.i32_of(df).map_err(fail)?,
            None => self.s.m.i32(0),
        };
        self.s.ray_query_trace_inline(
            trace_c,
            rq,
            tlas_handle,
            dyn_flags,
            instance_mask,
            origin,
            tmin,
            dir,
            tmax,
        );

        // 5. Emit the `while (rayQuery_Proceed(rq))` loop!
        let proceed_hdr = self.s.m.new_block();
        let done_blk = self.s.m.new_block();
        self.s.m.terminate(trace_c, Term::Br(proceed_hdr));

        // Create `proceed_hdr` PHIs for user callback accumulators.
        let i32t = self.s.t.i32;
        let mut acc_phis = Vec::with_capacity(q.accumulators.len());
        for _ in &q.accumulators {
            acc_phis.push(self.s.m.phi(proceed_hdr, i32t));
        }

        let has_more = self.s.ray_query_proceed(proceed_hdr, rq);

        if let Some(cb) = &q.callback {
            let cb_check = self.s.m.new_block();
            let cb_body = self.s.m.new_block();
            let cb_latch = self.s.m.new_block();
            self.s
                .m
                .terminate(proceed_hdr, Term::CondBr(has_more, cb_check, done_blk));

            // Guard: only run triangle candidate callback if `CandidateType(rq) == 0` (non-opaque triangle).
            let ctype = self.s.ray_query_state_i32(cb_check, rq, rq_op::CANDIDATE_TYPE);
            let k0 = self.s.m.i32(0);
            let is_tri = self.s.m.cmp(cb_check, pred::EQ, ctype, k0);
            self.s
                .m
                .terminate(cb_check, Term::CondBr(is_tri, cb_body, cb_latch));

            // Inside `cb_body`: bind candidate inputs, committed-so-far inputs,
            // accumulator PHIs, and prebound pre-callback lane bits!
            self.cur = cb_body;
            let cand_t_f = self
                .s
                .ray_query_state_f32(cb_body, rq, rq_op::CANDIDATE_TRIANGLE_RAY_T);
            let cand_t_i = self.as_int(cand_t_f);
            self.vals.insert(cb.cand_t, Val::I32(cand_t_i));

            let cand_ff_b =
                self.s
                    .ray_query_state_i1(cb_body, rq, rq_op::CANDIDATE_TRIANGLE_FRONT_FACE);
            let k_fe = self.s.m.i32(0xfe);
            let k_ff = self.s.m.i32(0xff);
            let cand_ff_i = self.s.m.select(cb_body, cand_ff_b, k_fe, k_ff);
            if let Some(ff_v) = cb.cand_ff {
                self.vals.insert(ff_v, Val::I32(cand_ff_i));
            }
            if let Some(inv_v) = cb.cand_inv_d {
                // `inv_d > 0` iff front-face (with `v_flags = 0`, so `ccw = 0`),
                // making inline front-face calculations evaluate identically!
                let pos1 = self.s.m.i32(1.0f32.to_bits());
                let neg1 = self.s.m.i32((-1.0f32).to_bits());
                let synth_inv_d = self.s.m.select(cb_body, cand_ff_b, pos1, neg1);
                self.vals.insert(inv_v, Val::I32(synth_inv_d));
            }
            if let Some(u_v) = cb.cand_u {
                let u_f = self.s.ray_query_state_vec_f32(
                    cb_body,
                    rq,
                    rq_op::CANDIDATE_TRIANGLE_BARYCENTRICS,
                    0,
                );
                let u_i = self.as_int(u_f);
                self.vals.insert(u_v, Val::I32(u_i));
            }
            if let Some(v_v) = cb.cand_v {
                let v_f = self.s.ray_query_state_vec_f32(
                    cb_body,
                    rq,
                    rq_op::CANDIDATE_TRIANGLE_BARYCENTRICS,
                    1,
                );
                let v_i = self.as_int(v_f);
                self.vals.insert(v_v, Val::I32(v_i));
            }
            let k8 = self.s.m.i32(8);
            for &ct_v in &cb.cand_tris {
                self.vals.insert(ct_v, Val::I32(k8));
            }
            for &ci_v in &cb.cand_insts {
                self.vals.insert(ci_v, Val::I32(k8));
            }
            for &cf_v in &cb.cand_flags {
                self.vals.insert(cf_v, Val::I32(zero));
            }
            // Bind committed-so-far values in case the callback reads them.
            let old_t_f = self.s.ray_query_state_f32(cb_body, rq, rq_op::COMMITTED_RAY_T);
            let old_t_i = self.as_int(old_t_f);
            self.vals.insert(cb.committed_t_old, Val::I32(old_t_i));
            if cb.committed_tri_old.is_some() || cb.committed_inst_old.is_some() {
                let st_i = self
                    .s
                    .ray_query_state_i32(cb_body, rq, rq_op::COMMITTED_STATUS);
                let k1 = self.s.m.i32(1);
                let is_hit = self.s.m.cmp(cb_body, pred::EQ, st_i, k1);
                let sent = self.s.m.select(cb_body, is_hit, k8, zero);
                if let Some(v) = cb.committed_tri_old {
                    self.vals.insert(v, Val::I32(sent));
                }
                if let Some(v) = cb.committed_inst_old {
                    self.vals.insert(v, Val::I32(sent));
                }
            }
            if let Some(v) = cb.committed_u_old {
                let u_f = self.s.ray_query_state_vec_f32(
                    cb_body,
                    rq,
                    rq_op::COMMITTED_TRIANGLE_BARYCENTRICS,
                    0,
                );
                let u_i = self.as_int(u_f);
                self.vals.insert(v, Val::I32(u_i));
            }
            if let Some(v) = cb.committed_v_old {
                let v_f = self.s.ray_query_state_vec_f32(
                    cb_body,
                    rq,
                    rq_op::COMMITTED_TRIANGLE_BARYCENTRICS,
                    1,
                );
                let v_i = self.as_int(v_f);
                self.vals.insert(v, Val::I32(v_i));
            }
            if let Some(v) = cb.committed_ff_old {
                let ff_b =
                    self.s
                        .ray_query_state_i1(cb_body, rq, rq_op::COMMITTED_TRIANGLE_FRONT_FACE);
                let ff_i = self.s.m.select(cb_body, ff_b, k_fe, k_ff);
                self.vals.insert(v, Val::I32(ff_i));
            }
            // Bind read-only in-loop PHIs/copies (e.g. Template B `inner_header` PHIs)
            // first so accumulator & candidate bindings below take precedence if any overlap!
            for &(rv, src_v) in &cb.forwarded_in_loop_vals {
                if !self.vals.contains_key(&rv)
                    && let Ok(v) = self.get(src_v)
                {
                    self.vals.insert(rv, v);
                }
            }
            // Bind accumulator header PHIs (and any in-loop copies/PHIs) to `proceed_hdr` PHIs.
            for (acc, &ap) in q.accumulators.iter().zip(&acc_phis) {
                self.vals.insert(acc.header_phi, Val::I32(ap));
                for &v in &acc.in_loop_vals {
                    self.vals.insert(v, Val::I32(ap));
                }
            }
            // Prebind outer lane-mask atoms and mask PHIs so guards/branches/masks inside callback work cleanly.
            for &(lv, kind) in &cb.prebound_lanes {
                let bit = match kind {
                    PreboundLane::Const(truth) => self.s.m.bool(truth),
                    PreboundLane::CandFrontFace => cand_ff_b,
                };
                self.lane_bits.insert(lv, bit);
            }
            for &pid in &cb.prebound_mask_phis {
                self.mask_phis.insert(pid, self.s.m.bool(true));
            }
            for &old_v in &cb.dead_old_dsts {
                self.vals.entry(old_v).or_insert(Val::I32(zero));
            }

            // Lower the callback instructions!
            let cb_end_dxil = match &cb.kind {
                CallbackKind::Inline { block, start, end } => {
                    self.cur_ir = *block;
                    for i in *start..*end {
                        self.inst(*block, i)?;
                    }
                    self.cur
                }
                CallbackKind::Blocks { blocks, merge_block } => {
                    // Allocate DXIL blocks for the callback blocks & redirect `merge_block`
                    // temporarily to `cb_commit_blk` so callback branches into `merge_block`
                    // land at our commit check!
                    let cb_commit_blk = self.s.m.new_block();
                    let saved_merge = self.block[*merge_block];
                    self.block[*merge_block] = Some(cb_commit_blk);

                    // Pre-create loop counters for any inner waterfall loops inside callback!
                    let cb_set: HashSet<usize> = blocks.iter().copied().collect();
                    for &b in blocks {
                        let is_hdr = p.blocks[b]
                            .preds
                            .iter()
                            .any(|&pr| cb_set.contains(&pr) && self.rpo[b] <= self.rpo[pr]);
                        if is_hdr {
                            let blk = self.block[b].expect("reachable");
                            let phi = self.s.m.phi(blk, self.s.t.i32);
                            self.counters.insert(b, (phi, Vec::new()));
                        }
                    }

                    let cb_entry_dxil = self.block[blocks[0]].expect("reachable");
                    self.enter_loop(header_block, blocks[0], cb_body);
                    self.s.m.terminate(cb_body, Term::Br(cb_entry_dxil));

                    for &b in blocks {
                        self.cur = self.block[b].expect("reachable");
                        self.cur_ir = b;
                        for (pi, phi) in p.blocks[b].phis.iter().enumerate() {
                            let val = match phi.reg {
                                Reg::S(c) if c == EXEC || c == EXEC + 1 => Val::Missing("a lane mask"),
                                _ if self.bad.contains_key(&phi.value) => {
                                    Val::Missing(self.bad[&phi.value])
                                }
                                Reg::Scc => {
                                    let v = self.s.m.phi(self.cur, self.s.t.i1);
                                    self.data_phis.push((v, b, pi));
                                    Val::Bit(v)
                                }
                                _ => {
                                    let v = self.s.m.phi(self.cur, self.s.t.i32);
                                    self.data_phis.push((v, b, pi));
                                    Val::I32(v)
                                }
                            };
                            self.vals.insert(phi.value, val);
                        }
                        self.lds_run = None;
                        let mut i = 0;
                        while i < p.blocks[b].insts.len() {
                            self.inst(b, i)?;
                            if let Some(end) =
                                self.sections.get(&b).and_then(|s| s.get(&i)).map(|s| s.end)
                            {
                                for j in i + 1..end {
                                    let inst = &p.blocks[b].insts[j];
                                    if super::whole_wave_side_effect(inst) {
                                        return Err(fail("a side effect in a whole-wave section"));
                                    }
                                    self.section_inst(b, j, i);
                                }
                                i = end;
                                continue;
                            }
                            i += 1;
                        }
                        // (as `run`: after the exit, which a meet may move on)
                        self.exit(b)?;
                        self.tail[b] = Some(self.cur);
                    }

                    // Restore `self.block[*merge_block]` (unused since `merge_block` is skipped).
                    self.block[*merge_block] = saved_merge;
                    cb_commit_blk
                }
            };

            // Emit commit / abort decision at `cb_end_dxil`!
            self.cur = cb_end_dxil;
            let mut acc_nexts = Vec::with_capacity(q.accumulators.len());
            for (ai, acc) in q.accumulators.iter().enumerate() {
                let nv = self.i32_of(acc.next_val).map_err(|w| {
                    if why_enabled() {
                        eprintln!("  HWRT-EMIT-ERR Q{qidx} at {offset:#x}: acc[{ai}].next_val {:?}: {w}", acc.next_val);
                    }
                    fail(w)
                })?;
                acc_nexts.push(nv);
            }

            let commit_cond = match cb.commit_decision {
                CommitDecision::Always => Some(self.s.m.bool(true)),
                CommitDecision::Never => None,
                CommitDecision::Mask { mask_val, invert } => {
                    let &b_node = self
                        .x
                        .st
                        .masks
                        .get(&mask_val)
                        .ok_or_else(|| fail("callback commit mask not tracked"))?;
                    let mut cond = self.boolean(b_node, cb_end_dxil).map_err(fail)?;
                    if invert {
                        let t = self.s.m.bool(true);
                        cond = self.s.m.bin(cb_end_dxil, Bin::Xor, cond, t);
                    }
                    Some(cond)
                }
            };

            if let Some(cond) = commit_cond {
                let do_commit = self.s.m.new_block();
                self.s
                    .m
                    .terminate(cb_end_dxil, Term::CondBr(cond, do_commit, cb_latch));
                self.s.ray_query_commit_non_opaque(do_commit, rq);
                if cb.abort_on_commit {
                    self.s.ray_query_abort(do_commit, rq);
                }
                self.s.m.terminate(do_commit, Term::Br(cb_latch));
                // Merge accumulator values at `cb_latch` from `cb_check` (non-tri), `cb_end_dxil`, `do_commit`.
                for ((acc_phi, &init), &next_v) in
                    acc_phis.iter().zip(&acc_inits).zip(&acc_nexts)
                {
                    let latch_phi = self.s.m.phi(cb_latch, i32t);
                    self.s.m.set_phi(
                        latch_phi,
                        vec![
                            (*acc_phi, cb_check),
                            (next_v, cb_end_dxil),
                            (next_v, do_commit),
                        ],
                    );
                    self.s
                        .m
                        .set_phi(*acc_phi, vec![(init, trace_c), (latch_phi, cb_latch)]);
                }
            } else {
                self.s.m.terminate(cb_end_dxil, Term::Br(cb_latch));
                for ((acc_phi, &init), &next_v) in
                    acc_phis.iter().zip(&acc_inits).zip(&acc_nexts)
                {
                    let latch_phi = self.s.m.phi(cb_latch, i32t);
                    self.s
                        .m
                        .set_phi(latch_phi, vec![(*acc_phi, cb_check), (next_v, cb_end_dxil)]);
                    self.s
                        .m
                        .set_phi(*acc_phi, vec![(init, trace_c), (latch_phi, cb_latch)]);
                }
            }
            self.s.m.terminate(cb_latch, Term::Br(proceed_hdr));
        } else {
            // Opaque-only: trivial `while (rayQuery_Proceed(rq)) {}` loop.
            self.s
                .m
                .terminate(proceed_hdr, Term::CondBr(has_more, proceed_hdr, done_blk));
        }

        // 6. Materialize all live-out committed values in `done_blk`!
        self.cur = done_blk;
        let mut cached_t: Option<V> = None;
        let mut cached_sent: Option<V> = None;
        let mut cached_u: Option<V> = None;
        let mut cached_v: Option<V> = None;
        let mut cached_ff: Option<V> = None;

        let mut rq_live_vals = Vec::with_capacity(q.live_outs.len());
        for &(_, kind, _) in &q.live_outs {
            let v = match kind {
                LiveOutKind::CommittedRayT => *cached_t.get_or_insert_with(|| {
                    let f = self.s.ray_query_state_f32(done_blk, rq, rq_op::COMMITTED_RAY_T);
                    self.as_int(f)
                }),
                LiveOutKind::CommittedHitSentinel => *cached_sent.get_or_insert_with(|| {
                    let st_i = self
                        .s
                        .ray_query_state_i32(done_blk, rq, rq_op::COMMITTED_STATUS);
                    let k1 = self.s.m.i32(1);
                    let hit = self.s.m.cmp(done_blk, pred::EQ, st_i, k1);
                    let k8 = self.s.m.i32(8);
                    self.s.m.select(done_blk, hit, k8, zero)
                }),
                LiveOutKind::CommittedBaryU => *cached_u.get_or_insert_with(|| {
                    let f = self.s.ray_query_state_vec_f32(
                        done_blk,
                        rq,
                        rq_op::COMMITTED_TRIANGLE_BARYCENTRICS,
                        0,
                    );
                    self.as_int(f)
                }),
                LiveOutKind::CommittedBaryV => *cached_v.get_or_insert_with(|| {
                    let f = self.s.ray_query_state_vec_f32(
                        done_blk,
                        rq,
                        rq_op::COMMITTED_TRIANGLE_BARYCENTRICS,
                        1,
                    );
                    self.as_int(f)
                }),
                LiveOutKind::CommittedFrontFace => *cached_ff.get_or_insert_with(|| {
                    let ff = self.s.ray_query_state_i1(
                        done_blk,
                        rq,
                        rq_op::COMMITTED_TRIANGLE_FRONT_FACE,
                    );
                    let k_fe = self.s.m.i32(0xfe);
                    let k_ff = self.s.m.i32(0xff);
                    self.s.m.select(done_blk, ff, k_fe, k_ff)
                }),
                LiveOutKind::IterOverflowZero | LiveOutKind::DeadZero => zero,
                LiveOutKind::Accumulator(idx) => acc_phis[idx],
            };
            rq_live_vals.push(v);
        }

        // If `active_guard` wrapped the query, merge `done_blk` with `entry_blk` in `merge_blk`!
        let final_blk = if let Some((_, merge_blk, live_inits)) = active_guard {
            self.s.m.terminate(done_blk, Term::Br(merge_blk));
            self.cur = merge_blk;
            for ((&(val, kind, _), &rq_v), &init_v) in
                q.live_outs.iter().zip(&rq_live_vals).zip(&live_inits)
            {
                let merged = if matches!(kind, LiveOutKind::IterOverflowZero | LiveOutKind::DeadZero) {
                    zero
                } else {
                    let phi = self.s.m.phi(merge_blk, i32t);
                    self.s
                        .m
                        .set_phi(phi, vec![(rq_v, done_blk), (init_v, entry_blk)]);
                    phi
                };
                self.vals.insert(val, Val::I32(merged));
            }
            merge_blk
        } else {
            for (&(val, _, _), &rq_v) in q.live_outs.iter().zip(&rq_live_vals) {
                self.vals.insert(val, Val::I32(rq_v));
            }
            done_blk
        };

        // 7. Connect `final_blk` directly to `q.exit`, masquerading as `q.latch` for `q.exit`'s PHIs!
        self.tail[q.latch] = Some(final_blk);
        if self.rpo[q.exit] > self.rpo[q.latch] {
            self.enter_loop(q.latch, q.exit, final_blk);
        }
        let exit_dxil = self.block[q.exit].expect("reachable exit");
        self.s.m.terminate(final_blk, Term::Br(exit_dxil));
        Ok(())
    }

    /// Emits DXIL `RayQuery` state getter(s) for `kind` on `rq` in `self.cur`,
    /// returning the 1, 3, or 4 `i32` words to store into `dst..dst+N`.
    fn emit_rq_attr_words(&mut self, rq: V, candidate: bool, kind: AttrKind) -> Vec<V> {
        let c = self.cur;
        match kind {
            AttrKind::InstanceId => {
                let op = if candidate {
                    rq_op::CANDIDATE_INSTANCE_ID
                } else {
                    rq_op::COMMITTED_INSTANCE_ID
                };
                vec![self.s.ray_query_state_i32(c, rq, op)]
            }
            AttrKind::InstanceContribution => {
                let op = if candidate {
                    rq_op::CANDIDATE_INSTANCE_CONTRIBUTION
                } else {
                    rq_op::COMMITTED_INSTANCE_CONTRIBUTION
                };
                vec![self.s.ray_query_state_i32(c, rq, op)]
            }
            AttrKind::InstanceIndex => {
                let op = if candidate {
                    rq_op::CANDIDATE_INSTANCE_INDEX
                } else {
                    rq_op::COMMITTED_INSTANCE_INDEX
                };
                vec![self.s.ray_query_state_i32(c, rq, op)]
            }
            AttrKind::GeometryIndexShl8 => {
                let op = if candidate {
                    rq_op::CANDIDATE_GEOMETRY_INDEX
                } else {
                    rq_op::COMMITTED_GEOMETRY_INDEX
                };
                let g = self.s.ray_query_state_i32(c, rq, op);
                let k8 = self.s.m.i32(8);
                vec![self.s.m.bin(c, Bin::Shl, g, k8)]
            }
            AttrKind::PrimitiveIndex => {
                let op = if candidate {
                    rq_op::CANDIDATE_PRIMITIVE_INDEX
                } else {
                    rq_op::COMMITTED_PRIMITIVE_INDEX
                };
                vec![self.s.ray_query_state_i32(c, rq, op)]
            }
            AttrKind::ObjToWorldRow(row) => {
                let op = if candidate {
                    rq_op::CANDIDATE_OBJ_TO_WORLD_3X4
                } else {
                    rq_op::COMMITTED_OBJ_TO_WORLD_3X4
                };
                (0..4u8)
                    .map(|col| {
                        let f = self.s.ray_query_state_matrix_f32(c, rq, op, row, col);
                        self.as_int(f)
                    })
                    .collect()
            }
            AttrKind::ConstU32(k) => vec![self.s.m.i32(k)],
            AttrKind::SynthTriVertex(0) => {
                let z = self.s.m.i32(0);
                vec![z, z, z]
            }
            AttrKind::SynthTriVertex(idx) => {
                // Build a branchless Duff orthonormal basis `(t1, t2)` whose cross product
                // equals `n = -normalize(ObjectRayDir) * (FrontFace ? 1 : -1)` so downstream
                // `ObjectToWorld3x3 * n * (FrontFace ? 1 : -1)` yields `-normalize(WorldRayDir)`.
                let (dir_op, ff_op) = if candidate {
                    (rq_op::CANDIDATE_OBJECT_RAY_DIR, rq_op::CANDIDATE_TRIANGLE_FRONT_FACE)
                } else {
                    (rq_op::COMMITTED_OBJECT_RAY_DIR, rq_op::COMMITTED_TRIANGLE_FRONT_FACE)
                };
                let dx = self.s.ray_query_state_vec_f32(c, rq, dir_op, 0);
                let dy = self.s.ray_query_state_vec_f32(c, rq, dir_op, 1);
                let dz = self.s.ray_query_state_vec_f32(c, rq, dir_op, 2);
                let ff = self.s.ray_query_state_i1(c, rq, ff_op);

                let xx = self.s.m.bin(c, Bin::Mul, dx, dx);
                let yy = self.s.m.bin(c, Bin::Mul, dy, dy);
                let zz = self.s.m.bin(c, Bin::Mul, dz, dz);
                let xy = self.s.m.bin(c, Bin::Add, xx, yy);
                let len_sq = self.s.m.bin(c, Bin::Add, xy, zz);
                let eps = self.s.m.f32(1e-12f32.to_bits());
                let k_one = self.s.m.f32(1.0f32.to_bits());
                let k_neg1 = self.s.m.f32((-1.0f32).to_bits());
                let k_zero = self.s.m.f32(0.0f32.to_bits());
                let ok_len = self.s.m.cmp(c, pred::OGE, len_sq, eps);
                let safe_len_sq = self.s.m.select(c, ok_len, len_sq, k_one);
                let inv_len = self.unary(25, safe_len_sq);
                let flip = self.s.m.select(c, ff, k_neg1, k_one);
                let scale = self.s.m.bin(c, Bin::Mul, inv_len, flip);
                let nx = self.s.m.bin(c, Bin::Mul, dx, scale);
                let ny = self.s.m.bin(c, Bin::Mul, dy, scale);
                let nz = self.s.m.bin(c, Bin::Mul, dz, scale);

                let nz_ge0 = self.s.m.cmp(c, pred::OGE, nz, k_zero);
                let s = self.s.m.select(c, nz_ge0, k_one, k_neg1);
                let s_plus_nz = self.s.m.bin(c, Bin::Add, s, nz);
                let a = self.s.m.bin(c, Bin::SDiv, k_neg1, s_plus_nz);
                let nxy = self.s.m.bin(c, Bin::Mul, nx, ny);
                let b = self.s.m.bin(c, Bin::Mul, nxy, a);

                let (vx, vy, vz) = if idx == 1 {
                    let nx2 = self.s.m.bin(c, Bin::Mul, nx, nx);
                    let snx2 = self.s.m.bin(c, Bin::Mul, s, nx2);
                    let snx2a = self.s.m.bin(c, Bin::Mul, snx2, a);
                    let x = self.s.m.bin(c, Bin::Add, k_one, snx2a);
                    let y = self.s.m.bin(c, Bin::Mul, s, b);
                    let snx = self.s.m.bin(c, Bin::Mul, s, nx);
                    let z = self.s.m.bin(c, Bin::Sub, k_zero, snx);
                    (x, y, z)
                } else {
                    let ny2 = self.s.m.bin(c, Bin::Mul, ny, ny);
                    let ny2a = self.s.m.bin(c, Bin::Mul, ny2, a);
                    let y = self.s.m.bin(c, Bin::Add, s, ny2a);
                    let z = self.s.m.bin(c, Bin::Sub, k_zero, ny);
                    (b, y, z)
                };
                vec![self.as_int(vx), self.as_int(vy), self.as_int(vz)]
            }
        }
    }

    /// Emits a DXIL `RayQuery` attribute state getter in place of a
    /// `global_load_dword*` reading an instance or BLAS triangle node.
    pub(super) fn emit_rq_attr_load(&mut self, b: usize, i: usize) -> Result<(), Why> {
        let al = self.rq.attr_loads[&(b, i)];
        let inst = &self.x.p.blocks[b].insts[i];
        let Fields::Flat { dst: Some(Operand::Vector { reg, .. }), .. } = inst.fields else {
            return Err("attr load without vector dst");
        };
        let guard = self.guard(b, i)?;

        // Handle query-independent constant attributes directly without branching.
        match al.kind {
            AttrKind::ConstU32(k) => {
                let v = self.s.m.i32(k);
                self.write(inst, Reg::V(reg), v, guard);
                return Ok(());
            }
            AttrKind::SynthTriVertex(0) => {
                let z = self.s.m.i32(0);
                for comp in 0..3u8 {
                    self.write(inst, Reg::V(reg + u16::from(comp)), z, guard);
                }
                return Ok(());
            }
            _ => {}
        }

        match al.source {
            AttrSource::Single(qidx) => {
                let rq = *self
                    .rq_handles
                    .get(&qidx)
                    .ok_or("RayQuery handle not yet allocated for attribute load")?;
                let words = self.emit_rq_attr_words(rq, al.candidate, al.kind);
                for (comp, w) in words.into_iter().enumerate() {
                    self.write(inst, Reg::V(reg + comp as u16), w, guard);
                }
            }
            AttrSource::Merged(midx) => {
                let sel_phi = *self
                    .rq_merge_phis
                    .get(&midx)
                    .ok_or("RayQuery merge selector PHI not yet created")?;
                let queries = self.rq.merged_queries[midx].queries.clone();
                let has_none = self.rq.merged_queries[midx]
                    .pred_query
                    .iter()
                    .any(|x| x.is_none());
                let word_count = match al.kind {
                    AttrKind::ObjToWorldRow(_) => 4,
                    AttrKind::SynthTriVertex(_) => 3,
                    _ => 1,
                };
                let zero = self.s.m.i32(0);
                let join_blk = self.s.m.new_block();
                let mut incoming: Vec<Vec<(V, usize)>> = vec![Vec::new(); word_count];

                // Guard the query-handle dispatch so inactive lanes never call
                // `Committed*()` on a `RayQuery` handle that wasn't traced.
                if let Some(g) = guard {
                    let pre_blk = self.cur;
                    let dispatch_blk = self.s.m.new_block();
                    self.s
                        .m
                        .terminate(pre_blk, Term::CondBr(g, dispatch_blk, join_blk));
                    for inc in &mut incoming {
                        inc.push((zero, pre_blk));
                    }
                    self.cur = dispatch_blk;
                }

                for (pos, &qidx) in queries.iter().enumerate() {
                    let rq = *self
                        .rq_handles
                        .get(&qidx)
                        .ok_or("RayQuery handle not yet allocated for merged attribute load")?;
                    let is_last = pos + 1 == queries.len() && !has_none;
                    if is_last {
                        let words = self.emit_rq_attr_words(rq, false, al.kind);
                        let end_blk = self.cur;
                        self.s.m.terminate(end_blk, Term::Br(join_blk));
                        for (c, w) in words.into_iter().enumerate() {
                            incoming[c].push((w, end_blk));
                        }
                    } else {
                        let cur_blk = self.cur;
                        let hit_blk = self.s.m.new_block();
                        let next_blk = self.s.m.new_block();
                        let tag = self.s.m.i32(qidx as u32);
                        let eq = self.s.m.cmp(cur_blk, pred::EQ, sel_phi, tag);
                        self.s
                            .m
                            .terminate(cur_blk, Term::CondBr(eq, hit_blk, next_blk));
                        self.cur = hit_blk;
                        let words = self.emit_rq_attr_words(rq, false, al.kind);
                        let end_blk = self.cur;
                        self.s.m.terminate(end_blk, Term::Br(join_blk));
                        for (c, w) in words.into_iter().enumerate() {
                            incoming[c].push((w, end_blk));
                        }
                        self.cur = next_blk;
                    }
                }
                if has_none {
                    let end_blk = self.cur;
                    self.s.m.terminate(end_blk, Term::Br(join_blk));
                    for inc in &mut incoming {
                        inc.push((zero, end_blk));
                    }
                }

                self.cur = join_blk;
                // Emit ALL PHIs at the top of `join_blk` before any `select` from `self.write`.
                let mut phis = Vec::with_capacity(word_count);
                for inc in incoming {
                    let phi = self.s.m.phi(join_blk, self.s.t.i32);
                    self.s.m.set_phi(phi, inc);
                    phis.push(phi);
                }
                for (comp, phi) in phis.into_iter().enumerate() {
                    self.write(inst, Reg::V(reg + comp as u16), phi, guard);
                }
            }
        }
        Ok(())
    }
}

