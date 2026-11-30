//! Counts of a module's instructions by kind (a diagnostic): what a
//! translated program costs before the driver's compiler sees it.
//!
//! `VICTORY_SHADER_CENSUS` (any value) turns the counting on; the counts of
//! the module a thread wrote last are read with [`take`]. The `translate`
//! command writes them as a table (see `apps/victory/src/translate.rs`).

use super::{Cast, Module, Op, Tag, Term, V};
use std::cell::RefCell;

/// The kinds, in the order of [`Census::counts`].
pub const KINDS: [&str; 26] = [
    "total",
    "arith",
    "math_call",
    "bitcast",
    "cast",
    "select",
    "guard_select",
    "phi",
    "extract",
    "buffer_load",
    "cbuffer_load",
    "texture_read",
    "lds_load",
    "buffer_store",
    "lds_store",
    "atomic",
    "handle",
    "annotate",
    "dimensions",
    "barrier",
    "wave_op",
    "io_other",
    "gep",
    "clamp",
    "loop_counter",
    "blocks",
];

/// Instruction counts of one written module, by [`KINDS`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Census {
    pub counts: [u32; KINDS.len()],
}

thread_local! {
    /// The modules this thread wrote since the last [`take`]: the length and
    /// a hash of each one's bitcode, with its counts (a program may be
    /// emitted in several forms before one is kept).
    static WRITTEN: RefCell<Vec<(usize, u64, Census)>> = const { RefCell::new(Vec::new()) };
    /// Under tests, the live `dx.op.barrier` modes of each module written on this thread,
    /// and the integer constants its joins take over back edges.
    #[cfg(test)]
    static BARRIERS: RefCell<Vec<(usize, u64, Vec<u32>, Vec<(u32, i64)>)>> = const { RefCell::new(Vec::new()) };
}

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

#[cfg(test)]
thread_local! {
    /// Tests only: whether this thread counts the modules it writes.
    static COUNTING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Tests only: runs `f` with this thread counting the modules it writes
/// (see [`take`]), as `VICTORY_SHADER_CENSUS` does for the whole process.
#[cfg(test)]
pub(crate) fn counting<R>(f: impl FnOnce() -> R) -> R {
    let old = COUNTING.replace(true);
    let r = f();
    COUNTING.set(old);
    r
}

/// Whether modules are counted (`VICTORY_SHADER_CENSUS` set).
pub fn enabled() -> bool {
    #[cfg(test)]
    if COUNTING.get() {
        return true;
    }
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_SHADER_CENSUS").is_some())
}

/// The counts of the module whose bitcode the container `dxil` holds, if
/// this thread wrote it since the last call (which forgets the others).
pub fn take(dxil: &[u8]) -> Option<Census> {
    let written = WRITTEN.with(|l| std::mem::take(&mut *l.borrow_mut()));
    let at = dxil.windows(4).position(|w| w == b"BC\xC0\xDE")?;
    written
        .into_iter()
        .rev()
        .find(|(len, hash, _)| dxil.get(at..at + len).is_some_and(|b| fnv(b) == *hash))
        .map(|w| w.2)
}

/// Counts `m`, whose written form is `bitcode`, and keeps the result for
/// [`take`].
pub(crate) fn note(m: &Module, bitcode: &[u8]) {
    #[cfg(test)]
    BARRIERS.with(|l| {
        let mut b = l.borrow_mut();
        if b.len() >= 32 {
            b.drain(..16);
        }
        b.push((bitcode.len(), fnv(bitcode), m.barrier_modes(), m.back_edge_constants()));
    });
    if !enabled() {
        return;
    }
    let c = m.census();
    WRITTEN.with(|l| l.borrow_mut().push((bitcode.len(), fnv(bitcode), c)));
}

/// The integer `mode` arguments of every live `dx.op.barrier` call in the module whose
/// bitcode `dxil` holds, in reachable block order.
#[cfg(test)]
pub(crate) fn barrier_modes(dxil: &[u8]) -> Option<Vec<u32>> {
    let at = dxil.windows(4).position(|w| w == b"BC\xC0\xDE")?;
    BARRIERS.with(|l| {
        l.borrow()
            .iter()
            .rev()
            .find(|(len, hash, ..)| dxil.get(at..at + *len).is_some_and(|b| fnv(b) == *hash))
            .map(|w| w.2.clone())
    })
}

/// The integer constants (width, value) that live joins of the module whose bitcode `dxil`
/// holds take over a back edge (from a block that a path from the entry reaches through
/// the join's block).
#[cfg(test)]
pub(crate) fn back_edge_constants(dxil: &[u8]) -> Option<Vec<(u32, i64)>> {
    let at = dxil.windows(4).position(|w| w == b"BC\xC0\xDE")?;
    BARRIERS.with(|l| {
        l.borrow()
            .iter()
            .rev()
            .find(|(len, hash, ..)| dxil.get(at..at + *len).is_some_and(|b| fnv(b) == *hash))
            .map(|w| w.3.clone())
    })
}

fn kind(name: &str) -> usize {
    let n = name.strip_prefix("dx.op.").unwrap_or(name);
    let n = n.split('.').next().unwrap_or(n);
    let k = |s: &str| KINDS.iter().position(|k| *k == s).expect("kind");
    match n {
        "unary" | "binary" | "tertiary" | "unaryBits" | "legacyF16ToF32" | "legacyF32ToF16"
        | "isSpecialFloat" | "dot2" | "dot3" | "dot4" | "quaternary" => k("math_call"),
        "bufferLoad" | "rawBufferLoad" => k("buffer_load"),
        "cbufferLoadLegacy" | "cbufferLoad" => k("cbuffer_load"),
        "bufferStore" | "rawBufferStore" | "textureStore" => k("buffer_store"),
        "atomicBinOp" | "atomicCompareExchange" => k("atomic"),
        "createHandle" | "createHandleFromBinding" | "createHandleFromHeap" => k("handle"),
        "annotateHandle" => k("annotate"),
        "getDimensions" => k("dimensions"),
        "barrier" => k("barrier"),
        _ if n.starts_with("wave") || n.starts_with("quad") => k("wave_op"),
        _ if n.starts_with("textureLoad")
            || n.starts_with("sample")
            || n.starts_with("textureGather")
            || n.starts_with("calculateLOD") =>
        {
            k("texture_read")
        }
        _ => k("io_other"),
    }
}

impl Module {
    /// The instructions [`Module::write`] writes, by kind.
    pub(crate) fn census(&self) -> Census {
        let k = |s: &str| KINDS.iter().position(|k| *k == s).expect("kind");
        let call_kind: Vec<usize> = self.funcs.iter().map(|f| kind(&f.name)).collect();
        let live = self.live();
        // The blocks `write` lays out: those reached from the entry.
        let mut seen = vec![false; self.blocks.len()];
        let mut stack = vec![0usize];
        if !self.blocks.is_empty() {
            seen[0] = true;
        }
        while let Some(b) = stack.pop() {
            for &s in super::successors(self.blocks[b].term).iter() {
                if !seen[s] {
                    seen[s] = true;
                    stack.push(s);
                }
            }
        }
        let mut c = Census::default();
        for (b, blk) in self.blocks.iter().enumerate() {
            if !seen[b] {
                continue;
            }
            c.counts[k("blocks")] += 1;
            let _: Option<Term> = blk.term;
            for &i in blk
                .phis
                .iter()
                .filter(|&&i| live[i as usize])
                .chain(&blk.body)
            {
                c.counts[0] += 1;
                let at = match &self.insts[i as usize].op {
                    Op::Bin(..) | Op::Cmp(..) => k("arith"),
                    Op::Cast(Cast::Bitcast, _) => k("bitcast"),
                    Op::Cast(..) => k("cast"),
                    Op::Select(..) => k("select"),
                    Op::Extract(..) => k("extract"),
                    Op::Phi(_) => k("phi"),
                    Op::Gep(..) => k("gep"),
                    Op::Load(_) | Op::VolatileLoad(_) => k("lds_load"),
                    Op::Store(..) => k("lds_store"),
                    Op::AtomicRmw(..) | Op::CmpXchg(..) => k("atomic"),
                    Op::Call(f, _) => call_kind[*f as usize],
                };
                c.counts[at] += 1;
                match self.tags.get(&i) {
                    Some(Tag::Guard) => c.counts[k("guard_select")] += 1,
                    Some(Tag::Clamp) => c.counts[k("clamp")] += 1,
                    Some(Tag::Counter) => c.counts[k("loop_counter")] += 1,
                    None => {}
                }
                let _ = V::Inst(i);
            }
        }
        c
    }

    #[cfg(test)]
    fn barrier_modes(&self) -> Vec<u32> {
        let mut seen = vec![false; self.blocks.len()];
        let mut stack = vec![0usize];
        if !self.blocks.is_empty() {
            seen[0] = true;
        }
        while let Some(b) = stack.pop() {
            for &s in super::successors(self.blocks[b].term).iter() {
                if !seen[s] {
                    seen[s] = true;
                    stack.push(s);
                }
            }
        }
        let mut modes = Vec::new();
        for (b, blk) in self.blocks.iter().enumerate() {
            if !seen[b] {
                continue;
            }
            for &i in &blk.body {
                if let Op::Call(f, args) = &self.insts[i as usize].op
                    && self.funcs[*f as usize].name == "dx.op.barrier"
                    && let Some(&V::Const(c)) = args.get(1)
                    && let super::Const::Int(mode) = self.consts[c as usize].1
                {
                    modes.push(mode as u32);
                }
            }
        }
        modes
    }

    #[cfg(test)]
    fn back_edge_constants(&self) -> Vec<(u32, i64)> {
        let n = self.blocks.len();
        if n == 0 {
            return Vec::new();
        }
        let mut back = std::collections::HashSet::new();
        let mut on_path = vec![false; n];
        let mut seen = vec![false; n];
        let mut stack = vec![(0usize, 0usize)];
        seen[0] = true;
        on_path[0] = true;
        while let Some(&(b, k)) = stack.last() {
            let succs = super::successors(self.blocks[b].term);
            let Some(&s) = succs.get(k) else {
                on_path[b] = false;
                stack.pop();
                continue;
            };
            stack.last_mut().expect("a block").1 += 1;
            if on_path[s] {
                back.insert((b, s));
            } else if !seen[s] {
                seen[s] = true;
                on_path[s] = true;
                stack.push((s, 0));
            }
        }
        let live = self.live();
        let mut found = Vec::new();
        for (b, blk) in self.blocks.iter().enumerate() {
            for &i in blk.phis.iter().filter(|&&i| seen[b] && live[i as usize]) {
                let Op::Phi(incoming) = &self.insts[i as usize].op else { continue };
                for &(v, from) in incoming {
                    if let (true, V::Const(c), Some(x)) = (back.contains(&(from, b)), v, self.int_value(v))
                        && let super::TypeDef::Int(bits) = self.types[self.consts[c as usize].0.0 as usize]
                    {
                        found.push((bits, x));
                    }
                }
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::Module;

    #[test]
    fn an_empty_module_takes_no_constants_over_back_edges() {
        assert!(Module::default().back_edge_constants().is_empty());
    }
}
