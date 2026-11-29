//! Lowerings of memory operations the card's compiler needs spelled out.

use super::*;

impl Lower<'_> {
    /// `ds_sub_u32` on the LDS dword at `p`: `data` taken off, the old value
    /// returned. A compare-exchange loop, as `lds_float_min_max` is: the
    /// card's compiler refuses an atomic subtraction on LDS (DXIL has none),
    /// and an atomic addition of the negated data too (E_OUTOFMEMORY at
    /// pipeline creation on the RTX card, the pipeline then dropped), while
    /// compare-exchange takes.
    pub(super) fn lds_sub(&mut self, p: V, data: V) -> V {
        let pre = self.cur;
        let init = self.s.m.load(pre, p);
        let (lp, exit) = (self.s.m.new_block(), self.s.m.new_block());
        self.s.m.terminate(pre, Term::Br(lp));
        let i32t = self.s.t.i32;
        let old = self.s.m.phi(lp, i32t);
        self.cur = lp;
        let new = self.s.m.bin(lp, Bin::Sub, old, data);
        let prev = self.s.m.cmpxchg(lp, p, old, new);
        let done = self.s.m.cmp(lp, pred::EQ, prev, old);
        self.s.m.set_phi(old, vec![(init, pre), (prev, lp)]);
        self.s.m.terminate(lp, Term::CondBr(done, exit, lp));
        self.cur = exit;
        old
    }
}