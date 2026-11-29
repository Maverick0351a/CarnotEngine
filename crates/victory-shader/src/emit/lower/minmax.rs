//! The hardware's maximum, minimum and median of floats (`v_max_f32`,
//! `v_min_f32`, `v_max3_f32`, `v_min3_f32`, `v_med3_f32`): DXIL's
//! `FMax`/`FMin` with -0 ordered below +0 and a NaN taking the median to the
//! least. Two exact rewrites of `emit::cost` make them cheaper on any host
//! where the operands say so (`VICTORY_MINMAX_NONZERO`,
//! `VICTORY_MED3_CLAMP`). Moved here from `lower.rs`, which is near the
//! policy's size cap.
//!
//! Denormals are read as the host does and none is flushed (`MODE` is not
//! modelled), so there are no flushes of values that cannot be denormals to
//! leave out.

use super::*;
use crate::emit::bitcode::Module;
use crate::emit::cost::{self, Rewrite};

impl Lower<'_> {
    /// The hardware's maximum (`max`) or minimum of two floats: as DXIL's
    /// FMax/FMin, but -0 orders below +0 (RDNA2 ISA, `v_max_f32`), where
    /// the compare and select DXIL specifies gives either zero.
    ///
    /// Where one operand is a constant whose magnitude bits are not all zero,
    /// the two are never both zero, and the maximum is FMax's own
    /// (`VICTORY_MINMAX_NONZERO`): the test for two zeros (made on the bits)
    /// is false whatever the other operand is, so the select after it
    /// decides nothing. A denormal or NaN constant counts: its bits are not
    /// zero.
    pub(super) fn max_min(&mut self, max: bool, a: V, b: V) -> V {
        let c = self.cur;
        let r = self.binary(if max { 35 } else { 36 }, a, b);
        if host_rdna() & super::super::rdna::MAX_MIN != 0 {
            return r;
        }
        let nonzero = |m: &Module, v: V| m.float_k(v).is_some_and(|k| k.to_bits() & 0x7FFF_FFFF != 0);
        if cost::on(Rewrite::MinMaxNonzero) && (nonzero(&self.s.m, a) || nonzero(&self.s.m, b)) {
            return r;
        }
        let (ia, ib) = (self.as_int(a), self.as_int(b));
        let either = self.s.m.bin(c, Bin::Or, ia, ib);
        let magnitude = self.s.m.i32(0x7FFF_FFFF);
        let either = self.s.m.bin(c, Bin::And, either, magnitude);
        let zero = self.s.m.i32(0);
        let zeros = self.s.m.cmp(c, pred::EQ, either, zero);
        // Of two zeros, +0 unless both are -0 (max), -0 unless neither (min).
        let op = if max { Bin::And } else { Bin::Or };
        let sign = self.s.m.bin(c, op, ia, ib);
        let signed = self.as_float(sign);
        self.s.m.select(c, zeros, signed, r)
    }

    /// The median of three. With a NaN among them the hardware gives the
    /// minimum of the three instead (the host's minimum skips NaNs, so that
    /// is the smallest number among them).
    pub(super) fn med3(&mut self, a: V, b: V, third: V) -> V {
        let c = self.cur;
        // Between two constants in order: the lower one for a NaN either way.
        if host_rdna() & super::super::rdna::MED3 != 0 {
            let k = [a, b, third].map(|x| self.s.m.float_k(x));
            let ordered = match k {
                [None, Some(x), Some(y)] => Some((a, b, third, x, y)),
                [Some(x), None, Some(y)] => Some((b, a, third, x, y)),
                [Some(x), Some(y), None] => Some((third, a, b, x, y)),
                _ => None,
            };
            if let Some((v, p, q, x, y)) = ordered
                && !x.is_nan()
                && !y.is_nan()
                && x != y
            {
                let (low, high) = if x < y { (p, q) } else { (q, p) };
                let t = self.binary(35, v, low);
                return self.binary(36, t, high);
            }
        }
        if cost::on(Rewrite::Med3Clamp)
            && let Some(r) = self.med3_clamp(a, b, third)
        {
            return r;
        }
        let lo = self.binary(36, a, b);
        let hi = self.binary(35, a, b);
        let t = self.binary(36, hi, third);
        let median = self.binary(35, lo, t);
        let least = self.binary(36, lo, third);
        let nan_a = self.is_nan_f32(a);
        let nan_b = self.is_nan_f32(b);
        let nan_3 = self.is_nan_f32(third);
        let nan_ab = self.s.m.bin(c, Bin::Or, nan_a, nan_b);
        let nan = self.s.m.bin(c, Bin::Or, nan_ab, nan_3);
        self.s.m.select(c, nan, least, median)
    }

    /// The median of one value `x` and two constants (the clamp of `x` to a
    /// range), when two of the three operands are constants that are normal
    /// numbers or infinities (`VICTORY_MED3_CLAMP`); `None` otherwise. With
    /// `lo` the lesser and `hi` the greater of the constants, the median of
    /// the three is `min(max(x, lo), hi)` for every `x` that is no NaN: the
    /// median is the middle one of three values in one order, and the host's
    /// maximum and minimum are selections of one of their operands. A NaN `x`
    /// gives the least of the three, `lo`, as the general form does: the
    /// maximum of a NaN and `lo` is `lo` (the host's maximum skips a NaN), and
    /// `lo` is not above `hi`.
    ///
    /// Exact on every host, because no two values of the three can differ
    /// only in a way a host decides on its own: a bound that is a zero is
    /// left to the general form (`x` of the other zero's sign: a host's
    /// maximum of -0 and +0 is its own, and WARP's depends on the order of
    /// the operands, so the two forms came out apart there), and so is a
    /// denormal bound (what a host makes of a denormal is its own too). This
    /// is the clamp `rdna::MED3` writes on the console's own kind of
    /// hardware, on any host: that form stays first, and takes the bounds
    /// this one leaves.
    fn med3_clamp(&mut self, a: V, b: V, third: V) -> Option<V> {
        let k = [a, b, third].map(|v| self.s.m.float_k(v).map(f32::to_bits));
        let (x, c1, c2) = match k {
            [None, Some(p), Some(q)] => (a, p, q),
            [Some(p), None, Some(q)] => (b, p, q),
            [Some(p), Some(q), None] => (third, p, q),
            _ => return None,
        };
        // (no NaN, no zero, no denormal: the exponent is not 0 and the value no NaN)
        let odd = |k: u32| k & 0x7FFF_FFFF > 0x7F80_0000 || k & 0x7F80_0000 == 0;
        if odd(c1) || odd(c2) {
            return None;
        }
        // The order of the floats that are no NaN, as an integer's.
        let key = |k: u32| if k & 0x8000_0000 != 0 { !k } else { k | 0x8000_0000 };
        let (lo, hi) = if key(c1) <= key(c2) { (c1, c2) } else { (c2, c1) };
        let (lo, hi) = (self.s.m.f32(lo), self.s.m.f32(hi));
        let t = self.binary(35, x, lo);
        Some(self.binary(36, t, hi))
    }
}