//! Console wave64 compute programs on hosts of 32-lane waves, exactly: each host
//! lane runs two console lanes (`docs/wave64-folded.md`).
//!
//! [`fold`] rewrites a console wave64 compute program into a wave32 program with
//! the same effects, which the exact wave32 path (structurisation and lowering)
//! then translates as it translates any other:
//!
//! - Host lane t of a host wave runs console lanes t and t + 32 of one console
//!   wave. VGPR v of console lane t + 32 is VGPR v + N of host lane t (N: the
//!   program's VGPR count), its twin.
//! - The console's EXEC lives in a spare SGPR pair, E. Each run of vector
//!   instructions runs twice: under EXEC = E.lo (console lanes 0..31) on the
//!   registers as they are, then under EXEC = E.hi (lanes 32..63) on the twins.
//!   The second copy of an instruction with an implicit VCC (a compare, a
//!   carry, `v_cndmask_b32`) is its VOP3 form naming VCC's upper dword; where
//!   no such form exists (DPP, SDWA) VCC's dwords swap places around it.
//! - A lane mask stays a 64-bit value in its register pair: the low dword holds
//!   lanes 0..31 (the first run's ballot), the high dword lanes 32..63 (the
//!   second run's). Scalar code on masks is the console's, split into dwords
//!   where the IR of a wave32 program would take a 64-bit operation for a
//!   number.
//! - Branches stay the console's scalar ones; a test of a 64-bit mask
//!   (`s_cbranch_execz`, `vccz`) tests both dwords.
//! - Lane reads go to the twin that holds the lane (`v_readlane`,
//!   `v_writelane`, `v_readfirstlane`); `v_mbcnt` counts the low dword's bits
//!   for the upper half. DPP, `ds_swizzle` and `v_permlane(x)16` stay within
//!   32-lane halves on the console too.
//! - Thread ids are relabelled: the host group has half the console's threads
//!   (rounded up to whole host waves) in one dimension; host thread h runs
//!   console threads (h / 32) * 64 + h % 32 and that + 32, whose ids the
//!   program's prologue computes into v0..v2 and their twins.
//!
//! One host wave stands for one console wave, so a group barrier, LDS, and the
//! thread-group information are the console's as they are. A program the
//! rewrite does not cover (an operation listed in [`fold`]'s errors) is left to
//! the other forms.

use std::collections::{HashMap, HashSet};

use crate::gfx10::{self, Encoding, Fields, Instruction, NULL, Operand};
use crate::ir::Reg;
use crate::native::{ComputeIo, HwStage, NativeProgram, StageIo};

type Why = &'static str;

const VCC_LO: u8 = 106;
const VCC_HI: u8 = 107;
const EXEC_LO: u8 = 126;
const EXEC_HI: u8 = 127;
/// SCC among the console register codes of [`Side`] (no SGPR has this code).
const SCC: u8 = 253;
/// VGPRs past the twins the rewrite uses itself.
const TEMP_VGPRS: u16 = 2;
const HOST_MAX_REGS: u16 = 255;

pub(crate) fn fits_host_regs(console_vgprs: u16) -> bool {
    2 * u32::from(console_vgprs) + u32::from(TEMP_VGPRS) <= u32::from(HOST_MAX_REGS)
}

/// Whether console wave64 compute programs that a 32-lane host cannot run in
/// another exact form are folded: only with `VICTORY_WAVE_FOLDED=1`. Off by
/// default: on many cards the folded programs cost so much card time that
/// play fell to a few frames a second, and foliage flickered. Part of the
/// translation: the shader cache keys on it.
pub fn enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_WAVE_FOLDED").is_some_and(|v| v == "1"))
}

/// Whether, with folding off, a program is still folded where its next form would
/// be one that costs group barriers (deep skips, wave-wide branches), an approximate
/// one, or none: yes unless `VICTORY_WAVE_FOLDED=0`.
pub fn last_resort() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_WAVE_FOLDED").is_none_or(|v| v != "0"))
}

/// Which console half a copy of a vector instruction runs for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Half {
    /// Lanes 0..31: the registers as they are.
    A,
    /// Lanes 32..63: the twins; VCC's upper dword named where the console's
    /// instruction names VCC (an implicit VCC as an explicit `vcc_hi`).
    B,
    /// Lanes 32..63 with VCC's dwords swapped around the copy, for an implicit
    /// VCC no other encoding can name (DPP and SDWA forms, `v_div_fmas`).
    BSwap,
}

/// What [`valu_copy`] stops with when the upper half needs [`Half::BSwap`].
const NEEDS_SWAP: Why = "an implicit VCC only a swap names";

fn upper(half: Half) -> bool {
    half != Half::A
}

/// A source operand to assemble: a 9-bit operand code (SGPR, inline constant,
/// 256 + VGPR) or a literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Src {
    Code(u16),
    Lit(u32),
}

pub(crate) fn sgpr(c: u8) -> Src {
    Src::Code(u16::from(c))
}

pub(crate) fn vgpr(v: u8) -> Src {
    Src::Code(256 + u16::from(v))
}

/// An integer: inline when it can be, else a literal.
pub(crate) fn int(k: i32) -> Src {
    match k {
        0..=64 => Src::Code(128 + k as u16),
        -16..=-1 => Src::Code((192 - k) as u16),
        _ => Src::Lit(k as u32),
    }
}

/// Where a branch goes: an instruction of the console program, by offset.
#[derive(Debug, Clone, Copy)]
enum Target {
    Orig(usize),
}

/// Machine code being written, with the branches still to resolve.
#[derive(Debug, Default)]
pub(crate) struct Asm {
    pub(crate) words: Vec<u32>,
    /// (word of a SOPP branch, where it goes, the console instruction it is of)
    branches: Vec<(usize, Target, usize)>,
    /// Far jumps: (word of the `s_getpc_b64`, where it goes)
    far: Vec<(usize, Target)>,
    /// Instructions whose VGPRs are moved: (first word, destination base, source base).
    bases: Vec<(usize, u16, u16)>,
}

fn opcode(encoding: Encoding, name: &str) -> u32 {
    u32::from(gfx10::opcode(encoding, name).unwrap_or_else(|| panic!("no opcode {name}")))
}

impl Asm {
    fn code(&mut self, s: Src, lit: &mut Option<u32>) -> u32 {
        match s {
            Src::Code(c) => u32::from(c),
            Src::Lit(x) => {
                debug_assert!(lit.is_none_or(|l| l == x), "two literals");
                *lit = Some(x);
                255
            }
        }
    }

    fn finish(&mut self, w: &[u32], lit: Option<u32>) {
        self.words.extend_from_slice(w);
        self.words.extend(lit);
    }

    pub(crate) fn sop1(&mut self, name: &str, d: u8, s: Src) {
        let mut l = None;
        let c = self.code(s, &mut l);
        let w = 0b1_0111_1101 << 23 | u32::from(d) << 16 | opcode(Encoding::Sop1, name) << 8 | c & 0xFF;
        self.finish(&[w], l);
    }

    pub(crate) fn sop2(&mut self, name: &str, d: u8, a: Src, b: Src) {
        let mut l = None;
        let (a, b) = (self.code(a, &mut l), self.code(b, &mut l));
        let w = 0b10 << 30 | opcode(Encoding::Sop2, name) << 23 | u32::from(d) << 16 | (b & 0xFF) << 8 | a & 0xFF;
        self.finish(&[w], l);
    }

    pub(crate) fn sopc(&mut self, name: &str, a: Src, b: Src) {
        let mut l = None;
        let (a, b) = (self.code(a, &mut l), self.code(b, &mut l));
        let w = 0b1_0111_1110 << 23 | opcode(Encoding::Sopc, name) << 16 | (b & 0xFF) << 8 | a & 0xFF;
        self.finish(&[w], l);
    }

    pub(crate) fn sopp(&mut self, name: &str, imm: u16) {
        let w = 0b1_0111_1111 << 23 | opcode(Encoding::Sopp, name) << 16 | u32::from(imm);
        self.words.push(w);
    }

    fn branch(&mut self, name: &str, t: Target, origin: usize) {
        self.branches.push((self.words.len(), t, origin));
        self.sopp(name, 0);
    }

    /// The compiler's far jump through `p`, `p + 1` (five words, which the
    /// decoder follows): `s_getpc_b64`, `s_add_u32` of the distance,
    /// `s_addc_u32` of its sign, `s_setpc_b64`.
    fn far_jump(&mut self, p: u8, t: Target) {
        self.far.push((self.words.len(), t));
        self.sop1("s_getpc_b64", p, int(0));
        self.sop2("s_add_u32", p, sgpr(p), Src::Lit(0));
        self.sop2("s_addc_u32", p + 1, sgpr(p + 1), int(0));
        self.sop1("s_setpc_b64", 0, sgpr(p));
    }

    pub(crate) fn vop1(&mut self, name: &str, vd: u8, s: Src) {
        let mut l = None;
        let c = self.code(s, &mut l);
        let w = 0b011_1111 << 25 | u32::from(vd) << 17 | opcode(Encoding::Vop1, name) << 9 | c;
        self.finish(&[w], l);
    }

    /// VOP3: `dst` is the VGPR or SGPR destination field, `sdst` bits 14:8
    /// (VOP3B's scalar destination; 0 otherwise).
    pub(crate) fn vop3(&mut self, name: &str, dst: u8, sdst: u8, s: &[Src]) {
        let mut l = None;
        let mut w1 = 0;
        for (i, &x) in s.iter().enumerate() {
            w1 |= self.code(x, &mut l) << (9 * i);
        }
        let w0 = 0b11_0101 << 26 | opcode(Encoding::Vop3, name) << 16 | u32::from(sdst) << 8 | u32::from(dst);
        self.finish(&[w0, w1], l);
    }

    fn raw(&mut self, w: &[u32]) {
        self.words.extend_from_slice(w);
    }

    /// The next instruction's VGPRs are moved: destinations by `dst`, sources by `src`
    /// (`gfx10::Instruction::vgpr_base`).
    fn based(&mut self, dst: u16, src: u16) {
        if (dst, src) != (0, 0) {
            self.bases.push((self.words.len(), dst, src));
        }
    }
}

/// The last dword of a folded program's code: before it, the count of VGPR bases and
/// the bases themselves (byte offset, destination base | source base << 16).
pub(crate) const BASES_MAGIC: u32 = 0xF01D_BA5E;

/// The VGPR bases a folded program's code ends with ([`BASES_MAGIC`]), by byte offset.
pub(crate) fn vgpr_bases(code: &[u8]) -> Vec<(usize, (u16, u16))> {
    let word = |i: usize| code.get(4 * i..4 * i + 4).map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")));
    let n = code.len() / 4;
    if n < 2 || word(n - 1) != Some(BASES_MAGIC) {
        return Vec::new();
    }
    let count = word(n - 2).unwrap_or(0) as usize;
    if 2 * count + 2 > n {
        return Vec::new();
    }
    let first = n - 2 - 2 * count;
    (0..count)
        .filter_map(|k| {
            let (o, b) = (word(first + 2 * k)?, word(first + 2 * k + 1)?);
            Some((o as usize, (b as u16, (b >> 16) as u16)))
        })
        .collect()
}

/// What one copy of a vector instruction reads and writes of the console's
/// scalar registers (by console register code), for ordering the copies.
#[derive(Debug, Default, Clone)]
struct Side {
    words: Vec<u32>,
    reads: Vec<u8>,
    writes: Vec<u8>,
}

/// A vector instruction's two copies.
#[derive(Debug, Default, Clone)]
struct Twin {
    a: Side,
    b: Side,
    /// Writes EXEC (a `v_cmpx`): the last of its run.
    exec: bool,
    /// Its upper copy is [`Half::BSwap`]'s: VCC's dwords swap around it.
    vcc: bool,
    /// A run of its own: it writes memory (the halves would reorder other
    /// accesses), or swaps VCC.
    store: bool,
    /// A run of its own whose upper copy goes first: the lower copy writes a scalar the
    /// upper one reads (`v_cmp_eq_i32 s[0:1], s0, v0` writes s0 with lanes 0..31 and
    /// reads s0 for lanes 32..63), and the upper copy writes none the lower one reads.
    upper_first: bool,
}

impl Twin {
    /// Orders a twin whose lower copy writes what its upper copy reads ([`Twin::upper_first`]).
    fn ordered(mut self) -> Result<Self, Why> {
        let meets = |a: &[u8], b: &[u8]| a.iter().any(|r| b.contains(r));
        if meets(&self.a.writes, &self.b.reads) {
            if meets(&self.b.writes, &self.a.reads) {
                return Err("a vector instruction whose halves each write what the other reads");
            }
            self.upper_first = true;
        }
        Ok(self)
    }
}

/// Spare registers of the rewrite.
#[derive(Debug, Clone, Copy)]
struct Spare {
    /// VGPR offset of the twins.
    n: u8,
    /// The console's EXEC (low dword; the high one follows).
    e: u8,
    /// SCC kept across a rewrite that changes it.
    save: u8,
    /// VCC's dwords trading places.
    swap: u8,
    t: [u8; 3],
    /// A pair for far jumps.
    jp: u8,
}

/// The console's 1-dword scalar operand `c` read or written by a vector
/// instruction's copy for `half`.
fn data(c: u8, half: Half, x: &Spare) -> u8 {
    match (half, c) {
        (Half::A, EXEC_HI) => x.e + 1,
        (Half::B | Half::BSwap, EXEC_LO) => x.e,
        (Half::B | Half::BSwap, EXEC_HI) => EXEC_LO,
        (Half::BSwap, VCC_LO) => VCC_HI,
        (Half::BSwap, VCC_HI) => VCC_LO,
        _ => c,
    }
}

/// The dword of the console's lane mask at `c` (its low dword) that the copy
/// for `half` reads or writes.
fn mask(c: u8, half: Half, x: &Spare) -> u8 {
    match half {
        _ if c == NULL => NULL,
        Half::A => data(c, half, x),
        Half::B | Half::BSwap => data(c + 1, half, x),
    }
}

/// The console code of the mask dword a copy for `half` uses (for ordering).
fn mask_console(c: u8, half: Half) -> u8 {
    match half {
        Half::A => c,
        Half::B | Half::BSwap => c + 1,
    }
}

/// A scalar operand code between runs of vector instructions: the console's
/// EXEC is E.
fn scalar(c: u8, x: &Spare) -> u8 {
    match c {
        EXEC_LO => x.e,
        EXEC_HI => x.e + 1,
        _ => c,
    }
}

/// A VGPR field of a copy for `half`: the machine word keeps the console's
/// number, the upper half's copy names its twin through its VGPR base
/// ([`Asm::based`]).
fn twin(v: u32, half: Half, x: &Spare) -> Result<u32, Why> {
    match half {
        Half::A => Ok(v),
        _ if v < u32::from(x.n) => Ok(v),
        _ => Err("a VGPR past the program's count"),
    }
}

/// A 9-bit source field of a vector instruction's copy; `dwords` of data (a mask
/// operand goes through [`mask`] instead).
fn source9(code: u32, dwords: u8, half: Half, x: &Spare, side: &mut Side) -> Result<u32, Why> {
    match code {
        0..=127 => {
            let c = code as u8;
            if c == NULL {
                return Ok(code);
            }
            if dwords == 1 {
                side.reads.push(c);
                return Ok(u32::from(data(c, half, x)));
            }
            side.reads.extend((0..dwords).map(|i| c + i));
            match c {
                EXEC_LO => Ok(u32::from(x.e)),
                VCC_LO if half == Half::BSwap => Err("VCC as 64-bit data of a vector instruction"),
                _ => Ok(code),
            }
        }
        251 | 252 | 254 => Err("vccz, execz or lds_direct as an operand"),
        253 => {
            side.reads.push(SCC);
            Ok(code)
        }
        128..=255 => Ok(code),
        _ => Ok(256 + twin(code - 256, half, x)?),
    }
}

/// A mask source field (carry-in, `v_cndmask_b32`'s selector).
fn mask9(code: u32, half: Half, x: &Spare, side: &mut Side) -> Result<u32, Why> {
    match code {
        0..=127 => {
            let c = code as u8;
            if c != NULL {
                side.reads.push(mask_console(c, half));
            }
            Ok(u32::from(mask(c, half, x)))
        }
        // An inline integer sign-extends to 64 bits, a literal zero-extends.
        128 => Ok(code),
        129..=192 | 255 if upper(half) => Ok(128),
        129..=192 | 255 => Ok(code),
        193..=208 => Ok(code),
        _ => Err("a float or special constant as a lane mask"),
    }
}

/// The copy of VALU instruction `inst` for `half`.
fn valu_copy(inst: &Instruction, name: &str, half: Half, x: &Spare, t: &mut Twin) -> Result<Side, Why> {
    let Fields::Valu(v) = inst.fields(true) else {
        unreachable!("a VALU encoding")
    };
    let mut side = Side::default();
    let mut w = inst.words.clone();
    let carry_in = name.ends_with("_co_ci_u32") || name == "v_cndmask_b32";
    let dwords = |i: usize| match v.src.get(i) {
        Some(&Operand::Scalar { dwords, .. } | &Operand::Vector { dwords, .. }) => dwords,
        _ => 1,
    };
    let vcc_dword = |s: &mut Side| s.reads.push(mask_console(VCC_LO, half));
    match inst.encoding {
        Encoding::Vop1 | Encoding::Vop2 | Encoding::Vopc => {
            let src0 = w[0] & 0x1FF;
            let two = inst.encoding != Encoding::Vop1;
            let mut vsrc1_sgpr = false;
            match src0 {
                0xF9 => {
                    let mut ext = w[1];
                    let c0 = ext & 0xFF;
                    let c0 = if ext >> 23 & 1 == 1 {
                        source9(c0, dwords(0), half, x, &mut side)? & 0xFF
                    } else {
                        twin(c0, half, x)?
                    };
                    ext = ext & !0xFF | c0;
                    vsrc1_sgpr = ext >> 31 & 1 == 1;
                    if inst.encoding == Encoding::Vopc && name.starts_with("v_cmpx") {
                        // GFX10: a compare into EXEC writes EXEC only, in SDWA as in its other
                        // forms (`v_cmpx_lt_u32 exec, v4, s20 src0_sel:WORD_0`)
                        if ext >> 15 & 1 == 1 {
                            return Err("an SDWA v_cmpx with a scalar destination");
                        }
                        t.exec = true;
                    } else if inst.encoding == Encoding::Vopc {
                        if ext >> 15 & 1 == 1 {
                            let d = (ext >> 8 & 0x7F) as u8;
                            if d != NULL {
                                side.writes.push(mask_console(d, half));
                            }
                            ext = ext & !(0x7F << 8) | u32::from(mask(d, half, x)) << 8;
                        } else {
                            side.writes.push(mask_console(VCC_LO, half));
                            if half == Half::B {
                                // VCC's upper dword as the explicit destination
                                ext = ext & !(0xFF << 8) | (1 << 15 | u32::from(VCC_HI) << 8);
                            }
                        }
                    }
                    w[1] = ext;
                }
                0xFA | 0xE9 | 0xEA => {
                    let ext = w[1];
                    w[1] = ext & !0xFF | twin(ext & 0xFF, half, x)?;
                }
                _ => {
                    w[0] = w[0] & !0x1FF | source9(src0, dwords(0), half, x, &mut side)?;
                }
            }
            if two {
                let c1 = w[0] >> 9 & 0xFF;
                let c1 = if vsrc1_sgpr {
                    source9(c1, dwords(1), half, x, &mut side)? & 0xFF
                } else {
                    twin(c1, half, x)?
                };
                w[0] = w[0] & !(0xFF << 9) | c1 << 9;
            }
            match inst.encoding {
                Encoding::Vopc if src0 != 0xF9 => {
                    if name.starts_with("v_cmpx") {
                        t.exec = true;
                    } else {
                        side.writes.push(mask_console(VCC_LO, half));
                    }
                }
                Encoding::Vopc => {}
                _ => {
                    let d = w[0] >> 17 & 0xFF;
                    w[0] = w[0] & !(0xFF << 17) | twin(d, half, x)? << 17;
                }
            }
            if inst.encoding == Encoding::Vop2 && carry_in {
                vcc_dword(&mut side);
                if name.ends_with("_co_ci_u32") {
                    side.writes.push(mask_console(VCC_LO, half));
                }
            }
        }
        Encoding::Vop3 | Encoding::Vop3p => {
            let vop3 = inst.encoding == Encoding::Vop3;
            let compare = vop3 && inst.opcode < 0x100;
            let d = w[0] & 0xFF;
            if compare {
                let d = d as u8;
                if name.starts_with("v_cmpx") {
                    // (GFX10: the destination field names EXEC)
                    if d != EXEC_LO {
                        return Err("a VOP3 v_cmpx with another destination");
                    }
                    t.exec = true;
                    w[0] = w[0] & !0xFF | u32::from(mask(d, half, x));
                } else {
                    if d == EXEC_LO {
                        t.exec = true;
                    }
                    if d != NULL {
                        side.writes.push(mask_console(d, half));
                    }
                    w[0] = w[0] & !0xFF | u32::from(mask(d, half, x));
                }
            } else {
                w[0] = w[0] & !0xFF | twin(d, half, x)?;
            }
            if vop3 && v.carry.is_some() {
                let s = (w[0] >> 8 & 0x7F) as u8;
                if s == EXEC_LO {
                    return Err("a carry into EXEC");
                }
                if s != NULL {
                    side.writes.push(mask_console(s, half));
                }
                w[0] = w[0] & !(0x7F << 8) | u32::from(mask(s, half, x)) << 8;
            }
            let mut w1 = w[1];
            for i in 0..v.src.len().min(3) {
                if matches!(v.src[i], Operand::Attr { .. }) {
                    return Err("an interpolation");
                }
                let f = w1 >> (9 * i) & 0x1FF;
                let g = if vop3 && i == 2 && carry_in {
                    mask9(f, half, x, &mut side)?
                } else {
                    source9(f, dwords(i), half, x, &mut side)?
                };
                w1 = w1 & !(0x1FF << (9 * i)) | g << (9 * i);
            }
            w[1] = w1;
            // a literal mask operand became an inline 0: the literal goes with it
            if w.len() == 3 && !(0..3).any(|i| w1 >> (9 * i) & 0x1FF == 255) {
                w.truncate(2);
            }
        }
        _ => unreachable!("a VALU encoding"),
    }
    if name.starts_with("v_div_fmas") {
        if half == Half::B {
            return Err(NEEDS_SWAP);
        }
        vcc_dword(&mut side);
    }
    // The upper half of an implicit VCC (a VOPC destination, VOP2's carry or
    // selector): the VOP3 form, which names VCC's upper dword.
    let implicit = match inst.encoding {
        Encoding::Vopc => !name.starts_with("v_cmpx") && w[0] & 0x1FF != 0xF9,
        Encoding::Vop2 => carry_in,
        _ => false,
    };
    if half == Half::B && implicit {
        let src0 = w[0] & 0x1FF;
        if matches!(src0, 0xF9 | 0xFA | 0xE9 | 0xEA) {
            return Err(NEEDS_SWAP);
        }
        let op = u32::from(gfx10::opcode(Encoding::Vop3, name).ok_or("an opcode without a VOP3 form")?);
        let vsrc1 = 256 + (w[0] >> 9 & 0xFF);
        let hi = u32::from(VCC_HI);
        let (dst, sdst, src2) = match inst.encoding {
            Encoding::Vopc => (hi, 0, 0),
            _ if name.ends_with("_co_ci_u32") => (w[0] >> 17 & 0xFF, hi, hi),
            _ => (w[0] >> 17 & 0xFF, 0, hi),
        };
        let mut v3 = vec![
            0b11_0101 << 26 | op << 16 | sdst << 8 | dst,
            src0 | vsrc1 << 9 | src2 << 18,
        ];
        if src0 == 255 {
            v3.push(w[1]);
        }
        w = v3;
    }
    side.words = w;
    Ok(side)
}

/// `v_mbcnt_lo/hi_u32_b32 d, mask, add` (VOP3): lane t's count of the mask's
/// bits below it. Lanes 0..31 count the low dword's (the instruction as it is)
/// and nothing of the high; lanes 32..63 all 32 bits of the low dword
/// (`v_bcnt_u32_b32`) and the high dword's below t (a low count of it).
fn mbcnt(inst: &Instruction, name: &str, x: &Spare) -> Result<Twin, Why> {
    if inst.encoding != Encoding::Vop3 {
        return Err("a v_mbcnt outside VOP3");
    }
    let mut t = Twin::default();
    let w = &inst.words;
    let lit = w.get(2).copied();
    let src = |code: u32| if code == 255 { Src::Lit(lit.unwrap_or(0)) } else { Src::Code(code as u16) };
    let d = (w[0] & 0xFF) as u8;
    let (f0, f1) = (w[1] & 0x1FF, w[1] >> 9 & 0x1FF);
    let hi = name == "v_mbcnt_hi_u32_b32";
    for half in [Half::A, Half::B] {
        let mut side = Side::default();
        let s0 = source9(f0, 1, half, x, &mut side)?;
        let s1 = source9(f1, 1, half, x, &mut side)?;
        let vd = twin(u32::from(d), half, x)? as u8;
        let mut a = Asm::default();
        match (half, hi) {
            (Half::A, false) => a.vop3("v_mbcnt_lo_u32_b32", vd, 0, &[src(s0), src(s1)]),
            (Half::A, true) => a.vop1("v_mov_b32", vd, src(s1)),
            (_, false) => a.vop3("v_bcnt_u32_b32", vd, 0, &[src(s0), src(s1)]),
            (_, true) => a.vop3("v_mbcnt_lo_u32_b32", vd, 0, &[src(s0), src(s1)]),
        }
        side.words = a.words;
        match half {
            Half::A => t.a = side,
            _ => t.b = side,
        }
    }
    Ok(t)
}

/// Whether a vector memory instruction writes memory (LDS included).
fn writes_memory(inst: &Instruction, name: &str) -> bool {
    match inst.encoding {
        Encoding::Ds => !(name.starts_with("ds_read") || name.starts_with("ds_swizzle")),
        Encoding::Mubuf | Encoding::Mtbuf | Encoding::Flat | Encoding::Global | Encoding::Scratch => {
            !name.contains("_load_")
        }
        Encoding::Mimg => {
            !(name.starts_with("image_load")
                || name.starts_with("image_sample")
                || name.starts_with("image_gather")
                || name.starts_with("image_get_")
                || name.starts_with("image_bvh"))
        }
        _ => false,
    }
}

/// The copy of vector memory instruction `inst` for `half`: its VGPRs moved to
/// the twins for the upper half.
fn memory_copy(inst: &Instruction, name: &str, half: Half, x: &Spare) -> Result<Side, Why> {
    let mut w = inst.words.clone();
    let byte = |w: &mut Vec<u32>, i: usize, shift: u32| -> Result<(), Why> {
        let v = w[i] >> shift & 0xFF;
        let v = twin(v, half, x)?;
        w[i] = w[i] & !(0xFF << shift) | v << shift;
        Ok(())
    };
    let mut reads = Vec::new();
    let mut check = |op: &Operand| match *op {
        Operand::Scalar { code: EXEC_LO | EXEC_HI | VCC_LO | VCC_HI, .. } => {
            Err("EXEC or VCC as a memory instruction's operand")
        }
        Operand::Scalar { code, dwords } if code != NULL => {
            reads.extend(code..code + dwords);
            Ok(())
        }
        _ => Ok(()),
    };
    match inst.fields(true) {
        Fields::Ds { dst, addr, data, gds, .. } => {
            if gds
                || name.contains("addtid")
                || name.starts_with("ds_gws")
                || matches!(name, "ds_append" | "ds_consume" | "ds_ordered_count")
            {
                return Err("an LDS operation on the wave's lanes or the GDS");
            }
            if name.contains("permute") {
                return Err("ds_(b)permute");
            }
            if addr.is_some() {
                byte(&mut w, 1, 0)?;
            }
            for k in 0..data.len() {
                byte(&mut w, 1, 8 + 8 * k as u32)?;
            }
            if dst.is_some() {
                byte(&mut w, 1, 24)?;
            }
        }
        Fields::Buffer { data, offen, idxen, lds, soffset, rsrc, .. } => {
            if lds {
                return Err("a buffer load into LDS");
            }
            check(&soffset)?;
            check(&rsrc)?;
            if offen || idxen {
                byte(&mut w, 1, 0)?;
            }
            if data.is_some() {
                byte(&mut w, 1, 8)?;
            }
        }
        Fields::Image { addr, rsrc, sampler, .. } => {
            check(&rsrc)?;
            if let Some(s) = sampler {
                check(&s)?;
            }
            byte(&mut w, 1, 8)?;
            byte(&mut w, 1, 0)?;
            for i in 1..addr.len() {
                byte(&mut w, 2 + (i - 1) / 4, 8 * ((i - 1) % 4) as u32)?;
            }
        }
        Fields::Flat { dst, addr, data, saddr, lds, .. } => {
            if lds || inst.encoding == Encoding::Scratch {
                return Err("scratch or an LDS load through FLAT");
            }
            if let Some(s) = saddr {
                check(&s)?;
            }
            if addr.is_some() {
                byte(&mut w, 1, 0)?;
            }
            if data.is_some() {
                byte(&mut w, 1, 8)?;
            }
            if dst.is_some() {
                byte(&mut w, 1, 24)?;
            }
        }
        _ => return Err("an export or interpolation"),
    }
    Ok(Side { words: w, reads, writes: Vec::new() })
}

/// The bitwise 64-bit scalar operations, which act on each dword alone.
const SPLIT: &[&str] = &[
    "s_mov_b64",
    "s_cmov_b64",
    "s_not_b64",
    "s_wqm_b64",
    "s_cselect_b64",
    "s_and_b64",
    "s_or_b64",
    "s_xor_b64",
    "s_andn2_b64",
    "s_orn2_b64",
    "s_nand_b64",
    "s_nor_b64",
    "s_xnor_b64",
];

/// The two dwords of a 64-bit scalar source (inline integers sign-extend,
/// literals zero-extend).
fn halves(op: &Operand, x: &Spare) -> Result<(Src, Src), Why> {
    match *op {
        Operand::Scalar { code, .. } if code == NULL => Ok((sgpr(NULL), sgpr(NULL))),
        Operand::Scalar { code, .. } => {
            let c = scalar(code, x);
            Ok((sgpr(c), sgpr(c + 1)))
        }
        Operand::Const(c @ 128..=192) => Ok((Src::Code(u16::from(c)), int(0))),
        Operand::Const(c @ 193..=208) => Ok((Src::Code(u16::from(c)), int(-1))),
        Operand::Literal(l) => Ok((Src::Lit(l), int(0))),
        _ => Err("a float or special constant as a 64-bit scalar operand"),
    }
}

/// A 1-dword scalar source between runs.
fn source1(op: &Operand, x: &Spare) -> Result<Src, Why> {
    match *op {
        Operand::Scalar { code, .. } => Ok(sgpr(scalar(code, x))),
        Operand::Const(251 | 252 | 254) => Err("vccz, execz or lds_direct as an operand"),
        Operand::Const(c) => Ok(Src::Code(u16::from(c))),
        Operand::Literal(l) => Ok(Src::Lit(l)),
        _ => Err("an operand a scalar instruction cannot have"),
    }
}

fn dst_code(op: &Option<Operand>) -> Result<u8, Why> {
    match op {
        Some(Operand::Scalar { code, .. }) => Ok(*code),
        _ => Err("a scalar instruction without its destination"),
    }
}

/// SCC liveness after each instruction of `list` (in offset order).
fn scc_live(list: &[Instruction], succs: &[Vec<usize>], vgprs: u16) -> (Vec<bool>, Vec<bool>) {
    let n = list.len();
    let (mut reads, mut writes) = (vec![false; n], vec![false; n]);
    for (i, inst) in list.iter().enumerate() {
        if let Some((r, w)) = crate::ir::machine_effects(inst, true, vgprs) {
            reads[i] = r.contains(&Reg::Scc);
            writes[i] = w.contains(&Reg::Scc);
        }
        // (SCC as a VALU operand is not an IR read of it in every form)
        if let Fields::Valu(v) = inst.fields(true)
            && v.src.contains(&Operand::Const(253))
        {
            reads[i] = true;
        }
    }
    let mut live_in = vec![false; n];
    let mut live_out = vec![false; n];
    let mut changed = true;
    while changed {
        changed = false;
        for i in (0..n).rev() {
            let out = succs[i].iter().any(|&s| live_in[s]);
            let inn = reads[i] || out && !writes[i];
            if out != live_out[i] || inn != live_in[i] {
                live_out[i] = out;
                live_in[i] = inn;
                changed = true;
            }
        }
    }
    (live_in, live_out)
}

/// The rewrite's state: the code so far and the run of vector instructions not
/// yet written.
struct Fold<'a> {
    x: Spare,
    out: Asm,
    run: Vec<Twin>,
    list: &'a [Instruction],
    /// Words of `s_getpc_b64` fix-ups: (literal word, console offset, word of the getpc).
    getpc: Vec<(usize, usize, usize)>,
    /// EXEC may not be E.lo | E.hi (see [`Fold::settle`]).
    dirty: bool,
    /// Scalar code wrote E since EXEC was last E.lo | E.hi.
    e_written: bool,
    /// Console instructions whose branches are far jumps.
    far: &'a HashSet<usize>,
}

impl Fold<'_> {
    /// EXEC back to E.lo | E.hi, the lanes of either half, where SCC is free.
    /// (Not for the program's sake: scalar code never reads EXEC. For
    /// structurisation's: a mask written while EXEC holds every lane that has it
    /// is one a ballot where it is written gives in full.)
    /// Where scalar code wrote E since, E's dwords are then ANDed with EXEC: the
    /// same values, now written where EXEC holds all their lanes.
    fn settle(&mut self, scc_live: bool) {
        if self.dirty && !scc_live {
            let e = self.x.e;
            self.out.sop2("s_or_b32", EXEC_LO, sgpr(e), sgpr(e + 1));
            if self.e_written {
                self.out.sop2("s_and_b32", e, sgpr(e), sgpr(EXEC_LO));
                self.out.sop2("s_and_b32", e + 1, sgpr(e + 1), sgpr(EXEC_LO));
                self.e_written = false;
            }
            self.dirty = false;
        }
    }

    /// A branch of console instruction `origin` to `t`; a far jump where `origin`
    /// is in `far` (SCC must then be free after it).
    fn jump(&mut self, name: &str, t: Target, origin: usize, scc_live: bool) -> Result<(), Why> {
        if !self.far.contains(&origin) {
            self.out.branch(name, t, origin);
            return Ok(());
        }
        if scc_live {
            return Err("a far branch where SCC is live");
        }
        if name != "s_branch" {
            let not = match name {
                "s_cbranch_scc0" => "s_cbranch_scc1",
                "s_cbranch_scc1" => "s_cbranch_scc0",
                "s_cbranch_execz" => "s_cbranch_execnz",
                "s_cbranch_execnz" => "s_cbranch_execz",
                "s_cbranch_vccz" => "s_cbranch_vccnz",
                "s_cbranch_vccnz" => "s_cbranch_vccz",
                _ => return Err("a far branch of another kind"),
            };
            self.out.sopp(not, 5);
        }
        self.out.far_jump(self.x.jp, t);
        Ok(())
    }

    fn save(&mut self, live: bool) {
        if live {
            self.out.sop2("s_cselect_b32", self.x.save, int(1), int(0));
        }
    }

    fn restore(&mut self, live: bool) {
        if live {
            self.out.sopc("s_cmp_lg_u32", sgpr(self.x.save), int(0));
        }
    }

    fn swap_vcc(&mut self) {
        let s = self.x.swap;
        self.out.sop1("s_mov_b32", s, sgpr(VCC_LO));
        self.out.sop1("s_mov_b32", VCC_LO, sgpr(VCC_HI));
        self.out.sop1("s_mov_b32", VCC_HI, sgpr(s));
    }

    /// Whether scalar instruction `inst` can go ahead of the run not yet written: it
    /// is plain scalar arithmetic or a scalar load that neither reads what the
    /// run writes nor writes what it reads or writes (EXEC, which every vector
    /// instruction reads, included).
    fn independent(&self, inst: &Instruction, name: &str) -> bool {
        if self.run.is_empty() {
            return true;
        }
        let plain = match inst.encoding {
            Encoding::Sop1 | Encoding::Sop2 | Encoding::Sopc | Encoding::Sopk => {
                !(name.contains("exec")
                    || matches!(name, "s_getpc_b64" | "s_setpc_b64" | "s_call_b64" | "s_swappc_b64" | "s_rfe_b64")
                    || name.starts_with("s_setreg")
                    || name.starts_with("s_getreg")
                    || name.starts_with("s_movrel"))
            }
            Encoding::Smem => name.starts_with("s_load") || name.starts_with("s_buffer_load"),
            _ => false,
        };
        let Some((r, w)) = plain.then(|| crate::ir::machine_effects(inst, true, 0)).flatten() else {
            return false;
        };
        let code = |r: &Reg| match *r {
            Reg::S(c) => Some(c),
            Reg::Scc => Some(SCC),
            Reg::V(_) => None,
        };
        let (r, w): (Vec<u8>, Vec<u8>) = (r.iter().filter_map(code).collect(), w.iter().filter_map(code).collect());
        // (nor SCC, which the rewrite of a scalar instruction may change and restore only
        // where the console reads it after that instruction)
        if r.iter().chain(&w).any(|&c| matches!(c, EXEC_LO | EXEC_HI))
            || self.run.iter().any(|t| t.a.reads.contains(&SCC) || t.b.reads.contains(&SCC))
        {
            return false;
        }
        self.run.iter().all(|t| {
            [&t.a, &t.b].iter().all(|s| {
                !s.writes.iter().any(|c| r.contains(c) || w.contains(c)) && !s.reads.iter().any(|c| w.contains(c))
            })
        })
    }

    /// Whether `t` can join the run without reordering what the console orders.
    fn joins(&self, t: &Twin) -> bool {
        if self.run.is_empty() {
            return true;
        }
        if t.store || t.upper_first || self.run.iter().any(|j| j.store || j.exec || j.upper_first) {
            return false;
        }
        let meets = |a: &[u8], b: &[u8]| a.iter().any(|r| b.contains(r));
        self.run.iter().all(|j| {
            !meets(&t.a.writes, &j.b.reads)
                && !meets(&t.a.writes, &j.b.writes)
                && !meets(&j.b.writes, &t.a.reads)
        })
    }

    fn push(&mut self, t: Twin) {
        if !self.joins(&t) {
            self.flush();
        }
        let last = t.exec || t.store || t.upper_first;
        self.run.push(t);
        if last {
            self.flush();
        }
    }

    /// Writes the run: lanes 0..31, then 32..63.
    fn flush(&mut self) {
        if self.run.is_empty() {
            return;
        }
        let run = std::mem::take(&mut self.run);
        let exec = run.iter().any(|t| t.exec);
        let vcc = run.iter().any(|t| t.vcc);
        // (a twin whose upper copy goes first is a run of its own)
        if run.iter().any(|t| t.upper_first) {
            self.upper_copies(&run, exec, vcc);
            self.lower_copies(&run, exec);
        } else {
            self.lower_copies(&run, exec);
            self.upper_copies(&run, exec, vcc);
        }
        self.dirty = true;
    }

    /// A run's copies for lanes 0..31.
    fn lower_copies(&mut self, run: &[Twin], exec: bool) {
        let e = self.x.e;
        self.out.sop1("s_mov_b32", EXEC_LO, sgpr(e));
        for t in run {
            self.out.raw(&t.a.words);
        }
        if exec {
            self.out.sop1("s_mov_b32", e, sgpr(EXEC_LO));
        }
    }

    /// A run's copies for lanes 32..63 (with VCC's dwords swapped around them for a
    /// [`Half::BSwap`] copy).
    fn upper_copies(&mut self, run: &[Twin], exec: bool, vcc: bool) {
        let e = self.x.e;
        if vcc {
            self.swap_vcc();
        }
        self.out.sop1("s_mov_b32", EXEC_LO, sgpr(e + 1));
        let n = u16::from(self.x.n);
        for t in run {
            self.out.based(n, n);
            self.out.raw(&t.b.words);
        }
        if exec {
            self.out.sop1("s_mov_b32", e + 1, sgpr(EXEC_LO));
        }
        if vcc {
            self.swap_vcc();
        }
    }

    /// Lane reads and writes: each half's lane is in its own twin.
    fn lanes(&mut self, inst: &Instruction, name: &str, live: bool) -> Result<(), Why> {
        let Fields::Valu(v) = inst.fields(true) else {
            unreachable!()
        };
        let x = self.x;
        let (n, e) = (x.n, x.e);
        let nb = u16::from(n);
        let [t0, t1, t2] = x.t;
        let lit = match inst.encoding {
            Encoding::Vop1 => inst.words.get(1).copied(),
            _ => inst.words.get(2).copied(),
        };
        let src = |op: &Operand| -> Result<Src, Why> {
            match *op {
                Operand::Literal(_) => Ok(Src::Lit(lit.unwrap_or(0))),
                ref o => source1(o, &x),
            }
        };
        match name {
            "v_readfirstlane_b32" => {
                let d = scalar(dst_code(&v.dst)?, &x);
                let Some(&Operand::Vector { reg, .. }) = v.src.first() else {
                    let s = src(v.src.first().ok_or("an operand")?)?;
                    self.out.sop1("s_mov_b32", d, s);
                    return Ok(());
                };
                let reg = twin(u32::from(reg), Half::B, &x)? as u8;
                self.out.sop1("s_mov_b32", EXEC_LO, sgpr(e));
                self.out.vop1("v_readfirstlane_b32", t0, vgpr(reg));
                self.out.sop1("s_mov_b32", EXEC_LO, sgpr(e + 1));
                self.out.based(0, nb);
                self.out.vop1("v_readfirstlane_b32", t1, vgpr(reg));
                self.save(live);
                self.out.sopc("s_cmp_lg_u32", sgpr(e), int(0));
                self.out.sop2("s_cselect_b32", d, sgpr(t0), sgpr(t1));
                self.restore(live);
                self.dirty = true;
            }
            "v_readlane_b32" => {
                let d = scalar(dst_code(&v.dst)?, &x);
                let Some(&Operand::Vector { reg, .. }) = v.src.first() else {
                    let s = src(v.src.first().ok_or("an operand")?)?;
                    self.out.sop1("s_mov_b32", d, s);
                    return Ok(());
                };
                let reg = twin(u32::from(reg), Half::B, &x)? as u8;
                match v.src.get(1) {
                    Some(&Operand::Const(c @ 128..=192)) => {
                        let k = i32::from(c - 128) & 63;
                        let k = if k < 32 { k } else {
                            self.out.based(0, nb);
                            k - 32
                        };
                        self.out.vop3("v_readlane_b32", d, 0, &[vgpr(reg), int(k)]);
                    }
                    Some(&Operand::Scalar { code, .. }) => {
                        let l = scalar(code, &x);
                        self.save(live);
                        self.out.sop2("s_and_b32", t2, sgpr(l), int(31));
                        self.out.vop3("v_readlane_b32", t0, 0, &[vgpr(reg), sgpr(t2)]);
                        self.out.based(0, nb);
                        self.out.vop3("v_readlane_b32", t1, 0, &[vgpr(reg), sgpr(t2)]);
                        self.out.sopc("s_bitcmp1_b32", sgpr(l), int(5));
                        self.out.sop2("s_cselect_b32", d, sgpr(t1), sgpr(t0));
                        self.restore(live);
                    }
                    _ => return Err("a lane read of a lane given otherwise"),
                }
            }
            "v_writelane_b32" => {
                let Some(Operand::Vector { reg, .. }) = v.dst else {
                    return Err("a lane write outside a VGPR");
                };
                let reg = twin(u32::from(reg), Half::B, &x)? as u8;
                let s = src(v.src.first().ok_or("an operand")?)?;
                match v.src.get(1) {
                    Some(&Operand::Const(c @ 128..=192)) => {
                        let k = i32::from(c - 128) & 63;
                        let k = if k < 32 { k } else {
                            self.out.based(nb, 0);
                            k - 32
                        };
                        self.out.vop3("v_writelane_b32", reg, 0, &[s, int(k)]);
                    }
                    Some(&Operand::Scalar { code, .. }) => {
                        let l = scalar(code, &x);
                        self.save(live);
                        self.out.sop2("s_and_b32", t2, sgpr(l), int(31));
                        self.out.vop3("v_readlane_b32", t0, 0, &[vgpr(reg), sgpr(t2)]);
                        self.out.based(0, nb);
                        self.out.vop3("v_readlane_b32", t1, 0, &[vgpr(reg), sgpr(t2)]);
                        self.out.sopc("s_bitcmp1_b32", sgpr(l), int(5));
                        self.out.sop2("s_cselect_b32", t0, sgpr(t0), s);
                        self.out.sop2("s_cselect_b32", t1, s, sgpr(t1));
                        self.out.vop3("v_writelane_b32", reg, 0, &[sgpr(t0), sgpr(t2)]);
                        self.out.based(nb, 0);
                        self.out.vop3("v_writelane_b32", reg, 0, &[sgpr(t1), sgpr(t2)]);
                        self.restore(live);
                    }
                    _ => return Err("a lane write to a lane given otherwise"),
                }
            }
            _ => unreachable!(),
        }
        let _ = n;
        Ok(())
    }

    /// A scalar instruction (the console's EXEC renamed to E).
    fn scalar_inst(&mut self, i: usize, name: &str, live: bool, flow: gfx10::Flow) -> Result<(), Why> {
        let list = self.list;
        let inst = &list[i];
        let x = self.x;
        let e = x.e;
        let [t0, t1, t2] = x.t;
        let next = inst.offset + 4 * inst.words.len();
        let target = |inst: &Instruction| {
            let delta = 4 * i64::from(inst.words[0] as u16 as i16);
            Target::Orig((next as i64 + delta) as usize)
        };
        if inst.encoding == Encoding::Sopp {
            match name {
                "s_branch" | "s_cbranch_scc0" | "s_cbranch_scc1" => {
                    let t = target(inst);
                    self.jump(name, t, inst.offset, live)?;
                }
                "s_cbranch_execz" | "s_cbranch_execnz" | "s_cbranch_vccz" | "s_cbranch_vccnz" => {
                    let t = target(inst);
                    let (lo, hi) = if name.contains("exec") { (e, e + 1) } else { (VCC_LO, VCC_HI) };
                    let zero = name.ends_with('z') && !name.ends_with("nz");
                    let (zb, nzb) = ("s_cbranch_execz", "s_cbranch_execnz");
                    if !live {
                        // (EXEC already is E.lo | E.hi after a settle)
                        if lo != e || self.dirty {
                            self.out.sop2("s_or_b32", EXEC_LO, sgpr(lo), sgpr(hi));
                        }
                        self.jump(if zero { zb } else { nzb }, t, inst.offset, live)?;
                        self.dirty = lo != e;
                    } else {
                        // (SCC stays the console's: one dword at a time)
                        self.out.sop1("s_mov_b32", EXEC_LO, sgpr(lo));
                        if zero {
                            self.out.branch(nzb, Target::Orig(next), inst.offset);
                        } else {
                            self.jump(nzb, t, inst.offset, live)?;
                        }
                        self.out.sop1("s_mov_b32", EXEC_LO, sgpr(hi));
                        self.jump(if zero { zb } else { nzb }, t, inst.offset, live)?;
                        self.dirty = true;
                    }
                }
                n if n.starts_with("s_cbranch") => return Err("a debug branch"),
                "s_endpgm" | "s_endpgm_saved" | "s_code_end" | "s_barrier" | "s_icache_inv" | "s_sendmsg"
                | "s_sendmsghalt" | "s_wakeup" | "s_round_mode" | "s_denorm_mode" | "s_ttracedata" => {
                    let w = inst.words.clone();
                    self.out.raw(&w);
                }
                _ => return Err("a program-control instruction"),
            }
            return Ok(());
        }
        if inst.encoding == Encoding::Smem {
            let f = inst.fields(true);
            let bad = |op: &Option<Operand>| {
                matches!(op, Some(Operand::Scalar { code, .. }) if matches!(*code, EXEC_LO | EXEC_HI))
            };
            if let Fields::Smem { data, base, soffset, .. } = &f
                && (bad(data) || bad(&Some(*base)) || bad(&Some(*soffset)))
            {
                return Err("EXEC as a scalar memory operand");
            }
            let w = inst.words.clone();
            self.out.raw(&w);
            return Ok(());
        }
        let Fields::Sop { dst, src, .. } = inst.fields(true) else {
            return Err("an unexpected scalar encoding");
        };
        if name == "s_getpc_b64" {
            let d = dst_code(&dst)?;
            let at = self.out.words.len();
            self.out.sop1("s_getpc_b64", d, int(0));
            self.save(live);
            let lit = self.out.words.len() + 1;
            self.out.sop2("s_add_u32", d, sgpr(d), Src::Lit(0));
            self.out.sop2("s_addc_u32", d + 1, sgpr(d + 1), int(0));
            self.restore(live);
            self.getpc.push((lit, inst.offset, at));
            return Ok(());
        }
        if name == "s_setpc_b64" {
            return match flow {
                gfx10::Flow::Jump(t) => self.jump("s_branch", Target::Orig(t), inst.offset, live),
                _ => Err("an indirect jump"),
            };
        }
        if matches!(name, "s_call_b64" | "s_swappc_b64" | "s_rfe_b64") || name.starts_with("s_movrel") {
            return Err("a call or a relative register move");
        }
        let op0 = src.first();
        if let Some(stem) = name.strip_suffix("_saveexec_b64").or_else(|| name.strip_suffix("_wrexec_b64")) {
            let save_old = name.contains("saveexec");
            let s = halves(op0.ok_or("an operand")?, &x)?;
            let d = dst_code(&dst)?;
            // (operation, whether EXEC is its first operand)
            let (op, exec_first) = match stem {
                "s_and" => ("s_and_b32", false),
                "s_or" => ("s_or_b32", false),
                "s_xor" => ("s_xor_b32", false),
                "s_andn2" => ("s_andn2_b32", false),
                "s_orn2" => ("s_orn2_b32", false),
                "s_nand" => ("s_nand_b32", false),
                "s_nor" => ("s_nor_b32", false),
                "s_xnor" => ("s_xnor_b32", false),
                "s_andn1" => ("s_andn2_b32", true),
                "s_orn1" => ("s_orn2_b32", true),
                _ => return Err("an EXEC operation the rewrite does not know"),
            };
            for (k, (t, sk)) in [(t0, s.0), (t1, s.1)].into_iter().enumerate() {
                let ek = sgpr(e + k as u8);
                if exec_first {
                    self.out.sop2(op, t, ek, sk);
                } else {
                    self.out.sop2(op, t, sk, ek);
                }
            }
            let d = if d == NULL { None } else { Some(scalar(d, &x)) };
            if save_old && let Some(d) = d {
                self.out.sop1("s_mov_b32", d, sgpr(e));
                self.out.sop1("s_mov_b32", d + 1, sgpr(e + 1));
            }
            self.out.sop1("s_mov_b32", e, sgpr(t0));
            self.out.sop1("s_mov_b32", e + 1, sgpr(t1));
            if !save_old && let Some(d) = d {
                self.out.sop1("s_mov_b32", d, sgpr(t0));
                self.out.sop1("s_mov_b32", d + 1, sgpr(t1));
            }
            if live {
                self.out.sop2("s_or_b32", t2, sgpr(t0), sgpr(t1));
            }
            return Ok(());
        }
        if name.ends_with("exec_b32") {
            return Err("a wave32 EXEC operation in a wave64 program");
        }
        if SPLIT.contains(&name) {
            let op = name.replace("_b64", "_b32");
            let d = dst_code(&dst)?;
            let scc = crate::ir::machine_effects(inst, true, 0).is_some_and(|(_, w)| w.contains(&Reg::Scc));
            let (dl, dh) = if d == NULL {
                (t0, t1)
            } else {
                let d = scalar(d, &x);
                (d, d + 1)
            };
            let srcs: Vec<(Src, Src)> = src.iter().map(|s| halves(s, &x)).collect::<Result<_, _>>()?;
            for (k, dk) in [dl, dh].into_iter().enumerate() {
                let pick = |p: &(Src, Src)| if k == 0 { p.0 } else { p.1 };
                match (inst.encoding, srcs.as_slice()) {
                    (Encoding::Sop1, [a]) => self.out.sop1(&op, dk, pick(a)),
                    (Encoding::Sop2, [a, b]) => self.out.sop2(&op, dk, pick(a), pick(b)),
                    _ => return Err("a 64-bit operation of unexpected operands"),
                }
            }
            if scc && live {
                self.out.sop2("s_or_b32", t2, sgpr(dl), sgpr(dh));
            }
            return Ok(());
        }
        if matches!(name, "s_bcnt1_i32_b64" | "s_bcnt0_i32_b64") {
            let (lo, hi) = halves(op0.ok_or("an operand")?, &x)?;
            let d = dst_code(&dst)?;
            if d == NULL {
                return Err("a count into null");
            }
            let d = scalar(d, &x);
            let op = name.replace("_b64", "_b32");
            self.out.sop1(&op, t0, lo);
            self.out.sop1(&op, t1, hi);
            self.out.sop2("s_add_u32", d, sgpr(t0), sgpr(t1));
            if live {
                self.out.sopc("s_cmp_lg_u32", sgpr(d), int(0));
            }
            return Ok(());
        }
        if name == "s_ff1_i32_b64" {
            let (lo, hi) = halves(op0.ok_or("an operand")?, &x)?;
            let d = dst_code(&dst)?;
            if d == NULL {
                return Err("a first bit into null");
            }
            let d = scalar(d, &x);
            self.save(live);
            self.out.sop1("s_ff1_i32_b32", t0, lo);
            self.out.sop1("s_ff1_i32_b32", t1, hi);
            // (-1 stays -1: no bit in either dword)
            self.out.sop2("s_or_b32", t1, sgpr(t1), int(32));
            self.out.sopc("s_cmp_lg_u32", lo, int(0));
            self.out.sop2("s_cselect_b32", d, sgpr(t0), sgpr(t1));
            self.restore(live);
            return Ok(());
        }
        // Anything else: the console's operation, EXEC renamed.
        let mut w = inst.words.clone();
        let rename = |w: u32, shift: u32, bits: u32| -> Result<u32, Why> {
            let mask = (1 << bits) - 1;
            let c = w >> shift & mask;
            let c2 = match c {
                251 | 252 | 254 if bits == 8 => return Err("vccz, execz or lds_direct as an operand"),
                0..=127 => u32::from(scalar(c as u8, &x)),
                _ => c,
            };
            Ok(w & !(mask << shift) | c2 << shift)
        };
        match inst.encoding {
            Encoding::Sop1 => {
                w[0] = rename(w[0], 16, 7)?;
                w[0] = rename(w[0], 0, 8)?;
            }
            Encoding::Sop2 => {
                w[0] = rename(w[0], 16, 7)?;
                w[0] = rename(w[0], 8, 8)?;
                w[0] = rename(w[0], 0, 8)?;
            }
            Encoding::Sopc => {
                w[0] = rename(w[0], 8, 8)?;
                w[0] = rename(w[0], 0, 8)?;
            }
            Encoding::Sopk => {
                w[0] = rename(w[0], 16, 7)?;
            }
            _ => return Err("an unexpected scalar encoding"),
        }
        // A 64-bit operation left whole on a mask reads it as a number: the
        // IR of a wave32 program reads each dword as a mask of its own, which
        // E's two dwords are.
        self.out.raw(&w);
        Ok(())
    }
}

/// Picks `count` scalar registers no instruction of the program names, an
/// even-aligned pair first.
fn spare_sgprs(list: &[Instruction]) -> Result<([u8; 2], [u8; 5]), Why> {
    let mut used = [false; 128];
    let mut mark = |op: &Operand| {
        if let Operand::Scalar { code, dwords } = *op
            && code < 128
        {
            for c in code..(code + dwords).min(128) {
                used[usize::from(c)] = true;
            }
        }
    };
    for inst in list {
        match inst.fields(true) {
            Fields::Sop { dst, src, .. } => {
                dst.iter().chain(src.iter()).for_each(&mut mark);
            }
            Fields::Smem { data, base, soffset, .. } => {
                data.iter().chain([&base, &soffset]).for_each(&mut mark);
            }
            Fields::Valu(v) => {
                v.dst.iter().chain(v.carry.iter()).chain(v.src.iter()).for_each(&mut mark);
            }
            Fields::Buffer { rsrc, soffset, .. } => [rsrc, soffset].iter().for_each(&mut mark),
            Fields::Image { rsrc, sampler, .. } => {
                std::iter::once(&rsrc).chain(sampler.iter()).for_each(&mut mark);
            }
            Fields::Flat { saddr, .. } => saddr.iter().for_each(&mut mark),
            _ => {}
        }
    }
    // the trap temporaries first, then the SGPRs from the top
    let order: Vec<u8> = (108..=123).chain((0..=105).rev()).collect();
    let mut pairs = [0u8; 2];
    for p in &mut pairs {
        let pair = order
            .iter()
            .copied()
            .find(|&c| c % 2 == 0 && c < 124 && !used[usize::from(c)] && !used[usize::from(c + 1)])
            .ok_or("no spare scalar pair")?;
        used[usize::from(pair)] = true;
        used[usize::from(pair + 1)] = true;
        *p = pair;
    }
    let mut rest = [0u8; 5];
    let mut k = 0;
    for &c in &order {
        if k == rest.len() {
            break;
        }
        if !used[usize::from(c)] {
            rest[k] = c;
            used[usize::from(c)] = true;
            k += 1;
        }
    }
    if k < rest.len() {
        return Err("no spare scalars");
    }
    Ok((pairs, rest))
}

/// What [`fold`] made of a program, for reports.
#[derive(Debug, Clone, Copy, Default)]
pub struct Folded {
    pub console_vgprs: u16,
    pub host_threads: u32,
}

/// `native` (a console wave64 compute program) as a wave32 program of the same
/// effects for a host of 32-lane waves (see the module). Fails, with the
/// console offset, on what the rewrite does not cover.
pub fn fold(native: &NativeProgram) -> Result<(NativeProgram, Folded), (usize, Why)> {
    let StageIo::Cs(cs) = &native.io else {
        return Err((0, "not a compute program"));
    };
    if native.stage != HwStage::Cs || !native.wave64 {
        return Err((0, "not a wave64 compute program"));
    }
    if crate::spill::is_spilled(native) {
        return Err((0, "a spilled user-data table"));
    }
    let code = native.patched_code();
    let list = gfx10::decode(&code).map_err(|_| (0, "code that does not decode"))?;
    let n = native.vgprs;
    if n > 255 || 2 * n + TEMP_VGPRS > crate::ir::MAX_VGPRS || n == 0 {
        return Err((0, "too many VGPRs for two lanes per host lane"));
    }
    let [tx, ty, tz] = cs.threads;
    let group = tx * ty * tz;
    if group == 0 {
        return Err((0, "an empty thread group"));
    }
    let ids = cs.thread_id_vgprs();
    // console thread ids from the flat index: x, y by bit fields
    let pow2 = |k: u32| k.is_power_of_two();
    let flat_x = ty * tz == 1;
    if !flat_x && !(pow2(tx) && (pow2(ty) || tz == 1)) {
        return Err((0, "a thread group whose sides are not powers of two"));
    }
    let host = group.div_ceil(64) * 32;

    // control flow: successors per instruction, block leaders
    let index: HashMap<usize, usize> = list.iter().enumerate().map(|(i, x)| (x.offset, i)).collect();
    let mut succs = Vec::with_capacity(list.len());
    let mut flows = Vec::with_capacity(list.len());
    let mut leaders: HashSet<usize> = HashSet::new();
    for inst in &list {
        let flow = gfx10::control(inst, code.len(), |at| list[..list.partition_point(|i| i.offset < at)].last())
            .map_err(|_| (inst.offset, "control flow that does not decode"))?;
        let next = || index.get(&(inst.offset + 4 * inst.words.len())).copied();
        let s: Vec<usize> = match flow {
            gfx10::Flow::Next => next().into_iter().collect(),
            gfx10::Flow::Stop => vec![],
            gfx10::Flow::Jump(t) => index.get(&t).copied().into_iter().collect(),
            gfx10::Flow::Branch(t) => index.get(&t).copied().into_iter().chain(next()).collect(),
        };
        if let gfx10::Flow::Jump(t) | gfx10::Flow::Branch(t) = flow {
            leaders.insert(t);
        }
        if flow != gfx10::Flow::Next {
            leaders.insert(inst.offset + 4 * inst.words.len());
        }
        succs.push(s);
        flows.push(flow);
    }
    let (live_in, live) = scc_live(&list, &succs, n);

    let ([e, jp], rest) = spare_sgprs(&list).map_err(|w| (0, w))?;
    let x = Spare {
        n: n as u8,
        e,
        save: rest[0],
        swap: rest[1],
        t: [rest[2], rest[3], rest[4]],
        jp,
    };
    let emit = |far: &HashSet<usize>| -> Result<(Vec<u32>, Vec<(usize, usize, usize)>, Vec<usize>, Vec<(usize, u16, u16)>), (usize, Why)> {
    let mut f = Fold {
        x,
        out: Asm::default(),
        run: Vec::new(),
        list: &list,
        getpc: Vec::new(),
        dirty: group % 64 != 0,
        e_written: false,
        far,
    };

    // Prologue: the console thread ids of both halves, and EXEC. The two flat ids are
    // VGPRs 2N and 2N + 1 (0 and 1 through a base of 2N).
    {
        let o = &mut f.out;
        let (nb, tb) = (u16::from(x.n), 2 * u16::from(x.n));
        let (va, vb) = (0u8, 1u8);
        o.based(tb, 0);
        o.vop1("v_mov_b32", vb, vgpr(0));
        o.based(tb, tb);
        o.vop3("v_lshrrev_b32", va, 0, &[int(5), vgpr(vb)]);
        o.based(tb, tb);
        o.vop3("v_and_b32", vb, 0, &[int(31), vgpr(vb)]);
        o.based(tb, tb);
        o.vop3("v_lshl_or_b32", va, 0, &[vgpr(va), int(6), vgpr(vb)]);
        o.based(tb, tb);
        o.vop3("v_or_b32", vb, 0, &[int(32), vgpr(va)]);
        for (flat, base) in [(va, 0u16), (vb, nb)] {
            if flat_x {
                o.based(base, tb);
                o.vop1("v_mov_b32", 0, vgpr(flat));
                continue;
            }
            let (lx, ly) = (tx.trailing_zeros() as i32, ty.trailing_zeros() as i32);
            if ids >= 2 {
                o.based(base, tb);
                if tz == 1 {
                    o.vop3("v_lshrrev_b32", 1, 0, &[int(lx), vgpr(flat)]);
                } else {
                    o.vop3("v_bfe_u32", 1, 0, &[vgpr(flat), int(lx), int(ly)]);
                }
            }
            if ids >= 3 {
                o.based(base, tb);
                o.vop3("v_lshrrev_b32", 2, 0, &[int(lx + ly), vgpr(flat)]);
            }
            o.based(base, tb);
            o.vop3("v_bfe_u32", 0, 0, &[vgpr(flat), int(0), int(lx)]);
        }
        if group % 64 == 0 {
            o.sop1("s_mov_b32", e, sgpr(EXEC_LO));
            o.sop1("s_mov_b32", e + 1, sgpr(EXEC_LO));
        } else {
            o.based(0, tb);
            o.vop3("v_cmp_gt_u32", e, 0, &[int(group as i32), vgpr(va)]);
            o.based(0, tb);
            o.vop3("v_cmp_gt_u32", e + 1, 0, &[int(group as i32), vgpr(vb)]);
        }
    }

    let mut at: HashMap<usize, usize> = HashMap::new();
    for (i, inst) in list.iter().enumerate() {
        if leaders.contains(&inst.offset) {
            f.flush();
        }
        at.insert(inst.offset, f.out.words.len());
        let name = inst.name().ok_or((inst.offset, "an unknown opcode"))?;
        let err = |w: Why| (inst.offset, w);
        let dropped = matches!(name, "s_nop" | "s_inst_prefetch" | "s_clause" | "s_setprio" | "s_sleep" | "v_nop")
            || name.starts_with("s_waitcnt");
        if dropped {
            continue;
        }
        match inst.encoding {
            Encoding::Vop1 | Encoding::Vop2 | Encoding::Vopc | Encoding::Vop3 | Encoding::Vop3p => {
                match name {
                    "v_readlane_b32" | "v_writelane_b32" | "v_readfirstlane_b32" => {
                        f.flush();
                        f.lanes(inst, name, live[i]).map_err(err)?;
                    }
                    "v_mbcnt_lo_u32_b32" | "v_mbcnt_hi_u32_b32" => {
                        let t = mbcnt(inst, name, &x).map_err(err)?;
                        f.push(t);
                    }
                    "v_pipeflush" | "v_clrexcp" => {}
                    _ => {
                        if name.starts_with("v_interp") || name.starts_with("v_movrel") || name == "v_swaprel_b32" {
                            return Err(err("an interpolation or a relative register move"));
                        }
                        let mut t = Twin::default();
                        t.a = valu_copy(inst, name, Half::A, &x, &mut t).map_err(err)?;
                        t.b = match valu_copy(inst, name, Half::B, &x, &mut t) {
                            Err(NEEDS_SWAP) => {
                                // a run of its own, VCC swapped around the upper half
                                t.vcc = true;
                                t.store = true;
                                valu_copy(inst, name, Half::BSwap, &x, &mut t).map_err(err)?
                            }
                            b => b.map_err(err)?,
                        };
                        f.push(t.ordered().map_err(err)?);
                    }
                }
            }
            Encoding::Ds | Encoding::Mubuf | Encoding::Mtbuf | Encoding::Mimg | Encoding::Flat | Encoding::Global
            | Encoding::Scratch => {
                let t = Twin {
                    a: memory_copy(inst, name, Half::A, &x).map_err(err)?,
                    b: memory_copy(inst, name, Half::B, &x).map_err(err)?,
                    store: writes_memory(inst, name),
                    ..Twin::default()
                };
                f.push(t);
            }
            Encoding::Vintrp | Encoding::Exp => return Err(err("an interpolation or export")),
            _ => {
                // A scalar instruction independent of the run not yet written goes ahead
                // of it, which keeps runs long (fewer EXEC switches, less code).
                if !f.independent(inst, name) {
                    f.flush();
                }
                f.settle(live_in[i]);
                f.scalar_inst(i, name, live[i], flows[i]).map_err(err)?;
                let writes_exec = crate::ir::machine_effects(inst, true, n)
                    .is_some_and(|(_, w)| w.contains(&Reg::S(EXEC_LO)) || w.contains(&Reg::S(EXEC_HI)));
                if writes_exec {
                    f.dirty = true;
                    f.e_written = true;
                }
            }
        }
    }
    f.flush();

    // branches; the console instructions whose branches do not reach
    let mut words = f.out.words;
    let mut short = Vec::new();
    for &(w, Target::Orig(t), origin) in &f.out.branches {
        let to = *at.get(&t).ok_or((t, "a branch to code the rewrite did not reach"))?;
        let delta = to as i64 - (w as i64 + 1);
        match i16::try_from(delta) {
            Ok(d) => words[w] = words[w] & 0xFFFF_0000 | u32::from(d as u16),
            Err(_) => short.push(origin),
        }
    }
    for &(w, Target::Orig(t)) in &f.out.far {
        let to = *at.get(&t).ok_or((t, "a branch to code the rewrite did not reach"))?;
        // from the address `s_getpc_b64` gives, the next instruction's
        let delta = 4 * to as i64 - (4 * w as i64 + 4);
        words[w + 2] = delta as u32;
        words[w + 3] = words[w + 3] & !0xFF00 | if delta < 0 { 193 } else { 128 } << 8;
    }
    Ok((words, f.getpc, short, f.out.bases))
    };
    let mut far = HashSet::new();
    let (mut words, getpc, bases) = loop {
        let (words, getpc, short, bases) = emit(&far)?;
        if short.is_empty() {
            break (words, getpc, bases);
        }
        if far.len() > list.len() {
            return Err((0, "branches that do not settle"));
        }
        far.extend(short);
    };
    // the console's code after the program: what `s_getpc_b64` addresses read
    if !getpc.is_empty() {
        while words.len() % 64 != 0 {
            words.push(0xBF9F_0000); // s_code_end
        }
        let base = 4 * words.len();
        for &(lit, offset, at) in &getpc {
            words[lit] = (base + offset).wrapping_sub(4 * at) as u32;
        }
        words.extend(code.chunks_exact(4).map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes"))));
    }
    // the VGPR bases of the upper halves' copies, last ([`vgpr_bases`])
    for &(w, d, s) in &bases {
        words.push(4 * w as u32);
        words.push(u32::from(d) | u32::from(s) << 16);
    }
    words.push(bases.len() as u32);
    words.push(BASES_MAGIC);
    let rsrc2 = cs.rsrc2 & !(3 << 11);
    let folded = NativeProgram {
        stage: HwStage::Cs,
        wave64: false,
        vgprs: 2 * n + TEMP_VGPRS,
        layout: native.layout.clone(),
        used: native.used.clone(),
        io: StageIo::Cs(ComputeIo { rsrc2, threads: [host, 1, 1] }),
        code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
    };
    Ok((folded, Folded { console_vgprs: n, host_threads: host }))
}
