# Wave64 programs on 32-lane hosts: two console lanes per host lane

Status: implemented 2026-11-27 (`crates/victory-shader/src/fold.rs`), on by
default (`VICTORY_WAVE_FOLDED=0` turns it off). See "Implementation" at the end.

## Why

The console's GPU runs most compute programs in waves of 64 lanes. NVIDIA
GPUs have 32-lane waves only (D3D12 `WaveSize(64)` is refused). The current
translator (decision 0003, `structure.rs` + `emit/lower.rs`) models a program
as one lane runs it: lane masks become per-lane booleans and wave-wide tests
become per-lane branches. A 64-lane program on a 32-lane host is then lowered
in one of these forms (`emit/mod.rs`):

- exact, when its cross-lane code needs no more than 32 lanes;
- "local waves" (APPROXIMATE): each 32-lane half acts as a wave of its own,
  so a ballot, a count or a first-lane read over 64 lanes becomes one over 32;
- refused ("no wave32 lowering for this wave64 program"): the program does not
  run at all.

Measured on the opening cutscene (RTX 5070 Ti, 2026-11-27), shadow programs:

| program | form |
|---|---|
| `CS_GenerateShadowMasks` (bc76c37f) | APPROXIMATE (blocky character shadows) |
| `CS_GenerateShadowMasks_HairOnly`, `_Raytraced` | APPROXIMATE |
| `CS_TraceShadowRays_Fullres`, `_ScreenSpaceOnlyFullRes` | APPROXIMATE |
| `CS_ShadowRenderTiledCascades*PPPC/CB`, `TiledMisc*PPPC` | APPROXIMATE |
| `CS_GenerateShadowMasks_SampleHairScreenSpace` (2889c213, 888af37a) | refused |

The reasons the exact form fails (`VICTORY_WAVE_WHY=1`): LDS shared by a
group of more than 32 lanes, an LDS read and write in one lane-branch region,
a lane mask used as data, `v_mbcnt`, `v_readlane`, a count or sum over the
wave used as data, the first lane's number used as data.

## Idea

Native code already is in the form a 32-lane host can run exactly: every
branch is scalar (`s_cbranch_*` on SCC, VCC or EXEC being zero), so control
flow is uniform across the wave; divergence is EXEC, a 64-bit mask. Keep it:

- Host lane `t` of a 32-lane host wave runs console lanes `t` and `t + 32`.
  Every VGPR value is a pair `(a, b)`; SGPRs, SCC, M0 are uniform scalars.
- EXEC, VCC and every lane mask stay 64-bit values held as two 32-bit words,
  uniform in the host wave (each word is a host-wave ballot).
- A vector instruction computes both lanes; lane `a` keeps its old value where
  EXEC bit `t` is clear, lane `b` where bit `t + 32` is clear (the IR already
  makes the old value an operand of every VGPR write).
- Branches are the native scalar ones, uniform on the host: the CFG keeps the
  native shape (it must be reducible, as now); no per-lane structurisation.

Cross-lane operations become exact:

| console | host (lane t, pair a/b) |
|---|---|
| `v_cmp` into a mask | `lo = WaveActiveBallot(cond_a).x`, `hi = WaveActiveBallot(cond_b).x` (with EXEC applied) |
| `v_readlane v, k` | `k < 32 ? WaveReadLaneAt(v_a, k) : WaveReadLaneAt(v_b, k - 32)` |
| `v_readfirstlane` | first set bit of EXEC, then as above |
| `v_mbcnt_lo/hi` | `countbits(mask & ((1 << t) - 1))` for a; plus `countbits(lo)` for b |
| `s_bcnt1`, `s_ff1`, `s_and_saveexec`... | scalar arithmetic on the two words |
| DPP / permlane within 32 | per half, as now; across halves: swap a/b |
| `ds_*` (LDS) | unchanged: addresses per console lane; a group of 64 console lanes is one 32-lane host wave, so `s_barrier` stays a group barrier |

Thread ids: console lane `t` of host thread `t` has
`id = group_base + wave * 64 + t` and its pair `+ 32`. The dispatch has half
the threads per group of the console's (`numthreads` halved in x when the
group is a multiple of 64, else the shape is remapped).

## Cost

Two console lanes per host lane: about twice the ALU and register use of an
exact 64-lane run, one host wave instead of two. Memory traffic is the same.
For the programs above (a few ms each on the console) this is affordable; the
APPROXIMATE forms are cheaper but wrong.

## Plan

1. A new backend `emit/folded.rs` beside `lower.rs`, used only for compute
   programs that `emit/mod.rs` would otherwise lower APPROXIMATE or refuse
   (`VICTORY_WAVE_FOLDED=1` first; then by default for those).
2. Reuse the per-instruction value semantics of `lower.rs` (VALU/SALU math,
   memory, images) by calling them once per lane with that lane's operands;
   replace its structurisation and mask handling.
3. GPU tests as `emit/wave64_tests.rs` does: run the folded DXIL and compare
   with `bvh.rs`-style references for ballot, readlane, mbcnt, LDS exchange,
   loops with divergent exits.
4. Then the shadow programs above; compare with the console's picture of the
   opening cutscene (stream reference in the session notes).

## Implementation (2026-11-27)

Of the two ways considered (a rewrite before the IR, or a second lowering beside
`lower.rs`), the rewrite: `fold.rs` turns the console's wave64 machine code into
a wave32 program, which goes through `spill::build`, `structure`,
`resource::track`, `io::raise` and `lower` as any wave32 program does
(`emit/mod.rs` `folded`, tried first for a stuck wave64 compute program; the
shader cache keys on the switch).

- VGPR v of console lane t + 32 is v + N (N: the program's VGPR count); two
  temporaries follow. Machine words hold VGPRs 0-255, so the upper copies keep
  the console's numbers and name their twins through per-instruction VGPR
  bases (`gfx10::Instruction::vgpr_base`, a table at the end of the folded
  code); the IR names VGPRs up to 512. `v_add_f64` and `v_mul_f64` are lowered
  (the volumetrics programs' wave sums of doubles).
- The console's EXEC is a spare SGPR pair E (trap temporaries first). A run of
  vector instructions is written twice: `s_mov exec_lo, E.lo`, the copies on
  the low registers; `s_mov exec_lo, E.hi`, the copies on the twins. A run ends
  before an instruction whose copies would reorder what the console orders
  (scalar registers one copy writes and the other reads, memory writes, EXEC
  writes). Scalar instructions independent of the pending run go ahead of it.
- Lane-mask operands: the low copy names the pair's low dword, the high copy
  the high dword. An implicit VCC (VOPC destination, VOP2 carry or selector)
  becomes the VOP3 form naming `vcc_hi` in the high copy; DPP and SDWA forms
  (and `v_div_fmas`) swap VCC's dwords around a run of their own.
- Bitwise 64-bit scalar operations are split into dwords (SCC rebuilt where it
  is live), so that the wave32 IR sees each dword as the mask it is;
  `*_saveexec_b64` / `*_wrexec_b64`, `s_bcnt1_i32_b64`, `s_ff1_i32_b64` are
  spelled out on the dwords.
- `s_cbranch_execz/execnz/vccz/vccnz` test both dwords (`s_or_b32 exec_lo`, or
  two branches where SCC is live).
- Between runs EXEC is put back to E.lo | E.hi where SCC is free, and E is ANDed
  with it after scalar code wrote E: semantically nothing (scalar code never
  reads EXEC), but structurisation then sees every mask as held by lanes that
  run where it is written (otherwise "a lane mask holding lanes elsewhere read
  as data").
- `v_readlane`/`v_writelane` (constant or computed lane), `v_readfirstlane`,
  `v_mbcnt_lo/hi` as in the table above. Not covered (the program is left to
  the other forms): `ds_permute`/`ds_bpermute`, `ds_append/consume`, GDS,
  buffer loads into LDS, scratch, `v_movrel*`, calls and indirect jumps.
- Thread ids: the host group is one-dimensional with
  ceil(threads / 64) * 32 threads; the prologue computes the console ids of both
  halves into v0..v2 and their twins (sides that are powers of two). A partial
  last console wave gets E from a compare of the flat id.
- `s_getpc_b64` addresses keep reading the console's code (appended after the
  rewritten program); branches that no longer reach become the compiler's far
  jump (`s_getpc`/`s_add`/`s_setpc`, which the decoder follows).
- A program whose per-lane conditions grow too large for structurisation
  ("lane conditions too large") takes its EXEC branches wave-wide
  (`structure_wide`), which on one host wave per console wave is exact.
- A program with LDS accesses or group barriers takes every branch on a lane
  mask wave-wide (`emit/mod.rs` `wave_wide_branches`). On the console those
  branches are the wave's: all 64 lanes write LDS before any reads it, and the
  whole group reaches each barrier. Taken per lane, NVIDIA may run a wave's
  divergent paths at different times (LDS exchanged between them races) and a
  barrier in a per-lane region keeps its fence only. Without this the opening
  cutscene's lights went dark and parts of a scene were missing; widening only
  the branches around barriers was not enough.
- `VICTORY_WAVE_FOLDED_ONLY=<text>,...` (debugging) folds only containers
  holding one of the texts (program names such as `CS_ShadowRender`).

In game (opening cutscene, RTX 5070 Ti, Series S profile, 2026-11-27): the
staircase shadow edges on characters are gone; the card's busy share in the
interview scenes (both at the 30 fps cap) was 54.1 % folded against 54.9 %
without (18.0 against 18.3 ms per frame).

Thread ids in groups of several host waves (`VICTORY_THREAD_TICKET`, on by
default; from VIctory-NVIDIA 854f57f): NVIDIA fills 2-D groups from 16 x 2
tiles, so a wave's first flat id rounded down is not its base; programs with
console lanes in such groups take their console threads from an LDS counter
(`lower.rs` `wave_base`).

Tests: `emit/folded_tests.rs` (a barrier inside a branch on EXEC, a 32 x 2
wave32 group's thread ids, ballots and mask arithmetic, nested
`s_and_saveexec` branches, lane reads/writes/counts, an LDS exchange across a
group barrier, loops with divergent exits, implicit VCC in VOP2/VOP3/DPP form,
2D groups and a partial group), run on an RTX 5070 Ti, bit for bit against the
console's semantics.

Debugging: `VICTORY_WAVE_WHY=1` prints `WAVE64-FOLD` / `WAVE64-RETRY folded`
lines; with `VICTORY_FOLD_DUMP=<folder>` the folded code is written there as
text.

## Fixes from the beard (2026-11-28)

The boat man's beard and the interviewer's curly hair came out in rectangular patches with
folding on, whole with it off. Leaving `CS_HairTileClassify` (`bfad8c6743ac5977`) out of
folding (`VICTORY_WAVE_FOLDED_SKIP=CS_HairTileClassify`) made the beard whole: the folded form
of that program classified the hair tiles wrongly. Two faults, both general:

- **A copy writing what the other copy reads.** `v_cmp_eq_i32 s[0:1], s0, v0` (the pick of the
  first lane) and the SDWA `v_cmp_ne_u32 s[0:1], v1, s0`: the copy for lanes 0..31 wrote s0
  before the copy for lanes 32..63 read it. Such a twin is now a run of its own with its upper
  copy first (`Twin::upper_first`); one whose copies each write what the other reads is not
  folded.
- **Lanes that come back.** The program takes lanes out with `v_cmpx` and `s_cbranch_execz` to the
  end, then opens the whole wave again (`s_or_saveexec_b64 s[0:1], -1`) for a wave OR that reads
  lane 0 (`v_readlane_b32 s4, v2, 0`). Taken per lane, that branch ends the host lanes it takes;
  lane 0 computed nothing and the OR read 0, for every tile whose lane 0 had no hair. A folded
  program whose console code sets EXEC to every lane (`widens_exec`) takes its EXEC branches
  wave-wide: exact, as one host wave is one console wave. 91 of the title's folded programs.

Tests: `a_compare_reading_the_sgpr_it_writes_reads_the_consoles_value`,
`a_wave_or_after_lanes_left_takes_only_the_lanes_that_stayed`, and
`the_hair_tile_classifier_ors_each_half_tile_and_picks_the_first_lane` (the program's own code,
its memory accesses swapped for values made from the thread's place, through the translation's
own folding). In game (HE2): the beard whole with everything folded, no trails on the arm.
Title: 175 programs folded (173 before), the same 25,781 translated.

