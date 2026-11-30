//! A console wave64 compute program on a host of 32-lane waves: a wave reduction inside a
//! per-lane branch, with that branch taken wave-wide ([`crate::structure::structure_wide`])
//! so that the two host waves can exchange their halves inside it. Lowered, validated by
//! `dxil.dll` when present, and run on the host GPU when it takes waves of 32.

use std::collections::HashSet;

use super::host::{Dispatch, Host, Root, View};
use super::{HostShader, lower, validator};
use crate::native::{
    ComputeIo, HwStage, NativeProgram, ResourceType, RootParam, RootType, StageIo, UsedResource,
};
use crate::{ShaderError, io, ir, resource, structure};

const S_ENDPGM: u32 = 0xBF81_0000;

/// 64 threads in one console wave. Each thread t holds the bit `1 << (t >> 1)`; the threads
/// below s0 (a root constant) OR theirs over the wave inside `if (t < s0) { ... }` and store
/// the result to dword 0 of the raw UAV.
/// `skip`: the branch past the body when no thread is below s0: `s_cbranch_execz`, or
/// `s_cbranch_scc0` on the SCC `s_and_saveexec` sets ("some lane is left").
fn program(skip: u32) -> NativeProgram {
    let mut words = vec![
        0x7E0A_0281, // v_mov_b32 v5, 1
        0x2C0C_0081, // v_lshrrev_b32 v6, 1, v0
        0x340E_0B06, // v_lshlrev_b32 v7, v6, v5
        0x7D88_0000, // v_cmp_gt_u32 vcc, s0, v0
        0xBE8C_246A, // s_and_saveexec_b64 s[12:13], vcc
        skip | 23,   // the branch to the restore of EXEC
    ];
    words.extend_from_slice(&super::wave::WAVE_OR_V7_TO_S7);
    words.extend_from_slice(&[
        0x7E00_0207, // v_mov_b32 v0, s7
        0x38 << 26 | 0x1C << 18,
        0x80 << 24 | 2 << 16, // buffer_store_dword v0, off, s[8:11], 0
        0xBEFE_040C, // s_mov_b64 exec, s[12:13]
    ]);
    native(&words)
}

/// A wave64 compute program of 64 threads (one console wave; the thread index in v0) with 4
/// root constants in s0..s3 and a raw UAV's descriptor in s[8:11], then `body`.
fn native(body: &[u32]) -> NativeProgram {
    native_of(body, true, 64)
}

/// The same for a console of 32-lane waves when `wave64` is not set, with `threads` threads.
fn native_of(body: &[u32], wave64: bool, threads: u32) -> NativeProgram {
    let mut words = vec![
        0xBE85_0380, // s_mov_b32 s5, 0
        0x3D << 26 | 0x02 << 18 | 8 << 6 | 2,
        125 << 25, // s_load_dwordx4 s[8:11], s[4:5], 0
    ];
    words.extend_from_slice(body);
    words.push(S_ENDPGM);
    NativeProgram {
        stage: HwStage::Cs,
        wave64,
        vgprs: 16,
        layout: vec![
            RootParam {
                root: RootType::Constants,
                table_offset_dwords: 0,
                sgprs: 4,
                base_register: 0,
                user_data: 0,
                slot: 0,
            },
            RootParam {
                root: RootType::Table,
                table_offset_dwords: 0,
                sgprs: 1,
                base_register: 0,
                user_data: 4,
                slot: 1,
            },
        ],
        used: vec![UsedResource {
            kind: ResourceType::Uav,
            root: RootType::Table,
            table_offset_dwords: 0,
            lower_bound: 0,
            stride: 0,
            dwords: 4,
            user_data: 4,
            slot: 1,
        }],
        io: StageIo::Cs(ComputeIo {
            rsrc2: 5 << 1, // 5 user SGPRs: s0..s4
            threads: [threads, 1, 1],
        }),
        code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
    }
}

/// `program()` for a host of 32-lane waves, with the branches closing `wide` taken wave-wide.
fn lowered(native: &NativeProgram, p: &ir::Program, wide: &HashSet<usize>) -> Result<HostShader, ShaderError> {
    lowered_on(native, p, wide, 32)
}

/// [`lowered`] for a host whose waves have at most `host_wave` lanes.
fn lowered_on(
    native: &NativeProgram,
    p: &ir::Program,
    wide: &HashSet<usize>,
    host_wave: u32,
) -> Result<HostShader, ShaderError> {
    lowered_counted(native, p, wide, host_wave, false)
}

fn lowered_counted(
    native: &NativeProgram,
    p: &ir::Program,
    wide: &HashSet<usize>,
    host_wave: u32,
    counted: bool,
) -> Result<HostShader, ShaderError> {
    let st = structure::structure_wide(p, wide).expect("structure");
    let res = resource::track(p, &native.layout, native.stage, Some(&st)).expect("resource::track");
    let io = io::raise(p, native).expect("io::raise");
    let was = lower::TEST_HOST_WAVE.replace(Some(host_wave));
    let lowered = lower::lower_counted(&lower::Parts {
        native,
        p,
        st: &st,
        io: &io,
        res: &res,
        inputs: Vec::new(),
        outputs: Vec::new(),
        prims: Vec::new(),
        mesh_stride: 0,
    }, counted);
    lower::TEST_HOST_WAVE.set(was);
    let lowered = lowered?;
    Ok(HostShader {
        ray_queries: Default::default(),
        stage: HwStage::Cs,
        dxil: lowered.dxil,
        user_data: lowered.user_data,
        samplers: lowered.samplers,
        static_samplers: Vec::new(),
        root_cbvs: lowered.root_cbvs,
        root_srvs: lowered.root_srvs,
        root_uavs: lowered.root_uavs,
        root_indexed_views: res.root_indexed_views,
    })
}

#[test]
fn backward_permute_wraps_within_its_half_and_zeros_inactive_sources() {
    use windows::Win32::Graphics::Direct3D12::{
        D3D12_FEATURE_D3D12_OPTIONS1, D3D12_FEATURE_DATA_D3D12_OPTIONS1,
    };

    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let host = Host::new(false).ok();
    let mut waves = D3D12_FEATURE_DATA_D3D12_OPTIONS1::default();
    if let Some(host) = &host {
        // SAFETY: the feature, output type and size agree.
        unsafe {
            host.device
                .CheckFeatureSupport(
                    D3D12_FEATURE_D3D12_OPTIONS1,
                    (&raw mut waves).cast(),
                    size_of_val(&waves) as u32,
                )
                .unwrap();
        }
    }
    for threads in [64, 128] {
        let code = [
            0x3402_0082, // v_lshlrev_b32 v1, 2, v0
            0x3A04_00A0, // v_xor_b32 v2, 32, v0
            0x3404_0482, // v_lshlrev_b32 v2, 2, v2
            0x7E06_0280, // v_mov_b32 v3, 0
            0x4A08_008D, // v_add_nc_u32 v4, 13, v0
            0x7D82_0000, // v_cmp_lt_u32 vcc, s0, v0
            0xBE8C_246A, // s_and_saveexec_b64 s[12:13], vcc
            0xDACC_0004,
            0x0300_0402, // ds_bpermute_b32 v3, v2, v4 offset:4
            0xBEFE_040C, // s_mov_b64 exec, s[12:13]
            0xE070_1000,
            0x8002_0301, // buffer_store_dword v3, v1, s[8:11], 0
        ];
        let native = native_of(&code, true, threads);
        let p = ir::build(&native.code, native.wave64, native.vgprs).unwrap();
        for width in [32, 64] {
            let shader = lowered_on(&native, &p, &HashSet::new(), width).expect("permute translation");
            if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
                v.validate(&mut shader.dxil.clone()).expect("permute DXIL");
            }
            let Some(host) = &host else { continue };
            if !waves.WaveOps.as_bool()
                || !(waves.WaveLaneCountMin..=waves.WaveLaneCountMax).contains(&width)
            {
                continue;
            }
            let (root, pso) = host.compute_pipeline(&shader).expect("permute pipeline");
            for threshold in [0, 10, 31, 32, 53, 63, 101] {
                let mut words = vec![0; shader.user_data_dwords() as usize];
                words[0] = threshold;
                let actual = host
                    .dispatch(&root, &pso, &Dispatch {
                        roots: vec![(0, Root::Constants(words))],
                        views: &[View::RawUav(threads)],
                        samplers: &[],
                        groups: [1, 1, 1],
                    })
                    .unwrap();
                let expected: Vec<_> = (0..threads)
                    .map(|lane| {
                        let source = (lane & !31) | ((lane + 1) & 31);
                        if lane > threshold && source > threshold {
                            source + 13
                        } else {
                            0
                        }
                    })
                    .collect();
                assert_eq!(
                    actual[0], expected,
                    "threshold {threshold}, {threads} threads, wave {width}"
                );
            }
            eprintln!("permute GPU readback passed for {threads} threads at width {width}");
        }
    }
}

#[test]
fn a_sum_of_halves_over_the_wave_is_the_consoles_tree_bit_for_bit() {
    // thread t holds the 16-bit float with bits 0x3C00 + 37 t (1.0 and up, with odd
    // mantissas, so that additions round); all of them store the wave's sum
    let mut words = vec![
        0x340C_0085, // v_lshlrev_b32 v6, 5, v0
        0x340E_0082, // v_lshlrev_b32 v7, 2, v0
        0x4A0E_0F06, // v_add_nc_u32 v7, v6, v7
        0x4A0E_0F00, // v_add_nc_u32 v7, v0, v7
        0x4A0E_0EFF,
        0x0000_3C00, // v_add_nc_u32 v7, 0x3c00, v7
    ];
    // (the wave OR's words with v_add_f16 for v_or_b32: opcode 50 for 28)
    words.extend(super::wave::WAVE_OR_V7_TO_S7.iter().map(|&w| if w >> 25 == 28 { w & 0x01FF_FFFF | 50 << 25 } else { w }));
    words.extend_from_slice(&[
        0x7E00_0207, // v_mov_b32 v0, s7
        0x38 << 26 | 0x1C << 18,
        0x80 << 24 | 2 << 16, // buffer_store_dword v0, off, s[8:11], 0
    ]);
    let native = native(&words);
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    assert_eq!(p.blocks.iter().flat_map(|b| &b.insts).filter(|i| i.name() == "v_add_f16").count(), 6);
    let shader = lowered(&native, &p, &HashSet::new()).expect("lower");
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        let mut copy = shader.dxil.clone();
        v.validate(&mut copy).expect("DXIL validation failed");
    }
    // the console's sum: lanes 2k and 2k+1, then pairs, ... each addition rounded to 16 bits
    // (to nearest, ties to even); values here are normal numbers
    let wide = |h: u16| f32::from_bits((u32::from(h >> 10) + 112) << 23 | u32::from(h & 0x3FF) << 13);
    let narrow = |f: f32| {
        let b = f.to_bits();
        let h = ((b >> 23) - 112) << 10 | (b >> 13 & 0x3FF);
        let rest = b & 0x1FFF;
        (h + u32::from(rest > 0x1000 || rest == 0x1000 && h & 1 == 1)) as u16
    };
    let add = |a: u16, b: u16| narrow(wide(a) + wide(b));
    let terms: Vec<u16> = (0..64u16).map(|t| 0x3C00 + 37 * t).collect();
    let mut tree = terms.clone();
    while tree.len() > 1 {
        tree = tree.chunks(2).map(|c| add(c[0], c[1])).collect();
    }
    let in_a_row = terms.iter().copied().reduce(add).unwrap();
    assert_ne!(tree[0], in_a_row, "these terms tell the tree from another order");
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(host) = Host::new(false) else {
        eprintln!("no SM 6.6 hardware device; not run");
        return;
    };
    let (root, pso) = match host.compute_pipeline(&shader) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("the hardware device does not take this program (waves of 32?): {e}; not run");
            return;
        }
    };
    let ud = vec![0u32; shader.user_data_dwords().max(1) as usize];
    let out = host
        .dispatch(
            &root,
            &pso,
            &Dispatch {
                roots: vec![(0, Root::Constants(ud))],
                views: &[View::RawUav(1)],
                samplers: &[],
                groups: [1, 1, 1],
            },
        )
        .unwrap_or_else(|e| panic!("dispatch failed: {e}"));
    // (the high half is lane 0's term's: zero)
    assert_eq!(out[0][0], u32::from(tree[0]), "tree {:#x}, in a row {in_a_row:#x}", tree[0]);
    eprintln!("ran on the hardware device: the sum {:#x} of the console's tree", tree[0]);
}

#[test]
fn a_later_half_wave_exchange_preserves_an_earlier_unread_result() {
    let mut words = vec![
        0xD760_000E, 0x0001_0B00, // v_readlane_b32 s14, v0, 5
        0xD760_000F, 0x0001_5100, // v_readlane_b32 s15, v0, 40
        0x7E0E_0300,              // v_mov_b32 v7, v0
    ];
    words.extend_from_slice(&super::wave::WAVE_OR_V7_TO_S7);
    words.extend([
        0x7E04_020E, 0x7E06_020F, 0x7E08_0207, // s14, s15 and s7 to v2..v4
        0x341E_0084,                          // v_lshlrev_b32 v15, 4, v0
    ]);
    for (i, reg) in [2, 3, 4, 0].into_iter().enumerate() {
        // Store each result at this lane's 16-byte output record.
        words.extend([0xE070_1000 | (4 * i as u32), 0x8002_000F | (reg << 8)]);
    }
    let native = native(&words);
    let p = ir::build(&native.code, true, native.vgprs).unwrap();
    let shader = lowered(&native, &p, &HashSet::new()).unwrap();
    let Some(text) = super::tests::dump_dxil(&shader.dxil) else {
        eprintln!("no DXC disassembler");
        return;
    };
    // This group contains one logical wave and the guest declares no LDS. Each
    // broadcast uses word zero; the reduction writes the two partial results
    // to words zero and one. Take the arrays from the actual DXIL pointers.
    let mut arrays = std::collections::HashMap::new();
    let mut writes = Vec::new();
    let mut reads = Vec::new();
    for line in text.lines().map(str::trim) {
        let Some((op, pointer)) = line.split_once("addrspace(3)* ") else { continue };
        let pointer = pointer.split(',').next().unwrap();
        if let Some((result, _)) = op.split_once(" = getelementptr ") {
            arrays.insert(result, pointer);
        } else if op.starts_with("store i32 %") {
            writes.push(arrays[pointer]);
        } else if op.contains(" = load i32, ") {
            reads.push(arrays[pointer]);
        }
    }
    let [first, second, reduction] = writes[..] else { panic!("exchange stores: {writes:?}") };
    let [a, b, lo, hi] = reads[..] else { panic!("exchange loads: {reads:?}") };
    // Fault injection: issue all three sites' writes before reading any site.
    let mut lds = std::collections::HashMap::new();
    for (location, value) in [((first, 0), 5), ((second, 0), 40), ((reduction, 0), 31), ((reduction, 1), 63)] {
        lds.insert(location, value);
    }
    assert_eq!([lds[&(a, 0)], lds[&(b, 0)], lds[&(lo, 0)], lds[&(hi, 1)]], [5, 40, 31, 63]);
}

/// "Some lane is left" of a mask operation as a number: an upscaler's programs wait for
/// other groups in a loop that ends when every lane saw its flag, or after enough rounds:
/// both tests become -1 or 0 and SCC of `timeout | ~waiting` ends it.
#[test]
fn some_lane_of_a_mask_is_a_number_the_whole_wave_agrees_on() {
    let native = native(&[
        0xD765_0001,
        0x0001_00C1, // v_mbcnt_lo_u32_b32 v1, -1, 0
        0xD766_0001,
        0x0002_02C1, // v_mbcnt_hi_u32_b32 v1, -1, v1
        0x7D84_0200, // v_cmp_eq_u32 vcc, s0, v1
        0x8792_7E6A, // s_and_b64 s[18:19], vcc, exec
        0x8592_80C1, // s_cselect_b64 s[18:19], -1, 0
        0xBF09_8501, // s_cmp_ge_u32 s1, 5
        0x8594_80C1, // s_cselect_b64 s[20:21], -1, 0
        0x8B92_1214, // s_orn2_b64 s[18:19], s[20:21], s[18:19]
        0x8506_8081, // s_cselect_b32 s6, 1, 0
        0x7E04_0206, // v_mov_b32 v2, s6
        0xE070_0000,
        0x8002_0200, // buffer_store_dword v2, off, s[8:11], 0
    ]);
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let shader = on_64_lanes(&native, &p);
    // (lane s0 waits, if there is one; s1 rounds)
    for (wait, rounds, done) in [(0, 0, 0), (37, 4, 0), (63, 4, 0), (64, 0, 1), (37, 5, 1), (64, 9, 1)] {
        let Some(out) = dispatched(&shader, &[wait, rounds]) else {
            return;
        };
        assert_eq!(out, done, "lane {wait} after {rounds} rounds");
    }
}

/// `native` for a host of 64-lane waves.
fn on_64_lanes(native: &NativeProgram, p: &ir::Program) -> HostShader {
    let st = structure::structure(p).expect("structure");
    let res = resource::track(p, &native.layout, native.stage, Some(&st)).expect("resource::track");
    let io = io::raise(p, native).expect("io::raise");
    let was = lower::TEST_HOST_WAVE.replace(Some(64));
    let lowered = lower::lower(&lower::Parts {
        native,
        p,
        st: &st,
        io: &io,
        res: &res,
        inputs: Vec::new(),
        outputs: Vec::new(),
        prims: Vec::new(),
        mesh_stride: 0,
    });
    lower::TEST_HOST_WAVE.set(was);
    let lowered = lowered.expect("lower");
    assert_eq!(lowered.wave_size, Some(64));
    let shader = HostShader {
        ray_queries: Default::default(),
        stage: HwStage::Cs,
        dxil: lowered.dxil,
        user_data: lowered.user_data,
        samplers: lowered.samplers,
        static_samplers: Vec::new(),
        root_cbvs: lowered.root_cbvs,
        root_srvs: lowered.root_srvs,
        root_uavs: lowered.root_uavs,
        root_indexed_views: res.root_indexed_views,
    };
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        let mut copy = shader.dxil.clone();
        v.validate(&mut copy).expect("DXIL validation failed");
    }
    shader
}

/// Dword 0 of the UAV after `shader` ran with root constants `constants`; none without a
/// device that takes it.
fn dispatched(shader: &HostShader, constants: &[u32]) -> Option<u32> {
    dispatched_words(shader, constants, 1).map(|words| words[0])
}

/// The first `dwords` dwords of the UAV after `shader` ran with root constants `constants`;
/// none without a device that takes it.
fn dispatched_words(shader: &HostShader, constants: &[u32], dwords: u32) -> Option<Vec<u32>> {
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(host) = Host::new(false) else {
        eprintln!("no SM 6.6 hardware device; not run");
        return None;
    };
    let (root, pso) = match host.compute_pipeline(shader) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("the hardware device does not take this program (waves of 64?): {e}; not run");
            return None;
        }
    };
    let mut ud = vec![0u32; shader.user_data_dwords().max(1) as usize];
    for u in &shader.user_data {
        if u.root == RootType::Constants {
            ud[u.index as usize] = constants.get(u.dword as usize).copied().unwrap_or(0);
        }
    }
    let out = host
        .dispatch(
            &root,
            &pso,
            &Dispatch {
                roots: vec![(0, Root::Constants(ud))],
                views: &[View::RawUav(dwords)],
                samplers: &[],
                groups: [1, 1, 1],
            },
        )
        .unwrap_or_else(|e| panic!("dispatch failed: {e}"));
    Some(out[0][..dwords as usize].to_vec())
}

/// The same sum inside `if (t >= s0) { ... }` on a host of 64-lane waves: the lanes below s0
/// are elsewhere, and count as +0 in the console's tree.
#[test]
fn a_sum_of_halves_where_not_every_lane_runs_on_a_wave_of_64() {
    let mut words = vec![
        0x340C_0085, // v_lshlrev_b32 v6, 5, v0
        0x340E_0082, // v_lshlrev_b32 v7, 2, v0
        0x4A0E_0F06, // v_add_nc_u32 v7, v6, v7
        0x4A0E_0F00, // v_add_nc_u32 v7, v0, v7
        0x4A0E_0EFF,
        0x0000_3C00, // v_add_nc_u32 v7, 0x3c00, v7
        0x7D86_0000, // v_cmp_le_u32 vcc, s0, v0
        0xBE8C_246A, // s_and_saveexec_b64 s[12:13], vcc
        0xBF88_0000 | 23, // s_cbranch_execz to the restore of EXEC
    ];
    words.extend(super::wave::WAVE_OR_V7_TO_S7.iter().map(|&w| if w >> 25 == 28 { w & 0x01FF_FFFF | 50 << 25 } else { w }));
    words.extend_from_slice(&[
        0x7E00_0207, // v_mov_b32 v0, s7
        0x38 << 26 | 0x1C << 18,
        0x80 << 24 | 2 << 16, // buffer_store_dword v0, off, s[8:11], 0
        0xBEFE_040C, // s_mov_b64 exec, s[12:13]
    ]);
    let native = native(&words);
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let shader = on_64_lanes(&native, &p);
    let wide = |h: u16| match h {
        0 => 0.0,
        h => f32::from_bits((u32::from(h >> 10) + 112) << 23 | u32::from(h & 0x3FF) << 13),
    };
    let narrow = |f: f32| {
        if f == 0.0 {
            return 0;
        }
        let b = f.to_bits();
        let h = ((b >> 23) - 112) << 10 | (b >> 13 & 0x3FF);
        let rest = b & 0x1FFF;
        (h + u32::from(rest > 0x1000 || rest == 0x1000 && h & 1 == 1)) as u16
    };
    for from in [0u32, 1, 5, 31, 32, 37, 63] {
        let mut tree: Vec<u16> = (0..64u16).map(|t| if u32::from(t) < from { 0 } else { 0x3C00 + 37 * t }).collect();
        while tree.len() > 1 {
            tree = tree.chunks(2).map(|c| narrow(wide(c[0]) + wide(c[1]))).collect();
        }
        let Some(out) = dispatched(&shader, &[from]) else {
            return;
        };
        assert_eq!(out, u32::from(tree[0]), "lanes from {from}");
    }
}

/// The console's 16-bit wave sum where the lanes at or past s0 have left the program (a
/// thread past the end of the data): on the console they add +0, and after each step of the
/// tree they hold their run's partial sum all the same. On a host of 64-lane waves (AMD) the
/// lanes that are here read each partner run's sum from a lane of it that is here.
#[test]
fn a_sum_of_halves_where_lanes_have_left_is_the_consoles_tree_bit_for_bit() {
    let mut words = vec![
        0x7DA8_0000, // v_cmpx_gt_u32 exec, s0, v0: the lanes below s0 stay
        0, // s_cbranch_execz to the end (filled in below)
        0x340C_0085, // v_lshlrev_b32 v6, 5, v0
        0x340E_0082, // v_lshlrev_b32 v7, 2, v0
        0x4A0E_0F06, // v_add_nc_u32 v7, v6, v7
        0x4A0E_0F00, // v_add_nc_u32 v7, v0, v7
        0x4A0E_0EFF,
        0x0000_3C00, // v_add_nc_u32 v7, 0x3c00, v7
    ];
    words.extend(super::wave::WAVE_OR_V7_TO_S7.iter().map(|&w| if w >> 25 == 28 { w & 0x01FF_FFFF | 50 << 25 } else { w }));
    words.extend_from_slice(&[
        0x7E00_0207, // v_mov_b32 v0, s7
        0x38 << 26 | 0x1C << 18,
        0x80 << 24 | 2 << 16, // buffer_store_dword v0, off, s[8:11], 0
    ]);
    // past every word after it, to the program's end
    words[1] = 0xBF88_0000 | (words.len() as u32 - 2);
    let native = native(&words);
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let shader = lowered_on(&native, &p, &HashSet::new(), 64).expect("lower");
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        let mut copy = shader.dxil.clone();
        v.validate(&mut copy).expect("DXIL validation failed");
    }
    let wide = |h: u16| {
        if h == 0 {
            0.0
        } else {
            f32::from_bits((u32::from(h >> 10) + 112) << 23 | u32::from(h & 0x3FF) << 13)
        }
    };
    let narrow = |f: f32| {
        if f == 0.0 {
            return 0;
        }
        let b = f.to_bits();
        let h = ((b >> 23) - 112) << 10 | (b >> 13 & 0x3FF);
        let rest = b & 0x1FFF;
        (h + u32::from(rest > 0x1000 || rest == 0x1000 && h & 1 == 1)) as u16
    };
    let add = |a: u16, b: u16| narrow(wide(a) + wide(b));
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mut ran = false;
    for stay in [64u32, 63, 40, 33, 32, 17, 5, 1] {
        let terms: Vec<u16> = (0..64u32)
            .map(|t| if t < stay { (0x3C00 + 37 * t) as u16 } else { 0 })
            .collect();
        let mut tree = terms.clone();
        while tree.len() > 1 {
            tree = tree.chunks(2).map(|c| add(c[0], c[1])).collect();
        }
        let Some(got) = on_the_card(&shader, [stay, 0]) else {
            return;
        };
        ran = true;
        // (the high half is lane 0's term's: zero)
        assert_eq!(got, u32::from(tree[0]), "{stay} lanes stay: got {got:#x}, the console's tree {:#x}", tree[0]);
    }
    if ran {
        eprintln!("ran on the hardware device: the console's tree with lanes gone, in every case");
    }
}

/// One `v_add_f16` whose exact result lies between two halves: 1 + 3/1024 (0x3C03) plus 2
/// (0x4000) is 3 + 1.5 steps of that range, which the console rounds up to 0x4202. The
/// host's `f32tof16` may give 0x4201 (toward zero); with `VICTORY_F16_NEAREST=1` the
/// translation gives the console's whatever the host does.
#[test]
fn a_16_bit_sum_rounds_to_nearest_when_asked_to() {
    let words = [
        0x7E0E_02FF,
        0x0000_3C03, // v_mov_b32 v7, 0x3c03
        0x7E0C_02FF,
        0x0000_4000, // v_mov_b32 v6, 0x4000
        0x6400_0D07, // v_add_f16 v0, v7, v6
        0x38 << 26 | 0x1C << 18,
        0x80 << 24 | 2 << 16, // buffer_store_dword v0, off, s[8:11], 0
    ];
    let native = native(&words);
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    assert!(p.blocks.iter().flat_map(|b| &b.insts).any(|i| i.name() == "v_add_f16"));
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    for nearest in [false, true] {
        let was = lower::TEST_F16_NEAREST.replace(Some(nearest));
        let shader = lowered(&native, &p, &HashSet::new());
        lower::TEST_F16_NEAREST.set(was);
        let shader = shader.expect("lower");
        if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
            let mut copy = shader.dxil.clone();
            v.validate(&mut copy).expect("DXIL validation failed");
        }
        let Ok(host) = Host::new(false) else {
            eprintln!("no SM 6.6 hardware device; not run");
            return;
        };
        let Ok((root, pso)) = host.compute_pipeline(&shader) else {
            eprintln!("the hardware device does not take this program; not run");
            return;
        };
        let ud = vec![0u32; shader.user_data_dwords().max(1) as usize];
        let out = host
            .dispatch(
                &root,
                &pso,
                &Dispatch {
                    roots: vec![(0, Root::Constants(ud))],
                    views: &[View::RawUav(1)],
                    samplers: &[],
                    groups: [1, 1, 1],
                },
            )
            .unwrap_or_else(|e| panic!("dispatch failed: {e}"));
        let got = out[0][0] & 0xFFFF;
        eprintln!("v_add_f16 0x3c03 + 0x4000 on the hardware device, nearest {nearest}: {got:#x}");
        if nearest {
            assert_eq!(got, 0x4202);
        } else {
            assert!(got == 0x4201 || got == 0x4202, "{got:#x}");
        }
    }
}

#[test]
fn a_wave_or_inside_a_lane_branch_needs_the_branch_wave_wide() {
    for (skip, name) in [(0xBF88_0000, "s_cbranch_execz"), (0xBF84_0000, "s_cbranch_scc0")] {
        a_wave_or_inside(skip, name);
    }
}

fn a_wave_or_inside(skip: u32, name: &str) {
    let native = program(skip);
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let branch = (0..p.blocks.len())
        .find(|&b| p.blocks[b].insts.last().is_some_and(|i| i.name() == name))
        .expect("the branch");
    // per lane, the two host waves cannot meet inside the branch
    lower::take_needs();
    let per_lane = lowered(&native, &p, &HashSet::new());
    assert!(
        matches!(&per_lane, Err(ShaderError::Unsupported { what, .. }) if *what == "a wave reduction where not every lane runs"),
        "{:?}",
        per_lane.err()
    );
    // ... and the lowering names the block, around which that branch is the one to widen
    let needs = lower::take_needs();
    let st = structure::structure(&p).expect("structure");
    assert_eq!(lower::branches_around(&st, &needs), Some(vec![branch]));
    // (taken, past the body, when every lane's bit is clear)
    assert_eq!(st.wave_any[branch], Some(false));
    // wave-wide, every lane runs the reduction (EXEC stays a guard on what it does there)
    let wide = HashSet::from([branch]);
    let st = structure::structure_wide(&p, &wide).expect("structure");
    let inside = match p.blocks[branch].exit {
        ir::Exit::Branch { not_taken, .. } => not_taken,
        _ => unreachable!(),
    };
    assert!(st.guards[inside].iter().any(Option::is_some));
    let shader = lowered(&native, &p, &wide).expect("lower");
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        let mut copy = shader.dxil.clone();
        v.validate(&mut copy).expect("DXIL validation failed");
    }
    // On a GPU that takes waves of 32 (two host waves for the console's one): the OR is of
    // both halves, whichever half's lanes take the branch.
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(host) = Host::new(false) else {
        eprintln!("no SM 6.6 hardware device; not run");
        return;
    };
    let (root, pso) = match host.compute_pipeline(&shader) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("the hardware device does not take this program (waves of 32?): {e}; not run");
            return;
        }
    };
    // (threads below s0 take the branch; thread t gives bit t >> 1)
    for (below, expected) in [(64u32, u32::MAX), (40, 0x000F_FFFF), (33, 0x0001_FFFF), (10, 0x1F), (1, 1)] {
        let mut ud = vec![0u32; shader.user_data_dwords().max(1) as usize];
        for u in &shader.user_data {
            if let (RootType::Constants, 0, 0) = (u.root, u.slot, u.dword) {
                ud[u.index as usize] = below;
            }
        }
        let out = host
            .dispatch(
                &root,
                &pso,
                &Dispatch {
                    roots: vec![(0, Root::Constants(ud))],
                    views: &[View::RawUav(1)],
                    samplers: &[],
                    groups: [1, 1, 1],
                },
            )
            .unwrap_or_else(|e| panic!("dispatch failed: {e}"));
        assert_eq!(out[0][0], expected, "{name}: {below} threads in the branch");
    }
    eprintln!("ran on the hardware device ({name}): the OR of both halves in every case");
}

/// Runs `shader` on the hardware device with the root constants `s0`, `s1` and gives dword 0
/// of the UAV; None (and a line) without a device that takes it.
fn on_the_card(shader: &HostShader, constants: [u32; 2]) -> Option<u32> {
    let Ok(host) = Host::new(false) else {
        eprintln!("no SM 6.6 hardware device; not run");
        return None;
    };
    let Ok((root, pso)) = host.compute_pipeline(shader) else {
        eprintln!("the hardware device does not take this program; not run");
        return None;
    };
    let mut ud = vec![0u32; shader.user_data_dwords().max(1) as usize];
    for u in &shader.user_data {
        if let (RootType::Constants, 0, d @ 0..=1) = (u.root, u.slot, u.dword) {
            ud[u.index as usize] = constants[d as usize];
        }
    }
    let out = host
        .dispatch(
            &root,
            &pso,
            &Dispatch {
                roots: vec![(0, Root::Constants(ud))],
                views: &[View::RawUav(1)],
                samplers: &[],
                groups: [1, 1, 1],
            },
        )
        .unwrap_or_else(|e| panic!("dispatch failed: {e}"));
    Some(out[0][0])
}

/// A 64-bit mask the program does not track, read as a number by a select, in a console wave of
/// 64 that runs as two host waves of 32 (the DPP move makes it take the console's lanes, so the
/// halves form): `v_cndmask_b32` reads s[2:3] (root constants), so each lane takes its own bit of
/// it, lanes 32-63 the high dword's. Their host lane numbers are 0-31 in the second host wave, so
/// they must be numbered by their console lane, not by the host lane.
#[test]
fn lanes_past_32_take_the_high_dword_of_a_mask_held_as_a_number() {
    let words = [
        0x7E0E_02FA,
        0xFFFF_B100, // v_mov_b32_dpp v7, v0 quad_perm:[1,0,3,2] row_mask:0xf bank_mask:0xf
        0xD501_0005,
        0x0009_0280, // v_cndmask_b32 v5, 0, 1, s[2:3]
        0x340C_0082, // v_lshlrev_b32 v6, 2, v0
        0xE070_1000,
        0x8002_0506, // buffer_store_dword v5, v6, s[8:11], 0 offen
    ];
    let native = native(&words);
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let shader = lowered_on(&native, &p, &HashSet::new(), 32).expect("lower");
    for (lo, hi) in [(0x5555_0F0F, 0xA0F0_1234), (u32::MAX, 0), (0, u32::MAX)] {
        let Some(out) = dispatched_words(&shader, &[0, 0, lo, hi], 64) else {
            return;
        };
        for lane in 0..64u32 {
            let bit = if lane < 32 {
                (lo >> lane) & 1
            } else {
                (hi >> (lane - 32)) & 1
            };
            assert_eq!(
                out[lane as usize], bit,
                "lane {lane} of the mask {hi:08x}{lo:08x}"
            );
        }
    }
}

/// A 32-lane console wave. A register holds a lane mask on one path (the lanes below s0)
/// and a number on the other, and is read as a number after the join, as the trace programs
/// keep their lanes' masks and their node numbers on one stack
/// (`deferred_tiled:CS_LaserLightShadowRaytracing`, s46 at 0x104, 0x75c and 0x188). The
/// mask arrives as the ballot of its lanes.
#[test]
fn a_lane_mask_joined_with_a_number_is_read_as_the_number_it_is() {
    let words = [
        0x7D88_0000, // v_cmp_gt_u32 vcc_lo, s0, v0
        0xBE94_036A, // s_mov_b32 s20, vcc_lo
        0xBF06_8001, // s_cmp_eq_u32 s1, 0
        0xBF85_0001, // s_cbranch_scc1 over the next
        0xBE94_0385, // s_mov_b32 s20, 5
        0x7E00_0214, // v_mov_b32 v0, s20
        0x38 << 26 | 0x1C << 18,
        0x80 << 24 | 2 << 16, // buffer_store_dword v0, off, s[8:11], 0
    ];
    let native = native_of(&words, false, 32);
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let shader = lowered(&native, &p, &HashSet::new()).expect("lower");
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        let mut copy = shader.dxil.clone();
        v.validate(&mut copy).expect("DXIL validation failed");
    }
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    for (below, other, expected) in [(32u32, 0u32, u32::MAX), (10, 0, 0x3FF), (0, 0, 0), (10, 1, 5)] {
        let Some(got) = on_the_card(&shader, [below, other]) else { return };
        assert_eq!(got, expected, "{below} lanes in the mask, s1 = {other}");
    }
    eprintln!("ran on the hardware device: the mask's bits, or the number");
}

/// A 32-lane console wave. `if (t < s0) { ... SCC = (s1 == 7) }` and a branch on SCC after
/// the join: the skip brings the SCC of `s_and_saveexec` ("some lane is left") along
/// (`rtdirectionalshadows:CS_RTShadowTrace32HQ_TiledFarOnly`, 0x360-0x39c). On the console
/// the skip is taken by the wave, so with some lane inside every lane sees the inner test.
/// A lane that skipped on its own would see "some lane is left" instead: refused per lane,
/// right with the branch taken wave-wide. Lane 31 stores what it saw.
#[test]
fn scc_of_a_mask_operation_joined_with_a_scalar_test_needs_the_skip_wave_wide() {
    let words = [
        0x7D88_0000, // v_cmp_gt_u32 vcc_lo, s0, v0
        0xBE8D_3C6A, // s_and_saveexec_b32 s13, vcc_lo
        0xBF88_0001, // s_cbranch_execz over the next
        0xBF06_8701, // s_cmp_eq_u32 s1, 7
        0xBEFE_030D, // s_mov_b32 exec_lo, s13
        0xBF85_0002, // s_cbranch_scc1 to "seven"
        0x7E0A_0281, // v_mov_b32 v5, 1
        0xBF82_0001, // s_branch over the next
        0x7E0A_0282, // seven: v_mov_b32 v5, 2
        0x7DA4_009F, // v_cmpx_eq_u32 exec_lo, 31, v0
        0x38 << 26 | 0x1C << 18,
        0x80 << 24 | 2 << 16 | 5 << 8, // buffer_store_dword v5, off, s[8:11], 0
    ];
    let native = native_of(&words, false, 32);
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let branch = (0..p.blocks.len())
        .find(|&b| p.blocks[b].insts.last().is_some_and(|i| i.name() == "s_cbranch_execz"))
        .expect("the skip");
    lower::take_needs();
    let per_lane = lowered(&native, &p, &HashSet::new());
    assert!(
        matches!(&per_lane, Err(ShaderError::Unsupported { what, .. }) if *what == "a lane mask read as data"),
        "{:?}",
        per_lane.err()
    );
    let st = structure::structure(&p).expect("structure");
    assert_eq!(lower::branches_around(&st, &lower::take_needs()), Some(vec![branch]));
    let shader = lowered(&native, &p, &HashSet::from([branch])).expect("lower");
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        let mut copy = shader.dxil.clone();
        v.validate(&mut copy).expect("DXIL validation failed");
    }
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    // (lanes below s0 inside, s1) -> what lane 31 stores: 2 if SCC was set at the branch
    for (below, s1, expected) in [(0u32, 7u32, 1u32), (10, 7, 2), (10, 3, 1), (32, 3, 1), (32, 7, 2)] {
        let Some(got) = on_the_card(&shader, [below, s1]) else { return };
        assert_eq!(got, expected, "{below} lanes inside, s1 = {s1}");
    }
    eprintln!("ran on the hardware device: the inner test's SCC for every lane once some lane is inside");
}

/// A dispatch counted in threads: of the last group only the lanes below the
/// count store (after DexNom/VIctory bc3cd4b0).
#[test]
fn the_lanes_past_a_count_of_threads_do_not_run() {
    // Each lane that runs adds 1 to counter[local x].
    let native = native(&[
        0x3402_0082, // v_lshlrev_b32 v1, 2, v0
        0x7e04_0281, // v_mov_b32 v2, 1
        0xe0c8_1000, 0x8002_0201, // buffer_atomic_add v2, v1, s[8:11], 0 offen
    ]);
    let p = ir::build(&native.code, native.wave64, native.vgprs).unwrap();
    let shader = lowered_counted(&native, &p, &HashSet::new(), 64, true).unwrap();
    let limit = shader
        .user_data
        .iter()
        .find(|u| u.root == RootType::Other(super::USER_DISPATCH_THREADS_X))
        .unwrap();
    assert_eq!((limit.slot, limit.dword), (0, 64));
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(host) = Host::new(true) else { return };
    let Ok((root, pso)) = host.compute_pipeline(&shader) else { return };
    for count in [0u32, 1, 7, 63, 64, 65, 74, 77, 127, 128] {
        let mut constants = vec![0; shader.user_data_dwords() as usize];
        constants[limit.index as usize] = count;
        let result = host
            .dispatch(&root, &pso, &Dispatch {
                roots: vec![(0, Root::Constants(constants))],
                views: &[View::RawUav(68)],
                samplers: &[],
                groups: [2, 1, 1],
            })
            .unwrap();
        let active = if count == 0 { 128 } else { count };
        for (i, &word) in result[0].iter().enumerate().take(64) {
            let i = i as u32;
            assert_eq!(word, u32::from(i < active) + u32::from(i + 64 < active), "count {count}, word {i}");
        }
    }
}

/// The wave size a lowering of `native` at a host of 32-lane waves asks for, and the shader.
fn lowered_with_wave(
    native: &NativeProgram,
    p: &ir::Program,
    wide: &HashSet<usize>,
) -> (Option<u32>, HostShader) {
    let st = structure::structure_wide(p, wide).expect("structure");
    let res = resource::track(p, &native.layout, native.stage, Some(&st)).expect("resource::track");
    let io = io::raise(p, native).expect("io::raise");
    let was = lower::TEST_HOST_WAVE.replace(Some(32));
    let lowered = lower::lower(&lower::Parts {
        native,
        p,
        st: &st,
        io: &io,
        res: &res,
        inputs: Vec::new(),
        outputs: Vec::new(),
        prims: Vec::new(),
        mesh_stride: 0,
    });
    lower::TEST_HOST_WAVE.set(was);
    let lowered = lowered.expect("lower");
    let shader = HostShader {
        ray_queries: Default::default(),
        stage: HwStage::Cs,
        dxil: lowered.dxil,
        user_data: lowered.user_data,
        samplers: lowered.samplers,
        static_samplers: Vec::new(),
        root_cbvs: lowered.root_cbvs,
        root_srvs: lowered.root_srvs,
        root_uavs: lowered.root_uavs,
        root_indexed_views: res.root_indexed_views,
    };
    (lowered.wave_size, shader)
}

/// Two console waves in a group of 128 threads, each run as two host waves of 32. Lane t goes
/// round a per-lane loop (t >> 4) + 1 times: it writes its sum to LDS and adds that of lane
/// t ^ 63 (in the other host wave of its console wave) with no barrier between, as one console
/// wave may; after the loop every lane adds lane 63's sum (`v_readlane_b32`). The loop's back
/// edge is taken as the console takes it, by each console wave as a whole, and the two console
/// waves go round 4 and 8 times: their host waves meet per console wave
/// ([`lower::with_pair_meetings`]). A group barrier in the loop would wait for the threads of
/// the console wave that left it (`CS_DefragHeap_ComputeRelocations`, groups of 128, whose
/// console waves walk a heap each its own way).
#[test]
fn console_waves_of_one_group_meet_on_their_own_in_loops_of_their_own() {
    let words = [
        0x3402_0082, // v_lshlrev_b32 v1, 2, v0: this lane's LDS dword
        0x3A06_00BF, // v_xor_b32 v3, 63, v0
        0x3406_0682, // v_lshlrev_b32 v3, 2, v3: the partner lane's (other half, same wave)
        0x4A04_0000, // v_add_nc_u32 v2, s0, v0: the sum starts at s0 + t
        0x2C0E_0084, // v_lshrrev_b32 v7, 4, v0
        0x4A0E_0E81, // v_add_nc_u32 v7, 1, v7: rounds (t >> 4) + 1
        0x7E0A_0280, // v_mov_b32 v5, 0
        0xBE8E_047E, // s_mov_b64 s[14:15], exec
        0xD834_0000,
        0x0000_0201, // loop: ds_write_b32 v1, v2
        0xD8D8_0000,
        0x0400_0003, // ds_read_b32 v4, v3
        0xBF8C_C07F, // s_waitcnt lgkmcnt(0)
        0x4A04_0902, // v_add_nc_u32 v2, v2, v4
        0x4A0A_0A81, // v_add_nc_u32 v5, 1, v5
        0x7DA8_0B07, // v_cmpx_gt_u32 exec, v7, v5: the lanes with rounds left
        0xBF89_FFF7, // s_cbranch_execnz loop
        0xBEFE_040E, // s_mov_b64 exec, s[14:15]
        0xD760_0007,
        0x0001_7F02, // v_readlane_b32 s7, v2, 63
        0x4A04_0407, // v_add_nc_u32 v2, s7, v2
        0xE070_1000,
        0x8002_0201, // buffer_store_dword v2, v1, s[8:11], 0 offen
    ];
    let mut native = native_of(&words, true, 128);
    if let StageIo::Cs(cs) = &mut native.io {
        cs.rsrc2 |= 1 << 15; // 512 bytes of LDS
    }
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let back = (0..p.blocks.len())
        .find(|&b| p.blocks[b].insts.last().is_some_and(|i| i.name() == "s_cbranch_execnz"))
        .expect("the back edge");
    // per lane, the loop's LDS write and read stand where not every lane runs: still 64 lanes,
    // and the lowering names the loop
    lower::take_needs();
    let (wave, _) = lower::with_pair_meetings(|| lowered_with_wave(&native, &p, &HashSet::new()));
    assert_eq!(wave, Some(64));
    let needs = lower::take_needs();
    let st = structure::structure(&p).expect("structure");
    assert_eq!(lower::with_pair_meetings(|| lower::branches_around(&st, &needs)), Some(vec![back]));
    // the back edge taken per console wave: waves of 32, meeting per console wave
    let wide = HashSet::from([back]);
    let (wave, shader) = lower::with_pair_meetings(|| lowered_with_wave(&native, &p, &wide));
    assert_eq!(wave, Some(32));
    assert!(lower::take_needs().is_empty());
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        let mut copy = shader.dxil.clone();
        v.validate(&mut copy).expect("DXIL validation failed");
    }
    // the console: each wave's lanes in step, writes before reads
    let console = |s0: u32| {
        let mut out = [0u32; 128];
        let mut lds = [0u32; 128];
        for w in 0..2u32 {
            let lanes = 64 * w..64 * w + 64;
            let mut sum: Vec<u32> = lanes.clone().map(|t| s0.wrapping_add(t)).collect();
            for round in 0..8 {
                let on: Vec<u32> = lanes.clone().filter(|t| round < (t >> 4) + 1).collect();
                if on.is_empty() {
                    break;
                }
                for &t in &on {
                    lds[t as usize] = sum[(t - 64 * w) as usize];
                }
                for &t in &on {
                    let k = (t - 64 * w) as usize;
                    sum[k] = sum[k].wrapping_add(lds[(t ^ 63) as usize]);
                }
            }
            let last = sum[63];
            for t in lanes {
                out[t as usize] = sum[(t - 64 * w) as usize].wrapping_add(last);
            }
        }
        out
    };
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(host) = Host::new(false) else {
        eprintln!("no SM 6.6 hardware device; not run");
        return;
    };
    let (root, pso) = match host.compute_pipeline(&shader) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("the hardware device does not take this program: {e}; not run");
            return;
        }
    };
    for s0 in [0u32, 1000, 0xFFFF_FF00] {
        let mut ud = vec![0u32; shader.user_data_dwords().max(1) as usize];
        for u in &shader.user_data {
            if let (RootType::Constants, 0, 0) = (u.root, u.slot, u.dword) {
                ud[u.index as usize] = s0;
            }
        }
        let out = host
            .dispatch(
                &root,
                &pso,
                &Dispatch {
                    roots: vec![(0, Root::Constants(ud))],
                    views: &[View::RawUav(128)],
                    samplers: &[],
                    groups: [1, 1, 1],
                },
            )
            .unwrap_or_else(|e| panic!("dispatch failed: {e}"));
        let want = console(s0);
        assert_eq!(&out[0][..128], &want[..], "s0 = {s0:#x}");
    }
    eprintln!("ran on the hardware device: both console waves' loops, as the console runs them");
}

/// Runs `shader` (one 64-thread group, one raw UAV of `out_dwords` dwords, root constant `s0`)
/// on both the hardware SM 6.6 device (when waves are 32) and WARP, returning `(label, words)`.
fn run_group64_on_hosts(shader: &HostShader, s0: u32, out_dwords: u32) -> Vec<(&'static str, Vec<u32>)> {
    let mut ran = Vec::new();
    for (label, warp) in [("hardware", false), ("warp", true)] {
        let Ok(host) = Host::new(warp) else {
            eprintln!("no SM 6.6 {label} device; skipped");
            continue;
        };
        let (root, pso) = match host.compute_pipeline(shader) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("{label} device rejected compute pipeline (WaveSize(32)?): {e}; skipped");
                continue;
            }
        };
        let mut ud = vec![0u32; shader.user_data_dwords().max(1) as usize];
        for u in &shader.user_data {
            if let (RootType::Constants, 0, 0) = (u.root, u.slot, u.dword) {
                ud[u.index as usize] = s0;
            }
        }
        let out = host
            .dispatch(
                &root,
                &pso,
                &Dispatch {
                    roots: vec![(0, Root::Constants(ud))],
                    views: &[View::RawUav(out_dwords)],
                    samplers: &[],
                    groups: [1, 1, 1],
                },
            )
            .unwrap_or_else(|e| panic!("{label}: dispatch failed: {e}"));
        ran.push((label, out[0][..out_dwords as usize].to_vec()));
    }
    ran
}

/// One 64-thread console wave on a 32-lane host: half-wave 0 (lanes 0..31) runs 2 rounds of a
/// per-lane loop while half-wave 1 (lanes 32..63) runs 4 rounds, writing each lane's LDS dword
/// and reading partner `t ^ 63` in the other half without a barrier. Tested for both a 1-block
/// loop (`head == latch`) and a 2-block loop (`head -> latch`, write in `head`, read in `latch`,
/// where treating `latch` as all-lane previously inserted deadlocking group barriers inside the
/// divergent loop). Un-widened lowering must keep `wave == 64` and name `latch`; widened lowering
/// must emit `wave == 32`, validate, and match the console on hardware and WARP.
#[test]
fn one_console_wave_divergent_loop_lds_widens_for_one_and_two_block_loops() {
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mut validator = validator::Validator::load(validator::Validator::default_path().as_deref()).ok();
    for two_blocks in [false, true] {
        let mut words = vec![
            0x3402_0082, // v_lshlrev_b32 v1, 2, v0
            0x3A06_00BF, // v_xor_b32 v3, 63, v0
            0x3406_0682, // v_lshlrev_b32 v3, 2, v3
            0x4A04_0000, // v_add_nc_u32 v2, s0, v0
            0x2C0E_0085, // v_lshrrev_b32 v7, 5, v0: 0 (lanes 0..31), 1 (lanes 32..63)
            0x340E_0E81, // v_lshlrev_b32 v7, 1, v7: 0 or 2
            0x4A0E_0E82, // v_add_nc_u32 v7, 2, v7: 2 rounds vs 4 rounds
            0x7E0A_0280, // v_mov_b32 v5, 0
            0xBE8E_047E, // s_mov_b64 s[14:15], exec
        ];
        let head_word = words.len();
        words.extend_from_slice(&[
            0xD834_0000,
            0x0000_0201, // ds_write_b32 v1, v2
        ]);
        if two_blocks {
            words.extend_from_slice(&[
                0xBF82_0001, // s_branch +1 (splits head -> latch)
                0xBF80_0000, // s_nop 0
            ]);
        }
        words.extend_from_slice(&[
            0xD8D8_0000,
            0x0400_0003, // ds_read_b32 v4, v3
            0xBF8C_C07F, // s_waitcnt lgkmcnt(0)
            0x4A04_0902, // v_add_nc_u32 v2, v2, v4
            0x4A0A_0A81, // v_add_nc_u32 v5, 1, v5
            0x7DA8_0B07, // v_cmpx_gt_u32 exec, v7, v5
        ]);
        let back_off = -((words.len() + 1 - head_word) as i16) as u16 as u32;
        words.push(0xBF89_0000 | back_off); // s_cbranch_execnz head_word
        words.extend_from_slice(&[
            0xBEFE_040E, // s_mov_b64 exec, s[14:15]
            0xE070_1000,
            0x8002_0201, // buffer_store_dword v2, v1, s[8:11], 0 offen
        ]);
        let mut native = native_of(&words, true, 64);
        if let StageIo::Cs(cs) = &mut native.io {
            cs.rsrc2 |= 1 << 15; // 512 bytes of LDS
        }
        let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
        let write_blk = (0..p.blocks.len())
            .find(|&b| p.blocks[b].insts.iter().any(|i| i.name() == "ds_write_b32"))
            .expect("write block");
        let latch = (0..p.blocks.len())
            .find(|&b| p.blocks[b].insts.last().is_some_and(|i| i.name() == "s_cbranch_execnz"))
            .expect("latch block");
        assert_eq!(write_blk != latch, two_blocks);

        lower::take_needs();
        let (wave, _) = lowered_with_wave(&native, &p, &HashSet::new());
        assert_eq!(wave, Some(64), "two_blocks={two_blocks}: un-widened loop must not split at wave32");
        let needs = lower::take_needs();
        let st = structure::structure(&p).expect("structure");
        assert_eq!(lower::branches_around(&st, &needs), Some(vec![latch]));

        let wide = HashSet::from([latch]);
        let (wave, shader) = lowered_with_wave(&native, &p, &wide);
        assert_eq!(wave, Some(32));
        assert!(lower::take_needs().is_empty());
        if let Some(v) = &mut validator {
            let mut copy = shader.dxil.clone();
            v.validate(&mut copy).expect("DXIL validation failed");
        }

        let console = |s0: u32| {
            let mut sum: Vec<u32> = (0..64u32).map(|t| s0.wrapping_add(t)).collect();
            let mut lds = [0u32; 64];
            for round in 0..4u32 {
                let on: Vec<usize> = (0..64usize)
                    .filter(|&t| round < if t < 32 { 2 } else { 4 })
                    .collect();
                for &t in &on {
                    lds[t] = sum[t];
                }
                for &t in &on {
                    sum[t] = sum[t].wrapping_add(lds[t ^ 63]);
                }
            }
            sum
        };
        for s0 in [0u32, 37, 0xFFFF_FE00] {
            let want = console(s0);
            let ran = run_group64_on_hosts(&shader, s0, 64);
            if ran.is_empty() {
                eprintln!("no SM 6.6 hardware device; skipped");
                return;
            }
            for (label, got) in ran {
                assert_eq!(got, want, "{label}, two_blocks={two_blocks}, s0={s0:#x}");
                if s0 == 0 {
                    eprintln!("ran divergent LDS loop (two_blocks={two_blocks}) on {label}");
                }
            }
        }
    }
}

/// One 64-thread console wave on a 32-lane host: half-wave 0 (lanes 0..31) runs 2 rounds while
/// half-wave 1 (lanes 32..63) runs 4 rounds of a loop containing cross-half wave reduction
/// (`WAVE_OR_V7_TO_S7`), cross-half `v_readfirstlane_b32`, or cross-half 64-bit wave ballot
/// (`s_bcnt1_i32_b64 exec`), in both 1-block (`head == latch`) and 2-block (`head -> latch`)
/// forms. Un-widened lowering must refuse and name `latch`; widened lowering must validate and
/// produce exact 64-lane results on hardware (including rounds 2..3 where only half 1 is active).
#[test]
fn one_console_wave_divergent_loop_wave_ops_widen_for_one_and_two_block_loops() {
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mut validator = validator::Validator::load(validator::Validator::default_path().as_deref()).ok();
    for two_blocks in [false, true] {
        for kind in ["reduction", "firstlane", "ballot"] {
            let mut words = vec![
                0x3406_0082, // v_lshlrev_b32 v3, 2, v0: byte offset 4 * t
                0x7E08_0280, // v_mov_b32 v4, 0: accumulator
                0x7E0A_0280, // v_mov_b32 v5, 0: round counter
                0x2C0C_0085, // v_lshrrev_b32 v6, 5, v0: 0 or 1
                0x340C_0C81, // v_lshlrev_b32 v6, 1, v6: 0 or 2
                0x4A0C_0C82, // v_add_nc_u32 v6, 2, v6: 2 rounds (half 0) vs 4 rounds (half 1)
                0x7E10_0281, // v_mov_b32 v8, 1
            ];
            if kind == "firstlane" {
                // Make the shader cross 32-lane halves so `v_readfirstlane_b32` exchanges halves.
                words.extend_from_slice(&[
                    0xD765_000A,
                    0x0001_007E, // v_mbcnt_lo_u32_b32 v10, exec_lo, 0
                ]);
            }
            words.push(0xBE8E_047E); // s_mov_b64 s[14:15], exec
            let head_word = words.len();
            words.extend_from_slice(&[
                0x2C0E_0081, // v_lshrrev_b32 v7, 1, v0
                0x340E_1107, // v_lshlrev_b32 v7, v7, v8: 1 << (t >> 1)
            ]);
            if two_blocks {
                words.extend_from_slice(&[
                    0xBF82_0001, // s_branch +1 (splits head -> latch)
                    0xBF80_0000, // s_nop 0
                ]);
            }
            words.push(0x3408_0881); // v_lshlrev_b32 v4, 1, v4
            match kind {
                "reduction" => {
                    words.extend_from_slice(&super::wave::WAVE_OR_V7_TO_S7);
                    words.push(0x3A08_0807); // v_xor_b32 v4, s7, v4
                }
                "firstlane" => {
                    words.extend_from_slice(&[
                        0x4A12_00FF,
                        100,         // v_add_nc_u32 v9, 100, v0
                        0x7E0C_0509, // v_readfirstlane_b32 s6, v9
                        0x4A08_0806, // v_add_nc_u32 v4, s6, v4
                    ]);
                }
                "ballot" => {
                    words.extend_from_slice(&[
                        0xBE87_107E, // s_bcnt1_i32_b64 s7, exec
                        0x4A08_0807, // v_add_nc_u32 v4, s7, v4
                    ]);
                }
                _ => unreachable!(),
            }
            words.extend_from_slice(&[
                0x4A0A_0A81, // v_add_nc_u32 v5, 1, v5
                0x7DA8_0B06, // v_cmpx_gt_u32 exec, v6, v5
            ]);
            let back_off = -((words.len() + 1 - head_word) as i16) as u16 as u32;
            words.push(0xBF89_0000 | back_off); // s_cbranch_execnz head_word
            words.extend_from_slice(&[
                0xBEFE_040E, // s_mov_b64 exec, s[14:15]
                0xE070_1000,
                0x8002_0403, // buffer_store_dword v4, v3, s[8:11], 0 offen
            ]);
            let native = native_of(&words, true, 64);
            let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
            let latch = (0..p.blocks.len())
                .find(|&b| p.blocks[b].insts.last().is_some_and(|i| i.name() == "s_cbranch_execnz"))
                .expect("latch block");

            lower::take_needs();
            let per_lane = lowered(&native, &p, &HashSet::new());
            let want_err = match kind {
                "reduction" => "a wave reduction where not every lane runs",
                "firstlane" => "a first-lane read where not every lane runs",
                "ballot" => lower::DIVERGENT_MASK_EXCHANGE,
                _ => unreachable!(),
            };
            assert!(
                matches!(&per_lane, Err(ShaderError::Unsupported { what, .. }) if *what == want_err),
                "two_blocks={two_blocks}, kind={kind}: {:?}",
                per_lane.err()
            );
            let needs = lower::take_needs();
            let st = structure::structure(&p).expect("structure");
            assert_eq!(lower::branches_around(&st, &needs), Some(vec![latch]));

            let shader = lowered(&native, &p, &HashSet::from([latch])).expect("widened lower");
            if let Some(v) = &mut validator {
                let mut copy = shader.dxil.clone();
                v.validate(&mut copy).expect("DXIL validation failed");
            }

            let mut want = vec![0u32; 64];
            for round in 0..4u32 {
                let first_lane = if round < 2 { 100u32 } else { 132u32 };
                let wave_or = if round < 2 { u32::MAX } else { 0xFFFF_0000 };
                let active = if round < 2 { 64u32 } else { 32u32 };
                for (t, acc) in want.iter_mut().enumerate() {
                    if round < if t < 32 { 2 } else { 4 } {
                        *acc = match kind {
                            "reduction" => acc.wrapping_shl(1) ^ wave_or,
                            "firstlane" => acc.wrapping_shl(1).wrapping_add(first_lane),
                            "ballot" => acc.wrapping_shl(1).wrapping_add(active),
                            _ => unreachable!(),
                        };
                    }
                }
            }
            let ran = run_group64_on_hosts(&shader, 0, 64);
            if ran.is_empty() {
                eprintln!("no SM 6.6 hardware device; skipped");
                return;
            }
            for (label, got) in ran {
                assert_eq!(got, want, "{label}, two_blocks={two_blocks}, kind={kind}");
                eprintln!(
                    "ran divergent wave-op loop (two_blocks={two_blocks}, kind={kind}) on {label}"
                );
            }
        }
    }
}

/// `CS_SortRayTiles`-style looped LDS atomics (`ds_add_rtn_u32` and `ds_add_u32`) after an
/// `s_barrier` in a 64-thread Wave64 shader with divergent iteration counts across halves and
/// lanes that skip the loop completely (`t >= s0`), for both 1-block and 2-block loops: lowers
/// directly to `wave == 32` without widening, emits fence-only `dx.op.barrier` (`mode == 8`)
/// inside the loop, validates, and produces exact reservations and totals on hardware and WARP.
#[test]
fn cs_sort_ray_tiles_divergent_loop_atomics_stay_wave32_with_fence_only() {
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mut validator = validator::Validator::load(validator::Validator::default_path().as_deref()).ok();
    for two_blocks in [false, true] {
        let mut words = vec![
            0x3402_0082, // v_lshlrev_b32 v1, 2, v0
            0x7E04_0280, // v_mov_b32 v2, 0: bin 0 byte offset
            0x7E14_0284, // v_mov_b32 v10, 4: bin 1 byte offset
            0x7E12_02C1, // v_mov_b32 v9, -1: sentinel for lanes that skip the loop
            0xD834_0000,
            0x0000_0201, // ds_write_b32 v1, v2: zero LDS before the barrier
            0xBF8C_C07F, // s_waitcnt lgkmcnt(0)
            0xBF8A_0000, // s_barrier
            0x2C0C_0085, // v_lshrrev_b32 v6, 5, v0: 0 (lanes 0..31) or 1 (lanes 32..63)
            0x340E_0C81, // v_lshlrev_b32 v7, 1, v6
            0x4A0C_0F06, // v_add_nc_u32 v6, v6, v7: 0 or 3
            0x4A0C_0C82, // v_add_nc_u32 v6, 2, v6: 2 rounds (half 0) vs 5 rounds (half 1)
            0xBE8E_047E, // s_mov_b64 s[14:15], exec
            0x7DA8_0000, // v_cmpx_gt_u32 exec, s0, v0: lanes below s0 enter the loop
        ];
        let skip_branch = words.len();
        words.push(0); // patched to s_cbranch_execz after_loop
        words.extend_from_slice(&[
            0x7E0A_0280, // v_mov_b32 v5, 0
            0x7E10_0281, // v_mov_b32 v8, 1
        ]);
        let head_word = words.len();
        words.extend_from_slice(&[
            0xD880_0000,
            0x0900_0802, // ds_add_rtn_u32 v9, v2, v8
            0xBF8C_C07F, // s_waitcnt lgkmcnt(0)
        ]);
        if two_blocks {
            words.extend_from_slice(&[
                0xBF82_0001, // s_branch +1 (splits head -> latch)
                0xBF80_0000, // s_nop 0
            ]);
        }
        words.extend_from_slice(&[
            0xD800_0000,
            0x0000_080A, // ds_add_u32 v10, v8
            0x4A0A_0A81, // v_add_nc_u32 v5, 1, v5
            0x7DA8_0B06, // v_cmpx_gt_u32 exec, v6, v5
        ]);
        let back_off = -((words.len() + 1 - head_word) as i16) as u16 as u32;
        words.push(0xBF89_0000 | back_off); // s_cbranch_execnz head_word
        let after_loop = words.len();
        words[skip_branch] = 0xBF88_0000 | ((after_loop - (skip_branch + 1)) as u16 as u32);
        words.extend_from_slice(&[
            0xBEFE_040E, // s_mov_b64 exec, s[14:15]
            0xBF8A_0000, // s_barrier
            0xD8D8_0000,
            0x0300_0002, // ds_read_b32 v3, v2
            0xD8D8_0000,
            0x0400_000A, // ds_read_b32 v4, v10
            0xBF8C_C07F, // s_waitcnt lgkmcnt(0)
            0x3408_0890, // v_lshlrev_b32 v4, 16, v4
            0x3806_0903, // v_or_b32 v3, v3, v4
            0xE070_1000,
            0x8002_0901, // buffer_store_dword v9, v1, s[8:11], 0 offen
            0xE070_1100,
            0x8002_0301, // buffer_store_dword v3, v1, s[8:11], 0 offen offset:256
        ]);
        let mut native = native_of(&words, true, 64);
        if let StageIo::Cs(cs) = &mut native.io {
            cs.rsrc2 |= 1 << 15; // 512 bytes of LDS
        }
        let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
        lower::take_needs();
        let (wave, shader) = lowered_with_wave(&native, &p, &HashSet::new());
        assert_eq!(wave, Some(32), "two_blocks={two_blocks}: looped atomics must stay wave32");
        assert!(lower::take_needs().is_empty());
        let modes = super::bitcode::census::barrier_modes(&shader.dxil).expect("barrier modes");
        assert_eq!(
            modes.iter().filter(|&&m| m == 8).count(),
            2,
            "two_blocks={two_blocks}: both looped atomics must emit fence-only barrier(8), got {modes:?}"
        );
        if let Some(v) = &mut validator {
            let mut copy = shader.dxil.clone();
            v.validate(&mut copy).expect("DXIL validation failed");
        }

        for s0 in [64u32, 48, 32, 0] {
            let total: u32 = (0..s0).map(|t| if t < 32 { 2 } else { 5 }).sum();
            let packed = total | (total << 16);
            let ran = run_group64_on_hosts(&shader, s0, 128);
            if ran.is_empty() {
                eprintln!("no SM 6.6 hardware device; skipped");
                return;
            }
            for (label, got) in ran {
                for t in 0..64usize {
                    assert_eq!(got[64 + t], packed, "{label}, two_blocks={two_blocks}, s0={s0}, lane={t}");
                    if (t as u32) >= s0 {
                        assert_eq!(got[t], u32::MAX, "{label}, skipped lane {t}");
                    } else {
                        assert!(got[t] < total, "{label}, lane {t} ticket {} >= {total}", got[t]);
                    }
                }
                let mut tickets: Vec<u32> = got[..s0 as usize].to_vec();
                tickets.sort_unstable();
                tickets.dedup();
                assert_eq!(tickets.len(), s0 as usize, "{label}, two_blocks={two_blocks}, s0={s0}: duplicate tickets");
                if s0 == 64 {
                    eprintln!("ran CS_SortRayTiles-style atomic loop (two_blocks={two_blocks}) on {label}");
                }
            }
        }
    }
}

/// Which LDS accesses need the host waves of their console wave to meet
/// ([`lower::LdsOrder`]): before a barrier a lane writes its dword and reads it back (the
/// order counts); after it the lanes read and add with atomics only (it does not: a read
/// there may see another lane's atomic, so it is not taken as alike in every lane).
#[test]
fn lds_accesses_after_the_last_plain_write_need_no_meeting() {
    let words = [
        0x3402_0082, // v_lshlrev_b32 v1, 2, v0
        0xD834_0000,
        0x0000_0001, // ds_write_b32 v1, v0
        0xD8D8_0000,
        0x0400_0001, // ds_read_b32 v4, v1
        0xBF8C_C07F, // s_waitcnt lgkmcnt(0)
        0xBF8A_0000, // s_barrier
        0xD8D8_0000,
        0x0500_0001, // ds_read_b32 v5, v1
        0xD800_0000,
        0x0000_0001, // ds_add_u32 v1, v0
    ];
    let mut native = native_of(&words, true, 128);
    if let StageIo::Cs(cs) = &mut native.io {
        cs.rsrc2 |= 1 << 15;
    }
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let st = structure::structure(&p).expect("structure");
    let order = lower::lds_order(&p, &st);
    let name = |&(b, i): &(usize, usize)| (p.blocks[b].insts[i].name(), p.blocks[b].insts[i].machine.offset);
    let mut unordered: Vec<_> = order.unordered.iter().map(name).collect();
    unordered.sort_unstable_by_key(|x| x.1);
    let unstable: Vec<_> = order.unstable.iter().map(name).collect();
    assert_eq!(unordered.iter().map(|x| x.0).collect::<Vec<_>>(), ["ds_read_b32", "ds_add_u32"]);
    assert_eq!(unstable.iter().map(|x| x.0).collect::<Vec<_>>(), ["ds_read_b32"]);
    assert!(unordered[0].1 > 0x10, "the read after the barrier");
}

/// A console wave32 program with console lanes (`v_mbcnt`) in a 32 x 2 group: thread (x, y)
/// stores 1 at dword 32y + x. Every dword must be written once: the host's relabelled thread
/// ids are a bijection of the group. A 32-lane host need not give a host wave a 32-aligned run
/// of flat ids (2-D groups are filled from 16 x 2 tiles on NVIDIA and RDNA), so the first flat
/// id of a wave rounded down gave two waves the same ids (issue #1243); the waves now take
/// their threads from a group counter. With `VICTORY_THREAD_TICKET=0` (the old rounding) the
/// count of dwords written is printed, not checked: it depends on the card.
#[test]
fn the_console_threads_of_a_two_dimensional_group_are_each_given_once() {
    let words = [
        0xD765_0003, // v_mbcnt_lo_u32_b32 v3, exec_lo, 0
        0x0001_007E,
        0x3408_0285, // v_lshlrev_b32 v4, 5, v1
        0x4A08_0104, // v_add_nc_u32 v4, v4, v0
        0x3408_0882, // v_lshlrev_b32 v4, 2, v4
        0x7E0A_0281, // v_mov_b32 v5, 1
        0x38 << 26 | 0x1C << 18 | 1 << 12,
        0x80 << 24 | 2 << 16 | 5 << 8 | 4, // buffer_store_dword v5, v4, s[8:11], 0 offen
    ];
    let mut native = native_of(&words, false, 64);
    native.io = StageIo::Cs(ComputeIo {
        rsrc2: 5 << 1 | 1 << 11, // 5 user SGPRs, thread ids x and y in v0, v1
        threads: [32, 2, 1],
    });
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let lower_with = |ticket: bool| {
        // SAFETY: tests that read this switch hold ONE_AT_A_TIME
        unsafe { std::env::set_var("VICTORY_THREAD_TICKET", if ticket { "1" } else { "0" }) };
        let shader = lowered_on(&native, &p, &HashSet::new(), 32);
        unsafe { std::env::remove_var("VICTORY_THREAD_TICKET") };
        shader.expect("lower")
    };
    let shader = lower_with(true);
    let old = lower_with(false);
    assert_ne!(shader.dxil, old.dxil, "the counter is used for a group of two host waves");
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        let mut copy = shader.dxil.clone();
        v.validate(&mut copy).expect("DXIL validation failed");
    }
    let Ok(host) = Host::new(false) else {
        eprintln!("no SM 6.6 hardware device; not run");
        return;
    };
    let run = |shader: &HostShader| -> Option<Vec<u32>> {
        let (root, pso) = match host.compute_pipeline(shader) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("the hardware device does not take this program: {e}; not run");
                return None;
            }
        };
        let ud = vec![0u32; shader.user_data_dwords().max(1) as usize];
        let out = host
            .dispatch(
                &root,
                &pso,
                &Dispatch {
                    roots: vec![(0, Root::Constants(ud))],
                    views: &[View::RawUav(64)],
                    samplers: &[],
                    groups: [1, 1, 1],
                },
            )
            .unwrap_or_else(|e| panic!("dispatch failed: {e}"));
        Some(out[0][..64].to_vec())
    };
    let Some(got) = run(&shader) else { return };
    let missing: Vec<usize> = (0..64).filter(|&i| got[i] != 1).collect();
    assert!(missing.is_empty(), "dwords not written once: {missing:?}");
    if let Some(before) = run(&old) {
        let written = before.iter().filter(|&&d| d == 1).count();
        eprintln!("the old rounding on this device: {written} of 64 dwords written");
    }
    eprintln!("ran on the hardware device: 64 of 64 console threads, each once");
}

fn native_lds64(body: &[u32], lds_blocks: u32) -> NativeProgram {
    let mut prog = native(body);
    if let StageIo::Cs(cs) = &mut prog.io {
        cs.rsrc2 |= lds_blocks << 15;
    }
    prog
}

fn ds_enc_w(op: u8, off0: u8, off1: u8, addr: u8, data0: u8, data1: u8, vdst: u8) -> [u32; 2] {
    let w0 = (0x36u32 << 26) | (u32::from(op) << 18) | (u32::from(off1) << 8) | u32::from(off0);
    let w1 = (u32::from(vdst) << 24)
        | (u32::from(data1) << 16)
        | (u32::from(data0) << 8)
        | u32::from(addr);
    [w0, w1]
}

fn buffer_store_uav(vdata: u8, vaddr_bytes: u8) -> [u32; 2] {
    [
        0x38u32 << 26 | 0x1Cu32 << 18 | 0x1000,
        0x80u32 << 24 | 2u32 << 16 | (u32::from(vdata) << 8) | u32::from(vaddr_bytes),
    ]
}

fn run_wave32_lds_on_hardware(
    label: &str,
    native: &NativeProgram,
    constants: [u32; 2],
    uav_dwords: u32,
) -> Option<Vec<u32>> {
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let st = structure::structure(&p).expect("structure");
    let res = resource::track(&p, &native.layout, native.stage, Some(&st)).expect("track");
    let io = io::raise(&p, native).expect("io::raise");
    let was = lower::TEST_HOST_WAVE.replace(Some(32));
    let lowered_res = lower::lower(&lower::Parts {
        native,
        p: &p,
        st: &st,
        io: &io,
        res: &res,
        inputs: Vec::new(),
        outputs: Vec::new(),
        prims: Vec::new(),
        mesh_stride: 0,
    });
    lower::TEST_HOST_WAVE.set(was);
    let low = lowered_res.expect("wave32 lower failed");
    assert_eq!(low.wave_size, Some(32), "{label}: expected recovered WaveSize(32)");
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        let mut copy = low.dxil.clone();
        v.validate(&mut copy).expect("DXIL validation failed");
    }
    let shader = HostShader {
        ray_queries: Default::default(),
        stage: HwStage::Cs,
        dxil: low.dxil,
        user_data: low.user_data,
        samplers: low.samplers,
        static_samplers: Vec::new(),
        root_cbvs: low.root_cbvs,
        root_srvs: low.root_srvs,
        root_uavs: low.root_uavs,
        root_indexed_views: res.root_indexed_views,
    };
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let host = match Host::new(false) {
        Ok(h) => h,
        Err(e) => {
            if std::env::var_os("VICTORY_REQUIRE_HW_GPU").is_some() {
                panic!("hardware SM 6.6 D3D12 device required (VICTORY_REQUIRE_HW_GPU=1): {e}");
            }
            eprintln!("no SM 6.6 hardware device; not run");
            return None;
        }
    };
    let (root, pso) = match host.compute_pipeline(&shader) {
        Ok(x) => x,
        Err(e)
            if std::env::var_os("VICTORY_REQUIRE_HW_GPU").is_none()
                && (std::env::var("VICTORY_WARP").is_ok_and(|v| v == "1")
                    || e.contains("maximum wave lane count")) =>
        {
            eprintln!("{label}: device does not support WaveSize(32) ({e}); not run");
            return None;
        }
        Err(e) => panic!("{label}: hardware GPU must accept recovered WaveSize(32) pipeline: {e}"),
    };
    let mut ud = vec![0u32; shader.user_data_dwords().max(1) as usize];
    for u in &shader.user_data {
        if let (RootType::Constants, 0, d @ 0..=1) = (u.root, u.slot, u.dword) {
            ud[u.index as usize] = constants[d as usize];
        }
    }
    let out = host
        .dispatch(
            &root,
            &pso,
            &Dispatch {
                roots: vec![(0, Root::Constants(ud))],
                views: &[View::RawUav(uav_dwords)],
                samplers: &[],
                groups: [1, 1, 1],
            },
        )
        .unwrap_or_else(|e| panic!("{label}: hardware dispatch failed: {e}"));
    eprintln!("{label}: ran recovered WaveSize(32) on hardware D3D12 device (no skip)");
    Some(out.into_iter().next().unwrap())
}

/// Refinement A hardware GPU test: inside a per-lane branch across both 32-lane halves of a
/// console Wave64 group, writes `[16, 20)` while reading `[4, 12)`, plus a post-branch read
/// of `[16, 20)`. Executes on hardware D3D12 with bit-exact 64-lane + barrier semantics.
#[test]
fn lds_disjoint_ranges_in_lane_branch_execute_wave32_on_hardware() {
    // Init (all block): lds[tid * 4] = (tid + 1) * 10
    // Inside if (v0 < s0): ds_write_b32(16, s1), r4 = ds_read_b32(4), r8 = ds_read_b32(8),
    //   uav[tid] = r4 + r8 + tid;
    // After branch (all block): uav[64 + tid] = ds_read_b32(16)
    let v_mov_s = |d: u8, s: u8| 0x7E00_0200 | (u32::from(d) << 17) | u32::from(s);
    let v_mov_k = |d: u8, k: u8| 0x7E00_0200 | (u32::from(d) << 17) | u32::from(128 + k);
    let v_lshlrev_k = |d: u8, sh: u8, s: u8| {
        0x3400_0000 | (u32::from(d) << 17) | (u32::from(s) << 9) | u32::from(128 + sh)
    };
    let v_add_k = |d: u8, k: u8, s: u8| {
        0x4A00_0000 | (u32::from(d) << 17) | (u32::from(s) << 9) | u32::from(128 + k)
    };
    let v_add_vv = |d: u8, a: u8, b: u8| {
        0x4A00_0000 | (u32::from(d) << 17) | (u32::from(b) << 9) | (256 + u32::from(a))
    };
    let v_mul24_k = |d: u8, k: u8, s: u8| {
        0x1600_0000 | (u32::from(d) << 17) | (u32::from(s) << 9) | u32::from(128 + k)
    };

    let mut inner = vec![
        v_mov_k(2, 0),
        v_mov_s(3, 1), // v3 = s1
    ];
    inner.extend(ds_enc_w(0x0d, 16, 0, 2, 3, 0, 0)); // ds_write_b32 addr=0+16, data=v3
    inner.extend(ds_enc_w(0x36, 4, 0, 2, 0, 0, 4)); // v4 = ds_read_b32 addr=0+4 (=20)
    inner.extend(ds_enc_w(0x36, 8, 0, 2, 0, 0, 5)); // v5 = ds_read_b32 addr=0+8 (=30)
    inner.push(v_add_vv(6, 4, 5));
    inner.push(v_add_vv(6, 6, 0)); // v6 = 20 + 30 + tid
    inner.push(v_lshlrev_k(7, 2, 0)); // v7 = tid * 4
    inner.extend(buffer_store_uav(6, 7));

    let mut words = vec![
        v_lshlrev_k(2, 2, 0),     // v2 = tid * 4
        v_add_k(3, 1, 0),         // v3 = tid + 1
        v_mul24_k(3, 10, 3),      // v3 = (tid + 1) * 10
    ];
    words.extend(ds_enc_w(0x0d, 0, 0, 2, 3, 0, 0)); // lds[tid * 4] = v3
    words.extend([
        0x7D88_0000,                        // v_cmp_gt_u32 vcc, s0, v0
        0xBE8C_246A,                        // s_and_saveexec_b64 s[12:13], vcc
        0xBF88_0000 | (inner.len() as u32), // s_cbranch_execz
    ]);
    words.extend_from_slice(&inner);
    words.push(0xBEFE_040C); // s_mov_b64 exec, s[12:13]
    words.push(v_mov_k(2, 0));
    words.extend(ds_enc_w(0x36, 16, 0, 2, 0, 0, 8)); // v8 = lds[16]
    words.push(v_lshlrev_k(7, 2, 0));
    words.push(0x4A0E_0EFF);
    words.push(256); // v_add_nc_u32 v7, 256, v7
    words.extend(buffer_store_uav(8, 7));

    let native = native_lds64(&words, 1);
    for &(active, secret) in &[(48u32, 0xCAFE_1234u32), (64, 0xABCD_5678), (12, 0x9988_7766)] {
        let Some(out) = run_wave32_lds_on_hardware("lds_disjoint_ranges", &native, [active, secret], 128) else {
            return;
        };
        for tid in 0..64u32 {
            let expected_branch = if tid < active { 50 + tid } else { 0 };
            assert_eq!(out[tid as usize], expected_branch, "tid={tid}, active={active}");
            assert_eq!(out[(64 + tid) as usize], secret, "post-barrier tid={tid}, active={active}");
        }
    }
}

/// Refinement A hardware GPU test with dual-offset `ds_write2_b32`/`ds_read2_b32` and
/// 128-bit `ds_write_b128`/`ds_read_b128` inside a divergent branch across both halves.
#[test]
fn lds_dual_and_b128_disjoint_execute_wave32_on_hardware() {
    let v_mov_k = |d: u8, k: u8| 0x7E00_0200 | (u32::from(d) << 17) | u32::from(128 + k);
    let v_lshlrev_k = |d: u8, sh: u8, s: u8| {
        0x3400_0000 | (u32::from(d) << 17) | (u32::from(s) << 9) | u32::from(128 + sh)
    };
    let v_add_k = |d: u8, k: u8, s: u8| {
        0x4A00_0000 | (u32::from(d) << 17) | (u32::from(s) << 9) | u32::from(128 + k)
    };
    let v_add_vv = |d: u8, a: u8, b: u8| {
        0x4A00_0000 | (u32::from(d) << 17) | (u32::from(b) << 9) | (256 + u32::from(a))
    };

    // Init all: lds[tid * 4] = tid + 10 (fills [0..256)).
    // Branch (v0 < s0):
    //   ds_write2_b32 off0=64 (256), off1=65 (260), data0=v3(=11), data1=v4(=22) -> [256, 264)
    //   ds_read2_b32 v[8:9], addr=0, off0=2 (8), off1=3 (12) -> [8, 16) (= 12, 13)
    //   ds_write_b128 addr=0+272, v[10:13] (= 1, 2, 3, 4) -> [272, 288)
    //   ds_read_b128 v[12:15], addr=0+16 (= 14, 15, 16, 17) -> [16, 32)
    //   uav[tid] = v8 + v9 + v12 + v15 = 12 + 13 + 14 + 17 = 56
    // After branch: uav[64 + tid] = lds[256] + lds[260] + lds[272] + lds[284] = 11 + 22 + 1 + 4 = 38.
    let mut inner = vec![
        v_mov_k(2, 0),
        v_mov_k(3, 11),
        v_mov_k(4, 22),
        v_mov_k(10, 1),
        v_mov_k(11, 2),
        v_mov_k(12, 3),
        v_mov_k(13, 4),
    ];
    inner.extend(ds_enc_w(0x0e, 64, 65, 2, 3, 4, 0)); // ds_write2_b32
    inner.extend(ds_enc_w(0x37, 2, 3, 2, 0, 0, 8)); // ds_read2_b32 -> v[8:9]
    inner.extend(ds_enc_w(0xdf, 272u16 as u8, (272u16 >> 8) as u8, 2, 10, 0, 0)); // ds_write_b128
    inner.extend(ds_enc_w(0xff, 16, 0, 2, 0, 0, 12)); // ds_read_b128 -> v[12:15]
    inner.push(v_add_vv(6, 8, 9));
    inner.push(v_add_vv(6, 6, 12));
    inner.push(v_add_vv(6, 6, 15));
    inner.push(v_lshlrev_k(7, 2, 0));
    inner.extend(buffer_store_uav(6, 7));

    let mut words = vec![v_lshlrev_k(2, 2, 0), v_add_k(3, 10, 0)];
    words.extend(ds_enc_w(0x0d, 0, 0, 2, 3, 0, 0));
    words.extend([
        0x7D88_0000,
        0xBE8C_246A,
        0xBF88_0000 | (inner.len() as u32),
    ]);
    words.extend_from_slice(&inner);
    words.push(0xBEFE_040C);
    words.push(v_mov_k(2, 0));
    words.extend(ds_enc_w(0x37, 64, 65, 2, 0, 0, 8)); // v[8:9] = [11, 22]
    words.extend(ds_enc_w(0xff, 272u16 as u8, (272u16 >> 8) as u8, 2, 0, 0, 12)); // v[12:15] = [1, 2, 3, 4]
    words.push(v_add_vv(6, 8, 9));
    words.push(v_add_vv(6, 6, 12));
    words.push(v_add_vv(6, 6, 15));
    words.push(v_lshlrev_k(7, 2, 0));
    words.push(0x4A0E_0EFF);
    words.push(256);
    words.extend(buffer_store_uav(6, 7));

    let native = native_lds64(&words, 2);
    let Some(out) = run_wave32_lds_on_hardware("lds_dual_and_b128_disjoint", &native, [44, 0], 128) else {
        return;
    };
    for tid in 0..64u32 {
        assert_eq!(out[tid as usize], if tid < 44 { 56 } else { 0 }, "tid={tid}");
        assert_eq!(out[(64 + tid) as usize], 38, "post tid={tid}");
    }
}

/// Refinement B hardware GPU test: lane-private 8-byte struct (`tid * 8 + 0`, `tid * 8 + 4`)
/// with a returning atomic `ds_add_rtn_u32` and private read/write inside a divergent branch
/// on hardware D3D12, compared against exact Wave64 results.
#[test]
fn lds_lane_private_with_rtn_atomic_executes_wave32_on_hardware() {
    let v_mov_k = |d: u8, k: u8| 0x7E00_0200 | (u32::from(d) << 17) | u32::from(128 + k);
    let v_lshlrev_k = |d: u8, sh: u8, s: u8| {
        0x3400_0000 | (u32::from(d) << 17) | (u32::from(s) << 9) | u32::from(128 + sh)
    };
    let v_add_lit = |d: u8, lit: u32, s: u8| {
        [
            0x4A00_00FF | (u32::from(d) << 17) | (u32::from(s) << 9),
            lit,
        ]
    };
    let v_add_vv = |d: u8, a: u8, b: u8| {
        0x4A00_0000 | (u32::from(d) << 17) | (u32::from(b) << 9) | (256 + u32::from(a))
    };
    let v_mul24_k = |d: u8, k: u8, s: u8| {
        0x1600_0000 | (u32::from(d) << 17) | (u32::from(s) << 9) | u32::from(128 + k)
    };

    // Init all: lds[tid * 8 + 0] = 100 + tid, lds[tid * 8 + 4] = 200 + tid * 3.
    // Inside if (v0 < s0):
    //   old = ds_add_rtn_u32(tid * 8 + 0, 50)
    //   b   = ds_read_b32(tid * 8 + 4)
    //   ds_write_b32(tid * 8 + 4, old + b)
    //   uav[tid] = old
    // After branch (all):
    //   uav[64 + tid]  = lds[tid * 8 + 0]
    //   uav[128 + tid] = lds[tid * 8 + 4]
    let mut inner = vec![v_lshlrev_k(2, 3, 0), v_mov_k(3, 50)];
    inner.extend(ds_enc_w(0x20, 0, 0, 2, 3, 0, 4)); // v4 = ds_add_rtn_u32
    inner.extend(ds_enc_w(0x36, 4, 0, 2, 0, 0, 5)); // v5 = lds[tid*8 + 4]
    inner.push(v_add_vv(6, 4, 5));
    inner.extend(ds_enc_w(0x0d, 4, 0, 2, 6, 0, 0)); // lds[tid*8 + 4] = old + b
    inner.push(v_lshlrev_k(7, 2, 0));
    inner.extend(buffer_store_uav(4, 7));

    let mut words = vec![v_lshlrev_k(2, 3, 0)];
    words.extend(v_add_lit(3, 100, 0));
    words.extend(ds_enc_w(0x0d, 0, 0, 2, 3, 0, 0));
    words.push(v_mul24_k(4, 3, 0));
    words.extend(v_add_lit(4, 200, 4));
    words.extend(ds_enc_w(0x0d, 4, 0, 2, 4, 0, 0));
    words.extend([
        0x7D88_0000,
        0xBE8C_246A,
        0xBF88_0000 | (inner.len() as u32),
    ]);
    words.extend_from_slice(&inner);
    words.push(0xBEFE_040C);
    words.push(v_lshlrev_k(2, 3, 0));
    words.extend(ds_enc_w(0x36, 0, 0, 2, 0, 0, 8));
    words.extend(ds_enc_w(0x36, 4, 0, 2, 0, 0, 9));
    words.push(v_lshlrev_k(7, 2, 0));
    words.extend(v_add_lit(7, 256, 7));
    words.extend(buffer_store_uav(8, 7));
    words.push(v_lshlrev_k(7, 2, 0));
    words.extend(v_add_lit(7, 512, 7));
    words.extend(buffer_store_uav(9, 7));

    let native = native_lds64(&words, 2);
    for &active in &[40u32, 64] {
        let Some(out) = run_wave32_lds_on_hardware("lds_lane_private_rtn_atomic", &native, [active, 0], 192) else {
            return;
        };
        for tid in 0..64u32 {
            let active_lane = tid < active;
            let expected_old = if active_lane { 100 + tid } else { 0 };
            let expected_slot0 = if active_lane { 150 + tid } else { 100 + tid };
            let expected_slot1 = if active_lane {
                300 + 4 * tid
            } else {
                200 + 3 * tid
            };
            assert_eq!(out[tid as usize], expected_old, "old tid={tid}");
            assert_eq!(out[(64 + tid) as usize], expected_slot0, "slot0 tid={tid}");
            assert_eq!(out[(128 + tid) as usize], expected_slot1, "slot1 tid={tid}");
        }
    }
}

/// Negative Wave64 hardware test: when a divergent region contains a returning atomic at a
/// shared uniform address, lowering keeps `WaveSize(64)` and does NOT unsafely lower to 32.
#[test]
fn lds_shared_returning_atomic_stays_wave64() {
    let v_mov_k = |d: u8, k: u8| 0x7E00_0200 | (u32::from(d) << 17) | u32::from(128 + k);
    let mut inner = vec![v_mov_k(2, 0), v_mov_k(3, 1)];
    inner.extend(ds_enc_w(0x20, 0, 0, 2, 3, 0, 4));
    inner.extend([0x38u32 << 26 | 0x1Cu32 << 18, 0x80u32 << 24 | 2u32 << 16 | (4 << 8)]);
    let mut words = vec![
        0x7D88_0000,
        0xBE8C_246A,
        0xBF88_0000 | (inner.len() as u32),
    ];
    words.extend_from_slice(&inner);
    words.push(0xBEFE_040C);
    let native = native_lds64(&words, 1);
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let st = structure::structure(&p).expect("structure");
    let res = resource::track(&p, &native.layout, native.stage, Some(&st)).expect("track");
    let io = io::raise(&p, &native).expect("io::raise");
    let was = lower::TEST_HOST_WAVE.replace(Some(32));
    let low = lower::lower(&lower::Parts {
        native: &native,
        p: &p,
        st: &st,
        io: &io,
        res: &res,
        inputs: Vec::new(),
        outputs: Vec::new(),
        prims: Vec::new(),
        mesh_stride: 0,
    })
    .expect("lower");
    lower::TEST_HOST_WAVE.set(was);
    assert_eq!(low.wave_size, Some(64));
}

/// Negative + opt-in hardware test for unproven dynamic write-only LDS in a divergent region:
/// keeps `WaveSize(64)` by default, and lowers/executes as `WaveSize(32)` only when
/// `VICTORY_LDS_WRITE_ONLY_OK=1` is enabled on a 32-lane host.
#[test]
fn lds_unresolved_dynamic_waw_stays_wave64_by_default_and_lowers_only_with_opt_in() {
    let v_mov_k = |d: u8, k: u8| 0x7E00_0200 | (u32::from(d) << 17) | u32::from(128 + k);
    let v_lshlrev_k = |d: u8, sh: u8, s: u8| {
        0x3400_0000 | (u32::from(d) << 17) | (u32::from(s) << 9) | u32::from(128 + sh)
    };
    // `v_mul_hi_u32 v2, v0, v0` evaluates to 0 for `tid` in 0..64 while staying
    // unmodelled in `eval_inst`, producing an unresolved dynamic address (`expr == None`).
    let v_mul_hi_u32 = |d: u8, a: u8, b: u8| -> [u32; 2] {
        [
            (0xD4u32 << 24) | (0x16Au32 << 16) | u32::from(d),
            ((256 + u32::from(b)) << 9) | (256 + u32::from(a)),
        ]
    };

    let mut inner = Vec::new();
    inner.extend(v_mul_hi_u32(2, 0, 0)); // runtime 0, statically `expr == None`
    inner.push(v_mov_k(3, 11));
    inner.push(v_mov_k(4, 22));
    inner.extend(ds_enc_w(0x0d, 0, 0, 2, 3, 0, 0)); // ds_write_b32 [v2], 11
    inner.extend(ds_enc_w(0x0d, 0, 0, 2, 4, 0, 0)); // ds_write_b32 [v2], 22

    let mut words = vec![
        0x7D88_0000,                        // v_cmp_gt_u32 vcc, s0, v0
        0xBE8C_246A,                        // s_and_saveexec_b64 s[12:13], vcc
        0xBF88_0000 | (inner.len() as u32), // s_cbranch_execz
    ];
    words.extend_from_slice(&inner);
    words.push(0xBEFE_040C); // s_mov_b64 exec, s[12:13]
    words.push(v_mov_k(2, 0));
    words.extend(ds_enc_w(0x36, 0, 0, 2, 0, 0, 5)); // v5 = lds[0]
    words.push(v_lshlrev_k(7, 2, 0));
    words.extend(buffer_store_uav(5, 7));

    let native = native_lds64(&words, 1);

    // 1. Default (`VICTORY_LDS_WRITE_ONLY_OK` off): MUST stay Wave64.
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let st = structure::structure(&p).expect("structure");
    let res = resource::track(&p, &native.layout, native.stage, Some(&st)).expect("track");
    let io = io::raise(&p, &native).expect("io::raise");
    let was = lower::TEST_HOST_WAVE.replace(Some(32));
    let low_default = super::lds::with_test_write_only_ok(false, || {
        lower::lower(&lower::Parts {
            native: &native,
            p: &p,
            st: &st,
            io: &io,
            res: &res,
            inputs: Vec::new(),
            outputs: Vec::new(),
            prims: Vec::new(),
            mesh_stride: 0,
        })
        .expect("lower")
    });
    lower::TEST_HOST_WAVE.set(was);
    assert_eq!(
        low_default.wave_size,
        Some(64),
        "unresolved dynamic write-only LDS must stay Wave64 by default"
    );

    // 2. Opt-in (`VICTORY_LDS_WRITE_ONLY_OK=1`): lowers to Wave32 and runs on hardware D3D12.
    let out = super::lds::with_test_write_only_ok(true, || {
        run_wave32_lds_on_hardware("lds_unresolved_dynamic_waw_opt_in", &native, [64, 0], 64)
    });
    if let Some(out) = out {
        for tid in 0..64usize {
            assert_eq!(out[tid], 22, "tid={tid}");
        }
    }
}

/// Tile compute shader LDS pattern: thread 0 alone stores the tile's starting maximum (0,
/// dword 0) and minimum (-1, dword 1), then every thread `ds_max_u32`s and `ds_min_u32`s its
/// key in and reads both back. `max_start` replaces the 0; `stray` adds a dynamic-address
/// write; `atomics: false` omits the atomics.
fn tile_min_max(max_start: u32, stray: bool, atomics: bool) -> NativeProgram {
    let mut body = vec![
        0xBE8C_047E,           // s_mov_b64 s[12:13], exec
        0x7D92_0080,           // v_cmpx_eq_u32 exec, 0, v0
        0x7E06_02FF,
        max_start,             // v_mov_b32 v3, max_start
        0x7E08_02C1,           // v_mov_b32 v4, -1
        0x7E0A_0280,           // v_mov_b32 v5, 0
        0xD838_0100,
        0x0004_0305,           // ds_write2_b32 v5, v3, v4 offset1:1
        0xBEFE_040C,           // s_mov_b64 exec, s[12:13]
        0x7E0A_0280,           // v_mov_b32 v5, 0
    ];
    if stray {
        body.extend([0xD834_0000, 0x0000_0000]); // ds_write_b32 v0, v0
    }
    if atomics {
        body.extend([
            0xD81C_0004,
            0x0000_0005, // ds_min_u32 v5, v0 offset:4
            0xD820_0000,
            0x0000_0005, // ds_max_u32 v5, v0
        ]);
    }
    body.extend([0xD8DC_0100, 0x0600_0005]); // ds_read2_b32 v[6:7], v5 offset1:1
    body.extend([
        0x38 << 26 | 0x1C << 18,
        0x80 << 24 | 2 << 16 | 6 << 8, // buffer_store_dword v6, off, s[8:11], 0
    ]);
    let mut program = native(&body);
    if let StageIo::Cs(cs) = &mut program.io {
        cs.rsrc2 |= 1 << 15;
    }
    program
}

#[test]
fn accumulator_inits_are_hoisted_to_the_start() {
    let hoists = |program: NativeProgram| {
        let p = crate::spill::build(&program).unwrap();
        lower::lds_init_hoists(&p, 128)
    };
    assert_eq!(hoists(tile_min_max(0, false, true)), [(0, 0), (1, u32::MAX)]);
    // A start value that is not the maximum's identity stays unhoisted.
    assert_eq!(hoists(tile_min_max(5, false, true)), [(1, u32::MAX)]);
    // Plain stores without atomics are not accumulators.
    assert_eq!(hoists(tile_min_max(0, false, false)), []);
    // Any dynamic-address write prevents hoisting.
    assert_eq!(hoists(tile_min_max(0, true, true)), []);
    // The shader still lowers and passes DXIL validation.
    let program = tile_min_max(0, false, true);
    let p = crate::spill::build(&program).unwrap();
    let st = structure::structure(&p).unwrap();
    let res = resource::track(&p, &program.layout, program.stage, Some(&st)).unwrap();
    let io = io::raise(&p, &program).unwrap();
    let shader = lower::lower(&lower::Parts {
        native: &program,
        p: &p,
        st: &st,
        io: &io,
        res: &res,
        inputs: vec![],
        outputs: vec![],
        prims: vec![],
        mesh_stride: 0,
    })
    .unwrap();
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        let mut dxil = shader.dxil.clone();
        v.validate(&mut dxil).unwrap();
    }
}

/// A select on a lane mask held as a number takes the lane's own bit of it, so the program
/// needs the console's lanes, as one reading the mask through a guard or as data does. It
/// was lowered without them: in a release build each lane took the bit of its host lane
/// (with no wave size, whatever the host's waves are); a debug build stopped on the
/// assertion in `cross_lane`.
#[test]
fn a_select_on_a_mask_held_as_a_number_keeps_the_consoles_lanes() {
    let words = [
        0xBEEA_03FF, // s_mov_b32 vcc_lo, 0x55555555 (every other lane)
        0x5555_5555,
        0x7E0A_0281, // v_mov_b32 v5, 1
        0x0200_0A80, // v_cndmask_b32 v0, 0, v5, vcc_lo
        0x38 << 26 | 0x1C << 18,
        0x80 << 24 | 2 << 16, // buffer_store_dword v0, off, s[8:11], 0
    ];
    // 64 threads in waves of 32: two console waves, and no LDS
    let native = native_of(&words, false, 64);
    let p = crate::spill::build(&native).expect("build");
    let (wave, _) = lowered_with_wave(&native, &p, &HashSet::new());
    assert_eq!(wave, Some(32));
}

/// One console wave (64 threads) run as two host waves of 32: a per-lane loop (lane t adds 1
/// to its sum (t >> 4) + 1 times), then `if ((t & 31) < s1)` the lane writes its sum to LDS
/// and adds that of lane t ^ 32, in the other host wave. Per lane, that exchange stands where
/// not every lane runs: the lowering asks for 64-lane waves and names the `if`, whose branch
/// [`super::widen`] then takes wave-wide, for waves of 32.
/// The retry of [`super::emit_program`] that takes the loop's branches by each host wave
/// together still asks for 64 lanes here (the loop is not what needs them). It took the
/// first lowering's named blocks with it, so `widen` saw none and gave up at waves of 64,
/// which a 32-lane host refuses ("no wave32 lowering for this wave64 program").
#[test]
fn a_loop_retry_that_still_needs_64_lanes_leaves_the_widening_its_blocks() {
    let words = [
        0x3402_0082, // v_lshlrev_b32 v1, 2, v0: this lane's LDS dword
        0x3A06_00A0, // v_xor_b32 v3, 32, v0
        0x3406_0682, // v_lshlrev_b32 v3, 2, v3: the partner lane's (other host wave)
        0x4A04_0000, // v_add_nc_u32 v2, s0, v0: the sum starts at s0 + t
        0x2C0E_0084, // v_lshrrev_b32 v7, 4, v0
        0x4A0E_0E81, // v_add_nc_u32 v7, 1, v7: rounds (t >> 4) + 1
        0x7E0A_0280, // v_mov_b32 v5, 0
        0xBE8E_047E, // s_mov_b64 s[14:15], exec
        0x4A04_0481, // loop: v_add_nc_u32 v2, 1, v2
        0x4A0A_0A81, // v_add_nc_u32 v5, 1, v5
        0x7DA8_0B07, // v_cmpx_gt_u32 exec, v7, v5: the lanes with rounds left
        0xBF89_FFFC, // s_cbranch_execnz loop
        0xBEFE_040E, // s_mov_b64 exec, s[14:15]
        0x3610_009F, // v_and_b32 v8, 31, v0
        0x7D88_1001, // v_cmp_gt_u32 vcc, s1, v8
        0xBE8C_246A, // s_and_saveexec_b64 s[12:13], vcc
        0xBF88_0006, // s_cbranch_execz past
        0xD834_0000,
        0x0000_0201, // ds_write_b32 v1, v2
        0xD8D8_0000,
        0x0400_0003, // ds_read_b32 v4, v3
        0xBF8C_C07F, // s_waitcnt lgkmcnt(0)
        0x4A04_0902, // v_add_nc_u32 v2, v2, v4
        0xBEFE_040C, // past: s_mov_b64 exec, s[12:13]
        0xE070_1000,
        0x8002_0201, // buffer_store_dword v2, v1, s[8:11], 0 offen
    ];
    let mut native = native_of(&words, true, 64);
    if let StageIo::Cs(cs) = &mut native.io {
        cs.rsrc2 |= 1 << 15; // 512 bytes of LDS
    }
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let st = structure::structure(&p).expect("structure");
    assert!(!lower::loop_branches(&p, &st).is_empty(), "a per-lane loop for the retry to take");
    let bytes = crate::dxbc::build(&[]);
    let c = super::Container::parse(&bytes).expect("an empty container");
    let was = lower::TEST_HOST_WAVE.replace(Some(32));
    lower::take_needs();
    let widened = super::widen(&c, &native, &p, false, super::WidenMode::All, false);
    lower::take_needs();
    lower::TEST_HOST_WAVE.set(was);
    let (shader, wave) = widened.expect("widened");
    assert_eq!(wave, Some(32), "the `if` taken wave-wide: waves of 32");
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        let mut copy = shader.dxil.clone();
        v.validate(&mut copy).expect("DXIL validation failed");
    }
    // the console: the wave's lanes in step, writes before reads
    let console = |s0: u32, s1: u32| {
        let looped: Vec<u32> = (0..64u32).map(|t| s0.wrapping_add(t).wrapping_add((t >> 4) + 1)).collect();
        (0..64u32)
            .map(|t| {
                let mine = looped[t as usize];
                if (t & 31) < s1 { mine.wrapping_add(looped[(t ^ 32) as usize]) } else { mine }
            })
            .collect::<Vec<u32>>()
    };
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(host) = Host::new(false) else {
        eprintln!("no SM 6.6 hardware device; not run");
        return;
    };
    let (root, pso) = match host.compute_pipeline(&shader) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("the hardware device does not take this program: {e}; not run");
            return;
        }
    };
    for (s0, s1) in [(0u32, 32u32), (1000, 0), (7, 20), (0xFFFF_FF00, 1)] {
        let mut ud = vec![0u32; shader.user_data_dwords().max(1) as usize];
        for u in &shader.user_data {
            match (u.root, u.slot, u.dword) {
                (RootType::Constants, 0, 0) => ud[u.index as usize] = s0,
                (RootType::Constants, 0, 1) => ud[u.index as usize] = s1,
                _ => {}
            }
        }
        let out = host
            .dispatch(
                &root,
                &pso,
                &Dispatch {
                    roots: vec![(0, Root::Constants(ud))],
                    views: &[View::RawUav(64)],
                    samplers: &[],
                    groups: [1, 1, 1],
                },
            )
            .unwrap_or_else(|e| panic!("dispatch failed: {e}"));
        assert_eq!(&out[0][..64], &console(s0, s1)[..], "s0 = {s0:#x}, s1 = {s1}");
    }
    eprintln!("ran on the hardware device: the loop, then both halves' exchange, as the console runs them");
}

/// The structure builder's group prefix sums (wave64, 256 or 512 threads),
/// words 0x14c..0x210 as the console compiler made them: each wave's last lane
/// parks its total in shared memory, a barrier, then every wave but the first
/// adds up the totals of the waves before it in a loop over a lane test
/// (`v_cmpx_eq_u32 exec, s18, v7`) that carries the running sum in `s17` with a
/// `v_readfirstlane_b32` of `s17 + lds[s18 * 4]`. `addr` is the register the
/// loop's `ds_read_b32` takes its address from: v8 (the program's,
/// `v_mov_b32 v8, s16`) or v0 (a per-lane address, to test refusal).
fn prefix_sum_words(addr: u32) -> Vec<u32> {
    vec![
        0x7E0C_0300, // v_mov_b32 v6, v0 (the lane's own partial sum)
        0x7E0E_0300, // v_mov_b32 v7, v0
        0xBE80_0380, // 14c s_mov_b32 s0, 0
        0xBE81_03C1, // 150 s_mov_b32 s1, -1
        0x4A0C_0D07, // 154 v_add_nc_u32 v6, v7, v6
        0xD765_0007, // 158 v_mbcnt_lo_u32_b32 v7, -1, 0
        0x0001_00C1,
        0xD760_0006, // 160 v_readlane_b32 s6, v6, 31
        0x0001_3F06,
        0xD766_0009, // 168 v_mbcnt_hi_u32_b32 v9, -1, v7
        0x0002_0EC1,
        0x2C0E_0086, // 170 v_lshrrev_b32 v7, 6, v0 (the console wave's number in the group)
        0xD501_0008, // 174 v_cndmask_b32 v8, 0, s6, s[0:1]
        0x0000_0C80,
        0xBE80_047E, // 17c s_mov_b64 s[0:1], exec
        0x4A0C_0D08, // 180 v_add_nc_u32 v6, v8, v6
        0x7DA4_12BF, // 184 v_cmpx_eq_u32 exec, 63, v9 (the wave's last lane)
        0x3410_0E82, // 188 v_lshlrev_b32 v8, 2, v7
        0xD834_0000, // 18c ds_write_b32 v8, v6 (the wave's total)
        0x0000_0608,
        0xBEFE_0400, // 194 s_mov_b64 exec, s[0:1]
        0xBF8C_C07F, // 198 s_waitcnt lgkmcnt(0)
        0xBF8A_0000, // 19c s_barrier
        0xBF80_0000, // 1a0 (pad)
        0xBF80_0000,
        0x7E10_0280, // 1a8 v_mov_b32 v8, 0
        0xBE80_047E, // 1ac s_mov_b64 s[0:1], exec
        0x7DAA_0E80, // 1b0 v_cmpx_ne_u32 exec, 0, v7 (every wave but the first)
        0xBF88_0014, // 1b4 s_cbranch_execz 0x208
        0xBE82_047E, // 1b8 s_mov_b64 s[2:3], exec
        0xBE86_047E, // 1bc s_mov_b64 s[6:7], exec
        0xBE92_0380, // 1c0 s_mov_b32 s18, 0
        0xBE91_0380, // 1c4 s_mov_b32 s17, 0
        0xBF82_0003, // 1c8 s_branch 0x1d8
        0xBF80_0000, // 1cc (pad)
        0x87FE_0610, // 1d0 s_and_b64 exec, s[16:17], s[6:7]
        0x7E22_0508, // 1d4 v_readfirstlane_b32 s17, v8 (the running sum)
        0x8F10_8212, // 1d8 s_lshl_b32 s16, s18, 2
        0x8112_8112, // 1dc s_add_i32 s18, s18, 1
        0x7E10_0210, // 1e0 v_mov_b32 v8, s16
        0xD8D8_0000, // 1e4 ds_read_b32 v8, v{addr}
        0x0800_0000 | addr,
        0xBF8C_C07F, // 1ec s_waitcnt lgkmcnt(0)
        0x4A10_1011, // 1f0 v_add_nc_u32 v8, s17, v8
        0xBE90_047E, // 1f4 s_mov_b64 s[16:17], exec
        0x7DA4_0E12, // 1f8 v_cmpx_eq_u32 exec, s18, v7
        0xBF80_0000, // 1fc s_nop 0
        0x8A86_7E06, // 200 s_andn2_b64 s[6:7], s[6:7], exec
        0xBF85_FFF2, // 204 s_cbranch_scc1 0x1d0
        0xBEFE_0400, // 208 s_mov_b64 exec, s[0:1]
        0x4A0C_0D08, // 20c v_add_nc_u32 v6, v8, v6
        0x3402_0082, // v_lshlrev_b32 v1, 2, v0
        0xD834_0040, // ds_write_b32 v1, v6 offset:64 (keeps the sum live)
        0x0000_0601,
        S_ENDPGM,
    ]
}

fn lower_wave64_on_32(words: &[u32], threads: u32) -> Result<lower::Lowered, ShaderError> {
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let native = NativeProgram {
        stage: HwStage::Cs,
        wave64: true,
        vgprs: 256,
        layout: vec![],
        used: vec![],
        io: StageIo::Cs(ComputeIo {
            rsrc2: 5 << 15, // 2560 bytes: the totals and one dword a thread
            threads: [threads, 1, 1],
        }),
        code,
    };
    let p = ir::build(&native.code, true, 256).unwrap();
    let st = structure::structure(&p).unwrap();
    let res = resource::track(&p, &native.layout, native.stage, Some(&st)).unwrap();
    let io = io::raise(&p, &native).unwrap();
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let prev = lower::TEST_HOST_WAVE.replace(Some(32));
    let out = lower::lower(&lower::Parts {
        native: &native,
        p: &p,
        st: &st,
        io: &io,
        res: &res,
        inputs: vec![],
        outputs: vec![],
        prims: vec![],
        mesh_stride: 0,
    });
    lower::TEST_HOST_WAVE.set(prev);
    out
}

#[test]
fn the_builders_prefix_sum_lowers_exactly_on_32_lane_waves() {
    for threads in [256, 512] {
        if let Err(e) = lower_wave64_on_32(&prefix_sum_words(8), threads) {
            panic!("{threads} threads: the builder's prefix sum must lower on 32-lane waves, got: {e}");
        }
    }
}

#[test]
fn a_first_lane_read_of_a_per_lane_shared_memory_read_is_still_refused() {
    let err = lower_wave64_on_32(&prefix_sum_words(0), 256)
        .err()
        .expect("a per-lane shared-memory read must not count as uniform")
        .to_string();
    assert!(err.contains("a first-lane read where not every lane runs"), "got: {err}");
}

#[test]
fn a_first_lane_read_of_a_uniform_shared_memory_read_lowers_on_wave32() {
    let make = |addr: u32| {
        vec![
            0xBE90_0380, // s_mov_b32 s16, 0
            0xBE91_0380, // s_mov_b32 s17, 0
            0xD760_0004, // v_readlane_b32 s4, v0, 0 (halves exchange)
            0x0001_0100,
            0x7D88_0081, // v_cmp_gt_u32_e32 vcc, 1, v0
            0xBE86_246A, // s_and_saveexec_b64 s[6:7], vcc
            0xBF88_0005, // s_cbranch_execz -> restore exec
            0x7E02_0210, // v_mov_b32 v1, s16
            0xD8D8_0000, // ds_read_b32 v2, v{addr}
            0x0200_0000 | addr,
            0x4A10_0411, // v_add_nc_u32 v8, s17, v2
            0x7E22_0508, // v_readfirstlane_b32 s17, v8
            0xBEFE_0406, // s_mov_b64 exec, s[6:7]
            0x8011_0411, // s_add_u32 s17, s17, s4
            0x7E06_0211, // v_mov_b32 v3, s17
            0xD834_0000, // ds_write_b32 v0, v3
            0x0000_0300,
            S_ENDPGM,
        ]
    };
    if let Err(e) = lower_wave64_on_32(&make(1), 128) {
        panic!("a uniform ds_read_b32 plus a scalar must count as uniform, got: {e}");
    }
    let err = lower_wave64_on_32(&make(0), 128)
        .err()
        .expect("per-lane ds_read_b32 must be refused")
        .to_string();
    assert!(err.contains("a first-lane read where not every lane runs"), "got: {err}");
}

#[test]
fn the_builders_prefix_sum_lowers_and_validates_as_a_spilled_dispatch_x_program() {
    // Spilled user-data table (s[0:1], user data 16), so DispatchX counts
    // threads (`USER_DISPATCH_THREADS_X`) and threads past the count stay
    // under `partial_active` for the barrier and two-wave exchange.
    let words = prefix_sum_words(8);
    let native = NativeProgram {
        stage: HwStage::Cs,
        wave64: true,
        vgprs: 256,
        layout: vec![RootParam {
            root: RootType::Constants,
            table_offset_dwords: 0,
            sgprs: 1,
            base_register: 0,
            user_data: 16,
            slot: 0,
        }],
        used: vec![],
        io: StageIo::Cs(ComputeIo {
            rsrc2: 2 << 1 | 5 << 15, // s[0:1]: spilled table pointer; 2560 bytes LDS
            threads: [256, 1, 1],
        }),
        code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
    };
    assert!(crate::spill::is_spilled(&native));
    let p = crate::spill::build(&native).expect("spill::build");
    let st = structure::structure(&p).expect("structure");
    let res = resource::track(&p, &native.layout, native.stage, Some(&st)).expect("resource::track");
    let io = io::raise(&p, &native).expect("io::raise");
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let prev = lower::TEST_HOST_WAVE.replace(Some(32));
    let out = lower::lower(&lower::Parts {
        native: &native,
        p: &p,
        st: &st,
        io: &io,
        res: &res,
        inputs: vec![],
        outputs: vec![],
        prims: vec![],
        mesh_stride: 0,
    });
    lower::TEST_HOST_WAVE.set(prev);
    let out = out.unwrap_or_else(|e| panic!("spilled prefix sum must lower on 32-lane waves, got: {e}"));
    let counts = RootType::Other(super::USER_DISPATCH_THREADS_X);
    assert!(
        out.user_data.iter().any(|u| u.root == counts && u.dword == 256),
        "the program does not take the DispatchX thread count of x"
    );
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        let mut copy = out.dxil.clone();
        v.validate(&mut copy).unwrap_or_else(|e| panic!("DXIL validation failed: {e}"));
    }
}

/// Spilled 64-thread wave64 compute program dispatched with a thread count
/// (`USER_DISPATCH_THREADS_X`): stores `(bit count of EXEC on entry, wave OR of
/// 1 << (lane >> 1))` at `uav[lane * 2..]`. On 64-lane waves threads past the
/// count return at entry; on 32-lane waves they stay under `partial_active`
/// for the two-wave exchange while excluded from the ballot, wave OR, and store.
#[test]
fn threads_past_a_dispatch_x_count_do_nothing() {
    let mut words = vec![
        // The spilled table's descriptor-table offset (user data 16) from s[0:1] + 0.
        0x8703_FF01,
        0x0000_00FF, // s_and_b32 s3, s1, 0xff
        0xBE82_0300, // s_mov_b32 s2, s0
        0x3D << 26 | 4 << 6 | 1,
        125 << 25,   // s_load_dword s4, s[2:3], 0
        0xBE85_0380, // s_mov_b32 s5, 0
        0x3D << 26 | 0x02 << 18 | 8 << 6 | 2,
        125 << 25,   // s_load_dwordx4 s[8:11], s[4:5], 0
        0xBE86_107E, // s_bcnt1_i32_b64 s6, exec
        0x7E0A_0281, // v_mov_b32 v5, 1
        0x2C0C_0081, // v_lshrrev_b32 v6, 1, v0
        0x340E_0B06, // v_lshlrev_b32 v7, v6, v5
    ];
    words.extend_from_slice(&super::wave::WAVE_OR_V7_TO_S7);
    words.extend_from_slice(&[
        0x3402_0083, // v_lshlrev_b32 v1, 3, v0 (8 bytes a lane)
        0x7E04_0206, // v_mov_b32 v2, s6
        0x7E06_0207, // v_mov_b32 v3, s7
        0x38 << 26 | 0x1D << 18 | 1 << 12,
        0x80 << 24 | 2 << 16 | 2 << 8 | 1, // buffer_store_dwordx2 v[2:3], v1, s[8:11], 0 offen
        S_ENDPGM,
    ]);
    let native = NativeProgram {
        stage: HwStage::Cs,
        wave64: true,
        vgprs: 16,
        layout: vec![RootParam {
            root: RootType::Table,
            table_offset_dwords: 0,
            sgprs: 1,
            base_register: 0,
            user_data: 16,
            slot: 0,
        }],
        used: vec![UsedResource {
            kind: ResourceType::Uav,
            root: RootType::Table,
            table_offset_dwords: 0,
            lower_bound: 0,
            stride: 0,
            dwords: 4,
            user_data: 16,
            slot: 0,
        }],
        io: StageIo::Cs(ComputeIo {
            rsrc2: 2 << 1, // s[0:1]: the spilled table's pointer
            threads: [64, 1, 1],
        }),
        code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
    };
    assert!(crate::spill::is_spilled(&native));
    let p = crate::spill::build(&native).expect("spill::build");
    let st = structure::structure(&p).expect("structure");
    let res = resource::track(&p, &native.layout, native.stage, Some(&st)).expect("resource::track");
    let io = io::raise(&p, &native).expect("io::raise");
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let host = Host::new(false).ok();
    let counts = RootType::Other(super::USER_DISPATCH_THREADS_X);
    for host_wave in [64u32, 32] {
        let was = lower::TEST_HOST_WAVE.replace(Some(host_wave));
        let lowered = lower::lower(&lower::Parts {
            native: &native,
            p: &p,
            st: &st,
            io: &io,
            res: &res,
            inputs: Vec::new(),
            outputs: Vec::new(),
            prims: Vec::new(),
            mesh_stride: 0,
        });
        lower::TEST_HOST_WAVE.set(was);
        let lowered = lowered.unwrap_or_else(|e| panic!("lower (waves of {host_wave}): {e}"));
        assert!(
            lowered.user_data.iter().any(|u| u.root == counts && u.dword == 64),
            "waves of {host_wave}: the program does not take the thread count of x"
        );
        let shader = HostShader {
            ray_queries: Default::default(),
            stage: HwStage::Cs,
            dxil: lowered.dxil,
            user_data: lowered.user_data,
            samplers: lowered.samplers,
            static_samplers: Vec::new(),
            root_cbvs: lowered.root_cbvs,
            root_srvs: lowered.root_srvs,
            root_uavs: lowered.root_uavs,
            root_indexed_views: res.root_indexed_views.clone(),
        };
        if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
            let mut copy = shader.dxil.clone();
            v.validate(&mut copy)
                .unwrap_or_else(|e| panic!("DXIL validation failed (waves of {host_wave}): {e}"));
        }
        let Some(host) = host.as_ref() else { continue };
        let Ok((root, pso)) = host.compute_pipeline(&shader) else {
            eprintln!("the hardware device does not take the waves-of-{host_wave} form; not run");
            continue;
        };
        // (count, threads that run, their wave OR: bits 0..ceil(n / 2))
        for (count, active, or) in [(45u32, 45usize, 0x007F_FFFFu32), (1, 1, 1), (0, 64, u32::MAX)] {
            let mut ud = vec![0u32; shader.user_data_dwords().max(1) as usize];
            for u in shader.user_data.iter().filter(|u| u.root == counts && u.dword == 64) {
                ud[u.index as usize] = count;
            }
            let out = host
                .dispatch(
                    &root,
                    &pso,
                    &Dispatch {
                        roots: vec![(0, Root::Constants(ud))],
                        views: &[View::RawUav(128)],
                        samplers: &[],
                        groups: [1, 1, 1],
                    },
                )
                .unwrap_or_else(|e| panic!("dispatch failed (waves of {host_wave}, count {count}): {e}"));
            for lane in 0..64 {
                let got = (out[0][lane * 2], out[0][lane * 2 + 1]);
                let expected = if lane < active { (active as u32, or) } else { (0, 0) };
                assert_eq!(got, expected, "waves of {host_wave}, count {count}, lane {lane}");
            }
        }
    }
}

/// Spilled 64-thread wave64 compute program dispatched with a thread count
/// (`USER_DISPATCH_THREADS_X`): saves EXEC with `s_or_saveexec_b64`, zeroes
/// inactive lanes with `v_cndmask_b32`, runs a 64-lane DPP + readlane prefix
/// sum and reads lane 63's wave total, then restores EXEC across a block
/// boundary (so `v_cndmask_b32` lowers directly rather than collapsing into a
/// single-block whole-wave section) and stores `(prefix, total)` per active
/// lane. On 32-lane hosts, threads past the count stay live under
/// `partial_active` for the two-wave exchange, so `v_cndmask_b32` must
/// intersect saved EXEC with `partial_active` or lanes `>= count` pollute the
/// wave total.
#[test]
fn cndmask_saved_exec_respects_dispatch_x_partial_active() {
    let dpp_row_shr = |shift: u32| -> [u32; 2] {
        [
            0x4A0A_0AFA, // v_add_nc_u32_dpp v5, v5, v5 ...
            0xFF08_0005 | ((0x110 + shift) << 8), // row_shr:shift row_mask:0xf bank_mask:0xf bound_ctrl:1
        ]
    };
    let mut words = vec![
        // The spilled table's descriptor-table offset (user data 16) from s[0:1] + 0.
        0x8703_FF01,
        0x0000_00FF, // s_and_b32 s3, s1, 0xff
        0xBE82_0300, // s_mov_b32 s2, s0
        0x3D << 26 | 4 << 6 | 1,
        125 << 25,   // s_load_dword s4, s[2:3], 0
        0xBE85_0380, // s_mov_b32 s5, 0
        0x3D << 26 | 0x02 << 18 | 8 << 6 | 2,
        125 << 25,   // s_load_dwordx4 s[8:11], s[4:5], 0
        // Each lane starts with lane + 1 (1..=64).
        0x4A0A_0081, // v_add_nc_u32 v5, 1, v0
        // Enable all 64 lanes, saving entry EXEC in s[12:13], then zero inactive lanes.
        0xBE8C_25C1, // s_or_saveexec_b64 s[12:13], -1
        0xD501_0005,
        0x80 | (261 << 9) | (12 << 18), // v_cndmask_b32 v5, 0, v5, s[12:13]
    ];
    // 16-lane row inclusive prefix sum via DPP.
    for shift in [1u32, 2, 4, 8] {
        words.extend_from_slice(&dpp_row_shr(shift));
    }
    // Propagate row totals across rows 1, 2, and 3, then read lane 63's total.
    words.extend_from_slice(&[
        0xD760_0006,
        261 | ((128 + 15) << 9), // v_readlane_b32 s6, v5, 15
        0xBE8E_03FF,
        0xFFFF_0000, // s_mov_b32 s14, 0xffff0000
        0xBE8F_0380, // s_mov_b32 s15, 0
        0xD501_0006,
        0x80 | (6 << 9) | (14 << 18), // v_cndmask_b32 v6, 0, s6, s[14:15]
        0x4A0A_0B06,                  // v_add_nc_u32 v5, v6, v5
        0xD760_0006,
        261 | ((128 + 31) << 9), // v_readlane_b32 s6, v5, 31
        0xBE8E_0380, // s_mov_b32 s14, 0
        0xBE8F_03FF,
        0x0000_FFFF, // s_mov_b32 s15, 0x0000ffff
        0xD501_0006,
        0x80 | (6 << 9) | (14 << 18), // v_cndmask_b32 v6, 0, s6, s[14:15]
        0x4A0A_0B06,                  // v_add_nc_u32 v5, v6, v5
        0xD760_0006,
        261 | ((128 + 47) << 9), // v_readlane_b32 s6, v5, 47
        0xBE8E_0380, // s_mov_b32 s14, 0
        0xBE8F_03FF,
        0xFFFF_0000, // s_mov_b32 s15, 0xffff0000
        0xD501_0006,
        0x80 | (6 << 9) | (14 << 18), // v_cndmask_b32 v6, 0, s6, s[14:15]
        0x4A0A_0B06,                  // v_add_nc_u32 v5, v6, v5
        0xD760_0007,
        261 | ((128 + 63) << 9), // v_readlane_b32 s7, v5, 63
        // Restore EXEC in a separate basic block so `v_cndmask_b32` lowers directly.
        0xBF82_0000, // s_branch +0
        0xBEFE_040C, // s_mov_b64 exec, s[12:13]
        0x3402_0083, // v_lshlrev_b32 v1, 3, v0 (8 bytes a lane)
        0x7E04_0305, // v_mov_b32 v2, v5 (inclusive prefix sum)
        0x7E06_0207, // v_mov_b32 v3, s7 (wave total from lane 63)
        0x38 << 26 | 0x1D << 18 | 1 << 12,
        0x80 << 24 | 2 << 16 | 2 << 8 | 1, // buffer_store_dwordx2 v[2:3], v1, s[8:11], 0 offen
        S_ENDPGM,
    ]);
    let native = NativeProgram {
        stage: HwStage::Cs,
        wave64: true,
        vgprs: 16,
        layout: vec![RootParam {
            root: RootType::Table,
            table_offset_dwords: 0,
            sgprs: 1,
            base_register: 0,
            user_data: 16,
            slot: 0,
        }],
        used: vec![UsedResource {
            kind: ResourceType::Uav,
            root: RootType::Table,
            table_offset_dwords: 0,
            lower_bound: 0,
            stride: 0,
            dwords: 4,
            user_data: 16,
            slot: 0,
        }],
        io: StageIo::Cs(ComputeIo {
            rsrc2: 2 << 1, // s[0:1]: the spilled table's pointer
            threads: [64, 1, 1],
        }),
        code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
    };
    assert!(crate::spill::is_spilled(&native));
    let p = crate::spill::build(&native).expect("spill::build");
    let st = structure::structure(&p).expect("structure");
    let res = resource::track(&p, &native.layout, native.stage, Some(&st)).expect("resource::track");
    let io = io::raise(&p, &native).expect("io::raise");
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let counts = RootType::Other(super::USER_DISPATCH_THREADS_X);
    for host_wave in [64u32, 32] {
        let was = lower::TEST_HOST_WAVE.replace(Some(host_wave));
        let lowered = lower::lower(&lower::Parts {
            native: &native,
            p: &p,
            st: &st,
            io: &io,
            res: &res,
            inputs: Vec::new(),
            outputs: Vec::new(),
            prims: Vec::new(),
            mesh_stride: 0,
        });
        lower::TEST_HOST_WAVE.set(was);
        let lowered = lowered.unwrap_or_else(|e| panic!("lower (waves of {host_wave}): {e}"));
        assert!(
            lowered.user_data.iter().any(|u| u.root == counts && u.dword == 64),
            "waves of {host_wave}: the program does not take the thread count of x"
        );
        let shader = HostShader {
            stage: HwStage::Cs,
            dxil: lowered.dxil,
            user_data: lowered.user_data,
            samplers: lowered.samplers,
            static_samplers: Vec::new(),
            root_cbvs: lowered.root_cbvs,
            root_srvs: lowered.root_srvs,
            root_uavs: lowered.root_uavs,
            root_indexed_views: res.root_indexed_views.clone(),
            ray_queries: Default::default(),
        };
        if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
            let mut copy = shader.dxil.clone();
            v.validate(&mut copy)
                .unwrap_or_else(|e| panic!("DXIL validation failed (waves of {host_wave}): {e}"));
        }
        for (label, warp) in [("hardware", false), ("warp", true)] {
            let Ok(host) = Host::new(warp) else { continue };
            let Ok((root, pso)) = host.compute_pipeline(&shader) else {
                eprintln!("{label} does not take the waves-of-{host_wave} form; not run");
                continue;
            };
            for (count, active) in [(5u32, 5usize), (37, 37), (0, 64)] {
                let mut ud = vec![0u32; shader.user_data_dwords().max(1) as usize];
                for u in shader.user_data.iter().filter(|u| u.root == counts && u.dword == 64) {
                    ud[u.index as usize] = count;
                }
                let out = host
                    .dispatch(
                        &root,
                        &pso,
                        &Dispatch {
                            roots: vec![(0, Root::Constants(ud))],
                            views: &[View::RawUav(128)],
                            samplers: &[],
                            groups: [1, 1, 1],
                        },
                    )
                    .unwrap_or_else(|e| {
                        panic!("dispatch failed ({label}, waves of {host_wave}, count {count}): {e}")
                    });
                let total = (active * (active + 1) / 2) as u32;
                for lane in 0..64 {
                    let got = (out[0][lane * 2], out[0][lane * 2 + 1]);
                    let expected = if lane < active {
                        (((lane + 1) * (lane + 2) / 2) as u32, total)
                    } else {
                        (0, 0)
                    };
                    assert_eq!(
                        got, expected,
                        "{label}, waves of {host_wave}, count {count}, lane {lane}"
                    );
                }
            }
        }
    }
}

/// Synthetic fixed-lane broadcast into one UAV dword per thread.
/// Every source is a nonzero base plus the thread index, not a uniform value.
fn nv05d1_lane_read_program(
    wave64: bool,
    threads: u32,
    lane: u32,
    whole_wave: bool,
) -> NativeProgram {
    let mov = |dst: u32, src: u32| {
        0x7E00_0200 | dst << 17 | src
    };

    let mut body = vec![
        0x4A0E_00FF, 0x1234_0000, // v_add_nc_u32 v7, 0x12340000, v0
    ];

    if whole_wave {
        body.push(if wave64 {
            0xBE8C_25C1 // s_or_saveexec_b64 s[12:13], -1
        } else {
            0xBE8C_3DC1 // s_or_saveexec_b32 s12, -1
        });
    }

    body.extend([
        0xD760_0006,
        263 | ((128 + lane) << 9),
        // v_readlane_b32 s6, v7, lane
    ]);

    if whole_wave {
        body.push(if wave64 {
            0xBEFE_040C // s_mov_b64 exec, s[12:13]
        } else {
            0xBEFE_030C // s_mov_b32 exec_lo, s12
        });
    }

    body.extend([
        mov(8, 6),   // v_mov_b32 v8, s6
        mov(10, 263), // ordinary vector use of v7
        0x3412_0082, // v_lshlrev_b32 v9, 2, v0
    ]);

    body.extend(buffer_store_uav(8, 9));

    native_of(&body, wave64, threads)
}

#[test]
fn nv05d1_native_readlane_gpu_reference() {
    for (wave64, threads, lane) in [
        (false, 32, 0),
        (false, 32, 15),
        (false, 32, 31),
        (true, 64, 0),
        (true, 64, 31),
        (true, 64, 32),
        (true, 64, 63),
    ] {
        let native = nv05d1_lane_read_program(
            wave64, threads, lane, false
        );

        let p = ir::build(
            &native.code,
            native.wave64,
            native.vgprs,
        ).expect("IR");

        assert!(
            p.blocks.iter()
                .flat_map(|b| &b.insts)
                .any(|i| i.name() == "v_readlane_b32"),
            "fixed-lane read must survive IR unspill"
        );

        let shader = lowered_on(
            &native,
            &p,
            &HashSet::new(),
            32,
        ).expect("ordinary lane-read lowering");

        if let Ok(mut validator) = validator::Validator::load(
            validator::Validator::default_path().as_deref()
        ) {
            let mut copy = shader.dxil.clone();
            validator.validate(&mut copy)
                .expect("DXIL validation");
        }

        let Some(got) = dispatched_words(
            &shader,
            &[0; 4],
            threads,
        ) else {
            return; // dispatched_words says why (no SM 6.6 hardware device)
        };

        assert_eq!(
            got,
            vec![0x1234_0000 + lane; threads as usize],
            "wave64={wave64}, selected lane={lane}"
        );

        eprintln!(
            "NV05D1_REFERENCE_PASS wave64={wave64} lane={lane}"
        );
    }
}

#[test]
fn nv05d1_whole_wave_readlane_refusal() {
    let mut refused = 0;

    for (wave64, threads, lane) in [
        (false, 32, 0),
        (false, 32, 15),
        (false, 32, 31),
        (true, 64, 0),
        (true, 64, 31),
        (true, 64, 32),
        (true, 64, 63),
    ] {
        let native = nv05d1_lane_read_program(
            wave64, threads, lane, true
        );

        let p = ir::build(
            &native.code,
            native.wave64,
            native.vgprs,
        ).expect("IR");

        let count: usize = (0..p.blocks.len())
            .map(|b| super::wave::sections(&p, b).len())
            .sum();

        assert_eq!(count, 1, "whole-wave section");

        assert!(
            p.blocks.iter()
                .flat_map(|b| &b.insts)
                .any(|i| i.name() == "v_readlane_b32"),
            "fixed-lane read must survive IR unspill"
        );

        match lowered_on(
            &native,
            &p,
            &HashSet::new(),
            32,
        ) {
            Err(error) => {
                assert!(
                    matches!(&error, ShaderError::Unsupported { what, .. }
                        if *what == "a whole-wave section step the simulation does not follow"),
                    "unexpected refusal: {error:?}"
                );
                eprintln!(
                    "NV05D1_REFUSAL wave64={wave64} lane={lane}: {error:?}"
                );
                refused += 1;
            }
            Ok(shader) => {
                let got = dispatched_words(
                    &shader,
                    &[0; 4],
                    threads,
                ).expect("unexpected accepted shader must run");

                panic!(
                    "NV05D1_UNEXPECTED_ACCEPTANCE wave64={wave64} lane={lane}: {got:?}"
                );
            }
        }
    }

    assert_eq!(refused, 7);
}

/// The shape of the ray-tracing structure builder's two 64-thread programs refused on 32-lane
/// hosts (pipeline hashes 28918b7150a7aad5 and caa78b8ca62bc3d6): inside a per-lane skip
/// (`s_cbranch_execz`), a per-lane loop in which each lane writes its sum to LDS and adds that
/// of lane t ^ 32 (the other host wave), with no barrier between, as one console wave may.
/// Lane t is inside when (t & 31) < s0 (so its partner is too) and goes round (t >> 4) + 1
/// times; the sum starts at s1 + t and is stored to dword t. Per lane the lowering keeps
/// 64-lane waves (refused at a 32-lane host); with the branches the lowering names taken
/// wave-wide it gives waves of 32, and on the card the console's result.
#[test]
fn lds_exchange_in_a_loop_inside_a_lane_skip_needs_the_skip_wave_wide() {
    let words = [
        0x3402_0082, // v_lshlrev_b32 v1, 2, v0: this lane's LDS dword
        0x3A06_00A0, // v_xor_b32 v3, 32, v0
        0x3406_0682, // v_lshlrev_b32 v3, 2, v3: the partner lane's (other half)
        0x3608_009F, // v_and_b32 v4, 31, v0
        0x7D88_0800, // v_cmp_gt_u32 vcc, s0, v4
        0xBE8C_246A, // s_and_saveexec_b64 s[12:13], vcc
        0xBF88_0011, // s_cbranch_execz to the restore of EXEC (17 words on)
        0x4A04_0001, // v_add_nc_u32 v2, s1, v0: the sum starts at s1 + t
        0x2C0E_0084, // v_lshrrev_b32 v7, 4, v0
        0x4A0E_0E81, // v_add_nc_u32 v7, 1, v7: rounds (t >> 4) + 1
        0x7E0A_0280, // v_mov_b32 v5, 0
        0xBE8E_047E, // s_mov_b64 s[14:15], exec
        0xD834_0000,
        0x0000_0201, // loop: ds_write_b32 v1, v2
        0xD8D8_0000,
        0x0400_0003, // ds_read_b32 v4, v3
        0xBF8C_C07F, // s_waitcnt lgkmcnt(0)
        0x4A04_0902, // v_add_nc_u32 v2, v2, v4
        0x4A0A_0A81, // v_add_nc_u32 v5, 1, v5
        0x7DA8_0B07, // v_cmpx_gt_u32 exec, v7, v5: the lanes with rounds left
        0xBF89_FFF7, // s_cbranch_execnz loop
        0xBEFE_040E, // s_mov_b64 exec, s[14:15]
        0xE070_1000,
        0x8002_0201, // buffer_store_dword v2, v1, s[8:11], 0 offen
        0xBEFE_040C, // s_mov_b64 exec, s[12:13]
    ];
    let native = native_lds64(&words, 1);
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let skip = (0..p.blocks.len())
        .find(|&b| p.blocks[b].insts.last().is_some_and(|i| i.name() == "s_cbranch_execz"))
        .expect("the skip");
    // per lane: still 64 lanes (what the emitter then refuses at a 32-lane host)
    lower::take_needs();
    let (wave, _) = lowered_with_wave(&native, &p, &HashSet::new());
    assert_eq!(wave, Some(64), "per lane, the exchange needs the console's whole wave");
    // the branches the lowering names, widened until it needs none ([`super::widen`]'s loop)
    let mut wide = HashSet::new();
    let shader = loop {
        lower::take_needs();
        let (wave, shader) = lowered_with_wave(&native, &p, &wide);
        let needs = lower::take_needs();
        if wave == Some(32) && needs.is_empty() {
            break shader;
        }
        let st = structure::structure_wide(&p, &wide).expect("structure");
        let more: Vec<usize> =
            lower::branches_around(&st, &needs).unwrap_or_default().into_iter().filter(|b| !wide.contains(b)).collect();
        assert!(!more.is_empty(), "stuck at wave {wave:?} with {wide:?} wave-wide");
        wide.extend(more);
    };
    assert!(wide.contains(&skip), "the skip is taken wave-wide: {wide:?}");
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        let mut copy = shader.dxil.clone();
        v.validate(&mut copy).expect("DXIL validation failed");
    }
    // the console: the wave's lanes in step, each round's writes before its reads
    let console = |s0: u32, s1: u32| {
        let mut out = [0u32; 64];
        let mut lds = [0u32; 64];
        let inside = |t: u32| (t & 31) < s0;
        let mut sum: Vec<u32> = (0..64u32).map(|t| s1.wrapping_add(t)).collect();
        for round in 0..4 {
            let on: Vec<u32> = (0..64u32).filter(|&t| inside(t) && round < (t >> 4) + 1).collect();
            for &t in &on {
                lds[t as usize] = sum[t as usize];
            }
            for &t in &on {
                sum[t as usize] = sum[t as usize].wrapping_add(lds[(t ^ 32) as usize]);
            }
        }
        for t in (0..64u32).filter(|&t| inside(t)) {
            out[t as usize] = sum[t as usize];
        }
        out
    };
    // (none inside, some lanes of each half, every lane)
    for (s0, s1) in [(0u32, 7u32), (5, 1000), (20, 0xFFFF_FF00), (32, 3)] {
        let Some(out) = dispatched_words(&shader, &[s0, s1], 64) else { return };
        assert_eq!(&out[..], &console(s0, s1)[..], "s0 = {s0}, s1 = {s1:#x}");
    }
    eprintln!("ran on the hardware device: the exchange in the loop, as the console runs it");
}

/// The programs [`super::widen`] is tried for without `VICTORY_WAVE_WIDE`: the builder's three
/// that 32-lane hosts refused (two in groups of 64; pipeline hash e63d22c4def9ba6a in groups of
/// 512), each at its own group size only.
#[test]
fn the_structure_builders_programs_are_widened_by_default() {
    let builder = [
        [0xba, 0x30, 0x55, 0x38, 0xe2, 0x8d, 0x41, 0x4c, 0xaf, 0x39, 0xa5, 0x1a, 0x4b, 0xc2, 0xf3, 0x08],
        [0xd6, 0x35, 0x3b, 0xf6, 0xdf, 0x15, 0xff, 0x8e, 0xc4, 0xaa, 0xae, 0xc1, 0x0d, 0xbf, 0x39, 0x74],
    ];
    for d in &builder {
        assert!(super::wide_by_default(d, 64));
        assert!(!super::wide_by_default(d, 128));
        assert!(!super::wide_by_default(d, 512));
    }
    let of_512 = [0xcf, 0xde, 0x86, 0x1e, 0x43, 0xde, 0x13, 0x88, 0xac, 0x25, 0xea, 0x24, 0xdf, 0xce, 0xdc, 0xd8];
    assert!(super::wide_by_default(&of_512, 512));
    assert!(!super::wide_by_default(&of_512, 64));
    assert!(!super::wide_by_default(&of_512, 128));
    assert!(!super::wide_by_default(&[0; 16], 64));
}
/// The shape of the builder's third program refused on 32-lane hosts (pipeline hash
/// e63d22c4def9ba6a, groups of 512): a ballot in a block every thread of the group runs, read
/// as a number (`s_bcnt1`) inside a skip only each console wave's first lane takes. Two console
/// waves to a group (128 threads), whose host waves meet per console wave
/// ([`lower::with_pair_meetings`]): the ballot's exchange stands at the end of the block before
/// the skip, lowered already, where a meeting cannot go; every thread of the group is there
/// once, so a group barrier can. Lane t is in the mask when t < s0; console wave w stores the
/// count of its lanes in it to dword w.
fn first_lane_counts(wrapped: bool) -> NativeProgram {
    let mut body = vec![
        0x7D88_0000, // v_cmp_gt_u32 vcc, s0, v0
        0xBE90_046A, // s_mov_b64 s[16:17], vcc
        0xD765_0001,
        0x0001_00C1, // v_mbcnt_lo_u32_b32 v1, -1, 0
        0xD766_0001,
        0x0002_02C1, // v_mbcnt_hi_u32_b32 v1, -1, v1: the console lane
        0x7D84_0280, // v_cmp_eq_u32 vcc, 0, v1
        0xBE8C_246A, // s_and_saveexec_b64 s[12:13], vcc
        0xBF88_0006, // s_cbranch_execz to the restore of EXEC
        0xBE86_1010, // s_bcnt1_i32_b64 s6, s[16:17]
        0x7E04_0206, // v_mov_b32 v2, s6
        0x2C06_0086, // v_lshrrev_b32 v3, 6, v0: the console wave
        0x3406_0682, // v_lshlrev_b32 v3, 2, v3
    ];
    body.extend(buffer_store_uav(2, 3));
    body.push(0xBEFE_040C); // s_mov_b64 exec, s[12:13]
    let words = if wrapped {
        // all of it inside `if (t < s1)`, taken by each console wave as a whole
        let mut w = vec![
            0x7D88_0001,                       // v_cmp_gt_u32 vcc, s1, v0
            0xBE8E_246A,                       // s_and_saveexec_b64 s[14:15], vcc
            0xBF88_0000 | body.len() as u32,   // s_cbranch_execz past it
        ];
        w.extend(body);
        w.push(0xBEFE_040E); // s_mov_b64 exec, s[14:15]
        w
    } else {
        body
    };
    native_of(&words, true, 128)
}

#[test]
fn a_ballot_before_a_first_lane_skip_is_exchanged_with_the_whole_group() {
    let native = first_lane_counts(false);
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let st = structure::structure(&p).expect("structure");
    // (the ballot's block: the entry, which every thread runs once; the skip's block: not)
    let once = lower::once_per_thread(&st).expect("no indirect exit");
    let skip = (0..p.blocks.len())
        .find(|&b| p.blocks[b].insts.last().is_some_and(|i| i.name() == "s_cbranch_execz"))
        .expect("the skip");
    let ir::Exit::Branch { not_taken: inside, .. } = p.blocks[skip].exit else { unreachable!() };
    assert!(once[skip] && !once[inside], "{once:?}");
    let (wave, shader) = lower::with_pair_meetings(|| lowered_with_wave(&native, &p, &HashSet::new()));
    assert_eq!(wave, Some(32));
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        let mut copy = shader.dxil.clone();
        v.validate(&mut copy).expect("DXIL validation failed");
    }
    // (the console: each wave counts its own 64 lanes; masks across both halves)
    for s0 in [0u32, 1, 31, 32, 37, 64, 65, 100, 127, 128] {
        let Some(out) = dispatched_words(&shader, &[s0, 0], 2) else { return };
        let want = [s0.min(64), s0.saturating_sub(64).min(64)];
        assert_eq!(out, want, "s0 = {s0}");
    }
    eprintln!("ran on the hardware device: each console wave's count of both halves' lanes");
}

/// The same inside a branch each console wave takes as a whole: one console wave may skip
/// it while the other runs it, so a group barrier there would wait for threads that never
/// come. Still refused.
#[test]
fn a_ballot_inside_a_wave_wide_branch_of_several_console_waves_stays_refused() {
    let native = first_lane_counts(true);
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let outer = (0..p.blocks.len())
        .find(|&b| p.blocks[b].insts.last().is_some_and(|i| i.name() == "s_cbranch_execz"))
        .expect("the outer skip");
    let wide = HashSet::from([outer]);
    let st = structure::structure_wide(&p, &wide).expect("structure");
    let res = resource::track(&p, &native.layout, native.stage, Some(&st)).expect("resource::track");
    let io = io::raise(&p, &native).expect("io::raise");
    let was = lower::TEST_HOST_WAVE.replace(Some(32));
    let r = lower::with_pair_meetings(|| {
        lower::lower(&lower::Parts {
            native: &native,
            p: &p,
            st: &st,
            io: &io,
            res: &res,
            inputs: Vec::new(),
            outputs: Vec::new(),
            prims: Vec::new(),
            mesh_stride: 0,
        })
    });
    lower::TEST_HOST_WAVE.set(was);
    lower::take_needs();
    assert!(
        matches!(&r, Err(ShaderError::Unsupported { what, .. })
            if *what == "a lane mask exchanged after its block, in a group of several console waves"),
        "{:?}",
        r.map(|l| l.wave_size)
    );
}

// ---- The pair form: a half that left is not waited for, a pair that runs out stores
// ---- nothing more, and programs another form takes do not change (`lower/pair.rs`).

/// `shader` of `threads` threads on the hardware device, with the root constants `constants`
/// (s0, s1, ...) and, with `misses`, a root UAV of the pair-miss entries (root parameter 1,
/// read back after the views). `None` without a device that takes SM 6.6.
fn run_on_card(shader: &HostShader, threads: u32, constants: &[u32], misses: bool) -> Option<Vec<Vec<u32>>> {
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        v.validate(&mut shader.dxil.clone()).expect("DXIL validation failed");
    }
    let Ok(host) = Host::new(false) else {
        eprintln!("no SM 6.6 hardware device; not run");
        return None;
    };
    let (root, pso) = match host.compute_pipeline(shader) {
        Ok(x) => x,
        Err(e) => panic!("the pair form must run on a 32-lane card: {e}"),
    };
    let mut ud = vec![0u32; shader.user_data_dwords().max(1) as usize];
    for u in &shader.user_data {
        if let (RootType::Constants, 0, d) = (u.root, u.slot, u.dword)
            && let Some(&v) = constants.get(d as usize)
        {
            ud[u.index as usize] = v;
        }
    }
    let mut roots = vec![(0, Root::Constants(ud))];
    if misses {
        roots.push((1, Root::Uav(vec![0; 2 * super::PAIR_MISS_ENTRIES as usize])));
    }
    let out = host
        .dispatch(&root, &pso, &Dispatch { roots, views: &[View::RawUav(threads)], samplers: &[], groups: [1, 1, 1] })
        .unwrap_or_else(|e| panic!("dispatch failed: {e}"));
    Some(out)
}

/// `native` through the whole translation (`emit::emit`) for a host of 32-lane waves, with the
/// pair form switched on or off.
fn ladder(native: &NativeProgram, p: &ir::Program, pair: bool) -> Result<HostShader, ShaderError> {
    let st = structure::structure(p).expect("structure");
    let res = resource::track(p, &native.layout, native.stage, Some(&st)).expect("resource::track");
    let io = io::raise(p, native).expect("io::raise");
    let bytes = crate::dxbc::build(&[]);
    let c = crate::Container::parse(&bytes).expect("container");
    let wave = lower::TEST_HOST_WAVE.replace(Some(32));
    let was = lower::pair::TEST_WAVE_PAIR.replace(Some(pair));
    let out = super::emit(&c, native, p, &st, &io, &res);
    lower::pair::TEST_WAVE_PAIR.set(was);
    lower::TEST_HOST_WAVE.set(wave);
    out
}

/// The program lowered in the pair form (`wide`: its wave-wide branches), on a host of 32.
fn in_the_pair_form(native: &NativeProgram, p: &ir::Program, wide: &HashSet<usize>) -> HostShader {
    lower::with_pair_meetings(|| lowered(native, p, wide)).expect("lower in the pair form")
}

fn branches_of(p: &ir::Program, name: &str) -> HashSet<usize> {
    (0..p.blocks.len()).filter(|&b| p.blocks[b].insts.last().is_some_and(|i| i.name() == name)).collect()
}

/// Thread t's bit `1 << ((t >> 1) & 31)`, OR'd over the console wave by the threads below s0
/// inside `if (t < s0)`, each storing it at dword t.
fn pair_or_words() -> Vec<u32> {
    let mut words = vec![
        0x3410_0082,      // v_lshlrev_b32 v8, 2, v0: thread t's byte address
        0x7E0A_0281,      // v_mov_b32 v5, 1
        0x2C0C_0081,      // v_lshrrev_b32 v6, 1, v0
        0x340E_0B06,      // v_lshlrev_b32 v7, v6, v5
        0x7D88_0000,      // v_cmp_gt_u32 vcc, s0, v0
        0xBE8C_246A,      // s_and_saveexec_b64 s[12:13], vcc
        0xBF88_0000 | 23, // s_cbranch_execz to the restore of EXEC
    ];
    words.extend_from_slice(&super::wave::WAVE_OR_V7_TO_S7);
    words.extend_from_slice(&[
        0x7E00_0207, // v_mov_b32 v0, s7
        0xE070_1000,
        0x8002_0008, // buffer_store_dword v0, v8, s[8:11], 0 offen
        0xBEFE_040C, // s_mov_b64 exec, s[12:13]
    ]);
    words
}

/// A lane mask read as data where not every lane runs, and a scalar it sets read after: inside
/// `if (t < s0)` the lanes count those of them with `(t >> 1) < s1` (`s_bcnt1` of a compare's
/// mask) into s7, which every thread stores after the branch (1000 where no lane of the console
/// wave went in).
const LANE_COUNT_WORDS: [u32; 13] = [
    0x3410_0082, // v_lshlrev_b32 v8, 2, v0: thread t's byte address
    0x2C0C_0081, // v_lshrrev_b32 v6, 1, v0
    0xBE87_03FF,
    1000,        // s_mov_b32 s7, 1000
    0x7D88_0000, // v_cmp_gt_u32 vcc, s0, v0
    0xBE8C_246A, // s_and_saveexec_b64 s[12:13], vcc
    0xBF88_0002, // s_cbranch_execz past the count
    0x7D88_0C01, // v_cmp_gt_u32 vcc, s1, v6
    0xBE87_106A, // s_bcnt1_i32_b64 s7, vcc
    0xBEFE_040C, // s_mov_b64 exec, s[12:13]
    0x7E00_0207, // v_mov_b32 v0, s7
    0xE070_1000,
    0x8002_0008, // buffer_store_dword v0, v8, s[8:11], 0 offen
];

/// An OR inside a lane branch in the pair form (the branch taken wave-wide, the halves meeting
/// on their own), every thread of groups of two and three console waves compared with the
/// console wave's OR. The shader notes a run-out in a root UAV.
#[test]
fn halves_meeting_on_their_own_give_each_console_wave_its_or() {
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    for threads in [128u32, 192] {
        let native = native_of(&pair_or_words(), true, threads);
        let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
        let shader = in_the_pair_form(&native, &p, &branches_of(&p, "s_cbranch_execz"));
        assert!(shader.root_uavs.contains(&super::SLOT_PAIR_MISSES));
        for below in [threads, 100, 70, 64, 40, 33, 10, 1] {
            let Some(out) = run_on_card(&shader, threads, &[below], true) else { return };
            let want: Vec<u32> = (0..threads)
                .map(|t| {
                    if t >= below {
                        return 0;
                    }
                    let wave = t & !63;
                    (wave..(wave + 64).min(below)).fold(0, |or, u| or | 1 << ((u >> 1) & 31))
                })
                .collect();
            assert_eq!(out[0][..threads as usize], want[..], "{threads} threads, {below} in the branch");
            assert!(out[1].iter().all(|&d| d == 0), "{threads} threads, {below}: a meeting ran out");
        }
        eprintln!("ran on the hardware device: {threads} threads, every console wave's OR");
    }
}

/// A lane count inside a loop whose trip count differs by lane (`(t & 3) + 1`): at each turn the
/// lanes still in it count those of them with `(t >> 1) > turn` over the console wave and add
/// it. The halves meet inside the loop on their own (the loop's back edge taken wave-wide).
#[test]
fn halves_meet_inside_a_loop_whose_trip_count_differs_by_lane() {
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let words = [
        0x3410_0082, // v_lshlrev_b32 v8, 2, v0: thread t's byte address
        0x7E0A_0281, // v_mov_b32 v5, 1
        0x2C0C_0081, // v_lshrrev_b32 v6, 1, v0
        0x340E_0B06, // v_lshlrev_b32 v7, v6, v5: bit (t >> 1) & 31
        0x3616_0083, // v_and_b32 v11, 3, v0: the last turn
        0x7E12_0280, // v_mov_b32 v9, 0: the turn
        0x7E14_0280, // v_mov_b32 v10, 0: the sum
        0xBE8C_047E, // s_mov_b64 s[12:13], exec
        // the loop: the lanes still in it with (t >> 1) > turn, counted over the console wave
        0x7D88_1306, // v_cmp_gt_u32 vcc, v6, v9
        0xBE87_106A, // s_bcnt1_i32_b64 s7, vcc
        0x4A14_1407, // v_add_nc_u32 v10, s7, v10
        0x4A12_1281, // v_add_nc_u32 v9, 1, v9
        0x7D88_1709, // v_cmp_gt_u32 vcc, v9, v11: past its last turn
        0x8AFE_6A7E, // s_andn2_b64 exec, exec, vcc
        0xBF89_FFF9, // s_cbranch_execnz to the compare
        0xBEFE_040C, // s_mov_b64 exec, s[12:13]
        0xE070_1000,
        0x8002_0A08, // buffer_store_dword v10, v8, s[8:11], 0 offen
    ];
    for threads in [128u32, 192] {
        let native = native_of(&words, true, threads);
        let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
        // (the loop's own branch, taken wave-wide: it is found by what the lowering names)
        lower::take_needs();
        let _ = lower::with_pair_meetings(|| lowered(&native, &p, &HashSet::new()));
        let needs = lower::take_needs();
        let st = structure::structure(&p).expect("structure");
        let wide: HashSet<usize> =
            lower::with_pair_meetings(|| lower::branches_around(&st, &needs)).unwrap_or_default().into_iter().collect();
        let shader = in_the_pair_form(&native, &p, &wide);
        let Some(out) = run_on_card(&shader, threads, &[], true) else { return };
        let want: Vec<u32> = (0..threads)
            .map(|t| {
                let w = t & !63;
                (0..=(t & 3)).fold(0u32, |sum, turn| {
                    let count = (w..(w + 64).min(threads)).filter(|u| u & 3 >= turn && u >> 1 > turn).count();
                    sum + count as u32
                })
            })
            .collect();
        assert_eq!(out[0][..threads as usize], want[..], "{threads} threads");
        assert!(out[1].iter().all(|&d| d == 0), "{threads} threads: a meeting ran out");
        eprintln!("ran on the hardware device: {threads} threads, every lane's sum");
    }
}

/// [`LANE_COUNT_WORDS`] in the pair form: every console wave's count exact on the card.
#[test]
fn a_lane_count_inside_a_lane_branch_read_after_it_is_exact_in_the_pair_form() {
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let cases = [(128u32, 20u32), (100, 40), (70, 3), (64, 32), (40, 10), (33, 16), (1, 1)];
    for threads in [128u32, 192] {
        let native = native_of(&LANE_COUNT_WORDS, true, threads);
        let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
        let shader = in_the_pair_form(&native, &p, &branches_of(&p, "s_cbranch_execz"));
        for &(s0, s1) in cases.iter().filter(|c| c.0 <= threads) {
            let Some(out) = run_on_card(&shader, threads, &[s0, s1], true) else { return };
            let want: Vec<u32> = (0..threads)
                .map(|t| {
                    let w = t & !63;
                    let lanes = w..(w + 64).min(threads);
                    if !lanes.clone().any(|u| u < s0) {
                        return 1000;
                    }
                    lanes.filter(|&u| u < s0 && u >> 1 < s1).count() as u32
                })
                .collect();
            assert_eq!(out[0][..threads as usize], want[..], "{threads} threads, s0 {s0}, s1 {s1}");
            assert!(out[1].iter().all(|&d| d == 0), "{threads} threads: a meeting ran out");
        }
        eprintln!("ran on the hardware device: {threads} threads, every console wave's count");
    }
}

/// A half that leaves the program is gone, and its partner stops waiting for it and reads 0 for
/// it, as the console gives for lanes that have left. In every console wave the lanes at or past
/// s2 leave at once (a whole upper half, or more), then [`LANE_COUNT_WORDS`] runs in the pair
/// form: every thread still there stores the count over the lanes still there, the threads that
/// left store nothing, and no meeting runs out (the wait for a half that left would).
#[test]
fn in_the_pair_form_a_half_that_left_is_not_waited_for_and_gives_no_lanes() {
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mut words = vec![
        0x361A_00BF, // v_and_b32 v13, 63, v0: the console lane
        0x7D88_1A02, // v_cmp_gt_u32 vcc, s2, v13
        0x87FE_6A7E, // s_and_b64 exec, exec, vcc: the lanes at or past s2 leave
        0xBF88_000D, // s_cbranch_execz to the end
    ];
    words.extend_from_slice(&LANE_COUNT_WORDS);
    let cases = [(128u32, 20u32, 64u32), (128, 40, 32), (100, 20, 32), (64, 32, 20), (70, 10, 33), (40, 16, 1), (192, 63, 0)];
    for threads in [128u32, 192] {
        let native = native_of(&words, true, threads);
        let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
        // (the exit's branch and the count's, both taken wave-wide)
        let shader = in_the_pair_form(&native, &p, &branches_of(&p, "s_cbranch_execz"));
        for &(s0, s1, s2) in cases.iter().filter(|c| c.0 <= threads) {
            let Some(out) = run_on_card(&shader, threads, &[s0, s1, s2], true) else { return };
            let want: Vec<u32> = (0..threads)
                .map(|t| {
                    if t & 63 >= s2 {
                        return 0;
                    }
                    let w = t & !63;
                    let there: Vec<u32> = (w..(w + 64).min(threads)).filter(|u| u & 63 < s2).collect();
                    if !there.iter().any(|&u| u < s0) {
                        return 1000;
                    }
                    there.iter().filter(|&&u| u < s0 && u >> 1 < s1).count() as u32
                })
                .collect();
            assert_eq!(out[0][..threads as usize], want[..], "{threads} threads, s0 {s0}, s1 {s1}, s2 {s2}");
            assert!(out[1].iter().all(|&d| d == 0), "{threads} threads, s2 {s2}: a meeting ran out");
        }
        eprintln!("ran on the hardware device: {threads} threads, halves that left not waited for");
    }
}

/// A pair that runs out stores nothing more. The lanes of every upper half spin for `s1` turns
/// (a few milliseconds and more, far past the lower half's polls), and then every lane ORs over
/// its console wave and stores the result. The lower half comes to the meeting at once, waits
/// its polls out with the other half still alive, notes the program in the pair-miss buffer and
/// leaves; the upper half, at the meeting after its spin, finds it marked, or has left in the
/// loop limit. No thread stores, and the note names the program.
#[test]
fn a_pair_that_runs_out_stores_nothing_more_and_notes_its_program() {
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mut words = vec![
        0x3410_0082, // v_lshlrev_b32 v8, 2, v0: thread t's byte address
        0x7E0A_0281, // v_mov_b32 v5, 1
        0x2C0C_0081, // v_lshrrev_b32 v6, 1, v0
        0x340E_0B06, // v_lshlrev_b32 v7, v6, v5: bit (t >> 1) & 31
        0x2C16_0085, // v_lshrrev_b32 v11, 5, v0
        0x3616_1681, // v_and_b32 v11, 1, v11: 1 in an upper half
        0x1616_1601, // v_mul_u32_u24 v11, s1, v11: the turns it spins
        0x7E12_0280, // v_mov_b32 v9, 0: the turn
        0x7E14_0280, // v_mov_b32 v10, 0
        0xBE8C_047E, // s_mov_b64 s[12:13], exec
    ];
    // the spin: x = x * x + turn, four times a turn (no closed form for the card's compiler to
    // find), the turn counted up to v11 (per lane, no meeting inside)
    let adds = 64;
    for _ in 0..adds / 2 {
        words.push(0x1614_150A); // v_mul_u32_u24 v10, v10, v10
        words.push(0x4A14_130A); // v_add_nc_u32 v10, v10, v9
    }
    words.extend_from_slice(&[
        0x4A12_1281, // v_add_nc_u32 v9, 1, v9
        0x7D88_1709, // v_cmp_gt_u32 vcc, v9, v11: past its last turn
        0x8AFE_6A7E, // s_andn2_b64 exec, exec, vcc
        0xBF89_0000 | (0x1_0000 - (adds + 4)), // s_cbranch_execnz to the first add
        0xBEFE_040C, // s_mov_b64 exec, s[12:13]
    ]);
    words.extend_from_slice(&super::wave::WAVE_OR_V7_TO_S7);
    words.extend_from_slice(&[
        0x4A00_1407, // v_add_nc_u32 v0, s7, v10: the spin's result is used
        0xE070_1000,
        0x8002_0008, // buffer_store_dword v0, v8, s[8:11], 0 offen
    ]);
    let key = 0x0000_0107u32;
    for threads in [128u32, 192] {
        let native = native_of(&words, true, threads);
        let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
        let was = lower::pair::PROGRAM_KEY.replace(key);
        let shader = in_the_pair_form(&native, &p, &HashSet::new());
        lower::pair::PROGRAM_KEY.set(was);
        assert!(shader.root_uavs.contains(&super::SLOT_PAIR_MISSES));
        // (the loop's trip count is under the translator's limit: a spin of 2^19 turns)
        let Some(out) = run_on_card(&shader, threads, &[0, 1 << 19], true) else { return };
        assert!(
            out[0][..threads as usize].iter().all(|&d| d == 0),
            "{threads} threads: a pair that ran out stored {:x?}",
            &out[0][..threads as usize]
        );
        let at = 2 * (key % super::PAIR_MISS_ENTRIES) as usize;
        assert_eq!(out[1][at], key, "{threads} threads: the note names the program");
        assert!(out[1][at + 1] >= 1, "{threads} threads: the run-out is counted");
        eprintln!("ran on the hardware device: {threads} threads, {} run-outs noted, nothing stored", out[1][at + 1]);
    }
}

/// What translated before the pair form translates as it did: a program another form takes comes
/// out byte for byte the same with the form on and off, and a program whose halves part ways
/// (the lanes at or past s2 leave at once, the others loop a number of times that differs between
/// the halves, counting with `s_bcnt1` of a compare's mask) too. Groups of two and three console
/// waves.
#[test]
fn the_pair_form_leaves_every_program_another_form_takes_as_it_was() {
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let parts_ways = [
        0x3410_0082, // v_lshlrev_b32 v8, 2, v0: thread t's byte address
        0x2C0C_0081, // v_lshrrev_b32 v6, 1, v0
        0x7E14_0280, // v_mov_b32 v10, 0: the sum
        0x7D88_0002, // v_cmp_gt_u32 vcc, s2, v0
        0x87FE_6A7E, // s_and_b64 exec, exec, vcc: the threads at or past s2 leave
        0xBF88_0010, // s_cbranch_execz to the end
        0x2C16_0085, // v_lshrrev_b32 v11, 5, v0
        0x3616_1681, // v_and_b32 v11, 1, v11: the half
        0x3618_0081, // v_and_b32 v12, 1, v0
        0x4A16_170C, // v_add_nc_u32 v11, v12, v11: the last turn
        0x7E12_0280, // v_mov_b32 v9, 0: the turn
        0xBE8C_047E, // s_mov_b64 s[12:13], exec
        0x7D88_1306, // v_cmp_gt_u32 vcc, v6, v9
        0xBE87_106A, // s_bcnt1_i32_b64 s7, vcc
        0x4A14_1407, // v_add_nc_u32 v10, s7, v10
        0x4A12_1281, // v_add_nc_u32 v9, 1, v9
        0x7D88_1709, // v_cmp_gt_u32 vcc, v9, v11: past its last turn
        0x8AFE_6A7E, // s_andn2_b64 exec, exec, vcc
        0xBF89_FFF9, // s_cbranch_execnz to the compare
        0xBEFE_040C, // s_mov_b64 exec, s[12:13]
        0xE070_1000,
        0x8002_0A08, // buffer_store_dword v10, v8, s[8:11], 0 offen
    ];
    let programs: [(&str, Vec<u32>); 3] = [
        ("an OR in a lane branch", pair_or_words()),
        ("a lane count in a lane branch", LANE_COUNT_WORDS.to_vec()),
        ("halves that part ways", parts_ways.to_vec()),
    ];
    for threads in [128u32, 192] {
        for (name, words) in &programs {
            let native = native_of(words, true, threads);
            let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
            match (ladder(&native, &p, true), ladder(&native, &p, false)) {
                (Ok(on), Ok(off)) => {
                    assert!(on.dxil == off.dxil, "{name}, {threads} threads: the pair form changed its translation");
                    assert!(!on.root_uavs.contains(&super::SLOT_PAIR_MISSES), "{name}, {threads} threads");
                }
                (Err(on), Err(off)) => assert_eq!(on.to_string(), off.to_string(), "{name}, {threads} threads"),
                (on, off) => {
                    // only a program no other form takes may come out with the form: its note buffer
                    let on = on.expect("the form only adds translations");
                    assert!(off.is_err(), "{name}, {threads} threads");
                    assert!(on.root_uavs.contains(&super::SLOT_PAIR_MISSES), "{name}, {threads} threads");
                    eprintln!("{name}, {threads} threads: no other form takes it; the pair form does");
                }
            }
        }
    }
}

/// In a dispatch counted in threads, whose threads past the count leave before the counts of
/// lanes that left are made, a half that ran out carries on as before: the lowering has no
/// run-out note and takes no part in the counts.
#[test]
fn a_counted_dispatch_keeps_the_meetings_as_they_were() {
    let native = native_of(&pair_or_words(), true, 128);
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let wide = branches_of(&p, "s_cbranch_execz");
    let counted =
        lower::with_pair_meetings(|| lowered_counted(&native, &p, &wide, 32, true)).expect("lower, counted");
    assert!(!counted.root_uavs.contains(&super::SLOT_PAIR_MISSES));
    let plain = in_the_pair_form(&native, &p, &wide);
    assert!(plain.root_uavs.contains(&super::SLOT_PAIR_MISSES));
}

/// Builds a 64-thread console wave64 compute program with no lane reads and no LDS where
/// `writer` loads, increments, and stores `uav[2 * group_id]`, and `reader` subsequently loads
/// `uav[2 * group_id]` and stores the observed value to `uav[2 * group_id + 1]`.
/// When `branched` is true, each role sits inside an `s_cbranch_execz` per-lane branch separated
/// by a convergent join block; when false, both roles execute masked in one convergent block.
fn cross_half_uav_order_program(writer: u32, reader: u32, branched: bool) -> NativeProgram {
    assert!(writer < 64 && reader < 64);
    let mut words = vec![
        0x7E06_0205, // v_mov_b32 v3, s5 (GroupId.x)
        0x3406_0683, // v_lshlrev_b32 v3, 3, v3 (byte offset = group_id * 8)
        0xBE85_0380, // s_mov_b32 s5, 0
        0x3D << 26 | 0x02 << 18 | 8 << 6 | 2,
        125 << 25, // s_load_dwordx4 s[8:11], s[4:5], 0
        0x7D84_0000 | (0x80 + writer), // v_cmp_eq_u32 vcc, writer, v0
        0xBE8C_246A,                   // s_and_saveexec_b64 s[12:13], vcc
    ];
    if branched {
        words.push(0xBF88_0005); // s_cbranch_execz over load + add + store (5 words)
    }
    words.extend_from_slice(&[
        0xE030_1000,
        0x8002_0103, // buffer_load_dword v1, v3, s[8:11], 0 offen
        0x4A02_0281, // v_add_nc_u32 v1, 1, v1
        0xE070_1000,
        0x8002_0103, // buffer_store_dword v1, v3, s[8:11], 0 offen
        0xBEFE_040C, // s_mov_b64 exec, s[12:13]
        0x7D84_0000 | (0x80 + reader), // v_cmp_eq_u32 vcc, reader, v0
        0xBE8C_246A,                   // s_and_saveexec_b64 s[12:13], vcc
    ]);
    if branched {
        words.push(0xBF88_0004); // s_cbranch_execz over load + store (4 words)
    }
    words.extend_from_slice(&[
        0xE030_1000,
        0x8002_0203, // buffer_load_dword v2, v3, s[8:11], 0 offen
        0xE070_1004,
        0x8002_0203, // buffer_store_dword v2, v3, s[8:11], 0 offen offset:4
        0xBEFE_040C, // s_mov_b64 exec, s[12:13]
        S_ENDPGM,
    ]);
    NativeProgram {
        stage: HwStage::Cs,
        wave64: true,
        vgprs: 16,
        layout: vec![
            RootParam {
                root: RootType::Constants,
                table_offset_dwords: 0,
                sgprs: 4,
                base_register: 0,
                user_data: 0,
                slot: 0,
            },
            RootParam {
                root: RootType::Table,
                table_offset_dwords: 0,
                sgprs: 1,
                base_register: 0,
                user_data: 4,
                slot: 1,
            },
        ],
        used: vec![UsedResource {
            kind: ResourceType::Uav,
            root: RootType::Table,
            table_offset_dwords: 0,
            lower_bound: 0,
            stride: 0,
            dwords: 4,
            user_data: 4,
            slot: 1,
        }],
        io: StageIo::Cs(ComputeIo {
            rsrc2: (5 << 1) | (1 << 7), // 5 user SGPRs (s0..s4) + GroupId.x in s5
            threads: [64, 1, 1],
        }),
        code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
    }
}

fn lower_uav_order_case(
    native: &NativeProgram,
    host_wave: u32,
    uav_order_enabled: Option<bool>,
) -> (Option<u32>, HostShader) {
    let p = ir::build(&native.code, native.wave64, native.vgprs).expect("ir::build");
    let st = structure::structure(&p).expect("structure");
    let res = resource::track(&p, &native.layout, native.stage, Some(&st)).expect("resource::track");
    let io = io::raise(&p, native).expect("io::raise");
    let prev_wave = lower::TEST_HOST_WAVE.replace(Some(host_wave));
    let prev_ord = lower::TEST_UAV_ORDER.replace(uav_order_enabled);
    let lowered = lower::lower(&lower::Parts {
        native,
        p: &p,
        st: &st,
        io: &io,
        res: &res,
        inputs: Vec::new(),
        outputs: Vec::new(),
        prims: Vec::new(),
        mesh_stride: 0,
    });
    lower::TEST_UAV_ORDER.set(prev_ord);
    lower::TEST_HOST_WAVE.set(prev_wave);
    let lowered = lowered.expect("lower");
    let wave_size = lowered.wave_size;
    let shader = HostShader {
        stage: HwStage::Cs,
        dxil: lowered.dxil,
        user_data: lowered.user_data,
        samplers: lowered.samplers,
        static_samplers: Vec::new(),
        root_cbvs: lowered.root_cbvs,
        root_srvs: lowered.root_srvs,
        root_uavs: lowered.root_uavs,
        root_indexed_views: res.root_indexed_views,
        ray_queries: Default::default(),
    };
    (wave_size, shader)
}

/// Regression test for Marvisak/VIctory#3766: a wave64 compute shader with no lane reads and no
/// LDS where one half writes a UAV dword and the other half subsequently loads it without an
/// `s_barrier`.
/// - On 64-lane hosts (`host_wave = 64`): requests `WaveSize(64)` at zero barrier cost.
/// - On 32-lane hosts (`host_wave = 32`): emits `dx.op.barrier(1 | 2)` (sync + UAV fence),
///   validates cleanly with `dxil.dll`, and runs 256 dispatches on hardware with 0 stale reads,
///   while the negative control without the barrier exhibits stale reads on hardware.
#[test]
fn wave64_uav_write_then_read_without_lane_reads_or_lds_orders_across_halves() {
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let host = Host::new(false).ok();

    for &(writer, reader, branched, label) in &[
        (5u32, 40u32, true, "5->40 branched"),
        (40u32, 5u32, true, "40->5 branched"),
        (5u32, 40u32, false, "5->40 masked"),
        (40u32, 5u32, false, "40->5 masked"),
    ] {
        let native = cross_half_uav_order_program(writer, reader, branched);

        // (a) 64-lane host: emits WaveSize(64) and zero barriers.
        let (wave64_meta, shader64) = lower_uav_order_case(&native, 64, None);
        assert_eq!(wave64_meta, Some(64), "{label}: 64-lane host must request WaveSize(64)");
        let modes64 = super::bitcode::census::barrier_modes(&shader64.dxil).expect("barrier modes");
        assert!(
            modes64.is_empty(),
            "{label}: 64-lane host should emit zero barriers, got {modes64:?}"
        );
        if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
            v.validate(&mut shader64.dxil.clone())
                .unwrap_or_else(|e| panic!("{label} (64-lane) DXIL invalid: {e}"));
        }

        // (b) 32-lane host: emits dx.op.barrier(1 | 2) = 3, validates with dxil.dll, and runs
        // 256 dispatches on hardware with 0 stale reads.
        let (wave32_meta, shader32) = lower_uav_order_case(&native, 32, None);
        assert_eq!(wave32_meta, None, "{label}: 32-lane host should not force WaveSize(64)");
        let modes32 = super::bitcode::census::barrier_modes(&shader32.dxil).expect("barrier modes");
        assert_eq!(
            modes32,
            vec![1 | 2],
            "{label}: 32-lane host must emit one group+UAV barrier (mode 3), got {modes32:?}"
        );
        if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
            v.validate(&mut shader32.dxil.clone())
                .unwrap_or_else(|e| panic!("{label} (32-lane) DXIL invalid: {e}"));
        }

        if let Some(host) = &host {
            let (root, pso) = host
                .compute_pipeline(&shader32)
                .unwrap_or_else(|e| panic!("{label}: compute_pipeline failed: {e}"));
            let groups = 16u32;
            let ud = vec![0u32; shader32.user_data_dwords().max(1) as usize];
            let mut stale = 0u32;
            for _ in 0..256 {
                let out = host
                    .dispatch(
                        &root,
                        &pso,
                        &Dispatch {
                            roots: vec![(0, Root::Constants(ud.clone()))],
                            views: &[View::RawUav(2 * groups)],
                            samplers: &[],
                            groups: [groups, 1, 1],
                        },
                    )
                    .unwrap_or_else(|e| panic!("{label}: dispatch failed: {e}"));
                let data = &out[0];
                for g in 0..groups as usize {
                    if data[2 * g] != 1 || data[2 * g + 1] != 1 {
                        stale += 1;
                    }
                }
            }
            assert_eq!(
                stale, 0,
                "{label}: expected 0 stale reads across 256 dispatches ({} waves), got {stale}",
                256 * groups
            );
            eprintln!("{label}: 0 / 256 dispatches stale ({} waves on hardware)", 256 * groups);
        }
    }

    // Negative control on hardware: without the UAV ordering barrier, the branched cross-half
    // write->read races on a 32-lane GPU and produces stale reads.
    if let Some(host) = &host {
        let mut unfixed_stale = 0u32;
        for &(writer, reader) in &[(5u32, 40u32), (40u32, 5u32)] {
            let native = cross_half_uav_order_program(writer, reader, true);
            let (_, unfixed) = lower_uav_order_case(&native, 32, Some(false));
            let modes = super::bitcode::census::barrier_modes(&unfixed.dxil).expect("barrier modes");
            assert!(modes.is_empty(), "negative control must emit 0 barriers, got {modes:?}");
            let (root, pso) = host.compute_pipeline(&unfixed).expect("negative control pipeline");
            let groups = 64u32;
            let ud = vec![0u32; unfixed.user_data_dwords().max(1) as usize];
            for _ in 0..64 {
                let out = host
                    .dispatch(
                        &root,
                        &pso,
                        &Dispatch {
                            roots: vec![(0, Root::Constants(ud.clone()))],
                            views: &[View::RawUav(2 * groups)],
                            samplers: &[],
                            groups: [groups, 1, 1],
                        },
                    )
                    .expect("negative control dispatch");
                for g in 0..groups as usize {
                    if out[0][2 * g + 1] != 1 {
                        unfixed_stale += 1;
                    }
                }
            }
        }
        eprintln!("negative control without barrier: {unfixed_stale} stale reads observed on hardware");
        assert!(
            unfixed_stale > 0,
            "negative control without barrier must reproduce cross-half stale reads on a 32-lane GPU"
        );
    }
}

/// Negative controls for cross-half UAV ordering:
/// - Write-only, read-only, and straight-line read-then-write wave64 compute shaders emit ZERO
///   extra `dx.op.barrier` calls on 32-lane hosts and do not force `WaveSize(64)` on 64-lane hosts.
/// - Wave32 compute shaders with UAV write->read emit ZERO extra `dx.op.barrier` calls.
/// - A UAV write->read inside a single divergent per-lane branch emits a fence-only barrier
///   (`mode == 2`, never a group sync) and executes on hardware without deadlocking when one half
///   skips the branch.
#[test]
fn wave64_uav_order_negative_controls_and_divergent_safety() {
    // 1. Write-only wave64 compute shader: zero barriers, no WaveSize(64).
    let write_only = native_of(
        &[
            0x3402_0082, // v_lshlrev_b32 v1, 2, v0
            0xE070_1000,
            0x8002_0001, // buffer_store_dword v0, v1, s[8:11], 0 offen
        ],
        true,
        64,
    );
    let (w64, s64) = lower_uav_order_case(&write_only, 64, None);
    let (_, s32) = lower_uav_order_case(&write_only, 32, None);
    assert_eq!(w64, None, "write-only wave64 must not force WaveSize(64)");
    assert!(super::bitcode::census::barrier_modes(&s64.dxil).unwrap().is_empty());
    assert!(
        super::bitcode::census::barrier_modes(&s32.dxil).unwrap().is_empty(),
        "write-only wave64 must emit 0 barriers"
    );

    // 2. Read-only wave64 compute shader (loads from UAV): zero barriers, no WaveSize(64).
    let read_only = native_of(
        &[
            0x3402_0082, // v_lshlrev_b32 v1, 2, v0
            0xE030_1000,
            0x8002_0201, // buffer_load_dword v2, v1, s[8:11], 0 offen
        ],
        true,
        64,
    );
    let (w64, _) = lower_uav_order_case(&read_only, 64, None);
    let (_, s32) = lower_uav_order_case(&read_only, 32, None);
    assert_eq!(w64, None, "read-only wave64 must not force WaveSize(64)");
    assert!(
        super::bitcode::census::barrier_modes(&s32.dxil).unwrap().is_empty(),
        "read-only wave64 must emit 0 barriers"
    );

    // 3. Straight-line read-modify-write (load before store, no load after store): zero barriers.
    let rmw_only = native_of(
        &[
            0x3402_0082, // v_lshlrev_b32 v1, 2, v0
            0xE030_1000,
            0x8002_0201, // buffer_load_dword v2, v1, s[8:11], 0 offen
            0x4A04_0481, // v_add_nc_u32 v2, 1, v2
            0xE070_1000,
            0x8002_0201, // buffer_store_dword v2, v1, s[8:11], 0 offen
        ],
        true,
        64,
    );
    let (w64, _) = lower_uav_order_case(&rmw_only, 64, None);
    let (_, s32) = lower_uav_order_case(&rmw_only, 32, None);
    assert_eq!(w64, None, "straight-line RMW wave64 must not force WaveSize(64)");
    assert!(
        super::bitcode::census::barrier_modes(&s32.dxil).unwrap().is_empty(),
        "straight-line RMW wave64 must emit 0 barriers"
    );

    // 4. Wave32 compute shader with UAV store -> load: zero barriers.
    let wave32_store_load = native_of(
        &[
            0xE070_0000,
            0x8002_0000, // buffer_store_dword v0, off, s[8:11], 0
            0xE030_0000,
            0x8002_0100, // buffer_load_dword v1, off, s[8:11], 0
            0xE070_0004,
            0x8002_0100, // buffer_store_dword v1, off, s[8:11], 0 offset:4
        ],
        false,
        64,
    );
    let (_, s32) = lower_uav_order_case(&wave32_store_load, 32, None);
    assert!(
        super::bitcode::census::barrier_modes(&s32.dxil).unwrap().is_empty(),
        "wave32 program must emit 0 UAV ordering barriers"
    );

    // 5. Divergent same-region UAV write -> read (inside `if (v0 < s0)`): must NEVER emit a
    // group sync (bit 0) inside the divergent block, and must execute on hardware without hanging
    // when half 1 skips the branch (`s0 = 16`).
    let divergent_write_read = native_of(
        &[
            0x3402_0082, // v_lshlrev_b32 v1, 2, v0
            0x7D88_0000, // v_cmp_gt_u32 vcc, s0, v0 (v0 < s0)
            0xBE8C_246A, // s_and_saveexec_b64 s[12:13], vcc
            0xBF88_0006, // s_cbranch_execz over store + load + store (6 words)
            0xE070_1000,
            0x8002_0001, // buffer_store_dword v0, v1, s[8:11], 0 offen
            0xE030_1000,
            0x8002_0201, // buffer_load_dword v2, v1, s[8:11], 0 offen
            0xE070_1000,
            0x8002_0201, // buffer_store_dword v2, v1, s[8:11], 0 offen
            0xBEFE_040C, // s_mov_b64 exec, s[12:13]
        ],
        true,
        64,
    );
    let (_, div32) = lower_uav_order_case(&divergent_write_read, 32, None);
    let div_modes = super::bitcode::census::barrier_modes(&div32.dxil).expect("barrier modes");
    assert_eq!(
        div_modes,
        vec![2],
        "divergent UAV write->read must emit fence-only barrier(2), never group sync, got {div_modes:?}"
    );
    if let Ok(mut v) = validator::Validator::load(validator::Validator::default_path().as_deref()) {
        v.validate(&mut div32.dxil.clone()).expect("divergent DXIL invalid");
    }
    let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(host) = Host::new(false) {
        let (root, pso) = host.compute_pipeline(&div32).expect("divergent pipeline");
        let mut ud = vec![0u32; div32.user_data_dwords().max(1) as usize];
        ud[0] = 16; // only lanes 0..15 enter; upper half (32..63) skips completely
        let out = host
            .dispatch(
                &root,
                &pso,
                &Dispatch {
                    roots: vec![(0, Root::Constants(ud))],
                    views: &[View::RawUav(64)],
                    samplers: &[],
                    groups: [1, 1, 1],
                },
            )
            .expect("divergent dispatch must not deadlock");
        let expected: Vec<u32> = (0..64).map(|i| if i < 16 { i } else { 0 }).collect();
        assert_eq!(out[0], expected);
    }
}
