//! DXIL emission (decision 0003, step 3): a console vertex, pixel, compute
//! or mesh shader as a PC DXIL container (SM 6.6) that host D3D12 accepts.
//! Compute shaders keep the console's thread-group size; one that depends
//! on the lane layout (cross-lane operations) declares the console's wave
//! size (`WaveSize`), so the host device must support it.
//!
//! What the host binds for a translated shader ([`HostShader`]):
//!
//! * **User data** at `b0, space 0` (32-bit root constants or a constant
//!   buffer, per stage): dword `index` holds a root parameter's value, as
//!   [`UserData`] lists. A root-constant dword is the constant. A
//!   descriptor table is the byte offset of its first descriptor in its
//!   heap: the descriptor index times 32 for CBV/SRV/UAV tables, times 16
//!   for sampler tables (the console's descriptor sizes; the code adds
//!   offsets in those units). The heap bases of dynamic resources are 0
//!   and not listed.
//! * **Descriptors** through SM 6.6 `ResourceDescriptorHeap[]` and
//!   `SamplerDescriptorHeap[]`, at the index the console address gives, so
//!   the host heaps keep the title's descriptor order. The root signature
//!   needs `CBV_SRV_UAV_HEAP_DIRECTLY_INDEXED` and
//!   `SAMPLER_HEAP_DIRECTLY_INDEXED`.
//! * **Immediate samplers** as static samplers `s<n>, space 0`, `n` the
//!   position in [`HostShader::samplers`] (the console sampler words) and
//!   [`HostShader::static_samplers`] (the same decoded into a D3D12 static
//!   sampler description). Comparison sampling (added 2026-11-23): an
//!   immediate sampler it uses has a comparison filter there (bit 0x80);
//!   a heap sampler it uses must be a comparison sampler on the host.
//! * **Root CBVs and root SRVs** (raw buffers) as root descriptors
//!   `b<i>` / `t<i>` in [`ROOT_CBV_SPACE`], `i` the title's root parameter
//!   index ([`HostShader::root_cbvs`], [`HostShader::root_srvs`]); the
//!   address the title sets is the buffer's.
//! * **Vertex fetch** (added 2026-11-23). The title's mesh and
//!   vertex programs fetch vertices themselves with typed-format loads
//!   (`tbuffer_load_format_*`): the format (8_8_8_8 unorm, 16_16 snorm,
//!   2_10_10_10 unorm, 8_8_8_8 and 16_16_16_16 uint...) is in the
//!   instruction, so the translation reads raw bytes and converts them
//!   itself. Their descriptors are built around a root SRV (stride 1, no
//!   record limit): the host binds the root SRV `t<slot>` above with the
//!   address the title sets, nothing more. The vertex index, the stride
//!   and the attribute offset are the shader's own arithmetic on data in
//!   that buffer (per-stream headers), not descriptor fields.
//! * **Buffer views in the heap** are declared by how the shader reads
//!   them: raw (ByteAddressBuffer) for dword loads and stores, atomics and
//!   typed-format loads without an index; structured with the used-resource
//!   entry's stride when indexed; typed with four 32-bit float channels for
//!   `buffer_load_format_*` and `buffer_store_format_*`. The host's view at
//!   that index must be of that kind and start at the console descriptor's
//!   base address (raw: `R32_TYPELESS` with the raw flag), whatever kind the
//!   title's view description says. Typed-format loads from heap
//!   descriptors (1,024 world compute programs, ray-tracing material
//!   resolves) read raw views this way.
//!
//! * **Texture atomics** use a scalar integer UAV. The host binds R32_UINT
//!   for 32-bit operations and R32G32_UINT for 64-bit operations. The latter
//!   require SM 6.6 atomic support on typed and descriptor-heap resources.
//!
//! Entry points: [`translate`] (container bytes as the title passes them
//! at pipeline creation → [`HostShader`]), [`emit`] (the same with the
//! earlier stages already run). The root constants of each stage must
//! cover [`HostShader::user_data_dwords`]. Stability: these types and the
//! binding scheme are what pipeline creation builds on; changes are
//! announced.
//! * **Signatures** as the console container has them (same semantics,
//!   registers and masks), so the input layout and stage linking are the
//!   title's; pixel outputs are plain 32-bit values.
//! * **Mesh shaders** ([`HwStage::Ms`], `ms_6_6`): user data and
//!   descriptors as above (the root constants visible to the mesh stage);
//!   the pipeline is a mesh pipeline (pipeline-state stream, no input
//!   layout) with the title's pixel shader. The thread group is the
//!   console's in lanes (`[numthreads]` in the DXIL), the vertex and
//!   primitive maxima its own, triangles only, no wave size required. The
//!   console numbers groups in x only: the draw path passes the title's
//!   count as `DispatchMesh(x, 1, 1)`. Per-primitive outputs (`PSG1`) are
//!   the console's, without `SV_PrimitiveID` and `SV_CullPrimitive` (the
//!   console never exports them).
//! * **Rectangle lists** ([`rect_list_gs`], `gs_6_6`): the console draws a
//!   rectangle from three vertices; the host has no such topology. A
//!   pipeline the title makes for rectangles (topology type 19) gets a
//!   geometry shader of ours between the translated vertex and pixel
//!   shaders and draws triangle lists with the title's own vertex counts.
//!   It binds nothing.

mod bitcode;
#[cfg(test)]
mod census_tests;
#[cfg(test)]
mod folded_join_tests;
mod container;
mod cost;
#[cfg(all(test, windows))]
mod crosslane_tests;
#[cfg(all(test, windows))]
mod ds_permute_tests;
#[cfg(all(test, windows))]
mod cube_lod_tests;
#[cfg(all(test, windows))]
mod diff_tests;
#[cfg(all(test, windows))]
mod filter3d_tests;
#[cfg(all(test, windows))]
mod intersect_tests;
#[cfg(all(windows, any(test, feature = "host")))]
pub mod host;
mod lds;
#[cfg(test)]
mod lds_loop_tests;
mod lower;
mod own_bits;
#[cfg(all(test, windows))]
mod permlane_tests;
mod rect;
#[cfg(all(test, windows))]
mod sample_offsets_tests;
mod sampler;
mod shader;
mod threading;
#[cfg(windows)]
pub mod validator;
#[cfg(all(test, windows))]
mod probe_tests;
#[cfg(all(test, windows))]
mod rayquery_tests;
#[cfg(all(test, windows))]
mod size_tests;
#[cfg(all(test, windows))]
mod valu_tests;
#[cfg(all(test, windows))]
mod water_tiles_tests;
#[cfg(all(test, windows))]
mod waterfall_tests;
#[cfg(all(test, windows))]
mod wave64_tests;
#[cfg(all(test, windows))]
mod folded_tests;
mod wave;

use crate::dxbc::{Container, FourCC};
use crate::native::{HwStage, NativeProgram, RootType};
use crate::{ShaderError, io, ir, resource, structure};

pub use bitcode::census;
pub use sampler::StaticSampler;
pub use lower::{host_settings, lds_clamped, lds_clamped_mesh, sampled_marks_on, set_host_max_wave, set_host_rdna, with_pixel_mask, with_program};
pub use rect::rect_list_gs;
pub use shader::{
    MEMORY_FAULTS, MEMORY_PAGES, MEMORY_READ_ONLY, PAIR_MISS_ENTRIES, ROOT_CBV_SPACE, SAMPLED_MARKS, SAMPLER_SPACE, SLOT_FAULTS, SLOT_MEET, SLOT_MEMORY, SLOT_PAIR_MISSES, SLOT_SAMPLED, SLOT_STRIDES, SLOT_TLAS_BASE, SLOT_TLAS_MAX,
    SLOT_STRIDES_COUNT, SLOT_TABLE_STRIDES, SLOT_VIEW_ADDRESSES, USER_DATA_SPACE, VIEW_INTEGER, VIEW_SIGNED, VIEW_STRIDE_BITS, USER_DISPATCH_THREADS_X, USER_MEMORY_BASE, USER_ROOT_ADDRESS, USER_VIEW_ADDRESS, USER_VIEW_BIAS, USER_PIXEL_MASK,
    constants_raw, program_key, raw_views, set_raw_views, set_view_heap_limit, view_heap_limit,
};

/// The loop limit without an override: 2^20.
pub const DEFAULT_LOOP_LIMIT: u32 = lower::LOOP_LIMIT;

/// The iteration count after which a translated loop is left, per lane and
/// per entry into the loop: [`DEFAULT_LOOP_LIMIT`].
///
/// With the `diagnostics` feature, `VICTORY_SHADER_LOOP_LIMIT` (decimal or
/// `0x` hex, at least 1) sets it instead. A loop that hits the limit in
/// every lane of a full-screen pass still runs for seconds (2^20 times a
/// 4K screen is about 10^13 iterations); a much lower limit shows whether
/// such loops are what makes a frame slow. The value is part of the
/// translation, so the shader cache must key on it (`victory-gpu`'s does).
pub fn loop_limit() -> u32 {
    static LIMIT: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        if cfg!(feature = "diagnostics") {
            parse_loop_limit(std::env::var("VICTORY_SHADER_LOOP_LIMIT").ok().as_deref())
        } else {
            lower::LOOP_LIMIT
        }
    })
}

/// Linear highlight knee for the measured small-particle material, off by default.
pub fn particle_knee() -> Option<f32> {
    static KNEE: std::sync::OnceLock<Option<f32>> = std::sync::OnceLock::new();
    *KNEE.get_or_init(|| {
        std::env::var("VICTORY_PARTICLE_KNEE").ok()?.parse::<f32>().ok()
            .filter(|value| (0.0001..=1.0).contains(value))
    })
}

/// Whether a pixel shader's helper lane reads its own value where the console reads the first
/// lane's (`lower.rs` `first_lane`); on unless `VICTORY_HELPER_OWN=0`. Part of the translation:
/// the shader cache keys on it.
pub fn helper_own() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_HELPER_OWN").is_none_or(|v| v != "0"))
}

/// `DB_SHADER_CONTROL.DEPTH_BEFORE_SHADER` of a console pixel program: the
/// depth and stencil tests (and the depth write) run before the program, as
/// HLSL's `[earlydepthstencil]` asks.
pub(crate) const DEPTH_BEFORE_SHADER: u32 = 1 << 12;
/// `DB_SHADER_CONTROL`'s Z_EXPORT_ENABLE, STENCIL_TEST_VAL_EXPORT_ENABLE,
/// STENCIL_OP_VAL_EXPORT_ENABLE and MASK_EXPORT_ENABLE.
const DEPTH_STENCIL_COVERAGE_EXPORT: u32 = 0b111 | (1 << 8);

#[cfg(test)]
thread_local! {
    /// [`early_depth`] for the tests of one thread.
    static EARLY_DEPTH_FOR_TESTS: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// `VICTORY_EARLY_DEPTH=1`: a pixel program whose console code tests depth and
/// stencil before it runs ([`DEPTH_BEFORE_SHADER`]) gets D3D12's early
/// depth-stencil test too (DXIL shader flag ForceEarlyDepthStencil). Without
/// it the host tests after the program wherever the program writes to
/// unordered views or discards, and its writes to unordered views land for
/// pixels the depth test then rejects. The title's transparent pass (glass)
/// keeps its nearest depth and motion with 64-bit atomics into a texture that
/// a later full-screen draw writes into the scene depth and motion vectors
/// with the depth test off: glass behind a character's hair took the hair's
/// place there, and the heat-haze and in-scattering pass
/// (731a39171b568298), which picks its effect by each pixel's distance, read
/// those pixels at the glass's (or the world's beyond it) distance. Off by
/// default. Part of the translation: the shader cache keys on it
/// (`victory-gpu`'s does, while it is on).
pub fn early_depth() -> bool {
    #[cfg(test)]
    if let Some(on) = EARLY_DEPTH_FOR_TESTS.with(std::cell::Cell::get) {
        return on;
    }
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_EARLY_DEPTH").is_some_and(|v| v == "1"))
}

/// What a pixel program gets of its console code's early depth test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EarlyDepth {
    /// The console tests after the program (or it is no pixel program).
    NotAsked,
    /// D3D12's early test ([`early_depth`] on).
    Given,
    /// The late test: [`early_depth`] is off.
    Off,
    /// The late test: the program writes depth, stencil or coverage.
    Exports,
}

/// [`EarlyDepth`] of a pixel program with `db_shader_control` and these
/// outputs, with [`early_depth`] `on`. Pure, for testing.
pub(crate) fn early_depth_of(db_shader_control: u32, outputs: &[container::SigElement], on: bool) -> EarlyDepth {
    if db_shader_control & DEPTH_BEFORE_SHADER == 0 {
        EarlyDepth::NotAsked
    } else if db_shader_control & DEPTH_STENCIL_COVERAGE_EXPORT != 0
        // SV_Coverage, SV_Depth, SV_DepthLessEqual, SV_DepthGreaterEqual, SV_StencilRef.
        || outputs.iter().any(|o| matches!(o.kind, 14 | 17..=20))
    {
        EarlyDepth::Exports
    } else if on {
        EarlyDepth::Given
    } else {
        EarlyDepth::Off
    }
}

static EARLY_DEPTH_COUNTS: [std::sync::atomic::AtomicU64; 3] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 3];

/// Pixel programs translated since the start whose console code tests depth
/// before them ([`early_depth`]): given D3D12's early test, left with the
/// late one because the switch is off, left with it because they write
/// depth, stencil or coverage. (Translations served from the shader cache are not
/// counted: a first run with the switch on translates every program anew.)
pub fn early_depth_counts() -> [u64; 3] {
    EARLY_DEPTH_COUNTS.each_ref().map(|n| n.load(std::sync::atomic::Ordering::Relaxed))
}

/// Which of a translated program's group barriers wait for the whole
/// group (`GroupMemoryBarrierWithGroupSync`); the others keep their memory
/// fence and lose the wait. A wait that some thread of the group never
/// reaches is undefined on the host, and NVIDIA's wait is for every
/// thread: the group stands until Windows resets the card. (The console's
/// barrier is the wave's, whatever lanes are live, and a wave that ended
/// is not waited for.) `VICTORY_GROUP_SYNC`:
/// - unset or `2`: every barrier waits, as before.
/// - `1`: the title's `s_barrier` waits only in a block every lane runs,
///   in a program no lane can be cut out of at the iteration limit.
/// - `0`: no barrier waits, neither the title's nor the ones the
///   translation adds (wave64 programs in two host waves exchange through
///   them, so such programs compute wrong values). For one run that tells
///   whether a barrier is what stops the card: with it no run can stand in
///   a barrier.
///
/// Part of the translation: the shader cache keys on it (`victory-gpu`'s
/// does).
pub fn group_sync() -> u8 {
    static MODE: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    *MODE.get_or_init(|| match std::env::var("VICTORY_GROUP_SYNC").ok().as_deref().map(str::trim) {
        Some("0") => 0,
        Some("1") => 1,
        _ => 2,
    })
}

#[cfg(test)]
thread_local! {
    /// A test's choice for [`hw_rt`], for its thread only.
    pub(crate) static TEST_HW_RT: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// `VICTORY_HW_RT=1` (off by default; being measured): hardware ray tracing.
/// The console's traversal loops of the title's ray-tracing compute programs
/// (`image_bvh64_intersect_ray`, `image_bvh_intersect_ray` pairs) are lifted
/// to DXR 1.1 `RayQuery` where every value they leave behind is accounted for
/// (`lower/rayquery.rs`); a loop that is not keeps the software traversal
/// (`intersect.rs`). The host builds the acceleration structures from the
/// title's `XboxBvhBuilder` calls (`victory-gpu` `hwrt.rs`) and reads this
/// same variable (`victory_gpu::hwrt::requested`). Not with
/// `VICTORY_BVH_BUILDER=1` (the host keeps hardware RT and says so). Part of
/// the translation: the shader cache keys on it. (Ported from
/// Leslie-d-a/VIctory-NVIDIA-HWRT 570a7f7c/61e389e0; original by dakisback2
/// 85b0b11b, ecc49d5b and 72f8316a.)
pub fn hw_rt() -> bool {
    #[cfg(test)]
    if let Some(on) = TEST_HW_RT.get() {
        return on;
    }
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_HW_RT").is_some_and(|v| v == "1"))
}

#[cfg(test)]
thread_local! {
    /// A test's choice for [`hw_rt_lift`], for its thread only.
    pub(crate) static TEST_HW_RT_LIFT: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// `VICTORY_HW_RT_LIFT=0` (diagnostic, #3706; unset or any other value: the
/// loops are lifted as before): with [`hw_rt`], no traversal loop is lifted
/// to `RayQuery`, so every ray takes the software walk's forced miss
/// ([`bvh_miss`]), while the host keeps everything else of the hardware path
/// (the HLE builder, bottom/top level builds and refits, the instances'
/// remap, the index/vertex copies). It tells a device removal in the
/// structure building from one in the lifted traversal. The loops are still
/// found and counted (`lifted 0 of N`, reason `VICTORY_HW_RT_LIFT=0`). Part of
/// the translation: the shader cache keys on it when set to 0.
pub fn hw_rt_lift() -> bool {
    #[cfg(test)]
    if let Some(on) = TEST_HW_RT_LIFT.get() {
        return on;
    }
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| !std::env::var_os("VICTORY_HW_RT_LIFT").is_some_and(|v| v == "0"))
}

/// What became of a compute program's ray queries with [`hw_rt`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RayQueries {
    /// Root `RaytracingAccelerationStructure` SRVs of the lifted queries:
    /// `(tlas_root_slot, table_root_slot, table_dword)`, `tlas_root_slot` in
    /// `SLOT_TLAS_BASE..=SLOT_TLAS_MAX` (also in `root_srvs`). The host binds
    /// there the host structure of the console structure whose address is in
    /// the buffer descriptor at dword `table_dword` of the table of root
    /// parameter `table_root_slot`.
    pub tlas_srvs: Vec<(u8, u8, u32)>,
    /// Traversal loops found: per-lane (`image_bvh64_intersect_ray`), and
    /// wave-shared pairs (`image_bvh_intersect_ray`).
    pub found: [u16; 2],
    /// Of those, lifted to `RayQuery` (the others keep the software walk).
    pub lifted: [u16; 2],
    /// Why the first loop not lifted was not (short).
    pub why: Option<String>,
}

impl RayQueries {
    /// Traversal loops found.
    pub fn found(&self) -> u32 {
        u32::from(self.found[0]) + u32::from(self.found[1])
    }

    /// Of those, lifted.
    pub fn lifted(&self) -> u32 {
        u32::from(self.lifted[0]) + u32::from(self.lifted[1])
    }
}

/// Whether buffer atomics of the ray-tracing structure builder stand between
/// two fences (`VICTORY_BVH_FENCES=0`: they do not). Part of the
/// translation: the shader cache keys on it.
pub fn builder_fences() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_BVH_FENCES").is_none_or(|v| v != "0"))
}

/// Whether a load by address in a program that walks the title's structures
/// takes the copy an earlier load of the same 64 KiB page found, without a
/// look in the directory of its own (`lower.rs` `memory_near`;
/// `VICTORY_MEMORY_NEAR=0`: every load looks). The same bytes are read
/// either way: the switch is for measuring what the looks cost. Part of the
/// translation: the shader cache keys on it.
pub fn memory_near() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_MEMORY_NEAR").is_none_or(|v| v != "0"))
}

/// Whether the structure builder's accesses through its root views stay near
/// them, and a size in a structure's header that cannot be one counts as none
/// (`VICTORY_BVH_BOUNDS=0`: neither). Part of the translation: the shader
/// cache keys on it.
pub fn builder_bounds() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_BVH_BOUNDS").is_none_or(|v| v != "0"))
}

/// Whether ray-tracing node tests answer "no hit" and read nothing
/// (opt-in via `VICTORY_BVH_NO_HIT=1`; off by default; never active with
/// `VICTORY_BVH_BUILDER=1`).
/// Part of the translation: the shader cache keys on it (`victory-gpu`'s does).
pub fn bvh_no_hit() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        bvh_no_hit_for(
            std::env::var_os("VICTORY_BVH_NO_HIT").as_deref(),
            std::env::var_os("VICTORY_BVH_BUILDER").as_deref(),
        )
    })
}

/// Whether a ray's node test misses every node: `VICTORY_BVH_MISS=1`, and the
/// title's structure builder off (`VICTORY_BVH_BUILDER=1`, the F1 menu's ray
/// tracing: then the structures are real and the walk is the title's); and
/// always with hardware ray tracing ([`hw_rt`], `VICTORY_HW_RT=1`), whose
/// loops left unlifted would otherwise walk console structures that are never
/// written.
/// Part of the translation: the shader cache keys on it (`victory-gpu`'s
/// does), and on this, not on the switch's value alone, which stays what it
/// was when the builder is turned on.
pub fn bvh_miss() -> bool {
    lower::intersect::bvh_miss()
}

/// The name of every `VICTORY_*` switch the translator's source reads (found
/// by `build.rs`; its tests' own among them). For whoever keys a cache on a
/// translation, to notice a switch that is not in the key yet.
pub fn switches() -> impl Iterator<Item = &'static str> {
    env!("VICTORY_SHADER_SWITCHES").split(',').filter(|n| !n.is_empty())
}

/// Pure decision for [`bvh_no_hit`], for testing.
pub(crate) fn bvh_no_hit_for(
    no_hit_env: Option<&std::ffi::OsStr>,
    builder_env: Option<&std::ffi::OsStr>,
) -> bool {
    no_hit_env.is_some_and(|v| v == "1") && builder_env.is_none_or(|v| v != "1")
}

/// The clean-up passes that run over a translated program before it is
/// written (`bitcode::opt`): a set of that module's pass bits. Every pass
/// is exact, so the switch is for telling a translator fault from a
/// clean-up fault, and for measuring what the clean-up is worth.
/// `VICTORY_SHADER_OPT`:
/// - unset: every pass except `WIDE` (`447`).
/// - `0`: none (the module as the lowering made it).
/// - a number (decimal or `0x` hex): those passes; 1 dead code, 2 constants
///   and identities, 4 one instruction for one value, 8 what a branch taken
///   says about its condition, 16 one read for one place within a block,
///   thread-private store forwarding, and non-aliasing local/shared read reuse, 32 a first-lane read of two host
///   waves without the round that asks which half has a lane (where every lane
///   has one), 64 the dwords of one console load read by one call for every
///   four (not on unless asked: `511` is every pass with it), 128 pure
///   loop-invariant code motion, 256 adjacent and read-after-read redundant
///   barrier elimination.
///
/// Part of the translation: the shader cache keys on it (`victory-gpu`'s
/// does).
pub fn shader_opt() -> u32 {
    #[cfg(test)]
    if let Some(passes) = TEST_SHADER_OPT.with(std::cell::Cell::get) {
        return passes & bitcode::opt::ALL;
    }
    static PASSES: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *PASSES.get_or_init(|| parse_shader_opt(std::env::var("VICTORY_SHADER_OPT").ok().as_deref()))
}

#[cfg(test)]
thread_local! {
    static TEST_SHADER_OPT: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// Runs `f` with `shader_opt()` overridden to `passes` on the current thread
/// (tests only; restores the previous override on unwind).
#[cfg(test)]
pub(crate) fn with_shader_opt<R>(passes: u32, f: impl FnOnce() -> R) -> R {
    struct Reset(Option<u32>);
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_SHADER_OPT.with(|c| c.set(self.0));
        }
    }
    let prev = TEST_SHADER_OPT.with(|c| c.replace(Some(passes)));
    let _guard = Reset(prev);
    f()
}

/// On a host whose shaders run on the console's own kind of hardware (AMD
/// RDNA, [`set_host_rdna`]): which of the console's float instructions are
/// written as the one host operation the driver makes the same instruction
/// of, instead of spelled out in operations every host agrees on.
/// `VICTORY_RDNA_FLOAT`: a set of [`rdna`]'s bits (decimal or `0x` hex); all
/// of them when it is unset, `0` none. Nothing on other hosts.
///
/// Measured on an RX 7900 XTX (a frame of the yard, replayed turn by turn with
/// and without): the title's dispatches and draws 18.4 -> 17.6 ms, 0.4 of it
/// without [`rdna::LEGACY`]. Tried and worth nothing there: `v_mad_f32` as one
/// multiply-add, a fast reciprocal, scalar buffer loads of four dwords at once,
/// a wave size for every compute program (32, 64, the console's).
///
/// Part of the translation: the shader cache keys on it ([`host_settings`]).
pub fn rdna_float() -> u32 {
    static BITS: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *BITS.get_or_init(|| {
        let value = std::env::var("VICTORY_RDNA_FLOAT").ok();
        parse_set(value.as_deref(), rdna::ALL, rdna::ALL)
    })
}

/// The bits of [`rdna_float`].
pub mod rdna {
    /// `v_max_f32` and the like: the host's FMax and FMin, without the code
    /// that orders -0 below +0.
    pub const MAX_MIN: u32 = 1;
    /// `v_mul_legacy_f32` and the like (0 times anything is 0): a plain product
    /// where no factor can be an infinity or no number where the other is 0,
    /// and one comparison where it can. A zero may have the other sign.
    pub const LEGACY: u32 = 2;
    /// `v_med3_f32` of a value between two ordered constants: a minimum of a
    /// maximum.
    pub const MED3: u32 = 4;
    /// `v_fract_f32`: the host's Frc as it is.
    pub const FRACT: u32 = 8;
    pub const ALL: u32 = 15;
}

/// A switch's set of bits; `unset` when it is unset or unreadable. Pure, for
/// testing.
fn parse_set(value: Option<&str>, unset: u32, all: u32) -> u32 {
    let parsed = value
        .map(str::trim)
        .and_then(|v| match v.strip_prefix("0x") {
            Some(hex) => u32::from_str_radix(hex, 16).ok(),
            None => v.parse().ok(),
        });
    parsed.map_or(unset, |n| n & all)
}

/// Every `VICTORY_*` switch the translator's sources name (`build.rs`,
/// comma-separated): for a cache's check that each one that changes a
/// translation is in its key (`victory-gpu`'s shader cache).
pub const SWITCHES: &str = env!("VICTORY_SHADER_SWITCHES");

/// Everything a translation depends on besides the container: the
/// translator's own source (hashed at build time), the value of every
/// `VICTORY_*` switch it reads, the host facts the device hands it (widest
/// wave, view heap limit) and the settings above. The shader cache keys on
/// this instead of on the whole executable, so a rebuild that leaves the
/// translator alone keeps its translations. Call it after the device is made.
pub fn translation_fingerprint() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(env!("VICTORY_SHADER_SOURCE_HASH").as_bytes());
    out.push(u8::from(cfg!(feature = "diagnostics")));
    out.push(u8::from(cfg!(debug_assertions)));
    for name in SWITCHES.split(',').filter(|n| !n.is_empty()) {
        out.extend_from_slice(name.as_bytes());
        out.push(b'=');
        if let Some(value) = std::env::var_os(name) {
            out.extend_from_slice(value.as_encoded_bytes());
        }
        out.push(0);
    }
    out.extend_from_slice(&lower::host_max_wave().to_le_bytes());
    out.extend_from_slice(&lower::host_rdna().to_le_bytes());
    out.extend_from_slice(&shader::view_heap_limit().to_le_bytes());
    out.extend_from_slice(&shader::raw_views().to_le_bytes());
    out.extend_from_slice(&loop_limit().to_le_bytes());
    out.push(group_sync());
    out.extend_from_slice(&shader_opt().to_le_bytes());
    out
}

/// `VICTORY_SHADER_OPT`'s value; every pass when it is unset or
/// unreadable. Pure, for testing.
fn parse_shader_opt(value: Option<&str>) -> u32 {
    let parsed = value
        .map(str::trim)
        .and_then(|v| match v.strip_prefix("0x") {
            Some(hex) => u32::from_str_radix(hex, 16).ok(),
            None => v.parse().ok(),
        });
    parsed.map_or(bitcode::opt::DEFAULT, |n| n & bitcode::opt::ALL)
}

/// `VICTORY_SHADER_LOOP_LIMIT`'s value; the default when it is unset,
/// unreadable or 0. Pure, for testing.
fn parse_loop_limit(value: Option<&str>) -> u32 {
    let parsed = value
        .map(str::trim)
        .and_then(|v| match v.strip_prefix("0x") {
            Some(hex) => u32::from_str_radix(hex, 16).ok(),
            None => v.parse().ok(),
        });
    match parsed {
        Some(n) if n > 0 => n,
        _ => lower::LOOP_LIMIT,
    }
}

/// A translated shader and what the host binds for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostShader {
    pub stage: HwStage,
    /// The DXIL container, hashed as D3D12 expects.
    pub dxil: Vec<u8>,
    /// The user-data dwords the shader reads.
    pub user_data: Vec<UserData>,
    /// Immediate samplers: the four sampler words of `s<n>`.
    pub samplers: Vec<[u32; 4]>,
    /// The same samplers decoded, `s<n>` at position n: the static sampler
    /// descriptions the host's root signature declares.
    pub static_samplers: Vec<StaticSampler>,
    /// Root CBVs the shader reads: root parameter indices, each bound as
    /// `b<index>` in [`ROOT_CBV_SPACE`].
    pub root_cbvs: Vec<u8>,
    /// Root SRVs (raw buffers) the shader reads: `t<index>` in
    /// [`ROOT_CBV_SPACE`].
    pub root_srvs: Vec<u8>,
    /// Root UAVs (raw buffers) the shader reads or writes: `u<index>` in
    /// [`ROOT_CBV_SPACE`].
    pub root_uavs: Vec<u8>,
    /// Heap descriptors that can be selected from root state at bind time.
    pub root_indexed_views: Vec<crate::resource::RootIndexedView>,
    /// With [`hw_rt`]: its ray queries (empty otherwise, and for programs
    /// without any).
    pub ray_queries: RayQueries,
}

impl HostShader {
    /// Size of the user-data buffer the shader declares, in dwords (a
    /// multiple of 4; 0 when it reads none). Root constants must cover it.
    pub fn user_data_dwords(&self) -> u32 {
        let n = self
            .user_data
            .iter()
            .map(|u| u.index + 1)
            .max()
            .unwrap_or(0);
        n.next_multiple_of(4)
    }
}

/// One dword of user data and the root parameter that fills it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserData {
    /// Dword in the user-data buffer (the console's user-data index).
    pub index: u32,
    /// Root parameter index in the title's root signature.
    pub slot: u8,
    /// `Constants` or `Table` (see the module notes for the value).
    pub root: RootType,
    /// Dword within the parameter.
    pub dword: u32,
}

/// Translates the vertex, pixel, compute or mesh program of a console
/// shader container.
///
/// A program refused because the first half of an interpolation is read as
/// data is translated once more with first halves evaluated as the pair
/// they start (`lower::with_first_half_pairs`), and only such a program:
/// with that on for every program, 8,551 pixel programs of the title that
/// already translated came out changed (an extra evaluation in each), for
/// the sake of 9 that did not translate.
pub fn translate(container: &[u8]) -> Result<HostShader, ShaderError> {
    // (the key its pair meetings note a run-out by, SLOT_PAIR_MISSES; and whether
    // VICTORY_WAVE_PAIR_NOT keeps the program out of the pair form)
    lower::pair::PROGRAM_KEY.set(program_key(container));
    lower::pair::keep_out(container);
    // (whether its rays are shadow rays: occluded while the structures are not built)
    lower::intersect::note_program(container);
    match translate_plain(container) {
        Err(ShaderError::Unsupported { what, .. }) if what == lower::FIRST_HALF => {
            lower::with_first_half_pairs(|| translate_plain(container))
        }
        other => other,
    }
}

mod mesh_link;
pub use mesh_link::{link_mesh, link_pixel, mesh_link_enabled, mesh_requires_link};
mod water_tile_append;

fn translate_plain(container: &[u8]) -> Result<HostShader, ShaderError> {
    let c = Container::parse(container)?;
    let dxil = c
        .part(FourCC::DXIL)
        .or(c.part(FourCC::ACCC))
        .ok_or(ShaderError::Malformed("no DXIL part"))?;
    let mut native = crate::native_programs(dxil.data)?
        .into_iter()
        .find(|p| {
            matches!(
                p.stage,
                HwStage::Vs | HwStage::Ps | HwStage::Cs | HwStage::Ms
            )
        })
        .ok_or(ShaderError::Unsupported {
            offset: 0,
            what: "a container without a vertex, pixel, compute or mesh program",
        })?;
    if lower::host_max_wave() == 32 && c.digest == water_tile_append::CONTAINER_ID {
        water_tile_append::rewrite(&mut native)?;
    }
    let p = crate::spill::build(&native)?;
    // Structurisation first: tracing per-lane descriptors needs it (its
    // failure is reported after the earlier stages').
    let st = structure::structure(&p);
    let res = resource::track(&p, &native.layout, native.stage, st.as_ref().ok())?;
    let io = io::raise(&p, &native)?;
    let st = st?;
    emit(&c, &native, &p, &st, &io, &res)
}

/// Meet sites the face-relocation compute emitted, or 0 before it is translated.
pub fn defrag_meet_sites() -> u32 {
    lower::meet_sites()
}

/// Shader LDS reads and writes that received their own half-meet.
pub fn defrag_lds_sites() -> (u32, u32) {
    lower::meet_lds_sites()
}

/// Emits a program whose earlier stages already ran ([`emit_once`]). A wave64 compute program
/// that does not translate with the branches that close or leave its loops taken by each host
/// wave together ([`loops_wave`]) is tried once more without them, as before that step: the
/// underwater picture's program (`926c46bab3b86bd6`) translated before it and no longer did, so
/// its dispatch was dropped and diving showed a field of white flares (#539, #570).
pub fn emit(
    c: &Container,
    native: &NativeProgram,
    p: &ir::Program,
    st: &structure::Structured,
    io: &io::Io,
    res: &resource::Resources,
) -> Result<HostShader, ShaderError> {
    let first = emit_with_loop_retry(c, native, p, st, io, res);
    if matches!(&first, Err(ShaderError::Unsupported { what, .. }) if *what == NO_WAVE32_LOWERING)
        && native.stage == HwStage::Cs
        && native.wave64
        && lower::host_max_wave() == 32
        && matches!(native.io, crate::native::StageIo::Cs(cs) if cs.threads.iter().product::<u32>() == 64)
        && known_write_only_kernel(c.digest)
        && std::env::var_os("VICTORY_LDS_WRITE_ONLY_OK").is_none()
        && let Ok(shader) = lds::with_known_write_only_retry(|| emit_with_loop_retry(c, native, p, st, io, res))
    {
        if std::env::var_os("VICTORY_WAVE_WHY").is_some() {
            eprintln!("WAVE64-RETRY known write-only LDS kernel: wave Some(32)");
        }
        return Ok(shader);
    }
    first
}

const NO_WAVE32_LOWERING: &str = "no wave32 lowering for this wave64 program";

/// These captured compute kernels already emitted Wave32 before the strict
/// LDS analysis. Try that write-only policy only after normal lowering fails.
fn known_write_only_kernel(digest: [u8; 16]) -> bool {
    matches!(
        digest,
              [0x2c, 0xf2, 0x1c, 0x78, 0xc9, 0x05, 0xae, 0xb6, 0xee, 0x3a, 0xe5, 0x6d, 0xed, 0x94, 0xa6, 0xf5] // CS_Classification_Water
            | [0x49, 0x98, 0xaa, 0xd0, 0x74, 0x54, 0x01, 0x59, 0x85, 0x96, 0x0a, 0x4e, 0x1f, 0x56, 0x67, 0x85] // CS_ProjDecalReduceClassification_Scalarized
            | [0xc0, 0xf4, 0xa2, 0x3c, 0xaa, 0xa3, 0xe2, 0x34, 0xdc, 0xac, 0x7c, 0x40, 0x4c, 0x57, 0x48, 0x57] // CS_Tree_BatchCull
            | [0xfa, 0xf2, 0xf5, 0x39, 0xe1, 0x4d, 0x98, 0x63, 0x1b, 0x0b, 0xd8, 0x4a, 0x99, 0xbd, 0x3b, 0x83] // CS_VarianceFilterAlpha
            | [0x6a, 0xc0, 0x3a, 0x0d, 0xa9, 0xb6, 0x80, 0x0d, 0xac, 0x87, 0x42, 0x32, 0x9d, 0x4f, 0x84, 0x82] // CS_Tree_BatchCull_ImposterOnly
            | [0xd3, 0x2c, 0xbc, 0xbf, 0xff, 0x6a, 0x0c, 0x04, 0x80, 0xb5, 0x06, 0xd8, 0xf7, 0xd6, 0x58, 0xf9] // CS_CollisionRaytraced
    )
}

fn emit_with_loop_retry(
    c: &Container,
    native: &NativeProgram,
    p: &ir::Program,
    st: &structure::Structured,
    io: &io::Io,
    res: &resource::Resources,
) -> Result<HostShader, ShaderError> {
    let first = emit_once(c, native, p, st, io, res);
    if !matches!(first, Err(ShaderError::Unsupported { .. })) || !loops_wave(native) {
        return first;
    }
    LOOPS_OFF.with(|off| off.set(true));
    let again = emit_once(c, native, p, st, io, res);
    LOOPS_OFF.with(|off| off.set(false));
    match again {
        Ok(shader) => {
            if std::env::var_os("VICTORY_WAVE_WHY").is_some() {
                eprintln!("WAVE-LOOPS left out: the program translates without them");
            }
            Ok(shader)
        }
        Err(_) => first,
    }
}

thread_local! {
    /// [`emit`]'s second try: [`loops_wave`] off.
    static LOOPS_OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// One try of [`emit`].
fn emit_once(
    c: &Container,
    native: &NativeProgram,
    p: &ir::Program,
    st: &structure::Structured,
    io: &io::Io,
    res: &resource::Resources,
) -> Result<HostShader, ShaderError> {
    let strict = emit_strict(c, native, p, st, io, res);
    // A wave64 program left at 64 lanes on a 32-lane host is dropped: try it once more with
    // the LDS write-only shortcut, the rule before #43 ([`lds::with_last_resort`]).
    let refused = |r: &Result<HostShader, ShaderError>| {
        matches!(r, Err(ShaderError::Unsupported { what, .. }) if *what == "no wave32 lowering for this wave64 program")
            && lower::host_max_wave() == 32
    };
    // First the wave-wide form ([`widen`]), which the listed scene kernels already take: tried
    // only for a program that would be dropped, so none that translates changes.
    let strict = if refused(&strict) && wide_fallback_on() && !lower::wide_fallback_skipped() && std::env::var_os("VICTORY_WAVE_WIDE").is_none() {
        let wide = with_wide_fallback(|| emit_strict(c, native, p, st, io, res));
        if wide.is_ok() { wide } else { strict }
    } else {
        strict
    };
    if refused(&strict) && lower::last_resort_wanted() {
        return match lds::with_last_resort(|| emit_strict(c, native, p, st, io, res)) {
            Ok(shader) => Ok(shader),
            Err(_) => strict,
        };
    }
    strict
}

thread_local! {
    /// The wave-wide form as the last resort ([`with_wide_fallback`]).
    static WIDE_FALLBACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs `f` (a translation) with the wave-wide form on, as `VICTORY_WAVE_WIDE=1` has it for
/// every program.
fn with_wide_fallback<T>(f: impl FnOnce() -> T) -> T {
    let before = WIDE_FALLBACK.replace(true);
    let out = f();
    WIDE_FALLBACK.set(before);
    out
}

/// `VICTORY_WAVE_WIDE_FALLBACK=0`: a wave64 compute program no other form lowers on a 32-lane
/// host is dropped. On (the default), it is tried in the wave-wide form, as the listed scene
/// kernels are: 77 of the 79 the title's set had refused translate so (the screen probes and
/// their gather, the shadow and decal classification, the TAA and reflection resolves, the
/// particles; 2026-11-28). Unlike `VICTORY_WAVE_WIDE=1`, the programs that translate without it
/// are left as they are (that switch lost the card on two of those).
fn wide_fallback_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("VICTORY_WAVE_WIDE_FALLBACK").is_none_or(|v| v != "0"))
}

fn emit_strict(
    c: &Container,
    native: &NativeProgram,
    p: &ir::Program,
    st: &structure::Structured,
    io: &io::Io,
    res: &resource::Resources,
) -> Result<HostShader, ShaderError> {
    // (what an earlier program's lowering on this thread left behind)
    lower::take_needs();
    let original = emit_program(c, native, p, st, io, res);
    // A console wave64 compute program on a host of 32-lane waves that
    // still needs 64 lanes, or whose cross-lane code sits where not every
    // lane runs: once more with its early-outs left out
    // ([`ir::without_early_outs`]), which is what usually keeps the whole
    // body from being a block every lane runs.
    let stuck = match &original {
        Ok((_, wave)) => *wave == Some(64),
        Err(ShaderError::Unsupported { what, .. }) => lower::needs_every_lane(what),
        Err(_) => false,
    };
    // (a mask with lanes elsewhere is only helped by the exact forms: not by each half-wave
    // on its own)
    let exact_only = matches!(&original, Err(ShaderError::Unsupported { what, .. }) if *what == lower::MASK_ELSEWHERE);
    if stuck && native.stage == HwStage::Cs && native.wave64 && lower::host_max_wave() == 32 {
        let why = std::env::var_os("VICTORY_WAVE_WHY").is_some();
        if why {
            // (the digest names the program in `scene_kernel` below)
            eprintln!("WAVE64-SHADER digest={:02x?}", c.digest);
        }
        let report = |what: &str, r: &Result<(HostShader, Option<u32>), ShaderError>| {
            if why {
                match r {
                    Ok((_, wave)) => eprintln!("WAVE64-RETRY {what}: wave {wave:?}"),
                    Err(e) => eprintln!("WAVE64-RETRY {what}: {e}"),
                }
            }
        };
        let done = |r: &Result<(HostShader, Option<u32>), ShaderError>| matches!(r, Ok((_, wave)) if *wave != Some(64));
        let try_fold = || {
            let r = folded(c, native, why);
            if why {
                match &r {
                    Ok(_) => eprintln!("WAVE64-RETRY folded: wave Some(32)"),
                    Err(e) => eprintln!("WAVE64-RETRY folded: {e}"),
                }
            }
            r
        };
        // Each host wave as a wave of its own (`lower::with_local_waves`),
        // for programs still stopped where not every lane runs.
        let local_on = std::env::var_os("VICTORY_WAVE_LOCAL").is_none_or(|v| v != "0");
        // Where the wave operations are the allocation idiom
        // ([`lower::wave_local`]) that is exact. Other programs are taken
        // the same way last of all, each half-wave giving its own results
        // (approximate: a tile-wide result becomes two half-tile ones);
        // `VICTORY_WAVE_LOCAL=idiom` refuses those instead.
        let strict = std::env::var_os("VICTORY_WAVE_LOCAL").is_some_and(|v| v == "idiom");
        let idiom = |p: &ir::Program, st: &structure::Structured| match lower::wave_local(p, st) {
            Ok(()) => true,
            Err((offset, what)) => {
                if why {
                    eprintln!("WAVE64-RETRY local waves: not the allocation idiom at {offset:#x}: {what}");
                }
                false
            }
        };
        // The program in two other forms: without its early-outs, and
        // without any branch that only skips code no lane is left for.
        let form = |label: &str, p: Option<ir::Program>| {
            let Some(p) = p else {
                if why {
                    eprintln!("WAVE64-FORM {label}: ir returned None");
                }
                return None;
            };
            let st = match structure::structure(&p) {
                Ok(st) => st,
                Err(e) => {
                    if why {
                        eprintln!("WAVE64-FORM {label}: structure failed: {e}");
                    }
                    return None;
                }
            };
            let io = match io::raise(&p, native) {
                Ok(io) => io,
                Err(e) => {
                    if why {
                        eprintln!("WAVE64-FORM {label}: io::raise failed: {e}");
                    }
                    return None;
                }
            };
            let res = match resource::track(&p, &native.layout, native.stage, Some(&st)) {
                Ok(res) => res,
                Err(e) => {
                    if why {
                        eprintln!("WAVE64-FORM {label}: resource::track failed: {e}");
                    }
                    return None;
                }
            };
            Some((p, st, io, res))
        };
        let forms = [
            ("without early-outs", form("without early-outs", ir::without_early_outs(p))),
            ("without skips", form("without skips", ir::without_skips(p, false))),
        ];
        for (name, f) in &forms {
            if let Some((p, st, io, res)) = f {
                let again = emit_program(c, native, p, st, io, res);
                report(name, &again);
                if done(&again) {
                    return again.map(|(shader, _)| shader);
                }
            }
        }
        // Off unless asked for (`VICTORY_WAVE_WIDE=1`), for a console wave run as two host
        // waves: this form puts group barriers inside branches and loops, and runs 121-124
        // lost the card in a submission of two programs that had just moved to it
        // (`ptfx_CS_lightAtlas_Sprite` and `_Trail`). The 32-lane programs' form below, which
        // has no barrier, stays on.
        let wide_option = std::env::var_os("VICTORY_WAVE_WIDE");
        // Both archived kernels use one logical wave per group and have
        // validated wave32 PSOs on RTX. Explicit policy wins.
        // The volumetric light's two tiled programs (`CS_TransmissionVolumetrics_Tiled`
        // and `_Tiled_LocalLights`, the game, build 1.0.2.1) are of that shape too: groups of 64,
        // an LDS read and write in one lane-branch region, so no other form translates
        // them on 32-lane hosts and their dispatches were dropped (no volumetric light
        // or fog on NVIDIA). Widened, they translate (4 and 7 branches taken wave-wide).
        // The underwater one (`CS_TransmissionVolumetricsSubmerged`) likewise (29 branches).
        // The triangle clip's heap defragmentation (`vfx_triangleClip:CS_DefragHeap_
        // ComputeRelocations`, groups of 128) holds two console waves, which walk the heap
        // each its own way: their host waves meet per console wave ([`widen`]). (Its
        // `CS_CollectTriangles_Meshlets`, groups of 1024, does not fit that way: its own LDS
        // is the host group's whole 32 KiB.)
        let threads = match &native.io {
            crate::native::StageIo::Cs(cs) => cs.threads.iter().product::<u32>(),
            _ => 0,
        };
        let scene_kernel = wide_by_default(&c.digest, threads);
        // The preferred build validates this one additional 64-thread water
        // lighting program with its wave-wide route. Keep it isolated for a
        // matched trial on this renderer, where the lowering has diverged.
        let water_portals = std::env::var_os("VICTORY_WATER_VOLUME_PORTALS").is_some_and(|v| v == "1")
            && c.digest == [0x4f, 0xa5, 0x83, 0x20, 0xd7, 0x61, 0xbf, 0x55, 0x81, 0x20, 0xf9, 0x2c, 0x19, 0xd3, 0x84, 0xaa]
            && threads == 64;
        let wide_on = WIDE_FALLBACK.get() || wide_option.as_ref().map_or(scene_kernel || water_portals, |v| v == "1");
        // CS_DefragHeap_ComputeRelocations: a group of two console waves. Its
        // divergent LDS is read and written in one region, so it only lowers
        // once that region is taken by both halves of a wave. The other wave
        // of the group does not wait (`with_half_meets`). Not the global switch.
        // `VICTORY_DEFRAG=0` leaves this compute untranslated, so its dispatches
        // are dropped and a run can be compared with one where it executes.
        let defrag_off = std::env::var_os("VICTORY_DEFRAG").is_some_and(|v| v == "0");
        let defrag = !defrag_off
            && c.digest
                == [
                    0x50, 0xcf, 0x28, 0x32, 0x8b, 0x58, 0x05, 0x3d, 0xa8, 0x9a, 0x8d, 0xa0, 0x1a,
                    0xa1, 0x23, 0xc6,
                ];
        // A single guest wave can iterate an active-lane loop until both host
        // halves have finished. The precise latch and convergence conditions
        // for the driver compute route are checked by widen().
        let driver_loop = wide_option.is_none()
            && c.part(FourCC::DXIL).is_none()
            && c.part(FourCC::ACCC).is_some()
            && matches!(&original, Err(ShaderError::Unsupported { what, .. })
                if *what == lower::DIVERGENT_MASK_EXCHANGE);
        // Single-wave64 compute groups (`threads == 64`): widening forward
        // branches that are outside any divergent (per-lane) loop never puts a
        // barrier inside a divergent loop and keeps both 32-lane halves in
        // lockstep. This prevents critical 64-lane shaders such as
        // `CS_GenerateShaderBinOffsets` and `CS_IrradianceCache_IntegrateIrradianceSH`
        // from falling back to `local waves (APPROXIMATE, any mask)`, which
        // breaks cross-half prefix sums, LDS reductions, and lane-63 broadcasts.
        // `VICTORY_SAFE_SINGLE_WAVE=0` leaves these to the forms before #1006 (a test while
        // foliage flickered in the combined build only, 2026-11-28).
        let safe_single_wave = wide_option.is_none()
            && std::env::var_os("VICTORY_SAFE_SINGLE_WAVE").is_none_or(|v| v != "0")
            && !wide_on
            && !driver_loop
            && !lower::wide_fallback_skipped()
            && matches!(native.io, crate::native::StageIo::Cs(cs) if cs.threads.iter().product::<u32>() == 64);
        // exact first: each host wave on its own where that is exact (the idiom, every
        // form; no barriers), then the other exact forms; then approximate
        for exact in [true, false] {
            if !exact {
                // Before the forms that cost group barriers (deep skips, wave-wide branches)
                // and the approximate ones, the program folded: foliage flickered from an
                // empty shader cache with folding off and those forms taken (v2026.11.29.02).
                // `VICTORY_WAVE_FOLDED=0` leaves this out.
                // Above 65 console VGPRs, folding doubles the register footprint past 132
                // host VGPRs (up to 260–314 host VGPRs on `ptfx_CS_lightAtlas_*` and
                // `CS_TransmissionVolumetrics_*`), spilling to scratch memory on NVIDIA and
                // costing 41–96 ms/frame of GPU time. Leave those to their wave-wide,
                // local-wave, or pair forms first, and fold them only at last resort below.
                const FOLD_BEFORE_WIDE_MAX_VGPRS: u16 = 65;
                if !crate::fold::enabled()
                    && crate::fold::last_resort()
                    && native.vgprs <= FOLD_BEFORE_WIDE_MAX_VGPRS
                    && fold_named(c)
                {
                    let r = folded(c, native, why);
                    if why {
                        match &r {
                            Ok(_) => eprintln!("WAVE64-RETRY folded (before wave-wide): wave Some(32)"),
                            Err(e) => eprintln!("WAVE64-RETRY folded (before wave-wide): {e}"),
                        }
                    }
                    if let Ok(shader) = r {
                        return Ok(shader);
                    }
                }
                // Before anything approximate, the exact forms that cost group barriers.
                // Every skip left out that the code after it cannot see
                // ([`ir::without_skips`], `deep`): most of the body is then code every
                // lane runs, where the two host waves can exchange.
                // (`VICTORY_WAVE_DEEP_SKIPS=0` and `VICTORY_WAVE_WIDE=0` turn the two off.)
                let deep_on = std::env::var_os("VICTORY_WAVE_DEEP_SKIPS").is_none_or(|v| v != "0");
                let deep = if deep_on { form("without skips, scalars followed", ir::without_skips(p, true)) } else { None };
                if let Some((p, st, io, res)) = &deep {
                    let again = emit_program(c, native, p, st, io, res);
                    report("without skips, scalars followed", &again);
                    if done(&again) {
                        return again.map(|(shader, _)| shader);
                    }
                }
                // Two console lanes per host lane (`crate::fold`) before `widen`:
                // exact 64-lane semantics without wave-wide barrier transformations
                // that break reflections/screen-probe passes (`WIDE_SKIP_DEFAULT`),
                // capped to 255 host VGPRs so >126-VGPR shaders do not spill to VRAM.
                if crate::fold::enabled() && fold_named(c) && crate::fold::fits_host_regs(native.vgprs)
                    && let Ok(shader) = try_fold()
                {
                    return Ok(shader);
                }
                // Still stopped where not every lane runs: the per-lane branches around
                // those places taken as the console takes them, by the whole wave at once
                // ([`widen`]), at two group barriers per such branch.
                if wide_on || driver_loop || defrag || safe_single_wave {
                    let bases = [
                        deep.as_ref().map(|f| &f.0),
                        forms[1].1.as_ref().map(|f| &f.0),
                        forms[0].1.as_ref().map(|f| &f.0),
                        Some(p),
                    ];
                    if let Some(base) = bases.into_iter().flatten().next() {
                        let mode = if wide_on || defrag {
                            WidenMode::All
                        } else if driver_loop {
                            WidenMode::DriverLoop
                        } else {
                            WidenMode::SafeSingleWave
                        };
                        let again = if defrag {
                            lower::with_half_meets(|| widen(c, native, base, why, mode, wide_on))
                        } else {
                            widen(c, native, base, why, mode, wide_on)
                        };
                        report("wave-wide branches", &again);
                        if done(&again) {
                            return again.map(|(shader, _)| shader);
                        }
                    }
                }
                if strict {
                    break;
                }
            }
            if !local_on || exact_only {
                continue;
            }
            for (name, f) in &forms {
                if let Some((p, st, io, res)) = f
                    && idiom(p, st) == exact
                {
                    let local = lower::with_local_waves(|| emit_program(c, native, p, st, io, res));
                    report(&format!("local waves ({}), {name}", if exact { "idiom" } else { "APPROXIMATE" }), &local);
                    if done(&local) {
                        return local.map(|(shader, _)| shader);
                    }
                }
            }
            if idiom(p, st) == exact {
                let local = lower::with_local_waves(|| emit_program(c, native, p, st, io, res));
                report(if exact { "local waves (idiom)" } else { "local waves (APPROXIMATE)" }, &local);
                if done(&local) {
                    return local.map(|(shader, _)| shader);
                }
            }
        }
        if local_on && !exact_only {
            // Last: every mask and lane read per host wave.
            if !strict {
                for (name, f) in &forms {
                    if let Some((p, st, io, res)) = f {
                        let local = lower::with_local_waves_any(|| emit_program(c, native, p, st, io, res));
                        report(&format!("local waves (APPROXIMATE, any mask), {name}"), &local);
                        if done(&local) {
                            return local.map(|(shader, _)| shader);
                        }
                    }
                }
                let local = lower::with_local_waves_any(|| emit_program(c, native, p, st, io, res));
                report("local waves (APPROXIMATE, any mask)", &local);
                if done(&local) {
                    return local.map(|(shader, _)| shader);
                }
            }
        }
        // Last of all, for a program of several console waves to a group that no other form
        // takes: the wave-wide branches with the two host waves of each console wave meeting on
        // their own ([`lower::pair`]), which is what lets the group's other console waves take
        // those branches another way. Only here (the digests above and `VICTORY_WAVE_WIDE=1`
        // keep their place): every form that translated before comes out as it did, and a
        // program reaches this one only when none does. `VICTORY_WAVE_PAIR=0` leaves it out,
        // and so does `VICTORY_WAVE_WIDE=0`, which turns the wave-wide forms off.
        let several = matches!(native.io, crate::native::StageIo::Cs(cs)
            if cs.threads.iter().product::<u32>() > 64 && cs.threads.iter().product::<u32>() % 64 == 0);
        let wide_off = wide_option.as_ref().is_some_and(|v| v == "0");
        if several && !wide_on && !wide_off && lower::pair::pair_allowed() {
            let deep_on = std::env::var_os("VICTORY_WAVE_DEEP_SKIPS").is_none_or(|v| v != "0");
            let deep = if deep_on { form("without skips, scalars followed", ir::without_skips(p, true)) } else { None };
            let bases = [
                deep.as_ref().map(|f| &f.0),
                forms[1].1.as_ref().map(|f| &f.0),
                forms[0].1.as_ref().map(|f| &f.0),
                Some(p),
            ];
            if let Some(base) = bases.into_iter().flatten().next() {
                let again = widen(c, native, base, why, WidenMode::All, true);
                report("wave-wide branches, halves meeting on their own", &again);
                if done(&again) {
                    return again.map(|(shader, _)| shader);
                }
            }
        }
        if crate::fold::enabled() && fold_named(c) && !crate::fold::fits_host_regs(native.vgprs)
            && let Ok(shader) = try_fold()
        {
            return Ok(shader);
        }
        // Folding is off by default for what it costs in card time, but a program no
        // other form takes was left untranslated and its dispatches dropped (three
        // compute programs in v2026.11.29.02, and foliage flickered from an empty
        // shader cache). Those few are folded after all; `VICTORY_WAVE_FOLDED=0`
        // leaves them out.
        if !crate::fold::enabled() && crate::fold::last_resort() && fold_named(c) {
            let r = folded(c, native, why);
            if why {
                match &r {
                    Ok(_) => eprintln!("WAVE64-RETRY folded (last resort): wave Some(32)"),
                    Err(e) => eprintln!("WAVE64-RETRY folded (last resort): {e}"),
                }
            }
            if let Ok(shader) = r {
                return Ok(shader);
            }
        }
    }
    // SCC of a mask operation joined with a scalar test behind a per-lane skip (the 32-lane
    // trace programs): right once the wave takes that skip together ([`widen`]; the
    // lowering has named the skipped blocks).
    let original = match original {
        Err(ShaderError::Unsupported { what, .. })
            if native.stage == HwStage::Cs
                && what == lower::LANE_MASK
                && std::env::var_os("VICTORY_WAVE_WIDE").is_none_or(|v| v != "0") =>
        {
            let again = widen(c, native, p, std::env::var_os("VICTORY_WAVE_WHY").is_some(), WidenMode::All, false);
            match again {
                Ok(_) => again,
                Err(_) => emit_program(c, native, p, st, io, res),
            }
        }
        other => other,
    };
    let supported = |(shader, wave): (HostShader, Option<u32>)| {
        if too_wide(wave) {
            Err(ShaderError::Unsupported {
                offset: 0,
                what: NO_WAVE32_LOWERING,
            })
        } else {
            Ok(shader)
        }
    };
    let original = original.and_then(supported);
    // Retry unsupported programs only. Threading can separate an unknown
    // register value from its apparent use on a mutually exclusive path.
    if !matches!(original, Err(ShaderError::Unsupported { .. })) {
        return original;
    }
    let edges = threading::constant_edges(p, st);
    if edges.is_empty() {
        return original;
    }
    let p = ir::thread_edges(p, &edges)?;
    let st = structure::structure(&p)?;
    let io = io::raise(&p, native)?;
    let res = resource::track(&p, &native.layout, native.stage, Some(&st))?;
    emit_program(c, native, &p, &st, &io, &res).and_then(supported)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WidenMode {
    /// Any branch (explicit `VICTORY_WAVE_WIDE=1`, `scene_kernel`, or 32-lane `LANE_MASK`).
    All,
    /// Single-wave64 group: only widen forward branches, and only when every
    /// natural loop enclosing a block in `needs` or `more` has strictly
    /// uniform back-edges and exits (so both 32-lane halves execute the exact
    /// same iterations and can never deadlock at a group barrier).
    SafeSingleWave,
    /// Driver compute route: only a single active-lane loop latch.
    DriverLoop,
}

/// Checks whether widening `more` for exchanges in `needs` is deadlock-free for
/// a single-wave64 group (`threads == 64`):
/// 1. Every branch in `more` is strictly forward in RPO (never widens a loop latch).
/// 2. Every natural loop (defined by a back-edge `latch -> header` with
///    `rpo[header] <= rpo[latch]`) that contains any block in `needs` or `more`
///    is reducible and has ONLY strictly uniform exits and back-edges
///    (`Atom::Uniform` only, no `wave_any`, no `End`/`Indirect`).
fn safe_single_wave_widen(
    p: &ir::Program,
    st: &structure::Structured,
    rpo: &[usize],
    needs: &[usize],
    more: &[usize],
    why: bool,
) -> bool {
    let n = p.blocks.len();
    // 1. Reject any widened branch that is a back-edge.
    for &b in more {
        if matches!(
            p.blocks[b].exit,
            ir::Exit::Branch { taken, not_taken } if rpo[taken] <= rpo[b] || rpo[not_taken] <= rpo[b]
        ) {
            if why {
                eprintln!("WAVE64-WIDE stopped: back-edge branch B{b} in safe single-wave mode");
            }
            return false;
        }
    }

    // Build adjacency + reverse adjacency + collect back-edges.
    let mut succ = vec![Vec::new(); n];
    let mut pred = vec![Vec::new(); n];
    let mut back_edges = Vec::new();
    for (b, blk) in p.blocks.iter().enumerate() {
        if rpo[b] == usize::MAX {
            continue;
        }
        match blk.exit {
            ir::Exit::Jump(t) => {
                succ[b].push(t);
                pred[t].push(b);
                if rpo[t] <= rpo[b] {
                    back_edges.push((b, t));
                }
            }
            ir::Exit::Branch { taken, not_taken } => {
                succ[b].push(taken);
                succ[b].push(not_taken);
                pred[taken].push(b);
                pred[not_taken].push(b);
                if rpo[taken] <= rpo[b] {
                    back_edges.push((b, taken));
                }
                if rpo[not_taken] <= rpo[b] {
                    back_edges.push((b, not_taken));
                }
            }
            ir::Exit::End | ir::Exit::Indirect => {}
        }
    }

    if back_edges.is_empty() {
        return true;
    }

    let is_strictly_uniform = |u: usize| -> bool {
        match st.exits[u] {
            structure::LaneExit::Jump(_) => true,
            structure::LaneExit::Branch { when, .. } => {
                st.wave_any[u].is_none()
                    && st
                        .bools
                        .support(when)
                        .iter()
                        .all(|a| matches!(a, structure::Atom::Uniform(_)))
            }
            structure::LaneExit::End | structure::LaneExit::Indirect => false,
        }
    };

    // 2. For every back-edge `latch -> header`, compute its natural loop body.
    //    If it contains any block of `needs` or `more`, require reducibility
    //    and strictly uniform back-edges / exits.
    let mut in_loop = vec![false; n];
    let mut stack = Vec::new();
    for &(latch, header) in &back_edges {
        in_loop.fill(false);
        in_loop[header] = true;
        stack.clear();
        if !in_loop[latch] {
            in_loop[latch] = true;
            stack.push(latch);
        }
        while let Some(v) = stack.pop() {
            for &pr in &pred[v] {
                if !in_loop[pr] {
                    in_loop[pr] = true;
                    stack.push(pr);
                }
            }
        }
        let touches = needs.iter().chain(more.iter()).any(|&b| in_loop[b]);
        if !touches {
            continue;
        }
        // Check every block in this natural loop.
        for u in 0..n {
            if !in_loop[u] {
                continue;
            }
            // No irreducible entry from outside the loop into a non-header block.
            if u != header && pred[u].iter().any(|&pr| !in_loop[pr]) {
                if why {
                    eprintln!("WAVE64-WIDE stopped: irreducible loop H=B{header} entry at B{u}");
                }
                return false;
            }
            // No early program end / indirect exit inside the loop.
            if matches!(st.exits[u], structure::LaneExit::End | structure::LaneExit::Indirect) {
                if why {
                    eprintln!("WAVE64-WIDE stopped: end/indirect inside loop H=B{header} at B{u}");
                }
                return false;
            }
            // Any block exiting the loop or taking a back-edge must be strictly uniform.
            let exits_or_back = succ[u].iter().any(|&t| !in_loop[t] || rpo[t] <= rpo[u]);
            if exits_or_back && !is_strictly_uniform(u) {
                if why {
                    let nm = p.blocks[u].insts.last().map_or("?", |i| i.name());
                    eprintln!(
                        "WAVE64-WIDE stopped: non-uniform loop control at B{u}({nm}) in loop H=B{header}..B{latch}"
                    );
                }
                return false;
            }
        }
    }
    true
}

/// Whether a console wave64 compute program with container digest `digest` and `threads`
/// threads to a group has its per-lane branches taken wave-wide ([`widen`]) when no other form
/// translates it, with `VICTORY_WAVE_WIDE` unset. Off for every other program: that form puts
/// group barriers inside branches and loops (see [`emit_once`]).
fn wide_by_default(digest: &[u8; 16], threads: u32) -> bool {
    const GROUPS_OF_64: [[u8; 16]; 17] = [
        [0x58, 0x1d, 0xab, 0x2c, 0xd8, 0xbc, 0xf2, 0x2e, 0x5c, 0x96, 0x4b, 0x98, 0xe9, 0x03, 0x48, 0xd1],
        [0x24, 0x31, 0xbb, 0xe7, 0xdc, 0x15, 0x4a, 0xd7, 0x59, 0xd2, 0x0b, 0xc9, 0x54, 0x82, 0x9c, 0x1c],
        [0x24, 0x12, 0x6c, 0x14, 0xdc, 0x76, 0x19, 0xb0, 0x82, 0xef, 0x57, 0x12, 0x96, 0x03, 0x88, 0x90],
        [0x70, 0x99, 0xa5, 0x7f, 0xde, 0xd1, 0x42, 0x61, 0x3b, 0x44, 0xf4, 0x10, 0x46, 0x3d, 0x6b, 0xe6],
        [0xf1, 0xf1, 0x61, 0xe4, 0x7e, 0xef, 0xa3, 0x64, 0x69, 0x18, 0x39, 0xfd, 0x72, 0x06, 0xcc, 0xf6],
        // Four more programs of that shape, refused on RTX runs of 1.0.2.1
        // ("no wave32 lowering", pipeline hashes 5e3dd99e0f067aee,
        // ae0deeafe219c15c, a10179ab7eda0dc3, 57f1b81de55c2842): groups of 64,
        // an LDS read and write in one lane-branch region; widened they
        // translate (4, 5, 15 and 15 branches taken wave-wide).
        [0xb3, 0x0a, 0x8c, 0x4e, 0xe5, 0x8b, 0x40, 0x88, 0x85, 0x61, 0xd5, 0x2b, 0x15, 0xa8, 0x0a, 0xe2],
        [0x27, 0x7f, 0x65, 0x9e, 0x06, 0xf0, 0x2b, 0xa2, 0x68, 0x5a, 0xff, 0x1d, 0x0d, 0xf0, 0x3f, 0x5e],
        [0x4f, 0xa5, 0x83, 0x20, 0xd7, 0x61, 0xbf, 0x55, 0x81, 0x20, 0xf9, 0x2c, 0x19, 0xd3, 0x84, 0xaa],
        [0xe4, 0x91, 0x94, 0x2b, 0xdc, 0xb5, 0x01, 0x47, 0x3a, 0x9a, 0x4a, 0x00, 0xa0, 0xbd, 0x59, 0x33],
        // CS_CollisionRaytraced
        [0xd3, 0x2c, 0xbc, 0xbf, 0xff, 0x6a, 0x0c, 0x04, 0x80, 0xb5, 0x06, 0xd8, 0xf7, 0xd6, 0x58, 0xf9],
        // The trees' instance culling (`InstanceCulling:CS_Tree_BatchCull`, its
        // `_ImposterOnly`, `_ValidateInst` and `_ValidateInstInv`; pipeline hashes
        // 55679a0547649d0b, 89d08e561897d4e5, 7c9a6a83826cdfac, 21f7ad7863620328),
        // of the same shape. Refused, their dispatches were dropped in nearly every
        // ten seconds of world (9, 1, and ~0 a frame; an RTX 5070 Ti, 2026-11-28)
        // and trees and bushes showed only up close, and went again farther
        // off. Widened they translate, validate and make RTX pipelines (7 and 8
        // loop branches taken by each host wave together).
        [0xc0, 0xf4, 0xa2, 0x3c, 0xaa, 0xa3, 0xe2, 0x34, 0xdc, 0xac, 0x7c, 0x40, 0x4c, 0x57, 0x48, 0x57],
        [0x6a, 0xc0, 0x3a, 0x0d, 0xa9, 0xb6, 0x80, 0x0d, 0xac, 0x87, 0x42, 0x32, 0x9d, 0x4f, 0x84, 0x82],
        [0xcc, 0x6a, 0x32, 0x5b, 0xc3, 0x17, 0xec, 0x87, 0x16, 0xde, 0xe7, 0x3f, 0x03, 0xd0, 0x2d, 0xf8],
        [0xa2, 0xa8, 0x3b, 0x0c, 0x51, 0x01, 0xd1, 0xfe, 0x9e, 0xd2, 0x14, 0xd3, 0x3f, 0xb6, 0x76, 0xff],
        // `CS_IrradianceCache_IntegrateIrradianceSH_cb05754f` (`#0a5d4f9047b3dce4`,
        // groups of 64) performs a 5-stage LDS tree reduction across all 64 lanes
        // followed by a bounded (<= 6 iterations) SH ringing-suppression loop
        // (`002b68..002c98`) where `exec == -1` and every lane evaluates the exact
        // same wave64-reduced scalar minimum and loop counter `v45`. Without
        // wave-wide lowering it falls back to `local waves (APPROXIMATE, any mask)`,
        // dropping the cross-half LDS barrier and masking `v_readlane(..., 32)` to
        // lane 0, corrupting the 3D IrradianceCache SH buffer.
        [0xeb, 0x1c, 0x06, 0x2c, 0xf6, 0xb4, 0x91, 0xb7, 0xf4, 0xaf, 0xa6, 0x5b, 0xd8, 0x1f, 0x0e, 0x48],
        // Two of the ray-tracing structure builder's 53 programs (pipeline hashes
        // 28918b7150a7aad5 and caa78b8ca62bc3d6; local run 2026-11-28, 32ecacfa): groups of
        // 64, per-lane loops writing LDS that other lanes read, inside per-lane skips
        // (`s_cbranch_execz`). Refused on 32-lane hosts, so the builder stayed off; widened
        // they translate for waves of 32 (3 branches taken wave-wide each). One console wave
        // is the whole group, so the group barriers meet exactly its two host waves.
        [0xba, 0x30, 0x55, 0x38, 0xe2, 0x8d, 0x41, 0x4c, 0xaf, 0x39, 0xa5, 0x1a, 0x4b, 0xc2, 0xf3, 0x08],
        [0xd6, 0x35, 0x3b, 0xf6, 0xdf, 0x15, 0xff, 0x8e, 0xc4, 0xaa, 0xae, 0xc1, 0x0d, 0xbf, 0x39, 0x74],
    ];
    const GROUPS_OF_128: [[u8; 16]; 1] =
        [[0x50, 0xcf, 0x28, 0x32, 0x8b, 0x58, 0x05, 0x3d, 0xa8, 0x9a, 0x8d, 0xa0, 0x1a, 0xa1, 0x23, 0xc6]];
    // The builder's third (pipeline hash e63d22c4def9ba6a): eight console waves to a group,
    // eight rounds of a 4-bit ballot that the first lane of each console wave counts
    // (`s_bcnt1`) inside a skip; 8 branches taken wave-wide, its host waves meeting per console
    // wave, the ballots exchanged with the whole group where every thread of it is
    // (`lower::once_per_thread`).
    const GROUPS_OF_512: [[u8; 16]; 1] =
        [[0xcf, 0xde, 0x86, 0x1e, 0x43, 0xde, 0x13, 0x88, 0xac, 0x25, 0xea, 0x24, 0xdf, 0xce, 0xdc, 0xd8]];
    match threads {
        64 => GROUPS_OF_64.contains(digest),
        128 => GROUPS_OF_128.contains(digest),
        512 => GROUPS_OF_512.contains(digest),
        _ => false,
    }
}

/// Whether a folded program's instruction relies on the console wave's lanes running
/// together: an LDS access (not a lane swizzle or permute, which no memory carries) or a
/// group barrier.
fn shares_lanes(i: &ir::Inst) -> bool {
    let n = i.name();
    n == "s_barrier"
        || matches!(i.fields, crate::gfx10::Fields::Ds { .. }) && !(n.starts_with("ds_swizzle") || n.contains("permute"))
}

/// The branches a folded program takes wave-wide (see `folded`): every branch on a lane mask
/// when the program uses LDS or group barriers, else none.
pub(crate) fn wave_wide_branches(p: &ir::Program, st: &structure::Structured) -> std::collections::HashSet<usize> {
    if !p.blocks.iter().flat_map(|b| &b.insts).any(shares_lanes) {
        return std::collections::HashSet::new();
    }
    (0..p.blocks.len()).filter(|&b| st.wave_any.get(b).copied().flatten().is_some()).collect()
}

/// Whether the console code sets EXEC to every lane (`s_or_saveexec_b64 s[0:1], -1`,
/// `s_mov_b64 exec, -1`): lanes that left come back.
fn widens_exec(native: &NativeProgram) -> bool {
    use crate::gfx10::{Fields, Operand};
    let code = native.patched_code();
    let Ok(list) = crate::gfx10::decode(&code) else { return false };
    list.iter().any(|i| {
        let Some(name) = i.name() else { return false };
        let Fields::Sop { dst, src, .. } = i.fields(true) else { return false };
        // (-1 is the inline constant 193)
        src.iter().any(|s| matches!(s, Operand::Const(193)))
            && (name.contains("saveexec") || matches!(dst, Some(Operand::Scalar { code: 126, .. })))
    })
}

/// For finding which folded program does what: `VICTORY_WAVE_FOLDED_ONLY=<text>,<text>...`
/// folds only containers holding one of the texts (a program name, `CS_ShadowRender`...),
/// `VICTORY_WAVE_FOLDED_SKIP=<text>,...` none that hold one. Unset, the skip list is
/// [`UNFOLDED_BY_DEFAULT`]; set empty (`VICTORY_WAVE_FOLDED_SKIP=`), nothing is skipped.
///
/// The particle light atlas programs (`ptfx_CS_lightAtlas_Sprite` and `_Trail`, game
/// build 1.0.2.1) are clustered-lighting loops: the wave takes the min and max of its
/// lanes' light-grid cells, ORs its lanes' light masks one 32-light word at a time and
/// walks the set bits (`s_ff1`), each lane taking only the lights of its own mask. Every
/// wave operation is a union, so each 32-lane half doing it on its own (`local waves`)
/// gives every lane the same lights: exact, no LDS, no barrier. Folded they hold 2 x 129
/// VGPRs a host lane (past the 255 an NVIDIA thread has, so they spill) and walk the
/// 64-lane union with both halves' work in every step: 13 to 124 ms a frame of card time
/// indoors on an RTX 5070, where many lights meet many particles.
const UNFOLDED_BY_DEFAULT: &[&str] = &["lightAtlas"];

fn fold_named(c: &Container) -> bool {
    type Texts = std::sync::OnceLock<Option<Vec<String>>>;
    static ONLY: Texts = std::sync::OnceLock::new();
    static SKIP: Texts = std::sync::OnceLock::new();
    let texts = |name: &str| {
        std::env::var(name)
            .ok()
            .map(|v| v.split(',').map(str::trim).filter(|t| !t.is_empty()).map(String::from).collect::<Vec<_>>())
    };
    let holds = |list: &Vec<String>| {
        list.iter().any(|t| {
            let t = t.as_bytes();
            c.parts.iter().any(|p| p.data.windows(t.len()).any(|w| w == t))
        })
    };
    let only = ONLY.get_or_init(|| texts("VICTORY_WAVE_FOLDED_ONLY"));
    let skip = SKIP.get_or_init(|| {
        texts("VICTORY_WAVE_FOLDED_SKIP").or_else(|| Some(UNFOLDED_BY_DEFAULT.iter().map(|t| t.to_string()).collect()))
    });
    only.as_ref().is_none_or(holds) && !skip.as_ref().is_some_and(holds)
}

/// `native` (a console wave64 compute program) folded for a host of 32-lane waves
/// ([`crate::fold`]): the wave32 program the rewrite makes, through every stage as any
/// wave32 program goes (its own retries included).
fn folded(c: &Container, native: &NativeProgram, why: bool) -> Result<HostShader, ShaderError> {
    let (f, info) = crate::fold::fold(native).map_err(|(offset, what)| ShaderError::Unsupported { offset, what })?;
    if why {
        eprintln!(
            "WAVE64-FOLD {} console VGPRs, {} host threads per group, {} bytes of code",
            info.console_vgprs,
            info.host_threads,
            f.code.len()
        );
    }
    // `VICTORY_FOLD_DUMP=<folder>` (with `VICTORY_WAVE_WHY`): the folded code as text
    if why && let Some(dir) = std::env::var_os("VICTORY_FOLD_DUMP") {
        let mut text = String::new();
        for i in crate::gfx10::decode(&f.code).unwrap_or_default() {
            let words: Vec<String> = i.words.iter().map(|w| format!("{w:08X}")).collect();
            text.push_str(&format!("{:06x}: {:<28} {}
", i.offset, words.join(" "), i.text(false)));
        }
        let name = c.digest.iter().take(8).map(|b| format!("{b:02x}")).collect::<String>();
        let _ = std::fs::write(std::path::Path::new(&dir).join(format!("{name}.fold.txt")), text);
    }
    let p = crate::spill::build(&f)?;
    // The folded code's EXEC branches (`s_cbranch_execz` / `_execnz` on the console wave's
    // EXEC), which the wave takes together where it must (`structure_wide`), as the console
    // does: one host wave is one console wave.
    let exec_branches: std::collections::HashSet<usize> = p
        .blocks
        .iter()
        .enumerate()
        .filter(|(_, b)| {
            matches!(b.exit, ir::Exit::Branch { .. })
                && b.insts.last().is_some_and(|i| matches!(i.name(), "s_cbranch_execz" | "s_cbranch_execnz"))
        })
        .map(|(i, _)| i)
        .collect();
    // ... and, in a program with LDS or barriers, every other branch on a lane mask too (SCC
    // of a mask operation, VCC), which that structure names
    let wide_exec = |what: &str| {
        if why {
            eprintln!("WAVE64-FOLD {what}: {} EXEC branches taken wave-wide", exec_branches.len());
        }
        match structure::structure_wide(&p, &exec_branches) {
            Ok(st) => {
                let more = wave_wide_branches(&p, &st);
                if more.is_subset(&exec_branches) {
                    Ok(st)
                } else {
                    let all: std::collections::HashSet<usize> = exec_branches.union(&more).copied().collect();
                    if why {
                        eprintln!("WAVE64-FOLD LDS or barriers: {} lane-mask branches taken wave-wide", all.len());
                    }
                    structure::structure_wide(&p, &all)
                }
            }
            e => e,
        }
    };
    // A lane that an EXEC branch takes elsewhere per lane (`v_cmpx`, then `s_cbranch_execz` to
    // the end) is gone for the rest of the host's program; a console wave that sets EXEC to
    // every lane again (`s_or_saveexec_b64 s[0:1], -1` before a wave OR, `CS_HairTileClassify`)
    // runs it on and reads it (`v_readlane_b32 s4, v2, 0`): such a program takes its EXEC
    // branches wave-wide. So does one whose lanes would decide them on conditions over both
    // halves' compares too large to follow.
    let st = if widens_exec(native) {
        wide_exec("EXEC set to every lane again")
    } else {
        match structure::structure(&p) {
            Err(ShaderError::Isa { reason: "lane conditions too large", .. }) => wide_exec("lane conditions too large"),
            // Branches on lane masks are the wave's on the console: all 64 lanes write LDS before
            // any reads it, and every thread of the group reaches a group barrier. Taken per lane
            // the host may run divergent paths of one wave at different times (LDS exchanged
            // between them races) and keeps a barrier in a per-lane region as a fence only.
            // A program that uses LDS or barriers takes every branch on a lane mask wave-wide,
            // which one host wave per console wave makes exact. (Only the branches around
            // barriers: in game the opening cutscene's lights went dark.)
            Ok(st) => {
                let wide = wave_wide_branches(&p, &st);
                if wide.is_empty() {
                    Ok(st)
                } else {
                    if why {
                        eprintln!("WAVE64-FOLD LDS or barriers: {} lane-mask branches taken wave-wide", wide.len());
                    }
                    structure::structure_wide(&p, &wide)
                }
            }
            Err(e) => Err(e),
        }
    };
    let res = resource::track(&p, &f.layout, f.stage, st.as_ref().ok())?;
    let io = io::raise(&p, &f)?;
    let st = st?;
    lower::with_folded(|| emit(c, &f, &p, &st, &io, &res))
}

/// `p` (a console wave64 compute program on a host of 32-lane waves) with the per-lane
/// branches around its cross-lane code taken wave-wide ([`structure::structure_wide`]): the
/// lowering names the blocks where the two host waves must meet and could not
/// (`lower::take_needs`), the branches whose regions hold them are widened, and so on until
/// it translates or a branch cannot be widened. Where a thread group is several console
/// waves, those decide differently and a group barrier inside such a branch would wait for
/// threads that never come: the host waves of each console wave meet on their own there
/// ([`lower::with_pair_meetings`]; whole console waves only), when `groups` allows it.
fn widen(
    c: &Container,
    native: &NativeProgram,
    p: &ir::Program,
    why: bool,
    mode: WidenMode,
    groups: bool,
) -> Result<(HostShader, Option<u32>), ShaderError> {
    const NOT: ShaderError = ShaderError::Unsupported {
        offset: 0,
        what: "wave-wide branches in a thread group of several console waves",
    };
    match native.io {
        // (a program whose waves are the host's meets no one: no barrier, any group)
        crate::native::StageIo::Cs(_) if !(native.wave64 && lower::host_max_wave() == 32) => {}
        crate::native::StageIo::Cs(cs) if cs.threads.iter().product::<u32>() == 64 => {}
        crate::native::StageIo::Cs(cs)
            if groups && lower::pair::pair_allowed() && cs.threads.iter().product::<u32>() % 64 == 0
                || lower::half_meets() && cs.threads.iter().product::<u32>() == 128 => {}
        crate::native::StageIo::Cs(cs) => {
            if why {
                eprintln!("WAVE64-WIDE not tried: thread groups of {:?}", cs.threads);
            }
            return Err(NOT);
        }
        _ => return Err(NOT),
    }
    // (several console waves to a group, each two host waves)
    let pairs = native.wave64
        && lower::host_max_wave() == 32
        && !lower::half_meets()
        && matches!(native.io, crate::native::StageIo::Cs(cs) if cs.threads.iter().product::<u32>() > 64);
    let rpo = (mode == WidenMode::SafeSingleWave).then(|| {
        let order = ir::reverse_postorder(&p.blocks);
        let mut idx = vec![usize::MAX; p.blocks.len()];
        for (i, &b) in order.iter().enumerate() {
            idx[b] = i;
        }
        idx
    });
    let mut wide: std::collections::HashSet<usize> = std::collections::HashSet::new();
    loop {
        let st = structure::structure_wide(p, &wide)?;
        let io = io::raise(p, native)?;
        let res = resource::track(p, &native.layout, native.stage, Some(&st))?;
        lower::take_needs();
        let r = if pairs {
            lower::with_pair_meetings(|| emit_program(c, native, p, &st, &io, &res))
        } else {
            emit_program(c, native, p, &st, &io, &res)
        };
        let needs = lower::take_needs();
        // (or translated for 64-lane waves still: shared memory read and written where not
        // every lane runs, whose blocks the lowering names too)
        let stuck = matches!(&r, Err(ShaderError::Unsupported { what, .. })
                if lower::needs_every_lane(what) || *what == lower::LANE_MASK && !needs.is_empty())
            || matches!(&r, Ok((_, Some(64)))) && !needs.is_empty();
        if !stuck {
            if why {
                let order = ir::reverse_postorder(&p.blocks);
                let mut rpo = vec![0usize; p.blocks.len()];
                for (i, &b) in order.iter().enumerate() {
                    rpo[b] = i;
                }
                let mut sorted: Vec<usize> = wide.iter().copied().collect();
                sorted.sort_unstable();
                let desc: Vec<String> = sorted
                    .iter()
                    .map(|&b| {
                        let back = matches!(p.blocks[b].exit, ir::Exit::Branch { taken, not_taken } if rpo[taken] <= rpo[b] || rpo[not_taken] <= rpo[b]);
                        let nm = p.blocks[b].insts.last().map_or("?", |i| i.name());
                        format!("B{b}({nm}{})", if back { ",BACK" } else { "" })
                    })
                    .collect();
                eprintln!("WAVE64-WIDE {} branches taken wave-wide: [{}]", wide.len(), desc.join(", "));
            }
            return r;
        }
        let around = || lower::branches_around(&st, &needs);
        let more: Vec<usize> = if pairs { lower::with_pair_meetings(around) } else { around() }
            .unwrap_or_default()
            .into_iter()
            .filter(|b| !wide.contains(b))
            .collect();
        if more.is_empty() {
            if why {
                eprintln!("WAVE64-WIDE stopped with {} branches wave-wide: a branch around it cannot be", wide.len());
            }
            return r;
        }
        if let Some(rpo) = &rpo
            && !safe_single_wave_widen(p, &st, rpo, &needs, &more, why)
        {
            return r;
        }
        if mode == WidenMode::DriverLoop {
            // Only a single backward branch on the SCC just set by
            // s_andn2_wrexec_b64. This instruction restricts EXEC to the
            // unfinished lanes. The guest repeats the loop if *either*
            // half still has work, while individual vector writes retain
            // their EXEC predicates.
            let [latch] = more.as_slice() else {
                return r;
            };
            let block = &p.blocks[*latch];
            let [.., update, branch] = block.insts.as_slice() else {
                return r;
            };
            if !wide.is_empty()
                || update.name() != "s_andn2_wrexec_b64"
                || branch.name() != "s_cbranch_scc1"
                || !matches!(
                    block.exit,
                    ir::Exit::Branch { taken, not_taken } if taken <= *latch && not_taken > *latch
                )
            {
                return r;
            }
        }
        wide.extend(more);
    }
}

/// Whether a translation asks for wider waves than the host's: 64 lanes on a host of
/// 32-lane waves, which [`emit_once`] refuses.
fn too_wide(wave: Option<u32>) -> bool {
    wave == Some(64) && lower::host_max_wave() == 32
}

/// The translated program, and the wave size it requires of the host.
/// Which programs get the branches that close or leave their loops taken by each host wave
/// together where cross-lane code depends on the wave ([`emit_program`]):
/// - unset or `1`: console wave64 compute programs on a host of 32-lane waves;
/// - `2`: every compute program;
/// - `0`: none, as before.
fn loops_wave(native: &NativeProgram) -> bool {
    if native.stage != HwStage::Cs || LOOPS_OFF.with(std::cell::Cell::get) {
        return false;
    }
    match std::env::var("VICTORY_LOOPS_WAVE").ok().as_deref().map(str::trim) {
        Some("0") => false,
        Some("2") => true,
        _ => native.wave64 && lower::host_max_wave() == 32,
    }
}

/// [`emit_program_plain`]; a program that comes out depending on the host's waves is
/// translated once more with the per-lane branches that close or leave its loops taken by
/// each host wave together ([`structure::structure_wide_host`]), and that translation is the
/// one given if it needs no wider waves and the host has waves that wide ([`too_wide`]).
/// One that still asks for 64 lanes on a host of 32 is no better than the first, and the
/// first keeps the blocks its lowering named ([`lower::take_needs`]), around which
/// [`widen`] takes the per-lane branches wave-wide. Taken with the retry, `widen` saw none
/// and stopped at waves of 64: [`emit_once`] went on to its approximate forms, and the
/// program was refused ("no wave32 lowering for this wave64 program") unless it also
/// translates with no loop branches taken together ([`emit`]'s second try).
/// `02384a60fda6f2d0` (`CS_DefragHeap_ComputeRelocations`) did not (main at 8fc2254).
///
/// Why: the lowering turns the console's wave loops into loops each lane leaves on its own,
/// and takes the code behind a loop as code the whole wave runs together. On NVIDIA the lanes
/// that left a loop early run on as a wave of their own, so a ballot, a first-lane read or an
/// exchange between the halves of a console wave behind the loop saw a part of the wave.
/// Seen in `water_shading:CS_TransmissionVolumetrics_GenerateTiles` (the game, build 1.0.2.1, capture
/// water2): the tiles with local lights never counted themselves in (the lanes without one
/// arrived later and wrote "no lane" over their ballot), their list stayed empty and those
/// tiles of the water kept no light: dark rectangles beside lit objects.
fn emit_program(
    c: &Container,
    native: &NativeProgram,
    p: &ir::Program,
    st: &structure::Structured,
    io: &io::Io,
    res: &resource::Resources,
) -> Result<(HostShader, Option<u32>), ShaderError> {
    let first = emit_program_plain(c, native, p, st, io, res);
    let Ok((_, Some(wave))) = &first else {
        return first;
    };
    if !loops_wave(native) || !st.host_wide.is_empty() {
        return first;
    }
    let loops = lower::loop_branches(p, st);
    if loops.is_empty() {
        return first;
    }
    let needs = lower::take_needs();
    let again = structure::structure_wide_host(p, &st.wide, &loops).and_then(|st| {
        let res = resource::track(p, &native.layout, native.stage, Some(&st))?;
        emit_program_plain(c, native, p, &st, io, &res)
    });
    let why = std::env::var_os("VICTORY_WAVE_WHY").is_some();
    match again {
        Ok((shader, Some(w))) if w <= *wave && !too_wide(Some(w)) => {
            if why {
                eprintln!("WAVE-LOOPS {} loop branches taken by each host wave together", loops.len());
            }
            lower::take_needs();
            Ok((shader, Some(w)))
        }
        other => {
            if why {
                let what = match &other {
                    Ok((_, w)) => format!("wave {w:?}"),
                    Err(e) => e.to_string(),
                };
                eprintln!("WAVE-LOOPS not taken ({} loop branches): {what}", loops.len());
            }
            lower::set_needs(needs);
            first
        }
    }
}

fn emit_program_plain(
    c: &Container,
    native: &NativeProgram,
    p: &ir::Program,
    st: &structure::Structured,
    io: &io::Io,
    res: &resource::Resources,
) -> Result<(HostShader, Option<u32>), ShaderError> {
    let sig = |fourcc| -> Result<Vec<container::SigElement>, ShaderError> {
        match c.part(fourcc) {
            Some(part) => signature(part.data),
            None => Ok(Vec::new()),
        }
    };
    let pixel = native.stage == HwStage::Ps;
    let mut inputs = sig(FourCC::ISG1)?;
    let mut outputs = sig(FourCC::OSG1)?;
    // Interpolation as DXC declares it by default; pixel inputs that are
    // read get the mode their barycentrics say.
    let interpolated = if pixel { &mut inputs } else { &mut outputs };
    for e in interpolated {
        e.interp = match (e.kind, e.comp) {
            (3, _) => 4,
            // Constant, as DXC declares it (the AMD compiler crashed on a
            // front face without a mode).
            (13, _) => 1,
            // Until a read says which mode (`lower`).
            (28, _) => 2,
            (0 | 6 | 7, 9) => 2,
            (0, _) => 1,
            _ => 0,
        };
    }
    // (DexNom/VIctory 5f4c3df4.) Mesh outputs too: the title's mesh
    // programs pack a constant float beside an integer as its vertex ones do.
    if matches!(native.stage, HwStage::Vs | HwStage::Ms)
        && let Some(psv) = c.part(FourCC::PSV0)
    {
        vertex_output_interpolation(psv.data, &mut outputs)?;
    }
    // Pixel inputs start from the title's modes too: a read sets the mode
    // its barycentrics say (`lower`), so this decides only the inputs the
    // program never reads, which DXC packs beside constant ones (a float
    // beside an integer or the front face).
    if pixel && let Some(psv) = c.part(FourCC::PSV0) {
        signature_interpolation(psv.data, &mut inputs, true)?;
    }
    // With a conservative depth output (SV_DepthLessEqual, GreaterEqual) DXIL
    // wants the position centroid (or per sample), as DXC declares it then.
    if pixel && outputs.iter().any(|e| matches!(e.kind, 18 | 19)) {
        for e in inputs.iter_mut().filter(|e| e.kind == 3) {
            e.interp = 5;
        }
    }
    // Per-primitive outputs are constant. The console never exports a
    // primitive id or cull flag a mesh shader writes (it culls with the
    // primitive export), so those rows are left out.
    let mut prims = sig(FourCC::PSG1)?;
    prims.retain(|e| !matches!(e.kind, 10 | 30));
    for e in &mut prims {
        e.interp = 1;
    }
    let mesh_stride = match &native.io {
        crate::native::StageIo::Ms(ms) => mesh_stride(c, ms, native.wave64),
        _ => 0,
    };
    // (as `lower` decides it, counted for a program that translates)
    let early = match &native.io {
        crate::native::StageIo::Ps { db_shader_control, .. } => {
            early_depth_of(*db_shader_control, &outputs, early_depth())
        }
        _ => EarlyDepth::NotAsked,
    };
    let l = lower::lower_container(&lower::Parts {
        native,
        p,
        st,
        io,
        res,
        inputs,
        outputs,
        prims,
        mesh_stride,
    }, c.digest)?;
    let counted = match early {
        EarlyDepth::NotAsked => None,
        EarlyDepth::Given => Some(0),
        EarlyDepth::Off => Some(1),
        EarlyDepth::Exports => Some(2),
    };
    if let Some(n) = counted {
        EARLY_DEPTH_COUNTS[n].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    let wave_size = l.wave_size;
    let shader = HostShader {
        stage: native.stage,
        dxil: l.dxil,
        user_data: l.user_data,
        static_samplers: l
            .samplers
            .iter()
            .enumerate()
            .map(|(n, &w)| {
                let mut s = StaticSampler::from_words(w);
                if l.cmp_samplers >> n & 1 != 0 {
                    s.filter |= 0x80;
                }
                s
            })
            .collect(),
        samplers: l.samplers,
        root_cbvs: l.root_cbvs,
        root_srvs: l.root_srvs,
        root_uavs: l.root_uavs,
        root_indexed_views: res.root_indexed_views.clone(),
        ray_queries: RayQueries { tlas_srvs: l.tlas_srvs, ..l.ray_queries },
    };
    Ok((shader, wave_size))
}

/// Stride multiplying `SV_GroupID.x` in a console mesh shader's `v5` input:
/// `max(threads, vertices, primitives)` (the code divides by that). The HLSL
/// thread count is `NumThreadsX * NumThreadsY * NumThreadsZ` in `PSV0` from
/// runtime info version 2 on.
// shortcut: older containers fall back to the group's lane count, right when
// the HLSL group fills its waves (the title's do).
fn mesh_stride(c: &Container, ms: &crate::native::MeshIo, wave64: bool) -> u32 {
    let lanes = ms.threads.next_multiple_of(if wave64 { 64 } else { 32 });
    let threads = c
        .part(FourCC::PSV0)
        .map(|p| p.data)
        .filter(|d| crate::dxbc::u32_at(d, 0).is_ok_and(|n| n >= 48))
        .and_then(|d| {
            let x = crate::dxbc::u32_at(d, 4 + 36).ok()?;
            let y = crate::dxbc::u32_at(d, 4 + 40).ok()?;
            let z = crate::dxbc::u32_at(d, 4 + 44).ok()?;
            x.checked_mul(y)?.checked_mul(z).filter(|&n| n > 0)
        })
        .unwrap_or(lanes);
    threads.max(ms.max_vertices).max(ms.max_primitives)
}

/// The title's vertex output interpolation lives in PSV0. A float packed
/// beside an integer can be explicitly constant, as can a float on its own.
/// OSG1 supplies the physical rows and columns used to match both tables.
fn vertex_output_interpolation(
    data: &[u8],
    outputs: &mut [container::SigElement],
) -> Result<(), ShaderError> {
    signature_interpolation(data, outputs, false)
}

/// The interpolation PSV0 gives the vertex or mesh outputs (`input`
/// false) or the pixel inputs (true, arbitrary ones only) of the title's
/// program, matched to `elements` by row, columns and kind.
fn signature_interpolation(
    mut data: &[u8],
    elements: &mut [container::SigElement],
    input: bool,
) -> Result<(), ShaderError> {
    const TRUNCATED: ShaderError =
        ShaderError::Malformed("truncated vertex pipeline validation data");
    fn take<'a>(data: &mut &'a [u8], len: usize) -> Result<&'a [u8], ShaderError> {
        let (head, tail) = data.split_at_checked(len).ok_or(TRUNCATED)?;
        *data = tail;
        Ok(head)
    }
    fn size(data: &mut &[u8]) -> Result<usize, ShaderError> {
        Ok(u32::from_le_bytes(take(data, 4)?.try_into().unwrap()) as usize)
    }
    let info_size = size(&mut data)?;
    let info = take(&mut data, info_size)?;
    // PSVRuntimeInfo0 has no signature. PSVRuntimeInfo1 and later share
    // these stage and signature count fields (a DXIL shader kind: 0 pixel,
    // 1 vertex, 13 mesh; a mesh program's primitive elements follow its
    // vertex outputs).
    if info.len() < 36 {
        return Ok(());
    }
    let (stage, skip, wanted) = match input {
        true => (info[24] == 0, 0, usize::from(info[28])),
        false => (matches!(info[24], 1 | 13), usize::from(info[28]), usize::from(info[29])),
    };
    if !stage || wanted == 0 {
        return Ok(());
    }
    let resources = size(&mut data)?;
    if resources != 0 {
        let stride = size(&mut data)?;
        take(&mut data, resources.checked_mul(stride).ok_or(TRUNCATED)?)?;
    }
    let strings = size(&mut data)?;
    take(&mut data, strings)?;
    let indices = size(&mut data)?;
    take(&mut data, indices.checked_mul(4).ok_or(TRUNCATED)?)?;
    let stride = size(&mut data)?;
    if stride < 16 {
        return Err(TRUNCATED);
    }
    let count = usize::from(info[28]) + usize::from(info[29]);
    let records = take(&mut data, count.checked_mul(stride).ok_or(TRUNCATED)?)?;
    for record in records.chunks_exact(stride).skip(skip).take(wanted) {
        let packed = record[10];
        if packed & 0x40 == 0 {
            continue;
        }
        if record[13] > 7 {
            return Err(ShaderError::Malformed("invalid signature interpolation"));
        }
        let first = u32::from(record[9]);
        let rows = first..first + u32::from(record[8]);
        for output in elements.iter_mut().filter(|e| {
            e.row.is_some_and(|r| rows.contains(&r))
                && e.col == ((packed >> 4) & 3)
                && e.cols == (packed & 15)
                && e.kind == record[11]
                // A pixel program's system values keep the modes chosen above.
                && (!input || e.kind == 0)
        }) {
            output.interp = record[13];
        }
    }
    Ok(())
}

/// The rows of an `ISG1`/`OSG1` part.
fn signature(part: &[u8]) -> Result<Vec<container::SigElement>, ShaderError> {
    use crate::dxbc::u32_at;
    let count = u32_at(part, 0)? as usize;
    let base = u32_at(part, 4)? as usize;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let at = base + 32 * i;
        let name_at = u32_at(part, at + 4)? as usize;
        let name = part
            .get(name_at..)
            .and_then(|s| s.split(|&b| b == 0).next())
            .ok_or(ShaderError::Malformed("signature name out of bounds"))?;
        let mask = *part
            .get(at + 24)
            .ok_or(ShaderError::Malformed("truncated"))?;
        if u32_at(part, at + 28)? != 0 {
            return Err(ShaderError::Unsupported {
                offset: 0,
                what: "a minimum-precision signature element",
            });
        }
        if u32_at(part, at)? != 0 {
            return Err(ShaderError::Unsupported {
                offset: 0,
                what: "a signature element of another stream",
            });
        }
        let kind = match u32_at(part, at + 12)? {
            0 => 0,
            1 => 3,
            2 => 6,
            3 => 7,
            4 => 4,
            5 => 5,
            6 => 1,
            7 => 10,
            8 => 2,
            9 => 13,
            10 => 12,
            64 => 16,
            65 => 17,
            66 => 14,
            67 => 19,
            68 => 18,
            69 => 20,
            70 => 15,
            23 => 28, // barycentrics
            25 => 30, // cull primitive
            _ => {
                return Err(ShaderError::Unsupported {
                    offset: 0,
                    what: "a system value in the signature",
                });
            }
        };
        // 16-bit elements are declared 32-bit; reading or writing one
        // converts (16-bit values travel packed on the console).
        let raw = u32_at(part, at + 16)?;
        let comp = match (kind, raw) {
            // DXIL declares the front face a uint (the validator insists).
            (13, _) => 5,
            (_, 1 | 4) => 5,
            (_, 2 | 5) => 4,
            (_, 3 | 6) => 9,
            (_, c) => {
                return Err(ShaderError::Unsupported {
                    offset: 0,
                    what: match c {
                        0 => "a signature element of unknown type",
                        _ => "a 64-bit signature element",
                    },
                });
            }
        };
        let register = u32_at(part, at + 20)?;
        out.push(container::SigElement {
            name: String::from_utf8_lossy(name).into_owned(),
            index: u32_at(part, at + 8)?,
            kind,
            comp,
            interp: 0,
            row: (register != u32::MAX).then_some(register),
            col: mask.trailing_zeros().min(3) as u8,
            cols: mask.count_ones().max(1) as u8,
            usage: 0,
            half: (4..=6).contains(&raw),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::bitcode::Attr;
    use super::lower::LOOP_LIMIT;
    use super::parse_loop_limit;

    /// The LLVM text `dxc -dumpbin` prints for a DXIL container, when dxc
    /// is installed.
    #[cfg(windows)]
    pub(super) fn dump_dxil(container: &[u8]) -> Option<String> {
        let dxc = match std::env::var_os("VICTORY_PC_DXC") {
            Some(p) => std::path::PathBuf::from(p),
            None => super::validator::Validator::default_path()?.with_file_name("dxc.exe"),
        };
        if !dxc.exists() {
            return None;
        }
        let file = std::env::temp_dir().join(format!(
            "victory-dump-{}-{:?}.dxil", std::process::id(), std::thread::current().id()
        ));
        std::fs::write(&file, container).ok()?;
        let out = std::process::Command::new(dxc)
            .arg("-dumpbin")
            .arg(&file)
            .output()
            .ok()?;
        let _ = std::fs::remove_file(&file);
        assert!(
            out.status.success(),
            "dxc -dumpbin failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    #[cfg(windows)]
    #[test]
    fn interpolated_f16_writes_the_op_sel_half_with_modifiers() {
        // p1_f32 v2, v0, attr0.x; then a p2_f16 completing it into v3, which holds a value
        // (v2's own is no number here: a first half is evaluated with its second).
        let p2 = |dst_high: bool, omod: u32, clamp: bool| {
            let vgpr = |n: u32| 256 + n;
            let mut w0 = 0x35u32 << 26 | 0x35au32 << 16 | 3;
            if dst_high {
                w0 |= 1 << 14; // op_sel[3]: the high destination half.
            }
            if clamp {
                w0 |= 1 << 15;
            }
            let w1 = vgpr(1) << 9 | vgpr(2) << 18;
            [w0, w1 | omod << 27]
        };
        let dump = |dst_high: bool, omod: u32, clamp: bool| {
            let [w0, w1] = p2(dst_high, omod, clamp);
            let words = [
                0x7E06_0301u32, // v_mov_b32 v3, v1
                0xC808_0000, // v_interp_p1_f32 v2, v0, attr0.x
                w0,
                w1, // v_interp_p2_f16 v3, attr0, v1, v2
                0xF800_180F,
                0x0303_0303, // exp mrt0, v3, v3, v3, v3 done vm
                0xBF81_0000,
            ];
            let native = super::NativeProgram {
                stage: super::HwStage::Ps,
                wave64: false,
                vgprs: 4,
                layout: vec![],
                used: vec![],
                io: crate::native::StageIo::Ps {
                    inputs: vec![crate::native::PsInput {
                        usage: crate::native::Usage::Generic,
                        row: 0,
                        mask: 0b1111,
                        attr: 0,
                        flat: false,
                        fp16: true,
                        pack2: false,
                        row2: 0,
                    }],
                    input_addr: 2,
                    db_shader_control: 0,
                    patches: vec![],
                },
                code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
            };
            let el = |name: &str, kind, usage, half| SigElement {
                name: name.into(),
                index: 0,
                kind,
                comp: 9,
                interp: 0,
                row: Some(0),
                col: 0,
                cols: 4,
                usage,
                half,
            };
            let isg1 = super::container::signature(&[el("TEXCOORD", 0, 0, true)], true);
            let osg1 = super::container::signature(&[el("SV_Target", 16, 15, false)], false);
            let bytes =
                crate::dxbc::build(&[(super::FourCC::ISG1, &isg1), (super::FourCC::OSG1, &osg1)]);
            let c = super::Container::parse(&bytes).unwrap();
            let p = crate::ir::build(&native.patched_code(), native.wave64, native.vgprs).unwrap();
            let st = crate::structure::structure(&p).unwrap();
            let res = crate::resource::track(&p, &native.layout, native.stage, Some(&st)).unwrap();
            let io = crate::io::raise(&p, &native).unwrap();
            super::emit(&c, &native, &p, &st, &io, &res).unwrap().dxil
        };
        let (Some(low), Some(high)) = (
            dump_dxil(&dump(false, 0, false)),
            dump_dxil(&dump(true, 1, true)),
        ) else {
            eprintln!("no dxc.exe; DXIL check skipped");
            return;
        };
        // The low-half write keeps the destination's high half.
        assert!(low.contains("-65536"), "low write keeps the high half");
        // The high-half write shifts the result up by 16.
        assert!(high.contains("shl i32"), "op_sel[3] writes the high half");
        // omod mul:2 and clamp (dx.op.unary.f32, opcode 7) are applied.
        assert!(high.contains("2.000000e+00"), "omod multiplies by two");
        assert!(
            high.contains("dx.op.unary.f32(i32 7"),
            "clamp saturates the result"
        );
        assert!(!low.contains("dx.op.unary.f32(i32 7"));
    }

    #[test]
    fn the_clean_up_switch_parses_or_runs_every_pass() {
        let (all, usual) = (super::bitcode::opt::ALL, super::bitcode::opt::DEFAULT);
        assert_eq!(all, 511, "every pass including WIDE");
        assert_eq!(usual, 447, "every pass except WIDE");
        assert_eq!(parse_shader_opt(None), usual);
        assert_eq!(parse_shader_opt(Some("0")), 0);
        assert_eq!(parse_shader_opt(Some(" 1 ")), 1);
        assert_eq!(parse_shader_opt(Some("0x1")), 1);
        assert_eq!(parse_shader_opt(Some("447")), usual);
        assert_eq!(parse_shader_opt(Some("511")), all);
        assert_eq!(parse_shader_opt(Some("0xffffffff")), all);
        assert_eq!(parse_shader_opt(Some("on")), usual);
    }

    #[test]
    fn the_loop_limit_switch_parses_or_falls_back() {
        assert_eq!(parse_loop_limit(None), LOOP_LIMIT);
        assert_eq!(parse_loop_limit(Some("4096")), 4096);
        assert_eq!(parse_loop_limit(Some(" 0x1000 ")), 4096);
        assert_eq!(parse_loop_limit(Some("1")), 1);
        for bad in ["", "0", "-5", "lots", "0x", "4294967296"] {
            assert_eq!(parse_loop_limit(Some(bad)), LOOP_LIMIT, "{bad:?}");
        }
    }
    use super::container::SigElement;
    use super::shader::Shader;
    use super::*;
    use crate::native::{ComputeIo, StageIo};

    /// A pixel shader writing SV_StencilRef (channel y of `exp mrtz`).
    /// DXC sets ShaderFlags.StencilRef (bit 11) for a pixel shader whose
    /// output signature has SV_StencilRef, and the feature bit
    /// D3D_SHADER_FEATURE_STENCIL_REF (0x200) in SFI0; the validator checks
    /// both against the module.
    #[test]
    fn a_stencil_export_declares_the_stencil_ref_feature() {
        let words = [
            0x7E00_02F2u32, // v_mov_b32 v0, 1.0
            0x7E02_0285,    // v_mov_b32 v1, 5
            0xF800_1883,
            0x0000_0100, // exp mrtz v0, v1, off, off done vm
            0xBF81_0000,
        ];
        let native = NativeProgram {
            stage: HwStage::Ps,
            wave64: false,
            vgprs: 2,
            layout: vec![],
            used: vec![],
            io: StageIo::Ps {
                inputs: vec![],
                input_addr: 0,
                db_shader_control: 0,
                patches: vec![],
            },
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        };
        let el = |name: &str, kind, comp| SigElement {
            name: name.into(),
            index: 0,
            kind,
            comp,
            interp: 0,
            row: None,
            col: 0,
            cols: 1,
            usage: 1,
            half: false,
        };
        let osg1 =
            container::signature(&[el("SV_Depth", 17, 9), el("SV_StencilRef", 20, 5)], false);
        let bytes = crate::dxbc::build(&[(FourCC::OSG1, &osg1)]);
        let c = Container::parse(&bytes).unwrap();
        let p = ir::build(&native.patched_code(), native.wave64, native.vgprs).unwrap();
        let st = structure::structure(&p).unwrap();
        let res = resource::track(&p, &native.layout, native.stage, Some(&st)).unwrap();
        let io = io::raise(&p, &native).unwrap();
        let out = emit(&c, &native, &p, &st, &io, &res).unwrap();
        // dxil.dll, where there is one, checks the flags against the module.
        #[cfg(windows)]
        if let Ok(mut v) = super::validator::Validator::load(
            super::validator::Validator::default_path().as_deref(),
        ) {
            v.validate(&mut out.dxil.clone()).unwrap();
        }
        let host = Container::parse(&out.dxil).unwrap();
        let sfi0 = host.part(FourCC::SFI0).unwrap().data;
        let features = u64::from_le_bytes(sfi0.try_into().unwrap());
        assert_ne!(features & 0x200, 0, "SFI0 {features:#x}: no StencilRef");
    }

    /// Which pixel programs keep the console's early depth test: those whose
    /// `DB_SHADER_CONTROL` asks for it and that write no depth, stencil or
    /// coverage, with the switch on.
    #[test]
    fn early_depth_is_given_where_the_console_tests_before_the_program() {
        let el = |kind| SigElement {
            name: "X".into(),
            index: 0,
            kind,
            comp: 9,
            interp: 0,
            row: Some(0),
            col: 0,
            cols: 1,
            usage: 1,
            half: false,
        };
        let target = [el(16)];
        // The title's transparent pass: early Z then late Z, kill, run for
        // no-op colour writes, depth before the program.
        let glass = 0x1450;
        assert_eq!(early_depth_of(glass, &target, true), EarlyDepth::Given);
        assert_eq!(early_depth_of(glass, &target, false), EarlyDepth::Off);
        // Early Z then late Z alone is the hardware's choice, not the title's.
        assert_eq!(early_depth_of(0x50, &target, true), EarlyDepth::NotAsked);
        assert_eq!(early_depth_of(0, &target, true), EarlyDepth::NotAsked);
        // An export in the native flags or the signature suffices.
        for flag in [1, 2, 4, 1 << 8] {
            assert_eq!(early_depth_of(glass | flag, &target, true), EarlyDepth::Exports);
        }
        for kind in [14, 17, 18, 19, 20] {
            assert_eq!(early_depth_of(glass, &[el(16), el(kind)], true), EarlyDepth::Exports);
        }
    }

    /// A pixel program whose console code tests depth before it declares
    /// D3D12's early depth-stencil test (ShaderFlags bit 3) with
    /// `VICTORY_EARLY_DEPTH` on, and not with it off nor where the console
    /// tests after it; dxil.dll, where there is one, takes the declaration.
    #[test]
    fn the_consoles_early_depth_test_is_declared_with_the_switch() {
        let translate = |db_shader_control: u32, on: bool| {
            EARLY_DEPTH_FOR_TESTS.with(|c| c.set(Some(on)));
            let words = [
                0x7E00_02F2u32, // v_mov_b32 v0, 1.0
                0xF800_180F,
                0x0000_0000, // exp mrt0, v0, v0, v0, v0 done vm
                0xBF81_0000,
            ];
            let native = NativeProgram {
                stage: HwStage::Ps,
                wave64: false,
                vgprs: 1,
                layout: vec![],
                used: vec![],
                io: StageIo::Ps {
                    inputs: vec![],
                    input_addr: 0,
                    db_shader_control,
                    patches: vec![],
                },
                code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
            };
            let target = SigElement {
                name: "SV_Target".into(),
                index: 0,
                kind: 16,
                comp: 9,
                interp: 0,
                row: Some(0),
                col: 0,
                cols: 4,
                usage: 15,
                half: false,
            };
            let osg1 = container::signature(&[target], false);
            let bytes = crate::dxbc::build(&[(FourCC::OSG1, &osg1)]);
            let c = Container::parse(&bytes).unwrap();
            let p = ir::build(&native.patched_code(), native.wave64, native.vgprs).unwrap();
            let st = structure::structure(&p).unwrap();
            let res = resource::track(&p, &native.layout, native.stage, Some(&st)).unwrap();
            let io = io::raise(&p, &native).unwrap();
            let outputs = signature(c.part(FourCC::OSG1).unwrap().data).unwrap();
            let lowered = lower::lower(&lower::Parts {
                native: &native,
                p: &p,
                st: &st,
                io: &io,
                res: &res,
                inputs: vec![],
                outputs,
                prims: vec![],
                mesh_stride: 0,
            })
            .unwrap();
            let before = early_depth_counts();
            let out = emit(&c, &native, &p, &st, &io, &res).unwrap();
            let after = early_depth_counts();
            EARLY_DEPTH_FOR_TESTS.with(|c| c.set(None));
            (lowered.early_depth, out.dxil, before, after)
        };
        let (given, dxil, before, after) = translate(0x1450, true);
        assert!(given, "asked for and switched on: declared");
        assert!(after[0] > before[0], "counted as given");
        let (off, _, before, after) = translate(0x1450, false);
        assert!(!off, "switched off: the late test, as before");
        assert!(after[1] > before[1], "counted as left late");
        let (late, _, _, _) = translate(0, true);
        assert!(!late, "the console tests after the program: the late test");
        let (mask_on, mask_dxil, _, _) = translate(0x1150, true);
        let (mask_off, off_dxil, _, _) = translate(0x1150, false);
        assert!(!mask_on && !mask_off, "a coverage export must never force the early test");
        assert_eq!(mask_dxil, off_dxil, "coverage-export translation changed with the switch");
        #[cfg(windows)]
        match super::validator::Validator::load(super::validator::Validator::default_path().as_deref()) {
            Ok(mut v) => {
                v.validate(&mut dxil.clone()).expect("DXIL validation for the early glass shader");
                v.validate(&mut mask_dxil.clone()).expect("DXIL validation for the mask-export case");
            }
            Err(error) if std::env::var_os("VICTORY_DXIL").is_some() => {
                panic!("explicitly requested DXIL validator failed to load: {error}");
            }
            Err(_) => {}
        }
        let _ = dxil;
    }

    /// A pixel program with an ordered section, as the console compiler
    /// makes one of rasterizer ordered views (the title's hair cards keep
    /// their nearest layers that way): the wait for overlapped waves is
    /// skipped, the views inside the section are the host's ordered ones,
    /// the one after it is not.
    #[test]
    fn an_ordered_section_uses_rasterizer_ordered_views() {
        let section = [
            0xBE82_0300u32, // s_mov_b32 s2, s0
            0xBE83_0380,    // s_mov_b32 s3, 0
            0xF40C_0201,    // s_load_dwordx8 s[8:15], s[2:3], 0
            0xFA00_0000,
            0x9390_FF01, // s_bfe_u32 s16, s1, 0x2001c
            0x0002_001C,
            0x9391_FF01, // s_bfe_u32 s17, s1, 0xa0000
            0x000A_0000,
            0x8F10_8110, // s_lshl_b32 s16, s16, 1
            0x9392_FF01, // s_bfe_u32 s18, s1, 0xa0010
            0x000A_0010,
            0xBE91_0711, // s_not_b32 s17, s17
            0x9013_9F01, // s_lshr_b32 s19, s1, 31
            0x8810_8110, // s_or_b32 s16, s16, 1
            0x8112_1112, // s_add_i32 s18, s18, s17
            0xBF06_8013, // s_cmp_eq_u32 s19, 0
            0xB990_1019, // s_setreg_b32 hwreg(HW_REG_POPS_PACKER, 0, 3), s16
            0x8514_807E, // s_cselect_b32 s20, exec_lo, 0
            0x8115_11EF, // s_add_i32 s21, src_pops_exiting_wave_id, s17
            0xBF08_1215, // s_cmp_gt_u32 s21, s18
            0x8516_807E, // s_cselect_b32 s22, exec_lo, 0
            0x8814_1614, // s_or_b32 s20, s20, s22
            0x876A_147E, // s_and_b32 vcc_lo, exec_lo, s20
            0xBF87_0004, // s_cbranch_vccnz past the wait
            0xBF8E_FFFF, // s_sleep 0xffff
            0x8115_11EF, // s_add_i32 s21, src_pops_exiting_wave_id, s17
            0xBF0A_1512, // s_cmp_lt_u32 s18, s21
            0xBF84_FFFC, // s_cbranch_scc0 back to the sleep
            0x7E00_0280, // v_mov_b32 v0, 0
            0x7E02_0280, // v_mov_b32 v1, 0
            0xF000_3F88, // image_load v[2:5], v[0:1], s[8:15] dmask:0xf 2D glc dlc
            0x0002_0200,
            0x0604_04F2, // v_add_f32 v2, 1.0, v2
            0xF020_3F08, // image_store v[2:5], v[0:1], s[8:15] dmask:0xf 2D glc
            0x0002_0200,
            0xBEFC_0380, // s_mov_b32 m0, 0
            0xBF90_0007, // s_sendmsg sendmsg(MSG_ORDERED_PS_DONE)
        ];
        let end = [
            0xF800_180Fu32, // exp mrt0 v2, v2, v2, v2 done vm
            0x0202_0202,
            0xBF81_0000, // s_endpgm
        ];
        // A store after the section, through an ordinary view.
        let after = [0xF020_3F08u32, 0x0002_0200];
        let lower = |words: Vec<u32>| {
            let native = NativeProgram {
                stage: HwStage::Ps,
                wave64: false,
                vgprs: 8,
                layout: vec![crate::native::RootParam {
                    root: RootType::Table,
                    table_offset_dwords: 0,
                    sgprs: 1,
                    base_register: 0,
                    user_data: 0,
                    slot: 0,
                }],
                used: vec![crate::native::UsedResource {
                    kind: crate::native::ResourceType::Uav,
                    root: RootType::Table,
                    table_offset_dwords: 0,
                    lower_bound: 0,
                    stride: 4,
                    dwords: 8,
                    user_data: 0,
                    slot: 0,
                }],
                io: StageIo::Ps {
                    inputs: vec![],
                    input_addr: 0,
                    db_shader_control: 0,
                    patches: vec![],
                },
                code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
            };
            let target = SigElement {
                name: "SV_Target".into(),
                index: 0,
                kind: 16,
                comp: 9,
                interp: 0,
                row: Some(0),
                col: 0,
                cols: 4,
                usage: 15,
                half: false,
            };
            let osg1 = container::signature(&[target], false);
            let bytes = crate::dxbc::build(&[(FourCC::OSG1, &osg1)]);
            let c = Container::parse(&bytes).unwrap();
            let p = ir::build(&native.patched_code(), native.wave64, native.vgprs)?;
            let st = structure::structure(&p)?;
            let res = resource::track(&p, &native.layout, native.stage, Some(&st))?;
            let io = io::raise(&p, &native)?;
            let out = emit(&c, &native, &p, &st, &io, &res)?;
            #[cfg(windows)]
            if let Ok(mut v) = super::validator::Validator::load(
                super::validator::Validator::default_path().as_deref(),
            ) {
                v.validate(&mut out.dxil.clone()).unwrap();
            }
            let host = Container::parse(&out.dxil).unwrap();
            let sfi0 = host.part(FourCC::SFI0).unwrap().data;
            Ok::<u64, ShaderError>(u64::from_le_bytes(sfi0.try_into().unwrap()))
        };
        // D3D_SHADER_REQUIRES_ROVS
        let features = lower([&section[..], &end].concat()).unwrap();
        assert_ne!(features & 0x1000, 0, "SFI0 {features:#x}: no ROVs");
        lower([&section[..], &after, &end].concat()).unwrap();
        // The same accesses outside a section: ordinary views, no feature.
        let plain = [&section[..4], &section[28..35], &end].concat();
        let features = lower(plain).unwrap();
        assert_eq!(features & 0x1000, 0, "SFI0 {features:#x}: ROVs");
        // Without the section's start the wait stays unknown.
        let mut unmarked = [&section[..], &end].concat();
        unmarked.remove(16);
        assert!(lower(unmarked).is_err());
    }

    #[test]
    fn immediate_sampler_slots_distinguish_comparison_uses() {
        let words = [
            0xBE81_0380u32, // s_mov_b32 s1, 0
            0xF40C_0000,
            0xFA00_0000, // s_load_dwordx8 s[0:7], s[0:1], null
            0xBE88_0380, // s_mov_b32 s8, 0
            0xBE89_0380, // s_mov_b32 s9, 0
            0xBE8A_0380, // s_mov_b32 s10, 0
            0xBE8B_0380, // s_mov_b32 s11, 0
            0x7E00_02F0, // v_mov_b32 v0, 0.5 (comparison reference)
            0x7E02_02F0, // v_mov_b32 v1, 0.5 (u)
            0x7E04_02F0, // v_mov_b32 v2, 0.5 (v)
            0xBF8C_0070, // s_waitcnt vmcnt(0) lgkmcnt(0)
            0xF080_0108,
            0x0040_0301, // image_sample v3, v[1:2], s[0:7], s[8:11]
            0xF0A0_0108,
            0x0040_0400, // image_sample_c v4, v[0:2], s[0:7], s[8:11]
            0xF0BC_0108,
            0x0040_0500, // image_sample_c_lz v5, v[0:2], s[0:7], s[8:11]
            0xF080_0108,
            0x0040_0601, // image_sample v6, v[1:2], s[0:7], s[8:11]
            0xBF8C_3F70, // s_waitcnt vmcnt(0)
            0xF800_180F,
            0x0605_0403, // exp mrt0, v3, v4, v5, v6 done vm
            0xBF81_0000,
        ];
        let native = NativeProgram {
            stage: HwStage::Ps,
            wave64: false,
            vgprs: 7,
            layout: vec![crate::native::RootParam {
                root: RootType::Table,
                table_offset_dwords: 0,
                sgprs: 1,
                base_register: 0,
                user_data: 0,
                slot: 0,
            }],
            used: vec![crate::native::UsedResource {
                kind: crate::native::ResourceType::Srv,
                root: RootType::Table,
                table_offset_dwords: 0,
                lower_bound: 0,
                stride: 0,
                dwords: 8,
                user_data: 0,
                slot: 0,
            }],
            io: StageIo::Ps {
                inputs: vec![],
                input_addr: 0,
                db_shader_control: 0,
                patches: vec![],
            },
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        };
        let output = SigElement {
            name: "SV_Target".into(),
            index: 0,
            kind: 16,
            comp: 9,
            interp: 0,
            row: Some(0),
            col: 0,
            cols: 4,
            usage: 15,
            half: false,
        };
        let osg1 = container::signature(&[output], false);
        let bytes = crate::dxbc::build(&[(FourCC::OSG1, &osg1)]);
        let c = Container::parse(&bytes).unwrap();
        let p = ir::build(&native.patched_code(), native.wave64, native.vgprs).unwrap();
        let st = structure::structure(&p).unwrap();
        let res = resource::track(&p, &native.layout, native.stage, Some(&st)).unwrap();
        let io = io::raise(&p, &native).unwrap();
        let out = emit(&c, &native, &p, &st, &io, &res).unwrap();

        let sampler = StaticSampler::from_words([0; 4]);
        let comparison = StaticSampler {
            filter: sampler.filter | 0x80,
            ..sampler
        };
        assert_eq!(out.samplers, [[0; 4]; 2]);
        assert_eq!(out.static_samplers, [sampler, comparison]);
        #[cfg(windows)]
        if let Some(path) = super::validator::Validator::default_path() {
            let mut v = super::validator::Validator::load(Some(&path)).unwrap();
            v.validate(&mut out.dxil.clone()).unwrap();
        }
    }

    #[test]
    fn calculate_lod_on_array_textures_validates() {
        for dim in [4u32, 5] {
            let words = [
                0xBE81_0380u32, // s_mov_b32 s1, 0
                0xF40C_0000,
                0xFA00_0000,    // s_load_dwordx8 s[0:7], s[0:1], null
                0xBE88_0380,    // s_mov_b32 s8, 0
                0xBE89_0380,    // s_mov_b32 s9, 0
                0xBE8A_0380,    // s_mov_b32 s10, 0
                0xBE8B_0380,    // s_mov_b32 s11, 0
                0x7E00_02F0,    // v_mov_b32 v0, 0.5
                0x7E02_02F0,    // v_mov_b32 v1, 0.5
                0x7E04_02F0,    // v_mov_b32 v2, 0.5
                0xBF8C_0070,    // s_waitcnt vmcnt(0) lgkmcnt(0)
                0xF180_0300 | (dim << 3),
                0x0040_0300,    // image_get_lod v[3:4], v[0:2], s[0:7], s[8:11] dmask:0x3
                0xBF8C_3F70,    // s_waitcnt vmcnt(0)
                0xF800_180F,
                0x0403_0403,    // exp mrt0, v3, v4, v3, v4 done vm
                0xBF81_0000,    // s_endpgm
            ];
            let native = NativeProgram {
                stage: HwStage::Ps,
                wave64: false,
                vgprs: 5,
                layout: vec![crate::native::RootParam {
                    root: RootType::Table,
                    table_offset_dwords: 0,
                    sgprs: 1,
                    base_register: 0,
                    user_data: 0,
                    slot: 0,
                }],
                used: vec![crate::native::UsedResource {
                    kind: crate::native::ResourceType::Srv,
                    root: RootType::Table,
                    table_offset_dwords: 0,
                    lower_bound: 0,
                    stride: 0,
                    dwords: 8,
                    user_data: 0,
                    slot: 0,
                }],
                io: StageIo::Ps {
                    inputs: vec![],
                    input_addr: 0,
                    db_shader_control: 0,
                    patches: vec![],
                },
                code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
            };
            let output = SigElement {
                name: "SV_Target".into(),
                index: 0,
                kind: 16,
                comp: 9,
                interp: 0,
                row: Some(0),
                col: 0,
                cols: 4,
                usage: 15,
                half: false,
            };
            let osg1 = container::signature(&[output], false);
            let bytes = crate::dxbc::build(&[(FourCC::OSG1, &osg1)]);
            let c = Container::parse(&bytes).unwrap();
            let p = ir::build(&native.patched_code(), native.wave64, native.vgprs).unwrap();
            let st = structure::structure(&p).unwrap();
            let res = resource::track(&p, &native.layout, native.stage, Some(&st)).unwrap();
            let io = io::raise(&p, &native).unwrap();
            let out = emit(&c, &native, &p, &st, &io, &res).unwrap();
            #[cfg(windows)]
            if let Some(path) = super::validator::Validator::default_path() {
                let mut v = super::validator::Validator::load(Some(&path)).unwrap();
                v.validate(&mut out.dxil.clone())
                    .unwrap_or_else(|e| panic!("dim={dim}: {e}"));
            }
        }
    }

    /// A wave64 compute program that writes only EXEC's high dword
    /// (`s_mov_b32 exec_hi, 0`) before a vector instruction. The new mask was
    /// opaque and keyed by the unchanged low dword, so building its lane bit
    /// needed the mask's own value: lowering recursed until the stack
    /// overflowed, which takes the whole process down (found by
    /// random-input testing). Now that low dword, seen with two high
    /// dwords, has no mask, and the instruction fails like any other that
    /// cannot be expressed: its result is missing, and only a side effect
    /// that uses it would stop the translation.
    #[test]
    fn an_exec_high_write_does_not_overflow_the_stack() {
        // s_mov_b32 exec_hi, 0; v_mov_b32 v1, v0; s_endpgm
        let words = [0xBEFF_0380u32, 0x7E02_0300, 0xBF81_0000];
        let native = NativeProgram {
            stage: HwStage::Cs,
            wave64: true,
            vgprs: 2,
            layout: vec![],
            used: vec![],
            io: StageIo::Cs(ComputeIo {
                rsrc2: 0,
                threads: [64, 1, 1],
            }),
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        };
        let p = ir::build(&native.patched_code(), native.wave64, native.vgprs).unwrap();
        let st = structure::structure(&p).unwrap();
        let res = resource::track(&p, &native.layout, native.stage, Some(&st)).unwrap();
        let io = io::raise(&p, &native).unwrap();
        let container = crate::dxbc::build(&[]);
        let c = Container::parse(&container).unwrap();
        if let Err(e) = emit(&c, &native, &p, &st, &io, &res) {
            assert!(e.to_string().contains("its own value"), "{e}");
        }
    }

    /// A wave64 compute program: `body`, then a store of v1 to a UAV.
    fn stores_v1(body: &[u32]) -> Result<(), ShaderError> {
        use crate::native::RootParam;
        use crate::{ResourceType, RootType, UsedResource};
        // s_mov_b32 s1, 0; s_load_dwordx4 s[8:11], s[0:1], 0
        let mut words = vec![0xBE81_0380, 0xF408_0200, 0xFA00_0000];
        words.extend_from_slice(body);
        // v_lshlrev_b32 v3, 2, v0; buffer_store_dword v1, v3, s[8:11], 0 offen;
        // s_endpgm
        words.extend_from_slice(&[0x3406_0082, 0xE070_1000, 0x8002_0103, 0xBF81_0000]);
        let native = NativeProgram {
            stage: HwStage::Cs,
            wave64: true,
            vgprs: 4,
            layout: vec![RootParam {
                root: RootType::Table,
                table_offset_dwords: 0,
                sgprs: 1,
                base_register: 0,
                user_data: 0,
                slot: 0,
            }],
            used: vec![UsedResource {
                kind: ResourceType::Uav,
                root: RootType::Table,
                table_offset_dwords: 0,
                lower_bound: 0,
                stride: 0,
                dwords: 4,
                user_data: 0,
                slot: 0,
            }],
            io: StageIo::Cs(ComputeIo {
                rsrc2: 2,
                threads: [64, 1, 1],
            }),
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        };
        let p = ir::build(&native.patched_code(), native.wave64, native.vgprs).unwrap();
        let res = resource::track(&p, &native.layout, native.stage, None).unwrap();
        let io = io::raise(&p, &native).unwrap();
        let st = structure::structure(&p).unwrap();
        let container = crate::dxbc::build(&[]);
        let c = Container::parse(&container).unwrap();
        emit(&c, &native, &p, &st, &io, &res).map(|_| ())
    }

    /// The high dword of a wave64 mask rewritten alone (`s_mov_b32 vcc_hi`
    /// or `exec_hi`): lanes 32-63 took the mask the low dword was first
    /// written with (the compare's, EXEC's on entry). Now the store refuses;
    /// without the write it translates.
    #[test]
    fn a_mask_whose_high_dword_is_rewritten_is_refused() {
        // v_cmp_eq_u32 vcc, 0, v0; v_mov_b32 v2, 11; v_cndmask_b32 v1, 0, v2, vcc
        let select = [0x7D84_0080, 0x7E04_028B, 0x0202_0480];
        // The same with v_add_co_ci_u32 v1, vcc, 0, v2, vcc.
        let carry = [0x7D84_0080, 0x7E04_028B, 0x5002_0480];
        // v_mov_b32 v1, 7
        let mov = [0x7E02_0287];
        for body in [&select[..], &carry, &mov] {
            stores_v1(body).unwrap();
        }
        // s_mov_b32 vcc_hi, 0 after the compare.
        let select_hi = [0x7D84_0080, 0xBEEB_0380, 0x7E04_028B, 0x0202_0480];
        let carry_hi = [0x7D84_0080, 0xBEEB_0380, 0x7E04_028B, 0x5002_0480];
        // s_mov_b32 exec_hi, 0; v_mov_b32 v1, 7, then the same after
        // s_mov_b64 s[2:3], exec.
        let exec_hi = [0xBEFF_0380, 0x7E02_0287];
        let exec_hi_saved = [0xBE82_047E, 0xBEFF_0380, 0x7E02_0287];
        for body in [&select_hi[..], &carry_hi, &exec_hi, &exec_hi_saved] {
            assert!(stores_v1(body).is_err(), "{body:x?}");
        }
    }

    /// `ds_bpermute_b32` stores nothing: each lane reads the lane its address
    /// names. It stopped as "LDS the program does not allocate" (sticky lips)
    /// or "an LDS operation" (the checkerboard shadow masks).
    #[test]
    fn a_backward_permute_reads_the_lane_its_address_names() {
        // v_mov_b32 v2, 11; ds_bpermute_b32 v1, v0, v2
        stores_v1(&[0x7E04_028B, 0xDACC_0000, 0x0100_0200]).unwrap();
    }

    /// A carry-in reading a join of compares after a divergent branch. A
    /// lane that skipped the inner compare has VCC clear there (VOPC clears
    /// inactive lanes), not the first compare's bit, so the join is no
    /// per-lane phi: lowering refuses it.
    #[test]
    fn a_carry_in_from_a_divergent_join_is_refused() {
        let body = [
            0x7E04_028B, // v_mov_b32 v2, 11
            0x7D84_0080, // v_cmp_eq_u32 vcc, 0, v0
            0xBE82_376A, // s_andn1_saveexec_b64 s[2:3], vcc
            0xBF88_0001, // s_cbranch_execz 1
            0x7D84_0081, // v_cmp_eq_u32 vcc, 1, v0
            0x88FE_027E, // s_or_b64 exec, exec, s[2:3]
            0x5002_0480, // v_add_co_ci_u32 v1, vcc, 0, v2, vcc
        ];
        let e = stores_v1(&body).unwrap_err().to_string();
        assert!(e.contains("a carry-in from an untracked mask"), "{e}");
    }

    /// A pixel shader writing a constant colour.
    #[cfg(windows)]
    fn constant_color() -> Vec<u8> {
        let mut s = Shader::new(true);
        s.outputs.push(SigElement {
            name: "SV_Target".into(),
            index: 0,
            kind: 16,
            comp: 9,
            interp: 0,
            row: Some(0),
            col: 0,
            cols: 4,
            usage: 15,
            half: false,
        });
        let b = s.entry;
        for (c, v) in [1.0f32, 0.5, 0.25, 1.0].into_iter().enumerate() {
            let args = [
                s.m.i32(0),
                s.m.i32(0),
                s.m.i8(c as u8),
                s.m.f32(v.to_bits()),
            ];
            s.op(b, "storeOutput.f32", Attr::NoUnwind, s.t.void, 5, &args);
        }
        s.m.terminate(b, super::bitcode::Term::Ret);
        s.finish()
    }

    #[test]
    #[cfg(windows)]
    fn stub_pipeline_is_created() {
        let host = match super::host::Host::new(false) {
            Ok(host) => host,
            Err(e) => {
                eprintln!("no SM 6.6 device ({e}); skipped");
                return;
            }
        };
        let ps = super::HostShader {
            ray_queries: Default::default(),
            stage: crate::HwStage::Ps,
            dxil: constant_color(),
            user_data: Vec::new(),
            samplers: Vec::new(),
            static_samplers: Vec::new(),
            root_cbvs: Vec::new(),
            root_srvs: Vec::new(),
            root_uavs: Vec::new(),
            root_indexed_views: Vec::new(),
        };
        let file = |var: &str, stage| {
            std::env::var(var).ok().map(|p| super::HostShader {
                ray_queries: Default::default(),
                stage,
                dxil: std::fs::read(p).unwrap(),
                user_data: Vec::new(),
                samplers: Vec::new(),
                static_samplers: Vec::new(),
                root_cbvs: Vec::new(),
                root_srvs: Vec::new(),
                root_uavs: Vec::new(),
                root_indexed_views: Vec::new(),
            })
        };
        let ps = file("VICTORY_REF_PS", crate::HwStage::Ps).unwrap_or(ps);
        let vs = file("VICTORY_REF_VS", crate::HwStage::Vs)
            .unwrap_or_else(|| super::host::stub_vs(&ps).unwrap());
        if let Ok(mut v) = super::validator::Validator::load(
            super::validator::Validator::default_path().as_deref(),
        ) {
            v.validate(&mut vs.dxil.clone()).unwrap();
        }
        host.pipeline(&vs, &ps).unwrap();
        // The runtime checks the container hash: no hash or a wrong one is
        // refused. (Recent runtimes also take sixteen 0x01 bytes, a bypass
        // value; ours works with older ones too.)
        let mut wrong = ps.dxil[4..20].to_vec();
        wrong[0] ^= 1;
        for digest in [&[0u8; 16][..], &wrong] {
            let mut other = ps.clone();
            other.dxil[4..20].copy_from_slice(digest);
            assert!(
                host.pipeline(&vs, &other).is_err(),
                "digest {digest:02x?} accepted"
            );
        }
    }

    #[test]
    #[cfg(windows)]
    fn constant_color_validates() {
        let mut c = constant_color();
        let path = super::validator::Validator::default_path();
        let Ok(mut v) = super::validator::Validator::load(path.as_deref()) else {
            eprintln!("no dxil.dll; skipped");
            return;
        };
        let ours = c[4..20].to_vec();
        v.validate(&mut c).unwrap();
        assert_eq!(c[4..20], ours[..], "our hash differs from the validator's");
    }

    /// A pixel program of `words` with no user data.
    fn emit_native(words: &[u32], input_addr: u32) -> NativeProgram {
        NativeProgram {
            stage: HwStage::Ps,
            wave64: false,
            vgprs: 4,
            layout: vec![],
            used: vec![],
            io: StageIo::Ps {
                inputs: vec![],
                input_addr,
                db_shader_control: 0,
                patches: vec![],
            },
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        }
    }

    /// A pixel program that takes its neighbour's position across its quad
    /// (`ds_swizzle_b32`, as the console's compiler makes derivatives) and
    /// exports the differences in x and y: 1 and -1 in every pixel of a
    /// triangle, those at its edges too, whose neighbours are helpers.
    #[test]
    #[cfg(windows)]
    fn quad_neighbours_at_a_triangles_edge_are_read() {
        use super::host::{Draw, Host, Root};
        use windows::Win32::Graphics::Direct3D12::{
            D3D12_SHADER_VISIBILITY_MESH, D3D12_SHADER_VISIBILITY_PIXEL,
        };
        let _one = super::valu_tests::ONE_AT_A_TIME
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // v2, v3: position x, y (input address: POS_X and POS_Y after the
        // two perspective barycentrics).
        let swizzle = |dst: u32, src: u32, pattern: u32| {
            [
                0xD800_0000 | 0x35 << 18 | 0x8000 | pattern,
                dst << 24 | src,
            ]
        };
        let mut words = vec![0xBEFC_0380u32]; // s_mov_b32 m0, 0
        words.extend(swizzle(4, 2, 0xB1)); // lanes 1 0 3 2
        words.extend(swizzle(5, 3, 0x4E)); // lanes 2 3 0 1
        words.extend(swizzle(6, 2, 0xA0)); // lanes 0 0 2 2
        words.extend([
            0x0808_0504,  // v_sub_f32 v4, v4, v2
            0x080A_0705,  // v_sub_f32 v5, v5, v3
            0x080C_0506,  // v_sub_f32 v6, v6, v2
            0xF800_180F,
            0x0302_0504, // exp mrt0 v4, v5, v2, v3 done vm
            0xBF81_0000,
        ]);
        let _ = 6;
        let mut native = emit_native(&words, 1 << 1 | 1 << 8 | 1 << 9);
        native.vgprs = 8;
        let out = SigElement {
            name: "SV_Target".into(),
            index: 0,
            kind: 16,
            comp: 9,
            interp: 0,
            row: Some(0),
            col: 0,
            cols: 4,
            usage: 15,
            half: false,
        };
        let position = SigElement {
            name: "SV_Position".into(),
            index: 0,
            kind: 3,
            comp: 9,
            interp: 4,
            row: Some(0),
            col: 0,
            cols: 4,
            usage: 3,
            half: false,
        };
        let isg1 = container::signature(&[position], true);
        let osg1 = container::signature(&[out], false);
        let bytes = crate::dxbc::build(&[(FourCC::ISG1, &isg1), (FourCC::OSG1, &osg1)]);
        let c = Container::parse(&bytes).unwrap();
        let p = ir::build(&native.patched_code(), native.wave64, native.vgprs).unwrap();
        let st = structure::structure(&p).unwrap();
        let res = resource::track(&p, &native.layout, native.stage, Some(&st)).unwrap();
        let io = io::raise(&p, &native).unwrap();
        let ps = emit(&c, &native, &p, &st, &io, &res).unwrap();
        if let Some(path) = super::validator::Validator::default_path() {
            let mut v = super::validator::Validator::load(Some(&path)).unwrap();
            v.validate(&mut ps.dxil.clone()).unwrap();
        }
        let ms = triangle_mesh_to(TRIANGLE, 1.3).unwrap();
        for (label, warp) in [("hardware", false), ("warp", true)] {
            let Ok(host) = Host::new(warp) else {
                continue;
            };
            let Ok(root) = host.root_signature_for(&[
                (&ms, D3D12_SHADER_VISIBILITY_MESH),
                (&ps, D3D12_SHADER_VISIBILITY_PIXEL),
            ]) else {
                continue;
            };
            let Ok(pso) = host.mesh_pipeline_with(&root, &ms.dxil, &ps.dxil) else {
                eprintln!("no mesh pipeline on {label}; skipped");
                continue;
            };
            let texels = host
                .draw(
                    &root,
                    &pso,
                    &Draw {
                        roots: vec![(0, Root::Constants(vec![0])), (1, Root::Constants(vec![0]))],
                        textures: &[],
                        samplers: &[],
                        vertices: &[],
                        stride: 0,
                        size: (16, 16),
                        mesh_groups: 1,
                    },
                )
                .unwrap_or_else(|e| panic!("{label}: draw: {e}"));
            let lit: Vec<(usize, &[f32; 4])> = texels.iter().enumerate().filter(|t| t.1[2] != 0.0).collect();
            assert!((20..240).contains(&lit.len()), "{label}: {} texels lit", lit.len());
            let bad: Vec<_> = lit
                .iter()
                .filter(|(n, t)| {
                    let x = if n % 2 == 0 { 1.0 } else { -1.0 };
                    let y = if n / 16 % 2 == 0 { 1.0 } else { -1.0 };
                    (t[0], t[1]) != (x, y)
                })
                .collect();
            assert!(bad.is_empty(), "{label}: {} of {} texels: {:?}", bad.len(), lit.len(), bad[0]);
        }
    }

    /// A pixel program translated for the console's sample mask
    /// ([`with_pixel_mask`]) draws only the pixels of each 2x2 quad whose
    /// bit the host's dword sets, under a mesh program as the title draws
    /// its fading levels of detail: with `SV_Position` in its signature and
    /// without (the translation then adds one). Complementary masks cover
    /// every pixel once.
    #[test]
    #[cfg(windows)]
    fn a_pixel_mask_draws_only_its_pixels_of_each_quad() {
        use super::host::{Draw, Host, Root};
        use windows::Win32::Graphics::Direct3D12::{
            D3D12_SHADER_VISIBILITY_MESH, D3D12_SHADER_VISIBILITY_PIXEL,
        };
        let _one = super::valu_tests::ONE_AT_A_TIME
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let out = SigElement {
            name: "SV_Target".into(),
            index: 0,
            kind: 16,
            comp: 9,
            interp: 0,
            row: Some(0),
            col: 0,
            cols: 4,
            usage: 15,
            half: false,
        };
        let position = SigElement {
            name: "SV_Position".into(),
            index: 0,
            kind: 3,
            comp: 9,
            interp: 4,
            row: Some(0),
            col: 0,
            cols: 4,
            usage: 3,
            half: false,
        };
        // White: v0..v3 = 1.0, exported to mrt0.
        let words = [
            0x7E00_02F2u32, // v_mov_b32 v0, 1.0
            0x7E02_02F2,    // v_mov_b32 v1, 1.0
            0x7E04_02F2,    // v_mov_b32 v2, 1.0
            0x7E06_02F2,    // v_mov_b32 v3, 1.0
            0xF800_180F,
            0x0302_0100, // exp mrt0 v0, v1, v2, v3 done vm
            0xBF81_0000,
        ];
        let translate = |inputs: &[SigElement], input_addr: u32, masked: bool| {
            let native = emit_native(&words, input_addr);
            let isg1 = container::signature(inputs, true);
            let osg1 = container::signature(std::slice::from_ref(&out), false);
            let bytes = crate::dxbc::build(&[(FourCC::ISG1, &isg1), (FourCC::OSG1, &osg1)]);
            let c = Container::parse(&bytes).unwrap();
            let p = ir::build(&native.patched_code(), native.wave64, native.vgprs).unwrap();
            let st = structure::structure(&p).unwrap();
            let res = resource::track(&p, &native.layout, native.stage, Some(&st)).unwrap();
            let io = io::raise(&p, &native).unwrap();
            let run = || emit(&c, &native, &p, &st, &io, &res);
            let ps = if masked { with_pixel_mask(run) } else { run() }.unwrap();
            if let Some(path) = super::validator::Validator::default_path() {
                let mut v = super::validator::Validator::load(Some(&path)).unwrap();
                v.validate(&mut ps.dxil.clone()).unwrap();
            }
            ps
        };
        let ms = triangle_mesh(TRIANGLE).unwrap();
        let mut ran = false;
        for (label, warp) in [("hardware", false), ("warp", true)] {
            let Ok(host) = Host::new(warp) else {
                continue;
            };
            for (signature, inputs, input_addr) in [
                ("with SV_Position", vec![position.clone()], 1 << 1 | 1 << 8 | 1 << 9),
                ("without SV_Position", vec![], 1 << 1),
            ] {
                let mut lit_by_mask = Vec::new();
                for (mask, masked) in [(0xf, false), (0b0110, true), (0b1001, true), (0b0001, true), (0b1110, true), (0, true)] {
                    let ps = translate(&inputs, input_addr, masked);
                    let word = ps
                        .user_data
                        .iter()
                        .find(|u| u.root == RootType::Other(USER_PIXEL_MASK));
                    assert_eq!(word.is_some(), masked, "{label} {signature}: the mask's dword");
                    let mut data = vec![0; ps.user_data_dwords().max(1) as usize];
                    if let Some(u) = word {
                        data[u.index as usize] = mask;
                    }
                    let Ok(root) = host.root_signature_for(&[
                        (&ms, D3D12_SHADER_VISIBILITY_MESH),
                        (&ps, D3D12_SHADER_VISIBILITY_PIXEL),
                    ]) else {
                        continue;
                    };
                    let pso = match host.mesh_pipeline_with(&root, &ms.dxil, &ps.dxil) {
                        Ok(pso) => pso,
                        Err(e) => panic!("{label} {signature} mask {mask:#06b}: pipeline: {e}"),
                    };
                    let texels = host
                        .draw(
                            &root,
                            &pso,
                            &Draw {
                                roots: vec![(0, Root::Constants(vec![0])), (1, Root::Constants(data))],
                                textures: &[],
                                samplers: &[],
                                vertices: &[],
                                stride: 0,
                                size: (16, 16),
                                mesh_groups: 1,
                            },
                        )
                        .unwrap_or_else(|e| panic!("{label}: draw: {e}"));
                    let lit: Vec<bool> = texels.iter().map(|t| t[0] != 0.0).collect();
                    for (n, &on) in lit.iter().enumerate() {
                        let (x, y) = (n % 16, n / 16);
                        let want = mask >> ((x & 1) | (y & 1) << 1) & 1 == 1;
                        assert_eq!(on, want, "{label} {signature} mask {mask:#06b}: pixel ({x}, {y})");
                    }
                    lit_by_mask.push((mask, lit));
                    ran = true;
                }
                // Complementary pairs cover every pixel exactly once.
                for pair in [[0b0110, 0b1001], [0b0001, 0b1110]] {
                    let [a, b] = pair.map(|m| &lit_by_mask.iter().find(|l| l.0 == m).unwrap().1);
                    assert!(a.iter().zip(b).all(|(a, b)| a != b), "{label} {signature}: {pair:?}");
                }
            }
        }
        if !ran {
            eprintln!("no device with mesh shaders; skipped");
        }
    }

    /// Triangle (0, 1, 2), each corner's 9-bit index in its 10-bit field.
    const TRIANGLE: u32 = 1 << 10 | 2 << 20;
    /// The edge flags of the three corners (bits 9, 19 and 29).
    const EDGE_FLAGS: u32 = 1 << 9 | 1 << 19 | 1 << 29;
    /// The culling bit.
    const CULL: u32 = 1 << 31;

    /// A one-wave (32-lane) triangle mesh program whose lanes all export
    /// primitive `prim` and, as vertex `lane`, the position
    /// (lane & 1 ? 3 : -1, lane & 2 ? 3 : -1, 0.5, 1): triangle (0, 1, 2)
    /// covers the whole target.
    fn triangle_mesh(prim: u32) -> Result<HostShader, ShaderError> {
        triangle_mesh_to(prim, 4.0)
    }

    /// The triangle with its far corners at `reach` - 1.
    fn triangle_mesh_to(prim: u32, reach: f32) -> Result<HostShader, ShaderError> {
        // (the second corner's y comes out as 2 x its lane bit: half of it)
        let [x, y] = [reach.to_bits(), (reach / 2.0).to_bits()];
        let words = [
            0xD765_0001u32, // v_mbcnt_lo_u32_b32 v1, -1, 0
            0x0001_00C1,
            0x3604_0281, // v_and_b32 v2, 1, v1
            0x3606_0282, // v_and_b32 v3, 2, v1
            0x7E04_0D02, // v_cvt_f32_u32 v2, v2
            0x7E06_0D03, // v_cvt_f32_u32 v3, v3
            0x1008_04FF, // v_mul_f32 v4, reach, v2
            x,
            0x0608_08F3, // v_add_f32 v4, -1.0, v4
            0x100A_06FF, // v_mul_f32 v5, reach / 2, v3
            y,
            0x060A_0AF3, // v_add_f32 v5, -1.0, v5
            0x7E0C_02F0, // v_mov_b32 v6, 0.5
            0x7E0E_02F2, // v_mov_b32 v7, 1.0
            0x7E12_02FF, // v_mov_b32 v9, prim
            prim,
            0xF800_0941, // exp prim v9, off, off, off done
            0x0000_0009,
            0xF800_08CF, // exp pos0 v4, v5, v6, v7 done
            0x0706_0504,
            0xBF81_0000, // s_endpgm
        ];
        let native = NativeProgram {
            stage: HwStage::Ms,
            wave64: false,
            vgprs: 10,
            layout: vec![],
            used: vec![],
            io: StageIo::Ms(crate::native::MeshIo {
                outputs: vec![],
                clip_cntl: 0,
                threads: 32,
                max_vertices: 32,
                max_primitives: 32,
                topology: 2,
                lds_bytes: 0,
            }),
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        };
        let position = SigElement {
            name: "SV_Position".into(),
            index: 0,
            kind: 3,
            comp: 9,
            interp: 0,
            row: Some(0),
            col: 0,
            cols: 4,
            usage: 0xF,
            half: false,
        };
        let osg1 = container::signature(&[position], false);
        let bytes = crate::dxbc::build(&[(FourCC::OSG1, &osg1)]);
        let c = Container::parse(&bytes)?;
        let p = ir::build(&native.patched_code(), native.wave64, native.vgprs)?;
        let st = structure::structure(&p)?;
        let res = resource::track(&p, &native.layout, native.stage, Some(&st))?;
        let io = io::raise(&p, &native)?;
        emit(&c, &native, &p, &st, &io, &res)
    }

    /// `mesh_stride` multiplies all three `PSVRuntimeInfo2` thread dimensions
    /// (`NumThreadsX * NumThreadsY * NumThreadsZ`) and still takes the maximum
    /// with `max_vertices` and `max_primitives` when `PSV0` is absent, older
    /// than runtime info version 2, or leaves the dimensions zeroed.
    #[test]
    fn mesh_stride_multiplies_psv_thread_dimensions_and_applies_output_maxima() {
        let psv = |info_size: u32, threads: Option<[u32; 3]>| {
            let mut out = vec![0u8; 4 + info_size as usize];
            out[0..4].copy_from_slice(&info_size.to_le_bytes());
            if let Some(dims) = threads {
                for (k, n) in dims.into_iter().enumerate() {
                    out[4 + 36 + 4 * k..4 + 40 + 4 * k].copy_from_slice(&n.to_le_bytes());
                }
            }
            out
        };
        let stride = |psv0: Option<&[u8]>, threads, max_vertices, max_primitives, wave64| {
            let parts: Vec<(FourCC, &[u8])> = psv0.map(|d| (FourCC::PSV0, d)).into_iter().collect();
            let bytes = crate::dxbc::build(&parts);
            let c = Container::parse(&bytes).unwrap();
            let ms = crate::native::MeshIo {
                outputs: vec![],
                clip_cntl: 0,
                threads,
                max_vertices,
                max_primitives,
                topology: 2,
                lds_bytes: 0,
            };
            super::mesh_stride(&c, &ms, wave64)
        };

        // 1D partial wave uses exact PSV0 thread count rather than wave-rounded ms.threads.
        assert_eq!(stride(Some(&psv(48, Some([24, 1, 1]))), 32, 16, 16, false), 24);
        // 2D, 3D (PSV0 v3 = 52 bytes), and Z-only thread groups multiply X * Y * Z.
        assert_eq!(stride(Some(&psv(48, Some([8, 8, 1]))), 64, 32, 32, false), 64);
        assert_eq!(stride(Some(&psv(52, Some([4, 4, 4]))), 64, 16, 16, false), 64);
        assert_eq!(stride(Some(&psv(48, Some([1, 1, 128]))), 128, 3, 1, false), 128);
        // Output maxima still dominate when larger than X * Y * Z.
        assert_eq!(stride(Some(&psv(48, Some([8, 4, 1]))), 32, 64, 128, false), 128);
        // Missing or pre-v2 PSV0 falls back to wave-rounded ms.threads and still applies output maxima.
        assert_eq!(stride(None, 24, 16, 16, false), 32);
        assert_eq!(stride(None, 24, 16, 16, true), 64);
        assert_eq!(stride(None, 64, 128, 256, false), 256);
        assert_eq!(stride(Some(&psv(36, None)), 64, 128, 32, false), 128);
        // Zeroed or overflowing PSV0 dimensions fall back cleanly without panicking.
        assert_eq!(stride(Some(&psv(48, Some([0, 0, 0]))), 64, 16, 16, false), 64);
        assert_eq!(stride(Some(&psv(48, Some([0, 0, 0]))), 64, 128, 32, false), 128);
        assert_eq!(
            stride(Some(&psv(48, Some([u32::MAX, 2, 1]))), 64, 128, 32, false),
            128
        );
    }

    /// A console mesh shader whose group 1 draws a full-screen triangle only
    /// when `v5` (`SV_GroupID.x * mesh_stride`) arrives multiplied by 64.
    #[cfg(windows)]
    fn group_one_stride64_mesh(
        ms: crate::native::MeshIo,
        psv0: Option<&[u8]>,
    ) -> Result<HostShader, ShaderError> {
        let body = [
            0x7E04_0505u32, // v_readfirstlane_b32 s2, v5
            0x9002_8602,    // s_lshr_b32 s2, s2, 6  (SV_GroupID.x = v5 / 64)
            0xBF06_8102,    // s_cmp_eq_u32 s2, 1
            0x8500_FF80,    // s_cselect_b32 s0, 0, CULL
            CULL,
            0x8800_FF00, // s_or_b32 s0, s0, TRIANGLE
            TRIANGLE,
            0xD765_0001, // v_mbcnt_lo_u32_b32 v1, -1, 0
            0x0001_00C1,
            0x3604_0281, // v_and_b32 v2, 1, v1
            0x3606_0282, // v_and_b32 v3, 2, v1
            0x7E04_0D02, // v_cvt_f32_u32 v2, v2
            0x7E06_0D03, // v_cvt_f32_u32 v3, v3
            0x1008_04F6, // v_mul_f32 v4, 4.0, v2
            0x0608_08F3, // v_add_f32 v4, -1.0, v4
            0x100A_06F4, // v_mul_f32 v5, 2.0, v3
            0x060A_0AF3, // v_add_f32 v5, -1.0, v5
            0x7E0C_02F0, // v_mov_b32 v6, 0.5
            0x7E0E_02F2, // v_mov_b32 v7, 1.0
            0x7E12_0200, // v_mov_b32 v9, s0
            0xF800_0941, // exp prim v9, off, off, off done
            0x0000_0009,
            0xF800_08CF, // exp pos0 v4, v5, v6, v7 done
            0x0706_0504,
        ];
        let mut words = Vec::new();
        if ms.threads > 32 {
            // Only wave 0 (lanes 0..31) exports when max_vertices/max_primitives < threads.
            words.extend([
                0x9001_9803,                     // s_lshr_b32 s1, s3, 24 (wave index)
                0xBF06_8001,                     // s_cmp_eq_u32 s1, 0
                0xBF84_0000 | body.len() as u32, // s_cbranch_scc0 -> s_endpgm
            ]);
        }
        words.extend(body);
        words.push(0xBF81_0000); // s_endpgm
        let native = NativeProgram {
            stage: HwStage::Ms,
            wave64: false,
            vgprs: 10,
            layout: vec![],
            used: vec![],
            io: StageIo::Ms(ms),
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        };
        let position = SigElement {
            name: "SV_Position".into(),
            index: 0,
            kind: 3,
            comp: 9,
            interp: 0,
            row: Some(0),
            col: 0,
            cols: 4,
            usage: 0xF,
            half: false,
        };
        let osg1 = container::signature(&[position], false);
        let mut parts: Vec<(FourCC, &[u8])> = vec![(FourCC::OSG1, &osg1)];
        if let Some(psv) = psv0 {
            parts.push((FourCC::PSV0, psv));
        }
        let bytes = crate::dxbc::build(&parts);
        let c = Container::parse(&bytes)?;
        let p = ir::build(&native.patched_code(), native.wave64, native.vgprs)?;
        let st = structure::structure(&p)?;
        let res = resource::track(&p, &native.layout, native.stage, Some(&st))?;
        let io = io::raise(&p, &native)?;
        emit(&c, &native, &p, &st, &io, &res)
    }

    /// A 2D/3D mesh thread group (`[numthreads(8, 8, 1)]` or `[numthreads(4, 4, 4)]`)
    /// has `NumThreadsX * NumThreadsY * NumThreadsZ = 64` threads in `PSV0`,
    /// and a container without `PSV0` v2+ still takes `max(lanes, max_vertices,
    /// max_primitives)`. Reading only `NumThreadsX` or omitting the output maxima
    /// on fallback gave `mesh_stride = 32`, making group 1 compute `32 / 64 = 0`
    /// and cull its triangle.
    #[test]
    #[cfg(windows)]
    fn mesh_group_stride_handles_multidim_psv_and_output_maxima_fallback() {
        use super::host::{Draw, Host, Root};
        use windows::Win32::Graphics::Direct3D12::{
            D3D12_FEATURE_D3D12_OPTIONS7, D3D12_FEATURE_DATA_D3D12_OPTIONS7,
            D3D12_MESH_SHADER_TIER_NOT_SUPPORTED, D3D12_SHADER_VISIBILITY_MESH,
        };
        let psv_v2 = |threads: [u32; 3]| {
            let mut out = vec![0u8; 4 + 48];
            out[0..4].copy_from_slice(&48u32.to_le_bytes());
            for (k, n) in threads.into_iter().enumerate() {
                out[4 + 36 + 4 * k..4 + 40 + 4 * k].copy_from_slice(&n.to_le_bytes());
            }
            out
        };
        let psv_2d = psv_v2([8, 8, 1]);
        let psv_3d = psv_v2([4, 4, 4]);
        let cases: [(&str, crate::native::MeshIo, Option<&[u8]>); 3] = [
            (
                "2D [numthreads(8,8,1)]",
                crate::native::MeshIo {
                    outputs: vec![],
                    clip_cntl: 0,
                    threads: 64,
                    max_vertices: 32,
                    max_primitives: 32,
                    topology: 2,
                    lds_bytes: 0,
                },
                Some(&psv_2d),
            ),
            (
                "3D [numthreads(4,4,4)]",
                crate::native::MeshIo {
                    outputs: vec![],
                    clip_cntl: 0,
                    threads: 64,
                    max_vertices: 32,
                    max_primitives: 32,
                    topology: 2,
                    lds_bytes: 0,
                },
                Some(&psv_3d),
            ),
            (
                "no PSV0 with max_vertices=64 > threads=32",
                crate::native::MeshIo {
                    outputs: vec![],
                    clip_cntl: 0,
                    threads: 32,
                    max_vertices: 64,
                    max_primitives: 32,
                    topology: 2,
                    lds_bytes: 0,
                },
                None,
            ),
        ];

        let _one = super::valu_tests::ONE_AT_A_TIME
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut validator = super::validator::Validator::load(
            super::validator::Validator::default_path().as_deref(),
        )
        .ok();
        let shaders: Vec<(&str, HostShader)> = cases
            .into_iter()
            .map(|(name, ms, psv)| {
                let shader =
                    group_one_stride64_mesh(ms, psv).unwrap_or_else(|e| panic!("{name}: {e}"));
                if let Some(v) = validator.as_mut() {
                    v.validate(&mut shader.dxil.clone())
                        .unwrap_or_else(|e| panic!("{name}: validate: {e}"));
                }
                (name, shader)
            })
            .collect();

        let ps = constant_color();
        for (label, warp) in [("hardware", false), ("warp", true)] {
            let Ok(host) = Host::new(warp) else {
                continue;
            };
            let mut options = D3D12_FEATURE_DATA_D3D12_OPTIONS7::default();
            // SAFETY: the query writes the structure of the given size.
            let queried = unsafe {
                host.device.CheckFeatureSupport(
                    D3D12_FEATURE_D3D12_OPTIONS7,
                    (&raw mut options).cast(),
                    size_of_val(&options) as u32,
                )
            };
            if queried.is_err() || options.MeshShaderTier == D3D12_MESH_SHADER_TIER_NOT_SUPPORTED {
                continue;
            }
            for (name, ms) in &shaders {
                let root = host
                    .root_signature_for(&[(ms, D3D12_SHADER_VISIBILITY_MESH)])
                    .unwrap();
                let pso = host
                    .mesh_pipeline_with(&root, &ms.dxil, &ps)
                    .unwrap_or_else(|e| panic!("{label} ({name}): mesh pipeline: {e}"));
                let texels = host
                    .draw(
                        &root,
                        &pso,
                        &Draw {
                            roots: vec![(0, Root::Constants(vec![0]))],
                            textures: &[],
                            samplers: &[],
                            vertices: &[],
                            stride: 0,
                            size: (16, 16),
                            mesh_groups: 2,
                        },
                    )
                    .unwrap_or_else(|e| panic!("{label} ({name}): draw: {e}"));
                let lit = texels.iter().filter(|t| t[3] != 0.0).count();
                assert!(
                    texels.iter().all(|t| *t == [1.0, 0.5, 0.25, 1.0]),
                    "{label} ({name}): expected group 1 to light all 256 texels, got {lit}"
                );
            }
            eprintln!("{label}: mesh group stride cases drew");
        }
        for (name, shader) in &shaders {
            if let Some(ir) = dump_dxil(&shader.dxil) {
                assert!(
                    ir.lines().any(|l| {
                        let t = l.trim_end();
                        (l.contains("mul i32") && t.ends_with(", 64"))
                            || (l.contains("shl i32") && t.ends_with(", 6"))
                    }),
                    "{name}: expected stride-64 scaling (`mul i32 ..., 64` or `shl i32 ..., 6`) in DXIL:\n{ir}"
                );
            }
        }
    }

    /// A primitive export's corners are 9-bit indices: the edge flag above
    /// each (bits 9, 19, 29) is no part of it. Masking ten bits made a
    /// flagged corner index 512 or more, past any mesh program's vertices
    /// (the draw test below shows the triangle). Flagged, unflagged and
    /// culled exports translate, and dxil.dll, where there is one, takes
    /// each module.
    #[test]
    fn primitive_export_indices_drop_the_edge_flags() {
        #[cfg(windows)]
        let mut validator = super::validator::Validator::load(
            super::validator::Validator::default_path().as_deref(),
        )
        .ok();
        for prim in [
            TRIANGLE,
            TRIANGLE | EDGE_FLAGS,
            TRIANGLE | EDGE_FLAGS | CULL,
        ] {
            let ms = triangle_mesh(prim).unwrap_or_else(|e| panic!("{prim:#x}: {e}"));
            #[cfg(windows)]
            if let Some(v) = validator.as_mut() {
                v.validate(&mut ms.dxil.clone())
                    .unwrap_or_else(|e| panic!("{prim:#x}: {e}"));
            }
        }
    }

    /// A triangle mesh program on the host GPU and on WARP (where they have
    /// mesh shaders): triangle (0, 1, 2) covers the target with its corners'
    /// edge flags set as without them; with the culling bit, nothing is lit.
    #[test]
    #[cfg(windows)]
    fn edge_flagged_triangles_draw_as_unflagged_ones() {
        use super::host::{Draw, Host, Root};
        use windows::Win32::Graphics::Direct3D12::{
            D3D12_FEATURE_D3D12_OPTIONS7, D3D12_FEATURE_DATA_D3D12_OPTIONS7,
            D3D12_MESH_SHADER_TIER_NOT_SUPPORTED, D3D12_SHADER_VISIBILITY_MESH,
        };
        let _one = super::valu_tests::ONE_AT_A_TIME
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let ps = constant_color();
        let mut ran = 0;
        for (label, warp) in [("hardware", false), ("warp", true)] {
            let Ok(host) = Host::new(warp) else {
                eprintln!("no SM 6.6 {label} device; skipped");
                continue;
            };
            let mut options = D3D12_FEATURE_DATA_D3D12_OPTIONS7::default();
            // SAFETY: the query writes the structure of the given size.
            let queried = unsafe {
                host.device.CheckFeatureSupport(
                    D3D12_FEATURE_D3D12_OPTIONS7,
                    (&raw mut options).cast(),
                    size_of_val(&options) as u32,
                )
            };
            if queried.is_err() || options.MeshShaderTier == D3D12_MESH_SHADER_TIER_NOT_SUPPORTED {
                eprintln!("no mesh shaders on the {label} device; skipped");
                continue;
            }
            for (prim, culled) in [
                (TRIANGLE, false),
                (TRIANGLE | EDGE_FLAGS, false),
                (TRIANGLE | EDGE_FLAGS | CULL, true),
            ] {
                let ms = triangle_mesh(prim).unwrap();
                let root = host
                    .root_signature_for(&[(&ms, D3D12_SHADER_VISIBILITY_MESH)])
                    .unwrap();
                let pso = host
                    .mesh_pipeline_with(&root, &ms.dxil, &ps)
                    .unwrap_or_else(|e| panic!("{label}: mesh pipeline: {e}"));
                let texels = host
                    .draw(
                        &root,
                        &pso,
                        &Draw {
                            roots: vec![(0, Root::Constants(vec![0]))],
                            textures: &[],
                            samplers: &[],
                            vertices: &[],
                            stride: 0,
                            size: (16, 16),
                            mesh_groups: 1,
                        },
                    )
                    .unwrap_or_else(|e| panic!("{label}: draw: {e}"));
                let lit = texels.iter().filter(|t| t[3] != 0.0).count();
                if culled {
                    assert_eq!(lit, 0, "{label}, {prim:#x}: a culled triangle lit texels");
                    continue;
                }
                assert!(
                    texels.iter().all(|t| *t == [1.0, 0.5, 0.25, 1.0]),
                    "{label}, {prim:#x}: {lit} of 256 texels lit"
                );
            }
            eprintln!("{label}: edge-flagged triangles drew");
            ran += 1;
        }
        if ran == 0 {
            eprintln!("no device with mesh shaders; skipped");
        }
    }

    /// A pixel shader interpolating at sample positions (PERSP_SAMPLE
    /// barycentrics, `SPI_PS_INPUT_ADDR` bit 0) runs at sample frequency:
    /// DXC's PSV0 says so in PSInfo.SampleFrequency (runtime info byte 1)
    /// whenever an input is interpolated per sample.
    #[test]
    fn sample_interpolated_inputs_set_psv_sample_frequency() {
        let words = [
            0xC808_0000u32, // v_interp_p1_f32 v2, v0, attr0.x
            0xC809_0001,    // v_interp_p2_f32 v2, v1, attr0.x
            0xF800_180F,
            0x0202_0202, // exp mrt0, v2, v2, v2, v2 done vm
            0xBF81_0000,
        ];
        let psv_of = |input_addr: u32| {
            let native = super::NativeProgram {
                stage: super::HwStage::Ps,
                wave64: false,
                vgprs: 4,
                layout: vec![],
                used: vec![],
                io: crate::native::StageIo::Ps {
                    inputs: vec![crate::native::PsInput {
                        usage: crate::native::Usage::Generic,
                        row: 0,
                        mask: 0b1111,
                        attr: 0,
                        flat: false,
                        fp16: false,
                        pack2: false,
                        row2: 0,
                    }],
                    input_addr,
                    db_shader_control: 0,
                    patches: vec![],
                },
                code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
            };
            let el = |name: &str, kind, usage| SigElement {
                name: name.into(),
                index: 0,
                kind,
                comp: 9,
                interp: 0,
                row: Some(0),
                col: 0,
                cols: 4,
                usage,
                half: false,
            };
            let isg1 = super::container::signature(&[el("TEXCOORD", 0, 0)], true);
            let osg1 = super::container::signature(&[el("SV_Target", 16, 15)], false);
            let bytes =
                crate::dxbc::build(&[(super::FourCC::ISG1, &isg1), (super::FourCC::OSG1, &osg1)]);
            let c = super::Container::parse(&bytes).unwrap();
            let p = crate::ir::build(&native.patched_code(), native.wave64, native.vgprs).unwrap();
            let st = crate::structure::structure(&p).unwrap();
            let res =
                crate::resource::track(&p, &native.layout, native.stage, Some(&st)).unwrap();
            let io = crate::io::raise(&p, &native).unwrap();
            let out = super::emit(&c, &native, &p, &st, &io, &res).unwrap();
            // dxil.dll, where there is one, checks PSV0 against the module.
            #[cfg(windows)]
            if let Ok(mut v) = super::validator::Validator::load(
                super::validator::Validator::default_path().as_deref(),
            ) {
                v.validate(&mut out.dxil.clone()).unwrap();
            }
            let host = super::Container::parse(&out.dxil).unwrap();
            host.part(super::FourCC::PSV0).unwrap().data.to_vec()
        };
        // Runtime info starts after its size; PSInfo is {DepthOutput, SampleFrequency}.
        let center = psv_of(1 << 1);
        assert_eq!(center[4 + 1], 0, "center interpolation is per pixel");
        let sample = psv_of(1 << 0);
        assert_eq!(sample[4 + 1], 1, "PSInfo.SampleFrequency");
    }

    /// A pixel shader reading channel z of an input whose element starts at
    /// w. Looking the channel up subtracted the element's first channel
    /// before checking the channel lies in it, so in a build with overflow
    /// checks (tests, debug) any read below an element that starts at z or
    /// w panicked, whichever row it was in (found by random-input testing).
    #[test]
    fn reading_a_channel_below_an_input_element_does_not_underflow() {
        // v_interp_mov_f32 v3, p0, attr0.z; s_endpgm
        let words = [0xC80E_0202u32, 0xBF81_0000];
        let native = super::NativeProgram {
            stage: super::HwStage::Ps,
            wave64: false,
            vgprs: 4,
            layout: vec![],
            used: vec![],
            io: crate::native::StageIo::Ps {
                inputs: vec![crate::native::PsInput {
                    usage: crate::native::Usage::Generic,
                    row: 0,
                    mask: 0b1000,
                    attr: 0,
                    flat: false,
                    fp16: false,
                    pack2: false,
                    row2: 0,
                }],
                input_addr: 0,
                db_shader_control: 0,
                patches: vec![],
            },
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        };
        let w_only = SigElement {
            name: "TEXCOORD".into(),
            index: 0,
            kind: 0,
            comp: 9,
            interp: 0,
            row: Some(0),
            col: 3,
            cols: 1,
            usage: 0,
            half: false,
        };
        let isg1 = super::container::signature(&[w_only], true);
        let bytes = crate::dxbc::build(&[(super::FourCC::ISG1, &isg1)]);
        let c = super::Container::parse(&bytes).unwrap();
        let p = crate::ir::build(&native.patched_code(), native.wave64, native.vgprs).unwrap();
        let st = crate::structure::structure(&p).unwrap();
        let res = crate::resource::track(&p, &native.layout, native.stage, Some(&st)).unwrap();
        let io = crate::io::raise(&p, &native).unwrap();
        // Translated or refused with a reason; it must not panic.
        let _ = super::emit(&c, &native, &p, &st, &io, &res);
    }

    /// `s_buffer_load_dwordx4`, `x8` and `x16` from a raw SRV read the dwords
    /// the console's range-checked load reads, a call a dword or
    /// (`VICTORY_SHADER_OPT` with 64) a call for every four: also where a
    /// call's four dwords lie across the view's end (the dwords out of it
    /// are 0, the others are read). On the software adapter only: run the
    /// test once plain and once with `VICTORY_SHADER_OPT=127`.
    #[test]
    #[cfg(windows)]
    fn scalar_buffer_loads_read_the_same_dwords_one_call_or_four() {
        // (first register, dwords) of the three loads, in order.
        const LOADS: [(u32, u32); 3] = [(16, 8), (24, 4), (32, 16)];
        let mut words: Vec<u32> = vec![
            0xBE85_0380, // s_mov_b32 s5, 0
            0xF408_0202,
            0xFA00_0000, // s_load_dwordx4 s[8:11], s[4:5], 0x0 (the SRV)
            0xF408_0302,
            0xFA00_0020, // s_load_dwordx4 s[12:15], s[4:5], 0x20 (the UAV)
            0xF42C_0404,
            0x0000_0000, // s_buffer_load_dwordx8 s[16:23], s[8:11], s0
            0xF428_0604,
            0xFA00_0008, // s_buffer_load_dwordx4 s[24:27], s[8:11], 0x8
            0xF430_0804,
            0x0200_0004, // s_buffer_load_dwordx16 s[32:47], s[8:11], s1, 0x4
        ];
        let mut out_dword = 0u32;
        for (first, n) in LOADS {
            for k in 0..n {
                // v_mov_b32 v1, s<first + k>
                words.push(0x7E00_0000 | 1 << 17 | 0x001 << 9 | (first + k));
                // buffer_store_dword v1, s[12:15], offset 4 * out_dword
                words.push(0x38 << 26 | 0x1C << 18 | (4 * out_dword));
                words.push(0x80 << 24 | (12 >> 2) << 16 | 1 << 8);
                out_dword += 1;
            }
        }
        words.push(0xBF81_0000); // s_endpgm
        let table = |kind, at| crate::UsedResource {
            kind,
            root: crate::RootType::Table,
            table_offset_dwords: at,
            lower_bound: 0,
            stride: 4,
            dwords: 4,
            user_data: 4,
            slot: 1,
        };
        let native = super::NativeProgram {
            stage: super::HwStage::Cs,
            wave64: false,
            vgprs: 4,
            layout: vec![
                crate::RootParam {
                    root: crate::RootType::Constants,
                    table_offset_dwords: 0,
                    sgprs: 4,
                    base_register: 0,
                    user_data: 0,
                    slot: 0,
                },
                crate::RootParam {
                    root: crate::RootType::Table,
                    table_offset_dwords: 0,
                    sgprs: 1,
                    base_register: 0,
                    user_data: 4,
                    slot: 1,
                },
            ],
            used: vec![table(crate::ResourceType::Srv, 0), table(crate::ResourceType::Uav, 8)],
            io: crate::native::StageIo::Cs(crate::native::ComputeIo {
                rsrc2: 5 << 1,
                threads: [1, 1, 1],
            }),
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        };
        let p = crate::ir::build(&native.code, native.wave64, native.vgprs).unwrap();
        let res = crate::resource::track(&p, &native.layout, native.stage, None).unwrap();
        let io = crate::io::raise(&p, &native).unwrap();
        let st = crate::structure::structure(&p).unwrap();
        let l = super::lower::lower(&super::lower::Parts {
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
        .unwrap();
        // The calls that read the SRV: 28 a dword, 7 with four a call.
        let wide = shader_opt() & super::bitcode::opt::WIDE != 0;
        let mut dxil = l.dxil;
        if let Ok(mut v) = super::validator::Validator::load(
            super::validator::Validator::default_path().as_deref(),
        ) {
            v.validate(&mut dxil).unwrap();
        }
        let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(host) = super::host::Host::new(true) else {
            eprintln!("no software adapter; the dispatch is skipped");
            return;
        };
        let cs = super::HostShader {
            ray_queries: Default::default(),
            stage: super::HwStage::Cs,
            dxil,
            user_data: l.user_data,
            samplers: Vec::new(),
            static_samplers: Vec::new(),
            root_cbvs: l.root_cbvs,
            root_srvs: l.root_srvs,
            root_uavs: l.root_uavs,
            root_indexed_views: Vec::new(),
        };
        let (root, pso) = host.compute_pipeline(&cs).unwrap();
        // Twelve dwords: the loads below run across the view's end.
        let data: Vec<u32> = (0..12u32).map(|i| 0x1111_1111u32.wrapping_mul(i + 1) ^ 0x8000_0000).collect();
        let dword = |byte: u64| -> u32 {
            if byte.is_multiple_of(4) && byte + 4 <= 4 * data.len() as u64 { data[(byte / 4) as usize] } else { 0 }
        };
        for (s0, s1) in [(0u32, 0u32), (16, 0), (24, 4), (40, 28), (48, 44), (8, 12)] {
            let out = host
                .dispatch(
                    &root,
                    &pso,
                    &super::host::Dispatch {
                        roots: vec![(0, super::host::Root::Constants(vec![s0, s1, 0, 0, 0]))],
                        views: &[
                            super::host::View::Buffer {
                                data: &data,
                                stride: super::host::Stride::Raw,
                            },
                            super::host::View::RawUav(32),
                        ],
                        samplers: &[],
                        groups: [1, 1, 1],
                    },
                )
                .unwrap();
            let starts = [u64::from(s0), 8, u64::from(s1) + 4];
            let mut want = Vec::new();
            for (&(_, n), start) in LOADS.iter().zip(starts) {
                want.extend((0..u64::from(n)).map(|k| dword(start + 4 * k)));
            }
            eprintln!("offsets {s0} and {s1}, four dwords a call: {wide}: {:x?}", &out[0][..28]);
            assert_eq!(out[0][..28], want[..], "offsets {s0} and {s1}, four dwords a call: {wide}");
        }
    }

    // Exercise the fixup with independent q/den/num, not only a complete
    // division sequence: the important q=NaN corner cannot be assumed away.
    fn div_fixup_corner_fixture() -> super::lower::Lowered {
        let words: &[u32] = &[
            0xBE85_0380,
            0xF408_0202, 0xFA00_0000,
            0xF408_0302, 0xFA00_0020,
            0x340E_0084, // v7 = 16 * lane
            0xE038_1000, 0x8002_0107, // load v1..v4 (q, denominator, numerator, pad)
            0xD55F_0001, 0x040E_0501, // fixup v1, v1, v2, v3
            0x340E_0082,
            0xE070_1000, 0x8003_0107,
            0xBF81_0000,
        ];
        let native = super::NativeProgram {
            stage: super::HwStage::Cs,
            wave64: false,
            vgprs: 9,
            layout: vec![
                crate::RootParam {
                    root: crate::RootType::Constants,
                    table_offset_dwords: 0,
                    sgprs: 4,
                    base_register: 0,
                    user_data: 0,
                    slot: 0,
                },
                crate::RootParam {
                    root: crate::RootType::Table,
                    table_offset_dwords: 0,
                    sgprs: 1,
                    base_register: 0,
                    user_data: 4,
                    slot: 1,
                },
            ],
            used: vec![
                crate::UsedResource {
                    kind: crate::ResourceType::Srv,
                    root: crate::RootType::Table,
                    table_offset_dwords: 0,
                    lower_bound: 0,
                    stride: 4,
                    dwords: 4,
                    user_data: 4,
                    slot: 1,
                },
                crate::UsedResource {
                    kind: crate::ResourceType::Uav,
                    root: crate::RootType::Table,
                    table_offset_dwords: 8,
                    lower_bound: 0,
                    stride: 4,
                    dwords: 4,
                    user_data: 4,
                    slot: 1,
                },
            ],
            io: crate::native::StageIo::Cs(crate::native::ComputeIo {
                rsrc2: 5 << 1,
                threads: [12, 1, 1],
            }),
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        };
        let p = crate::ir::build(&native.code, native.wave64, native.vgprs).unwrap();
        let res = crate::resource::track(&p, &native.layout, native.stage, None).unwrap();
        let io = crate::io::raise(&p, &native).unwrap();
        let st = crate::structure::structure(&p).unwrap();
        super::lower::lower(&super::lower::Parts {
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
        .unwrap()
    }

    #[test]
    fn div_fixup_corner_program_lowers_without_gpu() {
        let l = div_fixup_corner_fixture();
        assert!(!l.dxil.is_empty());
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires an explicitly available D3D12 adapter"]
    fn div_fixup_corner_program_executes_on_gpu() {
        let l = div_fixup_corner_fixture();
        let dxil = l.dxil;
        let host = super::host::Host::new(false).expect("D3D12 adapter required for this test");
        let cs = super::HostShader {
            ray_queries: Default::default(),
            stage: super::HwStage::Cs,
            dxil,
            user_data: l.user_data,
            samplers: Vec::new(),
            static_samplers: Vec::new(),
            root_cbvs: l.root_cbvs,
            root_srvs: l.root_srvs,
            root_uavs: l.root_uavs,
            root_indexed_views: Vec::new(),
        };
        let (root, pso) = host.compute_pipeline(&cs).unwrap();
        let cases: [(u32, u32, u32, u32); 12] = [
            (0x7fc00000, 0x3f800000, 0x00000000, 0x00000000),
            (0x7fc00000, 0xbf800000, 0x00000000, 0x80000000),
            (0x7fc00000, 0xbf800000, 0x80000000, 0x00000000),
            (0x7fc00000, 0x7f800000, 0x3f800000, 0x00000000),
            (0x7fc00000, 0xff800000, 0x40400000, 0x80000000),
            (0x7fc00000, 0x00000000, 0x3f800000, 0x7f800000),
            (0x7fc00000, 0x3f800000, 0x7f800000, 0x7f800000),
            (0x7fc00000, 0x3f800000, 0x3f800000, 0x7f800000),
            (0x7fc00000, 0x00000000, 0x00000000, 0xffc00000),
            (0x7fc00000, 0x7f800000, 0x7f800000, 0xffc00000),
            (0x40000000, 0x3f800000, 0x7fa00000, 0x7fe00000),
            (0x40000000, 0xffa00000, 0x3f800000, 0xffe00000),
        ];
        let inputs: Vec<u32> = cases.iter().flat_map(|&(q, d, n, _)| [q, d, n, 0]).collect();
        let out = host.dispatch(&root, &pso, &super::host::Dispatch {
            roots: vec![(0, super::host::Root::Constants(vec![0, 0, 0, 0, 0]))],
            views: &[
                super::host::View::Buffer { data: &inputs, stride: super::host::Stride::Raw },
                super::host::View::RawUav(64),
            ],
            samplers: &[], groups: [1, 1, 1],
        }).unwrap();
        for (i, case) in cases.iter().enumerate() {
            assert_eq!(out[0][i], case.3, "q={:#010x} den={:#010x} num={:#010x}", case.0, case.1, case.2);
        }
    }

    /// Renderer port 5 (`VICTORY_PORT_CBV=1`): a table's constant buffer is
    /// read as raw bytes through the raw twin of its slot, at a constant and
    /// at a computed offset, and gives the dwords the constant buffer read
    /// gives without the switch; the slot itself (a constant buffer view, of
    /// other bytes here) is not read.
    #[test]
    #[cfg(windows)]
    fn table_constant_buffers_read_as_raw_bytes_through_their_twins() {
        let mut words: Vec<u32> = vec![
            0xBE85_0380, // s_mov_b32 s5, 0
            0xF408_0202,
            0xFA00_0000, // s_load_dwordx4 s[8:11], s[4:5], 0x0 (the constant buffer)
            0xF408_0302,
            0xFA00_0020, // s_load_dwordx4 s[12:15], s[4:5], 0x20 (the UAV)
            0xF428_0404,
            0xFA00_0010, // s_buffer_load_dwordx4 s[16:19], s[8:11], 0x10
            0xF420_0504,
            0x0000_0000, // s_buffer_load_dword s20, s[8:11], s0
        ];
        for (out, s) in (16..21u32).enumerate() {
            // v_mov_b32 v1, s<s>; buffer_store_dword v1, s[12:15], offset 4 * out
            words.push(0x7E00_0000 | 1 << 17 | 0x001 << 9 | s);
            words.push(0x38 << 26 | 0x1C << 18 | (4 * out as u32));
            words.push(0x80 << 24 | (12 >> 2) << 16 | 1 << 8);
        }
        words.push(0xBF81_0000); // s_endpgm
        let table = |kind, at| crate::UsedResource {
            kind,
            root: crate::RootType::Table,
            table_offset_dwords: at,
            lower_bound: 0,
            stride: 4,
            dwords: 4,
            user_data: 4,
            slot: 1,
        };
        let native = super::NativeProgram {
            stage: super::HwStage::Cs,
            wave64: false,
            vgprs: 4,
            layout: vec![
                crate::RootParam {
                    root: crate::RootType::Constants,
                    table_offset_dwords: 0,
                    sgprs: 4,
                    base_register: 0,
                    user_data: 0,
                    slot: 0,
                },
                crate::RootParam {
                    root: crate::RootType::Table,
                    table_offset_dwords: 0,
                    sgprs: 1,
                    base_register: 0,
                    user_data: 4,
                    slot: 1,
                },
            ],
            used: vec![table(crate::ResourceType::Cbv, 0), table(crate::ResourceType::Uav, 8)],
            io: crate::native::StageIo::Cs(crate::native::ComputeIo {
                rsrc2: 5 << 1,
                threads: [1, 1, 1],
            }),
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        };
        // The twins start at slot 2: the constant buffer's (slot 0) is 2, the UAV's (1) 3.
        const TWINS: u32 = 2;
        let lowered = |raw: bool| {
            super::shader::CONSTANTS_RAW_HERE.set(Some(raw));
            super::shader::RAW_VIEWS_HERE.set(Some(if raw { TWINS } else { 0 }));
            let p = crate::ir::build(&native.code, native.wave64, native.vgprs).unwrap();
            let res = crate::resource::track(&p, &native.layout, native.stage, None).unwrap();
            let io = crate::io::raise(&p, &native).unwrap();
            let st = crate::structure::structure(&p).unwrap();
            let l = super::lower::lower(&super::lower::Parts {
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
            .unwrap();
            super::shader::CONSTANTS_RAW_HERE.set(None);
            super::shader::RAW_VIEWS_HERE.set(None);
            l
        };
        let (before, after) = (lowered(false), lowered(true));
        assert_ne!(before.dxil, after.dxil, "the switch changes the translation");
        let data: Vec<u32> = (0..16u32).map(|i| 0x0101_0101u32.wrapping_mul(i + 3) ^ 0x4000_0000).collect();
        let other: Vec<u32> = vec![0xdead_beef; 64];
        let s0 = 8u32;
        let want: Vec<u32> = vec![data[4], data[5], data[6], data[7], data[(s0 / 4) as usize]];
        let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        for (raw, l) in [(false, before), (true, after)] {
            let mut dxil = l.dxil;
            if let Ok(mut v) = super::validator::Validator::load(
                super::validator::Validator::default_path().as_deref(),
            ) {
                v.validate(&mut dxil).unwrap();
            }
            let Ok(host) = super::host::Host::new(true) else {
                eprintln!("no software adapter; the dispatch is skipped");
                return;
            };
            let cs = super::HostShader {
                ray_queries: Default::default(),
                stage: super::HwStage::Cs,
                dxil,
                user_data: l.user_data,
                samplers: Vec::new(),
                static_samplers: Vec::new(),
                root_cbvs: l.root_cbvs,
                root_srvs: l.root_srvs,
                root_uavs: l.root_uavs,
                root_indexed_views: Vec::new(),
            };
            let (root, pso) = host.compute_pipeline(&cs).unwrap();
            let views: Vec<super::host::View> = if raw {
                vec![
                    super::host::View::Cbv(&other),
                    super::host::View::RawUav(8),
                    super::host::View::Buffer {
                        data: &data,
                        stride: super::host::Stride::Raw,
                    },
                    super::host::View::RawUav(8),
                ]
            } else {
                vec![super::host::View::Cbv(&data), super::host::View::RawUav(8)]
            };
            let out = host
                .dispatch(
                    &root,
                    &pso,
                    &super::host::Dispatch {
                        roots: vec![(0, super::host::Root::Constants(vec![s0, 0, 0, 0, 0]))],
                        views: &views,
                        samplers: &[],
                        groups: [1, 1, 1],
                    },
                )
                .unwrap();
            // The UAV is written where the program reads it: its twin with the switch.
            let got = out.iter().find(|o| o[..5].iter().any(|&w| w != 0)).map(|o| o[..5].to_vec());
            assert_eq!(got.as_deref(), Some(&want[..]), "switch {raw}: {out:x?}");
        }
    }

    /// Renderer port 5 (`VICTORY_PORT_CBV=1`): a root constant buffer becomes a
    /// root SRV read as raw bytes (`root_srvs` instead of `root_cbvs`), and
    /// gives the same dwords when dispatched as a root SRV on WARP.
    #[test]
    #[cfg(windows)]
    fn root_constant_buffers_become_root_srvs_when_constants_raw_is_on() {
        let mut words: Vec<u32> = vec![
            0xBE84_0300, // s_mov_b32 s4, s0
            0xBE85_0301, // s_mov_b32 s5, s1
            0xBE86_03C1, // s_mov_b32 s6, -1
            0xBE87_03FF,
            0x1101_4FAC, // s_mov_b32 s7, 0x11014fac
            0xF428_0402,
            0xFA00_0010, // s_buffer_load_dwordx4 s[16:19], s[4:7], 0x10
            0xBE88_0302, // s_mov_b32 s8, s2
            0xBE89_0380, // s_mov_b32 s9, 0
            0xF408_0304,
            0xFA00_0000, // s_load_dwordx4 s[12:15], s[8:9], 0x0 (the UAV)
        ];
        for (out, s) in (16..20u32).enumerate() {
            words.push(0x7E00_0000 | 1 << 17 | 0x001 << 9 | s);
            words.push(0x38 << 26 | 0x1C << 18 | (4 * out as u32));
            words.push(0x80 << 24 | (12 >> 2) << 16 | 1 << 8);
        }
        words.push(0xBF81_0000); // s_endpgm
        let native = super::NativeProgram {
            stage: super::HwStage::Cs,
            wave64: false,
            vgprs: 4,
            layout: vec![
                crate::RootParam {
                    root: crate::RootType::Descriptor,
                    table_offset_dwords: 0,
                    sgprs: 2,
                    base_register: 0,
                    user_data: 0,
                    slot: 0,
                },
                crate::RootParam {
                    root: crate::RootType::Table,
                    table_offset_dwords: 0,
                    sgprs: 1,
                    base_register: 0,
                    user_data: 2,
                    slot: 1,
                },
            ],
            used: vec![
                crate::UsedResource {
                    kind: crate::ResourceType::Cbv,
                    root: crate::RootType::Descriptor,
                    table_offset_dwords: 0,
                    lower_bound: 0,
                    stride: 0,
                    dwords: 2,
                    user_data: 0,
                    slot: 0,
                },
                crate::UsedResource {
                    kind: crate::ResourceType::Uav,
                    root: crate::RootType::Table,
                    table_offset_dwords: 0,
                    lower_bound: 0,
                    stride: 4,
                    dwords: 4,
                    user_data: 2,
                    slot: 1,
                },
            ],
            io: crate::native::StageIo::Cs(crate::native::ComputeIo {
                rsrc2: 3 << 1,
                threads: [1, 1, 1],
            }),
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        };
        let lowered = |raw: bool| {
            super::shader::CONSTANTS_RAW_HERE.set(Some(raw));
            let p = crate::ir::build(&native.code, native.wave64, native.vgprs).unwrap();
            let res = crate::resource::track(&p, &native.layout, native.stage, None).unwrap();
            let io = crate::io::raise(&p, &native).unwrap();
            let st = crate::structure::structure(&p).unwrap();
            let l = super::lower::lower(&super::lower::Parts {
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
            .unwrap();
            super::shader::CONSTANTS_RAW_HERE.set(None);
            l
        };
        let (before, after) = (lowered(false), lowered(true));
        assert_eq!(before.root_cbvs, vec![0]);
        assert!(before.root_srvs.is_empty());
        assert!(after.root_cbvs.is_empty());
        assert_eq!(after.root_srvs, vec![0]);

        let data: Vec<u32> = (0..16u32).map(|i| 0x0202_0202u32.wrapping_mul(i + 5) ^ 0x3000_0000).collect();
        let want: Vec<u32> = data[4..8].to_vec();
        let _one = super::valu_tests::ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        for (raw, l) in [(false, before), (true, after)] {
            let mut dxil = l.dxil;
            if let Ok(mut v) = super::validator::Validator::load(
                super::validator::Validator::default_path().as_deref(),
            ) {
                v.validate(&mut dxil).unwrap();
            }
            let Ok(host) = super::host::Host::new(true) else {
                eprintln!("no software adapter; the dispatch is skipped");
                return;
            };
            let cs = super::HostShader {
                ray_queries: Default::default(),
                stage: super::HwStage::Cs,
                dxil,
                user_data: l.user_data,
                samplers: Vec::new(),
                static_samplers: Vec::new(),
                root_cbvs: l.root_cbvs,
                root_srvs: l.root_srvs,
                root_uavs: l.root_uavs,
                root_indexed_views: Vec::new(),
            };
            let (root, pso) = host.compute_pipeline(&cs).unwrap();
            let out = host
                .dispatch(
                    &root,
                    &pso,
                    &super::host::Dispatch {
                        roots: vec![(
                            1,
                            super::host::Root::View {
                                srv: raw,
                                data: data.clone(),
                            },
                        )],
                        views: &[super::host::View::RawUav(4)],
                        samplers: &[],
                        groups: [1, 1, 1],
                    },
                )
                .unwrap();
            assert_eq!(out[0][..4], want[..], "switch {raw}: {out:x?}");
        }
    }

    #[test]
    fn valu_div_f32_sequence_executes_on_gpu() {
        let words: &[u32] = &[
            0xBE85_0380, // s_mov_b32 s5, 0
            0xF408_0202,
            0xFA00_0000, // s_load_dwordx4 s[8:11], s[4:5], 0x0
            0xF408_0302,
            0xFA00_0020, // s_load_dwordx4 s[12:15], s[4:5], 0x20
            0x340E_0083, // v_lshlrev_b32 v7, 3, v0
            0xE034_1000,
            0x8002_0107, // buffer_load_dwordx2 v[1:2], v7, s[8:11], 0 offen
            0xD56D_6A03,
            0x0406_0502, // v_div_scale_f32 v3, vcc_lo, v2, v2, v1
            0xD56D_1008,
            0x0406_0501, // v_div_scale_f32 v8, s16, v1, v2, v1
            0x7E08_5503, // v_rcp_f32 v4, v3
            0xD54B_0005,
            0x23CA_0903, // v_fma_f32 v5, -v3, v4, 1.0
            0xD54B_0004,
            0x0412_0905, // v_fma_f32 v4, v5, v4, v4
            0x100A_0908, // v_mul_f32 v5, v8, v4
            0xD54B_0006,
            0x2422_0B03, // v_fma_f32 v6, -v3, v5, v8
            0xD56F_0004,
            0x0416_0906, // v_div_fmas_f32 v4, v6, v4, v5
            0xD55F_0001,
            0x0406_0504, // v_div_fixup_f32 v1, v4, v2, v1
            0x340E_0082, // v_lshlrev_b32 v7, 2, v0
            0xE070_1000,
            0x8003_0107, // buffer_store_dword v1, v7, s[12:15], 0 offen
            0xBF81_0000, // s_endpgm
        ];
        let native = super::NativeProgram {
            stage: super::HwStage::Cs,
            wave64: false,
            vgprs: 9,
            layout: vec![
                crate::RootParam {
                    root: crate::RootType::Constants,
                    table_offset_dwords: 0,
                    sgprs: 4,
                    base_register: 0,
                    user_data: 0,
                    slot: 0,
                },
                crate::RootParam {
                    root: crate::RootType::Table,
                    table_offset_dwords: 0,
                    sgprs: 1,
                    base_register: 0,
                    user_data: 4,
                    slot: 1,
                },
            ],
            used: vec![
                crate::UsedResource {
                    kind: crate::ResourceType::Srv,
                    root: crate::RootType::Table,
                    table_offset_dwords: 0,
                    lower_bound: 0,
                    stride: 4,
                    dwords: 4,
                    user_data: 4,
                    slot: 1,
                },
                crate::UsedResource {
                    kind: crate::ResourceType::Uav,
                    root: crate::RootType::Table,
                    table_offset_dwords: 8,
                    lower_bound: 0,
                    stride: 4,
                    dwords: 4,
                    user_data: 4,
                    slot: 1,
                },
            ],
            io: crate::native::StageIo::Cs(crate::native::ComputeIo {
                rsrc2: 5 << 1,
                threads: [7, 1, 1],
            }),
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        };
        let p = crate::ir::build(&native.code, native.wave64, native.vgprs).unwrap();
        let res = crate::resource::track(&p, &native.layout, native.stage, None).unwrap();
        let io = crate::io::raise(&p, &native).unwrap();
        let st = crate::structure::structure(&p).unwrap();
        let l = super::lower::lower(&super::lower::Parts {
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
        .unwrap();
        let mut dxil = l.dxil;
        #[cfg(windows)]
        if let Ok(mut v) = super::validator::Validator::load(
            super::validator::Validator::default_path().as_deref(),
        ) {
            v.validate(&mut dxil).unwrap();
        }
        #[cfg(windows)]
        if let Ok(host) = super::host::Host::new(false) {
            let cs = super::HostShader {
                ray_queries: Default::default(),
                stage: super::HwStage::Cs,
                dxil,
                user_data: l.user_data,
                samplers: Vec::new(),
                static_samplers: Vec::new(),
                root_cbvs: l.root_cbvs,
                root_srvs: l.root_srvs,
                root_uavs: l.root_uavs,
                root_indexed_views: Vec::new(),
            };
            let (root, pso) = host.compute_pipeline(&cs).unwrap();
            let inputs: Vec<u32> = [
                7.0f32, 3.0, -1.0, 1e-40, 1.0, 1e35, 1e-35, 1e-36, 0.0, 0.0, -1.0, 0.0, -1e35, 1e35,
            ]
            .into_iter()
            .map(f32::to_bits)
            .collect();
            let out = host
                .dispatch(
                    &root,
                    &pso,
                    &super::host::Dispatch {
                        roots: vec![(0, super::host::Root::Constants(vec![0, 0, 0, 0, 0]))],
                        views: &[
                            super::host::View::Buffer {
                                data: &inputs,
                                stride: super::host::Stride::Raw,
                            },
                            super::host::View::RawUav(64),
                        ],
                        samplers: &[],
                        groups: [1, 1, 1],
                    },
                )
                .unwrap();
            let got: Vec<f32> = out[0][..7].iter().copied().map(f32::from_bits).collect();
            assert!((got[0] - (7.0f32 / 3.0)).abs() < 1e-6, "got {:?}", got);
            assert_eq!(out[0][1], (-1.0f32 / 1e-40).to_bits());
            assert!(
                (got[2] - 1e-35).abs() <= 1e-40,
                "lane 2 got {:?} ({:#x})",
                got[2],
                out[0][2]
            );
            assert!(
                (got[3] - 10.0).abs() < 1e-5,
                "lane 3 got {:?} ({:#x})",
                got[3],
                out[0][3]
            );
            assert_eq!(out[0][4], 0xFFC0_0000);
            assert_eq!(out[0][5], (-1.0f32 / 0.0).to_bits());
            assert!(
                (got[6] - (-1.0)).abs() < 1e-6,
                "lane 6 got {:?} ({:#x})",
                got[6],
                out[0][6]
            );
        }
    }

    /// A program's constant table starts after its instructions, unless a
    /// load at a fixed offset reads below that.
    #[test]
    fn the_code_table_starts_after_the_instructions() {
        use super::lower::code_table_start;
        use crate::{ir, resource};
        // s_nop 0, s_endpgm, then 1,000 dwords of constants.
        let mut words = vec![0xBF80_0000, 0xBF81_0000];
        words.extend(0..1000u32);
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let p = ir::build(&code, false, 256).unwrap();
        let at = |offset: u32, dynamic: bool| resource::Address {
            param: resource::CODE,
            offset,
            dynamic: dynamic.then_some(ir::Value(0)),
            dynamic2: None,
        };
        let (computed, fixed_after, fixed_inside) = (at(0, true), at(12, false), at(4, false));
        // A load at a computed offset from the code's start: the table is
        // the constants only, not the whole program.
        assert_eq!(code_table_start(&p, &[&computed], 0), 8);
        assert_eq!(code_table_start(&p, &[&computed, &fixed_after], 0), 8);
        // A load at a fixed offset inside the instructions keeps the start.
        assert_eq!(code_table_start(&p, &[&computed, &fixed_inside], 0), 0);
        // Loads past the instructions only: from the lowest of them.
        assert_eq!(code_table_start(&p, &[&fixed_after], 12), 12);
    }
}

#[cfg(test)]
mod atomic_tests {
    use super::*;
    use crate::native::{ComputeIo, RootParam, StageIo};

    #[test]
    fn heap_texture_atomic_widths() {
        // A synthetic compute shader loads a 2D UAV from a root table,
        // compares or adds at (0, 0), then uses the returned register(s).
        for (opcode, mask, wide) in [
            (16u32, 3, false),
            (16, 15, true),
            (17, 1, false),
            (17, 3, true),
        ] {
            let words = [
                0xBE81_0380, // s_mov_b32 s1, 0 (table address high)
                0xF40C_0200,
                0xFA00_0000, // s_load_dwordx8 s[8:15], s[0:1], 0
                0x7E00_0280,
                0x7E02_0280, // v0, v1 = coordinates
                0x7E04_0281,
                0x7E06_0282,
                0x7E08_0283,
                0x7E0A_0284, // v2..v5 = 1..4
                0xF000_2008 | opcode << 18 | mask << 8,
                0x0002_0200,
                // Use the old value in a second atomic at the same location.
                0xF044_0008 | (if wide { 3 } else { 1 }) << 8,
                0x0002_0200,
                0xBF81_0000,
            ];
            let native = NativeProgram {
                stage: HwStage::Cs,
                wave64: false,
                vgprs: 6,
                layout: vec![RootParam {
                    root: RootType::Table,
                    table_offset_dwords: 0,
                    sgprs: 1,
                    base_register: 0,
                    user_data: 0,
                    slot: 0,
                }],
                used: vec![],
                io: StageIo::Cs(ComputeIo {
                    rsrc2: 2,
                    threads: [32, 1, 1],
                }),
                code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
            };
            let p = ir::build(&native.code, false, native.vgprs).unwrap();
            let bytes = crate::dxbc::build(&[]);
            let shader = emit(
                &Container::parse(&bytes).unwrap(),
                &native,
                &p,
                &structure::structure(&p).unwrap(),
                &io::raise(&p, &native).unwrap(),
                &resource::track(&p, &native.layout, native.stage, None).unwrap(),
            )
            .unwrap();
            let container = Container::parse(&shader.dxil).unwrap();
            let features = u64::from_le_bytes(
                container
                    .part(FourCC::SFI0)
                    .unwrap()
                    .data
                    .try_into()
                    .unwrap(),
            );
            let required = 0x1040_8000; // heap atomics, typed atomics, Int64Ops
            assert_eq!(features & required, if wide { required } else { 0 });
            #[cfg(windows)]
            if let Ok(mut v) =
                validator::Validator::load(validator::Validator::default_path().as_deref())
            {
                v.validate(&mut shader.dxil.clone()).unwrap();
            }
        }
    }
}

#[cfg(test)]
mod barycentric_tests {
    use super::container::SigElement;
    use super::*;
    use crate::native::{PsInput, StageIo, Usage};

    /// `SPI_PS_INPUT_ADDR` bits: PERSP_CENTER, LINEAR_CENTER.
    const PERSP_CENTER: u32 = 1 << 1;
    const LINEAR_CENTER: u32 = 1 << 5;

    /// `exp mrt0, v<r>, v<r>, v<r>, v<r> done vm`.
    fn exp_mrt0(r: u32) -> [u32; 2] {
        [0xF800_180F, r * 0x0101_0101]
    }

    /// VOP2 `v_add_f32 v<dst>, v<a>, v<b>`.
    fn v_add_f32(dst: u32, a: u32, b: u32) -> u32 {
        3 << 25 | dst << 17 | b << 9 | (256 + a)
    }

    fn element(name: &str, kind: u8, row: u32) -> SigElement {
        SigElement {
            name: name.into(),
            index: 0,
            kind,
            comp: 9,
            interp: 0,
            row: Some(row),
            col: 0,
            cols: 4,
            usage: 0,
            half: false,
        }
    }

    /// Translates a pixel program with the input VGPRs `input_addr`
    /// enables and one float4 TEXCOORD0 attribute (attr 0, row 0).
    fn pixel(words: &[u32], input_addr: u32) -> Result<HostShader, ShaderError> {
        pixel_with_inputs(words, input_addr, &[element("TEXCOORD", 0, 0)])
    }

    fn pixel_with_inputs(words: &[u32], input_addr: u32, inputs: &[container::SigElement]) -> Result<HostShader, ShaderError> {
        let native = NativeProgram {
            stage: HwStage::Ps,
            wave64: false,
            vgprs: 8,
            layout: vec![],
            used: vec![],
            io: StageIo::Ps {
                inputs: vec![PsInput {
                    usage: Usage::Generic,
                    row: 0,
                    mask: 0b1111,
                    attr: 0,
                    flat: false,
                    fp16: false,
                    pack2: false,
                    row2: 0,
                }],
                input_addr,
                db_shader_control: 0,
                patches: vec![],
            },
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        };
        let mut target = element("SV_Target", 16, 0);
        target.usage = 15;
        let isg1 = container::signature(inputs, true);
        let osg1 = container::signature(&[target], false);
        let bytes = crate::dxbc::build(&[(FourCC::ISG1, &isg1), (FourCC::OSG1, &osg1)]);
        let c = Container::parse(&bytes).unwrap();
        let p = ir::build(&native.patched_code(), native.wave64, native.vgprs)?;
        let res = resource::track(&p, &native.layout, native.stage, None)?;
        let io = io::raise(&p, &native)?;
        let st = structure::structure(&p)?;
        emit(&c, &native, &p, &st, &io, &res)
    }

    #[test]
    fn an_unused_packed_input_matches_its_provoking_vertex_sibling() {
        let [e0, e1] = exp_mrt0(3);
        // v_interp_mov_f32 v3, p0, attr0.z followed by exp mrt0.
        let words = [0xC80E_0202, e0, e1, 0xBF81_0000];
        let xy = container::SigElement { cols: 2, ..element("TEXCOORD", 0, 0) };
        let zw = container::SigElement { col: 2, cols: 2, ..element("NORMAL", 0, 0) };
        let shader = pixel_with_inputs(&words, PERSP_CENTER, &[xy, zw]).unwrap();
        let c = Container::parse(&shader.dxil).unwrap();
        let psv = c.part(FourCC::PSV0).unwrap().data;
        for columns in [0x42, 0x62] {
            let record = [1, 0, columns, 0, 3, 1];
            assert!(psv.windows(record.len()).any(|w| w == record));
        }
        let inputs = c.part(FourCC::ISG1).unwrap().data;
        assert_eq!((inputs[8 + 25], inputs[8 + 32 + 25]), (0, 4));
        validate(&shader);
    }

    /// A pixel program's first-lane loop (no table entry in it, so not a waterfall the tracker
    /// knows) asks for helper lanes, which is valid DXIL (upstream #946's program).
    #[test]
    fn a_pixel_first_lane_loop_serves_helper_lanes() {
        let shader = pixel(
            &[
                0xD765_0000, 0x0001_00C1, // v_mbcnt_lo_u32_b32 v0, -1, 0
                0x7E02_0280, // v_mov_b32 v1, 0
                0xBE97_037E, // s_mov_b32 s23, exec_lo
                0x7E18_0500, // v_readfirstlane_b32 s12, v0
                0x7D84_000C, // v_cmp_eq_u32 vcc, s12, v0
                0xBE95_3C6A, // s_and_saveexec_b32 s21, vcc_lo
                0xBF80_0000, // s_nop 0
                0x7E02_02FF, 0x3F80_0000, // v_mov_b32 v1, 1.0
                0x897E_157E, // s_xor_b32 exec_lo, exec_lo, s21
                0xBF89_FFF8, // s_cbranch_execnz loop
                0xBEFE_0317, // s_mov_b32 exec_lo, s23
                0xF800_180F, 0x0101_0101, // exp mrt0 v1 v1 v1 v1 done vm
                0xBF81_0000, // s_endpgm
            ],
            0,
        )
        .unwrap();
        validate(&shader);
    }

    /// The translation's `SFI0` features and `ISG1` rows.
    fn parts(shader: &HostShader) -> (u64, Vec<SigElement>) {
        let c = Container::parse(&shader.dxil).unwrap();
        let sfi0 = c.part(FourCC::SFI0).unwrap().data.try_into().unwrap();
        (
            u64::from_le_bytes(sfi0),
            signature(c.part(FourCC::ISG1).unwrap().data).unwrap(),
        )
    }

    fn validate(shader: &HostShader) {
        #[cfg(windows)]
        if let Ok(mut v) =
            validator::Validator::load(validator::Validator::default_path().as_deref())
        {
            v.validate(&mut shader.dxil.clone()).unwrap();
        }
        let _ = shader;
    }

    /// Custom interpolation reads I and J (v0, v1 with PERSP_CENTER) as
    /// plain floats: they are channels y and z of `SV_Barycentrics`, the
    /// weights of vertices 1 and 2.
    #[test]
    fn barycentrics_read_as_values_are_sv_barycentrics() {
        let [e0, e1] = exp_mrt0(2);
        let words = [v_add_f32(2, 0, 1), e0, e1, 0xBF81_0000];
        let shader = pixel(&words, PERSP_CENTER).unwrap();
        let (features, inputs) = parts(&shader);
        assert_ne!(features & 0x2_0000, 0, "no Barycentrics feature");
        let bary: Vec<_> = inputs.iter().filter(|e| e.kind == 28).collect();
        assert_eq!(bary.len(), 1, "{inputs:?}");
        assert_eq!((bary[0].index, bary[0].col, bary[0].cols), (0, 0, 3));
        // Not packed: the validator wants packing location -1.
        assert_eq!(bary[0].row, None);
        // Only y and z (I and J) are read.
        let isg1 = Container::parse(&shader.dxil).unwrap();
        let isg1 = isg1.part(FourCC::ISG1).unwrap().data;
        let rw: Vec<u8> = (0..2).map(|k| isg1[8 + 32 * k + 25]).collect();
        assert!(rw.contains(&0b110), "{rw:?}");
        validate(&shader);
    }

    /// Two kinds of barycentrics read directly: one element per mode.
    #[test]
    fn two_barycentric_modes_get_two_elements() {
        // v0-v1 perspective i, j; v2-v3 linear i, j.
        let [e0, e1] = exp_mrt0(4);
        let words = [v_add_f32(4, 0, 3), e0, e1, 0xBF81_0000];
        let shader = pixel(&words, PERSP_CENTER | LINEAR_CENTER).unwrap();
        let (_, inputs) = parts(&shader);
        let mut indices: Vec<u32> = inputs
            .iter()
            .filter(|e| e.kind == 28)
            .map(|e| e.index)
            .collect();
        indices.sort();
        assert_eq!(indices, [0, 1], "{inputs:?}");
        validate(&shader);
    }

    /// I and J only fed to `v_interp_*` stay host interpolation: no
    /// barycentrics are declared.
    #[test]
    fn interpolation_alone_declares_no_barycentrics() {
        let [e0, e1] = exp_mrt0(2);
        let words = [
            0xC808_0000, // v_interp_p1_f32 v2, v0, attr0.x
            0xC809_0001, // v_interp_p2_f32 v2, v1, attr0.x
            e0,
            e1,
            0xBF81_0000,
        ];
        let shader = pixel(&words, PERSP_CENTER).unwrap();
        let (features, inputs) = parts(&shader);
        assert_eq!(features & 0x2_0000, 0);
        assert!(inputs.iter().all(|e| e.kind != 28), "{inputs:?}");
        validate(&shader);
    }

    #[test]
    fn a_standalone_first_half_reads_the_vertices() {
        let shader = first_half_pixel(false);
        let (_, inputs) = parts(&shader);
        assert_eq!(inputs.iter().filter(|e| e.kind == 28).count(), 1);
        assert_eq!(texcoord_mode(&shader), 1);
        validate(&shader);
    }

    #[test]
    fn a_first_half_read_beside_its_pair_keeps_its_partial_value() {
        let shader = first_half_pixel(true);
        assert_eq!(texcoord_mode(&shader), 1);
        validate(&shader);
    }

    fn first_half_pixel(paired: bool) -> HostShader {
        let [e0, e1] = exp_mrt0(2);
        let mut words = vec![0xC808_0000]; // v_interp_p1_f32 v2, v0, attr0.x
        if paired {
            words.extend([
                0x7E06_0302, // v_mov_b32 v3, v2 (keep the partial value)
                0xC809_0001, // v_interp_p2_f32 v2, v1, attr0.x
                v_add_f32(2, 2, 3),
            ]);
        }
        words.extend([e0, e1, 0xBF81_0000]);
        pixel(&words, PERSP_CENTER).unwrap()
    }

    #[test]
    #[cfg(windows)]
    fn first_half_values_render_on_hardware_and_warp() {
        use super::bitcode::{Attr, Term};
        use super::host::{Draw, Host};
        use super::shader::Shader;
        let _one = super::valu_tests::ONE_AT_A_TIME
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Pass POSITION and TEXCOORD through, with TEXCOORD in the same
        // output row as the translated pixel shader's input signature.
        let mut s = Shader::new(false);
        s.inputs = vec![element("POSITION", 0, 0), element("TEXCOORD", 0, 1)];
        for e in &mut s.inputs {
            e.usage = 15;
        }
        s.outputs = vec![element("TEXCOORD", 0, 0), element("SV_Position", 3, 1)];
        for (i, e) in s.outputs.iter_mut().enumerate() {
            e.usage = 15;
            e.interp = if i == 1 { 4 } else { 2 };
        }
        for row in 0..2 {
            for col in 0..4 {
                let args = [s.m.i32(row), s.m.i32(0), s.m.i8(col), s.m.undef(s.t.i32)];
                let v = s.op(s.entry, "loadInput.f32", Attr::ReadNone, s.t.f32, 4, &args);
                let args = [s.m.i32(1 - row), s.m.i32(0), s.m.i8(col), v];
                s.op(
                    s.entry,
                    "storeOutput.f32",
                    Attr::NoUnwind,
                    s.t.void,
                    5,
                    &args,
                );
            }
        }
        s.m.terminate(s.entry, Term::Ret);
        let vs = HostShader {
            ray_queries: Default::default(),
            stage: HwStage::Vs,
            dxil: s.finish(),
            user_data: Vec::new(),
            samplers: Vec::new(),
            static_samplers: Vec::new(),
            root_cbvs: Vec::new(),
            root_srvs: Vec::new(),
            root_uavs: Vec::new(),
            root_indexed_views: Vec::new(),
        };
        validate(&vs);
        // One triangle covers an 8x8 target, with attribute values 2, 6, 10.
        let vertices = [
            -1.0, 1.0, 0.5, 1.0, 2.0, 0.0, 0.0, 0.0, -1.0, -3.0, 0.5, 1.0, 6.0, 0.0, 0.0, 0.0, 3.0,
            1.0, 0.5, 1.0, 10.0, 0.0, 0.0, 0.0,
        ];
        let mut ran = 0;
        for (backend, warp) in [("hardware", false), ("WARP", true)] {
            let Ok(host) = Host::new(warp) else { continue };
            let mut options =
                windows::Win32::Graphics::Direct3D12::D3D12_FEATURE_DATA_D3D12_OPTIONS3::default();
            // SAFETY: a correctly sized output for the feature query.
            unsafe {
                host.device
                    .CheckFeatureSupport(
                        windows::Win32::Graphics::Direct3D12::D3D12_FEATURE_D3D12_OPTIONS3,
                        (&raw mut options).cast(),
                        size_of_val(&options) as u32,
                    )
                    .unwrap();
            }
            if !options.BarycentricsSupported.as_bool() {
                eprintln!("no barycentrics on {backend}; skipped");
                continue;
            }
            for paired in [false, true] {
                let ps = first_half_pixel(paired);
                validate(&ps);
                let (root, pso) = host.pipeline(&vs, &ps).expect("interpolation pipeline");
                let out = host
                    .draw(
                        &root,
                        &pso,
                        &Draw {
                            roots: Vec::new(),
                            textures: &[],
                            samplers: &[],
                            vertices: &vertices,
                            stride: 32,
                            size: (8, 8),
                            mesh_groups: 0,
                        },
                    )
                    .expect("draw partial interpolation");
                for (n, texel) in out.iter().enumerate() {
                    let i = (n / 8) as f32 / 16.0 + 0.5 / 16.0;
                    let j = (n % 8) as f32 / 16.0 + 0.5 / 16.0;
                    let partial = 2.0 + i * 4.0;
                    let want = if paired {
                        partial + 2.0 + i * 4.0 + j * 8.0
                    } else {
                        partial
                    };
                    for &got in texel {
                        assert!(
                            (got - want).abs() < 1e-5,
                            "{backend} paired={paired} pixel={n}: got {got}, want {want}"
                        );
                    }
                }
            }
            ran += 1;
            eprintln!("partial interpolation renders correctly on {backend}");
        }
        if ran == 0 {
            eprintln!("no SM 6.6 host with barycentrics; GPU checks skipped");
        }
    }

    /// Both: the attribute is interpolated and J is used as a value.
    #[test]
    fn interpolation_and_a_barycentric_value_together() {
        let [e0, e1] = exp_mrt0(3);
        let words = [
            0xC808_0000,        // v_interp_p1_f32 v2, v0, attr0.x
            0xC809_0001,        // v_interp_p2_f32 v2, v1, attr0.x
            v_add_f32(3, 2, 1), // v3 = attribute + j
            e0,
            e1,
            0xBF81_0000,
        ];
        let shader = pixel(&words, PERSP_CENTER).unwrap();
        let (features, inputs) = parts(&shader);
        assert_ne!(features & 0x2_0000, 0);
        assert_eq!(inputs.iter().filter(|e| e.kind == 28).count(), 1);
        validate(&shader);
    }
    /// The `PSV0` interpolation mode of TEXCOORD0 (row 0, x-w, float).
    fn texcoord_mode(shader: &HostShader) -> u8 {
        let c = Container::parse(&shader.dxil).unwrap();
        let psv = c.part(FourCC::PSV0).unwrap().data;
        let row = [1, 0, 0x44, 0, 3];
        let at = psv.windows(5).position(|w| w == row).unwrap();
        psv[at + 5]
    }

    const S_ENDPGM: u32 = 0xBF81_0000;

    /// An interpolation whose i is computed (`v_mul_f32 v3, 0.5, v0`) reads
    /// the attribute's vertices: TEXCOORD0 becomes constant, read with
    /// `attributeAtVertex`; i and j are `SV_Barycentrics` values.
    #[test]
    fn computed_barycentrics_read_the_vertices() {
        let [e0, e1] = exp_mrt0(2);
        let words = [
            0x1006_00F0, // v_mul_f32 v3, 0.5, v0
            0xC808_0003, // v_interp_p1_f32 v2, v3, attr0.x
            0xC809_0001, // v_interp_p2_f32 v2, v1, attr0.x
            e0,
            e1,
            S_ENDPGM,
        ];
        let shader = pixel(&words, PERSP_CENTER).unwrap();
        let (features, inputs) = parts(&shader);
        assert_ne!(features & 0x2_0000, 0, "no Barycentrics feature");
        assert_eq!(inputs.iter().filter(|e| e.kind == 28).count(), 1);
        assert_eq!(texcoord_mode(&shader), 1);
        validate(&shader);
    }

    /// Weights from constants alone: the vertices, no `SV_Barycentrics`.
    #[test]
    fn constant_weights_need_no_barycentrics() {
        let [e0, e1] = exp_mrt0(2);
        let words = [
            0x7E06_02F0, // v_mov_b32 v3, 0.5
            0xC808_0003, // v_interp_p1_f32 v2, v3, attr0.x
            0xC809_0003, // v_interp_p2_f32 v2, v3, attr0.x
            e0,
            e1,
            S_ENDPGM,
        ];
        let shader = pixel(&words, PERSP_CENTER).unwrap();
        let (features, inputs) = parts(&shader);
        assert_ne!(features & 0x2_0000, 0, "no Barycentrics feature");
        assert!(inputs.iter().all(|e| e.kind != 28), "{inputs:?}");
        assert_eq!(texcoord_mode(&shader), 1);
        validate(&shader);
    }

    /// The same attribute interpolated with the loaded i and j and with a
    /// computed j: both from its vertices, the first weighed with
    /// `SV_Barycentrics`.
    #[test]
    fn computed_and_loaded_barycentrics_on_one_attribute() {
        let [e0, e1] = exp_mrt0(2);
        let words = [
            0xC810_0100, // v_interp_p1_f32 v4, v0, attr0.y
            0xC811_0101, // v_interp_p2_f32 v4, v1, attr0.y
            0x1006_02F0, // v_mul_f32 v3, 0.5, v1
            0xC808_0000, // v_interp_p1_f32 v2, v0, attr0.x
            0xC809_0003, // v_interp_p2_f32 v2, v3, attr0.x
            v_add_f32(2, 2, 4),
            e0,
            e1,
            S_ENDPGM,
        ];
        let shader = pixel(&words, PERSP_CENTER).unwrap();
        let (_, inputs) = parts(&shader);
        assert_eq!(inputs.iter().filter(|e| e.kind == 28).count(), 1);
        assert_eq!(texcoord_mode(&shader), 1);
        validate(&shader);
    }

    /// P10 of an attribute the program interpolates is P1 - P0.
    #[test]
    fn p10_of_an_interpolated_attribute() {
        let [e0, e1] = exp_mrt0(2);
        let words = [
            0xC808_0000, // v_interp_p1_f32 v2, v0, attr0.x
            0xC809_0001, // v_interp_p2_f32 v2, v1, attr0.x
            0xC812_0000, // v_interp_mov_f32 v4, p10, attr0.x
            v_add_f32(2, 2, 4),
            e0,
            e1,
            S_ENDPGM,
        ];
        let shader = pixel(&words, PERSP_CENTER).unwrap();
        assert_eq!(texcoord_mode(&shader), 1);
        validate(&shader);
        // Alone, what the hardware holds is not known.
        let [e0, e1] = exp_mrt0(4);
        let words = [0xC812_0000, e0, e1, S_ENDPGM];
        assert!(pixel(&words, PERSP_CENTER).is_err());
    }

    fn emit_pixel_input(
        words: &[u32],
        input: PsInput,
        input_addr: u32,
        half: bool,
    ) -> Result<HostShader, ShaderError> {
        let native = NativeProgram {
            stage: HwStage::Ps,
            wave64: false,
            vgprs: 8,
            layout: vec![],
            used: vec![],
            io: StageIo::Ps {
                inputs: vec![input],
                input_addr,
                db_shader_control: 0,
                patches: vec![],
            },
            code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        };
        let mut tex = element("TEXCOORD", 0, 0);
        tex.half = half;
        let mut target = element("SV_Target", 16, 0);
        target.usage = 15;
        let isg1 = container::signature(&[tex], true);
        let osg1 = container::signature(&[target], false);
        let bytes = crate::dxbc::build(&[(FourCC::ISG1, &isg1), (FourCC::OSG1, &osg1)]);
        let c = Container::parse(&bytes).unwrap();
        let p = ir::build(&native.patched_code(), native.wave64, native.vgprs)?;
        let res = resource::track(&p, &native.layout, native.stage, None)?;
        let io = io::raise(&p, &native)?;
        let st = structure::structure(&p)?;
        emit(&c, &native, &p, &st, &io, &res)
    }

    fn texcoord_input(fp16: bool, pack2: bool) -> PsInput {
        PsInput {
            usage: Usage::Generic,
            row: 0,
            mask: 0b1111,
            attr: 0,
            flat: false,
            fp16,
            pack2,
            row2: 0,
        }
    }

    #[test]
    fn mixed_input_interpolation_center_and_centroid() {
        for input_addr in [1 << 1 | 1 << 2, 1 << 5 | 1 << 6] {
            for [first, second] in [[0, 2], [2, 0]] {
                for channel in [0, 1] {
                    let words = [
                        0xC810_0000 | first,                         // p1 v4, i, attr0.x
                        0xC811_0000 | (first + 1),                   // p2 v4, j, attr0.x
                        0xC814_0000 | (channel << 8) | second,       // p1 v5, i, attr0.ch
                        0xC815_0000 | (channel << 8) | (second + 1), // p2 v5, j, attr0.ch
                        0xF800_180F,
                        0x0504_0504, // exp mrt0, v4, v5, v4, v5 done vm
                        S_ENDPGM,
                    ];
                    let out = emit_pixel_input(&words, texcoord_input(false, false), input_addr, false)
                        .unwrap();
                    validate(&out);
                    let host = Container::parse(&out.dxil).unwrap();
                    let sig = host.part(FourCC::ISG1).unwrap().data;
                    assert_eq!(sig[8 + 25], 1 | 1 << channel, "input read mask");
                    #[cfg(windows)]
                    if let Some(text) = super::tests::dump_dxil(&out.dxil) {
                        assert!(text.contains("dx.op.loadInput.f32(i32 4"), "{text}");
                        assert!(text.contains("dx.op.evalCentroid.f32(i32 89"), "{text}");
                    }
                }
            }
        }
    }

    #[test]
    fn mixed_input_interpolation_center_and_centroid_f16() {
        // The centroid read is first. The signature's y channel is either
        // in attr0.y or the upper half of attr0.x, depending on packing.
        for (pack2, attr) in [(false, 1 << 6), (true, 1 << 8)] {
            let words = [
                0xD742_0006,
                0x0002_0400 | attr, // p1ll v6, v2, attr
                0xD75A_0004,
                0x041A_0600 | attr, // p2 v4, attr, v3, v6
                0xD742_0007,
                0x0002_0000, // p1ll v7, v0, attr0.x
                0xD75A_0005,
                0x041E_0200, // p2 v5, attr0.x, v1, v7
                0x7E08_1704, // v_cvt_f32_f16 v4, v4
                0x7E0A_1705, // v_cvt_f32_f16 v5, v5
                0xF800_180F,
                0x0504_0504, // exp mrt0, v4, v5, v4, v5 done vm
                S_ENDPGM,
            ];
            let out = emit_pixel_input(&words, texcoord_input(true, pack2), 1 << 1 | 1 << 2, true)
                .unwrap_or_else(|err| panic!("pack2={pack2}: {err}"));
            validate(&out);
            let host = Container::parse(&out.dxil).unwrap();
            let sig = host.part(FourCC::ISG1).unwrap().data;
            assert_eq!(sig[8 + 25], 0b0011, "input read mask with pack2={pack2}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn centroid_only_interpolation_uses_load_input() {
        let words = [
            0xC808_0000, // v_interp_p1_f32 v2, v0, attr0.x
            0xC809_0001, // v_interp_p2_f32 v2, v1, attr0.x
            0xF800_180F,
            0x0202_0202, // exp mrt0, v2, v2, v2, v2 done vm
            S_ENDPGM,
        ];
        for input_addr in [1 << 2, 1 << 6] {
            let out = emit_pixel_input(&words, texcoord_input(false, false), input_addr, false)
                .unwrap();
            validate(&out);
            if let Some(text) = super::tests::dump_dxil(&out.dxil) {
                assert!(text.contains("dx.op.loadInput.f32(i32 4"), "{text}");
                assert!(!text.contains("dx.op.evalCentroid.f32"), "{text}");
                assert!(text.to_ascii_lowercase().contains("centroid"), "{text}");
            }
        }
    }

    #[test]
    fn mixed_input_interpolation_incompatible_modes_fail() {
        for (input_addr, center, other) in [
            (1 << 0 | 1 << 1, 2, &[0xC814_0000, 0xC815_0001][..]), // perspective sample
            (1 << 1 | 1 << 6, 0, &[0xC814_0002, 0xC815_0003][..]), // linear centroid
            (1 << 1, 0, &[0xC816_0002][..]),                       // mov v5, p0, attr0.x
        ] {
            let mut words = vec![0xC810_0000 | center, 0xC811_0000 | (center + 1)];
            words.extend(other);
            words.extend([0xF800_180F, 0x0504_0504, S_ENDPGM]);
            let err = emit_pixel_input(&words, texcoord_input(false, false), input_addr, false)
                .unwrap_err();
            assert!(
                err.to_string().contains("one input interpolated two ways"),
                "{err}"
            );
        }
    }
}
