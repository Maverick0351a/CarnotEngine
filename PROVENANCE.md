# CarnotEngine — Provenance & Attribution

`CarnotEngine` is a high-efficiency Xbox Series X|S (`Scarlett` D3D12.X / AMD RDNA2 GFX10 ISA) to PC NVIDIA RTX (`Direct3D 12` / Shader Model 6.6 DXIL / DXR 1.1 / DLSS) translation and compatibility engine.

No game files, proprietary executables, shader dumps, save files, or vendor SDK redistributables are included in this repository.

## License

GPL-3.0-or-later, continuing the license of the foundational `VIctory` lineage:
- **[Marvisak/VIctory](https://github.com/Marvisak/VIctory)** (`f4504f64`): Original PE64 loader, `GameCore` high-level emulation (`victory-hle`), RDNA2 shader lifter (`victory-shader`), and D3D12.X-to-D3D12 translation layer (`victory-gpu`).
- **[trustno1-coder/VIctory-NVIDIA](https://github.com/trustno1-coder/VIctory-NVIDIA)** (`v2026.11.29.05` / `41adb55`): NVIDIA RTX wave64-to-wave32 shader lowering, Streamline DLSS Super Resolution & Frame Generation integration, write-watch shadow paging, and descriptor heap virtualization.

---

## Original `CarnotEngine` Engineering (`Maverick0351a`)

The following subsystem optimizations and root-cause fixes were authored here (and contributed upstream to `trustno1-coder/VIctory-NVIDIA`):

| Subsystem | Commit / Upstream PR | Technical Summary |
| :--- | :--- | :--- |
| **Wave64 Early-Folding 65-VGPR Cap** | [PR #3524](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/3524) (`fc05a1b`) | Caps early Wave64 `folded (before wave-wide)` lowering at `FOLD_BEFORE_WIDE_MAX_VGPRS = 65` (`<= 132` host VGPRs). Prevents doubling high-VGPR compute shaders (`ptfx_CS_lightAtlas_Sprite`, `ptfx_CS_lightAtlas_Trail`, `CS_TransmissionVolumetrics_Tiled_LocalLights`, `CS_TransmissionVolumetricsSubmerged`) to 260–314 host VGPRs past NVIDIA's 255-VGPR hardware register file limit, eliminating `100–140 ms/frame` GPU register-spill stalls while keeping 44-VGPR tree-culling shaders folded. |
| **GF(2)-Factored XOR Texture Tiling** | [PR #3524](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/3524) (`4ff3f85`) | Factors RDNA2 `xor_offset(pattern, bits, x, y, z)` over GF(2) into `xor_axis(0, x) ^ xor_axis(1, y) ^ xor_axis(2, z)` in `Layout::walk_xor`, precomputing column runs once per subresource and row XOR parities once per `(z, y)` row with fixed 4/8/16/32-byte aligned chunk copies (`copy_runs_xor::<N, DETILE>`). |
| **Range-Scoped `Batch::texture_due_at`** | [PR #3524](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/3524) (`fc05a1b`) | Tracks each refreshed texture's `(start, end)` span in title memory inside `Batch::textures`, preventing small buffer `Step::Copy` / `Step::Placed` writes from wiping the submission's refreshed-texture set or triggering 25–31 full `Batch::flush()` passes per frame. |
| **Full-Coverage Texback Fast Path & Flight Deduplication** | [PR #3524](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/3524) (`4ff3f85`) | Skips redundant `ReadProcessMemory` title reads before full-coverage single-mip texture readback tiling and deduplicates overwritten `(at, end)` texture readbacks within a flight. |
| **Split-Submission Late Fills (`put_off`) & Constant-Page Graduation** | [PR #3524](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/3524) (`8e374f6`) | Forwards `card_steps::put_off` (`VICTORY_LATE_FILLS=1`) across `Handoff` / `Host::send_published` when `VICTORY_SUBMIT_SPLIT=1` is active, and graduates constant-buffer pages verified free of GPU writes across 8 landings directly to the parallel CPU fill batch (`wide_fills`). |
| **Readback Pool Under Pressure & Async Relay Bury** | [PR #3482](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/3482) (`f9eaf5e`) | Keeps the persistent readback pool (`VICTORY_READ_BACK_POOL`) active under memory pressure, recycles readbacks immediately at landing, and offloads `Release()` destruction (`bury`) to background workers. |
| **Batched Landing Notes & Lock-Free View Bounds** | [PR #3480](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/3480) (`499474e`) | Batches `land.rs` landing notes across worker jobs and adds lock-free atomic `[min, max)` bounds in `inplace.rs` and `watch.rs` to short-circuit out-of-range page lookups. |
| **O(1) `PageEpochs::collect_range` Bitset Scans** | [PR #3382](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/3382) (`a569a14`) | Replaces per-page hash lookups in `watch::asked` / `watch::writes` with O(1) 64-page word bitset scans (`PageEpochs::collect_range`) and guards the `pending` lock in `Shadow::update_ranges`. |
| **Low-Water Spare Pool Sweeps** | [PR #3381](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/3381) (`5cd08d8`) | Tracks a 1 Hz low-watermark across spare upload, scratch, copy-source, and UAV pools so periodic sweeps only release unborrowed surplus above peak frame demand. |
| **Zero-Allocation `wide_each_scoped` Refresh Sifting** | [PR #3332](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/3332) (`cdfd133`) | Replaces per-flush `Arc`/`Vec` heap allocations in `sift_front` and `sift_refreshes` with zero-allocation `wide_each_scoped` parallel sifting over reusable buffers. |
| **Skipped `PageRange` Filtering in `land_before_remap`** | [PR #3277](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/3277) (`d34d2de`) | Excludes `SKIP` tile ranges in `CopyPageMappings` / `UpdatePageMappings` from triggering synchronous `land_before_remap` queue stalls. |
| **Idle Sweep Policy (`unmapped_only`)** | [PR #3272](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/3272) (`a0f5fc3`) | Checks `unmapped_only` rather than `host_idle.is_some()` in `resource::let_go_idle` so mapped textures are not prematurely evicted and re-uploaded every sweep. |
| **Texture-Pool Credit in `window_room_for`** | [PR #2940](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/2940) (`081f13b`) | Credits free pooled texture-heap capacity in `shadow::window_room_for` up to the real DXGI budget margin so 4–64 MB buffers stay in fast device-local (`DEFAULT`) VRAM. |
| **Streamline DLSS FrameGen Re-Arming** | [PR #2938](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/2938) (`af2b7e9`) | Automatically rearms stuck DLSS Frame Generation state before advancing `SIMULATION_START`. |
| **Port Constants Default Policy** | [PR #2923](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/2923) (`f0d8c17`) | Keeps `VICTORY_PORT_CONSTANTS` off by default across GPU generations to prevent ~20 ms/frame CPU memory-scanning overhead. |

---

## Community Contributions Integrated (GPL-3.0)

| Subsystem | Source / Author | Technical Summary |
| :--- | :--- | :--- |
| **Fast Wake Readback While Indexed Slots Are Evicted** | [trustno1-coder/VIctory-NVIDIA#4432](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/4432) (`nidea1`, GPL-3.0) | Passes `EVICTED_ANY` into `sampled::sweep_cadence` so bindless texture wake-up readbacks stay at 4-frame cadence while evicted indexed slots are still null instead of dropping to 30 frames. |
| **Cross-Family `CopyTextureRegion` Legalization & Bounds Guards** | [trustno1-coder/VIctory-NVIDIA#4521](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/4521) (`Andreww2009`, GPL-3.0) | Legalizes cross-BC-family (`BC3 <-> BC7`) and placed-twin texture copies via a right-sized `UAV_SPARE` bounce buffer, rewrites buffer-footprint formats, rounds sub-block BC `source_box` coordinates, and guards bounds/self-copies to fix `E_INVALIDARG (0x80070057)` `Close()` crashes and BC copy corruption. |
| **Command-List `Close()` Refusal Recovery** | [trustno1-coder/VIctory-NVIDIA#3975](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/3975) (`dragoncello357`, GPL-3.0) | Drops and resets a single invalid command list on non-device-removed `Close()` failure (`HostList::close_refused`) instead of terminating the play session. |
| **CPU-Mapped ReBAR VRAM List Scratch (`VICTORY_SCRATCH_CARD=1`)** | [trustno1-coder/VIctory-NVIDIA#4332](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/4332) (`mstrmoos`, GPL-3.0) | Places per-list scratch allocations in CPU-mapped `D3D12_HEAP_TYPE_GPU_UPLOAD` (ReBAR) GDDR7 card memory instead of system RAM upload heaps when `VICTORY_SCRATCH_CARD=1` is enabled. |
| **Direct `R32_UINT/SINT <-> R9G9B9E5_SHAREDEXP` Alias Copies** | [trustno1-coder/VIctory-NVIDIA#4813](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/4813) (`Andreww2009`, GPL-3.0) | Enables direct D3D12 `CopyTextureRegion` between `R32_UINT`/`R32_SINT` and `R9G9B9E5_SHAREDEXP` texture aliases by default, avoiding unnecessary intermediate copy staging. |
| **Unlocked First-Touch Shadow Creation & `MISS_GAPS` Cache** | [trustno1-coder/VIctory-NVIDIA#4817](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/4817) (`Bazovsky` / Ethan Anderson, GPL-3.0) | Builds first-touch buffer and loose-window shadows outside `BUFFERS.write()`/`LOOSE.write()` locks with 64-way striping and `PLACE_GATE` synchronization, caches known buffer miss intervals (`MISS_GAPS`), and fixes `Shadow::drop` `CARD_BYTES[0]` accounting. |
| **Lock-Free `kept_raw`, `HotLookup`, O(1) `SAME_ENTRIES`, Pass Early-Out & 8 MiB List Stack** | [trustno1-coder/VIctory-NVIDIA#4837](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/4837) (`Pototoooo`, GPL-3.0) | Mirrors `HostHeap::kept` COM pointers in lock-free `AtomicUsize` slots (`kept_raw`), snapshots `sampled::HotLookup` once per queue pass, replaces linear `SAME_ENTRIES` scans with an O(1) 512-slot direct-mapped cache, adds texture-pass byte/time early-out, and raises `victory-list-*` thread stacks to 8 MiB (ported cleanly on MSVC without MinGW-only `FastTls`). |
