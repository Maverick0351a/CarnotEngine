# Linux and Proton (experimental)

Notes from first runs on one Linux PC on 2026-11-27. Windows remains what the
project is written for. These runs were short and do **not** show that the
title is stable or playable under Proton.

## Tested on

| | |
|---|---|
| System | CachyOS, kernel 7.3.6 |
| Card and driver | GeForce RTX 5080, NVIDIA 620.73.04 |
| Build | commit `29d8dbf`, cross-compiled on Linux with `cargo-xwin` |
| Launcher | `umu-launcher` |
| Settings | Series X profile, DLSS off, frame generation not made ready |

## Building on Linux

The pinned toolchain targets MSVC. With `clang`, `lld` and
[cargo-xwin](https://github.com/rust-cross/cargo-xwin) installed:

```sh
cargo install --locked cargo-xwin
cargo xwin build --release --locked -p victory --target x86_64-pc-windows-msvc
```

`cargo-xwin` downloads Microsoft's C runtime and Windows SDK, which come under
Microsoft's licence terms.

The program is then at
`target/x86_64-pc-windows-msvc/release/victory.exe`.

## Running

Use your own dump. Change the three paths to yours:

```sh
env GAMEID=umu-default \
    WINEPREFIX="$HOME/Games/victory-prefix" \
    PROTONPATH="$HOME/.local/share/Steam/steamapps/common/Proton - Experimental" \
    umu-run /path/to/victory.exe \
    play /path/to/dump/game_scarlett_master.exe --dlss off --no-framegen-ready
```

Logs are in the prefix, under
`drive_c/users/steamuser/AppData/Local/victory/logs`.

## Shader compiler crash with proton-cachyos

| Proton | vkd3d-proton | What happened |
|---|---|---|
| `proton-cachyos` 11.0-20261015 (slr) | 3.1.0 | crashed after about a minute or less, in both runs |
| Proton Experimental 11.0-20261123b | 3.2.0 | built both shaders below and went on |

With `proton-cachyos`, the Proton log (`PROTON_LOG=1`) showed an illegal
instruction inside NVIDIA's shader compiler (`libnvidia-gpucomp`):

```text
err:vulkan:vkCreateComputePipelines Exception 0xc000001d in Unix call.
```

In each run, one translated compute shader had no `host pipeline` line after it
in the layer's log, so it is the likely trigger (the driver does not name it):

1. first run: `4e296b1885c37b29`;
2. second run, with that one added to `VICTORY_LEAVE_OUT`: `8bb272e763f76148`.

Switching to Proton Experimental avoided this without leaving either shader
out. The two setups differ in more than the vkd3d-proton version, so which
difference matters is not known.

The Experimental run lasted a little over two minutes, with about 670 host
pipelines logged. The Proton log had no such error when checked about 90
seconds in. The run ended with `title suspended; ending the title`.

If you have to stay on the other Proton, a shader can be skipped, at the cost
of whatever it draws or computes. Keep the two the launcher already leaves out:

```sh
--set VICTORY_LEAVE_OUT=02384a60fda6f2d0,731a39171b568298,<hash>
```

This got past the first shader only to stop at the second.

## Also seen

- `no host pipeline library: pipelines are not kept` appears in the layer's
  log, with Proton Experimental too.
- `--preload` was started once. The Proton log showed `vkd3d-proton` failing to
  open its cache's write file (`Failed to open stream archive write file
  exclusively`), probably because several processes compile at once. How much
  of a preload is kept under Proton has not been measured.
- A full `PROTON_LOG=1` log reached about 290 MB in one short run.
  `PROTON_LOG='-seh,-unwind'` kept it far smaller.

## Not tested

DLSS, frame generation (DLSS or FSR 3), HDR, other cards and drivers, and long
play sessions. `Get-NVIDIA-DLSS.cmd` and the built-in download need Windows
PowerShell, which was not set up in these runs.

## Wine on a 16 GiB RTX 4060 Laptop host

The Wine changes keep physical-page file backing opt-in. With a recent Wine,
enable it with `VICTORY_FILE_BACKED_PAGES=1`. This uses the configured cache
directory's `physical-pages` child. To choose another location, set
`[paths].physical_pages_dir` in `victory.toml` to an absolute directory outside
the checkout. Choose a real disk filesystem, not tmpfs; leave enough disk
headroom for several GiB of touched pages. A file creation or section-mapping
failure is reported as an allocation failure, not silently retried in RAM.
Windows and ordinary Wine pagefile backing remain unchanged when disabled.

File-backed sections are never eligible for native GPU import. Their views
use host copies, including when `VICTORY_PORT_CONSTANTS` is enabled. Successful
native heap creation alone is not a coherence guarantee on Wine/NVIDIA.
The last page token, alias or retained DirectStorage window owns the backing
file; ordinary final release removes it. Killing the whole Wine process tree
can leave delete-on-close files behind. Do not delete backing files belonging
to a live process.

Two compiler corrections avoid increasing worker stacks: iterative ordered
decision-diagram evaluation from [#1103](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/1103),
and single-latch DXIL loop normalization from
[canonical #2309](https://github.com/Marvisak/VIctory/pull/2309).
The backing policy follows [canonical #2519](https://github.com/Marvisak/VIctory/pull/2519),
adapted to this fork's section windows and native-import paths.
These changes do not alter wave semantics, add shader exclusions, or disable
the title watchdog.

Focused checks on Wine 11 / NVIDIA 590.48.1 / RTX 4060 Laptop:

- Configuration and file-section alias/token/window lifetime regressions pass.
- The loop shader checks all 384 output words on the physical adapter.
- Original compute shader `fdd56d97a806bcca` validates and creates its native
  pipeline at the normal worker-stack size, including on stock vkd3d. The
  baseline emitted and SDK-validated it but overflowed during native pipeline
  creation. No original-program GPU dispatch is claimed by this replay.
- Production scatter updates and a 128 KiB file-backed alias fixture pass on
  stock vkd3d-proton `2576c0b4adfae4a`. The latter checks three rounds of
  submission-time CPU-to-GPU refresh, GPU copy/writeback, and later CPU alias
  writes; it does not exercise title shader dispatches or automatic reclaim.
- The file-import gate rejects ineligible and stale section generations.

To run the opt-in hardware file-copy regression, set `VICTORY_TEST_PAGE_DIR`
to a writable disk directory visible to the Windows test process, then run
`cargo test -p victory-gpu --lib file_backed_aliases_preserve_gpu_copies_and_later_cpu_writes -- --ignored --nocapture --test-threads=1`.
The test requires a real D3D12 device rather than silently skipping it.
These focused results alone do not establish completed world loading,
correct lighting, controllable gameplay, or sustained frame rate.

A guarded stock-vkd3d title check displayed the account picker, and one live
confirmation advanced to loading artwork. The first loading trial stopped at
the lab's 10 GiB free-disk floor after 87 seconds, not at a RAM limit.

After reclaiming obsolete generated artifacts, loading trials stopped when
`nvidia-smi` exceeded the guard's two-second deadline. The last successful
samples still had about 6.6 GiB available RAM and 4.0 GiB global GPU use.
Telemetry recovered after the Wine scope stopped; the queried kernel intervals
contained no GPU fault or reset. This does not establish a GPU execution hang,
nor does it certify gameplay. The external resource guards must remain enabled.

The `VKD3D_DISABLE_EXTENSIONS=VK_NV_raw_access_chains` workaround described in
[fork #1199](https://github.com/trustno1-coder/VIctory-NVIDIA/pull/1199) and
[canonical #542](https://github.com/Marvisak/VIctory/pull/542) passed the focused
stock-vkd3d GPU copy/scatter checks here, but did not prevent the loading-time
telemetry stop. It is not a demonstrated fix for this laptop's remaining stall.

### Rendering observation and remaining performance limit

On 2026-11-28, the user observed correctly-looking rendered imagery on the
RTX 4060 Laptop / 16 GiB Wine host using these changes, the fork's existing
play defaults, file-backed pages, native imports disabled, stock vkd3d
`2576c0b4adfae4a`, and the raw-access-chain workaround. The fork's disabled
BVH builder, ambient-lighting estimates and two existing shader exclusions
remain: visually convincing imagery is not full rendering-correctness proof.
This was not a controlled comparison identifying one decisive patch.

The same run's cgroup reached its 9,216 MiB memory ceiling, with 114 `max`
events and no OOM or OOM kill. At about 200 seconds, I/O pressure reported
`full avg10=39.27`; title and DirectStorage threads were sampled waiting in
`folio_wait_bit_common` and `balance_dirty_pages`. These observations identify
substantial paging/writeback stalls, not exclusively GPU execution time or
inode-specific attribution. Peak sampled GPU use was 5,903 MiB and minimum
available RAM was 2,349.6 MiB. Do not raise memory limits to mask this pressure.

The diagnostic supervisor stopped the run after its kernel-journal query
exceeded three seconds; the title did not report a crash in that observation.
The exact kernel interval contained no GPU fault/reset or OOM signature.
A diagnostic `/proc/PID/syscall` read was denied and produced audit messages;
it has been removed from the local observer. Scheduled screenshots missed
the scene the user saw. Controllable gameplay, sustained FPS, long-run
stability and a matched performance improvement remain unverified.
