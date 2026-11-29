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
- Code that reads Linux's books from inside Wine: `Z:\proc\self` is the
  wineserver's, not the reading process's (a file opened through drive Z: is
  looked up by it). A process's own entry is `/proc/<its Linux pid>`.
- The sampling profiler (`VICTORY_PROFILE`) stopped the title within minutes
  under Wine: it suspends the title's threads to read their stacks. `perf
  record -p <pid>` samples from the kernel and pauses nothing.

## Compiled pipelines between runs

Under `umu-run` nothing sets NVIDIA's shader disk cache (Steam does, for its
own games), and vkd3d-proton's cache keeps only SPIR-V, so every run compiles
every pipeline again: three minutes into play, NVIDIA's compiler
(`libnvidia-gpucomp`) was 46 % of the CPU samples (`perf`), 17 % of them on
the title's own threads. Give the driver a folder of its own and a size it
takes:

```sh
export __GL_SHADER_DISK_CACHE=1
export __GL_SHADER_DISK_CACHE_PATH="$HOME/.cache/victory/nvidia"
export __GL_SHADER_DISK_CACHE_SIZE=4294967295   # under 4 GiB
export __GL_SHADER_DISK_CACHE_SKIP_CLEANUP=1
export VKD3D_SHADER_CACHE_PATH="$HOME/.cache/victory/vkd3d"   # a writable folder
```

A size of 16 GiB (`17179869184`, 2^34) left the cache unwritten, as if read
into 32 bits as 0. With the cache, the second run had 237 pipelines still
being made at 90 seconds where the first had 508 at two minutes, and none left
a minute sooner (RTX 3080 Ti, driver 620.73.04).

## The picture is soft unless the window is borderless

Without `VICTORY_FULLSCREEN=1` the title's window is fitted to the work area
(the screen less the taskbar: 2488x1400 for a 2560x1440 picture on a 1440p
screen) and the swap chain is stretched into it, so every frame is resampled.
`VICTORY_FULLSCREEN=1` makes it borderless at the screen's size and the
picture is shown pixel for pixel.

## Wine's own HLSL compiler

Wine's builtin `d3dcompiler_47` refuses several of the helper shaders victory
compiles at run time, and accepts `[RootSignature(...)]` but leaves it out of
the code, so vkd3d-proton fails `CreateRootSignature` with `E_FAIL` (no `RTS0`
part). The helpers that read their root signature from their code are then
off: the depth planes' pass, keeping the card awake, the scatter, the upload
check, the tiles' look. A DXC fallback for them is in a pull request of its
own. Don't install `d3dcompiler_47` with winetricks either: it is too old for
these shaders.

## DLSS Super Resolution (checked without the title)

`Get-NVIDIA-DLSS.cmd` and the built-in download run Windows PowerShell, which
a Proton prefix does not have. `scripts/get-nvidia-dlss.sh` does the same on
Linux (curl and python3): it fetches NVIDIA's Streamline release from NVIDIA's
GitHub and puts the eight files and NVIDIA's licences where `victory.exe`
looks, `%LOCALAPPDATA%\victory\nvidia-sdk\Streamline\bin\x64` in the prefix.
With the files there the launcher does not try to download them.

```sh
scripts/get-nvidia-dlss.sh "$HOME/Games/victory-prefix"
```

Checked on 2026-11-28 with `victory upscaler-check --device`, which runs DLSS
on stand-in textures and needs no game files:

| | |
|---|---|
| System | CachyOS, kernel 7.3.5 |
| Card and driver | GeForce RTX 3080, NVIDIA 620.73.04 |
| Build | commit `63b902f`, cross-compiled on Linux with `cargo-xwin` |
| Proton | Proton Experimental 11.0-20261123b, `umu-launcher`, `PROTON_ENABLE_NVAPI=1` |

- `sl.interposer.dll` passed the signature check (`WinVerifyTrust` under
  Wine), and Streamline verified its plugins' signatures.
- `DLSS Super Resolution loaded streamline=2.14.16 ngx=310.9.16`, then `DLSS
  ran three times on stand-in textures; the device is fine` and `Streamline
  shut down: ok (0)`.
- Frame generation was reported as not supported, as it is on an RTX 30 card.
- Streamline's log showed a memory budget of 0.00 GB under Proton.
- Streamline still starts the driver's `nvngx_update.exe` (NVIDIA's model
  updater), though no downloaded plugins are loaded.

Run under `umu-run`, the check's own lines did not reach the terminal;
`umu-run cmd /c "C:\victory.exe upscaler-check --device > C:\check.txt 2>&1"`
writes them to a file. `VICTORY_STREAMLINE_DIR` takes the Windows path, for
example `C:\users\steamuser\AppData\Local\victory\nvidia-sdk\Streamline\bin\x64`.

### MFG Unlocker on an RTX 30 card

`scripts/get-mfg-unlocker.sh` fetches [MFG Unlocker](https://github.com/dashdogy/MFG-Unlocker)
v1.7.2 into the prefix's `%LOCALAPPDATA%\victory\mfg-unlocker`, checked against
the same SHA-256 values as `get-mfg-unlocker.ps1`. `upscaler-check` does not
load the mod as `play` does, so for the check it was put beside `victory.exe`
as `winmm.dll` with `WINEDLLOVERRIDES='winmm=n,b'` (same setup as above,
2026-11-28):

- Streamline then reported frame generation as supported, loaded it, switched
  it on and turned Reflex low latency on.
- No frame was generated: `upscaler-check --device --present` reported
  `180 presents, 180 with it on, 180 frames shown by it`, and Streamline logged
  `[sl.dlss_g] NGX create feature failed 0xbad00002` at every present. The
  mod's own state stayed `route=pending`. The same with `Rtx30FlipMetering=0`.

So on this setup MFG Unlocker does not give frame generation; FSR 3 frame
generation is the way on RTX 20 and 30 cards. Why NGX refuses the feature
under Proton was not found.

## Not tested

DLSS in the title, frame generation (DLSS or FSR 3), HDR, other cards and
drivers, MFG Unlocker on RTX 20 cards or in the title, and long play sessions. Whether DLSS
needs `PROTON_ENABLE_NVAPI=1` was not tried.
