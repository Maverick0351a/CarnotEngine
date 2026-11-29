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

### Recording memory during a systemd user service

While the service is active, run the sampler from a separate terminal outside
its cgroup. Substitute the unit name used for the trial.

```sh
unit=example-trial.service
group=$(systemctl --user show --property=ControlGroup --value "$unit")
test -n "$group" && python3 scripts/linux_cgroup_sample.py "/sys/fs/cgroup$group" --seconds 90 > host.csv
```

The sampler flushes a CSV row each second with host available memory, host and
service memory pressure, service memory, swap, task counts and controller
events. It reads procfs and cgroup v2 independently of Wine and GPU tools.
Missing controller values have an empty field and a reason in `errors`. A
directory descriptor pins the original service instance through removal. UTC
and monotonic timestamps support comparison with the journal on the same boot.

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

## Longer runs on an RTX 4090 (2026-11-28)

A second PC, played for hours over two days, with runs of 9 to 16 minutes
measured headless. What helped, what did not, and what is still open.

| | |
|---|---|
| System | Arch, kernel 7.3.6-zen, i9-14900KF, 62 GB |
| Card and driver | GeForce RTX 4090, NVIDIA 620.73.04 |
| Proton | Proton Experimental 11 (`proton runinprefix`, no Steam), inside `gamescope` 3.17 |
| Settings | Series X profile, DLSS quality (1706x960 to 2560x1440), DLSS frame generation 2X |

### Heads, textures and light missing: vkd3d-proton 3.2.0

With the vkd3d-proton of Proton Experimental (3.2.0), seven compute shaders
never became pipelines. stderr had
`thread 'victory-pipelines-N' has overflowed its stack` (in dxil-spirv), the
thread then sat without using the CPU, and the layer's log stayed at
`(7 being made)`. In the game, people had no heads, many surfaces no texture,
and the light was wrong. The shaders:

`17829ac71aab4e8d`, `32ed072b9f845048`, `559d9f0184e15fe3`, `a1b20bc47e3c9597`,
`afeea48bbb9913ad`, `e8c962358d862e3f`, `fdd56d97a806bcca`

A 64 MB thread stack did not help. vkd3d-proton master (`71cae091b`, the
`d3d12.dll` and `d3d12core.dll` of its CI build) made all of them, about 1930
pipelines, and the picture was right. The two files go beside `victory.exe`:
with Proton's `d3d12=n` override, the program's own folder is searched first.

### GPU hangs: Xid 13, Xid 109, then the game's watchdog

Runs ended after 2 to 14 minutes: the kernel log had `Xid 13` (MMU fault) or
`Xid 109` (CTX SWITCH TIMEOUT), and 30 s later the title crashed itself at
`+0x23cf683` (its watchdog for a card that stopped answering, #628).
`VKD3D_CONFIG=breadcrumbs` and `descriptor_heap_robustness` each held in some
runs and not in others.

```sh
VKD3D_DISABLE_EXTENSIONS=VK_NV_raw_access_chains
```

stopped them here. Marvisak/VIctory#542 found that with this extension NVIDIA
and vkd3d-proton wrap a 32-bit buffer offset and read 4 GiB past a buffer
(9 of 9 runs there). Since setting it: two runs of 16 minutes, six of
9 to 10 minutes and some hours of play, without one Xid 13 or 109. The cost
in frame rate was not measurable here; the title's CPU side limits it.

Still open: in the chase cutscene after the prologue (`int_chase`), nearly
every run from one save hit `Xid 31` (`MMU Fault: ENGINE GRAPHICS ...
GPCCLIENT_GCC faulted @ 0x5_8d249000`, almost always that address) about
25 to 30 seconds in; the frames stop and 30 s later the title's watchdog
ends it at `+0x23cf683`. It came with frame generation on and off, with
and without a VRAM budget, and with `VK_NV_raw_access_chains` on or off.
(An earlier version of this note took `Xid 31` at the end of runs for the
process being torn down; those were this fault.)

`VKD3D_CONFIG=no_descriptor_heap` stopped it: 4 of 4 runs from that save
through the cutscene with it, against nearly every run faulting without.
vkd3d-proton master uses `VK_EXT_descriptor_heap` by default since
2026-10-22; vkd3d-proton#3197 has the same `GPCCLIENT_GCC` fault (one of the
same addresses, `0x6_01492000`) on an RTX 4090 with it. The frame rate did
not drop measurably here.

### Wine server: memory views in a tree

The stock Wine server finds a memory view by walking a list of all of the
process's views, on every map and unmap (Wine bug 60868, fixed upstream in
`3217449b1f`, not in Proton Experimental 11.0-20261112). The title keeps
tens of thousands. A server built from Proton's own Wine commit with
BrayanOfficiel/VIctory-linux's `wineserver-view-tree.patch` (2 runs each, same
save, chase cutscene): 19.1 and 19.3 fps against 13.7 and 15.3, preparing
30 ms a frame against 54 to 88, no frame under 8 fps against 5 and 12 lines.

Before that was known, `VICTORY_VRAM_BUDGET_MB=12000` made runs last
longer. NVIDIA's Linux driver does not move memory out to system RAM the
way Windows does, so a budget above what is free on the card is worse here
than on Windows. With the extension off, 19000 on the 24 GB card held.

### Frames only when the window changes (nested gamescope)

In a nested `gamescope` (SDL backend, on Hyprland) a new frame showed only
when the workspace changed. Presenting through gamescope's WSI layer fixed it:

```sh
ENABLE_GAMESCOPE_WSI=1 VK_LOADER_LAYERS_ENABLE=VK_LAYER_FROG_gamescope_wsi_x86_64
```

### Things not to change

- `VICTORY_SCREEN_WAIT_MS=0`: full-screen passes then go out without their
  pipelines; the picture was dark brown and the light gone.
- `VICTORY_FAULT_UNLOCKED=1` with `VICTORY_GUARD_HOT=50`: tried because
  slow frames are mostly the write watch and the guards (below); in play the
  title died twice within a minute, writing to a guarded page.
- The textures switches of #168 (`VICTORY_TEXTURE_CATCHUP` and the three
  `*_MS`): a crash after one minute in the run they were tried in.

### Restart after warm-up

After the first start of a new build the layer restarts the game once. The
restart is a PowerShell command (`Start-Sleep 3; & victory.exe play ...`); here
it never started the game again (Wine's `powershell.exe` is likely the reason,
not checked), so to the player the game just ended. `--set
VICTORY_WARMUP_RESTART=0` starts it without the restart; the frame rate after
that was the same as after one.

### Frame rate

25 to 28 fps headless (1080p window, 1440p output) in the prologue, the 10
minutes after loading a save; about 20 in play at 1440p, with DLSS frame
generation doubling what is shown. The card is
idle most of the time. In the slow scenes (outdoors, the chase) single
frames take 100 to 400 ms: per the layer's own breakdown, nearly all of it on
the submitting thread asking the write watch and the guards what the title
wrote (`GetWriteWatch`, `VirtualQuery`, `VirtualProtect` and faults all go
through Wine's emulation and one lock). In one of four runs from the same save
this did not recover and fell to 0.2 fps for minutes, which looks like a hang.
`VICTORY_CARD_AWAKE=0` and `VICTORY_WIDE_THREADS=4` were on in a session that
did not do that; one session, so not shown to help.

Also: #207's placeholder fix took the frame rate from 18.6 to 20.5 here;
DLSS super resolution and frame generation work under Proton (Streamline's
`setDynamicMFGParams failed` errors in the log changed nothing visible); and
the PlayStation prompts of #937 built and applied under Wine (2.5 s).
