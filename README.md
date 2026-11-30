# CarnotEngine — High-Efficiency Xbox Series (`Scarlett` D3D12.X / RDNA2) to NVIDIA RTX (`D3D12` / SM 6.6 / DLSS) Translation Engine

**`CarnotEngine`** is a high-efficiency Xbox Series X|S (`Scarlett`) compatibility and translation runtime for NVIDIA RTX GPUs (RTX 20 / 30 / 40 / 50 series), named after Sadi Carnot's thermodynamic efficiency limit: converting console `D3D12.X` + unified GDDR6 memory + AMD RDNA2 (`GFX10`) Wave64 machine code into PC `Direct3D 12` + Shader Model 6.6 DXIL + DLSS Super Resolution & Multi-Frame Generation with minimal CPU/GPU entropy.

See **[PROVENANCE.md](PROVENANCE.md)** for full GPL-3.0 lineage (`Marvisak/VIctory`, `trustno1-coder/VIctory-NVIDIA`) and a detailed technical table of the original `CarnotEngine` subsystem optimizations included in this tree:
- **Wave64 Early-Folding 65-VGPR Hardware Register File Cap (`crates/victory-shader`):** Prevents early Wave64 folding from doubling high-VGPR compute shaders (`ptfx_CS_lightAtlas_*`, `CS_TransmissionVolumetrics_*`) to 260–314 host VGPRs past NVIDIA's 255-VGPR physical register file limit, eliminating `100–140 ms/frame` GPU register-spill stalls while keeping 44-VGPR tree-culling shaders folded.
- **GF(2)-Factored RDNA2 XOR Texture Tiling (`crates/victory-formats`):** Factors `xor_offset(pattern, bits, x, y, z)` over GF(2) into separable axis parities with fixed 4/8/16/32-byte chunk copies.
- **Range-Scoped `Batch::texture_due_at` & Flight Texback Deduplication (`crates/victory-gpu`):** Prevents small mid-submission buffer copies from wiping the submission's refreshed-texture set or triggering 25–31 full buffer refresh flushes per frame, and skips redundant title reads and overwritten readbacks.
- **O(1) `PageEpochs::collect_range` Bitset Scans, Zero-Alloc `wide_each_scoped` Refresh Sifting, Split-Send Late Fills (`put_off`), & Streamline DLSS FrameGen Re-Arming.**

> **No game files, proprietary binaries, shader caches, or vendor SDK DLLs are included in this repository.**

---

> **Reporting a problem?** Please attach **both** logs from the run that went
> wrong. Without them we can only guess. Paste `%LOCALAPPDATA%` into the address
> bar of File Explorer for the default paths below. With `VICTORY_HOME` set,
> look for `logs` there. `victory.exe config` shows the active `data_dir` for crash logs.
>
> 1. **The play log**, in `%LOCALAPPDATA%\victory\logs\`: the newest
>    `victory-nvidia-play-<date>-<time>-<number>.log` (from `victory.exe`) or
>    `victory-nvidia-<date>-<time>.log` (from the script launcher). The window
>    shows its path at the start, on the line `Log: ...`.
> 2. **The crash log**: `%LOCALAPPDATA%\VIctory\data\7952987A\crashes.log`, and,
>    if there is one from that run, the newest `victory-<date>-<time>-<number>.crash.log`
>    in `%LOCALAPPDATA%\VIctory\data\7952987A\temp\`.
>
> Also say which GPU, Windows version (10 or 11) and release you used.
>
> Many errors already have an answer in
> [docs/troubleshooting.md](docs/troubleshooting.md): look there first.

## Frame generation: what your card supports

| Your card | Frame generation | Limits |
| --- | --- | --- |
| GeForce RTX 40 and RTX 50 | **DLSS frame generation** | 2x on RTX 40; more than 2x (up to 6x) needs an RTX 50 |
| GeForce RTX 20 and RTX 30 | **AMD FSR 3 frame generation**, or **DLSS multi frame generation (MFG) through the [MFG Unlocker](https://github.com/dashdogy/MFG-Unlocker) mod** (F1, MFG UNLOCKER; see [below](#mfg-unlocker)) | FSR 3: **2x at most**. MFG Unlocker: a third-party mod, not made or supported by NVIDIA or by this fork; NVIDIA itself offers DLSS frame generation only on RTX 40 and later. DLSS upscaling works on these cards either way, so the Series X profile is fine |
| Other cards (no DLSS) | **None** | FSR 3 frame generation needs DLSS upscaling on, on both consoles |

- **At every start the game tells you** which one your card runs, and why
  not if it can't, at the top of the picture for the first 30 seconds (and
  in the console window).
- **F1 menu, FRAME GEN TYPE**: AUTO (DLSS where the card has it, else FSR 3),
  DLSS, or FSR 3 (also on an RTX 40/50, if you prefer it). FRAME GENERATION
  switches it off or on.
- FSR 3 needs DLSS upscaling on, on both consoles (so does a Series S picture
  other than 1280x720; with DLSS off the start says what was turned off).
- FSR 3 needs AMD's FidelityFX DLLs (`amd_fidelityfx_loader_dx12.dll` and
  `amd_fidelityfx_framegeneration_dx12.dll`, about 30 MB). They are AMD's and
  not part of this program. On a card without DLSS frame generation (or with
  FSR 3 chosen in F1) the first start of `victory.exe` asks once whether to
  download them from AMD's own GitHub (the FidelityFX SDK);
  `victory.exe get-fsr` does it later, and `Get-AMD-FSR.cmd` does it for the
  script launcher. Each file is checked against the copy this fork was tested
  with, and only loaded with AMD's valid signature. A `fidelityfx` folder next
  to `victory.exe`, or `VICTORY_FIDELITYFX_DIR`, works too.

## Quick start: how to run it

**The easy way: one file, nothing to build**

1. Download `victory.exe` from the
   [latest release](https://github.com/trustno1-coder/VIctory-NVIDIA/releases/latest).
2. Put it into the folder of **your own dump** of the title's Xbox Series
   build v1.0.2.1, next to `game_scarlett_master.exe`.
3. Double-click it. Windows may say the publisher is unknown (the file is not
   signed): "More info", then "Run anyway".

Every setting of the in-game **F1** menu, what it does and what it costs, is explained in
[The F1 menu: every setting explained](#the-f1-menu-every-setting-explained).

Prompts follow the F1 settings only, nothing is detected: Xbox button prompts
by default, keyboard keys when CONTROLS is KEYBOARD or MOUSE AND KEYBOARD is on.
Animated hold prompts keep their original icons. A custom mouse-and-keyboard
bindings file keeps the gamepad pictures.

- The first start asks once whether to download NVIDIA's DLSS and frame
  generation files (about 70 MB) from NVIDIA's own GitHub. They are NVIDIA's
  and are not part of this program; say no and the game still runs, with its
  own upscaling and no frame generation.
- Settings, saves, caches, logs and NVIDIA's and AMD's files are kept under
  `%LOCALAPPDATA%\victory`. The one exception is on Windows 10. Its own Direct3D 12
  stops at shader model 6.5, and the game's translated shaders need 6.6. Without
  6.6 the game shows a black screen and closes within seconds. So the first start
  there offers to fetch Microsoft's newer Direct3D 12 runtime (the D3D12 Agility
  SDK, `D3D12Core.dll`, about 22 MB from nuget.org). It goes into a `D3D12`
  folder beside `victory.exe`. `victory.exe get-d3d12` does the same by hand,
  `Get-D3D12.cmd` does it for a build of your own (into `target\release\D3D12`),
  and `scripts\play-nvidia.ps1` (and `PLAY_FRAMEGEN.cmd`)
  runs it when that folder is missing and no device runs shader model 6.6.
  The file is checked against Microsoft's signature and the tested SHA-256.
  Windows 11 keeps using its own runtime. A `D3D12` folder that is already
  there, for example from a repack or another guide (1.618, 1.620), is used
  at the version of its `D3D12Core.dll`. Before v2026.11.27.6 that version
  had to be 1.614, or Windows refused Direct3D 12 with `0x887E0003` (the
  fix in .4 and .5 did not take effect).
- To use another drive, set `$env:VICTORY_HOME = 'E:\VIctory Data'` in
  PowerShell, then run `.\victory.exe config` in that window to check the cache
  and save directories. For future launches, run `setx VICTORY_HOME "E:\VIctory Data"`
  and open a fresh terminal from Start. Use an absolute path outside the repository.
  VIctory creates missing directories. Existing files stay in their original location.
  To keep using existing saves, copy the `data` folder with the game closed or
  point `VICTORY_DATA_DIR` at the existing folder.
- `VICTORY_CACHE_DIR` and `VICTORY_DATA_DIR` each override the corresponding
  `[paths]` entry in `victory.toml`. Those entries take precedence over the
  `cache` and `data` defaults under `VICTORY_HOME`. The Pareto launcher uses
  `cache-pareto` unless `VICTORY_CACHE_DIR` is set. GPU drivers and third-party
  SDKs manage their own internal caches separately.
- You need Windows 10 or 11, 32 GB of RAM or more, an SSD and an NVIDIA
  GeForce RTX card with a recent driver. This repository and its releases
  contain no game files.
- **The first start of each new version makes every shader first.** A new
  `victory.exe`, with DLSS frame generation on, runs at about 14 fps on its first
  start and normally from then on. So the first start translates and builds
  every shader before the game's first frame, says so on the console, and then
  plays at the usual frame rate. It takes a while, and it doesn't happen again
  for that version (a mark is kept in `%LOCALAPPDATA%\victory\warmed`). The
  older behaviour, play ten seconds and start the game again, is still there:
  `--set VICTORY_WARMUP_RESTART=10`.
- <a id="mfg-unlocker"></a>**RTX 20 and 30 cards: DLSS multi frame generation
  (MFG) works through the [MFG Unlocker](https://github.com/dashdogy/MFG-Unlocker)
  mod.** The fork supports loading it, but the mod is someone else's: it is not
  made or supported by NVIDIA (whose DLSS frame generation is for RTX 40 and
  later) or by this fork, and we have not tested it on an RTX 20 or 30
  ourselves. It is an option, off by default: **F1, MFG UNLOCKER, ON**, then
  restart. On, the next start
  downloads it by itself from the mod's own GitHub release (v1.7.2, about 5 MB,
  checked against the SHA-256 its author published) into
  `%LOCALAPPDATA%\victory\mfg-unlocker`, and every start loads it. Nothing is
  renamed or copied. The script launcher loads it too
  (`scripts\play-nvidia.ps1`, and Steam through it): before, only
  `victory play` did, so a start from the script carried the switch and no mod.
  What it unlocks is DLSS frame generation, so **DLSS has to be on and FRAME
  GENERATION at 2X or more**; with frame generation off, or FSR 3 picked, the
  mod is left out rather than loaded for nothing, and the start says so.
  Generated frames appear only in the game itself, with its window focused —
  not on the title screen or while loading. The start's notice then reads
  `FRAME GEN: DLSS, UNLOCKED BY A MOD`. On an RTX 20 or 30 the first start also asks once (No unless
  you type y). `victory.exe get-mfg` downloads it by hand. The mod writes its own
  `RTXMFG-...` logs and settings beside `victory.exe`, and Backspace opens its
  menu. The start's notice says "UNLOCKED BY A MOD" and the log says it was
  loaded. If the game crashes or frame generation fails, turn it off in F1 (or
  add `VICTORY_MFG_UNLOCKER=` to `%LOCALAPPDATA%\victory\victory-settings.txt`).
  FSR 3 frame generation (2x) is the fully supported way on those cards. A
  `winmm.dll` copy of the mod beside `victory.exe` still works too.
- RTX 20 and 30 cards can also run
  [DLSS Enabler](https://www.nexusmods.com/site/mods/757) (not ours either;
  tried on an RTX 2080 with the script launcher): frame generation from 2x to
  6x by Streamline's count. It takes four steps of set-up and has known faults,
  in [docs/dlss.md](docs/dlss.md#rtx-20-and-30-cards-dlss-enabler-a-mod-not-ours).

**Choosing a GPU on a PC with more than one**

If VIctory picks a different GPU than you intended, open PowerShell in the
folder containing `victory.exe`. Set `VICTORY_ADAPTER` and launch from the same
window.

```powershell
$env:VICTORY_ADAPTER = 'RTX 5070 Ti'
.\victory.exe
```

Replace `RTX 5070 Ti` with a distinctive part of your GPU's name. VIctory
uses the first hardware adapter whose name contains that text, ignoring case.
If no name matches, it uses its default selection. Check the `adapter` field
on the `host device on the card` line in the play log to see which GPU it chose.

**In the game**

In F1, **CONTROLS** selects Auto, Keyboard, Gamepad, or DualSense (Native). Save and restart to apply it. Auto keeps the mixed input behavior. Keyboard uses keyboard gamepad emulation. Mouse capture remains a separate setting for Auto and Keyboard. Gamepad accepts XInput and uses native Sony HID when XInput is unavailable. DualSense (Native) reads the original DualSense and DualSense Edge over USB or Bluetooth, even if a virtual XInput pad is present.

- **F1** brings up the settings menu (arrow keys + Enter, or mouse hover,
  left-click `<`/`>`/actions, right-click back/close, and scroll wheel): DLSS,
  frame generation, frame rate cap, `VEHICLE AUTO-CENTER`, and more.
- For controller navigation in F1, set `VICTORY_MENU_PAD=menu` before
  launch. Open F1 with the keyboard or a spare controller button mapped
  to F1 in your input software. On the physical pad in slot 0, D-pad
  up/down picks a row, left/right changes its value, A (Cross) activates it
  and B (Circle) goes back. Select **STATS PANEL (F3)** to toggle F3.
- To also open or close F1 with L3+R3, use `VICTORY_MENU_PAD=1`. Press the
  two sticks within 250 ms of each other while they overlap. Release both
  to rearm. When the game uses that pad, both clicks reach it on their original samples,
  so this shortcut can also trigger a game binding. Use `menu` with a
  dedicated F1 binding if the game uses that combination.
- Controller navigation is off by default. It takes only fresh navigation
  presses while F1 is open, focused and has no controller toggle pending.
  A consumed press stays held back until release or focus loss. In the
  background the full pad passes through. Other controller slots, analog
  sticks and triggers pass through.
- In mouse and keyboard mode, the menu can still read the slot-zero XInput
  pad while the game keeps its keyboard and mouse input. In **Key Bindings**,
  select a row with A, then press the keyboard key or mouse button to assign.
  B cancels a pending assignment or returns to Settings.
- **F3** shows the stats panel (frame rate, frame generation, draws, GPU and
  memory numbers).
- **Pads**: Xbox (XInput) pads, PlayStation 4 and 5 pads, and generic HID
  pads (DirectInput pads), such as the no-name USB pads sold as "PC
  Controller" or "USB Gamepad" (tested with a DragonRise "PC Controller",
  0079:0126). An Xbox pad, while one is connected, is read instead of them.
  Generic pads do not rumble. Their buttons follow the PlayStation
  look-alike layout (Logitech and Nintendo pads get those makers' usual
  numbering, not tested here). A flight stick or a wheel is read as a pad
  too; if one moves the camera by itself, turn generic pads off (below). If
  yours comes out wrong, run `victory.exe pads` in a command prompt and
  press each button: it shows the number each one sends. Then add a line
  `VICTORY_PAD_BUTTONS=` to `%LOCALAPPDATA%\victory\victory-settings.txt`,
  with the numbers for A,B,X,Y,LB,RB,LT,RT,View,Menu,LS,RS (A is the bottom
  button). The default is `VICTORY_PAD_BUTTONS=3,2,4,1,5,6,7,8,9,10,11,12`.
  `VICTORY_GENERIC_PADS=0` turns generic pads off (`VICTORY_DUALSENSE=0`
  turns off only the PlayStation pads).
- **F8** toggles vehicle camera auto-center bypass live (bypassed by default;
  `VICTORY_VEHICLE_AUTO_CENTER=1` or **F1 > VEHICLE AUTO-CENTER** re-enables it).
- **F9** manually toggles mouse cursor capture; **`[`** / **`]`** step mouse
  sensitivity down/up by 15%.
- **Native 1:1 mouse aiming & keyboard controls** (`VICTORY_NATIVE_MOUSE=1` by
  default; `=0` falls back to `VICTORY_MOUSE_CAPTURE`):
  - **Camera & menus**: raw mouse deltas drive 1:1 camera radians with native
    ADS/zoom scaling, and automatically release/restore the cursor on the Pause
    menu, Map, Shop/Modal UI, and the **F1** overlay (click back in to re-lock
    without firing or aiming).
  - **World Map (`VICTORY_MENU_MOUSE=1` by default)**: drag with `LMB` (past
    4 px threshold) or `MMB` for 1:1 cursor-anchored panning, `LMB` click =
    `A` (select / waypoint), `MMB` click = `X`, `RMB` = `B` (back), wheel =
    native cursor-pivot zoom in/out, `Mouse4`/`Mouse5` = `LB`/`RB` tabs.
  - **In-game menus (`VICTORY_MENU_MOUSE=1` by default)**: hover mouse to
    select menu items, `LMB` = `A` (select), `RMB` = `B` (back), scroll wheel =
    fast D-pad `Up` / `Down`, `Mouse4`/`Mouse5` = `LB` / `RB` tabs.
  - **On foot / aircraft**: `WASD` move/pitch, `LMB` = RT (fire), `RMB` = LT
    (aim), `MMB` / `H` / `Ctrl` = R3, `Shift` / `F` = L3, `Space` / `Enter` = A,
    `R` / `Backspace` = B, `X` / `Y`, `Q` = LB, `E` = RB, `Esc` = Menu,
    `Tab` = View, Arrow keys = D-pad (when no controller is attached, `IJKL` and
    `Z`/`C` also drive the stand-in right stick and triggers).
  - **Radial wheel (`Q`)**: moving the mouse selects sectors; scrolling the
    mouse wheel cycles sub-slot items via `RT` / `LT` (`VICTORY_WHEEL_SCROLL_INVERT=1`
    inverts wheel direction).
  - **Driving (non-aircraft vehicles)**: `W` = RT (throttle), `S` = LT
    (brake/reverse), `A`/`D` steer, `LShift`/`LCtrl` pitch forward/back
    (bikes/boats), `Space` = A, `E` = RB (handbrake), `F` = L3 (horn), `MMB` = R3
    (look behind), and when the radial wheel is closed `RMB` = LB / `LMB` = RB.
  - **Tuning env vars**: `VICTORY_MOUSE_SENS` (default `0.0015`),
    `VICTORY_MOUSE_INVERT_Y=1`, `VICTORY_WHEEL_SENS` (default `0.008`),
    `VICTORY_WHEEL_SCROLL_INVERT=1`, `VICTORY_MAP_DRAG_SENS` (default `2.5`),
    `VICTORY_MAP_DRAG_INVERT=1`, `VICTORY_MENU_MOUSE=0`,
    `VICTORY_VEHICLE_AUTO_CENTER=1`, `VICTORY_NATIVE_MOUSE=0`. With native
    aiming disabled, the existing **F1 > MOUSE AND KEYBOARD** mode uses the
    custom keys and sensitivity in `bindings.ini`.

**Building it yourself instead**

Install [Rust](https://rustup.rs) and the
[Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/)
with "Desktop development with C++", then in PowerShell:

```powershell
git clone https://github.com/trustno1-coder/VIctory-NVIDIA
cd VIctory-NVIDIA
.\Get-NVIDIA-DLSS.cmd
powershell -ExecutionPolicy Bypass -File scripts\play-nvidia.ps1 -Exe 'D:\Games\MyDump\game_scarlett_master.exe'
```

Put the path to **your** `game_scarlett_master.exe` in the last line. The
first start builds the layer, which takes a few minutes.

**Starting it through Steam (controller support)**

A game started outside Steam gets neither Steam's overlay nor Steam Input,
which is what a Stadia controller needs (over Bluetooth it is a generic HID
pad, not XInput, and Steam Input is what turns it into the virtual Xbox pad the
title reads). Steam starts `victory.exe` itself:

1. Steam, **Games → Add a Non-Steam Game → Browse** → your `victory.exe`
   (`target\release\victory.exe` after a build, or the release's), then
   **Add Selected Programs**. Rename it if you like (right-click, Properties).

2. Right-click it, **Properties → Launch Options**, and put `play` and the path
   of **your own** `game_scarlett_master.exe` there:

   ```
   play "D:\Games\MyDump\game_scarlett_master.exe"
   ```

   Switches go after it as `--set NAME=VALUE`, e.g.
   `play "D:\Games\MyDump\game_scarlett_master.exe" --set VICTORY_AMBIENT=0.8`.
   A `victory.exe` beside `game_scarlett_master.exe` needs no launch options.

3. Controllers: Steam, **Settings → Controller** — turn on **Steam Input for
   Xbox/PlayStation controllers** and **Generic Gamepad Configuration Support**
   (a Stadia controller is a generic pad, so that second one is what makes
   Steam Input answer for it). Start the game from Steam and, in its controller
   settings, pick a gamepad template.

   The game has to be started from Steam for this: Steam Input only reaches a
   game Steam itself started. Pair the controller first (Stadia: hold
   **Stadia** + **Y** until the light flashes; Windows, Settings, Bluetooth),
   and check under Settings → Controller that Steam lists it.

   If nothing answers in the game, start it once with
   `... --set VICTORY_GAMEPAD_LOG=1`: the log
   (`%LOCALAPPDATA%\victory\logs`, the file the console names on its `Log:`
   line) then says, per pad slot, which XInput path answered and what the pad
   sent, or that no pad answered it at all.

   **F1's MOUSE AND KEYBOARD (`VICTORY_MNK=1`) turns the pad reader off
   altogether** — the mouse and the keyboard stand in for the pad instead, and
   then neither the Stadia controller nor Steam Input's virtual pad is read.
   For a controller, switch MOUSE AND KEYBOARD off in F1 (the console line
   `mouse/keyboard on: ...` at the start says when it is on).

- The whole chain is what Steam started (its PowerShell, the script,
  `victory.exe`, the title), so Steam counts the game as running and keeps its
  overlay and Steam Input on it until the game window closes.
- The F1 menu's saved settings stay where the script keeps them
  (`victory-settings.txt` in this folder), because this runs the same script.
- **Release download instead:** if `victory.exe` sits in your dump's folder, add
  *that* to Steam with no launch options — started with no arguments it plays
  the title beside it. Its switches are the built-in launcher's own, though,
  and its F1 menu saves to `%LOCALAPPDATA%\victory\victory-settings.txt`.

Options, requirements in full and the details are under
[How to run it](#how-to-run-it).

A fork of [VIctory](https://github.com/Marvisak/VIctory), a compatibility layer
that runs an Xbox Series title natively on Windows from files **you** supply,
tuned for **NVIDIA RTX** cards.

> **This repository contains no game files, code or assets.** You need your
> own legally obtained copy of the title. It is not affiliated with or endorsed
> by the title's developer or publisher, nor by NVIDIA. See
> [docs/asset-policy.md](docs/asset-policy.md).

## The F1 menu: every setting explained

Press **F1** while playing to open the settings menu. Use the arrow keys and
Enter, or the mouse. **Left and right** change the highlighted setting. On the
PAGE row they turn the page. The three lines at the bottom of the menu say what
the highlighted row does.

- **Changes are saved as you make them** to
  `%LOCALAPPDATA%\victory\victory-settings.txt` (or `VICTORY_HOME`).
- **Most settings apply at the next start.** Use **SAVE AND RESTART NOW** to
  apply them right away. The ones marked *live* below change at once.
- **A value in amber** is one you changed from the default.
- This guide is for **v2026.11.30.04 and later**. That version split the menu
  into pages and added PRESETS and the STATS PANEL page. Older releases have
  most of the same rows in one long list.

**Default** is what a fresh install starts with, and what RESET ALL TO PLAY DEFAULTS
brings back. A preset changes the rows it sets.

How to read the **Performance** column:

- **Faster** or **slower** is the effect on frame rate.
- **GPU** means the setting changes work done by the graphics card.
- **CPU** means it changes work done by the processor.
- **RAM** and **VRAM** mean it changes memory use.

To see what holds back *your* frame rate, turn on **WHAT LIMITS FPS (F2)**. It
names the bottleneck (the card, the CPU, or shaders still being built) and
suggests what to change.

### On every page

| Setting | Options | Default | What it does | Performance |
| --- | --- | --- | --- | --- |
| **PRESETS** | CUSTOM, ULTRA PERFORMANCE, LOW, MEDIUM, HIGH, VERY HIGH, MAX (HIGHEST QUALITY) | **CUSTOM** | Sets resolution, console, DLSS, ray tracing and the lighting rows at once (see the table below). Changing any of those rows afterwards turns it back to CUSTOM. Needs a restart. | The biggest single lever. ULTRA PERFORMANCE gives the most fps and uses the least memory. MAX is the heaviest by far. |
| **PAGE** | PICTURE, LIGHTING, MEMORY, FRAME GENERATION, DISPLAY AND INFO, STATS PANEL, CONTROLS, TOOLS, ADVANCED | **PICTURE** | Which group of settings is shown. Never saved. The menu always opens on PICTURE. | None. |

What each preset sets:

| Preset | Console | Resolution | DLSS | Ray tracing | Lighting rows | Repainted textures |
| --- | --- | --- | --- | --- | --- | --- |
| ULTRA PERFORMANCE | Series S | 960x540 | Performance | Off | Off (light estimate, reflection estimate, fog cap and gray shadow lift all off) | Off |
| LOW | Series S | 960x540 | Performance | Off | On | Off |
| MEDIUM | Series S | 1280x720 | Quality | Off | On | Off |
| HIGH | Series X | 1920x1080 to 2560x1440 | Quality | Off | On | Off |
| VERY HIGH | Series X | 2560x1440 | DLAA (native) | Software | On | Off |
| MAX | Series X | 3840x2160 | DLAA (native) | Hardware | On | Every 4 frames |

ULTRA PERFORMANCE also keeps memory use low. Water light and the two left-out
passes (see LIGHTING) stay at their defaults in every preset.

### PICTURE

| Setting | Options | Default | What it does | Performance |
| --- | --- | --- | --- | --- |
| **RESOLUTION** (Series X) | 2560X1440, 1920X1080 TO 2560X1440, 3840X2160 | **2560X1440** | The size the game draws at. "1920x1080 to 2560x1440" draws at 1080p and shows the result at 1440p. | One of the largest GPU costs. 1440p draws about 1.8 times the pixels of 1080p. 4K draws 2.25 times the pixels of 1440p and uses much more VRAM. |
| **RESOLUTION** (Series S) | 1280X720 (THE GAME), 1113X626, 960X540, 640X360 (ARMS FLICKER) | **1280X720 (THE GAME)** | Series S sizes; the picture shown is 1920x1080. Anything other than 720 needs DLSS (720 = Quality, 626 = Balanced, 540 = Performance, 360 = Ultra Performance). No DLAA on Series S: it stops the game during boot. | Smaller is faster. Avoid 640x360: the character's arms flicker. |
| **CONSOLE** | SERIES X, SERIES S (FASTER) | **SERIES X** | Which Xbox the game believes it runs on. Series X has more detail, longer view distance and larger textures. Series S is the cut-down version. | **Series S is much lighter** on GPU, CPU, RAM and VRAM. Use it on 8 GB cards or slower PCs. Series X looks better. |
| **DLSS** | QUALITY, BALANCED, PERFORMANCE, ULTRA PERFORMANCE, DLAA (NATIVE), OFF | **QUALITY** | NVIDIA upscaling. The game draws a smaller picture and DLSS rebuilds it at full size. DLAA draws at full size and uses DLSS only to smooth edges. Needs an RTX card. OFF shows the picture exactly as the game draws it. | Quality > Balanced > Performance > Ultra Performance, from best looking to fastest. DLAA is the slowest DLSS mode (native resolution) and the sharpest. OFF costs nothing extra but has no upscaling. |
| **DLSS MODEL** | DEFAULT, AUTO (BY MODE), K, J, M, L | **DEFAULT** | Which DLSS model does the upscaling. DEFAULT is the one the game ships with. AUTO uses NVIDIA's recommendation for the mode: M for Performance, L for Ultra Performance, K otherwise. | Small differences in sharpness and ghosting. The newer models (K, M, L) cost a little more GPU time. |
| **RAY TRACING** | OFF, SOFTWARE, HARDWARE | **OFF** | The game's ray-traced light, shadows and reflections. SOFTWARE runs them in shaders. HARDWARE runs them on the card's RT cores and is still a trial. With OFF, the LIGHT ESTIMATE stands in for them. | **Big GPU cost** either way. HARDWARE also uses a lot more VRAM (above 10 GB at Max). OFF is by far the fastest. |
| **GPU** | AUTO, then each graphics card in the PC | **AUTO** | Which card runs the game on a PC with more than one. AUTO uses the card the monitor is plugged into, otherwise the one with the most memory. | Pick your fastest card if AUTO picks wrong. |
| **FRAME RATE CAP** | NONE, 120, 60, 30 (THE GAME) | **NONE** | The most frames per second shown. 30 is what the console runs at. | A cap that your PC can always reach keeps frame pacing even, the card cooler and quieter. It never raises fps. |

### LIGHTING

These settings exist because, without ray tracing, the game would leave
some places unlit. They make up for what ray tracing would have provided.

| Setting | Options | Default | What it does | Performance |
| --- | --- | --- | --- | --- |
| **LIGHT ESTIMATE** | 0.8, 1, 0.5, OFF | **0.8** | Light for places the game normally lights with ray tracing, made without it. Higher is brighter in shade and indoors. With OFF, rooms and shadows get much darker. | Very small. |
| **GRAY SHADOW LIFT** *(live)* | 0% (OFF) to 100% (MAX), in steps of 10% | **0% (OFF)** | Brightens the darkest pixels of the picture, before the HUD is drawn. For scenes that look too dark on your screen. | None. |
| **NEUTRAL PROBE LIGHT** | ON, OFF | **ON** | Where the light estimate finds no light, use plain gray light instead of a colored tint. No effect with ray tracing on, or with LIGHT ESTIMATE off. | None. |
| **REFLECTION ESTIMATE** | ON, OFF | **ON** | Reflections show a stand-in for what they would reflect, instead of just the sky. It can produce odd colors: turn it off if reflections look wrong. | Very small. |
| **FOG CAP** | 1, 1.5, 2, NONE | **1** | The brightest fog and haze may get. Lower keeps fog from glowing. NONE leaves fog as the game makes it. | None. |
| **WATER LIGHT** | OFF, ON | **OFF** | ON lights the water by its depth. OFF makes the water darker and bluer. It is off by default because ON showed dark blocks underwater on some cards. | OFF is a little faster. |
| **FACE RELOCATION AND HEAT HAZE** | LEFT OUT, RUN (SLOWER, SMEARS) | **LEFT OUT** | Two passes of the game: one adjusts faces, the other draws heat shimmer. They are skipped by default because they broke the picture (smears) on some cards. | LEFT OUT is faster. |
| **REPAINTED TEXTURES** | OFF, EVERY FRAME, EVERY 4 FRAMES | **OFF** | How often to look for textures the game redraws without saying so (screens, dynamic signs). More often shows changes sooner. | **Costs CPU time**: EVERY FRAME is the most expensive. OFF uses the normal checks. |

### MEMORY

| Setting | Options | Default | What it does | Performance |
| --- | --- | --- | --- | --- |
| **VIDEO MEMORY LIMIT** | AUTO, 4 GB, 6 GB, 8 GB, 10 GB, 12 GB | **AUTO** | The most video memory (VRAM) the game aims to use. AUTO is what Windows says the card can give. A lower limit leaves room for other programs (browser, recording, Discord), but textures may load later. | Set it **below** your card's size if you get stutters or "out of memory" crashes with apps open. Setting it higher than the card has does not help. |
| **SOFT VIEWS (NO CUT FREEZES)** | ON, OFF | **ON** | Memory that the game maps at two addresses is kept as copies rather than as Windows views, which froze the game at cutscene cuts. | ON avoids freezes. It uses a little more RAM. |
| **TEXTURE NO WAIT** | ON, OFF | **ON** | A texture that is still loading is shown with whatever has arrived instead of the game waiting for all of it. | ON gives **fewer stalls**. A texture may look blurry for a moment. |
| **SKIP BIG COPY-BACKS** | ON, OFF | **ON** | What shaders write into big buffers stays on the card instead of being copied back to the PC every frame. | ON is **faster**. Turn it OFF only to test whether part of the picture is missing. |

### FRAME GENERATION

Frame generation adds frames that are made between the game's own frames.
Motion looks smoother, but the game itself does not run faster, and your
input gets slightly more delay.

| Setting | Options | Default | What it does | Performance |
| --- | --- | --- | --- | --- |
| **FRAME GENERATION** | OFF, 2X, 3X, 4X, 5X, 6X (MOST) | **OFF** | How many frames are shown for each frame the game makes. 2X needs an RTX 40 or later (or FSR 3 or the mod on older cards). 3X and more need an RTX 50. | Raises the **shown** fps, not the game's own fps. It costs some GPU time and VRAM. Works best when the game already reaches 30 fps or more. |
| **FRAME GEN TYPE** | AUTO, DLSS, FSR 3 (OLDER CARDS), FSR 4 (EXPERIMENTAL) | **AUTO** | Which frame generation is used. AUTO picks DLSS on RTX 40 and later, and AMD FSR 3 (2x only) on older cards. FSR 3 needs DLSS upscaling on. | DLSS frame generation paces frames better. FSR 3 works on RTX 20 and 30 cards. |
| **FRAME GEN PAUSED IN MOVIES** | OFF, ON | **OFF** | ON pauses frame generation while the game plays a video. In the open world the game handles a video almost every frame, so ON can leave frame generation off the whole time. | Leave it OFF unless videos look wrong. |
| **MFG UNLOCKER (MOD, RTX 20/30)** | OFF, ON | **OFF** | A third-party mod, not ours, that lets RTX 20 and 30 cards run DLSS frame generation. With ON, it is downloaded from its GitHub at the next start. NVIDIA does not support it: if the game fails, turn it off. | Like DLSS frame generation, on cards NVIDIA does not offer it for. |
| **FORCE 3X ON RTX 40 (MOD)** | OFF, ON | **OFF** | 3x DLSS frame generation on RTX 40 through the same mod. RTX 40 has no flip metering, so pacing is less even than 2x. | More shown frames, less even pacing. |

### DISPLAY AND INFO

| Setting | Options | Default | What it does | Performance |
| --- | --- | --- | --- | --- |
| **WHAT LIMITS FPS (F2)** *(live)* | OFF, ON | **OFF** | A line at the top says what holds your frame rate back (the card, the CPU, or shaders still being built) and what may help. **F2** turns it on or off while playing. | Negligible. The best first step when the game runs slowly. |
| **FPS AT THE TOP** *(live)* | ON, OFF | **ON** | The line at the top of the screen with the frame rate and how long each frame takes. | Negligible. |
| **FULLSCREEN (NO BORDER)** | OFF, ON | **OFF** | ON fills the screen with a borderless window. OFF is a normal window you can move and resize. | No real difference. |

### STATS PANEL

**F3** shows or hides the panel while playing. Every row on this page is
*live*.

| Setting | Options | Default | What it does |
| --- | --- | --- | --- |
| **STATS PANEL (F3)** | OFF, ON | **OFF** | The panel of numbers in the top corner. |
| **SEE-THROUGH** | OFF (SOLID), 25%, 50%, 75% | **OFF (SOLID)** | How much of the game shows through the panel's background. The text stays solid. |
| **FPS AND FRAME TIME** | SHOWN, HIDDEN | **SHOWN** | Frames per second, how long a frame takes, and the longest recent frame (stutters show up there). |
| **CONSOLE AND BUILD** | SHOWN, HIDDEN | **SHOWN** | Which console the game runs as, and which build of this program. |
| **RESOLUTION, DLSS, RAYS** | SHOWN, HIDDEN | **SHOWN** | The size drawn and shown, DLSS and its model, frame generation, and which ray tracing runs. |
| **GPU TIME AND DRAWS** | SHOWN, HIDDEN | **SHOWN** | How long the card works on a frame, and how long the game waits for it. A busy GPU means the card limits your fps. Also draws per frame, and draws skipped. |
| **GAME RAM AND VRAM** | SHOWN, HIDDEN | **SHOWN** | The RAM the game uses, and its video memory out of what Windows gives it, plus shared memory. |
| **CPU USE AND FREE RAM** | SHOWN, HIDDEN | **SHOWN** | How busy the CPU is (the game and the whole PC), free RAM, and how much more can be committed. |
| **PC SPECS (CPU, RAM, GPU)** | SHOWN, HIDDEN | **SHOWN** | Your CPU and its current clock, your RAM (size, speed, sticks), and your GPU and its video memory. Handy for screenshots in bug reports. |
| **GRAPHS** | SHOWN, HIDDEN | **SHOWN** | The last two minutes as graphs: fps, CPU use, RAM, VRAM. |
| **WHAT THE PANEL COSTS** | OFF, ON | **OFF** | How many microseconds the panel itself takes per frame. For testing. |


### CONTROLS

| Setting | Options | Default | What it does |
| --- | --- | --- | --- |
| **CONTROLS** | AUTO, KEYBOARD, GAMEPAD, DUALSENSE (NATIVE) | **AUTO** | AUTO shows controller prompts, or keyboard prompts when MOUSE AND KEYBOARD is on. KEYBOARD makes the game always see keyboard and mouse. GAMEPAD and DUALSENSE are controllers only; DUALSENSE reads a PlayStation 5 controller directly, over USB or Bluetooth. |
| **MOUSE CAPTURE** | OFF, ON | **OFF** | ON keeps the mouse inside the game window and hides the pointer while you play. |
| **MOUSE AND KEYBOARD** | OFF, ON | **OFF** | ON lets you play with keyboard and mouse, with keyboard prompts. The keys are set in KEY BINDINGS (saved in `%LOCALAPPDATA%\victory\bindings.ini`). |
| **KEY BINDINGS** | ENTER OPENS | **(no setting: a button)** | Opens the list of actions and their keys. Pick one, press Enter, then press the new key or mouse button. Needs MOUSE AND KEYBOARD on (and a restart after turning it on). |
| **VEHICLE AUTO-CENTER** *(live)* | OFF, ON | **OFF** | ON swings the camera back behind a vehicle you drive. OFF leaves the camera where you turned it. |
| **ENGLISH KEYBOARD** | OFF, ON | **OFF** | ON uses an English keyboard layout in the game window, so another language's input method does not take the keys. |

None of these change performance.

### TOOLS (SHADERS, SAVES, RESET)

| Action | What it does |
| --- | --- |
| **PRELOAD SHADERS (RESTARTS THE GAME)** | Saves, closes the game and builds every shader it knows of before starting again. That can take a while, but afterwards there are far fewer stutters while you play. Press Enter twice to confirm. Shaders are **not** preloaded unless you choose this. |
| **CLEAR SHADER CACHE (RESTARTS THE GAME)** | Deletes the built shaders and starts again. Use it if the picture is broken after an update. Expect stutters until the shaders are built again (or preload them). |
| **RESET ALL TO PLAY DEFAULTS** | Deletes your saved settings: the defaults return at the next start. Your game saves are kept. |
| **EXPORT SAVE** | Copies your game save into the `Saves` folder next to the game, as a zip you can share. Your settings are never included. |
| **IMPORT SAVE** | Loads a save from that `Saves` folder. |

These rows are on every page:

| Action | What it does |
| --- | --- |
| **CLOSE** | Closes the menu. Changes are already saved. |
| **SAVE AND CLOSE GAME** | Saves the settings and quits. Progress since your last in-game save is lost. |
| **SAVE AND RESTART NOW** | Saves the settings and restarts the game so they apply now. Progress since your last in-game save is lost. |
| **SAVE FOR NEXT START** | Saves the settings for the next start (changes are saved as you make them anyway). |

### ADVANCED (FOR TESTS)

These rows switch parts of how the console's work is translated for your PC.
**The defaults are the tested, fastest settings for most PCs.** Change one
only to test a problem, and change it back if nothing improves.

| Setting | Options | Default | What it does | Performance |
| --- | --- | --- | --- | --- |
| **EARLY DEPTH TEST** | ON, OFF | **ON** | Pixels hidden behind others are dropped before they are colored, as on the console. | ON is **faster**. OFF is only for tests. |
| **RELAY (SPEED, TRIANGLES)** | 2, 1, 0 OFF | **2** | Sends the game's drawing work to the card from a separate thread. Higher stages are faster. On some PCs they can show broken triangles: lower it if they do. | 2 has the least **CPU** time. |
| **CARD STEPS** | 2, 1, 0 OFF | **2** | Steps that used to make the CPU wait for the card are done on the card, in order. Lower it if the picture breaks. | 2 is **faster** (less CPU waiting). |
| **CONSTANTS AFTER PLACED COPIES** | OFF, ON | **OFF** | A fill that reads what a copy just wrote takes it from the card instead of waiting. | Faster on some PCs. A test. |
| **NARROW GPU BARRIERS** | OFF, ON | **OFF** | The waits between pieces of GPU work cover only what is used instead of everything. | Can be faster. Turn it OFF if the picture breaks. |
| **INDIRECT BATCH** | 2, 1, 0 OFF | **2** | Draws the game lets the card work out are sent in batches. Higher stages batch more. Lower it if parts of the picture go missing. | 2 is **faster** (less CPU). |
| **CARD COMPARES FROM (KB)** | 64, 1024 | **64** | The smallest game buffer whose changes are checked on the card instead of the CPU. 64 checks more buffers on the card. | 64 uses **less CPU**, a little more **VRAM**. |
| **CONSTANTS HEAP IN PLACE** | OFF, ON | **OFF** | The game's small graphics heap lives in card memory directly instead of as copies. | A test. Turn it OFF if the picture breaks. |
| **THIN LISTS** | ON, OFF | **ON** | The game's drawing calls are recorded on this program's own threads. Frame generation needs this or ASYNC SUBMIT. | Usually **faster**. |
| **JOIN PARTS** | 8, 1 (OFF) | **8** | How many parts of the game's work are sent to the card as one. 8 sends fewer, bigger pieces. | 8 uses **less CPU**. |
| **ASYNC SUBMIT (FRAME GEN WITHOUT THIN)** | OFF, ON | **OFF** | Work for the card is sent from a separate thread, in order. Lets frame generation run with THIN LISTS off. | Only needed with THIN LISTS off. |

### Quick advice

- **Slow?** Turn on WHAT LIMITS FPS (F2) first.
  - If it says **the card (GPU)**: turn RAY TRACING off, then lower RESOLUTION or use DLSS QUALITY/PERFORMANCE, then try SERIES S.
  - If it says **the CPU**: SERIES S helps the most. Resolution and DLSS help little, and frame generation smooths the motion without speeding up the game.
- **Stutters in the first minutes of a new version**: TOOLS > PRELOAD SHADERS.
- **Stutters or crashes with an 8 GB card**: use SERIES S, keep RAY TRACING off, and set VIDEO MEMORY LIMIT a little under your card's size.
- **Too dark**: raise LIGHT ESTIMATE to 1, or use GRAY SHADOW LIFT.
- **Odd colors in reflections**: turn REFLECTION ESTIMATE off.
- **Picture broken after an update**: TOOLS > CLEAR SHADER CACHE, then RESET ALL TO PLAY DEFAULTS if it is still broken.

## Built from many projects, and from running every one of them

This repository did not come from one place, and the base it stands on today
is the end of a long comparison, not the start of the work.
We built, ran and measured many projects on the same NVIDIA PC: Leonida,
[Marvisak's VIctory](https://github.com/Marvisak/VIctory),
[fxceless's fork](https://github.com/fxceless/victory-fork),
[the 7900 XTX fork](https://github.com/avatarmanz/VIctory-7900XTX),
[Belobug's](https://github.com/Belobug/VIctory-Belobug-AMD),
[DexNom's](https://github.com/DexNom/VIctory),
[CGBJ's cool_fox](https://github.com/codec-d/cool_fox), Kelvaroq's, Neptune,
xcl (another layer for the same title) and then
[foxhound](https://github.com/readmet3xt-lab/foxhound). On each we found what
stopped it on an RTX card, fixed or worked around it, measured the result, and
carried what we learned to the next. Every pull request sent here was built
and run on the same card before it was merged. No single project got here
alone, and choosing the base that runs best was only one result of that work.

### What this fork brings

Not one fix but a long line of them: days of work, much of it around the clock,
across every one of those codebases, more than 300 measured runs on the same
RTX PC, and each fault chased towards its cause before the next build. In rendering, in
speed, in the picture and in simply being able to play it:

**Rendering fixes**

- **Draws no longer skipped on NVIDIA.** NVIDIA caps the view heap below what
  the title asks for; thousands of draws a frame were dropped, the screen
  rarely updated and the character jumped from place to place. The pool of
  descriptor slots was reworked until almost none were.
- **Menus, loading screens and subtitles on Series S**, black until then (the
  interface plane laid over the game), and **faces that move** (their network
  carried through as integers): ported from fxceless's pull requests 1189 and
  927 and made to work on this card.
- **The intro video without flicker**: its frames came out of order.
- **Black blobs gone**: a single bad number from a shader, spread by blur and
  the upscaler into patches on faces and in the air, is caught where it is
  written.
- **White, hazy rooms explained and tamed**: the title's ray tracing was
  running with its structure builder off, so every ray missed. Which passes
  can be left out without filling the picture with rainbow glitter was worked
  out pass by pass.
- **The ray-tracing structure builder running on NVIDIA**, on CGBJ's renderer:
  the draws dropped for it went from thousands a frame to one.
- **White-outs with black holes further into the game** followed up in frames
  captured in play: thousands of draws a frame were being dropped there for
  that same missing structure.

**Speed**

- **Memory compares moved to the card**: 11 to about 22 frames a second on the
  base of the time.
- **Settings measured, not guessed**: one switch at a time, on the same scene,
  run after run.
- **The base itself chosen by measurement**: the same rooms went from 15-17
  frames a second to 26-30, at a higher resolution.
- **The 30 frames a second were the title's own frame interval**, not the
  layer's limit: found, and lifted.

**Picture and frames**

- **DLSS in place of the title's upscaler**, with its model and mode to choose.
- **DLSS frame generation with up to six frames shown for each one rendered**,
  switched and changed while playing, without a restart, once it was on at the
  start or made ready with `-FrameGenReady` (foxhound's is 2x, set at the start). By Streamline's own count it shows exactly 2, 4 and 6.
- **Why frame generation showed nothing on a full 12 GB card**, found and
  fixed: the card's memory is now shared out so that it has room.
- **The frame rate at the top left of the picture**: frames rendered a second
  and, with frame generation, frames shown (`FPS: 28.4  FG: 170.4`).

**Playing it**

- **The F1 settings menu**, in every build: DLSS, frame generation, frame rate
  cap, console profile, picture size, the light estimates and the main speed
  switches, saved to `victory-settings.txt` and applied at the next start
  ("SAVE AND RESTART NOW" does that for you, "SAVE AND CLOSE GAME" saves and
  closes the game; lines marked LIVE change at once).
- **The F3 stats panel**, in every build: frame rate and frame time, frames
  shown with frame generation, draws, how busy the GPU and the submitting
  thread are, copies, RAM and VRAM. The menu switches it too.
- **Open water without dark blocks.** Two of the title's water light programs
  run on 32-lane cards only in a form that left whole tiles of the sea dark
  (around boats, along shores, under bridges) and cost about 15 ms of the
  card a frame. They are left out there: no blocks and 30 fps instead of 25
  on the first boat ride (RTX 5070), with water that is darker and bluer.
  WATER LIGHT in the menu (`VICTORY_WATER_LIGHT=1`) runs them again.
  `--set VICTORY_WATER_VOLUME_PORTALS=1` separately enables an experimental
  lowering for the volume-portals compute shader on 32-lane hosts. An explicit
  `VICTORY_WAVE_WIDE` setting takes precedence.
- **The screen stays on with a pad in hand.** The title's pad input arrives
  through GameInput's synthetic pad, which the system's activity timer never
  counts, so Windows turned the picture off mid-session on its display
  timeout. A display and sleep request is now held for the whole run
  (`VICTORY_KEEP_AWAKE=0` leaves the power plan alone).
- **One command to play**: the launcher builds the layer the first time and
  applies what the menu saved.
- **`Get-NVIDIA-DLSS.cmd`**: the eight NVIDIA files that are loaded, about
  70 MB, taken out of NVIDIA's 263 MB release without downloading the rest.
  NVIDIA's licence does not let a repository carry them, so they come from
  NVIDIA.

**Tested, not assumed**

- Every pull request sent here was read line by line and, where it touched the
  game, built and run on this card before it was merged: ten so far.

Where each of these is today: this fork's own code in this tree is the F1
menu, the stats panel in every build, the water light switch, frame
generation from 2x to 6x with its live switching and memory handling, the
lifted frame rate cap, the frame rate line, the launcher and the NVIDIA file
fetcher. The foxhound line carries the descriptor slots, the
compares on the card, the interface plane and the face network in its own
form. The black-blob scrub, the graphics card picker and the ray-tracing
builder path are in this repository's history, and come over as this base
turns out to need them.

### The base since 2026-11-26: foxhound

On 2026-11-26 this fork moved onto
[readmet3xt-lab/foxhound](https://github.com/readmet3xt-lab/foxhound)
(`02fc18a`, GPL-3.0-or-later). On the same PC it ran the same rooms at close to
twice the frame rate of what this fork had, at a higher resolution, so its
tree is now this one's, with its history kept, and this fork's own additions
are on top. What foxhound is and how it got there is in its own README, kept as
[docs/README-nvidia.md](docs/README-nvidia.md); its measurements are in
[docs/findings.md](docs/findings.md).

What foxhound brings:

- the Series X profile at a native 2560x1440;
- DLSS Super Resolution and DLSS Frame Generation through NVIDIA Streamline,
  loaded when the game runs (nothing of NVIDIA's is needed to build);
- an estimate of indirect light and of reflections in place of the title's ray
  tracing, and fewer stalls at scene cuts.

What this fork has on top of it is under
[What this fork brings](#what-this-fork-brings) above.

## Where it stands

Tested on one PC: Windows 11, Ryzen 7 9800X3D, 64 GB RAM, **GeForce RTX 5070
12 GB**; the title's Xbox Series build v1.0.2.1, Series X profile, 2560x1440
output, DLSS Quality. Frame rates are the layer's own count, in the opening
rooms.

| | |
|---|---|
| Opening rooms | mostly 26-30 frames a second rendered (33-38 ms a frame) |
| Frame generation | 2x to 6x on top of that: by Streamline's own count, exactly 2, 4 and 6 frames shown for each one rendered |
| Device losses, crashes | none in the measured runs |
| Before this base (Series S, 720p to 1080p by DLSS) | 15-17 frames a second in the same rooms |

foxhound's own measurements, on an RTX 4070 SUPER, are in its README.

What is known to be wrong:

- **No ray tracing.** The title's own is off (`VICTORY_BVH_BUILDER=1`, or the
  menu's RAY TRACING, turns it on: slow and with a broken picture on this
  base). An estimate stands in for indirect light and reflections.
- **Frame generation needs room in the card's memory.** The layer fills the
  card with textures up to its budget; with frame generation on from the start
  the launcher holds a fifth of the budget back (a little less while it is only
  ready), so a few more textures can come late. Switched on from the menu on a
  full 12 GB card it can still say that memory is past the budget; it then
  runs, perhaps unevenly.
- **Frames are only generated while the game's window has the focus**, and
  about a second passes after a change before they come.
- **The first run of every new build stutters** while the driver compiles
  pipelines (foxhound's README, *Warming up*, says how to make them ahead).
- "SAVE AND RESTART NOW" can leave the old game's process behind without a
  window; it goes when the PC restarts.
- What foxhound lists as wrong (the heat-haze pass left out, hitches in
  cutscenes) applies here too.

## How to run it

You need Windows 10 or 11 (x64), a CPU with AVX2, 32 GB of RAM or more, an
SSD, an NVIDIA GeForce RTX card with a recent driver (RTX 40 or later for frame
generation, with hardware-accelerated GPU scheduling on; more than 2x needs an
RTX 50), [Rust](https://rustup.rs) (the toolchain is pinned), the Visual Studio
Build Tools with "Desktop development with C++", and **your own dump** of the
title's Xbox Series build v1.0.2.1 (the folder with
`game_scarlett_master.exe`).

The translated shaders need a D3D12 runtime and GPU driver that support Shader
Model 6.6 with directly indexed descriptor heaps. Parts of the world drawn with
mesh shaders also require GPU support (`D3D12_OPTIONS7`). GeForce RTX 20 series
and later have this feature. GeForce GTX 10 series cards lack it even with the
Agility SDK installed.

```powershell
git clone https://github.com/trustno1-coder/VIctory-NVIDIA
cd VIctory-NVIDIA
copy victory.example.toml victory.toml      # then set game_dir to your dump's folder, outside this one
.\Get-NVIDIA-DLSS.cmd                        # once: NVIDIA's DLSS and frame generation files, about 70 MB
.\Get-D3D12.cmd                              # once, Windows 10 only: Microsoft's newer Direct3D 12 runtime, about 22 MB
scripts\play-nvidia.ps1 -Exe 'D:\Games\MyDump\game_scarlett_master.exe'
```

The first start builds the layer (a few minutes). `Get-NVIDIA-DLSS.cmd` gets
NVIDIA's files from
[NVIDIA-RTX/Streamline](https://github.com/NVIDIA-RTX/Streamline) into
`nvidia-sdk\` (git-ignored). They are NVIDIA's, under NVIDIA's licences, which
are saved beside them; this repository does not carry them and may not. Nothing
is downloaded unless you run that file; `VICTORY_STREAMLINE_DIR` names another
folder if you have the Streamline SDK already.

`scripts\play-nvidia.ps1` is the launcher for a build of your own; its options:

| Option | What |
|---|---|
| *(none)* | Series X profile, 2560x1440, DLSS Quality, no frame rate cap, frame generation ready but off |
| `-FrameGen`, `-FrameGenX 4` | frame generation on from the start, 2 to 6 frames shown for each one rendered |
| `-Dlss off` / `dlaa` / `balanced` / `performance` | the title's own upscaling, or another DLSS mode |
| `-Fps 60` | a frame rate cap (30 is the title's own) |
| `-SeriesS` | the Series S profile: 1280x720 inside, faster, softer |
| `-Res 1080to1440` / `4k` | scene at 1080p upscaled by the title / the stock 3840x2160 output |
| `-FrameGenReady` | frame generation made ready but off, so the F1 menu can switch it while playing (costs frame rate: ready, frames go through Streamline's swap chain; without it, a change in F1 takes effect at the next start) |
| `-FgType auto` / `dlss` / `fsr` | which frame generation (see the top of this page); FSR 3's DLLs from `VICTORY_FIDELITYFX_DIR`, else `amd-sdk\FidelityFX\bin` here |
| `-Preload` | every shader and the pipelines of earlier runs made before the game starts (once per build or driver; what is done is kept), with a progress window over the title's own splash screen: the step, how far it is, about how long is left, and Skip (or Esc) to start the game at once |
| `-Splash <file or URL>` / `-NoPreloadWindow` | another picture behind the preload's window (a URL is fetched once into `%LOCALAPPDATA%\victory\splash`) / the preload's progress in the console only |
| `-Build diag` | the diagnostics build (slower; captures, timelines, recording time in the F3 panel) |
| `-More @{VICTORY_X='1'}`, `-More VICTORY_X=1` | add or override any switch (the second form where a hashtable cannot be written: PLAY_FRAMEGEN.cmd) |

The script reads F1 settings from `victory-settings.txt` in `VICTORY_HOME`
when set, or in the repository folder by default. Rename that file to restore
the script defaults. To switch to full screen, start the game and run
`.\scripts\fullscreen.ps1` in another window. Alt+Enter toggles borderless
full screen; exclusive full screen isn't used. The launcher prints its
log path at startup. Run `victory.exe config` to see the active save directory.

`Play-MyRig.cmd` (`scripts\play-rig.ps1`) is a wrapper around `victory.exe play`
that checks the PC first (commit room, a game process left behind, fast and slow
cores, the card's memory) and picks the settings for it. Its `-Summary` turns a
run's log into frame rate, stalls and memory numbers, so settings can be compared.
See [docs/rig-launcher.md](docs/rig-launcher.md).

If the menu works but loading a scene closes the game, see the
[Windows memory troubleshooting guide](docs/windows-memory.md). It shows how
to check memory on systems with 32 GB of RAM or GPUs with 8 GB of VRAM.

## How it works, and the findings

- [docs/README-nvidia.md](docs/README-nvidia.md): foxhound's own README
  (set-up by hand, warming up, its switches).
- [docs/troubleshooting.md](docs/troubleshooting.md): common errors and what
  to do about them.
- [docs/architecture.md](docs/architecture.md): the layer's parts.
- [docs/findings.md](docs/findings.md): measurements behind the choices.
- [docs/dlss.md](docs/dlss.md): DLSS and Frame Generation.
- [docs/unified-memory-classes.md](docs/unified-memory-classes.md): copy-back
  by memory class (opt-in switches that skip copying back what the title does
  not read).
- [docs/linux-proton.md](docs/linux-proton.md): building on Linux and first
  runs under Proton (experimental).
- [docs/fork-ray-tracing.md](docs/fork-ray-tracing.md): the title's ray tracing
  and the light estimate.
- [docs/asset-policy.md](docs/asset-policy.md): what may and may not be in this
  repository.
- [docs/crash-addresses.md](docs/crash-addresses.md): the stops seen most often,
  by their address in `crashes.log`, with what is known of each.

## Credits

A tree of other people's work with a little on top; the history is kept.

- **[foxhound](https://github.com/readmet3xt-lab/foxhound)** by
  readmet3xt-lab: the base of this fork since 2026-11-26, and through it:
- **[VIctory](https://github.com/Marvisak/VIctory)** by Marvisak and its
  contributors: the loader, the runtime services, the Direct3D 12 back end and
  the shader recompiler.
- **[fxceless/victory-fork](https://github.com/fxceless/victory-fork)**,
  **[avatarmanz/VIctory-7900XTX](https://github.com/avatarmanz/VIctory-7900XTX)**,
  **[codec-d/cool_fox](https://github.com/codec-d/cool_fox)**,
  **[DexNom/VIctory](https://github.com/DexNom/VIctory)**,
  **[Belobug/VIctory-Belobug-AMD](https://github.com/Belobug/VIctory-Belobug-AMD)**
  and the others foxhound's README names.
- Everyone who sent pull requests to this fork before the move; that work is
  in the history, on the branch that was `main` until then.
- Testing save sharing (F1 > EXPORT SAVE / IMPORT SAVE) with their own saves, in
  [discussion #520](https://github.com/trustno1-coder/VIctory-NVIDIA/discussions/520):
  [DueTonight](https://github.com/DueTonight) and
  [mikan123pro](https://github.com/mikan123pro).
- NVIDIA Streamline, DLSS and Reflex are NVIDIA's; they are loaded at run time
  from a folder you supply.
- Much of this fork's code was written with
  [Claude Code](https://claude.com/claude-code).

## License

GPL-3.0-or-later, as VIctory and foxhound. See [LICENSE](LICENSE); the one file
that is not covered is named in [docs/asset-policy.md](docs/asset-policy.md).
