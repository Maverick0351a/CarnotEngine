# Windows and the device-local budget, and the separation exceptions

Windows are copies of title memory outside any buffer object: vertex and index streams, constants
and everything else a draw reads from the title's own allocator. This note is about their
device-local budget, what is charged to it, and the exception switches that weaken the separation.

## 1. The budget

A window's device-local side is admitted by `shadow::window_admission`, before any buffer is
allocated:

- `window_card_most`: `VICTORY_CARD_WINDOWS_MB` if set; unset, a share of the card's budget from
  `default_window_card_mb` (none below an 8 GiB local budget, 9% of it capped at 1024 MiB up to
  12 GiB, 2560 MiB above that, 5120 MiB from 20 GiB);
- `window_line`: `window_card_percent(budget)` (`VICTORY_CARD_WINDOWS_PERCENT`, clamped 50..97;
  default 80/89/91 by card size) of the budget, less what the texture queue keeps free for card
  copies of title buffers and for render targets not yet made (`shadow::card_room_kept` +
  `resource::targets_room_kept`), capped at the texture queue's own line
  (`resource::room_line`), and never under four fifths of the budget (or the percent, if less);
- `resource::card_copy_fits`: the card's use plus this side must fit under its line;
- `WINDOW_CARD_BYTES`: the bytes of device-local window sides alive must stay under
  `window_card_most`.

A window gets no device-local side this frame when `card_late` is on and it has not been asked
for in two or more frames; that is a performance policy, not a refusal, and it does not put the
window on the direct path (the window stays a system-memory copy until the late policy decides).

## 2. What is charged to the budget

Only a device-local side is charged to `WINDOW_CARD_BYTES` and given back when the copy goes.
This was a defect fixed in this work: a window's second system-memory side (`VICTORY_WINDOWS_OWN`)
used to be charged to the same counter, so a system-memory fallback could consume the windows' VRAM
budget and refuse later windows their device-local side. A second side is system memory: it is
counted in the placement ledger (`residency::Fallback`), not against the device-local budget, and
`Shadow::drop` only gives back what a device-local side took (`Shadow::fallback` marks the
difference).

The by-address arenas (`shadow::by_address`, the title's memory addressed by raw shader
addresses) keep their own counter `ARENA_CARD_BYTES` and cap `arena_card_most`
(`VICTORY_MEMORY_CARD_MB`, 4096 MiB default). They are not charged to the windows' budget: this
tree already had that separation before this work (`take_under`/`ARENA_CARD_BYTES`), and it is
kept.

## 3. Exception matrix

| Switch | Default | What it weakens |
|---|---|---|
| `VICTORY_CARD_ALL` | off | every title buffer's copy gets a second system-memory side instead of a single side |
| `VICTORY_WINDOWS_OWN` | off | windows get a second system-memory side (and now correctly do not consume the window VRAM budget) |
| `VICTORY_WINDOWS_BAR_MB`, `VICTORY_SEND_BAR`, `VICTORY_WC_BAR` | off | CPU-mapped VRAM: the CPU writes GPU memory through the bus |
| `VICTORY_WC_NO_BACK`, `VICTORY_WC_NO_BACK_MIN_KB` | off | write-combined title memory whose shader writes are not copied back |
| `VICTORY_INPLACE` 1/2 | off | legacy in-place placement wherever the memory can be opened (not the migration policy) |
| `VICTORY_INPLACE` 3+ | off | the migration policy: place only the copies the policy refused a device-local side |
| `VICTORY_INPLACE_VIEW` 1/2 | off | place page-pool windows / title buffers over our own view of their section run |
| `VICTORY_INPLACE_MB` | 4096 | the most title bytes in place at once (opening pins pages) |
| `VICTORY_INPLACE_PROBE` | 0 | the openability probe and census (diagnostics) |
| `VICTORY_PORT_CONSTANTS` | off | renderer port 1: the title's 32-bit graphics heap in place |
| `VICTORY_MEMORY_REPORT` | unset | forces (`=1`) or silences (`=0`) the placement ledger line |

Every one of these is named at startup by `host::say_separation_switches`, with a warning for
the combinations the code documents as unsupported or as placement weakening, so a log states
which exceptions are in force. Nothing is enabled by default; with every switch unset the product
path behaves as at the base commit.

## 4. What the ledger shows for windows

With `VICTORY_MEMORY_REPORT=1` the placement line reports:
- the heap class of every host buffer made, including windows' shared CPU sides and any device-local
  side;
- copies whose GPU-visible side is system memory, alive and total, by reason: a window refused a
  card side by budget, cap or host; a window deliberately late; a window placed directly (not a
  copy at all, reported under the directly-backed counts instead);
- directly backed windows: alive, total, and the refused direct asks by reason.

## 5. What cannot be established here

The budget rules are static and were checked against the tree; WARP establishes the mechanics, not
the arithmetic. Not established without the target NVIDIA hardware:
- whether the card's budget and use the DXGI answer reports correspond to what the driver actually
  lets the process allocate and keep resident;
- the real cost of giving windows a device-local side on a card under memory pressure, and the PCIe
  cost of the windows that stay in system memory (directly placed or copied);
- whether opening a heap on a section run pins pages at a cost that changes the line, and how much
  of a real title's window memory is openable (the census).

## 6. Checks

The workspace check and the CI build/test runs cover the code; `docs/copy-bridges.md` section 10
holds the record. No default was changed: with every switch unset the windows' admission, budget,
line and second-side behaviour are those of the base tree, modulo the second-side accounting fix
described in section 2.
