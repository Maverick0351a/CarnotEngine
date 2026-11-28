# D3D12 resource lifetime and Linux reclaim

The `resource_retention` example submits generated buffer copies and checks every word on readback. It runs without a renderer, a window, or game files. Each process executes four 32 MiB waves and verifies 128 MiB after eight fences. Each fence wait has a three-second timeout. The example logs separate times for allocation, upload, command recording, submission and signal, fence completion, and readback verification.

## Run the resource lifetime control

Build with the workspace's Windows toolchain. On Linux, use the same MSVC target with `cargo xwin build`.

```sh
cargo build --locked --release -p victory-gpu --example resource_retention
```

Start a fresh process for each mode. Use `--small` to compare 64 KiB default buffers with the default 4 MiB buffers. The modes have the same upload, copy and verification work.

| Mode | Default buffer lifetime | Maximum requested default buffer bytes |
| --- | --- | ---: |
| `release` | Create and release a set each wave | 32 MiB |
| `reuse` | Reuse one set after its fence completes | 32 MiB |
| `hold` | Retain every set through the final wave | 128 MiB |

All modes also retain one 32 MiB upload buffer and one 32 MiB readback buffer until all waves finish. The probe records requested live bytes at device initialization, after each verified readback, between waves, after buffer release, after one second idle, and after dropping the device. Local and nonlocal DXGI usage come from the same adapter on which the probe creates its device. A DXGI query failure prints `NA`.

## Observe the Linux cgroup and NVIDIA clients

Use an isolated Wine or Proton prefix, a bounded dedicated cgroup v2 service, and the NVIDIA adapter UUID from `nvidia-smi`. The example takes the first nonsoftware adapter that can create a D3D12 feature-level 12.0 device. Check the printed adapter and the per-client IDs against the intended GPU. A private prefix keeps unrelated Wine processes outside the measurements.

```sh
python3 scripts/sample_resource_retention.py \
    /path/to/wine /path/to/resource_retention.exe release GPU-UUID phases.jsonl
```

The observer uses the probe's `--sync` handshake to hold application state while sampling NVIDIA clients by Linux PID and cgroup membership. Give each run a fresh output filename. Use the service's supervisor to terminate the entire process group if a child or driver call hangs.

Compare requested live bytes with DXGI and per-client driver readings from the same phase. Per-client VRAM includes runtime and device allocations and can use different units and accounting from DXGI. Cgroup charge includes the Wine and observer processes, file cache and kernel memory. It can move independently of both device counters. Releasing the resources, idling with the device present, dropping the device and exiting are separate checkpoints.

## Compare a cgroup soft limit

Pass `--cache-file` to add a fixed 224 MiB clean, disk-backed file read to the same D3D12 workload. Use a new file for each fresh service and make its pages cold before the service reads them. An already cached file can be charged elsewhere. The observer reads 96 MiB before the first wave and schedules a 32 MiB read alongside each wave. It records when each read starts and ends, along with cgroup counter snapshots around the wave. The caller supplies the service limits.

Within a comparison, keep the mode, buffer size, readback checks, driver, file-read schedule, hard limit and swap policy fixed. Use a watermarked treatment and a control with enough headroom for the bounded cache. Verify that the treatment has overlapping file reads, positive direct-reclaim counters and `memory.high` events during completed waves. Review the wave boundaries because the cache read may finish after verification. Reverse the treatment order on repeat. Preserve the console log and raw telemetry and record any non-engaging or incomplete runs separately.

Use the application timeline to compare where elapsed time changes. The Linux observer's monotonic timestamps bracket launch of each wave and receipt of its timing line. The first bracket also includes creating the fixed transfer buffers. The in-process timings give subphase durations. Cgroup counters cover all tasks in the service, so identifying a reclaiming thread requires per-task tracing. Use PSI totals to measure stall time and `memory.events` to count events. Check hard-limit, swap and OOM counters separately. [Linux cgroup v2 memory interface](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory-interface-files) · [DXGI video memory accounting](https://learn.microsoft.com/windows/win32/api/dxgi1_4/nf-dxgi1_4-idxgiadapter3-queryvideomemoryinfo)
