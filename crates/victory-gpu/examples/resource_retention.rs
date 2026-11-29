//! Independent D3D12 copy workload. See docs/research/resource-retention.md.
use std::io::{self, Write};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_12_0;
use windows::Win32::Graphics::Direct3D12::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows::core::Interface;

const BATCH: usize = 32 << 20;
const WAVES: usize = 4;

struct Event(HANDLE);
impl Drop for Event {
    fn drop(&mut self) {
        // SAFETY: this object owns the event.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn buffer(
    device: &ID3D12Device,
    heap: D3D12_HEAP_TYPE,
    size: usize,
    state: D3D12_RESOURCE_STATES,
) -> anyhow::Result<ID3D12Resource> {
    let mut resource = None;
    // SAFETY: one subresource, valid heap/state pair, initialized out pointer.
    unsafe {
        device.CreateCommittedResource(
            &D3D12_HEAP_PROPERTIES {
                Type: heap,
                CreationNodeMask: 1,
                VisibleNodeMask: 1,
                ..Default::default()
            },
            D3D12_HEAP_FLAG_NONE,
            &D3D12_RESOURCE_DESC {
                Dimension: D3D12_RESOURCE_DIMENSION_BUFFER,
                Width: size as u64,
                Height: 1,
                DepthOrArraySize: 1,
                MipLevels: 1,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Layout: D3D12_TEXTURE_LAYOUT_ROW_MAJOR,
                ..Default::default()
            },
            state,
            None,
            &mut resource,
        )?;
    }
    resource.ok_or_else(|| anyhow::anyhow!("missing buffer"))
}

fn sample(
    adapter: &IDXGIAdapter3,
    phase: &str,
    wave: usize,
    transient_bytes: usize,
    fixed: usize,
    sync: bool,
) -> anyhow::Result<()> {
    let usage = |segment| {
        let mut info = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
        // SAFETY: query on node zero of the selected adapter.
        unsafe { adapter.QueryVideoMemoryInfo(0, segment, &mut info) }
            .map(|_| info.CurrentUsage.to_string())
            .unwrap_or_else(|_| "NA".into())
    };
    println!(
        "SAMPLE {phase} {wave} {transient_bytes} {fixed} {} {}",
        usage(DXGI_MEMORY_SEGMENT_GROUP_LOCAL),
        usage(DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL)
    );
    if sync {
        io::stdout().flush()?;
        let mut ack = String::new();
        io::stdin().read_line(&mut ack)?;
        anyhow::ensure!(ack.trim() == "next", "phase observer disconnected");
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("");
    let sync = args.iter().skip(1).any(|v| v == "--sync");
    let small = args.iter().skip(1).any(|v| v == "--small");
    let size = if small { 64 << 10 } else { 4 << 20 };
    let slots = BATCH / size;
    anyhow::ensure!(
        matches!(mode, "release" | "reuse" | "hold")
            && args.len() == 1 + usize::from(sync) + usize::from(small),
        "usage: resource_retention <release|reuse|hold> [--small] [--sync]"
    );
    // SAFETY: each copy submission completes before its allocator, mappings or buffers are reused.
    unsafe {
        let factory: IDXGIFactory1 = CreateDXGIFactory1()?;
        let mut i = 0;
        let (adapter, device) = loop {
            let adapter = factory.EnumAdapters1(i)?;
            i += 1;
            let desc = adapter.GetDesc1()?;
            let mut device: Option<ID3D12Device> = None;
            if desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32 == 0
                && D3D12CreateDevice(&adapter, D3D_FEATURE_LEVEL_12_0, &mut device).is_ok()
            {
                let end = desc
                    .Description
                    .iter()
                    .position(|v| *v == 0)
                    .unwrap_or(desc.Description.len());
                println!(
                    "ADAPTER {}",
                    String::from_utf16_lossy(&desc.Description[..end])
                );
                break (adapter.cast::<IDXGIAdapter3>()?, device.unwrap());
            }
        };
        let queue: ID3D12CommandQueue = device.CreateCommandQueue(&D3D12_COMMAND_QUEUE_DESC {
            Type: D3D12_COMMAND_LIST_TYPE_COPY,
            ..Default::default()
        })?;
        let allocator: ID3D12CommandAllocator =
            device.CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_COPY)?;
        let list: ID3D12GraphicsCommandList =
            device.CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_COPY, &allocator, None)?;
        list.Close()?;
        let fence: ID3D12Fence = device.CreateFence(0, D3D12_FENCE_FLAG_NONE)?;
        let signal = Event(CreateEventW(None, false, false, None)?);
        sample(&adapter, "device", 0, 0, 0, sync)?;
        let upload = buffer(
            &device,
            D3D12_HEAP_TYPE_UPLOAD,
            BATCH,
            D3D12_RESOURCE_STATE_GENERIC_READ,
        )?;
        let back = buffer(
            &device,
            D3D12_HEAP_TYPE_READBACK,
            BATCH,
            D3D12_RESOURCE_STATE_COPY_DEST,
        )?;
        let mut live = Vec::new();
        let mut creates = 0;
        let mut elapsed = Duration::ZERO;
        let full = D3D12_RANGE {
            Begin: 0,
            End: BATCH,
        };
        let empty = D3D12_RANGE::default();
        for wave in 1..=WAVES {
            let start = Instant::now();
            if mode != "reuse" || live.is_empty() {
                for _ in 0..slots {
                    live.push(buffer(
                        &device,
                        D3D12_HEAP_TYPE_DEFAULT,
                        size,
                        D3D12_RESOURCE_STATE_COMMON,
                    )?);
                    creates += 1;
                }
            }
            let allocated = start.elapsed();
            let destinations = &live[live.len() - slots..];
            let word = |i: usize| (i as u32).wrapping_mul(2654435761) ^ wave as u32;
            let mut ptr = std::ptr::null_mut();
            upload.Map(0, Some(&empty), Some(&mut ptr))?;
            for (i, dst) in std::slice::from_raw_parts_mut(ptr.cast::<u32>(), BATCH / 4)
                .iter_mut()
                .enumerate()
            {
                *dst = word(i);
            }
            upload.Unmap(0, Some(&full));
            let uploaded = start.elapsed();
            let mut copies = [[Duration::ZERO; 3]; 2];
            // Buffers decay to COMMON between ExecuteCommandLists calls on a copy queue.
            for (pass, times) in copies.iter_mut().enumerate() {
                let record = Instant::now();
                allocator.Reset()?;
                list.Reset(&allocator, None)?;
                for (i, dst) in destinations.iter().enumerate() {
                    let offset = (i * size) as u64;
                    if pass == 0 {
                        list.CopyBufferRegion(dst, 0, &upload, offset, size as u64);
                    } else {
                        list.CopyBufferRegion(&back, offset, dst, 0, size as u64);
                    }
                }
                list.Close()?;
                let executable = list.cast()?;
                times[0] = record.elapsed();
                let submit = Instant::now();
                queue.ExecuteCommandLists(&[Some(executable)]);
                let value = (2 * wave - 1 + pass) as u64;
                queue.Signal(&fence, value)?;
                times[1] = submit.elapsed();
                let wait = Instant::now();
                fence.SetEventOnCompletion(value, signal.0)?;
                anyhow::ensure!(
                    WaitForSingleObject(signal.0, 3000) == WAIT_OBJECT_0
                        && fence.GetCompletedValue() == value,
                    "fence {value} failed"
                );
                times[2] = wait.elapsed();
            }
            let verify = Instant::now();
            back.Map(0, Some(&full), Some(&mut ptr))?;
            let mismatch = std::slice::from_raw_parts(ptr.cast::<u32>(), BATCH / 4)
                .iter()
                .enumerate()
                .position(|(i, &v)| v != word(i));
            back.Unmap(0, Some(&empty));
            anyhow::ensure!(
                mismatch.is_none(),
                "wave {wave}, first wrong word {mismatch:?}"
            );
            let verified = verify.elapsed();
            elapsed += start.elapsed();
            println!(
                "TIMING {wave} {} {} {} {} {} {} {} {} {}",
                allocated.as_micros(),
                (uploaded - allocated).as_micros(),
                copies[0][0].as_micros(),
                copies[0][1].as_micros(),
                copies[0][2].as_micros(),
                copies[1][0].as_micros(),
                copies[1][1].as_micros(),
                copies[1][2].as_micros(),
                verified.as_micros()
            );
            sample(
                &adapter,
                "verified",
                wave,
                live.len() * size,
                2 * BATCH,
                sync,
            )?;
            let start = Instant::now();
            if mode == "release" {
                live.clear();
            }
            elapsed += start.elapsed();
            sample(
                &adapter,
                "between",
                wave,
                live.len() * size,
                2 * BATCH,
                sync,
            )?;
        }
        drop((live, upload, back));
        sample(&adapter, "released", WAVES, 0, 0, sync)?;
        std::thread::sleep(Duration::from_secs(1));
        sample(&adapter, "idle", WAVES, 0, 0, sync)?;
        device.GetDeviceRemovedReason()?;
        drop((list, allocator, queue, fence, signal, device));
        sample(&adapter, "device_dropped", WAVES, 0, 0, sync)?;
        println!(
            "RESULT {mode} {creates} {} {} {}",
            2 * WAVES,
            BATCH * WAVES,
            elapsed.as_micros()
        );
    }
    Ok(())
}
