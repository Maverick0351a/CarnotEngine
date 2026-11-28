//! How fast shaders read and write a buffer, by where the buffer lies: the
//! PC's memory (what a host copy of title memory is made in,
//! [`Host::shared_buffer`]), the card's own ([`Host::uav_buffer`], the card's
//! side of a copy), and card memory the CPU maps
//! ([`Host::mapped_card_buffer`], where the host has it). A measurement, not
//! a check: ignored by default. Run it with
//! `cargo test -p victory-gpu --release --lib host::bus -- --ignored --nocapture`.
//! It needs no title files and makes a device queue of its own.
//!
//! Why: where a copy should lie (`crate::shadow` `card_limits`, the windows,
//! `VICTORY_WC_BAR`, `VICTORY_INPLACE`) is a question of what the bus costs
//! on the PC at hand, and the repository held no figure for it. Other trees
//! report 13 against 71 GB/s on one card and 23 against 720 on another.
//!
//! What it does: each of 4,194,304 threads reads (or stores) 64 bytes of its
//! own of a 256 MiB buffer, four times over, between two timestamps of the
//! card. The figure is those bytes over that time. For the card's own memory
//! it is a lower bound: there the threads themselves, not the memory, may be
//! what takes the time.

use super::*;
use windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC;
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

/// The buffer under test.
const SIZE: u64 = 256 << 20;
/// Bytes a thread reads or stores.
const EACH: u64 = 64;
/// Groups of 64 threads along each of two axes: `SIZE / EACH` threads.
const GROUPS: u32 = 256;
/// Dispatches between the two timestamps.
const PASSES: u32 = 4;
/// Timed runs; the median is reported.
const RUNS: usize = 7;

const SHADER: &str = r#"
#define RS "SRV(t0), UAV(u0), RootConstants(num32BitConstants=2, b0)"
ByteAddressBuffer from : register(t0);
RWByteAddressBuffer to : register(u0);
cbuffer c : register(b0) { uint row; uint stores; };
[RootSignature(RS)]
[numthreads(64, 1, 1)]
void main(uint3 id : SV_DispatchThreadID) {
    uint thread = id.x + id.y * row;
    uint at = thread * 64;
    if (stores != 0) {
        // 64 bytes of the buffer under test, by this thread alone.
        uint4 v = uint4(thread, at, ~thread, 0x9e3779b9u * thread);
        to.Store4(at, v);
        to.Store4(at + 16, v.yzwx);
        to.Store4(at + 32, v.zwxy);
        to.Store4(at + 48, v.wxyz);
    } else {
        // 64 bytes of the buffer under test, and a word of what they were
        // into a small buffer in the card's memory, so that they are read.
        uint4 v = from.Load4(at) ^ from.Load4(at + 16) ^ from.Load4(at + 32) ^ from.Load4(at + 48);
        to.Store((thread & 0x3fff) * 4, v.x ^ v.y ^ v.z ^ v.w);
    }
}
"#;

struct Rig {
    queue: ID3D12CommandQueue,
    allocator: ID3D12CommandAllocator,
    list: ID3D12GraphicsCommandList,
    fence: ID3D12Fence,
    event: HANDLE,
    sent: u64,
    root: ID3D12RootSignature,
    pipeline: ID3D12PipelineState,
    stamps: ID3D12QueryHeap,
    back: ID3D12Resource,
    /// Ticks of the card's clock a second.
    frequency: f64,
    /// A small buffer in the card's memory: what reads leave their word in,
    /// and what stands in for the source while storing.
    small: ID3D12Resource,
}

impl Rig {
    fn new(host: &Host) -> windows::core::Result<Rig> {
        let code = compile(SHADER, windows::core::s!("main"), windows::core::s!("cs_5_1"))?;
        let small = host.uav_buffer(1 << 16).ok_or_else(windows::core::Error::empty)?;
        // SAFETY: plain object creation on the host's device; the shader's
        // bytes hold its root signature.
        unsafe {
            let device = &host.device;
            let queue: ID3D12CommandQueue = device.CreateCommandQueue(&D3D12_COMMAND_QUEUE_DESC {
                Type: D3D12_COMMAND_LIST_TYPE_DIRECT,
                ..Default::default()
            })?;
            let allocator: ID3D12CommandAllocator = device.CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT)?;
            let list: ID3D12GraphicsCommandList = device.CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, &allocator, None)?;
            list.Close()?;
            let root: ID3D12RootSignature = device.CreateRootSignature(0, &code)?;
            let pipeline: ID3D12PipelineState = device.CreateComputePipelineState(&D3D12_COMPUTE_PIPELINE_STATE_DESC {
                pRootSignature: std::mem::transmute_copy(&root),
                CS: D3D12_SHADER_BYTECODE { pShaderBytecode: code.as_ptr().cast(), BytecodeLength: code.len() },
                ..Default::default()
            })?;
            let mut stamps: Option<ID3D12QueryHeap> = None;
            device.CreateQueryHeap(
                &D3D12_QUERY_HEAP_DESC { Type: D3D12_QUERY_HEAP_TYPE_TIMESTAMP, Count: 2, NodeMask: 0 },
                &mut stamps,
            )?;
            let mut back: Option<ID3D12Resource> = None;
            device.CreateCommittedResource(
                &D3D12_HEAP_PROPERTIES { Type: D3D12_HEAP_TYPE_READBACK, ..Default::default() },
                D3D12_HEAP_FLAG_NONE,
                &D3D12_RESOURCE_DESC {
                    Dimension: D3D12_RESOURCE_DIMENSION_BUFFER,
                    Width: 16,
                    Height: 1,
                    DepthOrArraySize: 1,
                    MipLevels: 1,
                    SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                    Layout: D3D12_TEXTURE_LAYOUT_ROW_MAJOR,
                    ..Default::default()
                },
                D3D12_RESOURCE_STATE_COPY_DEST,
                None,
                &mut back,
            )?;
            Ok(Rig {
                frequency: queue.GetTimestampFrequency()? as f64,
                queue,
                allocator,
                list,
                fence: device.CreateFence(0, D3D12_FENCE_FLAG_NONE)?,
                event: CreateEventW(None, false, false, None)?,
                sent: 0,
                root,
                pipeline,
                stamps: stamps.ok_or_else(windows::core::Error::empty)?,
                back: back.ok_or_else(windows::core::Error::empty)?,
                small,
            })
        }
    }

    /// [`PASSES`] dispatches over `buffer`, reading it or storing into it:
    /// the card's seconds for them.
    fn run(&mut self, buffer: &ID3D12Resource, stores: bool) -> windows::core::Result<f64> {
        // SAFETY: the list's last run was waited for; live buffers of the
        // sizes the shader reaches (`SIZE`, and 64 KiB for the small one);
        // the fence and the event are this rig's.
        unsafe {
            self.allocator.Reset()?;
            self.list.Reset(&self.allocator, None)?;
            let list = &self.list;
            list.SetComputeRootSignature(&self.root);
            list.SetPipelineState(&self.pipeline);
            let (from, to) = if stores { (&self.small, buffer) } else { (buffer, &self.small) };
            list.SetComputeRootShaderResourceView(0, from.GetGPUVirtualAddress());
            list.SetComputeRootUnorderedAccessView(1, to.GetGPUVirtualAddress());
            let constants = [GROUPS * 64, u32::from(stores)];
            list.SetComputeRoot32BitConstants(2, 2, constants.as_ptr().cast(), 0);
            list.EndQuery(&self.stamps, D3D12_QUERY_TYPE_TIMESTAMP, 0);
            for _ in 0..PASSES {
                list.Dispatch(GROUPS, GROUPS, 1);
            }
            list.EndQuery(&self.stamps, D3D12_QUERY_TYPE_TIMESTAMP, 1);
            list.ResolveQueryData(&self.stamps, D3D12_QUERY_TYPE_TIMESTAMP, 0, 2, &self.back, 0);
            list.Close()?;
            self.queue.ExecuteCommandLists(&[Some(list.cast()?)]);
            self.sent += 1;
            self.queue.Signal(&self.fence, self.sent)?;
            self.fence.SetEventOnCompletion(self.sent, self.event)?;
            WaitForSingleObject(self.event, 60_000);
            host_gone(&self.fence)?;
            let mut data = std::ptr::null_mut();
            self.back.Map(0, None, Some(&mut data))?;
            let stamps = data.cast::<[u64; 2]>().read_unaligned();
            self.back.Unmap(0, None);
            Ok(stamps[1].saturating_sub(stamps[0]) as f64 / self.frequency)
        }
    }

    /// GB/s of [`Rig::run`], the median of [`RUNS`] after one run that is
    /// not counted.
    fn rate(&mut self, buffer: &ID3D12Resource, stores: bool) -> windows::core::Result<f64> {
        self.run(buffer, stores)?;
        let mut seconds = Vec::with_capacity(RUNS);
        for _ in 0..RUNS {
            seconds.push(self.run(buffer, stores)?);
        }
        seconds.sort_by(f64::total_cmp);
        let bytes = (SIZE * u64::from(PASSES)) as f64;
        Ok(bytes / seconds[RUNS / 2].max(1e-9) / 1e9)
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        // SAFETY: this rig's own event.
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.event);
        }
    }
}

/// An error if the fence says the device is gone (a completed value of
/// `u64::MAX`), so that a lost device is not read as a fast card.
fn host_gone(fence: &ID3D12Fence) -> windows::core::Result<()> {
    // SAFETY: a live fence.
    if unsafe { fence.GetCompletedValue() } == u64::MAX {
        return Err(windows::core::Error::empty());
    }
    Ok(())
}

/// What the host says of its memory: (one pool for the CPU and the card,
/// and that pool cache coherent).
fn architecture(host: &Host) -> Option<(bool, bool)> {
    let mut data = D3D12_FEATURE_DATA_ARCHITECTURE::default();
    // SAFETY: a plain query into a struct of its own size.
    unsafe {
        host.device
            .CheckFeatureSupport(D3D12_FEATURE_ARCHITECTURE, (&raw mut data).cast(), size_of_val(&data) as u32)
            .ok()?;
    }
    Some((data.UMA.as_bool(), data.CacheCoherentUMA.as_bool()))
}

/// The CPU's side of a mapping of [`SIZE`] bytes at `data`: what a copy of
/// that many bytes into it takes (what a refresh does), and a copy of
/// [`READ`] bytes out of it (what a landing would do, if it read the
/// mapping and did not have the card copy the bytes down). Said, not
/// checked. The mapping is written whole before anything is timed, so that
/// every page of it is there.
fn cpu_side(name: &str, data: *mut u8) {
    /// Bytes copied out: little, for a mapping whose reads cross the bus.
    const READ: usize = 8 << 20;
    let source = vec![0x5au8; SIZE as usize];
    let mut out = vec![0u8; READ];
    // SAFETY: the buffer's own mapping, `SIZE` bytes, and vectors of ours
    // of the sizes copied.
    let (into, out_of) = unsafe {
        std::ptr::copy_nonoverlapping(source.as_ptr(), data, SIZE as usize);
        let started = std::time::Instant::now();
        std::ptr::copy_nonoverlapping(source.as_ptr(), data, SIZE as usize);
        let into = started.elapsed().as_secs_f64();
        let started = std::time::Instant::now();
        std::ptr::copy_nonoverlapping(data.cast_const(), out.as_mut_ptr(), READ);
        (into, started.elapsed().as_secs_f64())
    };
    std::hint::black_box(&out);
    eprintln!(
        "  {name}: the CPU copies into it at {:.1} GB/s and out of it at {:.2} GB/s",
        SIZE as f64 / into.max(1e-9) / 1e9,
        READ as f64 / out_of.max(1e-9) / 1e9
    );
}

#[test]
#[ignore = "a measurement on the card: run it by name with --ignored --nocapture"]
fn shader_reads_and_stores_by_where_a_buffer_lies() {
    let Some(host) = host() else {
        eprintln!("no host GPU");
        return;
    };
    let mut rig = match Rig::new(host) {
        Ok(rig) => rig,
        Err(e) => {
            eprintln!("no rig: {e}");
            return;
        }
    };
    match architecture(host) {
        Some((one_pool, coherent)) => eprintln!(
            "the host: {}; card memory the CPU maps (a resizable BAR): {}",
            match (one_pool, coherent) {
                (false, _) => "the card has memory of its own",
                (true, false) => "one pool for the CPU and the card, not cache coherent",
                (true, true) => "one pool for the CPU and the card, cache coherent",
            },
            if host.mapped_card_memory() { "yes" } else { "no" }
        ),
        None => eprintln!("the host does not say what its memory is"),
    }
    eprintln!(
        "{} MiB, {} bytes a thread, {} passes, the median of {} runs",
        SIZE >> 20,
        EACH,
        PASSES,
        RUNS
    );
    let mut rates: Vec<(&str, f64, f64)> = Vec::new();
    let mut measure = |name: &'static str, buffer: Option<ID3D12Resource>, rig: &mut Rig| {
        let Some(buffer) = buffer else {
            eprintln!("  {name:<44} not to be had on this host");
            return;
        };
        match (rig.rate(&buffer, false), rig.rate(&buffer, true)) {
            (Ok(reads), Ok(stores)) => {
                eprintln!("  {name:<44} shaders read {reads:>7.1} GB/s, store {stores:>7.1} GB/s");
                rates.push((name, reads, stores));
            }
            (reads, stores) => eprintln!("  {name:<44} failed: {:?} {:?}", reads.err(), stores.err()),
        }
    };
    // The PC's memory, as a host copy has it; its pages written first, so
    // that every one of them is there.
    let pc = host.shared_buffer_now(SIZE).map(|(buffer, data)| {
        cpu_side("the PC's memory", data);
        buffer
    });
    measure("the PC's memory (a host copy, pool L0)", pc, &mut rig);
    measure("the card's memory (the card's side of a copy)", host.uav_buffer(SIZE), &mut rig);
    let mapped = host.mapped_card_buffer(SIZE, true).map(|(buffer, data)| {
        cpu_side("card memory the CPU maps", data);
        buffer
    });
    measure("card memory the CPU maps (GPU_UPLOAD)", mapped, &mut rig);
    if let (Some(pc), Some(card)) = (rates.first(), rates.get(1)) {
        eprintln!(
            "the card's memory against the PC's: reads {:.1}x, stores {:.1}x (the first figure of each pair is a lower bound)",
            card.1 / pc.1.max(1e-9),
            card.2 / pc.2.max(1e-9)
        );
    }
    assert_eq!(u64::from(GROUPS) * u64::from(GROUPS) * 64 * EACH, SIZE, "every thread has its 64 bytes");
}
