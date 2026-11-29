//! An upscaling when neither DLSS nor the title's FidelityFX can do it: the
//! colour input's render-size region, sampled bilinearly into the whole
//! output, by a compute pass at the upscaling's place in the title's list.
//!
//! `victory_hle::modules::fidelityfx` makes the title's context smaller than
//! asked when DLSS takes its upscalings (its shipping FSR4 has only the
//! Series S tables); on a dispatch DLSS then refuses, the title's own
//! FidelityFX cannot run at the size asked, and nothing ran: the output kept
//! its last frame. This keeps the picture moving, unsharpened and without
//! temporal accumulation.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use windows::Win32::Graphics::Direct3D::Fxc::D3DCompile;
use windows::Win32::Graphics::Direct3D::ID3DBlob;
use windows::Win32::Graphics::Direct3D12::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::core::s;

use crate::host::Host;
use crate::streamline::{COLOUR, OUTPUT, Upscale};

const SOURCE: &str = r#"
#define RS "RootConstants(num32BitConstants=8, b0), DescriptorTable(SRV(t0), UAV(u0)), StaticSampler(s0, filter=FILTER_MIN_MAG_MIP_LINEAR, addressU=TEXTURE_ADDRESS_CLAMP, addressV=TEXTURE_ADDRESS_CLAMP)"
Texture2D<float4> source : register(t0);
RWTexture2D<float4> output : register(u0);
SamplerState smooth_ : register(s0);
cbuffer Sizes : register(b0) {
    float2 scale; // the render region over the source texture
    uint2 size;   // the output
    // Half a texel inside the render region: nothing past it is blended in.
    float2 low;
    float2 high;
};
[RootSignature(RS)]
[numthreads(8, 8, 1)]
void cs(uint3 id : SV_DispatchThreadID) {
    if (any(id.xy >= size)) return;
    float2 uv = clamp((float2(id.xy) + 0.5) / float2(size) * scale, low, high);
    output[id.xy] = source.SampleLevel(smooth_, uv, 0);
}
"#;

/// Upscalings recorded at once: a slot's two views are written again only
/// after this many more, long after the frame that read them has run.
const RING: u32 = 32;

struct Pass {
    root: ID3D12RootSignature,
    pso: ID3D12PipelineState,
    views: ID3D12DescriptorHeap,
    step: u32,
    next: u32,
}
// SAFETY: D3D12 objects are free-threaded; `next` is behind the mutex.
unsafe impl Send for Pass {}

static PASS: Mutex<Option<Pass>> = Mutex::new(None);
static RAN: AtomicU64 = AtomicU64::new(0);

fn compile() -> windows::core::Result<ID3DBlob> {
    let mut code: Option<ID3DBlob> = None;
    // SAFETY: the source and names live through the call.
    unsafe {
        D3DCompile(SOURCE.as_ptr().cast(), SOURCE.len(), s!("upscale_fallback"), None, None, s!("cs"), s!("cs_5_1"), 0, 0, &mut code, None)?;
    }
    code.ok_or_else(windows::core::Error::empty)
}

impl Pass {
    fn new(host: &Host) -> windows::core::Result<Pass> {
        let cs = compile()?;
        // SAFETY: the blob's own bytes, alive through the calls.
        unsafe {
            let bytes = std::slice::from_raw_parts(cs.GetBufferPointer().cast::<u8>(), cs.GetBufferSize());
            let root: ID3D12RootSignature = host.device.CreateRootSignature(0, bytes)?;
            let desc = D3D12_COMPUTE_PIPELINE_STATE_DESC {
                pRootSignature: std::mem::transmute_copy(&root),
                CS: D3D12_SHADER_BYTECODE { pShaderBytecode: cs.GetBufferPointer(), BytecodeLength: cs.GetBufferSize() },
                ..Default::default()
            };
            let pso = host.device.CreateComputePipelineState(&desc)?;
            let views = host.device.CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                Type: D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV,
                NumDescriptors: 2 * RING,
                Flags: D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE,
                NodeMask: 0,
            })?;
            let step = host.device.GetDescriptorHandleIncrementSize(D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV);
            Ok(Pass { root, pso, views, step, next: 0 })
        }
    }
}

/// The typed format a texture is read and written as here: its own, or its
/// typeless family's, among those a compute shader can store to without an
/// extra format check. `None` for others (and sRGB, which takes no UAV).
fn store_format(format: DXGI_FORMAT) -> Option<DXGI_FORMAT> {
    Some(match format.0 {
        1 | 2 => DXGI_FORMAT_R32G32B32A32_FLOAT,
        9 | 10 => DXGI_FORMAT_R16G16B16A16_FLOAT,
        23 | 24 => DXGI_FORMAT_R10G10B10A2_UNORM,
        26 => DXGI_FORMAT_R11G11B10_FLOAT,
        27 | 28 => DXGI_FORMAT_R8G8B8A8_UNORM,
        _ => return None,
    })
}

/// The format the colour input is read as (any shader-readable one).
fn read_format(format: DXGI_FORMAT) -> Option<DXGI_FORMAT> {
    store_format(format).or(match format.0 {
        29 | 87 | 91 => Some(format),
        90 => Some(DXGI_FORMAT_B8G8R8A8_UNORM),
        _ => None,
    })
}

/// Records the pass into `list`: `source` (in a shader-readable state) at
/// `render` of its size, into all of `output` (in the unordered access
/// state), at `size`. Whether it was recorded.
pub(crate) fn record(
    host: &Host,
    list: &ID3D12GraphicsCommandList,
    source: &ID3D12Resource,
    render: [u32; 2],
    output: &ID3D12Resource,
    size: [u32; 2],
) -> bool {
    // SAFETY: live resources.
    let (s, o) = unsafe { (source.GetDesc(), output.GetDesc()) };
    let (Some(read), Some(store)) = (read_format(s.Format), store_format(o.Format)) else {
        return false;
    };
    if s.Dimension != D3D12_RESOURCE_DIMENSION_TEXTURE2D || o.Flags & D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS != D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS {
        return false;
    }
    let mut pass = PASS.lock().unwrap_or_else(|e| e.into_inner());
    if pass.is_none() {
        match Pass::new(host) {
            Ok(p) => *pass = Some(p),
            Err(e) => {
                tracing::warn!(error = %e, "fallback upscaling: the pass was not made");
                return false;
            }
        }
    }
    let Some(p) = pass.as_mut() else { return false };
    let slot = p.next % RING;
    p.next = p.next.wrapping_add(1);
    let size = [size[0].min(o.Width as u32), size[1].min(o.Height)];
    let scale = [render[0] as f32 / s.Width as f32, render[1] as f32 / s.Height as f32].map(|v| v.clamp(0.0, 1.0));
    let texels = [s.Width as f32, s.Height as f32];
    let low = texels.map(|t| 0.5 / t);
    let high = [0, 1].map(|i| ((render[i] as f32 - 0.5) / texels[i]).max(low[i]));
    let constants = [
        scale[0].to_bits(),
        scale[1].to_bits(),
        size[0],
        size[1],
        low[0].to_bits(),
        low[1].to_bits(),
        high[0].to_bits(),
        high[1].to_bits(),
    ];
    // SAFETY: an open list, live resources, a slot no frame in flight reads.
    unsafe {
        let cpu = p.views.GetCPUDescriptorHandleForHeapStart();
        let gpu = p.views.GetGPUDescriptorHandleForHeapStart();
        let at = |i: u32| D3D12_CPU_DESCRIPTOR_HANDLE { ptr: cpu.ptr + ((2 * slot + i) * p.step) as usize };
        let srv = D3D12_SHADER_RESOURCE_VIEW_DESC {
            Format: read,
            ViewDimension: D3D12_SRV_DIMENSION_TEXTURE2D,
            Shader4ComponentMapping: D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING,
            Anonymous: D3D12_SHADER_RESOURCE_VIEW_DESC_0 { Texture2D: D3D12_TEX2D_SRV { MipLevels: 1, ..Default::default() } },
        };
        host.device.CreateShaderResourceView(source, Some(&srv), at(0));
        let uav = D3D12_UNORDERED_ACCESS_VIEW_DESC {
            Format: store,
            ViewDimension: D3D12_UAV_DIMENSION_TEXTURE2D,
            Anonymous: D3D12_UNORDERED_ACCESS_VIEW_DESC_0 { Texture2D: D3D12_TEX2D_UAV::default() },
        };
        host.device.CreateUnorderedAccessView(output, None, Some(&uav), at(1));
        list.SetDescriptorHeaps(&[Some(p.views.clone())]);
        list.SetComputeRootSignature(&p.root);
        list.SetPipelineState(&p.pso);
        list.SetComputeRoot32BitConstants(0, 8, constants.as_ptr().cast(), 0);
        list.SetComputeRootDescriptorTable(1, D3D12_GPU_DESCRIPTOR_HANDLE { ptr: gpu.ptr + u64::from(2 * slot * p.step) });
        list.Dispatch(size[0].div_ceil(8), size[1].div_ceil(8), 1);
        // What reads the output next sees all of it.
        list.ResourceBarrier(&[D3D12_RESOURCE_BARRIER {
            Type: D3D12_RESOURCE_BARRIER_TYPE_UAV,
            Flags: D3D12_RESOURCE_BARRIER_FLAG_NONE,
            Anonymous: D3D12_RESOURCE_BARRIER_0 {
                UAV: std::mem::ManuallyDrop::new(D3D12_RESOURCE_UAV_BARRIER { pResource: std::mem::transmute_copy(output) }),
            },
        }]);
    }
    true
}

/// The upscaling `up` done by the pass at its place in the title's list,
/// as DLSS would take it (inputs prepared, the output marked written on the
/// host). Whether it was put there.
pub fn upscale(up: &Upscale) -> bool {
    let (colour, output) = (up.resources[COLOUR].0, up.resources[OUTPUT].0);
    if colour.is_null() || output.is_null() || up.camera.render.contains(&0) || up.camera.output.contains(&0) {
        return false;
    }
    if !crate::resource::is_resource(colour) || !crate::resource::is_resource(output) {
        return false;
    }
    let (render, size) = (up.camera.render, up.camera.output);
    // Addresses, to go to the thread the list is recorded on.
    let (colour_at, output_at) = (colour as usize, output as usize);
    crate::list::external(
        up.list,
        Box::new(move |host_list| {
            let (colour, output) = (colour_at as *const crate::object::Object, output_at as *const crate::object::Object);
            let Some(host) = crate::host::host() else { return false };
            const SHADER_READ: u32 = 0x40; // non-pixel shader resource
            const UNORDERED: u32 = 0x8;
            if crate::external::prepare_input(host_list, colour).is_none() {
                return false;
            }
            let Some((source, read)) = crate::external::host_texture(host_list, colour, SHADER_READ) else { return false };
            let Some((target, write)) = crate::external::host_texture(host_list, output, UNORDERED) else { return false };
            if read & SHADER_READ == 0 || write != UNORDERED {
                return false;
            }
            if !record(host, &host_list.list, &source, render, &target, size) {
                return false;
            }
            crate::external::output_written(output);
            let n = RAN.fetch_add(1, Relaxed) + 1;
            if n == 1 || n.is_power_of_two() {
                tracing::info!(n, ?render, ?size, "fallback upscaling (bilinear) where DLSS took none and the title's own cannot run");
            }
            true
        }),
    )
}

#[cfg(all(test, feature = "diagnostics"))]
mod tests {
    use super::*;

    /// Two texels (red, green) of a 4-wide source, of which the render is
    /// half, over four output pixels: red, blends, green.
    #[test]
    fn the_render_region_is_stretched_over_the_output() {
        let Some(host) = crate::host::host() else {
            eprintln!("skipping: no D3D12 device");
            return;
        };
        let texture = |width: u64, flags| -> ID3D12Resource {
            let mut resource = None;
            let desc = D3D12_RESOURCE_DESC {
                Dimension: D3D12_RESOURCE_DIMENSION_TEXTURE2D,
                Width: width,
                Height: 1,
                DepthOrArraySize: 1,
                MipLevels: 1,
                Format: DXGI_FORMAT_R8G8B8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                Flags: flags,
                ..Default::default()
            };
            // SAFETY: a description and an out pointer of ours.
            unsafe {
                host.device
                    .CreateCommittedResource(
                        &D3D12_HEAP_PROPERTIES { Type: D3D12_HEAP_TYPE_DEFAULT, ..Default::default() },
                        D3D12_HEAP_FLAG_NONE,
                        &desc,
                        D3D12_RESOURCE_STATE_COMMON,
                        None,
                        &mut resource,
                    )
                    .unwrap()
            };
            resource.unwrap()
        };
        let source = texture(4, D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET);
        let output = texture(4, D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS);
        let list = host.new_list().unwrap();
        let cmds = &list.list;
        // SAFETY: an open list and textures of ours.
        unsafe {
            cmds.ResourceBarrier(&[crate::host::transition(&source, D3D12_RESOURCE_STATE_COMMON, D3D12_RESOURCE_STATE_RENDER_TARGET)]);
            let rtv = host.rtv(Some(&source), None);
            let colors = [[1.0, 0.0, 0.0, 1.0], [0.0, 1.0, 0.0, 1.0], [0.0, 0.0, 1.0, 1.0], [0.0, 0.0, 1.0, 1.0]];
            for (i, color) in colors.iter().enumerate() {
                let rect = windows::Win32::Foundation::RECT { left: i as i32, right: i as i32 + 1, top: 0, bottom: 1 };
                cmds.ClearRenderTargetView(rtv, color, Some(&[rect]));
            }
            cmds.ResourceBarrier(&[
                crate::host::transition(&source, D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATE_NON_PIXEL_SHADER_RESOURCE),
                crate::host::transition(&output, D3D12_RESOURCE_STATE_COMMON, D3D12_RESOURCE_STATE_UNORDERED_ACCESS),
            ]);
            assert!(record(host, cmds, &source, [2, 1], &output, [4, 1]));
            cmds.ResourceBarrier(&[crate::host::transition(&output, D3D12_RESOURCE_STATE_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_COPY_SOURCE)]);
            let (buffer, footprint) = crate::capture::read_back(&host.device, cmds, &output).unwrap();
            list.close();
            host.execute(&[&list]);
            host.device.GetDeviceRemovedReason().unwrap();
            let mut mapped = std::ptr::null_mut();
            buffer.Map(0, None, Some(&mut mapped)).unwrap();
            let start = mapped.cast::<u8>().add(footprint.Offset as usize);
            let px: [u8; 16] = std::slice::from_raw_parts(start, 16).try_into().unwrap();
            buffer.Unmap(0, None);
            // At 0.25, 0.75, 1.25 and 1.75 texels into the two-texel region,
            // the ends held half a texel inside it: red, 3:1 red, 3:1 green,
            // green; never the blue past the region.
            let expect = [[255, 0, 0], [191, 64, 0], [64, 191, 0], [0, 255, 0]];
            for (i, e) in expect.iter().enumerate() {
                for c in 0..3 {
                    assert!(px[4 * i + c].abs_diff(e[c]) <= 2, "pixel {i}: {:?}", &px[4 * i..4 * i + 4]);
                }
            }
        }
    }
}
