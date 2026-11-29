//! The exposure DLSS is given when the title gives none.
//!
//! The title's FidelityFX upscaling runs with automatic exposure, and so did
//! DLSS in its place (`use_auto_exposure`). On the title's night scenes that
//! goes wrong: the colour DLSS gets is about 0.005 there (about 5 by day),
//! and dark edges against water come out with saturated orange and green
//! fringes that follow the camera as ghosts (#2117). With automatic exposure
//! off and a fixed `exposure_scale` the fringes go as the scale brings the
//! scene to mid-grey: on a night beach of log-average 0.0055, 792 strongly
//! red pixels in a crop with DLSS's own exposure, 407 at a scale of 3, 156
//! at 10, 155 at 30, 17 at 100; white sparkles from 300, blocks at 3,000.
//!
//! The scale that is right follows the scene: on a second night shore, of
//! log-average about 0.0026, the scene brought to a grey of 0.25 (a scale of
//! about 95) left 142 to 168 strongly coloured pixels of the 2,446 to 2,561
//! with DLSS's own exposure, a grey of 0.15 left 265, 0.35 left 318 with
//! white sparkles beginning, and 0.5 left 453 to 641 with more of them.
//!
//! So the scene is measured here and DLSS told the scale that brings its
//! log-average to [`KEY`]: a grid of single texels of the colour is copied
//! into a buffer the CPU reads a few upscalings later ([`Meter`]). No shader
//! and no state of the title's list is involved, only copies and the two
//! transitions around them. `VICTORY_DLSS_EXPOSURE=0` leaves DLSS its own
//! automatic exposure; a number is the grey the scene is brought to.

use std::ffi::c_void;
use std::sync::Mutex;

use windows::Win32::Graphics::Direct3D12::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::core::Interface;

/// The log-average the scene is brought to: the cleanest of the greys tried
/// on a night shore (the module's numbers). It gives 45 on the night beach,
/// between the 30 and the 100 that were clean there, and 0.05 on a day scene
/// of log-average 5.
pub const KEY: f32 = 0.25;

/// Texels read of the scene, across and down: their log-average is within a
/// tenth of the whole picture's on two night and two day frames.
const GRID: [u32; 2] = [16, 9];
const TEXELS: usize = (GRID[0] * GRID[1]) as usize;
/// Each texel's place in a buffer: D3D12 wants placed footprints 512 bytes apart.
const STEP: u64 = D3D12_TEXTURE_DATA_PLACEMENT_ALIGNMENT as u64;
/// Buffers taken in turn. The one read is the oldest: its copies ran, with
/// any line of submissions the host keeps.
const RING: usize = 8;
/// How much of the way to a new scale one upscaling goes, in stops.
const PACE: f32 = 0.1;
/// The scales DLSS is given: past them the measurement is not believed.
const RANGE: [f32; 2] = [1.0 / 1024.0, 4096.0];

/// The value of a half float.
fn half(h: u16) -> f32 {
    let (sign, exponent, mantissa) = (h >> 15, (h >> 10) & 31, f32::from(h & 1023));
    let value = match exponent {
        0 => mantissa / 1024.0 * 2f32.powi(-14),
        31 if mantissa == 0.0 => f32::INFINITY,
        31 => f32::NAN,
        e => (1.0 + mantissa / 1024.0) * 2f32.powi(i32::from(e) - 15),
    };
    if sign == 0 { value } else { -value }
}

/// The log-average luminance of R16G16B16A16_FLOAT texels; `None` when fewer
/// than half of them are lit (a buffer whose copies have not run reads zero).
/// A lamp of thousands among them moves it little, as it would not a mean.
pub fn log_average(texels: &[[u16; 4]]) -> Option<f32> {
    let lit: Vec<f32> = texels
        .iter()
        .map(|t| 0.2126 * half(t[0]) + 0.7152 * half(t[1]) + 0.0722 * half(t[2]))
        .filter(|l| l.is_finite() && *l > 0.0)
        .collect();
    if lit.len() * 2 < texels.len() || lit.is_empty() {
        return None;
    }
    Some((lit.iter().map(|l| l.max(1e-6).ln()).sum::<f32>() / lit.len() as f32).exp())
}

/// The scale that brings a scene of log-average `average` to `key`.
pub fn scale_for(average: f32, key: f32) -> f32 {
    (key / average).clamp(RANGE[0], RANGE[1])
}

/// One step from the scale in use towards `wanted` ([`PACE`]); the first one
/// is taken whole.
pub fn step(now: Option<f32>, wanted: f32) -> f32 {
    match now {
        Some(now) => (now.ln() + (wanted.ln() - now.ln()) * PACE).exp(),
        None => wanted,
    }
}

/// Where texel `i` of the grid is read in a picture of `size`, in a frame
/// whose turn is `turn`: the middle of its cell, moved by a quarter cell
/// each of four turns so that four frames read sixteen times as many places.
fn place(i: usize, size: [u32; 2], turn: usize) -> [u32; 2] {
    let cell = [i as u32 % GRID[0], i as u32 / GRID[0]];
    let moved = [0.25 + 0.5 * (turn & 1) as f32, 0.25 + 0.5 * ((turn >> 1) & 1) as f32];
    [0, 1].map(|a| (((cell[a] as f32 + moved[a]) * size[a] as f32 / GRID[a] as f32) as u32).min(size[a].saturating_sub(1)))
}

struct Buffer {
    _resource: ID3D12Resource,
    mapped: *const u8,
}

/// The measurement: the buffers the texels are copied into, and the scale.
pub struct Meter {
    buffers: Vec<Buffer>,
    /// Upscalings recorded.
    turn: usize,
    scale: Option<f32>,
}

// SAFETY: D3D12 objects are free-threaded, and the mappings are only read.
unsafe impl Send for Meter {}

static METER: Mutex<Option<Meter>> = Mutex::new(None);

impl Meter {
    fn new(device: &ID3D12Device) -> Option<Meter> {
        let mut buffers = Vec::new();
        for _ in 0..RING {
            let mut made: Option<ID3D12Resource> = None;
            // SAFETY: plain creation and mapping of a readback buffer.
            unsafe {
                device
                    .CreateCommittedResource(
                        &D3D12_HEAP_PROPERTIES { Type: D3D12_HEAP_TYPE_READBACK, ..Default::default() },
                        D3D12_HEAP_FLAG_NONE,
                        &D3D12_RESOURCE_DESC {
                            Dimension: D3D12_RESOURCE_DIMENSION_BUFFER,
                            Width: TEXELS as u64 * STEP,
                            Height: 1,
                            DepthOrArraySize: 1,
                            MipLevels: 1,
                            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                            Layout: D3D12_TEXTURE_LAYOUT_ROW_MAJOR,
                            ..Default::default()
                        },
                        D3D12_RESOURCE_STATE_COPY_DEST,
                        None,
                        &mut made,
                    )
                    .ok()?;
                let resource = made?;
                let mut mapped = std::ptr::null_mut();
                resource.Map(0, None, Some(&mut mapped)).ok()?;
                buffers.push(Buffer { _resource: resource, mapped: mapped.cast() });
            }
        }
        Some(Meter { buffers, turn: 0, scale: None })
    }

    /// The texels of the oldest buffer.
    fn read(&self) -> [[u16; 4]; TEXELS] {
        let from = &self.buffers[self.turn % RING];
        let mut texels = [[0u16; 4]; TEXELS];
        for (i, t) in texels.iter_mut().enumerate() {
            // SAFETY: inside the mapping; the card may be writing these
            // bytes, and any of them make a half float.
            *t = unsafe { from.mapped.add(i * STEP as usize).cast::<[u16; 4]>().read_volatile() };
        }
        texels
    }
}

/// Records the copies of this upscaling's texels on `list` and returns the
/// exposure scale for it: `None` until a measurement has come back, or when
/// the colour is not one read here (DLSS's own automatic exposure then).
///
/// `colour` is in `state` (a state DLSS reads it in) and is left in it;
/// `size` is the part of it the scene is drawn into.
pub fn measured(list: *mut c_void, colour: &ID3D12Resource, state: u32, size: [u32; 2], key: f32) -> Option<f32> {
    // SAFETY: a live texture.
    let desc = unsafe { colour.GetDesc() };
    let float16 = desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT || desc.Format == DXGI_FORMAT_R16G16B16A16_TYPELESS;
    if !float16 || desc.SampleDesc.Count != 1 || size[0] == 0 || size[1] == 0 || size[0] as u64 > desc.Width || size[1] > desc.Height {
        return None;
    }
    let mut meter = METER.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: the title's open list, borrowed for these calls.
    let list = unsafe { ID3D12GraphicsCommandList::from_raw_borrowed(&list) }?;
    if meter.is_none() {
        let mut device: Option<ID3D12Device> = None;
        // SAFETY: a plain query.
        unsafe { list.GetDevice(&mut device) }.ok()?;
        *meter = Meter::new(&device?);
    }
    let meter = meter.as_mut()?;
    if let Some(average) = log_average(&meter.read()) {
        meter.scale = Some(step(meter.scale, scale_for(average, key)));
    }
    let into = &meter.buffers[meter.turn % RING];
    let transition = |before: u32, after: u32| D3D12_RESOURCE_BARRIER {
        Type: D3D12_RESOURCE_BARRIER_TYPE_TRANSITION,
        Flags: D3D12_RESOURCE_BARRIER_FLAG_NONE,
        Anonymous: D3D12_RESOURCE_BARRIER_0 {
            Transition: std::mem::ManuallyDrop::new(D3D12_RESOURCE_TRANSITION_BARRIER {
                // SAFETY: a borrowed pointer; the barrier never releases it.
                pResource: unsafe { std::mem::transmute_copy(colour) },
                Subresource: 0,
                StateBefore: D3D12_RESOURCE_STATES(before as i32),
                StateAfter: D3D12_RESOURCE_STATES(after as i32),
            }),
        },
    };
    let source = D3D12_RESOURCE_STATE_COPY_SOURCE.0 as u32;
    // SAFETY: an open list; live resources; boxes inside the texture and
    // footprints inside the buffer.
    unsafe {
        if state != source {
            list.ResourceBarrier(&[transition(state, source)]);
        }
        let from = D3D12_TEXTURE_COPY_LOCATION {
            pResource: std::mem::transmute_copy(colour),
            Type: D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX,
            Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 { SubresourceIndex: 0 },
        };
        for i in 0..TEXELS {
            let [x, y] = place(i, size, meter.turn);
            let to = D3D12_TEXTURE_COPY_LOCATION {
                pResource: std::mem::transmute_copy(&into._resource),
                Type: D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT,
                Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 {
                    PlacedFootprint: D3D12_PLACED_SUBRESOURCE_FOOTPRINT {
                        Offset: i as u64 * STEP,
                        Footprint: D3D12_SUBRESOURCE_FOOTPRINT {
                            Format: DXGI_FORMAT_R16G16B16A16_FLOAT,
                            Width: 1,
                            Height: 1,
                            Depth: 1,
                            RowPitch: D3D12_TEXTURE_DATA_PITCH_ALIGNMENT,
                        },
                    },
                },
            };
            let texel = D3D12_BOX { left: x, top: y, front: 0, right: x + 1, bottom: y + 1, back: 1 };
            list.CopyTextureRegion(&to, 0, 0, 0, &from, Some(&texel));
        }
        if state != source {
            list.ResourceBarrier(&[transition(source, state)]);
        }
    }
    meter.turn += 1;
    meter.scale
}

/// The scale in use, for the report line.
pub fn scale_now() -> Option<f32> {
    METER.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.scale)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A half float of `value` (values these tests use: exact in 10 bits).
    fn to_half(value: f32) -> u16 {
        if value == 0.0 {
            return 0;
        }
        let exponent = value.abs().log2().floor() as i32;
        let mantissa = ((value.abs() / 2f32.powi(exponent) - 1.0) * 1024.0).round() as u16;
        (u16::from(value < 0.0) << 15) | (((exponent + 15) as u16) << 10) | mantissa
    }

    fn grey(value: f32) -> [u16; 4] {
        [to_half(value), to_half(value), to_half(value), to_half(1.0)]
    }

    #[test]
    fn halves_read_as_their_values() {
        for value in [1.0, 0.5, 0.0078125, 6.0, 8192.0, -2.0] {
            assert_eq!(half(to_half(value)), value);
        }
        assert_eq!(half(0), 0.0);
        assert_eq!(half(1), 2f32.powi(-24));
        assert!(half(0x7c00).is_infinite() && half(0x7e00).is_nan());
    }

    /// A night scene and a day scene, a thousand times apart, both come to
    /// the key: the night beach of #2117 (log-average 0.0055) gets 45.
    #[test]
    fn a_scene_is_brought_to_the_key() {
        let night = log_average(&[grey(0.0078125); TEXELS]).unwrap();
        assert!((scale_for(night, KEY) - 32.0).abs() < 0.01);
        let day = log_average(&[grey(4.0); TEXELS]).unwrap();
        assert!((scale_for(day, KEY) - 0.0625).abs() < 1e-4);
        assert!((scale_for(0.0055, KEY) - 45.45).abs() < 0.1);
        // Past what is believed: the ends of the range.
        assert_eq!(scale_for(1e-9, KEY), RANGE[1]);
        assert_eq!(scale_for(1e9, KEY), RANGE[0]);
    }

    /// A few lamps of thousands in a dark scene move the log-average little
    /// (the bridge at night: most of it 0.01, its largest texel 1,897), where
    /// the mean would be theirs.
    #[test]
    fn lamps_do_not_take_the_average() {
        let mut texels = [grey(0.0078125); TEXELS];
        for t in texels.iter_mut().take(3) {
            *t = grey(2048.0);
        }
        let average = log_average(&texels).unwrap();
        assert!(average > 0.0078125 && average < 0.0078125 * 1.4, "{average}");
    }

    /// A buffer whose copies have not run reads zero, and texels that are
    /// not numbers are left out: no measurement from too few.
    #[test]
    fn unlit_texels_are_no_measurement() {
        assert_eq!(log_average(&[[0; 4]; TEXELS]), None);
        let mut texels = [[0u16; 4]; TEXELS];
        for t in texels.iter_mut().take(TEXELS / 2 - 1) {
            *t = grey(1.0);
        }
        assert_eq!(log_average(&texels), None);
        let mut texels = [grey(1.0); TEXELS];
        texels[0] = [0x7e00, 0x7e00, 0x7e00, 0];
        texels[1] = grey(-2.0);
        assert!((log_average(&texels).unwrap() - 1.0).abs() < 1e-4);
    }

    /// The first measurement is taken whole; after it the scale goes a tenth
    /// of the way in stops each upscaling, so a lamp passing by does not
    /// pump the picture.
    #[test]
    fn the_scale_follows_in_steps() {
        assert_eq!(step(None, 64.0), 64.0);
        let mut scale = 1.0;
        for _ in 0..10 {
            scale = step(Some(scale), 1024.0);
        }
        // 1 - 0.9^10 of ten stops.
        assert!((scale.log2() - 6.513).abs() < 0.01, "{}", scale.log2());
        assert!(step(Some(64.0), 1.0) < 64.0);
    }

    /// Every texel is read inside the picture, and four turns read four
    /// places of each cell.
    #[test]
    fn texels_are_read_inside_the_picture() {
        for size in [[1706, 960], [2560, 1440], [640, 360], [1, 1], [17, 3]] {
            for turn in 0..8 {
                for i in 0..TEXELS {
                    let [x, y] = place(i, size, turn);
                    assert!(x < size[0] && y < size[1], "{size:?} {turn} {i}");
                }
            }
        }
        let places: std::collections::HashSet<[u32; 2]> = (0..4).map(|turn| place(0, [1706, 960], turn)).collect();
        assert_eq!(places.len(), 4);
        assert_eq!(place(0, [1706, 960], 0), place(0, [1706, 960], 4));
    }
}
