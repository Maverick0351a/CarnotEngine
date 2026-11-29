//! XAudio2 is the host's (`xaudio2_9.dll`, the same API as the console's),
//! except for what only the console has. Its source voices take XMA2
//! (`WAVE_FORMAT_XMA2`, decoded by SHAPE there), which the host's refuse;
//! and its flags `XAUDIO2_DO_NOT_USE_SHAPE`, `_DO_NOT_SHARE_SHAPE_CONTEXTS`
//! and `_EXCLUDE_FROM_GAME_DVR_CAPTURE` mean nothing to the
//! host. `XAudio2CreateWithSharedContexts` is the console's alone.
//!
//! The host's engine and voices are what the title gets. Their method tables
//! are swapped for copies with a few methods of ours, which call the host's
//! own: on the engine, voice creation (the flags are taken out; an XMA2
//! source voice is made as a 16-bit PCM voice of the same channels and
//! rate); on an XMA2 source voice, submitting a buffer (its packets are
//! decoded with `victory_formats::xma` and the PCM submitted with the
//! buffer's own play and loop region and context), flushing (the decoders
//! start again) and destroying it. Everything else is the host's.
//!
//! shortcut: a buffer is decoded whole when it is submitted, on the title's
//! thread; its PCM is kept while the voice may still read it.
//!
//! The voice callbacks are the host voice's, so for an XMA2 source voice
//! `IXAudio2VoiceCallback::OnVoiceProcessingPassStart`'s `BytesRequired`
//! counts bytes of the 16-bit PCM it plays, not of XMA2 data (what the
//! console counts there is not known). A title that streams XMA2
//! by that figure would submit more than it needs, XMA2 being compressed;
//! none is known to (no play log so far shows XAudio2 in use), so it is
//! left as it is.
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]
#![allow(clippy::too_many_arguments)]

use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::sync::{Arc, Mutex, OnceLock};

use victory_formats::xma;

use super::xgameruntime::HRESULT;
use crate::{HleExport, HleModule, hle_export};

type Ptr = *mut c_void;

/// Logs once at its own place.
macro_rules! once {
    ($level:ident, $($arg:tt)*) => {{
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| tracing::$level!($($arg)*));
    }};
}

const WAVE_FORMAT_PCM: u16 = 1;
const WAVE_FORMAT_XMA2: u16 = 0x166;
/// The console's own flags.
const XBOX_FLAGS: u32 = 0x0400 | 0x0800 | 0x4000;
/// `XAUDIO2_VOICE_NOSAMPLESPLAYED`.
const NO_SAMPLES_PLAYED: u32 = 0x0100;
const E_INVALIDARG: HRESULT = 0x8007_0057_u32 as i32;
const E_POINTER: HRESULT = 0x8000_4003_u32 as i32;
const PROC_NOT_FOUND: HRESULT = 0x8007_007F_u32 as i32;

/// `WAVEFORMATEX` (packed).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
struct WaveFormat {
    tag: u16,
    channels: u16,
    rate: u32,
    bytes_per_second: u32,
    block_align: u16,
    bits: u16,
    extra: u16,
}

/// `XMA2WAVEFORMATEX`: the format, then the XMA2 fields.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
struct Xma2Format {
    wfx: WaveFormat,
    streams: u16,
    channel_mask: u32,
    samples_encoded: u32,
    bytes_per_block: u32,
    play_begin: u32,
    play_length: u32,
    loop_begin: u32,
    loop_length: u32,
    loop_count: u8,
    encoder_version: u8,
    blocks: u16,
}

/// `XAUDIO2_BUFFER` (xaudio2.h packs its structures to 1 byte).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
struct Buffer {
    flags: u32,
    bytes: u32,
    data: *const u8,
    play_begin: u32,
    play_length: u32,
    loop_begin: u32,
    loop_length: u32,
    loop_count: u32,
    context: Ptr,
}

/// `XAUDIO2_VOICE_STATE` (packed).
#[repr(C, packed)]
struct VoiceState {
    context: Ptr,
    queued: u32,
    samples_played: u64,
}

// Method tables.

/// `IXAudio2`: QueryInterface .. SetDebugConfiguration.
const ENGINE_METHODS: usize = 13;
const CREATE_SOURCE_VOICE: usize = 5;
const CREATE_SUBMIX_VOICE: usize = 6;
const CREATE_MASTERING_VOICE: usize = 7;
/// `IXAudio2SourceVoice`: the 19 `IXAudio2Voice` methods, then Start ..
/// SetSourceSampleRate.
const SOURCE_METHODS: usize = 29;
const DESTROY_VOICE: usize = 18;
const SUBMIT_SOURCE_BUFFER: usize = 21;
const FLUSH_SOURCE_BUFFERS: usize = 22;
const GET_STATE: usize = 25;

/// `object`'s method table.
fn table(object: Ptr) -> *const usize {
    // SAFETY: a live COM-style object: its first field is its table.
    unsafe { *object.cast::<*const usize>() }
}

/// Gives `object` a copy of its `methods`-long table with `ours` in place.
/// The copy has one more entry, the host's table, for [`original`]; copies
/// are made once per host table and kept.
fn patch(object: Ptr, methods: usize, ours: &[(usize, usize)]) {
    static COPIES: Mutex<Option<HashMap<(usize, usize), usize>>> = Mutex::new(None);
    let host = table(object);
    let mut copies = COPIES.lock().unwrap_or_else(|e| e.into_inner());
    let copy = *copies.get_or_insert_with(HashMap::new).entry((host as usize, methods)).or_insert_with(|| {
        // SAFETY: the host's table has `methods` entries.
        let mut copy: Vec<usize> = (0..methods).map(|i| unsafe { *host.add(i) }).collect();
        for &(slot, f) in ours {
            copy[slot] = f;
        }
        copy.push(host as usize);
        Box::leak(copy.into_boxed_slice()).as_ptr() as usize
    });
    // SAFETY: the object's first field is its table pointer, which we own
    // the object enough to change: it is the host's object we were given.
    unsafe { object.cast::<usize>().write(copy) };
}

/// The host's method `slot` of a patched `object` whose table has `methods`
/// entries.
unsafe fn original<F: Copy>(object: Ptr, methods: usize, slot: usize) -> F {
    // SAFETY: a table made by `patch`: entry `methods` is the host's table.
    unsafe {
        let host = *table(object).add(methods) as *const usize;
        std::mem::transmute_copy(&*host.add(slot))
    }
}

// The engine.

extern "system" fn create_source_voice(
    this: Ptr,
    voice: *mut Ptr,
    format: *const WaveFormat,
    flags: u32,
    max_ratio: f32,
    callback: Ptr,
    sends: Ptr,
    effects: Ptr,
) -> HRESULT {
    // SAFETY: the host's `CreateSourceVoice`.
    let create: extern "system" fn(Ptr, *mut Ptr, *const WaveFormat, u32, f32, Ptr, Ptr, Ptr) -> HRESULT =
        unsafe { original(this, ENGINE_METHODS, CREATE_SOURCE_VOICE) };
    let flags = flags & !XBOX_FLAGS;
    // SAFETY: the title's format, if any: at least a `WAVEFORMATEX`.
    let tag = (!format.is_null()).then(|| unsafe { format.read_unaligned() }.tag);
    if tag != Some(WAVE_FORMAT_XMA2) {
        return create(this, voice, format, flags, max_ratio, callback, sends, effects);
    }
    // SAFETY: an XMA2 format is an `XMA2WAVEFORMATEX`.
    let xma2 = unsafe { format.cast::<Xma2Format>().read_unaligned() };
    let Some(streams) = streams(xma2.wfx.channels, xma2.streams) else {
        let (channels, streams) = (xma2.wfx.channels, xma2.streams);
        tracing::warn!(channels, streams, "XAudio2: an XMA2 format with channels and streams that do not fit");
        return E_INVALIDARG;
    };
    let (channels, rate) = (xma2.wfx.channels, xma2.wfx.rate);
    let pcm = WaveFormat {
        tag: WAVE_FORMAT_PCM,
        channels,
        rate,
        bytes_per_second: rate * u32::from(channels) * 2,
        block_align: channels * 2,
        bits: 16,
        extra: 0,
    };
    let hr = create(this, voice, &pcm, flags, max_ratio, callback, sends, effects);
    if hr < 0 || voice.is_null() {
        return hr;
    }
    // SAFETY: made by the host.
    let made = unsafe { *voice };
    if made.is_null() {
        return hr;
    }
    patch(
        made,
        SOURCE_METHODS,
        &[
            (DESTROY_VOICE, destroy_voice as *const () as usize),
            (SUBMIT_SOURCE_BUFFER, submit_source_buffer as *const () as usize),
            (FLUSH_SOURCE_BUFFERS, flush_source_buffers as *const () as usize),
        ],
    );
    let decoders = streams.iter().map(|&c| (xma::Decoder::new(c, rate), c)).collect();
    voices().insert(made as usize, Arc::new(Mutex::new(Xma { decoders, channels: channels.into(), kept: VecDeque::new() })));
    once!(info, channels, rate, "XAudio2: an XMA2 source voice, decoded here into a PCM voice");
    hr
}

extern "system" fn create_submix_voice(
    this: Ptr,
    voice: *mut Ptr,
    channels: u32,
    rate: u32,
    flags: u32,
    stage: u32,
    sends: Ptr,
    effects: Ptr,
) -> HRESULT {
    // SAFETY: the host's `CreateSubmixVoice`.
    let create: extern "system" fn(Ptr, *mut Ptr, u32, u32, u32, u32, Ptr, Ptr) -> HRESULT =
        unsafe { original(this, ENGINE_METHODS, CREATE_SUBMIX_VOICE) };
    create(this, voice, channels, rate, flags & !XBOX_FLAGS, stage, sends, effects)
}

extern "system" fn create_mastering_voice(
    this: Ptr,
    voice: *mut Ptr,
    channels: u32,
    rate: u32,
    flags: u32,
    device: *const u16,
    effects: Ptr,
    category: u32,
) -> HRESULT {
    // SAFETY: the host's `CreateMasteringVoice`.
    let create: extern "system" fn(Ptr, *mut Ptr, u32, u32, u32, *const u16, Ptr, u32) -> HRESULT =
        unsafe { original(this, ENGINE_METHODS, CREATE_MASTERING_VOICE) };
    create(this, voice, channels, rate, flags & !XBOX_FLAGS, device, effects, category)
}

/// The channels of each stream of an XMA2 format: one each when there are
/// as many streams as channels, else pairs and a last one of what is left.
fn streams(channels: u16, streams: u16) -> Option<Vec<usize>> {
    let (channels, streams) = (usize::from(channels), usize::from(streams));
    if channels == 0 || streams == 0 || channels > 2 * streams || channels < streams {
        return None;
    }
    if channels == streams {
        return Some(vec![1; streams]);
    }
    let last = channels.checked_sub(2 * (streams - 1)).filter(|c| (1..=2).contains(c))?;
    Some((0..streams).map(|s| if s + 1 == streams { last } else { 2 }).collect())
}

// XMA2 source voices.

struct Xma {
    /// A decoder per stream and its channels.
    decoders: Vec<(xma::Decoder, usize)>,
    channels: usize,
    /// PCM submitted and maybe not read yet, oldest first.
    kept: VecDeque<Box<[i16]>>,
}

type Voices = HashMap<usize, Arc<Mutex<Xma>>>;

fn voices() -> std::sync::MutexGuard<'static, Voices> {
    static VOICES: std::sync::LazyLock<Mutex<Voices>> = std::sync::LazyLock::new(Default::default);
    VOICES.lock().unwrap_or_else(|e| e.into_inner())
}

fn voice(this: Ptr) -> Option<Arc<Mutex<Xma>>> {
    voices().get(&(this as usize)).cloned()
}

fn lock(v: &Mutex<Xma>) -> std::sync::MutexGuard<'_, Xma> {
    v.lock().unwrap_or_else(|e| e.into_inner())
}

/// Decodes a buffer of whole XMA2 packets: each stream from its first
/// packet (stream `s` starts at packet `s`, and its packets name how many
/// of the others' follow), interleaved in stream order.
fn decode(voice: &mut Xma, data: &[u8]) -> Vec<i16> {
    let mut outs = Vec::with_capacity(voice.decoders.len());
    let mut bad = 0;
    for (s, (decoder, _)) in voice.decoders.iter_mut().enumerate() {
        let mut out = Vec::new();
        if let Some(packet) = xma::packet(data, s) {
            let mut at = s * xma::PACKET_BYTES * 8 + 32 + packet.first_frame_bit as usize;
            while let Some(frame) = xma::read_frame(data, at) {
                bad += usize::from(decoder.decode(&frame.data, frame.bits, &mut out).is_err());
                match frame.next {
                    Some(next) if next > at => at = next,
                    _ => break,
                }
            }
        }
        outs.push(out);
    }
    if bad > 0 {
        once!(warn, bad, "XAudio2: XMA2 frames that did not decode (silence in their place)");
    }
    let frames = outs.iter().zip(&voice.decoders).map(|(o, (_, c))| o.len() / c).min().unwrap_or(0);
    let mut pcm = Vec::with_capacity(frames * voice.channels);
    for f in 0..frames {
        for (out, (_, c)) in outs.iter().zip(&voice.decoders) {
            pcm.extend_from_slice(&out[f * c..f * c + c]);
        }
    }
    pcm
}

/// The title's play and loop region, made to fit `frames` samples (XAudio2
/// refuses a region past the buffer): a region that does not fit plays all
/// of it, a loop that does not fit is not looped.
fn fit(buffer: &Buffer, frames: u32) -> Buffer {
    let mut b = *buffer;
    if b.play_begin >= frames || b.play_begin.saturating_add(b.play_length) > frames {
        (b.play_begin, b.play_length) = (0, 0);
    }
    let play_end = if b.play_length == 0 { frames } else { b.play_begin + b.play_length };
    let loop_end = if b.loop_length == 0 { play_end } else { b.loop_begin.saturating_add(b.loop_length) };
    if b.loop_count != 0 && (b.loop_begin >= play_end || loop_end > play_end) {
        (b.loop_begin, b.loop_length, b.loop_count) = (0, 0, 0);
    }
    if b.loop_count == 0 {
        (b.loop_begin, b.loop_length) = (0, 0);
    }
    b
}

extern "system" fn submit_source_buffer(this: Ptr, buffer: *const Buffer, wma: Ptr) -> HRESULT {
    // SAFETY: the host's `SubmitSourceBuffer`.
    let submit: extern "system" fn(Ptr, *const Buffer, Ptr) -> HRESULT =
        unsafe { original(this, SOURCE_METHODS, SUBMIT_SOURCE_BUFFER) };
    let Some(voice) = voice(this) else {
        return submit(this, buffer, wma);
    };
    if buffer.is_null() {
        return E_POINTER;
    }
    // SAFETY: the title's buffer description.
    let asked = unsafe { buffer.read_unaligned() };
    let data: &[u8] = if asked.data.is_null() || asked.bytes == 0 {
        &[]
    } else {
        // SAFETY: the title's `bytes` of packets.
        unsafe { std::slice::from_raw_parts(asked.data, asked.bytes as usize) }
    };
    let (pcm, channels) = {
        let mut v = lock(&voice);
        let mut pcm = decode(&mut v, data);
        if pcm.is_empty() {
            // Nothing decoded: a moment of silence, so the title still sees
            // the buffer start and end with its context.
            pcm = vec![0; xma::SUBFRAME_SAMPLES * v.channels];
        }
        (pcm.into_boxed_slice(), v.channels)
    };
    let frames = (pcm.len() / channels) as u32;
    let mut shown = fit(&asked, frames);
    shown.bytes = (pcm.len() * 2) as u32;
    shown.data = pcm.as_ptr().cast();
    // Not under our lock: the host may be calling the title back, which
    // submits again.
    let hr = submit(this, &shown, std::ptr::null_mut());
    if hr < 0 {
        return hr;
    }
    lock(&voice).kept.push_back(pcm);
    // SAFETY: the host's `GetState`.
    let get_state: extern "system" fn(Ptr, *mut VoiceState, u32) =
        unsafe { original(this, SOURCE_METHODS, GET_STATE) };
    let mut state = VoiceState { context: std::ptr::null_mut(), queued: u32::MAX, samples_played: 0 };
    get_state(this, &mut state, NO_SAMPLES_PLAYED);
    let mut v = lock(&voice);
    // The buffers still queued are the newest; one more is kept in case the
    // count was read while the voice was finishing one.
    while v.kept.len() > state.queued as usize + 1 {
        v.kept.pop_front();
    }
    hr
}

extern "system" fn flush_source_buffers(this: Ptr) -> HRESULT {
    // SAFETY: the host's `FlushSourceBuffers`.
    let flush: extern "system" fn(Ptr) -> HRESULT = unsafe { original(this, SOURCE_METHODS, FLUSH_SOURCE_BUFFERS) };
    let hr = flush(this);
    if let Some(voice) = voice(this) {
        // What is submitted next starts a new stream.
        for (decoder, _) in &mut lock(&voice).decoders {
            decoder.reset();
        }
    }
    hr
}

extern "system" fn destroy_voice(this: Ptr) {
    // SAFETY: the host's `DestroyVoice`; it returns once the engine no
    // longer reads the voice's buffers.
    let destroy: extern "system" fn(Ptr) = unsafe { original(this, SOURCE_METHODS, DESTROY_VOICE) };
    destroy(this);
    voices().remove(&(this as usize));
}

// Creation.

fn engine(out: *mut Ptr, hr: HRESULT) -> HRESULT {
    if hr >= 0 && !out.is_null() {
        // SAFETY: the title's out parameter, written by the host.
        let made = unsafe { *out };
        if !made.is_null() {
            patch(
                made,
                ENGINE_METHODS,
                &[
                    (CREATE_SOURCE_VOICE, create_source_voice as *const () as usize),
                    (CREATE_SUBMIX_VOICE, create_submix_voice as *const () as usize),
                    (CREATE_MASTERING_VOICE, create_mastering_voice as *const () as usize),
                ],
            );
        }
    }
    hr
}

/// Keeps the process's multithreaded apartment for good. The host's
/// mastering voice opens the audio device through COM, which a console
/// title never starts (CreateMasteringVoice gave CO_E_NOTINITIALIZED on a
/// thread without it); this makes every thread that did not choose an
/// apartment of its own a member of that one, and leaves a title thread
/// free to choose one.
fn keep_com() {
    static KEPT: OnceLock<()> = OnceLock::new();
    KEPT.get_or_init(|| {
        let hr = crate::host::function("ole32.dll", "CoIncrementMTAUsage").map_or(PROC_NOT_FOUND, |f| {
            // SAFETY: `CoIncrementMTAUsage(CO_MTA_USAGE_COOKIE*)`; the cookie
            // is never given back.
            let keep: extern "system" fn(*mut usize) -> HRESULT = unsafe { std::mem::transmute(f) };
            keep(&mut 0)
        });
        if hr < 0 {
            tracing::warn!(hr = format_args!("{hr:#x}"), "XAudio2: the multithreaded apartment was not kept; a mastering voice may fail");
        }
    });
}

fn host_create(out: *mut Ptr, flags: u32, processor: u32) -> HRESULT {
    keep_com();
    static CREATE: OnceLock<Option<usize>> = OnceLock::new();
    let Some(create) = *CREATE.get_or_init(|| crate::host::function("xaudio2_9.dll", "XAudio2Create")) else {
        return PROC_NOT_FOUND;
    };
    // SAFETY: the host's `XAudio2Create(IXAudio2**, UINT32, XAUDIO2_PROCESSOR)`.
    let create: extern "system" fn(*mut Ptr, u32, u32) -> HRESULT = unsafe { std::mem::transmute(create) };
    engine(out, create(out, flags & !XBOX_FLAGS, processor))
}

pub extern "system" fn XAudio2Create(out: *mut Ptr, flags: u32, processor: u32) -> HRESULT {
    host_create(out, flags, processor)
}

/// The desktop headers' entry point; the version is the host's business.
pub extern "system" fn XAudio2CreateWithVersionInfo(out: *mut Ptr, flags: u32, processor: u32, _ntddi: u32) -> HRESULT {
    host_create(out, flags, processor)
}

/// The console's: an engine sharing SHAPE contexts with others. There is no
/// SHAPE here, so a plain engine.
pub extern "system" fn XAudio2CreateWithSharedContexts(
    out: *mut Ptr,
    flags: u32,
    processor: u32,
    _contexts: Ptr,
) -> HRESULT {
    host_create(out, flags, processor)
}


pub(crate) fn module() -> HleModule {
    HleModule {
        name: "xaudio2",
        dlls: &["xaudio2_9.dll"],
        exports: vec![
            hle_export!(XAudio2Create),
            // Ordinal 1 is XAudio2Create, on the console and the host.
            HleExport { name: "#1", address: XAudio2Create as *const () as usize },
            hle_export!(XAudio2CreateWithVersionInfo),
            hle_export!(XAudio2CreateWithSharedContexts),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::xgameruntime::S_OK;

    #[test]
    fn layouts_match_the_headers() {
        assert_eq!(size_of::<WaveFormat>(), 18);
        assert_eq!(size_of::<Xma2Format>(), 18 + 34);
        assert_eq!(std::mem::offset_of!(Xma2Format, samples_encoded), 24);
        assert_eq!(std::mem::offset_of!(Xma2Format, blocks), 50);
        assert_eq!(size_of::<Buffer>(), 44);
        assert_eq!(std::mem::offset_of!(Buffer, play_begin), 16);
        assert_eq!(std::mem::offset_of!(Buffer, context), 36);
        assert_eq!(size_of::<VoiceState>(), 20);
        assert_eq!(std::mem::offset_of!(VoiceState, samples_played), 12);
    }

    #[test]
    fn streams_carry_one_or_two_channels() {
        assert_eq!(streams(1, 1), Some(vec![1]));
        assert_eq!(streams(2, 1), Some(vec![2]));
        assert_eq!(streams(6, 3), Some(vec![2, 2, 2]));
        assert_eq!(streams(5, 3), Some(vec![2, 2, 1]));
        assert_eq!(streams(2, 2), Some(vec![1, 1]));
        for (c, s) in [(3, 1), (0, 1), (1, 2), (2, 0)] {
            assert_eq!(streams(c, s), None, "{c} channels, {s} streams");
        }
    }

    fn buffer(play: (u32, u32), looped: (u32, u32, u32)) -> Buffer {
        Buffer {
            flags: 0x40,
            bytes: 0,
            data: std::ptr::null(),
            play_begin: play.0,
            play_length: play.1,
            loop_begin: looped.0,
            loop_length: looped.1,
            loop_count: looped.2,
            context: 0x1234 as Ptr,
        }
    }

    #[test]
    fn play_and_loop_regions_fit_the_decoded_samples() {
        let r = |b: Buffer| (b.play_begin, b.play_length, b.loop_begin, b.loop_length, b.loop_count);
        // Fits: kept as asked, with the flags and context.
        let b = fit(&buffer((128, 512), (256, 128, 255)), 1024);
        assert_eq!(r(b), (128, 512, 256, 128, 255));
        assert_eq!((b.flags, b.context as usize), (0x40, 0x1234));
        // A play region past the samples plays all of them; a loop past the
        // play region does not loop.
        assert_eq!(r(fit(&buffer((900, 512), (0, 0, 0)), 1024)), (0, 0, 0, 0, 0));
        assert_eq!(r(fit(&buffer((0, 0), (1000, 100, 2)), 1024)), (0, 0, 0, 0, 0));
        // No loop count: no loop region either.
        assert_eq!(r(fit(&buffer((0, 0), (10, 10, 0)), 1024)), (0, 0, 0, 0, 0));
        // A loop to the end of the play region.
        assert_eq!(r(fit(&buffer((0, 0), (512, 0, 1)), 1024)), (0, 0, 512, 0, 1));
    }

    fn xma2(channels: u16, streams: u16) -> Xma2Format {
        Xma2Format {
            wfx: WaveFormat {
                tag: WAVE_FORMAT_XMA2,
                channels,
                rate: 48_000,
                bytes_per_second: 0,
                block_align: channels * 2,
                bits: 16,
                extra: 34,
            },
            streams,
            channel_mask: 3,
            samples_encoded: 512,
            bytes_per_block: 2048,
            play_begin: 0,
            play_length: 0,
            loop_begin: 0,
            loop_length: 0,
            loop_count: 0,
            encoder_version: 4,
            blocks: 1,
        }
    }

    /// The host's XAudio2 refuses an XMA2 voice; ours makes one, takes a
    /// buffer for it and destroys it. Skipped without an audio device.
    #[test]
    fn xma2_voices_play_through_the_host() {
        let mut engine = std::ptr::null_mut();
        assert_eq!(XAudio2Create(&mut engine, 0x0400, 1), S_OK);
        type CreateMastering = extern "system" fn(Ptr, *mut Ptr, u32, u32, u32, *const u16, Ptr, u32) -> HRESULT;
        // SAFETY: slot 7 of our engine is `CreateMasteringVoice`.
        let mastering_fn: CreateMastering = unsafe { std::mem::transmute(*table(engine).add(CREATE_MASTERING_VOICE)) };
        let mut mastering = std::ptr::null_mut();
        // The console's flag for game DVR, which the host would not know.
        let hr = mastering_fn(engine, &mut mastering, 0, 0, 0x4000, std::ptr::null(), std::ptr::null_mut(), 6);
        // CO_E_NOTINITIALIZED: COM was not kept for the title (`keep_com`).
        assert_ne!(hr, 0x8004_01F0_u32 as i32, "the mastering voice needs COM");
        if hr < 0 {
            eprintln!("skipping: no audio device for a mastering voice ({hr:#x})");
            release(engine);
            return;
        }
        type CreateSource = extern "system" fn(Ptr, *mut Ptr, *const WaveFormat, u32, f32, Ptr, Ptr, Ptr) -> HRESULT;
        let format = xma2(2, 1);
        let null = std::ptr::null_mut();
        // SAFETY: the host's own `CreateSourceVoice`, behind ours.
        let host: CreateSource = unsafe { original(engine, ENGINE_METHODS, CREATE_SOURCE_VOICE) };
        let mut voice = null;
        assert!(host(engine, &mut voice, (&raw const format).cast(), 0, 2.0, null, null, null) < 0, "the host takes XMA2");
        // SAFETY: slot 5 of our engine is ours.
        let ours: CreateSource = unsafe { std::mem::transmute(*table(engine).add(CREATE_SOURCE_VOICE)) };
        let hr = ours(engine, &mut voice, (&raw const format).cast(), 0x0400, 2.0, null, null, null);
        assert_eq!(hr, S_OK, "{hr:#x}");
        assert!(super::voice(voice).is_some());

        // A packet in which no frame begins: nothing decodes, and a moment
        // of silence is queued in its place.
        let packet = [0u8; xma::PACKET_BYTES];
        let b = Buffer { bytes: packet.len() as u32, data: packet.as_ptr(), ..buffer((0, 0), (0, 0, 0)) };
        type Submit = extern "system" fn(Ptr, *const Buffer, Ptr) -> HRESULT;
        // SAFETY: slot 21 of the voice is ours.
        let submit: Submit = unsafe { std::mem::transmute(*table(voice).add(SUBMIT_SOURCE_BUFFER)) };
        assert_eq!(submit(voice, &b, null), S_OK);
        // SAFETY: slot 25 is the host's `GetState`.
        let get_state: extern "system" fn(Ptr, *mut VoiceState, u32) = unsafe { std::mem::transmute(*table(voice).add(GET_STATE)) };
        let mut state = VoiceState { context: null, queued: 0, samples_played: 0 };
        get_state(voice, &mut state, NO_SAMPLES_PLAYED);
        assert_eq!((state.queued, state.context as usize), (1, 0x1234));

        // SAFETY: slot 18 of the voice is ours, then the mastering voice's own.
        let destroy: extern "system" fn(Ptr) = unsafe { std::mem::transmute(*table(voice).add(DESTROY_VOICE)) };
        destroy(voice);
        assert!(super::voice(voice).is_none());
        // SAFETY: as above.
        let destroy: extern "system" fn(Ptr) = unsafe { std::mem::transmute(*table(mastering).add(DESTROY_VOICE)) };
        destroy(mastering);
        release(engine);
    }

    fn release(object: Ptr) {
        // SAFETY: slot 2 is `Release`.
        let release: extern "system" fn(Ptr) -> u32 = unsafe { std::mem::transmute(*table(object).add(2)) };
        release(object);
    }
}
