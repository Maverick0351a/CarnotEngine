//! Opt-in local correlation of loose pipeline requests and native programs.

use std::collections::HashMap;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicU64, Ordering::Relaxed},
};

use super::Shader;
use crate::object::This;

const MAX_CODE_BYTES: usize = 1 << 20;
const MAX_METADATA_BYTES: usize = 4096;
const MAX_EVENTS: u64 = 32768;
const DEFAULT_EVENTS: u64 = 1024;
const MAX_STAGES: usize = 8;

#[derive(Clone, Copy, Debug)]
#[repr(usize)]
pub(super) enum Operation {
    LooseGraphics,
    LooseCompute,
    Graphics,
    Stream,
    ComputeX,
    FirstBind,
}

impl Operation {
    fn slot(self) -> &'static str {
        match self {
            Self::LooseGraphics => "0x1c8",
            Self::LooseCompute => "0x218",
            Self::Graphics => "0x50",
            Self::Stream => "0x2b0",
            Self::ComputeX => "0x1f0",
            Self::FirstBind => "first_bind",
        }
    }
}

fn limit() -> Option<u64> {
    static LIMIT: OnceLock<Option<u64>> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        if std::env::var_os("VICTORY_LOOSE_PSO_TRACE").is_none_or(|v| v != "1") {
            return None;
        }
        let limit = std::env::var("VICTORY_LOOSE_PSO_TRACE_LIMIT")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(DEFAULT_EVENTS)
            .clamp(1, MAX_EVENTS);
        tracing::info!(
            limit,
            "loose PSO identity trace enabled (records per method)"
        );
        Some(limit)
    })
}

pub(super) struct Event {
    op: Operation,
    seq: u64,
    ordinal: u64,
}

pub(super) fn begin(op: Operation) -> Option<Event> {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    static CALLS: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
    let limit = limit()?;
    let seq = SEQUENCE.fetch_add(1, Relaxed) + 1;
    let ordinal = CALLS[op as usize].fetch_add(1, Relaxed) + 1;
    if ordinal > limit {
        if ordinal == limit + 1 || ordinal.is_power_of_two() {
            tracing::info!(
                slot = op.slot(),
                seq,
                ordinal,
                sampled = limit,
                "loose PSO trace coverage"
            );
        }
        return None;
    }
    Some(Event { op, seq, ordinal })
}

#[derive(Clone, Copy)]
struct Part {
    address: usize,
    size: usize,
}

impl Part {
    fn pair(desc: &[u8], index: usize) -> Self {
        let at = 8 + 16 * index;
        Self {
            address: word(desc, at),
            size: word(desc, at + 8),
        }
    }

    fn absent(self) -> bool {
        self.address == 0 && self.size == 0
    }

    fn valid(self, min: usize, max: usize) -> bool {
        self.address != 0
            && (min..=max).contains(&self.size)
            && self.address.checked_add(self.size).is_some()
    }
}

fn word(bytes: &[u8], at: usize) -> usize {
    u64::from_le_bytes(
        bytes[at..at + 8]
            .try_into()
            .expect("whole description word"),
    ) as usize
}

fn dword(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("whole metadata dword"))
}

#[derive(PartialEq, Eq)]
struct NativeHash {
    bytes: usize,
    digest: blake3::Hash,
}

impl std::fmt::Debug for NativeHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.bytes, self.digest.to_hex())
    }
}

fn read_memory(at: usize, to: &mut [u8]) -> bool {
    at != 0 && at.checked_add(to.len()).is_some() && crate::host::read_into(at as *const u8, to)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct MetadataId([u8; 16]);

impl std::fmt::Debug for MetadataId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

fn dxbc_hash(bytes: &[u8]) -> Option<MetadataId> {
    let container = victory_shader::Container::parse(bytes).ok()?;
    let part = container.part(victory_shader::FourCC::HASH)?;
    let hash: &[u8; 20] = part.data.try_into().ok()?;
    Some(MetadataId(hash[4..].try_into().ok()?))
}

/// The leading 16 payload bytes of a terminal shader hash record.
/// The graphics (PS/VS) and compute headers have different layouts.
fn record43_hash(
    part: Part,
    graphics: bool,
    read: impl Fn(usize, &mut [u8]) -> bool,
) -> Option<MetadataId> {
    let (header_size, tag, size_adjust) = if graphics {
        (0x10, 2, 0xc)
    } else {
        (0x18, 0x403, 0x14)
    };
    const RECORD: usize = 32;
    if !part.valid(header_size + RECORD, MAX_METADATA_BYTES)
        || !(part.size - header_size).is_multiple_of(RECORD)
    {
        return None;
    }
    let mut header = [0; 8];
    if !read(part.address, &mut header)
        || dword(&header, 0) != tag
        || dword(&header, 4) as usize + size_adjust != part.size
    {
        return None;
    }
    let mut record = [0; 20];
    if !read(part.address + part.size - RECORD, &mut record) || dword(&record, 0) != 0x43 {
        return None;
    }
    Some(MetadataId(record[4..].try_into().ok()?))
}

/// The declared code length, rather than a search for a plausible instruction
/// prefix, defines the body. Graphics parts have a 32-byte header and
/// a 64-byte-aligned allocation size. Bytes outside the body are ignored.
/// Compute parts are exact.
fn native_part(
    code: Part,
    metadata: Part,
    graphics: bool,
    read: impl Fn(usize, &mut [u8]) -> bool,
) -> Result<Option<NativeHash>, &'static str> {
    if graphics && code.absent() && metadata.absent() {
        return Ok(None);
    }
    let prefix = if graphics { 0x20 } else { 0 };
    let meta_overhead = if graphics { 0xc } else { 0x14 };
    let min_metadata = if graphics { 0x10 } else { 0x18 };
    if !code.valid(prefix + 4, MAX_CODE_BYTES + 0x40 + prefix)
        || !metadata.valid(min_metadata, MAX_METADATA_BYTES)
    {
        return Err("part pointer or size is invalid");
    }
    let mut header = [0; 16];
    if !read(metadata.address, &mut header) {
        return Err("metadata header is unreadable");
    }
    if dword(&header, 0) != if graphics { 2 } else { 0x403 }
        || dword(&header, 4) as usize + meta_overhead != metadata.size
    {
        return Err("unknown metadata layout");
    }
    let bytes = (dword(&header, 8) as usize)
        .checked_mul(4)
        .ok_or("code length overflow")?;
    if bytes == 0 || bytes > MAX_CODE_BYTES {
        return Err("declared code length is invalid");
    }
    let end = prefix + bytes;
    let padded = if graphics {
        end.next_multiple_of(0x40)
    } else {
        end
    };
    if padded != code.size {
        return Err("declared code length disagrees with part size");
    }
    let mut scratch = [0; 4096];
    let mut hasher = blake3::Hasher::new();
    for offset in (0..bytes).step_by(scratch.len()) {
        let chunk = (bytes - offset).min(scratch.len());
        if !read(code.address + prefix + offset, &mut scratch[..chunk]) {
            return Err("code is unreadable");
        }
        hasher.update(&scratch[..chunk]);
    }
    Ok(Some(NativeHash {
        bytes,
        digest: hasher.finalize(),
    }))
}

/// Whether the opt-in trace replaces the legacy descriptor-word warning.
pub(crate) fn rejected(slot: usize, desc: *const u8) -> bool {
    if limit().is_none() {
        return false;
    }
    let graphics = slot == 0x1c8;
    let op = if graphics {
        Operation::LooseGraphics
    } else {
        Operation::LooseCompute
    };
    let Some(event) = begin(op) else { return true };
    // After the packet and pipeline metadata, read only the PS/VS prefix
    // for graphics, or the single CS for compute.
    let count = if graphics { 6 } else { 4 };
    let mut desc_bytes = [0; 8 + 6 * 16];
    if !read_memory(desc as usize, &mut desc_bytes[..8 + count * 16]) {
        tracing::info!(
            slot = op.slot(), seq = event.seq, ordinal = event.ordinal, thread = ?std::thread::current().id(),
            status = "description unreadable", "loose PSO rejected"
        );
        return true;
    }
    let part = |index| Part::pair(&desc_bytes, index);
    let sizes: Vec<_> = (0..count).map(|index| part(index).size).collect();
    let root = word(&desc_bytes, 0);
    if graphics {
        let pixel = native_part(part(2), part(3), true, read_memory);
        let vertex = native_part(part(4), part(5), true, read_memory);
        let pixel_hash = record43_hash(part(3), true, read_memory);
        let vertex_hash = record43_hash(part(5), true, read_memory);
        tracing::info!(
            slot = op.slot(), seq = event.seq, ordinal = event.ordinal, thread = ?std::thread::current().id(),
            root = format_args!("{root:#x}"), ?sizes, ?vertex, ?pixel, ?vertex_hash, ?pixel_hash, "loose PSO rejected"
        );
    } else {
        let compute = native_part(part(2), part(3), false, read_memory);
        let compute_record43_hash = record43_hash(part(3), false, read_memory);
        tracing::info!(
            slot = op.slot(), seq = event.seq, ordinal = event.ordinal, thread = ?std::thread::current().id(),
            root = format_args!("{root:#x}"), ?sizes, ?compute, ?compute_record43_hash, "loose PSO rejected"
        );
    }
    true
}

/// Cache by Shader identity. The shader table owns every Arc for the process,
/// so the key cannot be reused for another container.
fn programs(shader: &Shader) -> ProgramTrace {
    static PROGRAMS: OnceLock<Mutex<HashMap<usize, ProgramTrace>>> = OnceLock::new();
    let cache = PROGRAMS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    cache.entry(std::ptr::from_ref(shader) as usize).or_insert_with(|| {
        let dxbc = dxbc_hash(&shader.container);
        let Some(programs) = shader.programs().filter(|v| !v.is_empty()) else {
            return ProgramTrace { native: Arc::from("unavailable"), dxbc };
        };
        let identities: Vec<_> = programs.iter().map(|program| {
            let hash = blake3::hash(&program.code);
            let mut identity = format!("{:?}:{}:{}", program.stage, program.code.len(), hash.to_hex());
            if matches!(&program.io, victory_shader::native::StageIo::Ps { patches, .. } if !patches.is_empty()) {
                use std::fmt::Write;
                let patched = blake3::hash(&program.patched_code());
                if patched != hash {
                    let _ = write!(identity, "+patched:{}", patched.to_hex());
                }
            }
            identity
        }).collect();
        ProgramTrace { native: Arc::from(identities.join(",")), dxbc }
    }).clone()
}

#[derive(Clone)]
struct ProgramTrace {
    native: Arc<str>,
    dxbc: Option<MetadataId>,
}

#[derive(Default)]
struct ShaderSetTrace {
    native: Vec<String>,
    dxbc: Vec<String>,
    compute_dxbc_hash: Option<MetadataId>,
}

fn stages(shaders: &[Arc<Shader>]) -> ShaderSetTrace {
    let mut trace = ShaderSetTrace::default();
    for shader in shaders.iter().take(MAX_STAGES) {
        let program = programs(shader);
        trace.native.push(format!(
            "{}:{}:{}",
            shader.stage, shader.hash, program.native
        ));
        if let Some(hash) = program.dxbc {
            trace.dxbc.push(format!("{}:{hash:?}", shader.stage));
            if shader.stage == "compute" {
                trace.compute_dxbc_hash = Some(hash);
            }
        }
    }
    trace
}

pub(super) fn stream_root(stream: *const u8, offset: usize) -> usize {
    let mut bytes = [0; 8];
    if read_memory(stream.wrapping_add(offset) as usize, &mut bytes) {
        word(&bytes, 0)
    } else {
        0
    }
}

pub(super) struct Created {
    event: Event,
    root: usize,
    stage_count: usize,
    shaders: ShaderSetTrace,
}

impl Created {
    pub(super) fn new(event: Event, root: usize, shaders: &[Arc<Shader>]) -> Self {
        Self {
            event,
            root,
            stage_count: shaders.len(),
            shaders: stages(shaders),
        }
    }

    pub(super) fn seq(&self) -> u64 {
        self.event.seq
    }

    pub(super) fn record(self, pipeline: usize, result: i32) {
        let Self {
            event,
            root,
            stage_count,
            shaders,
        } = self;
        tracing::info!(
            slot = event.op.slot(), seq = event.seq, ordinal = event.ordinal, thread = ?std::thread::current().id(),
            root = format_args!("{root:#x}"), pipeline = format_args!("{pipeline:#x}"),
            result = format_args!("0x{:08x}", result as u32), stage_count, native = ?shaders.native,
            dxbc = ?shaders.dxbc, compute_dxbc_hash = ?shaders.compute_dxbc_hash, "container PSO creation"
        );
    }
}

pub(super) fn first_bind(this: This, creation_seq: u64, shaders: &[Arc<Shader>]) {
    let Some(event) = begin(Operation::FirstBind) else {
        return;
    };
    let trace = stages(shaders);
    tracing::info!(
        slot = event.op.slot(), seq = event.seq, ordinal = event.ordinal, thread = ?std::thread::current().id(),
        frame = crate::frame::current(), pipeline = ?this, creation_seq, stage_count = shaders.len(),
        native = ?trace.native, dxbc = ?trace.dxbc, "container PSO first bind"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graphics_key_hashes_declared_body_without_prefix_or_padding() {
        let mut memory = [0u8; 128];
        let data = [1, 2, 3, 4, 0, 0, 0, 0];
        memory[16..20].copy_from_slice(&2u32.to_le_bytes());
        memory[20..24].copy_from_slice(&4u32.to_le_bytes());
        memory[24..28].copy_from_slice(&2u32.to_le_bytes());
        memory[64..96].fill(0x44);
        memory[96..104].copy_from_slice(&data);
        let code = Part {
            address: 64,
            size: 64,
        };
        let metadata = Part {
            address: 16,
            size: 16,
        };
        let parse = |memory: &[u8], code| {
            native_part(code, metadata, true, |at, to| {
                to.copy_from_slice(&memory[at..at + to.len()]);
                true
            })
        };
        let got = parse(&memory, code).unwrap().unwrap();
        assert_eq!(
            got,
            NativeHash {
                bytes: data.len(),
                digest: blake3::hash(&data)
            }
        );
        memory[104] = 1;
        assert_eq!(parse(&memory, code).unwrap().unwrap(), got);
        memory[24..28].copy_from_slice(&9u32.to_le_bytes());
        assert_eq!(
            parse(&memory, code),
            Err("declared code length disagrees with part size")
        );
        assert_eq!(
            parse(&memory, Part { size: 32, ..code }),
            Err("part pointer or size is invalid")
        );
    }

    #[test]
    fn compute_key_uses_the_whole_exact_part_and_graphics_stage_may_be_absent() {
        let mut memory = [0u8; 96];
        let data = [1, 2, 3, 4];
        memory[16..20].copy_from_slice(&0x403u32.to_le_bytes());
        memory[20..24].copy_from_slice(&4u32.to_le_bytes());
        memory[24..28].copy_from_slice(&1u32.to_le_bytes());
        memory[64..68].copy_from_slice(&data);
        let code = Part {
            address: 64,
            size: 4,
        };
        let metadata = Part {
            address: 16,
            size: 24,
        };
        let read = |at: usize, to: &mut [u8]| {
            to.copy_from_slice(&memory[at..at + to.len()]);
            true
        };
        assert_eq!(
            native_part(code, metadata, false, read).unwrap().unwrap(),
            NativeHash {
                bytes: data.len(),
                digest: blake3::hash(&data)
            }
        );
        let zero = Part {
            address: 0,
            size: 0,
        };
        assert_eq!(native_part(zero, zero, true, read), Ok(None));
        assert_eq!(
            native_part(code, zero, true, read),
            Err("part pointer or size is invalid")
        );
    }

    #[test]
    fn shader_metadata_hash_requires_matching_layout_and_terminal_record() {
        let mut memory = [0u8; 112];
        let compute = Part {
            address: 8,
            size: 56,
        };
        let pixel = Part {
            address: 64,
            size: 48,
        };
        memory[8..12].copy_from_slice(&0x403u32.to_le_bytes());
        memory[12..16].copy_from_slice(&36u32.to_le_bytes());
        memory[32..36].copy_from_slice(&0x43u32.to_le_bytes());
        memory[36..52].fill(0xa1);
        memory[64..68].copy_from_slice(&2u32.to_le_bytes());
        memory[68..72].copy_from_slice(&36u32.to_le_bytes());
        memory[80..84].copy_from_slice(&0x43u32.to_le_bytes());
        memory[84..100].fill(0xb2);
        let read = |at: usize, to: &mut [u8]| {
            to.copy_from_slice(&memory[at..at + to.len()]);
            true
        };
        assert_eq!(
            record43_hash(compute, false, read),
            Some(MetadataId([0xa1; 16]))
        );
        assert_eq!(
            record43_hash(pixel, true, read),
            Some(MetadataId([0xb2; 16]))
        );
        assert_eq!(record43_hash(compute, true, read), None);
        assert_eq!(record43_hash(pixel, false, read), None);
        assert_eq!(record43_hash(Part { size: 47, ..pixel }, true, read), None);
        let bad_tag = |at: usize, to: &mut [u8]| {
            read(at, to);
            if at == 80 {
                to[0] = 0x42;
            }
            true
        };
        assert_eq!(record43_hash(pixel, true, bad_tag), None);
    }
}
