//! Media Foundation is the host's (`mfplat.dll` and `mfreadwrite.dll` pass
//! through), except for the calls that take a path or URL. The host's
//! would fetch `http`, `rtsp` and other URLs over the network, past
//! `modules::net`, and cannot open a path on one of our virtual drives,
//! which are not host drives. Titles get a source resolver proxy, and
//! wrappers for the source reader and sink writer made from a URL, that
//! open local files only, with paths on a virtual drive rewritten to their
//! host folder; everything else goes to the host as it is. `MFCreateFile`
//! and `MFBeginCreateFile` take a file path (not a URL) and only have it
//! rewritten, as `modules::files` does for the title's own file calls.
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::collections::HashSet;
use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

use super::files;
use super::xasync::E_NOTIMPL;
use super::xgameruntime::{HRESULT, S_OK};
use crate::{HleModule, hle_export};

const E_NOINTERFACE: HRESULT = 0x8000_4002_u32 as i32;
const E_POINTER: HRESULT = 0x8000_4003_u32 as i32;
/// What Media Foundation answers for a URL scheme it has no handler for.
const UNSUPPORTED_SCHEME: HRESULT = 0xC00D_36C3_u32 as i32;

const IID_IUNKNOWN: [u8; 16] = guid(0x0000_0000, 0x0000, 0x0000, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_RESOLVER: [u8; 16] = guid(
    0xFBE5_A32D,
    0xA497,
    0x4B61,
    [0xBB, 0x85, 0x97, 0xB1, 0xA8, 0x48, 0xA6, 0xE3],
);

const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let (a, b, c) = (a.to_le_bytes(), b.to_le_bytes(), c.to_le_bytes());
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

// The URL rule.

/// Where a resolver may read `url` from: `Ok` with the NUL-terminated
/// string to hand to the host, or `Err((scheme, host))` for anything that
/// is not a local file.
fn local(url: &[u16]) -> Result<Vec<u16>, (String, String)> {
    let text = String::from_utf16_lossy(url);
    let drive = |s: &str| {
        let b = s.as_bytes();
        b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
    };
    let host_of = |rest: &str| rest.split(['/', '\\']).next().unwrap_or("").to_string();
    // Two leading separators, of either kind: to the host, a share.
    let share = |s: &str| {
        let b = s.as_bytes();
        b.len() >= 2 && b[..2].iter().all(|c| b"/\\".contains(c))
    };
    let path = if let Some(rest) = text.strip_prefix(r"\\?\") {
        if !drive(rest) {
            return Err(("unc".into(), host_of(rest.trim_start_matches("UNC\\"))));
        }
        text.clone()
    } else if let Some(rest) = text.strip_prefix(r"\??\") {
        // The same prefix as the object manager spells it; the host's file
        // calls take it too.
        if !drive(rest) {
            return Err(("unc".into(), host_of(rest.trim_start_matches("UNC\\"))));
        }
        return Ok(with_nul(url));
    } else if share(&text) {
        return Err(("unc".into(), host_of(&text[2..])));
    } else if drive(&text) {
        text.clone()
    } else if let Some((scheme, rest)) = text.split_once(':').filter(|(s, _)| {
        s.len() > 1
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(&c))
    }) {
        let scheme = scheme.to_ascii_lowercase();
        let authority = rest.strip_prefix("//");
        if scheme != "file" {
            return Err((scheme, authority.map(host_of).unwrap_or_default()));
        }
        let (path, this_machine) = match authority {
            Some(rest) => {
                let host = host_of(rest);
                if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
                    return Err((scheme, host));
                }
                (&rest[host.len()..], !host.is_empty())
            }
            None => (rest, false),
        };
        let whole = percent_decode(path);
        let path = percent_decode(path.trim_start_matches(['/', '\\'])).replace('/', "\\");
        if !drive(&path) {
            // With no host named, a path that starts with two separators
            // names one: `file:////server/share` is `\\server\share`.
            if !this_machine && share(&whole) {
                return Err((scheme, host_of(whole.trim_start_matches(['/', '\\']))));
            }
            // A local file without a drive: the host resolves it as is.
            return Ok(with_nul(url));
        }
        path
    } else {
        // A relative path.
        return Ok(with_nul(url));
    };
    let wide: Vec<u16> = path.encode_utf16().collect();
    Ok(files::translate(&wide).unwrap_or_else(|| with_nul(&wide)))
}

fn with_nul(s: &[u16]) -> Vec<u16> {
    s.iter().copied().chain([0]).collect()
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        // `from_str_radix` accepts a leading sign, so `%+1` would decode as
        // a control byte. A percent escape is exactly two hex digits.
        let hex = b
            .get(i + 1..i + 3)
            .filter(|h| h.iter().all(|c| c.is_ascii_hexdigit()))
            .and_then(|h| std::str::from_utf8(h).ok());
        match (b[i], hex.and_then(|h| u8::from_str_radix(h, 16).ok())) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 3;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The title's NUL-terminated wide string, without its NUL.
fn units<'a>(s: *const u16) -> &'a [u16] {
    // SAFETY: a non-null, NUL-terminated wide string from the title.
    let len = (0..).take_while(|&i| unsafe { s.add(i).read() } != 0).count();
    // SAFETY: as above, `len` characters before the NUL.
    unsafe { std::slice::from_raw_parts(s, len) }
}

/// The URL to give the host, or the refusal (logged once per scheme and
/// host).
fn checked(url: *const u16) -> Result<Vec<u16>, HRESULT> {
    if url.is_null() {
        return Err(E_POINTER);
    }
    local(units(url)).map_err(|(scheme, host)| {
        static REFUSED: Mutex<Option<HashSet<(String, String)>>> = Mutex::new(None);
        let mut refused = REFUSED.lock().unwrap_or_else(|e| e.into_inner());
        if refused
            .get_or_insert_with(HashSet::new)
            .insert((scheme.clone(), host.clone()))
        {
            tracing::warn!(
                scheme,
                host,
                "media: refused a URL that is not a local file"
            );
        }
        UNSUPPORTED_SCHEME
    })
}

/// A rewritten string the host may still read after the call that took it
/// returns (an asynchronous call's path or URL), kept for the process's
/// life. Each distinct string is kept once.
fn kept(s: Vec<u16>) -> *const u16 {
    static KEPT: Mutex<Option<HashSet<Box<[u16]>>>> = Mutex::new(None);
    let mut kept = KEPT.lock().unwrap_or_else(|e| e.into_inner());
    let kept = kept.get_or_insert_with(HashSet::new);
    if let Some(s) = kept.get(&s[..]) {
        return s.as_ptr();
    }
    let s = s.into_boxed_slice();
    // A boxed slice's characters stay where they are when the set grows.
    let ptr = s.as_ptr();
    kept.insert(s);
    ptr
}

/// The host path for a title's file path: rewritten when it is on a
/// virtual drive, else `None` (the title's own string is used).
fn file_path(path: *const u16) -> Option<Vec<u16>> {
    if path.is_null() {
        return None;
    }
    files::translate(units(path))
}

/// What a wrapper answers when the host lacks the function it forwards to
/// (Windows N editions without the Media Feature Pack).
const PROC_NOT_FOUND: HRESULT = 0x8007_007F_u32 as i32;

/// The host's own function, or a `PROC_NOT_FOUND` return from the caller.
macro_rules! host_or_return {
    ($dll:literal, $name:literal: $ty:ty) => {{
        static ADDRESS: OnceLock<Option<usize>> = OnceLock::new();
        match *ADDRESS.get_or_init(|| crate::host::function($dll, $name)) {
            // SAFETY: the host exports this function with this signature.
            Some(address) => unsafe { std::mem::transmute::<usize, $ty>(address) },
            None => return PROC_NOT_FOUND,
        }
    }};
}

/// Clears a title's out parameter, as a refusing call must.
fn clear(out: *mut Unknown) {
    if !out.is_null() {
        // SAFETY: the title's out parameter.
        unsafe { out.write(std::ptr::null_mut()) };
    }
}

// The proxy resolver.

/// The host's resolver, called through its method table.
#[repr(C)]
struct Host {
    vtable: *const usize,
}

impl Host {
    /// Method `n` of the host object, typed by the caller.
    unsafe fn method<F: Copy>(this: *mut Host, n: usize) -> F {
        // SAFETY: the caller names the slot's real signature; `this` is the
        // host's live resolver.
        unsafe { std::mem::transmute_copy(&*(*this).vtable.add(n)) }
    }
}

#[repr(C)]
pub struct Resolver {
    vtable: &'static Methods,
    host: *mut Host,
    refs: AtomicU32,
}

type Unknown = *mut c_void;

/// Past the methods we know: a newer title's.
extern "system" fn beyond<const SLOT: usize>(_: *mut Resolver) -> HRESULT {
    tracing::warn!(
        slot = format_args!("{SLOT:#x}"),
        "source resolver method not implemented"
    );
    E_NOTIMPL
}

#[repr(C)]
struct Methods {
    query_interface:
        extern "system" fn(*mut Resolver, *const [u8; 16], *mut *mut c_void) -> HRESULT,
    add_ref: extern "system" fn(*mut Resolver) -> u32,
    release: extern "system" fn(*mut Resolver) -> u32,
    create_from_url: extern "system" fn(
        *mut Resolver,
        *const u16,
        u32,
        Unknown,
        *mut u32,
        *mut Unknown,
    ) -> HRESULT,
    create_from_stream: extern "system" fn(
        *mut Resolver,
        Unknown,
        *const u16,
        u32,
        Unknown,
        *mut u32,
        *mut Unknown,
    ) -> HRESULT,
    begin_from_url: extern "system" fn(
        *mut Resolver,
        *const u16,
        u32,
        Unknown,
        *mut Unknown,
        Unknown,
        Unknown,
    ) -> HRESULT,
    end_from_url: extern "system" fn(*mut Resolver, Unknown, *mut u32, *mut Unknown) -> HRESULT,
    begin_from_stream: extern "system" fn(
        *mut Resolver,
        Unknown,
        *const u16,
        u32,
        Unknown,
        *mut Unknown,
        Unknown,
        Unknown,
    ) -> HRESULT,
    end_from_stream: extern "system" fn(*mut Resolver, Unknown, *mut u32, *mut Unknown) -> HRESULT,
    cancel: extern "system" fn(*mut Resolver, Unknown) -> HRESULT,
    /// So that a method a newer title adds logs instead of jumping into
    /// whatever follows the table.
    spare: [extern "system" fn(*mut Resolver) -> HRESULT; 8],
}

static METHODS: Methods = Methods {
    query_interface,
    add_ref,
    release,
    create_from_url,
    create_from_stream,
    begin_from_url,
    end_from_url,
    begin_from_stream,
    end_from_stream,
    cancel,
    spare: [
        beyond::<0x50>,
        beyond::<0x58>,
        beyond::<0x60>,
        beyond::<0x68>,
        beyond::<0x70>,
        beyond::<0x78>,
        beyond::<0x80>,
        beyond::<0x88>,
    ],
};

fn host(this: *mut Resolver) -> *mut Host {
    // SAFETY: title code calls methods on a proxy we made, alive until its
    // last release.
    unsafe { (*this).host }
}

/// Only the resolver's own interfaces: anything else could hand out the
/// host object unguarded.
extern "system" fn query_interface(
    this: *mut Resolver,
    iid: *const [u8; 16],
    out: *mut *mut c_void,
) -> HRESULT {
    if iid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: checked non-null.
    let iid = unsafe { *iid };
    let found = iid == IID_IUNKNOWN || iid == IID_RESOLVER;
    // SAFETY: checked non-null.
    unsafe {
        out.write(if found {
            this.cast()
        } else {
            std::ptr::null_mut()
        })
    };
    if !found {
        return E_NOINTERFACE;
    }
    add_ref(this);
    S_OK
}

extern "system" fn add_ref(this: *mut Resolver) -> u32 {
    // SAFETY: as in `host`.
    unsafe { (*this).refs.fetch_add(1, Ordering::Relaxed) + 1 }
}

extern "system" fn release(this: *mut Resolver) -> u32 {
    // SAFETY: as in `host`.
    let left = unsafe { (*this).refs.fetch_sub(1, Ordering::AcqRel) } - 1;
    if left == 0 {
        // SAFETY: made by `MFCreateSourceResolver`; this was the last
        // reference, to the proxy and to the host object it holds.
        let proxy = unsafe { Box::from_raw(this) };
        // SAFETY: slot 2 is `Release`.
        let release: extern "system" fn(*mut Host) -> u32 = unsafe { Host::method(proxy.host, 2) };
        release(proxy.host);
    }
    left
}

extern "system" fn create_from_url(
    this: *mut Resolver,
    url: *const u16,
    flags: u32,
    props: Unknown,
    kind: *mut u32,
    object: *mut Unknown,
) -> HRESULT {
    let url = match checked(url) {
        Ok(url) => url,
        Err(error) => {
            clear(object);
            return error;
        }
    };
    let host = host(this);
    // SAFETY: slot 3 is `CreateObjectFromURL`.
    let f: extern "system" fn(
        *mut Host,
        *const u16,
        u32,
        Unknown,
        *mut u32,
        *mut Unknown,
    ) -> HRESULT = unsafe { Host::method(host, 3) };
    f(host, url.as_ptr(), flags, props, kind, object)
}

extern "system" fn begin_from_url(
    this: *mut Resolver,
    url: *const u16,
    flags: u32,
    props: Unknown,
    cookie: *mut Unknown,
    callback: Unknown,
    state: Unknown,
) -> HRESULT {
    let url = match checked(url) {
        Ok(url) => kept(url),
        Err(error) => {
            clear(cookie);
            return error;
        }
    };
    let host = host(this);
    // SAFETY: slot 5 is `BeginCreateObjectFromURL`; the URL is kept, so the
    // host may read it while the call runs.
    let f: extern "system" fn(
        *mut Host,
        *const u16,
        u32,
        Unknown,
        *mut Unknown,
        Unknown,
        Unknown,
    ) -> HRESULT = unsafe { Host::method(host, 5) };
    f(host, url, flags, props, cookie, callback, state)
}

extern "system" fn create_from_stream(
    this: *mut Resolver,
    stream: Unknown,
    url: *const u16,
    flags: u32,
    props: Unknown,
    kind: *mut u32,
    object: *mut Unknown,
) -> HRESULT {
    let host = host(this);
    // SAFETY: slot 4 is `CreateObjectFromByteStream`; the URL is only a
    // hint for picking a handler.
    let f: extern "system" fn(
        *mut Host,
        Unknown,
        *const u16,
        u32,
        Unknown,
        *mut u32,
        *mut Unknown,
    ) -> HRESULT = unsafe { Host::method(host, 4) };
    f(host, stream, url, flags, props, kind, object)
}

extern "system" fn end_from_url(
    this: *mut Resolver,
    result: Unknown,
    kind: *mut u32,
    object: *mut Unknown,
) -> HRESULT {
    let host = host(this);
    // SAFETY: slot 6 is `EndCreateObjectFromURL`.
    let f: extern "system" fn(*mut Host, Unknown, *mut u32, *mut Unknown) -> HRESULT =
        unsafe { Host::method(host, 6) };
    f(host, result, kind, object)
}

#[allow(clippy::too_many_arguments)]
extern "system" fn begin_from_stream(
    this: *mut Resolver,
    stream: Unknown,
    url: *const u16,
    flags: u32,
    props: Unknown,
    cookie: *mut Unknown,
    callback: Unknown,
    state: Unknown,
) -> HRESULT {
    let host = host(this);
    // SAFETY: slot 7 is `BeginCreateObjectFromByteStream`.
    let f: extern "system" fn(
        *mut Host,
        Unknown,
        *const u16,
        u32,
        Unknown,
        *mut Unknown,
        Unknown,
        Unknown,
    ) -> HRESULT = unsafe { Host::method(host, 7) };
    f(host, stream, url, flags, props, cookie, callback, state)
}

extern "system" fn end_from_stream(
    this: *mut Resolver,
    result: Unknown,
    kind: *mut u32,
    object: *mut Unknown,
) -> HRESULT {
    let host = host(this);
    // SAFETY: slot 8 is `EndCreateObjectFromByteStream`.
    let f: extern "system" fn(*mut Host, Unknown, *mut u32, *mut Unknown) -> HRESULT =
        unsafe { Host::method(host, 8) };
    f(host, result, kind, object)
}

extern "system" fn cancel(this: *mut Resolver, cookie: Unknown) -> HRESULT {
    let host = host(this);
    // SAFETY: slot 9 is `CancelObjectCreation`.
    let f: extern "system" fn(*mut Host, Unknown) -> HRESULT = unsafe { Host::method(host, 9) };
    f(host, cookie)
}

/// The host's resolver behind our proxy.
pub extern "system" fn MFCreateSourceResolver(out: *mut *mut Resolver) -> HRESULT {
    if out.is_null() {
        return E_POINTER;
    }
    static CREATE: OnceLock<Option<usize>> = OnceLock::new();
    let Some(create) =
        *CREATE.get_or_init(|| crate::host::function("mfplat.dll", "MFCreateSourceResolver"))
    else {
        return UNSUPPORTED_SCHEME;
    };
    // SAFETY: the host's `MFCreateSourceResolver(IMFSourceResolver**)`.
    let create: extern "system" fn(*mut *mut Host) -> HRESULT =
        unsafe { std::mem::transmute(create) };
    let mut host = std::ptr::null_mut();
    let hr = create(&mut host);
    if hr < 0 || host.is_null() {
        return hr;
    }
    let proxy = Box::new(Resolver {
        vtable: &METHODS,
        host,
        refs: AtomicU32::new(1),
    });
    // SAFETY: checked non-null.
    unsafe { out.write(Box::into_raw(proxy)) };
    S_OK
}

// The calls that open a URL or path without a resolver of ours.

/// The host's source reader for a local file. Its own resolver opens the
/// URL, so the URL is checked here.
pub extern "system" fn MFCreateSourceReaderFromURL(
    url: *const u16,
    attributes: Unknown,
    reader: *mut Unknown,
) -> HRESULT {
    let url = match checked(url) {
        Ok(url) => url,
        Err(error) => {
            clear(reader);
            return error;
        }
    };
    let create = host_or_return!("mfreadwrite.dll", "MFCreateSourceReaderFromURL":
        extern "system" fn(*const u16, Unknown, *mut Unknown) -> HRESULT);
    create(url.as_ptr(), attributes, reader)
}

/// The host's sink writer. With a byte stream the URL only hints at the
/// container and nothing is opened from it; without one it names the file
/// written.
pub extern "system" fn MFCreateSinkWriterFromURL(
    url: *const u16,
    stream: Unknown,
    attributes: Unknown,
    writer: *mut Unknown,
) -> HRESULT {
    let create = host_or_return!("mfreadwrite.dll", "MFCreateSinkWriterFromURL":
        extern "system" fn(*const u16, Unknown, Unknown, *mut Unknown) -> HRESULT);
    if !stream.is_null() {
        return create(url, stream, attributes, writer);
    }
    let url = match checked(url) {
        Ok(url) => url,
        Err(error) => {
            clear(writer);
            return error;
        }
    };
    create(url.as_ptr(), stream, attributes, writer)
}

pub extern "system" fn MFCreateFile(
    access: u32,
    open: u32,
    flags: u32,
    path: *const u16,
    stream: *mut Unknown,
) -> HRESULT {
    let create = host_or_return!("mfplat.dll", "MFCreateFile":
        extern "system" fn(u32, u32, u32, *const u16, *mut Unknown) -> HRESULT);
    let host = file_path(path);
    create(
        access,
        open,
        flags,
        host.as_ref().map_or(path, |p| p.as_ptr()),
        stream,
    )
}

/// Asynchronous `MFCreateFile`: the file is opened on a work queue, so a
/// rewritten path is kept. `MFEndCreateFile` and `MFCancelCreateFile` are
/// the host's.
pub extern "system" fn MFBeginCreateFile(
    access: u32,
    open: u32,
    flags: u32,
    path: *const u16,
    callback: Unknown,
    state: Unknown,
    cookie: *mut Unknown,
) -> HRESULT {
    let begin = host_or_return!("mfplat.dll", "MFBeginCreateFile":
        extern "system" fn(u32, u32, u32, *const u16, Unknown, Unknown, *mut Unknown) -> HRESULT);
    let path = file_path(path).map_or(path, kept);
    begin(access, open, flags, path, callback, state, cookie)
}

// The console's own calls for video on the GPU, which the
// host's Media Foundation does not have. Each gives Media Foundation the
// title's D3D12.X device or one of its textures; ours are translated
// objects, and the frames a host decoder makes on the host device would be
// host textures the title cannot use in its own descriptors. Until frames
// can be handed to the title as its own resources, both refuse with the
// error Media Foundation gives for a device it cannot use, so the title
// takes its own way without a GPU decoder (memory buffers, or no video)
// instead of the reporting stub's.

/// `MF_E_UNSUPPORTED_D3D_TYPE`.
const UNSUPPORTED_D3D_TYPE: HRESULT = 0xC00D_6D76_u32 as i32;

/// Says once that the title asked for video on the GPU.
fn no_gpu_video(call: &'static str) {
    static SAID: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    let mut said = SAID.lock().unwrap_or_else(|e| e.into_inner());
    if !said.contains(&call) {
        said.push(call);
        tracing::warn!(
            call,
            "media: the title asked for video on the GPU, which is not served (its device and textures are not the host's); refused with MF_E_UNSUPPORTED_D3D_TYPE"
        );
    }
}

pub extern "system" fn MFResetDXGIDeviceManagerX(manager: Unknown, device: Unknown, _token: u32) -> HRESULT {
    if manager.is_null() || device.is_null() {
        return E_POINTER;
    }
    no_gpu_video("MFResetDXGIDeviceManagerX");
    UNSUPPORTED_D3D_TYPE
}

pub extern "system" fn MFCreateDXGISurfaceBufferX(
    iid: *const [u8; 16],
    surface: Unknown,
    _subresource: u32,
    _bottom_up: i32,
    buffer: *mut Unknown,
) -> HRESULT {
    clear(buffer);
    if iid.is_null() || surface.is_null() || buffer.is_null() {
        return E_POINTER;
    }
    no_gpu_video("MFCreateDXGISurfaceBufferX");
    UNSUPPORTED_D3D_TYPE
}

pub(crate) fn module() -> HleModule {
    HleModule {
        name: "media",
        dlls: &["mfplat.dll"],
        exports: vec![
            hle_export!(MFCreateSourceResolver),
            hle_export!(MFCreateFile),
            hle_export!(MFBeginCreateFile),
            hle_export!(MFResetDXGIDeviceManagerX),
            hle_export!(MFCreateDXGISurfaceBufferX),
        ],
    }
}

/// The source reader and sink writer: `mfreadwrite.dll`.
pub(crate) fn readers() -> HleModule {
    HleModule {
        name: "media readers",
        dlls: &["mfreadwrite.dll"],
        exports: vec![
            hle_export!(MFCreateSourceReaderFromURL),
            hle_export!(MFCreateSinkWriterFromURL),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_resolver_table_has_room_after_its_last_method() {
        let bytes = size_of::<Methods>();
        assert!(bytes >= (10 + 8) * 8, "{bytes} bytes of table");
        let table = std::ptr::from_ref(&METHODS).cast::<*const ()>();
        let mut seen = Vec::new();
        for index in 10..10 + 8 {
            // SAFETY: a `repr(C)` table of function pointers, of at least this many.
            let entry = unsafe { table.add(index).read() };
            assert!(!entry.is_null(), "entry {index}");
            assert!(!seen.contains(&entry), "entry {index} repeats");
            seen.push(entry);
            type Spare = extern "system" fn(*mut Resolver) -> HRESULT;
            // SAFETY: a spare entry, which takes the object and returns a result.
            let spare: Spare = unsafe { std::mem::transmute(entry) };
            assert_eq!(
                spare(std::ptr::null_mut()),
                crate::modules::xasync::E_NOTIMPL
            );
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn text(v: &[u16]) -> String {
        String::from_utf16_lossy(v.strip_suffix(&[0]).unwrap_or(v))
    }

    #[test]
    fn percent_decode_requires_two_hex_digits() {
        assert_eq!(percent_decode("%20"), " ");
        assert_eq!(percent_decode("%+1"), "%+1");
        assert_eq!(percent_decode("%2"), "%2");
        assert_eq!(percent_decode("%%20"), "% ");
        assert_eq!(percent_decode("a%2Gb"), "a%2Gb");
    }

    #[test]
    fn only_local_files_reach_the_host() {
        // Network schemes and shares are refused, naming scheme and host.
        let refused = |url: &str| local(&wide(url)).unwrap_err();
        assert_eq!(
            refused("https://cdn.example.com/a.mp4"),
            ("https".into(), "cdn.example.com".into())
        );
        assert_eq!(refused("RTSP://10.0.0.1:554/x").0, "rtsp");
        assert_eq!(refused("mms://h/x").0, "mms");
        assert_eq!(
            refused(r"\\server\share\a.mp4"),
            ("unc".into(), "server".into())
        );
        assert_eq!(
            refused("file://server/share/a.mp4"),
            ("file".into(), "server".into())
        );

        // A path on a virtual drive goes to its host folder, also as a
        // `file:` URL; other local files pass as they are.
        // Checked by opening the files: `files` may spell the host root
        // differently (absolute, `\\?\` for long paths) from the temp dir.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("movies")).unwrap();
        std::fs::write(dir.path().join("movies").join("intro.mp4"), b"1").unwrap();
        std::fs::write(dir.path().join("movies").join("intro a.mp4"), b"2").unwrap();
        let letter = files::mount(dir.path()).expect("a free drive letter");
        let host = text(&local(&wide(&format!(r"{letter}:\movies\intro.mp4"))).unwrap());
        assert_eq!(
            std::fs::read(&host).ok().as_deref(),
            Some(&b"1"[..]),
            "{host}"
        );
        let from_url =
            text(&local(&wide(&format!("file:///{letter}:/movies/intro%20a.mp4"))).unwrap());
        assert_eq!(
            std::fs::read(&from_url).ok().as_deref(),
            Some(&b"2"[..]),
            "{from_url}"
        );
        assert_eq!(
            text(&local(&wide("file:///C:/Windows/a.wav")).unwrap()),
            r"C:\Windows\a.wav"
        );
        assert_eq!(text(&local(&wide("clip.mp4")).unwrap()), "clip.mp4");
    }

    /// Other spellings of `\\server\share\a.mp4`, as paths and as `file:`
    /// URLs without a host.
    const SHARE_PATHS: [&str; 3] = [
        r"/\server\share\a.mp4",
        r"\/server/share/a.mp4",
        r"\??\UNC\server\share\a.mp4",
    ];
    const SHARE_URLS: [&str; 5] = [
        "file:////server/share/a.mp4",
        "file://///server/share/a.mp4",
        r"file:\\server\share\a.mp4",
        "file:/%5Cserver/share/a.mp4",
        "file:///%5C%5Cserver/share/a.mp4",
    ];

    #[test]
    fn shares_are_refused_however_they_are_spelled() {
        let asked = |url: &str| local(&wide(url)).map(|v| text(&v));
        for path in SHARE_PATHS {
            assert_eq!(asked(path), Err(("unc".into(), "server".into())), "{path}");
        }
        for url in SHARE_URLS {
            assert_eq!(asked(url), Err(("file".into(), "server".into())), "{url}");
        }
        // Local files that look alike still pass: one leading separator, a
        // drive after the slashes, a drive after the object prefix, and the
        // path of a URL that names this machine.
        for local_file in [
            r"\movies\a.mp4",
            "file:///movies/a.mp4",
            r"\??\C:\Windows\a.wav",
            "file://localhost//server/share/a.mp4",
        ] {
            assert_eq!(asked(local_file), Ok(local_file.into()), "{local_file}");
        }
        assert_eq!(
            asked("file:////C:/Windows/a.wav"),
            Ok(r"C:\Windows\a.wav".into())
        );
    }

    /// What the host makes of those spellings: the share, for each.
    #[cfg(windows)]
    #[test]
    fn the_host_reads_those_spellings_as_shares() {
        for path in &SHARE_PATHS[..2] {
            assert_eq!(
                std::path::absolute(path).unwrap().to_str(),
                Some(r"\\server\share\a.mp4"),
                "{path}"
            );
        }
        // The object prefix reaches the host's file calls as it is.
        let windows = std::env::var("SystemRoot").unwrap();
        assert!(std::fs::metadata(format!(r"\??\{windows}")).is_ok());

        let from_url = files::host!("shlwapi.dll", "PathCreateFromUrlW":
            extern "system" fn(*const u16, *mut u16, *mut u32, u32) -> HRESULT);
        let host_path = |url: &str| {
            let url: Vec<u16> = url.encode_utf16().chain([0]).collect();
            let (mut path, mut n) = ([0u16; 260], 260);
            assert_eq!(from_url(url.as_ptr(), path.as_mut_ptr(), &mut n, 0), S_OK);
            String::from_utf16_lossy(&path[..n as usize])
        };
        for url in SHARE_URLS {
            let path = host_path(url);
            assert!(
                path.starts_with(r"\\") && path.ends_with(r"server\share\a.mp4"),
                "{url}: {path}"
            );
        }
        // And of the ones that pass: local paths.
        assert_eq!(
            host_path("file://localhost//server/share/a.mp4"),
            r"\server\share\a.mp4"
        );
        assert_eq!(host_path("file:////C:/Windows/a.wav"), r"C:\Windows\a.wav");
        assert_eq!(host_path("file:///movies/a.mp4"), r"\movies\a.mp4");
    }

    /// Media Foundation started once for the tests that open files, and a
    /// virtual drive holding `clip.wav` (a tenth of a second of silence).
    fn drive_with_a_clip() -> char {
        static DRIVE: OnceLock<(tempfile::TempDir, char)> = OnceLock::new();
        DRIVE
            .get_or_init(|| {
                let startup = files::host!("mfplat.dll", "MFStartup":
                    extern "system" fn(u32, u32) -> HRESULT);
                assert_eq!(startup(0x0002_0070, 0), S_OK);
                let (rate, samples) = (8000u32, 800u32);
                let mut wav = Vec::new();
                wav.extend(b"RIFF");
                wav.extend((36 + samples * 2).to_le_bytes());
                wav.extend(b"WAVEfmt ");
                wav.extend(16u32.to_le_bytes());
                wav.extend(1u16.to_le_bytes()); // PCM
                wav.extend(1u16.to_le_bytes()); // mono
                wav.extend(rate.to_le_bytes());
                wav.extend((rate * 2).to_le_bytes());
                wav.extend(2u16.to_le_bytes());
                wav.extend(16u16.to_le_bytes());
                wav.extend(b"data");
                wav.extend((samples * 2).to_le_bytes());
                wav.resize(wav.len() + samples as usize * 2, 0);
                let dir = tempfile::tempdir().unwrap();
                std::fs::write(dir.path().join("clip.wav"), wav).unwrap();
                let letter = files::mount(dir.path()).expect("a free drive letter");
                (dir, letter)
            })
            .1
    }

    fn release(object: Unknown) {
        assert!(!object.is_null());
        // SAFETY: a live COM object; slot 2 is `Release`.
        let release: extern "system" fn(Unknown) -> u32 =
            unsafe { std::mem::transmute(*(*object.cast::<*const usize>()).add(2)) };
        release(object);
    }

    #[test]
    fn readers_open_files_on_virtual_drives() {
        let letter = drive_with_a_clip();
        let clip = wide(&format!("{letter}:\\clip.wav\0"));
        let mut reader = std::ptr::null_mut();
        let hr = MFCreateSourceReaderFromURL(clip.as_ptr(), std::ptr::null_mut(), &mut reader);
        assert_eq!(hr, S_OK, "{hr:#x}");
        release(reader);

        let url = wide(&format!("file:///{letter}:/clip.wav\0"));
        let hr = MFCreateSourceReaderFromURL(url.as_ptr(), std::ptr::null_mut(), &mut reader);
        assert_eq!(hr, S_OK, "{hr:#x}");
        release(reader);

        let mut stream = std::ptr::null_mut();
        // Read access (1), fail if the file does not exist (0), no flags.
        let hr = MFCreateFile(1, 0, 0, clip.as_ptr(), &mut stream);
        assert_eq!(hr, S_OK, "{hr:#x}");
        release(stream);
        // The drive is not the host's: its own call cannot open the path.
        let host = files::host!("mfplat.dll", "MFCreateFile":
            extern "system" fn(u32, u32, u32, *const u16, *mut Unknown) -> HRESULT);
        assert!(host(1, 0, 0, clip.as_ptr(), &mut stream) < 0);
    }

    #[test]
    fn readers_refuse_the_network() {
        let url = wide("https://cdn.example.com/intro.mp4\0");
        let mut reader = 1usize as Unknown;
        let hr = MFCreateSourceReaderFromURL(url.as_ptr(), std::ptr::null_mut(), &mut reader);
        assert_eq!((hr, reader), (UNSUPPORTED_SCHEME, std::ptr::null_mut()));

        let mut writer = 1usize as Unknown;
        let hr = MFCreateSinkWriterFromURL(
            url.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut writer,
        );
        assert_eq!((hr, writer), (UNSUPPORTED_SCHEME, std::ptr::null_mut()));
    }

    /// `MFBeginCreateFile` opens the file on a work queue after it returns:
    /// the rewritten path must still be there.
    #[test]
    fn asynchronous_file_creation_reads_the_rewritten_path() {
        use std::sync::mpsc;

        #[repr(C)]
        struct Callback {
            vtable: *const usize,
            done: Mutex<mpsc::Sender<HRESULT>>,
        }
        const IID_CALLBACK: [u8; 16] = guid(
            0xA270_03CF,
            0x2354,
            0x4F2A,
            [0x8D, 0x6A, 0xAB, 0x7C, 0xFF, 0x15, 0x43, 0x7E],
        );
        extern "system" fn qi(this: Unknown, iid: *const [u8; 16], out: *mut Unknown) -> HRESULT {
            // SAFETY: MF's arguments.
            let iid = unsafe { *iid };
            let found = iid == IID_IUNKNOWN || iid == IID_CALLBACK;
            // SAFETY: as above.
            unsafe { out.write(if found { this } else { std::ptr::null_mut() }) };
            if found { S_OK } else { E_NOINTERFACE }
        }
        // The callback lives on the test's stack until `Invoke` has run.
        extern "system" fn one(_: Unknown) -> u32 {
            1
        }
        extern "system" fn parameters(_: Unknown, _: *mut u32, _: *mut u32) -> HRESULT {
            0x8000_4001_u32 as i32 // E_NOTIMPL: the defaults.
        }
        extern "system" fn invoke(this: *mut Callback, result: Unknown) -> HRESULT {
            let end = files::host!("mfplat.dll", "MFEndCreateFile":
                extern "system" fn(Unknown, *mut Unknown) -> HRESULT);
            let mut stream = std::ptr::null_mut();
            let hr = end(result, &mut stream);
            if hr >= 0 {
                release(stream);
            }
            // SAFETY: our callback, alive until this send is received.
            let done = unsafe { &(*this).done };
            done.lock().unwrap().send(hr).unwrap();
            S_OK
        }
        let vtable: [usize; 5] = [
            qi as *const () as usize,
            one as *const () as usize,
            one as *const () as usize,
            parameters as *const () as usize,
            invoke as *const () as usize,
        ];

        let letter = drive_with_a_clip();
        let (tx, rx) = mpsc::channel();
        let mut callback = Callback {
            vtable: vtable.as_ptr(),
            done: Mutex::new(tx),
        };
        // A path that is gone (overwritten) once the call returns.
        let mut clip = wide(&format!("{letter}:\\clip.wav\0"));
        let mut cookie = std::ptr::null_mut();
        let hr = MFBeginCreateFile(
            1,
            0,
            0,
            clip.as_ptr(),
            (&raw mut callback).cast(),
            std::ptr::null_mut(),
            &mut cookie,
        );
        clip.fill(0);
        assert_eq!(hr, S_OK, "{hr:#x}");
        let hr = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the work queue completes the call");
        assert_eq!(hr, S_OK, "{hr:#x}");
        if !cookie.is_null() {
            release(cookie);
        }
    }

    /// The console's GPU video calls are served (not the reporting stub)
    /// and refuse with Media Foundation's code for a device it cannot use.
    #[test]
    fn gpu_video_calls_refuse_the_titles_device() {
        let object = 0x1000usize as Unknown;
        assert_eq!(MFResetDXGIDeviceManagerX(object, object, 7), UNSUPPORTED_D3D_TYPE);
        assert_eq!(MFResetDXGIDeviceManagerX(std::ptr::null_mut(), object, 7), E_POINTER);
        let mut buffer = 1usize as Unknown;
        let hr = MFCreateDXGISurfaceBufferX(&IID_IUNKNOWN, object, 0, 0, &mut buffer);
        assert_eq!((hr, buffer), (UNSUPPORTED_D3D_TYPE, std::ptr::null_mut()));
        let names: Vec<_> = module().exports.iter().map(|e| e.name).collect();
        assert!(names.contains(&"MFResetDXGIDeviceManagerX") && names.contains(&"MFCreateDXGISurfaceBufferX"));
    }

    #[test]
    fn interface_ids_are_the_resolvers() {
        assert_eq!(&IID_IUNKNOWN[8..], &[0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
        assert_eq!(&IID_RESOLVER[..4], &[0x2D, 0xA3, 0xE5, 0xFB]);
    }
}
