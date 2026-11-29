//! `xgameruntime.dll`: the console game runtime (XGame*, XUser*, XTaskQueue*...).
//!
//! Titles rarely import it. A stub linked into the title loads the DLL with
//! `LoadLibraryExA` (answered with a pseudo handle, see `kernel`), looks up
//! the `*ApiImpl` functions and `XErrorReport` with `GetProcAddress`, and
//! initialises. Each runtime API call then asks `QueryApiImpl` for a COM-style
//! object of its area (provider and interface GUIDs), calls one method and
//! releases it. Until an area is implemented its query fails, and the call
//! returns that error without touching the object. An area's interface id
//! changes when its method table does, so each object answers only the ids
//! whose slots we know. Implemented, as an offline retail console with one
//! signed-in user: task queues and async blocks (`xasync`), the user
//! (`xuser`), system information (`xsystem`), title id, feature checks,
//! invites and events (`xgame`), persistent local storage (`storage`), game
//! saves (`xgamesave`), networking (`xnetworking`), the package
//! (`xpackage`), the store (`xstore`), system dialogs (`xgameui`), speech
//! (`speech`), HDR, URIs, display deferrals and screenshots (`display`).
#![allow(non_snake_case)]
// Title code calls these through its import table, passing pointers the real
// API would trust.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{CStr, c_char, c_void};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use super::{
    display, speech, storage, xasync, xgame, xgamesave, xgameui, xnetworking, xpackage, xstore,
    xsystem, xuser,
};
use crate::{HleModule, hle_export};

pub type HRESULT = i32;
pub const S_OK: HRESULT = 0;
/// `HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED)`.
pub const NOT_SUPPORTED: HRESULT = 0x8007_0032_u32 as i32;
/// A null out pointer, as `IUnknown::QueryInterface` reports it.
pub const E_POINTER: HRESULT = 0x8000_4003_u32 as i32;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Guid {
        Guid {
            data1,
            data2,
            data3,
            data4,
        }
    }
}

impl std::fmt::Display for Guid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let d = self.data4;
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.data1, self.data2, self.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
        )
    }
}

/// A runtime object as title code calls it: its first word points at the
/// method table. Ours are static, so reference counting is a no-op.
#[repr(C)]
pub struct Object {
    vtable: *const *const (),
    /// Named in the log when a title calls a method we lack.
    area: &'static str,
    /// Slots in the method table; a call past them would jump through
    /// whatever follows it.
    slots: usize,
}

// SAFETY: the table is a static array of function addresses.
unsafe impl Sync for Object {}

impl Object {
    pub const fn new<const N: usize>(area: &'static str, methods: &'static Methods<N>) -> Object {
        Object {
            vtable: methods.0.as_ptr(),
            area,
            slots: N,
        }
    }
}

/// An object's method table, by slot (`QueryInterface`, `AddRef`,
/// `Release`, then the area's methods from offset 0x18).
pub struct Methods<const N: usize>(pub [*const (); N]);

// SAFETY: function addresses only.
unsafe impl<const N: usize> Sync for Methods<N> {}

macro_rules! spare {
    ($($slot:literal)*) => { [$(missing::<$slot> as *const ()),*] };
}

/// A table of `N` entries: `known`, then [`missing`] ones. Tables are made
/// longer than the methods we know, so that a method a newer title adds
/// logs instead of jumping into whatever follows the table.
pub const fn with_spare<const K: usize, const N: usize>(known: [*const (); K]) -> Methods<N> {
    let spare = spare!(
        0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23
        24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47
        48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71
        72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95
    );
    assert!(K <= N && N <= spare.len());
    let mut table = [std::ptr::null(); N];
    let mut i = 0;
    while i < N {
        table[i] = if i < K { known[i] } else { spare[i] };
        i += 1;
    }
    Methods(table)
}

/// A (provider, interface id) pair a title may ask for, and our object.
pub type Interface = (Guid, Guid, &'static Object);

const AREAS: &[&[Interface]] = &[
    xasync::INTERFACES,
    xuser::INTERFACES,
    xsystem::INTERFACES,
    xgame::INTERFACES,
    storage::INTERFACES,
    xnetworking::INTERFACES,
    xpackage::INTERFACES,
    display::INTERFACES,
    xgamesave::INTERFACES,
    xstore::INTERFACES,
    xgameui::INTERFACES,
    speech::INTERFACES,
    ERROR_INTERFACES,
];

/// `AddRef` and `Release`.
pub extern "system" fn add_ref(_: *const Object) -> u32 {
    1
}

/// A slot nobody has needed yet; logged with its area. Wrong for a slot
/// that returns `bool` or a value.
pub extern "system" fn missing<const SLOT: usize>(this: *const Object) -> HRESULT {
    // SAFETY: title code calls methods on objects we handed out.
    let area = unsafe { (*this).area };
    tracing::warn!(
        area,
        slot = format_args!("{:#x}", SLOT * 8),
        "runtime method not implemented"
    );
    xasync::E_NOTIMPL
}

/// Writes `value` through `out` if it is non-null.
pub fn put<T>(out: *mut T, value: T) -> HRESULT {
    if out.is_null() {
        return xasync::E_INVALIDARG;
    }
    // SAFETY: checked non-null; the title passes room for a `T`.
    unsafe { out.write(value) };
    S_OK
}

/// Copies `text` and a NUL into the title's `size`-byte buffer and reports
/// the bytes used, as the runtime's string getters do.
pub fn put_string(text: &str, size: usize, buffer: *mut u8, used: *mut usize) -> HRESULT {
    let len = text.len() + 1;
    if buffer.is_null() || size < len {
        return xasync::E_NOT_SUFFICIENT_BUFFER;
    }
    // SAFETY: the buffer holds `size` bytes, checked above.
    unsafe {
        buffer.copy_from_nonoverlapping(text.as_ptr(), text.len());
        buffer.add(text.len()).write(0);
    }
    if !used.is_null() {
        // SAFETY: checked non-null.
        unsafe { used.write(len) };
    }
    S_OK
}

/// The title's NUL-terminated string, if any.
pub fn text(s: *const c_char) -> Option<String> {
    // SAFETY: the title passes a NUL-terminated string or null.
    (!s.is_null()).then(|| unsafe { CStr::from_ptr(s) }.to_string_lossy().into_owned())
}

/// A new registration token for callbacks we never call (events nobody
/// raises offline).
pub fn token() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Calls method `slot` (byte offset) of `object` as title code would.
#[cfg(test)]
pub(crate) fn method<F: Copy>(object: &Object, slot: usize) -> F {
    // SAFETY: the caller names the slot's signature; tables cover the slots
    // tests use.
    unsafe { std::mem::transmute_copy(&*object.vtable.add(slot / 8)) }
}

/// The eight entries after the table's first `old_len` (what it had before
/// they were added) are there, are all different, log their slot and answer
/// `E_NOTIMPL`, like the table's other unwritten entries.
#[cfg(test)]
pub(crate) fn assert_room<const N: usize>(methods: &'static Methods<N>, old_len: usize) {
    assert!(N >= old_len + 8, "{N} entries, {old_len} before");
    let object = Object::new("test", methods);
    let spare = &methods.0[old_len..old_len + 8];
    for (i, &entry) in spare.iter().enumerate() {
        assert!(!entry.is_null(), "entry {}", old_len + i);
        assert!(!spare[..i].contains(&entry), "entry {i} repeats");
        type Spare = extern "system" fn(*const Object) -> HRESULT;
        assert_eq!(
            method::<Spare>(&object, (old_len + i) * 8)(&object),
            xasync::E_NOTIMPL,
            "entry {}",
            old_len + i
        );
    }
}

pub extern "system" fn XGameRuntimeInitialize() -> HRESULT {
    tracing::info!("XGameRuntimeInitialize");
    S_OK
}

pub extern "system" fn XGameRuntimeUninitialize() {
    tracing::info!("XGameRuntimeUninitialize");
}

/// The build of the runtime stub the title was linked with (major in the
/// high 32 bits, minor in the low), from the first initialisation; 0
/// before it. The stub passes the same `version` across GDKs and its own
/// build as `build` (26100.9661 for the 2610 GDK).
static RUNTIME_BUILD: AtomicU64 = AtomicU64::new(0);

pub fn runtime_build() -> u64 {
    RUNTIME_BUILD.load(Ordering::Relaxed)
}

/// Keeps the first stub build seen: the title's own image initialises
/// first; DLLs it loads may come from other GDKs.
fn note_build(build: u64) {
    let _ = RUNTIME_BUILD.compare_exchange(0, build, Ordering::Relaxed, Ordering::Relaxed);
    victory_gpu::device::note_runtime_build(build);
}

/// The arguments identify the title's build of the stub; not checked.
pub extern "system" fn InitializeApiImpl(version: u64, build: u64) -> HRESULT {
    tracing::info!(version, build, "InitializeApiImpl");
    note_build(build);
    S_OK
}

pub extern "system" fn InitializeApiImplEx(version: u64, build: u64, flags: u64) -> HRESULT {
    tracing::info!(version, build, flags, "InitializeApiImplEx");
    note_build(build);
    S_OK
}

/// The stub prefers this one when present. It passes the same three values
/// and a pointer to the title's initialisation options, null unless the
/// title initialises with options (the title does not).
pub extern "system" fn InitializeApiImplEx2(
    version: u64,
    build: u64,
    flags: u64,
    options: *const c_void,
) -> HRESULT {
    tracing::info!(version, build, flags, ?options, "InitializeApiImplEx2");
    note_build(build);
    S_OK
}

pub extern "system" fn UninitializeApiImpl() {
    tracing::info!("UninitializeApiImpl");
}

/// The object for an implemented (provider, interface id); others fail,
/// each pair logged once. A null `out` fails with `E_POINTER`, as
/// `QueryInterface` does (the runtime's own answer is not documented; the
/// title stubs always pass room for the object), and is not logged as an
/// area we lack.
pub extern "system" fn QueryApiImpl(
    provider: *const Guid,
    iid: *const Guid,
    out: *mut *mut c_void,
) -> HRESULT {
    // Each area asked for, with how often.
    static QUERIED: Mutex<Vec<(Guid, Guid, u64)>> = Mutex::new(Vec::new());
    if out.is_null() {
        return E_POINTER;
    }
    // SAFETY: the title passes pointers to GUIDs (null is tolerated).
    let (Some(&provider), Some(&iid)) = (unsafe { provider.as_ref() }, unsafe { iid.as_ref() })
    else {
        return NOT_SUPPORTED;
    };
    #[cfg(feature = "diagnostics")]
    if tracing::enabled!(tracing::Level::DEBUG) {
        // Each runtime call site once: which title code uses which area, when.
        static CALLS: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let from = super::kernel::callers();
        let mut calls = CALLS.lock().unwrap_or_else(|e| e.into_inner());
        if !calls.contains(&from) {
            tracing::debug!(%provider, %iid, %from, "runtime call");
            calls.push(from);
        }
    }
    let found = AREAS
        .iter()
        .flat_map(|area| area.iter())
        .find(|(p, i, _)| (*p, *i) == (provider, iid));
    if let Some(&(_, _, object)) = found {
        // SAFETY: checked non-null; the title passes room for a pointer.
        unsafe { out.write((object as *const Object).cast_mut().cast()) };
        return S_OK;
    }
    let mut queried = QUERIED.lock().unwrap_or_else(|e| e.into_inner());
    match queried.iter_mut().find(|(p, i, _)| (*p, *i) == (provider, iid)) {
        None => {
            queried.push((provider, iid, 1));
            tracing::warn!(%provider, %iid, "runtime API area not implemented");
        }
        // At 2, 4, 8, ... asks, to see one rise with each line of dialogue.
        Some((_, _, calls)) => {
            *calls += 1;
            #[cfg(feature = "diagnostics")]
            if calls.is_power_of_two() {
                tracing::info!(%provider, %iid, calls = *calls, "runtime API area not implemented, asked again");
            }
        }
    }
    NOT_SUPPORTED
}

pub extern "system" fn XErrorReport(hr: HRESULT, message: *const c_char) {
    let text = if message.is_null() {
        "".into()
    } else {
        // SAFETY: a non-null message is a NUL-terminated string.
        unsafe { CStr::from_ptr(message) }.to_string_lossy()
    };
    tracing::warn!(hr = format_args!("{:#010x}", hr as u32), message = %text, "XErrorReport");
    let callback = *ERROR_CALLBACK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((callback, context)) = callback {
        // SAFETY: the title's callback, as it set it.
        let callback: ErrorCallback = unsafe { std::mem::transmute(callback) };
        let message = if message.is_null() {
            c"".as_ptr()
        } else {
            message
        };
        callback(hr, message, context as *mut c_void);
    }
}

/// `XErrorCallback`: the error and its message, with the title's context.
type ErrorCallback = extern "system" fn(HRESULT, *const c_char, *mut c_void) -> bool;

/// The title's error callback and its context, from `XErrorSetCallback`.
static ERROR_CALLBACK: Mutex<Option<(usize, usize)>> = Mutex::new(None);

/// The error area: xgameruntime.lib's `XErrorReport`, `XErrorSetCallback`
/// and `XErrorSetOptions` ask for it (its interface id is the provider's)
/// rather than calling the export.
pub const ERROR_AREA: Guid = Guid::new(
    0x8ca4_67f7,
    0x22e8,
    0x4096,
    [0x84, 0x56, 0xbb, 0x8a, 0xa1, 0x3f, 0x79, 0xd8],
);
static ERROR_OBJECT: Object = Object::new("errors", &ERROR_METHODS);
const ERROR_INTERFACES: &[Interface] = &[(ERROR_AREA, ERROR_AREA, &ERROR_OBJECT)];

extern "system" fn error_report(_: *const Object, hr: HRESULT, message: *const c_char) {
    XErrorReport(hr, message);
}
/// Each report is passed to `callback` (none: no longer).
extern "system" fn error_set_callback(
    _: *const Object,
    callback: Option<ErrorCallback>,
    context: *mut c_void,
) {
    *ERROR_CALLBACK.lock().unwrap_or_else(|e| e.into_inner()) =
        callback.map(|c| (c as usize, context as usize));
}
/// What to do on an error with and without a debugger (debug output, a
/// break, failing fast).
/// shortcut: logged, not acted on; our own reports are not all ones the
/// console would make, and failing fast on them would end the title.
extern "system" fn error_set_options(_: *const Object, debugger: u32, no_debugger: u32) {
    tracing::info!(debugger, no_debugger, "XErrorSetOptions: logged only");
}
static ERROR_METHODS: Methods<6> = Methods([
    missing::<0> as *const (),
    add_ref as *const (),
    add_ref as *const (),
    error_report as *const (),       // 0x18 XErrorReport
    error_set_callback as *const (), // 0x20 XErrorSetCallback
    error_set_options as *const (),  // 0x28 XErrorSetOptions
]);

pub(crate) fn module() -> HleModule {
    HleModule {
        name: "xgameruntime",
        dlls: &["xgameruntime.dll"],
        exports: vec![
            hle_export!(XGameRuntimeInitialize),
            hle_export!(XGameRuntimeUninitialize),
            hle_export!(InitializeApiImpl),
            hle_export!(InitializeApiImplEx),
            hle_export!(InitializeApiImplEx2),
            hle_export!(UninitializeApiImpl),
            hle_export!(QueryApiImpl),
            hle_export!(XErrorReport),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::kernel::{FreeLibrary, GetProcAddress, LoadLibraryExA};

    /// Every (provider, interface) pair we answer for that the GDK (2610)
    /// title stubs in xgameruntime.lib call, with the last slot they use.
    /// A method table shorter than that sends the title through whatever
    /// memory follows it.
    #[test]
    fn method_tables_cover_every_gdk_slot() {
        const GDK_LAST_SLOT: &[(u32, u32, usize)] = &[
            (0x073b_7dcb, 0x073b_7dcb, 0xf0),
            (0x01ac_d177, 0x01ac_d177, 0x120),
            (0x01ac_d177, 0xeb9b_f948, 0x130),
            (0x01ac_d177, 0xcef4_fac0, 0x18),
            (0x7d82_4997, 0x0cc6_a956, 0x50),
            (0xe349_bd1a, 0x1861_cf2e, 0x40),
            (0xb884_675d, 0xb884_675d, 0x18),
            (0x973a_344e, 0x2549_f142, 0x28),
            (0x8836_fe87, 0x8836_fe87, 0x18),
            (0x0651_aae2, 0x0651_aae2, 0x20),
            (0xbbfb_dcc7, 0xbbfb_dcc7, 0x18),
            (0xf4fa_f4d4, 0x41a4_e10c, 0x40),
            (0x37e5_6907, 0xbf23_46b2, 0xa0),
            (0xaf40_6016, 0x0b9d_556e, 0x148),
            (0x03f0_fe74, 0x35f0_7670, 0x20),
            (0x1b33_9674, 0x1b33_9674, 0x28),
            (0xa4f1_aee2, 0x22e6_72d7, 0x88),
            (0x704c_3f58, 0x1bff_f3af, 0x100),
            (0x0dd1_12ac, 0xb09d_803c, 0x298),
            (0x0dd1_12ac, 0x2d42_fea5, 0x240),
            (0xdfcd_4649, 0xeaf6_69df, 0x190),
            (0x3e24_1977, 0xd722_b373, 0xa8),
            (0x0651_aae2, 0x014d_1cc3, 0x38),
            (0x7f0f_e8b8, 0x2e4f_76fe, 0x28),
            (0x95fd_18d2, 0x026b_010c, 0x20),
            (0x8ca4_67f7, 0x8ca4_67f7, 0x28),
        ];
        let interfaces: Vec<_> = AREAS.iter().flat_map(|area| area.iter()).collect();
        for &(provider, iid, last) in GDK_LAST_SLOT {
            let Some((_, _, object)) = interfaces
                .iter()
                .find(|(p, i, _)| (p.data1, i.data1) == (provider, iid))
            else {
                panic!("{provider:08x}/{iid:08x} is no longer served");
            };
            assert!(
                object.slots * 8 > last,
                "{} ({provider:08x}/{iid:08x}): table ends at {:#x}, the GDK calls {last:#x}",
                object.area,
                object.slots * 8 - 8,
            );
        }
    }

    /// The 2610 stubs' error area: a report reaches the title's callback
    /// with its context until the callback is cleared; options are taken.
    #[test]
    fn reported_errors_reach_the_titles_callback() {
        use std::sync::atomic::{AtomicI32, AtomicUsize};
        static SEEN: AtomicI32 = AtomicI32::new(0);
        static CONTEXT: AtomicUsize = AtomicUsize::new(0);
        extern "system" fn seen(hr: HRESULT, message: *const c_char, context: *mut c_void) -> bool {
            // SAFETY: the report passes a NUL-terminated message.
            assert_eq!(unsafe { CStr::from_ptr(message) }, c"broken");
            SEEN.store(hr, Ordering::SeqCst);
            CONTEXT.store(context as usize, Ordering::SeqCst);
            true
        }
        let mut object = std::ptr::null_mut();
        assert_eq!(QueryApiImpl(&ERROR_AREA, &ERROR_AREA, &mut object), S_OK);
        let errors = &ERROR_OBJECT;
        type Set = extern "system" fn(*const Object, Option<ErrorCallback>, *mut c_void);
        type Report = extern "system" fn(*const Object, HRESULT, *const c_char);
        type Options = extern "system" fn(*const Object, u32, u32);
        method::<Set>(errors, 0x20)(errors, Some(seen), 0x5a as *mut c_void);
        method::<Report>(errors, 0x18)(errors, 0x8000_4005_u32 as i32, c"broken".as_ptr());
        assert_eq!(SEEN.load(Ordering::SeqCst), 0x8000_4005_u32 as i32);
        assert_eq!(CONTEXT.load(Ordering::SeqCst), 0x5a);
        method::<Set>(errors, 0x20)(errors, None, std::ptr::null_mut());
        method::<Report>(errors, 0x18)(errors, 1, c"broken".as_ptr());
        assert_eq!(SEEN.load(Ordering::SeqCst), 0x8000_4005_u32 as i32);
        method::<Options>(errors, 0x28)(errors, 1, 4);
    }

    /// Activation and protocol activation take registrations that never
    /// fire; no pending invite can be accepted offline.
    #[test]
    fn activation_areas_register_and_refuse_invites() {
        type Register = extern "system" fn(
            *const Object,
            *const c_void,
            *mut c_void,
            *const c_void,
            *mut u64,
        ) -> HRESULT;
        type Unregister = extern "system" fn(*const Object, u64, bool) -> bool;
        type Accept = extern "system" fn(*const Object, *const c_char) -> HRESULT;
        let null = std::ptr::null();
        for (object, accept) in [
            (&xgame::ACTIVATION_OBJECT, Some(0x28)),
            (&xgame::PROTOCOL_OBJECT, None),
            (&xgame::INVITES_OBJECT, Some(0x38)),
        ] {
            let mut token = 0;
            let register = method::<Register>(object, 0x18);
            assert_eq!(
                register(object, null, null.cast_mut(), null, &mut token),
                S_OK
            );
            assert_ne!(token, 0);
            assert!(method::<Unregister>(object, 0x20)(object, token, true));
            if let Some(at) = accept {
                let refused = method::<Accept>(object, at)(object, c"ms-xbl-invite://x".as_ptr());
                assert_eq!(refused, xasync::E_INVALIDARG);
            }
        }
    }

    /// A null out pointer fails with `E_POINTER`, even for an area we
    /// answer; with room for the object the same query hands it out.
    #[test]
    fn a_query_without_room_for_the_object_fails_with_e_pointer() {
        let (provider, iid) = (&xuser::PROVIDER, &xuser::IID);
        assert_eq!(QueryApiImpl(provider, iid, std::ptr::null_mut()), E_POINTER);
        let unknown = Guid::new(1, 2, 3, [4; 8]);
        assert_eq!(
            QueryApiImpl(&unknown, &unknown, std::ptr::null_mut()),
            E_POINTER
        );
        let mut out = std::ptr::null_mut();
        assert_eq!(QueryApiImpl(provider, iid, &mut out), S_OK);
        assert_eq!(out.cast_const(), (&xuser::OBJECT as *const Object).cast());
    }

    #[test]
    fn title_stub_loads_the_runtime_dynamically() {
        let load = |name: &CStr| LoadLibraryExA(name.as_ptr().cast(), std::ptr::null_mut(), 0x800);
        let runtime = load(c"xgameruntime.dll");
        assert!(!runtime.is_null());
        let proc = |name: &CStr| GetProcAddress(runtime, name.as_ptr().cast());
        for name in [
            c"InitializeApiImpl",
            c"InitializeApiImplEx",
            c"InitializeApiImplEx2",
            c"QueryApiImpl",
            c"UninitializeApiImpl",
            c"XErrorReport",
        ] {
            assert!(!proc(name).is_null(), "{name:?}");
        }
        assert!(proc(c"NotAnExport").is_null());
        let ordinal = std::ptr::without_provenance::<u8>(1);
        assert!(GetProcAddress(runtime, ordinal).is_null());

        type Init = extern "system" fn(u64, u64, u64) -> HRESULT;
        type Query = extern "system" fn(*const Guid, *const Guid, *mut *mut c_void) -> HRESULT;
        // SAFETY: the addresses are our functions with these signatures.
        let (init, query) = unsafe {
            (
                std::mem::transmute::<*mut c_void, Init>(proc(c"InitializeApiImplEx")),
                std::mem::transmute::<*mut c_void, Query>(proc(c"QueryApiImpl")),
            )
        };
        assert_eq!(init(1, 2, 2), S_OK);
        let guid = Guid {
            data1: 1,
            data2: 2,
            data3: 3,
            data4: [4; 8],
        };
        let untouched = 0x1234 as *mut c_void;
        let mut out = untouched;
        assert!(query(&guid, &guid, &mut out) < 0);
        assert_eq!(out, untouched);
        assert_eq!(FreeLibrary(runtime), 1);

        #[cfg(windows)]
        {
            let kernel32 = load(c"kernel32.dll");
            assert!(!kernel32.is_null(), "host DLLs still load from the host");
            assert!(!GetProcAddress(kernel32, c"GetTickCount".as_ptr().cast()).is_null());
        }
    }
}
