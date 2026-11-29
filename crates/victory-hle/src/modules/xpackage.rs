//! XPackage: the title's own installation, complete and launchable, with
//! every chunk ready; no other package (content, add-ons) is installed.
//! The package is the folder of the title's executable (`G:` to the title).
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{c_char, c_void};
use std::path::Path;
use std::sync::OnceLock;

use super::xasync::{self, AsyncBlock};
use super::xgameruntime::{
    Guid, HRESULT, Interface, Methods, Object, S_OK, add_ref, missing, put, put_string, text,
    token, with_spare,
};
use crate::runtime;

pub const PROVIDER: Guid = Guid::new(
    0xaf40_6016,
    0xe850,
    0x4aa8,
    [0xa8, 0x8d, 0x2f, 0x3d, 0xcb, 0x9d, 0xac, 0x7e],
);

/// As the title (2026) asks for it. Its slots up to 0xd0 take the
/// arguments the public API lists in the same order; 0x110 uninstalls a
/// package, 0x128/0x130 mount one with UI, 0x138 enumerates packages.
pub const IID_2026: Guid = Guid::new(
    0x0b9d_556e,
    0xab70,
    0x43f4,
    [0xba, 0xa0, 0x99, 0x99, 0xac, 0x4c, 0xb0, 0x40],
);

pub static OBJECT: Object = Object::new("package", &VTABLE);
pub const INTERFACES: &[Interface] = &[(PROVIDER, IID_2026, &OBJECT)];

/// The documented "could not resolve an identifier for the package".
pub const NO_PACKAGE: HRESULT = 0x8924_5208_u32 as i32;

/// Our installation's identifier: the title id in hex (titles keep it in 33
/// bytes and hand it back to us).
pub fn identifier() -> String {
    format!("{:08X}", runtime::title().id)
}

fn is_ours(id: *const c_char) -> bool {
    text(id).is_some_and(|id| id == identifier())
}

/// Bytes in the package folder, counted once on a thread of its own: a
/// large install on slow storage took seconds to walk, on whichever title
/// thread asked first. 0 until counted (the installation is complete
/// either way, which is what titles look at).
fn package_bytes() -> u64 {
    fn size(dir: &Path) -> u64 {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return 0;
        };
        entries
            .flatten()
            .map(|e| match e.metadata() {
                Ok(m) if m.is_dir() => size(&e.path()),
                Ok(m) => m.len(),
                Err(_) => 0,
            })
            .sum()
    }
    static BYTES: OnceLock<u64> = OnceLock::new();
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let folder = runtime::main_image()
            .and_then(runtime::image_path)
            .and_then(|exe| exe.parent().map(Path::to_path_buf));
        let counted = std::thread::Builder::new().name("package size".into()).spawn(move || {
            let _ = BYTES.set(folder.as_deref().map_or(0, size));
        });
        if counted.is_err() {
            let _ = BYTES.set(0);
        }
    });
    BYTES.get().copied().unwrap_or(0)
}

type This = *const Object;

extern "system" fn current_identifier(_: This, size: usize, buffer: *mut u8) -> HRESULT {
    // Titles ask this early: the package's size is counted from now on.
    package_bytes();
    put_string(&identifier(), size, buffer, std::ptr::null_mut())
}

extern "system" fn is_packaged(_: This) -> bool {
    true
}

/// Installation monitors all watch the same finished installation, so the
/// handle is a fixed address.
static MONITOR: u8 = 0;
fn monitor() -> *const c_void {
    (&raw const MONITOR).cast()
}

extern "system" fn create_monitor(
    _: This,
    id: *const c_char,
    _selector_count: u32,
    _selectors: *const c_void,
    _interval_ms: u32,
    _queue: *const c_void,
    out: *mut *const c_void,
) -> HRESULT {
    if !is_ours(id) {
        return NO_PACKAGE;
    }
    put(out, monitor())
}
extern "system" fn close_monitor(_: This, _: *const c_void) {}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub total_bytes: u64,
    pub installed_bytes: u64,
    pub launch_bytes: u64,
    pub launchable: bool,
    pub completed: bool,
}

extern "system" fn progress(_: This, _: *const c_void, out: *mut Progress) {
    let bytes = package_bytes();
    put(
        out,
        Progress {
            total_bytes: bytes,
            installed_bytes: bytes,
            launch_bytes: bytes,
            launchable: true,
            completed: true,
        },
    );
}

/// The installation is complete, so progress never changes.
extern "system" fn register_progress(
    _: This,
    _monitor: *const c_void,
    _context: *mut c_void,
    _callback: *const c_void,
    out: *mut u64,
) -> HRESULT {
    put(out, token())
}

/// The completed installation has no pending progress callbacks to wait for.
extern "system" fn unregister_progress(
    _: This,
    _monitor: *const c_void,
    _token: u64,
    _wait: bool,
) -> bool {
    true
}

/// `XPackageUpdateInstallationMonitor`: whether progress changed since the
/// last update. The installation is complete, so it never does.
extern "system" fn update_monitor(_: This, _monitor: *const c_void) -> bool {
    false
}

/// `XPackageRegisterPackageInstalled`: no package is ever installed while
/// the title runs, so the callback never fires.
extern "system" fn register_installed(
    _: This,
    _queue: *const c_void,
    _context: *mut c_void,
    _callback: *const c_void,
    out: *mut u64,
) -> HRESULT {
    put(out, token())
}

/// `XPackageUnregisterPackageInstalled`: nothing pending to wait for.
extern "system" fn unregister_installed(_: This, _token: u64, _wait: bool) -> bool {
    true
}

/// 0: ready.
// shortcut: every selector counts as installed, including ones the
// package's layout does not have (the console answers those with an
// invalid-selector error); the title asks only about its own
// chunks, which a full install has.
extern "system" fn find_availability(
    _: This,
    id: *const c_char,
    _selector_count: u32,
    _selectors: *const c_void,
    out: *mut u32,
) -> HRESULT {
    if !is_ours(id) {
        return NO_PACKAGE;
    }
    put(out, 0)
}

extern "system" fn change_order(
    _: This,
    id: *const c_char,
    _count: u32,
    _selectors: *const c_void,
) -> HRESULT {
    if is_ours(id) { S_OK } else { NO_PACKAGE }
}

static INSTALL: u8 = 0;

/// Everything is installed: done at once, the result is a monitor.
extern "system" fn install_chunks_async(
    _: This,
    id: *const c_char,
    _count: u32,
    _selectors: *const c_void,
    _interval_ms: u32,
    _suppress_confirmation: bool,
    block: *mut AsyncBlock,
) -> HRESULT {
    let result = if is_ours(id) {
        Ok(xasync::bytes(monitor()))
    } else {
        Err(NO_PACKAGE)
    };
    xasync::finished_with(block, (&raw const INSTALL).cast(), result)
}
extern "system" fn install_chunks_result(
    _: This,
    block: *mut AsyncBlock,
    out: *mut *const c_void,
) -> HRESULT {
    xasync::result(block, (&raw const INSTALL).cast(), out)
}

/// Nothing to download.
extern "system" fn estimate_download(
    _: This,
    id: *const c_char,
    _count: u32,
    _selectors: *const c_void,
    bytes: *mut u64,
    confirm: *mut bool,
) -> HRESULT {
    if !is_ours(id) {
        return NO_PACKAGE;
    }
    if !confirm.is_null() {
        // SAFETY: checked non-null.
        unsafe { confirm.write(false) };
    }
    put(bytes, 0)
}

// shortcut: accepted but nothing is removed (the package folder is the
// user's), so the chunks stay ready; the title's one call site
// (title+0x293b4b0, its chunk manager) would then see them still installed.
extern "system" fn uninstall_chunks(
    _: This,
    id: *const c_char,
    _count: u32,
    _selectors: *const c_void,
) -> HRESULT {
    if is_ours(id) { S_OK } else { NO_PACKAGE }
}

/// Mount handles only come from mounting another package, and there is
/// none.
extern "system" fn mount_path(_: This, _: *const c_void, _: usize, _: *mut u8) -> HRESULT {
    xasync::E_INVALIDARG
}
extern "system" fn close_mount(_: This, _: *const c_void) {}

/// Only other packages are uninstalled this way, and none is installed.
extern "system" fn uninstall_package(_: This, id: *const c_char) -> bool {
    tracing::info!(
        id = text(id).unwrap_or_default(),
        "package uninstall refused"
    );
    false
}

static MOUNT: u8 = 0;

extern "system" fn mount_async(_: This, id: *const c_char, block: *mut AsyncBlock) -> HRESULT {
    tracing::info!(
        id = text(id).unwrap_or_default(),
        "package mount: not installed"
    );
    xasync::finished(block, (&raw const MOUNT).cast(), NO_PACKAGE)
}
extern "system" fn mount_result(
    _: This,
    block: *mut AsyncBlock,
    out: *mut *const c_void,
) -> HRESULT {
    xasync::result(block, (&raw const MOUNT).cast(), out)
}

/// `XPackageDetails`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Details {
    pub identifier: *const c_char,
    /// `XVersion`: major, minor, build, revision.
    pub version: [u16; 4],
    pub kind: u32,
    pub display_name: *const c_char,
    pub description: *const c_char,
    pub publisher: *const c_char,
    pub store_id: *const c_char,
    pub installing: bool,
    pub index: u32,
    pub count: u32,
    pub age_restricted: bool,
    pub title_id: *const c_char,
}

type EnumerationCallback = extern "system" fn(*mut c_void, *const Details) -> bool;

/// The game kind (0) lists this installation, at any scope; content
/// (kind 1, what the title enumerates at title+0x2937bf0) lists nothing,
/// as none is installed.
// shortcut: the version, display name, description and publisher are not
// read from the manifest (its parser skips attributes): 0 and empty.
extern "system" fn enumerate(
    _: This,
    kind: u32,
    _scope: u32,
    context: *mut c_void,
    callback: *const c_void,
) -> HRESULT {
    if kind != 0 || callback.is_null() {
        tracing::debug!(kind, "packages enumerated: none");
        return S_OK;
    }
    let title = runtime::title();
    let text = |s: String| std::ffi::CString::new(s).unwrap_or_default();
    let (identifier, store_id, title_id, empty) =
        (text(identifier()), text(title.store_id.clone()), text(format!("{:08X}", title.id)), text(String::new()));
    let details = Details {
        identifier: identifier.as_ptr(),
        version: [0; 4],
        kind: 0,
        display_name: empty.as_ptr(),
        description: empty.as_ptr(),
        publisher: empty.as_ptr(),
        store_id: store_id.as_ptr(),
        installing: false,
        index: 0,
        count: 1,
        age_restricted: false,
        title_id: title_id.as_ptr(),
    };
    // SAFETY: the title's `XPackageEnumerationCallback`.
    let callback: EnumerationCallback = unsafe { std::mem::transmute(callback) };
    // The strings live until it returns, as the API has it.
    callback(context, &details);
    S_OK
}

/// The user's locale (BCP-47, as "en-US"): the host user's.
// shortcut: the console picks the one of the package's languages that best
// matches the user's; the package's languages are not known here.
pub fn user_locale() -> String {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
        let mut name = [0u16; 85];
        // SAFETY: a buffer of `LOCALE_NAME_MAX_LENGTH` characters.
        let len = unsafe { GetUserDefaultLocaleName(name.as_mut_ptr(), name.len() as i32) };
        if len > 1 {
            return String::from_utf16_lossy(&name[..len as usize - 1]);
        }
    }
    "en-US".into()
}

extern "system" fn get_user_locale(_: This, size: usize, buffer: *mut u8) -> HRESULT {
    put_string(&user_locale(), size, buffer, std::ptr::null_mut())
}

// shortcut: the package's chunk layout is not known here, so none of its
// chunks is listed (each one a title asks about by selector is ready, see
// `find_availability`).
extern "system" fn enumerate_chunk_availability(
    _: This,
    id: *const c_char,
    _kind: u32,
    _context: *mut c_void,
    _callback: *const c_void,
) -> HRESULT {
    if is_ours(id) { S_OK } else { NO_PACKAGE }
}

/// `XPackageInstallChunks`: everything is installed, so a monitor of the
/// finished installation (as `install_chunks_async` gives).
extern "system" fn install_chunks(
    _: This,
    id: *const c_char,
    _count: u32,
    _selectors: *const c_void,
    _interval_ms: u32,
    _suppress_confirmation: bool,
    _queue: *const c_void,
    out: *mut *const c_void,
) -> HRESULT {
    if !is_ours(id) {
        return NO_PACKAGE;
    }
    put(out, monitor())
}

/// No mount handle is ever given (see `mount_path`).
extern "system" fn mount_path_size(_: This, _: *const c_void, _: *mut usize) -> HRESULT {
    xasync::E_INVALIDARG
}

/// `XPackageWriteStats`: what the title wrote to its storage this interval
/// and what it may write.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteStats {
    pub interval: u64,
    pub budget: u64,
    pub elapsed: u64,
    pub bytes_written: u64,
}

/// Writes are not metered here: nothing written, a budget nothing reaches,
/// over an interval that is not zero (titles divide by it).
extern "system" fn write_stats(_: This, out: *mut WriteStats) -> HRESULT {
    put(out, WriteStats { interval: 300, budget: 1 << 40, elapsed: 0, bytes_written: 0 })
}

/// No UWP app is installed beside the game.
extern "system" fn uninstall_uwp_instance(_: This, name: *const c_char) -> HRESULT {
    tracing::info!(name = text(name).unwrap_or_default(), "UWP instance uninstall: none installed");
    NO_PACKAGE
}

// shortcut: the package's features are not known here; none is listed.
extern "system" fn enumerate_features(
    _: This,
    id: *const c_char,
    _context: *mut c_void,
    _callback: *const c_void,
) -> HRESULT {
    if is_ours(id) { S_OK } else { NO_PACKAGE }
}

/// `XPackageKind::Game` for the title's own package; no other is installed.
extern "system" fn package_kind(_: This, id: *const c_char, out: *mut u32) -> HRESULT {
    if !is_ours(id) {
        return NO_PACKAGE;
    }
    put(out, 0u32)
}

static VTABLE: Methods<50> = with_spare([
    missing::<0> as *const (),
    add_ref as *const (),
    add_ref as *const (),
    current_identifier as *const (),    // 0x18
    is_packaged as *const (),           // 0x20
    create_monitor as *const (),        // 0x28
    close_monitor as *const (),         // 0x30
    progress as *const (),              // 0x38
    update_monitor as *const (),        // 0x40 XPackageUpdateInstallationMonitor
    register_progress as *const (),     // 0x48
    unregister_progress as *const (),   // 0x50
    get_user_locale as *const (),        // 0x58 user locale
    find_availability as *const (),     // 0x60
    enumerate_chunk_availability as *const (), // 0x68
    change_order as *const (),          // 0x70
    install_chunks as *const (),         // 0x78
    install_chunks_async as *const (),  // 0x80
    install_chunks_result as *const (), // 0x88
    estimate_download as *const (),     // 0x90
    uninstall_chunks as *const (),      // 0x98
    missing::<20> as *const (),         // 0xa0
    missing::<21> as *const (),         // 0xa8
    unregister_installed as *const (),  // 0xb0 XPackageUnregisterPackageInstalled
    missing::<23> as *const (),         // 0xb8 mount (deprecated)
    mount_path_size as *const (),        // 0xc0
    mount_path as *const (),            // 0xc8
    close_mount as *const (),           // 0xd0
    missing::<27> as *const (),         // 0xd8
    missing::<28> as *const (),         // 0xe0 enumerate packages (older)
    missing::<29> as *const (),         // 0xe8
    write_stats as *const (),            // 0xf0 XPackageGetWriteStats
    missing::<31> as *const (),         // 0xf8
    uninstall_uwp_instance as *const (), // 0x100 XPackageUninstallUWPInstance
    enumerate_features as *const (),     // 0x108 XPackageEnumerateFeatures
    uninstall_package as *const (),     // 0x110
    missing::<35> as *const (),         // 0x118
    missing::<36> as *const (),         // 0x120
    mount_async as *const (),           // 0x128
    mount_result as *const (),          // 0x130
    enumerate as *const (),             // 0x138
    register_installed as *const (), // 0x140 XPackageRegisterPackageInstalled (never)
    package_kind as *const (),           // 0x148 XPackageGetPackageKind
]);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::xgameruntime::method;

    #[test]
    fn the_package_table_has_room_after_its_last_method() {
        crate::modules::xgameruntime::assert_room(&super::VTABLE, 42);
    }

    #[test]
    fn the_game_kind_lists_this_installation_once() {
        use std::sync::atomic::{AtomicU32, Ordering};
        static CALLS: AtomicU32 = AtomicU32::new(0);
        static KIND: AtomicU32 = AtomicU32::new(9);
        extern "system" fn seen(context: *mut c_void, details: *const Details) -> bool {
            assert_eq!(context as usize, 0x77);
            // SAFETY: what the enumeration passes.
            let d = unsafe { &*details };
            let id = unsafe { std::ffi::CStr::from_ptr(d.identifier) }.to_str().unwrap().to_owned();
            assert_eq!(id, identifier());
            KIND.store(d.kind, Ordering::Relaxed);
            CALLS.fetch_add(1, Ordering::Relaxed);
            true
        }
        type Enumerate = extern "system" fn(This, u32, u32, *mut c_void, *const c_void) -> HRESULT;
        let enumerate = method::<Enumerate>(&OBJECT, 0x138);
        let this: This = &OBJECT;
        assert_eq!(enumerate(this, 0, 0, 0x77 as *mut c_void, seen as *const c_void), S_OK);
        assert_eq!((CALLS.load(Ordering::Relaxed), KIND.load(Ordering::Relaxed)), (1, 0));
        assert_eq!(enumerate(this, 1, 1, 0x77 as *mut c_void, seen as *const c_void), S_OK);
        assert_eq!(CALLS.load(Ordering::Relaxed), 1, "no content is installed");
    }

    #[test]
    fn locale_kind_chunks_and_write_stats_are_answered() {
        let this: This = &OBJECT;
        type Locale = extern "system" fn(This, usize, *mut u8) -> HRESULT;
        let locale = method::<Locale>(&OBJECT, 0x58);
        let mut name = [0u8; 85];
        assert_eq!(locale(this, name.len(), name.as_mut_ptr()), S_OK);
        let len = name.iter().position(|&b| b == 0).unwrap();
        let name = std::str::from_utf8(&name[..len]).unwrap();
        assert!(!name.is_empty() && name.is_ascii(), "{name:?}");
        assert_eq!(name, user_locale());
        let mut small = [0u8; 1];
        assert_eq!(locale(this, 1, small.as_mut_ptr()), xasync::E_NOT_SUFFICIENT_BUFFER);

        let ours = format!("{}\0", identifier());
        type Kind = extern "system" fn(This, *const c_char, *mut u32) -> HRESULT;
        let mut kind = 7;
        assert_eq!(method::<Kind>(&OBJECT, 0x148)(this, ours.as_ptr().cast(), &mut kind), S_OK);
        assert_eq!(kind, 0, "Game");
        assert_eq!(method::<Kind>(&OBJECT, 0x148)(this, c"dlc".as_ptr(), &mut kind), NO_PACKAGE);

        type Install = extern "system" fn(
            This,
            *const c_char,
            u32,
            *const c_void,
            u32,
            bool,
            *const c_void,
            *mut *const c_void,
        ) -> HRESULT;
        let mut handle = std::ptr::null();
        let none = std::ptr::null();
        let install = method::<Install>(&OBJECT, 0x78);
        assert_eq!(install(this, ours.as_ptr().cast(), 0, none, 0, false, none, &mut handle), S_OK);
        assert_eq!(handle, monitor());
        assert_eq!(install(this, c"dlc".as_ptr(), 0, none, 0, false, none, &mut handle), NO_PACKAGE);

        type Enumerate = extern "system" fn(This, *const c_char, u32, *mut c_void, *const c_void) -> HRESULT;
        let enumerate = method::<Enumerate>(&OBJECT, 0x68);
        assert_eq!(enumerate(this, ours.as_ptr().cast(), 0, std::ptr::null_mut(), none), S_OK);
        assert_eq!(enumerate(this, c"dlc".as_ptr(), 0, std::ptr::null_mut(), none), NO_PACKAGE);

        let mut stats = WriteStats { interval: 0, budget: 0, elapsed: 9, bytes_written: 9 };
        assert_eq!(method::<extern "system" fn(This, *mut WriteStats) -> HRESULT>(&OBJECT, 0xf0)(this, &mut stats), S_OK);
        assert!(stats.interval > 0 && stats.budget > 0 && stats.bytes_written == 0);
    }

    #[test]
    fn completed_installation_unregisters_progress_immediately() {
        type Register =
            extern "system" fn(This, *const c_void, *mut c_void, *const c_void, *mut u64) -> HRESULT;
        type Unregister = extern "system" fn(This, *const c_void, u64, bool) -> bool;
        extern "system" fn callback(_: *mut c_void, _: *const c_void) {}

        let this: This = &OBJECT;
        let register = method::<Register>(&OBJECT, 0x48);
        assert_eq!(VTABLE.0[0x50 / 8], unregister_progress as *const ());
        let unregister = method::<Unregister>(&OBJECT, 0x50);
        for wait in [false, true] {
            let mut token = 0;
            assert_eq!(
                register(
                    this,
                    monitor(),
                    std::ptr::null_mut(),
                    callback as *const c_void,
                    &mut token
                ),
                S_OK
            );
            assert_ne!(token, 0);
            assert!(unregister(this, monitor(), token, wait));
        }
    }

    #[test]
    fn the_installation_is_complete_and_alone() {
        let this: This = &OBJECT;
        type Id = extern "system" fn(This, usize, *mut u8) -> HRESULT;
        let mut id = [0u8; 33];
        assert_eq!(method::<Id>(&OBJECT, 0x18)(this, 33, id.as_mut_ptr()), S_OK);
        let len = id.iter().position(|&b| b == 0).unwrap();
        assert_eq!(std::str::from_utf8(&id[..len]).unwrap(), identifier());
        assert!(method::<extern "system" fn(This) -> bool>(&OBJECT, 0x20)(
            this
        ));

        type Find =
            extern "system" fn(This, *const c_char, u32, *const c_void, *mut u32) -> HRESULT;
        let mut availability = 9;
        let ours = format!("{}\0", identifier());
        let find = method::<Find>(&OBJECT, 0x60);
        let none = std::ptr::null();
        assert_eq!(
            find(this, ours.as_ptr().cast(), 0, none, &mut availability),
            S_OK
        );
        assert_eq!(availability, 0, "ready");
        assert_eq!(
            find(this, c"dlc".as_ptr(), 0, none, &mut availability),
            NO_PACKAGE
        );

        type Progress_ = extern "system" fn(This, *const c_void, *mut Progress);
        let mut p = Progress {
            total_bytes: 1,
            installed_bytes: 0,
            launch_bytes: 0,
            launchable: false,
            completed: false,
        };
        method::<Progress_>(&OBJECT, 0x38)(this, monitor(), &mut p);
        assert!(p.completed && p.launchable && p.installed_bytes == p.total_bytes);

        type Mount = extern "system" fn(This, *const c_char, *mut AsyncBlock) -> HRESULT;
        let mut block = AsyncBlock {
            queue: std::ptr::null(),
            context: std::ptr::null_mut(),
            callback: None,
            internal: [0; 4],
        };
        assert_eq!(
            method::<Mount>(&OBJECT, 0x128)(this, c"dlc".as_ptr(), &mut block),
            S_OK
        );
        assert_eq!(xasync::XAsyncGetStatus(&mut block, true), NO_PACKAGE);
    }
}

/// Sizes and offsets as the GDK 2610 headers lay them out (a C++ probe
/// compiled against them).
#[cfg(test)]
mod abi {
    use super::*;

    #[test]
    fn layouts_match_the_gdk() {
        assert_layout!(Progress, 32, {
            total_bytes: 0, installed_bytes: 8, launch_bytes: 16, launchable: 24, completed: 25,
        });
        // XPackage.h: four uint64_t.
        assert_layout!(WriteStats, 32, { interval: 0, budget: 8, elapsed: 16, bytes_written: 24 });
        // XPackage.h's XPackageDetails, by its fields' sizes and alignment.
        assert_layout!(Details, 80, {
            identifier: 0, version: 8, kind: 16, display_name: 24, description: 32, publisher: 40,
            store_id: 48, installing: 56, index: 60, count: 64, age_restricted: 68, title_id: 72,
        });
    }
}
