//! Virtual drives over host folders: on the console, title storage is a
//! drive of its own, and titles build paths on that assumption.
//!
//! Every title import that takes a path is bound here. A path on a virtual
//! drive (`X:\..`, `X:/..`, `X:`, `\\?\X:\..`) is rewritten to the host
//! folder behind it and handed to the host's own function; any other path
//! goes to the host unchanged. A rewritten narrow path goes to the host's
//! wide twin, so host folders outside the ANSI code page work; never to our
//! wide wrapper, which would rewrite the host path a second time when its
//! drive letter is mounted too. Letters are chosen among those the host
//! does not use, so no host drive is hidden.
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]
#![allow(clippy::too_many_arguments)]

use std::ffi::{CStr, c_char, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use windows_sys::Win32::Globalization::{CP_ACP, MultiByteToWideChar};
use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;

use crate::{HleExport, HleModule, hle_export};

/// The host's own function: what the import would have been bound to.
macro_rules! host {
    ($dll:literal, $name:literal: $ty:ty) => {{
        static ADDRESS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let address = *ADDRESS.get_or_init(|| {
            crate::host::function($dll, $name)
                .unwrap_or_else(|| panic!("the host lacks {}!{}", $dll, $name))
        });
        // SAFETY: the host exports this function with this signature.
        unsafe { std::mem::transmute::<usize, $ty>(address) }
    }};
}
pub(crate) use host;

/// Mounted drives: upper-case letter and host root (UTF-16, no trailing
/// separator, no NUL).
static DRIVES: Mutex<Vec<(u16, Vec<u16>)>> = Mutex::new(Vec::new());

fn drives() -> MutexGuard<'static, Vec<(u16, Vec<u16>)>> {
    DRIVES.lock().unwrap_or_else(|e| e.into_inner())
}

/// Gives the host folder `root` a drive letter (the same one if it already
/// has one): the highest letter neither the host nor another mount uses.
pub fn mount(root: &Path) -> Option<char> {
    mount_in(&mut drives(), root, || {
        // SAFETY: no arguments.
        unsafe { GetLogicalDrives() }
    })
}

fn mount_in(
    drives: &mut Vec<(u16, Vec<u16>)>,
    root: &Path,
    host_drives: impl FnOnce() -> u32,
) -> Option<char> {
    let wide = root_wide(root);
    if let Some(&(letter, _)) = drives.iter().find(|(_, r)| *r == wide) {
        return char::from_u32(letter.into());
    }
    let host = host_drives();
    if host == 0 {
        tracing::warn!(root = %root.display(), "GetLogicalDrives failed");
        return None;
    }
    let letter = (b'D'..=b'Z').rev().find(|&l| {
        host >> (l - b'A') & 1 == 0 && !drives.iter().any(|(m, _)| *m == u16::from(l))
    })?;
    tracing::info!(drive = %char::from(letter), root = %root.display(), "virtual drive");
    drives.push((letter.into(), wide));
    Some(letter.into())
}

/// Gives the host folder `root` a drive letter the console fixes (titles
/// open their package as `G:\..` and temporary files as `T:\..`). A host
/// drive of that letter is hidden from the title.
pub fn mount_at(letter: char, root: &Path) {
    let letter = letter.to_ascii_uppercase();
    let Some(index) = u32::from(letter)
        .checked_sub(u32::from('A'))
        .filter(|i| *i < 26)
    else {
        return;
    };
    // SAFETY: no arguments.
    let hides_host_drive = unsafe { GetLogicalDrives() } >> index & 1 != 0;
    tracing::info!(drive = %letter, root = %root.display(), hides_host_drive, "virtual drive");
    let mut drives = drives();
    drives.retain(|(l, _)| u32::from(*l) != u32::from(letter));
    drives.push((letter as u16, root_wide(root)));
}

/// `root` as UTF-16, absolute, without trailing separators (a drive root
/// keeps its own). An empty root is the current directory, as it is to a
/// path joined to it: it is the title's folder when the title is run by its
/// file name alone (`victory run game.exe`).
fn root_wide(root: &Path) -> Vec<u16> {
    let root = if root.as_os_str().is_empty() {
        Path::new(".")
    } else {
        root
    };
    let root = std::path::absolute(root).unwrap_or_else(|_| root.to_owned());
    let mut wide: Vec<u16> = root.as_os_str().encode_wide().collect();
    while wide.len() > 3 && wide.last().is_some_and(|c| SEPARATORS.contains(c)) {
        wide.pop();
    }
    wide
}

const SEPARATORS: [u16; 2] = [b'\\' as u16, b'/' as u16];
const VERBATIM: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];

/// Host paths from this length on take the `\\?\` form, which lifts the
/// host's MAX_PATH limit (248 characters for a directory, 260 for a file).
const LONG: usize = 248;

/// `root` and the title's `tail` as a `\\?\` path. That form turns off the
/// host's own clean-up, so `/` becomes `\` and `.` and `..` are resolved
/// here (`..` stops at the root).
fn verbatim(root: &[u16], tail: &[u16]) -> Vec<u16> {
    let backslash = u16::from(b'\\');
    let mut out = if root.starts_with(&VERBATIM) {
        root.to_vec()
    } else if let Some(unc) = root.strip_prefix(&[backslash; 2][..]) {
        let mut out = VERBATIM.to_vec();
        out.extend("UNC\\".encode_utf16());
        out.extend_from_slice(unc);
        out
    } else {
        [&VERBATIM[..], root].concat()
    };
    while out.last() == Some(&backslash) {
        out.pop();
    }
    let dot = u16::from(b'.');
    let mut parts: Vec<&[u16]> = Vec::new();
    for part in tail.split(|c| SEPARATORS.contains(c)) {
        match part {
            [] => {}
            [d] if *d == dot => {}
            [d, e] if [*d, *e] == [dot; 2] => drop(parts.pop()),
            _ => parts.push(part),
        }
    }
    for part in parts {
        out.push(backslash);
        out.extend_from_slice(part);
    }
    out
}

/// `tail`'s path components without their separators, `.` dropped and `..`
/// resolved with the drive's root as the floor, and whether the title's path
/// ended with a separator; `None` when `tail` names no `.` or `..` component,
/// the host's own clean-up then agreeing with the console's.
fn clean_path(tail: &[u16]) -> Option<(Vec<&[u16]>, bool)> {
    let dot = u16::from(b'.');
    let mut parts: Vec<&[u16]> = Vec::new();
    let mut dotted = false;
    for part in tail.split(|c| SEPARATORS.contains(c)) {
        match part {
            [] => {}
            [d] if *d == dot => dotted = true,
            [d, e] if [*d, *e] == [dot; 2] => {
                dotted = true;
                // An empty stack is the drive's root: `..` stops there.
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    dotted.then_some((parts, tail.last().is_some_and(|c| SEPARATORS.contains(c))))
}

/// The host path, NUL-terminated, for `path` (without its NUL) if it is on
/// a virtual drive.
pub(crate) fn translate(path: &[u16]) -> Option<Vec<u16>> {
    let (prefix, rest) = match path.strip_prefix(&VERBATIM[..]) {
        Some(rest) => (&VERBATIM[..], rest),
        None => (&[][..], path),
    };
    let &[letter, colon, ..] = rest else {
        return None;
    };
    if colon != u16::from(b':') {
        return None;
    }
    let letter = u8::try_from(letter).ok().filter(u8::is_ascii_alphabetic)?;
    let letter = u16::from(letter.to_ascii_uppercase());
    let drives = drives();
    let (_, root) = drives.iter().find(|(l, _)| *l == letter)?;
    let tail = &rest[2..];
    if prefix.is_empty() && root.len() + tail.len() >= LONG {
        let mut out = verbatim(root, tail);
        out.push(0);
        return Some(out);
    }
    // `..` stops at the drive's root, as it does on the console and in the
    // verbatim form above. The host's own clean-up of a plain path clamps
    // `..` at the host volume's root instead, so a title path with enough of
    // them would leave the folder the drive stands for (a save file written
    // beside its own).
    if let Some((parts, trailing)) = clean_path(tail) {
        let mut out = prefix.to_vec();
        out.extend_from_slice(root);
        for part in parts {
            out.push(b'\\'.into());
            out.extend_from_slice(part);
        }
        if trailing {
            out.push(b'\\'.into());
        }
        out.push(0);
        return Some(out);
    }
    let mut out = prefix.to_vec();
    out.extend_from_slice(root);
    // `X:` and `X:name` are relative to the root.
    if !tail.first().is_some_and(|c| SEPARATORS.contains(c)) {
        out.push(b'\\'.into());
    }
    let verbatim = !prefix.is_empty();
    out.extend(tail.iter().map(|&c| {
        if verbatim && c == u16::from(b'/') {
            b'\\'.into()
        } else {
            c
        }
    }));
    out.push(0);
    Some(out)
}

/// A title's wide path: the host path when it is on a virtual drive, else
/// the title's own pointer.
struct Wide(*const u16, Option<Vec<u16>>);

impl Wide {
    fn ptr(&self) -> *const u16 {
        self.1.as_ref().map_or(self.0, |p| p.as_ptr())
    }

    /// The path for the log; empty for a null one, which the host refuses.
    fn shown(&self) -> String {
        let ptr = self.ptr();
        if ptr.is_null() {
            return String::new();
        }
        // SAFETY: a NUL-terminated wide path (the host path, or the title's).
        unsafe {
            let len = (0..).take_while(|&i| *ptr.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
        }
    }
}

fn wide(path: *const u16) -> Wide {
    if path.is_null() {
        return Wide(path, None);
    }
    // SAFETY: the title passes a NUL-terminated path.
    let path_slice = unsafe {
        let len = (0..).take_while(|&i| *path.add(i) != 0).count();
        std::slice::from_raw_parts(path, len)
    };
    let host = translate(path_slice);
    trace(path_slice, host.as_deref());
    Wide(path, host)
}

/// Every title path at debug level, with the host path if rewritten.
fn trace(path: &[u16], host: Option<&[u16]>) {
    tracing::debug!(
        path = %String::from_utf16_lossy(path),
        host = host.map(|h| String::from_utf16_lossy(&h[..h.len() - 1])),
        "title path"
    );
}

/// A narrow path (ANSI code page, as the host decodes it) on a virtual
/// drive, as a wide host path.
fn narrow(path: *const c_char) -> Option<Vec<u16>> {
    if path.is_null() {
        return None;
    }
    // SAFETY: the title passes a NUL-terminated path.
    let bytes = unsafe { CStr::from_ptr(path) }.to_bytes();
    // The drive part is ASCII in every code page; decode only candidates.
    match bytes.strip_prefix(br"\\?\").unwrap_or(bytes) {
        [letter, b':', ..] if letter.is_ascii_alphabetic() => {}
        _ => {
            tracing::debug!(path = %String::from_utf8_lossy(bytes), "title path");
            return None;
        }
    }
    let len = i32::try_from(bytes.len()).ok()?;
    // SAFETY: sizing call, then a call with room for `n` units.
    let wide = unsafe {
        let n = MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), len, std::ptr::null_mut(), 0);
        let mut wide = vec![0u16; usize::try_from(n).ok()?];
        MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), len, wide.as_mut_ptr(), n);
        wide
    };
    let host = translate(&wide);
    trace(&wide, host.as_deref());
    host
}

/// An ASCII mode string (`"rb"`, `"w, ccs=UTF-8"`) for a wide CRT call.
fn widen(mode: *const c_char) -> Vec<u16> {
    if mode.is_null() {
        return vec![0];
    }
    // SAFETY: a NUL-terminated mode string.
    let bytes = unsafe { CStr::from_ptr(mode) }.to_bytes();
    bytes.iter().map(|&b| u16::from(b)).chain([0]).collect()
}

type Handle = *mut c_void;
type File = *mut c_void;

// kernel32 and its file API sets.

/// `VICTORY_FILE_BUFFERED` (on by default, `=0` off): a read-only,
/// synchronous open of a title file loses `FILE_FLAG_NO_BUFFERING` and
/// `FILE_FLAG_RANDOM_ACCESS`, so the host's file cache and read-ahead serve
/// it. The title opens its archives unbuffered and reads them at loading in
/// some 80,000 small synchronous calls, each of which then waits for the
/// drive. The bytes are the same either way. Opens for writing keep their
/// flags, and so do overlapped ones (`ReadFileScatter` needs no buffering).
/// The same change as Marvisak/VIctory#2427's for packs.
mod title_io {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    const NO_BUFFERING: u32 = 0x2000_0000;
    const RANDOM_ACCESS: u32 = 0x1000_0000;
    const OVERLAPPED: u32 = 0x4000_0000;
    /// GENERIC_WRITE, GENERIC_ALL, FILE_WRITE_DATA, FILE_APPEND_DATA.
    const WRITES: u32 = 0x4000_0000 | 0x1000_0000 | 0x0000_0002 | 0x0000_0004;

    fn buffered() -> bool {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| {
            let on = std::env::var_os("VICTORY_FILE_BUFFERED").is_none_or(|v| v != "0");
            tracing::info!(on, "title files: read-only opens go through the host's file cache (VICTORY_FILE_BUFFERED)");
            on
        })
    }

    /// The flags a read-only open goes to the host with when `on`.
    pub(super) fn sent(access: u32, flags: u32, on: bool) -> u32 {
        if on && access & WRITES == 0 && flags & OVERLAPPED == 0 {
            flags & !(NO_BUFFERING | RANDOM_ACCESS)
        } else {
            flags
        }
    }

    /// The flags an open goes to the host with; the first open of each kind
    /// of flags is logged with its path.
    pub(super) fn flags(path: &str, access: u32, flags: u32) -> u32 {
        let out = sent(access, flags, buffered());
        let read_only = access & WRITES == 0;
        static KINDS: Mutex<Vec<(u32, bool)>> = Mutex::new(Vec::new());
        let mut kinds = KINDS.lock().unwrap_or_else(|e| e.into_inner());
        let kind = (flags & 0xFFFF_0000, read_only);
        if !kinds.contains(&kind) {
            kinds.push(kind);
            tracing::info!(
                flags = format_args!("{flags:#010x}"),
                sent = format_args!("{out:#010x}"),
                access = format_args!("{access:#010x}"),
                path,
                "title file opened, the first with these flags"
            );
        }
        out
    }

    /// Since the last line: calls, bytes, nanoseconds in the host's
    /// `ReadFile`, and of the calls those of 4 KiB or less.
    static READS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
    static LAST: AtomicU64 = AtomicU64::new(0);

    /// A `ReadFile` of the title's, timed. A line every 2 s or more, when
    /// at least 1,000 calls came since the last (the loading bursts).
    pub(super) fn read(len: u32, ns: u64) {
        READS[0].fetch_add(1, Relaxed);
        READS[1].fetch_add(u64::from(len), Relaxed);
        READS[2].fetch_add(ns, Relaxed);
        if len <= 4096 {
            READS[3].fetch_add(1, Relaxed);
        }
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        let now = START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis() as u64;
        let last = LAST.load(Relaxed);
        if now.saturating_sub(last) < 2000
            || LAST.compare_exchange(last, now, Relaxed, Relaxed).is_err()
        {
            return;
        }
        let v: [u64; 4] = std::array::from_fn(|i| READS[i].swap(0, Relaxed));
        if v[0] >= 1000 {
            let secs = (now - last).max(1) as f64 / 1000.0;
            tracing::info!(
                "title ReadFile, last {secs:.1} s: {} calls ({} of 4 KiB or less), {:.1} MB, {:.0} us a call in the host's ReadFile",
                v[0],
                v[3],
                v[1] as f64 / 1e6,
                v[2] as f64 / v[0] as f64 / 1e3,
            );
        }
    }

    #[test]
    fn read_only_opens_lose_no_buffering_and_random_access() {
        const READ: u32 = 0x8000_0000;
        assert_eq!(sent(READ, NO_BUFFERING, true), 0);
        assert_eq!(sent(READ, NO_BUFFERING | RANDOM_ACCESS | 0x80, true), 0x80);
        // An overlapped open keeps its flags (`ReadFileScatter` needs no buffering).
        assert_eq!(
            sent(READ, OVERLAPPED | NO_BUFFERING, true),
            OVERLAPPED | NO_BUFFERING
        );
        assert_eq!(sent(READ, NO_BUFFERING, false), NO_BUFFERING);
        // An open that may write keeps its flags.
        assert_eq!(sent(READ | 0x4000_0000, NO_BUFFERING, true), NO_BUFFERING);
        assert_eq!(sent(0x0000_0002, NO_BUFFERING, true), NO_BUFFERING);
    }
}

pub extern "system" fn CreateFileW(
    path: *const u16,
    access: u32,
    share: u32,
    security: *const c_void,
    disposition: u32,
    flags: u32,
    template: Handle,
) -> Handle {
    let p = wide(path);
    let flags = title_io::flags(&p.shown(), access, flags);
    host!("kernel32.dll", "CreateFileW": extern "system" fn(*const u16, u32, u32, *const c_void, u32, u32, Handle) -> Handle)(
        p.ptr(),
        access,
        share,
        security,
        disposition,
        flags,
        template,
    )
}

pub extern "system" fn CreateFileA(
    path: *const c_char,
    access: u32,
    share: u32,
    security: *const c_void,
    disposition: u32,
    flags: u32,
    template: Handle,
) -> Handle {
    match narrow(path) {
        Some(p) => {
            let flags = title_io::flags(
                &String::from_utf16_lossy(&p[..p.len().saturating_sub(1)]),
                access,
                flags,
            );
            host!("kernel32.dll", "CreateFileW": extern "system" fn(*const u16, u32, u32, *const c_void, u32, u32, Handle) -> Handle)(
                p.as_ptr(),
                access,
                share,
                security,
                disposition,
                flags,
                template,
            )
        }
        None => {
            // SAFETY: the title passes a NUL-terminated path, or none.
            let shown = if path.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(path) }
                    .to_string_lossy()
                    .into_owned()
            };
            let flags = title_io::flags(&shown, access, flags);
            host!("kernel32.dll", "CreateFileA": extern "system" fn(*const c_char, u32, u32, *const c_void, u32, u32, Handle) -> Handle)(
                path,
                access,
                share,
                security,
                disposition,
                flags,
                template,
            )
        }
    }
}

/// Used by Bink.
pub extern "system" fn CreateFile2(
    path: *const u16,
    access: u32,
    share: u32,
    disposition: u32,
    params: *const c_void,
) -> Handle {
    let p = wide(path);
    // CREATEFILE2_EXTENDED_PARAMETERS: dwSize, dwFileAttributes, dwFileFlags,
    // dwSecurityQosFlags, then two pointers (32 bytes on x64). The flags are
    // noted, and with `VICTORY_FILE_BUFFERED` changed in a copy.
    let mut copy = [0u8; 32];
    let mut params = params;
    if !params.is_null() {
        // SAFETY: the title's parameter block; its size is its first word.
        let size = unsafe { *(params as *const u32) } as usize;
        if size >= 12 && size <= copy.len() {
            // SAFETY: as above, `size` bytes of it.
            unsafe { std::ptr::copy_nonoverlapping(params as *const u8, copy.as_mut_ptr(), size) };
            let flags = u32::from_le_bytes([copy[8], copy[9], copy[10], copy[11]]);
            let sent = title_io::flags(&p.shown(), access, flags);
            if sent != flags {
                copy[8..12].copy_from_slice(&sent.to_le_bytes());
                params = copy.as_ptr() as *const c_void;
            }
        }
    }
    host!("kernel32.dll", "CreateFile2": extern "system" fn(*const u16, u32, u32, u32, *const c_void) -> Handle)(
        p.ptr(),
        access,
        share,
        disposition,
        params,
    )
}

pub extern "system" fn DeleteFileA(path: *const c_char) -> i32 {
    match narrow(path) {
        Some(p) => {
            host!("kernel32.dll", "DeleteFileW": extern "system" fn(*const u16) -> i32)(p.as_ptr())
        }
        None => {
            host!("kernel32.dll", "DeleteFileA": extern "system" fn(*const c_char) -> i32)(path)
        }
    }
}

pub extern "system" fn DeleteFileW(path: *const u16) -> i32 {
    let p = wide(path);
    host!("kernel32.dll", "DeleteFileW": extern "system" fn(*const u16) -> i32)(p.ptr())
}

pub extern "system" fn RemoveDirectoryW(path: *const u16) -> i32 {
    let p = wide(path);
    host!("kernel32.dll", "RemoveDirectoryW": extern "system" fn(*const u16) -> i32)(p.ptr())
}

pub extern "system" fn SetFileAttributesW(path: *const u16, attributes: u32) -> i32 {
    let p = wide(path);
    host!("kernel32.dll", "SetFileAttributesW": extern "system" fn(*const u16, u32) -> i32)(
        p.ptr(),
        attributes,
    )
}

pub extern "system" fn GetFileAttributesA(path: *const c_char) -> u32 {
    match narrow(path) {
        Some(p) => {
            host!("kernel32.dll", "GetFileAttributesW": extern "system" fn(*const u16) -> u32)(
                p.as_ptr(),
            )
        }
        None => {
            host!("kernel32.dll", "GetFileAttributesA": extern "system" fn(*const c_char) -> u32)(
                path,
            )
        }
    }
}

pub extern "system" fn CreateDirectoryW(path: *const u16, security: *const c_void) -> i32 {
    let p = wide(path);
    host!("kernel32.dll", "CreateDirectoryW": extern "system" fn(*const u16, *const c_void) -> i32)(
        p.ptr(),
        security,
    )
}

pub extern "system" fn GetFileAttributesExW(
    path: *const u16,
    level: i32,
    info: *mut c_void,
) -> i32 {
    let p = wide(path);
    host!("kernel32.dll", "GetFileAttributesExW": extern "system" fn(*const u16, i32, *mut c_void) -> i32)(
        p.ptr(),
        level,
        info,
    )
}

pub extern "system" fn GetFileAttributesW(path: *const u16) -> u32 {
    let p = wide(path);
    host!("kernel32.dll", "GetFileAttributesW": extern "system" fn(*const u16) -> u32)(p.ptr())
}

/// A file for the host's crash report, by its host path when it is on a
/// virtual drive; the host would not find the title's.
pub extern "system" fn WerRegisterFile(path: *const u16, kind: u32, flags: u32) -> i32 {
    let p = wide(path);
    host!("kernel32.dll", "WerRegisterFile": extern "system" fn(*const u16, u32, u32) -> i32)(
        p.ptr(),
        kind,
        flags,
    )
}

pub extern "system" fn GetDiskFreeSpaceExW(
    path: *const u16,
    available: *mut u64,
    total: *mut u64,
    free: *mut u64,
) -> i32 {
    let p = wide(path);
    host!("kernel32.dll", "GetDiskFreeSpaceExW": extern "system" fn(*const u16, *mut u64, *mut u64, *mut u64) -> i32)(
        p.ptr(),
        available,
        total,
        free,
    )
}

/// Wants a volume root: a virtual drive answers for the host volume its
/// folder is on.
pub extern "system" fn GetDiskFreeSpaceW(
    root: *const u16,
    sectors_per_cluster: *mut u32,
    bytes_per_sector: *mut u32,
    free_clusters: *mut u32,
    clusters: *mut u32,
) -> i32 {
    let mut p = wide(root);
    host_volume_root(&mut p.1);
    host!("kernel32.dll", "GetDiskFreeSpaceW": extern "system" fn(*const u16, *mut u32, *mut u32, *mut u32, *mut u32) -> i32)(
        p.ptr(),
        sectors_per_cluster,
        bytes_per_sector,
        free_clusters,
        clusters,
    )
}

pub extern "system" fn FindFirstFileW(path: *const u16, data: *mut c_void) -> Handle {
    let p = wide(path);
    host!("kernel32.dll", "FindFirstFileW": extern "system" fn(*const u16, *mut c_void) -> Handle)(
        p.ptr(),
        data,
    )
}

pub extern "system" fn FindFirstFileExW(
    path: *const u16,
    level: i32,
    data: *mut c_void,
    search: i32,
    filter: *mut c_void,
    flags: u32,
) -> Handle {
    let p = wide(path);
    host!("kernel32.dll", "FindFirstFileExW": extern "system" fn(*const u16, i32, *mut c_void, i32, *mut c_void, u32) -> Handle)(
        p.ptr(),
        level,
        data,
        search,
        filter,
        flags,
    )
}

pub extern "system" fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32 {
    let (from, to) = (wide(from), wide(to));
    host!("kernel32.dll", "MoveFileExW": extern "system" fn(*const u16, *const u16, u32) -> i32)(
        from.ptr(),
        to.ptr(),
        flags,
    )
}

pub extern "system" fn SetCurrentDirectoryA(path: *const c_char) -> i32 {
    match narrow(path) {
        Some(p) => {
            host!("kernel32.dll", "SetCurrentDirectoryW": extern "system" fn(*const u16) -> i32)(
                p.as_ptr(),
            )
        }
        None => {
            host!("kernel32.dll", "SetCurrentDirectoryA": extern "system" fn(*const c_char) -> i32)(
                path,
            )
        }
    }
}

// The rest of the path-taking file API the console exports. A narrow call
// whose results hold no text goes to the host's wide twin with the path
// decoded as the host would (the ANSI code page); one that hands text back
// (find data, volume names, search results) goes to the host's narrow
// function with the rewritten path in the ANSI code page.

/// A title's narrow path as a wide host path: rewritten when it is on a
/// virtual drive, else decoded as the host would. `None` for null.
fn narrow_wide(path: *const c_char) -> Option<Vec<u16>> {
    if path.is_null() {
        return None;
    }
    narrow(path).or_else(|| {
        // SAFETY: the title passes a NUL-terminated path.
        let bytes = unsafe { CStr::from_ptr(path) }.to_bytes_with_nul();
        let len = i32::try_from(bytes.len()).ok()?;
        // SAFETY: sizing call, then a call with room for `n` units.
        unsafe {
            let n = MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), len, std::ptr::null_mut(), 0);
            let mut wide = vec![0u16; usize::try_from(n).ok()?];
            MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), len, wide.as_mut_ptr(), n);
            Some(wide)
        }
    })
}

fn wide_ptr(path: &Option<Vec<u16>>) -> *const u16 {
    path.as_ref().map_or(std::ptr::null(), |p| p.as_ptr())
}

/// The host path in the ANSI code page, NUL-terminated, when `path` is on
/// a virtual drive (for narrow host calls that hand text back).
fn narrow_host(path: *const c_char) -> Option<Vec<u8>> {
    use windows_sys::Win32::Globalization::WideCharToMultiByte;
    let wide = narrow(path)?;
    let len = i32::try_from(wide.len()).ok()?;
    // SAFETY: sizing call, then a call with room for `n` bytes; `wide` ends
    // in its NUL, which is converted too.
    unsafe {
        let n = WideCharToMultiByte(CP_ACP, 0, wide.as_ptr(), len, std::ptr::null_mut(), 0, std::ptr::null(), std::ptr::null_mut());
        let mut out = vec![0u8; usize::try_from(n).ok()?];
        WideCharToMultiByte(CP_ACP, 0, wide.as_ptr(), len, out.as_mut_ptr(), n, std::ptr::null(), std::ptr::null_mut());
        Some(out)
    }
}

fn narrow_ptr(host: &Option<Vec<u8>>, title: *const c_char) -> *const c_char {
    host.as_ref().map_or(title, |p| p.as_ptr().cast())
}

/// A volume root on a virtual drive (`G:\`) as the root of the host volume
/// its folder is on (`C:\`); calls that want a root refuse a folder.
fn host_volume_root(path: &mut Option<Vec<u16>>) {
    if let Some(host) = path
        && let [letter, colon, sep, ..] = host[..]
        && colon == u16::from(b':')
        && SEPARATORS.contains(&sep)
    {
        *host = vec![letter, colon, sep, 0];
    }
}

pub extern "system" fn SetCurrentDirectoryW(path: *const u16) -> i32 {
    let p = wide(path);
    host!("kernel32.dll", "SetCurrentDirectoryW": extern "system" fn(*const u16) -> i32)(p.ptr())
}

pub extern "system" fn CreateDirectoryA(path: *const c_char, security: *const c_void) -> i32 {
    let p = narrow_wide(path);
    host!("kernel32.dll", "CreateDirectoryW": extern "system" fn(*const u16, *const c_void) -> i32)(
        wide_ptr(&p),
        security,
    )
}

pub extern "system" fn CreateDirectoryExW(
    template: *const u16,
    path: *const u16,
    security: *const c_void,
) -> i32 {
    let (template, path) = (wide(template), wide(path));
    host!("kernel32.dll", "CreateDirectoryExW": extern "system" fn(*const u16, *const u16, *const c_void) -> i32)(
        template.ptr(),
        path.ptr(),
        security,
    )
}

pub extern "system" fn CreateDirectoryExA(
    template: *const c_char,
    path: *const c_char,
    security: *const c_void,
) -> i32 {
    let (template, path) = (narrow_wide(template), narrow_wide(path));
    host!("kernel32.dll", "CreateDirectoryExW": extern "system" fn(*const u16, *const u16, *const c_void) -> i32)(
        wide_ptr(&template),
        wide_ptr(&path),
        security,
    )
}

pub extern "system" fn RemoveDirectoryA(path: *const c_char) -> i32 {
    let p = narrow_wide(path);
    host!("kernel32.dll", "RemoveDirectoryW": extern "system" fn(*const u16) -> i32)(wide_ptr(&p))
}

pub extern "system" fn SetFileAttributesA(path: *const c_char, attributes: u32) -> i32 {
    let p = narrow_wide(path);
    host!("kernel32.dll", "SetFileAttributesW": extern "system" fn(*const u16, u32) -> i32)(
        wide_ptr(&p),
        attributes,
    )
}

/// The attribute data holds no text, so the wide call fills it the same.
pub extern "system" fn GetFileAttributesExA(
    path: *const c_char,
    level: i32,
    info: *mut c_void,
) -> i32 {
    let p = narrow_wide(path);
    host!("kernel32.dll", "GetFileAttributesExW": extern "system" fn(*const u16, i32, *mut c_void) -> i32)(
        wide_ptr(&p),
        level,
        info,
    )
}

pub extern "system" fn GetDiskFreeSpaceExA(
    path: *const c_char,
    available: *mut u64,
    total: *mut u64,
    free: *mut u64,
) -> i32 {
    let p = narrow_wide(path);
    host!("kernel32.dll", "GetDiskFreeSpaceExW": extern "system" fn(*const u16, *mut u64, *mut u64, *mut u64) -> i32)(
        wide_ptr(&p),
        available,
        total,
        free,
    )
}

/// See [`GetDiskFreeSpaceW`].
pub extern "system" fn GetDiskFreeSpaceA(
    root: *const c_char,
    sectors_per_cluster: *mut u32,
    bytes_per_sector: *mut u32,
    free_clusters: *mut u32,
    clusters: *mut u32,
) -> i32 {
    let mut p = narrow(root);
    host_volume_root(&mut p);
    match p {
        Some(p) => host!("kernel32.dll", "GetDiskFreeSpaceW": extern "system" fn(*const u16, *mut u32, *mut u32, *mut u32, *mut u32) -> i32)(
            p.as_ptr(),
            sectors_per_cluster,
            bytes_per_sector,
            free_clusters,
            clusters,
        ),
        None => host!("kernel32.dll", "GetDiskFreeSpaceA": extern "system" fn(*const c_char, *mut u32, *mut u32, *mut u32, *mut u32) -> i32)(
            root,
            sectors_per_cluster,
            bytes_per_sector,
            free_clusters,
            clusters,
        ),
    }
}

/// A virtual drive's root answers as the host volume its folder is on.
pub extern "system" fn GetDriveTypeW(root: *const u16) -> u32 {
    let mut p = wide(root);
    host_volume_root(&mut p.1);
    host!("kernel32.dll", "GetDriveTypeW": extern "system" fn(*const u16) -> u32)(p.ptr())
}

/// See [`GetDriveTypeW`].
pub extern "system" fn GetDriveTypeA(root: *const c_char) -> u32 {
    let mut p = narrow(root);
    host_volume_root(&mut p);
    match p {
        Some(p) => host!("kernel32.dll", "GetDriveTypeW": extern "system" fn(*const u16) -> u32)(p.as_ptr()),
        None => host!("kernel32.dll", "GetDriveTypeA": extern "system" fn(*const c_char) -> u32)(root),
    }
}

/// A virtual drive's root answers as the host volume its folder is on.
pub extern "system" fn GetVolumeInformationW(
    root: *const u16,
    name: *mut u16,
    name_size: u32,
    serial: *mut u32,
    max_component: *mut u32,
    flags: *mut u32,
    file_system: *mut u16,
    file_system_size: u32,
) -> i32 {
    let mut p = wide(root);
    host_volume_root(&mut p.1);
    host!("kernel32.dll", "GetVolumeInformationW": extern "system" fn(*const u16, *mut u16, u32, *mut u32, *mut u32, *mut u32, *mut u16, u32) -> i32)(
        p.ptr(),
        name,
        name_size,
        serial,
        max_component,
        flags,
        file_system,
        file_system_size,
    )
}

/// See [`GetVolumeInformationW`]; names come back in the ANSI code page.
pub extern "system" fn GetVolumeInformationA(
    root: *const c_char,
    name: *mut c_char,
    name_size: u32,
    serial: *mut u32,
    max_component: *mut u32,
    flags: *mut u32,
    file_system: *mut c_char,
    file_system_size: u32,
) -> i32 {
    let mut p = narrow_host(root);
    if let Some(host) = &mut p
        && let [letter, b':', sep, ..] = host[..]
        && (sep == b'\\' || sep == b'/')
    {
        *host = vec![letter, b':', sep, 0];
    }
    host!("kernel32.dll", "GetVolumeInformationA": extern "system" fn(*const c_char, *mut c_char, u32, *mut u32, *mut u32, *mut u32, *mut c_char, u32) -> i32)(
        narrow_ptr(&p, root),
        name,
        name_size,
        serial,
        max_component,
        flags,
        file_system,
        file_system_size,
    )
}

/// The volume path comes back as the host's.
pub extern "system" fn GetVolumePathNameW(path: *const u16, out: *mut u16, len: u32) -> i32 {
    let p = wide(path);
    host!("kernel32.dll", "GetVolumePathNameW": extern "system" fn(*const u16, *mut u16, u32) -> i32)(
        p.ptr(),
        out,
        len,
    )
}

/// See [`GetVolumePathNameW`].
pub extern "system" fn GetVolumePathNameA(path: *const c_char, out: *mut c_char, len: u32) -> i32 {
    let p = narrow_host(path);
    host!("kernel32.dll", "GetVolumePathNameA": extern "system" fn(*const c_char, *mut c_char, u32) -> i32)(
        narrow_ptr(&p, path),
        out,
        len,
    )
}

/// The name made comes back as a host path, which the title can use as it
/// is.
pub extern "system" fn GetTempFileNameW(
    path: *const u16,
    prefix: *const u16,
    unique: u32,
    out: *mut u16,
) -> u32 {
    let p = wide(path);
    host!("kernel32.dll", "GetTempFileNameW": extern "system" fn(*const u16, *const u16, u32, *mut u16) -> u32)(
        p.ptr(),
        prefix,
        unique,
        out,
    )
}

/// Both the folders searched and the file may be on a virtual drive; what
/// is found comes back as a host path.
pub extern "system" fn SearchPathW(
    folders: *const u16,
    file: *const u16,
    extension: *const u16,
    len: u32,
    out: *mut u16,
    file_part: *mut *mut u16,
) -> u32 {
    let (folders, file) = (wide(folders), wide(file));
    host!("kernel32.dll", "SearchPathW": extern "system" fn(*const u16, *const u16, *const u16, u32, *mut u16, *mut *mut u16) -> u32)(
        folders.ptr(),
        file.ptr(),
        extension,
        len,
        out,
        file_part,
    )
}

/// See [`SearchPathW`].
pub extern "system" fn SearchPathA(
    folders: *const c_char,
    file: *const c_char,
    extension: *const c_char,
    len: u32,
    out: *mut c_char,
    file_part: *mut *mut c_char,
) -> u32 {
    let (f, n) = (narrow_host(folders), narrow_host(file));
    host!("kernel32.dll", "SearchPathA": extern "system" fn(*const c_char, *const c_char, *const c_char, u32, *mut c_char, *mut *mut c_char) -> u32)(
        narrow_ptr(&f, folders),
        narrow_ptr(&n, file),
        extension,
        len,
        out,
        file_part,
    )
}

/// The find data holds names, so this stays narrow.
pub extern "system" fn FindFirstFileA(path: *const c_char, data: *mut c_void) -> Handle {
    let p = narrow_host(path);
    host!("kernel32.dll", "FindFirstFileA": extern "system" fn(*const c_char, *mut c_void) -> Handle)(
        narrow_ptr(&p, path),
        data,
    )
}

/// See [`FindFirstFileA`].
pub extern "system" fn FindFirstFileExA(
    path: *const c_char,
    level: i32,
    data: *mut c_void,
    search: i32,
    filter: *mut c_void,
    flags: u32,
) -> Handle {
    let p = narrow_host(path);
    host!("kernel32.dll", "FindFirstFileExA": extern "system" fn(*const c_char, i32, *mut c_void, i32, *mut c_void, u32) -> Handle)(
        narrow_ptr(&p, path),
        level,
        data,
        search,
        filter,
        flags,
    )
}

pub extern "system" fn MoveFileW(from: *const u16, to: *const u16) -> i32 {
    let (from, to) = (wide(from), wide(to));
    host!("kernel32.dll", "MoveFileW": extern "system" fn(*const u16, *const u16) -> i32)(
        from.ptr(),
        to.ptr(),
    )
}

pub extern "system" fn MoveFileA(from: *const c_char, to: *const c_char) -> i32 {
    let (from, to) = (narrow_wide(from), narrow_wide(to));
    host!("kernel32.dll", "MoveFileW": extern "system" fn(*const u16, *const u16) -> i32)(
        wide_ptr(&from),
        wide_ptr(&to),
    )
}

pub extern "system" fn MoveFileExA(from: *const c_char, to: *const c_char, flags: u32) -> i32 {
    let (from, to) = (narrow_wide(from), narrow_wide(to));
    host!("kernel32.dll", "MoveFileExW": extern "system" fn(*const u16, *const u16, u32) -> i32)(
        wide_ptr(&from),
        wide_ptr(&to),
        flags,
    )
}

pub extern "system" fn CopyFileW(from: *const u16, to: *const u16, fail_if_exists: i32) -> i32 {
    let (from, to) = (wide(from), wide(to));
    host!("kernel32.dll", "CopyFileW": extern "system" fn(*const u16, *const u16, i32) -> i32)(
        from.ptr(),
        to.ptr(),
        fail_if_exists,
    )
}

pub extern "system" fn CopyFileA(from: *const c_char, to: *const c_char, fail_if_exists: i32) -> i32 {
    let (from, to) = (narrow_wide(from), narrow_wide(to));
    host!("kernel32.dll", "CopyFileW": extern "system" fn(*const u16, *const u16, i32) -> i32)(
        wide_ptr(&from),
        wide_ptr(&to),
        fail_if_exists,
    )
}

pub extern "system" fn CopyFileExW(
    from: *const u16,
    to: *const u16,
    progress: *const c_void,
    data: *mut c_void,
    cancel: *mut i32,
    flags: u32,
) -> i32 {
    let (from, to) = (wide(from), wide(to));
    host!("kernel32.dll", "CopyFileExW": extern "system" fn(*const u16, *const u16, *const c_void, *mut c_void, *mut i32, u32) -> i32)(
        from.ptr(),
        to.ptr(),
        progress,
        data,
        cancel,
        flags,
    )
}

pub extern "system" fn CopyFileExA(
    from: *const c_char,
    to: *const c_char,
    progress: *const c_void,
    data: *mut c_void,
    cancel: *mut i32,
    flags: u32,
) -> i32 {
    let (from, to) = (narrow_wide(from), narrow_wide(to));
    host!("kernel32.dll", "CopyFileExW": extern "system" fn(*const u16, *const u16, *const c_void, *mut c_void, *mut i32, u32) -> i32)(
        wide_ptr(&from),
        wide_ptr(&to),
        progress,
        data,
        cancel,
        flags,
    )
}

pub extern "system" fn CopyFile2(from: *const u16, to: *const u16, params: *const c_void) -> i32 {
    let (from, to) = (wide(from), wide(to));
    host!("kernel32.dll", "CopyFile2": extern "system" fn(*const u16, *const u16, *const c_void) -> i32)(
        from.ptr(),
        to.ptr(),
        params,
    )
}

pub extern "system" fn ReplaceFileW(
    replaced: *const u16,
    replacement: *const u16,
    backup: *const u16,
    flags: u32,
    exclude: *mut c_void,
    reserved: *mut c_void,
) -> i32 {
    let (replaced, replacement, backup) = (wide(replaced), wide(replacement), wide(backup));
    host!("kernel32.dll", "ReplaceFileW": extern "system" fn(*const u16, *const u16, *const u16, u32, *mut c_void, *mut c_void) -> i32)(
        replaced.ptr(),
        replacement.ptr(),
        backup.ptr(),
        flags,
        exclude,
        reserved,
    )
}

pub extern "system" fn ReplaceFileA(
    replaced: *const c_char,
    replacement: *const c_char,
    backup: *const c_char,
    flags: u32,
    exclude: *mut c_void,
    reserved: *mut c_void,
) -> i32 {
    let (replaced, replacement, backup) =
        (narrow_wide(replaced), narrow_wide(replacement), narrow_wide(backup));
    host!("kernel32.dll", "ReplaceFileW": extern "system" fn(*const u16, *const u16, *const u16, u32, *mut c_void, *mut c_void) -> i32)(
        wide_ptr(&replaced),
        wide_ptr(&replacement),
        wide_ptr(&backup),
        flags,
        exclude,
        reserved,
    )
}

// The C runtime (ucrtbase, which the title's CRT imports bind to).

pub extern "C" fn _wfopen(path: *const u16, mode: *const u16) -> File {
    let p = wide(path);
    host!("ucrtbase.dll", "_wfopen": extern "C" fn(*const u16, *const u16) -> File)(p.ptr(), mode)
}

pub extern "C" fn _wfopen_s(out: *mut File, path: *const u16, mode: *const u16) -> i32 {
    let p = wide(path);
    host!("ucrtbase.dll", "_wfopen_s": extern "C" fn(*mut File, *const u16, *const u16) -> i32)(
        out,
        p.ptr(),
        mode,
    )
}

pub extern "C" fn _wfsopen(path: *const u16, mode: *const u16, share: i32) -> File {
    let p = wide(path);
    host!("ucrtbase.dll", "_wfsopen": extern "C" fn(*const u16, *const u16, i32) -> File)(
        p.ptr(),
        mode,
        share,
    )
}

/// The file offset an OVERLAPPED asks for (0 without one).
fn overlapped_offset(overlapped: *mut c_void) -> u64 {
    if overlapped.is_null() {
        return 0;
    }
    // SAFETY: the title's OVERLAPPED: Offset and OffsetHigh at 16 and 20.
    unsafe {
        (overlapped as *const u8)
            .add(16)
            .cast::<u64>()
            .read_unaligned()
    }
}

/// `VICTORY_READ_BOUNCE=1`: a read of 64 KiB or more goes through a buffer of ours, 8 MiB at a
/// time, and is copied into the title's memory from user mode.
///
/// The title reads its 271 MiB shader database (the start's `fxdb`, read by title+0x313fc0
/// into pages it mapped with `XMemMapPhysicalPagesScatter`) in one `ReadFile`. On a Ryzen 7
/// 5700X with Windows 10, whole runs of 512 KiB and 1 MiB of it held zeros right after a read
/// that reported every byte, with the views committed and writable and the file holding
/// bytes there; the loader then read a size of 0 and stopped at its own breakpoint
/// (title+0x22106e0) about 2 s into the start, in streaks of hours. Read through this buffer,
/// no run of zeros was left in 8 starts out of 8.
///
/// Synchronous as the title's own reads are: an asynchronous handle's read is waited for.
fn bounced_read(
    file: *mut c_void,
    buffer: *mut u8,
    len: u32,
    read: *mut u32,
    overlapped: *mut c_void,
) -> i32 {
    use windows_sys::Win32::Foundation::{ERROR_IO_PENDING, GetLastError, SetLastError};
    let host_read = host!("kernel32.dll", "ReadFile": extern "system" fn(*mut c_void, *mut u8, u32, *mut u32, *mut c_void) -> i32);
    let get_result = host!("kernel32.dll", "GetOverlappedResult": extern "system" fn(*mut c_void, *mut c_void, *mut u32, i32) -> i32);
    const CHUNK: usize = 8 << 20;
    let mut tmp = vec![0u8; CHUNK.min(len as usize)];
    let mut offset = overlapped_offset(overlapped);
    let mut total: u32 = 0;
    while total < len {
        let want = ((len - total) as usize).min(CHUNK) as u32;
        let mut got: u32 = 0;
        // OVERLAPPED: Internal, InternalHigh, Offset and OffsetHigh, hEvent (none: the handle).
        let mut ov: [u64; 4] = [0, 0, offset, 0];
        let ov_ptr: *mut c_void = if overlapped.is_null() {
            std::ptr::null_mut()
        } else {
            ov.as_mut_ptr().cast()
        };
        let mut ok = host_read(file, tmp.as_mut_ptr(), want, &mut got, ov_ptr);
        // SAFETY: plain call.
        if ok == 0 && !ov_ptr.is_null() && unsafe { GetLastError() } == ERROR_IO_PENDING {
            ok = get_result(file, ov_ptr, &mut got, 1);
        }
        if ok == 0 {
            // SAFETY: plain call.
            let error = unsafe { GetLastError() };
            if total > 0 {
                break;
            }
            // SAFETY: plain call.
            unsafe { SetLastError(error) };
            return 0;
        }
        if got == 0 {
            break;
        }
        // From user mode: a guarded block faults into the guard as the title's own writes do.
        // SAFETY: `got` bytes of ours into the title's buffer, which holds `len`.
        unsafe {
            std::ptr::copy_nonoverlapping(tmp.as_ptr(), buffer.add(total as usize), got as usize)
        };
        total += got;
        offset += u64::from(got);
        if got < want {
            break;
        }
    }
    if !read.is_null() {
        // SAFETY: the title's out pointer.
        unsafe { *read = total };
    }
    if !overlapped.is_null() {
        // The title's OVERLAPPED says it is done, with how much.
        // SAFETY: its Internal (status) and InternalHigh (bytes).
        unsafe {
            (overlapped as *mut u64).write_unaligned(0);
            (overlapped as *mut u64)
                .add(1)
                .write_unaligned(u64::from(total));
        }
    }
    1
}

// Kernel reads into title memory. The GPU side leaves blocks of title GPU
// buffers read-only to see the title's next write, and the kernel's writes
// fail there instead of faulting into its handler; the title's
// synchronous reads (title+0x313fc0) read straight into 4 KiB-aligned
// destinations and retry a failed `ReadFile` forever. So the destination
// is opened first, and not guarded again before the call is done.

pub extern "system" fn ReadFile(
    file: *mut c_void,
    buffer: *mut u8,
    len: u32,
    read: *mut u32,
    overlapped: *mut c_void,
) -> i32 {
    let writing = victory_gpu::kernel_writing(buffer as usize, len as usize);
    static BOUNCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let bounce =
        *BOUNCE.get_or_init(|| std::env::var_os("VICTORY_READ_BOUNCE").is_some_and(|v| v == "1"));
    let began = std::time::Instant::now();
    let done = if bounce && len >= 0x10000 {
        bounced_read(file, buffer, len, read, overlapped)
    } else {
        host!("kernel32.dll", "ReadFile": extern "system" fn(*mut c_void, *mut u8, u32, *mut u32, *mut c_void) -> i32)(
            file, buffer, len, read, overlapped,
        )
    };
    let ns = began.elapsed().as_nanos() as u64;
    // The call's error is the title's to ask for.
    // SAFETY: plain calls.
    let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
    title_io::read(len, ns);
    // shortcut: a read that goes on after the call (overlapped) is written
    // into pages the kernel has locked by now: it lands all the same, but a
    // refresh that guards its blocks before it does will not see it.
    if done == 0 && error == windows_sys::Win32::Foundation::ERROR_IO_PENDING {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| tracing::info!(len, "ReadFile: a read of the title's goes on after the call"));
    }
    if done == 0 && error == windows_sys::Win32::Foundation::ERROR_NOACCESS {
        static FAILED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = FAILED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if n.is_power_of_two() {
            tracing::warn!(n, buffer = format_args!("{buffer:p}"), len, "ReadFile: the title's buffer could not be written");
        }
    }
    drop(writing);
    // SAFETY: as above.
    unsafe { windows_sys::Win32::Foundation::SetLastError(error) };
    done
}

/// The host CRT reads large requests straight into the caller's buffer
/// through the kernel, whose write fails on a guarded block instead of
/// faulting into the guard. So the bytes are read beside, a chunk at a time
/// (a caller may ask for far more than the file holds), and copied in from
/// user mode, where a guarded block faults into the guard like the title's
/// own writes. Returns the items read, as the CRT does; the bytes of a
/// partial last item are copied too, as the CRT leaves them.
pub extern "C" fn fread(buffer: *mut u8, size: usize, count: usize, stream: File) -> usize {
    let _writing = victory_gpu::kernel_writing(buffer as usize, size.saturating_mul(count));
    host!("ucrtbase.dll", "fread": extern "C" fn(*mut u8, usize, usize, File) -> usize)(
        buffer, size, count, stream,
    )
}

pub extern "C" fn fopen(path: *const c_char, mode: *const c_char) -> File {
    match narrow(path) {
        Some(p) => host!("ucrtbase.dll", "_wfopen": extern "C" fn(*const u16, *const u16) -> File)(
            p.as_ptr(),
            widen(mode).as_ptr(),
        ),
        None => {
            host!("ucrtbase.dll", "fopen": extern "C" fn(*const c_char, *const c_char) -> File)(
                path, mode,
            )
        }
    }
}

pub extern "C" fn fopen_s(out: *mut File, path: *const c_char, mode: *const c_char) -> i32 {
    match narrow(path) {
        Some(p) => {
            host!("ucrtbase.dll", "_wfopen_s": extern "C" fn(*mut File, *const u16, *const u16) -> i32)(
                out,
                p.as_ptr(),
                widen(mode).as_ptr(),
            )
        }
        None => {
            host!("ucrtbase.dll", "fopen_s": extern "C" fn(*mut File, *const c_char, *const c_char) -> i32)(
                out, path, mode,
            )
        }
    }
}

/// `_open(path, flags[, mode])` is variadic; on x64 the optional integer
/// travels in the same register either way, so it is passed on as is.
pub extern "C" fn _open(path: *const c_char, flags: i32, mode: i32) -> i32 {
    match narrow(path) {
        Some(p) => host!("ucrtbase.dll", "_wopen": extern "C" fn(*const u16, i32, i32) -> i32)(
            p.as_ptr(),
            flags,
            mode,
        ),
        None => host!("ucrtbase.dll", "_open": extern "C" fn(*const c_char, i32, i32) -> i32)(
            path, flags, mode,
        ),
    }
}

/// See [`_open`]; used by libHttpClient.
pub extern "C" fn _wopen(path: *const u16, flags: i32, mode: i32) -> i32 {
    let p = wide(path);
    host!("ucrtbase.dll", "_wopen": extern "C" fn(*const u16, i32, i32) -> i32)(
        p.ptr(),
        flags,
        mode,
    )
}

pub extern "C" fn _wstat64(path: *const u16, stat: *mut c_void) -> i32 {
    let p = wide(path);
    host!("ucrtbase.dll", "_wstat64": extern "C" fn(*const u16, *mut c_void) -> i32)(p.ptr(), stat)
}

pub extern "C" fn _stat64i32(path: *const c_char, stat: *mut c_void) -> i32 {
    match narrow(path) {
        Some(p) => {
            host!("ucrtbase.dll", "_wstat64i32": extern "C" fn(*const u16, *mut c_void) -> i32)(
                p.as_ptr(),
                stat,
            )
        }
        None => {
            host!("ucrtbase.dll", "_stat64i32": extern "C" fn(*const c_char, *mut c_void) -> i32)(
                path, stat,
            )
        }
    }
}

pub extern "C" fn remove(path: *const c_char) -> i32 {
    match narrow(path) {
        Some(p) => host!("ucrtbase.dll", "_wremove": extern "C" fn(*const u16) -> i32)(p.as_ptr()),
        None => host!("ucrtbase.dll", "remove": extern "C" fn(*const c_char) -> i32)(path),
    }
}

pub extern "C" fn _wchmod(path: *const u16, mode: i32) -> i32 {
    let p = wide(path);
    host!("ucrtbase.dll", "_wchmod": extern "C" fn(*const u16, i32) -> i32)(p.ptr(), mode)
}

pub extern "C" fn _wutime64(path: *const u16, times: *mut c_void) -> i32 {
    let p = wide(path);
    host!("ucrtbase.dll", "_wutime64": extern "C" fn(*const u16, *mut c_void) -> i32)(
        p.ptr(),
        times,
    )
}

// The C++ library: `std::basic_filebuf::open` goes through `_Fiopen`.

const FIOPEN: &str = "?_Fiopen@std@@YAPEAU_iobuf@@PEBDHH@Z";
const FIOPEN_WIDE: &str = "?_Fiopen@std@@YAPEAU_iobuf@@PEB_WHH@Z";

/// `_Fiopen(const wchar_t* path, ios_base::openmode, int protection)`.
extern "C" fn fiopen_wide(path: *const u16, mode: i32, protection: i32) -> File {
    let p = wide(path);
    host!("msvcp140.dll", "?_Fiopen@std@@YAPEAU_iobuf@@PEB_WHH@Z": extern "C" fn(*const u16, i32, i32) -> File)(
        p.ptr(),
        mode,
        protection,
    )
}

/// `_Fiopen(const char* path, ios_base::openmode, int protection)`.
extern "C" fn fiopen(path: *const c_char, mode: i32, protection: i32) -> File {
    match narrow(path) {
        Some(p) => {
            host!("msvcp140.dll", "?_Fiopen@std@@YAPEAU_iobuf@@PEB_WHH@Z": extern "C" fn(*const u16, i32, i32) -> File)(
                p.as_ptr(),
                mode,
                protection,
            )
        }
        None => {
            host!("msvcp140.dll", "?_Fiopen@std@@YAPEAU_iobuf@@PEBDHH@Z": extern "C" fn(*const c_char, i32, i32) -> File)(
                path, mode, protection,
            )
        }
    }
}

pub(crate) fn module() -> HleModule {
    HleModule {
        name: "files",
        dlls: &[
            "kernel32.dll",
            "kernelbase.dll",
            "api-ms-win-core-file-*",
            "api-ms-win-core-processenvironment-*",
            "api-ms-win-core-kernel32-legacy-*",
            "api-ms-win-core-windowserrorreporting-*",
            "ucrtbase.dll",
            "api-ms-win-crt-stdio-*",
            "api-ms-win-crt-filesystem-*",
            "api-ms-win-crt-time-*",
            "msvcp140.dll",
        ],
        exports: vec![
            hle_export!(ReadFile),
            hle_export!(fread),
            hle_export!(CreateFileW),
            hle_export!(CreateFileA),
            hle_export!(CreateFile2),
            hle_export!(DeleteFileA),
            hle_export!(DeleteFileW),
            hle_export!(RemoveDirectoryW),
            hle_export!(SetFileAttributesW),
            hle_export!(GetFileAttributesA),
            hle_export!(CreateDirectoryW),
            hle_export!(GetFileAttributesW),
            hle_export!(GetFileAttributesExW),
            hle_export!(GetDiskFreeSpaceExW),
            hle_export!(WerRegisterFile),
            hle_export!(GetDiskFreeSpaceW),
            hle_export!(FindFirstFileW),
            hle_export!(FindFirstFileExW),
            hle_export!(MoveFileExW),
            hle_export!(SetCurrentDirectoryA),
            hle_export!(SetCurrentDirectoryW),
            hle_export!(CreateDirectoryA),
            hle_export!(CreateDirectoryExA),
            hle_export!(CreateDirectoryExW),
            hle_export!(RemoveDirectoryA),
            hle_export!(SetFileAttributesA),
            hle_export!(GetFileAttributesExA),
            hle_export!(GetDiskFreeSpaceA),
            hle_export!(GetDiskFreeSpaceExA),
            hle_export!(GetDriveTypeA),
            hle_export!(GetDriveTypeW),
            hle_export!(GetVolumeInformationA),
            hle_export!(GetVolumeInformationW),
            hle_export!(GetVolumePathNameA),
            hle_export!(GetVolumePathNameW),
            hle_export!(GetTempFileNameW),
            hle_export!(SearchPathA),
            hle_export!(SearchPathW),
            hle_export!(FindFirstFileA),
            hle_export!(FindFirstFileExA),
            hle_export!(MoveFileA),
            hle_export!(MoveFileW),
            hle_export!(MoveFileExA),
            hle_export!(CopyFileA),
            hle_export!(CopyFileW),
            hle_export!(CopyFileExA),
            hle_export!(CopyFileExW),
            hle_export!(CopyFile2),
            hle_export!(ReplaceFileA),
            hle_export!(ReplaceFileW),
            hle_export!(_wfopen),
            hle_export!(_wfopen_s),
            hle_export!(_wfsopen),
            hle_export!(fopen),
            hle_export!(fopen_s),
            hle_export!(_open),
            hle_export!(_wopen),
            hle_export!(_wstat64),
            hle_export!(_stat64i32),
            hle_export!(remove),
            hle_export!(_wchmod),
            hle_export!(_wutime64),
            HleExport {
                name: FIOPEN,
                address: fiopen as *const () as usize,
            },
            HleExport {
                name: FIOPEN_WIDE,
                address: fiopen_wide as *const () as usize,
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    #[test]
    fn mount_in_rejects_failed_host_drive_query() {
        let existing = vec![(u16::from(b'Y'), root_wide(Path::new(r"C:\existing")))];
        let mut drives = existing.clone();

        assert_eq!(mount_in(&mut drives, Path::new(r"C:\new"), || 0), None);
        assert_eq!(drives, existing);
    }

    #[test]
    fn mount_in_uses_only_d_through_z() {
        let root = Path::new(r"C:\new");
        for host in [0x03ff_ffff, 0x03ff_fff8] {
            let mut drives = Vec::new();
            assert_eq!(mount_in(&mut drives, root, || host), None);
            assert!(drives.is_empty());
        }
    }

    #[test]
    fn mount_in_chooses_highest_free_letter_and_reuses_mounts() {
        let mut drives = Vec::new();
        let first = Path::new(r"C:\first");
        let second = Path::new(r"C:\second");
        let host = || 1 << (b'C' - b'A');

        assert_eq!(mount_in(&mut drives, first, host), Some('Z'));
        assert_eq!(mount_in(&mut drives, second, host), Some('Y'));
        let cached = mount_in(&mut drives, first, || panic!("queried host drives"));
        assert_eq!(cached, Some('Z'));
        assert_eq!(
            drives,
            [
                (u16::from(b'Z'), root_wide(first)),
                (u16::from(b'Y'), root_wide(second)),
            ]
        );
    }

    #[test]
    fn kernel_reads_reach_the_buffer() {
        use std::os::windows::io::AsRawHandle;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.bin");
        std::fs::write(&path, b"0123456789").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let (mut out, mut n) = ([0u8; 10], 0);
        let handle = file.as_raw_handle().cast();
        assert_ne!(ReadFile(handle, out.as_mut_ptr(), 10, &mut n, std::ptr::null_mut()), 0);
        assert_eq!((&out, n), (b"0123456789", 10));
    }

    #[test]
    fn fread_reads_beside_in_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.bin");
        // Over two chunks, and not a whole number of 3-byte items.
        let bytes: Vec<u8> = (0..(5 << 19) + 1).map(|i| (i * 7 + i / 251) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        let fclose = host!("ucrtbase.dll", "fclose": extern "C" fn(File) -> i32);
        let open = || {
            let f = _wfopen(w(&path.to_string_lossy()).as_ptr(), w("rb").as_ptr());
            assert!(!f.is_null());
            f
        };

        // Asked for far more than the file holds: the whole file, in items.
        let f = open();
        let mut out = vec![0xaau8; bytes.len() + 64];
        let items = fread(out.as_mut_ptr(), 3, out.len() / 3, f);
        assert_eq!(items, bytes.len() / 3);
        assert_eq!(&out[..bytes.len()], &bytes[..], "the partial last item's bytes too");
        assert!(out[bytes.len()..].iter().all(|&b| b == 0xaa), "nothing past what was read");
        fclose(f);

        // Exact reads continue where the last one stopped.
        let f = open();
        let mut a = vec![0u8; 1000];
        let mut b = vec![0u8; (1 << 20) + 5];
        assert_eq!(fread(a.as_mut_ptr(), 1000, 1, f), 1);
        assert_eq!(fread(b.as_mut_ptr(), 1, b.len(), f), b.len());
        assert_eq!(a, bytes[..1000]);
        assert_eq!(b, bytes[1000..1000 + b.len()]);
        fclose(f);
    }

    fn text(v: &[u16]) -> String {
        String::from_utf16_lossy(&v[..v.len() - 1])
    }

    /// A file registered for the crash report on a virtual drive is
    /// registered by its host path: the host then unregisters that path.
    #[test]
    fn crash_report_files_are_registered_by_their_host_path() {
        let dir = tempfile::tempdir().unwrap();
        let letter = mount(dir.path()).unwrap();
        let host = dir.path().join("title.log");
        std::fs::write(&host, b"log").unwrap();
        type Unregister = extern "system" fn(*const u16) -> i32;
        let unregister = crate::host::function("kernel32.dll", "WerUnregisterFile").unwrap();
        // SAFETY: the host's `WerUnregisterFile(PCWSTR)`.
        let unregister = unsafe { std::mem::transmute::<usize, Unregister>(unregister) };
        let host = w(&host.to_string_lossy());
        // WerRegFileTypeOther, no flags.
        let virtual_path = w(&format!(r"{letter}:\title.log"));
        assert_eq!(WerRegisterFile(virtual_path.as_ptr(), 2, 0), 0);
        assert_eq!(unregister(host.as_ptr()), 0, "registered by the host path");
        assert_ne!(unregister(host.as_ptr()), 0, "and only once");
        let dll = "api-ms-win-core-windowserrorreporting-l1-1-0.dll";
        let ours = WerRegisterFile as *const () as usize;
        assert_eq!(crate::registry::lookup(dll, "WerRegisterFile"), Some(ours));
    }

    #[test]
    fn rewrites_only_paths_on_mounted_drives() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_string_lossy().into_owned();
        let letter = mount(dir.path()).unwrap();
        assert_eq!(
            mount(dir.path()),
            Some(letter),
            "mounting twice reuses the letter"
        );
        let tr = |s: String| translate(&w(&s)[..s.encode_utf16().count()]).map(|v| text(&v));
        assert_eq!(
            tr(format!("{letter}:/a/b.txt")),
            Some(format!("{root}/a/b.txt"))
        );
        let lower = letter.to_ascii_lowercase();
        assert_eq!(tr(format!("{lower}:\\a")), Some(format!("{root}\\a")));
        assert_eq!(tr(format!("{letter}:")), Some(format!("{root}\\")));
        assert_eq!(
            tr(format!(r"\\?\{letter}:/a/b")),
            Some(format!(r"\\?\{root}\a\b"))
        );
        assert_eq!(tr(r"C:\Windows".into()), None);
        assert_eq!(tr("relative/path".into()), None);
        assert_eq!(tr(String::new()), None);

        // Fixed letters, as the console's package drive; a later mount of
        // the same letter replaces the earlier one.
        let package = tempfile::tempdir().unwrap();
        mount_at('g', dir.path());
        mount_at('G', package.path());
        assert_eq!(
            tr(r"G:\appdata0.rpf".into()),
            Some(format!(r"{}\appdata0.rpf", package.path().display()))
        );
        assert_ne!(mount(dir.path()), Some('G'), "free letters skip fixed ones");

        // Long ones take the `\\?\` form, cleaned up as the host would.
        let long = "d".repeat(250);
        assert_eq!(
            tr(format!(r"G:/a/./b/../{long}//f")),
            Some(format!(r"\\?\{}\a\{long}\f", package.path().display()))
        );
        assert_eq!(
            verbatim(&w(r"\\server\share\")[..15], &w("/x/../../y")[..10]),
            w(r"\\?\UNC\server\share\y")[..22].to_vec()
        );
    }

    /// The calls bound since: copies, moves, narrow directories and find,
    /// and roots that answer as the host volume.
    #[test]
    fn more_of_the_file_api_reaches_virtual_drives() {
        let dir = tempfile::tempdir().unwrap();
        let letter = mount(dir.path()).unwrap();
        let a = |s: &str| std::ffi::CString::new(format!("{letter}:{s}")).unwrap();
        let wv = |s: &str| w(&format!("{letter}:{s}"));
        assert_ne!(CreateDirectoryA(a(r"\d").as_ptr(), std::ptr::null()), 0);
        assert!(dir.path().join("d").is_dir());
        std::fs::write(dir.path().join("d").join("one.txt"), b"1").unwrap();
        assert_ne!(CopyFileA(a(r"\d\one.txt").as_ptr(), a(r"\d\two.txt").as_ptr(), 1), 0);
        assert_ne!(CopyFileW(wv(r"\d\two.txt").as_ptr(), wv(r"\three.txt").as_ptr(), 1), 0);
        assert_ne!(MoveFileW(wv(r"\three.txt").as_ptr(), wv(r"\four.txt").as_ptr()), 0);
        assert_ne!(MoveFileExA(a(r"\four.txt").as_ptr(), a(r"\d\four.txt").as_ptr(), 0), 0);
        let names = |d: &Path| {
            let mut n: Vec<_> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name()).collect();
            n.sort();
            n
        };
        assert_eq!(names(&dir.path().join("d")), ["four.txt", "one.txt", "two.txt"]);
        assert_eq!(names(dir.path()), ["d"]);

        // Narrow find data comes back narrow.
        let mut data = [0u8; 320];
        let find = FindFirstFileA(a(r"\d\one*").as_ptr(), data.as_mut_ptr().cast());
        assert_ne!(find as isize, -1);
        // `WIN32_FIND_DATAA::cFileName` is at 0x2c.
        assert_eq!(&data[0x2c..0x2c + 8], b"one.txt\0");
        // SAFETY: a find handle we opened.
        unsafe { windows_sys::Win32::Storage::FileSystem::FindClose(find) };

        // A virtual root is the host volume's: a fixed drive, as `C:\` is.
        const DRIVE_FIXED: u32 = 3;
        assert_eq!(GetDriveTypeW(wv("\\").as_ptr()), DRIVE_FIXED);
        assert_eq!(GetDriveTypeA(a("\\").as_ptr()), DRIVE_FIXED);
        let mut fs = [0u16; 32];
        assert_ne!(
            GetVolumeInformationW(
                wv("\\").as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs.as_mut_ptr(),
                32,
            ),
            0
        );

        assert_eq!(RemoveDirectoryA(a(r"\empty").as_ptr()), 0, "nothing to remove");
        // The template is a directory on the virtual drive too.
        assert_ne!(CreateDirectoryExW(wv(r"\d").as_ptr(), wv(r"\empty").as_ptr(), std::ptr::null()), 0);
        assert_ne!(RemoveDirectoryA(a(r"\empty").as_ptr()), 0);
        assert!(!dir.path().join("empty").exists());
    }

    /// A title run by its file name alone has an empty folder: the drive
    /// over it is the current directory, not the current drive's root.
    #[test]
    fn an_empty_root_is_the_current_directory() {
        let letter = mount(Path::new("")).unwrap();
        let path = format!(r"{letter}:\a.rpf");
        let host = translate(&w(&path)[..path.len()]).map(|v| text(&v));
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(host, Some(cwd.join("a.rpf").display().to_string()));
    }

    #[test]
    fn long_title_paths_work_on_the_host() {
        let dir = tempfile::tempdir().unwrap();
        let letter = mount(dir.path()).unwrap();
        let deep = format!("{letter}:/{}/{}", "a".repeat(200), "b".repeat(100));
        let null = std::ptr::null_mut();
        let first = w(&deep[..203]);
        assert_ne!(CreateDirectoryW(first.as_ptr(), null), 0);
        assert_ne!(CreateDirectoryW(w(&deep).as_ptr(), null), 0);
        let file = format!("{deep}/../{}/f.txt", "b".repeat(100));
        let f = _wfopen(w(&file).as_ptr(), w("wb").as_ptr());
        assert!(!f.is_null(), "{file}");
        host!("ucrtbase.dll", "fclose": extern "C" fn(File) -> i32)(f);
        assert_ne!(DeleteFileW(w(&format!("{deep}/f.txt")).as_ptr()), 0);
        assert_ne!(RemoveDirectoryW(w(&deep).as_ptr()), 0);
    }

    #[test]
    fn title_file_calls_land_in_the_host_folder() {
        let dir = tempfile::tempdir().unwrap();
        let letter = mount(dir.path()).unwrap();
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const CREATE_ALWAYS: u32 = 2;
        let close = host!("kernel32.dll", "CloseHandle": extern "system" fn(Handle) -> i32);
        let fclose = host!("ucrtbase.dll", "fclose": extern "C" fn(File) -> i32);

        let path = w(&format!(r"{letter}:\created.bin"));
        let null = std::ptr::null_mut();
        let h = CreateFileW(
            path.as_ptr(),
            GENERIC_WRITE,
            0,
            null,
            CREATE_ALWAYS,
            0,
            null,
        );
        assert_ne!(h as isize, -1);
        close(h);
        assert!(dir.path().join("created.bin").is_file());

        let path = format!("{letter}:/opened.txt\0");
        let f = fopen(path.as_ptr().cast(), c"wb".as_ptr());
        assert!(!f.is_null());
        fclose(f);
        assert!(dir.path().join("opened.txt").is_file());

        let path = format!("{letter}:/stream.txt\0");
        const OUT: i32 = 2;
        let f = fiopen(path.as_ptr().cast(), OUT, 0x40);
        assert!(!f.is_null());
        fclose(f);
        assert!(dir.path().join("stream.txt").is_file());

        assert_eq!(remove(path.as_ptr().cast()), 0);
        assert!(!dir.path().join("stream.txt").exists());
        let f = fiopen_wide(w(&format!("{letter}:/wide.txt")).as_ptr(), OUT, 0x40);
        assert!(!f.is_null());
        fclose(f);
        assert!(dir.path().join("wide.txt").is_file());

        const OPEN_EXISTING: u32 = 3;
        let path = w(&format!(r"{letter}:\created.bin"));
        let h = CreateFile2(path.as_ptr(), GENERIC_WRITE, 0, OPEN_EXISTING, null);
        assert_ne!(h as isize, -1);
        close(h);
        const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
        assert_ne!(GetFileAttributesW(path.as_ptr()), INVALID_FILE_ATTRIBUTES);

        const O_WRONLY: i32 = 1;
        const O_CREAT: i32 = 0x100;
        const S_IWRITE: i32 = 0x80;
        let path = format!("{letter}:/low.bin\0");
        let fd = _open(path.as_ptr().cast(), O_WRONLY | O_CREAT, S_IWRITE);
        assert!(fd >= 0);
        host!("ucrtbase.dll", "_close": extern "C" fn(i32) -> i32)(fd);
        assert!(dir.path().join("low.bin").is_file());

        // Other paths pass through untouched.
        let host_path = format!("{}\0", dir.path().join("plain.txt").display());
        let f = fopen(host_path.as_ptr().cast(), c"wb".as_ptr());
        assert!(!f.is_null());
        fclose(f);
        assert!(dir.path().join("plain.txt").is_file());
    }

    /// What `open` returns for a null path, and the error Windows gave.
    fn null_path(open: impl FnOnce(*const u16) -> Handle) -> (isize, u32) {
        use windows_sys::Win32::Foundation::{GetLastError, SetLastError};
        // SAFETY: plain thread state.
        unsafe { SetLastError(0) };
        let h = open(std::ptr::null());
        // SAFETY: as above.
        (h as isize, unsafe { GetLastError() })
    }

    const GENERIC_READ: u32 = 0x8000_0000;
    const OPEN_EXISTING: u32 = 3;
    /// `INVALID_HANDLE_VALUE` and `ERROR_PATH_NOT_FOUND`: Windows refuses a
    /// null path. Noting the open's flags read it.
    const REFUSED: (isize, u32) = (-1, 3);

    #[test]
    fn create_file_w_gives_the_hosts_error_for_a_null_path() {
        let null = std::ptr::null_mut();
        let open = |path| CreateFileW(path, GENERIC_READ, 0, null, OPEN_EXISTING, 0, null);
        assert_eq!(null_path(open), REFUSED);
    }

    #[test]
    fn create_file_2_gives_the_hosts_error_for_a_null_path() {
        // A CREATEFILE2_EXTENDED_PARAMETERS: its size, then zeros.
        let block = [32u64, 0, 0, 0];
        for params in [std::ptr::null(), block.as_ptr().cast()] {
            let open = |path| CreateFile2(path, GENERIC_READ, 0, OPEN_EXISTING, params);
            assert_eq!(null_path(open), REFUSED);
        }
    }

    /// A narrow path is rewritten once, as its wide twin is. The inner
    /// drive's folder lies on the outer virtual drive, as the title folder
    /// does when it sits on a host `G:` drive and is mounted as `G:`. The
    /// outer letter is no host drive, so the host finds nothing there; a
    /// narrow call that reaches the outer folder rewrote the path twice.
    #[test]
    fn narrow_paths_are_rewritten_once() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("inner");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("present.txt"), b"").unwrap();
        let outer = mount(dir.path()).unwrap();
        let inner = mount(Path::new(&format!(r"{outer}:\inner"))).unwrap();
        let path = |name: &str| format!("{inner}:/{name}\0");

        const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
        let wide = GetFileAttributesW(w(&format!("{inner}:/present.txt")).as_ptr());
        assert_eq!(wide, INVALID_FILE_ATTRIBUTES);
        let narrow = GetFileAttributesA(path("present.txt").as_ptr().cast());
        assert_eq!(narrow, wide, "GetFileAttributesA agrees with its wide twin");

        const GENERIC_WRITE: u32 = 0x4000_0000;
        const CREATE_ALWAYS: u32 = 2;
        let null = std::ptr::null_mut();
        let h = CreateFileA(
            path("a.bin").as_ptr().cast(),
            GENERIC_WRITE,
            0,
            null,
            CREATE_ALWAYS,
            0,
            null,
        );
        assert_eq!(h as isize, -1);
        assert!(fopen(path("b.txt").as_ptr().cast(), c"wb".as_ptr()).is_null());
        let mut f: File = std::ptr::null_mut();
        let error = fopen_s(&mut f, path("c.txt").as_ptr().cast(), c"wb".as_ptr());
        assert_ne!(error, 0);
        const OUT: i32 = 2;
        assert!(fiopen(path("d.txt").as_ptr().cast(), OUT, 0x40).is_null());

        // Nothing was made behind a path rewritten twice.
        let names: Vec<_> = std::fs::read_dir(&folder)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["present.txt"]);
    }

    /// A title path's `..` stops at the mounted drive's root, as it does on
    /// the console: enough of them must not leave the folder the drive stands
    /// for. `translate`'s plain form leaves the host to clean the path up and
    /// the host clamps `..` at the host volume's root instead.
    #[test]
    fn dots_stop_at_the_mounted_root() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().join("storage");
        std::fs::create_dir(&storage).unwrap();
        let letter = mount(&storage).unwrap();
        let tr = |s: String| translate(&w(&s)[..s.encode_utf16().count()]).map(|v| text(&v));
        // A tree of one folder: two climbs stay at the drive's root.
        assert_eq!(
            tr(format!(r"{letter}:\a\..\..\b.txt")),
            Some(format!(r"{}\b.txt", storage.display()))
        );
        // And what the host is asked for lands in the folder, not above it.
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const CREATE_ALWAYS: u32 = 2;
        let path = w(&format!(r"{letter}:\..\escaped.bin"));
        let h = CreateFileW(
            path.as_ptr(),
            GENERIC_WRITE,
            0,
            std::ptr::null_mut(),
            CREATE_ALWAYS,
            0,
            std::ptr::null_mut(),
        );
        assert_ne!(h as isize, -1);
        host!("kernel32.dll", "CloseHandle": extern "system" fn(Handle) -> i32)(h);
        assert!(
            storage.join("escaped.bin").is_file(),
            "a path one level above the drive's root stays in the folder"
        );
    }
}
