//! Overrides of shared Windows APIs whose console meaning differs.
//!
//! Only the differences live here; everything else passes through to the
//! host (see `HostPolicy`).
#![allow(non_snake_case)]
// Title code calls these through its import table, passing pointers the real
// API would trust.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{CStr, c_char, c_void};

use crate::{HleModule, HostPolicy, hle_export, registry, runtime};

/// `GetModuleHandleW(NULL)` must return the title's image, not our exe;
/// title images and our console modules are found by name.
pub extern "system" fn GetModuleHandleW(name: *const u16) -> *mut c_void {
    if name.is_null() {
        return runtime::main_image().unwrap_or(0) as *mut c_void;
    }
    find_module(&wide(name), Ask::Probe).unwrap_or_else(|| host::get_module_handle_w(name))
}

/// See [`GetModuleHandleW`].
pub extern "system" fn GetModuleHandleA(name: *const u8) -> *mut c_void {
    if name.is_null() {
        return runtime::main_image().unwrap_or(0) as *mut c_void;
    }
    find_module(&narrow(name), Ask::Probe).unwrap_or_else(|| host::get_module_handle_a(name))
}

/// `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS`: the name is an address in the
/// module.
const FROM_ADDRESS: u32 = 4;

/// What [`GetModuleHandleW`] answers, plus a module found by an address in
/// it; `None` leaves it to the host.
fn title_module(flags: u32, name: Option<String>, address: usize) -> Option<*mut c_void> {
    if flags & FROM_ADDRESS != 0 {
        return runtime::image_containing(address).map(|base| base as *mut c_void);
    }
    match name {
        None => runtime::main_image().map(|base| base as *mut c_void),
        Some(name) => find_module(&name, Ask::Probe),
    }
}

fn give_module(out: *mut *mut c_void, module: *mut c_void) -> i32 {
    const ERROR_INVALID_PARAMETER: u32 = 87;
    if out.is_null() {
        host::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: checked non-null; the title passes room for a handle.
    unsafe { out.write(module) };
    1
}

/// See [`GetModuleHandleW`]; title images and our console modules are not
/// counted references (the pin and unchanged-count flags change nothing).
pub extern "system" fn GetModuleHandleExW(
    flags: u32,
    name: *const u16,
    out: *mut *mut c_void,
) -> i32 {
    let text = (flags & FROM_ADDRESS == 0 && !name.is_null()).then(|| wide(name));
    match title_module(flags, text, name as usize) {
        Some(module) => give_module(out, module),
        None => host::get_module_handle_ex_w(flags, name, out),
    }
}

/// See [`GetModuleHandleExW`].
pub extern "system" fn GetModuleHandleExA(
    flags: u32,
    name: *const u8,
    out: *mut *mut c_void,
) -> i32 {
    let text = (flags & FROM_ADDRESS == 0 && !name.is_null()).then(|| narrow(name));
    match title_module(flags, text, name as usize) {
        Some(module) => give_module(out, module),
        None => host::get_module_handle_ex_a(flags, name, out),
    }
}

/// A NUL-terminated string from the title.
fn narrow(text: *const u8) -> String {
    // SAFETY: the title passes a NUL-terminated string.
    unsafe { CStr::from_ptr(text.cast()) }
        .to_string_lossy()
        .into_owned()
}

/// See [`narrow`].
fn wide(text: *const u16) -> String {
    // SAFETY: the title passes a NUL-terminated string.
    unsafe {
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    }
}

/// A title image's path is its original file, not our cache copy;
/// `NULL` means the title's exe.
pub extern "system" fn GetModuleFileNameW(module: *mut c_void, out: *mut u16, size: u32) -> u32 {
    let Some(path) = title_path(module) else {
        return host::get_module_file_name_w(module, out, size);
    };
    let wide: Vec<u16> = path.encode_utf16().collect();
    copy_truncated(&wide, title_buffer(out, size))
}

/// See [`GetModuleFileNameW`].
pub extern "system" fn GetModuleFileNameA(module: *mut c_void, out: *mut u8, size: u32) -> u32 {
    let Some(path) = title_path(module) else {
        return host::get_module_file_name_a(module, out, size);
    };
    copy_truncated(path.as_bytes(), title_buffer(out, size))
}

/// The title's buffer of `size` elements; none for a null pointer (a slice
/// may not start at null, even an empty one, so `(NULL, 0)` would be
/// undefined behaviour).
fn title_buffer<'a, T>(out: *mut T, size: u32) -> &'a mut [T] {
    if out.is_null() {
        return &mut [];
    }
    // SAFETY: the title passes a buffer of `size` elements.
    unsafe { std::slice::from_raw_parts_mut(out, size as usize) }
}

fn title_path(module: *mut c_void) -> Option<String> {
    let base = if module.is_null() {
        runtime::main_image()?
    } else {
        module as usize
    };
    Some(runtime::image_path(base)?.to_string_lossy().into_owned())
}

/// `GetModuleFileName`'s contract: copy with a NUL; if it does not fit,
/// truncate to the buffer, report `ERROR_INSUFFICIENT_BUFFER` and return
/// the buffer size. A name that fits clears the last error, as the host
/// does: titles tell a truncated name from a whole one by it.
fn copy_truncated<T: Copy + Default>(text: &[T], out: &mut [T]) -> u32 {
    let Some(room) = out.len().checked_sub(1) else {
        host::set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    };
    let n = text.len().min(room);
    out[..n].copy_from_slice(&text[..n]);
    out[n] = T::default();
    if n < text.len() {
        host::set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return out.len() as u32;
    }
    host::set_last_error(ERROR_SUCCESS);
    n as u32
}

const ERROR_SUCCESS: u32 = 0;

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// Console-only DLLs we implement load as a pseudo handle (titles load
/// `xgameruntime.dll` this way), the title's DLLs as the images we map
/// (on first use if nothing imports them); anything else loads on the host.
pub extern "system" fn LoadLibraryExA(
    name: *const u8,
    file: *mut c_void,
    flags: u32,
) -> *mut c_void {
    if !name.is_null()
        && let Some(handle) = find_module(&narrow(name), Ask::library(flags))
    {
        return handle;
    }
    host::load_library_ex_a(name, file, flags)
}

/// See [`LoadLibraryExA`].
pub extern "system" fn LoadLibraryExW(
    name: *const u16,
    file: *mut c_void,
    flags: u32,
) -> *mut c_void {
    if !name.is_null()
        && let Some(handle) = find_module(&wide(name), Ask::library(flags))
    {
        return handle;
    }
    host::load_library_ex_w(name, file, flags)
}

/// How a module is asked for by name.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Ask {
    /// `GetModuleHandle`: only what is loaded.
    Probe,
    /// A load that runs the module's code.
    Load,
    /// A load as data or resources, with the title's `LoadLibraryEx` flags.
    Data(u32),
}

impl Ask {
    /// Loads as data or resources (`DONT_RESOLVE_DLL_REFERENCES`,
    /// `LOAD_LIBRARY_AS_DATAFILE(_EXCLUSIVE)`, `AS_IMAGE_RESOURCE`) run no
    /// code, so a title DLL we have not mapped can go to the host.
    fn library(flags: u32) -> Ask {
        if flags & (0x1 | 0x2 | 0x20 | 0x40) == 0 {
            Ask::Load
        } else {
            Ask::Data(flags)
        }
    }
}

pub extern "system" fn LoadLibraryA(name: *const u8) -> *mut c_void {
    LoadLibraryExA(name, std::ptr::null_mut(), 0)
}

pub extern "system" fn LoadLibraryW(name: *const u16) -> *mut c_void {
    LoadLibraryExW(name, std::ptr::null_mut(), 0)
}

/// Looks up our implementations behind a pseudo handle; real modules go to
/// the host.
pub extern "system" fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void {
    // `NULL` is the process's exe, which for the title is its own image.
    let module = if module.is_null() {
        runtime::main_image().unwrap_or(0) as *mut c_void
    } else {
        module
    };
    let Some(m) = registry().iter().find(|m| handle(m) == module) else {
        if let Some(ours) = host_override(module, name) {
            return ours;
        }
        return title_export(module, name, host::get_proc_address(module, name));
    };
    // Values below 0x10000 are ordinals; we export by name only.
    if (name as usize) < 0x1_0000 {
        tracing::warn!(
            module = m.name,
            ordinal = name as usize,
            "GetProcAddress by ordinal"
        );
        return std::ptr::null_mut();
    }
    // SAFETY: not an ordinal, so the title passes a NUL-terminated name.
    let name = unsafe { CStr::from_ptr(name.cast()) }.to_string_lossy();
    match m.exports.iter().find(|e| e.name == name) {
        Some(e) => e.address as *mut c_void,
        None => {
            tracing::warn!(module = m.name, %name, "GetProcAddress: not implemented");
            std::ptr::null_mut()
        }
    }
}

/// An export of one of the title's own DLLs, looked up by name, as the
/// loader binds an import of it: the Bink wrappers (`VICTORY_SKIP_BINK`)
/// and the FidelityFX interposer (DLSS) see it too, not only imports.
fn title_export(module: *mut c_void, name: *const u8, found: *mut c_void) -> *mut c_void {
    if found.is_null() || (name as usize) < 0x1_0000 {
        return found;
    }
    let Some(dll) = runtime::image_path(module as usize)
        .and_then(|p| p.file_name().map(|f| f.to_string_lossy().into_owned()))
    else {
        return found;
    };
    let symbol = narrow(name);
    let address = super::bink::wrap(&dll, &symbol, found as usize);
    #[cfg(windows)]
    let address = super::fidelityfx::wrap(&dll, &symbol, address);
    address as *mut c_void
}

/// What a host module's `name` (or ordinal) is bound to at import binding
/// when we override it: a title that looks a function up by name must not
/// get past our overrides (the network guard, path rewriting).
fn host_override(module: *mut c_void, name: *const u8) -> Option<*mut c_void> {
    if module.is_null() || runtime::image_path(module as usize).is_some() {
        return None;
    }
    let symbol = if (name as usize) < 0x1_0000 {
        format!("#{}", name as usize)
    } else {
        narrow(name)
    };
    let mut path = [0u16; 260];
    let len = host::get_module_file_name_w(module, path.as_mut_ptr(), path.len() as u32) as usize;
    let path = String::from_utf16_lossy(&path[..len.min(path.len())]);
    let file = path.rsplit('\\').next()?;
    let api_sets = HOST_API_SETS
        .iter()
        .filter(|(host, _)| host.eq_ignore_ascii_case(file))
        .flat_map(|(_, sets)| sets.iter().copied());
    std::iter::once(file)
        .chain(api_sets)
        .find_map(|dll| crate::registry::lookup(dll, &symbol))
        .map(|address| address as *mut c_void)
}

/// API sets the host implements in a DLL whose own name we do not serve,
/// for [`host_override`]: a title that loads the API set by name gets the
/// host DLL's handle. `user32.dll` is not in our modules' lists, since that
/// would also make it a pseudo module the title could load, where it is
/// refused now (the console has no `user32.dll`).
const HOST_API_SETS: &[(&str, &[&str])] = &[(
    "user32.dll",
    &["ext-ms-win-rtcore-ntuser-window-l1-1-0.dll"],
)];

/// Our pseudo modules and the title's images stay loaded: `LoadLibrary`
/// took no reference on them, so the host's count must not drop.
pub extern "system" fn FreeLibrary(module: *mut c_void) -> i32 {
    if registry().iter().any(|m| handle(m) == module)
        || runtime::image_path(module as usize).is_some()
    {
        return 1;
    }
    host::free_library(module)
}

/// Title images hear of thread starts and ends from us, not from the
/// Windows loader (`victory_loader::disable_thread_calls`).
pub extern "system" fn DisableThreadLibraryCalls(module: *mut c_void) -> i32 {
    host::disable_thread_library_calls(module)
}

/// Title debug output goes to our log (no debugger needs to be attached).
pub extern "system" fn OutputDebugStringA(text: *const u8) {
    if !text.is_null() {
        let text = narrow(text);
        host::note_title_output(text.trim());
        tracing::info!(target: "title", "{}", text.trim_end());
    }
}

/// See [`OutputDebugStringA`].
pub extern "system" fn OutputDebugStringW(text: *const u16) {
    if !text.is_null() {
        let text = wide(text);
        host::note_title_output(text.trim());
        tracing::info!(target: "title", "{}", text.trim_end());
    }
}

/// The CRT's `exit`, through which the title's entry point returns: logs
/// the code and the caller, then exits on the host.
pub extern "C" fn exit(code: i32) -> ! {
    tracing::warn!(code, from = %host::callers(), "title exits");
    host::exit(code)
}

/// The CRT's `abort` (also reached from `terminate`): logged like [`exit`].
pub extern "C" fn abort() -> ! {
    tracing::error!(from = %host::callers(), "title aborts");
    host::abort()
}

/// The CRT's `terminate` and the STL's invalid-argument exit: logged, then
/// the host's `abort`.
pub extern "C" fn terminate() -> ! {
    tracing::error!(from = %host::callers(), "title calls terminate");
    host::abort()
}

/// See [`terminate`].
pub extern "C" fn _invalid_parameter_noinfo_noreturn() -> ! {
    tracing::error!(from = %host::callers(), "title passed an invalid parameter");
    host::abort()
}

/// The title's unhandled-exception filter. Ours stands in front of it and
/// reports the crash first; the title still gets its own back.
static TITLE_FILTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub extern "system" fn SetUnhandledExceptionFilter(filter: usize) -> usize {
    host::set_unhandled_exception_filter(report_unhandled);
    TITLE_FILTER.swap(filter, std::sync::atomic::Ordering::AcqRel)
}

extern "system" fn report_unhandled(info: *const c_void) -> i32 {
    host::report_unhandled(info);
    match TITLE_FILTER.load(std::sync::atomic::Ordering::Acquire) {
        0 => 0, // EXCEPTION_CONTINUE_SEARCH
        filter => {
            type Filter = extern "system" fn(*const c_void) -> i32;
            // SAFETY: the title registered this filter.
            let filter: Filter = unsafe { std::mem::transmute(filter) };
            filter(info)
        }
    }
}

/// See [`exit`]; only the current process is logged.
pub extern "system" fn TerminateProcess(process: *mut c_void, code: u32) -> i32 {
    if process as isize == -1 {
        tracing::warn!(code, from = %host::callers(), "title terminates the process");
    }
    host::terminate_process(process, code)
}

/// The pseudo handle of one of our modules: its address, never a real image.
fn handle(m: &HleModule) -> *mut c_void {
    m as *const HleModule as *mut c_void
}

/// The title's images and our console modules by name; `None` leaves the
/// name to the host, which only DLLs `HostPolicy` passes through get (as at
/// import binding); others fail. A load maps a title DLL not mapped yet; a
/// load as data hands it to the host from the title's folder.
fn find_module(path: &str, ask: Ask) -> Option<*mut c_void> {
    let file = dll_file(path);
    let found = resolve(&file, ask, runtime::title_dir().as_deref());
    answer(&file, found)
}

/// The file name a module name means: its last component, and, as the
/// Windows loader reads it, a name without extension is a DLL.
fn dll_file(path: &str) -> String {
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    if file.contains('.') {
        file.to_owned()
    } else {
        format!("{file}.dll")
    }
}

/// What [`resolve`] made of a module name.
#[derive(Debug, PartialEq)]
enum Found {
    /// A title image or one of our pseudo modules (null: mapping failed).
    Module(*mut c_void),
    /// A DLL the host policy passes through: the host's to answer.
    Host,
    /// One of the title's DLLs, in its folder, not mapped (yet): asked
    /// without loading it, as `GetModuleHandle` does.
    NotLoaded,
    /// One of the title's DLLs, not mapped, loaded as data with these
    /// flags: the host maps its file, which runs no code.
    DataFile(std::path::PathBuf, u32),
    /// A host DLL outside the host policy.
    Refused,
}

/// [`find_module`] for the file name `file`, with the title's DLLs in
/// `title_dir`.
fn resolve(file: &str, ask: Ask, title_dir: Option<&std::path::Path>) -> Found {
    let load = ask == Ask::Load;
    // Loads go through the title DLL loader first: it waits for a DLL that
    // another thread is still initialising, as the Windows loader lock does.
    if load {
        match runtime::load_title_dll(file) {
            Ok(Some(base)) => return Found::Module(base as *mut c_void),
            Ok(None) => {}
            // Not the host: it would load the unpatched DLL from the title's folder.
            Err(error) => {
                tracing::error!(dll = file, %error, "mapping a title DLL failed");
                host::set_last_error(ERROR_MOD_NOT_FOUND);
                return Found::Module(std::ptr::null_mut());
            }
        }
    }
    if let Some(base) = runtime::image_named(file) {
        return Found::Module(base as *mut c_void);
    }
    // DLLs the host has too are real host modules, whatever `--strict` says.
    let host_dll = HostPolicy::default().allows(file);
    if !host_dll && let Some(m) = registry().iter().find(|m| m.serves(file)) {
        if load {
            tracing::info!(dll = file, "loaded as a pseudo module");
        }
        return Found::Module(handle(m));
    }
    if host_dll {
        return Found::Host;
    }
    let title_file = title_dir
        .map(|dir| dir.join(file))
        .filter(|path| path.is_file());
    match (ask, title_file) {
        (Ask::Probe, Some(_)) => return Found::NotLoaded,
        (Ask::Data(flags), Some(path)) => return Found::DataFile(path, flags),
        _ => {}
    }
    // Any other host DLL (wininet, urlmon, ...) is beyond what we guard, and
    // the console does not have it.
    Found::Refused
}

/// What the title is given for `found`: `None` asks the host; a title DLL
/// loaded as data is the host's load of its file; a title DLL not loaded
/// yet and a refused one are `NULL` with `ERROR_MOD_NOT_FOUND`, as the host
/// answers for a module it does not have.
fn answer(file: &str, found: Found) -> Option<*mut c_void> {
    match found {
        Found::Module(module) => return Some(module),
        Found::Host => return None,
        Found::DataFile(path, flags) => {
            tracing::debug!(dll = file, flags, "a title DLL loaded as data by the host");
            let (path, none) = (wide_path(&path), std::ptr::null_mut());
            return Some(host::load_library_ex_w(path.as_ptr(), none, flags));
        }
        Found::NotLoaded => tracing::debug!(dll = file, "a title DLL not loaded yet"),
        Found::Refused => refuse(file),
    }
    host::set_last_error(ERROR_MOD_NOT_FOUND);
    Some(std::ptr::null_mut())
}

/// A NUL-terminated wide path, for the host.
fn wide_path(path: &std::path::Path) -> Vec<u16> {
    path.to_string_lossy()
        .encode_utf16()
        .chain(Some(0))
        .collect()
}

/// DLL names the title was refused, each logged once.
static REFUSED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Logs a DLL name the title is refused, once.
fn refuse(file: &str) {
    let file = file.to_ascii_lowercase();
    let mut refused = REFUSED.lock().unwrap_or_else(|e| e.into_inner());
    if !refused.contains(&file) {
        tracing::warn!(dll = file, "a host DLL outside the host policy: refused");
        refused.push(file);
    }
}

const ERROR_MOD_NOT_FOUND: u32 = 126;

/// The title's argument list: the program, then what was given after `--`.
/// The host's own would be ours (`victory run <exe> ...`), and the title
/// looks at fixed places in it (`-skipToIIS` only as the first argument).
struct TitleArgv {
    count: std::cell::UnsafeCell<i32>,
    list: std::cell::UnsafeCell<*mut *mut c_char>,
}

// SAFETY: never written here after it was made; the title's C runtime start
// reads it once, on one thread.
unsafe impl Send for TitleArgv {}
// SAFETY: as above.
unsafe impl Sync for TitleArgv {}

/// Kept for the whole run: the title holds on to the pointers.
fn title_argv(program: &str, args: &[String]) -> TitleArgv {
    let list: Vec<*mut c_char> = std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .filter_map(|a| std::ffi::CString::new(a).ok())
        .map(std::ffi::CString::into_raw)
        .collect();
    let count = list.len() as i32;
    // `argv[argc]` is null.
    let list: Box<[*mut c_char]> = list.into_iter().chain(Some(std::ptr::null_mut())).collect();
    TitleArgv {
        count: count.into(),
        list: Box::leak(list).as_mut_ptr().into(),
    }
}

fn argv() -> &'static TitleArgv {
    static ARGV: std::sync::OnceLock<TitleArgv> = std::sync::OnceLock::new();
    ARGV.get_or_init(|| {
        // The program's name stays what the host says (as it was before).
        let program = std::env::args_os().next().unwrap_or_default();
        let args = runtime::title_args();
        tracing::info!(?args, "the title's arguments");
        title_argv(&program.to_string_lossy(), args)
    })
}

/// See [`TitleArgv`].
pub extern "C" fn __p___argc() -> *mut i32 {
    argv().count.get()
}

/// See [`TitleArgv`].
pub extern "C" fn __p___argv() -> *mut *mut *mut c_char {
    argv().list.get()
}

/// One argument as `CommandLineToArgvW` and the C runtime read it back:
/// quoted when empty or holding a blank or quote, a quote escaped, and the
/// backslashes before a quote (or the closing one) doubled.
fn quote_arg(arg: &str, line: &mut String) {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\x0b', '"']) {
        line.push_str(arg);
        return;
    }
    line.push('"');
    let mut slashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                line.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                slashes = 0;
            }
            _ => {
                line.extend(std::iter::repeat_n('\\', slashes));
                slashes = 0;
            }
        }
        if c != '\\' {
            line.push(c);
        }
    }
    line.extend(std::iter::repeat_n('\\', slashes * 2));
    line.push('"');
}

/// The program and the title's arguments as one command line. The program
/// is read without escapes (up to the first blank, or between quotes), so
/// it is only quoted, which a path without quotes survives.
fn command_line(program: &str, args: &[String]) -> String {
    let mut line = if program.contains([' ', '\t']) {
        format!("\"{program}\"")
    } else {
        program.to_owned()
    };
    for arg in args {
        line.push(' ');
        quote_arg(arg, &mut line);
    }
    line
}

/// The title's command line, both widths, kept for the whole run: the
/// title may hold on to the pointer.
fn title_command_line() -> &'static (std::ffi::CString, Vec<u16>) {
    static LINE: std::sync::OnceLock<(std::ffi::CString, Vec<u16>)> = std::sync::OnceLock::new();
    LINE.get_or_init(|| {
        let program = std::env::args_os().next().unwrap_or_default();
        let line = command_line(&program.to_string_lossy(), runtime::title_args());
        tracing::info!(%line, "the title's command line");
        let wide: Vec<u16> = line.encode_utf16().chain(Some(0)).collect();
        (host::ansi(&wide), wide)
    })
}

/// The command line that matches [`__p___argv`]: the host's is ours
/// (`victory play <exe> --res ...`), options the title must not see. The
/// narrow line is the wide one in the ANSI code page, as Windows gives it
/// (a character the code page lacks becomes its default character); a NUL
/// inside an argument ends it there, as in [`title_argv`].
pub extern "system" fn GetCommandLineA() -> *const c_char {
    title_command_line().0.as_ptr()
}

/// See [`GetCommandLineA`].
pub extern "system" fn GetCommandLineW() -> *const u16 {
    title_command_line().1.as_ptr()
}

/// The title's thread priorities, but for the lowest two, which become
/// "below normal". Six of the title's threads run at "idle", the streaming
/// pager's among them; on the console they have what the rest of the title
/// leaves of its cores. A PC's processors are also wanted by other programs
/// and by our own workers (sixteen when pipelines are made): with every
/// one of them busy such a thread ran once in four seconds or so, when the
/// host's scheduler took pity, and the loading that waits for it with it
/// (run stream-3: loads seen to be done 1.1 s late on average, 4.8 s at
/// worst). `VICTORY_TITLE_PRIORITIES=0`: as the title sets them.
fn title_priority(asked: i32) -> i32 {
    const IDLE: i32 = -15;
    const LOWEST: i32 = -2;
    const BELOW_NORMAL: i32 = -1;
    match asked {
        IDLE..=LOWEST => BELOW_NORMAL,
        other => other,
    }
}

/// [`title_priority`].
pub extern "system" fn SetThreadPriority(thread: *mut c_void, priority: i32) -> i32 {
    static AS_SET: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let as_set = *AS_SET.get_or_init(|| std::env::var_os("VICTORY_TITLE_PRIORITIES").is_some_and(|v| v == "0"));
    let priority = if as_set { priority } else { title_priority(priority) };
    // SAFETY: the title passes a thread handle.
    unsafe { windows_sys::Win32::System::Threading::SetThreadPriority(thread, priority) }
}

pub(crate) fn module() -> HleModule {
    HleModule {
        name: "kernel",
        dlls: &[
            "kernel32.dll",
            "kernelbase.dll",
            "api-ms-win-core-libraryloader-*",
            "api-ms-win-core-processthreads-*",
            "api-ms-win-core-debug-*",
            "api-ms-win-core-errorhandling-*",
            "api-ms-win-core-processenvironment-*",
            "api-ms-win-crt-runtime-*",
        ],
        exports: vec![
            hle_export!(__p___argc),
            hle_export!(__p___argv),
            hle_export!(GetCommandLineA),
            hle_export!(GetCommandLineW),
            hle_export!(GetModuleHandleW),
            hle_export!(GetModuleHandleA),
            hle_export!(GetModuleHandleExW),
            hle_export!(GetModuleHandleExA),
            hle_export!(GetModuleFileNameW),
            hle_export!(GetModuleFileNameA),
            hle_export!(LoadLibraryExA),
            hle_export!(LoadLibraryExW),
            hle_export!(LoadLibraryA),
            hle_export!(LoadLibraryW),
            hle_export!(GetProcAddress),
            hle_export!(FreeLibrary),
            hle_export!(DisableThreadLibraryCalls),
            hle_export!(OutputDebugStringA),
            hle_export!(OutputDebugStringW),
            hle_export!(exit),
            hle_export!(abort),
            hle_export!(terminate),
            hle_export!(_invalid_parameter_noinfo_noreturn),
            hle_export!(TerminateProcess),
            hle_export!(SetUnhandledExceptionFilter),
            hle_export!(SetThreadPriority),
        ],
    }
}

/// The return addresses above the caller, as `module+rva`, for logs.
#[cfg(feature = "diagnostics")]
pub(crate) fn callers() -> String {
    host::callers()
}

#[cfg(windows)]
mod host {
    use std::ffi::c_void;

    use windows_sys::Win32::Foundation::{FreeLibrary, SetLastError};
    use windows_sys::Win32::System::Diagnostics::Debug::RtlCaptureStackBackTrace;
    use windows_sys::Win32::System::LibraryLoader::{
        DisableThreadLibraryCalls, GetModuleFileNameA, GetModuleFileNameW, GetModuleHandleA,
        GetModuleHandleExA, GetModuleHandleExW, GetModuleHandleW, GetProcAddress, LoadLibraryExA,
        LoadLibraryExW,
    };
    use windows_sys::Win32::System::Threading::TerminateProcess;

    unsafe extern "C" {
        #[link_name = "exit"]
        fn crt_exit(code: i32) -> !;
        #[link_name = "abort"]
        fn crt_abort() -> !;
    }

    // SAFETY (every function): forwarding the title's own arguments to the
    // host API of the same name.

    pub(super) fn get_module_handle_w(name: *const u16) -> *mut c_void {
        // SAFETY: see above.
        unsafe { GetModuleHandleW(name) }
    }

    pub(super) fn get_module_handle_a(name: *const u8) -> *mut c_void {
        // SAFETY: see above.
        unsafe { GetModuleHandleA(name) }
    }

    pub(super) fn get_module_handle_ex_w(flags: u32, name: *const u16, out: *mut *mut c_void) -> i32 {
        // SAFETY: see above.
        unsafe { GetModuleHandleExW(flags, name, out.cast()) }
    }

    pub(super) fn get_module_handle_ex_a(flags: u32, name: *const u8, out: *mut *mut c_void) -> i32 {
        // SAFETY: see above.
        unsafe { GetModuleHandleExA(flags, name, out.cast()) }
    }

    pub(super) fn get_module_file_name_w(module: *mut c_void, out: *mut u16, size: u32) -> u32 {
        // SAFETY: see above.
        unsafe { GetModuleFileNameW(module, out, size) }
    }

    pub(super) fn get_module_file_name_a(module: *mut c_void, out: *mut u8, size: u32) -> u32 {
        // SAFETY: see above.
        unsafe { GetModuleFileNameA(module, out, size) }
    }

    pub(super) fn set_last_error(code: u32) {
        // SAFETY: see above.
        unsafe { SetLastError(code) }
    }

    pub(super) fn load_library_ex_a(name: *const u8, file: *mut c_void, flags: u32) -> *mut c_void {
        // SAFETY: see above.
        unsafe { LoadLibraryExA(name, file, flags) }
    }

    pub(super) fn load_library_ex_w(
        name: *const u16,
        file: *mut c_void,
        flags: u32,
    ) -> *mut c_void {
        // SAFETY: see above.
        unsafe { LoadLibraryExW(name, file, flags) }
    }

    pub(super) fn get_proc_address(module: *mut c_void, name: *const u8) -> *mut c_void {
        // SAFETY: see above.
        unsafe { GetProcAddress(module, name) }.map_or(std::ptr::null_mut(), |f| f as *mut c_void)
    }

    pub(super) fn free_library(module: *mut c_void) -> i32 {
        // SAFETY: see above.
        unsafe { FreeLibrary(module) }
    }

    pub(super) fn disable_thread_library_calls(module: *mut c_void) -> i32 {
        match victory_loader::disable_thread_calls(module as usize) {
            Some(done) => i32::from(done),
            // SAFETY: see above.
            None => unsafe { DisableThreadLibraryCalls(module) },
        }
    }

    pub(super) fn exit(code: i32) -> ! {
        // SAFETY: see above.
        unsafe { crt_exit(code) }
    }

    pub(super) fn abort() -> ! {
        // SAFETY: see above.
        unsafe { crt_abort() }
    }

    pub(super) fn terminate_process(process: *mut c_void, code: u32) -> i32 {
        // SAFETY: see above.
        unsafe { TerminateProcess(process, code) }
    }

    pub(super) fn set_unhandled_exception_filter(filter: extern "system" fn(*const c_void) -> i32) {
        // SAFETY: our filter takes the exception pointers as an opaque pointer.
        unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::SetUnhandledExceptionFilter(
                std::mem::transmute::<
                    extern "system" fn(*const c_void) -> i32,
                    windows_sys::Win32::System::Diagnostics::Debug::LPTOP_LEVEL_EXCEPTION_FILTER,
                >(filter),
            )
        };
    }

    pub(super) fn report_unhandled(info: *const c_void) {
        // SAFETY: the system's exception pointers, passed to the filter.
        unsafe { victory_loader::report_unhandled(info.cast()) };
    }

    pub(super) fn note_title_output(line: &str) {
        victory_loader::note_title_output(line);
    }

    /// A NUL-terminated wide string in the ANSI code page (`CP_ACP`), up to
    /// its first NUL.
    pub(super) fn ansi(wide: &[u16]) -> std::ffi::CString {
        use windows_sys::Win32::Globalization::{CP_ACP, WideCharToMultiByte};
        let (null, no_default) = (std::ptr::null(), std::ptr::null_mut());
        // SAFETY: `wide` is NUL-terminated (-1 reads up to the NUL); the
        // first call only sizes, the second writes at most `len` bytes.
        let bytes = unsafe {
            let size_only = std::ptr::null_mut();
            let len =
                WideCharToMultiByte(CP_ACP, 0, wide.as_ptr(), -1, size_only, 0, null, no_default);
            let mut bytes = vec![0u8; len.max(1) as usize];
            let len = WideCharToMultiByte(
                CP_ACP,
                0,
                wide.as_ptr(),
                -1,
                bytes.as_mut_ptr(),
                bytes.len() as i32,
                null,
                no_default,
            );
            bytes.truncate(len.max(1) as usize - 1);
            bytes
        };
        std::ffi::CString::new(bytes).unwrap_or_default()
    }

    /// Our caller's callers, as `module+rva`.
    pub(super) fn callers() -> String {
        let mut frames = [std::ptr::null_mut(); 12];
        // SAFETY: fills at most `frames.len()` return addresses.
        let n = unsafe {
            RtlCaptureStackBackTrace(
                2,
                frames.len() as u32,
                frames.as_mut_ptr(),
                std::ptr::null_mut(),
            )
        };
        let names: Vec<_> = frames[..usize::from(n)]
            .iter()
            .map(|&f| victory_loader::locate(f as usize))
            .collect();
        names.join(" < ")
    }
}

#[cfg(not(windows))]
mod host {
    use std::ffi::c_void;

    pub(super) fn get_module_handle_w(_: *const u16) -> *mut c_void {
        std::ptr::null_mut()
    }

    pub(super) fn get_module_handle_a(_: *const u8) -> *mut c_void {
        std::ptr::null_mut()
    }

    pub(super) fn get_module_handle_ex_w(_: u32, _: *const u16, _: *mut *mut c_void) -> i32 {
        0
    }

    pub(super) fn get_module_handle_ex_a(_: u32, _: *const u8, _: *mut *mut c_void) -> i32 {
        0
    }

    pub(super) fn load_library_ex_a(_: *const u8, _: *mut c_void, _: u32) -> *mut c_void {
        std::ptr::null_mut()
    }

    pub(super) fn get_module_file_name_w(_: *mut c_void, _: *mut u16, _: u32) -> u32 {
        0
    }

    pub(super) fn get_module_file_name_a(_: *mut c_void, _: *mut u8, _: u32) -> u32 {
        0
    }

    pub(super) fn set_last_error(_: u32) {}

    pub(super) fn load_library_ex_w(_: *const u16, _: *mut c_void, _: u32) -> *mut c_void {
        std::ptr::null_mut()
    }

    pub(super) fn get_proc_address(_: *mut c_void, _: *const u8) -> *mut c_void {
        std::ptr::null_mut()
    }

    pub(super) fn free_library(_: *mut c_void) -> i32 {
        0
    }

    pub(super) fn disable_thread_library_calls(_: *mut c_void) -> i32 {
        0
    }

    pub(super) fn exit(code: i32) -> ! {
        std::process::exit(code)
    }

    pub(super) fn abort() -> ! {
        std::process::abort()
    }

    pub(super) fn terminate_process(_: *mut c_void, code: u32) -> i32 {
        std::process::exit(code as i32)
    }

    pub(super) fn set_unhandled_exception_filter(_: extern "system" fn(*const c_void) -> i32) {}

    pub(super) fn report_unhandled(_: *const c_void) {}

    pub(super) fn note_title_output(_: &str) {}

    /// UTF-8, up to the first NUL.
    pub(super) fn ansi(wide: &[u16]) -> std::ffi::CString {
        let len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
        std::ffi::CString::new(String::from_utf16_lossy(&wide[..len])).unwrap_or_default()
    }

    pub(super) fn callers() -> String {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A title image the host loader never saw is found by an address in it.
    #[cfg(windows)]
    #[test]
    fn module_handle_ex_finds_title_images_by_address() {
        // Just the headers the lookup reads: `e_lfanew` and `SizeOfImage`.
        let mut image = vec![0u8; 0x2000];
        image[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        image[0xd0..0xd4].copy_from_slice(&0x2000u32.to_le_bytes());
        let base = image.as_ptr() as usize;
        runtime::set_image_path(base, std::path::Path::new("fake_title.dll"));
        let mut out = std::ptr::null_mut();
        let inside = (base + 0x1234) as *const u16;
        assert_eq!(GetModuleHandleExW(FROM_ADDRESS | 2, inside, &mut out), 1);
        assert_eq!(out as usize, base);
        out = std::ptr::null_mut();
        assert_eq!(GetModuleHandleExA(0, c"fake_title.dll".as_ptr().cast(), &mut out), 1);
        assert_eq!(out as usize, base, "by name");
        let past = (base + 0x2000) as *const u8;
        // Past the image: the host's answer (no module there).
        assert_eq!(GetModuleHandleExA(FROM_ADDRESS, past, &mut out), 0);
        runtime::forget_image(base);
    }

    /// The title's idle and lowest threads run below normal; the others as
    /// it sets them.
    #[test]
    fn no_title_thread_waits_for_idle_processors() {
        let given: Vec<i32> = [-15, -2, -1, 0, 1, 2, 15].into_iter().map(title_priority).collect();
        assert_eq!(given, [-1, -1, -1, 0, 1, 2, 15]);
        use windows_sys::Win32::System::Threading::{GetCurrentThread, GetThreadPriority};
        std::thread::spawn(|| {
            // SAFETY: plain calls on this thread.
            let thread = unsafe { GetCurrentThread() };
            assert_eq!(SetThreadPriority(thread, -15), 1);
            // SAFETY: as above.
            assert_eq!(unsafe { GetThreadPriority(thread) }, -1);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn title_images_report_their_original_path() {
        let base = 0x7000_0000_0000;
        runtime::set_image_path(base, std::path::Path::new(r"C:\title\game.exe"));
        let module = base as *mut c_void;
        let mut buf = [0xFFFFu16; 32];
        let n = GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32);
        assert_eq!(
            String::from_utf16_lossy(&buf[..n as usize]),
            r"C:\title\game.exe"
        );
        assert_eq!(buf[n as usize], 0);

        // Too small: truncated, NUL-terminated, the buffer size returned.
        let mut small = [0u8; 4];
        assert_eq!(GetModuleFileNameA(module, small.as_mut_ptr(), 4), 4);
        assert_eq!(&small, &[b'C', b':', b'\\', 0]);
    }

    /// A name that fits clears the last error, as the host does: titles tell
    /// a truncated name from a whole one by it.
    #[cfg(windows)]
    #[test]
    fn a_module_name_that_fits_clears_the_last_error() {
        use windows_sys::Win32::Foundation::{GetLastError, SetLastError};
        // SAFETY: this thread's last error.
        let last_error = || unsafe { GetLastError() };
        // SAFETY: sets this thread's last error.
        let stale = || unsafe { SetLastError(ERROR_INSUFFICIENT_BUFFER) };
        let base = 0x7200_0000_0000;
        runtime::set_image_path(base, std::path::Path::new(r"C:\title\game.exe"));
        let module = base as *mut c_void;
        let (mut wide, mut narrow) = ([0u16; 512], [0u8; 512]);
        stale();
        assert_eq!(GetModuleFileNameW(module, wide.as_mut_ptr(), 512), 17);
        assert_eq!(last_error(), 0, "a title image, wide");
        stale();
        assert_eq!(GetModuleFileNameA(module, narrow.as_mut_ptr(), 512), 17);
        assert_eq!(last_error(), 0, "a title image, narrow");
        // An exact fit is whole too (17 characters and the NUL).
        stale();
        assert_eq!(GetModuleFileNameA(module, narrow.as_mut_ptr(), 18), 17);
        assert_eq!(last_error(), 0);
        assert_eq!(GetModuleFileNameA(module, narrow.as_mut_ptr(), 17), 17);
        assert_eq!(last_error(), ERROR_INSUFFICIENT_BUFFER);
    }

    /// The title's arguments come right after the program, and the list ends
    /// in a null pointer; without any there is only the program.
    #[test]
    fn the_title_gets_its_own_arguments() {
        let read = |made: &TitleArgv| {
            // SAFETY: made above, kept for the whole run.
            unsafe {
                let (count, list) = (*made.count.get() as usize, *made.list.get());
                assert!((*list.add(count)).is_null());
                (0..count)
                    .map(|i| CStr::from_ptr(*list.add(i)).to_str().unwrap().to_owned())
                    .collect::<Vec<_>>()
            }
        };
        let some = title_argv("victory.exe", &["-skipToIIS".into(), "-x=1".into()]);
        assert_eq!(read(&some), ["victory.exe", "-skipToIIS", "-x=1"]);
        assert_eq!(read(&title_argv("victory.exe", &[])), ["victory.exe"]);
        // What the title is given: the same list every time.
        assert_eq!(__p___argc(), __p___argc());
        // SAFETY: as above.
        unsafe { assert_eq!((*__p___argc(), (**__p___argv()).is_null()), (1, false)) };
    }

    fn w(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    /// The command line reads back, as the host splits one, to the same
    /// list as the title's argv, and has none of our own options.
    #[cfg(windows)]
    #[test]
    fn the_command_line_reads_back_as_the_title_arguments() {
        use windows_sys::Win32::UI::Shell::CommandLineToArgvW;
        let split = |line: &[u16]| -> Vec<String> {
            let mut count = 0;
            // SAFETY: a NUL-terminated line; the list is freed below.
            unsafe {
                let list = CommandLineToArgvW(line.as_ptr(), &mut count);
                assert!(!list.is_null());
                let args = (0..count as usize).map(|i| wide(*list.add(i))).collect();
                windows_sys::Win32::Foundation::LocalFree(list.cast());
                args
            }
        };
        let program = r"C:\Program Files\victory\victory.exe";
        #[rustfmt::skip]
        let args: Vec<String> = [
            "-skipToIIS", "", "a b", "say \"hi\"", r"C:\dir\", r"C:\dir with space\",
            r"back\\slash", r#"x\"y"#, "tab\there", r"trailing\\",
        ]
        .map(String::from)
        .into();
        let line = command_line(program, &args);
        let mut expected = vec![program.to_owned()];
        expected.extend(args.iter().cloned());
        assert_eq!(split(&w(&line)), expected, "{line}");
        assert_eq!(command_line("victory.exe", &[]), "victory.exe");

        // What the title is given: the same pointer every time, the same
        // list as argv, and nothing of ours.
        assert_eq!(GetCommandLineA(), GetCommandLineA());
        assert_eq!(GetCommandLineW(), GetCommandLineW());
        // SAFETY: NUL-terminated, kept for the whole run.
        let (narrow, wide_line) = unsafe { (CStr::from_ptr(GetCommandLineA()), GetCommandLineW()) };
        let given = split(&w(&wide(wide_line)));
        assert_eq!(split(&w(narrow.to_str().unwrap())), given);
        // SAFETY: as in `the_title_gets_its_own_arguments`.
        let argv: Vec<String> = unsafe {
            let list = *__p___argv();
            (0..*__p___argc() as usize)
                .map(|i| CStr::from_ptr(*list.add(i)).to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(given, argv);
        for ours in ["play", "--res", "--dlss", "--fps"] {
            assert!(!given[1..].iter().any(|a| a == ours), "{ours} in {given:?}");
        }
        let dll = "api-ms-win-core-processenvironment-l1-1-0.dll";
        assert_eq!(
            crate::registry::lookup(dll, "GetCommandLineA"),
            Some(GetCommandLineA as *const () as usize)
        );
    }

    /// The narrow command line is in the ANSI code page, as the host
    /// encodes it, and reads back to the wide one where the code page has
    /// every character; ASCII is unchanged, and a NUL ends the line.
    #[cfg(windows)]
    #[test]
    fn the_narrow_command_line_is_in_the_ansi_code_page() {
        use windows_sys::Win32::Globalization::{
            CP_ACP, GetACP, MultiByteToWideChar, WideCharToMultiByte,
        };
        let line = command_line(r"C:\victory.exe", &["-name=Zoë".into(), "日本".into()]);
        let wide = w(&line);
        let narrow = host::ansi(&wide);
        let (mut expected, mut defaulted) = (vec![0u8; 256], 0);
        let null = std::ptr::null();
        // SAFETY: a NUL-terminated line into a buffer of 256 bytes.
        let len = unsafe {
            let out = expected.as_mut_ptr();
            WideCharToMultiByte(CP_ACP, 0, wide.as_ptr(), -1, out, 256, null, &mut defaulted)
        };
        assert!(len > 0);
        expected.truncate(len as usize - 1);
        assert_eq!(narrow.as_bytes(), expected, "as the host encodes it");
        // SAFETY: reads the process's code page.
        if unsafe { GetACP() } != 65001 {
            assert_ne!(narrow.as_bytes(), line.as_bytes(), "not UTF-8");
        }
        if defaulted == 0 {
            let mut back = vec![0u16; 256];
            // SAFETY: a NUL-terminated string into a buffer of 256 units.
            let len = unsafe {
                let out = back.as_mut_ptr();
                MultiByteToWideChar(CP_ACP, 0, narrow.as_ptr().cast(), -1, out, 256)
            };
            assert_eq!(&back[..len as usize], wide, "round trip");
        }
        let ascii = r#"C:\victory.exe -skipToIIS "a b""#;
        assert_eq!(host::ansi(&w(ascii)).as_bytes(), ascii.as_bytes());
        assert_eq!(host::ansi(&w("a\0b")).as_bytes(), b"a");
    }

    #[cfg(windows)]
    #[test]
    fn host_lookups_by_name_get_our_overrides() {
        let kernel32 = GetModuleHandleW(w("kernel32.dll").as_ptr());
        assert!(!kernel32.is_null());
        let ours = crate::registry::lookup("kernel32.dll", "CreateFileW").unwrap();
        assert_eq!(
            GetProcAddress(kernel32, c"CreateFileW".as_ptr().cast()) as usize,
            ours
        );
        // A plain name stays the host's.
        let host = host::get_proc_address(kernel32, c"GetTickCount".as_ptr().cast());
        assert!(!host.is_null());
        assert_eq!(
            GetProcAddress(kernel32, c"GetTickCount".as_ptr().cast()),
            host
        );
        // Host DLLs outside the host policy do not exist for the title.
        assert!(LoadLibraryW(w("wininet.dll").as_ptr()).is_null());
        assert!(LoadLibraryA(c"C:\\Windows\\System32\\urlmon".as_ptr().cast()).is_null());
        assert!(GetModuleHandleW(w("WININET.DLL").as_ptr()).is_null());
        assert_eq!(
            // SAFETY: reads this thread's last error.
            unsafe { windows_sys::Win32::Foundation::GetLastError() },
            ERROR_MOD_NOT_FOUND
        );
        assert!(!LoadLibraryW(w("kernel32").as_ptr()).is_null());
        // By ordinal too (ws2_32 #4 is `connect`).
        let ws2 = LoadLibraryW(w("ws2_32.dll").as_ptr());
        assert_eq!(
            GetProcAddress(ws2, 4 as *const u8) as usize,
            crate::registry::lookup("ws2_32.dll", "connect").unwrap()
        );
    }

    /// Overrides served under an API set are found through the host DLL
    /// the API set loads as: the window ones in user32, the registry ones
    /// in kernelbase. `user32.dll` itself stays refused.
    #[cfg(windows)]
    #[test]
    fn host_lookups_by_name_get_overrides_served_under_api_sets() {
        use windows_sys::Win32::System::LibraryLoader::LoadLibraryW as HostLoadLibraryW;
        let lookup = |dll, name| crate::registry::lookup(dll, name).unwrap();
        let window_set = "ext-ms-win-rtcore-ntuser-window-l1-1-0.dll";
        let window = lookup(window_set, "CreateWindowExW");
        let registry = lookup("api-ms-win-core-registry-l1-1-0.dll", "RegOpenKeyExW");
        // SAFETY: loads a system DLL.
        let user32 = unsafe { HostLoadLibraryW(w("user32.dll").as_ptr()) };
        assert!(!user32.is_null());
        let proc = |module, name: &CStr| GetProcAddress(module, name.as_ptr().cast()) as usize;
        assert_eq!(proc(user32, c"CreateWindowExW"), window);
        // What a title gets when it loads the API sets by name.
        let api_set = LoadLibraryW(w(window_set).as_ptr());
        assert_eq!(api_set, user32);
        let kernelbase = LoadLibraryW(w("api-ms-win-core-registry-l1-1-0.dll").as_ptr());
        assert_eq!(kernelbase, GetModuleHandleW(w("kernelbase.dll").as_ptr()));
        assert_eq!(proc(kernelbase, c"RegOpenKeyExW"), registry);
        let advapi32 = LoadLibraryW(w("advapi32.dll").as_ptr());
        assert_eq!(proc(advapi32, c"RegOpenKeyExW"), registry);
        // Names we do not override stay the host's.
        let host = host::get_proc_address(user32, c"GetSystemMetrics".as_ptr().cast());
        assert!(!host.is_null());
        assert_eq!(proc(user32, c"GetSystemMetrics"), host as usize);
        // Refused by name.
        assert!(LoadLibraryW(w("user32.dll").as_ptr()).is_null());
    }

    #[test]
    fn title_dlls_and_pseudo_modules_are_found_by_name() {
        let base = 0x7100_0000_0000usize;
        runtime::set_image_path(base, std::path::Path::new(r"C:\title\Mapped.dll"));
        runtime::set_title_dll_loader(Box::new(|file| match file {
            "late.dll" => Ok(Some(0x7200_0000_0000)),
            "broken.dll" => Err("bad image".into()),
            _ => Ok(None),
        }));
        let mapped = base as *mut c_void;
        assert_eq!(GetModuleHandleW(w("MAPPED").as_ptr()), mapped);
        assert_eq!(GetModuleHandleA(c"sub\\mapped.dll".as_ptr().cast()), mapped);
        assert_eq!(LoadLibraryW(w("mapped.dll").as_ptr()), mapped);
        assert_eq!(FreeLibrary(mapped), 1, "title images stay loaded");

        // Not mapped yet: `LoadLibrary` maps it, `GetModuleHandle` does not.
        assert!(GetModuleHandleW(w("late.dll").as_ptr()).is_null());
        assert_eq!(
            LoadLibraryA(c"late".as_ptr().cast()) as usize,
            0x7200_0000_0000
        );
        assert!(LoadLibraryA(c"broken.dll".as_ptr().cast()).is_null());
        // As data it runs no code, so it is not mapped by us (no title
        // folder here, so nothing is loaded).
        let data = LoadLibraryExW(w("late.dll").as_ptr(), std::ptr::null_mut(), 0x2);
        assert_ne!(data as usize, 0x7200_0000_0000);

        let runtime = LoadLibraryA(c"xgameruntime.dll".as_ptr().cast());
        assert!(!runtime.is_null());
        assert_eq!(GetModuleHandleW(w("XGameRuntime.dll").as_ptr()), runtime);
    }

    /// A probe of one of the title's DLLs that is not mapped yet fails as
    /// the host's would (`NULL`, `ERROR_MOD_NOT_FOUND`) without being taken
    /// for a refused host DLL; host DLLs outside the policy still are.
    #[cfg(windows)]
    #[test]
    fn a_title_dll_not_loaded_yet_is_not_refused() {
        use windows_sys::Win32::Foundation::{GetLastError, SetLastError};
        let folder = tempfile::tempdir().unwrap();
        let name = "amd_fidelityfx_upscaler_xbox.dll";
        std::fs::write(folder.path().join(name), b"").unwrap();
        std::fs::create_dir(folder.path().join("folder.dll")).unwrap();
        let dir = Some(folder.path());
        assert_eq!(resolve(name, Ask::Probe, dir), Found::NotLoaded);
        let upper = dll_file("AMD_FidelityFX_Upscaler_Xbox");
        assert_eq!(resolve(&upper, Ask::Probe, dir), Found::NotLoaded);
        let refused = |file, dir| resolve(file, Ask::Probe, dir) == Found::Refused;
        assert!(refused("folder.dll", dir), "a folder");
        assert!(refused(name, None), "no title yet");
        assert_eq!(resolve("wininet.dll", Ask::Probe, dir), Found::Refused);
        // A load the title DLL loader turned down stays refused.
        assert_eq!(resolve(name, Ask::Load, dir), Found::Refused);

        // SAFETY: this thread's last error.
        unsafe { SetLastError(0) };
        assert_eq!(answer(name, Found::NotLoaded), Some(std::ptr::null_mut()));
        // SAFETY: as above.
        assert_eq!(unsafe { GetLastError() }, ERROR_MOD_NOT_FOUND);
        assert!(!REFUSED.lock().unwrap().iter().any(|f| f == name));
        assert_eq!(answer("kernel32.dll", Found::Host), None);
    }

    /// A load as data or resources of one of the title's DLLs that is not
    /// mapped goes to the host, from the title's folder, with the title's
    /// flags; a load that runs code and a probe do not.
    #[cfg(windows)]
    #[test]
    fn title_dlls_load_as_data_from_the_title_folder() {
        use windows_sys::Win32::Foundation::FreeLibrary as HostFreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::FindResourceW;
        let folder = tempfile::tempdir().unwrap();
        // Any DLL with resources stands in for the title's.
        let system = std::env::var_os("SystemRoot").unwrap();
        let source = std::path::Path::new(&system).join(r"System32\version.dll");
        let name = "title_resources.dll";
        std::fs::copy(source, folder.path().join(name)).unwrap();
        let dir = Some(folder.path());
        let path = folder.path().join(name);
        for flags in [0x2, 0x20, 0x40, 0x22] {
            let found = resolve(name, Ask::library(flags), dir);
            assert_eq!(found, Found::DataFile(path.clone(), flags));
        }
        // LOAD_WITH_ALTERED_SEARCH_PATH runs code.
        assert_eq!(Ask::library(0x8), Ask::Load);
        assert_eq!(resolve(name, Ask::Load, dir), Found::Refused);
        assert_eq!(resolve(name, Ask::Probe, dir), Found::NotLoaded);
        assert_eq!(resolve("wininet.dll", Ask::Data(0x2), dir), Found::Refused);

        // The host loads the file as an image resource: its version
        // resource (RT_VERSION 16, id 1) is there.
        let found = resolve(name, Ask::library(0x20), dir);
        let module = answer(name, found).unwrap();
        assert!(!module.is_null());
        // `MAKEINTRESOURCE`: an integer resource name.
        let id = |n: usize| std::ptr::without_provenance::<u16>(n);
        // SAFETY: a module the host loaded; integer resource names.
        unsafe {
            assert!(!FindResourceW(module, id(1), id(16)).is_null());
            assert_ne!(HostFreeLibrary(module), 0);
        }
    }

    /// No buffer: nothing written, the error says it was too small.
    #[test]
    fn a_title_image_name_into_no_buffer() {
        let base = 0x7300_0000_0000;
        runtime::set_image_path(base, std::path::Path::new(r"C:\title\game.exe"));
        let module = base as *mut c_void;
        assert_eq!(GetModuleFileNameW(module, std::ptr::null_mut(), 0), 0);
        assert_eq!(GetModuleFileNameA(module, std::ptr::null_mut(), 0), 0);
        #[cfg(windows)]
        {
            // SAFETY: reads this thread's last error.
            let last = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            assert_eq!(last, ERROR_INSUFFICIENT_BUFFER);
        }
    }
}
