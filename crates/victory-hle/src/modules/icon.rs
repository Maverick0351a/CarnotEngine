//! The window and taskbar icon, taken at run time from the user's own game
//! installation: the title's manifest (`MicrosoftGame.config`, beside its
//! executable) names its logos in the `ShellVisuals` element (Microsoft's
//! public manifest schema: `Square44x44Logo`, `Square150x150Logo`,
//! `Square480x480Logo`, `StoreLogo`). Nothing of the title is stored in this
//! repository; the file names are read from the manifest.
//!
//! `VICTORY_ICON` (read once, at the first top-level window):
//! * unset or `game`: the title's logo (default on);
//! * `0`: leave the window as the system makes it;
//! * a path to a `.ico` or `.png` file: that file.
//!
//! The work runs on its own thread (COM, file reads and scaling stay off the
//! title's thread); the finished icons reach the window as `WM_SETICON`
//! messages. Any failure is logged once and leaves the window as it is.

use std::path::{Component, Path, PathBuf};

/// `ShellVisuals` logo attributes in order of preference, with the edge
/// length each one is nominally drawn at.
const LOGOS: [(&str, u32); 3] = [
    ("Square44x44Logo", 44),
    ("Square150x150Logo", 150),
    ("Square480x480Logo", 480),
];
/// Only when none of [`LOGOS`] is there.
const LAST_RESORT: (&str, u32) = ("StoreLogo", 50);

/// The attributes of the first element called `element`, as written in the
/// text (a `>` inside a quoted value does not end the tag).
fn element_attributes(xml: &str, element: &str) -> Vec<(String, String)> {
    let open = format!("<{element}");
    let mut from = 0;
    let start = loop {
        let Some(at) = xml[from..].find(&open) else {
            return Vec::new();
        };
        let after = from + at + open.len();
        match xml[after..].chars().next() {
            Some(c) if c.is_whitespace() || c == '/' || c == '>' => break after,
            _ => from = after,
        }
    };
    let mut quote = None;
    let mut end = xml.len();
    for (i, c) in xml[start..].char_indices() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), _) if c == q => quote = None,
            (None, '>') => {
                end = start + i;
                break;
            }
            _ => {}
        }
    }
    let mut rest = &xml[start..end];
    let mut out = Vec::new();
    while let Some(eq) = rest.find('=') {
        let name = rest[..eq].trim().to_owned();
        let value = rest[eq + 1..].trim_start();
        let Some(q) = value.chars().next().filter(|c| *c == '"' || *c == '\'') else {
            break;
        };
        let Some(close) = value[1..].find(q) else { break };
        out.push((name, value[1..1 + close].replace("&amp;", "&")));
        rest = &value[close + 2..];
    }
    out
}

/// The logo files a manifest names: `(nominal size, relative path)`.
fn logos_from_manifest(xml: &str) -> Vec<(u32, String)> {
    let attrs = element_attributes(xml, "ShellVisuals");
    let get = |key: &str| {
        attrs
            .iter()
            .find(|(k, v)| k == key && !v.trim().is_empty())
            .map(|(_, v)| v.trim().to_owned())
    };
    let mut found: Vec<(u32, String)> = LOGOS
        .iter()
        .filter_map(|(key, size)| get(key).map(|v| (*size, v)))
        .collect();
    if found.is_empty()
        && let Some(v) = get(LAST_RESORT.0)
    {
        found.push((LAST_RESORT.1, v));
    }
    found
}

/// `relative` as a path below the game folder, or `None` if it is absolute,
/// has a drive or share, or leaves the folder (`..`).
fn safe_relative(relative: &str) -> Option<PathBuf> {
    let text = relative.trim().replace('/', "\\");
    if text.is_empty() || text.starts_with('\\') || text.contains(':') {
        return None;
    }
    let path = PathBuf::from(&text);
    path.components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        .then_some(path)
}

/// Which logo to scale to `want` pixels: the smallest that is not smaller,
/// else the largest there is.
fn pick_source(sizes: &[u32], want: u32) -> Option<usize> {
    sizes
        .iter()
        .enumerate()
        .filter(|(_, s)| **s >= want)
        .min_by_key(|(_, s)| **s)
        .or_else(|| sizes.iter().enumerate().max_by_key(|(_, s)| **s))
        .map(|(i, _)| i)
}

/// The manifest in `dir`, whatever the case of its name.
fn find_manifest(dir: &Path) -> Option<PathBuf> {
    std::fs::read_dir(dir).ok()?.flatten().find_map(|e| {
        e.file_name()
            .to_str()
            .is_some_and(|n| n.eq_ignore_ascii_case("MicrosoftGame.config"))
            .then(|| e.path())
    })
}

/// The logo files that exist inside `dir`, with their nominal sizes.
fn game_logos(dir: &Path) -> Vec<(u32, PathBuf)> {
    let Some(text) = find_manifest(dir).and_then(|p| std::fs::read(p).ok()) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&text);
    let text = text.trim_start_matches('\u{feff}');
    let root = dir.canonicalize().ok();
    logos_from_manifest(text)
        .into_iter()
        .filter_map(|(size, rel)| {
            let Some(rel) = safe_relative(&rel) else {
                tracing::warn!("icon: the manifest names a path outside the game folder; skipped");
                return None;
            };
            let full = dir.join(rel).canonicalize().ok()?;
            // A link must not lead out of the folder either.
            root.as_ref().is_some_and(|r| full.starts_with(r)).then_some((size, full))
        })
        .collect()
}

#[cfg(windows)]
pub use imp::{is_ours, start};

#[cfg(windows)]
mod imp {
    use super::*;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use windows::Win32::Foundation::GENERIC_READ;
    use windows::Win32::Graphics::Imaging::{
        CLSID_WICImagingFactory, GUID_WICPixelFormat32bppBGRA, GUID_WICPixelFormat32bppPBGRA,
        IWICBitmapSource, IWICImagingFactory, IWICPalette, WICBitmapDitherTypeNone,
        WICBitmapInterpolationModeFant, WICBitmapPaletteTypeCustom, WICDecodeMetadataCacheOnDemand,
    };
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx};
    use windows::core::{Interface, PCWSTR};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS, DeleteObject, GetDC, ReleaseDC,
    };
    use windows_sys::Win32::UI::HiDpi::{GetDpiForWindow, GetSystemMetricsForDpi};
    use windows_sys::Win32::UI::WindowsAndMessaging as wm;

    /// The icons we made (kept for the life of the process).
    static BIG: AtomicIsize = AtomicIsize::new(0);
    static SMALL: AtomicIsize = AtomicIsize::new(0);

    /// True if a `WM_SETICON` lparam is one of ours.
    pub fn is_ours(icon: LPARAM) -> bool {
        icon != 0 && (icon == BIG.load(Ordering::Relaxed) || icon == SMALL.load(Ordering::Relaxed))
    }

    /// Where the title's executable sits.
    fn game_dir() -> Option<PathBuf> {
        let base = crate::runtime::main_image()?;
        crate::runtime::image_path(base)?.parent().map(Path::to_path_buf)
    }

    /// Called for the first top-level window. Returns at once.
    pub fn start(hwnd: HWND) {
        let setting = std::env::var_os("VICTORY_ICON");
        let setting = setting.as_deref().and_then(|s| s.to_str()).map(str::trim);
        let source = match setting {
            Some("0") => return,
            None | Some("") | Some("game") => None,
            Some(path) => Some(PathBuf::from(path)),
        };
        let hwnd = hwnd as usize;
        let spawned = std::thread::Builder::new().name("victory-icon".into()).spawn(move || {
            if let Err(why) = run(hwnd as HWND, source) {
                tracing::warn!("icon: not set ({why})");
            }
        });
        if let Err(e) = spawned {
            tracing::warn!("icon: no thread ({e})");
        }
    }

    fn run(hwnd: HWND, file: Option<PathBuf>) -> Result<(), String> {
        // SAFETY: plain queries; a window that is gone by now just gives defaults.
        let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
        // SAFETY: as above.
        let (big, small) = unsafe {
            (
                GetSystemMetricsForDpi(wm::SM_CXICON, dpi).max(16) as u32,
                GetSystemMetricsForDpi(wm::SM_CXSMICON, dpi).max(16) as u32,
            )
        };
        let (big_icon, small_icon) = match file {
            Some(path) if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("ico")) => {
                (load_ico(&path, big)?, load_ico(&path, small)?)
            }
            Some(path) => {
                let sources = vec![(0, path)];
                (png_icon(&sources, big)?, png_icon(&sources, small)?)
            }
            None => {
                let dir = game_dir().ok_or("no game folder")?;
                let sources = game_logos(&dir);
                if sources.is_empty() {
                    return Err("the manifest names no usable logo".into());
                }
                (png_icon(&sources, big)?, png_icon(&sources, small)?)
            }
        };
        BIG.store(big_icon, Ordering::Relaxed);
        SMALL.store(small_icon, Ordering::Relaxed);
        // Posted, not sent: the title's thread owns the window and may be busy.
        // SAFETY: handles of icons that are never destroyed.
        unsafe {
            wm::PostMessageW(hwnd, wm::WM_SETICON, wm::ICON_BIG as WPARAM, big_icon);
            wm::PostMessageW(hwnd, wm::WM_SETICON, wm::ICON_SMALL as WPARAM, small_icon);
        }
        tracing::info!(big, small, dpi, "icon set");
        Ok(())
    }

    fn load_ico(path: &Path, size: u32) -> Result<isize, String> {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: a NUL-terminated path; the result is an icon we keep.
        let icon = unsafe {
            wm::LoadImageW(
                std::ptr::null_mut(),
                wide.as_ptr(),
                wm::IMAGE_ICON,
                size as i32,
                size as i32,
                wm::LR_LOADFROMFILE,
            )
        };
        if icon.is_null() { Err("the .ico file did not load".into()) } else { Ok(icon as isize) }
    }

    fn png_icon(sources: &[(u32, PathBuf)], size: u32) -> Result<isize, String> {
        let sizes: Vec<u32> = sources.iter().map(|(s, _)| *s).collect();
        let (_, path) = &sources[pick_source(&sizes, size).ok_or("no source")?];
        let pixels = decode(path, size).map_err(|e| format!("{}: {e}", path.display()))?;
        make_icon(&pixels, size)
    }

    /// The image scaled to `size` square, straight-alpha BGRA.
    fn decode(path: &Path, size: u32) -> windows::core::Result<Vec<u8>> {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: COM calls on this thread, with a NUL-terminated path that outlives them.
        unsafe {
            // Already initialised another way is fine too.
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let factory: IWICImagingFactory = CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER)?;
            let decoder = factory.CreateDecoderFromFilename(
                PCWSTR(wide.as_ptr()),
                None,
                GENERIC_READ,
                WICDecodeMetadataCacheOnDemand,
            )?;
            let frame = decoder.GetFrame(0)?;
            // Scale premultiplied, so edges do not pick up the colour behind clear pixels.
            let to_pre = factory.CreateFormatConverter()?;
            to_pre.Initialize(
                &frame,
                &GUID_WICPixelFormat32bppPBGRA,
                WICBitmapDitherTypeNone,
                None::<&IWICPalette>,
                0.0,
                WICBitmapPaletteTypeCustom,
            )?;
            let scaler = factory.CreateBitmapScaler()?;
            scaler.Initialize(&to_pre, size, size, WICBitmapInterpolationModeFant)?;
            let to_straight = factory.CreateFormatConverter()?;
            to_straight.Initialize(
                &scaler,
                &GUID_WICPixelFormat32bppBGRA,
                WICBitmapDitherTypeNone,
                None::<&IWICPalette>,
                0.0,
                WICBitmapPaletteTypeCustom,
            )?;
            let source: IWICBitmapSource = to_straight.cast()?;
            let mut pixels = vec![0u8; (size * size * 4) as usize];
            source.CopyPixels(std::ptr::null(), size * 4, &mut pixels)?;
            Ok(pixels)
        }
    }

    /// A 32-bit colour DIB section and an empty mask, as one icon.
    fn make_icon(bgra: &[u8], size: u32) -> Result<isize, String> {
        // SAFETY: GDI calls with a header we fill in; `bits` is written by the
        // system and holds `size * size * 4` bytes, as many as we copy.
        unsafe {
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader.biSize = std::mem::size_of_val(&info.bmiHeader) as u32;
            info.bmiHeader.biWidth = size as i32;
            info.bmiHeader.biHeight = -(size as i32); // top-down
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            info.bmiHeader.biCompression = BI_RGB;
            let dc = GetDC(std::ptr::null_mut());
            let mut bits = std::ptr::null_mut();
            let colour = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
            ReleaseDC(std::ptr::null_mut(), dc);
            if colour.is_null() || bits.is_null() {
                return Err("no DIB section".into());
            }
            std::ptr::copy_nonoverlapping(bgra.as_ptr(), bits.cast::<u8>(), bgra.len());
            let mask = CreateBitmap(size as i32, size as i32, 1, 1, std::ptr::null());
            let icon_info = wm::ICONINFO { fIcon: 1, xHotspot: 0, yHotspot: 0, hbmMask: mask, hbmColor: colour };
            let icon = wm::CreateIconIndirect(&icon_info);
            // The icon holds its own copies.
            DeleteObject(colour);
            DeleteObject(mask);
            if icon.is_null() { Err("CreateIconIndirect failed".into()) } else { Ok(icon as isize) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<?xml version="1.0"?>
<Game configVersion="1">
  <ShellVisualsExtra Square44x44Logo="no.png"/>
  <ShellVisuals DefaultDisplayName="A > B" Square44x44Logo="Assets/small.png"
     Square150x150Logo='Assets\mid.png' Square480x480Logo="big.png"
     StoreLogo="store.png" SplashScreenImage="splash.png"/>
</Game>"#;

    #[test]
    fn reads_shell_visuals_attributes() {
        let a = element_attributes(XML, "ShellVisuals");
        assert!(a.iter().any(|(k, v)| k == "DefaultDisplayName" && v == "A > B"));
        assert_eq!(
            logos_from_manifest(XML),
            vec![
                (44, "Assets/small.png".to_owned()),
                (150, "Assets\\mid.png".to_owned()),
                (480, "big.png".to_owned())
            ]
        );
    }

    #[test]
    fn store_logo_only_as_a_last_resort() {
        let xml = r#"<ShellVisuals StoreLogo="s.png" SplashScreenImage="x.png"/>"#;
        assert_eq!(logos_from_manifest(xml), vec![(50, "s.png".to_owned())]);
        assert!(logos_from_manifest("<Game/>").is_empty());
        assert!(logos_from_manifest(r#"<ShellVisuals Square44x44Logo=""/>"#).is_empty());
    }

    #[test]
    fn paths_stay_inside_the_game_folder() {
        assert!(safe_relative("Assets/a.png").is_some());
        assert!(safe_relative("a.png").is_some());
        assert!(safe_relative("../a.png").is_none());
        assert!(safe_relative("Assets\\..\\..\\a.png").is_none());
        assert!(safe_relative("C:\\a.png").is_none());
        assert!(safe_relative("\\\\host\\share\\a.png").is_none());
        assert!(safe_relative("/a.png").is_none());
        assert!(safe_relative("").is_none());
    }

    #[test]
    fn picks_the_nearest_larger_source() {
        let s = [44, 150, 480];
        assert_eq!(pick_source(&s, 16), Some(0));
        assert_eq!(pick_source(&s, 32), Some(0));
        assert_eq!(pick_source(&s, 44), Some(0));
        assert_eq!(pick_source(&s, 48), Some(1));
        assert_eq!(pick_source(&s, 64), Some(1));
        assert_eq!(pick_source(&s, 200), Some(2));
        assert_eq!(pick_source(&s, 900), Some(2));
        assert_eq!(pick_source(&[], 32), None);
    }
}
