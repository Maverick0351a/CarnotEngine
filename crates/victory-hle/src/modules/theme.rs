//! A title bar that follows the system theme.
//!
//! The user's apps setting (`AppsUseLightTheme` under
//! `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`; 0 is
//! dark, missing is light) is passed to the window manager with
//! `DwmSetWindowAttribute(DWMWA_USE_IMMERSIVE_DARK_MODE)`, the documented way
//! for a Win32 window to ask for a dark caption. Windows 10 before 20H1 knows
//! the attribute as 19. The caption only changes after a frame change, so the
//! window gets one. `WM_SETTINGCHANGE` with "ImmersiveColorSet" (a theme
//! switch while the game runs) applies it again.
//!
//! `VICTORY_DARK_TITLE`: unset or `auto` follows the system, `1` is always
//! dark, `0` leaves the window alone.

/// What `VICTORY_DARK_TITLE` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Auto,
    Dark,
    Off,
}

impl Mode {
    fn parse(text: Option<&str>) -> Mode {
        match text.map(str::trim) {
            Some("1") => Mode::Dark,
            Some("0") => Mode::Off,
            _ => Mode::Auto,
        }
    }
}

/// `AppsUseLightTheme`: 0 is dark; anything else, or missing, is light.
fn apps_use_dark(value: Option<u32>) -> bool {
    value == Some(0)
}

/// Whether the caption should be dark, or `None` to leave it alone.
fn wants_dark(mode: Mode, apps_use_light_theme: Option<u32>) -> Option<bool> {
    match mode {
        Mode::Off => None,
        Mode::Dark => Some(true),
        Mode::Auto => Some(apps_use_dark(apps_use_light_theme)),
    }
}

/// True for the `WM_SETTINGCHANGE` string a theme switch sends.
fn is_theme_setting(text: &[u16]) -> bool {
    text.iter().copied().eq("ImmersiveColorSet".encode_utf16())
}

#[cfg(windows)]
pub(crate) use imp::{apply, apply_for_setting};

#[cfg(windows)]
mod imp {
    use super::*;
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
    use windows_sys::Win32::UI::WindowsAndMessaging as wm;
    use windows_sys::core::w;

    fn apps_use_light_theme() -> Option<u32> {
        let mut value = 0u32;
        let mut size = 4u32;
        // SAFETY: a fixed key and value name; `value` has the `size` bytes given.
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
                w!("AppsUseLightTheme"),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                std::ptr::addr_of_mut!(value).cast(),
                &mut size,
            )
        };
        (status == 0).then_some(value)
    }

    /// Sets the window's caption to the theme the switch asks for. Failures are only logged.
    pub(crate) fn apply(hwnd: HWND) {
        let setting = std::env::var("VICTORY_DARK_TITLE").ok();
        let Some(dark) = wants_dark(Mode::parse(setting.as_deref()), apps_use_light_theme()) else {
            return;
        };
        let value = i32::from(dark);
        // SAFETY: a window of this process; the value is a 4-byte BOOL.
        let ok = unsafe {
            let set = |attribute: u32| {
                DwmSetWindowAttribute(hwnd, attribute, std::ptr::addr_of!(value).cast(), 4) >= 0
            };
            // 19 is the same switch on Windows 10 before 20H1.
            set(DWMWA_USE_IMMERSIVE_DARK_MODE as u32) || set(19)
        };
        if !ok {
            tracing::warn!("title bar theme: the window manager refused the attribute");
            return;
        }
        // The caption repaints only after a frame change.
        // SAFETY: as above.
        unsafe {
            wm::SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                wm::SWP_FRAMECHANGED | wm::SWP_NOMOVE | wm::SWP_NOSIZE | wm::SWP_NOZORDER | wm::SWP_NOACTIVATE,
            );
        }
        tracing::debug!(dark, "title bar theme applied");
    }

    /// For `WM_SETTINGCHANGE`: applies again if `lparam` names a theme switch.
    pub(crate) fn apply_for_setting(hwnd: HWND, lparam: LPARAM) {
        if lparam == 0 {
            return;
        }
        let text = lparam as *const u16;
        // SAFETY: for this message the system passes a NUL-terminated string
        // (or null, handled above); read at most the length of the name we
        // look for plus its terminator.
        let seen: Vec<u16> = (0..32).map(|i| unsafe { *text.add(i) }).take_while(|c| *c != 0).collect();
        if is_theme_setting(&seen) {
            apply(hwnd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_value_to_dark() {
        assert!(apps_use_dark(Some(0)));
        assert!(!apps_use_dark(Some(1)));
        assert!(!apps_use_dark(None));
    }

    #[test]
    fn switch_parsing() {
        assert_eq!(Mode::parse(None), Mode::Auto);
        assert_eq!(Mode::parse(Some("auto")), Mode::Auto);
        assert_eq!(Mode::parse(Some("")), Mode::Auto);
        assert_eq!(Mode::parse(Some("1")), Mode::Dark);
        assert_eq!(Mode::parse(Some(" 0 ")), Mode::Off);
    }

    #[test]
    fn what_the_caption_should_be() {
        assert_eq!(wants_dark(Mode::Off, Some(0)), None);
        assert_eq!(wants_dark(Mode::Dark, Some(1)), Some(true));
        assert_eq!(wants_dark(Mode::Auto, Some(0)), Some(true));
        assert_eq!(wants_dark(Mode::Auto, Some(1)), Some(false));
        assert_eq!(wants_dark(Mode::Auto, None), Some(false));
    }

    #[test]
    fn theme_setting_name() {
        let name: Vec<u16> = "ImmersiveColorSet".encode_utf16().collect();
        assert!(is_theme_setting(&name));
        let other: Vec<u16> = "intl".encode_utf16().collect();
        assert!(!is_theme_setting(&other));
        assert!(!is_theme_setting(&[]));
    }
}
