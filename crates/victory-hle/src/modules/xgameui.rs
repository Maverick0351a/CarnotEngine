//! System dialogs a title opens (XGameUi). A profile card has nothing to
//! show and closes at once. Text entry opens a small host dialog (title,
//! description, default text, the console's length limit) on a thread of its own and
//! completes the call with what the user typed, or as cancelled (`E_ABORT`)
//! when the dialog is dismissed or cannot open. A message dialog is a host
//! dialog with the title's buttons, an error dialog a host message box.
//! Achievements have nothing to show offline either; pages for other
//! players (invites, a player picker that must pick someone, state
//! sharing) close as dismissed. Not answered: web authentication, the
//! inline text entry (`XGameUiTextEntry*`), the manage-space page (in
//! xgameruntime.lib but not declared in the 2610 headers) and the
//! `Set*UiResponse` calls, which only a title's own UI callbacks make.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{c_char, c_void};

use super::xasync::{self, AsyncBlock, E_ABORT};
use super::xgameruntime::{
    Guid, HRESULT, Interface, Methods, Object, S_OK, add_ref, missing, put, text, with_spare,
};

pub const PROVIDER: Guid = Guid::new(
    0xdfcd_4649,
    0x4ff8,
    0x4043,
    [0xba, 0x07, 0x35, 0xd6, 0x07, 0xdf, 0x98, 0xb0],
);
/// As the title (2026) asks for it; the slots it calls (0x38,
/// 0x40, 0x88-0x98) take the public API's arguments in the 2020 order.
pub const IID_2026: Guid = Guid::new(
    0xeaf6_69df,
    0x5542,
    0x4590,
    [0x99, 0xa3, 0x8d, 0xc0, 0x61, 0xf8, 0x37, 0xcc],
);

pub static OBJECT: Object = Object::new("game ui", &VTABLE);
pub const INTERFACES: &[Interface] = &[(PROVIDER, IID_2026, &OBJECT)];

type This = *const Object;

static PROFILE: u8 = 0;
static TEXT: u8 = 0;

extern "system" fn profile_card_async(
    _: This,
    block: *mut AsyncBlock,
    _user: *const c_void,
    xuid: u64,
) -> HRESULT {
    tracing::info!(xuid, "profile card: nothing to show");
    xasync::finished(block, (&raw const PROFILE).cast(), S_OK)
}
extern "system" fn profile_card_result(_: This, block: *mut AsyncBlock) -> HRESULT {
    let none = std::ptr::null_mut();
    xasync::XAsyncGetResult(block, (&raw const PROFILE).cast(), 0, none, none.cast())
}

/// The title treats `E_ABORT` as cancelled and goes on; any
/// other failure as an error.
extern "system" fn text_entry_async(
    _: This,
    block: *mut AsyncBlock,
    title: *const c_char,
    description: *const c_char,
    default: *const c_char,
    scope: u32,
    max_length: u32,
) -> HRESULT {
    let [title, description, default] =
        [title, description, default].map(|t| text(t).unwrap_or_default());
    let max_length = max_length_for(scope, max_length);
    // The console hides what is typed in a password entry (GDK:
    // XGameUiTextEntryInputScope::Password = 31, "the textbox hides characters
    // as the user types"), so the dialog is told to.
    let password = scope == PASSWORD;
    tracing::info!(title, description, max_length, password, "text entry");
    xasync::pending_with(block, (&raw const TEXT).cast(), move || {
        match ask(&title, &description, &default, max_length, password) {
            Some(typed) => {
                tracing::info!(length = typed.chars().count(), "text entry: done");
                let mut bytes = limit(&typed, max_length).into_bytes();
                bytes.push(0);
                Ok(bytes)
            }
            None => {
                tracing::info!("text entry: cancelled");
                Err(E_ABORT)
            }
        }
    })
}
/// Bytes of the result, its NUL included.
extern "system" fn text_entry_size(_: This, block: *mut AsyncBlock, out: *mut u32) -> HRESULT {
    let mut size = 0;
    let hr = xasync::XAsyncGetResultSize(block, &mut size);
    if hr < 0 {
        return hr;
    }
    put(out, size as u32)
}
extern "system" fn text_entry_result(
    _: This,
    block: *mut AsyncBlock,
    size: u32,
    buffer: *mut c_char,
    used: *mut u32,
) -> HRESULT {
    let mut written = 0;
    let identity = (&raw const TEXT).cast();
    let hr = xasync::XAsyncGetResult(block, identity, size as usize, buffer.cast(), &mut written);
    if hr < 0 || used.is_null() {
        return hr;
    }
    put(used, written as u32)
}

static MESSAGE: u8 = 0;
static ERROR: u8 = 0;
static CLOSED: u8 = 0;
static PICKER: u8 = 0;

/// `XGameUiShowMessageDialogAsync(block, title, content, first, second,
/// third, default, cancel)`: a modal host dialog with the content and a
/// button for each label given, on a thread of its own; the result is the
/// button chosen (0 to 2), the cancel button when the dialog is dismissed.
#[allow(clippy::too_many_arguments)]
extern "system" fn message_dialog_async(
    _: This,
    block: *mut AsyncBlock,
    title: *const c_char,
    content: *const c_char,
    first: *const c_char,
    second: *const c_char,
    third: *const c_char,
    default: u32,
    cancel: u32,
) -> HRESULT {
    let [title, content] = [title, content].map(|t| text(t).unwrap_or_default());
    // The labels the title gave, each with its button's number.
    let buttons: Vec<(u32, String)> = [first, second, third]
        .into_iter()
        .zip(0..)
        .filter_map(|(label, i)| text(label).filter(|l| !l.is_empty()).map(|l| (i, l)))
        .collect();
    if buttons.is_empty() {
        return xasync::E_INVALIDARG;
    }
    tracing::info!(title, buttons = buttons.len(), "message dialog");
    xasync::pending_with(block, (&raw const MESSAGE).cast(), move || {
        let chosen = choose(&title, &content, &buttons, default, cancel);
        tracing::info!(chosen, "message dialog: done");
        Ok(chosen.to_le_bytes().to_vec())
    })
}
extern "system" fn message_dialog_result(
    _: This,
    block: *mut AsyncBlock,
    out: *mut u32,
) -> HRESULT {
    xasync::result(block, (&raw const MESSAGE).cast(), out)
}

/// `XGameUiShowErrorDialogAsync(block, error, context)`: the error code and
/// context in a modal host message box, done when it is closed.
extern "system" fn error_dialog_async(
    _: This,
    block: *mut AsyncBlock,
    error: HRESULT,
    context: *const c_char,
) -> HRESULT {
    let context = text(context).unwrap_or_default();
    tracing::warn!(
        error = format_args!("{:#010x}", error as u32),
        context,
        "error dialog"
    );
    xasync::pending_with(block, (&raw const ERROR).cast(), move || {
        show_error(error, &context);
        Ok(Vec::new())
    })
}
extern "system" fn error_dialog_result(_: This, block: *mut AsyncBlock) -> HRESULT {
    let none = std::ptr::null_mut();
    xasync::XAsyncGetResult(block, (&raw const ERROR).cast(), 0, none, none.cast())
}

/// `XGameUiShowAchievementsAsync(block, user, title id)`: nothing to show
/// offline; closes at once, as the profile card does.
extern "system" fn achievements_async(
    _: This,
    block: *mut AsyncBlock,
    _user: *const c_void,
    title_id: u32,
) -> HRESULT {
    tracing::info!(title_id, "achievements: nothing to show");
    xasync::finished(block, (&raw const CLOSED).cast(), S_OK)
}

/// Pages that would involve other players or the service (game and
/// multiplayer invites, state sharing): no one to reach offline, so they
/// close as if dismissed (`E_ABORT`, as a cancelled text entry).
fn dismissed(block: *mut AsyncBlock, what: &str) -> HRESULT {
    tracing::info!(what, "a page for other players: dismissed offline");
    xasync::finished(block, (&raw const CLOSED).cast(), E_ABORT)
}
#[allow(clippy::too_many_arguments)]
extern "system" fn send_invite_async(
    _: This,
    block: *mut AsyncBlock,
    _user: *const c_void,
    _configuration: *const c_char,
    _template: *const c_char,
    _session: *const c_char,
    _text: *const c_char,
    _context: *const c_char,
) -> HRESULT {
    dismissed(block, "send game invite")
}
extern "system" fn activity_invite_async(
    _: This,
    block: *mut AsyncBlock,
    _user: *const c_void,
) -> HRESULT {
    dismissed(block, "multiplayer activity invite")
}
extern "system" fn state_share_async(
    _: This,
    block: *mut AsyncBlock,
    _user: *const c_void,
    _link: *const c_char,
) -> HRESULT {
    dismissed(block, "state share")
}
/// The result of the pages above: how they closed.
extern "system" fn closed_result(_: This, block: *mut AsyncBlock) -> HRESULT {
    let none = std::ptr::null_mut();
    xasync::XAsyncGetResult(block, (&raw const CLOSED).cast(), 0, none, none.cast())
}

/// `XGameUiShowPlayerPickerAsync(block, user, prompt, players count,
/// players, preselected count, preselected, minimum, maximum)`: there are no
/// other players to pick offline; with a minimum of none the picker closes
/// with no one picked, otherwise it is dismissed.
#[allow(clippy::too_many_arguments)]
extern "system" fn player_picker_async(
    _: This,
    block: *mut AsyncBlock,
    _user: *const c_void,
    _prompt: *const c_char,
    _count: u32,
    _players: *const u64,
    _preselected_count: u32,
    _preselected: *const u64,
    minimum: u32,
    _maximum: u32,
) -> HRESULT {
    let result = if minimum == 0 {
        Ok(Vec::new())
    } else {
        Err(E_ABORT)
    };
    xasync::finished_with(block, (&raw const PICKER).cast(), result)
}
extern "system" fn player_picker_count(_: This, block: *mut AsyncBlock, out: *mut u32) -> HRESULT {
    let mut size = 0;
    let hr = xasync::XAsyncGetResultSize(block, &mut size);
    if hr < 0 {
        return hr;
    }
    put(out, (size / 8) as u32)
}
extern "system" fn player_picker_result(
    _: This,
    block: *mut AsyncBlock,
    count: u32,
    players: *mut u64,
    used: *mut u32,
) -> HRESULT {
    let mut written = 0;
    let identity = (&raw const PICKER).cast();
    let hr = xasync::XAsyncGetResult(
        block,
        identity,
        count as usize * 8,
        players.cast(),
        &mut written,
    );
    if hr < 0 || used.is_null() {
        return hr;
    }
    put(used, (written / 8) as u32)
}

/// `XGameUiSetNotificationPositionHint(position)`: no notifications show.
extern "system" fn notification_position(_: This, _position: u32) -> HRESULT {
    S_OK
}

/// `XGameUiSetUiCallbacks(callbacks, use system UI if available)`: our own
/// dialogs stand in for the system's always, so the title's callbacks are
/// kept by nobody and never called (nor, then, its responses awaited).
extern "system" fn set_ui_callbacks(_: This, _callbacks: *const c_void, system: bool) -> HRESULT {
    tracing::info!(system, "XGameUiSetUiCallbacks: our dialogs show");
    S_OK
}

/// Asks the user to choose a button; `cancel` if the dialog is dismissed.
#[cfg(not(test))]
fn choose(title: &str, content: &str, buttons: &[(u32, String)], default: u32, cancel: u32) -> u32 {
    dialog::choose(title, content, buttons, default, cancel)
}
/// Tests choose for the user: the default button.
#[cfg(test)]
fn choose(_: &str, _: &str, _: &[(u32, String)], default: u32, _: u32) -> u32 {
    default
}

#[cfg(not(test))]
fn show_error(error: HRESULT, context: &str) {
    dialog::show_error(error, context);
}
#[cfg(test)]
fn show_error(_: HRESULT, _: &str) {}

/// The console's most characters for a text entry.
const MAX_LENGTH: u32 = 1024;
/// `XGameUiTextEntryInputScope::Password`.
const PASSWORD: u32 = 31;

/// The limit the console applies, as documented: the title's, at most
/// 1024; 1024 for 0 and for a password, whatever the title asks.
fn max_length_for(scope: u32, max: u32) -> u32 {
    if max == 0 || scope == PASSWORD {
        MAX_LENGTH
    } else {
        max.min(MAX_LENGTH)
    }
}

/// At most `max` characters.
fn limit(typed: &str, max: u32) -> String {
    typed.chars().take(max as usize).collect()
}

/// Asks the user in a modal host dialog; `None` if dismissed.
#[cfg(not(test))]
fn ask(title: &str, description: &str, default: &str, max: u32, password: bool) -> Option<String> {
    dialog::ask(title, description, default, max, password)
}

/// Tests answer for the user: "typed" for a title starting with "Type",
/// cancelled otherwise. A "*" marks a dialog that was asked to hide its text,
/// so the password-scope test can see the decision in the call's result.
#[cfg(test)]
fn ask(title: &str, _: &str, default: &str, _: u32, password: bool) -> Option<String> {
    let hidden = if password { "*" } else { "" };
    title
        .starts_with("Type")
        .then(|| format!("{default}typed{hidden}"))
}

mod dialog {
    use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
    use windows_sys::Win32::UI::WindowsAndMessaging::{self as wm, DLGTEMPLATE};

    const EDIT: i32 = 100;
    // Edit control messages (the controls headers).
    const EM_SETSEL: u32 = 0xb1;
    const EM_LIMITTEXT: u32 = 0xc5;

    /// The dialog's state, behind its user data while it runs.
    struct Entry {
        max: u32,
        typed: Option<String>,
    }

    /// The description, an edit box with the default text, OK and Cancel,
    /// from an in-memory template (dialog units, the system font); Enter
    /// accepts, Esc cancels. A password entry's text box hides what is typed,
    /// as the console's Password input scope does.
    #[allow(dead_code)] // unused in test builds
    pub(super) fn ask(
        title: &str,
        description: &str,
        default: &str,
        max: u32,
        password: bool,
    ) -> Option<String> {
        let mut t: Vec<u16> = Vec::new();
        fn dword(t: &mut Vec<u16>, v: u32) {
            t.extend([v as u16, (v >> 16) as u16]);
        }
        fn text(t: &mut Vec<u16>, s: &str) {
            t.extend(s.encode_utf16().filter(|&c| c != 0));
            t.push(0);
        }
        let style = wm::WS_POPUP | wm::WS_CAPTION | wm::WS_SYSMENU;
        let flags = (wm::DS_MODALFRAME | wm::DS_CENTER | wm::DS_SETFOREGROUND) as u32;
        dword(&mut t, style | flags);
        dword(&mut t, wm::WS_EX_TOPMOST);
        t.extend([4, 0, 0, 240, 62, 0, 0]); // items, x, y, cx, cy, no menu, default class
        text(&mut t, title);
        let mut item = |style: u32, rect: [u16; 4], id: u16, class: u16, caption: &str| {
            if t.len() % 2 == 1 {
                t.push(0); // items start on a DWORD
            }
            dword(&mut t, wm::WS_CHILD | wm::WS_VISIBLE | style);
            dword(&mut t, 0);
            t.extend(rect);
            t.extend([id, 0xffff, class]);
            text(&mut t, caption);
            t.push(0); // no creation data
        };
        let (button, edit, label) = (0x80, 0x81, 0x82);
        let tab = wm::WS_TABSTOP;
        item(0, [7, 7, 226, 10], 0xffff, label, description);
        let mut edit_style = wm::WS_BORDER | tab | wm::ES_AUTOHSCROLL as u32;
        if password {
            edit_style |= wm::ES_PASSWORD as u32;
        }
        item(edit_style, [7, 20, 226, 12], EDIT as u16, edit, default);
        let ok = wm::BS_DEFPUSHBUTTON as u32 | tab;
        item(ok, [129, 40, 50, 14], wm::IDOK as u16, button, "OK");
        let cancel = wm::BS_PUSHBUTTON as u32 | tab;
        item(
            cancel,
            [183, 40, 50, 14],
            wm::IDCANCEL as u16,
            button,
            "Cancel",
        );
        // The template must start on a DWORD.
        let template: Vec<u32> = t
            .chunks(2)
            .map(|c| u32::from(c[0]) | u32::from(c.get(1).copied().unwrap_or(0)) << 16)
            .collect();
        let mut entry = Entry { max, typed: None };
        // SAFETY: a complete template and our dialog procedure; `entry`
        // outlives the modal dialog.
        unsafe {
            wm::DialogBoxIndirectParamW(
                GetModuleHandleW(std::ptr::null()),
                template.as_ptr().cast::<DLGTEMPLATE>(),
                std::ptr::null_mut(),
                Some(procedure),
                (&raw mut entry) as LPARAM,
            );
        }
        entry.typed
    }

    extern "system" fn procedure(
        dialog: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> isize {
        // SAFETY: our dialog; its user data is the `Entry` from `ask`,
        // stored at WM_INITDIALOG.
        unsafe {
            let edit = wm::GetDlgItem(dialog, EDIT);
            match message {
                wm::WM_INITDIALOG => {
                    wm::SetWindowLongPtrW(dialog, wm::GWLP_USERDATA, lparam);
                    let entry = &*(lparam as *const Entry);
                    wm::SendMessageW(edit, EM_LIMITTEXT, entry.max as WPARAM, 0);
                    wm::SendMessageW(edit, EM_SETSEL, 0, -1);
                    SetFocus(edit);
                    0 // focus set here
                }
                wm::WM_COMMAND => {
                    let user_data = wm::GetWindowLongPtrW(dialog, wm::GWLP_USERDATA);
                    if user_data == 0 {
                        return 0;
                    }
                    let entry = &mut *(user_data as *mut Entry);
                    match (wparam & 0xffff) as i32 {
                        wm::IDOK => {
                            let mut buffer =
                                vec![0u16; wm::GetWindowTextLengthW(edit) as usize + 1];
                            let n =
                                wm::GetWindowTextW(edit, buffer.as_mut_ptr(), buffer.len() as i32);
                            entry.typed =
                                Some(String::from_utf16_lossy(&buffer[..n.max(0) as usize]));
                            wm::EndDialog(dialog, 1);
                        }
                        wm::IDCANCEL => {
                            wm::EndDialog(dialog, 0);
                        }
                        _ => return 0,
                    }
                    1
                }
                _ => 0,
            }
        }
    }

    /// A dialog template in memory, in words: the header, then items, each
    /// on a DWORD (dialog units, the system font).
    struct Template(Vec<u16>);

    impl Template {
        fn new(title: &str, items: u16, size: [u16; 2]) -> Template {
            let mut t = Template(Vec::new());
            let style = wm::WS_POPUP | wm::WS_CAPTION | wm::WS_SYSMENU;
            let flags = (wm::DS_MODALFRAME | wm::DS_CENTER | wm::DS_SETFOREGROUND) as u32;
            t.dword(style | flags);
            t.dword(wm::WS_EX_TOPMOST);
            // Items, x, y, cx, cy, no menu, the default class.
            t.0.extend([items, 0, 0, size[0], size[1], 0, 0]);
            t.text(title);
            t
        }
        fn dword(&mut self, v: u32) {
            self.0.extend([v as u16, (v >> 16) as u16]);
        }
        fn text(&mut self, s: &str) {
            self.0.extend(s.encode_utf16().filter(|&c| c != 0));
            self.0.push(0);
        }
        /// An item of a predefined class (0x80 button, 0x82 static).
        fn item(&mut self, style: u32, rect: [u16; 4], id: u16, class: u16, caption: &str) {
            if self.0.len() % 2 == 1 {
                self.0.push(0);
            }
            self.dword(wm::WS_CHILD | wm::WS_VISIBLE | style);
            self.dword(0);
            self.0.extend(rect);
            self.0.extend([id, 0xffff, class]);
            self.text(caption);
            self.0.push(0); // no creation data
        }
        fn words(&self) -> Vec<u32> {
            self.0
                .chunks(2)
                .map(|c| u32::from(c[0]) | (u32::from(c.get(1).copied().unwrap_or(0)) << 16))
                .collect()
        }
    }

    /// Button ids: this plus the button's number (0 to 2).
    const FIRST_BUTTON: i32 = 1000;

    /// What a button dialog keeps behind its user data while it runs.
    struct Choice {
        default: u32,
        cancel: u32,
    }

    /// The content above a row of buttons, `buttons` as (number, label);
    /// Enter chooses the default, Esc and closing the cancel button.
    #[allow(dead_code)] // unused in test builds
    pub(super) fn choose(
        title: &str,
        content: &str,
        buttons: &[(u32, String)],
        default: u32,
        cancel: u32,
    ) -> u32 {
        const WIDTH: u16 = 260;
        const BUTTON: u16 = 70;
        let mut t = Template::new(title, 1 + buttons.len() as u16, [WIDTH, 96]);
        t.item(0, [7, 7, WIDTH - 14, 60], 0xffff, 0x82, content);
        let mut x = WIDTH - 7 - (BUTTON + 4) * buttons.len() as u16 + 4;
        for (number, label) in buttons {
            let kind = if *number == default {
                wm::BS_DEFPUSHBUTTON
            } else {
                wm::BS_PUSHBUTTON
            };
            let id = (FIRST_BUTTON + *number as i32) as u16;
            t.item(
                kind as u32 | wm::WS_TABSTOP,
                [x, 74, BUTTON, 14],
                id,
                0x80,
                label,
            );
            x += BUTTON + 4;
        }
        let template = t.words();
        let mut choice = Choice { default, cancel };
        // SAFETY: a complete template and our dialog procedure; `choice`
        // outlives the modal dialog.
        let ended = unsafe {
            wm::DialogBoxIndirectParamW(
                GetModuleHandleW(std::ptr::null()),
                template.as_ptr().cast::<DLGTEMPLATE>(),
                std::ptr::null_mut(),
                Some(buttons_procedure),
                (&raw mut choice) as LPARAM,
            )
        };
        u32::try_from(ended).unwrap_or(cancel)
    }

    extern "system" fn buttons_procedure(
        dialog: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> isize {
        // SAFETY: our dialog; its user data is the `Choice` from `choose`,
        // stored at WM_INITDIALOG.
        unsafe {
            match message {
                wm::WM_INITDIALOG => {
                    wm::SetWindowLongPtrW(dialog, wm::GWLP_USERDATA, lparam);
                    let choice = &*(lparam as *const Choice);
                    let default = wm::GetDlgItem(dialog, FIRST_BUTTON + choice.default as i32);
                    if default.is_null() {
                        return 1; // the system's focus
                    }
                    SetFocus(default);
                    0 // focus set here
                }
                wm::WM_COMMAND => {
                    let user_data = wm::GetWindowLongPtrW(dialog, wm::GWLP_USERDATA);
                    if user_data == 0 {
                        return 0;
                    }
                    let choice = &*(user_data as *const Choice);
                    match (wparam & 0xffff) as i32 {
                        id @ FIRST_BUTTON..=1002 => {
                            wm::EndDialog(dialog, (id - FIRST_BUTTON) as isize);
                        }
                        wm::IDCANCEL => {
                            wm::EndDialog(dialog, choice.cancel as isize);
                        }
                        _ => return 0,
                    }
                    1
                }
                _ => 0,
            }
        }
    }

    /// The error code and the title's context in a modal message box.
    #[allow(dead_code)] // unused in test builds
    pub(super) fn show_error(error: i32, context: &str) {
        let text = if context.is_empty() {
            format!("Error {:#010x}", error as u32)
        } else {
            format!("{context}\n\nError {:#010x}", error as u32)
        };
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let (text, caption) = (wide(&text), wide("Error"));
        let style = wm::MB_OK | wm::MB_ICONERROR | wm::MB_TOPMOST | wm::MB_SETFOREGROUND;
        // SAFETY: NUL-terminated strings; no owner window.
        unsafe { wm::MessageBoxW(std::ptr::null_mut(), text.as_ptr(), caption.as_ptr(), style) };
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The button dialog's template lays out the items it says it has.
        #[test]
        fn a_button_dialog_template_is_whole() {
            let mut t = Template::new("Title", 2, [260, 96]);
            t.item(0, [7, 7, 246, 60], 0xffff, 0x82, "Content");
            t.item(
                wm::BS_DEFPUSHBUTTON as u32,
                [183, 74, 70, 14],
                1000,
                0x80,
                "OK",
            );
            let words = t.words();
            // Style, extended style, then the item count in the low half.
            assert_eq!(words[2] & 0xffff, 2);
            assert_eq!(t.0.len().div_ceil(2), words.len());
        }

        #[test]
        fn a_button_command_before_init_is_ignored() {
            assert_eq!(
                buttons_procedure(std::ptr::null_mut(), wm::WM_COMMAND, 1000, 0),
                0
            );
        }

        #[test]
        fn command_before_init_is_ignored() {
            assert_eq!(
                procedure(std::ptr::null_mut(), wm::WM_COMMAND, wm::IDOK as WPARAM, 0,),
                0
            );
        }
    }
}

static VTABLE: Methods<59> = with_spare([
    missing::<0> as *const (),
    add_ref as *const (),
    add_ref as *const (),
    message_dialog_async as *const (),  // 0x18 message dialog
    message_dialog_result as *const (), // 0x20
    send_invite_async as *const (),     // 0x28 send invite
    closed_result as *const (),         // 0x30
    profile_card_async as *const (),    // 0x38
    profile_card_result as *const (),   // 0x40
    achievements_async as *const (),    // 0x48 achievements
    closed_result as *const (),         // 0x50
    player_picker_async as *const (),   // 0x58 player picker
    player_picker_count as *const (),   // 0x60
    player_picker_result as *const (),  // 0x68
    error_dialog_async as *const (),    // 0x70 error dialog
    error_dialog_result as *const (),   // 0x78
    notification_position as *const (), // 0x80 notification position
    text_entry_async as *const (),      // 0x88
    text_entry_size as *const (),       // 0x90
    text_entry_result as *const (),     // 0x98
    missing::<20> as *const (),         // 0xa0
    missing::<21> as *const (),         // 0xa8
    missing::<22> as *const (),         // 0xb0
    missing::<23> as *const (),         // 0xb8
    missing::<24> as *const (),         // 0xc0 XGameUiShowWebAuthenticationAsync
    missing::<25> as *const (),         // 0xc8 XGameUiShowWebAuthenticationResultSize
    missing::<26> as *const (),         // 0xd0 XGameUiShowWebAuthenticationResult
    missing::<27> as *const (),         // 0xd8 XGameUiShowWebAuthenticationWithOptionsAsync
    missing::<28> as *const (),         // 0xe0 XGameUiShowManageSpaceAsync
    missing::<29> as *const (),         // 0xe8 XGameUiShowManageSpaceResult
    activity_invite_async as *const (), // 0xf0 XGameUiShowMultiplayerActivityGameInviteAsync
    closed_result as *const (),         // 0xf8 XGameUiShowMultiplayerActivityGameInviteResult
    missing::<32> as *const (),         // 0x100
    missing::<33> as *const (),         // 0x108
    missing::<34> as *const (),         // 0x110 XGameUiTextEntryOpen
    missing::<35> as *const (),         // 0x118 XGameUiTextEntryClose
    missing::<36> as *const (),         // 0x120 XGameUiTextEntryGetState
    missing::<37> as *const (),         // 0x128 XGameUiTextEntryGetExtents
    missing::<38> as *const (),         // 0x130 XGameUiTextEntryUpdatePositionHint
    missing::<39> as *const (),         // 0x138 XGameUiTextEntryUpdateVisibility
    state_share_async as *const (),     // 0x140 XGameUiShowStateShareAsync
    closed_result as *const (),         // 0x148 XGameUiShowStateShareResult
    set_ui_callbacks as *const (),      // 0x150 XGameUiSetUiCallbacks
    missing::<43> as *const (),         // 0x158 XGameUiSetMessageDialogUiResponse
    missing::<44> as *const (),         // 0x160 XGameUiSetPlayerPickerUiResponse
    missing::<45> as *const (),         // 0x168 XGameUiSetTextEntryUiResponse
    missing::<46> as *const (),         // 0x170 XGameUiSetPlayerProfileCardUiResponse
    missing::<47> as *const (),         // 0x178 XGameUiSetSendGameInviteUiResponse
    missing::<48> as *const (),         // 0x180 XGameUiSetAchievementsUiResponse
    missing::<49> as *const (),         // 0x188 XGameUiSetMultiplayerActivityGameInviteUiResponse
    missing::<50> as *const (),         // 0x190 XGameUiSetErrorDialogUiResponse
]);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::xgameruntime::method;

    #[test]
    fn the_game_ui_table_has_room_after_its_last_method() {
        crate::modules::xgameruntime::assert_room(&super::VTABLE, 51);
    }

    fn block() -> AsyncBlock {
        AsyncBlock {
            queue: std::ptr::null(),
            context: std::ptr::null_mut(),
            callback: None,
            internal: [0; 4],
        }
    }

    /// The other system pages: the message dialog ends with the button
    /// chosen (tests choose the default), the error dialog when closed,
    /// achievements at once, pages for other players as dismissed, the
    /// player picker with nobody when nobody is required.
    #[test]
    fn system_pages_end_as_offline() {
        let this: This = &OBJECT;
        let null = std::ptr::null::<c_char>();
        type Message = extern "system" fn(
            This,
            *mut AsyncBlock,
            *const c_char,
            *const c_char,
            *const c_char,
            *const c_char,
            *const c_char,
            u32,
            u32,
        ) -> HRESULT;
        type Button = extern "system" fn(This, *mut AsyncBlock, *mut u32) -> HRESULT;
        type Done = extern "system" fn(This, *mut AsyncBlock) -> HRESULT;
        let message = method::<Message>(&OBJECT, 0x18);
        let mut b = block();
        let (yes, no) = (c"Yes".as_ptr(), c"No".as_ptr());
        assert_eq!(
            message(
                this,
                &mut b,
                c"T".as_ptr(),
                c"C".as_ptr(),
                yes,
                no,
                null,
                1,
                1
            ),
            S_OK
        );
        assert_eq!(xasync::XAsyncGetStatus(&mut b, true), S_OK);
        let mut chosen = 9;
        assert_eq!(
            method::<Button>(&OBJECT, 0x20)(this, &mut b, &mut chosen),
            S_OK
        );
        assert_eq!(chosen, 1);
        let mut b = block();
        assert_eq!(
            message(this, &mut b, null, null, null, null, null, 0, 0),
            xasync::E_INVALIDARG
        );

        type Error = extern "system" fn(This, *mut AsyncBlock, HRESULT, *const c_char) -> HRESULT;
        let mut b = block();
        let failed = 0x8000_4005_u32 as i32;
        assert_eq!(
            method::<Error>(&OBJECT, 0x70)(this, &mut b, failed, null),
            S_OK
        );
        assert_eq!(xasync::XAsyncGetStatus(&mut b, true), S_OK);
        assert_eq!(method::<Done>(&OBJECT, 0x78)(this, &mut b), S_OK);

        type Achievements =
            extern "system" fn(This, *mut AsyncBlock, *const c_void, u32) -> HRESULT;
        let mut b = block();
        assert_eq!(
            method::<Achievements>(&OBJECT, 0x48)(this, &mut b, null.cast(), 7),
            S_OK
        );
        assert_eq!(xasync::XAsyncGetStatus(&mut b, true), S_OK);
        assert_eq!(method::<Done>(&OBJECT, 0x50)(this, &mut b), S_OK);

        type Invite = extern "system" fn(This, *mut AsyncBlock, *const c_void) -> HRESULT;
        let mut b = block();
        assert_eq!(
            method::<Invite>(&OBJECT, 0xf0)(this, &mut b, null.cast()),
            S_OK
        );
        assert_eq!(xasync::XAsyncGetStatus(&mut b, true), E_ABORT);
        assert_eq!(method::<Done>(&OBJECT, 0xf8)(this, &mut b), E_ABORT);

        type Picker = extern "system" fn(
            This,
            *mut AsyncBlock,
            *const c_void,
            *const c_char,
            u32,
            *const u64,
            u32,
            *const u64,
            u32,
            u32,
        ) -> HRESULT;
        type Count = extern "system" fn(This, *mut AsyncBlock, *mut u32) -> HRESULT;
        let picker = method::<Picker>(&OBJECT, 0x58);
        let none = std::ptr::null::<u64>();
        let mut b = block();
        assert_eq!(
            picker(this, &mut b, none.cast(), null, 0, none, 0, none, 0, 4),
            S_OK
        );
        assert_eq!(xasync::XAsyncGetStatus(&mut b, true), S_OK);
        let mut count = 9;
        assert_eq!(
            method::<Count>(&OBJECT, 0x60)(this, &mut b, &mut count),
            S_OK
        );
        assert_eq!(count, 0);
        let mut b = block();
        assert_eq!(
            picker(this, &mut b, none.cast(), null, 0, none, 0, none, 1, 4),
            S_OK
        );
        assert_eq!(xasync::XAsyncGetStatus(&mut b, true), E_ABORT);

        type Hint = extern "system" fn(This, u32) -> HRESULT;
        assert_eq!(method::<Hint>(&OBJECT, 0x80)(this, 2), S_OK);
    }

    #[test]
    fn dialogs_end_with_what_was_typed() {
        let this: This = &OBJECT;
        let mut b = block();
        type Card = extern "system" fn(This, *mut AsyncBlock, *const c_void, u64) -> HRESULT;
        type Done = extern "system" fn(This, *mut AsyncBlock) -> HRESULT;
        assert_eq!(
            method::<Card>(&OBJECT, 0x38)(this, &mut b, std::ptr::null(), 1),
            S_OK
        );
        assert_eq!(xasync::XAsyncGetStatus(&mut b, true), S_OK);
        assert_eq!(method::<Done>(&OBJECT, 0x40)(this, &mut b), S_OK);

        type Entry = extern "system" fn(
            This,
            *mut AsyncBlock,
            *const c_char,
            *const c_char,
            *const c_char,
            u32,
            u32,
        ) -> HRESULT;
        type Size = extern "system" fn(This, *mut AsyncBlock, *mut u32) -> HRESULT;
        type Result_ =
            extern "system" fn(This, *mut AsyncBlock, u32, *mut c_char, *mut u32) -> HRESULT;
        let null = std::ptr::null();
        let entry = method::<Entry>(&OBJECT, 0x88);
        // Dismissed: cancelled.
        let mut b = block();
        assert_eq!(
            entry(this, &mut b, c"Name".as_ptr(), null, null, 0, 16),
            S_OK
        );
        assert_eq!(xasync::XAsyncGetStatus(&mut b, true), E_ABORT);
        let mut size = 0;
        assert_eq!(
            method::<Size>(&OBJECT, 0x90)(this, &mut b, &mut size),
            E_ABORT
        );
        // Typed: the text, cut to the limit, with its NUL.
        let mut b = block();
        let default = c"abc".as_ptr();
        assert_eq!(
            entry(this, &mut b, c"Type".as_ptr(), null, default, 0, 6),
            S_OK
        );
        assert_eq!(xasync::XAsyncGetStatus(&mut b, true), S_OK);
        assert_eq!(method::<Size>(&OBJECT, 0x90)(this, &mut b, &mut size), S_OK);
        assert_eq!(size, 7);
        let mut out = [0 as c_char; 7];
        let mut used = 0;
        let result = method::<Result_>(&OBJECT, 0x98);
        assert_eq!(result(this, &mut b, 7, out.as_mut_ptr(), &mut used), S_OK);
        assert_eq!((text(out.as_ptr()).as_deref(), used), (Some("abctyp"), 7));
        assert_eq!(limit("\u{e9}t\u{e9}s", 3), "\u{e9}t\u{e9}");
    }

    /// 0 and limits over 1024 mean 1024; a password ignores the title's.
    #[test]
    fn text_entry_limits_follow_the_console() {
        assert_eq!(max_length_for(0, 0), 1024);
        assert_eq!(max_length_for(0, 5000), 1024);
        assert_eq!(max_length_for(0, 16), 16);
        assert_eq!(max_length_for(PASSWORD, 8), 1024);

        type Entry = extern "system" fn(
            This,
            *mut AsyncBlock,
            *const c_char,
            *const c_char,
            *const c_char,
            u32,
            u32,
        ) -> HRESULT;
        type Size = extern "system" fn(This, *mut AsyncBlock, *mut u32) -> HRESULT;
        type Result_ =
            extern "system" fn(This, *mut AsyncBlock, u32, *mut c_char, *mut u32) -> HRESULT;
        let this: This = &OBJECT;
        let entry = method::<Entry>(&OBJECT, 0x88);
        let null = std::ptr::null();
        let long = std::ffi::CString::new("a".repeat(2000)).unwrap();
        for (scope, max, default, expect) in [
            (0, 0, long.as_ptr(), 1025),
            // The stub marks what a password dialog hid with "*".
            (PASSWORD, 8, c"abc".as_ptr(), 10),
        ] {
            let mut b = block();
            let title = c"Type".as_ptr();
            assert_eq!(entry(this, &mut b, title, null, default, scope, max), S_OK);
            assert_eq!(xasync::XAsyncGetStatus(&mut b, true), S_OK);
            let mut size = 0;
            assert_eq!(method::<Size>(&OBJECT, 0x90)(this, &mut b, &mut size), S_OK);
            assert_eq!(size, expect, "scope {scope}, max {max}");
            let mut out = vec![0 as c_char; size as usize];
            let result = method::<Result_>(&OBJECT, 0x98);
            let used = std::ptr::null_mut();
            assert_eq!(result(this, &mut b, size, out.as_mut_ptr(), used), S_OK);
        }
    }

    /// The console's Password input scope (31) hides what is typed (GDK:
    /// "the textbox hides characters as the user types"); any other scope
    /// leaves it visible.
    #[test]
    fn a_password_entry_asks_for_a_text_box_that_hides_what_is_typed() {
        let this: This = &OBJECT;
        type Entry = extern "system" fn(
            This,
            *mut AsyncBlock,
            *const c_char,
            *const c_char,
            *const c_char,
            u32,
            u32,
        ) -> HRESULT;
        type Size = extern "system" fn(This, *mut AsyncBlock, *mut u32) -> HRESULT;
        type Result_ =
            extern "system" fn(This, *mut AsyncBlock, u32, *mut c_char, *mut u32) -> HRESULT;
        let null = std::ptr::null();
        let entry = method::<Entry>(&OBJECT, 0x88);
        let size_of = method::<Size>(&OBJECT, 0x90);
        let result = method::<Result_>(&OBJECT, 0x98);
        let default = c"abc".as_ptr();
        // Password scope: the dialog was asked to hide the text ("*").
        let mut b = block();
        assert_eq!(
            entry(this, &mut b, c"Type".as_ptr(), null, default, 31, 16),
            S_OK
        );
        assert_eq!(xasync::XAsyncGetStatus(&mut b, true), S_OK);
        let mut size = 0;
        assert_eq!(size_of(this, &mut b, &mut size), S_OK);
        assert_eq!(size, 10);
        let mut out = [0 as c_char; 10];
        let mut used = 0;
        assert_eq!(result(this, &mut b, 10, out.as_mut_ptr(), &mut used), S_OK);
        assert_eq!(
            (text(out.as_ptr()).as_deref(), used),
            (Some("abctyped*"), 10)
        );
        // The default scope shows it, as before.
        let mut b = block();
        assert_eq!(
            entry(this, &mut b, c"Type".as_ptr(), null, default, 0, 16),
            S_OK
        );
        assert_eq!(xasync::XAsyncGetStatus(&mut b, true), S_OK);
        assert_eq!(size_of(this, &mut b, &mut size), S_OK);
        assert_eq!(size, 9);
        let mut out = [0 as c_char; 9];
        assert_eq!(result(this, &mut b, 9, out.as_mut_ptr(), &mut used), S_OK);
        assert_eq!((text(out.as_ptr()).as_deref(), used), (Some("abctyped"), 9));
    }
}
