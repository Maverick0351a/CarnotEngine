//! XNetworking as an offline console answers it: the network stack is up
//! (titles wait for that before anything else) but reaches nothing, the
//! connectivity hint never changes, and the title's security allow list,
//! which comes from the service, cannot be fetched.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{c_char, c_void};

use super::xasync::{self, AsyncBlock};
use super::xgameruntime::{
    Guid, HRESULT, Interface, Methods, Object, add_ref, missing, put, text, token, with_spare,
};

pub const PROVIDER: Guid = Guid::new(
    0x37e5_6907,
    0x2f10,
    0x41e8,
    [0xb7, 0x2f, 0x36, 0xed, 0xb1, 0x85, 0x33, 0x1a],
);

/// As the title (2026) asks for it; the slots it calls (0x18-0x88)
/// take the same arguments as under the provider's own id (older titles).
pub const IID_2026: Guid = Guid::new(
    0xbf23_46b2,
    0x39af,
    0x4658,
    [0xb5, 0xea, 0x44, 0x71, 0x3c, 0x7e, 0x83, 0xb3],
);

pub static OBJECT: Object = Object::new("networking", &VTABLE);
pub const INTERFACES: &[Interface] =
    &[(PROVIDER, PROVIDER, &OBJECT), (PROVIDER, IID_2026, &OBJECT)];

/// `HRESULT_FROM_WIN32(ERROR_NETWORK_UNREACHABLE)`: what needs the service.
pub const UNREACHABLE: HRESULT = 0x8007_04CF_u32 as i32;

/// The documented default for the preferred local UDP multiplayer port.
const UDP_PORT: u16 = 3074;

/// The connectivity hint: level, cost, interface type, then four flags.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectivityHint {
    pub level: u32,
    pub cost: u32,
    pub interface_type: u32,
    pub initialized: bool,
    pub approaching_data_limit: bool,
    pub over_data_limit: bool,
    pub roaming: bool,
}

/// Initialized, no connectivity (level 1), cost unknown (0).
const OFFLINE: ConnectivityHint = ConnectivityHint {
    level: 1,
    cost: 0,
    interface_type: 0,
    initialized: true,
    approaching_data_limit: false,
    over_data_limit: false,
    roaming: false,
};

type This = *const Object;

extern "system" fn udp_port(_: This, out: *mut u16) -> HRESULT {
    put(out, UDP_PORT)
}

/// Tells our port queries apart from other calls on the same block.
static PORT: u8 = 0;

extern "system" fn udp_port_async(_: This, block: *mut AsyncBlock) -> HRESULT {
    xasync::finished_with(block, (&raw const PORT).cast(), Ok(xasync::bytes(UDP_PORT)))
}
extern "system" fn udp_port_result(_: This, block: *mut AsyncBlock, out: *mut u16) -> HRESULT {
    xasync::result(block, (&raw const PORT).cast(), out)
}

static SECURITY: u8 = 0;

fn wide(text: *const u16) -> Option<String> {
    // SAFETY: the title passes a NUL-terminated UTF-16 string or null.
    (!text.is_null()).then(|| unsafe {
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    })
}

/// The allow list comes from the service: unreachable offline.
extern "system" fn security_info_async(
    _: This,
    url: *const c_char,
    block: *mut AsyncBlock,
) -> HRESULT {
    tracing::debug!(
        url = text(url).unwrap_or_default(),
        "security information: offline"
    );
    xasync::finished(block, (&raw const SECURITY).cast(), UNREACHABLE)
}
extern "system" fn security_info_utf16_async(
    _: This,
    url: *const u16,
    block: *mut AsyncBlock,
) -> HRESULT {
    tracing::debug!(
        url = wide(url).unwrap_or_default(),
        "security information (utf16): offline"
    );
    xasync::finished(block, (&raw const SECURITY).cast(), UNREACHABLE)
}
extern "system" fn security_info_size(_: This, block: *mut AsyncBlock, out: *mut usize) -> HRESULT {
    xasync::XAsyncGetResultSize(block, out)
}
extern "system" fn security_info_result(
    _: This,
    block: *mut AsyncBlock,
    size: usize,
    used: *mut usize,
    buffer: *mut u8,
    _info: *mut *const c_void,
) -> HRESULT {
    xasync::XAsyncGetResult(
        block,
        (&raw const SECURITY).cast(),
        size,
        buffer.cast(),
        used,
    )
}

/// No security information can exist offline, so no certificate passes.
extern "system" fn verify_certificate(
    _: This,
    _request: *mut c_void,
    _info: *const c_void,
) -> HRESULT {
    UNREACHABLE
}

extern "system" fn connectivity_hint(_: This, out: *mut ConnectivityHint) -> HRESULT {
    put(out, OFFLINE)
}

/// The hint and preferred port never change offline, so callbacks never run.
extern "system" fn register(
    _: This,
    _queue: *const c_void,
    _context: *mut c_void,
    _callback: *const c_void,
    out: *mut u64,
) -> HRESULT {
    put(out, token())
}
extern "system" fn unregister(_: This, _token: u64, _wait: bool) -> bool {
    true
}

/// `XNetworkingConfigurationSetting`: the largest TCP receive queues of
/// the title, the system and the tools. What the title sets is kept and
/// read back; 0 until it sets one (the console's defaults are not known).
static SETTINGS: [std::sync::atomic::AtomicU64; 3] = [const { std::sync::atomic::AtomicU64::new(0) }; 3];

extern "system" fn query_setting(_: This, setting: u32, out: *mut u64) -> HRESULT {
    match SETTINGS.get(setting as usize) {
        Some(value) => put(out, value.load(std::sync::atomic::Ordering::Relaxed)),
        None => xasync::E_INVALIDARG,
    }
}

extern "system" fn set_setting(_: This, setting: u32, value: u64) -> HRESULT {
    match SETTINGS.get(setting as usize) {
        Some(kept) => {
            kept.store(value, std::sync::atomic::Ordering::Relaxed);
            super::xgameruntime::S_OK
        }
        None => xasync::E_INVALIDARG,
    }
}

/// `XNetworkingTcpQueuedReceivedBufferUsageStatistics` (the statistics
/// buffer's one member).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpQueueStatistics {
    pub queued: u64,
    pub peak: u64,
    pub total: u64,
    pub dropped_over_max: u64,
    pub dropped_on_failure: u64,
}

/// Nothing arrives offline: every count is zero, for the title, the system
/// and the tools alike.
extern "system" fn query_statistics(_: This, kind: u32, out: *mut TcpQueueStatistics) -> HRESULT {
    if kind > 2 {
        return xasync::E_INVALIDARG;
    }
    put(out, TcpQueueStatistics::default())
}

static VTABLE: Methods<29> = with_spare([
    missing::<0> as *const (),
    add_ref as *const (),
    add_ref as *const (),
    udp_port as *const (),                  // 0x18
    udp_port_async as *const (),            // 0x20
    udp_port_result as *const (),           // 0x28
    register as *const (),                  // 0x30 port changed (never)
    unregister as *const (),                // 0x38
    security_info_async as *const (),       // 0x40
    security_info_size as *const (),        // 0x48
    security_info_result as *const (),      // 0x50
    security_info_utf16_async as *const (), // 0x58
    security_info_size as *const (),        // 0x60
    security_info_result as *const (),      // 0x68
    verify_certificate as *const (),        // 0x70
    connectivity_hint as *const (),         // 0x78
    register as *const (),                  // 0x80 hint changed (never)
    unregister as *const (),                // 0x88
    query_setting as *const (),             // 0x90 XNetworkingQueryConfigurationSetting
    set_setting as *const (),               // 0x98 XNetworkingSetConfigurationSetting
    query_statistics as *const (),          // 0xa0 XNetworkingQueryStatistics
]);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::xgameruntime::{S_OK, method};

    #[test]
    fn the_networking_table_has_room_after_its_last_method() {
        crate::modules::xgameruntime::assert_room(&super::VTABLE, 21);
    }

    fn block() -> AsyncBlock {
        AsyncBlock {
            queue: std::ptr::null(),
            context: std::ptr::null_mut(),
            callback: None,
            internal: [0; 4],
        }
    }

    #[test]
    fn settings_are_kept_and_statistics_are_zero() {
        let this: This = &OBJECT;
        type Query = extern "system" fn(This, u32, *mut u64) -> HRESULT;
        type Set = extern "system" fn(This, u32, u64) -> HRESULT;
        type Stats = extern "system" fn(This, u32, *mut TcpQueueStatistics) -> HRESULT;
        let (query, set) = (method::<Query>(&OBJECT, 0x90), method::<Set>(&OBJECT, 0x98));
        assert_eq!(set(this, 2, 1 << 20), S_OK);
        let mut value = 0;
        assert_eq!(query(this, 2, &mut value), S_OK);
        assert_eq!(value, 1 << 20);
        assert_eq!(query(this, 3, &mut value), xasync::E_INVALIDARG);
        assert_eq!(set(this, 3, 1), xasync::E_INVALIDARG);
        let mut stats = TcpQueueStatistics { queued: 9, ..Default::default() };
        assert_eq!(method::<Stats>(&OBJECT, 0xa0)(this, 0, &mut stats), S_OK);
        assert_eq!(stats, TcpQueueStatistics::default());
        assert_eq!(method::<Stats>(&OBJECT, 0xa0)(this, 3, &mut stats), xasync::E_INVALIDARG);
        assert_eq!(size_of::<TcpQueueStatistics>(), 40);
    }

    #[test]
    fn offline_but_initialized() {
        let this: This = &OBJECT;
        type Hint = extern "system" fn(This, *mut ConnectivityHint) -> HRESULT;
        let mut hint = OFFLINE;
        hint.initialized = false;
        assert_eq!(method::<Hint>(&OBJECT, 0x78)(this, &mut hint), S_OK);
        assert!(hint.initialized && hint.level == 1);
        assert_eq!(size_of::<ConnectivityHint>(), 16);

        type Begin = extern "system" fn(This, *mut AsyncBlock) -> HRESULT;
        type Port = extern "system" fn(This, *mut AsyncBlock, *mut u16) -> HRESULT;
        let mut b = block();
        assert_eq!(method::<Begin>(&OBJECT, 0x20)(this, &mut b), S_OK);
        assert_eq!(xasync::XAsyncGetStatus(&mut b, true), S_OK);
        let mut port = 0;
        assert_eq!(method::<Port>(&OBJECT, 0x28)(this, &mut b, &mut port), S_OK);
        assert_eq!(port, 3074);

        type Register = extern "system" fn(
            This,
            *const c_void,
            *mut c_void,
            *const c_void,
            *mut u64,
        ) -> HRESULT;
        type Unregister = extern "system" fn(This, u64, bool) -> bool;
        let mut token = 0;
        assert_eq!(
            method::<Register>(&OBJECT, 0x30)(
                this,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                &mut token,
            ),
            S_OK
        );
        assert_ne!(token, 0);
        assert!(method::<Unregister>(&OBJECT, 0x38)(this, token, false));

        type Url = extern "system" fn(This, *const c_char, *mut AsyncBlock) -> HRESULT;
        type Size = extern "system" fn(This, *mut AsyncBlock, *mut usize) -> HRESULT;
        let mut b = block();
        let url = c"https://example.invalid/";
        assert_eq!(
            method::<Url>(&OBJECT, 0x40)(this, url.as_ptr(), &mut b),
            S_OK
        );
        assert_eq!(xasync::XAsyncGetStatus(&mut b, true), UNREACHABLE);
        let mut size = 0;
        assert_eq!(
            method::<Size>(&OBJECT, 0x48)(this, &mut b, &mut size),
            UNREACHABLE
        );

        type UrlUtf16 = extern "system" fn(This, *const u16, *mut AsyncBlock) -> HRESULT;
        let mut b = block();
        let url_utf16: Vec<u16> = "https://example.invalid/\0".encode_utf16().collect();
        assert_eq!(
            method::<UrlUtf16>(&OBJECT, 0x58)(this, url_utf16.as_ptr(), &mut b),
            S_OK
        );
        assert_eq!(xasync::XAsyncGetStatus(&mut b, true), UNREACHABLE);
        let mut size = 0;
        assert_eq!(
            method::<Size>(&OBJECT, 0x60)(this, &mut b, &mut size),
            UNREACHABLE
        );

        token = 0;
        assert_eq!(
            method::<Register>(&OBJECT, 0x80)(
                this,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                &mut token,
            ),
            S_OK
        );
        assert_ne!(token, 0);
        assert!(method::<Unregister>(&OBJECT, 0x88)(this, token, false));
    }
}

/// Sizes and offsets as the GDK 2610 headers lay them out (a C++ probe
/// compiled against them).
#[cfg(test)]
mod abi {
    use super::*;

    #[test]
    fn layouts_match_the_gdk() {
        assert_layout!(ConnectivityHint, 16, {
            level: 0, cost: 4, interface_type: 8, initialized: 12,
            approaching_data_limit: 13, over_data_limit: 14, roaming: 15,
        });
    }
}
