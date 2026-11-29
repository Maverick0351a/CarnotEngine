//! Fences: a 64-bit value and the events waiting for it. Nothing runs on a
//! GPU yet, so only signals (the title's, later our queues') move one.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::object::{self, E_NOTIMPL, FENCE, HRESULT, Iid, Object, S_OK, Table, This, guid};
use crate::resource::PAGEABLE_IIDS;

pub(crate) const FENCE_IIDS: [Iid; 5] = [
    guid(
        0x0a753dcf,
        0xc4d8,
        0x4b91,
        [0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76],
    ),
    // ID3D12Fence1.
    guid(
        0x433685fe,
        0xe22b,
        0x4ca0,
        [0xa8, 0xdb, 0xb5, 0xb4, 0xf4, 0xdd, 0x0e, 0x4a],
    ),
    PAGEABLE_IIDS[0],
    PAGEABLE_IIDS[1],
    PAGEABLE_IIDS[2],
];

#[repr(C)]
struct Fence {
    object: Object,
    /// Titles also read it straight from memory, at the fence's GPU
    /// address.
    value: AtomicU64,
    flags: u32,
    /// Events to set once the value reaches theirs (handles as integers).
    waiters: Mutex<Vec<(u64, usize)>>,
}

/// Live fences by the address of their value, which titles also write
/// through a list's bottom-of-pipe writes ([`written`]).
static LIVE: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());

impl Drop for Fence {
    fn drop(&mut self) {
        LIVE.lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&((&raw const self.value) as usize));
    }
}

fn fence<'a>(this: This) -> &'a Fence {
    // SAFETY: called from fence methods only.
    unsafe { &*this.cast::<Fence>() }
}

pub(crate) extern "system" fn create(
    _: This,
    initial: u64,
    flags: u32,
    iid: *const Iid,
    out: *mut This,
) -> HRESULT {
    tracing::debug!(initial, flags, "fence");
    let fence = Box::new(Fence {
        object: Object::new(&FUNCTIONS),
        value: AtomicU64::new(initial),
        flags,
        waiters: Mutex::new(Vec::new()),
    });
    LIVE.lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert((&raw const fence.value) as usize, &raw const *fence as usize);
    object::hand_out(FENCE, fence, iid, &FENCE_IIDS, out)
}

fn set_event(event: usize) {
    #[cfg(windows)]
    // SAFETY: the title passed an event handle.
    unsafe {
        windows_sys::Win32::System::Threading::SetEvent(event as *mut c_void)
    };
    #[cfg(not(windows))]
    let _ = event;
}

extern "system" fn query(this: This, iid: *const Iid, out: *mut This) -> HRESULT {
    object::answer(
        FENCE,
        iid,
        object::is(iid, &FENCE_IIDS).then_some(this),
        out,
    )
}
extern "system" fn release(this: This) -> u32 {
    object::release_boxed::<Fence>(this)
}

/// A queued wait or signal can outlive the title's last reference to its
/// fence: this keeps the fence until the command has run or its queue has
/// thrown it away. (The queues held fence addresses, and a fence the title
/// released was read after it was freed.)
#[cfg(windows)]
pub(crate) struct FenceRef(usize);

#[cfg(windows)]
impl FenceRef {
    /// A reference to `this`, which the caller holds one to.
    pub(crate) fn retain(this: This) -> Self {
        object::add_ref(this);
        Self(this as usize)
    }

    pub(crate) fn as_this(&self) -> This {
        self.0 as This
    }

    /// Holds no fence: a place taker for a job being rebuilt, never asked.
    pub(crate) const fn none() -> Self {
        Self(0)
    }
}

/// Another reference to the same fence.
#[cfg(windows)]
impl Clone for FenceRef {
    fn clone(&self) -> Self {
        if self.0 == 0 { Self(0) } else { Self::retain(self.as_this()) }
    }
}

#[cfg(windows)]
impl Drop for FenceRef {
    fn drop(&mut self) {
        if self.0 != 0 {
            release(self.as_this());
        }
    }
}
pub(crate) extern "system" fn completed(this: This) -> u64 {
    fence(this).value.load(Ordering::Acquire)
}
/// The title's `GetCompletedValue`.
extern "system" fn completed_called(this: This) -> u64 {
    let value = completed(this);
    #[cfg(all(windows, feature = "diagnostics"))]
    crate::timeline::polled(this as usize, value);
    value
}
extern "system" fn set_event_on_completion(this: This, value: u64, event: *mut c_void) -> HRESULT {
    let fence = fence(this);
    let mut waiters = fence.waiters.lock().unwrap_or_else(|e| e.into_inner());
    if fence.value.load(Ordering::Acquire) >= value {
        if !event.is_null() {
            set_event(event as usize);
        }
        return S_OK;
    }
    #[cfg(all(windows, feature = "diagnostics"))]
    crate::timeline::told("an event asked for", this as usize, value);
    if event.is_null() {
        drop(waiters);
        return block_until(this, value);
    }
    waiters.push((value, event as usize));
    S_OK
}

/// What a blocking wait failed with before it blocked, and still fails with
/// when `VICTORY_FENCE_WAIT_MS` limits it and the limit passes.
const WAIT_FAILED: HRESULT = E_NOTIMPL;

/// `SetEventOnCompletion` without an event: the caller's thread blocks until
/// the fence reaches `value`, as D3D12 has it (no timeout).
///
/// What can move the fence meanwhile: another thread's signal, a queue's
/// held work once its own waits are met ([`crate::queue::release_held`]),
/// and, with submissions sent to the card and not waited for
/// (`crate::host::late`), their settling. If none of that gets it there
/// within [`FORCE_AFTER`], what queues still hold is run the way a present
/// runs it ([`crate::queue::force_held`]), and the wait goes on.
///
/// `VICTORY_FENCE_WAIT_MS=n` gives up after `n` ms with [`WAIT_FAILED`]
/// (for finding a wait nothing meets; unset, it waits as long as it takes).
#[cfg(windows)]
fn block_until(this: This, value: u64) -> HRESULT {
    use std::time::{Duration, Instant};
    const FORCE_AFTER: Duration = Duration::from_millis(250);
    static LIMIT: std::sync::OnceLock<Option<Duration>> = std::sync::OnceLock::new();
    let limit = *LIMIT.get_or_init(|| {
        std::env::var("VICTORY_FENCE_WAIT_MS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .map(Duration::from_millis)
    });
    let fence = fence(this);
    let reached = || fence.value.load(Ordering::Acquire) >= value;
    let settle = || {
        if crate::host::late() {
            crate::host::settle_for_fence();
        }
    };
    // What the title gave its queues before goes to the card first.
    crate::queue::before_sync();
    settle();
    crate::queue::release_held(false);
    let start = Instant::now();
    let mut forced = false;
    let mut told = Duration::ZERO;
    loop {
        let current = fence.value.load(Ordering::Acquire);
        if current >= value {
            return S_OK;
        }
        let waited = start.elapsed();
        if let Some(limit) = limit
            && waited >= limit
        {
            tracing::warn!(value, current, ?waited, "blocking fence wait gave up (VICTORY_FENCE_WAIT_MS)");
            return WAIT_FAILED;
        }
        if !forced && waited >= FORCE_AFTER {
            forced = true;
            tracing::warn!(
                value,
                current,
                "blocking fence wait not met: what queues hold runs now, as at a present"
            );
            crate::queue::force_held();
            settle();
            continue;
        }
        if waited >= told + Duration::from_secs(5) {
            told = waited;
            tracing::warn!(value, current, ?waited, "a blocking fence wait is still waiting");
        }
        // SAFETY: waits on the fence's value until a signal wakes it
        // (`WakeByAddressAll` in `set`) or 10 ms pass.
        unsafe {
            windows_sys::Win32::System::Threading::WaitOnAddress(
                (&raw const fence.value).cast(),
                (&raw const current).cast(),
                size_of::<u64>(),
                10,
            );
        }
        if !reached() {
            settle();
            crate::queue::release_held(false);
        }
    }
}

/// Without a host nothing but another thread's signal moves a fence; the
/// wait is refused rather than blocking for good.
#[cfg(not(windows))]
fn block_until(_: This, value: u64) -> HRESULT {
    tracing::warn!(value, "blocking fence wait without a host");
    WAIT_FAILED
}
/// Moves the fence to `value` and sets the events that waited for it.
pub(crate) fn set(this: This, value: u64) {
    let fence = fence(this);
    #[cfg(all(windows, feature = "diagnostics"))]
    crate::timeline::told("a fence set", this as usize, value);
    let mut waiters = fence.waiters.lock().unwrap_or_else(|e| e.into_inner());
    fence.value.store(value, Ordering::Release);
    waiters.retain(|&(wanted, event)| {
        let reached = wanted <= value;
        if reached {
            set_event(event);
        }
        !reached
    });
    drop(waiters);
    #[cfg(windows)]
    // SAFETY: wake any guest thread polling/blocking via WaitOnAddress on the fence's GPU VA.
    unsafe {
        windows_sys::Win32::System::Threading::WakeByAddressAll((&raw const fence.value).cast());
    }
}
/// A list's bottom-of-pipe write of `bytes` at `at` has landed
/// (`crate::queue::Written::write`). If it went into a fence's value (the
/// console hands out its address), the events waiting for what the fence
/// holds now are set, as a signal sets them.
pub(crate) fn written(at: usize, bytes: usize) {
    let live = LIVE.lock().unwrap_or_else(|e| e.into_inner());
    let Some((&start, &fence)) = live.range(..at + bytes).next_back() else {
        return;
    };
    if start + size_of::<u64>() <= at {
        return;
    }
    // SAFETY: a live fence: one being dropped is taken off the list first,
    // under the lock held here.
    let fence = unsafe { &*(fence as *const Fence) };
    let mut waiters = fence.waiters.lock().unwrap_or_else(|e| e.into_inner());
    let value = fence.value.load(Ordering::Acquire);
    waiters.retain(|&(wanted, event)| {
        let reached = wanted <= value;
        if reached {
            set_event(event);
        }
        !reached
    });
}
pub(crate) extern "system" fn signal(this: This, value: u64) -> HRESULT {
    let _called = crate::timeline::span("a fence set");
    set(this, value);
    // A queue may have waited for it: what it held runs now.
    #[cfg(windows)]
    crate::queue::release_held(false);
    S_OK
}

extern "system" fn creation_flags(this: This) -> u32 {
    fence(this).flags
}
/// Where the value lives (GPU addresses are CPU addresses).
extern "system" fn gpu_address(this: This) -> u64 {
    (&raw const fence(this).value) as u64
}

/// IUnknown 3, object 4, device child 1, fence 3, fence 1 (2, a console
/// one among them).
static FUNCTIONS: Table<24> = {
    let mut f = object::d3d12_object(object::missing_table::<FENCE, 24>());
    f[0] = query as *const ();
    f[2] = release as *const ();
    f[7] = object::parent_device as *const (); // 0x38
    f[8] = completed_called as *const (); // 0x40
    f[9] = set_event_on_completion as *const (); // 0x48
    f[10] = signal as *const (); // 0x50
    f[11] = creation_flags as *const (); // 0x58
    f[12] = gpu_address as *const (); // 0x60
    Table(f)
};
const _: () = assert!(object::slots(&FUNCTIONS) >= object::console_slots::FENCE);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::slot;

    #[cfg(windows)]
    #[test]
    fn signals_set_waiting_events() {
        use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
        use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

        let mut f = std::ptr::null();
        assert_eq!(create(std::ptr::null(), 1, 0, &FENCE_IIDS[0], &mut f), S_OK);
        assert_eq!(slot::<extern "system" fn(This) -> u64>(f, 0x40)(f), 1);
        // SAFETY: plain auto-reset event.
        let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        assert!(!event.is_null());
        let wait = slot::<extern "system" fn(This, u64, *mut c_void) -> HRESULT>(f, 0x48);
        let signal = slot::<extern "system" fn(This, u64) -> HRESULT>(f, 0x50);
        assert_eq!(wait(f, 5, event), S_OK);
        // SAFETY: a valid event.
        assert_ne!(unsafe { WaitForSingleObject(event, 0) }, WAIT_OBJECT_0);
        assert_eq!(signal(f, 5), S_OK);
        // SAFETY: as above.
        assert_eq!(unsafe { WaitForSingleObject(event, 0) }, WAIT_OBJECT_0);
        assert_eq!(wait(f, 5, event), S_OK, "already reached");
        // SAFETY: as above.
        assert_eq!(unsafe { WaitForSingleObject(event, 0) }, WAIT_OBJECT_0);
        // The title reads the value at the fence's address.
        let at = slot::<extern "system" fn(This) -> u64>(f, 0x60)(f);
        // SAFETY: the fence's value.
        assert_eq!(unsafe { *(at as *const u64) }, 5);
        // Without an event the wait blocks until another thread's signal.
        assert_eq!(wait(f, 5, std::ptr::null_mut()), S_OK, "already reached");
        let shared = f as usize;
        let signaller = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            signal(shared as This, 9)
        });
        let started = std::time::Instant::now();
        assert_eq!(wait(f, 9, std::ptr::null_mut()), S_OK);
        assert!(started.elapsed() >= std::time::Duration::from_millis(40));
        assert_eq!(signaller.join().unwrap(), S_OK);
        assert_eq!(slot::<extern "system" fn(This) -> u64>(f, 0x40)(f), 9);
        // SAFETY: ours.
        unsafe { CloseHandle(event) };
        assert_eq!(slot::<extern "system" fn(This) -> u32>(f, 0x10)(f), 0);
    }

    /// A null event blocks until the value is reached, however long that
    /// takes, by a signal from another thread or by a write at the fence's
    /// address; it neither fails nor gives up.
    #[test]
    fn a_null_event_blocks_until_the_value_is_reached() {
        type Wait = extern "system" fn(This, u64, *mut c_void) -> HRESULT;
        type Signal = extern "system" fn(This, u64) -> HRESULT;
        let mut f = std::ptr::null();
        assert_eq!(create(std::ptr::null(), 0, 0, &FENCE_IIDS[0], &mut f), S_OK);
        let wait = slot::<Wait>(f, 0x48);
        let address = f as usize;
        let late = std::time::Duration::from_millis(400);

        let signaller = std::thread::spawn(move || {
            std::thread::sleep(late);
            let f = address as This;
            slot::<Signal>(f, 0x50)(f, 3)
        });
        let start = std::time::Instant::now();
        assert_eq!(wait(f, 3, std::ptr::null_mut()), S_OK);
        assert!(start.elapsed() >= late, "returned before the signal");
        assert_eq!(completed(f), 3);
        assert_eq!(signaller.join().unwrap(), S_OK);

        // A list's bottom-of-pipe write at the fence's GPU address.
        let at = slot::<extern "system" fn(This) -> u64>(f, 0x60)(f) as usize;
        let writer = std::thread::spawn(move || {
            std::thread::sleep(late);
            crate::queue::Written::Value(7).write(at as *mut u8, 8);
        });
        let start = std::time::Instant::now();
        assert_eq!(wait(f, 7, std::ptr::null_mut()), S_OK);
        assert!(start.elapsed() >= late, "returned before the write");
        assert_eq!(completed(f), 7);
        writer.join().unwrap();
        assert_eq!(slot::<extern "system" fn(This) -> u32>(f, 0x10)(f), 0);
    }

    #[test]
    fn fence1_interface_is_created_and_queried() {
        const FENCE1_IID: Iid = guid(
            0x433685fe,
            0xe22b,
            0x4ca0,
            [0xa8, 0xdb, 0xb5, 0xb4, 0xf4, 0xdd, 0x0e, 0x4a],
        );
        type Query = extern "system" fn(This, *const Iid, *mut This) -> HRESULT;
        type Flags = extern "system" fn(This) -> u32;
        type Release = extern "system" fn(This) -> u32;

        // Direct creation as ID3D12Fence1, and GetCreationFlags at slot 0x58.
        let mut f1 = std::ptr::null();
        assert_eq!(create(std::ptr::null(), 3, 0x5, &FENCE1_IID, &mut f1), S_OK);
        assert!(!f1.is_null());
        assert_eq!(slot::<Flags>(f1, 0x58)(f1), 0x5);
        assert_eq!(slot::<Release>(f1, 0x10)(f1), 0);

        // QueryInterface from ID3D12Fence to ID3D12Fence1 returns the same object.
        let mut f = std::ptr::null();
        assert_eq!(
            create(std::ptr::null(), 0, 0x2, &FENCE_IIDS[0], &mut f),
            S_OK
        );
        let mut queried = std::ptr::null();
        assert_eq!(slot::<Query>(f, 0x00)(f, &FENCE1_IID, &mut queried), S_OK);
        assert_eq!(queried, f);
        assert_eq!(slot::<Flags>(queried, 0x58)(queried), 0x2);
        assert_eq!(slot::<Release>(queried, 0x10)(queried), 1);
        assert_eq!(slot::<Release>(f, 0x10)(f), 0);
    }

    /// A list's bottom-of-pipe write at the fence's GPU address sets the
    /// events waiting for the value it writes, as a signal does.
    #[cfg(windows)]
    #[test]
    fn a_write_at_the_fence_address_sets_waiting_events() {
        use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
        use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

        let mut f = std::ptr::null();
        assert_eq!(create(std::ptr::null(), 0, 0, &FENCE_IIDS[0], &mut f), S_OK);
        let wait = slot::<extern "system" fn(This, u64, *mut c_void) -> HRESULT>(f, 0x48);
        let at = slot::<extern "system" fn(This) -> u64>(f, 0x60)(f) as *mut u8;
        // SAFETY: plain auto-reset events.
        let events = [(); 2].map(|()| unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) });
        assert!(events.iter().all(|e| !e.is_null()));
        assert_eq!(wait(f, 5, events[0]), S_OK);
        assert_eq!(wait(f, 9, events[1]), S_OK);
        // SAFETY (below): valid events.
        let set = |e| unsafe { WaitForSingleObject(e, 0) } == WAIT_OBJECT_0;

        crate::queue::Written::Value(5).write(at, 8);
        assert_eq!(completed(f), 5);
        assert!(set(events[0]), "the event for 5 is set");
        assert!(!set(events[1]), "the event for 9 is not");
        // Four bytes, the low half of the value.
        crate::queue::Written::Value(9).write(at, 4);
        assert_eq!(completed(f), 9);
        assert!(set(events[1]), "the event for 9 is set");

        for e in events {
            // SAFETY: ours.
            unsafe { CloseHandle(e) };
        }
        assert_eq!(slot::<extern "system" fn(This) -> u32>(f, 0x10)(f), 0);
    }
}
