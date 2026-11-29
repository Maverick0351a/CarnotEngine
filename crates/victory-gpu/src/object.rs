//! What every console graphics object starts with: a function table
//! pointer, bookkeeping bits and a reference count. Tables begin with
//! IUnknown's three slots. Our objects are static and never destroyed.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

pub type HRESULT = i32;
pub const S_OK: HRESULT = 0;
pub(crate) const S_FALSE: HRESULT = 1;
pub(crate) const E_NOTIMPL: HRESULT = 0x8000_4001_u32 as i32;
pub(crate) const E_NOINTERFACE: HRESULT = 0x8000_4002_u32 as i32;
pub(crate) const E_POINTER: HRESULT = 0x8000_4003_u32 as i32;
pub(crate) const E_INVALIDARG: HRESULT = 0x8007_0057_u32 as i32;
pub(crate) const E_OUTOFMEMORY: HRESULT = 0x8007_000E_u32 as i32;
/// What D3D and DXGI return for a missing item (adapter, output, private
/// data).
pub(crate) const NOT_FOUND: HRESULT = 0x887A_0002_u32 as i32;
pub(crate) const MORE_DATA: HRESULT = 0x887A_0003_u32 as i32;

pub type Iid = [u8; 16];

/// An interface id from its text form's fields, in memory order.
pub const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> Iid {
    let (a, b, c) = (a.to_le_bytes(), b.to_le_bytes(), c.to_le_bytes());
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

pub fn guid_text(g: &Iid) -> String {
    let a = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let b = u16::from_le_bytes([g[4], g[5]]);
    let c = u16::from_le_bytes([g[6], g[7]]);
    let d: String = g[8..].iter().map(|x| format!("{x:02x}")).collect();
    format!("{a:08x}-{b:04x}-{c:04x}-{}-{}", &d[..4], &d[4..])
}

#[repr(C)]
pub struct Object {
    functions: *const *const (),
    /// Device index (bits 0-2) and bookkeeping bits; all zero.
    bits: u32,
    refs: AtomicU32,
}
// SAFETY: the table is static and immutable; the count is atomic.
unsafe impl Sync for Object {}

impl Object {
    pub(crate) const fn new<const N: usize>(table: &'static Table<N>) -> Self {
        Object {
            functions: table.0.as_ptr(),
            bits: 0,
            refs: AtomicU32::new(0),
        }
    }
}

pub(crate) type This = *const Object;

#[repr(transparent)]
pub(crate) struct Table<const N: usize>(pub [*const (); N]);
// SAFETY: function addresses only.
unsafe impl<const N: usize> Sync for Table<N> {}

/// The number of slots in `table`, for the compile-time checks against
/// [`console_slots`].
pub(crate) const fn slots<const N: usize>(_: &Table<N>) -> usize {
    N
}

/// Slots in each object's method table as the console lays it out
/// (its methods and its base interfaces', IUnknown first), at the newest
/// interface level it has.
/// A table of ours that is shorter sends a call to a later method through
/// whatever memory follows it, so each table asserts it is at least this
/// long.
pub(crate) mod console_slots {
    /// `ID3D12Device11`.
    pub(crate) const DEVICE: usize = 139;
    /// `ID3D12CommandQueue`: `EnableLiveDebuggingX` 0x120 and
    /// `WaitX` 0x128 are the last two.
    pub(crate) const QUEUE: usize = 38;
    /// `ID3D12CommandAllocator`.
    pub(crate) const ALLOCATOR: usize = 10;
    /// `ID3D12GraphicsCommandList8`.
    pub(crate) const LIST: usize = 150;
    /// `ID3D12DescriptorHeap`.
    pub(crate) const DESCRIPTOR_HEAP: usize = 12;
    /// `ID3D12Fence1`.
    pub(crate) const FENCE: usize = 13;
    /// `ID3D12Heap1`.
    pub(crate) const HEAP: usize = 11;
    /// `ID3D12Resource2`.
    pub(crate) const RESOURCE: usize = 20;
    /// `ID3D12RootSignature`.
    pub(crate) const ROOT_SIGNATURE: usize = 9;
    /// `ID3D12QueryHeap`.
    pub(crate) const QUERY_HEAP: usize = 8;
    /// `ID3D12CommandSignature`.
    pub(crate) const COMMAND_SIGNATURE: usize = 8;
    /// `ID3D12PipelineState`.
    pub(crate) const PIPELINE: usize = 14;
    /// `IDXGIDevice2`.
    pub(crate) const DXGI_DEVICE: usize = 17;
    /// `IDXGIAdapter2`.
    pub(crate) const ADAPTER: usize = 12;
    /// `IDXGIFactory2`.
    pub(crate) const FACTORY: usize = 25;
    /// `IDXGIOutput`.
    pub(crate) const OUTPUT: usize = 22;
}

pub(crate) extern "system" fn add_ref(this: This) -> u32 {
    // SAFETY: `this` is one of our objects.
    unsafe { &*this }.refs.fetch_add(1, Ordering::Relaxed) + 1
}

/// A reference more to `this` only while it still has one: `false` if it is
/// being released (its count reached 0) or would overflow `u32::MAX`. From
/// CuteBooty/victory-8gb (after fxceless, victory-fork d4a528ba), for
/// [`crate::resource::alias_of`].
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn add_ref_alive(this: This) -> bool {
    // SAFETY: `this` is one of our objects, not freed yet.
    let refs = &unsafe { &*this }.refs;
    refs.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
        if n > 0 { n.checked_add(1) } else { None }
    })
    .is_ok()
}

/// Whether `this` still has at least one live reference: `false` once its
/// count has reached 0 and it is being released.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn is_alive(this: This) -> bool {
    // SAFETY: `this` is one of our objects, not freed yet.
    unsafe { &*this }.refs.load(Ordering::Acquire) > 0
}

pub(crate) extern "system" fn release(this: This) -> u32 {
    // SAFETY: `this` is one of our objects.
    let refs = &unsafe { &*this }.refs;
    let _ = refs.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
    refs.load(Ordering::Relaxed)
}

/// Answers an interface query (or any call handing out an object): a new
/// reference to `found`, or null and `E_NOINTERFACE`.
pub(crate) fn answer(kind: usize, iid: *const Iid, found: Option<This>, out: *mut This) -> HRESULT {
    if out.is_null() {
        return E_POINTER;
    }
    let hr = match found {
        Some(object) => {
            add_ref(object);
            // SAFETY: checked non-null; the title passes room for a pointer.
            unsafe { out.write(object) };
            return S_OK;
        }
        None => E_NOINTERFACE,
    };
    // SAFETY: the title passes an interface id (null is tolerated).
    let iid = unsafe { iid.as_ref() }.map(guid_text).unwrap_or_default();
    tracing::warn!(object = KINDS[kind], %iid, "unknown interface");
    // SAFETY: checked non-null.
    unsafe { out.write(std::ptr::null()) };
    hr
}

/// `IUnknown`, which every COM object answers for.
pub(crate) const IUNKNOWN: Iid = guid(0, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);

/// Whether `iid` is one of `known`, or `IUnknown`.
pub(crate) fn is(iid: *const Iid, known: &[Iid]) -> bool {
    // SAFETY: the title passes an interface id (null is tolerated).
    unsafe { iid.as_ref() }.is_some_and(|i| *i == IUNKNOWN || known.contains(i))
}

/// Hands a new object to the title as one of `known`, or drops it. `T`
/// starts with its `Object`; its table's release slot is
/// [`release_boxed::<T>`].
pub(crate) fn hand_out<T>(
    kind: usize,
    object: Box<T>,
    iid: *const Iid,
    known: &[Iid],
    out: *mut This,
) -> HRESULT {
    if !is(iid, known) {
        return answer(kind, iid, None, out);
    }
    if out.is_null() {
        // Asked only whether creation would succeed.
        return S_FALSE;
    }
    answer(kind, iid, Some(Box::into_raw(object).cast()), out)
}

/// Release for objects made by [`hand_out`]: the last reference frees it.
pub(crate) fn release_boxed<T>(this: This) -> u32 {
    // SAFETY: `this` is the header of a boxed `T`.
    let refs = &unsafe { &*this }.refs;
    match refs.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)) {
        Ok(1) => {
            let address = this as usize;
            let keys = (address, [u8::MIN; 16])..=(address, [u8::MAX; 16]);
            {
                let mut data = private_data();
                // An object's IDs are contiguous in key order. Seek directly to
                // them so releases don't visit private data held by other objects.
                while let Some((&key, _)) = data.range(keys.clone()).next() {
                    data.remove(&key);
                }
            }
            // SAFETY: that was the last reference to a `Box<T>`.
            drop(unsafe { Box::from_raw(this.cast_mut().cast::<T>()) });
            0
        }
        Ok(n) => n - 1,
        Err(_) => 0,
    }
}

/// Private data of every object, by object address and id.
static PRIVATE: Mutex<BTreeMap<(usize, Iid), Vec<u8>>> = Mutex::new(BTreeMap::new());

fn private_data() -> std::sync::MutexGuard<'static, BTreeMap<(usize, Iid), Vec<u8>>> {
    PRIVATE.lock().unwrap_or_else(|e| e.into_inner())
}

extern "system" fn get_private_data(
    this: This,
    id: *const Iid,
    size: *mut u32,
    data: *mut u8,
) -> HRESULT {
    // SAFETY: the title passes an id and its buffer size (null is tolerated).
    let (Some(id), Some(size)) = (unsafe { (id.as_ref(), size.as_mut()) }) else {
        return E_INVALIDARG;
    };
    let map = private_data();
    let Some(value) = map.get(&(this as usize, *id)) else {
        *size = 0;
        return NOT_FOUND;
    };
    let len = value.len() as u32;
    let room = std::mem::replace(size, len);
    if data.is_null() {
        return S_OK;
    }
    if room < len {
        return MORE_DATA;
    }
    // SAFETY: the buffer holds `room` >= `len` bytes.
    unsafe { data.copy_from_nonoverlapping(value.as_ptr(), value.len()) };
    S_OK
}

/// Null data removes the entry.
extern "system" fn set_private_data(
    this: This,
    id: *const Iid,
    size: u32,
    data: *const u8,
) -> HRESULT {
    // SAFETY: the title passes an id (null is tolerated).
    let Some(&id) = (unsafe { id.as_ref() }) else {
        return E_INVALIDARG;
    };
    let mut map = private_data();
    if data.is_null() {
        map.remove(&(this as usize, id));
    } else {
        // SAFETY: the title passes `size` bytes.
        let value = unsafe { std::slice::from_raw_parts(data, size as usize) };
        map.insert((this as usize, id), value.to_vec());
    }
    S_OK
}

/// Fills a D3D12 table's object methods: private data and name (setting
/// an interface as private data stays unwritten).
pub(crate) const fn d3d12_object<const N: usize>(mut f: [*const (); N]) -> [*const (); N] {
    f[3] = get_private_data as *const (); // 0x18
    f[4] = set_private_data as *const (); // 0x20
    f[6] = set_name as *const (); // 0x30
    f
}

/// The object methods' name setter: names only reach our log.
pub(crate) extern "system" fn set_name(this: This, name: *const u16) -> HRESULT {
    let name = if name.is_null() {
        String::new()
    } else {
        // SAFETY: a non-null name is NUL-terminated UTF-16.
        let len = (0..).take_while(|&i| unsafe { *name.add(i) } != 0).count();
        // SAFETY: `len` units were just read.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(name, len) })
    };
    tracing::debug!(object = ?this, %name, "named");
    S_OK
}

/// The device-child method: the device that made the object, as any of
/// the interfaces the device itself answers to.
pub(crate) extern "system" fn parent_device(_: This, iid: *const Iid, out: *mut This) -> HRESULT {
    let device = crate::device::device();
    answer(
        DEVICE,
        iid,
        crate::device::is_device(iid).then_some(device),
        out,
    )
}

pub(crate) const DEVICE: usize = 0;
pub(crate) const DXGI_DEVICE: usize = 1;
pub(crate) const ADAPTER: usize = 2;
pub(crate) const FACTORY: usize = 3;
pub(crate) const OUTPUT: usize = 4;
pub(crate) const HEAP: usize = 5;
pub(crate) const RESOURCE: usize = 6;
pub(crate) const FENCE: usize = 7;
pub(crate) const QUEUE: usize = 8;
pub(crate) const ALLOCATOR: usize = 9;
pub(crate) const LIST: usize = 10;
pub(crate) const DESCRIPTOR_HEAP: usize = 11;
pub(crate) const ROOT_SIGNATURE: usize = 12;
pub(crate) const QUERY_HEAP: usize = 13;
pub(crate) const COMMAND_SIGNATURE: usize = 14;
pub(crate) const PIPELINE: usize = 15;
const KINDS: [&str; 16] = [
    "device",
    "DXGI device",
    "adapter",
    "factory",
    "output",
    "heap",
    "resource",
    "fence",
    "command queue",
    "command allocator",
    "command list",
    "descriptor heap",
    "root signature",
    "query heap",
    "command signature",
    "pipeline state",
];

const MAX_SLOTS: usize = 160;

/// Which unwritten slots have been reported; each is logged once.
static REPORTED: [[AtomicBool; MAX_SLOTS]; KINDS.len()] =
    [const { [const { AtomicBool::new(false) }; MAX_SLOTS] }; KINDS.len()];

/// The four registers a win64 method call carries its first arguments in,
/// as hex. A report of an unexpected slot can then tell a call passing an
/// interface GUID or a module address from one passing flags, a count or an
/// out pointer, without a local patch to this stub.
fn argument_text(args: [usize; 4]) -> String {
    format!(
        "{:#x} {:#x} {:#x} {:#x}",
        args[0], args[1], args[2], args[3]
    )
}

/// Logged once per slot, with the caller's offset in its module (the title
/// image for title calls) and the four argument registers. Wrong for a slot
/// that returns a value instead of an `HRESULT`; and a call made with fewer
/// real arguments shows whatever its registers held (on win64 all four are
/// registers, so reading them never touches the caller's stack).
extern "system" fn missing<const KIND: usize, const SLOT: usize>(
    this: This,
    second: usize,
    third: usize,
    fourth: usize,
) -> HRESULT {
    if !REPORTED[KIND][SLOT].swap(true, Ordering::Relaxed) {
        let args = argument_text([this as usize, second, third, fourth]);
        tracing::warn!(
            object = KINDS[KIND],
            slot = format_args!("{:#x}", SLOT * 8),
            caller = caller(1),
            args = %args,
            "method not implemented"
        );
    }
    E_NOTIMPL
}

/// A return address `up` frames above our caller (1: whoever called our
/// caller), as `+offset` into its module.
#[inline(never)]
pub(crate) fn caller(up: u32) -> String {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Diagnostics::Debug::RtlCaptureStackBackTrace;
        use windows_sys::Win32::System::LibraryLoader::{
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            GetModuleHandleExW,
        };
        let mut frame = std::ptr::null_mut();
        // SAFETY: room for one frame; skips this function and `up` callers.
        if unsafe { RtlCaptureStackBackTrace(1 + up, 1, &mut frame, std::ptr::null_mut()) } == 1 {
            let mut module = std::ptr::null_mut();
            // SAFETY: looks up the module holding the address, no reference.
            let found = unsafe {
                GetModuleHandleExW(
                    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                        | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                    frame as *const u16,
                    &mut module,
                )
            };
            if found != 0 {
                return format!("+{:#x}", frame as usize - module as usize);
            }
            return format!("{frame:?}");
        }
    }
    String::new()
}

/// Accepts and ignores (debug-only settings).
pub(crate) extern "system" fn ignore() -> HRESULT {
    S_OK
}

macro_rules! missing {
    ($kind:ident; $($slot:literal)*) => { [$(missing::<$kind, $slot> as *const ()),*] };
}

/// A table of `N` slots that log and fail; callers fill in what they have.
/// Tables are made longer than the interfaces we know, so that a method a
/// newer title adds logs instead of jumping into whatever follows the table.
pub(crate) const fn missing_table<const KIND: usize, const N: usize>() -> [*const (); N] {
    let all = missing!(KIND;
        0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31
        32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60
        61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89
        90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113
        114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135
        136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157
        158 159
    );
    assert!(N <= all.len());
    let mut table = [std::ptr::null(); N];
    let mut i = 0;
    while i < N {
        table[i] = all[i];
        i += 1;
    }
    table[1] = add_ref as *const ();
    table[2] = release as *const ();
    table
}

#[cfg(test)]
pub(crate) fn slot<F: Copy>(object: This, offset: usize) -> F {
    // SAFETY: `object` is ours and its table has the slot.
    let f = unsafe { *(*object).functions.add(offset / 8) };
    // SAFETY: the caller names the slot's signature.
    unsafe { std::mem::transmute_copy(&f) }
}

/// The eight entries after the table's first `old_len` (what it had before
/// they were added) are there, are all different and are the table's
/// logging, failing ones, [`missing`]. They are compared, not called, so that
/// the slots they stand for are not marked as reported.
#[cfg(test)]
pub(crate) fn assert_room<const KIND: usize, const N: usize>(table: &Table<N>, old_len: usize) {
    assert!(N >= old_len + 8, "{N} entries, {old_len} before");
    let all = missing_table::<KIND, N>();
    let spare = &table.0[old_len..old_len + 8];
    for (i, &entry) in spare.iter().enumerate() {
        assert!(!entry.is_null(), "entry {}", old_len + i);
        assert!(entry == all[old_len + i], "entry {}", old_len + i);
        assert!(!spare[..i].contains(&entry), "entry {i} repeats");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG: Iid = [1; 16];
    const OTHER_TAG: Iid = [2; 16];

    extern "system" fn release_test_object(this: This) -> u32 {
        release_boxed::<Object>(this)
    }

    fn new_test_object() -> This {
        static TABLE: Table<7> = {
            let mut functions = d3d12_object(missing_table::<DEVICE, 7>());
            functions[2] = release_test_object as *const ();
            Table(functions)
        };
        let mut this = std::ptr::null();
        assert_eq!(
            hand_out(
                DEVICE,
                Box::new(Object::new(&TABLE)),
                &TAG,
                &[TAG],
                &mut this
            ),
            S_OK
        );
        this
    }

    #[test]
    fn private_data_is_scoped_to_object_and_id() {
        let first = new_test_object();
        let second = new_test_object();
        let set =
            slot::<extern "system" fn(This, *const Iid, u32, *const u8) -> HRESULT>(first, 0x20);
        let get =
            slot::<extern "system" fn(This, *const Iid, *mut u32, *mut u8) -> HRESULT>(first, 0x18);
        let release = slot::<extern "system" fn(This) -> u32>(first, 0x10);

        assert_eq!(set(first, &TAG, 1, b"a".as_ptr()), S_OK);
        assert_eq!(set(first, &OTHER_TAG, 0, b"".as_ptr()), S_OK);
        assert_eq!(set(second, &TAG, 2, b"bc".as_ptr()), S_OK);
        assert_eq!(set(first, &TAG, 3, b"def".as_ptr()), S_OK);
        assert_eq!(add_ref(first), 2);
        assert_eq!(release(first), 1);

        let mut size = 0;
        let mut data = [0; 3];
        assert_eq!(get(first, &TAG, &mut size, std::ptr::null_mut()), S_OK);
        assert_eq!(size, 3);
        size = 1;
        assert_eq!(get(first, &TAG, &mut size, data.as_mut_ptr()), MORE_DATA);
        assert_eq!(size, 3);
        assert_eq!(data, [0; 3]);
        assert_eq!(get(first, &TAG, &mut size, data.as_mut_ptr()), S_OK);
        assert_eq!(&data, b"def");

        assert_eq!(set(first, &TAG, 99, std::ptr::null()), S_OK);
        assert_eq!(get(first, &TAG, &mut size, data.as_mut_ptr()), NOT_FOUND);
        assert_eq!(size, 0);
        assert_eq!(get(first, &OTHER_TAG, &mut size, data.as_mut_ptr()), S_OK);
        assert_eq!(size, 0);
        assert_eq!(release(first), 0);
        size = 3;
        assert_eq!(get(second, &TAG, &mut size, data.as_mut_ptr()), S_OK);
        assert_eq!(&data[..size as usize], b"bc");
        assert_eq!(release(second), 0);
    }

    #[test]
    #[ignore = "synthetic release benchmark; run with --release --ignored --nocapture"]
    fn benchmark_private_data_release() {
        use std::hint::black_box;
        use std::time::Instant;

        const RELEASES: usize = 50_000;
        for count in [128, 512, 1024] {
            let live: Vec<_> = (0..count).map(|_| new_test_object()).collect();
            let set = slot::<extern "system" fn(This, *const Iid, u32, *const u8) -> HRESULT>(
                live[0], 0x20,
            );
            let release = slot::<extern "system" fn(This) -> u32>(live[0], 0x10);
            for &object in &live {
                assert_eq!(set(object, &TAG, 1, b"a".as_ptr()), S_OK);
            }
            let mut samples = [0.0; 5];
            for sample in &mut samples {
                let mut retiring: Vec<_> = (0..256).map(|_| new_test_object()).collect();
                let retiring_count = retiring.len();
                let start = Instant::now();
                for index in 0..RELEASES {
                    let object = new_test_object();
                    if index % 4 == 0 {
                        assert_eq!(set(object, &TAG, 1, b"b".as_ptr()), S_OK);
                    }
                    let old = std::mem::replace(&mut retiring[index % retiring_count], object);
                    black_box(release(black_box(old)));
                }
                *sample = start.elapsed().as_secs_f64() * 1e9 / RELEASES as f64;
                for object in retiring {
                    assert_eq!(release(object), 0);
                }
            }
            samples.sort_by(f64::total_cmp);
            println!(
                "{count:4} live entries: {:8.1} ns/object (median)",
                samples[2]
            );
            for object in live {
                assert_eq!(release(object), 0);
            }
        }
    }

    #[test]
    fn final_release_clears_private_data_before_drop() {
        #[repr(C)]
        struct OwnedObject(Object);

        impl Drop for OwnedObject {
            fn drop(&mut self) {
                let address = std::ptr::from_ref(&self.0) as usize;
                let data = private_data();
                assert!(!data.contains_key(&(address, [u8::MIN; 16])));
                assert!(!data.contains_key(&(address, TAG)));
                assert!(!data.contains_key(&(address, [u8::MAX; 16])));
            }
        }

        static TABLE: Table<0> = Table([]);
        let this: This = Box::into_raw(Box::new(OwnedObject(Object::new(&TABLE)))).cast();
        assert_eq!(add_ref(this), 1);
        for id in [[u8::MIN; 16], TAG, [u8::MAX; 16]] {
            assert_eq!(set_private_data(this, &id, 1, b"a".as_ptr()), S_OK);
        }
        assert_eq!(release_boxed::<OwnedObject>(this), 0);
    }

    #[test]
    fn unimplemented_calls_report_their_argument_registers() {
        assert_eq!(
            argument_text([0x1234_0000, 0x0, 0xdead_beef_cafe, 0xffff_ffff_ffff_fff6]),
            "0x12340000 0x0 0xdeadbeefcafe 0xfffffffffffffff6"
        );
    }

    #[test]
    fn guids_round_trip_through_text() {
        let g = guid(
            0x189819f1,
            0x1db6,
            0x4b57,
            [0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7],
        );
        assert_eq!(g[..4], [0xf1, 0x19, 0x98, 0x18]);
        assert_eq!(guid_text(&g), "189819f1-1db6-4b57-be54-1821339b85f7");
    }

    /// Every COM object answers for `IUnknown`, and with one pointer
    /// whichever of its interfaces is asked: the object's identity.
    #[test]
    fn every_object_answers_for_iunknown() {
        type Query = extern "system" fn(This, *const Iid, *mut This) -> HRESULT;
        let unknown = |object: This| {
            let mut found = std::ptr::null();
            let hr = slot::<Query>(object, 0)(object, &IUNKNOWN, &mut found);
            (hr, found)
        };
        let device = crate::device::device();
        let mut fence = std::ptr::null();
        let fence_iid = &crate::fence::FENCE_IIDS[0];
        assert_eq!(
            crate::fence::create(std::ptr::null(), 0, 0, fence_iid, &mut fence),
            S_OK
        );
        assert_eq!(unknown(device), (S_OK, device));
        assert_eq!(unknown(fence), (S_OK, fence));
        // The DXGI device is the same object as the device it answers for.
        assert_eq!(unknown(crate::dxgi::device()), (S_OK, device));
        // An id nobody has is still nobody's.
        let mut found = fence;
        let nobodys = guid(0x189819f1, 0x1db6, 0x4b57, [0xbe; 8]);
        assert_eq!(
            slot::<Query>(fence, 0)(fence, &nobodys, &mut found),
            E_NOINTERFACE
        );
        assert!(found.is_null());
        slot::<extern "system" fn(This) -> u32>(fence, 0x10)(fence);
    }

    #[test]
    fn add_ref_alive_and_is_alive_check_refcount_bounds() {
        static TABLE: Table<0> = Table([]);
        let object = Object::new(&TABLE);
        let this: This = &object;
        assert!(!is_alive(this));
        assert!(!add_ref_alive(this));
        assert_eq!(object.refs.load(Ordering::Relaxed), 0);

        object.refs.store(1, Ordering::Relaxed);
        assert!(is_alive(this));
        assert!(add_ref_alive(this));
        assert_eq!(object.refs.load(Ordering::Relaxed), 2);

        object.refs.store(u32::MAX, Ordering::Relaxed);
        assert!(is_alive(this));
        assert!(!add_ref_alive(this));
        assert_eq!(object.refs.load(Ordering::Relaxed), u32::MAX);
    }
}
