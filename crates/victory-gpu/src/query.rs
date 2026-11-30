//! Title query heaps and optional host occlusion measurements.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use crate::object::{self, E_INVALIDARG, HRESULT, Iid, Object, QUERY_HEAP, Table, This, guid};
use crate::resource::PAGEABLE_IIDS;

const HEAP_IIDS: [Iid; 4] = [
    guid(
        0x0d9658ae,
        0xed45,
        0x469e,
        [0xa6, 0x1d, 0x97, 0x0e, 0xc5, 0x83, 0xca, 0xb4],
    ),
    PAGEABLE_IIDS[0],
    PAGEABLE_IIDS[1],
    PAGEABLE_IIDS[2],
];

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct Desc {
    kind: u32,
    count: u32,
    nodes: u32,
}

#[repr(C)]
struct Heap {
    object: Object,
    desc: Desc,
    #[cfg(windows)]
    native: std::sync::OnceLock<Option<windows::Win32::Graphics::Direct3D12::ID3D12QueryHeap>>,
    #[cfg(windows)]
    results: std::sync::Mutex<std::collections::HashMap<u32, std::sync::Arc<Slot>>>,
}

/// Device method.
pub(crate) extern "system" fn create(
    _: This,
    desc: *const Desc,
    iid: *const Iid,
    out: *mut This,
) -> HRESULT {
    // SAFETY: the title passes a description (null is tolerated).
    let Some(&desc) = (unsafe { desc.as_ref() }) else {
        return E_INVALIDARG;
    };
    tracing::debug!(?desc, "query heap");
    let heap = Box::new(Heap {
        object: Object::new(&FUNCTIONS),
        desc,
        #[cfg(windows)]
        native: std::sync::OnceLock::new(),
        #[cfg(windows)]
        results: std::sync::Mutex::default(),
    });
    object::hand_out(QUERY_HEAP, heap, iid, &HEAP_IIDS, out)
}

extern "system" fn query(this: This, iid: *const Iid, out: *mut This) -> HRESULT {
    object::answer(
        QUERY_HEAP,
        iid,
        object::is(iid, &HEAP_IIDS).then_some(this),
        out,
    )
}
extern "system" fn release(this: This) -> u32 {
    object::release_boxed::<Heap>(this)
}

/// IUnknown 3, object 4, device child 1.
static FUNCTIONS: Table<24> = {
    let mut f = object::d3d12_object(object::missing_table::<QUERY_HEAP, 24>());
    f[0] = query as *const ();
    f[2] = release as *const ();
    f[7] = object::parent_device as *const (); // 0x38
    Table(f)
};
const _: () = assert!(object::slots(&FUNCTIONS) >= object::console_slots::QUERY_HEAP);

#[cfg(windows)]
pub(crate) use occlusion::*;

#[cfg(windows)]
mod occlusion {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, OnceLock};
    use std::sync::atomic::{AtomicU64, Ordering::{Acquire, Relaxed, Release}};
    use windows::Win32::Graphics::Direct3D12::*;

    const READBACK_SLOTS: usize = 1024;
    static MEASURED: AtomicU64 = AtomicU64::new(0);
    static FALLBACK: AtomicU64 = AtomicU64::new(0);
    static LAST_REPORT: AtomicU64 = AtomicU64::new(0);
    const UNAVAILABLE: u64 = u64::MAX;

    pub(crate) struct Slot([AtomicU64; 2]);

    impl Default for Slot {
        fn default() -> Self {
            Self([const { AtomicU64::new(UNAVAILABLE) }; 2])
        }
    }

    impl Slot {
        pub(crate) fn invalidate(&self) {
            for value in &self.0 {
                value.store(UNAVAILABLE, Release);
            }
        }

        pub(crate) fn publish(&self, kind: u32, value: u64) {
            self.0[kind as usize].store(value, Release);
        }

        pub(crate) fn result(&self, kind: u32) -> Option<u64> {
            let value = self.0[kind as usize].load(Acquire);
            (value != UNAVAILABLE).then_some(value)
        }
    }

    pub(crate) fn enabled() -> bool {
        static ENABLED: OnceLock<bool> = OnceLock::new();
        *ENABLED.get_or_init(|| std::env::var_os("VICTORY_QUERIES").is_some_and(|v| v == "1"))
    }

    pub(crate) fn note_result(measured: bool) {
        if !enabled() {
            return;
        }
        let counter = if measured { &MEASURED } else { &FALLBACK };
        counter.fetch_add(1, Relaxed);
        let frame = crate::frame::current();
        let last = LAST_REPORT.load(Relaxed);
        if (last == 0 || frame >= last + 60)
            && LAST_REPORT.compare_exchange(last, frame.max(1), Relaxed, Relaxed).is_ok()
        {
            tracing::info!(
                frame,
                measured = MEASURED.load(Relaxed),
                fallback = FALLBACK.load(Relaxed),
                "occlusion query results (cumulative)"
            );
        }
    }

    /// Retains a title heap or buffer across deferred recording and execution.
    pub(crate) struct Reference(usize, extern "system" fn(This) -> u32);

    impl Reference {
        fn new(object: This, release: extern "system" fn(This) -> u32) -> Self {
            object::add_ref(object);
            Self(object as usize, release)
        }

        pub(crate) fn heap(object: This) -> Self {
            Self::new(object, super::release)
        }

        pub(crate) fn buffer(object: This) -> Self {
            Self::new(object, crate::resource::resource_release)
        }

        pub(crate) fn get(&self) -> This {
            self.0 as This
        }
    }

    impl Drop for Reference {
        fn drop(&mut self) {
            (self.1)(self.get());
        }
    }

    fn occlusion_heap(heap: This, index: u32) -> Option<&'static Heap> {
        // SAFETY: the caller holds a title query heap for the duration of its call.
        let heap = unsafe { heap.cast::<Heap>().as_ref() }?;
        (heap.desc.kind == 0 && index < heap.desc.count).then_some(heap)
    }

    fn native(heap: &Heap) -> Option<ID3D12QueryHeap> {
        let host = crate::host::host_made()?;
        heap.native.get_or_init(|| {
            let desc = D3D12_QUERY_HEAP_DESC {
                Type: D3D12_QUERY_HEAP_TYPE_OCCLUSION,
                Count: heap.desc.count,
                NodeMask: 0,
            };
            // SAFETY: an occlusion heap description for the host device.
            let mut result = None;
            unsafe { host.device.CreateQueryHeap(&desc, &mut result) }.ok()?;
            result
        }).clone()
    }

    fn kind(value: u32) -> D3D12_QUERY_TYPE {
        D3D12_QUERY_TYPE(value as i32)
    }

    struct Open {
        heap: ID3D12QueryHeap,
        kind: u32,
        dropped: bool,
    }

    #[derive(Default)]
    pub(crate) struct Recording {
        open: HashMap<(usize, u32), Open>,
        slots: HashMap<usize, Arc<Slot>>,
        destinations: HashMap<usize, Reference>,
        used: usize,
    }

    impl Recording {
        fn hold_slot(&mut self, heap: &Heap, index: u32) -> usize {
            let mut results = heap.results.lock().unwrap_or_else(|e| e.into_inner());
            let slot = results.entry(index).or_default();
            let address = Arc::as_ptr(slot) as usize;
            self.slots.entry(address).or_insert_with(|| Arc::clone(slot));
            address
        }

        pub(crate) fn result_slot(&mut self, heap: This, index: u32) -> Option<usize> {
            Some(self.hold_slot(occlusion_heap(heap, index)?, index))
        }

        pub(crate) fn begin(&mut self, list: &crate::host::HostList, heap: This, ty: u32, index: u32, direct: bool) {
            use crate::queue::Written;
            let Some(title) = occlusion_heap(heap, index) else { return };
            let slot = self.hold_slot(title, index);
            list.defer_write(slot as *mut u8, Written::InvalidateOcclusion, size_of::<Slot>());
            let Some(native) = direct.then(|| native(title)).flatten() else { return };
            let key = (slot, index);
            if let Some(open) = self.open.get_mut(&key) {
                open.dropped = true;
                return;
            }
            // SAFETY: open direct list and a validated occlusion heap index.
            unsafe { list.list.BeginQuery(&native, kind(ty), index) };
            list.keep(&native);
            self.open.insert(key, Open { heap: native, kind: ty, dropped: false });
        }

        pub(crate) fn end(&mut self, list: &crate::host::HostList, heap: This, ty: u32, index: u32) {
            use crate::queue::Written;
            let Some(slot) = self.result_slot(heap, index) else { return };
            let Some(open) = self.open.remove(&(slot, index)) else {
                list.defer_write(slot as *mut u8, Written::InvalidateOcclusion, size_of::<Slot>());
                return;
            };
            // SAFETY: the matching begin was recorded in this same list.
            unsafe { list.list.EndQuery(&open.heap, kind(open.kind), index) };
            if !complete(open.kind, ty, open.dropped) || self.used == READBACK_SLOTS {
                return;
            }
            let Some((buffer, base)) = list.query_readback() else { return };
            let offset = self.used * size_of::<u64>();
            self.used += 1;
            // SAFETY: this list ended the query and owns this readback slot through completion.
            unsafe { list.list.ResolveQueryData(&open.heap, kind(ty), index, 1, buffer, offset as u64) };
            list.defer_write(slot as *mut u8, Written::PublishOcclusion { address: base + offset, kind: ty }, size_of::<Slot>());
        }

        pub(crate) fn taint(&mut self) {
            for open in self.open.values_mut() {
                open.dropped = true;
            }
        }

        pub(crate) fn hold_destination(&mut self, destination: This) {
            self.destinations.entry(destination as usize).or_insert_with(|| Reference::buffer(destination));
        }

        pub(crate) fn close(&mut self, list: &ID3D12GraphicsCommandList) {
            for ((_, index), open) in self.open.drain() {
                // SAFETY: balance begins before closing a split list. These
                // partial measurements are never eligible for a resolve.
                unsafe { list.EndQuery(&open.heap, kind(open.kind), index) };
            }
        }

    }

    fn complete(begin_kind: u32, end_kind: u32, dropped: bool) -> bool {
        begin_kind == end_kind && !dropped
    }

    pub(crate) fn readback() -> Option<(ID3D12Resource, usize)> {
        let buffer = crate::host::host_made()?.read_back_buffer((READBACK_SLOTS * size_of::<u64>()) as u64)?;
        let mut data = std::ptr::null_mut();
        // SAFETY: CPU-readable readback memory. Kept mapped for the lifetime of the buffer.
        unsafe { buffer.Map(0, None, Some(&mut data)) }.ok()?;
        (!data.is_null()).then_some((buffer, data as usize))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn dropped_draw_or_mismatched_end_invalidates_occlusion() {
            assert!(complete(0, 0, false));
            assert!(complete(1, 1, false));
            assert!(!complete(0, 0, true));
            assert!(!complete(0, 1, false));
        }

        #[test]
        fn later_resolves_see_only_the_completed_query_kind() {
            let slot = Slot::default();
            assert_eq!(slot.result(0), None);
            slot.publish(0, 17);
            assert_eq!(slot.result(0), Some(17));
            assert_eq!(slot.result(1), None);
            slot.invalidate();
            assert_eq!(slot.result(0), None);
            slot.publish(1, 0);
            assert_eq!(slot.result(1), Some(0));
        }

        #[test]
        fn deferred_recording_owns_its_heap_reference() {
            let mut heap = std::ptr::null();
            assert_eq!(
                create(std::ptr::null(), &Desc { kind: 0, count: 1, nodes: 0 }, &HEAP_IIDS[0], &mut heap),
                object::S_OK
            );
            let reference = Reference::heap(heap);
            assert_eq!(release(heap), 1);
            assert_eq!(reference.get(), heap);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::{E_NOINTERFACE, E_POINTER, S_FALSE, S_OK, slot};

    #[test]
    fn null_descriptions_are_rejected() {
        let mut heap = std::ptr::null();
        assert_eq!(
            create(std::ptr::null(), std::ptr::null(), &HEAP_IIDS[0], &mut heap),
            E_INVALIDARG
        );
        assert!(heap.is_null());
        // The description is checked first: a probe with no room for the
        // heap fails on it rather than answering S_FALSE.
        assert_eq!(
            create(
                std::ptr::null(),
                std::ptr::null(),
                &HEAP_IIDS[0],
                std::ptr::null_mut()
            ),
            E_INVALIDARG
        );
    }

    #[test]
    fn creation_without_an_out_pointer_only_probes() {
        let desc = Desc {
            kind: 1, // timestamps
            count: 64,
            nodes: 0,
        };
        // A known interface with no out pointer asks whether creation would
        // succeed; the heap is dropped instead of handed out.
        assert_eq!(
            create(std::ptr::null(), &desc, &HEAP_IIDS[0], std::ptr::null_mut()),
            S_FALSE
        );
        // A null interface id is tolerated: no interface, no heap.
        let mut heap = std::ptr::null();
        assert_eq!(
            create(std::ptr::null(), &desc, std::ptr::null(), &mut heap),
            E_NOINTERFACE
        );
        assert!(heap.is_null());
    }

    #[test]
    fn heaps_answer_their_interfaces_and_count_references() {
        let desc = Desc {
            kind: 0, // occlusion
            count: 8,
            nodes: 0,
        };
        let null = std::ptr::null();
        let mut heap = null;
        assert_eq!(create(null, &desc, &HEAP_IIDS[0], &mut heap), S_OK);
        assert!(!heap.is_null());
        let query = slot::<extern "system" fn(This, *const Iid, *mut This) -> HRESULT>(heap, 0x0);
        // Every interface the heap answers to hands out the same object.
        for iid in &HEAP_IIDS {
            let mut out = null;
            assert_eq!(query(heap, iid, &mut out), S_OK);
            assert_eq!(out as usize, heap as usize);
        }
        // An unknown interface writes null behind and reports it missing.
        let unknown = [0u8; 16];
        let mut out = heap;
        assert_eq!(query(heap, &unknown, &mut out), E_NOINTERFACE);
        assert!(out.is_null());
        // A null interface id is tolerated rather than matched.
        let mut out = heap;
        assert_eq!(query(heap, std::ptr::null(), &mut out), E_NOINTERFACE);
        assert!(out.is_null());
        // No room for the answer is a pointer error.
        assert_eq!(query(heap, &unknown, std::ptr::null_mut()), E_POINTER);
        // References: one from creation, four from the queries, one added;
        // each release hands back what is left, the last frees the heap.
        assert_eq!(slot::<extern "system" fn(This) -> u32>(heap, 0x8)(heap), 6);
        let release = slot::<extern "system" fn(This) -> u32>(heap, 0x10);
        for left in [5, 4, 3, 2, 1, 0] {
            assert_eq!(release(heap), left);
        }
    }
}
