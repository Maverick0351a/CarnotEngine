//! `d3d12_xs.dll`: virtual memory setup, device creation, root signature
//! serialization, the interface ids titles import as data, and the debug
//! and cache entry points. The device and everything it creates live in
//! `victory-gpu`.

use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};

use victory_gpu::device;
use victory_gpu::object::{HRESULT, Iid, Object, guid};

use crate::{HleExport, HleModule};

/// Hands the device the title's general allocator (`XMemAlloc`, which
/// honours the title's hooks) for resource memory, before it is made.
fn prepare_device() {
    victory_gpu::resource::use_allocator(super::xmem::XMemAlloc, super::xmem::XMemFree);
    victory_gpu::resource::use_page_mapper(super::xmem::map_alias);
    victory_gpu::resource::use_many_page_mapper(super::xmem::map_aliases);
    #[cfg(windows)]
    victory_gpu::on_failure(host_gpu_failed);
}

/// `D3D12XboxCreateDevice(adapter, parameters, iid, out)`.
extern "system" fn create_device(
    adapter: *const c_void,
    parameters: *const u32,
    iid: *const Iid,
    out: *mut *const Object,
) -> HRESULT {
    prepare_device();
    device::create(adapter, parameters, iid, out)
}

/// `D3D12CreateDevice(adapter, minimum feature level, iid, out)`: the same
/// device, without creation parameters.
extern "system" fn create_device_with_level(
    adapter: *const c_void,
    minimum: u32,
    iid: *const Iid,
    out: *mut *const Object,
) -> HRESULT {
    prepare_device();
    device::create_with_level(adapter, minimum, iid, out)
}

const E_NOINTERFACE: HRESULT = 0x8000_4002_u32 as i32;
const S_OK: HRESULT = 0;

/// `D3D12GetDebugInterface(iid, out)`: there is no debug layer (no
/// `ID3D12Debug` or other debug object), so no interface is handed out.
extern "system" fn get_debug_interface(iid: *const Iid, out: *mut *mut c_void) -> HRESULT {
    if !out.is_null() {
        // SAFETY: the title passes room for a pointer.
        unsafe { out.write(std::ptr::null_mut()) };
    }
    // SAFETY: the title passes an id (null tolerated).
    let iid = unsafe { iid.as_ref() }.map(victory_gpu::object::guid_text);
    tracing::info!(?iid, "D3D12GetDebugInterface: no debug layer");
    E_NOINTERFACE
}

/// What `D3D12XboxSetProcessDebugFlags` was last given.
static DEBUG_FLAGS: AtomicU32 = AtomicU32::new(0);

/// `D3D12XboxSetProcessDebugFlags(flags)`: kept for
/// `D3D12XboxGetProcessDebugFlags`. None of them changes what we do: there
/// is no validation layer, instrumentation or null GPU here (logged).
extern "system" fn set_process_debug_flags(flags: u32) -> HRESULT {
    DEBUG_FLAGS.store(flags, Ordering::Relaxed);
    if flags != 0 {
        tracing::warn!(
            flags = format_args!("{flags:#x}"),
            "D3D12 process debug flags kept but not acted on (no debug layer)"
        );
    }
    S_OK
}

/// `D3D12XboxGetProcessDebugFlags()`.
extern "system" fn get_process_debug_flags() -> u32 {
    DEBUG_FLAGS.load(Ordering::Relaxed)
}

/// `D3D12XboxUnloadDriverModule()`: the device's code is ours and stays
/// loaded with the process; there is no driver module to unload.
extern "system" fn unload_driver_module() {}

/// `D3DFlushEntireCpuCache()` writes back the CPU caches so the GPU sees
/// what the CPU wrote (`wbinvd`). Host memory is coherent and
/// our GPU work reads title memory through the CPU, so what is left is to
/// order the caller's stores before anything after the call: a full fence.
extern "system" fn flush_entire_cpu_cache() {
    std::sync::atomic::fence(Ordering::SeqCst);
}

/// The interface ids `d3d12_xs.dll` exports as data (and the debug object
/// name key), with their values. A title that imports one reads the id at the bound
/// address. `IID_ID3D12Device` is the device's own ([`device::IID`]).
static DATA_IDS: [(&str, Iid); 31] = [
    ("IID_ID3D12CommandAllocator", guid(0x6102dee4, 0xaf59, 0x4b09, [0xb9, 0x99, 0xb4, 0x4d, 0x73, 0xf0, 0x9b, 0x24])),
    ("IID_ID3D12CommandList", guid(0x7116d91c, 0xe7e4, 0x47ce, [0xb8, 0xc6, 0xec, 0x81, 0x68, 0xf4, 0x37, 0xe5])),
    ("IID_ID3D12CommandQueue", guid(0x0ec870a6, 0x5d7e, 0x4c22, [0x8c, 0xfc, 0x5b, 0xaa, 0xe0, 0x76, 0x16, 0xed])),
    ("IID_ID3D12Debug", guid(0x344488b7, 0x6846, 0x474b, [0xb9, 0x89, 0xf0, 0x27, 0x44, 0x82, 0x45, 0xe0])),
    ("IID_ID3D12DescriptorHeap", guid(0x8efb471d, 0x616c, 0x4f49, [0x90, 0xf7, 0x12, 0x7b, 0xb7, 0x63, 0xfa, 0x51])),
    ("IID_ID3D12DeviceChild", guid(0x905db94b, 0xa00c, 0x4140, [0x9d, 0xf5, 0x2b, 0x64, 0xca, 0x9e, 0xa3, 0x57])),
    ("IID_ID3D12Fence", guid(0x0a753dcf, 0xc4d8, 0x4b91, [0xad, 0xf6, 0xbe, 0x5a, 0x60, 0xd9, 0x5a, 0x76])),
    ("IID_ID3D12GraphicsCommandList", guid(0x5b160d0f, 0xac1b, 0x4185, [0x8b, 0xa8, 0xb3, 0xae, 0x42, 0xa5, 0xa4, 0x55])),
    ("IID_ID3D12Heap", guid(0x6b3b2502, 0x6e51, 0x45b3, [0x90, 0xee, 0x98, 0x84, 0x26, 0x5e, 0x8d, 0xf3])),
    ("IID_ID3D12Object", guid(0xc4fec28f, 0x7966, 0x4e95, [0x9f, 0x94, 0xf4, 0x31, 0xcb, 0x56, 0xc3, 0xb8])),
    ("IID_ID3D12Pageable", guid(0x63ee58fb, 0x1268, 0x4835, [0x86, 0xda, 0xf0, 0x08, 0xce, 0x62, 0xf0, 0xd6])),
    ("IID_ID3D12PipelineState", guid(0x765a30f3, 0xf624, 0x4c6f, [0xa8, 0x28, 0xac, 0xe9, 0x48, 0x62, 0x24, 0x45])),
    ("IID_ID3D12Resource", guid(0x696442be, 0xa72e, 0x4059, [0xbc, 0x79, 0x5b, 0x5c, 0x98, 0x04, 0x0f, 0xad])),
    ("IID_ID3D12RootSignature", guid(0xc54a6b66, 0x72df, 0x4ee8, [0x8b, 0xe5, 0xa9, 0x46, 0xa1, 0x42, 0x92, 0x14])),
    ("IID_ID3D12RootSignatureDeserializer", guid(0x34ab647b, 0x3cc8, 0x46ac, [0x84, 0x1b, 0xc0, 0x96, 0x56, 0x45, 0xc0, 0x46])),
    ("IID_ID3D12XboxDmaCommandList", guid(0x30bc77b9, 0x8379, 0x4b25, [0x95, 0xde, 0xb8, 0x58, 0x8c, 0x42, 0x27, 0x5d])),
    ("IID_IDXGIAdapter", guid(0x2411e7e1, 0x12ac, 0x4ccf, [0xbd, 0x14, 0x97, 0x98, 0xe8, 0x53, 0x4d, 0xc0])),
    ("IID_IDXGIAdapter1", guid(0x29038f61, 0x3839, 0x4626, [0x91, 0xfd, 0x08, 0x68, 0x79, 0x01, 0x1a, 0x05])),
    ("IID_IDXGIAdapter2", guid(0x0aa1ae0a, 0xfa0e, 0x4b84, [0x86, 0x44, 0xe0, 0x5f, 0xf8, 0xe5, 0xac, 0xb5])),
    ("IID_IDXGIDevice", guid(0x54ec77fa, 0x1377, 0x44e6, [0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c])),
    ("IID_IDXGIDevice1", guid(0x77db970f, 0x6276, 0x48ba, [0xba, 0x28, 0x07, 0x01, 0x43, 0xb4, 0x39, 0x2c])),
    ("IID_IDXGIDevice2", guid(0x05008617, 0xfbfd, 0x4051, [0xa7, 0x90, 0x14, 0x48, 0x84, 0xb4, 0xf6, 0xa9])),
    ("IID_IDXGIDeviceSubObject", guid(0x3d3e0379, 0xf9de, 0x4d58, [0xbb, 0x6c, 0x18, 0xd6, 0x29, 0x92, 0xf1, 0xa6])),
    ("IID_IDXGIFactory", guid(0x7b7166ec, 0x21c7, 0x44ae, [0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69])),
    ("IID_IDXGIFactory1", guid(0x770aae78, 0xf26f, 0x4dba, [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87])),
    ("IID_IDXGIFactory2", guid(0x50c83a1c, 0xe072, 0x4c48, [0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0])),
    ("IID_IDXGIObject", guid(0xaec22fb8, 0x76f3, 0x4639, [0x9b, 0xe0, 0x28, 0xeb, 0x43, 0xa6, 0x7a, 0x2e])),
    ("IID_IDXGISwapChain", guid(0x310d36a0, 0xd2e7, 0x4c0a, [0xaa, 0x04, 0x6a, 0x9d, 0x23, 0xb8, 0x88, 0x6a])),
    ("IID_IDXGISwapChain1", guid(0x790a45f7, 0x0d42, 0x4876, [0x98, 0x3a, 0x0a, 0x55, 0xcf, 0xe6, 0xf4, 0xaa])),
    ("IID_IGraphicsUnknown", guid(0xaceeea63, 0xe0a9, 0x4a1c, [0xbb, 0xec, 0x71, 0xb2, 0xf4, 0x85, 0xf7, 0x58])),
    ("WKPDID_D3DDebugObjectNameW", guid(0x4cca5fd8, 0x921f, 0x42c8, [0x85, 0x66, 0x70, 0xca, 0xf2, 0xa9, 0xb7, 0x41])),
];

/// A host GPU failure ends the run like a crash: reported to the crash log,
/// then the process ends as the console ends a title.
#[cfg(windows)]
fn host_gpu_failed(what: &str) -> ! {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};
    victory_loader::log_crash(&format!("VIctory: host GPU failure: {what}"));
    const DXGI_ERROR_DEVICE_REMOVED: u32 = 0x887A_0005;
    // SAFETY: ends our own process.
    unsafe { TerminateProcess(GetCurrentProcess(), DXGI_ERROR_DEVICE_REMOVED) };
    unreachable!("the process has ended")
}

/// Translates `container` into the cache ([`use_shader_cache`]) ahead of
/// any run: whether it was there already, or why it does not translate.
pub fn precompile(container: &[u8]) -> Result<bool, String> {
    #[cfg(windows)]
    {
        victory_gpu::shader_cache::precompile(container)
    }
    #[cfg(not(windows))]
    {
        let _ = container;
        Err("no host".into())
    }
}

/// The fork's offline warm-up (`victory translate --warm`), by
/// [`precompile`]: whether it was translated now.
pub fn warm_shader(container: &[u8]) -> Result<bool, String> {
    #[cfg(windows)]
    {
        victory_gpu::shader_cache::precompile(container).map(|was_there| !was_there)
    }
    #[cfg(not(windows))]
    {
        let _ = container;
        Err("no shader cache on this host".into())
    }
}

/// Keeps the host's translations of the title's shaders in `dir` (a
/// folder of the cache) across runs, and its compiled pipelines beside it
/// (`pipelines`).
pub fn shader_translator_id() -> Option<String> {
    #[cfg(windows)]
    {
        Some(victory_gpu::shader_cache::translator_id())
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Keeps the host's translations of the title's shaders in `dir` (see above).
pub fn use_shader_cache(dir: std::path::PathBuf) {
    #[cfg(windows)]
    {
        victory_gpu::pipeline::use_pipeline_cache(dir.with_file_name("pipelines"));
        victory_gpu::shader_cache::use_shader_cache(dir);
    }
    #[cfg(not(windows))]
    let _ = dir;
}

pub(crate) fn module() -> HleModule {
    let function = |name, address: *const ()| HleExport {
        name,
        address: address as usize,
    };
    let mut exports = vec![
        function("D3D12ConfigureVirtualMemoryX", device::configure_virtual_memory as *const ()),
        function("D3D12XboxCreateDevice", create_device as *const ()),
        function("D3D12CreateDevice", create_device_with_level as *const ()),
        function("D3D12SerializeRootSignature", victory_gpu::root::serialize as *const ()),
        function(
            "D3D12SerializeVersionedRootSignature",
            victory_gpu::root::serialize_versioned as *const (),
        ),
        // The AMD upscaler's (Series S).
        function(
            "D3D12CreateRootSignatureDeserializer",
            victory_gpu::root::create_deserializer as *const (),
        ),
        function(
            "D3D12CreateVersionedRootSignatureDeserializer",
            victory_gpu::root::create_versioned_deserializer as *const (),
        ),
        function("D3D10CreateBlob", victory_gpu::root::create_blob as *const ()),
        function("D3D12GetDebugInterface", get_debug_interface as *const ()),
        function("D3D12XboxSetProcessDebugFlags", set_process_debug_flags as *const ()),
        function("D3D12XboxGetProcessDebugFlags", get_process_debug_flags as *const ()),
        function("D3D12XboxUnloadDriverModule", unload_driver_module as *const ()),
        function("D3DFlushEntireCpuCache", flush_entire_cpu_cache as *const ()),
        // Data imports: the title reads the id at these addresses.
        HleExport {
            name: "IID_ID3D12Device",
            address: (&raw const device::IID) as usize,
        },
    ];
    exports.extend(DATA_IDS.iter().map(|(name, id)| HleExport {
        name,
        address: (id as *const Iid) as usize,
    }));
    HleModule {
        name: "d3d12x",
        dlls: &["d3d12_xs.dll"],
        exports,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HleResolver, HostPolicy};
    use victory_loader::ImportResolver;
    use victory_loader::Resolution;
    use victory_pe::ImportSymbol;

    #[test]
    fn the_interface_id_import_is_bound_to_data() {
        let symbol = ImportSymbol::Name {
            hint: 0,
            name: "IID_ID3D12Device".into(),
        };
        let r = HleResolver::new(HostPolicy::none());
        let Resolution::Found { address, .. } = r.resolve("d3d12_xs.dll", &symbol) else {
            panic!("not bound");
        };
        // SAFETY: the address is our static id.
        assert_eq!(unsafe { *(address as *const [u8; 16]) }, device::IID);
    }

    fn bound(name: &str) -> Option<usize> {
        let symbol = ImportSymbol::Name {
            hint: 0,
            name: name.into(),
        };
        match HleResolver::new(HostPolicy::none()).resolve("d3d12_xs.dll", &symbol) {
            Resolution::Found { address, .. } => Some(address),
            _ => None,
        }
    }

    /// Every id is bound to its value.
    #[test]
    fn interface_id_imports_hold_their_values() {
        let text = |name: &str| {
            let address = bound(name).unwrap_or_else(|| panic!("{name} not bound"));
            // SAFETY: the address is one of our static ids.
            victory_gpu::object::guid_text(unsafe { &*(address as *const Iid) })
        };
        assert_eq!(text("IID_ID3D12Fence"), "0a753dcf-c4d8-4b91-adf6-be5a60d95a76");
        assert_eq!(text("IID_ID3D12Resource"), "696442be-a72e-4059-bc79-5b5c98040fad");
        assert_eq!(text("IID_IGraphicsUnknown"), "aceeea63-e0a9-4a1c-bbec-71b2f485f758");
        assert_eq!(text("IID_IDXGIAdapter2"), "0aa1ae0a-fa0e-4b84-8644-e05ff8e5acb5");
        assert_eq!(text("WKPDID_D3DDebugObjectNameW"), "4cca5fd8-921f-42c8-8566-70caf2a9b741");
        let mut ids: Vec<Iid> = DATA_IDS.iter().map(|(_, id)| *id).collect();
        ids.push(device::IID);
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), DATA_IDS.len() + 1, "ids are distinct");
    }

    /// Every name the module serves is bound through the resolver to the
    /// address the module gives it, each name once; a name it does not
    /// serve is not bound and is left to the loader's reporting stub.
    #[test]
    fn every_served_name_is_bound_once() {
        let exports = module().exports;
        let mut names: Vec<&str> = exports.iter().map(|e| e.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), exports.len(), "names are distinct");
        for export in &exports {
            assert_ne!(export.address, 0, "{}", export.name);
            assert_eq!(bound(export.name), Some(export.address), "{}", export.name);
        }
        assert_eq!(bound("VIctoryNoSuchExport"), None);
    }

    #[test]
    fn no_debug_layer_and_debug_flags_are_kept() {
        let mut out = std::ptr::dangling_mut::<c_void>();
        assert_eq!(get_debug_interface(&DATA_IDS[3].1, &mut out), E_NOINTERFACE);
        assert!(out.is_null());
        assert_eq!(set_process_debug_flags(0x0100_0000), S_OK);
        assert_eq!(get_process_debug_flags(), 0x0100_0000);
        assert_eq!(set_process_debug_flags(0), S_OK);
        assert_eq!(get_process_debug_flags(), 0);
        flush_entire_cpu_cache();
    }
}
