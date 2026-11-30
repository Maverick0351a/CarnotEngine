use super::Shadow;
use std::os::windows::io::AsRawHandle;
use std::sync::Arc;
use windows::Win32::Graphics::Direct3D12::*;
use windows_sys::Win32::{Foundation, System::Memory as mem};

const BYTES: usize = 128 << 10;

struct FileViews {
    _file: tempfile::NamedTempFile,
    section: Foundation::HANDLE,
    views: [usize; 2],
}

impl FileViews {
    fn new() -> Self {
        let dir = std::env::var_os("VICTORY_TEST_PAGE_DIR")
            .expect("VICTORY_TEST_PAGE_DIR must name a disk-backed test directory");
        let file = tempfile::NamedTempFile::new_in(dir).expect("backing file");
        file.as_file().set_len(BYTES as u64).unwrap();
        let mut owned = Self { _file: file, section: std::ptr::null_mut(), views: [0; 2] };
        // SAFETY: the file and both mappings remain owned until Drop.
        unsafe {
            owned.section = mem::CreateFileMappingW(
                owned._file.as_file().as_raw_handle(), std::ptr::null(),
                mem::PAGE_READWRITE, 0, BYTES as u32, std::ptr::null(),
            );
            assert!(!owned.section.is_null(), "file section");
            crate::title_memory_section(owned.section as usize, BYTES as u64, false);
            for view in &mut owned.views {
                *view = mem::MapViewOfFile(owned.section, mem::FILE_MAP_WRITE, 0, 0, BYTES).Value as usize;
                assert_ne!(*view, 0, "file view");
                crate::title_memory_remapped(*view, BYTES);
                crate::title_memory_view(*view, BYTES, owned.section as usize, 0);
            }
        }
        owned
    }
}

impl Drop for FileViews {
    fn drop(&mut self) {
        // SAFETY: the test completes GPU work before these owned views go.
        // Unregister first so no guarded aliases survive address reuse.
        unsafe {
            for at in self.views.into_iter().filter(|&at| at != 0) {
                crate::title_memory_remapped(at, BYTES);
                mem::UnmapViewOfFile(mem::MEMORY_MAPPED_VIEW_ADDRESS { Value: at as *mut _ });
            }
            if !self.section.is_null() {
                crate::title_memory_section_gone(self.section as usize);
                Foundation::CloseHandle(self.section);
            }
        }
    }
}

/// Actual GPU copies through the submission-time refresh/writeback path,
/// with later CPU writes through the other alias. Never imports the file.
#[test]
#[ignore = "requires a D3D12 adapter and VICTORY_TEST_PAGE_DIR on disk"]
fn file_backed_aliases_preserve_gpu_copies_and_later_cpu_writes() {
    alias_roundtrips(false);
}

#[test]
#[ignore = "requires D3D12, VICTORY_TEST_PAGE_DIR and CARD_BUFFERS_MIN_KB=64; run alone per mirror mode"]
fn two_sided_mirrors_preserve_gpu_copies_and_later_cpu_writes() {
    if std::env::var("VICTORY_CARD_CPU_FILE").as_deref() == Ok("1") {
        let folder = std::path::PathBuf::from(std::env::var_os("VICTORY_TEST_PAGE_DIR").expect("external test folder"));
        super::cpu_mirror_files(folder.join("mirrors")).unwrap();
    }
    alias_roundtrips(true);
}

fn alias_roundtrips(two_sided: bool) {
    let host = crate::host::host().expect("D3D12 host required");
    let memory = FileViews::new();
    let [base, alias] = memory.views;
    assert!(crate::inplace::native_stretch(base, BYTES).is_none(), "file import is excluded");
    let (buffer, data, cpu) = if two_sided {
        super::buffer_sides(BYTES as u64, super::card_for, &super::CARD_BYTES[0]).expect("two-sided buffer")
    } else {
        let (buffer, data) = host.shared_buffer(BYTES as u64).expect("copy-only host buffer");
        (buffer, data, None)
    };
    // SAFETY: a live owned resource.
    let gpu = unsafe { buffer.GetGPUVirtualAddress() };
    let mut shadow = Shadow::new(buffer, data, gpu, base as u64, BYTES as u64);
    if two_sided {
        let staging = cpu.expect("card copy required; set VICTORY_CARD_BUFFERS_MIN_KB=64");
        let file = std::env::var("VICTORY_CARD_CPU_FILE").as_deref() == Ok("1");
        let private = std::env::var("VICTORY_CARD_CPU_HEAP").as_deref() == Ok("1");
        assert_eq!(staging.shared().is_none(), file || private);
        shadow.card = Some(super::Card {
            staging, before: Default::default(), before_lock: Default::default(),
            dirty: Default::default(), sent: Default::default(), touched: Default::default(),
            me: Default::default(), size: BYTES as u64, arena: super::Arena::No,
        });
    }
    let shadow = Arc::new(shadow);
    if two_sided {
        super::carded(&shadow);
    }
    assert!(!shadow.in_place());
    let readback = host.read_back_buffer(BYTES as u64).expect("readback");
    let (upload, upload_data) = host.upload_buffer(BYTES as u64).expect("GPU write source");
    for round in 0..3u32 {
        let initial: Vec<u32> = (0..BYTES / 4)
            .map(|i| (i as u32).wrapping_mul(1664525) ^ round.wrapping_mul(0x9e3779b9))
            .collect();
        let written: Vec<u32> = initial.iter().enumerate()
            .map(|(i, &word)| if i % 7 == 0 { word ^ 0xa5a5_5a5a } else { word })
            .collect();
        // SAFETY: owned mappings, no GPU work in flight between rounds.
        unsafe {
            (alias as *mut u32).copy_from_nonoverlapping(initial.as_ptr(), initial.len());
            upload_data.cast::<u32>().copy_from_nonoverlapping(written.as_ptr(), written.len());
        }
        let commands = host.new_list().expect("command list");
        shadow.refresh(&commands, base as u64, BYTES as u64);
        shadow.gpu_writes(&commands, base as u64, BYTES as u64);
        // SAFETY: resource states restored and all resources held to completion.
        unsafe {
            commands.list.ResourceBarrier(&[crate::host::transition(
                &shadow.buffer, D3D12_RESOURCE_STATE_COMMON, D3D12_RESOURCE_STATE_COPY_SOURCE,
            )]);
            commands.list.CopyBufferRegion(&readback, 0, &shadow.buffer, 0, BYTES as u64);
            commands.list.ResourceBarrier(&[crate::host::transition(
                &shadow.buffer, D3D12_RESOURCE_STATE_COPY_SOURCE, D3D12_RESOURCE_STATE_COPY_DEST,
            )]);
            commands.list.CopyBufferRegion(&shadow.buffer, 0, &upload, 0, BYTES as u64);
            commands.list.ResourceBarrier(&[crate::host::transition(
                &shadow.buffer, D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_COMMON,
            )]);
            commands.list.Close().unwrap();
            host.execute_sync_internal(&commands);
            let mut mapped = std::ptr::null_mut();
            readback.Map(0, Some(&D3D12_RANGE { Begin: 0, End: BYTES }), Some(&mut mapped)).unwrap();
            let actual = std::slice::from_raw_parts(mapped.cast::<u32>(), BYTES / 4).to_vec();
            readback.Unmap(0, Some(&D3D12_RANGE { Begin: 0, End: 0 }));
            let different = actual.iter().zip(&initial).filter(|(a, b)| a != b).count();
            assert_eq!(different, 0, "CPU alias to GPU, round {round}; first mismatches {:?}",
                actual.iter().zip(&initial).enumerate().filter(|(_, (a, b))| a != b).take(8).collect::<Vec<_>>());
            for at in memory.views {
                let actual = std::slice::from_raw_parts(at as *const u32, BYTES / 4);
                let different = actual.iter().zip(&written).filter(|(a, b)| a != b).count();
                assert_eq!(different, 0, "GPU writeback to alias {at:#x}, round {round}; first mismatches {:?}",
                    actual.iter().zip(&written).enumerate().filter(|(_, (a, b))| a != b).take(8).collect::<Vec<_>>());
            }
            host.device.GetDeviceRemovedReason().expect("healthy device");
        }
    }
}
