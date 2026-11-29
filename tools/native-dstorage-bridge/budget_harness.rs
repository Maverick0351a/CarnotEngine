use std::{ffi::{c_char,c_void},fs::File,sync::{Arc,Barrier}};
#[path = "../../crates/victory-hle/src/modules/dstorage/native_dstorage.rs"]
mod native_dstorage;
#[link(name="kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name:*const u16)->*mut c_void;
    fn GetProcAddress(module:*mut c_void,name:*const c_char)->*const c_void;
}
unsafe fn function<T:Copy>(module:*mut c_void,name:&std::ffi::CStr)->T {
    let p=unsafe{GetProcAddress(module,name.as_ptr())};assert!(!p.is_null());
    unsafe{std::mem::transmute_copy(&p)}
}
fn main() {
    let path=std::env::temp_dir().join(format!("victory-budget-{}",std::process::id()));
    let f=File::create(&path).unwrap();f.set_len(16*1024*1024).unwrap();drop(f);
    let f=File::open(&path).unwrap();let native=Arc::new(native_dstorage::NativeFile::open(&f).unwrap());
    let wide:Vec<u16>="victory-dstorage-bridge.dll\0".encode_utf16().collect();
    let module=unsafe{GetModuleHandleW(wide.as_ptr())};assert!(!module.is_null());
    let slots:unsafe extern "system" fn()->u32=unsafe{function(module,c"victory_ds_test_slot_limit")};
    let wait:unsafe extern "system" fn()->u32=unsafe{function(module,c"victory_ds_test_wait_ms")};
    let peak:unsafe extern "system" fn()->u64=unsafe{function(module,c"victory_ds_test_peak_bytes")};
    let expected_slots:u32=std::env::args().nth(1).unwrap().parse().unwrap();
    let expected_wait:u32=std::env::args().nth(2).unwrap().parse().unwrap();
    assert_eq!(unsafe{slots()},expected_slots);assert_eq!(unsafe{wait()},expected_wait);
    if std::env::args().nth(3).as_deref()==Some("budget") {
        let barrier=Arc::new(Barrier::new(6));let mut threads=Vec::new();
        for _ in 0..5 {let n=native.clone();let b=barrier.clone();threads.push(std::thread::spawn(move||{
            let mut out=vec![0u8;16*1024*1024];b.wait();n.read(&mut out,0)
        }));}
        barrier.wait();let results:Vec<_>=threads.into_iter().map(|t|t.join().unwrap()).collect();
        assert!(results.iter().any(|v|matches!(v,Err(x) if *x as u32==0x800700aa)),"{results:?}");
        let observed=unsafe{peak()};assert!(observed<=64*1024*1024,"{observed}");
        println!("budget cap passed: peak_bytes={observed}, results={results:?}");
    }
    println!("config passed slots={} wait_ms={}",unsafe{slots()},unsafe{wait()});
    drop(native);drop(f);println!("FILE={}",path.display());
}
