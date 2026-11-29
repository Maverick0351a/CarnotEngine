use std::{fs::File, io::Write, os::windows::fs::FileExt, time::Instant};
#[path = "../../crates/victory-hle/src/modules/dstorage/native_dstorage.rs"]
mod native_dstorage;
fn main() {
    let path=std::env::temp_dir().join(format!("victory-ds-fault-{}",std::process::id()));
    let data: Vec<u8>=(0..1_000_000u32).map(|x| ((x*17+(x>>9))&255) as u8).collect();
    File::create(&path).unwrap().write_all(&data).unwrap();
    let file=File::open(&path).unwrap();
    let native=native_dstorage::NativeFile::open(&file).expect("test bridge loaded");
    let mut out=vec![0xa5;8193];
    let start=Instant::now(); let result=native.read(&mut out,239);
    assert!(result.is_err()); assert!(start.elapsed().as_millis()>=90 && start.elapsed().as_millis()<3000);
    assert!(out.iter().all(|&b|b==0xa5),"native modified caller buffer on timeout");
    assert_eq!(file.seek_read(&mut out,239).unwrap(),out.len());
    assert_eq!(&out[..],&data[239..239+out.len()]);
    let start=Instant::now(); assert!(native.read(&mut out,0).is_err()); assert!(start.elapsed().as_millis()<90);
    drop(native); drop(file);
    let deletion = std::fs::remove_file(&path).expect_err("quarantine must hold file until process exit");
    assert_eq!(deletion.raw_os_error(), Some(32));
    println!("timeout isolated; fallback bytes match; native disabled; file retained until exit");
    println!("FILE={}", path.display());
}
