use std::fs::File;
#[path = "../../crates/victory-hle/src/modules/dstorage/native_dstorage.rs"]
mod native_dstorage;
fn main() {
    let file=File::open(std::env::current_exe().unwrap()).unwrap();
    assert!(native_dstorage::NativeFile::open(&file).is_none(), "bridge unexpectedly present");
    println!("missing bridge: unavailable as expected");
}
