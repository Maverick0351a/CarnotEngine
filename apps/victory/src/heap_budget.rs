//! Room for a full-size scene in the supported Series X retail image (the
//! game, 1.0.2.1). With the scene drawn at the output's 3840x2160
//! (`VICTORY_DLSS_MODE=dlaa`, or `VICTORY_NATIVE_4K=1`) the title stops a
//! few seconds in at its out-of-memory break (+0x2219650): two of its memory
//! budgets are sized for the console's 2560x1440 scene, and both are
//! constants of the image, so telling the title of more memory changes
//! nothing. The two switches below make them bigger before the image is
//! mapped. Every place is checked against the stock image first: another
//! build is refused, not patched. Series S has budgets of its own (the
//! first table, the other immediate) and is left alone.
//!
//! 1. The render-target heap (`VICTORY_RT_HEAP_MB=<MB>`). The title makes
//!    nine heaps at start from one of two tables of sizes in its read-only
//!    data (+0x6186250: 0x50 bytes each, a total and then nine sizes; the
//!    second is the Series X's, 13,312 MB in all). Heap 2 of it (2,199 MB) is
//!    where the scene's render targets go (+0x1e1d4bd: committed at once,
//!    then handed to the allocator at +0x71c2808). A 3840x2160 scene has
//!    2.25 times the pixels and does not fit: the break is reached from
//!    +0x4fac3c0, which found no room for 2 MB or 32 MB. Heap 2 is made the
//!    size asked and the total raised by as much. On an RTX 5090: 6,000 MB
//!    still ran out, 8,000 MB runs, 12,000 MB upset the title's allocator.
//!
//! 2. The scene pool (`VICTORY_SCENE_POOL_MB=<MB>`). A second pool of
//!    64 KiB units (+0x1d488a0: 0x2c60 units, 710 MB, on Series X; reserved
//!    there and checked at +0x2473e83, whose `int3` at +0x2473e88 stopped a
//!    full-size start asking 1,357 MB of it once heap 2 had room). Its
//!    array of one 8-byte entry per unit lies in the title's data, sized
//!    for the stock count (+0x75eaee0): more units ran past it, over a
//!    lookup table's count at +0x760b030, which the next lookup read 60 MB
//!    past the image (an access violation at +0x5524010). So the array
//!    goes to a new zeroed section of its own, big enough, and the four
//!    places that take its address are pointed there, before the count is
//!    raised. 1,600 MB runs.

use anyhow::{Context, Result, ensure};
use victory_loader::PreparedImage;

use super::native_1440p::{RETAIL_BUILD, same};

/// The Series X's table: its total, then nine heap sizes.
const SERIES_X_TABLE: u32 = 0x0618_6250 + 0x50;
/// Heap 2's size in it.
const RT_HEAP: u32 = SERIES_X_TABLE + 8 + 2 * 8;
const STOCK_TOTAL: u64 = 13_312 << 20;
const STOCK_RT_HEAP: u64 = 2_199 << 20;

/// The size asked for (`VICTORY_RT_HEAP_MB`), if it is more than the stock
/// one and no more than 24 GB.
pub(super) fn rt_heap_asked() -> Option<u64> {
    let mb: u64 = std::env::var("VICTORY_RT_HEAP_MB").ok()?.trim().parse().ok()?;
    let bytes = mb.checked_mul(1 << 20)?;
    (bytes > STOCK_RT_HEAP && mb <= 24 * 1024).then_some(bytes)
}

/// Patches `image`: heap 2 is `bytes` long and the total grows by as much.
pub(super) fn prepare_rt_heap(image: &mut PreparedImage, bytes: u64) -> Result<()> {
    ensure!(
        image.original_hash.to_hex().as_str() == RETAIL_BUILD,
        "the render-target heap is only known for the retail build {RETAIL_BUILD}"
    );
    let total = u64::from_le_bytes(*field::<8>(image, SERIES_X_TABLE)?);
    let heap = u64::from_le_bytes(*field::<8>(image, RT_HEAP)?);
    ensure!(
        total == STOCK_TOTAL && heap == STOCK_RT_HEAP,
        "the Series X heap table is not the stock one (total {total:#x}, heap 2 {heap:#x})"
    );
    ensure!(bytes > heap, "the render-target heap asked for is not bigger than the stock one");
    *field::<8>(image, RT_HEAP)? = bytes.to_le_bytes();
    *field::<8>(image, SERIES_X_TABLE)? = (total + (bytes - heap)).to_le_bytes();
    Ok(())
}

/// The two loads of the pool's unit count (`mov eax, <Series S>; mov esi,
/// <Series X>`, 10 bytes): the Series X count is its last four bytes.
const SCENE_POOL_UNITS: u32 = 0x01d4_88ac;
const STOCK_SCENE_POOL: &str = "24ee573f2d52472e3a964bcf583618cb9f02f00ec4d9d98735fdab6bd3034a88";
const STOCK_UNITS: u32 = 0x2c60;

/// `VICTORY_SCENE_POOL_MB=<MB>`: the pool's size, as its count of 64 KiB
/// units (more than the stock 710 MB, less than 4,096 MB).
pub(super) fn scene_pool_asked() -> Option<u32> {
    let mb: u32 = std::env::var("VICTORY_SCENE_POOL_MB").ok()?.trim().parse().ok()?;
    let units = mb.checked_mul(16)?;
    (units > STOCK_UNITS && units <= 0xffff).then_some(units)
}

/// Patches `image`: the Series X's scene pool is `units` of 64 KiB, and its
/// per-unit array lies in a section of its own, whose RVA is returned.
pub(super) fn prepare_scene_pool(image: &mut PreparedImage, units: u32) -> Result<u32> {
    ensure!(
        image.original_hash.to_hex().as_str() == RETAIL_BUILD,
        "the scene pool is only known for the retail build {RETAIL_BUILD}"
    );
    ensure!(units > STOCK_UNITS && units <= 0xffff, "the scene pool asked for is not bigger than the stock one");
    ensure!(same(&field::<10>(image, SCENE_POOL_UNITS)?[..], STOCK_SCENE_POOL), "unexpected scene pool unit counts");
    let array = relocate_unit_array(image, units)?;
    field::<10>(image, SCENE_POOL_UNITS)?[6..10].copy_from_slice(&units.to_le_bytes());
    Ok(array)
}

/// The only four places that take the per-unit array's address, each a
/// 7-byte `lea reg, [rip+disp]` (its RVA and the stock bytes' hash): the
/// pool's allocation and check (three) and its reservation, which fills the
/// array. Nothing else in the code addresses the array or inside it (every
/// RIP-relative displacement of `.text` into its range was looked at).
const UNIT_ARRAY_LEAS: [(u32, &str); 4] = [
    (0x0247_3fa1, "b7518a48bc0007deaa9966263959502315c9561f0fbc5ef8bb2623f6f104ab2a"),
    (0x0247_4079, "16882fd85dc4b9c44488bb550045230deb00eadcb0221819e2a1b67b845321bb"),
    (0x0247_40ec, "4a927d3bf20744b6f3eb7094de6a6ac4fb05b379da6857c8e201b614de915c4a"),
    (0x05eb_278d, "91f9b4974217482cdbfa4505b428080afa2e8b1fb49d5e8b22983da0ef30bdf8"),
];

/// Points the four `lea`s at a new uninitialised section of `units` entries
/// and returns its RVA. Everything is checked before anything is written.
fn relocate_unit_array(image: &mut PreparedImage, units: u32) -> Result<u32> {
    for &(rva, stock) in &UNIT_ARRAY_LEAS {
        ensure!(same(&field::<7>(image, rva)?[..], stock), "the scene pool's array is not taken where the stock image takes it (+{rva:#x})");
    }
    let section = add_section(image, b".vicpool", units as usize * 8 + 0x1000)?;
    for &(rva, _) in &UNIT_ARRAY_LEAS {
        let disp = i32::try_from(i64::from(section) - (i64::from(rva) + 7)).context("the new array is out of reach")?;
        field::<7>(image, rva)?[3..7].copy_from_slice(&disp.to_le_bytes());
    }
    Ok(section)
}

/// Appends an uninitialised read-write section of at least `size` bytes
/// after the image's last one and returns its RVA. The Windows loader maps
/// it zeroed. Refused unless the headers have an empty slot for it and the
/// last section ends at the image's size.
fn add_section(image: &mut PreparedImage, name: &[u8; 8], size: usize) -> Result<u32> {
    const UNINITIALISED_READ_WRITE: u32 = 0xc000_0080;
    let b = &mut image.bytes;
    let u16_at = |b: &[u8], o: usize| b.get(o..o + 2).map(|v| u16::from_le_bytes([v[0], v[1]]));
    let u32_at = |b: &[u8], o: usize| b.get(o..o + 4).map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
    let short = "incomplete image headers";
    let pe = u32_at(b, 0x3c).context(short)? as usize;
    ensure!(b.get(pe..pe + 4) == Some(b"PE\0\0".as_slice()), "no PE header");
    let file = pe + 4;
    let count = usize::from(u16_at(b, file + 2).context(short)?);
    let optional = file + 20;
    ensure!(u16_at(b, optional) == Some(0x20b), "not a PE32+ image");
    let align = u32_at(b, optional + 32).context(short)?;
    ensure!(align.is_power_of_two(), "unexpected section alignment");
    let size_of_image_at = optional + 56;
    let headers = u32_at(b, optional + 60).context(short)? as usize;
    let table = optional + usize::from(u16_at(b, file + 16).context(short)?);
    let slot = table + count * 40;
    ensure!(slot + 40 <= headers && headers <= b.len(), "no room in the headers for another section");
    ensure!(b[slot..slot + 40].iter().all(|&x| x == 0), "the next section header slot is not empty");
    // Each section's virtual address plus its virtual size.
    let end = (0..count)
        .filter_map(|i| u32_at(b, table + i * 40 + 12)?.checked_add(u32_at(b, table + i * 40 + 8)?))
        .max()
        .context("no sections")?;
    let rva = end.checked_next_multiple_of(align).context("image too big")?;
    ensure!(Some(rva) == u32_at(b, size_of_image_at), "the last section does not end at the image's size");
    let virtual_size = u32::try_from(size).ok().and_then(|s| s.checked_next_multiple_of(align)).context("section too big")?;
    let new_size = rva.checked_add(virtual_size).context("image too big")?;
    b[slot..slot + 8].copy_from_slice(name);
    b[slot + 8..slot + 12].copy_from_slice(&virtual_size.to_le_bytes());
    b[slot + 12..slot + 16].copy_from_slice(&rva.to_le_bytes());
    // (No raw data: its size and pointer stay zero.)
    b[slot + 36..slot + 40].copy_from_slice(&UNINITIALISED_READ_WRITE.to_le_bytes());
    b[file + 2..file + 4].copy_from_slice(&u16::try_from(count + 1).context("too many sections")?.to_le_bytes());
    b[size_of_image_at..size_of_image_at + 4].copy_from_slice(&new_size.to_le_bytes());
    image.info.size_of_image = new_size;
    Ok(rva)
}

fn field<const N: usize>(image: &mut PreparedImage, rva: u32) -> Result<&mut [u8; N]> {
    let offset = image.info.rva_to_file_offset(rva).context("memory budget field missing")? as usize;
    image
        .bytes
        .get_mut(offset..offset + N)
        .context("incomplete memory budget field")?
        .try_into()
        .context("invalid memory budget field length")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn retail() -> Option<Vec<u8>> {
        Some(std::fs::read(std::env::var_os("VICTORY_DISPLAY_PROFILE_TEST_IMAGE")?).unwrap())
    }

    /// With the retail executable named by `VICTORY_DISPLAY_PROFILE_TEST_IMAGE`
    /// (not part of the repository): heap 2 and the total grow by the same
    /// amount, and a patched image is refused; without it, nothing is checked.
    #[test]
    fn grows_the_render_target_heap() {
        let Some(bytes) = retail() else { return };
        let mut image = victory_loader::prepare(&bytes).unwrap();
        prepare_rt_heap(&mut image, 8_000 << 20).unwrap();
        assert_eq!(u64::from_le_bytes(*field::<8>(&mut image, RT_HEAP).unwrap()), 8_000 << 20);
        assert_eq!(u64::from_le_bytes(*field::<8>(&mut image, SERIES_X_TABLE).unwrap()), STOCK_TOTAL + (8_000 << 20) - STOCK_RT_HEAP);
        // The other eight heaps are as they were.
        let fresh = victory_loader::prepare(&bytes).unwrap();
        let (mut fresh, mut patched) = (fresh, image);
        for heap in (0..9).filter(|&h| h != 2) {
            let at = SERIES_X_TABLE + 8 + heap * 8;
            assert_eq!(field::<8>(&mut fresh, at).unwrap(), field::<8>(&mut patched, at).unwrap());
        }
        assert!(prepare_rt_heap(&mut patched, 9_000 << 20).is_err());
    }

    /// With the retail executable (as above): the scene pool's count is the
    /// one asked, the four `lea`s name the new section, which is the image's
    /// last, zero-filled by the loader and big enough; the Series S count is
    /// untouched.
    #[test]
    fn grows_the_scene_pool() {
        let Some(bytes) = retail() else { return };
        let mut image = victory_loader::prepare(&bytes).unwrap();
        let before = image.info.size_of_image;
        let stock = *field::<10>(&mut image, SCENE_POOL_UNITS).unwrap();
        let units = 1_600 * 16;
        assert_eq!(prepare_scene_pool(&mut image, units).unwrap(), before);
        let now = *field::<10>(&mut image, SCENE_POOL_UNITS).unwrap();
        assert_eq!(now[..6], stock[..6]);
        assert_eq!(now[6..], units.to_le_bytes());
        assert!(image.info.size_of_image >= before + units * 8);
        for (rva, _) in UNIT_ARRAY_LEAS {
            let lea = *field::<7>(&mut image, rva).unwrap();
            let disp = i32::from_le_bytes(lea[3..].try_into().unwrap());
            assert_eq!(rva.wrapping_add(7).wrapping_add_signed(disp), before);
        }
        // Patched once, the image is no longer the stock one: refused.
        assert!(prepare_scene_pool(&mut image, units).is_err());
    }

    /// With the retail executable (as above): a section is added after the
    /// image's last one, at the image's size rounded up to the section
    /// alignment, and the next one after it.
    #[test]
    fn adds_sections_after_the_last() {
        let Some(bytes) = retail() else { return };
        let mut image = victory_loader::prepare(&bytes).unwrap();
        let before = image.info.size_of_image;
        let rva = add_section(&mut image, b".victest", 0x2345).unwrap();
        assert_eq!(rva, before);
        assert_eq!(image.info.size_of_image, before + 0x3000);
        // The next one goes after it.
        assert_eq!(add_section(&mut image, b".victwo\0", 1).unwrap(), before + 0x3000);
    }
}
