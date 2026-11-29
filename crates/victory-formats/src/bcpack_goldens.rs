//! SDK-free regressions from independently verified synthetic BC blocks.
//! See docs/bcpack.md for provenance and the importer command.

use super::*;

struct Case {
    name: &'static str,
    packed: &'static str,
    size: usize,
    hash: u64,
}

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes().chunks_exact(2).map(|pair| {
        u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
    }).collect()
}

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

#[test]
fn independent_synthetic_goldens() {
    let tables = Tables::builtin().unwrap();
    let groups: [&[Case]; 7] = [
        include!("bcpack_goldens/bc1.rs"),
        include!("bcpack_goldens/bc2.rs"),
        include!("bcpack_goldens/bc3.rs"),
        include!("bcpack_goldens/bc4.rs"),
        include!("bcpack_goldens/bc5.rs"),
        include!("bcpack_goldens/bc6.rs"),
        include!("bcpack_goldens/bc7.rs"),
    ];
    let mut count = 0;
    for (bc, cases) in (1..=7).zip(groups) {
        for case in cases {
            let packed = hex(case.packed);
            let mut guarded = vec![0xa5; case.size + 32];
            let output = &mut guarded[16..16 + case.size];
            decode(bc, &packed, output, &tables).expect(case.name);
            assert_eq!(fnv(output), case.hash, "{}", case.name);
            assert!(guarded[..16].iter().chain(&guarded[16 + case.size..]).all(|&b| b == 0xa5));
            if case.name.ends_with("-request") {
                for cut in [0, 1, packed.len() / 2] {
                    assert!(decode(bc, &packed[..cut], &mut guarded[16..16 + case.size], &tables).is_err(),
                            "{} truncated at {cut}", case.name);
                }
                let mut padded = packed.clone();
                padded.extend([0; 8]);
                decode(bc, &padded, &mut guarded[16..16 + case.size], &tables).unwrap();
                assert_eq!(fnv(&guarded[16..16 + case.size]), case.hash);
                padded.push(0xff);
                assert!(decode(bc, &padded, &mut guarded[16..16 + case.size], &tables).is_err());
            }
            count += 1;
        }
    }
    assert_eq!(count, 1076);
}
