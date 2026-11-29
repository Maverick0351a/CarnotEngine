//! `VICTORY_SKIP_TO_IIS=1` (off without it): the title's own `-skipToIIS`
//! switch, on without a command line.
//!
//! What the title does (game_scarlett_master.exe 1.0.2.1, image offsets):
//! +0x2216220 runs at start with argc and argv, and sets the byte at
//! +0x74fc238 when argv[1] starts with `-skipToIIS`. Its one reader, the
//! scene playback update at +0x2348ed0, plays each scene marked for it
//! (bit 0 of its byte +0x7c) at rate 100 (the float at +0x6159c58), so the
//! opening scenes run through in a moment. VIctory hands the title no
//! command line, so here the argc test becomes the store: the flag is set
//! every launch and the function returns.
//!
//! `VICTORY_SKIP_TO_IIS=all` also drops the bit 0 test at both places the
//! update reads it (+0x2348f7b and +0x2348fdb), so every scene it plays runs
//! at rate 100, marked or not.

/// +0x2216220 from +0x221625c: `cmp ecx, 2 ; jl end ; mov rcx, [rdx+8]`.
pub const ARGV_TEST: u32 = 0x221625c;
pub const ARGV_TEST_BYTES: [u8; 9] = [0x83, 0xf9, 0x02, 0x7c, 0x22, 0x48, 0x8b, 0x4a, 0x08];

/// The switch byte and the function's epilogue.
pub const SKIP_FLAG: u32 = 0x74fc238;
pub const EPILOGUE: u32 = 0x2216283;

/// `test byte [rsi+0x7c], 1 ; je +0x10`, before each rate 100 call.
pub const MARK_TESTS: [u32; 2] = [0x2348f7b, 0x2348fdb];
pub const MARK_TEST_BYTES: [u8; 6] = [0xf6, 0x46, 0x7c, 0x01, 0x74, 0x10];

/// `mov byte [flag], 1 ; jmp epilogue`, nine bytes like the test it replaces.
pub fn set_flag_code() -> Vec<u8> {
    let at = ARGV_TEST;
    let mut c = vec![0xc6, 0x05];
    c.extend(((SKIP_FLAG as i64 - (at + 7) as i64) as i32).to_le_bytes());
    c.push(1);
    c.extend([0xeb, (EPILOGUE - (at + 9)) as u8]);
    c
}

/// The patches `setting` asks for (`1` or `all`), as (rva, old, new).
pub fn patches(setting: &str) -> Vec<(u32, Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    if setting != "1" && setting != "all" {
        return out;
    }
    out.push((ARGV_TEST, ARGV_TEST_BYTES.to_vec(), set_flag_code()));
    if setting == "all" {
        for at in MARK_TESTS {
            let mut code = MARK_TEST_BYTES.to_vec();
            code[4..].fill(0x90);
            out.push((at, MARK_TEST_BYTES.to_vec(), code));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_store_is_the_titles_own() {
        assert_eq!(set_flag_code(), [0xc6, 0x05, 0xd5, 0x5f, 0x2e, 0x05, 0x01, 0xeb, 0x1e]);
        assert_eq!(set_flag_code().len(), ARGV_TEST_BYTES.len());
        // The jl in the bytes replaced goes to the same epilogue.
        assert_eq!(ARGV_TEST + 5 + ARGV_TEST_BYTES[4] as u32, EPILOGUE);
    }

    #[test]
    fn settings() {
        assert!(patches("").is_empty());
        assert!(patches("0").is_empty());
        assert_eq!(patches("1").len(), 1);
        let all = patches("all");
        assert_eq!(all.len(), 3);
        assert_eq!(all[1].2, [0xf6, 0x46, 0x7c, 0x01, 0x90, 0x90]);
    }
}
