# Windows DirectStorage staging reader

Select the reader with `VICTORY_DSTORAGE_IO=windows`. The runner uses `handles` when no mode is specified. Native reads are restricted to Rust-owned `Vec` staging for compressed file sources. Native file and runtime initialization is lazy: raw-only files never open or initialize the native bridge. Raw or page-mapped guest destinations always use the original Win32 path and its guarded-memory retry behavior. Existing zlib/BCPack decoding and guest-copy logic remain in place.

For a future packaged test, put all three x64 DLLs next to the **runner executable**, not merely the launcher: the locally compiled `victory-dstorage-bridge.dll`, plus Microsoft's signed `dstorage.dll` and `dstoragecore.dll` from the official DirectStorage SDK 1.4.0. The bridge finds the original file's final path and checks volume and file ID after reopening. A missing bridge/runtime or completed native error falls back to Win32. The bridge's dependencies in this build are `DSTORAGE.dll` and Windows `KERNEL32.dll`.

Build with Visual Studio x64 developer tools and DirectStorage SDK 1.4.0:

```
cl /std:c++17 /EHsc /LD bridge.cpp /I <sdk>\native\include /link /LIBPATH:<sdk>\native\lib\x64 dstorage.lib /OUT:victory-dstorage-bridge.dll
cargo test --offline -j 1 -p victory-hle --lib --no-run
```

Selectively run the ignored `native_dispatch_reads_and_falls_back_on_end_of_file`, `native_dispatch_concurrent_reads_match`, and `native_only_reads_owned_compressed_source` tests with the genuine bridge and official runtime beside the test executable. Run `native_dispatch_falls_back_after_simulated_stall` in a separate process and directory containing a bridge compiled **only for the test** with `/DVICTORY_DS_TEST_STALL /DVICTORY_DS_TIMEOUT_MS=100`; never ship that test build. The guest guard test is `a_read_into_memory_guarded_for_a_moment_is_tried_again`.

The actual crate tests passed in fresh subprocesses with the current bridge: absent DLL fallback, native read and short/beyond-EOF behavior, 200 reads across four threads, native-only-owned-versus-guest routing verified by counters, transient guest page guard retry, and simulated timeout/fallback followed by refusing new native opens. The guest guard test covers a controlled temporary read-only page, not all GPU races. The simulated stall does not prove behavior during a real hardware failure. An earlier upstream revision with the same bridge confirmed native reads in gameplay. A controlled game performance comparison and asset parity remain unverified.

At normal info level, the runtime logs successful initialization, the first successful native read, and cumulative native attempt/success/fallback and guest-Win32 counts at most approximately once per minute while storage jobs complete. Completion snapshots report native success and fallback counts at specific completed-attempt totals. See [snapshot diagnostics](SNAPSHOT_DIAGNOSTICS.md). Requests larger than 16 MiB go straight to Win32.

A native request writes to bridge-owned memory, copying to the owned Rust staging Vec only after successful completion. A status wait over five seconds disables new native opens and reads, quarantining the pending queue, file reference and staging until process exit so fallback cannot cause use-after-free. By default at most four native reads are admitted concurrently. `VICTORY_DSTORAGE_NATIVE_SLOTS` optionally accepts 1–16, and `VICTORY_DSTORAGE_NATIVE_WAIT_MS` accepts 0–20; invalid values revert to 4 and 0 respectively. Across all native requests, staging is capped at 64 MiB, with a 16 MiB maximum per request; excess/larger requests fall back to Win32. Queue/runtime overhead and caller-owned buffers are additional. The bridge waits on a queue completion event. It copies staged bytes only after status confirms a successful read. The deadline starts after submission: factory initialization, OpenFile, Submit or a broken runtime can still block. An affected file handle and pending resources remain held until exit. Do not deploy or enable until real-game parity, error handling, performance and shutdown are reviewed.

The tested SDK package SHA-256 is `0838E7F71B14ACFBD1AC7ECC5E943F6C95E4F4E679E8A67F8FF6E7C102414321`. Microsoft DLL hashes: `dstorage.dll` `7F8D110FFF4AABA15BA50135DAF0584FAA098942DC24F5853ABFC66BD617E19D`; `dstoragecore.dll` `7A5D3C9B5DEE9AC9AC10AF6761F5BB46B498F57C45B87BFA50AAF95210490CD8`. Both have valid Microsoft Authenticode signatures. Original four-slot experimental bridge SHA-256 `3BFE20C2A3DD52C330C40FCAE3AB5A6146A33597A2411A9832C661370D3FD4F9`; tunable bridge SHA-256 `384FB3833ACC89FC0EB001C1DA521A6B7399E377D1B9D2EF538A091A9F6076F8` (local unsigned builds).

## Saturation versus failures

`ERROR_BUSY` means the native concurrency slots are full and causes an ordinary Win32 fallback; its first occurrence is informational and does not suppress later error messages. The cumulative counters separate busy, timeout, abort, other errors and all fallbacks. Timeout, abort and other native errors each have an independent first-occurrence warning. E_ABORT can represent either a runtime cancellation or native shutdown after a timeout and is reported as ambiguous rather than assuming the cause.

The ignored `native_busy_does_not_hide_later_failures` test requires a test-only bridge compiled with `/DVICTORY_DS_TEST_BUSY_THEN_FAILURES`, in a separate directory. Its fake busy, error, timeout and abort sequence verifies matching Win32 fallback bytes, separate counters, and actual INFO/WARN log output in one fresh process. Never ship the injected bridge.

## Synthetic saturation experiment

A cache-hot 4 MiB test file, 12 threads, 100 varied 64 KiB reads per thread, three randomized runs per configuration, produced these medians. It is synthetic, does not include guest decompression or game I/O, and is not a frame-rate result.

| Slots | Wait | Elapsed | p95/read | Native successes | Busy fallbacks |
|---:|---:|---:|---:|---:|---:|
| 4 | 0 ms | 217 ms | 2.12 ms | 400 | 800 |
| 8 | 0 ms | 228 ms | 2.97 ms | 800 | 400 |
| 12 | 0 ms | 219 ms | 2.48 ms | 1200 | 0 |
| 4 | 2 ms | 559 ms | 15.96 ms | 1003 | 197 |
| 8 | 2 ms | 363 ms | 9.97 ms | 1144 | 56 |

The 12-slot setting reduced busy responses in this synthetic scenario without improving median completion time; retain the 4-slot default and evaluate 12/0 only in a controlled game A/B. The 2 ms wait increased total and tail latency, so it is not recommended from this data. In three forced-stall tests at 16 slots with five 16 MiB requests, peak observed native staging was 64 MiB and at least one request correctly returned busy. Configuration parsing and 21 actual-crate regression runs also passed. Logs: `tunable-benchmark.log`, `tunable-budget.log`, `tunable-regression.log` (local and ignored by Git). Timeout still starts after `Submit`; factory/OpenFile/Submit remain unbounded in a broken runtime.

An event-driven completion follow-up used the same synthetic 1,200-read workload. At four slots, median elapsed time across three runs per version was 209 ms with polling and 31 ms with events. Each run completed 400 native reads and 800 Win32 fallbacks for busy slots, with zero other errors.
