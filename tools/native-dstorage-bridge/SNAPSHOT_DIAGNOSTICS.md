# Completion snapshots

At info level, completed native calls produce cumulative counter snapshots at 1, 16, 64, 256, 1,024, 4,096, and each subsequent multiple of 8,192. The counter advances after the native call returns, before any Win32 fallback completes. Concurrent counter fields are approximate and can include in-flight work. A call that has not returned cannot trigger a snapshot, so this does not diagnose a hang by itself.

The optional bridge export reports its effective slot count, wait setting, and native staging budget at initialization. Older bridge DLLs continue to load and explicitly report that their effective limits are unavailable. Default settings are unchanged.

The ignored `native_snapshots_and_effective_limits_are_reported` crate test checks thresholds 1 through 256 with a new DLL and verifies that a legacy DLL still reads correctly with unavailable limits. It and the other focused checks passed in 27 fresh-process regression runs; see the local ignored `snapshot-regression.log`. These are synthetic read tests, not a comparison of game performance or visual parity.
