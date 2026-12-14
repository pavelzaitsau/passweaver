# Known issues

This file lists nine confirmed defects in Passweaver. All nine are resolved on
branch `pavelzaitsau/verify-pcap-packets`. Each entry keeps the original problem
and records the resolution and the test that locks it. Three limitations remain
open; the final section lists them.

Locations name functions, not line numbers, so they stay valid as the code moves.

## 1. Hashcat failures become `not-found`

- Severity: Critical
- Location: `passweaver/hashcat.py` (`crack`, `_recovered`), `passweaver/runner.py` (`_crack_one`, `_crack_loop`)

The runner accepted every positive Hashcat exit code as a normal result. Hashcat
v8.1.0 returned exit code 244 for an invalid hash. The CLI then returned an empty
key list. A runtime stop also marked an unfinished network as `not-found`, and a
user interrupt could become an `error` instead of `interrupted`.

Resolution: `crack()` returns a `CrackOutcome` with status, exit code, keys, and
captured stderr. Exit codes 0 and 1 are completed searches, 2 to 4 are stops, and
other codes are errors. The `--show` exit code is checked too. The crack loop
reclassifies a result to `interrupted` when a stop arrives. Tests: `CrackTests`,
`test_stopped_outcome_is_interrupted_not_miss`, `test_sigint_reclassifies_result_to_interrupted`.

## 2. Default permissions expose recovered passwords

- Severity: Critical
- Location: `passweaver/cli.py` (`main`), `passweaver/runner.py` (`_check_writable`, `_precreate_private`), `passweaver/report.py` (`_owner_only_opener`, `restrict`)

The CLI created output files with the process umask. A review found mode `0755`
on the output directory and mode `0644` on `cracked.txt` and `report.json`. Other
local users could read recovered passwords on a multi-user system.

Resolution: `main()` sets `os.umask(0o077)` at startup. The output directory is
created at mode `0700` and every result file at mode `0600`, with the mode set at
creation rather than after. The potfile is pre-created private before Hashcat
opens it. A resumed directory is tightened. Tests: `test_outputs_are_owner_only`,
`test_outputs_fresh_created_owner_only`, and the owner-only tests in `test_report.py`.

## 3. The write check deletes or truncates files

- Severity: Critical
- Location: `passweaver/runner.py` (`_check_writable`)

The write check created a fixed `.write-test` file and then deleted it. An
existing `.write-test` file was lost. A `.write-test` symbolic link truncated its
target.

Resolution: The check creates a random temporary file with `tempfile.mkstemp`
(exclusive creation) inside the output directory and removes it in a `finally`
block. It never follows a symbolic link. Tests: `WriteCheckTests`.

## 4. Hashcat changes `$HEX[]` candidates

- Severity: Critical
- Location: `passweaver/hashcat.py` (`crack`, `_recovered`, `_decode_hex_plain`)

The attack command omitted `--wordlist-autohex-disable`. Hashcat converted a
candidate such as `$HEX[70617373776f7264]` to `password`. The real `$HEX[...]`
candidate was never tested.

Resolution: The attack command adds `--wordlist-autohex-disable`. The recovered
key is read with `--outfile-format 3` (hex_plain) and decoded without changing its
bytes. A plain that Hashcat itself wrapped as `$HEX[...]` (for a colon, a control
byte, or a leading `$HEX[`) is unwrapped one layer, so the reported key matches the
candidate. Tests: `DecodeHexPlainTests`, and the `$HEX` cases in `CrackTests`.

## 5. Result writes can destroy earlier results

- Severity: High
- Location: `passweaver/report.py` (`_write_private`, `_fsync_dir`)

The runner rewrote `cracked.txt` and `report.json` after every network. A crash,
a full disk, or a failed write could leave an empty or partial file. Earlier keys
and results could be lost.

Resolution: `_write_private()` writes to a temporary file in the same directory,
flushes and fsyncs it, then replaces the old file with `os.replace`. The directory
is fsynced after the replace. Tests: `AtomicWriteTests`. See residual limitation A
for the concurrent-run case, which this fix does not cover.

## 6. PRINCE runs only on macOS ARM64

- Severity: High
- Location: `passweaver/v51engine.py` (`needs_prince`, `prince_ready`), `passweaver/runner.py` (`_preflight`, `_crack_one`), `passweaver/cli.py` (`main`)

The PRINCE manifest selects only the `ppAppleArm64.bin` executable. The `short`,
`std`, and `deep` modes start it after the protected prefix. Linux and macOS Intel
cannot run it, and the CLI did not catch the resulting `OSError`. A run could stop
without a complete report.

Resolution: `_preflight()` probes the platform and PRINCE startup before
extraction and benchmarking, and fails fast with a clear message when the binary
cannot run. A candidate-stream failure now stops and reaps Hashcat and saves a
complete report. `main()` catches `OSError`. Tests: `PreflightTests`,
`test_generator_failure_propagates_and_stops_hashcat`.

## 7. Standard tests skip report tests and dependencies are missing

- Severity: High
- Location: `run_tests.py` (`_reporting_deps_present`), `requirements-reporting.txt`

The standard test command skipped the five tests in `hybrid-v4/reporting`. A
direct run failed because NumPy and Matplotlib are missing, and no dependency file
declared either package.

Resolution: `run_tests.py` adds the reporting directory to the run when NumPy and
Matplotlib are present, and prints a skip notice when they are not.
`requirements-reporting.txt` declares and bounds both packages. Validated with the
dependencies absent (skip notice, every other root green) and present (five
reporting tests run and pass). See residual limitation B for the continuous
integration gap.

## 8. `--max-total` does not cap the whole run

- Severity: High
- Location: `passweaver/runner.py` (`run`, `_crack_loop`)

The global timer started only when cracking started. Handshake extraction and the
Hashcat benchmark ran before it, so their duration did not count against
`--max-total`.

Resolution: `run()` sets an absolute deadline before extraction and benchmarking.
The crack loop charges extraction and benchmark time against that deadline, hands
each network the remaining time as the Hashcat `--runtime`, and stops as soon as
the deadline passes. Test: `test_max_total_counts_extraction_time`. See residual
limitation C: extraction and the benchmark are not themselves interruptible, so
`--max-total` is an accounting deadline, not a hard wall-clock ceiling.

## 9. Resume loses extra keys for one ESSID

- Severity: Medium
- Location: `passweaver/report.py` (`Result`, `load_cracked`, `write_cracked`), `passweaver/runner.py` (`_crack_one`, `run`)

The first run saved only the first recovered key in `cracked.txt` and put the
other keys in a text reason field. A resume read only the first key and dropped the
rest from the new report.

Resolution: `Result` stores every key in a `psks` list. `write_cracked()` emits
one `essid\tpsk` line per key, and `load_cracked()` reads them back into an ordered,
deduplicated list per ESSID. A resume rebuilds every key. Tests:
`test_multiple_keys_recorded`, `test_resume_preserves_all_keys_for_one_essid`,
`test_write_then_load_multiple_keys`.

## Residual limitations

These three gaps remain open. Each names the defect it follows from.

- A. Concurrent runs that share one output directory still race (follows defect 5).
  Two runs with the same `-o` directory are last-writer-wins, because the writes
  are atomic but the directory has no lock. A run can overwrite another run's
  results.
- B. No continuous integration runs the reporting tests (follows defect 7). The
  repository has no CI configuration, so nothing installs
  `requirements-reporting.txt` or asserts that the reporting tests ran. On a clean
  checkout the skip notice is easy to miss, and the reporting tests can stay unrun.
- C. `--max-total` does not bound extraction or the benchmark (follows defect 8).
  Their time counts against the deadline, but neither has a timeout. A single slow
  extraction or benchmark can overrun `--max-total` in wall-clock time before
  cracking starts; cracking is then skipped and a complete report is saved.
