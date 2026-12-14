# Known issues

This file lists three open limitations in Passweaver. Locations name functions instead of line numbers.

## Concurrent runs can overwrite results

- Location: `passweaver/report.py` (`_write_private`)

Two runs that share one `-o` directory use last-writer-wins behavior. Atomic writes prevent partial files, but the directory has no lock. One run can overwrite another run's results.

Use a separate output directory for each run.

## Reporting tests can stay unrun

- Location: `run_tests.py` (`_reporting_deps_present`), `requirements-reporting.txt`

The repository has no continuous integration configuration. The standard test command skips reporting tests when NumPy or Matplotlib is absent. A clean checkout can miss reporting failures.

Install `requirements-reporting.txt` and check the test output for a reporting skip notice.

## The time cap does not interrupt extraction or benchmarking

- Location: `passweaver/runner.py` (`run`, `_resolve_rate`, `_crack_loop`), `passweaver/extract.py` (`run_hcx`), `passweaver/hashcat.py` (`benchmark`)

`run()` sets an absolute deadline before extraction and benchmarking. Both stages count against `--max-total`, but neither subprocess has a timeout.

A slow extraction or benchmark can overrun the wall-clock cap before cracking starts. The crack loop then skips cracking and saves a complete report.
