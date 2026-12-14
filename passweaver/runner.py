"""Tie the stages together: discover, extract, plan, confirm, crack, report."""
import hashlib
import os
import signal
import sys
import tempfile
import time
from pathlib import Path

from contextlib import closing

import deps
import discover
import v51engine as engine
import extract
import hashcat
import planning
import report


class RunError(Exception):
    """A run could not proceed; the message is shown to the user."""


def _default_outdir():
    return Path('passweaver-run-{}'.format(time.strftime('%Y%m%d-%H%M%S')))


def _secure_dir(path):
    """Set a directory to owner-only (0700). Silent if it is absent."""
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _precreate_private(path):
    """Create an empty owner-only file, or tighten a pre-existing one, to 0600.

    hashcat opens the potfile itself and would otherwise create it under the
    process umask. Creating it 0600 up front means recovered keys are never in a
    world-readable file, even for a caller that did not set the umask. O_APPEND
    keeps a resumed potfile's existing hits.
    """
    try:
        os.close(os.open(str(path), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600))
    except OSError:
        pass
    report.restrict(path)


def _check_writable(outdir):
    try:
        # The directory holds recovered passphrases. Create it owner-only (mode
        # is applied at creation, so a fresh directory is never briefly group or
        # world readable), and chmod an old one reused by a resume. mkdir mode is
        # masked by the umask, but 0700 keeps every owner bit under any umask.
        outdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _secure_dir(outdir)
        # Probe writability with a uniquely named file created exclusively
        # (O_CREAT | O_EXCL, via mkstemp). A fixed name like '.write-test' would
        # delete a real file of that name on cleanup, and truncate the target if
        # it were a symlink; a random exclusive create never touches either.
        fd, probe = tempfile.mkstemp(prefix='.write-test-', dir=str(outdir))
        try:
            os.close(fd)
        finally:
            os.unlink(probe)
    except OSError as exc:
        raise RunError('output directory not writable: {}'.format(exc))


def _context(essid, args):
    context = {'ssid': essid}
    if getattr(args, 'lang', None):
        context['country'] = engine.country_for(args.lang)
    for name in ('venue', 'address'):
        value = getattr(args, name, None)
        if value:
            context[name] = value
    return context


def _preflight(args):
    """Fail fast if the chosen time mode needs PRINCE and it cannot run here.

    Checked before extraction and benchmarking so an incompatible platform does
    not pay for the whole protected prefix before hitting an OSError deep in
    candidate generation.
    """
    until = planning.TIME_MODES[args.time]
    if not engine.needs_prince(until):
        return
    ready, reason = engine.prince_ready()
    if not ready:
        raise RunError('{}. Use -t test or -t quick, which skip PRINCE, '
                       'or run on macOS ARM64.'.format(reason))


def run(args, out=print, ask=input):
    """Execute a full run. Returns a process exit code."""
    hcx = deps.find_hcx()
    _preflight(args)

    # The wall-clock cap covers the WHOLE run, so the clock starts here, before
    # extraction and benchmarking, not when cracking begins. Time those stages
    # spend is charged against the cap, and the deadline is absolute.
    run_start = time.monotonic()
    max_total = planning.parse_duration(args.max_total) if args.max_total else None
    deadline = run_start + max_total if max_total is not None else None

    captures, missing = discover.resolve(args.files)
    for pattern in missing:
        out('warning: no captures matched {!r}'.format(pattern))
    if not captures:
        raise RunError('no capture files found')
    out('captures: {}'.format(len(captures)))

    networks, skipped = extract_networks(hcx, captures, args.jobs, out)

    if args.list:
        _print_networks(networks, skipped, out)
        return 0
    if not networks:
        _print_networks(networks, skipped, out)
        raise RunError('no usable networks extracted')

    outdir = Path(args.outdir) if args.outdir else _default_outdir()
    _check_writable(outdir)
    potfile = outdir / 'passweaver.potfile'
    _precreate_private(potfile)
    cracked_path = outdir / report.CRACKED_NAME
    report_path = outdir / report.REPORT_NAME

    resumed = {} if args.fresh else report.load_cracked(cracked_path)
    pending = [essid for essid in sorted(networks) if essid not in resumed]
    results = [report.Result(essid, 'cracked', psks=resumed[essid],
                             sources=networks[essid].sources, bssids=networks[essid].bssids)
               for essid in sorted(networks) if essid in resumed]
    if resumed:
        out('resuming: {} network(s) already cracked, skipped'.format(len(resumed)))

    until = planning.TIME_MODES[args.time]
    rate = _resolve_rate(args, potfile, out)
    budget = engine.budget_for(rate, until)
    plan = planning.Plan(len(pending), args.time, until, rate, budget, max_total)

    out('')
    out(plan.render())

    if args.dry_run:
        out('dry run: no cracking performed')
        _finalize(report_path, cracked_path, args, rate, results,
                  [report.Result(e, 'skipped', reason='dry-run',
                                 sources=networks[e].sources) for e in pending], skipped)
        return 0
    if not pending:
        out('nothing to do: every network already cracked')
        _finalize(report_path, cracked_path, args, rate, results, [], skipped)
        return 0
    if not _confirm(args, out, ask):
        raise RunError('aborted by user')

    code = _crack_loop(args, networks, pending, rate, until, budget, deadline,
                       potfile, results, report_path, cracked_path, skipped, out)
    _finalize(report_path, cracked_path, args, rate, results, [], skipped)
    out(report.summary(results, skipped))
    out('output: {}'.format(outdir))
    return code


def extract_networks(hcx, captures, jobs, out):
    out('extracting handshakes ...')
    networks, skipped = extract.collect(hcx, captures, jobs=jobs)
    out('networks: {} · skipped captures: {}'.format(len(networks), len(skipped)))
    return networks, skipped


def _resolve_rate(args, potfile, out):
    if args.rate is not None:
        return int(args.rate)
    hashcat_bin = deps.find_hashcat()
    out('benchmarking hashcat (-m 22000) ...')
    cache = Path.home() / '.passweaver' / 'rate.json'
    cache.parent.mkdir(parents=True, exist_ok=True)
    return hashcat.benchmark(hashcat_bin, cache_path=cache)


def _confirm(args, out, ask):
    if args.yes:
        return True
    if not args.interactive:
        raise RunError('not a terminal: re-run with --yes to proceed non-interactively')
    answer = ask('Proceed? [y/N] ')
    return answer.strip().lower() in ('y', 'yes')


def _crack_loop(args, networks, pending, rate, until, budget, deadline,
                potfile, results, report_path, cracked_path, skipped, out):
    hashcat_bin = deps.find_hashcat()
    stop = {'now': False}
    current = {'proc': None}

    def _on_sigint(signum, frame):
        if not stop['now']:
            out('\ninterrupt: stopping current network, then exiting ...')
        stop['now'] = True
        proc = current['proc']
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except (ProcessLookupError, OSError):
                pass

    previous = signal.signal(signal.SIGINT, _on_sigint)
    processed = set()
    stop_reason = 'stopped'
    try:
        for index, essid in enumerate(pending, 1):
            if stop['now']:
                stop_reason = 'interrupted'
                break
            # deadline is absolute and was set at run start, so extraction and
            # benchmarking already count against it.
            runtime = None
            if deadline is not None:
                runtime = deadline - time.monotonic()
                if runtime <= 0:
                    out('time cap reached, stopping')
                    stop_reason = 'time-cap'
                    break
            network = networks[essid]
            out('[{}/{}] {} ({} handshake lines)'.format(
                index, len(pending), essid, len(network.lines)))
            result = _crack_one(hashcat_bin, args, network, rate, until, budget,
                                potfile, runtime, out,
                                lambda p: current.__setitem__('proc', p))
            current['proc'] = None
            # A user interrupt terminates hashcat, which then exits by signal or
            # with an abort code. Whatever that looked like (not-found, stopped
            # or a signal error), the network was cut short, not finished.
            if stop['now'] and result.status != 'cracked':
                result = report.Result(network.essid, 'interrupted', reason='interrupted',
                                       sources=network.sources, bssids=network.bssids,
                                       seconds=result.seconds)
            results.append(result)
            processed.add(essid)
            report.write_cracked(cracked_path, results)
            report.write_report(report_path, _meta(args, rate), results, skipped)
            report.restrict(potfile)      # hashcat creates the potfile with its own umask
    finally:
        signal.signal(signal.SIGINT, previous)
    for essid in pending:
        if essid not in processed:
            network = networks[essid]
            results.append(report.Result(essid, 'skipped', reason=stop_reason,
                                         sources=network.sources, bssids=network.bssids))
    return 1 if any(r.status == 'error' for r in results) else 0


def _safe_name(essid):
    base = ''.join(c if (c.isalnum() or c in '-_.') else '_' for c in essid) or 'network'
    return '{}-{}'.format(base, hashlib.sha1(essid.encode('utf-8')).hexdigest()[:8])


def _tee(candidates, path):
    """Yield candidates while also writing them to a file; closes both on stop."""
    with closing(candidates):
        # Create the candidate list owner-only (it reveals the attack); the
        # opener sets 0600 at O_CREAT, restrict fixes a pre-existing file.
        with open(path, 'w', encoding='utf-8',
                  opener=report._owner_only_opener) as handle:
            report.restrict(path)
            for candidate in candidates:
                handle.write(candidate + '\n')
                yield candidate


def _emit_progress(out, done, budget, start, now):
    """Print one progress line: percent of the budget, elapsed and ETA.

    The budget is the candidate count V5.1 emits for this network, and done is
    how many have been fed so far. ETA extrapolates from the generation rate
    measured so far, so it tracks the real bottleneck (candidate generation),
    not a fixed clock.
    """
    elapsed = now - start
    if budget > 0:
        pct = min(100.0, done / budget * 100)
    else:
        pct = 0.0
    if done > 0 and done < budget:
        eta = elapsed * (budget - done) / done
    else:
        eta = 0
    out('  {:5.1f}% · {}/{} cand · elapsed {} · eta {}'.format(
        pct, planning.human_count(done), planning.human_count(budget),
        planning.human_duration(elapsed), planning.human_duration(eta)))
    # Python block-buffers stdout when it is redirected to a file or pipe, which
    # would hold every progress line until the network finishes. Flush so a log
    # or a tail shows progress live.
    try:
        sys.stdout.flush()
    except (ValueError, OSError):
        pass


def _progress(candidates, budget, out, interval):
    """Wrap a candidate stream, printing a progress line every interval seconds.

    A final line prints when the stream ends or is closed early (hashcat cracked
    the key), so a run shorter than one interval still reports, and every run
    ends on a datapoint. The finally block also closes the wrapped stream, which
    propagates GeneratorExit to _tee and the engine when hashcat exits first.
    """
    start = time.monotonic()
    last = start
    done = 0
    reported = 0
    try:
        for candidate in candidates:
            done += 1
            now = time.monotonic()
            if now - last >= interval:
                last = now
                reported = done
                _emit_progress(out, done, budget, start, now)
            yield candidate
    finally:
        # This runs while a real error (or GeneratorExit from an early crack) may
        # be propagating, so a failing out() must not shadow it: swallow any
        # error from the final line, but let GeneratorExit and KeyboardInterrupt
        # through by catching Exception only.
        if done and done != reported:
            try:
                _emit_progress(out, done, budget, start, time.monotonic())
            except Exception:
                pass
        close = getattr(candidates, 'close', None)
        if close is not None:
            close()


def _crack_one(hashcat_bin, args, network, rate, until, budget, potfile, runtime, out, on_proc):
    began = time.monotonic()
    candidates = engine.candidate_stream(_context(network.essid, args), rate, until)
    if args.keep:
        candidates = _tee(candidates, potfile.parent / ('cand-' + _safe_name(network.essid) + '.txt'))
    if getattr(args, 'progress', False):
        candidates = _progress(candidates, budget, out, args.progress_interval)
    try:
        outcome = hashcat.crack(hashcat_bin, network.lines, candidates, potfile,
                                workload=args.workload, runtime=runtime, on_proc=on_proc)
    except (hashcat.HashcatError, OSError) as exc:
        # HashcatError: hashcat could not start/read. OSError: the candidate
        # generator subprocess (e.g. PRINCE) failed mid-run. Either way record an
        # error for this network and carry on, so the run still saves a report.
        close = getattr(candidates, 'close', None)
        if close is not None:
            close()
        out('  error: {}'.format(exc))
        return report.Result(network.essid, 'error', reason=str(exc),
                             sources=network.sources, bssids=network.bssids)
    seconds = round(time.monotonic() - began, 1)
    keys = outcome.keys
    if keys:
        if len(keys) > 1:
            out('  cracked: {} (+{} more)'.format(keys[0], len(keys) - 1))
        else:
            out('  cracked: {}'.format(keys[0]))
        # Every key is kept in psks, so a resume preserves all of them.
        return report.Result(network.essid, 'cracked', psks=keys,
                             sources=network.sources, bssids=network.bssids, seconds=seconds)
    if outcome.status == 'error':
        detail = outcome.detail or 'hashcat exited with code {}'.format(outcome.code)
        out('  error: {}'.format(detail))
        return report.Result(network.essid, 'error', reason=detail,
                             sources=network.sources, bssids=network.bssids, seconds=seconds)
    if outcome.status == 'stopped':
        # The search did not run to the end, so 'not found' would be a false
        # negative. Record that the network is unfinished.
        out('  stopped before the search finished (exit {})'.format(outcome.code))
        return report.Result(network.essid, 'interrupted',
                             reason='search stopped early (exit {})'.format(outcome.code),
                             sources=network.sources, bssids=network.bssids, seconds=seconds)
    out('  not found')
    return report.Result(network.essid, 'not-found', sources=network.sources,
                         bssids=network.bssids, seconds=seconds)


def _meta(args, rate):
    return {'engine': engine.VERSION, 'mode': args.time,
            'until_seconds': planning.TIME_MODES[args.time], 'rate': rate}


def _finalize(report_path, cracked_path, args, rate, results, extra, skipped):
    combined = results + extra
    report.write_cracked(cracked_path, combined)
    report.write_report(report_path, _meta(args, rate), combined, skipped)


def _print_networks(networks, skipped, out):
    out('')
    out('networks ({}):'.format(len(networks)))
    for essid in sorted(networks):
        net = networks[essid]
        out('  {} · {} handshake line(s) · {} capture(s)'.format(
            essid, len(net.lines), len(net.sources)))
    if skipped:
        out('')
        out('skipped captures ({}):'.format(len(skipped)))
        for file, reason in skipped:
            out('  {}: {}'.format(getattr(file, 'name', file), reason))
