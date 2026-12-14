import json
import os
import signal
import stat
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

import deps
import discover
import extract
import hashcat
import runner
import v51engine


def make_network(essid):
    net = extract.Network(essid)
    net.add('LINE:' + essid, 'aabbccddeeff', essid.lower() + '.pcap')
    return net


def make_args(outdir, **over):
    base = dict(files=['x'], time='std', version='v5.1', rate=50000, lang=None,
                venue=None, address=None, jobs=1, outdir=str(outdir), max_total=None,
                workload=3, keep=False, fresh=False, list=False, dry_run=False,
                yes=True, interactive=True, progress=False, progress_interval=15)
    base.update(over)
    return Namespace(**base)


def _candidates(*_a, **_k):
    return (c for c in ['a', 'b', 'c'])


def _outcome(keys, status='completed', code=0, detail=''):
    return hashcat.CrackOutcome(status, code, keys, detail)


def _crack(_bin, lines, candidates, _pot, workload=3, runtime=None, on_proc=None):
    close = getattr(candidates, 'close', None)
    if close:
        close()
    essid = lines[0].split(':', 1)[1]
    return _outcome(['homepass123']) if essid == 'Home' else _outcome([])


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.networks = {'Home': make_network('Home'), 'Guest': make_network('Guest')}
        self.out = []
        self._patchers = [
            mock.patch.object(deps, 'find_hcx', lambda: 'hcx'),
            mock.patch.object(deps, 'find_hashcat', lambda: 'hashcat'),
            mock.patch.object(discover, 'resolve', lambda files: ([Path('cap.pcap')], [])),
            mock.patch.object(extract, 'collect', lambda *a, **k: (self.networks, [])),
            mock.patch.object(v51engine, 'budget_for', lambda rate, until: 180000),
            mock.patch.object(v51engine, 'prince_ready', lambda: (True, '')),
            mock.patch.object(v51engine, 'candidate_stream', _candidates),
            mock.patch.object(hashcat, 'crack', _crack),
            mock.patch.object(hashcat, 'benchmark', lambda *a, **k: 50000),
        ]
        for patcher in self._patchers:
            patcher.start()

    def tearDown(self):
        for patcher in self._patchers:
            patcher.stop()

    def _run(self, outdir, **over):
        return runner.run(make_args(outdir, **over), out=self.out.append, ask=lambda _p: 'y')

    def test_full_run_cracks_and_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = self._run(tmp)
            self.assertEqual(code, 0)
            cracked = (Path(tmp) / 'cracked.txt').read_text()
            self.assertIn('Home\thomepass123', cracked)
            doc = json.loads((Path(tmp) / 'report.json').read_text())
            by = {n['essid']: n for n in doc['networks']}
            self.assertEqual(by['Home']['status'], 'cracked')
            self.assertEqual(by['Guest']['status'], 'not-found')

    def test_outputs_are_owner_only(self):
        old = os.umask(0o022)                    # loose umask: perms must come from chmod
        try:
            with tempfile.TemporaryDirectory() as tmp:
                outdir = Path(tmp) / 'out'
                outdir.mkdir(mode=0o777)
                os.chmod(outdir, 0o777)          # a reused, world-readable directory
                for name in ('cracked.txt', 'report.json', 'passweaver.potfile'):
                    (outdir / name).write_text('stale')
                    os.chmod(outdir / name, 0o644)   # world-readable leftovers
                self._run(outdir)
                self.assertEqual(stat.S_IMODE(os.stat(outdir).st_mode), 0o700)
                for name in ('cracked.txt', 'report.json', 'passweaver.potfile'):
                    mode = stat.S_IMODE(os.stat(outdir / name).st_mode)
                    self.assertEqual(mode, 0o600, name)
        finally:
            os.umask(old)

    def test_outputs_fresh_created_owner_only(self):
        # With restrict neutered, 0600 on fresh files can only come from the
        # create-at-mode opener (cracked.txt/report.json) and _precreate_private
        # (potfile), pinning the window-closers added for F1/F3.
        old = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as tmp, \
                    mock.patch.object(runner.report, 'restrict', lambda _p: None):
                outdir = Path(tmp) / 'out'
                self._run(outdir)
                for name in ('cracked.txt', 'report.json', 'passweaver.potfile'):
                    mode = stat.S_IMODE(os.stat(outdir / name).st_mode)
                    self.assertEqual(mode, 0o600, name)
        finally:
            os.umask(old)

    def test_resume_skips_already_cracked(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'cracked.txt').write_text('Home\talready-known\n')
            seen = []
            with mock.patch.object(
                    hashcat, 'crack',
                    lambda _b, lines, c, _p, workload=3, runtime=None, on_proc=None:
                    (c.close() if hasattr(c, 'close') else None) or
                    seen.append(lines[0]) or _outcome([])):
                self._run(tmp)
            self.assertTrue(all('Home' not in s for s in seen))
            self.assertTrue(any('Guest' in s for s in seen))

    def test_fresh_ignores_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'cracked.txt').write_text('Home\talready-known\n')
            self._run(tmp, fresh=True)
            doc = json.loads((Path(tmp) / 'report.json').read_text())
            home = next(n for n in doc['networks'] if n['essid'] == 'Home')
            self.assertEqual(home['psk'], 'homepass123')

    def test_dry_run_skips_cracking(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(hashcat, 'crack',
                                   side_effect=AssertionError('must not crack')):
                code = self._run(tmp, dry_run=True)
            self.assertEqual(code, 0)
            self.assertTrue(any('dry run' in line for line in self.out))

    def test_list_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = self._run(tmp, list=True)
            self.assertEqual(code, 0)
            self.assertTrue(any('networks (2)' in line for line in self.out))

    def test_non_interactive_without_yes_aborts(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(runner.RunError):
                self._run(tmp, yes=False, interactive=False)

    def test_context_maps_lang_to_country(self):
        context = runner._context('Home', make_args('/tmp', lang='pl'))
        self.assertEqual(context['country'], 'PL')
        self.assertEqual(context['ssid'], 'Home')

    def test_no_networks_errors(self):
        self.networks.clear()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(runner.RunError):
                self._run(tmp)

    def test_hashcat_error_reports_and_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(hashcat, 'crack',
                                   side_effect=hashcat.HashcatError('no device')):
                code = self._run(tmp)
            self.assertEqual(code, 1)
            doc = json.loads((Path(tmp) / 'report.json').read_text())
            self.assertTrue(all(n['status'] == 'error' for n in doc['networks']))

    def test_error_exit_code_reports_error_not_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                    hashcat, 'crack',
                    lambda _b, lines, c, _p, workload=3, runtime=None, on_proc=None:
                    (c.close() if hasattr(c, 'close') else None) or
                    _outcome([], status='error', code=244, detail='No hashes loaded')):
                code = self._run(tmp)
            self.assertEqual(code, 1)
            doc = json.loads((Path(tmp) / 'report.json').read_text())
            self.assertTrue(all(n['status'] == 'error' for n in doc['networks']))

    def test_stopped_outcome_is_interrupted_not_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                    hashcat, 'crack',
                    lambda _b, lines, c, _p, workload=3, runtime=None, on_proc=None:
                    (c.close() if hasattr(c, 'close') else None) or
                    _outcome([], status='stopped', code=2)):
                code = self._run(tmp)
            self.assertEqual(code, 0)
            doc = json.loads((Path(tmp) / 'report.json').read_text())
            self.assertTrue(all(n['status'] == 'interrupted' for n in doc['networks']))

    def test_max_total_counts_extraction_time(self):
        # A fake clock: extraction burns 70s of a 60s cap, so cracking must be
        # skipped entirely. The old code started the timer inside the crack loop,
        # so extraction time went uncounted and cracking would still run.
        clock = type('Clock', (), {'t': 1000.0})()

        def slow_collect(*_a, **_k):
            clock.t += 70
            return (self.networks, [])

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(runner.time, 'monotonic', lambda: clock.t), \
                mock.patch.object(extract, 'collect', slow_collect), \
                mock.patch.object(hashcat, 'crack',
                                  side_effect=AssertionError('must not crack past the cap')):
            code = self._run(tmp, max_total='1m')
            self.assertEqual(code, 0)
            doc = json.loads((Path(tmp) / 'report.json').read_text())
            self.assertTrue(doc['networks'])
            self.assertTrue(all(n['status'] == 'skipped' for n in doc['networks']))
            self.assertTrue(all('time-cap' in (n.get('reason') or '') for n in doc['networks']))

    def test_generator_oserror_becomes_error_and_saves_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(hashcat, 'crack',
                                   side_effect=OSError('PRINCE cannot run')):
                code = self._run(tmp)
            self.assertEqual(code, 1)
            doc = json.loads((Path(tmp) / 'report.json').read_text())
            self.assertTrue(all(n['status'] == 'error' for n in doc['networks']))

    def test_sigint_reclassifies_result_to_interrupted(self):
        class _Dummy:
            def poll(self):
                return None

            def terminate(self):
                pass

        def _crack_then_interrupt(_b, lines, c, _p, workload=3, runtime=None, on_proc=None):
            if hasattr(c, 'close'):
                c.close()
            if on_proc is not None:
                on_proc(_Dummy())
            signal.raise_signal(signal.SIGINT)   # drives runner's installed handler
            # Return a signal-crash 'error' so _crack_one yields 'error', not
            # 'interrupted'. Then only the loop's stop reclassification can make
            # the result 'interrupted', which pins that branch.
            return _outcome([], status='error', code=-9, detail='killed by signal 9')

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(hashcat, 'crack', _crack_then_interrupt):
                code = self._run(tmp)
            self.assertEqual(code, 0)            # a clean interrupt is not an error
            doc = json.loads((Path(tmp) / 'report.json').read_text())
            statuses = {n['essid']: n['status'] for n in doc['networks']}
            self.assertIn('interrupted', statuses.values())
            self.assertNotIn('error', statuses.values())
            self.assertNotIn('not-found', statuses.values())

    def test_multiple_keys_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                    hashcat, 'crack',
                    lambda _b, lines, c, _p, workload=3, runtime=None, on_proc=None:
                    _outcome((c.close() or ['one', 'two']) if lines[0].endswith('Home')
                             else [])):
                self._run(tmp)
            doc = json.loads((Path(tmp) / 'report.json').read_text())
            home = next(n for n in doc['networks'] if n['essid'] == 'Home')
            self.assertEqual(home['psk'], 'one')
            self.assertEqual(home['psks'], ['one', 'two'])
            cracked = (Path(tmp) / 'cracked.txt').read_text()
            self.assertIn('Home\tone', cracked)
            self.assertIn('Home\ttwo', cracked)

    def test_resume_preserves_all_keys_for_one_essid(self):
        with tempfile.TemporaryDirectory() as tmp:
            # First run finds two keys for Home.
            with mock.patch.object(
                    hashcat, 'crack',
                    lambda _b, lines, c, _p, workload=3, runtime=None, on_proc=None:
                    _outcome((c.close() or ['one', 'two']) if lines[0].endswith('Home')
                             else [])):
                self._run(tmp)
            # Second run resumes; Home is skipped but both keys must survive.
            seen = []
            with mock.patch.object(
                    hashcat, 'crack',
                    lambda _b, lines, c, _p, workload=3, runtime=None, on_proc=None:
                    (c.close() if hasattr(c, 'close') else None) or
                    seen.append(lines[0]) or _outcome([])):
                self._run(tmp)
            self.assertTrue(all('Home' not in s for s in seen))   # Home not recracked
            doc = json.loads((Path(tmp) / 'report.json').read_text())
            home = next(n for n in doc['networks'] if n['essid'] == 'Home')
            self.assertEqual(home['psks'], ['one', 'two'])


class PreflightTests(unittest.TestCase):
    def test_blocks_when_prince_unavailable(self):
        args = Namespace(time='std')                 # 3600s > 600, needs PRINCE
        with mock.patch.object(v51engine, 'prince_ready',
                               lambda: (False, 'PRINCE binary cannot run here')):
            with self.assertRaises(runner.RunError):
                runner._preflight(args)

    def test_allows_when_prince_ready(self):
        args = Namespace(time='deep')
        with mock.patch.object(v51engine, 'prince_ready', lambda: (True, '')):
            runner._preflight(args)     # must not raise

    def test_skips_prince_check_for_low_modes(self):
        args = Namespace(time='quick')               # 600s, PRINCE not reached
        def _boom():
            raise AssertionError('must not probe PRINCE for a sub-protected mode')
        with mock.patch.object(v51engine, 'prince_ready', _boom):
            runner._preflight(args)


class WriteCheckTests(unittest.TestCase):
    def test_preserves_existing_file_named_write_test(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp)
            victim = outdir / '.write-test'          # the old hardcoded probe name
            victim.write_text('do not delete me')
            runner._check_writable(outdir)
            self.assertTrue(victim.exists())
            self.assertEqual(victim.read_text(), 'do not delete me')

    def test_does_not_follow_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp) / 'out'
            outdir.mkdir()
            target = Path(tmp) / 'secret'
            target.write_text('precious bytes')
            link = outdir / '.write-test'
            link.symlink_to(target)
            runner._check_writable(outdir)
            self.assertTrue(link.is_symlink())       # link untouched
            self.assertEqual(target.read_text(), 'precious bytes')  # target not truncated

    def test_leaves_no_probe_behind(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = Path(tmp) / 'out'
            runner._check_writable(outdir)
            self.assertEqual(list(outdir.iterdir()), [])


class ProgressTests(unittest.TestCase):
    def test_emit_reports_percent_elapsed_and_eta(self):
        lines = []
        runner._emit_progress(lines.append, done=45000, budget=180000,
                              start=0.0, now=30.0)
        line = lines[0]
        self.assertIn('25.0%', line)
        self.assertIn('45.0k/180.0k cand', line)
        self.assertIn('elapsed 30s', line)
        self.assertIn('eta', line)

    def test_emit_caps_percent_at_100(self):
        lines = []
        runner._emit_progress(lines.append, done=200000, budget=180000,
                              start=0.0, now=10.0)
        self.assertIn('100.0%', lines[0])

    def test_progress_passes_candidates_through(self):
        out = []
        wrapped = runner._progress(iter(['a', 'b', 'c']), budget=3, out=out.append,
                                   interval=10_000)
        self.assertEqual(list(wrapped), ['a', 'b', 'c'])

    def test_progress_closes_source_on_early_close(self):
        # hashcat cracks and exits: the wrapper is closed mid-stream, and the
        # GeneratorExit must propagate to the inner stream's finally.
        closed = {'hit': False}

        def source():
            try:
                while True:
                    yield 'x'
            finally:
                closed['hit'] = True

        gen = runner._progress(source(), budget=100, out=lambda _l: None,
                               interval=10_000)
        next(gen)
        next(gen)
        gen.close()                      # mid-stream close, not exhaustion
        self.assertTrue(closed['hit'])

    def test_progress_prints_on_interval(self):
        out = []
        with mock.patch.object(runner.time, 'monotonic',
                               side_effect=[0.0, 20.0, 40.0]):
            list(runner._progress(iter(['a', 'b']), budget=2, out=out.append,
                                  interval=15))
        self.assertEqual(len(out), 2)    # one per iteration; done==reported, no final

    def test_progress_emits_final_line_for_short_run(self):
        out = []
        list(runner._progress(iter(['a', 'b']), budget=10, out=out.append,
                              interval=10_000))
        self.assertEqual(len(out), 1)    # interval never elapsed; finally still reports
        self.assertIn('2/10 cand', out[0])

    def test_emit_budget_zero_is_safe(self):
        out = []
        runner._emit_progress(out.append, done=0, budget=0, start=0.0, now=5.0)
        self.assertIn('0.0%', out[0])
        self.assertIn('eta 0s', out[0])

    def test_emit_overshoot_caps_percent_and_zero_eta(self):
        out = []
        runner._emit_progress(out.append, done=250000, budget=180000,
                              start=0.0, now=10.0)
        self.assertIn('100.0%', out[0])
        self.assertIn('eta 0s', out[0])

    def test_crack_one_emits_progress_through_outcome_path(self):
        # Integration: _progress wrapped around the real _crack_one/Outcome flow,
        # not in isolation. A consuming crack drains the candidates so the wrapper
        # counts and emits, then returns a CrackOutcome.
        network = make_network('Home')
        args = make_args('/tmp', progress=True, progress_interval=0)
        out = []

        def consuming_crack(_bin, lines, candidates, _pot, workload=3,
                            runtime=None, on_proc=None):
            list(candidates)                 # pull all: drives _progress counting
            return _outcome([], status='completed')

        with mock.patch.object(v51engine, 'candidate_stream',
                               lambda ctx, rate, until: iter(['a', 'b', 'c'])), \
                mock.patch.object(hashcat, 'crack', consuming_crack):
            result = runner._crack_one('hc', args, network, rate=1, until=120,
                                       budget=3, potfile=Path('/tmp/pot'),
                                       runtime=None, out=out.append,
                                       on_proc=lambda _p: None)
        self.assertEqual(result.status, 'not-found')
        self.assertTrue(any('cand' in line for line in out))   # progress emitted


if __name__ == '__main__':
    unittest.main()
