import contextlib
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import report


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@contextlib.contextmanager
def _umask(value):
    """Force a umask so a chmod/opener test cannot pass on umask alone.

    cli.main sets umask 0o077 and never restores it, which leaks into the rest
    of the test process; a loose umask here keeps these tests load-bearing.
    """
    old = os.umask(value)
    try:
        yield
    finally:
        os.umask(old)


class ResultTests(unittest.TestCase):
    def test_as_dict_omits_empties(self):
        result = report.Result('Net', 'not-found', sources={'a.pcap'}, seconds=12.0)
        data = result.as_dict()
        self.assertEqual(data['status'], 'not-found')
        self.assertEqual(data['sources'], ['a.pcap'])
        self.assertNotIn('psk', data)
        self.assertEqual(data['seconds'], 12.0)


class CrackedRoundTripTests(unittest.TestCase):
    def test_write_then_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'cracked.txt'
            results = [
                report.Result('Home', 'cracked', psk='hunter2hunter'),
                report.Result('Empty', 'not-found'),
            ]
            report.write_cracked(path, results)
            loaded = report.load_cracked(path)
            self.assertEqual(loaded, {'Home': ['hunter2hunter']})

    def test_write_then_load_multiple_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'cracked.txt'
            report.write_cracked(path, [
                report.Result('Home', 'cracked', psks=['one', 'two']),
                report.Result('Guest', 'cracked', psk='solo'),
            ])
            self.assertEqual(report.load_cracked(path),
                             {'Home': ['one', 'two'], 'Guest': ['solo']})

    def test_load_ignores_empty_psk_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'cracked.txt'
            path.write_text('Home\there\nBroken\t\n')
            # A line with no key must not create a resumable entry.
            self.assertEqual(report.load_cracked(path), {'Home': ['here']})

    def test_load_missing_file(self):
        self.assertEqual(report.load_cracked('/no/such/file'), {})

    def test_cracked_file_fresh_is_owner_only(self):
        # Neuter restrict so a 0600 result can only come from the create-at-mode
        # opener, pinning that window-closer rather than the chmod backstop.
        with tempfile.TemporaryDirectory() as tmp, _umask(0o022), \
                mock.patch.object(report, 'restrict', lambda _p: None):
            path = Path(tmp) / 'cracked.txt'
            report.write_cracked(path, [report.Result('Home', 'cracked', psk='pw')])
            self.assertEqual(_mode(path), 0o600)

    def test_cracked_file_existing_is_tightened(self):
        with tempfile.TemporaryDirectory() as tmp, _umask(0o022):
            path = Path(tmp) / 'cracked.txt'
            path.write_text('stale')
            os.chmod(path, 0o644)                 # a world-readable leftover
            report.write_cracked(path, [report.Result('Home', 'cracked', psk='pw')])
            # The atomic mkstemp+replace relinks a fresh 0600 inode over the old
            # name, so the pre-existing file's loose mode does not carry over.
            self.assertEqual(_mode(path), 0o600)

    def test_report_file_fresh_is_owner_only(self):
        with tempfile.TemporaryDirectory() as tmp, _umask(0o022), \
                mock.patch.object(report, 'restrict', lambda _p: None):
            path = Path(tmp) / 'report.json'      # fresh: opener alone must make 0600
            report.write_report(path, {'engine': 'v5.1'}, [], [])
            self.assertEqual(_mode(path), 0o600)

    def test_report_file_existing_is_tightened(self):
        with tempfile.TemporaryDirectory() as tmp, _umask(0o022):
            path = Path(tmp) / 'report.json'
            path.write_text('{}')
            os.chmod(path, 0o644)
            report.write_report(path, {'engine': 'v5.1'}, [], [])
            self.assertEqual(_mode(path), 0o600)


class AtomicWriteTests(unittest.TestCase):
    def test_failed_write_preserves_previous_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'report.json'
            report.write_report(path, {'engine': 'v5.1'}, [], [])      # good content
            before = path.read_text()
            with mock.patch.object(report.os, 'fsync', side_effect=OSError('disk full')):
                with self.assertRaises(OSError):
                    report.write_report(path, {'engine': 'v5.1', 'n': 2}, [], [])
            self.assertEqual(path.read_text(), before)                 # old file intact
            self.assertEqual(list(Path(tmp).iterdir()), [path])        # no temp leftover

    def test_successful_write_leaves_no_temp(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'cracked.txt'
            report.write_cracked(path, [report.Result('Home', 'cracked', psk='pw')])
            self.assertEqual(list(Path(tmp).iterdir()), [path])


class ReportFileTests(unittest.TestCase):
    def test_write_report_structure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'report.json'
            report.write_report(
                path, {'engine': 'v5.1'},
                [report.Result('Home', 'cracked', psk='pw', sources={'a.pcap'})],
                [(Path('bad.pcap'), 'no handshake found')])
            doc = json.loads(path.read_text())
            self.assertEqual(doc['meta']['engine'], 'v5.1')
            self.assertEqual(doc['networks'][0]['psk'], 'pw')
            self.assertEqual(doc['skipped_files'][0]['reason'], 'no handshake found')


class SummaryTests(unittest.TestCase):
    def test_counts_and_lists_cracked(self):
        results = [
            report.Result('Home', 'cracked', psk='pw'),
            report.Result('Guest', 'not-found'),
        ]
        text = report.summary(results, [(Path('bad.pcap'), 'no handshake found')])
        self.assertIn('1 cracked', text)
        self.assertIn('Home\tpw', text)
        self.assertIn('bad.pcap', text)


if __name__ == '__main__':
    unittest.main()
