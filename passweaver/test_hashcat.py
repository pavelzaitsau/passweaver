import os
import stat
import tempfile
import textwrap
import unittest
from pathlib import Path

import hashcat


class BenchmarkParseTests(unittest.TestCase):
    def test_sums_device_speeds(self):
        text = '\n'.join([
            '1:22000:4294967295:4294967295:12.5:310000',
            '2:22000:4294967295:4294967295:13.0:290000',
            'something-else',
        ])
        self.assertEqual(hashcat._parse_benchmark(text), 600000)

    def test_zero_when_no_match(self):
        self.assertEqual(hashcat._parse_benchmark('no useful lines'), 0)

    def test_reads_float_speed(self):
        line = '1:22000:4294967295:4294967295:12.5:254198.0'
        self.assertEqual(hashcat._parse_benchmark(line), 254198)

    def test_skips_garbage_speed_without_raising(self):
        self.assertEqual(
            hashcat._parse_benchmark('1:22000:0:0:12.5:notanumber'), 0)
        self.assertEqual(
            hashcat._parse_benchmark('1:22000:0:0:12.5:--5'), 0)


def _fake_hashcat(tmp, target, exit_code=None, show_exit=0, kill_signal=None, sleep=0):
    """A stand-in hashcat: records a stdin hit in the potfile, replays it on --show.

    exit_code, when set, makes the attack run exit with that code after draining
    stdin, to stand in for an abort (2) or an init failure (244). kill_signal,
    when set, makes the attack run kill itself with that signal (a crash, so
    proc.wait() returns the negative signal). show_exit sets the --show exit
    code; the default 0 matches real hashcat, which reports success even with
    zero recovered hashes.
    """
    if kill_signal is not None:
        kill_signal = int(kill_signal)       # repr of an IntEnum is not a literal
    script = Path(tmp) / 'hashcat'
    script.write_text(textwrap.dedent('''\
        #!/usr/bin/env python3
        import os
        import signal
        import sys
        import time
        args = sys.argv[1:]
        out = pot = None
        for i, a in enumerate(args):
            if a == "-o":
                out = args[i + 1]
            elif a == "--potfile-path":
                pot = args[i + 1]
        target = {target!r}
        forced = {exit_code!r}
        kill_signal = {kill_signal!r}
        fmt = None
        for i, a in enumerate(args):
            if a == "--outfile-format":
                fmt = args[i + 1]
        if "--show" in args:
            try:
                data = open(pot).read() if pot else ""
            except FileNotFoundError:
                data = ""
            lines = [l for l in data.splitlines() if l]
            if fmt == "3":                       # hex_plain: emit each key as hex
                lines = [l.encode("utf-8").hex() for l in lines]
            if out:
                open(out, "w").write("".join(l + "\\n" for l in lines))
            sys.exit({show_exit!r})
        # Record the attack argv so a test can assert the flags passed.
        open(os.path.join(os.path.dirname(sys.argv[0]), "attack_argv.txt"),
             "w").write("\\n".join(args))
        if {sleep!r}:
            time.sleep({sleep!r})      # stay alive so a terminate is observable
        hit = None
        for line in sys.stdin:
            if line.rstrip("\\n") == target:
                hit = target
                break
        if kill_signal is not None:
            os.kill(os.getpid(), kill_signal)
        if forced is not None:
            sys.exit(forced)
        if hit and pot:
            # Emulate hashcat: wrap the plain as $HEX[...] in the potfile when it
            # holds the ':' separator, a control byte, or a leading '$HEX['.
            if (":" in hit or any(ord(c) < 0x20 for c in hit)
                    or hit.startswith("$HEX[")):
                field = "$HEX[" + hit.encode("utf-8").hex() + "]"
            else:
                field = hit
            with open(pot, "a") as fh:
                fh.write(field + "\\n")
        sys.exit(0 if hit else 1)
    ''').format(target=target, exit_code=exit_code, show_exit=show_exit,
                kill_signal=kill_signal, sleep=sleep))
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script)


class CrackTests(unittest.TestCase):
    def test_returns_passphrase_when_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = _fake_hashcat(tmp, 'secretpass123')
            pot = Path(tmp) / 'pot'
            outcome = hashcat.crack(fake, ['WPA*02*...'],
                                    iter(['a', 'b', 'secretpass123', 'c']), pot)
            self.assertEqual(outcome.keys, ['secretpass123'])
            self.assertEqual(outcome.status, 'completed')

    def test_reads_key_already_in_potfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = _fake_hashcat(tmp, 'unused')
            pot = Path(tmp) / 'pot'
            pot.write_text('already-cracked\n')          # pot hit, no stdin match
            outcome = hashcat.crack(fake, ['WPA*02*...'], iter(['x']), pot)
            self.assertEqual(outcome.keys, ['already-cracked'])

    def test_returns_empty_when_not_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = _fake_hashcat(tmp, 'never-sent')
            pot = Path(tmp) / 'pot'
            outcome = hashcat.crack(fake, ['WPA*02*...'], iter(['a', 'b', 'c']), pot)
            self.assertEqual(outcome.keys, [])
            self.assertEqual(outcome.status, 'completed')

    def test_error_exit_code_is_not_a_clean_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = _fake_hashcat(tmp, 'x', exit_code=244)
            pot = Path(tmp) / 'pot'
            outcome = hashcat.crack(fake, ['WPA*02*...'], iter(['a']), pot)
            self.assertEqual(outcome.status, 'error')
            self.assertEqual(outcome.code, 244)
            self.assertEqual(outcome.keys, [])

    def test_runtime_abort_is_stopped_not_completed(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = _fake_hashcat(tmp, 'never-sent', exit_code=2)
            pot = Path(tmp) / 'pot'
            outcome = hashcat.crack(fake, ['WPA*02*...'], iter(['a', 'b']), pot)
            self.assertEqual(outcome.status, 'stopped')
            self.assertEqual(outcome.keys, [])

    def test_signal_death_is_error(self):
        import signal
        with tempfile.TemporaryDirectory() as tmp:
            fake = _fake_hashcat(tmp, 'never-sent', kill_signal=signal.SIGKILL)
            pot = Path(tmp) / 'pot'
            outcome = hashcat.crack(fake, ['WPA*02*...'], iter(['a']), pot)
            self.assertEqual(outcome.status, 'error')
            self.assertLess(outcome.code, 0)
            self.assertIn('killed by signal', outcome.detail)

    def test_show_failure_is_error_not_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = _fake_hashcat(tmp, 'never-sent', show_exit=244)
            pot = Path(tmp) / 'pot'
            outcome = hashcat.crack(fake, ['WPA*02*...'], iter(['a', 'b']), pot)
            self.assertEqual(outcome.status, 'error')
            self.assertEqual(outcome.keys, [])

    def test_crack_passes_autohex_disable(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = _fake_hashcat(tmp, 'never-sent')
            pot = Path(tmp) / 'pot'
            hashcat.crack(fake, ['WPA*02*...'], iter(['$HEX[6161]']), pot)
            argv = (Path(tmp) / 'attack_argv.txt').read_text().splitlines()
            self.assertIn('--wordlist-autohex-disable', argv)

    def test_recovers_key_with_separators_losslessly(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = 'pa\tss:word'                   # tab and colon: plain output mangles
            fake = _fake_hashcat(tmp, key)
            pot = Path(tmp) / 'pot'
            outcome = hashcat.crack(fake, ['WPA*02*...'], iter([key]), pot)
            self.assertEqual(outcome.keys, [key])

    def test_generator_failure_propagates_and_stops_hashcat(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = _fake_hashcat(tmp, 'never-sent', sleep=5)   # stays alive
            pot = Path(tmp) / 'pot'
            captured = {}

            def boom():
                yield 'a'
                raise OSError('candidate generator failed')

            with self.assertRaises(OSError):
                hashcat.crack(fake, ['WPA*02*...'], boom(), pot,
                              on_proc=lambda p: captured.__setitem__('proc', p))
            # hashcat must not be left running after the generator blows up.
            self.assertIsNotNone(captured['proc'].poll())

    def test_missing_binary_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(hashcat.HashcatError):
                hashcat.crack(str(Path(tmp) / 'nope'), ['x'], iter(['a']), Path(tmp) / 'pot')


class DecodeHexPlainTests(unittest.TestCase):
    def test_decodes_ascii(self):
        self.assertEqual(hashcat._decode_hex_plain('70617373776f7264'), 'password')

    def test_keeps_non_utf8_as_hex_marker(self):
        self.assertEqual(hashcat._decode_hex_plain('ff'), '$HEX[ff]')

    def test_passes_non_hex_through_unchanged(self):
        self.assertEqual(hashcat._decode_hex_plain('not-hex-zz'), 'not-hex-zz')

    def test_unwraps_nested_hex_marker(self):
        # hashcat wraps a ':'-bearing plain as $HEX[...] in the pot; hex_plain
        # then encodes that wrapper. One unwrap recovers the real key.
        inner = 'pass:word'.encode('utf-8').hex()
        token = ('$HEX[' + inner + ']').encode('utf-8').hex()
        self.assertEqual(hashcat._decode_hex_plain(token), 'pass:word')

    def test_literal_hex_marker_passphrase_survives(self):
        # A passphrase that literally is '$HEX[6161]' is double-wrapped by
        # hashcat, so a single unwrap must return it unchanged, not 'aa'.
        inner = '$HEX[6161]'.encode('utf-8').hex()
        token = ('$HEX[' + inner + ']').encode('utf-8').hex()
        self.assertEqual(hashcat._decode_hex_plain(token), '$HEX[6161]')


if __name__ == '__main__':
    unittest.main()
