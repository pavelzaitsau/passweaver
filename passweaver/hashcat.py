"""Drive hashcat: benchmark the rate, and crack a network from stdin."""
import collections
import json
import platform
import re
import subprocess
import tempfile
from pathlib import Path

MODE = '22000'

# hashcat wraps a recovered plain as $HEX[...] in the potfile when it contains
# the ':' field separator, a control byte, or itself starts with '$HEX['.
_HEX_WRAP = re.compile(r'^\$HEX\[([0-9a-fA-F]*)\]$')

# hashcat exit codes. 0 cracked and 1 exhausted mean the search ran to the end.
# 2 aborted, 3 aborted by checkpoint and 4 aborted by runtime mean it stopped
# early. Any other code, or a negative code (killed by a signal), means hashcat
# could not run the search; that must not read as 'not found'.
COMPLETED_CODES = frozenset({0, 1})
STOP_CODES = frozenset({2, 3, 4})

# The outcome of one crack. status is 'completed', 'stopped' or 'error'; code is
# the raw hashcat exit code; keys holds every recovered passphrase read from the
# potfile (possibly empty, whatever the status); detail is a short diagnostic.
CrackOutcome = collections.namedtuple('CrackOutcome', 'status code keys detail')


class HashcatError(Exception):
    """hashcat could not be started at all (as opposed to failing a search)."""


def _parse_benchmark(text):
    """Sum the per-device speed from hashcat --machine-readable benchmark output.

    Lines are 'DEVICE:MODE:SALT_MIN:SALT_MAX:EXEC_MS:SPEED'; the device id comes
    first and the mode second, so match the mode as the second field and read
    the speed in H/s from the last field, summed across devices. The salt fields
    carry 4294967295 (0xFFFFFFFF), so picking the largest integer would read the
    sentinel, not the speed.
    """
    total = 0
    for line in text.splitlines():
        fields = line.split(':')
        if len(fields) < 3 or fields[1] != MODE:
            continue
        try:
            speed = int(float(fields[-1].strip()))
        except (ValueError, OverflowError):
            continue
        if speed > 0:
            total += speed
    return total


def _bench_key(hashcat):
    """A cache key that changes with the host, platform and hashcat version."""
    try:
        version = subprocess.run([hashcat, '--version'], stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, text=True).stdout.strip()
    except OSError:
        version = 'unknown'
    return '{}|{}|{}'.format(platform.node(), platform.platform(), version)


def benchmark(hashcat, cache_path=None, extra_args=()):
    """Return the hashcat 22000 speed in H/s, caching the result per host.

    The cache is invalidated when the host, platform or hashcat version changes.
    """
    key = _bench_key(hashcat)
    if cache_path is not None:
        cache = Path(cache_path)
        if cache.exists():
            try:
                data = json.loads(cache.read_text())
                if data.get('key') == key and int(data['rate']) > 0:
                    return int(data['rate'])
            except (ValueError, KeyError, OSError):
                pass
    proc = subprocess.run(
        [hashcat, '-b', '-m', MODE, '--machine-readable', '--quiet', *extra_args],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    rate = _parse_benchmark(proc.stdout)
    if rate <= 0:
        detail = (proc.stderr or proc.stdout or '').strip().splitlines()
        raise HashcatError('could not read a benchmark rate: {}'.format(
            detail[-1] if detail else 'no output'))
    if cache_path is not None:
        try:
            Path(cache_path).write_text(json.dumps({'key': key, 'rate': rate}))
        except OSError:
            pass
    return rate


def _feed(proc, candidates):
    """Pump candidates into hashcat's stdin until it stops reading or we run dry."""
    try:
        for candidate in candidates:
            proc.stdin.write(candidate.encode('utf-8') + b'\n')
    except BrokenPipeError:
        pass          # hashcat exited early, typically because it cracked the key
    finally:
        try:
            proc.stdin.close()
        except BrokenPipeError:
            pass


def _last_line(path):
    """Return the last non-blank line of a file, or '' if there is none."""
    try:
        text = Path(path).read_text(errors='replace')
    except OSError:
        return ''
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1] if lines else ''


def _decode_hex_plain(token):
    """Decode a hashcat --show hex_plain token back to the passphrase.

    --outfile-format 3 emits the potfile's plain field as hex. That field is the
    raw passphrase, EXCEPT hashcat itself wraps a plain as $HEX[...] when it
    holds the ':' pot separator, a control byte, or a leading '$HEX['. So after
    the outer hex decode we may hold the wrapper text, which this unwraps one
    layer to recover the real key (a passphrase that literally is '$HEX[..]' is
    double-wrapped by hashcat, so a single unwrap still recovers it). A key that
    is not valid UTF-8 is kept in $HEX[...] form rather than guessed at; a token
    that is not hex at all is returned unchanged.
    """
    try:
        raw = bytes.fromhex(token)
    except ValueError:
        return token
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        return '$HEX[{}]'.format(token)
    match = _HEX_WRAP.match(text)
    if match:
        try:
            inner = bytes.fromhex(match.group(1))
        except ValueError:
            return text
        try:
            return inner.decode('utf-8')
        except UnicodeDecodeError:
            return '$HEX[{}]'.format(match.group(1).lower())
    return text


def _stop(proc):
    """Terminate a hashcat process and reap it, so no child is left running."""
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
    except (ProcessLookupError, OSError):
        return
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except (ProcessLookupError, OSError):
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def _recovered(hashcat, hashfile, potfile):
    """Read every passphrase hashcat has for this hash set, including pot hits.

    --show reads the potfile without attacking, so it reports keys a run found
    and keys already present from an earlier run. The output is hex_plain
    (--outfile-format 3) and decoded losslessly, so no key is altered on the way
    out, just as --wordlist-autohex-disable keeps candidates intact on the way
    in. Returns (keys, code): the distinct keys in order, and the --show exit
    code so the caller can tell an empty result from a failed read.
    """
    with tempfile.NamedTemporaryFile('w+', suffix='.txt', delete=False) as handle:
        show_out = Path(handle.name)
    try:
        try:
            proc = subprocess.run(
                [hashcat, '-m', MODE, '--show', '--quiet', '--potfile-path', str(potfile),
                 '-o', str(show_out), '--outfile-format', '3', str(hashfile)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as exc:
            raise HashcatError('could not read recovered keys: {}'.format(exc))
        seen, keys = set(), []
        for line in show_out.read_text().splitlines():
            token = line.strip()
            if not token:
                continue
            key = _decode_hex_plain(token)
            if key not in seen:
                seen.add(key)
                keys.append(key)
        return keys, proc.returncode
    finally:
        show_out.unlink(missing_ok=True)


def crack(hashcat, hash_lines, candidates, potfile, workload=3, runtime=None, on_proc=None):
    """Crack one network by streaming candidates into hashcat.

    on_proc, when given, is called with the hashcat Popen so the caller can
    terminate it on an interrupt. Returns a CrackOutcome; its keys hold every
    recovered passphrase (empty if none), and its status separates a finished
    search ('completed') from one that stopped early ('stopped') or one hashcat
    could not run ('error'). Raises HashcatError when hashcat cannot be started,
    or when the --show read of recovered keys cannot run.
    """
    with tempfile.TemporaryDirectory(prefix='passweaver-hc-') as workdir:
        hashfile = Path(workdir) / 'target.hc22000'
        outfile = Path(workdir) / 'cracked.txt'
        errfile = Path(workdir) / 'hashcat.stderr'
        hashfile.write_text('\n'.join(hash_lines) + '\n')
        # --wordlist-autohex-disable: without it hashcat decodes a candidate of
        # the form $HEX[...] into raw bytes, so a literal passphrase like
        # '$HEX[70617373776f7264]' is silently replaced by 'password' and never
        # tested. The V5.1 and V4 generators both declare this flag mandatory.
        cmd = [hashcat, '-m', MODE, '--quiet', '-w', str(workload),
               '--wordlist-autohex-disable',
               '--potfile-path', str(potfile),
               '-o', str(outfile), '--outfile-format', '2', str(hashfile)]
        if runtime is not None:
            cmd += ['--runtime', str(max(1, int(runtime)))]
        with open(errfile, 'wb') as err:
            try:
                proc = subprocess.Popen(cmd, stdin=subprocess.PIPE,
                                        stdout=subprocess.DEVNULL, stderr=err)
            except OSError as exc:
                raise HashcatError('could not start hashcat: {}'.format(exc))
            if on_proc is not None:
                on_proc(proc)
            try:
                _feed(proc, candidates)
                code = proc.wait()
            except BaseException:
                # The candidate stream failed mid-feed (e.g. the PRINCE generator
                # could not run), or the wait was interrupted. Stop hashcat so it
                # is not left running, then let the error propagate.
                _stop(proc)
                raise
            finally:
                close = getattr(candidates, 'close', None)
                if close is not None:
                    close()
        detail = _last_line(errfile)
        keys, show_code = _recovered(hashcat, hashfile, potfile)
        if code < 0:
            # Killed by a signal. The caller decides whether this was its own
            # interrupt (then 'interrupted') or a crash (then 'error').
            return CrackOutcome('error', code, keys,
                                detail or 'hashcat killed by signal {}'.format(-code))
        if code in COMPLETED_CODES:
            status = 'completed'
        elif code in STOP_CODES:
            status = 'stopped'
        else:
            # An init failure such as exit 244 'No hashes loaded'. Without this,
            # the empty key list would read as a clean 'not found'.
            return CrackOutcome('error', code, keys,
                                detail or 'hashcat exited with code {}'.format(code))
        if show_code != 0:
            return CrackOutcome('error', code, keys,
                                detail or 'could not read recovered keys (--show code {})'.format(show_code))
        return CrackOutcome(status, code, keys, detail)
