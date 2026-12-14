"""Collect results and write the run's outputs."""
import json
import os
import tempfile
from pathlib import Path

CRACKED_NAME = 'cracked.txt'
REPORT_NAME = 'report.json'


def _owner_only_opener(path, flags):
    """An open() opener that creates files owner-only (0600)."""
    return os.open(path, flags, 0o600)


def restrict(path):
    """Set an existing file to owner-only (0600).

    Silent if the file is absent. A chmod that genuinely fails (a filesystem
    that ignores modes) is also swallowed: a long crack should not abort over a
    permission quirk. On the CLI path the umask already makes the file 0600, so
    this is a backstop, not the only line of defence.
    """
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _fsync_dir(directory):
    """Flush a directory entry to disk so a rename survives a crash.

    Best effort: some platforms cannot fsync a directory and raise, which is
    harmless here.
    """
    try:
        dfd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


def _write_private(path, text):
    """Write text owner-only (0600) and atomically, so a crash never corrupts it.

    The content goes to a uniquely named temporary file in the same directory,
    is flushed and fsynced, then renamed over the target with os.replace (atomic
    within one filesystem). A reader therefore sees either the whole previous
    file or the whole new one, never a half-written or empty file. mkstemp
    creates the temporary file 0600, and the rename carries that mode across.
    """
    path = Path(path)
    directory = path.parent
    fd, tmp = tempfile.mkstemp(prefix='.{}-'.format(path.name), dir=str(directory))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _fsync_dir(directory)


class Result:
    # status: 'cracked' | 'not-found' | 'skipped' | 'error' | 'interrupted'
    def __init__(self, essid, status, psk=None, psks=None, sources=None, bssids=None,
                 reason=None, seconds=None):
        self.essid = essid
        self.status = status
        # One ESSID can have more than one recovered key (e.g. several BSSIDs).
        # Keep them all as a list so a resume preserves every key, not just the
        # first. psk/psks are interchangeable at construction.
        if psks is not None:
            self.psks = [p for p in psks if p]
        elif psk is not None:
            self.psks = [psk]
        else:
            self.psks = []
        self.sources = sorted(sources or [])
        self.bssids = sorted(bssids or [])
        self.reason = reason
        self.seconds = seconds

    @property
    def psk(self):
        """The first recovered key, or None. Kept for callers that want one."""
        return self.psks[0] if self.psks else None

    def as_dict(self):
        data = {'essid': self.essid, 'status': self.status}
        if self.psks:
            data['psk'] = self.psks[0]
            if len(self.psks) > 1:
                data['psks'] = list(self.psks)
        for key in ('reason', 'seconds'):
            value = getattr(self, key)
            if value is not None:
                data[key] = value
        if self.sources:
            data['sources'] = self.sources
        if self.bssids:
            data['bssids'] = self.bssids
        return data


def load_cracked(path):
    """Read a cracked.txt from an earlier run into {essid: [psk, ...]} for resume.

    An ESSID may appear on several lines (one per recovered key); the keys are
    collected in order, without duplicates, so a resume keeps every key.
    """
    cracked = {}
    file = Path(path)
    if not file.exists():
        return cracked
    for line in file.read_text().splitlines():
        if '\t' in line:
            essid, psk = line.split('\t', 1)
            if psk:
                keys = cracked.setdefault(essid, [])
                if psk not in keys:
                    keys.append(psk)
    return cracked


def write_cracked(path, results):
    lines = []
    for r in results:
        if r.status == 'cracked':
            lines.extend('{}\t{}'.format(r.essid, psk) for psk in r.psks)
    _write_private(path, ''.join(line + '\n' for line in lines))


def write_report(path, meta, results, skipped_files):
    document = {
        'meta': meta,
        'networks': [r.as_dict() for r in results],
        'skipped_files': [{'file': str(f), 'reason': reason} for f, reason in skipped_files],
    }
    _write_private(path, json.dumps(document, indent=2, ensure_ascii=False) + '\n')


def summary(results, skipped_files):
    """Return the human end-of-run summary as a string."""
    cracked = [r for r in results if r.status == 'cracked']
    not_found = [r for r in results if r.status == 'not-found']
    errored = [r for r in results if r.status == 'error']
    lines = ['', '=== passweaver summary ===']
    lines.append('networks: {} total · {} cracked · {} not found · {} error'.format(
        len(results), len(cracked), len(not_found), len(errored)))
    lines.append('captures skipped: {}'.format(len(skipped_files)))
    if cracked:
        lines.append('')
        lines.append('cracked:')
        for r in cracked:
            for psk in r.psks:
                lines.append('  {}\t{}'.format(r.essid, psk))
    if skipped_files:
        lines.append('')
        lines.append('skipped captures:')
        for file, reason in skipped_files:
            lines.append('  {}: {}'.format(getattr(file, 'name', file), reason))
    return '\n'.join(lines)
