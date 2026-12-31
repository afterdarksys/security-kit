from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

from monitor import History, monitor, ping, report, route, status


def row(second, **changes):
    data = dict(timestamp=f'2026-12-31T01:00:{second:02d}-05:00', interval=5,
                wifi='associated', interface='en0', route='en0', channel=8,
                router=2.0, external=[18.0, 22.0])
    data.update(changes)
    return data


class MonitorTests(unittest.TestCase):
    def test_paths(self):
        misses = ['miss', 'miss']
        self.assertEqual(status(row(0, external=misses)), 'Router reachable, external probes missed')
        self.assertEqual(status(row(0, router='miss', external=misses)),
                         'Router and external probes missed')
        self.assertEqual(status(row(0, route='utun1')), 'Wi-Fi route unverified')
        self.assertEqual(status(row(0, external=['miss', 18.])), 'One external target missed')
        self.assertEqual(status(row(0, wifi='off')), 'Wi-Fi off')

    def test_changes(self):
        h = History()
        with redirect_stdout(StringIO()):
            for sample in [row(0), row(5, wifi='no channel', channel=None),
                           row(10), row(15, channel=11, ap_changed=True),
                           row(55, wifi='off', channel=None, router=None, external=[None, None])]:
                h.add(sample)
        self.assertEqual(h.events['Wi-Fi channel lost'], 1)
        self.assertEqual(h.events['Wi-Fi channel restored'], 1)
        self.assertEqual(h.events['Access point changed'], 1)
        self.assertEqual(h.events['Channel changed'], 1)
        self.assertEqual(h.events['Sampling gap'], 1)
        self.assertEqual(h.totals['Router'], 4)

    @patch('monitor.command')
    def test_macos_commands(self, run):
        run.return_value = Mock(stdout='  gateway: 192.168.1.1\n  interface: en0\n')
        self.assertEqual(route(), ('en0', '192.168.1.1'))
        run.return_value = Mock(stdout='64 bytes time=2.555 ms')
        self.assertEqual(ping('192.168.1.1'), 2.555)
        run.return_value = Mock(stdout='', returncode=2)
        self.assertEqual(ping('192.168.1.1'), 'miss')
        run.return_value = Mock(stdout='', returncode=1)
        self.assertIsNone(ping('192.168.1.1'))

    @patch('monitor.sys.platform', 'darwin')
    @patch('monitor.subprocess.run', return_value=Mock(returncode=0))
    @patch('monitor.time.sleep')
    @patch('monitor.collect')
    def test_replay(self, collect, sleep, build):
        collect.side_effect = [row(0, bssid='private'), row(5, external=['miss', 'miss']),
                               row(10, external=['miss', 'miss']), row(15)]
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(StringIO()) as output:
            log = Path(tmp) / 'home.jsonl'
            monitor(log, 5, 4)
            self.assertNotIn('private', log.read_text())
            self.assertEqual(len(log.read_text().splitlines()), 4)
            self.assertEqual(log.stat().st_mode & 0o077, 0)
            with self.assertRaises(FileExistsError):
                monitor(log, 5, 1)
            output.truncate(0)
            output.seek(0)
            report(log)
            self.assertIn('Both external targets stopped replying  1×', output.getvalue())
            self.assertIn('External reply resumed', output.getvalue())
            self.assertIn('2/4 missed', output.getvalue())
            log.write_text(json.dumps({}))
            with self.assertRaisesRegex(ValueError, 'line 1'):
                report(log)
