import io
import json
import struct
import subprocess
import tempfile
from pathlib import Path
from capture_analysis import classify
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import port_scanner


class CliTestCase(unittest.TestCase):
    def invoke(self, *args):
        output = io.StringIO()
        with patch('sys.argv', ['port_scanner.py', *args]), redirect_stdout(output), redirect_stderr(output):
            port_scanner.main()
        return output.getvalue()


class ScopeTests(CliTestCase):
    @patch('port_scanner.PortScanner')
    def test_preview(self, scanner):
        scanner.COMMON_PORTS = [22, 80]
        for target, args, count in [
            ('example.invalid', [], 2),
            ('192.0.2.0/31', ['-p', '80,80'], 4),
            ('192.0.2.1/32', ['-p', '22'], 1),
            ('192.0.2.0/29', ['-p', '1-3'], 18),
        ]:
            output = self.invoke(target, *args, '--dry-run', '--max-checks', str(count))
            self.assertIn(f'planned checks: {count} ', output)
        scanner.assert_not_called()

    @patch('port_scanner.PortScanner')
    def test_refuse_before_scanning(self, scanner):
        with self.assertRaises(SystemExit) as error:
            self.invoke('192.0.2.0/29', '-p', '80,443', '--max-checks', '11')
        self.assertEqual(error.exception.code, 2)
        scanner.assert_not_called()

    @patch('port_scanner.PortScanner')
    def test_exact_limit(self, scanner):
        self.invoke('192.0.2.0/31', '-p', '80,443', '--max-checks', '4')
        self.assertEqual(scanner.call_count, 2)
        self.assertEqual(scanner.return_value.scan_port.call_count, 4)


class ModeTests(CliTestCase):

    @patch('port_scanner.PortScanner')
    @patch('port_scanner.subprocess.run')
    def test_ping(self, run, scanner):
        self.invoke('--ping', '127.0.0.1', '--dry-run')
        for options in [('192.0.2.0/24',), ('127.0.0.1', '--max-checks', '0'),
                        ('127.0.0.1', '-p', '80')]:
            with self.assertRaises(SystemExit):
                self.invoke('--ping', *options)
        run.assert_not_called()
        run.return_value.returncode = 0
        self.assertIn('Echo reply', self.invoke('--ping', '127.0.0.1'))
        self.assertEqual(run.call_args[0][0], ['ping', '-n', '-c', '1', '127.0.0.1'])
        run.side_effect = subprocess.TimeoutExpired('ping', 1)
        with self.assertRaises(SystemExit) as error:
            self.invoke('--ping', '127.0.0.1')
        self.assertEqual(error.exception.code, 1)
        scanner.assert_not_called()

    @patch('port_scanner.PortScanner')
    @patch('port_scanner.subprocess.run')
    def test_offline(self, run, scanner):
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / 'test.pcap'
            output = Path(directory) / 'report.json'
            for order, link in [('<', 1), ('>', 101)]:
                header = struct.pack(order + 'IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, link)
                frames = []
                for flags in [0, 1, 2, 0x29, 0x12, 2]:
                    packet = bytearray(40)
                    packet[0], packet[3], packet[9] = 0x45, 40, 6
                    packet[32], packet[33] = 0x50, flags
                    if link == 1:
                        packet = bytes(12) + bytes.fromhex('810000010800') + packet
                    frames.append(struct.pack(order + 'IIII', 0, 0, len(packet), len(packet)) + packet)
                capture.write_bytes(header + b''.join(frames))
                self.assertIn('TCP SYN: 2', self.invoke('--pcap', str(capture)))
            self.invoke('--pcap', str(capture), '--json', str(output))
            self.assertEqual(json.loads(output.read_text())['categories'], {
                'TCP SYN': 2, 'TCP FIN': 1, 'TCP SYN-ACK': 1, 'TCP XMAS': 1, 'TCP NULL': 1})
            original = capture.read_bytes()
            for args in [('--json', str(capture)), ('127.0.0.1',), ('--ping',)]:
                with self.assertRaises(SystemExit):
                    self.invoke('--pcap', str(capture), *args)
            self.assertEqual(capture.read_bytes(), original)
            for invalid in [original[:-1], header + b'x', bytes(24)]:
                capture.write_bytes(invalid)
                with self.assertRaises(SystemExit):
                    self.invoke('--pcap', str(capture))
        scanner.assert_not_called()
        run.assert_not_called()

    def test_protocols(self):
        self.assertEqual(classify(bytes(12) + bytes.fromhex('0806') + bytes(28), 1), 'ARP')
        packet = bytearray(28)
        packet[0], packet[3], packet[9], packet[20] = 0x45, 28, 1, 8
        self.assertEqual(classify(packet, 101), 'ICMP echo request')
        packet[9] = 17
        self.assertEqual(classify(packet, 101), 'UDP')
        packet[6] = 0x20
        self.assertEqual(classify(packet, 101), 'IPv4 fragment')
        packet = bytearray(48)
        packet[0], packet[5], packet[6], packet[40] = 0x60, 8, 58, 129
        self.assertEqual(classify(packet, 101), 'ICMPv6 echo reply')
