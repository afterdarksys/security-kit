import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from scapy.all import ICMP, IP, TCP, Padding, wrpcap

from pcap_analyzer import AnalysisError, PcapAnalyzer
from tcp_stream import TCPStreamTracker


def segment(flags, seq, ack=0, data=b'', reverse=False):
    a, b = ('192.0.2.1', 50000), ('192.0.2.2', 179)
    if reverse:
        a, b = b, a
    packet = IP(src=a[0], dst=b[0]) / TCP(
        sport=a[1], dport=b[1], flags=flags, seq=seq, ack=ack)
    return packet / data if data else packet


syn = segment('S', 100)
reply = segment('SA', 200, 101, reverse=True)
ack = segment('A', 101, 201)
reset = segment('RA', 0, 101, reverse=True)


class TrackerTests(unittest.TestCase):
    def setUp(self):
        self.tracker = TCPStreamTracker()

    def feed(self, *packets):
        for packet in packets:
            self.tracker.analyze_packet(packet)
        return self.tracker.get_connections()[-1]

    def test_reset(self):
        for packets in [(syn, reset), (syn, reply, reset)]:
            self.assertEqual(self.feed(*packets).state, 'RESET')
            self.assertFalse(self.tracker.get_established_connections())
            self.assertFalse(self.tracker.get_incomplete_handshakes())

    def test_validate_handshake(self):
        c = self.feed(syn, segment('SA', 200, 999, reverse=True))
        self.assertEqual(c.state, 'SYN_SENT')
        self.feed(reply, segment('A', 101, 201, reverse=True),
                  segment('A', 101, 999), segment('A', 102, 201))
        self.assertEqual(self.tracker.get_incomplete_handshakes(), [c])
        self.feed(ack, reply, reset)
        self.assertEqual(self.tracker.get_established_connections(), [c])

    def test_reuse(self):
        c = self.feed(syn, syn, reply, ack, segment('FA', 101, 201),
                      segment('FA', 201, 102, reverse=True))
        self.assertEqual(c.state, 'CLOSED')
        self.assertEqual(self.feed(syn).state, 'SYN_SENT')
        self.assertEqual(len(self.tracker.get_connections()), 2)

    def test_reassembly(self):
        c = self.feed(syn, reply, ack, segment('PA', 104, 201, b'def'))
        self.assertEqual(c.sent.data, b'')
        self.assertIn('gap', c.sent.summary())
        self.feed(segment('PA', 101, 201, b'abcX'), segment('PA', 101, 201, b'abc'),
                  segment('PA', 201, 107, b'hi', True) / Padding(b'padding'))
        self.assertEqual(c.sent.data, b'abcdef')
        self.assertEqual(c.received.data, b'hi')
        self.assertEqual(c.bytes_sent, 10)
        self.assertEqual(c.packet_count, 7)

    def test_wrap(self):
        c = self.feed(segment('S', 0xfffffffe), segment('PA', 0, data=b'b'),
                      segment('PA', 0xffffffff, data=b'a'))
        self.assertEqual(c.sent.data, b'ab')

    def test_shared_limit(self):
        self.tracker = TCPStreamTracker(buffer_budget=4)
        c = self.feed(segment('PA', 42, data=b'abc'), segment('PA', 47, data=b'xyz'),
                      segment('PA', 50, data=b'123', reverse=True))
        self.assertEqual(c.sent.data, b'abc')
        self.assertEqual(c.received.data, b'1')
        self.assertTrue(c.received.truncated)
        self.assertTrue(c.sent.truncated)
        self.assertEqual(c.bytes_sent, 6)


class CaptureTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = str(Path(directory.name) / 'fixture.pcap')
        wrpcap(self.path, [syn, reset, syn, reply, ack])

    def cli(self, path):
        return subprocess.run([sys.executable, str(Path(__file__).with_name('pcap_analyzer.py')),
                               path], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True)

    def test_cli(self):
        result = self.cli(self.path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Established connections: 1', result.stdout)
        self.assertIn('Resets before observed establishment: 1', result.stdout)
        self.assertRegex(result.stdout, r'BGP\s+:\s+5 packets')
        self.assertNotIn('UNANSWERED_SYN', result.stdout)

    def test_rejection_is_answered(self):
        detector = PcapAnalyzer().filter_detector
        detector.analyze_packet(syn)
        detector.analyze_filtering()
        self.assertEqual(detector.indicators[0].type, 'UNANSWERED_SYN')
        detector.analyze_packet(reset)
        detector.analyze_filtering()
        self.assertFalse(detector.indicators)

    def test_evidence_samples(self):
        analyzer = PcapAnalyzer()
        detector = analyzer.filter_detector
        for _ in range(15):
            detector.analyze_packet(IP(ttl=1) / ICMP(type=3, code=13))
            detector.analyze_packet(IP() / ICMP(type=3, code=3))
            detector.analyze_packet(reset)
            analyzer.routing_analyzer.analyze_packet(IP(proto=89) / b'xx')
        detector.analyze_filtering()
        self.assertEqual(len(detector.indicators), 4)
        for indicator in detector.indicators:
            self.assertEqual(len(indicator.evidence), 10)
            self.assertTrue(indicator.description.startswith('15 '))
        self.assertEqual(analyzer.routing_analyzer.get_summary()['Total Updates'], 15)
        self.assertEqual(len(analyzer.routing_analyzer.samples['OSPF']), 5)

    def test_bad_capture(self):
        Path(self.path).write_bytes(b'bad capture')
        result = self.cli(self.path)
        self.assertEqual(result.returncode, 1)
        self.assertIn('Error reading PCAP file', result.stderr)

    def test_analyzer_failure(self):
        analyzer = PcapAnalyzer()
        with patch.object(analyzer.tcp_tracker, 'analyze_packet', side_effect=ValueError('oops')):
            with redirect_stdout(io.StringIO()), self.assertRaisesRegex(
                    AnalysisError, 'TCPStreamTracker failed on packet 1: oops'):
                analyzer.analyze_file(self.path)
