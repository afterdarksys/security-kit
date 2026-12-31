"""Streaming, offline packet counts for classic PCAP files."""
from collections import Counter
import struct


MAGIC = {
    bytes.fromhex('d4c3b2a1'): '<', bytes.fromhex('a1b2c3d4'): '>',
    bytes.fromhex('4d3cb2a1'): '<', bytes.fromhex('a1b23c4d'): '>',
}
TCP_FLAGS = {
    0: 'TCP NULL', 1: 'TCP FIN', 2: 'TCP SYN', 0x12: 'TCP SYN-ACK',
    0x29: 'TCP XMAS', 0x10: 'TCP ACK', 0x11: 'TCP FIN-ACK',
    4: 'TCP RST', 0x14: 'TCP RST-ACK',
}


def u16(data, offset):
    return struct.unpack_from('!H', data, offset)[0]


def classify(frame, link):
    if link == 1:
        if len(frame) < 14:
            return 'Incomplete header'
        kind = u16(frame, 12)
        offset = 14
        while kind in (0x8100, 0x88a8):
            if len(frame) < offset + 4:
                return 'Incomplete header'
            kind = u16(frame, offset + 2)
            offset += 4
        if kind == 0x0806:
            return 'ARP'
        if kind not in (0x0800, 0x86dd):
            return 'Other Ethernet'
        frame = memoryview(frame)[offset:]
        version = 4 if kind == 0x0800 else 6
    else:
        version = frame[0] >> 4 if frame else 0

    if version == 4:
        if len(frame) < 20 or frame[0] >> 4 != 4:
            return 'Incomplete header'
        size = (frame[0] & 15) * 4
        end = u16(frame, 2)
        if size < 20 or min(end, len(frame)) < size:
            return 'Incomplete header'
        if u16(frame, 6) & 0x3fff:
            return 'IPv4 fragment'
        protocol = frame[9]
    elif version == 6:
        if len(frame) < 40 or frame[0] >> 4 != 6:
            return 'Incomplete header'
        size, end, protocol = 40, 40 + u16(frame, 4), frame[6]
    else:
        return 'Unknown IP version'

    payload = frame[size:end]
    if protocol == 6:
        if len(payload) < 20 or not 20 <= (payload[12] >> 4) * 4 <= len(payload):
            return 'Incomplete header'
        return TCP_FLAGS.get(u16(payload, 12) & 0x1ff, 'TCP other')
    if protocol == 17:
        return 'UDP' if len(payload) >= 8 else 'Incomplete header'
    if (version, protocol) in ((4, 1), (6, 58)):
        if len(payload) < 4:
            return 'Incomplete header'
        name = 'ICMP' if version == 4 else 'ICMPv6'
        types = {8: 'echo request', 0: 'echo reply'} if version == 4 else {128: 'echo request', 129: 'echo reply'}
        return name + ' ' + types.get(payload[0], 'other')
    return f'IPv{version} other'


def analyze(path):
    counts = Counter()
    with open(path, 'rb') as source:
        header = source.read(24)
        order = MAGIC.get(header[:4])
        if len(header) != 24 or not order:
            raise ValueError('Expected a classic PCAP header (PCAPNG is unsupported)')
        major, minor, snaplen, link = struct.unpack_from(order + 'HH8xII', header, 4)
        link &= 0xffff
        if (major, minor) != (2, 4) or link not in (1, 101):
            raise ValueError('Expected PCAP 2.4 with Ethernet or raw IP frames')
        while True:
            record = source.read(16)
            if not record:
                break
            if len(record) != 16:
                raise ValueError('Truncated packet record header')
            captured, original = struct.unpack_from(order + 'II', record, 8)
            if captured > min(snaplen, original, 16 * 1024 * 1024):
                raise ValueError('Invalid or oversized packet record')
            frame = source.read(captured)
            if len(frame) != captured:
                raise ValueError('Truncated packet record')
            counts[classify(frame, link)] += 1
    return {'packets': sum(counts.values()), 'categories': dict(sorted(counts.items()))}
