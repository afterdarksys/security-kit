"""Passive TCP tracking with bounded, directional payload reassembly."""

from scapy.all import IP, IPv6, TCP, Padding

MASK = (1 << 32) - 1
SYN, ACK, FIN, RST = 2, 16, 1, 4


class Stream:
    """Keep the first observed byte at each offset, never filling holes with data."""

    def __init__(self):
        self.start = None
        self.captured = 0
        self.truncated = False
        self._data = bytearray()
        self._present = bytearray()

    def add(self, seq, payload, budget):
        if self.start is None:
            self.start = seq
        self.captured += len(payload)
        offset = (seq - self.start) & MASK
        if offset >= 1 << 31:
            # A capture may begin midstream. Keep the original anchor.
            self.truncated = True
            payload = payload[(1 << 32) - offset:]
            offset = 0
        if not payload:
            return 0
        end = min(offset + len(payload), 65536, len(self._data) + budget)
        if end < offset + len(payload):
            self.truncated = True
        if end <= offset:
            return 0
        growth = max(0, end - len(self._data))
        self._data.extend(bytes(growth))
        self._present.extend(bytes(growth))
        if self._present.find(1, offset, end) == -1:
            self._data[offset:end] = payload[:end - offset]
            self._present[offset:end] = b'\x01' * (end - offset)
        else:
            for i in range(offset, end):
                if not self._present[i]:
                    self._data[i] = payload[i - offset]
                    self._present[i] = 1
        return growth

    @property
    def data(self):
        gap = self._present.find(0)
        return bytes(self._data if gap == -1 else self._data[:gap])

    @property
    def has_gap(self):
        return 0 in self._present

    def summary(self):
        result = str(len(self.data))
        if self.has_gap:
            result += ' (gap)'
        if self.truncated:
            result += ' (truncated)'
        return result


class TCPConnection:
    def __init__(self, src_ip, src_port, dst_ip, dst_port):
        self.src_ip, self.src_port = src_ip, src_port
        self.dst_ip, self.dst_port = dst_ip, dst_port
        self.state = 'MIDSTREAM'
        self.handshake_complete = False
        self.packet_count = 0
        self.start_time = self.end_time = None
        self.sent, self.received = Stream(), Stream()
        self.fin_senders = set()

    @property
    def bytes_sent(self):
        return self.sent.captured

    @property
    def bytes_received(self):
        return self.received.captured

    def add_packet(self, tcp, forward, timestamp, budget):
        if not self.packet_count:
            self.start_time = timestamp
        self.end_time = timestamp
        self.packet_count += 1
        flags = int(tcp.flags)
        if flags & RST:
            self.state = 'RESET'
            return 0
        if self.state in ('RESET', 'CLOSED'):
            return 0

        payload = bytes(tcp.payload)
        padding = tcp.getlayer(Padding)
        if padding and padding.load:
            payload = payload[:-len(padding.load)]
        stream = self.sent if forward else self.received
        seq = (tcp.seq + bool(flags & SYN)) & MASK
        if flags & SYN:
            if not flags & ACK and self.packet_count == 1:
                self.state = 'SYN_SENT'
                self.client_next = (seq + len(payload)) & MASK
            elif (flags & ACK and not forward and self.state == 'SYN_SENT'
                  and tcp.ack == self.client_next):
                self.state = 'SYN_RECEIVED'
                self.server_next = (seq + len(payload)) & MASK
            elif stream.start != seq:
                return 0
            stream.start = seq
        elif (flags & ACK and forward and self.state == 'SYN_RECEIVED'
              and tcp.seq == self.client_next and tcp.ack == self.server_next):
            self.handshake_complete = True
            self.state = 'ESTABLISHED'

        if flags & FIN:
            self.fin_senders.add(forward)
            self.state = 'CLOSED' if len(self.fin_senders) == 2 else 'FIN_WAIT'
        return stream.add(seq, payload, budget) if payload else 0


class TCPStreamTracker:
    def __init__(self, buffer_budget=16 * 1024 * 1024):
        self.connections = {}
        self._previous = []
        self._remaining = buffer_budget

    def analyze_packet(self, packet, timestamp=None):
        tcp = packet.getlayer(TCP)
        if tcp is None:
            return
        ip = tcp.underlayer
        if not isinstance(ip, (IP, IPv6)):
            return
        src, dst = (ip.src, tcp.sport), (ip.dst, tcp.dport)
        key = tuple(sorted((src, dst)))
        conn = self.connections.get(key)
        opening = tcp.flags & SYN and not tcp.flags & (ACK | RST)
        if conn and opening:
            same_syn = (src == (conn.src_ip, conn.src_port)
                        and conn.sent.start == (tcp.seq + 1) & MASK)
            if not same_syn or conn.state in ('CLOSED', 'RESET', 'FIN_WAIT'):
                self._previous.append(conn)
                conn = None
        if conn is None:
            conn = self.connections[key] = TCPConnection(*src, *dst)
        forward = src == (conn.src_ip, conn.src_port)
        self._remaining -= conn.add_packet(tcp, forward, timestamp, self._remaining)

    def get_connections(self):
        return self._previous + list(self.connections.values())

    def get_established_connections(self):
        return [c for c in self.get_connections() if c.handshake_complete]

    def get_incomplete_handshakes(self):
        return [c for c in self.get_connections() if c.state in ('SYN_SENT', 'SYN_RECEIVED')]

    def print_summary(self):
        print("\n" + "=" * 60 + "\nTCP STREAM ANALYSIS\n" + "=" * 60)
        connections = self.get_connections()
        established = self.get_established_connections()
        incomplete = self.get_incomplete_handshakes()
        print(f"\nTotal TCP connections: {len(connections)}")
        print(f"Established connections: {len(established)}")
        print(f"Incomplete handshakes: {len(incomplete)}")
        print("Resets before observed establishment:",
              sum(c.state == 'RESET' and not c.handshake_complete for c in connections))
        print("Streams with gaps or truncation:",
              sum(s.truncated or s.has_gap for c in connections for s in (c.sent, c.received)))
        for c in connections[:10]:
            print(f"{c.src_ip}:{c.src_port} <-> {c.dst_ip}:{c.dst_port}")
            duration = ""
            if c.start_time is not None and c.end_time is not None:
                duration = f" ({c.end_time - c.start_time:.2f}s)"
            print(f"  State: {c.state}, Packets: {c.packet_count}{duration}")
            print(f"  Captured payload: {c.bytes_sent} bytes sent, {c.bytes_received} bytes received")
            print(f"  Reassembled bytes: {c.sent.summary()} sent, {c.received.summary()} received")
