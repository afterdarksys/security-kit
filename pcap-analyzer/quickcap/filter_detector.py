"""Packet filter and firewall detection through anomaly analysis."""

from collections import defaultdict
from scapy.all import IP, TCP, ICMP


class FilterIndicator:
    """Represents an indicator of packet filtering."""
    
    def __init__(self, indicator_type, confidence, description, evidence=None):
        self.type = indicator_type
        self.confidence = confidence  # 'LOW', 'MEDIUM', 'HIGH'
        self.description = description
        self.evidence = evidence or []
        
    def __repr__(self):
        return f"FilterIndicator({self.type}, {self.confidence})"


class Evidence:
    """Count every event while retaining only a small report sample."""

    def __init__(self):
        self.count = 0
        self.samples = []

    def record(self, event):
        self.count += 1
        if len(self.samples) < 10:
            self.samples.append(event)


class FilterDetector:
    """Detects packet filtering through various analysis techniques."""
    
    def __init__(self):
        self.indicators = []
        self.syn_packets = {}  # Track SYN packets
        self.icmp_unreachable = Evidence()
        self.icmp_filtered = Evidence()
        self.rst_packets = Evidence()
        self.ttl_anomalies = Evidence()
        self.port_scan_syns = defaultdict(set)  # Track potential port scans
        self.total_packets = 0
        
    def analyze_packet(self, packet, timestamp=None):
        """Analyze a packet for filtering indicators."""
        self.total_packets += 1
        
        if not packet.haslayer(IP):
            return
            
        ip = packet[IP]
        
        # Check for TTL anomalies
        if ip.ttl <= 1:
            self.ttl_anomalies.record({
                'src': ip.src,
                'dst': ip.dst,
                'ttl': ip.ttl,
                'timestamp': timestamp
            })
            
        # Analyze ICMP messages
        if packet.haslayer(ICMP):
            icmp = packet[ICMP]
            
            # Type 3 = Destination Unreachable
            if icmp.type == 3:
                code_meanings = {
                    0: 'Network Unreachable',
                    1: 'Host Unreachable',
                    2: 'Protocol Unreachable',
                    3: 'Port Unreachable',
                    9: 'Network Administratively Prohibited',
                    10: 'Host Administratively Prohibited',
                    13: 'Communication Administratively Prohibited'
                }
                
                evidence = self.icmp_filtered if icmp.code in (9, 10, 13) else self.icmp_unreachable
                evidence.record({
                    'src': ip.src,
                    'dst': ip.dst,
                    'code': icmp.code,
                    'meaning': code_meanings.get(icmp.code, 'Unknown'),
                    'timestamp': timestamp
                })

        # Analyze TCP connections
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            flags = tcp.flags
            
            conn_key = (ip.src, tcp.sport, ip.dst, tcp.dport)
            
            # Track SYN packets
            if flags & 0x02 and not (flags & 0x10):  # SYN without ACK
                if self.syn_packets.get(conn_key, {}).get('seq') != tcp.seq:
                    self.syn_packets[conn_key] = {'seq': tcp.seq, 'responded': False}
                # Track for port scan detection
                self.port_scan_syns[ip.src].add(tcp.dport)
                
            # Track SYN-ACK responses
            elif flags & 0x02 and flags & 0x10:  # SYN-ACK
                reverse_key = (ip.dst, tcp.dport, ip.src, tcp.sport)
                if reverse_key in self.syn_packets:
                    self.syn_packets[reverse_key]['responded'] = True
                
            # Track RST packets (could indicate filtering)
            elif flags & 0x04:  # RST
                reverse_key = (ip.dst, tcp.dport, ip.src, tcp.sport)
                if reverse_key in self.syn_packets:
                    self.syn_packets[reverse_key]['responded'] = True
                self.rst_packets.record({
                    'src': ip.src,
                    'src_port': tcp.sport,
                    'dst': ip.dst,
                    'dst_port': tcp.dport,
                    'timestamp': timestamp
                })
                
    def analyze_filtering(self):
        """Perform analysis to detect filtering indicators."""
        self.indicators = []
        
        # 1. Check for unanswered SYN packets
        unanswered_syns = [k for k, v in self.syn_packets.items() if not v['responded']]
        if unanswered_syns:
            # Calculate percentage
            total_syns = len(self.syn_packets)
            unanswered_pct = (len(unanswered_syns) / total_syns * 100) if total_syns > 0 else 0
            
            if unanswered_pct > 50:
                confidence = 'HIGH'
            elif unanswered_pct > 20:
                confidence = 'MEDIUM'
            else:
                confidence = 'LOW'
                
            self.indicators.append(FilterIndicator(
                'UNANSWERED_SYN',
                confidence,
                f'{len(unanswered_syns)} SYN packets ({unanswered_pct:.1f}%) without SYN-ACK or reset response',
                unanswered_syns[:10]
            ))
            
        # 2. Check for ICMP filtering messages
        if self.icmp_filtered.count:
            self.indicators.append(FilterIndicator(
                'ICMP_ADMIN_PROHIBITED',
                'HIGH',
                f'{self.icmp_filtered.count} ICMP administratively prohibited messages',
                self.icmp_filtered.samples
            ))
            
        # 3. Check for ICMP unreachable (not admin)
        if self.icmp_unreachable.count:
            self.indicators.append(FilterIndicator(
                'ICMP_UNREACHABLE',
                'MEDIUM',
                f'{self.icmp_unreachable.count} ICMP destination unreachable messages',
                self.icmp_unreachable.samples
            ))
            
        # 4. Check for TTL anomalies
        if self.ttl_anomalies.count:
            self.indicators.append(FilterIndicator(
                'TTL_ANOMALY',
                'MEDIUM',
                f'{self.ttl_anomalies.count} packets with TTL <= 1 (possible TTL-based filtering)',
                self.ttl_anomalies.samples
            ))
            
        # 5. Check for excessive RST packets
        if self.rst_packets.count > 10:
            rst_pct = (self.rst_packets.count / self.total_packets * 100) if self.total_packets > 0 else 0
            if rst_pct > 5:
                self.indicators.append(FilterIndicator(
                    'EXCESSIVE_RST',
                    'MEDIUM',
                    f'{self.rst_packets.count} TCP RST packets ({rst_pct:.1f}% of traffic)',
                    self.rst_packets.samples
                ))
                
        # 6. Detect port scanning (could trigger filters)
        for src_ip, ports in self.port_scan_syns.items():
            if len(ports) > 10:  # Threshold for port scan
                self.indicators.append(FilterIndicator(
                    'PORT_SCAN_DETECTED',
                    'MEDIUM',
                    f'Potential port scan from {src_ip} to {len(ports)} ports',
                    [{'src': src_ip, 'ports_scanned': len(ports)}]
                ))
                
    def print_summary(self):
        """Print filter detection summary."""
        print("\n" + "="*60)
        print("PACKET FILTER DETECTION")
        print("="*60)
        
        # Perform analysis before printing
        self.analyze_filtering()
        
        if not self.indicators:
            print("\nNo packet filtering indicators detected.")
            return
            
        print(f"\nDetected {len(self.indicators)} filtering indicator(s):")
        
        # Sort by confidence
        confidence_order = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2}
        sorted_indicators = sorted(self.indicators, key=lambda x: confidence_order.get(x.confidence, 3))
        
        for indicator in sorted_indicators:
            print(f"\n[{indicator.confidence}] {indicator.type}")
            print(f"  {indicator.description}")
            
            if indicator.evidence and len(indicator.evidence) > 0:
                print(f"  Sample evidence:")
                for i, evidence in enumerate(indicator.evidence[:3], 1):
                    if isinstance(evidence, dict):
                        print(f"    {i}. {evidence}")
                    else:
                        print(f"    {i}. {evidence}")
