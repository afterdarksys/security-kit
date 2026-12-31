# QuickCap - PCAP Analyzer

A comprehensive packet capture analyzer that detects network protocols, reconstructs TCP streams, identifies routing protocols, and detects packet filtering.

## Record Wi-Fi drops on macOS

With Python 3.7+ and Xcode Command Line Tools installed, run the following from
the repository root. Monitoring works without Scapy or administrator privileges.

```bash
python3 quickcap/pcap_analyzer.py --monitor
```

Leave the terminal open and press Ctrl-C to see the summary. The monitor prints
the log path at startup. Every five seconds it saves one line of JSON to a new
private file in `~/Library/Logs/QuickCap/`. Logs grow until you stop recording.
For a bounded run and a replay of transitions and totals, use

```bash
python3 quickcap/pcap_analyzer.py --monitor --interval 5 --samples 720 --log home.jsonl
python3 quickcap/pcap_analyzer.py --report home.jsonl
```

Choose a fresh filename for each run. The monitor records the current Wi-Fi
channel, band, signal and noise in dBm and pings the default IPv4 gateway,
1.1.1.1 and 8.8.8.8 in parallel. A question mark means a measurement was
unavailable. Miss percentages exclude unavailable measurements. The log omits
network names, access point addresses, gateway addresses and browsing traffic.
Access point changes require macOS to expose the identity on adjacent readings.

- If the Wi-Fi channel disappears, check the wireless link first.
- If the router responds while both external targets repeatedly miss, check
  the modem and upstream connection. If all three miss, check the local link
  and gateway too. Some routers and external hosts deprioritize or block pings.
- A reply from either external address shows IP reachability at that instant.
  These probes do not measure DNS, application performance or bandwidth usage.
- A VPN or another active interface can change the default route. Check for
  “Wi-Fi route unverified” before attributing a problem to Wi-Fi. Sampling
  pauses during sleep, and short interruptions can fall between readings.

## Features

- **Protocol Detection**: Identifies protocols across OSI layers (L2-L7)
  - Layer 2: Ethernet
  - Layer 3: IPv4, IPv6, ARP, ICMP, OSPF, EIGRP
  - Layer 4: TCP, UDP
  - Layer 7: HTTP, DNS, and service port identification

- **TCP Stream Reconstruction**: Tracks TCP connections through 3-way handshakes
  - Monitors SYN/SYN-ACK/ACK sequences
  - Tracks connection states (SYN_SENT, ESTABLISHED, FIN_WAIT, etc.)
  - Records data transfer statistics
  - Identifies incomplete handshakes

- **Routing Protocol Analysis**: Detects and analyzes routing protocols
  - OSPF (IP Protocol 89) - Hello, LSA Updates, etc.
  - RIP (UDP Port 520) - Routing table advertisements
  - BGP (TCP Port 179) - OPEN, UPDATE, KEEPALIVE messages
  - EIGRP (IP Protocol 88) - Hello and Update packets

- **Packet Filter Detection**: Identifies evidence of packet filtering
  - SYN attempts without an observed SYN-ACK or reset
  - ICMP administratively prohibited messages
  - TTL anomalies (TTL-based filtering)
  - Excessive TCP RST packets
  - Port scanning detection

## Installation

```bash
pip install -r requirements.txt
```

## Usage

Basic usage:

```bash
python pcap_analyzer.py capture.pcap
```

Verbose mode (shows progress):

```bash
python pcap_analyzer.py -v traffic.pcap
```

Make it executable:

```bash
chmod +x pcap_analyzer.py
./pcap_analyzer.py capture.pcap
```

## Example Output

```
PROTOCOL DETECTION SUMMARY
==============================================================

Layer 2 (Data Link):
  Ethernet            :   1234 packets

Layer 3 (Network):
  IPv4                :   1200 packets
  ARP                 :     34 packets

Layer 4 (Transport):
  TCP                 :    890 packets
  UDP                 :    310 packets

TCP STREAM ANALYSIS
==============================================================

Total TCP connections: 45
Established connections: 42
Incomplete handshakes: 3

ROUTING PROTOCOL ANALYSIS
==============================================================

Detected Routing Protocols:
  OSPF                :     15 packets
  BGP                 :     23 packets

PACKET FILTER DETECTION
==============================================================

Detected 2 filtering indicator(s):

[LOW] UNANSWERED_SYN
  3 SYN packets (6.7%) without SYN-ACK or reset response
```

## Architecture

The analyzer consists of five main modules:

1. **protocol_detector.py**: Multi-layer protocol identification
2. **tcp_stream.py**: TCP connection tracking and state management
3. **routing_analyzer.py**: Routing protocol detection and update parsing
4. **filter_detector.py**: Packet filtering detection through anomaly analysis
5. **pcap_analyzer.py**: Main orchestrator and CLI interface

## Requirements

- Python 3.6+
- Scapy 2.5.0+

## Use Cases

- Network troubleshooting and diagnostics
- Security analysis and intrusion detection
- Protocol verification in lab environments
- Identifying firewall and filtering behavior
- Routing protocol monitoring
- TCP connection analysis

## Technical Details

### TCP Stream Tracking

The analyzer tracks TCP connections using a 4-tuple key (src_ip, src_port, dst_ip, dst_port) and monitors:
- SYN flag (0x02): Connection initiation
- SYN-ACK flags (0x02 | 0x10): Server response
- ACK flag (0x10): Handshake completion
- FIN flag (0x01): Connection termination
- RST flag (0x04): Connection reset

An established connection requires an observed three-way handshake with matching
directions and sequence acknowledgments. A subsequent reset preserves that history.
A capture that starts midstream can contain data without an observed handshake.

Captured payload totals include retransmissions. For each connection returned by
`TCPStreamTracker.get_connections()`, `sent.data` and `received.data` expose the
contiguous payload prefix in each direction. The first packet defines the forward
direction. Each prefix starts after the SYN or at the first observed payload for
midstream traffic. Overlapping bytes retain the first observed value. A gap stops
the prefix until missing bytes arrive. The CLI reports lengths only.

QuickCap retains up to 64 KiB per direction and shares 16 MiB of payload space
across the capture, plus an equally sized presence map. Offsets beyond these
limits or before the midstream start mark the stream as truncated. Connection
metadata and distinct source and port statistics still grow with traffic diversity.
Routing and filtering reports keep counts and a limited sample of events.

### Running tests

From the `quickcap` directory with Scapy installed, run `python3 -m unittest -v`.
The tests generate temporary captures locally.

### Filter Detection Methods

The analyzer uses multiple heuristics to detect filtering:
- **Incomplete handshakes**: SYN attempts with no observed SYN-ACK or reset
- **ICMP responses**: Administratively prohibited messages (codes 9, 10, 13)
- **TTL anomalies**: Packets with TTL ≤ 1
- **RST analysis**: Excessive reset packets indicating connection blocking
- **Port scanning**: Detection of systematic port probes

### Routing Protocol Identification

- **OSPF**: IP protocol 89, parses packet types from header
- **EIGRP**: IP protocol 88, identifies opcodes
- **RIP**: UDP port 520, extracts version and command
- **BGP**: TCP port 179, validates marker and parses message types

## License

MIT License
