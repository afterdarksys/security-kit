# QuickCap - PCAP Analysis Tool

A comprehensive packet capture analyzer that detects network protocols, reconstructs TCP streams, identifies routing protocols, and detects packet filtering.

## Quick Start

```bash
cd quickcap
pip install -r requirements.txt
./pcap_analyzer.py your_capture.pcap
```

To record connection drops on macOS, run `python3 quickcap/pcap_analyzer.py --monitor` from the repository root. Press Ctrl-C for a summary. This mode uses Xcode Command Line Tools and runs without Scapy.

See the [quickcap/README.md](quickcap/README.md) for detailed documentation.
