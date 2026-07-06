# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

A grab-bag of six independent, educational security tools. There is no shared code, no top-level build, and no test suite — each subdirectory is self-contained with its own README. The root `README.md` is just an idea list of possible future tools, not documentation for what exists.

## The Tools

| Directory | Language | Entry point | Run |
|---|---|---|---|
| `port-scanner/` | Python | `port_scanner.py` | `python3 port_scanner.py` |
| `file-integrity-monitor/` | Python | `fim.py` | `python3 fim.py` |
| `arp-detector/` | Python | `arp_detector.py` | `pip install -r requirements.txt`, then `python3 arp_detector.py` |
| `password-generator/` | Python | `passgen.py` | `python3 passgen.py` |
| `pcap-analyzer/quickcap/` | Python | `pcap_analyzer.py` | `cd quickcap && pip install -r requirements.txt && ./pcap_analyzer.py capture.pcap` |
| `password-tool/` | Go | `main.go` | `cd password-tool && go build` (flag-based CLI) |

`pcap-analyzer/quickcap` is the only multi-file project: `pcap_analyzer.py` drives `protocol_detector.py`, `tcp_stream.py` (TCP stream reconstruction), `routing_analyzer.py`, and `filter_detector.py`.

## Notes

- Read the per-tool README before modifying a tool; each documents its own usage and options.
- These are educational tools; keep them standalone (no cross-tool imports).
