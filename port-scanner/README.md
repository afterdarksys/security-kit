# Port Scanner

Fast, multi-threaded network port scanner with banner grabbing capabilities.

## Features

- Fast multi-threaded scanning
- Scan specific ports, ranges, or common ports
- Service detection
- Banner grabbing
- Progress indicators
- Configurable timeout and thread count

## Offline IDS review

```bash
./port_scanner.py --pcap capture.pcap --json counts.json
```

This reads a classic PCAP 2.4 file locally without sending traffic. It supports
Ethernet (including VLAN tags) and raw IP. Export PCAPNG as classic PCAP first.
The report counts packets by exact TCP flag combination (including SYN, SYN-ACK,
FIN, NULL and XMAS), UDP, ICMP, ICMPv6, ARP and other categories.
IPv4 fragments are counted separately. IPv6 extension headers fall under IPv6 other.
Records larger than 16 MiB are rejected.

Compare counts against IDS events from the same capture window. A flag combination
alone cannot identify intent, establish a completed handshake or confirm an IDS alert.

## Single-host reachability

```bash
./port_scanner.py --ping 127.0.0.1 --timeout 2
```

Uses the macOS or Linux system ping command for one IPv4 echo request.
The timeout covers the whole command and defaults to one second. Exit status 0
means a reply, 1 means no reply before the deadline, and 2 indicates an error.
A host may filter ICMP. Use `--dry-run` to preview or `--max-checks 0` to block it.
Both new modes require a fresh output path when using `--json`.

## Usage

Scan common ports (default):
```bash
./port_scanner.py 192.168.1.1
```

Scan specific port range:
```bash
./port_scanner.py example.com -p 1-1000
```

Scan specific ports:
```bash
./port_scanner.py scanme.nmap.org -p 80,443,8080
```

Scan all ports (full scan):
```bash
./port_scanner.py 10.0.0.1 -p 1-65535 -t 200
```

Verbose mode (show closed ports):
```bash
./port_scanner.py 192.168.1.1 -v
```

Custom timeout and threads:
```bash
./port_scanner.py target.com -p 1-1000 --timeout 0.5 -t 200
```

## Example Output

```
Scanning 192.168.1.1 for common ports
Timeout: 1.0s, Threads: 100
Started at: 2026-01-19 19:45:00

[+] Port 22/tcp open  ssh - SSH-2.0-OpenSSH_8.9
[+] Port 80/tcp open  http
[+] Port 443/tcp open  https

============================================================
SCAN SUMMARY
============================================================
Target: 192.168.1.1
Open ports: 3
Closed ports: 0
Completed at: 2026-01-19 19:45:02

------------------------------------------------------------
OPEN PORTS:
------------------------------------------------------------
PORT       STATE      SERVICE              BANNER
------------------------------------------------------------
22         open       ssh                  SSH-2.0-OpenSSH_8.9
80         open       http
443        open       https
```

## Options

- `-p, --ports`: Port specification (single, range, or comma-separated list)
- `-c, --common`: Scan only common ports
- `-t, --threads`: Number of concurrent threads (default: 100)
- `--timeout`: Connection timeout in seconds (default: 1.0)
- `-v, --verbose`: Show closed ports
- `--dry-run` previews the scope without DNS lookups, connections, or JSON output.
- `--max-checks N` rejects the entire run before scanning if it exceeds N host and port pairs.

## Preview the test scope

```bash
./port_scanner.py 192.0.2.0/29 -p 80,443 --dry-run --max-checks 12
```

Six hosts and two ports yield 12 checks. A limit of 11 would reject the run.
Repeated ports count separately. Open ports can trigger additional banner connections,
so the limit counts planned checks, not packets or total connections.

## Common Ports Scanned

21 (FTP), 22 (SSH), 23 (Telnet), 25 (SMTP), 53 (DNS), 80 (HTTP), 110 (POP3), 135 (RPC), 139 (NetBIOS), 143 (IMAP), 443 (HTTPS), 445 (SMB), 993 (IMAPS), 995 (POP3S), 1723 (PPTP), 3306 (MySQL), 3389 (RDP), 5900 (VNC), 8080 (HTTP-ALT), 8443 (HTTPS-ALT)

## Performance Tips

- Increase threads for faster scans: `-t 200`
- Decrease timeout for faster scans (may miss slower services): `--timeout 0.5`
- For full port scans, use more threads: `-p 1-65535 -t 500`

## Security Note

Only scan networks and systems you own or have explicit permission to test. Unauthorized port scanning may be illegal in your jurisdiction.
