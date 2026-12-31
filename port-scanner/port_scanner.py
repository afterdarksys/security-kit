#!/usr/bin/env python3
"""
Port Scanner
Fast and flexible port scanner with multiple scan modes.
"""

import socket
import argparse
import concurrent.futures
from datetime import datetime
import sys
import ipaddress
import json
import math
import subprocess
from capture_analysis import analyze
from contextlib import contextmanager

@contextmanager
def socket_timeout(timeout):
    """Context manager for socket operations."""
    yield

class PortScanner:
    """Network port scanner."""
    
    # Common ports to scan
    COMMON_PORTS = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
        1723, 3306, 3389, 5900, 8080, 8443
    ]
    
    def __init__(self, target, timeout=1.0, threads=100):
        self.target = target
        self.timeout = timeout
        self.threads = threads
        self.open_ports = []
        self.closed_ports = []
        
    def scan_port(self, port):
        """Scan a single port."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.target, port))
            sock.close()
            
            if result == 0:
                # Try to grab banner
                service = self.get_service_name(port)
                banner = self.grab_banner(port)
                return {
                    'port': port,
                    'state': 'open',
                    'service': service,
                    'banner': banner
                }
            else:
                return {
                    'port': port,
                    'state': 'closed'
                }
        except socket.gaierror:
            return {'port': port, 'state': 'error', 'error': 'Hostname resolution failed'}
        except socket.error:
            return {'port': port, 'state': 'closed'}
            
    def get_service_name(self, port):
        """Get common service name for a port."""
        try:
            return socket.getservbyport(port)
        except:
            return 'unknown'
            
    def grab_banner(self, port):
        """Try to grab service banner."""
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1.0) # Increased timeout slightly for banner
            sock.connect((self.target, port))
            
            # Send a basic request for common protocols
            if port in [80, 8080, 8443]:
                # minimal HTTP request
                sock.send(b'GET / HTTP/1.0\r\nHost: ' + self.target.encode() + b'\r\n\r\n')
            elif port == 22:
                pass  # SSH sends banner immediately
            else:
                sock.send(b'\r\n')
                
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            return banner[:100] if banner else None
        except:
            return None
        finally:
            if sock:
                sock.close()
            
    def scan_range(self, start_port, end_port, verbose=False):
        """Scan a range of ports."""
        print(f"Scanning {self.target} from port {start_port} to {end_port}")
        print(f"Timeout: {self.timeout}s, Threads: {self.threads}")
        print(f"Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        
        ports = range(start_port, end_port + 1)
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_port = {executor.submit(self.scan_port, port): port for port in ports}
            
            completed = 0
            total = len(ports)
            
            for future in concurrent.futures.as_completed(future_to_port):
                result = future.result()
                completed += 1
                
                if result['state'] == 'open':
                    self.open_ports.append(result)
                    banner_info = f" - {result['banner']}" if result['banner'] else ""
                    print(f"[+] Port {result['port']}/tcp open  {result['service']}{banner_info}")
                elif verbose and result['state'] == 'closed':
                    self.closed_ports.append(result)
                    
                # Progress indicator
                if not verbose and completed % 100 == 0:
                    sys.stdout.write(f"\rProgress: {completed}/{total} ports scanned")
                    sys.stdout.flush()
                    
        if not verbose:
            print()  # New line after progress
            
    def scan_common_ports(self, verbose=False):
        """Scan common ports."""
        print(f"Scanning {self.target} for common ports")
        print(f"Timeout: {self.timeout}s, Threads: {self.threads}")
        print(f"Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = [executor.submit(self.scan_port, port) for port in self.COMMON_PORTS]
            
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                
                if result['state'] == 'open':
                    self.open_ports.append(result)
                    banner_info = f" - {result['banner']}" if result['banner'] else ""
                    print(f"[+] Port {result['port']}/tcp open  {result['service']}{banner_info}")
                elif verbose and result['state'] == 'closed':
                    self.closed_ports.append(result)
                    
    def print_summary(self):
        """Print scan summary."""
        print("\n" + "="*60)
        print("SCAN SUMMARY")
        print("="*60)
        print(f"Target: {self.target}")
        print(f"Open ports: {len(self.open_ports)}")
        print(f"Closed ports: {len(self.closed_ports)}")
        print(f"Completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
        if self.open_ports:
            print("\n" + "-"*60)
            print("OPEN PORTS:")
            print("-"*60)
            print(f"{'PORT':<10} {'STATE':<10} {'SERVICE':<20} {'BANNER'}")
            print("-"*60)
            for p in sorted(self.open_ports, key=lambda x: x['port']):
                banner = (p['banner'][:40] + '...') if p['banner'] and len(p['banner']) > 40 else (p['banner'] or '')
                print(f"{p['port']:<10} {p['state']:<10} {p['service']:<20} {banner}")


    def to_dict(self):
        """Return scan results as dictionary."""
        return {
            'target': self.target,
            'scan_time': datetime.now().isoformat(),
            'open_ports': self.open_ports,
            'closed_port_count': len(self.closed_ports)
        }

def is_valid_cidr(target):
    try:
        ipaddress.ip_network(target, strict=False)
        return True
    except ValueError:
        return False

def ping_once(target, timeout):
    try:
        result = subprocess.run(
            ['ping', '-n', '-c', '1', target], timeout=timeout,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
    except subprocess.TimeoutExpired:
        return False
    no_reply = 2 if sys.platform == 'darwin' else 1
    if result.returncode not in (0, no_reply):
        raise OSError(result.stderr.strip() or 'ping failed')
    return result.returncode == 0


def run_mode(parser, args):
    if args.ports is not None or args.common or args.verbose or args.threads is not None:
        parser.error('Port scan options cannot be used with --pcap or --ping')
    try:
        if args.pcap is not None:
            if args.target or args.dry_run or args.max_checks is not None or args.timeout is not None:
                parser.error('--pcap accepts only an input file and optional --json output')
            report = analyze(args.pcap)
            print(f"Packets: {report['packets']}")
            for category, count in report['categories'].items():
                print(f"{category}: {count}")
        else:
            if not args.target:
                parser.error('--ping requires one IPv4 address')
            address = ipaddress.IPv4Address(args.target)
            if address.is_multicast or address.is_unspecified or int(address) == 0xffffffff:
                parser.error('Provide a single unicast IPv4 address')
            if args.max_checks is not None and args.max_checks < 1:
                parser.error('One ping exceeds the check limit')
            if args.dry_run:
                print(f"Planned ICMP echo requests: 1 to {address}")
                return
            reply = ping_once(str(address), args.timeout or 1.0)
            report = {'target': str(address), 'echo_reply': reply}
            print(f"{address}: " + ('Echo reply' if reply else 'No echo reply'))
        if args.json:
            with open(args.json, 'x') as output:
                json.dump(report, output, indent=2)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    if args.ping and not report['echo_reply']:
        sys.exit(1)


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='Port Scanner - Scan network ports',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s 192.168.1.1
  %(prog)s 192.168.1.0/24  (Scan entire subnet)
  %(prog)s example.com -p 1-1000 --json results.json
  %(prog)s 10.0.0.1 -c
        """
    )
    
    parser.add_argument(
        'target', nargs='?',
        help='Target IP address, hostname, or CIDR (e.g. 192.168.1.0/24)'
    )
    
    parser.add_argument(
        '-p', '--ports',
        help='Port specification: single (80), range (1-1000), or list (80,443,8080)'
    )
    
    parser.add_argument(
        '-c', '--common',
        action='store_true',
        help='Scan only common ports'
    )
    
    parser.add_argument(
        '-t', '--threads',
        type=int,

        help='Number of threads (default: 100)'
    )
    
    parser.add_argument(
        '--timeout',
        type=float,

        help='Connection timeout in seconds (default: 1.0)'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Show closed ports'
    )
    
    parser.add_argument(
        '--json',
        help='Save results to JSON file'
    )
    
    parser.add_argument('--dry-run', action='store_true',
                        help='Show planned host and port counts without network activity')
    parser.add_argument('--max-checks', type=int,
                        help='Reject the entire run if host × port checks exceed this limit')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--pcap', metavar='FILE', help='Count packet categories offline')
    modes.add_argument('--ping', action='store_true', help='Send one system ping to one IPv4 address')
    args = parser.parse_args()
    if args.timeout is not None and (not math.isfinite(args.timeout) or args.timeout <= 0):
        parser.error('Timeout must be positive and finite')
    if args.pcap is not None or args.ping:
        return run_mode(parser, args)
    if not args.target:
        parser.error('A target is required for scanning')
    if args.threads is None:
        args.threads = 100
    if args.timeout is None:
        args.timeout = 1.0

    network = None
    host_count = 1
    if is_valid_cidr(args.target):
        network = ipaddress.ip_network(args.target, strict=False)
        if network.version != 4:
            parser.error('Only IPv4 targets are supported')
        host_count = network.num_addresses
        if network.prefixlen < 31:
            host_count -= 2

    if args.common or not args.ports:
        ports = PortScanner.COMMON_PORTS
    else:
        try:
            if '-' in args.ports:
                start, end = map(int, args.ports.split('-'))
                ports = range(start, end + 1)
            else:
                ports = [int(port) for port in args.ports.split(',')]
        except ValueError:
            parser.error('Expected a port, a range, or a comma-separated list')
        if isinstance(ports, range):
            if not 1 <= start <= end <= 65535:
                parser.error('Expected an ascending range within 1-65535')
        elif any(not 1 <= port <= 65535 for port in ports):
            parser.error('Ports must be within 1-65535')

    checks = host_count * len(ports)
    if args.max_checks is not None and args.max_checks < 0:
        parser.error('--max-checks must be nonnegative')
    if args.dry_run:
        print(f"Target: {args.target}, hosts: {host_count}, ports per host: {len(ports)}, "
              f"planned checks: {checks} (excludes follow-up banner connections)")
    if args.max_checks is not None and checks > args.max_checks:
        parser.error(f'{checks} planned checks exceed --max-checks {args.max_checks}. No scan started.')
    if args.dry_run:
        return

    targets = [args.target]
    if network is not None:
        targets = (str(ip) for ip in network.hosts())
        print(f"Expanded CIDR {args.target} to {host_count} hosts.")

    all_results = []

    for target in targets:
        print(f"\n--- Scanning Target: {target} ---")
        scanner = PortScanner(target, timeout=args.timeout, threads=args.threads)
        
        try:
            if args.common or not args.ports:
                scanner.scan_common_ports(verbose=args.verbose)
            elif isinstance(ports, range):
                scanner.scan_range(ports.start, ports.stop - 1, verbose=args.verbose)
            else:
                for port in ports:
                    result = scanner.scan_port(port)
                    if result['state'] == 'open':
                        scanner.open_ports.append(result)
                        banner_info = f" - {result['banner']}" if result['banner'] else ""
                        print(f"[+] Port {result['port']}/tcp open  {result['service']}{banner_info}")

            scanner.print_summary()
            all_results.append(scanner.to_dict())
            
        except KeyboardInterrupt:
            print("\n\nScan interrupted by user")
            break
        except Exception as e:
            print(f"Error scanning {target}: {e}")
            continue

    if args.json:
        try:
            with open(args.json, 'w') as f:
                json.dump(all_results, f, indent=2)
            print(f"\n✓ Results saved to {args.json}")
        except Exception as e:
            print(f"⚠ Error saving JSON: {e}")


if __name__ == '__main__':
    main()
