#!/usr/bin/env python3
"""
QuickCap - PCAP Analyzer
Analyzes packet captures for protocol detection, TCP stream reconstruction,
routing protocols, and packet filtering indicators.
"""

import argparse
import sys

class AnalysisError(Exception):
    """A processing failure with packet and analyzer context."""


class PcapAnalyzer:
    """Main PCAP analyzer orchestrating all analysis modules."""
    
    def __init__(self):
        from protocol_detector import ProtocolDetector
        from tcp_stream import TCPStreamTracker
        from routing_analyzer import RoutingAnalyzer
        from filter_detector import FilterDetector

        self.protocol_detector = ProtocolDetector()
        self.tcp_tracker = TCPStreamTracker()
        self.routing_analyzer = RoutingAnalyzer()
        self.filter_detector = FilterDetector()
        self.packet_count = 0
        
    def analyze_file(self, pcap_file, verbose=False):
        """Analyze a PCAP file."""
        from scapy.all import PcapReader

        print(f"Analyzing PCAP file: {pcap_file}")
        print("="*60)
        
        try:
            # Use PcapReader for memory efficiency with large files
            with PcapReader(pcap_file) as pcap:
                for packet in pcap:
                    self.packet_count += 1
                    
                    # Get timestamp from packet if available
                    timestamp = packet.time if hasattr(packet, 'time') else None
                    
                    for analyzer in (self.protocol_detector, self.tcp_tracker,
                                     self.routing_analyzer, self.filter_detector):
                        try:
                            analyzer.analyze_packet(packet, timestamp)
                        except Exception as exc:
                            raise AnalysisError(
                                f"{type(analyzer).__name__} failed on packet {self.packet_count}: {exc}"
                            ) from exc

                    if verbose and self.packet_count % 1000 == 0:
                        print(f"Processed {self.packet_count} packets...", end='\r')
                        
        except AnalysisError:
            raise
        except Exception as exc:
            raise AnalysisError(f"Error reading PCAP file '{pcap_file}': {exc}") from exc

        if verbose:
            print()  # New line after progress
            
        print(f"\nTotal packets analyzed: {self.packet_count}")
        
    def print_report(self):
        """Print comprehensive analysis report."""
        self.protocol_detector.print_summary()
        self.tcp_tracker.print_summary()
        self.routing_analyzer.print_summary()
        self.filter_detector.print_summary()
        
        print("\n" + "="*60)
        print("ANALYSIS COMPLETE")
        print("="*60)


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='QuickCap - Analyze PCAP files for protocols, TCP streams, routing, and filtering',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --monitor --log health.jsonl
  %(prog)s --report health.jsonl
  %(prog)s capture.pcap
  %(prog)s -v traffic.pcap
  %(prog)s --verbose network_capture.pcapng
        """
    )
    
    parser.add_argument(
        'pcap_file',
        nargs='?',
        help='Path to the PCAP file to analyze'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Show verbose output during analysis'
    )
    
    parser.add_argument('--monitor', action='store_true', help='Record macOS connection health')
    parser.add_argument('--report', metavar='LOG', help='Review a saved health log')
    parser.add_argument('--interval', type=int, help='Seconds between samples (default 5)')
    parser.add_argument('--samples', type=int, help='Stop after this many samples')
    parser.add_argument('--log', help='New JSONL log path for --monitor')
    args = parser.parse_args()
    if sum(bool(x) for x in (args.monitor, args.report, args.pcap_file)) != 1:
        parser.error('Choose a capture file, --monitor, or --report LOG')
    if not args.monitor and any(v is not None for v in (args.interval, args.samples, args.log)):
        parser.error('--interval, --samples and --log require --monitor')
    if any(v is not None and v < 1 for v in (args.samples, args.interval)):
        parser.error('--interval and --samples must be positive')
    if args.monitor or args.report:
        from monitor import monitor, report
        try:
            if args.monitor:
                monitor(args.log, args.interval or 5, args.samples)
            else:
                report(args.report)
        except (OSError, ValueError) as exc:
            sys.exit(str(exc))
        return
    
    # Create analyzer and run
    analyzer = PcapAnalyzer()
    try:
        analyzer.analyze_file(args.pcap_file, verbose=args.verbose)
    except AnalysisError as exc:
        sys.exit(str(exc))
    analyzer.print_report()


if __name__ == '__main__':
    main()
