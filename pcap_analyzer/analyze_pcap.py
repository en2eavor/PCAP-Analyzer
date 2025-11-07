#!/usr/bin/env python3
"""
PCAP Analyzer - Comprehensive network traffic analysis tool
Extracts HTTP/TCP/Socket communications, payloads, and secrets from PCAP files.
"""

import argparse
import json
import csv
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any

try:
    from scapy.all import rdpcap, Packet
    from colorama import init, Fore, Style
    init(autoreset=True)
except ImportError as e:
    print(f"Error: Required module not found: {e}")
    print("Please install required packages: pip install -r requirements.txt")
    sys.exit(1)

from extractors.tcp_extractor import TCPExtractor
from extractors.http_extractor import HTTPExtractor
from extractors.pattern_matcher import PatternMatcher
from encoding_handler import EncodingHandler
from protocol_detector import ProtocolDetector
from protocol_parsers import (
    GenericParser, RedisParser, TLSParser, SSHParser, PostgreSQLParser
)


class PcapAnalyzer:
    """Main PCAP analyzer class."""
    
    def __init__(self, pcap_file: str, output_dir: str = "./output", 
                 verbose: bool = False, custom_patterns: str = None):
        """Initialize the PCAP analyzer.
        
        Args:
            pcap_file: Path to the PCAP file
            output_dir: Output directory for results
            verbose: Enable verbose output
            custom_patterns: Path to custom patterns file
        """
        self.pcap_file = pcap_file
        self.output_dir = Path(output_dir)
        self.verbose = verbose
        
        # Create output directory
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Initialize extractors
        self.tcp_extractor = TCPExtractor()
        self.http_extractor = HTTPExtractor()
        self.pattern_matcher = PatternMatcher(custom_patterns)
        
        # Initialize new components for protocol detection
        self.encoding_handler = EncodingHandler()
        self.protocol_detector = ProtocolDetector()
        
        # Initialize protocol parsers
        self.parsers = {
            'redis': RedisParser(self.encoding_handler),
            'tls': TLSParser(self.encoding_handler),
            'https': TLSParser(self.encoding_handler),
            'ssh': SSHParser(self.encoding_handler),
            'postgresql': PostgreSQLParser(self.encoding_handler),
            'generic': GenericParser(self.encoding_handler),
        }
        
        # Storage for results
        self.packets = []
        self.analysis_results = {
            'file': pcap_file,
            'analysis_time': datetime.now().isoformat(),
            'total_packets': 0,
            'tcp_streams': [],
            'http_requests': [],
            'http_responses': [],
            'extracted_secrets': [],
            'statistics': {},
        }
    
    def analyze(self, http_only: bool = False, tcp_only: bool = False):
        """Analyze the PCAP file.
        
        Args:
            http_only: Only extract HTTP traffic
            tcp_only: Only extract TCP streams
        """
        self._print_header("Loading PCAP file...")
        
        try:
            packets = rdpcap(self.pcap_file)
            self.packets = packets
            self.analysis_results['total_packets'] = len(packets)
            
            self._print_success(f"Loaded {len(packets)} packets")
        except Exception as e:
            self._print_error(f"Failed to load PCAP file: {e}")
            return
        
        # Process packets
        self._print_header("Processing packets...")
        
        for i, packet in enumerate(packets):
            if self.verbose and (i + 1) % 10 == 0:
                print(f"Processing packet {i + 1}/{len(packets)}...", end='\r')
            
            if not tcp_only:
                self.http_extractor.process_packet(packet, i)
            
            if not http_only:
                self.tcp_extractor.process_packet(packet, i)
        
        if self.verbose:
            print()  # New line after progress
        
        # Extract HTTP data
        if not tcp_only:
            self._extract_http_data()
        
        # Extract TCP data
        if not http_only:
            self._extract_tcp_data()
        
        # Scan for patterns
        self._scan_for_patterns()
        
        # Calculate statistics
        self._calculate_statistics()
        
        self._print_success("Analysis complete!")
    
    def _get_parser_for_protocol(self, protocol: str):
        """Get the appropriate parser for a protocol.
        
        Args:
            protocol: Protocol name
            
        Returns:
            Parser instance
        """
        return self.parsers.get(protocol, self.parsers['generic'])
    
    def _extract_http_data(self):
        """Extract HTTP requests and responses."""
        self._print_header("Extracting HTTP data...")
        
        requests = self.http_extractor.get_requests()
        responses = self.http_extractor.get_responses()
        
        self.analysis_results['http_requests'] = []
        for req in requests:
            self.analysis_results['http_requests'].append({
                'packet_num': req.get('packet_num'),
                'timestamp': req.get('timestamp'),
                'src_ip': req.get('src_ip'),
                'dst_ip': req.get('dst_ip'),
                'src_port': req.get('src_port'),
                'dst_port': req.get('dst_port'),
                'method': req.get('method'),
                'url': req.get('url'),
                'path': req.get('path'),
                'headers': req.get('headers', {}),
                'body': req.get('body', ''),
            })
        
        self.analysis_results['http_responses'] = []
        for resp in responses:
            self.analysis_results['http_responses'].append({
                'packet_num': resp.get('packet_num'),
                'timestamp': resp.get('timestamp'),
                'src_ip': resp.get('src_ip'),
                'dst_ip': resp.get('dst_ip'),
                'src_port': resp.get('src_port'),
                'dst_port': resp.get('dst_port'),
                'status_code': resp.get('status_code'),
                'reason': resp.get('reason'),
                'headers': resp.get('headers', {}),
                'body': resp.get('body', ''),
            })
        
        self._print_success(f"Found {len(requests)} HTTP requests and {len(responses)} responses")
    
    def _extract_tcp_data(self):
        """Extract TCP streams."""
        self._print_header("Extracting TCP streams...")
        
        stream_summaries = self.tcp_extractor.get_stream_summary()
        
        self.analysis_results['tcp_streams'] = []
        for summary in stream_summaries:
            stream_data = {
                'stream_id': summary['stream_id'],
                'stream_key': summary['stream_key'],
                'src_ip': summary['src_ip'],
                'dst_ip': summary['dst_ip'],
                'src_port': summary['src_port'],
                'dst_port': summary['dst_port'],
                'client_to_server_bytes': summary['client_to_server_bytes'],
                'server_to_client_bytes': summary['server_to_client_bytes'],
                'total_packets': summary['total_packets'],
            }
            
            # NEW: Smart protocol detection and parsing
            protocol_info = self.protocol_detector.detect_protocol(
                summary['client_to_server_payload'],
                summary['src_port'],
                summary['dst_port']
            )
            
            # Get appropriate parser
            parser = self._get_parser_for_protocol(protocol_info['protocol'])
            
            # Parse payloads
            parsed_sent = parser.parse(summary['client_to_server_payload'])
            parsed_received = parser.parse(summary['server_to_client_payload'])
            
            # Add protocol information
            stream_data['protocol'] = protocol_info['protocol']
            stream_data['protocol_confidence'] = protocol_info['confidence']
            stream_data['is_encrypted'] = protocol_info['is_encrypted']
            
            # Add parsed data
            stream_data['payload_sent'] = parsed_sent['display_text']
            stream_data['payload_sent_hex'] = parsed_sent.get('hex_dump', '')
            stream_data['payload_sent_metadata'] = parsed_sent.get('metadata', {})
            
            stream_data['payload_received'] = parsed_received['display_text']
            stream_data['payload_received_hex'] = parsed_received.get('hex_dump', '')
            stream_data['payload_received_metadata'] = parsed_received.get('metadata', {})
            
            self.analysis_results['tcp_streams'].append(stream_data)
        
        self._print_success(f"Reconstructed {len(stream_summaries)} TCP streams")
    
    def _scan_for_patterns(self):
        """Scan all data for interesting patterns."""
        self._print_header("Scanning for patterns and secrets...")
        
        all_secrets = []
        
        # Scan TCP streams
        for stream in self.analysis_results['tcp_streams']:
            stream_id = stream['stream_id']
            
            # Scan client to server
            if stream.get('payload_sent'):
                matches = self.pattern_matcher.scan_text(
                    stream['payload_sent'],
                    f"tcp_stream_{stream_id}_client_to_server"
                )
                all_secrets.extend(matches)
            
            # Scan server to client
            if stream.get('payload_received'):
                matches = self.pattern_matcher.scan_text(
                    stream['payload_received'],
                    f"tcp_stream_{stream_id}_server_to_client"
                )
                all_secrets.extend(matches)
        
        # Scan HTTP requests
        for i, req in enumerate(self.analysis_results['http_requests']):
            if req.get('body'):
                matches = self.pattern_matcher.scan_text(
                    req['body'],
                    f"http_request_{i}_body"
                )
                all_secrets.extend(matches)
            
            if req.get('url'):
                matches = self.pattern_matcher.scan_text(
                    req['url'],
                    f"http_request_{i}_url"
                )
                all_secrets.extend(matches)
        
        # Scan HTTP responses
        for i, resp in enumerate(self.analysis_results['http_responses']):
            if resp.get('body'):
                matches = self.pattern_matcher.scan_text(
                    resp['body'],
                    f"http_response_{i}_body"
                )
                all_secrets.extend(matches)
        
        # Deduplicate secrets
        unique_secrets = []
        seen = set()
        for secret in all_secrets:
            key = (secret['type'], secret['value'])
            if key not in seen:
                seen.add(key)
                unique_secrets.append(secret)
        
        self.analysis_results['extracted_secrets'] = unique_secrets
        
        # Add detected patterns to streams
        for stream in self.analysis_results['tcp_streams']:
            stream['detected_patterns'] = []
            stream_id = stream['stream_id']
            
            for secret in unique_secrets:
                if f"tcp_stream_{stream_id}" in secret['source']:
                    if secret['type'] not in stream['detected_patterns']:
                        stream['detected_patterns'].append(secret['type'])
        
        self._print_success(f"Found {len(unique_secrets)} unique patterns/secrets")
        
        # Print interesting findings
        if unique_secrets:
            print(f"\n{Fore.YELLOW}Interesting findings:{Style.RESET_ALL}")
            for secret in unique_secrets:
                if secret['type'] in ['FLAG', 'PASSWORD', 'API_KEY', 'TOKEN']:
                    print(f"  {Fore.RED}[{secret['type']}]{Style.RESET_ALL} {secret['value'][:100]}")
                elif secret['type'] in ['PATH_TRAVERSAL', 'COMMAND_INJECTION', 'SQL_INJECTION']:
                    print(f"  {Fore.YELLOW}[{secret['type']}]{Style.RESET_ALL} {secret['value'][:100]}")
    
    def _calculate_statistics(self):
        """Calculate analysis statistics."""
        stats = {
            'total_tcp_streams': len(self.analysis_results['tcp_streams']),
            'total_http_requests': len(self.analysis_results['http_requests']),
            'total_http_responses': len(self.analysis_results['http_responses']),
            'total_secrets_found': len(self.analysis_results['extracted_secrets']),
            'secrets_by_type': {},
        }
        
        # Count secrets by type
        for secret in self.analysis_results['extracted_secrets']:
            secret_type = secret['type']
            stats['secrets_by_type'][secret_type] = stats['secrets_by_type'].get(secret_type, 0) + 1
        
        self.analysis_results['statistics'] = stats
    
    def save_results(self, formats: List[str]):
        """Save analysis results in specified formats.
        
        Args:
            formats: List of output formats ('json', 'txt', 'csv', or 'all')
        """
        if 'all' in formats:
            formats = ['json', 'txt', 'csv']
        
        base_name = Path(self.pcap_file).stem
        
        if 'json' in formats:
            self._save_json(base_name)
        
        if 'txt' in formats:
            self._save_text(base_name)
        
        if 'csv' in formats:
            self._save_csv(base_name)
    
    def _save_json(self, base_name: str):
        """Save results as JSON."""
        output_file = self.output_dir / f"{base_name}_analysis.json"
        
        # Convert bytes to strings for JSON serialization
        json_data = self._prepare_json_data(self.analysis_results)
        
        with open(output_file, 'w') as f:
            json.dump(json_data, f, indent=2, default=str)
        
        self._print_success(f"JSON report saved to {output_file}")
    
    def _prepare_json_data(self, data: Any) -> Any:
        """Prepare data for JSON serialization."""
        if isinstance(data, bytes):
            return data.decode('utf-8', errors='ignore')
        elif isinstance(data, dict):
            return {k: self._prepare_json_data(v) for k, v in data.items()}
        elif isinstance(data, list):
            return [self._prepare_json_data(item) for item in data]
        else:
            return data
    
    def _save_text(self, base_name: str):
        """Save results as human-readable text."""
        output_file = self.output_dir / f"{base_name}_analysis.txt"
        
        with open(output_file, 'w') as f:
            f.write("=" * 80 + "\n")
            f.write("PCAP ANALYSIS REPORT\n")
            f.write("=" * 80 + "\n\n")
            
            f.write(f"File: {self.analysis_results['file']}\n")
            f.write(f"Analysis Time: {self.analysis_results['analysis_time']}\n")
            f.write(f"Total Packets: {self.analysis_results['total_packets']}\n\n")
            
            # Statistics
            f.write("-" * 80 + "\n")
            f.write("STATISTICS\n")
            f.write("-" * 80 + "\n")
            stats = self.analysis_results['statistics']
            f.write(f"TCP Streams: {stats['total_tcp_streams']}\n")
            f.write(f"HTTP Requests: {stats['total_http_requests']}\n")
            f.write(f"HTTP Responses: {stats['total_http_responses']}\n")
            f.write(f"Secrets Found: {stats['total_secrets_found']}\n\n")
            
            if stats['secrets_by_type']:
                f.write("Secrets by Type:\n")
                for secret_type, count in stats['secrets_by_type'].items():
                    f.write(f"  {secret_type}: {count}\n")
                f.write("\n")
            
            # TCP Streams
            if self.analysis_results['tcp_streams']:
                f.write("-" * 80 + "\n")
                f.write("TCP STREAMS\n")
                f.write("-" * 80 + "\n\n")
                
                for stream in self.analysis_results['tcp_streams']:
                    f.write(f"Stream {stream['stream_id']}: {stream['stream_key']}\n")
                    f.write(f"  {stream['src_ip']}:{stream['src_port']} -> {stream['dst_ip']}:{stream['dst_port']}\n")
                    
                    # NEW: Show protocol information
                    if stream.get('protocol'):
                        protocol_desc = self.protocol_detector.get_protocol_description(stream['protocol'])
                        confidence = stream.get('protocol_confidence', 0) * 100
                        f.write(f"  Protocol: {protocol_desc} (confidence: {confidence:.0f}%)\n")
                    
                    if stream.get('is_encrypted'):
                        f.write(f"  Encryption: Yes\n")
                    else:
                        f.write(f"  Encryption: No\n")
                    
                    f.write(f"  Client to Server: {stream['client_to_server_bytes']} bytes\n")
                    f.write(f"  Server to Client: {stream['server_to_client_bytes']} bytes\n")
                    f.write(f"  Total Packets: {stream['total_packets']}\n")
                    
                    if stream.get('detected_patterns'):
                        f.write(f"  Detected Patterns: {', '.join(stream['detected_patterns'])}\n")
                    
                    if stream.get('payload_sent'):
                        f.write(f"\n  Payload Sent:\n")
                        f.write(self._format_payload(stream['payload_sent'], indent=4))
                    
                    if stream.get('payload_received'):
                        f.write(f"\n  Payload Received:\n")
                        f.write(self._format_payload(stream['payload_received'], indent=4))
                    
                    f.write("\n" + "-" * 80 + "\n\n")
            
            # HTTP Requests
            if self.analysis_results['http_requests']:
                f.write("-" * 80 + "\n")
                f.write("HTTP REQUESTS\n")
                f.write("-" * 80 + "\n\n")
                
                for req in self.analysis_results['http_requests']:
                    f.write(f"Packet {req['packet_num']}: {req['method']} {req['url']}\n")
                    f.write(f"  {req['src_ip']}:{req['src_port']} -> {req['dst_ip']}:{req['dst_port']}\n")
                    
                    if req.get('headers'):
                        f.write(f"  Headers:\n")
                        for key, value in req['headers'].items():
                            f.write(f"    {key}: {value}\n")
                    
                    if req.get('body'):
                        f.write(f"  Body:\n")
                        f.write(self._format_payload(req['body'], indent=4))
                    
                    f.write("\n")
            
            # HTTP Responses
            if self.analysis_results['http_responses']:
                f.write("-" * 80 + "\n")
                f.write("HTTP RESPONSES\n")
                f.write("-" * 80 + "\n\n")
                
                for resp in self.analysis_results['http_responses']:
                    f.write(f"Packet {resp['packet_num']}: {resp['status_code']} {resp['reason']}\n")
                    f.write(f"  {resp['src_ip']}:{resp['src_port']} -> {resp['dst_ip']}:{resp['dst_port']}\n")
                    
                    if resp.get('headers'):
                        f.write(f"  Headers:\n")
                        for key, value in resp['headers'].items():
                            f.write(f"    {key}: {value}\n")
                    
                    if resp.get('body'):
                        f.write(f"  Body:\n")
                        f.write(self._format_payload(resp['body'], indent=4))
                    
                    f.write("\n")
            
            # Extracted Secrets
            if self.analysis_results['extracted_secrets']:
                f.write("-" * 80 + "\n")
                f.write("EXTRACTED SECRETS AND PATTERNS\n")
                f.write("-" * 80 + "\n\n")
                
                for secret in self.analysis_results['extracted_secrets']:
                    f.write(f"[{secret['type']}] {secret['value']}\n")
                    f.write(f"  Source: {secret['source']}\n")
                    f.write(f"  Position: {secret['position']}\n\n")
        
        self._print_success(f"Text report saved to {output_file}")
    
    def _format_payload(self, payload: str, indent: int = 0) -> str:
        """Format payload for text output."""
        lines = payload.split('\n')
        formatted = []
        prefix = ' ' * indent
        
        for line in lines[:50]:  # Limit to first 50 lines
            formatted.append(f"{prefix}{line}\n")
        
        if len(lines) > 50:
            formatted.append(f"{prefix}... ({len(lines) - 50} more lines)\n")
        
        return ''.join(formatted)
    
    def _save_csv(self, base_name: str):
        """Save results as CSV files."""
        # Save TCP streams
        if self.analysis_results['tcp_streams']:
            output_file = self.output_dir / f"{base_name}_tcp_streams.csv"
            
            with open(output_file, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=[
                    'stream_id', 'stream_key', 'src_ip', 'dst_ip', 'src_port', 'dst_port',
                    'client_to_server_bytes', 'server_to_client_bytes', 'total_packets',
                    'detected_patterns'
                ])
                writer.writeheader()
                
                for stream in self.analysis_results['tcp_streams']:
                    row = stream.copy()
                    row['detected_patterns'] = ', '.join(stream.get('detected_patterns', []))
                    # Remove payload and metadata fields from CSV
                    row.pop('payload_sent', None)
                    row.pop('payload_received', None)
                    row.pop('payload_sent_hex', None)
                    row.pop('payload_received_hex', None)
                    row.pop('payload_sent_metadata', None)
                    row.pop('payload_received_metadata', None)
                    row.pop('protocol', None)
                    row.pop('protocol_confidence', None)
                    row.pop('is_encrypted', None)
                    writer.writerow(row)
            
            self._print_success(f"TCP streams CSV saved to {output_file}")
        
        # Save secrets
        if self.analysis_results['extracted_secrets']:
            output_file = self.output_dir / f"{base_name}_secrets.csv"
            
            with open(output_file, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=[
                    'type', 'value', 'source', 'position'
                ])
                writer.writeheader()
                
                for secret in self.analysis_results['extracted_secrets']:
                    # Only write fields that are in fieldnames
                    row = {k: v for k, v in secret.items() if k in ['type', 'value', 'source', 'position']}
                    writer.writerow(row)
            
            self._print_success(f"Secrets CSV saved to {output_file}")
    
    def _print_header(self, message: str):
        """Print a header message."""
        print(f"\n{Fore.CYAN}[*] {message}{Style.RESET_ALL}")
    
    def _print_success(self, message: str):
        """Print a success message."""
        print(f"{Fore.GREEN}[+] {message}{Style.RESET_ALL}")
    
    def _print_error(self, message: str):
        """Print an error message."""
        print(f"{Fore.RED}[!] {message}{Style.RESET_ALL}")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='PCAP Analyzer - Extract HTTP/TCP traffic and secrets from PCAP files',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python analyze_pcap.py capture.pcap
  python analyze_pcap.py capture.pcap -o ./results -f json
  python analyze_pcap.py capture.pcap -v --http-only
  python analyze_pcap.py capture.pcap --pattern custom_patterns.txt
        '''
    )
    
    parser.add_argument('pcap_file', help='Path to PCAP file (.pcap or .pcapng)')
    parser.add_argument('-o', '--output', default='./output', help='Output directory (default: ./output)')
    parser.add_argument('-f', '--format', default='all', choices=['json', 'txt', 'csv', 'all'],
                       help='Output format (default: all)')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('--http-only', action='store_true', help='Extract only HTTP traffic')
    parser.add_argument('--tcp-only', action='store_true', help='Extract only TCP streams')
    parser.add_argument('--pattern', help='Custom regex pattern file for detection')
    
    args = parser.parse_args()
    
    # Check if file exists
    if not os.path.exists(args.pcap_file):
        print(f"{Fore.RED}Error: File not found: {args.pcap_file}{Style.RESET_ALL}")
        sys.exit(1)
    
    # Create analyzer
    analyzer = PcapAnalyzer(
        args.pcap_file,
        output_dir=args.output,
        verbose=args.verbose,
        custom_patterns=args.pattern
    )
    
    # Run analysis
    analyzer.analyze(http_only=args.http_only, tcp_only=args.tcp_only)
    
    # Save results
    formats = [args.format] if args.format != 'all' else ['all']
    analyzer.save_results(formats)
    
    print(f"\n{Fore.GREEN}Analysis complete! Results saved to {args.output}{Style.RESET_ALL}")


if __name__ == '__main__':
    main()
