#!/usr/bin/env python3
"""
Example usage of PCAP Analyzer as a Python library.
"""

import sys
sys.path.insert(0, 'pcap_analyzer')

from pcap_analyzer.analyze_pcap import PcapAnalyzer

def main():
    import os
    
    # Use the reference PCAP file if it exists
    pcap_file = '20251018120600.pcapng'
    if not os.path.exists(pcap_file):
        print(f"Error: PCAP file '{pcap_file}' not found")
        print("Please provide a valid PCAP file path")
        return
    
    # Create analyzer instance
    analyzer = PcapAnalyzer(
        pcap_file=pcap_file,
        output_dir='./example_output',
        verbose=True
    )
    
    # Run analysis
    print("Starting analysis...")
    analyzer.analyze()
    
    # Access results programmatically
    results = analyzer.analysis_results
    
    print(f"\n=== Analysis Summary ===")
    print(f"Total packets: {results['total_packets']}")
    print(f"TCP streams: {len(results['tcp_streams'])}")
    print(f"HTTP requests: {len(results['http_requests'])}")
    print(f"Secrets found: {len(results['extracted_secrets'])}")
    
    # Print extracted secrets
    print(f"\n=== Extracted Secrets ===")
    for secret in results['extracted_secrets']:
        print(f"Type: {secret['type']}")
        print(f"Value: {secret['value']}")
        print(f"Source: {secret['source']}")
        print()
    
    # Save results
    analyzer.save_results(['json', 'txt'])
    
    print("Analysis complete!")

if __name__ == '__main__':
    main()
