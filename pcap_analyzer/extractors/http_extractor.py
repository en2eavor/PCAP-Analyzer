"""HTTP request and response extraction."""

from typing import List, Dict, Any, Optional
from scapy.all import TCP, IP, Raw
from scapy.packet import Packet
import re


class HTTPExtractor:
    """Extracts HTTP requests and responses from packets."""
    
    def __init__(self):
        """Initialize HTTP extractor."""
        self.http_transactions = []
        self.pending_requests = {}  # Track requests waiting for responses
    
    def process_packet(self, packet: Packet, packet_num: int):
        """Process a single packet for HTTP data.
        
        Args:
            packet: The packet to process
            packet_num: The packet number in the capture
        """
        if not packet.haslayer(TCP) or not packet.haslayer(Raw):
            return
        
        payload = bytes(packet[Raw].load)
        
        # Try to parse as HTTP request
        http_request = self._parse_http_request(payload)
        if http_request:
            http_request['packet_num'] = packet_num
            http_request['timestamp'] = float(packet.time) if hasattr(packet, 'time') else 0
            
            if packet.haslayer(IP):
                http_request['src_ip'] = packet[IP].src
                http_request['dst_ip'] = packet[IP].dst
                http_request['src_port'] = packet[TCP].sport
                http_request['dst_port'] = packet[TCP].dport
                
                # Store request for matching with response
                key = f"{packet[IP].dst}:{packet[TCP].dport}"
                self.pending_requests[key] = http_request
            
            self.http_transactions.append(http_request)
            return
        
        # Try to parse as HTTP response
        http_response = self._parse_http_response(payload)
        if http_response:
            http_response['packet_num'] = packet_num
            http_response['timestamp'] = float(packet.time) if hasattr(packet, 'time') else 0
            
            if packet.haslayer(IP):
                http_response['src_ip'] = packet[IP].src
                http_response['dst_ip'] = packet[IP].dst
                http_response['src_port'] = packet[TCP].sport
                http_response['dst_port'] = packet[TCP].dport
                
                # Try to match with a pending request
                key = f"{packet[IP].src}:{packet[TCP].sport}"
                if key in self.pending_requests:
                    request = self.pending_requests[key]
                    http_response['matched_request'] = request
                    del self.pending_requests[key]
            
            self.http_transactions.append(http_response)
    
    def _parse_http_request(self, payload: bytes) -> Optional[Dict[str, Any]]:
        """Parse HTTP request from payload.
        
        Args:
            payload: The packet payload
            
        Returns:
            Dictionary with request data or None
        """
        try:
            text = payload.decode('utf-8', errors='ignore')
        except:
            return None
        
        # Check for HTTP request line
        lines = text.split('\r\n')
        if not lines:
            return None
        
        request_line = lines[0]
        # Match: METHOD /path HTTP/version
        match = re.match(r'^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT)\s+(\S+)\s+HTTP/(\d\.\d)', request_line)
        if not match:
            return None
        
        method, path, version = match.groups()
        
        # Parse headers
        headers = {}
        body_start = -1
        for i, line in enumerate(lines[1:], 1):
            if line == '':
                body_start = i + 1
                break
            if ':' in line:
                key, value = line.split(':', 1)
                headers[key.strip()] = value.strip()
        
        # Extract body if present
        body = ''
        if body_start > 0 and body_start < len(lines):
            body = '\r\n'.join(lines[body_start:])
        
        # Build URL
        host = headers.get('Host', '')
        url = f"http://{host}{path}" if host else path
        
        return {
            'type': 'request',
            'method': method,
            'path': path,
            'url': url,
            'version': version,
            'headers': headers,
            'body': body,
            'raw_payload': payload,
        }
    
    def _parse_http_response(self, payload: bytes) -> Optional[Dict[str, Any]]:
        """Parse HTTP response from payload.
        
        Args:
            payload: The packet payload
            
        Returns:
            Dictionary with response data or None
        """
        try:
            text = payload.decode('utf-8', errors='ignore')
        except:
            return None
        
        # Check for HTTP response line
        lines = text.split('\r\n')
        if not lines:
            return None
        
        status_line = lines[0]
        # Match: HTTP/version STATUS_CODE Reason
        match = re.match(r'^HTTP/(\d\.\d)\s+(\d{3})\s*(.*)', status_line)
        if not match:
            return None
        
        version, status_code, reason = match.groups()
        
        # Parse headers
        headers = {}
        body_start = -1
        for i, line in enumerate(lines[1:], 1):
            if line == '':
                body_start = i + 1
                break
            if ':' in line:
                key, value = line.split(':', 1)
                headers[key.strip()] = value.strip()
        
        # Extract body if present
        body = ''
        if body_start > 0 and body_start < len(lines):
            body = '\r\n'.join(lines[body_start:])
        
        return {
            'type': 'response',
            'version': version,
            'status_code': int(status_code),
            'reason': reason.strip(),
            'headers': headers,
            'body': body,
            'raw_payload': payload,
        }
    
    def get_transactions(self) -> List[Dict[str, Any]]:
        """Get all HTTP transactions.
        
        Returns:
            List of HTTP requests and responses
        """
        return self.http_transactions
    
    def get_requests(self) -> List[Dict[str, Any]]:
        """Get only HTTP requests.
        
        Returns:
            List of HTTP requests
        """
        return [t for t in self.http_transactions if t.get('type') == 'request']
    
    def get_responses(self) -> List[Dict[str, Any]]:
        """Get only HTTP responses.
        
        Returns:
            List of HTTP responses
        """
        return [t for t in self.http_transactions if t.get('type') == 'response']
