"""Protocol detection engine for PCAP analysis."""

from typing import Dict, Any, Optional, Tuple
import re


class ProtocolDetector:
    """Detects network protocols from packet data and port numbers."""
    
    # Well-known port mappings
    PORT_PROTOCOLS = {
        # Web protocols
        80: 'http',
        443: 'https',
        8080: 'http',
        8443: 'https',
        
        # Database protocols
        5432: 'postgresql',
        3306: 'mysql',
        27017: 'mongodb',
        6379: 'redis',
        11211: 'memcached',
        9042: 'cassandra',
        
        # Message queues
        5672: 'amqp',  # RabbitMQ
        9092: 'kafka',
        1883: 'mqtt',
        8883: 'mqtt',
        
        # Mail protocols
        25: 'smtp',
        110: 'pop3',
        143: 'imap',
        587: 'smtp',
        993: 'imap',
        995: 'pop3',
        
        # File transfer
        20: 'ftp-data',
        21: 'ftp',
        22: 'ssh',
        445: 'smb',
        2049: 'nfs',
        
        # DNS
        53: 'dns',
        
        # Other common protocols
        23: 'telnet',
        3389: 'rdp',
        5900: 'vnc',
    }
    
    # Protocol signatures (magic bytes / patterns)
    PROTOCOL_SIGNATURES = {
        'http': [
            (b'GET ', 0),
            (b'POST ', 0),
            (b'PUT ', 0),
            (b'DELETE ', 0),
            (b'HEAD ', 0),
            (b'OPTIONS ', 0),
            (b'HTTP/', 0),
        ],
        'tls': [
            (b'\x16\x03', 0),  # TLS handshake
            (b'\x17\x03', 0),  # TLS application data
        ],
        'ssh': [
            (b'SSH-', 0),
        ],
        'redis': [
            (b'*', 0),  # RESP arrays
            (b'+', 0),  # RESP simple strings
            (b'-', 0),  # RESP errors
            (b':', 0),  # RESP integers
            (b'$', 0),  # RESP bulk strings
        ],
        'smtp': [
            (b'HELO ', 0),
            (b'EHLO ', 0),
            (b'MAIL FROM:', 0),
            (b'220 ', 0),
        ],
        'ftp': [
            (b'USER ', 0),
            (b'PASS ', 0),
            (b'220 ', 0),
        ],
        'dns': [
            # DNS queries typically have specific structure
            # but harder to detect without full parsing
        ],
        'postgresql': [
            # PostgreSQL startup message format
        ],
    }
    
    def __init__(self):
        """Initialize the protocol detector."""
        pass
    
    def detect_protocol(self, data: bytes, src_port: int, dst_port: int) -> Dict[str, Any]:
        """Detect the protocol from packet data and ports.
        
        Args:
            data: Packet payload
            src_port: Source port
            dst_port: Destination port
            
        Returns:
            Dictionary with protocol information including name and confidence
        """
        # Try port-based detection first
        port_protocol = self._detect_by_port(src_port, dst_port)
        
        # Try signature-based detection
        signature_protocol = self._detect_by_signature(data)
        
        # Determine final protocol and confidence
        if signature_protocol and port_protocol:
            if signature_protocol == port_protocol:
                protocol = signature_protocol
                confidence = 0.95
            else:
                # Signature takes precedence over port
                protocol = signature_protocol
                confidence = 0.85
        elif signature_protocol:
            protocol = signature_protocol
            confidence = 0.80
        elif port_protocol:
            protocol = port_protocol
            confidence = 0.60
        else:
            protocol = 'unknown'
            confidence = 0.0
        
        # Check if likely encrypted
        is_encrypted = self._is_encrypted_protocol(protocol, data)
        
        return {
            'protocol': protocol,
            'confidence': confidence,
            'is_encrypted': is_encrypted,
            'port_hint': port_protocol,
            'signature_hint': signature_protocol,
        }
    
    def _detect_by_port(self, src_port: int, dst_port: int) -> Optional[str]:
        """Detect protocol based on port numbers.
        
        Args:
            src_port: Source port
            dst_port: Destination port
            
        Returns:
            Protocol name or None
        """
        # Check destination port first (usually the service port)
        if dst_port in self.PORT_PROTOCOLS:
            return self.PORT_PROTOCOLS[dst_port]
        
        # Check source port
        if src_port in self.PORT_PROTOCOLS:
            return self.PORT_PROTOCOLS[src_port]
        
        return None
    
    def _detect_by_signature(self, data: bytes) -> Optional[str]:
        """Detect protocol based on data signatures.
        
        Args:
            data: Packet payload
            
        Returns:
            Protocol name or None
        """
        if not data:
            return None
        
        # Check each protocol's signatures
        for protocol, signatures in self.PROTOCOL_SIGNATURES.items():
            for signature, offset in signatures:
                if len(data) > offset + len(signature):
                    if data[offset:offset+len(signature)] == signature:
                        return protocol
        
        return None
    
    def _is_encrypted_protocol(self, protocol: str, data: bytes) -> bool:
        """Determine if protocol uses encryption.
        
        Args:
            protocol: Detected protocol name
            data: Packet payload
            
        Returns:
            True if protocol is encrypted
        """
        # Known encrypted protocols
        encrypted_protocols = {'https', 'tls', 'ssh', 'smb', 'imaps', 'pop3s'}
        
        if protocol in encrypted_protocols:
            return True
        
        # Check for TLS signature even if protocol is unknown
        if data and len(data) >= 2:
            if data[0:2] in (b'\x16\x03', b'\x17\x03'):
                return True
        
        return False
    
    def get_protocol_description(self, protocol: str) -> str:
        """Get a human-readable description of the protocol.
        
        Args:
            protocol: Protocol name
            
        Returns:
            Description string
        """
        descriptions = {
            'http': 'HTTP (Hypertext Transfer Protocol)',
            'https': 'HTTPS (HTTP over TLS)',
            'tls': 'TLS (Transport Layer Security)',
            'ssh': 'SSH (Secure Shell)',
            'redis': 'Redis (Remote Dictionary Server)',
            'postgresql': 'PostgreSQL Database',
            'mysql': 'MySQL Database',
            'mongodb': 'MongoDB Database',
            'smtp': 'SMTP (Simple Mail Transfer Protocol)',
            'pop3': 'POP3 (Post Office Protocol)',
            'imap': 'IMAP (Internet Message Access Protocol)',
            'ftp': 'FTP (File Transfer Protocol)',
            'dns': 'DNS (Domain Name System)',
            'amqp': 'AMQP (RabbitMQ)',
            'mqtt': 'MQTT (Message Queuing Telemetry Transport)',
            'smb': 'SMB (Server Message Block)',
            'unknown': 'Unknown Protocol',
        }
        
        return descriptions.get(protocol, f'{protocol.upper()} Protocol')
