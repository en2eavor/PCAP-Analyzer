"""TLS/SSL protocol parser."""

from typing import Dict, Any
from .base_parser import BaseParser


class TLSParser(BaseParser):
    """Parser for TLS/SSL encrypted traffic."""
    
    # TLS content types
    CONTENT_TYPES = {
        20: 'ChangeCipherSpec',
        21: 'Alert',
        22: 'Handshake',
        23: 'Application Data',
    }
    
    # TLS versions
    TLS_VERSIONS = {
        0x0301: 'TLS 1.0',
        0x0302: 'TLS 1.1',
        0x0303: 'TLS 1.2',
        0x0304: 'TLS 1.3',
        0x0300: 'SSL 3.0',
    }
    
    def parse(self, data: bytes) -> Dict[str, Any]:
        """Parse TLS protocol data.
        
        Args:
            data: Raw bytes to parse
            
        Returns:
            Dictionary with TLS metadata and hex dump
        """
        if not data:
            return {
                'display_text': '[Empty]',
                'hex_dump': '',
                'metadata': {'size': 0, 'type': 'empty'},
            }
        
        metadata = self.extract_metadata(data)
        metadata['protocol'] = 'tls'
        metadata['is_encrypted'] = True
        
        # Try to extract TLS header info
        tls_info = self._parse_tls_header(data)
        if tls_info:
            metadata.update(tls_info)
        
        # Generate hex dump
        hex_dump = self._generate_hex_dump(data) if self.encoding_handler else ''
        
        # Create display text
        display_lines = ['[TLS/SSL Encrypted Data]']
        if tls_info:
            if 'version' in tls_info:
                display_lines.append(f"  Version: {tls_info['version']}")
            if 'content_type' in tls_info:
                display_lines.append(f"  Content Type: {tls_info['content_type']}")
            if 'length' in tls_info:
                display_lines.append(f"  Length: {tls_info['length']} bytes")
        
        display_lines.append(f"\nHex Dump (first 256 bytes):")
        display_lines.append(hex_dump[:1000])
        
        display_text = '\n'.join(display_lines)
        
        return {
            'display_text': display_text,
            'hex_dump': hex_dump,
            'metadata': metadata,
        }
    
    def _parse_tls_header(self, data: bytes) -> Dict[str, Any]:
        """Parse TLS record header.
        
        Args:
            data: TLS record data
            
        Returns:
            Dictionary with TLS header info or empty dict
        """
        if len(data) < 5:
            return {}
        
        try:
            content_type = data[0]
            version = (data[1] << 8) | data[2]
            length = (data[3] << 8) | data[4]
            
            info = {
                'content_type': self.CONTENT_TYPES.get(content_type, f'Unknown ({content_type})'),
                'version': self.TLS_VERSIONS.get(version, f'Unknown (0x{version:04x})'),
                'length': length,
            }
            
            return info
        except (IndexError, TypeError):
            return {}
    
    def _generate_hex_dump(self, data: bytes, limit: int = 256) -> str:
        """Generate hex dump."""
        if self.encoding_handler:
            return self.encoding_handler._generate_hex_dump(data, limit)
        return ''
