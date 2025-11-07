"""SSH protocol parser."""

from typing import Dict, Any
from .base_parser import BaseParser


class SSHParser(BaseParser):
    """Parser for SSH encrypted traffic."""
    
    def parse(self, data: bytes) -> Dict[str, Any]:
        """Parse SSH protocol data.
        
        Args:
            data: Raw bytes to parse
            
        Returns:
            Dictionary with SSH metadata
        """
        if not data:
            return {
                'display_text': '[Empty]',
                'hex_dump': '',
                'metadata': {'size': 0, 'type': 'empty'},
            }
        
        metadata = self.extract_metadata(data)
        metadata['protocol'] = 'ssh'
        metadata['is_encrypted'] = True
        
        # Check for SSH banner
        ssh_version = self._extract_ssh_version(data)
        if ssh_version:
            metadata['ssh_version'] = ssh_version
        
        # Generate hex dump
        hex_dump = self._generate_hex_dump(data) if self.encoding_handler else ''
        
        # Create display text
        display_lines = ['[SSH Encrypted Data]']
        if ssh_version:
            display_lines.append(f"  SSH Version: {ssh_version}")
        else:
            display_lines.append("  (Encrypted session data)")
        
        display_lines.append(f"  Data Length: {len(data)} bytes")
        display_lines.append(f"\nHex Dump (first 256 bytes):")
        display_lines.append(hex_dump[:1000])
        
        display_text = '\n'.join(display_lines)
        
        return {
            'display_text': display_text,
            'hex_dump': hex_dump,
            'metadata': metadata,
        }
    
    def _extract_ssh_version(self, data: bytes) -> str:
        """Extract SSH version string from banner.
        
        Args:
            data: SSH data
            
        Returns:
            SSH version string or empty string
        """
        try:
            # SSH banner starts with "SSH-"
            if data.startswith(b'SSH-'):
                # Find end of line
                end = data.find(b'\r\n')
                if end == -1:
                    end = data.find(b'\n')
                if end > 0:
                    return data[:end].decode('ascii', errors='ignore')
        except (UnicodeDecodeError, AttributeError, IndexError):
            pass
        
        return ''
    
    def _generate_hex_dump(self, data: bytes, limit: int = 256) -> str:
        """Generate hex dump."""
        if self.encoding_handler:
            return self.encoding_handler._generate_hex_dump(data, limit)
        return ''
