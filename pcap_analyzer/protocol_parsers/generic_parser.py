"""Generic parser for unknown or unsupported protocols."""

from typing import Dict, Any
from .base_parser import BaseParser


class GenericParser(BaseParser):
    """Generic parser that handles any protocol gracefully."""
    
    def parse(self, data: bytes) -> Dict[str, Any]:
        """Parse data using generic approach.
        
        Args:
            data: Raw bytes to parse
            
        Returns:
            Dictionary with parsed data
        """
        if not data:
            return {
                'display_text': '[Empty]',
                'hex_dump': '',
                'metadata': {'size': 0, 'type': 'empty'},
            }
        
        # Analyze the data
        metadata = self.extract_metadata(data)
        
        # Generate hex dump
        hex_dump = self._generate_hex_dump(data)
        
        # Try to create a readable display
        if metadata.get('is_encrypted'):
            display_text = f"[ENCRYPTED DATA - {len(data)} bytes]\n{hex_dump[:500]}"
        elif metadata.get('is_binary'):
            display_text = f"[BINARY DATA - {len(data)} bytes]\n{hex_dump[:500]}"
        else:
            # Try to decode as text
            display_text = self.safe_decode(data)
        
        return {
            'display_text': display_text,
            'hex_dump': hex_dump,
            'metadata': metadata,
        }
    
    def _generate_hex_dump(self, data: bytes, limit: int = 256) -> str:
        """Generate hex dump of data.
        
        Args:
            data: Bytes to dump
            limit: Maximum bytes to include
            
        Returns:
            Formatted hex dump
        """
        if self.encoding_handler:
            return self.encoding_handler._generate_hex_dump(data, limit)
        
        # Simple fallback hex dump
        data_to_dump = data[:limit] if len(data) > limit else data
        hex_str = ' '.join(f'{b:02x}' for b in data_to_dump)
        
        if len(data) > limit:
            hex_str += f' ... ({len(data) - limit} more bytes)'
        
        return hex_str
