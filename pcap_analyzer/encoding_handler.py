"""Smart encoding and data analysis handler for PCAP payloads."""

import math
from typing import Dict, Any, Optional


class EncodingHandler:
    """Handles intelligent encoding detection and data representation."""
    
    def __init__(self, entropy_threshold: float = 7.5, max_binary_display: int = 256):
        """Initialize the encoding handler.
        
        Args:
            entropy_threshold: Entropy above this value suggests encryption (default: 7.5)
            max_binary_display: Maximum bytes to show in hex dumps (default: 256)
        """
        self.entropy_threshold = entropy_threshold
        self.max_binary_display = max_binary_display
    
    def analyze_data(self, data: bytes, protocol: Optional[str] = None) -> Dict[str, Any]:
        """Analyze data and return best representation.
        
        Args:
            data: Raw bytes to analyze
            protocol: Optional protocol hint
            
        Returns:
            Dictionary with analysis results including type, encoding, and decoded text
        """
        if not data:
            return {
                'type': 'empty',
                'encoding': 'none',
                'is_printable': False,
                'entropy': 0.0,
                'decoded_text': '',
                'hex_dump': '',
                'preview': '[Empty]',
            }
        
        # Calculate entropy
        entropy = self._calculate_entropy(data)
        
        # Check if data is printable
        is_printable = self._is_printable(data)
        
        # Determine data type
        if entropy > self.entropy_threshold:
            data_type = 'encrypted'
        elif is_printable:
            data_type = 'text'
        else:
            data_type = 'binary'
        
        # Try to decode as text
        decoded_text = None
        encoding = None
        
        if data_type == 'text' or (data_type == 'binary' and is_printable):
            decoded_text, encoding = self._smart_decode(data)
        
        # Generate hex dump for binary/encrypted data
        hex_dump = self._generate_hex_dump(data, limit=self.max_binary_display)
        
        # Create preview
        if decoded_text:
            preview = decoded_text[:200] + ('...' if len(decoded_text) > 200 else '')
        else:
            preview = f"[{data_type.upper()}] {hex_dump[:100]}"
        
        return {
            'type': data_type,
            'encoding': encoding or 'hex',
            'is_printable': is_printable,
            'entropy': entropy,
            'decoded_text': decoded_text or '',
            'hex_dump': hex_dump,
            'preview': preview,
        }
    
    def smart_decode(self, data: bytes, protocol: Optional[str] = None) -> str:
        """Intelligently decode bytes to a displayable string.
        
        Args:
            data: Raw bytes to decode
            protocol: Optional protocol hint
            
        Returns:
            Decoded string or hex representation
        """
        analysis = self.analyze_data(data, protocol)
        
        if analysis['decoded_text']:
            return analysis['decoded_text']
        else:
            # Return hex dump with indication of data type
            return f"[{analysis['type'].upper()} - {len(data)} bytes]\n{analysis['hex_dump']}"
    
    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data.
        
        Args:
            data: Bytes to analyze
            
        Returns:
            Entropy value (0-8 bits per byte)
        """
        if not data:
            return 0.0
        
        # Count byte frequency
        byte_counts = [0] * 256
        for byte in data:
            byte_counts[byte] += 1
        
        # Calculate entropy
        entropy = 0.0
        data_len = len(data)
        
        for count in byte_counts:
            if count > 0:
                probability = count / data_len
                entropy -= probability * math.log2(probability)
        
        return entropy
    
    def _is_printable(self, data: bytes, threshold: float = 0.75) -> bool:
        """Check if data is mostly printable ASCII/UTF-8.
        
        Args:
            data: Bytes to check
            threshold: Minimum ratio of printable characters (default: 0.75)
            
        Returns:
            True if data appears to be text
        """
        if not data:
            return False
        
        printable_count = 0
        
        for byte in data:
            # Printable ASCII (space to ~) or common whitespace
            if (32 <= byte <= 126) or byte in (9, 10, 13):
                printable_count += 1
            # Allow some UTF-8 continuation bytes
            elif byte >= 128:
                printable_count += 0.5
        
        ratio = printable_count / len(data)
        return ratio >= threshold
    
    def _smart_decode(self, data: bytes) -> tuple:
        """Try various encodings to decode data.
        
        Args:
            data: Bytes to decode
            
        Returns:
            Tuple of (decoded_string, encoding_name) or (None, None)
        """
        # Try encodings in order of preference
        encodings = ['utf-8', 'ascii', 'latin-1', 'utf-16', 'cp1252']
        
        for encoding in encodings:
            try:
                decoded = data.decode(encoding)
                # Verify it's actually readable (no excessive control chars)
                if self._is_readable_text(decoded):
                    return decoded, encoding
            except (UnicodeDecodeError, LookupError):
                continue
        
        return None, None
    
    def _is_readable_text(self, text: str) -> bool:
        """Check if decoded text is actually readable.
        
        Args:
            text: Decoded string to check
            
        Returns:
            True if text appears readable
        """
        if not text:
            return False
        
        # Count control characters (excluding common whitespace)
        control_count = sum(1 for c in text if ord(c) < 32 and c not in '\t\n\r')
        
        # If more than 10% control characters, it's probably not readable
        return (control_count / len(text)) < 0.1
    
    def _generate_hex_dump(self, data: bytes, limit: Optional[int] = None) -> str:
        """Generate a hex dump of data.
        
        Args:
            data: Bytes to dump
            limit: Maximum bytes to include (None for all)
            
        Returns:
            Formatted hex dump string
        """
        if limit and len(data) > limit:
            data_to_dump = data[:limit]
            truncated = True
        else:
            data_to_dump = data
            truncated = False
        
        lines = []
        for i in range(0, len(data_to_dump), 16):
            chunk = data_to_dump[i:i+16]
            
            # Hex representation
            hex_part = ' '.join(f'{b:02x}' for b in chunk)
            
            # ASCII representation
            ascii_part = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in chunk)
            
            lines.append(f'{i:08x}  {hex_part:<48}  {ascii_part}')
        
        result = '\n'.join(lines)
        
        if truncated:
            result += f'\n... ({len(data) - limit} more bytes)'
        
        return result
