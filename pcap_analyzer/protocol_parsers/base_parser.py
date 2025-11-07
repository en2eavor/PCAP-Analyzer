"""Base parser for protocol-specific data extraction."""

from typing import Dict, Any, Optional
from abc import ABC, abstractmethod


class BaseParser(ABC):
    """Base class for all protocol parsers."""
    
    def __init__(self, encoding_handler=None):
        """Initialize the parser.
        
        Args:
            encoding_handler: EncodingHandler instance for smart decoding
        """
        self.encoding_handler = encoding_handler
    
    @abstractmethod
    def parse(self, data: bytes) -> Dict[str, Any]:
        """Parse protocol-specific data.
        
        Args:
            data: Raw bytes to parse
            
        Returns:
            Dictionary with parsed data including:
                - display_text: Human-readable representation
                - hex_dump: Hex dump of data
                - metadata: Protocol-specific metadata
        """
        pass
    
    def is_encrypted(self, data: bytes) -> bool:
        """Check if data appears to be encrypted.
        
        Args:
            data: Bytes to check
            
        Returns:
            True if data appears encrypted
        """
        if self.encoding_handler:
            analysis = self.encoding_handler.analyze_data(data)
            return analysis['type'] == 'encrypted'
        return False
    
    def is_binary(self, data: bytes) -> bool:
        """Check if data is binary.
        
        Args:
            data: Bytes to check
            
        Returns:
            True if data is binary
        """
        if self.encoding_handler:
            analysis = self.encoding_handler.analyze_data(data)
            return analysis['type'] in ('binary', 'encrypted')
        return False
    
    def safe_decode(self, data: bytes) -> str:
        """Safely decode bytes to string.
        
        Args:
            data: Bytes to decode
            
        Returns:
            Decoded string or hex representation
        """
        if self.encoding_handler:
            return self.encoding_handler.smart_decode(data)
        else:
            # Fallback to simple UTF-8 decode
            try:
                return data.decode('utf-8', errors='replace')
            except (UnicodeDecodeError, AttributeError):
                return data.hex()
    
    def extract_metadata(self, data: bytes) -> Dict[str, Any]:
        """Extract common metadata from data.
        
        Args:
            data: Bytes to analyze
            
        Returns:
            Dictionary with metadata
        """
        metadata = {
            'size': len(data),
            'is_encrypted': self.is_encrypted(data),
            'is_binary': self.is_binary(data),
        }
        
        if self.encoding_handler:
            analysis = self.encoding_handler.analyze_data(data)
            metadata.update({
                'entropy': analysis['entropy'],
                'data_type': analysis['type'],
                'encoding': analysis['encoding'],
            })
        
        return metadata
    
    def format_for_display(self, data: bytes, max_length: int = 1000) -> str:
        """Format data for human-readable display.
        
        Args:
            data: Bytes to format
            max_length: Maximum length of output
            
        Returns:
            Formatted string
        """
        decoded = self.safe_decode(data)
        
        if len(decoded) > max_length:
            return decoded[:max_length] + f'\n... ({len(decoded) - max_length} more characters)'
        
        return decoded
