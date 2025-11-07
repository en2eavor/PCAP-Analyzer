"""Redis protocol (RESP) parser."""

from typing import Dict, Any, List
from .base_parser import BaseParser


class RedisParser(BaseParser):
    """Parser for Redis RESP (REdis Serialization Protocol)."""
    
    def parse(self, data: bytes) -> Dict[str, Any]:
        """Parse Redis RESP protocol data.
        
        Args:
            data: Raw bytes to parse
            
        Returns:
            Dictionary with parsed Redis commands and responses
        """
        if not data:
            return {
                'display_text': '[Empty]',
                'hex_dump': '',
                'metadata': {'size': 0, 'type': 'empty'},
            }
        
        metadata = self.extract_metadata(data)
        metadata['protocol'] = 'redis'
        
        # Try to parse as text first
        try:
            text = data.decode('utf-8', errors='replace')
            commands = self._extract_redis_commands(text)
            
            if commands:
                display_lines = ['[Redis Commands]']
                for cmd in commands:
                    display_lines.append(f'  {cmd}')
                display_text = '\n'.join(display_lines)
                metadata['commands'] = commands
            else:
                display_text = text
        except (UnicodeDecodeError, AttributeError):
            display_text = self.safe_decode(data)
        
        hex_dump = self._generate_hex_dump(data) if self.encoding_handler else ''
        
        return {
            'display_text': display_text,
            'hex_dump': hex_dump,
            'metadata': metadata,
        }
    
    def _extract_redis_commands(self, text: str) -> List[str]:
        """Extract Redis commands from RESP text.
        
        Args:
            text: Decoded text
            
        Returns:
            List of extracted commands
        """
        commands = []
        lines = text.split('\r\n')
        
        i = 0
        while i < len(lines):
            line = lines[i].strip()
            
            # RESP array indicator
            if line.startswith('*'):
                try:
                    array_len = int(line[1:])
                    cmd_parts = []
                    i += 1
                    
                    # Read array elements
                    for _ in range(array_len):
                        if i < len(lines) and lines[i].startswith('$'):
                            # Bulk string length
                            i += 1
                            if i < len(lines):
                                cmd_parts.append(lines[i])
                                i += 1
                        else:
                            i += 1
                    
                    if cmd_parts:
                        commands.append(' '.join(cmd_parts))
                    continue
                except (ValueError, IndexError):
                    pass
            
            # Simple string response
            elif line.startswith('+'):
                commands.append(line)
            
            # Error response
            elif line.startswith('-'):
                commands.append(line)
            
            # Integer response
            elif line.startswith(':'):
                commands.append(line)
            
            i += 1
        
        return commands
    
    def _generate_hex_dump(self, data: bytes, limit: int = 256) -> str:
        """Generate hex dump."""
        if self.encoding_handler:
            return self.encoding_handler._generate_hex_dump(data, limit)
        return ''
