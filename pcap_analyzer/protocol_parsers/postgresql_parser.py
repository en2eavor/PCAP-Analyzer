"""PostgreSQL protocol parser."""

from typing import Dict, Any, List
from .base_parser import BaseParser


class PostgreSQLParser(BaseParser):
    """Parser for PostgreSQL wire protocol."""
    
    def parse(self, data: bytes) -> Dict[str, Any]:
        """Parse PostgreSQL protocol data.
        
        Args:
            data: Raw bytes to parse
            
        Returns:
            Dictionary with parsed PostgreSQL queries and responses
        """
        if not data:
            return {
                'display_text': '[Empty]',
                'hex_dump': '',
                'metadata': {'size': 0, 'type': 'empty'},
            }
        
        metadata = self.extract_metadata(data)
        metadata['protocol'] = 'postgresql'
        
        # Try to extract SQL queries
        queries = self._extract_sql_queries(data)
        
        # Generate display text
        if queries:
            display_lines = ['[PostgreSQL Queries]']
            for query in queries:
                display_lines.append(f'  {query}')
            display_text = '\n'.join(display_lines)
            metadata['queries'] = queries
        else:
            # Try to decode as text
            display_text = self.safe_decode(data)
        
        hex_dump = self._generate_hex_dump(data) if self.encoding_handler else ''
        
        return {
            'display_text': display_text,
            'hex_dump': hex_dump,
            'metadata': metadata,
        }
    
    def _extract_sql_queries(self, data: bytes) -> List[str]:
        """Extract SQL queries from PostgreSQL protocol data.
        
        Args:
            data: PostgreSQL protocol data
            
        Returns:
            List of SQL queries found
        """
        queries = []
        
        try:
            # Try to decode and look for SQL keywords
            text = data.decode('utf-8', errors='ignore')
            
            # Common SQL keywords
            sql_keywords = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'BEGIN', 'COMMIT', 
                          'CREATE', 'ALTER', 'DROP', 'GRANT', 'REVOKE']
            
            # Split by null bytes and newlines
            parts = text.replace('\x00', '\n').split('\n')
            
            for part in parts:
                part = part.strip()
                if not part:
                    continue
                
                # Check if this looks like SQL
                upper_part = part.upper()
                for keyword in sql_keywords:
                    if keyword in upper_part:
                        # Clean up the query
                        if len(part) > 10 and len(part) < 500:
                            queries.append(part)
                        break
        except (UnicodeDecodeError, AttributeError):
            pass
        
        return queries[:10]  # Limit to first 10 queries
    
    def _generate_hex_dump(self, data: bytes, limit: int = 256) -> str:
        """Generate hex dump."""
        if self.encoding_handler:
            return self.encoding_handler._generate_hex_dump(data, limit)
        return ''
