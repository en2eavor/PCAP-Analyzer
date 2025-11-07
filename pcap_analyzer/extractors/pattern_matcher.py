"""Pattern matching for flags, secrets, and exploitation attempts."""

import re
from typing import List, Dict, Any


class PatternMatcher:
    """Detects flags, secrets, credentials, and exploitation patterns."""
    
    def __init__(self, custom_patterns_file: str = None):
        """Initialize pattern matcher with default and custom patterns.
        
        Args:
            custom_patterns_file: Optional file path containing custom regex patterns
        """
        self.patterns = {
            'FLAG': [
                r'ICC\{[A-Za-z0-9]+\}',
            ],
            'API_KEY': [
                r'api[_-]?key[_-]?[:=]\s*["\']?([A-Za-z0-9_\-]{20,})["\']?',
                r'apikey[_-]?[:=]\s*["\']?([A-Za-z0-9_\-]{20,})["\']?',
            ],
            'TOKEN': [
                r'token[_-]?[:=]\s*["\']?([A-Za-z0-9_\-\.]{20,})["\']?',
                r'bearer\s+([A-Za-z0-9_\-\.]{20,})',
                r'authorization:\s*bearer\s+([A-Za-z0-9_\-\.]{20,})',
            ],
            'PASSWORD': [
                r'password[_-]?[:=]\s*["\']?([^\s"\']{3,})["\']?',
                r'passwd[_-]?[:=]\s*["\']?([^\s"\']{3,})["\']?',
                r'pwd[_-]?[:=]\s*["\']?([^\s"\']{3,})["\']?',
            ],
            'USERNAME': [
                r'username[_-]?[:=]\s*["\']?([^\s"\']{3,})["\']?',
                r'user[_-]?[:=]\s*["\']?([^\s"\']{3,})["\']?',
                r'login[_-]?[:=]\s*["\']?([^\s"\']{3,})["\']?',
            ],
            'PATH_TRAVERSAL': [
                r'\.\./+',
                r'\.\.\%2[fF]',
                r'\.\.\\+',
            ],
            'COMMAND_INJECTION': [
                r';\s*(cat|ls|pwd|whoami|id|uname)',
                r'\|\s*(cat|ls|pwd|whoami|id|uname)',
                r'`[^`]+`',
                r'\$\([^\)]+\)',
            ],
            'SQL_INJECTION': [
                r"'\s*OR\s*'1'\s*=\s*'1'",
                r"'\s*OR\s*1\s*=\s*1",
                r'UNION\s+SELECT',
                r'--\s*$',
            ],
            'EMAIL': [
                r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
            ],
            'IP_ADDRESS': [
                r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
            ],
            'URL': [
                r'https?://[^\s<>"{}|\\^`\[\]]+',
            ],
        }
        
        if custom_patterns_file:
            self._load_custom_patterns(custom_patterns_file)
    
    def _load_custom_patterns(self, filepath: str):
        """Load custom patterns from a file."""
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        parts = line.split(':', 1)
                        if len(parts) == 2:
                            pattern_type, pattern = parts
                            if pattern_type not in self.patterns:
                                self.patterns[pattern_type] = []
                            self.patterns[pattern_type].append(pattern)
        except Exception as e:
            print(f"Warning: Could not load custom patterns from {filepath}: {e}")
    
    def scan_data(self, data: bytes, source: str = "unknown") -> List[Dict[str, Any]]:
        """Scan data for patterns and return matches.
        
        Args:
            data: The data to scan (bytes)
            source: Source identifier for the data
            
        Returns:
            List of dictionaries containing pattern matches
        """
        results = []
        
        try:
            # Try to decode as UTF-8
            text = data.decode('utf-8', errors='ignore')
        except:
            text = str(data)
        
        for pattern_type, pattern_list in self.patterns.items():
            for pattern in pattern_list:
                try:
                    matches = re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE)
                    for match in matches:
                        result = {
                            'type': pattern_type,
                            'value': match.group(0),
                            'source': source,
                            'position': match.start(),
                        }
                        # Add captured groups if any
                        if match.groups():
                            result['captured'] = match.groups()
                        results.append(result)
                except re.error:
                    # Skip invalid regex patterns
                    continue
        
        return results
    
    def scan_text(self, text: str, source: str = "unknown") -> List[Dict[str, Any]]:
        """Scan text string for patterns.
        
        Args:
            text: The text to scan
            source: Source identifier for the text
            
        Returns:
            List of dictionaries containing pattern matches
        """
        return self.scan_data(text.encode('utf-8'), source)
