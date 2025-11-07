# PCAP Analyzer

A comprehensive Python tool for automatically parsing PCAP files to extract critical network traffic information including HTTP/TCP/Socket communications, payloads, endpoints, and responses.

## Features

### Protocol Support & Smart Detection
The analyzer now includes **intelligent protocol detection** that automatically identifies and properly handles different network protocols:

- **Application Layer**: HTTP, HTTPS/TLS, SSH
- **Databases**: PostgreSQL, MySQL, MongoDB, Redis, Memcached, Cassandra  
- **Message Queues**: RabbitMQ (AMQP), Kafka, MQTT
- **Mail Protocols**: SMTP, POP3, IMAP
- **File Transfer**: FTP, SMB, NFS
- **Other**: DNS, Telnet, RDP, VNC

**Smart Encoding**:
- Automatically detects encrypted traffic (TLS, SSH) and displays hex dumps instead of scrambled text
- Entropy analysis to identify encryption (Shannon entropy > 7.5)
- Multi-encoding support (UTF-8, ASCII, Latin-1, UTF-16)
- Protocol-specific parsing for Redis, PostgreSQL, and more
- Graceful fallback for unknown protocols

### Automatic Extraction
- **HTTP Analysis:**
  - Requested endpoints (URLs, paths)
  - HTTP methods (GET, POST, etc.)
  - Request headers and body/payload
  - Response status codes
  - Response headers and body/data

- **TCP Analysis:**
  - Source and destination IPs/ports
  - Complete TCP stream reconstruction
  - **Protocol detection** with confidence scoring
  - **Encryption detection** (TLS, SSH, etc.)
  - Payload extraction from TCP segments
  - Session tracking
  - Bidirectional flow reconstruction

- **Redis Protocol (RESP):**
  - Extracts Redis commands (LPUSH, BRPOP, GET, SET, etc.)
  - Parses RESP protocol responses
  - Identifies Redis traffic on port 6379

- **PostgreSQL Protocol:**
  - Extracts SQL queries (SELECT, INSERT, UPDATE, DELETE, etc.)
  - Parses PostgreSQL wire protocol
  - Identifies PostgreSQL traffic on port 5432

- **TLS/SSL Analysis:**
  - Detects TLS handshakes
  - Identifies TLS versions (1.0, 1.1, 1.2, 1.3)
  - Shows cipher suites and content types
  - Properly displays encrypted data as hex dumps

- **Pattern Detection:**
  - Flags (e.g., `ICC{...}`)
  - API keys and tokens
  - Credentials (usernames, passwords)
  - Path traversal attempts (`../`, etc.)
  - Command injection patterns
  - SQL injection attempts
  - Email addresses and URLs

### Output Formats
- **JSON**: Structured data for programmatic analysis
- **TXT**: Human-readable summary report with protocol information
- **CSV**: Spreadsheet-compatible format for streams and secrets

## Installation

1. Clone the repository:
```bash
git clone https://github.com/en2eavor/pcap.git
cd pcap
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

### Dependencies
- `scapy>=2.5.0` - Network packet manipulation
- `python-magic>=0.4.27` - File type identification
- `colorama>=0.4.6` - Colored terminal output

## Usage

### Basic Usage

Analyze a PCAP file with all output formats:
```bash
python pcap_analyzer/analyze_pcap.py <pcap_file>
```

### Command-Line Options

```bash
python pcap_analyzer/analyze_pcap.py <pcap_file> [options]

Options:
  -o, --output DIR          Output directory (default: ./output)
  -f, --format FORMAT       Output format: json, txt, csv, all (default: all)
  -v, --verbose            Verbose output
  --http-only              Extract only HTTP traffic
  --tcp-only               Extract only TCP streams
  --pattern FILE           Custom regex pattern file for detection
```

### Examples

**Analyze with verbose output:**
```bash
python pcap_analyzer/analyze_pcap.py capture.pcap -v
```

**Save only JSON output to custom directory:**
```bash
python pcap_analyzer/analyze_pcap.py capture.pcap -o ./results -f json
```

**Extract only HTTP traffic:**
```bash
python pcap_analyzer/analyze_pcap.py capture.pcap --http-only
```

**Extract only TCP streams:**
```bash
python pcap_analyzer/analyze_pcap.py capture.pcap --tcp-only
```

**Use custom pattern file:**
```bash
python pcap_analyzer/analyze_pcap.py capture.pcap --pattern custom_patterns.txt
```

### Custom Pattern File Format

Create a text file with patterns in the format `TYPE:REGEX`:

```
CUSTOM_FLAG:custom\{[^\}]+\}
CUSTOM_KEY:secret_key_[a-zA-Z0-9]{16}
# Lines starting with # are comments
```

## Output Files

When analyzing `example.pcap`, the following files are generated in the output directory:

- `example_analysis.json` - Complete analysis in JSON format
- `example_analysis.txt` - Human-readable text report
- `example_tcp_streams.csv` - TCP streams in CSV format
- `example_secrets.csv` - Extracted secrets/patterns in CSV format

### JSON Output Structure

```json
{
  "file": "example.pcap",
  "analysis_time": "2024-01-01T12:00:00",
  "total_packets": 100,
  "tcp_streams": [
    {
      "stream_id": 0,
      "src_ip": "10.0.0.1",
      "dst_ip": "10.0.0.2",
      "src_port": 12345,
      "dst_port": 6379,
      "protocol": "redis",
      "protocol_confidence": 0.95,
      "is_encrypted": false,
      "payload_sent": "[Redis Commands]\n  LPUSH celery {...}\n  BRPOP celery 1",
      "payload_received": "[Redis Commands]\n  +OK\n  :1",
      "detected_patterns": []
    },
    {
      "stream_id": 1,
      "src_ip": "10.0.0.1",
      "dst_ip": "10.0.0.2",
      "src_port": 44321,
      "dst_port": 22,
      "protocol": "ssh",
      "protocol_confidence": 0.60,
      "is_encrypted": true,
      "payload_sent": "[SSH Encrypted Data]\n  Data Length: 2592 bytes\n  Hex Dump: 00000000  73 74 ab 48 ...",
      "payload_received": "[SSH Encrypted Data]\n  ...",
      "detected_patterns": []
    }
  ],
  "http_requests": [...],
  "http_responses": [...],
  "extracted_secrets": [
    {
      "type": "FLAG",
      "value": "CTF{example_flag}",
      "source": "tcp_stream_0_server_to_client",
      "position": 42
    }
  ],
  "statistics": {...}
}
```

## Example Analysis

The repository includes a sample PCAP file `20251018120600.pcapng`. To analyze it:

```bash
python pcap_analyzer/analyze_pcap.py 20251018120600.pcapng -v
```

This will extract:
- TCP streams with menu options and commands
- **Protocol detection** (automatically identifies the protocol used)
- Path traversal attempts (e.g., `../flag`)
- Extracted flags and secrets
- Complete payload reconstruction with smart encoding

### Example Output for Different Protocols

**Redis Traffic (Port 6379):**
```
Stream 9: 172.22.0.4:6379-172.22.0.7:39778
  Protocol: Redis (Remote Dictionary Server) (confidence: 95%)
  Encryption: No
  
  Payload Received:
    [Redis Commands]
      LPUSH celery {"body": "...", "task": "tasks.submit_flags_task"}
      BRPOP celery 1
```

**SSH Traffic (Port 22):**
```
Stream 0: 10.80.0.1:55298-10.80.10.2:22
  Protocol: SSH (Secure Shell) (confidence: 60%)
  Encryption: Yes
  
  Payload Sent:
    [SSH Encrypted Data]
      (Encrypted session data)
      Data Length: 2592 bytes
    
    Hex Dump (first 256 bytes):
    00000000  73 74 ab 48 67 98 02 7a c2 15 7f 72 5a 60 4a a3   st.Hg..z...rZ`J.
    00000010  de 96 87 18 a4 f7 62 b4 88 34 75 e1 d1 18 fd 9a   ......b..4u.....
    ...
```

**PostgreSQL Traffic (Port 5432):**
```
Stream 13: 172.22.0.5:5432-172.22.0.7:33634
  Protocol: PostgreSQL Database (confidence: 60%)
  Encryption: No
  
  Payload Sent:
    [PostgreSQL Queries]
      BEGIN
      UPDATE flags SET status = 'SKIPPED' WHERE status = 'QUEUED'
      COMMIT
```

## Architecture

```
pcap_analyzer/
├── analyze_pcap.py              # Main script and CLI interface
├── encoding_handler.py          # Smart data encoding and entropy analysis
├── protocol_detector.py         # Protocol detection engine
├── protocol_parsers/            # Protocol-specific parsers
│   ├── __init__.py
│   ├── base_parser.py           # Base parser class
│   ├── generic_parser.py        # Fallback for unknown protocols
│   ├── redis_parser.py          # Redis RESP protocol parser
│   ├── postgresql_parser.py     # PostgreSQL wire protocol parser
│   ├── tls_parser.py            # TLS/SSL parser
│   └── ssh_parser.py            # SSH protocol parser
└── extractors/
    ├── __init__.py              # Package initialization
    ├── http_extractor.py        # HTTP request/response parsing
    ├── tcp_extractor.py         # TCP stream reconstruction
    └── pattern_matcher.py       # Pattern detection and matching
```

### Key Components

- **PcapAnalyzer**: Main analyzer class orchestrating the extraction process
- **EncodingHandler**: Smart encoding detection with entropy analysis to identify encrypted data
- **ProtocolDetector**: Detects protocols using port numbers and data signatures
- **Protocol Parsers**: Specialized parsers for different protocols (Redis, PostgreSQL, TLS, SSH, etc.)
- **TCPExtractor**: Reconstructs TCP streams from individual packets
- **HTTPExtractor**: Parses HTTP requests and responses
- **PatternMatcher**: Detects flags, secrets, and exploitation patterns using regex

### How It Works

1. **Packet Processing**: Scapy loads and processes all packets from the PCAP file
2. **Stream Reconstruction**: TCP streams are reassembled from individual packets
3. **Protocol Detection**: Each stream is analyzed to identify the protocol:
   - Port-based detection (e.g., 6379 = Redis, 5432 = PostgreSQL)
   - Signature-based detection (magic bytes, protocol patterns)
   - Entropy analysis for encryption detection
4. **Smart Parsing**: Protocol-specific parsers extract meaningful data:
   - Redis commands (LPUSH, BRPOP, GET, SET, etc.)
   - PostgreSQL queries (SELECT, INSERT, UPDATE, etc.)
   - TLS handshake information
   - Or graceful hex dump for encrypted/binary data
5. **Output Generation**: Results are formatted in JSON, TXT, and CSV formats

## Troubleshooting

### Common Issues

**Import Error: No module named 'scapy'**
```bash
pip install scapy
```

**Permission Denied**
- Ensure you have read permissions for the PCAP file
- On Linux/Mac, you may need sudo for certain network operations

**Corrupted PCAP File**
- Verify the file is a valid PCAP/PCAPNG using `file <filename>`
- Try opening with Wireshark to confirm validity

**Large Files**
- Use verbose mode (`-v`) to see progress
- Consider filtering the PCAP first with `tcpdump` or `editcap`

### Performance Tips

For large PCAP files:
1. Filter unnecessary traffic beforehand
2. Use specific extraction modes (`--http-only` or `--tcp-only`)
3. Disable verbose mode for faster processing


## Author
