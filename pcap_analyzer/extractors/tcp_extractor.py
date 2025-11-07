"""TCP stream reconstruction and analysis."""

from typing import Dict, List, Any, Tuple
from collections import defaultdict
from scapy.all import TCP, IP, Raw
from scapy.packet import Packet


class TCPExtractor:
    """Extracts and reconstructs TCP streams from packets."""
    
    def __init__(self):
        """Initialize TCP extractor."""
        self.streams = defaultdict(lambda: {
            'client_to_server': b'',
            'server_to_client': b'',
            'packets': [],
            'src_ip': None,
            'dst_ip': None,
            'src_port': None,
            'dst_port': None,
        })
    
    def _get_stream_key(self, packet: Packet) -> Tuple[str, bool]:
        """Generate a unique key for a TCP stream and direction.
        
        Args:
            packet: The packet to process
            
        Returns:
            Tuple of (stream_key, is_client_to_server)
        """
        if not packet.haslayer(TCP) or not packet.haslayer(IP):
            return None, False
        
        ip_layer = packet[IP]
        tcp_layer = packet[TCP]
        
        # Create a canonical stream key (always use lower endpoint first)
        endpoints = sorted([
            (ip_layer.src, tcp_layer.sport),
            (ip_layer.dst, tcp_layer.dport)
        ])
        
        stream_key = f"{endpoints[0][0]}:{endpoints[0][1]}-{endpoints[1][0]}:{endpoints[1][1]}"
        
        # Determine direction using port heuristics
        # Typically, higher port numbers (ephemeral ports > 1024) indicate clients
        # and lower port numbers indicate servers
        if tcp_layer.sport > 1024 and tcp_layer.dport <= 1024:
            # Source is likely client (high ephemeral port) to server (low service port)
            is_client_to_server = True
        elif tcp_layer.dport > 1024 and tcp_layer.sport <= 1024:
            # Destination is likely client, so this is server to client
            is_client_to_server = False
        else:
            # Fallback: use sorted endpoints for consistency
            is_client_to_server = (ip_layer.src, tcp_layer.sport) == endpoints[0]
        
        return stream_key, is_client_to_server
    
    def process_packet(self, packet: Packet, packet_num: int):
        """Process a single packet and add it to the appropriate stream.
        
        Args:
            packet: The packet to process
            packet_num: The packet number in the capture
        """
        if not packet.haslayer(TCP) or not packet.haslayer(IP):
            return
        
        stream_key, is_client_to_server = self._get_stream_key(packet)
        if not stream_key:
            return
        
        ip_layer = packet[IP]
        tcp_layer = packet[TCP]
        
        # Initialize stream metadata if first packet
        stream = self.streams[stream_key]
        if stream['src_ip'] is None:
            stream['src_ip'] = ip_layer.src
            stream['dst_ip'] = ip_layer.dst
            stream['src_port'] = tcp_layer.sport
            stream['dst_port'] = tcp_layer.dport
        
        # Extract payload
        if packet.haslayer(Raw):
            payload = bytes(packet[Raw].load)
            
            if is_client_to_server:
                stream['client_to_server'] += payload
            else:
                stream['server_to_client'] += payload
        
        # Store packet metadata
        stream['packets'].append({
            'packet_num': packet_num,
            'timestamp': float(packet.time) if hasattr(packet, 'time') else 0,
            'flags': self._get_tcp_flags(tcp_layer),
            'seq': tcp_layer.seq,
            'ack': tcp_layer.ack,
            'payload_size': len(packet[Raw].load) if packet.haslayer(Raw) else 0,
            'direction': 'client_to_server' if is_client_to_server else 'server_to_client',
        })
    
    def _get_tcp_flags(self, tcp_layer: TCP) -> List[str]:
        """Extract TCP flags from the TCP layer.
        
        Args:
            tcp_layer: The TCP layer
            
        Returns:
            List of flag names
        """
        flags = []
        if tcp_layer.flags.S:
            flags.append('SYN')
        if tcp_layer.flags.A:
            flags.append('ACK')
        if tcp_layer.flags.F:
            flags.append('FIN')
        if tcp_layer.flags.R:
            flags.append('RST')
        if tcp_layer.flags.P:
            flags.append('PSH')
        if tcp_layer.flags.U:
            flags.append('URG')
        return flags
    
    def get_streams(self) -> Dict[str, Dict[str, Any]]:
        """Get all reconstructed TCP streams.
        
        Returns:
            Dictionary of stream data keyed by stream identifier
        """
        return dict(self.streams)
    
    def get_stream_summary(self) -> List[Dict[str, Any]]:
        """Get a summary of all TCP streams.
        
        Returns:
            List of stream summaries
        """
        summaries = []
        
        for stream_id, (stream_key, stream_data) in enumerate(self.streams.items()):
            summary = {
                'stream_id': stream_id,
                'stream_key': stream_key,
                'src_ip': stream_data['src_ip'],
                'dst_ip': stream_data['dst_ip'],
                'src_port': stream_data['src_port'],
                'dst_port': stream_data['dst_port'],
                'client_to_server_bytes': len(stream_data['client_to_server']),
                'server_to_client_bytes': len(stream_data['server_to_client']),
                'total_packets': len(stream_data['packets']),
                'client_to_server_payload': stream_data['client_to_server'],
                'server_to_client_payload': stream_data['server_to_client'],
            }
            summaries.append(summary)
        
        return summaries
    
    def extract_stream_data(self, stream_id: int) -> Dict[str, Any]:
        """Extract detailed data for a specific stream.
        
        Args:
            stream_id: The stream ID
            
        Returns:
            Dictionary containing stream details
        """
        if stream_id >= len(self.streams):
            return None
        
        stream_key = list(self.streams.keys())[stream_id]
        stream_data = self.streams[stream_key]
        
        return {
            'stream_id': stream_id,
            'stream_key': stream_key,
            'src_ip': stream_data['src_ip'],
            'dst_ip': stream_data['dst_ip'],
            'src_port': stream_data['src_port'],
            'dst_port': stream_data['dst_port'],
            'client_to_server': stream_data['client_to_server'],
            'server_to_client': stream_data['server_to_client'],
            'packets': stream_data['packets'],
        }
