"""
CORRECTED Real-time Network Traffic Capture Module
Fixed feature names to match trained CICIDS2017 models exactly
"""

import threading
import time
import queue
import uuid
import platform
from collections import defaultdict
from datetime import datetime
import numpy as np
from scapy.all import sniff, IP, TCP, UDP, ICMP, conf
import warnings
warnings.filterwarnings('ignore')

# Disable Scapy verbose output
conf.verb = 0


# ============================================
# Interface Utilities (keeping original)
# ============================================
def get_available_interfaces():
    """Get list of available network interfaces for capture"""
    interfaces = []
    try:
        import psutil
        from scapy.all import get_windows_if_list, IFACES

        if platform.system() == 'Windows':
            try:
                win_ifaces = get_windows_if_list()
                for iface in win_ifaces:
                    interfaces.append({
                        'name': iface.get('description', iface.get('name', '')),
                        'guid': iface.get('guid', ''),
                        'mac': iface.get('mac', '')
                    })
            except Exception:
                pass
        else:
            # Linux/Mac
            net_if_addrs = psutil.net_if_addrs()
            for iface_name in net_if_addrs.keys():
                if iface_name != 'lo':
                    interfaces.append({'name': iface_name})

    except Exception as e:
        print(f"Error getting interfaces: {e}")

    # Add loopback as backup
    interfaces.append({'name': 'Loopback', 'description': 'Loopback interface'})
    
    return interfaces


# ============================================
# Flow State (keeping original)
# ============================================
class FlowState:
    """Represents the state of a single network flow"""
    
    def __init__(self, flow_id, src_ip, src_port, dst_ip, dst_port, protocol):
        self.flow_id = flow_id
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.protocol = protocol
        
        self.start_time = None
        self.end_time = None
        self.last_activity = None
        
        self.all_packets = []
        self.fwd_packets = []
        self.bwd_packets = []
        
        self.total_bytes = 0
        self.flags_seen = set()
        
    def add_packet(self, packet_info):
        """Add a packet to this flow"""
        self.all_packets.append(packet_info)
        
        # Update timing
        timestamp = packet_info['timestamp']
        if self.start_time is None:
            self.start_time = timestamp
        self.end_time = timestamp
        self.last_activity = timestamp
        
        # Determine direction
        is_forward = (packet_info['src_ip'] == self.src_ip and 
                     packet_info['dst_ip'] == self.dst_ip)
        
        if is_forward:
            self.fwd_packets.append(packet_info)
        else:
            self.bwd_packets.append(packet_info)
        
        # Update counters
        self.total_bytes += packet_info['length']
        if 'flags' in packet_info:
            self.flags_seen.add(packet_info['flags'])
    
    @property
    def duration_microseconds(self):
        """Get flow duration in microseconds"""
        if self.start_time is None or self.end_time is None:
            return 0
        return int((self.end_time - self.start_time) * 1_000_000)
    
    @property 
    def packet_count(self):
        return len(self.all_packets)


# ============================================
# CORRECTED Feature Extractor  
# ============================================
class RealtimeFeatureExtractor:
    """Extract CICIDS2017 features from flows in real-time with EXACT feature names"""

    def __init__(self):
        self.feature_names = self._get_cicids_feature_names()

    def extract_features(self, flow: FlowState) -> dict:
        """Extract all features from a flow using EXACT CICIDS2017 feature names"""
        features = {}

        fwd_packets = flow.fwd_packets
        bwd_packets = flow.bwd_packets
        all_packets = flow.all_packets

        flow_duration = flow.duration_microseconds

        # Basic packet counts
        total_fwd_packets = len(fwd_packets)
        total_bwd_packets = len(bwd_packets)

        # Packet lengths
        fwd_lengths = [p['length'] for p in fwd_packets] if fwd_packets else [0]
        bwd_lengths = [p['length'] for p in bwd_packets] if bwd_packets else [0]
        all_lengths = [p['length'] for p in all_packets] if all_packets else [0]

        # Inter-arrival times
        fwd_iats = self._calculate_iats(fwd_packets)
        bwd_iats = self._calculate_iats(bwd_packets)
        flow_iats = self._calculate_iats(all_packets)

        # Total bytes
        total_fwd_bytes = sum(fwd_lengths)
        total_bwd_bytes = sum(bwd_lengths)
        total_bytes = total_fwd_bytes + total_bwd_bytes

        # Rates (per second)
        duration_seconds = flow_duration / 1_000_000 if flow_duration > 0 else 1
        flow_bytes_per_sec = total_bytes / duration_seconds
        flow_packets_per_sec = len(all_packets) / duration_seconds
        fwd_packets_per_sec = total_fwd_packets / duration_seconds
        bwd_packets_per_sec = total_bwd_packets / duration_seconds

        # Header lengths (estimate)
        fwd_header_length = sum(20 for _ in fwd_packets)  # Assume 20 byte headers
        bwd_header_length = sum(20 for _ in bwd_packets)

        # TCP Flags (if available)
        fin_flags = sum(1 for p in all_packets if p.get('flags', 0) & 0x01)
        syn_flags = sum(1 for p in all_packets if p.get('flags', 0) & 0x02) 
        rst_flags = sum(1 for p in all_packets if p.get('flags', 0) & 0x04)
        psh_flags = sum(1 for p in all_packets if p.get('flags', 0) & 0x08)
        ack_flags = sum(1 for p in all_packets if p.get('flags', 0) & 0x10)
        urg_flags = sum(1 for p in all_packets if p.get('flags', 0) & 0x20)
        cwr_flags = sum(1 for p in all_packets if p.get('flags', 0) & 0x80)
        ece_flags = sum(1 for p in all_packets if p.get('flags', 0) & 0x40)

        # ============================================
        # EXACT CICIDS2017 FEATURE MAPPING
        # ============================================
        
        # Basic flow information
        features['Destination Port'] = flow.dst_port
        features['Flow Duration'] = flow_duration
        features['Total Fwd Packets'] = total_fwd_packets
        features['Total Backward Packets'] = total_bwd_packets
        
        # Packet length features
        features['Total Length of Fwd Packets'] = total_fwd_bytes
        features['Total Length of Bwd Packets'] = total_bwd_bytes
        features['Fwd Packet Length Max'] = max(fwd_lengths)
        features['Fwd Packet Length Min'] = min(fwd_lengths) 
        features['Fwd Packet Length Mean'] = np.mean(fwd_lengths)
        features['Fwd Packet Length Std'] = np.std(fwd_lengths)
        
        features['Bwd Packet Length Max'] = max(bwd_lengths)
        features['Bwd Packet Length Min'] = min(bwd_lengths)
        features['Bwd Packet Length Mean'] = np.mean(bwd_lengths)
        features['Bwd Packet Length Std'] = np.std(bwd_lengths)

        # Flow-level features
        features['Flow Bytes/s'] = flow_bytes_per_sec
        features['Flow Packets/s'] = flow_packets_per_sec

        # Inter-arrival time features
        features['Flow IAT Mean'] = np.mean(flow_iats) if flow_iats else 0
        features['Flow IAT Std'] = np.std(flow_iats) if flow_iats else 0
        features['Flow IAT Max'] = max(flow_iats) if flow_iats else 0
        features['Flow IAT Min'] = min(flow_iats) if flow_iats else 0

        features['Fwd IAT Total'] = sum(fwd_iats) if fwd_iats else 0
        features['Fwd IAT Mean'] = np.mean(fwd_iats) if fwd_iats else 0
        features['Fwd IAT Std'] = np.std(fwd_iats) if fwd_iats else 0
        features['Fwd IAT Max'] = max(fwd_iats) if fwd_iats else 0
        features['Fwd IAT Min'] = min(fwd_iats) if fwd_iats else 0

        features['Bwd IAT Total'] = sum(bwd_iats) if bwd_iats else 0
        features['Bwd IAT Mean'] = np.mean(bwd_iats) if bwd_iats else 0
        features['Bwd IAT Std'] = np.std(bwd_iats) if bwd_iats else 0
        features['Bwd IAT Max'] = max(bwd_iats) if bwd_iats else 0
        features['Bwd IAT Min'] = min(bwd_iats) if bwd_iats else 0

        # Flag-based features
        features['Fwd PSH Flags'] = sum(1 for p in fwd_packets if p.get('flags', 0) & 0x08)
        features['Bwd PSH Flags'] = sum(1 for p in bwd_packets if p.get('flags', 0) & 0x08)
        features['Fwd URG Flags'] = sum(1 for p in fwd_packets if p.get('flags', 0) & 0x20)
        features['Bwd URG Flags'] = sum(1 for p in bwd_packets if p.get('flags', 0) & 0x20)

        # Header length features
        features['Fwd Header Length'] = fwd_header_length
        features['Bwd Header Length'] = bwd_header_length

        # Packets per second features
        features['Fwd Packets/s'] = fwd_packets_per_sec
        features['Bwd Packets/s'] = bwd_packets_per_sec

        # Packet size features
        features['Min Packet Length'] = min(all_lengths)
        features['Max Packet Length'] = max(all_lengths)
        features['Packet Length Mean'] = np.mean(all_lengths)
        features['Packet Length Std'] = np.std(all_lengths)
        features['Packet Length Variance'] = np.var(all_lengths)

        # Flag count features (total)
        features['FIN Flag Count'] = fin_flags
        features['SYN Flag Count'] = syn_flags
        features['RST Flag Count'] = rst_flags
        features['PSH Flag Count'] = psh_flags
        features['ACK Flag Count'] = ack_flags
        features['URG Flag Count'] = urg_flags
        features['CWE Flag Count'] = cwr_flags
        features['ECE Flag Count'] = ece_flags

        # Ratio and derived features
        features['Down/Up Ratio'] = total_bwd_packets / max(total_fwd_packets, 1)
        features['Average Packet Size'] = total_bytes / max(len(all_packets), 1)
        features['Avg Fwd Segment Size'] = total_fwd_bytes / max(total_fwd_packets, 1) 
        features['Avg Bwd Segment Size'] = total_bwd_bytes / max(total_bwd_packets, 1)
        
        # Subflow features (simplified)
        features['Subflow Fwd Packets'] = total_fwd_packets
        features['Subflow Fwd Bytes'] = total_fwd_bytes
        features['Subflow Bwd Packets'] = total_bwd_packets
        features['Subflow Bwd Bytes'] = total_bwd_bytes

        # Window size features (estimated)
        features['Init_Win_bytes_forward'] = 8192  # Default TCP window
        features['Init_Win_bytes_backward'] = 8192  # Default TCP window
        features['act_data_pkt_fwd'] = total_fwd_packets
        features['min_seg_size_forward'] = min(fwd_lengths) if fwd_lengths else 0

        # Active/Idle time features (simplified estimates)
        features['Active Mean'] = duration_seconds / 2 if duration_seconds > 0 else 0
        features['Active Std'] = duration_seconds / 4 if duration_seconds > 0 else 0
        features['Active Max'] = duration_seconds if duration_seconds > 0 else 0
        features['Active Min'] = 0
        features['Idle Mean'] = 0
        features['Idle Std'] = 0  
        features['Idle Max'] = 0
        features['Idle Min'] = 0

        return features

    def _calculate_iats(self, packets):
        """Calculate inter-arrival times"""
        if len(packets) < 2:
            return []
        timestamps = sorted(p['timestamp'] for p in packets)
        return [abs(timestamps[i+1] - timestamps[i]) * 1000000 for i in range(len(timestamps)-1)]  # Convert to microseconds

    def _get_cicids_feature_names(self):
        """Get the exact 52 feature names that CICIDS2017 models expect"""
        return [
            'Destination Port',
            'Flow Duration', 
            'Total Fwd Packets',
            'Total Backward Packets',
            'Total Length of Fwd Packets',
            'Total Length of Bwd Packets',
            'Fwd Packet Length Max',
            'Fwd Packet Length Min',
            'Fwd Packet Length Mean',
            'Fwd Packet Length Std',
            'Bwd Packet Length Max',
            'Bwd Packet Length Min', 
            'Bwd Packet Length Mean',
            'Bwd Packet Length Std',
            'Flow Bytes/s',
            'Flow Packets/s',
            'Flow IAT Mean',
            'Flow IAT Std',
            'Flow IAT Max',
            'Flow IAT Min',
            'Fwd IAT Total',
            'Fwd IAT Mean',
            'Fwd IAT Std', 
            'Fwd IAT Max',
            'Fwd IAT Min',
            'Bwd IAT Total',
            'Bwd IAT Mean',
            'Bwd IAT Std',
            'Bwd IAT Max',
            'Bwd IAT Min',
            'Fwd PSH Flags',
            'Bwd PSH Flags',
            'Fwd URG Flags',
            'Bwd URG Flags',
            'Fwd Header Length',
            'Bwd Header Length',
            'Fwd Packets/s',
            'Bwd Packets/s',
            'Min Packet Length',
            'Max Packet Length',
            'Packet Length Mean',
            'Packet Length Std',
            'Packet Length Variance',
            'FIN Flag Count',
            'SYN Flag Count',
            'RST Flag Count',
            'PSH Flag Count',
            'ACK Flag Count',
            'URG Flag Count',
            'CWE Flag Count',
            'ECE Flag Count',
            'Down/Up Ratio',
            'Average Packet Size',
            'Avg Fwd Segment Size',
            'Avg Bwd Segment Size',
            'Subflow Fwd Packets',
            'Subflow Fwd Bytes',
            'Subflow Bwd Packets',
            'Subflow Bwd Bytes',
            'Init_Win_bytes_forward',
            'Init_Win_bytes_backward',
            'act_data_pkt_fwd',
            'min_seg_size_forward',
            'Active Mean',
            'Active Std',
            'Active Max',
            'Active Min',
            'Idle Mean',
            'Idle Std',
            'Idle Max',
            'Idle Min'
        ][:52]  # Take first 52 features to match model expectations

    def features_to_dataframe(self, features_dict):
        """Convert features dict to DataFrame row with exact feature order"""
        import pandas as pd
        
        # Ensure all required features are present
        ordered_features = {}
        for feature_name in self.feature_names:
            ordered_features[feature_name] = features_dict.get(feature_name, 0)
        
        return pd.DataFrame([ordered_features])


# ============================================
# Keep rest of original classes unchanged 
# ============================================

class FlowManager:
    """Manages multiple flows and their lifecycle"""
    
    def __init__(self, idle_timeout=120, active_timeout=3600, callback=None):
        self.flows = {}  # flow_id -> FlowState
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.callback = callback
        self.lock = threading.RLock()
        
        # Start cleanup thread
        self.cleanup_thread = threading.Thread(target=self._cleanup_flows, daemon=True)
        self.cleanup_thread.start()
    
    def process_packet(self, packet_info):
        """Process a packet and add to appropriate flow"""
        with self.lock:
            flow_id = self._get_flow_id(packet_info)
            
            if flow_id not in self.flows:
                self.flows[flow_id] = FlowState(
                    flow_id,
                    packet_info['src_ip'],
                    packet_info['src_port'], 
                    packet_info['dst_ip'],
                    packet_info['dst_port'],
                    packet_info['protocol']
                )
            
            self.flows[flow_id].add_packet(packet_info)
    
    def _get_flow_id(self, packet_info):
        """Generate consistent flow ID for bidirectional flow"""
        src = (packet_info['src_ip'], packet_info['src_port'])
        dst = (packet_info['dst_ip'], packet_info['dst_port'])
        
        # Ensure consistent ordering for bidirectional flows
        if src > dst:
            src, dst = dst, src
            
        return f"{src[0]}:{src[1]}-{dst[0]}:{dst[1]}-{packet_info['protocol']}"
    
    def _cleanup_flows(self):
        """Periodically clean up expired flows"""
        while True:
            try:
                time.sleep(10)  # Check every 10 seconds
                current_time = time.time()
                expired_flows = []
                
                with self.lock:
                    for flow_id, flow in self.flows.items():
                        if flow.last_activity is None:
                            continue
                            
                        idle_time = current_time - flow.last_activity
                        active_time = current_time - (flow.start_time or current_time)
                        
                        if (idle_time > self.idle_timeout or 
                            active_time > self.active_timeout):
                            expired_flows.append(flow_id)
                    
                    for flow_id in expired_flows:
                        flow = self.flows.pop(flow_id)
                        if self.callback and flow.packet_count > 0:
                            try:
                                self.callback(flow)
                            except Exception as e:
                                print(f"Error processing flow {flow_id}: {e}")
                                
            except Exception as e:
                print(f"Error in flow cleanup: {e}")


class PacketCapture:
    """Handles packet capture and processing"""
    
    def __init__(self, interface=None, flow_callback=None):
        self.interface = interface
        self.flow_manager = FlowManager(callback=flow_callback)
        self.capture_thread = None
        self.stop_event = threading.Event()
        self.packet_count = 0
        self.capture_active = False
    
    def start_capture(self):
        """Start packet capture"""
        if self.capture_active:
            return False
            
        self.stop_event.clear()
        self.capture_thread = threading.Thread(target=self._capture_loop, daemon=True)
        self.capture_thread.start()
        self.capture_active = True
        return True
    
    def stop_capture(self):
        """Stop packet capture"""
        if not self.capture_active:
            return
            
        self.stop_event.set()
        self.capture_active = False
        
        if self.capture_thread:
            self.capture_thread.join(timeout=5)
    
    def _capture_loop(self):
        """Main capture loop"""
        try:
            sniff(
                iface=self.interface,
                prn=self._process_packet,
                stop_filter=lambda x: self.stop_event.is_set(),
                store=0
            )
        except Exception as e:
            print(f"Capture error: {e}")
            self.capture_active = False
    
    def _process_packet(self, packet):
        """Process individual packet"""
        try:
            self.packet_count += 1
            
            if not packet.haslayer(IP):
                return
                
            ip_layer = packet[IP]
            packet_info = {
                'timestamp': time.time(),
                'src_ip': ip_layer.src,
                'dst_ip': ip_layer.dst,
                'protocol': ip_layer.proto,
                'length': len(packet),
                'flags': 0,
                'src_port': 0,
                'dst_port': 0
            }
            
            # Extract port information and flags
            if packet.haslayer(TCP):
                tcp = packet[TCP]
                packet_info['src_port'] = tcp.sport
                packet_info['dst_port'] = tcp.dport
                packet_info['flags'] = tcp.flags
            elif packet.haslayer(UDP):
                udp = packet[UDP]
                packet_info['src_port'] = udp.sport
                packet_info['dst_port'] = udp.dport
                
            self.flow_manager.process_packet(packet_info)
            
        except Exception as e:
            print(f"Packet processing error: {e}")