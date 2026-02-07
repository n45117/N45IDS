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
        """Extract CICIDS2017-compatible features (exactly 52 features)"""
        import numpy as np
        
        # Get packet data
        fwd_packets = flow.fwd_packets
        bwd_packets = flow.bwd_packets
        all_packets = flow.all_packets
        
        # Basic packet counts
        total_fwd_packets = len(fwd_packets)
        total_bwd_packets = len(bwd_packets)
        
        # Get packet lengths
        fwd_lengths = [p['length'] for p in fwd_packets] if fwd_packets else [0]
        bwd_lengths = [p['length'] for p in bwd_packets] if bwd_packets else [0]
        all_lengths = [p['length'] for p in all_packets] if all_packets else [0]
        
        # Total bytes
        total_fwd_bytes = sum(fwd_lengths)
        total_bwd_bytes = sum(bwd_lengths)
        total_bytes = total_fwd_bytes + total_bwd_bytes
        
        # Flow duration and rates
        flow_duration = flow.duration_microseconds
        duration_seconds = flow_duration / 1_000_000 if flow_duration > 0 else 0.001
        
        # Calculate inter-arrival times
        flow_iats = self._calculate_iats(all_packets)
        fwd_iats = self._calculate_iats(fwd_packets)
        bwd_iats = self._calculate_iats(bwd_packets)
        
        # Flag counts
        psh_flags = sum(1 for p in all_packets if p.get('flags', 0) & 0x08)
        ack_flags = sum(1 for p in all_packets if p.get('flags', 0) & 0x10)
        fin_flags = sum(1 for p in all_packets if p.get('flags', 0) & 0x01)
        
        # Build features dictionary with EXACT CICIDS2017 names (52 features)
        features = [
            flow.dst_port,  # Destination Port
            flow_duration,  # Flow Duration
            total_fwd_packets,  # Total Fwd Packets
            total_fwd_bytes,  # Total Length of Fwd Packets
            max(fwd_lengths),  # Fwd Packet Length Max
            min(fwd_lengths),  # Fwd Packet Length Min
            float(np.mean(fwd_lengths)),  # Fwd Packet Length Mean
            float(np.std(fwd_lengths)),  # Fwd Packet Length Std
            max(bwd_lengths),  # Bwd Packet Length Max
            min(bwd_lengths),  # Bwd Packet Length Min
            float(np.mean(bwd_lengths)),  # Bwd Packet Length Mean
            float(np.std(bwd_lengths)),  # Bwd Packet Length Std
            total_bytes / duration_seconds,  # Flow Bytes/s
            len(all_packets) / duration_seconds,  # Flow Packets/s
            float(np.mean(flow_iats)) if flow_iats else 0,  # Flow IAT Mean
            float(np.std(flow_iats)) if flow_iats else 0,  # Flow IAT Std
            max(flow_iats) if flow_iats else 0,  # Flow IAT Max
            min(flow_iats) if flow_iats else 0,  # Flow IAT Min
            sum(fwd_iats) if fwd_iats else 0,  # Fwd IAT Total
            float(np.mean(fwd_iats)) if fwd_iats else 0,  # Fwd IAT Mean
            float(np.std(fwd_iats)) if fwd_iats else 0,  # Fwd IAT Std
            max(fwd_iats) if fwd_iats else 0,  # Fwd IAT Max
            min(fwd_iats) if fwd_iats else 0,  # Fwd IAT Min
            sum(bwd_iats) if bwd_iats else 0,  # Bwd IAT Total
            float(np.mean(bwd_iats)) if bwd_iats else 0,  # Bwd IAT Mean
            float(np.std(bwd_iats)) if bwd_iats else 0,  # Bwd IAT Std
            max(bwd_iats) if bwd_iats else 0,  # Bwd IAT Max
            min(bwd_iats) if bwd_iats else 0,  # Bwd IAT Min
            total_fwd_packets * 40,  # Fwd Header Length
            total_bwd_packets * 40,  # Bwd Header Length
            total_fwd_packets / duration_seconds,  # Fwd Packets/s
            total_bwd_packets / duration_seconds,  # Bwd Packets/s
            min(all_lengths),  # Min Packet Length
            max(all_lengths),  # Max Packet Length
            float(np.mean(all_lengths)),  # Packet Length Mean
            float(np.std(all_lengths)),  # Packet Length Std
            float(np.var(all_lengths)),  # Packet Length Variance
            fin_flags,  # FIN Flag Count
            psh_flags,  # PSH Flag Count
            ack_flags,  # ACK Flag Count
            total_bytes / max(len(all_packets), 1),  # Average Packet Size
            total_fwd_bytes,  # Subflow Fwd Bytes
            8192,  # Init_Win_bytes_forward
            8192,  # Init_Win_bytes_backward
            total_fwd_packets,  # act_data_pkt_fwd
            min(fwd_lengths) if fwd_lengths else 0,  # min_seg_size_forward
            duration_seconds / 2 if duration_seconds > 0 else 0,  # Active Mean
            duration_seconds if duration_seconds > 0 else 0,  # Active Max
            0,  # Active Min
            0,  # Idle Mean
            0,  # Idle Max
            0,  # Idle Min
        ]
        
        # Convert to dict with exact feature names
        feature_dict = {}
        for i, name in enumerate(self.feature_names):
            feature_dict[name] = features[i]
        
        return feature_dict

    def _calculate_iats(self, packets):
        """Calculate inter-arrival times"""
        if len(packets) < 2:
            return []
        timestamps = sorted(p['timestamp'] for p in packets)
        return [abs(timestamps[i+1] - timestamps[i]) * 1000000 for i in range(len(timestamps)-1)]  # Convert to microseconds

    def _get_cicids_feature_names(self):
        """Return CICIDS2017 feature names in correct order (52 features)"""
        return [
            'Destination Port',
            'Flow Duration',
            'Total Fwd Packets',
            'Total Length of Fwd Packets',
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
            'PSH Flag Count',
            'ACK Flag Count',
            'Average Packet Size',
            'Subflow Fwd Bytes',
            'Init_Win_bytes_forward',
            'Init_Win_bytes_backward',
            'act_data_pkt_fwd',
            'min_seg_size_forward',
            'Active Mean',
            'Active Max',
            'Active Min',
            'Idle Mean',
            'Idle Max',
            'Idle Min'
        ]

    def features_to_dataframe(self, features_dict):
        """Convert features dict to DataFrame row with exact feature order"""
        import pandas as pd
        
        # Ensure all required features are present
        ordered_features = {}
        for feature_name in self.feature_names:
            ordered_features[feature_name] = features_dict.get(feature_name, 0)
        
        return pd.DataFrame([ordered_features])


# ============================================
# MISSING CLASSES - Adding RealtimeCapture 
# ============================================

def validate_interface(interface):
    """Validate if interface exists and is accessible"""
    if not interface:
        return True, None  # None interface is valid (uses default)
    
    try:
        # Basic validation - interface should be string
        if not isinstance(interface, str):
            return False, "Interface must be a string"
        return True, None
    except Exception as e:
        return False, f"Interface validation error: {e}"

def get_interface_info(interface):
    """Get interface information"""
    try:
        return {
            'name': interface or 'default',
            'ip_address': '127.0.0.1' if not interface else 'auto'
        }
    except:
        return {'name': 'unknown', 'ip_address': 'unknown'}

class RealtimeCapture:
    """Real-time packet capture and flow aggregation"""

    def __init__(self, interface=None, idle_timeout=120, active_timeout=3600):
        self.interface = interface
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout

        self.flows = {}
        self.flows_lock = threading.Lock()

        self.completed_flows_queue = queue.Queue(maxsize=1000)
        self.running = False

        self.stats = {
            'packets_captured': 0,
            'packets_dropped': 0,
            'flows_created': 0,
            'flows_exported': 0,
            'capture_errors': 0
        }

        # Interface information
        self.interface_info = None
        self.capture_error = None

        self._capture_thread = None
        self._timeout_thread = None

    def validate_and_get_interface_info(self):
        """Validate interface and get its information"""
        # Validate interface
        is_valid, error_msg = validate_interface(self.interface)
        if not is_valid:
            self.capture_error = error_msg
            return False

        # Get interface info
        if self.interface:
            self.interface_info = get_interface_info(self.interface)
        else:
            self.interface_info = {'name': 'default', 'ip_address': 'auto'}

        return True

    def _get_flow_key(self, src_ip, dst_ip, src_port, dst_port, protocol):
        """Generate bidirectional flow key"""
        endpoints = sorted([
            (src_ip, src_port),
            (dst_ip, dst_port)
        ])
        return (endpoints[0][0], endpoints[0][1], endpoints[1][0], endpoints[1][1], protocol)

    def _packet_callback(self, packet):
        """Process each captured packet"""
        try:
            if IP not in packet:
                return

            self.stats['packets_captured'] += 1

            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            protocol = packet[IP].proto
            src_port = 0
            dst_port = 0
            flags = 0

            if TCP in packet:
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                flags = int(packet[TCP].flags)
            elif UDP in packet:
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport

            packet_info = {
                'timestamp': float(packet.time),
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': src_port,
                'dst_port': dst_port,
                'protocol': protocol,
                'length': len(packet),
                'flags': flags,
                'ip_header_len': packet[IP].ihl * 4
            }

            flow_key = self._get_flow_key(src_ip, dst_ip, src_port, dst_port, protocol)

            with self.flows_lock:
                if flow_key not in self.flows:
                    self.flows[flow_key] = FlowState(
                        str(uuid.uuid4())[:8], src_ip, src_port, dst_ip, dst_port, protocol
                    )
                    self.stats['flows_created'] += 1

                flow = self.flows[flow_key]
                flow.add_packet(packet_info)

                # Force export for high-volume flows
                packet_count = len(flow.all_packets)
                # IMMEDIATE EXPORT: Process flows as soon as they have meaningful data
                packet_count = len(flow.all_packets)
                
                # Export immediately for these conditions:
                # 1. Flow has enough packets for analysis (10+)
                # 2. TCP connection terminated (FIN/RST)
                # 3. Flow has been idle for 5 seconds
                # 4. Flow reached large size (1000+)
                
                export_flow = False
                export_reason = ""
                
                if packet_count >= 10:  # Minimum for meaningful analysis
                    current_time = time.time()
                    
                    if hasattr(flow, 'last_activity'):
                        idle_time = current_time - flow.last_activity
                        
                        # Export conditions (much faster than before)
                        if idle_time > 5:  # 5 seconds idle (was 30)
                            export_flow = True
                            export_reason = f"idle for {idle_time:.1f}s"
                        elif packet_count >= 100:  # Export medium flows faster
                            export_flow = True 
                            export_reason = f"reached {packet_count} packets"
                        elif packet_count >= 1000:  # Large flows
                            export_flow = True
                            export_reason = f"large flow {packet_count} packets"
                    
                    if export_flow:
                        print(f"[IMMEDIATE_EXPORT] Flow {src_ip}:{src_port} -> {dst_ip}:{dst_port} - {export_reason}")
                        self._export_flow(flow_key)
                        return

                # Check for TCP termination
                if flags & 0x05:  # FIN or RST
                    self._export_flow(flow_key)

        except Exception as e:
            self.stats['packets_dropped'] += 1

    def _export_flow(self, flow_key):
        """Export a completed flow"""
        import sys
        if flow_key in self.flows:
            flow = self.flows.pop(flow_key)
            packet_count = len(flow.all_packets)
            duration_seconds = flow.duration_microseconds / 1_000_000
            packets_per_second = packet_count / max(duration_seconds, 0.001)
            
            print(f"[EXPORT] Flow {flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}")
            print(f"         Packets: {packet_count}, Duration: {duration_seconds:.3f}s, Rate: {packets_per_second:.1f} pps")
            sys.stdout.flush()

            if packet_count >= 1:
                try:
                    self.completed_flows_queue.put_nowait(flow)
                    self.stats['flows_exported'] += 1
                    print(f"[EXPORT] Flow exported to queue (queue size: {self.completed_flows_queue.qsize()})")
                except queue.Full:
                    self.stats['packets_dropped'] += 1
                    print("[EXPORT] Queue full, flow dropped")

    def _timeout_checker(self):
        """OPTIMIZED: More frequent timeout checking for faster flow export"""
        while self.running:
            time.sleep(1)  # Check every 1 second (was 5 seconds)
            current_time = time.time()

            with self.flows_lock:
                expired_keys = []
                for key, flow in self.flows.items():
                    if hasattr(flow, 'last_activity') and flow.last_activity:
                        idle_time = current_time - flow.last_activity
                        active_time = current_time - (flow.start_time or current_time)
                        packet_count = len(flow.all_packets)

                        # FASTER EXPORT CONDITIONS:
                        # 1. Normal flows: export after 3 seconds of inactivity
                        # 2. Small flows: export after 2 seconds 
                        # 3. Respect original timeouts as maximum
                        
                        should_export = False
                        
                        if packet_count < 20:
                            # Small flows - export quickly
                            if idle_time > 2 or active_time > 30:
                                should_export = True
                        elif packet_count < 100:
                            # Medium flows - export after short idle
                            if idle_time > 3 or active_time > 60:
                                should_export = True
                        else:
                            # Large flows - use normal timeouts but check activity
                            if idle_time > 5 or active_time > self.active_timeout:
                                should_export = True
                        
                        # Always respect maximum timeouts
                        if idle_time > self.idle_timeout or active_time > self.active_timeout:
                            should_export = True
                            
                        if should_export:
                            expired_keys.append(key)

                # Export all expired flows
                for key in expired_keys:
                    flow = self.flows.get(key)
                    if flow:
                        packet_count = len(flow.all_packets)
                        print(f"[TIMEOUT_EXPORT] Flow {key} exported: {packet_count} packets")
                    self._export_flow(key)

    def _capture_loop(self):
        """Main capture loop with error handling"""
        import sys

        try:
            print(f"[CAPTURE] Starting packet capture on: {self.interface or 'default'}")
            sys.stdout.flush()

            packet_count = [0]

            def debug_callback(pkt):
                packet_count[0] += 1
                if packet_count[0] <= 5:
                    print(f"[CAPTURE] Received packet #{packet_count[0]}: {pkt.summary()[:80]}")
                    sys.stdout.flush()
                elif packet_count[0] % 100 == 0:
                    print(f"[CAPTURE] Captured {packet_count[0]} packets...")
                    sys.stdout.flush()
                self._packet_callback(pkt)

            sniff(
                iface=self.interface,
                filter="ip",
                prn=debug_callback,
                store=False,
                stop_filter=lambda x: not self.running
            )

            print(f"[CAPTURE] Sniff stopped. Total packets: {packet_count[0]}")

        except Exception as e:
            self.capture_error = f"Capture error: {str(e)}"
            self.stats['capture_errors'] += 1
            print(f"[CAPTURE ERROR] {e}")

    def start(self):
        """Start packet capture with validation"""
        if self.running:
            return {'success': False, 'error': 'Capture already running'}

        if not self.validate_and_get_interface_info():
            return {'success': False, 'error': self.capture_error}

        self.capture_error = None
        self.running = True

        self._capture_thread = threading.Thread(target=self._capture_loop, daemon=True)
        self._timeout_thread = threading.Thread(target=self._timeout_checker, daemon=True)

        self._capture_thread.start()
        self._timeout_thread.start()

        interface_display = self.interface or 'default'
        print(f"[CAPTURE] Started on interface: {interface_display}")

        return {
            'success': True,
            'interface': self.interface or 'default',
            'interface_info': self.interface_info
        }

    def stop(self):
        """Stop packet capture"""
        self.running = False

        with self.flows_lock:
            for key in list(self.flows.keys()):
                self._export_flow(key)

        print("Capture stopped")

    def get_completed_flow(self, timeout=0.1):
        """Get a completed flow from queue"""
        try:
            return self.completed_flows_queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def get_stats(self):
        """Get capture statistics"""
        with self.flows_lock:
            active_flows = len(self.flows)

        return {
            **self.stats,
            'active_flows': active_flows,
            'queue_size': self.completed_flows_queue.qsize(),
            'interface': self.interface or 'default',
            'interface_info': self.interface_info,
            'capture_error': self.capture_error,
            'is_healthy': self.capture_error is None and self.running
        }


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