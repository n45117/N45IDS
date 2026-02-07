"""
Real-time Network Traffic Capture Module
Captures live packets, aggregates into flows, and extracts CICIDS2017 features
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
# Interface Utilities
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

    return interfaces


def validate_interface(interface):
    """
    Validate that the specified interface exists and is usable for capture.
    Returns: (is_valid, error_message)
    """
    if interface is None:
        return True, None  # None means use default, which is valid

    try:
        import psutil
        from scapy.all import get_windows_if_list, IFACES

        # Get list of valid interfaces
        valid_interfaces = []

        if platform.system() == 'Windows':
            try:
                win_ifaces = get_windows_if_list()
                for iface in win_ifaces:
                    valid_interfaces.append(iface.get('name', ''))
                    valid_interfaces.append(iface.get('description', ''))
                    valid_interfaces.append(iface.get('guid', ''))
            except Exception:
                pass

            # Also check IFACES
            try:
                for iface in IFACES.values():
                    if hasattr(iface, 'name'):
                        valid_interfaces.append(str(iface.name))
                    if hasattr(iface, 'description'):
                        valid_interfaces.append(str(iface.description))
            except Exception:
                pass
        else:
            # Linux/Mac
            net_if_addrs = psutil.net_if_addrs()
            valid_interfaces = list(net_if_addrs.keys())

        # Remove empty strings and None
        valid_interfaces = [i for i in valid_interfaces if i]

        # Check if interface is in the list
        if interface in valid_interfaces:
            return True, None

        # Try partial match (for Windows where names can be long)
        for valid_iface in valid_interfaces:
            if interface.lower() in valid_iface.lower() or valid_iface.lower() in interface.lower():
                return True, None

        return False, f"Interface '{interface}' not found. Available interfaces: {', '.join(set(valid_interfaces)[:5])}"

    except Exception as e:
        # If we can't validate, assume it's okay and let Scapy handle errors
        return True, None


def get_interface_info(interface):
    """Get detailed information about a specific interface"""
    try:
        import psutil

        net_if_addrs = psutil.net_if_addrs()
        net_if_stats = psutil.net_if_stats()

        info = {
            'name': interface,
            'ip_address': None,
            'mac_address': None,
            'is_up': False,
            'speed': 0
        }

        # Find matching interface
        for iface_name, addrs in net_if_addrs.items():
            if interface and (interface in iface_name or iface_name in interface):
                for addr in addrs:
                    if addr.family == 2:  # AF_INET (IPv4)
                        info['ip_address'] = addr.address
                    elif addr.family == psutil.AF_LINK:
                        info['mac_address'] = addr.address

                if iface_name in net_if_stats:
                    stats = net_if_stats[iface_name]
                    info['is_up'] = stats.isup
                    info['speed'] = stats.speed
                break

        return info

    except Exception as e:
        return {'name': interface, 'error': str(e)}


class FlowState:
    """Track state of a network flow"""

    def __init__(self, src_ip, dst_ip, src_port, dst_port, protocol):
        self.flow_id = str(uuid.uuid4())
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol

        self.start_time = time.time()
        self.last_packet_time = self.start_time

        self.fwd_packets = []
        self.bwd_packets = []
        self.all_packets = []

        # Determine forward direction (first packet direction)
        self.fwd_src_ip = src_ip
        self.fwd_src_port = src_port

    def add_packet(self, packet_info):
        """Add packet to flow"""
        self.last_packet_time = packet_info['timestamp']
        self.all_packets.append(packet_info)

        # Determine direction
        is_forward = (packet_info['src_ip'] == self.fwd_src_ip and
                     packet_info['src_port'] == self.fwd_src_port)

        if is_forward:
            self.fwd_packets.append(packet_info)
        else:
            self.bwd_packets.append(packet_info)

    @property
    def duration_microseconds(self):
        return (self.last_packet_time - self.start_time) * 1_000_000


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
                    self.flows[flow_key] = FlowState(src_ip, dst_ip, src_port, dst_port, protocol)
                    self.stats['flows_created'] += 1

                flow = self.flows[flow_key]
                flow.add_packet(packet_info)

                # ===== FORCE EXPORT FOR HIGH-VOLUME FLOWS =====
                packet_count = len(flow.all_packets)
                if packet_count >= 200:  # Export flows when they reach 200 packets (configurable threshold)
                    print(f"[FORCE EXPORT] Flow {src_ip}:{src_port} -> {dst_ip}:{dst_port} reached {packet_count} packets - forcing export")
                    self._export_flow(flow_key)
                    return  # Skip other checks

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

            # Export flows with at least 1 packet (was 2)
            if packet_count >= 1:
                try:
                    self.completed_flows_queue.put_nowait(flow)
                    self.stats['flows_exported'] += 1
                    print(f"[EXPORT] Flow exported to queue (queue size: {self.completed_flows_queue.qsize()})")
                    sys.stdout.flush()
                except queue.Full:
                    self.stats['packets_dropped'] += 1
                    print("[EXPORT] Queue full, flow dropped")
                    sys.stdout.flush()
            else:
                print(f"[EXPORT] Flow skipped (not enough packets)")
                sys.stdout.flush()

    def _timeout_checker(self):
        """Periodically check for timed-out flows"""
        while self.running:
            time.sleep(5)
            current_time = time.time()

            with self.flows_lock:
                expired_keys = []
                for key, flow in self.flows.items():
                    idle_time = current_time - flow.last_packet_time
                    active_time = current_time - flow.start_time

                    if idle_time > self.idle_timeout or active_time > self.active_timeout:
                        expired_keys.append(key)

                for key in expired_keys:
                    self._export_flow(key)

    def _capture_loop(self):
        """Main capture loop with error handling"""
        import sys

        try:
            print(f"[CAPTURE] Starting packet capture on: {self.interface or 'default'}")
            print(f"[CAPTURE] Interface value: '{self.interface}'")
            sys.stdout.flush()  # Force output to terminal

            # Packet counter for debugging
            packet_count = [0]

            def debug_callback(pkt):
                packet_count[0] += 1
                if packet_count[0] <= 5:  # Print first 5 packets for debug
                    print(f"[CAPTURE] Received packet #{packet_count[0]}: {pkt.summary()[:80]}")
                    sys.stdout.flush()
                elif packet_count[0] % 100 == 0:  # Then every 100 packets
                    print(f"[CAPTURE] Captured {packet_count[0]} packets...")
                    sys.stdout.flush()
                self._packet_callback(pkt)

            print("[CAPTURE] Starting sniff()...")
            sys.stdout.flush()

            sniff(
                iface=self.interface,
                filter="ip",
                prn=debug_callback,
                store=False,
                stop_filter=lambda x: not self.running
            )

            print(f"[CAPTURE] Sniff stopped. Total packets: {packet_count[0]}")
            sys.stdout.flush()

        except PermissionError as e:
            self.capture_error = "Permission denied. Run as Administrator/root for packet capture."
            self.stats['capture_errors'] += 1
            print(f"[CAPTURE ERROR] Permission denied: {e}")
            sys.stdout.flush()
        except OSError as e:
            error_str = str(e).lower()
            if 'no such device' in error_str or 'device not found' in error_str:
                self.capture_error = f"Interface '{self.interface}' not found or not available."
            elif 'permission' in error_str:
                self.capture_error = "Permission denied. Run as Administrator/root."
            else:
                self.capture_error = f"OS Error: {e}"
            self.stats['capture_errors'] += 1
            print(f"[CAPTURE ERROR] OS Error: {e}")
            sys.stdout.flush()
        except Exception as e:
            self.capture_error = f"Capture error: {str(e)}"
            self.stats['capture_errors'] += 1
            print(f"[CAPTURE ERROR] {e}")
            import traceback
            traceback.print_exc()
            sys.stdout.flush()

    def start(self):
        """Start packet capture with validation"""
        if self.running:
            return {'success': False, 'error': 'Capture already running'}

        # Validate interface before starting
        if not self.validate_and_get_interface_info():
            return {'success': False, 'error': self.capture_error}

        # Reset error state
        self.capture_error = None

        self.running = True

        self._capture_thread = threading.Thread(target=self._capture_loop, daemon=True)
        self._timeout_thread = threading.Thread(target=self._timeout_checker, daemon=True)

        self._capture_thread.start()
        self._timeout_thread.start()

        interface_display = self.interface or 'default'
        if self.interface_info and self.interface_info.get('ip_address'):
            interface_display += f" ({self.interface_info['ip_address']})"

        print(f"[CAPTURE] Started on interface: {interface_display}")

        return {
            'success': True,
            'interface': self.interface or 'default',
            'interface_info': self.interface_info
        }

    def stop(self):
        """Stop packet capture"""
        self.running = False

        # Export remaining flows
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


class RealtimeFeatureExtractor:
    """Extract CICIDS2017 features from flows in real-time"""

    def __init__(self):
        self.feature_names = self._get_feature_names()

    def extract_features(self, flow: FlowState) -> dict:
        """Extract all features from a flow"""
        features = {}

        fwd_packets = flow.fwd_packets
        bwd_packets = flow.bwd_packets
        all_packets = flow.all_packets

        flow_duration = flow.duration_microseconds

        # Packet lengths
        fwd_lengths = [p['length'] for p in fwd_packets]
        bwd_lengths = [p['length'] for p in bwd_packets]
        all_lengths = [p['length'] for p in all_packets]

        # Inter-arrival times
        fwd_iats = self._calculate_iats(fwd_packets)
        bwd_iats = self._calculate_iats(bwd_packets)
        flow_iats = self._calculate_iats(all_packets)

        # Header lengths
        fwd_header_len = sum(p.get('ip_header_len', 20) for p in fwd_packets)
        bwd_header_len = sum(p.get('ip_header_len', 20) for p in bwd_packets)

        # TCP flags
        fin_count = sum(1 for p in all_packets if p['flags'] & 0x01)
        syn_count = sum(1 for p in all_packets if p['flags'] & 0x02)
        rst_count = sum(1 for p in all_packets if p['flags'] & 0x04)
        psh_count = sum(1 for p in all_packets if p['flags'] & 0x08)
        ack_count = sum(1 for p in all_packets if p['flags'] & 0x10)
        urg_count = sum(1 for p in all_packets if p['flags'] & 0x20)

        # Build features
        features['Destination Port'] = flow.dst_port
        features['Flow Duration'] = flow_duration
        features['Total Fwd Packets'] = len(fwd_packets)
        features['Total Length of Fwd Packets'] = sum(fwd_lengths) if fwd_lengths else 0

        features['Fwd Packet Length Max'] = max(fwd_lengths) if fwd_lengths else 0
        features['Fwd Packet Length Min'] = min(fwd_lengths) if fwd_lengths else 0
        features['Fwd Packet Length Mean'] = np.mean(fwd_lengths) if fwd_lengths else 0
        features['Fwd Packet Length Std'] = np.std(fwd_lengths) if fwd_lengths else 0

        features['Bwd Packet Length Max'] = max(bwd_lengths) if bwd_lengths else 0
        features['Bwd Packet Length Min'] = min(bwd_lengths) if bwd_lengths else 0
        features['Bwd Packet Length Mean'] = np.mean(bwd_lengths) if bwd_lengths else 0
        features['Bwd Packet Length Std'] = np.std(bwd_lengths) if bwd_lengths else 0

        total_bytes = sum(all_lengths)
        total_packets = len(all_packets)

        features['Flow Bytes/s'] = total_bytes / (flow_duration / 1_000_000) if flow_duration > 0 else 0
        features['Flow Packets/s'] = total_packets / (flow_duration / 1_000_000) if flow_duration > 0 else 0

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

        features['Fwd Header Length'] = fwd_header_len
        features['Bwd Header Length'] = bwd_header_len

        features['Fwd Packets/s'] = len(fwd_packets) / (flow_duration / 1_000_000) if flow_duration > 0 else 0
        features['Bwd Packets/s'] = len(bwd_packets) / (flow_duration / 1_000_000) if flow_duration > 0 else 0

        features['Min Packet Length'] = min(all_lengths) if all_lengths else 0
        features['Max Packet Length'] = max(all_lengths) if all_lengths else 0
        features['Packet Length Mean'] = np.mean(all_lengths) if all_lengths else 0
        features['Packet Length Std'] = np.std(all_lengths) if all_lengths else 0
        features['Packet Length Variance'] = np.var(all_lengths) if all_lengths else 0

        features['FIN Flag Count'] = fin_count
        features['PSH Flag Count'] = psh_count
        features['ACK Flag Count'] = ack_count

        features['Average Packet Size'] = total_bytes / total_packets if total_packets > 0 else 0
        features['Subflow Fwd Bytes'] = sum(fwd_lengths) if fwd_lengths else 0

        features['Init_Win_bytes_forward'] = 0
        features['Init_Win_bytes_backward'] = 0
        features['act_data_pkt_fwd'] = len(fwd_packets)
        features['min_seg_size_forward'] = 0

        features['Active Mean'] = 0
        features['Active Max'] = 0
        features['Active Min'] = 0
        features['Idle Mean'] = 0
        features['Idle Max'] = 0
        features['Idle Min'] = 0

        return features

    def _calculate_iats(self, packets):
        """Calculate inter-arrival times"""
        if len(packets) < 2:
            return []

        timestamps = sorted(p['timestamp'] for p in packets)
        return [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]

    def _get_feature_names(self):
        """Get ordered list of feature names"""
        return [
            'Destination Port', 'Flow Duration', 'Total Fwd Packets',
            'Total Length of Fwd Packets', 'Fwd Packet Length Max',
            'Fwd Packet Length Min', 'Fwd Packet Length Mean', 'Fwd Packet Length Std',
            'Bwd Packet Length Max', 'Bwd Packet Length Min', 'Bwd Packet Length Mean',
            'Bwd Packet Length Std', 'Flow Bytes/s', 'Flow Packets/s',
            'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min',
            'Fwd IAT Total', 'Fwd IAT Mean', 'Fwd IAT Std', 'Fwd IAT Max', 'Fwd IAT Min',
            'Bwd IAT Total', 'Bwd IAT Mean', 'Bwd IAT Std', 'Bwd IAT Max', 'Bwd IAT Min',
            'Fwd Header Length', 'Bwd Header Length', 'Fwd Packets/s', 'Bwd Packets/s',
            'Min Packet Length', 'Max Packet Length', 'Packet Length Mean',
            'Packet Length Std', 'Packet Length Variance', 'FIN Flag Count',
            'PSH Flag Count', 'ACK Flag Count', 'Average Packet Size', 'Subflow Fwd Bytes',
            'Init_Win_bytes_forward', 'Init_Win_bytes_backward', 'act_data_pkt_fwd',
            'min_seg_size_forward', 'Active Mean', 'Active Max', 'Active Min',
            'Idle Mean', 'Idle Max', 'Idle Min'
        ]

    def features_to_dataframe(self, features_dict):
        """Convert features dict to DataFrame row"""
        import pandas as pd
        return pd.DataFrame([features_dict])[self.feature_names]
