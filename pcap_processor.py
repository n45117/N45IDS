import pandas as pd
import numpy as np
from scapy.all import rdpcap, IP, TCP, UDP, ICMP
from collections import defaultdict
import warnings
warnings.filterwarnings('ignore')

class PCAPProcessor:
    """Process PCAP files and extract features matching CICIDS2017 dataset"""
    
    def __init__(self):
        self.flow_features = []
        
    def extract_features_from_pcap(self, pcap_path):
        """
        Extract network flow features from PCAP file
        Returns DataFrame with features matching CICIDS2017 format
        """
        try:
            packets = rdpcap(pcap_path)
            flows = self._aggregate_flows(packets)
            features_df = self._calculate_flow_features(flows)
            return features_df
        except Exception as e:
            raise Exception(f"Error processing PCAP file: {str(e)}")
    
    def _aggregate_flows(self, packets):
        """Aggregate packets into flows based on 5-tuple"""
        flows = defaultdict(list)
        
        for packet in packets:
            if IP in packet:
                # Create flow key (5-tuple)
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                
                protocol = packet[IP].proto
                src_port = 0
                dst_port = 0
                
                if TCP in packet:
                    src_port = packet[TCP].sport
                    dst_port = packet[TCP].dport
                elif UDP in packet:
                    src_port = packet[UDP].sport
                    dst_port = packet[UDP].dport
                
                # Bidirectional flow key
                flow_key = tuple(sorted([
                    (src_ip, src_port),
                    (dst_ip, dst_port)
                ])) + (protocol,)
                
                flows[flow_key].append(packet)
        
        return flows
    
    def _calculate_flow_features(self, flows):
        """Calculate features for each flow matching CICIDS2017 format"""
        features_list = []
        
        for flow_key, packets in flows.items():
            if len(packets) < 2:
                continue
                
            features = self._extract_single_flow_features(packets)
            features_list.append(features)
        
        if not features_list:
            raise Exception("No valid flows found in PCAP file")
        
        # Create DataFrame with expected column names from CICIDS2017
        df = pd.DataFrame(features_list)
        
        # Ensure all expected columns exist
        expected_columns = self._get_expected_columns()
        for col in expected_columns:
            if col not in df.columns:
                df[col] = 0
        
        return df[expected_columns]
    
    def _extract_single_flow_features(self, packets):
        """Extract features from a single flow"""
        features = {}
        
        # Basic flow information
        timestamps = [float(pkt.time) for pkt in packets]
        flow_duration = (max(timestamps) - min(timestamps)) * 1_000_000  # microseconds
        
        # Packet and byte counts
        total_fwd_packets = 0
        total_bwd_packets = 0
        total_length_fwd = 0
        total_length_bwd = 0
        
        fwd_packet_lengths = []
        bwd_packet_lengths = []
        
        # Flow byte and packet info
        flow_bytes_per_sec = 0
        flow_packets_per_sec = 0
        
        # Header lengths
        fwd_header_length = 0
        bwd_header_length = 0
        
        # Inter-arrival times
        fwd_iat = []
        bwd_iat = []
        flow_iat = []
        
        # TCP flags
        fwd_psh_flags = 0
        bwd_psh_flags = 0
        fwd_urg_flags = 0
        bwd_urg_flags = 0
        syn_count = 0
        fin_count = 0
        rst_count = 0
        ack_count = 0
        
        # Determine forward direction (first packet)
        if IP in packets[0]:
            fwd_src = packets[0][IP].src
            if TCP in packets[0]:
                fwd_sport = packets[0][TCP].sport
            elif UDP in packets[0]:
                fwd_sport = packets[0][UDP].sport
            else:
                fwd_sport = 0
        
        prev_fwd_time = None
        prev_bwd_time = None
        prev_time = None
        
        for pkt in packets:
            if not IP in pkt:
                continue
                
            pkt_len = len(pkt)
            pkt_time = float(pkt.time)
            
            # Determine packet direction
            is_forward = (pkt[IP].src == fwd_src)
            if TCP in pkt:
                is_forward = is_forward and (pkt[TCP].sport == fwd_sport)
            elif UDP in pkt:
                is_forward = is_forward and (pkt[UDP].sport == fwd_sport)
            
            if is_forward:
                total_fwd_packets += 1
                total_length_fwd += pkt_len
                fwd_packet_lengths.append(pkt_len)
                fwd_header_length += pkt[IP].ihl * 4
                
                if prev_fwd_time is not None:
                    fwd_iat.append(pkt_time - prev_fwd_time)
                prev_fwd_time = pkt_time
                
                if TCP in pkt:
                    if pkt[TCP].flags & 0x08:  # PSH
                        fwd_psh_flags += 1
                    if pkt[TCP].flags & 0x20:  # URG
                        fwd_urg_flags += 1
            else:
                total_bwd_packets += 1
                total_length_bwd += pkt_len
                bwd_packet_lengths.append(pkt_len)
                bwd_header_length += pkt[IP].ihl * 4
                
                if prev_bwd_time is not None:
                    bwd_iat.append(pkt_time - prev_bwd_time)
                prev_bwd_time = pkt_time
                
                if TCP in pkt:
                    if pkt[TCP].flags & 0x08:  # PSH
                        bwd_psh_flags += 1
                    if pkt[TCP].flags & 0x20:  # URG
                        bwd_urg_flags += 1
            
            # Flow IAT
            if prev_time is not None:
                flow_iat.append(pkt_time - prev_time)
            prev_time = pkt_time
            
            # TCP flags
            if TCP in pkt:
                flags = pkt[TCP].flags
                if flags & 0x02:  # SYN
                    syn_count += 1
                if flags & 0x01:  # FIN
                    fin_count += 1
                if flags & 0x04:  # RST
                    rst_count += 1
                if flags & 0x10:  # ACK
                    ack_count += 1
        
        # Calculate statistics
        total_packets = total_fwd_packets + total_bwd_packets
        
        if flow_duration > 0:
            flow_bytes_per_sec = (total_length_fwd + total_length_bwd) / (flow_duration / 1_000_000)
            flow_packets_per_sec = total_packets / (flow_duration / 1_000_000)
        
        # Build feature dictionary with exact CICIDS2017 column names (no leading spaces)
        features['Destination Port'] = dst_port if 'dst_port' in locals() else 0
        features['Flow Duration'] = flow_duration
        features['Total Fwd Packets'] = total_fwd_packets
        features['Total Length of Fwd Packets'] = total_length_fwd
        
        features['Fwd Packet Length Max'] = max(fwd_packet_lengths) if fwd_packet_lengths else 0
        features['Fwd Packet Length Min'] = min(fwd_packet_lengths) if fwd_packet_lengths else 0
        features['Fwd Packet Length Mean'] = np.mean(fwd_packet_lengths) if fwd_packet_lengths else 0
        features['Fwd Packet Length Std'] = np.std(fwd_packet_lengths) if fwd_packet_lengths else 0
        
        features['Bwd Packet Length Max'] = max(bwd_packet_lengths) if bwd_packet_lengths else 0
        features['Bwd Packet Length Min'] = min(bwd_packet_lengths) if bwd_packet_lengths else 0
        features['Bwd Packet Length Mean'] = np.mean(bwd_packet_lengths) if bwd_packet_lengths else 0
        features['Bwd Packet Length Std'] = np.std(bwd_packet_lengths) if bwd_packet_lengths else 0
        
        features['Flow Bytes/s'] = flow_bytes_per_sec
        features['Flow Packets/s'] = flow_packets_per_sec
        
        features['Flow IAT Mean'] = np.mean(flow_iat) if flow_iat else 0
        features['Flow IAT Std'] = np.std(flow_iat) if flow_iat else 0
        features['Flow IAT Max'] = max(flow_iat) if flow_iat else 0
        features['Flow IAT Min'] = min(flow_iat) if flow_iat else 0
        
        features['Fwd IAT Total'] = sum(fwd_iat) if fwd_iat else 0
        features['Fwd IAT Mean'] = np.mean(fwd_iat) if fwd_iat else 0
        features['Fwd IAT Std'] = np.std(fwd_iat) if fwd_iat else 0
        features['Fwd IAT Max'] = max(fwd_iat) if fwd_iat else 0
        features['Fwd IAT Min'] = min(fwd_iat) if fwd_iat else 0
        
        features['Bwd IAT Total'] = sum(bwd_iat) if bwd_iat else 0
        features['Bwd IAT Mean'] = np.mean(bwd_iat) if bwd_iat else 0
        features['Bwd IAT Std'] = np.std(bwd_iat) if bwd_iat else 0
        features['Bwd IAT Max'] = max(bwd_iat) if bwd_iat else 0
        features['Bwd IAT Min'] = min(bwd_iat) if bwd_iat else 0
        
        features['Fwd Header Length'] = fwd_header_length
        features['Bwd Header Length'] = bwd_header_length
        
        features['Fwd Packets/s'] = total_fwd_packets / (flow_duration / 1_000_000) if flow_duration > 0 else 0
        features['Bwd Packets/s'] = total_bwd_packets / (flow_duration / 1_000_000) if flow_duration > 0 else 0
        
        features['Min Packet Length'] = min(fwd_packet_lengths + bwd_packet_lengths) if (fwd_packet_lengths + bwd_packet_lengths) else 0
        features['Max Packet Length'] = max(fwd_packet_lengths + bwd_packet_lengths) if (fwd_packet_lengths + bwd_packet_lengths) else 0
        features['Packet Length Mean'] = np.mean(fwd_packet_lengths + bwd_packet_lengths) if (fwd_packet_lengths + bwd_packet_lengths) else 0
        features['Packet Length Std'] = np.std(fwd_packet_lengths + bwd_packet_lengths) if (fwd_packet_lengths + bwd_packet_lengths) else 0
        features['Packet Length Variance'] = np.var(fwd_packet_lengths + bwd_packet_lengths) if (fwd_packet_lengths + bwd_packet_lengths) else 0
        
        features['FIN Flag Count'] = fin_count
        features['PSH Flag Count'] = fwd_psh_flags + bwd_psh_flags
        features['ACK Flag Count'] = ack_count
        
        features['Average Packet Size'] = (total_length_fwd + total_length_bwd) / total_packets if total_packets > 0 else 0
        features['Subflow Fwd Bytes'] = total_length_fwd
        
        features['Init_Win_bytes_forward'] = 0
        features['Init_Win_bytes_backward'] = 0
        features['act_data_pkt_fwd'] = total_fwd_packets
        features['min_seg_size_forward'] = 0
        
        features['Active Mean'] = 0
        features['Active Max'] = 0
        features['Active Min'] = 0
        
        features['Idle Mean'] = 0
        features['Idle Max'] = 0
        features['Idle Min'] = 0
        
        return features
    
    def _get_expected_columns(self):
        """Return expected column names from CICIDS2017 dataset - exact match from cleaned CSV"""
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