# CORRECTED FEATURE EXTRACTOR FOR YOUR MODELS
# Generated based on actual model requirements

def extract_features_corrected(self, flow):
    """Extract features with EXACT names your models expect"""
    import numpy as np
    
    # Get basic flow data
    fwd_packets = flow.fwd_packets
    bwd_packets = flow.bwd_packets
    all_packets = flow.all_packets
    
    # Basic calculations
    total_fwd_packets = len(fwd_packets)
    total_bwd_packets = len(bwd_packets)
    
    fwd_lengths = [p['length'] for p in fwd_packets] if fwd_packets else [0]
    bwd_lengths = [p['length'] for p in bwd_packets] if bwd_packets else [0]
    all_lengths = [p['length'] for p in all_packets] if all_packets else [0]
    
    total_fwd_bytes = sum(fwd_lengths)
    total_bwd_bytes = sum(bwd_lengths)
    
    flow_duration = flow.duration_microseconds
    duration_seconds = flow_duration / 1_000_000 if flow_duration > 0 else 0.001
    
    # Inter-arrival times
    fwd_iats = self._calculate_iats(fwd_packets)
    bwd_iats = self._calculate_iats(bwd_packets)
    flow_iats = self._calculate_iats(all_packets)
    
    features = {}
    
    # Map each expected feature name to a calculated value
    features["Destination Port"] = flow.dst_port
    features["Flow Duration"] = flow_duration
    features["Total Fwd Packets"] = total_fwd_packets
    features["Total Length of Fwd Packets"] = total_fwd_bytes
    features["Fwd Packet Length Max"] = max(fwd_lengths)
    features["Fwd Packet Length Min"] = min(fwd_lengths)
    features["Fwd Packet Length Mean"] = np.mean(fwd_lengths)
    features["Fwd Packet Length Std"] = np.std(fwd_lengths)
    features["Bwd Packet Length Max"] = max(bwd_lengths)
    features["Bwd Packet Length Min"] = min(bwd_lengths)
    features["Bwd Packet Length Mean"] = np.mean(bwd_lengths)
    features["Bwd Packet Length Std"] = np.std(bwd_lengths)
    features["Flow Bytes/s"] = (total_fwd_bytes + total_bwd_bytes) / duration_seconds
    features["Flow Packets/s"] = len(all_packets) / duration_seconds
    features["Flow IAT Mean"] = 0
    features["Flow IAT Std"] = 0
    features["Flow IAT Max"] = 0
    features["Flow IAT Min"] = 0
    features["Fwd IAT Total"] = 0
    features["Fwd IAT Mean"] = 0
    features["Fwd IAT Std"] = 0
    features["Fwd IAT Max"] = 0
    features["Fwd IAT Min"] = 0
    features["Bwd IAT Total"] = 0
    features["Bwd IAT Mean"] = 0
    features["Bwd IAT Std"] = 0
    features["Bwd IAT Max"] = 0
    features["Bwd IAT Min"] = 0
    features["Fwd Header Length"] = 0
    features["Bwd Header Length"] = 0
    features["Fwd Packets/s"] = 0
    features["Bwd Packets/s"] = 0
    features["Min Packet Length"] = 0
    features["Max Packet Length"] = 0
    features["Packet Length Mean"] = 0
    features["Packet Length Std"] = 0
    features["Packet Length Variance"] = 0
    features["FIN Flag Count"] = 0
    features["PSH Flag Count"] = 0
    features["ACK Flag Count"] = 0
    features["Average Packet Size"] = (total_fwd_bytes + total_bwd_bytes) / max(len(all_packets), 1)
    features["Subflow Fwd Bytes"] = 0
    features["Init_Win_bytes_forward"] = 0
    features["Init_Win_bytes_backward"] = 0
    features["act_data_pkt_fwd"] = 0
    features["min_seg_size_forward"] = 0
    features["Active Mean"] = duration_seconds / 2
    features["Active Max"] = duration_seconds
    features["Active Min"] = 0
    features["Idle Mean"] = 0
    features["Idle Max"] = 0
    features["Idle Min"] = 0
    features["Attack Type"] = 0
    
    return features
    
def _get_cicids_feature_names_corrected(self):
    """Return the exact feature names your models expect"""
    return ['Destination Port', 'Flow Duration', 'Total Fwd Packets', 'Total Length of Fwd Packets', 'Fwd Packet Length Max', 'Fwd Packet Length Min', 'Fwd Packet Length Mean', 'Fwd Packet Length Std', 'Bwd Packet Length Max', 'Bwd Packet Length Min', 'Bwd Packet Length Mean', 'Bwd Packet Length Std', 'Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min', 'Fwd IAT Total', 'Fwd IAT Mean', 'Fwd IAT Std', 'Fwd IAT Max', 'Fwd IAT Min', 'Bwd IAT Total', 'Bwd IAT Mean', 'Bwd IAT Std', 'Bwd IAT Max', 'Bwd IAT Min', 'Fwd Header Length', 'Bwd Header Length', 'Fwd Packets/s', 'Bwd Packets/s', 'Min Packet Length', 'Max Packet Length', 'Packet Length Mean', 'Packet Length Std', 'Packet Length Variance', 'FIN Flag Count', 'PSH Flag Count', 'ACK Flag Count', 'Average Packet Size', 'Subflow Fwd Bytes', 'Init_Win_bytes_forward', 'Init_Win_bytes_backward', 'act_data_pkt_fwd', 'min_seg_size_forward', 'Active Mean', 'Active Max', 'Active Min', 'Idle Mean', 'Idle Max', 'Idle Min', 'Attack Type']
